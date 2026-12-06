package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"text/tabwriter"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/malise5/HomeLink-VPN/packages/netengine/routing"
	"github.com/malise5/HomeLink-VPN/packages/netengine/wireguard"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/admin"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/enforce"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/owner"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/state"
)

// defaultDNS is Quad9 (filtering-free resolvers would be 9.9.9.10). Clients
// need a public resolver: the router and other private addresses are not
// reachable through the tunnel.
var defaultDNS = []netip.Addr{netip.MustParseAddr("9.9.9.9"), netip.MustParseAddr("149.112.112.112")}

// env holds everything the gateway commands touch, so tests can substitute it.
type env struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	store          state.Store
	ownerKeyPath   string
	isRoot         func() bool
	detectHost     func(pinned string) (enforce.Host, error)
	hostPrefixes   func() ([]netip.Prefix, error)
	notifyDaemon   func() string
	now            func() time.Time
}

func newEnv(stdout, stderr io.Writer) *env {
	return &env{
		stdin: os.Stdin, stdout: stdout, stderr: stderr,
		store:        state.Store{Dir: state.DefaultDir},
		ownerKeyPath: owner.DefaultKeyPath,
		isRoot:       func() bool { return os.Geteuid() == 0 },
		detectHost:   enforce.NewLinux().DetectHost,
		hostPrefixes: routing.HostPrefixes,
		notifyDaemon: reloadNetd,
		now:          time.Now,
	}
}

// reloadNetd asks a running homelink-netd to apply the change now.
func reloadNetd() string {
	if exec.Command("systemctl", "is-active", "--quiet", "homelink-netd.service").Run() != nil {
		return "homelink-netd is not running; the change applies when it starts."
	}
	if err := exec.Command("systemctl", "reload", "homelink-netd.service").Run(); err != nil {
		return "could not signal homelink-netd (" + err.Error() + "); it applies the change within a minute."
	}
	return "homelink-netd is applying the change."
}

func (e *env) fail(err error) int {
	fmt.Fprintln(e.stderr, "error:", err)
	return 1
}

func (e *env) requireRoot() bool {
	if e.isRoot() {
		return true
	}
	fmt.Fprintln(e.stderr, "error: this command manages the gateway and must run as root (use sudo)")
	return false
}

// flags returns a flag set with the shared location flags.
func (e *env) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	fs.StringVar(&e.store.Dir, "state-dir", e.store.Dir, "gateway state directory")
	fs.StringVar(&e.ownerKeyPath, "owner-key", e.ownerKeyPath, "owner signing key")
	return fs
}

// parse parses flags that may appear after positional arguments, returning
// the positionals.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func (e *env) cmdInit(args []string) int {
	fs := e.flags("init")
	endpoint := fs.String("endpoint", "", "public IP or DNS name clients connect to")
	port := fs.Int("port", admin.DefaultListenPort, "WireGuard UDP listen port")
	mtu := fs.Int("mtu", admin.DefaultMTU, "tunnel MTU")
	uplink := fs.String("uplink", "", "pin the uplink interface (default: detect)")
	tunnel := fs.String("tunnel", "", "tunnel subnet (default: first free 10.x.y.0/24)")
	dns := fs.String("dns", joinAddrs(defaultDNS), "comma-separated DNS servers for full-tunnel clients")
	if pos, err := parse(fs, args); err != nil || len(pos) != 0 {
		return 2
	}
	if !e.requireRoot() {
		return 1
	}
	o := admin.InitOptions{ListenPort: *port, MTU: *mtu, Uplink: *uplink, Endpoint: *endpoint}
	var err error
	if o.ClientDNS, err = parseAddrs(*dns); err != nil {
		return e.fail(err)
	}
	if *tunnel != "" {
		if o.TunnelV4, err = netip.ParsePrefix(*tunnel); err != nil {
			return e.fail(fmt.Errorf("--tunnel: %w", err))
		}
	} else {
		used, err := e.hostPrefixes()
		if err != nil {
			return e.fail(err)
		}
		if o.TunnelV4, err = routing.ChooseTunnelPrefix(used); err != nil {
			return e.fail(err)
		}
	}
	host, err := e.detectHost(*uplink)
	if err != nil {
		return e.fail(fmt.Errorf("%w (use --uplink to choose one)", err))
	}
	if host.HomeLAN.Overlaps(o.TunnelV4) {
		return e.fail(fmt.Errorf("tunnel subnet %v overlaps the home LAN %v", o.TunnelV4, host.HomeLAN))
	}

	cfg, err := admin.Init(e.store, e.ownerKeyPath, o)
	if err != nil {
		return e.fail(err)
	}
	fmt.Fprintf(e.stdout, "Gateway %s initialized.\n", cfg.GatewayID)
	fmt.Fprintf(e.stdout, "  uplink        %s (home LAN %v, router %v)\n", host.Uplink.Iface, host.HomeLAN, host.Uplink.Gateway)
	fmt.Fprintf(e.stdout, "  tunnel        %s %v, gateway %v, UDP port %d, MTU %d\n", cfg.TunnelIface, cfg.TunnelV4, cfg.GatewayV4(), cfg.ListenPort, cfg.MTU)
	fmt.Fprintf(e.stdout, "  owner key     %s (id %s) - back it up; whoever holds it can approve devices\n", e.ownerKeyPath, cfg.OwnerKeys[0].KeyID)
	if cfg.Endpoint == "" {
		fmt.Fprintln(e.stdout, "  endpoint      not set; pass --endpoint to 'device config'")
	}
	return 0
}

func (e *env) cmdDevice(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(e.stderr, usage)
		return 2
	}
	switch args[0] {
	case "add":
		return e.deviceAdd(args[1:])
	case "list":
		return e.deviceList(args[1:])
	case "revoke":
		return e.deviceRevoke(args[1:])
	case "config":
		return e.deviceConfig(args[1:])
	}
	fmt.Fprintf(e.stderr, "unknown device command %q\n\n%s", args[0], usage)
	return 2
}

func (e *env) deviceAdd(args []string) int {
	fs := e.flags("device add")
	pubkey := fs.String("pubkey", "", "the device's WireGuard public key (generated on the device)")
	generate := fs.Bool("generate-key", false, "generate the device key here and print it once (key leaves this host; prefer --pubkey)")
	internet := fs.Bool("internet", false, "allow internet access through the home connection")
	lan := fs.String("lan", "", "comma-separated home LAN hosts/subnets the device may reach")
	expires := fs.Duration("expires", 0, "access lifetime, e.g. 24h (default: until revoked)")
	endpoint := fs.String("endpoint", "", "override the configured endpoint in the printed config")
	pos, err := parse(fs, args)
	if err != nil {
		return 2
	}
	if len(pos) != 1 || (*pubkey == "") == !*generate {
		fmt.Fprintln(e.stderr, "usage: homelinkctl device add NAME (--pubkey KEY | --generate-key) [--internet] [--lan CIDR,...] [--expires DURATION]")
		return 2
	}
	if *expires < 0 {
		return e.fail(errors.New("--expires must be positive"))
	}
	if !e.requireRoot() {
		return 1
	}

	req := admin.DeviceRequest{Name: pos[0], Internet: *internet, ExpiresIn: *expires}
	var devPriv *wgtypes.Key
	if *generate {
		k, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return e.fail(err)
		}
		devPriv, req.PublicKey = &k, k.PublicKey()
	} else if req.PublicKey, err = wgtypes.ParseKey(*pubkey); err != nil {
		return e.fail(errors.New("--pubkey is not a valid WireGuard public key"))
	}
	if req.LAN, err = parsePrefixes(*lan); err != nil {
		return e.fail(err)
	}

	ownerKey, err := owner.Load(e.ownerKeyPath)
	if err != nil {
		return e.fail(err)
	}
	st, err := e.store.Load()
	if err != nil {
		return e.fail(err)
	}
	host, err := e.detectHost(st.Config.Uplink)
	if err != nil {
		return e.fail(err)
	}
	signed, err := admin.AddDevice(e.store, ownerKey, host, req, e.now())
	if err != nil {
		return e.fail(err)
	}
	fmt.Fprintf(e.stderr, "Approved %q as %s (%s). %s\n", signed.Grant.DeviceName, signed.Grant.Addresses[0], signed.Grant.GrantID, e.notifyDaemon())

	conf, err := admin.ClientConfig(st.Config, st.PrivateKey.PublicKey(), signed.Grant, devPriv, *endpoint)
	if err != nil {
		if devPriv != nil {
			// The generated key exists nowhere else; without the config it is lost.
			return e.fail(fmt.Errorf("%w; revoke %q and add it again with --endpoint", err, signed.Grant.DeviceName))
		}
		fmt.Fprintln(e.stderr, "Client config not printed:", err)
		return 0
	}
	if devPriv != nil {
		fmt.Fprintln(e.stderr, "This config contains the device's private key and is shown only once. Import it, then clear your terminal.")
	}
	fmt.Fprint(e.stdout, conf)
	return 0
}

func (e *env) deviceConfig(args []string) int {
	fs := e.flags("device config")
	endpoint := fs.String("endpoint", "", "public IP or DNS name (default: configured endpoint)")
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 {
		fmt.Fprintln(e.stderr, "usage: homelinkctl device config NAME|ID [--endpoint HOST]")
		return 2
	}
	if !e.requireRoot() {
		return 1
	}
	st, err := e.store.Load()
	if err != nil {
		return e.fail(err)
	}
	for _, s := range st.Grants {
		if s.Grant.GrantID == pos[0] || strings.EqualFold(s.Grant.DeviceName, pos[0]) {
			conf, err := admin.ClientConfig(st.Config, st.PrivateKey.PublicKey(), s.Grant, nil, *endpoint)
			if err != nil {
				return e.fail(err)
			}
			fmt.Fprint(e.stdout, conf)
			return 0
		}
	}
	return e.fail(fmt.Errorf("no device or grant matches %q", pos[0]))
}

func (e *env) deviceRevoke(args []string) int {
	fs := e.flags("device revoke")
	pos, err := parse(fs, args)
	if err != nil || len(pos) != 1 {
		fmt.Fprintln(e.stderr, "usage: homelinkctl device revoke NAME|ID")
		return 2
	}
	if !e.requireRoot() {
		return 1
	}
	removed, err := admin.Revoke(e.store, pos[0])
	if err != nil {
		return e.fail(err)
	}
	for _, g := range removed {
		fmt.Fprintf(e.stdout, "Revoked %q (%s); its key can never be approved again.\n", g.DeviceName, g.GrantID)
	}
	fmt.Fprintln(e.stdout, e.notifyDaemon())
	return 0
}

// deviceView is the JSON shape of a listed device.
type deviceView struct {
	Name          string   `json:"name"`
	GrantID       string   `json:"grant_id"`
	Address       string   `json:"address"`
	Internet      bool     `json:"internet"`
	LAN           []string `json:"lan,omitempty"`
	ExpiresAt     string   `json:"expires_at,omitempty"`
	Active        bool     `json:"active"`
	Reason        string   `json:"reason,omitempty"`
	LastHandshake string   `json:"last_handshake,omitempty"`
}

func (e *env) devices(st state.State) ([]deviceView, error) {
	host, err := e.detectHost(st.Config.Uplink)
	if err != nil {
		return nil, err
	}
	devs, err := admin.Devices(st, host, e.now())
	if err != nil {
		return nil, err
	}
	handshakes := peerHandshakes(st.Config.TunnelIface)
	out := make([]deviceView, 0, len(devs))
	for _, d := range devs {
		v := deviceView{
			Name: d.Grant.DeviceName, GrantID: d.Grant.GrantID, Internet: d.Grant.Permissions.Internet,
			LAN: d.Grant.Permissions.LAN, ExpiresAt: d.Grant.ExpiresAt, Active: d.Active, Reason: d.Reason,
		}
		if len(d.Grant.Addresses) > 0 {
			v.Address = d.Grant.Addresses[0]
		}
		if t, ok := handshakes[d.Grant.DevicePubKey]; ok && !t.IsZero() {
			v.LastHandshake = t.UTC().Format(time.RFC3339)
		}
		out = append(out, v)
	}
	return out, nil
}

func (e *env) deviceList(args []string) int {
	fs := e.flags("device list")
	asJSON := fs.Bool("json", false, "emit JSON")
	if pos, err := parse(fs, args); err != nil || len(pos) != 0 {
		return 2
	}
	if !e.requireRoot() {
		return 1
	}
	st, err := e.store.Load()
	if err != nil {
		return e.fail(err)
	}
	views, err := e.devices(st)
	if err != nil {
		return e.fail(err)
	}
	if *asJSON {
		enc := json.NewEncoder(e.stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(views); err != nil {
			return e.fail(err)
		}
		return 0
	}
	e.writeDevices(views)
	return 0
}

func (e *env) writeDevices(views []deviceView) {
	if len(views) == 0 {
		fmt.Fprintln(e.stdout, "No devices. Add one with 'homelinkctl device add'.")
		return
	}
	w := tabwriter.NewWriter(e.stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tADDRESS\tACCESS\tEXPIRES\tSTATUS\tLAST HANDSHAKE")
	for _, v := range views {
		access := []string{}
		if v.Internet {
			access = append(access, "internet")
		}
		access = append(access, v.LAN...)
		status := "active"
		if !v.Active {
			status = "inactive: " + v.Reason
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", v.Name, v.Address, strings.Join(access, ","), orDash(v.ExpiresAt), status, orDash(v.LastHandshake))
	}
	w.Flush()
}

func (e *env) cmdStatus(args []string) int {
	fs := e.flags("status")
	if pos, err := parse(fs, args); err != nil || len(pos) != 0 {
		return 2
	}
	if !e.requireRoot() {
		return 1
	}
	st, err := e.store.Load()
	if errors.Is(err, state.ErrNotInitialized) {
		fmt.Fprintln(e.stdout, "Gateway not initialized. Run 'homelinkctl init'.")
		return 1
	}
	if err != nil {
		return e.fail(err)
	}
	c := st.Config
	fmt.Fprintf(e.stdout, "Gateway   %s\n", c.GatewayID)
	fmt.Fprintf(e.stdout, "Tunnel    %s %v, UDP port %d, MTU %d\n", c.TunnelIface, c.TunnelV4, c.ListenPort, c.MTU)
	fmt.Fprintf(e.stdout, "Public key %s\n", st.PrivateKey.PublicKey())
	fmt.Fprintf(e.stdout, "Endpoint  %s\n", orDash(c.Endpoint))
	fmt.Fprintf(e.stdout, "Daemon    %s\n\n", daemonState())
	views, err := e.devices(st)
	if err != nil {
		return e.fail(err)
	}
	e.writeDevices(views)
	return 0
}

func daemonState() string {
	out, _ := exec.Command("systemctl", "is-active", "homelink-netd.service").Output()
	if s := strings.TrimSpace(string(out)); s != "" {
		return s
	}
	return "unknown"
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func parseAddrs(s string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, f := range splitList(s) {
		a, err := netip.ParseAddr(f)
		if err != nil {
			return nil, fmt.Errorf("invalid address %q", f)
		}
		out = append(out, a)
	}
	return out, nil
}

// parsePrefixes accepts hosts ("192.168.1.20") and subnets ("192.168.1.0/28").
func parsePrefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range splitList(s) {
		if !strings.Contains(f, "/") {
			a, err := netip.ParseAddr(f)
			if err != nil {
				return nil, fmt.Errorf("invalid LAN host %q", f)
			}
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil || p != p.Masked() {
			return nil, fmt.Errorf("invalid LAN subnet %q (use the network address, e.g. 192.168.1.0/28)", f)
		}
		out = append(out, p)
	}
	return out, nil
}

func joinAddrs(a []netip.Addr) string {
	s := make([]string, len(a))
	for i, x := range a {
		s[i] = x.String()
	}
	return strings.Join(s, ",")
}

// peerHandshakes maps device public keys to their last handshake. It is
// empty when the tunnel does not exist yet.
func peerHandshakes(iface string) map[string]time.Time {
	out := map[string]time.Time{}
	stats, err := wireguard.Stats(iface)
	if err != nil {
		return out
	}
	for _, p := range stats {
		out[p.PublicKey.String()] = p.LastHandshake
	}
	return out
}
