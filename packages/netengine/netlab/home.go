//go:build linux

package netlab

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/malise5/HomeLink-VPN/packages/netengine/wireguard"
)

// Home topology (documentation/private address ranges only):
//
//	client i 198.51.100.(4i+2) ── core (internet; "server" 192.0.2.10) ── 203.0.113.1
//	                                                                         │
//	                                   router WAN 203.0.113.2 (DNAT udp/WGPort → gateway, masquerade)
//	                                   router LAN 192.168.100.1 (br0) ── gateway uplink0 192.168.100.55
//	                                                                  └── lanhost 192.168.100.20
//
// The gateway also has a competing lower-metric default route via a dummy
// "corporate VPN" interface and strict rp_filter, reproducing the hardest
// host configuration observed during inspection.
const (
	WGPort      = 51820
	UplinkIface = "uplink0"
	ServerAddr  = "192.0.2.10:80"
	LANHostAddr = "192.168.100.20:80"
	RouterAdmin = "192.168.100.1:80"
	RouterWAN   = "203.0.113.2"
	GatewayLAN  = "192.168.100.55"
)

var (
	HomeLANPrefix = netip.MustParsePrefix("192.168.100.0/24")
	RouterLAN     = netip.MustParseAddr("192.168.100.1")
	Endpoint      = netip.MustParseAddrPort("203.0.113.2:51820")
)

// Home is a built topology.
type Home struct {
	Core, Router, Gateway, LANHost *NS
	clients                        map[string]*NS
}

// RequireRoot skips the test unless it runs as (namespaced) root.
func RequireRoot(t testing.TB) {
	t.Helper()
	if !isRoot() {
		t.Skip("netlab tests must run as (namespaced) root: use `make netlab`, which runs them under `unshare -rn`")
	}
}

// NewHome builds the topology with the named clients on the internet side.
func NewHome(t testing.TB, clientNames ...string) *Home {
	RequireRoot(t)
	h := &Home{
		Core: New(t, "core"), Router: New(t, "router"), Gateway: New(t, "gateway"), LANHost: New(t, "lanhost"),
		clients: map[string]*NS{},
	}

	h.Core.Sysctl(t, "net.ipv4.ip_forward", "1")
	h.Core.Run(t, "ip", "link", "add", "srv0", "type", "dummy")
	h.Core.Run(t, "ip", "addr", "add", "192.0.2.10/32", "dev", "srv0")
	h.Core.Run(t, "ip", "link", "set", "srv0", "up")
	h.Core.Echo(t, ServerAddr)

	Veth(t, h.Core, "core-r", h.Router, "r-wan")
	h.Core.Run(t, "ip", "addr", "add", "203.0.113.1/30", "dev", "core-r")
	h.Router.Run(t, "ip", "addr", "add", "203.0.113.2/30", "dev", "r-wan")
	h.Router.Run(t, "ip", "route", "add", "default", "via", "203.0.113.1")
	h.Router.Sysctl(t, "net.ipv4.ip_forward", "1")
	h.Router.Run(t, "ip", "link", "add", "br0", "type", "bridge")
	h.Router.Run(t, "ip", "addr", "add", "192.168.100.1/24", "dev", "br0")
	h.Router.Run(t, "ip", "link", "set", "br0", "up")
	Veth(t, h.Router, "r-gw", h.Gateway, UplinkIface)
	Veth(t, h.Router, "r-lan", h.LANHost, "eth0")
	h.Router.Run(t, "ip", "link", "set", "r-gw", "master", "br0")
	h.Router.Run(t, "ip", "link", "set", "r-lan", "master", "br0")
	nat := fmt.Sprintf(`table ip nat {
	chain pre { type nat hook prerouting priority dstnat; iifname "r-wan" udp dport %d dnat to %s; };
	chain post { type nat hook postrouting priority srcnat; oifname "r-wan" masquerade; };
}`, WGPort, GatewayLAN)
	if _, err := h.Router.Exec([]byte(nat), "nft", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	h.Router.Echo(t, RouterAdmin)

	h.LANHost.Run(t, "ip", "addr", "add", "192.168.100.20/24", "dev", "eth0")
	h.LANHost.Run(t, "ip", "route", "add", "default", "via", "192.168.100.1")
	h.LANHost.Echo(t, LANHostAddr)

	gw := h.Gateway
	gw.Run(t, "ip", "addr", "add", GatewayLAN+"/24", "dev", UplinkIface)
	gw.Run(t, "ip", "route", "add", "default", "via", "192.168.100.1", "dev", UplinkIface, "metric", "600")
	gw.Run(t, "ip", "link", "add", "corp0", "type", "dummy")
	gw.Run(t, "ip", "link", "set", "corp0", "up")
	gw.Run(t, "ip", "route", "add", "default", "dev", "corp0", "metric", "50")
	gw.Sysctl(t, "net.ipv4.ip_forward", "1")
	gw.Sysctl(t, "net.ipv4.conf.all.rp_filter", "1")
	gw.Sysctl(t, "net.ipv4.conf."+UplinkIface+".rp_filter", "1")
	// Strict rp_filter plus a competing default route drops inbound
	// handshakes unless reverse-path checks honour the HomeLink mark. The
	// installer enables this only when diagnostics detect that situation.
	gw.Sysctl(t, "net.ipv4.conf."+UplinkIface+".src_valid_mark", "1")

	for i, name := range clientNames {
		ns := New(t, name)
		coreIP := fmt.Sprintf("198.51.100.%d", 4*i+1)
		coreIf := fmt.Sprintf("core-c%d", i)
		Veth(t, h.Core, coreIf, ns, "eth0")
		h.Core.Run(t, "ip", "addr", "add", coreIP+"/30", "dev", coreIf)
		ns.Run(t, "ip", "addr", "add", fmt.Sprintf("198.51.100.%d/30", 4*i+2), "dev", "eth0")
		ns.Run(t, "ip", "route", "add", RouterWAN+"/32", "via", coreIP)
		ns.Run(t, "ip", "route", "add", "192.0.2.10/32", "via", coreIP) // removed once the tunnel is up
		h.clients[name] = ns
	}
	return h
}

// Client returns a named client namespace.
func (h *Home) Client(name string) *NS { return h.clients[name] }

// ClientSource is the internet-side address of the i-th client.
func ClientSource(i int) string { return fmt.Sprintf("198.51.100.%d", 4*i+2) }

// ConnectClient configures a full-tunnel WireGuard client in ns.
func ConnectClient(t testing.TB, ns *NS, priv wgtypes.Key, gatewayPub wgtypes.Key, addr netip.Addr) {
	t.Helper()
	err := ns.Do(func() error {
		return wireguard.Ensure(wireguard.Config{
			Name: "wg0", MTU: 1380, PrivateKey: priv,
			Addresses: []netip.Prefix{netip.PrefixFrom(addr, 32)},
			Peers: []wireguard.Peer{{
				PublicKey:  gatewayPub,
				AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
				Endpoint:   Endpoint,
			}},
		})
	})
	if err != nil {
		t.Fatalf("client %s: %v", ns.Name, err)
	}
	ns.Run(t, "ip", "route", "del", "192.0.2.10/32")
	ns.Run(t, "ip", "route", "add", "default", "dev", "wg0")
}

// Key generates a WireGuard private key.
func Key(t testing.TB) wgtypes.Key {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

const (
	reachTimeout = 3 * time.Second
	blockWait    = 1500 * time.Millisecond
)

// ExpectReach asserts from can connect to addr and, if wantSource is set,
// that the server observed that source address.
func ExpectReach(t testing.TB, from *NS, addr, wantSource string) {
	t.Helper()
	got, err := from.Dial(addr, reachTimeout)
	if err != nil {
		t.Errorf("%s -> %s: want reachable, got %v", from.Name, addr, err)
		return
	}
	if wantSource != "" && got != wantSource {
		t.Errorf("%s -> %s: server saw source %s, want %s", from.Name, addr, got, wantSource)
	}
}

// ExpectBlocked asserts from cannot connect to addr.
func ExpectBlocked(t testing.TB, from *NS, addr string) {
	t.Helper()
	if got, err := from.Dial(addr, blockWait); err == nil {
		t.Errorf("%s -> %s: want blocked, but connected (server saw %s)", from.Name, addr, got)
	}
}

// MustContain fails unless s contains every want.
func MustContain(t testing.TB, what, s string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(s, w) {
			t.Errorf("%s missing %q:\n%s", what, w, s)
		}
	}
}
