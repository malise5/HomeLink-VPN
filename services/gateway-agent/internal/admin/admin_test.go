package admin

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/malise5/HomeLink-VPN/packages/netengine/routing"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/enforce"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/owner"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/state"
)

var (
	now  = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	host = enforce.Host{
		Uplink:  routing.Uplink{Iface: "wlan0", Gateway: netip.MustParseAddr("192.168.100.1")},
		HomeLAN: netip.MustParsePrefix("192.168.100.0/24"),
	}
)

type env struct {
	store    state.Store
	ownerKey string
}

func newEnv(t *testing.T, o InitOptions) (env, state.Config) {
	t.Helper()
	dir := t.TempDir()
	e := env{store: state.Store{Dir: filepath.Join(dir, "state")}, ownerKey: filepath.Join(dir, "etc", "owner.key")}
	if err := os.Mkdir(e.store.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if !o.TunnelV4.IsValid() {
		o.TunnelV4 = routing.DefaultTunnelPrefix
	}
	cfg, err := Init(e.store, e.ownerKey, o)
	if err != nil {
		t.Fatal(err)
	}
	return e, cfg
}

func (e env) owner(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	k, err := owner.Load(e.ownerKey)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func devKey(t *testing.T) wgtypes.Key {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey()
}

func TestInit(t *testing.T) {
	e, cfg := newEnv(t, InitOptions{Endpoint: "203.0.113.7"})
	if cfg.ListenPort != DefaultListenPort || cfg.MTU != DefaultMTU || cfg.TunnelIface != "hl0" || !strings.HasPrefix(cfg.GatewayID, "gw-") {
		t.Fatalf("defaults: %+v", cfg)
	}
	if _, err := e.store.Load(); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(e.store, e.ownerKey, InitOptions{TunnelV4: routing.DefaultTunnelPrefix}); err == nil {
		t.Fatal("second init must be refused")
	}
}

func TestInitInvalidLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	store := state.Store{Dir: filepath.Join(dir, "state")}
	_ = os.Mkdir(store.Dir, 0o700)
	keyPath := filepath.Join(dir, "owner.key")
	for _, o := range []InitOptions{
		{TunnelV4: netip.MustParsePrefix("100.64.0.0/24")}, // not RFC1918
		{TunnelV4: routing.DefaultTunnelPrefix, ListenPort: 80},
		{TunnelV4: routing.DefaultTunnelPrefix, Endpoint: "https://x"},
		{TunnelV4: routing.DefaultTunnelPrefix, ClientDNS: []netip.Addr{netip.MustParseAddr("127.0.0.53")}},
	} {
		if _, err := Init(store, keyPath, o); err == nil {
			t.Errorf("Init(%+v) accepted", o)
		}
	}
	if entries, _ := os.ReadDir(store.Dir); len(entries) != 0 {
		t.Fatalf("state left behind: %v", entries)
	}
	if _, err := os.Stat(keyPath); err == nil {
		t.Fatal("owner key left behind")
	}
}

func TestAddListRevoke(t *testing.T) {
	e, _ := newEnv(t, InitOptions{})
	ok := e.owner(t)
	phone, laptop := devKey(t), devKey(t)

	g1, err := AddDevice(e.store, ok, host, DeviceRequest{Name: "phone", PublicKey: phone, Internet: true, ExpiresIn: time.Hour}, now)
	if err != nil {
		t.Fatal(err)
	}
	g2, err := AddDevice(e.store, ok, host, DeviceRequest{Name: "laptop", PublicKey: laptop, LAN: []netip.Prefix{netip.MustParsePrefix("192.168.100.20/32")}}, now)
	if err != nil {
		t.Fatal(err)
	}
	if g1.Grant.Addresses[0] != "10.77.0.2/32" || g2.Grant.Addresses[0] != "10.77.0.3/32" {
		t.Fatalf("addresses %v %v", g1.Grant.Addresses, g2.Grant.Addresses)
	}
	if g1.Grant.ExpiresAt != "2026-12-06T13:00:00Z" {
		t.Fatalf("expiry %q", g1.Grant.ExpiresAt)
	}

	refusals := map[string]DeviceRequest{
		"duplicate key":   {Name: "other", PublicKey: phone, Internet: true},
		"duplicate name":  {Name: "PHONE", PublicKey: devKey(t), Internet: true},
		"no permission":   {Name: "x", PublicKey: devKey(t)},
		"router granted":  {Name: "y", PublicKey: devKey(t), LAN: []netip.Prefix{netip.MustParsePrefix("192.168.100.0/24")}},
		"outside LAN":     {Name: "z", PublicKey: devKey(t), LAN: []netip.Prefix{netip.MustParsePrefix("10.1.0.5/32")}},
		"bad name":        {Name: "evil\nname", PublicKey: devKey(t), Internet: true},
		"zero device key": {Name: "w", Internet: true},
	}
	for what, req := range refusals {
		if _, err := AddDevice(e.store, ok, host, req, now); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
	_, foreign, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := AddDevice(e.store, foreign, host, DeviceRequest{Name: "f", PublicKey: devKey(t), Internet: true}, now); err == nil {
		t.Error("foreign owner key accepted")
	}

	st, _ := e.store.Load()
	devs, err := Devices(st, host, now.Add(2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if len(devs) != 2 || devs[0].Active || devs[0].Reason == "" || !devs[1].Active {
		t.Fatalf("devices after phone expiry: %+v", devs)
	}

	removed, err := Revoke(e.store, "Laptop")
	if err != nil || len(removed) != 1 || removed[0].GrantID != g2.Grant.GrantID {
		t.Fatalf("revoke: %v %v", removed, err)
	}
	if _, err := Revoke(e.store, "laptop"); err == nil {
		t.Fatal("revoking twice should report no match")
	}
	st, _ = e.store.Load()
	if len(st.Grants) != 1 || len(st.Revocations.GrantIDs) != 1 || len(st.Revocations.PublicKeys) != 1 {
		t.Fatalf("after revoke: grants=%d rev=%+v", len(st.Grants), st.Revocations)
	}
	// A revoked key can never be approved again, even under a new name.
	if _, err := AddDevice(e.store, ok, host, DeviceRequest{Name: "laptop2", PublicKey: laptop, Internet: true}, now); err == nil {
		t.Fatal("revoked key re-approved")
	}
	// Replaying the revoked grant is refused by the daemon's rules.
	st.Grants = append(st.Grants, g2)
	devs, _ = Devices(st, host, now)
	if devs[1].Active {
		t.Fatal("replayed revoked grant is active")
	}
}

func TestAddressAllocationExhaustion(t *testing.T) {
	e, _ := newEnv(t, InitOptions{TunnelV4: netip.MustParsePrefix("10.77.0.0/29")})
	ok := e.owner(t)
	// /29: .0 network, .1 gateway, .7 broadcast -> .2-.6 usable.
	for i := range 5 {
		if _, err := AddDevice(e.store, ok, host, DeviceRequest{Name: "d" + string(rune('a'+i)), PublicKey: devKey(t), Internet: true}, now); err != nil {
			t.Fatalf("device %d: %v", i, err)
		}
	}
	if _, err := AddDevice(e.store, ok, host, DeviceRequest{Name: "full", PublicKey: devKey(t), Internet: true}, now); err == nil || !strings.Contains(err.Error(), "no free address") {
		t.Fatalf("expected exhaustion, got %v", err)
	}
}

func TestClientConfig(t *testing.T) {
	e, cfg := newEnv(t, InitOptions{Endpoint: "203.0.113.7", ClientDNS: []netip.Addr{netip.MustParseAddr("9.9.9.9")}})
	st, _ := e.store.Load()
	g, err := AddDevice(e.store, e.owner(t), host, DeviceRequest{Name: "phone", PublicKey: devKey(t), Internet: true}, now)
	if err != nil {
		t.Fatal(err)
	}
	gwPub := st.PrivateKey.PublicKey()
	conf, err := ClientConfig(cfg, gwPub, g.Grant, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"PrivateKey = " + PrivateKeyPlaceholder, "Address = 10.77.0.2/32", "DNS = 9.9.9.9", "MTU = 1400",
		"PublicKey = " + gwPub.String(), "Endpoint = 203.0.113.7:51820", "AllowedIPs = 0.0.0.0/0, ::/0",
	} {
		if !strings.Contains(conf, want+"\n") {
			t.Errorf("missing %q in:\n%s", want, conf)
		}
	}
	if strings.Contains(conf, st.PrivateKey.String()) {
		t.Fatal("gateway private key leaked into client config")
	}

	lanOnly, _ := AddDevice(e.store, e.owner(t), host, DeviceRequest{Name: "nas", PublicKey: devKey(t), LAN: []netip.Prefix{netip.MustParsePrefix("192.168.100.20/32")}}, now)
	conf, _ = ClientConfig(cfg, gwPub, lanOnly.Grant, nil, "2001:db8::1")
	if !strings.Contains(conf, "AllowedIPs = 192.168.100.20/32\n") || strings.Contains(conf, "DNS =") || !strings.Contains(conf, "Endpoint = [2001:db8::1]:51820") {
		t.Fatalf("LAN-only config:\n%s", conf)
	}

	cfg.Endpoint = ""
	if _, err := ClientConfig(cfg, gwPub, g.Grant, nil, ""); err == nil {
		t.Fatal("missing endpoint accepted")
	}
}
