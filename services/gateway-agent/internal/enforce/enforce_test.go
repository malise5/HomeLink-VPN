package enforce

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/netip"
	"os"
	"slices"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/malise5/HomeLink-VPN/packages/netengine/firewall"
	"github.com/malise5/HomeLink-VPN/packages/netengine/routing"
	"github.com/malise5/HomeLink-VPN/packages/netengine/wireguard"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/grant"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/state"
)

var now = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

var testHost = Host{
	Uplink:  routing.Uplink{Iface: "wlan0", Gateway: netip.MustParseAddr("192.168.100.1"), Metric: 600},
	HomeLAN: netip.MustParsePrefix("192.168.100.0/24"),
}

// Fixture is shared with the netlab test.
type fixture struct {
	store state.Store
	owner ed25519.PrivateKey
	now   time.Time
}

func newFixture(t *testing.T, listenPort int) fixture {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s := state.Store{Dir: dir}
	if err := s.SaveConfig(state.Config{
		GatewayID: "gw-1", TunnelIface: "hl0", TunnelV4: netip.MustParsePrefix("10.77.0.0/24"),
		ListenPort: listenPort, MTU: 1400, Routing: routing.DefaultIDs,
		OwnerKeys: []state.OwnerKey{{KeyID: grant.KeyID(pub), PublicKey: base64.StdEncoding.EncodeToString(pub)}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateKey(); err != nil {
		t.Fatal(err)
	}
	return fixture{store: s, owner: priv, now: now}
}

func (f fixture) grant(t *testing.T, id string, dev wgtypes.Key, addr string, internet bool, lan []string, expires time.Time, signer ed25519.PrivateKey) grant.Signed {
	t.Helper()
	g := grant.Grant{
		Type: grant.TypeV1, GrantID: id, GatewayID: "gw-1", DeviceName: id,
		DevicePubKey: dev.String(), Addresses: []string{addr + "/32"},
		IssuedAt:    f.now.Add(-2 * time.Hour).Format(time.RFC3339),
		Permissions: grant.Permissions{Internet: internet, LAN: lan},
	}
	if !expires.IsZero() {
		g.ExpiresAt = expires.Format(time.RFC3339)
	}
	if signer == nil {
		signer = f.owner
	}
	s, err := grant.Sign(g, signer)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func pubKey(t *testing.T) wgtypes.Key {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey()
}

func TestBuild(t *testing.T) {
	f := newFixture(t, 51820)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	a, b, c := pubKey(t), pubKey(t), pubKey(t)
	if err := f.store.SaveGrants([]grant.Signed{
		f.grant(t, "a", a, "10.77.0.2", true, nil, now.Add(2*time.Hour), nil),
		f.grant(t, "b", b, "10.77.0.3", false, []string{"192.168.100.20/32"}, now.Add(time.Hour), nil),
		f.grant(t, "forged", c, "10.77.0.4", true, nil, time.Time{}, other),
	}); err != nil {
		t.Fatal(err)
	}
	st, err := f.store.Load()
	if err != nil {
		t.Fatal(err)
	}
	d, err := Build(st, testHost, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Grants) != 2 || len(d.Rejected) != 1 || d.Rejected[0].GrantID != "forged" {
		t.Fatalf("grants=%d rejected=%+v", len(d.Grants), d.Rejected)
	}
	if !d.NextExpiry.Equal(now.Add(time.Hour)) {
		t.Fatalf("NextExpiry = %v", d.NextExpiry)
	}
	if d.Firewall.Router != testHost.Uplink.Gateway || d.Firewall.UplinkIface != "wlan0" || d.Firewall.ListenPort != 51820 {
		t.Fatalf("firewall policy: %+v", d.Firewall)
	}
	for _, p := range d.WireGuard.Peers {
		if p.PublicKey == c {
			t.Fatal("forged grant reached the WireGuard config")
		}
	}
	if d.WireGuard.Addresses[0] != netip.MustParsePrefix("10.77.0.1/24") || d.WireGuard.MTU != 1400 {
		t.Fatalf("wireguard: %v", d.WireGuard)
	}
}

// fakeKernel records calls and can fail a step.
type fakeKernel struct {
	calls      []string
	failWG     bool
	restored   bool
	appliedWG  []wireguard.Config
	firewallOn bool
}

func (k *fakeKernel) DetectHost(string) (Host, error) { return testHost, nil }
func (k *fakeKernel) SnapshotFirewall(context.Context) (string, bool, error) {
	k.calls = append(k.calls, "snapshot")
	return "snap", k.firewallOn, nil
}
func (k *fakeKernel) RestoreFirewall(_ context.Context, s string, existed bool) error {
	k.calls = append(k.calls, "restore")
	k.restored = s == "snap"
	return nil
}
func (k *fakeKernel) ApplyFirewall(context.Context, firewall.Policy) error {
	k.calls = append(k.calls, "firewall")
	k.firewallOn = true
	return nil
}
func (k *fakeKernel) ApplyRouting(routing.Plan) error {
	k.calls = append(k.calls, "routing")
	return nil
}
func (k *fakeKernel) ApplyWireGuard(c wireguard.Config) error {
	k.calls = append(k.calls, "wireguard")
	if k.failWG {
		return errors.New("injected failure")
	}
	k.appliedWG = append(k.appliedWG, c)
	return nil
}

func TestReconcileOrderAndRollback(t *testing.T) {
	f := newFixture(t, 51820)
	a := pubKey(t)
	if err := f.store.SaveGrants([]grant.Signed{f.grant(t, "a", a, "10.77.0.2", true, nil, time.Time{}, nil)}); err != nil {
		t.Fatal(err)
	}
	k := &fakeKernel{}
	r := &Reconciler{Store: f.store, Kernel: k, Now: func() time.Time { return now }}

	res, err := r.Reconcile(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Enforced != 1 || !slices.Equal(k.calls, []string{"snapshot", "firewall", "wireguard", "routing"}) {
		t.Fatalf("calls = %v, enforced = %d", k.calls, res.Enforced)
	}

	// Next change fails at the WireGuard step: firewall must be restored and
	// the last good state re-applied.
	b := pubKey(t)
	if err := f.store.SaveGrants([]grant.Signed{
		f.grant(t, "a", a, "10.77.0.2", true, nil, time.Time{}, nil),
		f.grant(t, "b", b, "10.77.0.3", true, nil, time.Time{}, nil),
	}); err != nil {
		t.Fatal(err)
	}
	k.calls, k.failWG = nil, true
	if _, err := r.Reconcile(context.Background()); err == nil {
		t.Fatal("expected error")
	}
	want := []string{"snapshot", "firewall", "wireguard", "restore", "wireguard", "routing"}
	if !slices.Equal(k.calls, want) || !k.restored {
		t.Fatalf("calls = %v, want %v (restored=%v)", k.calls, want, k.restored)
	}
}

func TestReconcileNotInitialized(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	k := &fakeKernel{}
	r := &Reconciler{Store: state.Store{Dir: dir}, Kernel: k}
	if _, err := r.Reconcile(context.Background()); !errors.Is(err, state.ErrNotInitialized) {
		t.Fatalf("err = %v", err)
	}
	if len(k.calls) != 0 {
		t.Fatalf("kernel touched without state: %v", k.calls)
	}
}
