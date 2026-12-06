//go:build linux && netlab

package enforce

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/malise5/HomeLink-VPN/packages/netengine/netlab"
	"github.com/malise5/HomeLink-VPN/packages/netengine/routing"
	"github.com/malise5/HomeLink-VPN/packages/netengine/wireguard"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/grant"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/state"
)

func reconcileIn(t *testing.T, h *netlab.Home, r *Reconciler) Result {
	t.Helper()
	var res Result
	if err := h.Gateway.Do(func() error {
		var err error
		res, err = r.Reconcile(context.Background())
		return err
	}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	return res
}

// eventuallyReach retries for up to 30 s. After the gateway loses session
// state (e.g. a reboot), a WireGuard client re-handshakes only once it has
// gone ~15 s without a reply; this is protocol behaviour.
func eventuallyReach(t *testing.T, from *netlab.NS, addr string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := from.Dial(addr, 2*time.Second); err == nil {
			return
		} else if time.Now().After(deadline) {
			t.Fatalf("%s -> %s: not reachable after 30s: %v", from.Name, addr, err)
		}
	}
}

func statelessTable(t *testing.T, h *netlab.Home) string {
	t.Helper()
	return h.Gateway.Run(t, "nft", "--stateless", "list", "table", "inet", "homelink")
}

type wgKeyPair struct{ priv, pub wgtypes.Key }

func newPair(t *testing.T) wgKeyPair {
	k := netlab.Key(t)
	return wgKeyPair{priv: k, pub: k.PublicKey()}
}

type failingWG struct{ Linux }

func (failingWG) ApplyWireGuard(wireguard.Config) error { return errors.New("injected failure") }

func TestGatewayEnforcesSignedGrants(t *testing.T) {
	h := netlab.NewHome(t, "a", "b", "c", "d", "e")
	f := newFixture(t, netlab.WGPort)
	f.now = time.Now()
	_, forger, _ := ed25519.GenerateKey(rand.Reader)

	privs := map[string]netip.Addr{"a": netip.MustParseAddr("10.77.0.2"), "b": netip.MustParseAddr("10.77.0.3"),
		"c": netip.MustParseAddr("10.77.0.4"), "d": netip.MustParseAddr("10.77.0.5"), "e": netip.MustParseAddr("10.77.0.6")}
	dev := map[string]wgKeyPair{}
	for name := range privs {
		dev[name] = newPair(t)
	}

	shortExpiry := time.Now().Add(15 * time.Second)
	grants := []grant.Signed{
		f.grant(t, "a-valid", dev["a"].pub, "10.77.0.2", true, nil, time.Time{}, nil),
		f.grant(t, "b-forged", dev["b"].pub, "10.77.0.3", true, nil, time.Time{}, forger),
		f.grant(t, "c-expired", dev["c"].pub, "10.77.0.4", true, nil, time.Now().Add(-time.Hour), nil),
		f.grant(t, "d-revoked", dev["d"].pub, "10.77.0.5", true, nil, time.Time{}, nil),
		f.grant(t, "e-short", dev["e"].pub, "10.77.0.6", true, nil, shortExpiry, nil),
	}
	if err := f.store.SaveGrants(grants); err != nil {
		t.Fatal(err)
	}
	var rev state.Revocations
	rev.Add("d-revoked", dev["d"].pub)
	if err := f.store.SaveRevocations(rev); err != nil {
		t.Fatal(err)
	}

	r := &Reconciler{Store: f.store, Kernel: NewLinux()}
	res := reconcileIn(t, h, r)
	if res.Enforced != 2 || len(res.Rejected) != 3 {
		t.Fatalf("enforced=%d rejected=%+v", res.Enforced, res.Rejected)
	}
	if res.Uplink.Iface != netlab.UplinkIface {
		t.Fatalf("uplink %q chosen; the competing corp0 default route must be ignored", res.Uplink.Iface)
	}

	st, err := f.store.Load()
	if err != nil {
		t.Fatal(err)
	}
	gwPub := st.PrivateKey.PublicKey()
	for name, addr := range privs {
		netlab.ConnectClient(t, h.Client(name), dev[name].priv, gwPub, addr)
	}

	t.Run("valid grant reaches internet via home IP", func(t *testing.T) {
		netlab.ExpectReach(t, h.Client("a"), netlab.ServerAddr, netlab.RouterWAN)
	})
	t.Run("forged, expired and revoked grants are not admitted", func(t *testing.T) {
		netlab.ExpectBlocked(t, h.Client("b"), netlab.ServerAddr)
		netlab.ExpectBlocked(t, h.Client("c"), netlab.ServerAddr)
		netlab.ExpectBlocked(t, h.Client("d"), netlab.ServerAddr)
	})
	t.Run("grant works until it expires, then is cut off", func(t *testing.T) {
		netlab.ExpectReach(t, h.Client("e"), netlab.ServerAddr, netlab.RouterWAN)
		if !res.NextExpiry.Equal(shortExpiry.Truncate(time.Second)) {
			t.Fatalf("NextExpiry = %v, want %v", res.NextExpiry, shortExpiry.Truncate(time.Second))
		}
		time.Sleep(time.Until(res.NextExpiry) + 200*time.Millisecond)
		reconcileIn(t, h, r) // netd wakes exactly at NextExpiry
		netlab.ExpectBlocked(t, h.Client("e"), netlab.ServerAddr)
		netlab.ExpectReach(t, h.Client("a"), netlab.ServerAddr, netlab.RouterWAN)
	})
	t.Run("failed apply rolls back the firewall", func(t *testing.T) {
		before := statelessTable(t, h)
		b2 := newPair(t)
		if err := f.store.SaveGrants(append(grants, f.grant(t, "f-new", b2.pub, "10.77.0.7", true, nil, time.Time{}, nil))); err != nil {
			t.Fatal(err)
		}
		bad := &Reconciler{Store: f.store, Kernel: failingWG{NewLinux()}}
		if err := h.Gateway.Do(func() error { _, err := bad.Reconcile(context.Background()); return err }); err == nil {
			t.Fatal("expected injected failure")
		}
		if after := statelessTable(t, h); after != before {
			t.Fatalf("firewall not restored.\nbefore:\n%s\nafter:\n%s", before, after)
		}
		if err := f.store.SaveGrants(grants); err != nil {
			t.Fatal(err)
		}
		netlab.ExpectReach(t, h.Client("a"), netlab.ServerAddr, netlab.RouterWAN)
	})
	t.Run("state is restored after a reboot without any network dependency", func(t *testing.T) {
		if err := h.Gateway.Do(func() error {
			return NewLinux().Teardown(context.Background(), "hl0", routing.DefaultIDs)
		}); err != nil {
			t.Fatal(err)
		}
		netlab.ExpectBlocked(t, h.Client("a"), netlab.ServerAddr)
		fresh := &Reconciler{Store: f.store, Kernel: NewLinux()} // new process, no memory
		reconcileIn(t, h, fresh)
		eventuallyReach(t, h.Client("a"), netlab.ServerAddr)
	})
	t.Run("revocation takes effect on the next reconcile", func(t *testing.T) {
		rev.Add("a-valid", dev["a"].pub)
		if err := f.store.SaveRevocations(rev); err != nil {
			t.Fatal(err)
		}
		reconcileIn(t, h, r)
		netlab.ExpectBlocked(t, h.Client("a"), netlab.ServerAddr)
	})
}
