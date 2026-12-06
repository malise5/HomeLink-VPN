//go:build linux && netlab

package admin

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/malise5/HomeLink-VPN/packages/netengine/netlab"
	"github.com/malise5/HomeLink-VPN/packages/netengine/routing"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/enforce"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/owner"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/state"
)

// TestNetlabOwnerWorkflow drives the owner's workflow (init, approve,
// revoke) exactly as homelinkctl does, with the daemon's reconciler applying
// each change in the lab gateway.
func TestNetlabOwnerWorkflow(t *testing.T) {
	h := netlab.NewHome(t, "phone", "nas-viewer")
	dir := t.TempDir()
	store := state.Store{Dir: filepath.Join(dir, "state")}
	if err := os.Mkdir(store.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ownerPath := filepath.Join(dir, "etc", "owner.key")
	linux := enforce.NewLinux()

	var host enforce.Host
	if err := h.Gateway.Do(func() error {
		used, err := routing.HostPrefixes()
		if err != nil {
			return err
		}
		prefix, err := routing.ChooseTunnelPrefix(used)
		if err != nil {
			return err
		}
		if host, err = linux.DetectHost(""); err != nil {
			return err
		}
		_, err = Init(store, ownerPath, InitOptions{TunnelV4: prefix, ListenPort: netlab.WGPort, Endpoint: netlab.RouterWAN})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if host.Uplink.Iface != netlab.UplinkIface {
		t.Fatalf("detected uplink %q", host.Uplink.Iface)
	}
	ownerKey, err := owner.Load(ownerPath)
	if err != nil {
		t.Fatal(err)
	}

	phone, viewer := netlab.Key(t), netlab.Key(t)
	gPhone, err := AddDevice(store, ownerKey, host, DeviceRequest{Name: "phone", PublicKey: phone.PublicKey(), Internet: true}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	gViewer, err := AddDevice(store, ownerKey, host, DeviceRequest{
		Name: "nas-viewer", PublicKey: viewer.PublicKey(), LAN: []netip.Prefix{netip.PrefixFrom(netip.MustParseAddrPort(netlab.LANHostAddr).Addr(), 32)},
	}, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	r := &enforce.Reconciler{Store: store, Kernel: linux}
	reconcile := func() {
		t.Helper()
		if err := h.Gateway.Do(func() error { _, err := r.Reconcile(context.Background()); return err }); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
	}
	reconcile()

	st, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	gwPub := st.PrivateKey.PublicKey()
	addrOf := func(a string) netip.Addr { return netip.MustParsePrefix(a).Addr() }
	netlab.ConnectClient(t, h.Client("phone"), phone, gwPub, addrOf(gPhone.Grant.Addresses[0]))
	netlab.ConnectClient(t, h.Client("nas-viewer"), viewer, gwPub, addrOf(gViewer.Grant.Addresses[0]))

	t.Run("approved phone uses the home internet connection", func(t *testing.T) {
		netlab.ExpectReach(t, h.Client("phone"), netlab.ServerAddr, netlab.RouterWAN)
		netlab.ExpectBlocked(t, h.Client("phone"), netlab.LANHostAddr)
	})
	t.Run("LAN-only device reaches its host and nothing else", func(t *testing.T) {
		netlab.ExpectReach(t, h.Client("nas-viewer"), netlab.LANHostAddr, "")
		netlab.ExpectBlocked(t, h.Client("nas-viewer"), netlab.ServerAddr)
	})
	t.Run("revoked phone is cut off; the other device is unaffected", func(t *testing.T) {
		if _, err := Revoke(store, "phone"); err != nil {
			t.Fatal(err)
		}
		reconcile()
		netlab.ExpectBlocked(t, h.Client("phone"), netlab.ServerAddr)
		netlab.ExpectReach(t, h.Client("nas-viewer"), netlab.LANHostAddr, "")
	})
}
