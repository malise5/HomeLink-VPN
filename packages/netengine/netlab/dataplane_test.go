//go:build linux && netlab

package netlab

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/malise5/HomeLink-VPN/packages/netengine/firewall"
	"github.com/malise5/HomeLink-VPN/packages/netengine/routing"
	"github.com/malise5/HomeLink-VPN/packages/netengine/wireguard"
)

var (
	tunnel   = netip.MustParsePrefix("10.77.0.0/24")
	gwTunnel = netip.MustParseAddr("10.77.0.1")
)

func host(ip string) netip.Prefix { return netip.PrefixFrom(netip.MustParseAddr(ip), 32) }

// applyGateway converges the gateway on the given peers using the engine
// primitives directly (the gateway-agent reconciler is tested separately).
func applyGateway(t *testing.T, h *Home, gwKey wgtypes.Key, wgPeers []wireguard.Peer, fwPeers []firewall.Peer) {
	t.Helper()
	script, err := firewall.Render(firewall.Policy{
		TunnelIface: "hl0", UplinkIface: UplinkIface,
		TunnelV4: tunnel, GatewayV4: gwTunnel,
		HomeLAN: []netip.Prefix{HomeLANPrefix}, Router: RouterLAN,
		ListenPort: WGPort, Mark: routing.DefaultIDs.Mark, MarkMask: routing.DefaultIDs.Mask,
		Peers: fwPeers,
	})
	if err != nil {
		t.Fatal(err)
	}
	err = h.Gateway.Do(func() error {
		if err := firewall.NewNft().Apply(context.Background(), script); err != nil {
			return err
		}
		if err := wireguard.Ensure(wireguard.Config{
			Name: "hl0", MTU: 1420, PrivateKey: gwKey, ListenPort: WGPort,
			FirewallMark: routing.DefaultIDs.Mark,
			Addresses:    []netip.Prefix{netip.PrefixFrom(gwTunnel, tunnel.Bits())},
			Peers:        wgPeers,
		}); err != nil {
			return err
		}
		return routing.Apply(routing.Plan{
			IDs: routing.DefaultIDs, TunnelIface: "hl0", TunnelPrefix: tunnel,
			UplinkIface: UplinkIface, UplinkGateway: RouterLAN, HomeLAN: []netip.Prefix{HomeLANPrefix},
		})
	})
	if err != nil {
		t.Fatalf("apply gateway: %v", err)
	}
}

func TestDataPlane(t *testing.T) {
	h := NewHome(t, "clientA", "clientB", "clientC")
	a, b, c := h.Client("clientA"), h.Client("clientB"), h.Client("clientC")
	gwKey, aKey, bKey, cKey := Key(t), Key(t), Key(t), Key(t)

	// Sanity: the server is reachable directly, so later failures are real.
	ExpectReach(t, a, ServerAddr, ClientSource(0))

	// A foreign nftables table and rule must survive everything HomeLink does.
	if _, err := h.Gateway.Exec([]byte("table inet foreign { chain c { type filter hook forward priority 0; policy accept; counter; }; }"), "nft", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	h.Gateway.Run(t, "ip", "rule", "add", "pref", "6000", "from", "198.18.0.0/15", "lookup", "100")

	peerA := wireguard.Peer{PublicKey: aKey.PublicKey(), AllowedIPs: []netip.Prefix{host("10.77.0.2")}}
	peerB := wireguard.Peer{PublicKey: bKey.PublicKey(), AllowedIPs: []netip.Prefix{host("10.77.0.3")}}
	fwA := firewall.Peer{TunnelV4: netip.MustParseAddr("10.77.0.2"), Internet: true}
	fwB := firewall.Peer{TunnelV4: netip.MustParseAddr("10.77.0.3"), LAN: []netip.Prefix{host("192.168.100.20")}}
	applyGateway(t, h, gwKey, []wireguard.Peer{peerA, peerB}, []firewall.Peer{fwA, fwB})
	// Idempotency: converging twice must succeed and change nothing.
	applyGateway(t, h, gwKey, []wireguard.Peer{peerA, peerB}, []firewall.Peer{fwA, fwB})

	ConnectClient(t, a, aKey, gwKey.PublicKey(), netip.MustParseAddr("10.77.0.2"))
	ConnectClient(t, b, bKey, gwKey.PublicKey(), netip.MustParseAddr("10.77.0.3"))
	ConnectClient(t, c, cKey, gwKey.PublicKey(), netip.MustParseAddr("10.77.0.4")) // not authorized

	h.Gateway.Echo(t, "10.77.0.1:22")
	h.Gateway.Echo(t, GatewayLAN+":22")
	b.Echo(t, "10.77.0.3:80")

	t.Run("internet grant egresses via home IP despite competing default route", func(t *testing.T) {
		ExpectReach(t, a, ServerAddr, RouterWAN)
	})
	t.Run("internet grant cannot reach LAN", func(t *testing.T) { ExpectBlocked(t, a, LANHostAddr) })
	t.Run("router admin is blocked", func(t *testing.T) {
		ExpectBlocked(t, a, RouterAdmin)
		ExpectBlocked(t, b, RouterAdmin)
	})
	t.Run("gateway services are blocked", func(t *testing.T) {
		ExpectBlocked(t, a, "10.77.0.1:22")
		ExpectBlocked(t, a, GatewayLAN+":22")
	})
	t.Run("clients are isolated", func(t *testing.T) { ExpectBlocked(t, a, "10.77.0.3:80") })
	t.Run("LAN grant reaches only granted host", func(t *testing.T) { ExpectReach(t, b, LANHostAddr, GatewayLAN) })
	t.Run("LAN-only grant has no internet", func(t *testing.T) { ExpectBlocked(t, b, ServerAddr) })
	t.Run("unknown device is rejected", func(t *testing.T) {
		ExpectBlocked(t, c, ServerAddr)
		var stats []wireguard.PeerStats
		if err := h.Gateway.Do(func() error {
			var err error
			stats, err = wireguard.Stats("hl0")
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for _, s := range stats {
			if s.PublicKey == cKey.PublicKey() {
				t.Error("unknown key appeared as a gateway peer")
			}
		}
	})
	t.Run("revocation is immediate and does not disturb other peers", func(t *testing.T) {
		applyGateway(t, h, gwKey, []wireguard.Peer{peerB}, []firewall.Peer{fwB})
		ExpectBlocked(t, a, ServerAddr)
		ExpectReach(t, b, LANHostAddr, GatewayLAN)
	})
	t.Run("teardown removes only HomeLink state", func(t *testing.T) {
		err := h.Gateway.Do(func() error {
			if err := firewall.NewNft().Remove(context.Background()); err != nil {
				return err
			}
			if err := routing.Remove(routing.DefaultIDs); err != nil {
				return err
			}
			return wireguard.Remove("hl0")
		})
		if err != nil {
			t.Fatal(err)
		}
		AssertNoHomeLinkState(t, h)
	})
}

// AssertNoHomeLinkState checks that only HomeLink artefacts are gone and the
// foreign table/rule and main routes added by the test are intact.
func AssertNoHomeLinkState(t *testing.T, h *Home) {
	t.Helper()
	tables := h.Gateway.Run(t, "nft", "list", "tables")
	if strings.Contains(tables, "homelink") {
		t.Errorf("homelink table still present:\n%s", tables)
	}
	MustContain(t, "nft tables", tables, "table inet foreign")
	rules := h.Gateway.Run(t, "ip", "rule")
	if strings.Contains(rules, "4777") {
		t.Errorf("HomeLink rules still present:\n%s", rules)
	}
	MustContain(t, "ip rules", rules, "198.18.0.0/15")
	if out := h.Gateway.Run(t, "ip", "route", "show", "table", "4777"); strings.TrimSpace(out) != "" {
		t.Errorf("table 4777 not empty:\n%s", out)
	}
	if _, err := h.Gateway.Exec(nil, "ip", "link", "show", "hl0"); err == nil {
		t.Error("hl0 still exists")
	}
	MustContain(t, "main routes", h.Gateway.Run(t, "ip", "route"),
		"default dev corp0 scope link metric 50", "default via 192.168.100.1 dev uplink0 metric 600")
}
