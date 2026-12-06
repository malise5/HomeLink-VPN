package routing

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func addr(s string) netip.Addr  { return netip.MustParseAddr(s) }

func TestChooseTunnelPrefix(t *testing.T) {
	// Routes observed on the Arch gateway and Fedora workstation.
	observed := []netip.Prefix{
		pfx("0.0.0.0/0"), pfx("192.168.100.0/24"), pfx("172.17.0.0/16"), pfx("172.18.0.0/16"),
		pfx("172.19.0.0/16"), pfx("172.20.0.0/16"), pfx("172.21.0.0/16"), pfx("100.70.181.53/32"),
		pfx("172.16.10.0/24"), pfx("192.168.200.0/24"), pfx("127.0.0.0/8"),
	}
	got, err := ChooseTunnelPrefix(observed)
	if err != nil || got != DefaultTunnelPrefix {
		t.Fatalf("ChooseTunnelPrefix = %v, %v; want %v", got, err, DefaultTunnelPrefix)
	}

	got, err = ChooseTunnelPrefix([]netip.Prefix{pfx("10.77.0.0/16")})
	if err != nil || got != pfx("10.78.0.0/24") {
		t.Fatalf("with 10.77/16 used: %v, %v; want 10.78.0.0/24", got, err)
	}

	// A host route inside the default candidate must also be avoided.
	got, err = ChooseTunnelPrefix([]netip.Prefix{pfx("10.77.0.9/32")})
	if err != nil || got == DefaultTunnelPrefix {
		t.Fatalf("host route not avoided: %v, %v", got, err)
	}

	// IPv6 and default routes are ignored.
	got, err = ChooseTunnelPrefix([]netip.Prefix{pfx("::/0"), pfx("fd00::/8")})
	if err != nil || got != DefaultTunnelPrefix {
		t.Fatalf("ipv6 should be ignored: %v, %v", got, err)
	}

	if _, err := ChooseTunnelPrefix([]netip.Prefix{pfx("10.0.0.0/8")}); err != ErrNoFreePrefix {
		t.Fatalf("whole 10/8 used: err = %v, want ErrNoFreePrefix", err)
	}
}

func TestSelectUplink(t *testing.T) {
	// Fedora workstation: corporate OpenVPN owns the lowest-metric default.
	fedora := []RouteInfo{
		{Dst: pfx("0.0.0.0/0"), Gateway: addr("172.16.10.1"), Iface: "tun0", IfaceKind: "tuntap", Metric: 50},
		{Dst: pfx("0.0.0.0/0"), Gateway: addr("192.168.100.1"), Iface: "wlp0s20f3", IfaceKind: "device", Metric: 600},
		{Dst: pfx("192.168.100.0/24"), Iface: "wlp0s20f3", IfaceKind: "device", Metric: 600},
	}
	up, err := SelectUplink(fedora)
	if err != nil || up.Iface != "wlp0s20f3" || up.Gateway != addr("192.168.100.1") {
		t.Fatalf("fedora: %+v, %v", up, err)
	}

	both := append(slices.Clone(fedora), RouteInfo{Dst: pfx("0.0.0.0/0"), Gateway: addr("192.168.1.1"), Iface: "enp1s0", IfaceKind: "device", Metric: 100})
	if up, _ := SelectUplink(both); up.Iface != "enp1s0" {
		t.Fatalf("lowest-metric physical uplink should win, got %+v", up)
	}

	if lan, ok := HomeLAN(fedora, up); !ok || lan != pfx("192.168.100.0/24") {
		t.Fatalf("HomeLAN = %v, %v", lan, ok)
	}
	if _, ok := HomeLAN(fedora[:2], up); ok {
		t.Fatal("HomeLAN without a connected route should be false")
	}

	if _, err := SelectUplink(fedora[:1]); err != ErrNoUplink {
		t.Fatalf("only overlay default: err = %v, want ErrNoUplink", err)
	}
	gwless := []RouteInfo{{Dst: pfx("0.0.0.0/0"), Iface: "wlan0", IfaceKind: "device"}}
	if _, err := SelectUplink(gwless); err != ErrNoUplink {
		t.Fatalf("default without gateway: err = %v, want ErrNoUplink", err)
	}
}

func TestPlanValidate(t *testing.T) {
	ok := Plan{IDs: DefaultIDs, TunnelIface: "hl0", TunnelPrefix: pfx("10.77.0.0/24"),
		UplinkIface: "wlan0", UplinkGateway: addr("192.168.100.1"), HomeLAN: []netip.Prefix{pfx("192.168.100.0/24")}}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid plan: %v", err)
	}
	bad := map[string]func(*Plan){
		"iface":          func(p *Plan) { p.UplinkIface = "wlan0 x" },
		"gw outside lan": func(p *Plan) { p.UplinkGateway = addr("10.0.0.1") },
		"reserved table": func(p *Plan) { p.IDs.Table = 254 },
		"mark off mask":  func(p *Plan) { p.IDs.Mark = 0x1 },
		"unmasked":       func(p *Plan) { p.TunnelPrefix = pfx("10.77.0.1/24") },
	}
	for name, mutate := range bad {
		p := ok
		mutate(&p)
		if p.Validate() == nil {
			t.Errorf("%s: Validate = nil, want error", name)
		}
	}
}

func TestConflicts(t *testing.T) {
	// Rules observed on both hosts (Tailscale).
	tailscale := []Rule{
		{Priority: 0, Table: 255},
		{Priority: 5210, Table: 254, Mark: 0x80000, Mask: 0xff0000},
		{Priority: 5230, Table: 253, Mark: 0x80000, Mask: 0xff0000},
		{Priority: 5250, Mark: 0x80000, Mask: 0xff0000},
		{Priority: 5270, Table: 52},
		{Priority: 32766, Table: 254},
		{Priority: 32767, Table: 253},
	}
	if c := Conflicts(DefaultIDs, "hl0", tailscale, []int{52, 253, 254, 255}); len(c) != 0 {
		t.Fatalf("default IDs conflict with Tailscale: %v", c)
	}

	own := append(slices.Clone(tailscale),
		Rule{Priority: 5100, Table: 4777, IifName: "hl0"},
		Rule{Priority: 5101, Table: 4777, Mark: 0x4c000000, Mask: 0xff000000})
	if c := Conflicts(DefaultIDs, "hl0", own, []int{4777}); len(c) != 0 {
		t.Fatalf("own rules reported as conflicts: %v", c)
	}

	foreign := []Rule{{Priority: 5100, Table: 100}, {Priority: 6000, Table: 7, Mark: 0x1000000, Mask: 0x1000000}}
	c := Conflicts(DefaultIDs, "hl0", foreign, []int{4777})
	joined := strings.Join(c, "\n")
	for _, want := range []string{"priority 5100", "fwmark bits", "already contains routes"} {
		if !strings.Contains(joined, want) {
			t.Errorf("conflicts missing %q: %v", want, c)
		}
	}
}
