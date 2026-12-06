package routing

import (
	"errors"
	"net/netip"
	"slices"
)

// RouteInfo is a route as seen by uplink selection.
type RouteInfo struct {
	Dst       netip.Prefix // 0.0.0.0/0 for a default route
	Gateway   netip.Addr
	Iface     string
	IfaceKind string // netlink link type, e.g. "device", "veth", "tuntap"
	Metric    int
}

// Uplink is the interface and next hop HomeLink pins tunnel egress to.
type Uplink struct {
	Iface   string
	Gateway netip.Addr
	Metric  int
}

// ErrNoUplink means no suitable IPv4 default route exists.
var ErrNoUplink = errors.New("no IPv4 default route via a physical uplink")

// overlayKinds are link types that are never the home uplink: other VPNs
// (OpenVPN/Tailscale use tuntap), WireGuard, tunnels and dummies. A default
// route through one of these (e.g. a corporate VPN) must not capture HomeLink
// traffic.
var overlayKinds = []string{"tuntap", "tun", "wireguard", "dummy", "ipip", "gre", "gretap", "sit", "ip6tnl", "vti", "vti6", "xfrm", "geneve", "vxlan"}

// SelectUplink picks the lowest-metric IPv4 default route with a gateway whose
// interface is not an overlay. Ties are broken by interface name so the
// result is deterministic.
func SelectUplink(routes []RouteInfo) (Uplink, error) {
	var cands []RouteInfo
	for _, r := range routes {
		if r.Dst.Bits() != 0 || !r.Dst.Addr().Is4() || !r.Gateway.Is4() || r.Iface == "" {
			continue
		}
		if slices.Contains(overlayKinds, r.IfaceKind) {
			continue
		}
		cands = append(cands, r)
	}
	if len(cands) == 0 {
		return Uplink{}, ErrNoUplink
	}
	best := slices.MinFunc(cands, func(a, b RouteInfo) int {
		if a.Metric != b.Metric {
			return a.Metric - b.Metric
		}
		if a.Iface < b.Iface {
			return -1
		}
		if a.Iface > b.Iface {
			return 1
		}
		return 0
	})
	return Uplink{Iface: best.Iface, Gateway: best.Gateway, Metric: best.Metric}, nil
}

// HomeLAN returns the uplink's directly connected IPv4 subnet that contains
// the uplink gateway, i.e. the home LAN, or false if none is found.
func HomeLAN(routes []RouteInfo, up Uplink) (netip.Prefix, bool) {
	for _, r := range routes {
		if r.Iface == up.Iface && r.Dst.Bits() > 0 && r.Dst.Addr().Is4() && !r.Gateway.IsValid() && r.Dst.Contains(up.Gateway) {
			return r.Dst.Masked(), true
		}
	}
	return netip.Prefix{}, false
}
