// Package firewall renders and applies HomeLink's single nftables table,
// "inet homelink". HomeLink never touches other tables: this table restricts
// traffic on the tunnel interface, and a host frontend adapter (ufw,
// firewalld) separately permits it through the host's primary firewall.
package firewall

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/malise5/HomeLink-VPN/packages/netengine"
)

// Peer is the firewall view of one authorized device grant.
type Peer struct {
	// TunnelV4 is the peer's single IPv4 tunnel address.
	TunnelV4 netip.Addr
	// Internet permits full-tunnel internet egress through the uplink.
	Internet bool
	// LAN lists home-LAN destinations this peer may reach. Each prefix must
	// lie inside Policy.HomeLAN.
	LAN []netip.Prefix
}

// Policy is the complete desired state of the HomeLink table.
type Policy struct {
	TunnelIface string
	UplinkIface string
	// TunnelV4 is the tunnel subnet, e.g. 10.77.0.0/24.
	TunnelV4 netip.Prefix
	// GatewayV4 is the gateway's own address inside TunnelV4.
	GatewayV4 netip.Addr
	// TunnelV6 and GatewayV6 are optional (ULA). IPv6 egress is never
	// forwarded in this version.
	TunnelV6  netip.Prefix
	GatewayV6 netip.Addr
	// HomeLAN are the uplink's connected IPv4 subnets that LAN grants may
	// target.
	HomeLAN []netip.Prefix
	// Router is the home router's LAN address. It is always blocked from the
	// tunnel (router administration must be unreachable).
	Router netip.Addr
	// ListenPort is the WireGuard UDP port and Mark/MarkMask the routing
	// fwmark. Inbound WireGuard packets on the uplink are marked so that,
	// with src_valid_mark enabled, strict reverse-path filtering validates
	// them against the HomeLink routing table instead of a competing default
	// route (e.g. another VPN). Bits outside MarkMask are preserved.
	ListenPort uint16
	Mark       uint32
	MarkMask   uint32
	Peers      []Peer
}

// rfc1918 are the only ranges a LAN grant may target.
var rfc1918 = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
}

// Validate checks internal consistency. It is called by Render; a Policy that
// fails validation is never turned into rules.
func (p Policy) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if err := netengine.ValidateIfName(p.TunnelIface); err != nil {
		add("tunnel interface: %w", err)
	}
	if err := netengine.ValidateIfName(p.UplinkIface); err != nil {
		add("uplink interface: %w", err)
	}
	if p.TunnelIface == p.UplinkIface {
		add("tunnel and uplink interface must differ")
	}

	if !p.TunnelV4.IsValid() || !p.TunnelV4.Addr().Is4() || p.TunnelV4 != p.TunnelV4.Masked() {
		add("tunnel IPv4 prefix %v must be a masked IPv4 prefix", p.TunnelV4)
	} else {
		if p.TunnelV4.Bits() < 16 || p.TunnelV4.Bits() > 29 {
			add("tunnel IPv4 prefix %v must be between /16 and /29", p.TunnelV4)
		}
		if !inPrefixes(p.TunnelV4.Addr(), rfc1918) {
			add("tunnel IPv4 prefix %v must be private (RFC 1918)", p.TunnelV4)
		}
		if !isHostAddr(p.TunnelV4, p.GatewayV4) {
			add("gateway address %v must be a host address inside %v", p.GatewayV4, p.TunnelV4)
		}
	}

	if p.TunnelV6.IsValid() || p.GatewayV6.IsValid() {
		ula := netip.MustParsePrefix("fc00::/7")
		if !p.TunnelV6.IsValid() || !p.TunnelV6.Addr().Is6() || p.TunnelV6 != p.TunnelV6.Masked() || !ula.Contains(p.TunnelV6.Addr()) {
			add("tunnel IPv6 prefix %v must be a masked ULA prefix", p.TunnelV6)
		} else if !p.GatewayV6.IsValid() || !p.TunnelV6.Contains(p.GatewayV6) || p.GatewayV6 == p.TunnelV6.Addr() {
			add("gateway IPv6 address %v must be a host address inside %v", p.GatewayV6, p.TunnelV6)
		}
	}

	for _, lan := range p.HomeLAN {
		if !lan.IsValid() || !lan.Addr().Is4() || lan != lan.Masked() || !inPrefixes(lan.Addr(), rfc1918) {
			add("home LAN prefix %v must be a masked private IPv4 prefix", lan)
			continue
		}
		if p.TunnelV4.IsValid() && lan.Overlaps(p.TunnelV4) {
			add("home LAN prefix %v overlaps tunnel prefix %v", lan, p.TunnelV4)
		}
	}
	if !p.Router.IsValid() || !p.Router.Is4() {
		add("router address %v must be an IPv4 address", p.Router)
	} else if !inPrefixes(p.Router, p.HomeLAN) {
		add("router address %v must be inside a home LAN prefix", p.Router)
	}

	if p.ListenPort == 0 {
		add("listen port must be set")
	}
	if p.Mark == 0 || p.Mark&^p.MarkMask != 0 {
		add("fwmark %#x must be non-zero and inside mask %#x", p.Mark, p.MarkMask)
	}

	seen := make(map[netip.Addr]bool, len(p.Peers))
	for i, peer := range p.Peers {
		a := peer.TunnelV4
		switch {
		case !a.IsValid() || !a.Is4():
			add("peer %d: tunnel address %v must be IPv4", i, a)
			continue
		case !isHostAddr(p.TunnelV4, a):
			add("peer %d: tunnel address %v must be a host address inside %v", i, a, p.TunnelV4)
		case a == p.GatewayV4:
			add("peer %d: tunnel address %v is the gateway address", i, a)
		case seen[a]:
			add("peer %d: duplicate tunnel address %v", i, a)
		}
		seen[a] = true
		for _, lan := range peer.LAN {
			if !lan.IsValid() || !lan.Addr().Is4() || lan != lan.Masked() {
				add("peer %v: LAN grant %v must be a masked IPv4 prefix", a, lan)
				continue
			}
			if !containedIn(lan, p.HomeLAN) {
				add("peer %v: LAN grant %v is outside the home LAN", a, lan)
			}
			if p.Router.IsValid() && lan.Contains(p.Router) {
				add("peer %v: LAN grant %v includes the router %v, which is always blocked", a, lan, p.Router)
			}
		}
	}
	return errors.Join(errs...)
}

func inPrefixes(a netip.Addr, ps []netip.Prefix) bool {
	return slices.ContainsFunc(ps, func(p netip.Prefix) bool { return p.Contains(a) })
}

// containedIn reports whether inner lies entirely within one of outer.
func containedIn(inner netip.Prefix, outer []netip.Prefix) bool {
	return slices.ContainsFunc(outer, func(o netip.Prefix) bool {
		return o.Bits() <= inner.Bits() && o.Contains(inner.Addr())
	})
}

// isHostAddr reports whether a is inside p and is neither its network nor its
// broadcast address.
func isHostAddr(p netip.Prefix, a netip.Addr) bool {
	if !a.IsValid() || !p.Contains(a) || a == p.Addr() {
		return false
	}
	return a != lastAddr(p)
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	hostBits := 32 - p.Bits()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v |= (1 << hostBits) - 1
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}
