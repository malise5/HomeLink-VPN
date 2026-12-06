package routing

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/malise5/HomeLink-VPN/packages/netengine"
)

// IDs are the routing identifiers HomeLink owns on a host.
type IDs struct {
	Table      int    // dedicated routing table
	PrefTunnel int    // ip rule: iif <tunnel> lookup Table
	PrefMark   int    // ip rule: fwmark Mark/Mask lookup Table
	Mark       uint32 // WireGuard socket fwmark
	Mask       uint32
}

// DefaultIDs avoid Tailscale (table 52, prefs 5210-5270, mark 0x80000/0xff0000),
// Docker/Kubernetes (marks in 0xffff) and the reserved tables 253-255.
var DefaultIDs = IDs{Table: 4777, PrefTunnel: 5100, PrefMark: 5101, Mark: 0x4c000000, Mask: 0xff000000}

// Rule is a host routing-policy rule, as read from the kernel.
type Rule struct {
	Priority int
	Table    int
	Mark     uint32
	Mask     uint32 // 0 when the rule has no fwmark match
	IifName  string
}

// Plan is the desired HomeLink routing state.
type Plan struct {
	IDs           IDs
	TunnelIface   string
	TunnelPrefix  netip.Prefix
	UplinkIface   string
	UplinkGateway netip.Addr
	// HomeLAN are the uplink's connected subnets, routed directly so LAN
	// grants work; the firewall decides who may use them.
	HomeLAN []netip.Prefix
}

// Validate checks the plan before anything touches the kernel.
func (p Plan) Validate() error {
	var errs []error
	if err := netengine.ValidateIfName(p.TunnelIface); err != nil {
		errs = append(errs, fmt.Errorf("tunnel interface: %w", err))
	}
	if err := netengine.ValidateIfName(p.UplinkIface); err != nil {
		errs = append(errs, fmt.Errorf("uplink interface: %w", err))
	}
	if !p.TunnelPrefix.IsValid() || !p.TunnelPrefix.Addr().Is4() || p.TunnelPrefix != p.TunnelPrefix.Masked() {
		errs = append(errs, fmt.Errorf("tunnel prefix %v must be a masked IPv4 prefix", p.TunnelPrefix))
	}
	if !p.UplinkGateway.IsValid() || !p.UplinkGateway.Is4() {
		errs = append(errs, fmt.Errorf("uplink gateway %v must be an IPv4 address", p.UplinkGateway))
	} else if !slices.ContainsFunc(p.HomeLAN, func(l netip.Prefix) bool { return l.Contains(p.UplinkGateway) }) {
		errs = append(errs, fmt.Errorf("uplink gateway %v is not inside a home LAN prefix", p.UplinkGateway))
	}
	if p.IDs.Table <= 0 || p.IDs.Table >= 253 && p.IDs.Table <= 255 {
		errs = append(errs, fmt.Errorf("routing table %d is reserved or invalid", p.IDs.Table))
	}
	if p.IDs.Mark == 0 || p.IDs.Mark&^p.IDs.Mask != 0 {
		errs = append(errs, fmt.Errorf("fwmark %#x must be non-zero and inside mask %#x", p.IDs.Mark, p.IDs.Mask))
	}
	return errors.Join(errs...)
}

// Conflicts returns human-readable conflicts between ids and the host's
// existing rules and in-use tables. Rules that HomeLink itself owns (an exact
// match of a planned rule) are not conflicts, so re-applying is safe.
func Conflicts(ids IDs, tunnelIface string, rules []Rule, tablesInUse []int) []string {
	own := func(r Rule) bool {
		return r.Table == ids.Table && (r.Priority == ids.PrefTunnel && r.IifName == tunnelIface ||
			r.Priority == ids.PrefMark && r.Mark == ids.Mark && r.Mask == ids.Mask)
	}
	var out []string
	ownTable := false
	for _, r := range rules {
		if own(r) {
			ownTable = true
			continue
		}
		if r.Priority == ids.PrefTunnel || r.Priority == ids.PrefMark {
			out = append(out, fmt.Sprintf("rule priority %d is already used (table %d)", r.Priority, r.Table))
		}
		if r.Table == ids.Table {
			out = append(out, fmt.Sprintf("routing table %d is referenced by another rule (priority %d)", ids.Table, r.Priority))
		}
		if r.Mask&ids.Mask != 0 {
			out = append(out, fmt.Sprintf("fwmark bits %#x overlap an existing rule (priority %d, mark %#x/%#x)", ids.Mask, r.Priority, r.Mark, r.Mask))
		}
	}
	if !ownTable && slices.Contains(tablesInUse, ids.Table) {
		out = append(out, fmt.Sprintf("routing table %d already contains routes", ids.Table))
	}
	return out
}
