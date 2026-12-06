//go:build linux

package routing

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Apply makes the kernel match p: the two HomeLink rules exist and the
// HomeLink table holds exactly the planned routes. It is idempotent and never
// touches the main table or any other rule.
func Apply(p Plan) error {
	if err := p.Validate(); err != nil {
		return fmt.Errorf("invalid routing plan: %w", err)
	}
	tun, err := netlink.LinkByName(p.TunnelIface)
	if err != nil {
		return fmt.Errorf("tunnel interface %s: %w", p.TunnelIface, err)
	}
	up, err := netlink.LinkByName(p.UplinkIface)
	if err != nil {
		return fmt.Errorf("uplink interface %s: %w", p.UplinkIface, err)
	}

	want := []netlink.Route{
		{Table: p.IDs.Table, LinkIndex: up.Attrs().Index, Dst: ipNet(netip.MustParsePrefix("0.0.0.0/0")), Gw: p.UplinkGateway.AsSlice()},
		{Table: p.IDs.Table, LinkIndex: tun.Attrs().Index, Dst: ipNet(p.TunnelPrefix), Scope: netlink.SCOPE_LINK},
	}
	for _, lan := range p.HomeLAN {
		want = append(want, netlink.Route{Table: p.IDs.Table, LinkIndex: up.Attrs().Index, Dst: ipNet(lan), Scope: netlink.SCOPE_LINK})
	}
	for i := range want {
		if err := netlink.RouteReplace(&want[i]); err != nil {
			return fmt.Errorf("route %v in table %d: %w", want[i].Dst, p.IDs.Table, err)
		}
	}
	if err := pruneTable(p.IDs.Table, want); err != nil {
		return err
	}

	existing, err := netlink.RuleList(netlink.FAMILY_V4)
	if err != nil {
		return fmt.Errorf("list rules: %w", err)
	}
	for _, r := range planRules(p) {
		if slices.ContainsFunc(existing, func(e netlink.Rule) bool { return sameRule(e, r) }) {
			continue
		}
		if err := netlink.RuleAdd(r); err != nil {
			return fmt.Errorf("add rule priority %d: %w", r.Priority, err)
		}
	}
	return nil
}

// Remove deletes HomeLink's rules and flushes its table. Rules are matched by
// priority and table, so foreign rules are never removed.
func Remove(ids IDs) error {
	existing, err := netlink.RuleList(netlink.FAMILY_V4)
	if err != nil {
		return fmt.Errorf("list rules: %w", err)
	}
	for _, e := range existing {
		if e.Table == ids.Table && (e.Priority == ids.PrefTunnel || e.Priority == ids.PrefMark) {
			if err := netlink.RuleDel(&e); err != nil {
				return fmt.Errorf("delete rule priority %d: %w", e.Priority, err)
			}
		}
	}
	return pruneTable(ids.Table, nil)
}

func planRules(p Plan) []*netlink.Rule {
	iif := netlink.NewRule()
	iif.Family = unix.AF_INET
	iif.Priority = p.IDs.PrefTunnel
	iif.Table = p.IDs.Table
	iif.IifName = p.TunnelIface

	mark := netlink.NewRule()
	mark.Family = unix.AF_INET
	mark.Priority = p.IDs.PrefMark
	mark.Table = p.IDs.Table
	mark.Mark = p.IDs.Mark
	mask := p.IDs.Mask
	mark.Mask = &mask
	return []*netlink.Rule{iif, mark}
}

func sameRule(e netlink.Rule, r *netlink.Rule) bool {
	if e.Priority != r.Priority || e.Table != r.Table || e.IifName != r.IifName || e.Mark != r.Mark {
		return false
	}
	return maskOf(e) == maskOf(*r)
}

func maskOf(r netlink.Rule) uint32 {
	if r.Mask == nil {
		return 0
	}
	return *r.Mask
}

// pruneTable deletes routes in table that are not in keep.
func pruneTable(table int, keep []netlink.Route) error {
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return fmt.Errorf("list table %d: %w", table, err)
	}
	for _, r := range routes {
		if slices.ContainsFunc(keep, func(k netlink.Route) bool {
			return k.LinkIndex == r.LinkIndex && prefixOf(k.Dst) == prefixOf(r.Dst)
		}) {
			continue
		}
		if err := netlink.RouteDel(&r); err != nil && !errors.Is(err, unix.ESRCH) {
			return fmt.Errorf("delete route %v from table %d: %w", r.Dst, table, err)
		}
	}
	return nil
}

// HostRules returns the kernel's IPv4 policy rules.
func HostRules() ([]Rule, error) {
	rules, err := netlink.RuleList(netlink.FAMILY_V4)
	if err != nil {
		return nil, err
	}
	out := make([]Rule, 0, len(rules))
	for _, r := range rules {
		out = append(out, Rule{Priority: r.Priority, Table: r.Table, Mark: r.Mark, Mask: maskOf(r), IifName: r.IifName})
	}
	return out, nil
}

// allRoutes returns IPv4 routes from every table.
func allRoutes() ([]netlink.Route, error) {
	return netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: unix.RT_TABLE_UNSPEC}, netlink.RT_FILTER_TABLE)
}

// MainRoutes returns the main table's IPv4 routes with interface kinds, for
// uplink selection.
func MainRoutes() ([]RouteInfo, error) {
	routes, err := allRoutes()
	if err != nil {
		return nil, err
	}
	links, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
	byIndex := make(map[int]netlink.Link, len(links))
	for _, l := range links {
		byIndex[l.Attrs().Index] = l
	}
	var out []RouteInfo
	for _, r := range routes {
		if r.Table != unix.RT_TABLE_MAIN {
			continue
		}
		info := RouteInfo{Dst: prefixOf(r.Dst), Metric: r.Priority}
		if gw, ok := netip.AddrFromSlice(r.Gw); ok {
			info.Gateway = gw.Unmap()
		}
		if l, ok := byIndex[r.LinkIndex]; ok {
			info.Iface = l.Attrs().Name
			info.IfaceKind = l.Type()
		}
		out = append(out, info)
	}
	return out, nil
}

// TablesInUse returns the IDs of routing tables that contain IPv4 routes.
func TablesInUse() ([]int, error) {
	routes, err := allRoutes()
	if err != nil {
		return nil, err
	}
	var tables []int
	for _, r := range routes {
		if !slices.Contains(tables, r.Table) {
			tables = append(tables, r.Table)
		}
	}
	slices.Sort(tables)
	return tables, nil
}

// HostPrefixes returns every IPv4 prefix used by routes (in any table) and
// addresses, for tunnel-prefix overlap checks.
func HostPrefixes() ([]netip.Prefix, error) {
	routes, err := allRoutes()
	if err != nil {
		return nil, err
	}
	addrs, err := netlink.AddrList(nil, netlink.FAMILY_V4)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Prefix, 0, len(routes)+len(addrs))
	for _, r := range routes {
		out = append(out, prefixOf(r.Dst))
	}
	for _, a := range addrs {
		out = append(out, prefixOf(a.IPNet))
	}
	return out, nil
}

func ipNet(p netip.Prefix) *net.IPNet {
	bits := 32
	if p.Addr().Is6() {
		bits = 128
	}
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), bits)}
}

// prefixOf converts a netlink destination; nil means the default route.
func prefixOf(n *net.IPNet) netip.Prefix {
	if n == nil {
		return netip.MustParsePrefix("0.0.0.0/0")
	}
	a, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}
	}
	ones, _ := n.Mask.Size()
	return netip.PrefixFrom(a.Unmap(), ones)
}
