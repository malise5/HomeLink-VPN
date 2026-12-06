// Package routing implements HomeLink's policy routing ("uplink pinning"):
// traffic from the tunnel, and the gateway's own WireGuard packets, use a
// dedicated routing table pointing at the home uplink. The main routing table
// and its default route are never modified.
package routing

import (
	"errors"
	"net/netip"
)

// DefaultTunnelPrefix is the first candidate for the tunnel subnet.
var DefaultTunnelPrefix = netip.MustParsePrefix("10.77.0.0/24")

// ErrNoFreePrefix means every candidate /24 overlaps something on the host.
var ErrNoFreePrefix = errors.New("no free /24 in 10.0.0.0/8 for the tunnel")

// ChooseTunnelPrefix returns the first /24 in 10.0.0.0/8 that overlaps none of
// used (addresses and routes present on the host). Candidates are tried in a
// fixed order starting at DefaultTunnelPrefix and avoiding the heavily used
// 10.0.x.x range until last. Default routes in used are ignored.
func ChooseTunnelPrefix(used []netip.Prefix) (netip.Prefix, error) {
	relevant := make([]netip.Prefix, 0, len(used))
	for _, u := range used {
		if u.IsValid() && u.Addr().Is4() && u.Bits() > 0 {
			relevant = append(relevant, u.Masked())
		}
	}
	free := func(p netip.Prefix) bool {
		for _, u := range relevant {
			if p.Overlaps(u) {
				return false
			}
		}
		return true
	}
	// Second octet order: 77..255, then 1..76, then 0.
	for third := 0; third < 256; third++ {
		for i := 0; i < 256; i++ {
			second := (77 + i) % 256
			if second == 0 {
				continue
			}
			p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(second), byte(third), 0}), 24)
			if free(p) {
				return p, nil
			}
		}
	}
	for third := 0; third < 256; third++ {
		p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(third), 0}), 24)
		if free(p) {
			return p, nil
		}
	}
	return netip.Prefix{}, ErrNoFreePrefix
}
