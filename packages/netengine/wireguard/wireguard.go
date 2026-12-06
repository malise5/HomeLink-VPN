//go:build linux

// Package wireguard manages HomeLink's kernel WireGuard interface through
// netlink (link and addresses) and the WireGuard generic-netlink API (keys and
// peers). It never shells out and never logs key material.
package wireguard

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/vishvananda/netlink"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/malise5/HomeLink-VPN/packages/netengine"
)

// Peer is an authorized remote device.
type Peer struct {
	PublicKey wgtypes.Key
	// AllowedIPs must be exactly the peer's own tunnel addresses (/32, /128)
	// on the gateway, which is what pins each peer to its address.
	AllowedIPs []netip.Prefix
	// Endpoint is optional; gateways learn client endpoints from handshakes.
	Endpoint netip.AddrPort
	// Keepalive is optional (0 disables).
	Keepalive time.Duration
}

// Config is the complete desired state of one WireGuard interface.
type Config struct {
	Name         string
	MTU          int
	PrivateKey   wgtypes.Key
	ListenPort   int // 0 lets the kernel choose (clients)
	FirewallMark uint32
	Addresses    []netip.Prefix
	Peers        []Peer
}

// LogValue implements slog.LogValuer so a Config can be logged without ever
// exposing the private key.
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("name", c.Name),
		slog.String("public_key", c.PrivateKey.PublicKey().String()),
		slog.Int("listen_port", c.ListenPort),
		slog.Int("peers", len(c.Peers)),
	)
}

// String also redacts, in case a Config reaches fmt.
func (c Config) String() string {
	return fmt.Sprintf("wireguard.Config{name=%s public_key=%s peers=%d}", c.Name, c.PrivateKey.PublicKey(), len(c.Peers))
}

// Validate checks the config before touching the kernel.
func (c Config) Validate() error {
	var errs []error
	if err := netengine.ValidateIfName(c.Name); err != nil {
		errs = append(errs, err)
	}
	if c.MTU != 0 && (c.MTU < 1280 || c.MTU > 1500) {
		errs = append(errs, fmt.Errorf("MTU %d outside 1280-1500", c.MTU))
	}
	if c.ListenPort < 0 || c.ListenPort > 65535 {
		errs = append(errs, fmt.Errorf("listen port %d out of range", c.ListenPort))
	}
	if c.PrivateKey == (wgtypes.Key{}) {
		errs = append(errs, errors.New("private key is empty"))
	}
	seenKeys := map[wgtypes.Key]bool{}
	seenIPs := map[netip.Prefix]bool{}
	for i, p := range c.Peers {
		if p.PublicKey == (wgtypes.Key{}) {
			errs = append(errs, fmt.Errorf("peer %d: empty public key", i))
		}
		if p.PublicKey == c.PrivateKey.PublicKey() {
			errs = append(errs, fmt.Errorf("peer %d: public key is the interface's own key", i))
		}
		if seenKeys[p.PublicKey] {
			errs = append(errs, fmt.Errorf("peer %d: duplicate public key", i))
		}
		seenKeys[p.PublicKey] = true
		for _, ip := range p.AllowedIPs {
			if !ip.IsValid() || ip != ip.Masked() {
				errs = append(errs, fmt.Errorf("peer %d: allowed IP %v must be a masked prefix", i, ip))
				continue
			}
			if seenIPs[ip] {
				errs = append(errs, fmt.Errorf("peer %d: allowed IP %v assigned to more than one peer", i, ip))
			}
			seenIPs[ip] = true
		}
	}
	return errors.Join(errs...)
}

// Ensure creates or updates the interface so it matches cfg exactly: peers
// not in cfg are removed and addresses not in cfg are deleted. It refuses to
// modify an existing link that is not a WireGuard device.
func Ensure(cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("invalid wireguard config: %w", err)
	}

	link, err := netlink.LinkByName(cfg.Name)
	var notFound netlink.LinkNotFoundError
	switch {
	case errors.As(err, &notFound):
		attrs := netlink.NewLinkAttrs()
		attrs.Name = cfg.Name
		if err := netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: attrs}); err != nil {
			return fmt.Errorf("create %s: %w", cfg.Name, err)
		}
		if link, err = netlink.LinkByName(cfg.Name); err != nil {
			return fmt.Errorf("look up %s after create: %w", cfg.Name, err)
		}
	case err != nil:
		return fmt.Errorf("look up %s: %w", cfg.Name, err)
	case link.Type() != "wireguard":
		return fmt.Errorf("refusing to manage %s: existing link is type %q, not wireguard", cfg.Name, link.Type())
	}

	if cfg.MTU != 0 && link.Attrs().MTU != cfg.MTU {
		if err := netlink.LinkSetMTU(link, cfg.MTU); err != nil {
			return fmt.Errorf("set MTU on %s: %w", cfg.Name, err)
		}
	}
	if err := syncAddresses(link, cfg.Addresses); err != nil {
		return err
	}
	if err := configureDevice(cfg); err != nil {
		return err
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("bring up %s: %w", cfg.Name, err)
	}
	return nil
}

func configureDevice(cfg Config) error {
	client, err := wgctrl.New()
	if err != nil {
		return fmt.Errorf("open wireguard control: %w", err)
	}
	defer client.Close()

	current, err := client.Device(cfg.Name)
	if err != nil {
		return fmt.Errorf("read %s: %w", cfg.Name, err)
	}
	wc := peerDiff(current.Peers, cfg.Peers)

	// Re-sending identical values is a kernel no-op, but setting the fwmark
	// clears every peer's cached source address, so only send what changed.
	if current.PrivateKey != cfg.PrivateKey {
		key := cfg.PrivateKey
		wc.PrivateKey = &key
	}
	if mark := int(cfg.FirewallMark); current.FirewallMark != mark {
		wc.FirewallMark = &mark
	}
	if cfg.ListenPort != 0 && current.ListenPort != cfg.ListenPort {
		port := cfg.ListenPort
		wc.ListenPort = &port
	}
	if err := client.ConfigureDevice(cfg.Name, wc); err != nil {
		return fmt.Errorf("configure %s: %w", cfg.Name, err)
	}
	return nil
}

// peerDiff returns a configuration that removes peers absent from want and
// adds or updates the rest in place. It deliberately never uses ReplacePeers:
// replacing re-creates every peer and discards its live session, which would
// disconnect all devices whenever any single grant changes.
func peerDiff(have []wgtypes.Peer, want []Peer) wgtypes.Config {
	wanted := make(map[wgtypes.Key]bool, len(want))
	for _, p := range want {
		wanted[p.PublicKey] = true
	}
	var peers []wgtypes.PeerConfig
	for _, p := range have {
		if !wanted[p.PublicKey] {
			peers = append(peers, wgtypes.PeerConfig{PublicKey: p.PublicKey, Remove: true})
		}
	}
	for _, p := range want {
		pc := wgtypes.PeerConfig{
			PublicKey:         p.PublicKey,
			ReplaceAllowedIPs: true,
			AllowedIPs:        make([]net.IPNet, 0, len(p.AllowedIPs)),
		}
		for _, ip := range p.AllowedIPs {
			pc.AllowedIPs = append(pc.AllowedIPs, toIPNet(ip))
		}
		if p.Endpoint.IsValid() {
			pc.Endpoint = net.UDPAddrFromAddrPort(p.Endpoint)
		}
		if p.Keepalive > 0 {
			ka := p.Keepalive
			pc.PersistentKeepaliveInterval = &ka
		}
		peers = append(peers, pc)
	}
	return wgtypes.Config{Peers: peers}
}

func syncAddresses(link netlink.Link, want []netip.Prefix) error {
	have, err := netlink.AddrList(link, netlink.FAMILY_ALL)
	if err != nil {
		return fmt.Errorf("list addresses on %s: %w", link.Attrs().Name, err)
	}
	for _, a := range have {
		p, ok := fromIPNet(a.IPNet)
		if ok && slices.Contains(want, p) {
			continue
		}
		if err := netlink.AddrDel(link, &a); err != nil {
			return fmt.Errorf("remove address %v from %s: %w", a.IPNet, link.Attrs().Name, err)
		}
	}
	for _, p := range want {
		ipn := toIPNet(p)
		if err := netlink.AddrReplace(link, &netlink.Addr{IPNet: &ipn}); err != nil {
			return fmt.Errorf("add address %v to %s: %w", p, link.Attrs().Name, err)
		}
	}
	return nil
}

// Remove deletes the interface if it exists and is a WireGuard device.
func Remove(name string) error {
	if err := netengine.ValidateIfName(name); err != nil {
		return err
	}
	link, err := netlink.LinkByName(name)
	var notFound netlink.LinkNotFoundError
	if errors.As(err, &notFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("look up %s: %w", name, err)
	}
	if link.Type() != "wireguard" {
		return fmt.Errorf("refusing to delete %s: type %q is not wireguard", name, link.Type())
	}
	return netlink.LinkDel(link)
}

// PeerStats is the observed state of one peer.
type PeerStats struct {
	PublicKey     wgtypes.Key
	Endpoint      netip.AddrPort
	LastHandshake time.Time
	RxBytes       int64
	TxBytes       int64
}

// Stats returns per-peer counters for the interface.
func Stats(name string) ([]PeerStats, error) {
	client, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("open wireguard control: %w", err)
	}
	defer client.Close()
	dev, err := client.Device(name)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	out := make([]PeerStats, 0, len(dev.Peers))
	for _, p := range dev.Peers {
		s := PeerStats{PublicKey: p.PublicKey, LastHandshake: p.LastHandshakeTime, RxBytes: p.ReceiveBytes, TxBytes: p.TransmitBytes}
		if p.Endpoint != nil {
			s.Endpoint = p.Endpoint.AddrPort()
		}
		out = append(out, s)
	}
	return out, nil
}

func toIPNet(p netip.Prefix) net.IPNet {
	bits := 32
	if p.Addr().Is6() {
		bits = 128
	}
	return net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), bits)}
}

func fromIPNet(n *net.IPNet) (netip.Prefix, bool) {
	if n == nil {
		return netip.Prefix{}, false
	}
	a, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	ones, _ := n.Mask.Size()
	return netip.PrefixFrom(a.Unmap(), ones), true
}
