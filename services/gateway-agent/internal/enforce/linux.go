//go:build linux

package enforce

import (
	"context"
	"errors"
	"fmt"

	"github.com/malise5/HomeLink-VPN/packages/netengine/firewall"
	"github.com/malise5/HomeLink-VPN/packages/netengine/routing"
	"github.com/malise5/HomeLink-VPN/packages/netengine/wireguard"
)

// Linux applies desired state to the running kernel.
type Linux struct {
	Nft firewall.Nft
}

// NewLinux returns a Linux kernel backend using the system nft binary.
func NewLinux() Linux { return Linux{Nft: firewall.NewNft()} }

// DetectHost selects the uplink (optionally pinned by name) and its home LAN.
func (Linux) DetectHost(pinned string) (Host, error) {
	routes, err := routing.MainRoutes()
	if err != nil {
		return Host{}, err
	}
	if pinned != "" {
		var only []routing.RouteInfo
		for _, r := range routes {
			if r.Iface == pinned {
				only = append(only, r)
			}
		}
		routes = only
	}
	up, err := routing.SelectUplink(routes)
	if err != nil {
		if pinned != "" {
			return Host{}, fmt.Errorf("pinned uplink %s: %w", pinned, err)
		}
		return Host{}, err
	}
	lan, ok := routing.HomeLAN(routes, up)
	if !ok {
		return Host{}, errors.New("cannot determine the home LAN subnet of uplink " + up.Iface)
	}
	return Host{Uplink: up, HomeLAN: lan}, nil
}

// SnapshotFirewall implements Kernel.
func (l Linux) SnapshotFirewall(ctx context.Context) (string, bool, error) {
	return l.Nft.Snapshot(ctx)
}

// RestoreFirewall implements Kernel.
func (l Linux) RestoreFirewall(ctx context.Context, snapshot string, existed bool) error {
	if !existed {
		return l.Nft.Remove(ctx)
	}
	return l.Nft.Apply(ctx, firewall.RestoreScript(snapshot))
}

// ApplyFirewall implements Kernel.
func (l Linux) ApplyFirewall(ctx context.Context, p firewall.Policy) error {
	script, err := firewall.Render(p)
	if err != nil {
		return err
	}
	return l.Nft.Apply(ctx, script)
}

// ApplyRouting implements Kernel.
func (Linux) ApplyRouting(p routing.Plan) error { return routing.Apply(p) }

// ApplyWireGuard implements Kernel.
func (Linux) ApplyWireGuard(c wireguard.Config) error { return wireguard.Ensure(c) }

// Teardown removes HomeLink's kernel objects. The tunnel goes first, so no
// traffic can arrive while the routing and firewall pieces are removed.
func (l Linux) Teardown(ctx context.Context, tunnelIface string, ids routing.IDs) error {
	if err := wireguard.Remove(tunnelIface); err != nil {
		return fmt.Errorf("remove tunnel: %w", err)
	}
	if err := routing.Remove(ids); err != nil {
		return fmt.Errorf("remove routing: %w", err)
	}
	if err := l.Nft.Remove(ctx); err != nil {
		return fmt.Errorf("remove firewall table: %w", err)
	}
	return nil
}
