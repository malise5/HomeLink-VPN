// Package enforce turns the gateway's persisted state into kernel state. Only
// grants that pass signature verification and validation are enforced; the
// rest are reported as rejections and never reach the kernel.
package enforce

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"github.com/malise5/HomeLink-VPN/packages/netengine/firewall"
	"github.com/malise5/HomeLink-VPN/packages/netengine/routing"
	"github.com/malise5/HomeLink-VPN/packages/netengine/wireguard"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/grant"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/state"
)

// Host describes the detected uplink.
type Host struct {
	Uplink  routing.Uplink
	HomeLAN netip.Prefix
}

// Desired is the complete kernel state derived from persisted state.
type Desired struct {
	WireGuard  wireguard.Config
	Routing    routing.Plan
	Firewall   firewall.Policy
	Grants     []grant.Valid
	Rejected   []grant.Rejection
	NextExpiry time.Time // zero when no enforced grant expires
}

// Build derives the desired kernel state. It is pure and deterministic.
func Build(st state.State, host Host, now time.Time) (Desired, error) {
	cfg := st.Config
	keys, err := cfg.TrustedKeys()
	if err != nil {
		return Desired{}, err
	}
	revokedIDs, revokedKeys := st.Revocations.Sets()
	valid, rejected := grant.Select(st.Grants, keys, grant.Context{
		GatewayID:     cfg.GatewayID,
		TunnelV4:      cfg.TunnelV4,
		GatewayV4:     cfg.GatewayV4(),
		HomeLAN:       []netip.Prefix{host.HomeLAN},
		Router:        host.Uplink.Gateway,
		Now:           now,
		RevokedGrants: revokedIDs,
		RevokedKeys:   revokedKeys,
	})

	d := Desired{Grants: valid, Rejected: rejected}
	var wgPeers []wireguard.Peer
	var fwPeers []firewall.Peer
	for _, v := range valid {
		wgPeers = append(wgPeers, wireguard.Peer{PublicKey: v.PublicKey, AllowedIPs: []netip.Prefix{netip.PrefixFrom(v.TunnelV4, 32)}})
		fwPeers = append(fwPeers, firewall.Peer{TunnelV4: v.TunnelV4, Internet: v.Internet, LAN: v.LAN})
		if !v.ExpiresAt.IsZero() && (d.NextExpiry.IsZero() || v.ExpiresAt.Before(d.NextExpiry)) {
			d.NextExpiry = v.ExpiresAt
		}
	}
	d.WireGuard = wireguard.Config{
		Name: cfg.TunnelIface, MTU: cfg.MTU, PrivateKey: st.PrivateKey, ListenPort: cfg.ListenPort,
		FirewallMark: cfg.Routing.Mark,
		Addresses:    []netip.Prefix{netip.PrefixFrom(cfg.GatewayV4(), cfg.TunnelV4.Bits())},
		Peers:        wgPeers,
	}
	d.Routing = routing.Plan{
		IDs: cfg.Routing, TunnelIface: cfg.TunnelIface, TunnelPrefix: cfg.TunnelV4,
		UplinkIface: host.Uplink.Iface, UplinkGateway: host.Uplink.Gateway, HomeLAN: []netip.Prefix{host.HomeLAN},
	}
	d.Firewall = firewall.Policy{
		TunnelIface: cfg.TunnelIface, UplinkIface: host.Uplink.Iface,
		TunnelV4: cfg.TunnelV4, GatewayV4: cfg.GatewayV4(),
		HomeLAN: []netip.Prefix{host.HomeLAN}, Router: host.Uplink.Gateway,
		ListenPort: uint16(cfg.ListenPort), Mark: cfg.Routing.Mark, MarkMask: cfg.Routing.Mask,
		Peers: fwPeers,
	}
	// Validate everything before any kernel change.
	if err := d.Firewall.Validate(); err != nil {
		return Desired{}, fmt.Errorf("firewall policy: %w", err)
	}
	if err := d.Routing.Validate(); err != nil {
		return Desired{}, fmt.Errorf("routing plan: %w", err)
	}
	if err := d.WireGuard.Validate(); err != nil {
		return Desired{}, fmt.Errorf("wireguard config: %w", err)
	}
	return d, nil
}

// Kernel applies desired state. Linux is the production implementation.
type Kernel interface {
	DetectHost(pinnedUplink string) (Host, error)
	SnapshotFirewall(ctx context.Context) (snapshot string, existed bool, err error)
	RestoreFirewall(ctx context.Context, snapshot string, existed bool) error
	ApplyFirewall(ctx context.Context, p firewall.Policy) error
	ApplyRouting(p routing.Plan) error
	ApplyWireGuard(c wireguard.Config) error
}

// Result summarizes one reconciliation.
type Result struct {
	Uplink     routing.Uplink
	Enforced   int
	Rejected   []grant.Rejection
	NextExpiry time.Time
}

// Reconciler converges the kernel on the persisted state.
type Reconciler struct {
	Store  state.Store
	Kernel Kernel
	Now    func() time.Time
	Log    *slog.Logger

	last *Desired // last successfully applied state, for rollback
}

// Reconcile loads state, verifies grants and applies the result. The
// restrictive firewall is always applied first, so access is never wider than
// intended mid-change; then WireGuard (which creates the tunnel interface the
// routes refer to); then policy routing. Between the last two steps the
// firewall's uplink-only egress rule already drops anything misrouted. If a
// later step fails, the firewall snapshot is restored and the previously
// applied state is re-applied.
func (r *Reconciler) Reconcile(ctx context.Context) (Result, error) {
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	log := r.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}

	st, err := r.Store.Load()
	if err != nil {
		return Result{}, fmt.Errorf("load state: %w", err)
	}
	host, err := r.Kernel.DetectHost(st.Config.Uplink)
	if err != nil {
		return Result{}, fmt.Errorf("detect uplink: %w", err)
	}
	d, err := Build(st, host, now())
	if err != nil {
		return Result{}, err
	}

	snap, existed, err := r.Kernel.SnapshotFirewall(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("snapshot firewall: %w", err)
	}
	if err := r.Kernel.ApplyFirewall(ctx, d.Firewall); err != nil {
		return Result{}, fmt.Errorf("apply firewall: %w", err)
	}
	stepErr := r.Kernel.ApplyWireGuard(d.WireGuard)
	if stepErr == nil {
		stepErr = r.Kernel.ApplyRouting(d.Routing)
	}
	if stepErr != nil {
		rbErr := r.rollback(ctx, snap, existed)
		if rbErr != nil {
			log.Error("rollback failed", "error", rbErr)
		}
		return Result{}, errors.Join(fmt.Errorf("apply: %w", stepErr), rbErr)
	}
	r.last = &d

	return Result{Uplink: host.Uplink, Enforced: len(d.Grants), Rejected: d.Rejected, NextExpiry: d.NextExpiry}, nil
}

func (r *Reconciler) rollback(ctx context.Context, snap string, existed bool) error {
	errs := []error{r.Kernel.RestoreFirewall(ctx, snap, existed)}
	if r.last != nil {
		errs = append(errs, r.Kernel.ApplyWireGuard(r.last.WireGuard), r.Kernel.ApplyRouting(r.last.Routing))
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("rollback: %w", err)
	}
	return nil
}

// SameRejections reports whether two rejection lists are equal, so callers
// can log only changes.
func SameRejections(a, b []grant.Rejection) bool { return slices.Equal(a, b) }
