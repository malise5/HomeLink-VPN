// Package admin implements the owner's gateway operations behind
// homelinkctl: initializing the gateway, approving and revoking devices, and
// producing client configuration. Every write is serialized with the state
// lock, and every grant is validated exactly as the daemon will validate it
// before it is stored.
package admin

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/malise5/HomeLink-VPN/packages/netengine/routing"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/enforce"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/grant"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/owner"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/state"
)

// Defaults for a new gateway.
const (
	DefaultTunnelIface = "hl0"
	DefaultListenPort  = 51820
	// DefaultMTU leaves room for WireGuard over a 1480-byte path (PPPoE-style
	// ISP links, measured on the reference gateway).
	DefaultMTU = 1400
)

// InitOptions configures a new gateway.
type InitOptions struct {
	TunnelV4   netip.Prefix // required; choose with routing.ChooseTunnelPrefix
	ListenPort int
	MTU        int
	Uplink     string // optional pinned uplink interface
	Endpoint   string // optional public host for client configs
	ClientDNS  []netip.Addr
	OwnerLabel string
}

// Init creates the owner key, the gateway identity and its configuration.
// It refuses to run on an initialized gateway.
func Init(store state.Store, ownerKeyPath string, o InitOptions) (state.Config, error) {
	if _, err := store.Load(); err == nil {
		return state.Config{}, errors.New("gateway is already initialized")
	} else if !errors.Is(err, state.ErrNotInitialized) {
		return state.Config{}, err
	}
	if o.ListenPort == 0 {
		o.ListenPort = DefaultListenPort
	}
	if o.MTU == 0 {
		o.MTU = DefaultMTU
	}
	id, err := randomID("gw")
	if err != nil {
		return state.Config{}, err
	}

	// Validate fully before creating any key, so a bad option leaves nothing
	// behind. A throwaway key stands in for the owner key.
	tmpPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return state.Config{}, err
	}
	cfg := state.Config{
		GatewayID: id, TunnelIface: DefaultTunnelIface, TunnelV4: o.TunnelV4,
		ListenPort: o.ListenPort, MTU: o.MTU, Uplink: o.Uplink, Routing: routing.DefaultIDs,
		Endpoint: o.Endpoint, ClientDNS: o.ClientDNS,
		OwnerKeys: []state.OwnerKey{ownerKeyEntry(tmpPub, o.OwnerLabel)},
	}
	if err := validateNewConfig(cfg); err != nil {
		return state.Config{}, err
	}

	priv, err := owner.Create(ownerKeyPath)
	if err != nil {
		return state.Config{}, err
	}
	cfg.OwnerKeys = []state.OwnerKey{ownerKeyEntry(priv.Public().(ed25519.PublicKey), o.OwnerLabel)}
	if err := initState(store, cfg); err != nil {
		_ = os.Remove(ownerKeyPath) // nothing was signed with it yet
		return state.Config{}, err
	}
	return cfg, nil
}

func ownerKeyEntry(pub ed25519.PublicKey, label string) state.OwnerKey {
	return state.OwnerKey{KeyID: grant.KeyID(pub), PublicKey: base64.StdEncoding.EncodeToString(pub), Label: label}
}

func initState(store state.Store, cfg state.Config) error {
	unlock, err := store.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := store.CreateKey(); err != nil {
		return err
	}
	return store.SaveConfig(cfg)
}

func validateNewConfig(c state.Config) error {
	var errs []error
	if !c.TunnelV4.IsValid() || c.TunnelV4.Bits() < 16 || c.TunnelV4.Bits() > 29 || !c.TunnelV4.Addr().IsPrivate() {
		errs = append(errs, fmt.Errorf("tunnel subnet %v must be a private IPv4 /16-/29", c.TunnelV4))
	}
	for _, d := range c.ClientDNS {
		if !d.IsValid() || d.IsUnspecified() || d.IsLoopback() || d.IsMulticast() {
			errs = append(errs, fmt.Errorf("invalid client DNS server %v", d))
		}
	}
	if err := c.Validate(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// DeviceRequest describes a device to approve.
type DeviceRequest struct {
	Name      string
	PublicKey wgtypes.Key
	Internet  bool
	LAN       []netip.Prefix
	ExpiresIn time.Duration // 0 means no expiry
}

// AddDevice allocates a tunnel address, signs a grant with the owner key and
// stores it. The grant is checked against the same rules the daemon applies,
// so an approval that would not be enforced is refused here.
func AddDevice(store state.Store, ownerKey ed25519.PrivateKey, host enforce.Host, req DeviceRequest, now time.Time) (grant.Signed, error) {
	unlock, err := store.Lock()
	if err != nil {
		return grant.Signed{}, err
	}
	defer unlock()
	st, err := store.Load()
	if err != nil {
		return grant.Signed{}, err
	}
	pub := ownerKey.Public().(ed25519.PublicKey)
	if !slices.ContainsFunc(st.Config.OwnerKeys, func(k state.OwnerKey) bool { return k.KeyID == grant.KeyID(pub) }) {
		return grant.Signed{}, errors.New("the owner key does not match this gateway's pinned owner key")
	}
	if req.PublicKey == st.PrivateKey.PublicKey() {
		return grant.Signed{}, errors.New("that is the gateway's own public key, not the device's")
	}
	revokedIDs, revokedKeys := st.Revocations.Sets()
	if revokedKeys[req.PublicKey] {
		return grant.Signed{}, errors.New("this device key was revoked; generate a new key on the device")
	}
	for _, s := range st.Grants {
		if s.Grant.DevicePubKey == req.PublicKey.String() {
			return grant.Signed{}, fmt.Errorf("device key is already approved as %q (%s)", s.Grant.DeviceName, s.Grant.GrantID)
		}
		if strings.EqualFold(s.Grant.DeviceName, req.Name) {
			return grant.Signed{}, fmt.Errorf("a device named %q already exists", req.Name)
		}
	}
	addr, err := freeAddress(st)
	if err != nil {
		return grant.Signed{}, err
	}
	id, err := randomID("dev")
	if err != nil {
		return grant.Signed{}, err
	}

	g := grant.Grant{
		Type: grant.TypeV1, GrantID: id, GatewayID: st.Config.GatewayID,
		DeviceName: req.Name, DevicePubKey: req.PublicKey.String(),
		Addresses:   []string{netip.PrefixFrom(addr, 32).String()},
		IssuedAt:    now.UTC().Truncate(time.Second).Format(time.RFC3339),
		Permissions: grant.Permissions{Internet: req.Internet},
	}
	for _, p := range req.LAN {
		g.Permissions.LAN = append(g.Permissions.LAN, p.String())
	}
	if req.ExpiresIn > 0 {
		g.ExpiresAt = now.UTC().Add(req.ExpiresIn).Truncate(time.Second).Format(time.RFC3339)
	}
	if _, err := g.Check(grantContext(st, host, now, revokedIDs, revokedKeys)); err != nil {
		return grant.Signed{}, err
	}
	signed, err := grant.Sign(g, ownerKey)
	if err != nil {
		return grant.Signed{}, err
	}
	if err := store.SaveGrants(append(st.Grants, signed)); err != nil {
		return grant.Signed{}, err
	}
	return signed, nil
}

// freeAddress returns the lowest tunnel address not used by any stored grant
// (expired or not), so addresses are not silently reused while a grant is on
// file.
func freeAddress(st state.State) (netip.Addr, error) {
	used := map[netip.Addr]bool{}
	for _, s := range st.Grants {
		for _, a := range s.Grant.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil {
				used[p.Addr()] = true
			}
		}
	}
	gw := st.Config.GatewayV4()
	for a := gw.Next(); st.Config.TunnelV4.Contains(a); a = a.Next() {
		if !st.Config.TunnelV4.Contains(a.Next()) { // broadcast
			break
		}
		if !used[a] {
			return a, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no free address left in %v", st.Config.TunnelV4)
}

// Revoke removes every grant matching ref (a grant ID or device name, case
// insensitive) and permanently revokes its grant ID and device key, so a
// stored copy of the grant can never be replayed.
func Revoke(store state.Store, ref string) ([]grant.Grant, error) {
	unlock, err := store.Lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	st, err := store.Load()
	if err != nil {
		return nil, err
	}
	var kept []grant.Signed
	var removed []grant.Grant
	for _, s := range st.Grants {
		if s.Grant.GrantID == ref || strings.EqualFold(s.Grant.DeviceName, ref) {
			removed = append(removed, s.Grant)
			continue
		}
		kept = append(kept, s)
	}
	if len(removed) == 0 {
		return nil, fmt.Errorf("no device or grant matches %q", ref)
	}
	rev := st.Revocations
	for _, g := range removed {
		k, err := wgtypes.ParseKey(g.DevicePubKey)
		if err != nil {
			rev.GrantIDs = append(rev.GrantIDs, g.GrantID)
			continue
		}
		rev.Add(g.GrantID, k)
	}
	// Revocations first: if the second write fails, the grant is still on
	// file but already refused.
	if err := store.SaveRevocations(rev); err != nil {
		return nil, err
	}
	if err := store.SaveGrants(kept); err != nil {
		return nil, err
	}
	return removed, nil
}

// Device is one stored grant and whether the daemon will enforce it.
type Device struct {
	Grant  grant.Grant
	Active bool
	Reason string // why it is not enforced
}

// Devices lists stored grants with their enforcement status.
func Devices(st state.State, host enforce.Host, now time.Time) ([]Device, error) {
	keys, err := st.Config.TrustedKeys()
	if err != nil {
		return nil, err
	}
	revokedIDs, revokedKeys := st.Revocations.Sets()
	_, rejected := grant.Select(st.Grants, keys, grantContext(st, host, now, revokedIDs, revokedKeys))
	reasons := map[string]string{}
	for _, r := range rejected {
		reasons[r.GrantID] = r.Reason
	}
	out := make([]Device, 0, len(st.Grants))
	for _, s := range st.Grants {
		reason, bad := reasons[s.Grant.GrantID]
		out = append(out, Device{Grant: s.Grant, Active: !bad, Reason: reason})
	}
	return out, nil
}

func grantContext(st state.State, host enforce.Host, now time.Time, ids map[string]bool, keys map[wgtypes.Key]bool) grant.Context {
	return grant.Context{
		GatewayID: st.Config.GatewayID, TunnelV4: st.Config.TunnelV4, GatewayV4: st.Config.GatewayV4(),
		HomeLAN: []netip.Prefix{host.HomeLAN}, Router: host.Uplink.Gateway, Now: now,
		RevokedGrants: ids, RevokedKeys: keys,
	}
}

func randomID(prefix string) (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + "-" + hex.EncodeToString(b), nil
}
