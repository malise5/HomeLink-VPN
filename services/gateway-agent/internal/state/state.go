// Package state persists the gateway's configuration, keys, grants and
// revocations. Files are written atomically (temp file, fsync, rename, fsync
// directory) with owner-only permissions, and the directory must not be
// writable by anyone but its owner.
package state

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/malise5/HomeLink-VPN/packages/netengine"
	"github.com/malise5/HomeLink-VPN/packages/netengine/routing"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/grant"
)

// DefaultDir is the production state directory.
const DefaultDir = "/var/lib/homelink"

const (
	configFile  = "config.json"
	keyFile     = "wireguard.key"
	grantsFile  = "grants.json"
	revokedFile = "revoked.json"
	lockFile    = ".lock"
)

// OwnerKey is a pinned owner public key.
type OwnerKey struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"` // base64 Ed25519
	Label     string `json:"label,omitempty"`
}

// Config is the gateway's static configuration.
type Config struct {
	GatewayID   string       `json:"gateway_id"`
	TunnelIface string       `json:"tunnel_iface"`
	TunnelV4    netip.Prefix `json:"tunnel_v4"`
	ListenPort  int          `json:"listen_port"`
	MTU         int          `json:"mtu"`
	// Uplink pins the uplink interface; empty selects it automatically.
	Uplink    string      `json:"uplink,omitempty"`
	Routing   routing.IDs `json:"routing"`
	OwnerKeys []OwnerKey  `json:"owner_keys"`
	// Endpoint is the host (public IP or DNS name) clients connect to;
	// optional until dynamic DNS exists.
	Endpoint string `json:"endpoint,omitempty"`
	// ClientDNS are the resolvers given to clients (used through the tunnel).
	ClientDNS []netip.Addr `json:"client_dns,omitempty"`
}

// GatewayV4 is the gateway's tunnel address: the first host of TunnelV4.
func (c Config) GatewayV4() netip.Addr { return c.TunnelV4.Masked().Addr().Next() }

// Validate checks the configuration.
func (c Config) Validate() error {
	var errs []error
	if c.GatewayID == "" || strings.ContainsAny(c.GatewayID, "/\\\x00") {
		errs = append(errs, errors.New("gateway_id is missing or invalid"))
	}
	if err := netengine.ValidateIfName(c.TunnelIface); err != nil {
		errs = append(errs, fmt.Errorf("tunnel_iface: %w", err))
	}
	if c.Uplink != "" {
		if err := netengine.ValidateIfName(c.Uplink); err != nil {
			errs = append(errs, fmt.Errorf("uplink: %w", err))
		}
	}
	if !c.TunnelV4.IsValid() || !c.TunnelV4.Addr().Is4() || c.TunnelV4 != c.TunnelV4.Masked() {
		errs = append(errs, fmt.Errorf("tunnel_v4 %v must be a masked IPv4 prefix", c.TunnelV4))
	}
	if c.ListenPort < 1024 || c.ListenPort > 65535 {
		errs = append(errs, fmt.Errorf("listen_port %d must be 1024-65535", c.ListenPort))
	}
	if c.MTU < 1280 || c.MTU > 1500 {
		errs = append(errs, fmt.Errorf("mtu %d must be 1280-1500", c.MTU))
	}
	if c.Endpoint != "" && !validHost(c.Endpoint) {
		errs = append(errs, fmt.Errorf("endpoint %q must be an IP address or DNS name", c.Endpoint))
	}
	if len(c.OwnerKeys) == 0 {
		errs = append(errs, errors.New("no owner key is pinned"))
	}
	if _, err := c.TrustedKeys(); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

var hostnameRE = regexp.MustCompile(`^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

func validHost(h string) bool {
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	return len(h) <= 253 && hostnameRE.MatchString(h)
}

// TrustedKeys decodes the pinned owner keys.
func (c Config) TrustedKeys() (grant.TrustedKeys, error) {
	keys := grant.TrustedKeys{}
	for _, k := range c.OwnerKeys {
		raw, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("owner key %s is not a valid Ed25519 public key", k.KeyID)
		}
		pub := ed25519.PublicKey(raw)
		if grant.KeyID(pub) != k.KeyID {
			return nil, fmt.Errorf("owner key id %s does not match its public key", k.KeyID)
		}
		keys[k.KeyID] = pub
	}
	return keys, nil
}

// Revocations are permanent: a revoked grant id or device key is never
// admitted again, even if an older signed grant is replayed.
type Revocations struct {
	GrantIDs   []string `json:"grant_ids"`
	PublicKeys []string `json:"public_keys"`
}

// Sets returns lookup sets for grant validation.
func (r Revocations) Sets() (map[string]bool, map[wgtypes.Key]bool) {
	ids := make(map[string]bool, len(r.GrantIDs))
	for _, id := range r.GrantIDs {
		ids[id] = true
	}
	keys := make(map[wgtypes.Key]bool, len(r.PublicKeys))
	for _, s := range r.PublicKeys {
		if k, err := wgtypes.ParseKey(s); err == nil {
			keys[k] = true
		}
	}
	return ids, keys
}

// Add records a revocation; it is idempotent.
func (r *Revocations) Add(grantID string, pub wgtypes.Key) {
	if grantID != "" && !slices.Contains(r.GrantIDs, grantID) {
		r.GrantIDs = append(r.GrantIDs, grantID)
	}
	if pub != (wgtypes.Key{}) && !slices.Contains(r.PublicKeys, pub.String()) {
		r.PublicKeys = append(r.PublicKeys, pub.String())
	}
}

// State is everything loaded from disk.
type State struct {
	Config      Config
	PrivateKey  wgtypes.Key
	Grants      []grant.Signed
	Revocations Revocations
}

// Store is a state directory.
type Store struct{ Dir string }

// ErrNotInitialized means the directory has no gateway configuration yet.
var ErrNotInitialized = errors.New("gateway state is not initialized")

// CheckDir refuses directories that others could write to, which would let
// them substitute grants or keys.
func (s Store) CheckDir() error {
	fi, err := os.Stat(s.Dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", s.Dir)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by group or others (mode %v)", s.Dir, fi.Mode().Perm())
	}
	// Root (homelinkctl) may manage a directory owned by the service user;
	// anyone else must own it or it must be root's.
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && os.Geteuid() != 0 && int(st.Uid) != os.Geteuid() && st.Uid != 0 {
		return fmt.Errorf("%s is owned by uid %d, not this user or root", s.Dir, st.Uid)
	}
	return nil
}

// dirOwner returns the state directory's uid and gid.
func (s Store) dirOwner() (int, int, error) {
	fi, err := os.Stat(s.Dir)
	if err != nil {
		return 0, 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, errors.New("cannot read directory ownership")
	}
	return int(st.Uid), int(st.Gid), nil
}

// Load reads the full state.
func (s Store) Load() (State, error) {
	var st State
	if err := s.CheckDir(); err != nil {
		return st, err
	}
	if err := s.readJSON(configFile, &st.Config); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return st, ErrNotInitialized
		}
		return st, err
	}
	if err := st.Config.Validate(); err != nil {
		return st, fmt.Errorf("invalid %s: %w", configFile, err)
	}
	key, err := s.readKey()
	if err != nil {
		return st, err
	}
	st.PrivateKey = key
	if err := s.readJSON(grantsFile, &st.Grants); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return st, err
	}
	if err := s.readJSON(revokedFile, &st.Revocations); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return st, err
	}
	return st, nil
}

// SaveConfig writes the configuration after validating it.
func (s Store) SaveConfig(c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	return s.writeJSON(configFile, c)
}

// SaveGrants writes the stored grants.
func (s Store) SaveGrants(g []grant.Signed) error { return s.writeJSON(grantsFile, g) }

// SaveRevocations writes the revocation list.
func (s Store) SaveRevocations(r Revocations) error { return s.writeJSON(revokedFile, r) }

// CreateKey generates and stores the gateway's WireGuard private key. It
// refuses to overwrite an existing key.
func (s Store) CreateKey() (wgtypes.Key, error) {
	path := filepath.Join(s.Dir, keyFile)
	if _, err := os.Stat(path); err == nil {
		return wgtypes.Key{}, fmt.Errorf("%s already exists; refusing to replace the gateway identity", path)
	}
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		return wgtypes.Key{}, err
	}
	if err := s.writeFile(keyFile, []byte(k.String()+"\n")); err != nil {
		return wgtypes.Key{}, err
	}
	return k, nil
}

func (s Store) readKey() (wgtypes.Key, error) {
	path := filepath.Join(s.Dir, keyFile)
	fi, err := os.Stat(path)
	if err != nil {
		return wgtypes.Key{}, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return wgtypes.Key{}, fmt.Errorf("%s must not be accessible by group or others (mode %v)", path, fi.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return wgtypes.Key{}, err
	}
	k, err := wgtypes.ParseKey(strings.TrimSpace(string(raw)))
	if err != nil {
		// Never include file contents in the error.
		return wgtypes.Key{}, fmt.Errorf("%s does not contain a valid WireGuard key", path)
	}
	return k, nil
}

// Lock takes an exclusive advisory lock on the state directory, serializing
// writers (netd and homelinkctl). Call the returned function to release it.
func (s Store) Lock() (func(), error) {
	f, err := os.OpenFile(filepath.Join(s.Dir, lockFile), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}

func (s Store) readJSON(name string, v any) error {
	raw, err := os.ReadFile(filepath.Join(s.Dir, name))
	if err != nil {
		return err
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("parse %s: %w", name, err)
	}
	return nil
}

func (s Store) writeJSON(name string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return s.writeFile(name, append(raw, '\n'))
}

// writeFile replaces name atomically with owner-only permissions.
func (s Store) writeFile(name string, data []byte) error {
	if err := s.CheckDir(); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.Dir, "."+name+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	// When root writes on behalf of the service user, hand the file to the
	// directory's owner so the daemon can read it.
	if os.Geteuid() == 0 {
		uid, gid, err := s.dirOwner()
		if err == nil {
			err = tmp.Chown(uid, gid)
		}
		if err != nil {
			tmp.Close()
			return err
		}
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(s.Dir, name)); err != nil {
		return err
	}
	d, err := os.Open(s.Dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
