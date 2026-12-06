// Package grant defines the owner-signed device authorization that the
// gateway enforces. A device is admitted only when its grant is signed by a
// pinned owner key, names this gateway, is unexpired and is not revoked.
//
// Phase 1 (standalone) signs with an Ed25519 owner key on the gateway. Phase 2
// adds WebAuthn passkey signatures from the owner's own device; the verifier
// interface is shaped for that.
package grant

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// TypeV1 identifies version 1 of the grant document.
const TypeV1 = "homelink.grant.v1"

// AlgEd25519 is the Phase 1 signature algorithm.
const AlgEd25519 = "ed25519"

// signingContext domain-separates grant signatures from any other use of the
// owner key.
const signingContext = "homelink-grant-v1\x00"

// maxClockSkew tolerates small clock differences for issued_at.
const maxClockSkew = 5 * time.Minute

// Permissions are what a device may reach through the gateway. Internet and
// LAN access are independent (spec §6).
//
// Fields are in alphabetical JSON-name order so encoding/json produces the
// RFC 8785 canonical form for the value types used here.
type Permissions struct {
	Internet bool     `json:"internet"`
	LAN      []string `json:"lan,omitempty"`
}

// Grant authorizes one device key on one gateway. Fields are in alphabetical
// JSON-name order (see Permissions).
type Grant struct {
	Addresses    []string    `json:"addresses"`
	DeviceName   string      `json:"device_name"`
	DevicePubKey string      `json:"device_wg_pubkey"`
	ExpiresAt    string      `json:"expires_at,omitempty"`
	GatewayID    string      `json:"gateway_id"`
	GrantID      string      `json:"grant_id"`
	IssuedAt     string      `json:"issued_at"`
	Permissions  Permissions `json:"permissions"`
	Type         string      `json:"type"`
}

// Signature over the canonical grant.
type Signature struct {
	Alg   string `json:"alg"`
	KeyID string `json:"key_id"`
	Value string `json:"value"`
}

// Signed is a grant with its owner signature, as stored and transported.
type Signed struct {
	Grant     Grant     `json:"grant"`
	Signature Signature `json:"signature"`
}

// Canonical returns the canonical encoding that is signed.
func (g Grant) Canonical() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(g); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func signingInput(g Grant) ([]byte, error) {
	c, err := g.Canonical()
	if err != nil {
		return nil, err
	}
	return append([]byte(signingContext), c...), nil
}

// KeyID derives a short, stable identifier for an owner public key.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// Sign signs g with an owner Ed25519 key.
func Sign(g Grant, priv ed25519.PrivateKey) (Signed, error) {
	msg, err := signingInput(g)
	if err != nil {
		return Signed{}, err
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return Signed{}, errors.New("invalid owner key")
	}
	return Signed{Grant: g, Signature: Signature{
		Alg:   AlgEd25519,
		KeyID: KeyID(pub),
		Value: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg)),
	}}, nil
}

// TrustedKeys are the owner keys pinned on this gateway, by key ID.
type TrustedKeys map[string]ed25519.PublicKey

// ErrUntrustedSignature is returned for unknown keys and bad signatures.
var ErrUntrustedSignature = errors.New("grant signature is not from a pinned owner key")

// VerifySignature checks that s is signed by a trusted owner key.
func (keys TrustedKeys) VerifySignature(s Signed) error {
	if s.Signature.Alg != AlgEd25519 {
		return fmt.Errorf("%w: unsupported algorithm %q", ErrUntrustedSignature, s.Signature.Alg)
	}
	pub, ok := keys[s.Signature.KeyID]
	if !ok || len(pub) != ed25519.PublicKeySize {
		return ErrUntrustedSignature
	}
	sig, err := base64.StdEncoding.DecodeString(s.Signature.Value)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrUntrustedSignature
	}
	msg, err := signingInput(s.Grant)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, msg, sig) {
		return ErrUntrustedSignature
	}
	return nil
}

// Context is the gateway-side information a grant is validated against.
type Context struct {
	GatewayID     string
	TunnelV4      netip.Prefix
	GatewayV4     netip.Addr
	HomeLAN       []netip.Prefix
	Router        netip.Addr
	Now           time.Time
	RevokedGrants map[string]bool
	RevokedKeys   map[wgtypes.Key]bool
}

// ErrExpired marks a grant whose expiry has passed.
var ErrExpired = errors.New("grant has expired")

// ErrRevoked marks a revoked grant or device key.
var ErrRevoked = errors.New("grant or device key has been revoked")

var grantIDRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,63}$`)

// Valid is a verified grant in typed form.
type Valid struct {
	GrantID   string
	Name      string
	PublicKey wgtypes.Key
	TunnelV4  netip.Addr
	Internet  bool
	LAN       []netip.Prefix
	ExpiresAt time.Time // zero: until revoked
}

// Check validates the grant content against the gateway context. It does not
// verify the signature; use VerifySignature first.
func (g Grant) Check(c Context) (Valid, error) {
	var v Valid
	if g.Type != TypeV1 {
		return v, fmt.Errorf("unsupported grant type %q", g.Type)
	}
	if !grantIDRE.MatchString(g.GrantID) {
		return v, fmt.Errorf("invalid grant id %q", g.GrantID)
	}
	if c.RevokedGrants[g.GrantID] {
		return v, ErrRevoked
	}
	if g.GatewayID == "" || g.GatewayID != c.GatewayID {
		return v, fmt.Errorf("grant is for gateway %q, not this gateway", g.GatewayID)
	}
	key, err := wgtypes.ParseKey(g.DevicePubKey)
	if err != nil || key == (wgtypes.Key{}) {
		return v, errors.New("invalid device public key")
	}
	if c.RevokedKeys[key] {
		return v, ErrRevoked
	}
	if err := checkName(g.DeviceName); err != nil {
		return v, err
	}

	issued, err := time.Parse(time.RFC3339, g.IssuedAt)
	if err != nil {
		return v, fmt.Errorf("invalid issued_at: %w", err)
	}
	if issued.After(c.Now.Add(maxClockSkew)) {
		return v, errors.New("grant is issued in the future")
	}
	if g.ExpiresAt != "" {
		exp, err := time.Parse(time.RFC3339, g.ExpiresAt)
		if err != nil {
			return v, fmt.Errorf("invalid expires_at: %w", err)
		}
		if !exp.After(issued) {
			return v, errors.New("expires_at must be after issued_at")
		}
		if !c.Now.Before(exp) {
			return v, ErrExpired
		}
		v.ExpiresAt = exp
	}

	if len(g.Addresses) != 1 {
		return v, errors.New("grant must carry exactly one IPv4 tunnel address")
	}
	addr, err := netip.ParsePrefix(g.Addresses[0])
	if err != nil || !addr.Addr().Is4() || addr.Bits() != 32 {
		return v, fmt.Errorf("invalid tunnel address %q", g.Addresses[0])
	}
	a := addr.Addr()
	if !c.TunnelV4.Contains(a) || a == c.TunnelV4.Addr() || a == c.GatewayV4 || a == broadcast(c.TunnelV4) {
		return v, fmt.Errorf("tunnel address %v is not a usable address in %v", a, c.TunnelV4)
	}

	for _, s := range g.Permissions.LAN {
		p, err := netip.ParsePrefix(s)
		if err != nil || !p.Addr().Is4() || p != p.Masked() {
			return v, fmt.Errorf("invalid LAN grant %q", s)
		}
		if !slices.ContainsFunc(c.HomeLAN, func(h netip.Prefix) bool { return h.Bits() <= p.Bits() && h.Contains(p.Addr()) }) {
			return v, fmt.Errorf("LAN grant %v is outside the home LAN", p)
		}
		if c.Router.IsValid() && p.Contains(c.Router) {
			return v, fmt.Errorf("LAN grant %v includes the router, which is always blocked", p)
		}
		v.LAN = append(v.LAN, p)
	}
	if !g.Permissions.Internet && len(v.LAN) == 0 {
		return v, errors.New("grant permits nothing")
	}

	v.GrantID, v.Name, v.PublicKey, v.TunnelV4, v.Internet = g.GrantID, g.DeviceName, key, a, g.Permissions.Internet
	return v, nil
}

func checkName(name string) error {
	if name == "" || utf8.RuneCountInString(name) > 64 || !utf8.ValidString(name) {
		return errors.New("device name must be 1-64 characters of valid UTF-8")
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return errors.New("device name must not contain control characters")
		}
	}
	return nil
}

func broadcast(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	host := uint32(1)<<(32-p.Bits()) - 1
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3]) | host
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// Rejection records why a stored grant is not enforced.
type Rejection struct {
	GrantID string
	Reason  string
}

// Select verifies and validates every stored grant and returns the ones to
// enforce, in deterministic order. A grant whose device key or tunnel address
// is already used by an earlier-issued valid grant is rejected, so one bad
// grant can never displace or alias another device.
func Select(stored []Signed, keys TrustedKeys, c Context) ([]Valid, []Rejection) {
	sorted := slices.Clone(stored)
	slices.SortStableFunc(sorted, func(a, b Signed) int {
		if a.Grant.IssuedAt != b.Grant.IssuedAt {
			if a.Grant.IssuedAt < b.Grant.IssuedAt {
				return -1
			}
			return 1
		}
		if a.Grant.GrantID < b.Grant.GrantID {
			return -1
		}
		if a.Grant.GrantID > b.Grant.GrantID {
			return 1
		}
		return 0
	})

	var valid []Valid
	var rejected []Rejection
	usedKeys := map[wgtypes.Key]string{}
	usedAddrs := map[netip.Addr]string{}
	usedIDs := map[string]bool{}
	for _, s := range sorted {
		id := s.Grant.GrantID
		reject := func(reason string) { rejected = append(rejected, Rejection{GrantID: id, Reason: reason}) }
		if err := keys.VerifySignature(s); err != nil {
			reject(err.Error())
			continue
		}
		v, err := s.Grant.Check(c)
		if err != nil {
			reject(err.Error())
			continue
		}
		switch {
		case usedIDs[id]:
			reject("duplicate grant id")
			continue
		case usedKeys[v.PublicKey] != "":
			reject("device key already granted by " + usedKeys[v.PublicKey])
			continue
		case usedAddrs[v.TunnelV4] != "":
			reject("tunnel address already granted by " + usedAddrs[v.TunnelV4])
			continue
		}
		usedIDs[id], usedKeys[v.PublicKey], usedAddrs[v.TunnelV4] = true, id, id
		valid = append(valid, v)
	}
	slices.SortFunc(valid, func(a, b Valid) int { return a.TunnelV4.Compare(b.TunnelV4) })
	return valid, rejected
}
