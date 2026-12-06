package grant

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

var now = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

func ownerKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func devKey(t *testing.T) wgtypes.Key {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k.PublicKey()
}

func ctx() Context {
	return Context{
		GatewayID: "gw-1",
		TunnelV4:  netip.MustParsePrefix("10.77.0.0/24"),
		GatewayV4: netip.MustParseAddr("10.77.0.1"),
		HomeLAN:   []netip.Prefix{netip.MustParsePrefix("192.168.100.0/24")},
		Router:    netip.MustParseAddr("192.168.100.1"),
		Now:       now,
	}
}

func baseGrant(t *testing.T) Grant {
	return Grant{
		Type: TypeV1, GrantID: "g-1", GatewayID: "gw-1",
		DeviceName: "Phone", DevicePubKey: devKey(t).String(),
		Addresses:   []string{"10.77.0.2/32"},
		IssuedAt:    now.Add(-time.Hour).Format(time.RFC3339),
		ExpiresAt:   now.Add(24 * time.Hour).Format(time.RFC3339),
		Permissions: Permissions{Internet: true},
	}
}

func trusted(priv ed25519.PrivateKey) TrustedKeys {
	pub := priv.Public().(ed25519.PublicKey)
	return TrustedKeys{KeyID(pub): pub}
}

// TestCanonicalIsSortedAndCompact checks the RFC 8785 properties we rely on:
// keys sorted at every level, no insignificant whitespace, no HTML escaping.
// Re-encoding the parsed document as generic maps (which encoding/json emits
// with sorted keys) must reproduce it byte for byte.
func TestCanonicalIsSortedAndCompact(t *testing.T) {
	g := baseGrant(t)
	g.DeviceName = "Tom's <phone> & tablet"
	g.Permissions.LAN = []string{"192.168.100.20/32"}
	c, err := g.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	if err := json.Unmarshal(c, &generic); err != nil {
		t.Fatal(err)
	}
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(generic); err != nil {
		t.Fatal(err)
	}
	if want := strings.TrimSuffix(buf.String(), "\n"); string(c) != want {
		t.Fatalf("canonical form not sorted/compact:\n got %s\nwant %s", c, want)
	}
}

func TestSignVerify(t *testing.T) {
	owner := ownerKey(t)
	s, err := Sign(baseGrant(t), owner)
	if err != nil {
		t.Fatal(err)
	}
	if err := trusted(owner).VerifySignature(s); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	// Round trip through JSON storage keeps the signature valid.
	raw, _ := json.Marshal(s)
	var back Signed
	if err := json.Unmarshal(raw, &back); err != nil || !reflect.DeepEqual(back, s) {
		t.Fatalf("round trip: %v", err)
	}
	if err := trusted(owner).VerifySignature(back); err != nil {
		t.Fatalf("after round trip: %v", err)
	}
}

// TestTamperingCorpus: every modification of a signed grant must be rejected.
func TestTamperingCorpus(t *testing.T) {
	owner := ownerKey(t)
	keys := trusted(owner)
	other := ownerKey(t)

	mutations := map[string]func(*Signed){
		"widen permissions":   func(s *Signed) { s.Grant.Permissions.LAN = []string{"192.168.100.20/32"} },
		"extend expiry":       func(s *Signed) { s.Grant.ExpiresAt = now.Add(1000 * time.Hour).Format(time.RFC3339) },
		"remove expiry":       func(s *Signed) { s.Grant.ExpiresAt = "" },
		"change gateway":      func(s *Signed) { s.Grant.GatewayID = "gw-2" },
		"swap device key":     func(s *Signed) { s.Grant.DevicePubKey = devKey(t).String() },
		"change address":      func(s *Signed) { s.Grant.Addresses = []string{"10.77.0.9/32"} },
		"rename device":       func(s *Signed) { s.Grant.DeviceName = "Laptop" },
		"unknown alg":         func(s *Signed) { s.Signature.Alg = "none" },
		"empty signature":     func(s *Signed) { s.Signature.Value = "" },
		"garbage signature":   func(s *Signed) { s.Signature.Value = base64.StdEncoding.EncodeToString(make([]byte, 64)) },
		"unknown key id":      func(s *Signed) { s.Signature.KeyID = "0000000000000000" },
		"signed by other key": func(s *Signed) { *s, _ = Sign(s.Grant, other) },
		"other key claims trusted id": func(s *Signed) {
			o, _ := Sign(s.Grant, other)
			s.Signature.Value = o.Signature.Value
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			s, err := Sign(baseGrant(t), owner)
			if err != nil {
				t.Fatal(err)
			}
			mutate(&s)
			if err := keys.VerifySignature(s); !errors.Is(err, ErrUntrustedSignature) {
				t.Fatalf("tampered grant accepted (err=%v)", err)
			}
		})
	}
}

func TestCheck(t *testing.T) {
	g := baseGrant(t)
	v, err := g.Check(ctx())
	if err != nil {
		t.Fatalf("valid grant rejected: %v", err)
	}
	if v.TunnelV4 != netip.MustParseAddr("10.77.0.2") || !v.Internet || v.ExpiresAt.IsZero() {
		t.Fatalf("unexpected valid: %+v", v)
	}

	key := devKey(t)
	cases := map[string]struct {
		mutate func(*Grant, *Context)
		is     error
	}{
		"wrong type":       {func(g *Grant, _ *Context) { g.Type = "homelink.grant.v0" }, nil},
		"bad grant id":     {func(g *Grant, _ *Context) { g.GrantID = "../etc" }, nil},
		"other gateway":    {func(g *Grant, _ *Context) { g.GatewayID = "gw-2" }, nil},
		"bad key":          {func(g *Grant, _ *Context) { g.DevicePubKey = "abc" }, nil},
		"expired":          {func(g *Grant, c *Context) { c.Now = now.Add(48 * time.Hour) }, ErrExpired},
		"expires at issue": {func(g *Grant, _ *Context) { g.ExpiresAt = g.IssuedAt }, nil},
		"issued in future": {func(g *Grant, _ *Context) { g.IssuedAt = now.Add(time.Hour).Format(time.RFC3339) }, nil},
		"revoked grant":    {func(g *Grant, c *Context) { c.RevokedGrants = map[string]bool{"g-1": true} }, ErrRevoked},
		"revoked key": {func(g *Grant, c *Context) {
			g.DevicePubKey = key.String()
			c.RevokedKeys = map[wgtypes.Key]bool{key: true}
		}, ErrRevoked},
		"two addresses":        {func(g *Grant, _ *Context) { g.Addresses = append(g.Addresses, "10.77.0.3/32") }, nil},
		"not /32":              {func(g *Grant, _ *Context) { g.Addresses = []string{"10.77.0.0/24"} }, nil},
		"outside tunnel":       {func(g *Grant, _ *Context) { g.Addresses = []string{"10.78.0.2/32"} }, nil},
		"gateway address":      {func(g *Grant, _ *Context) { g.Addresses = []string{"10.77.0.1/32"} }, nil},
		"broadcast address":    {func(g *Grant, _ *Context) { g.Addresses = []string{"10.77.0.255/32"} }, nil},
		"LAN outside home":     {func(g *Grant, _ *Context) { g.Permissions.LAN = []string{"172.18.0.0/16"} }, nil},
		"LAN includes router":  {func(g *Grant, _ *Context) { g.Permissions.LAN = []string{"192.168.100.0/24"} }, nil},
		"permits nothing":      {func(g *Grant, _ *Context) { g.Permissions = Permissions{} }, nil},
		"control char in name": {func(g *Grant, _ *Context) { g.DeviceName = "a\nb" }, nil},
		"empty name":           {func(g *Grant, _ *Context) { g.DeviceName = "" }, nil},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			g := baseGrant(t)
			cx := ctx()
			c.mutate(&g, &cx)
			_, err := g.Check(cx)
			if err == nil {
				t.Fatal("Check accepted invalid grant")
			}
			if c.is != nil && !errors.Is(err, c.is) {
				t.Fatalf("err = %v, want %v", err, c.is)
			}
		})
	}
}

func TestSelectResolvesConflictsDeterministically(t *testing.T) {
	owner := ownerKey(t)
	keys := trusted(owner)
	sign := func(g Grant) Signed {
		s, err := Sign(g, owner)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	first := baseGrant(t)
	first.GrantID, first.IssuedAt = "a-first", now.Add(-2*time.Hour).Format(time.RFC3339)

	sameAddr := baseGrant(t)
	sameAddr.GrantID = "b-same-address" // issued later, same 10.77.0.2

	sameKey := baseGrant(t)
	sameKey.GrantID, sameKey.DevicePubKey, sameKey.Addresses = "c-same-key", first.DevicePubKey, []string{"10.77.0.5/32"}

	ok2 := baseGrant(t)
	ok2.GrantID, ok2.Addresses = "d-ok", []string{"10.77.0.3/32"}

	forged := sign(baseGrant(t))
	forged.Grant.GrantID, forged.Grant.Addresses = "e-forged", []string{"10.77.0.4/32"}

	stored := []Signed{sign(ok2), forged, sign(sameKey), sign(sameAddr), sign(first)}
	valid, rejected := Select(stored, keys, ctx())

	var got []string
	for _, v := range valid {
		got = append(got, v.GrantID)
	}
	if !reflect.DeepEqual(got, []string{"a-first", "d-ok"}) {
		t.Fatalf("valid = %v, want [a-first d-ok]", got)
	}
	reasons := map[string]string{}
	for _, r := range rejected {
		reasons[r.GrantID] = r.Reason
	}
	for id, want := range map[string]string{
		"b-same-address": "tunnel address already granted by a-first",
		"c-same-key":     "device key already granted by a-first",
		"e-forged":       "not from a pinned owner key",
	} {
		if !strings.Contains(reasons[id], want) {
			t.Errorf("%s: reason %q, want %q", id, reasons[id], want)
		}
	}
}
