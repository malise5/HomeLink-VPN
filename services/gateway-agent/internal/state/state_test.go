package state

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/malise5/HomeLink-VPN/packages/netengine/routing"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/grant"
)

func newStore(t *testing.T) Store {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return Store{Dir: dir}
}

func testConfig(t *testing.T) Config {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return Config{
		GatewayID: "gw-1", TunnelIface: "hl0", TunnelV4: netip.MustParsePrefix("10.77.0.0/24"),
		ListenPort: 51820, MTU: 1400, Routing: routing.DefaultIDs,
		OwnerKeys: []OwnerKey{{KeyID: grant.KeyID(pub), PublicKey: base64.StdEncoding.EncodeToString(pub)}},
	}
}

func TestRoundTrip(t *testing.T) {
	s := newStore(t)
	if _, err := s.Load(); !errors.Is(err, ErrNotInitialized) {
		t.Fatalf("empty dir: err = %v, want ErrNotInitialized", err)
	}
	cfg := testConfig(t)
	if err := s.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	key, err := s.CreateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateKey(); err == nil {
		t.Fatal("CreateKey must refuse to replace the gateway identity")
	}
	var rev Revocations
	rev.Add("g-1", key.PublicKey())
	rev.Add("g-1", key.PublicKey()) // idempotent
	if err := s.SaveRevocations(rev); err != nil {
		t.Fatal(err)
	}

	st, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if st.PrivateKey != key || st.Config.GatewayID != "gw-1" || len(st.Revocations.GrantIDs) != 1 || len(st.Revocations.PublicKeys) != 1 {
		t.Fatalf("loaded %+v", st.Config)
	}
	ids, keys := st.Revocations.Sets()
	if !ids["g-1"] || !keys[key.PublicKey()] {
		t.Fatal("revocation sets incomplete")
	}
	if st.Config.GatewayV4() != netip.MustParseAddr("10.77.0.1") {
		t.Fatalf("GatewayV4 = %v", st.Config.GatewayV4())
	}

	for _, name := range []string{configFile, keyFile, revokedFile} {
		fi, err := os.Stat(filepath.Join(s.Dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v, want 0600", name, fi.Mode().Perm())
		}
	}
	entries, _ := os.ReadDir(s.Dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("temporary file left behind: %s", e.Name())
		}
	}
}

func TestRejectsUnsafePermissions(t *testing.T) {
	s := newStore(t)
	if err := s.SaveConfig(testConfig(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateKey(); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(filepath.Join(s.Dir, keyFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err == nil || !strings.Contains(err.Error(), "must not be accessible") {
		t.Fatalf("world-readable key accepted: %v", err)
	}
	_ = os.Chmod(filepath.Join(s.Dir, keyFile), 0o600)

	if err := os.Chmod(s.Dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err == nil {
		t.Fatal("world-writable state directory accepted")
	}
	if err := s.SaveGrants(nil); err == nil {
		t.Fatal("write into world-writable state directory accepted")
	}
}

func TestKeyErrorsNeverContainKeyMaterial(t *testing.T) {
	s := newStore(t)
	if err := s.SaveConfig(testConfig(t)); err != nil {
		t.Fatal(err)
	}
	secret := "c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0LXNlYw=" // malformed on purpose
	if err := os.WriteFile(filepath.Join(s.Dir, keyFile), []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := s.Load()
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("err = %v; must fail without echoing file contents", err)
	}
}

func TestConfigValidation(t *testing.T) {
	bad := map[string]func(*Config){
		"no gateway id":     func(c *Config) { c.GatewayID = "" },
		"path in id":        func(c *Config) { c.GatewayID = "../x" },
		"bad iface":         func(c *Config) { c.TunnelIface = "hl 0" },
		"privileged port":   func(c *Config) { c.ListenPort = 53 },
		"mtu":               func(c *Config) { c.MTU = 9000 },
		"no owner":          func(c *Config) { c.OwnerKeys = nil },
		"mismatched key id": func(c *Config) { c.OwnerKeys[0].KeyID = "0000000000000000" },
		"unmasked prefix":   func(c *Config) { c.TunnelV4 = netip.MustParsePrefix("10.77.0.1/24") },
	}
	for name, mutate := range bad {
		c := testConfig(t)
		mutate(&c)
		if c.Validate() == nil {
			t.Errorf("%s: Validate = nil", name)
		}
	}
}

func TestUnknownFieldsRejected(t *testing.T) {
	s := newStore(t)
	cfg := testConfig(t)
	if err := s.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateKey(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Dir, grantsFile), []byte(`[{"grant":{},"signature":{},"extra":1}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); err == nil {
		t.Fatal("unknown field accepted")
	}
}

func TestEndpointValidation(t *testing.T) {
	for _, ok := range []string{"", "203.0.113.7", "home.example.com", "gw-1.example.org", "2001:db8::1"} {
		c := testConfig(t)
		c.Endpoint = ok
		if err := c.Validate(); err != nil {
			t.Errorf("endpoint %q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://x", "a b", "-x.com", "x..com", "host:51820", "$(reboot)"} {
		c := testConfig(t)
		c.Endpoint = bad
		if c.Validate() == nil {
			t.Errorf("endpoint %q accepted", bad)
		}
	}
}
