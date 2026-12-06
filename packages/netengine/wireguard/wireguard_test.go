//go:build linux

package wireguard

import (
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func mustKey(t *testing.T) wgtypes.Key {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestPeerDiffNeverReplacesAllPeers(t *testing.T) {
	a, b, c := mustKey(t).PublicKey(), mustKey(t).PublicKey(), mustKey(t).PublicKey()
	have := []wgtypes.Peer{{PublicKey: a}, {PublicKey: b}}
	want := []Peer{
		{PublicKey: b, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.3/32")}},
		{PublicKey: c, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.4/32")}},
	}
	cfg := peerDiff(have, want)
	if cfg.ReplacePeers {
		t.Fatal("ReplacePeers would drop every live session")
	}
	got := map[wgtypes.Key]wgtypes.PeerConfig{}
	for _, p := range cfg.Peers {
		got[p.PublicKey] = p
	}
	if len(got) != 3 || !got[a].Remove || got[b].Remove || got[c].Remove {
		t.Fatalf("diff = %+v; want remove a, upsert b and c", cfg.Peers)
	}
	if !got[b].ReplaceAllowedIPs || len(got[b].AllowedIPs) != 1 {
		t.Fatalf("b must have its allowed IPs replaced exactly: %+v", got[b])
	}
}

func TestConfigNeverPrintsPrivateKey(t *testing.T) {
	k := mustKey(t)
	cfg := Config{Name: "hl0", PrivateKey: k}
	var sb strings.Builder
	slog.New(slog.NewTextHandler(&sb, nil)).Info("cfg", "config", cfg)
	for _, out := range []string{sb.String(), fmt.Sprint(cfg), fmt.Sprintf("%v %+v %s", cfg, cfg, cfg)} {
		if strings.Contains(out, k.String()) {
			t.Fatalf("private key leaked: %s", out)
		}
		if !strings.Contains(out, k.PublicKey().String()) {
			t.Fatalf("public key missing from: %s", out)
		}
	}
}

func TestValidate(t *testing.T) {
	k := mustKey(t)
	p := mustKey(t).PublicKey()
	ok := Config{Name: "hl0", MTU: 1420, PrivateKey: k, ListenPort: 51820,
		Peers: []Peer{{PublicKey: p, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.2/32")}}}}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid config: %v", err)
	}
	bad := map[string]func(*Config){
		"name":         func(c *Config) { c.Name = "hl 0" },
		"mtu":          func(c *Config) { c.MTU = 9000 },
		"no key":       func(c *Config) { c.PrivateKey = wgtypes.Key{} },
		"self as peer": func(c *Config) { c.Peers[0].PublicKey = k.PublicKey() },
		"dup key": func(c *Config) {
			c.Peers = append(c.Peers, Peer{PublicKey: p, AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.3/32")}})
		},
		"shared ip": func(c *Config) {
			c.Peers = append(c.Peers, Peer{PublicKey: mustKey(t).PublicKey(), AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.77.0.2/32")}})
		},
		"unmasked": func(c *Config) { c.Peers[0].AllowedIPs = []netip.Prefix{netip.MustParsePrefix("10.77.0.2/24")} },
	}
	for name, mutate := range bad {
		c := ok
		c.Peers = append([]Peer(nil), ok.Peers...)
		mutate(&c)
		if c.Validate() == nil {
			t.Errorf("%s: Validate = nil, want error", name)
		}
	}
}
