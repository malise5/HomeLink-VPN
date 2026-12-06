package firewall

import (
	"context"
	"errors"
	"flag"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files")

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func addr(s string) netip.Addr  { return netip.MustParseAddr(s) }

func basePolicy() Policy {
	return Policy{
		TunnelIface: "hl0",
		UplinkIface: "wlan0",
		TunnelV4:    pfx("10.77.0.0/24"),
		GatewayV4:   addr("10.77.0.1"),
		HomeLAN:     []netip.Prefix{pfx("192.168.100.0/24")},
		Router:      addr("192.168.100.1"),
		ListenPort:  51820,
		Mark:        0x4c000000,
		MarkMask:    0xff000000,
	}
}

func TestRenderGolden(t *testing.T) {
	cases := map[string]func(*Policy){
		"no_peers": func(*Policy) {},
		"mixed_peers": func(p *Policy) {
			p.TunnelV6 = pfx("fd4c:6b1e:9a20:1::/64")
			p.GatewayV6 = addr("fd4c:6b1e:9a20:1::1")
			// Deliberately unsorted, with a duplicate LAN grant, to prove
			// deterministic output.
			p.Peers = []Peer{
				{TunnelV4: addr("10.77.0.3"), LAN: []netip.Prefix{pfx("192.168.100.20/32"), pfx("192.168.100.20/32")}},
				{TunnelV4: addr("10.77.0.2"), Internet: true},
				{TunnelV4: addr("10.77.0.4"), Internet: true, LAN: []netip.Prefix{pfx("192.168.100.128/25")}},
			}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := basePolicy()
			mutate(&p)
			got, err := Render(p)
			if err != nil {
				t.Fatalf("Render: %v", err)
			}
			path := filepath.Join("testdata", name+".nft")
			if *update {
				if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read golden (run with -update to create): %v", err)
			}
			if got != string(want) {
				t.Errorf("rendered script differs from %s; run with -update after reviewing.\n--- got ---\n%s", path, got)
			}
		})
	}
}

func TestRenderEnforcesSecurityInvariants(t *testing.T) {
	p := basePolicy()
	p.Peers = []Peer{{TunnelV4: addr("10.77.0.2"), Internet: true}}
	script, err := Render(p)
	if err != nil {
		t.Fatal(err)
	}
	mustContain := []string{
		"delete table inet homelink",                            // atomic replace, never flush ruleset
		`oifname "hl0" counter drop comment "client isolation"`, // peers cannot reach each other
		"ip daddr @always_blocked4 counter drop",                // router admin
		"elements = { 192.168.100.1/32 }",                       // ...is the router
		`oifname != "wlan0" counter drop`,                       // uplink pinning
		"ip daddr @nonpublic4 counter drop",                     // LAN needs a grant
		`counter drop comment "default deny"`,
		`counter drop comment "gateway services are not reachable from the tunnel"`,
		"meta nfproto ipv6 counter reject",
		`iifname "wlan0" udp dport 51820 meta mark set meta mark & 0x00ffffff | 0x4c000000`,
	}
	for _, s := range mustContain {
		if !strings.Contains(script, s) {
			t.Errorf("script missing %q", s)
		}
	}
	if strings.Contains(script, "flush ruleset") {
		t.Error("script must never flush the whole ruleset")
	}
	// The LAN accept must come before the private-destination drop, and the
	// router drop before both, or grants would be ineffective or too broad.
	iRouter := strings.Index(script, "@always_blocked4 counter drop")
	iLAN := strings.Index(script, "@peers_lan4 oifname")
	iPriv := strings.Index(script, "@nonpublic4 counter drop")
	iInet := strings.Index(script, "@peers_internet4 accept")
	if !(iRouter < iLAN && iLAN < iPriv && iPriv < iInet) {
		t.Errorf("rule order wrong: router=%d lan=%d private=%d internet=%d", iRouter, iLAN, iPriv, iInet)
	}
}

func TestValidateRejects(t *testing.T) {
	cases := map[string]func(*Policy){
		"bad tunnel iface":        func(p *Policy) { p.TunnelIface = `hl0"; flush ruleset; "` },
		"same ifaces":             func(p *Policy) { p.UplinkIface = "hl0" },
		"public tunnel prefix":    func(p *Policy) { p.TunnelV4 = pfx("8.8.8.0/24"); p.GatewayV4 = addr("8.8.8.1") },
		"unmasked tunnel prefix":  func(p *Policy) { p.TunnelV4 = pfx("10.77.0.5/24") },
		"gateway is network addr": func(p *Policy) { p.GatewayV4 = addr("10.77.0.0") },
		"gateway is broadcast":    func(p *Policy) { p.GatewayV4 = addr("10.77.0.255") },
		"gateway outside":         func(p *Policy) { p.GatewayV4 = addr("10.78.0.1") },
		"lan overlaps tunnel":     func(p *Policy) { p.HomeLAN = append(p.HomeLAN, pfx("10.77.0.0/16")) },
		"router outside lan":      func(p *Policy) { p.Router = addr("192.168.1.1") },
		"v6 not ula":              func(p *Policy) { p.TunnelV6 = pfx("2001:db8::/64"); p.GatewayV6 = addr("2001:db8::1") },
		"no listen port":          func(p *Policy) { p.ListenPort = 0 },
		"mark outside mask":       func(p *Policy) { p.Mark = 0x1 },
		"peer outside tunnel":     func(p *Policy) { p.Peers = []Peer{{TunnelV4: addr("10.78.0.2")}} },
		"peer is gateway":         func(p *Policy) { p.Peers = []Peer{{TunnelV4: addr("10.77.0.1")}} },
		"duplicate peer":          func(p *Policy) { p.Peers = []Peer{{TunnelV4: addr("10.77.0.2")}, {TunnelV4: addr("10.77.0.2")}} },
		"lan grant outside homelan": func(p *Policy) {
			p.Peers = []Peer{{TunnelV4: addr("10.77.0.2"), LAN: []netip.Prefix{pfx("172.18.0.0/16")}}}
		},
		"lan grant wider than homelan": func(p *Policy) {
			p.Peers = []Peer{{TunnelV4: addr("10.77.0.2"), LAN: []netip.Prefix{pfx("192.168.0.0/16")}}}
		},
		"lan grant includes router": func(p *Policy) {
			p.Peers = []Peer{{TunnelV4: addr("10.77.0.2"), LAN: []netip.Prefix{pfx("192.168.100.0/24")}}}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			p := basePolicy()
			mutate(&p)
			if _, err := Render(p); err == nil {
				t.Fatal("Render succeeded, want validation error")
			}
		})
	}
}

type fakeRunner struct {
	calls   [][]string
	failOn  string // fail when args contain this
	outputs map[string]string
}

func (f *fakeRunner) Run(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
	call := append([]string{name}, args...)
	f.calls = append(f.calls, call)
	joined := strings.Join(args, " ")
	if f.failOn != "" && strings.Contains(joined, f.failOn) {
		return nil, errors.New("boom")
	}
	return []byte(f.outputs[joined]), nil
}

func TestApplyDoesNotCommitWhenCheckFails(t *testing.T) {
	f := &fakeRunner{failOn: "--check"}
	n := Nft{Runner: f}
	if err := n.Apply(context.Background(), "x"); err == nil {
		t.Fatal("Apply succeeded, want error")
	}
	if len(f.calls) != 1 {
		t.Fatalf("got %d calls, want only the check: %v", len(f.calls), f.calls)
	}
}

func TestSnapshot(t *testing.T) {
	f := &fakeRunner{outputs: map[string]string{
		"list tables inet":         "table inet filter\ntable inet homelink\n",
		"list table inet homelink": "table inet homelink {\n}\n",
	}}
	got, ok, err := Nft{Runner: f}.Snapshot(context.Background())
	if err != nil || !ok || got != "table inet homelink {\n}\n" {
		t.Fatalf("Snapshot = %q, %v, %v", got, ok, err)
	}

	f = &fakeRunner{outputs: map[string]string{"list tables inet": "table inet homelinkx\n"}}
	if _, ok, err := (Nft{Runner: f}).Snapshot(context.Background()); ok || err != nil {
		t.Fatalf("Snapshot of absent table = %v, %v; want false, nil", ok, err)
	}
}
