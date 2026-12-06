package main

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/malise5/HomeLink-VPN/packages/netengine/routing"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/enforce"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/state"
)

type testCLI struct {
	e        *env
	out, err bytes.Buffer
	notified int
}

func newTestCLI(t *testing.T) *testCLI {
	t.Helper()
	dir := t.TempDir()
	stateDir := filepath.Join(dir, "state")
	if err := os.Mkdir(stateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	c := &testCLI{}
	c.e = &env{
		stdout: &c.out, stderr: &c.err,
		store:        state.Store{Dir: stateDir},
		ownerKeyPath: filepath.Join(dir, "etc", "owner.key"),
		isRoot:       func() bool { return true },
		detectHost: func(string) (enforce.Host, error) {
			return enforce.Host{
				Uplink:  routing.Uplink{Iface: "wlan0", Gateway: netip.MustParseAddr("192.168.100.1")},
				HomeLAN: netip.MustParsePrefix("192.168.100.0/24"),
			}, nil
		},
		hostPrefixes: func() ([]netip.Prefix, error) {
			return []netip.Prefix{netip.MustParsePrefix("10.77.0.0/16"), netip.MustParsePrefix("192.168.100.0/24")}, nil
		},
		now: func() time.Time { return time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC) },
	}
	c.e.notifyDaemon = func() string { c.notified++; return "notified." }
	return c
}

// run executes one gateway command, resetting captured output.
func (c *testCLI) run(t *testing.T, args ...string) int {
	t.Helper()
	c.out.Reset()
	c.err.Reset()
	switch args[0] {
	case "init":
		return c.e.cmdInit(args[1:])
	case "device":
		return c.e.cmdDevice(args[1:])
	case "status":
		return c.e.cmdStatus(args[1:])
	}
	t.Fatalf("unknown command %v", args)
	return 0
}

func TestGatewayCommands(t *testing.T) {
	c := newTestCLI(t)
	if code := c.run(t, "init", "--endpoint", "203.0.113.7"); code != 0 {
		t.Fatalf("init: %d %s", code, c.err.String())
	}
	// 10.77.0.0/16 is "in use" on the host, so the allocator moves on.
	if !strings.Contains(c.out.String(), "10.78.0.0/24") || !strings.Contains(c.out.String(), "wlan0") {
		t.Fatalf("init output:\n%s", c.out.String())
	}

	k, _ := wgtypes.GeneratePrivateKey()
	if code := c.run(t, "device", "add", "phone", "--pubkey", k.PublicKey().String(), "--internet", "--expires", "24h"); code != 0 {
		t.Fatalf("add: %d %s", code, c.err.String())
	}
	if !strings.Contains(c.out.String(), "Address = 10.78.0.2/32") || !strings.Contains(c.out.String(), "Endpoint = 203.0.113.7:51820") ||
		!strings.Contains(c.out.String(), "PrivateKey = <paste") || c.notified != 1 {
		t.Fatalf("add output:\n%s\n%s", c.out.String(), c.err.String())
	}

	if code := c.run(t, "device", "add", "laptop", "--generate-key", "--lan", "192.168.100.20"); code != 0 {
		t.Fatalf("add generated: %d %s", code, c.err.String())
	}
	if strings.Contains(c.out.String(), "<paste") || !strings.Contains(c.err.String(), "shown only once") ||
		!strings.Contains(c.out.String(), "AllowedIPs = 192.168.100.20/32") {
		t.Fatalf("generated output:\n%s\n%s", c.out.String(), c.err.String())
	}

	if code := c.run(t, "device", "list", "--json"); code != 0 {
		t.Fatalf("list: %d %s", code, c.err.String())
	}
	var views []deviceView
	if err := json.Unmarshal(c.out.Bytes(), &views); err != nil || len(views) != 2 || !views[0].Active || !views[1].Active {
		t.Fatalf("list: %v %s", err, c.out.String())
	}

	if code := c.run(t, "device", "config", "PHONE"); code != 0 || !strings.Contains(c.out.String(), "10.78.0.2/32") {
		t.Fatalf("config: %d %s", code, c.err.String())
	}
	// The stored state never holds a device private key.
	stored, _ := os.ReadFile(filepath.Join(c.e.store.Dir, "grants.json"))
	if strings.Contains(string(stored), "PrivateKey") || strings.Contains(string(stored), "private") {
		t.Fatal("device key material in grants.json")
	}

	if code := c.run(t, "device", "revoke", "phone"); code != 0 || c.notified != 3 {
		t.Fatalf("revoke: %d %s (notified %d)", code, c.err.String(), c.notified)
	}
	if code := c.run(t, "status"); code != 0 || strings.Contains(c.out.String(), "phone") || !strings.Contains(c.out.String(), "laptop") {
		t.Fatalf("status: %d\n%s%s", code, c.out.String(), c.err.String())
	}
}

func TestGatewayCommandErrors(t *testing.T) {
	c := newTestCLI(t)
	cases := []struct {
		args []string
		code int
		msg  string
	}{
		{[]string{"status"}, 1, "not initialized"},
		{[]string{"device", "add", "x"}, 2, "usage:"},
		{[]string{"device", "add", "x", "--pubkey", "k", "--generate-key"}, 2, "usage:"},
		{[]string{"device", "add", "x", "--pubkey", "not-a-key"}, 1, "not a valid WireGuard public key"},
		{[]string{"device", "add", "x", "--generate-key", "--lan", "192.168.100.5/24"}, 1, "invalid LAN subnet"},
		{[]string{"device", "bogus"}, 2, "unknown device command"},
		{[]string{"init", "--dns", "x"}, 1, "invalid address"},
	}
	for _, tc := range cases {
		code := c.run(t, tc.args...)
		if code != tc.code || !strings.Contains(c.out.String()+c.err.String(), tc.msg) {
			t.Errorf("%v = %d, output %q%q", tc.args, code, c.out.String(), c.err.String())
		}
	}

	c.e.isRoot = func() bool { return false }
	if code := c.run(t, "init"); code != 1 || !strings.Contains(c.err.String(), "must run as root") {
		t.Fatalf("non-root init: %d %s", code, c.err.String())
	}
}
