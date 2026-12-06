package platform

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"
)

func TestParseOSRelease(t *testing.T) {
	cases := []struct {
		name, in   string
		family     Family
		supported  bool
		prettyName string
	}{
		{"arch", "NAME=\"Arch Linux\"\nPRETTY_NAME=\"Arch Linux\"\nID=arch\nBUILD_ID=rolling\n", FamilyArch, true, "Arch Linux"},
		{"ubuntu 24.04", "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nID_LIKE=debian\n", FamilyUbuntu, true, "Ubuntu 24.04.1 LTS"},
		{"ubuntu 22.04", "VERSION_ID=\"22.04\"\nID=ubuntu\n", FamilyUbuntu, false, ""},
		{"endeavouros", "ID=endeavouros\nID_LIKE=arch\n", FamilyArch, true, ""},
		{"fedora", "# comment\nID=fedora\nVERSION_ID=42\n", FamilyUnknown, false, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o, err := ParseOSRelease(strings.NewReader(c.in))
			if err != nil {
				t.Fatal(err)
			}
			if o.Family() != c.family || o.Supported() != c.supported || o.PrettyName != c.prettyName {
				t.Fatalf("got %+v family=%s supported=%v", o, o.Family(), o.Supported())
			}
		})
	}
	if _, err := ParseOSRelease(strings.NewReader("NAME=x\n")); err == nil {
		t.Fatal("missing ID should fail")
	}
}

func TestReadOSInfoFallback(t *testing.T) {
	root := fstest.MapFS{"usr/lib/os-release": {Data: []byte("ID=arch\n")}}
	o, err := ReadOSInfo(root)
	if err != nil || o.ID != "arch" {
		t.Fatalf("ReadOSInfo = %+v, %v", o, err)
	}
}

func TestWireGuardKernel(t *testing.T) {
	const rel = "7.1.4-arch1-1"
	cases := map[string]struct {
		fs   fstest.MapFS
		want bool
	}{
		"loaded": {fstest.MapFS{"sys/module/wireguard/refcnt": {}}, true},
		"module": {fstest.MapFS{"lib/modules/" + rel + "/modules.dep": {Data: []byte(
			"kernel/drivers/net/tun.ko.zst:\nkernel/drivers/net/wireguard/wireguard.ko.zst: kernel/lib/crypto/libchacha.ko.zst\n")}}, true},
		"builtin": {fstest.MapFS{"usr/lib/modules/" + rel + "/modules.builtin": {Data: []byte("kernel/drivers/net/wireguard/wireguard.ko\n")}}, true},
		"absent": {fstest.MapFS{"lib/modules/" + rel + "/modules.dep": {Data: []byte(
			"kernel/drivers/net/wireguardx.ko.zst:\nkernel/net/wireguard_extra/foo.ko:\n")}}, false},
	}
	for name, c := range cases {
		got, err := WireGuardKernel(c.fs, rel)
		if err != nil || got != c.want {
			t.Errorf("%s: got %v, %v; want %v", name, got, err, c.want)
		}
	}
	if _, err := WireGuardKernel(fstest.MapFS{}, "../../etc"); err == nil {
		t.Error("path traversal in release should be rejected")
	}
}

type fakeServices map[string]bool

func (f fakeServices) IsActive(_ context.Context, unit string) (bool, error) { return f[unit], nil }

func TestDetectServices(t *testing.T) {
	// Arch gateway as inspected: ufw + docker + tailscale.
	s, err := DetectServices(context.Background(), fakeServices{"ufw": true, "docker": true, "tailscaled": true})
	if err != nil || s.Frontend != FrontendUFW || !s.Docker || !s.Tailscale {
		t.Fatalf("arch: %+v, %v", s, err)
	}
	s, err = DetectServices(context.Background(), fakeServices{})
	if err != nil || s.Frontend != FrontendNftables {
		t.Fatalf("plain ubuntu server: %+v, %v", s, err)
	}
	if _, err := DetectServices(context.Background(), fakeServices{"ufw": true, "firewalld": true}); err == nil {
		t.Fatal("ufw+firewalld should be rejected")
	}
}
