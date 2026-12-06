package diagnostics

import (
	"strings"
	"testing"
)

func TestReportReadyAndText(t *testing.T) {
	var r Report
	r.add("os", OK, "Arch Linux", "")
	r.add("tool-wg", Warn, "wg not installed", "Install the wireguard-tools package")
	if !r.Ready() {
		t.Fatal("warnings must not make the report not-ready")
	}
	var sb strings.Builder
	if err := r.WriteText(&sb); err != nil {
		t.Fatal(err)
	}
	out := sb.String()
	for _, want := range []string{"[OK  ] os", "[WARN] tool-wg", "-> Install the wireguard-tools package", "no blocking issues"} {
		if !strings.Contains(out, want) {
			t.Errorf("text report missing %q:\n%s", want, out)
		}
	}

	r.add("uplink", Fail, "no uplink", "")
	if r.Ready() {
		t.Fatal("a failed check must make the report not-ready")
	}
	sb.Reset()
	_ = r.WriteText(&sb)
	if !strings.Contains(sb.String(), "blocking issues found") {
		t.Errorf("expected blocking result:\n%s", sb.String())
	}
}

func TestWiFiAutoconnectProblem(t *testing.T) {
	cases := []struct{ perms, flags, want string }{
		{"", "0", ""},
		{"", "", ""},
		{`user\:malise`, "1", "is available only to user:malise"},
		{"", "1", "keeps its password in a user's keyring"},
		{"", "2", "asks for its password every time"},
	}
	for _, c := range cases {
		if got := WiFiAutoconnectProblem(c.perms, c.flags); got != c.want {
			t.Errorf("(%q, %q) = %q, want %q", c.perms, c.flags, got, c.want)
		}
	}
}
