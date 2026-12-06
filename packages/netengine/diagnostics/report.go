// Package diagnostics produces HomeLink's read-only host readiness report.
// It never changes host state and needs no root.
package diagnostics

import (
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

// Status of a single check.
type Status string

const (
	OK   Status = "ok"
	Info Status = "info"
	Warn Status = "warn"
	Fail Status = "fail"
)

// Check is one line of the report.
type Check struct {
	ID     string `json:"id"`
	Status Status `json:"status"`
	Detail string `json:"detail"`
	// Action, when set, tells the owner what would resolve a warning or
	// failure. HomeLink never performs it automatically.
	Action string `json:"action,omitempty"`
}

// Facts are the detected values installers and netd consume.
type Facts struct {
	OSID             string       `json:"os_id"`
	OSPrettyName     string       `json:"os_pretty_name"`
	OSFamily         string       `json:"os_family"`
	Kernel           string       `json:"kernel"`
	WireGuardKernel  bool         `json:"wireguard_kernel"`
	FirewallFrontend string       `json:"firewall_frontend"`
	Docker           bool         `json:"docker"`
	Tailscale        bool         `json:"tailscale"`
	UplinkIface      string       `json:"uplink_iface,omitempty"`
	UplinkGateway    netip.Addr   `json:"uplink_gateway,omitzero"`
	HomeLAN          netip.Prefix `json:"home_lan,omitzero"`
	TunnelPrefix     netip.Prefix `json:"tunnel_prefix_candidate,omitzero"`
	IPv4Forwarding   bool         `json:"ipv4_forwarding"`
	GlobalIPv6       bool         `json:"global_ipv6"`
}

// Report is the full diagnostic result.
type Report struct {
	Facts  Facts   `json:"facts"`
	Checks []Check `json:"checks"`
}

// Ready reports whether no check failed.
func (r Report) Ready() bool {
	for _, c := range r.Checks {
		if c.Status == Fail {
			return false
		}
	}
	return true
}

func (r *Report) add(id string, s Status, detail, action string) {
	r.Checks = append(r.Checks, Check{ID: id, Status: s, Detail: detail, Action: action})
}

// WriteText renders the report for humans.
func (r Report) WriteText(w io.Writer) error {
	var b strings.Builder
	b.WriteString("HomeLink gateway readiness (read-only)\n\n")
	for _, c := range r.Checks {
		fmt.Fprintf(&b, "[%-4s] %-20s %s\n", strings.ToUpper(string(c.Status)), c.ID, c.Detail)
		if c.Action != "" {
			fmt.Fprintf(&b, "       %-20s -> %s\n", "", c.Action)
		}
	}
	if r.Ready() {
		b.WriteString("\nResult: no blocking issues.\n")
	} else {
		b.WriteString("\nResult: blocking issues found (FAIL).\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// WiFiAutoconnectProblem explains why a NetworkManager Wi-Fi connection with
// these connection.permissions and psk-flags values cannot connect before a
// user logs in, or returns "" if it can.
func WiFiAutoconnectProblem(permissions, pskFlags string) string {
	if strings.TrimSpace(permissions) != "" {
		return "is available only to " + strings.ReplaceAll(strings.TrimSpace(permissions), "\\:", ":")
	}
	flags, err := strconv.Atoi(strings.TrimSpace(pskFlags))
	if err != nil {
		return "" // open network or flags not reported
	}
	if flags&0x1 != 0 { // NM_SETTING_SECRET_FLAG_AGENT_OWNED
		return "keeps its password in a user's keyring"
	}
	if flags&0x2 != 0 { // NM_SETTING_SECRET_FLAG_NOT_SAVED
		return "asks for its password every time"
	}
	return ""
}
