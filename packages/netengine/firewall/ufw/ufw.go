// Package ufw is the firewall frontend adapter for hosts managed by ufw.
//
// ufw's DROP policies sit in other nftables tables, so HomeLink's own table
// cannot permit tunnel traffic by itself (a drop anywhere wins). This adapter
// adds exactly two tagged ufw rules: accept the WireGuard UDP port, and allow
// routing of traffic arriving on the tunnel interface. HomeLink's table still
// restricts everything about that traffic (destinations, uplink-only egress).
// Rules are install-time changes made by root, recorded so uninstall removes
// only what HomeLink added.
package ufw

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/malise5/HomeLink-VPN/packages/netengine"
	"github.com/malise5/HomeLink-VPN/packages/netengine/firewall"
)

// Comment tags every rule HomeLink adds.
const Comment = "homelink"

// UFW runs the ufw command.
type UFW struct {
	Path   string
	Runner firewall.Runner
}

// New returns a UFW using the system binary.
func New() UFW { return UFW{Path: "ufw", Runner: firewall.ExecRunner{}} }

// Rule is one ufw rule as an argument list (without the leading verb
// modifiers such as "delete").
type Rule []string

func (r Rule) String() string { return strings.Join(r, " ") }

// Rules returns the rules HomeLink needs for a tunnel interface and port.
func Rules(tunnelIface string, port uint16) ([]Rule, error) {
	if err := netengine.ValidateIfName(tunnelIface); err != nil {
		return nil, err
	}
	if port == 0 {
		return nil, fmt.Errorf("listen port must be set")
	}
	return []Rule{
		{"allow", strconv.Itoa(int(port)) + "/udp", "comment", Comment},
		{"route", "allow", "in", "on", tunnelIface, "comment", Comment},
	}, nil
}

// Applied reports, per rule, whether ufw actually added it (false when an
// identical rule already existed and must therefore be left alone).
type Applied struct {
	Rule  Rule
	Added bool
}

// Add adds the rules. ufw is idempotent and reports existing rules as
// "Skipping", which Add records so uninstall never removes a rule the owner
// created.
func (u UFW) Add(ctx context.Context, rules []Rule) ([]Applied, error) {
	var out []Applied
	for _, r := range rules {
		res, err := u.Runner.Run(ctx, nil, u.path(), r...)
		if err != nil {
			return out, fmt.Errorf("ufw %s: %w", r, err)
		}
		out = append(out, Applied{Rule: r, Added: strings.Contains(string(res), "Rule added") || strings.Contains(string(res), "Rule updated")})
	}
	return out, nil
}

// Delete removes rules that Add reported as added. A rule that is already
// gone is not an error.
func (u UFW) Delete(ctx context.Context, applied []Applied) error {
	for _, a := range applied {
		if !a.Added {
			continue
		}
		args := deleteArgs(withoutComment(a.Rule))
		res, err := u.Runner.Run(ctx, nil, u.path(), args...)
		if err != nil && !strings.Contains(string(res), "non-existent rule") {
			return fmt.Errorf("ufw %s: %w", strings.Join(args, " "), err)
		}
	}
	return nil
}

// deleteArgs builds ufw's delete command: "delete RULE" for ordinary rules,
// "route delete RULE" for route rules ("delete route ..." is a syntax error).
func deleteArgs(spec []string) []string {
	if len(spec) > 0 && spec[0] == "route" {
		return append([]string{"route", "delete"}, spec[1:]...)
	}
	return append([]string{"delete"}, spec...)
}

// withoutComment strips "comment <text>": ufw matches rules for deletion by
// their specification, not their comment.
func withoutComment(r Rule) []string {
	for i := 0; i+1 < len(r); i++ {
		if r[i] == "comment" {
			return append(append([]string{}, r[:i]...), r[i+2:]...)
		}
	}
	return r
}

func (u UFW) path() string {
	if u.Path == "" {
		return "ufw"
	}
	return u.Path
}
