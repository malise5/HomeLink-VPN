package ufw

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type fakeUFW struct {
	calls   []string
	outputs map[string]string
	fail    map[string]bool
}

func (f *fakeUFW) Run(_ context.Context, _ []byte, _ string, args ...string) ([]byte, error) {
	call := strings.Join(args, " ")
	f.calls = append(f.calls, call)
	if f.fail[call] {
		return []byte(f.outputs[call]), errors.New("exit status 1")
	}
	return []byte(f.outputs[call]), nil
}

func TestRules(t *testing.T) {
	rules, err := Rules("hl0", 41234)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{rules[0].String(), rules[1].String()}
	want := []string{"allow 41234/udp comment homelink", "route allow in on hl0 comment homelink"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("rules = %q", got)
	}
	if _, err := Rules("hl0; reboot", 1); err == nil {
		t.Fatal("unsafe interface accepted")
	}
	if _, err := Rules("hl0", 0); err == nil {
		t.Fatal("port 0 accepted")
	}
}

func TestAddRecordsOnlyRulesItAdded(t *testing.T) {
	rules, _ := Rules("hl0", 41234)
	f := &fakeUFW{outputs: map[string]string{
		"allow 41234/udp comment homelink":       "Rule added\nRule added (v6)\n",
		"route allow in on hl0 comment homelink": "Skipping adding existing rule\nSkipping adding existing rule (v6)\n",
	}}
	u := UFW{Runner: f}
	applied, err := u.Add(context.Background(), rules)
	if err != nil {
		t.Fatal(err)
	}
	if !applied[0].Added || applied[1].Added {
		t.Fatalf("applied = %+v", applied)
	}

	f.calls = nil
	if err := u.Delete(context.Background(), applied); err != nil {
		t.Fatal(err)
	}
	// Only the rule HomeLink added is deleted, matched without its comment.
	if strings.Join(f.calls, "|") != "delete allow 41234/udp" {
		t.Fatalf("delete calls = %q", f.calls)
	}
}

func TestDeleteToleratesMissingRule(t *testing.T) {
	f := &fakeUFW{
		outputs: map[string]string{"delete allow 41234/udp": "Could not delete non-existent rule\n"},
		fail:    map[string]bool{"delete allow 41234/udp": true},
	}
	u := UFW{Runner: f}
	if err := u.Delete(context.Background(), []Applied{{Rule: Rule{"allow", "41234/udp", "comment", "homelink"}, Added: true}}); err != nil {
		t.Fatalf("missing rule should not fail: %v", err)
	}
}

func TestDeleteUsesUFWSyntaxPerRuleType(t *testing.T) {
	rules, _ := Rules("hl0", 41234)
	f := &fakeUFW{}
	u := UFW{Runner: f}
	if err := u.Delete(context.Background(), []Applied{{Rule: rules[0], Added: true}, {Rule: rules[1], Added: true}}); err != nil {
		t.Fatal(err)
	}
	want := "delete allow 41234/udp|route delete allow in on hl0"
	if got := strings.Join(f.calls, "|"); got != want {
		t.Fatalf("delete calls = %q, want %q", got, want)
	}
}
