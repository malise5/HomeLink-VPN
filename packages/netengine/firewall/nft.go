package firewall

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// Runner executes a program with stdin and returns its combined output.
// It exists so tests can substitute a fake.
type Runner interface {
	Run(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)
}

// ExecRunner runs real programs.
type ExecRunner struct{}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, bytes.TrimSpace(out))
	}
	return out, nil
}

// Nft applies HomeLink scripts with the nft binary. Scripts are fed on stdin;
// nft parses and commits each one as a single kernel transaction.
type Nft struct {
	// Path is the nft binary; "nft" (resolved via PATH) when empty.
	Path   string
	Runner Runner
}

// NewNft returns an Nft that runs the system nft binary.
func NewNft() Nft { return Nft{Path: "nft", Runner: ExecRunner{}} }

func (n Nft) run(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	path := n.Path
	if path == "" {
		path = "nft"
	}
	return n.Runner.Run(ctx, stdin, path, args...)
}

// Check validates a script against the running kernel without committing it.
func (n Nft) Check(ctx context.Context, script string) error {
	_, err := n.run(ctx, []byte(script), "--check", "--file", "-")
	return err
}

// Apply validates and then commits a script. Nothing is committed when
// validation fails.
func (n Nft) Apply(ctx context.Context, script string) error {
	if err := n.Check(ctx, script); err != nil {
		return fmt.Errorf("validate: %w", err)
	}
	if _, err := n.run(ctx, []byte(script), "--file", "-"); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// Snapshot returns the current HomeLink table listing, and false if the table
// does not exist. Feed it to RestoreScript to roll back.
func (n Nft) Snapshot(ctx context.Context) (string, bool, error) {
	out, err := n.run(ctx, nil, "list", "tables", Family)
	if err != nil {
		return "", false, err
	}
	if !hasTable(string(out)) {
		return "", false, nil
	}
	out, err = n.run(ctx, nil, "list", "table", Family, Table)
	if err != nil {
		return "", false, err
	}
	return string(out), true, nil
}

// Remove deletes the HomeLink table if present.
func (n Nft) Remove(ctx context.Context) error {
	return n.Apply(ctx, RemoveScript())
}

func hasTable(listing string) bool {
	want := "table " + Family + " " + Table
	for line := range strings.Lines(listing) {
		if strings.TrimSpace(line) == want {
			return true
		}
	}
	return false
}
