// Package owner manages the standalone-mode owner signing key. It lives
// outside the daemon's state directory and is readable only by root, so the
// enforcement daemon can verify grants but never create them.
//
// Phase 2 replaces this with a passkey held on the owner's own device.
package owner

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// DefaultKeyPath is where homelinkctl keeps the owner key.
const DefaultKeyPath = "/etc/homelink/owner.key"

// Create generates a new owner key at path. It refuses to overwrite.
func Create(path string) (ed25519.PrivateKey, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return nil, fmt.Errorf("%s already exists; refusing to replace the owner key", path)
	}
	if err != nil {
		return nil, err
	}
	if _, err := f.WriteString(base64.StdEncoding.EncodeToString(priv.Seed()) + "\n"); err != nil {
		f.Close()
		os.Remove(path)
		return nil, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return nil, err
	}
	return priv, f.Close()
}

// Load reads the owner key, refusing files others can access.
func Load(path string) (ed25519.PrivateKey, error) {
	fi, err := os.Stat(path)
	if errors.Is(err, fs.ErrPermission) {
		return nil, fmt.Errorf("cannot access the owner key %s: run as root", path)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("owner key %s not found: run 'homelinkctl init' first", path)
	}
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("owner key %s must not be accessible by group or others (mode %v)", path, fi.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrPermission) {
		return nil, fmt.Errorf("cannot read the owner key %s: run as root", path)
	}
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("owner key %s is malformed", path) // never echo contents
	}
	return ed25519.NewKeyFromSeed(seed), nil
}
