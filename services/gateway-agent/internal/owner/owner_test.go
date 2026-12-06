package owner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCreateLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "etc", "owner.key")
	priv, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Create(path); err == nil {
		t.Fatal("Create must refuse to overwrite")
	}
	fi, _ := os.Stat(path)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	if di, _ := os.Stat(filepath.Dir(path)); di.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", di.Mode().Perm())
	}
	got, err := Load(path)
	if err != nil || !got.Equal(priv) {
		t.Fatalf("Load = %v", err)
	}

	_ = os.Chmod(path, 0o640)
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "must not be accessible") {
		t.Fatalf("group-readable key accepted: %v", err)
	}
}

func TestLoadErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := Load(filepath.Join(dir, "missing")); err == nil || !strings.Contains(err.Error(), "homelinkctl init") {
		t.Fatalf("missing: %v", err)
	}
	bad := filepath.Join(dir, "bad")
	secret := "bm90LWEta2V5LWJ1dC1zZWNyZXQ="
	_ = os.WriteFile(bad, []byte(secret), 0o600)
	if _, err := Load(bad); err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("malformed: %v", err)
	}
}
