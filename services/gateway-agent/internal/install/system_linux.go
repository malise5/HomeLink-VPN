//go:build linux

package install

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/malise5/HomeLink-VPN/packages/netengine/firewall"
)

// OS is the real host.
type OS struct{ firewall.ExecRunner }

// ReadFile implements System.
func (OS) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

// CreateFile implements System.
func (OS) CreateFile(path string, data []byte, mode fs.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// WriteFile implements System: atomic replace via a temporary file.
func (OS) WriteFile(path string, data []byte, mode fs.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Remove implements System.
func (OS) Remove(path string) error { return os.Remove(path) }

func sysctlPath(key string) (string, error) {
	if !sysctlKeyRE.MatchString(key) {
		return "", errors.New("invalid sysctl key " + key)
	}
	return "/proc/sys/" + strings.ReplaceAll(key, ".", "/"), nil
}

// ReadSysctl implements System.
func (OS) ReadSysctl(key string) (string, error) {
	p, err := sysctlPath(key)
	if err != nil {
		return "", err
	}
	raw, err := os.ReadFile(p)
	return strings.TrimSpace(string(raw)), err
}

// WriteSysctl implements System.
func (OS) WriteSysctl(key, value string) error {
	p, err := sysctlPath(key)
	if err != nil {
		return err
	}
	return os.WriteFile(p, []byte(value+"\n"), 0o644)
}

var _ System = OS{}
