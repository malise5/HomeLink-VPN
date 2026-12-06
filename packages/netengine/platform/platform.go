// Package platform detects host capabilities that select HomeLink's adapters:
// operating-system family, firewall frontend, and kernel WireGuard support.
// Detection is read-only and works without root.
package platform

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os/exec"
	"path"
	"slices"
	"strconv"
	"strings"
)

// Family is an OS family with a HomeLink adapter.
type Family string

const (
	FamilyArch    Family = "arch"
	FamilyUbuntu  Family = "ubuntu"
	FamilyUnknown Family = "unknown"
)

// OSInfo is parsed from os-release(5).
type OSInfo struct {
	ID         string
	IDLike     []string
	VersionID  string
	PrettyName string
}

// Family maps the OS to a supported adapter family.
func (o OSInfo) Family() Family {
	ids := append([]string{o.ID}, o.IDLike...)
	switch {
	case slices.Contains(ids, "arch"):
		return FamilyArch
	case o.ID == "ubuntu":
		return FamilyUbuntu
	default:
		return FamilyUnknown
	}
}

// Supported reports whether the OS is a supported gateway platform.
func (o OSInfo) Supported() bool {
	switch o.Family() {
	case FamilyArch:
		return true
	case FamilyUbuntu:
		return o.VersionID == "24.04"
	default:
		return false
	}
}

// ParseOSRelease parses os-release key=value lines.
func ParseOSRelease(r io.Reader) (OSInfo, error) {
	var o OSInfo
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if uq, err := strconv.Unquote(val); err == nil {
			val = uq
		} else {
			val = strings.Trim(val, `'"`)
		}
		switch key {
		case "ID":
			o.ID = val
		case "ID_LIKE":
			o.IDLike = strings.Fields(val)
		case "VERSION_ID":
			o.VersionID = val
		case "PRETTY_NAME":
			o.PrettyName = val
		}
	}
	if err := sc.Err(); err != nil {
		return OSInfo{}, err
	}
	if o.ID == "" {
		return OSInfo{}, errors.New("os-release has no ID")
	}
	return o, nil
}

// ReadOSInfo reads /etc/os-release, falling back to /usr/lib/os-release.
func ReadOSInfo(root fs.FS) (OSInfo, error) {
	for _, p := range []string{"etc/os-release", "usr/lib/os-release"} {
		f, err := root.Open(p)
		if err != nil {
			continue
		}
		defer f.Close()
		return ParseOSRelease(f)
	}
	return OSInfo{}, errors.New("no os-release file found")
}

// WireGuardKernel reports whether the running kernel can provide WireGuard:
// already loaded/built in (/sys/module/wireguard) or available as a module.
func WireGuardKernel(root fs.FS, release string) (bool, error) {
	if _, err := fs.Stat(root, "sys/module/wireguard"); err == nil {
		return true, nil
	}
	if release == "" || strings.ContainsAny(release, "/\x00") {
		return false, fmt.Errorf("invalid kernel release %q", release)
	}
	for _, name := range []string{"modules.builtin", "modules.dep"} {
		for _, base := range []string{"lib/modules", "usr/lib/modules"} {
			f, err := root.Open(path.Join(base, release, name))
			if err != nil {
				continue
			}
			found, err := containsModule(f, "wireguard")
			f.Close()
			if err != nil {
				return false, err
			}
			if found {
				return true, nil
			}
		}
	}
	return false, nil
}

func containsModule(r io.Reader, module string) (bool, error) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		entry, _, _ := strings.Cut(sc.Text(), ":")
		base := path.Base(strings.TrimSpace(entry))
		if name, _, _ := strings.Cut(base, ".ko"); name == module && strings.Contains(base, ".ko") {
			return true, nil
		}
	}
	return false, sc.Err()
}

// FirewallFrontend is the host's primary firewall manager, which HomeLink must
// cooperate with to permit tunnel traffic.
type FirewallFrontend string

const (
	FrontendNftables  FirewallFrontend = "nftables" // no manager; HomeLink's table suffices
	FrontendUFW       FirewallFrontend = "ufw"
	FrontendFirewalld FirewallFrontend = "firewalld"
)

// ServiceState reports systemd unit activity. It exists for testability.
type ServiceState interface {
	IsActive(ctx context.Context, unit string) (bool, error)
}

// Systemctl queries systemd with "systemctl is-active", which needs no root.
type Systemctl struct{}

// IsActive implements ServiceState.
func (Systemctl) IsActive(ctx context.Context, unit string) (bool, error) {
	out, err := exec.CommandContext(ctx, "systemctl", "is-active", unit).Output()
	state := strings.TrimSpace(string(out))
	if state == "active" {
		return true, nil
	}
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		return false, fmt.Errorf("systemctl is-active %s: %w", unit, err)
	}
	return false, nil
}

// Services summarizes services that affect HomeLink's firewall integration.
type Services struct {
	Frontend  FirewallFrontend
	Docker    bool // Docker installs a DROP policy on the iptables FORWARD chain
	Tailscale bool
}

// DetectServices determines the firewall frontend and coexisting services.
// Running ufw and firewalld together is unsupported and returns an error.
func DetectServices(ctx context.Context, s ServiceState) (Services, error) {
	active := map[string]bool{}
	for _, unit := range []string{"ufw", "firewalld", "docker", "tailscaled"} {
		ok, err := s.IsActive(ctx, unit)
		if err != nil {
			return Services{}, err
		}
		active[unit] = ok
	}
	out := Services{Frontend: FrontendNftables, Docker: active["docker"], Tailscale: active["tailscaled"]}
	switch {
	case active["ufw"] && active["firewalld"]:
		return out, errors.New("both ufw and firewalld are active; HomeLink supports exactly one firewall manager")
	case active["ufw"]:
		out.Frontend = FrontendUFW
	case active["firewalld"]:
		out.Frontend = FrontendFirewalld
	}
	return out, nil
}
