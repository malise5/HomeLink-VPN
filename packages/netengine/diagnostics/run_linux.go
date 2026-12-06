//go:build linux

package diagnostics

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/malise5/HomeLink-VPN/packages/netengine/platform"
	"github.com/malise5/HomeLink-VPN/packages/netengine/routing"
)

// Run inspects the host. It reads files, netlink dumps and systemd unit state
// only.
func Run(ctx context.Context) Report {
	var r Report
	root := os.DirFS("/")

	if osi, err := platform.ReadOSInfo(root); err != nil {
		r.add("os", Fail, err.Error(), "")
	} else {
		r.Facts.OSID, r.Facts.OSPrettyName, r.Facts.OSFamily = osi.ID, osi.PrettyName, string(osi.Family())
		if osi.Supported() {
			r.add("os", OK, osi.PrettyName, "")
		} else {
			r.add("os", Warn, osi.PrettyName+" is not a supported gateway OS", "Use Arch Linux for the gateway (Ubuntu Server 24.04 LTS support is planned)")
		}
	}

	var uts unix.Utsname
	if err := unix.Uname(&uts); err == nil {
		r.Facts.Kernel = unix.ByteSliceToString(uts.Release[:])
	}
	if ok, err := platform.WireGuardKernel(root, r.Facts.Kernel); err != nil {
		r.add("wireguard-kernel", Fail, err.Error(), "")
	} else if ok {
		r.Facts.WireGuardKernel = true
		r.add("wireguard-kernel", OK, "available in kernel "+r.Facts.Kernel, "")
	} else {
		r.add("wireguard-kernel", Fail, "wireguard module not found for kernel "+r.Facts.Kernel, "Boot a kernel with WireGuard support (in-tree since Linux 5.6)")
	}

	// nft is required: HomeLink applies its firewall table with it. wg is
	// optional: HomeLink configures WireGuard over netlink, and wg(8) only
	// helps an owner inspect the tunnel by hand.
	if p, err := exec.LookPath("nft"); err == nil {
		r.add("tool-nft", OK, p, "")
	} else {
		r.add("tool-nft", Fail, "nft not installed", "Install the nftables package")
	}
	if p, err := exec.LookPath("wg"); err == nil {
		r.add("tool-wg", OK, p, "")
	} else {
		r.add("tool-wg", Info, "wg not installed (optional)", "wireguard-tools adds 'wg show' for manual troubleshooting")
	}

	svc, err := platform.DetectServices(ctx, platform.Systemctl{})
	if err != nil {
		r.add("firewall", Fail, err.Error(), "Disable one of the firewall managers")
	} else {
		r.Facts.FirewallFrontend, r.Facts.Docker, r.Facts.Tailscale = string(svc.Frontend), svc.Docker, svc.Tailscale
		detail := "frontend: " + string(svc.Frontend)
		if svc.Frontend == platform.FrontendNftables {
			r.add("firewall", OK, detail+" (no firewall manager active)", "")
		} else {
			r.add("firewall", Info, detail+"; HomeLink will add tagged allow rules for its interface only", "")
		}
		if svc.Docker {
			r.add("docker", Warn, "Docker is active and sets the iptables FORWARD policy to DROP",
				"With ufw, HomeLink's 'route allow in on <tunnel>' rule lets tunnel traffic through; the manual's connection test (E2) confirms it")
		}
		if svc.Tailscale {
			r.add("tailscale", Info, "Tailscale is active; HomeLink uses non-overlapping table, rule priorities and fwmark", "")
		}
	}

	r.checkRouting()
	if r.Facts.UplinkIface != "" {
		r.checkWiFiAutoconnect(ctx, r.Facts.UplinkIface)
	}

	if v, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); err == nil {
		r.Facts.IPv4Forwarding = strings.TrimSpace(string(v)) == "1"
		if r.Facts.IPv4Forwarding {
			r.add("ipv4-forwarding", Info, "already enabled on this host", "")
		} else {
			r.add("ipv4-forwarding", Info, "disabled; installation will propose enabling it (requires approval)", "")
		}
	}

	if out, err := exec.CommandContext(ctx, "timedatectl", "show", "--property=NTPSynchronized", "--value").Output(); err == nil {
		if strings.TrimSpace(string(out)) == "yes" {
			r.add("time-sync", OK, "NTP synchronized", "")
		} else {
			r.add("time-sync", Warn, "clock not NTP-synchronized; grant expiry depends on correct time", "Enable systemd-timesyncd or chrony")
		}
	}
	return r
}

func (r *Report) checkRouting() {
	routes, err := routing.MainRoutes()
	if err != nil {
		r.add("uplink", Fail, "read routes: "+err.Error(), "")
		return
	}
	up, err := routing.SelectUplink(routes)
	if err != nil {
		r.add("uplink", Fail, err.Error(), "Connect the gateway to the home router (Ethernet preferred)")
		return
	}
	r.Facts.UplinkIface, r.Facts.UplinkGateway = up.Iface, up.Gateway
	r.add("uplink", OK, fmt.Sprintf("%s via %s (metric %d)", up.Iface, up.Gateway, up.Metric), "")

	var competing []string
	for _, rt := range routes {
		if rt.Dst.Bits() == 0 && rt.Iface != up.Iface && rt.Metric < up.Metric {
			competing = append(competing, fmt.Sprintf("%s (%s, metric %d)", rt.Iface, rt.IfaceKind, rt.Metric))
		}
	}
	if lan, ok := routing.HomeLAN(routes, up); ok {
		r.Facts.HomeLAN = lan
	}
	if len(competing) > 0 {
		r.add("default-route", Warn, "a higher-priority default route exists via "+strings.Join(competing, ", "),
			"HomeLink pins its traffic to the uplink with policy routing; strict rp_filter on the uplink may also require src_valid_mark")
	}
	if r.Facts.HomeLAN.IsValid() {
		r.add("home-lan", OK, r.Facts.HomeLAN.String(), "")
	} else {
		r.add("home-lan", Warn, "could not determine the uplink's connected subnet", "")
	}

	if link, err := netlink.LinkByName(up.Iface); err == nil {
		addrs, _ := netlink.AddrList(link, netlink.FAMILY_V6)
		ula := netip.MustParsePrefix("fc00::/7")
		for _, a := range addrs {
			if ip, ok := netip.AddrFromSlice(a.IP); ok && ip.IsGlobalUnicast() && !ula.Contains(ip) {
				r.Facts.GlobalIPv6 = true
			}
		}
	}
	if r.Facts.GlobalIPv6 {
		r.add("ipv6", Info, "uplink has a global IPv6 address; IPv6 egress stays disabled in this version", "")
	} else {
		r.add("ipv6", Info, "no global IPv6 on the uplink; tunnel IPv6 egress is blocked (no leaks)", "")
	}

	if used, err := routing.HostPrefixes(); err != nil {
		r.add("tunnel-prefix", Fail, err.Error(), "")
	} else if p, err := routing.ChooseTunnelPrefix(used); err != nil {
		r.add("tunnel-prefix", Fail, err.Error(), "")
	} else {
		r.Facts.TunnelPrefix = p
		r.add("tunnel-prefix", OK, p.String()+" is free", "")
	}

	rules, rerr := routing.HostRules()
	tables, terr := routing.TablesInUse()
	if rerr != nil || terr != nil {
		r.add("routing-ids", Fail, fmt.Sprintf("read rules/tables: %v %v", rerr, terr), "")
		return
	}
	ids := routing.DefaultIDs
	if c := routing.Conflicts(ids, "hl0", rules, tables); len(c) > 0 {
		r.add("routing-ids", Fail, strings.Join(c, "; "), "Choose alternative table/priority/fwmark values at install")
	} else {
		r.add("routing-ids", OK, fmt.Sprintf("table %d, priorities %d/%d, fwmark %#x/%#x are free", ids.Table, ids.PrefTunnel, ids.PrefMark, ids.Mark, ids.Mask), "")
	}
}

// checkWiFiAutoconnect warns when a Wi-Fi uplink can only connect after a
// user logs in (NetworkManager connection restricted to a user, or its
// password kept in that user's keyring). A gateway must come back online
// unattended after a power cut.
func (r *Report) checkWiFiAutoconnect(ctx context.Context, iface string) {
	if _, err := os.Stat(filepath.Join("/sys/class/net", iface, "wireless")); err != nil {
		return
	}
	conn, err := exec.CommandContext(ctx, "nmcli", "-g", "GENERAL.CONNECTION", "device", "show", iface).Output()
	name := strings.TrimSpace(string(conn))
	if err != nil || name == "" {
		r.add("wifi-autoconnect", Info, "could not read the NetworkManager connection for "+iface, "Make sure the Wi-Fi connects at boot without anyone logging in")
		return
	}
	out, err := exec.CommandContext(ctx, "nmcli", "-g", "connection.permissions,802-11-wireless-security.psk-flags", "connection", "show", name).Output()
	if err != nil {
		r.add("wifi-autoconnect", Info, "could not read Wi-Fi connection "+name, "")
		return
	}
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	for len(lines) < 2 {
		lines = append(lines, "")
	}
	if problem := WiFiAutoconnectProblem(lines[0], lines[1]); problem != "" {
		r.add("wifi-autoconnect", Warn, fmt.Sprintf("Wi-Fi %q %s, so after a reboot the gateway stays offline until someone logs in", name, problem),
			"Make the connection system-wide: see 'Wi-Fi must connect without login' in the HomeLink manual")
		return
	}
	r.add("wifi-autoconnect", OK, fmt.Sprintf("Wi-Fi %q connects at boot without a login", name), "")
}
