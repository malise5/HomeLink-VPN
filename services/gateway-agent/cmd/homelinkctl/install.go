package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/malise5/HomeLink-VPN/packages/netengine/diagnostics"
	"github.com/malise5/HomeLink-VPN/packages/netengine/platform"
	"github.com/malise5/HomeLink-VPN/packages/netengine/routing"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/enforce"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/install"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/state"
)

const applyTimeout = 2 * time.Minute

func (e *env) installer() *install.Installer {
	linux := enforce.NewLinux()
	return &install.Installer{
		Sys: install.OS{}, JournalPath: install.DefaultJournal, Now: time.Now,
		Teardown: func(ctx context.Context) error {
			iface, ids := "hl0", routing.DefaultIDs
			if st, err := e.store.Load(); err == nil {
				iface, ids = st.Config.TunnelIface, st.Config.Routing
			}
			return linux.Teardown(ctx, iface, ids)
		},
	}
}

func (e *env) cmdInstall(args []string) int {
	fs := e.flags("install")
	dryRun := fs.Bool("dry-run", false, "show the plan and change nothing")
	yes := fs.Bool("yes", false, "do not ask for confirmation before applying")
	keepPS := fs.Bool("keep-wifi-powersave", false, "leave Wi-Fi power saving as it is")
	allowSuspend := fs.Bool("allow-suspend", false, "let the machine suspend (devices lose access while it sleeps)")
	within := fs.Duration("confirm-within", install.DefaultConfirm, "roll back automatically unless confirmed within this time")
	if pos, err := parse(fs, args); err != nil || len(pos) != 0 {
		return 2
	}
	if !e.requireRoot() {
		return 1
	}
	st, err := e.store.Load()
	if err != nil {
		if errors.Is(err, state.ErrNotInitialized) {
			return e.fail(errors.New("run 'homelinkctl init' first"))
		}
		return e.fail(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), applyTimeout)
	defer cancel()

	report := diagnostics.Run(ctx)
	if !report.Ready() {
		_ = report.WriteText(e.stderr)
		return e.fail(errors.New("the host is not ready; fix the failures above first"))
	}
	facts, err := detectFacts(ctx, st.Config)
	if err != nil {
		return e.fail(err)
	}
	self, err := os.Executable()
	if err != nil {
		return e.fail(err)
	}
	if self, err = filepath.EvalSymlinks(self); err != nil {
		return e.fail(err)
	}
	plan, err := install.NewPlan(facts, install.Options{
		DisableWiFiPowerSave: !*keepPS, KeepAwake: !*allowSuspend, ConfirmWithin: *within, HomelinkctlPath: self,
	})
	if err != nil {
		return e.fail(err)
	}
	plan.Write(e.stdout)
	if *dryRun {
		return 0
	}
	if !*yes && !e.ask("Apply these changes?") {
		fmt.Fprintln(e.stdout, "Nothing changed.")
		return 1
	}
	if err := e.installer().Apply(ctx, plan); err != nil {
		return e.fail(fmt.Errorf("%w\nEverything applied before the failure was undone.", err))
	}
	fmt.Fprintf(e.stdout, "\nInstalled. Check that the gateway works (and that you can still reach this machine),\nthen run 'sudo homelinkctl confirm' within %v, or everything is rolled back automatically.\n", *within)
	return 0
}

func (e *env) ask(q string) bool {
	fmt.Fprintf(e.stdout, "%s [y/N] ", q)
	line, _ := bufio.NewReader(e.stdin).ReadString('\n')
	return slices.Contains([]string{"y", "yes"}, strings.ToLower(strings.TrimSpace(line)))
}

func (e *env) cmdConfirm(args []string) int {
	fs := e.flags("confirm")
	if pos, err := parse(fs, args); err != nil || len(pos) != 0 {
		return 2
	}
	if !e.requireRoot() {
		return 1
	}
	if err := e.installer().Confirm(context.Background()); err != nil {
		return e.fail(err)
	}
	fmt.Fprintln(e.stdout, "Install confirmed; automatic rollback cancelled.")
	return 0
}

func (e *env) cmdRollback(args []string, uninstall bool) int {
	name := "rollback"
	if uninstall {
		name = "uninstall"
	}
	fs := e.flags(name)
	ifUnconfirmed := false
	if !uninstall {
		fs.BoolVar(&ifUnconfirmed, "if-unconfirmed", false, "only roll back an unconfirmed install (used by the timer)")
	}
	if pos, err := parse(fs, args); err != nil || len(pos) != 0 {
		return 2
	}
	if !e.requireRoot() {
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), applyTimeout)
	defer cancel()
	did, err := e.installer().Rollback(ctx, ifUnconfirmed)
	if err != nil {
		return e.fail(err)
	}
	if !did {
		fmt.Fprintln(e.stdout, "Install was confirmed; nothing rolled back.")
		return 0
	}
	fmt.Fprintln(e.stdout, "All host changes HomeLink made were undone, and its tunnel, routes and firewall table removed.")
	if uninstall {
		fmt.Fprintf(e.stdout, "Kept: devices and gateway identity in %s, owner key %s.\nDelete them yourself to remove HomeLink completely, then remove the package.\n", e.store.Dir, e.ownerKeyPath)
	}
	return 0
}

// detectFacts inspects the host read-only.
func detectFacts(ctx context.Context, cfg state.Config) (install.Facts, error) {
	svc, err := platform.DetectServices(ctx, platform.Systemctl{})
	if err != nil {
		return install.Facts{}, err
	}
	host, err := enforce.NewLinux().DetectHost(cfg.Uplink)
	if err != nil {
		return install.Facts{}, err
	}
	up := host.Uplink.Iface
	f := install.Facts{
		Frontend: svc.Frontend, Docker: svc.Docker, Uplink: up,
		TunnelIface: cfg.TunnelIface, ListenPort: uint16(cfg.ListenPort),
	}
	if _, err := os.Stat(filepath.Join("/sys/class/net", up, "wireless")); err == nil {
		f.UplinkWireless = true
		out, _ := exec.CommandContext(ctx, "iw", "dev", up, "get", "power_save").Output()
		f.PowerSaveOn = strings.Contains(string(out), "Power save: on")
	}
	f.NetworkManager, _ = platform.Systemctl{}.IsActive(ctx, "NetworkManager.service")

	routes, err := routing.MainRoutes()
	if err != nil {
		return install.Facts{}, err
	}
	competing := slices.ContainsFunc(routes, func(r routing.RouteInfo) bool {
		return r.Dst.Bits() == 0 && r.Iface != up
	})
	f.NeedSrcValidMark = competing && strictRPFilter(up)
	return f, nil
}

// strictRPFilter reports whether the effective rp_filter for iface is
// strict (the kernel uses the maximum of "all" and the interface value).
func strictRPFilter(iface string) bool {
	read := func(dev string) string {
		raw, _ := os.ReadFile(filepath.Join("/proc/sys/net/ipv4/conf", dev, "rp_filter"))
		return strings.TrimSpace(string(raw))
	}
	return max(read("all"), read(iface)) == "1"
}
