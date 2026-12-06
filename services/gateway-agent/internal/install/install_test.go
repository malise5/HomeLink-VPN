package install

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/malise5/HomeLink-VPN/packages/netengine/platform"
)

// fakeSys is an in-memory host.
type fakeSys struct {
	files    map[string]string
	sysctls  map[string]string
	units    map[string][2]bool // enabled, active
	ufw      map[string]bool    // rule spec -> present
	power    map[string]string
	cmds     []string
	failCmd  string // command prefix that fails
	timerSet bool
}

func newFakeSys() *fakeSys {
	return &fakeSys{
		files:   map[string]string{"/etc/sysctl.d/10-owner.conf": "vm.swappiness = 10\n"},
		sysctls: map[string]string{"net.ipv4.ip_forward": "0", "net.ipv4.conf.wlan0.src_valid_mark": "0"},
		units:   map[string][2]bool{},
		ufw:     map[string]bool{"allow 22/tcp": true},
		power:   map[string]string{"wlan0": "on"},
	}
}

func (f *fakeSys) snapshot() string {
	return fmt.Sprint(f.files, f.sysctls, f.units, f.ufw, f.power, f.timerSet)
}

func (f *fakeSys) ReadFile(p string) ([]byte, error) {
	s, ok := f.files[p]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return []byte(s), nil
}
func (f *fakeSys) CreateFile(p string, d []byte, _ fs.FileMode) error {
	if _, ok := f.files[p]; ok {
		return fs.ErrExist
	}
	f.files[p] = string(d)
	return nil
}
func (f *fakeSys) WriteFile(p string, d []byte, _ fs.FileMode) error {
	f.files[p] = string(d)
	return nil
}
func (f *fakeSys) Remove(p string) error {
	if _, ok := f.files[p]; !ok {
		return fs.ErrNotExist
	}
	delete(f.files, p)
	return nil
}
func (f *fakeSys) ReadSysctl(k string) (string, error) {
	v, ok := f.sysctls[k]
	if !ok {
		return "", fs.ErrNotExist
	}
	return v, nil
}
func (f *fakeSys) WriteSysctl(k, v string) error { f.sysctls[k] = v; return nil }

func (f *fakeSys) Run(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
	cmd := name + " " + strings.Join(args, " ")
	f.cmds = append(f.cmds, cmd)
	if f.failCmd != "" && strings.HasPrefix(cmd, f.failCmd) {
		return []byte("boom"), errors.New("exit status 1")
	}
	switch name {
	case "ufw":
		spec := strings.Join(withoutComment(args), " ")
		if args[0] == "delete" || (args[0] == "route" && args[1] == "delete") {
			// Mirror ufw's grammar exactly, so a wrong delete form fails here.
			if args[0] == "route" {
				spec = "route " + strings.Join(args[2:], " ")
			} else if args[1] == "route" {
				return []byte("ERROR: Invalid syntax"), errors.New("exit status 1")
			} else {
				spec = strings.Join(args[1:], " ")
			}
			if !f.ufw[spec] {
				return []byte("Could not delete non-existent rule"), errors.New("exit status 1")
			}
			delete(f.ufw, spec)
			return []byte("Rule deleted"), nil
		}
		if f.ufw[spec] {
			return []byte("Skipping adding existing rule"), nil
		}
		f.ufw[spec] = true
		return []byte("Rule added"), nil
	case "iw":
		f.power[args[1]] = args[4]
	case "systemd-run":
		f.timerSet = true
	case "systemctl":
		unit := args[len(args)-1]
		st := f.units[unit]
		switch args[0] {
		case "is-enabled":
			if !st[0] {
				return nil, errors.New("exit status 1")
			}
		case "is-active":
			if !st[1] {
				return nil, errors.New("exit status 3")
			}
		case "enable":
			f.units[unit] = [2]bool{true, true}
		case "stop":
			if unit == AutoRollbackUnit+".timer" {
				if !f.timerSet {
					return []byte("Unit homelink-autorollback.timer not loaded."), errors.New("exit status 5")
				}
				f.timerSet = false
				return nil, nil
			}
			f.units[unit] = [2]bool{st[0], false}
		case "disable":
			f.units[unit] = [2]bool{false, st[1]}
		}
	}
	if st, ok := f.units[unitArg(name, args)]; ok && st == [2]bool{} {
		delete(f.units, unitArg(name, args)) // keep snapshots comparable
	}
	return nil, nil
}

func unitArg(name string, args []string) string {
	if name != "systemctl" || len(args) == 0 {
		return ""
	}
	return args[len(args)-1]
}

// withoutComment mirrors ufw's matching for the fake.
func withoutComment(args []string) []string {
	for i := range args {
		if args[i] == "comment" {
			return args[:i]
		}
	}
	return args
}

var facts = Facts{
	Frontend: platform.FrontendUFW, Docker: true, Uplink: "wlan0", UplinkWireless: true,
	NetworkManager: true, PowerSaveOn: true, TunnelIface: "hl0", ListenPort: 51820,
}

var opts = Options{DisableWiFiPowerSave: true, KeepAwake: true, HomelinkctlPath: "/usr/bin/homelinkctl"}

func newInstaller(sys *fakeSys, torn *int) *Installer {
	return &Installer{
		Sys: sys, JournalPath: DefaultJournal,
		Now:      func() time.Time { return time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC) },
		Teardown: func(context.Context) error { *torn++; return nil },
	}
}

func TestPlanRefusals(t *testing.T) {
	cases := map[string]Facts{
		"firewalld":          {Frontend: platform.FrontendFirewalld, Uplink: "wlan0", TunnelIface: "hl0", ListenPort: 1},
		"docker without ufw": {Frontend: platform.FrontendNftables, Docker: true, Uplink: "wlan0", TunnelIface: "hl0", ListenPort: 1},
		"bad uplink":         {Frontend: platform.FrontendUFW, Uplink: "wlan0;x", TunnelIface: "hl0", ListenPort: 1},
	}
	for name, f := range cases {
		if _, err := NewPlan(f, opts); err == nil {
			t.Errorf("%s: plan accepted", name)
		}
	}
	if _, err := NewPlan(facts, Options{HomelinkctlPath: "/x", ConfirmWithin: 2 * time.Hour}); err == nil {
		t.Error("2h confirmation window accepted")
	}
}

func TestPlanContents(t *testing.T) {
	p, err := NewPlan(facts, opts)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	p.Write(&b)
	for _, want := range []string{
		"net.ipv4.ip_forward=1", "ufw allow 51820/udp", "ufw route allow in on hl0", "Wi-Fi power saving",
		InhibitUnit, NetdUnit, "Roll everything back automatically in 10m0s", "forward UDP port 51820",
	} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("plan missing %q:\n%s", want, b.String())
		}
	}
	if strings.Contains(b.String(), "src_valid_mark") {
		t.Error("src_valid_mark proposed without need")
	}

	f := facts
	f.NeedSrcValidMark, f.PowerSaveOn = true, false
	p, _ = NewPlan(f, Options{HomelinkctlPath: "/x"})
	b.Reset()
	p.Write(&b)
	if !strings.Contains(b.String(), "net.ipv4.conf.wlan0.src_valid_mark=1") || strings.Contains(b.String(), "power saving") || strings.Contains(b.String(), InhibitUnit) {
		t.Errorf("plan:\n%s", b.String())
	}
}

func TestInstallConfirmUninstallRestoresHost(t *testing.T) {
	sys := newFakeSys()
	before := sys.snapshot()
	torn := 0
	in := newInstaller(sys, &torn)
	p, _ := NewPlan(facts, opts)
	ctx := context.Background()

	if err := in.Apply(ctx, p); err != nil {
		t.Fatal(err)
	}
	if sys.sysctls["net.ipv4.ip_forward"] != "1" || !sys.ufw["allow 51820/udp"] || sys.power["wlan0"] != "off" ||
		!sys.units[NetdUnit][1] || !sys.units[InhibitUnit][1] || !sys.timerSet {
		t.Fatalf("not applied: %s\n%v", sys.snapshot(), sys.cmds)
	}
	if !strings.Contains(sys.files[SysctlFile], "net.ipv4.ip_forward = 1") {
		t.Fatalf("sysctl file: %q", sys.files[SysctlFile])
	}
	j, _ := in.Load()
	if j.Status != StatusPending || !j.ConfirmBy.Equal(in.Now().Add(DefaultConfirm)) {
		t.Fatalf("journal: %+v", j)
	}
	if err := in.Apply(ctx, p); err == nil {
		t.Fatal("second install accepted")
	}

	if err := in.Confirm(ctx); err != nil {
		t.Fatal(err)
	}
	if sys.timerSet {
		t.Fatal("confirm left the auto-rollback timer")
	}
	// The timer firing late must not undo a confirmed install.
	if did, err := in.Rollback(ctx, true); did || err != nil {
		t.Fatalf("conditional rollback of confirmed install: %v %v", did, err)
	}

	if did, err := in.Rollback(ctx, false); !did || err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if torn != 1 {
		t.Fatalf("kernel teardown ran %d times", torn)
	}
	if after := sys.snapshot(); after != before {
		t.Fatalf("host not restored.\nbefore %s\nafter  %s", before, after)
	}
	if _, err := in.Load(); !errors.Is(err, ErrNotInstalled) {
		t.Fatalf("journal left: %v", err)
	}
}

func TestUnconfirmedInstallRollsBack(t *testing.T) {
	sys := newFakeSys()
	before := sys.snapshot()
	torn := 0
	in := newInstaller(sys, &torn)
	p, _ := NewPlan(facts, opts)
	if err := in.Apply(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	// The timer's invocation.
	if did, err := in.Rollback(context.Background(), true); !did || err != nil {
		t.Fatalf("auto-rollback: %v %v", did, err)
	}
	if after := sys.snapshot(); after != before {
		t.Fatalf("host not restored.\nbefore %s\nafter  %s", before, after)
	}
}

func TestFailedStepUndoesEarlierSteps(t *testing.T) {
	for _, fail := range []string{"ufw route", "iw dev wlan0 set power_save off", "systemctl enable --now " + NetdUnit, "systemd-run"} {
		t.Run(fail, func(t *testing.T) {
			sys := newFakeSys()
			sys.failCmd = fail
			before := sys.snapshot()
			torn := 0
			in := newInstaller(sys, &torn)
			p, _ := NewPlan(facts, opts)
			err := in.Apply(context.Background(), p)
			if err == nil {
				t.Fatal("expected failure")
			}
			sys.failCmd = ""
			if after := sys.snapshot(); after != before {
				t.Fatalf("host not restored after %v.\nbefore %s\nafter  %s", err, before, after)
			}
			if _, err := in.Load(); !errors.Is(err, ErrNotInstalled) {
				t.Fatalf("journal left: %v", err)
			}
		})
	}
}

func TestOwnerStateIsPreserved(t *testing.T) {
	sys := newFakeSys()
	sys.sysctls["net.ipv4.ip_forward"] = "1" // e.g. Docker already enabled it
	sys.ufw["allow 51820/udp"] = true        // the owner already opened the port
	sys.units[NetdUnit] = [2]bool{true, false}
	torn := 0
	in := newInstaller(sys, &torn)
	p, _ := NewPlan(facts, opts)
	if err := in.Apply(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	if _, err := in.Rollback(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if sys.sysctls["net.ipv4.ip_forward"] != "1" {
		t.Error("forwarding the owner had enabled was turned off")
	}
	if !sys.ufw["allow 51820/udp"] || !sys.ufw["allow 22/tcp"] {
		t.Errorf("owner's ufw rules removed: %v", sys.ufw)
	}
	if !sys.units[NetdUnit][0] {
		t.Error("unit the owner had enabled was disabled")
	}
	if sys.files["/etc/sysctl.d/10-owner.conf"] == "" {
		t.Error("owner's file removed")
	}
}

func TestExistingFileIsNeverOverwritten(t *testing.T) {
	sys := newFakeSys()
	sys.files[NMPowerSaveFile] = "owner content"
	before := maps.Clone(sys.files)
	torn := 0
	in := newInstaller(sys, &torn)
	p, _ := NewPlan(facts, opts)
	if err := in.Apply(context.Background(), p); err == nil || !strings.Contains(err.Error(), "will not overwrite") {
		t.Fatalf("err = %v", err)
	}
	if len(sys.cmds) != 0 || !maps.Equal(before, sys.files) {
		t.Fatalf("changes made before refusing: %v", sys.cmds)
	}
}

func TestIncompleteRollbackKeepsJournal(t *testing.T) {
	sys := newFakeSys()
	torn := 0
	in := newInstaller(sys, &torn)
	p, _ := NewPlan(facts, opts)
	if err := in.Apply(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	sys.failCmd = "iw dev wlan0 set power_save on"
	if _, err := in.Rollback(context.Background(), false); err == nil || !strings.Contains(err.Error(), "journal kept") {
		t.Fatalf("err = %v", err)
	}
	if _, err := in.Load(); err != nil {
		t.Fatalf("journal must survive an incomplete rollback: %v", err)
	}
	// Everything else was still undone, and a retry finishes the job.
	if sys.units[NetdUnit][1] || sys.ufw["allow 51820/udp"] {
		t.Fatal("rollback stopped at the first failure")
	}
	sys.failCmd = ""
	if _, err := in.Rollback(context.Background(), false); err != nil {
		t.Fatal(err)
	}
}
