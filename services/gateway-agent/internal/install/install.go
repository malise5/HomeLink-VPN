// Package install makes (and undoes) the host changes a gateway needs beyond
// HomeLink's own kernel objects: persistent sysctls, the firewall frontend's
// rules, Wi-Fi power saving, keeping the machine awake, and the daemon's
// service.
//
// Every change is written to a journal before it is made (ufw rules right
// after, since only ufw knows whether it added a rule), so rollback can undo
// exactly what HomeLink did and nothing else, even after a crash. A new
// install is "pending" until the owner confirms it; if they do not, a timer
// rolls it back on its own, so a change that cuts off remote access heals
// itself.
package install

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/malise5/HomeLink-VPN/packages/netengine"
	"github.com/malise5/HomeLink-VPN/packages/netengine/firewall/ufw"
	"github.com/malise5/HomeLink-VPN/packages/netengine/platform"
)

// Paths and units HomeLink installs.
const (
	DefaultJournal   = "/etc/homelink/install.json"
	SysctlFile       = "/etc/sysctl.d/90-homelink.conf"
	NMPowerSaveFile  = "/etc/NetworkManager/conf.d/90-homelink-wifi.conf"
	NetdUnit         = "homelink-netd.service"
	InhibitUnit      = "homelink-inhibit.service"
	AutoRollbackUnit = "homelink-autorollback"
	DefaultConfirm   = 10 * time.Minute
)

// System is the host as the installer sees it. Paths are absolute.
type System interface {
	ReadFile(path string) ([]byte, error)
	// CreateFile creates path with data and mode; it fails if path exists.
	CreateFile(path string, data []byte, mode fs.FileMode) error
	// WriteFile replaces path atomically (used only for the journal).
	WriteFile(path string, data []byte, mode fs.FileMode) error
	Remove(path string) error
	ReadSysctl(key string) (string, error)
	WriteSysctl(key, value string) error
	Run(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)
}

// Facts are what detection found on the host.
type Facts struct {
	Frontend         platform.FirewallFrontend
	Docker           bool
	Uplink           string
	UplinkWireless   bool
	NetworkManager   bool
	PowerSaveOn      bool // Wi-Fi power saving is currently on
	NeedSrcValidMark bool // strict rp_filter plus a competing default route
	TunnelIface      string
	ListenPort       uint16
}

// Options are the owner's choices.
type Options struct {
	DisableWiFiPowerSave bool
	KeepAwake            bool
	ConfirmWithin        time.Duration
	// HomelinkctlPath is the binary the auto-rollback timer runs.
	HomelinkctlPath string
}

// Step is one planned change.
type Step struct {
	Summary string
	apply   func(ctx context.Context, r *runner) error
}

// Plan is the ordered list of changes, shown to the owner before applying.
type Plan struct {
	Steps  []Step
	Manual []string // things the owner must do themselves
	opts   Options
	files  []string // files the plan creates; must not exist
}

// sysctlKeyRE keeps keys to a safe /proc/sys path.
var sysctlKeyRE = regexp.MustCompile(`^[a-z0-9_]+(\.[A-Za-z0-9_-]+)+$`)

// NewPlan decides what to change. It refuses hosts it cannot handle safely.
func NewPlan(f Facts, o Options) (Plan, error) {
	if err := netengine.ValidateIfName(f.Uplink); err != nil {
		return Plan{}, fmt.Errorf("uplink: %w", err)
	}
	if o.ConfirmWithin == 0 {
		o.ConfirmWithin = DefaultConfirm
	}
	if o.ConfirmWithin < time.Minute || o.ConfirmWithin > time.Hour {
		return Plan{}, errors.New("confirmation window must be between 1 minute and 1 hour")
	}
	if o.HomelinkctlPath == "" || !strings.HasPrefix(o.HomelinkctlPath, "/") {
		return Plan{}, errors.New("homelinkctl path must be absolute")
	}
	var ufwRules []ufw.Rule
	switch f.Frontend {
	case platform.FrontendUFW:
		var err error
		if ufwRules, err = ufw.Rules(f.TunnelIface, f.ListenPort); err != nil {
			return Plan{}, err
		}
	case platform.FrontendNftables:
		if f.Docker {
			return Plan{}, errors.New("Docker without ufw drops forwarded traffic, and HomeLink does not manage Docker's chains yet")
		}
	default:
		return Plan{}, fmt.Errorf("firewall frontend %q is not supported yet", f.Frontend)
	}

	p := Plan{opts: o}
	sysctls := [][2]string{{"net.ipv4.ip_forward", "1"}}
	if f.NeedSrcValidMark {
		sysctls = append(sysctls, [2]string{"net.ipv4.conf." + f.Uplink + ".src_valid_mark", "1"})
	}
	p.add(fmt.Sprintf("Persist %s in %s and set it now", joinSysctls(sysctls), SysctlFile), SysctlFile, func(ctx context.Context, r *runner) error {
		var b strings.Builder
		b.WriteString("# Added by 'homelinkctl install'; removed by 'homelinkctl uninstall'.\n")
		for _, kv := range sysctls {
			fmt.Fprintf(&b, "%s = %s\n", kv[0], kv[1])
		}
		if err := r.createFile(SysctlFile, b.String()); err != nil {
			return err
		}
		for _, kv := range sysctls {
			if err := r.setSysctl(kv[0], kv[1]); err != nil {
				return err
			}
		}
		return nil
	})
	if len(ufwRules) > 0 {
		var desc []string
		for _, rule := range ufwRules {
			desc = append(desc, "'ufw "+rule.String()+"'")
		}
		p.add("Add ufw rules "+strings.Join(desc, " and "), "", func(ctx context.Context, r *runner) error {
			return r.addUFW(ctx, ufwRules)
		})
	}
	if f.UplinkWireless && f.PowerSaveOn && o.DisableWiFiPowerSave {
		if f.NetworkManager {
			p.add(fmt.Sprintf("Turn off Wi-Fi power saving on %s now and in NetworkManager (%s)", f.Uplink, NMPowerSaveFile), NMPowerSaveFile, func(ctx context.Context, r *runner) error {
				if err := r.createFile(NMPowerSaveFile, "# Added by 'homelinkctl install': a gateway's Wi-Fi must not doze.\n[connection]\nwifi.powersave = 2\n"); err != nil {
					return err
				}
				return r.powerSaveOff(ctx, f.Uplink)
			})
		} else {
			p.Manual = append(p.Manual, "Wi-Fi power saving is on and NetworkManager is not in use: turn it off persistently in your network manager.")
		}
	}
	if o.KeepAwake {
		p.add("Keep the machine awake (no suspend, lid close ignored) while HomeLink runs, via "+InhibitUnit, "", func(ctx context.Context, r *runner) error {
			return r.enableUnit(ctx, InhibitUnit, false)
		})
	}
	p.add("Enable and start "+NetdUnit, "", func(ctx context.Context, r *runner) error {
		return r.enableUnit(ctx, NetdUnit, true)
	})
	p.add(fmt.Sprintf("Roll everything back automatically in %v unless you run 'homelinkctl confirm'", o.ConfirmWithin), "", func(ctx context.Context, r *runner) error {
		return r.scheduleAutoRollback(ctx)
	})
	p.Manual = append(p.Manual, fmt.Sprintf("On the router, forward UDP port %d to this machine's LAN address.", f.ListenPort))
	return p, nil
}

func (p *Plan) add(summary, file string, fn func(context.Context, *runner) error) {
	p.Steps = append(p.Steps, Step{Summary: summary, apply: fn})
	if file != "" {
		p.files = append(p.files, file)
	}
}

// Write prints the plan.
func (p Plan) Write(w io.Writer) {
	fmt.Fprintln(w, "HomeLink will make these changes:")
	for i, s := range p.Steps {
		fmt.Fprintf(w, "  %d. %s\n", i+1, s.Summary)
	}
	if len(p.Manual) > 0 {
		fmt.Fprintln(w, "You need to:")
		for _, m := range p.Manual {
			fmt.Fprintf(w, "  - %s\n", m)
		}
	}
}

func joinSysctls(kvs [][2]string) string {
	s := make([]string, len(kvs))
	for i, kv := range kvs {
		s[i] = kv[0] + "=" + kv[1]
	}
	return strings.Join(s, ", ")
}

// Journal status values.
const (
	StatusApplying  = "applying"
	StatusPending   = "pending"
	StatusConfirmed = "confirmed"
)

// Journal records an installation.
type Journal struct {
	Version   int       `json:"version"`
	Status    string    `json:"status"`
	Created   time.Time `json:"created"`
	ConfirmBy time.Time `json:"confirm_by,omitzero"`
	Entries   []Entry   `json:"entries"`
}

// Entry kinds.
const (
	KindFile      = "file"      // Path was created
	KindSysctl    = "sysctl"    // Key was changed from Prev
	KindUFW       = "ufw"       // Rules were added
	KindPowerSave = "powersave" // Wi-Fi power saving on Iface was on
	KindUnit      = "unit"      // Unit was enabled/started
	KindTimer     = "timer"     // the auto-rollback timer
)

// Entry is one recorded change, with what is needed to undo it.
type Entry struct {
	Kind       string        `json:"kind"`
	Path       string        `json:"path,omitempty"`
	Key        string        `json:"key,omitempty"`
	Prev       string        `json:"prev,omitempty"`
	Iface      string        `json:"iface,omitempty"`
	Unit       string        `json:"unit,omitempty"`
	WasEnabled bool          `json:"was_enabled,omitempty"`
	WasActive  bool          `json:"was_active,omitempty"`
	Teardown   bool          `json:"teardown,omitempty"`
	Rules      []ufw.Applied `json:"rules,omitempty"`
}

// Installer applies plans and undoes journals.
type Installer struct {
	Sys         System
	JournalPath string
	Now         func() time.Time
	// Teardown removes HomeLink's kernel objects (table, rules, tunnel).
	Teardown func(ctx context.Context) error
}

// ErrNotInstalled means there is no journal.
var ErrNotInstalled = errors.New("HomeLink is not installed on this host (no install journal)")

// Load reads the journal.
func (in *Installer) Load() (Journal, error) {
	var j Journal
	raw, err := in.Sys.ReadFile(in.JournalPath)
	if errors.Is(err, fs.ErrNotExist) {
		return j, ErrNotInstalled
	}
	if err != nil {
		return j, err
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&j); err != nil {
		return j, fmt.Errorf("parse %s: %w", in.JournalPath, err)
	}
	return j, nil
}

func (in *Installer) save(j Journal) error {
	raw, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	return in.Sys.WriteFile(in.JournalPath, append(raw, '\n'), 0o600)
}

// Apply runs the plan. Any failure undoes everything already done.
func (in *Installer) Apply(ctx context.Context, p Plan) error {
	if _, err := in.Load(); err == nil {
		return errors.New("HomeLink is already installed; run 'homelinkctl uninstall' first")
	} else if !errors.Is(err, ErrNotInstalled) {
		return err
	}
	for _, f := range p.files {
		if _, err := in.Sys.ReadFile(f); err == nil {
			return fmt.Errorf("%s already exists; HomeLink will not overwrite it", f)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	now := in.Now()
	r := &runner{in: in, opts: p.opts, j: Journal{Version: 1, Status: StatusApplying, Created: now}}
	if err := in.save(r.j); err != nil {
		return err
	}
	for i, s := range p.Steps {
		if err := s.apply(ctx, r); err != nil {
			stepErr := fmt.Errorf("step %d (%s): %w", i+1, s.Summary, err)
			return errors.Join(stepErr, in.undo(ctx, r.j))
		}
	}
	r.j.Status, r.j.ConfirmBy = StatusPending, now.Add(p.opts.ConfirmWithin)
	return in.save(r.j)
}

// Confirm keeps a pending installation and cancels the auto-rollback.
func (in *Installer) Confirm(ctx context.Context) error {
	j, err := in.Load()
	if err != nil {
		return err
	}
	if j.Status == StatusConfirmed {
		return nil
	}
	if j.Status != StatusPending {
		return fmt.Errorf("installation is %s, not pending", j.Status)
	}
	if err := in.stopTimer(ctx); err != nil {
		return err
	}
	j.Status = StatusConfirmed
	return in.save(j)
}

// Rollback undoes the installation. With ifUnconfirmed (the timer's mode) a
// confirmed installation is left alone.
func (in *Installer) Rollback(ctx context.Context, ifUnconfirmed bool) (bool, error) {
	j, err := in.Load()
	if err != nil {
		return false, err
	}
	if ifUnconfirmed && j.Status == StatusConfirmed {
		return false, nil
	}
	return true, in.undo(ctx, j)
}

// undo reverts entries newest first, keeps going past failures, and removes
// the journal only if everything was undone.
func (in *Installer) undo(ctx context.Context, j Journal) error {
	var errs []error
	for i := len(j.Entries) - 1; i >= 0; i-- {
		if err := in.undoEntry(ctx, j.Entries[i]); err != nil {
			errs = append(errs, fmt.Errorf("undo %s: %w", describe(j.Entries[i]), err))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("rollback incomplete; journal kept at %s: %w", in.JournalPath, err)
	}
	if err := in.Sys.Remove(in.JournalPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (in *Installer) undoEntry(ctx context.Context, e Entry) error {
	switch e.Kind {
	case KindFile:
		if err := in.Sys.Remove(e.Path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	case KindSysctl:
		if e.Prev != "" {
			return in.Sys.WriteSysctl(e.Key, e.Prev)
		}
	case KindUFW:
		return ufw.UFW{Runner: in.Sys}.Delete(ctx, e.Rules)
	case KindPowerSave:
		_, err := in.Sys.Run(ctx, nil, "iw", "dev", e.Iface, "set", "power_save", "on")
		return err
	case KindUnit:
		var errs []error
		if !e.WasActive {
			errs = append(errs, in.systemctl(ctx, "stop", e.Unit))
		}
		if !e.WasEnabled {
			errs = append(errs, in.systemctl(ctx, "disable", e.Unit))
		}
		if e.Teardown && in.Teardown != nil {
			errs = append(errs, in.Teardown(ctx))
		}
		return errors.Join(errs...)
	case KindTimer:
		return in.stopTimer(ctx)
	default:
		return fmt.Errorf("unknown journal entry kind %q", e.Kind)
	}
	return nil
}

func describe(e Entry) string {
	switch e.Kind {
	case KindFile:
		return e.Path
	case KindSysctl:
		return e.Key
	case KindUnit:
		return e.Unit
	case KindPowerSave:
		return "power saving on " + e.Iface
	}
	return e.Kind
}

func (in *Installer) systemctl(ctx context.Context, args ...string) error {
	_, err := in.Sys.Run(ctx, nil, "systemctl", args...)
	return err
}

func (in *Installer) stopTimer(ctx context.Context) error {
	out, err := in.Sys.Run(ctx, nil, "systemctl", "stop", AutoRollbackUnit+".timer")
	if err != nil && !strings.Contains(string(out), "not loaded") {
		return err
	}
	return nil
}

// runner applies steps, journaling each change.
type runner struct {
	in   *Installer
	opts Options
	j    Journal
}

func (r *runner) record(e Entry) error {
	r.j.Entries = append(r.j.Entries, e)
	return r.in.save(r.j)
}

func (r *runner) createFile(path, content string) error {
	if err := r.record(Entry{Kind: KindFile, Path: path}); err != nil {
		return err
	}
	return r.in.Sys.CreateFile(path, []byte(content), 0o644)
}

func (r *runner) setSysctl(key, value string) error {
	if !sysctlKeyRE.MatchString(key) {
		return fmt.Errorf("invalid sysctl key %q", key)
	}
	prev, err := r.in.Sys.ReadSysctl(key)
	if err != nil {
		return err
	}
	if prev == value {
		return nil
	}
	if err := r.record(Entry{Kind: KindSysctl, Key: key, Prev: prev}); err != nil {
		return err
	}
	return r.in.Sys.WriteSysctl(key, value)
}

func (r *runner) addUFW(ctx context.Context, rules []ufw.Rule) error {
	applied, err := ufw.UFW{Runner: r.in.Sys}.Add(ctx, rules)
	// Record whatever was added, even on failure, so it is undone.
	if recErr := r.record(Entry{Kind: KindUFW, Rules: applied}); recErr != nil {
		return errors.Join(err, recErr)
	}
	return err
}

func (r *runner) powerSaveOff(ctx context.Context, iface string) error {
	if err := r.record(Entry{Kind: KindPowerSave, Iface: iface}); err != nil {
		return err
	}
	_, err := r.in.Sys.Run(ctx, nil, "iw", "dev", iface, "set", "power_save", "off")
	return err
}

func (r *runner) unitState(ctx context.Context, verb, unit string) bool {
	_, err := r.in.Sys.Run(ctx, nil, "systemctl", verb, "--quiet", unit)
	return err == nil
}

func (r *runner) enableUnit(ctx context.Context, unit string, teardown bool) error {
	e := Entry{
		Kind: KindUnit, Unit: unit, Teardown: teardown,
		WasEnabled: r.unitState(ctx, "is-enabled", unit),
		WasActive:  r.unitState(ctx, "is-active", unit),
	}
	if err := r.record(e); err != nil {
		return err
	}
	return r.in.systemctl(ctx, "enable", "--now", unit)
}

func (r *runner) scheduleAutoRollback(ctx context.Context) error {
	if err := r.record(Entry{Kind: KindTimer}); err != nil {
		return err
	}
	_, err := r.in.Sys.Run(ctx, nil, "systemd-run",
		"--unit="+AutoRollbackUnit,
		"--description=HomeLink automatic rollback of an unconfirmed install",
		"--on-active="+strconv.Itoa(int(r.opts.ConfirmWithin.Seconds())),
		"--timer-property=AccuracySec=1s",
		r.opts.HomelinkctlPath, "rollback", "--if-unconfirmed")
	return err
}
