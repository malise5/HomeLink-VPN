// Command homelink-netd is the gateway's enforcement daemon. It converges
// the kernel (WireGuard, policy routing, the HomeLink nftables table) on the
// persisted, owner-signed state:
//
//   - at start, so authorized access is restored after a reboot without any
//     network dependency;
//   - on SIGHUP, after homelinkctl changes grants or revocations;
//   - periodically, to correct drift and follow uplink changes;
//   - exactly when the next grant expires, so expiry is enforced on time.
//
// Stopping netd leaves the kernel state in place; use homelinkctl to remove it.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/enforce"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/grant"
	"github.com/malise5/HomeLink-VPN/services/gateway-agent/internal/state"
)

var version = "dev"

const (
	retryDelay  = 10 * time.Second
	minDelay    = time.Second
	applyBudget = 30 * time.Second
)

func main() {
	stateDir := flag.String("state-dir", state.DefaultDir, "state directory")
	interval := flag.Duration("interval", time.Minute, "periodic reconcile interval")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stderr, nil)).With("component", "homelink-netd")
	if *interval < 5*time.Second {
		log.Error("interval too short", "interval", interval.String())
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)

	log.Info("starting", "version", version, "state_dir", *stateDir)
	d := daemon{
		r:        &enforce.Reconciler{Store: state.Store{Dir: *stateDir}, Kernel: enforce.NewLinux(), Log: log},
		log:      log,
		interval: *interval,
	}
	d.run(ctx, hup)
	log.Info("stopped; kernel state left in place")
}

type daemon struct {
	r            *enforce.Reconciler
	log          *slog.Logger
	interval     time.Duration
	lastRejected []grant.Rejection
	lastErr      string
}

func (d *daemon) run(ctx context.Context, hup <-chan os.Signal) {
	for {
		wait := d.reconcile(ctx)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-hup:
			timer.Stop()
			d.log.Info("reload requested")
		case <-timer.C:
		}
	}
}

// reconcile runs one pass and returns how long to wait before the next.
func (d *daemon) reconcile(ctx context.Context) time.Duration {
	ctx, cancel := context.WithTimeout(ctx, applyBudget)
	defer cancel()

	res, err := d.r.Reconcile(ctx)
	if err != nil {
		// Log each distinct failure once, not every retry.
		if msg := err.Error(); msg != d.lastErr {
			level := slog.LevelError
			if errors.Is(err, state.ErrNotInitialized) {
				level = slog.LevelWarn
			}
			d.log.Log(ctx, level, "reconcile failed; kernel left in its previous state", "error", msg)
			d.lastErr = msg
		}
		return retryDelay
	}
	if d.lastErr != "" {
		d.log.Info("reconcile recovered")
		d.lastErr = ""
	}
	if !enforce.SameRejections(res.Rejected, d.lastRejected) {
		for _, rj := range res.Rejected {
			d.log.Warn("grant not enforced", "grant_id", rj.GrantID, "reason", rj.Reason)
		}
		d.lastRejected = res.Rejected
	}
	d.log.Debug("reconciled", "uplink", res.Uplink.Iface, "enforced", res.Enforced)
	return nextWait(time.Now(), res.NextExpiry, d.interval)
}

// nextWait is the periodic interval, shortened to wake just after the next
// grant expiry.
func nextWait(now, nextExpiry time.Time, interval time.Duration) time.Duration {
	wait := interval
	if !nextExpiry.IsZero() {
		if until := nextExpiry.Sub(now) + 100*time.Millisecond; until < wait {
			wait = until
		}
	}
	return max(wait, minDelay)
}
