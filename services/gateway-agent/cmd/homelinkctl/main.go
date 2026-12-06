// Command homelinkctl is the local HomeLink gateway administration tool.
//
// "diagnose" is read-only. The gateway commands (init, device, status) change
// only HomeLink's own state, require root, and take effect through
// homelink-netd. Host installation (firewall frontend, services, sysctls) is
// a separate, journaled step.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"

	"github.com/malise5/HomeLink-VPN/packages/netengine/diagnostics"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `homelinkctl - HomeLink gateway administration

Usage:
  homelinkctl diagnose [--json]        Read-only host readiness report
  homelinkctl init [flags]             Create the owner key and gateway identity
      --endpoint HOST   public IP or DNS name clients connect to
      --port N          WireGuard UDP port (default 51820)
      --uplink IFACE    pin the uplink (default: detect)
      --tunnel CIDR     tunnel subnet (default: first free 10.x.y.0/24)
      --dns LIST        resolvers for full-tunnel clients (default Quad9)
  homelinkctl device add NAME (--pubkey KEY | --generate-key) [--internet] [--lan LIST] [--expires 24h]
                                       Approve a device and print its config
  homelinkctl device list [--json]     Devices and whether each is enforced
  homelinkctl device config NAME       Print a device's config (without its key)
  homelinkctl device revoke NAME|ID    Revoke a device permanently
  homelinkctl status                   Gateway summary and devices
  homelinkctl install [--dry-run] [--yes] [--keep-wifi-powersave] [--allow-suspend] [--confirm-within 10m]
                                       Make the host changes (shown first), journaled
  homelinkctl confirm                  Keep a new install (otherwise it rolls back by itself)
  homelinkctl rollback                 Undo the install now
  homelinkctl uninstall                Undo the install; keeps the owner key and devices
  homelinkctl version                  Print version

Common flags: --state-dir DIR (default /var/lib/homelink), --owner-key FILE
(default /etc/homelink/owner.key). Gateway commands require root.

`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	e := newEnv(stdout, stderr)
	switch args[0] {
	case "init":
		return e.cmdInit(args[1:])
	case "device":
		return e.cmdDevice(args[1:])
	case "status":
		return e.cmdStatus(args[1:])
	case "install":
		return e.cmdInstall(args[1:])
	case "confirm":
		return e.cmdConfirm(args[1:])
	case "rollback":
		return e.cmdRollback(args[1:], false)
	case "uninstall":
		return e.cmdRollback(args[1:], true)
	case "diagnose":
		return diagnose(ctx, args[1:], stdout, stderr)
	case "version":
		fmt.Fprintln(stdout, version)
		return 0
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

func diagnose(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("diagnose", flag.ContinueOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "emit JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	report := diagnostics.Run(ctx)
	var err error
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(report)
	} else {
		err = report.WriteText(stdout)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if !report.Ready() {
		return 1
	}
	return 0
}
