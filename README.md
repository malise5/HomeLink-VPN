# HomeLink

Secure, self-hosted access to your own home internet connection from anywhere, over WireGuard.
Every device is individually authorized by the gateway owner, and the home gateway itself enforces that authorization.

> Status: **Phase 1 (Arch Linux gateway) in progress.**
> Not ready for use.

## Documentation

* Requirements: [`HOMELINK_MASTER_SPEC.md`](HOMELINK_MASTER_SPEC.md)
* Architecture (Phase 0): [`docs/architecture/`](docs/architecture/README.md)
* Host inspection: [`docs/environment/`](docs/environment/)

## Repository layout (current)

| Path | Contents |
|------|----------|
| `packages/netengine/` | Go network engine: WireGuard, the `inet homelink` nftables table, policy routing, host detection, diagnostics |
| `packages/netengine/netlab/` | Disposable network-namespace lab with real WireGuard and nftables |
| `services/gateway-agent/cmd/homelinkctl/` | Gateway admin CLI: `diagnose`, `init`, `device add/list/config/revoke`, `status` |
| `services/gateway-agent/cmd/homelink-netd/` | Enforcement daemon: converges the kernel on owner-signed grants |
| `services/gateway-agent/internal/` | `grant` (signed authorizations), `state` (on-disk store), `enforce` (reconciler), `admin` (owner operations), `owner` (owner key) |
| `packaging/` | systemd unit (hardened), sysusers, tmpfiles and modules-load files |

## Development

Requires Go 1.26, `nftables` and `iproute2` on Linux.

```sh
make lint       # gofmt + go vet
make test       # unit tests (race detector)
make netlab     # data-plane tests in a throwaway user+network namespace (no host changes)
make build      # bin/homelinkctl, bin/homelink-netd
make arch-pkg   # dist/arch/homelink-gateway-*.pkg.tar.zst (builds only; does not install)
make vuln       # govulncheck
```

`homelinkctl diagnose` prints a read-only gateway readiness report and needs no root.

Gateway commands require root and change only HomeLink's own state; `homelink-netd` applies each change:

```sh
sudo homelinkctl init --endpoint <public-ip>
sudo homelinkctl device add phone --pubkey <key-from-phone> --internet
sudo homelinkctl device list
sudo homelinkctl device revoke phone
```

Host changes (sysctls, ufw rules, Wi-Fi power saving, keep-awake, services) are made only by `sudo homelinkctl install`, which shows its plan first, journals every change, and rolls itself back unless confirmed with `sudo homelinkctl confirm`.
`sudo homelinkctl uninstall` undoes exactly what was journaled.
The [installation and user manual](docs/manual/README.md) walks through setup, devices, router configuration and uninstalling.
The [checkpoint runbook](docs/runbooks/checkpoint-1.md) is the engineering acceptance test on real hardware.

The owner key (`/etc/homelink/owner.key`) is readable only by root.
`homelink-netd` runs as the unprivileged `homelink` user with only `CAP_NET_ADMIN`, so it can verify approvals but never create them.

## License

MIT — see [LICENSE](LICENSE).
