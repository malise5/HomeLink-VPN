# 08 — Ubuntu Server 24.04 LTS Production Migration Plan

Spec §2B and §13.
The Arch prototype stays fully functional until the Ubuntu gateway is independently verified; nothing migrates automatically.

## 1. What is shared and what differs

| Concern | Shared (identical code/config) | Ubuntu adapter | Arch adapter |
|---------|-------------------------------|----------------|--------------|
| Binaries | `homelink-agent`, `homelink-netd`, `homelinkctl` (static Go, amd64/arm64) | — | — |
| Data plane | `hl0`, `inet homelink` table, policy routing, sysctls | — | — |
| Package | nfpm definition | `.deb`, `apt` repo signed | `.pkg.tar.zst` |
| Package deps | | `wireguard-tools`, `nftables` | `wireguard-tools`, `nftables` |
| Network manager | netd creates `hl0` itself | netplan/systemd-networkd: drop-in marks `hl0` unmanaged (`/etc/systemd/network/10-homelink-hl0.network` with `Unmanaged=yes`) | NetworkManager `unmanaged-devices` drop-in |
| Firewall frontend | detection | native nftables (default, ufw inactive) or ufw if active | ufw |
| Kernel | WireGuard in-tree on 6.8 HWE/GA kernels | — | — |
| Service | same unit files and hardening | AppArmor profile for netd/agent | — |
| Paths | `/usr/lib/homelink`, `/etc/homelink`, `/var/lib/homelink` | — | — |

The OS adapter interface (`netengine/platform`) covers: OS detection, package names, NM/networkd unmanaged marking, firewall frontend selection, sysctl drop-in path, and a capability report.
Adding a distro means implementing that interface, never forking the agent.

## 2. Target host baseline

* Ubuntu Server 24.04 LTS minimal, no desktop (spec §13), wired Ethernet uplink, UPS recommended.
* Hardware: any x86-64 or arm64 with ≥2 GB RAM; TPM 2.0 preferred so `systemd-creds` seals gateway keys to the TPM.
* `unattended-upgrades` for security updates; `systemd-timesyncd` or `chrony` synchronized.
* SSH: key-only, `PermitRootLogin no`, reachable only from the LAN or Tailscale.
* No Docker on the gateway.

## 3. Migration procedure

| Step | Action | Verification | Rollback |
|------|--------|--------------|----------|
| M1 | Install Ubuntu, apply baseline hardening (documented runbook) | CIS-lite checks script | reinstall |
| M2 | `apt install homelink` from signed repo | package signature, `homelinkctl doctor` all green | `apt purge homelink` |
| M3 | **Pair as a new gateway** (new WireGuard key, new mTLS cert) in the dashboard, same owner account | gateway appears with owner key pinned | unclaim gateway |
| M4 | Export owner-signed policy from Arch gateway: `homelinkctl export --policy` (grants, settings; **no private keys**) | signature valid on import | — |
| M5 | Owner approves **re-issuing** each device grant for the new gateway (batch approval, one WebAuthn ceremony over a list hash) | grants listed as active on new gateway | revoke batch |
| M6 | Clients receive a second gateway profile; owner tests from mobile data | P1.4 checklist on Ubuntu | disable profile |
| M7 | Parallel run ≥ 7 days with both gateways; switch router port-forward to the Ubuntu host when satisfied | health, sessions, no unexpected drops | point port-forward back to Arch |
| M8 | Owner decides whether to decommission the Arch gateway; if so, `homelinkctl uninstall` + baseline diff | baseline restored | reinstall from package |

**Why re-issue rather than copy keys:** copying the gateway's private key to a new host violates "keys never move" and would let both hosts impersonate the gateway.
Device identities and their public keys are preserved (spec §13); only the gateway identity is new, and devices learn the new gateway public key through the control plane.

## 4. Backup and restore

| Artefact | Backup | Contains secrets? |
|----------|--------|-------------------|
| Control plane DB | `pg_dump` nightly + WAL archiving (PITR), encrypted with age, off-site | No private keys by design; PII yes → encrypted |
| Keycloak DB | same | password hashes → encrypted |
| Gateway policy | `homelinkctl export --policy` (signed, no keys) | No |
| Gateway keys | **Not backed up**; a lost gateway is re-paired | — |
| Signing keys | KMS-managed | — |

Restore drills run quarterly against a staging stack; success = all gateways resync and all active grants still verify.

## 5. Health monitoring

* netd/agent export Prometheus metrics on `127.0.0.1:9477` (peers, handshakes age, bytes, applied version, reconcile errors, uplink state, NTP sync).
* Agent reports health to the control plane every 60 s; the control plane alerts the owner when a gateway is offline > 5 min (configurable).
* `homelinkctl doctor` prints a pass/fail report usable over SSH.

## 6. Software updates and rollback

* Agent checks the signed release feed; installs only when signature and version policy match; owner chooses `auto` / `notify` / `manual`.
* Packages keep the previous version in `/usr/lib/homelink/previous/`; a failed post-update health check rolls back automatically and reports.
* Database migrations are expand/contract so the API can roll back one version.

## 7. Production validation (exit criteria for Phase 7)

* All Phase 1–2 security and conformance suites pass on Ubuntu (CI runs them on `ubuntu-24.04` runners and a 24.04 VM).
* Reboot, uplink loss, control-plane outage and IP change scenarios pass.
* Backup → restore → resync drill passes.
* Arch gateway still passes its suite (both remain supported, spec §13).
