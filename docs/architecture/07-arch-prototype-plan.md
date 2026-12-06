# 07 — Arch Linux Prototype Plan

Target gateway: **Arch laptop `archlinux`** (Lenovo ideapad 310-15ISK), reached from the Fedora workstation over Tailscale.
Development workstation: **Fedora laptop** (builds, backend Docker stack, docs).
Facts below come from the [inspection report](../environment/2026-12-05-host-inspection.md).

Nothing in this plan is executed until the owner approves it, step group by step group.

## Progress

| Step group | Status |
|------------|--------|
| P1.0 Read-only baseline (sudo) | Awaiting approval |
| P1.1 Packages | Awaiting approval (`wireguard-tools` only) |
| P1.2 Build and lab test | **Done.** Network engine; owner-signed grants; state store; reconciler with rollback; `homelink-netd`; `homelinkctl` init/device/status; journaled `install`/`confirm`/`rollback`/`uninstall` with automatic rollback of unconfirmed installs; ufw adapter; hardened systemd units; Arch package (`make arch-pkg`). Lab: 10 data-plane, 6 enforcement and 3 owner-workflow scenarios pass. |
| P1.3 Real-hardware checkpoint | Ready: [runbook](../runbooks/checkpoint-1.md). Needs the owner. |
| P1.3 – P1.5 | Not started |

## 1. Operating rules on the gateway host

1. Every change is listed beforehand with its exact command, its effect and its rollback.
2. Changes are recorded in `/var/lib/homelink/journal/` (machine-readable) and in `docs/environment/changes-arch.md` (human-readable).
3. HomeLink never: flushes the nftables ruleset, edits other tables, edits the main routing table's default route, changes NetworkManager connection profiles, touches Docker or Tailscale configuration, or modifies `sshd`.
4. Network changes use **commit-confirm**: apply → health check (uplink gateway reachable, DNS resolves, Tailscale peer reachable, internet reachable) → auto-revert after 60 s unless confirmed.
5. Testing that needs root and mutates networking runs first in **network namespaces** (rootless `unshare -rn` where possible), and only then on the real interfaces.
6. A Tailscale SSH session stays open during real-interface changes as an out-of-band path (Tailscale uses its own rules and table 52, which HomeLink does not touch).

## 2. Step groups

### P1.0 Read-only baseline (needs sudo, no changes)

Commands for the owner to run (or approve me running with sudo):

```sh
sudo nft list ruleset > ~/homelink-baseline/nft-ruleset.txt
sudo ufw status verbose  > ~/homelink-baseline/ufw.txt
sudo sshd -T | grep -E '^(passwordauthentication|permitrootlogin|pubkeyauthentication|listenaddress|port) '
ip -d link; ip rule; ip route show table all > ~/homelink-baseline/routes.txt
sysctl -a 2>/dev/null | grep -E 'ip_forward|forwarding|rp_filter' > ~/homelink-baseline/sysctl.txt
```

The baseline is the reference for the uninstall verification ("system equals baseline except HomeLink artefacts").

### P1.1 Packages (approval required)

| Package | Why | Already present |
|---------|-----|-----------------|
| `wireguard-tools` | Human diagnostics (`wg show`) and break-glass recovery; the agent itself uses netlink | **No** — only new package |
| `nftables` | `nft` for diagnostics | Yes (1.1.6) |
| `go` | Build the agent locally | Yes (1.26.5) |

The kernel module `wireguard` ships with both installed kernels (`linux` 7.1.4, `linux-lts` 6.18); no DKMS needed.

Rollback: `sudo pacman -Rns wireguard-tools`.

### P1.2 Build and lab test (no host changes)

* Implement `packages/netengine` and `homelink-netd` against a **netns lab**: namespaces `client`, `internet`, `gateway`, `lan`, joined by veth pairs, entirely inside a user namespace; the host's interfaces, rules and firewall are untouched.
* Golden-file tests for the rendered `inet homelink` table; conformance tests send real packets through the lab (allowed vs blocked matrix from doc 03 §6).
* Runs on both laptops and in GitHub Actions.

### P1.3 Install gateway in standalone mode (approval required)

Standalone = no control plane yet; owner approves devices with `homelinkctl approve` at the console, which signs grants with a local owner key (Ed25519 file key in Phase 1; replaced by the pinned passkey in Phase 2/3).

| Change | Effect | Rollback |
|--------|--------|----------|
| Create system users `homelink`, `homelink-net` | Service identities | `userdel` |
| Install binaries to `/usr/lib/homelink/`, units to `/usr/lib/systemd/system/` (via a locally built Arch package) | Services available, not enabled | `pacman -R homelink` |
| `/var/lib/homelink/` (0750), keys via `systemd-creds` | State | removed by uninstall |
| `sysctl` drop-in `/etc/sysctl.d/90-homelink.conf` with `net.ipv4.ip_forward=1` | **No runtime change**: already `1` on this host (set by Docker/ufw). The drop-in makes HomeLink's requirement explicit and survives Docker removal. | delete file; the journal records the prior value `1`, so uninstall does not reset it |
| `hl0` WireGuard interface (created by netd, not NetworkManager); NetworkManager told to ignore it via `/etc/NetworkManager/conf.d/90-homelink-unmanaged.conf` (`unmanaged-devices=interface-name:hl0`) | Tunnel interface | delete link; delete conf file; `nmcli general reload` |
| Table `inet homelink` | Per-peer filtering, NAT | `nft delete table inet homelink` |
| Policy routing rules prefs 5100/5101, table 4777 | Uplink pinning | `ip rule del pref 5100/5101`; `ip route flush table 4777` |
| ufw: `allow in on wlan0 to any port <wgport> proto udp comment 'homelink'`; `route allow in on hl0 out on wlan0 comment 'homelink'` | Opens WG port and forward path through ufw's DROP policies | `ufw delete …` (same rules) |
| Docker forward-drop coexistence (only if trace shows Docker drops `hl0` traffic): one rule in `DOCKER-USER` | Lets HomeLink traffic past Docker's FORWARD policy | delete the rule |
| Enable `homelink-netd.service` | Starts at boot, restores state | `systemctl disable --now` |

Router (owner action, not automatable): UDP port-forward `<wgport>` → `192.168.100.55`, and a DHCP reservation for `192.168.100.55`.

### P1.4 Prove remote access (owner participation)

1. On a phone: install the official WireGuard app; generate keys **on the phone**; send only the public key (QR) to `homelinkctl request` on the gateway.
2. Owner approves at the console; phone receives a config QR without a private key and imports it.
3. Phone on **mobile data** (Wi-Fi off) connects; verify:
   * a what-is-my-IP site shows `<home-public-ip>`;
   * DNS leak test shows only the configured resolver;
   * `192.168.100.1` (router admin) unreachable, other LAN hosts unreachable, gateway SSH unreachable over the tunnel;
   * an IPv6-only site fails fast (no leak);
   * a second test peer cannot reach the first.
4. Revoke → phone loses access immediately; re-importing the old config fails.
5. Reboot gateway → tunnel comes back without intervention.

### P1.5 Uninstall drill

`homelinkctl uninstall` replays the journal in reverse; then the P1.0 baseline commands are re-run and diffed.
Acceptance: the only differences are expected (e.g. installed package left in place if the owner chooses).

## 3. Laptop-gateway caveats (documented, not auto-fixed)

| Issue | Impact | Proposed handling (each needs approval) |
|-------|--------|------------------------------------------|
| Suspend on lid close / idle (graphical session active) | Gateway disappears | netd holds a `sleep` inhibitor lock while peers are connected; or owner sets `HandleLidSwitchExternalPower=ignore` |
| Wi-Fi uplink, power save on | Latency and drops | Prefer Ethernet; or NetworkManager `wifi.powersave=2` for the `Malise` profile |
| 11 GiB RAM, 2.6 GiB swap in use, desktop workload | Agent must stay small | Budget: netd + agent < 50 MiB RSS, < 1 % CPU idle; measured in Phase 1 |
| No TPM | Gateway keys protected by host credential key only | Accepted for prototype; noted for production hardware choice |
| Docker and Tailscale share the host | Rule-ordering interactions | Detected and traced at install; never modified |

## 4. Acceptance criteria for Phase 1

* Netns lab conformance suite passes (all allow/deny cases).
* Real remote access from mobile data via home IP, verified with the checklist above.
* Revocation is effective in under 2 seconds locally.
* Reboot recovery without network access to any cloud.
* Uninstall restores the baseline.
* No private key appears in logs, journal, `ps` output, or the repository (`gitleaks`, log grep test).
