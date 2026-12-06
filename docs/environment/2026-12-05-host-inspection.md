# Host Inspection Report — 2026-12-05

All commands were read-only and run without root.
Identifying values (home public IP, tailnet name, Tailscale addresses, VPN profile names) are deliberately **not** recorded in the repository; placeholders are used.

## 1. Hosts

| | Arch laptop — **gateway candidate** | Fedora laptop — **dev workstation** |
|---|---|---|
| Hostname | `archlinux` | `fedora` |
| Hardware | Lenovo ideapad 310-15ISK, i5-6200U (4 threads), 11 GiB RAM | HP ProBook 450 G8, i7-1165G7 (8 threads), 15 GiB RAM |
| OS | Arch Linux (rolling) | Fedora 42 KDE — **EOL since 2026-05-27** |
| Kernel | 7.1.4-arch1 (+ `linux-lts` 6.18.40 installed) | 6.19.14-108.fc42 |
| Virtualization | bare metal | bare metal |
| Disk free | 65 GB of 238 GB (btrfs with snapshots) | 263 GB of 452 GB |
| Memory pressure | 7.5 GiB used, 2.6 GiB swap used | 11 GiB used, 18 GiB swap used |
| Power | AC, battery full | AC, battery not charging |
| TPM | **none exposed** | TPM 2.0 |
| Time | NTP synchronized (timesyncd), Africa/Nairobi | NTP synchronized (chronyd) |
| Default target | `graphical.target` (desktop session active) | desktop |

## 2. Networking — Arch (gateway)

| Item | Finding |
|------|---------|
| Uplink | `wlan0` Wi-Fi, `192.168.100.55/24` via DHCP, 2.4 GHz channel 1, power save on (NM default) |
| Ethernet | `enp1s0` present, **no carrier** |
| Default route | `via 192.168.100.1 dev wlan0` (single default, metric 600) |
| Router / DNS | `192.168.100.1` |
| Public IPv4 | `<home-public-ip>` (same as Fedora's direct path → same home connection) |
| IPv6 | link-local + RA default route, **no global address**, no IPv6 internet |
| Network manager | NetworkManager + wpa_supplicant; systemd-networkd and iwd inactive |
| `/etc/resolv.conf` | static file written by Tailscale (`100.100.100.100`); systemd-resolved inactive |
| Tailscale | active; uses table 52, rule prefs 5210–5270, fwmark `0x80000/0xff0000`; SSH from the workstation goes through it |
| Docker | active; 5 bridges `172.17–21.0.0/16` (all down) |
| Firewall | **ufw active**, `DEFAULT_INPUT_POLICY=DROP`, `DEFAULT_FORWARD_POLICY=DROP`, iptables 1.8.13 **nf_tables backend**; nftables service disabled; firewalld absent. Full ruleset not readable without root. |
| Forwarding | `net.ipv4.ip_forward=1` (already on, from Docker/ufw), IPv6 forwarding 0 |
| rp_filter | `all=1` (strict), `wlan0=2` |
| WireGuard | kernel module present for both kernels; **`wireguard-tools` not installed**; no WireGuard interfaces |
| Toolchain | Go 1.26.5, git, make, gcc, python3, docker |
| Listening | `sshd` on `0.0.0.0:22` and `[::]:22`; Tailscale; nothing else externally |
| Wi-Fi concurrency | AP+managed possible only on one channel (irrelevant: HomeLink needs no AP) |
| sudo | requires password |

## 3. Networking — Fedora (workstation)

| Item | Finding |
|------|---------|
| Uplink | `wlp0s20f3`, `192.168.100.56/24`, same Wi-Fi |
| **Default route** | **via a corporate OpenVPN `tun0` (metric 50)**, set to autoconnect; Wi-Fi default is metric 600 |
| Route collision | the VPN pushes `192.168.100.0/24 via tun0` (same prefix as the home LAN) — LAN hosts other than the router are routed into the corporate VPN while it is up |
| Public IPv4 | via default route: the employer's VPN egress; via Wi-Fi: `<home-public-ip>` |
| Firewall | firewalld, zone `FedoraWorkstation` on `wlp0s20f3`+`tun0` with masquerade and forward on, and TCP/UDP 1025–65535 open (Fedora default) |
| Other | Docker (firewalld backend), Tailscale, libvirt (installed, inactive), SELinux enforcing |
| Toolchain | Python 3.13, uv, Node 22, npm, Docker 29, Podman 5.8, git, make; **no Go**, no psql/redis CLI |

## 4. Implications for the design

1. **The gateway is the Arch laptop**; Fedora is the workstation and runs the backend stack in Docker.
   Fedora 42 being EOL matters only for development hygiene, not for the gateway.
2. **ufw + Docker both drop forwarded traffic** on Arch → the ufw frontend adapter (02 §4.2) is required from day one, plus a verified Docker coexistence check.
3. **Uplink pinning** (02 §3) is needed generally and is proven necessary by the workstation's VPN-owned default route.
4. Tunnel subnet must avoid `172.17–21/16`, `192.168.100/24`, `100.64/10`; default `10.77.0.0/24` is free on both hosts.
5. **No IPv6 internet** → full-tunnel clients route `::/0` into the tunnel and the gateway rejects it (no leak).
6. Testing from the Fedora laptop on the home LAN is not a remote-access test; use a phone on mobile data.
7. Laptop gateway caveats: Wi-Fi uplink, active desktop session (suspend risk), memory pressure, no TPM.

## 5. Security observations outside HomeLink's scope (owner action recommended)

| # | Observation | Risk | Recommendation |
|---|-------------|------|----------------|
| O1 | Arch user `malise` (member of `wheel` → sudo) had a **trivially guessable password**, and `sshd` permits password login (`PasswordAuthentication` not set → default `yes`) on all interfaces | Anyone on the tailnet (or LAN, if ufw allows 22) can brute-force SSH → root | **Change the password now** (`passwd` on the Arch laptop); then disable SSH password auth (proposed drop-in below) |
| O2 | The password was shared in a chat session | It must be considered disclosed | Covered by O1; it was used once to install an SSH key and was not stored |
| O3 | Fedora 42 is past end of life | No security updates on the workstation | Upgrade to a supported Fedora release when convenient |
| O4 | Fedora zone opens all high TCP/UDP ports on Wi-Fi **and** the corporate VPN | Services on high ports (e.g. `:3000`, `:7070` listening on all interfaces) reachable from LAN and the corporate network | Tighten the zone or bind dev services to `127.0.0.1` |
| O5 | Corporate VPN routes the whole home LAN prefix | Home LAN traffic leaks into the employer network while connected | Ask IT to scope the route or set `ipv4.never-default`/route filters locally |

**Resolved 2026-12-05:** the owner changed the password (O1, O2) and applied the SSH hardening below themselves; verified remotely that the server offers only `publickey`, that password and root logins are refused, and that key login works.

SSH hardening applied on the Arch laptop:

```sh
# /etc/ssh/sshd_config.d/10-hardening.conf  (sorted before 99-archlinux.conf; first value wins in sshd)
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
PubkeyAuthentication yes
```

Apply with `sudo sshd -t && sudo systemctl reload sshd` while keeping the current SSH session open, then test a new key-based login before closing it.
Rollback: delete the file and reload.

## 6. Change made during inspection

| Change | Host | Reason | Rollback |
|--------|------|--------|----------|
| Appended the workstation's existing public key (`~/.ssh/id_ed25519.pub`) to `~malise/.ssh/authorized_keys` via `ssh-copy-id` | Arch | Owner asked to secure the SSH access; replaces password use with key auth | Remove that line from `~/.ssh/authorized_keys` on the Arch laptop |
| Owner created `/etc/ssh/sshd_config.d/10-hardening.conf` (key-only SSH) and reloaded `sshd` | Arch | Close O1 | Delete the file, `sudo systemctl reload sshd` |

No packages, firewall rules, routes, sysctls or services were changed on either host.

## 7. Still unknown (needs owner or root)

* ~~Router WAN IP (CGNAT test)~~ Resolved: WAN IP equals the public IP (no CGNAT). First ISP hop is public; path MTU to the ISP is 1480, so the gateway tunnel MTU should be 1400.
* ~~Port-forwarding~~ Confirmed available (Forward Rules → IPv4 Port Mapping; no existing mappings). DHCP reservation available; `wlan0` uses its permanent MAC (stable for a reservation). No Ethernet cable: Wi-Fi uplink for the prototype.
* Full nftables ruleset and ufw rules on Arch (`sudo nft list ruleset`, `sudo ufw status verbose`).
* Whether ufw currently allows SSH on `wlan0` or only on `tailscale0`.
* Lid-close / suspend behaviour on Arch (logind settings were not readable as non-root output).
