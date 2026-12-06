# 02 — Network Topology and Data Plane

## 1. Physical topology (prototype, as inspected 2026-12-05)

```mermaid
flowchart TB
    INET(("Internet"))
    ISP["ISP<br/>public IPv4 <home-public-ip><br/>(CGNAT status: UNKNOWN)<br/>no global IPv6 observed"]
    RTR["Home router 192.168.100.1<br/>NAT · DHCP · Wi-Fi 'Malise' ch1 2.4 GHz<br/>needed: UDP port-forward → .55"]

    subgraph LAN["Home LAN 192.168.100.0/24"]
        ARCH["<b>Arch laptop — GATEWAY</b><br/>Lenovo ideapad 310 · i5-6200U · 11 GiB<br/>wlan0 192.168.100.55 (enp1s0 no carrier)<br/>ufw active · Docker · Tailscale<br/>hl0 10.77.0.1/24 · fdXX::1/64 (planned)"]
        FED["Fedora laptop — DEV WORKSTATION<br/>wlp0s20f3 192.168.100.56<br/>Docker (backend stack) · corporate OpenVPN tun0"]
        HH["Other household devices<br/>(must be unreachable by default)"]
    end

    PHONE["Remote phone / laptop<br/>(mobile data, hotel Wi-Fi)<br/>hl0 peer 10.77.0.x"]
    CP["HomeLink control plane<br/>(dev: Docker on Fedora;<br/>prod: cloud)"]

    INET --- ISP --- RTR
    RTR --- ARCH
    RTR --- FED
    RTR --- HH
    PHONE == "WireGuard UDP :<random port>" ==> INET
    ARCH -. "mTLS outbound" .-> CP
```

Remote-access tests **must** use a device on a genuinely external network (e.g. phone on mobile data).
Testing from the Fedora laptop on the same LAN only exercises hairpin NAT, which many routers do not support, and does not prove remote access.

## 2. Addressing plan

| Item | Value | Rule |
|------|-------|------|
| Tunnel IPv4 | A `/24` chosen at install from `10.0.0.0/8`, rejecting any prefix that overlaps a route or address on the host; default candidate `10.77.0.0/24` | Must not overlap: `192.168.100.0/24`, `172.16.0.0/12` (Docker), `100.64.0.0/10` (Tailscale/CGNAT), `192.168.200.0/24` and `172.16.10.0/24` (corporate VPN routes seen on workstation). |
| Gateway tunnel address | `.1` | |
| Peer addresses | One `/32` per device grant, allocated by the control plane, unique per gateway (DB constraint), re-verified by netd | AllowedIPs on the gateway side = exactly the peer's `/32` + `/128`; prevents spoofing another peer's address. |
| Tunnel IPv6 | Random RFC 4193 ULA `/64` per gateway (`fdXX:XXXX:XXXX:1::/64`) | Used for intra-tunnel addressing only. |
| WireGuard listen port | Random UDP port in 20000–60000 chosen at install | Avoids default-port scanning noise; not a security control. |
| MTU | `hl0` 1420; client default 1280 on mobile platforms, 1380 elsewhere; TCP MSS clamped to path MTU in `forward` | Mobile carriers frequently have <1500 paths. |

The allocator re-checks for overlap whenever routes change (e.g. a new VPN on the host) and raises a health alert instead of silently renumbering peers.

## 3. Routing design: uplink pinning (D8)

HomeLink never edits the main routing table's default route.
Forwarded tunnel traffic is steered with policy routing:

```
ip rule   pref 5100  iif hl0                      lookup 4777   # traffic from peers
ip rule   pref 5101  fwmark 0x4c000000/0xff000000 lookup 4777   # gateway's own WG UDP replies
table 4777: default via <uplink gw> dev <uplink iface>   (+ connected LAN route for LAN grants)
```

* WireGuard's socket uses `fwmark 0x4c000000` so handshake replies leave via the real uplink, even if another VPN (e.g. a corporate OpenVPN `tun0`) owns the main default route.
  That exact situation exists on the Fedora workstation today: its default route is via `tun0`, and replies would otherwise exit through the employer network with the wrong source IP.
* Table ID `4777`, rule preferences `5100–5101` and the fwmark were chosen to avoid the ones in use: Tailscale uses table `52`, prefs `5210–5270` and mark bits `0xff0000` (which it also rewrites on some packets), Docker/Kubernetes use the low 16 bits, so HomeLink uses only the top byte (`0x4c000000/0xff000000`).
  netd **detects collisions at install** and picks alternatives if needed.
* `table 4777` is rewritten when the uplink changes (netlink route monitor).
* `rp_filter` (found by the netns lab): with strict reverse-path filtering **and** a competing lower-metric default route (another VPN), the kernel validates inbound WireGuard packets against the main table, sees the wrong interface and drops the handshake.
  The HomeLink table marks inbound WireGuard UDP on the uplink with the HomeLink fwmark, and with `net.ipv4.conf.<uplink>.src_valid_mark=1` the reverse-path check then uses the HomeLink table.
  The installer proposes that sysctl **only** when diagnostics report a competing default route; the Arch gateway does not currently need it (single default route).

Removing HomeLink deletes two rules, one table and one mark: nothing else in routing is touched.

## 4. Firewall design (D6)

### 4.1 HomeLink's own table

All HomeLink rules live in **one table, `inet homelink`**.
HomeLink never runs `flush ruleset` and never edits other tables.

The table is rendered from a typed, validated policy by `packages/netengine/firewall` and applied as a script fed to `nft` on stdin:

* `nft --check` validates every script against the running kernel before anything is committed (spec §8).
* The script begins with `table inet homelink` / `delete table inet homelink`, so the whole replacement is one atomic kernel transaction.
* Only typed values (`netip` addresses and prefixes, validated interface names, integers) are rendered, so no untrusted string reaches the parser.
* The rendered output is golden-tested; the canonical example is [`firewall/testdata/mixed_peers.nft`](../../packages/netengine/firewall/testdata/mixed_peers.nft).

Chains, in evaluation order for tunnel traffic:

| Chain | Hook | Purpose |
|-------|------|---------|
| `prerouting` | prerouting, mangle | Marks inbound WireGuard UDP on the uplink with the HomeLink fwmark (other mark bits preserved), see §3 |
| `input` → `tunnel_to_host` | input | From the tunnel, only echo requests to the gateway's tunnel address; everything else on the gateway (SSH, Docker ports) is dropped |
| `forward` → `from_tunnel` | forward | Client isolation → IPv6 reject → router block → LAN grants → private-range drop → uplink pinning → internet grants → default deny |
| `forward` → `to_tunnel` | forward | Only established/related traffic enters the tunnel; MSS clamp |
| `postrouting` | nat | Masquerade tunnel sources leaving the uplink |

Key properties:

* **Default deny** inside the table for anything from the tunnel.
* **Client isolation**, **router admin blocked**, **gateway services blocked** (SSH on `0.0.0.0:22` is unreachable from the tunnel), **LAN access only with an explicit `lan` permission** for listed destinations.
* **Internet and LAN are separate permissions**, as spec §6 requires.
* Base chains use `policy accept` at priority `filter - 5` so HomeLink never breaks host traffic it does not own; restriction applies only to packets on `hl0`.

### 4.2 Why a frontend adapter is still required

In nftables a packet must be accepted by **every** base chain on a hook; a `drop` in any table wins.
HomeLink's table can therefore **restrict** on its own but cannot **permit** forwarding that another firewall drops.
Both hosts already drop forwarded traffic elsewhere:

| Host | Existing forward drop | Adapter action ("open the door" for `hl0` only) |
|------|-----------------------|---------------------------------------------------|
| Arch (gateway) | ufw `DEFAULT_FORWARD_POLICY="DROP"`; Docker `FORWARD` policy `DROP` (iptables-nft) | `ufw route allow in on hl0 out on <uplink>` + `ufw allow in on <uplink> to any port <wg> proto udp`, each tagged `comment 'homelink'` |
| Ubuntu 24.04 (prod default) | none if ufw inactive; Docker not installed on gateway | native: nothing beyond `inet homelink`; if ufw active → same as Arch |
| Fedora (not a target) | firewalld | firewalld zone `homelink` + policy `homelink-egress` via D-Bus |

Adapters are chosen by **detection**, not by distro name, and are recorded in the install manifest.
If Docker is present, netd verifies the effective verdict with a synthetic trace (`nft monitor trace` in a test window) after apply, because Docker's `DOCKER-USER`/`DOCKER-FORWARD` ordering differs across Docker versions.

## 5. DNS

| Phase | Behaviour |
|-------|-----------|
| 1–5 | Clients use public resolvers (owner-selectable: 1.1.1.1 / 9.9.9.9) **through the tunnel**; nothing listens on the gateway. Full-tunnel clients therefore cannot leak DNS outside the tunnel. |
| 6 | Optional embedded forwarder in netd bound to `10.77.0.1:53` only, for split DNS and home-name resolution. |

The Arch host's `/etc/resolv.conf` is currently written by Tailscale (`100.100.100.100`); HomeLink does not depend on the host resolver for forwarded traffic, so this is unaffected.

## 6. IPv6

Neither host has a global IPv6 address (RA default route exists, no GUA, `api6.ipify.org` unreachable).
Therefore:

* Full-tunnel clients get `AllowedIPs = 0.0.0.0/0, ::/0` so IPv6 cannot bypass the tunnel.
* Clients receive only a ULA tunnel address; RFC 6724 address selection then prefers IPv4 for global destinations, so applications rarely attempt IPv6 at all.
* `net.ipv6.conf.all.forwarding` stays `0`, so any IPv6 packet from the tunnel that is not for the gateway is discarded by the kernel.
* As defence in depth (e.g. if another service enables IPv6 forwarding host-wide), `from_tunnel` rejects IPv6 with `admin-prohibited`.
* When a GUA is detected later, the owner can enable IPv6 egress (NAT66 or routed prefix — design deferred to Phase 6).

## 7. Tunnelling modes

| Mode | Client `AllowedIPs` | Permission required |
|------|---------------------|---------------------|
| Full tunnel | `0.0.0.0/0, ::/0` | `internet` |
| Split: home LAN only | tunnel `/24` + granted LAN CIDRs | `lan` |
| Split: home LAN + selected destinations | tunnel `/24` + granted CIDRs | `lan` / `internet` |

The client's AllowedIPs are a **convenience**; enforcement is always on the gateway.

## 8. Reachability, NAT traversal and relay

| Scenario | Detection | Strategy |
|----------|-----------|----------|
| Public IPv4, port-forward possible | Router WAN IP == observed public IP; external UDP probe succeeds | **Direct** (default). |
| Double NAT | Router WAN IP is private (RFC 1918) | Port-forward on both devices, or relay. |
| CGNAT | Router WAN IP in `100.64.0.0/10` or ≠ observed public IP | **Relay** (Phase 6). |
| Dynamic IP | Control plane observes gateway's mTLS source IP | Endpoint/DDNS update automatically; no third-party "what is my IP" service. |
| UPnP / NAT-PMP | — | **Off by default** (exposes a mapping API to every LAN device); owner opt-in only. |

**Reachability probe (Phase 6):** owner-signed config can enable a *probe peer*: a WireGuard peer whose key belongs to the control plane, with **empty AllowedIPs** so no traffic can pass.
A completed handshake proves the port-forward works end to end.

**Relay (Phase 6) outline**

* The gateway keeps an outbound UDP association to the relay; the relay allocates it a port.
* Clients obtain short-lived **relay tickets** (signed by the control plane, bound to device, gateway, expiry) and present them in a small framing header that the relay strips before forwarding.
* The relay validates WireGuard `mac1` against the gateway's public key to drop junk before forwarding.
* The relay sees only ciphertext and metadata (IPs, byte counts); it never holds WireGuard keys.
* Per-ticket and per-gateway rate limits; tickets are revocable; relay health is exported to Prometheus.
* An owner may run their own relay on a VPS with the same binary.

## 9. Wi-Fi considerations (spec §12)

* HomeLink does **not** need an access point; the gateway routes between `hl0` and its existing uplink.
* Arch `wlan0` supports AP+managed only on a single channel; HomeLink never creates an AP, so this is irrelevant unless a future feature requires it.
* Wi-Fi power save and suspend affect a laptop gateway: Phase 1 documents (but does not apply without approval) a `systemd-inhibit`-based sleep inhibitor held by netd while peers are active and a NetworkManager power-save override for the uplink.
* Ethernet (`enp1s0`) is preferred when available; uplink selection follows the main table's default route at install, then is pinned and monitored.
