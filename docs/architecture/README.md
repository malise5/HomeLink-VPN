# HomeLink Architecture (Phase 0)

Status: **Draft for owner approval** — 2026-12-05.
Authoritative requirements: [`HOMELINK_MASTER_SPEC.md`](../../HOMELINK_MASTER_SPEC.md).

## Documents

| # | Document | Spec sections |
|---|----------|---------------|
| 01 | [System architecture, control/data plane, flows](01-system-architecture.md) | 3, 4, 7 |
| 02 | [Network topology and data-plane design](02-network-topology.md) | 8, 12 |
| 03 | [Zero-trust security model and threat model](03-security-model.md) | 6, 7 |
| 04 | [Database architecture and ERD](04-database.md) | 10 |
| 05 | [API architecture](05-api.md) | 11 |
| 06 | [Repository structure](06-repository-structure.md) | 15 |
| 07 | [Arch Linux prototype plan](07-arch-prototype-plan.md) | 2A, 12 |
| 08 | [Ubuntu production migration plan](08-ubuntu-migration-plan.md) | 2B, 13 |
| 09 | [Roadmap and testing strategy](09-roadmap-and-testing.md) | 14, 16 |
| — | [Environment inspection report](../environment/2026-12-05-host-inspection.md) | 12 |

## Architectural decisions (summary)

Each decision is expanded in the referenced document.
Decisions marked **deviation** knowingly differ from the spec's suggestions and carry a justification, as spec §15 permits.

| ID | Decision | Why | Ref |
|----|----------|-----|-----|
| D1 | **Owner-signed grants.** A gateway admits a peer only if the grant carries a signature from the owner's pinned approval key (WebAuthn passkey). The cloud relays grants but cannot mint them. | Spec §4: control plane must not silently override owner policy. A compromised backend must not be able to add peers. | 03 |
| D2 | **The cloud may only restrict, never expand.** Cloud-signed revocations/suspensions are accepted; cloud-signed grants are rejected. | Fail-safe asymmetry: an outage or compromise can only reduce access. | 03 |
| D3 | **Device keys never leave the device.** The control plane stores only WireGuard public keys; no private key exists server-side. | Spec §6 "no shared private keys", §10 "no plaintext private keys". Removes the secret instead of encrypting it. One opt-in exception in standalone mode: `homelinkctl device add --generate-key` creates a device key in memory and prints it once in the device config; it is never stored. The default (`--pubkey`) keeps the key on the device. | 03, 04 |
| D4 | **Gateway is outbound-only toward the control plane** (mTLS, pull-based reconciliation, WebSocket wake-ups). No inbound management port. | Spec §8 "do not expose management interfaces". Works behind CGNAT. | 01 |
| D5 | **Privilege-separated gateway:** `homelink-agent` (unprivileged, talks to cloud) and `homelink-netd` (`CAP_NET_ADMIN`, re-verifies signatures, enforces). | The network-facing parser never holds network-admin capability; netd is the enforcement point. | 01, 03 |
| D6 | **HomeLink owns one nftables table (`inet homelink`) and never flushes others.** A *firewall frontend adapter* (nftables / ufw / firewalld) only "opens the door" in the host's primary firewall; all per-peer restriction lives in HomeLink's table. | In nftables, a drop in any table wins, so restriction composes but permission does not. Coexists with Docker, Tailscale, ufw. | 02 |
| D7 | **Capability-based platform adapters**, not distro forks: OS adapter (packages, paths, services) × firewall frontend × network manager. | Spec §2B "same code, OS abstraction layer". Arch and Ubuntu differ in fewer places than "distro" implies. | 02, 08 |
| D8 | **Uplink pinning via policy routing.** HomeLink traffic uses its own routing table and fwmark and never touches the main default route. | Spec §17 "never silently change the default route". Prevents egress via other VPNs (observed on the workstation). | 02 |
| D9 | **Transactional network changes with commit-confirm.** Every firewall/routing change is applied atomically, health-checked, and auto-reverted unless confirmed; every change is journaled with its inverse. | Spec §8, §17: validate, rollback, document every change. | 02, 07 |
| D10 | **Keycloak** as the OIDC provider; dashboard uses a **BFF** (tokens never reach browser JS); native clients use auth-code + PKCE. | Spec §5 auth requirements; avoids XSS token theft. | 03, 05 |
| D11 | **PostgreSQL Row-Level Security** as defence in depth under application object-level authorization. | Spec §10 tenant isolation; protects against a missed check in the API. | 04 |
| D12 | **Deviation:** authorization status lives on a **device↔gateway grant**, not on `devices`. | A device may be approved for one gateway and not another. | 04 |
| D13 | **Deviation:** Alembic migrations live in `apps/api/`; the network engine is a Go package set under `packages/netengine/`; a language-neutral `packages/protocol/` holds the signed-document schemas and test vectors. | Alembic is coupled to the SQLAlchemy models; signed formats must be byte-identical across Go/Python/TS. | 06 |
| D14 | **Prototype gateway is a standalone mode first** (local CLI approval, no cloud), then the cloud is added. | Proves the enforcement core and the owner-signature path independently of backend availability. | 07, 09 |

## Open questions for the owner

These block or shape Phase 1.
They are repeated with context in the inspection report.

1. ~~**CGNAT**~~ **Resolved 2026-12-05:** the router's internet WAN interface holds the public IP itself (no CGNAT, no double NAT); direct inbound WireGuard is possible with a port-forward. The router is an ISP-managed fibre ONT (TR-069 enabled), so the ISP could reset port-forwards remotely.
2. **Router access:** ~~port-forward~~ **confirmed 2026-12-05** (Huawei HG8546M: Forward Rules → IPv4 Port Mapping; currently no mappings; use the `INTERNET` WAN, never DMZ). DHCP reservation available (LAN Configuration → DHCP Static IP Configuration); the gateway's Wi-Fi uses its permanent hardware MAC, so a reservation is stable.
3. ~~**Wired uplink**~~ **Resolved:** no cable available; the prototype uses the Wi-Fi uplink (`wlan0`). Wi-Fi power save and suspend handling are proposed at install (07 §3).
4. **Docker on the gateway:** Docker is active on the Arch laptop and installs `FORWARD` policy `DROP`. Keep it running (we coexist) or stop it during gateway testing?
5. **Domain:** do you own a domain for the control plane / DDNS, or should Phase 1–2 run without one?
