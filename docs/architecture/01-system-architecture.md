# 01 — System Architecture

## 1. Principles

1. **Your connection, your permission.** Only the gateway owner can authorize access to their gateway, and the gateway verifies that authorization cryptographically itself.
2. **Default deny everywhere.** Gateway firewall, API authorization, database rows, relay forwarding.
3. **Control plane manages; data plane carries.** No user traffic ever transits HomeLink cloud infrastructure, except opaque, end-to-end encrypted WireGuard packets through the optional relay.
4. **Minimum secrets, minimum privilege.** Private keys are generated where they are used and never move.
5. **Reversible host changes.** Every change on a host is journaled, atomic and revertible.
6. **Same code on every OS.** OS differences are isolated in adapters behind interfaces.

## 2. Components

| Component | Tech | Runs on | Responsibility |
|-----------|------|---------|----------------|
| **Clients** | Official WireGuard libraries (wireguard-go / wireguard-apple / wireguard-android / wireguard-nt), Go CLI for Linux | Remote devices | Login (OIDC + PKCE), local key generation, enrollment request, tunnel management, status |
| **Dashboard** | React + TypeScript + Tailwind + shadcn/ui (Radix) | Browser | Owner UI: approvals (WebAuthn signing), devices, gateways, security, logs |
| **Control plane API** | Python 3.13, FastAPI, Pydantic v2, SQLAlchemy 2 (async), Alembic | Cloud / self-hosted server | Accounts, gateways, devices, grants, policy distribution, audit, notifications |
| **Identity provider** | Keycloak | Cloud | OIDC, MFA (TOTP + WebAuthn), refresh-token rotation, sessions |
| **Datastores** | PostgreSQL 17, Redis 7 | Cloud | System of record; rate limits, wake-up pub/sub, short-lived state |
| **Gateway agent** | Go (`homelink-agent`) | Home gateway | mTLS session to control plane, fetch desired state, report health, forward to netd |
| **Network engine** | Go (`homelink-netd` + `packages/netengine`) | Home gateway | Verify signed grants, program WireGuard, nftables, routes, sysctls; health checks; rollback |
| **Relay** (optional, Phase 6) | Go | Cloud edge or user VPS | Forward opaque WireGuard UDP for CGNAT'd gateways |
| **Notification worker** | Python (same codebase as API, separate process) | Cloud | Email / push / WebSocket fan-out via transactional outbox |

## 3. Logical architecture

The spec's §4 chain, made precise: the management path (left) and the traffic path (right) never share a hop.

```mermaid
flowchart TB
    subgraph Remote["Remote location"]
        DEV["Remote device<br/>HomeLink client<br/>(holds own WG private key)"]
    end

    subgraph Cloud["HomeLink control plane (management only)"]
        IDP["Keycloak<br/>OIDC + MFA"]
        API["Control plane API<br/>FastAPI"]
        PG[("PostgreSQL")]
        RD[("Redis")]
        NW["Notification worker"]
        DASH["Dashboard (SPA + BFF)"]
        API --- PG
        API --- RD
        NW --- PG
        DASH --> API
    end

    subgraph Home["Home network"]
        subgraph GW["Home gateway (Arch → Ubuntu)"]
            AG["homelink-agent<br/>(unprivileged)"]
            ND["homelink-netd<br/>(CAP_NET_ADMIN)<br/>verifies owner signatures"]
            WG["WireGuard iface hl0"]
            NFT["nftables table inet homelink<br/>+ policy routing table"]
            AG -- "unix socket<br/>signed desired state" --> ND
            ND --> WG
            ND --> NFT
        end
        RTR["Home router<br/>(NAT, UDP port-forward)"]
    end

    OWNER["Owner<br/>(dashboard + passkey)"]
    NET(("Public Internet"))

    DEV -- "① OIDC login / enrollment request (HTTPS)" --> API
    DEV -. "login" .-> IDP
    OWNER -- "② approve: WebAuthn signature over grant" --> DASH
    AG -- "③ mTLS, outbound only: pull state, push health" --> API

    DEV == "④ WireGuard UDP (data plane)" ==> RTR
    RTR == "port-forward" ==> WG
    WG == "authorized forwarding" ==> NFT
    NFT == "masquerade via home uplink" ==> RTR
    RTR == "home public IP" ==> NET
```

## 4. Control plane vs data plane

| | Control plane | Data plane |
|---|---|---|
| Purpose | Identity, ownership, authorization, configuration, audit | Encrypted IP traffic between authorized devices and the gateway |
| Protocols | HTTPS (TLS 1.3), mTLS for gateways, WebSocket | WireGuard (Noise IK, ChaCha20-Poly1305) over UDP |
| Path | Device/owner ↔ cloud; gateway → cloud (outbound) | Device ↔ home gateway directly (or via opaque relay) |
| Sees user traffic? | **Never** | Only the home gateway decrypts |
| Failure impact | No new enrollments or changes; existing authorized tunnels continue per owner offline policy | Remote devices lose connectivity |
| Authority | Proposes state; may revoke | Gateway (netd) is the final authority; enforces only owner-signed grants |

**Independence guarantees**

* The gateway persists its last verified desired state on disk (`/var/lib/homelink/state/`) and restores it at boot without contacting the cloud.
* Clients cache their tunnel configuration and connect without the control plane.
* The control plane holds no key that can admit a peer (D1), so it cannot override the owner silently.

**Offline policy** (owner-signed gateway setting):

| Policy | Behaviour while the control plane is unreachable |
|--------|---------------------------------------------------|
| `continue` (default) | Existing grants stay valid until their own expiry. |
| `continue_for=<duration>` | Existing grants stay valid for at most `duration` after last successful sync, then suspended. |
| `suspend` | All peers are suspended until sync resumes. |

In every mode, **no new peer can be added during an outage**, because new peers require an owner-signed grant delivered through the control plane.
The one exception is **local console approval** (`homelinkctl approve`), which requires root on the gateway, i.e. physical owner presence; it is audited and reported at next sync.

## 5. Gateway internal architecture

```mermaid
flowchart LR
    subgraph agent["homelink-agent (user: homelink, no caps)"]
        CC["Control-plane client<br/>mTLS, retries, backoff"]
        HS["Health reporter"]
        UP["Update checker<br/>(signature-verified)"]
    end
    subgraph netd["homelink-netd (user: homelink-net, CAP_NET_ADMIN only)"]
        VER["Verifier<br/>owner sig, gateway id,<br/>version monotonicity, expiry"]
        REC["Reconciler<br/>desired → actual"]
        TXN["Change transaction<br/>journal + commit-confirm"]
        subgraph ne["packages/netengine"]
            WGA["wireguard (wgctrl/netlink)"]
            FWA["firewall (google/nftables)<br/>+ frontend adapter"]
            RTA["routing (netlink rules/tables)"]
            SYS["sysctl"]
            DIAG["diagnostics"]
        end
        STORE[("state + journal<br/>/var/lib/homelink")]
    end
    CLI["homelinkctl (root)<br/>status, pair, approve,<br/>revoke, rollback, uninstall"]

    CC -- "desired-state bundle" --> VER
    VER --> REC --> TXN --> ne
    TXN --> STORE
    CLI -- "unix socket (root only)" --> netd
    netd -- "observed state, metrics" --> HS
```

* netd programs WireGuard, addresses, routes and rules through **netlink libraries**, never by shelling out to `wg`/`ip`.
  Firewall changes are the one exception by design: they are rendered from typed values and fed to `nft` on stdin, because `nft --check` gives kernel-validated, atomic transactions (see 02 §4.1).
  `wireguard-tools` is installed for **human** diagnostics and break-glass recovery.
* The reconciler is **idempotent**: it reads actual kernel state, diffs it against desired state, and applies the minimum change in one nftables transaction plus netlink operations.
* **Apply order** is firewall → WireGuard → routing. The restrictive table is always in place before any peer exists, and WireGuard must create the tunnel interface before routes can reference it; the firewall's uplink-only egress rule covers the instant between the last two steps. A failure in a later step restores the firewall snapshot and re-applies the last good state.
* WireGuard peers are changed **incrementally**, never replaced wholesale, so revoking one device does not reset other devices' sessions.
* After a gateway reboot, clients reconnect within about 15–20 s: WireGuard clients re-handshake only after ~15 s without a reply.
* `homelinkctl` exposes a local root-only socket for pairing, local approval, status, rollback and uninstall.

## 6. Key flows

### 6.1 Gateway installation and pairing

```mermaid
sequenceDiagram
    actor O as Owner (at gateway console)
    participant C as homelinkctl / netd
    participant A as homelink-agent
    participant API as Control plane
    participant D as Dashboard (owner logged in, MFA)

    O->>C: homelinkctl pair
    C->>C: generate WG key (hl0) + mTLS key (local, 0600 / systemd-creds)
    C->>API: POST /gateway/v1/pairing (CSR, WG pubkey, facts) — unauthenticated, rate-limited
    API-->>C: pairing_id + 8-word code (10 min TTL)
    C-->>O: show code + gateway fingerprint
    O->>D: enter code
    D->>API: POST /api/v1/gateways/claim (code)
    API->>API: bind gateway to owner, sign client cert
    D->>O: WebAuthn ceremony: sign "pin owner key K to gateway G"
    API-->>C: cert + owner key-pin statement (signed by passkey)
    C-->>O: "Owner alice@… key fp 3F9A… — trust? [y/N]"
    O->>C: y
    C->>C: pin owner approval key(s); start agent
    A->>API: mTLS session established (outbound)
```

Trust is established by **two independent channels**: the code typed into the dashboard proves the cloud account controls the claim, and the local `y` proves the person at the gateway accepts that account's key.
Neither the cloud alone nor console access alone can pin a foreign owner.

### 6.2 Device enrollment and owner approval (spec §7)

```mermaid
sequenceDiagram
    actor U as User (remote device)
    participant Dv as Client app
    participant API as Control plane
    actor O as Owner
    participant D as Dashboard
    participant A as Gateway agent
    participant N as netd

    U->>Dv: Add gateway
    Dv->>Dv: generate X25519 keypair (private key → OS keystore)
    Dv->>API: POST /api/v1/devices/enrollments {gateway_id, name, platform, wg_pubkey}
    API->>API: authz: requester is owner or delegate with "request" right; rate limit
    API->>API: create device + grant(status=pending)
    API-->>Dv: request_id + verification code (hash of pubkey + request id)
    API->>O: notification (email/push/dashboard)
    O->>D: review: requester, device, platform, verification code, coarse location, time
    O->>D: choose permissions (internet / lan:<cidrs>) and expiry; Approve
    D->>D: canonical grant document → SHA-256 → WebAuthn challenge
    D->>API: POST /api/v1/authorization/{grant}/approve {assertion}
    API->>API: verify assertion against owner's registered credential; store grant + signature
    API->>A: wake-up (WebSocket)
    A->>API: GET desired state (version n+1)
    A->>N: bundle
    N->>N: verify owner signature with PINNED key, gateway id, expiry, version > n, IP uniqueness
    N->>N: add peer, nft sets, journal, health-check
    N-->>A: applied
    A->>API: ack version n+1
    Dv->>API: GET device config (gateway pubkey, endpoints, addresses, DNS, AllowedIPs)
    Dv->>Dv: build WireGuard config with LOCAL private key; connect
```

* **No device can authorize itself.** The approval signature comes from a credential bound to the owner's authenticator, not to any device account.
* **Verification code** is shown both on the requesting device and in the owner's approval screen, so an owner can detect a substituted request.
* Rejection is a signed-by-owner decision, stored and audited; a rejected public key cannot be re-requested (enforced by a unique index).

### 6.3 Revocation

1. Owner (dashboard), device owner (self-revoke), or the platform (account suspension, abuse) issues a revocation.
2. The control plane signs a revocation entry (cloud key is sufficient: D2) and bumps the desired-state version.
3. netd removes the peer from `hl0` (the live session stops immediately), removes its addresses from nft sets, and adds the **public key and grant id to a persistent denylist**.
4. The grant can never be reactivated; re-access requires a new key pair and a new approval.
5. If the gateway is offline, the owner can revoke locally with `homelinkctl revoke`; the result syncs later.

### 6.4 Connection monitoring

netd polls WireGuard peer stats (latest handshake, rx/tx bytes) every 10 s.
The agent derives **sessions** (handshake within 180 s = connected) and reports start/end and byte counts.
No destination addresses, DNS queries or flow records are collected.

## 7. Failure handling

| Failure | Behaviour |
|---------|-----------|
| Control plane down | Gateway enforces cached state per offline policy; agent retries with jittered exponential backoff (max 5 min). |
| Gateway reboot | netd restores last verified state from disk before agent starts; no cloud needed. |
| Home internet down | Tunnels drop; clients retry. On recovery, agent reports new public IP; DDNS/endpoints update. |
| Public IP change | Agent sees new source IP on its mTLS session; control plane updates endpoint/DDNS; clients refresh endpoint on next handshake failure. |
| Uplink interface change (Wi-Fi ↔ Ethernet) | netd watches netlink route events and re-pins the HomeLink routing table to the new uplink gateway. |
| Bad config pushed | Verifier rejects (signature/schema/version). If applied but health check fails, commit-confirm reverts. |
| netd crash | systemd restarts it; kernel state persists; reconciler converges on restart. |
| Clock skew | netd refuses to evaluate expiry if NTP is unsynchronized for >24 h and alerts; never extends a grant. |
