# 03 — Zero-Trust Security Model and Threat Model

## 1. Security objectives

| ID | Objective |
|----|-----------|
| S1 | No one uses a gateway without an explicit, current, owner-signed grant. |
| S2 | No household can read or change another household's data or gateway (tenant isolation). |
| S3 | A compromise of the control plane cannot grant access to any gateway. |
| S4 | A revoked device can never reconnect with its old credentials. |
| S5 | Private keys and authentication secrets never leave the component that generated them and are never logged. |
| S6 | Remote devices reach only what their permissions allow: no LAN, router admin, gateway services or other peers by default. |
| S7 | User browsing content and destinations are never collected. |
| S8 | Host networking changes are minimal, validated, journaled and reversible. |

## 2. Trust anchors and keys

| Key | Algorithm | Generated on | Stored | Purpose | Rotation |
|-----|-----------|--------------|--------|---------|----------|
| Device WireGuard key | X25519 | Device | OS keystore (Android Keystore-wrapped, iOS Keychain, Windows DPAPI, macOS Keychain, Linux file `0600` / Secret Service) | Data-plane identity | New key ⇒ new enrollment |
| Gateway WireGuard key | X25519 | Gateway (netd) | `systemd-creds` encrypted (TPM2-sealed where a TPM exists; host key otherwise) | Data-plane identity | Owner-initiated; clients updated via config |
| Gateway mTLS key + cert | ECDSA P-256 | Gateway | as above | Authenticates gateway to control plane | Cert 30 days, auto-renew over existing mTLS |
| **Owner approval credential** | WebAuthn passkey (ES256/EdDSA) | Owner's authenticator | Authenticator (never exported) | Signs grants and security-relevant gateway config; public key pinned on each owned gateway | Add/remove requires a signature from an existing pinned key, or local `homelinkctl owner reset` |
| Control-plane signing key | Ed25519 | Control plane | KMS/HSM in prod; file with restricted permissions in dev | Signs desired-state bundles and **revocations only** | Yearly; gateways pin current + next |
| Gateway CA | ECDSA P-256 | Control plane | KMS/HSM in prod | Issues gateway client certs | Offline root, online intermediate |
| Release signing key | Ed25519 (minisign/cosign) | Offline | Offline / hardware token | Signs gateway packages and updates | Pinned in agent |
| User sessions | OIDC (Keycloak) | Keycloak | Keycloak DB; BFF session cookie `HttpOnly; Secure; SameSite=Strict` | User authentication | Access token 5 min; refresh rotation with reuse detection |

The Arch laptop exposes **no TPM**; its gateway secrets will use `systemd-creds` with the host key (`/var/lib/systemd/credential.secret`), which protects against offline file copying of HomeLink state but not against root on the host.

## 3. Signed grant document

The grant is the unit of authorization that netd enforces.
It is a canonical JSON document (RFC 8785 JCS) defined in `packages/protocol/` with shared test vectors for Go, Python and TypeScript.

```json
{
  "type": "homelink.grant.v1",
  "grant_id": "01JF…",                     // UUIDv7, unique forever
  "gateway_id": "…",
  "device_id": "…",
  "device_wg_pubkey": "base64…",
  "addresses": ["10.77.0.14/32", "fdXX:…::14/128"],
  "permissions": [
    {"type": "internet"},
    {"type": "lan", "destinations": ["192.168.100.20/32"], "ports": ["tcp/445"]}
  ],
  "not_before": "2026-12-05T10:00:00Z",
  "expires_at": "2027-03-05T10:00:00Z",   // optional; null = until revoked
  "issued_by_owner_key": "credential-id…"
}
```

The dashboard sets the WebAuthn challenge to `SHA-256(JCS(grant))`.
netd verifies: `rpIdHash`, `origin` against the pinned dashboard origin, user-presence and user-verification flags, signature with the **pinned** owner credential, and that `SHA-256(JCS(grant))` equals the challenge.

**Desired-state bundle** = `{gateway_id, version (monotonic), grants[], revocations[], gateway_settings (owner-signed), issued_at}` signed by the control-plane key.
netd rejects any bundle with `version ≤ last_applied`, a mismatched `gateway_id`, or an `issued_at` older than its stored one (rollback/replay protection).
The control-plane signature proves freshness and ordering; the owner signatures inside prove authorization.

## 4. Zero-trust enforcement points

| Layer | Enforcement |
|-------|-------------|
| Identity | Keycloak OIDC, MFA required for owners (WebAuthn or TOTP); step-up WebAuthn for approvals, revocations, gateway claims and owner-key changes. |
| API | Authentication middleware on every route except health and pairing init; **object-level authorization** in a single policy module (`authz.can(actor, action, resource)`); ownership IDs in requests are never trusted. |
| Database | PostgreSQL RLS keyed on `app.current_user_id`, set per transaction; the API role does not own tables and cannot bypass RLS; `audit_events` is INSERT-only for the API role. |
| Gateway | netd verifies owner signatures; WireGuard admits only listed public keys; AllowedIPs pin each peer to its own address; `inet homelink` restricts every forwarded packet. |
| Host | systemd sandboxing; netd has only `CAP_NET_ADMIN`; agent has no capabilities. |

**systemd hardening baseline (both services):** `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectKernelModules=yes`, `ProtectKernelTunables=yes` (netd writes sysctls via a one-shot root helper at install, not at runtime), `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`, `SystemCallFilter=@system-service`, `MemoryDenyWriteExecute=yes`, `LockPersonality=yes`, `StateDirectory=homelink`, dedicated users `homelink` and `homelink-net`.

## 5. Threat model

Method: STRIDE per trust boundary, then the top attacker scenarios with mitigations and residual risk.

### 5.1 Trust boundaries

```mermaid
flowchart LR
    subgraph Z1["Untrusted: Internet"]
        ATT["Attackers, scanners"]
        DEVc["Remote devices"]
    end
    subgraph Z2["Semi-trusted: Cloud"]
        APIc["API / IdP / DB"]
        REL["Relay"]
    end
    subgraph Z3["Trusted: Owner"]
        OWN["Owner authenticator"]
    end
    subgraph Z4["Trusted enforcement: Gateway"]
        NETD["netd"]
        AGT["agent"]
    end
    subgraph Z5["Protected: Home LAN"]
        LANc["Router, household devices"]
    end
    DEVc -->|WG UDP| NETD
    ATT -->|UDP/HTTPS probes| NETD
    ATT -->|HTTPS| APIc
    AGT -->|mTLS| APIc
    OWN -->|WebAuthn sigs| APIc
    APIc -->|signed bundles| AGT --> NETD
    NETD -->|filtered| LANc
    DEVc -->|ciphertext| REL --> NETD
```

The cloud is **semi-trusted**: it is trusted for availability, ordering and revocation, but not for granting access.

### 5.2 STRIDE summary

| Boundary | Threat (STRIDE) | Mitigation |
|----------|-----------------|------------|
| Internet → gateway UDP | **S** spoofed handshakes; **D** handshake floods | WireGuard is silent to unauthenticated packets; built-in cookie DoS mitigation under load; no other open ports from the tunnel. Per-source handshake rate limiting in nftables is evaluated in Phase 2. |
| Device → API | **S** stolen session; **E** IDOR across tenants | Short tokens, rotation with reuse detection, BFF cookies, object-level authz + RLS, cross-tenant test matrix (§6). |
| API → gateway | **T** malicious bundle; **R** denial of applying | Owner signatures, version monotonicity, signed acks stored in audit. |
| Owner → API | **S** phishing approval; **R** "I never approved" | WebAuthn is origin-bound (phishing-resistant); verification code shown on device and in approval; signed grants are non-repudiable records. |
| Gateway → LAN | **E** pivot into household | Default-deny forward, router admin always blocked, LAN only by explicit permission. |
| Gateway host | **I** key theft from disk | `systemd-creds`, `0600`, dedicated users, no keys in logs; root compromise is out of scope (it defeats any local design). |
| Relay | **I** traffic inspection; **D** abuse | Only ciphertext; tickets; per-ticket/gateway rate limits; owner can self-host. |
| Supply chain | **T** malicious update | Signed releases, pinned key, reproducible builds (Go `-trimpath`), dependency review, `govulncheck`/`pip-audit`/`npm audit` in CI. |
| Audit log | **R/T** tampering | Append-only role, per-tenant hash chain (`prev_hash`), periodic anchoring of the chain head. |

### 5.3 Attacker scenarios

| # | Scenario | Result with this design | Residual risk |
|---|----------|------------------------|---------------|
| A1 | **Control plane fully compromised** (DB + API + signing key) | Can revoke or suspend access (availability), see metadata. **Cannot add peers**: no owner credential private key. Can withhold updates (DoS). | Metadata exposure; denial of service. |
| A2 | Attacker phishes owner's IdP password | MFA required; approvals need a WebAuthn assertion from the pinned credential. | If the owner approves a malicious request on a real prompt, access is granted until revoked. Mitigated by clear approval UI and verification code. |
| A3 | Stolen unlocked phone of an authorized user | Has tunnel access per its grant until revoked. | Owner revokes from dashboard or console; effective on next sync (seconds online, immediate via console). Grant expiry bounds exposure. |
| A4 | Another HomeLink user tries to enroll on my gateway | Request is refused unless they are a delegate; even if a request exists, it needs my signature. | None beyond nuisance; rate limited. |
| A5 | Malicious authorized device scans my LAN / other peers | Dropped by `from_tunnel` (isolation, private ranges, router admin). | Only what its explicit `lan` permission allows. |
| A6 | Device spoofs another peer's tunnel IP | WireGuard cryptokey routing drops packets whose source is not in that peer's AllowedIPs. | None. |
| A7 | Replay of an old desired-state bundle that still contains a revoked grant | Version/`issued_at` monotonicity + persistent denylist of revoked keys and grant ids. | None. |
| A8 | DDNS / endpoint hijack | Clients pin the gateway's WireGuard public key; a fake endpoint cannot complete a handshake. | Availability only. |
| A9 | Remote user abuses the owner's home IP (illegal activity) | Owner sees per-device sessions, byte counts and can revoke; grants can expire. | Legal exposure stays with the owner; HomeLink deliberately does not log destinations (S7). Documented in onboarding. |
| A10 | Corporate VPN / other VPN on the gateway host captures forwarded traffic | Uplink pinning + `oifname != $UPLINK drop`. | None for HomeLink traffic. |
| A11 | Local LAN attacker reaches gateway management | No management listener; `homelinkctl` socket is root-only; Prometheus metrics bound to `127.0.0.1`. | Host's own services (e.g. SSH) remain the host owner's responsibility — see inspection report. |
| A12 | Owner loses passkey | No grant changes possible remotely; existing grants keep working; revocation still works (cloud may revoke). | Recovery requires physical console (`homelinkctl owner reset`) — intentional. |

## 6. Security testing obligations (summary)

* Unknown public key → no handshake response (netns lab).
* Revoked device → handshake fails; re-adding same key via any API path fails.
* **Cross-tenant matrix:** every API route × {owner, delegate, foreign user, anonymous} generated from OpenAPI; foreign access must return `404` (no existence leak).
* Bundle tampering corpus: wrong owner key, wrong gateway id, older version, modified permission, expired grant → all rejected.
* Firewall conformance: tunnel → LAN / router / gateway SSH / other peer / IPv6 → all blocked without permission.
* Secret scanning (`gitleaks`) in CI; log assertions that no key material matches known key patterns.
* Fuzzing (Go native fuzz) of bundle parser and grant verifier.

## 7. Privacy

Collected: account email, device names/platforms, WireGuard public keys, session start/end, byte counts, coarse client country (derived at request time, IP not stored), audit events.
Never collected: destinations, DNS queries, packet contents, full client IP addresses beyond 30-day security logs (truncated to /24 and /48 thereafter).
