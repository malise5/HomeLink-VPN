# 09 — Roadmap and Testing Strategy

## 1. Phased schedule

Durations assume one engineer with AI assistance and are planning estimates, not commitments.
Each phase ends with the spec §17 report (implemented, files, commands, tests, results, limitations, security, next steps) and an owner approval gate.

| Phase | Scope | Exit criteria | Est. |
|-------|-------|---------------|------|
| **0** Architecture | This document set; host inspection | Owner approves architecture and open questions are answered | done → approval |
| **1** Arch gateway (standalone) | Read-only diagnostics script; `netengine` (WireGuard, `inet homelink`, policy routing, ufw frontend); `homelink-netd`; `homelinkctl` with local Ed25519 owner key; netns lab; Arch package; install/uninstall with journal + commit-confirm | 07 §4 acceptance criteria | 3–4 wk |
| **2** Zero trust | `packages/protocol` (grant, bundle, JCS vectors); verifier with fuzzing; denylist; expiry; offline policy; privilege split agent/netd; systemd hardening | Tampering corpus 100 % rejected; revocation/replay tests pass; fuzzing 24 h clean | 2–3 wk |
| **3** Backend | FastAPI, Postgres + RLS, Redis, Keycloak, Alembic; user API + gateway API; pairing; enrollment; WebAuthn approval; audit chain; outbox notifications; docker-compose | Cross-tenant matrix passes; OpenAPI published; gateway syncs from cloud end-to-end | 4–6 wk |
| **4** Dashboard | Overview, Gateways, Devices (approve/reject/revoke/rename/expiry/permissions), Connections, Security, Network, Activity, Account; dark/light; responsive; a11y | Playwright E2E flows; axe a11y clean; Lighthouse ≥ 90 | 4–5 wk |
| **5** Clients | Linux Go CLI first; then Android, Windows, macOS, iOS on official WireGuard libraries | Enrollment → approval → connect → revoke on each platform | 8–12 wk |
| **6** Advanced networking | Reachability probe; DDNS; relay; embedded DNS; multiple gateways; IPv6 egress | CGNAT gateway reachable via relay; relay sees only ciphertext | 4–6 wk |
| **7** Ubuntu | 08 plan | 08 §7 | 2–3 wk |
| **8** Release | External security audit, performance/load tests, monitoring, docs, release automation, SBOM, signed artefacts | Audit findings resolved or accepted; release checklist | 3–4 wk |

## 2. Testing strategy

### 2.1 Pyramid

| Level | Go (gateway/relay) | Python (API) | Web |
|-------|--------------------|--------------|-----|
| Unit | table-driven tests; rule rendering golden files; allocator property tests; verifier fuzzing | pytest + hypothesis; authz policy tests; Pydantic validation | Vitest + Testing Library |
| Integration | netns lab: real WireGuard + nftables in namespaces | API against real Postgres/Redis/Keycloak (Testcontainers / compose) | API client against mock server (MSW) |
| System / E2E | compose stack + gateway in netns + simulated client: enrollment → approval → traffic → revocation | — | Playwright on full stack |
| Security | firewall conformance matrix; bundle tampering corpus | cross-tenant matrix generated from OpenAPI; rate-limit tests; header/CSRF tests | CSP/XSS checks; auth flows |
| Reliability | gateway restart, uplink loss (`ip link set down` in lab), backend outage, IP change, clock skew, update rollback | DB failover, worker crash/redelivery | offline/error states |

### 2.2 Isolation rule

Destructive and network-mutating tests run **only** in namespaces, containers, VMs or CI runners — never on the live home network (spec §14).
The only real-network test is the P1.4 owner-supervised remote-access check.

### 2.3 CI (GitHub Actions)

* `ci-go`: lint, unit, fuzz (short), `govulncheck`, build for amd64/arm64.
* `ci-python`: ruff, mypy strict, pytest with Postgres/Redis services, `pip-audit`, Alembic upgrade/downgrade round-trip.
* `ci-web`: lint, typecheck, unit, build, Playwright.
* `netlab`: privileged job running the netns conformance and E2E suites on `ubuntu-24.04`; a scheduled job runs the same suite in an Arch container.
* `security`: gitleaks, CodeQL, dependency review, SBOM.
* Required checks gate merges to `main`.

### 2.4 Definition of done (every phase)

* Tests for new behaviour, including negative/security cases.
* Lint, type checks and CI green.
* Docs updated (one sentence per line in long Markdown).
* No secrets in code, logs, fixtures or history.
* Phase report delivered and owner approval recorded.
