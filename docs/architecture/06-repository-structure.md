# 06 — Repository Structure

The spec's §15 layout is kept, with the adjustments listed in §2 below.
Directories are created when their first real content lands (Phase 1 onward), not as empty placeholders.

## 1. Layout

```text
HomeLink-VPN/
├── apps/
│   ├── api/                         # FastAPI control plane (Phase 3)
│   │   ├── src/homelink_api/
│   │   │   ├── main.py
│   │   │   ├── core/                # settings, logging, security headers, rate limiting
│   │   │   ├── auth/                # OIDC/BFF, step-up, WebAuthn verification
│   │   │   ├── authz/               # single policy module: can(actor, action, resource)
│   │   │   ├── db/                  # engine, session (sets app.user_id), models
│   │   │   ├── domain/              # gateways, devices, grants, sessions, audit (services)
│   │   │   ├── routers/v1/          # user API
│   │   │   ├── routers/gateway_v1/  # mTLS gateway API
│   │   │   ├── signing/             # bundle signing, JCS
│   │   │   └── workers/             # outbox / notification worker
│   │   ├── alembic/                 # migrations (D13)
│   │   ├── tests/                   # pytest unit + API tests
│   │   └── pyproject.toml           # uv-managed; ruff, mypy --strict
│   ├── dashboard/                   # React + TS + Vite + Tailwind + shadcn/ui (Phase 4)
│   └── clients/
│       ├── linux/                   # Go CLI client `homelink` (Phase 5, first client)
│       ├── android/  ios/  windows/  macos/   # Phase 5, official WireGuard libraries
├── services/
│   ├── gateway-agent/               # Go module (Phase 1)
│   │   ├── cmd/homelink-agent/      # unprivileged control-plane client
│   │   ├── cmd/homelink-netd/       # CAP_NET_ADMIN enforcement daemon
│   │   ├── cmd/homelinkctl/         # root CLI: status, pair, approve, revoke, rollback, uninstall
│   │   ├── internal/agent/  internal/netd/  internal/verify/  internal/state/  internal/journal/
│   │   └── go.mod
│   └── relay/                       # Go module (Phase 6)
├── packages/
│   ├── netengine/                   # Go module: spec component 4 (D13)
│   │   ├── wireguard/               # wgctrl-based peer management
│   │   ├── firewall/                # inet homelink table + frontends: nftables/, ufw/, firewalld/
│   │   ├── routing/                 # policy rules, table, uplink monitor, prefix allocator
│   │   ├── dns/                     # Phase 6 embedded forwarder
│   │   ├── sysctl/
│   │   ├── platform/                # OS adapters: arch/, ubuntu/ (+ detection)
│   │   └── diagnostics/
│   ├── protocol/                    # JSON Schemas for grant/bundle/config + JCS test vectors (Go/Py/TS)
│   └── api-client/                  # generated TypeScript client (from OpenAPI)
├── infrastructure/
│   ├── docker/                      # Dockerfiles; compose overrides
│   ├── keycloak/                    # realm export (no secrets)
│   ├── systemd/                     # shared unit files + hardening drop-ins
│   ├── packaging/                   # nfpm.yaml → .pkg.tar.zst (Arch) and .deb (Ubuntu)
│   ├── arch-linux/                  # Arch-specific install/uninstall hooks
│   ├── ubuntu/                      # Ubuntu-specific install/uninstall hooks, cloud-init example
│   └── monitoring/                  # Prometheus rules, Grafana dashboards
├── scripts/
│   ├── diagnostics/                 # read-only host inspection (Phase 1 first deliverable)
│   ├── installation/  backup/  recovery/
├── tests/                           # cross-component tests only (unit tests live beside code)
│   ├── integration/                 # compose stack + gateway in netns lab
│   ├── networking/                  # netns topologies: client / "internet" / gateway / LAN
│   ├── security/                    # cross-tenant matrix, bundle tampering corpus, firewall conformance
│   └── e2e/                         # Playwright dashboard flows
├── docs/
│   ├── architecture/                # this set
│   ├── environment/                 # host inspection reports
│   ├── security/  networking/  deployment/  api/  adr/
├── .github/workflows/               # ci-go.yml, ci-python.yml, ci-web.yml, netlab.yml, release.yml
├── docker-compose.yml               # postgres, redis, keycloak, api, worker, prometheus, grafana
├── go.work                          # ties gateway-agent, netengine, relay, linux client
├── Makefile                         # single entry point: make lint test netlab build package
└── README.md
```

## 2. Adjustments to the spec layout

| Spec | Here | Reason |
|------|------|--------|
| `database/migrations`, `database/schemas` | `apps/api/alembic/` | Alembic autogenerate and tests need the SQLAlchemy models; a separate tree drifts. ERD lives in docs. |
| `packages/network/{wireguard,firewall,routing,dns}` | `packages/netengine/…` (Go) | Same subdivision; named for the spec's "Network Engine" component; Go because only the gateway consumes it. |
| `packages/shared-types`, `packages/security` | `packages/protocol/` | The security-critical shared artefacts are the signed document formats; one schema source + cross-language test vectors guarantees byte-identical canonicalization. Cryptography itself comes from vetted libraries (no custom crypto). |
| `services/notification-service` | `apps/api/src/homelink_api/workers/` | Same codebase and DB models; separate process and container. Split out only if scaling requires. |
| `tests/unit` | beside code | Go and pytest conventions; top-level `tests/` holds cross-component suites. |
| — | `services/gateway-agent/cmd/homelink-netd` | Privilege separation (D5). |
| — | `infrastructure/packaging` | One nfpm definition builds both distro packages from the same binaries. |

## 3. Toolchain

| Area | Tools |
|------|-------|
| Go | Go 1.26, `golangci-lint`, `govulncheck`, native fuzzing, `-trimpath` reproducible builds, `CGO_ENABLED=0` |
| Python | 3.13, `uv`, `ruff`, `mypy --strict`, `pytest`, `pytest-asyncio`, `hypothesis`, `pip-audit` |
| Web | Node 22 LTS, `pnpm`, Vite, Vitest, Testing Library, Playwright, ESLint, TypeScript strict |
| Repo | `pre-commit`, `gitleaks`, conventional commits, CODEOWNERS |
