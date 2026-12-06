# 05 — API Architecture

## 1. Surfaces

| Surface | Base | Auth | Consumers |
|---------|------|------|-----------|
| **User API** | `https://api.<domain>/api/v1` | OIDC bearer (native clients) or BFF session cookie (dashboard) | Dashboard, clients |
| **Gateway API** | `https://gw.<domain>/gateway/v1` (separate listener/hostname) | mTLS client certificate (gateway CA) | Gateway agents |
| **Relay API** (Phase 6) | `https://relay-ctl.<domain>/relay/v1` | mTLS (relay CA) | Relays |
| Health | `/api/v1/health/{live,ready}` | none (no internal details) | Load balancer |

Separating the gateway surface keeps mTLS out of browser paths and lets the gateway listener have its own rate limits and WAF policy.
All surfaces are generated into OpenAPI 3.1 from FastAPI; `packages/api-client` is generated from it for the dashboard.

## 2. User API endpoint groups

| Group | Endpoints (abridged) | Notes |
|-------|----------------------|-------|
| `/auth` | `GET /login`, `GET /callback`, `POST /logout`, `GET /session`, `POST /step-up` | BFF only; native clients talk to Keycloak directly with PKCE. |
| `/users` | `GET/PATCH /users/me`, `GET/POST/DELETE /users/me/owner-credentials` | Owner credential changes require step-up and are pushed to gateways as owner-signed key-pin updates. |
| `/gateways` | `POST /gateways/claim`, `GET /gateways`, `GET/PATCH/DELETE /gateways/{id}`, `GET /gateways/{id}/health`, `POST /gateways/{id}/delegations`, `PUT /gateways/{id}/settings` (signed) | Claim consumes a pairing code. |
| `/devices` | `POST /devices/enrollments`, `GET /devices`, `GET/PATCH /devices/{id}`, `GET /devices/{id}/config?gateway_id=` | Config never contains a private key. |
| `/authorization` | `GET /authorization/requests?status=pending`, `POST /authorization/requests/{grant_id}/challenge`, `POST …/{grant_id}/approve`, `POST …/{grant_id}/reject`, `POST /authorization/grants/{grant_id}/revoke`, `PATCH /authorization/grants/{grant_id}` (expiry/permissions → produces a new signed grant) | All mutations require WebAuthn assertion. |
| `/connections` | `GET /connections?gateway_id=&device_id=&from=&to=`, `GET /connections/active` | Metadata only. |
| `/security` | `GET /security/summary`, `GET /security/events` | Pending, revoked, failed attempts, auth activity. |
| `/audit` | `GET /audit/events` (cursor-paginated, filterable), `GET /audit/verify` (hash-chain check) | Read-only. |
| `/network` | `GET /network/{gateway_id}/diagnostics`, `POST /network/{gateway_id}/diagnostics/run` | Runs predefined diagnostics only; no arbitrary commands. |
| `/health` | `GET /health/live`, `GET /health/ready` | |

## 3. Gateway API

| Endpoint | Purpose |
|----------|---------|
| `POST /gateway/v1/pairing` | Unauthenticated, strictly rate-limited: submit CSR + WG pubkey + host facts, receive pairing code. |
| `GET /gateway/v1/pairing/{id}` | Poll for cert + owner key-pin statement. |
| `GET /gateway/v1/state?after=<version>` | Long-poll for a desired-state bundle newer than `version`. |
| `POST /gateway/v1/state/{version}/ack` | Report applied / rejected (with reason code) + observed state hash. |
| `POST /gateway/v1/health` | Health report (service status, uplink, public IP as seen, peer counts). |
| `POST /gateway/v1/sessions` | Batched session start/end events with byte counts. |
| `POST /gateway/v1/cert/renew` | Renew mTLS certificate. |
| `GET /gateway/v1/ws` | WebSocket: server → gateway wake-ups only ("state version N available"). No commands flow over it. |

The gateway cannot be asked to execute anything; it only pulls declarative, signed state.

## 4. Cross-cutting conventions

* **Validation:** Pydantic v2 strict models, `extra="forbid"`; WireGuard keys validated as 32-byte base64; CIDRs parsed with `ipaddress` and checked against the gateway's tunnel and LAN ranges; names length-limited and Unicode-normalized.
* **Authorization:** dependencies resolve the actor; resources are loaded **through** policy functions (`load_gateway_for(actor, id, action)`) that return `404` for both "missing" and "forbidden".
* **Errors:** RFC 9457 `application/problem+json` with stable `type` URIs and a `request_id`; no stack traces or SQL in responses.
* **Pagination:** cursor-based (`?cursor=&limit=`, max 100).
* **Idempotency:** `Idempotency-Key` header on POSTs that create resources (stored in Redis for 24 h).
* **Concurrency:** `ETag` / `If-Match` on mutable resources.
* **Rate limiting:** Redis token buckets per user, per IP, per gateway; tighter limits on enrollment, pairing, approval and login; `429` with `Retry-After`.
* **Audit:** every state-changing route emits an audit event in the same DB transaction.
* **Versioning:** URL major version (`/v1`); additive changes only within a major; deprecations via `Deprecation`/`Sunset` headers with ≥6 months notice.
* **Security headers (BFF/dashboard):** strict CSP (no inline script), HSTS, `X-Content-Type-Options`, `Referrer-Policy: no-referrer`, `frame-ancestors 'none'`; CSRF protection via `SameSite=Strict` + double-submit token on mutations.
* **Observability:** structured JSON logs (`structlog`), OpenTelemetry traces, Prometheus metrics at `/metrics` on an internal port; logs pass through a redaction filter (authorization headers, cookies, keys, codes).

## 5. Example: approve a grant

```http
POST /api/v1/authorization/requests/01JF…/challenge
{ "permissions": [{"type": "internet"}], "expires_at": "2027-03-05T10:00:00Z" }
→ 200 { "grant": { …canonical grant built by the server… }, "challenge": "base64url(SHA-256(JCS(grant)))", "rp_id": "app.<domain>" }

POST /api/v1/authorization/requests/01JF…/approve
Content-Type: application/json
Idempotency-Key: 7c1e…
{ "grant": { …same grant… }, "assertion": { "credential_id": "…", "client_data_json": "…", "authenticator_data": "…", "signature": "…" } }
→ 200 { "grant_id": "01JF…", "status": "approved", "gateway_state_version": 42 }
```

The server builds the grant (identity fields, addresses and key come from the stored request, never from the client), the owner signs exactly that document, and on approve the server recomputes the canonical hash, rejects any mismatch with the issued challenge, verifies the assertion and stores both.