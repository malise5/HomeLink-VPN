# 04 — Database Architecture

PostgreSQL 17.
Schema managed exclusively by Alembic; every migration has a tested `downgrade` and is written expand/contract-style so the API can roll back one release without data loss.

## 1. Entity relationship diagram

```mermaid
erDiagram
    users ||--o{ owner_credentials : "registers"
    users ||--o{ gateways : "owns"
    users ||--o{ devices : "owns"
    users ||--o{ gateway_delegations : "is granted"
    gateways ||--o{ gateway_delegations : "delegates"
    gateways ||--o{ device_grants : "admits"
    devices ||--o{ device_grants : "requests"
    device_grants ||--o{ device_permissions : "has"
    device_grants ||--o{ connection_sessions : "used by"
    gateways ||--o{ gateway_configurations : "versioned config"
    gateways ||--o{ gateway_state_versions : "desired state"
    gateways ||--o{ pairing_requests : "paired via"
    users ||--o{ audit_events : "tenant"
    users ||--o{ outbox_messages : "notified"

    users {
        uuid id PK
        citext email UK
        text idp_subject UK "Keycloak sub; no password_hash"
        text account_status "active|suspended|deleted"
        timestamptz created_at
        timestamptz updated_at
    }
    owner_credentials {
        uuid id PK
        uuid user_id FK
        bytea credential_id UK
        bytea public_key_cose
        bigint sign_count
        text label
        timestamptz created_at
        timestamptz revoked_at
    }
    gateways {
        uuid id PK
        uuid owner_id FK
        text name "unique per owner"
        text os_family "arch|ubuntu"
        text os_version
        text agent_version
        text status "pending|online|offline|disabled"
        text wg_public_key UK
        int listen_port
        cidr tunnel_ipv4
        cidr tunnel_ipv6
        inet last_public_ip
        text offline_policy
        bytea cert_fingerprint UK
        timestamptz last_seen
        timestamptz created_at
    }
    gateway_delegations {
        uuid id PK
        uuid gateway_id FK
        uuid grantee_id FK
        text capability "request_access|view|approve"
        uuid granted_by FK
        timestamptz expires_at
        timestamptz revoked_at
    }
    devices {
        uuid id PK
        uuid owner_id FK
        text name
        text platform "android|ios|windows|macos|linux"
        text wg_public_key UK "global uniqueness, never reused"
        text status "active|revoked"
        timestamptz created_at
        timestamptz last_seen
    }
    device_grants {
        uuid id PK
        uuid device_id FK
        uuid gateway_id FK
        text status "pending|approved|rejected|revoked|expired"
        inet tunnel_ipv4
        inet tunnel_ipv6
        text verification_code
        jsonb grant_document "canonical JCS"
        bytea owner_signature "WebAuthn assertion"
        uuid decided_by FK
        timestamptz requested_at
        timestamptz decided_at
        timestamptz expires_at
        timestamptz revoked_at
        text revoke_reason
    }
    device_permissions {
        uuid id PK
        uuid grant_id FK
        uuid device_id FK
        uuid gateway_id FK
        text permission_type "internet|lan"
        jsonb parameters "destinations, ports"
        timestamptz expiration
        timestamptz created_at
    }
    connection_sessions {
        uuid id PK
        uuid grant_id FK
        uuid device_id FK
        uuid gateway_id FK
        timestamptz connection_started
        timestamptz connection_ended
        text connection_status "active|ended"
        bigint rx_bytes
        bigint tx_bytes
        char2 client_country
    }
    gateway_configurations {
        uuid id PK
        uuid gateway_id FK
        int configuration_version
        jsonb configuration_metadata
        bytea owner_signature
        uuid created_by FK
        timestamptz updated_at
    }
    gateway_state_versions {
        uuid id PK
        uuid gateway_id FK
        bigint version
        bytea bundle_hash
        timestamptz issued_at
        timestamptz acked_at
    }
    pairing_requests {
        uuid id PK
        uuid gateway_id FK
        bytea code_hash
        bytea csr
        timestamptz expires_at
        timestamptz claimed_at
    }
    audit_events {
        bigint id PK
        uuid tenant_id FK "owner user id"
        text actor_type "user|device|gateway|system"
        uuid actor_id
        uuid gateway_id
        uuid device_id
        text event_type
        jsonb event_metadata "no secrets"
        bytea prev_hash
        bytea hash
        timestamptz created_at
    }
    outbox_messages {
        bigint id PK
        uuid user_id FK
        text channel "email|push|ws"
        jsonb payload
        timestamptz created_at
        timestamptz delivered_at
        int attempts
    }
```

## 2. Mapping to the spec's entities

| Spec entity | Implemented as | Change and reason |
|-------------|----------------|-------------------|
| USERS | `users` | `password_hash` dropped: Keycloak owns credentials (`idp_subject`). |
| GATEWAYS | `gateways` | Adds WireGuard pubkey, addressing, cert fingerprint, offline policy. |
| DEVICES | `devices` | `authorization_status` moved to `device_grants.status` (D12): authorization is per gateway. `devices.status` keeps the device-level revoked flag. |
| DEVICE_PERMISSIONS | `device_permissions` | Keeps `device_id`, `gateway_id` (as spec), adds `grant_id` with a composite FK so a permission cannot reference a grant for another device or gateway. |
| CONNECTION_SESSIONS | `connection_sessions` | Adds byte counters, `grant_id`, country only. Range-partitioned by month. |
| AUDIT_EVENTS | `audit_events` | Adds `tenant_id`, actor type, hash chain. Range-partitioned by month. |
| GATEWAY_CONFIGURATIONS | `gateway_configurations` | Adds owner signature. |
| — | `owner_credentials`, `gateway_delegations`, `gateway_state_versions`, `pairing_requests`, `outbox_messages` | Required by owner-signed grants, delegation (spec §6), replay protection, pairing and reliable notifications. |

## 3. Constraints and indexes

```sql
-- Identity
CREATE UNIQUE INDEX ON gateways (owner_id, lower(name));
CREATE UNIQUE INDEX ON devices (wg_public_key);            -- a key can never be reused, even after revocation
-- One live grant per device per gateway
CREATE UNIQUE INDEX ON device_grants (device_id, gateway_id)
    WHERE status IN ('pending', 'approved');
-- Tunnel address uniqueness per gateway (among live grants)
CREATE UNIQUE INDEX ON device_grants (gateway_id, tunnel_ipv4)
    WHERE status IN ('pending', 'approved');
-- Composite FK keeps permission rows consistent with their grant
ALTER TABLE device_grants ADD UNIQUE (id, device_id, gateway_id);
ALTER TABLE device_permissions ADD FOREIGN KEY (grant_id, device_id, gateway_id)
    REFERENCES device_grants (id, device_id, gateway_id) ON DELETE CASCADE;
-- Versions are monotonic and unique
CREATE UNIQUE INDEX ON gateway_state_versions (gateway_id, version);
CREATE UNIQUE INDEX ON gateway_configurations (gateway_id, configuration_version);
-- Hot paths
CREATE INDEX ON device_grants (gateway_id, status);
CREATE INDEX ON connection_sessions (gateway_id, connection_started DESC);
CREATE INDEX ON audit_events (tenant_id, created_at DESC);
CREATE INDEX ON outbox_messages (created_at) WHERE delivered_at IS NULL;
-- Status columns use CHECK constraints (not PG enums) so values can be added without locking migrations
```

All primary keys are UUIDv7 (time-ordered, index-friendly, not enumerable).
Timestamps are `timestamptz`, always UTC.
Foreign keys default to `ON DELETE RESTRICT`; account deletion is a soft-delete workflow that revokes grants first, then anonymizes.

## 4. Tenant isolation

Tenant = the gateway owner's user account.
Isolation has three layers:

1. **API policy layer:** every query is built from the authenticated actor; request IDs are only used to look up rows the actor can already see.
2. **Row-Level Security** on every tenant table, using a per-transaction setting:

   ```sql
   ALTER TABLE gateways ENABLE ROW LEVEL SECURITY;
   ALTER TABLE gateways FORCE ROW LEVEL SECURITY;
   CREATE POLICY tenant_rw ON gateways
     USING (owner_id = current_setting('app.user_id')::uuid
            OR id IN (SELECT gateway_id FROM gateway_delegations
                      WHERE grantee_id = current_setting('app.user_id')::uuid
                        AND revoked_at IS NULL
                        AND (expires_at IS NULL OR expires_at > now())));
   ```

   The API sets `SET LOCAL app.user_id = …` at the start of each transaction.
   The gateway-facing endpoints use a separate role and set `app.gateway_id`.
3. **Database roles:** `homelink_migrator` (owns schema, used only by Alembic), `homelink_api` (DML only, subject to RLS, `INSERT`-only on `audit_events`), `homelink_worker` (outbox only), `homelink_readonly` (reporting).

## 5. Secrets

* No WireGuard private keys exist server-side (D3).
* No passwords: delegated to Keycloak (Argon2 hashing, its own database).
* Pairing codes are stored as hashes with a 10-minute TTL.
* Signing keys (control plane, gateway CA) live in KMS/HSM in production; in development they live in files mounted into the API container, never in the database or the repository.
* `event_metadata` is validated by a Pydantic model per event type; free-form secrets cannot be written.

## 6. Retention

| Table | Retention |
|-------|-----------|
| `connection_sessions` | 90 days (owner-configurable down to 7), then dropped by partition |
| `audit_events` | 1 year; security events (approvals, revocations, owner-key changes) 3 years |
| `outbox_messages` | 30 days after delivery |
| `pairing_requests` | 24 h after expiry |
