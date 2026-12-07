# Slice 02 — `_auth` Mini-Neon Store, Sessions, Invites & Admin CLI

## Goals
Stand up the isolated `_auth` Mini-Neon database, session refresh rotation with grace period, read-only-GET / POST-consumed invite bootstrap, `/v1/auth/*` control-plane endpoints, and `alakir auth` CLI commands.

## Deliverables
- **Auto-provisioned `_auth` Mini-Neon DB (`crates/alakir/src/auth/store.rs`):**
  - Auto-bootstraps system DB `_auth` (with `pg_port: 0`, no VIP/pgwire) on first realm upsert or auth operation, and runs idempotent `CREATE TABLE IF NOT EXISTS` migrations:
    - `auth_users (realm, id, email, roles, disabled, created_at)` — `PRIMARY KEY (realm, id)`, `UNIQUE (realm, email)`
    - `auth_passkeys (realm, cred_id, user_id, alg, pubkey, sign_count, label, created_at)` — `PRIMARY KEY (realm, cred_id)`
    - `auth_identities (realm, provider, sub, user_id, created_at)` — `PRIMARY KEY (realm, provider, sub)`
    - `auth_sessions (realm, id, user_id, token_hash, prev_token_hash, rotated_at, expires_at, revoked_at, created_at)` — `PRIMARY KEY (realm, id)`
    - `auth_invites (id, realm, email, roles, token_hash, expires_at, created_at)` — `PRIMARY KEY (id)` (admin-minted only; zero unauthenticated writes)
  - All queries strictly parameterized via `NeonCompute::execute_sql_with_params`, rejecting `\0` bytes in inputs.
- **Session Lifecycle (`crates/alakir/src/auth/gateway.rs`):**
  - Refresh rotation: `GET /__alakir_auth/refresh?next=...` (validates `next` strictly) & `POST /__alakir_auth/refresh` verify `__Host-alakir_rt` (`Path=/; Secure; HttpOnly; SameSite=Lax`), reload live `disabled` & `roles` from `auth_users`, rotate `token_hash` keeping 10s grace window (`prev_token_hash`, `rotated_at`), and revoke the entire session on reuse after the grace window.
  - `POST /__alakir_auth/logout` (requires exact `Origin` + `Sec-Fetch-Site: same-origin`): revokes session in `_auth` and clears `__Host-alakir_at`, `__Host-alakir_rt`, `__Host-alakir_tx`.
  - `GET /__alakir_auth/me`: returns current verified identity JSON (`401` if unauthenticated).
  - `GET /__alakir_auth/invite?token=...`: read-only! Never mutates DB on `GET`; stores token in `__Host-alakir_tx` (or renders POST onboarding page) with `Referrer-Policy: no-referrer` and `Cache-Control: no-store`.
  - Per-IP/realm token-bucket rate limiter and 64 KiB max request body on `/__alakir_auth/*`.
- **Control Plane API & CLI (`daemon.rs`, `api.rs`, `cli.rs`):**
  - `/v1/auth/realms` (GET/PUT/DELETE, plus `/v1/auth/realms/<realm>/revoke-all`), `/v1/auth/realms/<realm>/users` (GET/PATCH disable/roles), `/v1/auth/realms/<realm>/invites` (POST).
  - CLI: `alakir auth realm upsert|list|delete`, `alakir auth invite --realm ... --email ... --roles ...`, `alakir auth users --realm ...`, `alakir auth revoke-all --realm ...`.
  - Strip query strings / cookies / tokens from all `tracing` logs and `_telemetry` spans.

## Verification
- E2E tests covering `_auth` auto-bootstrap, isolation from user `ALAKIR_SOCK`/`Cmd::QueryDb`, invite GET-idempotency + POST single-use consumption, refresh rotation + 10s grace + post-grace reuse revocation, live `disabled`/`roles` reload on refresh, and logout CSRF rejection.
