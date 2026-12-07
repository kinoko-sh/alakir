# Slice 01 — Core Auth Policy, System DB Isolation, Crypto & Edge Verification

## Goals
Establish the pure `alakir-core::auth` model, Raft policy commands with mixed-version `auth_v1` gating, unconditional `_auth` system DB/secret isolation, HKDF per-realm token & encrypted challenge cookie primitives, and zero-hop Edge Ingress enforcement.

## Deliverables
- **`alakir-core::auth` (pure, zero external deps):**
  - `RealmName` (validated: `_cluster` or lowercase DNS-like slug), `AuthRealmSpec`, `SignupPolicy` (`InviteOnly | Domains(Vec<String>) | Open`), `OidcProviderSpec` (`id`, `issuer`, `client_id`, `client_secret: SecretName`, `display_name`), `RouteAuth` (`realm`, `mode: Required | Optional`, `roles`).
  - `AccessClaims` (`typ`, `kid`, `realm`, `sub`, `email`, `roles`, `method`, `epoch`, `iat`, `exp`).
  - Pure path canonicalization validator (`validate_ingress_path`: rejects `\\`, `\0`, `//`, `/./`, `/../`, trailing `/.`/`/..`, percent-encoded `.`/`/`/`\`/unreserved ASCII) — replaces partial `has_dot_dot_segment`.
  - Pure `validate_next_path` (relative path only, rejects `//`, `\\`, control chars, `/__alakir_auth*`, max 2048 B).
  - Pure `evaluate_route_auth` decision function (Authorized / RedirectRefresh / RedirectLogin / Unauthorized / Forbidden).
  - Pure `is_system_database(name)` (`name.starts_with('_')`) and `is_system_secret(name)` (`db/_auth/*`, `auth/_cluster/*`), plus `realm_secret_allowed(realm, secret_name)` (`auth/<realm>/*`).
- **Core Raft & Capabilities (`alakir-core/{state,types,capabilities,diff}.rs`):**
  - `ClusterState.auth_realms: BTreeMap<RealmName, AuthRealmSpec>` (`#[serde(default)]`).
  - `Route.auth` / `WorkerRoute.auth: Option<RouteAuth>` (`#[serde(default)]`).
  - `Command::UpsertAuthRealm`, `Command::DeleteAuthRealm`, `Command::BumpAuthRevocationEpoch`, `Command::BootstrapSystemDatabase` (internal-only `_auth` creation with `pg_port: 0`).
  - Fail-closed checks in `ClusterState::apply_mut`: reject routes overlapping `/__alakir_auth`, reject >1 realm per host, reject unknown realm references on routes.
  - Unconditionally deny `is_system_database` & `is_system_secret` in `capabilities.rs`, `alloc_sock.rs`, `do_runtime.rs`, `sandbox.rs` **even when `capabilities == None`**.
  - Skip `pgwire` TCP binding and `pg-<name>.alakir` VIP export in `daemon.rs` and `diff.rs` for `is_system_database`; block `/v1/databases/_auth` delete/branch/suspend/url endpoints.
  - Mixed-version upgrade gate: nodes advertise `_feature_auth_v1 = "true"` label; `daemon.rs` rejects `UpsertAuthRealm` and routes with `auth.is_some()` until all `Ready` nodes advertise `auth_v1`.
- **Crypto (`crates/alakir/src/crypto.rs`):**
  - `SecretKey::derive_auth_token_key(realm, key_ver)` via HKDF-SHA256 (`alakir-auth-hs256-v1:{realm}:{key_ver}`) with `sign_access_token` / `verify_access_token` (constant-time HMAC-SHA256, checks `typ`, `alg == "HS256"`, `kid`, `exp`, `iat <= now + 30`, `realm`, `epoch`).
  - `SecretKey::derive_auth_tx_key(realm)` via HKDF-SHA256 (`alakir-auth-tx-v1:{realm}`) for AES-256-GCM stateless `__Host-alakir_tx` challenge cookies with AAD `realm || host || kind`.
- **Ingress & Internal Stripping (`ingress/{router,proxy}.rs`, `do_backend.rs`, `alakir-sdk`):**
  - Reject duplicate `Host` headers (`400`), run strict `validate_ingress_path` (`400`), run `strip_hop_by_hop` + `strip_untrusted_proxy_headers` (now including `x-alakir-auth-*`) BEFORE auth for both Services and Workers.
  - Strip `x-alakir-auth-*` (with `_` -> `-`) in `do_backend.rs` outbound `HttpFetch`.
  - Parse cookies across all HTTP/2 `get_all(COOKIE)` frames, reject duplicate `__Host-alakir_at`/`__Host-alakir_rt`, strip `__Host-alakir_*` cookies before forwarding to upstreams.
  - Enforce `RouteAuth` on Service/Worker routes and on `control_host` (`/`, `/ui`, `/ui/*` when `_cluster.enforce_ui` is true); inject `x-alakir-auth-*` as final step (+ `x-alakir-internal-secret` on `control_host` loopback).
  - Add `AuthContext` + `HttpRequest::auth()` helper in `alakir-sdk`.

## Verification
- Unit tests & PBTs in `alakir-core` (`validate_ingress_path`, `validate_next_path`, `evaluate_route_auth`, single-realm-per-host, `/__alakir_auth` overlap, `_auth` capability denial with `capabilities == None`).
- Ingress tests: header spoofing (`X-Alakir-Auth-*`, `X_Alakir_Auth_*`, `Connection: x-alakir-auth-roles`), path traversal (`/%61dmin`, `//admin`, `/.%2e/admin`), HTTP/2 multi-cookie, cookie stripping before upstream, valid/expired/revoked/wrong-realm/wrong-role tokens.
