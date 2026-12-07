# Alakir Identity & Zero-Trust Edge Auth — Stack Plan

Adds a single, first-party identity primitive (**Auth Realms**) enforced at Edge Ingress for both cluster operators (`_cluster` realm protecting `/ui` and internal tools) and deployed end-user apps (`<app>` realms declared in `flake.nix`), with **zero DB/Raft hops on the normal request path** and **zero external crates**.

## Core Architecture

- **One Primitive (`AuthRealmSpec` in Core Raft):**
  - `_cluster` (operator-managed via `/v1/auth/realms/_cluster`) and app realms (declared via `flake.nix` `mkApp { auth_realms = ...; }`).
  - `Route.auth` / `WorkerRoute.auth`: `{ realm, mode: Required | Optional, roles }`.
  - Constraint enforced fail-closed in `ClusterState::apply_mut`: at most **1 realm per host**, no route overlapping `/__alakir_auth`, and no cross-app host takeover or `_cluster` mutation from `AppDeployRequest`.
- **Edge Ingress Enforcement ([proxy.rs](../../crates/alakir/src/ingress/proxy.rs)):**
  - Unconditionally strips `x-alakir-auth-*` (with `_` -> `-` normalization) and runs `strip_hop_by_hop` **before** auth evaluation (on both Services and Workers), and strips `__Host-alakir_*` cookies before forwarding so upstreams never see raw session tokens.
  - Strict canonical path validation before auth & route matching (rejects `//`, `/./`, `/../`, `\\`, `\0`, percent-encoded `.`/`/`/`\`/unreserved ASCII, and duplicate `Host` headers).
  - Verifies short-lived per-realm HKDF HMAC-SHA256 access tokens (`__Host-alakir_at`, 5m TTL for `_cluster`, 15m for apps, `typ: "alakir-at+jwt"`, `kid`, `revocation_epoch`) locally in microseconds.
  - Injects trusted headers (`x-alakir-auth-realm`, `x-alakir-auth-user`, `x-alakir-auth-email`, `x-alakir-auth-roles`, `x-alakir-auth-method`) as the final mutation before forwarding (plus `x-alakir-internal-secret` on `control_host` loopback).
  - First-party `/__alakir_auth/*` endpoints on the app's own domain (`Path=/` on all `__Host-` cookies per RFC 6265bis).
- **Mutable Identity Store (System Mini-Neon DB `_auth`):**
  - Strictly shielded from all user workloads (`is_system_database` + `is_system_secret` denied even when `capabilities == None`), no `pgwire` TCP/VIP binding, and mutation/URL endpoints blocked on `/v1/databases/_auth`.
  - **Zero unauthenticated writes to Mini-Neon:** ephemeral WebAuthn login challenges and OIDC `state`/`nonce`/PKCE live in an AES-256-GCM encrypted `__Host-alakir_tx` cookie (prevents both Mini-Neon WAL/S3 flooding DoS and Login CSRF). Only admin-minted invites and post-verification sessions/passkeys/identities touch `_auth`.
- **Login Methods (PoC):**
  - **Passkeys (WebAuthn ES256/Ed25519):** custom verifier (`ciborium` + `ring`) with WebAuthn L3 §7.2 `sign_count` handling (supports `sign_count == 0` synced passkeys), `UV` required on `_cluster`, exact `origin` + `type` + `crossOrigin != true`, 16 KiB CBOR cap, duplicate-key rejection, and `ECDSA_P256_SHA256_ASN1`.
  - **Upstream OIDC:** discovery + single-flight cached JWKS (`RS256` >= 2048-bit / `ES256` `FIXED` / `EdDSA`), PKCE `S256`, `state`, `nonce`, pinned-IP fail-closed HTTPS connector (no redirects, no DNS rebinding), realm-scoped `auth/<realm>/*` client secrets, and **no unauthenticated email auto-linking** (prevents pre-ATO).
  - **One-Time Invites:** `GET /__alakir_auth/invite?token=...` is read-only (safe against Slack/iMessage link prefetchers); `POST` consumes via `DELETE ... RETURNING`.
- **Rolling-Upgrade Safety (`N-1` ↔ `N`):**
  - All new `ClusterState`/`Route`/`WorkerRoute` fields use `#[serde(default)]`.
  - Release `N` nodes advertise `auth_v1` in node labels; `daemon.rs` refuses to create auth realms or deploy `route.auth` until all `Ready` nodes advertise `auth_v1` (preventing `N-1` fail-open auth bypass and Raft CBOR decode stalls).

## Ordered Stack

| Slice | Bookmark | Scope |
|---|---|---|
| 00 | `mcoll/auth-00-plan` | Hardened stack plan & per-slice specs (`docs/auth/`). |
| 01 | `mcoll/auth-01-core-and-edge` | Pure `alakir-core::auth` types/policy/canonical-path/header rules, Raft commands + `auth_v1` upgrade gate, system DB/secret isolation (`_auth`), HKDF HS256 token & AES-GCM `tx` cookie crypto, `proxy.rs`/`router.rs` enforcement, `do_backend.rs` header stripping, `alakir-sdk` `req.auth()`, PBTs & unit tests. |
| 02 | `mcoll/auth-02-store-sessions` | Auto-provisioned `_auth` Mini-Neon DB & schema, `AuthStore`, refresh rotation with 10s grace + live `disabled`/`roles` reload, `/__alakir_auth/{refresh,logout,me,invite}`, `/v1/auth/*` admin API, and `alakir auth` CLI. |
| 03 | `mcoll/auth-03-passkeys-ui` | Pure WebAuthn verifier (`ciborium` + `ring`), `/__alakir_auth/passkey/{register,login}/{start,finish}`, built-in minimal `/__alakir_auth/login` & invite onboarding UI, origin/CSRF guards, PBTs & E2E tests. |
| 04 | `mcoll/auth-04-oidc` | Pinned-IP fail-closed HTTPS OIDC client, single-flight discovery + JWKS (`RS256`/`ES256`/`EdDSA`), `/__alakir_auth/oidc/<provider>/{start,callback}`, strict claim checks & no unauthenticated email auto-linking, E2E tests. |
| 05 | `mcoll/auth-05-nix-ui-dst` | `flake.nix` `auth_realms` & route `auth`, `alakir deploy` fail-closed realm/secret validation, `/ui` `_cluster` gate + CSRF-hardened cookie auth + Auth panel, `PROPERTIES.md`, architecture docs, and Kinoko DST suite. |
