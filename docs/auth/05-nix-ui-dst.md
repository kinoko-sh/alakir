# Slice 05 — Declarative Nix (`flake.nix`), `/ui` Gate, Docs & Kinoko DST

## Goals
Expose Auth Realms declaratively in `flake.nix` + `alakir deploy`, wire `/ui` to `_cluster` realm with CSRF-hardened cookie auth, document architecture & invariants, and verify safety properties under fault injection in Kinoko DST.

## Deliverables
- **Declarative Nix & Deploy (`flake.nix`, `cli.rs`, `daemon.rs`):**
  - Add `auth_realms` to `mkApp` and `auth` to `mkService`/`mkWorker` routes in [flake.nix](../../flake.nix).
  - `POST /v1/apps/deploy` reconciles app `auth_realms` fail-closed: forbids modifying/referencing `_cluster`, validates OIDC `client_secret` prefix (`auth/<realm>/*`) and existence in `ClusterState.secrets`, enforces 1 realm per host and no `/__alakir_auth` route overlap, and checks `auth_v1` cluster readiness.
- **`/ui` Integration (`ui/`, `daemon.rs`, `ingress/proxy.rs`):**
  - When `_cluster.enforce_ui` is true, Edge Ingress gates `/`, `/ui`, `/ui/*` via `_cluster` realm and forwards `x-alakir-internal-secret` + `x-alakir-auth-*` to `:7400`.
  - Allow `/ui` API calls to authenticate via `_cluster` cookie session on `/v1/*` ONLY when `is_trusted_internal_req` is true AND all non-GET/HEAD requests satisfy exact `Origin == https://<control_host>`, `Sec-Fetch-Site: same-origin`, AND `Content-Type: application/json` (or `X-Alakir-Csrf: 1`), eliminating static `api_token` in `localStorage` while keeping Bearer `api_token` as CLI break-glass.
  - Add minimal Auth tab in `/ui` showing realms, users (disable/roles), and one-click invite link minting.
- **Docs & Verification (`PROPERTIES.md`, `docs/architecture/`, `kinoko/`):**
  - Update `docs/architecture/{overview,storage,workloads-and-capabilities}.md` and [PROPERTIES.md](../../PROPERTIES.md) with auth invariants (header spoofing impossibility, `_auth` DB isolation, single-use invite consumption, WebAuthn `sign_count` monotonicity, revocation epoch convergence, mixed-version fail-closed upgrade).
  - Add Kinoko DST fault-injection checks across crashes, network partitions, and rolling upgrades.

## Verification
- Full workspace `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test -p alakir-core --release`, targeted E2E suites (`auth_e2e`, `ingress_e2e`, `capabilities_e2e`, `daemon_e2e`), and `kinoko check` / DST verification.
