---
name: alakir-code-organization
description: >-
  Crate placement, module boundaries, monolith discipline, API DTO and UI typegen
  workflow, CLI conventions, and PR slicing for Alakir. Read before adding new
  modules, API endpoints, CLI flags, or restructuring code in this repository.
---

# Code Organization in Alakir

Use these rules to decide **where** code belongs and **how** to shape modules so Alakir stays easy to reason about, fast to test, and cleanly reviewable.

---

## 1. Crate Placement (Sans-IO Split)

Every feature splits cleanly across crates:

| Crate | Put Here | Never Put Here |
|---|---|---|
| `crates/alakir-core` | Pure state machines, Raft commands, diff/routing/scheduling, capability validation, auth policy evaluation, `PageServerCore`, alert evaluation, CI/sandbox/stream state transitions. | `tokio`, `hyper`, sockets, filesystem, env vars, `SystemTime::now()`, or `rand::thread_rng()`. Pass `now_ms` / seeds explicitly. |
| `crates/alakir-api` | HTTP request/response wire DTOs shared between daemon, CLI, and `ui/`. Derive `#[cfg_attr(feature = "ts", derive(specta::Type))]` on UI-facing types. | Runtime I/O (`tokio`, `hyper`, `wasmtime`, `rustls`). Keeping this crate pure keeps `ts-types` builds cached across daemon edits. |
| `crates/alakir` | Async I/O shell: daemon loop, CLI, HTTP/TLS ingress, Nix+systemd/process supervisor, Mini-Neon compute/WAL/S3, DO shard host, `AuthGateway`, sandbox runner, CI executor. | Complex business logic or state transitions that could be unit-tested deterministically in `alakir-core`. |
| `crates/alakir-sdk` | Guest Wasm ABI (`Ctx`, `Cmd`, message codecs). | Host runtime dependencies or WASI imports. |
| `ui/` | React + TanStack Router/Query console consuming `ui/src/api/generated.ts`. | Hand-edited copies of Rust API structs. |

When you add or modify any UI-facing DTO in `crates/alakir-api`, regenerate TypeScript types in the same commit:
```bash
cd ui && bun run gen:types && bun run typecheck && bun test
```

---

## 2. Module Boundaries & Monolith Discipline

Some legacy files in `crates/alakir/src/` (`daemon.rs`, `cli.rs`, `neon_sql.rs`, `neon_compute.rs`) are already large. **Do not make them worse:**

- **Extract new subsystems into directory modules**, following the pattern of `auth/` (`gateway.rs`, `oidc.rs`, `store.rs`, `webauthn.rs`), `ingress/` (`mod.rs`, `proxy.rs`, `router.rs`, `tls.rs`), and `runtime/` (`mod.rs`, `nix.rs`, `process.rs`, `systemd.rs`).
- **Keep `daemon.rs` and `cli.rs` as thin dispatch/wiring layers.** Put config parsing, API clients, reconcilers, and protocol handlers in their own module rather than inlining hundreds of lines into `daemon.rs` or `cli.rs`.
- **Break up large new files early.** If a new module grows past ~500–700 lines or mixes distinct concerns (config, HTTP client, CLI adapter, reconciler, auth gate), split it into a folder module (`<feature>/{mod.rs, config.rs, ...}`).
- **Prefer pure updates and shallow branching.** Favor immutable/append-only snapshots (`IngressSnapshot`, `DiscoverySnapshot`), pure `(state, input) -> (state', Vec<Effect>)` functions, and minimal configuration entrypoints.

---

## 3. Reuse Existing Repo Primitives

Before writing a utility helper, check whether Alakir already has a hardened version:

- **Atomic `0o600` secret files & `0o700` dirs:** `crate::tls::write_secret_file`, `write_secret_file_mode`, `create_private_dir` (never `std::fs::write` + `set_permissions`).
- **Constant-time secret comparison:** `crate::http::ct_eq`, `crate::http::ct_token_matches`, `crate::crypto::ct_eq`.
- **Bounded HTTP reads:** `read_http_request_head` / `read_http_request_body` (`crates/alakir/src/http.rs`) and `http_body_util::Limited` in `hyper` handlers.
- **Reverse-proxy header scrubbing:** `crate::ingress::proxy::strip_untrusted_proxy_headers` and `strip_hop_by_hop`.
- **System TLS client config:** `crate::pg_archive::system_tls_client_config`.
- **Derived vs. declared state:** Distinguish *currently-healthy backends* (`derive_routes` / `routes_by_host`, which drop a host during a 1-replica restart) from *declared routes* (`state.services.values()` / `state.workers.values()`). External reconcilers (certs, DNS, Tailscale Services) must drive off declared routes, not transient healthy-backend snapshots.

---

## 4. CLI & Configuration Hygiene

- **Keep the CLI surface small.** Extend `alakir deploy` and `alakir run` instead of multiplying top-level subcommands or `deploy-*` variants.
- **Reuse existing env var names.** The control API bearer token env var is `ALAKIR_TOKEN` (`crates/alakir/src/cli.rs`); do not invent parallel names for the same credential without unifying them.
- **Avoid hand-rolled raw-TTY / `stty` prompts.** Prefer CLI flags (`clap`), env vars, and `*_FILE` paths (e.g. systemd `EnvironmentFile` / `LoadCredential`) so commands work identically in terminals, CI, and systemd units without terminal-state corruption bugs.
- **Validate config up front and fail closed.** Reject invalid addresses, URLs, tags, or conflicting options at startup rather than logging and silently falling back to partial/broken state.

---

## 5. PR Slicing & Reviewability

- **One concern per PR.** Never bundle unrelated bug fixes (e.g. host-resize capacity fixes or unrelated CLI env vars) into a large feature PR — land small independent fixes as their own PRs.
- **Stack multi-part features bottom-up** (using `jj` bookmarks when building multi-slice work):
  1. Design/plan docs (`docs/<feature>/`) when non-trivial.
  2. Pure core types/logic + `PROPERTIES.md` + PBTs (`alakir-core`).
  3. Wire/runtime/daemon integration + E2E tests (`alakir`, `flake.nix` test registration).
  4. UI (`alakir-api` typegen + `ui/`) and operator docs (`site/`, `docs/`).
- Every slice must be independently green (builds, passes `clippy`, and carries its own tests).
