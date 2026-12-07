# Slice 04 — Workload Isolation, Capability Enforcement, DB/Temporal Auth & Infra

## Goals
Close tenant/workload isolation breaks, lock down CI/PR execution, authenticate local data-plane listeners, and harden NixOS/OpenTofu infra templates.

## Deliverables
- **`ALAKIR_SOCK` Isolation:**
  - Store each allocation's socket inside a dedicated `0o700` directory (`socks/a-<id>/sock`) or enforce `SO_PEERCRED` verification against the allocation's systemd unit/cgroup; hide host `<data_dir>` via `InaccessiblePaths` while bind-mounting only that allocation's socket dir.
  - Bind `from` on `POST /v1/do/.../call` to the allocation's verified identity.
- **Fail-Closed Capabilities & Built-in DO Shielding:**
  - Block user workloads from targeting built-in `_ci/*` and `_temporal/*` DOs in `Capabilities` & `KnownResources`.
  - Reject `/` in `ObjectKey.worker`/`class`; remove `JsHostCall` same-worker bypass; fail closed on `DoCapability` with `worker: None` for services/jobs; validate capabilities on `UpsertCron`, `pre_deploy`, and `RunJob`.
  - Lock down GitHub PR CI: never run `alakirCi.effects` on `refs/pull/*` or fork PRs; deduplicate `X-GitHub-Delivery` webhook IDs for replay protection.
- **Data-Plane Auth (`pgwire` & Temporal gRPC):**
  - `neon_pgwire.rs`: enforce password authentication (`CleartextPassword` / `MD5` / `SCRAM-SHA-256`) against `db/<name>/password` (opt-in `--insecure-no-pg-auth` for local dev if needed), pin connections to their authorized DB, and update generated `db/<name>/url` to include credentials.
  - `temporal_grpc.rs`: enforce Bearer token authentication on gRPC metadata, cap request body size (`Limited`), set `max_concurrent_streams`, and HMAC-sign `TaskToken`s.
- **Wasmtime, SSRF & Runtime Sandboxing:**
  - `do_runtime.rs`: add `.tables(16).table_elements(10_000)` to `StoreLimitsBuilder`, enable `epoch_interruption(true)` with step deadline, enforce server-side maxima on `max_fuel`/`max_memory_mb`/`cmds.len()`, cap `HttpFetch` response body.
  - `do_backend.rs` & `pg_archive.rs`: validate resolved DNS IPs on outbound `HttpFetch` (block loopback, RFC1918, `169.254.0.0/16` IMDS, `fc00::/7`, link-local for non-`.alakir` requests); fix `ep.contains("amazonaws.com")` → strict hostname suffix check + `https://`.
  - `runtime/systemd.rs`: add `TasksMax`, `MemorySwapMax=0`, `ProtectHome=true`, `ProtectProc=invisible`, `PrivateDevices=true`, `ProtectKernelTunables=true`, `ProtectKernelModules=true`, `ProtectKernelLogs=true`, `RestrictNamespaces=true`, `CapabilityBoundingSet=""`, and env-var key validation.
  - `js_worker.rs`: gate unsandboxed Bun execution behind explicit `--allow-unsafe-js-workers`, call `.env_clear()`, key processes by `(WorkerName, CasDigest)`, and bound stdout line reads.
- **Infra & CI Hardening:**
  - `examples/infra/aws/`: move `join_token`/`api_token` out of `/nix/store` into `0600` env file, set `http_put_response_hop_limit = 1`, restrict `admin_cidrs` default (require explicit CIDR or document), add S3 `aws:SecureTransport` policy.
  - `examples/infra/upcloud/main.tf`: remove stateless UDP `src_port` 53/67/123 firewall bypass rules.
  - `.github/workflows/ci.yml`: add `permissions: { contents: read }`, validate `DISPATCH_WORKLOAD` allowlist, pass `matrix.workload` via `env:`.

## Verification
- Full workspace `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test -p alakir-core --release`, and targeted E2E suites (`capabilities_e2e`, `ci_e2e`, `do_e2e`, `ingress_e2e`, `mini_neon_e2e`, `temporal_e2e`, `streams_e2e`, `daemon_e2e`, `wire_compat`).
