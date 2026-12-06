# Slice 02 — Daemon, File Permission, UI XSS & DoS Hardening

## Goals
Close immediate local/remote exploitation and OOM vectors with zero wire-format breaks.

## Deliverables
- **Atomic secret files (`0o600`):** Replace `fs::write` + `set_permissions` in `tls::write_secret_file` with `OpenOptionsExt::mode(0o600)` (atomic temp+rename where practical). Save `node.json` via `write_secret_file`. Move ephemeral Nix `.netrc` files out of `/tmp` into a `0o700` private dir under `data_dir` (or secure temp dir) created with `0o600`. Add `UMask = "0077"` to `nixosModules.alakir`.
- **Constant-time token comparison:** Shared `crypto::ct_eq` backed by `ring::constant_time::verify_slices_are_equal` used for `api_token`, `join_token`, `x-alakir-internal-secret`, and OTLP auth.
- **Path traversal & injection fixes:**
  - Validate `SecretName` on `PUT /v1/secrets/*` and before `SystemdRuntime::write_credentials` (reject leading `/`, `..`, `\`, NUL, control chars; verify parent equals `dir`).
  - Validate `StorePath` starts with `/nix/store/` (strict Nix store path characters, no `..`) and `exec[0]` contains only `Component::Normal` segments + canonical containment check; pass `--` to `nix-store` and `nix` CLI calls.
  - Block `ALAKIR_CI_JOB` env override in `POST /v1/run/<name>` (matching `/v1/jobs/run/<name>`) and `ClusterState::apply_mut`.
  - Reject `\r`/`\n` in HTTP client helpers, health probe paths, and percent-encode peer fan-out URLs in `streams.rs` and `telemetry.rs`.
  - Reject `https://` downgrade in `cli.rs` SSE helpers (speak real TLS via `system_tls_client_config`).
- **Pre-auth OOM & DoS protection:**
  - `http.rs`: bound request-line (8 KiB), header lines, header count (100), total header bytes (64 KiB); reject CL+TE / duplicate CL (`400`); split header read from body read so `daemon.rs` authenticates *before* allocating large NAR/WAL bodies; enforce connection semaphore.
  - `ingress/proxy.rs`: cap worker body via `http_body_util::Limited` (16 MiB), add TLS handshake timeout (10s), validate `Host` on HTTP→HTTPS redirect, normalize/reject `..` path segments, strip `Connection`-nominated hop-by-hop headers, hide raw internal error strings from public clients.
  - `neon_pgwire.rs`: cap placeholder index (`<= 1024`) before `Vec::with_capacity`, actually delete entries on `Close ('C')`, bound `prepared`/`portals`/`out_buf`.
- **Web UI (`ui.html`) XSS & headers:**
  - Replace all inline `onclick`/`onmouseenter` string interpolations with `data-*` attributes + delegated event listeners; fix prototype pollution in `setByPath`.
  - Serve `/ui` with `Content-Security-Policy`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`.

## Verification
- Targeted unit & E2E tests for every fix (secret file perms, `SecretName`/`StorePath` traversal rejection, pre-auth oversized `Content-Length` rejection, `pgwire` `$1000000000` rejection, Ingress body cap & open-redirect block, `ui.html` header & XSS regression tests).
