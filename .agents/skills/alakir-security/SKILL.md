---
name: alakir-security
description: >-
  Security invariants, trust boundaries, control-plane and edge-ingress auth/CSRF
  rules, secret hygiene, and workload isolation for Alakir. Read before touching
  HTTP handlers, authentication, edge ingress, secrets, capabilities, sandboxes,
  CI webhooks/effects, or runtime supervisors.
---

# Security Rules in Alakir

See [SECURITY.md](../../../SECURITY.md) and [docs/security/overview.md](../../../docs/security/overview.md) for the full threat model and hardening history. Apply every invariant below when modifying auth, networking, storage, or runtime code.

---

## 1. Trust Boundaries (Do Not Confuse Loopback With Trust)

- **Loopback TCP (`127.0.0.1` / `::1`) is NOT a trust boundary.** Nix services and jobs run via `SystemdRuntime` (`DynamicUser=true`) in the **host network namespace** (no `PrivateNetwork=true`). Any unprivileged workload on the node can dial `127.0.0.1:7400` or `127.0.0.1:7480`.
  - **Never** grant control-plane access or trust reverse-proxy identity headers (`Tailscale-User-*`, `X-Forwarded-User`, `X-Alakir-Auth-*`) solely because `peer_addr.ip().is_loopback()`.
  - In-process Edge Ingress → Control API trust uses the per-process random `INTERNAL_LOOPBACK_HEADER` (`X-Alakir-Internal-Secret`) checked in constant time.
  - Per-allocation daemon calls (`ALAKIR_SOCK` in `crates/alakir/src/alloc_sock.rs`) live in `0o700` dirs with `SO_PEERCRED` verification. Any future local-proxy trust must use an equivalent OS-enforced boundary (e.g. `0o660` Unix socket + `SO_PEERCRED`), never bare loopback TCP.
- **Plaintext control API (`:7400`)** stays restricted to private/loopback networks unless `--allow-public-http-api` is explicitly passed; remote access goes over HTTPS via `system/control_host`.

---

## 2. Control-Plane Auth, Phase-1 Reads & Fast-Path Parity

The control API in `crates/alakir/src/daemon.rs` handles requests in **two places**: the TCP accept task (Phase-1 head auth + fast-path handlers) and `DaemonCtx::handle_api`.

1. **Authenticate before reading any body.** Phase-1 calls `read_http_request_head` and must verify auth *before* emitting `100 Continue` or calling `read_http_request_body`. Never add a loose bypass in Phase-1 (e.g. checking only for header presence, or skipping a feature-enabled check) that allows unauthenticated body allocation.
2. **Keep fast paths in lockstep with `handle_api`.** The accept task serves `/nix-cache/*`, `/v1/telemetry/*`, and `/v1/streams/*` directly to avoid blocking `DaemonCtx`. Any auth method accepted by `handle_api` must be passed into the accept task (construct `Arc` gates *before* spawning accept loops) and checked consistently across all routes.
3. **Browser-ambient auth MUST enforce H5 CSRF guards.** Any credential that browsers attach automatically without custom JS headers (session cookies, Tailscale Serve identity headers, client mTLS certs) is vulnerable to cross-site `POST` with `Content-Type: text/plain` because `parse_json` does not enforce `Content-Type`. On all non-`GET`/`HEAD` requests, enforce the full `is_valid_cluster_cookie_api_req` guard:
   - `Origin` header present and equal to `{proto}://{host}` (case-insensitive).
   - `Sec-Fetch-Site` (if present) equal to `same-origin`.
   - `X-Alakir-Csrf: 1` **or** `Content-Type: application/json`.

---

## 3. Edge Ingress & Reverse-Proxy Hygiene

In `crates/alakir/src/ingress/proxy.rs`:

- **Scrub untrusted headers BEFORE auth evaluation and forwarding:** always run `strip_hop_by_hop` (including client-nominated `Connection:` headers) and `strip_untrusted_proxy_headers` (which normalizes `_` to `-` to block WSGI/CGI/Rack header smuggling).
- **Check TLS-termination interactions:** if traffic arrives from an external TLS terminator over plain HTTP, verify how it interacts with:
  - `--redirect-https` and `system/control_host` `308 Permanent Redirect` (avoid infinite `308` loops),
  - `X-Forwarded-Proto`,
  - `AuthGateway` (`is_https`, `__Host-` secure cookies, OIDC redirect URIs).
- **Preserve existing ingress defenses:** reject duplicate `Host` headers, host/`:authority` mismatches, non-canonical paths (`validate_ingress_path`), duplicate auth cookies, and unbounded request bodies (`Limited`).

---

## 4. Secrets, Files, Crypto & Safe Diagnostics

- **Atomic `0o600` writes only:** use `crate::tls::write_secret_file` / `write_secret_file_mode` and `crate::tls::create_private_dir` (`0o700`). Never write a secret with `std::fs::write` and `chmod` afterward.
- **Constant-time comparisons:** always compare bearer tokens, internal secrets, HMACs, and webhook signatures with `crate::http::ct_eq`, `crate::http::ct_token_matches`, or `crate::crypto::ct_eq`.
- **Credential containment:** never pass secrets in CLI argv (`/proc/*/cmdline`), never store raw credentials in Core Raft (only encrypted secrets `<= 64 KiB`), CAS, or logs, and redact `Debug` impls on structs holding tokens/keys.
- **UTF-8-safe redaction/truncation:** never call byte-indexed `String::truncate(n)` on error messages or untrusted strings (it panics if `n` lands inside a multi-byte character such as `…`). Truncate by `.chars().take(max)` or `floor_char_boundary`.
- **Fail closed on auth/API errors and role checks:** never widen default roles beyond the minimum documented set (e.g. don't silently grant admin on empty `status`/`type` fields or non-admin RBAC roles).

---

## 5. Workload Isolation, Built-In Shielding & SSRF

- **Shield built-in system resources:** user workloads must never be granted capabilities targeting `_auth` DB, `_ci/*` or `_temporal/*` built-in DOs, or be allowed to shadow `system/control_host`.
- **Capabilities are deny-by-default:** validate capabilities fail-closed across all entrypoints (`deploy`, `UpsertCron`, `RunJob`, `ALAKIR_SOCK`, Wasm `Cmd` execution).
- **SSRF protection:** any outbound HTTP client callable by workloads (`HttpFetch`, webhooks, archive endpoints) must validate post-DNS resolved IPs against loopback, RFC1918, `169.254.0.0/16` (IMDS), `fc00::/7`, and link-local (except explicit `.alakir` service VIPs), and cap response body bytes (`Limited`).
- **PR CI lockdown:** never execute `alakirCi.effects` on `refs/pull/*` or fork PRs; deduplicate webhook delivery IDs (`X-GitHub-Delivery`).
- **Wasmtime & systemd bounds:** preserve `StoreLimitsBuilder` (memory, tables, table elements), fuel/epoch interruption, and systemd hardening (`DynamicUser`, `ProtectSystem=strict`, `NoNewPrivileges`, `CapabilityBoundingSet=0`, `TasksMax`, `MemorySwapMax=0`).
