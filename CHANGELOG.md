# Changelog

All notable changes, breaking changes, and cluster upgrade steps for Alakir are documented in this file.

> **Alpha Software:** Alakir is in active alpha (`0.1.x`) and moving fast. Breaking changes can occur between releases. Always check the **Upgrade Notes** below and read [docs/operations/upgrades.md](docs/operations/upgrades.md) before upgrading a live cluster.

---

## [Unreleased]

### Added
- **Licensing:** Dual-licensed under `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`).
- **Alpha & Security Docs:** Added `SECURITY.md`, `CHANGELOG.md`, and the self-hoster upgrade runbook in `docs/operations/upgrades.md`.
- **Version Reporting:** Added `alakir --version` and `GET /v1/version` for inspecting running binary versions across nodes during rolling upgrades.

### Security
- **Control API & Ingress (`ad1bbc27`):** Blocked plaintext HTTP requests to `:7400` from non-private/non-loopback IPs by default (opt-in via `--allow-public-http-api` / `ALAKIR_ALLOW_PUBLIC_HTTP_API=1`), added HTTPS client support to `ApiClient`, closed public `:7400` by default in `nixosModules.alakir` and AWS/UpCloud OpenTofu examples, and stripped untrusted reverse-proxy identity headers (`Tailscale-User-*`, `X-Auth-Request-*`, `X-Forwarded-User`, etc.) at Edge Ingress.
- **Post-Quantum & 256-bit ECC Hardening:**
  - Switched `rustls` / `tokio-rustls` / `hyper-rustls` / `instant-acme` from `ring` to `aws-lc-rs` with hybrid post-quantum **`X25519MLKEM768`** key exchange preferred and TLS 1.3-only internal peer mTLS (`:7401`).
  - Upgraded newly generated Cluster CA, node mTLS, ACME leaf CSR, and self-signed certificates from ECDSA P-256 to **ECDSA P-384** with explicit validity windows (10y CA / 1y node).
  - Bound peer mTLS inbound/outbound links to verified `node-<id>.alakir` SANs, restricted `ForwardCommand` to active members (voter-only for cluster-control commands), added HKDF subkey derivation + `ZeroizeOnDrop` on key structs, and added Raft-gated 256-bit **WireGuard PSKs** (`alakir wg-psk --enable`).
  - Hardened `/nix-cache` (Ed25519 signing mandated by upstream Nix) by verifying uploaded NAR existence, `FileSize`, and `FileHash` (Nix base32 SHA-256) before signing, stripping forged signatures, and supporting `ALAKIR_NIX_SIGNING_KEY_NAME` rotation.
- **Daemon, UI, DoS & Isolation Fixes:**
  - Atomic `0o600` secret file writes (including `node.json` and private `0o700` netrc dirs), `UMask=0077` in `nixosModules.alakir`, and constant-time token comparisons (`ct_eq`).
  - Strict validation on `SecretName`, `StorePath`, `exec[0]`, healthcheck paths, HTTP CRLF, and `ALAKIR_CI_JOB` on `/v1/run/<name>`; CLI SSE commands now speak native TLS on `https://`.
  - Pre-auth bounded HTTP head reading (prevents unauthenticated 512 MiB body allocation), Ingress worker body cap (`16 MiB`) + TLS handshake timeout + open-redirect/dot-dot blocking, and `pgwire` `Describe` parameter cap (`1024`) + `Close` leak fix.
  - Eliminated inline event-handler DOM XSS across `ui.html`, fixed `setByPath` prototype pollution, and added CSP/`X-Frame-Options: DENY`/`X-Content-Type-Options: nosniff` headers.
  - Enforced `SO_PEERCRED` cgroup isolation on `ALAKIR_SOCK` (Linux), shielded built-in `_ci/*`/`_temporal/*` DOs from user workloads, blocked fork PRs & PR impure CD effects (`refs/pull/*`) + webhook replay dedup, enforced `pgwire` password auth & DB pinning for databases with password URLs, hardened Temporal gRPC (body cap, stream cap, Bearer auth from public IPs or via `ALAKIR_TEMPORAL_REQUIRE_AUTH=1`), added Wasmtime table limits + epoch interruption + post-DNS SSRF blocking, tightened systemd unit sandboxing, gated unsandboxed Bun JS workers behind `ALAKIR_ALLOW_UNSAFE_JS_WORKERS=1`, and hardened AWS/UpCloud OpenTofu & GitHub Actions templates.

### Upgrade Notes
- **Control API (`:7400`):** If you previously accessed `:7400` directly over a public IP, switch to `https://<control_host>` via Edge Ingress (`system/control_host`), Tailscale/WireGuard, or an SSH tunnel (`ssh -L 7400:127.0.0.1:7400 root@<node>`). To temporarily restore the legacy behavior, pass `--allow-public-http-api`.
- **WireGuard PSK (Post-Quantum Mesh Protection):** Fresh clusters bootstrapped with `alakir init` automatically enable HKDF-derived 256-bit WireGuard PSKs (`wg_psk_enabled: true`). Existing clusters keep WireGuard PSKs disabled during rolling upgrade so `N-1` and `N` peers stay connected; once **all** nodes have rolled onto this release, enable PSKs cluster-wide with:
  ```bash
  alakir wg-psk --enable --api "$ALAKIR_API"
  ```
- **Mini-Neon `pgwire` Password Auth:** Newly created databases automatically embed `db/<name>/password` into `db/<name>/url` and enforce PostgreSQL password auth + per-listener DB pinning. Existing pre-upgrade databases with passwordless `db/<name>/url` stay rolling-upgrade compatible until rotated/recreated (or set `ALAKIR_REQUIRE_PG_AUTH=1` to require passwords immediately; `ALAKIR_INSECURE_NO_PG_AUTH=1` disables auth).
- **JS Workers (`WorkerRuntime::Js`):** Unsandboxed Bun JS workers are now disabled by default. Set `ALAKIR_ALLOW_UNSAFE_JS_WORKERS=1` only on trusted single-tenant clusters.
- **GitHub PR CI:** Fork pull requests are ignored by default (`ALAKIR_CI_ALLOW_FORK_PRS=1` to opt in), and `alakirCi.effects` never run on `refs/pull/*`.
- **Mixed-Version Safety:** Safe to roll one node at a time from `0.1.0-alpha` (all new Raft fields use `#[serde(default)]`, TLS negotiates `X25519MLKEM768` with `N-1` fallback, and WireGuard PSK stays off until `alakir wg-psk --enable`).

---

## [0.1.0-alpha] — Initial Alpha

### Highlights
- **Core Consensus & Leasing:** Pure sans-IO Raft (`alakir-core`) with Chubby-style leases, fencing tokens, encrypted secrets, and automated S3 Raft backups.
- **Mini-Neon Database:** PostgreSQL wire-compatible, S3-backed separated storage database with O(1) copy-on-write branching.
- **Durable Objects & Workflows:** Elm-style zero-host-import Wasmtime Durable Objects + drop-in Temporal gRPC server (`:7233`).
- **Alakir Streams & Observability:** Append-only S3-segment log engine (`Local` + `Durable`) powering cluster-wide `_telemetry` logs, W3C traces, and OTLP ingest.
- **Nix + Systemd Runtime:** Declarative Nix service/job supervision, built-in signed `/nix-cache`, WireGuard (`alakir0`) mesh, and automatic ACME HTTPS Edge Ingress.
