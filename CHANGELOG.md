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

### Upgrade Notes
- **Control API (`:7400`):** If you previously accessed `:7400` directly over a public IP, switch to `https://<control_host>` via Edge Ingress (`system/control_host`), Tailscale/WireGuard, or an SSH tunnel (`ssh -L 7400:127.0.0.1:7400 root@<node>`). To temporarily restore the legacy behavior, pass `--allow-public-http-api`.
- **Mixed-Version Safety:** Safe to roll one node at a time from `0.1.0-alpha` (no Raft state or wire-format breaks in this release).

---

## [0.1.0-alpha] — Initial Alpha

### Highlights
- **Core Consensus & Leasing:** Pure sans-IO Raft (`alakir-core`) with Chubby-style leases, fencing tokens, encrypted secrets, and automated S3 Raft backups.
- **Mini-Neon Database:** PostgreSQL wire-compatible, S3-backed separated storage database with O(1) copy-on-write branching.
- **Durable Objects & Workflows:** Elm-style zero-host-import Wasmtime Durable Objects + drop-in Temporal gRPC server (`:7233`).
- **Alakir Streams & Observability:** Append-only S3-segment log engine (`Local` + `Durable`) powering cluster-wide `_telemetry` logs, W3C traces, and OTLP ingest.
- **Nix + Systemd Runtime:** Declarative Nix service/job supervision, built-in signed `/nix-cache`, WireGuard (`alakir0`) mesh, and automatic ACME HTTPS Edge Ingress.
