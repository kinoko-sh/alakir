# Alakir Security Hardening & Public Release Hygiene — Stack Plan

Hardens Alakir for early self-hosters across four independently reviewable slices: public-facing release hygiene (dual license, alpha disclaimer, changelog, upgrade runbook), immediate daemon/UI/DoS fixes, post-quantum / P-384 / WireGuard PSK cryptography (in light of the Dec 2026 256-bit ECC / Ed25519 weakening advisory), and workload/auth isolation.

## Rolling-Upgrade Rules

All wire, Raft state, and peer transport changes follow Alakir's expand-and-contract rules:
- New `ClusterState` / `Command` / `PeerFrame` fields use `#[serde(default)]` and never `deny_unknown_fields`.
- TLS PQC (`X25519MLKEM768`) and ECDSA P-384 certificates negotiate transparently with existing `N-1` nodes.
- WireGuard PSK activation is gated by a Raft-replicated cluster flag (`wg_psk_enabled`) so rolling upgrades (`N-1` ↔ `N`) never sever mesh connectivity mid-rollout.

## Ordered Stack

| Slice | Bookmark | Scope |
|---|---|---|
| 00 | `mcoll/security-00-plan` | Stack plan & slice specs (`docs/security/`). |
| 01 | `mcoll/security-01-public-hygiene` | `MIT OR Apache-2.0` license files & metadata, `SECURITY.md`, `CHANGELOG.md`, `docs/operations/upgrades.md`, explicit alpha disclaimers (`README.md`, infra examples), `alakir --version` & `GET /v1/version`, Quick Start & link fixes. |
| 02 | `mcoll/security-02-daemon-ui-dos` | Atomic `0o600` secret writes (`node.json`, keys, private netrc dir), constant-time token compare, `SecretName`/`StorePath`/`exec[0]` validation, `ALAKIR_CI_JOB` check on `/v1/run/<name>`, CLI SSE `https://`, `pgwire` `Describe` OOM cap + `Close` leak fix, bounded `http.rs` header reads + pre-auth body deferral, Ingress worker body limit & TLS handshake timeout, `ui.html` XSS elimination + security headers. |
| 03 | `mcoll/security-03-crypto-pqc` | `rustls` → `aws-lc-rs` (`X25519MLKEM768` hybrid PQC, TLS 1.3-only peer mTLS), `rcgen` ECDSA P-384 + cert expiry, HKDF subkey separation + `ZeroizeOnDrop`, persisted encrypted ACME account, peer mTLS `node-<id>.alakir` SAN binding + voter-only `ForwardCommand`, Raft-gated WireGuard PSK, Nix binary cache signing key separation & hash verification. |
| 04 | `mcoll/security-04-isolation-auth` | `ALAKIR_SOCK` isolation (`SO_PEERCRED` + `0o700` dirs), fail-closed capabilities & `_ci/*`/`_temporal/*` DO shielding, PR CI effect lockdown + webhook delivery replay dedup, `pgwire` password auth + DB pinning, Temporal gRPC auth + HMAC `TaskToken`s, Wasmtime table limits + epoch interruption + post-DNS SSRF blocking, systemd sandboxing + `--allow-unsafe-js-workers` gate, AWS/UpCloud infra hardening. |
