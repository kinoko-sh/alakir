# Slice 03 — Post-Quantum TLS, P-384 PKI, WireGuard PSK & Crypto Agility

## Goals
Address the Dec 2026 256-bit ECC / Ed25519 weakening advisory across every cryptographic surface while preserving mixed-version rolling upgrades (`N-1` ↔ `N`).

## Deliverables
- **Hybrid PQC TLS (`aws-lc-rs`):**
  - Switch `rustls`, `tokio-rustls`, `hyper-rustls`, and `instant-acme` from `ring` to `aws-lc-rs` (`X25519MLKEM768` hybrid PQC enabled by default in `rustls 0.23`). Update `flake.nix` `nativeBuildInputs` (`cmake`) if required by `aws-lc-sys`.
  - Enforce TLS 1.3-only + prefer `X25519MLKEM768` / `SECP384R1` + `TLS13_AES_256_GCM_SHA384` on internal peer mTLS (`:7401`).
- **ECDSA P-384 Certificates & Expiry:**
  - Switch `rcgen` key generation (`ClusterCa`, `NodeCert`, `SelfSignedIssuer`, `AcmeHttp01Issuer` CSRs) from default P-256 to `PKCS_ECDSA_P384_SHA384`.
  - Set explicit `not_before`/`not_after` on CA (10y) and node certs (1y) instead of `rcgen` default `4096-01-01`.
  - Persist ACME account credentials encrypted in Raft (`ClusterState` / secrets) and parse real X.509 `NotAfter` instead of hardcoding 90 days; separate plaintext `IssuedCert` from encrypted `TlsCert`.
- **Peer mTLS Identity Binding:**
  - Verify peer cert SAN `node-<id>.alakir` on inbound frames (reject spoofed `from` / `report.node_id`) and validate `node-<target_id>.alakir` (with fallback during rolling upgrade if needed) on outbound connects.
  - Reject `PeerFrame::ForwardCommand` from non-voting nodes or removed nodes.
- **HKDF Subkey Separation & Zeroization:**
  - Derive domain-separated subkeys via HKDF-SHA256 from `SecretKey` (AEAD secrets/certs/backups, Telemetry OTLP HMAC, WireGuard PSK, Nix signing key) instead of reusing raw `SecretKey` or `secret_key.to_b64()`. Maintain backward-compatible decryption/verification for existing ciphertexts/tokens during rolling upgrade.
  - Implement `ZeroizeOnDrop` on `SecretKey`, `ClusterCa`, `NodeCert`, `WgKeypair`.
- **Raft-Gated WireGuard PSK:**
  - Add `#[serde(default)] pub wg_psk_enabled: bool` to `ClusterState` + `Command::SetWgPskEnabled(bool)` (and `alakir cluster enable-wg-psk` CLI).
  - When enabled, derive a 256-bit pairwise/cluster PSK via HKDF and set `Peer.preshared_key` in `KernelWgRuntime::upsert_peer` (protecting WireGuard against Curve25519/X25519 breaks).
  - Default `true` for freshly initialized clusters (`init_cluster`), `false` on upgraded existing clusters until operator flips it once all nodes run Release N.
- **Nix Binary Cache Hardening (Ed25519 mitigation):**
  - Verify uploaded NAR SHA-256 against `.narinfo` `FileHash`/`NarHash`/`NarSize` before Ed25519 signing; actually verify existing signature rather than checking prefix `"alakir-1:"`; support configurable signing key name for rotation (`alakir-2`).

## Verification
- Unit/E2E tests for P-384 cert issuance, TLS 1.3 + `X25519MLKEM768` handshake, mTLS `NodeId` spoofing rejection, WireGuard PSK config, Nix cache hash-mismatch rejection, and `wire_compat` backward-compatibility tests.
