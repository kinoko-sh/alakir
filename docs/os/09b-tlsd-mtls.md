# Slice 09c — Isolated Ring-3 `alakir-tlsd` (`rustls` TLS 1.3 mTLS)

## Goal

Terminate all cluster peer-to-peer (`:9000` Raft mesh) and control-plane admin (`:8443` live Erlang hot upgrades) TLS 1.3 mTLS inside a dedicated, hardware MMU-isolated EL0 process (`alakir-tlsd`) so private keys never enter EL1, `netd`, `blkd`, or `wasm-sys`, and untrusted HTTP (`:8080`) structurally cannot reach admin upgrades or forge Raft peer messages.

## Architecture & Structural Trust Boundaries

```text
Untrusted TCP/IP (:8080, :8443, :9000)
   │
   ▼
EL0 netd (ONLY virtio-net-pci BAR + SHM_NET_WASM + SHM_NET_TLS; ZERO #blk, ZERO keys, ZERO SHM_TLS_WASM)
   ├── SHM_NET_WASM (untrusted HTTP :8080 only) ──────────────────────┐
   └── SHM_NET_TLS (opaque TLS ciphertext :8443 & :9000)              │
          │                                                           │
          ▼                                                           ▼
EL0 tlsd (ONLY rustls 0.23 + Ed25519 keys + CA;                EL0 wasm-sys (Pulley Wasmtime)
          ZERO MMIO, ZERO DMA, ZERO #blk, ZERO Wasm)              ├── SHM_NET_WASM -> public HTTP only
          │  SHM_TLS_WASM (mTLS-authenticated plaintext ONLY)     │    (rejects ClusterCfg, PeerMsg, /admin/*)
          └──────────────────────────────────────────────────────►└── SHM_TLS_WASM -> CoreRaft peers + prod /admin/upgrade/*
```

## Key Design Decisions

1. **100% Pure-Rust `no_std` + `alloc` Crypto Provider (`alakir-tls-crypto`):** Implements `rustls::crypto::CryptoProvider` for `aarch64-unknown-none` with a minimal, modern TLS 1.3-only surface: `TLS13_CHACHA20_POLY1305_SHA256` (RFC 8439 verified), `X25519` key exchange, `Ed25519` X.509 signatures (`rustls-webpki`), SHA-256 / HMAC / HKDF, and a fast-key-erasure ChaCha20 CSPRNG.
2. **Strict Role-Bound SAN Enforcement:**
   - `:9000` Raft peer mesh (`ServerPeer` / `ClientPeer`) requires a cluster-CA-signed certificate matching `node-{1,2,3}.alakir.internal` (excluding self). The authenticated peer `node_id` is derived strictly from the verified X.509 SAN—never from wire payload headers.
   - `:8443` Admin control plane (`ServerAdmin`) requires a cluster-CA-signed certificate matching `admin.alakir.internal`. Production `POST /admin/upgrade/{v1,v2}` and `GET /admin/status` are now enabled outside `test-hooks` because authentication is cryptographically enforced by `tlsd` and structurally isolated by `SHM_TLS_WASM`.
3. **Hardware-Enforced Channel Separation:** `supervisor` grants `SHM_TLS_WASM` only to `tlsd` and `wasm-sys`. `netd` has zero capability to map `SHM_TLS_WASM`, and `wasm-sys` structurally refuses `ClusterCfg`, `PeerMsg`, and `/admin/upgrade/*` on `SHM_NET_WASM`.
4. **Zero-Drop Ciphertext Handling & Backpressure:** `netd` checks `tls_sq.used_slots()` before draining `xarxa` RX buffers (preserving TCP flow control) and aborts cleanly rather than silently dropping ciphertext if a peer stalls its TCP TX window.

## Verification

- **Host Unit Tests (`alakir-tls-crypto`):** Official RFC 8439 §2.8.2 ChaCha20-Poly1305 AEAD vector + full `UnbufferedClientConnection` ↔ `UnbufferedServerConnection` TLS 1.3 mTLS handshake and SAN verification.
- **Single-Node QEMU (`os/scripts/test-qemu.sh`):**
  - Verifies `tlsd` capability self-checks (zero MMIO across all 32 slots, zero DMA, zero `#blk`, empty slots `4..32`) and `supervisor` unbadged `#tls` rejection.
  - Verifies plain HTTP `:8080` `POST /admin/upgrade/v2` is rejected (`405`), `:8443` without client cert is rejected, and `:8443` with a rogue-CA cert is rejected.
  - Verifies `:8443` with `admin.pem` performs live `v1 -> v2` Erlang upgrade and `v3` automatic rollback across cold QEMU reboot.
- **3-Node QEMU Cluster (`os/scripts/test-qemu-cluster.sh`):** Verifies 3-node Raft leader election, KV + Chubby lease replication, `SIGKILL` leader failover (`term=1 -> term=2`), and old-leader log catch-up running 100% encrypted and mutually authenticated over `:9000` TLS 1.3 mTLS.
