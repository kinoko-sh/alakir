# Slice 10 — HTTP Request Bodies, Outbound TLS 1.3 + AWS SigV4 S3 Egress, and Slice 09 Dual-Review Hardening

## Goal

1. Enable bounded HTTP/1.1 request bodies (`POST`/`PUT`, up to 512 B) on both public `:8080` and authenticated mTLS `:8443`, sharing a single strict RFC 9112 parser in `alakir-os-abi`.
2. Enable capability-gated outbound TLS 1.3 HTTPS + real **AWS Signature Version 4 (`AWS4-HMAC-SHA256`)** S3 egress from Ring-3 Wasm actors without ever exposing S3 secret keys, raw IPs, or arbitrary egress sockets to Wasm guests (SSRF-free by construction).
3. Fold in the dual-review (Neon + Fable) Slice 09 hardening fixes across `alakir-tls-crypto`, `alakir-tlsd`, `alakir-netd`, `alakir-wasm-sys`, `core-raft`, and `gen-pki`.

## Egress Architecture (Zero-SSRF, Zero-Secret Wasm Boundary)

```text
EL0 core-raft (Wasm actor, zero ambient I/O, zero IPs, zero S3 credentials)
  └─ ActorCmd::EgressHttp { io_id, target_id: EGRESS_TARGET_S3, method, path, body }
       │
       ▼
EL0 wasm-sys (enforces per-actor egress capability table: CoreRaft=S3, Counter=DENIED)
  └─ SHM_TLS_WASM CQ (status=TLS_WASM_CQE_EGRESS)
       │
       ▼
EL0 tlsd (owns S3 endpoint configured via :8443 mTLS + S3 SigV4 access/secret keys;
          computes AWS4-HMAC-SHA256, initiates TLS 1.3 verifying `s3.alakir.internal` against Cluster CA)
  └─ SHM_NET_TLS (TLS_NET_OPEN_CLIENT_EGRESS handshake + ciphertext stream)
       │
       ▼
EL0 netd (tcp-socket-count-32; opens outbound TCP socket to configured IP:port, pumps opaque ciphertext)
       │
       ▼
External S3 / HTTPS Object Store
```

## Slice 09 Dual-Review Hardening Included

- **Split-brain defense on `core-raft` reset (Neon C3 / Fable C1):** `wasm-sys` caches `ClusterCfg` and replays it immediately after `core_raft.reinstantiate()`; `core-raft` refuses to recover without `ClusterCfg`; `consecutive_blk_steps` resets once a Raft block wave drains.
- **`rustls 0.23` `EncodeTlsData` safety (Fable M3) + TLS 1.3 `close_notify` (Neon H3):** `tlsd` verifies `tx_cipher.len() + scratch.len() <= MAX_CIPHER_BUF` (20 KiB) *before* calling `process_tls_records` so outgoing records are never lost; queues `close_notify` before `TLS_NET_CLOSE`; handles `ConnectionState::PeerClosed` explicitly; `netd` never aborts active `:8443` Admin sessions on client half-close (`CloseWait`).
- **Control-plane RFC 9112 + CSRF hardening (Neon H1 / Fable M5):** `tlsd` uses the shared `alakir_os_abi::parse_http_request_head` and rejects cross-site `Origin` / `Sec-Fetch-Site` headers (`403`) on `:8443`.
- **DoS & session-lifecycle hardening (Neon H2/H4/H5, Fable H2/M6/M7/M8):** `netd` retries deferred `TLS_NET_CLOSED` before accepting new data; `tlsd` evicts stale `ClientPeer` slots on reconnect, enforces a 5 s handshake timeout on unauthenticated sessions (defeating `:9000` slowloris), retries deferred `ClusterCfg` pushes, and fails loudly on `RingErr::CorruptPeer`. `core-raft` sets `max_entries_per_append = 1` (guaranteed `<= 960 B` frame) and binds `VoteReq.candidate_id` / `AppendReq.leader_id` to the mTLS-verified `from` `NodeId`. `wasm-sys` fails loudly on superblock write timeout.
- **Cryptographic hygiene (Neon M1/M6/L2):** Enabled `"zeroize"` on `x25519-dalek` and `ed25519-dalek`, zeroized SigV4 signing keys and RNG seed temporaries, guarded `chacha20_xor` against 32-bit counter wrap, bumped `tlsd` heap to 4 MiB, removed shared `localhost`/`127.0.0.1` SANs from node certs, and restricted EKU (`ClientAuth`-only for `admin`, `ServerAuth`-only for `s3`).
- **Hardware entropy & trusted boot identity (Slice 10b — Neon C1/C2, Fable C2/C3/H1):**
  - EL1 probes modern `virtio-rng-pci` (`0x1044`) via PCIe ECAM, fails closed if absent, and serves `SYS_GETRANDOM` (`18`, validated against writable EL0 Normal RAM via `translate_user_ram_writable`, scrubbing EL1 DMA/stack buffers immediately). `tlsd` seeds its ChaCha20 CSPRNG with 64 bytes of true host hardware randomness (never static keys or boot uptime) and `netd` seeds `xarxa`'s TCP ISN from `SYS_GETRANDOM`.
  - EL1 reads the PCI NIC hardware MAC directly before starting EL0 and delivers authoritative `(node_id, cluster_size)` to `supervisor` → `tlsd` via `arg0`; `tlsd` completely ignores `ClusterCfg` from untrusted `netd`.

## Verification

- **Host unit tests (`21/21` passed):** Including independently verified AWS SigV4 `AWS4-HMAC-SHA256` & Howard Hinnant UTC calendar tests in `alakir-tls-crypto::sigv4` and HTTP body + egress wire tests in `alakir-os-abi`.
- **Single-node 2-boot QEMU (`os/scripts/test-qemu.sh`):**
  - Verifies `/bad-egress` from `counter-actor` is rejected (`500 bad actor cmd`).
  - Verifies `:8443` rejects cross-role `node2.pem` SAN, cross-site `Origin` (`403`), and `Transfer-Encoding` (`400`).
  - Verifies `:8080` JSON request body (`POST /raft/kv/doc?cas=0`) persists across cold reboot and oversize 600 B body returns `413`.
  - Verifies unconfigured S3 fails closed (`502`), authenticated `:8443` `POST /admin/egress/s3` configures the host mock S3 server, real TLS 1.3 + AWS SigV4 `PUT` and `GET` roundtrip (`2/2` SigV4 verified), and a rogue-CA S3 server is rejected (`502`, `0` requests reached).
- **3-node QEMU cluster (`os/scripts/test-qemu-cluster.sh`):** Passed end-to-end with 3-node mTLS quorum, replication, `SIGKILL` failover, and old-leader catch-up.
