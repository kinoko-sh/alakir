# Slice 12 — Hardening, Fuzzing, Real Pulley DST & Hardware SMP Chaos

Before building Mini-Neon Postgres and user-defined workloads on top of AlakirOS, Slice 12 hardens the OS storage, Raft, network/TLS, RNG, and SMP layers and introduces a 3-layer verification pyramid covering parsers/crypto/rings, real `.cwasm` Pulley deterministic simulation, and Apple Silicon HVF / QEMU MTTCG hardware SMP chaos.

## Slice 12a — Hardening Fixes (`mcoll/os-12a-hardening-fixes`)

Audit-driven fixes across `core-raft`, `alakir-os-abi`, `alakir-wasm-sys`, `alakir-netd`, `alakir-tlsd`, and `alakir-kernel`:

1. **Unbounded Raft WAL via A/B Snapshots & 60-Slot Ring Buffer (`os/actors/core-raft`)**:
   - Raw 256 KiB partition (`64 × 4 KiB` blocks) upgraded to:
     - LBA `0..2`: ping-pong A/B `HardState` (`ALKRRF01` + CRC32C)
     - LBA `2..4`: ping-pong A/B `Snapshot<Vec<u8>>` (`ALKRSN01` + CRC32C) carrying compact `ClusterState` (`ALKRCS01`: KV, Leases, `next_fence_token`, `lease_generations`)
     - LBA `4..64`: 60-slot ring WAL (`WAL_SLOTS = 60`), auto-compacted every 24 applied entries via `RaftEvent::CompactLog`, plus `InstallSnapshot` RPC (`MSG_SNAPSHOT_REQ`/`RESP`) for lagging followers.
   - Ring wraparound guard prevents overwriting any slot whose prior entry is not yet durably covered by a flushed snapshot (`durable_snapshot_index`).
   - Divergent uncommitted tail entries discarded by `InstallSnapshot` are zeroed high-to-low BEFORE writing the new snapshot superblock.
2. **Automatic Recovery Retry on `Tick`**:
   - After any transient block error (`fail_all_pending`), `CoreRaftActor` automatically restarts cold WAL recovery on `Tick` (after 50 ms backoff) instead of staying permanently `Uninitialized` without HTTP traffic.
3. **Per-Request Timeouts Without Nuking Raft**:
   - `CoreRaftActor` expires individual stalled proposals, reads, queued HTTP requests, and S3 egress requests (`504 raft timeout` after 2.5 s using local monotonic uptime, immune to logical clock-floor jumps).
   - `alakir-wasm-sys` expires individual `CoreRaft` requests at 4 s and drops late replies cleanly rather than resetting the `CoreRaft` Wasm store.
4. **Fsync-Before-Recover & Orphaned Tail Scrubbing**:
   - `start_boot_recovery` issues a barrier `BlockFlush` (`IoOp::FlushBeforeRecover`) before reading HardState/Snapshot/WAL.
   - Recovery scans all 60 WAL ring slots, selects the maximal contiguous valid prefix from `snapshot_index + 1`, and zeroes + flushes any valid orphaned entries with `index > recovered_last_index` before entering `BootPhase::Running`.
5. **Dynamic Logical Lease Clock Floor**:
   - `advance_clock_floor` updates `clock_offset_ms` dynamically on every applied timestamped command, applied snapshot, and cold reboot so lease expiration/fencing never regresses across leader failovers or reboots.
6. **Transactional `CmdBatchWriter` & Reply Queue**:
   - `CmdBatchWriter::push_with` leaves prior commands intact if a single command does not fit, and `CoreRaftActor` buffers replies in `pending_replies` so `OUT_BUF` overflow can never trigger a `BadCmd` actor reset.
7. **`netd` / `tlsd` / `virtio-rng` Hardening**:
   - `netd`: `PEER_IDLE_TIMEOUT_MS = 10_000` on `:9000` peer sockets, `MAX_PEER_IN_CONNS = 4`, `16 KiB` `tls_tx`, and per-socket `tx_stash` partial-write draining instead of aborting peer TCP on short `send_slice`.
   - `tlsd`: `MAX_PLAIN_BUF = 16 KiB`, `MAX_TLS_SESSIONS = 16`, and strict RFC 9112 S3 `parse_http_response` moved into `alakir-os-abi` (skips `1xx`, rejects `Transfer-Encoding`, duplicate `Content-Length`, `> 512 B`, and EOF short bodies).
   - `alakir-kernel/src/rng.rs`: 500 ms `timer::uptime_ms()` deadline + `reset_and_reinit()` on timeout (fail-closed if reset fails) instead of a fixed spin count that could desync VirtIO ring indices.

## Slice 12b — Layer 1 Host PBTs/Fuzzers & Layer 2 Real Pulley DST (`mcoll/os-12b-host-fuzz-dst`)

- **Layer 1 (Host PBTs & Fuzzers):**
  - `alakir-os-abi`: 10,000-case seeded fuzzing of wire decoders & strict S3 response parser, transactional `CmdBatchWriter` test, and 200-round 512 B sector-granular torn writes on A/B `ReleaseSuperblock`.
  - `alakir-tls-crypto`: 500-case seeded ChaCha20-Poly1305 AEAD tamper rejection (tag/ciphertext/AAD single-bit flips), 50 corrupt TLS record injections, and 7-byte fragmented TLS 1.3 mTLS handshake + 2 KiB payload roundtrip.
  - `alakir-ring`: Native Apple Silicon 2-thread weak-memory SPSC stress test (`200,000` tagged messages checking strict FIFO & zero torn payloads) + 10,000 fuzzed adversarial peer index mutations.
  - `core-raft`: 200-image seeded WAL recovery fuzzer injecting 512 B sector tears and log gaps, asserting zero panics and zero unscrubbed orphan entries.
- **Layer 2 (`os/tools/os-dst` — Real Pulley64 `.cwasm` 3-Node DST):**
  - Loads the exact precompiled `core_raft.cwasm` and `counter_actor*.cwasm` (v1/v2/v3-broken) in the exact `alakir-wasm-sys` Pulley64 `wasmtime` config (fuel, 64 KiB stack, 2 MiB memory, zero host imports).
  - Simulates write-back disk caches, 512 B sector-granular torn writes on power loss, transient read/write/flush errors, network latency/reordering/drops/duplicates/partitions/heals, per-node clock skew, and S3 egress faults across swarm fault profiles (`ALAKIR_DST_SEED=<N>` replayable).
  - Enforces Election Safety, term monotonicity, CAS-KV linearizability (treating `503`/`504` as ambiguous), Chubby strictly monotonic fencing & mutual exclusion, hot-upgrade v1↔v2 & v3 rollback safety, post-heal liveness/catch-up, and mandatory coverage counters (elections, snapshots, `InstallSnapshot` RPCs, power losses with unflushed dirty blocks, 512 B torn sectors, transient disk errors, partition heals, leases, hot-upgrades).

## Slice 12c — Layer 3 Hardware SMP Stress & Chaos (`mcoll/os-12c-hvf-smp-chaos`)

- **`os/scripts/stress-smp.sh`** runs automatically on **real Apple Silicon HVF (`-accel hvf -cpu host -smp 4`)** with `cache=none` (and supports `ALAKIR_ACCEL=tcg` for QEMU MTTCG CI):
  - **Phase 1:** 4-core SMP boot, live `:8080` HTTP & `:8443` TLS fuzzing (27 malformed/garbage payloads), 8-thread concurrent SMP storm driving 76+ Raft KV writes (forcing WAL compaction `snap >= 48`), Wasm `OutOfFuel`/trap aborts, mTLS admin status, clean SMP shutdown, and cold reboot persistence check.
  - **Phase 2:** 3-node SMP cluster (`cache=none`), `:9000` peer slowloris/garbage flood (`6 > MAX_PEER_IN_CONNS`), and a 3-round `SIGKILL` Leader chaos loop verifying zero lost acknowledged writes, strictly monotonic Chubby fencing tokens, live snapshot compaction, and follower rejoin catch-up.
- **Real Hardware SMP Bug Caught & Fixed (`os/crates/alakir-kernel/src/proc.rs`):**
  - Under real 4-core Apple Silicon HVF, `run_system()` previously cleared `SHUTDOWN_FLAG = false` before secondary CPUs sleeping in `wfi` inside `run_cpu_loop()` woke up, causing a secondary to observe `s.shutdown == true && SHUTDOWN_FLAG == false` and re-enter `wfi` indefinitely (failing `shutdown_secondaries()`). Fixed by breaking `run_cpu_loop()` on `s.shutdown || SHUTDOWN_FLAG || FINAL_HALT` and keeping `SHUTDOWN_FLAG` set until a new `run_system()` / `run_single_elf()` begins.

## Verification Commands

```bash
# Layer 1: Host PBTs & fuzzers
cd os && cargo test --offline --release --target aarch64-apple-darwin -p alakir-heap -p alakir-os-abi -p alakir-ring -p alakir-tls-crypto
cd os/actors/core-raft && cargo test --offline --release --target aarch64-apple-darwin

# Layer 2: Real Pulley .cwasm 3-node DST (default 30 seeds; set ALAKIR_DST_SEEDS=200 or ALAKIR_DST_SEED=<N>)
cd os/tools/os-dst && cargo test --offline --release --target aarch64-apple-darwin -- --nocapture

# Layer 3: Hardware HVF / MTTCG SMP stress, live fuzzing & 3-node SIGKILL chaos
cd os && ./scripts/stress-smp.sh
cd os && ALAKIR_ACCEL=tcg ./scripts/stress-smp.sh
```
