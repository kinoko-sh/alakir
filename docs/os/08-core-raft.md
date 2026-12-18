# Slice 08 — Resident `core-raft` Wasm Actor (`alakir-core::raft` + Chubby Leases on Raw Block WAL)

## Goal

Run Alakir's real, unmodified sans-IO consensus engine (`alakir_core::raft::RaftNode` + `alakir_core::state::ClusterState`) inside Ring-3 WebAssembly (`os/actors/core-raft`), persisted directly to raw 4 KiB VirtIO-Blk WAL blocks via `blkd` with zero Linux, zero filesystem, and zero host imports.

## Architecture

```text
[EL0 netd] ── SHM_NET_WASM ──► [EL0 wasm-sys (multi-actor host)]
                                  ├── ActorId::Counter  (LBAs 0..4, 256 KiB StoreLimits)
                                  ├── Host Superblocks  (LBAs 4..6, ALKRAB01)
                                  └── ActorId::CoreRaft (LBAs 8..72, 2 MiB StoreLimits)
                                        ├── alakir_core::raft::RaftNode<Command, ()>
                                        ├── alakir_core::state::ClusterState (CAS-KV + Chubby leases)
                                        └── Raw 4 KiB WAL:
                                              • Actor LBAs 0..2: Ping-pong A/B HardState (ALKRRF01 + CRC32C)
                                              • Actor LBAs 2..64: Append-only LogEntry blocks (ALKRLE01 + CRC32C)
```

## Durability & Isolation Invariants

1. **Zero un-flushed acknowledgements (Raft §5):** `CoreRaftActor` buffers `RaftEffect::ApplyEntries` and HTTP proposal replies until every `PersistEffect` (`HardState` A/B superblock + `Entries` + `TruncateEntriesFrom`) has been written AND `BlockFlushDone { ok: true }` returns from `blkd`.
2. **Linearizable reads (Ongaro §8):** `GET /raft/status`, `GET /raft/kv/<k>`, and `GET /raft/lease/<n>` go through `RaftEvent::ReadIndex` and only serve once `last_applied >= read_index` and zero un-flushed WAL writes are pending.
3. **Cross-actor isolation:** `alakir-wasm-sys` enforces per-actor `StoreLimits`, fuel budgets, LBA sub-ranges (`Counter` = `0..4`, `CoreRaft` = `8..72`), and per-actor `active_reqs` ownership (`Counter` cannot forge replies to `CoreRaft` requests or touch Raft WAL LBAs, and a `Counter` trap/reset leaves `CoreRaft` untouched).
4. **Deterministic host-fed clock:** Wasm actors still have zero ambient imports (`Instance::new(..., &[])`); `wasm-sys` passes `ActorInput::Tick { now_ms }` before `/raft/*` requests and every 100 ms to drive Raft elections and Chubby lease TTL expiration.

## Verification (`os/scripts/test-qemu.sh`)

- **Host tests (`os/actors/core-raft`):** A/B `HardState` torn-write recovery + `LogEntry` CRC32C tamper rejection across `Noop`, `KvCas`, `AcquireLease`, and `ReleaseLease`.
- **QEMU Boot 1:** 1-node Leader election (`term=1`), `KvCas` create/conflict/update, linearizable `GET /raft/kv/cluster`, Chubby `AcquireLease` (`fence=1`, `gen=10`) → conflict → `ReleaseLease` → stale generation (`gen=9` → `409 stale hwm=10`) → `AcquireLease` (`gen=11`, `fence=2`).
- **QEMU Boot 2 (cold reboot against same raw disk):** Recovers `HardState` + WAL entries, elects `term=2`, replays `ClusterState` (`kv=1`, `leases=1`), verifies KV `v2`, lease `node-2`/`fence=2`, persisted `hwm=11`, and monotonic post-reboot `fence=3`.
