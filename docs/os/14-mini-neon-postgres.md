# AlakirOS Slice 14: Mini-Neon Separated Storage & Native PostgreSQL v3 Wire Protocol (`:5432`)

## Goal

Run **Mini-Neon** (separated compute/WAL/storage Postgres built on unmodified `alakir_core::safekeeper::SafekeeperGroup` + `alakir_core::pageserver::PageServerCore`) inside Ring-3 WebAssembly (`os/actors/mini-neon`) with:

- **Native PostgreSQL v3 wire protocol on TCP `:5432`** (`SSLRequest` → `'N'`, `StartupMessage(database=<branch>)`, `AuthenticationOk`, `ParameterStatus`, `ReadyForQuery('I')`, persistent multi-query Simple Query `'Q'`, `RowDescription`, `DataRow`, `CommandComplete`, `ErrorResponse`, `Terminate`).
- **Raw 4 KiB VirtIO-Blk WAL & A/B CRC32C Meta Superblocks** (`LBAs 72..136`, strictly isolated from `counter-actor` `0..4`, release superblocks `4..6`, and `core-raft` `8..72`).
- **Chubby Monotonic Compute Fencing** (`FENCE <n>`, rejecting stale zombie writes with PostgreSQL SQLSTATE `40001`).
- **O(1) Copy-on-Write Timeline Branching** (`BRANCH <name> [AT LSN <n>]`) and **Time-Travel `GetPage@LSN`** (`SELECT ... AT LSN <n>`).
- **Real TLS 1.3 + AWS SigV4 S3 Separated Storage** (`FLUSH S3` uploads immutable `DeltaLayer`s via `tlsd` `EGRESS_TARGET_S3`; `EVICT CACHE` + cold `SELECT` hydrates them transparently via SigV4 `GET`).

## Architecture

```
psql / PG v3 client (:5432)      HTTP client (:8080 /pg/*)
          │                                 │
          └──────────────┬──────────────────┘
                         ▼
               ┌──────────────────┐
               │ EL0 alakir-netd  │  PG v3 wire framer (:5432, zero SQL parsing)
               │ (PG_REQ_ID_BIT)  │  encodes `TAG_IN_PG_QUERY` onto SHM_NET_WASM
               └────────┬─────────┘
                        ▼
             ┌──────────────────────┐
             │  EL0 alakir-wasm-sys │  ActorId::MiniNeon (Pulley64, 2 MiB, 4M fuel)
             │  LBAs 72..136 (#blk) │  EGRESS_TARGET_S3 -> SHM_TLS_WASM -> tlsd
             └───────┬──────┬───────┘
                     │      │
       VirtIO-Blk    ▼      ▼    TLS 1.3 + AWS SigV4 (S3 DeltaLayers)
             ┌────────┐  ┌────────┐
             │  blkd  │  │  tlsd  │  -> S3 object storage
             └────────┘  └────────┘
```

### Trust & Isolation Boundaries
- **Zero SQL or storage logic in EL1 or `netd`:** `netd` performs only bounded PG v3 frame delimiting (`PG_BUF_LEN = 1024`, `MAX_PG_BRANCH_LEN = 32`, `MAX_PG_QUERY_LEN = 512`, `is_valid_app_name` branch check) and forwards raw `PgQuery` frames to `wasm-sys` tagged with `PG_REQ_ID_BIT = 1 << 62`.
- **Per-actor LBA & capability confinement:** `wasm-sys` confines `ActorId::MiniNeon` strictly to actor-relative LBAs `0..64` (mapped to `blkd` LBAs `72..136`), grants `EGRESS_TARGET_S3`, forbids `SendPeer`, and isolates per-request timeouts (`504` / PG `58000`) without resetting the stateful `MiniNeon` `Store`.
- **Zero S3 secrets in Wasm:** S3 endpoint configuration, Cluster CA verification (`s3.alakir.internal`), and AWS SigV4 signing stay strictly inside Ring-3 `alakir-tlsd`.

## Verification

- **Host Unit Test:** `os/actors/mini-neon` (`e2e_sql_fencing_branching_s3_and_reboot`) + `alakir-os-abi` (`pg_wire_and_input_roundtrip`).
- **2-Boot QEMU E2E (`os/scripts/test-qemu.sh` Section 15 + Boot #2):**
  - Native `:5432` `PgClient` (`SSLRequest` -> `StartupMessage` -> `CREATE TABLE`, `INSERT`, `SELECT`).
  - Stale zombie write (`WITH FENCE 4` after `FENCE 5`) rejected with PG SQLSTATE `40001`.
  - `BRANCH dev` + second `:5432` connection with `database=dev` (`UPDATE`/`INSERT`), verifying `main` is unaffected and `SELECT ... AT LSN 2` time-travels cleanly.
  - `FLUSH S3` + `EVICT CACHE` + cold `SELECT` verified against real TLS 1.3 AWS SigV4 S3 server (`HTTP GET /pg/status` confirms `s3_puts=1, s3_gets=1`).
  - Cold QEMU reboot (Boot #2) verifies BOTH `main` (cold S3 `DeltaLayer` hydration) and `dev` (raw VirtIO-Blk WAL replay) survive intact.
- **3-Node Cluster & Apple Silicon HVF Stress:** `test-qemu-cluster.sh` + `stress-smp.sh` pass with zero regressions.
