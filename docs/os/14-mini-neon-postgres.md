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
psql / PG v3 client (:5432)      mTLS Admin (:8443 /admin/pg/*)
          │                                   │
          ▼                                   ▼
┌──────────────────┐                ┌──────────────────┐
│ EL0 alakir-netd  │                │ EL0 alakir-tlsd  │
│ (PG_REQ_ID_BIT)  │                │ (mTLS SAN=admin) │
└────────┬─────────┘                └────────┬─────────┘
         │ SHM_NET_WASM                      │ SHM_TLS_WASM
         ▼                                   ▼
     ┌───────────────────────────────────────────┐
     │            EL0 alakir-wasm-sys            │  ActorId::MiniNeon (Pulley64, 2 MiB, 4M fuel)
     │            LBAs 72..136 (#blk)            │  EGRESS_TARGET_S3 -> SHM_TLS_WASM -> tlsd
     └──────────────┬───────────────┬────────────┘
                    │               │
      VirtIO-Blk    ▼               ▼    TLS 1.3 + AWS SigV4 (S3 DeltaLayers)
            ┌────────┐           ┌────────┐
            │  blkd  │           │  tlsd  │  -> S3 object storage
            └────────┘           └────────┘
```

### Trust & Isolation Boundaries
- **Zero SQL or storage logic in EL1 or `netd`:** `netd` performs only bounded PG v3 frame delimiting (`PG_BUF_LEN = 1024`, `MAX_PG_BRANCH_LEN = 32`, `MAX_PG_QUERY_LEN = 512`, `is_valid_app_name` branch check, unconditional startup/message slowloris deadlines, extended-query `Parse..Sync` error framing, and `08006` FATAL connection-close on ambiguous query timeouts) and forwards raw `PgQuery` frames to `wasm-sys` tagged with `PG_REQ_ID_BIT = 1 << 62`.
- **Authenticated control plane & strict compute fencing:** Public `:8080 /pg/*` is structurally rejected (`403`) in `wasm-sys`. Privileged control statements (`FENCE`, `BRANCH`, `FLUSH S3`, `EVICT CACHE`) and `/admin/pg/status` are accepted **exclusively** over mTLS `:8443 /admin/pg/*` (`SHM_TLS_WASM`); untrusted `:5432` clients attempting control statements receive SQLSTATE `42501`. Once fenced (`active_fence > 1`), writes MUST explicitly supply `WITH FENCE <token>` (`>= active_fence`) or fail with `40001`.
- **Crash safety, WAL wraparound & S3 integrity:** Cold recovery issues a barrier `BlockFlush` before reading A/B meta/WAL and fails closed (`57P03`) on any disk read error or WAL gap. WAL ring occupancy rejects writes (`53100`) before overwriting any unflushed slot; statements are pre-size-checked (`<= 6` deltas) before mutating `SafekeeperGroup` and rolled back (or re-recovered on flush error) on I/O failure. `meta_seq` advances only after `BlockFlushDone { ok: true }` with atomic rollback of `BRANCH`/`FLUSH S3` on error. `FLUSH S3` chunks large ephemeral layers into `<= 512 B` CRC32C-protected `NEONDL01` objects validated against `DeltaLayerMeta`, compacts `SafekeeperGroup`, and bounds `layer_cache` (`<= 16`).
- **Per-actor LBA & capability confinement:** `wasm-sys` confines `ActorId::MiniNeon` strictly to actor-relative LBAs `0..64` (mapped to `blkd` LBAs `72..136`), grants `EGRESS_TARGET_S3`, forbids `SendPeer`, runs an egress watchdog (`4.5s`) + `Tick` delivery, and isolates per-request timeouts (`504` / PG `08006`) without resetting the stateful `MiniNeon` `Store`.
- **Zero S3 secrets in Wasm:** S3 endpoint configuration, Cluster CA verification (`s3.alakir.internal`), and AWS SigV4 signing stay strictly inside Ring-3 `alakir-tlsd`.

## Verification

- **Host Unit Tests:** `os/actors/mini-neon` (4 tests covering SQL/fencing/branching/S3/reboot, `:5432` `42501` privilege rejection, omitted fence `40001`, WAL ring full `53100`, oversize UPDATE without bricking, chunked multi-layer S3 flush > 512 B, S3 CRC tamper rejection, recovery read-error fail-closed `57P03`, and quoted SQL keywords) + `alakir-os-abi` (`pg_wire_and_input_roundtrip`).
- **2-Boot QEMU E2E (`os/scripts/test-qemu.sh` Section 15 + Boot #2):**
  - Public `:8080 /pg/*` rejected with `403`; untrusted `:5432` control commands rejected with `42501`; Extended Query `Parse`/`Sync` error framing verified.
  - Native `:5432` `PgClient` (`SSLRequest` -> `StartupMessage` -> `CREATE TABLE`, `INSERT`, `SELECT`).
  - mTLS `:8443 /admin/pg/sql` `FENCE 5` rejects both `WITH FENCE 4` and omitted-fence writes on `:5432` with PG SQLSTATE `40001`.
  - mTLS `BRANCH dev` + second `:5432` connection with `database=dev` (`WITH FENCE 5 UPDATE`/`INSERT`), verifying `main` is unaffected and `SELECT ... AT LSN 2` time-travels cleanly.
  - mTLS `FLUSH S3` + `EVICT CACHE` + cold `:5432 SELECT` verified against real TLS 1.3 AWS SigV4 S3 server (`mTLS GET /admin/pg/status` confirms `s3_puts=1, s3_gets=1`).
  - Cold QEMU reboot (Boot #2) verifies BOTH `main` (cold S3 `DeltaLayer` hydration) and `dev` (raw VirtIO-Blk WAL replay) survive intact.
- **3-Node Cluster & Apple Silicon HVF Stress:** `test-qemu-cluster.sh` + `stress-smp.sh` pass with zero regressions.
