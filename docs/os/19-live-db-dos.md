# Slice 19 — Live `caps.db` & Live `caps.dos` (Per-App Mini-Neon Timelines + Strongly Consistent Durable Objects)

## Goal

Wire the remaining two core application capabilities from `ALKRAP01` (`schema = 2`) into live Ring-3 execution across SMP workers while preserving zero Wasm host imports, single-chokepoint `CapGate` authorization, and cold-reboot durability:

1. **Live `caps.db` (`AuthorizedCapKind::QueryDb`)**: Route authorized user SQL queries over per-worker `SHM_SYS_WORKER{0,1}` (`NetWasmChannel`) to `wasm-sys` → `mini-neon`, executing against isolated per-app timelines (`u/<app>/<db>/<branch>`) with OS-enforced `row_scope`, `max_rows`, and JSON result replies (`ActorInput::UserCapDone`).
2. **Live `caps.dos` (`AuthorizedCapKind::CallDo`)**: Execute intra-app Durable Object RPCs in the target DO's isolated Wasmtime `Store` (`ActorInput::DoCall` → `ActorCmd::ReplyDo`), backed by strongly consistent atomic-CAS durable state persisted in `mini-neon`'s hidden `_do` timeline (`_do_state` table) across both SMP workers and cold reboots.

## Architecture & Isolation Boundaries

```text
  wasm-worker-{0,1} (EL0)                         wasm-sys (EL0)
  ───────────────────────                         ──────────────
  Worker/DO Wasm Store
     │ ActorCmd::UserCap
     ▼
  CapGate::authorize() ──► AuthorizedCap (affine proof token)
     ├─ QueryDb ──────────► SHM_SYS_WORKER{0,1} ──► mini-neon Wasm Actor
     │                      WorkerSysReq::QueryDb   timeline: u/<app>/<db>/<branch>
     │                                              enforces row_scope & max_rows
     │                                              replies JSON via UserCapDone
     └─ CallDo
         ├─ 1. WorkerSysReq::DoGet(app:obj:key) ──► mini-neon `_do` timeline (`_do_state`)
         ├─ 2. Check `allow_create` (fail-closed `NotFound` if absent & !allow_create)
         ├─ 3. Step target DO's isolated `Store` (`ActorInput::DoCall`)
         │      • DO sub-caps run through `CapGate` with `instance_key = Some(key)` (`$self`)
         │      • `DO_MODE_RO` forbids `save_state = true` (`CapDenied` + DO Store reset)
         │      • DO trap resets ONLY the DO's `Store` (caller Worker `Store` untouched)
         └─ 4. If `save_state`: WorkerSysReq::DoPut(app:obj:key, expected_ver, bytes)
                                ──► atomic CAS (`409` on stale version) + WAL commit
```

## Key Invariants

- **Strict Cross-App & System Timeline Isolation**:
  - User app DB queries execute exclusively on `u/<app>/<db>/<branch>` timelines validated by `is_valid_user_db_timeline`.
  - Durable Object persisted state lives in `mini-neon`'s hidden `_do` timeline (`_do_state` table, Base64-encoded payloads keyed by `<app>:<object>:<key>`, validated by `is_valid_do_full_key`).
  - Public `:5432` Postgres (`main`/`dev`) and user `caps.db` timelines never collide, and `:5432` `\l` / `SELECT` cannot read `u/...` or `_do` timelines.
- **SQL & `row_scope` Enforcement**:
  - Upgraded `mini-neon` SQL parser supports `CREATE TABLE [IF NOT EXISTS]`, `INSERT INTO tbl [(cols)] VALUES (...)`, `SELECT (* | cols) FROM tbl [AT LSN n] [WHERE c1=v1 [AND ...]] [ORDER BY col [ASC|DESC]] [LIMIT n]`, multi-`SET` `UPDATE`, and multi-`WHERE` `DELETE`.
  - When `CapGate` resolves a `row_scope` (`$self` for DOs, `$auth.sub` for workers), `mini-neon` enforces it directly at execution time: `SELECT`/`UPDATE`/`DELETE` filter strictly to rows where `scope_col == principal`, `INSERT` rejects any tuple whose `scope_col` is missing or differs from `principal` (`403` SQLSTATE `42501`), and `UPDATE` rejects any mutation of `scope_col` (`403`).
- **Strong Consistency & Cold-Reboot Durability**:
  - Auto-created `u/...` and `_do` root timelines replay deterministically on cold boot from raw VirtIO-Blk `NEONWL02` WAL records (`lsn == 1` creates the root timeline if absent from `MetaSnapshot`).
  - DO state writes carry `expected_ver` for optimistic atomic CAS in `mini-neon` (`0` for create, `ver` for update, returning `409` on concurrent version mismatch), ensuring strong consistency across `wasm-worker-0` and `wasm-worker-1`.
- **Deadlock-Free IPC & Stale Reply Hygiene**:
  - `SHM_SYS_WORKER{0,1}` uses dedicated `NetWasmChannel` rings (`WASM_CAP_SHM_W{0,1}` / `WORKER_CAP_SHM_SYS`) notified via badged endpoints (`WORKER_WASM_BADGE` / `WASM_WORKER_BADGE`).
  - `wasm-worker` drains and zeroizes any stale late `sys_cq` replies before issuing new requests, reserves a 250 ms turn-delivery margin before `req_deadline_ms`, and caps nested DO invocations at `MAX_DO_NEST_DEPTH = 2`.

## Verification

- `alakir-os-abi`: 15/15 host unit + fuzz tests covering `DoCall`, `UserDbQuery`, `DoStateOp`, `ReplyDo`, `WorkerSysReq`, and timeline/key validators.
- `mini-neon`: 15/15 host unit + PBT + fuzzer tests covering `CREATE TABLE IF NOT EXISTS`, column-list `INSERT`, `ORDER BY`/`LIMIT`, multi-`SET` `UPDATE`, `row_scope` enforcement, `max_rows`, `_do_state` atomic CAS, and cold-reboot WAL replay of auto-created `u/...` & `_do` timelines.
- 4-core QEMU E2E (`os/scripts/test-qemu.sh` Proof 6, Proof 9, Proof 12, and Boot #2): live `caps.db` CRUD/`ORDER BY`/`max_rows`/cross-timeline isolation, live `caps.dos` `allow_create = false` `NotFound`, 4x SMP strongly-consistent `credit` across both workers, `$self` `row_scope` read/write/spoof isolation, `DO_MODE_RO` write prohibition, DO trap sibling Store isolation, and Boot #2 cold-reboot persistence of both `u/multi/main/main` tables and `do.billing` persisted state.
