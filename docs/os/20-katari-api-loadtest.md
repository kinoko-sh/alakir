# Slice 20 — Real-World `katari-api` Migration, Heavy HVF Load Testing & Mini-Neon Scale Hardening

## Overview

Slice 20 migrates the full `katari-api` Japanese tutor backend (15 HTTP endpoints, HS256 JWT auth, Apple Sign-In JWKS egress, StoreKit 2 IAP subscription verification, Gemini coaching proxy + ephemeral Live Audio token minting with opaque `x-goog-api-key` injection, microdollar cost accounting, cross-device monotonic sync, and admin metrics) into a **pure-Wasm `ALKRAP01` v2 app** (`os/actors/katari-api/`, `161 KiB` `.wasm`, `565 KiB` signed Pulley64 `.cwasm`, zero host imports, zero external crates) and stress-tests it on 4-core Apple Silicon HVF AlakirOS (`-m 128M`) across **1,740+ concurrent requests** + cold-reboot recovery (`os/scripts/bench-katari.sh`).

Zero changes were made to `os/crates/alakir-kernel/`.

## Architecture & Least-Privilege Capabilities (`os/actors/katari-api/alakir.toml`)

- **`worker.api`** (`max_memory_kib = 2048`, `max_turns = 16`, `max_fuel = 4_000_000`, 64 KiB Wasm stack via `build.rs`):
  - `caps.secrets`: `["JWT_SECRET", "ADMIN_API_KEY", "DEV_AUTH_SECRET"]` — **`GEMINI_API_KEY` is intentionally omitted** so Wasm code can never read it.
  - `caps.egress`: exact `appleid.apple.com` (`GET /auth/keys`) and `generativelanguage.googleapis.com` (`POST /v1beta/*` with opaque Ring-3 `tlsd` header injection `inject_secret = { header = "x-goog-api-key", secret = "GEMINI_API_KEY" }`).
  - `caps.db`: 7 isolated tables in `u/katari/main/main` (`users`, `subscriptions`, `usage_daily`, `cost_events`, append-only `revenue_events` with no `update`/`delete`, `sessions`, `vocab`).
  - `caps.dos`: `user_state` keyed by `user/*` (`get_entitlement`/`peek_state` `ro`; `consume_quota`/`refund_quota`/`next_sync_rev`/`set_subscription`/`delete_user` `rw, create = true`).
- **`do.user_state`** (`max_memory_kib = 512`, `max_turns = 8`, zero secrets, zero egress):
  - Owns strongly consistent per-user `sync_rev`, UTC-day-resetting `live`/`drill` quotas, and Pro subscription state persisted in Mini-Neon `_do` (atomic across both SMP workers via `DoKeyLock`).
  - Mirrors quota consumption to `usage_daily` under `row_scope = { col = "user_key", bind = "$self" }`.

## Bottlenecks Discovered Under Heavy Load & Fixes Applied

Running `os/scripts/bench-katari.sh` immediately exposed 4 real system limits under sustained write & concurrency load:

1. **System-Actor Fuel Exhaustion Spiral (`MINI_NEON_STEP_FUEL = 4_000_000`):**
   - *Symptom:* During 500 concurrent sync pushes, `mini-neon` aborted `OutOfFuel` **99 times**, causing `wasm-sys` to reset its `Store`, wipe its in-RAM layer cache, and trigger **5,467 S3 GETs** for 29 layers (`34 req/s`, `p99 = 3.68 s`, `154/500` HTTP 500s).
   - *Fix:* `mini-neon` and `core-raft` are trusted Ring-3 system infrastructure, not untrusted user workloads — lifted `CORE_RAFT_STEP_FUEL` and `MINI_NEON_STEP_FUEL` to `250_000_000` (62.5× higher while still isolating runaway loops), raised `MINI_NEON_MAX_MEM_BYTES` `2 MiB → 8 MiB`, `CORE_RAFT_MAX_MEM_BYTES` `2 MiB → 3 MiB` (keeping worst-case `OsHeap::realloc` growth strictly inside `ElfId::WasmSys`'s 24 MiB EL1 anon quota), `MAX_LAYER_CACHE_BYTES` `256 KiB → 3 MiB`, `MAX_QUEUED_REQS` `8 → 64`, and `MAX_DO_LOCKS` `8 → 16`.
2. **Table Page Ceiling (`MAX_PAGES_PER_TABLE = 32` = 128 KiB) & O(N) `INSERT` Scan:**
   - *Symptom:* Large 2.2 KiB sync rows hit `54000 table page limit reached` at 32 pages; `INSERT` walked `blkno = 0..page_count`, hydrating cold head pages on every insert.
   - *Fix:* Raised `MAX_PAGES_PER_TABLE` `32 → 512` (**2 MiB/table**, fitting safely inside 8 MiB `mini-neon` RAM even during full-table `UPDATE`), `MAX_SCAN_ROWS` `2048 → 65_536` (`16_384` for unprivileged `:5432`), and switched `INSERT` + new-key DO `PUT` to O(1) tail-first probing with head-page reclamation fallback when approaching `MAX_PAGES_PER_TABLE`.
3. **`MetaSnapshot` 4 KiB Layer Cap (~81 Uncompacted `DeltaLayer`s):**
   - *Symptom:* Sustained writes across `u/katari/main/main` + `_do` accumulated 81 uncompacted S3 `DeltaLayer`s and hit `54000 meta superblock layer cap reached`.
   - *Fix:* Added zero-skip `OP_RLE_IMAGE = 4` encoding in `codec.rs` (with a `512 KiB` decoded-byte bomb guard, shrinking sparse 4 KiB pages like `CATALOG_PAGE` by ~25×) plus automatic crash-safe S3 `DeltaLayer` compaction in `mini-neon` (`build_compacted_delta_layer` + `try_start_delta_compaction` + `FetchS3ForCompact` cold-cache hydration + persisted `gc_cutoff_lsn` in `NEONMT03` so historical `AT LSN` below compacted ranges fails closed with `LsnGarbageCollected`).
4. **Large HTTP Upload Slot Contention (`LARGE_HTTP_SLOTS = 2` in `netd`):**
   - *Symptom:* 4 concurrent 21 KiB sync pushes returned `503 busy` on 2/40 requests.
   - *Fix:* Raised `LARGE_HTTP_SLOTS` `2 → 4` (static `.bss` assert `2 MiB → 3 MiB` inside `netd`'s 12 MiB ELF window; `test-qemu.sh` bumped to 5-way parallel 256 KiB saturation test).

## Before vs. After Benchmark Results (4-Core Apple Silicon HVF, `-m 128M`)

| Phase | Workload | Before (Initial Limits) | After (Scale Fixes) |
|---|---|---|---|
| **Phase 1** | 400 mixed reads/auth/entitlement (`c=8`) | 2,255 req/s, p50 2.4ms, p99 34.7ms, 400/400 `200` | **2,313 req/s**, p50 **2.8ms**, p99 **4.3ms**, **400/400 `200`** |
| **Phase 2** | 500 multi-user sync pushes (1,000 INSERTs + 500 DO writes, `c=8`) | 34.4 req/s, p99 3,681ms, 342/500 `200`, 2,165 S3 GETs | **141.4 req/s (4.1×)**, p99 **81.7ms (45×)**, **500/500 `200`**, **0 S3 GETs** |
| **Phase 3** | 160 hot-user Gemini TLS 1.3 egress + same-key DO lock (`c=8`) | 23.8 req/s, p50 351ms, 160/160 `200` (`diff=0`), 2,488 S3 GETs | **93.5 req/s (3.9×)**, p50 **85.6ms**, **160/160 `200` (`diff=0`, `bad_key=0`)**, **0 S3 GETs** |
| **Phase 4** | Entitlement sweep (`c=4 / 8 / 12 / 16`, 640 reqs) | 925 / 927 / 929 / 915 req/s, 640/640 `200` | **708 / 753 / 756 / 662 req/s**, **640/640 `200`** |
| **Phase 5** | 40 large 21 KiB 10-item sync pushes (400 × 2.2 KiB rows, `c=4`) | 7.1 req/s, **0/40 `200`** (37 `500`, 3 `503`) | **10.3 req/s**, **40/40 `200` (100%)**, p99 607ms |
| **Runtime** | `wasm-sys` traps / `w0` vs `w1` / `qemu_rss` / Cold Reboot | 99 `OutOfFuel` resets, 5,467 S3 GETs, 107.5 MiB | **0 traps**, `w0=890 / w1=889`, **0 S3 GETs**, **119.1 MiB**, **100% cold-reboot persistence** |
