# Slice 07 — Erlang-Like Live Wasm Upgrades (State Migration + A/B Superblock + Rollback)

## Goal

Support zero-downtime, Erlang-style live code upgrades of resident System Wasm actors inside EL0 `alakir-wasm-sys`:
- Export live in-memory state from running actor `v1` (`alakir_export_state`)
- Instantiate candidate actor `v2` (or broken `v3`) in a parallel bounded `Store` while `v1` stays live
- Migrate state (`alakir_import_state`) and run watchdog verification (`alakir_healthcheck`)
- On success: persist an **A/B ping-pong CRC32C superblock** on `blkd` (relative LBAs `4` & `5`) + `Flush`, then swap atomically
- On trap or failed healthcheck (`v3-broken`): drop candidate `Store` immediately and keep the live actor running with zero state loss

## Storage Layout (`wasm-sys` region on `blkd`: absolute LBAs `4..12`, relative `0..8`)

| Relative LBA | Purpose |
|---|---|
| `0..4` | Application data (`counter-actor` slots 0..3) |
| `4` | A/B Release Superblock **Slot A** (`MAGIC = "ALKRAB01"`, `seq`, `active_release`, `hot_swaps`, `crc32c`) |
| `5` | A/B Release Superblock **Slot B** (ping-ponged on every committed upgrade so torn writes never corrupt the previous commit) |
| `6..8` | Reserved for future Raft/superblock metadata |

## Proof of Done (Host Unit Tests + 2-Boot QEMU Suite)

1. Host unit tests verify CRC32C + A/B superblock selection (torn/corrupted slot falls back to valid alternate slot).
2. **Boot 1:**
   - Starts in genesis `v1`, passes all Slice 01..06 checks (`counter=1..10`).
   - `POST /admin/upgrade/v2` → live upgrade `v1 -> v2` + A/B superblock flush → `GET /` returns `alakir-os wasm-v2 counter=11 (swaps=1)`.
   - `POST /admin/upgrade/v3` → `v3-broken` traps in `alakir_healthcheck` → automatic rollback (`HTTP 500`) → `GET /` still returns `alakir-os wasm-v2 counter=12 (swaps=1)`.
3. **Boot 2 (full reboot against same `disk.img`):**
   - `wasm-sys` recovers committed `v2` + `swaps=1` from the A/B superblock and `GET /` returns `alakir-os wasm-v2 counter=13 (swaps=1)`.
