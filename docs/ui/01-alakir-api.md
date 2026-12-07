# Slice 01 — `crates/alakir-api` DTO Crate & Nix `ts-types`

## Goal
Split HTTP wire DTOs into a lightweight `crates/alakir-api` crate with opt-in `specta` TypeScript export and expose `packages.<sys>.ts-types` in `flake.nix` using `mkScopedSrc` so daemon/runtime edits never invalidate UI builds.

## Scope
1. **`crates/alakir-core`:**
   - Add optional `ts = ["serde", "dep:specta"]` feature.
   - Add `#[cfg_attr(feature = "ts", derive(specta::Type))]` to serialized domain types reachable from HTTP API DTOs (`ClusterState`, specs, newtypes, CI/stream/DO/DB types).
2. **`crates/alakir-api`:**
   - New workspace crate depending only on `alakir-core` (`serde`), `serde`, `serde_json`, and optional `specta` / `specta-typescript` (behind `feature = "ts"`).
   - Move pure wire request/response structs from `crates/alakir/src/{api.rs, runtime/mod.rs, pg_archive.rs, do_shard.rs, telemetry.rs, ci.rs, nix_cache.rs, neon_sql.rs}` into `crates/alakir-api`.
   - Re-export moved types in `crates/alakir` (`pub use alakir_api::...`) so zero existing call-sites or tests break.
   - Add `src/bin/export_ts.rs` (gated on `required-features = ["ts"]`) that exports every root API DTO into a single `api.ts` with `BigIntExportBehavior::Number`.
3. **`flake.nix`:**
   - Add `crates/alakir-api` to workspace clippy/test suites (`coreClippySrc`, `coreTestSrc`, `coreTestSuites`).
   - Add `apiTypesSrc = mkScopedSrc "api-types" [ "crates/alakir-core" "crates/alakir-api" ]`.
   - Build `packages.<sys>.ts-types` (runs `export_ts` → `$out/api.ts`) and expose in `checks.<sys>.ts-types`.
4. **Tests:**
   - Unit test in `crates/alakir-api` verifying `export_ts_string()` succeeds, contains key root types (`StateResponse`, `MetricsResponse`, `ClusterS3CostResponse`, `DoShardStatus`, `TelemetryLogsResponse`, `StreamReadResponse`, `CiRunState`), and contains zero `bigint` leaks.
   - All existing `alakir-core` and `alakir` unit/E2E/wire-compat tests remain green.
