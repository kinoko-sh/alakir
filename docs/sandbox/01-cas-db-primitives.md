# Slice 01 — Durable Object `Cmd::CasPin`/`CasUnpin` & `ALAKIR_SOCK` DB Branches

## Goal
Close the two storage/DB primitive gaps for multi-workload Alakir Apps (Nix Services + Wasm DOs + Mini-Neon):
1. Wasm DOs can explicitly pin/unpin `CasDigest`s so GC protects service-uploaded CAS blobs across DO hibernation and reclaims them on `DestroySelf`.
2. Services with `capabilities.databases` can list, create, and delete O(1) CoW Mini-Neon branches over `ALAKIR_SOCK`.

## Scope
1. **`crates/alakir-sdk/src/lib.rs`:**
   - Add `Cmd::CasPin { digest: String }` and `Cmd::CasUnpin { digest: String }` (expand-and-contract safe).
2. **`crates/alakir-core/src/do_shard.rs`:**
   - Add `#[serde(default)] pub cas_pins: BTreeMap<ObjectKey, BTreeSet<CasDigest>>` to `ShardState` (survives `EvictDormant`, cleared automatically on `PurgeDestroyed`).
   - Add `#[serde(default)] pub cas_pins_add: Vec<CasDigest>` and `#[serde(default)] pub cas_pins_remove: Vec<CasDigest>` to `StepCommit` with per-DO pin cap (`MAX_CAS_PINS_PER_DO`).
   - Include `self.cas_pins.values().flatten()` in `ShardState::cas_roots()`.
3. **`crates/alakir/src/do_runtime.rs`:**
   - Validate `CasOp::Write` capability & valid `CasDigest` on `Cmd::CasPin`/`Cmd::CasUnpin` and pass them atomically in `StepCommit`.
4. **`crates/alakir/src/alloc_sock.rs` & `daemon.rs`:**
   - Add `GET /v1/db/<db>/branches`, `POST /v1/db/<db>/branches`, and `DELETE /v1/db/<db>/branches/<branch>` on `ALAKIR_SOCK`, gated by `check_db(ctx, &db_name)`.
5. **Tests:**
   - PBTs in `crates/alakir-core/tests/do_shard_pbt.rs` (pins survive hibernation/eviction, included in `cas_roots()`, unpin removes, `PurgeDestroyed` clears pins, cap enforced).
   - E2E tests in `crates/alakir/tests/capabilities_e2e.rs` (`ALAKIR_SOCK` DB branch CRUD + capability enforcement + DO `CasPin`/`CasUnpin` GC survival).
