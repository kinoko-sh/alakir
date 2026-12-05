# Slice 01 — Pure `alakir-core::streams`, State/Capabilities & Conditional S3

## Goal
Establish the pure, deterministic storage & coordination foundation for Alakir Streams with zero runtime I/O in `alakir-core` and atomic `If-Match` / `If-None-Match` S3 support in `pg_archive.rs`.

## Scope
1. **`crates/alakir-core/src/streams.rs`** (pure, sans-IO, zero runtime deps):
   - `StreamMode` (`Local` | `Durable`), `StreamSpec` (`mode`, `partitions`, `retention_ms`).
   - `StreamRecord` (`offset`, `ts_ns`, `key: Vec<u8>`, `tags: BTreeMap<String, String>`, `payload: Vec<u8>`).
   - `KeyBloom` (`[u8; 2048]`, double-hashing FNV-1a/Sip-style deterministic hash, zero false negatives).
   - `ALST\x01` binary segment encoder/decoder (header with fixed length prefix so range-GETs can inspect metadata + bloom without reading record payloads; CBOR body with compact byte strings).
   - `PartitionManifest` (`fence_token`, `next_offset`, `segments: Vec<SegmentRef>`, `groups: BTreeMap<String, u64>`) + pure transitions: `apply_append_batch`, `apply_group_commit`, `apply_retention_gc`, `route_partition(key, partitions)`.
2. **`crates/alakir-core/src/types.rs`, `state.rs`, `capabilities.rs`:**
   - `StreamName` newtype.
   - `ClusterState.streams: BTreeMap<StreamName, StreamSpec>` (`#[serde(default)]`, mixed-version safe) + `Command::UpsertStream` / `Command::DeleteStream`.
   - `Capabilities.streams: Vec<StreamCap>` (`StreamOp::Produce | Consume`), `KnownResources.streams`, fail-closed validation.
3. **`crates/alakir/src/pg_archive.rs`:**
   - `S3Subsystem::Streams` in cost accounting.
   - `PutCondition` (`Unconditional`, `IfNoneMatch`, `IfMatch(String)`), `PutCondOutcome` (`Written(Option<String>)`, `PreconditionFailed`).
   - `get_object_with_etag` & `put_object_conditional` supporting AWS S3 / UpCloud / R2 / local mock.
4. **Tests:**
   - `crates/alakir-core/tests/streams_pbt.rs` (codec roundtrip, zero-false-negative bloom, manifest monotonic offsets, stale fence rejection, group commit monotonicity, retention GC, capability fail-closed).
   - `crates/alakir/tests/s3_conditional_test.rs` (local HTTP S3 server verifying `If-None-Match`, `If-Match` happy path & `412 Precondition Failed`).
