# Alakir Streams & Self-Contained Observability — Stack Plan

Alakir Streams adds Layer 2B — an append-only, immutable S3-segment log engine (WarpStream-style) — using **zero new Raft payload bytes** and **zero external services**. Self-contained observability (cluster-wide live logs, auto-traced waterfalls, and OTLP ingest) is built directly on top of a built-in `_telemetry` `Local` stream.

## Architecture Summary

- **One segment format (`ALST\x01`):** immutable S3 objects with a compact header index (`min/max offset`, `min/max ts_ns`, `tag_index`, `2 KiB key bloom filter`) + compact CBOR records. Cached forever on local disk LRU.
- **Two write modes:**
  - **`Local` (Best-Effort):** implicit 1 partition per `node_id`, non-blocking RAM ring → periodic S3 flush (~30s / 4 MiB). Zero Raft, zero Leases — survives consensus and S3 outages. Powers `_telemetry`.
  - **`Durable` (WarpStream):** explicit `partitions` (default `1`, key-hashed `hash(key) % N`), strictly at-least-once v1. Existing Chubby Lease (`stream/<name>/<p>`) elects 1 batching writer; `If-Match` / `If-None-Match` on `manifest.cbor` in S3 (AWS/UpCloud/R2-compatible) enforces linearizable offsets and consumer-group cursors with **0 Raft writes per flush**.
- **Consumer groups:** cursors batched into `manifest.cbor` + existing Chubby Leases (`stream-cg/<stream>/<group>/<p>`) for competing-worker partition ownership (zero Kafka rebalance protocol).
- **Observability on `_telemetry`:** daemon `tracing` layer, W3C `traceparent` auto-propagation across Ingress → Elm-Wasm → DO outbox/alarms (Span Links) → Mini-Neon → `.alakir` → `ALAKIR_SOCK`, Nix `journald` tailer, localhost OTLP/HTTP protobuf ingest, `alakir logs -f` / `alakir trace <id>`, and `/ui` Live Logs + Execution Waterfall.

## Ordered Stack

| Slice | Bookmark | Scope |
|---|---|---|
| 00 | `mcoll/streams-00-plan` | Stack plan & slice specs (`docs/streams/`). |
| 01 | `mcoll/streams-01-core` | Pure `alakir-core::streams` (`ALST\x01` codec, bloom/tag index, `PartitionManifest`), `ClusterState.streams`, `Capabilities.streams`, conditional S3 `PutObject` (`If-Match`/`If-None-Match`), PBTs. |
| 02 | `mcoll/streams-02-runtime` | `streams.rs` (`Local` + `Durable` runtime, SSE tail, S3 LRU, retention GC), HTTP API, `ALAKIR_SOCK`, `alakir-sdk` `Cmd::StreamAppend`, `mkStream`, CLI `alakir streams`. |
| 03 | `mcoll/streams-03-kinoko` | `kinoko/streams/` Jepsen-style DST suite + `s3_server.py` `If-Match` + `PROPERTIES.md` invariants. |
| 04 | `mcoll/streams-04-telemetry` | `_telemetry` ingest, daemon `tracing` layer, W3C `traceparent` auto-tracing, Nix `journald` tailer, localhost OTLP/HTTP protobuf receiver. |
| 05 | `mcoll/streams-05-ui-cli` | Cluster-wide `alakir logs -f`, `alakir traces` / `alakir trace <id>`, `/ui` Live Logs + Execution Waterfall, `kinoko/global` mixed-version verification & architecture docs. |
