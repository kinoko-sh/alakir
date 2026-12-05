# Slice 02 — Alakir Streams Runtime & Unified Primitives

## Goal
Ship the working `Local` and `Durable` stream runtime in `alakir`, exposed uniformly to HTTP/SSE, Nix (`ALAKIR_SOCK`), Elm-Wasm (`Cmd::StreamAppend`), Nix flakes (`mkStream`), and CLI (`alakir streams`).

## Scope
1. **`crates/alakir/src/streams.rs`:**
   - `Local` path: bounded non-blocking `try_send`, per-node RAM ring (instant SSE tail), periodic S3 `ALST\x01` flush (30s / 4 MiB), `dropped_records` counter, zero Raft/Lease dependency.
   - `Durable` path: Chubby Lease `stream/<name>/<p>` owner election, peer forwarding to partition owner, 50–250ms group-commit batching → S3 segment PUT → `If-Match` `manifest.cbor` update (including batched consumer-group offset commits), step-down/reload on `412`.
   - Shared reader: strong read-after-write via fresh manifest + immutable local disk LRU segment cache, header bloom/tag pruning, SSE live tail, retention GC sweep.
2. **Unified Primitive Wiring:**
   - `daemon.rs`: `/v1/streams/*` HTTP/SSE routes + `/v1/streams/<name>/groups/<g>/{poll,commit}` using Chubby Leases `stream-cg/<stream>/<group>/<p>`.
   - `alloc_sock.rs`: same `/v1/streams/*` routes enforced against `Capabilities.streams`.
   - `alakir-sdk` & `do_runtime.rs`: `Cmd::StreamAppend` + `EffectOutput::StreamOffset` (expand-and-contract ABI v1).
   - `flake.nix` / deploy spec + `cli.rs`: `mkStream` and `alakir streams {list,create,produce,read,tail}`.
3. **Tests:** multi-node `streams_e2e.rs` covering `Local`, `Durable`, failover, consumer groups, capabilities, Wasm + `ALAKIR_SOCK`.
