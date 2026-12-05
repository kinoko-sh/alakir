# Slice 03 — `kinoko/streams/` Jepsen-Style DST Suite

## Goal
Continuously verify `Durable` and `Local` stream safety & liveness under real crashes, `SIGSTOP` zombie pauses, network partitions, clock skew, and S3 500s/delays before building Observability on top.

## Scope
1. **Conditional S3 in Kinoko:** add atomic per-key ETag + `If-Match` / `If-None-Match: *` (`412`) support to the Kinoko S3 server.
2. **`kinoko/streams/` suite (`Dockerfile`, `compose.yaml`, `driver.py`, `model.py`):**
   - Jepsen-style detectors:
     - No lost acknowledged writes (`Durable` RPO = 0)
     - No split-brain / conflicting values at the same `(partition, offset)` under `SIGSTOP` pauses
     - Contiguous gapless prefix across all readers
     - Strict single-partition serializability (`t_end(A) < t_start(B) => offset(A) < offset(B)`)
     - Cross-node read-your-writes / monotonic reads
     - Monotonic consumer-group offset commits
     - `Local` outage isolation (daemon + local SSE live under S3 outage + Raft minority partition + flood, accurate `dropped_records`)
     - Zero-false-negative bloom lookup after S3 flush
3. **`PROPERTIES.md`:** add Section 11 (Alakir Streams invariants).
