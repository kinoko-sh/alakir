# Slice 05 — Cluster-Wide CLI (`logs -f`, `trace`) & `/ui` Waterfall + Global DST

## Goal
Deliver the operator experience (live cluster-wide logs, trace search, and execution waterfalls in both CLI and `/ui`) and verify mixed-version rolling upgrades in `kinoko/global/`.

## Scope
1. **Query API (`daemon.rs` / `telemetry.rs`):**
   - `GET /v1/telemetry/logs` + `GET /v1/telemetry/stream` (cluster-wide SSE fan-out across peers' hot rings + S3 history).
   - `GET /v1/telemetry/traces` (recent root traces with `--service`, `--errors`, `--slow` filters).
   - `GET /v1/telemetry/traces/<trace_id>` (bloom-indexed read across hot rings + S3 returning stitched span tree + correlated logs).
2. **CLI (`crates/alakir/src/cli.rs`):**
   - Upgrade `alakir logs` to cluster-wide structured view + `-f` live SSE tail (`--level`, `--node`, `--trace`, `--since`).
   - Add `alakir traces` and `alakir trace <id>` (ASCII waterfall + inline logs).
3. **Web Console (`crates/alakir/src/ui.html`):**
   - **Live Logs** view (real-time cluster SSE stream, clickable `trace_id` pills).
   - **Traces** view + **Execution Waterfall** (matching CI waterfall UX, inline span logs, `@LSN` badges).
4. **Docs & Mixed-Version Verification:**
   - Update `docs/architecture/{overview.md, storage.md, workloads-and-capabilities.md}` and `PROPERTIES.md`.
   - Extend `kinoko/global/` with Streams + Telemetry checks and run 30m mixed-version rolling upgrade/rollback DST.
