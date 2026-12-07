---
title: Observability
description: Built-in cluster-wide structured logs, distributed trace waterfalls, S3 cost telemetry, and per-node disk metrics.
---

Alakir ships **self-contained observability** in the same binary — no Datadog, Grafana, Loki, or Jaeger stack required. Every node writes structured logs and distributed trace spans into the built-in `_telemetry` local [Stream](/docs/primitives/streams/), queryable across the whole cluster via CLI or `/ui`.

## Cluster-wide structured logs (`alakir logs`)

Service `stdout`/`stderr`, Elm-Wasm `ctx.log(...)` entries, and system events are collected across every node and queryable by service, severity, trace ID, or text substring:

```bash
# Recent logs across the entire cluster or a specific service/worker
alakir logs --lines 100
alakir logs api --lines 200

# Live-tail over SSE (`-f` / `--follow`) with filters
alakir logs api -f --level error
alakir logs -f --trace 4bf92f3577b34da6a3ce929d0e0e4736 --q "timeout"
```

## Distributed tracing (`alakir traces` & `alakir trace`)

Alakir automatically propagates and records trace spans across edge ingress (returning `x-alakir-trace-id` on responses), service allocations, Durable Object calls, and upstream requests:

```bash
# List recent traces (filter by service, errors, or latency threshold in ms)
alakir traces --service api --limit 30
alakir traces --errors
alakir traces --slow 250

# Render the span execution waterfall and correlated logs for a single trace
alakir trace <trace-id>
```

## S3 operation & cost telemetry (`alakir costs`)

Every storage subsystem (`cas`, `neon`, `do_shard`, `nix_cache`, `raft_backup`, `streams`) tracks S3 `GET`/`PUT`/`LIST`/`DELETE` counts and estimated AWS S3 cost in real time:

```bash
alakir costs
alakir costs --json
```

## Web UI (`/ui`)

Open `/ui` to browse:
- **Logs & Traces:** live log search, trace latency filters, and span waterfalls correlated with logs.
- **Operator view:** per-node disk usage and category breakdown (`nix-store`, `nix-cache`, `cas`, `raft`, `neon`, `do-shards`) alongside CPU/memory headroom.
- **CI waterfall & Capability Graph:** live Nix DAG build waterfalls and workload dependency graphs.
