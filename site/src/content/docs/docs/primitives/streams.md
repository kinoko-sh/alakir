---
title: Streams & Observability
description: Append-only S3-backed event streams plus built-in cluster-wide structured logs and distributed tracing.
---

Alakir Streams (Layer 2B) is an append-only, S3-backed event log built directly into the single binary. It powers both application event pipelines and Alakir's own self-contained observability stack (logs and distributed traces) via the built-in `_telemetry` stream.

## Stream modes

| Mode | Write path | Best for |
|---|---|---|
| **`durable`** *(default)* | Partitioned append-only log flushed as immutable `ALST\x01` segments to S3 with conditional writes (`If-Match`) and per-segment 2 KiB key bloom filters | Application event streams, audit logs, durable queues, fan-out consumers |
| **`local`** | Node-local ring/flush to S3 with zero Raft coordination overhead | High-volume telemetry, structured logs, traces (used by `_telemetry`) |

## Declaring and using streams

### In `flake.nix`

```nix
alakir.${system}.default = alakir.lib.alakir.mkApp {
  streams.events = alakir.lib.alakir.mkStream {
    mode = "durable";
    partitions = 4;
    retention_ms = 604800000; # 7 days (default)
  };

  services.ingest = alakir.lib.alakir.mkService {
    package = self.packages.${system}.ingest;
    exec = [ "bin/ingest" ];
    capabilities = {
      streams = [ "events" ];
    };
  };
};
```

### Via CLI

```bash
# Create and list streams (includes built-in `_telemetry`)
alakir streams create events --mode durable --partitions 4
alakir streams list

# Produce records with optional key, partition, and k=v tags
alakir streams produce events '{"type":"signup","user":"u_42"}' \
  --key u_42 \
  --tag env=prod

# Read from an offset (key bloom filters skip non-matching S3 segments)
alakir streams read events --from-offset 0 --key u_42 --limit 50

# Live-tail records over SSE
alakir streams tail events --key u_42
```

## Self-contained observability (Logs & Traces)

Every Alakir node ships structured logs and distributed trace spans into the built-in `_telemetry` stream automatically — no Datadog, Grafana, Loki, or Jaeger sidecars required.

### Cluster-wide logs (`alakir logs`)

```bash
# View recent logs across the whole cluster or for one service/worker
alakir logs --lines 100
alakir logs api --lines 200

# Live-tail over SSE with level, trace ID, or text filters
alakir logs api -f --level error
alakir logs -f --trace 4bf92f3577b34da6a3ce929d0e0e4736 --q "timeout"
```

### Distributed traces (`alakir traces` & `alakir trace`)

```bash
# List recent traces (filter by service, errors, or latency in ms)
alakir traces --service api --limit 30
alakir traces --errors
alakir traces --slow 250

# Render the full span waterfall and correlated logs for a single trace
alakir trace <trace-id>
```

You can also browse logs, trace waterfalls, and per-node disk usage breakdowns directly inside `/ui`.
