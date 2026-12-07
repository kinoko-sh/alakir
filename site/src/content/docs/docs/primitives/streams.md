---
title: Streams
description: Append-only, S3-backed event streams with durable conditional writes, key bloom filters, and SSE live tailing.
---

**Alakir Streams** (Layer 2B) is an append-only, S3-backed event log built directly into the single binary. Records flush to immutable `ALST\x01` segments in S3 with per-segment 2 KiB key bloom filters so keyed reads skip non-matching segments in O(1).

## Stream modes

| Mode | Write path | Best for |
|---|---|---|
| **`durable`** *(default)* | Partitioned append-only log flushed as immutable `ALST\x01` segments to S3 with conditional writes (`If-Match`) and per-segment 2 KiB key bloom filters | Application event streams, audit logs, durable queues, fan-out consumers |
| **`local`** | Node-local ring/flush to S3 with zero Raft coordination overhead | High-volume telemetry and local logs (used internally by `_telemetry` for [Observability](/docs/operations/observability/)) |

## Declaring a stream (`flake.nix`)

Declare streams inside `mkApp` and grant workloads access via `capabilities.streams`:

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

## Producing, reading, and tailing via CLI

```bash
# Create and list streams (includes the built-in `_telemetry` stream)
alakir streams create events --mode durable --partitions 4
alakir streams list

# Produce records with optional key, partition, and repeatable k=v tags
alakir streams produce events '{"type":"signup","user":"u_42"}' \
  --key u_42 \
  --tag env=prod

# Read from an offset (2 KiB key bloom filters skip non-matching S3 segments)
alakir streams read events --from-offset 0 --key u_42 --limit 50

# Live-tail records over SSE
alakir streams tail events --key u_42

# Delete a stream declaration
alakir streams delete events
```

See [Observability](/docs/operations/observability/) for how Alakir uses the built-in `_telemetry` local stream to power cluster-wide logs and distributed traces.
