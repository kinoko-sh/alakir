---
title: Workflows & Temporal
description: Build durable workflows either as native ephemeral Durable Objects or with any existing Temporal SDK over gRPC.
---

Alakir gives you two ways to run crash-resilient workflows — both built on top of the exact same Durable Object storage shards.

## Option 1: Native Alakir Workflows (`mkWorkflow`)

A native Alakir Workflow is an **ephemeral Durable Object** representing one finite execution (for example `orders/Checkout/order-9812`).

- Every step (`Cmd::HttpFetch`, `Cmd::CallDo`, `Cmd::QueryDb`, `Cmd::SetAlarm`) is persisted durably in the DO's outbox before execution.
- If a node crashes or rebalances mid-workflow, another shard replica replays from the last committed state and finishes the work.
- When the workflow finishes, it emits **`Cmd::DestroySelf`** so its timeline and storage are reclaimed automatically.

Declare a workflow class in `flake.nix`:

```nix
workers.orders = alakir.lib.alakir.mkWorker {
  wasm_path = "${self.packages.${system}.orders-wasm}/lib/orders.wasm";
  do_classes = [
    (alakir.lib.alakir.mkWorkflow {
      name = "Checkout";
      idle_hibernate_ms = 30000;
    })
  ];
  capabilities = {
    databases = [ "app" ];
    egress = [ "api.stripe.com" ];
  };
};
```

Trigger a workflow from the CLI (synchronously or fire-and-forget with `--async`), or from any Worker/DO/service via `CallDo` / `CastDo`:

```bash
# Synchronous call (waits for ReplyCall)
alakir run orders/Checkout order-9812 --input '{"amount":4900}'

# Fire-and-forget (CastDo)
alakir run orders/Checkout order-9812 --input '{"amount":4900}' --async
```

## Option 2: Drop-in Temporal Server (`:7233`)

Alakir embeds a **Temporal-compatible HTTP/2 gRPC server** (`crates/alakir-temporal`) running on top of the internal `_temporal` Durable Object runtime. You can point existing Go, TypeScript, Python, or Rust Temporal workers directly at Alakir with zero Temporal Cloud or Cassandra/Postgres setup.

### Connecting existing Temporal workers

By default, every `alakir daemon` listens on `127.0.0.1:7233` (configurable via `--temporal-addr`, or disabled with `--no-temporal`) and automatically injects **`TEMPORAL_HOSTPORT`** into managed Nix services.

```bash
# Connect any existing Temporal worker directly
TEMPORAL_HOSTPORT=127.0.0.1:7233 ./my-temporal-worker
```

### How it works under the hood

- Workflow execution histories, task queues, timers, signals, child workflows, schedules, and activity retries are driven by the pure sans-IO `alakir-temporal` state machine hosted inside Durable Object shards (`_temporal/Namespace`, `_temporal/Workflow`, `_temporal/TaskQueue`, `_temporal/Schedule`).
- Long-polling workers wake immediately when new workflow or activity tasks are enqueued, and fail over transparently across cluster nodes.
- Non-loopback bindings (or `ALAKIR_TEMPORAL_REQUIRE_AUTH=1`) enforce `Bearer` token authentication and HMAC-signed `TaskToken`s.
- Open `/ui` and switch to the **Temporal** tab to inspect live and completed workflow executions, timelines, and event histories.

See **[Temporal Compatibility](/docs/reference/temporal/)** for the full list of supported `WorkflowService` gRPC RPCs, workflow commands, and current scope.

### Which should you pick?

| Need | Pick |
|---|---|
| Existing Temporal codebase, or workflows in Go / TypeScript / Python calling arbitrary native libraries | **Drop-in Temporal (`:7233`)** |
| Tightest integration with Alakir primitives (Mini-Neon SQL, CAS, DOs, zero worker fleet to manage) | **Native Alakir Workflows (`mkWorkflow`)** |
