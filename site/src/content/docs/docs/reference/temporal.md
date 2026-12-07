---
title: Temporal Compatibility
description: Supported WorkflowService gRPC RPCs, workflow commands, authentication, and limits of Alakir's embedded Temporal server.
---

Alakir embeds a pure-Rust **Temporal-compatible HTTP/2 gRPC server** (`temporal.api.workflowservice.v1.WorkflowService`, reporting `server_version: "1.25.0-alakir"`) built directly on top of Alakir's RF=3 Durable Object shards (`crates/alakir-temporal`).

Existing Temporal workers (Go, TypeScript, Python, Rust) connect unchanged without running Temporal Cloud, Cassandra, or an external Postgres history store.

## Connecting SDKs & authentication

Every `alakir daemon` binds the Temporal gRPC server to `127.0.0.1:7233` by default (override with `--temporal-addr <host:port>`, or disable with `--no-temporal`).

Managed Nix services receive three environment variables automatically:
- `TEMPORAL_HOSTPORT` — `127.0.0.1:<port>`
- `TEMPORAL_ADDRESS` — `127.0.0.1:<port>`
- `TEMPORAL_NAMESPACE` — defaults to the service name

### Security & limits
- **Bearer authentication:** When bound to a non-loopback / public IP, or when `ALAKIR_TEMPORAL_REQUIRE_AUTH=1` is set on the daemon, every gRPC call must include `authorization: Bearer <ALAKIR_TOKEN>` in gRPC metadata.
- **HMAC-signed `TaskToken`s:** Workflow and activity task tokens are HMAC-signed with the cluster key so workers cannot forge or tamper with task completions.
- **Connection & payload caps:** Requests are bounded to `4 MiB` per gRPC message and `512` concurrent connections per node.
- **Namespace isolation:** Internal `_temporal/*` Durable Objects are shielded from direct user workload capability targeting.

## How it maps to Durable Objects

The pure sans-IO `TemporalNativeActor` dispatches under the reserved `_temporal` worker namespace across four deterministic Durable Object classes:

| DO class | Key format | Role |
|---|---|---|
| `Namespace` | `_temporal/Namespace/{ns}` | Namespace registration & metadata |
| `Workflow` | `_temporal/Workflow/{ns}/{workflow_id}` | Event history, commands, timers, signals, activity retries |
| `TaskQueue` | `_temporal/TaskQueue/{ns}/{task_queue}` | Workflow/activity task queues & long-poll worker wakeups |
| `Schedule` | `_temporal/Schedule/{ns}/{schedule_id}` | Recurring Temporal schedules backed by DO alarms |

Because state lives on Alakir's RF=3 DO shards, workflows and long-polling workers survive 3-node failovers cleanly (verified continuously by `kinoko/temporal` DST).

## Supported `WorkflowService` gRPC RPCs

| Category | Supported RPCs |
|---|---|
| **System & Namespaces** | `GetSystemInfo`, `RegisterNamespace`, `DescribeNamespace` |
| **Workflow Lifecycle** | `StartWorkflowExecution`, `GetWorkflowExecutionHistory`, `DescribeWorkflowExecution`, `SignalWorkflowExecution`, `RequestCancelWorkflowExecution`, `TerminateWorkflowExecution` |
| **Workflow Tasks** | `PollWorkflowTaskQueue`, `RespondWorkflowTaskCompleted`, `RespondWorkflowTaskFailed` |
| **Activity Tasks** | `PollActivityTaskQueue`, `RespondActivityTaskCompleted`, `RespondActivityTaskFailed`, `RecordActivityTaskHeartbeat` |
| **Schedules** | `CreateSchedule`, `DescribeSchedule`, `UpdateSchedule`, `DeleteSchedule` |

Any other RPC returns gRPC status `12` (`UNIMPLEMENTED`).

## Supported workflow commands

Inside `RespondWorkflowTaskCompleted`, Alakir implements:

- `ScheduleActivityTask` & `RequestCancelActivityTask` (with heartbeats and retries)
- `StartTimer` & `CancelTimer` (backed by durable DO Shard alarms)
- `StartChildWorkflowExecution`
- `SignalExternalWorkflowExecution`
- `CompleteWorkflowExecution`, `FailWorkflowExecution`, & `CancelWorkflowExecution`

## Current scope & non-goals

Not yet implemented in the compatibility layer:
- Synchronous `QueryWorkflow` / `UpdateWorkflowExecution` RPCs
- `ContinueAsNewWorkflowExecution`
- Custom Search Attributes / Visibility SQL queries (inspect runs via the `/ui` **Temporal** tab)
- Temporal Nexus & multi-cluster replication

For workflows tightly coupled to Alakir primitives (Mini-Neon SQL, CAS, DOs, Jobs) without managing a separate worker fleet, see [Native Alakir Workflows](/docs/primitives/workflows/#option-1-native-alakir-workflows-mkworkflow).
