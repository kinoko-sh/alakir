---
title: Introduction
description: Self-hosted cloud runtime and cluster orchestrator in a single Rust binary.
---

Alakir is a self-contained, single-binary Rust orchestrator and cloud runtime for small teams who want to self-host production backends without running Kubernetes, Docker registries, managed database SaaS, and a separate workflow engine.

:::caution[Alpha software]
Alakir (`0.1.x`) is in **active alpha** and moving fast. APIs, CLI flags, and wire/config defaults can change between releases with **no stability guarantees yet**. Check [Upgrades & Changelog](/docs/operations/upgrades/) before upgrading a live cluster. Dual-licensed under `MIT OR Apache-2.0`.
:::

Instead of bolting unrelated services together, Alakir builds a complete backend stack out of a small set of layered primitives running on standard Linux boxes and S3-compatible object storage.

## What comes in the binary

| Capability | What you get | Built on |
|---|---|---|
| **Services, Jobs & Crons** | Rolling deploys, cgroup isolation, healthchecks, automatic HTTPS, internal `.alakir` VIPs | Nix store closures · systemd · WireGuard |
| **Ephemeral Sandboxes** | ~10–15 ms zero-Raft-write Linux execution (`exec`) & idle-reaped HTTP previews (`start`/`http`) | Namespaces · cgroup v2 · OverlayFS `ALSB\x01` CAS |
| **Managed Postgres (Mini-Neon)** | `pgwire`-compatible SQL, O(1) copy-on-write branching, `AT LSN` time-travel, scale-to-zero | Multi-Raft WAL · 4 KiB LSM PageServer · S3 |
| **Workers & Durable Objects** | Multi-turn edge handlers, single-writer stateful actors, alarms, S3 hibernation, static assets, plus JS Workers (`@alchemy.run/alakir`) | Pure Elm-Wasm (`wasmtime`) · JS ObjectHost · DO Shard Raft · S3 |
| **Workflows & Temporal** | Ephemeral self-cleaning DO workflows, plus a drop-in Temporal gRPC server on `:7233` | DO Runtime · standard Temporal SDKs |
| **Streams** | S3-backed append-only event logs (`durable` & `local`) with 2 KiB key bloom filters and SSE tailing | `ALST\x01` immutable S3 segments |
| **Observability** | Cluster-wide structured logs (`alakir logs -f`), distributed trace waterfalls (`alakir traces`), S3 costs, per-node disk metrics | Built-in `_telemetry` local stream · `/ui` |
| **Coordination & Blobs** | Chubby-style monotonic leases, atomic CAS KV, content-addressed blob storage | Core Raft · Local LRU → S3 CAS |
| **Security & Capabilities** | Deny-by-default Capability Graph validated on deploy and enforced at runtime | Wasm `Cmd` checks · per-alloc `ALAKIR_SOCK` |
| **Identity & Edge Auth** | Built-in Passkeys (WebAuthn), upstream OIDC, and trusted edge headers for `/ui` and apps | Edge Ingress · HKDF HMAC-SHA256 · `_auth` Mini-Neon DB |
| **Built-in CI & Nix Cache** | Distributed Nix DAG CI with work-stealing, signed `/nix-cache`, and post-build CD effects | Isolated Jobs · Chubby leases · `_ci/Run` DO |

## Why build it this way?

1. **Fewest moving parts possible.** One binary on each node, one Raft implementation, one separated page engine for both Postgres and Durable Objects, one S3 CAS for all immutable artifacts, and one capability model across native Nix processes and Wasm actors.
2. **Flat hardware bills.** Run on 3 cheap NixOS VMs (UpCloud, Hetzner, AWS, or bare metal) plus an S3-compatible bucket. Cold Durable Objects and idle Postgres branches hibernate to S3 at zero RAM cost.
3. **Verified under fault injection.** Every core state machine — Raft, scheduler, Mini-Neon PageServer, SQL planner, and Elm-Wasm actor runtime — is pure and sans-IO, tested with property-based tests and full-VM Linux deterministic simulation testing (DST) via [Kinoko](https://kinoko.sh).

## Where to go next

- **[Quickstart](/docs/getting-started/quickstart/)** — boot a node, open `/ui`, deploy a service, and connect with `psql`.
- **[Architecture](/docs/getting-started/architecture/)** — see how the 5 layers compose and where every piece of state lives.
- **[Apps & Nix Packaging](/docs/workloads/apps/)** — declare an entire app (databases, services, workers, DOs, jobs) in one `flake.nix`.
- **[Alchemy Compatibility](/docs/alchemy/overview/)** — write and deploy your stack in TypeScript + Effect using `@alchemy.run/alakir` and `@alchemy.run/domain`.
- **[Temporal Compatibility](/docs/reference/temporal/)** — supported `WorkflowService` gRPC RPCs, workflow commands, and auth for existing Temporal SDKs.
- **[First-Party Apps](/docs/apps/djinn/)** — **[Djinn](/docs/apps/djinn/)** (persistent AI agent sessions) and **[Conclave](/docs/apps/conclave/)** (symbol-level source control), both built 100% as standard Alakir `mkApp`s.
- **[Upgrades & Changelog](/docs/operations/upgrades/)** — rolling upgrades, WireGuard PSK cutover, and recovery runbooks.
