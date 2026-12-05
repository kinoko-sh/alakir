---
title: Architecture
description: How Alakir composes five strict layers and separates coordination, immutable blobs, and mutable state.
---

Alakir is organized as **five strict layers**. Higher-level features (Postgres, Durable Objects, Workflows, Temporal, CI) are composed out of the primitives below them rather than shipping separate consensus or storage stacks.

```text
┌─────────────────────────────────────────────────────────────────────────────┐
│ Layer 4 · Declarative Apps & Capability Graph                               │
│   Nix Definitions (mkApp / mkService / mkWorker / mkDo / mkWorkflow / mkJob)│
│   Definition vs Deployment/Run · Single `alakir deploy` / `alakir run`      │
│   Deny-by-default Capability Graph enforced across ALL workloads            │
├─────────────────────────────────────────────────────────────────────────────┤
│ Layer 3 · Execution Runtimes & Edge                                         │
│   Nix + systemd Supervisor (Services, Jobs, Crons)                          │
│   Elm-Wasm Actor Runtime (Request Workers, Durable Objects, Workflows)      │
│   In-Process Edge Ingress (ACME TLS, dynamic SNI) & `.alakir` VIP/DNS       │
│   Unified Primitives: Wasm `Ctx`/`Cmd`  ≡  Nix `ALAKIR_SOCK`                │
├─────────────────────────────────────────────────────────────────────────────┤
│ Layer 2 · Separated Storage Engines (Mini-Neon & Alakir Streams)            │
│   2A: Multi-Raft Safekeeper / Shard WAL → 4 KiB LSM PageServer → S3 (ALKR)  │
│       Powers Managed Postgres (`pgwire` SQL) AND Durable Objects            │
│   2B: Alakir Streams (`ALST\x01` immutable S3 segments + 2 KiB key bloom)   │
│       `Local` (node-local → `_telemetry` logs/traces) & `Durable` (If-Match)│
├─────────────────────────────────────────────────────────────────────────────┤
│ Layer 1 · Coordination & Consensus Core (Sans-IO Raft + Chubby)             │
│   One generic `RaftNode<C, S>` (Control Plane, DO Shards, Safekeeper WALs)  │
│   Distributed Leases with strictly monotonic fencing tokens (`fence_token`) │
│   Minimal `ClusterState`: membership, leases, active allocs/routes, digests │
├─────────────────────────────────────────────────────────────────────────────┤
│ Layer 0 · Substrate (Mesh, Immutable Artifacts, CAS)                        │
│   Kernel WireGuard overlay (`alakir0`) · mTLS peer transport                │
│   Nix Store closures (binaries/deps) · Local Disk Cache → S3 CAS (`sha256`) │
└─────────────────────────────────────────────────────────────────────────────┘
```

## Layer by layer

### Layer 0 — Substrate
- **Networking:** Every node joins a kernel WireGuard mesh (`alakir0`) and also speaks over an mTLS peer transport (`:7401`) so Raft stays reachable even if the overlay is disturbed.
- **Immutable artifacts:** Native binaries travel as **Nix store closures**. Immutable blobs (Wasm modules, static asset trees, revision manifests, large DO spills, app blobs) live in a **Local LRU Disk Cache → S3 Content-Addressable Store (`cas/sha256/<hex>`)**. Because blobs are immutable, caches never go stale and upper layers pass 32-byte digests instead of payloads.

### Layer 1 — Coordination & Consensus
- **One sans-IO `RaftNode<C, S>`** powers three distinct roles:
  1. Control-plane `ClusterState` (membership, leases, active scheduling/routing, encrypted secrets, CAS digest pointers).
  2. Mini-Neon `SafekeeperGroup` WAL quorums (with a 40-byte `WalHorizon` snapshot).
  3. Durable Object `ShardGroup`s (8 RF=3 range shards).
- **Fencing everywhere:** Chubby-style leases issue strictly monotonic `fence_token`s. Combined with local `CLOCK_MONOTONIC` self-fencing, stale leaders or compute nodes are rejected deterministically before they can corrupt state.

### Layer 2 — Separated Storage (Mini-Neon & Alakir Streams)
- **Layer 2A (Mini-Neon):** Writes commit to a fenced Multi-Raft WAL quorum (`RPO = 0`). A 4 KiB page-based LSM `PageServer` compacts WAL into immutable `ALKR\x01` binary Delta/Image layers in S3, giving **O(1) CoW branching**, **`AT LSN` time-travel**, **branch-safe auto-GC** with fail-closed `gc_cutoff_lsn`, and **scale-to-zero hibernation** for both Managed Postgres (`pgwire` SQL) and Durable Objects (4 KiB state page diffs).
- **Layer 2B (Alakir Streams):** Append-only S3-backed event logs stored as immutable `ALST\x01` segments with per-segment 2 KiB key bloom filters — supporting both `Local` streams (zero Raft coordination, powering the built-in `_telemetry` logs & traces pipeline) and `Durable` streams (fenced S3 conditional writes).

### Layer 3 — Runtimes & Edge
- **Nix + systemd Supervisor** runs native Linux binaries with cgroup limits (Services, one-shot Jobs, Crons).
- **Elm-Wasm Runtime (`wasmtime`)** runs pure, zero-import WebAssembly modules for Request Workers, Durable Objects, and Workflows.
- **Primitive parity:** CAS, Leases, Databases, DO `call`/`cast`, internal `<svc>.alakir` calls, and Secrets are available to both Wasm (`Ctx`/`Cmd`) and Nix workloads (via per-allocation Unix socket `ALAKIR_SOCK`).

### Layer 4 — Declarative Apps & Capability Graph
- Immutable **Definitions** are stored in CAS and pinned by `name + generation` in Raft; **Deployments / Runs** reference definitions by name so operators and APIs can trigger Jobs or Workflows without re-sending build specs.
- Every workload declares its exact **Capabilities** (deny-by-default), validated fail-closed on `alakir deploy` and enforced at runtime.

## What lives where

| Store | Backing | What lives here | Target size |
|---|---|---|---|
| **Core Raft (`ClusterState`)** | Raft WAL + encrypted S3 DR backups | Membership, leases, active allocs/routes, encrypted secrets (`<= 64 KiB`), 32-byte `CasDigest` pointers | KBs–low MBs in RAM |
| **Local Cache → S3 CAS** | `cas/sha256/<hex>` + disk LRU | `.wasm` modules, static asset trees, manifests, large DO spills (`> 16 KiB`), app blobs | Unbounded (S3) |
| **DO Shard Raft + PageServer** | 8 RF=3 shards + S3 packfiles | Active DO & Workflow state diffs, inbox/outbox metadata, durable alarms | `O(active DOs)` RAM |
| **Safekeeper Raft + Mini-Neon** | Per-branch WAL + S3 `ALKR\x01` layers | Postgres tables, B+Tree indexes, branch trees, PITR history | `O(hot pages)` RAM |
| **Nix Store** | `/nix/store/...` + `/nix-cache` | Native service & job closures (pinned via systemd `gcroots` while running) | Active closures on disk |

Core Raft stays tiny forever: Wasm binaries, static assets, full historical specs, and large payloads never enter Core Raft.
