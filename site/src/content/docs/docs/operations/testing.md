---
title: Testing & Kinoko DST
description: How Alakir verifies consensus, Mini-Neon storage, Durable Objects, Temporal, CI, and rolling upgrades with PBTs and Kinoko DST.
---

Running consensus, separated Postgres storage, Durable Objects, Temporal, and CI inside a single binary only works if every layer is rigorously verified under real failures. Alakir treats deterministic testing as a core architectural invariant.

## Pure sans-IO core

Consensus (`RaftNode<C, S>`), cluster scheduling, Mini-Neon `PageServerCore`, the SQL planner, `alakir-temporal`, and Elm-Wasm actors are all written as pure, deterministic state machines in `alakir-core` (and guest Wasm modules with zero host imports). Time and entropy enter explicitly as data, making every transition deterministically replayable.

## Three layers of verification

### 1. Invariant catalog (`PROPERTIES.md`)
Every storage invariant, Raft transition, fencing rule, GC cutoff, and runtime primitive has a documented safety or liveness property tracked in `PROPERTIES.md`.

### 2. Fast local tests & SQL compliance
```bash
# Lint & formatting
cargo clippy --workspace --all-targets -- -D warnings

# Core Raft, scheduler, PageServer, and SQL property-based tests
cargo test -p alakir-core --release

# SQL logic test suite & Mini-Neon end-to-end tests
cargo test -p alakir --test pg_sqllogictest
cargo test -p alakir --test mini_neon_e2e
```

### 3. Full-VM Linux fault-injection DST (Kinoko)
Alakir continuously runs full multi-node Linux clusters inside **[Kinoko](https://kinoko.sh)** — a deterministic hypervisor and fuzzer that injects process crashes, kernel pauses, network partitions, clock skew, and S3 failures across six dedicated suites under `kinoko/`:

| Suite | What it fuzzes and checks |
|---|---|
| `kinoko/chubby` | Core Raft linearizability, dynamic node join/remove, monotonic lease fencing, split-brain immunity |
| `kinoko/postgres` | Mini-Neon ACID transactions, O(1) CoW branching, `IndexScan` ≡ `SeqScan`, `HashJoin`, fail-closed `gc_cutoff_lsn`, dropped-table reclamation |
| `kinoko/durable-objects` | Cross-shard `CallDo`/`CastDo`, conservation invariants, alarms, S3 hibernation & wake, fuel-exhaustion isolation |
| `kinoko/temporal` | 3-node failover of live Temporal workflows, long-poll wakeups, timers, and activity retries |
| `kinoko/ci` | Nix DAG evaluation, hash-level lease work-stealing, `/nix-cache` invalidation, and `_ci/Run` crash recovery |
| `kinoko/auth` | Multi-node Edge Auth token verification, monotonic `revocation_epoch`, header spoofing & canonical path defense, single-use invites, and `_auth` Mini-Neon failover |
| `kinoko/global` | **Mixed-version rolling upgrades** (`origin/main` ↔ new binary) across all 5 subsystems, asserting `mixed_version_live_ops_reached`, `full_rolling_upgrade_reached`, and `rolling_rollback_reached` |

Validate Kinoko workloads locally:

```bash
for w in chubby postgres durable-objects temporal ci auth global; do
  kinoko check "kinoko/$w"
done
```
