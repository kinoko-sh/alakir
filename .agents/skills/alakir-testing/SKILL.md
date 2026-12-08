---
name: alakir-testing
description: >-
  Alakir's 4-tier verification pyramid: PROPERTIES.md, alakir-core PBTs, real
  daemon/ingress E2E tests, wire_compat, mandatory flake.nix test suite
  registration, UI/typegen checks, and Kinoko DST (including driver/model
  pitfalls). Read before writing tests, adding a new test file, or running CI
  verification.
---

# Testing & Verification in Alakir

Alakir relies on layered deterministic verification rather than manual spot checks. Every non-trivial change must cover the relevant tiers below.

---

## 1. The 4-Tier Verification Pyramid

### Tier 1 — Properties & Pure PBTs (`alakir-core`)
- For every new storage invariant, Raft transition, fencing rule, GC path, capability rule, or auth policy:
  1. Document the safety/liveness property in [PROPERTIES.md](../../../PROPERTIES.md).
  2. Add fast deterministic property-based tests in `crates/alakir-core/tests/<subsystem>_pbt.rs`.
- Run:
  ```bash
  cargo test -p alakir-core --release
  ```

### Tier 2 — Real Integration / E2E & Wire Compatibility (`alakir`)
- Unit tests against in-memory trait fakes are **not enough** when wiring into the daemon, HTTP server, ingress proxy, or auth gates. Add real E2E tests in `crates/alakir/tests/<subsystem>_e2e.rs` exercising `spawn_daemon_with_ingress` / `spawn_ingress` over real loopback TCP/HTTP.
- For any change to persisted, replicated, or wire types (`ClusterState`, `Command`, `DoCommand`, `DoShardState`, `PeerFrame`, WAL/packfile/manifest formats), add/update backward- and forward-compatibility fixtures in `crates/alakir/tests/wire_compat.rs`.
- Run targeted suites:
  ```bash
  cargo test -p alakir --test wire_compat
  cargo test -p alakir --test <suite_name>
  ```

### Tier 3 — Nix CI Suite Registration & Workspace Checks (`flake.nix`)
- **Mandatory gotcha:** `flake.nix` strictly asserts that **every** test binary built in `crates/alakir-core` and `crates/alakir` is assigned to a suite (`ERROR: unassigned test binaries`).
  - Whenever you add a new `crates/alakir-core/tests/<name>.rs`, add `"alakir-core__test__<name>"` to `coreTestSuites` (`tests-core-raft` or `tests-core-storage`) in [flake.nix](../../../flake.nix).
  - Whenever you add a new `crates/alakir/tests/<name>.rs`, add `"alakir__test__<name>"` to `alakirTestSuites` (`tests-e2e-do`, `tests-e2e-pg`, or `tests-e2e-cluster`) in [flake.nix](../../../flake.nix).
- Standard pre-push checks matching Nix CI:
  ```bash
  cargo fmt --check
  cargo clippy -p alakir-core --features alakir-core/serde -p alakir-sdk -p alakir-api -p alakir-temporal -p alakir-canary -p alakir-do-actors --all-targets -- -D warnings
  cargo clippy -p alakir --no-deps --all-targets -- -D warnings
  ```
- When `crates/alakir-api` or `ui/` changed:
  ```bash
  cd ui && bun run gen:types && bun run typecheck && bun test
  ```

### Tier 4 — Kinoko DST & In-Alakir Wasm Fuzzing (`kinoko/`)
- Subsystem DST suites live in `kinoko/{auth,chubby,ci,durable-objects,postgres,sandbox,streams,temporal}`. Add fault-injection checks (crashes, partitions, clock skew, S3 failures) when adding or changing distributed protocols.
- **Mandatory before merging wire / storage / Raft state changes:** run the mixed-version global Kinoko DST suite against live `origin/main`:
  ```bash
  ./kinoko/global/build-binaries.sh origin/main
  kinoko check kinoko/global
  kinoko push kinoko/global --system alakir --name global
  kinoko run <workload-id> --minutes 30
  ```
  Confirm `PASS` with `mixed_version_live_ops_reached`, `full_rolling_upgrade_reached`, `rolling_rollback_reached`, and zero violations across all subsystems before merging to `main`.
- In-Alakir sandboxed Wasm fuzz suites are registered under `alakirCi.fuzzSuites` in [flake.nix](../../../flake.nix).

---

## 2. Kinoko DST Driver & Model Pitfalls

When writing or evolving `kinoko/` drivers, shims, and `model.py` suites, avoid these recurring false-positive traps:

- **Dynamic-node leadership blindness:** Never gate polling dynamic nodes (`n4`) on local join-action bookkeeping — a node killed mid-`/join` can recover and win Core Raft leadership. Always poll dynamic nodes and derive membership/leadership from Raft `/v1/state` across all nodes.
- **Internal workflow timers shorter than Kinoko branches:** Long runs (e.g. 30m global DST) reach 90s+ virtual time. Set internal test timeouts (such as Temporal workflow timers) well above max branch length (e.g. `5m`) and never classify legitimate timeouts as data corruption.
- **Sequential `/observe` fan-out & pool starvation:** Under `down`/`pause` faults, sequential node or per-run polling can exceed Kinoko's `/observe` timeout and trigger `could not be judged`. Always parallelize `/observe` fan-out with tight per-call timeouts (~1s), size thread pools generously (`>= 32`), and single-flight coalesce `/observe` (~150ms TTL) so `obs()` and `@quiet` never stampede sub-drivers.
- **Unscoped assertions in multi-subsystem clusters:** Scope S3 path checks (e.g. `/shards/` vs Postgres `/timelines/`), Core Raft KV checks (subsystem keys only), node-count checks (`>= 3`, not `== 3`), and Raft backup sync slack (account for background Postgres lease renewals during settle).
- **CLI shim URL parsing:** Strip/parse query parameters (e.g. `?compression=zstd...`) in CLI shims like `fake_nix.py` before appending paths.
- **`model.py` AST & state-space hygiene:** Keep `@*.sometimes` assertions single-line (avoid multi-line parenthesized `assert (...)`) and focused (1–3 related clauses rather than mega-conjunctions), and cap reachability counters in `obs` at their guard/property thresholds to avoid cartesian state-space blowup.
