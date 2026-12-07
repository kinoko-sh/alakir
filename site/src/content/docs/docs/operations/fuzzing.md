---
title: Model Fuzzing
description: Fast, Kinoko-style in-memory model checking for Durable Objects + Mini-Neon Postgres + Streams, integrated with Alakir CI.
---

Alakir ships a built-in **in-memory model checker and fuzzer** (`alakir fuzz`) for stateful **Durable Object + Mini-Neon Postgres + Streams** applications. Instead of spinning up heavyweight multi-VM simulations, Alakir owns every storage engine in-process:

- **O(1) CoW Mini-Neon branching:** Snapshotting the world records `(branch, lsn)` per database and forks via `PageServerCore::branch_timeline` — zero page copying.
- **In-memory Streams & Durable Objects:** Reuses `alakir_core::streams::route_partition` and `WasmActorEngine` (`wasmtime`) with a virtual clock and deterministic seeded RNG.
- **Uniform `PendingCmd` fault queue:** Every `Cmd` emitted by a DO enters `in_flight` stamped with `created_at_ms = now_ms`. The fuzzer decides **when** and **how** to finalize it:
  - `CompleteCmd` — deliver in any order (arbitrary reordering + latency).
  - `FailCmd` — inject `DbErr("40001")`, `DoErr`, `HttpErr`, `StreamErr`, or `LeaseConflict` — optionally **ambiguous** (commit side effect in DB/Stream/DO first, then still return an error to the caller).
  - `DuplicateCmd` — re-deliver at-least-once `CastDo` / `SendDo` / `StreamAppend` commands.
  - `AdvanceClock` — jump virtual time and fire due `Alarm`s.
  - `EvictDo` — evict a DO and cold-wake it from serialized bytes.
- **UCB1 multi-armed bandit + trace shrinker:** Buckets worlds by your model's `steering_key`, branches from rare/high-yield buckets, drains to quiescence for `Eventually` properties, and delta-debug shrinks any violation into a minimal deterministic counterexample.

## 1. Define a `FuzzModel` in Rust (`alakir-sdk`)

Export a `FuzzModel` right next to `export_worker!` using `export_fuzz!`. Your `.wasm` module remains 100% pure with **zero host imports** (Alakir gathers declared DO states, SQL query rows, and Stream records on the host before calling `alakir_fuzz_observe`).

```rust
use std::collections::BTreeMap;
use alakir_sdk::fuzz::*;
use alakir_sdk::{export_fuzz, HttpRequest, Msg};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BankObs {
    pub balances: [i64; 3],
    pub total_sent_txs: usize,
    pub ledger_rows: usize,
    pub db_retries: u64,
    pub dup_credits_absorbed: u64,
}

pub struct BankLedgerFuzzModel;

impl FuzzModel for BankLedgerFuzzModel {
    type Obs = BankObs;

    fn spec() -> FuzzModelSpec {
        FuzzModelSpec {
            name: "bank_ledger_model".into(),
            worker: "app".into(),
            databases: vec![FuzzDbSpec {
                name: "bank".into(),
                seed_sql: vec![
                    "CREATE TABLE ledger_txs (tx_id TEXT PRIMARY KEY, src TEXT NOT NULL, dst TEXT NOT NULL, amount BIGINT NOT NULL)".into(),
                ],
            }],
            streams: vec![FuzzStreamSpec { name: "transfers".into(), partitions: 1 }],
            initial_injects: vec![],
            observe: ObserveQuerySpec {
                dos: vec![
                    ObserveDoTarget { class: "LedgerAccount".into(), id: "acct-1".into() },
                    ObserveDoTarget { class: "LedgerAccount".into(), id: "acct-2".into() },
                    ObserveDoTarget { class: "LedgerAccount".into(), id: "acct-3".into() },
                ],
                sql: vec![ObserveSqlQuery {
                    alias: "ledger_count".into(),
                    db: "bank".into(),
                    sql: "SELECT COUNT(*) FROM ledger_txs".into(),
                }],
                streams: vec![ObserveStreamTarget {
                    alias: "transfers".into(),
                    stream: "transfers".into(),
                    partition: 0,
                }],
            },
            actions: vec![ActionSpec::new("transfer")
                .param("src", [0, 1, 2])
                .param("dst_off", [1, 2])
                .param("amount", [25, 50, 100])],
            properties: vec![
                PropertyDecl::always("no_overcredit", "No Over-Credit", "Total balances <= $600"),
                PropertyDecl::eventually("conservation", "Conservation & Ledger", "Quiescent sum == $600 and DB matches"),
                PropertyDecl::sometimes("db_retry_ok", "DB Retry Recovered", "At least one failed QueryDb retries cleanly"),
            ],
            http_mocks: vec![],
        }
    }

    fn observe(world: &WorldView<'_>) -> (BankObs, String, String) {
        let s0: LedgerAccountState = world.do_state("LedgerAccount", "acct-1");
        let s1: LedgerAccountState = world.do_state("LedgerAccount", "acct-2");
        let s2: LedgerAccountState = world.do_state("LedgerAccount", "acct-3");
        let ledger_rows = world.db_rows("ledger_count")
            .first().and_then(|r| r.first()).and_then(|c| c.as_deref())
            .and_then(|s| s.parse().ok()).unwrap_or(0);
        let obs = BankObs {
            balances: [s0.balance, s1.balance, s2.balance],
            total_sent_txs: s0.sent_txs.len() + s1.sent_txs.len() + s2.sent_txs.len(),
            ledger_rows,
            db_retries: s0.db_retries + s1.db_retries + s2.db_retries,
            dup_credits_absorbed: s0.dup_credits_absorbed + s1.dup_credits_absorbed + s2.dup_credits_absorbed,
        };
        let steering = format!("inflight={}|db={}|retry={}", world.in_flight_count().min(3), ledger_rows.min(4), obs.db_retries.min(2));
        let summary = format!("bal={:?} db_rows={}", obs.balances, ledger_rows);
        (obs, steering, summary)
    }

    fn check(obs: &BankObs, world: &WorldView<'_>, props: &mut PropertyChecks) {
        let sum: i64 = obs.balances.iter().sum();
        props.check("no_overcredit", sum <= 600, format!("sum={sum} > 600"));
        if world.is_quiescent() {
            props.check("conservation", sum == 600 && obs.ledger_rows == obs.total_sent_txs, format!("sum={sum}, db={}", obs.ledger_rows));
        }
        props.reach("db_retry_ok", obs.db_retries >= 1 && obs.ledger_rows >= 1);
    }

    fn action(name: &str, args: &BTreeMap<String, serde_json::Value>, obs: &BankObs, now_ms: u64) -> Option<Vec<WorldInject>> {
        // Guard (`None` = disabled) and emit WorldInject::DoMsg / ExecSql / AppendStream
        todo!()
    }
}

export_fuzz!(BankLedgerFuzzModel);
```

See the full working reference implementation in `crates/alakir-do-actors/src/fuzz_model.rs`.

## 2. Run locally with `alakir fuzz`

```bash
# Build your Wasm bundle
cargo build --target wasm32-unknown-unknown --release

# Fuzz for 30 seconds (default: 15s fuzz time, 25s hard limit incl. settling & shrinking)
alakir fuzz target/wasm32-unknown-unknown/release/my_app.wasm --time 30s --seed 20261207

# Fuzz for 5 minutes across 4 parallel workers with a 6-minute hard wall-clock ceiling
# (continues for the full duration to uncover every violated property; add --fail-fast to stop on the first bug)
alakir fuzz target/wasm32-unknown-unknown/release/my_app.wasm --time 5m --time-limit 6m --workers 4

# Save a failing report and replay it deterministically later
alakir fuzz my_app.wasm --time 5m --workers 4 --save-trace failure.json
alakir fuzz my_app.wasm --replay failure.json
```

## 3. Gate deploys in Alakir CI (`alakirCi.fuzzSuites`)

Declare fuzz suites in `flake.nix` right next to `alakirCi.effects`. Alakir CI automatically discovers `alakirCi.fuzzSuites`, runs them on **every ref including pull requests** (pure sandboxed Wasm, zero cluster secrets), stores the full `FuzzReport` JSON in S3 CAS, and gates downstream CD effects:

```nix
alakirCi.fuzzSuites = [
  {
    name = "bank-ledger";
    needs = [ "checks.x86_64-linux.do-actors-wasm" ];
    wasm_source = "checks.x86_64-linux.do-actors-wasm";
    wasm_rel_path = "lib/alakir_do_actors.wasm";
    time = "5m";          # target fuzzing duration (e.g. "30s", "5m", "1h")
    time_limit = "6m";    # hard wall-clock ceiling incl. settling & shrinking
    seed = 20261207;
    system = "x86_64-linux";
  }
];
```

In `/ui/system/ci`, each suite renders in a dedicated **`FUZZ STAGE`** DAG column with an interactive **`Fuzz Report`** tab showing property status, bandit frontier buckets, and a step-by-step counterexample scrubber with DO, Mini-Neon DB, and Stream diffs.

## Language-agnostic Wasm Fuzz ABI

Any language targeting `wasm32-unknown-unknown` (Rust, Zig, Go, MoonBit) can participate by exporting three zero-import CBOR functions using the standard `alakir_alloc` + `(out_ptr << 32) | out_len` convention:

- `alakir_fuzz_spec() -> u64`
- `alakir_fuzz_observe(ptr: u32, len: u32) -> u64`
- `alakir_fuzz_action(ptr: u32, len: u32) -> u64`
