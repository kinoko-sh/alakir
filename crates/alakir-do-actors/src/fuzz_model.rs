//! Reference DO + Mini-Neon DB + Streams actor & Kinoko-style [`FuzzModel`] exported from
//! `alakir-do-actors` via [`alakir_sdk::export_fuzz!`].
//!
//! Exercises:
//! - Cross-DO `Cmd::CastDo` credits with `tx_id` idempotency under duplicate redelivery
//! - Mini-Neon SQL ledger writes (`Cmd::QueryDb`) with retry alarms under `40001` / ambiguous failures
//! - Audit stream appends (`Cmd::StreamAppend`) to the `transfers` stream
//! - Conservation of Money (`Always`), non-negative balances (`Always`), ledger/stream convergence
//!   (`Eventually`), and fault-recovery reachability (`Sometimes`).

use std::collections::{BTreeMap, BTreeSet};

use alakir_sdk::fuzz::{
    ActionSpec, FuzzDbSpec, FuzzModel, FuzzModelSpec, FuzzStreamSpec, ObserveDoTarget,
    ObserveQuerySpec, ObserveSqlQuery, ObserveStreamTarget, PropertyChecks, PropertyDecl,
    WorldInject, WorldView,
};
use alakir_sdk::{
    Actor, Cmd, Ctx, EffectOutput, HttpRequest, HttpResponse, Msg, ObjectKey, ViewCtx,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingLedgerWrite {
    pub tx_id: String,
    pub src: String,
    pub dst: String,
    pub amount: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerAccountState {
    pub balance: i64,
    pub sent_txs: BTreeSet<String>,
    pub applied_txs: BTreeSet<String>,
    pub pending_db: BTreeMap<u64, PendingLedgerWrite>,
    pub retry_queue: BTreeMap<String, PendingLedgerWrite>,
    pub db_retries: u64,
    pub dup_credits_absorbed: u64,
    pub next_cmd_id: u64,
}

impl Default for LedgerAccountState {
    fn default() -> Self {
        Self {
            balance: 200,
            sent_txs: BTreeSet::new(),
            applied_txs: BTreeSet::new(),
            pending_db: BTreeMap::new(),
            retry_queue: BTreeMap::new(),
            db_retries: 0,
            dup_credits_absorbed: 0,
            next_cmd_id: 1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LedgerTransferReq {
    worker: String,
    src_id: String,
    to_id: String,
    amount: i64,
    tx_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LedgerCreditMsg {
    tx_id: String,
    amount: i64,
}

pub struct LedgerAccountActor;

impl LedgerAccountActor {
    fn ledger_insert_sql(tx: &PendingLedgerWrite) -> String {
        format!(
            "INSERT INTO ledger_txs (tx_id, src, dst, amount) VALUES ('{}', '{}', '{}', {}) ON CONFLICT (tx_id) DO NOTHING",
            tx.tx_id, tx.src, tx.dst, tx.amount
        )
    }
}

impl Actor for LedgerAccountActor {
    type State = LedgerAccountState;

    fn update(mut state: Self::State, msg: Msg, ctx: &mut Ctx) -> (Self::State, Vec<Cmd>) {
        match msg {
            Msg::Http(req) if req.path == "/transfer" => {
                let Ok(tr) = req.json_body::<LedgerTransferReq>() else {
                    return (
                        state,
                        vec![Cmd::reply_http(req.id, HttpResponse::text(400, "bad req"))],
                    );
                };
                if tr.amount <= 0
                    || state.balance < tr.amount
                    || !state.sent_txs.insert(tr.tx_id.clone())
                {
                    let resp = HttpResponse::json(409, &state);
                    return (state, vec![Cmd::reply_http(req.id, resp)]);
                }
                state.balance -= tr.amount;
                let db_cmd_id = state.next_cmd_id;
                state.next_cmd_id += 1;
                let stream_cmd_id = state.next_cmd_id;
                state.next_cmd_id += 1;

                let write = PendingLedgerWrite {
                    tx_id: tr.tx_id.clone(),
                    src: tr.src_id,
                    dst: tr.to_id.clone(),
                    amount: tr.amount,
                };
                let sql = Self::ledger_insert_sql(&write);
                state.pending_db.insert(db_cmd_id, write);

                let credit_payload = serde_json::to_vec(&LedgerCreditMsg {
                    tx_id: tr.tx_id.clone(),
                    amount: tr.amount,
                })
                .unwrap_or_default();
                let target = ObjectKey::new(tr.worker, "LedgerAccount", tr.to_id);
                let stream_payload =
                    format!(r#"{{"tx_id":"{}","amount":{}}}"#, tr.tx_id, tr.amount).into_bytes();

                (
                    state,
                    vec![
                        Cmd::query_db(db_cmd_id, "bank", sql),
                        Cmd::cast_do(target, credit_payload),
                        Cmd::StreamAppend {
                            id: stream_cmd_id,
                            stream: "transfers".into(),
                            key: tr.tx_id.into_bytes(),
                            tags: BTreeMap::new(),
                            payload: stream_payload,
                        },
                        Cmd::reply_http(req.id, HttpResponse::json(200, &"ok")),
                    ],
                )
            }
            Msg::Cast { payload, .. } | Msg::Actor { payload, .. } => {
                if let Ok(credit) = serde_json::from_slice::<LedgerCreditMsg>(&payload) {
                    #[cfg(feature = "buggy-fuzz")]
                    {
                        // Intentional bug: skips `applied_txs` dedup -> double-credits on duplicate CastDo!
                        state.balance += credit.amount;
                    }
                    #[cfg(not(feature = "buggy-fuzz"))]
                    if state.applied_txs.insert(credit.tx_id) {
                        state.balance += credit.amount;
                    } else {
                        state.dup_credits_absorbed += 1;
                    }
                }
                (state, Vec::new())
            }
            Msg::EffectResult { id, result } => {
                if let Some(pending) = state.pending_db.remove(&id)
                    && matches!(result, EffectOutput::DbErr(_))
                {
                    let tag = format!("retry:{}", pending.tx_id);
                    state.retry_queue.insert(tag.clone(), pending);
                    return (
                        state,
                        vec![Cmd::set_alarm(ctx.now_ms().saturating_add(100), tag)],
                    );
                }
                (state, Vec::new())
            }
            Msg::Alarm { tag, .. } => {
                if let Some(pending) = state.retry_queue.remove(&tag) {
                    state.db_retries += 1;
                    let db_cmd_id = state.next_cmd_id;
                    state.next_cmd_id += 1;
                    let sql = Self::ledger_insert_sql(&pending);
                    state.pending_db.insert(db_cmd_id, pending);
                    return (state, vec![Cmd::query_db(db_cmd_id, "bank", sql)]);
                }
                (state, Vec::new())
            }
            _ => (state, Vec::new()),
        }
    }

    fn view(state: &Self::State, _req: HttpRequest, _ctx: &mut ViewCtx) -> Option<HttpResponse> {
        Some(HttpResponse::json(200, state))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BankLedgerObs {
    pub balances: [i64; 3],
    pub total_sent_txs: usize,
    pub total_applied_txs: usize,
    pub ledger_rows: usize,
    pub stream_events: usize,
    pub db_retries: u64,
    pub dup_credits_absorbed: u64,
    pub next_tx_seq: usize,
}

pub struct BankLedgerFuzzModel;

const ACCOUNTS: [&str; 3] = ["acct-1", "acct-2", "acct-3"];

impl FuzzModel for BankLedgerFuzzModel {
    type Obs = BankLedgerObs;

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
            streams: vec![FuzzStreamSpec {
                name: "transfers".into(),
                partitions: 1,
            }],
            initial_injects: vec![],
            observe: ObserveQuerySpec {
                dos: ACCOUNTS
                    .iter()
                    .map(|id| ObserveDoTarget {
                        class: "LedgerAccount".into(),
                        id: (*id).into(),
                    })
                    .collect(),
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
                PropertyDecl::always(
                    "non_negative",
                    "Non-Negative Balances",
                    "No LedgerAccount DO balance ever drops below 0.",
                ),
                PropertyDecl::always(
                    "no_overcredit",
                    "No Over-Credit Conservation Bound",
                    "Total account balances never exceed initial $600 (catches duplicate credits).",
                ),
                PropertyDecl::eventually(
                    "conservation_and_ledger",
                    "Conservation of Money & Ledger Convergence",
                    "When quiescent, sum of balances == $600 and Mini-Neon ledger_txs count matches committed transfers.",
                ),
                PropertyDecl::sometimes(
                    "transfers_committed",
                    "Multi-Account Transfers Committed",
                    "At least 2 transfers complete across DO + Mini-Neon + Streams.",
                ),
                PropertyDecl::sometimes(
                    "db_retry_recovered",
                    "DB Failure Retry Recovered",
                    "At least one failed/ambiguous QueryDb triggers a retry alarm and converges.",
                ),
                PropertyDecl::sometimes(
                    "dup_cast_absorbed",
                    "Duplicate CastDo Idempotently Absorbed",
                    "At least one duplicated CastDo credit is deduplicated without double-crediting.",
                ),
            ],
            http_mocks: vec![],
        }
    }

    fn observe(world: &WorldView<'_>) -> (Self::Obs, String, String) {
        let s0: LedgerAccountState = world.do_state("LedgerAccount", ACCOUNTS[0]);
        let s1: LedgerAccountState = world.do_state("LedgerAccount", ACCOUNTS[1]);
        let s2: LedgerAccountState = world.do_state("LedgerAccount", ACCOUNTS[2]);
        let balances = [s0.balance, s1.balance, s2.balance];
        let total_sent_txs = s0.sent_txs.len() + s1.sent_txs.len() + s2.sent_txs.len();
        let total_applied_txs = s0.applied_txs.len() + s1.applied_txs.len() + s2.applied_txs.len();
        let db_retries = s0.db_retries + s1.db_retries + s2.db_retries;
        let dup_credits_absorbed =
            s0.dup_credits_absorbed + s1.dup_credits_absorbed + s2.dup_credits_absorbed;

        let ledger_rows = world
            .db_rows("ledger_count")
            .first()
            .and_then(|r| r.first())
            .and_then(|c| c.as_deref())
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        let stream_events = world.stream("transfers").len();

        let obs = BankLedgerObs {
            balances,
            total_sent_txs,
            total_applied_txs,
            ledger_rows,
            stream_events,
            db_retries,
            dup_credits_absorbed,
            next_tx_seq: total_sent_txs + 1,
        };
        let steering_key = format!(
            "inflight={}|sent={}|db={}|retry={}|dup={}",
            world.in_flight_count().min(3),
            total_sent_txs.min(4),
            ledger_rows.min(4),
            db_retries.min(2),
            dup_credits_absorbed.min(2),
        );
        let summary = format!(
            "bal={:?} sent={} applied={} db_rows={} stream={} inflight={}",
            balances,
            total_sent_txs,
            total_applied_txs,
            ledger_rows,
            stream_events,
            world.in_flight_count()
        );
        (obs, steering_key, summary)
    }

    fn check(obs: &Self::Obs, world: &WorldView<'_>, props: &mut PropertyChecks) {
        let sum: i64 = obs.balances.iter().sum();
        props.check(
            "non_negative",
            obs.balances.iter().all(|&b| b >= 0),
            format!("negative balance in {:?}", obs.balances),
        );
        props.check(
            "no_overcredit",
            sum <= 600,
            format!("over-credit detected: sum={sum} > 600 ({:?})", obs.balances),
        );
        if world.is_quiescent() {
            props.check(
                "conservation_and_ledger",
                sum == 600 && obs.ledger_rows == obs.total_sent_txs,
                format!(
                    "quiescent mismatch: sum={sum} (want 600), ledger_rows={} (want {})",
                    obs.ledger_rows, obs.total_sent_txs
                ),
            );
        }
        props.reach(
            "transfers_committed",
            obs.total_applied_txs >= 2 && obs.ledger_rows >= 2 && obs.stream_events >= 1,
        );
        props.reach(
            "db_retry_recovered",
            obs.db_retries >= 1 && obs.ledger_rows >= 1,
        );
        props.reach("dup_cast_absorbed", obs.dup_credits_absorbed >= 1);
    }

    fn action(
        name: &str,
        args: &BTreeMap<String, serde_json::Value>,
        obs: &Self::Obs,
        now_ms: u64,
    ) -> Option<Vec<WorldInject>> {
        if name != "transfer" || obs.total_sent_txs >= 6 {
            return None;
        }
        let src_idx = args.get("src")?.as_u64()? as usize;
        let dst_off = args.get("dst_off")?.as_u64()? as usize;
        let amount = args.get("amount")?.as_i64()?;
        if src_idx >= ACCOUNTS.len() || obs.balances[src_idx] < amount {
            return None;
        }
        let dst_idx = (src_idx + dst_off) % ACCOUNTS.len();
        let tx_id = format!("tx-{}-{}-{}", obs.next_tx_seq, src_idx, now_ms);
        let body = serde_json::to_vec(&LedgerTransferReq {
            worker: "app".into(),
            src_id: ACCOUNTS[src_idx].into(),
            to_id: ACCOUNTS[dst_idx].into(),
            amount,
            tx_id,
        })
        .ok()?;
        let req = HttpRequest::post(obs.next_tx_seq as u64, "/transfer", body);
        Some(vec![WorldInject::DoMsg {
            class: "LedgerAccount".into(),
            id: ACCOUNTS[src_idx].into(),
            msg: Msg::Http(req),
        }])
    }
}
