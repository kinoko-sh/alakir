//! v1 (`Actor`) and v2 (`ElmActor`) counter actors sharing the same logical state schema
//! for Kinoko DST rolling-upgrade, `alakir_manifest()`, and multi-env isolation testing.
//!
//! - Build v1 Wasm: `cargo build -p alakir-do-actors --features sdk-upgrade-v1 --target wasm32-unknown-unknown --release`
//! - Build v2 Wasm: `cargo build -p alakir-do-actors --features sdk-upgrade-v2 --target wasm32-unknown-unknown --release`

use alakir_sdk::{
    Actor, Cmd, Ctx, DoResult, ElmActor, ElmCmd, HttpReply, HttpRequest, HttpResponse, Msg, Reply,
    ViewCtx, actor, do_ref,
};
use serde::{Deserialize, Serialize};

/// Persisted counter state shared across v1 (`impl Actor`, raw CBOR) and v2 (`#[actor] impl ElmActor`,
/// `ElmEnvelope<UpgradeCounterState, _>`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeCounterState {
    pub value: i64,
    pub updates: u64,
    #[serde(default)]
    pub seen_seqs: Vec<u64>,
}

impl UpgradeCounterState {
    fn apply_add(&mut self, seq: u64, delta: i64) {
        if !self.seen_seqs.contains(&seq) {
            self.seen_seqs.push(seq);
            self.value += delta;
            self.updates += 1;
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpgradeAddReq {
    pub seq: u64,
    pub delta: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpgradeCounterReply {
    pub version: String,
    pub worker: String,
    pub value: i64,
    pub updates: u64,
    pub seen_seqs: Vec<u64>,
}

impl UpgradeCounterReply {
    fn from_state(version: &str, worker: &str, s: &UpgradeCounterState) -> Self {
        Self {
            version: version.to_string(),
            worker: worker.to_string(),
            value: s.value,
            updates: s.updates,
            seen_seqs: s.seen_seqs.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CounterV2Call {
    Get,
    Add { seq: u64, delta: i64 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CounterV2Cast {
    Add { seq: u64, delta: i64 },
}

do_ref!(pub CounterV2, class = "Counter", call = CounterV2Call => UpgradeCounterReply, cast = CounterV2Cast);

// ── v1: Classic `impl Actor` (raw CBOR state, no `ElmEnvelope`, no manifest `needs`) ──

pub struct LegacyCounterV1;

impl Actor for LegacyCounterV1 {
    type State = UpgradeCounterState;

    fn update(mut state: Self::State, msg: Msg, ctx: &mut Ctx) -> (Self::State, Vec<Cmd>) {
        match msg {
            Msg::Http(req) => match (req.method.as_str(), req.path.as_str()) {
                ("POST", "/add") => match req.json_body::<UpgradeAddReq>() {
                    Ok(body) => {
                        state.apply_add(body.seq, body.delta);
                        let reply = UpgradeCounterReply::from_state("v1", ctx.worker(), &state);
                        (
                            state,
                            vec![Cmd::reply_http(req.id, HttpResponse::json(200, &reply))],
                        )
                    }
                    Err(e) => (
                        state,
                        vec![Cmd::reply_http(
                            req.id,
                            HttpResponse::text(400, format!("bad body: {e}")),
                        )],
                    ),
                },
                ("GET", "/count") => {
                    let reply = UpgradeCounterReply::from_state("v1", ctx.worker(), &state);
                    (
                        state,
                        vec![Cmd::reply_http(req.id, HttpResponse::json(200, &reply))],
                    )
                }
                _ => (
                    state,
                    vec![Cmd::reply_http(
                        req.id,
                        HttpResponse::text(404, "not found"),
                    )],
                ),
            },
            _ => (state, Vec::new()),
        }
    }

    fn view(state: &Self::State, _req: HttpRequest, ctx: &mut ViewCtx) -> Option<HttpResponse> {
        let reply = UpgradeCounterReply::from_state("v1", ctx.worker(), state);
        Some(HttpResponse::json(200, &reply))
    }
}

pub struct LegacyEdgeV1;

impl Actor for LegacyEdgeV1 {
    type State = ();

    fn update(_state: (), msg: Msg, ctx: &mut Ctx) -> ((), Vec<Cmd>) {
        match msg {
            Msg::Http(req) => {
                let body = serde_json::json!({
                    "edge_version": "v1",
                    "worker": ctx.worker(),
                    "secret_set": ctx.secret("API_TOKEN").is_some(),
                });
                (
                    (),
                    vec![Cmd::reply_http(req.id, HttpResponse::json(200, &body))],
                )
            }
            _ => ((), Vec::new()),
        }
    }
}

// ── v2: True Elm `#[actor] impl ElmActor` (`ElmEnvelope`, `DoRef`, `ctx.worker()`, `ctx.secret()`) ──

#[derive(alakir_sdk::Msg)]
pub enum CounterV2Msg {
    #[http("POST /add")]
    AddHttp {
        #[body]
        body: UpgradeAddReq,
        reply: HttpReply,
    },
    #[http("GET /count")]
    GetHttp(HttpReply),
    #[call]
    Call(CounterV2Call, Reply<UpgradeCounterReply>),
    #[cast]
    Cast(CounterV2Cast),
}

pub struct ElmCounterV2;

#[actor]
impl ElmActor for ElmCounterV2 {
    type State = UpgradeCounterState;
    type Msg = CounterV2Msg;

    fn update(
        mut state: Self::State,
        msg: Self::Msg,
        ctx: &mut Ctx,
    ) -> (Self::State, ElmCmd<Self::Msg>) {
        match msg {
            CounterV2Msg::AddHttp { body, reply } => {
                state.apply_add(body.seq, body.delta);
                let out = UpgradeCounterReply::from_state("v2", ctx.worker(), &state);
                (state, reply.json(200, &out))
            }
            CounterV2Msg::GetHttp(reply) => {
                let out = UpgradeCounterReply::from_state("v2", ctx.worker(), &state);
                (state, reply.json(200, &out))
            }
            CounterV2Msg::Call(req, reply) => {
                match req {
                    CounterV2Call::Get => {}
                    CounterV2Call::Add { seq, delta } => state.apply_add(seq, delta),
                }
                let out = UpgradeCounterReply::from_state("v2", ctx.worker(), &state);
                (state, reply.send(&out))
            }
            CounterV2Msg::Cast(CounterV2Cast::Add { seq, delta }) => {
                state.apply_add(seq, delta);
                (state, ElmCmd::none())
            }
        }
    }

    fn view(state: &Self::State, _req: HttpRequest, ctx: &mut ViewCtx) -> Option<HttpResponse> {
        let out = UpgradeCounterReply::from_state("v2", ctx.worker(), state);
        Some(HttpResponse::json(200, &out))
    }
}

#[derive(alakir_sdk::Msg)]
pub enum EdgeV2Msg {
    #[http("GET /counter/{id}")]
    GetCounter { id: String, reply: HttpReply },
    #[http("GET /whoami")]
    Whoami(HttpReply),
    #[http_fallback]
    NotFound(HttpReply),
    #[effect]
    CounterReplied {
        reply: HttpReply,
        res: DoResult<UpgradeCounterReply>,
    },
}

pub struct ElmEdgeV2;

#[actor]
impl ElmActor for ElmEdgeV2 {
    type State = ();
    type Msg = EdgeV2Msg;

    fn update(_state: (), msg: Self::Msg, ctx: &mut Ctx) -> ((), ElmCmd<Self::Msg>) {
        match msg {
            EdgeV2Msg::GetCounter { id, reply } => (
                (),
                ctx.do_call::<CounterV2>(id, &CounterV2Call::Get)
                    .timeout_ms(5_000)
                    .then(EdgeV2Msg::on_counter_replied(reply)),
            ),
            EdgeV2Msg::Whoami(reply) => (
                (),
                reply.json(
                    200,
                    &serde_json::json!({
                        "edge_version": "v2",
                        "worker": ctx.worker(),
                        "secret": ctx.secret("API_TOKEN"),
                    }),
                ),
            ),
            EdgeV2Msg::NotFound(reply) => ((), reply.text(404, "not found")),
            EdgeV2Msg::CounterReplied { reply, res } => match res {
                Ok(counter) => (
                    (),
                    reply.json(
                        200,
                        &serde_json::json!({
                            "edge_version": "v2",
                            "worker": ctx.worker(),
                            "secret": ctx.secret("API_TOKEN"),
                            "counter": counter,
                        }),
                    ),
                ),
                Err(e) => ((), reply.text(502, format!("counter call failed: {e}"))),
            },
        }
    }
}
