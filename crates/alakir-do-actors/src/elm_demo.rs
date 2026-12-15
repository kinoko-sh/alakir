//! Reference True Elm actors built with `#[derive(alakir_sdk::Msg)]`, `#[alakir_sdk::actor]`,
//! `DoRef`, and `ElmCmd<Msg>` — demonstrating zero `next_id`/`PendingEffect` boilerplate and
//! stateless `State = ()` multi-turn Request Workers.

use alakir_sdk::{
    Ctx, DbResult, DoResult, ElmActor, ElmCmd, HttpReply, HttpRequest, HttpResponse, Msg, Reply,
    ViewCtx, actor, do_ref,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CounterCall {
    Get,
    Add(i64),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CounterCast {
    Bump(i64),
}

do_ref!(pub ElmCounter, call = CounterCall => i64, cast = CounterCast);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElmCounterState {
    pub value: i64,
    pub resets: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddBody {
    pub delta: i64,
}

#[derive(Msg)]
pub enum ElmCounterMsg {
    #[http("GET /count")]
    GetHttp(HttpReply),
    #[http("POST /add")]
    AddHttp {
        #[body]
        body: AddBody,
        reply: HttpReply,
    },
    #[call]
    Call(CounterCall, Reply<i64>),
    #[cast]
    Cast(CounterCast),
    #[alarm("reset")]
    Reset,
}

pub struct ElmCounterActor;

#[actor]
impl ElmActor for ElmCounterActor {
    type State = ElmCounterState;
    type Msg = ElmCounterMsg;

    fn update(
        mut state: Self::State,
        msg: Self::Msg,
        ctx: &mut Ctx,
    ) -> (Self::State, ElmCmd<Self::Msg>) {
        match msg {
            ElmCounterMsg::GetHttp(reply) => (state.clone(), reply.json(200, &state)),
            ElmCounterMsg::AddHttp { body, reply } => {
                state.value += body.delta;
                ctx.info(format!("elm counter -> {}", state.value));
                let cmd = reply.json(200, &state);
                (state, cmd)
            }
            ElmCounterMsg::Call(CounterCall::Get, reply) => {
                let v = state.value;
                (state, reply.send(&v))
            }
            ElmCounterMsg::Call(CounterCall::Add(delta), reply) => {
                state.value += delta;
                let v = state.value;
                (state, reply.send(&v))
            }
            ElmCounterMsg::Cast(CounterCast::Bump(delta)) => {
                state.value += delta;
                (state, ElmCmd::none())
            }
            ElmCounterMsg::Reset => {
                state.value = 0;
                state.resets += 1;
                (state, ElmCmd::none())
            }
        }
    }

    fn view(state: &Self::State, _req: HttpRequest, _ctx: &mut ViewCtx) -> Option<HttpResponse> {
        Some(HttpResponse::json(200, state))
    }
}

/// Stateless (`State = ()`) multi-turn Request Worker using `#[effect]` continuations instead of
/// a manual `PendingUi` state struct.
#[derive(Msg)]
pub enum ElmEdgeMsg {
    #[http("GET /counters/{id}")]
    GetCounter { id: String, reply: HttpReply },
    #[http("GET /query/{term}")]
    QueryTerm { term: String, reply: HttpReply },
    #[http_fallback]
    Fallback(HttpReply),
    #[effect]
    GotCounter {
        reply: HttpReply,
        res: DoResult<i64>,
    },
    #[effect]
    GotRows { reply: HttpReply, res: DbResult },
}

pub struct ElmEdgeActor;

#[actor]
impl ElmActor for ElmEdgeActor {
    type State = ();
    type Msg = ElmEdgeMsg;

    fn update((): (), msg: Self::Msg, ctx: &mut Ctx) -> ((), ElmCmd<Self::Msg>) {
        match msg {
            ElmEdgeMsg::GetCounter { id, reply } => (
                (),
                ctx.do_call::<ElmCounter>(id, &CounterCall::Get)
                    .timeout_ms(3_000)
                    .then(ElmEdgeMsg::on_got_counter(reply)),
            ),
            ElmEdgeMsg::GotCounter { reply, res } => match res {
                Ok(val) => ((), reply.json(200, &serde_json::json!({ "value": val }))),
                Err(e) => ((), reply.text(502, e.0)),
            },
            ElmEdgeMsg::QueryTerm { term, reply } => (
                (),
                ctx.db("main")
                    .query("SELECT word FROM entries WHERE reading = $1")
                    .param(alakir_sdk::SqlParam::Text(term))
                    .then(ElmEdgeMsg::on_got_rows(reply)),
            ),
            ElmEdgeMsg::GotRows { reply, res } => match res {
                Ok(rows) => ((), reply.json(200, &rows.rows)),
                Err(e) => ((), reply.text(500, e.0)),
            },
            ElmEdgeMsg::Fallback(reply) => ((), reply.text(404, "not found")),
        }
    }
}
