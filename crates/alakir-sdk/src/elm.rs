//! True Elm `Cmd<Msg>` layer for Alakir Durable Objects, Workflows, and Request Workers.
//!
//! - ONE flat domain `Msg` enum (`#[derive(alakir_sdk::Msg)]`) for HTTP, Call, Cast, Alarm, and
//!   async Effect continuations.
//! - ONE pure `update(state, msg, ctx) -> (state, ElmCmd<Msg>)`.
//! - Transparent CBOR [`ElmEnvelope`] stores `next_id` and typed continuations in actor state so
//!   actors never manage raw `u64` effect IDs or `BTreeMap<u64, PendingEffect>`.

use std::collections::BTreeMap;
use std::fmt;
use std::marker::PhantomData;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::{
    Cmd, Ctx, EffectOutput, HttpRequest, HttpResponse, Msg, ObjectKey, SqlParam, StepContext,
    ViewContext, ViewCtx,
};

// ── Typed Reply Tokens ────────────────────────────────────────────────────────

/// Typed, serializable token representing an inbound `Msg::Call` waiting for a reply.
///
/// Can be stored inside an `#[effect]` continuation across async turns and DO hibernations.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent, bound = "")]
pub struct Reply<T> {
    pub call_id: u64,
    #[serde(skip)]
    _marker: PhantomData<fn() -> T>,
}

impl<T> Clone for Reply<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for Reply<T> {}

impl<T> Reply<T> {
    pub fn new(call_id: u64) -> Self {
        Self {
            call_id,
            _marker: PhantomData,
        }
    }

    /// Reply with raw bytes.
    pub fn send_bytes<M: ElmMsg>(self, bytes: impl Into<Vec<u8>>) -> ElmCmd<M> {
        ElmCmd::raw(Cmd::reply_call(self.call_id, bytes))
    }
}

impl<T: Serialize> Reply<T> {
    /// JSON-encode `val` and reply to the caller.
    pub fn send<M: ElmMsg>(self, val: &T) -> ElmCmd<M> {
        let bytes = serde_json::to_vec(val).unwrap_or_default();
        ElmCmd::raw(Cmd::reply_call(self.call_id, bytes))
    }
}

/// Typed, serializable token representing an inbound `Msg::Http` waiting for an HTTP response.
///
/// Can be carried inside `#[effect]` continuations so stateless Request Workers need zero manual
/// `PendingUi` / `req_id` state structs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct HttpReply {
    pub req_id: u64,
}

impl HttpReply {
    pub fn new(req_id: u64) -> Self {
        Self { req_id }
    }

    pub fn response<M: ElmMsg>(self, resp: HttpResponse) -> ElmCmd<M> {
        ElmCmd::raw(Cmd::reply_http(self.req_id, resp))
    }

    pub fn status<M: ElmMsg>(self, status: u16) -> ElmCmd<M> {
        self.response(HttpResponse::status(status))
    }

    pub fn text<M: ElmMsg>(self, status: u16, body: impl Into<String>) -> ElmCmd<M> {
        self.response(HttpResponse::text(status, body))
    }

    pub fn html<M: ElmMsg>(self, status: u16, body: impl Into<String>) -> ElmCmd<M> {
        self.response(HttpResponse::html(status, body))
    }

    pub fn json<M: ElmMsg, T: Serialize>(self, status: u16, val: &T) -> ElmCmd<M> {
        self.response(HttpResponse::json(status, val))
    }

    pub fn redirect<M: ElmMsg>(self, status: u16, location: impl Into<String>) -> ElmCmd<M> {
        let mut headers = BTreeMap::new();
        headers.insert("location".into(), location.into());
        self.response(HttpResponse {
            status,
            headers,
            body: Vec::new(),
        })
    }
}

// ── Typed Cross-DO Protocol Reference ─────────────────────────────────────────

/// Shared compile-time protocol contract for a Durable Object / Workflow class.
///
/// Define once in a shared protocol crate (e.g. `app-proto`) and use across Wasm workers, DOs,
/// and native Rust jobs / fuzz models via [`Ctx::do_call`] and [`Ctx::do_cast`].
pub trait DoRef {
    const CLASS: &'static str;
    type Call: Serialize + DeserializeOwned;
    type Reply: Serialize + DeserializeOwned;
    type Cast: Serialize + DeserializeOwned;
}

/// Concisely define a [`DoRef`] marker struct.
///
/// ```ignore
/// alakir_sdk::do_ref!(Catalog, call = CatalogQuery => CatalogReply);
/// alakir_sdk::do_ref!(Index, call = IndexQuery => Vec<SessionSummary>, cast = IndexMsg);
/// alakir_sdk::do_ref!(Session, cast = SessionMsg);
/// ```
#[macro_export]
macro_rules! do_ref {
    ($vis:vis $name:ident, call = $call:ty => $reply:ty, cast = $cast:ty $(,)?) => {
        $vis struct $name;
        impl $crate::DoRef for $name {
            const CLASS: &'static str = stringify!($name);
            type Call = $call;
            type Reply = $reply;
            type Cast = $cast;
        }
    };
    ($vis:vis $name:ident, call = $call:ty => $reply:ty $(,)?) => {
        $crate::do_ref!($vis $name, call = $call => $reply, cast = ());
    };
    ($vis:vis $name:ident, cast = $cast:ty $(,)?) => {
        $crate::do_ref!($vis $name, call = () => (), cast = $cast);
    };
    ($vis:vis $name:ident, class = $class:literal, call = $call:ty => $reply:ty, cast = $cast:ty $(,)?) => {
        $vis struct $name;
        impl $crate::DoRef for $name {
            const CLASS: &'static str = $class;
            type Call = $call;
            type Reply = $reply;
            type Cast = $cast;
        }
    };
}

// ── Typed Effect Result Types ─────────────────────────────────────────────────

macro_rules! define_effect_err {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        pub struct $name(pub String);

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl std::error::Error for $name {}

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl From<String> for $name {
            fn from(s: String) -> Self {
                Self(s)
            }
        }
    };
}

define_effect_err!(DbError, "Error returned from `Cmd::QueryDb`.");
define_effect_err!(HttpError, "Error returned from `Cmd::HttpFetch`.");
define_effect_err!(
    DoError,
    "Error returned from `Cmd::CallDo` (or reply decoding)."
);
define_effect_err!(DoRawError, "Error returned from raw-bytes `Cmd::CallDo`.");
define_effect_err!(
    CasError,
    "Error returned from `Cmd::CasPut` / `CasGet` / `ReadAsset`."
);
define_effect_err!(
    LeaseError,
    "Error returned from `Cmd::AcquireLease` / `RenewLease` / `ReleaseLease`."
);
define_effect_err!(StreamError, "Error returned from `Cmd::StreamAppend`.");
define_effect_err!(JobError, "Error returned from `Cmd::RunJob`.");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbRows {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpFetchResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpFetchResponse {
    pub fn text(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.body)
    }

    pub fn json<T: DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
        serde_json::from_slice(&self.body)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasDigestStr(pub String);

impl AsRef<str> for CasDigestStr {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CasDigestStr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasObject {
    pub data: Vec<u8>,
    pub content_type: Option<String>,
}

impl CasObject {
    pub fn text(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.data)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeaseOutcome {
    Acquired {
        name: String,
        holder: String,
        fence_token: u64,
        expires_at_ms: u64,
    },
    Released,
    Conflict,
    Stale {
        high_water_mark: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamOffset {
    pub partition: u32,
    pub offset: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobStarted {
    pub job_run_id: u64,
}

pub type DbResult = Result<DbRows, DbError>;
pub type HttpResult = Result<HttpFetchResponse, HttpError>;
pub type DoResult<T> = Result<T, DoError>;
pub type DoBytesResult = Result<Vec<u8>, DoRawError>;
pub type CasPutResult = Result<CasDigestStr, CasError>;
pub type CasGetResult = Result<Option<CasObject>, CasError>;
pub type LeaseResult = Result<LeaseOutcome, LeaseError>;
pub type StreamResult = Result<StreamOffset, StreamError>;
pub type JobResult = Result<JobStarted, JobError>;

/// Converts a raw host [`EffectOutput`] into the typed result field of an `#[effect]` `Msg` variant.
pub trait FromEffectOutput: Sized {
    fn from_effect_output(output: EffectOutput) -> Self;
}

impl FromEffectOutput for EffectOutput {
    fn from_effect_output(output: EffectOutput) -> Self {
        output
    }
}

impl FromEffectOutput for DbResult {
    fn from_effect_output(output: EffectOutput) -> Self {
        match output {
            EffectOutput::DbRows { columns, rows } => Ok(DbRows { columns, rows }),
            EffectOutput::DbErr(e) => Err(DbError(e)),
            other => Err(DbError(format!("unexpected effect output: {other:?}"))),
        }
    }
}

impl FromEffectOutput for HttpResult {
    fn from_effect_output(output: EffectOutput) -> Self {
        match output {
            EffectOutput::Http {
                status,
                headers,
                body,
            } => Ok(HttpFetchResponse {
                status,
                headers,
                body,
            }),
            EffectOutput::HttpErr(e) => Err(HttpError(e)),
            other => Err(HttpError(format!("unexpected effect output: {other:?}"))),
        }
    }
}

impl<T: DeserializeOwned> FromEffectOutput for DoResult<T> {
    fn from_effect_output(output: EffectOutput) -> Self {
        match output {
            EffectOutput::DoReply { payload } => serde_json::from_slice(&payload)
                .map_err(|e| DoError(format!("decode DO reply: {e}"))),
            EffectOutput::DoErr(e) => Err(DoError(e)),
            other => Err(DoError(format!("unexpected effect output: {other:?}"))),
        }
    }
}

impl FromEffectOutput for DoBytesResult {
    fn from_effect_output(output: EffectOutput) -> Self {
        match output {
            EffectOutput::DoReply { payload } => Ok(payload),
            EffectOutput::DoErr(e) => Err(DoRawError(e)),
            other => Err(DoRawError(format!("unexpected effect output: {other:?}"))),
        }
    }
}

impl FromEffectOutput for CasPutResult {
    fn from_effect_output(output: EffectOutput) -> Self {
        match output {
            EffectOutput::CasPutOk { digest } => Ok(CasDigestStr(digest)),
            EffectOutput::CasErr(e) => Err(CasError(e)),
            other => Err(CasError(format!("unexpected effect output: {other:?}"))),
        }
    }
}

impl FromEffectOutput for CasGetResult {
    fn from_effect_output(output: EffectOutput) -> Self {
        match output {
            EffectOutput::CasBytes { data, content_type } => {
                Ok(Some(CasObject { data, content_type }))
            }
            EffectOutput::CasNotFound => Ok(None),
            EffectOutput::CasErr(e) => Err(CasError(e)),
            other => Err(CasError(format!("unexpected effect output: {other:?}"))),
        }
    }
}

impl FromEffectOutput for LeaseResult {
    fn from_effect_output(output: EffectOutput) -> Self {
        match output {
            EffectOutput::LeaseOk {
                name,
                holder,
                fence_token,
                expires_at_ms,
            } => Ok(LeaseOutcome::Acquired {
                name,
                holder,
                fence_token,
                expires_at_ms,
            }),
            EffectOutput::LeaseReleased => Ok(LeaseOutcome::Released),
            EffectOutput::LeaseConflict => Ok(LeaseOutcome::Conflict),
            EffectOutput::LeaseStale { high_water_mark } => {
                Ok(LeaseOutcome::Stale { high_water_mark })
            }
            EffectOutput::LeaseErr(e) => Err(LeaseError(e)),
            other => Err(LeaseError(format!("unexpected effect output: {other:?}"))),
        }
    }
}

impl FromEffectOutput for StreamResult {
    fn from_effect_output(output: EffectOutput) -> Self {
        match output {
            EffectOutput::StreamOffset { partition, offset } => {
                Ok(StreamOffset { partition, offset })
            }
            EffectOutput::StreamErr(e) => Err(StreamError(e)),
            other => Err(StreamError(format!("unexpected effect output: {other:?}"))),
        }
    }
}

impl FromEffectOutput for JobResult {
    fn from_effect_output(output: EffectOutput) -> Self {
        match output {
            EffectOutput::JobStarted { job_run_id } => Ok(JobStarted { job_run_id }),
            EffectOutput::JobErr(e) => Err(JobError(e)),
            other => Err(JobError(format!("unexpected effect output: {other:?}"))),
        }
    }
}

// ── ElmMsg, Expect, ElmCmd, ElmActor ──────────────────────────────────────────

/// Result of decoding an inbound wire [`Msg`] into a domain `ElmMsg`.
pub enum DecodedMsg<M> {
    /// Decoded domain message to deliver to `ElmActor::update`.
    Msg(M),
    /// Immediate wire commands to emit without invoking `update` (e.g. automatic 400 on bad JSON).
    Immediate(Vec<Cmd>),
    /// Unhandled inbound message — ignore with no state mutation.
    Ignore,
}

/// Domain message trait derived by `#[derive(alakir_sdk::Msg)]`.
pub trait ElmMsg: Sized {
    type Continuation: Serialize + DeserializeOwned;

    fn from_msg(raw: Msg) -> DecodedMsg<Self>;

    fn from_effect(cont: Self::Continuation, output: EffectOutput) -> Self;
}

/// Compile-time typed continuation produced by `MyMsg::on_<variant>(...)`.
pub struct Expect<M: ElmMsg, R> {
    pub(crate) cont: M::Continuation,
    _marker: PhantomData<fn(R) -> M>,
}

impl<M: ElmMsg, R> Expect<M, R> {
    pub fn new(cont: M::Continuation) -> Self {
        Self {
            cont,
            _marker: PhantomData,
        }
    }
}

enum ElmAction<C> {
    Raw(Cmd),
    Tracked {
        cont: C,
        build: Box<dyn FnOnce(u64) -> Cmd>,
    },
}

/// Pure, composable command returned by `ElmActor::update`.
///
/// Carries both immediate commands (`ReplyHttp`, `ReplyCall`, `CastDo`, `SetAlarm`, `DestroySelf`)
/// and tracked async effects whose continuations are serialized transparently in [`ElmEnvelope`].
pub struct ElmCmd<M: ElmMsg> {
    actions: Vec<ElmAction<M::Continuation>>,
}

impl<M: ElmMsg> Default for ElmCmd<M> {
    fn default() -> Self {
        Self::none()
    }
}

impl<M: ElmMsg> ElmCmd<M> {
    pub fn none() -> Self {
        Self {
            actions: Vec::new(),
        }
    }

    pub fn raw(cmd: Cmd) -> Self {
        Self {
            actions: vec![ElmAction::Raw(cmd)],
        }
    }

    pub fn all(cmds: impl IntoIterator<Item = Self>) -> Self {
        let mut actions = Vec::new();
        for c in cmds {
            actions.extend(c.actions);
        }
        Self { actions }
    }

    pub fn and(mut self, other: Self) -> Self {
        self.actions.extend(other.actions);
        self
    }

    pub fn push(&mut self, other: Self) {
        self.actions.extend(other.actions);
    }

    pub fn is_empty(&self) -> bool {
        self.actions.is_empty()
    }

    pub fn set_alarm(fire_at_ms: u64, tag: impl Into<String>) -> Self {
        Self::raw(Cmd::set_alarm(fire_at_ms, tag))
    }

    pub fn cancel_alarm(tag: impl Into<String>) -> Self {
        Self::raw(Cmd::cancel_alarm(tag))
    }

    pub fn cas_pin(digest: impl Into<String>) -> Self {
        Self::raw(Cmd::CasPin {
            digest: digest.into(),
        })
    }

    pub fn cas_unpin(digest: impl Into<String>) -> Self {
        Self::raw(Cmd::CasUnpin {
            digest: digest.into(),
        })
    }

    pub fn destroy_self() -> Self {
        Self::raw(Cmd::destroy_self())
    }

    fn tracked<R>(expect: Expect<M, R>, build: impl FnOnce(u64) -> Cmd + 'static) -> Self {
        Self {
            actions: vec![ElmAction::Tracked {
                cont: expect.cont,
                build: Box::new(build),
            }],
        }
    }

    pub(crate) fn materialize(
        self,
        next_id: &mut u64,
        pending: &mut BTreeMap<u64, M::Continuation>,
    ) -> Vec<Cmd> {
        let mut out = Vec::with_capacity(self.actions.len());
        for action in self.actions {
            match action {
                ElmAction::Raw(cmd) => out.push(cmd),
                ElmAction::Tracked { cont, build } => {
                    loop {
                        *next_id = next_id.wrapping_add(1).max(1);
                        if !pending.contains_key(next_id) {
                            break;
                        }
                    }
                    let id = *next_id;
                    pending.insert(id, cont);
                    out.push(build(id));
                }
            }
        }
        out
    }
}

impl<M: ElmMsg> FromIterator<ElmCmd<M>> for ElmCmd<M> {
    fn from_iter<T: IntoIterator<Item = ElmCmd<M>>>(iter: T) -> Self {
        Self::all(iter)
    }
}

impl<M: ElmMsg> Extend<ElmCmd<M>> for ElmCmd<M> {
    fn extend<T: IntoIterator<Item = ElmCmd<M>>>(&mut self, iter: T) {
        for c in iter {
            self.actions.extend(c.actions);
        }
    }
}

// ── Fluent Effect Builders on `Ctx` ───────────────────────────────────────────

pub struct DbQueryBuilder {
    db: String,
    branch: Option<String>,
    sql: String,
    params: Vec<SqlParam>,
}

impl DbQueryBuilder {
    pub fn branch(mut self, branch: impl Into<String>) -> Self {
        self.branch = Some(branch.into());
        self
    }

    pub fn params(mut self, params: impl IntoIterator<Item = SqlParam>) -> Self {
        self.params = params.into_iter().collect();
        self
    }

    pub fn param(mut self, param: SqlParam) -> Self {
        self.params.push(param);
        self
    }

    pub fn then<M: ElmMsg>(self, expect: Expect<M, DbResult>) -> ElmCmd<M> {
        let DbQueryBuilder {
            db,
            branch,
            sql,
            params,
        } = self;
        ElmCmd::tracked(expect, move |id| Cmd::QueryDb {
            id,
            db,
            branch,
            sql,
            params,
        })
    }
}

pub struct DbHandle {
    db: String,
}

impl DbHandle {
    pub fn query(self, sql: impl Into<String>) -> DbQueryBuilder {
        DbQueryBuilder {
            db: self.db,
            branch: None,
            sql: sql.into(),
            params: Vec::new(),
        }
    }
}

pub struct DoCallBuilder<R> {
    target: ObjectKey,
    payload: Vec<u8>,
    timeout_ms: Option<u64>,
    _reply: PhantomData<fn() -> R>,
}

impl<R> DoCallBuilder<R> {
    pub fn on_worker(mut self, worker: impl Into<String>) -> Self {
        self.target.worker = worker.into();
        self
    }

    pub fn timeout_ms(mut self, ms: u64) -> Self {
        self.timeout_ms = Some(ms);
        self
    }

    pub fn then<M: ElmMsg>(self, expect: Expect<M, DoResult<R>>) -> ElmCmd<M> {
        let DoCallBuilder {
            target,
            payload,
            timeout_ms,
            ..
        } = self;
        ElmCmd::tracked(expect, move |id| Cmd::CallDo {
            id,
            target,
            payload,
            timeout_ms,
        })
    }
}

pub struct DoCallRawBuilder {
    target: ObjectKey,
    payload: Vec<u8>,
    timeout_ms: Option<u64>,
}

impl DoCallRawBuilder {
    pub fn on_worker(mut self, worker: impl Into<String>) -> Self {
        self.target.worker = worker.into();
        self
    }

    pub fn timeout_ms(mut self, ms: u64) -> Self {
        self.timeout_ms = Some(ms);
        self
    }

    pub fn then<M: ElmMsg>(self, expect: Expect<M, DoBytesResult>) -> ElmCmd<M> {
        let DoCallRawBuilder {
            target,
            payload,
            timeout_ms,
        } = self;
        ElmCmd::tracked(expect, move |id| Cmd::CallDo {
            id,
            target,
            payload,
            timeout_ms,
        })
    }
}

pub struct HttpFetchBuilder {
    method: String,
    url: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
    timeout_ms: Option<u64>,
}

impl HttpFetchBuilder {
    pub fn header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.headers.insert(k.into(), v.into());
        self
    }

    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    pub fn json_body<T: Serialize>(mut self, val: &T) -> Self {
        self.headers
            .entry("content-type".into())
            .or_insert_with(|| "application/json".into());
        self.body = serde_json::to_vec(val).unwrap_or_default();
        self
    }

    pub fn timeout_ms(mut self, ms: u64) -> Self {
        self.timeout_ms = Some(ms);
        self
    }

    pub fn then<M: ElmMsg>(self, expect: Expect<M, HttpResult>) -> ElmCmd<M> {
        let HttpFetchBuilder {
            method,
            url,
            headers,
            body,
            timeout_ms,
        } = self;
        ElmCmd::tracked(expect, move |id| Cmd::HttpFetch {
            id,
            method,
            url,
            headers,
            body,
            timeout_ms,
            detached: false,
        })
    }

    /// Fire-and-forget (`waitUntil`), delivering no effect result.
    pub fn detached<M: ElmMsg>(self) -> ElmCmd<M> {
        ElmCmd::raw(Cmd::HttpFetch {
            id: 0,
            method: self.method,
            url: self.url,
            headers: self.headers,
            body: self.body,
            timeout_ms: self.timeout_ms,
            detached: true,
        })
    }
}

pub struct CasPutBuilder {
    data: Vec<u8>,
}

impl CasPutBuilder {
    pub fn then<M: ElmMsg>(self, expect: Expect<M, CasPutResult>) -> ElmCmd<M> {
        let data = self.data;
        ElmCmd::tracked(expect, move |id| Cmd::CasPut { id, data })
    }
}

pub struct CasGetBuilder {
    digest: String,
}

impl CasGetBuilder {
    pub fn then<M: ElmMsg>(self, expect: Expect<M, CasGetResult>) -> ElmCmd<M> {
        let digest = self.digest;
        ElmCmd::tracked(expect, move |id| Cmd::CasGet { id, digest })
    }
}

pub struct ReadAssetBuilder {
    path: String,
}

impl ReadAssetBuilder {
    pub fn then<M: ElmMsg>(self, expect: Expect<M, CasGetResult>) -> ElmCmd<M> {
        let path = self.path;
        ElmCmd::tracked(expect, move |id| Cmd::ReadAsset { id, path })
    }
}

pub struct LeaseHandle {
    name: String,
}

impl LeaseHandle {
    pub fn acquire(self, holder: impl Into<String>, ttl_ms: u64) -> LeaseOpBuilder {
        LeaseOpBuilder::Acquire {
            name: self.name,
            holder: holder.into(),
            ttl_ms,
            generation: None,
        }
    }

    pub fn acquire_monotonic(
        self,
        holder: impl Into<String>,
        ttl_ms: u64,
        generation: u64,
    ) -> LeaseOpBuilder {
        LeaseOpBuilder::Acquire {
            name: self.name,
            holder: holder.into(),
            ttl_ms,
            generation: Some(generation),
        }
    }

    pub fn renew(self, holder: impl Into<String>, fence_token: u64, ttl_ms: u64) -> LeaseOpBuilder {
        LeaseOpBuilder::Renew {
            name: self.name,
            holder: holder.into(),
            fence_token,
            ttl_ms,
        }
    }

    pub fn release(self, holder: impl Into<String>, fence_token: u64) -> LeaseOpBuilder {
        LeaseOpBuilder::Release {
            name: self.name,
            holder: holder.into(),
            fence_token,
        }
    }
}

pub enum LeaseOpBuilder {
    Acquire {
        name: String,
        holder: String,
        ttl_ms: u64,
        generation: Option<u64>,
    },
    Renew {
        name: String,
        holder: String,
        fence_token: u64,
        ttl_ms: u64,
    },
    Release {
        name: String,
        holder: String,
        fence_token: u64,
    },
}

impl LeaseOpBuilder {
    pub fn then<M: ElmMsg>(self, expect: Expect<M, LeaseResult>) -> ElmCmd<M> {
        ElmCmd::tracked(expect, move |id| match self {
            LeaseOpBuilder::Acquire {
                name,
                holder,
                ttl_ms,
                generation,
            } => Cmd::AcquireLease {
                id,
                name,
                holder,
                ttl_ms,
                generation,
            },
            LeaseOpBuilder::Renew {
                name,
                holder,
                fence_token,
                ttl_ms,
            } => Cmd::RenewLease {
                id,
                name,
                holder,
                fence_token,
                ttl_ms,
            },
            LeaseOpBuilder::Release {
                name,
                holder,
                fence_token,
            } => Cmd::ReleaseLease {
                id,
                name,
                holder,
                fence_token,
            },
        })
    }
}

pub struct StreamAppendBuilder {
    stream: String,
    key: Vec<u8>,
    tags: BTreeMap<String, String>,
    payload: Vec<u8>,
}

impl StreamAppendBuilder {
    pub fn tag(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.tags.insert(k.into(), v.into());
        self
    }

    pub fn then<M: ElmMsg>(self, expect: Expect<M, StreamResult>) -> ElmCmd<M> {
        let StreamAppendBuilder {
            stream,
            key,
            tags,
            payload,
        } = self;
        ElmCmd::tracked(expect, move |id| Cmd::StreamAppend {
            id,
            stream,
            key,
            tags,
            payload,
        })
    }
}

pub struct StreamHandle {
    stream: String,
}

impl StreamHandle {
    pub fn append(
        self,
        key: impl Into<Vec<u8>>,
        payload: impl Into<Vec<u8>>,
    ) -> StreamAppendBuilder {
        StreamAppendBuilder {
            stream: self.stream,
            key: key.into(),
            tags: BTreeMap::new(),
            payload: payload.into(),
        }
    }
}

pub struct JobRunBuilder {
    job: String,
    env: BTreeMap<String, String>,
}

impl JobRunBuilder {
    pub fn env(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.env.insert(k.into(), v.into());
        self
    }

    pub fn envs(mut self, env: BTreeMap<String, String>) -> Self {
        self.env.extend(env);
        self
    }

    pub fn then<M: ElmMsg>(self, expect: Expect<M, JobResult>) -> ElmCmd<M> {
        let JobRunBuilder { job, env } = self;
        ElmCmd::tracked(expect, move |id| Cmd::RunJob { id, job, env })
    }
}

impl Ctx {
    /// Start a Mini-Neon SQL query against a logical (or physical) database name.
    pub fn db(&self, name: impl Into<String>) -> DbHandle {
        DbHandle { db: name.into() }
    }

    /// Start a typed Elixir-style synchronous `CallDo` targeting `D` on the current worker.
    pub fn do_call<D: DoRef>(
        &self,
        id: impl Into<String>,
        req: &D::Call,
    ) -> DoCallBuilder<D::Reply> {
        let payload = serde_json::to_vec(req).unwrap_or_default();
        DoCallBuilder {
            target: ObjectKey::new(self.worker().to_string(), D::CLASS, id),
            payload,
            timeout_ms: None,
            _reply: PhantomData,
        }
    }

    /// Start a raw byte `CallDo` targeting `class/id` on the current worker.
    pub fn do_call_raw(
        &self,
        class: impl Into<String>,
        id: impl Into<String>,
        payload: impl Into<Vec<u8>>,
    ) -> DoCallRawBuilder {
        DoCallRawBuilder {
            target: ObjectKey::new(self.worker().to_string(), class, id),
            payload: payload.into(),
            timeout_ms: None,
        }
    }

    /// Fire-and-forget typed durable `CastDo` targeting `D` on the current worker.
    pub fn do_cast<D: DoRef, M: ElmMsg>(&self, id: impl Into<String>, msg: &D::Cast) -> ElmCmd<M> {
        let payload = serde_json::to_vec(msg).unwrap_or_default();
        ElmCmd::raw(Cmd::cast_do(
            ObjectKey::new(self.worker().to_string(), D::CLASS, id),
            payload,
        ))
    }

    /// Fire-and-forget typed durable `CastDo` targeting `D` on an explicit worker namespace.
    pub fn do_cast_on<D: DoRef, M: ElmMsg>(
        &self,
        worker: impl Into<String>,
        id: impl Into<String>,
        msg: &D::Cast,
    ) -> ElmCmd<M> {
        let payload = serde_json::to_vec(msg).unwrap_or_default();
        ElmCmd::raw(Cmd::cast_do(ObjectKey::new(worker, D::CLASS, id), payload))
    }

    pub fn http(&self, method: impl Into<String>, url: impl Into<String>) -> HttpFetchBuilder {
        HttpFetchBuilder {
            method: method.into(),
            url: url.into(),
            headers: BTreeMap::new(),
            body: Vec::new(),
            timeout_ms: None,
        }
    }

    pub fn http_get(&self, url: impl Into<String>) -> HttpFetchBuilder {
        self.http("GET", url)
    }

    pub fn http_post(&self, url: impl Into<String>, body: impl Into<Vec<u8>>) -> HttpFetchBuilder {
        self.http("POST", url).body(body)
    }

    pub fn cas_put(&self, data: impl Into<Vec<u8>>) -> CasPutBuilder {
        CasPutBuilder { data: data.into() }
    }

    pub fn cas_get(&self, digest: impl Into<String>) -> CasGetBuilder {
        CasGetBuilder {
            digest: digest.into(),
        }
    }

    pub fn read_asset(&self, path: impl Into<String>) -> ReadAssetBuilder {
        ReadAssetBuilder { path: path.into() }
    }

    pub fn lease(&self, name: impl Into<String>) -> LeaseHandle {
        LeaseHandle { name: name.into() }
    }

    pub fn stream(&self, name: impl Into<String>) -> StreamHandle {
        StreamHandle {
            stream: name.into(),
        }
    }

    pub fn job(&self, name: impl Into<String>) -> JobRunBuilder {
        JobRunBuilder {
            job: name.into(),
            env: BTreeMap::new(),
        }
    }
}

// ── Transparent State Envelope & ElmActor Trait ───────────────────────────────

/// Transparent CBOR state wrapper persisted by `ElmActor` implementations.
///
/// Stores the actor's own `state` alongside SDK-managed continuation IDs so user state never
/// contains `next_id` / `pending_effects` plumbing.
///
/// Rolling-upgrade safe: deserialization accepts both marked `ElmEnvelope` payloads
/// (`__alakir_elm_v1: true`) and legacy raw `S` blobs from pre-Elm `Actor` deployments, while
/// failing strictly if a marked `ElmEnvelope` has an invalid inner `state` or `pending` map.
#[derive(Debug, Clone, Serialize)]
#[serde(bound(serialize = "S: Serialize, C: Serialize"))]
pub struct ElmEnvelope<S, C> {
    #[serde(rename = "__alakir_elm_v1")]
    pub marker: bool,
    pub state: S,
    #[serde(default)]
    pub next_id: u64,
    #[serde(default = "BTreeMap::new")]
    pub pending: BTreeMap<u64, C>,
}

struct ElmMarkerTrue;

impl<'de> Deserialize<'de> for ElmMarkerTrue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if bool::deserialize(deserializer)? {
            Ok(Self)
        } else {
            Err(serde::de::Error::custom("expected __alakir_elm_v1 == true"))
        }
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct U64MapKey(u64);

impl<'de> Deserialize<'de> for U64MapKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct KeyVisitor;
        impl<'de> serde::de::Visitor<'de> for KeyVisitor {
            type Value = U64MapKey;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an unsigned integer or decimal string key")
            }
            fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(U64MapKey(v))
            }
            fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<Self::Value, E> {
                u64::try_from(v).map(U64MapKey).map_err(E::custom)
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
                v.parse::<u64>().map(U64MapKey).map_err(E::custom)
            }
        }
        deserializer.deserialize_any(KeyVisitor)
    }
}

#[derive(Deserialize)]
#[serde(bound(deserialize = "S: Deserialize<'de>, C: Deserialize<'de>"))]
struct MarkedEnvelope<S, C> {
    #[serde(rename = "__alakir_elm_v1")]
    _marker: ElmMarkerTrue,
    state: S,
    #[serde(default)]
    next_id: u64,
    #[serde(default = "BTreeMap::new")]
    pending: BTreeMap<U64MapKey, C>,
}

impl<S, C> From<MarkedEnvelope<S, C>> for ElmEnvelope<S, C> {
    fn from(m: MarkedEnvelope<S, C>) -> Self {
        Self {
            marker: true,
            state: m.state,
            next_id: m.next_id,
            pending: m.pending.into_iter().map(|(k, v)| (k.0, v)).collect(),
        }
    }
}

impl<'de, S, C> Deserialize<'de> for ElmEnvelope<S, C>
where
    S: Deserialize<'de>,
    C: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        // Avoid `#[serde(untagged)]`: serde's internal `ContentDeserializer` rejects CBOR `Null`
        // (`Content::None`) when deserializing `S = ()` (used by stateless Request Workers!).
        // `ciborium::Value`'s deserializer handles both CBOR and JSON cleanly, including `Null` -> `()`.
        let value = ciborium::Value::deserialize(deserializer)?;
        let is_marked = matches!(
            &value,
            ciborium::Value::Map(entries)
                if entries.iter().any(|(k, v)| {
                    matches!(k, ciborium::Value::Text(s) if s == "__alakir_elm_v1")
                        && matches!(v, ciborium::Value::Bool(true))
                })
        );
        if is_marked {
            value
                .deserialized::<MarkedEnvelope<S, C>>()
                .map(ElmEnvelope::from)
                .map_err(|e| {
                    serde::de::Error::custom(format!(
                        "invalid ElmEnvelope payload (schema mismatch in state or pending continuations): {e}"
                    ))
                })
        } else {
            let state = value
                .deserialized::<S>()
                .map_err(serde::de::Error::custom)?;
            Ok(Self {
                marker: true,
                state,
                next_id: 0,
                pending: BTreeMap::new(),
            })
        }
    }
}

/// Decode an [`ElmEnvelope<S, C>`] directly from raw CBOR or JSON state bytes without buffering
/// through `serde`'s untagged `Content` enum.
///
/// Rolling-upgrade safe: marked envelopes (`__alakir_elm_v1: true`) decode strictly as
/// `ElmEnvelope<S, C>` (panicking on corrupt marked payloads), while unmarked legacy `Actor::State`
/// blobs decode directly as `S` and upgrade cleanly into a fresh `ElmEnvelope`.
pub fn decode_elm_envelope<S: Default + DeserializeOwned, C: DeserializeOwned>(
    raw: &[u8],
) -> ElmEnvelope<S, C> {
    if raw.is_empty() {
        return ElmEnvelope::default();
    }
    #[derive(Deserialize)]
    struct MarkerProbe {
        #[serde(rename = "__alakir_elm_v1")]
        marker: bool,
    }
    if ciborium::from_reader::<MarkerProbe, _>(raw).is_ok_and(|p| p.marker) {
        return ciborium::from_reader::<MarkedEnvelope<S, C>, _>(raw)
            .expect("valid CBOR ElmEnvelope")
            .into();
    }
    if let Ok(state) = ciborium::from_reader::<S, _>(raw) {
        return ElmEnvelope {
            marker: true,
            state,
            next_id: 0,
            pending: BTreeMap::new(),
        };
    }
    if serde_json::from_slice::<MarkerProbe>(raw).is_ok_and(|p| p.marker) {
        return serde_json::from_slice::<MarkedEnvelope<S, C>>(raw)
            .expect("valid JSON ElmEnvelope")
            .into();
    }
    let state: S = serde_json::from_slice(raw).expect("valid Actor::State (CBOR or JSON)");
    ElmEnvelope {
        marker: true,
        state,
        next_id: 0,
        pending: BTreeMap::new(),
    }
}

impl<S: Default, C> Default for ElmEnvelope<S, C> {
    fn default() -> Self {
        Self {
            marker: true,
            state: S::default(),
            next_id: 0,
            pending: BTreeMap::new(),
        }
    }
}

impl<S, C> std::ops::Deref for ElmEnvelope<S, C> {
    type Target = S;

    fn deref(&self) -> &Self::Target {
        &self.state
    }
}

impl<S, C> std::ops::DerefMut for ElmEnvelope<S, C> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.state
    }
}

/// Deserialize `S` from either a plain `Actor::State` blob or an [`ElmEnvelope<S, _>`] blob.
///
/// Used by [`crate::fuzz::WorldView::do_state`] so `ElmActor`s work transparently with `alakir fuzz`.
pub(crate) fn decode_elm_or_raw_state<S: Default + DeserializeOwned>(raw: &[u8]) -> S {
    if raw.is_empty() {
        return S::default();
    }
    #[derive(Deserialize)]
    struct MarkerProbe {
        #[serde(rename = "__alakir_elm_v1")]
        marker: bool,
    }
    let is_cbor_envelope = ciborium::from_reader::<MarkerProbe, _>(raw).is_ok_and(|p| p.marker);
    if is_cbor_envelope {
        #[derive(Deserialize)]
        struct EnvelopeState<S> {
            state: S,
        }
        return ciborium::from_reader::<EnvelopeState<S>, _>(raw)
            .expect("valid CBOR ElmEnvelope state")
            .state;
    }
    let is_json_envelope = serde_json::from_slice::<MarkerProbe>(raw).is_ok_and(|p| p.marker);
    if is_json_envelope {
        #[derive(Deserialize)]
        struct EnvelopeState<S> {
            state: S,
        }
        return serde_json::from_slice::<EnvelopeState<S>>(raw)
            .expect("valid JSON ElmEnvelope state")
            .state;
    }
    crate::decode_actor_state(raw)
}

/// True Elm actor trait: one typed `Msg`, one pure `update(state, msg, ctx) -> (state, ElmCmd<Msg>)`.
pub trait ElmActor {
    type State: Default + Serialize + DeserializeOwned;
    type Msg: ElmMsg;

    fn update(
        state: Self::State,
        msg: Self::Msg,
        ctx: &mut Ctx,
    ) -> (Self::State, ElmCmd<Self::Msg>);

    fn view(_state: &Self::State, _req: HttpRequest, _ctx: &mut ViewCtx) -> Option<HttpResponse> {
        None
    }
}

/// Type alias for the serialized envelope wrapping an [`ElmActor`]'s state and pending continuations.
pub type ActorEnvelope<A> =
    ElmEnvelope<<A as ElmActor>::State, <<A as ElmActor>::Msg as ElmMsg>::Continuation>;

/// Bridge helper invoked by `#[alakir_sdk::actor]`'s generated `Actor::update`.
pub fn dispatch_elm_update<A: ElmActor>(
    mut env: ActorEnvelope<A>,
    raw_msg: Msg,
    ctx: &mut Ctx,
) -> (ActorEnvelope<A>, Vec<Cmd>) {
    let domain_msg = match raw_msg {
        Msg::EffectResult { id, result } => match env.pending.remove(&id) {
            Some(cont) => A::Msg::from_effect(cont, result),
            None => return (env, Vec::new()),
        },
        other => match A::Msg::from_msg(other) {
            DecodedMsg::Msg(m) => m,
            DecodedMsg::Immediate(cmds) => return (env, cmds),
            DecodedMsg::Ignore => return (env, Vec::new()),
        },
    };
    let (next_state, elm_cmd) = A::update(env.state, domain_msg, ctx);
    let cmds = elm_cmd.materialize(&mut env.next_id, &mut env.pending);
    env.state = next_state;
    (env, cmds)
}

/// Bridge helper invoked by `#[alakir_sdk::actor]`'s generated `Actor::view`.
pub fn dispatch_elm_view<A: ElmActor>(
    env: &ElmEnvelope<A::State, <A::Msg as ElmMsg>::Continuation>,
    req: HttpRequest,
    ctx: &mut ViewCtx,
) -> Option<HttpResponse> {
    A::view(&env.state, req, ctx)
}

/// Ergonomic in-memory test harness for any [`ElmActor`].
pub struct ElmTestHarness<A: ElmActor> {
    envelope: ElmEnvelope<A::State, <A::Msg as ElmMsg>::Continuation>,
    pub now_ms: u64,
    pub rng_seed: Vec<u8>,
    pub env: BTreeMap<String, String>,
    pub self_key: Option<ObjectKey>,
    pub worker: String,
    pub last_logs: Vec<crate::LogEntry>,
}

impl<A: ElmActor> Default for ElmTestHarness<A> {
    fn default() -> Self {
        Self {
            envelope: ElmEnvelope::default(),
            now_ms: 1_700_000_000_000,
            rng_seed: vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
            env: BTreeMap::new(),
            self_key: None,
            worker: String::new(),
            last_logs: Vec::new(),
        }
    }
}

impl<A: ElmActor> ElmTestHarness<A> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn state(&self) -> &A::State {
        &self.envelope.state
    }

    pub fn state_mut(&mut self) -> &mut A::State {
        &mut self.envelope.state
    }

    pub fn send_raw(&mut self, msg: Msg) -> Vec<Cmd> {
        let prev = std::mem::take(&mut self.envelope);
        let mut ctx = Ctx::from_context(StepContext {
            now_ms: self.now_ms,
            rng_seed: self.rng_seed.clone(),
            env: self.env.clone(),
            self_key: self.self_key.clone(),
            worker: self.worker.clone(),
        });
        let (next, cmds) = dispatch_elm_update::<A>(prev, msg, &mut ctx);
        self.envelope = next;
        self.last_logs = ctx.into_logs();
        cmds
    }

    pub fn deliver_effect(&mut self, id: u64, result: EffectOutput) -> Vec<Cmd> {
        self.send_raw(Msg::EffectResult { id, result })
    }

    pub fn view(&mut self, req: HttpRequest) -> Option<HttpResponse> {
        let mut ctx = ViewCtx::from_context(ViewContext {
            now_ms: self.now_ms,
            env: self.env.clone(),
            self_key: self.self_key.clone(),
            worker: self.worker.clone(),
        });
        let resp = dispatch_elm_view::<A>(&self.envelope, req, &mut ctx);
        self.last_logs = ctx.into_logs();
        resp
    }
}

// ── Route Matching Helpers (used by `#[derive(Msg)]`) ─────────────────────────

#[doc(hidden)]
pub fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Match an HTTP request method + path against a pattern like `("GET", "/pages/{slug}")`.
/// Returns captured `{param}` values (percent-decoded) in pattern order if matched.
#[doc(hidden)]
pub fn match_http_route(
    req_method: &str,
    req_path: &str,
    pat_method: &str,
    pat_path: &str,
) -> Option<Vec<(String, String)>> {
    if pat_method != "*" && !req_method.eq_ignore_ascii_case(pat_method) {
        return None;
    }
    let req_segs: Vec<&str> = req_path.split('/').filter(|s| !s.is_empty()).collect();
    let pat_segs: Vec<&str> = pat_path.split('/').filter(|s| !s.is_empty()).collect();
    if req_segs.len() != pat_segs.len() {
        return None;
    }
    let mut captures = Vec::new();
    for (r, p) in req_segs.iter().zip(pat_segs.iter()) {
        if let Some(name) = p.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            captures.push((name.to_string(), percent_decode(r)));
        } else if r != p {
            return None;
        }
    }
    Some(captures)
}
