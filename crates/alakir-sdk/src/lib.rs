//! Pure Elm-like actor SDK for Alakir Workers & Durable Objects (Wasm ABI v1 / CBOR).
//!
//! Actors are pure, deterministic state transitions:
//! - `update(state, msg, ctx) -> (state', Vec<Cmd>)`
//! - `view(&state, req, ctx) -> Option<HttpResponse>`
//!
//! Because `update` performs zero ambient I/O (wall clock, PRNG seed, env/secrets, and
//! structured log collection all flow through `&mut Ctx`), Alakir can atomically commit
//! `state'` and outbound `Cmd`s to Multi-Raft storage and freely evict, hibernate, replay,
//! or migrate an actor between any two messages.

extern crate self as alakir_sdk;

use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub mod elm;
pub mod fuzz;

pub use alakir_sdk_macros::{Msg, actor};
pub use elm::{
    CasDigestStr, CasError, CasGetBuilder, CasGetResult, CasObject, CasPutBuilder, CasPutResult,
    DbError, DbHandle, DbQueryBuilder, DbResult, DbRows, DecodedMsg, DoBytesResult, DoCallBuilder,
    DoCallRawBuilder, DoError, DoRawError, DoRef, DoResult, ElmActor, ElmCmd, ElmEnvelope, ElmMsg,
    ElmTestHarness, Expect, FromEffectOutput, HttpError, HttpFetchBuilder, HttpFetchResponse,
    HttpReply, HttpResult, JobError, JobResult, JobRunBuilder, JobStarted, LeaseError, LeaseHandle,
    LeaseOpBuilder, LeaseOutcome, LeaseResult, ReadAssetBuilder, Reply, StreamAppendBuilder,
    StreamError, StreamHandle, StreamOffset, StreamResult, decode_elm_envelope,
    dispatch_elm_update, dispatch_elm_view, match_http_route, percent_decode,
};

/// Serde helper that encodes `Vec<u8>` as raw CBOR byte strings (major type 2) in binary
/// formats like `ciborium`, while still accepting JSON byte arrays `[u8]` for ABI v0 compat.
pub mod bytes_serde {
    use serde::{Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        struct BytesVisitor;

        impl<'de> de::Visitor<'de> for BytesVisitor {
            type Value = Vec<u8>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a byte string or sequence of bytes")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(v.to_vec())
            }

            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                Ok(v)
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_any(BytesVisitor)
    }
}

/// Current Wasm wire ABI version implemented by this SDK (`1` = CBOR).
pub const ALAKIR_ABI_VERSION: u32 = 1;

/// Globally unique address of a Durable Object instance.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ObjectKey {
    pub worker: String,
    pub class: String,
    pub id: String,
}

impl ObjectKey {
    pub fn new(worker: impl Into<String>, class: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            worker: worker.into(),
            class: class.into(),
            id: id.into(),
        }
    }

    pub fn timeline_id(&self) -> String {
        format!("{}/{}/{}", self.worker, self.class, self.id)
    }
}

/// Structured log severity captured by the host on `StepOutput` / `ViewOutput`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

/// Single structured log record emitted via `ctx.log(...)` (never persisted in DO state).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    pub level: LogLevel,
    pub message: String,
}

/// Host-supplied deterministic execution context for `alakir_step`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepContext {
    #[serde(default)]
    pub now_ms: u64,
    #[serde(default, with = "bytes_serde")]
    pub rng_seed: Vec<u8>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub self_key: Option<ObjectKey>,
    /// Deployed Worker namespace hosting this Request Worker or Durable Object.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub worker: String,
}

/// Host-supplied read-only execution context for `alakir_view`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewContext {
    #[serde(default)]
    pub now_ms: u64,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub self_key: Option<ObjectKey>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub worker: String,
}

/// Ergonomic actor step context providing authoritative clock, deterministic PRNG/UUIDs,
/// resolved environment/secrets, self identity, and structured log collection.
#[derive(Debug, Clone)]
pub struct Ctx {
    now_ms: u64,
    rng_state: u64,
    env: BTreeMap<String, String>,
    self_key: Option<ObjectKey>,
    worker: String,
    logs: Vec<LogEntry>,
}

impl Ctx {
    pub fn from_context(ctx: StepContext) -> Self {
        let mut s0: u64 = 0x9e37_79b9_7f4a_7c15;
        for (idx, chunk) in ctx.rng_seed.chunks(8).enumerate() {
            let mut buf = [0u8; 8];
            buf[..chunk.len()].copy_from_slice(chunk);
            let word = u64::from_le_bytes(buf);
            s0 ^= word.rotate_left(((idx as u32) * 17) & 63);
            s0 = splitmix64_mix(s0);
        }
        if ctx.rng_seed.is_empty() {
            s0 = splitmix64_mix(ctx.now_ms ^ 0xa076_1d64_78bd_642f);
        }
        let worker = if !ctx.worker.is_empty() {
            ctx.worker
        } else {
            ctx.self_key
                .as_ref()
                .map(|k| k.worker.clone())
                .unwrap_or_default()
        };
        Self {
            now_ms: ctx.now_ms,
            rng_state: s0,
            env: ctx.env,
            self_key: ctx.self_key,
            worker,
            logs: Vec::new(),
        }
    }

    /// Authoritative host wall-clock timestamp in milliseconds since Unix epoch.
    pub fn now_ms(&self) -> u64 {
        self.now_ms
    }

    /// Read a resolved environment variable or bound cluster secret.
    pub fn env(&self, key: &str) -> Option<&str> {
        self.env.get(key).map(String::as_str)
    }

    /// Read a declared cluster secret, returning `None` if unset or empty (fail-closed).
    pub fn secret(&self, key: &str) -> Option<&str> {
        self.env(key).filter(|s| !s.is_empty())
    }

    /// Full map of resolved environment variables and bound secrets.
    pub fn env_map(&self) -> &BTreeMap<String, String> {
        &self.env
    }

    /// This Durable Object's own `ObjectKey` (`None` for stateless Request Workers).
    pub fn self_key(&self) -> Option<&ObjectKey> {
        self.self_key.as_ref()
    }

    /// Deployed Worker namespace hosting this Request Worker or Durable Object.
    pub fn worker(&self) -> &str {
        &self.worker
    }

    /// Deterministic host-seeded 64-bit pseudo-random integer (SplitMix64).
    pub fn random_u64(&mut self) -> u64 {
        self.rng_state = self.rng_state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        splitmix64_mix(self.rng_state)
    }

    /// Deterministic RFC 4122 version-4 UUID derived from `ctx.rng_seed`.
    pub fn uuid_v4(&mut self) -> String {
        let hi = self.random_u64();
        let lo = self.random_u64();
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&hi.to_be_bytes());
        b[8..].copy_from_slice(&lo.to_be_bytes());
        // RFC 4122 v4 version & variant bits.
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        format!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            b[0],
            b[1],
            b[2],
            b[3],
            b[4],
            b[5],
            b[6],
            b[7],
            b[8],
            b[9],
            b[10],
            b[11],
            b[12],
            b[13],
            b[14],
            b[15]
        )
    }

    pub fn log(&mut self, level: LogLevel, message: impl Into<String>) {
        self.logs.push(LogEntry {
            level,
            message: message.into(),
        });
    }

    pub fn debug(&mut self, message: impl Into<String>) {
        self.log(LogLevel::Debug, message);
    }

    pub fn info(&mut self, message: impl Into<String>) {
        self.log(LogLevel::Info, message);
    }

    pub fn warn(&mut self, message: impl Into<String>) {
        self.log(LogLevel::Warn, message);
    }

    pub fn error(&mut self, message: impl Into<String>) {
        self.log(LogLevel::Error, message);
    }

    pub fn into_logs(self) -> Vec<LogEntry> {
        self.logs
    }
}

/// Ergonomic read-only context passed to `Actor::view`.
#[derive(Debug, Clone)]
pub struct ViewCtx {
    now_ms: u64,
    env: BTreeMap<String, String>,
    self_key: Option<ObjectKey>,
    worker: String,
    logs: Vec<LogEntry>,
}

impl ViewCtx {
    pub fn from_context(ctx: ViewContext) -> Self {
        let worker = if !ctx.worker.is_empty() {
            ctx.worker
        } else {
            ctx.self_key
                .as_ref()
                .map(|k| k.worker.clone())
                .unwrap_or_default()
        };
        Self {
            now_ms: ctx.now_ms,
            env: ctx.env,
            self_key: ctx.self_key,
            worker,
            logs: Vec::new(),
        }
    }

    pub fn now_ms(&self) -> u64 {
        self.now_ms
    }

    pub fn env(&self, key: &str) -> Option<&str> {
        self.env.get(key).map(String::as_str)
    }

    /// Read a declared cluster secret, returning `None` if unset or empty (fail-closed).
    pub fn secret(&self, key: &str) -> Option<&str> {
        self.env(key).filter(|s| !s.is_empty())
    }

    pub fn env_map(&self) -> &BTreeMap<String, String> {
        &self.env
    }

    pub fn self_key(&self) -> Option<&ObjectKey> {
        self.self_key.as_ref()
    }

    pub fn worker(&self) -> &str {
        &self.worker
    }

    pub fn log(&mut self, level: LogLevel, message: impl Into<String>) {
        self.logs.push(LogEntry {
            level,
            message: message.into(),
        });
    }

    pub fn debug(&mut self, message: impl Into<String>) {
        self.log(LogLevel::Debug, message);
    }

    pub fn info(&mut self, message: impl Into<String>) {
        self.log(LogLevel::Info, message);
    }

    pub fn warn(&mut self, message: impl Into<String>) {
        self.log(LogLevel::Warn, message);
    }

    pub fn error(&mut self, message: impl Into<String>) {
        self.log(LogLevel::Error, message);
    }

    pub fn into_logs(self) -> Vec<LogEntry> {
        self.logs
    }
}

fn splitmix64_mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Inbound HTTP request delivered to a Worker or Durable Object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct HttpRequest {
    pub id: u64,
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub query: BTreeMap<String, String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default, with = "bytes_serde")]
    #[cfg_attr(feature = "ts", specta(type = Vec<u8>))]
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn get(id: u64, path: impl Into<String>) -> Self {
        Self {
            id,
            method: "GET".into(),
            path: path.into(),
            query: BTreeMap::new(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        }
    }

    pub fn post(id: u64, path: impl Into<String>, body: impl Into<Vec<u8>>) -> Self {
        Self {
            id,
            method: "POST".into(),
            path: path.into(),
            query: BTreeMap::new(),
            headers: BTreeMap::new(),
            body: body.into(),
        }
    }

    pub fn json_body<T: DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
        serde_json::from_slice(&self.body)
    }

    /// Parse verified Edge Auth identity headers (`x-alakir-auth-*`) injected by Alakir Ingress.
    /// Returns `None` if the request was unauthenticated (e.g. `mode = "optional"` or public route).
    pub fn auth(&self) -> Option<AuthIdentity> {
        let get = |target: &str| -> Option<String> {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(target))
                .map(|(_, v)| v.clone())
                .filter(|v| !v.is_empty())
        };
        let user = get("x-alakir-auth-user")?;
        let realm = get("x-alakir-auth-realm")?;
        let email = get("x-alakir-auth-email").unwrap_or_default();
        let method = get("x-alakir-auth-method").unwrap_or_default();
        let roles = get("x-alakir-auth-roles")
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        Some(AuthIdentity {
            realm,
            user,
            email,
            roles,
            method,
        })
    }
}

/// Verified end-user / operator identity parsed from trusted Edge Ingress headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct AuthIdentity {
    pub realm: String,
    pub user: String,
    pub email: String,
    pub roles: Vec<String>,
    pub method: String,
}

impl AuthIdentity {
    pub fn has_role(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r == role)
    }
}

/// HTTP response emitted via `Cmd::ReplyHttp` or returned from `Actor::view`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct HttpResponse {
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default, with = "bytes_serde")]
    #[cfg_attr(feature = "ts", specta(type = Vec<u8>))]
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn status(status: u16) -> Self {
        Self {
            status,
            headers: BTreeMap::new(),
            body: Vec::new(),
        }
    }

    pub fn text(status: u16, body: impl Into<String>) -> Self {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".into(), "text/plain; charset=utf-8".into());
        Self {
            status,
            headers,
            body: body.into().into_bytes(),
        }
    }

    pub fn html(status: u16, body: impl Into<String>) -> Self {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".into(), "text/html; charset=utf-8".into());
        Self {
            status,
            headers,
            body: body.into().into_bytes(),
        }
    }

    pub fn json<T: Serialize>(status: u16, val: &T) -> Self {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".into(), "application/json".into());
        Self {
            status,
            headers,
            body: serde_json::to_vec(val).unwrap_or_default(),
        }
    }
}

/// Typed SQL parameter value for parameterized `Cmd::QueryDb` (`$1`, `$2`, ...).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SqlParam {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Text(String),
    Bytes(#[serde(with = "bytes_serde")] Vec<u8>),
}

/// Async result delivered back to an actor as `Msg::EffectResult`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum EffectOutput {
    Http {
        status: u16,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default, with = "bytes_serde")]
        body: Vec<u8>,
    },
    HttpErr(String),
    DoReply {
        #[serde(default, with = "bytes_serde")]
        payload: Vec<u8>,
    },
    DoErr(String),
    DbRows {
        columns: Vec<String>,
        rows: Vec<Vec<Option<String>>>,
    },
    DbErr(String),
    CasPutOk {
        digest: String,
    },
    CasBytes {
        #[serde(default, with = "bytes_serde")]
        data: Vec<u8>,
        #[serde(default)]
        content_type: Option<String>,
    },
    CasNotFound,
    CasErr(String),
    LeaseOk {
        name: String,
        holder: String,
        fence_token: u64,
        expires_at_ms: u64,
    },
    LeaseReleased,
    LeaseConflict,
    /// Monotonic lease permanently rejected because a generation `>= requested` already won this lease.
    LeaseStale {
        high_water_mark: u64,
    },
    LeaseErr(String),
    StreamOffset {
        partition: u32,
        offset: u64,
    },
    StreamErr(String),
    JobStarted {
        job_run_id: u64,
    },
    JobErr(String),
}

/// Inbound message delivered to `Actor::update`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Msg {
    Http(HttpRequest),
    /// Elixir-style request/response inter-actor call (respond via `Cmd::ReplyCall`).
    Call {
        #[serde(default)]
        from: Option<ObjectKey>,
        call_id: u64,
        #[serde(default, with = "bytes_serde")]
        payload: Vec<u8>,
    },
    /// Elixir-style durable fire-and-forget inter-actor cast.
    Cast {
        #[serde(default)]
        from: Option<ObjectKey>,
        #[serde(default, with = "bytes_serde")]
        payload: Vec<u8>,
    },
    /// Legacy alias for `Cast` (retained for ABI v0 and `_temporal` compatibility).
    Actor {
        from: ObjectKey,
        #[serde(default, with = "bytes_serde")]
        payload: Vec<u8>,
    },
    Alarm {
        tag: String,
        fired_at_ms: u64,
    },
    EffectResult {
        id: u64,
        result: EffectOutput,
    },
}

/// Pure side-effect description returned by `Actor::update` and executed durably by Alakir.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Cmd {
    ReplyHttp {
        req_id: u64,
        response: HttpResponse,
    },
    /// Respond to an inbound `Msg::Call { call_id, .. }`.
    ReplyCall {
        call_id: u64,
        #[serde(default, with = "bytes_serde")]
        payload: Vec<u8>,
    },
    /// Elixir-style inter-actor request/response call (delivers `EffectOutput::DoReply` or `DoErr`).
    CallDo {
        id: u64,
        target: ObjectKey,
        #[serde(default, with = "bytes_serde")]
        payload: Vec<u8>,
        #[serde(default)]
        timeout_ms: Option<u64>,
    },
    /// Elixir-style durable fire-and-forget inter-actor cast (delivers `Msg::Cast`).
    CastDo {
        target: ObjectKey,
        #[serde(default, with = "bytes_serde")]
        payload: Vec<u8>,
    },
    /// Legacy fire-and-forget inter-actor send (delivers `Msg::Actor`).
    SendDo {
        target: ObjectKey,
        #[serde(default, with = "bytes_serde")]
        payload: Vec<u8>,
    },
    HttpFetch {
        id: u64,
        method: String,
        url: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default, with = "bytes_serde")]
        body: Vec<u8>,
        #[serde(default)]
        timeout_ms: Option<u64>,
        #[serde(default)]
        detached: bool,
    },
    QueryDb {
        id: u64,
        db: String,
        #[serde(default)]
        branch: Option<String>,
        sql: String,
        #[serde(default)]
        params: Vec<SqlParam>,
    },
    /// Store opaque bytes in the cluster Content-Addressable Store (`EffectOutput::CasPutOk`).
    CasPut {
        id: u64,
        #[serde(default, with = "bytes_serde")]
        data: Vec<u8>,
    },
    /// Fetch immutable bytes by canonical `sha256:<hex>` digest (`EffectOutput::CasBytes` / `CasNotFound`).
    CasGet {
        id: u64,
        digest: String,
    },
    /// Pin an immutable CAS digest so GC never reclaims it while this Durable Object lives
    /// (committed atomically with this step; survives hibernation; released on `DestroySelf`).
    CasPin {
        digest: String,
    },
    /// Release a previously pinned CAS digest (no-op if not pinned).
    CasUnpin {
        digest: String,
    },
    /// Read a static asset declared in this Worker's `assets_digest` manifest (`EffectOutput::CasBytes` / `CasNotFound`).
    ReadAsset {
        id: u64,
        path: String,
    },
    /// Acquire a cluster distributed lease with strictly monotonic fencing token
    /// (`EffectOutput::LeaseOk` / `LeaseConflict` / `LeaseStale`).
    AcquireLease {
        id: u64,
        name: String,
        holder: String,
        ttl_ms: u64,
        /// Optional caller-assigned monotonic generation (`> 0`). When `Some(g)`, permanently
        /// rejected with `EffectOutput::LeaseStale` if a generation `>= g` already won this lease.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        generation: Option<u64>,
    },
    /// Renew an active lease held by `(holder, fence_token)` (`EffectOutput::LeaseOk` / `LeaseConflict`).
    RenewLease {
        id: u64,
        name: String,
        holder: String,
        fence_token: u64,
        ttl_ms: u64,
    },
    /// Voluntarily release a lease held by `(holder, fence_token)` (`EffectOutput::LeaseReleased` / `LeaseConflict`).
    ReleaseLease {
        id: u64,
        name: String,
        holder: String,
        fence_token: u64,
    },
    /// Append a record to a declared Alakir Stream (`EffectOutput::StreamOffset` / `StreamErr`).
    StreamAppend {
        id: u64,
        stream: String,
        #[serde(default, with = "bytes_serde")]
        key: Vec<u8>,
        #[serde(default)]
        tags: BTreeMap<String, String>,
        #[serde(default, with = "bytes_serde")]
        payload: Vec<u8>,
    },
    /// Trigger a registered one-shot Job by name (`EffectOutput::JobStarted` / `JobErr`).
    RunJob {
        id: u64,
        job: String,
        #[serde(default)]
        env: BTreeMap<String, String>,
    },
    SetAlarm {
        fire_at_ms: u64,
        tag: String,
    },
    CancelAlarm {
        tag: String,
    },
    /// Mark this ephemeral DO/Workflow terminal: deliver replies/outbox, then tombstone & GC timeline.
    DestroySelf,
}

impl Cmd {
    pub fn reply_http(req_id: u64, response: HttpResponse) -> Self {
        Self::ReplyHttp { req_id, response }
    }

    pub fn reply_call(call_id: u64, payload: impl Into<Vec<u8>>) -> Self {
        Self::ReplyCall {
            call_id,
            payload: payload.into(),
        }
    }

    pub fn call_do(
        id: u64,
        target: ObjectKey,
        payload: impl Into<Vec<u8>>,
        timeout_ms: Option<u64>,
    ) -> Self {
        Self::CallDo {
            id,
            target,
            payload: payload.into(),
            timeout_ms,
        }
    }

    pub fn cast_do(target: ObjectKey, payload: impl Into<Vec<u8>>) -> Self {
        Self::CastDo {
            target,
            payload: payload.into(),
        }
    }

    pub fn send_do(target: ObjectKey, payload: impl Into<Vec<u8>>) -> Self {
        Self::SendDo {
            target,
            payload: payload.into(),
        }
    }

    pub fn http_get(id: u64, url: impl Into<String>) -> Self {
        Self::HttpFetch {
            id,
            method: "GET".into(),
            url: url.into(),
            headers: BTreeMap::new(),
            body: Vec::new(),
            timeout_ms: None,
            detached: false,
        }
    }

    pub fn http_post(id: u64, url: impl Into<String>, body: impl Into<Vec<u8>>) -> Self {
        Self::HttpFetch {
            id,
            method: "POST".into(),
            url: url.into(),
            headers: BTreeMap::new(),
            body: body.into(),
            timeout_ms: None,
            detached: false,
        }
    }

    pub fn query_db(id: u64, db: impl Into<String>, sql: impl Into<String>) -> Self {
        Self::QueryDb {
            id,
            db: db.into(),
            branch: None,
            sql: sql.into(),
            params: Vec::new(),
        }
    }

    pub fn query_db_params(
        id: u64,
        db: impl Into<String>,
        branch: Option<String>,
        sql: impl Into<String>,
        params: Vec<SqlParam>,
    ) -> Self {
        Self::QueryDb {
            id,
            db: db.into(),
            branch,
            sql: sql.into(),
            params,
        }
    }

    pub fn cas_put(id: u64, data: impl Into<Vec<u8>>) -> Self {
        Self::CasPut {
            id,
            data: data.into(),
        }
    }

    pub fn cas_get(id: u64, digest: impl Into<String>) -> Self {
        Self::CasGet {
            id,
            digest: digest.into(),
        }
    }

    pub fn read_asset(id: u64, path: impl Into<String>) -> Self {
        Self::ReadAsset {
            id,
            path: path.into(),
        }
    }

    pub fn acquire_lease(
        id: u64,
        name: impl Into<String>,
        holder: impl Into<String>,
        ttl_ms: u64,
    ) -> Self {
        Self::AcquireLease {
            id,
            name: name.into(),
            holder: holder.into(),
            ttl_ms,
            generation: None,
        }
    }

    /// Acquire a monotonic concurrency-gate lease that permanently rejects generations `<= hwm`.
    pub fn acquire_monotonic_lease(
        id: u64,
        name: impl Into<String>,
        holder: impl Into<String>,
        ttl_ms: u64,
        generation: u64,
    ) -> Self {
        Self::AcquireLease {
            id,
            name: name.into(),
            holder: holder.into(),
            ttl_ms,
            generation: Some(generation),
        }
    }

    pub fn renew_lease(
        id: u64,
        name: impl Into<String>,
        holder: impl Into<String>,
        fence_token: u64,
        ttl_ms: u64,
    ) -> Self {
        Self::RenewLease {
            id,
            name: name.into(),
            holder: holder.into(),
            fence_token,
            ttl_ms,
        }
    }

    pub fn release_lease(
        id: u64,
        name: impl Into<String>,
        holder: impl Into<String>,
        fence_token: u64,
    ) -> Self {
        Self::ReleaseLease {
            id,
            name: name.into(),
            holder: holder.into(),
            fence_token,
        }
    }

    pub fn run_job(id: u64, job: impl Into<String>, env: BTreeMap<String, String>) -> Self {
        Self::RunJob {
            id,
            job: job.into(),
            env,
        }
    }

    pub fn set_alarm(fire_at_ms: u64, tag: impl Into<String>) -> Self {
        Self::SetAlarm {
            fire_at_ms,
            tag: tag.into(),
        }
    }

    pub fn cancel_alarm(tag: impl Into<String>) -> Self {
        Self::CancelAlarm { tag: tag.into() }
    }

    pub fn destroy_self() -> Self {
        Self::DestroySelf
    }
}

/// Wire envelope passed across the Wasm `alakir_step` boundary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepInput {
    #[serde(default)]
    pub class: String,
    #[serde(default, with = "bytes_serde")]
    pub state: Vec<u8>,
    pub msg: Msg,
    #[serde(default)]
    pub ctx: StepContext,
}

/// Wire envelope returned across the Wasm `alakir_step` boundary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepOutput {
    #[serde(default, with = "bytes_serde")]
    pub state: Vec<u8>,
    #[serde(default)]
    pub cmds: Vec<Cmd>,
    #[serde(default)]
    pub logs: Vec<LogEntry>,
}

/// Wire envelope passed across the Wasm `alakir_view` boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewInput {
    #[serde(default)]
    pub class: String,
    #[serde(default, with = "bytes_serde")]
    pub state: Vec<u8>,
    pub req: HttpRequest,
    #[serde(default)]
    pub ctx: ViewContext,
}

/// Wire envelope returned across the Wasm `alakir_view` boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewOutput {
    pub response: Option<HttpResponse>,
    #[serde(default)]
    pub logs: Vec<LogEntry>,
}

/// Pure Elm-like Durable Object / Worker trait.
pub trait Actor {
    type State: Default + Serialize + DeserializeOwned;

    fn update(state: Self::State, msg: Msg, ctx: &mut Ctx) -> (Self::State, Vec<Cmd>);

    fn view(_state: &Self::State, _req: HttpRequest, _ctx: &mut ViewCtx) -> Option<HttpResponse> {
        None
    }

    fn decode_state(raw: &[u8]) -> Self::State {
        decode_actor_state(raw)
    }
}

/// Encode a value to CBOR (ABI v1 wire format).
pub fn encode_cbor<T: Serialize>(val: &T) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    ciborium::into_writer(val, &mut buf).map_err(|e| e.to_string())?;
    Ok(buf)
}

/// Decode a value from CBOR (ABI v1 wire format).
pub fn decode_cbor<T: DeserializeOwned>(raw: &[u8]) -> Result<T, String> {
    ciborium::from_reader(raw).map_err(|e| e.to_string())
}

pub(crate) fn decode_actor_state<S: Default + DeserializeOwned>(raw: &[u8]) -> S {
    if raw.is_empty() {
        return S::default();
    }
    if let Ok(s) = ciborium::from_reader::<S, _>(raw) {
        return s;
    }
    serde_json::from_slice(raw).expect("valid Actor::State (CBOR or JSON)")
}

/// Execute one pure actor step over CBOR-encoded `StepInput` bytes (ABI v1).
pub fn dispatch_step<A: Actor>(raw: &[u8]) -> Vec<u8> {
    let input: StepInput = decode_cbor(raw).expect("valid CBOR StepInput");
    dispatch_step_parsed::<A>(input)
}

/// Execute one pure actor step from an already-decoded `StepInput` (avoids double CBOR decode).
pub fn dispatch_step_parsed<A: Actor>(input: StepInput) -> Vec<u8> {
    let state: A::State = A::decode_state(&input.state);
    let mut ctx = Ctx::from_context(input.ctx);
    let (next_state, cmds) = A::update(state, input.msg, &mut ctx);
    let out = StepOutput {
        state: encode_cbor(&next_state).expect("encode CBOR Actor::State"),
        cmds,
        logs: ctx.into_logs(),
    };
    encode_cbor(&out).expect("encode CBOR StepOutput")
}

/// Execute one pure read-only actor view over CBOR-encoded `ViewInput` bytes (ABI v1).
pub fn dispatch_view<A: Actor>(raw: &[u8]) -> Vec<u8> {
    let input: ViewInput = decode_cbor(raw).expect("valid CBOR ViewInput");
    dispatch_view_parsed::<A>(input)
}

/// Execute one pure read-only actor view from an already-decoded `ViewInput`.
pub fn dispatch_view_parsed<A: Actor>(input: ViewInput) -> Vec<u8> {
    let state: A::State = A::decode_state(&input.state);
    let mut ctx = ViewCtx::from_context(input.ctx);
    let out = ViewOutput {
        response: A::view(&state, input.req, &mut ctx),
        logs: ctx.into_logs(),
    };
    encode_cbor(&out).expect("encode CBOR ViewOutput")
}

/// Pack `(ptr, len)` into a single `u64` for the core Wasm ABI (`high32 = ptr`, `low32 = len`).
pub fn pack_ptr_len(bytes: Vec<u8>) -> u64 {
    let boxed = bytes.into_boxed_slice();
    let len = boxed.len() as u64;
    let ptr = Box::into_raw(boxed) as *mut u8 as usize as u64;
    (ptr << 32) | (len & 0xFFFF_FFFF)
}

// ── Wasm Self-Description Manifest (`alakir_manifest`) ────────────────────────

/// Required Durable Object / Workflow operation declared in a Worker manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DoNeedOp {
    Call,
    Cast,
}

/// Required CAS operation declared in a Worker manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CasNeedOp {
    Read,
    Write,
}

/// Required Stream operation declared in a Worker manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StreamNeedOp {
    Produce,
    Consume,
}

/// One DO / Workflow class exported by a Wasm bundle (`alakir_manifest()`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestDoClass {
    pub name: String,
    #[serde(default)]
    pub workflow: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_hibernate_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fuel: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_memory_mb: Option<u32>,
}

impl ManifestDoClass {
    pub fn do_class(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            workflow: false,
            idle_hibernate_ms: None,
            max_fuel: None,
            max_memory_mb: None,
        }
    }

    pub fn workflow(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            workflow: true,
            idle_hibernate_ms: None,
            max_fuel: None,
            max_memory_mb: None,
        }
    }
}

/// Logical DO / Workflow dependency declared by a Wasm bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoNeed {
    /// Logical class name or `"worker/Class"` reference.
    pub target: String,
    #[serde(default)]
    pub ops: Vec<DoNeedOp>,
}

impl DoNeed {
    /// Parse `"Class"`, `"worker/Class"`, `"Class:call"`, or `"worker/Class:call,cast"`.
    pub fn parse(spec: &str) -> Self {
        let (target, ops) = match spec.rsplit_once(':') {
            Some((t, raw_ops)) => {
                let mut parsed = Vec::new();
                for op in raw_ops.split(',') {
                    let op = op.trim();
                    if op.is_empty() {
                        continue;
                    }
                    match op {
                        "call" => parsed.push(DoNeedOp::Call),
                        "cast" => parsed.push(DoNeedOp::Cast),
                        other => panic!(
                            "unknown DO op '{other}' in export_worker! needs.dos '{spec}' (expected 'call' or 'cast')"
                        ),
                    }
                }
                assert!(
                    !parsed.is_empty(),
                    "empty DO ops list in export_worker! needs.dos '{spec}'"
                );
                (t.trim().to_string(), parsed)
            }
            None => (
                spec.trim().to_string(),
                vec![DoNeedOp::Call, DoNeedOp::Cast],
            ),
        };
        Self { target, ops }
    }
}

/// Logical Stream dependency declared by a Wasm bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamNeed {
    pub stream: String,
    #[serde(default)]
    pub ops: Vec<StreamNeedOp>,
}

impl StreamNeed {
    /// Parse `"events"`, `"events:produce"`, or `"events:produce,consume"`.
    pub fn parse(spec: &str) -> Self {
        let (stream, ops) = match spec.rsplit_once(':') {
            Some((s, raw_ops)) => {
                let mut parsed = Vec::new();
                for op in raw_ops.split(',') {
                    let op = op.trim();
                    if op.is_empty() {
                        continue;
                    }
                    match op {
                        "produce" => parsed.push(StreamNeedOp::Produce),
                        "consume" => parsed.push(StreamNeedOp::Consume),
                        other => panic!(
                            "unknown stream op '{other}' in export_worker! needs.streams '{spec}' (expected 'produce' or 'consume')"
                        ),
                    }
                }
                assert!(
                    !parsed.is_empty(),
                    "empty stream ops list in export_worker! needs.streams '{spec}'"
                );
                (s.trim().to_string(), parsed)
            }
            None => (
                spec.trim().to_string(),
                vec![StreamNeedOp::Produce, StreamNeedOp::Consume],
            ),
        };
        Self { stream, ops }
    }
}

/// Logical resources that a Wasm bundle declares it requires ("what the code needs").
///
/// The deployment flake binds concrete environment resources ("what it gets"), and
/// `alakir deploy` fails closed if any declared need is unsatisfied.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceNeeds {
    /// Required secret env var keys (must be bound in `secret_env`).
    #[serde(default)]
    pub secrets: Vec<String>,
    /// Required logical database names (resolved via `bindings.databases` or directly).
    #[serde(default)]
    pub databases: Vec<String>,
    /// Required logical job names (resolved via `bindings.jobs` or directly).
    #[serde(default)]
    pub jobs: Vec<String>,
    /// Required logical stream names/ops.
    #[serde(default)]
    pub streams: Vec<StreamNeed>,
    /// Required logical service names (`<svc>.alakir`).
    #[serde(default)]
    pub services: Vec<String>,
    /// Required logical DO / Workflow targets and ops.
    #[serde(default)]
    pub dos: Vec<DoNeed>,
    /// Required CAS operations (`read`, `write`).
    #[serde(default)]
    pub cas: Vec<CasNeedOp>,
    /// Required distributed lease prefixes.
    #[serde(default)]
    pub leases: Vec<String>,
    /// Required outbound egress hosts.
    #[serde(default)]
    pub egress: Vec<String>,
}

/// Pure, environment-independent Wasm module manifest returned by `alakir_manifest()`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerManifest {
    #[serde(default)]
    pub default_worker: bool,
    #[serde(default)]
    pub do_classes: Vec<ManifestDoClass>,
    #[serde(default)]
    pub needs: ResourceNeeds,
}

/// Encode a [`WorkerManifest`] to CBOR (Wasm ABI v1).
pub fn encode_manifest(manifest: &WorkerManifest) -> Vec<u8> {
    encode_cbor(manifest).expect("encode CBOR WorkerManifest")
}

/// Decode a [`WorkerManifest`] from CBOR (Wasm ABI v1).
pub fn decode_manifest(raw: &[u8]) -> Result<WorkerManifest, String> {
    decode_cbor(raw)
}

#[doc(hidden)]
#[macro_export]
macro_rules! __apply_worker_need {
    ($needs:ident, secrets: [ $( $s:literal ),* $(,)? ]) => {
        $( $needs.secrets.push($s.to_string()); )*
    };
    ($needs:ident, databases: [ $( $d:literal ),* $(,)? ]) => {
        $( $needs.databases.push($d.to_string()); )*
    };
    ($needs:ident, jobs: [ $( $j:literal ),* $(,)? ]) => {
        $( $needs.jobs.push($j.to_string()); )*
    };
    ($needs:ident, streams: [ $( $st:literal ),* $(,)? ]) => {
        $( $needs.streams.push($crate::StreamNeed::parse($st)); )*
    };
    ($needs:ident, services: [ $( $svc:literal ),* $(,)? ]) => {
        $( $needs.services.push($svc.to_string()); )*
    };
    ($needs:ident, dos: [ $( $d:literal ),* $(,)? ]) => {
        $( $needs.dos.push($crate::DoNeed::parse($d)); )*
    };
    ($needs:ident, cas: [ $( $op:literal ),* $(,)? ]) => {
        $(
            match $op {
                "read" => $needs.cas.push($crate::CasNeedOp::Read),
                "write" => $needs.cas.push($crate::CasNeedOp::Write),
                other => panic!("unknown cas need op: {other}"),
            }
        )*
    };
    ($needs:ident, leases: [ $( $l:literal ),* $(,)? ]) => {
        $( $needs.leases.push($l.to_string()); )*
    };
    ($needs:ident, egress: [ $( $e:literal ),* $(,)? ]) => {
        $( $needs.egress.push($e.to_string()); )*
    };
}

/// Export multiple DO/Workflow classes (and a default stateless Worker) from one Wasm bundle
/// using Alakir's zero-host-import Wasm ABI v1 (CBOR), including `alakir_manifest()`.
///
/// Supports optional `workflows: { ... }` and `needs: { ... }` blocks:
/// ```ignore
/// export_worker! {
///     default: EdgeWorker,
///     classes: { "Session" => SessionActor, "Index" => IndexActor },
///     workflows: { "Onboarding" => OnboardingActor },
///     needs: {
///         databases: ["main"],
///         secrets: ["SLACK_BOT_TOKEN"],
///         jobs: ["runner"],
///         cas: ["read", "write"],
///         egress: ["slack.com"],
///     }
/// }
/// ```
#[macro_export]
macro_rules! export_worker {
    (
        default: $default:ty,
        classes: { $( $name:literal => $actor:ty ),* $(,)? }
        $(, workflows: { $( $wname:literal => $wactor:ty ),* $(,)? } )?
        $(, needs: { $( $nkey:ident : [ $( $nval:literal ),* $(,)? ] ),* $(,)? } )?
        $(,)?
    ) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn alakir_abi_version() -> u32 {
            $crate::ALAKIR_ABI_VERSION
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn alakir_manifest() -> u64 {
            #[allow(unused_mut)]
            let mut do_classes = Vec::new();
            $( do_classes.push($crate::ManifestDoClass::do_class($name)); )*
            $( $( do_classes.push($crate::ManifestDoClass::workflow($wname)); )* )?
            #[allow(unused_mut)]
            let mut needs = $crate::ResourceNeeds::default();
            $( $( $crate::__apply_worker_need!(needs, $nkey: [ $( $nval ),* ]); )* )?
            let manifest = $crate::WorkerManifest {
                default_worker: true,
                do_classes,
                needs,
            };
            $crate::pack_ptr_len($crate::encode_manifest(&manifest))
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn alakir_alloc(len: usize) -> *mut u8 {
            let mut buf = Vec::<u8>::with_capacity(len);
            let ptr = buf.as_mut_ptr();
            core::mem::forget(buf);
            ptr
        }

        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn alakir_dealloc(ptr: *mut u8, len: usize) {
            if !ptr.is_null() && len > 0 {
                unsafe {
                    drop(Vec::from_raw_parts(ptr, len, len));
                }
            }
        }

        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn alakir_step(ptr: *const u8, len: usize) -> u64 {
            let raw = unsafe { core::slice::from_raw_parts(ptr, len) };
            let input: $crate::StepInput =
                $crate::decode_cbor(raw).expect("valid CBOR StepInput");
            let out = match input.class.as_str() {
                $( $name => $crate::dispatch_step_parsed::<$actor>(input), )*
                $( $( $wname => $crate::dispatch_step_parsed::<$wactor>(input), )* )?
                _ => $crate::dispatch_step_parsed::<$default>(input),
            };
            $crate::pack_ptr_len(out)
        }

        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn alakir_view(ptr: *const u8, len: usize) -> u64 {
            let raw = unsafe { core::slice::from_raw_parts(ptr, len) };
            let input: $crate::ViewInput =
                $crate::decode_cbor(raw).expect("valid CBOR ViewInput");
            let out = match input.class.as_str() {
                $( $name => $crate::dispatch_view_parsed::<$actor>(input), )*
                $( $( $wname => $crate::dispatch_view_parsed::<$wactor>(input), )* )?
                _ => $crate::dispatch_view_parsed::<$default>(input),
            };
            $crate::pack_ptr_len(out)
        }
    };
}

/// Export an `Actor` implementation using Alakir's zero-host-import Wasm ABI v1 (CBOR).
#[macro_export]
macro_rules! export_actor {
    ($actor:ty) => {
        $crate::export_worker! {
            default: $actor,
            classes: {}
        }
    };
}

/// In-memory pure test harness for unit-testing and property-testing any `Actor` natively.
pub struct TestHarness<A: Actor> {
    pub state: A::State,
    pub now_ms: u64,
    pub rng_seed: Vec<u8>,
    pub env: BTreeMap<String, String>,
    pub self_key: Option<ObjectKey>,
    pub worker: String,
    pub last_logs: Vec<LogEntry>,
}

impl<A: Actor> Default for TestHarness<A> {
    fn default() -> Self {
        Self {
            state: A::State::default(),
            now_ms: 1_700_000_000_000,
            rng_seed: vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
            env: BTreeMap::new(),
            self_key: None,
            worker: String::new(),
            last_logs: Vec::new(),
        }
    }
}

impl<A: Actor> TestHarness<A> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn send(&mut self, msg: Msg) -> Vec<Cmd> {
        let prev = std::mem::take(&mut self.state);
        let mut ctx = Ctx::from_context(StepContext {
            now_ms: self.now_ms,
            rng_seed: self.rng_seed.clone(),
            env: self.env.clone(),
            self_key: self.self_key.clone(),
            worker: self.worker.clone(),
        });
        let (next, cmds) = A::update(prev, msg, &mut ctx);
        self.state = next;
        self.last_logs = ctx.into_logs();
        cmds
    }

    pub fn view(&mut self, req: HttpRequest) -> Option<HttpResponse> {
        let mut ctx = ViewCtx::from_context(ViewContext {
            now_ms: self.now_ms,
            env: self.env.clone(),
            self_key: self.self_key.clone(),
            worker: self.worker.clone(),
        });
        let resp = A::view(&self.state, req, &mut ctx);
        self.last_logs = ctx.into_logs();
        resp
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default, Serialize, Deserialize, PartialEq, Eq, Debug)]
    struct Counter {
        count: u64,
        last_ms: u64,
        last_uuid: String,
    }

    struct CounterActor;

    impl Actor for CounterActor {
        type State = Counter;

        fn update(mut state: Self::State, msg: Msg, ctx: &mut Ctx) -> (Self::State, Vec<Cmd>) {
            match msg {
                Msg::Http(req) => {
                    state.count += 1;
                    state.last_ms = ctx.now_ms();
                    state.last_uuid = ctx.uuid_v4();
                    ctx.info(format!("inc to {}", state.count));
                    let resp = HttpResponse::json(200, &state);
                    (state, vec![Cmd::reply_http(req.id, resp)])
                }
                Msg::Alarm { .. } => (Counter::default(), vec![]),
                _ => (state, vec![]),
            }
        }

        fn view(
            state: &Self::State,
            _req: HttpRequest,
            _ctx: &mut ViewCtx,
        ) -> Option<HttpResponse> {
            Some(HttpResponse::json(200, state))
        }
    }

    #[test]
    fn pure_actor_roundtrip_cbor_abi_v1_and_determinism() {
        let mut h = TestHarness::<CounterActor>::new();
        h.now_ms = 123_456;
        let cmds = h.send(Msg::Http(HttpRequest::post(1, "/inc", b"")));
        assert_eq!(h.state.count, 1);
        assert_eq!(h.state.last_ms, 123_456);
        assert_eq!(h.state.last_uuid.len(), 36);
        assert_eq!(cmds.len(), 1);
        assert_eq!(h.last_logs.len(), 1);
        assert_eq!(h.last_logs[0].level, LogLevel::Info);

        let view_resp = h.view(HttpRequest::get(2, "/")).unwrap();
        assert_eq!(view_resp.status, 200);

        // Verify ABI v1 CBOR dispatch produces bit-identical deterministic output.
        let step_in = encode_cbor(&StepInput {
            class: String::new(),
            state: Vec::new(),
            msg: Msg::Http(HttpRequest::post(1, "/inc", b"")),
            ctx: StepContext {
                now_ms: 123_456,
                rng_seed: vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
                env: BTreeMap::new(),
                self_key: None,
                worker: "demo".into(),
            },
        })
        .unwrap();
        let raw_out_a = dispatch_step::<CounterActor>(&step_in);
        let raw_out_b = dispatch_step::<CounterActor>(&step_in);
        assert_eq!(raw_out_a, raw_out_b, "pure step must be bit-identical");

        let step_out: StepOutput = decode_cbor(&raw_out_a).unwrap();
        assert_eq!(step_out.logs.len(), 1);

        let view_in = encode_cbor(&ViewInput {
            class: String::new(),
            state: step_out.state,
            req: HttpRequest::get(2, "/"),
            ctx: ViewContext {
                now_ms: 123_456,
                env: BTreeMap::new(),
                self_key: None,
                worker: "demo".into(),
            },
        })
        .unwrap();
        let view_out: ViewOutput = decode_cbor(&dispatch_view::<CounterActor>(&view_in)).unwrap();
        let decoded: Counter = serde_json::from_slice(&view_out.response.unwrap().body).unwrap();
        assert_eq!(decoded, h.state);
    }

    #[test]
    fn pbt_ctx_deterministic_prng_and_rfc4122_uuid_v4() {
        let mut state: u64 = 0x5EED_11C0;
        let mut next = || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            state
        };
        for _ in 0..100 {
            let now_ms = next();
            let seed = [next().to_le_bytes(), next().to_le_bytes()].concat();
            let sc = StepContext {
                now_ms,
                rng_seed: seed,
                env: BTreeMap::new(),
                self_key: None,
                worker: String::new(),
            };
            let mut c1 = Ctx::from_context(sc.clone());
            let mut c2 = Ctx::from_context(sc);
            let u1a = c1.uuid_v4();
            let u1b = c1.uuid_v4();
            let u2a = c2.uuid_v4();
            let u2b = c2.uuid_v4();
            // Deterministic replay: identical seeds produce identical sequences.
            assert_eq!(u1a, u2a);
            assert_eq!(u1b, u2b);
            // Distinct consecutive UUIDs within one step.
            assert_ne!(u1a, u1b);
            // Valid RFC 4122 v4 format (`xxxxxxxx-xxxx-4xxx-[89ab]xxx-xxxxxxxxxxxx`).
            for u in [&u1a, &u1b] {
                assert_eq!(u.len(), 36);
                assert_eq!(u.as_bytes()[14], b'4');
                assert!(matches!(u.as_bytes()[19], b'8' | b'9' | b'a' | b'b'));
            }
        }
    }

    #[test]
    fn worker_context_and_manifest_cbor_roundtrip() {
        let ctx_explicit = Ctx::from_context(StepContext {
            worker: "djinn-pr-42".into(),
            ..Default::default()
        });
        assert_eq!(ctx_explicit.worker(), "djinn-pr-42");

        // Older host without `worker` field falls back to `self_key.worker`.
        let ctx_legacy = Ctx::from_context(StepContext {
            self_key: Some(ObjectKey::new("legacy-w", "Session", "s1")),
            ..Default::default()
        });
        assert_eq!(ctx_legacy.worker(), "legacy-w");

        let manifest = WorkerManifest {
            default_worker: true,
            do_classes: vec![
                ManifestDoClass::do_class("Session"),
                ManifestDoClass::workflow("Onboarding"),
            ],
            needs: ResourceNeeds {
                secrets: vec!["SLACK_BOT_TOKEN".into()],
                databases: vec!["main".into()],
                jobs: vec!["runner".into()],
                streams: vec![StreamNeed::parse("events:produce")],
                services: vec!["morphology".into()],
                dos: vec![
                    DoNeed::parse("Session"),
                    DoNeed::parse("other/Billing:call"),
                ],
                cas: vec![CasNeedOp::Read, CasNeedOp::Write],
                leases: vec!["locks/*".into()],
                egress: vec!["slack.com".into()],
            },
        };
        let raw = encode_manifest(&manifest);
        let decoded = decode_manifest(&raw).unwrap();
        assert_eq!(decoded, manifest);
    }

    #[test]
    fn true_elm_cmd_msg_macros_effects_and_fuzz_envelope_unwrap() {
        #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
        enum ItemCall {
            Get,
        }
        #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
        enum ItemCast {
            Set(String),
        }
        do_ref!(ItemDo, call = ItemCall => String, cast = ItemCast);

        #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
        struct ItemState {
            label: String,
            alarm_hits: u64,
        }

        #[derive(Debug, Clone, Serialize, Deserialize)]
        struct RenameBody {
            label: String,
        }

        #[derive(Msg)]
        enum ItemMsg {
            #[http("GET /items/{slug}")]
            Get { slug: String, reply: HttpReply },
            #[http("POST /rename")]
            Rename {
                #[body]
                body: RenameBody,
                reply: HttpReply,
            },
            #[http_fallback]
            Other(HttpReply),
            #[call]
            Call(ItemCall, Reply<String>),
            #[cast]
            Cast(ItemCast),
            #[alarm("tick")]
            Tick,
            #[effect]
            GotDb {
                reply: HttpReply,
                slug: String,
                res: DbResult,
            },
        }

        struct ItemActor;

        #[actor]
        impl ElmActor for ItemActor {
            type State = ItemState;
            type Msg = ItemMsg;

            fn update(
                mut state: Self::State,
                msg: Self::Msg,
                ctx: &mut Ctx,
            ) -> (Self::State, ElmCmd<Self::Msg>) {
                match msg {
                    ItemMsg::Get { slug, reply } => (
                        state,
                        ctx.db("main")
                            .query("SELECT $1")
                            .param(SqlParam::Text(slug.clone()))
                            .then(ItemMsg::on_got_db(reply, slug)),
                    ),
                    ItemMsg::GotDb { reply, slug, res } => {
                        let resp = match res {
                            Ok(rows) => HttpResponse::json(
                                200,
                                &serde_json::json!({
                                    "slug": slug,
                                    "label": state.label,
                                    "rows": rows.rows.len(),
                                }),
                            ),
                            Err(e) => HttpResponse::text(500, e.0),
                        };
                        (state, reply.response(resp))
                    }
                    ItemMsg::Rename { body, reply } => {
                        state.label = body.label;
                        let cmd = reply.json(200, &state);
                        (state, cmd)
                    }
                    ItemMsg::Other(reply) => (state, reply.text(404, "nope")),
                    ItemMsg::Call(ItemCall::Get, reply) => {
                        let lbl = state.label.clone();
                        (state, reply.send(&lbl))
                    }
                    ItemMsg::Cast(ItemCast::Set(s)) => {
                        state.label = s;
                        (state, ElmCmd::none())
                    }
                    ItemMsg::Tick => {
                        state.alarm_hits += 1;
                        (state, ElmCmd::none())
                    }
                }
            }

            fn view(
                state: &Self::State,
                _req: HttpRequest,
                _ctx: &mut ViewCtx,
            ) -> Option<HttpResponse> {
                Some(HttpResponse::json(200, state))
            }
        }

        // 1. Typed cast + call + alarm + HTTP body auto-decode + auto-400 on bad JSON.
        let mut h = ElmTestHarness::<ItemActor>::new();
        assert!(
            h.send_raw(Msg::Cast {
                from: None,
                payload: serde_json::to_vec(&ItemCast::Set("hello".into())).unwrap(),
            })
            .is_empty()
        );
        assert_eq!(h.state().label, "hello");

        let bad_cmds = h.send_raw(Msg::Http(HttpRequest::post(7, "/rename", b"{not-json")));
        assert_eq!(bad_cmds.len(), 1);
        match &bad_cmds[0] {
            Cmd::ReplyHttp {
                req_id: 7,
                response,
            } => assert_eq!(response.status, 400),
            other => panic!("expected 400 ReplyHttp, got {other:?}"),
        }

        let rename_cmds = h.send_raw(Msg::Http(HttpRequest::post(
            8,
            "/rename",
            br#"{"label":"world"}"#,
        )));
        assert_eq!(rename_cmds.len(), 1);
        assert_eq!(h.state().label, "world");

        // 2. Async effect continuation with path param capture (percent-decoded) + zero user `pending` map!
        let db_cmds = h.send_raw(Msg::Http(HttpRequest::get(9, "/items/foo%20bar")));
        assert_eq!(db_cmds.len(), 1);
        let eff_id = match &db_cmds[0] {
            Cmd::QueryDb { id, db, .. } => {
                assert_eq!(db, "main");
                *id
            }
            other => panic!("expected QueryDb, got {other:?}"),
        };
        let reply_cmds = h.deliver_effect(
            eff_id,
            EffectOutput::DbRows {
                columns: vec!["x".into()],
                rows: vec![vec![Some("1".into())]],
            },
        );
        assert_eq!(reply_cmds.len(), 1);
        match &reply_cmds[0] {
            Cmd::ReplyHttp {
                req_id: 9,
                response,
            } => {
                assert_eq!(response.status, 200);
                let v: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
                assert_eq!(v["slug"], "foo bar");
                assert_eq!(v["label"], "world");
                assert_eq!(v["rows"], 1);
            }
            other => panic!("expected 200 ReplyHttp, got {other:?}"),
        }

        // 3. Alarm + Call + fallback + view.
        h.send_raw(Msg::Alarm {
            tag: "tick".into(),
            fired_at_ms: 100,
        });
        assert_eq!(h.state().alarm_hits, 1);

        let call_cmds = h.send_raw(Msg::Call {
            from: None,
            call_id: 42,
            payload: serde_json::to_vec(&ItemCall::Get).unwrap(),
        });
        assert_eq!(call_cmds.len(), 1);
        match &call_cmds[0] {
            Cmd::ReplyCall {
                call_id: 42,
                payload,
            } => {
                let s: String = serde_json::from_slice(payload).unwrap();
                assert_eq!(s, "world");
            }
            other => panic!("expected ReplyCall, got {other:?}"),
        }

        let fb_cmds = h.send_raw(Msg::Http(HttpRequest::get(10, "/unknown")));
        match &fb_cmds[0] {
            Cmd::ReplyHttp {
                req_id: 10,
                response,
            } => assert_eq!(response.status, 404),
            other => panic!("expected 404 fallback, got {other:?}"),
        }

        // 4. Verify `dispatch_step::<ItemActor>` (via `#[actor]` bridge) is bit-identical AND
        //    `fuzz::WorldView::do_state` transparently unwraps `ElmEnvelope`!
        let step_in = encode_cbor(&StepInput {
            class: "Item".into(),
            state: Vec::new(),
            msg: Msg::Cast {
                from: None,
                payload: serde_json::to_vec(&ItemCast::Set("fuzzed".into())).unwrap(),
            },
            ctx: StepContext {
                worker: "w".into(),
                ..Default::default()
            },
        })
        .unwrap();
        let out_a = dispatch_step::<ItemActor>(&step_in);
        let out_b = dispatch_step::<ItemActor>(&step_in);
        assert_eq!(out_a, out_b, "ElmActor CBOR step must be bit-identical");
        let step_out: StepOutput = decode_cbor(&out_a).unwrap();

        let mut obs_in = crate::fuzz::ObserveInput::default();
        obs_in.do_states.insert("Item/1".into(), step_out.state);
        let wv = crate::fuzz::WorldView::new(&obs_in);
        let unwrapped: ItemState = wv.do_state("Item", "1");
        assert_eq!(unwrapped.label, "fuzzed");

        // 5. Typed WorldInject helper builds matching cast payload.
        let inj = crate::fuzz::WorldInject::cast::<ItemDo>("1", &ItemCast::Set("ok".into()));
        assert!(
            matches!(inj, crate::fuzz::WorldInject::DoMsg { ref class, .. } if class == "ItemDo")
        );
    }

    #[test]
    fn elm_envelope_decodes_legacy_raw_state_and_rejects_corrupt_envelope() {
        #[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
        struct LegacyState {
            #[serde(default)]
            count: u64,
            #[serde(default)]
            name: String,
        }

        let legacy = LegacyState {
            count: 42,
            name: "pre-elm".into(),
        };

        // 1. Legacy raw CBOR blob upgrades cleanly into ElmEnvelope.
        let raw_cbor = encode_cbor(&legacy).unwrap();
        let env_cbor: ElmEnvelope<LegacyState, String> = decode_cbor(&raw_cbor).unwrap();
        assert!(env_cbor.marker);
        assert_eq!(env_cbor.state, legacy);
        assert_eq!(env_cbor.next_id, 0);
        assert!(env_cbor.pending.is_empty());

        // 2. Legacy raw JSON blob upgrades cleanly into ElmEnvelope.
        let raw_json = serde_json::to_vec(&legacy).unwrap();
        let env_json: ElmEnvelope<LegacyState, String> = serde_json::from_slice(&raw_json).unwrap();
        assert!(env_json.marker);
        assert_eq!(env_json.state, legacy);

        // 3. Round-tripped ElmEnvelope preserves state, next_id, and pending map (CBOR & JSON).
        let mut live = ElmEnvelope::<LegacyState, String> {
            marker: true,
            state: legacy.clone(),
            next_id: 7,
            pending: BTreeMap::from([(7, "cont-7".into())]),
        };
        let live_cbor = encode_cbor(&live).unwrap();
        let dec_live: ElmEnvelope<LegacyState, String> = decode_cbor(&live_cbor).unwrap();
        assert_eq!(dec_live.state, legacy);
        assert_eq!(dec_live.next_id, 7);
        assert_eq!(dec_live.pending.get(&7).map(String::as_str), Some("cont-7"));

        let live_json = serde_json::to_vec(&live).unwrap();
        let dec_live_json: ElmEnvelope<LegacyState, String> =
            serde_json::from_slice(&live_json).unwrap();
        assert_eq!(dec_live_json.state, legacy);
        assert_eq!(dec_live_json.next_id, 7);

        // 4. Corrupt marked envelope MUST fail strictly instead of silently returning LegacyState::default().
        let corrupt = serde_json::json!({
            "__alakir_elm_v1": true,
            "state": "not-a-struct",
        });
        let corrupt_cbor = encode_cbor(&corrupt).unwrap();
        assert!(decode_cbor::<ElmEnvelope<LegacyState, String>>(&corrupt_cbor).is_err());
        let corrupt_json = serde_json::to_vec(&corrupt).unwrap();
        assert!(serde_json::from_slice::<ElmEnvelope<LegacyState, String>>(&corrupt_json).is_err());

        live.state.count = 99;
        assert_eq!(live.count, 99);
    }

    #[test]
    fn secret_filters_empty_strings_and_macro_hygiene_escapes_call_errors() {
        let ctx = Ctx::from_context(StepContext {
            env: BTreeMap::from([
                ("EMPTY".into(), String::new()),
                ("TOKEN".into(), "s3cr3t".into()),
            ]),
            ..Default::default()
        });
        assert_eq!(ctx.secret("EMPTY"), None);
        assert_eq!(ctx.secret("MISSING"), None);
        assert_eq!(ctx.secret("TOKEN"), Some("s3cr3t"));
        let _ = ctx.now_ms();

        #[derive(Deserialize)]
        struct BodyPayload {
            delta: i64,
        }

        #[derive(crate::Msg)]
        #[allow(dead_code)]
        enum HygieneMsg {
            #[http("POST /x")]
            Post {
                #[body]
                req: BodyPayload,
                reply: HttpReply,
            },
            #[call]
            CallWithFieldName {
                call_id: String,
                reply: Reply<String>,
            },
            #[call]
            OtherCall(Reply<String>),
            #[effect]
            Done { output: String, res: DbResult },
        }

        // Bad JSON call payload with quoted field error produces valid JSON error reply.
        let decoded = HygieneMsg::from_msg(Msg::Call {
            from: None,
            call_id: 9,
            payload: br#"{"CallWithFieldName":{}}"#.to_vec(),
        });
        match decoded {
            DecodedMsg::Immediate(cmds) => match &cmds[0] {
                Cmd::ReplyCall {
                    call_id: 9,
                    payload,
                } => {
                    let parsed: serde_json::Value =
                        serde_json::from_slice(payload).expect("escaped valid JSON error");
                    assert!(parsed["error"].as_str().unwrap().contains("invalid call"));
                }
                other => panic!("expected ReplyCall, got {other:?}"),
            },
            _ => panic!("expected Immediate error reply"),
        }

        // Effect field named `output` does not shadow `EffectOutput`.
        let expect = HygieneMsg::on_done("meta".into());
        let rebuilt = HygieneMsg::from_effect(
            expect.cont,
            EffectOutput::DbRows {
                columns: Vec::new(),
                rows: Vec::new(),
            },
        );
        assert!(matches!(rebuilt, HygieneMsg::Done { output, res: Ok(_) } if output == "meta"));

        // HTTP named field `req` does not shadow `HttpRequest`.
        let http_dec = HygieneMsg::from_msg(Msg::Http(HttpRequest::post(
            12,
            "/x",
            br#"{"delta":5}"#.to_vec(),
        )));
        assert!(matches!(
            http_dec,
            DecodedMsg::Msg(HygieneMsg::Post {
                req: BodyPayload { delta: 5 },
                reply: HttpReply { req_id: 12 },
            })
        ));
    }

    #[test]
    #[should_panic(expected = "unknown DO op")]
    fn do_need_parse_panics_on_unknown_op() {
        let _ = DoNeed::parse("Session:cal");
    }

    #[test]
    fn elm_envelope_unit_state_multi_turn_cbor_and_json_roundtrip() {
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        enum EdgeCont {
            GotReply { reply: HttpReply },
        }

        let mut pending = BTreeMap::new();
        pending.insert(
            1,
            EdgeCont::GotReply {
                reply: HttpReply::new(42),
            },
        );
        let env = ElmEnvelope {
            marker: true,
            state: (),
            next_id: 2,
            pending,
        };

        // CBOR round-trip via both `decode_elm_envelope` and direct `ciborium::from_reader`.
        let cbor = encode_cbor(&env).unwrap();
        let via_direct: ElmEnvelope<(), EdgeCont> = decode_elm_envelope(&cbor);
        assert_eq!(via_direct.next_id, 2);
        assert_eq!(
            via_direct.pending.get(&1),
            Some(&EdgeCont::GotReply {
                reply: HttpReply::new(42)
            })
        );
        let via_serde: ElmEnvelope<(), EdgeCont> = decode_cbor(&cbor).unwrap();
        assert_eq!(via_serde.next_id, 2);
        assert_eq!(via_serde.pending, via_direct.pending);

        // JSON round-trip via both `decode_elm_envelope` and direct `serde_json::from_slice`.
        let json = serde_json::to_vec(&env).unwrap();
        let via_json_direct: ElmEnvelope<(), EdgeCont> = decode_elm_envelope(&json);
        assert_eq!(via_json_direct.next_id, 2);
        assert_eq!(via_json_direct.pending, via_direct.pending);
        let via_json_serde: ElmEnvelope<(), EdgeCont> = serde_json::from_slice(&json).unwrap();
        assert_eq!(via_json_serde.next_id, 2);
        assert_eq!(via_json_serde.pending, via_direct.pending);

        // Legacy raw unit `()` CBOR & JSON upgrade cleanly too.
        let raw_unit_cbor = encode_cbor(&()).unwrap();
        let upgraded: ElmEnvelope<(), EdgeCont> = decode_elm_envelope(&raw_unit_cbor);
        assert!(upgraded.pending.is_empty());
        let upgraded_json: ElmEnvelope<(), EdgeCont> = decode_elm_envelope(b"null");
        assert!(upgraded_json.pending.is_empty());
    }

    #[test]
    #[should_panic(expected = "unknown stream op")]
    fn stream_need_parse_panics_on_unknown_op() {
        let _ = StreamNeed::parse("events:prodce");
    }
}
