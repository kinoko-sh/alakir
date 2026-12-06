//! Self-contained Observability built directly on Alakir's built-in `_telemetry` `Local` stream.
//!
//! Unifies:
//! - W3C `traceparent` context propagation (`TraceContext`) across Ingress, Elm-Wasm Workers/DOs,
//!   Mini-Neon SQL, `ALAKIR_SOCK`, and outbound/internal HTTP.
//! - Daemon `tracing` subscriber feeding both stderr and `_telemetry`.
//! - Localhost OTLP/HTTP protobuf + JSON receiver (`POST /v1/traces`, `POST /v1/logs`) with
//!   auto-injected per-allocation HMAC authentication (`x-alakir-alloc`) so any standard OTel SDK
//!   joins the exact same trace waterfall with zero user configuration.
//! - Continuous Nix/systemd `journald` tailer (with automatic JSON structured log parsing).

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alakir_core::streams::{NewStreamRecord, TELEMETRY_STREAM};
use alakir_core::types::{AllocId, NodeId, ServiceName, StreamName};
use prost::Message;
use ring::hmac;
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::do_backend::percent_decode_segment;
use crate::http::{HttpRequest, HttpResponse, read_http_request, write_http_response};
use crate::streams::StreamEngine;

pub const TRACEPARENT_HEADER: &str = "traceparent";
pub const ALAKIR_TRACE_ID_HEADER: &str = "x-alakir-trace-id";
pub const OTLP_ALLOC_HEADER: &str = "x-alakir-alloc";

/// W3C Trace Context (`00-<32-hex trace_id>-<16-hex span_id>-<2-hex flags>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceContext {
    pub trace_id: String,
    pub span_id: String,
    pub sampled: bool,
}

impl TraceContext {
    pub fn new_root() -> Self {
        Self {
            trace_id: random_hex(16),
            span_id: random_hex(8),
            sampled: true,
        }
    }

    pub fn child(&self) -> Self {
        Self {
            trace_id: self.trace_id.clone(),
            span_id: random_hex(8),
            sampled: self.sampled,
        }
    }

    pub fn to_traceparent(&self) -> String {
        let flags = if self.sampled { "01" } else { "00" };
        format!("00-{}-{}-{flags}", self.trace_id, self.span_id)
    }

    pub fn parse_traceparent(raw: &str) -> Option<Self> {
        let mut parts = raw.trim().split('-');
        let ver = parts.next()?;
        let tid = parts.next()?;
        let sid = parts.next()?;
        let flags = parts.next()?;
        if ver.len() != 2 || tid.len() != 32 || sid.len() != 16 || flags.len() != 2 {
            return None;
        }
        if !is_hex(tid) || !is_hex(sid) || !is_hex(flags) {
            return None;
        }
        if tid.bytes().all(|b| b == b'0') || sid.bytes().all(|b| b == b'0') {
            return None;
        }
        let f = u8::from_str_radix(flags, 16).ok()?;
        Some(Self {
            trace_id: tid.to_ascii_lowercase(),
            span_id: sid.to_ascii_lowercase(),
            sampled: (f & 1) != 0,
        })
    }

    pub fn from_headers_or_new(headers: &BTreeMap<String, String>) -> (Self, Option<String>) {
        if let Some(raw) = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(TRACEPARENT_HEADER))
            .map(|(_, v)| v)
            && let Some(parent) = Self::parse_traceparent(raw)
        {
            let parent_span = parent.span_id.clone();
            return (parent.child(), Some(parent_span));
        }
        (Self::new_root(), None)
    }
}

fn is_hex(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    if getrandom::getrandom(&mut buf).is_err() {
        let t = now_ns().to_le_bytes();
        for (i, b) in buf.iter_mut().enumerate() {
            *b = t[i % 8] ^ ((i as u8).wrapping_mul(37)).wrapping_add(1);
        }
    }
    if buf.iter().all(|&b| b == 0) {
        buf[0] = 1;
    }
    bytes_to_hex(&buf)
}

pub fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

tokio::task_local! {
    /// Active W3C trace context propagated automatically across async `.await` points.
    pub static ACTIVE_TRACE: TraceContext;
}

pub fn current_trace() -> Option<TraceContext> {
    ACTIVE_TRACE.try_with(Clone::clone).ok()
}

/// Causal link across asynchronous handoffs (`CastDo`, `SetAlarm`, Temporal activities).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpanLink {
    pub trace_id: String,
    pub span_id: String,
}

/// Unified distributed trace span stored in `_telemetry`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySpan {
    pub trace_id: String,
    pub span_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<SpanLink>,
    pub service: String,
    pub node_id: u64,
    pub kind: String,
    pub name: String,
    pub start_ns: u64,
    pub end_ns: u64,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub attrs: BTreeMap<String, serde_json::Value>,
}

/// Unified structured log entry stored in `_telemetry` (auto-correlated with active trace/span).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryLog {
    pub ts_ns: u64,
    pub level: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span_id: Option<String>,
    pub service: String,
    pub node_id: u64,
    pub source: String,
    pub body: String,
    #[serde(default)]
    pub attrs: BTreeMap<String, serde_json::Value>,
}

/// Response for `GET /v1/telemetry/logs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryLogsResponse {
    pub logs: Vec<TelemetryLog>,
}

/// Compact summary row returned by `GET /v1/telemetry/traces`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceSummary {
    pub trace_id: String,
    pub root_name: String,
    pub root_service: String,
    pub start_ns: u64,
    pub end_ns: u64,
    pub duration_ms: f64,
    pub span_count: usize,
    pub has_error: bool,
    pub services: Vec<String>,
}

/// Response for `GET /v1/telemetry/traces`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryTracesResponse {
    pub traces: Vec<TraceSummary>,
}

/// Full stitched waterfall + correlated logs returned by `GET /v1/telemetry/traces/<trace_id>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceDetailResponse {
    pub trace_id: String,
    pub start_ns: u64,
    pub end_ns: u64,
    pub duration_ms: f64,
    pub spans: Vec<TelemetrySpan>,
    pub logs: Vec<TelemetryLog>,
}

/// Per-node observability hub writing non-blocking spans & logs into `_telemetry`.
pub struct TelemetryHub {
    pub streams: Arc<StreamEngine>,
    pub node_id: NodeId,
    hmac_key: hmac::Key,
    api_token: Option<String>,
}

impl TelemetryHub {
    pub fn new(
        streams: Arc<StreamEngine>,
        node_id: NodeId,
        hmac_secret: &[u8],
        api_token: Option<String>,
    ) -> Arc<Self> {
        Arc::new(Self {
            streams,
            node_id,
            hmac_key: hmac::Key::new(hmac::HMAC_SHA256, hmac_secret),
            api_token,
        })
    }

    pub fn emit_span(&self, span: TelemetrySpan) {
        let mut tags = BTreeMap::new();
        tags.insert("type".to_string(), "span".to_string());
        tags.insert("service".to_string(), span.service.clone());
        tags.insert("kind".to_string(), span.kind.clone());
        tags.insert("status".to_string(), span.status.clone());
        let Ok(payload) = serde_json::to_vec(&span) else {
            return;
        };
        let rec = NewStreamRecord {
            ts_ns: span.start_ns,
            key: span.trace_id.into_bytes(),
            tags,
            payload,
        };
        let _ = self
            .streams
            .append_local_nonblocking(&StreamName(TELEMETRY_STREAM.to_string()), rec);
    }

    pub fn emit_log(&self, log: TelemetryLog) {
        let mut tags = BTreeMap::new();
        tags.insert("type".to_string(), "log".to_string());
        tags.insert("service".to_string(), log.service.clone());
        tags.insert("level".to_string(), log.level.clone());
        tags.insert("source".to_string(), log.source.clone());
        let key = log
            .trace_id
            .as_deref()
            .map(|s| s.as_bytes().to_vec())
            .unwrap_or_default();
        let Ok(payload) = serde_json::to_vec(&log) else {
            return;
        };
        let rec = NewStreamRecord {
            ts_ns: log.ts_ns,
            key,
            tags,
            payload,
        };
        let _ = self
            .streams
            .append_local_nonblocking(&StreamName(TELEMETRY_STREAM.to_string()), rec);
    }

    /// Parse a raw stdout/journald line from a Nix service or job (auto-detecting JSON structured logs)
    /// and emit it into `_telemetry`.
    pub fn ingest_service_log_line(
        &self,
        service: &str,
        alloc_id: Option<AllocId>,
        source: &str,
        line: &str,
    ) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        let mut level = "info".to_string();
        let mut body = trimmed.to_string();
        let mut trace_id: Option<String> = None;
        let mut span_id: Option<String> = None;
        let mut attrs = BTreeMap::new();
        if let Some(aid) = alloc_id {
            attrs.insert("alloc_id".to_string(), serde_json::json!(aid.0));
        }

        if trimmed.starts_with('{')
            && let Ok(serde_json::Value::Object(map)) = serde_json::from_str(trimmed)
        {
            if let Some(lvl) = map
                .get("level")
                .or_else(|| map.get("severity"))
                .and_then(|v| v.as_str())
            {
                level = normalize_level(lvl);
            }
            if let Some(msg) = map
                .get("message")
                .or_else(|| map.get("msg"))
                .or_else(|| map.get("fields").and_then(|f| f.get("message")))
                .and_then(|v| v.as_str())
            {
                body = msg.to_string();
            }
            if let Some(tid) = map
                .get("trace_id")
                .or_else(|| map.get("traceId"))
                .and_then(|v| v.as_str())
            {
                trace_id = Some(tid.to_ascii_lowercase());
            }
            if let Some(sid) = map
                .get("span_id")
                .or_else(|| map.get("spanId"))
                .and_then(|v| v.as_str())
            {
                span_id = Some(sid.to_ascii_lowercase());
            }
            for (k, v) in map {
                if !matches!(
                    k.as_str(),
                    "level"
                        | "severity"
                        | "message"
                        | "msg"
                        | "trace_id"
                        | "traceId"
                        | "span_id"
                        | "spanId"
                ) {
                    attrs.insert(k, v);
                }
            }
        }

        self.emit_log(TelemetryLog {
            ts_ns: now_ns(),
            level,
            trace_id,
            span_id,
            service: service.to_string(),
            node_id: self.node_id.0,
            source: source.to_string(),
            body,
            attrs,
        });
    }

    /// Mint a per-allocation HMAC token injected via `OTEL_EXPORTER_OTLP_HEADERS`.
    pub fn alloc_otlp_token(&self, alloc_id: AllocId, service: &ServiceName) -> String {
        let msg = format!("{}:{}", alloc_id.0, service.0);
        let tag = hmac::sign(&self.hmac_key, msg.as_bytes());
        format!("{msg}:{}", bytes_to_hex(tag.as_ref()))
    }

    /// Verify `x-alakir-alloc` header in constant time, returning authoritative `(AllocId, ServiceName)`.
    pub fn verify_alloc_otlp_token(&self, token: &str) -> Option<(AllocId, ServiceName)> {
        let (msg, sig_hex) = token.trim().rsplit_once(':')?;
        let sig_bytes = hex_to_bytes(sig_hex)?;
        hmac::verify(&self.hmac_key, msg.as_bytes(), &sig_bytes).ok()?;
        let (raw_id, svc) = msg.split_once(':')?;
        let aid: u64 = raw_id.parse().ok()?;
        Some((AllocId(aid), ServiceName(svc.to_string())))
    }

    /// Handle `POST /v1/traces` and `POST /v1/logs` (OTLP/HTTP protobuf or JSON).
    pub fn handle_otlp_http(&self, req: &HttpRequest) -> HttpResponse {
        let path = req.path.split('?').next().unwrap_or(&req.path);
        // Authenticate via per-alloc HMAC header OR cluster API bearer token.
        let alloc_identity = req
            .headers
            .get(OTLP_ALLOC_HEADER)
            .and_then(|v| self.verify_alloc_otlp_token(v));
        let token_ok = self
            .api_token
            .as_deref()
            .is_none_or(|exp| crate::http::ct_token_matches(req.auth_token.as_deref(), exp));
        if alloc_identity.is_none() && !token_ok {
            return HttpResponse::error(401, "unauthorized OTLP ingest");
        }

        let is_json = req
            .headers
            .get("content-type")
            .is_some_and(|ct| ct.to_ascii_lowercase().contains("json"));

        match (req.method.as_str(), path) {
            ("POST", "/v1/traces") => {
                let count = if is_json {
                    self.ingest_otlp_traces_json(&req.body, alloc_identity.as_ref())
                } else {
                    self.ingest_otlp_traces_proto(&req.body, alloc_identity.as_ref())
                };
                match count {
                    Ok(n) => HttpResponse::json(200, &serde_json::json!({ "acceptedSpans": n })),
                    Err(e) => HttpResponse::error(400, format!("invalid OTLP traces: {e}")),
                }
            }
            ("POST", "/v1/logs") => {
                let count = if is_json {
                    self.ingest_otlp_logs_json(&req.body, alloc_identity.as_ref())
                } else {
                    self.ingest_otlp_logs_proto(&req.body, alloc_identity.as_ref())
                };
                match count {
                    Ok(n) => HttpResponse::json(200, &serde_json::json!({ "acceptedLogs": n })),
                    Err(e) => HttpResponse::error(400, format!("invalid OTLP logs: {e}")),
                }
            }
            _ => HttpResponse::error(
                404,
                "unknown OTLP route (expected POST /v1/traces or /v1/logs)",
            ),
        }
    }

    fn ingest_otlp_traces_proto(
        &self,
        body: &[u8],
        alloc_id: Option<&(AllocId, ServiceName)>,
    ) -> Result<usize, String> {
        let msg = otlp::ExportTraceServiceRequest::decode(body).map_err(|e| e.to_string())?;
        let mut accepted = 0usize;
        for rs in msg.resource_spans {
            let res_svc = rs
                .resource
                .as_ref()
                .and_then(|r| otlp_find_str_attr(&r.attributes, "service.name"));
            let service = alloc_id
                .map(|(_, s)| s.0.clone())
                .or(res_svc)
                .unwrap_or_else(|| "unknown".to_string());
            for ss in rs.scope_spans {
                for sp in ss.spans {
                    let trace_id = if sp.trace_id.is_empty() {
                        random_hex(16)
                    } else {
                        bytes_to_hex(&sp.trace_id)
                    };
                    let span_id = if sp.span_id.is_empty() {
                        random_hex(8)
                    } else {
                        bytes_to_hex(&sp.span_id)
                    };
                    let parent_span_id =
                        (!sp.parent_span_id.is_empty()).then(|| bytes_to_hex(&sp.parent_span_id));
                    let mut attrs = otlp_attrs_to_map(&sp.attributes);
                    if let Some((aid, _)) = alloc_id {
                        attrs.insert("alloc_id".to_string(), serde_json::json!(aid.0));
                    }
                    let (status, error) = match sp.status {
                        Some(st) if st.code == 2 => (
                            "error".to_string(),
                            (!st.message.is_empty()).then_some(st.message),
                        ),
                        _ => ("ok".to_string(), None),
                    };
                    let links = sp
                        .links
                        .into_iter()
                        .filter(|l| !l.trace_id.is_empty() && !l.span_id.is_empty())
                        .map(|l| SpanLink {
                            trace_id: bytes_to_hex(&l.trace_id),
                            span_id: bytes_to_hex(&l.span_id),
                        })
                        .collect();
                    let start_ns = if sp.start_time_unix_nano > 0 {
                        sp.start_time_unix_nano
                    } else {
                        now_ns()
                    };
                    let end_ns = sp.end_time_unix_nano.max(start_ns);
                    self.emit_span(TelemetrySpan {
                        trace_id,
                        span_id,
                        parent_span_id,
                        links,
                        service: service.clone(),
                        node_id: self.node_id.0,
                        kind: "otlp".to_string(),
                        name: sp.name,
                        start_ns,
                        end_ns,
                        status,
                        error,
                        attrs,
                    });
                    accepted += 1;
                }
            }
        }
        Ok(accepted)
    }

    fn ingest_otlp_logs_proto(
        &self,
        body: &[u8],
        alloc_id: Option<&(AllocId, ServiceName)>,
    ) -> Result<usize, String> {
        let msg = otlp::ExportLogsServiceRequest::decode(body).map_err(|e| e.to_string())?;
        let mut accepted = 0usize;
        for rl in msg.resource_logs {
            let res_svc = rl
                .resource
                .as_ref()
                .and_then(|r| otlp_find_str_attr(&r.attributes, "service.name"));
            let service = alloc_id
                .map(|(_, s)| s.0.clone())
                .or(res_svc)
                .unwrap_or_else(|| "unknown".to_string());
            for sl in rl.scope_logs {
                for lr in sl.log_records {
                    let level = if !lr.severity_text.is_empty() {
                        normalize_level(&lr.severity_text)
                    } else {
                        otlp_severity_num_to_level(lr.severity_number).to_string()
                    };
                    let body_str = lr.body.as_ref().map(otlp_any_to_string).unwrap_or_default();
                    let trace_id = (!lr.trace_id.is_empty()).then(|| bytes_to_hex(&lr.trace_id));
                    let span_id = (!lr.span_id.is_empty()).then(|| bytes_to_hex(&lr.span_id));
                    let mut attrs = otlp_attrs_to_map(&lr.attributes);
                    if let Some((aid, _)) = alloc_id {
                        attrs.insert("alloc_id".to_string(), serde_json::json!(aid.0));
                    }
                    self.emit_log(TelemetryLog {
                        ts_ns: if lr.time_unix_nano > 0 {
                            lr.time_unix_nano
                        } else {
                            now_ns()
                        },
                        level,
                        trace_id,
                        span_id,
                        service: service.clone(),
                        node_id: self.node_id.0,
                        source: "otlp".to_string(),
                        body: body_str,
                        attrs,
                    });
                    accepted += 1;
                }
            }
        }
        Ok(accepted)
    }

    fn ingest_otlp_traces_json(
        &self,
        body: &[u8],
        alloc_id: Option<&(AllocId, ServiceName)>,
    ) -> Result<usize, String> {
        let root: serde_json::Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
        let mut accepted = 0usize;
        for rs in root
            .get("resourceSpans")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            let service = alloc_id
                .map(|(_, s)| s.0.clone())
                .or_else(|| json_find_attr(rs.get("resource"), "service.name"))
                .unwrap_or_else(|| "unknown".to_string());
            for ss in rs
                .get("scopeSpans")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
            {
                for sp in ss
                    .get("spans")
                    .and_then(|v| v.as_array())
                    .into_iter()
                    .flatten()
                {
                    let trace_id = sp
                        .get("traceId")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| random_hex(16));
                    let span_id = sp
                        .get("spanId")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_ascii_lowercase())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| random_hex(8));
                    let parent_span_id = sp
                        .get("parentSpanId")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_ascii_lowercase())
                        .filter(|s| !s.is_empty());
                    let name = sp
                        .get("name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("span")
                        .to_string();
                    let start_ns =
                        parse_u64_json(sp.get("startTimeUnixNano")).unwrap_or_else(now_ns);
                    let end_ns = parse_u64_json(sp.get("endTimeUnixNano"))
                        .unwrap_or(start_ns)
                        .max(start_ns);
                    let is_err = sp
                        .get("status")
                        .and_then(|s| s.get("code"))
                        .and_then(|c| c.as_u64())
                        == Some(2);
                    let err_msg = sp
                        .get("status")
                        .and_then(|s| s.get("message"))
                        .and_then(|m| m.as_str())
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let mut attrs = BTreeMap::new();
                    if let Some((aid, _)) = alloc_id {
                        attrs.insert("alloc_id".to_string(), serde_json::json!(aid.0));
                    }
                    self.emit_span(TelemetrySpan {
                        trace_id,
                        span_id,
                        parent_span_id,
                        links: Vec::new(),
                        service: service.clone(),
                        node_id: self.node_id.0,
                        kind: "otlp".to_string(),
                        name,
                        start_ns,
                        end_ns,
                        status: if is_err { "error".into() } else { "ok".into() },
                        error: err_msg,
                        attrs,
                    });
                    accepted += 1;
                }
            }
        }
        Ok(accepted)
    }

    fn ingest_otlp_logs_json(
        &self,
        body: &[u8],
        alloc_id: Option<&(AllocId, ServiceName)>,
    ) -> Result<usize, String> {
        let root: serde_json::Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
        let mut accepted = 0usize;
        for rl in root
            .get("resourceLogs")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            let service = alloc_id
                .map(|(_, s)| s.0.clone())
                .or_else(|| json_find_attr(rl.get("resource"), "service.name"))
                .unwrap_or_else(|| "unknown".to_string());
            for sl in rl
                .get("scopeLogs")
                .and_then(|v| v.as_array())
                .into_iter()
                .flatten()
            {
                for lr in sl
                    .get("logRecords")
                    .and_then(|v| v.as_array())
                    .into_iter()
                    .flatten()
                {
                    let level = lr
                        .get("severityText")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(normalize_level)
                        .unwrap_or_else(|| {
                            let n = lr
                                .get("severityNumber")
                                .and_then(|v| v.as_i64())
                                .unwrap_or(9) as i32;
                            otlp_severity_num_to_level(n).to_string()
                        });
                    let body_str = lr
                        .get("body")
                        .and_then(|b| b.get("stringValue").or(Some(b)))
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_string();
                    let trace_id = lr
                        .get("traceId")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_ascii_lowercase());
                    let span_id = lr
                        .get("spanId")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_ascii_lowercase());
                    let mut attrs = BTreeMap::new();
                    if let Some((aid, _)) = alloc_id {
                        attrs.insert("alloc_id".to_string(), serde_json::json!(aid.0));
                    }
                    self.emit_log(TelemetryLog {
                        ts_ns: parse_u64_json(lr.get("timeUnixNano")).unwrap_or_else(now_ns),
                        level,
                        trace_id,
                        span_id,
                        service: service.clone(),
                        node_id: self.node_id.0,
                        source: "otlp".to_string(),
                        body: body_str,
                        attrs,
                    });
                    accepted += 1;
                }
            }
        }
        Ok(accepted)
    }

    /// Handle `/v1/telemetry/{logs,traces,traces/<id>}` queries over `_telemetry` across the cluster.
    pub async fn handle_query_http(
        self: &Arc<Self>,
        method: &str,
        segs: &[&str],
        query: &str,
    ) -> Option<HttpResponse> {
        let tel_stream = StreamName(TELEMETRY_STREAM.to_string());
        match (method, segs) {
            ("GET", ["v1", "telemetry", "logs"]) => {
                let mut tags = BTreeMap::new();
                tags.insert("type".to_string(), "log".to_string());
                if let Some(svc) = tel_qparam(query, "service")
                    && !svc.is_empty()
                    && svc != "all"
                {
                    tags.insert("service".to_string(), svc);
                }
                if let Some(lvl) = tel_qparam(query, "level")
                    && !lvl.is_empty()
                {
                    tags.insert("level".to_string(), normalize_level(&lvl));
                }
                let trace_key = tel_qparam(query, "trace_id")
                    .or_else(|| tel_qparam(query, "trace"))
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_ascii_lowercase().into_bytes());
                let q_sub = tel_qparam(query, "q")
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_ascii_lowercase());
                let default_window_ns = 15u64 * 60 * 1_000_000_000;
                let since_ns =
                    match tel_qparam(query, "since_ns").and_then(|v| v.parse::<u64>().ok()) {
                        Some(0) => None,
                        Some(v) => Some(v),
                        None if trace_key.is_some() => None,
                        None => Some(now_ns().saturating_sub(default_window_ns)),
                    };
                let until_ns = tel_qparam(query, "until_ns").and_then(|v| v.parse::<u64>().ok());
                let limit = tel_qparam(query, "limit")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(200)
                    .clamp(1, 2_000);
                let fetch_limit = if q_sub.is_some() {
                    (limit * 4).min(4_000)
                } else {
                    limit
                };
                match self
                    .streams
                    .read(
                        &tel_stream,
                        None,
                        0,
                        since_ns,
                        until_ns,
                        trace_key,
                        tags,
                        fetch_limit,
                        false,
                    )
                    .await
                {
                    Ok(rd) => {
                        let mut logs: Vec<TelemetryLog> = rd
                            .records
                            .into_iter()
                            .filter_map(|r| {
                                let raw = r.payload_utf8?;
                                serde_json::from_str::<TelemetryLog>(&raw).ok()
                            })
                            .filter(|l| {
                                q_sub.as_deref().is_none_or(|needle| {
                                    l.body.to_ascii_lowercase().contains(needle)
                                        || l.service.to_ascii_lowercase().contains(needle)
                                })
                            })
                            .collect();
                        if logs.len() > limit {
                            let drop_n = logs.len() - limit;
                            logs.drain(..drop_n);
                        }
                        Some(HttpResponse::json(200, &TelemetryLogsResponse { logs }))
                    }
                    Err((code, msg)) => Some(HttpResponse::error(code, msg)),
                }
            }
            ("GET", ["v1", "telemetry", "traces"]) => {
                let mut tags = BTreeMap::new();
                tags.insert("type".to_string(), "span".to_string());
                let service_filter =
                    tel_qparam(query, "service").filter(|s| !s.is_empty() && s != "all");
                let errors_only =
                    matches!(tel_qparam(query, "errors").as_deref(), Some("1" | "true"));
                let min_ms = tel_qparam(query, "min_ms").and_then(|v| v.parse::<f64>().ok());
                let default_window_ns = 15u64 * 60 * 1_000_000_000;
                let since_ns =
                    match tel_qparam(query, "since_ns").and_then(|v| v.parse::<u64>().ok()) {
                        Some(0) => None,
                        Some(v) => Some(v),
                        None => Some(now_ns().saturating_sub(default_window_ns)),
                    };
                let until_ns = tel_qparam(query, "until_ns").and_then(|v| v.parse::<u64>().ok());
                let limit = tel_qparam(query, "limit")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(50)
                    .clamp(1, 500);
                match self
                    .streams
                    .read(
                        &tel_stream,
                        None,
                        0,
                        since_ns,
                        until_ns,
                        None,
                        tags,
                        4_000,
                        false,
                    )
                    .await
                {
                    Ok(rd) => {
                        let mut by_trace: BTreeMap<String, Vec<TelemetrySpan>> = BTreeMap::new();
                        for r in rd.records {
                            if let Some(raw) = r.payload_utf8
                                && let Ok(sp) = serde_json::from_str::<TelemetrySpan>(&raw)
                            {
                                by_trace.entry(sp.trace_id.clone()).or_default().push(sp);
                            }
                        }
                        let mut traces: Vec<TraceSummary> = by_trace
                            .into_iter()
                            .filter_map(|(trace_id, mut spans)| {
                                spans.sort_by_key(|s| s.start_ns);
                                let start_ns = spans.iter().map(|s| s.start_ns).min()?;
                                let end_ns = spans.iter().map(|s| s.end_ns).max()?;
                                let duration_ms =
                                    end_ns.saturating_sub(start_ns) as f64 / 1_000_000.0;
                                let root = spans
                                    .iter()
                                    .find(|s| s.parent_span_id.is_none())
                                    .unwrap_or(&spans[0]);
                                let has_error = spans.iter().any(|s| s.status == "error");
                                let mut svcs: Vec<String> = Vec::new();
                                for s in &spans {
                                    if !svcs.contains(&s.service) {
                                        svcs.push(s.service.clone());
                                    }
                                }
                                if let Some(ref sf) = service_filter
                                    && !svcs.iter().any(|s| s == sf)
                                {
                                    return None;
                                }
                                if errors_only && !has_error {
                                    return None;
                                }
                                if let Some(mm) = min_ms
                                    && duration_ms < mm
                                {
                                    return None;
                                }
                                Some(TraceSummary {
                                    trace_id,
                                    root_name: root.name.clone(),
                                    root_service: root.service.clone(),
                                    start_ns,
                                    end_ns,
                                    duration_ms,
                                    span_count: spans.len(),
                                    has_error,
                                    services: svcs,
                                })
                            })
                            .collect();
                        traces.sort_by_key(|a| std::cmp::Reverse(a.start_ns));
                        traces.truncate(limit);
                        Some(HttpResponse::json(200, &TelemetryTracesResponse { traces }))
                    }
                    Err((code, msg)) => Some(HttpResponse::error(code, msg)),
                }
            }
            ("GET", ["v1", "telemetry", "traces", raw_id]) => {
                let trace_id = percent_decode_segment(raw_id).to_ascii_lowercase();
                let since_ns = tel_qparam(query, "since_ns")
                    .and_then(|v| v.parse::<u64>().ok())
                    .filter(|&v| v > 0);
                let until_ns = tel_qparam(query, "until_ns")
                    .and_then(|v| v.parse::<u64>().ok())
                    .filter(|&v| v > 0);
                match self
                    .streams
                    .read(
                        &tel_stream,
                        None,
                        0,
                        since_ns,
                        until_ns,
                        Some(trace_id.as_bytes().to_vec()),
                        BTreeMap::new(),
                        5_000,
                        false,
                    )
                    .await
                {
                    Ok(rd) => {
                        let mut spans = Vec::new();
                        let mut logs = Vec::new();
                        for r in rd.records {
                            let Some(raw) = r.payload_utf8 else { continue };
                            match r.tags.get("type").map(String::as_str) {
                                Some("span") => {
                                    if let Ok(sp) = serde_json::from_str::<TelemetrySpan>(&raw) {
                                        spans.push(sp);
                                    }
                                }
                                Some("log") => {
                                    if let Ok(lg) = serde_json::from_str::<TelemetryLog>(&raw) {
                                        logs.push(lg);
                                    }
                                }
                                _ => {}
                            }
                        }
                        spans.sort_by_key(|s| (s.start_ns, s.end_ns));
                        logs.sort_by_key(|l| l.ts_ns);
                        let start_ns = spans
                            .iter()
                            .map(|s| s.start_ns)
                            .chain(logs.iter().map(|l| l.ts_ns))
                            .min()
                            .unwrap_or(0);
                        let end_ns = spans
                            .iter()
                            .map(|s| s.end_ns)
                            .chain(logs.iter().map(|l| l.ts_ns))
                            .max()
                            .unwrap_or(start_ns);
                        let duration_ms = end_ns.saturating_sub(start_ns) as f64 / 1_000_000.0;
                        Some(HttpResponse::json(
                            200,
                            &TraceDetailResponse {
                                trace_id,
                                start_ns,
                                end_ns,
                                duration_ms,
                                spans,
                                logs,
                            },
                        ))
                    }
                    Err((code, msg)) => Some(HttpResponse::error(code, msg)),
                }
            }
            _ => None,
        }
    }

    /// Stream live cluster-wide logs over SSE (`GET /v1/telemetry/stream`).
    pub async fn serve_logs_sse<S: tokio::io::AsyncWrite + Unpin>(
        self: &Arc<Self>,
        query: &str,
        socket: &mut S,
        shutdown_rx: watch::Receiver<bool>,
    ) {
        let mut qs_parts = vec!["tag=type:log".to_string(), "replay=1".to_string()];
        if let Some(svc) = tel_qparam(query, "service")
            && !svc.is_empty()
            && svc != "all"
        {
            qs_parts.push(format!(
                "tag=service:{}",
                crate::http::percent_encode_component(&svc)
            ));
        }
        if let Some(lvl) = tel_qparam(query, "level")
            && !lvl.is_empty()
        {
            qs_parts.push(format!(
                "tag=level:{}",
                crate::http::percent_encode_component(&normalize_level(&lvl))
            ));
        }
        if let Some(tid) = tel_qparam(query, "trace_id").or_else(|| tel_qparam(query, "trace"))
            && !tid.is_empty()
        {
            qs_parts.push(format!(
                "key={}",
                crate::http::percent_encode_component(&tid.to_ascii_lowercase())
            ));
        }
        if let Some(lim) = tel_qparam(query, "limit")
            && let Ok(n) = lim.parse::<usize>()
        {
            qs_parts.push(format!("limit={n}"));
        }
        let stream_query = qs_parts.join("&");
        self.streams
            .serve_sse_tail(
                &StreamName(TELEMETRY_STREAM.to_string()),
                &stream_query,
                socket,
                shutdown_rx,
            )
            .await;
    }
}

fn tel_qparam(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(percent_decode_segment(v));
        }
    }
    None
}

/// Spawn the localhost OTLP/HTTP receiver (`127.0.0.1:<port>`).
///
/// Uses `ALAKIR_OTLP_ADDR` if configured, otherwise binds an ephemeral localhost port so multiple
/// daemons on one host (tests/dev) never collide while still auto-injecting `OTEL_EXPORTER_OTLP_ENDPOINT`
/// into every Nix service & job!
pub async fn spawn_otlp_listener(
    hub: Arc<TelemetryHub>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<SocketAddr> {
    let bind_addr = std::env::var("ALAKIR_OTLP_ADDR").unwrap_or_else(|_| "127.0.0.1:0".to_string());
    let listener = TcpListener::bind(&bind_addr).await?;
    let local_addr = listener.local_addr()?;

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    };
                    let hub = hub.clone();
                    tokio::spawn(async move {
                        let resp = match tokio::time::timeout(
                            Duration::from_secs(10),
                            read_http_request(&mut stream),
                        )
                        .await
                        {
                            Ok(Ok(req)) => hub.handle_otlp_http(&req),
                            Ok(Err(e)) => HttpResponse::error(400, format!("bad OTLP request: {e}")),
                            Err(_) => return,
                        };
                        let _ = tokio::time::timeout(
                            Duration::from_secs(5),
                            write_http_response(&mut stream, &resp),
                        )
                        .await;
                    });
                }
            }
        }
    });

    Ok(local_addr)
}

/// On Linux with systemd, spawn a continuous `journalctl -f` tailer for `alakir-*` units feeding `_telemetry`.
#[cfg(target_os = "linux")]
pub fn spawn_journald_tailer(hub: Arc<TelemetryHub>, mut shutdown_rx: watch::Receiver<bool>) {
    tokio::spawn(async move {
        let mut child = match tokio::process::Command::new("journalctl")
            .args([
                "-f",
                "-n",
                "0",
                "-o",
                "json",
                "-u",
                "alakir-*",
                "--no-pager",
            ])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
        {
            Ok(c) => c,
            Err(_) => return,
        };
        let Some(stdout) = child.stdout.take() else {
            return;
        };
        let mut lines = BufReader::new(stdout).lines();
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    let _ = child.kill().await;
                    break;
                }
                line = lines.next_line() => {
                    match line {
                        Ok(Some(raw)) => {
                            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) {
                                let unit = val
                                    .get("_SYSTEMD_UNIT")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("systemd");
                                let msg = val
                                    .get("MESSAGE")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("");
                                // Parse alloc_id from unit name `alakir-<svc>-<alloc_id>.service`.
                                let (svc, alloc_id) = parse_alakir_unit_name(unit);
                                hub.ingest_service_log_line(&svc, alloc_id, "service", msg);
                            }
                        }
                        _ => break,
                    }
                }
            }
        }
    });
}

#[cfg(not(target_os = "linux"))]
pub fn spawn_journald_tailer(_hub: Arc<TelemetryHub>, _shutdown_rx: watch::Receiver<bool>) {}

#[allow(dead_code)]
fn parse_alakir_unit_name(unit: &str) -> (String, Option<AllocId>) {
    let stem = unit
        .strip_prefix("alakir-")
        .unwrap_or(unit)
        .strip_suffix(".service")
        .unwrap_or(unit);
    if let Some((svc, id_str)) = stem.rsplit_once('-')
        && let Ok(id) = id_str.parse::<u64>()
    {
        return (svc.to_string(), Some(AllocId(id)));
    }
    (stem.to_string(), None)
}

// ── Lightweight Global Daemon `tracing::Subscriber` ───────────────────────────

static GLOBAL_TELEMETRY_HUB: OnceLock<RwLock<Option<Arc<TelemetryHub>>>> = OnceLock::new();
static TRACING_INSTALLED: OnceLock<()> = OnceLock::new();

/// Register `hub` as the active target for daemon `tracing::*!` events (safe to call repeatedly).
pub fn register_global_tracing_hub(hub: Arc<TelemetryHub>) {
    let slot = GLOBAL_TELEMETRY_HUB.get_or_init(|| RwLock::new(None));
    *slot.write().unwrap() = Some(hub);
    TRACING_INSTALLED.get_or_init(|| {
        let _ = tracing::subscriber::set_global_default(AlakirTracingSubscriber::default());
    });
}

#[derive(Default)]
struct AlakirTracingSubscriber {
    next_id: AtomicU64,
}

struct JsonFieldVisitor {
    message: String,
    attrs: BTreeMap<String, serde_json::Value>,
}

impl tracing::field::Visit for JsonFieldVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        } else {
            self.attrs.insert(
                field.name().to_string(),
                serde_json::json!(format!("{value:?}")),
            );
        }
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_string();
        } else {
            self.attrs
                .insert(field.name().to_string(), serde_json::json!(value));
        }
    }

    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        self.attrs
            .insert(field.name().to_string(), serde_json::json!(value));
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.attrs
            .insert(field.name().to_string(), serde_json::json!(value));
    }

    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.attrs
            .insert(field.name().to_string(), serde_json::json!(value));
    }
}

impl tracing::Subscriber for AlakirTracingSubscriber {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::INFO
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        tracing::span::Id::from_u64(id)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}
    fn enter(&self, _span: &tracing::span::Id) {}
    fn exit(&self, _span: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut visitor = JsonFieldVisitor {
            message: String::new(),
            attrs: BTreeMap::new(),
        };
        event.record(&mut visitor);
        let meta = event.metadata();
        let level = normalize_level(meta.level().as_str());
        visitor
            .attrs
            .insert("target".to_string(), serde_json::json!(meta.target()));

        let trace = current_trace();
        if let Some(hub) = GLOBAL_TELEMETRY_HUB
            .get()
            .and_then(|s| s.read().ok())
            .and_then(|g| g.clone())
        {
            hub.emit_log(TelemetryLog {
                ts_ns: now_ns(),
                level,
                trace_id: trace.as_ref().map(|t| t.trace_id.clone()),
                span_id: trace.as_ref().map(|t| t.span_id.clone()),
                service: "alakir".to_string(),
                node_id: hub.node_id.0,
                source: "daemon".to_string(),
                body: visitor.message,
                attrs: visitor.attrs,
            });
        }
    }
}

// ── Minimal Wire-Exact OTLP/HTTP Protobuf Structs (`prost`, zero OTel SDK deps) ─

pub mod otlp {
    use prost::Message;

    #[derive(Clone, PartialEq, Message)]
    pub struct AnyValue {
        #[prost(oneof = "any_value::Value", tags = "1, 2, 3, 4, 7")]
        pub value: Option<any_value::Value>,
    }

    pub mod any_value {
        use prost::Oneof;

        #[derive(Clone, PartialEq, Oneof)]
        pub enum Value {
            #[prost(string, tag = "1")]
            StringValue(String),
            #[prost(bool, tag = "2")]
            BoolValue(bool),
            #[prost(int64, tag = "3")]
            IntValue(i64),
            #[prost(double, tag = "4")]
            DoubleValue(f64),
            #[prost(bytes, tag = "7")]
            BytesValue(Vec<u8>),
        }
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct KeyValue {
        #[prost(string, tag = "1")]
        pub key: String,
        #[prost(message, optional, tag = "2")]
        pub value: Option<AnyValue>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct Resource {
        #[prost(message, repeated, tag = "1")]
        pub attributes: Vec<KeyValue>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct Status {
        #[prost(string, tag = "2")]
        pub message: String,
        #[prost(int32, tag = "3")]
        pub code: i32,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct SpanLinkProto {
        #[prost(bytes = "vec", tag = "1")]
        pub trace_id: Vec<u8>,
        #[prost(bytes = "vec", tag = "2")]
        pub span_id: Vec<u8>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct Span {
        #[prost(bytes = "vec", tag = "1")]
        pub trace_id: Vec<u8>,
        #[prost(bytes = "vec", tag = "2")]
        pub span_id: Vec<u8>,
        #[prost(bytes = "vec", tag = "4")]
        pub parent_span_id: Vec<u8>,
        #[prost(string, tag = "5")]
        pub name: String,
        #[prost(fixed64, tag = "7")]
        pub start_time_unix_nano: u64,
        #[prost(fixed64, tag = "8")]
        pub end_time_unix_nano: u64,
        #[prost(message, repeated, tag = "9")]
        pub attributes: Vec<KeyValue>,
        #[prost(message, repeated, tag = "13")]
        pub links: Vec<SpanLinkProto>,
        #[prost(message, optional, tag = "15")]
        pub status: Option<Status>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct ScopeSpans {
        #[prost(message, repeated, tag = "2")]
        pub spans: Vec<Span>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct ResourceSpans {
        #[prost(message, optional, tag = "1")]
        pub resource: Option<Resource>,
        #[prost(message, repeated, tag = "2")]
        pub scope_spans: Vec<ScopeSpans>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct ExportTraceServiceRequest {
        #[prost(message, repeated, tag = "1")]
        pub resource_spans: Vec<ResourceSpans>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct LogRecord {
        #[prost(fixed64, tag = "1")]
        pub time_unix_nano: u64,
        #[prost(int32, tag = "2")]
        pub severity_number: i32,
        #[prost(string, tag = "3")]
        pub severity_text: String,
        #[prost(message, optional, tag = "5")]
        pub body: Option<AnyValue>,
        #[prost(message, repeated, tag = "6")]
        pub attributes: Vec<KeyValue>,
        #[prost(bytes = "vec", tag = "9")]
        pub trace_id: Vec<u8>,
        #[prost(bytes = "vec", tag = "10")]
        pub span_id: Vec<u8>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct ScopeLogs {
        #[prost(message, repeated, tag = "2")]
        pub log_records: Vec<LogRecord>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct ResourceLogs {
        #[prost(message, optional, tag = "1")]
        pub resource: Option<Resource>,
        #[prost(message, repeated, tag = "2")]
        pub scope_logs: Vec<ScopeLogs>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct ExportLogsServiceRequest {
        #[prost(message, repeated, tag = "1")]
        pub resource_logs: Vec<ResourceLogs>,
    }
}

fn otlp_any_to_json(val: &otlp::AnyValue) -> serde_json::Value {
    match &val.value {
        Some(otlp::any_value::Value::StringValue(s)) => serde_json::json!(s),
        Some(otlp::any_value::Value::BoolValue(b)) => serde_json::json!(b),
        Some(otlp::any_value::Value::IntValue(i)) => serde_json::json!(i),
        Some(otlp::any_value::Value::DoubleValue(d)) => serde_json::json!(d),
        Some(otlp::any_value::Value::BytesValue(b)) => serde_json::json!(bytes_to_hex(b)),
        None => serde_json::Value::Null,
    }
}

fn otlp_any_to_string(val: &otlp::AnyValue) -> String {
    match &val.value {
        Some(otlp::any_value::Value::StringValue(s)) => s.clone(),
        Some(otlp::any_value::Value::BoolValue(b)) => b.to_string(),
        Some(otlp::any_value::Value::IntValue(i)) => i.to_string(),
        Some(otlp::any_value::Value::DoubleValue(d)) => d.to_string(),
        Some(otlp::any_value::Value::BytesValue(b)) => bytes_to_hex(b),
        None => String::new(),
    }
}

fn otlp_attrs_to_map(attrs: &[otlp::KeyValue]) -> BTreeMap<String, serde_json::Value> {
    let mut out = BTreeMap::new();
    for kv in attrs {
        if let Some(ref v) = kv.value {
            out.insert(kv.key.clone(), otlp_any_to_json(v));
        }
    }
    out
}

fn otlp_find_str_attr(attrs: &[otlp::KeyValue], key: &str) -> Option<String> {
    attrs
        .iter()
        .find(|kv| kv.key == key)
        .and_then(|kv| kv.value.as_ref())
        .map(otlp_any_to_string)
        .filter(|s| !s.is_empty())
}

fn json_find_attr(resource: Option<&serde_json::Value>, key: &str) -> Option<String> {
    let attrs = resource?.get("attributes")?.as_array()?;
    for kv in attrs {
        if kv.get("key").and_then(|v| v.as_str()) == Some(key)
            && let Some(s) = kv
                .get("value")
                .and_then(|v| v.get("stringValue"))
                .and_then(|v| v.as_str())
        {
            return Some(s.to_string());
        }
    }
    None
}

fn parse_u64_json(v: Option<&serde_json::Value>) -> Option<u64> {
    let v = v?;
    v.as_u64()
        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
}

fn normalize_level(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "trace" | "debug" => "debug".to_string(),
        "warn" | "warning" => "warn".to_string(),
        "error" | "err" | "fatal" | "crit" | "critical" => "error".to_string(),
        _ => "info".to_string(),
    }
}

fn otlp_severity_num_to_level(n: i32) -> &'static str {
    match n {
        1..=8 => "debug",
        9..=12 => "info",
        13..=16 => "warn",
        17..=24 => "error",
        _ => "info",
    }
}

fn hex_to_bytes(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for chunk in hex.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(chunk).ok()?;
        out.push(u8::from_str_radix(s, 16).ok()?);
    }
    Some(out)
}
