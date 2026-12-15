//! Per-allocation identity-bound Unix domain socket server (`ALAKIR_SOCK`).
//!
//! Exposes the exact same core cluster primitives to Nix + systemd Services & Jobs
//! that Wasm Workers/DOs access via `Ctx`/`Cmd` — enforcing the exact same deny-by-default
//! `Capabilities` policy based on the caller's socket identity (`AllocId`).

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use alakir_core::capabilities::{Capabilities, CasOp, DoOp, StreamOp};
use alakir_core::do_shard::ObjectKey;
use alakir_core::sandbox::{SandboxExecRequest, SandboxStartRequest};
use alakir_core::state::Command;
use alakir_core::types::{
    Alloc, AllocId, BranchName, CasDigest, DbName, SecretName, ServiceName, StreamName, WorkerName,
};
use alakir_sdk::HttpRequest as SdkHttpRequest;
use base64::Engine as _;
use tokio::net::UnixListener;
use tokio::sync::{mpsc, oneshot};

use crate::api::{
    CreateBranchRequest, DoCallRequest, DoCallResponse, DoViewResponse, LeaseAcquireRequest,
    LeaseReleaseRequest, LeaseRenewRequest, RunJobByNameRequest, SqlQueryRequest,
};
use crate::cas::CasStore;
use crate::do_backend::{DoDaemonReq, DoGateway, percent_decode_segment};
use crate::http::{
    HttpRequest, HttpResponse, read_http_request_stream, write_http_response_stream,
};
use crate::neon_compute::NeonCompute;
use crate::sandbox::SandboxEngine;
use crate::streams::StreamEngine;
use crate::telemetry::{ACTIVE_TRACE, TelemetryHub, TelemetrySpan, TraceContext, now_ns};

/// Identity-bound context captured once when spawning an allocation's Unix socket.
#[derive(Clone)]
pub struct AllocSockContext {
    pub alloc_id: AllocId,
    pub service: ServiceName,
    pub capabilities: Option<Capabilities>,
    pub secrets: Arc<BTreeMap<SecretName, Vec<u8>>>,
    pub cas: Arc<CasStore>,
    pub streams: Arc<StreamEngine>,
    pub telemetry: Arc<TelemetryHub>,
    pub neon_compute: Arc<NeonCompute>,
    pub do_gateway: Arc<DoGateway>,
    pub sandbox: Arc<SandboxEngine>,
    pub do_req_tx: mpsc::Sender<DoDaemonReq>,
}

/// Manages per-allocation Unix domain sockets (`<data_dir>/socks/a-<id>.sock`).
pub struct AllocSockManager {
    socks_dir: PathBuf,
    active: BTreeMap<AllocId, (PathBuf, tokio::task::JoinHandle<()>)>,
}

impl AllocSockManager {
    pub fn new(data_dir: &Path) -> io::Result<Self> {
        let preferred = data_dir.join("socks");
        // macOS `sockaddr_un.sun_path` is capped at 104 bytes; fall back to a short
        // per-data-dir path in `/tmp` when `data_dir` is deeply nested (e.g. macOS `$TMPDIR`).
        let socks_dir = if preferred.to_string_lossy().len() + 20 < 100 {
            preferred
        } else {
            let marker = data_dir.join(".socks_dir");
            let existing = fs::read_to_string(&marker)
                .ok()
                .map(|s| PathBuf::from(s.trim()))
                .filter(|p| p.to_string_lossy().starts_with("/tmp/ak-") && p.is_dir());
            if let Some(p) = existing {
                p
            } else {
                let mut nonce = [0u8; 6];
                let _ = getrandom::getrandom(&mut nonce);
                let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
                let p = PathBuf::from(format!("/tmp/ak-{hex}"));
                crate::tls::create_private_dir(&p)?;
                let _ = crate::tls::write_secret_file(&marker, p.to_string_lossy().as_bytes());
                p
            }
        };
        if !socks_dir.to_string_lossy().starts_with("/tmp/ak-") {
            fs::create_dir_all(&socks_dir)?;
            let _ = fs::set_permissions(&socks_dir, fs::Permissions::from_mode(0o755));
        }
        Ok(Self {
            socks_dir,
            active: BTreeMap::new(),
        })
    }

    pub fn socket_path(&self, id: AllocId) -> PathBuf {
        self.socks_dir.join(format!("a-{}.sock", id.0))
    }

    pub fn has_socket(&self, id: AllocId) -> bool {
        self.active.contains_key(&id)
    }

    /// Ensure a dedicated identity-bound Unix socket exists for `alloc` and return its path.
    #[allow(clippy::too_many_arguments)]
    pub fn ensure_socket(
        &mut self,
        alloc: &Alloc,
        secrets: BTreeMap<SecretName, Vec<u8>>,
        cas: Arc<CasStore>,
        streams: Arc<StreamEngine>,
        telemetry: Arc<TelemetryHub>,
        neon_compute: Arc<NeonCompute>,
        do_gateway: Arc<DoGateway>,
        sandbox: Arc<SandboxEngine>,
        do_req_tx: mpsc::Sender<DoDaemonReq>,
    ) -> io::Result<PathBuf> {
        if let Some((path, _)) = self.active.get(&alloc.id) {
            return Ok(path.clone());
        }
        let path = self.socket_path(alloc.id);
        let _ = fs::remove_file(&path);
        let listener = UnixListener::bind(&path)?;
        // Allow systemd DynamicUser processes to connect to their assigned socket.
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o666));

        let ctx = AllocSockContext {
            alloc_id: alloc.id,
            service: alloc.service.clone(),
            capabilities: alloc.spec.capabilities.clone(),
            secrets: Arc::new(secrets),
            cas,
            streams,
            telemetry,
            neon_compute,
            do_gateway,
            sandbox,
            do_req_tx,
        };

        let conn_sem = Arc::new(tokio::sync::Semaphore::new(64));
        let expected_alloc_id = alloc.id;
        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                if !verify_alloc_sock_peer(&stream, expected_alloc_id) {
                    tracing::warn!(
                        alloc_id = expected_alloc_id.0,
                        "rejected cross-allocation ALAKIR_SOCK connection via SO_PEERCRED"
                    );
                    continue;
                }
                let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                    continue;
                };
                let ctx = ctx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let resp = match tokio::time::timeout(
                        Duration::from_secs(30),
                        read_http_request_stream(&mut stream),
                    )
                    .await
                    {
                        Ok(Ok(req)) => {
                            let start = now_ns();
                            let method = req.method.clone();
                            let path_only =
                                req.path.split('?').next().unwrap_or(&req.path).to_string();
                            let (tctx, parent_sid) =
                                TraceContext::from_headers_or_new(&req.headers);
                            let resp = ACTIVE_TRACE
                                .scope(tctx.clone(), handle_alloc_sock_request(&ctx, req))
                                .await;
                            let mut attrs = BTreeMap::new();
                            attrs.insert("alloc_id".into(), serde_json::json!(ctx.alloc_id.0));
                            attrs.insert("http.method".into(), serde_json::json!(method));
                            attrs.insert("http.path".into(), serde_json::json!(path_only));
                            attrs.insert("http.status".into(), serde_json::json!(resp.status));
                            ctx.telemetry.emit_span(TelemetrySpan {
                                trace_id: tctx.trace_id,
                                span_id: tctx.span_id,
                                parent_span_id: parent_sid,
                                links: Vec::new(),
                                service: ctx.service.0.clone(),
                                node_id: ctx.telemetry.node_id.0,
                                kind: "alloc_sock".into(),
                                name: format!("{method} {path_only}"),
                                start_ns: start,
                                end_ns: now_ns(),
                                status: if resp.status >= 400 {
                                    "error".into()
                                } else {
                                    "ok".into()
                                },
                                error: (resp.status >= 400)
                                    .then(|| format!("HTTP {}", resp.status)),
                                attrs,
                            });
                            resp
                        }
                        Ok(Err(e)) => HttpResponse::error(400, format!("bad request: {e}")),
                        Err(_) => HttpResponse::error(408, "ALAKIR_SOCK request timeout"),
                    };
                    let _ = tokio::time::timeout(
                        Duration::from_secs(10),
                        write_http_response_stream(&mut stream, &resp),
                    )
                    .await;
                });
            }
        });

        self.active.insert(alloc.id, (path.clone(), handle));
        Ok(path)
    }

    pub fn remove_socket(&mut self, id: AllocId) {
        if let Some((path, handle)) = self.active.remove(&id) {
            handle.abort();
            let _ = fs::remove_file(path);
        }
    }

    pub fn retain_allocs(&mut self, keep: impl Fn(AllocId) -> bool) -> Vec<AllocId> {
        let to_remove: Vec<AllocId> = self
            .active
            .keys()
            .copied()
            .filter(|id| !keep(*id))
            .collect();
        for &id in &to_remove {
            self.remove_socket(id);
        }
        to_remove
    }

    pub fn shutdown_all(&mut self) {
        let ids: Vec<AllocId> = self.active.keys().copied().collect();
        for id in ids {
            self.remove_socket(id);
        }
    }
}

impl Drop for AllocSockManager {
    fn drop(&mut self) {
        self.shutdown_all();
        if self.socks_dir.starts_with("/tmp/ak-") {
            let _ = fs::remove_dir(&self.socks_dir);
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn check_cas(ctx: &AllocSockContext, op: CasOp) -> Result<(), HttpResponse> {
    if let Some(caps) = &ctx.capabilities
        && !caps.allows_cas(op)
    {
        return Err(HttpResponse::error(
            403,
            format!("capability denied: CAS {op:?} not declared in capabilities.cas"),
        ));
    }
    Ok(())
}

fn check_lease(ctx: &AllocSockContext, lease_name: &str) -> Result<(), HttpResponse> {
    if alakir_core::auth::is_system_lease(lease_name) {
        return Err(HttpResponse::error(
            403,
            format!("capability denied: lease '{lease_name}' is reserved for Alakir"),
        ));
    }
    if let Some(caps) = &ctx.capabilities
        && !caps.allows_lease(lease_name)
    {
        return Err(HttpResponse::error(
            403,
            format!("capability denied: lease '{lease_name}' not declared in capabilities.leases"),
        ));
    }
    Ok(())
}

fn check_db(ctx: &AllocSockContext, db: &DbName) -> Result<(), HttpResponse> {
    if alakir_core::auth::is_system_database(&db.0) {
        return Err(HttpResponse::error(
            403,
            format!(
                "capability denied: database '{}' is reserved for Alakir",
                db.0
            ),
        ));
    }
    if let Some(caps) = &ctx.capabilities
        && !caps.allows_database(db)
    {
        return Err(HttpResponse::error(
            403,
            format!(
                "capability denied: database '{}' not declared in capabilities.databases",
                db.0
            ),
        ));
    }
    Ok(())
}

fn check_do(
    ctx: &AllocSockContext,
    worker: &WorkerName,
    class: &str,
    op: DoOp,
) -> Result<(), HttpResponse> {
    if let Some(caps) = &ctx.capabilities
        && !caps.allows_do(None, worker, class, op)
    {
        return Err(HttpResponse::error(
            403,
            format!(
                "capability denied: DO {op:?} on '{}/{}' not declared in capabilities.dos",
                worker.0, class
            ),
        ));
    }
    Ok(())
}

fn check_secret(ctx: &AllocSockContext, name: &SecretName) -> Result<(), HttpResponse> {
    if alakir_core::alerts::is_alert_secret(&name.0) {
        return Err(HttpResponse::error(
            403,
            format!(
                "capability denied: secret '{}' is reserved for Alakir operator alerts",
                name.0
            ),
        ));
    }
    if alakir_core::auth::is_system_secret(&name.0) {
        return Err(HttpResponse::error(
            403,
            format!(
                "capability denied: secret '{}' is reserved for Alakir",
                name.0
            ),
        ));
    }
    if let Some(caps) = &ctx.capabilities
        && !caps.allows_secret(name)
    {
        return Err(HttpResponse::error(
            403,
            format!(
                "capability denied: secret '{}' not declared in capabilities.secrets",
                name.0
            ),
        ));
    }
    Ok(())
}

fn check_stream(
    ctx: &AllocSockContext,
    stream: &StreamName,
    op: StreamOp,
) -> Result<(), HttpResponse> {
    if let Some(caps) = &ctx.capabilities
        && !caps.allows_stream(stream, op)
    {
        return Err(HttpResponse::error(
            403,
            format!(
                "capability denied: stream '{}' ({op:?}) not declared in capabilities.streams",
                stream.0
            ),
        ));
    }
    Ok(())
}

fn check_job(ctx: &AllocSockContext, job_name: &str) -> Result<(), HttpResponse> {
    if let Some(caps) = &ctx.capabilities
        && !caps.allows_job(job_name)
    {
        return Err(HttpResponse::error(
            403,
            format!("capability denied: job '{job_name}' not declared in capabilities.jobs"),
        ));
    }
    Ok(())
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(percent_decode_segment(v));
        }
    }
    None
}

async fn propose_control(ctx: &AllocSockContext, cmd: Command) -> HttpResponse {
    let (tx, rx) = oneshot::channel();
    if ctx
        .do_req_tx
        .send(DoDaemonReq::ProposeControl { cmd, reply: tx })
        .await
        .is_err()
    {
        return HttpResponse::error(503, "daemon shutting down");
    }
    match tokio::time::timeout(Duration::from_secs(5), rx).await {
        Ok(Ok(resp)) => resp,
        _ => HttpResponse::error(503, "control proposal timed out"),
    }
}

async fn handle_alloc_sock_request(ctx: &AllocSockContext, req: HttpRequest) -> HttpResponse {
    let (path_only, query_str) = req.path.split_once('?').unwrap_or((&req.path, ""));
    let segs: Vec<&str> = path_only.trim_matches('/').split('/').collect();

    match (req.method.as_str(), segs.as_slice()) {
        ("GET", ["v1", "whoami"]) => HttpResponse::json(
            200,
            &serde_json::json!({
                "alloc_id": ctx.alloc_id.0,
                "service": ctx.service.0,
                "capabilities": ctx.capabilities,
            }),
        ),

        // ── CAS ──
        ("POST", ["v1", "cas"]) => {
            if let Err(resp) = check_cas(ctx, CasOp::Write) {
                return resp;
            }
            match ctx.cas.put(&req.body).await {
                Ok(digest) => HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "digest": digest.0,
                        "len": req.body.len(),
                    }),
                ),
                Err(e) => HttpResponse::error(500, format!("cas put failed: {e}")),
            }
        }
        ("GET", ["v1", "cas", raw_digest]) => {
            if let Err(resp) = check_cas(ctx, CasOp::Read) {
                return resp;
            }
            let digest = CasDigest(percent_decode_segment(raw_digest));
            if !digest.is_valid() {
                return HttpResponse::error(400, "invalid CAS digest");
            }
            match ctx.cas.get(&digest).await {
                Ok(bytes) => HttpResponse::bytes(200, "application/octet-stream", bytes),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    HttpResponse::error(404, "blob not found")
                }
                Err(e) => HttpResponse::error(500, format!("cas get failed: {e}")),
            }
        }
        ("HEAD", ["v1", "cas", raw_digest]) => {
            if let Err(resp) = check_cas(ctx, CasOp::Read) {
                return resp;
            }
            let digest = CasDigest(percent_decode_segment(raw_digest));
            if !digest.is_valid() {
                return HttpResponse::error(400, "invalid CAS digest");
            }
            if ctx.cas.exists(&digest).await.unwrap_or(false) {
                HttpResponse::head(200, "application/octet-stream", 0)
            } else {
                HttpResponse::error(404, "blob not found")
            }
        }

        // ── Alakir Streams ──
        ("POST", ["v1", "streams", raw_name, "append"]) => {
            let stream = StreamName(percent_decode_segment(raw_name));
            if let Err(resp) = check_stream(ctx, &stream, StreamOp::Produce) {
                return resp;
            }
            ctx.streams
                .handle_http_data(&req, &segs, query_str)
                .await
                .unwrap_or_else(|| HttpResponse::error(404, "unknown stream route"))
        }
        ("GET", ["v1", "streams", raw_name, "read"])
        | ("POST", ["v1", "streams", raw_name, "groups", _, "poll"])
        | ("POST", ["v1", "streams", raw_name, "groups", _, "commit"]) => {
            let stream = StreamName(percent_decode_segment(raw_name));
            if let Err(resp) = check_stream(ctx, &stream, StreamOp::Consume) {
                return resp;
            }
            ctx.streams
                .handle_http_data(&req, &segs, query_str)
                .await
                .unwrap_or_else(|| HttpResponse::error(404, "unknown stream route"))
        }

        // ── Registered One-Shot Jobs ──
        ("POST", ["v1", "jobs", "run", raw_name]) => {
            let name = percent_decode_segment(raw_name);
            if let Err(resp) = check_job(ctx, &name) {
                return resp;
            }
            let body = if req.body.is_empty() {
                RunJobByNameRequest::default()
            } else {
                match serde_json::from_slice::<RunJobByNameRequest>(&req.body) {
                    Ok(v) => v,
                    Err(e) => {
                        return HttpResponse::error(
                            400,
                            format!("invalid RunJobByNameRequest: {e}"),
                        );
                    }
                }
            };
            if body.env.contains_key("ALAKIR_CI_JOB") {
                return HttpResponse::error(
                    403,
                    "ALAKIR_CI_JOB env var is reserved for internal CI workers",
                );
            }
            propose_control(
                ctx,
                Command::RunJobByName {
                    name,
                    env_override: body.env,
                    now_ms: now_ms(),
                },
            )
            .await
        }

        // ── Distributed Leases ──
        ("POST", ["v1", "leases", "acquire"]) => {
            let b: LeaseAcquireRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => return HttpResponse::error(400, format!("invalid request: {e}")),
            };
            if let Err(resp) = check_lease(ctx, &b.name) {
                return resp;
            }
            propose_control(
                ctx,
                Command::AcquireLease {
                    name: b.name,
                    holder: b.holder,
                    ttl_ms: b.ttl_ms,
                    now_ms: now_ms(),
                    generation: b.generation,
                },
            )
            .await
        }
        ("POST", ["v1", "leases", "renew"]) => {
            let b: LeaseRenewRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => return HttpResponse::error(400, format!("invalid request: {e}")),
            };
            if let Err(resp) = check_lease(ctx, &b.name) {
                return resp;
            }
            propose_control(
                ctx,
                Command::RenewLease {
                    name: b.name,
                    holder: b.holder,
                    fence_token: b.fence_token,
                    ttl_ms: b.ttl_ms,
                    now_ms: now_ms(),
                },
            )
            .await
        }
        ("POST", ["v1", "leases", "release"]) => {
            let b: LeaseReleaseRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => return HttpResponse::error(400, format!("invalid request: {e}")),
            };
            if let Err(resp) = check_lease(ctx, &b.name) {
                return resp;
            }
            propose_control(
                ctx,
                Command::ReleaseLease {
                    name: b.name,
                    holder: b.holder,
                    fence_token: b.fence_token,
                },
            )
            .await
        }

        // ── Managed Postgres (Mini-Neon) ──
        ("GET", ["v1", "db", db, "branches"]) => {
            let db_name = DbName(percent_decode_segment(db));
            if let Err(resp) = check_db(ctx, &db_name) {
                return resp;
            }
            let (tx, rx) = oneshot::channel();
            if ctx
                .do_req_tx
                .send(DoDaemonReq::ListDbBranches {
                    db: db_name,
                    reply: tx,
                })
                .await
                .is_err()
            {
                return HttpResponse::error(503, "daemon shutting down");
            }
            match tokio::time::timeout(Duration::from_secs(5), rx).await {
                Ok(Ok(resp)) => resp,
                _ => HttpResponse::error(503, "branch listing timed out"),
            }
        }
        ("POST", ["v1", "db", db, "branches"]) => {
            let db_name = DbName(percent_decode_segment(db));
            if let Err(resp) = check_db(ctx, &db_name) {
                return resp;
            }
            let body: CreateBranchRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::error(400, format!("invalid CreateBranchRequest: {e}"));
                }
            };
            propose_control(
                ctx,
                Command::CreateDbBranch {
                    db: db_name,
                    branch: BranchName(body.name),
                    parent: BranchName(body.parent),
                    fork_lsn: body.fork_lsn,
                    now_ms: now_ms(),
                },
            )
            .await
        }
        ("DELETE", ["v1", "db", db, "branches", br]) => {
            let db_name = DbName(percent_decode_segment(db));
            if let Err(resp) = check_db(ctx, &db_name) {
                return resp;
            }
            let branch = BranchName(percent_decode_segment(br));
            propose_control(
                ctx,
                Command::DeleteDbBranch {
                    db: db_name,
                    branch,
                },
            )
            .await
        }
        ("POST", ["v1", "db", db, "sql"]) => {
            let db_name = DbName(percent_decode_segment(db));
            if let Err(resp) = check_db(ctx, &db_name) {
                return resp;
            }
            let body: SqlQueryRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => return HttpResponse::error(400, format!("invalid SqlQueryRequest: {e}")),
            };
            let branch = query_param(query_str, "branch")
                .map(BranchName)
                .unwrap_or_else(BranchName::main);
            match ctx
                .neon_compute
                .execute_sql(&db_name, &branch, &body.sql)
                .await
            {
                Ok(res) => HttpResponse::json(200, &res),
                Err(e) => HttpResponse::error(400, e),
            }
        }

        // ── Durable Objects & Workflows ──
        ("POST", ["v1", "do", worker, class, id, "call"]) => {
            let w = WorkerName(percent_decode_segment(worker));
            let c = percent_decode_segment(class);
            if w.0.contains('/') || c.contains('/') || w.0.is_empty() || c.is_empty() {
                return HttpResponse::error(400, "invalid DO worker or class name");
            }
            if let Err(resp) = check_do(ctx, &w, &c, DoOp::Call) {
                return resp;
            }
            let key = ObjectKey::new(w.0, c, percent_decode_segment(id));
            let body: DoCallRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => return HttpResponse::error(400, format!("invalid DoCallRequest: {e}")),
            };
            let payload = match base64::engine::general_purpose::STANDARD.decode(&body.payload_b64)
            {
                Ok(p) => p,
                Err(e) => return HttpResponse::error(400, format!("invalid payload_b64: {e}")),
            };
            let timeout =
                Duration::from_millis(body.timeout_ms.unwrap_or(5_000).clamp(50, 300_000));
            let verified_from = Some(ObjectKey::new(
                "_service",
                ctx.service.0.clone(),
                ctx.alloc_id.0.to_string(),
            ));
            match ctx
                .do_gateway
                .invoke_call(&key, verified_from, payload, timeout, true)
                .await
            {
                Ok((lsn, reply_bytes)) => HttpResponse::json(
                    200,
                    &DoCallResponse {
                        lsn,
                        payload_b64: base64::engine::general_purpose::STANDARD.encode(&reply_bytes),
                    },
                ),
                Err(e) => HttpResponse::error(503, e.to_string()),
            }
        }
        ("POST", ["v1", "do", worker, class, id, "cast"]) => {
            let w = WorkerName(percent_decode_segment(worker));
            let c = percent_decode_segment(class);
            if w.0.contains('/') || c.contains('/') || w.0.is_empty() || c.is_empty() {
                return HttpResponse::error(400, "invalid DO worker or class name");
            }
            if let Err(resp) = check_do(ctx, &w, &c, DoOp::Cast) {
                return resp;
            }
            let key = ObjectKey::new(w.0, c, percent_decode_segment(id));
            let payload = if let Ok(body) = serde_json::from_slice::<DoCallRequest>(&req.body) {
                match base64::engine::general_purpose::STANDARD.decode(&body.payload_b64) {
                    Ok(p) => p,
                    Err(e) => return HttpResponse::error(400, format!("invalid payload_b64: {e}")),
                }
            } else {
                req.body
            };
            match ctx.do_gateway.invoke_cast(&key, payload).await {
                Ok(()) => HttpResponse::json(200, &serde_json::json!({ "ok": true })),
                Err(e) => HttpResponse::error(503, e.to_string()),
            }
        }
        ("GET", ["v1", "do", worker, class, id, "view"]) => {
            let w = WorkerName(percent_decode_segment(worker));
            let c = percent_decode_segment(class);
            if let Err(resp) = check_do(ctx, &w, &c, DoOp::Call) {
                return resp;
            }
            let key = ObjectKey::new(w.0, c, percent_decode_segment(id));
            let lsn = query_param(query_str, "lsn").and_then(|s| s.parse::<u64>().ok());
            match ctx
                .do_gateway
                .invoke_view(&key, SdkHttpRequest::get(0, "/"), lsn)
                .await
            {
                Ok((resolved_lsn, resp)) => HttpResponse::json(
                    200,
                    &DoViewResponse {
                        lsn: resolved_lsn,
                        response: resp,
                    },
                ),
                Err(e) => HttpResponse::error(503, e.to_string()),
            }
        }

        // ── Ephemeral Sandboxes ──
        ("POST", ["v1", "sandbox", "exec"]) => {
            let body: SandboxExecRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::error(400, format!("invalid SandboxExecRequest: {e}"));
                }
            };
            match ctx
                .sandbox
                .exec(ctx.alloc_id, ctx.capabilities.as_ref(), body)
                .await
            {
                Ok(resp) => HttpResponse::json(200, &resp),
                Err((status, msg)) => HttpResponse::error(status, msg),
            }
        }
        ("POST", ["v1", "sandbox", "start"]) => {
            let body: SandboxStartRequest = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(e) => {
                    return HttpResponse::error(400, format!("invalid SandboxStartRequest: {e}"));
                }
            };
            match ctx
                .sandbox
                .start(ctx.alloc_id, ctx.capabilities.as_ref(), body)
                .await
            {
                Ok(resp) => HttpResponse::json(200, &resp),
                Err((status, msg)) => HttpResponse::error(status, msg),
            }
        }
        ("DELETE", ["v1", "sandbox", raw_id]) => {
            let id = percent_decode_segment(raw_id);
            match ctx.sandbox.stop(ctx.alloc_id, &id).await {
                Ok(()) => HttpResponse::json(200, &serde_json::json!({ "ok": true, "id": id })),
                Err((status, msg)) => HttpResponse::error(status, msg),
            }
        }
        (_, ["v1", "sandbox", raw_id, "http", rest @ ..]) => {
            let id = percent_decode_segment(raw_id);
            let mut sub_path = if rest.is_empty() {
                "/".to_string()
            } else {
                format!("/{}", rest.join("/"))
            };
            if !query_str.is_empty() {
                sub_path.push('?');
                sub_path.push_str(query_str);
            }
            ctx.sandbox
                .proxy_http(ctx.alloc_id, &id, &sub_path, &req)
                .await
        }

        // ── Secrets ──
        ("GET", ["v1", "secrets", rest @ ..]) if !rest.is_empty() => {
            let raw_name = rest
                .iter()
                .map(|s| percent_decode_segment(s))
                .collect::<Vec<_>>()
                .join("/");
            let sec_name = SecretName(raw_name);
            if let Err(resp) = check_secret(ctx, &sec_name) {
                return resp;
            }
            match ctx.secrets.get(&sec_name) {
                Some(bytes) => HttpResponse::json(
                    200,
                    &serde_json::json!({
                        "name": sec_name.0,
                        "value_utf8": String::from_utf8(bytes.clone()).ok(),
                        "value_b64": base64::engine::general_purpose::STANDARD.encode(bytes),
                    }),
                ),
                None => HttpResponse::error(404, format!("secret '{}' not found", sec_name.0)),
            }
        }

        _ => HttpResponse::error(404, "unknown ALAKIR_SOCK endpoint"),
    }
}

/// On Linux, enforce kernel `SO_PEERCRED` isolation so a `DynamicUser` workload can ONLY connect
/// to its own allocation's `ALAKIR_SOCK` (never a sibling workload's socket). Connections from
/// the daemon's own UID (e.g. local dev/tests) are allowed.
#[cfg(target_os = "linux")]
fn verify_alloc_sock_peer(stream: &tokio::net::UnixStream, expected_alloc_id: AllocId) -> bool {
    let Ok(cred) = stream.peer_cred() else {
        return false;
    };
    let my_uid = fs::metadata("/proc/self")
        .map(|m| std::os::unix::fs::MetadataExt::uid(&m))
        .unwrap_or(0);
    if cred.uid() == my_uid {
        return true;
    }
    let Some(pid) = cred.pid() else {
        return false;
    };
    let expected_unit = crate::runtime::unit_name(expected_alloc_id);
    fs::read_to_string(format!("/proc/{pid}/cgroup"))
        .map(|cg| cg.contains(&expected_unit))
        .unwrap_or(false)
}

#[cfg(not(target_os = "linux"))]
fn verify_alloc_sock_peer(_stream: &tokio::net::UnixStream, _expected_alloc_id: AllocId) -> bool {
    true
}
