use std::collections::BTreeMap;
use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use alakir_core::do_shard::ObjectKey;
use alakir_sdk::{HttpRequest as SdkHttpRequest, HttpResponse as SdkHttpResponse};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::header::{
    CONNECTION, HOST, HeaderName, HeaderValue, LOCATION, TRANSFER_ENCODING, UPGRADE,
};
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, Uri};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use super::IngressConfig;
use super::router::{IngressSnapshot, MatchedWorkerRoute, parse_valid_host};
use super::tls::{ClusterCertResolver, build_ingress_tls_config};
use crate::do_backend::DoGateway;
use crate::do_runtime::DoExecError;
use crate::telemetry::{
    ACTIVE_TRACE, ALAKIR_TRACE_ID_HEADER, TRACEPARENT_HEADER, TelemetrySpan, TraceContext, now_ns,
};

type ProxyBody = BoxBody<Bytes, hyper::Error>;
type HttpClient = Client<HttpConnector, Incoming>;

#[derive(Debug, Clone, Copy)]
pub struct IngressAddrs {
    pub http_addr: Option<SocketAddr>,
    pub https_addr: Option<SocketAddr>,
}

struct ProxyState {
    snapshot_rx: watch::Receiver<Arc<IngressSnapshot>>,
    client: HttpClient,
    backend_host_override: Option<String>,
    redirect_https: bool,
    do_gateway: Option<Arc<DoGateway>>,
}

/// Spawn in-process HTTP and/or HTTPS edge proxy listeners backed by Raft state snapshots.
pub async fn spawn_ingress(
    cfg: &IngressConfig,
    snapshot_rx: watch::Receiver<Arc<IngressSnapshot>>,
    cert_resolver: Arc<ClusterCertResolver>,
    shutdown_rx: watch::Receiver<bool>,
) -> io::Result<IngressAddrs> {
    spawn_ingress_with_do(cfg, snapshot_rx, cert_resolver, None, shutdown_rx).await
}

/// Spawn in-process HTTP/HTTPS edge proxy listeners with Elm-Wasm Worker & DO routing enabled.
pub async fn spawn_ingress_with_do(
    cfg: &IngressConfig,
    snapshot_rx: watch::Receiver<Arc<IngressSnapshot>>,
    cert_resolver: Arc<ClusterCertResolver>,
    do_gateway: Option<Arc<DoGateway>>,
    shutdown_rx: watch::Receiver<bool>,
) -> io::Result<IngressAddrs> {
    let mut connector = HttpConnector::new();
    connector.enforce_http(true);
    let client: HttpClient = Client::builder(TokioExecutor::new()).build(connector);

    let state = Arc::new(ProxyState {
        snapshot_rx,
        client,
        backend_host_override: cfg.backend_host_override.clone(),
        redirect_https: cfg.redirect_https && cfg.https_addr.is_some(),
        do_gateway,
    });

    let http_addr = match &cfg.http_addr {
        Some(addr) => {
            Some(spawn_listener(addr, 0, None, state.clone(), shutdown_rx.clone()).await?)
        }
        None => None,
    };

    let https_addr = match &cfg.https_addr {
        Some(addr) => {
            let acceptor = TlsAcceptor::from(build_ingress_tls_config(cert_resolver));
            Some(spawn_listener(addr, 1, Some(acceptor), state, shutdown_rx).await?)
        }
        None => None,
    };

    Ok(IngressAddrs {
        http_addr,
        https_addr,
    })
}

const MAX_INGRESS_WORKER_BODY_BYTES: usize = 16 * 1024 * 1024;
const INGRESS_TLS_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const INGRESS_MAX_CONNS: usize = 2048;

async fn spawn_listener(
    addr: &str,
    fd_offset: i32,
    tls_acceptor: Option<TlsAcceptor>,
    state: Arc<ProxyState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<SocketAddr> {
    let listener = bind_or_adopt_systemd_fd(addr, fd_offset).await?;
    let bound = listener.local_addr()?;

    tokio::spawn(async move {
        let builder = AutoBuilder::new(TokioExecutor::new());
        let conn_sem = Arc::new(tokio::sync::Semaphore::new(INGRESS_MAX_CONNS));
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, remote)) = accepted else { continue };
                    let Ok(permit) = conn_sem.clone().try_acquire_owned() else { continue };
                    let state = state.clone();
                    let acceptor = tls_acceptor.clone();
                    let builder = builder.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Some(acceptor) = acceptor {
                            let Ok(Ok(tls_stream)) = tokio::time::timeout(
                                INGRESS_TLS_HANDSHAKE_TIMEOUT,
                                acceptor.accept(stream),
                            )
                            .await
                            else {
                                return;
                            };
                            serve_conn(tls_stream, remote, state, true, builder).await;
                        } else {
                            serve_conn(stream, remote, state, false, builder).await;
                        }
                    });
                }
            }
        }
    });

    Ok(bound)
}

async fn serve_conn<I>(
    stream: I,
    remote: SocketAddr,
    state: Arc<ProxyState>,
    is_https: bool,
    builder: AutoBuilder<TokioExecutor>,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let svc = service_fn(move |req: Request<Incoming>| {
        let state = state.clone();
        async move { Ok::<_, Infallible>(handle_http(req, remote, &state, is_https).await) }
    });
    let _ = builder.serve_connection(TokioIo::new(stream), svc).await;
}

async fn handle_http(
    mut req: Request<Incoming>,
    remote: SocketAddr,
    state: &ProxyState,
    is_https: bool,
) -> Response<ProxyBody> {
    let snap = state.snapshot_rx.borrow().clone();
    let path = req.uri().path().to_string();

    // 1. Answer ACME HTTP-01 challenges directly from Raft-replicated memory on any edge node.
    if !is_https
        && let Some(token) = path.strip_prefix("/.well-known/acme-challenge/")
        && let Some(key_auth) = snap.acme_challenge(token)
    {
        return text_response(StatusCode::OK, key_auth.to_string());
    }

    // Extract & strictly validate Host (HTTP/1.1 Host header or HTTP/2 :authority),
    // rejecting mismatches (RFC 9113 §8.3.1).
    let hdr_host = req.headers().get(HOST).and_then(|v| v.to_str().ok());
    let uri_auth = req.uri().authority().map(|a| a.as_str());
    if let (Some(h), Some(a)) = (hdr_host, uri_auth)
        && !h.eq_ignore_ascii_case(a)
    {
        return text_response(
            StatusCode::BAD_REQUEST,
            "alakir: mismatched Host and :authority\n".into(),
        );
    }
    let raw_host = hdr_host.or(uri_auth).unwrap_or("").to_string();
    let host = if raw_host.is_empty() {
        String::new()
    } else if let Some(valid) = parse_valid_host(&raw_host) {
        valid
    } else {
        return text_response(
            StatusCode::BAD_REQUEST,
            "alakir: invalid Host header\n".into(),
        );
    };

    // Reject path traversal segments (`..` or percent-encoded `%2e%2e`) before route matching.
    if has_dot_dot_segment(&path) {
        return text_response(StatusCode::BAD_REQUEST, "alakir: invalid path\n".into());
    }

    // 2. HTTP -> HTTPS redirect (only for matched routes / control_host, using validated host
    //    without `:80` or raw unvalidated authority to prevent open redirects).
    if !is_https
        && !host.is_empty()
        && (snap.is_control_host(&host) || (state.redirect_https && snap.has_host(&host)))
    {
        let raw_pq = req
            .uri()
            .path_and_query()
            .map(|x| x.as_str())
            .filter(|x| x.starts_with('/'))
            .unwrap_or("/");
        let pq = if raw_pq.starts_with("//") {
            format!("/{}", raw_pq.trim_start_matches('/'))
        } else {
            raw_pq.to_string()
        };
        let loc_host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let loc = format!("https://{loc_host}{pq}");
        let mut resp = text_response(StatusCode::PERMANENT_REDIRECT, String::new());
        if let Ok(val) = HeaderValue::from_str(&loc) {
            resp.headers_mut().insert(LOCATION, val);
        }
        return resp;
    }

    // Mint or continue W3C trace context at the edge ingress boundary.
    let start_ns = now_ns();
    let req_method = req.method().as_str().to_string();
    let (trace_ctx, parent_span_id) = match req
        .headers()
        .get(TRACEPARENT_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(TraceContext::parse_traceparent)
    {
        Some(parent) => {
            let ps = parent.span_id.clone();
            (parent.child(), Some(ps))
        }
        None => (TraceContext::new_root(), None),
    };
    let traceparent_val = trace_ctx.to_traceparent();
    if let Ok(hv) = HeaderValue::from_str(&traceparent_val) {
        req.headers_mut()
            .insert(HeaderName::from_static(TRACEPARENT_HEADER), hv);
    }

    // Strip untrusted reverse-proxy identity headers from external requests so
    // upstream backends (including `system/control_host` on loopback `:7400`,
    // Nix services, and Workers/DOs) can never receive spoofed identity headers.
    strip_untrusted_proxy_headers(req.headers_mut());

    // 3. Match Worker / Durable Object route first (in-process Wasmtime / 1-hop shard leader).
    let is_control_host = snap.is_control_host(&host);
    let skip_control_poll_trace = is_control_host
        && (path == "/"
            || path == "/ui"
            || path.starts_with("/ui/")
            || path.starts_with("/v1/state")
            || path.starts_with("/v1/metrics")
            || path.starts_with("/v1/do/shards")
            || path.starts_with("/v1/costs")
            || path.starts_with("/v1/alerts")
            || path.starts_with("/v1/telemetry")
            || path.starts_with("/v1/streams")
            || path.starts_with("/v1/ci/repos")
            || path.starts_with("/nix-cache/pubkey"));

    let (mut resp, target_service, upstream_span) = if let Some(worker_match) =
        snap.match_worker(&host, &path)
        && let Some(gw) = &state.do_gateway
    {
        let svc_label = match &worker_match {
            MatchedWorkerRoute::Stateless { worker } => worker.0.clone(),
            MatchedWorkerRoute::Do { worker, class, .. } => format!("{}/{class}", worker.0),
        };
        let r = ACTIVE_TRACE
            .scope(trace_ctx.clone(), handle_worker_http(req, worker_match, gw))
            .await;
        (r, svc_label, None)
    } else if let Some(backend) = snap.match_backend(&host, &path) {
        let is_control_backend = backend.alloc_id.0 == 0;
        let svc_label = if is_control_backend {
            "alakir-control".to_string()
        } else {
            snap.service_for_alloc(backend.alloc_id)
                .map(str::to_string)
                .unwrap_or_else(|| format!("alloc-{}", backend.alloc_id.0))
        };
        let upstream_trace = trace_ctx.child();
        if let Ok(hv) = HeaderValue::from_str(&upstream_trace.to_traceparent()) {
            req.headers_mut()
                .insert(HeaderName::from_static(TRACEPARENT_HEADER), hv);
        }
        let target_host = state
            .backend_host_override
            .as_deref()
            .map(str::to_string)
            .unwrap_or_else(|| backend.wg_ip.to_string());
        let pq = req
            .uri()
            .path_and_query()
            .map(|x| x.as_str())
            .unwrap_or("/");
        let upstream_uri = format!("http://{target_host}:{}{pq}", backend.port);
        let up_start_ns = now_ns();
        let (r, up_err) = match upstream_uri.parse::<Uri>() {
            Ok(uri) => {
                *req.uri_mut() = uri;
                *req.version_mut() = hyper::Version::HTTP_11;
                strip_hop_by_hop(req.headers_mut());

                if !host.is_empty()
                    && let Ok(val) = HeaderValue::from_str(&host)
                {
                    req.headers_mut().insert(HOST, val);
                }
                if let Ok(val) = HeaderValue::from_str(&remote.ip().to_string()) {
                    req.headers_mut()
                        .insert(HeaderName::from_static("x-forwarded-for"), val);
                }
                req.headers_mut().insert(
                    HeaderName::from_static("x-forwarded-proto"),
                    HeaderValue::from_static(if is_https { "https" } else { "http" }),
                );

                match state.client.request(req).await {
                    Ok(mut resp) => {
                        strip_hop_by_hop(resp.headers_mut());
                        (resp.map(|b| b.boxed()), None)
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        tracing::warn!(host = %host, path = %path, error = %msg, "ingress upstream error");
                        (
                            text_response(
                                StatusCode::BAD_GATEWAY,
                                "alakir: upstream error\n".into(),
                            ),
                            Some(msg),
                        )
                    }
                }
            }
            Err(_) => (
                text_response(StatusCode::BAD_GATEWAY, "alakir: bad upstream uri\n".into()),
                Some("bad upstream uri".to_string()),
            ),
        };
        let up_end_ns = now_ns();
        let up_span = if !is_control_backend && !skip_control_poll_trace {
            let up_code = r.status().as_u16();
            let mut up_attrs = BTreeMap::new();
            up_attrs.insert("http.method".into(), serde_json::json!(req_method));
            up_attrs.insert("http.host".into(), serde_json::json!(host));
            up_attrs.insert("http.path".into(), serde_json::json!(path));
            up_attrs.insert("http.status".into(), serde_json::json!(up_code));
            up_attrs.insert("alloc_id".into(), serde_json::json!(backend.alloc_id.0));
            up_attrs.insert(
                "backend.node_id".into(),
                serde_json::json!(backend.node_id.0),
            );
            up_attrs.insert(
                "backend.addr".into(),
                serde_json::json!(format!("{target_host}:{}", backend.port)),
            );
            Some(TelemetrySpan {
                trace_id: trace_ctx.trace_id.clone(),
                span_id: upstream_trace.span_id,
                parent_span_id: Some(trace_ctx.span_id.clone()),
                links: Vec::new(),
                service: svc_label.clone(),
                node_id: backend.node_id.0,
                kind: "http".to_string(),
                name: format!("{req_method} {path}"),
                start_ns: up_start_ns,
                end_ns: up_end_ns,
                status: if up_err.is_some() || up_code >= 500 {
                    "error".into()
                } else {
                    "ok".into()
                },
                error: up_err.or_else(|| (up_code >= 500).then(|| format!("HTTP {up_code}"))),
                attrs: up_attrs,
            })
        } else {
            None
        };
        (r, svc_label, up_span)
    } else {
        (
            text_response(StatusCode::NOT_FOUND, "alakir: no matching route\n".into()),
            "ingress".to_string(),
            None,
        )
    };

    if let Ok(hv) = HeaderValue::from_str(&trace_ctx.trace_id) {
        resp.headers_mut()
            .insert(HeaderName::from_static(ALAKIR_TRACE_ID_HEADER), hv);
    }

    if !skip_control_poll_trace && let Some(gw) = &state.do_gateway {
        if let Some(sp) = upstream_span {
            gw.telemetry.emit_span(sp);
        }
        let code = resp.status().as_u16();
        let mut attrs = BTreeMap::new();
        attrs.insert("http.method".into(), serde_json::json!(req_method));
        attrs.insert("http.host".into(), serde_json::json!(host));
        attrs.insert("http.path".into(), serde_json::json!(path));
        attrs.insert("http.status".into(), serde_json::json!(code));
        attrs.insert("target".into(), serde_json::json!(target_service));
        gw.telemetry.emit_span(TelemetrySpan {
            trace_id: trace_ctx.trace_id,
            span_id: trace_ctx.span_id,
            parent_span_id,
            links: Vec::new(),
            service: "ingress".to_string(),
            node_id: gw.telemetry.node_id.0,
            kind: "http".to_string(),
            name: format!("{req_method} {path}"),
            start_ns,
            end_ns: now_ns(),
            status: if code >= 500 {
                "error".into()
            } else {
                "ok".into()
            },
            error: (code >= 500).then(|| format!("HTTP {code}")),
            attrs,
        });
    }

    resp
}

fn has_dot_dot_segment(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower.contains("%2e%2e") || lower.contains("%2f") || lower.contains("%5c") {
        return true;
    }
    path.split('/').any(|seg| seg == "..")
}

fn strip_hop_by_hop(headers: &mut hyper::HeaderMap) {
    // Honor RFC 9110 §7.6.1 `Connection`-nominated hop-by-hop headers before removing `Connection`.
    let nominated: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .filter_map(|tok| HeaderName::from_bytes(tok.trim().as_bytes()).ok())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
    headers.remove(CONNECTION);
    headers.remove(TRANSFER_ENCODING);
    headers.remove(UPGRADE);
    headers.remove(HeaderName::from_static("keep-alive"));
    headers.remove(HeaderName::from_static("proxy-connection"));
    headers.remove(HeaderName::from_static("te"));
    headers.remove(HeaderName::from_static("trailer"));
    headers.remove(HeaderName::from_static("trailers"));
    headers.remove(HeaderName::from_static("proxy-authenticate"));
    headers.remove(HeaderName::from_static("proxy-authorization"));
}

/// Strip client-supplied trusted-proxy identity, forwarding, and internal Alakir headers on
/// inbound edge ingress requests.
///
/// Normalizes `_` to `-` when matching so WSGI/CGI/Rack/PHP upstreams that fold underscores
/// and hyphens into `HTTP_*` cannot be bypassed with underscore variants (e.g.
/// `Tailscale_User_Login`).
pub fn strip_untrusted_proxy_headers(headers: &mut hyper::HeaderMap) {
    let to_remove: Vec<HeaderName> = headers
        .keys()
        .filter(|name| {
            let norm = name.as_str().replace('_', "-");
            let s = norm.as_str();
            s.starts_with("tailscale-")
                || s.starts_with("x-auth-request-")
                || s.starts_with("x-authentik-")
                || s.starts_with("cf-access-")
                || s.starts_with("x-goog-authenticated-user-")
                || s.starts_with("x-goog-iap-")
                || s.starts_with("x-pomerium-")
                || matches!(
                    s,
                    "x-forwarded-user"
                        | "x-forwarded-email"
                        | "x-forwarded-groups"
                        | "x-forwarded-preferred-username"
                        | "x-forwarded-access-token"
                        | "x-forwarded-host"
                        | "x-forwarded-port"
                        | "x-forwarded-prefix"
                        | "x-remote-user"
                        | "x-remote-email"
                        | "x-remote-groups"
                        | "remote-user"
                        | "remote-email"
                        | "remote-groups"
                        | "remote-name"
                        | "x-webauth-user"
                        | "x-real-ip"
                        | "forwarded"
                        | "true-client-ip"
                        | "cf-connecting-ip"
                        | "x-alakir-internal-secret"
                        | "x-alakir-alloc"
                )
        })
        .cloned()
        .collect();
    for name in to_remove {
        headers.remove(name);
    }
}

fn text_response(status: StatusCode, body: String) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .body(
            Full::new(Bytes::from(body))
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap()
}

async fn handle_worker_http(
    req: Request<Incoming>,
    matched: MatchedWorkerRoute,
    gw: &Arc<DoGateway>,
) -> Response<ProxyBody> {
    let method = req.method().as_str().to_string();
    let raw_path = req.uri().path().to_string();
    let query_str = req.uri().query().unwrap_or("");
    let query = crate::do_backend::parse_query_string(query_str);
    let mut headers = BTreeMap::new();
    for (k, v) in req.headers() {
        if let Ok(s) = v.to_str() {
            headers.insert(k.as_str().to_ascii_lowercase(), s.to_string());
        }
    }
    let body = match Limited::new(req.into_body(), MAX_INGRESS_WORKER_BODY_BYTES)
        .collect()
        .await
    {
        Ok(c) => c.to_bytes().to_vec(),
        Err(_) => {
            return text_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "alakir: request body too large\n".into(),
            );
        }
    };

    match matched {
        MatchedWorkerRoute::Stateless { worker } => {
            let sdk_req = SdkHttpRequest {
                id: gw.runtime.next_request_id(),
                method,
                path: raw_path,
                query,
                headers,
                body,
            };
            match gw.invoke_stateless(&worker, sdk_req).await {
                Ok(resp) => sdk_to_hyper_response(resp, None),
                Err(e) => do_err_to_response(e),
            }
        }
        MatchedWorkerRoute::Do {
            worker,
            class,
            id,
            sub_path,
        } => {
            let key = ObjectKey::new(worker.0, class, id);
            let want_view = method == "GET"
                && (query.get("view").is_some_and(|v| v == "1" || v == "true")
                    || query.contains_key("lsn")
                    || headers.get("x-alakir-view").is_some_and(|v| v == "1"));
            let explicit_lsn = query.get("lsn").and_then(|s| s.parse::<u64>().ok());
            let sdk_req = SdkHttpRequest {
                id: gw.runtime.next_request_id(),
                method,
                path: sub_path,
                query,
                headers,
                body,
            };
            if want_view {
                match gw.invoke_view(&key, sdk_req, explicit_lsn).await {
                    Ok((lsn, Some(resp))) => sdk_to_hyper_response(resp, Some(lsn)),
                    Ok((lsn, None)) => {
                        sdk_to_hyper_response(SdkHttpResponse::status(404), Some(lsn))
                    }
                    Err(e) => do_err_to_response(e),
                }
            } else {
                let reply_timeout = gw.worker_reply_timeout(&key.worker);
                match gw.invoke_http(&key, sdk_req, reply_timeout, true).await {
                    Ok((lsn, resp)) => sdk_to_hyper_response(resp, Some(lsn)),
                    Err(e) => do_err_to_response(e),
                }
            }
        }
    }
}

fn sdk_to_hyper_response(resp: SdkHttpResponse, lsn: Option<u64>) -> Response<ProxyBody> {
    let status = StatusCode::from_u16(resp.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut b = Response::builder().status(status);
    for (k, v) in resp.headers {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            b = b.header(hn, hv);
        }
    }
    if let Some(l) = lsn {
        b = b.header("x-alakir-lsn", l.to_string());
    }
    b.body(
        Full::new(Bytes::from(resp.body))
            .map_err(|never| match never {})
            .boxed(),
    )
    .unwrap()
}

fn do_err_to_response(err: DoExecError) -> Response<ProxyBody> {
    let status = match &err {
        DoExecError::NotFound(_) => StatusCode::NOT_FOUND,
        DoExecError::Conflict(_) => StatusCode::CONFLICT,
        DoExecError::Wasm(_) => StatusCode::UNPROCESSABLE_ENTITY,
        DoExecError::NotLeader { .. } | DoExecError::Unavailable(_) => {
            StatusCode::SERVICE_UNAVAILABLE
        }
    };
    text_response(status, format!("alakir do error: {err}\n"))
}

/// Adopt systemd socket-activated fd (`LISTEN_FDS`, starting at fd 3) on Linux if present,
/// otherwise bind `addr` normally.
async fn bind_or_adopt_systemd_fd(addr: &str, fd_offset: i32) -> io::Result<TcpListener> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::FromRawFd;
        if let Ok(count_str) = std::env::var("LISTEN_FDS")
            && let Ok(count) = count_str.parse::<i32>()
            && fd_offset < count
        {
            let fd = 3 + fd_offset;
            // SAFETY: systemd guarantees fds 3..3+LISTEN_FDS are valid bound listening sockets.
            let std_listener = unsafe { std::net::TcpListener::from_raw_fd(fd) };
            std_listener.set_nonblocking(true)?;
            return TcpListener::from_std(std_listener);
        }
    }
    let _ = fd_offset;
    TcpListener::bind(addr).await
}
