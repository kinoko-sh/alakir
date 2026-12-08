use std::collections::BTreeMap;
use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use std::time::{SystemTime, UNIX_EPOCH};

use alakir_core::auth::{
    AUTH_PATH_PREFIX, AccessClaims, COOKIE_ACCESS_TOKEN, COOKIE_REFRESH_TOKEN, COOKIE_TX,
    HEADER_AUTH_EMAIL, HEADER_AUTH_METHOD, HEADER_AUTH_REALM, HEADER_AUTH_ROLES, HEADER_AUTH_USER,
    RouteAuth, RouteAuthDecision, TokenCheck, evaluate_route_auth, is_auth_header_name,
    validate_ingress_path, validate_next_path,
};
use alakir_core::do_shard::ObjectKey;
use alakir_sdk::{HttpRequest as SdkHttpRequest, HttpResponse as SdkHttpResponse};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::header::{
    ACCEPT, CACHE_CONTROL, CONNECTION, CONTENT_TYPE, COOKIE, HOST, HeaderName, HeaderValue,
    LOCATION, TRANSFER_ENCODING, UPGRADE,
};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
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
use super::tailscale::validate_strict_loopback_addr;
use super::tls::{ClusterCertResolver, build_ingress_tls_config};
use crate::auth::AuthGateway;
use crate::crypto::SecretKey;
use crate::do_backend::DoGateway;
use crate::do_runtime::{DoExecError, INTERNAL_LOOPBACK_HEADER};
use crate::telemetry::{
    ACTIVE_TRACE, ALAKIR_TRACE_ID_HEADER, TRACEPARENT_HEADER, TelemetrySpan, TraceContext, now_ns,
};

type ProxyBody = BoxBody<Bytes, hyper::Error>;
type HttpClient = Client<HttpConnector, Incoming>;

#[derive(Debug, Clone)]
pub struct IngressAddrs {
    pub http_addr: Option<SocketAddr>,
    pub https_addr: Option<SocketAddr>,
    /// Dedicated strict-loopback listener for TLS-terminated Tailscale Serve traffic.
    pub tailscale_addr: Option<SocketAddr>,
    /// Shared active MagicDNS suffix populated by the Tailscale reconciler to host-scope `:7481`.
    pub tailscale_suffix: Option<Arc<RwLock<Option<String>>>>,
}

struct ProxyState {
    snapshot_rx: watch::Receiver<Arc<IngressSnapshot>>,
    client: HttpClient,
    backend_host_override: Option<String>,
    redirect_https: bool,
    do_gateway: Option<Arc<DoGateway>>,
    auth_secret_key: Option<Arc<SecretKey>>,
    auth_gateway: Option<Arc<AuthGateway>>,
    internal_secret: Option<String>,
    /// Shared active tailnet MagicDNS suffix (when `--tailscale-ingress` is enabled).
    /// Public listeners reject `*.<suffix>` hosts (`404`); the dedicated `:7481` listener
    /// serves exclusively `<svc>.<suffix>` hosts.
    tailscale_suffix: Option<Arc<RwLock<Option<String>>>>,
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
    spawn_ingress_with_auth(
        cfg,
        snapshot_rx,
        cert_resolver,
        do_gateway,
        None,
        None,
        None,
        shutdown_rx,
    )
    .await
}

/// Spawn in-process HTTP/HTTPS edge proxy listeners with Elm-Wasm Worker/DO routing and
/// local Edge Auth token verification enabled.
#[allow(clippy::too_many_arguments)]
pub async fn spawn_ingress_with_auth(
    cfg: &IngressConfig,
    snapshot_rx: watch::Receiver<Arc<IngressSnapshot>>,
    cert_resolver: Arc<ClusterCertResolver>,
    do_gateway: Option<Arc<DoGateway>>,
    auth_secret_key: Option<Arc<SecretKey>>,
    auth_gateway: Option<Arc<AuthGateway>>,
    internal_secret: Option<String>,
    shutdown_rx: watch::Receiver<bool>,
) -> io::Result<IngressAddrs> {
    let mut connector = HttpConnector::new();
    connector.enforce_http(true);
    let client: HttpClient = Client::builder(TokioExecutor::new()).build(connector);

    let tailscale_suffix = cfg
        .tailscale
        .as_ref()
        .map(|ts| Arc::new(RwLock::new(ts.initial_suffix.clone())));

    let state = Arc::new(ProxyState {
        snapshot_rx,
        client,
        backend_host_override: cfg.backend_host_override.clone(),
        redirect_https: cfg.redirect_https && cfg.https_addr.is_some(),
        do_gateway,
        auth_secret_key,
        auth_gateway,
        internal_secret,
        tailscale_suffix: tailscale_suffix.clone(),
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
            Some(spawn_listener(addr, 1, Some(acceptor), state.clone(), shutdown_rx.clone()).await?)
        }
        None => None,
    };

    let tailscale_addr = match &cfg.tailscale {
        Some(ts_cfg) => {
            let bind_addr = validate_strict_loopback_addr(&ts_cfg.listen_addr)?;
            Some(spawn_tailscale_listener(bind_addr, state, shutdown_rx).await?)
        }
        None => None,
    };

    Ok(IngressAddrs {
        http_addr,
        https_addr,
        tailscale_addr,
        tailscale_suffix,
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
                            serve_conn(tls_stream, remote, state, true, false, builder).await;
                        } else {
                            serve_conn(stream, remote, state, false, false, builder).await;
                        }
                    });
                }
            }
        }
    });

    Ok(bound)
}

async fn spawn_tailscale_listener(
    addr: SocketAddr,
    state: Arc<ProxyState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> io::Result<SocketAddr> {
    let listener = TcpListener::bind(addr).await?;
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
                    let builder = builder.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        // Tailscale Serve already terminated TLS on :443, so treat traffic as
                        // `is_https = true` (X-Forwarded-Proto: https, Secure cookies, no 308 loop)
                        // while strictly scoping Host to `*.<tailnet_suffix>`.
                        serve_conn(stream, remote, state, true, true, builder).await;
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
    is_tailscale_listener: bool,
    builder: AutoBuilder<TokioExecutor>,
) where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let svc = service_fn(move |req: Request<Incoming>| {
        let state = state.clone();
        async move {
            Ok::<_, Infallible>(
                handle_http(req, remote, &state, is_https, is_tailscale_listener).await,
            )
        }
    });
    let _ = builder.serve_connection(TokioIo::new(stream), svc).await;
}

async fn handle_http(
    mut req: Request<Incoming>,
    remote: SocketAddr,
    state: &ProxyState,
    is_https: bool,
    is_tailscale_listener: bool,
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
    // rejecting duplicate Host headers and mismatches (RFC 9113 §8.3.1).
    if req.headers().get_all(HOST).iter().count() > 1 {
        return text_response(
            StatusCode::BAD_REQUEST,
            "alakir: duplicate Host header\n".into(),
        );
    }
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

    // Strict network-plane separation when `--tailscale-ingress` is active:
    // - Dedicated `:7481` listener serves ONLY single-label `<svc>.<suffix>` hosts (fail-closed
    //   until `tailscale status --json` reports `MagicDNSSuffix`).
    // - Public `:80`/`:443` listeners refuse (`404`) any `*.<suffix>` host so tailnet-only apps
    //   and `system/control_host` on `.ts.net` can never be reached via public ingress.
    if let Some(suffix_lock) = &state.tailscale_suffix {
        let suffix_opt = suffix_lock.read().ok().and_then(|g| g.clone());
        if is_tailscale_listener {
            let allowed = suffix_opt.as_deref().is_some_and(|suffix| {
                alakir_core::tailscale::service_name_for_host(&host, suffix).is_some()
            });
            if !allowed {
                return text_response(
                    StatusCode::NOT_FOUND,
                    "alakir: host not served on tailscale ingress\n".into(),
                );
            }
        } else if let Some(suffix) = suffix_opt.as_deref()
            && (host == suffix || host.ends_with(&format!(".{suffix}")))
        {
            return text_response(
                StatusCode::NOT_FOUND,
                "alakir: tailscale host not served on public ingress\n".into(),
            );
        }
    }

    // Strict canonical path check BEFORE auth & route matching (rejects `//`, `/./`, `/../`,
    // `\`, `;`, `\0`, percent-encoded `.`/`/`/`\`/unreserved ASCII).
    if !validate_ingress_path(&path) {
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

    // Strip hop-by-hop headers (including client-nominated `Connection:` headers) and
    // untrusted reverse-proxy identity headers BEFORE auth evaluation so clients can neither
    // spoof `x-alakir-auth-*` nor use `Connection: x-alakir-auth-roles` to strip injected ones.
    strip_hop_by_hop(req.headers_mut());
    strip_untrusted_proxy_headers(req.headers_mut());

    // Intercept `/__alakir_auth/*` BEFORE stripping `__Host-alakir_*` cookies so the first-party
    // AuthGateway can read access/refresh/tx cookies directly, while upstreams never see them.
    if (path == AUTH_PATH_PREFIX || path.starts_with("/__alakir_auth/"))
        && snap.realm_for_host(&host).is_some()
    {
        return match &state.auth_gateway {
            Some(gw) => gw.handle_request(req, remote.ip(), &host, is_https).await,
            None => json_response(
                StatusCode::NOT_FOUND,
                r#"{"error":"auth endpoint not configured"}"#,
            ),
        };
    }

    // Parse Alakir auth cookies across all HTTP/2 Cookie frames, rejecting duplicate auth
    // cookies, and strip `__Host-alakir_*` cookies before forwarding to upstream apps.
    let auth_cookies = match extract_and_strip_auth_cookies(req.headers_mut()) {
        Ok(c) => c,
        Err(()) => {
            return text_response(
                StatusCode::BAD_REQUEST,
                "alakir: duplicate auth cookie\n".into(),
            );
        }
    };
    let is_browser_nav = matches!(*req.method(), Method::GET | Method::HEAD)
        && req
            .headers()
            .get(ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.contains("text/html"));
    let req_pq = req
        .uri()
        .path_and_query()
        .map(|x| x.as_str())
        .unwrap_or("/")
        .to_string();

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

    let (mut resp, target_service, upstream_span) = if let Some((worker_match, route_auth)) =
        snap.match_worker_with_auth(&host, &path)
        && let Some(gw) = &state.do_gateway
    {
        let svc_label = match &worker_match {
            MatchedWorkerRoute::Stateless { worker } => worker.0.clone(),
            MatchedWorkerRoute::Do { worker, class, .. } => format!("{}/{class}", worker.0),
        };
        if let Some(policy) = route_auth {
            match enforce_route_auth(
                &policy,
                &snap,
                state.auth_secret_key.as_deref(),
                &auth_cookies,
                is_browser_nav,
                &req_pq,
            ) {
                Ok(Some(claims)) => inject_auth_headers(req.headers_mut(), &claims),
                Ok(None) => {}
                Err(auth_resp) => return *auth_resp,
            }
        }
        let r = ACTIVE_TRACE
            .scope(trace_ctx.clone(), handle_worker_http(req, worker_match, gw))
            .await;
        (r, svc_label, None)
    } else if let Some((backend, route_auth)) = snap.match_backend_with_auth(&host, &path) {
        let is_control_backend = backend.alloc_id.0 == 0;
        let svc_label = if is_control_backend {
            "alakir-control".to_string()
        } else {
            snap.service_for_alloc(backend.alloc_id)
                .map(str::to_string)
                .unwrap_or_else(|| format!("alloc-{}", backend.alloc_id.0))
        };
        let verified_claims = if let Some(policy) = route_auth {
            match enforce_route_auth(
                &policy,
                &snap,
                state.auth_secret_key.as_deref(),
                &auth_cookies,
                is_browser_nav,
                &req_pq,
            ) {
                Ok(claims) => claims,
                Err(auth_resp) => return *auth_resp,
            }
        } else {
            None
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
                if is_control_backend
                    && let Some(sec) = &state.internal_secret
                    && let Ok(val) = HeaderValue::from_str(sec)
                {
                    req.headers_mut()
                        .insert(HeaderName::from_static(INTERNAL_LOOPBACK_HEADER), val);
                }
                if let Some(claims) = &verified_claims {
                    inject_auth_headers(req.headers_mut(), claims);
                }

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

#[derive(Debug, Default)]
struct AuthCookies {
    access_token: Option<String>,
    has_refresh_cookie: bool,
}

/// Extract `__Host-alakir_at` and presence of `__Host-alakir_rt` across all HTTP/2 `cookie`
/// header frames, rejecting duplicate auth cookies, and strip `__Host-alakir_*` cookies from
/// the forwarded `Cookie` header so upstreams never observe raw session tokens.
fn extract_and_strip_auth_cookies(headers: &mut hyper::HeaderMap) -> Result<AuthCookies, ()> {
    let raw_values: Vec<String> = headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(str::to_string)
        .collect();
    if raw_values.is_empty() {
        return Ok(AuthCookies::default());
    }
    let mut out = AuthCookies::default();
    let mut kept = Vec::new();
    for raw in &raw_values {
        for pair in raw.split(';') {
            let trimmed = pair.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                let name = k.trim();
                let val = v.trim();
                if name == COOKIE_ACCESS_TOKEN {
                    if out.access_token.is_some() {
                        return Err(());
                    }
                    out.access_token = Some(val.to_string());
                    continue;
                }
                if name == COOKIE_REFRESH_TOKEN {
                    if out.has_refresh_cookie {
                        return Err(());
                    }
                    out.has_refresh_cookie = !val.is_empty();
                    continue;
                }
                if name == COOKIE_TX {
                    continue;
                }
            }
            kept.push(trimmed.to_string());
        }
    }
    headers.remove(COOKIE);
    if !kept.is_empty()
        && let Ok(val) = HeaderValue::from_str(&kept.join("; "))
    {
        headers.insert(COOKIE, val);
    }
    Ok(out)
}

fn enforce_route_auth(
    policy: &RouteAuth,
    snap: &IngressSnapshot,
    secret_key: Option<&SecretKey>,
    cookies: &AuthCookies,
    is_browser_nav: bool,
    req_pq: &str,
) -> Result<Option<AccessClaims>, Box<Response<ProxyBody>>> {
    let (Some(realm), Some(sk)) = (snap.auth_realm(&policy.realm), secret_key) else {
        return Err(Box::new(json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"error":"auth realm unavailable"}"#,
        )));
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let token_check = match cookies.access_token.as_deref() {
        Some(tok) if !tok.is_empty() => sk
            .derive_auth_token_key(&realm.name.0, realm.key_version)
            .verify_access_token(tok, &realm.name.0, now_secs),
        _ => TokenCheck::Missing,
    };
    match evaluate_route_auth(
        policy,
        realm,
        token_check,
        cookies.has_refresh_cookie,
        is_browser_nav,
    ) {
        RouteAuthDecision::Allow(claims) => Ok(claims),
        RouteAuthDecision::RedirectRefresh => {
            let safe_next = validate_next_path(req_pq).unwrap_or("/");
            let loc = format!(
                "{AUTH_PATH_PREFIX}/refresh?next={}",
                percent_encode_query(safe_next)
            );
            Err(Box::new(auth_redirect_response(&loc)))
        }
        RouteAuthDecision::RedirectLogin => {
            let safe_next = validate_next_path(req_pq).unwrap_or("/");
            let loc = format!(
                "{AUTH_PATH_PREFIX}/login?next={}",
                percent_encode_query(safe_next)
            );
            Err(Box::new(auth_redirect_response(&loc)))
        }
        RouteAuthDecision::Unauthorized => Err(Box::new(json_response(
            StatusCode::UNAUTHORIZED,
            r#"{"error":"authentication required"}"#,
        ))),
        RouteAuthDecision::Forbidden => Err(Box::new(json_response(
            StatusCode::FORBIDDEN,
            r#"{"error":"forbidden"}"#,
        ))),
    }
}

fn inject_auth_headers(headers: &mut hyper::HeaderMap, claims: &AccessClaims) {
    let pairs = [
        (HEADER_AUTH_REALM, claims.realm.as_str()),
        (HEADER_AUTH_USER, claims.sub.as_str()),
        (HEADER_AUTH_EMAIL, claims.email.as_str()),
        (HEADER_AUTH_METHOD, claims.method.as_str()),
    ];
    for (k, v) in pairs {
        if let Ok(hv) = HeaderValue::from_str(v) {
            headers.insert(HeaderName::from_static(k), hv);
        }
    }
    let roles_csv = claims.roles.join(",");
    if let Ok(hv) = HeaderValue::from_str(&roles_csv) {
        headers.insert(HeaderName::from_static(HEADER_AUTH_ROLES), hv);
    }
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn auth_redirect_response(location: &str) -> Response<ProxyBody> {
    let mut resp = Response::builder()
        .status(StatusCode::FOUND)
        .header(CACHE_CONTROL, "no-store")
        .body(
            Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap();
    if let Ok(val) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(LOCATION, val);
    }
    resp
}

fn json_response(status: StatusCode, body: &'static str) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header(CACHE_CONTROL, "no-store")
        .body(
            Full::new(Bytes::from_static(body.as_bytes()))
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap()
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
                || is_auth_header_name(name.as_str())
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
