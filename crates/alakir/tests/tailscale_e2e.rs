//! Real E2E tests for Alakir's opt-in Tailscale Services edge ingress (`--tailscale-ingress`).

mod common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use alakir::api::ApiClient;
use alakir::config::NodeConfig;
use alakir::daemon::spawn_daemon_with_ingress;
use alakir::http::{HttpResponse, http_request_with_auth, read_http_request, write_http_response};
use alakir::ingress::IngressConfig;
use alakir::ingress::proxy::spawn_ingress;
use alakir::ingress::router::{
    IngressSnapshot, KV_CONTROL_HOST, domains_needing_cert_with_tailscale,
};
use alakir::ingress::tailscale::{
    TailscaleApiClient, TailscaleCredentials, TailscaleIngressConfig,
};
use alakir::ingress::tls::ClusterCertResolver;
use alakir::runtime::mock::MockRuntime;
use alakir::wg::mock::MockWgRuntime;
use alakir_api::{KvCasRequest, SetSecretRequest};
use alakir_core::state::{ClusterState, Command};
use alakir_core::tailscale::{
    DEFAULT_SERVICE_TAG, SECRET_TAILSCALE_API_KEY, ServiceInfo, ServicePut,
};
use alakir_core::types::{AllocId, AllocObserved, Domain, NodeId, NodeRole, Resources};
use bytes::Bytes;
use common::{TempDir, engine_cfg, free_local_addr, make_spec, wait_until};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

fn ts_cfg(listen_addr: &str, suffix: Option<&str>) -> TailscaleIngressConfig {
    TailscaleIngressConfig {
        listen_addr: listen_addr.into(),
        service_tag: DEFAULT_SERVICE_TAG.into(),
        api_base: "https://api.tailscale.com/api/v2".into(),
        cli_path: "tailscale".into(),
        cli_timeout: Duration::from_secs(5),
        reconcile_interval: Duration::from_secs(30),
        initial_suffix: suffix.map(str::to_string),
    }
}

async fn raw_http_get(
    addr: SocketAddr,
    host: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    let mut wire = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for (k, v) in extra_headers {
        wire.push_str(&format!("{k}: {v}\r\n"));
    }
    wire.push_str("\r\n");
    s.write_all(wire.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await.expect("read");
    let raw = String::from_utf8_lossy(&buf);
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("HTTP status line");
    (status, body.to_string())
}

#[tokio::test]
async fn tailscale_listener_rejects_non_loopback_bind() {
    let (_sd_tx, sd_rx) = watch::channel(false);
    let (_snap_tx, snap_rx) = watch::channel(Arc::new(IngressSnapshot::default()));
    for bad in ["0.0.0.0:0", "[::]:0", "192.0.2.1:7481"] {
        let cfg = IngressConfig {
            tailscale: Some(ts_cfg(bad, Some("dziban.ts.net"))),
            ..Default::default()
        };
        let err = spawn_ingress(
            &cfg,
            snap_rx.clone(),
            Arc::new(ClusterCertResolver::new()),
            sd_rx.clone(),
        )
        .await
        .expect_err("non-loopback tailscale listener must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
}

#[tokio::test]
async fn tailscale_listener_is_https_host_scoped_no_308_loop_and_strips_spoofed_headers() {
    // Echo backend capturing forwarded headers.
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_port = backend.local_addr().unwrap().port();
    let captured: Arc<Mutex<Vec<BTreeMap<String, String>>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_bg = captured.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = backend.accept().await {
            let cap = cap_bg.clone();
            tokio::spawn(async move {
                if let Ok(req) = read_http_request(&mut s).await {
                    cap.lock().unwrap().push(req.headers.clone());
                    let _ = write_http_response(
                        &mut s,
                        &HttpResponse::text(200, "text/plain", "ok-from-app"),
                    )
                    .await;
                }
            });
        }
    });

    // ClusterState with both a tailnet route (`katarineko.dziban.ts.net`) and a public route (`public.example.com`).
    let mut state = ClusterState::new();
    state = state.apply(&Command::AddNode {
        id: NodeId(1),
        role: NodeRole::Voter,
        wg_pubkey: "p1".into(),
        control_addr: "127.0.0.1:7401".into(),
        labels: BTreeMap::new(),
        capacity: Resources::new(4096, 4000),
    });
    let ts_spec = make_spec("katarineko", "katarineko", 1, "katarineko.dziban.ts.net");
    let pub_spec = make_spec("public", "public", 1, "public.example.com");
    state = state.apply(&Command::DeployService {
        spec: ts_spec.clone(),
    });
    state = state.apply(&Command::DeployService {
        spec: pub_spec.clone(),
    });
    for (id, spec) in [(1, ts_spec), (2, pub_spec)] {
        state = state.apply(&Command::CreateAlloc {
            id: AllocId(id),
            service: spec.name.clone(),
            generation: 1,
            node_id: NodeId(1),
            port: backend_port.saturating_add(id as u16 - 1),
            spec,
        });
        state = state.apply(&Command::ReportAlloc {
            id: AllocId(id),
            observed: AllocObserved::Healthy,
        });
    }

    // Verify ACME skips tailnet hosts when tailscale_suffix is active.
    let acme_domains = domains_needing_cert_with_tailscale(&state, 0, 0, Some("dziban.ts.net"));
    assert_eq!(acme_domains, vec![Domain("public.example.com".into())]);

    let snap = Arc::new(IngressSnapshot::from_state_with_control_port(&state, None));
    assert!(
        snap.declared_route_hosts()
            .contains("katarineko.dziban.ts.net")
    );
    assert!(snap.declared_route_hosts().contains("public.example.com"));

    let (_snap_tx, snap_rx) = watch::channel(snap);
    let (sd_tx, sd_rx) = watch::channel(false);

    // Enable redirect_https + both http_addr and https_addr alongside tailscale listener.
    let cfg = IngressConfig {
        http_addr: Some("127.0.0.1:0".into()),
        https_addr: Some("127.0.0.1:0".into()),
        redirect_https: true,
        backend_host_override: Some("127.0.0.1".into()),
        cert_issuer: None,
        temporal_addr: None,
        tailscale: Some(ts_cfg("127.0.0.1:0", None)),
    };
    let addrs = spawn_ingress(&cfg, snap_rx, Arc::new(ClusterCertResolver::new()), sd_rx)
        .await
        .unwrap();
    let ts_addr = addrs.tailscale_addr.expect("tailscale listener bound");
    let http_addr = addrs.http_addr.expect("http listener bound");

    // 1. Fail closed before suffix is discovered.
    let (status, _) = raw_http_get(ts_addr, "katarineko.dziban.ts.net", "/", &[]).await;
    assert_eq!(status, 404, "must fail closed until suffix is known");

    // Populate suffix (as reconciler does on first `tailscale status --json`).
    *addrs.tailscale_suffix.as_ref().unwrap().write().unwrap() = Some("dziban.ts.net".into());

    // 2. Public `:80` rejects `.ts.net` hosts with 404 (strict network-plane separation),
    //    while still 308-redirecting public domains when redirect_https=true...
    let (http_ts_status, _) = raw_http_get(http_addr, "katarineko.dziban.ts.net", "/", &[]).await;
    assert_eq!(
        http_ts_status, 404,
        "public ingress must never serve tailnet hosts"
    );
    let (http_pub_status, _) = raw_http_get(http_addr, "public.example.com", "/", &[]).await;
    assert_eq!(http_pub_status, 308);

    // 3. ...while `:7481` proxies cleanly (200, NO 308 loop), stamps X-Forwarded-Proto: https,
    //    and strips spoofed Tailscale-User-* and X-Alakir-Auth-* headers!
    let (ts_status, body) = raw_http_get(
        ts_addr,
        "katarineko.dziban.ts.net",
        "/hello",
        &[
            ("tailscale-user-login", "spoofed@example.com"),
            ("x-alakir-auth-user", "spoofed-admin"),
        ],
    )
    .await;
    assert_eq!(ts_status, 200);
    assert_eq!(body, "ok-from-app");

    let seen = captured
        .lock()
        .unwrap()
        .last()
        .cloned()
        .expect("backend hit");
    assert_eq!(
        seen.get("x-forwarded-proto").map(String::as_str),
        Some("https")
    );
    assert!(!seen.contains_key("tailscale-user-login"));
    assert!(!seen.contains_key("x-alakir-auth-user"));

    // 4. Non-tailnet public domain and multi-label subdomains are rejected with 404 on `:7481`.
    let (pub_status, _) = raw_http_get(ts_addr, "public.example.com", "/", &[]).await;
    assert_eq!(pub_status, 404);
    let (nested_status, _) = raw_http_get(ts_addr, "a.katarineko.dziban.ts.net", "/", &[]).await;
    assert_eq!(nested_status, 404);

    let _ = sd_tx.send(true);
}

#[tokio::test]
async fn oauth_api_client_caches_token_and_invalidates_on_401() {
    let token_calls = Arc::new(Mutex::new(0usize));
    let fail_first_get = Arc::new(Mutex::new(true));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let tc = token_calls.clone();
    let ffg = fail_first_get.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let tc = tc.clone();
            let ffg = ffg.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let tc = tc.clone();
                    let ffg = ffg.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        let _ = req.into_body().collect().await;
                        if path == "/api/v2/oauth/token" {
                            let mut n = tc.lock().unwrap();
                            *n += 1;
                            let tok = format!("tok-{n}");
                            let body = format!(
                                r#"{{"access_token":"{tok}","token_type":"Bearer","expires_in":3600}}"#
                            );
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            );
                        }
                        let mut fail = ffg.lock().unwrap();
                        if *fail {
                            *fail = false;
                            return Ok(Response::builder()
                                .status(StatusCode::UNAUTHORIZED)
                                .body(Full::new(Bytes::from(r#"{"message":"revoked"}"#)))
                                .unwrap());
                        }
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(r#"{"vipServices":[]}"#)))
                            .unwrap())
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let client = TailscaleApiClient::new(&format!("http://{addr}/api/v2")).unwrap();
    let creds = TailscaleCredentials::OAuth {
        client_id: "cid".into(),
        client_secret: "csec".into(),
        scopes: vec!["services".into()],
    };

    // First call gets 401 -> invalidates cached token.
    assert!(client.list_services(&creds).await.is_err());
    assert_eq!(*token_calls.lock().unwrap(), 1);

    // Second call fetches a fresh token and succeeds; third call reuses the cached token.
    assert!(client.list_services(&creds).await.unwrap().is_empty());
    assert_eq!(*token_calls.lock().unwrap(), 2);
    assert!(client.list_services(&creds).await.unwrap().is_empty());
    assert_eq!(*token_calls.lock().unwrap(), 2);
}

#[cfg(unix)]
#[tokio::test]
async fn daemon_reconciles_tailscale_services_via_cluster_secret_and_drains_on_delete() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("ts-daemon-e2e");
    let data_dir = dir.0.join("node1");
    let cfg = NodeConfig::init_cluster(
        &data_dir,
        "127.0.0.1:0".into(),
        free_local_addr(),
        None,
        BTreeMap::new(),
    )
    .unwrap();
    let api_token = cfg.api_token.clone().unwrap();

    // Fake Tailscale REST API server storing Services in memory (with an untagged manual service).
    let remote: Arc<Mutex<BTreeMap<String, ServiceInfo>>> =
        Arc::new(Mutex::new(BTreeMap::from([(
            "svc:manual".into(),
            ServiceInfo {
                id: "m1".into(),
                name: "svc:manual".into(),
                ports: vec!["tcp:443".into()],
                tags: vec!["tag:external".into()],
                ..Default::default()
            },
        )])));
    let api_puts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let api_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_stub_addr = api_listener.local_addr().unwrap();
    let rem_bg = remote.clone();
    let puts_bg = api_puts.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = api_listener.accept().await {
            let rem = rem_bg.clone();
            let puts = puts_bg.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let rem = rem.clone();
                    let puts = puts.clone();
                    async move {
                        let method = req.method().clone();
                        let auth = req
                            .headers()
                            .get(hyper::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        let body = req
                            .into_body()
                            .collect()
                            .await
                            .map(|b| b.to_bytes())
                            .unwrap_or_default();
                        if auth.as_deref() != Some("Bearer tskey-api-cluster-secret-123") {
                            return Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::UNAUTHORIZED)
                                    .body(Full::new(Bytes::from("{}")))
                                    .unwrap(),
                            );
                        }
                        if method == hyper::Method::GET {
                            let list: Vec<ServiceInfo> =
                                rem.lock().unwrap().values().cloned().collect();
                            let payload = serde_json::json!({ "vipServices": list }).to_string();
                            return Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(payload)))
                                .unwrap());
                        }
                        if method == hyper::Method::PUT {
                            let put: ServicePut = serde_json::from_slice(&body).unwrap();
                            puts.lock().unwrap().push(put.name.clone());
                            let info = ServiceInfo {
                                id: format!("id-{}", put.name),
                                name: put.name.clone(),
                                display_name: put.display_name,
                                addrs: put.addrs,
                                comment: put.comment,
                                ports: put.ports,
                                tags: put.tags,
                            };
                            rem.lock().unwrap().insert(put.name.clone(), info.clone());
                            let payload = serde_json::to_string(&info).unwrap();
                            return Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(payload)))
                                .unwrap());
                        }
                        Ok(Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Full::new(Bytes::new()))
                            .unwrap())
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    // Stateful throwaway `tailscale` CLI shim recording every invocation and persisting serve config.
    let cli_script = dir.0.join("fake-tailscale");
    let cli_log = dir.0.join("cli.log");
    let cli_state = dir.0.join("serve.state");
    let script_body = format!(
        r#"#!/bin/sh
printf '%s\n' "$*" >> "{log}"
case "$1" in
  status)
    printf '%s' '{{"MagicDNSSuffix":"dziban.ts.net","Self":{{"Tags":["tag:alakir-access"]}}}}'
    ;;
  serve)
    if [ "$2" = "get-config" ]; then
      printf '{{"version":"0.0.1","services":{{'
      first=1
      if [ -f "{state}" ]; then
        while IFS='=' read -r svc tgt; do
          [ -z "$svc" ] && continue
          if [ "$first" -eq 0 ]; then printf ','; fi
          first=0
          printf '"%s":{{"endpoints":{{"tcp:443":"%s"}}}}' "$svc" "$tgt"
        done < "{state}"
      fi
      printf '}}}}'
    elif [ "$2" = "clear" ]; then
      if [ -f "{state}" ]; then
        grep -v "^$3=" "{state}" > "{state}.tmp" 2>/dev/null || true
        mv "{state}.tmp" "{state}"
      fi
    elif [ "$2" != "advertise" ] && [ "$2" != "drain" ]; then
      svc="${{2#--service=}}"
      tgt="$6"
      if [ -f "{state}" ]; then
        grep -v "^$svc=" "{state}" > "{state}.tmp" 2>/dev/null || true
        mv "{state}.tmp" "{state}"
      fi
      printf '%s=%s\n' "$svc" "$tgt" >> "{state}"
    fi
    ;;
esac
exit 0
"#,
        log = cli_log.display(),
        state = cli_state.display(),
    );
    std::fs::write(&cli_script, script_body).unwrap();
    std::fs::set_permissions(&cli_script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut ts = ts_cfg("127.0.0.1:0", None);
    ts.api_base = format!("http://{api_stub_addr}/api/v2");
    ts.cli_path = cli_script.to_string_lossy().into_owned();
    ts.reconcile_interval = Duration::from_millis(200);

    let handle = spawn_daemon_with_ingress(
        &data_dir,
        Arc::new(MockRuntime::new()),
        Arc::new(MockWgRuntime::new()),
        engine_cfg(),
        IngressConfig {
            backend_host_override: Some("127.0.0.1".into()),
            tailscale: Some(ts),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let api_addr = handle.api_addr.to_string();
    let ts_addr = handle.ingress_tailscale_addr.expect("ts ingress bound");

    wait_until(&api_addr, &api_token, Duration::from_secs(5), |st| {
        st.is_leader && st.state.nodes.len() == 1
    })
    .await;

    // 1. Store encrypted cluster secret `system/tailscale_api_key` + `system/control_host`.
    let sec_body = serde_json::to_vec(&SetSecretRequest {
        value: b"tskey-api-cluster-secret-123".to_vec(),
    })
    .unwrap();
    let r = http_request_with_auth(
        &api_addr,
        "PUT",
        &format!("/v1/secrets/{SECRET_TAILSCALE_API_KEY}"),
        Some(&sec_body),
        Some(&api_token),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200);

    let kv_body = serde_json::to_vec(&KvCasRequest {
        expected_version: None,
        value: b"alakir.dziban.ts.net".to_vec(),
    })
    .unwrap();
    let r = http_request_with_auth(
        &api_addr,
        "PUT",
        &format!("/v1/kv/{KV_CONTROL_HOST}"),
        Some(&kv_body),
        Some(&api_token),
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200);

    // 2. Deploy a service routed at `katarineko.dziban.ts.net`.
    let api_client = ApiClient::new(&api_addr).with_token(Some(api_token.clone()));
    let spec = make_spec("katarineko", "katarineko", 1, "katarineko.dziban.ts.net");
    api_client.post_json("/v1/deploy", &spec).await.unwrap();

    // Wait for reconciler to create & advertise both `svc:alakir` and `svc:katarineko`.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    loop {
        let log = std::fs::read_to_string(&cli_log).unwrap_or_default();
        if log.contains("serve advertise svc:katarineko")
            && log.contains("serve advertise svc:alakir")
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for tailscale reconcile; cli log:\n{log}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Verify API definitions created with ownership tag, manual untouched, and zero secrets in CLI argv.
    {
        let rem = remote.lock().unwrap();
        assert_eq!(rem["svc:katarineko"].tags, vec![DEFAULT_SERVICE_TAG]);
        assert_eq!(rem["svc:alakir"].tags, vec![DEFAULT_SERVICE_TAG]);
        assert_eq!(rem["svc:manual"].tags, vec!["tag:external"]);
    }
    let log = std::fs::read_to_string(&cli_log).unwrap();
    assert!(
        log.contains(&format!(
            "serve --service=svc:katarineko --https=443 --bg=true --yes http://{ts_addr}"
        )),
        "expected katarineko serve target, log:\n{log}"
    );
    assert!(!log.contains("tskey-api-cluster-secret-123"));
    assert!(!api_puts.lock().unwrap().contains(&"svc:manual".to_string()));

    // Verify `alakir.dziban.ts.net` on `:7481` routes to control plane AND still requires Bearer auth
    // (spoofed Tailscale-User-Login without Bearer token is rejected with 401!).
    let (unauth, _) = raw_http_get(
        ts_addr,
        "alakir.dziban.ts.net",
        "/v1/state",
        &[("tailscale-user-login", "admin@example.com")],
    )
    .await;
    assert_eq!(
        unauth, 401,
        "Tailscale-User-Login must never bypass Bearer/_cluster auth"
    );

    let auth_header = format!("Bearer {api_token}");
    let (authed_status, _) = raw_http_get(
        ts_addr,
        "alakir.dziban.ts.net",
        "/v1/state",
        &[("Authorization", &auth_header)],
    )
    .await;
    assert_eq!(authed_status, 200);

    // 3. Delete `katarineko` -> reconciler drains & clears `svc:katarineko`, keeping `svc:alakir`.
    api_client.delete("/v1/services/katarineko").await.unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    loop {
        let log = std::fs::read_to_string(&cli_log).unwrap_or_default();
        if log.contains("serve drain svc:katarineko") && log.contains("serve clear svc:katarineko")
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for drain; cli log:\n{log}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let final_log = std::fs::read_to_string(&cli_log).unwrap();
    assert!(!final_log.contains("serve drain svc:alakir"));
    assert!(!final_log.contains("serve drain svc:manual"));
    // Service definition is never deleted from Tailscale API.
    assert!(remote.lock().unwrap().contains_key("svc:katarineko"));

    handle.shutdown().await.unwrap();
}
