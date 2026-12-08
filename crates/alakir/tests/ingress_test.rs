use std::collections::BTreeMap;
use std::sync::Arc;

use alakir::ingress::IngressConfig;
use alakir::ingress::proxy::{spawn_ingress, strip_untrusted_proxy_headers};
use alakir::ingress::router::{
    IngressSnapshot, domains_needing_cert, normalize_host, parse_valid_host,
};
use alakir::ingress::tls::{
    CertIssuer, ClusterCertResolver, DEFAULT_RENEW_BEFORE_MS, SelfSignedIssuer,
    build_ingress_tls_config,
};
use alakir_core::state::{ClusterState, Command};
use alakir_core::types::{
    AllocDesired, AllocId, AllocObserved, Domain, NodeId, NodeRole, Resources, Route, ServiceName,
    ServiceSpec, StorePath, UpdateStrategy,
};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConnection};
use tokio::sync::mpsc;

fn make_state_with_routes() -> ClusterState {
    let mut s = ClusterState::new();
    s = s.apply(&Command::AddNode {
        id: NodeId(1),
        role: NodeRole::Voter,
        wg_pubkey: "p1".into(),
        control_addr: "127.0.0.1:7401".into(),
        labels: BTreeMap::new(),
        capacity: Resources::new(4096, 4000),
    });

    let spec_root = ServiceSpec {
        name: ServiceName("web".into()),
        app: None,
        environment: None,
        store_path: StorePath("/nix/store/web".into()),
        exec: vec!["bin/web".into()],
        replicas: 1,
        routes: vec![Route {
            host: Domain("app.example.com".into()),
            path_prefix: "/".into(),
            auth: None,
        }],
        healthcheck: None,
        resources: Resources::new(128, 100),
        env: BTreeMap::new(),
        secrets: vec![],
        secret_env: BTreeMap::new(),
        databases: Vec::new(),
        placement: BTreeMap::new(),
        strategy: UpdateStrategy::Rolling,
        internal_port: None,
        pre_deploy: None,
        capabilities: None,
        internal_ci: false,
        bundle_digest: None,
    };
    let spec_api = ServiceSpec {
        name: ServiceName("api".into()),
        app: None,
        environment: None,
        store_path: StorePath("/nix/store/api".into()),
        exec: vec!["bin/api".into()],
        replicas: 2,
        routes: vec![Route {
            host: Domain("app.example.com".into()),
            path_prefix: "/api".into(),
            auth: None,
        }],
        healthcheck: None,
        resources: Resources::new(128, 100),
        env: BTreeMap::new(),
        secrets: vec![],
        secret_env: BTreeMap::new(),
        databases: Vec::new(),
        placement: BTreeMap::new(),
        strategy: UpdateStrategy::Rolling,
        internal_port: None,
        pre_deploy: None,
        capabilities: None,
        internal_ci: false,
        bundle_digest: None,
    };

    s = s.apply(&Command::DeployService {
        spec: spec_root.clone(),
    });
    s = s.apply(&Command::DeployService {
        spec: spec_api.clone(),
    });

    // Alloc 1 = web (:20000), Alloc 2 & 3 = api (:20001, :20002).
    s = s.apply(&Command::CreateAlloc {
        id: AllocId(1),
        service: ServiceName("web".into()),
        generation: 1,
        node_id: NodeId(1),
        port: 20000,
        spec: spec_root,
    });
    s = s.apply(&Command::CreateAlloc {
        id: AllocId(2),
        service: ServiceName("api".into()),
        generation: 1,
        node_id: NodeId(1),
        port: 20001,
        spec: spec_api.clone(),
    });
    s = s.apply(&Command::CreateAlloc {
        id: AllocId(3),
        service: ServiceName("api".into()),
        generation: 1,
        node_id: NodeId(1),
        port: 20002,
        spec: spec_api,
    });

    for id in [1u64, 2, 3] {
        s = s.apply(&Command::ReportAlloc {
            id: AllocId(id),
            observed: AllocObserved::Healthy,
        });
    }
    s = s.apply(&Command::SetAcmeChallenge {
        token: "tok123".into(),
        key_auth: "tok123.thumbprint".into(),
    });
    s
}

#[test]
fn test_router_longest_prefix_round_robin_and_drain() {
    assert_eq!(normalize_host("App.Example.COM:443"), "app.example.com");
    assert_eq!(normalize_host("[::1]:8080"), "::1");

    let mut state = make_state_with_routes();
    let snap = IngressSnapshot::from_state(&state);

    // Longest prefix: `/api/users` -> api (port 20001/20002), NOT `/` (20000).
    let b1 = snap
        .match_backend("APP.EXAMPLE.COM:443", "/api/users")
        .unwrap();
    let b2 = snap.match_backend("app.example.com", "/api").unwrap();
    assert_ne!(b1.port, b2.port, "should round-robin between api backends");
    assert!([20001, 20002].contains(&b1.port));
    assert!([20001, 20002].contains(&b2.port));

    // Path boundary: `/api2` must NOT match `/api`; falls back to `/` (web :20000).
    let b_fallback = snap.match_backend("app.example.com", "/api2").unwrap();
    assert_eq!(b_fallback.port, 20000);

    // Unknown host -> None.
    assert!(snap.match_backend("other.example.com", "/").is_none());

    // ACME challenge lookup.
    assert_eq!(snap.acme_challenge("tok123"), Some("tok123.thumbprint"));

    // Draining alloc 2 immediately removes it from routing snapshot!
    state = state.apply(&Command::SetAllocDesired {
        id: AllocId(2),
        desired: AllocDesired::Drain { since_ms: 100 },
    });
    let snap2 = IngressSnapshot::from_state(&state);
    for _ in 0..4 {
        assert_eq!(
            snap2
                .match_backend("app.example.com", "/api/x")
                .unwrap()
                .port,
            20002
        );
    }
}

#[tokio::test]
async fn test_dynamic_sni_cert_resolver_and_renewal_detection() {
    let mut state = make_state_with_routes();
    let now_ms = 1_000_000u64;

    // Domain needs cert initially.
    let need = domains_needing_cert(&state, now_ms, DEFAULT_RENEW_BEFORE_MS);
    assert_eq!(need, vec![Domain("app.example.com".into())]);

    // Issue cert via SelfSignedIssuer, encrypt private key with SecretKey, and commit to ClusterState.
    let sk = alakir::crypto::SecretKey::generate().unwrap();
    let (tx, _rx) = mpsc::channel(4);
    let mut cert = SelfSignedIssuer
        .issue(&Domain("app.example.com".into()), now_ms, tx)
        .await
        .unwrap();
    let cert_pem_copy = cert.cert_pem.clone();
    cert.key_encrypted = sk
        .encrypt(b"cert:app.example.com", &cert.key_encrypted)
        .unwrap();
    state = state.apply(&Command::SetCert { cert });

    // No longer needs renewal now; WILL need renewal 70 days later (within 30-day window).
    assert!(domains_needing_cert(&state, now_ms, DEFAULT_RENEW_BEFORE_MS).is_empty());
    let seventy_days_ms = 70 * 24 * 60 * 60 * 1000;
    assert_eq!(
        domains_needing_cert(&state, now_ms + seventy_days_ms, DEFAULT_RENEW_BEFORE_MS),
        vec![Domain("app.example.com".into())]
    );

    // Sync resolver dynamically from ClusterState and verify live TLS SNI handshake!
    let resolver = Arc::new(ClusterCertResolver::new());
    let server_cfg = build_ingress_tls_config(resolver.clone());
    assert!(!resolver.has_cert("app.example.com"));

    // Fail closed when secret_key is None, succeed when SecretKey is provided.
    resolver.sync_from_state(&state.certs, None);
    assert!(!resolver.has_cert("app.example.com"));
    resolver.sync_from_state(&state.certs, Some(&sk));
    assert!(resolver.has_cert("app.example.com"));

    // Trust the self-signed cert on the client side and drive an in-memory TLS handshake.
    let mut roots = RootCertStore::empty();
    let mut reader = std::io::BufReader::new(cert_pem_copy.as_slice());
    let parsed: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<_, _>>()
        .unwrap();
    for c in parsed {
        roots.add(c).unwrap();
    }
    let client_cfg = Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let sni = ServerName::try_from("app.example.com".to_string()).unwrap();
    let mut client = ClientConnection::new(client_cfg, sni).unwrap();
    let mut server = ServerConnection::new(server_cfg).unwrap();

    let mut c2s = Vec::new();
    let mut s2c = Vec::new();
    for _ in 0..16 {
        c2s.clear();
        let _ = client.write_tls(&mut c2s);
        if !c2s.is_empty() {
            let mut slice = c2s.as_slice();
            server.read_tls(&mut slice).unwrap();
            server.process_new_packets().unwrap();
        }
        s2c.clear();
        let _ = server.write_tls(&mut s2c);
        if !s2c.is_empty() {
            let mut slice = s2c.as_slice();
            client.read_tls(&mut slice).unwrap();
            client.process_new_packets().unwrap();
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            break;
        }
    }
    assert!(!client.is_handshaking() && !server.is_handshaking());
}

#[test]
fn test_strip_untrusted_proxy_headers() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert("tailscale-user-login", "admin@example.com".parse().unwrap());
    headers.insert("tailscale-user-name", "Admin".parse().unwrap());
    headers.insert("tailscale-caps", r#"{"admin":true}"#.parse().unwrap());
    headers.insert("tailscale-headers-info", "v1".parse().unwrap());
    headers.insert("tailscale_user_login", "admin@example.com".parse().unwrap());
    headers.insert(
        "tailscale-user-profile-pic",
        "https://example.com/a.png".parse().unwrap(),
    );
    headers.insert("x-forwarded-user", "admin".parse().unwrap());
    headers.insert("x_forwarded_user", "admin".parse().unwrap());
    headers.insert("x-forwarded-host", "evil.example.com".parse().unwrap());
    headers.insert("x-real-ip", "127.0.0.1".parse().unwrap());
    headers.insert("forwarded", "for=127.0.0.1;proto=https".parse().unwrap());
    headers.insert("x-remote-user", "admin".parse().unwrap());
    headers.insert("remote-user", "admin".parse().unwrap());
    headers.insert("x-auth-request-user", "admin".parse().unwrap());
    headers.insert("x-auth-request-email", "admin@example.com".parse().unwrap());
    headers.insert("x-auth-request-groups", "admins".parse().unwrap());
    headers.insert("x-auth-request-access-token", "tok".parse().unwrap());
    headers.insert("x-webauth-user", "admin".parse().unwrap());
    headers.insert("cf-access-jwt-assertion", "jwt".parse().unwrap());
    headers.insert("x-alakir-internal-secret", "forged".parse().unwrap());
    headers.insert("x_alakir_internal_secret", "forged".parse().unwrap());
    headers.insert("x-alakir-alloc", "forged".parse().unwrap());
    headers.insert("authorization", "Bearer real-token".parse().unwrap());
    headers.insert("x-custom-header", "keep-me".parse().unwrap());

    strip_untrusted_proxy_headers(&mut headers);

    for stripped in [
        "tailscale-user-login",
        "tailscale-user-name",
        "tailscale-caps",
        "tailscale-headers-info",
        "tailscale_user_login",
        "tailscale-user-profile-pic",
        "x-forwarded-user",
        "x_forwarded_user",
        "x-forwarded-host",
        "x-real-ip",
        "forwarded",
        "x-remote-user",
        "remote-user",
        "x-auth-request-user",
        "x-auth-request-email",
        "x-auth-request-groups",
        "x-auth-request-access-token",
        "x-webauth-user",
        "cf-access-jwt-assertion",
        "x-alakir-internal-secret",
        "x_alakir_internal_secret",
        "x-alakir-alloc",
    ] {
        assert!(
            !headers.contains_key(stripped),
            "header {stripped} should be stripped"
        );
    }
    assert_eq!(headers.get("authorization").unwrap(), "Bearer real-token");
    assert_eq!(headers.get("x-custom-header").unwrap(), "keep-me");
}

#[test]
fn test_parse_valid_host_rejects_open_redirect_and_invalid_authorities() {
    assert_eq!(
        parse_valid_host("Panel.Example.COM:443"),
        Some("panel.example.com".into())
    );
    assert_eq!(
        parse_valid_host("panel.example.com."),
        Some("panel.example.com".into())
    );
    assert_eq!(parse_valid_host("[::1]:8080"), Some("::1".into()));

    for bad in [
        "",
        "panel.example.com:x@evil.com",
        "panel.example.com@evil.com",
        "panel.example.com:99999",
        "panel.example.com:",
        "panel.example.com/evil",
        "panel.example.com?a=b",
        "panel.example.com#frag",
        "bad host",
        "[::1",
        "[not-ipv6]:443",
    ] {
        assert_eq!(parse_valid_host(bad), None, "expected None for {bad:?}");
        assert_eq!(normalize_host(bad), "", "expected empty for {bad:?}");
    }
}

#[tokio::test]
async fn test_ingress_proxy_strips_spoofed_identity_headers() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::watch;

    // Spin up a local echo server standing in for an upstream backend / loopback `:7400`.
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let (captured_tx, mut captured_rx) = mpsc::channel::<String>(2);
    tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((mut sock, _)) = upstream.accept().await {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let raw = String::from_utf8_lossy(&buf[..n]).to_string();
                let _ = captured_tx.send(raw).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        }
    });

    let mut state = make_state_with_routes();
    // Point `app.example.com` backend port directly at our echo server.
    let spec = state.services[&ServiceName("web".into())].spec.clone();
    state = state.apply(&Command::CreateAlloc {
        id: AllocId(99),
        service: ServiceName("web".into()),
        generation: 1,
        node_id: NodeId(1),
        port: upstream_port,
        spec,
    });
    state = state.apply(&Command::SetAllocDesired {
        id: AllocId(1),
        desired: AllocDesired::Drain { since_ms: 1 },
    });
    state = state.apply(&Command::ReportAlloc {
        id: AllocId(99),
        observed: AllocObserved::Healthy,
    });
    // Also configure `system/control_host` + a self-signed cert to exercise the HTTPS control_host
    // -> `127.0.0.1:<upstream_port>` path directly.
    state.kv.insert(
        "system/control_host".into(),
        alakir_core::types::KvEntry {
            value: b"panel.example.com".to_vec(),
            version: 1,
            updated_at_ms: 1,
        },
    );
    let sk = alakir::crypto::SecretKey::generate().unwrap();
    let (cert_tx, _cert_rx) = mpsc::channel(4);
    let mut panel_cert = SelfSignedIssuer
        .issue(&Domain("panel.example.com".into()), 1_000_000, cert_tx)
        .await
        .unwrap();
    let panel_cert_pem = panel_cert.cert_pem.clone();
    panel_cert.key_encrypted = sk
        .encrypt(b"cert:panel.example.com", &panel_cert.key_encrypted)
        .unwrap();
    state = state.apply(&Command::SetCert { cert: panel_cert });

    let resolver = Arc::new(ClusterCertResolver::new());
    resolver.sync_from_state(&state.certs, Some(&sk));

    let snap = Arc::new(IngressSnapshot::from_state_with_control_port(
        &state,
        Some(upstream_port),
    ));
    let (_snap_tx, snap_rx) = watch::channel(snap);
    let (sd_tx, sd_rx) = watch::channel(false);
    let cfg = IngressConfig {
        http_addr: Some("127.0.0.1:0".into()),
        https_addr: Some("127.0.0.1:0".into()),
        redirect_https: false,
        backend_host_override: Some("127.0.0.1".into()),
        cert_issuer: None,
        temporal_addr: None,
    };
    let addrs = spawn_ingress(&cfg, snap_rx, resolver, sd_rx).await.unwrap();

    let spoofed_req = b"GET /v1/state HTTP/1.1\r\n\
        Host: app.example.com\r\n\
        Tailscale-User-Login: evil@example.com\r\n\
        Tailscale-User-Name: Evil\r\n\
        Tailscale-Caps: {\"admin\":true}\r\n\
        Tailscale_User_Login: evil@example.com\r\n\
        X-Forwarded-User: evil\r\n\
        X-Auth-Request-User: evil\r\n\
        X-Real-IP: 127.0.0.1\r\n\
        Forwarded: for=127.0.0.1\r\n\
        X-Alakir-Internal-Secret: forged\r\n\
        Connection: close, X-Hop-Stripped\r\n\
        X-Hop-Stripped: should-vanish\r\n\
        X-Legit-Header: ok-value\r\n\r\n";

    // 1. Plain HTTP backend path.
    let mut client = TcpStream::connect(addrs.http_addr.unwrap()).await.unwrap();
    client.write_all(spoofed_req).await.unwrap();
    let mut resp_buf = Vec::new();
    client.read_to_end(&mut resp_buf).await.unwrap();
    assert!(String::from_utf8_lossy(&resp_buf).starts_with("HTTP/1.1 200 OK"));

    let captured_http = captured_rx.recv().await.unwrap().to_ascii_lowercase();
    for forbidden in [
        "tailscale-user-login",
        "tailscale-user-name",
        "tailscale-caps",
        "tailscale_user_login",
        "x-forwarded-user",
        "x-auth-request-user",
        "x-real-ip",
        "forwarded:",
        "x-alakir-internal-secret",
        "x-hop-stripped",
    ] {
        assert!(!captured_http.contains(forbidden), "got: {captured_http}");
    }
    assert!(
        captured_http.contains("x-legit-header: ok-value"),
        "expected legit header preserved, got: {captured_http}"
    );

    // 1b. Malformed Host header attempting open redirect on `control_host` must get 400.
    let mut bad_host = TcpStream::connect(addrs.http_addr.unwrap()).await.unwrap();
    bad_host
        .write_all(
            b"GET /ui HTTP/1.1\r\n\
              Host: panel.example.com:x@evil.com\r\n\
              Connection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut bad_resp = Vec::new();
    bad_host.read_to_end(&mut bad_resp).await.unwrap();
    let bad_txt = String::from_utf8_lossy(&bad_resp);
    assert!(
        bad_txt.starts_with("HTTP/1.1 400"),
        "expected 400 Bad Request for malformed Host, got: {bad_txt:?}"
    );

    // 1c. HTTP `Host: panel.example.com:80` redirects to clean `https://panel.example.com/ui` (no `:80`).
    let mut port80_host = TcpStream::connect(addrs.http_addr.unwrap()).await.unwrap();
    port80_host
        .write_all(
            b"GET /ui HTTP/1.1\r\n\
              Host: panel.example.com:80\r\n\
              Connection: close\r\n\r\n",
        )
        .await
        .unwrap();
    let mut port80_resp = Vec::new();
    port80_host.read_to_end(&mut port80_resp).await.unwrap();
    let port80_txt = String::from_utf8_lossy(&port80_resp);
    assert!(
        port80_txt.starts_with("HTTP/1.1 308")
            && port80_txt.contains("location: https://panel.example.com/ui\r\n"),
        "expected clean 308 redirect without :80, got: {port80_txt:?}"
    );

    // 2. HTTPS `system/control_host` -> `127.0.0.1:<port>` path.
    let mut roots = RootCertStore::empty();
    let mut reader = std::io::BufReader::new(panel_cert_pem.as_slice());
    for c in rustls_pemfile::certs(&mut reader).flatten() {
        roots.add(c).unwrap();
    }
    let tls_cfg = Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let tcp = TcpStream::connect(addrs.https_addr.unwrap()).await.unwrap();
    let sni = ServerName::try_from("panel.example.com".to_string()).unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(tls_cfg)
        .connect(sni, tcp)
        .await
        .unwrap();
    tls.write_all(
        b"GET /v1/state HTTP/1.1\r\n\
          Host: panel.example.com\r\n\
          Tailscale-User-Login: evil@example.com\r\n\
          X-Forwarded-User: evil\r\n\
          X-Legit-Header: https-ok\r\n\
          Connection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut tls_resp = Vec::new();
    tls.read_to_end(&mut tls_resp).await.unwrap();
    assert!(String::from_utf8_lossy(&tls_resp).starts_with("HTTP/1.1 200 OK"));

    let captured_https = captured_rx.recv().await.unwrap().to_ascii_lowercase();
    assert!(
        !captured_https.contains("tailscale-user-login")
            && !captured_https.contains("x-forwarded-user"),
        "control_host leaked spoofed header: {captured_https}"
    );
    assert!(
        captured_https.contains("x-legit-header: https-ok")
            && captured_https.contains("x-forwarded-proto: https"),
        "expected legit headers on control_host, got: {captured_https}"
    );

    let _ = sd_tx.send(true);
}

#[tokio::test]
async fn edge_auth_enforces_tokens_strips_spoofed_headers_and_cookies_and_blocks_bypasses() {
    use alakir::crypto::SecretKey;
    use alakir::ingress::proxy::spawn_ingress_with_auth;
    use alakir_core::auth::{
        AccessClaims, AuthMode, AuthRealmSpec, COOKIE_ACCESS_TOKEN, COOKIE_REFRESH_TOKEN,
        RealmName, RouteAuth,
    };
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::watch;

    // Echo backend that returns every received request header & cookie line.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req_txt = String::from_utf8_lossy(&buf[..n]).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    req_txt.len(),
                    req_txt
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let sk = Arc::new(SecretKey::generate().unwrap());
    let mut realm = AuthRealmSpec::default_cluster();
    realm.name = RealmName("katarineko".into());
    realm.enforce_ui = false;
    realm.revocation_epoch = 2;

    let mut labels = BTreeMap::new();
    labels.insert(
        alakir_core::auth::AUTH_FEATURE_LABEL.to_string(),
        "true".to_string(),
    );
    let mut s = ClusterState::new();
    s = s.apply(&Command::AddNode {
        id: NodeId(1),
        role: NodeRole::Voter,
        wg_pubkey: "k1".into(),
        control_addr: "127.0.0.1:7401".into(),
        labels,
        capacity: Resources::new(1024, 1000),
    });
    s = s.apply(&Command::UpsertAuthRealm {
        spec: realm.clone(),
    });
    let spec = ServiceSpec {
        name: ServiceName("app".into()),
        app: None,
        environment: None,
        store_path: StorePath("/nix/store/app".into()),
        exec: vec!["bin/app".into()],
        replicas: 1,
        routes: vec![
            Route {
                host: Domain("app.example.com".into()),
                path_prefix: "/".into(),
                auth: Some(RouteAuth {
                    realm: RealmName("katarineko".into()),
                    mode: AuthMode::Optional,
                    roles: vec![],
                }),
            },
            Route {
                host: Domain("app.example.com".into()),
                path_prefix: "/admin".into(),
                auth: Some(RouteAuth {
                    realm: RealmName("katarineko".into()),
                    mode: AuthMode::Required,
                    roles: vec!["admin".into()],
                }),
            },
        ],
        healthcheck: None,
        resources: Resources::new(128, 100),
        env: BTreeMap::new(),
        secrets: vec![],
        secret_env: BTreeMap::new(),
        databases: Vec::new(),
        placement: BTreeMap::new(),
        strategy: UpdateStrategy::Rolling,
        internal_port: None,
        pre_deploy: None,
        capabilities: None,
        internal_ci: false,
        bundle_digest: None,
    };
    s = s.apply(&Command::DeployService { spec: spec.clone() });
    s = s.apply(&Command::CreateAlloc {
        id: AllocId(1),
        service: ServiceName("app".into()),
        generation: 1,
        node_id: NodeId(1),
        port: backend_port,
        spec,
    });
    s = s.apply(&Command::ReportAlloc {
        id: AllocId(1),
        observed: AllocObserved::Healthy,
    });

    let (snap_tx, snap_rx) = watch::channel(Arc::new(IngressSnapshot::from_state(&s)));
    let cert_resolver = Arc::new(ClusterCertResolver::new());
    let (sd_tx, sd_rx) = watch::channel(false);
    let cfg = IngressConfig {
        http_addr: Some("127.0.0.1:0".into()),
        https_addr: None,
        backend_host_override: Some("127.0.0.1".into()),
        redirect_https: false,
        cert_issuer: None,
        temporal_addr: None,
    };
    let addrs = spawn_ingress_with_auth(
        &cfg,
        snap_rx,
        cert_resolver,
        None,
        Some(sk.clone()),
        None,
        Some("internal-secret-123".into()),
        sd_rx,
    )
    .await
    .unwrap();
    let addr = addrs.http_addr.unwrap();

    async fn send_raw(addr: std::net::SocketAddr, raw: &str) -> String {
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(raw.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        c.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).to_string()
    }

    // 1. Optional route strips spoofed `X-Alakir-Auth-*` & `X_Alakir_Auth_*` headers.
    let r1 = send_raw(
        addr,
        "GET /public HTTP/1.1\r\nHost: app.example.com\r\nX-Alakir-Auth-User: spoof\r\nX_Alakir_Auth_Roles: admin\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r1.starts_with("HTTP/1.1 200 OK"), "got: {r1}");
    assert!(!r1.to_ascii_lowercase().contains("x-alakir-auth-"));

    // 2. Path normalization bypasses (`/%61dmin`, `//admin`, `/public/.%2e/admin`) -> 400!
    for bad_path in ["/%61dmin", "//admin", "/public/.%2e/admin", "/./admin"] {
        let r = send_raw(
            addr,
            &format!(
                "GET {bad_path} HTTP/1.1\r\nHost: app.example.com\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 400"), "{bad_path} -> {r}");
    }

    // 3. Required route without cookie: browser GET -> 302 login; API GET -> 401.
    let r_browser = send_raw(
        addr,
        "GET /admin/panel HTTP/1.1\r\nHost: app.example.com\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        r_browser.starts_with("HTTP/1.1 302")
            && r_browser.contains("location: /__alakir_auth/login?next=%2Fadmin%2Fpanel"),
        "got: {r_browser}"
    );
    let r_api = send_raw(
        addr,
        "GET /admin/panel HTTP/1.1\r\nHost: app.example.com\r\nAccept: application/json\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(r_api.starts_with("HTTP/1.1 401"), "got: {r_api}");

    // 4. Valid signed token injects trusted headers, resists `Connection: x-alakir-auth-roles`,
    //    AND strips `__Host-alakir_*` cookies while preserving app cookies!
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let signer = sk.derive_auth_token_key("katarineko", 1);
    let admin_tok = signer
        .sign_access_token(&AccessClaims {
            typ: AccessClaims::TYP.into(),
            kid: signer.kid().into(),
            realm: "katarineko".into(),
            sub: "usr_42".into(),
            email: "marce@example.com".into(),
            roles: vec!["admin".into()],
            method: "passkey".into(),
            epoch: 2,
            iat: now,
            exp: now + 600,
        })
        .unwrap();
    let r_ok = send_raw(
        addr,
        &format!(
            "GET /admin/panel HTTP/1.1\r\n\
             Host: app.example.com\r\n\
             Cookie: theme=dark; {COOKIE_ACCESS_TOKEN}={admin_tok}; {COOKIE_REFRESH_TOKEN}=secret-rt\r\n\
             Connection: close, x-alakir-auth-roles\r\n\r\n"
        ),
    )
    .await;
    let r_ok_lc = r_ok.to_ascii_lowercase();
    assert!(r_ok.starts_with("HTTP/1.1 200 OK"), "got: {r_ok}");
    assert!(
        r_ok_lc.contains("x-alakir-auth-user: usr_42"),
        "got: {r_ok}"
    );
    assert!(
        r_ok_lc.contains("x-alakir-auth-roles: admin"),
        "got: {r_ok}"
    );
    assert!(
        r_ok_lc.contains("x-alakir-auth-realm: katarineko"),
        "got: {r_ok}"
    );
    assert!(r_ok_lc.contains("cookie: theme=dark"), "got: {r_ok}");
    assert!(
        !r_ok.contains(&admin_tok) && !r_ok.contains("secret-rt"),
        "upstream leaked auth cookies: {r_ok}"
    );

    // 5. Duplicate auth cookie (including empty-first refresh cookie) -> 400.
    let r_dup = send_raw(
        addr,
        &format!(
            "GET /admin HTTP/1.1\r\nHost: app.example.com\r\nCookie: {COOKIE_ACCESS_TOKEN}=a; {COOKIE_ACCESS_TOKEN}=b\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(r_dup.starts_with("HTTP/1.1 400"), "got: {r_dup}");
    let r_dup_rt = send_raw(
        addr,
        &format!(
            "GET /admin HTTP/1.1\r\nHost: app.example.com\r\nCookie: {COOKIE_REFRESH_TOKEN}=; {COOKIE_REFRESH_TOKEN}=real\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(r_dup_rt.starts_with("HTTP/1.1 400"), "got: {r_dup_rt}");

    // 6. Wrong role -> 403 Forbidden.
    let member_tok = signer
        .sign_access_token(&AccessClaims {
            typ: AccessClaims::TYP.into(),
            kid: signer.kid().into(),
            realm: "katarineko".into(),
            sub: "usr_99".into(),
            email: "m@example.com".into(),
            roles: vec!["member".into()],
            method: "passkey".into(),
            epoch: 2,
            iat: now,
            exp: now + 600,
        })
        .unwrap();
    let r_403 = send_raw(
        addr,
        &format!(
            "GET /admin HTTP/1.1\r\nHost: app.example.com\r\nCookie: {COOKIE_ACCESS_TOKEN}={member_tok}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(r_403.starts_with("HTTP/1.1 403"), "got: {r_403}");

    // 7. Expired access token + refresh cookie on browser GET -> 302 `/__alakir_auth/refresh?next=...`.
    let expired_tok = signer
        .sign_access_token(&AccessClaims {
            typ: AccessClaims::TYP.into(),
            kid: signer.kid().into(),
            realm: "katarineko".into(),
            sub: "usr_42".into(),
            email: "marce@example.com".into(),
            roles: vec!["admin".into()],
            method: "passkey".into(),
            epoch: 2,
            iat: now - 1000,
            exp: now - 10,
        })
        .unwrap();
    let r_ref = send_raw(
        addr,
        &format!(
            "GET /admin HTTP/1.1\r\nHost: app.example.com\r\nAccept: text/html\r\nCookie: {COOKIE_ACCESS_TOKEN}={expired_tok}; {COOKIE_REFRESH_TOKEN}=rt1\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        r_ref.starts_with("HTTP/1.1 302")
            && r_ref.contains("location: /__alakir_auth/refresh?next=%2Fadmin"),
        "got: {r_ref}"
    );

    // 8. Bumping `revocation_epoch` in Raft immediately invalidates previously valid token!
    s = s.apply(&Command::BumpAuthRevocationEpoch {
        name: RealmName("katarineko".into()),
    });
    let _ = snap_tx.send(Arc::new(IngressSnapshot::from_state(&s)));
    let r_revoked = send_raw(
        addr,
        &format!(
            "GET /admin HTTP/1.1\r\nHost: app.example.com\r\nAccept: application/json\r\nCookie: {COOKIE_ACCESS_TOKEN}={admin_tok}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(r_revoked.starts_with("HTTP/1.1 401"), "got: {r_revoked}");

    let _ = sd_tx.send(true);
}
