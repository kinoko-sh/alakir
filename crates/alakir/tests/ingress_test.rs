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
