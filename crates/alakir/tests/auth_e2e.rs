mod common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use alakir::api::{
    ApiClient, AuthUserView, CreateAuthInviteRequest, CreateAuthInviteResponse,
    UpdateAuthUserRequest,
};
use alakir::config::NodeConfig;
use alakir::daemon::spawn_daemon_with_ingress;
use alakir::ingress::IngressConfig;
use alakir::runtime::mock::MockRuntime;
use alakir::wg::mock::MockWgRuntime;
use alakir_core::auth::{
    AUTH_DB_NAME, AUTH_FEATURE_LABEL, AuthMode, AuthRealmSpec, COOKIE_ACCESS_TOKEN,
    COOKIE_REFRESH_TOKEN, COOKIE_TX, RealmName, RouteAuth,
};
use alakir_core::types::{
    DbName, Domain, Resources, Route, ServiceName, ServiceSpec, StorePath, UpdateStrategy,
};
use common::{TempDir, engine_cfg, wait_until};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn send_raw(addr: SocketAddr, raw: &str) -> String {
    let mut c = TcpStream::connect(addr).await.unwrap();
    c.write_all(raw.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    c.read_to_end(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf).to_string()
}

fn extract_set_cookie(resp: &str, cookie_name: &str) -> Option<String> {
    for line in resp.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("set-cookie:") {
            let orig_val = &line["set-cookie:".len()..];
            let first_part = orig_val.split(';').next().unwrap_or("").trim();
            if let Some((k, v)) = first_part.split_once('=')
                && k.trim() == cookie_name
            {
                let _ = rest;
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

#[tokio::test]
async fn auth_store_invite_session_refresh_revocation_and_db_shielding_e2e() {
    let dir = TempDir::new("auth-e2e");
    let cfg = NodeConfig::init_cluster(
        &dir.0,
        "127.0.0.1:0".into(),
        "127.0.0.1:0".into(),
        None,
        BTreeMap::new(),
    )
    .unwrap();
    let api_token = cfg.api_token.clone().unwrap();

    let rt = Arc::new(MockRuntime::new());
    let ingress_cfg = IngressConfig {
        http_addr: Some("127.0.0.1:0".into()),
        https_addr: None,
        redirect_https: false,
        backend_host_override: Some("127.0.0.1".into()),
        cert_issuer: None,
        temporal_addr: None,
    };
    let handle = spawn_daemon_with_ingress(
        &dir.0,
        rt.clone(),
        Arc::new(MockWgRuntime::new()),
        engine_cfg(),
        ingress_cfg,
    )
    .await
    .unwrap();
    let api_addr = handle.api_addr.to_string();
    let ingress_addr = handle.ingress_http_addr.unwrap();
    let client = ApiClient::new(&api_addr).with_token(Some(api_token.clone()));

    // Wait for leader & `_feature_auth_v1` self-registration.
    wait_until(&api_addr, &api_token, Duration::from_secs(5), |st| {
        st.is_leader
            && st
                .state
                .nodes
                .values()
                .any(|n| n.labels.get(AUTH_FEATURE_LABEL).map(String::as_str) == Some("true"))
    })
    .await;

    // 1. Upsert app realm `katarineko` -> auto-bootstraps `_auth` Mini-Neon DB (`pg_port = 0`).
    let mut realm = AuthRealmSpec::default_cluster();
    realm.name = RealmName("katarineko".into());
    realm.enforce_ui = false;
    client
        .put("/v1/auth/realms/katarineko", &realm)
        .await
        .unwrap();

    // Wait until `_auth` DB is present and has member nodes assigned so Mini-Neon can serve SQL.
    wait_until(&api_addr, &api_token, Duration::from_secs(5), |st| {
        st.state
            .databases
            .get(&DbName(AUTH_DB_NAME.into()))
            .is_some_and(|db| db.spec.pg_port == 0 && !db.members.is_empty())
    })
    .await;

    // Verify `_auth` is shielded from `/v1/databases/_auth/{url,delete,sql}`.
    assert!(client.get_raw("/v1/databases/_auth/url").await.is_err());
    assert!(client.delete("/v1/databases/_auth").await.is_err());

    // 2. Deploy a route bound to `katarineko` on `app.test`.
    let spec = ServiceSpec {
        name: ServiceName("katarineko-web".into()),
        app: None,
        environment: None,
        store_path: StorePath("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-web".into()),
        bundle_digest: None,
        exec: vec!["bin/web".into()],
        replicas: 1,
        routes: vec![Route {
            host: Domain("app.test".into()),
            path_prefix: "/".into(),
            auth: Some(RouteAuth {
                realm: RealmName("katarineko".into()),
                mode: AuthMode::Required,
                roles: vec![],
            }),
        }],
        healthcheck: None,
        resources: Resources::new(64, 100),
        env: BTreeMap::new(),
        secrets: Vec::new(),
        secret_env: BTreeMap::new(),
        databases: Vec::new(),
        placement: BTreeMap::new(),
        strategy: UpdateStrategy::Rolling,
        internal_port: Some(8080),
        pre_deploy: None,
        capabilities: None,
        internal_ci: false,
    };
    client.post_json("/v1/deploy", &spec).await.unwrap();
    wait_until(&api_addr, &api_token, Duration::from_secs(5), |st| {
        st.state.services.contains_key(&ServiceName("katarineko-web".into()))
    })
    .await;

    // 3. Mint a one-time invite via admin API.
    let inv: CreateAuthInviteResponse = client
        .post(
            "/v1/auth/realms/katarineko/invites",
            &CreateAuthInviteRequest {
                email: "Marce@Example.com".into(),
                roles: vec!["admin".into()],
                ttl_secs: Some(3600),
                host: Some("app.test".into()),
            },
        )
        .await
        .unwrap();
    assert_eq!(inv.email, "marce@example.com");
    assert!(inv.url.starts_with("https://app.test/__alakir_auth/invite?token="));

    // 4. `GET /__alakir_auth/invite?token=...` is strictly read-only (prefetch-safe!).
    let get_inv_1 = send_raw(
        ingress_addr,
        &format!(
            "GET /__alakir_auth/invite?token={} HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
            inv.token
        ),
    )
    .await;
    assert!(get_inv_1.starts_with("HTTP/1.1 303"), "got: {get_inv_1}");
    let tx_cookie = extract_set_cookie(&get_inv_1, COOKIE_TX).expect("expected tx cookie");
    // Second GET with same token STILL succeeds (not consumed by prefetcher!).
    let get_inv_2 = send_raw(
        ingress_addr,
        &format!(
            "GET /__alakir_auth/invite?token={} HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n",
            inv.token
        ),
    )
    .await;
    assert!(get_inv_2.starts_with("HTTP/1.1 303"), "got: {get_inv_2}");

    // 5. Cross-origin POST `/__alakir_auth/invite/accept` MUST be rejected (403).
    let cross_origin = send_raw(
        ingress_addr,
        &format!(
            "POST /__alakir_auth/invite/accept HTTP/1.1\r\n\
             Host: app.test\r\n\
             Origin: http://evil.test\r\n\
             Cookie: {COOKIE_TX}={tx_cookie}\r\n\
             Content-Length: 0\r\n\
             Connection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(cross_origin.starts_with("HTTP/1.1 403"), "got: {cross_origin}");

    // 6. Same-origin POST `/__alakir_auth/invite/accept` consumes invite, creates user, sets cookies!
    let accept_ok = send_raw(
        ingress_addr,
        &format!(
            "POST /__alakir_auth/invite/accept HTTP/1.1\r\n\
             Host: app.test\r\n\
             Origin: http://app.test\r\n\
             Sec-Fetch-Site: same-origin\r\n\
             Cookie: {COOKIE_TX}={tx_cookie}\r\n\
             Content-Length: 0\r\n\
             Connection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(accept_ok.starts_with("HTTP/1.1 200 OK"), "got: {accept_ok}");
    let at1 = extract_set_cookie(&accept_ok, COOKIE_ACCESS_TOKEN).expect("missing access cookie");
    let rt1 = extract_set_cookie(&accept_ok, COOKIE_REFRESH_TOKEN).expect("missing refresh cookie");
    assert!(
        accept_ok.contains("Path=/; Max-Age=") && accept_ok.contains("HttpOnly; SameSite=Lax; Secure"),
        "expected RFC 6265bis __Host- cookie attrs, got: {accept_ok}"
    );

    // 7. Replaying invite accept MUST fail with 410 Gone (single-use DELETE ... RETURNING).
    let accept_replay = send_raw(
        ingress_addr,
        &format!(
            "POST /__alakir_auth/invite/accept HTTP/1.1\r\n\
             Host: app.test\r\n\
             Origin: http://app.test\r\n\
             Cookie: {COOKIE_TX}={tx_cookie}\r\n\
             Content-Length: 0\r\n\
             Connection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(accept_replay.starts_with("HTTP/1.1 410"), "got: {accept_replay}");

    // 8. `GET /__alakir_auth/me` returns verified identity.
    let me = send_raw(
        ingress_addr,
        &format!(
            "GET /__alakir_auth/me HTTP/1.1\r\nHost: app.test\r\nCookie: {COOKIE_ACCESS_TOKEN}={at1}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        me.starts_with("HTTP/1.1 200 OK") && me.contains("marce@example.com"),
        "got: {me}"
    );

    // 9. `POST /__alakir_auth/refresh` rotates refresh token; old token within 10s grace succeeds.
    let ref1 = send_raw(
        ingress_addr,
        &format!(
            "POST /__alakir_auth/refresh HTTP/1.1\r\n\
             Host: app.test\r\n\
             Origin: http://app.test\r\n\
             Cookie: {COOKIE_REFRESH_TOKEN}={rt1}\r\n\
             Content-Length: 0\r\n\
             Connection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(ref1.starts_with("HTTP/1.1 200 OK"), "got: {ref1}");
    let rt2 = extract_set_cookie(&ref1, COOKIE_REFRESH_TOKEN).expect("expected rotated rt2");
    assert_ne!(rt1, rt2);

    let grace = send_raw(
        ingress_addr,
        &format!(
            "POST /__alakir_auth/refresh HTTP/1.1\r\n\
             Host: app.test\r\n\
             Origin: http://app.test\r\n\
             Cookie: {COOKIE_REFRESH_TOKEN}={rt1}\r\n\
             Content-Length: 0\r\n\
             Connection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(grace.starts_with("HTTP/1.1 200 OK"), "expected grace reuse OK, got: {grace}");

    // 10. Admin lists users & disables user -> refresh is immediately rejected!
    let users: Vec<AuthUserView> = client
        .get("/v1/auth/realms/katarineko/users")
        .await
        .unwrap();
    assert_eq!(users.len(), 1);
    let uid = users[0].id.clone();

    let updated: AuthUserView = client
        .patch(
            &format!("/v1/auth/realms/katarineko/users/{uid}"),
            &UpdateAuthUserRequest {
                disabled: Some(true),
                roles: None,
            },
        )
        .await
        .unwrap();
    assert!(updated.disabled);

    let ref_disabled = send_raw(
        ingress_addr,
        &format!(
            "POST /__alakir_auth/refresh HTTP/1.1\r\n\
             Host: app.test\r\n\
             Origin: http://app.test\r\n\
             Cookie: {COOKIE_REFRESH_TOKEN}={rt2}\r\n\
             Content-Length: 0\r\n\
             Connection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(ref_disabled.starts_with("HTTP/1.1 401"), "got: {ref_disabled}");

    // 11. `revoke-all` bumps `revocation_epoch` -> active access token `at1` immediately rejected!
    client
        .post_empty("/v1/auth/realms/katarineko/revoke-all")
        .await
        .unwrap();
    wait_until(&api_addr, &api_token, Duration::from_secs(5), |st| {
        st.state
            .auth_realms
            .get(&RealmName("katarineko".into()))
            .is_some_and(|r| r.revocation_epoch >= 2)
    })
    .await;
    let me_revoked = send_raw(
        ingress_addr,
        &format!(
            "GET /__alakir_auth/me HTTP/1.1\r\nHost: app.test\r\nCookie: {COOKIE_ACCESS_TOKEN}={at1}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(me_revoked.starts_with("HTTP/1.1 401"), "got: {me_revoked}");

    let _ = handle.shutdown().await;
}
