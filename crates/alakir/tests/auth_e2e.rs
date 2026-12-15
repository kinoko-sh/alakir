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

fn build_passkey_reg_payload(
    rp_id: &str,
    origin: &str,
    challenge: &str,
    cred_id_raw: &[u8],
    sign_count: u32,
) -> (ring::signature::EcdsaKeyPair, String) {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ciborium::Value as CborValue;
    use ring::digest::{SHA256, digest};
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let pub_bytes = kp.public_key().as_ref();
    let cose = CborValue::Map(vec![
        (CborValue::Integer(1.into()), CborValue::Integer(2.into())),
        (
            CborValue::Integer(3.into()),
            CborValue::Integer((-7).into()),
        ),
        (
            CborValue::Integer((-1).into()),
            CborValue::Integer(1.into()),
        ),
        (
            CborValue::Integer((-2).into()),
            CborValue::Bytes(pub_bytes[1..33].to_vec()),
        ),
        (
            CborValue::Integer((-3).into()),
            CborValue::Bytes(pub_bytes[33..65].to_vec()),
        ),
    ]);
    let mut cose_buf = Vec::new();
    ciborium::into_writer(&cose, &mut cose_buf).unwrap();
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(digest(&SHA256, rp_id.as_bytes()).as_ref());
    auth_data.push(0x01 | 0x04 | 0x40); // UP | UV | AT
    auth_data.extend_from_slice(&sign_count.to_be_bytes());
    auth_data.extend_from_slice(&[0u8; 16]);
    auth_data.extend_from_slice(&(cred_id_raw.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(cred_id_raw);
    auth_data.extend_from_slice(&cose_buf);
    let mut att_buf = Vec::new();
    ciborium::into_writer(
        &CborValue::Map(vec![
            (
                CborValue::Text("fmt".into()),
                CborValue::Text("none".into()),
            ),
            (
                CborValue::Text("authData".into()),
                CborValue::Bytes(auth_data),
            ),
            (CborValue::Text("attStmt".into()), CborValue::Map(vec![])),
        ]),
        &mut att_buf,
    )
    .unwrap();
    let reg_cdj = serde_json::json!({
        "type": "webauthn.create",
        "challenge": challenge,
        "origin": origin,
        "crossOrigin": false
    })
    .to_string();
    let payload = serde_json::json!({
        "client_data_json": URL_SAFE_NO_PAD.encode(reg_cdj.as_bytes()),
        "attestation_object": URL_SAFE_NO_PAD.encode(&att_buf),
    })
    .to_string();
    (kp, payload)
}

fn build_passkey_assertion_payload(
    kp: &ring::signature::EcdsaKeyPair,
    rp_id: &str,
    origin: &str,
    challenge: &str,
    cred_id_raw: &[u8],
    sign_count: u32,
) -> String {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ring::digest::{SHA256, digest};
    use ring::rand::SystemRandom;

    let cdj = serde_json::json!({
        "type": "webauthn.get",
        "challenge": challenge,
        "origin": origin,
        "crossOrigin": false
    })
    .to_string();
    let mut ad = Vec::new();
    ad.extend_from_slice(digest(&SHA256, rp_id.as_bytes()).as_ref());
    ad.push(0x01 | 0x04); // UP | UV
    ad.extend_from_slice(&sign_count.to_be_bytes());
    let mut msg = ad.clone();
    msg.extend_from_slice(digest(&SHA256, cdj.as_bytes()).as_ref());
    let sig = kp.sign(&SystemRandom::new(), &msg).unwrap();
    serde_json::json!({
        "credential_id": URL_SAFE_NO_PAD.encode(cred_id_raw),
        "client_data_json": URL_SAFE_NO_PAD.encode(cdj.as_bytes()),
        "authenticator_data": URL_SAFE_NO_PAD.encode(&ad),
        "signature": URL_SAFE_NO_PAD.encode(sig.as_ref()),
    })
    .to_string()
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
        st.is_leader && alakir_core::auth::cluster_supports_auth_v1(&st.state)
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
        st.state
            .services
            .contains_key(&ServiceName("katarineko-web".into()))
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
    assert!(
        inv.url
            .starts_with("https://app.test/__alakir_auth/invite?token=")
    );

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

    // 5. Legacy `POST /__alakir_auth/invite/accept` MUST be removed (404, H3).
    let removed_accept = send_raw(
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
    assert!(
        removed_accept.starts_with("HTTP/1.1 404"),
        "expected 404 for removed /invite/accept, got: {removed_accept}"
    );

    // 5b. Cross-origin POST `/__alakir_auth/passkey/register/start` MUST be rejected (403).
    let cross_origin = send_raw(
        ingress_addr,
        &format!(
            "POST /__alakir_auth/passkey/register/start HTTP/1.1\r\n\
             Host: app.test\r\n\
             Origin: http://evil.test\r\n\
             Cookie: {COOKIE_TX}={tx_cookie}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: 2\r\n\
             Connection: close\r\n\r\n{{}}"
        ),
    )
    .await;
    assert!(
        cross_origin.starts_with("HTTP/1.1 403"),
        "got: {cross_origin}"
    );

    // 6. Same-origin Passkey enrollment consumes invite, creates user, sets cookies!
    let reg_start = send_raw(
        ingress_addr,
        &format!(
            "POST /__alakir_auth/passkey/register/start HTTP/1.1\r\n\
             Host: app.test\r\n\
             Origin: http://app.test\r\n\
             Sec-Fetch-Site: same-origin\r\n\
             Cookie: {COOKIE_TX}={tx_cookie}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: 2\r\n\
             Connection: close\r\n\r\n{{}}"
        ),
    )
    .await;
    assert!(reg_start.starts_with("HTTP/1.1 200 OK"), "got: {reg_start}");
    let reg_tx = extract_set_cookie(&reg_start, COOKIE_TX).expect("expected reg tx cookie");
    let reg_opts: serde_json::Value =
        serde_json::from_str(reg_start.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let (_, finish_body) = build_passkey_reg_payload(
        "app.test",
        "http://app.test",
        reg_opts["challenge"].as_str().unwrap(),
        b"marce-pk-1",
        0,
    );
    let accept_ok = send_raw(
        ingress_addr,
        &format!(
            "POST /__alakir_auth/passkey/register/finish HTTP/1.1\r\n\
             Host: app.test\r\n\
             Origin: http://app.test\r\n\
             Sec-Fetch-Site: same-origin\r\n\
             Cookie: {COOKIE_TX}={reg_tx}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{finish_body}",
            finish_body.len()
        ),
    )
    .await;
    assert!(accept_ok.starts_with("HTTP/1.1 200 OK"), "got: {accept_ok}");
    let at1 = extract_set_cookie(&accept_ok, COOKIE_ACCESS_TOKEN).expect("missing access cookie");
    let rt1 = extract_set_cookie(&accept_ok, COOKIE_REFRESH_TOKEN).expect("missing refresh cookie");
    assert!(
        accept_ok.contains("Path=/; Max-Age=")
            && accept_ok.contains("HttpOnly; SameSite=Lax; Secure"),
        "expected RFC 6265bis __Host- cookie attrs, got: {accept_ok}"
    );

    // 7. Replaying registration finish (same tx) MUST fail with 400; starting again with used invite fails!
    let accept_replay = send_raw(
        ingress_addr,
        &format!(
            "POST /__alakir_auth/passkey/register/finish HTTP/1.1\r\n\
             Host: app.test\r\n\
             Origin: http://app.test\r\n\
             Cookie: {COOKIE_TX}={reg_tx}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{finish_body}",
            finish_body.len()
        ),
    )
    .await;
    assert!(
        accept_replay.starts_with("HTTP/1.1 400"),
        "got: {accept_replay}"
    );
    let restart_used_invite = send_raw(
        ingress_addr,
        &format!(
            "POST /__alakir_auth/passkey/register/start HTTP/1.1\r\n\
             Host: app.test\r\n\
             Origin: http://app.test\r\n\
             Cookie: {COOKIE_TX}={tx_cookie}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: 2\r\n\
             Connection: close\r\n\r\n{{}}"
        ),
    )
    .await;
    assert!(
        restart_used_invite.starts_with("HTTP/1.1 403"),
        "got: {restart_used_invite}"
    );

    // 7b. M2: Logout with valid `sid` and WRONG secret MUST NOT revoke the real session!
    let sid_only = rt1.split('.').next().unwrap();
    let bad_logout = send_raw(
        ingress_addr,
        &format!(
            "POST /__alakir_auth/logout HTTP/1.1\r\n\
             Host: app.test\r\n\
             Origin: http://app.test\r\n\
             Cookie: {COOKIE_REFRESH_TOKEN}={sid_only}.wrongsecretwrongsecretwrongsecret\r\n\
             Content-Length: 0\r\n\
             Connection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        bad_logout.starts_with("HTTP/1.1 200 OK"),
        "got: {bad_logout}"
    );

    // 7c. M3: Cross-site subresource GET `/__alakir_auth/refresh` MUST return 403 without rotating!
    let cross_site_ref = send_raw(
        ingress_addr,
        &format!(
            "GET /__alakir_auth/refresh?next=%2F HTTP/1.1\r\n\
             Host: app.test\r\n\
             Sec-Fetch-Site: cross-site\r\n\
             Sec-Fetch-Mode: no-cors\r\n\
             Sec-Fetch-Dest: image\r\n\
             Cookie: {COOKIE_REFRESH_TOKEN}={rt1}\r\n\
             Connection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        cross_site_ref.starts_with("HTTP/1.1 403"),
        "expected 403 on cross-site subresource refresh, got: {cross_site_ref}"
    );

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
    assert!(
        grace.starts_with("HTTP/1.1 200 OK"),
        "expected grace reuse OK, got: {grace}"
    );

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
    assert!(
        ref_disabled.starts_with("HTTP/1.1 401"),
        "got: {ref_disabled}"
    );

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

#[tokio::test]
async fn passkey_invite_registration_login_and_ui_e2e() {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ciborium::Value as CborValue;
    use ring::digest::{SHA256, digest};
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

    let dir = TempDir::new("auth-passkey-e2e");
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

    wait_until(&api_addr, &api_token, Duration::from_secs(5), |st| {
        st.is_leader && alakir_core::auth::cluster_supports_auth_v1(&st.state)
    })
    .await;

    let mut realm = AuthRealmSpec::default_cluster();
    realm.name = RealmName("passkey-app".into());
    realm.enforce_ui = false;
    client
        .put("/v1/auth/realms/passkey-app", &realm)
        .await
        .unwrap();
    wait_until(&api_addr, &api_token, Duration::from_secs(5), |st| {
        st.state
            .databases
            .get(&DbName(AUTH_DB_NAME.into()))
            .is_some_and(|db| !db.members.is_empty())
    })
    .await;

    let spec = ServiceSpec {
        name: ServiceName("pk-web".into()),
        app: None,
        environment: None,
        store_path: StorePath("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-pk".into()),
        bundle_digest: None,
        exec: vec!["bin/web".into()],
        replicas: 1,
        routes: vec![Route {
            host: Domain("pk.test".into()),
            path_prefix: "/".into(),
            auth: Some(RouteAuth {
                realm: RealmName("passkey-app".into()),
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
        st.state
            .services
            .contains_key(&ServiceName("pk-web".into()))
    })
    .await;

    // 1. Login UI & CSP-locked JS asset render cleanly.
    let login_html = send_raw(
        ingress_addr,
        "GET /__alakir_auth/login?next=%2Fdash HTTP/1.1\r\nHost: pk.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        login_html.starts_with("HTTP/1.1 200 OK")
            && login_html.contains("Sign in with Passkey")
            && login_html
                .to_ascii_lowercase()
                .contains("content-security-policy:")
            && login_html.contains("connect-src 'self'"),
        "got: {login_html}"
    );
    let auth_js = send_raw(
        ingress_addr,
        "GET /__alakir_auth/assets/auth.js HTTP/1.1\r\nHost: pk.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        auth_js.starts_with("HTTP/1.1 200 OK") && auth_js.contains("navigator.credentials"),
        "got: {auth_js}"
    );

    // 2. Mint invite -> land on GET /invite -> get sealed invite tx cookie.
    let inv: CreateAuthInviteResponse = client
        .post(
            "/v1/auth/realms/passkey-app/invites",
            &CreateAuthInviteRequest {
                email: "alice@pk.test".into(),
                roles: vec!["admin".into()],
                ttl_secs: Some(3600),
                host: Some("pk.test".into()),
            },
        )
        .await
        .unwrap();
    let inv_get = send_raw(
        ingress_addr,
        &format!(
            "GET /__alakir_auth/invite?token={} HTTP/1.1\r\nHost: pk.test\r\nConnection: close\r\n\r\n",
            inv.token
        ),
    )
    .await;
    let inv_tx = extract_set_cookie(&inv_get, COOKIE_TX).unwrap();

    // 3. Start Passkey registration with invite cookie.
    let reg_start = send_raw(
        ingress_addr,
        &format!(
            "POST /__alakir_auth/passkey/register/start HTTP/1.1\r\n\
             Host: pk.test\r\n\
             Origin: http://pk.test\r\n\
             Cookie: {COOKIE_TX}={inv_tx}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: 2\r\n\
             Connection: close\r\n\r\n{{}}"
        ),
    )
    .await;
    assert!(reg_start.starts_with("HTTP/1.1 200 OK"), "got: {reg_start}");
    let reg_tx = extract_set_cookie(&reg_start, COOKIE_TX).unwrap();
    let reg_body = reg_start.split("\r\n\r\n").nth(1).unwrap();
    let reg_opts: serde_json::Value = serde_json::from_str(reg_body).unwrap();
    let reg_challenge = reg_opts["challenge"].as_str().unwrap().to_string();

    // Build real P-256 attestationObject!
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let kp =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let pub_bytes = kp.public_key().as_ref();
    let cose = CborValue::Map(vec![
        (CborValue::Integer(1.into()), CborValue::Integer(2.into())),
        (
            CborValue::Integer(3.into()),
            CborValue::Integer((-7).into()),
        ),
        (
            CborValue::Integer((-1).into()),
            CborValue::Integer(1.into()),
        ),
        (
            CborValue::Integer((-2).into()),
            CborValue::Bytes(pub_bytes[1..33].to_vec()),
        ),
        (
            CborValue::Integer((-3).into()),
            CborValue::Bytes(pub_bytes[33..65].to_vec()),
        ),
    ]);
    let mut cose_buf = Vec::new();
    ciborium::into_writer(&cose, &mut cose_buf).unwrap();
    let cred_id_raw = b"alice-pk-1";
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(digest(&SHA256, b"pk.test").as_ref());
    auth_data.push(0x01 | 0x04 | 0x40); // UP | UV | AT
    auth_data.extend_from_slice(&1u32.to_be_bytes());
    auth_data.extend_from_slice(&[0u8; 16]);
    auth_data.extend_from_slice(&(cred_id_raw.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(cred_id_raw);
    auth_data.extend_from_slice(&cose_buf);
    let mut att_buf = Vec::new();
    ciborium::into_writer(
        &CborValue::Map(vec![
            (
                CborValue::Text("fmt".into()),
                CborValue::Text("none".into()),
            ),
            (
                CborValue::Text("authData".into()),
                CborValue::Bytes(auth_data),
            ),
            (CborValue::Text("attStmt".into()), CborValue::Map(vec![])),
        ]),
        &mut att_buf,
    )
    .unwrap();
    let reg_cdj = serde_json::json!({
        "type": "webauthn.create",
        "challenge": reg_challenge,
        "origin": "http://pk.test",
        "crossOrigin": false
    })
    .to_string();
    let reg_finish_payload = serde_json::json!({
        "client_data_json": URL_SAFE_NO_PAD.encode(reg_cdj.as_bytes()),
        "attestation_object": URL_SAFE_NO_PAD.encode(&att_buf),
    })
    .to_string();
    let reg_finish = send_raw(
        ingress_addr,
        &format!(
            "POST /__alakir_auth/passkey/register/finish HTTP/1.1\r\n\
             Host: pk.test\r\n\
             Origin: http://pk.test\r\n\
             Cookie: {COOKIE_TX}={reg_tx}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{}",
            reg_finish_payload.len(),
            reg_finish_payload
        ),
    )
    .await;
    assert!(
        reg_finish.starts_with("HTTP/1.1 200 OK"),
        "got: {reg_finish}"
    );
    assert!(extract_set_cookie(&reg_finish, COOKIE_ACCESS_TOKEN).is_some());

    // 4. Fresh Passkey Login (sign_count 1 -> 2 succeeds; rollback 2 -> 1 rejected!).
    let login_start = send_raw(
        ingress_addr,
        "POST /__alakir_auth/passkey/login/start HTTP/1.1\r\n\
         Host: pk.test\r\n\
         Origin: http://pk.test\r\n\
         Content-Type: application/json\r\n\
         Content-Length: 2\r\n\
         Connection: close\r\n\r\n{}",
    )
    .await;
    assert!(
        login_start.starts_with("HTTP/1.1 200 OK"),
        "got: {login_start}"
    );
    let login_tx = extract_set_cookie(&login_start, COOKIE_TX).unwrap();
    let login_opts: serde_json::Value =
        serde_json::from_str(login_start.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let login_chal = login_opts["challenge"].as_str().unwrap();

    let login_cdj = serde_json::json!({
        "type": "webauthn.get",
        "challenge": login_chal,
        "origin": "http://pk.test",
        "crossOrigin": false
    })
    .to_string();
    let mut ad2 = Vec::new();
    ad2.extend_from_slice(digest(&SHA256, b"pk.test").as_ref());
    ad2.push(0x01 | 0x04);
    ad2.extend_from_slice(&2u32.to_be_bytes());
    let mut msg = ad2.clone();
    msg.extend_from_slice(digest(&SHA256, login_cdj.as_bytes()).as_ref());
    let sig = kp.sign(&rng, &msg).unwrap();

    let login_payload = serde_json::json!({
        "credential_id": URL_SAFE_NO_PAD.encode(cred_id_raw),
        "client_data_json": URL_SAFE_NO_PAD.encode(login_cdj.as_bytes()),
        "authenticator_data": URL_SAFE_NO_PAD.encode(&ad2),
        "signature": URL_SAFE_NO_PAD.encode(sig.as_ref()),
    })
    .to_string();
    let login_ok = send_raw(
        ingress_addr,
        &format!(
            "POST /__alakir_auth/passkey/login/finish HTTP/1.1\r\n\
             Host: pk.test\r\n\
             Origin: http://pk.test\r\n\
             Cookie: {COOKIE_TX}={login_tx}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{}",
            login_payload.len(),
            login_payload
        ),
    )
    .await;
    assert!(login_ok.starts_with("HTTP/1.1 200 OK"), "got: {login_ok}");
    let at = extract_set_cookie(&login_ok, COOKIE_ACCESS_TOKEN).unwrap();
    let me = send_raw(
        ingress_addr,
        &format!(
            "GET /__alakir_auth/me HTTP/1.1\r\nHost: pk.test\r\nCookie: {COOKIE_ACCESS_TOKEN}={at}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        me.starts_with("HTTP/1.1 200 OK") && me.contains("alice@pk.test") && me.contains("passkey"),
        "got: {me}"
    );

    // 5. Cloned sign_count rollback (2 -> 2) MUST be rejected with 401!
    let login_start2 = send_raw(
        ingress_addr,
        "POST /__alakir_auth/passkey/login/start HTTP/1.1\r\n\
         Host: pk.test\r\n\
         Origin: http://pk.test\r\n\
         Content-Type: application/json\r\n\
         Content-Length: 2\r\n\
         Connection: close\r\n\r\n{}",
    )
    .await;
    let login_tx2 = extract_set_cookie(&login_start2, COOKIE_TX).unwrap();
    let login_opts2: serde_json::Value =
        serde_json::from_str(login_start2.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let login_cdj2 = serde_json::json!({
        "type": "webauthn.get",
        "challenge": login_opts2["challenge"].as_str().unwrap(),
        "origin": "http://pk.test",
        "crossOrigin": false
    })
    .to_string();
    let mut msg2 = ad2.clone();
    msg2.extend_from_slice(digest(&SHA256, login_cdj2.as_bytes()).as_ref());
    let sig2 = kp.sign(&rng, &msg2).unwrap();
    let cloned_payload = serde_json::json!({
        "credential_id": URL_SAFE_NO_PAD.encode(cred_id_raw),
        "client_data_json": URL_SAFE_NO_PAD.encode(login_cdj2.as_bytes()),
        "authenticator_data": URL_SAFE_NO_PAD.encode(&ad2),
        "signature": URL_SAFE_NO_PAD.encode(sig2.as_ref()),
    })
    .to_string();
    let login_cloned = send_raw(
        ingress_addr,
        &format!(
            "POST /__alakir_auth/passkey/login/finish HTTP/1.1\r\n\
             Host: pk.test\r\n\
             Origin: http://pk.test\r\n\
             Cookie: {COOKIE_TX}={login_tx2}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{}",
            cloned_payload.len(),
            cloned_payload
        ),
    )
    .await;
    assert!(
        login_cloned.starts_with("HTTP/1.1 401"),
        "got: {login_cloned}"
    );

    let _ = handle.shutdown().await;
}

#[tokio::test]
async fn oidc_pkce_jwks_flow_and_no_email_autolink_ato_e2e() {
    use alakir::auth::oidc::{Jwk, JwkSet, OidcClient};
    use alakir::auth::{AuthGateway, AuthStore};
    use alakir::crypto::SecretKey;
    use alakir::ingress::proxy::spawn_ingress_with_auth;
    use alakir::ingress::router::IngressSnapshot;
    use alakir::ingress::tls::ClusterCertResolver;
    use alakir::neon_compute::{NeonCompute, NeonComputeBackend};
    use alakir::runtime::BoxFuture;
    use alakir_core::auth::{OidcProviderSpec, SignupPolicy};
    use alakir_core::safekeeper::{CommittedWalEntry, Lsn, PageId, WalEntry};
    use alakir_core::state::{ClusterState, Command};
    use alakir_core::types::{
        AllocId, AllocObserved, BranchName, NodeId, NodeRole, SecretEntry, SecretName,
    };
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
    use std::collections::HashMap;
    use tokio::net::TcpListener;
    use tokio::sync::{Mutex, watch};

    // Tiny in-memory Mini-Neon backend for testing AuthGateway + OIDC in isolation.
    struct MemNeonBackend {
        lsn: Mutex<u64>,
        pages: Mutex<HashMap<PageId, Vec<u8>>>,
    }
    impl NeonComputeBackend for MemNeonBackend {
        fn ensure_awake<'a>(
            &'a self,
            _db: &'a DbName,
            _branch: &'a BranchName,
        ) -> BoxFuture<'a, std::io::Result<()>> {
            Box::pin(async { Ok(()) })
        }
        fn fence_token<'a>(
            &'a self,
            _db: &'a DbName,
            _branch: &'a BranchName,
        ) -> BoxFuture<'a, std::io::Result<u64>> {
            Box::pin(async { Ok(1) })
        }
        fn committed_lsn<'a>(
            &'a self,
            _db: &'a DbName,
            _branch: &'a BranchName,
        ) -> BoxFuture<'a, std::io::Result<Lsn>> {
            Box::pin(async { Ok(*self.lsn.lock().await) })
        }
        fn get_page<'a>(
            &'a self,
            _db: &'a DbName,
            _branch: &'a BranchName,
            page_id: PageId,
            _lsn: Option<Lsn>,
        ) -> BoxFuture<'a, std::io::Result<(Lsn, Vec<u8>)>> {
            Box::pin(async move {
                let lsn = *self.lsn.lock().await;
                let pages = self.pages.lock().await;
                Ok((
                    lsn,
                    pages
                        .get(&page_id)
                        .cloned()
                        .unwrap_or_else(|| vec![0u8; alakir_core::safekeeper::PAGE_SIZE]),
                ))
            })
        }
        fn append_wal<'a>(
            &'a self,
            _db: &'a DbName,
            _branch: &'a BranchName,
            entry: WalEntry,
        ) -> BoxFuture<'a, Result<CommittedWalEntry, String>> {
            Box::pin(async move {
                let mut lsn = self.lsn.lock().await;
                *lsn += 1;
                let mut pages = self.pages.lock().await;
                for rec in &entry.records {
                    if let alakir_core::safekeeper::WalRecord::PageImage { page_id, data } = rec {
                        pages.insert(*page_id, data.clone());
                    }
                }
                Ok(CommittedWalEntry {
                    lsn: *lsn,
                    fence_token: entry.fence_token,
                    tx_id: entry.tx_id,
                    records: entry.records,
                })
            })
        }
    }

    // Spawn mock OIDC IdP (ES256 JWKS + discovery + PKCE-verifying /token).
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let kp = Arc::new(
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap(),
    );
    let pub_bytes = kp.public_key().as_ref().to_vec();
    let idp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idp_port = idp_listener.local_addr().unwrap().port();
    let issuer = format!("http://127.0.0.1:{idp_port}");
    let next_sub = Arc::new(Mutex::new((
        "oidc-sub-1".to_string(),
        "bob@corp.test".to_string(),
        String::new(), // nonce populated from /authorize query
    )));
    let idp_state = next_sub.clone();
    let idp_issuer = issuer.clone();
    let idp_kp = kp.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = idp_listener.accept().await else {
                break;
            };
            let st = idp_state.clone();
            let iss = idp_issuer.clone();
            let kp = idp_kp.clone();
            let pb = pub_bytes.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let first = req.lines().next().unwrap_or("");
                let path = first.split_whitespace().nth(1).unwrap_or("/");
                let body = if path == "/.well-known/openid-configuration" {
                    serde_json::json!({
                        "issuer": iss,
                        "authorization_endpoint": format!("{iss}/authorize"),
                        "token_endpoint": format!("{iss}/token"),
                        "jwks_uri": format!("{iss}/jwks"),
                    })
                    .to_string()
                } else if path == "/jwks" {
                    serde_json::to_string(&JwkSet {
                        keys: vec![Jwk {
                            kty: "EC".into(),
                            kid: Some("mock-k1".into()),
                            key_use: Some("sig".into()),
                            alg: Some("ES256".into()),
                            crv: Some("P-256".into()),
                            x: Some(URL_SAFE_NO_PAD.encode(&pb[1..33])),
                            y: Some(URL_SAFE_NO_PAD.encode(&pb[33..65])),
                            n: None,
                            e: None,
                        }],
                    })
                    .unwrap()
                } else if path == "/token" {
                    let (sub, email, nonce) = st.lock().await.clone();
                    let now = alakir::auth::now_secs();
                    let h = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","kid":"mock-k1"}"#);
                    let p = URL_SAFE_NO_PAD.encode(
                        serde_json::to_vec(&serde_json::json!({
                            "iss": iss,
                            "sub": sub,
                            "aud": "test-client",
                            "exp": now + 600,
                            "iat": now,
                            "nonce": nonce,
                            "email": email,
                            "email_verified": true,
                        }))
                        .unwrap(),
                    );
                    let inp = format!("{h}.{p}");
                    let rng = SystemRandom::new();
                    let sig = kp.sign(&rng, inp.as_bytes()).unwrap();
                    let jwt = format!("{inp}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()));
                    serde_json::json!({ "id_token": jwt }).to_string()
                } else {
                    "{}".to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let sk = Arc::new(SecretKey::generate().unwrap());
    let mut realm = AuthRealmSpec::default_cluster();
    realm.name = RealmName("oidc-app".into());
    realm.enforce_ui = false;
    realm.signup = SignupPolicy::Domains {
        domains: vec!["corp.test".into()],
    };
    let sec_name = SecretName("auth/oidc-app/mock".into());
    realm.oidc.push(OidcProviderSpec {
        id: "mock".into(),
        issuer: issuer.clone(),
        client_id: "test-client".into(),
        client_secret: sec_name.clone(),
        display_name: Some("Mock IdP".into()),
    });

    let mut labels = BTreeMap::new();
    labels.insert(AUTH_FEATURE_LABEL.into(), "true".into());
    let mut state = ClusterState::new();
    state = state.apply(&Command::AddNode {
        id: NodeId(1),
        role: NodeRole::Voter,
        wg_pubkey: "k1".into(),
        control_addr: "127.0.0.1:7401".into(),
        labels,
        capacity: Resources::new(1024, 1000),
    });
    state.auth_realms.insert(realm.name.clone(), realm.clone());
    // H6: production `/v1/secrets` encrypts with `secret:<name>` AAD!
    state.secrets.insert(
        sec_name.clone(),
        SecretEntry {
            ciphertext: sk
                .encrypt(format!("secret:{}", sec_name.0).as_bytes(), b"super-secret")
                .unwrap(),
            version: 1,
        },
    );
    let svc = ServiceSpec {
        name: ServiceName("oidc-web".into()),
        app: None,
        environment: None,
        store_path: StorePath("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-oidc".into()),
        bundle_digest: None,
        exec: vec!["bin/web".into()],
        replicas: 1,
        routes: vec![Route {
            host: Domain("oidc.test".into()),
            path_prefix: "/".into(),
            auth: Some(RouteAuth {
                realm: RealmName("oidc-app".into()),
                mode: AuthMode::Required,
                roles: vec![],
            }),
        }],
        healthcheck: None,
        resources: Resources::new(64, 100),
        env: BTreeMap::new(),
        secrets: vec![],
        secret_env: BTreeMap::new(),
        databases: vec![],
        placement: BTreeMap::new(),
        strategy: UpdateStrategy::Rolling,
        internal_port: Some(8080),
        pre_deploy: None,
        capabilities: None,
        internal_ci: false,
    };
    state = state.apply(&Command::DeployService { spec: svc.clone() });
    state = state.apply(&Command::CreateAlloc {
        id: AllocId(1),
        service: ServiceName("oidc-web".into()),
        generation: 1,
        node_id: NodeId(1),
        port: 9999,
        spec: svc,
    });
    state = state.apply(&Command::ReportAlloc {
        id: AllocId(1),
        observed: AllocObserved::Healthy,
    });

    let compute = Arc::new(NeonCompute::new(Arc::new(MemNeonBackend {
        lsn: Mutex::new(0),
        pages: Mutex::new(HashMap::new()),
    })));
    let store = Arc::new(AuthStore::new(compute));
    let (_snap_tx, snap_rx) = watch::channel(Arc::new(IngressSnapshot::from_state(&state)));
    let gw = Arc::new(AuthGateway::with_oidc_client(
        store.clone(),
        sk.clone(),
        snap_rx.clone(),
        Arc::new(OidcClient::new_insecure_for_local_tests()),
    ));
    let (sd_tx, sd_rx) = watch::channel(false);
    let addrs = spawn_ingress_with_auth(
        &IngressConfig {
            http_addr: Some("127.0.0.1:0".into()),
            https_addr: None,
            backend_host_override: Some("127.0.0.1".into()),
            redirect_https: false,
            cert_issuer: None,
            temporal_addr: None,
        },
        snap_rx,
        Arc::new(ClusterCertResolver::new()),
        None,
        Some(sk.clone()),
        Some(gw),
        None,
        sd_rx,
    )
    .await
    .unwrap();
    let addr = addrs.http_addr.unwrap();

    // 1. Start OIDC flow -> 302 to IdP with state, nonce, PKCE S256, and sealed tx cookie.
    let start = send_raw(
        addr,
        "GET /__alakir_auth/oidc/mock/start?next=%2Fapp HTTP/1.1\r\nHost: oidc.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(start.starts_with("HTTP/1.1 302"), "got: {start}");
    let tx_cookie = extract_set_cookie(&start, COOKIE_TX).unwrap();
    let loc = start
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("location:"))
        .unwrap();
    let loc_query = loc.split_once('?').unwrap().1.trim();
    let qmap = alakir::do_backend::parse_query_string(loc_query);
    let oidc_state = qmap["state"].clone();
    let oidc_nonce = qmap["nonce"].clone();
    assert_eq!(qmap["code_challenge_method"], "S256");

    // 2. Callback with matching state + nonce -> creates user (domain corp.test allowed!) & sets cookies!
    next_sub.lock().await.2 = oidc_nonce.clone();
    let cb_ok = send_raw(
        addr,
        &format!(
            "GET /__alakir_auth/oidc/mock/callback?code=authcode1&state={oidc_state} HTTP/1.1\r\n\
             Host: oidc.test\r\n\
             Cookie: {COOKIE_TX}={tx_cookie}\r\n\
             Connection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        cb_ok.starts_with("HTTP/1.1 302")
            && cb_ok.contains("location: /app")
            && extract_set_cookie(&cb_ok, COOKIE_ACCESS_TOKEN).is_some(),
        "got: {cb_ok}"
    );

    // 3. Account Takeover test: a DIFFERENT `(provider, sub)` claiming the SAME email `bob@corp.test`
    //    MUST NOT auto-link -> rejected with 409 Conflict!
    let start2 = send_raw(
        addr,
        "GET /__alakir_auth/oidc/mock/start HTTP/1.1\r\nHost: oidc.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    let tx2 = extract_set_cookie(&start2, COOKIE_TX).unwrap();
    let loc2 = start2
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("location:"))
        .unwrap();
    let q2 = alakir::do_backend::parse_query_string(loc2.split_once('?').unwrap().1.trim());
    *next_sub.lock().await = (
        "attacker-different-sub".into(),
        "bob@corp.test".into(),
        q2["nonce"].clone(),
    );
    let cb_ato = send_raw(
        addr,
        &format!(
            "GET /__alakir_auth/oidc/mock/callback?code=authcode2&state={} HTTP/1.1\r\n\
             Host: oidc.test\r\n\
             Cookie: {COOKIE_TX}={tx2}\r\n\
             Connection: close\r\n\r\n",
            q2["state"]
        ),
    )
    .await;
    assert!(
        cb_ato.starts_with("HTTP/1.1 409"),
        "expected 409 ATO block, got: {cb_ato}"
    );

    let _ = sd_tx.send(true);
}

#[tokio::test]
async fn app_deploy_auth_realms_and_cluster_ui_cookie_csrf_e2e() {
    use alakir::api::{AppDeployRequest, AppDeployResponse, KvCasRequest};
    use alakir::ingress::tls::SelfSignedIssuer;
    use alakir_core::auth::{OidcProviderSpec, SignupPolicy};
    use alakir_core::types::SecretName;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, RootCertStore};

    let dir = TempDir::new("auth-slice5-e2e");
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
        https_addr: Some("127.0.0.1:0".into()),
        redirect_https: false,
        backend_host_override: Some("127.0.0.1".into()),
        cert_issuer: Some(Arc::new(SelfSignedIssuer)),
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
    let https_addr = handle.ingress_https_addr.unwrap();
    let client = ApiClient::new(&api_addr).with_token(Some(api_token.clone()));

    wait_until(&api_addr, &api_token, Duration::from_secs(5), |st| {
        st.is_leader && alakir_core::auth::cluster_supports_auth_v1(&st.state)
    })
    .await;

    // 1. App deploy attempting to hijack `_cluster` MUST fail (400).
    let hijack = AppDeployRequest {
        app: Some("evil".into()),
        auth_realms: vec![AuthRealmSpec::default_cluster()],
        ..Default::default()
    };
    assert!(
        client
            .post::<_, AppDeployResponse>("/v1/apps/deploy", &hijack)
            .await
            .is_err()
    );

    // 2. App deploy attempting OIDC secret oracle (`db/prod/password`) MUST fail (400).
    let mut bad_realm = AuthRealmSpec::default_cluster();
    bad_realm.name = RealmName("my-app".into());
    bad_realm.enforce_ui = false;
    bad_realm.oidc.push(OidcProviderSpec {
        id: "evil".into(),
        issuer: "https://evil.example.com".into(),
        client_id: "c1".into(),
        client_secret: SecretName("db/prod/password".into()),
        display_name: None,
    });
    let oracle = AppDeployRequest {
        app: Some("my-app".into()),
        auth_realms: vec![bad_realm],
        ..Default::default()
    };
    assert!(
        client
            .post::<_, AppDeployResponse>("/v1/apps/deploy", &oracle)
            .await
            .is_err()
    );

    // 3. Valid declarative app deploy with `auth_realms` + `route.auth` succeeds!
    let mut good_realm = AuthRealmSpec::default_cluster();
    good_realm.name = RealmName("good-app".into());
    good_realm.enforce_ui = false;
    good_realm.signup = SignupPolicy::Open;
    let good_bundle = AppDeployRequest {
        app: Some("good-app".into()),
        auth_realms: vec![good_realm],
        services: vec![ServiceSpec {
            name: ServiceName("good-web".into()),
            app: Some("good-app".into()),
            environment: None,
            store_path: StorePath("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-good".into()),
            bundle_digest: None,
            exec: vec!["bin/web".into()],
            replicas: 1,
            routes: vec![Route {
                host: Domain("good.test".into()),
                path_prefix: "/".into(),
                auth: Some(RouteAuth {
                    realm: RealmName("good-app".into()),
                    mode: AuthMode::Required,
                    roles: vec![],
                }),
            }],
            healthcheck: None,
            resources: Resources::new(64, 100),
            env: BTreeMap::new(),
            secrets: vec![],
            secret_env: BTreeMap::new(),
            databases: vec![],
            placement: BTreeMap::new(),
            strategy: UpdateStrategy::Rolling,
            internal_port: Some(8080),
            pre_deploy: None,
            capabilities: None,
            internal_ci: false,
        }],
        ..Default::default()
    };
    let deployed: AppDeployResponse = client.post("/v1/apps/deploy", &good_bundle).await.unwrap();
    assert!(deployed.ok && deployed.auth_realms == 1 && deployed.services == 1);

    // 4. Configure `system/control_host` + `_cluster` with `enforce_ui = true`.
    client
        .put(
            "/v1/kv/system/control_host",
            &KvCasRequest {
                expected_version: None,
                value: b"panel.test".to_vec(),
            },
        )
        .await
        .unwrap();
    let mut cluster_realm = AuthRealmSpec::default_cluster();
    cluster_realm.enforce_ui = true;
    client
        .put("/v1/auth/realms/_cluster", &cluster_realm)
        .await
        .unwrap();
    wait_until(&api_addr, &api_token, Duration::from_secs(5), |st| {
        st.state
            .auth_realms
            .get(&RealmName::cluster())
            .is_some_and(|r| r.enforce_ui)
            && st
                .state
                .databases
                .get(&DbName(AUTH_DB_NAME.into()))
                .is_some_and(|db| !db.members.is_empty())
    })
    .await;

    // Wait for SelfSignedIssuer to issue cert for `panel.test` so HTTPS works.
    let panel_cert_pem = wait_until(&api_addr, &api_token, Duration::from_secs(5), |st| {
        st.state.certs.contains_key(&Domain("panel.test".into()))
    })
    .await
    .state
    .certs[&Domain("panel.test".into())]
        .cert_pem
        .clone();

    let mut roots = RootCertStore::empty();
    let mut rdr = std::io::BufReader::new(panel_cert_pem.as_slice());
    for c in rustls_pemfile::certs(&mut rdr).flatten() {
        roots.add(c).unwrap();
    }
    let tls_cfg = Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    async fn send_tls(
        addr: SocketAddr,
        tls_cfg: &Arc<ClientConfig>,
        host: &str,
        raw: &str,
    ) -> String {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let sni = ServerName::try_from(host.to_string()).unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(tls_cfg.clone())
            .connect(sni, tcp)
            .await
            .unwrap();
        tls.write_all(raw.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        tls.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).to_string()
    }

    // 5. HTTP on control_host still redirects 308 -> HTTPS.
    let r_http = send_raw(
        ingress_addr,
        "GET /ui HTTP/1.1\r\nHost: panel.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        r_http.starts_with("HTTP/1.1 308") && r_http.contains("https://panel.test/ui"),
        "expected HTTP->HTTPS redirect on control_host, got: {r_http}"
    );

    // 6. Unauthenticated HTTPS GET `/` and `/ui` -> 302 login; `/v1/state` -> 401!
    let r_root_unauth = send_tls(
        https_addr,
        &tls_cfg,
        "panel.test",
        "GET / HTTP/1.1\r\nHost: panel.test\r\nAccept: text/html\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        r_root_unauth.starts_with("HTTP/1.1 302") && r_root_unauth.contains("/__alakir_auth/login"),
        "expected 302 login on /, got: {r_root_unauth}"
    );
    let r_api_unauth = send_tls(
        https_addr,
        &tls_cfg,
        "panel.test",
        "GET /v1/state HTTP/1.1\r\nHost: panel.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        r_api_unauth.starts_with("HTTP/1.1 401"),
        "got: {r_api_unauth}"
    );

    // 7. Bootstrap `_cluster` admin via one-time invite + Passkey -> get `_cluster` session cookie!
    let inv: CreateAuthInviteResponse = client
        .post(
            "/v1/auth/realms/_cluster/invites",
            &CreateAuthInviteRequest {
                email: "ops@panel.test".into(),
                roles: vec!["admin".into()],
                ttl_secs: Some(3600),
                host: Some("panel.test".into()),
            },
        )
        .await
        .unwrap();
    let inv_get = send_tls(
        https_addr,
        &tls_cfg,
        "panel.test",
        &format!(
            "GET /__alakir_auth/invite?token={} HTTP/1.1\r\nHost: panel.test\r\nConnection: close\r\n\r\n",
            inv.token
        ),
    )
    .await;
    let tx_cookie = extract_set_cookie(&inv_get, COOKIE_TX).unwrap();
    let reg_start = send_tls(
        https_addr,
        &tls_cfg,
        "panel.test",
        &format!(
            "POST /__alakir_auth/passkey/register/start HTTP/1.1\r\n\
             Host: panel.test\r\n\
             Origin: https://panel.test\r\n\
             Sec-Fetch-Site: same-origin\r\n\
             Cookie: {COOKIE_TX}={tx_cookie}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: 2\r\n\
             Connection: close\r\n\r\n{{}}"
        ),
    )
    .await;
    assert!(reg_start.starts_with("HTTP/1.1 200 OK"), "got: {reg_start}");
    let reg_tx = extract_set_cookie(&reg_start, COOKIE_TX).unwrap();
    let reg_opts: serde_json::Value =
        serde_json::from_str(reg_start.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let (_, finish_body) = build_passkey_reg_payload(
        "panel.test",
        "https://panel.test",
        reg_opts["challenge"].as_str().unwrap(),
        b"ops-pk-1",
        0,
    );
    let inv_accept = send_tls(
        https_addr,
        &tls_cfg,
        "panel.test",
        &format!(
            "POST /__alakir_auth/passkey/register/finish HTTP/1.1\r\n\
             Host: panel.test\r\n\
             Origin: https://panel.test\r\n\
             Sec-Fetch-Site: same-origin\r\n\
             Cookie: {COOKIE_TX}={reg_tx}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{finish_body}",
            finish_body.len()
        ),
    )
    .await;
    assert!(
        inv_accept.starts_with("HTTP/1.1 200 OK"),
        "got: {inv_accept}"
    );
    let cluster_at = extract_set_cookie(&inv_accept, COOKIE_ACCESS_TOKEN).unwrap();

    // 7b. H1: Non-admin `_cluster` user MUST get 403 on BOTH `/ui` AND `/v1/state`!
    let viewer_inv: CreateAuthInviteResponse = client
        .post(
            "/v1/auth/realms/_cluster/invites",
            &CreateAuthInviteRequest {
                email: "viewer@panel.test".into(),
                roles: vec!["viewer".into()],
                ttl_secs: Some(3600),
                host: Some("panel.test".into()),
            },
        )
        .await
        .unwrap();
    let v_get = send_tls(
        https_addr,
        &tls_cfg,
        "panel.test",
        &format!(
            "GET /__alakir_auth/invite?token={} HTTP/1.1\r\nHost: panel.test\r\nConnection: close\r\n\r\n",
            viewer_inv.token
        ),
    )
    .await;
    let v_tx = extract_set_cookie(&v_get, COOKIE_TX).unwrap();
    let v_start = send_tls(
        https_addr,
        &tls_cfg,
        "panel.test",
        &format!(
            "POST /__alakir_auth/passkey/register/start HTTP/1.1\r\n\
             Host: panel.test\r\n\
             Origin: https://panel.test\r\n\
             Cookie: {COOKIE_TX}={v_tx}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: 2\r\n\
             Connection: close\r\n\r\n{{}}"
        ),
    )
    .await;
    let v_reg_tx = extract_set_cookie(&v_start, COOKIE_TX).unwrap();
    let v_opts: serde_json::Value =
        serde_json::from_str(v_start.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let (_, v_finish_body) = build_passkey_reg_payload(
        "panel.test",
        "https://panel.test",
        v_opts["challenge"].as_str().unwrap(),
        b"viewer-pk-1",
        0,
    );
    let v_finish = send_tls(
        https_addr,
        &tls_cfg,
        "panel.test",
        &format!(
            "POST /__alakir_auth/passkey/register/finish HTTP/1.1\r\n\
             Host: panel.test\r\n\
             Origin: https://panel.test\r\n\
             Cookie: {COOKIE_TX}={v_reg_tx}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{v_finish_body}",
            v_finish_body.len()
        ),
    )
    .await;
    assert!(v_finish.starts_with("HTTP/1.1 200 OK"), "got: {v_finish}");
    let viewer_at = extract_set_cookie(&v_finish, COOKIE_ACCESS_TOKEN).unwrap();
    let v_ui = send_tls(
        https_addr,
        &tls_cfg,
        "panel.test",
        &format!(
            "GET /ui HTTP/1.1\r\nHost: panel.test\r\nAccept: text/html\r\nCookie: {COOKIE_ACCESS_TOKEN}={viewer_at}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        v_ui.starts_with("HTTP/1.1 403"),
        "non-admin _cluster user must be 403 on /ui, got: {v_ui}"
    );
    let v_api = send_tls(
        https_addr,
        &tls_cfg,
        "panel.test",
        &format!(
            "GET /v1/state HTTP/1.1\r\nHost: panel.test\r\nCookie: {COOKIE_ACCESS_TOKEN}={viewer_at}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        v_api.starts_with("HTTP/1.1 403"),
        "non-admin _cluster user must be 403 on /v1/state, got: {v_api}"
    );

    // 8. Authenticated HTTPS GET `/ui` and `/v1/state` succeed WITHOUT static Bearer token!
    let r_ui_ok = send_tls(
        https_addr,
        &tls_cfg,
        "panel.test",
        &format!(
            "GET /ui HTTP/1.1\r\nHost: panel.test\r\nAccept: text/html\r\nCookie: {COOKIE_ACCESS_TOKEN}={cluster_at}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(r_ui_ok.starts_with("HTTP/1.1 200 OK"), "got: {r_ui_ok}");
    let r_state_ok = send_tls(
        https_addr,
        &tls_cfg,
        "panel.test",
        &format!(
            "GET /v1/state HTTP/1.1\r\nHost: panel.test\r\nCookie: {COOKIE_ACCESS_TOKEN}={cluster_at}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        r_state_ok.starts_with("HTTP/1.1 200 OK"),
        "got: {r_state_ok}"
    );

    // 9. CSRF-to-RCE defense (H5): text/plain PUT to `/v1/kv/...` with cookie MUST be rejected (401);
    //    same-origin + `X-Alakir-Csrf: 1` + `application/json` succeeds (200)!
    let kv_body = r#"{"value":[1,2,3]}"#;
    let r_csrf_block = send_tls(
        https_addr,
        &tls_cfg,
        "panel.test",
        &format!(
            "PUT /v1/kv/test/csrf HTTP/1.1\r\n\
             Host: panel.test\r\n\
             Origin: https://panel.test\r\n\
             Content-Type: text/plain\r\n\
             Cookie: {COOKIE_ACCESS_TOKEN}={cluster_at}\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{}",
            kv_body.len(),
            kv_body
        ),
    )
    .await;
    assert!(
        r_csrf_block.starts_with("HTTP/1.1 401"),
        "expected CSRF 401, got: {r_csrf_block}"
    );

    let r_csrf_ok = send_tls(
        https_addr,
        &tls_cfg,
        "panel.test",
        &format!(
            "PUT /v1/kv/test/csrf HTTP/1.1\r\n\
             Host: panel.test\r\n\
             Origin: https://panel.test\r\n\
             Sec-Fetch-Site: same-origin\r\n\
             X-Alakir-Csrf: 1\r\n\
             Content-Type: application/json\r\n\
             Cookie: {COOKIE_ACCESS_TOKEN}={cluster_at}\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{}",
            kv_body.len(),
            kv_body
        ),
    )
    .await;
    assert!(r_csrf_ok.starts_with("HTTP/1.1 200 OK"), "got: {r_csrf_ok}");

    // 10. C1: Authenticated `_cluster` admin over Edge Ingress MUST NEVER pass
    //     `is_trusted_internal_req` (internal-only `/v1/ci/internal/cache-check` MUST return 403)!
    let ci_internal = send_tls(
        https_addr,
        &tls_cfg,
        "panel.test",
        &format!(
            "POST /v1/ci/internal/cache-check HTTP/1.1\r\n\
             Host: panel.test\r\n\
             Origin: https://panel.test\r\n\
             Sec-Fetch-Site: same-origin\r\n\
             X-Alakir-Csrf: 1\r\n\
             Content-Type: application/json\r\n\
             Cookie: {COOKIE_ACCESS_TOKEN}={cluster_at}\r\n\
             Content-Length: 2\r\n\
             Connection: close\r\n\r\n{{}}"
        ),
    )
    .await;
    assert!(
        ci_internal.starts_with("HTTP/1.1 403"),
        "C1 regression: Edge Ingress request bypassed is_trusted_internal_req! got: {ci_internal}"
    );

    // 11. L2: `_cluster` admin cookie works on `/v1/telemetry/logs` and `/v1/streams`!
    let tel_ok = send_tls(
        https_addr,
        &tls_cfg,
        "panel.test",
        &format!(
            "GET /v1/telemetry/logs HTTP/1.1\r\nHost: panel.test\r\nCookie: {COOKIE_ACCESS_TOKEN}={cluster_at}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        tel_ok.starts_with("HTTP/1.1 200 OK"),
        "expected 200 on /v1/telemetry/logs with _cluster cookie, got: {tel_ok}"
    );
    let streams_ok = send_tls(
        https_addr,
        &tls_cfg,
        "panel.test",
        &format!(
            "GET /v1/streams HTTP/1.1\r\nHost: panel.test\r\nCookie: {COOKIE_ACCESS_TOKEN}={cluster_at}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        streams_ok.starts_with("HTTP/1.1 200 OK"),
        "expected 200 on /v1/streams with _cluster cookie, got: {streams_ok}"
    );

    let _ = handle.shutdown().await;
}

#[tokio::test]
async fn three_node_auth_db_ha_and_cross_node_forwarding_e2e() {
    use alakir::api::SqlQueryRequest;
    use alakir::cli::{JoinOpts, join_cluster};
    use alakir_core::types::NodeRole;
    use common::free_local_addr;

    let d1 = TempDir::new("auth-3n-v1");
    let cfg1 = NodeConfig::init_cluster(
        &d1.0,
        "127.0.0.1:0".into(),
        free_local_addr(),
        None,
        BTreeMap::new(),
    )
    .unwrap();
    let join_token = cfg1.join_token.clone().unwrap();
    let api_token = cfg1.api_token.clone().unwrap();

    let mk_ingress = || IngressConfig {
        http_addr: Some("127.0.0.1:0".into()),
        https_addr: None,
        redirect_https: false,
        backend_host_override: Some("127.0.0.1".into()),
        cert_issuer: None,
        temporal_addr: None,
    };

    let h1 = spawn_daemon_with_ingress(
        &d1.0,
        Arc::new(MockRuntime::new()),
        Arc::new(MockWgRuntime::new()),
        engine_cfg(),
        mk_ingress(),
    )
    .await
    .unwrap();
    let api1 = h1.api_addr.to_string();
    wait_until(&api1, &api_token, Duration::from_secs(5), |st| {
        st.is_leader && st.state.nodes.len() == 1
    })
    .await;

    let d2 = TempDir::new("auth-3n-v2");
    join_cluster(JoinOpts {
        leader_api: api1.clone(),
        token: join_token.clone(),
        role: NodeRole::Voter,
        data_dir: d2.0.clone(),
        api_addr: "127.0.0.1:0".into(),
        peer_addr: free_local_addr(),
        binary_cache: None,
        labels: BTreeMap::new(),
    })
    .await
    .unwrap();
    let h2 = spawn_daemon_with_ingress(
        &d2.0,
        Arc::new(MockRuntime::new()),
        Arc::new(MockWgRuntime::new()),
        engine_cfg(),
        mk_ingress(),
    )
    .await
    .unwrap();
    let api2 = h2.api_addr.to_string();
    wait_until(&api2, &api_token, Duration::from_secs(6), |st| {
        st.state.nodes.len() == 2
    })
    .await;

    let d3 = TempDir::new("auth-3n-v3");
    let peer3 = free_local_addr();
    let mut joined3 = false;
    for _ in 0..20 {
        match join_cluster(JoinOpts {
            leader_api: api1.clone(),
            token: join_token.clone(),
            role: NodeRole::Voter,
            data_dir: d3.0.clone(),
            api_addr: "127.0.0.1:0".into(),
            peer_addr: peer3.clone(),
            binary_cache: None,
            labels: BTreeMap::new(),
        })
        .await
        {
            Ok(_) => {
                joined3 = true;
                break;
            }
            Err(e) if e.to_string().contains("503") => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Err(e) => panic!("join node 3 failed: {e}"),
        }
    }
    assert!(joined3, "node 3 failed to join within retries");
    let h3 = spawn_daemon_with_ingress(
        &d3.0,
        Arc::new(MockRuntime::new()),
        Arc::new(MockWgRuntime::new()),
        engine_cfg(),
        mk_ingress(),
    )
    .await
    .unwrap();

    let api3 = h3.api_addr.to_string();
    let c1 = ApiClient::new(&api1).with_token(Some(api_token.clone()));
    let c2 = ApiClient::new(&api2).with_token(Some(api_token.clone()));
    let c3 = ApiClient::new(&api3).with_token(Some(api_token.clone()));

    // Wait until all 3 voters are Ready and advertise `_feature_auth_v1`.
    wait_until(&api1, &api_token, Duration::from_secs(10), |st| {
        st.state.nodes.len() == 3
            && st
                .state
                .nodes
                .values()
                .all(|n| n.labels.get(AUTH_FEATURE_LABEL).map(String::as_str) == Some("true"))
    })
    .await;

    // Upsert realm `ha-app` -> `_auth` MUST bootstrap with 3 replicas across all 3 nodes!
    let mut realm = AuthRealmSpec::default_cluster();
    realm.name = RealmName("ha-app".into());
    realm.enforce_ui = false;
    c2.put("/v1/auth/realms/ha-app", &realm).await.unwrap();

    wait_until(&api1, &api_token, Duration::from_secs(10), |st| {
        st.state
            .databases
            .get(&DbName(AUTH_DB_NAME.into()))
            .is_some_and(|db| {
                db.spec.replicas == 3 && db.spec.pg_port == 0 && db.members.len() == 3
            })
    })
    .await;

    // Bind a route so every node's ingress resolves `ha.test -> ha-app`.
    let spec = ServiceSpec {
        name: ServiceName("ha-web".into()),
        app: None,
        environment: None,
        store_path: StorePath("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-ha".into()),
        bundle_digest: None,
        exec: vec!["bin/web".into()],
        replicas: 1,
        routes: vec![Route {
            host: Domain("ha.test".into()),
            path_prefix: "/".into(),
            auth: Some(RouteAuth {
                realm: RealmName("ha-app".into()),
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
    c1.post_json("/v1/deploy", &spec).await.unwrap();
    wait_until(&api3, &api_token, Duration::from_secs(5), |st| {
        st.state
            .services
            .contains_key(&ServiceName("ha-web".into()))
    })
    .await;

    // Mint invites through ALL 3 nodes (guaranteeing Safekeeper follower -> leader WAL forwarding!).
    let mut invites = Vec::new();
    for (idx, cli) in [&c1, &c2, &c3].iter().enumerate() {
        let inv: CreateAuthInviteResponse = cli
            .post(
                "/v1/auth/realms/ha-app/invites",
                &CreateAuthInviteRequest {
                    email: format!("user{idx}@ha.test"),
                    roles: vec!["admin".into()],
                    ttl_secs: Some(3600),
                    host: Some("ha.test".into()),
                },
            )
            .await
            .unwrap_or_else(|e| panic!("invite via node {} failed: {e}", idx + 1));
        invites.push(inv);
    }

    // Accept node 3's invite on node 2's ingress, then check `/__alakir_auth/me` and `/refresh` on node 1's ingress!
    let ing1 = h1.ingress_http_addr.unwrap();
    let ing2 = h2.ingress_http_addr.unwrap();
    let inv_get = send_raw(
        ing2,
        &format!(
            "GET /__alakir_auth/invite?token={} HTTP/1.1\r\nHost: ha.test\r\nConnection: close\r\n\r\n",
            invites[2].token
        ),
    )
    .await;
    assert!(inv_get.starts_with("HTTP/1.1 303"), "got: {inv_get}");
    let tx_cookie = extract_set_cookie(&inv_get, COOKIE_TX).unwrap();
    let reg_start = send_raw(
        ing2,
        &format!(
            "POST /__alakir_auth/passkey/register/start HTTP/1.1\r\n\
             Host: ha.test\r\n\
             Origin: http://ha.test\r\n\
             Sec-Fetch-Site: same-origin\r\n\
             Cookie: {COOKIE_TX}={tx_cookie}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: 2\r\n\
             Connection: close\r\n\r\n{{}}"
        ),
    )
    .await;
    assert!(reg_start.starts_with("HTTP/1.1 200 OK"), "got: {reg_start}");
    let reg_tx = extract_set_cookie(&reg_start, COOKIE_TX).unwrap();
    let reg_opts: serde_json::Value =
        serde_json::from_str(reg_start.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let (_, finish_body) = build_passkey_reg_payload(
        "ha.test",
        "http://ha.test",
        reg_opts["challenge"].as_str().unwrap(),
        b"ha-pk-1",
        0,
    );
    let accept = send_raw(
        ing2,
        &format!(
            "POST /__alakir_auth/passkey/register/finish HTTP/1.1\r\n\
             Host: ha.test\r\n\
             Origin: http://ha.test\r\n\
             Sec-Fetch-Site: same-origin\r\n\
             Cookie: {COOKIE_TX}={reg_tx}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{finish_body}",
            finish_body.len()
        ),
    )
    .await;
    assert!(accept.starts_with("HTTP/1.1 200 OK"), "got: {accept}");
    let at = extract_set_cookie(&accept, COOKIE_ACCESS_TOKEN).unwrap();
    let rt = extract_set_cookie(&accept, COOKIE_REFRESH_TOKEN).unwrap();

    let me_n1 = send_raw(
        ing1,
        &format!(
            "GET /__alakir_auth/me HTTP/1.1\r\nHost: ha.test\r\nCookie: {COOKIE_ACCESS_TOKEN}={at}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        me_n1.starts_with("HTTP/1.1 200 OK") && me_n1.contains("user2@ha.test"),
        "got: {me_n1}"
    );

    let ref_n1 = send_raw(
        ing1,
        &format!(
            "POST /__alakir_auth/refresh HTTP/1.1\r\n\
             Host: ha.test\r\n\
             Origin: http://ha.test\r\n\
             Cookie: {COOKIE_REFRESH_TOKEN}={rt}\r\n\
             Content-Length: 0\r\n\
             Connection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(ref_n1.starts_with("HTTP/1.1 200 OK"), "got: {ref_n1}");

    // Verify user-facing `_auth` endpoints remain strictly 403 on all nodes!
    assert!(c1.get_raw("/v1/databases/_auth/url").await.is_err());
    assert!(c2.delete("/v1/databases/_auth").await.is_err());
    assert!(
        c3.post::<_, serde_json::Value>(
            "/v1/databases/_auth/branches/main/sql",
            &SqlQueryRequest {
                sql: "SELECT 1".into(),
            },
        )
        .await
        .is_err()
    );

    let _ = h3.shutdown().await;
    let _ = h2.shutdown().await;
    let _ = h1.shutdown().await;
}

#[tokio::test]
async fn auth_security_hardening_regression_e2e() {
    use alakir_core::auth::SignupPolicy;

    let dir = TempDir::new("auth-hardening-e2e");
    let cfg = NodeConfig::init_cluster(
        &dir.0,
        "127.0.0.1:0".into(),
        "127.0.0.1:0".into(),
        None,
        BTreeMap::new(),
    )
    .unwrap();
    let api_token = cfg.api_token.clone().unwrap();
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
        Arc::new(MockRuntime::new()),
        Arc::new(MockWgRuntime::new()),
        engine_cfg(),
        ingress_cfg,
    )
    .await
    .unwrap();
    let api_addr = handle.api_addr.to_string();
    let ingress_addr = handle.ingress_http_addr.unwrap();
    let client = ApiClient::new(&api_addr).with_token(Some(api_token.clone()));

    wait_until(&api_addr, &api_token, Duration::from_secs(5), |st| {
        st.is_leader && alakir_core::auth::cluster_supports_auth_v1(&st.state)
    })
    .await;

    let mut realm = AuthRealmSpec::default_cluster();
    realm.name = RealmName("hardened".into());
    realm.enforce_ui = false;
    realm.signup = SignupPolicy::Open;
    client
        .put("/v1/auth/realms/hardened", &realm)
        .await
        .unwrap();
    wait_until(&api_addr, &api_token, Duration::from_secs(5), |st| {
        st.state
            .databases
            .get(&DbName(AUTH_DB_NAME.into()))
            .is_some_and(|db| !db.members.is_empty())
    })
    .await;

    let spec = ServiceSpec {
        name: ServiceName("hardened-web".into()),
        app: None,
        environment: None,
        store_path: StorePath("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-hd".into()),
        bundle_digest: None,
        exec: vec!["bin/web".into()],
        replicas: 1,
        routes: vec![Route {
            host: Domain("hd.test".into()),
            path_prefix: "/".into(),
            auth: Some(RouteAuth {
                realm: RealmName("hardened".into()),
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
        st.state
            .services
            .contains_key(&ServiceName("hardened-web".into()))
    })
    .await;

    // 1. H2: Unauthenticated passkey signup on `SignupPolicy::Open` without invite MUST be 403!
    let open_pk_body = r#"{"email":"spoof@hd.test","label":"Spoof"}"#;
    let open_pk = send_raw(
        ingress_addr,
        &format!(
            "POST /__alakir_auth/passkey/register/start HTTP/1.1\r\n\
             Host: hd.test\r\n\
             Origin: http://hd.test\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{open_pk_body}",
            open_pk_body.len()
        ),
    )
    .await;
    assert!(
        open_pk.starts_with("HTTP/1.1 403"),
        "unverified Open passkey signup must be 403, got: {open_pk}"
    );

    // 2. Enroll `alice@hd.test` with a synced passkey (`sign_count = 0`).
    let inv1: CreateAuthInviteResponse = client
        .post(
            "/v1/auth/realms/hardened/invites",
            &CreateAuthInviteRequest {
                email: "alice@hd.test".into(),
                roles: vec!["admin".into()],
                ttl_secs: Some(3600),
                host: Some("hd.test".into()),
            },
        )
        .await
        .unwrap();
    let g1 = send_raw(
        ingress_addr,
        &format!(
            "GET /__alakir_auth/invite?token={} HTTP/1.1\r\nHost: hd.test\r\nConnection: close\r\n\r\n",
            inv1.token
        ),
    )
    .await;
    let tx1 = extract_set_cookie(&g1, COOKIE_TX).unwrap();
    let s1 = send_raw(
        ingress_addr,
        &format!(
            "POST /__alakir_auth/passkey/register/start HTTP/1.1\r\n\
             Host: hd.test\r\n\
             Origin: http://hd.test\r\n\
             Cookie: {COOKIE_TX}={tx1}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: 2\r\n\
             Connection: close\r\n\r\n{{}}"
        ),
    )
    .await;
    let rtx1 = extract_set_cookie(&s1, COOKIE_TX).unwrap();
    let ropts1: serde_json::Value =
        serde_json::from_str(s1.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let (kp, fbody1) = build_passkey_reg_payload(
        "hd.test",
        "http://hd.test",
        ropts1["challenge"].as_str().unwrap(),
        b"alice-synced-pk",
        0,
    );
    let f1 = send_raw(
        ingress_addr,
        &format!(
            "POST /__alakir_auth/passkey/register/finish HTTP/1.1\r\n\
             Host: hd.test\r\n\
             Origin: http://hd.test\r\n\
             Cookie: {COOKIE_TX}={rtx1}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{fbody1}",
            fbody1.len()
        ),
    )
    .await;
    assert!(f1.starts_with("HTTP/1.1 200 OK"), "got: {f1}");
    let rt1 = extract_set_cookie(&f1, COOKIE_REFRESH_TOKEN).unwrap();

    // 3. H2: Second invite for ALREADY-EXISTING `alice@hd.test` MUST fail with 409 (no merge)!
    let inv_dup: CreateAuthInviteResponse = client
        .post(
            "/v1/auth/realms/hardened/invites",
            &CreateAuthInviteRequest {
                email: "alice@hd.test".into(),
                roles: vec!["admin".into()],
                ttl_secs: Some(3600),
                host: Some("hd.test".into()),
            },
        )
        .await
        .unwrap();
    let g_dup = send_raw(
        ingress_addr,
        &format!(
            "GET /__alakir_auth/invite?token={} HTTP/1.1\r\nHost: hd.test\r\nConnection: close\r\n\r\n",
            inv_dup.token
        ),
    )
    .await;
    let tx_dup = extract_set_cookie(&g_dup, COOKIE_TX).unwrap();
    let s_dup = send_raw(
        ingress_addr,
        &format!(
            "POST /__alakir_auth/passkey/register/start HTTP/1.1\r\n\
             Host: hd.test\r\n\
             Origin: http://hd.test\r\n\
             Cookie: {COOKIE_TX}={tx_dup}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: 2\r\n\
             Connection: close\r\n\r\n{{}}"
        ),
    )
    .await;
    assert!(
        s_dup.starts_with("HTTP/1.1 409"),
        "invite for existing email must fail with 409, got: {s_dup}"
    );

    // 4. M1: Synced passkey (`sign_count == 0`) assertion replay with same tx MUST fail (400)!
    let lstart = send_raw(
        ingress_addr,
        "POST /__alakir_auth/passkey/login/start HTTP/1.1\r\n\
         Host: hd.test\r\n\
         Origin: http://hd.test\r\n\
         Content-Type: application/json\r\n\
         Content-Length: 2\r\n\
         Connection: close\r\n\r\n{}",
    )
    .await;
    assert!(lstart.starts_with("HTTP/1.1 200 OK"), "got: {lstart}");
    let ltx = extract_set_cookie(&lstart, COOKIE_TX).unwrap();
    let lopts: serde_json::Value =
        serde_json::from_str(lstart.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let lbody = build_passkey_assertion_payload(
        &kp,
        "hd.test",
        "http://hd.test",
        lopts["challenge"].as_str().unwrap(),
        b"alice-synced-pk",
        0,
    );
    let lreq = format!(
        "POST /__alakir_auth/passkey/login/finish HTTP/1.1\r\n\
         Host: hd.test\r\n\
         Origin: http://hd.test\r\n\
         Cookie: {COOKIE_TX}={ltx}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{lbody}",
        lbody.len()
    );
    let lfin1 = send_raw(ingress_addr, &lreq).await;
    assert!(lfin1.starts_with("HTTP/1.1 200 OK"), "got: {lfin1}");
    let lfin2 = send_raw(ingress_addr, &lreq).await;
    assert!(
        lfin2.starts_with("HTTP/1.1 400"),
        "synced passkey assertion replay must be 400, got: {lfin2}"
    );

    // 5. H4: Concurrent refresh rotation race — 6 parallel POST /refresh with `rt1`:
    //    ALL succeed (200), EXACTLY 1 rotates `rt1 -> rt2` (others get GraceReuse without clobbering),
    //    and `rt2` subsequently rotates cleanly!
    let mut futs = Vec::new();
    for _ in 0..6 {
        let req = format!(
            "POST /__alakir_auth/refresh HTTP/1.1\r\n\
             Host: hd.test\r\n\
             Origin: http://hd.test\r\n\
             Cookie: {COOKIE_REFRESH_TOKEN}={rt1}\r\n\
             Content-Length: 0\r\n\
             Connection: close\r\n\r\n"
        );
        futs.push(tokio::spawn(
            async move { send_raw(ingress_addr, &req).await },
        ));
    }
    let mut rotated_rts = Vec::new();
    for f in futs {
        let resp = f.await.unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "concurrent refresh failed: {resp}"
        );
        if let Some(new_rt) = extract_set_cookie(&resp, COOKIE_REFRESH_TOKEN) {
            rotated_rts.push(new_rt);
        }
    }
    assert_eq!(
        rotated_rts.len(),
        1,
        "H4 CAS race: expected exactly 1 rotated refresh cookie, got {}",
        rotated_rts.len()
    );
    let rt2 = rotated_rts.pop().unwrap();
    let ref_after_race = send_raw(
        ingress_addr,
        &format!(
            "POST /__alakir_auth/refresh HTTP/1.1\r\n\
             Host: hd.test\r\n\
             Origin: http://hd.test\r\n\
             Cookie: {COOKIE_REFRESH_TOKEN}={rt2}\r\n\
             Content-Length: 0\r\n\
             Connection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        ref_after_race.starts_with("HTTP/1.1 200 OK"),
        "winning rotated refresh token failed: {ref_after_race}"
    );
    let rt3 = extract_set_cookie(&ref_after_race, COOKIE_REFRESH_TOKEN).unwrap();

    // 6. H5: `revoke-all` bumps epoch AND revokes sessions -> `rt3` immediately rejected (401)!
    client
        .post_empty("/v1/auth/realms/hardened/revoke-all")
        .await
        .unwrap();
    wait_until(&api_addr, &api_token, Duration::from_secs(5), |st| {
        st.state
            .auth_realms
            .get(&RealmName("hardened".into()))
            .is_some_and(|r| r.revocation_epoch >= 2)
    })
    .await;
    let ref_after_revoke = send_raw(
        ingress_addr,
        &format!(
            "POST /__alakir_auth/refresh HTTP/1.1\r\n\
             Host: hd.test\r\n\
             Origin: http://hd.test\r\n\
             Cookie: {COOKIE_REFRESH_TOKEN}={rt3}\r\n\
             Content-Length: 0\r\n\
             Connection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        ref_after_revoke.starts_with("HTTP/1.1 401"),
        "H5: refresh token survived revoke-all! got: {ref_after_revoke}"
    );

    let _ = handle.shutdown().await;
}
