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
        st.is_leader
            && st
                .state
                .nodes
                .values()
                .any(|n| n.labels.get(AUTH_FEATURE_LABEL).map(String::as_str) == Some("true"))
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
        st.state.services.contains_key(&ServiceName("pk-web".into()))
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
            && login_html.to_ascii_lowercase().contains("content-security-policy:"),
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
        (CborValue::Integer(3.into()), CborValue::Integer((-7).into())),
        (CborValue::Integer((-1).into()), CborValue::Integer(1.into())),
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
            (CborValue::Text("fmt".into()), CborValue::Text("none".into())),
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
    assert!(reg_finish.starts_with("HTTP/1.1 200 OK"), "got: {reg_finish}");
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
    assert!(login_start.starts_with("HTTP/1.1 200 OK"), "got: {login_start}");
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
    assert!(login_cloned.starts_with("HTTP/1.1 401"), "got: {login_cloned}");

    let _ = handle.shutdown().await;
}
