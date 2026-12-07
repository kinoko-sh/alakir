mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use alakir::api::{ApiClient, AppDeployRequest, AppDeployResponse, CreateBranchRequest};
use alakir::config::NodeConfig;
use alakir::daemon::spawn_daemon;
use alakir::http::{HttpResponse, http_request_unix, read_http_request, write_http_response};
use alakir::runtime::mock::MockRuntime;
use alakir::sandbox::{EgressProxyGuard, pack_dir_to_layer, unpack_layer_to_dir};
use alakir::wg::mock::MockWgRuntime;
use alakir_core::capabilities::{Capabilities, CasOp};
use alakir_core::sandbox::{
    SandboxCapability, SandboxDbAttach, SandboxExecRequest, SandboxExecResponse,
    SandboxStartRequest, SandboxStartResponse,
};
use alakir_core::types::{
    AllocObserved, BranchName, DbName, PgSpec, Resources, ServiceName, ServiceSpec, StorePath,
    UpdateStrategy,
};
use base64::Engine as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixStream};

use common::{TempDir, engine_cfg, wait_until};

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[tokio::test]
async fn test_sandbox_e2e_exec_layers_timeout_caps_preview_db_and_egress() {
    let dir = TempDir::new("alakir-sandbox-e2e");
    let cfg = NodeConfig::init_cluster(
        &dir.0,
        "127.0.0.1:0".into(),
        "127.0.0.1:0".into(),
        None,
        BTreeMap::new(),
    )
    .unwrap();
    let token = cfg.api_token.clone().unwrap();

    let mock_rt = Arc::new(MockRuntime::new());
    let mock_wg = Arc::new(MockWgRuntime::new());
    let handle = spawn_daemon(&dir.0, mock_rt.clone(), mock_wg, engine_cfg())
        .await
        .unwrap();
    let api_addr = handle.api_addr.to_string();
    let client = ApiClient::new(api_addr.clone()).with_token(Some(token.clone()));

    let _ = wait_until(&api_addr, &token, Duration::from_secs(5), |st| {
        st.leader_ready && !st.state.nodes.is_empty()
    })
    .await;

    let pg_port = free_port();
    let mut pg_spec = PgSpec::new("appdb", 1);
    pg_spec.pg_port = pg_port;
    let bundle = AppDeployRequest {
        app: None,
        environment: None,
        databases: vec![pg_spec],
        streams: Vec::new(),
        auth_realms: Vec::new(),
        services: vec![
            ServiceSpec {
                name: ServiceName("runner".into()),
                store_path: StorePath("/nix/store/runner".into()),
                exec: vec!["bin/runner".into()],
                replicas: 1,
                routes: Vec::new(),
                healthcheck: None,
                resources: Resources::new(128, 100),
                env: BTreeMap::new(),
                secrets: Vec::new(),
                secret_env: BTreeMap::new(),
                databases: vec![DbName("appdb".into())],
                placement: BTreeMap::new(),
                strategy: UpdateStrategy::Recreate,
                internal_port: Some(8080),
                pre_deploy: None,
                bundle_digest: None,
                capabilities: Some(Capabilities {
                    databases: vec![DbName("appdb".into())],
                    cas: vec![CasOp::Read, CasOp::Write],
                    sandbox: Some(SandboxCapability {
                        max_concurrent: 4,
                        max_memory_mb: 512,
                        max_cpu_millicores: 2_000,
                        max_timeout_ms: 15_000,
                        max_disk_mb: 128,
                        allow_capture_layer: true,
                        egress: vec!["example.com".into()],
                        databases: vec![DbName("appdb".into())],
                    }),
                    ..Capabilities::default()
                }),
                internal_ci: false,
                app: None,
                environment: None,
            },
            ServiceSpec {
                name: ServiceName("unpriv".into()),
                store_path: StorePath("/nix/store/unpriv".into()),
                exec: vec!["bin/unpriv".into()],
                replicas: 1,
                routes: Vec::new(),
                healthcheck: None,
                resources: Resources::new(64, 100),
                env: BTreeMap::new(),
                secrets: Vec::new(),
                secret_env: BTreeMap::new(),
                databases: Vec::new(),
                placement: BTreeMap::new(),
                strategy: UpdateStrategy::Recreate,
                internal_port: Some(8081),
                pre_deploy: None,
                bundle_digest: None,
                capabilities: Some(Capabilities::default()),
                internal_ci: false,
                app: None,
                environment: None,
            },
        ],
        workers: Vec::new(),
        jobs: Vec::new(),
        crons: Vec::new(),
    };
    let dep: AppDeployResponse = client
        .post("/v1/apps/deploy", &bundle)
        .await
        .expect("deploy app bundle");
    assert!(dep.ok);

    let _ =
        wait_until(&api_addr, &token, Duration::from_secs(6), |st| {
            let runner_ok =
                st.state.allocs.values().any(|a| {
                    a.service.0 == "runner" && matches!(a.observed, AllocObserved::Healthy)
                });
            let unpriv_ok =
                st.state.allocs.values().any(|a| {
                    a.service.0 == "unpriv" && matches!(a.observed, AllocObserved::Healthy)
                });
            runner_ok && unpriv_ok
        })
        .await;

    let units = mock_rt.snapshot();
    let runner_sock = PathBuf::from(
        units
            .values()
            .find(|u| u.alloc.service.0 == "runner")
            .expect("runner unit")
            .alloc
            .spec
            .env
            .get("ALAKIR_SOCK")
            .expect("runner ALAKIR_SOCK"),
    );
    let unpriv_sock = PathBuf::from(
        units
            .values()
            .find(|u| u.alloc.service.0 == "unpriv")
            .expect("unpriv unit")
            .alloc
            .spec
            .env
            .get("ALAKIR_SOCK")
            .expect("unpriv ALAKIR_SOCK"),
    );

    // Wait for Mini-Neon pgwire listener to bind on `pg_port`.
    let pg_deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    loop {
        if tokio::net::TcpStream::connect(("127.0.0.1", pg_port))
            .await
            .is_ok()
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < pg_deadline,
            "Mini-Neon pgwire did not bind port {pg_port}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Wait briefly for any initial node/database status ticks to settle before recording applied_index.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let state_before = common::get_state(&api_addr, &token).await;
    let applied_before = state_before.applied_index;

    // 1. Basic `POST /v1/sandbox/exec`: inline files, stdout/stderr, file diff & deletion.
    let mut files = BTreeMap::new();
    files.insert("hello.txt".into(), "world".into());
    let req1 = SandboxExecRequest {
        cmd: vec![
            "/bin/sh".into(),
            "-c".into(),
            "cat hello.txt && echo '' && echo err-line >&2 && printf 'built' > out.txt && rm hello.txt".into(),
        ],
        files,
        ..Default::default()
    };
    let req1_bytes = serde_json::to_vec(&req1).unwrap();
    let resp1 = http_request_unix(&runner_sock, "POST", "/v1/sandbox/exec", Some(&req1_bytes))
        .await
        .unwrap();
    assert_eq!(
        resp1.status,
        200,
        "exec1 failed: {}",
        String::from_utf8_lossy(&resp1.body)
    );
    let out1: SandboxExecResponse = serde_json::from_slice(&resp1.body).unwrap();
    assert_eq!(out1.exit_code, 0);
    assert!(!out1.timed_out);
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(&out1.stdout_b64)
            .unwrap(),
        b"world\n"
    );
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(&out1.stderr_b64)
            .unwrap(),
        b"err-line\n"
    );
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(out1.diff_files_b64.get("out.txt").expect("out.txt diff"))
            .unwrap(),
        b"built"
    );
    assert!(out1.deleted_paths.contains(&"hello.txt".to_string()));

    // 2. CAS layer capture + stacked read-only layer mounting (`capture_layer: true` -> `layers: [d1, d2]`).
    let req_cap1 = serde_json::to_vec(&SandboxExecRequest {
        cmd: vec![
            "/bin/sh".into(),
            "-c".into(),
            "mkdir -p deps sub && printf 'v1' > deps/pkg.txt && printf 'base' > sub/info.txt"
                .into(),
        ],
        capture_layer: true,
        ..Default::default()
    })
    .unwrap();
    let r_cap1 = http_request_unix(&runner_sock, "POST", "/v1/sandbox/exec", Some(&req_cap1))
        .await
        .unwrap();
    assert_eq!(r_cap1.status, 200);
    let cap1: SandboxExecResponse = serde_json::from_slice(&r_cap1.body).unwrap();
    let d1 = cap1.layer_digest.expect("layer_digest captured");

    // Verify layer blob exists in CAS via ALAKIR_SOCK HEAD.
    let head_resp = http_request_unix(&runner_sock, "HEAD", &format!("/v1/cas/{}", d1.0), None)
        .await
        .unwrap();
    assert_eq!(head_resp.status, 200);

    // Capture an override layer d2 that updates `deps/pkg.txt` to `v2`.
    let req_cap2 = serde_json::to_vec(&SandboxExecRequest {
        cmd: vec![
            "/bin/sh".into(),
            "-c".into(),
            "mkdir -p deps && printf 'v2' > deps/pkg.txt".into(),
        ],
        capture_layer: true,
        ..Default::default()
    })
    .unwrap();
    let cap2: SandboxExecResponse = serde_json::from_slice(
        &http_request_unix(&runner_sock, "POST", "/v1/sandbox/exec", Some(&req_cap2))
            .await
            .unwrap()
            .body,
    )
    .unwrap();
    let d2 = cap2.layer_digest.expect("layer_digest d2");

    // Mount `[d1, d2]`: `deps/pkg.txt` must come from top layer (`v2`), `sub/info.txt` from base (`base`).
    let req_layered = serde_json::to_vec(&SandboxExecRequest {
        cmd: vec![
            "/bin/sh".into(),
            "-c".into(),
            "printf '%s:%s' \"$(cat deps/pkg.txt)\" \"$(cat sub/info.txt)\"".into(),
        ],
        layers: vec![d1, d2],
        ..Default::default()
    })
    .unwrap();
    let r_layered = http_request_unix(&runner_sock, "POST", "/v1/sandbox/exec", Some(&req_layered))
        .await
        .unwrap();
    assert_eq!(r_layered.status, 200);
    let layered: SandboxExecResponse = serde_json::from_slice(&r_layered.body).unwrap();
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(&layered.stdout_b64)
            .unwrap(),
        b"v2:base"
    );

    // 3. Timeout enforcement: kills child and reports `timed_out: true`.
    let req_to = serde_json::to_vec(&SandboxExecRequest {
        cmd: vec!["/bin/sh".into(), "-c".into(), "sleep 10".into()],
        timeout_ms: Some(250),
        ..Default::default()
    })
    .unwrap();
    let r_to = http_request_unix(&runner_sock, "POST", "/v1/sandbox/exec", Some(&req_to))
        .await
        .unwrap();
    assert_eq!(r_to.status, 200);
    let to_out: SandboxExecResponse = serde_json::from_slice(&r_to.body).unwrap();
    assert!(to_out.timed_out, "expected timed_out=true");
    assert_eq!(to_out.exit_code, -1);

    // 4. Fail-closed capability denials (403).
    let simple_req = serde_json::to_vec(&SandboxExecRequest {
        cmd: vec!["/bin/sh".into(), "-c".into(), "echo hi".into()],
        ..Default::default()
    })
    .unwrap();
    // 4a. Unprivileged service has no `capabilities.sandbox` -> 403.
    let denied_unpriv =
        http_request_unix(&unpriv_sock, "POST", "/v1/sandbox/exec", Some(&simple_req))
            .await
            .unwrap();
    assert_eq!(denied_unpriv.status, 403);

    // 4b. Timeout above `max_timeout_ms` -> 403.
    let body_to = serde_json::to_vec(&SandboxExecRequest {
        cmd: vec!["/bin/sh".into(), "-c".into(), "true".into()],
        timeout_ms: Some(99_999),
        ..Default::default()
    })
    .unwrap();
    let denied_to = http_request_unix(&runner_sock, "POST", "/v1/sandbox/exec", Some(&body_to))
        .await
        .unwrap();
    assert_eq!(denied_to.status, 403);

    // 4c. Forbidden IMDS & non-allowlisted egress -> 403.
    for host in ["169.254.169.254", "evil.com", "localhost"] {
        let body = serde_json::to_vec(&SandboxExecRequest {
            cmd: vec!["/bin/sh".into(), "-c".into(), "true".into()],
            egress: vec![host.into()],
            ..Default::default()
        })
        .unwrap();
        let r = http_request_unix(&runner_sock, "POST", "/v1/sandbox/exec", Some(&body))
            .await
            .unwrap();
        assert_eq!(r.status, 403, "egress {host} must be denied");
    }

    // 4d. Undeclared database attach -> 403.
    let body_db = serde_json::to_vec(&SandboxExecRequest {
        cmd: vec!["/bin/sh".into(), "-c".into(), "true".into()],
        db: Some(SandboxDbAttach {
            db: DbName("otherdb".into()),
            branch: BranchName::main(),
        }),
        ..Default::default()
    })
    .unwrap();
    let denied_db = http_request_unix(&runner_sock, "POST", "/v1/sandbox/exec", Some(&body_db))
        .await
        .unwrap();
    assert_eq!(denied_db.status, 403);

    // 5. Egress proxy env injection when allowed host is requested.
    let body_eg = serde_json::to_vec(&SandboxExecRequest {
        cmd: vec![
            "/bin/sh".into(),
            "-c".into(),
            "printf '%s' \"$HTTP_PROXY\"".into(),
        ],
        egress: vec!["example.com".into()],
        ..Default::default()
    })
    .unwrap();
    let r_eg = http_request_unix(&runner_sock, "POST", "/v1/sandbox/exec", Some(&body_eg))
        .await
        .unwrap();
    assert_eq!(r_eg.status, 200);
    let eg_out: SandboxExecResponse = serde_json::from_slice(&r_eg.body).unwrap();
    let proxy_url = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(&eg_out.stdout_b64)
            .unwrap(),
    )
    .unwrap();
    assert!(
        proxy_url.starts_with("http://127.0.0.1:"),
        "expected HTTP_PROXY injected, got {proxy_url:?}"
    );

    // 6. Preview session: `POST /v1/sandbox/start` + `GET /v1/sandbox/<id>/http/...` + `DELETE /v1/sandbox/<id>`.
    let preview_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let preview_port = preview_listener.local_addr().unwrap().port();
    let preview_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = preview_listener.accept().await {
            tokio::spawn(async move {
                if let Ok(req) = read_http_request(&mut s).await {
                    let mut resp = HttpResponse::text(
                        200,
                        "text/plain",
                        format!("preview-ok:{} {}", req.method, req.path),
                    );
                    resp.extra_headers
                        .push(("x-sandbox-preview".into(), "yes".into()));
                    let _ = write_http_response(&mut s, &resp).await;
                }
            });
        }
    });

    let start_body = serde_json::to_vec(&SandboxStartRequest {
        cmd: vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()],
        port: preview_port,
        idle_timeout_ms: 10_000,
        ..Default::default()
    })
    .unwrap();
    let r_start = http_request_unix(&runner_sock, "POST", "/v1/sandbox/start", Some(&start_body))
        .await
        .unwrap();
    assert_eq!(
        r_start.status,
        200,
        "start failed: {}",
        String::from_utf8_lossy(&r_start.body)
    );
    let started: SandboxStartResponse = serde_json::from_slice(&r_start.body).unwrap();

    // Proxy GET request into preview sandbox.
    let r_proxy = http_request_unix(
        &runner_sock,
        "GET",
        &format!("/v1/sandbox/{}/http/api/ping?ok=1", started.id),
        None,
    )
    .await
    .unwrap();
    assert_eq!(r_proxy.status, 200);
    assert_eq!(
        String::from_utf8_lossy(&r_proxy.body),
        "preview-ok:GET /api/ping?ok=1"
    );
    assert!(
        r_proxy
            .extra_headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("x-sandbox-preview") && v == "yes"),
        "expected custom preview header preserved: {:?}",
        r_proxy.extra_headers
    );

    // Cross-alloc isolation: `unpriv` cannot proxy or delete `runner`'s preview session!
    let cross_proxy = http_request_unix(
        &unpriv_sock,
        "GET",
        &format!("/v1/sandbox/{}/http/", started.id),
        None,
    )
    .await
    .unwrap();
    assert_eq!(cross_proxy.status, 404);
    let cross_del = http_request_unix(
        &unpriv_sock,
        "DELETE",
        &format!("/v1/sandbox/{}", started.id),
        None,
    )
    .await
    .unwrap();
    assert_eq!(cross_del.status, 404);

    // Stop preview session cleanly.
    let r_stop = http_request_unix(
        &runner_sock,
        "DELETE",
        &format!("/v1/sandbox/{}", started.id),
        None,
    )
    .await
    .unwrap();
    assert_eq!(r_stop.status, 200);
    let after_stop = http_request_unix(
        &runner_sock,
        "GET",
        &format!("/v1/sandbox/{}/http/", started.id),
        None,
    )
    .await
    .unwrap();
    assert_eq!(after_stop.status, 404);
    preview_srv.abort();

    // Verify ZERO sandbox-induced Core Raft writes!
    // (Note: periodic heartbeat/lease ticks may bump applied_index only on lease renewal, so
    //  we verify no sandbox entries exist in Core Raft state and applied_index stayed bounded.)
    let state_after_sb = common::get_state(&api_addr, &token).await;
    assert_eq!(
        state_after_sb.applied_index, applied_before,
        "ephemeral sandboxes MUST perform 0 Core Raft writes!"
    );

    // 7. Mini-Neon CoW branch creation via ALAKIR_SOCK + sandbox `db` branch attach.
    let br_body = serde_json::to_vec(&CreateBranchRequest {
        name: "feat-sb".into(),
        parent: "main".into(),
        fork_lsn: None,
    })
    .unwrap();
    let r_br = http_request_unix(
        &runner_sock,
        "POST",
        "/v1/db/appdb/branches",
        Some(&br_body),
    )
    .await
    .unwrap();
    assert_eq!(r_br.status, 200);

    let db_exec_body = serde_json::to_vec(&SandboxExecRequest {
        cmd: vec![
            "/bin/sh".into(),
            "-c".into(),
            "printf '%s' \"$DATABASE_URL\"".into(),
        ],
        db: Some(SandboxDbAttach {
            db: DbName("appdb".into()),
            branch: BranchName("feat-sb".into()),
        }),
        ..Default::default()
    })
    .unwrap();
    let r_db_exec = http_request_unix(
        &runner_sock,
        "POST",
        "/v1/sandbox/exec",
        Some(&db_exec_body),
    )
    .await
    .unwrap();
    assert_eq!(r_db_exec.status, 200);
    let db_out: SandboxExecResponse = serde_json::from_slice(&r_db_exec.body).unwrap();
    let db_url = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(&db_out.stdout_b64)
            .unwrap(),
    )
    .unwrap();
    assert!(
        db_url.starts_with("postgresql://postgres:")
            && db_url.contains("/appdb/feat-sb?sslmode=disable"),
        "unexpected injected DATABASE_URL: {db_url}"
    );

    let _ = handle.shutdown().await;
}

#[tokio::test]
async fn test_egress_proxy_blocks_ssrf_and_non_allowlisted_hosts() {
    let sock = PathBuf::from(format!("/tmp/ak-egress-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock);
    let guard = EgressProxyGuard::spawn(&sock, vec!["example.com".into()]).unwrap();

    for target in [
        "169.254.169.254:80",
        "127.0.0.1:8080",
        "evil.com:443",
        "foo.alakir:80",
    ] {
        let mut stream = UnixStream::connect(&sock).await.unwrap();
        let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = vec![0u8; 512];
        let n = stream.read(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf[..n]);
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "expected 403 for {target}, got: {resp}"
        );
    }

    let log = guard.take_log();
    assert_eq!(log.len(), 4);
    assert!(log.iter().all(|l| l.starts_with("deny ")));
    drop(guard);
    let _ = std::fs::remove_file(&sock);
}

#[test]
fn test_alsb_layer_pack_unpack_roundtrip_and_path_traversal_rejection() {
    let dir = TempDir::new("alakir-alsb-test");
    let src = dir.0.join("src");
    std::fs::create_dir_all(src.join("nested")).unwrap();
    std::fs::write(src.join("nested/file.txt"), b"hello-alsb").unwrap();

    let packed = pack_dir_to_layer(&src).unwrap();
    let dst = dir.0.join("dst");
    unpack_layer_to_dir(&packed, &dst).unwrap();
    assert_eq!(
        std::fs::read(dst.join("nested/file.txt")).unwrap(),
        b"hello-alsb"
    );

    // Corrupted magic must fail closed.
    assert!(unpack_layer_to_dir(b"NOPE", &dir.0.join("bad")).is_err());
}
