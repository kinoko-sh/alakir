mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use alakir::api::{
    ApiClient, AppDeployRequest, AppDeployResponse, CasPutResponse, DoCallRequest, DoCallResponse,
    DoHttpCallRequest, DoHttpCallResponse, LeaseAcquireRequest, RunWorkloadRequest,
    RunWorkloadResponse, SetSecretRequest, SqlQueryRequest,
};
use alakir::config::NodeConfig;
use alakir::daemon::spawn_daemon;
use alakir::http::http_request_unix;
use alakir::runtime::mock::MockRuntime;
use alakir::wg::mock::MockWgRuntime;
use alakir_core::capabilities::{Capabilities, CapabilityGraph, CasOp, DoCapability, DoOp};
use alakir_core::types::{
    AllocObserved, DbName, DoClassSpec, JobSpec, JobStatus, PgSpec, Resources, SecretName,
    ServiceName, ServiceSpec, StorePath, UpdateStrategy, WorkerName, WorkerSpec,
};
use alakir_sdk::HttpRequest as SdkHttpRequest;
use base64::Engine as _;

use common::{TempDir, engine_cfg, wait_until};

fn load_actors_wasm() -> Vec<u8> {
    if let Ok(explicit) = std::env::var("ALAKIR_DO_ACTORS_WASM") {
        return std::fs::read(&explicit).expect("read ALAKIR_DO_ACTORS_WASM");
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let wasm_path = manifest_dir
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("target/wasm32-unknown-unknown/release/alakir_do_actors.wasm");
    std::fs::read(&wasm_path).unwrap_or_else(|e| {
        panic!(
            "missing {} ({e}); run `cargo build -p alakir-do-actors --target wasm32-unknown-unknown --release`",
            wasm_path.display()
        )
    })
}

#[tokio::test]
async fn test_capabilities_e2e_app_deploy_alakir_sock_wasm_leases_and_run() {
    let wasm_bytes = load_actors_wasm();
    let dir = TempDir::new("alakir-caps-e2e");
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

    // Wait for single-node leader readiness.
    let _ = wait_until(&api_addr, &token, Duration::from_secs(5), |st| {
        st.leader_ready && !st.state.nodes.is_empty()
    })
    .await;

    // Seed two cluster secrets: APP_TOKEN (granted) and TOP_SECRET (never granted).
    client
        .put(
            "/v1/secrets/APP_TOKEN",
            &SetSecretRequest {
                value: b"tok-12345".to_vec(),
            },
        )
        .await
        .unwrap();
    client
        .put(
            "/v1/secrets/TOP_SECRET",
            &SetSecretRequest {
                value: b"never-leak".to_vec(),
            },
        )
        .await
        .unwrap();

    // Upload Wasm & a test blob to S3 CAS.
    let wasm_put: CasPutResponse =
        serde_json::from_slice(&client.post_raw_bytes("/v1/cas", &wasm_bytes).await.unwrap())
            .unwrap();
    let blob_put: CasPutResponse = serde_json::from_slice(
        &client
            .post_raw_bytes("/v1/cas", b"hello-from-cas")
            .await
            .unwrap(),
    )
    .unwrap();

    // 1. Fail-closed deploy validation: missing secret + missing database MUST fail with 400 and mutate NOTHING!
    let bad_bundle = AppDeployRequest {
        app: None,
        environment: None,
        databases: Vec::new(),
        streams: Vec::new(),
        auth_realms: Vec::new(),
        services: vec![ServiceSpec {
            name: ServiceName("bad-svc".into()),
            app: None,
            environment: None,
            store_path: StorePath("/nix/store/bad".into()),
            exec: vec!["bin/bad".into()],
            replicas: 1,
            routes: Vec::new(),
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
            capabilities: Some(Capabilities {
                secrets: vec![SecretName("MISSING_SECRET".into())],
                databases: vec![DbName("missingdb".into())],
                ..Default::default()
            }),
            internal_ci: false,
            bundle_digest: None,
        }],
        workers: Vec::new(),
        jobs: Vec::new(),
        crons: Vec::new(),
    };
    let bad_err = client
        .post::<AppDeployRequest, AppDeployResponse>("/v1/apps/deploy", &bad_bundle)
        .await
        .unwrap_err();
    assert!(
        bad_err.to_string().contains("400") && bad_err.to_string().contains("MISSING_SECRET"),
        "expected fail-closed 400 with missing secret, got: {bad_err}"
    );
    let st_after_bad = common::get_state(&api_addr, &token).await;
    assert!(
        !st_after_bad
            .state
            .services
            .contains_key(&ServiceName("bad-svc".into())),
        "failed bundle deploy must not leave partial state"
    );

    // 1b. Invalid app/environment labels (XSS chars, slashes, leading `_`, env-without-app) must fail with 400!
    for (bad_app, bad_env) in [
        (Some("bad/app"), Some("prod")),
        (Some("x');alert(1)//"), Some("prod")),
        (Some("_reserved"), Some("prod")),
        (Some(""), Some("prod")),
        (None, Some("orphan-env")),
        (Some("valid-app"), Some("feat/slash")),
    ] {
        let mut invalid_label_bundle = AppDeployRequest {
            app: bad_app.map(String::from),
            environment: bad_env.map(String::from),
            ..Default::default()
        };
        invalid_label_bundle.services.push(ServiceSpec {
            name: ServiceName("bad-label-svc".into()),
            app: None,
            environment: None,
            store_path: StorePath("/nix/store/bad".into()),
            exec: vec!["bin/bad".into()],
            replicas: 1,
            routes: Vec::new(),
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
            bundle_digest: None,
        });
        let err = client
            .post::<AppDeployRequest, AppDeployResponse>("/v1/apps/deploy", &invalid_label_bundle)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("400"),
            "expected 400 for ({bad_app:?}, {bad_env:?}), got: {err}"
        );
    }

    // 2. Valid unified AppBundle deploy: Database + Nix Service + Wasm Worker/Workflow + registered JobDef!
    let svc_caps = Capabilities {
        secrets: vec![SecretName("APP_TOKEN".into())],
        databases: vec![DbName("appdb".into())],
        dos: vec![DoCapability::with_worker(
            "demo",
            "Workflow",
            vec![DoOp::Call],
        )],
        services: Vec::new(),
        cas: vec![CasOp::Read],
        leases: vec!["svc/*".into()],
        jobs: vec!["import-dict".into()],
        egress: Vec::new(),
        ..Default::default()
    };
    let worker_caps = Capabilities {
        secrets: vec![SecretName("APP_TOKEN".into())],
        databases: vec![DbName("appdb".into())],
        dos: vec![DoCapability::all("Workflow")],
        services: vec![ServiceName("backend".into())],
        cas: vec![CasOp::Read],
        leases: vec!["wf/*".into()],
        jobs: vec!["import-dict".into()],
        egress: vec!["allowed.example".into()],
        ..Default::default()
    };
    let job_caps = Capabilities {
        databases: vec![DbName("appdb".into())],
        cas: vec![CasOp::Read],
        ..Default::default()
    };

    let bundle = AppDeployRequest {
        app: Some("demo-app".into()),
        environment: Some("staging".into()),
        databases: vec![PgSpec::new("appdb", 1)],
        streams: Vec::new(),
        auth_realms: Vec::new(),
        services: vec![ServiceSpec {
            name: ServiceName("backend".into()),
            app: None,
            environment: None,
            store_path: StorePath("/nix/store/backend".into()),
            exec: vec!["bin/backend".into()],
            replicas: 1,
            routes: Vec::new(),
            healthcheck: None,
            resources: Resources::new(64, 100),
            env: BTreeMap::new(),
            secrets: Vec::new(),
            secret_env: BTreeMap::new(),
            databases: Vec::new(),
            placement: BTreeMap::new(),
            strategy: UpdateStrategy::Rolling,
            internal_port: Some(8080),
            pre_deploy: Some(JobSpec {
                name: "backend-pre".into(),
                app: None,
                environment: None,
                store_path: StorePath("/nix/store/backend".into()),
                exec: vec!["bin/migrate".into()],
                resources: Resources::new(64, 100),
                env: BTreeMap::new(),
                secrets: Vec::new(),
                secret_env: BTreeMap::new(),
                databases: Vec::new(),
                placement: BTreeMap::new(),
                max_retries: 1,
                capabilities: None,
                internal_ci: false,
                bundle_digest: None,
            }),
            capabilities: Some(svc_caps),
            internal_ci: false,
            bundle_digest: None,
        }],
        workers: vec![WorkerSpec {
            name: WorkerName("demo".into()),
            app: None,
            environment: None,
            runtime: Default::default(),
            wasm_digest: wasm_put.digest.clone(),
            wasm_len: wasm_bytes.len() as u64,
            assets_digest: None,
            routes: Vec::new(),
            do_classes: vec![DoClassSpec::workflow("Workflow")],
            env: BTreeMap::new(),
            secret_env: BTreeMap::from([("APP_TOKEN".into(), SecretName("APP_TOKEN".into()))]),
            required_secrets: vec![SecretName("APP_TOKEN".into())],
            databases: vec![DbName("appdb".into())],
            max_fuel: Some(5_000_000),
            max_memory_mb: Some(32),
            reply_timeout_ms: Some(5_000),
            capabilities: Some(worker_caps),
            bindings: Default::default(),
        }],
        jobs: vec![JobSpec {
            name: "import-dict".into(),
            app: None,
            environment: None,
            store_path: StorePath("/nix/store/import-dict".into()),
            exec: vec!["bin/import".into()],
            resources: Resources::new(64, 100),
            env: BTreeMap::new(),
            secrets: Vec::new(),
            secret_env: BTreeMap::new(),
            databases: Vec::new(),
            placement: BTreeMap::new(),
            max_retries: 2,
            capabilities: Some(job_caps),
            internal_ci: false,
            bundle_digest: None,
        }],
        crons: Vec::new(),
    };

    let dep_resp: AppDeployResponse = client.post("/v1/apps/deploy", &bundle).await.unwrap();
    assert!(dep_resp.ok);
    assert_eq!(dep_resp.databases, 1);
    assert_eq!(dep_resp.services, 1);
    assert_eq!(dep_resp.workers, 1);
    assert_eq!(dep_resp.jobs, 1);

    // Bundle-level `app` / `environment` must stamp onto every component that did not override it.
    let st_after_bundle = common::get_state(&api_addr, &token).await;
    let svc_rec = st_after_bundle
        .state
        .services
        .get(&ServiceName("backend".into()))
        .expect("backend service present");
    assert_eq!(svc_rec.spec.app.as_deref(), Some("demo-app"));
    assert_eq!(svc_rec.spec.environment.as_deref(), Some("staging"));
    let pre_spec = svc_rec
        .spec
        .pre_deploy
        .as_ref()
        .expect("pre_deploy present");
    assert_eq!(pre_spec.app.as_deref(), Some("demo-app"));
    assert_eq!(pre_spec.environment.as_deref(), Some("staging"));
    let worker_rec = st_after_bundle
        .state
        .workers
        .get(&WorkerName("demo".into()))
        .expect("demo worker present");
    assert_eq!(worker_rec.spec.app.as_deref(), Some("demo-app"));
    assert_eq!(worker_rec.spec.environment.as_deref(), Some("staging"));
    let job_rec = st_after_bundle
        .state
        .job_defs
        .get("import-dict")
        .expect("import-dict job present");
    assert_eq!(job_rec.spec.app.as_deref(), Some("demo-app"));
    assert_eq!(job_rec.spec.environment.as_deref(), Some("staging"));

    // Wait for `backend` service alloc to become Healthy and have its ALAKIR_SOCK spawned!
    let _ = wait_until(&api_addr, &token, Duration::from_secs(6), |st| {
        st.state.allocs.values().any(|a| {
            a.service == ServiceName("backend".into()) && a.observed == AllocObserved::Healthy
        }) && !st.state.do_shards.is_empty()
    })
    .await;

    // 3. Verify live Capability Graph (`GET /v1/graph` & `?format=dot`).
    let graph: CapabilityGraph = client.get("/v1/graph").await.unwrap();
    assert!(
        graph.edges.iter().any(|e| e.from == "service:backend"
            && e.to == "db:appdb"
            && e.capability == "database")
    );
    assert!(graph.edges.iter().any(|e| {
        e.from == "worker:demo" && e.to == "service:backend" && e.capability == "service"
    }));
    assert!(
        graph
            .edges
            .iter()
            .any(|e| e.from == "job:import-dict" && e.to == "db:appdb")
    );
    assert!(graph.edges.iter().any(|e| {
        e.from == "worker:demo" && e.to == "job:import-dict" && e.capability == "job:run"
    }));
    assert!(graph.edges.iter().any(|e| {
        e.from == "service:backend" && e.to == "job:import-dict" && e.capability == "job:run"
    }));
    let dot_raw = client.get_raw("/v1/graph?format=dot").await.unwrap();
    assert!(String::from_utf8_lossy(&dot_raw).contains("digraph alakir_capabilities"));

    // 4. Verify identity-bound ALAKIR_SOCK enforcement for the `backend` Nix service alloc!
    let units = mock_rt.snapshot();
    let backend_unit = units
        .values()
        .find(|u| u.alloc.service == ServiceName("backend".into()))
        .expect("backend unit running in MockRuntime");
    let sock_path = PathBuf::from(
        backend_unit
            .alloc
            .spec
            .env
            .get("ALAKIR_SOCK")
            .expect("ALAKIR_SOCK injected into alloc env"),
    );

    // 4a. Identity check (`/v1/whoami`).
    let whoami = http_request_unix(&sock_path, "GET", "/v1/whoami", None)
        .await
        .unwrap();
    assert_eq!(whoami.status, 200);
    let whoami_json: serde_json::Value = serde_json::from_slice(&whoami.body).unwrap();
    assert_eq!(whoami_json["service"], "backend");

    // 4b. Secrets: APP_TOKEN allowed (200), TOP_SECRET denied (403)!
    let sec_ok = http_request_unix(&sock_path, "GET", "/v1/secrets/APP_TOKEN", None)
        .await
        .unwrap();
    assert_eq!(sec_ok.status, 200);
    let sec_json: serde_json::Value = serde_json::from_slice(&sec_ok.body).unwrap();
    assert_eq!(sec_json["value_utf8"], "tok-12345");

    let sec_denied = http_request_unix(&sock_path, "GET", "/v1/secrets/TOP_SECRET", None)
        .await
        .unwrap();
    assert_eq!(sec_denied.status, 403);

    // 4c. CAS: read allowed (200), write denied (403)!
    let cas_ok = http_request_unix(
        &sock_path,
        "GET",
        &format!("/v1/cas/{}", blob_put.digest.0),
        None,
    )
    .await
    .unwrap();
    assert_eq!(cas_ok.status, 200);
    assert_eq!(cas_ok.body, b"hello-from-cas");

    let cas_denied = http_request_unix(&sock_path, "POST", "/v1/cas", Some(b"blocked"))
        .await
        .unwrap();
    assert_eq!(cas_denied.status, 403);

    // 4d. Leases: `svc/*` allowed (200 + fence_token >= 1), `other/lock` denied (403)!
    let lease_ok_body = serde_json::to_vec(&LeaseAcquireRequest {
        name: "svc/leader".into(),
        holder: "backend-1".into(),
        ttl_ms: 5_000,
        generation: None,
    })
    .unwrap();
    let lease_ok = http_request_unix(
        &sock_path,
        "POST",
        "/v1/leases/acquire",
        Some(&lease_ok_body),
    )
    .await
    .unwrap();
    assert_eq!(lease_ok.status, 200);

    let lease_denied_body = serde_json::to_vec(&LeaseAcquireRequest {
        name: "other/leader".into(),
        holder: "backend-1".into(),
        ttl_ms: 5_000,
        generation: None,
    })
    .unwrap();
    let lease_denied = http_request_unix(
        &sock_path,
        "POST",
        "/v1/leases/acquire",
        Some(&lease_denied_body),
    )
    .await
    .unwrap();
    assert_eq!(lease_denied.status, 403);

    // 4e. Database: `appdb` allowed (200), `otherdb` denied (403)!
    let sql_body = serde_json::to_vec(&SqlQueryRequest {
        sql: "SELECT 1 AS ok".into(),
    })
    .unwrap();
    let db_ok = http_request_unix(&sock_path, "POST", "/v1/db/appdb/sql", Some(&sql_body))
        .await
        .unwrap();
    assert_eq!(db_ok.status, 200);

    let db_denied = http_request_unix(&sock_path, "POST", "/v1/db/otherdb/sql", Some(&sql_body))
        .await
        .unwrap();
    assert_eq!(db_denied.status, 403);

    // 4e-ii. Database CoW branches over ALAKIR_SOCK: CRUD allowed on `appdb`, denied on `otherdb`!
    let list_ok = http_request_unix(&sock_path, "GET", "/v1/db/appdb/branches", None)
        .await
        .unwrap();
    assert_eq!(list_ok.status, 200);
    let branches_before: Vec<serde_json::Value> = serde_json::from_slice(&list_ok.body).unwrap();
    assert!(branches_before.iter().any(|b| b["meta"]["name"] == "main"));

    let create_br_body = serde_json::to_vec(&alakir::api::CreateBranchRequest {
        name: "preview-1".into(),
        parent: "main".into(),
        fork_lsn: None,
    })
    .unwrap();
    let create_br_ok = http_request_unix(
        &sock_path,
        "POST",
        "/v1/db/appdb/branches",
        Some(&create_br_body),
    )
    .await
    .unwrap();
    assert_eq!(create_br_ok.status, 200);

    // Querying the newly created CoW branch succeeds.
    let br_sql_ok = http_request_unix(
        &sock_path,
        "POST",
        "/v1/db/appdb/sql?branch=preview-1",
        Some(&sql_body),
    )
    .await
    .unwrap();
    assert_eq!(br_sql_ok.status, 200);

    // Delete the CoW branch.
    let del_br_ok = http_request_unix(
        &sock_path,
        "DELETE",
        "/v1/db/appdb/branches/preview-1",
        None,
    )
    .await
    .unwrap();
    assert_eq!(del_br_ok.status, 200);

    // Branch operations on an undeclared database fail closed with 403.
    let br_denied_list = http_request_unix(&sock_path, "GET", "/v1/db/otherdb/branches", None)
        .await
        .unwrap();
    assert_eq!(br_denied_list.status, 403);
    let br_denied_create = http_request_unix(
        &sock_path,
        "POST",
        "/v1/db/otherdb/branches",
        Some(&create_br_body),
    )
    .await
    .unwrap();
    assert_eq!(br_denied_create.status, 403);
    let br_denied_del = http_request_unix(
        &sock_path,
        "DELETE",
        "/v1/db/otherdb/branches/preview-1",
        None,
    )
    .await
    .unwrap();
    assert_eq!(br_denied_del.status, 403);

    // 4f. DO call/cast: `demo/Workflow` Call allowed (200), Cast denied (403)!
    let call_body = serde_json::to_vec(&DoCallRequest {
        from: None,
        payload_b64: base64::engine::general_purpose::STANDARD.encode(b"ping-from-sock"),
        timeout_ms: Some(5_000),
    })
    .unwrap();
    let do_call_ok = http_request_unix(
        &sock_path,
        "POST",
        "/v1/do/demo/Workflow/sock-1/call",
        Some(&call_body),
    )
    .await
    .unwrap();
    assert_eq!(
        do_call_ok.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&do_call_ok.body)
    );
    let call_resp: DoCallResponse = serde_json::from_slice(&do_call_ok.body).unwrap();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&call_resp.payload_b64)
        .unwrap();
    assert_eq!(decoded, b"echo:ping-from-sock");

    let do_cast_denied = http_request_unix(
        &sock_path,
        "POST",
        "/v1/do/demo/Workflow/sock-1/cast",
        Some(&call_body),
    )
    .await
    .unwrap();
    assert_eq!(do_cast_denied.status, 403);

    // 4g. Jobs via ALAKIR_SOCK: `import-dict` allowed (200), `other-job` denied (403),
    // and reserved `ALAKIR_CI_JOB` env override rejected (403)!
    let sock_job_ok = http_request_unix(
        &sock_path,
        "POST",
        "/v1/jobs/run/import-dict",
        Some(br#"{"env":{"FROM_SOCK":"1"}}"#),
    )
    .await
    .unwrap();
    assert_eq!(
        sock_job_ok.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&sock_job_ok.body)
    );
    let sock_job_denied = http_request_unix(
        &sock_path,
        "POST",
        "/v1/jobs/run/other-job",
        Some(br#"{"env":{}}"#),
    )
    .await
    .unwrap();
    assert_eq!(sock_job_denied.status, 403);

    let sock_job_reserved = http_request_unix(
        &sock_path,
        "POST",
        "/v1/jobs/run/import-dict",
        Some(br#"{"env":{"ALAKIR_CI_JOB":"1"}}"#),
    )
    .await
    .unwrap();
    assert_eq!(sock_job_reserved.status, 403);

    // 5. Verify Wasm actor `Cmd::AcquireLease` + deny-by-default capability enforcement!
    // 5a. Allowed lease (`wf/lock-1`) succeeds with monotonic fence_token!
    let mut lease_req = SdkHttpRequest::post(0, "/lease", b"");
    lease_req.query.insert("name".into(), "wf/lock-1".into());
    lease_req.query.insert("holder".into(), "wf-a".into());
    let lease_res: DoHttpCallResponse = client
        .post(
            "/v1/do/demo/Workflow/wf-lease-ok/http",
            &DoHttpCallRequest {
                request: lease_req,
                timeout_ms: Some(5_000),
            },
        )
        .await
        .unwrap();
    assert_eq!(lease_res.response.status, 200);
    let wf_body = String::from_utf8_lossy(&lease_res.response.body);
    assert!(
        wf_body.contains("lease:wf/lock-1#"),
        "expected Wasm AcquireLease to succeed, got: {wf_body}"
    );

    // 5b. Forbidden lease (`billing/lock-1`) is denied by capability check!
    let mut denied_lease_req = SdkHttpRequest::post(0, "/lease", b"");
    denied_lease_req
        .query
        .insert("name".into(), "billing/lock-1".into());
    let denied_lease_res: DoHttpCallResponse = client
        .post(
            "/v1/do/demo/Workflow/wf-lease-denied/http",
            &DoHttpCallRequest {
                request: denied_lease_req,
                timeout_ms: Some(5_000),
            },
        )
        .await
        .unwrap();
    let denied_wf_body = String::from_utf8_lossy(&denied_lease_res.response.body);
    assert!(
        denied_wf_body.contains("leaseerr:capability denied"),
        "expected forbidden Wasm lease to be denied, got: {denied_wf_body}"
    );

    // 5c. Forbidden egress host (`https://evil.example/steal`) is denied by capability check!
    let fetch_body = serde_json::to_vec(&serde_json::json!({
        "url": "https://evil.example/steal",
        "defer_reply": true
    }))
    .unwrap();
    let denied_fetch_req = SdkHttpRequest::post(0, "/fetch", fetch_body);
    let denied_fetch_res: DoHttpCallResponse = client
        .post(
            "/v1/do/demo/Workflow/wf-egress-denied/http",
            &DoHttpCallRequest {
                request: denied_fetch_req,
                timeout_ms: Some(5_000),
            },
        )
        .await
        .unwrap();
    let denied_fetch_body = String::from_utf8_lossy(&denied_fetch_res.response.body);
    assert!(
        denied_fetch_body.contains("err:capability denied"),
        "expected forbidden Wasm egress to be denied, got: {denied_fetch_body}"
    );

    // 5d. Wasm `Cmd::RunJob`: declared job (`import-dict`) succeeds, undeclared (`secret-job`) denied,
    // and reserved `ALAKIR_CI_JOB` rejected!
    let mut job_ok_req = SdkHttpRequest::post(0, "/run-job", b"");
    job_ok_req.query.insert("job".into(), "import-dict".into());
    job_ok_req.query.insert("mode".into(), "wasm".into());
    let job_ok_res: DoHttpCallResponse = client
        .post(
            "/v1/do/demo/Workflow/wf-job-ok/http",
            &DoHttpCallRequest {
                request: job_ok_req,
                timeout_ms: Some(5_000),
            },
        )
        .await
        .unwrap();
    let job_ok_body = String::from_utf8_lossy(&job_ok_res.response.body);
    assert!(
        job_ok_body.contains("\"fetch_result\":\"job:"),
        "expected Wasm Cmd::RunJob to succeed, got: {job_ok_body}"
    );

    let mut job_denied_req = SdkHttpRequest::post(0, "/run-job", b"");
    job_denied_req
        .query
        .insert("job".into(), "secret-job".into());
    let job_denied_res: DoHttpCallResponse = client
        .post(
            "/v1/do/demo/Workflow/wf-job-denied/http",
            &DoHttpCallRequest {
                request: job_denied_req,
                timeout_ms: Some(5_000),
            },
        )
        .await
        .unwrap();
    let job_denied_body = String::from_utf8_lossy(&job_denied_res.response.body);
    assert!(
        job_denied_body.contains("joberr:capability denied"),
        "expected forbidden Wasm Cmd::RunJob to be denied, got: {job_denied_body}"
    );

    let mut job_ci_req = SdkHttpRequest::post(0, "/run-job", b"");
    job_ci_req.query.insert("job".into(), "import-dict".into());
    job_ci_req.query.insert("ci_job".into(), "1".into());
    let job_ci_res: DoHttpCallResponse = client
        .post(
            "/v1/do/demo/Workflow/wf-job-ci/http",
            &DoHttpCallRequest {
                request: job_ci_req,
                timeout_ms: Some(5_000),
            },
        )
        .await
        .unwrap();
    let job_ci_body = String::from_utf8_lossy(&job_ci_res.response.body);
    assert!(
        job_ci_body.contains("joberr:ALAKIR_CI_JOB"),
        "expected ALAKIR_CI_JOB env override to be rejected, got: {job_ci_body}"
    );

    // 6. Unified `POST /v1/run/{name}` (Definition vs Deployment):
    // 6a. Trigger registered Job `import-dict` by name with zero spec!
    let run_job: RunWorkloadResponse = client
        .post(
            "/v1/run/import-dict",
            &RunWorkloadRequest {
                env: BTreeMap::from([("RUN_MODE".into(), "fast".into())]),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(run_job.kind, "job");
    let job_run_id = run_job.job_run_id.expect("job_run_id returned");
    let _ = wait_until(&api_addr, &token, Duration::from_secs(5), |st| {
        st.state
            .jobs
            .get(&alakir_core::types::JobRunId(job_run_id))
            .is_some_and(|j| j.status == JobStatus::Succeeded)
    })
    .await;

    // 6b. Trigger registered Workflow `Workflow` by name with `--input`!
    let run_wf: RunWorkloadResponse = client
        .post(
            "/v1/run/Workflow",
            &RunWorkloadRequest {
                id: Some("wf-run-1".into()),
                input: Some("hello-workflow".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(run_wf.kind, "workflow");
    assert_eq!(run_wf.worker.as_deref(), Some("demo"));
    assert_eq!(run_wf.class.as_deref(), Some("Workflow"));
    assert_eq!(run_wf.output_utf8.as_deref(), Some("echo:hello-workflow"));

    // 7. Per-resource CRUD GET/HEAD parity (used by Alchemy `read()` & drift detection):
    let svc_get: serde_json::Value = client.get("/v1/services/backend").await.unwrap();
    assert_eq!(svc_get["name"], "backend");
    assert_eq!(svc_get["generation"], 1);
    assert_eq!(svc_get["spec"]["app"], "demo-app");
    assert_eq!(svc_get["spec"]["environment"], "staging");
    assert!(
        client
            .get::<serde_json::Value>("/v1/services/missing")
            .await
            .is_err()
    );

    let worker_get: serde_json::Value = client.get("/v1/workers/demo").await.unwrap();
    assert_eq!(worker_get["name"], "demo");
    assert_eq!(worker_get["app"], "demo-app");
    assert_eq!(worker_get["environment"], "staging");
    assert!(
        client
            .get::<serde_json::Value>("/v1/workers/missing")
            .await
            .is_err()
    );

    let job_get: serde_json::Value = client.get("/v1/jobs/defs/import-dict").await.unwrap();
    assert_eq!(job_get["name"], "import-dict");
    assert_eq!(job_get["spec"]["app"], "demo-app");
    assert_eq!(job_get["spec"]["environment"], "staging");
    assert!(
        client
            .get::<serde_json::Value>("/v1/jobs/defs/missing")
            .await
            .is_err()
    );

    // Secret GET returns metadata + sha256 only (never plaintext); HEAD returns 200/404.
    let sec_meta: serde_json::Value = client.get("/v1/secrets/APP_TOKEN").await.unwrap();
    assert_eq!(sec_meta["name"], "APP_TOKEN");
    assert!(sec_meta["sha256"].as_str().is_some_and(|h| h.len() == 64));
    assert!(!sec_meta.to_string().contains("super-app-token"));
    assert!(client.head("/v1/secrets/APP_TOKEN").await.unwrap());
    assert!(!client.head("/v1/secrets/NO_SUCH_SECRET").await.unwrap());

    // KV prefix listing endpoint returns keys matching prefix.
    client
        .put(
            "/v1/kv/alchemy/demo/k1",
            &alakir::api::KvCasRequest {
                expected_version: None,
                value: b"v1".to_vec(),
            },
        )
        .await
        .unwrap();
    let kv_list: serde_json::Value = client.get("/v1/kv?prefix=alchemy/demo/").await.unwrap();
    assert_eq!(kv_list["keys"].as_array().map(Vec::len), Some(1));
    assert_eq!(kv_list["keys"][0]["key"], "alchemy/demo/k1");

    // 8. Server-side `alakir_manifest()` contract enforcement & auto-merged `do_classes`
    //    over real HTTP `POST /v1/workers` and `POST /v1/apps/deploy`!
    let manifest = alakir_sdk::WorkerManifest {
        default_worker: true,
        do_classes: vec![alakir_sdk::ManifestDoClass {
            name: "Orders".into(),
            workflow: false,
            idle_hibernate_ms: None,
            max_fuel: None,
            max_memory_mb: None,
        }],
        needs: alakir_sdk::ResourceNeeds {
            secrets: vec!["API_KEY".into()],
            databases: vec!["main".into()],
            ..Default::default()
        },
    };
    let manifest_cbor = alakir_sdk::encode_manifest(&manifest);
    let manifest_wasm = build_manifest_only_wasm(&manifest_cbor);
    let manifest_put_raw = client
        .post_raw_bytes("/v1/cas", &manifest_wasm)
        .await
        .unwrap();
    let manifest_put: alakir::api::CasPutResponse =
        serde_json::from_slice(&manifest_put_raw).unwrap();

    // 8a. `POST /v1/workers` without satisfying manifest needs MUST fail closed (400) and NOT persist.
    let unsat_req = alakir::api::DeployWorkerRequest {
        name: WorkerName("manifest-demo".into()),
        runtime: Default::default(),
        wasm_digest: Some(manifest_put.digest.clone()),
        wasm_len: Some(manifest_put.len),
        wasm_b64: None,
        assets_digest: None,
        routes: Vec::new(),
        do_classes: Vec::new(),
        env: BTreeMap::new(),
        secret_env: BTreeMap::new(),
        required_secrets: Vec::new(),
        databases: Vec::new(),
        max_fuel: None,
        max_memory_mb: None,
        reply_timeout_ms: None,
        capabilities: Some(Capabilities::default()),
        bindings: Default::default(),
        app: None,
        environment: None,
    };
    let unsat_err = client
        .post::<_, serde_json::Value>("/v1/workers", &unsat_req)
        .await
        .expect_err("unsatisfied manifest needs must fail closed on POST /v1/workers");
    assert!(
        unsat_err.to_string().contains("400")
            || unsat_err.to_string().contains("manifest")
            || unsat_err.to_string().contains("API_KEY"),
        "expected manifest contract rejection, got: {unsat_err}"
    );
    assert!(
        client
            .get::<serde_json::Value>("/v1/workers/manifest-demo")
            .await
            .is_err(),
        "rejected worker must not be persisted in ClusterState"
    );

    // 8b. `POST /v1/apps/deploy` without satisfying manifest needs MUST also fail closed.
    let bad_manifest_bundle = AppDeployRequest {
        app: Some("manifest-app".into()),
        environment: Some("dev".into()),
        databases: Vec::new(),
        streams: Vec::new(),
        auth_realms: Vec::new(),
        services: Vec::new(),
        workers: vec![WorkerSpec {
            name: WorkerName("manifest-app-worker".into()),
            runtime: Default::default(),
            wasm_digest: manifest_put.digest.clone(),
            wasm_len: manifest_put.len,
            assets_digest: None,
            routes: Vec::new(),
            do_classes: Vec::new(),
            env: BTreeMap::new(),
            secret_env: BTreeMap::new(),
            required_secrets: Vec::new(),
            databases: Vec::new(),
            max_fuel: None,
            max_memory_mb: None,
            reply_timeout_ms: None,
            capabilities: Some(Capabilities::default()),
            bindings: Default::default(),
            app: None,
            environment: None,
        }],
        jobs: Vec::new(),
        crons: Vec::new(),
    };
    assert!(
        client
            .post::<_, AppDeployResponse>("/v1/apps/deploy", &bad_manifest_bundle)
            .await
            .is_err(),
        "unsatisfied manifest needs must fail closed on POST /v1/apps/deploy"
    );

    // 8c. Malicious `bindings.services` value (`evil.com/#`) must fail closed even with `capabilities: None`.
    let mut evil_bind_req = unsat_req.clone();
    evil_bind_req.name = WorkerName("evil-bind".into());
    evil_bind_req.wasm_digest = Some(worker_rec.spec.wasm_digest.clone());
    evil_bind_req.wasm_len = Some(worker_rec.spec.wasm_len);
    evil_bind_req.capabilities = None;
    evil_bind_req
        .bindings
        .services
        .insert("api".into(), ServiceName("evil.com/#".into()));
    assert!(
        client
            .post::<_, serde_json::Value>("/v1/workers", &evil_bind_req)
            .await
            .is_err(),
        "invalid bindings.services label must be rejected even when capabilities is None"
    );

    // 8d. Satisfying manifest needs with `do_classes: []` succeeds AND auto-populates `Orders`!
    let mut good_manifest_req = unsat_req;
    good_manifest_req
        .secret_env
        .insert("API_KEY".into(), SecretName("APP_TOKEN".into()));
    good_manifest_req
        .bindings
        .databases
        .insert("main".into(), DbName("appdb".into()));
    good_manifest_req.databases = vec![DbName("appdb".into())];
    good_manifest_req.capabilities = Some(Capabilities {
        secrets: vec![SecretName("APP_TOKEN".into())],
        databases: vec![DbName("appdb".into())],
        ..Default::default()
    });
    let _: serde_json::Value = client
        .post("/v1/workers", &good_manifest_req)
        .await
        .expect("satisfied manifest worker deploy should succeed");
    let manifest_view: serde_json::Value = client.get("/v1/workers/manifest-demo").await.unwrap();
    let auto_classes: Vec<&str> = manifest_view["do_classes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();
    assert_eq!(
        auto_classes,
        vec!["Orders"],
        "server-side manifest probe must auto-merge DO classes: {manifest_view}"
    );

    handle.shutdown().await.unwrap();
}
#[tokio::test]
async fn test_alakir_sock_rebinds_for_surviving_active_unit_across_daemon_restart() {
    let dir = TempDir::new("alakir-sock-restart-e2e");
    let cfg = NodeConfig::init_cluster(
        &dir.0,
        "127.0.0.1:0".into(),
        "127.0.0.1:0".into(),
        None,
        BTreeMap::new(),
    )
    .unwrap();
    let token = cfg.api_token.clone().unwrap();

    // Reuse the same `MockRuntime` across daemon restarts to mirror PID 1 `systemd`
    // keeping `alakir-<id>.service` units Active while the `alakir` daemon restarts.
    let shared_rt = Arc::new(MockRuntime::new());
    let handle1 = spawn_daemon(
        &dir.0,
        shared_rt.clone(),
        Arc::new(MockWgRuntime::new()),
        engine_cfg(),
    )
    .await
    .unwrap();
    let api1 = handle1.api_addr.to_string();
    let client1 = ApiClient::new(api1.clone()).with_token(Some(token.clone()));

    let _ = wait_until(&api1, &token, Duration::from_secs(5), |st| {
        st.leader_ready && !st.state.nodes.is_empty()
    })
    .await;

    client1
        .put(
            "/v1/secrets/APP_TOKEN",
            &SetSecretRequest {
                value: b"survive-restart-secret".to_vec(),
            },
        )
        .await
        .unwrap();
    client1
        .put(
            "/v1/secrets/OTHER_SECRET",
            &SetSecretRequest {
                value: b"forbidden".to_vec(),
            },
        )
        .await
        .unwrap();

    let spec = ServiceSpec {
        name: ServiceName("sock-survive".into()),
        app: None,
        environment: None,
        store_path: StorePath("/nix/store/sock-survive".into()),
        exec: vec!["bin/sock-survive".into()],
        replicas: 1,
        routes: Vec::new(),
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
        capabilities: Some(Capabilities {
            secrets: vec![SecretName("APP_TOKEN".into())],
            cas: vec![CasOp::Read, CasOp::Write],
            ..Default::default()
        }),
        internal_ci: false,
        bundle_digest: None,
    };
    let _: serde_json::Value = client1.post("/v1/deploy", &spec).await.unwrap();

    let st = wait_until(&api1, &token, Duration::from_secs(5), |st| {
        st.state
            .allocs
            .values()
            .any(|a| a.service.0 == "sock-survive" && a.observed == AllocObserved::Healthy)
    })
    .await;
    let alloc = st
        .state
        .allocs
        .values()
        .find(|a| a.service.0 == "sock-survive")
        .unwrap();
    let units = shared_rt.snapshot();
    let unit = units
        .get(&alloc.id)
        .expect("sock-survive unit running in MockRuntime");
    let sock_path = PathBuf::from(
        unit.alloc
            .spec
            .env
            .get("ALAKIR_SOCK")
            .expect("ALAKIR_SOCK injected on start"),
    );

    // Pre-restart: write a blob over ALAKIR_SOCK and read granted secret.
    let put1 = http_request_unix(&sock_path, "POST", "/v1/cas", Some(b"before-restart"))
        .await
        .unwrap();
    assert_eq!(put1.status, 200);
    let digest = serde_json::from_slice::<CasPutResponse>(&put1.body)
        .unwrap()
        .digest
        .0;
    let sec1 = http_request_unix(&sock_path, "GET", "/v1/secrets/APP_TOKEN", None)
        .await
        .unwrap();
    assert_eq!(sec1.status, 200);
    let sec1_json: serde_json::Value = serde_json::from_slice(&sec1.body).unwrap();
    assert_eq!(sec1_json["value_utf8"], "survive-restart-secret");

    // Simulate daemon restart/upgrade while PID 1 keeps the service unit Active.
    handle1.shutdown().await.unwrap();
    assert!(
        http_request_unix(&sock_path, "GET", &format!("/v1/cas/{digest}"), None)
            .await
            .is_err(),
        "socket should be unreachable while daemon is down"
    );

    let handle2 = spawn_daemon(
        &dir.0,
        shared_rt.clone(),
        Arc::new(MockWgRuntime::new()),
        engine_cfg(),
    )
    .await
    .unwrap();
    let api2 = handle2.api_addr.to_string();
    let _ = wait_until(&api2, &token, Duration::from_secs(5), |st| {
        st.leader_ready
            && st
                .state
                .allocs
                .get(&alloc.id)
                .is_some_and(|a| a.observed == AllocObserved::Healthy)
    })
    .await;

    // Poll briefly for reconcile_local_runtime to re-bind ALAKIR_SOCK for the surviving Active unit.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(resp) =
            http_request_unix(&sock_path, "GET", &format!("/v1/cas/{digest}"), None).await
        {
            assert_eq!(resp.status, 200);
            assert_eq!(resp.body, b"before-restart");
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "ALAKIR_SOCK at {} was not re-bound after daemon restart",
            sock_path.display()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Re-bound socket enforces the exact same capabilities and serves decrypted secrets.
    let sec2 = http_request_unix(&sock_path, "GET", "/v1/secrets/APP_TOKEN", None)
        .await
        .unwrap();
    assert_eq!(sec2.status, 200);
    let sec2_json: serde_json::Value = serde_json::from_slice(&sec2.body).unwrap();
    assert_eq!(sec2_json["value_utf8"], "survive-restart-secret");

    let denied = http_request_unix(&sock_path, "GET", "/v1/secrets/OTHER_SECRET", None)
        .await
        .unwrap();
    assert_eq!(denied.status, 403);

    // Confirm the unit itself was never stopped/recreated across the daemon restart.
    assert!(shared_rt.snapshot().contains_key(&alloc.id));

    handle2.shutdown().await.unwrap();
}

/// Build a tiny valid zero-import Wasm module exporting `memory` and `alakir_manifest() -> i64`
/// returning `(1024 << 32) | manifest_cbor.len()`.
fn build_manifest_only_wasm(manifest_cbor: &[u8]) -> Vec<u8> {
    fn leb_u32(mut v: u32, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }
    fn leb_i64(mut v: i64, out: &mut Vec<u8>) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
            out.push(if done { b } else { b | 0x80 });
            if done {
                break;
            }
        }
    }
    fn section(out: &mut Vec<u8>, id: u8, body: &[u8]) {
        out.push(id);
        leb_u32(body.len() as u32, out);
        out.extend_from_slice(body);
    }

    let out_ptr: u64 = 1024;
    let packed: i64 = ((out_ptr << 32) | (manifest_cbor.len() as u64)) as i64;

    let mut wasm = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];

    // Type section (id=1): 1 func type () -> i64
    section(&mut wasm, 1, &[1, 0x60, 0, 1, 0x7E]);
    // Function section (id=3): func 0 has type 0
    section(&mut wasm, 3, &[1, 0]);
    // Memory section (id=5): 1 memory min 1 page
    section(&mut wasm, 5, &[1, 0x00, 1]);
    // Export section (id=7): "memory" (mem 0) + "alakir_manifest" (func 0)
    let mut exports = vec![2];
    exports.push(6);
    exports.extend_from_slice(b"memory");
    exports.push(0x02);
    exports.push(0);
    exports.push(15);
    exports.extend_from_slice(b"alakir_manifest");
    exports.push(0x00);
    exports.push(0);
    section(&mut wasm, 7, &exports);
    // Code section (id=10): func 0 returns i64.const `packed`
    let mut f0 = vec![0]; // 0 locals
    f0.push(0x42); // i64.const
    leb_i64(packed, &mut f0);
    f0.push(0x0B); // end
    let mut code = vec![1];
    leb_u32(f0.len() as u32, &mut code);
    code.extend_from_slice(&f0);
    section(&mut wasm, 10, &code);
    // Data section (id=11): active segment placing `manifest_cbor` at offset 1024
    let mut data = vec![1, 0x00, 0x41];
    leb_i64(out_ptr as i64, &mut data);
    data.push(0x0B);
    leb_u32(manifest_cbor.len() as u32, &mut data);
    data.extend_from_slice(manifest_cbor);
    section(&mut wasm, 11, &data);

    wasm
}
