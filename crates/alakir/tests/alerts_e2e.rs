mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use alakir::api::{
    AlertTestResponse, AlertsResponse, ApiClient, SetSecretRequest, TelemetryLogsResponse,
};
use alakir::config::NodeConfig;
use alakir::daemon::spawn_daemon;
use alakir::runtime::mock::MockRuntime;
use alakir::wg::mock::MockWgRuntime;
use alakir_core::alerts::{ALERT_SLACK_WEBHOOK_SECRET, AlertEventKind, AlertRule};
use alakir_core::types::{JobSpec, JobStatus, Resources, SecretName, StorePath};
use bytes::Bytes;
use common::{TempDir, engine_cfg, make_spec, wait_until};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

async fn spawn_mock_slack() -> (String, Arc<Mutex<Vec<serde_json::Value>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received = Arc::new(Mutex::new(Vec::new()));
    let rec_bg = received.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let rec = rec_bg.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let rec = rec.clone();
                    async move {
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        if let Ok(json) = serde_json::from_slice::<serde_json::Value>(&body) {
                            rec.lock().await.push(json);
                        }
                        Ok::<_, hyper::Error>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(b"ok")))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (format!("http://{addr}/services/T000/B000/test"), received)
}

#[tokio::test]
async fn test_operator_alerts_slack_webhook_failed_job_telemetry_and_secret_isolation() {
    // Speed up periodic alert evaluation for this E2E test.
    unsafe {
        std::env::set_var("ALAKIR_ALERT_INTERVAL_SECS", "1");
    }

    let dir = TempDir::new("alakir-alerts-e2e");
    let cfg = NodeConfig::init_cluster(
        &dir.0,
        "127.0.0.1:0".into(),
        "127.0.0.1:0".into(),
        None,
        BTreeMap::new(),
    )
    .unwrap();
    let token = cfg.api_token.clone().unwrap();

    let handle = spawn_daemon(
        &dir.0,
        Arc::new(MockRuntime::new()),
        Arc::new(MockWgRuntime::new()),
        engine_cfg(),
    )
    .await
    .unwrap();
    let addr = handle.api_addr.to_string();
    let cli = ApiClient::new(&addr).with_token(Some(token.clone()));

    wait_until(&addr, &token, Duration::from_secs(5), |st| {
        st.is_leader && st.state.nodes.len() == 1
    })
    .await;

    // 1. Before Slack secret is set: configured == false, evaluated_at_ms > 0, and /test fails 400.
    let deadline = Instant::now() + Duration::from_secs(5);
    let initial = loop {
        let resp: AlertsResponse = cli.get("/v1/alerts").await.unwrap();
        if resp.evaluated_at_ms > 0 {
            break resp;
        }
        assert!(
            Instant::now() < deadline,
            "alert loop did not run initial evaluation"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(!initial.configured);

    let test_before = cli
        .post::<_, AlertTestResponse>("/v1/alerts/test", &serde_json::json!({}))
        .await;
    assert!(
        test_before.is_err(),
        "/v1/alerts/test must fail when secret is unset"
    );

    // 2. Configure Slack webhook secret pointing at local mock Slack server.
    let (slack_url, slack_msgs) = spawn_mock_slack().await;
    cli.put(
        &format!("/v1/secrets/{ALERT_SLACK_WEBHOOK_SECRET}"),
        &SetSecretRequest {
            value: slack_url.into_bytes(),
        },
    )
    .await
    .unwrap();

    let after_cfg: AlertsResponse = cli.get("/v1/alerts").await.unwrap();
    assert!(after_cfg.configured);

    // 3. POST /v1/alerts/test delivers a Slack payload.
    let test_res: AlertTestResponse = cli
        .post("/v1/alerts/test", &serde_json::json!({}))
        .await
        .unwrap();
    assert!(test_res.sent);
    {
        let msgs = slack_msgs.lock().await;
        assert_eq!(msgs.len(), 1);
        assert!(
            msgs[0]["text"]
                .as_str()
                .unwrap_or("")
                .contains("Alakir Alerts Connected")
        );
    }

    // 4. User workloads cannot bind `alerts/slack_webhook_url`.
    let mut evil = make_spec("evil-svc", "evil-v1", 1, "evil.local");
    evil.secrets
        .push(SecretName(ALERT_SLACK_WEBHOOK_SECRET.into()));
    let evil_res = cli.post_json("/v1/deploy", &evil).await;
    assert!(
        evil_res.is_err(),
        "user service binding alerts/* secret must be rejected"
    );

    // 5. Trigger a broken one-shot job -> fails -> fires Slack alert + /v1/alerts + _telemetry log.
    let broken_job = JobSpec {
        name: "nightly-billing".into(),
        app: None,
        environment: None,
        store_path: StorePath("/nix/store/broken-billing".into()),
        exec: vec!["bin/run".into()],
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
    };
    cli.post_json("/v1/jobs", &broken_job).await.unwrap();

    wait_until(&addr, &token, Duration::from_secs(5), |st| {
        st.state
            .jobs
            .values()
            .any(|j| j.spec.name == "nightly-billing" && matches!(j.status, JobStatus::Failed(_)))
    })
    .await;

    // Wait for alert evaluator to deliver Slack webhook & record in recent events.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let alerts: AlertsResponse = cli.get("/v1/alerts").await.unwrap();
        let has_recent = alerts.recent.iter().any(|e| {
            e.rule == AlertRule::JobFailed
                && e.kind == AlertEventKind::Firing
                && e.subject == "nightly-billing"
        });
        let has_slack = slack_msgs
            .lock()
            .await
            .iter()
            .any(|m| m["text"].as_str().unwrap_or("").contains("nightly-billing"));
        if has_recent && has_slack {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for job-failed Slack alert (has_recent={has_recent}, has_slack={has_slack})"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // 6. Verify alert event was also logged into `_telemetry` under service="_alerts".
    let logs: TelemetryLogsResponse = cli
        .get("/v1/telemetry/logs?service=_alerts&since_ns=0")
        .await
        .unwrap();
    assert!(
        logs.logs
            .iter()
            .any(|l| l.service == "_alerts" && l.body.contains("nightly-billing")),
        "expected _alerts telemetry log, got: {:?}",
        logs.logs
    );

    handle.shutdown().await.unwrap();
}
