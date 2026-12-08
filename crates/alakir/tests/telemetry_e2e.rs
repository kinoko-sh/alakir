mod common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use alakir::api::{ApiClient, StreamReadResponse};
use alakir::config::NodeConfig;
use alakir::daemon::spawn_daemon_with_ingress;
use alakir::ingress::IngressConfig;
use alakir::runtime::mock::MockRuntime;
use alakir::telemetry::{
    ALAKIR_TRACE_ID_HEADER, OTLP_ALLOC_HEADER, TRACEPARENT_HEADER, TelemetryLog, TelemetrySpan,
    TraceContext, otlp,
};
use alakir::wg::mock::MockWgRuntime;
use alakir_core::types::{
    AllocObserved, Domain, Resources, Route, ServiceName, ServiceSpec, StorePath, UpdateStrategy,
};
use bytes::Bytes;
use common::{TempDir, engine_cfg, wait_until};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use prost::Message;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect()
}

#[tokio::test]
async fn test_telemetry_ingress_traceparent_otlp_proto_and_daemon_tracing() {
    let dir = TempDir::new("telemetry-e2e");
    let cfg = NodeConfig::init_cluster(
        &dir.0,
        "127.0.0.1:0".into(),
        "127.0.0.1:0".into(),
        None,
        BTreeMap::new(),
    )
    .unwrap();
    let api_token = cfg.api_token.clone().unwrap();

    // 1. Boot daemon with HTTP ingress enabled.
    let rt = Arc::new(MockRuntime::new());
    let ingress_cfg = IngressConfig {
        http_addr: Some("127.0.0.1:0".into()),
        https_addr: None,
        redirect_https: false,
        backend_host_override: Some("127.0.0.1".into()),
        cert_issuer: None,
        temporal_addr: None,
        tailscale: None,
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
    let otlp_addr = handle.otlp_addr;
    let client = ApiClient::new(&api_addr).with_token(Some(api_token.clone()));

    wait_until(&api_addr, &api_token, Duration::from_secs(5), |st| {
        st.is_leader
    })
    .await;

    // 2. Deploy a Nix service routed at `app.test/`.
    let spec = ServiceSpec {
        name: ServiceName("demo-svc".into()),
        app: None,
        environment: None,
        store_path: StorePath("/nix/store/demo-svc".into()),
        bundle_digest: None,
        exec: vec!["bin/demo-svc".into()],
        replicas: 1,
        routes: vec![Route {
            host: Domain("app.test".into()),
            path_prefix: "/".into(),
            auth: None,
        }],
        healthcheck: None,
        resources: Resources {
            memory_mb: 64,
            cpu_millicores: 100,
        },
        env: BTreeMap::new(),
        secrets: Vec::new(),
        secret_env: BTreeMap::new(),
        databases: Vec::new(),
        placement: BTreeMap::new(),
        strategy: UpdateStrategy::Rolling,
        internal_port: None,
        pre_deploy: None,
        capabilities: None,
        internal_ci: false,
    };
    let _: serde_json::Value = client.post("/v1/deploy", &spec).await.unwrap();

    // Wait for allocation to start and become healthy.
    wait_until(&api_addr, &api_token, Duration::from_secs(5), |st| {
        st.state
            .allocs
            .values()
            .any(|a| a.service.0 == "demo-svc" && a.observed == AllocObserved::Healthy)
    })
    .await;

    let alloc = common::get_state(&api_addr, &api_token)
        .await
        .state
        .allocs
        .values()
        .find(|a| a.service.0 == "demo-svc")
        .unwrap()
        .clone();
    let alloc_id = alloc.id;

    // 3. Bind a real HTTP backend on `alloc.port` capturing incoming W3C `traceparent`!
    let backend_listener = TcpListener::bind(("127.0.0.1", alloc.port)).await.unwrap();
    let captured_tp: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    {
        let cap = captured_tp.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = backend_listener.accept().await {
                let cap = cap.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let cap = cap.clone();
                        async move {
                            if let Some(tp) = req
                                .headers()
                                .get(TRACEPARENT_HEADER)
                                .and_then(|v| v.to_str().ok())
                            {
                                *cap.lock().await = Some(tp.to_string());
                            }
                            Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from_static(b"hello-traced")))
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
    }
    let snap_units = rt.snapshot();
    let started_spec = &snap_units
        .get(&alloc_id)
        .expect("unit started in MockRuntime")
        .alloc
        .spec;
    assert_eq!(
        started_spec
            .env
            .get("OTEL_EXPORTER_OTLP_ENDPOINT")
            .map(String::as_str),
        Some(format!("http://{otlp_addr}").as_str())
    );
    assert_eq!(
        started_spec
            .env
            .get("OTEL_SERVICE_NAME")
            .map(String::as_str),
        Some("demo-svc")
    );
    let otlp_hdr = started_spec
        .env
        .get("OTEL_EXPORTER_OTLP_HEADERS")
        .expect("OTEL_EXPORTER_OTLP_HEADERS injected")
        .clone();
    let alloc_token = otlp_hdr
        .strip_prefix(&format!("{OTLP_ALLOC_HEADER}="))
        .expect("x-alakir-alloc header")
        .to_string();

    // 4. Send an HTTP request through Edge Ingress and confirm `x-alakir-trace-id` + upstream `traceparent`!
    let mut tcp = TcpStream::connect(ingress_addr).await.unwrap();
    tcp.write_all(b"GET /hello HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw_resp = Vec::new();
    tcp.read_to_end(&mut raw_resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&raw_resp);
    assert!(
        resp_str.contains("200 OK"),
        "unexpected ingress resp: {resp_str}"
    );
    assert!(resp_str.contains("hello-traced"));

    let resp_trace_id = resp_str
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case(ALAKIR_TRACE_ID_HEADER)
                .then(|| v.trim().to_string())
        })
        .expect("x-alakir-trace-id header missing on ingress response");

    let upstream_tp = captured_tp
        .lock()
        .await
        .clone()
        .expect("backend did not receive traceparent");
    let parsed_tp = TraceContext::parse_traceparent(&upstream_tp).expect("valid W3C traceparent");
    assert_eq!(parsed_tp.trace_id, resp_trace_id);

    // 5. Push a child OTLP/HTTP protobuf span + log from `demo-svc` using its auto-injected HMAC token!
    let child_span_id = "1122334455667788";
    let otlp_now = alakir::telemetry::now_ns();
    let trace_req = otlp::ExportTraceServiceRequest {
        resource_spans: vec![otlp::ResourceSpans {
            resource: None,
            scope_spans: vec![otlp::ScopeSpans {
                spans: vec![otlp::Span {
                    trace_id: hex_to_bytes(&parsed_tp.trace_id),
                    span_id: hex_to_bytes(child_span_id),
                    parent_span_id: hex_to_bytes(&parsed_tp.span_id),
                    name: "render_greeting".into(),
                    start_time_unix_nano: otlp_now,
                    end_time_unix_nano: otlp_now + 5_000_000,
                    attributes: vec![otlp::KeyValue {
                        key: "user.id".into(),
                        value: Some(otlp::AnyValue {
                            value: Some(otlp::any_value::Value::StringValue("u_42".into())),
                        }),
                    }],
                    links: Vec::new(),
                    status: Some(otlp::Status {
                        message: String::new(),
                        code: 1,
                    }),
                }],
            }],
        }],
    };
    let proto_bytes = trace_req.encode_to_vec();

    let send_otlp = |path: String, token: String, body: Vec<u8>| async move {
        let mut s = TcpStream::connect(otlp_addr).await.unwrap();
        let hdr = format!(
            "POST {path} HTTP/1.1\r\nHost: {otlp_addr}\r\nContent-Type: application/x-protobuf\r\n{OTLP_ALLOC_HEADER}: {token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        s.write_all(hdr.as_bytes()).await.unwrap();
        s.write_all(&body).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    };

    // Forged token must be rejected with 401!
    let bad = send_otlp(
        "/v1/traces".into(),
        "1:demo-svc:deadbeef".into(),
        proto_bytes.clone(),
    )
    .await;
    assert!(
        bad.starts_with("HTTP/1.1 401"),
        "expected 401 on forged OTLP token, got: {bad}"
    );

    // Valid per-alloc token succeeds!
    let ok_tr = send_otlp("/v1/traces".into(), alloc_token.clone(), proto_bytes).await;
    assert!(
        ok_tr.starts_with("HTTP/1.1 200"),
        "expected 200 on OTLP traces, got: {ok_tr}"
    );

    let log_req = otlp::ExportLogsServiceRequest {
        resource_logs: vec![otlp::ResourceLogs {
            resource: None,
            scope_logs: vec![otlp::ScopeLogs {
                log_records: vec![otlp::LogRecord {
                    time_unix_nano: otlp_now + 2_000_000,
                    severity_number: 9,
                    severity_text: "INFO".into(),
                    body: Some(otlp::AnyValue {
                        value: Some(otlp::any_value::Value::StringValue("greeted user".into())),
                    }),
                    attributes: Vec::new(),
                    trace_id: hex_to_bytes(&parsed_tp.trace_id),
                    span_id: hex_to_bytes(child_span_id),
                }],
            }],
        }],
    };
    let ok_lg = send_otlp("/v1/logs".into(), alloc_token, log_req.encode_to_vec()).await;
    assert!(
        ok_lg.starts_with("HTTP/1.1 200"),
        "expected 200 on OTLP logs, got: {ok_lg}"
    );

    // 6. Query `_telemetry` by `key=<trace_id>` and verify 3-hop chain:
    //    ingress root span -> demo-svc upstream HTTP span -> demo-svc OTLP child span + log!
    let rd: StreamReadResponse = client
        .get(&format!(
            "/v1/streams/_telemetry/read?key={resp_trace_id}&limit=50"
        ))
        .await
        .unwrap();
    let mut ingress_span_id: Option<String> = None;
    let mut saw_upstream_span = false;
    let mut saw_child_span = false;
    let mut saw_child_log = false;
    let mut spans_all = Vec::new();
    for r in &rd.records {
        let typ = r.tags.get("type").map(String::as_str);
        let payload = r.payload_utf8.as_deref().unwrap_or("");
        if typ == Some("span") {
            let sp: TelemetrySpan = serde_json::from_str(payload).unwrap();
            if sp.kind == "http" && sp.service == "ingress" && sp.parent_span_id.is_none() {
                ingress_span_id = Some(sp.span_id.clone());
            }
            if sp.kind == "otlp"
                && sp.service == "demo-svc"
                && sp.parent_span_id.as_deref() == Some(parsed_tp.span_id.as_str())
                && sp.name == "render_greeting"
            {
                saw_child_span = true;
            }
            spans_all.push(sp);
        } else if typ == Some("log") {
            let lg: TelemetryLog = serde_json::from_str(payload).unwrap();
            if lg.service == "demo-svc"
                && lg.body == "greeted user"
                && lg.span_id.as_deref() == Some(child_span_id)
            {
                saw_child_log = true;
            }
        }
    }
    let root_id = ingress_span_id.expect("missing ingress root span in _telemetry");
    for sp in &spans_all {
        if sp.kind == "http"
            && sp.service == "demo-svc"
            && sp.span_id == parsed_tp.span_id
            && sp.parent_span_id.as_deref() == Some(root_id.as_str())
        {
            saw_upstream_span = true;
        }
    }
    assert!(
        saw_upstream_span,
        "missing demo-svc upstream HTTP span parented to ingress span"
    );
    assert!(
        saw_child_span,
        "missing OTLP child span parented to upstream HTTP span"
    );
    assert!(saw_child_log, "missing OTLP correlated log in _telemetry");

    // 7. Verify daemon `tracing::info!` landed in `_telemetry` with source=daemon!
    let daemon_logs: StreamReadResponse = client
        .get("/v1/streams/_telemetry/read?tag=source:daemon&limit=50")
        .await
        .unwrap();
    assert!(
        daemon_logs.records.iter().any(|r| {
            r.payload_utf8
                .as_deref()
                .is_some_and(|p| p.contains("alakir daemon starting"))
        }),
        "expected daemon tracing::info! in _telemetry"
    );

    // 8. Verify operator query endpoints (`/v1/telemetry/{logs,traces,traces/<id>}`)!
    let tel_logs: alakir::telemetry::TelemetryLogsResponse = client
        .get(&format!("/v1/telemetry/logs?trace_id={resp_trace_id}"))
        .await
        .unwrap();
    assert!(tel_logs.logs.iter().any(|l| l.body == "greeted user"));

    let tel_traces: alakir::telemetry::TelemetryTracesResponse = client
        .get("/v1/telemetry/traces?service=demo-svc")
        .await
        .unwrap();
    assert!(
        tel_traces
            .traces
            .iter()
            .any(|t| t.trace_id == resp_trace_id && t.span_count >= 3),
        "expected trace {resp_trace_id} with >=3 spans in /v1/telemetry/traces"
    );

    let detail: alakir::telemetry::TraceDetailResponse = client
        .get(&format!("/v1/telemetry/traces/{resp_trace_id}"))
        .await
        .unwrap();
    assert_eq!(detail.trace_id, resp_trace_id);
    assert!(detail.spans.len() >= 3);
    assert!(detail.logs.iter().any(|l| l.body == "greeted user"));

    let _ = handle.shutdown().await;
}
