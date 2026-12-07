mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use alakir::api::{
    ApiClient, AppDeployRequest, AppDeployResponse, StreamAppendRequest, StreamAppendResponse,
    StreamGroupCommitRequest, StreamGroupCommitResponse, StreamGroupPollRequest,
    StreamGroupPollResponse, StreamReadResponse, StreamRecordJson, StreamsListResponse,
};
use alakir::cli::{JoinOpts, join_cluster};
use alakir::config::NodeConfig;
use alakir::daemon::spawn_daemon;
use alakir::http::http_request_unix;
use alakir::runtime::mock::MockRuntime;
use alakir::wg::mock::MockWgRuntime;
use alakir_core::capabilities::{Capabilities, StreamCapability, StreamOp};
use alakir_core::streams::{StreamMode, StreamSpec, TELEMETRY_STREAM};
use alakir_core::types::{
    NodeRole, NodeStatus, Resources, ServiceName, ServiceSpec, StorePath, UpdateStrategy,
};
use common::{TempDir, engine_cfg, free_local_addr, wait_until};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

#[tokio::test]
async fn test_streams_3node_durable_local_sse_groups_and_alloc_sock_e2e() {
    // Shared local file:// S3 target across all 3 nodes (exercises atomic If-Match / If-None-Match).
    let shared_s3 = TempDir::new("streams-shared-s3");
    // SAFETY: single test binary runs this test exclusively.
    unsafe {
        std::env::set_var(
            "ALAKIR_STREAMS_S3_TARGET",
            format!("file://{}", shared_s3.0.display()),
        );
        std::env::set_var("ALAKIR_STREAMS_BATCH_MS", "5");
        std::env::set_var("ALAKIR_STREAMS_LEASE_TTL_MS", "3000");
        std::env::set_var("ALAKIR_STREAMS_LOCAL_FLUSH_MS", "60000");
    }

    // 1. Bootstrap a 3-node cluster.
    let d1 = TempDir::new("st-n1");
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

    let rt1 = Arc::new(MockRuntime::new());
    let h1 = spawn_daemon(
        &d1.0,
        rt1.clone(),
        Arc::new(MockWgRuntime::new()),
        engine_cfg(),
    )
    .await
    .unwrap();
    let api1 = h1.api_addr.to_string();
    wait_until(&api1, &api_token, Duration::from_secs(5), |st| {
        st.is_leader && st.state.nodes.len() == 1
    })
    .await;

    let d2 = TempDir::new("st-n2");
    let d3 = TempDir::new("st-n3");
    let rt2 = Arc::new(MockRuntime::new());
    let rt3 = Arc::new(MockRuntime::new());
    let mut handles = vec![h1];
    let mut apis = vec![api1.clone()];

    for (idx, (d, rt)) in [(&d2, rt2), (&d3, rt3)].into_iter().enumerate() {
        let expected_nodes = idx + 2;
        let peer_addr = free_local_addr();
        join_cluster(JoinOpts {
            data_dir: d.0.clone(),
            leader_api: api1.clone(),
            token: join_token.clone(),
            role: NodeRole::Voter,
            api_addr: "127.0.0.1:0".into(),
            peer_addr,
            binary_cache: None,
            labels: BTreeMap::new(),
        })
        .await
        .unwrap();
        let h = spawn_daemon(&d.0, rt, Arc::new(MockWgRuntime::new()), engine_cfg())
            .await
            .unwrap();
        let new_api = h.api_addr.to_string();
        apis.push(new_api.clone());
        handles.push(h);
        wait_until(&new_api, &api_token, Duration::from_secs(8), |st| {
            st.state.nodes.len() == expected_nodes && st.leader_id.is_some()
        })
        .await;
    }

    wait_until(&apis[0], &api_token, Duration::from_secs(6), |st| {
        st.state.nodes.len() == 3
            && st
                .state
                .nodes
                .values()
                .all(|n| n.status == NodeStatus::Ready && n.labels.contains_key("_api_addr"))
    })
    .await;

    let c1 = ApiClient::new(&apis[0]).with_token(Some(api_token.clone()));
    let c2 = ApiClient::new(&apis[1]).with_token(Some(api_token.clone()));
    let c3 = ApiClient::new(&apis[2]).with_token(Some(api_token.clone()));

    // 2. Built-in `_telemetry` is listed out-of-the-box.
    let list: StreamsListResponse = c1.get("/v1/streams").await.unwrap();
    assert!(
        list.streams
            .iter()
            .any(|s| s.name.0 == TELEMETRY_STREAM && s.mode == StreamMode::Local)
    );

    // 3. Create a 2-partition Durable stream via unified AppDeployRequest + service with Produce-only cap!
    let deploy_req = AppDeployRequest {
        streams: vec![StreamSpec::durable("orders", 2)],
        services: vec![ServiceSpec {
            name: ServiceName("producer-svc".into()),
            app: None,
            environment: None,
            store_path: StorePath("/nix/store/dummy-producer".into()),
            bundle_digest: None,
            exec: vec!["bin/producer".into()],
            replicas: 1,
            routes: Vec::new(),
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
            capabilities: Some(Capabilities {
                streams: vec![StreamCapability::new("orders", vec![StreamOp::Produce])],
                ..Default::default()
            }),
            internal_ci: false,
        }],
        ..Default::default()
    };
    let deploy_resp: AppDeployResponse = c1.post("/v1/apps/deploy", &deploy_req).await.unwrap();
    assert!(deploy_resp.ok);
    assert_eq!(deploy_resp.streams, 1);

    // Wait for stream declaration to replicate across all 3 nodes.
    for api in &apis {
        wait_until(api, &api_token, Duration::from_secs(5), |st| {
            st.state
                .streams
                .contains_key(&alakir_core::types::StreamName("orders".into()))
        })
        .await;
    }

    // 4. Durable writes across ALL 3 nodes to partition 0: verify monotonic contiguous offsets & cross-node read-your-writes!
    for i in 0..9u64 {
        let client = match i % 3 {
            0 => &c1,
            1 => &c2,
            _ => &c3,
        };
        let mut tags = BTreeMap::new();
        tags.insert("kind".into(), "order".into());
        let resp: StreamAppendResponse = client
            .post(
                "/v1/streams/orders/append",
                &StreamAppendRequest {
                    partition: Some(0),
                    key: Some(format!("ord-{i}")),
                    tags,
                    payload_utf8: Some(format!("payload-{i}")),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(resp.partition, 0);
        assert_eq!(resp.offsets, vec![i]);

        // Immediate cross-node read-your-writes on a DIFFERENT node!
        let reader = match (i + 1) % 3 {
            0 => &c1,
            1 => &c2,
            _ => &c3,
        };
        let rd: StreamReadResponse = reader
            .get("/v1/streams/orders/read?partition=0&from_offset=0&limit=50")
            .await
            .unwrap();
        assert_eq!(rd.next_offset, Some(i + 1));
        assert_eq!(rd.records.len(), (i + 1) as usize);
        assert_eq!(
            rd.records[i as usize].payload_utf8.as_deref(),
            Some(format!("payload-{i}").as_str())
        );
    }

    // Also append to partition 1 so competing consumer-group leases can claim both partitions.
    let p1_resp: StreamAppendResponse = c2
        .post(
            "/v1/streams/orders/append",
            &StreamAppendRequest {
                partition: Some(1),
                key: Some("ord-p1".into()),
                payload_utf8: Some("p1-msg".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(p1_resp.partition, 1);
    assert_eq!(p1_resp.offsets, vec![0]);

    // 5. Consumer group competing-worker lease claim + monotonic commit!
    let poll_a: StreamGroupPollResponse = c1
        .post(
            "/v1/streams/orders/groups/billing/poll",
            &StreamGroupPollRequest {
                consumer_id: "worker-a".into(),
                partition: None,
                limit: Some(5),
                lease_ttl_ms: Some(10_000),
            },
        )
        .await
        .unwrap();
    let poll_b: StreamGroupPollResponse = c3
        .post(
            "/v1/streams/orders/groups/billing/poll",
            &StreamGroupPollRequest {
                consumer_id: "worker-b".into(),
                partition: None,
                limit: Some(5),
                lease_ttl_ms: Some(10_000),
            },
        )
        .await
        .unwrap();
    assert_ne!(
        poll_a.partition, poll_b.partition,
        "two competing consumers must claim distinct partitions via Chubby Leases"
    );

    let commit_hi: StreamGroupCommitResponse = c2
        .post(
            "/v1/streams/orders/groups/billing/commit",
            &StreamGroupCommitRequest {
                partition: 0,
                next_offset: 6,
            },
        )
        .await
        .unwrap();
    assert_eq!(commit_hi.committed_offset, 6);

    // Regressing commit (3 < 6) must remain monotonic at 6!
    let commit_lo: StreamGroupCommitResponse = c1
        .post(
            "/v1/streams/orders/groups/billing/commit",
            &StreamGroupCommitRequest {
                partition: 0,
                next_offset: 3,
            },
        )
        .await
        .unwrap();
    assert_eq!(commit_lo.committed_offset, 6);

    // 6. ALAKIR_SOCK capability enforcement: produce allowed, consume denied (403)!
    wait_until(&apis[0], &api_token, Duration::from_secs(5), |st| {
        st.state
            .allocs
            .values()
            .any(|a| a.service.0 == "producer-svc")
    })
    .await;
    let st = common::get_state(&apis[0], &api_token).await;
    let alloc = st
        .state
        .allocs
        .values()
        .find(|a| a.service.0 == "producer-svc")
        .unwrap();
    let node_dir = match alloc.node_id.0 {
        1 => &d1.0,
        2 => &d2.0,
        _ => &d3.0,
    };
    let sock_path = alakir::alloc_sock::AllocSockManager::new(node_dir)
        .unwrap()
        .socket_path(alloc.id);
    // Wait briefly for the owning node to bind the allocation socket.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while !sock_path.exists() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        sock_path.exists(),
        "expected ALAKIR_SOCK at {}",
        sock_path.display()
    );

    let produce_body = serde_json::to_vec(&StreamAppendRequest {
        partition: Some(0),
        key: Some("from-sock".into()),
        payload_utf8: Some("hello-sock".into()),
        ..Default::default()
    })
    .unwrap();
    let ok_resp = http_request_unix(
        &sock_path,
        "POST",
        "/v1/streams/orders/append",
        Some(&produce_body),
    )
    .await
    .unwrap();
    assert_eq!(ok_resp.status, 200, "declared Produce cap should succeed");

    let denied_read = http_request_unix(
        &sock_path,
        "GET",
        "/v1/streams/orders/read?partition=0",
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        denied_read.status, 403,
        "undeclared Consume cap must be 403"
    );

    // 7. Local `_telemetry` cluster-wide reads + S3 flush + key bloom lookup + live cluster-wide SSE tail!
    // Open SSE tail on Node 1 BEFORE producing on Node 2 & Node 3!
    let mut sse_stream = TcpStream::connect(&apis[0]).await.unwrap();
    let sse_req = format!(
        "GET /v1/streams/_telemetry/tail?key=trace-xyz HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        apis[0], api_token
    );
    sse_stream.write_all(sse_req.as_bytes()).await.unwrap();
    let mut sse_reader = BufReader::new(sse_stream);
    let mut hdr_line = String::new();
    loop {
        hdr_line.clear();
        sse_reader.read_line(&mut hdr_line).await.unwrap();
        if hdr_line == "\r\n" || hdr_line == "\n" {
            break;
        }
    }
    tokio::time::sleep(Duration::from_millis(120)).await;

    for (idx, client) in [&c1, &c2, &c3].iter().enumerate() {
        let mut tags = BTreeMap::new();
        tags.insert("service".into(), format!("svc-{}", idx + 1));
        let _: StreamAppendResponse = client
            .post(
                "/v1/streams/_telemetry/append",
                &StreamAppendRequest {
                    key: Some("trace-xyz".into()),
                    tags,
                    payload_utf8: Some(format!("span-from-node-{}", idx + 1)),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let _: serde_json::Value = client
            .post("/v1/streams/_telemetry/flush", &serde_json::json!({}))
            .await
            .unwrap();
    }

    // SSE tail on Node 1 should receive all 3 live records across the cluster!
    let mut sse_seen: BTreeSet<String> = BTreeSet::new();
    let sse_deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while sse_seen.len() < 3 && tokio::time::Instant::now() < sse_deadline {
        let mut line = String::new();
        let read_res =
            tokio::time::timeout(Duration::from_secs(1), sse_reader.read_line(&mut line)).await;
        if let Ok(Ok(n)) = read_res
            && n > 0
            && let Some(data) = line.strip_prefix("data: ")
            && let Ok(rec) = serde_json::from_str::<StreamRecordJson>(data.trim())
            && let Some(body) = rec.payload_utf8
        {
            sse_seen.insert(body);
        }
    }
    assert_eq!(
        sse_seen.len(),
        3,
        "cluster-wide SSE tail missed records: {sse_seen:?}"
    );

    // Cluster-wide read by key=trace-xyz merges all 3 nodes.
    let cluster_rd: StreamReadResponse = c1
        .get("/v1/streams/_telemetry/read?key=trace-xyz&limit=50")
        .await
        .unwrap();
    assert_eq!(cluster_rd.records.len(), 3);

    for h in handles {
        let _ = h.shutdown().await;
    }
}
