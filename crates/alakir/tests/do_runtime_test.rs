//! End-to-end tests of the Elm-Wasm Durable Object runtime (`WasmActorEngine` + `DoRuntime`
//! + `DoShardManager`) running the real compiled `alakir_do_actors.wasm` bundle!

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use alakir::cas::CasStore;
use alakir::do_runtime::{
    DoClusterBridge, DoExecError, DoRouteError, DoRuntime, WasmActorEngine, WasmExecError,
};
use alakir::do_shard::{DoShardManager, DoShardProposalResult};
use alakir::peer::PeerTransport;
use alakir::pg_archive::ArchiveTarget;
use alakir::runtime::BoxFuture;
use alakir::tls::{ClusterCa, build_mtls_client_config, build_mtls_server_config};
use alakir_core::do_shard::{
    ObjectKey, ShardCmd, ShardOutcome, initial_shard_ranges, shard_for_key,
};
use alakir_core::safekeeper::Lsn;
use alakir_core::types::{
    BlobRef, CasDigest, DoClassSpec, DoShardSpec, NodeId, ShardId, WorkerName, WorkerSpec,
};
use alakir_sdk::{EffectOutput, HttpRequest};
use tokio::sync::{Mutex, mpsc, watch};

fn load_actors_wasm() -> Vec<u8> {
    if let Ok(explicit) = std::env::var("ALAKIR_DO_ACTORS_WASM") {
        return std::fs::read(&explicit).expect("read ALAKIR_DO_ACTORS_WASM");
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
    let wasm_path =
        workspace_root.join("target/wasm32-unknown-unknown/release/alakir_do_actors.wasm");
    if !wasm_path.is_file() {
        let status = std::process::Command::new("cargo")
            .args([
                "build",
                "-p",
                "alakir-do-actors",
                "--target",
                "wasm32-unknown-unknown",
                "--release",
            ])
            .current_dir(workspace_root)
            .status()
            .expect("spawn cargo build wasm32");
        assert!(status.success(), "building alakir-do-actors wasm failed");
    }
    std::fs::read(&wasm_path).expect("read compiled alakir_do_actors.wasm")
}

struct LocalTestBridge {
    node_id: NodeId,
    worker: WorkerSpec,
    extra_workers: BTreeMap<WorkerName, WorkerSpec>,
    shards_spec: BTreeMap<ShardId, DoShardSpec>,
    mgr: Arc<Mutex<DoShardManager>>,
    cas: Arc<CasStore>,
    transport: Arc<PeerTransport>,
    slow_fetch_calls: Arc<AtomicUsize>,
    detached_fetch_calls: Arc<AtomicUsize>,
}

impl DoClusterBridge for LocalTestBridge {
    fn node_id(&self) -> NodeId {
        self.node_id
    }

    fn get_worker(&self, name: &WorkerName) -> Option<(u64, WorkerSpec)> {
        if *name == self.worker.name {
            Some((1, self.worker.clone()))
        } else {
            self.extra_workers.get(name).cloned().map(|w| (1, w))
        }
    }

    fn shard_for(&self, key: &ObjectKey) -> Option<ShardId> {
        shard_for_key(&self.shards_spec, key)
    }

    fn propose<'a>(
        &'a self,
        shard: ShardId,
        cmd: ShardCmd,
    ) -> BoxFuture<'a, Result<ShardOutcome, DoRouteError>> {
        Box::pin(async move {
            let rx = {
                let mut guard = self.mgr.lock().await;
                guard.propose(shard, cmd, &self.transport)
            };
            match rx {
                Ok(rx) => match rx.await {
                    Ok(DoShardProposalResult::Applied(out)) => Ok(out),
                    Ok(DoShardProposalResult::NotLeader { leader_id }) => {
                        Err(DoRouteError::NotLeader {
                            shard,
                            leader_hint: leader_id,
                        })
                    }
                    Ok(DoShardProposalResult::Error(e)) => Err(DoRouteError::Unavailable(e)),
                    Err(_) => Err(DoRouteError::Unavailable("proposal canceled".into())),
                },
                Err(DoShardProposalResult::NotLeader { leader_id }) => {
                    Err(DoRouteError::NotLeader {
                        shard,
                        leader_hint: leader_id,
                    })
                }
                Err(DoShardProposalResult::Error(e)) => Err(DoRouteError::Unavailable(e)),
                Err(DoShardProposalResult::Applied(out)) => Ok(out),
            }
        })
    }

    fn read_state<'a>(
        &'a self,
        shard: ShardId,
        key: &'a ObjectKey,
        lsn: Option<Lsn>,
    ) -> BoxFuture<'a, io::Result<(Lsn, Vec<u8>)>> {
        Box::pin(async move { DoShardManager::read_state(&self.mgr, shard, key, lsn).await })
    }

    fn fetch_s3_lsn<'a>(
        &'a self,
        shard: ShardId,
        key: &'a ObjectKey,
    ) -> BoxFuture<'a, io::Result<Option<Lsn>>> {
        Box::pin(async move { DoShardManager::fetch_s3_lsn(&self.mgr, shard, key).await })
    }

    fn flush_object<'a>(
        &'a self,
        shard: ShardId,
        key: &'a ObjectKey,
    ) -> BoxFuture<'a, io::Result<Lsn>> {
        Box::pin(async move { DoShardManager::flush_object_to_s3(&self.mgr, shard, key).await })
    }

    fn evict_local_timeline<'a>(
        &'a self,
        shard: ShardId,
        key: &'a ObjectKey,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move { self.mgr.lock().await.evict_local_timeline(shard, key) })
    }

    fn delete_object_timeline<'a>(
        &'a self,
        shard: ShardId,
        key: &'a ObjectKey,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move { DoShardManager::delete_object_timeline(&self.mgr, shard, key).await })
    }

    fn enqueue_remote<'a>(
        &'a self,
        _target_shard: ShardId,
        _target_key: ObjectKey,
        _dedup: (ObjectKey, u64),
        _payload: BlobRef,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async { Err("all shards local in single-node test".into()) })
    }

    fn cas_get<'a>(&'a self, digest: &'a CasDigest) -> BoxFuture<'a, io::Result<Vec<u8>>> {
        Box::pin(async move { self.cas.get(digest).await })
    }

    fn cas_put<'a>(&'a self, bytes: Vec<u8>) -> BoxFuture<'a, io::Result<CasDigest>> {
        Box::pin(async move { self.cas.put(&bytes).await })
    }

    fn exec_http_fetch<'a>(
        &'a self,
        _worker: WorkerName,
        _method: String,
        url: String,
        _headers: BTreeMap<String, String>,
        _body: Vec<u8>,
        _timeout_ms: Option<u64>,
    ) -> BoxFuture<'a, EffectOutput> {
        let slow_calls = self.slow_fetch_calls.clone();
        let detached_calls = self.detached_fetch_calls.clone();
        Box::pin(async move {
            if url.contains("/slow") {
                slow_calls.fetch_add(1, Ordering::SeqCst);
                // Sleep > 750ms retry cooldown to prove `EffectFlight::Running` never duplicate-fires!
                tokio::time::sleep(Duration::from_millis(1_100)).await;
            } else if url.contains("/detached") {
                detached_calls.fetch_add(1, Ordering::SeqCst);
            }
            EffectOutput::Http {
                status: 200,
                headers: BTreeMap::new(),
                body: format!("fetched:{url}").into_bytes(),
            }
        })
    }

    fn exec_query_db<'a>(
        &'a self,
        db: String,
        _branch: Option<String>,
        sql: String,
        params: Vec<alakir_sdk::SqlParam>,
    ) -> BoxFuture<'a, EffectOutput> {
        Box::pin(async move {
            let bound = alakir::neon_compute::substitute_typed_sql_params(&sql, &params);
            EffectOutput::DbRows {
                columns: vec!["word".into(), "gloss".into()],
                rows: vec![vec![Some(db), Some(bound)]],
            }
        })
    }
}

#[tokio::test]
async fn test_elm_wasm_actors_updates_views_effects_alarms_cross_shard_and_fuel_isolation() {
    let wasm_bytes = load_actors_wasm();
    let tmp = std::env::temp_dir().join(format!("alakir-do-rt-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let node_id = NodeId(1);
    let mut shards_spec = BTreeMap::new();
    for (sid, start_hash, end_hash) in initial_shard_ranges(4) {
        shards_spec.insert(
            sid,
            DoShardSpec {
                id: sid,
                start_hash,
                end_hash,
                members: vec![node_id],
            },
        );
    }

    let ca = ClusterCa::generate().unwrap();
    let cert = ca.issue_node_cert(node_id).unwrap();
    let (in_tx, _in_rx) = mpsc::channel(16);
    let (sd_tx, sd_rx) = watch::channel(false);
    let (transport, _) = PeerTransport::bind(
        "127.0.0.1:0",
        build_mtls_server_config(&ca.cert_pem, &cert).unwrap(),
        build_mtls_client_config(&ca.cert_pem, &cert).unwrap(),
        in_tx,
        sd_rx,
    )
    .await
    .unwrap();
    let transport = Arc::new(transport);

    let mut mgr = DoShardManager::new(node_id, tmp.join("n1"));
    let s3_root = tmp.join("s3");
    mgr.reconcile_shards(&shards_spec, |sid| {
        ArchiveTarget::file(s3_root.join(format!("shard-{}", sid.0)))
    });
    // Single-node shards elect themselves leader on tick!
    for _ in 0..40 {
        mgr.tick_all(&transport);
    }
    for sid in shards_spec.keys() {
        assert!(mgr.is_shard_leader(*sid));
    }
    let mgr = Arc::new(Mutex::new(mgr));

    let cas = Arc::new(CasStore::new(
        ArchiveTarget::file(tmp.join("cas-s3")),
        tmp.join("cas-cache"),
        64 * 1024 * 1024,
    ));
    let wasm_len = wasm_bytes.len() as u64;
    let wasm_digest = cas.put(&wasm_bytes).await.unwrap();

    // Seed a static asset `/index.html` + manifest JSON into CAS for `Cmd::ReadAsset`.
    let html_digest = cas.put(b"<h1>Alakir Edge</h1>").await.unwrap();
    let manifest_json = serde_json::json!({
        "/index.html": {
            "digest": html_digest.0,
            "content_type": "text/html; charset=utf-8"
        }
    });
    let assets_digest = cas
        .put(&serde_json::to_vec(&manifest_json).unwrap())
        .await
        .unwrap();

    let mut env = BTreeMap::new();
    env.insert("APP_SECRET".into(), "s3cr3t-v1".into());
    let worker = WorkerSpec {
        name: WorkerName("demo".into()),
        app: None,
        environment: None,
        runtime: Default::default(),
        wasm_digest: wasm_digest.clone(),
        wasm_len,
        assets_digest: Some(assets_digest),
        routes: Vec::new(),
        do_classes: vec![
            DoClassSpec {
                name: "Workflow".into(),
                idle_hibernate_ms: 5_000,
                max_fuel: 2_000_000, // bounded fuel so /runaway traps quickly!
                max_memory_mb: 16,
                workflow: true,
            },
            DoClassSpec::new("BankAccount"),
        ],
        env,
        secret_env: BTreeMap::new(),
        required_secrets: Vec::new(),
        databases: Vec::new(),
        max_fuel: None,
        max_memory_mb: None,
        reply_timeout_ms: None,
        capabilities: None,
        bindings: Default::default(),
    };

    let slow_fetch_calls = Arc::new(AtomicUsize::new(0));
    let detached_fetch_calls = Arc::new(AtomicUsize::new(0));
    let cas_verify = cas.clone();
    let bridge = Arc::new(LocalTestBridge {
        node_id,
        worker,
        extra_workers: BTreeMap::new(),
        shards_spec: shards_spec.clone(),
        mgr: mgr.clone(),
        cas,
        transport: transport.clone(),
        slow_fetch_calls: slow_fetch_calls.clone(),
        detached_fetch_calls: detached_fetch_calls.clone(),
    });
    let wasm_engine = Arc::new(WasmActorEngine::new().unwrap());
    let compiled = wasm_engine
        .get_or_compile(&wasm_digest, &wasm_bytes)
        .unwrap();
    assert_eq!(
        compiled.abi_version, 1,
        "alakir_do_actors must negotiate ABI v1 (CBOR)"
    );
    let rt = Arc::new(DoRuntime::new(wasm_engine, bridge));

    // 1. Stateless EdgeWorker (zero Raft writes).
    let edge_resp = rt
        .handle_stateless_worker(&WorkerName("demo".into()), HttpRequest::get(1, "/hello"))
        .await
        .unwrap();
    assert_eq!(edge_resp.status, 200);
    let edge_json: serde_json::Value = serde_json::from_slice(&edge_resp.body).unwrap();
    assert_eq!(edge_json["path"], "/hello");

    // 2. Workflow 1-RTT HTTP updates + lock-free `view` + `AT LSN` time-travel!
    let wf_key = ObjectKey::new("demo", "Workflow", "wf-1");
    let (lsn1, r1) = rt
        .handle_http_update(
            &wf_key,
            HttpRequest::post(0, "/inc", br#"{"seq":101}"#),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(lsn1, 1);
    assert_eq!(r1.status, 200);

    let (lsn2, _) = rt
        .handle_http_update(
            &wf_key,
            HttpRequest::post(0, "/inc", br#"{"seq":202}"#),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(lsn2, 2);

    let (view_lsn, view_resp) = rt
        .handle_view(&wf_key, HttpRequest::get(0, "/"), Some(1))
        .await
        .unwrap();
    assert_eq!(view_lsn, 1);
    let v1: serde_json::Value = serde_json::from_slice(&view_resp.unwrap().body).unwrap();
    assert_eq!(v1["count"], 1);
    assert_eq!(v1["seqs"], serde_json::json!([101]));

    // 3. Adversarial Wasm fuel-exhaustion containment (/runaway MUST fail with OutOfFuel,
    //    leave state intact at LSN 2, and keep DO fully responsive!).
    let trap = rt
        .handle_http_update(
            &wf_key,
            HttpRequest::post(0, "/runaway", b""),
            Duration::from_secs(2),
        )
        .await;
    assert!(
        matches!(trap, Err(DoExecError::Wasm(WasmExecError::OutOfFuel))),
        "expected OutOfFuel, got {trap:?}"
    );
    let (post_trap_lsn, post_trap_view) = rt
        .handle_view(&wf_key, HttpRequest::get(0, "/"), None)
        .await
        .unwrap();
    assert_eq!(post_trap_lsn, 2);
    let v2: serde_json::Value = serde_json::from_slice(&post_trap_view.unwrap().body).unwrap();
    assert_eq!(v2["count"], 2);

    // 4. Durable `Cmd::HttpFetch` workflow completing via `Msg::EffectResult` with deferred HTTP reply!
    let rt_pump = rt.clone();
    let mgr_pump = mgr.clone();
    let shards_list: Vec<ShardId> = shards_spec.keys().copied().collect();
    let wf_fut = rt.handle_http_update(
        &wf_key,
        HttpRequest::post(
            0,
            "/fetch",
            br#"{"url":"https://example.local/hook","defer_reply":true}"#,
        ),
        Duration::from_secs(3),
    );
    let pumper = tokio::spawn(async move {
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(25)).await;
            for &sid in &shards_list {
                let snap = mgr_pump.lock().await.shard_state(sid).cloned();
                if let Some(st) = snap {
                    rt_pump.pump_shard(sid, &st, DoRuntime::now_ms()).await;
                }
            }
        }
    });
    let (_, fetch_resp) = wf_fut.await.unwrap();
    assert_eq!(fetch_resp.status, 200);
    let wf_done: serde_json::Value = serde_json::from_slice(&fetch_resp.body).unwrap();
    assert_eq!(wf_done["status"], "done");
    assert_eq!(
        wf_done["fetch_result"],
        "200:fetched:https://example.local/hook"
    );
    pumper.abort();

    // 5. Durable Alarm firing AND rescheduling a follow-up alarm without clobbering!
    let now = DoRuntime::now_ms();
    let alarm_body = serde_json::to_vec(&serde_json::json!({
        "fire_at_ms": now + 10,
        "tag": "first",
        "reschedule_next_ms": now + 30
    }))
    .unwrap();
    let _ = rt
        .handle_http_update(
            &wf_key,
            HttpRequest::post(0, "/alarm", alarm_body),
            Duration::from_secs(2),
        )
        .await
        .unwrap();

    for step in 0..10 {
        let pump_now = now + 15 + step * 10;
        let sid = shard_for_key(&shards_spec, &wf_key).unwrap();
        let snap = mgr.lock().await.shard_state(sid).cloned().unwrap();
        rt.pump_shard(sid, &snap, pump_now).await;
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    let (_, alarm_view) = rt
        .handle_view(&wf_key, HttpRequest::get(0, "/"), None)
        .await
        .unwrap();
    let alarm_json: serde_json::Value = serde_json::from_slice(&alarm_view.unwrap().body).unwrap();
    assert_eq!(
        alarm_json["alarms_fired"],
        serde_json::json!(["first", "first-next"])
    );

    // 6. Cross-shard `Cmd::SendDo` BankAccount transfer (`acct-1` -> `acct-2`) + Conservation of Money!
    let a1 = ObjectKey::new("demo", "BankAccount", "acct-1");
    let a2 = ObjectKey::new("demo", "BankAccount", "acct-2");
    let tr_body = serde_json::to_vec(&serde_json::json!({
        "worker": "demo",
        "to_id": "acct-2",
        "amount": 250,
        "tx_id": "tx-001"
    }))
    .unwrap();
    let (_, tr_resp) = rt
        .handle_http_update(
            &a1,
            HttpRequest::post(0, "/transfer", tr_body),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(tr_resp.status, 200);

    // Pump all shards so `SendDo` delivers across shards and `acct-2` processes `Msg::Actor`!
    for _ in 0..12 {
        for &sid in shards_spec.keys() {
            let snap = mgr.lock().await.shard_state(sid).cloned().unwrap();
            rt.pump_shard(sid, &snap, DoRuntime::now_ms()).await;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let (_, v_a1) = rt
        .handle_view(&a1, HttpRequest::get(0, "/"), None)
        .await
        .unwrap();
    let (_, v_a2) = rt
        .handle_view(&a2, HttpRequest::get(0, "/"), None)
        .await
        .unwrap();
    let b1 = serde_json::from_slice::<serde_json::Value>(&v_a1.unwrap().body).unwrap()["balance"]
        .as_i64()
        .unwrap();
    let b2 = serde_json::from_slice::<serde_json::Value>(&v_a2.unwrap().body).unwrap()["balance"]
        .as_i64()
        .unwrap();
    assert_eq!(b1, 750);
    assert_eq!(b2, 1250);
    assert_eq!(b1 + b2, 2000, "Conservation of Money violated!");

    // 7. Hibernate & evict `wf_key` -> 0 active objects in its shard -> cold S3 wake preserves state!
    let wf_shard = shard_for_key(&shards_spec, &wf_key).unwrap();
    assert!(rt.hibernate_and_evict(&wf_key).await.unwrap());
    assert!(
        !mgr.lock()
            .await
            .shard_state(wf_shard)
            .unwrap()
            .objects
            .contains_key(&wf_key)
    );
    let (wake_lsn, wake_resp) = rt
        .handle_http_update(
            &wf_key,
            HttpRequest::post(0, "/inc", br#"{"seq":303}"#),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert!(wake_lsn > lsn2);
    let wake_json: serde_json::Value = serde_json::from_slice(&wake_resp.body).unwrap();
    assert_eq!(wake_json["count"], 3);
    assert_eq!(wake_json["seqs"], serde_json::json!([101, 202, 303]));

    // 8. Slice 11B: `Ctx` (`now_ms`, `uuid_v4`, `env`, structured `logs`).
    let (_, ctx_resp) = rt
        .handle_http_update(
            &wf_key,
            HttpRequest::post(0, "/ctx", b""),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    let ctx_json: serde_json::Value = serde_json::from_slice(&ctx_resp.body).unwrap();
    assert!(ctx_json["last_now_ms"].as_u64().unwrap() > 1_000_000_000_000);
    assert_eq!(ctx_json["last_uuid"].as_str().unwrap().len(), 36);
    assert_eq!(ctx_json["last_secret"], "s3cr3t-v1");
    let logs = rt.read_worker_logs(
        &WorkerName("demo".into()),
        50,
        Some("Workflow"),
        Some("wf-1"),
    );
    assert!(
        logs.iter().any(|l| l.message.contains("ctx check at")),
        "expected structured Ctx log in worker ring buffer: {logs:?}"
    );

    // 9. Slice 11B (P-DO-11): Single-flight `inflight_effects` — a 1.1s HttpFetch pumped every
    //    100ms (~15 ticks > 750ms cooldown!) MUST execute strictly ONCE!
    let slow_wf = ObjectKey::new("demo", "Workflow", "wf-slow");
    let slow_shard = shard_for_key(&shards_spec, &slow_wf).unwrap();
    let rt_pump = rt.clone();
    let mgr_pump = mgr.clone();
    let pump_task = tokio::spawn(async move {
        for _ in 0..22 {
            let snap = mgr_pump
                .lock()
                .await
                .shard_state(slow_shard)
                .cloned()
                .unwrap();
            rt_pump
                .pump_shard(slow_shard, &snap, DoRuntime::now_ms())
                .await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    let (_, slow_resp) = rt
        .handle_http_update(
            &slow_wf,
            HttpRequest::post(
                0,
                "/fetch",
                br#"{"url":"https://llm.local/slow","defer_reply":true,"timeout_ms":5000}"#,
            ),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
    let _ = pump_task.await;
    assert_eq!(slow_resp.status, 200);
    assert_eq!(
        slow_fetch_calls.load(Ordering::SeqCst),
        1,
        "slow HttpFetch MUST execute strictly once (no 750ms duplicate fire!)"
    );

    // 10. Slice 11B: Detached `HttpFetch` (`waitUntil`) executes & acks outbox without waking actor.
    let det_wf = ObjectKey::new("demo", "Workflow", "wf-detached");
    let det_shard = shard_for_key(&shards_spec, &det_wf).unwrap();
    let (_, det_resp) = rt
        .handle_http_update(
            &det_wf,
            HttpRequest::post(
                0,
                "/fetch",
                br#"{"url":"https://hook.local/detached","detached":true}"#,
            ),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(det_resp.status, 202);
    for _ in 0..8 {
        let snap = mgr.lock().await.shard_state(det_shard).cloned().unwrap();
        rt.pump_shard(det_shard, &snap, DoRuntime::now_ms()).await;
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert_eq!(detached_fetch_calls.load(Ordering::SeqCst), 1);
    let (_, det_view) = rt
        .handle_view(&det_wf, HttpRequest::get(0, "/"), None)
        .await
        .unwrap();
    let det_json: serde_json::Value = serde_json::from_slice(&det_view.unwrap().body).unwrap();
    assert_eq!(det_json["status"], "detached");
    assert!(det_json["fetch_result"].is_null());

    // 11. Slice 11B: Elixir `Cmd::CallDo` -> `Msg::Call` -> `Cmd::ReplyCall` & `Cmd::CastDo` -> `Msg::Cast`.
    let caller_wf = ObjectKey::new("demo", "Workflow", "wf-caller");
    let callee_wf = ObjectKey::new("demo", "Workflow", "wf-callee");
    let rt_pump2 = rt.clone();
    let mgr_pump2 = mgr.clone();
    let all_shards: Vec<ShardId> = shards_spec.keys().copied().collect();
    let pump_task2 = tokio::spawn(async move {
        for _ in 0..20 {
            for &sid in &all_shards {
                let snap = mgr_pump2.lock().await.shard_state(sid).cloned().unwrap();
                rt_pump2.pump_shard(sid, &snap, DoRuntime::now_ms()).await;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    });
    let call_body = serde_json::json!({
        "target": { "worker": "demo", "class": "BankAccount", "id": "acct-2" },
        "payload": r#"{"op":"balance"}"#,
        "timeout_ms": 3000
    });
    let (_, call_resp) = rt
        .handle_http_update(
            &caller_wf,
            HttpRequest::post(0, "/call", serde_json::to_vec(&call_body).unwrap()),
            Duration::from_secs(3),
        )
        .await
        .unwrap();
    assert_eq!(call_resp.status, 200);
    let call_json: serde_json::Value = serde_json::from_slice(&call_resp.body).unwrap();
    assert_eq!(call_json["fetch_result"], r#"reply:{"balance":1250}"#);

    let cast_body = serde_json::json!({
        "target": { "worker": "demo", "class": "Workflow", "id": "wf-callee" },
        "payload": "hello-cast"
    });
    let (_, cast_resp) = rt
        .handle_http_update(
            &caller_wf,
            HttpRequest::post(0, "/cast", serde_json::to_vec(&cast_body).unwrap()),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(cast_resp.status, 200);
    let _ = pump_task2.await;
    let (_, callee_view) = rt
        .handle_view(&callee_wf, HttpRequest::get(0, "/"), None)
        .await
        .unwrap();
    let callee_json: serde_json::Value =
        serde_json::from_slice(&callee_view.unwrap().body).unwrap();
    assert_eq!(
        callee_json["casts_received"],
        serde_json::json!(["hello-cast"])
    );

    // 12. Slice 11B (P-DO-12): `Cmd::DestroySelf` replies 200, drains final CastDo, then purges DO!
    let eph_wf = ObjectKey::new("demo", "Workflow", "wf-ephemeral");
    let eph_shard = shard_for_key(&shards_spec, &eph_wf).unwrap();
    let destroy_body = serde_json::json!({
        "notify_target": { "worker": "demo", "class": "Workflow", "id": "wf-callee" },
        "notify_payload": "goodbye-ephemeral"
    });
    let (_, dest_resp) = rt
        .handle_http_update(
            &eph_wf,
            HttpRequest::post(0, "/destroy", serde_json::to_vec(&destroy_body).unwrap()),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(dest_resp.status, 200);
    for _ in 0..15 {
        for &sid in shards_spec.keys() {
            let snap = mgr.lock().await.shard_state(sid).cloned().unwrap();
            rt.pump_shard(sid, &snap, DoRuntime::now_ms()).await;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        !mgr.lock()
            .await
            .shard_state(eph_shard)
            .unwrap()
            .objects
            .contains_key(&eph_wf),
        "destroyed DO must be purged from ShardState.objects once outbox drains"
    );
    let (_, callee_view2) = rt
        .handle_view(&callee_wf, HttpRequest::get(0, "/"), None)
        .await
        .unwrap();
    let callee_json2: serde_json::Value =
        serde_json::from_slice(&callee_view2.unwrap().body).unwrap();
    assert_eq!(
        callee_json2["casts_received"],
        serde_json::json!(["hello-cast", "goodbye-ephemeral"])
    );

    // 13. Slice 11C: Multi-turn Request Worker (0 Raft writes on worker!) concurrently executing
    //     `CallDo` + parameterized `QueryDb` + `ReadAsset` + `CasPut` in a single HTTP request!
    let mut orch_req = HttpRequest::get(0, "/orchestrate");
    orch_req.query.insert("q".into(), "neko".into());
    let orch_resp = rt
        .handle_stateless_worker(&WorkerName("demo".into()), orch_req)
        .await
        .unwrap();
    assert_eq!(orch_resp.status, 200);
    let orch_json: serde_json::Value = serde_json::from_slice(&orch_resp.body).unwrap();
    assert_eq!(orch_json["balance"], r#"{"balance":1250}"#);
    assert_eq!(
        orch_json["db_rows"],
        serde_json::json!([[
            "dict",
            "SELECT word, gloss FROM entries WHERE reading = 'neko'"
        ]])
    );
    assert_eq!(orch_json["asset"], "<h1>Alakir Edge</h1>");
    assert_eq!(orch_json["asset_ct"], "text/html; charset=utf-8");
    let put_digest = CasDigest(orch_json["cas_digest"].as_str().unwrap().to_string());
    assert!(put_digest.is_valid());
    assert_eq!(
        cas_verify.get(&put_digest).await.unwrap(),
        b"edge-cas-payload"
    );

    let _ = sd_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp);
}

struct PinTestActor;

impl alakir::do_runtime::NativeWorker for PinTestActor {
    fn step(&self, input: &alakir_sdk::StepInput) -> Result<alakir_sdk::StepOutput, String> {
        use alakir_sdk::{Cmd, HttpResponse, Msg, StepOutput};
        let Msg::Http(req) = &input.msg else {
            return Ok(StepOutput {
                state: input.state.clone(),
                cmds: vec![],
                logs: vec![],
            });
        };
        let digest = String::from_utf8_lossy(&req.body).to_string();
        let mut cmds = vec![Cmd::ReplyHttp {
            req_id: req.id,
            response: HttpResponse::text(200, "ok"),
        }];
        match req.path.as_str() {
            "/pin" => cmds.push(Cmd::CasPin { digest }),
            "/unpin" => cmds.push(Cmd::CasUnpin { digest }),
            "/destroy" => cmds.push(Cmd::DestroySelf),
            _ => {}
        }
        Ok(StepOutput {
            state: input.state.clone(),
            cmds,
            logs: vec![],
        })
    }

    fn view(&self, _input: &alakir_sdk::ViewInput) -> Result<alakir_sdk::ViewOutput, String> {
        Ok(alakir_sdk::ViewOutput {
            response: Some(alakir_sdk::HttpResponse::text(200, "ok")),
            logs: vec![],
        })
    }
}

#[tokio::test]
async fn do_cas_pin_unpin_gc_survival_and_cap_denial() {
    let tmp = std::env::temp_dir().join(format!(
        "alakir-cas-pin-test-{}-{}",
        std::process::id(),
        DoRuntime::now_ms()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    let node_id = NodeId(1);
    let mut shards_spec = BTreeMap::new();
    for (id, start_hash, end_hash) in initial_shard_ranges(4) {
        shards_spec.insert(
            id,
            DoShardSpec {
                id,
                start_hash,
                end_hash,
                members: vec![node_id],
            },
        );
    }

    let ca = ClusterCa::generate().unwrap();
    let cert = ca.issue_node_cert(node_id).unwrap();
    let (in_tx, _in_rx) = mpsc::channel(16);
    let (sd_tx, sd_rx) = watch::channel(false);
    let (transport, _) = PeerTransport::bind(
        "127.0.0.1:0",
        build_mtls_server_config(&ca.cert_pem, &cert).unwrap(),
        build_mtls_client_config(&ca.cert_pem, &cert).unwrap(),
        in_tx,
        sd_rx,
    )
    .await
    .unwrap();
    let transport = Arc::new(transport);

    let mut mgr = DoShardManager::new(node_id, tmp.join("n1"));
    let s3_root = tmp.join("s3");
    mgr.reconcile_shards(&shards_spec, |sid| {
        ArchiveTarget::file(s3_root.join(format!("shard-{}", sid.0)))
    });
    for _ in 0..40 {
        mgr.tick_all(&transport);
    }
    let mgr = Arc::new(Mutex::new(mgr));

    let cas = Arc::new(CasStore::new(
        ArchiveTarget::file(tmp.join("cas-s3")),
        tmp.join("cas-lru"),
        8 * 1024 * 1024,
    ));
    let pinned_digest = cas.put(b"repo-leaf-bytes").await.unwrap();
    let orphan_digest = cas.put(b"orphan-bytes").await.unwrap();

    let mut ro_caps = alakir_core::capabilities::Capabilities::default();
    ro_caps.cas.push(alakir_core::capabilities::CasOp::Read);
    let mut rw_caps = alakir_core::capabilities::Capabilities::default();
    rw_caps.cas.push(alakir_core::capabilities::CasOp::Read);
    rw_caps.cas.push(alakir_core::capabilities::CasOp::Write);

    let mk_spec = |name: &str, caps: alakir_core::capabilities::Capabilities| WorkerSpec {
        name: WorkerName(name.into()),
        runtime: Default::default(),
        wasm_digest: CasDigest::default(),
        wasm_len: 0,
        assets_digest: None,
        routes: Vec::new(),
        do_classes: vec![DoClassSpec::new("Repo")],
        env: BTreeMap::new(),
        secret_env: BTreeMap::new(),
        required_secrets: Vec::new(),
        databases: Vec::new(),
        max_fuel: None,
        max_memory_mb: None,
        reply_timeout_ms: Some(5_000),
        capabilities: Some(caps),
        bindings: Default::default(),
        app: None,
        environment: None,
    };

    let rw_spec = mk_spec("pin_rw", rw_caps);
    let ro_spec = mk_spec("pin_ro", ro_caps);
    let mut extra_workers = BTreeMap::new();
    extra_workers.insert(ro_spec.name.clone(), ro_spec);

    let bridge = Arc::new(LocalTestBridge {
        node_id,
        worker: rw_spec,
        extra_workers,
        shards_spec,
        mgr: mgr.clone(),
        cas: cas.clone(),
        transport,
        slow_fetch_calls: Arc::new(AtomicUsize::new(0)),
        detached_fetch_calls: Arc::new(AtomicUsize::new(0)),
    });
    let wasm = Arc::new(WasmActorEngine::new().unwrap());
    let rt = Arc::new(DoRuntime::new(wasm, bridge));
    rt.register_native_worker(WorkerName("pin_rw".into()), Arc::new(PinTestActor));
    rt.register_native_worker(WorkerName("pin_ro".into()), Arc::new(PinTestActor));

    // 1. Worker with only `CasOp::Read` MUST NOT pin blobs (capability fail-closed).
    let ro_key = ObjectKey::new("pin_ro", "Repo", "r1");
    let _ = rt
        .handle_http_update(
            &ro_key,
            HttpRequest::post(0, "/pin", pinned_digest.0.as_bytes()),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert!(
        !mgr.lock().await.all_cas_roots().contains(&pinned_digest),
        "read-only CAS worker must not be able to pin CAS blobs"
    );

    // 2. Worker with `CasOp::Write` pins `pinned_digest` -> survives `gc_sweep(grace=0)` while orphan is deleted!
    let rw_key = ObjectKey::new("pin_rw", "Repo", "r1");
    let _ = rt
        .handle_http_update(
            &rw_key,
            HttpRequest::post(0, "/pin", pinned_digest.0.as_bytes()),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    let roots = mgr.lock().await.all_cas_roots();
    assert!(roots.contains(&pinned_digest));
    let report = cas
        .gc_sweep(&roots, 0, DoRuntime::now_ms() + 1_000)
        .await
        .unwrap();
    assert_eq!(report.kept_roots, 1);
    assert_eq!(report.deleted, 1);
    assert_eq!(cas.get(&pinned_digest).await.unwrap(), b"repo-leaf-bytes");
    assert!(!cas.exists(&orphan_digest).await.unwrap());

    // 3. Unpinning releases the root -> next `gc_sweep(grace=0)` reclaims `pinned_digest`!
    let _ = rt
        .handle_http_update(
            &rw_key,
            HttpRequest::post(0, "/unpin", pinned_digest.0.as_bytes()),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    let roots_after = mgr.lock().await.all_cas_roots();
    assert!(!roots_after.contains(&pinned_digest));
    let report2 = cas
        .gc_sweep(&roots_after, 0, DoRuntime::now_ms() + 1_000)
        .await
        .unwrap();
    assert_eq!(report2.deleted, 1);
    assert!(!cas.exists(&pinned_digest).await.unwrap());

    // 4. Expand-and-contract check: legacy ShardState JSON without `cas_pins` deserializes cleanly.
    let mut legacy = serde_json::to_value(alakir_core::do_shard::ShardState::default()).unwrap();
    legacy.as_object_mut().unwrap().remove("cas_pins");
    let decoded: alakir_core::do_shard::ShardState = serde_json::from_value(legacy).unwrap();
    assert!(decoded.cas_pins.is_empty());

    let _ = sd_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn wasm_manifest_probe_and_logical_resource_bindings_work_end_to_end() {
    let wasm_bytes = load_actors_wasm();
    let engine = WasmActorEngine::new().expect("wasm engine");
    let manifest = engine
        .probe_manifest(&wasm_bytes)
        .expect("probe_manifest")
        .expect("alakir_do_actors must export alakir_manifest");
    assert!(manifest.default_worker);
    let class_names: Vec<&str> = manifest
        .do_classes
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert!(
        class_names.contains(&"BankAccount")
            && class_names.contains(&"LedgerAccount")
            && class_names.contains(&"Workflow")
            && class_names.contains(&"ElmCounter"),
        "expected manifest DO classes, got {class_names:?}"
    );

    let tmp = std::env::temp_dir().join(format!(
        "alakir-do-bindings-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let node_id = NodeId(1);
    let mut shards_spec = BTreeMap::new();
    for (sid, start_hash, end_hash) in initial_shard_ranges(4) {
        shards_spec.insert(
            sid,
            DoShardSpec {
                id: sid,
                start_hash,
                end_hash,
                members: vec![node_id],
            },
        );
    }
    let ca = ClusterCa::generate().unwrap();
    let cert = ca.issue_node_cert(node_id).unwrap();
    let (in_tx, _in_rx) = mpsc::channel(16);
    let (sd_tx, sd_rx) = watch::channel(false);
    let (transport, _) = PeerTransport::bind(
        "127.0.0.1:0",
        build_mtls_server_config(&ca.cert_pem, &cert).unwrap(),
        build_mtls_client_config(&ca.cert_pem, &cert).unwrap(),
        in_tx,
        sd_rx.clone(),
    )
    .await
    .unwrap();
    let transport = Arc::new(transport);

    let mut mgr = DoShardManager::new(node_id, tmp.join("n1"));
    let s3_root = tmp.join("s3");
    mgr.reconcile_shards(&shards_spec, |sid| {
        ArchiveTarget::file(s3_root.join(format!("shard-{}", sid.0)))
    });
    for _ in 0..40 {
        mgr.tick_all(&transport);
    }
    let mgr = Arc::new(Mutex::new(mgr));

    let cas = Arc::new(CasStore::new(
        ArchiveTarget::file(tmp.join("cas-s3")),
        tmp.join("cas-cache"),
        64 * 1024 * 1024,
    ));
    let wasm_digest = cas.put(&wasm_bytes).await.unwrap();
    let asset_digest = cas.put(b"<h1>hello</h1>").await.unwrap();
    let manifest_json = serde_json::json!({
        "/index.html": { "digest": asset_digest.0, "content_type": "text/html" }
    });
    let assets_digest = cas
        .put(&serde_json::to_vec(&manifest_json).unwrap())
        .await
        .unwrap();

    let mut caps = alakir_core::capabilities::Capabilities::default();
    caps.databases
        .push(alakir_core::types::DbName("dict-pr-42".into()));
    caps.dos
        .push(alakir_core::capabilities::DoCapability::all("BankAccount"));
    caps.dos
        .push(alakir_core::capabilities::DoCapability::all("ElmCounter"));
    caps.cas.push(alakir_core::capabilities::CasOp::Read);
    caps.cas.push(alakir_core::capabilities::CasOp::Write);

    let mut bindings = alakir_core::types::ResourceBindings::default();
    bindings.databases.insert(
        "logical_dict".into(),
        alakir_core::types::DbName("dict-pr-42".into()),
    );

    let worker = WorkerSpec {
        name: WorkerName("demo-pr-42".into()),
        runtime: Default::default(),
        wasm_digest,
        wasm_len: wasm_bytes.len() as u64,
        assets_digest: Some(assets_digest),
        routes: Vec::new(),
        do_classes: vec![
            DoClassSpec::new("BankAccount"),
            DoClassSpec::new("ElmCounter"),
        ],
        env: BTreeMap::new(),
        secret_env: BTreeMap::new(),
        required_secrets: Vec::new(),
        databases: vec![alakir_core::types::DbName("dict-pr-42".into())],
        max_fuel: None,
        max_memory_mb: None,
        reply_timeout_ms: None,
        capabilities: Some(caps),
        bindings,
        app: Some("demo".into()),
        environment: Some("pr-42".into()),
    };

    let bridge = Arc::new(LocalTestBridge {
        node_id,
        worker,
        extra_workers: BTreeMap::new(),
        shards_spec,
        mgr,
        cas,
        transport,
        slow_fetch_calls: Arc::new(AtomicUsize::new(0)),
        detached_fetch_calls: Arc::new(AtomicUsize::new(0)),
    });
    let rt = Arc::new(DoRuntime::new(Arc::new(engine), bridge.clone()));

    let mut req = HttpRequest::get(1, "/orchestrate");
    req.query.insert("worker".into(), "demo-pr-42".into());
    req.query.insert("db".into(), "logical_dict".into());
    let resp = rt
        .handle_stateless_worker(&WorkerName("demo-pr-42".into()), req)
        .await
        .expect("stateless orchestrate with logical DB binding");
    assert_eq!(resp.status, 200);
    let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(
        body["db_rows"][0][0],
        serde_json::json!("dict-pr-42"),
        "logical DB name must be rewritten to physical bound DB before execution: {body}"
    );

    // Exercise the compiled True Elm `ElmCounter` DO inside Wasmtime (HTTP body decode,
    // auto-400 on bad JSON, lock-free view, and typed CallDo).
    let elm_key = ObjectKey::new("demo-pr-42", "ElmCounter", "c1");
    let (_, bad_resp) = rt
        .handle_http_update(
            &elm_key,
            HttpRequest::post(0, "/add", b"{bad"),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    assert_eq!(bad_resp.status, 400);

    let (lsn, add_resp) = rt
        .handle_http_update(
            &elm_key,
            HttpRequest::post(0, "/add", br#"{"delta":7}"#),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    assert_eq!(add_resp.status, 200);
    let add_json: serde_json::Value = serde_json::from_slice(&add_resp.body).unwrap();
    assert_eq!(add_json["value"], 7);

    let (view_lsn, view_resp) = rt
        .handle_view(&elm_key, HttpRequest::get(0, "/"), None)
        .await
        .unwrap();
    assert_eq!(view_lsn, lsn);
    let view_json: serde_json::Value = serde_json::from_slice(&view_resp.unwrap().body).unwrap();
    assert_eq!(view_json["value"], 7);

    let (_, call_reply) = rt
        .handle_call(
            &elm_key,
            None,
            br#"{"Add":5}"#.to_vec(),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    let total: i64 = serde_json::from_slice(&call_reply).unwrap();
    assert_eq!(total, 12);

    // 2. Real Wasmtime rolling-upgrade E2E (`Actor` raw CBOR state -> `ElmActor` `ElmEnvelope`):
    //    Write a pre-Elm raw CBOR `ElmCounterState` directly into the DO shard (matching a live
    //    `impl Actor` deployment), hibernate + evict to S3 so it must reload cold, then serve
    //    `handle_view`, `handle_http_update`, and `handle_call` through the compiled `ElmActor` Wasm.
    let upgrade_key = ObjectKey::new("demo-pr-42", "ElmCounter", "legacy-v1");
    let legacy_raw_cbor = alakir_sdk::encode_cbor(&serde_json::json!({
        "value": 41,
        "resets": 9
    }))
    .unwrap();
    let upgrade_sid = shard_for_key(&bridge.shards_spec, &upgrade_key).unwrap();
    {
        let now_ms = DoRuntime::now_ms();
        let rx_claim = bridge
            .mgr
            .lock()
            .await
            .propose(
                upgrade_sid,
                ShardCmd::Claim {
                    key: upgrade_key.clone(),
                    node: node_id,
                    ttl_ms: 30_000,
                    now_ms,
                    restored_lsn: None,
                },
                &bridge.transport,
            )
            .unwrap();
        let fence_token = match rx_claim.await.unwrap() {
            DoShardProposalResult::Applied(ShardOutcome::Claimed { fence_token, .. }) => {
                fence_token
            }
            other => panic!("unexpected Claim outcome: {other:?}"),
        };
        let records = alakir::do_shard::diff_state_pages(b"", &legacy_raw_cbor);
        let rx_commit = bridge
            .mgr
            .lock()
            .await
            .propose(
                upgrade_sid,
                ShardCmd::CommitStep(alakir_core::do_shard::StepCommit {
                    key: upgrade_key.clone(),
                    fence_token,
                    expected_lsn: 0,
                    pop_inbox_seq: None,
                    fired_alarm: None,
                    records,
                    new_effects: Vec::new(),
                    set_alarms: Vec::new(),
                    cancel_alarms: Vec::new(),
                    destroy_self: false,
                    cas_pins_add: Vec::new(),
                    cas_pins_remove: Vec::new(),
                    now_ms,
                }),
                &bridge.transport,
            )
            .unwrap();
        let _ = rx_commit.await.unwrap();
        let rx_release = bridge
            .mgr
            .lock()
            .await
            .propose(
                upgrade_sid,
                ShardCmd::Release {
                    key: upgrade_key.clone(),
                    node: node_id,
                    fence_token,
                },
                &bridge.transport,
            )
            .unwrap();
        let _ = rx_release.await.unwrap();
    }
    // Force full S3 flush + hibernation/eviction so the next access reloads cold from S3.
    assert!(rt.hibernate_and_evict(&upgrade_key).await.unwrap());

    // 2a. Read-only view on legacy raw CBOR state works without trapping.
    let (_, legacy_view) = rt
        .handle_view(&upgrade_key, HttpRequest::get(0, "/"), None)
        .await
        .unwrap();
    let legacy_json: serde_json::Value =
        serde_json::from_slice(&legacy_view.unwrap().body).unwrap();
    assert_eq!(legacy_json["value"], 41);
    assert_eq!(legacy_json["resets"], 9);

    // 2b. Mutating step upgrades raw CBOR -> ElmEnvelope seamlessly, preserving prior state.
    let (_, up_resp) = rt
        .handle_http_update(
            &upgrade_key,
            HttpRequest::post(0, "/add", br#"{"delta":1}"#),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    assert_eq!(up_resp.status, 200);
    let up_json: serde_json::Value = serde_json::from_slice(&up_resp.body).unwrap();
    assert_eq!(up_json["value"], 42);
    assert_eq!(up_json["resets"], 9);

    // 2c. Hibernate + evict again and verify the persisted ElmEnvelope survives cold S3 reload + CallDo.
    assert!(rt.hibernate_and_evict(&upgrade_key).await.unwrap());
    let (_, post_up_call) = rt
        .handle_call(
            &upgrade_key,
            None,
            br#"{"Add":8}"#.to_vec(),
            Duration::from_secs(10),
        )
        .await
        .unwrap();
    let post_total: i64 = serde_json::from_slice(&post_up_call).unwrap();
    assert_eq!(post_total, 50);

    let (_, post_view) = rt
        .handle_view(&upgrade_key, HttpRequest::get(0, "/"), None)
        .await
        .unwrap();
    let post_json: serde_json::Value = serde_json::from_slice(&post_view.unwrap().body).unwrap();
    assert_eq!(post_json["value"], 50);
    assert_eq!(post_json["resets"], 9);

    let _ = sd_tx.send(true);
    let _ = std::fs::remove_dir_all(&tmp);
}
