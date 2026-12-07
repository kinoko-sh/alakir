//! Frozen CBOR + JSON rolling-upgrade wire & snapshot compatibility tests.
//!
//! Guards against schema evolution regressions across mixed-version (`N-1 <-> N`) clusters and
//! rolling rollbacks (`N -> N-1`) by deserializing hand-frozen legacy CBOR/JSON fixtures
//! directly (never generated from current Rust structs) and verifying that current `N` encodings
//! remain deserializable by strict `N-1` readers.

use std::collections::{BTreeMap, BTreeSet};

use alakir_core::ci::{CiNodeKind, CiRunState, ImpureEffectSpec};
use alakir_core::do_shard::{ObjectKey, ObjectMeta, ShardState};
use alakir_core::raft::Snapshot;
use alakir_core::state::{ClusterState, Command};
use alakir_core::types::{
    CasDigest, JobSpec, NodeId, Resources, ServiceName, ServiceSpec, StorePath, UpdateStrategy,
    WorkerName, WorkerRuntime, WorkerSpec,
};
use alakir_sdk::Cmd;
use serde::{Deserialize, Serialize};

fn to_cbor<T: Serialize>(v: &T) -> Vec<u8> {
    let mut buf = Vec::new();
    ciborium::into_writer(v, &mut buf).expect("encode cbor");
    buf
}

fn from_cbor<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> T {
    ciborium::from_reader(bytes).expect("decode cbor")
}

// ── Frozen N-1 DO Shard Snapshot (`ObjectMeta::alarms` as legacy BTreeMap<u64, String>) ──

#[derive(Serialize)]
struct LegacyObjectMetaV1 {
    owner: Option<NodeId>,
    fence_token: u64,
    lease_expires_at_ms: u64,
    committed_lsn: u64,
    flushed_to_s3_lsn: u64,
    alarms: BTreeMap<u64, String>,
}

#[derive(Serialize)]
struct LegacyShardStateV1 {
    next_fence_token: u64,
    next_msg_seq: u64,
    next_effect_id: u64,
    objects: BTreeMap<ObjectKey, LegacyObjectMetaV1>,
    last_applied_raft_index: u64,
}

#[test]
fn frozen_legacy_do_shard_snapshot_cbor_and_json_deserialize_cleanly() {
    // Regression guard for #19 (`BTreeMap<u64, String>` -> `BTreeSet<(u64, String)>` on `ObjectMeta.alarms`).
    let mut populated_alarms = BTreeMap::new();
    populated_alarms.insert(1_500, "poll".to_string());
    populated_alarms.insert(9_000, "watchdog".to_string());

    let mut objects = BTreeMap::new();
    objects.insert(
        ObjectKey::new("_ci", "Index", "default"),
        LegacyObjectMetaV1 {
            owner: None,
            fence_token: 4,
            lease_expires_at_ms: 0,
            committed_lsn: 12,
            flushed_to_s3_lsn: 12,
            alarms: BTreeMap::new(), // empty CBOR map `{}` — must NOT fail seq deserializer!
        },
    );
    objects.insert(
        ObjectKey::new("_ci", "Run", "kinoko-sh/alakir/run-6"),
        LegacyObjectMetaV1 {
            owner: Some(NodeId(1)),
            fence_token: 9,
            lease_expires_at_ms: 30_000,
            committed_lsn: 44,
            flushed_to_s3_lsn: 40,
            alarms: populated_alarms,
        },
    );

    let legacy_snap = Snapshot {
        last_included_index: 50,
        last_included_term: 7,
        config: alakir_core::raft::MembershipConfig::new(vec![NodeId(1), NodeId(2), NodeId(3)]),
        data: LegacyShardStateV1 {
            next_fence_token: 10,
            next_msg_seq: 100,
            next_effect_id: 200,
            objects,
            last_applied_raft_index: 50,
        },
    };

    // 1. CBOR snapshot (exact WAL/snapshot format on disk in `/var/lib/alakir/do-shards/shard-*/wal`).
    let cbor = to_cbor(&legacy_snap);
    let dec_cbor: Snapshot<ShardState> = from_cbor(&cbor);
    assert_eq!(dec_cbor.last_included_index, 50);
    assert_eq!(dec_cbor.data.objects.len(), 2);
    assert!(
        dec_cbor.data.objects[&ObjectKey::new("_ci", "Index", "default")]
            .alarms
            .is_empty()
    );
    assert_eq!(
        dec_cbor.data.objects[&ObjectKey::new("_ci", "Run", "kinoko-sh/alakir/run-6")].alarms,
        BTreeSet::from([(1_500, "poll".to_string()), (9_000, "watchdog".to_string())])
    );

    // 2. JSON snapshot (HTTP / legacy fallback).
    let json = serde_json::to_vec(&legacy_snap).unwrap();
    let dec_json: Snapshot<ShardState> = serde_json::from_slice(&json).unwrap();
    assert_eq!(dec_json.data, dec_cbor.data);

    // 3. Modern BTreeSet<(u64, String)> round-trips cleanly with multiple alarms on same ms.
    let mut modern = dec_cbor.data;
    let run_meta: &mut ObjectMeta = modern
        .objects
        .get_mut(&ObjectKey::new("_ci", "Run", "kinoko-sh/alakir/run-6"))
        .unwrap();
    run_meta.alarms.insert((1_500, "retry-deferred".into()));
    let rt_cbor: ShardState = from_cbor(&to_cbor(&modern));
    assert_eq!(rt_cbor, modern);
}

// ── Frozen N-1 Core Raft `ClusterState` + `Command` (pre-monotonic-leases & pre-#19) ──

#[test]
fn frozen_legacy_cluster_state_and_commands_deserialize_cleanly() {
    // Minimal N-1 ClusterState omitting `lease_generations`, `acme_challenges`, `do_shards`, `job_defs`, etc.
    let legacy_state_json = serde_json::json!({
        "next_alloc_id": 10,
        "next_wg_host": 4,
        "nodes": {},
        "services": {},
        "allocs": {},
        "secrets": {},
        "certs": {}
    });
    let st_json: ClusterState = serde_json::from_value(legacy_state_json.clone()).unwrap();
    assert!(st_json.lease_generations.is_empty());
    let st_cbor: ClusterState = from_cbor(&to_cbor(&legacy_state_json));
    assert_eq!(st_cbor, st_json);

    // Legacy AcquireLease without `generation`.
    let legacy_acquire = serde_json::json!({
        "AcquireLease": {
            "name": "pg/app/main/primary",
            "holder": "node-1",
            "ttl_ms": 10000,
            "now_ms": 5000
        }
    });
    let cmd_json: Command = serde_json::from_value(legacy_acquire.clone()).unwrap();
    let cmd_cbor: Command = from_cbor(&to_cbor(&legacy_acquire));
    assert_eq!(cmd_json, cmd_cbor);
    assert!(matches!(
        cmd_cbor,
        Command::AcquireLease {
            generation: None,
            ..
        }
    ));

    // Legacy WorkerSpec without `runtime` defaults to `WorkerRuntime::Wasm`.
    let legacy_worker = serde_json::json!({
        "name": "hello",
        "wasm_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "routes": [],
        "do_classes": [],
        "env": {}
    });
    let w_json: WorkerSpec = serde_json::from_value(legacy_worker.clone()).unwrap();
    let w_cbor: WorkerSpec = from_cbor(&to_cbor(&legacy_worker));
    assert_eq!(w_json.runtime, WorkerRuntime::Wasm);
    assert_eq!(w_cbor.runtime, WorkerRuntime::Wasm);
    assert_eq!(w_json.app, None);
    assert_eq!(w_json.environment, None);
    assert_eq!(w_cbor.app, None);
    assert_eq!(w_cbor.environment, None);

    // Legacy ServiceSpec & JobSpec omitting `app` and `environment` decode cleanly in JSON & CBOR.
    let legacy_svc = serde_json::json!({
        "name": "web",
        "store_path": "/nix/store/aaaa-web",
        "exec": ["bin/web"],
        "replicas": 1,
        "routes": [],
        "healthcheck": null,
        "resources": { "memory_mb": 128, "cpu_millicores": 250 },
        "env": {},
        "secrets": [],
        "secret_env": {},
        "databases": [],
        "placement": {},
        "strategy": "Rolling"
    });
    let s_json: ServiceSpec = serde_json::from_value(legacy_svc.clone()).unwrap();
    let s_cbor: ServiceSpec = from_cbor(&to_cbor(&legacy_svc));
    assert_eq!(s_json, s_cbor);
    assert_eq!(s_cbor.app, None);
    assert_eq!(s_cbor.environment, None);

    let legacy_job = serde_json::json!({
        "name": "migrate",
        "store_path": "/nix/store/aaaa-migrate",
        "exec": ["bin/migrate"],
        "resources": { "memory_mb": 128, "cpu_millicores": 250 },
        "env": {},
        "secrets": [],
        "secret_env": {},
        "databases": [],
        "placement": {},
        "max_retries": 2
    });
    let j_json: JobSpec = serde_json::from_value(legacy_job.clone()).unwrap();
    let j_cbor: JobSpec = from_cbor(&to_cbor(&legacy_job));
    assert_eq!(j_json, j_cbor);
    assert_eq!(j_cbor.app, None);
    assert_eq!(j_cbor.environment, None);
}

// ── Frozen N-1 CI & SDK Wire Shapes ──

#[test]
fn frozen_legacy_ci_and_sdk_wire_shapes_deserialize_cleanly() {
    // Legacy ImpureEffectSpec without `concurrency_group`.
    let legacy_eff = serde_json::json!({
        "name": "deploy-upcloud",
        "only_ref": "refs/heads/main",
        "needs": ["checks.x86_64-linux.build"],
        "store_path": "checks.x86_64-linux.deploy",
        "exec": ["bin/alakir-deploy"],
        "env": {},
        "secret_env": {},
        "placement": {},
        "system": "x86_64-linux"
    });
    let eff: ImpureEffectSpec = serde_json::from_value(legacy_eff.clone()).unwrap();
    assert_eq!(eff.concurrency_group, None);
    let eff_cbor: ImpureEffectSpec = from_cbor(&to_cbor(&legacy_eff));
    assert_eq!(eff_cbor, eff);

    // Legacy CiNodeKind::ImpureEffect without `concurrency_group`.
    let legacy_kind = serde_json::json!({
        "ImpureEffect": {
            "name": "deploy-upcloud",
            "store_path": "/nix/store/aaaa-deploy",
            "exec": ["bin/alakir-deploy"],
            "system": "x86_64-linux"
        }
    });
    let kind: CiNodeKind = from_cbor(&to_cbor(&legacy_kind));
    assert!(matches!(
        kind,
        CiNodeKind::ImpureEffect {
            concurrency_group: None,
            ..
        }
    ));

    // Legacy CiNodeKind::Fuzz without `time_s` (steps + time_limit_s only).
    let legacy_fuzz_kind = serde_json::json!({
        "Fuzz": {
            "name": "bank-ledger",
            "wasm_source": "checks.x86_64-linux.do-actors-wasm",
            "wasm_rel_path": "lib/alakir_do_actors.wasm",
            "steps": 300,
            "seed": 42,
            "time_limit_s": 30,
            "system": "x86_64-linux"
        }
    });
    let fuzz_kind: CiNodeKind = from_cbor(&to_cbor(&legacy_fuzz_kind));
    assert!(matches!(
        fuzz_kind,
        CiNodeKind::Fuzz {
            time_s: 0,
            steps: 300,
            time_limit_s: 30,
            ..
        }
    ));

    // Legacy CiRunState without newer workflow fields.
    let legacy_run = serde_json::json!({
        "run_id": "run-1",
        "repo": "kinoko-sh/alakir",
        "flake_ref": "github:kinoko-sh/alakir/abc",
        "requested_attrs": [],
        "git_rev": "abc",
        "git_ref": "refs/heads/main",
        "trigger": "github:push",
        "no_cache": false,
        "status": "Passed",
        "created_at_ms": 1000,
        "finished_at_ms": 2000,
        "nodes": {},
        "eval_log_digest": null,
        "eval_error": null
    });
    let run_cbor: CiRunState = from_cbor(&to_cbor(&legacy_run));
    assert_eq!(run_cbor.run_id, "run-1");

    // Legacy SDK `Cmd::AcquireLease` without `generation`.
    let legacy_cmd = serde_json::json!({
        "AcquireLease": {
            "id": 7,
            "name": "ci/drv/aaaa",
            "holder": "run-1",
            "ttl_ms": 15000
        }
    });
    let sdk_cmd: Cmd = from_cbor(&to_cbor(&legacy_cmd));
    assert!(matches!(
        sdk_cmd,
        Cmd::AcquireLease {
            id: 7,
            generation: None,
            ..
        }
    ));
}

// ── Forward-compat (`N -> N-1` rolling rollback): N-1 reader ignores additive fields ──

#[derive(Deserialize)]
struct StrictPrevClusterState {
    next_alloc_id: u64,
    #[serde(default)]
    leases: BTreeMap<String, alakir_core::types::Lease>,
}

#[derive(Deserialize)]
enum StrictPrevCommand {
    AcquireLease {
        name: String,
        holder: String,
        ttl_ms: u64,
        now_ms: u64,
    },
}

#[test]
fn current_n_encodings_remain_readable_by_n_minus_1_on_rollback() {
    let mut st = ClusterState::new();
    let _ = st.apply_mut(&Command::AcquireLease {
        name: "ci/effect/deploy-upcloud".into(),
        holder: "run-6".into(),
        ttl_ms: 15_000,
        now_ms: 1_000,
        generation: Some(6),
    });
    assert_eq!(st.lease_generations["ci/effect/deploy-upcloud"], 6);

    // An N-1 reader without `lease_generations` must cleanly ignore the new map key in CBOR & JSON!
    let prev_cbor: StrictPrevClusterState = from_cbor(&to_cbor(&st));
    assert_eq!(prev_cbor.next_alloc_id, st.next_alloc_id);
    assert!(prev_cbor.leases.contains_key("ci/effect/deploy-upcloud"));
    let prev_json: StrictPrevClusterState =
        serde_json::from_slice(&serde_json::to_vec(&st).unwrap()).unwrap();
    assert!(prev_json.leases.contains_key("ci/effect/deploy-upcloud"));

    // An N-1 reader decoding a new `AcquireLease { generation: Some(6) }` must ignore `generation`!
    let cmd = Command::AcquireLease {
        name: "ci/effect/deploy-upcloud".into(),
        holder: "run-6".into(),
        ttl_ms: 15_000,
        now_ms: 1_000,
        generation: Some(6),
    };
    let prev_cmd_cbor: StrictPrevCommand = from_cbor(&to_cbor(&cmd));
    let StrictPrevCommand::AcquireLease {
        name,
        holder,
        ttl_ms,
        now_ms,
    } = prev_cmd_cbor;
    assert_eq!(name, "ci/effect/deploy-upcloud");
    assert_eq!(holder, "run-6");
    assert_eq!(ttl_ms, 15_000);
    assert_eq!(now_ms, 1_000);
}

#[derive(Deserialize)]
struct StrictPrevServiceSpec {
    name: ServiceName,
    replicas: u32,
}

#[derive(Deserialize)]
struct StrictPrevJobSpec {
    name: String,
    max_retries: u32,
}

#[derive(Deserialize)]
struct StrictPrevWorkerSpec {
    name: WorkerName,
    wasm_digest: CasDigest,
}

#[test]
fn app_and_environment_metadata_is_wire_compatible_on_rollback() {
    let svc = ServiceSpec {
        name: ServiceName("notes-app-prod-api".into()),
        app: Some("notes-app".into()),
        environment: Some("prod".into()),
        store_path: StorePath("/nix/store/aaaa-api".into()),
        bundle_digest: None,
        exec: vec!["bin/api".into()],
        replicas: 2,
        routes: Vec::new(),
        healthcheck: None,
        resources: Resources::new(128, 250),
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
    let prev_svc_cbor: StrictPrevServiceSpec = from_cbor(&to_cbor(&svc));
    let prev_svc_json: StrictPrevServiceSpec =
        serde_json::from_slice(&serde_json::to_vec(&svc).unwrap()).unwrap();
    assert_eq!(prev_svc_cbor.name.0, "notes-app-prod-api");
    assert_eq!(prev_svc_cbor.replicas, 2);
    assert_eq!(prev_svc_json.name.0, "notes-app-prod-api");

    let job = JobSpec {
        name: "migrate".into(),
        app: Some("notes-app".into()),
        environment: Some("prod".into()),
        store_path: StorePath("/nix/store/aaaa-mig".into()),
        bundle_digest: None,
        exec: vec!["bin/migrate".into()],
        resources: Resources::new(128, 250),
        env: BTreeMap::new(),
        secrets: Vec::new(),
        secret_env: BTreeMap::new(),
        databases: Vec::new(),
        placement: BTreeMap::new(),
        max_retries: 3,
        capabilities: None,
        internal_ci: false,
    };
    let prev_job_cbor: StrictPrevJobSpec = from_cbor(&to_cbor(&job));
    let prev_job_json: StrictPrevJobSpec =
        serde_json::from_slice(&serde_json::to_vec(&job).unwrap()).unwrap();
    assert_eq!(prev_job_cbor.name, "migrate");
    assert_eq!(prev_job_cbor.max_retries, 3);
    assert_eq!(prev_job_json.name, "migrate");

    let worker = WorkerSpec {
        name: WorkerName("notes-app-prod-domain".into()),
        app: Some("notes-app".into()),
        environment: Some("prod".into()),
        runtime: WorkerRuntime::Js,
        wasm_digest: CasDigest::from_hex("a".repeat(64)).unwrap(),
        wasm_len: 512,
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
        capabilities: None,
        bindings: Default::default(),
    };
    let prev_w_cbor: StrictPrevWorkerSpec = from_cbor(&to_cbor(&worker));
    let prev_w_json: StrictPrevWorkerSpec =
        serde_json::from_slice(&serde_json::to_vec(&worker).unwrap()).unwrap();
    assert_eq!(prev_w_cbor.name.0, "notes-app-prod-domain");
    assert_eq!(prev_w_cbor.wasm_digest, worker.wasm_digest);
    assert_eq!(prev_w_json.name.0, "notes-app-prod-domain");
    assert_eq!(prev_w_json.wasm_digest, worker.wasm_digest);

    // When unset, `app`, `environment`, and empty `bindings` must be omitted from wire encodings (`skip_serializing_if`).
    let mut bare_svc = svc;
    bare_svc.app = None;
    bare_svc.environment = None;
    let bare_json = serde_json::to_string(&bare_svc).unwrap();
    assert!(!bare_json.contains("\"app\""));
    assert!(!bare_json.contains("\"environment\""));

    let bare_worker_json = serde_json::to_string(&worker).unwrap();
    assert!(
        !bare_worker_json.contains("\"bindings\""),
        "empty bindings must be omitted via skip_serializing_if"
    );

    // Populated `WorkerSpec.bindings` must remain decodable by N-1 `StrictPrevWorkerSpec` (CBOR + JSON),
    // and legacy WorkerSpec payloads without `bindings` must decode into current `WorkerSpec`.
    let mut bound_worker = worker.clone();
    bound_worker.bindings.databases.insert(
        "main".into(),
        alakir_core::types::DbName("djinn-pr-42".into()),
    );
    bound_worker
        .bindings
        .jobs
        .insert("runner".into(), "djinn-pr-42-runner".into());
    bound_worker.bindings.services.insert(
        "api".into(),
        alakir_core::types::ServiceName("api-pr-42".into()),
    );
    bound_worker.bindings.dos.insert(
        "Billing".into(),
        alakir_core::types::DoTargetBinding::parse("billing-pr-42/Billing"),
    );
    let prev_bound_cbor: StrictPrevWorkerSpec = from_cbor(&to_cbor(&bound_worker));
    let prev_bound_json: StrictPrevWorkerSpec =
        serde_json::from_slice(&serde_json::to_vec(&bound_worker).unwrap()).unwrap();
    assert_eq!(prev_bound_cbor.name, bound_worker.name);
    assert_eq!(prev_bound_json.wasm_digest, bound_worker.wasm_digest);

    let mut legacy_worker_val = serde_json::to_value(&bound_worker).unwrap();
    legacy_worker_val
        .as_object_mut()
        .unwrap()
        .remove("bindings");
    let upgraded_worker: WorkerSpec = serde_json::from_value(legacy_worker_val).unwrap();
    assert!(upgraded_worker.bindings.is_empty());

    // `StepContext.worker` and `ViewContext.worker` expand-and-contract (`#[serde(default)]`).
    let legacy_step_ctx_json = br#"{"now_ms":100,"rng_seed":[],"env":{},"self_key":null}"#;
    let dec_step: alakir_sdk::StepContext = serde_json::from_slice(legacy_step_ctx_json).unwrap();
    assert!(dec_step.worker.is_empty());
    let populated_step = alakir_sdk::StepContext {
        now_ms: 100,
        rng_seed: Vec::new(),
        env: BTreeMap::new(),
        self_key: None,
        worker: "djinn-pr-42".into(),
    };
    let dec_populated_step: alakir_sdk::StepContext = from_cbor(&to_cbor(&populated_step));
    assert_eq!(dec_populated_step.worker, "djinn-pr-42");

    let legacy_view_ctx_json = br#"{"now_ms":100,"env":{},"self_key":null}"#;
    let dec_view: alakir_sdk::ViewContext = serde_json::from_slice(legacy_view_ctx_json).unwrap();
    assert!(dec_view.worker.is_empty());
}
