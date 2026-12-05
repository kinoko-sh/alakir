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
use alakir_core::types::{NodeId, WorkerRuntime, WorkerSpec};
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
