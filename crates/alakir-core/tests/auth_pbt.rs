//! Deterministic property-based tests for Alakir Identity & Zero-Trust Edge Auth core invariants.

use std::collections::BTreeMap;

use alakir_core::auth::{
    AUTH_DB_NAME, AUTH_FEATURE_LABEL, AuthMode, AuthRealmSpec, OidcProviderSpec, RealmName,
    RouteAuth, SignupPolicy, cluster_supports_auth_v1, validate_auth_realm_spec,
    validate_ingress_path, validate_next_path,
};
use alakir_core::capabilities::{
    Capabilities, KnownResources, validate_job_capabilities, validate_service_capabilities,
    validate_worker_capabilities,
};
use alakir_core::diff::derive_service_map;
use alakir_core::state::{ClusterState, Command, CommandOutcome};
use alakir_core::types::{
    CasDigest, DbName, Domain, JobSpec, NodeId, NodeRole, PgSpec, Resources, Route, SecretName,
    ServiceName, ServiceSpec, StorePath, UpdateStrategy, WorkerName, WorkerRoute, WorkerRuntime,
    WorkerSpec,
};

fn dummy_service(name: &str, routes: Vec<Route>) -> ServiceSpec {
    ServiceSpec {
        name: ServiceName(name.into()),
        store_path: StorePath("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-app".into()),
        exec: vec!["bin/app".into()],
        replicas: 1,
        routes,
        healthcheck: None,
        resources: Resources::new(128, 100),
        env: BTreeMap::new(),
        secrets: Vec::new(),
        secret_env: BTreeMap::new(),
        databases: Vec::new(),
        placement: BTreeMap::new(),
        strategy: UpdateStrategy::Rolling,
        internal_port: Some(8080),
        pre_deploy: None,
        capabilities: None,
        bundle_digest: None,
        internal_ci: false,
        app: None,
        environment: None,
    }
}

fn dummy_worker(name: &str, routes: Vec<WorkerRoute>) -> WorkerSpec {
    WorkerSpec {
        name: WorkerName(name.into()),
        wasm_digest: CasDigest(format!("sha256:{}", "a".repeat(64))),
        wasm_len: 1024,
        assets_digest: None,
        routes,
        do_classes: Vec::new(),
        env: BTreeMap::new(),
        secret_env: BTreeMap::new(),
        required_secrets: Vec::new(),
        databases: Vec::new(),
        max_fuel: Some(1_000_000),
        max_memory_mb: Some(32),
        reply_timeout_ms: Some(5_000),
        capabilities: None,
        runtime: WorkerRuntime::Wasm,
        app: None,
        environment: None,
    }
}

#[test]
fn system_auth_db_is_shielded_from_all_workloads_and_vip_export() {
    let mut state = ClusterState::new();
    let out = state.apply_mut(&Command::BootstrapSystemDatabase {
        spec: PgSpec {
            name: DbName(AUTH_DB_NAME.into()),
            replicas: 1,
            pg_port: 5432, // must be forced to 0 by state machine!
            lease_ttl_ms: 15_000,
            fence_margin_ms: 2_000,
            placement: BTreeMap::new(),
            archive: None,
            idle_suspend_ms: None,
        },
        url_secret: SecretName("db/_auth/url".into()),
        password_secret: SecretName("db/_auth/password".into()),
        now_ms: 1,
    });
    assert_eq!(out, CommandOutcome::Ok);
    assert_eq!(
        state.databases[&DbName(AUTH_DB_NAME.into())].spec.pg_port,
        0
    );
    assert_eq!(
        state.databases[&DbName(AUTH_DB_NAME.into())].spec.replicas,
        1
    );

    // Re-running BootstrapSystemDatabase with higher replicas scales `_auth` up monotonically
    // (never down) while keeping `pg_port == 0`.
    let scale_up = state.apply_mut(&Command::BootstrapSystemDatabase {
        spec: PgSpec {
            name: DbName(AUTH_DB_NAME.into()),
            replicas: 3,
            pg_port: 5432,
            lease_ttl_ms: 15_000,
            fence_margin_ms: 2_000,
            placement: BTreeMap::new(),
            archive: None,
            idle_suspend_ms: None,
        },
        url_secret: SecretName("db/_auth/url".into()),
        password_secret: SecretName("db/_auth/password".into()),
        now_ms: 2,
    });
    assert_eq!(scale_up, CommandOutcome::Ok);
    assert_eq!(
        state.databases[&DbName(AUTH_DB_NAME.into())].spec.replicas,
        3
    );
    assert_eq!(
        state.databases[&DbName(AUTH_DB_NAME.into())].spec.pg_port,
        0
    );

    // Must NOT appear in VIP discovery map.
    let svc_map = derive_service_map(&state);
    assert!(!svc_map.contains_key(&ServiceName("pg-_auth".into())));

    // Must NOT appear in KnownResources.
    let known = KnownResources::from_state(&state);
    assert!(!known.databases.contains(&DbName(AUTH_DB_NAME.into())));

    // Unscoped service (`capabilities: None`) binding `_auth` or `db/_auth/password` MUST fail!
    let mut svc = dummy_service("evil", vec![]);
    svc.databases = vec![DbName(AUTH_DB_NAME.into())];
    assert!(!validate_service_capabilities(&svc, &known).is_empty());
    assert_eq!(
        state.apply_mut(&Command::DeployService { spec: svc.clone() }),
        CommandOutcome::Conflict
    );

    svc.databases.clear();
    svc.secrets = vec![SecretName("db/_auth/password".into())];
    assert!(!validate_service_capabilities(&svc, &known).is_empty());
    assert_eq!(
        state.apply_mut(&Command::DeployService { spec: svc }),
        CommandOutcome::Conflict
    );

    // Unscoped job & worker binding `_auth` MUST also fail!
    let job = JobSpec {
        name: "evil-job".into(),
        store_path: StorePath("/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-job".into()),
        exec: vec!["bin/job".into()],
        resources: Resources::new(64, 100),
        env: BTreeMap::new(),
        secrets: Vec::new(),
        secret_env: BTreeMap::new(),
        databases: vec![DbName(AUTH_DB_NAME.into())],
        placement: BTreeMap::new(),
        max_retries: 0,
        capabilities: None,
        internal_ci: false,
        app: None,
        environment: None,
        bundle_digest: None,
    };
    assert!(!validate_job_capabilities(&job, &known).is_empty());

    let mut worker = dummy_worker("evil-worker", vec![]);
    worker.databases = vec![DbName(AUTH_DB_NAME.into())];
    assert!(!validate_worker_capabilities(&worker, &known).is_empty());
    assert_eq!(
        state.apply_mut(&Command::DeployWorker {
            spec: worker,
            now_ms: 2
        }),
        CommandOutcome::Conflict
    );

    // Explicit capability trying to allow `_auth` or `auth/_cluster/google` MUST return false.
    let caps = Capabilities {
        databases: vec![DbName(AUTH_DB_NAME.into())],
        secrets: vec![
            SecretName("db/_auth/password".into()),
            SecretName("auth/_cluster/google".into()),
        ],
        ..Default::default()
    };
    assert!(!caps.allows_database(&DbName(AUTH_DB_NAME.into())));
    assert!(!caps.allows_secret(&SecretName("db/_auth/password".into())));
    assert!(!caps.allows_secret(&SecretName("auth/_cluster/google".into())));

    // System DB cannot be deleted, branched, or suspended via Raft commands.
    assert_eq!(
        state.apply_mut(&Command::DeleteDatabase {
            name: DbName(AUTH_DB_NAME.into())
        }),
        CommandOutcome::Conflict
    );
}

#[test]
fn single_realm_per_host_and_auth_prefix_and_epoch_monotonicity() {
    let mut state = ClusterState::new();
    let mut labels_v1 = BTreeMap::new();
    labels_v1.insert(AUTH_FEATURE_LABEL.into(), "true".into());
    assert_eq!(
        state.apply_mut(&Command::AddNode {
            id: NodeId(1),
            role: NodeRole::Voter,
            wg_pubkey: "k1".into(),
            control_addr: "127.0.0.1:7401".into(),
            labels: labels_v1,
            capacity: Resources::new(1024, 1000),
        }),
        CommandOutcome::Ok
    );
    let mut r1 = AuthRealmSpec::default_cluster();
    r1.name = RealmName("app-a".into());
    r1.enforce_ui = false;
    let mut r2 = r1.clone();
    r2.name = RealmName("app-b".into());

    assert_eq!(
        state.apply_mut(&Command::UpsertAuthRealm { spec: r1.clone() }),
        CommandOutcome::Ok
    );
    assert_eq!(
        state.apply_mut(&Command::UpsertAuthRealm { spec: r2 }),
        CommandOutcome::Ok
    );

    // Bump epoch -> 2; subsequent Upsert with epoch=1 must NOT roll back epoch.
    assert_eq!(
        state.apply_mut(&Command::BumpAuthRevocationEpoch {
            name: RealmName("app-a".into())
        }),
        CommandOutcome::Ok
    );
    assert_eq!(
        state.auth_realms[&RealmName("app-a".into())].revocation_epoch,
        2
    );
    assert_eq!(
        state.apply_mut(&Command::UpsertAuthRealm { spec: r1 }),
        CommandOutcome::Ok
    );
    assert_eq!(
        state.auth_realms[&RealmName("app-a".into())].revocation_epoch,
        2
    );

    // Route overlapping `/__alakir_auth` MUST be rejected.
    let bad_prefix = dummy_service(
        "shadow",
        vec![Route {
            host: Domain("app.example.com".into()),
            path_prefix: "/__alakir_auth/login".into(),
            auth: None,
        }],
    );
    assert_eq!(
        state.apply_mut(&Command::DeployService { spec: bad_prefix }),
        CommandOutcome::Conflict
    );

    // Missing realm MUST be rejected.
    let missing_realm = dummy_service(
        "s1",
        vec![Route {
            host: Domain("app.example.com".into()),
            path_prefix: "/".into(),
            auth: Some(RouteAuth {
                realm: RealmName("missing".into()),
                mode: AuthMode::Required,
                roles: vec![],
            }),
        }],
    );
    assert_eq!(
        state.apply_mut(&Command::DeployService {
            spec: missing_realm
        }),
        CommandOutcome::Conflict
    );

    // Valid bind on `app.example.com` with `app-a` succeeds.
    let s1 = dummy_service(
        "s1",
        vec![Route {
            host: Domain("app.example.com".into()),
            path_prefix: "/".into(),
            auth: Some(RouteAuth {
                realm: RealmName("app-a".into()),
                mode: AuthMode::Required,
                roles: vec![],
            }),
        }],
    );
    assert_eq!(
        state.apply_mut(&Command::DeployService { spec: s1 }),
        CommandOutcome::Ok
    );

    // Second workload trying to bind `app-b` on the SAME host `app.example.com` MUST fail!
    let conflicting_worker = dummy_worker(
        "w2",
        vec![WorkerRoute {
            host: Domain("APP.EXAMPLE.COM".into()),
            path_prefix: "/api".into(),
            do_class: None,
            auth: Some(RouteAuth {
                realm: RealmName("app-b".into()),
                mode: AuthMode::Optional,
                roles: vec![],
            }),
        }],
    );
    assert_eq!(
        state.apply_mut(&Command::DeployWorker {
            spec: conflicting_worker,
            now_ms: 10
        }),
        CommandOutcome::Conflict
    );

    // Cannot delete realm while referenced by active service `s1`.
    assert_eq!(
        state.apply_mut(&Command::DeleteAuthRealm {
            name: RealmName("app-a".into())
        }),
        CommandOutcome::Conflict
    );
}

#[test]
fn mixed_version_cluster_supports_auth_v1_requires_all_ready_nodes() {
    let mut state = ClusterState::new();
    let mut labels_v1 = BTreeMap::new();
    labels_v1.insert(AUTH_FEATURE_LABEL.into(), "true".into());

    state.apply_mut(&Command::AddNode {
        id: NodeId(1),
        role: NodeRole::Voter,
        wg_pubkey: "k1".into(),
        control_addr: "127.0.0.1:7401".into(),
        labels: labels_v1.clone(),
        capacity: Resources::new(1024, 1000),
    });
    assert!(cluster_supports_auth_v1(&state));

    // Add an N-1 node without the feature label -> gate closes!
    state.apply_mut(&Command::AddNode {
        id: NodeId(2),
        role: NodeRole::Voter,
        wg_pubkey: "k2".into(),
        control_addr: "127.0.0.1:7402".into(),
        labels: BTreeMap::new(),
        capacity: Resources::new(1024, 1000),
    });
    assert!(!cluster_supports_auth_v1(&state));

    // Once node 2 upgrades and advertises `_feature_auth_v1 = "true"`, gate opens.
    state.apply_mut(&Command::UpdateNodeCapacity {
        id: NodeId(2),
        capacity: Resources::new(1024, 1000),
        labels: labels_v1,
    });
    assert!(cluster_supports_auth_v1(&state));
}

#[test]
fn deterministic_fuzz_ingress_path_and_next_and_oidc_validation() {
    let mut seed: u64 = 0x5eed_a074_c0de_1234;
    let mut next_u64 = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    let dangerous = [
        "//", "/./", "/../", "\\", "\0", "%2e", "%2E", "%2f", "%2F", "%5c", "%5C", ";", "%3b",
        "%61", "%41", "%30",
    ];
    for _ in 0..2000 {
        let pick = dangerous[(next_u64() as usize) % dangerous.len()];
        let candidate = format!("/a/{pick}/b");
        assert!(
            !validate_ingress_path(&candidate),
            "dangerous path accepted: {candidate:?}"
        );
    }

    // Open redirect fuzz
    for bad_prefix in [
        "//",
        "/\\",
        "http://",
        "https://",
        "javascript:",
        "/__alakir_auth/",
    ] {
        let candidate = format!("{bad_prefix}target");
        assert!(validate_next_path(&candidate).is_none());
    }

    // OIDC provider secret scoping
    let realm = AuthRealmSpec {
        name: RealmName("my-app".into()),
        signup: SignupPolicy::Domains {
            domains: vec!["example.com".into()],
        },
        oidc: vec![OidcProviderSpec {
            id: "google".into(),
            issuer: "http://insecure.example.com".into(),
            client_id: "cid".into(),
            client_secret: SecretName("auth/my-app/google".into()),
            display_name: None,
        }],
        ..AuthRealmSpec::default_cluster()
    };
    assert!(validate_auth_realm_spec(&realm, true).is_err());
}

#[test]
fn security_hardening_core_invariants() {
    use alakir_core::auth::{is_system_lease, is_system_secret};
    use alakir_core::capabilities::{Capabilities, extract_url_host};
    use alakir_core::types::NodeStatus;

    // L2: ALL `auth/*` secrets & `pg/_auth/*` leases are system-reserved.
    assert!(is_system_secret("auth/my-app/google"));
    assert!(is_system_secret("auth/_cluster/okta"));
    assert!(is_system_secret("db/_auth/url"));
    assert!(is_system_lease("pg/_auth/main"));
    let wild_caps = Capabilities {
        leases: vec!["*".into()],
        ..Capabilities::default()
    };
    assert!(!wild_caps.allows_lease("pg/_auth/main"));
    assert!(wild_caps.allows_lease("billing/lock"));

    // L2: `extract_url_host` rejects backslashes & control chars in authority.
    assert!(extract_url_host("https://evil.com\\@allowed.com/path").is_none());
    assert!(extract_url_host("https://allowed.com\r\n/path").is_none());
    assert_eq!(
        extract_url_host("https://api.example.com:8443/v1"),
        Some("api.example.com".into())
    );

    // H1: `_cluster` forbids `SignupPolicy::Open`.
    let mut open_cluster = AuthRealmSpec::default_cluster();
    open_cluster.signup = SignupPolicy::Open;
    assert!(validate_auth_realm_spec(&open_cluster, false).is_err());

    // L2: `rp_id` syntax rejects single-label TLDs, leading/trailing/double dots.
    for bad_rp in ["com", ".example.com", "example.com.", "a..b.com", "-a.com"] {
        let mut r = AuthRealmSpec::default_cluster();
        r.rp_id = Some(bad_rp.into());
        assert!(
            validate_auth_realm_spec(&r, false).is_err(),
            "bad rp_id accepted: {bad_rp}"
        );
    }
    let mut ok_rp = AuthRealmSpec::default_cluster();
    ok_rp.rp_id = Some("example.com".into());
    assert!(validate_auth_realm_spec(&ok_rp, false).is_ok());

    // M4: Empty cluster & Draining N-1 node fail `cluster_supports_auth_v1` inside Raft `apply_mut`.
    let mut state = ClusterState::new();
    assert!(!cluster_supports_auth_v1(&state));
    let mut cluster_realm = AuthRealmSpec::default_cluster();
    cluster_realm.enforce_ui = true;
    assert_eq!(
        state.apply_mut(&Command::UpsertAuthRealm {
            spec: cluster_realm.clone()
        }),
        CommandOutcome::Conflict
    );

    let mut labels_v1 = BTreeMap::new();
    labels_v1.insert(AUTH_FEATURE_LABEL.into(), "true".into());
    assert_eq!(
        state.apply_mut(&Command::AddNode {
            id: NodeId(1),
            role: NodeRole::Voter,
            wg_pubkey: "k1".into(),
            control_addr: "127.0.0.1:7401".into(),
            labels: labels_v1.clone(),
            capacity: Resources::new(1024, 1000),
        }),
        CommandOutcome::Ok
    );
    assert_eq!(
        state.apply_mut(&Command::AddNode {
            id: NodeId(2),
            role: NodeRole::Voter,
            wg_pubkey: "k2".into(),
            control_addr: "127.0.0.1:7402".into(),
            labels: BTreeMap::new(),
            capacity: Resources::new(1024, 1000),
        }),
        CommandOutcome::Ok
    );
    // Draining N-1 node still blocks auth activation!
    assert_eq!(
        state.apply_mut(&Command::SetNodeStatus {
            id: NodeId(2),
            status: NodeStatus::Draining,
        }),
        CommandOutcome::Ok
    );
    assert!(!cluster_supports_auth_v1(&state));
    assert_eq!(
        state.apply_mut(&Command::UpsertAuthRealm {
            spec: cluster_realm.clone()
        }),
        CommandOutcome::Conflict
    );
    // Marking N-1 node Down opens the gate; once auth realm exists, N-1 node cannot rejoin/become Ready.
    assert_eq!(
        state.apply_mut(&Command::SetNodeStatus {
            id: NodeId(2),
            status: NodeStatus::Down,
        }),
        CommandOutcome::Ok
    );
    assert!(cluster_supports_auth_v1(&state));
    assert_eq!(
        state.apply_mut(&Command::UpsertAuthRealm {
            spec: cluster_realm.clone()
        }),
        CommandOutcome::Ok
    );
    assert_eq!(
        state.apply_mut(&Command::SetNodeStatus {
            id: NodeId(2),
            status: NodeStatus::Ready,
        }),
        CommandOutcome::Conflict
    );
    assert_eq!(
        state.apply_mut(&Command::AddNode {
            id: NodeId(3),
            role: NodeRole::Voter,
            wg_pubkey: "k3".into(),
            control_addr: "127.0.0.1:7403".into(),
            labels: BTreeMap::new(),
            capacity: Resources::new(1024, 1000),
        }),
        CommandOutcome::Conflict
    );

    // M5: Cannot delete `_cluster` while `enforce_ui == true`, and `key_version` is monotonic.
    assert_eq!(
        state.apply_mut(&Command::DeleteAuthRealm {
            name: RealmName::cluster()
        }),
        CommandOutcome::Conflict
    );
    let mut bumped_kv = cluster_realm.clone();
    bumped_kv.key_version = 3;
    assert_eq!(
        state.apply_mut(&Command::UpsertAuthRealm { spec: bumped_kv }),
        CommandOutcome::Ok
    );
    assert_eq!(state.auth_realms[&RealmName::cluster()].key_version, 3);
    assert_eq!(
        state.apply_mut(&Command::UpsertAuthRealm {
            spec: cluster_realm.clone()
        }),
        CommandOutcome::Ok
    );
    assert_eq!(state.auth_realms[&RealmName::cluster()].key_version, 3);

    // M4: `RollbackWorker` re-validates route auth bindings (cannot resurrect deleted realm or conflicting host).
    let mut r_a = AuthRealmSpec::default_cluster();
    r_a.name = RealmName("r-a".into());
    r_a.enforce_ui = false;
    let mut r_b = r_a.clone();
    r_b.name = RealmName("r-b".into());
    assert_eq!(
        state.apply_mut(&Command::UpsertAuthRealm { spec: r_a }),
        CommandOutcome::Ok
    );
    assert_eq!(
        state.apply_mut(&Command::UpsertAuthRealm { spec: r_b }),
        CommandOutcome::Ok
    );
    let w_v1 = dummy_worker(
        "w-rb",
        vec![WorkerRoute {
            host: Domain("rb.example.com.".into()),
            path_prefix: "/".into(),
            do_class: None,
            auth: Some(RouteAuth {
                realm: RealmName("r-a".into()),
                mode: AuthMode::Required,
                roles: vec![],
            }),
        }],
    );
    assert_eq!(
        state.apply_mut(&Command::DeployWorker {
            spec: w_v1,
            now_ms: 1
        }),
        CommandOutcome::Ok
    );
    let w_v2 = dummy_worker("w-rb", vec![]);
    assert_eq!(
        state.apply_mut(&Command::DeployWorker {
            spec: w_v2,
            now_ms: 2
        }),
        CommandOutcome::Ok
    );
    // Delete `r-a` now that `w-rb` no longer references it; rolling `w-rb` back MUST fail!
    assert_eq!(
        state.apply_mut(&Command::DeleteAuthRealm {
            name: RealmName("r-a".into())
        }),
        CommandOutcome::Ok
    );
    assert_eq!(
        state.apply_mut(&Command::RollbackWorker {
            name: WorkerName("w-rb".into()),
            target_generation: Some(1),
        }),
        CommandOutcome::Conflict
    );
}
