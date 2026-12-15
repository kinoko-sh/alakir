use std::collections::BTreeMap;

use alakir_core::capabilities::{
    Capabilities, CapabilityGraph, CasOp, DoCapability, DoOp, GraphNodeKind, KnownResources,
    extract_url_host, validate_job_capabilities, validate_service_capabilities,
    validate_worker_capabilities,
};
use alakir_core::state::{ClusterState, Command, CommandOutcome};
use alakir_core::types::{
    CasDigest, DbName, DoClassSpec, JobSpec, PgSpec, Resources, SecretName, ServiceName,
    ServiceSpec, StorePath, UpdateStrategy, WorkerName, WorkerSpec,
};

fn dummy_digest(ch: char) -> CasDigest {
    CasDigest::from_hex(ch.to_string().repeat(64)).unwrap()
}

fn sample_service(name: &str, caps: Option<Capabilities>) -> ServiceSpec {
    ServiceSpec {
        name: ServiceName(name.into()),
        store_path: StorePath("/nix/store/demo".into()),
        exec: vec!["bin/demo".into()],
        replicas: 1,
        routes: Vec::new(),
        healthcheck: None,
        resources: Resources::new(128, 250),
        env: BTreeMap::new(),
        secrets: Vec::new(),
        secret_env: BTreeMap::new(),
        databases: Vec::new(),
        placement: BTreeMap::new(),
        strategy: UpdateStrategy::Rolling,
        internal_port: Some(8080),
        pre_deploy: None,
        capabilities: caps,
        internal_ci: false,
        bundle_digest: None,
        app: None,
        environment: None,
    }
}

fn sample_job(name: &str, caps: Option<Capabilities>) -> JobSpec {
    JobSpec {
        name: name.into(),
        store_path: StorePath("/nix/store/job".into()),
        exec: vec!["bin/import".into()],
        resources: Resources::new(128, 250),
        env: BTreeMap::new(),
        secrets: Vec::new(),
        secret_env: BTreeMap::new(),
        databases: Vec::new(),
        placement: BTreeMap::new(),
        max_retries: 2,
        capabilities: caps,
        internal_ci: false,
        bundle_digest: None,
        app: None,
        environment: None,
    }
}

fn sample_worker(name: &str, classes: Vec<DoClassSpec>, caps: Option<Capabilities>) -> WorkerSpec {
    WorkerSpec {
        name: WorkerName(name.into()),
        runtime: Default::default(),
        wasm_digest: dummy_digest('a'),
        wasm_len: 1024,
        assets_digest: None,
        routes: Vec::new(),
        do_classes: classes,
        env: BTreeMap::new(),
        secret_env: BTreeMap::new(),
        required_secrets: Vec::new(),
        databases: Vec::new(),
        max_fuel: None,
        max_memory_mb: None,
        reply_timeout_ms: None,
        capabilities: caps,
        bindings: Default::default(),
        app: None,
        environment: None,
    }
}

#[test]
fn deny_by_default_enforces_every_primitive_and_url_rule() {
    let empty = Capabilities::default();
    assert!(!empty.allows_secret(&SecretName("API_KEY".into())));
    assert!(!empty.allows_database(&DbName("dict".into())));
    assert!(!empty.allows_do(
        Some(&WorkerName("app".into())),
        &WorkerName("app".into()),
        "user",
        DoOp::Call
    ));
    assert!(!empty.allows_service(&ServiceName("morphology".into())));
    assert!(!empty.allows_cas(CasOp::Read));
    assert!(!empty.allows_cas(CasOp::Write));
    assert!(!empty.allows_lease("billing/1"));
    assert!(empty.allows_http_url("https://api.openai.com/v1").is_err());
    assert!(
        empty
            .allows_http_url("http://morphology.alakir/parse")
            .is_err()
    );

    // Shorthand & structured DoCapability matching Nix declarations.
    let parsed = Capabilities {
        secrets: vec![SecretName("OPENAI_KEY".into())],
        databases: vec![DbName("dictionary".into())],
        dos: vec![
            DoCapability::all("user"),
            DoCapability {
                worker: None,
                class: "content-plan".into(),
                ops: vec![DoOp::Call],
            },
            DoCapability::with_worker("other", "billing", vec![DoOp::Call, DoOp::Cast]),
        ],
        services: vec![ServiceName("morphology".into())],
        cas: vec![CasOp::Read],
        leases: vec!["billing/*".into(), "singleton".into()],
        egress: vec!["api.openai.com".into(), "*.typesafe.ai".into()],
        ..Default::default()
    };

    assert!(parsed.allows_secret(&SecretName("OPENAI_KEY".into())));
    assert!(!parsed.allows_secret(&SecretName("OTHER".into())));
    assert!(parsed.allows_database(&DbName("dictionary".into())));
    assert!(!parsed.allows_database(&DbName("analytics".into())));

    let self_w = WorkerName("katarineko".into());
    assert!(parsed.allows_do(Some(&self_w), &self_w, "user", DoOp::Call));
    assert!(parsed.allows_do(Some(&self_w), &self_w, "user", DoOp::Cast));
    assert!(!parsed.allows_do(
        Some(&self_w),
        &WorkerName("other".into()),
        "user",
        DoOp::Call
    ));
    assert!(parsed.allows_do(Some(&self_w), &self_w, "content-plan", DoOp::Call));
    assert!(!parsed.allows_do(Some(&self_w), &self_w, "content-plan", DoOp::Cast));
    assert!(parsed.allows_do(
        Some(&self_w),
        &WorkerName("other".into()),
        "billing",
        DoOp::Cast
    ));

    assert!(parsed.allows_cas(CasOp::Read));
    assert!(!parsed.allows_cas(CasOp::Write));
    assert!(parsed.allows_lease("billing/user-42"));
    assert!(parsed.allows_lease("singleton"));
    assert!(!parsed.allows_lease("billing"));
    assert!(!parsed.allows_lease("other/1"));

    assert!(
        parsed
            .allows_http_url("http://morphology.alakir:8080/analyze")
            .is_ok()
    );
    assert!(parsed.allows_http_url("http://secret-svc.alakir/").is_err());
    assert!(
        parsed
            .allows_http_url("https://API.OPENAI.COM/v1/chat")
            .is_ok()
    );
    assert!(parsed.allows_http_url("https://eu.typesafe.ai/run").is_ok());
    assert!(
        parsed
            .allows_http_url("https://evil-typesafe.ai/run")
            .is_err()
    );
    assert_eq!(
        extract_url_host("https://user:pass@[::1]:8443/path?x=1").as_deref(),
        Some("::1")
    );
}

#[test]
fn fail_closed_validation_and_live_capability_graph() {
    let mut state = ClusterState::new();
    state.apply_mut(&Command::SetSecret {
        name: SecretName("CLERK_KEY".into()),
        encrypted_blob: vec![1, 2, 3],
    });
    state.apply_mut(&Command::CreateDatabase {
        spec: PgSpec::new("dictionary", 1),
        url_secret: SecretName("db/dictionary/url".into()),
        password_secret: SecretName("db/dictionary/password".into()),
        now_ms: 100,
    });

    // Missing secret or database must fail closed both in validator and ClusterState::apply_mut.
    let bad_svc = sample_service(
        "morphology",
        Some(Capabilities {
            secrets: vec![SecretName("NO_SUCH_SECRET".into())],
            databases: vec![DbName("missing_db".into())],
            ..Default::default()
        }),
    );
    let errs = validate_service_capabilities(&bad_svc, &KnownResources::from_state(&state));
    assert_eq!(errs.len(), 2, "expected 2 missing cap errors: {errs:?}");
    assert_eq!(
        state.apply_mut(&Command::DeployService { spec: bad_svc }),
        CommandOutcome::Conflict
    );

    // Valid service deploys cleanly.
    let good_svc = sample_service(
        "morphology",
        Some(Capabilities {
            cas: vec![CasOp::Read],
            ..Default::default()
        }),
    );
    assert!(
        validate_service_capabilities(&good_svc, &KnownResources::from_state(&state)).is_empty()
    );
    assert_eq!(
        state.apply_mut(&Command::DeployService { spec: good_svc }),
        CommandOutcome::Ok
    );

    // Worker referencing existing secret, db, service, and its own DO/Workflow classes passes.
    let worker = sample_worker(
        "edge",
        vec![DoClassSpec::new("user"), DoClassSpec::workflow("story-gen")],
        Some(Capabilities {
            secrets: vec![SecretName("CLERK_KEY".into())],
            databases: vec![DbName("dictionary".into())],
            dos: vec![
                DoCapability::all("user"),
                DoCapability::with_worker("edge", "story-gen", vec![DoOp::Call]),
            ],
            services: vec![ServiceName("morphology".into())],
            cas: vec![CasOp::Read, CasOp::Write],
            leases: vec![String::from("story/*")],
            egress: vec![String::from("api.clerk.com")],
            ..Default::default()
        }),
    );
    let mut known = KnownResources::from_state(&state);
    known.add_worker(&worker);
    assert!(validate_worker_capabilities(&worker, &known).is_empty());
    assert_eq!(
        state.apply_mut(&Command::DeployWorker {
            spec: worker,
            now_ms: 200
        }),
        CommandOutcome::Ok
    );

    // Register a JobDef and trigger it by name without re-sending its spec!
    let job = sample_job(
        "import-dict",
        Some(Capabilities {
            databases: vec![DbName("dictionary".into())],
            cas: vec![CasOp::Read],
            ..Default::default()
        }),
    );
    assert!(validate_job_capabilities(&job, &KnownResources::from_state(&state)).is_empty());
    assert_eq!(
        state.apply_mut(&Command::UpsertJobDef {
            spec: job,
            now_ms: 300
        }),
        CommandOutcome::Ok
    );
    let mut overrides = BTreeMap::new();
    overrides.insert("BATCH_SIZE".into(), "500".into());
    let run_out = state.apply_mut(&Command::RunJobByName {
        name: "import-dict".into(),
        env_override: overrides,
        now_ms: 400,
    });
    let CommandOutcome::JobRun(run_id) = run_out else {
        panic!("expected JobRun outcome, got {run_out:?}");
    };
    assert_eq!(
        state.jobs[&run_id]
            .spec
            .env
            .get("BATCH_SIZE")
            .map(String::as_str),
        Some("500")
    );
    // Running unknown job name fails closed.
    assert_eq!(
        state.apply_mut(&Command::RunJobByName {
            name: "does-not-exist".into(),
            env_override: BTreeMap::new(),
            now_ms: 401
        }),
        CommandOutcome::Conflict
    );

    // Live Capability Graph reflects every node & edge deterministically.
    let graph = CapabilityGraph::from_state(&state);
    assert!(graph.nodes.iter().any(|n| n.id == "worker:edge"));
    assert!(
        graph
            .nodes
            .iter()
            .any(|n| n.id == "do:edge/story-gen" && n.kind == GraphNodeKind::Workflow)
    );
    assert!(graph.nodes.iter().any(|n| n.id == "job:import-dict"));
    assert!(
        graph.edges.iter().any(|e| e.from == "worker:edge"
            && e.to == "db:dictionary"
            && e.capability == "database")
    );
    assert!(graph.edges.iter().any(|e| e.from == "worker:edge"
        && e.to == "service:morphology"
        && e.capability == "service"));
    assert!(graph.edges.iter().any(|e| e.from == "worker:edge"
        && e.to == "egress:api.clerk.com"
        && e.capability == "egress"));
    assert!(graph.edges.iter().any(|e| e.from == "job:import-dict"
        && e.to == "db:dictionary"
        && e.capability == "database"));
    let dot = graph.to_dot();
    assert!(dot.contains("digraph alakir_capabilities"));
    assert!(dot.contains("\"worker:edge\" -> \"service:morphology\""));
}

#[test]
fn service_and_job_bundle_digest_validation_and_cas_roots() {
    let mut state = ClusterState::new();

    // Invalid bundle_digest fails closed on both Service and JobDef.
    let mut bad_svc = sample_service("api", None);
    bad_svc.bundle_digest = Some(CasDigest("not-a-valid-digest".into()));
    assert_eq!(
        state.apply_mut(&Command::DeployService { spec: bad_svc }),
        CommandOutcome::Conflict
    );

    let mut bad_job = sample_job("migrate", None);
    bad_job.bundle_digest = Some(CasDigest("sha256:short".into()));
    assert_eq!(
        state.apply_mut(&Command::UpsertJobDef {
            spec: bad_job,
            now_ms: 10,
        }),
        CommandOutcome::Conflict
    );

    // Valid bundle_digest is accepted and protected in `cas_roots()` across active + history + job defs.
    let d1 = dummy_digest('1');
    let d2 = dummy_digest('2');
    let d_job = dummy_digest('3');

    let mut svc1 = sample_service("api", None);
    svc1.bundle_digest = Some(d1.clone());
    assert_eq!(
        state.apply_mut(&Command::DeployService { spec: svc1 }),
        CommandOutcome::Ok
    );
    let mut svc2 = sample_service("api", None);
    svc2.bundle_digest = Some(d2.clone());
    assert_eq!(
        state.apply_mut(&Command::DeployService { spec: svc2 }),
        CommandOutcome::Ok
    );

    let mut job = sample_job("migrate", None);
    job.bundle_digest = Some(d_job.clone());
    assert_eq!(
        state.apply_mut(&Command::UpsertJobDef {
            spec: job,
            now_ms: 20,
        }),
        CommandOutcome::Ok
    );

    let roots = state.cas_roots();
    assert!(
        roots.contains(&d1),
        "historical service bundle_digest must stay rooted for rollback"
    );
    assert!(
        roots.contains(&d2),
        "active service bundle_digest must stay rooted"
    );
    assert!(
        roots.contains(&d_job),
        "job_def bundle_digest must stay rooted"
    );
}

#[test]
fn job_run_capability_fail_closed_and_graph_edge() {
    let mut state = ClusterState::new();
    let job = sample_job("djinn-runner", None);
    assert_eq!(
        state.apply_mut(&Command::UpsertJobDef {
            spec: job,
            now_ms: 10,
        }),
        CommandOutcome::Ok
    );

    // Worker referencing a nonexistent job fails closed on deploy validation.
    let bad_worker = sample_worker(
        "djinn",
        Vec::new(),
        Some(Capabilities {
            jobs: vec!["missing-job".into()],
            ..Default::default()
        }),
    );
    let mut known = KnownResources::from_state(&state);
    known.add_worker(&bad_worker);
    let errs = validate_worker_capabilities(&bad_worker, &known);
    assert!(
        errs.iter().any(|e| e.contains("missing job 'missing-job'")),
        "expected missing job error, got {errs:?}"
    );

    // Worker declaring an existing job validates cleanly and produces a `job:run` graph edge.
    let good_worker = sample_worker(
        "djinn",
        Vec::new(),
        Some(Capabilities {
            jobs: vec!["djinn-runner".into()],
            ..Default::default()
        }),
    );
    assert!(
        good_worker
            .capabilities
            .as_ref()
            .unwrap()
            .allows_job("djinn-runner")
    );
    assert!(
        !good_worker
            .capabilities
            .as_ref()
            .unwrap()
            .allows_job("other-job")
    );
    assert!(validate_worker_capabilities(&good_worker, &known).is_empty());
    assert_eq!(
        state.apply_mut(&Command::DeployWorker {
            spec: good_worker,
            now_ms: 20,
        }),
        CommandOutcome::Ok
    );

    let graph = CapabilityGraph::from_state(&state);
    assert!(graph.edges.iter().any(|e| {
        e.from == "worker:djinn" && e.to == "job:djinn-runner" && e.capability == "job:run"
    }));
}

#[test]
fn manifest_do_classes_merge_preserves_flake_overrides_and_contract_fails_closed() {
    use alakir_core::capabilities::{
        ManifestContract, ManifestDoClassContract, StreamCapability, StreamOp,
        merge_manifest_do_classes, validate_manifest_against_spec,
    };
    use alakir_core::types::{DoTargetBinding, ResourceBindings, StreamName};

    let manifest = ManifestContract {
        do_classes: vec![
            ManifestDoClassContract {
                name: "Session".into(),
                workflow: false,
                idle_hibernate_ms: None,
                max_fuel: None,
                max_memory_mb: None,
            },
            ManifestDoClassContract {
                name: "Onboarding".into(),
                workflow: true,
                idle_hibernate_ms: Some(15_000),
                max_fuel: None,
                max_memory_mb: None,
            },
        ],
        secrets: vec!["SLACK_BOT_TOKEN".into()],
        databases: vec!["main".into()],
        jobs: vec!["runner".into()],
        streams: vec![("events".into(), vec![StreamOp::Produce])],
        services: vec!["morph".into()],
        dos: vec![
            ("Session".into(), vec![DoOp::Call, DoOp::Cast]),
            ("Billing".into(), vec![DoOp::Call]),
        ],
        cas: vec![CasOp::Read, CasOp::Write],
        leases: vec!["djinn/*".into()],
        egress: vec!["slack.com".into()],
    };

    // Flake overrides Session limits without repeating Onboarding.
    let mut session_override = DoClassSpec::new("Session");
    session_override.max_fuel = 50_000_000;
    let merged = merge_manifest_do_classes(&manifest, vec![session_override]);
    assert_eq!(merged.len(), 2);
    assert_eq!(merged[0].name, "Session");
    assert_eq!(merged[0].max_fuel, 50_000_000);
    assert!(!merged[0].workflow);
    assert_eq!(merged[1].name, "Onboarding");
    assert!(merged[1].workflow);
    assert_eq!(merged[1].idle_hibernate_ms, 15_000);

    // Empty capabilities / bindings must fail closed for every missing need.
    let bare = sample_worker("djinn-pr-42", merged.clone(), Some(Capabilities::default()));
    let errs = validate_manifest_against_spec(&manifest, &bare);
    assert!(
        errs.len() >= 9,
        "expected every unsatisfied need to fail closed, got: {errs:?}"
    );

    // Binding logical names to env-specific physical resources + granting matching caps succeeds!
    let mut spec = sample_worker(
        "djinn-pr-42",
        merged,
        Some(Capabilities {
            secrets: vec![SecretName("djinn-pr-42/slack_bot_token".into())],
            databases: vec![DbName("djinn-pr-42".into())],
            jobs: vec!["djinn-runner-pr-42".into()],
            streams: vec![StreamCapability::new(
                "events-pr-42",
                vec![StreamOp::Produce],
            )],
            services: vec![ServiceName("morph-pr-42".into())],
            dos: vec![
                DoCapability::all("Session"),
                DoCapability::with_worker("billing-pr-42", "Billing", vec![DoOp::Call]),
            ],
            cas: vec![CasOp::Read, CasOp::Write],
            leases: vec!["djinn/*".into()],
            egress: vec!["slack.com".into()],
            sandbox: None,
        }),
    );
    spec.secret_env.insert(
        "SLACK_BOT_TOKEN".into(),
        SecretName("djinn-pr-42/slack_bot_token".into()),
    );
    spec.bindings = ResourceBindings {
        databases: BTreeMap::from([("main".into(), DbName("djinn-pr-42".into()))]),
        jobs: BTreeMap::from([("runner".into(), "djinn-runner-pr-42".into())]),
        streams: BTreeMap::from([("events".into(), StreamName("events-pr-42".into()))]),
        services: BTreeMap::from([("morph".into(), ServiceName("morph-pr-42".into()))]),
        dos: BTreeMap::from([(
            "Billing".into(),
            DoTargetBinding::parse("billing-pr-42/Billing"),
        )]),
    };
    let ok_errs = validate_manifest_against_spec(&manifest, &spec);
    assert!(
        ok_errs.is_empty(),
        "expected clean contract, got: {ok_errs:?}"
    );

    // Binding a DO to a reserved system worker (`_ci` / `_temporal`) must be rejected.
    let mut evil = spec.clone();
    evil.bindings
        .dos
        .insert("Escape".into(), DoTargetBinding::parse("_ci/Run"));
    let known = KnownResources::default();
    let bind_errs = validate_worker_capabilities(&evil, &known);
    assert!(
        bind_errs
            .iter()
            .any(|e| e.contains("reserved system DO worker '_ci'")),
        "expected system DO binding rejection, got: {bind_errs:?}"
    );

    // Invalid service binding label (`evil.com/#`) must be rejected even when `capabilities: None`.
    let mut evil_svc = sample_worker("unrestricted", Vec::new(), None);
    evil_svc
        .bindings
        .services
        .insert("morph".into(), ServiceName("evil.com/#".into()));
    let svc_errs = validate_worker_capabilities(&evil_svc, &known);
    assert!(
        svc_errs.iter().any(|e| e.contains("invalid service label")),
        "expected invalid service label rejection even with capabilities: None, got: {svc_errs:?}"
    );
}
