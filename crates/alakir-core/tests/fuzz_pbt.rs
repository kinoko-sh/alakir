use std::collections::BTreeMap;

use alakir_core::ci::{
    CiNodeKind, CiRunState, EvaluatedTarget, FuzzSuiteSpec, ImpureEffectSpec, RawDerivation,
    attach_fuzz_suites, attach_impure_effects, build_ci_dag,
};
use alakir_core::fuzz::{
    BanditConfig, BanditFrontier, DeterministicRng, FuzzPropertyKind, FuzzPropertyResult,
    FuzzPropertyStatus, FuzzReport, FuzzStats, FuzzStatus,
};
use alakir_core::types::CasDigest;

#[test]
fn pbt_bandit_frontier_bounded_and_explores_unpulled_first() {
    for seed in 1u64..=32 {
        let mut rng = DeterministicRng::new(seed);
        let max_buckets = 4 + rng.gen_range(12);
        let mut bandit = BanditFrontier::new(BanditConfig {
            max_buckets,
            exploration_c: 1.414,
        });

        // Insert more buckets than capacity and verify strict size bound.
        for i in 0..(max_buckets * 3) {
            let key = format!("bucket-{}", i);
            let (is_new, evicted) = bandit.observe(&key);
            assert!(is_new);
            if i >= max_buckets {
                assert!(evicted.is_some());
            }
            assert!(bandit.len() <= max_buckets);
            if let Some(chosen) = bandit.select().map(str::to_string) {
                let reward = if rng.gen_bool(1, 3) { 1.0 } else { 0.0 };
                bandit.record_reward(&chosen, reward);
            }
        }
        assert_eq!(bandit.len(), max_buckets);
    }
}

#[test]
fn bandit_prefers_high_reward_arm_while_still_exploring() {
    let mut bandit = BanditFrontier::new(BanditConfig::default());
    bandit.observe("cold");
    bandit.observe("hot");
    bandit.observe("fresh");

    // All three unpulled arms must be selected before any arm is pulled twice.
    let mut seen = Vec::new();
    for _ in 0..3 {
        let k = bandit.select().unwrap().to_string();
        seen.push(k.clone());
        let r = if k == "hot" { 2.0 } else { 0.0 };
        bandit.record_reward(&k, r);
    }
    seen.sort();
    assert_eq!(seen, vec!["cold", "fresh", "hot"]);

    // Run 60 pulls where "hot" yields consistent reward; "hot" should dominate pulls while others
    // still get non-zero exploration.
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    for _ in 0..60 {
        let k = bandit.select().unwrap().to_string();
        *counts.entry(k.clone()).or_default() += 1;
        let r = if k == "hot" { 1.0 } else { 0.0 };
        bandit.record_reward(&k, r);
    }
    assert!(counts["hot"] > counts["cold"] * 2);
    assert!(counts["cold"] >= 1 && counts["fresh"] >= 1);
}

#[test]
fn fuzz_suites_attach_on_prs_and_gate_impure_effects() {
    let drv_path = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-app-wasm.drv".to_string();
    let targets = vec![EvaluatedTarget {
        attr: "packages.x86_64-linux.app-wasm".into(),
        drv_path: drv_path.clone(),
        system: "x86_64-linux".into(),
    }];
    let mut drvs = BTreeMap::new();
    let mut outputs = BTreeMap::new();
    outputs.insert(
        "out".into(),
        "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-app-wasm".into(),
    );
    drvs.insert(
        drv_path.clone(),
        RawDerivation {
            system: "x86_64-linux".into(),
            input_drvs: vec![],
            outputs,
        },
    );

    let mut nodes = build_ci_dag(&targets, &drvs, &Default::default(), false);
    attach_fuzz_suites(
        &mut nodes,
        &[FuzzSuiteSpec {
            name: "bank-invariants".into(),
            needs: vec![],
            wasm_source: "packages.x86_64-linux.app-wasm".into(),
            wasm_rel_path: Some("lib/app.wasm".into()),
            time: Some("5m".into()),
            time_limit: Some("6m".into()),
            time_s: 0,
            steps: 0,
            seed: Some(42),
            time_limit_s: 0,
            system: "x86_64-linux".into(),
        }],
    );

    let fuzz_node = nodes
        .get("fuzz:bank-invariants")
        .expect("fuzz node attached");
    assert!(fuzz_node.kind.is_fuzz());
    assert_eq!(fuzz_node.deps.len(), 1);
    assert!(matches!(
        &fuzz_node.kind,
        CiNodeKind::Fuzz {
            time_s: 300,
            time_limit_s: 360,
            steps: 0,
            ..
        }
    ));

    // On main, impure CD effects with empty `needs` wait on both pure targets AND fuzz suites.
    attach_impure_effects(
        &mut nodes,
        &[ImpureEffectSpec {
            name: "deploy".into(),
            only_ref: Some("refs/heads/main".into()),
            needs: vec![],
            store_path: "packages.x86_64-linux.app-wasm".into(),
            exec: vec!["deploy".into()],
            env: BTreeMap::new(),
            secret_env: BTreeMap::new(),
            placement: BTreeMap::new(),
            system: "x86_64-linux".into(),
            concurrency_group: None,
        }],
        Some("refs/heads/main"),
    );
    let eff = nodes.get("effect:deploy").expect("effect attached");
    assert!(eff.deps.contains(&"fuzz:bank-invariants".to_string()));

    // Fuzz CAS report digest is pinned by `collect_cas_roots`.
    let mut run = CiRunState::new(
        "run-1".into(),
        "acme/app".into(),
        "github:acme/app/main".into(),
        vec![],
        None,
        Some("refs/heads/main".into()),
        "push".into(),
        false,
        1_000,
    );
    run.apply_eval_result(nodes, None, 1_010);
    let report_digest =
        CasDigest("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into());
    run.set_fuzz_report_digest("fuzz:bank-invariants", report_digest.clone());
    let mut roots = Default::default();
    run.collect_cas_roots(&mut roots);
    assert!(roots.contains(&report_digest));
    assert!(matches!(
        &run.nodes["fuzz:bank-invariants"].kind,
        CiNodeKind::Fuzz { report_digest: Some(d), .. } if d == &report_digest
    ));
}

#[test]
fn fuzz_report_all_green_requires_sometimes_reached() {
    let mut report = FuzzReport {
        model_name: "bank".into(),
        seed: 7,
        status: FuzzStatus::Passed,
        properties: vec![
            FuzzPropertyResult {
                id: "conservation".into(),
                name: "Conservation of Money".into(),
                what: "Sum of balances stays constant".into(),
                kind: FuzzPropertyKind::Always,
                status: FuzzPropertyStatus::Passed,
                hits: 500,
                first_hit_step: Some(1),
                violation: None,
            },
            FuzzPropertyResult {
                id: "retry-ok".into(),
                name: "Ambiguous DB retry recovers".into(),
                what: "At least one ambiguous DB fault still converges".into(),
                kind: FuzzPropertyKind::Sometimes,
                status: FuzzPropertyStatus::Unreached,
                hits: 0,
                first_hit_step: None,
                violation: None,
            },
        ],
        stats: FuzzStats::default(),
        counterexample: None,
        counterexamples: Vec::new(),
    };
    assert!(!report.all_green());
    report.properties[1].status = FuzzPropertyStatus::Passed;
    report.properties[1].hits = 3;
    assert!(report.all_green());
}

#[test]
fn duration_parser_and_time_budget_resolution() {
    use alakir_core::fuzz::{format_duration_ms, parse_duration_ms, resolve_time_budget_ms};

    assert_eq!(parse_duration_ms("500ms").unwrap(), 500);
    assert_eq!(parse_duration_ms("30s").unwrap(), 30_000);
    assert_eq!(parse_duration_ms("30").unwrap(), 30_000);
    assert_eq!(parse_duration_ms("5m").unwrap(), 300_000);
    assert_eq!(parse_duration_ms("5m30s").unwrap(), 330_000);
    assert_eq!(parse_duration_ms("1h30m").unwrap(), 5_400_000);
    assert_eq!(parse_duration_ms("2m15s500ms").unwrap(), 135_500);
    assert!(parse_duration_ms("").is_err());
    assert!(parse_duration_ms("0s").is_err());
    assert!(parse_duration_ms("0").is_err());
    assert!(parse_duration_ms("5x").is_err());
    assert!(parse_duration_ms("-5s").is_err());

    assert_eq!(format_duration_ms(850), "850ms");
    assert_eq!(format_duration_ms(6_500), "6.5s");
    assert_eq!(format_duration_ms(302_000), "5m02s");
    assert_eq!(format_duration_ms(3_900_000), "1h05m");

    // Only `time` -> adds settling/shrinking headroom (clamped 10s..60s).
    assert_eq!(
        resolve_time_budget_ms(Some(300_000), None),
        (300_000, 360_000)
    );
    assert_eq!(resolve_time_budget_ms(Some(15_000), None), (15_000, 25_000));
    // Only `time_limit` -> reserves 20% headroom for settling.
    assert_eq!(resolve_time_budget_ms(None, Some(30_000)), (24_000, 30_000));
    // Both set -> hard limit caps fuzz time.
    assert_eq!(
        resolve_time_budget_ms(Some(300_000), Some(180_000)),
        (180_000, 180_000)
    );
    assert_eq!(
        resolve_time_budget_ms(Some(300_000), Some(330_000)),
        (300_000, 330_000)
    );
}
