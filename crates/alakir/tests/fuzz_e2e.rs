//! End-to-end tests of Alakir's in-memory Wasm model checker & fuzzer (`alakir::fuzz`):
//! - O(1) CoW Mini-Neon DB branching via `InMemNeonBackend` (`PageServerCore::branch_timeline`)
//! - Full DO + Mini-Neon SQL + Streams + `PendingCmd` fault injection against `alakir_do_actors.wasm`
//! - Deterministic seed replay equivalence.

use std::path::PathBuf;
use std::sync::Arc;

use alakir::fuzz::{FuzzConfig, InMemNeonBackend, run_wasm_fuzz, run_wasm_fuzz_parallel};
use alakir::neon_compute::NeonCompute;
use alakir_core::fuzz::{FuzzPropertyStatus, FuzzStatus};
use alakir_core::types::{BranchName, DbName};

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

#[tokio::test]
async fn in_mem_neon_backend_cow_branches_are_isolated() {
    let backend = Arc::new(InMemNeonBackend::new());
    let backend_dyn: Arc<dyn alakir::neon_compute::NeonComputeBackend> = backend.clone();
    let compute = NeonCompute::new(backend_dyn);
    backend.ensure_db("app", "b0").await;

    let db = DbName("app".into());
    let b0 = BranchName("b0".into());
    compute
        .execute_sql(&db, &b0, "CREATE TABLE items (id INT PRIMARY KEY, v TEXT)")
        .await
        .unwrap();
    compute
        .execute_sql(&db, &b0, "INSERT INTO items VALUES (1, 'root')")
        .await
        .unwrap();

    let snap = backend.snapshot_handles("b0").await;
    backend.fork_all_from(&snap, "b1").await.unwrap();
    backend.fork_all_from(&snap, "b2").await.unwrap();

    let b1 = BranchName("b1".into());
    let b2 = BranchName("b2".into());
    compute
        .execute_sql(&db, &b1, "INSERT INTO items VALUES (2, 'left')")
        .await
        .unwrap();
    compute
        .execute_sql(&db, &b2, "INSERT INTO items VALUES (3, 'right')")
        .await
        .unwrap();

    let r0 = compute
        .execute_sql(&db, &b0, "SELECT COUNT(*) FROM items")
        .await
        .unwrap();
    let r1 = compute
        .execute_sql(&db, &b1, "SELECT id FROM items ORDER BY id")
        .await
        .unwrap();
    let r2 = compute
        .execute_sql(&db, &b2, "SELECT id FROM items ORDER BY id")
        .await
        .unwrap();

    assert_eq!(r0.rows[0][0].as_deref(), Some("1"));
    assert_eq!(r1.rows.len(), 2);
    assert_eq!(r1.rows[1][0].as_deref(), Some("2"));
    assert_eq!(r2.rows.len(), 2);
    assert_eq!(r2.rows[1][0].as_deref(), Some("3"));
}

#[tokio::test]
async fn wasm_fuzz_verifies_bank_ledger_do_db_streams_with_faults_and_determinism() {
    let wasm = load_actors_wasm();
    let cfg = FuzzConfig {
        seed: 2026_1207,
        duration_ms: 120_000,
        time_limit_ms: 180_000,
        max_steps: Some(260),
        max_frontier_buckets: 32,
        steps_per_branch: 20,
        enable_faults: true,
        fail_fast: false,
    };

    let report_a = run_wasm_fuzz(&wasm, cfg.clone())
        .await
        .expect("fuzz run A should succeed");

    assert_eq!(
        report_a.status,
        FuzzStatus::Passed,
        "unexpected fuzz failure: {:?}",
        report_a.counterexample
    );
    assert!(report_a.counterexample.is_none());
    assert!(
        report_a.stats.branches_created > 0,
        "expected UCB1 bandit branching"
    );
    assert!(
        report_a.stats.unique_buckets > 2,
        "expected multiple steering buckets"
    );
    assert!(
        report_a.stats.cmds_failed + report_a.stats.cmds_ambiguous > 0,
        "expected injected PendingCmd faults"
    );

    for p in &report_a.properties {
        assert_eq!(
            p.status,
            FuzzPropertyStatus::Passed,
            "property '{}' not green: {:?}",
            p.id,
            p
        );
        if p.id == "conservation_and_ledger" {
            assert!(
                p.hits >= 10,
                "expected frequent Eventually checks across branch & snapshot settling periods, got {} hits",
                p.hits
            );
        }
    }

    // Re-running with the exact same seed must produce identical exploration stats & property hits.
    let report_b = run_wasm_fuzz(&wasm, cfg)
        .await
        .expect("fuzz run B should succeed");
    assert_eq!(report_a.status, report_b.status);
    assert_eq!(report_a.stats.total_steps, report_b.stats.total_steps);
    assert_eq!(
        report_a.stats.branches_created,
        report_b.stats.branches_created
    );
    assert_eq!(report_a.stats.unique_buckets, report_b.stats.unique_buckets);
    assert_eq!(report_a.stats.cmds_completed, report_b.stats.cmds_completed);
    assert_eq!(report_a.stats.cmds_failed, report_b.stats.cmds_failed);
    assert_eq!(report_a.properties, report_b.properties);
}

fn load_buggy_actors_wasm() -> Vec<u8> {
    if let Ok(explicit) = std::env::var("ALAKIR_DO_ACTORS_BUGGY_WASM") {
        return std::fs::read(&explicit).expect("read ALAKIR_DO_ACTORS_BUGGY_WASM");
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
    let target_dir = workspace_root.join("target/fuzz-buggy");
    let wasm_path = target_dir.join("wasm32-unknown-unknown/release/alakir_do_actors.wasm");
    let status = std::process::Command::new("cargo")
        .args([
            "build",
            "-p",
            "alakir-do-actors",
            "--features",
            "buggy-fuzz",
            "--target",
            "wasm32-unknown-unknown",
            "--release",
        ])
        .env("CARGO_TARGET_DIR", &target_dir)
        .current_dir(workspace_root)
        .status()
        .expect("spawn cargo build buggy wasm32");
    assert!(
        status.success(),
        "building buggy alakir-do-actors wasm failed"
    );
    std::fs::read(&wasm_path).expect("read buggy alakir_do_actors.wasm")
}

#[tokio::test]
async fn wasm_fuzz_catches_and_shrinks_duplicate_cast_bug() {
    let wasm = load_buggy_actors_wasm();
    let report = run_wasm_fuzz(
        &wasm,
        FuzzConfig {
            seed: 4242,
            duration_ms: 120_000,
            time_limit_ms: 180_000,
            max_steps: Some(250),
            max_frontier_buckets: 32,
            steps_per_branch: 20,
            enable_faults: true,
            fail_fast: false,
        },
    )
    .await
    .expect("buggy fuzz run should execute cleanly");

    assert_eq!(report.status, FuzzStatus::Failed);
    // Default mode (fail_fast = false) keeps exploring the full budget even after finding the first
    // bug, uncovering BOTH the Always (`no_overcredit`) and Eventually (`conservation_and_ledger`)
    // violations on the buggy build.
    assert!(
        report.stats.total_steps >= 250,
        "expected full exploration budget even on buggy build, got {} steps",
        report.stats.total_steps
    );
    assert!(
        report.counterexamples.len() >= 2,
        "expected multiple violated properties to be collected, got {:?}",
        report
            .counterexamples
            .iter()
            .map(|c| &c.property_id)
            .collect::<Vec<_>>()
    );
    let ce = report
        .counterexample
        .expect("expected primary counterexample for duplicate-cast bug");
    assert!(
        matches!(
            ce.property_id.as_str(),
            "no_overcredit" | "conservation_and_ledger"
        ),
        "unexpected violated property: {} ({})",
        ce.property_id,
        ce.message
    );
    assert!(
        !ce.minimized_steps.is_empty(),
        "expected non-empty minimized trace"
    );
    assert!(
        (ce.minimized_steps.len() as u64) <= ce.original_steps,
        "shrunk trace should not exceed original length"
    );
    assert!(
        (ce.minimized_steps.len() as u64) < ce.original_steps && ce.minimized_steps.len() <= 20,
        "expected delta-debugging shrinker to compress trace, got {} steps (from {})",
        ce.minimized_steps.len(),
        ce.original_steps
    );
}

#[tokio::test]
async fn wasm_fuzz_parallel_merges_coverage_and_stops_on_bug() {
    let wasm = load_actors_wasm();
    let merged = run_wasm_fuzz_parallel(
        &wasm,
        FuzzConfig {
            seed: 2026_1207,
            duration_ms: 120_000,
            time_limit_ms: 180_000,
            max_steps: Some(260),
            max_frontier_buckets: 32,
            steps_per_branch: 20,
            enable_faults: true,
            fail_fast: false,
        },
        2,
    )
    .await
    .expect("parallel fuzz run should succeed");
    assert_eq!(merged.status, FuzzStatus::Passed);
    assert!(merged.stats.total_steps >= 400);
}

#[tokio::test]
async fn wasm_fuzz_time_driven_mode_runs_for_duration_within_time_limit() {
    let wasm = load_actors_wasm();
    let report = run_wasm_fuzz(
        &wasm,
        FuzzConfig {
            seed: 2026_1207,
            duration_ms: 1_500,
            time_limit_ms: 60_000,
            max_steps: None,
            max_frontier_buckets: 24,
            steps_per_branch: 20,
            enable_faults: true,
            fail_fast: false,
        },
    )
    .await
    .expect("time-driven fuzz run should complete");
    assert!(
        report.counterexample.is_none(),
        "unexpected counterexample: {:?}",
        report.counterexample
    );
    assert!(
        report.stats.elapsed_ms >= 1_400,
        "expected fuzzing to run for ~duration_ms (1500ms), finished in {}ms",
        report.stats.elapsed_ms
    );
    assert!(
        report.stats.elapsed_ms <= 60_500,
        "expected hard time_limit_ms to cap run, took {}ms",
        report.stats.elapsed_ms
    );
    assert!(
        report.stats.total_steps >= 10,
        "expected meaningful exploration steps within 1.5s, got {}",
        report.stats.total_steps
    );
}
