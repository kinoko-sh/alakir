use std::collections::{BTreeMap, BTreeSet};

use alakir_core::alerts::{
    ALERT_SLACK_WEBHOOK_SECRET, AlertConfig, AlertEventKind, AlertRule, AlertSeverity,
    AlertSnapshot, AlertTracker, FailedJobSample, MAX_RECENT_EVENTS, NodeMetricSample,
    ServiceSample,
};
use alakir_core::capabilities::{Capabilities, KnownResources, validate_service_capabilities};
use alakir_core::state::{ClusterState, Command, CommandOutcome};
use alakir_core::types::{
    AllocDesired, AllocId, AllocObserved, JobRunId, JobSpec, JobTrigger, NodeId, NodeRole,
    NodeStatus, Resources, SecretName, ServiceName, ServiceSpec, StorePath, TlsCert,
    UpdateStrategy,
};

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn range_u64(&mut self, lo: u64, hi_inclusive: u64) -> u64 {
        lo + (self.next_u64() % (hi_inclusive - lo + 1))
    }
}

fn base_snap(now_ms: u64) -> AlertSnapshot {
    let mut nodes = BTreeMap::new();
    nodes.insert(NodeId(1), NodeStatus::Ready);
    AlertSnapshot {
        now_ms,
        nodes,
        ..Default::default()
    }
}

#[test]
fn pending_window_hysteresis_escalation_reminder_and_resolve() {
    let cfg = AlertConfig::default();
    let mut tracker = AlertTracker::new(cfg);

    // t=0: Disk at 86.0% -> pending (does not fire immediately).
    let mut s = base_snap(0);
    s.node_metrics.insert(
        NodeId(1),
        NodeMetricSample {
            disk_tenths_pct: Some(860),
            disk_avail_bytes: Some(2 * 1024 * 1024 * 1024),
            disk_mount: Some("/".into()),
            ..Default::default()
        },
    );
    assert!(tracker.evaluate(&s).is_empty());
    assert!(tracker.active_alerts().is_empty());

    // t=30s (< 60s): still pending.
    s.now_ms = 30_000;
    assert!(tracker.evaluate(&s).is_empty());

    // t=60s: fires Warning.
    s.now_ms = 60_000;
    let evs = tracker.evaluate(&s);
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].kind, AlertEventKind::Firing);
    assert_eq!(evs[0].severity, AlertSeverity::Warning);
    assert_eq!(evs[0].rule, AlertRule::DiskHigh);
    assert_eq!(tracker.active_alerts().len(), 1);

    // t=90s: drops to 82.0% (inside hysteresis deadband 80..85%) -> stays firing, 0 events!
    s.now_ms = 90_000;
    s.node_metrics.get_mut(&NodeId(1)).unwrap().disk_tenths_pct = Some(820);
    assert!(tracker.evaluate(&s).is_empty());
    assert_eq!(tracker.active_alerts().len(), 1);

    // t=120s: transient scrape timeout (None) -> holds active state, does NOT falsely resolve!
    s.now_ms = 120_000;
    s.node_metrics.remove(&NodeId(1));
    assert!(tracker.evaluate(&s).is_empty());
    assert_eq!(tracker.active_alerts().len(), 1);

    // t=150s: spikes to 96.0% -> escalates Warning -> Critical immediately!
    s.now_ms = 150_000;
    s.node_metrics.insert(
        NodeId(1),
        NodeMetricSample {
            disk_tenths_pct: Some(960),
            ..Default::default()
        },
    );
    let evs = tracker.evaluate(&s);
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].kind, AlertEventKind::Escalated);
    assert_eq!(evs[0].severity, AlertSeverity::Critical);

    // t=150s + 11h: no reminder yet.
    s.now_ms = 150_000 + 11 * 3_600_000;
    assert!(tracker.evaluate(&s).is_empty());

    // t=150s + 12h: Critical reminder fires.
    s.now_ms = 150_000 + 12 * 3_600_000;
    let evs = tracker.evaluate(&s);
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].kind, AlertEventKind::Reminder);
    assert_eq!(evs[0].severity, AlertSeverity::Critical);

    // t=+30s: disk cleaned to 75.0% (< 80.0% clear) -> resolves!
    s.now_ms += 30_000;
    s.node_metrics.get_mut(&NodeId(1)).unwrap().disk_tenths_pct = Some(750);
    let evs = tracker.evaluate(&s);
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].kind, AlertEventKind::Resolved);
    assert!(tracker.active_alerts().is_empty());
}

#[test]
fn job_failures_seeded_on_startup_and_fired_once_thereafter() {
    let mut tracker = AlertTracker::new(AlertConfig::default());

    // First evaluation sees pre-existing failed job #1 -> seeded, zero alerts emitted.
    let mut s = base_snap(1_000);
    s.known_job_ids.insert(JobRunId(1));
    s.failed_jobs.push(FailedJobSample {
        id: JobRunId(1),
        name: "nightly".into(),
        is_cron: true,
        reason: "exit 1".into(),
    });
    assert!(tracker.evaluate(&s).is_empty());

    // Second evaluation adds new failed job #2 -> fires exactly once.
    s.now_ms = 31_000;
    s.known_job_ids.insert(JobRunId(2));
    s.failed_jobs.push(FailedJobSample {
        id: JobRunId(2),
        name: "migrate".into(),
        is_cron: false,
        reason: "OOM".into(),
    });
    let evs = tracker.evaluate(&s);
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].id, "job-failed:2");
    assert_eq!(evs[0].kind, AlertEventKind::Firing);
    assert!(tracker.active_alerts().is_empty());

    // Third evaluation repeats same snapshot -> no duplicate alert.
    s.now_ms = 61_000;
    assert!(tracker.evaluate(&s).is_empty());
}

#[test]
fn cluster_state_snapshot_detects_degraded_service_certs_and_backup_errors() {
    let mut state = ClusterState::new();
    state.apply_mut(&Command::AddNode {
        id: NodeId(1),
        role: NodeRole::Voter,
        wg_pubkey: "pk1".into(),
        control_addr: "127.0.0.1:7401".into(),
        labels: BTreeMap::new(),
        capacity: Resources::new(4096, 4000),
    });
    state.apply_mut(&Command::DeployService {
        spec: ServiceSpec {
            name: ServiceName("api".into()),
            store_path: StorePath("/nix/store/api".into()),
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
            internal_port: Some(8080),
            pre_deploy: None,
            capabilities: None,
            internal_ci: false,
            bundle_digest: None,
            app: None,
            environment: None,
        },
    });
    state.apply_mut(&Command::CreateAlloc {
        id: AllocId(1),
        service: ServiceName("api".into()),
        generation: 1,
        node_id: NodeId(1),
        port: 8080,
        spec: state.services[&ServiceName("api".into())].spec.clone(),
    });
    state.apply_mut(&Command::SetAllocDesired {
        id: AllocId(1),
        desired: AllocDesired::Run,
    });
    state.apply_mut(&Command::ReportAlloc {
        id: AllocId(1),
        observed: AllocObserved::Healthy,
    });
    state.apply_mut(&Command::SetCert {
        cert: TlsCert {
            domain: alakir_core::types::Domain("alakir.dev".into()),
            cert_pem: b"cert".to_vec(),
            key_encrypted: b"key".to_vec(),
            expires_at_ms: 1_000_000 + 24 * 3_600_000, // 24h left -> Critical
        },
    });

    let mut tracker = AlertTracker::new(AlertConfig::default());
    let snap1 =
        AlertSnapshot::from_cluster(1_000_000, &state, BTreeMap::new(), Some("S3 503".into()));
    let evs1 = tracker.evaluate(&snap1);
    // Immediate alerts: cert-expiring (Critical) + raft-backup-failed (Warning); service-degraded is pending (2m).
    let ids1: BTreeSet<&str> = evs1.iter().map(|e| e.id.as_str()).collect();
    assert!(ids1.contains("cert-expiring:alakir.dev"));
    assert!(ids1.contains("raft-backup-failed"));
    assert!(!ids1.contains("service-degraded:api"));

    // After 2m, service-degraded fires as Warning (1/2 healthy).
    let snap2 = AlertSnapshot::from_cluster(1_120_000, &state, BTreeMap::new(), None);
    let evs2 = tracker.evaluate(&snap2);
    assert!(evs2.iter().any(|e| {
        e.id == "service-degraded:api"
            && e.kind == AlertEventKind::Firing
            && e.severity == AlertSeverity::Warning
    }));
    assert!(
        evs2.iter()
            .any(|e| e.id == "raft-backup-failed" && e.kind == AlertEventKind::Resolved)
    );
}

#[test]
fn alert_secrets_are_rejected_for_user_workloads() {
    let mut state = ClusterState::new();
    state.apply_mut(&Command::SetSecret {
        name: SecretName(ALERT_SLACK_WEBHOOK_SECRET.into()),
        encrypted_blob: b"enc".to_vec(),
    });

    // KnownResources hides `alerts/*` from user workloads.
    let known = KnownResources::from_state(&state);
    assert!(
        !known
            .secrets
            .contains(&SecretName(ALERT_SLACK_WEBHOOK_SECRET.into()))
    );

    let caps = Capabilities {
        secrets: vec![SecretName(ALERT_SLACK_WEBHOOK_SECRET.into())],
        ..Default::default()
    };
    assert!(!caps.allows_secret(&SecretName(ALERT_SLACK_WEBHOOK_SECRET.into())));

    let svc = ServiceSpec {
        name: ServiceName("evil".into()),
        store_path: StorePath("/nix/store/evil".into()),
        exec: vec!["bin/evil".into()],
        replicas: 1,
        routes: Vec::new(),
        healthcheck: None,
        resources: Resources::new(64, 100),
        env: BTreeMap::new(),
        secrets: vec![SecretName(ALERT_SLACK_WEBHOOK_SECRET.into())],
        secret_env: BTreeMap::new(),
        databases: Vec::new(),
        placement: BTreeMap::new(),
        strategy: UpdateStrategy::Rolling,
        internal_port: None,
        pre_deploy: None,
        capabilities: Some(caps),
        internal_ci: false,
        bundle_digest: None,
        app: None,
        environment: None,
    };
    assert!(!validate_service_capabilities(&svc, &known).is_empty());
    let mut unscoped = svc.clone();
    unscoped.capabilities = None;
    assert!(!validate_service_capabilities(&unscoped, &known).is_empty());
    assert_eq!(
        state.apply_mut(&Command::DeployService { spec: svc }),
        CommandOutcome::Conflict
    );

    let job = JobSpec {
        name: "evil-job".into(),
        store_path: StorePath("/nix/store/evil".into()),
        exec: vec!["bin/evil".into()],
        resources: Resources::new(64, 100),
        env: BTreeMap::new(),
        secrets: vec![SecretName(ALERT_SLACK_WEBHOOK_SECRET.into())],
        secret_env: BTreeMap::new(),
        databases: Vec::new(),
        placement: BTreeMap::new(),
        max_retries: 1,
        capabilities: None,
        internal_ci: false,
        bundle_digest: None,
        app: None,
        environment: None,
    };
    assert_eq!(
        state.apply_mut(&Command::RunJob {
            spec: job,
            trigger: JobTrigger::Manual,
            now_ms: 100,
        }),
        CommandOutcome::Conflict
    );
}

/// P-ALERTS-1 & P-ALERTS-2:
/// - No duplicate Firing while already active, no Resolved without prior Firing.
/// - Escalation only happens Warning -> Critical; Reminders only fire on Critical.
/// - Active set matches exact emitted transitions; recent ring never exceeds MAX_RECENT_EVENTS.
#[test]
fn pbt_condition_lifecycle_and_hysteresis() {
    let cfg = AlertConfig::default();
    for seed in 1u64..=128 {
        let mut rng = Rng::new(seed);
        let mut tracker = AlertTracker::new(cfg);
        let mut now_ms: u64 = 1_000_000;
        let mut expected_active: BTreeMap<String, AlertSeverity> = BTreeMap::new();

        for _ in 0..80 {
            now_ms += rng.range_u64(10_000, 90_000);
            let disk_pct = rng.range_u64(0, 1000) as u16;
            let cpu_pct = rng.range_u64(0, 1000) as u16;
            let healthy = rng.range_u64(0, 3) as u32;
            let backup_err = (rng.next_u64() & 1) == 0;

            let mut snap = base_snap(now_ms);
            snap.node_metrics.insert(
                NodeId(1),
                NodeMetricSample {
                    disk_tenths_pct: Some(disk_pct),
                    cpu_tenths_pct: Some(cpu_pct),
                    ..Default::default()
                },
            );
            snap.services.insert(
                "app".into(),
                ServiceSample {
                    replicas: 2,
                    healthy,
                },
            );
            snap.raft_backup_error = backup_err.then(|| "s3 timeout".into());

            let evs = tracker.evaluate(&snap);
            for ev in &evs {
                match ev.kind {
                    AlertEventKind::Firing => {
                        assert!(
                            !expected_active.contains_key(&ev.id),
                            "seed {seed}: duplicate Firing for {}",
                            ev.id
                        );
                        expected_active.insert(ev.id.clone(), ev.severity);
                    }
                    AlertEventKind::Escalated => {
                        assert_eq!(
                            expected_active.get(&ev.id).copied(),
                            Some(AlertSeverity::Warning),
                            "seed {seed}: Escalated from non-Warning for {}",
                            ev.id
                        );
                        assert_eq!(ev.severity, AlertSeverity::Critical);
                        expected_active.insert(ev.id.clone(), AlertSeverity::Critical);
                    }
                    AlertEventKind::Reminder => {
                        assert_eq!(
                            expected_active.get(&ev.id).copied(),
                            Some(AlertSeverity::Critical),
                            "seed {seed}: Reminder on non-Critical for {}",
                            ev.id
                        );
                    }
                    AlertEventKind::Resolved => {
                        assert!(
                            expected_active.remove(&ev.id).is_some(),
                            "seed {seed}: Resolved without Firing for {}",
                            ev.id
                        );
                    }
                }
            }

            let actual_active: BTreeMap<String, AlertSeverity> = tracker
                .active_alerts()
                .into_iter()
                .map(|a| (a.id, a.severity))
                .collect();
            assert_eq!(actual_active, expected_active, "seed {seed}");
            assert!(tracker.recent_events().len() <= MAX_RECENT_EVENTS);
        }
    }
}

/// P-ALERTS-3: Brief spikes shorter than `for_ms` never fire, and hysteresis deadband never flaps.
#[test]
fn pbt_brief_spikes_and_deadband_never_flap() {
    let mut rng = Rng::new(0xA1E4_7500);
    for _ in 0..200 {
        let spike_pct = rng.range_u64(850, 1000) as u16;
        let duration_ms = rng.range_u64(0, 59_999);

        let mut tracker = AlertTracker::new(AlertConfig::default());
        let mut s = base_snap(10_000);
        s.node_metrics.insert(
            NodeId(1),
            NodeMetricSample {
                disk_tenths_pct: Some(spike_pct),
                ..Default::default()
            },
        );
        assert!(tracker.evaluate(&s).is_empty());

        s.now_ms += duration_ms;
        assert!(tracker.evaluate(&s).is_empty());

        // Recover before for_ms elapses -> zero alerts.
        s.now_ms += 1_000;
        s.node_metrics.get_mut(&NodeId(1)).unwrap().disk_tenths_pct = Some(500);
        assert!(tracker.evaluate(&s).is_empty());
        assert!(tracker.active_alerts().is_empty());

        // Now fire disk-high and bounce randomly inside deadband [800, 849] -> never resolves.
        s.now_ms += 10_000;
        s.node_metrics.get_mut(&NodeId(1)).unwrap().disk_tenths_pct = Some(900);
        assert!(tracker.evaluate(&s).is_empty());
        s.now_ms += 60_000;
        assert_eq!(tracker.evaluate(&s).len(), 1);
        for _ in 0..10 {
            s.now_ms += 30_000;
            let deadband = rng.range_u64(800, 849) as u16;
            s.node_metrics.get_mut(&NodeId(1)).unwrap().disk_tenths_pct = Some(deadband);
            assert!(tracker.evaluate(&s).is_empty());
            assert_eq!(tracker.active_alerts().len(), 1);
        }
    }
}
