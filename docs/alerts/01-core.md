# Slice 01 — Pure Alert Evaluator, Secret Guard & Host CPU %

## Goal

Add the pure sans-IO alert state machine in `alakir-core`, reserve `alerts/*` secrets from user workloads, and expose real host CPU % (`Option<f64>`) on `HostMetrics`.

## Scope

1. **`crates/alakir-core/src/alerts.rs` (new, pure sans-IO)**
   - Data types: `AlertSeverity` (`Warning`, `Critical`), `AlertEventKind` (`Firing`, `Escalated`, `Reminder`, `Resolved`), `AlertRuleKind`, `ActiveAlert`, `AlertEvent`, `NodeMetricSample`, `AlertSnapshot`, `AlertConfig`, `AlertTracker`.
   - `AlertSnapshot::from_cluster(now_ms, &ClusterState, BTreeMap<NodeId, NodeMetricSample>, raft_backup_error: Option<String>)`.
   - Default condition rules:
     - `disk-high:<node>`: warn ≥ 85%, crit ≥ 95%, clear < 80%, `for = 60s`.
     - `cpu-high:<node>`: warn ≥ 90%, clear < 80%, `for = 2m`.
     - `mem-high:<node>`: warn ≥ 90%, clear < 80%, `for = 2m`.
     - `node-down:<node>`: crit when `NodeStatus::Down`, clear on `Ready` (or removed), `for = 30s`.
     - `service-degraded:<svc>`: warn when `0 < healthy < replicas`, crit when `replicas > 0 && healthy == 0`, clear when `healthy >= replicas` (or deleted / scaled to 0), `for = 2m`.
     - `cert-expiring:<domain>`: warn `< 7d`, crit `< 48h`, clear `>= 7d`, immediate (`for = 0`).
     - `raft-backup-failed`: warn when last periodic S3 Raft backup returned `Err`, clear on `None`, immediate (`for = 0`).
   - One-shot event rule:
     - `job-failed:<id>`: fires once when a `JobRun` is `JobStatus::Failed(_)`; first `evaluate` call seeds existing terminal failed jobs so restarts/failovers never replay stale failures.
   - Reminder cadence: re-emits `Reminder` every 12h (`43_200_000 ms`) while a `Critical` condition alert remains active.
   - Bounded recent event history ring (`MAX_RECENT_EVENTS = 100`).

2. **Secret isolation (`crates/alakir-core/src/capabilities.rs`, `state.rs`, `alerts.rs`)**
   - `pub const ALERT_SLACK_WEBHOOK_SECRET: &str = "alerts/slack_webhook_url";`
   - `pub fn is_alert_secret(name: &str) -> bool { name.starts_with("alerts/") }`
   - Reject `alerts/*` in `Capabilities::allows_secret`, `KnownResources::from_state`, and service/worker deploy validation so user workloads can never read operator webhook secrets.

3. **Host CPU % (`crates/alakir-api/src/lib.rs`, `crates/alakir/src/runtime/mod.rs`)**
   - Add `#[serde(default, skip_serializing_if = "Option::is_none")] pub cpu_usage_pct: Option<f64>` to `HostMetrics`.
   - Pure parser `parse_proc_stat_cpu(contents: &str) -> Option<(u64, u64)>` (`busy`, `total` jiffies) + delta computation using a process-local `Mutex<Option<(u64, u64)>>`.

4. **Tests**
   - `crates/alakir-core/tests/alerts_pbt.rs`: deterministic PBTs covering pending window suppression, hysteresis (no flapping in deadband), `Warning -> Critical` escalation, 12h Critical reminders, `Resolved` on recovery, startup seeding (no old job replay), and bounded event history.
   - Unit tests for `parse_proc_stat_cpu` and `alerts/*` capability rejection.
