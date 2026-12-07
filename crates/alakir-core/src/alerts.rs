//! Pure, sans-IO operator alert evaluator.
//!
//! Zero I/O, zero clocks, zero floats in core state comparisons:
//! percentages are represented as fixed-point tenths (`0..=1000`, e.g. `850` = `85.0%`).
//!
//! Designed to run in leader memory (zero Core Raft writes):
//! - Condition alerts use a `for_ms` pending window and hysteresis (`clear_below`) to prevent
//!   flapping during rolling deploys and transient spikes.
//! - Escalation (`Warning -> Critical`) emits immediately; active `Critical` alerts re-emit a
//!   `Reminder` every `critical_reminder_ms` (default 12h).
//! - One-shot job failures seed existing terminal failures on the first tick so leader failovers
//!   and daemon restarts never replay stale failures.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::state::ClusterState;
use crate::types::{
    AllocDesired, AllocObserved, JobRunId, JobStatus, JobTrigger, NodeId, NodeStatus,
};

/// Encrypted cluster secret holding the Slack Incoming Webhook URL.
pub const ALERT_SLACK_WEBHOOK_SECRET: &str = "alerts/slack_webhook_url";

/// Maximum recent alert events retained in leader memory for `/v1/alerts`.
pub const MAX_RECENT_EVENTS: usize = 100;

/// Returns `true` for reserved operator alert secrets that user workloads may never read.
pub fn is_alert_secret(name: &str) -> bool {
    name.starts_with("alerts/")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum AlertSeverity {
    Warning,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum AlertEventKind {
    Firing,
    Escalated,
    Reminder,
    Resolved,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum AlertRule {
    DiskHigh,
    CpuHigh,
    MemHigh,
    NodeDown,
    ServiceDegraded,
    CertExpiring,
    RaftBackupFailed,
    JobFailed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct ActiveAlert {
    pub id: String,
    pub rule: AlertRule,
    pub severity: AlertSeverity,
    pub subject: String,
    pub summary: String,
    pub started_at_ms: u64,
    pub last_notified_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct AlertEvent {
    pub id: String,
    pub rule: AlertRule,
    pub kind: AlertEventKind,
    pub severity: AlertSeverity,
    pub subject: String,
    pub summary: String,
    pub ts_ms: u64,
}

/// Live resource gauges scraped from a node's `/v1/metrics` endpoint (fixed-point tenths of %).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeMetricSample {
    /// Host CPU usage in tenths of a percent (`0..=1000`), if available.
    pub cpu_tenths_pct: Option<u16>,
    /// Host memory usage in tenths of a percent (`0..=1000`), if available.
    pub mem_tenths_pct: Option<u16>,
    /// Data-dir filesystem usage in tenths of a percent (`0..=1000`), if available.
    pub disk_tenths_pct: Option<u16>,
    pub disk_avail_bytes: Option<u64>,
    pub disk_mount: Option<String>,
}

/// Convert a floating-point percentage (`0.0..=100.0`) to fixed-point tenths (`0..=1000`).
pub fn pct_to_tenths(pct: f64) -> Option<u16> {
    if !pct.is_finite() {
        return None;
    }
    Some((pct.clamp(0.0, 100.0) * 10.0).round() as u16)
}

/// Convert `(used, total)` bytes to fixed-point tenths of a percent (`0..=1000`).
pub fn ratio_to_tenths(used: u64, total: u64) -> Option<u16> {
    if total == 0 {
        return None;
    }
    let tenths = ((used as u128).saturating_mul(1000) / (total as u128)).min(1000) as u16;
    Some(tenths)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedJobSample {
    pub id: JobRunId,
    pub name: String,
    pub is_cron: bool,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSample {
    pub replicas: u32,
    pub healthy: u32,
}

/// Point-in-time cluster observation fed into [`AlertTracker::evaluate`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AlertSnapshot {
    pub now_ms: u64,
    pub nodes: BTreeMap<NodeId, NodeStatus>,
    pub node_metrics: BTreeMap<NodeId, NodeMetricSample>,
    pub services: BTreeMap<String, ServiceSample>,
    pub certs: BTreeMap<String, u64>,
    pub failed_jobs: Vec<FailedJobSample>,
    pub known_job_ids: BTreeSet<JobRunId>,
    pub raft_backup_error: Option<String>,
}

impl AlertSnapshot {
    /// Build a snapshot directly from committed `ClusterState` + scraped per-node metrics.
    pub fn from_cluster(
        now_ms: u64,
        state: &ClusterState,
        node_metrics: BTreeMap<NodeId, NodeMetricSample>,
        raft_backup_error: Option<String>,
    ) -> Self {
        let nodes = state.nodes.iter().map(|(id, n)| (*id, n.status)).collect();

        let mut healthy_by_svc: BTreeMap<&str, u32> = BTreeMap::new();
        for alloc in state.allocs.values() {
            if matches!(alloc.desired, AllocDesired::Run)
                && matches!(alloc.observed, AllocObserved::Healthy)
            {
                *healthy_by_svc.entry(&alloc.service.0).or_default() += 1;
            }
        }
        let services = state
            .services
            .iter()
            .map(|(name, svc)| {
                let healthy = healthy_by_svc.get(name.0.as_str()).copied().unwrap_or(0);
                (
                    name.0.clone(),
                    ServiceSample {
                        replicas: svc.spec.replicas,
                        healthy,
                    },
                )
            })
            .collect();

        let certs = state
            .certs
            .iter()
            .map(|(domain, cert)| (domain.0.clone(), cert.expires_at_ms))
            .collect();

        let mut failed_jobs = Vec::new();
        let mut known_job_ids = BTreeSet::new();
        for job in state.jobs.values() {
            known_job_ids.insert(job.id);
            if let JobStatus::Failed(reason) = &job.status {
                failed_jobs.push(FailedJobSample {
                    id: job.id,
                    name: job.spec.name.clone(),
                    is_cron: matches!(job.trigger, JobTrigger::Cron { .. }),
                    reason: reason.clone(),
                });
            }
        }

        Self {
            now_ms,
            nodes,
            node_metrics,
            services,
            certs,
            failed_jobs,
            known_job_ids,
            raft_backup_error,
        }
    }
}

/// Thresholds and timing windows for [`AlertTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlertConfig {
    pub disk_warn_tenths: u16,
    pub disk_crit_tenths: u16,
    pub disk_clear_tenths: u16,
    pub disk_for_ms: u64,

    pub cpu_warn_tenths: u16,
    pub cpu_clear_tenths: u16,
    pub cpu_for_ms: u64,

    pub mem_warn_tenths: u16,
    pub mem_clear_tenths: u16,
    pub mem_for_ms: u64,

    pub node_down_for_ms: u64,
    pub service_degraded_for_ms: u64,

    pub cert_warn_ms: u64,
    pub cert_crit_ms: u64,

    pub critical_reminder_ms: u64,
}

impl Default for AlertConfig {
    fn default() -> Self {
        Self {
            disk_warn_tenths: 850,
            disk_crit_tenths: 950,
            disk_clear_tenths: 800,
            disk_for_ms: 60_000,

            cpu_warn_tenths: 900,
            cpu_clear_tenths: 800,
            cpu_for_ms: 120_000,

            mem_warn_tenths: 900,
            mem_clear_tenths: 800,
            mem_for_ms: 120_000,

            node_down_for_ms: 30_000,
            service_degraded_for_ms: 120_000,

            cert_warn_ms: 7 * 86_400_000,
            cert_crit_ms: 48 * 3_600_000,

            critical_reminder_ms: 12 * 3_600_000,
        }
    }
}

/// Evaluation outcome of a single condition rule on the current tick.
enum CondReading {
    /// Currently violating threshold with given severity & summary.
    Violated {
        severity: AlertSeverity,
        summary: String,
    },
    /// Inside hysteresis deadband: do not start firing, but keep firing if already active.
    Deadband { summary: String },
    /// Healthy (below clear threshold).
    Clear,
    /// Metric unavailable on this tick (e.g. transient scrape timeout): preserve prior state.
    Hold,
}

struct ConditionSpec {
    id: String,
    rule: AlertRule,
    subject: String,
    for_ms: u64,
    reading: CondReading,
}

/// Pure, deterministic operator alert state machine.
#[derive(Debug, Clone, Default)]
pub struct AlertTracker {
    pub cfg: AlertConfig,
    initialized: bool,
    pending_since: BTreeMap<String, u64>,
    active: BTreeMap<String, ActiveAlert>,
    seen_failed_jobs: BTreeSet<JobRunId>,
    recent: VecDeque<AlertEvent>,
}

impl AlertTracker {
    pub fn new(cfg: AlertConfig) -> Self {
        Self {
            cfg,
            initialized: false,
            pending_since: BTreeMap::new(),
            active: BTreeMap::new(),
            seen_failed_jobs: BTreeSet::new(),
            recent: VecDeque::new(),
        }
    }

    pub fn active_alerts(&self) -> Vec<ActiveAlert> {
        self.active.values().cloned().collect()
    }

    pub fn recent_events(&self) -> Vec<AlertEvent> {
        self.recent.iter().cloned().collect()
    }

    /// Evaluate `snap` and return all newly emitted alert transitions in deterministic order.
    pub fn evaluate(&mut self, snap: &AlertSnapshot) -> Vec<AlertEvent> {
        let mut events = Vec::new();
        let conditions = self.build_conditions(snap);
        let mut live_ids = BTreeSet::new();

        for cond in conditions {
            live_ids.insert(cond.id.clone());
            self.step_condition(snap.now_ms, cond, &mut events);
        }

        // Any active/pending condition whose subject disappeared (removed node, deleted/scaled-to-0
        // service, removed cert) resolves cleanly.
        self.pending_since.retain(|id, _| live_ids.contains(id));
        let vanished: Vec<String> = self
            .active
            .keys()
            .filter(|id| !live_ids.contains(*id))
            .cloned()
            .collect();
        for id in vanished {
            if let Some(prev) = self.active.remove(&id) {
                events.push(AlertEvent {
                    id: prev.id,
                    rule: prev.rule,
                    kind: AlertEventKind::Resolved,
                    severity: prev.severity,
                    subject: prev.subject,
                    summary: "Condition cleared (resource removed)".to_string(),
                    ts_ms: snap.now_ms,
                });
            }
        }

        // One-shot failed jobs: seed on first evaluation so restarts/failovers never replay history.
        if !self.initialized {
            for job in &snap.failed_jobs {
                self.seen_failed_jobs.insert(job.id);
            }
            self.initialized = true;
        } else {
            for job in &snap.failed_jobs {
                if self.seen_failed_jobs.insert(job.id) {
                    let kind_lbl = if job.is_cron { "Cron job" } else { "Job" };
                    let reason = if job.reason.is_empty() {
                        "failed".to_string()
                    } else {
                        job.reason.clone()
                    };
                    events.push(AlertEvent {
                        id: format!("job-failed:{}", job.id.0),
                        rule: AlertRule::JobFailed,
                        kind: AlertEventKind::Firing,
                        severity: AlertSeverity::Warning,
                        subject: job.name.clone(),
                        summary: format!(
                            "{kind_lbl} '{}' (#{}) failed: {reason}",
                            job.name, job.id.0
                        ),
                        ts_ms: snap.now_ms,
                    });
                }
            }
        }
        self.seen_failed_jobs
            .retain(|id| snap.known_job_ids.contains(id));

        for ev in &events {
            if self.recent.len() >= MAX_RECENT_EVENTS {
                self.recent.pop_front();
            }
            self.recent.push_back(ev.clone());
        }

        events
    }

    fn step_condition(&mut self, now_ms: u64, cond: ConditionSpec, events: &mut Vec<AlertEvent>) {
        match cond.reading {
            CondReading::Hold => {
                // Transient scrape gap: keep existing pending/active state untouched.
            }
            CondReading::Clear => {
                self.pending_since.remove(&cond.id);
                if let Some(prev) = self.active.remove(&cond.id) {
                    events.push(AlertEvent {
                        id: prev.id,
                        rule: prev.rule,
                        kind: AlertEventKind::Resolved,
                        severity: prev.severity,
                        subject: prev.subject,
                        summary: "Recovered".to_string(),
                        ts_ms: now_ms,
                    });
                }
            }
            CondReading::Deadband { summary } => {
                // Not violated enough to start a new alert, not clear enough to resolve an active one.
                self.pending_since.remove(&cond.id);
                if let Some(active) = self.active.get_mut(&cond.id) {
                    active.summary = summary;
                    if active.severity == AlertSeverity::Critical
                        && now_ms.saturating_sub(active.last_notified_ms)
                            >= self.cfg.critical_reminder_ms
                    {
                        active.last_notified_ms = now_ms;
                        events.push(AlertEvent {
                            id: active.id.clone(),
                            rule: active.rule,
                            kind: AlertEventKind::Reminder,
                            severity: active.severity,
                            subject: active.subject.clone(),
                            summary: active.summary.clone(),
                            ts_ms: now_ms,
                        });
                    }
                }
            }
            CondReading::Violated { severity, summary } => {
                if let Some(active) = self.active.get_mut(&cond.id) {
                    active.summary = summary;
                    if severity > active.severity {
                        active.severity = severity;
                        active.last_notified_ms = now_ms;
                        events.push(AlertEvent {
                            id: active.id.clone(),
                            rule: active.rule,
                            kind: AlertEventKind::Escalated,
                            severity: active.severity,
                            subject: active.subject.clone(),
                            summary: active.summary.clone(),
                            ts_ms: now_ms,
                        });
                    } else if active.severity == AlertSeverity::Critical
                        && now_ms.saturating_sub(active.last_notified_ms)
                            >= self.cfg.critical_reminder_ms
                    {
                        active.last_notified_ms = now_ms;
                        events.push(AlertEvent {
                            id: active.id.clone(),
                            rule: active.rule,
                            kind: AlertEventKind::Reminder,
                            severity: active.severity,
                            subject: active.subject.clone(),
                            summary: active.summary.clone(),
                            ts_ms: now_ms,
                        });
                    }
                } else {
                    let since = *self.pending_since.entry(cond.id.clone()).or_insert(now_ms);
                    if now_ms.saturating_sub(since) >= cond.for_ms {
                        self.pending_since.remove(&cond.id);
                        let alert = ActiveAlert {
                            id: cond.id.clone(),
                            rule: cond.rule,
                            severity,
                            subject: cond.subject.clone(),
                            summary: summary.clone(),
                            started_at_ms: now_ms,
                            last_notified_ms: now_ms,
                        };
                        self.active.insert(cond.id.clone(), alert);
                        events.push(AlertEvent {
                            id: cond.id,
                            rule: cond.rule,
                            kind: AlertEventKind::Firing,
                            severity,
                            subject: cond.subject,
                            summary,
                            ts_ms: now_ms,
                        });
                    }
                }
            }
        }
    }

    fn build_conditions(&self, snap: &AlertSnapshot) -> Vec<ConditionSpec> {
        let mut out = Vec::new();

        for (&node_id, &status) in &snap.nodes {
            let subject = format!("node-{}", node_id.0);

            // 1. Node Down
            let down_reading = if status == NodeStatus::Down {
                CondReading::Violated {
                    severity: AlertSeverity::Critical,
                    summary: format!("{subject} is Down (missed heartbeats)"),
                }
            } else {
                CondReading::Clear
            };
            out.push(ConditionSpec {
                id: format!("node-down:{subject}"),
                rule: AlertRule::NodeDown,
                subject: subject.clone(),
                for_ms: self.cfg.node_down_for_ms,
                reading: down_reading,
            });

            let metrics = snap.node_metrics.get(&node_id);

            // 2. Disk usage
            let disk_reading = match metrics.and_then(|m| m.disk_tenths_pct) {
                None => CondReading::Hold,
                Some(pct) => {
                    let mount = metrics.and_then(|m| m.disk_mount.as_deref()).unwrap_or("/");
                    let free_str = metrics
                        .and_then(|m| m.disk_avail_bytes)
                        .map(|b| format!(" ({} free)", fmt_bytes(b)))
                        .unwrap_or_default();
                    let summary = format!("Disk {} full on {mount}{free_str}", fmt_tenths_pct(pct));
                    if pct >= self.cfg.disk_crit_tenths {
                        CondReading::Violated {
                            severity: AlertSeverity::Critical,
                            summary,
                        }
                    } else if pct >= self.cfg.disk_warn_tenths {
                        CondReading::Violated {
                            severity: AlertSeverity::Warning,
                            summary,
                        }
                    } else if pct >= self.cfg.disk_clear_tenths {
                        CondReading::Deadband { summary }
                    } else {
                        CondReading::Clear
                    }
                }
            };
            out.push(ConditionSpec {
                id: format!("disk-high:{subject}"),
                rule: AlertRule::DiskHigh,
                subject: subject.clone(),
                for_ms: self.cfg.disk_for_ms,
                reading: disk_reading,
            });

            // 3. CPU usage
            let cpu_reading = match metrics.and_then(|m| m.cpu_tenths_pct) {
                None => CondReading::Hold,
                Some(pct) => {
                    let summary = format!("CPU usage at {}", fmt_tenths_pct(pct));
                    if pct >= self.cfg.cpu_warn_tenths {
                        CondReading::Violated {
                            severity: AlertSeverity::Warning,
                            summary,
                        }
                    } else if pct >= self.cfg.cpu_clear_tenths {
                        CondReading::Deadband { summary }
                    } else {
                        CondReading::Clear
                    }
                }
            };
            out.push(ConditionSpec {
                id: format!("cpu-high:{subject}"),
                rule: AlertRule::CpuHigh,
                subject: subject.clone(),
                for_ms: self.cfg.cpu_for_ms,
                reading: cpu_reading,
            });

            // 4. Memory usage
            let mem_reading = match metrics.and_then(|m| m.mem_tenths_pct) {
                None => CondReading::Hold,
                Some(pct) => {
                    let summary = format!("Memory usage at {}", fmt_tenths_pct(pct));
                    if pct >= self.cfg.mem_warn_tenths {
                        CondReading::Violated {
                            severity: AlertSeverity::Warning,
                            summary,
                        }
                    } else if pct >= self.cfg.mem_clear_tenths {
                        CondReading::Deadband { summary }
                    } else {
                        CondReading::Clear
                    }
                }
            };
            out.push(ConditionSpec {
                id: format!("mem-high:{subject}"),
                rule: AlertRule::MemHigh,
                subject,
                for_ms: self.cfg.mem_for_ms,
                reading: mem_reading,
            });
        }

        // 5. Degraded services
        for (svc_name, svc) in &snap.services {
            if svc.replicas == 0 {
                continue;
            }
            let reading = if svc.healthy < svc.replicas {
                let severity = if svc.healthy == 0 {
                    AlertSeverity::Critical
                } else {
                    AlertSeverity::Warning
                };
                CondReading::Violated {
                    severity,
                    summary: format!(
                        "Service '{svc_name}' degraded: {}/{} healthy allocs",
                        svc.healthy, svc.replicas
                    ),
                }
            } else {
                CondReading::Clear
            };
            out.push(ConditionSpec {
                id: format!("service-degraded:{svc_name}"),
                rule: AlertRule::ServiceDegraded,
                subject: svc_name.clone(),
                for_ms: self.cfg.service_degraded_for_ms,
                reading,
            });
        }

        // 6. Expiring TLS certificates
        for (domain, &expires_at_ms) in &snap.certs {
            let remaining_ms = expires_at_ms.saturating_sub(snap.now_ms);
            let reading = if remaining_ms < self.cfg.cert_warn_ms {
                let severity = if remaining_ms < self.cfg.cert_crit_ms {
                    AlertSeverity::Critical
                } else {
                    AlertSeverity::Warning
                };
                let summary = if expires_at_ms <= snap.now_ms {
                    format!("TLS cert for '{domain}' has expired")
                } else {
                    let hours = remaining_ms / 3_600_000;
                    format!("TLS cert for '{domain}' expires in {hours}h")
                };
                CondReading::Violated { severity, summary }
            } else {
                CondReading::Clear
            };
            out.push(ConditionSpec {
                id: format!("cert-expiring:{domain}"),
                rule: AlertRule::CertExpiring,
                subject: domain.clone(),
                for_ms: 0,
                reading,
            });
        }

        // 7. Raft S3 backup failures
        let backup_reading = match &snap.raft_backup_error {
            Some(err) => CondReading::Violated {
                severity: AlertSeverity::Warning,
                summary: format!("Core Raft S3 backup failed: {err}"),
            },
            None => CondReading::Clear,
        };
        out.push(ConditionSpec {
            id: "raft-backup-failed".to_string(),
            rule: AlertRule::RaftBackupFailed,
            subject: "raft-backup".to_string(),
            for_ms: 0,
            reading: backup_reading,
        });

        out
    }
}

fn fmt_tenths_pct(tenths: u16) -> String {
    format!("{}.{}%", tenths / 10, tenths % 10)
}

fn fmt_bytes(bytes: u64) -> String {
    const GIB: u64 = 1024 * 1024 * 1024;
    const MIB: u64 = 1024 * 1024;
    if bytes >= GIB {
        let tenths = bytes.saturating_mul(10) / GIB;
        format!("{}.{} GiB", tenths / 10, tenths % 10)
    } else {
        format!("{} MiB", bytes / MIB)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pct_and_ratio_conversion_bounds() {
        assert_eq!(pct_to_tenths(85.24), Some(852));
        assert_eq!(pct_to_tenths(120.0), Some(1000));
        assert_eq!(pct_to_tenths(-5.0), Some(0));
        assert_eq!(pct_to_tenths(f64::NAN), None);
        assert_eq!(ratio_to_tenths(9, 10), Some(900));
        assert_eq!(ratio_to_tenths(1, 0), None);
    }

    #[test]
    fn alert_secret_prefix_check() {
        assert!(is_alert_secret(ALERT_SLACK_WEBHOOK_SECRET));
        assert!(is_alert_secret("alerts/anything"));
        assert!(!is_alert_secret("ci/github_webhook_secret"));
        assert!(!is_alert_secret("db/prod/password"));
    }
}
