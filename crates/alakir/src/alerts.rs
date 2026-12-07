//! Operator alert runtime: Slack webhook formatting/delivery & leader-side tracker state.

use std::time::Duration;

use alakir_api::{HostMetrics, NodeDiskMetrics};
use alakir_core::alerts::{
    AlertConfig, AlertEvent, AlertEventKind, AlertSeverity, AlertTracker, NodeMetricSample,
    pct_to_tenths, ratio_to_tenths,
};
use alakir_core::types::NodeId;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::Request;
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;

use crate::pg_archive::system_tls_client_config;

/// Default periodic leader alert evaluation interval in seconds.
pub const DEFAULT_ALERT_INTERVAL_SECS: u64 = 30;

/// Read configured alert evaluation interval (`ALAKIR_ALERT_INTERVAL_SECS`, default 30s).
pub fn configured_alert_interval_secs() -> u64 {
    std::env::var("ALAKIR_ALERT_INTERVAL_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v >= 1)
        .unwrap_or(DEFAULT_ALERT_INTERVAL_SECS)
}

/// Leader-local in-memory alert tracker (reset cleanly on Raft term / leadership change).
#[derive(Debug, Default)]
pub struct AlertRuntimeState {
    pub tracker: AlertTracker,
    pub leader_term: u64,
    pub evaluated_at_ms: u64,
}

impl AlertRuntimeState {
    pub fn reset_if_term_changed(&mut self, term: u64) {
        if self.leader_term != term {
            self.tracker = AlertTracker::new(AlertConfig::default());
            self.leader_term = term;
            self.evaluated_at_ms = 0;
        }
    }
}

/// Convert live `/v1/metrics` host + disk counters into a pure fixed-point [`NodeMetricSample`].
pub fn metric_sample_from_host_and_disk(
    host: &HostMetrics,
    disk: Option<&NodeDiskMetrics>,
) -> NodeMetricSample {
    NodeMetricSample {
        cpu_tenths_pct: host.cpu_usage_pct.and_then(pct_to_tenths),
        mem_tenths_pct: ratio_to_tenths(host.mem_used_bytes, host.mem_total_bytes),
        disk_tenths_pct: disk.and_then(|d| {
            if d.total_bytes > 0 {
                pct_to_tenths(d.usage_pct)
            } else {
                None
            }
        }),
        disk_avail_bytes: disk.filter(|d| d.total_bytes > 0).map(|d| d.avail_bytes),
        disk_mount: disk
            .filter(|d| !d.mount.is_empty())
            .map(|d| d.mount.clone()),
    }
}

fn event_badge(ev: &AlertEvent) -> &'static str {
    match (ev.kind, ev.severity) {
        (AlertEventKind::Resolved, _) => "🟢 [RESOLVED]",
        (AlertEventKind::Escalated, _) => "🚨 [ESCALATED → CRITICAL]",
        (AlertEventKind::Reminder, _) => "🔔 [REMINDER · CRITICAL]",
        (AlertEventKind::Firing, AlertSeverity::Critical) => "🔴 [CRITICAL]",
        (AlertEventKind::Firing, AlertSeverity::Warning) => "🟡 [WARNING]",
    }
}

/// Format a batch of alert transitions as a concise Slack Incoming Webhook JSON payload.
pub fn format_slack_payload(events: &[AlertEvent]) -> serde_json::Value {
    let lines: Vec<String> = events
        .iter()
        .map(|ev| format!("{} *{}* — {}", event_badge(ev), ev.subject, ev.summary))
        .collect();
    let fallback = if lines.len() == 1 {
        lines[0].clone()
    } else {
        format!(
            "Alakir: {} alert update(s)\n{}",
            lines.len(),
            lines.join("\n")
        )
    };
    let blocks: Vec<serde_json::Value> = lines
        .iter()
        .take(25)
        .map(|line| {
            serde_json::json!({
                "type": "section",
                "text": { "type": "mrkdwn", "text": line }
            })
        })
        .collect();
    serde_json::json!({
        "text": fallback,
        "blocks": blocks,
    })
}

/// Format a test Slack notification payload for `POST /v1/alerts/test`.
pub fn format_slack_test_payload(node_id: NodeId) -> serde_json::Value {
    let msg = format!(
        "✅ *Alakir Alerts Connected* — test notification from `node-{}`",
        node_id.0
    );
    serde_json::json!({
        "text": msg,
        "blocks": [{
            "type": "section",
            "text": { "type": "mrkdwn", "text": msg }
        }]
    })
}

/// POST a JSON payload to a Slack Incoming Webhook URL with a bounded 5s timeout.
pub async fn post_slack_webhook(url: &str, payload: &serde_json::Value) -> Result<(), String> {
    let trimmed = url.trim();
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return Err("webhook URL must start with https:// or http://".to_string());
    }
    let body = serde_json::to_vec(payload).map_err(|e| format!("encode payload: {e}"))?;
    let req = Request::builder()
        .method("POST")
        .uri(trimmed)
        .header("content-type", "application/json")
        .header("user-agent", "alakir-alerts/0.1")
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| format!("build request: {e}"))?;

    let mut http = HttpConnector::new();
    http.enforce_http(false);
    let resp = tokio::time::timeout(Duration::from_secs(5), async {
        if let Ok(tls_cfg) = system_tls_client_config() {
            let https = HttpsConnectorBuilder::new()
                .with_tls_config((*tls_cfg).clone())
                .https_or_http()
                .enable_http1()
                .enable_http2()
                .wrap_connector(http);
            Client::builder(TokioExecutor::new())
                .build(https)
                .request(req)
                .await
        } else {
            Client::builder(TokioExecutor::new())
                .build(http)
                .request(req)
                .await
        }
    })
    .await
    .map_err(|_| "Slack webhook timed out after 5s".to_string())?
    .map_err(|e| format!("Slack webhook request failed: {e}"))?;

    let status = resp.status();
    if status.is_success() {
        return Ok(());
    }
    let err_body = resp
        .into_body()
        .collect()
        .await
        .map(|b| String::from_utf8_lossy(&b.to_bytes()).trim().to_string())
        .unwrap_or_default();
    Err(format!(
        "Slack webhook returned HTTP {}{}",
        status.as_u16(),
        if err_body.is_empty() {
            String::new()
        } else {
            format!(": {err_body}")
        }
    ))
}

#[cfg(test)]
mod tests {
    use alakir_core::alerts::AlertRule;

    use super::*;

    #[test]
    fn slack_payload_formats_single_and_batched_events() {
        let ev1 = AlertEvent {
            id: "disk-high:node-1".into(),
            rule: AlertRule::DiskHigh,
            kind: AlertEventKind::Firing,
            severity: AlertSeverity::Critical,
            subject: "node-1".into(),
            summary: "Disk 96.0% full on /".into(),
            ts_ms: 1000,
        };
        let ev2 = AlertEvent {
            id: "raft-backup-failed".into(),
            rule: AlertRule::RaftBackupFailed,
            kind: AlertEventKind::Resolved,
            severity: AlertSeverity::Warning,
            subject: "raft-backup".into(),
            summary: "Recovered".into(),
            ts_ms: 1000,
        };
        let one = format_slack_payload(std::slice::from_ref(&ev1));
        assert!(one["text"].as_str().unwrap().contains("[CRITICAL]"));
        assert_eq!(one["blocks"].as_array().unwrap().len(), 1);

        let batch = format_slack_payload(&[ev1, ev2]);
        assert!(
            batch["text"]
                .as_str()
                .unwrap()
                .contains("2 alert update(s)")
        );
        assert_eq!(batch["blocks"].as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn rejects_non_http_webhook_url() {
        let err = post_slack_webhook("ftp://example.com/hook", &serde_json::json!({}))
            .await
            .unwrap_err();
        assert!(err.contains("https://"));
    }
}
