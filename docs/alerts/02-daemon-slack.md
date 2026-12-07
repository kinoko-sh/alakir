# Slice 02 — Leader Loop, Slack Webhook Delivery & API

## Goal

Wire `AlertTracker` into the Raft leader daemon loop, deliver batched notifications to Slack via `alerts/slack_webhook_url`, log every alert transition to `_telemetry`, and expose `GET /v1/alerts` + `POST /v1/alerts/test`.

## Scope

1. **DTOs (`crates/alakir-api/src/lib.rs`)**
   - Re-export `ActiveAlert`, `AlertEvent`, `AlertEventKind`, `AlertSeverity` from `alakir-core`.
   - Add `AlertsResponse { configured, evaluated_at_ms, active, recent }` and `AlertTestResponse { sent, message }`.

2. **Slack client & formatter (`crates/alakir/src/alerts.rs`)**
   - Pure formatter `format_slack_payload(events: &[AlertEvent]) -> serde_json::Value` producing concise, scannable Slack message blocks/text with severity icons (`🔴`, `🟡`, `🟢`, `🔔`), alert title, summary, and timestamp.
   - Async `post_slack_webhook(url: &str, payload: &serde_json::Value) -> Result<(), String>` using existing `hyper_rustls` + `system_tls_client_config()` with a 5s timeout (plus plain `http://` support for localhost mock-server E2E tests).
   - Guard `alerts/*` in `crates/alakir/src/alloc_sock.rs` (`check_secret`).

3. **Leader daemon integration (`crates/alakir/src/daemon.rs`)**
   - Track `raft_backup_last_error: Arc<tokio::sync::Mutex<Option<String>>>` updated on `Ok(_)` (clear) and `Err(e)` (set) in the existing periodic backup task.
   - Store leader alert state in `Arc<tokio::sync::Mutex<AlertRuntimeState>>` (`tracker`, `evaluated_at_ms`, `leader_term` — resets tracker cleanly on term/leadership change).
   - Every 30s (configurable via `ALAKIR_ALERT_INTERVAL_SECS` for tests, default `30`), when `engine.is_leader() && raft.can_serve_linearizable_read()`:
     - Fan out `GET /v1/metrics` to Ready peers (same bounded parallel pattern as `/v1/costs`) + local `collect_host_metrics()` & `disk_metrics`.
     - Build `AlertSnapshot::from_cluster(...)` and evaluate via `AlertTracker`.
     - Emit each `AlertEvent` to `TelemetryHub::emit_log` (`service = "_alerts"`).
     - If `alerts/slack_webhook_url` secret exists and non-empty, POST batched events asynchronously (non-blocking).
   - HTTP routes (forwarded to leader like other leader-state endpoints):
     - `GET /v1/alerts` → `AlertsResponse`
     - `POST /v1/alerts/test` → sends test Slack message (returns `400` if secret not configured, `502` if delivery fails, `200` on success).

4. **Tests (`crates/alakir/tests/alerts_e2e.rs`)**
   - Spin up a real daemon + local mock Slack HTTP server, set `alerts/slack_webhook_url` via `/v1/secrets`, verify:
     - `POST /v1/alerts/test` delivers a Slack payload and returns 200.
     - Unconfigured secret returns clear error on `/v1/alerts/test` and `configured: false` on `GET /v1/alerts`.
     - Triggering a failed job fires a Slack webhook + appears in `GET /v1/alerts` recent events + `_telemetry` logs.
     - User workload capability check denies `alerts/slack_webhook_url`.
