# Operator Alert System — Stack Plan

A minimal, zero-knob operator alert system built directly on Alakir's existing primitives: **zero new Raft state**, **zero new CLI subcommands**, **one encrypted secret** (`alerts/slack_webhook_url`), and a **pure sans-IO evaluator** in `alakir-core`.

## Architecture Summary

```
Every 30s (Raft leader only):
  ClusterState + fan-out GET /v1/metrics (Ready peers + self) + last raft_backup error
        │
        ▼
  alakir_core::alerts::AlertTracker::evaluate(snapshot)   ← pure, sans-IO, deterministic
        │
        ├─▶ in-memory active alerts + bounded event ring   ──▶ GET /v1/alerts  ──▶ /ui + alakir status
        ├─▶ TelemetryHub::emit_log (service="_alerts")     ──▶ _telemetry stream (durable S3 history)
        └─▶ Slack Incoming Webhook (if secret configured)  ──▶ POST hooks.slack.com/... (batched, async)
```

### Design Principles

- **Zero Raft writes:** `AlertTracker` lives in leader memory. On leader failover, the new leader seeds already-terminal failed jobs on its first evaluation (no old-job replay) and re-evaluates live conditions from `ClusterState` + `/v1/metrics`.
- **Anti-spam by construction:** Every condition alert uses a `for_ms` pending window (so rolling deploys and brief spikes don't page) plus hysteresis clear thresholds on percentage gauges (`warn`/`crit` vs `clear_below`).
- **Lifecycle transitions:** `Firing`, `Escalated` (`Warning → Critical`), `Reminder` (every 12h while Critical stays firing), and `Resolved` (condition alerts only; failed jobs are one-shot).
- **Single secret:** Operator enables Slack with existing `alakir secret set alerts/slack_webhook_url <url>`. `alerts/*` secrets are blocked from user workload capabilities.
- **Rolling-upgrade safe:** `HostMetrics.cpu_usage_pct` is an additive `#[serde(default)] Option<f64>` field; `N-1` nodes simply omit CPU % without breaking JSON decoding.

## Ordered Stack

| Slice | Bookmark | Scope |
|---|---|---|
| 00 | `mcoll/alerts-00-plan` | Stack plan & slice specs (`docs/alerts/`). |
| 01 | `mcoll/alerts-01-core` | Pure `alakir-core::alerts` evaluator (`AlertTracker`, rules, hysteresis, pending window, reminders, job dedup), `alerts/*` secret guard, `/proc/stat` host CPU %, PBTs. |
| 02 | `mcoll/alerts-02-daemon-slack` | Leader 30s metrics fan-out & evaluation loop, `raft_backup` error tracking, Slack webhook sender, `_telemetry` logging, `GET /v1/alerts` & `POST /v1/alerts/test`, daemon E2E tests. |
| 03 | `mcoll/alerts-03-ui-cli-docs` | `/system/alerts` UI page + sidebar badge, regenerated TS types, `alakir status` active alert summary, `PROPERTIES.md` & architecture doc updates. |
