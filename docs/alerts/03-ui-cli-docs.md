# Slice 03 — Alerts UI, CLI Status & Docs

## Goal

Surface active alerts in `/ui` and `alakir status`, regenerate TypeScript API types, and record the new invariants in `PROPERTIES.md` and architecture docs.

## Scope

1. **TypeScript API bindings (`ui/src/api/generated.ts`, `ui/src/api/queries.ts`)**
   - Regenerate `ui/src/api/generated.ts` via `cargo run -p alakir-api --features ts --bin export_ts`.
   - Add `useAlerts()` React Query hook polling `GET /v1/alerts`.

2. **UI (`ui/src/pages/SysAlertsPage.tsx`, `ui/src/components/Shell.tsx`, `ui/src/router.tsx`, `ui/src/lib/commandPalette.ts`)**
   - Add `/system/alerts` route and sidebar item under `System (Operator)` with active alert count badge (highlighted when `active.length > 0`).
   - `SysAlertsPage`: stat cards (Active Alerts, Critical, Slack Webhook status, Last Evaluated), Active Alerts table, Recent Alert History table, and "Send test alert" action button (plus copyable `alakir secret set alerts/slack_webhook_url ...` hint when unconfigured).

3. **CLI (`crates/alakir/src/cli.rs`)**
   - Fetch `/v1/alerts` in `alakir status` (best-effort so older daemons don't break) and print a compact alert summary line when alerts are active.

4. **Docs & Properties (`PROPERTIES.md`, `docs/architecture/storage.md`)**
   - Document operator alerting invariants (`P-ALERTS-*`) in `PROPERTIES.md`.
   - Note leader-memory alert state + `_telemetry` event logging + `alerts/*` secret isolation in `docs/architecture/storage.md`.
