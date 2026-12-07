# Alakir UI Stack Redesign — Stack Plan

Replaces the monolithic 4,864-line `crates/alakir/src/ui.html` with a typed, componentized React 19 + TypeScript + TanStack Router + TanStack Query SPA embedded directly in the single `alakir` binary, fed by Rust-generated TypeScript types from a dedicated `crates/alakir-api` DTO crate.

## Architecture Summary

- **Acyclic Nix build DAG with strict cache boundaries:**
  ```text
  crates/alakir-core + crates/alakir-api  (mkScopedSrc "api-types")
         │
         ▼
  packages.ts-types   (specta -> single api.ts, u64 as number)
         │
         ▼
  packages.ui         (ui/default.nix, offline bun.lock -> hashed dist/)
         │
         ▼
  packages.default    (build.rs embeds ALAKIR_UI_DIST -> single alakir binary)
  ```
  Editing `daemon.rs`, `neon.rs`, `ingress/`, or runtime code is a 100% Nix cache hit for both `ts-types` and `ui`.
- **Zero extra runtime Rust crates:** `crates/alakir/build.rs` emits a static `(path, mime, &[u8])` table from `ALAKIR_UI_DIST` (or a tiny stub when unset so `cargo test` never requires Bun). `specta` lives behind `--features ts` only.
- **Per-page server state & live updates:** TanStack Query owns scoped polling (`refetchInterval` paused on hidden tabs, mutation-driven invalidation) plus a reusable `fetch`-based `useSse()` hook (keeping `Authorization: Bearer` headers out of URLs) for `/v1/telemetry/stream` and `/v1/streams/:name/tail`.
- **Visual identity & strict CSP:** Preserves Alakir's paper/ink + 4x4 Bayer pixel-dither aesthetic via `tokens.css` + CSS modules/utility layers; eliminates all `innerHTML` / inline `onclick` XSS vectors and drops `'unsafe-inline'` from `script-src` at cutover.

## Granular Deep-Linking Contract

Every view, selected entity, tab, filter, pagination cursor, and sub-inspector lives in the URL (typed path params + validated search params via TanStack Router). Direct loads on any `/ui/*` path fall back to `index.html`.

| Route (under `/ui`) | Search Params |
|---|---|
| `/apps` | `?internal=1&q=` |
| `/apps/$appId` | `?svc=` |
| `/apps/$appId/deploys` | `?svc=&gen=` |
| `/apps/$appId/logs` | `?svc=&alloc=&q=&live=1` |
| `/apps/$appId/secrets` | `?q=&secret=` |
| `/apps/$appId/databases` | `?q=` |
| `/apps/$appId/databases/$dbName` | `?branch=main&tab=branches\|sql&sql=` |
| `/apps/$appId/workflows` | `?cls=&state=&q=&page=1` |
| `/apps/$appId/workflows/$wfCls/$wfId` | `?tab=timeline\|state\|history&step=` |
| `/apps/$appId/dos` | `?worker=&cls=&state=&q=&page=1` |
| `/apps/$appId/dos/$worker/$cls/$objectId` | `?tab=state\|http\|fork&lsn=&path=` |
| `/system/ci` | `?repo=` |
| `/system/ci/$owner/$repo/runs/$runId` | `?tab=dag\|waterfall\|logs&node=` |
| `/system/telemetry` | `?tab=logs\|traces&service=&level=&q=&live=1&since=&logId=` |
| `/system/telemetry/traces/$traceId` | `?span=` |
| `/system/streams` | `?q=` |
| `/system/streams/$streamName` | `?partition=0&offset=&key=&live=1` |
| `/system/cluster` | `?node=&tab=nodes\|raft\|routes` |
| `/system/kv` | `?tab=kv\|leases&prefix=&key=&lease=` |
| `/system/storage` | `?tab=shards\|caches\|cas&shard=&node=` |
| `/system/cost` | `?node=&subsystem=` |

## Ordered Stack

| Slice | Bookmark | Scope |
|---|---|---|
| 00 | `mcoll/ui-00-plan` | Stack plan & slice specs (`docs/ui/`). |
| 01 | `mcoll/ui-01-alakir-api` | Extract `crates/alakir-api` DTO crate, add `specta` TS export bin (`--features ts`), wire `packages.ts-types` in `flake.nix`. |
| 02 | `mcoll/ui-02-scaffold` | `ui/` scaffold (React 19 + Vite + TanStack Router/Query + `tokens.css`), `ui/default.nix`, `build.rs` + `src/ui.rs` serving at `/ui/next/*`, Auth + Shell + `All Apps`. |
| 03 | `mcoll/ui-03-app-core` | App core views: Overview (topology SVG + live sparklines), Deploys, Logs, Secrets, and action modals. |
| 04 | `mcoll/ui-04-app-stateful` | App stateful views: Databases + SQL Console, Workflows + Timeline, Durable Objects + State/Fork/HTTP Inspector. |
| 05 | `mcoll/ui-05-system-views` | System views: CI Pipelines (DAG/waterfall/logs), Telemetry (logs/traces + `useSse()`), Streams (`useSse()`), Cluster, KV & Leases, Storage & Shards, Cost. |
| 06 | `mcoll/ui-06-cutover` | Cut over `/` and `/ui/*` to the new SPA, delete `ui.html`, tighten CSP `script-src`, replace `ui-syntax` check in `flake.nix`. |
