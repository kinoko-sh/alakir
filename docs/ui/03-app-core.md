# Slice 03 — App Core Views

## Goal
Implement the core per-app operational routes with granular deep-linking, scoped TanStack Query hooks, and action modals.

## Scope
1. **`/apps/$appId` (`?svc=`):**
   - App summary header, KPI sparklines (rolling client-side metric history hook fed by `/v1/metrics` + `/v1/state`), component inventory table, and interactive Topology SVG (clicking a service/DB/DO navigates directly to its deep-linked detail route).
2. **`/apps/$appId/deploys` (`?svc=&gen=`):**
   - Service/worker deployment history, active generation badge, deep-linkable generation inspector (`?gen=`), rollback & delete actions with query invalidation, plus Deploy Service & Deploy Worker modals.
3. **`/apps/$appId/logs` (`?svc=&alloc=&q=&live=1`):**
   - Scoped `/v1/logs/:service` polling when `?live=1` (paused on hidden tab), allocation filter, search filter, copy/clear controls — all synced to URL search params.
4. **`/apps/$appId/secrets` (`?q=&secret=`):**
   - Secrets table, search filter, create/update/delete secret modal (`PUT/DELETE /v1/secrets/:name`) with instant invalidation.
5. **Tests:**
   - Pure unit tests (`bun test`) for metric CPU-% delta calculation, rolling ring buffer, topology layout derivation, and URL search-param round-trips.
