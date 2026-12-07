# Slice 04 — App Stateful Views (Databases, Workflows, Durable Objects)

## Goal
Implement the stateful per-app routes with deep-linked branches, SQL queries, workflow steps, and Durable Object state/LSN inspection.

## Scope
1. **Databases:**
   - `/apps/$appId/databases` (`?q=`): DB list + Create DB modal (`POST /v1/databases`).
   - `/apps/$appId/databases/$dbName` (`?branch=main&tab=branches|sql&sql=`):
     - Branch table (create, delete, suspend/resume, compact, copy `psql` URL via `/v1/databases/:db/url`).
     - Interactive SQL console (`POST /v1/databases/:db/branches/:branch/sql`) with tabular results, timing/row count, and shareable `?sql=` deep link.
2. **Workflows (Temporal DOs):**
   - `/apps/$appId/workflows` (`?cls=&state=&q=&page=1`): Paginated workflow listing via `/v1/do/objects` filtered to `_temporal`.
   - `/apps/$appId/workflows/$wfCls/$wfId` (`?tab=timeline|state|history&step=`): Workflow detail via `/v1/do/_temporal/:cls/:id/view`, execution timeline, and deep-linkable `?step=` inspector.
3. **Durable Objects:**
   - `/apps/$appId/dos` (`?worker=&cls=&state=&q=&page=1`): Paginated multi-worker object listing via `/v1/do/objects`, evict-to-S3 action.
   - `/apps/$appId/dos/$worker/$cls/$objectId` (`?tab=state|http|fork&lsn=&path=`):
     - State inspector/editor (`GET/PUT /v1/do/:w/:c/:id/state`) with historical `?lsn=` selector and `?path=` JSON highlight.
     - HTTP invocation tester (`POST .../http`) and Fork form (`POST .../fork`).
4. **Tests:**
   - `bun test` covering pagination math, SQL result formatting, workflow step parsing, and deep-link search-param normalization.
