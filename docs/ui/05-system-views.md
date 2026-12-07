# Slice 05 — System Views & Live SSE Streams

## Goal
Implement all 7 cluster-wide system routes with granular deep-linking and real `useSse()` live streaming for Telemetry and Streams.

## Scope
1. **CI Pipelines:**
   - `/system/ci` (`?repo=`): Repos list (`/v1/ci/repos`), Nix cache pubkey (`/nix-cache/pubkey`), recent runs, Trigger CI Run modal (`POST /v1/ci/runs`).
   - `/system/ci/$owner/$repo/runs/$runId` (`?tab=dag|waterfall|logs&node=`): Interactive Nix DAG graph + synced execution waterfall + per-node log viewer (`/logs/:nodeId`), invalidate & cancel actions; clicking any node updates `?node=` for direct log/DAG sharing.
2. **Telemetry (Logs & Traces):**
   - `/system/telemetry` (`?tab=logs|traces&service=&level=&q=&live=1&since=&logId=`): Historical queries (`/v1/telemetry/logs`, `/v1/telemetry/traces`) + live `useSse()` tail on `/v1/telemetry/stream` with ring-buffer cap and pause/resume.
   - `/system/telemetry/traces/$traceId` (`?span=`): Span waterfall (`/v1/telemetry/traces/:id`) with linked logs and `?span=` attribute inspector.
3. **Streams:**
   - `/system/streams` (`?q=`) & `/system/streams/$streamName` (`?partition=0&offset=&key=&live=1`): Partition metadata, historical `/v1/streams/:name/read`, and live `useSse()` tail on `/v1/streams/:name/tail`.
4. **Cluster, KV & Leases, Storage & Shards, Cost:**
   - `/system/cluster` (`?node=&tab=nodes|raft|routes`): Nodes table (drain/undrain/remove), Raft leader/voters/learners/backup trigger (`POST /v1/raft/backup`), Ingress routes.
   - `/system/kv` (`?tab=kv|leases&prefix=&key=&lease=`): KV browser (put/delete modals) and active Chubby leases table.
   - `/system/storage` (`?tab=shards|caches|cas&shard=&node=`): DO shards (`/v1/do/shards`, compact action), local disk/page/layer caches, CAS usage.
   - `/system/cost` (`?node=&subsystem=`): Cluster & per-node S3 + disk cost breakdown (`/v1/costs`).
5. **Tests:**
   - `bun test` for CI DAG layout/critical-path helpers, trace waterfall tree builder, SSE log ring-buffer, and stream offset cursor handling.
