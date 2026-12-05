---
title: Postgres (Mini-Neon)
description: Object-storage backed, pgwire-compatible Postgres with O(1) copy-on-write branching, time-travel, and scale-to-zero.
---

Alakir ships **Mini-Neon**, a pure-Rust separated-storage Postgres engine built directly into the single binary. Services declare databases in `flake.nix` or via CLI, connect with standard Postgres clients (`psql`, `pgx`, `tokio-postgres`, `libpq`), and get instant O(1) copy-on-write branching backed by S3.

## Architecture

```text
Client (psql / pgwire v3 / Cmd::QueryDb)
        │
        ▼
Stateless SQL Compute
  • Holds Chubby lease `pg/<db>/<branch>` with monotonic fence_token
  • Local LRU page cache + LSN-versioned PK/UNIQUE/B+Tree IndexScan cache
  • Scale-to-zero suspend on idle (`idle_suspend_ms`) + wake-on-connect
        │                                  ▲
        │ Fenced WAL (WalEntry + token)    │ GetPage(rel, blkno, read_lsn)
        ▼                                  │
Multi-Raft Safekeeper (RPO = 0) ──► 4 KiB LSM PageServer ──► S3 (`ALKR\x01` layers)
```

## Creating and connecting

### Declaratively (`flake.nix`)

```nix
databases.app = alakir.lib.alakir.mkDatabase {
  replicas = 1;
  pg_port = 0; # 0 = auto-allocate
  idle_suspend_ms = 60000;
};
```

Attaching `databases = [ "app" ];` to a service automatically injects `DATABASE_URL` from the encrypted cluster secret `db/app/url`.

### Via CLI

```bash
# Create an S3-backed database
alakir db create app \
  --archive s3://my-bucket/neon/app \
  --archive-endpoint https://s3.example.com \
  --archive-region europe-1 \
  --idle-suspend-ms 60000

# Print the generated connection string
alakir db url app

# Connect with psql (WireGuard + loopback bound)
psql "postgresql://postgres@127.0.0.1:5433/app?sslmode=disable"
```

## O(1) branching & time-travel

Creating a branch writes only a tiny metadata record (`{ parent, fork_lsn }`) in Core Raft — zero data copies. Reads fall back through parent layers at `min(read_lsn, fork_lsn)`.

```bash
# Branch from main (or a specific historical LSN)
alakir db branch app preview --from main
alakir db branch app debug-snap --from main --at-lsn 42

# Connect straight into a branch via `<db>/<branch>`
psql "postgresql://postgres@127.0.0.1:5433/app/preview?sslmode=disable"

# Run one-off SQL or historical time-travel queries from the CLI
alakir db sql app "SELECT * FROM users AT LSN 42" --branch main

# List or remove leaf branches
alakir db branches app
alakir db branch-delete app preview
```

## Scale-to-zero, compaction, and GC

- **Idle suspend:** Set `--idle-suspend-ms` (or `idle_suspend_ms`) so inactive branches flush to S3 and suspend compute at 0 RAM, waking transparently on the next connection. You can also run `alakir db suspend app` / `alakir db wake app` manually.
- **Compaction & branch-safe GC:** `alakir db compact app` flushes into an immutable `ALKR\x01` binary `ImageLayer`; `alakir db gc app` reclaims unreachable S3 layers while strictly respecting every active child branch's `fork_lsn` and the retained PITR window.
- **Fail-closed `gc_cutoff_lsn`:** The updated timeline index is published to S3 before deleting obsolete layers. Any read below `gc_cutoff_lsn` fails closed (`LsnGarbageCollected`) instead of returning corrupted/zeroed pages.

## SQL engine & indexing

Mini-Neon implements `pgwire` v3 (`Simple` and `Extended` query protocols with binary codecs and parameter OID inference):

- **ACID transactions:** `BEGIN`, `COMMIT`, `ROLLBACK`, `SAVEPOINT`, optimistic concurrency (`expected_lsn`), and `40001` serialization conflict detection.
- **Paged B+Tree indexes:** Supports `CREATE INDEX` and PK/UNIQUE constraints backed by 4 KiB paged B+Trees with incremental HOT DML updates and LSN-versioned `IndexScan` caching.
- **Joins & planner:** `O(N + M)` Hash Join (`INNER`, `LEFT`, `RIGHT`, `FULL`, `NATURAL`, `USING`), single-table `WHERE` pushdown, targeted table loading, and real `EXPLAIN` output.
- **Postgres idioms:** Schemas (`CREATE SCHEMA` / `search_path`), CTEs, window functions, `RETURNING` (including `xmin`/`xmax`), `ON CONFLICT`, generated columns, FK `ON DELETE` cascades, `UNNEST`, `ARRAY_AGG`, `generate_series`, `JSONB`, `TIMESTAMPTZ`, and `INTERVAL`.

:::note[Scope]
Mini-Neon is a pure-Rust Postgres-compatible engine rather than an upstream PostgreSQL binary. Complex extensions (PostGIS, `pgvector`, procedural PL/pgSQL triggers) are not built in — for those, run a standard Nix Postgres service alongside Alakir.
:::
