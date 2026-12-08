---
title: CLI Reference
description: Complete command and flag reference for the alakir CLI.
---

All API-backed commands accept:
- **`--api <host:port>`** — Control API endpoint (default `127.0.0.1:7400`).
- **`--api-token <token>`** (global) — Control API bearer token (falls back to `ALAKIR_TOKEN`).

## Cluster lifecycle

| Command | Description | Key flags |
|---|---|---|
| `alakir --version` | Print the local `alakir` CLI version | — |
| `alakir init` | Bootstrap a cluster's first node (enables WireGuard PSKs by default) | `--data-dir`, `--addr`, `--peer-addr`, `--cache`, `--label k=v`, `--join-token`, `--init-api-token` |
| `alakir join` | Join an existing cluster as voter or worker | `--peer`, `--token`, `--role voter\|worker`, `--peer-addr`, `--data-dir`, `--addr`, `--label k=v` |
| `alakir token` | Print join token (or API bearer token) | `--data-dir`, `--api` |
| `alakir daemon` | Run the Alakir node daemon | `--data-dir`, `--mock-runtime`, `--allow-public-http-api`, `--ingress-http`, `--ingress-https`, `--redirect-https`, `--tailscale-ingress`, `--tailscale-ingress-addr`, `--tailscale-service-tag`, `--acme-email`, `--acme-staging`, `--self-signed-certs`, `--dns-addr`, `--no-vip-forwarder`, `--temporal-addr`, `--no-temporal`, `--cas-cache-mb`, `--neon-page-cache-mb`, `--neon-max-cached-layers`, `--do-max-cached-layers` |
| `alakir status` | Show nodes, services, allocations, and routes | `--json` |
| `alakir wg-psk` | Enable or disable HKDF-derived 256-bit WireGuard PSKs cluster-wide | `--enable`, `--disable` |
| `alakir drain <node_id>` | Drain workloads off a node | — |
| `alakir undrain <node_id>` | Mark a drained node Ready again | — |
| `alakir costs` | Show per-subsystem S3 op counts & estimated cost | `--json` |
| `alakir raft-backup` | Trigger immediate encrypted Core Raft S3 backup | `--json` |
| `alakir raft-restore` | Restore encrypted Core Raft S3 backup into `--data-dir` | `--data-dir`, `--s3-target`, `--s3-endpoint`, `--s3-region`, `--secret-key`, `--node-id` |

## Deploy, run & inspect

| Command | Description | Key flags |
|---|---|---|
| `alakir deploy <target>` | Deploy a Service, Worker, or `mkApp` bundle from a Nix flake ref or JSON file | `--cache`, `--wait`, `--timeout` |
| `alakir run <name> [id]` | Trigger a registered Job or Workflow by name | `--input`, `--env K=V`, `--async`, `--timeout-ms` |
| `alakir rollback <service>` | Roll a service back to an earlier generation | `--gen <N>` |
| `alakir delete <service>` | Delete a service and drain allocations | — |
| `alakir graph` | Inspect the live deny-by-default Capability Graph | `--json`, `--dot` |

## Observability (logs & traces)

| Command | Description | Key flags |
|---|---|---|
| `alakir logs [service]` | View or live-tail structured cluster-wide logs | `-f`/`--follow`, `--level`, `--trace`, `--q <query>`, `--lines` |
| `alakir traces` | List recent distributed traces across the cluster | `--service`, `--errors`, `--slow <ms>`, `--limit` |
| `alakir trace <trace_id>` | Render span waterfall and correlated logs for a trace | — |

## Managed Postgres (`alakir db`)

| Command | Description | Key flags |
|---|---|---|
| `alakir db create <name>` | Create a Mini-Neon database | `--replicas`, `--pg-port`, `--archive`, `--archive-endpoint`, `--archive-region`, `--idle-suspend-ms` |
| `alakir db list` | List databases, VIPs, compute nodes, fence tokens | — |
| `alakir db url <name>` | Print decrypted `DATABASE_URL` | — |
| `alakir db branch <db> <name>` | Create an O(1) CoW branch | `--from <branch>`, `--at-lsn <lsn>` |
| `alakir db branches <db>` | List branches and storage horizons | — |
| `alakir db branch-delete <db> <name>` | Delete a leaf branch | — |
| `alakir db sql <db> <sql>` | Execute SQL (supports `AT LSN <n>`) | `--branch` |
| `alakir db suspend <db>` / `wake <db>` | Scale compute to zero or wake a branch | `--branch` |
| `alakir db compact <db>` / `gc <db>` | Flush `ImageLayer` / run branch-safe S3 GC | `--branch` (compact) |
| `alakir db delete <name>` | Delete a database and its generated credentials | — |

## Workers & Durable Objects (`alakir worker`, `alakir do`)

| Command | Description | Key flags |
|---|---|---|
| `alakir worker deploy <name> <wasm>` | Deploy or update an Elm-Wasm Worker | `--route host/path[=Class]`, `--do <Class>` |
| `alakir worker list` / `rollback` / `delete` | Manage deployed Workers | `--generation` (rollback) |
| `alakir do view <w> <class> <id>` | Lock-free `view()` read | `--lsn <n>` |
| `alakir do call <w> <class> <id> [path]` | Send HTTP `Msg::Http` update | `--method`, `--body` |
| `alakir do fork <w> <class> <src> <dst>` | Clone DO state (optionally at `--lsn`) | `--lsn <n>` |
| `alakir do evict <w> <class> <id>` | Flush to S3 and evict from RAM | — |
| `alakir do shards` | Show DO storage shard leaders, fence tokens, caches | — |

## Streams, Jobs, Crons, Secrets, Leases & KV

| Command | Description |
|---|---|
| `alakir streams list\|create\|delete\|produce\|read\|tail` | Manage `durable` / `local` streams (`--mode`, `--partitions`, `--retention-ms`, `--key`, `--tag`, `--from-offset`, `--limit`) |
| `alakir job run <spec.json>` | Run a one-shot JSON `JobSpec` (`--wait`, `--timeout`) |
| `alakir cron set <name> <sched> <spec.json>` / `delete <name>` | Manage UTC crons (`--concurrency forbid\|replace\|allow`, `--paused`) |
| `alakir secret set\|list\|delete` | Manage encrypted Raft secrets (`NAME` interactive, `K=V`, `--from-env <path>`) |
| `alakir lease acquire\|renew\|release <name>` | Acquire/renew/release fenced leases (`--holder`, `--ttl-ms`, `--token`) |
| `alakir kv get\|set\|delete <key>` | Linearizable coordination KV (`--cas <version>`) |

## Identity & Edge Auth (`alakir auth`)

See [Identity & Edge Auth](/docs/operations/auth/) for the full walkthrough (bootstrapping `_cluster` Passkeys, OIDC setup, and `flake.nix` realms).

| Command | Description | Key flags |
|---|---|---|
| `alakir auth realms` | List configured Edge Auth realms, signup policies, and revocation epochs | `--api` |
| `alakir auth realm-upsert <name>` | Create or update a realm (`_cluster` or `<app>`) | `--signup invite\|domains\|open`, `--domains a.com,b.com`, `--passkeys`, `--enforce-ui`, `--rp-id` |
| `alakir auth realm-delete <name>` | Delete an unused realm (fails closed if any route references it) | `--api` |
| `alakir auth invite` | Mint a one-time invite URL for a user | `--realm`, `--email`, `--roles`, `--ttl-secs`, `--host` |
| `alakir auth users` | List users in a realm | `--realm` |
| `alakir auth user-update` | Enable/disable a user or replace their roles | `--realm`, `--id`, `--disable`, `--enable`, `--roles` |
| `alakir auth revoke-all` | Bump `revocation_epoch` and revoke all active sessions in a realm | `--realm` |

## CI & Nix Cache (`alakir ci`, `alakir nix-cache`)

| Command | Description |
|---|---|
| `alakir ci run <flake_ref>` | Trigger Nix DAG CI (`--repo`, `--attr`, `--no-cache`, `--json`) |
| `alakir ci repos` / `status <repo> [run_id]` | List repos and inspect run DAG status (`--json`) |
| `alakir ci invalidate <repo> <run_id> [nodes...]` | Invalidate cached pure nodes and re-run (`--all`) |
| `alakir fuzz <wasm>` | Run time-driven in-memory DO + Mini-Neon + Streams model checker (`--time`, `--time-limit`, `--workers`, `--seed`, `--max-steps`, `--fail-fast`, `--no-faults`, `--save-trace`, `--replay`, `--json`) |
| `alakir nix-cache pubkey` / `invalidate <paths...>` | Print Ed25519 cache pubkey or invalidate cached store paths |
