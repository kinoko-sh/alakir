---
title: Leases, KV & CAS
description: Monotonic Chubby leases, atomic Compare-And-Swap coordination KV, S3 Content-Addressable Storage, and ALAKIR_SOCK.
---

Alakir's lower layers — **Leases**, **Coordination KV**, and **Content-Addressable Storage (CAS)** — are first-class primitives available identically to both Wasm actors (`Ctx`/`Cmd`) and native Nix services (`ALAKIR_SOCK`).

## Distributed Leases (Chubby)

Leases live in Core Raft and issue a **strictly monotonic 64-bit `fence_token`** on every acquisition. Downstream systems (like Mini-Neon Safekeepers or your own services) reject any write carrying a `fence_token` smaller than the highest token they have seen — eliminating split-brain even during GC pauses or network partitions.

```bash
# Acquire a 10-second lease
alakir lease acquire billing/leader --holder worker-1 --ttl-ms 10000
# -> returns fence_token (e.g. 7)

# Renew before expiry
alakir lease renew billing/leader --holder worker-1 --token 7 --ttl-ms 10000

# Release cleanly on shutdown
alakir lease release billing/leader --holder worker-1 --token 7
```

From Wasm actors, use `Cmd::AcquireLease`, `Cmd::RenewLease`, and `Cmd::ReleaseLease` (requires `leases` prefix capability, e.g. `leases = [ "billing/*" ]`).

## Coordination KV

Core Raft exposes a small, linearizable key-value store with atomic Compare-And-Swap (`--cas`) for coordination pointers and leader metadata:

```bash
# Create only if absent (--cas 0)
alakir kv set config/epoch "v1" --cas 0

# Read current value and version
alakir kv get config/epoch

# Atomic update (fails if version != 1)
alakir kv set config/epoch "v2" --cas 1

# Conditional delete
alakir kv delete config/epoch --cas 2
```

:::caution[Keep Core Raft KV tiny]
Coordination KV is for small control metadata, feature flags, and pointers — not unbounded application data. Store relational data in [Postgres](/docs/primitives/postgres/), per-entity state in [Durable Objects](/docs/primitives/durable-objects/), and large immutable payloads in CAS.
:::

## Content-Addressable Storage (CAS)

Immutable blobs are addressed by SHA-256 (`sha256:<64-hex>`) in S3 (`cas/sha256/<hex>`) and cached locally on every node in a bounded disk LRU (`--cas-cache-mb`, default `256` MiB).

- **Idempotent & deduplicated:** Uploading an existing digest is a no-op.
- **Safe mark-and-sweep GC:** The leader periodically sweeps unreachable blobs, never deleting objects within a 24-hour grace window or referenced by active definitions, DO spills, or actor `cas_pins`.
- **In Wasm:** `Cmd::cas_put(id, bytes)` stores and pins a blob; `Cmd::cas_get(id, digest)` fetches it.

## Accessing primitives from Nix services (`ALAKIR_SOCK`)

Every running Nix Service and Job allocation gets an identity-bound local Unix domain socket in the `ALAKIR_SOCK` environment variable (`/run/alakir/alloc-<id>.sock`). The daemon identifies the caller from the socket and enforces its declared **Capabilities** on every request.

Supported HTTP/1.1 endpoints over `ALAKIR_SOCK`:

| Endpoint | Purpose | Required capability |
|---|---|---|
| `GET /v1/whoami` | Inspect allocation ID, service name, and active capabilities | *(always allowed)* |
| `POST /v1/cas` | Store raw request body bytes, returns `{ digest, len }` | `cas: ["write"]` |
| `GET /v1/cas/<digest>` · `HEAD /v1/cas/<digest>` | Fetch or check existence of a CAS blob | `cas: ["read"]` |
| `POST /v1/leases/acquire` · `renew` · `release` | Acquire/renew/release a fenced lease | `leases: ["<prefix>"]` |
| `POST /v1/do/<worker>/<class>/<id>/call` | Synchronous RPC to a Durable Object | `dos` (`call`) |
| `POST /v1/do/<worker>/<class>/<id>/cast` | Durable fire-and-forget cast to a Durable Object | `dos` (`cast`) |
| `GET /v1/do/<worker>/<class>/<id>/view?lsn=N` | Lock-free `view()` read on a Durable Object | `dos` (`call`) |
| `GET/POST/DELETE /v1/db/<db>/branches` | Manage Mini-Neon O(1) CoW branches | `databases: ["<db>"]` |
| `POST /v1/sandbox/{exec,start}` · `ANY /v1/sandbox/<id>/http/...` · `DELETE /v1/sandbox/<id>` | Run ephemeral sandboxes & HTTP previews ([Sandboxes](/docs/workloads/sandboxes/)) | `sandbox` |
| `GET /v1/secrets/<name>` | Fetch an allowed cluster secret (`value_utf8`, `value_b64`) | `secrets: ["<name>"]` |

Example using `curl --unix-socket`:

```bash
curl --unix-socket "$ALAKIR_SOCK" http://localhost/v1/whoami
curl --unix-socket "$ALAKIR_SOCK" -X POST --data-binary @payload.bin http://localhost/v1/cas
```
