---
title: Sandboxes
description: Fast (~10–15 ms), zero-Raft-write Linux ephemeral sandboxes with OverlayFS CAS layers, cgroup v2 ceilings, egress allowlists, and HTTP previews.
---

**Ephemeral Sandboxes** are the native-code sibling of [Request Workers](/docs/workloads/workers/): they execute disposable, Linux-isolated processes directly on the local node in **~10–15 ms with zero Core Raft writes** — ideal for running untrusted code, incremental build/test checks, AI agent tool calls, and live preview environments (as used by [Conclave](/docs/apps/conclave/)).

## How Sandboxes work

Every sandbox runs inside dedicated Linux isolation primitives enforced by the local Alakir daemon:

- **Linux namespaces + cgroup v2:** Isolated PID, mount, and network namespaces with strict memory, CPU, disk, and timeout ceilings (`cgroup.kill` guarantees zero zombie processes on OOM or timeout).
- **OverlayFS + `ALSB\x01` CAS layers:** Stack up to `8` read-only `.tar.zst` CAS layers as OverlayFS lowerdirs beneath a bounded `tmpfs` upperdir mounted at `/work`. When `capture_layer: true` is set, the resulting upperdir is packed back into S3 CAS and returned as a reusable `layer_digest`.
- **Air-gapped by default:** With an empty `egress` allowlist, the sandbox runs in a loopback-only network namespace. When hosts are allowlisted, outbound HTTPS flows exclusively through a host-side Unix-socket `CONNECT` proxy with SSRF/IMDS blocking and full connect audit logging.
- **Mini-Neon branch attachment:** Attach any allowed `<db>/<branch>` as `DATABASE_URL` over a scoped local forwarder without exposing the rest of the cluster mesh.

*(On macOS / `--mock-runtime` local dev, Alakir provides a `MockSandboxRuntime` fallback so apps can develop and test against the same `/v1/sandbox/*` API.)*

## Granting `capabilities.sandbox`

Sandboxes are **deny-by-default**. Grant a service or job access in `flake.nix`:

```nix
services.runner = alakir.lib.alakir.mkService {
  package = self.packages.${system}.runner;
  exec = [ "bin/runner" ];
  capabilities = {
    cas = [ "read" "write" ];   # write required if allow_capture_layer = true
    databases = [ "app" ];
    sandbox = {
      max_concurrent = 8;        # default: 8   (hard ceiling: 128)
      max_memory_mb = 1024;      # default: 512 (hard ceiling: 16384)
      max_cpu_millicores = 2000; # default: 1000 (hard ceiling: 16000)
      max_timeout_ms = 120000;   # default: 60000 (hard ceiling: 900000 / 15m)
      max_disk_mb = 512;         # default: 512 (hard ceiling: 4096)
      allow_capture_layer = true;
      egress = [ "registry.npmjs.org" "github.com" ];
      databases = [ "app" ];
    };
  };
};
```

At deploy time, Alakir validates that every database listed in `capabilities.sandbox.databases` exists and records the edges in the Capability Graph.

## One-shot execution (`POST /v1/sandbox/exec`)

Invoke `/v1/sandbox/exec` over the allocation's `ALAKIR_SOCK` Unix domain socket:

```bash
curl --unix-socket "$ALAKIR_SOCK" \
  -X POST http://localhost/v1/sandbox/exec \
  -H "Content-Type: application/json" \
  -d '{
    "cmd": ["sh", "-c", "npm test"],
    "layers": ["sha256:..."],
    "files": { "src/index.ts": "export const x = 42;\n" },
    "db": { "db": "app", "branch": "pr-42" },
    "egress": ["registry.npmjs.org"],
    "capture_layer": false,
    "timeout_ms": 30000,
    "memory_mb": 512
  }'
```

### Request fields (`SandboxExecRequest`)

| Field | Type | Description |
|---|---|---|
| `cmd` | `string[]` *(required)* | Argv executed inside `/work` |
| `env` | `map<string, string>` | Environment variables injected into the sandbox |
| `store_path` | `string?` | Optional Nix store path whose `/bin` is prepended to `PATH` |
| `layers` | `CasDigest[]` | Ordered read-only CAS `.tar.zst` lowerdirs (max `8`) |
| `files` / `files_b64` | `map<string, string>` | Inline UTF-8 or base64 binary files materialized into `/work` (max `4096`) |
| `db` | `{ db, branch? }?` | Mini-Neon branch exposed via local `DATABASE_URL` forwarder (`branch` defaults to `"main"`) |
| `egress` | `string[]` | Subset of `capabilities.sandbox.egress` reachable via the CONNECT proxy |
| `capture_layer` | `bool` | Pack OverlayFS upperdir as a reusable `.tar.zst` CAS layer on `exit_code == 0` |
| `timeout_ms`, `memory_mb`, `cpu_millicores`, `disk_mb` | `u64?` / `u32?` | Optional per-run limits (clamped to capability bounds) |

### Response (`SandboxExecResponse`)

Returns `{ exit_code, timed_out, stdout_b64, stderr_b64, diff_files_b64, deleted_paths, layer_digest, connects, timings }` — giving you modified/deleted files, optional reusable `layer_digest`, full egress audit log (`"allow host:port"` / `"deny host:port"`), and phase timings (`setup_ms`, `exec_ms`, `diff_ms`, `total_ms`).

## Live HTTP preview sessions (`start` / `http` / `DELETE`)

For dev servers or interactive previews, start an idle-reaped sandbox listening on a loopback port and proxy HTTP requests directly into it over `ALAKIR_SOCK`:

```bash
# 1. Start a preview sandbox listening on loopback port 3000 (default idle_timeout_ms: 600000 / 10m)
curl --unix-socket "$ALAKIR_SOCK" \
  -X POST http://localhost/v1/sandbox/start \
  -H "Content-Type: application/json" \
  -d '{
    "cmd": ["node", "server.js"],
    "port": 3000,
    "idle_timeout_ms": 300000,
    "layers": ["sha256:..."]
  }'
# -> { "id": "<sandbox-id>", "ready_ms": 42 }

# 2. Proxy any HTTP method/path into the running preview sandbox
curl --unix-socket "$ALAKIR_SOCK" \
  "http://localhost/v1/sandbox/<sandbox-id>/http/api/health"

# 3. Stop and clean up immediately (also auto-reaped on idle timeout or parent alloc stop)
curl --unix-socket "$ALAKIR_SOCK" \
  -X DELETE "http://localhost/v1/sandbox/<sandbox-id>"
```

Preview sessions are automatically reaped when `idle_timeout_ms` expires (hard max `60` minutes) or if the parent service allocation stops.
