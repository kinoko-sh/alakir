---
title: Conclave
description: Symbol-level source control built natively as an Alakir App on S3 CAS, Mini-Neon Postgres branches, and Ephemeral Sandboxes.
---

**[Conclave](https://github.com/kinoko-sh/conclave)** is a first-party Alakir application for **symbol-level source control** — built 100% as a standard Alakir `mkApp` with no separate database server, custom VM manager, or standalone auth layer.

It pairs a Rust service (`conclave serve`), MCP server (`/mcp`), LSP server (`conclave lsp`), GitHub bridge, and web UI (`/ui`) directly with Alakir's S3 CAS, Mini-Neon O(1) CoW Postgres branching, and Ephemeral Sandboxes.

## How Conclave uses Alakir

| Concern | Alakir primitive |
|---|---|
| Immutable symbol versions, raw files, trees, `ALSB\x01` env layers | **S3 CAS** (`/v1/cas` over `ALAKIR_SOCK`) |
| Branches, commits, event-sourced merges, check history, per-branch DBs | **Mini-Neon Postgres + O(1) CoW Branches** (`/v1/db/conclave/{sql,branches}`) |
| Incremental checks, env layer capture (`capture_layer: true`), live previews | **Ephemeral Sandboxes** (`/v1/sandbox/{exec,start,<id>,<id>/http}`) |
| Packaging, limits, and capability enforcement | **`flake.nix` (`alakir.lib.alakir.mkApp`)** |

### App declaration & capability profile

Conclave declares a single 3-replica Mini-Neon database (`conclave`) and a 2-replica Nix service with tightly scoped `databases`, `cas`, and `sandbox` capabilities:

```nix
alakir.${system}.default = alakir.lib.alakir.mkApp {
  databases.conclave = {
    replicas = 3;
    idle_suspend_ms = 60000;
  };

  services.conclave = alakir.lib.alakir.mkService {
    name = "conclave";
    package = self.packages.${system}.default;
    exec = [ "bin/conclave" "serve" ];
    replicas = 2;
    internal_port = 8080;
    healthcheck = { HttpGet = { path = "/healthz"; }; };
    resources = { memory_mb = 256; cpu_millicores = 500; };
    databases = [ "conclave" ];
    capabilities = {
      databases = [ "conclave" ];
      cas = [ "read" "write" ];
      sandbox = {
        max_concurrent = 8;
        max_memory_mb = 1024;
        max_cpu_millicores = 2000;
        max_timeout_ms = 120000;
        max_disk_mb = 512;
        allow_capture_layer = true;
        egress = [ "registry.npmjs.org" "github.com" ];
        databases = [ "conclave" ];
      };
    };
  };
};
```

## Quickstart & deploy

### Local development (in-memory store)

```bash
git clone https://github.com/kinoko-sh/conclave
cd conclave

# Start local server (web UI at http://127.0.0.1:8080/ui, MCP at /mcp)
cargo run -- serve --port 8080

# Push a TS/JS project onto `main`
cargo run -- push ./my-app --branch main --message "initial import"

# Query symbols via CLI (or connect an agent to http://127.0.0.1:8080/mcp)
cargo run -- call symbol_query '{"branch":"main","query":"kind:function callers-of:checkout"}'

# Import from or open PRs back to GitHub (uses GITHUB_TOKEN for private repos)
cargo run -- call github_import '{"url":"owner/repo","ref":"main","branch":"main"}'
cargo run -- call github_push '{"url":"owner/repo","branch":"feat","pr":"main"}'

# Check out a merge for editor review with `conclave lsp` (Neovim / VS Code)
cargo run -- checkout merge:<merge-id> /tmp/conclave-merge
```

### Deploy onto your Alakir cluster

```bash
alakir deploy github:kinoko-sh/conclave --wait
# or from a local checkout:
alakir deploy .
```
