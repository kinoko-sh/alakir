---
title: Apps & Nix Packaging
description: Declare databases, services, workers, Durable Objects, workflows, jobs, and crons in one Nix flake.
---

Alakir uses a single entry point — **`alakir deploy`** — for everything. Instead of separate deployment tools for services, serverless workers, databases, and cron jobs, you declare your entire application in `flake.nix` using `alakir.lib.alakir`.

## Definition vs Deployment

Alakir separates **what a workload is** from **when or how it runs**:

| Kind | Definition *(immutable, stored in CAS)* | Deployment / Run *(live state in Raft)* |
|---|---|---|
| **Service** | `store_path`, `exec`, `resources`, `healthcheck`, `env`, `capabilities` | `replicas`, `routes`, `placement`, `strategy`, active allocations |
| **Job** | `store_path`, `exec`, `resources`, `max_retries`, `env`, `capabilities` | Triggered on demand (`alakir run <job>`), by `cron`, or via `pre_deploy` |
| **Worker** | `wasm_digest`, `assets_digest`, resource limits, `env`, `capabilities` | Bound HTTP `routes` and generation rollouts |
| **Durable Object** | `wasm_digest`, `class`, `idle_hibernate_ms`, limits, `capabilities` | Addressable instances `worker/class/id` on RF=3 DO shards |
| **Workflow** | Ephemeral DO class that cleans up via `Cmd::DestroySelf` | Triggered via `CallDo`/`CastDo` or `alakir run <workflow> [id]` |
| **Database** | `name`, `archive`, `pg_port` | `replicas`, branches, compute suspend/wake state |

Because definitions are registered by name and generation, you can trigger Jobs or Workflows at any time with `alakir run` without re-evaluating Nix or resending specs.

## Declaring an app in `flake.nix`

Import `alakir` as a flake input and compose resources with `alakir.lib.alakir.mkApp`:

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    alakir.url = "github:kinoko-sh/alakir";
  };

  outputs = { self, nixpkgs, alakir }:
    let
      system = "x86_64-linux";
      lib = alakir.lib.alakir;
    in
    {
      alakir.${system}.default = lib.mkApp {
        databases.app = lib.mkDatabase {
          idle_suspend_ms = 60000;
        };

        services.api = lib.mkService {
          package = self.packages.${system}.api;
          exec = [ "bin/api" ];
          replicas = 2;
          internal_port = 8080;
          databases = [ "app" ];
          routes = [ { host = "api.example.com"; path_prefix = "/"; } ];
          healthcheck = { HttpGet = { path = "/healthz"; }; };
          resources = { memory_mb = 256; cpu_millicores = 500; };
          capabilities = {
            databases = [ "app" ];
            secrets = [ "API_KEY" ];
          };
        };

        workers.edge = lib.mkWorker {
          wasm_path = "${self.packages.${system}.edge-wasm}/lib/edge.wasm";
          assets = self.packages.${system}.frontend-dist;
          routes = [ { host = "example.com"; path_prefix = "/"; } ];
          do_classes = [
            (lib.mkDo { name = "Session"; idle_hibernate_ms = 30000; })
            (lib.mkWorkflow { name = "Onboarding"; })
          ];
          capabilities = {
            databases = [ "app" ];
            services = [ "api" ];
            dos = [ "Session" "Onboarding" ];
            cas = [ "read" ];
          };
        };

        jobs.migrate = lib.mkJob {
          package = self.packages.${system}.api;
          exec = [ "bin/api" "migrate" ];
          databases = [ "app" ];
          capabilities = { databases = [ "app" ]; };
        };
      };
    };
}
```

## Deploying and running

```bash
# Deploy the whole app bundle and wait for services to converge
alakir deploy .#alakir.x86_64-linux.default --wait

# Inspect the live capability graph
alakir graph

# Trigger a registered Job or Workflow by name
alakir run migrate
alakir run edge/Onboarding user-42 --input '{"plan":"pro"}'
```

When you run `alakir deploy`:
1. Evaluates the Nix flake attribute (or reads a `.json` spec file).
2. Computes SHA-256 digests for Wasm binaries and static `assets_dir` trees, queries `POST /v1/cas/missing`, and uploads only missing blobs to S3 CAS.
3. Copies required Nix store closures for Services and Jobs (via `--cache` or the cluster's `/nix-cache`).
4. Validates the entire **Capability Graph** fail-closed (rejecting references to undeclared secrets, databases, services, or DO classes).
5. Registers Definitions and reconciles Deployments across the cluster.

See [Nix API (`lib.alakir`)](/docs/reference/nix-api/) for every field and default value.
