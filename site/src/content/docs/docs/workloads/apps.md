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

## Declaring an app in `flake.nix` (`alakir.mkFlake`)

Import `alakir` as a flake input and describe **how to build**, **what each environment gets**, and **how CI/CD deploys** in one declarative `alakir.mkFlake` block:

```nix
{
  inputs.alakir.url = "github:kinoko-sh/alakir";

  outputs = { self, alakir, ... }: alakir.mkFlake {
    inherit self;
    src = ./.;

    rust = {
      wasm.edge = { package = "edge-worker"; };
      bins.api = { package = "api"; };
    };

    # Same compiled `.wasm` deploys unchanged to `prod`, `dev`, or `pr-42`!
    env = { name, build, ... }:
      let
        prefix = if name == "prod" then "app" else "app-${name}";
        domain = if name == "prod" then "example.com" else "${name}.example.com";
      in
      {
        databases.${prefix} = { idle_suspend_ms = 60000; };

        services."${prefix}-api" = {
          package = build.api;
          replicas = 2;
          internal_port = 8080;
          routes = [ "api.${domain}/" ];
          healthcheck = "/healthz";
          databases = [ prefix ];
          secrets.API_KEY = "${prefix}/api_key";
        };

        workers.${prefix} = {
          wasm = build.edge;                 # DO/Workflow classes auto-discovered from alakir_manifest()
          routes = [ "${domain}/" ];
          databases.main = prefix;           # logical "main" -> physical DB + capability
          services.api = "${prefix}-api";
          dos = [ "Session" "Onboarding" ];
          cas = [ "read" ];
        };

        jobs."${prefix}-migrate" = {
          package = build.api;
          exec = [ "bin/api" "migrate" ];
          databases = [ prefix ];
        };
      };

    ci = {
      deploy = {
        branch = "main";
        healthUrl = "https://example.com/healthz";
        tokenSecret = "app/alakir_api_token";
      };
    };
  };
}
```

## Deploying and running

```bash
# Deploy the default environment (defaults to `.#alakir.<system>.default`)
alakir deploy --wait

# Deploy the exact same Wasm bundle into an arbitrary environment (`prod`, `dev`, `pr-42`)
alakir deploy --env pr-42 --wait

# Inspect the live capability graph
alakir graph

# Trigger a registered Job or Workflow by name
alakir run app-migrate
alakir run app/Onboarding user-42 --input '{"plan":"pro"}'
```

When you run `alakir deploy`:
1. Evaluates the Nix flake attribute (or reads a `.json` spec file).
2. Computes SHA-256 digests for Wasm binaries and static `assets_dir` trees, queries `POST /v1/cas/missing`, and uploads only missing blobs to S3 CAS.
3. Copies required Nix store closures for Services and Jobs (via `--cache` or the cluster's `/nix-cache`).
4. Validates the entire **Capability Graph** fail-closed (rejecting references to undeclared secrets, databases, services, or DO classes).
5. Registers Definitions and reconciles Deployments across the cluster.

See [Nix API (`lib.alakir`)](/docs/reference/nix-api/) for every field and default value.
