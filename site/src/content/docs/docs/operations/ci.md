---
title: Built-in CI & Nix Cache
description: Run distributed Nix DAG CI pipelines, a zero-config signed /nix-cache, and CD effects directly on your cluster.
---

Alakir includes a first-class **Nix DAG CI/CD engine** and a **signed Nix binary cache (`/nix-cache`)** backed by S3 CAS — eliminating separate GitHub Actions runners and third-party Nix cache SaaS.

## How Alakir CI executes

1. **Evaluate the flake:** `alakir ci run` (or a GitHub App webhook) evaluates `checks.<system>.*` inside an isolated cgroup-bounded Alakir Job (`_ci-exec`).
2. **DAG orchestration in a Durable Object:** The `_ci/Run` Durable Object workflow tracks the Nix derivation dependency graph across the cluster.
3. **Non-blocking work-stealing:** Nodes claim unbuilt `.drv` hashes using hash-level Chubby leases so parallel builds never duplicate work across nodes.
4. **Shared `/nix-cache`:** Completed store paths are signed and uploaded once to `/nix-cache` so downstream jobs and future runs fetch pre-built derivations directly from S3/local LRU cache.

## Running and inspecting pipelines

```bash
# Run all checks.<system>.* for a flake ref
alakir ci run github:kinoko-sh/alakir/main

# Run specific check attributes, or bypass /nix-cache
alakir ci run github:kinoko-sh/alakir/main --attr fmt --attr clippy-core
alakir ci run github:kinoko-sh/alakir/main --no-cache

# List repos and inspect a run's DAG status
alakir ci repos
alakir ci status kinoko-sh/alakir
alakir ci status kinoko-sh/alakir <run-id>

# Invalidate failed (or all) cached pure nodes and re-run immediately
alakir ci invalidate kinoko-sh/alakir <run-id>
alakir ci invalidate kinoko-sh/alakir <run-id> --all
```

In `/ui`, the **CI** view renders the synced Nix DAG graph, execution waterfall, and per-node build log inspector.

## Signed Nix Binary Cache (`/nix-cache`)

Every node deterministically derives the same Ed25519 signing keypair (`alakir-1:<b64>`) from the cluster `SecretKey` — zero extra Raft state or key distribution ceremony.

- `.narinfo` metadata is read/deleted directly against S3 so invalidations take effect immediately across all nodes.
- `.nar` blobs are cached locally in a bounded per-node disk LRU (`ALAKIR_NIX_CACHE_BYTES`, default `512` MiB).
- Authenticated with your cluster API token (Bearer or `netrc-file` Basic auth).

```bash
# Print the cluster's Nix binary cache public key for trusted-public-keys
alakir nix-cache pubkey

# Invalidate cached store paths so they rebuild cleanly
alakir nix-cache invalidate /nix/store/<hash>-my-pkg
```

## Post-build CD effects (`alakirCi.effects`)

Declare impure deployment jobs in `flake.nix` under `alakirCi.effects`. Effects run only after all `needs` checks pass, filtered by `only_ref`, cluster architecture (`system`), and serialized via `concurrency_group` leases:

```nix
alakirCi.effects = [
  {
    name = "deploy-prod";
    only_ref = "refs/heads/main";
    needs = [
      "checks.x86_64-linux.fmt"
      "checks.x86_64-linux.tests"
      "checks.x86_64-linux.deploy"
    ];
    store_path = "checks.x86_64-linux.deploy";
    exec = [ "bin/deploy" ];
    env = { INGRESS_HEALTH_URL = "https://example.com/healthz"; };
    secret_env = { DEPLOY_SSH_KEY = "ci/deploy_ssh_key"; };
    placement = { };
    system = "x86_64-linux";
    concurrency_group = "deploy-prod";
  }
];
```
