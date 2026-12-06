---
title: Jobs & Crons
description: Run finite Nix tasks on demand, before deploys, or on a cluster-wide UTC cron schedule.
---

Jobs run a Nix package to completion as an isolated one-shot systemd unit with cgroup limits, retry handling, and full access to `ALAKIR_SOCK`, `databases`, and `capabilities`.

## Defining a Job

Register a reusable Job definition inside `mkApp`:

```nix
jobs.migrate = alakir.lib.alakir.mkJob {
  package = self.packages.${system}.api;
  exec = [ "bin/api" "migrate" ];
  max_retries = 3;
  resources = {
    memory_mb = 512;
    cpu_millicores = 500;
  };
  databases = [ "app" ];
  capabilities = {
    databases = [ "app" ];
    secrets = [ "MIGRATION_TOKEN" ];
  };
};
```

## Triggering a Job

### On demand (`alakir run`)
Trigger a registered Job by name without re-supplying its Nix build spec, optionally passing per-run env overrides:

```bash
alakir run migrate
alakir run migrate --env DRY_RUN=1 --env BATCH_SIZE=500
```

### Ad-hoc from a JSON spec (`alakir job run`)
If you want to submit a standalone JSON `JobSpec` directly and wait for completion:

```bash
alakir job run ./migrate-job.json --wait --timeout 120
```

### As a `pre_deploy` hook
Reference a registered job name in a service's `pre_deploy` field to ensure migrations or setup tasks succeed before new service replicas roll out.

## Cluster-wide Crons

Crons run a `JobSpec` on a standard UTC cron schedule, coordinated by Core Raft so a job does not double-fire across nodes.

### Managing crons via CLI

```bash
# Schedule a job every 5 minutes (UTC)
alakir cron set nightly-cleanup "0 3 * * *" ./cleanup-job.json --concurrency forbid

# Create a paused schedule
alakir cron set report "*/15 * * * *" ./report-job.json --paused

# Delete a cron schedule
alakir cron delete nightly-cleanup
```

### Concurrency policies (`--concurrency`)

| Policy | Behavior when a previous run is still active |
|---|---|
| `forbid` *(default)* | Skip the new scheduled tick until the running job finishes. |
| `replace` | Cancel the active run and start the new tick. |
| `allow` | Run overlapping executions concurrently. |

You can also declare crons declaratively under `crons` in `mkApp` so they reconcile alongside your services and jobs on `alakir deploy`.
