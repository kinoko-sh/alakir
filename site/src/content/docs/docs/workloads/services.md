---
title: Services
description: Run long-lived native binaries with Nix closures, systemd cgroups, rolling updates, HTTPS ingress, and internal VIPs.
---

Alakir Services run native Linux binaries directly via **Nix store closures** and **systemd** — no Docker daemon, no image layers, and no container registry.

## Defining a service

Use `lib.mkService` inside your flake (either standalone or inside `mkApp`):

```nix
services.web = alakir.lib.alakir.mkService {
  package = self.packages.${system}.web;
  exec = [ "bin/web" "--port" "8080" ];
  replicas = 2;
  internal_port = 8080;
  routes = [
    { host = "app.example.com"; path_prefix = "/"; }
  ];
  healthcheck = { HttpGet = { path = "/healthz"; }; };
  resources = {
    memory_mb = 512;
    cpu_millicores = 500;
  };
  env = {
    RUST_LOG = "info";
  };
  secret_env = {
    STRIPE_KEY = "stripe/live_key";
  };
  databases = [ "app" ];
  strategy = "Rolling";
  capabilities = {
    secrets = [ "stripe/live_key" ];
    databases = [ "app" ];
    services = [ "worker-backend" ];
  };
};
```

Each allocation runs as an isolated systemd unit with enforced memory and CPU cgroup limits, and pins its Nix closure via a systemd `gcroot` while active.

## Networking & HTTPS

### Public ingress (`routes`)
Declare `{ host, path_prefix }` entries on a service. Alakir's in-process HTTP/HTTPS ingress routes matching traffic across healthy replicas across the WireGuard mesh.

- If the daemon is started with `--acme-email <email>`, the Raft leader automatically obtains and renews Let's Encrypt certificates via HTTP-01 and replicates them encrypted to all nodes.
- For local or private clusters, use `--self-signed-certs`.

### Internal service discovery (`.alakir` VIPs)
Every service with an `internal_port` (or routed port) gets a stable virtual IP (`10.101.x.y`) and DNS name **`<service>.alakir`** resolved by the embedded DNS server (`--dns-addr 127.0.0.1:5353`) and routed locally by the L4 TCP VIP forwarder across the WireGuard mesh.

## Injected environment & `ALAKIR_SOCK`

Alakir automatically wires runtime primitives into every service allocation:

- **`ALAKIR_SOCK`**: Path to an identity-bound per-allocation Unix domain socket (`/run/alakir/alloc-<id>.sock`). Services use HTTP/1.1 over this socket to access CAS, Leases, Durable Objects, and Secrets — subject to the service's declared Capabilities.
- **`DATABASE_URL`**: Automatically populated when `databases` is attached (from the managed `db/<name>/url` secret).
- **`TEMPORAL_HOSTPORT`**: Points to the cluster's embedded Temporal gRPC server (`127.0.0.1:7233` by default).
- **Secrets**: Delivered via systemd `LoadCredential=` (`/run/alakir/creds/`) and/or mapped into environment variables via `secret_env`.

## Rolling updates, logs, and rollbacks

```bash
# Deploy and block until all new replicas pass healthchecks (default timeout: 60s)
alakir deploy .#alakir.x86_64-linux.web --wait --timeout 120

# Read recent logs (journald-backed across nodes)
alakir logs web --lines 200

# Roll back to the previous generation (or a specific --gen N)
alakir rollback web
alakir rollback web --gen 3

# Delete a service and drain its allocations
alakir delete web
```

If you specify `pre_deploy` on a service, Alakir runs that registered Job before cutting over traffic during a rollout.
