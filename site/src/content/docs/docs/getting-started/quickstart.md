---
title: Quickstart
description: Boot your first Alakir cluster, open the dashboard, deploy a service, and query branched Postgres.
---

This guide takes you from zero to a running Alakir node, a deployed Nix service, and a live branched Postgres database.

## 1. Build or install `alakir`

Using Nix:

```bash
nix build github:kinoko-sh/alakir
./result/bin/alakir --help
```

Or from a local checkout with Cargo:

```bash
cargo build --release --bin alakir
```

## 2. Bootstrap node 1

Initialize a cluster directory and start the daemon:

```bash
# Bootstrap the first voter node
alakir init \
  --data-dir /var/lib/alakir \
  --addr 0.0.0.0:7400 \
  --peer-addr <node1-ip>:7401

# Start the daemon
alakir daemon \
  --data-dir /var/lib/alakir \
  --ingress-http 0.0.0.0:80 \
  --ingress-https 0.0.0.0:443 \
  --self-signed-certs
```

`alakir init` prints two tokens:
- **Join token** — used by additional nodes to join the cluster (`alakir token`).
- **API bearer token** — used by the CLI, HTTP API, and `/ui` (`alakir token --api`).

Export the API token so subsequent CLI commands authenticate automatically:

```bash
export ALAKIR_TOKEN="$(alakir token --api --data-dir /var/lib/alakir)"
```

:::tip[Local macOS / non-systemd development]
Pass `--mock-runtime` to `alakir daemon` (with a writable `--data-dir /tmp/alakir-dev` and non-privileged ingress ports or omitted ingress flags) to run the full control plane, Mini-Neon Postgres, Durable Objects, and Temporal server locally without Linux `systemd` or kernel WireGuard.
:::

## 3. Open the Web UI

Visit **`http://127.0.0.1:7400/ui`** locally (or via a private/WireGuard IP, `ssh -L 7400:127.0.0.1:7400 root@<node1>`, or `https://<control_host>` once Edge Ingress is configured — plaintext `:7400` rejects public IPs by default) and enter your `ALAKIR_TOKEN`. From `/ui` you can inspect cluster nodes, allocations, capability graphs, Durable Objects, Temporal workflows, CI pipelines, and run SQL directly in the Mini-Neon console.

## 4. Deploy a service

Deploy the built-in canary service from the Alakir flake (adjust `x86_64-linux` or `aarch64-linux` to match your host):

```bash
alakir deploy github:kinoko-sh/alakir#alakir.x86_64-linux.canary --wait
alakir status
alakir logs canary
```

## 5. Provision and branch Postgres

Create a Mini-Neon database and connect with any standard Postgres client:

```bash
alakir db create demo --pg-port 5433
psql "$(alakir db url demo)"
```

Create an instant O(1) copy-on-write branch and connect straight to it (appending `/preview` to the database name in the URL):

```bash
alakir db branch demo preview --from main
psql "$(alakir db url demo | sed 's|/demo?|/demo/preview?|')"
```

## 6. Join nodes 2 and 3 (HA quorum)

For a fault-tolerant 3-node Raft cluster, run `join` on two more Linux machines using the join token from node 1:

```bash
alakir join \
  --peer <node1-ip>:7400 \
  --token <join-token> \
  --role voter \
  --data-dir /var/lib/alakir \
  --addr 0.0.0.0:7400 \
  --peer-addr <node2-ip>:7401

alakir daemon --data-dir /var/lib/alakir
```

Check quorum and WireGuard mesh status from any node:

```bash
alakir status
```

:::tip[Production 3-node clusters]
For automated NixOS + S3 provisioning with OpenTofu, see [Cluster & Infrastructure](/docs/operations/cluster/) (includes ready-to-run UpCloud and AWS templates).
:::
