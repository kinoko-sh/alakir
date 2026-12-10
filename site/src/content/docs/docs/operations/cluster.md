---
title: Cluster & Infrastructure
description: Bootstrap multi-node NixOS clusters, manage WireGuard and ACME TLS, drain nodes, and run S3 Raft disaster recovery.
---

A production Alakir cluster is typically **3 (or 5) Linux voter nodes** running NixOS plus an S3-compatible object store. Additional stateless compute can join as `--role worker` without growing the Raft voting quorum.

## NixOS module (`nixosModules.alakir`)

Alakir exports a ready-to-use NixOS module from `flake.nix`:

```nix
{
  services.alakir = {
    enable = true;
    dataDir = "/var/lib/alakir";
    ingressHttp = "0.0.0.0:80";
    ingressHttps = "0.0.0.0:443";
    redirectHttps = true;
    acmeEmail = "ops@example.com";
    dnsAddr = "127.0.0.1:5353";
    casCacheMb = 256;
    neonPageCacheMb = 64;
    openFirewall = true; # opens 80, 443, 7401 TCP + 51820 UDP (7400 stays private by default)
  };
}
```

When `openFirewall = true`, the module trusts the `alakir0` WireGuard interface and opens the ingress (`80`/`443`), mTLS peer (`7401`), and WireGuard (`51820/udp`) ports. Plaintext Control API (`7400`) stays closed on public interfaces by default — reach it via `https://<control_host>`, WireGuard/Tailscale, or an SSH tunnel (or opt in explicitly with `allowPublicHttpApi = true`).

## Ready-to-run OpenTofu templates

The repository ships two complete 3-node OpenTofu + NixOS stacks under `examples/infra/`:

### UpCloud (`examples/infra/upcloud/`)
- Single `UpCloudLtd/upcloud` provider, 3 `x86_64-linux` NixOS VMs provisioned via `nixos-anywhere` + `disko`, anti-affinity server group, private SDN (`10.20.1.0/24`), and private SDN Managed Object Storage (zero egress fees).
- Injects S3 credentials (`/var/lib/alakir/s3.env`) and bootstrap tokens (`/var/lib/alakir/bootstrap.env`) mode `0600` via `--extra-files` (zero secrets in `/nix/store`).
- Supports migrating OpenTofu state directly into the cluster's UpCloud S3 bucket.

### AWS (`examples/infra/aws/`)
- 3-AZ NixOS Graviton (`aarch64-linux`) cluster with VPC, S3 bucket, and least-privilege EC2 IMDSv2 IAM instance profile (zero static AWS keys).
- Automatic Raft + WireGuard bootstrap and Let's Encrypt ACME HTTP-01 TLS.

## Day-2 cluster operations

### Node maintenance (`drain` / `undrain`)

```bash
# Inspect nodes, roles, allocations, and routes
alakir status

# Gracefully move workloads off node 2 before maintenance or reboot
alakir drain 2

# Bring node 2 back into scheduling rotation
alakir undrain 2
```

### S3 cost telemetry (`costs`)

Every subsystem (`cas`, `neon`, `do_shard`, `nix_cache`, `raft_backup`, `streams`) tracks S3 API operations in real time:

```bash
alakir costs
alakir costs --json
```

### Encrypted Raft S3 backup & disaster recovery

Core Raft periodically snapshots encrypted `ClusterState` backups (`AES-256-GCM`) to S3 (`raft/backup-<term>-<idx>.enc`) whenever state is dirty. You can also trigger backups or perform full bare-metal recovery manually:

```bash
# Trigger an immediate encrypted Raft backup to S3
alakir raft-backup

# Disaster recovery: restore the latest S3 backup into a fresh data-dir
alakir raft-restore \
  --data-dir /var/lib/alakir \
  --s3-target s3://my-bucket/alakir \
  --s3-endpoint https://s3.example.com \
  --s3-region europe-1 \
  --node-id 1
```

### Transport security & WireGuard PSKs

- **Peer mTLS (`:7401`):** Uses `aws-lc-rs` with TLS 1.3-only mutual authentication, hybrid post-quantum **`X25519MLKEM768`** key exchange preferred, ECDSA **P-384** CA/node certificates with explicit expiry, and strict `node-<id>.alakir` SAN binding.
- **WireGuard mesh (`alakir0`):** Mixes an HKDF-derived 256-bit preshared key (PSK) into every peer handshake for post-quantum / Curve25519-break resistance. Fresh clusters bootstrapped with `alakir init` enable PSKs by default (`wg_psk_enabled: true`). Existing clusters upgraded from older releases can flip PSKs on cluster-wide once all nodes are upgraded:

```bash
alakir wg-psk --enable --api "$ALAKIR_API"
```

### Rolling upgrades

Alakir follows expand-and-contract wire and schema evolution rules so `N-1` and `N` binaries can coexist safely in a live cluster while rolling one node at a time (or rolling back mid-upgrade). See the full [Upgrades & Changelog runbook](/docs/operations/upgrades/).

### Private Tailscale Services edge ingress (`--tailscale-ingress`)

For private clusters with no public IP or public DNS — or to keep Alakir's admin plane off the public internet — Alakir can expose every declared `<service>.<tailnet>.ts.net` route (including `system/control_host`) as a native Tailscale Service (`svc:<service>`):

1. In the Tailscale Admin Console, enable **MagicDNS** + **HTTPS Certificates** (**DNS**), add `tag:alakir-access` / `tag:alakir-svc` + `autoApprovers.services` + `grants` in **Access Controls**, and create an OAuth client with **Services → Write** scope under **Settings → Trust credentials → Credential → OAuth**.
2. Enable `services.tailscale.enable = true;` on each edge node and join it tagged as `tag:alakir-access`:

```bash
tailscale up --auth-key=tskey-auth-... --advertise-tags=tag:alakir-access
```

3. Store the OAuth credentials once cluster-wide (encrypted in Raft, shielded from user workloads), then enable `services.alakir.tailscaleIngress = true;` (or `--tailscale-ingress`):

```bash
# Store Tailscale OAuth credentials once cluster-wide
alakir secret set system/tailscale_oauth_client_id
alakir secret set system/tailscale_oauth_client_secret

# Optional: expose Alakir's own UI/API over Tailscale Services using existing _cluster auth
# (use comma-separated hosts if public GitHub webhooks also need a public hostname)
alakir kv set system/control_host alakir.<tailnet>.ts.net

# Start each tagged edge node with --tailscale-ingress (binds strict loopback 127.0.0.1:7481)
alakir daemon --data-dir /var/lib/alakir --tailscale-ingress
```

Only the Raft leader creates/updates `tag:alakir-svc` Service definitions via Tailscale's API; every `--tailscale-ingress` node wires local `tailscale serve` to `127.0.0.1:7481` (host-scoped to `*.<tailnet>.ts.net`, `X-Forwarded-Proto: https`, and `Tailscale-User-*` stripped unconditionally so Bearer/`_cluster` auth stays authoritative). Public `:80`/`:443` listeners return `404` for `*.<tailnet>.ts.net` hosts.
