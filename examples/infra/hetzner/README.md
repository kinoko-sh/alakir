# Deploy a 3-Node Alakir Cluster on Hetzner Cloud (OpenTofu + `nixos-anywhere` + `disko` + Hetzner Object Storage)

Declarative OpenTofu stack that provisions a **3-node NixOS Alakir cluster** on Hetzner Cloud in `hel1` (or `fsn1`/`nbg1`), backed by **Hetzner Object Storage** (zero per-request fees, ~€6/mo for 1 TB storage + 1 TB egress):

- **Hardware HA:** `hcloud_placement_group` (`spread`) places all 3 nodes on separate physical hypervisors, connected over a private `10.20.1.0/24` Hetzner Cloud Network (`10.20.1.{10,11,12}`).
- **Both `arm64` and `x86_64` supported automatically:**
  - `server_type = "cax31"` (default, 8 vCPU Ampere ARM64, 16 GB RAM, 160 GB NVMe, ~€12/mo each) → UEFI + `systemd-boot` via `disko`.
  - `server_type = "cx42"` / `"cpx41"` (`x86_64`) → legacy BIOS GRUB via `disko`.
- **Clean NixOS install via `nixos-anywhere` + `disko`:** Formats `/dev/sda` declaratively and installs `/etc/nixos#alakir` (ready for Alakir CI rolling `nixos-rebuild switch` deploys).
- **Zero secrets in `/nix/store`:** Hetzner S3 credentials (`/var/lib/alakir/s3.env`) and bootstrap tokens (`/var/lib/alakir/bootstrap.env`) are injected with mode `0600` via `--extra-files`.
- **Single Hetzner Object Storage bucket** automatically wires DO shards, CAS, Nix cache, and Raft backups (`ALAKIR_DO_S3_*` cascade).

## Prerequisites

1. **Hetzner Cloud API token** (`Read & Write`) from Hetzner Console → Project → Security → API Tokens.
2. **Hetzner Object Storage S3 keypair** (Access Key + Secret Key) from Hetzner Console → Object Storage → S3 Credentials (OpenTofu creates the bucket automatically).

## Quick start

```bash
cd examples/infra/hetzner

# 1. Export your Hetzner Cloud API token
export HCLOUD_TOKEN="..."

# 2. Configure terraform.tfvars (gitignored)
cat > terraform.tfvars <<EOF
location       = "hel1"
server_type    = "cax31"
ssh_public_key = "$(cat ~/.ssh/id_ed25519.pub)"
s3_region      = "hel1"
s3_access_key  = "YOUR_HETZNER_S3_ACCESS_KEY"
s3_secret_key  = "YOUR_HETZNER_S3_SECRET_KEY"
acme_email     = "you@example.com"
EOF

# 3. Provision private network, firewall, placement group, 3 VMs, and generated NixOS flake
tofu init
tofu apply

# 4. Install NixOS + Alakir onto all 3 VMs (uses local `nix` or falls back to `nixos/nix` via Docker)
./install.sh
```

## Verify the cluster

```bash
export ALAKIR_API=$(tofu output -raw api_url)
export ALAKIR_TOKEN=$(tofu output -raw api_token)

curl -sH "Authorization: Bearer $ALAKIR_TOKEN" "$ALAKIR_API/v1/state" | jq .nodes
```

## Create a Mini-Neon database backed by Hetzner Object Storage

```bash
BUCKET=$(tofu output -raw neon_s3_uri_prefix)
ENDPOINT=$(tofu output -raw s3_endpoint)
ssh root@$(tofu output -json node_public_ips | jq -r '."node-1"') \
  "ALAKIR_TOKEN=$ALAKIR_TOKEN alakir db create myapp \
    --archive $BUCKET/myapp --archive-endpoint $ENDPOINT --archive-region hel1"
```

## Teardown

```bash
tofu destroy
```
