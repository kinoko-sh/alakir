# AlakirOS on Hetzner Cloud (OpenTofu)

Provisions a 3-node HA ARM64 CAX21 cluster in a `spread` placement group (3 distinct physical hosts), permanent Primary IPv4s, an edge firewall (`:9000` locked to cluster peers, `:8443`/`:8080`/`:5432`/`:22` locked to your `admin_cidrs`, `:80`/`:443` public), and your SSH key for zero-password Rescue flashing.

## 1. Configure & Provision

```bash
export HCLOUD_TOKEN="<your-hetzner-cloud-api-token>"
MY_IP="$(curl -s https://ifconfig.me)"
cat > os/infra/hetzner/terraform.tfvars <<EOF
cluster_name        = "alakir"
cluster_size        = 3
location            = "fsn1"
server_type         = "cax21"
ssh_public_key_path = "~/.ssh/id_ed25519.pub"
admin_cidrs         = ["${MY_IP}/32"]
EOF

tofu -chdir=os/infra/hetzner init
tofu -chdir=os/infra/hetzner apply
```

## 2. Create a Hetzner Object Storage (HOS) Bucket

In Hetzner Cloud Console -> **Object Storage**:
- **Location:** `fsn1` (same datacenter as the CAX21 cluster)
- **Visibility:** **Private**
- **Object Lock:** **Off / Disabled** (Mini-Neon compaction/GC removes superseded layers)
- **Bucket name:** lowercase `[a-z0-9-]` only, no dots
- Generate an S3 Access Key + Secret Key pair.

> **SigV4 region note:** Hetzner Object Storage's Ceph RGW (`fsn1.your-objectstorage.com`) requires `ALAKIR_S3_REGION=eu-central` (not `fsn1`) for AWS SigV4 signing.

## 3. Build, Auto-Rescue, Parallel Flash, Verify Quorum & Push HOS S3 (One Command)

Zero Hetzner Console clicks and zero passwords — `deploy-hetzner-cluster.sh` reads node IPs, server IDs, SSH key ID, and private key path from OpenTofu, enables Rescue System & boots all 3 nodes via the Hetzner Cloud API, waits for Rescue SSH, flashes all 3 CAX21s in parallel, verifies live Ring-3 TLS 1.3 mTLS Raft quorum, and pushes your Hetzner Object Storage config over mTLS `:8443` (zero secrets ever stored on disk).

### With 1Password CLI (`op run`)

Full redeploy (build + auto-rescue + parallel flash + quorum + HOS S3):

```bash
HCLOUD_TOKEN="op://Private/AlakirOS Hetzner API Token/credential" \
ALAKIR_S3_ENDPOINT=fsn1.your-objectstorage.com \
ALAKIR_S3_BUCKET=dziban-alakiros-7250192830 \
ALAKIR_S3_REGION=eu-central \
ALAKIR_S3_ACCESS_KEY="op://Private/ALakirOS S3 Credentials/access_key" \
ALAKIR_S3_SECRET_KEY="op://Private/ALakirOS S3 Credentials/secret_key" \
op run -- ./os/scripts/deploy-hetzner-cluster.sh --tofu-dir os/infra/hetzner --auto-rescue --s3-env
```

Push/rotate HOS S3 config or check quorum on an already-running cluster (no reflash):

```bash
ALAKIR_S3_ENDPOINT=fsn1.your-objectstorage.com \
ALAKIR_S3_BUCKET=dziban-alakiros-7250192830 \
ALAKIR_S3_REGION=eu-central \
ALAKIR_S3_ACCESS_KEY="op://Private/ALakirOS S3 Credentials/access_key" \
ALAKIR_S3_SECRET_KEY="op://Private/ALakirOS S3 Credentials/secret_key" \
op run -- ./os/scripts/deploy-hetzner-cluster.sh --tofu-dir os/infra/hetzner --verify-only --s3-env
```

### With Plain Environment Variables

```bash
export HCLOUD_TOKEN="<your-hetzner-cloud-api-token>"
export ALAKIR_S3_ENDPOINT="fsn1.your-objectstorage.com"
export ALAKIR_S3_BUCKET="<your-hos-bucket>"
export ALAKIR_S3_REGION="eu-central"
export ALAKIR_S3_ACCESS_KEY="<your-hos-access-key>"
export ALAKIR_S3_SECRET_KEY="<your-hos-secret-key>"

./os/scripts/deploy-hetzner-cluster.sh --tofu-dir os/infra/hetzner --auto-rescue --s3-env
```

> Add `--skip-build` to flash already-built images without rebuilding, or `--verify-only` to check quorum / push S3 config without reflashing.
