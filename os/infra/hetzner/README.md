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

## 2. Build, Auto-Rescue, Parallel Flash, Verify Quorum & Push HOS S3 (One Command)

Zero Hetzner Console clicks and zero passwords — `deploy-hetzner-cluster.sh` reads node IPs + server IDs + SSH key ID from OpenTofu, enables Rescue System & resets all 3 nodes via the Hetzner Cloud API, waits for Rescue SSH, flashes all 3 CAX21s in parallel, verifies live Ring-3 TLS 1.3 mTLS Raft quorum, and pushes your Hetzner Object Storage config over mTLS `:8443`:

```bash
export HCLOUD_TOKEN="<your-hetzner-cloud-api-token>"
export ALAKIR_S3_ENDPOINT="fsn1.your-objectstorage.com"
export ALAKIR_S3_BUCKET="<your-hos-bucket>"
export ALAKIR_S3_REGION="fsn1"
export ALAKIR_S3_ACCESS_KEY="<your-hos-access-key>"
export ALAKIR_S3_SECRET_KEY="<your-hos-secret-key>"

./os/scripts/deploy-hetzner-cluster.sh --tofu-dir os/infra/hetzner --auto-rescue --s3-env
```

> Re-deploying after a code change is the exact same single command (add `--skip-build` if images are already built, or `--verify-only` to just check quorum / rotate S3 credentials).
