#!/usr/bin/env bash
set -euo pipefail

# Build and deploy zero-Linux production AlakirOS UEFI GPT images to 1 or 3 cloud servers
# (e.g. Hetzner Cloud CAX21 in Rescue System) and verify live mTLS Raft quorum + :8443 storage.
#
# Usage:
#   # Full 3-node mTLS Raft cluster (build + flash + live quorum verification):
#   ./os/scripts/deploy-hetzner-cluster.sh --ips 78.18.47.141,78.18.35.106,78.18.39.44
#
#   # Flash already-built images (skip Cargo rebuild):
#   ./os/scripts/deploy-hetzner-cluster.sh --ips 78.18.47.141,78.18.35.106,78.18.39.44 --skip-build
#
#   # Only check live quorum + Ring-3 TLS 1.3 mTLS :8443 health across running nodes:
#   ./os/scripts/deploy-hetzner-cluster.sh --ips 78.18.47.141,78.18.35.106,78.18.39.44 --verify-only
#
#   # Single-node deployment:
#   ./os/scripts/deploy-hetzner-cluster.sh --ips 78.18.47.141

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BASE_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}"
OUT_DIR=""
PKI_DIR=""
IPS=""
MACS=""
PEER_PORT=9000
SIZE_MIB=256
ESP_MIB=48
DISK="/dev/sda"
SSH_USER="root"
SSH_KEY=""
SKIP_BUILD=0
BUILD_ONLY=0
VERIFY_ONLY=0
NO_VERIFY=0
FORCE=0
WAIT_SECS=150
TOFU_DIR=""
AUTO_RESCUE=0
HCLOUD_SSH_KEY_ID=""
PARALLEL_FLASH=0
HCLOUD_NODE_IDS=""
S3_CONFIG_FILE=""
S3_FROM_ENV=0

usage() {
    cat <<'EOF'
Usage: deploy-hetzner-cluster.sh (--ips IP1[,IP2,IP3] | --tofu-dir DIR) [options]

Options:
  --ips IP1[,IP2,IP3]       1 IP (single-node) or 3 comma-separated IPs (3-node mTLS Raft cluster)
  --tofu-dir DIR            Read cluster_ips, node_ids, and ssh_key_id from `tofu -chdir=DIR output -json`
  --auto-rescue             Use HCLOUD_TOKEN to enable Rescue System + reset all nodes & wait for SSH automatically
  --hcloud-ssh-key-id ID    Optional Hetzner SSH key ID for --auto-rescue (auto-detected from --tofu-dir or API)
  --parallel                Flash all nodes concurrently via SSH (auto-enabled with --auto-rescue)
  --macs M1,M2,M3           Optional unified single-image mode (auto-match node_id by hardware MAC)
  --peer-port PORT          Raft mTLS peer mesh TCP port (default: 9000)
  --size-mib N              GPT disk image size in MiB (default: 256)
  --esp-mib N               FAT32 ESP partition size in MiB (default: 48)
  --out-dir DIR             Output directory for built images & PKI (default: os/target/hetzner-cluster)
  --pki-dir DIR             Cluster PKI directory (default: <out-dir>/pki)
  --disk DEV                Target block device on remote rescue host (default: /dev/sda)
  --ssh-user USER           Remote SSH user (default: root)
  --ssh-key PATH            Optional SSH private key (-i PATH)
  --skip-build              Skip Cargo build & image packaging; flash existing images in --out-dir
  --build-only              Only build images; do not SSH/flash or verify
  --verify-only             Skip build & flash; only verify live quorum + mTLS :8443 on --ips
  --no-verify               Skip post-reboot live quorum & mTLS verification
  --wait-secs N             Seconds to wait for nodes & Raft quorum after reboot (default: 150)
  --s3-config FILE          Push Cloud S3 / HOS config file over mTLS :8443 POST /admin/egress/s3
  --s3-env                  Push Cloud S3 / HOS config from ALAKIR_S3_{ENDPOINT,BUCKET,REGION,ACCESS_KEY,SECRET_KEY}
  --force                   Allow flashing even if remote host does not report Hetzner Rescue System
  -h, --help                Show this help message
EOF
}

need_arg() {
    if [ "$2" -lt 2 ]; then
        echo "error: missing value for $1" >&2
        exit 2
    fi
}

while [ $# -gt 0 ]; do
    case "$1" in
        --ips) need_arg "$1" $#; IPS="$2"; shift 2 ;;
        --tofu-dir) need_arg "$1" $#; TOFU_DIR="$2"; shift 2 ;;
        --auto-rescue) AUTO_RESCUE=1; PARALLEL_FLASH=1; shift 1 ;;
        --hcloud-ssh-key-id) need_arg "$1" $#; HCLOUD_SSH_KEY_ID="$2"; shift 2 ;;
        --parallel) PARALLEL_FLASH=1; shift 1 ;;
        --macs) need_arg "$1" $#; MACS="$2"; shift 2 ;;
        --peer-port) need_arg "$1" $#; PEER_PORT="$2"; shift 2 ;;
        --size-mib) need_arg "$1" $#; SIZE_MIB="$2"; shift 2 ;;
        --esp-mib) need_arg "$1" $#; ESP_MIB="$2"; shift 2 ;;
        --out-dir) need_arg "$1" $#; OUT_DIR="$2"; shift 2 ;;
        --pki-dir) need_arg "$1" $#; PKI_DIR="$2"; shift 2 ;;
        --disk) need_arg "$1" $#; DISK="$2"; shift 2 ;;
        --ssh-user) need_arg "$1" $#; SSH_USER="$2"; shift 2 ;;
        --ssh-key) need_arg "$1" $#; SSH_KEY="$2"; shift 2 ;;
        --skip-build) SKIP_BUILD=1; shift 1 ;;
        --build-only) BUILD_ONLY=1; shift 1 ;;
        --verify-only) VERIFY_ONLY=1; shift 1 ;;
        --no-verify) NO_VERIFY=1; shift 1 ;;
        --wait-secs) need_arg "$1" $#; WAIT_SECS="$2"; shift 2 ;;
        --s3-config) need_arg "$1" $#; S3_CONFIG_FILE="$2"; shift 2 ;;
        --s3-env) S3_FROM_ENV=1; shift 1 ;;
        --force) FORCE=1; shift 1 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown arg: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [ -n "$TOFU_DIR" ]; then
    if [ ! -d "$TOFU_DIR" ]; then
        echo "error: --tofu-dir directory not found: $TOFU_DIR" >&2
        exit 2
    fi
    TOFU_BIN=""
    if command -v tofu >/dev/null 2>&1; then
        TOFU_BIN="tofu"
    elif command -v terraform >/dev/null 2>&1; then
        TOFU_BIN="terraform"
    else
        echo "error: --tofu-dir requires 'tofu' or 'terraform' in PATH" >&2
        exit 2
    fi
    tofu_json="$("$TOFU_BIN" -chdir="$TOFU_DIR" output -json)"
    readarray_out="$(python3 - "$tofu_json" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
ips = data.get("cluster_ips", {}).get("value", "")
ids = data.get("node_ids", {}).get("value", [])
key_id = data.get("ssh_key_id", {}).get("value", "")
priv_key = data.get("ssh_private_key_path", {}).get("value", "")
print(ips)
print(",".join(str(x) for x in ids) if isinstance(ids, list) else "")
print(str(key_id) if key_id is not None else "")
print(str(priv_key) if priv_key is not None else "")
PY
)"
    tofu_ips="$(printf '%s\n' "$readarray_out" | sed -n '1p')"
    tofu_ids="$(printf '%s\n' "$readarray_out" | sed -n '2p')"
    tofu_key="$(printf '%s\n' "$readarray_out" | sed -n '3p')"
    tofu_priv="$(printf '%s\n' "$readarray_out" | sed -n '4p')"
    if [ -z "$IPS" ]; then
        IPS="$tofu_ips"
    fi
    if [ -z "$HCLOUD_NODE_IDS" ]; then
        HCLOUD_NODE_IDS="$tofu_ids"
    fi
    if [ -z "$HCLOUD_SSH_KEY_ID" ] && [ -n "$tofu_key" ]; then
        HCLOUD_SSH_KEY_ID="$tofu_key"
    fi
    if [ -z "$SSH_KEY" ] && [ -n "$tofu_priv" ] && [ -f "$tofu_priv" ]; then
        SSH_KEY="$tofu_priv"
    fi
fi

if [ -z "$IPS" ]; then
    echo "error: --ips IP1[,IP2,IP3] or --tofu-dir DIR is required" >&2
    usage >&2
    exit 2
fi

if [ "$BUILD_ONLY" -eq 1 ] && [ "$VERIFY_ONLY" -eq 1 ]; then
    echo "error: --build-only and --verify-only are mutually exclusive" >&2
    exit 2
fi
if [ "$AUTO_RESCUE" -eq 1 ]; then
    if [ "$BUILD_ONLY" -eq 1 ] || [ "$VERIFY_ONLY" -eq 1 ]; then
        echo "error: --auto-rescue cannot be combined with --build-only or --verify-only" >&2
        exit 2
    fi
    if [ -z "${HCLOUD_TOKEN:-}" ]; then
        echo "error: --auto-rescue requires HCLOUD_TOKEN environment variable" >&2
        exit 2
    fi
fi
if [ -n "$HCLOUD_SSH_KEY_ID" ] && ! [[ "$HCLOUD_SSH_KEY_ID" =~ ^[1-9][0-9]*$ ]]; then
    echo "error: invalid --hcloud-ssh-key-id: $HCLOUD_SSH_KEY_ID" >&2
    exit 2
fi
if [ -n "$S3_CONFIG_FILE" ] && [ "$S3_FROM_ENV" -eq 1 ]; then
    echo "error: --s3-config and --s3-env are mutually exclusive" >&2
    exit 2
fi
if [ -n "$S3_CONFIG_FILE" ] || [ "$S3_FROM_ENV" -eq 1 ]; then
    if [ "$BUILD_ONLY" -eq 1 ] || [ "$NO_VERIFY" -eq 1 ]; then
        echo "error: --s3-config / --s3-env cannot be combined with --build-only or --no-verify" >&2
        exit 2
    fi
fi
if [ -n "$S3_CONFIG_FILE" ] && [ ! -f "$S3_CONFIG_FILE" ]; then
    echo "error: --s3-config file not found: $S3_CONFIG_FILE" >&2
    exit 2
fi

# Strict input validation (IPv4s, peer port, disk path, ssh user, wait secs, and S3 config preflight BEFORE flashing).
python3 - "$IPS" "$PEER_PORT" "$DISK" "$SSH_USER" "$WAIT_SECS" "$MACS" "$S3_CONFIG_FILE" "$S3_FROM_ENV" <<'PY'
import ipaddress, os, re, sys

ips_s, port_s, disk, ssh_user, wait_s, macs_s, s3_file, s3_env = sys.argv[1:9]
ips = ips_s.split(",")
assert len(ips) in (1, 3), f"--ips must provide 1 IP (single-node) or 3 comma-separated IPs (got {len(ips)})"
for raw in ips:
    assert re.fullmatch(r"(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}", raw), f"invalid IPv4 {raw!r}"
    addr = ipaddress.IPv4Address(raw)
    a = int(addr) >> 24
    assert a not in (0, 127) and a < 224 and not addr.is_link_local, f"unroutable/reserved IPv4 {raw}"
assert len(set(ips)) == len(ips), f"duplicate IPv4 in {ips}"

assert re.fullmatch(r"[1-9][0-9]{0,4}", port_s), f"invalid peer port {port_s!r}"
port = int(port_s)
assert 1 <= port <= 65535 and port not in (80, 443, 5432, 8080, 8443), f"invalid/colliding peer port {port}"

assert re.fullmatch(r"/dev/[a-zA-Z0-9][a-zA-Z0-9._/-]*", disk), f"unsafe disk device path {disk!r}"
assert ".." not in disk, f"unsafe disk device path {disk!r}"
assert re.fullmatch(r"[a-zA-Z0-9._-]+", ssh_user), f"unsafe ssh user {ssh_user!r}"
assert re.fullmatch(r"[1-9][0-9]*", wait_s), f"invalid --wait-secs {wait_s!r}"

if macs_s:
    assert len(ips) == 3, "--macs is only valid with 3 --ips"

def validate_s3_kv(kv: dict[str, str]):
    req = ("endpoint", "bucket", "region", "access_key", "secret_key")
    for k in req:
        if not kv.get(k):
            raise SystemExit(f"error: S3 config missing required field {k!r}")
    ep = kv["endpoint"].lower()
    if "://" in ep or "/" in ep or ":" in ep or len(ep) > 128 or "." not in ep:
        raise SystemExit(f"error: invalid S3 endpoint {ep!r} (pass bare hostname like fsn1.your-objectstorage.com, no https://)")
    labels = ep.split(".")
    if any(not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", lb) for lb in labels) or labels[-1].isdigit():
        raise SystemExit(f"error: invalid S3 endpoint hostname {ep!r}")
    if ep == "localhost" or ep.endswith((".localhost", ".local", ".internal", ".alakir")):
        raise SystemExit(f"error: internal S3 endpoint rejected: {ep!r}")
    if "port" in kv and kv["port"] != "443":
        raise SystemExit(f"error: production S3 config requires port=443 (got {kv['port']!r})")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", kv["bucket"]):
        raise SystemExit(f"error: invalid S3 bucket {kv['bucket']!r} (must be 3..63 chars of [a-z0-9-])")
    if not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?", kv["region"]):
        raise SystemExit(f"error: invalid S3 region {kv['region']!r}")
    ak = kv["access_key"]
    sk = kv["secret_key"]
    if not (4 <= len(ak) <= 128) or any(ord(c) < 0x21 or ord(c) > 0x7E or c in "/," for c in ak):
        raise SystemExit("error: invalid S3 access_key (4..128 printable ASCII chars, no '/' or ',')")
    if not (8 <= len(sk) <= 256) or any(ord(c) < 0x21 or ord(c) > 0x7E for c in sk):
        raise SystemExit("error: invalid S3 secret_key (8..256 printable ASCII chars)")

if s3_file:
    raw_bytes = open(s3_file, "rb").read()
    if len(raw_bytes) > 2048:
        raise SystemExit("error: --s3-config file exceeds 2048 bytes")
    text = raw_bytes.decode("utf-8")
    kv: dict[str, str] = {}
    for ln in text.splitlines():
        s = ln.strip()
        if not s:
            continue
        if "=" not in s:
            raise SystemExit("error: --s3-config contains malformed line (expected key=value)")
        k, v = (p.strip() for p in s.split("=", 1))
        if k not in ("endpoint", "port", "ip", "bucket", "region", "access_key", "secret_key"):
            raise SystemExit(f"error: unknown key {k!r} in --s3-config")
        if k in kv:
            raise SystemExit(f"error: duplicate key {k!r} in --s3-config")
        kv[k] = v
    validate_s3_kv(kv)
elif s3_env == "1":
    kv = {}
    for k, env_k in (
        ("endpoint", "ALAKIR_S3_ENDPOINT"),
        ("bucket", "ALAKIR_S3_BUCKET"),
        ("region", "ALAKIR_S3_REGION"),
        ("access_key", "ALAKIR_S3_ACCESS_KEY"),
        ("secret_key", "ALAKIR_S3_SECRET_KEY"),
    ):
        raw_v = os.environ.get(env_k, "")
        if any(ch in raw_v for ch in ("\r", "\n", "\0")):
            raise SystemExit(f"error: {env_k} must not contain CR/LF/NUL characters")
        val = raw_v.strip()
        if not val:
            raise SystemExit(f"error: --s3-env requires {env_k} to be set")
        kv[k] = val
    validate_s3_kv(kv)
PY

mkdir -p "$BASE_TARGET_DIR"
BASE_TARGET_DIR="$(cd "$BASE_TARGET_DIR" && pwd)"
if [ -z "$OUT_DIR" ]; then
    OUT_DIR="$BASE_TARGET_DIR/hetzner-cluster"
fi
mkdir -p "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"
if [ -z "$PKI_DIR" ]; then
    PKI_DIR="$OUT_DIR/pki"
fi
mkdir -p "$PKI_DIR"
PKI_DIR="$(cd "$PKI_DIR" && pwd)"

IFS=',' read -r -a IP_ARR <<< "$IPS"
NODE_COUNT="${#IP_ARR[@]}"

# ==============================================================================
# 1. Build production images (zero test-hooks)
# ==============================================================================
if [ "$VERIFY_ONLY" -eq 0 ] && [ "$SKIP_BUILD" -eq 0 ]; then
    if [ "$NODE_COUNT" -eq 3 ]; then
        mac_args=()
        if [ -n "$MACS" ]; then
            mac_args=(--macs "$MACS")
        fi
        CARGO_TARGET_DIR="$BASE_TARGET_DIR" \
            "$ROOT_DIR/scripts/build-hetzner-cluster.sh" \
                --ips "$IPS" \
                --peer-port "$PEER_PORT" \
                --size-mib "$SIZE_MIB" \
                --esp-mib "$ESP_MIB" \
                --pki-dir "$PKI_DIR" \
                --out-dir "$OUT_DIR" \
                ${mac_args[@]+"${mac_args[@]}"}
    else
        # Single-node production build into isolated target directory.
        SINGLE_TARGET_DIR="$BASE_TARGET_DIR/hetzner-single-build"
        mkdir -p "$SINGLE_TARGET_DIR"
        export RUSTC_WRAPPER=""
        HOST_TRIPLE="$(rustc -vV | awk '/^host:/ { print $2 }')"

        echo "==> Building host tools (gen-pki, wasm-aot)..."
        CARGO_TARGET_DIR="$BASE_TARGET_DIR" \
        CARGO_BUILD_BUILD_DIR="$BASE_TARGET_DIR/build-dir" \
            cargo build --manifest-path "$ROOT_DIR/tools/gen-pki/Cargo.toml" --offline --target "$HOST_TRIPLE" --release
        CARGO_TARGET_DIR="$BASE_TARGET_DIR" \
        CARGO_BUILD_BUILD_DIR="$BASE_TARGET_DIR/build-dir" \
            cargo build --manifest-path "$ROOT_DIR/tools/wasm-aot/Cargo.toml" --offline --target "$HOST_TRIPLE" --release

        echo "==> Ensuring Cluster mTLS PKI in $PKI_DIR (idempotent)..."
        "$BASE_TARGET_DIR/$HOST_TRIPLE/release/gen-pki" "$PKI_DIR"

        echo "==> Building production (no test-hooks) Wasm actors & AOT .cwasm..."
        for pair in \
            "actors/counter-actor/Cargo.toml:counter_actor.wasm:counter_actor.cwasm:" \
            "actors/counter-actor/Cargo.toml:counter_actor.wasm:counter_actor_v2.cwasm:actor-v2" \
            "actors/core-raft/Cargo.toml:core_raft.wasm:core_raft.cwasm:" \
            "actors/mini-neon/Cargo.toml:mini_neon.wasm:mini_neon.cwasm:"; do
            IFS=':' read -r mf wasm_name cwasm_name feat <<< "$pair"
            feat_args=()
            if [ -n "$feat" ]; then
                feat_args=(--features "$feat")
            fi
            CARGO_TARGET_DIR="$SINGLE_TARGET_DIR" \
            CARGO_BUILD_BUILD_DIR="$SINGLE_TARGET_DIR/build-dir" \
                cargo build --manifest-path "$ROOT_DIR/$mf" --offline \
                    --target wasm32-unknown-unknown ${feat_args[@]+"${feat_args[@]}"} --release
            "$BASE_TARGET_DIR/$HOST_TRIPLE/release/wasm-aot" \
                "$SINGLE_TARGET_DIR/wasm32-unknown-unknown/release/$wasm_name" \
                "$SINGLE_TARGET_DIR/$cwasm_name"
        done

        echo "==> Building production single-node EL0 services & alakir-kernel..."
        CARGO_TARGET_DIR="$SINGLE_TARGET_DIR" \
        CARGO_BUILD_BUILD_DIR="$SINGLE_TARGET_DIR/build-dir" \
        ALAKIR_PKI_DIR="$PKI_DIR" \
            cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --offline --target aarch64-unknown-none --release \
                -p alakir-init -p alakir-supervisor -p alakir-blkd -p alakir-client \
                -p alakir-tlsd -p alakir-wasm-worker -p alakir-ingressd
        CARGO_TARGET_DIR="$SINGLE_TARGET_DIR" \
        CARGO_BUILD_BUILD_DIR="$SINGLE_TARGET_DIR/build-dir" \
        ALAKIR_COUNTER_CWASM="$SINGLE_TARGET_DIR/counter_actor.cwasm" \
        ALAKIR_COUNTER_V2_CWASM="$SINGLE_TARGET_DIR/counter_actor_v2.cwasm" \
        ALAKIR_CORE_RAFT_CWASM="$SINGLE_TARGET_DIR/core_raft.cwasm" \
        ALAKIR_MINI_NEON_CWASM="$SINGLE_TARGET_DIR/mini_neon.cwasm" \
            cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --offline --target aarch64-unknown-none --release \
                -p alakir-wasm-sys
        CARGO_TARGET_DIR="$SINGLE_TARGET_DIR" \
        CARGO_BUILD_BUILD_DIR="$SINGLE_TARGET_DIR/build-dir" \
        ALAKIR_PEER_ADDRS="" \
            cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --offline --target aarch64-unknown-none --release \
                -p alakir-netd

        SBIN_DIR="$SINGLE_TARGET_DIR/aarch64-unknown-none/release"
        CARGO_TARGET_DIR="$SINGLE_TARGET_DIR" \
        CARGO_BUILD_BUILD_DIR="$SINGLE_TARGET_DIR/build-dir" \
        ALAKIR_INIT_ELF="$SBIN_DIR/alakir-init" \
        ALAKIR_SUPERVISOR_ELF="$SBIN_DIR/alakir-supervisor" \
        ALAKIR_BLKD_ELF="$SBIN_DIR/alakir-blkd" \
        ALAKIR_CLIENT_ELF="$SBIN_DIR/alakir-client" \
        ALAKIR_NETD_ELF="$SBIN_DIR/alakir-netd" \
        ALAKIR_WASM_SYS_ELF="$SBIN_DIR/alakir-wasm-sys" \
        ALAKIR_TLSD_ELF="$SBIN_DIR/alakir-tlsd" \
        ALAKIR_WASM_WORKER_ELF="$SBIN_DIR/alakir-wasm-worker" \
        ALAKIR_INGRESSD_ELF="$SBIN_DIR/alakir-ingressd" \
        ALAKIR_NODE_ID="1" \
        ALAKIR_CLUSTER_SIZE="1" \
        ALAKIR_CLUSTER_MACS="" \
            cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --offline --target aarch64-unknown-none --release \
                -p alakir-kernel

        cp "$SBIN_DIR/alakir-kernel" "$OUT_DIR/alakir-kernel-node1.elf"
        CARGO_TARGET_DIR="$BASE_TARGET_DIR" \
            "$ROOT_DIR/scripts/build-vps-image.sh" \
                --kernel "$OUT_DIR/alakir-kernel-node1.elf" \
                --out "$OUT_DIR/alakir-node1.img" \
                --size-mib "$SIZE_MIB" \
                --esp-mib "$ESP_MIB"
    fi
fi

if [ "$BUILD_ONLY" -eq 1 ]; then
    echo "==> --build-only complete (images in $OUT_DIR, PKI in $PKI_DIR)."
    exit 0
fi

# ==============================================================================
# 2. Optional Zero-Click Hetzner Auto-Rescue + SSH Flash (parallel or sequential)
# ==============================================================================
if [ "$VERIFY_ONLY" -eq 0 ]; then
    ssh_opts=(
        -o StrictHostKeyChecking=no
        -o UserKnownHostsFile=/dev/null
        -o ConnectTimeout=15
        -o ServerAliveInterval=10
    )
    if [ "$AUTO_RESCUE" -eq 1 ] || [ "$PARALLEL_FLASH" -eq 1 ]; then
        ssh_opts+=(-o BatchMode=yes)
    fi
    if [ -n "$SSH_KEY" ]; then
        if [ ! -f "$SSH_KEY" ]; then
            echo "error: SSH key not found: $SSH_KEY" >&2
            exit 1
        fi
        ssh_opts+=(-i "$SSH_KEY")
    fi

    # Verify all images exist BEFORE putting any live server into Rescue System!
    for idx in $(seq 1 "$NODE_COUNT"); do
        if [ -n "$MACS" ]; then
            img="$OUT_DIR/alakir-cluster.img"
        else
            img="$OUT_DIR/alakir-node${idx}.img"
        fi
        if [ ! -f "$img" ]; then
            echo "error: missing image $img (run without --skip-build first)" >&2
            exit 1
        fi
    done

    if [ "$AUTO_RESCUE" -eq 1 ]; then
        echo ""
        echo "==> Enabling Hetzner Rescue System & resetting ${NODE_COUNT} server(s) via Hetzner Cloud API..."
        python3 - "$IPS" "$HCLOUD_NODE_IDS" "$HCLOUD_SSH_KEY_ID" "$SSH_USER" "$SSH_KEY" <<'PY'
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

ips = sys.argv[1].split(",")
hint_ids = [x for x in sys.argv[2].split(",") if x]
key_id_arg = sys.argv[3]
ssh_user = sys.argv[4]
ssh_key = sys.argv[5]
token = os.environ.get("HCLOUD_TOKEN", "").strip()
if not token:
    raise SystemExit("error: HCLOUD_TOKEN is empty")

API = "https://api.hetzner.cloud/v1"

def hcloud_req(method: str, path: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        f"{API}{path}",
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20.0) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        detail = e.read().decode("utf-8", errors="replace")
        raise SystemExit(f"error: Hetzner API {method} {path} failed ({e.code}): {detail}")

def wait_action(action_id: int, label: str):
    deadline = time.time() + 120.0
    while time.time() < deadline:
        st = hcloud_req("GET", f"/actions/{action_id}")["action"]
        if st["status"] == "success":
            return
        if st["status"] == "error":
            raise SystemExit(f"error: Hetzner action {label} ({action_id}) failed: {st.get('error')}")
        time.sleep(1.0)
    raise SystemExit(f"error: timed out waiting for Hetzner action {label} ({action_id})")

# 1. Resolve SSH key ID (explicit/--tofu-dir, or single key in project).
if key_id_arg:
    ssh_key_id = int(key_id_arg)
else:
    keys = hcloud_req("GET", "/ssh_keys?per_page=50").get("ssh_keys", [])
    if len(keys) == 1:
        ssh_key_id = int(keys[0]["id"])
        print(f"    Using sole Hetzner SSH key '{keys[0]['name']}' (id={ssh_key_id})", flush=True)
    else:
        names = ", ".join(f"{k['id']}:{k['name']}" for k in keys)
        raise SystemExit(
            f"error: --auto-rescue needs --hcloud-ssh-key-id (or --tofu-dir); found {len(keys)} SSH keys in project ({names})"
        )

# 2. Map every target IPv4 to its Hetzner server ID + power status (paginated, strict 1:1 match).
by_ip: dict[str, tuple[int, str, str]] = {}
page = 1
while True:
    res = hcloud_req("GET", f"/servers?per_page=50&page={page}")
    for srv in res.get("servers", []):
        ip = (srv.get("public_net") or {}).get("ipv4", {}).get("ip")
        if ip:
            by_ip[ip] = (int(srv["id"]), srv["name"], srv.get("status", "running"))
    nxt = (res.get("meta") or {}).get("pagination", {}).get("next_page")
    if not nxt:
        break
    page = int(nxt)

targets: list[tuple[int, str, str, str]] = []
for idx, ip in enumerate(ips):
    if ip not in by_ip:
        raise SystemExit(f"error: target IP {ip} not found among Hetzner Cloud servers")
    sid, name, status = by_ip[ip]
    if idx < len(hint_ids) and str(sid) != hint_ids[idx]:
        raise SystemExit(f"error: tofu node_id {hint_ids[idx]} does not match live server id {sid} for IP {ip}")
    targets.append((sid, name, ip, status))

# 3. Enable Rescue System (linux64 + SSH key) on all target servers, then poweron (if off) or reset (if running).
rescue_actions = []
for sid, name, ip, _ in targets:
    print(f"    Enabling Rescue System on {name} (id={sid}, ip={ip})...", flush=True)
    r = hcloud_req("POST", f"/servers/{sid}/actions/enable_rescue", {"type": "linux64", "ssh_keys": [ssh_key_id]})
    rescue_actions.append((int(r["action"]["id"]), f"enable_rescue:{name}"))
for aid, lbl in rescue_actions:
    wait_action(aid, lbl)

boot_actions = []
for sid, name, ip, status in targets:
    act = "poweron" if status == "off" else "reset"
    print(f"    Booting {name} ({ip}) into Rescue System ({act})...", flush=True)
    r = hcloud_req("POST", f"/servers/{sid}/actions/{act}")
    boot_actions.append((int(r["action"]["id"]), f"{act}:{name}"))
for aid, lbl in boot_actions:
    wait_action(aid, lbl)

# 4. Wait until ALL servers answer Rescue SSH with BatchMode=yes and report Rescue System!
print("    Waiting for Rescue System SSH on all nodes...", flush=True)
ssh_base = [
    "ssh",
    "-o", "StrictHostKeyChecking=no",
    "-o", "UserKnownHostsFile=/dev/null",
    "-o", "BatchMode=yes",
    "-o", "ConnectTimeout=5",
]
if ssh_key:
    ssh_base += ["-i", ssh_key]

ready: set[str] = set()
deadline = time.time() + 180.0
time.sleep(8.0)
while len(ready) < len(targets) and time.time() < deadline:
    for _, name, ip, _ in targets:
        if ip in ready:
            continue
        try:
            cp = subprocess.run(
                ssh_base + [
                    f"{ssh_user}@{ip}",
                    '{ [ "$(hostname)" = "rescue" ] || [ -f /etc/hetzner-build ] || grep -qi rescue /proc/cmdline; } && echo RESCUE_READY',
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=10,
            )
            if cp.returncode == 0 and "RESCUE_READY" in cp.stdout:
                ready.add(ip)
                print(f"    Rescue SSH ready: {name} ({ip}) [{len(ready)}/{len(targets)}]", flush=True)
        except subprocess.TimeoutExpired:
            pass
    if len(ready) < len(targets):
        time.sleep(3.0)

if len(ready) < len(targets):
    missing = [f"{n}({ip})" for _, n, ip, _ in targets if ip not in ready]
    raise SystemExit(f"error: timed out waiting for Rescue SSH on: {', '.join(missing)}")
PY
    fi

    if [ "$FORCE" -eq 1 ]; then
        rescue_guard="true"
    else
        rescue_guard='[ "$(hostname)" = "rescue" ] || [ -f /etc/hetzner-build ] || grep -qi rescue /proc/cmdline || { echo "REFUSING TO WIPE: remote host $(hostname) does not appear to be in Rescue System (pass --force to override)" >&2; exit 42; }'
    fi
    remote_cmd="set -euo pipefail; ${rescue_guard}; test -b ${DISK} || { echo 'error: block device ${DISK} not found' >&2; exit 43; }; gunzip | dd of=${DISK} bs=4M conv=fsync status=progress && sync && sgdisk -e ${DISK} && sync && echo 'FLASH_OK_REBOOTING' && { nohup sh -c 'sleep 1 && reboot' >/dev/null 2>&1 </dev/null & }"

    echo ""
    if [ "$PARALLEL_FLASH" -eq 1 ] && [ "$NODE_COUNT" -gt 1 ]; then
        echo "==> Flashing ${NODE_COUNT} server(s) IN PARALLEL (disk=$DISK, ssh=${SSH_USER}@<ip>, passwordless key auth)..."
        flash_tmp="$(mktemp -d)"
        pids=()
        for idx in $(seq 1 "$NODE_COUNT"); do
            ip="${IP_ARR[$((idx - 1))]}"
            if [ -n "$MACS" ]; then
                img="$OUT_DIR/alakir-cluster.img"
            else
                img="$OUT_DIR/alakir-node${idx}.img"
            fi
            (
                gzip -1 -c "$img" | ssh "${ssh_opts[@]}" "${SSH_USER}@${ip}" "$remote_cmd"
            ) >"$flash_tmp/node${idx}.log" 2>&1 &
            pids+=($!)
        done
        flash_fail=0
        for idx in $(seq 1 "$NODE_COUNT"); do
            ip="${IP_ARR[$((idx - 1))]}"
            pid="${pids[$((idx - 1))]}"
            if wait "$pid"; then
                echo "    [${idx}/${NODE_COUNT}] Node ${idx} (${ip}) flashed & rebooting into native AlakirOS!"
            else
                echo "    FAIL [${idx}/${NODE_COUNT}] Node ${idx} (${ip}) flash failed:" >&2
                cat "$flash_tmp/node${idx}.log" >&2
                flash_fail=1
            fi
        done
        rm -rf "$flash_tmp"
        if [ "$flash_fail" -ne 0 ]; then
            exit 1
        fi
    else
        echo "==> Deploying AlakirOS to ${NODE_COUNT} server(s) (disk=$DISK, ssh=${SSH_USER}@<ip>, ephemeral rescue host keys)..."
        for idx in $(seq 1 "$NODE_COUNT"); do
            ip="${IP_ARR[$((idx - 1))]}"
            if [ -n "$MACS" ]; then
                img="$OUT_DIR/alakir-cluster.img"
            else
                img="$OUT_DIR/alakir-node${idx}.img"
            fi
            echo ""
            echo "==> [${idx}/${NODE_COUNT}] Flashing node ${idx} (${ip}) <- $(basename "$img")..."
            gzip -1 -c "$img" | ssh "${ssh_opts[@]}" "${SSH_USER}@${ip}" "$remote_cmd"
            echo "    Node ${idx} (${ip}) flashed & rebooting into native AlakirOS!"
        done
    fi
fi

if [ "$NO_VERIFY" -eq 1 ]; then
    echo "==> Deployment complete (--no-verify set)."
    exit 0
fi

# ==============================================================================
# 3. Live Post-Reboot Verification (HTTP :8080 Raft Quorum + Ring-3 TLS 1.3 mTLS :8443)
# ==============================================================================
echo ""
echo "==> Verifying live AlakirOS cluster across ${IPS} (timeout=${WAIT_SECS}s, PKI=${PKI_DIR})..."
python3 - "$IPS" "$PKI_DIR" "$WAIT_SECS" "$S3_CONFIG_FILE" "$S3_FROM_ENV" <<'PY'
import os
import socket
import ssl
import sys
import time
import urllib.request

ips = sys.argv[1].split(",")
pki_dir = sys.argv[2]
wait_secs = int(sys.argv[3])
s3_config_file = sys.argv[4]
s3_from_env = sys.argv[5] == "1"
n_nodes = len(ips)

ca_pem = f"{pki_dir}/ca.pem"
admin_pem = f"{pki_dir}/admin.pem"
admin_key = f"{pki_dir}/admin.key.pem"

s3_payload: bytes | None = None
if s3_config_file:
    with open(s3_config_file, "rb") as f:
        s3_payload = f.read()
elif s3_from_env:
    req_vars = [
        ("endpoint", "ALAKIR_S3_ENDPOINT"),
        ("bucket", "ALAKIR_S3_BUCKET"),
        ("region", "ALAKIR_S3_REGION"),
        ("access_key", "ALAKIR_S3_ACCESS_KEY"),
        ("secret_key", "ALAKIR_S3_SECRET_KEY"),
    ]
    lines = []
    for k, env_k in req_vars:
        val = os.environ.get(env_k, "").strip()
        if not val:
            print(f"error: --s3-env requires {env_k} to be set", file=sys.stderr)
            sys.exit(2)
        lines.append(f"{k}={val}")
    s3_payload = ("\n".join(lines) + "\n").encode("utf-8")

def parse_kv(line: str) -> dict:
    out = {}
    for tok in line.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out

def poll_raft(ip: str):
    try:
        with urllib.request.urlopen(f"http://{ip}:8080/raft/status", timeout=2.5) as r:
            if r.status == 200:
                return parse_kv(r.read().decode("utf-8", errors="replace"))
    except Exception:
        return None
    return None

def mtls_admin_req(ip: str, node_num: int, method: str, path: str, body: bytes = b""):
    ctx = ssl.create_default_context(cafile=ca_pem)
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    ctx.load_cert_chain(certfile=admin_pem, keyfile=admin_key)
    sni = f"node-{node_num}.alakir.internal"
    req = (
        f"{method} {path} HTTP/1.1\r\n"
        f"Host: {sni}\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii") + body
    with socket.create_connection((ip, 8443), timeout=5.0) as raw:
        with ctx.wrap_socket(raw, server_hostname=sni) as tls:
            cipher = tls.cipher()
            tls.sendall(req)
            data = b""
            while True:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                data += chunk
    head, _, resp_body = data.partition(b"\r\n\r\n")
    status_line = head.splitlines()[0].decode("utf-8", errors="replace") if head else ""
    return status_line, resp_body.decode("utf-8", errors="replace").strip(), cipher

deadline = time.time() + wait_secs
last_report = 0.0
statuses = {}

while time.time() < deadline:
    statuses = {}
    for idx, ip in enumerate(ips, start=1):
        st = poll_raft(ip)
        if st:
            statuses[idx] = st

    now = time.time()
    if now - last_report >= 5.0:
        summary = ", ".join(
            f"n{i}({ips[i-1]}):{statuses[i].get('role','?')}@t{statuses[i].get('term','?')}/L{statuses[i].get('leader','?')}"
            if i in statuses else f"n{i}({ips[i-1]}):booting"
            for i in range(1, n_nodes + 1)
        )
        print(f"    [{int(deadline - now):3d}s left] {summary}", flush=True)
        last_report = now

    if len(statuses) == n_nodes:
        leaders = [i for i, st in statuses.items() if st.get("role") == "Leader"]
        terms = {st.get("term") for st in statuses.values()}
        leader_ids = {st.get("leader") for st in statuses.values()}
        node_ids_ok = all(statuses[i].get("node") == str(i) for i in range(1, n_nodes + 1))
        if (
            node_ids_ok
            and len(leaders) == 1
            and len(terms) == 1
            and len(leader_ids) == 1
            and str(leaders[0]) in leader_ids
            and all(int(st.get("commit", "0")) >= 1 for st in statuses.values())
        ):
            break
    time.sleep(1.5)
else:
    print("FAIL: timed out waiting for AlakirOS Raft quorum!", file=sys.stderr)
    for i in range(1, n_nodes + 1):
        print(f"  node {i} ({ips[i-1]}): {statuses.get(i, 'UNREACHABLE')}", file=sys.stderr)
    sys.exit(1)

print("\n==> LIVE ALAKIROS CLUSTER QUORUM VERIFIED!", flush=True)
for i in range(1, n_nodes + 1):
    ip = ips[i - 1]
    st = statuses[i]
    mtls_status, mtls_body, cipher = mtls_admin_req(ip, i, "GET", "/admin/pg/storage")
    assert "200 OK" in mtls_status and "wal_slots=" in mtls_body, (
        f"node {i} ({ip}) mTLS :8443 check failed: {mtls_status!r} {mtls_body!r}"
    )
    s3_note = ""
    if s3_payload is not None:
        last_err = None
        gbody = ""
        for attempt in range(1, 4):
            try:
                pst, pbody, _ = mtls_admin_req(ip, i, "POST", "/admin/egress/s3", s3_payload)
                assert "200 OK" in pst and "s3 configured" in pbody, (
                    f"node {i} ({ip}) POST /admin/egress/s3 failed: {pst!r} {pbody!r}"
                )
                gst, gbody, _ = mtls_admin_req(ip, i, "GET", "/admin/egress/s3")
                assert "200 OK" in gst and "endpoint=" in gbody, (
                    f"node {i} ({ip}) GET /admin/egress/s3 failed: {gst!r} {gbody!r}"
                )
                last_err = None
                break
            except Exception as exc:
                last_err = exc
                if attempt < 3:
                    time.sleep(1.0)
        if last_err is not None:
            raise last_err
        s3_note = f" | S3: {gbody}"
    print(
        f"  node-{i} ({ip}): role={st['role']:8s} term={st['term']} leader={st['leader']} "
        f"commit={st['commit']} applied={st['applied']} | mTLS :8443 {cipher[1]} ({cipher[0]}) -> {mtls_body}{s3_note}",
        flush=True,
    )
PY
