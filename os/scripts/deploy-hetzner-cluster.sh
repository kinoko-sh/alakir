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

usage() {
    cat <<'EOF'
Usage: deploy-hetzner-cluster.sh --ips IP1[,IP2,IP3] [options]

Options:
  --ips IP1[,IP2,IP3]   1 IP (single-node) or 3 comma-separated IPs (3-node mTLS Raft cluster)
  --macs M1,M2,M3       Optional unified single-image mode (auto-match node_id by hardware MAC)
  --peer-port PORT      Raft mTLS peer mesh TCP port (default: 9000)
  --size-mib N          GPT disk image size in MiB (default: 256)
  --esp-mib N           FAT32 ESP partition size in MiB (default: 48)
  --out-dir DIR         Output directory for built images & PKI (default: os/target/hetzner-cluster)
  --pki-dir DIR         Cluster PKI directory (default: <out-dir>/pki)
  --disk DEV            Target block device on remote rescue host (default: /dev/sda)
  --ssh-user USER       Remote SSH user (default: root)
  --ssh-key PATH        Optional SSH private key (-i PATH)
  --skip-build          Skip Cargo build & image packaging; flash existing images in --out-dir
  --build-only          Only build images; do not SSH/flash or verify
  --verify-only         Skip build & flash; only verify live quorum + mTLS :8443 on --ips
  --no-verify           Skip post-reboot live quorum & mTLS verification
  --wait-secs N         Seconds to wait for nodes & Raft quorum after reboot (default: 150)
  --force               Allow flashing even if remote host does not report Hetzner Rescue System
  -h, --help            Show this help message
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
        --force) FORCE=1; shift 1 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "error: unknown arg: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [ -z "$IPS" ]; then
    echo "error: --ips IP1[,IP2,IP3] is required" >&2
    usage >&2
    exit 2
fi

if [ "$BUILD_ONLY" -eq 1 ] && [ "$VERIFY_ONLY" -eq 1 ]; then
    echo "error: --build-only and --verify-only are mutually exclusive" >&2
    exit 2
fi

# Strict input validation (IPv4s, peer port, disk path, ssh user, wait secs).
python3 - "$IPS" "$PEER_PORT" "$DISK" "$SSH_USER" "$WAIT_SECS" "$MACS" <<'PY'
import ipaddress, re, sys

ips_s, port_s, disk, ssh_user, wait_s, macs_s = sys.argv[1:7]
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
# 2. Flash each server via SSH (single connection per node, rescue safety check)
# ==============================================================================
if [ "$VERIFY_ONLY" -eq 0 ]; then
    ssh_opts=(
        -o StrictHostKeyChecking=no
        -o UserKnownHostsFile=/dev/null
        -o ConnectTimeout=15
        -o ServerAliveInterval=10
    )
    if [ -n "$SSH_KEY" ]; then
        if [ ! -f "$SSH_KEY" ]; then
            echo "error: SSH key not found: $SSH_KEY" >&2
            exit 1
        fi
        ssh_opts+=(-i "$SSH_KEY")
    fi

    echo ""
    echo "==> Deploying AlakirOS to ${NODE_COUNT} server(s) (disk=$DISK, ssh=${SSH_USER}@<ip>, ephemeral rescue host keys)..."
    for idx in $(seq 1 "$NODE_COUNT"); do
        ip="${IP_ARR[$((idx - 1))]}"
        if [ -n "$MACS" ]; then
            img="$OUT_DIR/alakir-cluster.img"
        else
            img="$OUT_DIR/alakir-node${idx}.img"
        fi
        if [ ! -f "$img" ]; then
            echo "error: missing image $img (run without --skip-build first)" >&2
            exit 1
        fi

        if [ "$FORCE" -eq 1 ]; then
            rescue_guard="true"
        else
            rescue_guard='[ "$(hostname)" = "rescue" ] || [ -f /etc/hetzner-build ] || grep -qi rescue /proc/cmdline || { echo "REFUSING TO WIPE: remote host $(hostname) does not appear to be in Rescue System (pass --force to override)" >&2; exit 42; }'
        fi

        remote_cmd="set -euo pipefail; ${rescue_guard}; test -b ${DISK} || { echo 'error: block device ${DISK} not found' >&2; exit 43; }; gunzip | dd of=${DISK} bs=4M conv=fsync status=progress && sync && sgdisk -e ${DISK} && sync && echo 'FLASH_OK_REBOOTING' && { nohup sh -c 'sleep 1 && reboot' >/dev/null 2>&1 </dev/null & }"

        echo ""
        echo "==> [${idx}/${NODE_COUNT}] Flashing node ${idx} (${ip}) <- $(basename "$img")..."
        gzip -1 -c "$img" | ssh "${ssh_opts[@]}" "${SSH_USER}@${ip}" "$remote_cmd"
        echo "    Node ${idx} (${ip}) flashed & rebooting into native AlakirOS!"
    done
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
python3 - "$IPS" "$PKI_DIR" "$WAIT_SECS" <<'PY'
import socket
import ssl
import sys
import time
import urllib.request

ips = sys.argv[1].split(",")
pki_dir = sys.argv[2]
wait_secs = int(sys.argv[3])
n_nodes = len(ips)

ca_pem = f"{pki_dir}/ca.pem"
admin_pem = f"{pki_dir}/admin.pem"
admin_key = f"{pki_dir}/admin.key.pem"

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

def check_mtls_storage(ip: str, node_num: int):
    ctx = ssl.create_default_context(cafile=ca_pem)
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    ctx.load_cert_chain(certfile=admin_pem, keyfile=admin_key)
    sni = f"node-{node_num}.alakir.internal"
    with socket.create_connection((ip, 8443), timeout=5.0) as raw:
        with ctx.wrap_socket(raw, server_hostname=sni) as tls:
            cipher = tls.cipher()
            tls.sendall(f"GET /admin/pg/storage HTTP/1.1\r\nHost: {sni}\r\nConnection: close\r\n\r\n".encode())
            data = b""
            while True:
                chunk = tls.recv(4096)
                if not chunk:
                    break
                data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    status_line = head.splitlines()[0].decode("utf-8", errors="replace") if head else ""
    return status_line, body.decode("utf-8", errors="replace").strip(), cipher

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
    mtls_status, mtls_body, cipher = check_mtls_storage(ip, i)
    assert "200 OK" in mtls_status and "wal_slots=" in mtls_body, (
        f"node {i} ({ip}) mTLS :8443 check failed: {mtls_status!r} {mtls_body!r}"
    )
    print(
        f"  node-{i} ({ip}): role={st['role']:8s} term={st['term']} leader={st['leader']} "
        f"commit={st['commit']} applied={st['applied']} | mTLS :8443 {cipher[1]} ({cipher[0]}) -> {mtls_body}",
        flush=True,
    )
PY
