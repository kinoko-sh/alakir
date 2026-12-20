#!/usr/bin/env bash
set -euo pipefail

# Build production (NO test-hooks) ARM64 UEFI GPT VPS images for a 3-node AlakirOS cloud cluster
# (e.g. 3 Hetzner Cloud CAX21 servers communicating over Ring-3 TLS 1.3 mTLS on `:9000`).
#
# Usage:
#   ./os/scripts/build-hetzner-cluster.sh \
#       --ips 78.18.47.141,78.18.35.106,78.18.39.44 \
#       [--peer-port 9000] [--size-mib 256] [--esp-mib 48] \
#       [--pki-dir /abs/or/rel/pki] [--out-dir os/target/hetzner-cluster]
#
# Optional unified single-image mode (auto-selects node_id 1..=3 from hardware NIC MAC):
#   ./os/scripts/build-hetzner-cluster.sh \
#       --ips IP1,IP2,IP3 --macs MAC1,MAC2,MAC3

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BASE_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}"
OUT_DIR=""
PKI_DIR=""
IPS=""
MACS=""
PEER_PORT=9000
SIZE_MIB=256
ESP_MIB=48

need_arg() {
    if [ "$2" -lt 2 ]; then
        echo "missing value for $1" >&2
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
        --pki-dir) need_arg "$1" $#; PKI_DIR="$2"; shift 2 ;;
        --out-dir) need_arg "$1" $#; OUT_DIR="$2"; shift 2 ;;
        *) echo "unknown arg: $1" >&2; exit 2 ;;
    esac
done

if [ -z "$IPS" ]; then
    echo "error: --ips IP1,IP2,IP3 is required" >&2
    exit 2
fi

# Canonicalize all directories to absolute paths so Cargo `build.rs` scripts (`ALAKIR_PKI_DIR`,
# `CARGO_TARGET_DIR`) work regardless of caller CWD, and default `PKI_DIR` inside `OUT_DIR`
# so production clusters never accidentally reuse dev/QEMU test PKI (`os/target/pki`).
mkdir -p "$BASE_TARGET_DIR"
BASE_TARGET_DIR="$(cd "$BASE_TARGET_DIR" && pwd)"
CLUSTER_TARGET_DIR="$BASE_TARGET_DIR/hetzner-cluster-build"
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

# Strict pre-build validation of raw IPv4 list (no trailing commas), canonical peer port, and optional MACs.
python3 - "$IPS" "$PEER_PORT" "$MACS" <<'PY'
import ipaddress, re, sys

ips_s, port_s, macs_s = sys.argv[1:4]
ips = ips_s.split(",")
assert len(ips) == 3, f"--ips must provide exactly 3 comma-separated IPv4 addresses (got {ips_s!r})"
assert re.fullmatch(r"[1-9][0-9]{0,4}", port_s), f"invalid non-canonical peer port {port_s!r}"
port = int(port_s)
assert 1 <= port <= 65535 and port not in (80, 443, 5432, 8080, 8443), f"invalid/colliding peer port {port}"

parsed = []
for raw in ips:
    assert re.fullmatch(r"(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}", raw), f"non-canonical IPv4 {raw!r}"
    addr = ipaddress.IPv4Address(raw)
    a = int(addr) >> 24
    assert a not in (0, 127) and a < 224 and not addr.is_link_local, f"invalid peer IPv4 {raw}"
    parsed.append(raw)
assert len(set(parsed)) == 3, f"duplicate peer IPv4 in {ips}"

if macs_s:
    macs = macs_s.split(",")
    assert len(macs) == 3, f"--macs must provide exactly 3 comma-separated MACs (got {macs_s!r})"
    norm = []
    for m in macs:
        assert re.fullmatch(r"[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}", m), f"invalid MAC {m!r}"
        b0 = int(m[:2], 16)
        assert (b0 & 1) == 0 and m.lower() != "00:00:00:00:00:00", f"invalid unicast MAC {m!r}"
        norm.append(m.lower())
    assert len(set(norm)) == 3, f"duplicate MAC in {macs}"
PY

IFS=',' read -r IP1 IP2 IP3 <<< "$IPS"
PEER_ADDRS="1=${IP1}:${PEER_PORT},2=${IP2}:${PEER_PORT},3=${IP3}:${PEER_PORT}"
CLUSTER_MACS=""
if [ -n "$MACS" ]; then
    IFS=',' read -r M1 M2 M3 <<< "$MACS"
    CLUSTER_MACS="1=${M1},2=${M2},3=${M3}"
fi

mkdir -p "$CLUSTER_TARGET_DIR"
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
    CARGO_TARGET_DIR="$CLUSTER_TARGET_DIR" \
    CARGO_BUILD_BUILD_DIR="$CLUSTER_TARGET_DIR/build-dir" \
        cargo build --manifest-path "$ROOT_DIR/$mf" --offline \
            --target wasm32-unknown-unknown ${feat_args[@]+"${feat_args[@]}"} --release
    "$BASE_TARGET_DIR/$HOST_TRIPLE/release/wasm-aot" \
        "$CLUSTER_TARGET_DIR/wasm32-unknown-unknown/release/$wasm_name" \
        "$CLUSTER_TARGET_DIR/$cwasm_name"
done

echo "==> Building production (no test-hooks) EL0 services (ALAKIR_PEER_ADDRS=$PEER_ADDRS)..."
CARGO_TARGET_DIR="$CLUSTER_TARGET_DIR" \
CARGO_BUILD_BUILD_DIR="$CLUSTER_TARGET_DIR/build-dir" \
ALAKIR_PKI_DIR="$PKI_DIR" \
    cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --offline --target aarch64-unknown-none --release \
        -p alakir-init -p alakir-supervisor -p alakir-blkd -p alakir-client \
        -p alakir-tlsd -p alakir-wasm-worker -p alakir-ingressd

CARGO_TARGET_DIR="$CLUSTER_TARGET_DIR" \
CARGO_BUILD_BUILD_DIR="$CLUSTER_TARGET_DIR/build-dir" \
ALAKIR_COUNTER_CWASM="$CLUSTER_TARGET_DIR/counter_actor.cwasm" \
ALAKIR_COUNTER_V2_CWASM="$CLUSTER_TARGET_DIR/counter_actor_v2.cwasm" \
ALAKIR_CORE_RAFT_CWASM="$CLUSTER_TARGET_DIR/core_raft.cwasm" \
ALAKIR_MINI_NEON_CWASM="$CLUSTER_TARGET_DIR/mini_neon.cwasm" \
    cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --offline --target aarch64-unknown-none --release \
        -p alakir-wasm-sys

CARGO_TARGET_DIR="$CLUSTER_TARGET_DIR" \
CARGO_BUILD_BUILD_DIR="$CLUSTER_TARGET_DIR/build-dir" \
ALAKIR_PEER_ADDRS="$PEER_ADDRS" \
    cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --offline --target aarch64-unknown-none --release \
        -p alakir-netd

BIN_DIR="$CLUSTER_TARGET_DIR/aarch64-unknown-none/release"

build_kernel_and_img() {
    local label="$1"
    local node_id="$2"
    local cluster_size="$3"
    local cluster_macs="$4"
    local out_img="$5"
    local skip_uefi="$6"

    echo "==> Building production alakir-kernel ($label)..."
    CARGO_TARGET_DIR="$CLUSTER_TARGET_DIR" \
    CARGO_BUILD_BUILD_DIR="$CLUSTER_TARGET_DIR/build-dir" \
    ALAKIR_INIT_ELF="$BIN_DIR/alakir-init" \
    ALAKIR_SUPERVISOR_ELF="$BIN_DIR/alakir-supervisor" \
    ALAKIR_BLKD_ELF="$BIN_DIR/alakir-blkd" \
    ALAKIR_CLIENT_ELF="$BIN_DIR/alakir-client" \
    ALAKIR_NETD_ELF="$BIN_DIR/alakir-netd" \
    ALAKIR_WASM_SYS_ELF="$BIN_DIR/alakir-wasm-sys" \
    ALAKIR_TLSD_ELF="$BIN_DIR/alakir-tlsd" \
    ALAKIR_WASM_WORKER_ELF="$BIN_DIR/alakir-wasm-worker" \
    ALAKIR_INGRESSD_ELF="$BIN_DIR/alakir-ingressd" \
    ALAKIR_NODE_ID="$node_id" \
    ALAKIR_CLUSTER_SIZE="$cluster_size" \
    ALAKIR_CLUSTER_MACS="$cluster_macs" \
        cargo build --manifest-path "$ROOT_DIR/Cargo.toml" --offline --target aarch64-unknown-none --release \
            -p alakir-kernel

    local kcopy="$OUT_DIR/alakir-kernel-${label}.elf"
    cp "$BIN_DIR/alakir-kernel" "$kcopy"

    local uefi_flag=()
    if [ "$skip_uefi" -eq 1 ]; then
        uefi_flag=(--skip-uefi-build)
    fi
    CARGO_TARGET_DIR="$BASE_TARGET_DIR" \
        "$ROOT_DIR/scripts/build-vps-image.sh" \
            --kernel "$kcopy" \
            --out "$out_img" \
            --size-mib "$SIZE_MIB" \
            --esp-mib "$ESP_MIB" \
            ${uefi_flag[@]+"${uefi_flag[@]}"}
}

if [ -n "$CLUSTER_MACS" ]; then
    build_kernel_and_img "cluster" "" "" "$CLUSTER_MACS" "$OUT_DIR/alakir-cluster.img" 0
    echo ""
    echo "==> Built unified MAC-matched 3-node cluster image: $OUT_DIR/alakir-cluster.img"
    echo "    PKI:   $PKI_DIR"
    echo "    Peers: $PEER_ADDRS"
    echo "    MACs:  $CLUSTER_MACS"
else
    build_kernel_and_img "node1" "1" "3" "" "$OUT_DIR/alakir-node1.img" 0
    build_kernel_and_img "node2" "2" "3" "" "$OUT_DIR/alakir-node2.img" 1
    build_kernel_and_img "node3" "3" "3" "" "$OUT_DIR/alakir-node3.img" 1
    echo ""
    echo "==> Built 3 production Hetzner CAX21 cluster images (peers: $PEER_ADDRS):"
    echo "    PKI:          $PKI_DIR"
    echo "    Node 1 ($IP1): $OUT_DIR/alakir-node1.img"
    echo "    Node 2 ($IP2): $OUT_DIR/alakir-node2.img"
    echo "    Node 3 ($IP3): $OUT_DIR/alakir-node3.img"
    echo ""
    echo "Flash each node from Hetzner Rescue System (single-line commands):"
    echo "  gzip -c $OUT_DIR/alakir-node1.img | ssh root@$IP1 'gunzip | dd of=/dev/sda bs=4M status=progress && sync && sgdisk -e /dev/sda && reboot'"
    echo "  gzip -c $OUT_DIR/alakir-node2.img | ssh root@$IP2 'gunzip | dd of=/dev/sda bs=4M status=progress && sync && sgdisk -e /dev/sda && reboot'"
    echo "  gzip -c $OUT_DIR/alakir-node3.img | ssh root@$IP3 'gunzip | dd of=/dev/sda bs=4M status=progress && sync && sgdisk -e /dev/sda && reboot'"
fi
