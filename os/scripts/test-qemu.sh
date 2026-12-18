#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}"
PROFILE="${PROFILE:-release}"
CARGO_FLAG=""
if [ "$PROFILE" = "release" ]; then
    CARGO_FLAG="--release"
fi

echo "==> Building EL0 binaries (init, supervisor, blkd, client)..."
cargo build -p alakir-init -p alakir-supervisor -p alakir-blkd -p alakir-client $CARGO_FLAG

BIN_DIR="$CARGO_TARGET_DIR/aarch64-unknown-none/$PROFILE"
echo "==> Building EL1 microkernel (alakir-kernel)..."
ALAKIR_INIT_ELF="$BIN_DIR/alakir-init" \
ALAKIR_SUPERVISOR_ELF="$BIN_DIR/alakir-supervisor" \
ALAKIR_BLKD_ELF="$BIN_DIR/alakir-blkd" \
ALAKIR_CLIENT_ELF="$BIN_DIR/alakir-client" \
    cargo build -p alakir-kernel $CARGO_FLAG

KERNEL_ELF="$BIN_DIR/alakir-kernel"

DISK_IMG="$(mktemp)"
OUT_FILE="$(mktemp)"
trap 'rm -f "$DISK_IMG" "$OUT_FILE"' EXIT

# Create fresh 1 MiB raw block disk (zero filesystem).
dd if=/dev/zero of="$DISK_IMG" bs=4096 count=256 status=none

run_boot() {
    local boot_num="$1"
    local expected_prev="$2"
    local expected_next="$3"

    echo "==> QEMU Boot #$boot_num (expect counter $expected_prev -> $expected_next)..."
    python3 -c '
import subprocess, sys
cmd = sys.argv[1:]
proc = subprocess.run(cmd, timeout=15)
sys.exit(proc.returncode)
' qemu-system-aarch64 \
        -machine virt \
        -cpu cortex-a72 \
        -m 128M \
        -nographic \
        -serial mon:stdio \
        -global virtio-mmio.force-legacy=false \
        -drive if=none,format=raw,file="$DISK_IMG",id=hd0 \
        -device virtio-blk-device,drive=hd0 \
        -kernel "$KERNEL_ELF" \
        | tee "$OUT_FILE"

    # Slice 01 assertions (regression)
    grep -q "EL1: strict 4 KiB W\^X TTBR1_EL1 active" "$OUT_FILE"
    grep -q "EL0: hello from ring 3 (uptime_ms=.*, bad_ptr_rejected=true)" "$OUT_FILE"
    grep -q "EL1: trapped EL0 kernel-read fault (pid=2, ec=0x24" "$OUT_FILE"
    grep -q "EL1: trapped EL0 W\^X violation (pid=3, ec=0x24" "$OUT_FILE"

    # Slice 02 assertions (EL0 blkd + capability isolation + raw-disk persistence)
    grep -q "EL1: discovered virtio-blk at 0xa00" "$OUT_FILE"
    grep -q "EL0\[blkd\]: virtio-blk v2 ready in ring 3" "$OUT_FILE"
    grep -q "EL0\[client\]: persisted counter=$expected_next (prev=$expected_prev, cap_checks=ok)" "$OUT_FILE"
    grep -q "EL0\[supervisor\]: client exited cleanly (code=0)" "$OUT_FILE"
    grep -q "EL1: ALL SLICE 02 CHECKS PASSED" "$OUT_FILE"

    ! grep -q "EL1 FATAL" "$OUT_FILE"
    ! grep -q "EL1 PANIC" "$OUT_FILE"
    ! grep -q "FAIL" "$OUT_FILE"
}

run_boot 1 0 1
run_boot 2 1 2
run_boot 3 2 3

echo "==> PASS: AlakirOS Slice 01 + Slice 02 (3-boot raw-block persistence) verified in QEMU!"
