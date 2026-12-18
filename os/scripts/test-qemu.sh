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

echo "==> Building EL0 init binary (alakir-init)..."
cargo build -p alakir-init $CARGO_FLAG

INIT_ELF="$CARGO_TARGET_DIR/aarch64-unknown-none/$PROFILE/alakir-init"
echo "==> Building EL1 microkernel (alakir-kernel)..."
ALAKIR_INIT_ELF="$INIT_ELF" cargo build -p alakir-kernel $CARGO_FLAG

KERNEL_ELF="$CARGO_TARGET_DIR/aarch64-unknown-none/$PROFILE/alakir-kernel"

echo "==> Booting AlakirOS in qemu-system-aarch64..."
OUT_FILE="$(mktemp)"
trap 'rm -f "$OUT_FILE"' EXIT

qemu-system-aarch64 \
    -machine virt \
    -cpu cortex-a72 \
    -m 128M \
    -nographic \
    -serial mon:stdio \
    -kernel "$KERNEL_ELF" \
    | tee "$OUT_FILE"

echo "==> Checking QEMU assertions..."
grep -q "EL1: strict 4 KiB W\^X TTBR1_EL1 active" "$OUT_FILE"
grep -q "EL0: hello from ring 3 (uptime_ms=.*, bad_ptr_rejected=true)" "$OUT_FILE"
grep -q "EL1: process 1 exited cleanly (code=0)" "$OUT_FILE"
grep -q "EL1: trapped EL0 kernel-read fault (pid=2, ec=0x24" "$OUT_FILE"
grep -q "EL1: trapped EL0 W\^X violation (pid=3, ec=0x24" "$OUT_FILE"
grep -q "EL1: ALL SLICE 01 CHECKS PASSED" "$OUT_FILE"
! grep -q "EL1 FATAL" "$OUT_FILE"
! grep -q "EL1 PANIC" "$OUT_FILE"
! grep -q "EL0: FAIL" "$OUT_FILE"

echo "==> PASS: AlakirOS Slice 01 verified in QEMU!"
