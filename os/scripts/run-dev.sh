#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}"
KERNEL_ELF="${KERNEL_ELF:-$TARGET_DIR/aarch64-unknown-none/release/alakir-kernel}"
DISK_IMG="${DISK_IMG:-$TARGET_DIR/dev-disk.img}"

HTTP_PORT="${HTTP_PORT:-8080}"
PUBLIC_HTTP_PORT="${PUBLIC_HTTP_PORT:-8081}"
HTTPS_PORT="${HTTPS_PORT:-8444}"
ADMIN_PORT="${ADMIN_PORT:-8443}"
PG_PORT="${PG_PORT:-5432}"
SMP="${SMP:-4}"

if [ ! -f "$KERNEL_ELF" ]; then
    echo "missing kernel binary at $KERNEL_ELF (run ./os/scripts/test-qemu.sh once to build)" >&2
    exit 1
fi

if [ ! -f "$DISK_IMG" ]; then
    dd if=/dev/zero of="$DISK_IMG" bs=4096 count=256 status=none
fi

ACCEL_ARGS=(-accel tcg,thread=multi -cpu cortex-a72)
if [ "$(uname -s)" = "Darwin" ] && [ "$(uname -m)" = "arm64" ] && \
   sysctl -n kern.hv_support 2>/dev/null | grep -q '^1$'; then
    ACCEL_ARGS=(-accel hvf -cpu host)
fi

echo "==> Starting AlakirOS dev VM (smp=$SMP, http=:$HTTP_PORT, pub-http=:$PUBLIC_HTTP_PORT, pub-https=:$HTTPS_PORT, admin-mtls=:$ADMIN_PORT, pg=:$PG_PORT)"
echo "    disk=$DISK_IMG"
exec qemu-system-aarch64 \
    -machine virt,gic-version=3 \
    "${ACCEL_ARGS[@]}" \
    -smp "$SMP" \
    -m 128M \
    -nographic \
    -serial mon:stdio \
    -drive "if=none,format=raw,file=$DISK_IMG,id=hd0" \
    -device virtio-blk-pci,drive=hd0,disable-legacy=on,disable-modern=off \
    -device virtio-rng-pci,disable-legacy=on,disable-modern=off \
    -netdev "user,id=n0,hostfwd=tcp:127.0.0.1:${HTTP_PORT}-:8080,hostfwd=tcp:127.0.0.1:${PUBLIC_HTTP_PORT}-:80,hostfwd=tcp:127.0.0.1:${HTTPS_PORT}-:443,hostfwd=tcp:127.0.0.1:${ADMIN_PORT}-:8443,hostfwd=tcp:127.0.0.1:${PG_PORT}-:5432" \
    -device virtio-net-pci,netdev=n0,mac=52:54:00:12:34:56,disable-legacy=on,disable-modern=off \
    -kernel "$KERNEL_ELF"
