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

BIN_DIR="$CARGO_TARGET_DIR/aarch64-unknown-none/$PROFILE"
if [ "${SKIP_BUILD:-0}" != "1" ]; then
    echo "==> Building EL0 binaries (init, supervisor, blkd, client, netd)..."
    cargo build --offline -p alakir-init -p alakir-supervisor -p alakir-blkd -p alakir-client -p alakir-netd $CARGO_FLAG

    echo "==> Building EL1 microkernel (alakir-kernel)..."
    ALAKIR_INIT_ELF="$BIN_DIR/alakir-init" \
    ALAKIR_SUPERVISOR_ELF="$BIN_DIR/alakir-supervisor" \
    ALAKIR_BLKD_ELF="$BIN_DIR/alakir-blkd" \
    ALAKIR_CLIENT_ELF="$BIN_DIR/alakir-client" \
    ALAKIR_NETD_ELF="$BIN_DIR/alakir-netd" \
        cargo build --offline -p alakir-kernel $CARGO_FLAG
fi

KERNEL_ELF="$BIN_DIR/alakir-kernel"

DISK_IMG="$(mktemp)"
trap 'rm -f "$DISK_IMG"' EXIT

# Create fresh 1 MiB raw block disk (zero filesystem).
dd if=/dev/zero of="$DISK_IMG" bs=4096 count=256 status=none

python3 - "$KERNEL_ELF" "$DISK_IMG" <<'PY'
import http.client
import re
import socket
import subprocess
import sys
import threading
import time

kernel_elf, disk_img = sys.argv[1], sys.argv[2]

def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

def http_req(port: int, method: str, path: str) -> tuple[int, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path)
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        return resp.status, body
    finally:
        conn.close()

def run_boot(boot_num: int, client_prev: int, client_next: int, expected_http_counts: list[int]):
    port = free_port()
    print(f"==> QEMU Boot #{boot_num} (hostfwd 127.0.0.1:{port} -> :8080)...", flush=True)
    cmd = [
        "qemu-system-aarch64",
        "-machine", "virt",
        "-cpu", "cortex-a72",
        "-m", "128M",
        "-nographic",
        "-serial", "mon:stdio",
        "-drive", f"if=none,format=raw,file={disk_img},id=hd0",
        "-device", "virtio-blk-pci,drive=hd0,disable-legacy=on,disable-modern=off",
        "-netdev", f"user,id=n0,hostfwd=tcp:127.0.0.1:{port}-:8080",
        "-device", "virtio-net-pci,netdev=n0,disable-legacy=on,disable-modern=off",
        "-kernel", kernel_elf,
    ]
    proc = subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1
    )

    lines: list[str] = []
    ready_evt = threading.Event()

    def reader():
        assert proc.stdout is not None
        for line in proc.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
            lines.append(line)
            if "listening on :8080" in line:
                ready_evt.set()

    t = threading.Thread(target=reader, daemon=True)
    t.start()

    try:
        if not ready_evt.wait(timeout=15):
            raise RuntimeError("timed out waiting for EL0[netd] DHCPv4 + :8080")

        for expected in expected_http_counts:
            status, body = http_req(port, "GET", "/")
            print(f"    HTTP GET / -> {status} {body.strip()!r}", flush=True)
            assert status == 200, f"expected 200, got {status}"
            assert body == f"alakir-os counter={expected}\n", (
                f"expected 'alakir-os counter={expected}\\n', got {body!r}"
            )

        status, body = http_req(port, "POST", "/shutdown")
        print(f"    HTTP POST /shutdown -> {status} {body.strip()!r}", flush=True)
        assert status == 200 and body == "bye\n", f"unexpected shutdown response: {status} {body!r}"

        rc = proc.wait(timeout=10)
        t.join(timeout=2)
        assert rc == 0, f"QEMU exited with code {rc}"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()

    out = "".join(lines)
    # Slice 01 assertions
    assert "EL1: strict 4 KiB W^X TTBR1_EL1 active" in out
    assert re.search(r"EL0: hello from ring 3 \(uptime_ms=\d+, bad_ptr_rejected=true\)", out)
    assert "EL1: trapped EL0 kernel-read fault (pid=2, ec=0x24" in out
    assert "EL1: trapped EL0 W^X violation (pid=3, ec=0x24" in out

    # Slice 02 + 03 assertions
    assert "EL1: discovered virtio-blk-pci BAR at 0x100" in out
    assert "EL1: discovered virtio-net-pci BAR at 0x100" in out
    assert "EL0[blkd]: virtio-blk-pci ready in ring 3" in out
    assert f"EL0[client]: persisted counter={client_next} (prev={client_prev}, cap_checks=ok)" in out
    assert "EL0[netd]: dhcpv4 up ip=" in out
    assert "EL0[supervisor]: netd exited cleanly (code=0)" in out
    assert "EL1: ALL SLICE 03 CHECKS PASSED" in out
    assert "EL1 FATAL" not in out and "EL1 PANIC" not in out and "FAIL" not in out

run_boot(1, client_prev=0, client_next=1, expected_http_counts=[1, 2])
run_boot(2, client_prev=1, client_next=2, expected_http_counts=[3])

print("==> PASS: AlakirOS Slice 01 + 02 + 03 (virtio-pci + xarxa HTTP -> blkd persistence) verified in QEMU!")
PY
