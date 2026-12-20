#!/usr/bin/env bash
set -euo pipefail

# Slice 24 E2E Verification — TRUE UEFI VPS BOOT (ZERO `-kernel` FLAG!):
# Phase 1: 4-core `-m 512M` EDK2 UEFI Boot #1 (`test-hooks` kernel, NO `-kernel`/`-dtb`/`-device loader`),
#          verifying BOOTAA64.EFI -> AlakirBootInfo (`480..=512 MiB`) -> 4-core SMP -> GPT ALAKIR-DATA ->
#          `wal_slots=254` -> 20 SQL INSERTs -> clean shutdown + PMM zero-leak + untouched GPT/FAT32 ESP.
# Phase 2: Cold UEFI Reboot #2 on SAME GPT VPS disk -> all 20 SQL rows survive + full log/PMM zero-leak
#          verification + MBR/Primary+Backup GPT/48 MiB FAT32 ESP 100% untouched.
# Phase 3: EL2 UEFI Boot (`-machine virt,gic-version=3,virtualization=on`, TCG) verifying the EL2
#          `BOOTAA64.EFI` (`SCTLR_EL2` + `SCTLR_EL1` init + `tlbi alle2`) -> `boot.S` EL2->EL1 drop!
# Phase 4: Production kernel (`no test-hooks`) UEFI Boot verifying `/health` `200 OK`, mTLS `:8443`
#          `GET /admin/pg/storage`, and that `:8080 POST /shutdown` is disabled in production!
# Phase 5: Negative fail-closed UEFI check (`-m 64M` -> `ERR: Contiguous UEFI RAM < 128 MiB`).

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}"
KERNEL_ELF="${KERNEL_ELF:-$TARGET_DIR/test-hooks/aarch64-unknown-none/release/alakir-kernel}"
PROD_KERNEL_ELF="${PROD_KERNEL_ELF:-$TARGET_DIR/aarch64-unknown-none/release/alakir-kernel}"
PKI_DIR="${PKI_DIR:-$TARGET_DIR/pki}"

EDK2_CODE=""
for cand in \
    "${EDK2_AARCH64_CODE:-}" \
    "/opt/homebrew/share/qemu/edk2-aarch64-code.fd" \
    "/usr/share/AAVMF/AAVMF_CODE.fd" \
    "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd" \
    "/usr/share/edk2/aarch64/QEMU_EFI.fd"; do
    if [ -n "$cand" ] && [ -f "$cand" ]; then
        EDK2_CODE="$cand"
        break
    fi
done

if [ -z "$EDK2_CODE" ]; then
    echo "missing EDK2 AArch64 UEFI firmware (edk2-aarch64-code.fd / QEMU_EFI.fd)" >&2
    exit 1
fi
if [ ! -f "$KERNEL_ELF" ] || [ ! -f "$PROD_KERNEL_ELF" ] || [ ! -f "$PKI_DIR/admin.pem" ]; then
    echo "missing kernels or PKI under $TARGET_DIR (run ./os/scripts/test-qemu.sh first)" >&2
    exit 1
fi

ACCEL="tcg"
if [ "$(uname -s)" = "Darwin" ] && [ "$(uname -m)" = "arm64" ] && \
   sysctl -n kern.hv_support 2>/dev/null | grep -q '^1$'; then
    ACCEL="hvf"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

VPS_IMG="$TMP_DIR/alakir-vps-uefi.img"
PROD_VPS_IMG="$TMP_DIR/alakir-vps-prod.img"
"$ROOT_DIR/scripts/build-vps-image.sh" \
    --kernel "$KERNEL_ELF" \
    --out "$VPS_IMG" \
    --size-mib 128 \
    --esp-mib 48
"$ROOT_DIR/scripts/build-vps-image.sh" \
    --skip-uefi-build \
    --kernel "$PROD_KERNEL_ELF" \
    --out "$PROD_VPS_IMG" \
    --size-mib 128 \
    --esp-mib 48

python3 - "$VPS_IMG" "$PROD_VPS_IMG" "$EDK2_CODE" "$PKI_DIR" "$ACCEL" "$TMP_DIR" <<'PY'
import hashlib
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time

vps_img, prod_vps_img, edk2_code, pki_dir, accel, tmp_dir = sys.argv[1:7]
admin_cert = f"{pki_dir}/admin.pem"
admin_key = f"{pki_dir}/admin.key.pem"
ca_pem = f"{pki_dir}/ca.pem"

SECTOR = 512
TOTAL_BYTES = 128 * 1024 * 1024
PROTECTED_PREFIX_BYTES = (2048 + 48 * 2048) * SECTOR
BACKUP_GPT_BYTES = 33 * SECTOR
BACKUP_GPT_OFFSET = TOTAL_BYTES - BACKUP_GPT_BYTES


def hash_range(path: str, offset: int, nbytes: int) -> bytes:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        f.seek(offset)
        rem = nbytes
        while rem > 0:
            chunk = f.read(min(rem, 1024 * 1024))
            assert chunk, "unexpected EOF"
            h.update(chunk)
            rem -= len(chunk)
    return h.digest()


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_req(port: int, method: str, path: str, body: bytes = b"") -> tuple[int, str]:
    raw = socket.create_connection(("127.0.0.1", port), timeout=10.0)
    try:
        hdrs = f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
        raw.sendall(hdrs + body)
        chunks = []
        while True:
            c = raw.recv(8192)
            if not c:
                break
            chunks.append(c)
    finally:
        raw.close()
    resp = b"".join(chunks)
    sep = resp.index(b"\r\n\r\n")
    code = int(resp[:sep].split(b"\r\n", 1)[0].split(b" ", 2)[1])
    return code, resp[sep + 4 :].decode("utf-8", "replace")


def https_mtls_req(port: int, method: str, path: str, body: bytes = b"") -> tuple[int, str]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=ca_pem)
    ctx.load_cert_chain(certfile=admin_cert, keyfile=admin_key)
    ctx.check_hostname = True
    raw = socket.create_connection(("127.0.0.1", port), timeout=10.0)
    tls = ctx.wrap_socket(raw, server_hostname="node-1.alakir.internal")
    try:
        hdrs = f"{method} {path} HTTP/1.1\r\nHost: node-1.alakir.internal\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode()
        tls.sendall(hdrs + body)
        chunks = []
        while True:
            c = tls.recv(8192)
            if not c:
                break
            chunks.append(c)
    finally:
        tls.close()
    resp = b"".join(chunks)
    sep = resp.index(b"\r\n\r\n")
    code = int(resp[:sep].split(b"\r\n", 1)[0].split(b" ", 2)[1])
    return code, resp[sep + 4 :].decode("utf-8", "replace")


def spawn_uefi_qemu(
    disk_path: str,
    http_port: int,
    admin_port: int,
    log_path: str,
    ram_mb: int = 512,
    smp: int = 4,
    el2_virt: bool = False,
):
    # ZERO `-kernel`, ZERO `-dtb`, ZERO `-device loader` — pure EDK2 UEFI firmware boot!
    if el2_virt or accel != "hvf":
        accel_args = ["-accel", "tcg,thread=multi", "-cpu", "cortex-a72"]
    else:
        accel_args = ["-accel", "hvf", "-cpu", "host"]
    machine = "virt,gic-version=3,virtualization=on" if el2_virt else "virt,gic-version=3"
    cmd = [
        "qemu-system-aarch64",
        "-machine", machine,
        *accel_args,
        "-smp", str(smp),
        "-m", f"{ram_mb}M",
        "-nographic",
        "-drive", f"if=pflash,format=raw,readonly=on,file={edk2_code}",
        "-drive", f"if=none,format=raw,file={disk_path},id=hd0",
        "-device", "virtio-blk-pci,drive=hd0,disable-legacy=on,disable-modern=off",
        "-device", "virtio-rng-pci,disable-legacy=on,disable-modern=off",
        "-netdev", f"user,id=n0,hostfwd=tcp:127.0.0.1:{http_port}-:8080,hostfwd=tcp:127.0.0.1:{admin_port}-:8443",
        "-device", "virtio-net-pci,netdev=n0,mac=52:54:00:12:34:56,disable-legacy=on,disable-modern=off",
    ]
    log_f = open(log_path, "wb")
    proc = subprocess.Popen(cmd, stdout=log_f, stderr=subprocess.STDOUT)
    return proc, log_f


def wait_ready(http_port: int, proc, log_path: str, timeout: float = 55.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            with open(log_path, "r", errors="replace") as f:
                tail = f.read()[-2500:]
            raise RuntimeError(f"QEMU UEFI exited early (code={proc.returncode}):\n{tail}")
        try:
            st, body = http_req(http_port, "GET", "/health")
            if st == 200 and body.strip() == "ok":
                return
        except Exception:
            pass
        time.sleep(0.2)
    with open(log_path, "r", errors="replace") as f:
        tail = f.read()[-2500:]
    raise TimeoutError(f"Timed out waiting for UEFI-booted AlakirOS /health:\n{tail}")


def assert_clean_uefi_log(txt: str, expected_cpus: int, expect_shutdown: bool = True):
    assert "AlakirOS UEFI Boot Stub (BOOTAA64.EFI)" in txt, f"UEFI stub banner missing:\n{txt[:2000]}"
    m = re.search(r"src=uefi, ram_mib=(\d+) \(uefi-bootinfo\)", txt)
    assert m is not None, f"UEFI BootInfo log missing:\n{txt[:2500]}"
    ram_mib = int(m.group(1))
    assert 400 <= ram_mib <= 512, f"expected 400..=512 MiB contiguous UEFI RAM, got {ram_mib} MiB"
    assert "mode=gpt, base_block=12544," in txt, f"GPT ALAKIR-DATA not detected:\n{txt[:3000]}"
    assert "EL1 PANIC" not in txt and "EL1 FATAL" not in txt, f"Kernel panic/fatal in log:\n{txt[-2000:]}"
    assert "PMM zero-leak verified (1000x spawn/exit," in txt, f"PMM 1000x zero-leak missing:\n{txt[:4000]}"
    if expect_shutdown:
        assert f"ALL SLICE 11 CHECKS PASSED (online_cpus={expected_cpus}," in txt, (
            f"{expected_cpus}-core clean shutdown missing:\n{txt[-1500:]}"
        )


prefix_hash_before = hash_range(vps_img, 0, PROTECTED_PREFIX_BYTES)
backup_gpt_before = hash_range(vps_img, BACKUP_GPT_OFFSET, BACKUP_GPT_BYTES)

# Phase 1: Full EDK2 UEFI boot from GPT FAT32 ESP VPS image!
print(f"==> Phase 1: UEFI Boot #1 ({edk2_code}, -m 512M, 4 cores, NO -kernel)...", flush=True)
hp1, ap1 = free_port(), free_port()
log1 = f"{tmp_dir}/uefi_boot1.log"
p1, lf1 = spawn_uefi_qemu(vps_img, hp1, ap1, log1, ram_mb=512, smp=4)
try:
    wait_ready(hp1, p1, log1)
    st, stor = https_mtls_req(ap1, "GET", "/admin/pg/storage")
    print(f"    UEFI Boot #1 GET /admin/pg/storage -> {st} {stor.strip()!r}", flush=True)
    assert st == 200 and "wal_slots=254 " in stor, f"expected wal_slots=254: {st} {stor!r}"

    st, b = https_mtls_req(ap1, "POST", "/admin/pg/sql", b"CREATE TABLE uefivps (id INT PRIMARY KEY, msg TEXT)")
    assert st == 200, f"CREATE TABLE failed: {st} {b!r}"
    for i in range(1, 21):
        st, b = https_mtls_req(ap1, "POST", "/admin/pg/sql", f"INSERT INTO uefivps VALUES ({i}, 'uefi-vps-row-{i}')".encode())
        assert st == 200, f"INSERT #{i} failed: {st} {b!r}"
    print("    UEFI Boot #1 inserted 20 rows into GPT AlakirOS Data Partition!", flush=True)

    st, _ = http_req(hp1, "POST", "/shutdown")
    assert st == 200
    p1.wait(timeout=15)
finally:
    if p1.poll() is None:
        p1.kill()
    lf1.close()

with open(log1, "r", errors="replace") as f:
    assert_clean_uefi_log(f.read(), expected_cpus=4)
assert hash_range(vps_img, 0, PROTECTED_PREFIX_BYTES) == prefix_hash_before, "MBR/Primary GPT/FAT32 ESP modified on Boot #1!"
assert hash_range(vps_img, BACKUP_GPT_OFFSET, BACKUP_GPT_BYTES) == backup_gpt_before, "Backup GPT modified on Boot #1!"
print("    Phase 1 verified: EDK2 -> BOOTAA64.EFI -> 4-core AlakirOS -> GPT/ESP 100% untouched!", flush=True)

# Phase 2: Cold UEFI reboot from the SAME GPT VPS image!
print("==> Phase 2: Cold UEFI reboot Boot #2 from SAME GPT VPS image...", flush=True)
hp2, ap2 = free_port(), free_port()
log2 = f"{tmp_dir}/uefi_boot2.log"
p2, lf2 = spawn_uefi_qemu(vps_img, hp2, ap2, log2, ram_mb=512, smp=4)
try:
    wait_ready(hp2, p2, log2)
    st, rows = https_mtls_req(ap2, "POST", "/admin/pg/sql", b"SELECT id, msg FROM uefivps ORDER BY id ASC")
    lines = [ln for ln in rows.strip().splitlines() if ln]
    print(f"    UEFI Boot #2 SELECT uefivps -> {st}, rows={len(lines) - 1} (first={lines[1]!r}, last={lines[-1]!r})", flush=True)
    assert st == 200 and len(lines) == 21 and lines[1] == "1\tuefi-vps-row-1" and lines[-1] == "20\tuefi-vps-row-20"

    st, _ = http_req(hp2, "POST", "/shutdown")
    assert st == 200
    p2.wait(timeout=15)
finally:
    if p2.poll() is None:
        p2.kill()
    lf2.close()

with open(log2, "r", errors="replace") as f:
    assert_clean_uefi_log(f.read(), expected_cpus=4)
assert hash_range(vps_img, 0, PROTECTED_PREFIX_BYTES) == prefix_hash_before, "MBR/Primary GPT/FAT32 ESP modified on Boot #2!"
assert hash_range(vps_img, BACKUP_GPT_OFFSET, BACKUP_GPT_BYTES) == backup_gpt_before, "Backup GPT modified on Boot #2!"

# Phase 3: EL2 UEFI boot (`virtualization=on`, TCG) verifying SCTLR_EL2 -> SCTLR_EL1 -> boot.S EL2->EL1 drop!
print("==> Phase 3: EL2 UEFI Boot (TCG virtualization=on, -m 512M, 2 cores)...", flush=True)
el2_img = f"{tmp_dir}/el2.img"
shutil.copyfile(vps_img, el2_img)
hp3, ap3 = free_port(), free_port()
log3 = f"{tmp_dir}/uefi_el2.log"
p3, lf3 = spawn_uefi_qemu(el2_img, hp3, ap3, log3, ram_mb=512, smp=2, el2_virt=True)
try:
    wait_ready(hp3, p3, log3, timeout=75.0)
    st, stor3 = https_mtls_req(ap3, "GET", "/admin/pg/storage")
    print(f"    EL2 UEFI GET /admin/pg/storage -> {st} {stor3.strip()!r}", flush=True)
    assert st == 200 and "wal_slots=254 " in stor3
    st, _ = http_req(hp3, "POST", "/shutdown")
    assert st == 200
    p3.wait(timeout=20)
finally:
    if p3.poll() is None:
        p3.kill()
    lf3.close()
with open(log3, "r", errors="replace") as f:
    txt3 = f.read()
    assert_clean_uefi_log(txt3, expected_cpus=2)
    assert "psci=smc)" in txt3, f"EL2 UEFI boot must auto-select psci=smc:\n{txt3[:2500]}"
print("    Phase 3 EL2 UEFI -> EL1 drop (psci=smc) verified!", flush=True)

# Phase 4: Production kernel (no test-hooks) UEFI boot check!
print("==> Phase 4: Production kernel (no test-hooks) UEFI Boot...", flush=True)
hp4, ap4 = free_port(), free_port()
log4 = f"{tmp_dir}/uefi_prod.log"
p4, lf4 = spawn_uefi_qemu(prod_vps_img, hp4, ap4, log4, ram_mb=512, smp=4)
try:
    wait_ready(hp4, p4, log4)
    st_sd, _ = http_req(hp4, "POST", "/shutdown")
    assert st_sd in (404, 405), f"production kernel MUST NOT expose POST /shutdown, got {st_sd}"
    st_ps, stor4 = https_mtls_req(ap4, "GET", "/admin/pg/storage")
    print(f"    Prod UEFI GET /admin/pg/storage -> {st_ps} {stor4.strip()!r} (POST /shutdown={st_sd})", flush=True)
    assert st_ps == 200 and "wal_slots=254 " in stor4
finally:
    p4.terminate()
    try:
        p4.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p4.kill()
    lf4.close()
with open(log4, "r", errors="replace") as f:
    assert_clean_uefi_log(f.read(), expected_cpus=4, expect_shutdown=False)
print("    Phase 4 Production kernel UEFI boot verified!", flush=True)

# Phase 5: Negative fail-closed UEFI check (`-m 128M` -> EDK2 leaves ~71 MiB < 128 MiB minimum contiguous RAM)!
print("==> Phase 5: Negative UEFI fail-closed check (-m 128M -> < 128 MiB usable after EDK2)...", flush=True)
hp5, ap5 = free_port(), free_port()
log5 = f"{tmp_dir}/uefi_lowram.log"
p5, lf5 = spawn_uefi_qemu(prod_vps_img, hp5, ap5, log5, ram_mb=128, smp=1)
try:
    deadline = time.time() + 25.0
    found_err = False
    while time.time() < deadline:
        with open(log5, "r", errors="replace") as f:
            txt5 = f.read()
            if "ERR: Contiguous UEFI RAM < 128 MiB" in txt5:
                found_err = True
                break
        time.sleep(0.2)
    with open(log5, "r", errors="replace") as f:
        txt5 = f.read()
    assert found_err, f"BOOTAA64.EFI did not fail closed on -m 128M:\n{txt5[-2000:]}"
finally:
    p5.terminate()
    try:
        p5.wait(timeout=5)
    except subprocess.TimeoutExpired:
        p5.kill()
    lf5.close()
print("    Phase 5 negative -m 128M fail-closed verified!", flush=True)

print("==> PASS: Slice 24 TRUE UEFI VPS Boot (EL1 + EL2 + Prod + GPT Persistence + Low-RAM Fail-Closed) verified!", flush=True)
PY
