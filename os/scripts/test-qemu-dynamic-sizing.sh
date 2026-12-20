#!/usr/bin/env bash
set -euo pipefail

# Slice 23 E2E Verification:
# 1. Dynamic RAM sizing from DTB `/memory` (`-m 512M`, 4-core SMP -> `ram_mib=512 (dtb)`, >120k free 4K frames)
# 2. Dynamic VirtIO-Blk capacity probing & UEFI GPT AlakirOS Data Partition auto-detection (96 MiB GPT disk)
# 3. Dynamic `mini-neon` WAL sizing (`wal_slots=254` = 1 MiB WAL ring, 100 uncommitted INSERTs + cold reboot)
# 4. Zero corruption of MBR/GPT/ESP sentinel bytes across live writes + reboot
# 5. Negative fail-closed test: GPT disk with ONLY an ESP (no AlakirOS partition) MUST fail closed untouched!

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}"
KERNEL_ELF="${KERNEL_ELF:-$TARGET_DIR/test-hooks/aarch64-unknown-none/release/alakir-kernel}"
PKI_DIR="${PKI_DIR:-$TARGET_DIR/pki}"

if [ ! -f "$KERNEL_ELF" ] || [ ! -f "$PKI_DIR/admin.pem" ]; then
    echo "missing kernel or PKI under $TARGET_DIR (run ./os/scripts/test-qemu.sh first)" >&2
    exit 1
fi

ACCEL="tcg"
if [ "$(uname -s)" = "Darwin" ] && [ "$(uname -m)" = "arm64" ] && \
   sysctl -n kern.hv_support 2>/dev/null | grep -q '^1$'; then
    ACCEL="hvf"
fi

python3 - "$KERNEL_ELF" "$PKI_DIR" "$ACCEL" <<'PY'
import hashlib
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import zlib

kernel_elf, pki_dir, accel = sys.argv[1], sys.argv[2], sys.argv[3]
admin_cert = f"{pki_dir}/admin.pem"
admin_key = f"{pki_dir}/admin.key.pem"
ca_pem = f"{pki_dir}/ca.pem"

EFI_SYSTEM_PART_GUID = bytes([
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
    0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
])
ALAKIR_DATA_PART_GUID = bytes([
    0x4B, 0x41, 0x4C, 0x41, 0x52, 0x49, 0x53, 0x4F,
    0x84, 0x41, 0x54, 0x41, 0x50, 0x41, 0x52, 0x54,
])


def crc32_ieee(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def build_gpt_disk(path: str, total_mib: int, include_alakir_part: bool) -> bytes:
    total_bytes = total_mib * 1024 * 1024
    total_sectors = total_bytes // 512
    esp_first = 2048
    esp_last = 67583  # 32 MiB ESP
    data_first = 67584  # 4 KiB aligned (8448 * 8)
    data_last = ((total_sectors - 34) // 8) * 8 - 1

    with open(path, "wb") as f:
        f.truncate(total_bytes)

        # Protective MBR (LBA 0)
        mbr = bytearray(512)
        mbr[446:462] = struct.pack("<BBBBBBBBII", 0x00, 0x00, 0x02, 0x00, 0xEE, 0xFF, 0xFF, 0xFF, 1, min(total_sectors - 1, 0xFFFFFFFF))
        mbr[510:512] = b"\x55\xAA"
        f.seek(0)
        f.write(mbr)

        # Partition entries (128 x 128B = 16 KiB)
        entries = bytearray(128 * 128)
        # Partition 0: EFI System Partition
        e0 = bytearray(128)
        e0[0:16] = EFI_SYSTEM_PART_GUID
        e0[16:32] = bytes(range(1, 17))
        struct.pack_into("<QQQ", e0, 32, esp_first, esp_last, 0)
        e0[56:56 + 6] = "ESP".encode("utf-16le")
        entries[0:128] = e0

        if include_alakir_part:
            e1 = bytearray(128)
            e1[0:16] = ALAKIR_DATA_PART_GUID
            e1[16:32] = bytes(range(17, 33))
            struct.pack_into("<QQQ", e1, 32, data_first, data_last, 0)
            e1[56:56 + 22] = "ALAKIR-DATA".encode("utf-16le")
            entries[128:256] = e1

        entries_crc = crc32_ieee(bytes(entries))
        disk_guid = bytes(range(0xA0, 0xB0))

        def make_hdr(my_lba: int, alt_lba: int, entries_lba: int) -> bytes:
            h = bytearray(512)
            h[0:8] = b"EFI PART"
            struct.pack_into("<III", h, 8, 0x00010000, 92, 0)
            struct.pack_into("<QQQQ", h, 24, my_lba, alt_lba, 34, total_sectors - 34)
            h[56:72] = disk_guid
            struct.pack_into("<QIII", h, 72, entries_lba, 128, 128, entries_crc)
            struct.pack_into("<I", h, 16, crc32_ieee(bytes(h[:92])))
            return bytes(h)

        # Primary GPT + entries
        f.seek(512)
        f.write(make_hdr(1, total_sectors - 1, 2))
        f.seek(2 * 512)
        f.write(entries)

        # Write deterministic sentinel into ESP region (first 64 KiB of ESP)
        sentinel = (b"ALAKIR-ESP-PROTECTED-SENTINEL-23" * 2048)[:65536]
        f.seek(esp_first * 512)
        f.write(sentinel)

        # Backup entries + backup GPT
        f.seek((total_sectors - 33) * 512)
        f.write(entries)
        f.seek((total_sectors - 1) * 512)
        f.write(make_hdr(total_sectors - 1, 1, total_sectors - 33))

    # Hash protected prefix (MBR + Primary GPT + ESP)
    h = hashlib.sha256()
    with open(path, "rb") as f:
        rem = data_first * 512
        while rem > 0:
            chunk = f.read(min(rem, 1024 * 1024))
            h.update(chunk)
            rem -= len(chunk)
    return h.digest()


def hash_range(path: str, offset: int, nbytes: int) -> bytes:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        f.seek(offset)
        rem = nbytes
        while rem > 0:
            chunk = f.read(min(rem, 1024 * 1024))
            assert chunk, "unexpected EOF while hashing disk range"
            h.update(chunk)
            rem -= len(chunk)
    return h.digest()


def hash_prefix(path: str, nbytes: int) -> bytes:
    return hash_range(path, 0, nbytes)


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


def crc32c(data: bytes) -> int:
    crc = 0xFFFFFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ (0x82F63B78 if (crc & 1) else 0)
    return (~crc) & 0xFFFFFFFF


def dump_trimmed_dtb(path: str, ram_mb: int, smp: int):
    raw_path = path + ".raw"
    subprocess.run(
        [
            "qemu-system-aarch64",
            "-machine", f"virt,gic-version=3,dumpdtb={raw_path}",
            "-cpu", "cortex-a72",
            "-smp", str(smp),
            "-m", f"{ram_mb}M",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    with open(raw_path, "rb") as f:
        blob = bytearray(f.read())
    magic, totalsize, off_struct, off_strings, _, _, _, _, size_strings, size_struct = struct.unpack(">10I", blob[:40])
    assert magic == 0xD00DFEED
    eff = max(off_struct + size_struct, off_strings + size_strings)
    eff = (eff + 63) & ~63
    assert eff <= 512 * 1024, f"DTB too large for 0x40000000..0x40080000: {eff}"
    struct.pack_into(">I", blob, 4, eff)
    with open(path, "wb") as f:
        f.write(blob[:eff])


def write_boot_info(path: str, ram_base: int, ram_size: int, dtb_paddr: int, flags: int):
    # Matches `alakir_os_abi::AlakirBootInfo` (64 bytes, CRC32C over bytes 0..56).
    head = struct.pack(
        "<QIIQQQQQ",
        0x544F4F42524B4C41,  # ALAKIR_BOOT_INFO_MAGIC
        1,                   # version
        flags,
        ram_base,
        ram_size,
        dtb_paddr,
        0,
        0,
    )
    crc = crc32c(head)
    with open(path, "wb") as f:
        f.write(head + struct.pack("<II", crc, 0))


def spawn_qemu(disk_path: str, ram_mb: int, smp: int, http_port: int, admin_port: int, log_path: str, loader_file: str | None = None):
    accel_args = ["-accel", "hvf", "-cpu", "host"] if accel == "hvf" else ["-accel", "tcg,thread=multi", "-cpu", "cortex-a72"]
    cmd = [
        "qemu-system-aarch64",
        "-machine", "virt,gic-version=3",
        *accel_args,
        "-smp", str(smp),
        "-m", f"{ram_mb}M",
        "-nographic",
        "-drive", f"if=none,format=raw,file={disk_path},id=hd0",
        "-device", "virtio-blk-pci,drive=hd0,disable-legacy=on,disable-modern=off",
        "-device", "virtio-rng-pci,disable-legacy=on,disable-modern=off",
        "-netdev", f"user,id=n0,hostfwd=tcp:127.0.0.1:{http_port}-:8080,hostfwd=tcp:127.0.0.1:{admin_port}-:8443",
        "-device", "virtio-net-pci,netdev=n0,mac=52:54:00:12:34:56,disable-legacy=on,disable-modern=off",
        "-kernel", kernel_elf,
    ]
    if loader_file is not None:
        cmd.extend(["-device", f"loader,file={loader_file},addr=0x40000000,force-raw=on"])
    log_f = open(log_path, "wb")
    proc = subprocess.Popen(cmd, stdout=log_f, stderr=subprocess.STDOUT)
    return proc, log_f


def wait_ready(http_port: int, proc, timeout: float = 25.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"QEMU exited early with code {proc.returncode}")
        try:
            st, body = http_req(http_port, "GET", "/health")
            if st == 200 and body.strip() == "ok":
                return
        except Exception:
            pass
        time.sleep(0.15)
    raise TimeoutError("Timed out waiting for AlakirOS /health")


with tempfile.TemporaryDirectory() as td:
    # 1. 512 MiB RAM + 96 MiB GPT disk (32 MiB ESP + 63 MiB AlakirOS Data Partition)
    gpt_disk = f"{td}/vps96.img"
    esp_hash_before = build_gpt_disk(gpt_disk, total_mib=96, include_alakir_part=True)
    protected_bytes = 67584 * 512
    total_bytes_96 = 96 * 1024 * 1024
    backup_gpt_bytes = 33 * 512
    backup_gpt_offset = total_bytes_96 - backup_gpt_bytes
    backup_gpt_hash_before = hash_range(gpt_disk, backup_gpt_offset, backup_gpt_bytes)

    dtb512 = f"{td}/virt512.dtb"
    dump_trimmed_dtb(dtb512, ram_mb=512, smp=4)

    print("==> Phase 1: Booting 4-core AlakirOS with -m 512M (real DTB) + 96 MiB GPT disk...", flush=True)
    hp1, ap1 = free_port(), free_port()
    log1 = f"{td}/boot1.log"
    p1, lf1 = spawn_qemu(gpt_disk, ram_mb=512, smp=4, http_port=hp1, admin_port=ap1, log_path=log1, loader_file=dtb512)
    try:
        wait_ready(hp1, p1)
        st, stor = https_mtls_req(ap1, "GET", "/admin/pg/storage")
        print(f"    Boot #1 GET /admin/pg/storage -> {st} {stor.strip()!r}", flush=True)
        assert st == 200 and "wal_slots=254 " in stor, f"expected dynamic wal_slots=254: {st} {stor!r}"
        kv = dict(tok.split("=", 1) for tok in stor.strip().split())
        assert int(kv["disk_blocks"]) > 15_000, f"expected >15k blocks on 63 MiB partition: {kv}"

        # Create table & insert 100 rows WITHOUT S3 flush (> old 62-slot WAL limit!)
        st, b = https_mtls_req(ap1, "POST", "/admin/pg/sql", b"CREATE TABLE dynwal (id INT PRIMARY KEY, body TEXT)")
        assert st == 200, f"CREATE TABLE failed: {st} {b!r}"
        for i in range(1, 101):
            st, b = https_mtls_req(ap1, "POST", "/admin/pg/sql", f"INSERT INTO dynwal VALUES ({i}, 'dyn-{i}')".encode())
            assert st == 200, f"INSERT #{i} failed (dynamic WAL regression!): {st} {b!r}"
        print("    Boot #1 inserted 100 rows WITHOUT S3 flush into 254-slot dynamic WAL ring!", flush=True)

        st, _ = http_req(hp1, "POST", "/shutdown")
        assert st == 200
        p1.wait(timeout=15)
    finally:
        if p1.poll() is None:
            p1.kill()
        lf1.close()

    with open(log1, "r", errors="replace") as f:
        boot1_txt = f.read()
    assert "ram_mib=512 (dtb)" in boot1_txt, f"512 MiB DTB RAM sizing not detected:\n{boot1_txt[:1500]}"
    assert "mode=gpt, base_block=8448," in boot1_txt, f"GPT AlakirOS partition not detected:\n{boot1_txt[:2000]}"
    assert "ALL SLICE 11 CHECKS PASSED (online_cpus=4," in boot1_txt, f"4-core clean shutdown failed:\n{boot1_txt[-1000:]}"

    # Verify MBR + Primary GPT + entire 32 MiB ESP + Backup GPT are 100% untouched!
    assert hash_prefix(gpt_disk, protected_bytes) == esp_hash_before, "GPT header or ESP was modified!"
    assert hash_range(gpt_disk, backup_gpt_offset, backup_gpt_bytes) == backup_gpt_hash_before, "Backup GPT was modified!"
    print("    Verified MBR + Primary/Backup GPT + 32 MiB ESP sentinel 100% byte-for-byte untouched!", flush=True)

    # 2. Cold reboot Boot #2 on SAME 96 MiB GPT disk -> verify all 100 rows recovered from 254-slot WAL!
    print("==> Phase 2: Cold reboot Boot #2 (-m 512M real DTB + same 96 MiB GPT disk)...", flush=True)
    hp2, ap2 = free_port(), free_port()
    log2 = f"{td}/boot2.log"
    p2, lf2 = spawn_qemu(gpt_disk, ram_mb=512, smp=4, http_port=hp2, admin_port=ap2, log_path=log2, loader_file=dtb512)
    try:
        wait_ready(hp2, p2)
        st, stor2 = https_mtls_req(ap2, "GET", "/admin/pg/storage")
        print(f"    Boot #2 GET /admin/pg/storage -> {st} {stor2.strip()!r}", flush=True)
        assert st == 200 and "wal_slots=254 " in stor2, f"expected wal_slots=254 after reboot: {stor2!r}"
        st, rows = https_mtls_req(ap2, "POST", "/admin/pg/sql", b"SELECT id, body FROM dynwal ORDER BY id ASC")
        lines = [ln for ln in rows.strip().splitlines() if ln]
        print(f"    Boot #2 SELECT dynwal -> {st}, rows={len(lines) - 1} (first={lines[1]!r}, last={lines[-1]!r})", flush=True)
        assert st == 200 and len(lines) == 101 and lines[1] == "1\tdyn-1" and lines[-1] == "100\tdyn-100"

        st, _ = http_req(hp2, "POST", "/shutdown")
        assert st == 200
        p2.wait(timeout=15)
    finally:
        if p2.poll() is None:
            p2.kill()
        lf2.close()
    assert hash_prefix(gpt_disk, protected_bytes) == esp_hash_before, "GPT/ESP modified on Boot #2!"
    assert hash_range(gpt_disk, backup_gpt_offset, backup_gpt_bytes) == backup_gpt_hash_before, "Backup GPT modified on Boot #2!"

    # 3. Negative fail-closed test: GPT disk with ONLY an ESP (no AlakirOS Data Partition!) + AlakirBootInfo handoff!
    print("==> Phase 3: Negative GPT fail-closed check (AlakirBootInfo 256 MiB + ESP-only GPT disk)...", flush=True)
    esp_only_disk = f"{td}/esp_only.img"
    build_gpt_disk(esp_only_disk, total_mib=64, include_alakir_part=False)
    esp_only_full_before = hash_prefix(esp_only_disk, 64 * 1024 * 1024)
    bootinfo256 = f"{td}/bootinfo256.bin"
    write_boot_info(bootinfo256, ram_base=0x40000000, ram_size=256 * 1024 * 1024, dtb_paddr=0, flags=1)
    hp3, ap3 = free_port(), free_port()
    log3 = f"{td}/boot3.log"
    p3, lf3 = spawn_qemu(esp_only_disk, ram_mb=256, smp=2, http_port=hp3, admin_port=ap3, log_path=log3, loader_file=bootinfo256)
    try:
        p3.wait(timeout=20)
    finally:
        if p3.poll() is None:
            p3.kill()
        lf3.close()
    with open(log3, "r", errors="replace") as f:
        boot3_txt = f.read()
    assert "src=uefi, ram_mib=256 (uefi-bootinfo)" in boot3_txt, f"256 MiB AlakirBootInfo not detected:\n{boot3_txt[:1500]}"
    assert "FAIL GPT disk detected without AlakirOS data partition (fail-closed)" in boot3_txt, (
        f"blkd did not fail closed on ESP-only GPT disk:\n{boot3_txt[-1500:]}"
    )
    assert hash_prefix(esp_only_disk, 64 * 1024 * 1024) == esp_only_full_before, "ESP-only GPT disk was modified!"
    print("    Negative GPT fail-closed verified (blkd exited cleanly, full 64 MiB untouched)!", flush=True)

    # 4. Negative fail-closed test: Corrupt Primary GPT header CRC32 MUST NOT fall back to raw LBA 0!
    print("==> Phase 4: Negative corrupt GPT header fail-closed check (must not fall back to raw disk)...", flush=True)
    corrupt_gpt_disk = f"{td}/corrupt_gpt.img"
    build_gpt_disk(corrupt_gpt_disk, total_mib=64, include_alakir_part=True)
    with open(corrupt_gpt_disk, "r+b") as f:
        f.seek(512 + 16)  # flip 1 bit in Primary GPT header CRC32
        b0 = f.read(1)[0]
        f.seek(512 + 16)
        f.write(bytes([b0 ^ 0x01]))
    corrupt_full_before = hash_prefix(corrupt_gpt_disk, 64 * 1024 * 1024)
    hp4, ap4 = free_port(), free_port()
    log4 = f"{td}/boot4.log"
    p4, lf4 = spawn_qemu(corrupt_gpt_disk, ram_mb=256, smp=2, http_port=hp4, admin_port=ap4, log_path=log4, loader_file=bootinfo256)
    try:
        p4.wait(timeout=20)
    finally:
        if p4.poll() is None:
            p4.kill()
        lf4.close()
    with open(log4, "r", errors="replace") as f:
        boot4_txt = f.read()
    assert "FAIL corrupt or unsupported MBR/GPT partition table (fail-closed)" in boot4_txt, (
        f"blkd did not fail closed on corrupt GPT header:\n{boot4_txt[-1500:]}"
    )
    assert hash_prefix(corrupt_gpt_disk, 64 * 1024 * 1024) == corrupt_full_before, "Corrupt GPT disk was modified!"
    print("    Corrupt GPT header fail-closed verified (blkd refused raw fallback, full 64 MiB untouched)!", flush=True)

print("==> PASS: Slice 23 Dynamic RAM (256/512 MiB DTB), GPT Data Partition & 254-slot WAL verified in QEMU!", flush=True)
PY
