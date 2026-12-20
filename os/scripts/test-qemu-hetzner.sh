#!/usr/bin/env bash
set -euo pipefail

# Slice 25 E2E Verification — EXACT HETZNER CAX21 HARDWARE MIRROR IN QEMU (NO `-kernel`!):
# Mirrors Hetzner CAX21's exact PCIe topology (`lspci -tv`):
#   00:02.0 -> Bus 01 -> 01:00.0 virtio-net-pci
#   00:02.1 -> Bus 02 -> 02:00.0 qemu-xhci (non-VirtIO USB controller — must be quiesced)
#   00:02.2 -> Bus 03 -> 03:00.0 virtio-serial-pci (VirtIO console — must be quiesced)
#   00:02.3 -> Bus 04 -> 04:00.0 virtio-balloon-pci (must be quiesced)
#   00:02.4 -> Bus 05 -> 05:00.0 virtio-rng-pci
#   00:02.5 -> Bus 06 -> 06:00.0 virtio-scsi-pci
#       target 0: scsi-cd (CD-ROM peripheral type 0x05 — blkd MUST skip it!)
#       target 1: scsi-hd (GPT FAT32 VPS disk image — EDK2 boots BOOTAA64.EFI from it!)
# Verifies:
#   - EDK2 UEFI -> BOOTAA64.EFI -> UEFI GetTime() (`rtc=uefi-rtc`) -> 4-core SMP
#   - Multi-bus PCIe root-port enumeration & BAR isolation
#   - VirtIO 1.0 SCSI target probing (skipping CD-ROM, mounting GPT ALAKIR-DATA on target 1)
#   - 20 SQL INSERTs + clean shutdown + Cold UEFI Boot #2 persistence + untouched GPT/FAT32 ESP!

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}"
KERNEL_ELF="${KERNEL_ELF:-$TARGET_DIR/test-hooks/aarch64-unknown-none/release/alakir-kernel}"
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
    echo "missing EDK2 AArch64 UEFI firmware" >&2
    exit 1
fi
if [ ! -f "$KERNEL_ELF" ] || [ ! -f "$PKI_DIR/admin.pem" ]; then
    echo "missing kernel or PKI under $TARGET_DIR (run ./os/scripts/test-qemu.sh first)" >&2
    exit 1
fi

ACCEL="tcg"
if [ "$(uname -s)" = "Darwin" ] && [ "$(uname -m)" = "arm64" ] && \
   sysctl -n kern.hv_support 2>/dev/null | grep -q '^1$'; then
    ACCEL="hvf"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

VPS_IMG="$TMP_DIR/hetzner-cax21.img"
"$ROOT_DIR/scripts/build-vps-image.sh" \
    --kernel "$KERNEL_ELF" \
    --out "$VPS_IMG" \
    --size-mib 128 \
    --esp-mib 48

python3 - "$VPS_IMG" "$EDK2_CODE" "$PKI_DIR" "$ACCEL" "$TMP_DIR" "$ROOT_DIR" "$KERNEL_ELF" <<'PY'
import hashlib
import os
import re
import select
import socket
import ssl
import subprocess
import sys
import time

vps_img, edk2_code, pki_dir, accel, tmp_dir, root_dir, kernel_elf = sys.argv[1:8]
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


def spawn_hetzner_mirror(disk_path: str, http_port: int, admin_port: int, log_path: str):
    accel_args = ["-accel", "hvf", "-cpu", "host"] if accel == "hvf" else ["-accel", "tcg,thread=multi", "-cpu", "cortex-a72"]
    cmd = [
        "qemu-system-aarch64",
        "-machine", "virt,gic-version=3",
        *accel_args,
        "-smp", "4",
        "-m", "512M",
        "-nographic",
        "-drive", f"if=pflash,format=raw,readonly=on,file={edk2_code}",
        # Exact Hetzner CAX21 Bus-0 devices + multi-function pcie-root-port layout!
        "-device", "virtio-gpu-pci,addr=0x1.0,disable-legacy=on,disable-modern=off",
        "-device", "pcie-root-port,id=rp1,bus=pcie.0,addr=0x2.0,multifunction=on,chassis=1",
        "-device", "pcie-root-port,id=rp2,bus=pcie.0,addr=0x2.1,chassis=2",
        "-device", "pcie-root-port,id=rp3,bus=pcie.0,addr=0x2.2,chassis=3",
        "-device", "pcie-root-port,id=rp4,bus=pcie.0,addr=0x2.3,chassis=4",
        "-device", "pcie-root-port,id=rp5,bus=pcie.0,addr=0x2.4,chassis=5",
        "-device", "pcie-root-port,id=rp6,bus=pcie.0,addr=0x2.5,chassis=6",
        "-device", "pci-serial,addr=0x4.0",
        # Bus 01: virtio-net-pci (Hetzner-style non-QEMU MAC!)
        "-netdev", f"user,id=n0,hostfwd=tcp:127.0.0.1:{http_port}-:8080,hostfwd=tcp:127.0.0.1:{admin_port}-:8443",
        "-device", "virtio-net-pci,bus=rp1,netdev=n0,mac=92:00:0a:d7:ee:fc,disable-legacy=on,disable-modern=off",
        # Bus 02: qemu-xhci (must be cleanly quiesced!)
        "-device", "qemu-xhci,bus=rp2",
        # Bus 03: virtio-serial-pci
        "-device", "virtio-serial-pci,bus=rp3,disable-legacy=on,disable-modern=off",
        # Bus 04: virtio-balloon-pci
        "-device", "virtio-balloon-pci,bus=rp4,disable-legacy=on,disable-modern=off",
        # Bus 05: virtio-rng-pci
        "-device", "virtio-rng-pci,bus=rp5,disable-legacy=on,disable-modern=off",
        # Bus 06: virtio-scsi-pci with CD-ROM on target 0 (must be skipped!) and GPT disk on target 1!
        "-device", "virtio-scsi-pci,id=scsi0,bus=rp6,disable-legacy=on,disable-modern=off",
        "-device", "scsi-cd,bus=scsi0.0,scsi-id=0",
        "-drive", f"if=none,format=raw,file={disk_path},id=hd0",
        "-device", "scsi-hd,bus=scsi0.0,scsi-id=1,drive=hd0",
    ]
    log_f = open(log_path, "wb")
    proc = subprocess.Popen(cmd, stdout=log_f, stderr=subprocess.STDOUT)
    return proc, log_f


def wait_ready(http_port: int, proc, log_path: str, timeout: float = 55.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            with open(log_path, "r", errors="replace") as f:
                tail = f.read()[-3000:]
            raise RuntimeError(f"Hetzner-mirror QEMU exited early (code={proc.returncode}):\n{tail}")
        try:
            st, body = http_req(http_port, "GET", "/health")
            if st == 200 and body.strip() == "ok":
                return
        except Exception:
            pass
        time.sleep(0.2)
    with open(log_path, "r", errors="replace") as f:
        tail = f.read()[-3000:]
    raise TimeoutError(f"Timed out waiting for Hetzner-mirror AlakirOS /health:\n{tail}")


def assert_hetzner_log(txt: str):
    assert "AlakirOS UEFI Boot Stub (BOOTAA64.EFI)" in txt, f"UEFI stub banner missing:\n{txt[:2000]}"
    assert "EL1: virtio-gpu-pci 640x480 console active (bar=" in txt, (
        f"VirtIO-GPU 640x480 console activation missing:\n{txt[:2500]}"
    )
    assert "rtc=uefi-rtc)" in txt, f"UEFI GetTime() RTC handoff missing:\n{txt[:2500]}"
    assert "virtio-scsi-pci ready (target=1, lun=0, logical_block=512B," in txt, (
        f"VirtIO-SCSI target=1 (skipping target=0 CD-ROM) missing:\n{txt[:3500]}"
    )
    assert "mode=gpt, base_block=12544," in txt, f"GPT ALAKIR-DATA not detected on SCSI disk:\n{txt[:3500]}"
    assert "mac=92:00:0a:d7:ee:fc, node=1, cluster=1" in txt, f"Bus-01 virtio-net MAC missing:\n{txt[:3500]}"
    assert "ALL SLICE 11 CHECKS PASSED (online_cpus=4," in txt, f"4-core clean shutdown missing:\n{txt[-1500:]}"


prefix_before = hash_range(vps_img, 0, PROTECTED_PREFIX_BYTES)
backup_before = hash_range(vps_img, BACKUP_GPT_OFFSET, BACKUP_GPT_BYTES)

print("==> Boot #1: Exact Hetzner CAX21 mirror (EDK2 UEFI + pcie-root-port Bus 1..6 + virtio-scsi + scsi-cd + scsi-hd)...", flush=True)
hp1, ap1 = free_port(), free_port()
log1 = f"{tmp_dir}/hetzner_boot1.log"
p1, lf1 = spawn_hetzner_mirror(vps_img, hp1, ap1, log1)
try:
    wait_ready(hp1, p1, log1)
    st, stor = https_mtls_req(ap1, "GET", "/admin/pg/storage")
    print(f"    Hetzner Boot #1 GET /admin/pg/storage -> {st} {stor.strip()!r}", flush=True)
    assert st == 200 and "wal_slots=254 " in stor

    st, b = https_mtls_req(ap1, "POST", "/admin/pg/sql", b"CREATE TABLE hetzner (id INT PRIMARY KEY, body TEXT)")
    assert st == 200, f"CREATE TABLE failed: {st} {b!r}"
    for i in range(1, 21):
        st, b = https_mtls_req(ap1, "POST", "/admin/pg/sql", f"INSERT INTO hetzner VALUES ({i}, 'cax21-scsi-{i}')".encode())
        assert st == 200, f"INSERT #{i} failed: {st} {b!r}"
    print("    Hetzner Boot #1 inserted 20 rows onto VirtIO-SCSI GPT ALAKIR-DATA!", flush=True)

    st, _ = http_req(hp1, "POST", "/shutdown")
    assert st == 200
    p1.wait(timeout=15)
finally:
    if p1.poll() is None:
        p1.kill()
    lf1.close()

with open(log1, "r", errors="replace") as f:
    assert_hetzner_log(f.read())
assert hash_range(vps_img, 0, PROTECTED_PREFIX_BYTES) == prefix_before, "GPT/FAT32 ESP modified on Boot #1!"
assert hash_range(vps_img, BACKUP_GPT_OFFSET, BACKUP_GPT_BYTES) == backup_before, "Backup GPT modified on Boot #1!"

print("==> Boot #2: Cold UEFI reboot on SAME VirtIO-SCSI GPT VPS disk...", flush=True)
hp2, ap2 = free_port(), free_port()
log2 = f"{tmp_dir}/hetzner_boot2.log"
p2, lf2 = spawn_hetzner_mirror(vps_img, hp2, ap2, log2)
try:
    wait_ready(hp2, p2, log2)
    st, rows = https_mtls_req(ap2, "POST", "/admin/pg/sql", b"SELECT id, body FROM hetzner ORDER BY id ASC")
    lines = [ln for ln in rows.strip().splitlines() if ln]
    print(f"    Hetzner Boot #2 SELECT hetzner -> {st}, rows={len(lines) - 1} (first={lines[1]!r}, last={lines[-1]!r})", flush=True)
    assert st == 200 and len(lines) == 21 and lines[1] == "1\tcax21-scsi-1" and lines[-1] == "20\tcax21-scsi-20"
    st, _ = http_req(hp2, "POST", "/shutdown")
    assert st == 200
    p2.wait(timeout=15)
finally:
    if p2.poll() is None:
        p2.kill()
    lf2.close()

with open(log2, "r", errors="replace") as f:
    assert_hetzner_log(f.read())
assert hash_range(vps_img, 0, PROTECTED_PREFIX_BYTES) == prefix_before, "GPT/FAT32 ESP modified on Boot #2!"
assert hash_range(vps_img, BACKUP_GPT_OFFSET, BACKUP_GPT_BYTES) == backup_before, "Backup GPT modified on Boot #2!"

# ==============================================================================================
# Boot #3: LIVE WIRE-LEVEL HETZNER `/32` + RFC 3442 OPTION 121 + ON-LINK GATEWAY `172.31.1.1`
# ==============================================================================================
# Uses QEMU `-netdev socket,connect=...` so Python acts as Hetzner's exact L2 gateway:
#   - Leases `78.18.39.44/32` with Option 1 = 255.255.255.255 and ONLY Option 121 (NO Option 3!)
#   - Answers AlakirOS's ARP probe for `172.31.1.1` with router MAC `fe:00:00:00:01:01`
#   - Probes AlakirOS with ARP WHO-HAS `78.18.39.44` from `172.31.1.1` and verifies ARP reply
#   - Sends ICMP Echo Request from `1.1.1.1` via router MAC and verifies ICMP Echo Reply via router MAC
#   - Performs a real TCP 3-way handshake + HTTP GET /health + POST /shutdown over the `/32` link!

import struct

GUEST_MAC = bytes.fromhex("92000ad7eefc")
GW_MAC = bytes.fromhex("fe0000000101")
GUEST_IP = bytes([78, 18, 39, 44])
GW_IP = bytes([172, 31, 1, 1])
EXT_IP = bytes([1, 1, 1, 1])


def ip_csum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    s = sum(struct.unpack(f"!{len(data)//2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def build_ipv4(proto: int, src: bytes, dst: bytes, payload: bytes, ident: int = 1) -> bytes:
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, 0, 64, proto, 0, src, dst)
    hdr = hdr[:10] + struct.pack("!H", ip_csum(hdr)) + hdr[12:]
    return hdr + payload


def build_udp(src_ip: bytes, dst_ip: bytes, sport: int, dport: int, payload: bytes) -> bytes:
    ulen = 8 + len(payload)
    udp = struct.pack("!HHHH", sport, dport, ulen, 0) + payload
    pseudo = struct.pack("!4s4sBBH", src_ip, dst_ip, 0, 17, ulen)
    c = ip_csum(pseudo + udp) or 0xFFFF
    return udp[:6] + struct.pack("!H", c) + udp[8:]


def build_tcp(src_ip: bytes, dst_ip: bytes, sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes = b"") -> bytes:
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, (5 << 4), flags, 65535, 0, 0) + payload
    pseudo = struct.pack("!4s4sBBH", src_ip, dst_ip, 0, 6, len(tcp))
    c = ip_csum(pseudo + tcp)
    return tcp[:16] + struct.pack("!H", c) + tcp[18:]


def build_arp(dst_mac: bytes, src_mac: bytes, op: int, sha: bytes, spa: bytes, tha: bytes, tpa: bytes) -> bytes:
    return dst_mac + src_mac + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + sha + spa + tha + tpa


def build_hetzner_dhcp(msg_type: int, xid: bytes, chaddr: bytes) -> bytes:
    # Bootp reply (op=2), yiaddr=78.18.39.44, siaddr=172.31.1.1
    bootp = bytearray(236)
    bootp[0] = 2
    bootp[1] = 1
    bootp[2] = 6
    bootp[4:8] = xid
    bootp[16:20] = GUEST_IP
    bootp[20:24] = GW_IP
    bootp[28:34] = chaddr
    opts = bytearray(b"\x63\x82\x53\x63")
    opts += bytes([53, 1, msg_type])              # DHCP Message Type (2=OFFER, 5=ACK)
    opts += bytes([54, 4]) + GW_IP                # Server Identifier
    opts += bytes([51, 4, 0, 1, 0x51, 0x80])      # Lease Time 86400s
    opts += bytes([1, 4, 255, 255, 255, 255])     # /32 Subnet Mask!
    # Decoy Option 3 Router (`192.0.2.1`) MUST be ignored per RFC 3442 when Option 121 is present!
    opts += bytes([3, 4, 192, 0, 2, 1])
    # Add >140 bytes of realistic cloud DHCP options (hostname, domain, NTP, vendor) BEFORE Option 121
    # to prove `xarxa`'s `dhcp-options-buf-size-512` never truncates Option 121!
    host_b = b"alakir-cax21-node1-hetzner-production.fsn1.example"
    opts += bytes([12, len(host_b)]) + host_b
    dom_b = b"fsn1.hetzner.cloud.internal.alakir.test"
    opts += bytes([15, len(dom_b)]) + dom_b
    opts += bytes([42, 12, 185, 12, 64, 1, 185, 12, 64, 2, 185, 12, 64, 3])  # NTP
    opts += bytes([6, 8, 185, 12, 64, 1, 185, 12, 64, 2])  # Hetzner DNS
    vendor_pad = b"hetzner-cloud-cax21-dhcp-options-padding-past-128-bytes-threshold"
    opts += bytes([43, len(vendor_pad)]) + vendor_pad
    # Option 121 (Classless Static Routes) placed AFTER >170 bytes of options:
    # 172.31.1.1/32 -> 0.0.0.0 (on-link) AND 0.0.0.0/0 -> 172.31.1.1
    opt121 = bytes([32, 172, 31, 1, 1, 0, 0, 0, 0, 0, 172, 31, 1, 1])
    opts += bytes([121, len(opt121)]) + opt121
    opts += bytes([255])
    payload = bytes(bootp) + bytes(opts)
    udp = build_udp(GW_IP, GUEST_IP, 67, 68, payload)
    ip = build_ipv4(17, GW_IP, GUEST_IP, udp)
    return GUEST_MAC + GW_MAC + b"\x08\x00" + ip


def send_frame(conn: socket.socket, frame: bytes):
    conn.sendall(struct.pack("!I", len(frame)) + frame)


def recv_exact(conn: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError("QEMU socket netdev closed")
        buf.extend(chunk)
    return bytes(buf)


def recv_frame(conn: socket.socket) -> bytes:
    (n,) = struct.unpack("!I", recv_exact(conn, 4))
    return recv_exact(conn, n)


print("==> Boot #3: Live wire-level Hetzner /32 + RFC 3442 Option 121 + 172.31.1.1 ARP + ICMP + TCP...", flush=True)
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
sock_port = srv.getsockname()[1]
srv.listen(1)
srv.settimeout(30.0)

log3 = f"{tmp_dir}/hetzner_boot3_slash32.log"
accel_args3 = ["-accel", "hvf", "-cpu", "host"] if accel == "hvf" else ["-accel", "tcg,thread=multi", "-cpu", "cortex-a72"]
cmd3 = [
    "qemu-system-aarch64",
    "-machine", "virt,gic-version=3",
    *accel_args3,
    "-smp", "4",
    "-m", "512M",
    "-nographic",
    "-drive", f"if=pflash,format=raw,readonly=on,file={edk2_code}",
    "-device", "virtio-gpu-pci,addr=0x1.0,disable-legacy=on,disable-modern=off",
    "-device", "pcie-root-port,id=rp1,bus=pcie.0,addr=0x2.0,multifunction=on,chassis=1",
    "-device", "pcie-root-port,id=rp2,bus=pcie.0,addr=0x2.1,chassis=2",
    "-device", "pcie-root-port,id=rp3,bus=pcie.0,addr=0x2.2,chassis=3",
    "-device", "pcie-root-port,id=rp4,bus=pcie.0,addr=0x2.3,chassis=4",
    "-device", "pcie-root-port,id=rp5,bus=pcie.0,addr=0x2.4,chassis=5",
    "-device", "pcie-root-port,id=rp6,bus=pcie.0,addr=0x2.5,chassis=6",
    "-device", "pci-serial,addr=0x4.0",
    "-netdev", f"socket,id=n0,connect=127.0.0.1:{sock_port}",
    "-device", "virtio-net-pci,bus=rp1,netdev=n0,mac=92:00:0a:d7:ee:fc,disable-legacy=on,disable-modern=off",
    "-device", "qemu-xhci,bus=rp2",
    "-device", "virtio-serial-pci,bus=rp3,disable-legacy=on,disable-modern=off",
    "-device", "virtio-balloon-pci,bus=rp4,disable-legacy=on,disable-modern=off",
    "-device", "virtio-rng-pci,bus=rp5,disable-legacy=on,disable-modern=off",
    "-device", "virtio-scsi-pci,id=scsi0,bus=rp6,disable-legacy=on,disable-modern=off",
    "-device", "scsi-cd,bus=scsi0.0,scsi-id=0",
    "-drive", f"if=none,format=raw,file={vps_img},id=hd0",
    "-device", "scsi-hd,bus=scsi0.0,scsi-id=1,drive=hd0",
]
lf3 = open(log3, "wb")
p3 = subprocess.Popen(cmd3, stdout=lf3, stderr=subprocess.STDOUT)
conn3 = None
try:
    conn3, _ = srv.accept()
    conn3.settimeout(25.0)
    got_dhcp_ack = False
    got_gw_arp_probe = False
    got_guest_arp_reply = False
    got_icmp_reply = False
    tcp_stage = "none"  # none -> syn_sent -> est_health -> health_done -> syn_shut -> shut_done
    sport_h = 45678
    sport_s = 45679
    c_seq = 1000
    s_seq = 0
    http_rx = bytearray()
    deadline = time.time() + 45.0

    while time.time() < deadline and tcp_stage != "shut_done":
        frame = recv_frame(conn3)
        if len(frame) < 14:
            continue
        dst_m, src_m = frame[0:6], frame[6:12]
        etype = struct.unpack("!H", frame[12:14])[0]

        # 1. ARP frames from guest
        if etype == 0x0806 and len(frame) >= 42:
            op = struct.unpack("!H", frame[20:22])[0]
            sha, spa, tha, tpa = frame[22:28], frame[28:32], frame[32:38], frame[38:42]
            if op == 1 and spa == GUEST_IP and tpa == GW_IP:
                got_gw_arp_probe = True
                # Answer guest's ARP WHO-HAS 172.31.1.1
                send_frame(conn3, build_arp(GUEST_MAC, GW_MAC, 2, GW_MAC, GW_IP, GUEST_MAC, GUEST_IP))
                # Inject a spoofed ARP Reply with wrong target IP (10.99.99.99) + bogus opcode (3)
                # from attacker MAC `de:ad:be:ef:00:01` claiming spa=172.31.1.1 — MUST be ignored!
                evil_mac = bytes.fromhex("deadbeef0001")
                send_frame(conn3, build_arp(b"\xff" * 6, evil_mac, 2, evil_mac, GW_IP, b"\xff" * 6, bytes([10, 99, 99, 99])))
                send_frame(conn3, build_arp(GUEST_MAC, evil_mac, 3, evil_mac, GW_IP, GUEST_MAC, GUEST_IP))
                # Now probe guest with ARP WHO-HAS 78.18.39.44 from 172.31.1.1!
                send_frame(conn3, build_arp(b"\xff" * 6, GW_MAC, 1, GW_MAC, GW_IP, b"\x00" * 6, GUEST_IP))
            elif op == 2 and sha == GUEST_MAC and spa == GUEST_IP and tpa == GW_IP:
                got_guest_arp_reply = True
                if not got_icmp_reply:
                    # Send ICMP Echo Request from external internet 1.1.1.1 via GW_MAC!
                    icmp = struct.pack("!BBHHH", 8, 0, 0, 0x1234, 1) + b"hetzner-slash32"
                    icmp = icmp[:2] + struct.pack("!H", ip_csum(icmp)) + icmp[4:]
                    ip = build_ipv4(1, EXT_IP, GUEST_IP, icmp, ident=7)
                    send_frame(conn3, GUEST_MAC + GW_MAC + b"\x08\x00" + ip)
            continue

        if etype != 0x0800 or len(frame) < 34:
            continue
        ihl = (frame[14] & 0x0F) * 4
        proto = frame[23]
        ip_src, ip_dst = frame[26:30], frame[30:34]
        l4 = frame[14 + ihl:]

        # 2. DHCP DISCOVER / REQUEST
        if proto == 17 and len(l4) >= 8 + 240:
            sp, dp = struct.unpack("!HH", l4[:4])
            if sp == 68 and dp == 67:
                bootp = l4[8:]
                xid = bootp[4:8]
                chaddr = bootp[28:34]
                opts = bootp[240:]
                i, mtype = 0, 0
                while i < len(opts) and opts[i] != 255:
                    if opts[i] == 0:
                        i += 1
                        continue
                    code, ln = opts[i], opts[i + 1]
                    if code == 53 and ln == 1:
                        mtype = opts[i + 2]
                    i += 2 + ln
                if mtype == 1:
                    send_frame(conn3, build_hetzner_dhcp(2, xid, chaddr))
                elif mtype == 3:
                    send_frame(conn3, build_hetzner_dhcp(5, xid, chaddr))
                    got_dhcp_ack = True
            continue

        # 3. ICMP Echo Reply from 78.18.39.44 -> 1.1.1.1 routed to GW_MAC!
        if proto == 1 and ip_src == GUEST_IP and ip_dst == EXT_IP and len(l4) >= 8 and l4[0] == 0:
            assert dst_m == GW_MAC, f"ICMP reply sent to wrong dst MAC {dst_m.hex()} (expected GW_MAC)"
            got_icmp_reply = True
            print("    Hetzner /32 ICMP Echo Reply received via GW MAC fe:00:00:00:01:01!", flush=True)
            # Start TCP GET /health from 1.1.1.1:45678 -> 78.18.39.44:8080
            syn = build_tcp(EXT_IP, GUEST_IP, sport_h, 8080, c_seq, 0, 0x02)
            send_frame(conn3, GUEST_MAC + GW_MAC + b"\x08\x00" + build_ipv4(6, EXT_IP, GUEST_IP, syn, ident=8))
            tcp_stage = "syn_sent"
            continue

        # 4. TCP over /32 link routed via GW_MAC!
        if proto == 6 and ip_src == GUEST_IP and ip_dst == EXT_IP and len(l4) >= 20:
            assert dst_m == GW_MAC, f"TCP segment sent to wrong dst MAC {dst_m.hex()} (expected GW_MAC)"
            sp, dp, seq, ack, off_b, flags = struct.unpack("!HHIIBB", l4[:14])
            data = l4[(off_b >> 4) * 4:]
            if tcp_stage == "syn_sent" and dp == sport_h and (flags & 0x12) == 0x12:
                c_seq += 1
                s_seq = seq + 1
                req = b"GET /health HTTP/1.1\r\nHost: 78.18.39.44\r\nConnection: close\r\n\r\n"
                seg = build_tcp(EXT_IP, GUEST_IP, sport_h, 8080, c_seq, s_seq, 0x18, req)
                send_frame(conn3, GUEST_MAC + GW_MAC + b"\x08\x00" + build_ipv4(6, EXT_IP, GUEST_IP, seg, ident=9))
                c_seq += len(req)
                tcp_stage = "est_health"
            elif tcp_stage == "est_health" and dp == sport_h and data:
                http_rx.extend(data)
                s_seq = seq + len(data)
                ack_seg = build_tcp(EXT_IP, GUEST_IP, sport_h, 8080, c_seq, s_seq, 0x10)
                send_frame(conn3, GUEST_MAC + GW_MAC + b"\x08\x00" + build_ipv4(6, EXT_IP, GUEST_IP, ack_seg, ident=10))
                if b"200 OK" in http_rx and b"ok" in http_rx:
                    print(f"    Hetzner /32 HTTP GET /health -> {bytes(http_rx).splitlines()[0]!r} via GW MAC!", flush=True)
                    # Now send POST /shutdown over /32 link!
                    c_seq = 5000
                    syn2 = build_tcp(EXT_IP, GUEST_IP, sport_s, 8080, c_seq, 0, 0x02)
                    send_frame(conn3, GUEST_MAC + GW_MAC + b"\x08\x00" + build_ipv4(6, EXT_IP, GUEST_IP, syn2, ident=11))
                    http_rx.clear()
                    tcp_stage = "syn_shut"
            elif tcp_stage == "syn_shut" and dp == sport_s and (flags & 0x12) == 0x12:
                c_seq += 1
                s_seq = seq + 1
                req = b"POST /shutdown HTTP/1.1\r\nHost: 78.18.39.44\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                seg = build_tcp(EXT_IP, GUEST_IP, sport_s, 8080, c_seq, s_seq, 0x18, req)
                send_frame(conn3, GUEST_MAC + GW_MAC + b"\x08\x00" + build_ipv4(6, EXT_IP, GUEST_IP, seg, ident=12))
                c_seq += len(req)
                tcp_stage = "est_shut"
            elif tcp_stage == "est_shut" and dp == sport_s and data:
                http_rx.extend(data)
                s_seq = seq + len(data)
                ack_seg = build_tcp(EXT_IP, GUEST_IP, sport_s, 8080, c_seq, s_seq, 0x10)
                send_frame(conn3, GUEST_MAC + GW_MAC + b"\x08\x00" + build_ipv4(6, EXT_IP, GUEST_IP, ack_seg, ident=13))
                if b"200 OK" in http_rx and b"bye" in http_rx:
                    tcp_stage = "shut_done"

    assert got_dhcp_ack, "Guest never completed /32 DHCP handshake"
    assert got_gw_arp_probe, "Guest never sent ARP WHO-HAS 172.31.1.1"
    assert got_guest_arp_reply, "Guest never answered ARP WHO-HAS 78.18.39.44 from 172.31.1.1"
    assert got_icmp_reply, "Guest never sent ICMP Echo Reply over /32 gateway"
    assert tcp_stage == "shut_done", f"Guest never completed HTTP /health + /shutdown over /32 (stage={tcp_stage})"
    p3.wait(timeout=15)
finally:
    if conn3 is not None:
        conn3.close()
    srv.close()
    if p3.poll() is None:
        p3.kill()
    lf3.close()

with open(log3, "r", errors="replace") as f:
    txt3 = f.read()
assert_hetzner_log(txt3)
assert "on-link /32 gateway 172.31.1.1 configured (Option 121 / ARP shim active)" in txt3, txt3[-2500:]
assert "resolved on-link gateway 172.31.1.1 -> fe:00:00:00:01:01" in txt3, txt3[-2500:]
assert "dhcpv4 up ip=78.18.39.44/32," in txt3, txt3[-2500:]

# ==============================================================================
# Boot #4 (Slice 27): Real Cloud 3-Node Cluster Config (`ALAKIR_NODE_ID=2`,
# `ALAKIR_CLUSTER_SIZE=3`, `ALAKIR_PEER_ADDRS`) over live Hetzner `/32` wire!
# Proves authoritative EL1 -> supervisor -> tlsd & netd `boot_cfg`, `/32` GW ARP
# gating, `:9000` source-IP allowlist (drops unauthorized `EXT_IP`, accepts
# authorized `PEER1_IP`), and real outbound TCP SYNs to BOTH remote peers routed
# via `fe:00:00:00:01:01` (with ZERO SYNs to self or `10.0.2.2`).
# ==============================================================================
print("==> Boot #4: Slice 27 Cloud 3-Node Cluster Config over live Hetzner /32 wire...", flush=True)
cluster_tdir = f"{tmp_dir}/slice27-target"
test_bin_dir = os.path.dirname(os.path.abspath(kernel_elf))
peer_addrs_cfg = "1=198.51.100.1:9000,2=78.18.39.44:9000,3=198.51.100.3:9000"
cenv = os.environ.copy()
cenv.update({
    "RUSTC_WRAPPER": "",
    "CARGO_TARGET_DIR": cluster_tdir,
    "CARGO_BUILD_BUILD_DIR": f"{cluster_tdir}/build-dir",
    "ALAKIR_PEER_ADDRS": peer_addrs_cfg,
})
subprocess.run(
    [
        "cargo", "build", "--manifest-path", f"{root_dir}/Cargo.toml", "--offline",
        "--target", "aarch64-unknown-none", "--release", "-p", "alakir-netd", "--features", "test-hooks",
    ],
    check=True,
    env=cenv,
    stdout=subprocess.DEVNULL,
)
cluster_netd = f"{cluster_tdir}/aarch64-unknown-none/release/alakir-netd"
kenv = cenv.copy()
kenv.update({
    "ALAKIR_INIT_ELF": f"{test_bin_dir}/alakir-init",
    "ALAKIR_SUPERVISOR_ELF": f"{test_bin_dir}/alakir-supervisor",
    "ALAKIR_BLKD_ELF": f"{test_bin_dir}/alakir-blkd",
    "ALAKIR_CLIENT_ELF": f"{test_bin_dir}/alakir-client",
    "ALAKIR_NETD_ELF": cluster_netd,
    "ALAKIR_WASM_SYS_ELF": f"{test_bin_dir}/alakir-wasm-sys",
    "ALAKIR_TLSD_ELF": f"{test_bin_dir}/alakir-tlsd",
    "ALAKIR_WASM_WORKER_ELF": f"{test_bin_dir}/alakir-wasm-worker",
    "ALAKIR_INGRESSD_ELF": f"{test_bin_dir}/alakir-ingressd",
    "ALAKIR_NODE_ID": "2",
    "ALAKIR_CLUSTER_SIZE": "3",
    "ALAKIR_CLUSTER_MACS": "",
})
subprocess.run(
    [
        "cargo", "build", "--manifest-path", f"{root_dir}/Cargo.toml", "--offline",
        "--target", "aarch64-unknown-none", "--release", "-p", "alakir-kernel", "--features", "test-hooks",
    ],
    check=True,
    env=kenv,
    stdout=subprocess.DEVNULL,
)
cluster_kernel = f"{cluster_tdir}/aarch64-unknown-none/release/alakir-kernel"
cluster_img = f"{tmp_dir}/hetzner-cax21-cluster.img"
subprocess.run(
    [
        f"{root_dir}/scripts/build-vps-image.sh",
        "--kernel", cluster_kernel,
        "--out", cluster_img,
        "--size-mib", "128",
        "--esp-mib", "48",
        "--skip-uefi-build",
    ],
    check=True,
    stdout=subprocess.DEVNULL,
)

PEER1_IP = bytes([198, 51, 100, 1])
PEER3_IP = bytes([198, 51, 100, 3])
SLIRP_GW_IP = bytes([10, 0, 2, 2])

srv4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv4.bind(("127.0.0.1", 0))
sock_port4 = srv4.getsockname()[1]
srv4.listen(1)
srv4.settimeout(30.0)

log4 = f"{tmp_dir}/hetzner_boot4_cluster.log"
lf4 = open(log4, "w")
cmd4 = [
    "qemu-system-aarch64",
    "-machine", "virt,gic-version=3",
    *accel_args3,
    "-smp", "2",
    "-m", "512M",
    "-nographic",
    "-no-reboot",
    "-drive", f"if=pflash,format=raw,readonly=on,file={edk2_code}",
    "-device", "virtio-gpu-pci,addr=0x1.0,disable-legacy=on,disable-modern=off",
    "-device", "pcie-root-port,id=rp1,bus=pcie.0,addr=0x2.0,multifunction=on,chassis=1",
    "-device", "pcie-root-port,id=rp5,bus=pcie.0,addr=0x2.4,chassis=5",
    "-device", "pcie-root-port,id=rp6,bus=pcie.0,addr=0x2.5,chassis=6",
    "-netdev", f"socket,id=n0,connect=127.0.0.1:{sock_port4}",
    "-device", "virtio-net-pci,bus=rp1,netdev=n0,mac=92:00:0a:d7:ee:fc,disable-legacy=on,disable-modern=off",
    "-device", "virtio-rng-pci,bus=rp5,disable-legacy=on,disable-modern=off",
    "-device", "virtio-scsi-pci,id=scsi0,bus=rp6,disable-legacy=on,disable-modern=off",
    "-drive", f"if=none,format=raw,file={cluster_img},id=hd0",
    "-device", "scsi-hd,bus=scsi0.0,scsi-id=1,drive=hd0",
]
p4 = subprocess.Popen(cmd4, stdout=lf4, stderr=subprocess.STDOUT)
conn4 = None
try:
    conn4, _ = srv4.accept()
    conn4.settimeout(25.0)
    saw_peer_syns = set()
    got_gw_arp4 = False
    sent_peer_in_probes = False
    got_peer1_synack = False
    shut4_stage = "wait_peers"
    c_seq4, s_seq4 = 7000, 0
    sport4 = 45690
    sport_unauth = 45691
    sport_peer1 = 45692
    http_rx4 = bytearray()
    deadline4 = time.time() + 45.0
    while time.time() < deadline4 and shut4_stage != "shut_done":
        if p4.poll() is not None:
            break
        if not select.select([conn4], [], [], 0.5)[0]:
            continue
        frame = recv_frame(conn4)
        if frame is None:
            break
        if len(frame) < 14:
            continue
        dst_m, src_m, etype = frame[0:6], frame[6:12], struct.unpack("!H", frame[12:14])[0]
        if etype == 0x0806 and len(frame) >= 42:
            op = struct.unpack("!H", frame[20:22])[0]
            sha, spa, tpa = frame[22:28], frame[28:32], frame[38:42]
            if op == 1 and tpa == GW_IP and spa == GUEST_IP:
                got_gw_arp4 = True
                send_frame(conn4, build_arp(src_m, GW_MAC, 2, GW_MAC, GW_IP, sha, spa))
            continue
        if etype != 0x0800 or len(frame) < 34:
            continue
        ihl = (frame[14] & 0x0F) * 4
        proto = frame[23]
        ip_src, ip_dst = frame[26:30], frame[30:34]
        l4 = frame[14 + ihl:]
        if proto == 17 and len(l4) >= 8 + 240:
            sp, dp = struct.unpack("!HH", l4[:4])
            if sp == 68 and dp == 67:
                bootp = l4[8:]
                xid, chaddr, opts = bootp[4:8], bootp[28:34], bootp[240:]
                i, mtype = 0, 0
                while i < len(opts) and opts[i] != 255:
                    if opts[i] == 0:
                        i += 1
                        continue
                    code, ln = opts[i], opts[i + 1]
                    if code == 53 and ln == 1:
                        mtype = opts[i + 2]
                    i += 2 + ln
                if mtype == 1:
                    send_frame(conn4, build_hetzner_dhcp(2, xid, chaddr))
                elif mtype == 3:
                    send_frame(conn4, build_hetzner_dhcp(5, xid, chaddr))
            continue
        if proto == 6 and ip_src == GUEST_IP and len(l4) >= 20:
            sp, dp, seq, ack, off_b, flags = struct.unpack("!HHIIBB", l4[:14])
            data = l4[(off_b >> 4) * 4:]
            # Audit EVERY outbound TCP SYN (no port pre-filter!) so leaked SLIRP 10.0.2.2 SYNs cannot escape.
            if (flags & 0x12) == 0x02:
                assert got_gw_arp4, "PeerOut sent TCP SYN before /32 on-link GW ARP resolved!"
                assert dst_m == GW_MAC, f"PeerOut SYN sent to wrong MAC {dst_m.hex()}"
                assert ip_dst != GUEST_IP, "Node 2 tried to connect PeerOut to itself!"
                assert ip_dst != SLIRP_GW_IP, f"Node 2 leaked PeerOut SYN to QEMU 10.0.2.2:{dp}!"
                assert dp == 9000, f"Unexpected outbound TCP SYN port {dp} to {list(ip_dst)}"
                assert ip_dst in (PEER1_IP, PEER3_IP), f"Unexpected PeerOut target {list(ip_dst)}"
                saw_peer_syns.add(ip_dst)
                if not sent_peer_in_probes and saw_peer_syns == {PEER1_IP, PEER3_IP}:
                    sent_peer_in_probes = True
                    print("    Slice 27 /32 PeerOut TCP SYNs verified to BOTH 198.51.100.1:9000 and 198.51.100.3:9000 via GW MAC!", flush=True)
                    # Probe :9000 inbound source-IP allowlist:
                    # 1) Unauthorized EXT_IP (1.1.1.1) MUST be dropped silently (no SYN|ACK)!
                    syn_unauth = build_tcp(EXT_IP, GUEST_IP, sport_unauth, 9000, 9100, 0, 0x02)
                    send_frame(conn4, GUEST_MAC + GW_MAC + b"\x08\x00" + build_ipv4(6, EXT_IP, GUEST_IP, syn_unauth, ident=18))
                    # 2) Authorized PEER1_IP (198.51.100.1) MUST receive SYN|ACK via GW_MAC!
                    syn_p1 = build_tcp(PEER1_IP, GUEST_IP, sport_peer1, 9000, 9200, 0, 0x02)
                    send_frame(conn4, GUEST_MAC + GW_MAC + b"\x08\x00" + build_ipv4(6, PEER1_IP, GUEST_IP, syn_p1, ident=19))
            elif sp == 9000 and (flags & 0x12) == 0x12:
                assert ip_dst != EXT_IP, "Unauthorized EXT_IP received SYN|ACK on :9000 (allowlist bypassed)!"
                if ip_dst == PEER1_IP and dp == sport_peer1 and not got_peer1_synack:
                    assert dst_m == GW_MAC, f"PeerIn SYN|ACK sent to wrong MAC {dst_m.hex()}"
                    got_peer1_synack = True
                    print("    Slice 27 :9000 inbound allowlist verified (1.1.1.1 dropped, 198.51.100.1 SYN|ACK ok)!", flush=True)
                    syn_s = build_tcp(EXT_IP, GUEST_IP, sport4, 8080, c_seq4, 0, 0x02)
                    send_frame(conn4, GUEST_MAC + GW_MAC + b"\x08\x00" + build_ipv4(6, EXT_IP, GUEST_IP, syn_s, ident=20))
                    shut4_stage = "syn_shut"
            elif ip_dst == EXT_IP and dp == sport4:
                assert dst_m == GW_MAC, f"Shutdown TCP segment sent to wrong MAC {dst_m.hex()}"
                if shut4_stage == "syn_shut" and (flags & 0x12) == 0x12:
                    c_seq4 += 1
                    s_seq4 = seq + 1
                    req = b"POST /shutdown HTTP/1.1\r\nHost: 78.18.39.44\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    seg = build_tcp(EXT_IP, GUEST_IP, sport4, 8080, c_seq4, s_seq4, 0x18, req)
                    send_frame(conn4, GUEST_MAC + GW_MAC + b"\x08\x00" + build_ipv4(6, EXT_IP, GUEST_IP, seg, ident=21))
                    c_seq4 += len(req)
                    shut4_stage = "est_shut"
                elif shut4_stage == "est_shut" and data:
                    http_rx4.extend(data)
                    s_seq4 = seq + len(data)
                    ack_seg = build_tcp(EXT_IP, GUEST_IP, sport4, 8080, c_seq4, s_seq4, 0x10)
                    send_frame(conn4, GUEST_MAC + GW_MAC + b"\x08\x00" + build_ipv4(6, EXT_IP, GUEST_IP, ack_seg, ident=22))
                    if b"200 OK" in http_rx4 and b"bye" in http_rx4:
                        shut4_stage = "shut_done"

    assert saw_peer_syns == {PEER1_IP, PEER3_IP}, f"Missing PeerOut SYNs: saw={saw_peer_syns}"
    assert got_peer1_synack, "Authorized PEER1_IP never received SYN|ACK on :9000"
    assert shut4_stage == "shut_done", f"Boot #4 shutdown incomplete (stage={shut4_stage})"
    assert p4.wait(timeout=15) == 0, "Boot #4 QEMU exited non-zero"
finally:
    if conn4 is not None:
        conn4.close()
    srv4.close()
    if p4.poll() is None:
        p4.kill()
    lf4.close()

with open(log4, "r", errors="replace") as f:
    txt4 = f.read()
assert "EL1: trusted cluster identity derived from PCI NIC (node=2, cluster=3)" in txt4, txt4[:3500]
assert "EL0[tlsd]: mTLS PKI loaded (node-2.alakir.internal, cluster=3," in txt4, txt4[:4500]
assert "EL0[netd]: virtio-net-pci ready in ring 3 (mac=92:00:0a:d7:ee:fc, node=2, cluster=3)" in txt4, txt4[:4500]
assert "EL0[netd]: cluster peer mesh configured (mode=static-addrs, n1=198.51.100.1:9000, n2=78.18.39.44:9000, n3=198.51.100.3:9000)" in txt4, txt4[:4500]
assert "WARN local dhcpv4" not in txt4, f"Unexpected local IP warning in Boot #4:\n{txt4}"
assert ":9000 (mTLS peer)" in txt4, txt4[-2500:]
assert "ALL SLICE 11 CHECKS PASSED (online_cpus=2," in txt4, txt4[-1500:]

print("==> PASS: Slice 25-27 Exact Hetzner CAX21 Mirror (UEFI + PCIe Buses 1..6 + VirtIO-SCSI + VirtIO-GPU + /32 Option-121 ARP/ICMP/TCP + 3-Node Cloud Cluster PeerOut) verified!", flush=True)
PY
