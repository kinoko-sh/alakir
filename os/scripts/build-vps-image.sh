#!/usr/bin/env bash
set -euo pipefail

# Build a bootable ARM64 UEFI GPT VPS disk image (`alakir-vps.img`) with zero Linux tools:
#   - Partition 1 (FAT32 EFI System Partition):
#       /EFI/BOOT/BOOTAA64.EFI  (AlakirOS zero-alloc AArch64 UEFI boot stub)
#       /EFI/ALAKIR/KERNEL.ELF  (AlakirOS EL1/EL0 microkernel + embedded EL0 services)
#   - Partition 2 (AlakirOS Data Partition, GUID 414C414B-4952-4F53-8441-544150415254):
#       4 KiB-aligned raw storage for core-raft + mini-neon WAL/superblocks
#
# Usage:
#   ./os/scripts/build-vps-image.sh [--kernel PATH] [--out PATH] [--size-mib 128] [--esp-mib 48]

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}"
KERNEL_ELF="$TARGET_DIR/aarch64-unknown-none/release/alakir-kernel"
OUT_IMG="$TARGET_DIR/alakir-vps.img"
SIZE_MIB=128
ESP_MIB=48
SKIP_UEFI_BUILD=0

need_arg() {
    if [ "$2" -lt 2 ]; then
        echo "missing value for $1" >&2
        exit 2
    fi
}

while [ $# -gt 0 ]; do
    case "$1" in
        --kernel) need_arg "$1" $#; KERNEL_ELF="$2"; shift 2 ;;
        --out) need_arg "$1" $#; OUT_IMG="$2"; shift 2 ;;
        --size-mib) need_arg "$1" $#; SIZE_MIB="$2"; shift 2 ;;
        --esp-mib) need_arg "$1" $#; ESP_MIB="$2"; shift 2 ;;
        --skip-uefi-build) SKIP_UEFI_BUILD=1; shift 1 ;;
        *) echo "unknown arg: $1" >&2; exit 2 ;;
    esac
done

UEFI_EFI="$TARGET_DIR/aarch64-unknown-uefi/release/alakir-uefi-boot.efi"

if [ "$SKIP_UEFI_BUILD" -eq 0 ]; then
    echo "==> Building BOOTAA64.EFI (aarch64-unknown-uefi --release --offline)..."
    RUSTC_WRAPPER="" \
    CARGO_TARGET_DIR="$TARGET_DIR" \
    CARGO_BUILD_BUILD_DIR="$TARGET_DIR/build-dir" \
    cargo build \
        --manifest-path "$ROOT_DIR/crates/alakir-uefi-boot/Cargo.toml" \
        --target aarch64-unknown-uefi \
        --release \
        --offline
fi

if [ ! -f "$UEFI_EFI" ]; then
    echo "missing UEFI stub: $UEFI_EFI" >&2
    exit 1
fi
if [ ! -f "$KERNEL_ELF" ]; then
    echo "missing kernel ELF: $KERNEL_ELF (build via ./os/scripts/test-qemu.sh first)" >&2
    exit 1
fi

echo "==> Packaging GPT + FAT32 ESP VPS image ($OUT_IMG, total=${SIZE_MIB}MiB, esp=${ESP_MIB}MiB)..."
python3 - "$UEFI_EFI" "$KERNEL_ELF" "$OUT_IMG" "$SIZE_MIB" "$ESP_MIB" <<'PY'
import math
import os
import struct
import sys
import zlib

efi_path, kernel_path, out_path, size_mib_s, esp_mib_s = sys.argv[1:6]
size_mib = int(size_mib_s)
esp_mib = int(esp_mib_s)

# FAT32 spec requires >= 65,525 clusters (with 512 B/cluster, >= 36 MiB guarantees FAT32).
assert esp_mib >= 36, f"ESP must be >= 36 MiB for spec-compliant FAT32, got {esp_mib}"
assert size_mib >= esp_mib + 16, f"total size ({size_mib} MiB) must exceed ESP ({esp_mib} MiB) + 16 MiB"

with open(efi_path, "rb") as f:
    efi_bytes = f.read()
with open(kernel_path, "rb") as f:
    kernel_bytes = f.read()

assert len(efi_bytes) >= 512 and efi_bytes[:2] == b"MZ", "BOOTAA64.EFI is not a PE32+ executable"

# Validate KERNEL.ELF matches BOOTAA64.EFI's exact load invariants at image-build time!
MAX_KERNEL_ELF_FILE_BYTES = 32 * 1024 * 1024
KERNEL_LOAD_BASE = 0x4008_0000
KERNEL_LOAD_LIMIT = 0x4400_0000
assert 64 <= len(kernel_bytes) <= MAX_KERNEL_ELF_FILE_BYTES, (
    f"KERNEL.ELF size {len(kernel_bytes)} out of bounds (64..={MAX_KERNEL_ELF_FILE_BYTES})"
)
assert kernel_bytes[0:4] == b"\x7fELF" and kernel_bytes[4] == 2 and kernel_bytes[5] == 1 and kernel_bytes[6] == 1, (
    "KERNEL.ELF must be 64-bit little-endian ELF v1"
)
e_type, e_machine, e_version, e_entry, e_phoff = struct.unpack_from("<HHIQQ", kernel_bytes, 16)
e_phentsize, e_phnum = struct.unpack_from("<HH", kernel_bytes, 54)
assert e_type == 2 and e_machine == 183 and e_version == 1, (
    f"KERNEL.ELF must be AArch64 ET_EXEC, got type={e_type} machine={e_machine}"
)
assert e_entry == KERNEL_LOAD_BASE, f"KERNEL.ELF e_entry {e_entry:#x} != {KERNEL_LOAD_BASE:#x}"
assert e_phentsize >= 56 and 1 <= e_phnum <= 64 and e_phoff + e_phnum * e_phentsize <= len(kernel_bytes)
load_segs = 0
for i in range(e_phnum):
    off = e_phoff + i * e_phentsize
    p_type, p_flags, p_offset, _p_vaddr, p_paddr, p_filesz, p_memsz = struct.unpack_from("<IIQQQQQ", kernel_bytes, off)
    if p_type != 1 or p_memsz == 0:
        continue
    assert (p_flags & 3) != 3, f"KERNEL.ELF PT_LOAD {i} violates W^X (PF_W|PF_X)"
    assert p_filesz <= p_memsz and p_offset + p_filesz <= len(kernel_bytes)
    assert p_paddr >= KERNEL_LOAD_BASE and p_paddr + p_memsz <= KERNEL_LOAD_LIMIT, (
        f"KERNEL.ELF PT_LOAD {i} [{p_paddr:#x}..{p_paddr + p_memsz:#x}) out of load range"
    )
    load_segs += 1
assert 1 <= load_segs <= 16, f"KERNEL.ELF PT_LOAD count {load_segs} out of bounds (1..=16)"

EFI_SYSTEM_PART_GUID = bytes([
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
    0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
])
ALAKIR_DATA_PART_GUID = bytes([
    0x4B, 0x41, 0x4C, 0x41, 0x52, 0x49, 0x53, 0x4F,
    0x84, 0x41, 0x54, 0x41, 0x50, 0x41, 0x52, 0x54,
])

SECTOR = 512
FAT_DATE_1980_01_01 = 0x0021  # Valid Microsoft FAT32 date (year=0 -> 1980, month=1, day=1)
total_bytes = size_mib * 1024 * 1024
total_sectors = total_bytes // SECTOR
esp_first_lba = 2048  # 1 MiB aligned
esp_sectors = (esp_mib * 1024 * 1024) // SECTOR
esp_last_lba = esp_first_lba + esp_sectors - 1
data_first_lba = ((esp_last_lba + 1 + 7) // 8) * 8  # 4 KiB aligned
data_last_lba = ((total_sectors - 34) // 8) * 8 - 1
assert data_last_lba > data_first_lba + 512, "data partition too small"


def crc32_ieee(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def dir_entry(name83: bytes, attr: int, first_cluster: int, size: int) -> bytes:
    assert len(name83) == 11
    e = bytearray(32)
    e[0:11] = name83
    e[11] = attr
    struct.pack_into("<HHH", e, 14, 0, FAT_DATE_1980_01_01, FAT_DATE_1980_01_01)
    struct.pack_into("<H", e, 20, (first_cluster >> 16) & 0xFFFF)
    struct.pack_into("<HH", e, 22, 0, FAT_DATE_1980_01_01)
    struct.pack_into("<H", e, 26, first_cluster & 0xFFFF)
    struct.pack_into("<I", e, 28, size)
    return bytes(e)


# Build FAT32 filesystem inside ESP partition (512 B/sector, 1 sector/cluster).
rsvd_sectors = 32
num_fats = 2
fat_sectors = math.ceil((esp_sectors - rsvd_sectors + 2) / 130)
while fat_sectors * 128 < (esp_sectors - rsvd_sectors - num_fats * fat_sectors) + 2:
    fat_sectors += 1
data_start_sec = rsvd_sectors + num_fats * fat_sectors
cluster_count = esp_sectors - data_start_sec
assert cluster_count >= 65525, f"FAT32 requires >= 65525 clusters, got {cluster_count}"

fat = [0] * (fat_sectors * 128)
fat[0] = 0x0FFFFFF8
fat[1] = 0x0FFFFFFF
EOC = 0x0FFFFFFF

fat[2] = EOC
fat[3] = EOC
fat[4] = EOC
fat[5] = EOC
next_clus = 6


def alloc_file(data: bytes) -> tuple[int, list[int]]:
    global next_clus
    if not data:
        return 0, []
    n_clus = (len(data) + SECTOR - 1) // SECTOR
    assert next_clus + n_clus <= cluster_count + 2, "ESP out of space for kernel/stub"
    start = next_clus
    chain = list(range(start, start + n_clus))
    for i, c in enumerate(chain):
        fat[c] = chain[i + 1] if i + 1 < len(chain) else EOC
    next_clus += n_clus
    return start, chain


efi_clus, _ = alloc_file(efi_bytes)
kern_clus, _ = alloc_file(kernel_bytes)
free_clusters = (cluster_count + 2) - next_clus
nxt_free = 0xFFFFFFFF if free_clusters == 0 else next_clus


def pad_sector(b: bytes) -> bytes:
    assert len(b) <= SECTOR
    return b + b"\x00" * (SECTOR - len(b))


root_dir = pad_sector(
    dir_entry(b"ALAKIR ESP ", 0x08, 0, 0)
    + dir_entry(b"EFI        ", 0x10, 3, 0)
)
efi_dir = pad_sector(
    dir_entry(b".          ", 0x10, 3, 0)
    + dir_entry(b"..         ", 0x10, 0, 0)
    + dir_entry(b"BOOT       ", 0x10, 4, 0)
    + dir_entry(b"ALAKIR     ", 0x10, 5, 0)
)
boot_dir = pad_sector(
    dir_entry(b".          ", 0x10, 4, 0)
    + dir_entry(b"..         ", 0x10, 3, 0)
    + dir_entry(b"BOOTAA64EFI", 0x20, efi_clus, len(efi_bytes))
)
alakir_dir = pad_sector(
    dir_entry(b".          ", 0x10, 5, 0)
    + dir_entry(b"..         ", 0x10, 3, 0)
    + dir_entry(b"KERNEL  ELF", 0x20, kern_clus, len(kernel_bytes))
)

# FAT32 BPB (sector 0), FSInfo (sector 1), and Boot Sector 2 trailer (0x55AA)
bpb = bytearray(SECTOR)
bpb[0:3] = b"\xEB\x58\x90"
bpb[3:11] = b"ALAKIROS"
struct.pack_into("<HBHBHHBHHHII", bpb, 11, SECTOR, 1, rsvd_sectors, num_fats, 0, 0, 0xF8, 0, 63, 255, esp_first_lba, esp_sectors)
struct.pack_into("<IHHIHH", bpb, 36, fat_sectors, 0, 0, 2, 1, 6)
bpb[64] = 0x80
bpb[66] = 0x29
struct.pack_into("<I", bpb, 67, 0x414C4B52)
bpb[71:82] = b"ALAKIR ESP "
bpb[82:90] = b"FAT32   "
bpb[510:512] = b"\x55\xAA"

fsinfo = bytearray(SECTOR)
struct.pack_into("<I", fsinfo, 0, 0x41615252)
struct.pack_into("<III", fsinfo, 484, 0x61417272, free_clusters, nxt_free)
fsinfo[508:512] = b"\x00\x00\x55\xAA"

boot_sec2 = bytearray(SECTOR)
boot_sec2[510:512] = b"\x55\xAA"

fat_bytes = struct.pack(f"<{len(fat)}I", *fat)

os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
tmp_out = f"{out_path}.tmp.{os.getpid()}"
try:
    with open(tmp_out, "wb") as f:
        f.truncate(total_bytes)

        # 1. Protective MBR (LBA 0)
        mbr = bytearray(SECTOR)
        mbr[446:462] = struct.pack(
            "<BBBBBBBBII", 0x00, 0x00, 0x02, 0x00, 0xEE, 0xFF, 0xFF, 0xFF, 1, min(total_sectors - 1, 0xFFFFFFFF)
        )
        mbr[510:512] = b"\x55\xAA"
        f.seek(0)
        f.write(mbr)

        # 2. GPT Partition Entry Array (128 x 128B = 16 KiB)
        entries = bytearray(128 * 128)
        e0 = bytearray(128)
        e0[0:16] = EFI_SYSTEM_PART_GUID
        e0[16:32] = bytes([0xA1, 0x01] + list(range(2, 16)))
        struct.pack_into("<QQQ", e0, 32, esp_first_lba, esp_last_lba, 0)
        e0[56:56 + 16] = "EFI-BOOT".encode("utf-16le")
        entries[0:128] = e0

        e1 = bytearray(128)
        e1[0:16] = ALAKIR_DATA_PART_GUID
        e1[16:32] = bytes([0xA2, 0x02] + list(range(2, 16)))
        struct.pack_into("<QQQ", e1, 32, data_first_lba, data_last_lba, 0)
        e1[56:56 + 22] = "ALAKIR-DATA".encode("utf-16le")
        entries[128:256] = e1

        entries_crc = crc32_ieee(bytes(entries))
        disk_guid = bytes([0x41, 0x4C, 0x4B, 0x52, 0x56, 0x50, 0x53, 0x24] + list(range(8, 16)))

        def make_gpt_hdr(my_lba: int, alt_lba: int, entries_lba: int) -> bytes:
            h = bytearray(SECTOR)
            h[0:8] = b"EFI PART"
            struct.pack_into("<III", h, 8, 0x00010000, 92, 0)
            struct.pack_into("<QQQQ", h, 24, my_lba, alt_lba, 34, total_sectors - 34)
            h[56:72] = disk_guid
            struct.pack_into("<QIII", h, 72, entries_lba, 128, 128, entries_crc)
            struct.pack_into("<I", h, 16, crc32_ieee(bytes(h[:92])))
            return bytes(h)

        f.seek(SECTOR)
        f.write(make_gpt_hdr(1, total_sectors - 1, 2))
        f.seek(2 * SECTOR)
        f.write(entries)

        # 3. FAT32 ESP contents
        esp_off = esp_first_lba * SECTOR
        f.seek(esp_off)
        f.write(bpb)
        f.seek(esp_off + SECTOR)
        f.write(fsinfo)
        f.seek(esp_off + 2 * SECTOR)
        f.write(boot_sec2)
        f.seek(esp_off + 6 * SECTOR)
        f.write(bpb)
        f.seek(esp_off + 7 * SECTOR)
        f.write(fsinfo)
        f.seek(esp_off + 8 * SECTOR)
        f.write(boot_sec2)
        f.seek(esp_off + rsvd_sectors * SECTOR)
        f.write(fat_bytes)
        f.seek(esp_off + (rsvd_sectors + fat_sectors) * SECTOR)
        f.write(fat_bytes)

        def write_cluster(clus: int, data: bytes):
            sec = data_start_sec + (clus - 2)
            f.seek(esp_off + sec * SECTOR)
            f.write(data)

        write_cluster(2, root_dir)
        write_cluster(3, efi_dir)
        write_cluster(4, boot_dir)
        write_cluster(5, alakir_dir)
        write_cluster(efi_clus, efi_bytes)
        write_cluster(kern_clus, kernel_bytes)

        # 4. Backup GPT Entry Array + Backup GPT Header
        f.seek((total_sectors - 33) * SECTOR)
        f.write(entries)
        f.seek((total_sectors - 1) * SECTOR)
        f.write(make_gpt_hdr(total_sectors - 1, 1, total_sectors - 33))
    os.replace(tmp_out, out_path)
except Exception:
    if os.path.exists(tmp_out):
        os.unlink(tmp_out)
    raise

print(
    f"    Built {out_path}: total={size_mib}MiB, ESP=FAT32({esp_mib}MiB, clusters={cluster_count}, "
    f"BOOTAA64.EFI={len(efi_bytes)}B, KERNEL.ELF={len(kernel_bytes)}B), "
    f"ALAKIR-DATA=LBA {data_first_lba}..{data_last_lba} ({(data_last_lba - data_first_lba + 1)//8} 4K blocks)",
    flush=True,
)
PY
