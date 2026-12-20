# Slice 23 — Dynamic RAM Sizing (DTB / UEFI `BootInfo`), GPT Data Partition & Dynamic VirtIO-Blk WAL Sizing

## Overview

Slice 23 removes the hardcoded `128 MiB` RAM and `136`-block VirtIO-Blk limits so AlakirOS scales smoothly across real ARM64 VPS hardware (`128 MiB ..= 4 GiB` RAM, raw disks or GPT-partitioned UEFI VPS disks up to 64 GiB) while remaining 100% backward-compatible with existing 128 MiB raw-disk test suites and `NEONMT03` superblocks.

## Architecture

### 1. Boot Handoff ABI (`os/crates/alakir-os-abi/src/boot.rs`)
- **`AlakirBootInfo`**: fixed 64-byte, 8-byte aligned, CRC32C-authenticated struct (`magic = "ALKRBOOT"`, `version = 1`, `flags`, `ram_base`, `ram_size`, `dtb_paddr`, `dtb_size`, `crc32c`).
- Passed in `x0` by Slice 24's UEFI boot stub (`BOOTAA64.EFI`), or probed at `RAM_BASE` (`0x4000_0000`) when `x0 == 0`.
- Falls back cleanly to standard FDT `/memory` `reg` discovery (DTB) and finally `DEFAULT_RAM_SIZE = 128 MiB`.

### 2. Dynamic EL1 PMM & W^X MMU (`alakir-kernel/src/{boot.S,fdt.rs,pmm.rs,mmu.rs,proc/}`)
- `boot.S` maps a temporary 4 GiB window (`0x4000_0000..0x1_3FFF_FFFF`) in `__boot_l1_high` (entries 2..4 non-executable `PXN=1`) during early boot so FDT/`AlakirBootInfo` at any physical RAM address up to 4 GiB can be parsed cleanly.
- `fdt.rs` enforces fail-closed RAM floor (`>= 128 MiB`), property-order-independent `/memory` parsing (`status` check, exact `#address-cells`/`#size-cells`), and FDT `off_mem_rsvmap` upper-RAM clamping.
- `pmm::init(free_start, detected_ram_size)` removes the static `.bss` frame arrays (`[FrameMeta; N]` / `[u32; N]`) and places them dynamically right after `kernel_end_phys` (marked `TAG_KERNEL`, never allocatable/freeable), and `alloc_kernel_zeroed()` decrements `zone_4k_total` so EL0 no-overcommit quotas never overcommit kernel TTBR1/stack frames.
- `mmu::install_kernel_wx_tables` replaces `__boot_l1_high` with exact `[RAM_BASE .. RAM_BASE + ram_size]` W^X mappings (4 KiB edges + 2 MiB interior blocks, zero unpopulated physical RAM mapped).
- EL0 no-overcommit anonymous memory quotas and page-table quotas remain identical at 128 MiB (`24/24/16 MiB`, PT `128`, auto-window `128 MiB`) and scale proportionally on `>= 256 MiB` VPS RAM (up to `128/128/64 MiB`, PT `384`, auto-window `256 MiB`).

### 3. UEFI GPT Data Partition Auto-Detection & Dynamic Capacity (`alakir-os-abi/src/gpt.rs`, `alakir-blkd`)
- On boot, `alakir-blkd` performs a read-only tri-state probe (`GptProbe::{NotPartitioned, Valid, InvalidOrUnsupported}`) of sectors 0 and 1 (using exact `capacity_sectors: u64`):
  - **Valid UEFI GPT (`EFI PART` + IEEE 802.3 CRC32):** verifies the header (`Reserved == 0`, power-of-two `part_entry_size`, non-overlapping entry array) and partition entry array CRC32, scans all entries to reject duplicates and sibling-partition overlaps, and locates `ALAKIR_DATA_PART_GUID` (`414C414B-4952-4F53-8441-544150415254`), confining all I/O strictly to that partition so the Protective MBR, Primary/Backup GPT headers, and FAT32 EFI System Partition can never be touched.
  - **Fail-closed safety:** both a valid GPT WITHOUT an AlakirOS Data Partition AND any corrupt/unsupported MBR or GPT table (`0x55AA` MBR signature, Protective MBR `0xEE`, or corrupt `EFI PART` header) fail closed (`SysError::Io`) rather than falling back to raw LBA 0.
  - **Raw disks:** unpartitioned disks continue in raw mode (`base_block = 0`) with zero regressions.
- Exposes real probed `wasm_blocks` capacity to `wasm-sys` via `BLK_OP_CAPACITY` (`op = 4`), with OOB self-checks enforced at `[wasm_blocks, u64::MAX]`.

### 4. Dynamic `mini-neon` WAL Ring (`NEONMT04` + `DiskCfg`)
- `wasm-sys` passes `ActorInput::DiskCfg { total_blocks }` to `mini-neon` before boot recovery (and on any actor reset), eagerly starting boot recovery and failing closed if `total_blocks < 64`.
- On a freshly formatted disk, `mini-neon` selects WAL ring size dynamically (`62` slots < 32 MiB, `254` slots = 1 MiB ring on `>= 32 MiB`, bounded to fit cleanly inside `8 MiB` Wasm linear memory on cold recovery) and stamps an initial `NEONMT04` (`wal_slots`) superblock atomically before the very first WAL write.
- Existing `NEONMT03` superblocks (and legacy pre-Slice-23 superblock-less disks with `% 62` wrapped WAL entries) recover seamlessly with `wal_slots = 62`; shrinking a disk below its persisted `wal_slots` fails closed on recovery both before and after `FLUSH S3`.
- Authenticated mTLS endpoint `GET /admin/pg/storage` reports post-recovery `disk_blocks`, `wal_slots`, and `wal_seq`.

## Verification
- Host tests: `alakir-os-abi` (24 tests incl. `AlakirBootInfo` CRC32C, `DiskCfg` codec, tri-state `GptProbe` corrupt/MBR/overlap/duplicate tests, and seeded fuzzer), `mini-neon` (17 tests incl. `dynamic_wal_sizing_and_reboot_persistence` with pre-`FLUSH S3` shrink fail-closed check).
- Live QEMU E2E: `os/scripts/test-qemu-dynamic-sizing.sh` verifies `-m 512M` DTB RAM discovery, 96 MiB GPT disk (`mode=gpt`), `wal_slots=254`, 100 uncommitted SQL INSERTs + cold reboot recovery, byte-for-byte MBR + Primary/Backup GPT + ESP preservation, `AlakirBootInfo` 256 MiB handoff, negative ESP-only GPT fail-closed rejection, and negative corrupt primary GPT CRC32 fail-closed rejection.
