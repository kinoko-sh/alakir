# Slice 24 — `#![no_std]` AArch64 UEFI Boot Stub (`BOOTAA64.EFI`) & Bootable GPT VPS Disk Image

## Overview

Slice 24 completes AlakirOS's zero-Linux ARM64 VPS boot stack for QEMU/KVM `virt`-compatible ARM64 VMs (`RAM_BASE = 0x4000_0000`, GICv3, PL011, PL031, VirtIO-PCI): a VM boots directly from standard ARM64 UEFI firmware (EDK2) off a raw GPT disk image containing a FAT32 EFI System Partition (`\EFI\BOOT\BOOTAA64.EFI` + `\EFI\ALAKIR\KERNEL.ELF`) and an isolated `ALAKIR-DATA` partition — with **zero** Linux kernel, GRUB, U-Boot, initramfs, or host-only disk tools.

> **VM RAM requirement under UEFI:** Because EDK2 carves ~48–64 MiB at the top of DRAM for `EfiRuntimeServices*` / `EfiACPIMemoryNVS` and `alakir-kernel` requires at least `128 MiB` of contiguous reclaimable RAM, UEFI VMs require at least `256 MiB` of configured RAM.

## Architecture

### 1. Zero-`alloc` UEFI Boot Stub (`os/crates/alakir-uefi-boot`)
- Compiles to an ~9 KiB PE32+ AArch64 EFI application (`aarch64-unknown-uefi`, `#![no_std]`, `#![no_main]`, zero external UEFI crates, depends solely on `alakir-os-abi`).
- Validates `EFI_SYSTEM_TABLE` / `EFI_BOOT_SERVICES` signatures, opens `EFI_LOADED_IMAGE_PROTOCOL` -> `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL` -> `\EFI\ALAKIR\KERNEL.ELF`, queries an 8-byte-aligned `EFI_FILE_INFO` (rejecting directories and out-of-bounds sizes), reads the ELF into UEFI staging pages (relocating above `target_end` on bottom-up allocators), and strictly validates the ELF64 AArch64 image (`ET_EXEC`, `EM_AARCH64`, exact entry `0x4008_0000` inside `p_filesz`, zero `PF_W|PF_X` W^X segments, and 4 KiB page-granularity disjointness across `PT_LOAD` segments within `[0x4008_0000 .. 0x4400_0000)`).
- Stages any firmware-provided FDT (`EFI_DTB_TABLE_GUID`, emitting a console `WARN:` if oversized or unallocatable) into `[0x4000_1000 .. 0x4008_0000)`.
- Pre-probes `GetMemoryMap` (dynamically allocating larger pages on `EFI_BUFFER_TOO_SMALL`), enforces `DescriptorVersion == 1`, and runs the UEFI 2.10 §7.4 `GetMemoryMap` + `ExitBootServices` retry loop (suppressing all non-Memory-Map Boot Services calls once `ExitBootServices` is attempted; freeing all staging allocations on pre-exit errors).
- Computes the largest contiguous reclaimable physical RAM span starting at `0x4000_0000` using strict checked arithmetic, excluding `EfiRuntimeServices*` / `EfiReservedMemoryType` / `EfiACPIMemoryNVS` / `EFI_MEMORY_RUNTIME` / `EFI_MEMORY_SP` / non-WB descriptors, clamping below any overlapping non-reclaimable carve-outs, and failing closed below `128 MiB`.
- Masks DAIF immediately after `ExitBootServices`, cleans `BOOTAA64.EFI`'s own loaded image (`[self_start..self_end)`), `PostExitPlan`, and staging/target buffers to Point of Coherency (`dc civac`), then enters a stack-free, caller-saved-only assembly trampoline (`disable_mmu_copy_and_jump`) that:
  - Validates `CurrentEL` (EL2 or EL1; halts otherwise), initializes `SCTLR_EL1 = 0x30D0_0800` on EL2, disables `SCTLR_ELx.{M,C,I}`, and issues `tlbi` + `ic ialluis`;
  - Performs any `!low_reserved` segment/DTB copy strictly with MMU OFF (never touching UEFI's active `TTBR0`/RO-code pages) and writes CRC32C-sealed `AlakirBootInfo` (`BOOT_FLAG_UEFI`) to `0x4000_0000`;
  - Invalidates D-cache (`dc ivac`) over `[0x4000_0000 .. target_end)` with `M=0, C=0` (paired with `dc ivac` over `.bss.boot` in `boot.S`, plus VHE-safe `isb` after `HCR_EL2` and `CNTHP_CTL_EL2`/`VTTBR_EL2`/`CPTR_EL2`/`SCTLR_EL1` reset before EL2→EL1 `eret`) and jumps to `_start`.

### 2. Firmware-Safe PCIe BAR & VirtIO Quiesce (`os/crates/alakir-kernel/src/pci.rs`)
- Pass 1 scans all Bus-0 devices including multi-function `func 0..8` and Type-1 bridges, unconditionally disabling `IO|MEM|BusMaster`, setting `INTx Disable`, disabling MSI (`0x05`) and MSI-X (`0x11`), clearing Expansion ROM BARs (`0x30`/`0x38`), and closing Type-1 bridge memory windows (`limit < base`).
- Pass 2 parks sibling VirtIO MMIO BARs (e.g. MSI-X BAR1) in `[0x1020_0000 .. 0x3EF0_0000)` (preventing `0x0000_0000` BAR aliasing), enables `MSE | INTx Disable` WITHOUT `Bus Master`, performs a full VirtIO 1.0 hardware reset (`common_cfg.device_status = 0` + readback poll + `dsb sy`) so firmware VirtQueues cannot DMA into reclaimed EL1/EL0 RAM, and only then enables `Bus Master`.

### 3. Self-Contained GPT + FAT32 VPS Disk Image Builder (`os/scripts/build-vps-image.sh`)
- Zero external Linux tools (`mkfs.fat`, `mtools`, `sudo`, loop devices); validates `KERNEL.ELF` headers/W^X/bounds at build time; writes valid FAT32 dates (`1980-01-01`), backup BPB/FSInfo/sector-2 trailers, and atomic rename (`os.replace`).
- Emits Partition 1 (spec-compliant `>= 65,525`-cluster FAT32 ESP with `/EFI/BOOT/BOOTAA64.EFI` and `/EFI/ALAKIR/KERNEL.ELF`) and Partition 2 (4 KiB-aligned `ALAKIR_DATA_PART_GUID`).

## Verification
- Host unit tests: `alakir-uefi-boot::loader` (overlapping reserved holes, `u64::MAX` overflow rejection, `EFI_MEMORY_RUNTIME`/`SP`/non-WB filtering, 4 GiB clamp, sub-page W^X overlap, and `.bss` `e_entry` rejection).
- Live EDK2 UEFI E2E (`os/scripts/test-qemu-uefi.sh`, **zero `-kernel` flag**):
  - **Phases 1 & 2:** 4-core `-m 512M` EDK2 UEFI Boot #1 + Cold UEFI Boot #2 (`400..=512 MiB`, `mode=gpt`, `wal_slots=254`, 20 SQL rows persisted, 1,000× PMM zero-leak verified, MBR/Primary+Backup GPT/48 MiB FAT32 ESP byte-for-byte untouched).
  - **Phase 3:** EL2 UEFI boot (`-machine virt,gic-version=3,virtualization=on`, TCG) verifying `BOOTAA64.EFI` EL2 MMU-off + `boot.S` EL2→EL1 drop.
  - **Phase 4:** Production kernel (`no test-hooks`) UEFI boot verifying `/health` `200 OK`, mTLS `:8443 /admin/pg/storage`, and `:8080 POST /shutdown` rejected (`405`).
  - **Phase 5:** Negative `-m 128M` fail-closed check (after EDK2 RuntimeServices carve-out, usable contiguous RAM is `< 128 MiB` -> `ERR: Contiguous UEFI RAM < 128 MiB`).
