# Slice 02 — Capability Table, Badged IPC & Isolated EL0 `blkd` (`virtio-blk`)

## Goal

Turn the EL1 microkernel into a real multi-process capability microkernel with seL4-style badged synchronous IPC and hardware-isolated MMIO/DMA grants, then run a real **VirtIO-MMIO v2 `virtio-blk` driver (`blkd`) entirely in Ring 3 (EL0)** with region-scoped persistence verified across multiple QEMU reboots.

## EL1 Additions

- **Process Table & Scheduler (`proc.rs`):** Up to 8 concurrent EL0 processes, each with its own `TTBR0_EL1`, `TrapFrame`, capability table, and scheduling state (`Ready`, `BlockedRecv`, `BlockedCall`, `BlockedReply`, `Exited`, `Faulted`). Context switching requires zero changes to `vectors.S`.
- **Capability Handle Table (`cap.rs`):** Fixed `[Option<KernelCap>; 32]` per process (`Root`, `Endpoint { owner, badge, rights }`, `Mmio { paddr, pages, offset }`, `SharedMem { paddr, pages, rw }`). Every process starts with an empty table except PID 1 (`supervisor`), which receives `Root` + discovered `virtio-blk` `Mmio`.
- **Syscalls (`alakir-syscall`):**
  - `SYS_SPAWN(elf_id, arg0) -> pid` *(Root only)*
  - `SYS_GRANT(target_pid, src_slot, dst_slot, badge_or_ro) -> 0` *(Root only; never grants Root; Endpoint attenuated to `RIGHT_SEND` with caller-chosen badge; SharedMem attenuation-only)*
  - `SYS_NEW_ENDPOINT(owner_pid, caller_slot, owner_slot) -> 0` *(creates `Endpoint { owner, badge: 0, rights: SEND|RECV }`)*
  - `SYS_NEW_SHARED(pages, dst_slot) -> 0` *(Root only; allocates zeroed physical page(s) as `SharedMem`)*
  - `SYS_MAP_MMIO(cap_slot, va) -> mapped_va_with_offset` *(maps `UserDevice`)*
  - `SYS_MAP_SHARED(cap_slot, va) -> mapped_va` *(maps `UserRw` or `UserRo`)*
  - `SYS_ALLOC_DMA(pages, va) -> paddr` *(requires `Mmio` cap; allocates contiguous zeroed RAM, maps `UserRw`, returns physical address)*
  - `SYS_IPC_CALL(cap_slot, m0, m1, m2, m3) -> (status, r0, r1, r2, r3)` *(EL1 stamps `badge`!)*
  - `SYS_IPC_RECV(cap_slot) -> (badge, m0, m1, m2, m3)`
  - `SYS_IPC_REPLY(r0, r1, r2, r3) -> 0`
  - `SYS_WAIT_EXIT(target_pid) -> exit_code` *(Root only; reaps exited/faulted slot)*

## Driver Isolation Note (Slice 02 → Slice 03)

Slice 02 attaches only one `virtio-mmio` device (`virtio-blk`). Because QEMU `virt` packs 8 `virtio-mmio` slots per 4 KiB page (`0x200` stride), Slice 03 migrates drivers to **`virtio-pci`** so every device (`virtio-blk`, `virtio-net`, `virtio-rng`) gets its own page-isolated BAR and can be paired with `smmuv3` for hardware DMA isolation.

## EL0 Processes

- **`alakir-supervisor` (PID 1, `CAP_ROOT`):**
  - Spawns `blkd` (PID 2) and grants it ONLY `virtio-blk` `Mmio` + a 4 KiB `SharedMem` buffer + a `bootstrap` endpoint so `blkd` can create `#blk` and hand it back (or `supervisor` creates `#blk` bound to `blkd` via `SYS_NEW_ENDPOINT_FOR(pid, slot)`).
  - Spawns `client` (PID 3) with **zero MMIO caps** — only a badged `#blk (badge=1)` endpoint + the 4 KiB `SharedMem` page!
- **`alakir-blkd` (PID 2, EL0 `virtio-blk` driver):**
  - Drives modern VirtIO-MMIO v2 (`-global virtio-mmio.force-legacy=false`) entirely from Ring 3.
  - Maps `badge = 1` → blocks `0..4` (4 KiB blocks = 8 × 512B sectors each).
  - Serves `BLKD_OP_READ(lba)`, `BLKD_OP_WRITE(lba)`, `BLKD_OP_FLUSH`, rejecting out-of-bounds LBAs (`ERR_OUT_OF_BOUNDS`).
- **`alakir-client` (PID 3, EL0 zero-MMIO test client):**
  - Negative test 1: calls `SYS_MAP_MMIO` with no MMIO cap → asserts `ERR_PERM`.
  - Negative test 2: calls `BLKD_OP_WRITE(lba=99)` → asserts `ERR_OUT_OF_BOUNDS` (enforced via EL1-stamped `badge=1`).
  - Persistence test: reads `lba=0`, verifies magic/counter across boots (`0 → 1 → 2`), increments counter, writes + `Flush`, reads back to verify.

## Proof of Done (Automated 3-Boot QEMU Test)

1. Slice 01 checks still pass on every boot.
2. **Boot 1** (blank 1 MiB `disk.img`): negative capability & bounds tests pass; counter `0 -> 1` persisted & flushed.
3. **Boot 2** (same `disk.img`): reads `counter=1`, increments `1 -> 2`, flushes.
4. **Boot 3** (same `disk.img`): reads `counter=2`, increments `2 -> 3`, flushes.
