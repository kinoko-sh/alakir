# Slice 16: Dynamic Memory, Slab-Pool IPC, and Variable-Length Mini-Neon

AlakirOS Slices 01–15 established capability-isolated Ring-3 processes, GICv3 SMP, mTLS, dynamic Ed25519-signed user Wasm apps, and Mini-Neon PostgreSQL wire framing, but left hard fixed-size walls across the stack:

| Layer | Pre-Slice-16 Wall | Root Cause |
|---|---|---|
| EL1 PMM (`pmm.rs`) | Bump allocator, zero frame recycling | Process exit/fault never reclaimed frames |
| EL0 Heaps (`alakir-heap`) | Static 8–12 MiB `.bss` arenas per process (~40 MiB wired at boot) | No `SYS_MAP_ANON` / `SYS_UNMAP_ANON` |
| IPC Rings (`alakir-os-abi`) | 512 B HTTP/PG reqs, 768 B responses, 890 B Raft snapshots | Everything copied inline in fixed ring records |
| Wasm Guest I/O (`alakir-wasm-sys`/`worker`) | 4.5 KiB fixed ABI buffer, stack `out_buf` | Static guest I/O region |
| Mini-Neon (`actors/mini-neon`) | 14 B `TEXT` columns, 64-byte fixed rows, 512 B SQL | Fixed row slots & inline WAL/S3 limits |
| `psql` UX | `\d` fails (`query too large` > 512 B) | No `pg_catalog` introspection support |

Slice 16 removes these walls incrementally across six verifiable sub-slices (`16a-1`, `16a-2`, `16b-1`, `16b-2`, `16c`, `16d`) while preserving AlakirOS's non-negotiable microkernel invariants (strict W^X, zero kernel parsing of untrusted payloads, heapless `alakir-netd`, no overcommit, deterministic crash recovery).

---

## Sub-Slice Roadmap

1. **`16a-1` — EL1 PMM Zones, Ownership State Machine & Safe Exit Reclamation** *(this milestone)*
2. **`16a-2` — Committed-Quota `SYS_MAP_ANON` / `SYS_UNMAP_ANON`, Growing Single-VA `El0Heap` & Heapless `netd` Buffer Pool**
3. **`16b-1` — Shared-Memory Slab-Pool IPC** (`<= 1 KiB` inline fast path + `(slot, gen, len)` descriptors for large HTTP/PG/S3 payloads)
4. **`16b-2` — Dynamic Wasm Guest I/O ABI** (guest `alloc`/`free` or dynamic I/O buffer, `<= max_memory / 4`, host copies metered against fuel, off-stack `out_buf`)
5. **`16c` — Mini-Neon Variable-Length 4 KiB Slotted Pages, Multi-Block WAL & Flushability Invariant**
6. **`16d` — `psql` Catalog Compatibility (`\d` / `\dt`)**

---

## 1. Disjoint EL0 Virtual Address Space Layout (`16a-1` + `16a-2`)

Single-source-of-truth constants live in `os/crates/alakir-syscall/src/lib.rs` and are enforced symmetrically by EL1 in ELF loading (`elf.rs`), dynamic device/SHM/DMA mappings (`proc.rs`), and anonymous mappings (`16a-2`):

| Virtual Address Range | Size | Purpose | Mapping Owner |
|---|---|---|---|
| `0x0000_0000 .. 0x0010_0000` | 1 MiB | Unmapped null/low guard | — |
| `0x0010_0000 .. 0x01FF_F000` | ~31 MiB | ELF `.text`/`.rodata`/`.data`/`.bss` + early fixed driver VAs (`blkd`/`netd`/`client`) | ELF (`PTE_SW_OWNED`) / Borrowed |
| `0x01FF_F000 .. 0x0200_0000` | 4 KiB | **Unmapped EL0 stack guard page** (overflow traps immediately) | Unmapped |
| `0x0200_0000 .. 0x0202_0000` | 128 KiB | EL0 stack (`USER_STACK_PAGES = 32`) | Private (`PTE_SW_OWNED`) |
| `0x0202_0000 .. 0x1000_0000` | ~224 MiB | Dynamic SHM / MMIO / DMA mappings (`tlsd`/`wasm-sys`/`wasm-worker`) | Borrowed (never `PTE_SW_OWNED`) |
| `0x1000_0000 .. 0x5000_0000` | 1 GiB | **Reserved anonymous heap window** (`SYS_MAP_ANON` / `SYS_UNMAP_ANON` in `16a-2`) | Private (`PTE_SW_OWNED` + `PTE_SW_ANON`) |
| `0x5000_0000 .. 0x0080_0000_0000` | ~510 GiB | Available upper user VA space (below `1 << 39`) | Reserved |

**Disjointness rule:** ELF loading and `SYS_MAP_MMIO`/`SYS_MAP_SHARED`/`SYS_ALLOC_DMA` MUST reject any range overlapping `USER_STACK_GUARD_VA..USER_STACK_END` or `USER_ANON_HEAP_BASE..USER_ANON_HEAP_END`. Conversely, `16a-2`'s `SYS_MAP_ANON`/`SYS_UNMAP_ANON` MUST only accept ranges strictly within `USER_ANON_HEAP_BASE..USER_ANON_HEAP_END`.

---

## 2. EL1 Physical Memory Manager (PMM) Zones & Frame Ownership (`16a-1`)

`RAM_BASE = 0x4000_0000`, `RAM_SIZE = 128 MiB` (`32,768` 4 KiB frames).

### Two Disjoint Zones
Never serve contiguous DMA/SHM runs out of the 4 KiB free list, or 4 KiB churn fragments RAM and starves hardware DMA:

1. **Contiguous Bitmap Zone (`CONTIG_ZONE_PAGES = 2048` = 8 MiB immediately after `__kernel_end`):**
   - Managed by a 32-word (`256 B`) bitmask (`[u64; 32]`).
   - Exclusively serves `alloc_contiguous_dma_zeroed(pages)` (`FrameTag::Dma`, **never recycled** without an SMMU/IOMMU) and `alloc_contiguous_shm_zeroed(pages)` (`FrameTag::Shm`, never freed while live `SharedMem` capabilities may exist).
2. **4 KiB Recycling Free-List Zone (remainder of 128 MiB RAM, ~113 MiB / ~29,000 frames):**
   - Managed by a flat O(1) index stack (`free_stack: [u32; MAX_RAM_FRAMES]`, 128 KiB in `.bss`) guarded by a leaf `SpinLock` (never lock-free Treiber stacks — zero ABA hazard and zero in-frame next-pointer corruption risk).
   - Serves `alloc_kernel_zeroed()` (`FrameTag::Kernel`, immortal), `alloc_owned_zeroed(pid)` (`FrameTag::Owned`), and `alloc_pt_zeroed(pid)` (`FrameTag::PageTable`).
   - Reclaims `Owned` and `PageTable` frames via `free_owned_or_pt(pa, expected_pid)`.

### Per-Frame Ownership Array
A static `[FrameMeta; 32_768]` (4 bytes/frame = 128 KiB in `.bss`, zero ELF file bloat) tracks every physical frame's exact state:

```
FrameTag::Kernel     (immortal: kernel image, TTBR1 tables, EL1 stacks)
FrameTag::FreeContig -> FrameTag::Dma  (immortal without IOMMU)
                     -> FrameTag::Shm  (immortal while caps exist)
FrameTag::Free4k     -> FrameTag::Kernel (immortal)
                     -> FrameTag::Owned(pid)     -> FrameTag::Free4k
                     -> FrameTag::PageTable(pid) -> FrameTag::Free4k
```

`free_owned_or_pt(pa, expected_pid)` verifies:
- `pa` is page-aligned and inside the 4 KiB recycling zone (`idx >= zone_4k_start_idx`),
- current tag is `Owned` or `PageTable`, and
- `owner_pid == expected_pid`.

Any double-free, cross-PID free, or attempt to free a `Kernel`/`Dma`/`Shm` frame is caught immediately and rejected/panics.

### Lock Ordering & Zeroing
- **Strict lock hierarchy:** `SCHED_LOCK -> PMM_LOCK`.
- `PMM_LOCK` is strictly a **leaf lock**: never log (`UART_LOCK`) and never acquire `SCHED_LOCK` inside `PMM_LOCK`.
- **Page zeroing happens OUTSIDE `PMM_LOCK`** after the frame has been transitioned out of `Free4k`/`FreeContig`, keeping lock hold times O(1) nanoseconds under SMP contention.

---

## 3. ARMv8 SMP TLB, Break-Before-Make, I-Cache, and Safe Exit Reclamation (`16a-1`)

### PTE Ownership Tag
ARMv8 Stage-1 L3 descriptor bit 55 (`PTE_SW_OWNED = 1 << 55`, within software-defined bits `[58:55]`) distinguishes private frames (`ELF`, stack, and future `SYS_MAP_ANON`) from borrowed mappings (`MMIO`, `SHM`, `DMA`).

### Safe Exit Reclamation Ordering (Critical SMP Invariant)
`SYS_EXIT` and EL0 fault handlers run on the dying process's CPU **while its `TTBR0_EL1` is still active (`EPD0 = 0`)**. Freeing page-table frames while `TTBR0_EL1` still points to the dying L1 root would allow speculative EL1 hardware page walks through a recycled frame.

**Mandatory sequence on exit or fault:**
1. Quiesce PCIe Bus Master on any MMIO capabilities owned by `cur`; clear `s.procs[cur].caps = CapTable::empty()`.
2. Extract `dead_pt = s.procs[cur].page_table.take()`.
3. Transition `s.procs[cur].state` to `Exited(code)` / `Faulted` and wake any `BlockedWaitExit` / `BlockedCall` / `BlockedReply` waiters (which reaps the `ProcSlot` to `Free` immediately if a parent was already waiting).
4. Clear `me.current_pid = 0; me.current_pt_root = 0` and execute `mmu::switch_user_ttbr0(None)` (`EPD0 = 1`, `TTBR0_EL1 = 0`, `tlbi vmalle1`, `dsb ish`, `isb`) **BEFORE** touching any frame in `dead_pt`.
5. Call `dead_pt.reclaim_user_address_space()`:
   - Broadcast `dsb ishst; tlbi vmalle1is; dsb ish; isb` across all Inner-Shareable CPUs so no CPU holds any stale TLB or table-walk cache entry for any L1/L2/L3 table or page.
   - Walk L1 → L2 → L3: free every `PTE_SW_OWNED` L3 data frame (skipping borrowed `MMIO`/`SHM`/`DMA` PTEs), then every L3 table frame, every L2 table frame, and finally the L1 root frame.
   - If any freed L3 page was executable (`UXN == 0`), execute `ic ialluis; dsb ish; isb` before returning so no VIPT I-cache alias can survive frame reuse.

### Single-Page Unmap & VIPT I-Cache Hygiene
- `PageTable::unmap_page_raw(va)` clears the L3 PTE to `0`, then issues `dsb ishst; tlbi vae1is, ((va >> 12) & 0x0FFF_FFFF_FFFF); dsb ish; isb` before any caller may free the backing frame (used for partial-mapping rollback in `16a-1` and `SYS_UNMAP_ANON` in `16a-2`).
- `mmu::sync_icache_for_range` inspects `CTR_EL0.L1Ip` (bits `[15:14]`): on PIPT (`0b11`) it runs `ic ivau` per cache line; on VIPT/VPIPT (`!= 0b11`) it broadcasts `ic ialluis` after `dc cvau; dsb ish` so kernel-alias writes never leave stale user-VA I-cache lines.
- **No ASIDs in Slice 16:** Keep `nG = 0` and per-switch `tlbi vmalle1`. ASID + `nG = 1` remains a separate future atomic slice.

---

## 4. Planned Subsequent Sub-Slices (`16a-2` – `16d`)

### `16a-2` — Committed-Quota Anon Memory & Growing Single-VA `El0Heap`
- Add `SYS_MAP_ANON(va_hint_or_0, pages, prot)` and `SYS_UNMAP_ANON(va, pages)` restricted strictly to `USER_ANON_HEAP_BASE..USER_ANON_HEAP_END`, setting `PTE_SW_OWNED | PTE_SW_ANON` (`UserRw` / `UserRo` only, never `UserRx`).
- **No overcommit:** per-process committed page quotas (`wasm-sys` 24 MiB, `wasm-worker` 24 MiB, `tlsd` 16 MiB, `blkd`/`supervisor`/`client` 2 MiB; sum bounded strictly under physical 4 KiB zone capacity) checked before allocation and credited back on `SYS_UNMAP_ANON` / exit.
- Replace static 8–12 MiB `.bss` heaps in `alakir-wasm-sys`, `alakir-wasm-worker`, and `alakir-tlsd` with a growing single-VA `El0Heap`: contiguous `brk`-style arena growth for `< 64 KiB` allocations, direct `SYS_MAP_ANON`/`SYS_UNMAP_ANON` for `>= 64 KiB` allocations (eliminating fragmentation when Wasm `Store`s or deploy buffers are allocated and dropped), and in-place `realloc`.
- **Keep `alakir-netd` heapless:** `netd` continues using zero `alloc` and zero general heap; its payload buffers use a fixed pre-mapped pool instead.

### `16b-1` — Shared-Memory Slab-Pool IPC
- Keep `<= 1 KiB` payloads inline in existing ring records (fast path, zero extra indirection).
- For payloads `> 1 KiB` (HTTP bodies, deploy bundles, SQL queries/results, S3 layers), allocate fixed-size power-of-two slabs from per-channel shared-memory pools and pass `(slot, gen, len)` descriptors in the ring record.
- Generation-checked ownership transfer: producer writes payload + `Release` fence before enqueuing descriptor; consumer copies out and returns slab with generation bump; quarantined/dead peers' slabs are reclaimed on channel reset without touching EL1.

### `16b-2` — Dynamic Wasm Guest I/O ABI
- Replace the 4.5 KiB fixed guest I/O buffer with guest-allocated dynamic I/O (`alakir_io_alloc` / `alakir_io_free`, capped at `<= max_memory / 4`).
- Meter host-to-guest and guest-to-host copies against step fuel (preventing zero-fuel DoS via giant buffer copies).
- Move `out_buf` off the EL0 stack onto heap/reusable scratch buffers so large responses never threaten the 128 KiB EL0 stack.

### `16c` — Mini-Neon Variable-Length 4 KiB Slotted Pages & Multi-Block WAL
- Replace 64-byte fixed rows / 14 B `TEXT` caps with 4 KiB slotted pages (header + line-pointer array growing forward, variable-length tuples growing backward, up to ~3.5 KiB per row).
- Logical redo / multi-block WAL records with CRC32C checksums and atomic commit markers.
- **S3 Flushability Invariant:** every admitted transaction's delta set is pre-checked to fit inside the S3 delta-layer chunking envelope, keeping cold hydration and WAL compaction lossless.
- Byte-bounded page cache (evicting by total bytes, not arbitrary layer count).

### `16d` — `psql` Catalog Compatibility
- Serve `pg_catalog.pg_class`, `pg_namespace`, `pg_attribute`, `pg_type`, and `pg_roles` virtual views inside `mini-neon` so `psql` `\d`, `\dt`, and `\d <table>` work natively over `:5432`.
