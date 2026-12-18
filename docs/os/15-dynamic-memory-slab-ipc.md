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

1. **`16a-1` — EL1 PMM Zones, Ownership State Machine & Safe Exit Reclamation** *(done)*
2. **`16a-2` — Committed-Quota `SYS_MAP_ANON` / `SYS_UNMAP_ANON`, Growing Single-VA `El0Heap` & Heapless `netd`** *(done)*
3. **`16b-1` — Shared-Memory Slab-Pool IPC** (`<= 1 KiB` inline fast path + `(slot, generation, len)` 32 KiB descriptors for large HTTP/PG/S3 payloads) *(this milestone)*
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
| `0x1000_0000 .. 0x3000_0000` | 512 MiB | **Anonymous small-object arena** (`SYS_MAP_ANON` explicit `va_hint`, contiguous `brk`-style growth) | Private (`PTE_SW_OWNED` \| `PTE_SW_ANON`) |
| `0x3000_0000 .. 0x5000_0000` | 512 MiB | **Anonymous direct large mappings** (`SYS_MAP_ANON(0, ...)`, `>= 64 KiB`, guard-page separated) | Private (`PTE_SW_OWNED` \| `PTE_SW_ANON`) |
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

## 4. Committed-Quota Anonymous Memory & Growing Single-VA `DynamicEl0Heap` (`16a-2`)

### EL1 Syscalls & PTE Tagging
- `SYS_MAP_ANON(va_hint, pages, prot)` (`nr = 19`) and `SYS_UNMAP_ANON(va, pages)` (`nr = 20`) live in `os/crates/alakir-syscall` and `os/crates/alakir-kernel/src/proc/mem_sys.rs`, restricted strictly to `USER_ANON_HEAP_BASE..USER_ANON_HEAP_END` (`0x1000_0000..0x5000_0000`).
- **Strict W^X:** `prot` accepts ONLY `ANON_PROT_RO` (`PagePerm::UserRo`) or `ANON_PROT_RW` (`PagePerm::UserRw`); executable or device anonymous mappings are rejected with `InvalidArg`.
- **Separate PTE Bit (`PTE_SW_ANON = 1 << 56`):** Anonymous mappings set `PTE_SW_OWNED | PTE_SW_ANON`. `SYS_UNMAP_ANON` validates every page in the range has BOTH bits before mutating anything, so EL0 can never unmap ELF segments, stack, MMIO, SHM, or DMA.
- **SMP Break-Before-Make:** `PageTable::unmap_anon_range_and_free` clears L3 PTEs in 64-page batches, broadcasts `dsb ishst; tlbi vae1is/vmalle1is; dsb ish; isb`, and ONLY THEN returns physical frames to the 4 KiB PMM zone. Partial-allocation OOM rolls back atomically via the same helper.
- **No-Overcommit Committed Quotas:** Per-`ElfId` quotas are enforced in EL1 before frame allocation and credited back on `SYS_UNMAP_ANON` / process exit:
  - `wasm-sys`: **24 MiB** (6,144 pages)
  - `wasm-worker` (×2): **24 MiB** each (48 MiB total)
  - `tlsd`: **16 MiB** (4,096 pages)
  - `init`: **2 MiB** (512 pages, boot self-tests)
  - `supervisor`, `blkd`, `client`, `netd`: **0 MiB** (strictly heapless; `netd` explicitly verifies `map_anon` returns `NoMem` at boot)
  - Production worst-case committed sum (**88 MiB**) plus static ELF/stacks/PTs stays strictly below the ~113 MiB physical 4 KiB PMM zone.
- **Auto-VA Window Bound:** `va_hint == 0` allocates in `USER_ANON_LARGE_BASE .. USER_ANON_LARGE_BASE + 128 MiB` (`0x3000_0000..0x3800_0000`, 1-page unmapped guard separation), bounding worst-case L3 page-table overhead to <= 64 tables (256 KiB) per daemon.

### Two-Tier `DynamicEl0Heap<P: PageSource>` (`os/crates/alakir-heap`)
- Eliminates **40 MiB** of static wired `.bss` heaps (`wasm-sys` 12 MiB, 2× `wasm-worker` 24 MiB, `tlsd` 4 MiB); each daemon now uses `static HEAP: OsHeap = OsHeap::new_os();`.
- **Small tier (`< 64 KiB` or `align > 4 KiB`):** grows contiguously (`brk`-style) upward from `USER_ANON_HEAP_BASE` in `>= 64 KiB` increments, coalesces adjacent free blocks, supports in-place `realloc`, and shrinks trailing free arena pages back to EL1 whenever `>= 128 KiB` accumulate above the `64 KiB` floor.
- **Large tier (`>= 64 KiB` and `align <= 4 KiB`):** zero-header direct `SYS_MAP_ANON(0, pages)` / `SYS_UNMAP_ANON`, immediate physical reclamation on `drop()`, and zero-copy in-place `realloc` extend/shrink.

---

## 5. Shared-Memory Slab-Pool IPC (`16b-1`)

- **Embedded One-Way Slab Pools (`alakir-ring`):** Each `NetWasmChannel` (`SHM_NET_WASM`, `SHM_TLS_WASM`, `SHM_NET_WORKER{0,1}`) embeds two lock-free `SlabPool<32768, 8>` regions (`sq_slabs` and `cq_slabs`, 8 × 32 KiB per direction; 139 pages per channel, ~2.17 MiB across all 4 channels within the 8 MiB contiguous SHM zone).
- **Zero-Overhead Inline Fast Path:** Payloads `<= 1 KiB` (`NET_PAYLOAD_BYTES`) travel inline inside `NetSqe`/`NetCqe` (`flags == 0`). Payloads `1025..=32768` B set `flags == RING_FLAG_SLAB`, copy via `volatile_copy_to_shm` into an owned slab slot, publish an odd `generation` via `Release`, and carry `(slot, generation)` in `data[0..8]`.
- **Adversarial Peer Safety:** `SlabProducer` mirrors per-slot `local_gen` (even = free, odd = in-flight) and rejects any forged state mutation with `RingErr::CorruptPeer`. `SlabConsumer` tracks `last_gen[slot]` (rejecting replayed/stale/even/OOB descriptors), copies once via `volatile_copy_from_shm`, and releases by advancing `state` to the next even generation via `Release`.
- **Raised IPC Caps & Heapless `netd`:** `MAX_HTTP_REQ_BODY_LEN` = 16 KiB, `MAX_HTTP_BODY_LEN` = 16 KiB, `MAX_PG_QUERY_LEN` = 8 KiB, `MAX_EGRESS_BODY_LEN` = 24 KiB. `alakir-netd` stays 100% heapless (`alloc`-free, zero anon quota) by backing its HTTP/PG/IPC buffers in `TakeOnce<NetScratch>` in `.bss` with 1 MiB SHM VA spacing at `0x0300_0000..0x0330_0000`. `alakir-tlsd` chunks outbound `tx_plain` payloads into `<= 3800` B TLS 1.3 records and expands `ClientEgress` `rx_plain` cap to 28 KiB.

---

## 6. Slice `16b-2` — Dynamic Wasm Guest I/O ABI & Fuel-Metered Copies (Landed)

- **Raised Guest I/O Envelope (`32 KiB`):** `MAX_ACTOR_IO_LEN` is raised to `32 * 1024` matching `NET_SLAB_BYTES`, with compile-time assertions guaranteeing every advertised limit (`16 KiB` HTTP req/resp, `8 KiB` PG query, `24 KiB` S3 egress) fits end-to-end with zero dead zone.
- **Dynamic Guest I/O (`alakir_io_alloc` / `alakir_io_free`):** `alakir-wasm-host::GuestInstance` prefers `alakir_io_alloc` (falling back to static `alakir_alloc`) and reclaims oversized `in_buf` (`> 4 KiB`) via `alakir_io_free` when fuel headroom exists (and on the next `alloc` as fallback). `core-raft` and `mini-neon` use `define_dynamic_guest_io!` (two disjoint `WasmCell`s, reusable `out_buf`, fallible `try_reserve_exact` `in_buf` shrinking back to `<= 4096 B`, 64 KiB shadow stack via `build.rs`), while zero-`alloc` workers default to `GuestIoBufs<8192>` and opt in to `GuestIoBufs<MAX_ACTOR_IO_LEN>` (32 KiB) where needed.
- **Per-Instance Cap & Fuel-Metered Copies:** `GuestInstance` caps single-step I/O at `min(MAX_ACTOR_IO_LEN, max_memory_bytes / 4)`, returns `StepError::InputTooLarge` (`413` without resetting the `Store` on Turn 0) when input exceeds the cap or `alloc` returns `0`, and charges `copy_fuel_cost(bytes) = ceil(bytes / 16)` immediately before both host->guest `memory.write` and guest->host `memory.read` (returning distinct `StepError::CopyOutOfFuel` -> `500 "copy fuel\n"`). Note: Wasmtime 42 charges 1 fuel per Wasm `bulk-memory` op regardless of length (signed `deploy.pub` modules are required; future EL1 timer-driven epoch interruption will bound untrusted Turn-1 bulk-memory CPU).
- **Zero Stack Scratch:** Both `alakir-wasm-sys` and `alakir-wasm-worker` allocate `in_buf`/`out_buf` directly on the EL0 heap via `vec![0u8; MAX_ACTOR_IO_LEN].into_boxed_slice()`.

---

## 7. Slice `16c` — Mini-Neon Variable-Length 4 KiB Slotted Pages, Multi-Block WAL & Flushability Invariants (Landed)

- **4 KiB Slotted Pages (`SLTP`):** Replaces the fixed 48-byte row / 14 B `TEXT` cap in `os/actors/mini-neon/src/page_store.rs` with variable-length 4 KiB slotted pages (16 B header + forward line pointers + backward packed tuples up to `MAX_TUPLE_BYTES = 3584` B, full `SlottedPage::open` line-pointer/`live_count`/`free_end` validation, fail-closed `compact() -> bool`, transactional `insert_tuple`, compact `PageDelta`s for uncompacted `UPDATE`s and `DELETE`s, tombstone reuse, up to 16 columns with 63 B names and exact `ColType` tags, and multi-page tables up to `MAX_PAGES_PER_TABLE = 8` with cross-page relocation on growing `UPDATE`).
- **Atomic Multi-Block WAL (`NEONWL02`) & Disk-Truth Re-Recovery:** Serializes transactions across `1..=5` contiguous 4 KiB ring blocks with per-block CRC32C, physical-LBA verification, checked `base_block_seq` arithmetic, and whole-entry `entry_crc` keyed by `(base_block_seq, chunk_count, total_len, entry_crc)`; any mid-WAL torn crash is cleanly discarded on recovery, and ambiguous `WriteWal`/`FlushWal`/`WriteMeta`/`FlushMeta` failures trigger unified disk-truth re-recovery (`phase = Uninitialized; start_boot_recovery`) so in-memory state always converges with disk without rewinding `wal_seq` or overwriting S3 keys.
- **S3/Superblock Flushability Invariants & Pinned LRU Cache:** `propose_and_write_wal` pre-checks both `check_s3_flushable` (standalone single-LSN `DeltaLayer <= 24 KiB`) AND `meta_has_headroom_for_flush` (`NEONMT02` compactly encodes canonical `delta/{tl}/...-{seq}.json` IDs as `(tag=1, seq:u64)`, holding ~95 layers in 4 KiB until future `ImageLayer` compaction lands) BEFORE mutating `SafekeeperGroup`. `layer_cache` is strictly byte-bounded (`MAX_LAYER_CACHE_BYTES = 256 KiB`) with true LRU promotion and per-request pinned/materialized cold-hydration (`req_pages` + `pinned_layers`) so tables spanning `> 256 KiB` of S3 layers never thrash-livelock.

---

## 8. Slice `16d` — `psql` Catalog Compatibility (Landed)

- **Virtual `pg_catalog` & `information_schema` (`os/actors/mini-neon/src/catalog.rs`):** Serves `psql` meta-commands (`\d`, `\dt`, `\d+`, `\dt+`, `\d <table>`, `\d+ <table>`, `\dv`/`\ds`/`\di`, `\l`, `\l+`, `\l <pat>`, `\dn`, `\dn+`, `\du`, `\du+` for PG 15 & PG 16+) and direct `SELECT *` queries against `pg_catalog.{pg_class,pg_namespace,pg_attribute,pg_type,pg_roles,pg_database,pg_tables,pg_am}` + `information_schema.{tables,columns}` inside Ring-3 Wasm (`alakir-netd` remains 100% zero-SQL while advertising `standard_conforming_strings=on`, `server_encoding=UTF8`, `DateStyle`, `TimeZone`, and `integer_datetimes=on`), alongside `SELECT current_database()/current_schema()/current_user`, `SHOW <param>`, allowlist-only `SET <param>`, and optional `public.` table qualifiers.
- **Live Cold-Hydrated Introspection & Branch Privacy:** User table OIDs map deterministically to `16384 + rel` (disjoint from virtual database OIDs `20000 + idx`), column types expose authentic PostgreSQL OIDs/names (`integer`, `bigint`, `boolean`, `bytea`, `text`), `PgWireBuf::push_data_row_opt` emits real PG v3 SQL `NULL` (`-1`), unprivileged `:5432` `\l` sees only its connected branch (while mTLS `/admin/pg/sql` enumerates all Copy-on-Write branches), and catalog queries needing `CATALOG_PAGE` flow through `read_page_cached` + `FetchS3ForReq` so `\d` hydrates seamlessly from S3 on cold reboot.
- **Single-Pass Fail-Closed Safety:** A single-pass `O(N)` zero-allocation scanner skips single/escape (`E'...'`)/double quotes and SQL comments (`--`, `/* */`) with full UTF-8 preservation (blocking 8 KiB `:5432` fuel-exhaustion DoS and literal hijacking), rejects embedded `;` multi-statement smuggling, fails closed (`0A000`) on unsupported catalog relations/projections/`WHERE` clauses/`SET` parameters, and evaluates `psql` regex patterns with a bounded (`<= 128 B`) `O(N*M)` DP matcher immune to ReDoS.
