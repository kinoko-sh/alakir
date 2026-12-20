#![no_std]
#![no_main]

use core::mem::offset_of;
use core::panic::PanicInfo;

use alakir_os_abi::{GptProbe, find_alakir_data_partition, probe_gpt_header};
use alakir_ring::{
    BLK_OP_CAPACITY, BLK_OP_FLUSH, BLK_OP_READ, BLK_OP_WRITE, BLK_RING_CAP, BlkCqe, Producer,
    RingErr, WasmBlkChannel,
};
use alakir_syscall::{
    BLKD_CAP_EP, BLKD_CAP_MMIO, BLKD_CAP_SHM_CLIENT, BLKD_CAP_SHM_WASM, BLKD_CAP_WASM_EP, Badge,
    BlkReq, CLIENT_BLK_BADGE, MappedMmio, NOTIFY_BADGE, PhysAddr, SysError, VirtAddr,
    WASM_BLK_BADGE, WASM_TOTAL_BLOCKS, uprintln,
    user::{self, SharedPage},
};
use alakir_virtio::{
    VIRTQ_AVAIL_F_NO_INTERRUPT, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE, VirtioPci, VirtqAvail,
    VirtqDesc, VirtqUsed, dmb_sy,
};

const MMIO_VA: VirtAddr = VirtAddr(0x0050_0000);
const SHM_CLIENT_VA: VirtAddr = VirtAddr(0x0060_0000);
const SHM_WASM_VA: VirtAddr = VirtAddr(0x0061_0000); // 17 pages (0x0061_0000..0x0062_1000)
const DMA_VA: VirtAddr = VirtAddr(0x0070_0000); // 9 pages (0x0070_0000..0x0070_9000)

const BLOCK_SIZE: usize = 4096;
const SECTORS_PER_BLOCK: u64 = 8; // 8 * 512B = 4 KiB
const MAX_IN_FLIGHT: usize = BLK_RING_CAP; // 8 concurrent VirtIO-Blk DMA slots
const QUEUE_SIZE: usize = 32; // >= MAX_IN_FLIGHT * 3 = 24 descriptors
const SYNC_SPIN_LIMIT: usize = 1_000_000;

const CLIENT_START_LBA: u64 = 0;
const CLIENT_BLOCKS: u64 = 4;
const WASM_START_LBA: u64 = 4;
const MIN_WASM_BLOCKS: u64 = WASM_TOTAL_BLOCKS;
const MAX_WASM_DISK_BLOCKS: u64 = 16 * 1024 * 1024; // 64 GiB max 4 KiB blocks
const MAX_GPT_TABLE_BYTES: usize = 16 * 1024; // Standard 128 x 128B GPT partition array

const VIRTIO_BLK_F_FLUSH: u32 = 1 << 9;
const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;
const VIRTIO_BLK_T_FLUSH: u32 = 4;

#[repr(C)]
struct VirtioBlkReqHeader {
    req_type: u32,
    reserved: u32,
    sector: u64,
}

#[repr(C, align(4096))]
struct DmaMeta {
    descs: [VirtqDesc; QUEUE_SIZE],
    avail: VirtqAvail<QUEUE_SIZE>,
    used: VirtqUsed<QUEUE_SIZE>,
    hdrs: [VirtioBlkReqHeader; MAX_IN_FLIGHT],
    statuses: [u8; MAX_IN_FLIGHT],
}

#[repr(C, align(4096))]
struct DmaArea {
    meta: DmaMeta,
    data: [[u8; BLOCK_SIZE]; MAX_IN_FLIGHT],
}

const DMA_PAGES: u64 = (core::mem::size_of::<DmaArea>() / BLOCK_SIZE) as u64;
const _: () = assert!(core::mem::size_of::<DmaArea>() == (1 + MAX_IN_FLIGHT) * BLOCK_SIZE);

#[derive(Clone, Copy)]
enum DmaSlot {
    Free,
    /// Slot leaked after a hardware timeout — never reused while device might still DMA to it.
    TimedOut,
    Async { io_id: u64, req_type: u32 },
    Sync { req_type: u32 },
}

struct Completion {
    dma_idx: usize,
    slot: DmaSlot,
    ok: bool,
}

struct VirtioBlk {
    pci: VirtioPci,
    notify_off: u16,
    dma: *mut DmaArea,
    dma_pa: PhysAddr,
    avail_idx: u16,
    used_idx: u16,
    has_flush: bool,
    capacity_sectors: u64,
    capacity_blocks: u64,
    slots: [DmaSlot; MAX_IN_FLIGHT],
    in_flight: usize,
    in_flight_writes: usize,
    peak_depth: usize,
}

impl VirtioBlk {
    fn init(mmio: MappedMmio, dma_va: VirtAddr, dma_pa: PhysAddr) -> Result<Self, SysError> {
        let pci = VirtioPci::new(mmio)?;
        let accepted = pci.reset_and_negotiate(VIRTIO_BLK_F_FLUSH)?;
        let has_flush = accepted & VIRTIO_BLK_F_FLUSH != 0;

        let dma = dma_va.as_usize() as *mut DmaArea;
        unsafe {
            core::ptr::write_volatile(&raw mut (*dma).meta.avail.flags, VIRTQ_AVAIL_F_NO_INTERRUPT);
        }

        let desc_pa = dma_pa.add((offset_of!(DmaArea, meta) + offset_of!(DmaMeta, descs)) as u64);
        let avail_pa = dma_pa.add((offset_of!(DmaArea, meta) + offset_of!(DmaMeta, avail)) as u64);
        let used_pa = dma_pa.add((offset_of!(DmaArea, meta) + offset_of!(DmaMeta, used)) as u64);
        let notify_off = pci.setup_queue(0, QUEUE_SIZE as u16, desc_pa, avail_pa, used_pa)?;
        pci.driver_ok();

        let capacity_sectors = loop {
            let gen1 = pci.config_generation();
            let lo = pci.device_cfg_u32(0)? as u64;
            let hi = pci.device_cfg_u32(4)? as u64;
            let gen2 = pci.config_generation();
            if gen1 == gen2 {
                break (hi << 32) | lo;
            }
        };

        Ok(Self {
            pci,
            notify_off,
            dma,
            dma_pa,
            avail_idx: 0,
            used_idx: 0,
            has_flush,
            capacity_sectors,
            capacity_blocks: capacity_sectors / SECTORS_PER_BLOCK,
            slots: [DmaSlot::Free; MAX_IN_FLIGHT],
            in_flight: 0,
            in_flight_writes: 0,
            peak_depth: 0,
        })
    }

    #[inline]
    fn dma_phys(&self, field_offset: usize) -> u64 {
        self.dma_pa.add(field_offset as u64).as_u64()
    }

    #[inline]
    fn dma_data_ptr(&self, idx: usize) -> *mut u8 {
        unsafe { (&raw mut (*self.dma).data[idx]) as *mut u8 }
    }

    fn alloc_slot(&self) -> Option<usize> {
        self.slots.iter().position(|s| matches!(s, DmaSlot::Free))
    }

    /// Enqueue a descriptor chain into the VirtIO avail ring without ringing the doorbell yet.
    fn enqueue_slot(
        &mut self,
        dma_idx: usize,
        slot_kind: DmaSlot,
        req_type: u32,
        abs_lba: u64,
    ) -> Result<(), SysError> {
        let sector = abs_lba
            .checked_mul(SECTORS_PER_BLOCK)
            .ok_or(SysError::OutOfBounds)?;
        let hdr_pa = self.dma_phys(
            offset_of!(DmaArea, meta)
                + offset_of!(DmaMeta, hdrs)
                + dma_idx * core::mem::size_of::<VirtioBlkReqHeader>(),
        );
        let data_pa = self.dma_phys(offset_of!(DmaArea, data) + dma_idx * BLOCK_SIZE);
        let status_pa =
            self.dma_phys(offset_of!(DmaArea, meta) + offset_of!(DmaMeta, statuses) + dma_idx);
        let head = (dma_idx * 3) as u16;

        unsafe {
            // Zero private DMA bounce buffer before reads so stale bytes from another badge never leak.
            if req_type == VIRTIO_BLK_T_IN {
                core::ptr::write_bytes(self.dma_data_ptr(dma_idx), 0, BLOCK_SIZE);
            }

            let meta = &raw mut (*self.dma).meta;
            core::ptr::write_volatile(
                &raw mut (*meta).hdrs[dma_idx],
                VirtioBlkReqHeader {
                    req_type,
                    reserved: 0,
                    sector,
                },
            );
            core::ptr::write_volatile(&raw mut (*meta).statuses[dma_idx], 0xFF);

            let descs = &raw mut (*meta).descs as *mut VirtqDesc;
            if req_type == VIRTIO_BLK_T_FLUSH {
                core::ptr::write_volatile(
                    descs.add(head as usize),
                    VirtqDesc {
                        addr: hdr_pa,
                        len: 16,
                        flags: VRING_DESC_F_NEXT,
                        next: head + 1,
                    },
                );
                core::ptr::write_volatile(
                    descs.add((head + 1) as usize),
                    VirtqDesc {
                        addr: status_pa,
                        len: 1,
                        flags: VRING_DESC_F_WRITE,
                        next: 0,
                    },
                );
            } else {
                let data_flags = if req_type == VIRTIO_BLK_T_IN {
                    VRING_DESC_F_NEXT | VRING_DESC_F_WRITE
                } else {
                    VRING_DESC_F_NEXT
                };
                core::ptr::write_volatile(
                    descs.add(head as usize),
                    VirtqDesc {
                        addr: hdr_pa,
                        len: 16,
                        flags: VRING_DESC_F_NEXT,
                        next: head + 1,
                    },
                );
                core::ptr::write_volatile(
                    descs.add((head + 1) as usize),
                    VirtqDesc {
                        addr: data_pa,
                        len: BLOCK_SIZE as u32,
                        flags: data_flags,
                        next: head + 2,
                    },
                );
                core::ptr::write_volatile(
                    descs.add((head + 2) as usize),
                    VirtqDesc {
                        addr: status_pa,
                        len: 1,
                        flags: VRING_DESC_F_WRITE,
                        next: 0,
                    },
                );
            }

            let avail_slot = (self.avail_idx as usize) % QUEUE_SIZE;
            core::ptr::write_volatile(&raw mut (*meta).avail.ring[avail_slot], head);
            dmb_sy();
            self.avail_idx = self.avail_idx.wrapping_add(1);
            core::ptr::write_volatile(&raw mut (*meta).avail.idx, self.avail_idx);
        }

        self.slots[dma_idx] = slot_kind;
        self.in_flight += 1;
        if req_type == VIRTIO_BLK_T_OUT {
            self.in_flight_writes += 1;
        }
        if self.in_flight > self.peak_depth {
            self.peak_depth = self.in_flight;
            if self.peak_depth == 2 {
                uprintln!("EL0[blkd]: concurrent VirtIO-Blk queue depth >= 2 active");
            }
        }
        Ok(())
    }

    fn ring_doorbell(&self) -> Result<(), SysError> {
        self.pci.notify(0, self.notify_off)
    }

    /// Pop one completed VirtIO-Blk descriptor chain from `used.ring`, skipping any late
    /// `TimedOut` or malformed entries so valid completions behind them are never hidden.
    fn poll_one_completion(&mut self) -> Option<Completion> {
        for _ in 0..QUEUE_SIZE {
            let hw_idx = unsafe { core::ptr::read_volatile(&raw const (*self.dma).meta.used.idx) };
            if hw_idx == self.used_idx {
                return None;
            }
            dmb_sy();
            let used_slot = (self.used_idx as usize) % QUEUE_SIZE;
            let elem = unsafe {
                core::ptr::read_volatile(&raw const (*self.dma).meta.used.ring[used_slot])
            };
            self.used_idx = self.used_idx.wrapping_add(1);

            if elem.id % 3 != 0 {
                continue;
            }
            let dma_idx = (elem.id / 3) as usize;
            if dma_idx >= MAX_IN_FLIGHT {
                continue;
            }
            let slot = self.slots[dma_idx];
            let req_type = match slot {
                DmaSlot::Async { req_type, .. } | DmaSlot::Sync { req_type } => req_type,
                DmaSlot::TimedOut => {
                    // Device finished DMA for a timed-out request — safe to reclaim slot now.
                    self.slots[dma_idx] = DmaSlot::Free;
                    continue;
                }
                DmaSlot::Free => continue,
            };

            let st =
                unsafe { core::ptr::read_volatile(&raw const (*self.dma).meta.statuses[dma_idx]) };
            let short_read = req_type == VIRTIO_BLK_T_IN && (elem.len as usize) < BLOCK_SIZE + 1;
            let ok = st == 0 && !short_read;

            self.slots[dma_idx] = DmaSlot::Free;
            self.in_flight -= 1;
            if req_type == VIRTIO_BLK_T_OUT {
                self.in_flight_writes -= 1;
            }

            return Some(Completion { dma_idx, slot, ok });
        }
        None
    }

    /// Blocking single-request submit used exclusively for Slice 02's sync `client` regression
    /// when `in_flight == 0`.
    fn submit_sync(&mut self, req_type: u32, abs_lba: u64, shm: SharedPage) -> Result<(), SysError> {
        let dma_idx = self.alloc_slot().ok_or(SysError::NoMem)?;
        if req_type == VIRTIO_BLK_T_OUT {
            unsafe { shm.copy_to_raw(self.dma_data_ptr(dma_idx), BLOCK_SIZE) };
        }
        self.enqueue_slot(dma_idx, DmaSlot::Sync { req_type }, req_type, abs_lba)?;
        self.ring_doorbell()?;

        for _ in 0..SYNC_SPIN_LIMIT {
            if let Some(c) = self.poll_one_completion()
                && c.dma_idx == dma_idx
            {
                if !c.ok {
                    return Err(SysError::Io);
                }
                if req_type == VIRTIO_BLK_T_IN {
                    unsafe { shm.copy_from_raw(self.dma_data_ptr(dma_idx), BLOCK_SIZE) };
                }
                return Ok(());
            }
            user::yield_now();
        }

        // Never reuse a DMA slot after timeout: hardware might still write to it.
        self.slots[dma_idx] = DmaSlot::TimedOut;
        self.in_flight = self.in_flight.saturating_sub(1);
        if req_type == VIRTIO_BLK_T_OUT {
            self.in_flight_writes = self.in_flight_writes.saturating_sub(1);
        }
        Err(SysError::Io)
    }

    /// Blocking single-block read into a private stack buffer (used only during boot GPT probe).
    fn read_block_sync_buf(
        &mut self,
        abs_lba: u64,
        dst: &mut [u8; BLOCK_SIZE],
    ) -> Result<(), SysError> {
        if abs_lba >= self.capacity_blocks {
            return Err(SysError::OutOfBounds);
        }
        let dma_idx = self.alloc_slot().ok_or(SysError::NoMem)?;
        self.enqueue_slot(
            dma_idx,
            DmaSlot::Sync {
                req_type: VIRTIO_BLK_T_IN,
            },
            VIRTIO_BLK_T_IN,
            abs_lba,
        )?;
        self.ring_doorbell()?;

        for _ in 0..SYNC_SPIN_LIMIT {
            if let Some(c) = self.poll_one_completion()
                && c.dma_idx == dma_idx
            {
                if !c.ok {
                    return Err(SysError::Io);
                }
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        self.dma_data_ptr(dma_idx),
                        dst.as_mut_ptr(),
                        BLOCK_SIZE,
                    );
                }
                return Ok(());
            }
            user::yield_now();
        }

        self.slots[dma_idx] = DmaSlot::TimedOut;
        self.in_flight = self.in_flight.saturating_sub(1);
        Err(SysError::Io)
    }
}

/// Inspect block 0 (sectors 0 & 1) for MBR/GPT partitioning:
/// - `NotPartitioned`: raw unpartitioned disk (`(0, capacity_blocks, false)`).
/// - `Valid(hdr)`: locate unique, non-overlapping `ALAKIR_DATA_PART_GUID` partition (fail-closed
///   if missing or corrupt, so MBR/GPT/ESP can NEVER be clobbered!).
/// - `InvalidOrUnsupported`: fail closed immediately (`Err(SysError::Io)`).
fn probe_disk_region(blk: &mut VirtioBlk) -> Result<(u64, u64, bool), SysError> {
    if blk.capacity_blocks == 0 {
        return Err(SysError::Io);
    }
    let total_sectors = blk.capacity_sectors;
    let mut blk0 = [0u8; BLOCK_SIZE];
    blk.read_block_sync_buf(0, &mut blk0)?;

    let mut sector0 = [0u8; 512];
    sector0.copy_from_slice(&blk0[0..512]);
    let mut sector1 = [0u8; 512];
    sector1.copy_from_slice(&blk0[512..1024]);
    let hdr = match probe_gpt_header(&sector0, &sector1, total_sectors) {
        GptProbe::NotPartitioned => return Ok((0, blk.capacity_blocks, false)),
        GptProbe::InvalidOrUnsupported => {
            uprintln!("EL0[blkd]: FAIL corrupt or unsupported MBR/GPT partition table (fail-closed)");
            return Err(SysError::Io);
        }
        GptProbe::Valid(h) => h,
    };

    let Some(table_bytes) = (hdr.num_part_entries as usize).checked_mul(hdr.part_entry_size as usize)
    else {
        return Err(SysError::Io);
    };
    if table_bytes == 0 || table_bytes > MAX_GPT_TABLE_BYTES {
        uprintln!("EL0[blkd]: FAIL unsupported GPT entry table size ({table_bytes}B)");
        return Err(SysError::Io);
    }

    let mut entries = [0u8; MAX_GPT_TABLE_BYTES];
    let Some(start_byte) = hdr.part_entries_lba.checked_mul(512) else {
        return Err(SysError::Io);
    };
    let mut copied = 0usize;
    let mut cur_blk = [0u8; BLOCK_SIZE];
    while copied < table_bytes {
        let abs_byte = start_byte
            .checked_add(copied as u64)
            .ok_or(SysError::OutOfBounds)?;
        let blk_idx = abs_byte / (BLOCK_SIZE as u64);
        let blk_off = (abs_byte % (BLOCK_SIZE as u64)) as usize;
        let take = (table_bytes - copied).min(BLOCK_SIZE - blk_off);
        if blk_idx == 0 {
            entries[copied..copied + take].copy_from_slice(&blk0[blk_off..blk_off + take]);
        } else {
            blk.read_block_sync_buf(blk_idx, &mut cur_blk)?;
            entries[copied..copied + take].copy_from_slice(&cur_blk[blk_off..blk_off + take]);
        }
        copied += take;
    }

    let Some((part_base_block, part_blocks)) =
        find_alakir_data_partition(&hdr, &entries[..table_bytes], total_sectors)
    else {
        uprintln!(
            "EL0[blkd]: FAIL GPT disk detected without AlakirOS data partition (fail-closed)"
        );
        return Err(SysError::Io);
    };
    Ok((part_base_block, part_blocks, true))
}

fn resolve_lba(start: u64, blocks: u64, rel_lba: u64, capacity_blocks: u64) -> Result<u64, SysError> {
    if rel_lba >= blocks {
        return Err(SysError::OutOfBounds);
    }
    let abs = start.checked_add(rel_lba).ok_or(SysError::OutOfBounds)?;
    if abs >= capacity_blocks {
        return Err(SysError::OutOfBounds);
    }
    Ok(abs)
}

fn handle_sync_client(
    blk: &mut VirtioBlk,
    disk_base_block: u64,
    badge: Badge,
    shm_client: SharedPage,
    words: [u64; 4],
) -> Result<(), SysError> {
    if badge != CLIENT_BLK_BADGE {
        return Err(SysError::Perm);
    }
    match BlkReq::from_words(words)? {
        BlkReq::Read { lba } => {
            let abs = resolve_lba(
                disk_base_block.saturating_add(CLIENT_START_LBA),
                CLIENT_BLOCKS,
                lba,
                blk.capacity_blocks,
            )?;
            blk.submit_sync(VIRTIO_BLK_T_IN, abs, shm_client)
        }
        BlkReq::Write { lba } => {
            let abs = resolve_lba(
                disk_base_block.saturating_add(CLIENT_START_LBA),
                CLIENT_BLOCKS,
                lba,
                blk.capacity_blocks,
            )?;
            blk.submit_sync(VIRTIO_BLK_T_OUT, abs, shm_client)
        }
        BlkReq::Flush => {
            if blk.has_flush {
                blk.submit_sync(VIRTIO_BLK_T_FLUSH, 0, shm_client)
            } else {
                Ok(())
            }
        }
    }
}

fn push_cqe_or_quarantine(
    cq: &mut Producer<BlkCqe, BLK_RING_CAP>,
    cqe: BlkCqe,
    quarantined: &mut bool,
) -> bool {
    match cq.try_push(cqe) {
        Ok(()) => true,
        Err(RingErr::CorruptPeer | RingErr::Full | RingErr::TooLarge) => {
            uprintln!("EL0[blkd]: quarantining wasm-sys ring (CQ corrupt/full)");
            *quarantined = true;
            false
        }
    }
}

fn run() -> Result<(), SysError> {
    let mmio = user::map_mmio(BLKD_CAP_MMIO, MMIO_VA)?;
    if user::write_raw(mmio.base(), 16) != Err(SysError::Fault) {
        uprintln!("EL0[blkd]: FAIL SYS_WRITE on MMIO page was not rejected");
        return Err(SysError::Fault);
    }

    let shm_client = user::map_shared(BLKD_CAP_SHM_CLIENT, SHM_CLIENT_VA)?;
    let wasm_chan = user::map_shared_typed::<WasmBlkChannel>(BLKD_CAP_SHM_WASM, SHM_WASM_VA)?;
    // Safety: kernel mapped a zero-initialized shared region >= size_of::<WasmBlkChannel>();
    // blkd is the sole SQ consumer and sole CQ producer.
    let (mut wasm_sq, mut wasm_cq) = unsafe { WasmBlkChannel::split_server(wasm_chan) };

    let dma_pa = user::alloc_dma(DMA_PAGES, DMA_VA)?;
    let mut blk = VirtioBlk::init(mmio, DMA_VA, dma_pa)?;
    let (disk_base_block, usable_blocks, is_gpt) = probe_disk_region(&mut blk)?;
    let wasm_blocks = usable_blocks
        .saturating_sub(CLIENT_BLOCKS)
        .min(MAX_WASM_DISK_BLOCKS);
    if wasm_blocks < MIN_WASM_BLOCKS
        || disk_base_block
            .checked_add(WASM_START_LBA)
            .and_then(|s| s.checked_add(wasm_blocks))
            .is_none_or(|e| e > blk.capacity_blocks)
    {
        return Err(SysError::Io);
    }

    uprintln!(
        "EL0[blkd]: virtio-blk-pci ready in ring 3 (async queue_depth={MAX_IN_FLIGHT}, mode={}, base_block={disk_base_block}, wasm_blocks={wasm_blocks} ({} MiB))",
        if is_gpt { "gpt" } else { "raw" },
        (wasm_blocks * (BLOCK_SIZE as u64)) / (1024 * 1024)
    );

    // Flush drain barrier state: VirtIO FLUSH only flushes writes already completed before it
    // is submitted, so we hold a queued flush until `blk.in_flight_writes == 0`, then issue ONE
    // device flush before admitting any SQEs behind it.
    let mut pending_flush_id: Option<u64> = None;
    let mut flush_in_flight = false;
    let mut wasm_quarantined = false;

    loop {
        let mut submitted = false;
        let mut completed_async = false;
        let mut rescan_sq = false;

        // 1. Drain completed VirtIO-Blk DMA slots (out-of-order safe).
        for _ in 0..MAX_IN_FLIGHT {
            let Some(comp) = blk.poll_one_completion() else {
                break;
            };
            if let DmaSlot::Async { io_id, req_type } = comp.slot {
                let status = if comp.ok { 0 } else { SysError::Io.to_raw() };
                if req_type == VIRTIO_BLK_T_FLUSH {
                    flush_in_flight = false;
                    if let Some(wait_id) = pending_flush_id.take()
                        && !wasm_quarantined
                        && push_cqe_or_quarantine(
                            &mut wasm_cq,
                            BlkCqe::new(wait_id, status),
                            &mut wasm_quarantined,
                        )
                    {
                        completed_async = true;
                    }
                } else if !wasm_quarantined {
                    let mut cqe = BlkCqe::new(io_id, status);
                    if req_type == VIRTIO_BLK_T_IN && comp.ok {
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                blk.dma_data_ptr(comp.dma_idx),
                                cqe.data.as_mut_ptr(),
                                BLOCK_SIZE,
                            );
                        }
                    }
                    if push_cqe_or_quarantine(&mut wasm_cq, cqe, &mut wasm_quarantined) {
                        completed_async = true;
                    }
                }
            }
        }

        // 2. Pop new SQEs from `wasm-sys` ring (respecting flush barrier & free DMA slots).
        if !wasm_quarantined && pending_flush_id.is_none() && !flush_in_flight {
            for _ in 0..BLK_RING_CAP {
                let free_slot = blk.alloc_slot();
                // If all slots are busy with live DMA, wait for completions; if all slots are
                // permanently TimedOut (`in_flight == 0`), pop and fail SQEs loudly with `Io`.
                if free_slot.is_none() && blk.in_flight > 0 {
                    break;
                }
                let sqe = match wasm_sq.try_pop() {
                    Ok(Some(s)) => s,
                    Ok(None) => break,
                    Err(_) => {
                        uprintln!("EL0[blkd]: quarantining wasm-sys ring (SQ corrupt)");
                        wasm_quarantined = true;
                        break;
                    }
                };
                if sqe.op == BLK_OP_CAPACITY {
                    let mut cqe = BlkCqe::new(sqe.io_id, 0);
                    cqe.data[0..8].copy_from_slice(&wasm_blocks.to_le_bytes());
                    if push_cqe_or_quarantine(&mut wasm_cq, cqe, &mut wasm_quarantined) {
                        completed_async = true;
                    }
                    continue;
                }
                let Some(dma_idx) = free_slot else {
                    if push_cqe_or_quarantine(
                        &mut wasm_cq,
                        BlkCqe::new(sqe.io_id, SysError::Io.to_raw()),
                        &mut wasm_quarantined,
                    ) {
                        completed_async = true;
                    }
                    continue;
                };

                match sqe.op {
                    BLK_OP_READ | BLK_OP_WRITE => {
                        let req_type = if sqe.op == BLK_OP_READ {
                            VIRTIO_BLK_T_IN
                        } else {
                            VIRTIO_BLK_T_OUT
                        };
                        match resolve_lba(
                            disk_base_block.saturating_add(WASM_START_LBA),
                            wasm_blocks,
                            sqe.lba,
                            blk.capacity_blocks,
                        ) {
                            Ok(abs_lba) => {
                                if req_type == VIRTIO_BLK_T_OUT {
                                    unsafe {
                                        core::ptr::copy_nonoverlapping(
                                            sqe.data.as_ptr(),
                                            blk.dma_data_ptr(dma_idx),
                                            BLOCK_SIZE,
                                        );
                                    }
                                }
                                if blk
                                    .enqueue_slot(
                                        dma_idx,
                                        DmaSlot::Async {
                                            io_id: sqe.io_id,
                                            req_type,
                                        },
                                        req_type,
                                        abs_lba,
                                    )
                                    .is_ok()
                                {
                                    submitted = true;
                                } else if push_cqe_or_quarantine(
                                    &mut wasm_cq,
                                    BlkCqe::new(sqe.io_id, SysError::Io.to_raw()),
                                    &mut wasm_quarantined,
                                ) {
                                    completed_async = true;
                                }
                            }
                            Err(e) => {
                                if push_cqe_or_quarantine(
                                    &mut wasm_cq,
                                    BlkCqe::new(sqe.io_id, e.to_raw()),
                                    &mut wasm_quarantined,
                                ) {
                                    completed_async = true;
                                }
                            }
                        }
                    }
                    BLK_OP_FLUSH => {
                        pending_flush_id = Some(sqe.io_id);
                        // Drain barrier: do not submit writes behind this flush until it finishes.
                        break;
                    }
                    _ => {
                        if push_cqe_or_quarantine(
                            &mut wasm_cq,
                            BlkCqe::new(sqe.io_id, SysError::InvalidArg.to_raw()),
                            &mut wasm_quarantined,
                        ) {
                            completed_async = true;
                        }
                    }
                }
            }
        }

        // 3. Once all prior writes complete, issue ONE device flush for the barrier.
        if let Some(wait_id) = pending_flush_id
            && !flush_in_flight
            && blk.in_flight_writes == 0
        {
            if blk.has_flush {
                if let Some(dma_idx) = blk.alloc_slot()
                    && blk
                        .enqueue_slot(
                            dma_idx,
                            DmaSlot::Async {
                                io_id: wait_id,
                                req_type: VIRTIO_BLK_T_FLUSH,
                            },
                            VIRTIO_BLK_T_FLUSH,
                            0,
                        )
                        .is_ok()
                {
                    flush_in_flight = true;
                    submitted = true;
                }
            } else {
                pending_flush_id = None;
                if !wasm_quarantined
                    && push_cqe_or_quarantine(
                        &mut wasm_cq,
                        BlkCqe::new(wait_id, 0),
                        &mut wasm_quarantined,
                    )
                {
                    completed_async = true;
                }
                // Re-scan SQ immediately so ops queued behind this flush are never stranded.
                rescan_sq = !wasm_quarantined;
            }
        }

        // 4. Single batched VirtIO doorbell + async notify to wasm-sys.
        if submitted {
            blk.ring_doorbell()?;
        }
        if completed_async && user::notify(BLKD_CAP_WASM_EP).is_err() {
            uprintln!("EL0[blkd]: quarantining wasm-sys ring (peer notify failed)");
            wasm_quarantined = true;
        }

        // 5. Block in `ipc_recv` ONLY when zero VirtIO DMA is in flight (NO_INTERRUPT mode).
        if rescan_sq {
            continue;
        }
        if blk.in_flight == 0 && !flush_in_flight && pending_flush_id.is_none() {
            let (badge, words) = user::ipc_recv(BLKD_CAP_EP)?;
            if badge == NOTIFY_BADGE {
                if words[0] & WASM_BLK_BADGE.0 != 0 {
                    continue;
                }
            } else {
                let status =
                    match handle_sync_client(&mut blk, disk_base_block, badge, shm_client, words) {
                    Ok(()) => 0u64,
                    Err(e) => e.to_raw() as u64,
                };
                let _ = user::ipc_reply([status, 0, 0, 0]);
            }
        } else {
            user::yield_now();
        }
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(_arg0: u64) -> ! {
    match run() {
        Ok(()) => user::exit(0),
        Err(e) => {
            uprintln!("EL0[blkd]: FAIL {e}");
            user::exit(1);
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    uprintln!("EL0[blkd]: panic");
    user::exit(101);
}
