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
    BlkReq, CLIENT_BLK_BADGE, MappedMmio, NOTIFY_BADGE, PhysAddr, SysError, VIRTIO_PCI_DEV_SCSI,
    VirtAddr, WASM_BLK_BADGE, WASM_TOTAL_BLOCKS, uprintln,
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

// VirtIO 1.0 SCSI (OASIS VirtIO 1.2 §5.6) constants
const VIRTIO_SCSI_REQUESTQ: u16 = 2;
const VIRTIO_SCSI_S_OK: u8 = 0;
const SCSI_STATUS_GOOD: u8 = 0x00;
const SCSI_STATUS_CHECK_CONDITION: u8 = 0x02;
const SCSI_CMD_TEST_UNIT_READY: u8 = 0x00;
const SCSI_CMD_INQUIRY: u8 = 0x12;
const SCSI_CMD_READ_16: u8 = 0x88;
const SCSI_CMD_WRITE_16: u8 = 0x8A;
const SCSI_CMD_SYNCHRONIZE_CACHE_10: u8 = 0x35;
const SCSI_CMD_SERVICE_ACTION_IN_16: u8 = 0x9E;
const SCSI_SAI_READ_CAPACITY_16: u8 = 0x10;
const SCSI_PERIPH_DIRECT_ACCESS: u8 = 0x00;

#[repr(C)]
struct VirtioBlkReqHeader {
    req_type: u32,
    reserved: u32,
    sector: u64,
}

/// VirtIO 1.0 SCSI command request header (51 bytes exact, OASIS VirtIO 1.2 §5.6.6.1).
#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioScsiCmdReq {
    lun: [u8; 8],
    tag: [u8; 8],
    task_attr: u8,
    prio: u8,
    crn: u8,
    cdb: [u8; 32],
}
const _: () = assert!(core::mem::size_of::<VirtioScsiCmdReq>() == 51);

/// VirtIO 1.0 SCSI command response header (108 bytes exact, OASIS VirtIO 1.2 §5.6.6.1).
#[repr(C)]
#[derive(Clone, Copy)]
struct VirtioScsiCmdResp {
    sense_len: u32,
    resid: u32,
    status_qualifier: u16,
    status: u8,
    response: u8,
    sense: [u8; 96],
}
const _: () = assert!(core::mem::size_of::<VirtioScsiCmdResp>() == 108);

#[repr(C, align(4096))]
struct DmaMeta {
    descs: [VirtqDesc; QUEUE_SIZE],
    avail: VirtqAvail<QUEUE_SIZE>,
    used: VirtqUsed<QUEUE_SIZE>,
    hdrs: [VirtioBlkReqHeader; MAX_IN_FLIGHT],
    statuses: [u8; MAX_IN_FLIGHT],
    scsi_reqs: [VirtioScsiCmdReq; MAX_IN_FLIGHT],
    scsi_resps: [VirtioScsiCmdResp; MAX_IN_FLIGHT],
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

#[derive(Clone, Copy)]
enum StorageBackend {
    VirtioBlk,
    VirtioScsi {
        target: u8,
        lun: u16,
        logical_blocks_per_4k: u32,
        next_tag: u64,
    },
}

const VIRTIO_SCSI_RESP_HDR_LEN: usize = 12; // VirtIO 1.2 §5.6.6.1 header before sense[96]
const SCSI_SENSE_KEY_UNIT_ATTENTION: u8 = 0x06;
const MAX_SCSI_UA_RETRIES: u8 = 2;

#[inline]
const fn encode_virtio_scsi_lun(target: u8, lun: u16) -> [u8; 8] {
    [
        1,
        target,
        0x40 | (((lun >> 8) as u8) & 0x3F),
        (lun & 0xFF) as u8,
        0,
        0,
        0,
        0,
    ]
}

#[inline]
const fn scsi_sense_key(resp: &VirtioScsiCmdResp) -> u8 {
    if resp.sense_len < 3 {
        return 0;
    }
    let code = resp.sense[0] & 0x7E;
    if code == 0x72 {
        // Descriptor format sense data (SPC-4 §4.5.2)
        resp.sense[1] & 0x0F
    } else {
        // Fixed format sense data (SPC-4 §4.5.3)
        resp.sense[2] & 0x0F
    }
}

struct VirtioBlk {
    pci: VirtioPci,
    backend: StorageBackend,
    queue_idx: u16,
    notify_off: u16,
    dma: *mut DmaArea,
    dma_pa: PhysAddr,
    avail_idx: u16,
    used_idx: u16,
    has_flush: bool,
    capacity_sectors: u64,
    capacity_blocks: u64,
    slots: [DmaSlot; MAX_IN_FLIGHT],
    slot_lba: [u64; MAX_IN_FLIGHT],
    slot_retries: [u8; MAX_IN_FLIGHT],
    in_flight: usize,
    in_flight_writes: usize,
    peak_depth: usize,
}

impl Drop for VirtioBlk {
    fn drop(&mut self) {
        self.pci.reset();
    }
}

impl VirtioBlk {
    fn init(mmio: MappedMmio, dma_va: VirtAddr, dma_pa: PhysAddr) -> Result<Self, SysError> {
        if mmio.device_id() == VIRTIO_PCI_DEV_SCSI {
            Self::init_scsi(mmio, dma_va, dma_pa)
        } else {
            Self::init_blk(mmio, dma_va, dma_pa)
        }
    }

    fn init_blk(mmio: MappedMmio, dma_va: VirtAddr, dma_pa: PhysAddr) -> Result<Self, SysError> {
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
            backend: StorageBackend::VirtioBlk,
            queue_idx: 0,
            notify_off,
            dma,
            dma_pa,
            avail_idx: 0,
            used_idx: 0,
            has_flush,
            capacity_sectors,
            capacity_blocks: capacity_sectors / SECTORS_PER_BLOCK,
            slots: [DmaSlot::Free; MAX_IN_FLIGHT],
            slot_lba: [0; MAX_IN_FLIGHT],
            slot_retries: [0; MAX_IN_FLIGHT],
            in_flight: 0,
            in_flight_writes: 0,
            peak_depth: 0,
        })
    }

    fn init_scsi(mmio: MappedMmio, dma_va: VirtAddr, dma_pa: PhysAddr) -> Result<Self, SysError> {
        let pci = VirtioPci::new(mmio)?;
        let _accepted = pci.reset_and_negotiate(0)?;

        // OASIS VirtIO 1.2 §5.6.4 `struct virtio_scsi_config`:
        //   offset  8: max_sectors (le32)
        //   offset 20: sense_size  (le32, must match our 96-byte VirtioScsiCmdResp.sense)
        //   offset 24: cdb_size    (le32, must match our 32-byte VirtioScsiCmdReq.cdb)
        //   offset 28: max_channel (le16) | max_target (le16 at offset 30)
        //   offset 32: max_lun     (le32)
        let max_sectors = pci.device_cfg_u32(8)?;
        let sense_size = pci.device_cfg_u32(20)?;
        let cdb_size = pci.device_cfg_u32(24)?;
        if sense_size != 96 || cdb_size != 32 || (max_sectors != 0 && max_sectors < 8) {
            uprintln!(
                "EL0[blkd]: FAIL unsupported VirtIO-SCSI config (sense={} cdb={} max_sectors={})",
                sense_size,
                cdb_size,
                max_sectors
            );
            pci.reset();
            return Err(SysError::Io);
        }
        let max_target_id = ((pci.device_cfg_u32(28)? >> 16) & 0xFFFF).min(15) as u8;
        let max_lun_id = pci.device_cfg_u32(32)?.min(7) as u16;

        let dma = dma_va.as_usize() as *mut DmaArea;
        unsafe {
            core::ptr::write_volatile(&raw mut (*dma).meta.avail.flags, VIRTQ_AVAIL_F_NO_INTERRUPT);
        }

        let desc_pa = dma_pa.add((offset_of!(DmaArea, meta) + offset_of!(DmaMeta, descs)) as u64);
        let avail_pa = dma_pa.add((offset_of!(DmaArea, meta) + offset_of!(DmaMeta, avail)) as u64);
        let used_pa = dma_pa.add((offset_of!(DmaArea, meta) + offset_of!(DmaMeta, used)) as u64);
        let notify_off = pci.setup_queue(
            VIRTIO_SCSI_REQUESTQ,
            QUEUE_SIZE as u16,
            desc_pa,
            avail_pa,
            used_pa,
        )?;
        pci.driver_ok();

        let mut dev = Self {
            pci,
            backend: StorageBackend::VirtioScsi {
                target: 0,
                lun: 0,
                logical_blocks_per_4k: 8,
                next_tag: 1,
            },
            queue_idx: VIRTIO_SCSI_REQUESTQ,
            notify_off,
            dma,
            dma_pa,
            avail_idx: 0,
            used_idx: 0,
            has_flush: true,
            capacity_sectors: 0,
            capacity_blocks: 0,
            slots: [DmaSlot::Free; MAX_IN_FLIGHT],
            slot_lba: [0; MAX_IN_FLIGHT],
            slot_retries: [0; MAX_IN_FLIGHT],
            in_flight: 0,
            in_flight_writes: 0,
            peak_depth: 0,
        };

        // Probe SCSI targets `0..=max_target_id` and LUNs `0..=max_lun_id` (skipping CD-ROM `0x05`
        // and disconnected Peripheral Qualifiers `bits 7:5 != 0`) for the first connected
        // Direct-Access Block Device (`inq_buf[0] == 0x00`).
        let mut found: Option<(u8, u16, u32, u64, u64)> = None;
        'scan: for target in 0..=max_target_id {
            for lun in 0..=max_lun_id {
                let mut inq_cdb = [0u8; 32];
                inq_cdb[0] = SCSI_CMD_INQUIRY;
                inq_cdb[4] = 36;
                let mut inq_buf = [0u8; 36];
                // Propagate transport timeout (`Err`) immediately so we never reuse a timed-out DMA slot!
                let (resp_code, scsi_st, xfer) =
                    dev.exec_scsi_sync(target, lun, &inq_cdb, Some(&mut inq_buf))?;
                if resp_code != VIRTIO_SCSI_S_OK {
                    if lun == 0 {
                        break; // Target absent — skip remaining LUNs on this target.
                    }
                    continue;
                }
                if scsi_st != SCSI_STATUS_GOOD || xfer < 5 {
                    continue;
                }
                // Exact byte match requires Peripheral Qualifier == 0b000 (connected) AND
                // Peripheral Device Type == 0x00 (Direct-Access Block Device).
                if inq_buf[0] != SCSI_PERIPH_DIRECT_ACCESS {
                    continue;
                }

                // Clear any cold-boot UNIT ATTENTION via TEST UNIT READY.
                let tur_cdb = [SCSI_CMD_TEST_UNIT_READY; 32];
                for _ in 0..4 {
                    let (rc, st, _) = dev.exec_scsi_sync(target, lun, &tur_cdb, None)?;
                    if rc == VIRTIO_SCSI_S_OK && st == SCSI_STATUS_GOOD {
                        break;
                    }
                    if rc != VIRTIO_SCSI_S_OK || st != SCSI_STATUS_CHECK_CONDITION {
                        break;
                    }
                }

                // Query exact capacity and logical block length via READ CAPACITY (16), retrying
                // if a transient UNIT ATTENTION fires right before READ CAPACITY.
                let mut rc_cdb = [0u8; 32];
                rc_cdb[0] = SCSI_CMD_SERVICE_ACTION_IN_16;
                rc_cdb[1] = SCSI_SAI_READ_CAPACITY_16;
                rc_cdb[13] = 32; // allocation length = 32
                let mut rc_buf = [0u8; 32];
                let mut rc_ok = false;
                for _ in 0..3 {
                    let (rc, st, xfer) =
                        dev.exec_scsi_sync(target, lun, &rc_cdb, Some(&mut rc_buf))?;
                    if rc == VIRTIO_SCSI_S_OK && st == SCSI_STATUS_GOOD && xfer >= 12 {
                        rc_ok = true;
                        break;
                    }
                    if rc != VIRTIO_SCSI_S_OK || st != SCSI_STATUS_CHECK_CONDITION {
                        break;
                    }
                }
                if !rc_ok {
                    continue;
                }
                let last_lba = u64::from_be_bytes(rc_buf[0..8].try_into().unwrap());
                let block_len = u32::from_be_bytes(rc_buf[8..12].try_into().unwrap());
                // GPT & block layer currently require 512-byte logical sectors (fail closed on 4Kn).
                if block_len != 512 {
                    uprintln!(
                        "EL0[blkd]: skipping VirtIO-SCSI target={} lun={} unsupported logical_block={}B",
                        target,
                        lun,
                        block_len
                    );
                    continue;
                }
                let Some(total_logical) = last_lba.checked_add(1) else {
                    continue;
                };
                let cap_blocks = total_logical / SECTORS_PER_BLOCK;
                if cap_blocks > 0 {
                    found = Some((target, lun, block_len, total_logical, cap_blocks));
                    break 'scan;
                }
            }
        }

        let Some((target, lun, block_len, cap_sectors, cap_blocks)) = found else {
            uprintln!("EL0[blkd]: FAIL no direct-access VirtIO-SCSI disk target found");
            return Err(SysError::Io);
        };
        dev.backend = StorageBackend::VirtioScsi {
            target,
            lun,
            logical_blocks_per_4k: (BLOCK_SIZE as u32) / block_len,
            next_tag: 16,
        };
        dev.capacity_sectors = cap_sectors;
        dev.capacity_blocks = cap_blocks;
        uprintln!(
            "EL0[blkd]: virtio-scsi-pci ready (target={}, lun={}, logical_block={}B, sectors={})",
            target,
            lun,
            block_len,
            cap_sectors
        );
        Ok(dev)
    }

    /// Execute a single synchronous SCSI probe command (`INQUIRY`, `TEST UNIT READY`, `READ CAPACITY (16)`)
    /// on slot 0 during boot discovery before async rings start.
    /// Returns `Ok((virtio_response, scsi_status, bytes_transferred))` or `Err(SysError::Io)` on
    /// transport timeout/protocol violation (resetting the controller so no DMA remains live).
    fn exec_scsi_sync(
        &mut self,
        target: u8,
        lun: u16,
        cdb: &[u8; 32],
        read_dst: Option<&mut [u8]>,
    ) -> Result<(u8, u8, usize), SysError> {
        let dma_idx = 0usize;
        let head = 0u16;
        let req_pa = self.dma_phys(
            offset_of!(DmaArea, meta) + offset_of!(DmaMeta, scsi_reqs),
        );
        let resp_pa = self.dma_phys(
            offset_of!(DmaArea, meta) + offset_of!(DmaMeta, scsi_resps),
        );
        let data_pa = self.dma_phys(offset_of!(DmaArea, data));
        let tag = match &mut self.backend {
            StorageBackend::VirtioScsi { next_tag, .. } => {
                let t = *next_tag;
                *next_tag = next_tag.wrapping_add(1);
                t
            }
            StorageBackend::VirtioBlk => return Err(SysError::InvalidArg),
        };
        let req = VirtioScsiCmdReq {
            lun: encode_virtio_scsi_lun(target, lun),
            tag: tag.to_le_bytes(),
            task_attr: 0,
            prio: 0,
            crn: 0,
            cdb: *cdb,
        };
        let init_resp = VirtioScsiCmdResp {
            sense_len: 0,
            resid: 0,
            status_qualifier: 0,
            status: 0xFF,
            response: 0xFF,
            sense: [0u8; 96],
        };
        let req_len = read_dst.as_ref().map_or(0, |d| d.len().min(BLOCK_SIZE));
        unsafe {
            let meta = &raw mut (*self.dma).meta;
            core::ptr::write_volatile(&raw mut (*meta).scsi_reqs[dma_idx], req);
            core::ptr::write_volatile(&raw mut (*meta).scsi_resps[dma_idx], init_resp);
            let descs = &raw mut (*meta).descs as *mut VirtqDesc;
            if req_len > 0 {
                core::ptr::write_bytes(self.dma_data_ptr(dma_idx), 0, req_len);
                core::ptr::write_volatile(
                    descs.add(head as usize),
                    VirtqDesc {
                        addr: req_pa,
                        len: core::mem::size_of::<VirtioScsiCmdReq>() as u32,
                        flags: VRING_DESC_F_NEXT,
                        next: head + 1,
                    },
                );
                core::ptr::write_volatile(
                    descs.add((head + 1) as usize),
                    VirtqDesc {
                        addr: resp_pa,
                        len: core::mem::size_of::<VirtioScsiCmdResp>() as u32,
                        flags: VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
                        next: head + 2,
                    },
                );
                core::ptr::write_volatile(
                    descs.add((head + 2) as usize),
                    VirtqDesc {
                        addr: data_pa,
                        len: req_len as u32,
                        flags: VRING_DESC_F_WRITE,
                        next: 0,
                    },
                );
            } else {
                core::ptr::write_volatile(
                    descs.add(head as usize),
                    VirtqDesc {
                        addr: req_pa,
                        len: core::mem::size_of::<VirtioScsiCmdReq>() as u32,
                        flags: VRING_DESC_F_NEXT,
                        next: head + 1,
                    },
                );
                core::ptr::write_volatile(
                    descs.add((head + 1) as usize),
                    VirtqDesc {
                        addr: resp_pa,
                        len: core::mem::size_of::<VirtioScsiCmdResp>() as u32,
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
        self.ring_doorbell()?;

        for _ in 0..SYNC_SPIN_LIMIT {
            let hw_idx = unsafe { core::ptr::read_volatile(&raw const (*self.dma).meta.used.idx) };
            if hw_idx != self.used_idx {
                dmb_sy();
                let used_slot = (self.used_idx as usize) % QUEUE_SIZE;
                let elem = unsafe {
                    core::ptr::read_volatile(&raw const (*self.dma).meta.used.ring[used_slot])
                };
                self.used_idx = self.used_idx.wrapping_add(1);
                if elem.id != head as u32 || (elem.len as usize) < VIRTIO_SCSI_RESP_HDR_LEN {
                    self.pci.reset();
                    return Err(SysError::Io);
                }
                let resp = unsafe {
                    core::ptr::read_volatile(&raw const (*self.dma).meta.scsi_resps[dma_idx])
                };
                let xfer = if let Some(dst) = read_dst {
                    let avail_from_used = (elem.len as usize)
                        .saturating_sub(VIRTIO_SCSI_RESP_HDR_LEN)
                        .min(req_len);
                    let xfer = req_len
                        .saturating_sub(resp.resid as usize)
                        .min(avail_from_used);
                    if xfer > 0 {
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                self.dma_data_ptr(dma_idx),
                                dst.as_mut_ptr(),
                                xfer,
                            );
                        }
                    }
                    xfer
                } else {
                    0
                };
                return Ok((resp.response, resp.status, xfer));
            }
            user::yield_now();
        }
        self.pci.reset();
        Err(SysError::Io)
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
        let data_pa = self.dma_phys(offset_of!(DmaArea, data) + dma_idx * BLOCK_SIZE);
        let head = (dma_idx * 3) as u16;

        match &mut self.backend {
            StorageBackend::VirtioBlk => {
                let sector = abs_lba
                    .checked_mul(SECTORS_PER_BLOCK)
                    .ok_or(SysError::OutOfBounds)?;
                let hdr_pa = self.dma_phys(
                    offset_of!(DmaArea, meta)
                        + offset_of!(DmaMeta, hdrs)
                        + dma_idx * core::mem::size_of::<VirtioBlkReqHeader>(),
                );
                let status_pa = self.dma_phys(
                    offset_of!(DmaArea, meta) + offset_of!(DmaMeta, statuses) + dma_idx,
                );

                unsafe {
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
            }
            StorageBackend::VirtioScsi {
                target,
                lun,
                logical_blocks_per_4k,
                next_tag,
            } => {
                let target = *target;
                let lun = *lun;
                let nblocks = *logical_blocks_per_4k;
                let tag = *next_tag;
                *next_tag = next_tag.wrapping_add(1);
                let lba = abs_lba
                    .checked_mul(nblocks as u64)
                    .ok_or(SysError::OutOfBounds)?;
                let mut cdb = [0u8; 32];
                match req_type {
                    VIRTIO_BLK_T_IN => {
                        cdb[0] = SCSI_CMD_READ_16;
                        cdb[2..10].copy_from_slice(&lba.to_be_bytes());
                        cdb[10..14].copy_from_slice(&nblocks.to_be_bytes());
                    }
                    VIRTIO_BLK_T_OUT => {
                        cdb[0] = SCSI_CMD_WRITE_16;
                        cdb[2..10].copy_from_slice(&lba.to_be_bytes());
                        cdb[10..14].copy_from_slice(&nblocks.to_be_bytes());
                    }
                    VIRTIO_BLK_T_FLUSH => {
                        // SYNCHRONIZE CACHE (10) with LBA=0, count=0 flushes the entire LU
                        // (universally supported by QEMU scsi-hd / KVM / SBC-3, unlike 0x91).
                        cdb[0] = SCSI_CMD_SYNCHRONIZE_CACHE_10;
                    }
                    _ => return Err(SysError::InvalidArg),
                }
                let req = VirtioScsiCmdReq {
                    lun: encode_virtio_scsi_lun(target, lun),
                    tag: tag.to_le_bytes(),
                    task_attr: 0,
                    prio: 0,
                    crn: 0,
                    cdb,
                };
                let init_resp = VirtioScsiCmdResp {
                    sense_len: 0,
                    resid: 0,
                    status_qualifier: 0,
                    status: 0xFF,
                    response: 0xFF,
                    sense: [0u8; 96],
                };
                let req_pa = self.dma_phys(
                    offset_of!(DmaArea, meta)
                        + offset_of!(DmaMeta, scsi_reqs)
                        + dma_idx * core::mem::size_of::<VirtioScsiCmdReq>(),
                );
                let resp_pa = self.dma_phys(
                    offset_of!(DmaArea, meta)
                        + offset_of!(DmaMeta, scsi_resps)
                        + dma_idx * core::mem::size_of::<VirtioScsiCmdResp>(),
                );

                unsafe {
                    if req_type == VIRTIO_BLK_T_IN {
                        core::ptr::write_bytes(self.dma_data_ptr(dma_idx), 0, BLOCK_SIZE);
                    }
                    let meta = &raw mut (*self.dma).meta;
                    core::ptr::write_volatile(&raw mut (*meta).scsi_reqs[dma_idx], req);
                    core::ptr::write_volatile(&raw mut (*meta).scsi_resps[dma_idx], init_resp);

                    let descs = &raw mut (*meta).descs as *mut VirtqDesc;
                    match req_type {
                        VIRTIO_BLK_T_IN => {
                            // Device-readable (req) BEFORE device-writable (resp, data).
                            core::ptr::write_volatile(
                                descs.add(head as usize),
                                VirtqDesc {
                                    addr: req_pa,
                                    len: core::mem::size_of::<VirtioScsiCmdReq>() as u32,
                                    flags: VRING_DESC_F_NEXT,
                                    next: head + 1,
                                },
                            );
                            core::ptr::write_volatile(
                                descs.add((head + 1) as usize),
                                VirtqDesc {
                                    addr: resp_pa,
                                    len: core::mem::size_of::<VirtioScsiCmdResp>() as u32,
                                    flags: VRING_DESC_F_NEXT | VRING_DESC_F_WRITE,
                                    next: head + 2,
                                },
                            );
                            core::ptr::write_volatile(
                                descs.add((head + 2) as usize),
                                VirtqDesc {
                                    addr: data_pa,
                                    len: BLOCK_SIZE as u32,
                                    flags: VRING_DESC_F_WRITE,
                                    next: 0,
                                },
                            );
                        }
                        VIRTIO_BLK_T_OUT => {
                            // Device-readable (req, data) BEFORE device-writable (resp).
                            core::ptr::write_volatile(
                                descs.add(head as usize),
                                VirtqDesc {
                                    addr: req_pa,
                                    len: core::mem::size_of::<VirtioScsiCmdReq>() as u32,
                                    flags: VRING_DESC_F_NEXT,
                                    next: head + 1,
                                },
                            );
                            core::ptr::write_volatile(
                                descs.add((head + 1) as usize),
                                VirtqDesc {
                                    addr: data_pa,
                                    len: BLOCK_SIZE as u32,
                                    flags: VRING_DESC_F_NEXT,
                                    next: head + 2,
                                },
                            );
                            core::ptr::write_volatile(
                                descs.add((head + 2) as usize),
                                VirtqDesc {
                                    addr: resp_pa,
                                    len: core::mem::size_of::<VirtioScsiCmdResp>() as u32,
                                    flags: VRING_DESC_F_WRITE,
                                    next: 0,
                                },
                            );
                        }
                        _ => {
                            // SYNCHRONIZE CACHE (16): req -> resp
                            core::ptr::write_volatile(
                                descs.add(head as usize),
                                VirtqDesc {
                                    addr: req_pa,
                                    len: core::mem::size_of::<VirtioScsiCmdReq>() as u32,
                                    flags: VRING_DESC_F_NEXT,
                                    next: head + 1,
                                },
                            );
                            core::ptr::write_volatile(
                                descs.add((head + 1) as usize),
                                VirtqDesc {
                                    addr: resp_pa,
                                    len: core::mem::size_of::<VirtioScsiCmdResp>() as u32,
                                    flags: VRING_DESC_F_WRITE,
                                    next: 0,
                                },
                            );
                        }
                    }

                    let avail_slot = (self.avail_idx as usize) % QUEUE_SIZE;
                    core::ptr::write_volatile(&raw mut (*meta).avail.ring[avail_slot], head);
                    dmb_sy();
                    self.avail_idx = self.avail_idx.wrapping_add(1);
                    core::ptr::write_volatile(&raw mut (*meta).avail.idx, self.avail_idx);
                }
            }
        }

        self.slots[dma_idx] = slot_kind;
        self.slot_lba[dma_idx] = abs_lba;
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
        self.pci.notify(self.queue_idx, self.notify_off)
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
                    self.slot_retries[dma_idx] = 0;
                    continue;
                }
                DmaSlot::Free => continue,
            };

            let ok = match self.backend {
                StorageBackend::VirtioBlk => {
                    let st = unsafe {
                        core::ptr::read_volatile(&raw const (*self.dma).meta.statuses[dma_idx])
                    };
                    let short_read =
                        req_type == VIRTIO_BLK_T_IN && (elem.len as usize) < BLOCK_SIZE + 1;
                    st == 0 && !short_read
                }
                StorageBackend::VirtioScsi { .. } => {
                    let resp = unsafe {
                        core::ptr::read_volatile(&raw const (*self.dma).meta.scsi_resps[dma_idx])
                    };
                    // VirtIO 1.2 §2.7.8.2 & §5.6.6.1: on GOOD status with sense_len == 0, strict
                    // backends only need to write the 12-byte response header before sense[96].
                    let min_len = VIRTIO_SCSI_RESP_HDR_LEN
                        + if req_type == VIRTIO_BLK_T_IN {
                            BLOCK_SIZE
                        } else {
                            0
                        };
                    // Retry transient SCSI UNIT ATTENTION (e.g. KVM live migration / target event)
                    // transparently without surfacing a spurious `SysError::Io` to WAL/client!
                    if resp.response == VIRTIO_SCSI_S_OK
                        && resp.status == SCSI_STATUS_CHECK_CONDITION
                        && scsi_sense_key(&resp) == SCSI_SENSE_KEY_UNIT_ATTENTION
                        && self.slot_retries[dma_idx] < MAX_SCSI_UA_RETRIES
                    {
                        self.slot_retries[dma_idx] += 1;
                        self.slots[dma_idx] = DmaSlot::Free;
                        self.in_flight -= 1;
                        if req_type == VIRTIO_BLK_T_OUT {
                            self.in_flight_writes -= 1;
                        }
                        let retry_lba = self.slot_lba[dma_idx];
                        if self.enqueue_slot(dma_idx, slot, req_type, retry_lba).is_ok() {
                            let _ = self.ring_doorbell();
                            continue;
                        }
                        return Some(Completion {
                            dma_idx,
                            slot,
                            ok: false,
                        });
                    }
                    let ok = resp.response == VIRTIO_SCSI_S_OK
                        && resp.status == SCSI_STATUS_GOOD
                        && resp.resid == 0
                        && (elem.len as usize) >= min_len;
                    if !ok {
                        uprintln!(
                            "EL0[blkd]: scsi io err op={} resp={} status={:#x} resid={} len={} min={} sense={:#x}/{:#x}/{:#x}",
                            req_type,
                            resp.response,
                            resp.status,
                            resp.resid,
                            elem.len,
                            min_len,
                            scsi_sense_key(&resp),
                            resp.sense[12],
                            resp.sense[13]
                        );
                    }
                    ok
                }
            };

            self.slots[dma_idx] = DmaSlot::Free;
            self.slot_retries[dma_idx] = 0;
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
