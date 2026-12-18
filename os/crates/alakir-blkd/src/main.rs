#![no_std]
#![no_main]

use core::arch::asm;
use core::mem::offset_of;
use core::panic::PanicInfo;

use alakir_syscall::{
    BLKD_CAP_EP, BLKD_CAP_MMIO, BLKD_CAP_SHM, Badge, BlkReq, PhysAddr, SysError, VirtAddr,
    uprintln, user,
};

const MMIO_VA: VirtAddr = VirtAddr(0x0050_0000);
const SHM_VA: VirtAddr = VirtAddr(0x0060_0000);
const DMA_VA: VirtAddr = VirtAddr(0x0070_0000);
const BLOCK_SIZE: usize = 4096;
const SECTORS_PER_BLOCK: u64 = 8; // 8 * 512B = 4 KiB
const QUEUE_SIZE: usize = 16;

const STATUS_ACK: u32 = 1;
const STATUS_DRIVER: u32 = 2;
const STATUS_DRIVER_OK: u32 = 4;
const STATUS_FEATURES_OK: u32 = 8;

const VIRTIO_BLK_F_FLUSH: u32 = 1 << 9;
const VIRTIO_F_VERSION_1_WORD1: u32 = 1 << 0;

const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;
const VIRTIO_BLK_T_FLUSH: u32 = 4;

const VRING_DESC_F_NEXT: u16 = 1;
const VRING_DESC_F_WRITE: u16 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
struct VirtqAvail {
    flags: u16,
    idx: u16,
    ring: [u16; QUEUE_SIZE],
    used_event: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VirtqUsedElem {
    id: u32,
    len: u32,
}

#[repr(C)]
struct VirtqUsed {
    flags: u16,
    idx: u16,
    ring: [VirtqUsedElem; QUEUE_SIZE],
    avail_event: u16,
}

#[repr(C)]
struct VirtioBlkReqHeader {
    req_type: u32,
    reserved: u32,
    sector: u64,
}

/// Contiguous 2-page DMA layout; Rust computes exact field offsets via `offset_of!`.
#[repr(C, align(4096))]
struct DmaArea {
    descs: [VirtqDesc; QUEUE_SIZE],
    avail: VirtqAvail,
    used: VirtqUsed,
    hdr: VirtioBlkReqHeader,
    status: u8,
    _pad: [u8; 4096 - 256 - 40 - 136 - 16 - 1],
    data: [u8; BLOCK_SIZE],
}

const _: () = assert!(core::mem::size_of::<DmaArea>() == 2 * BLOCK_SIZE);

#[inline(always)]
fn dmb_sy() {
    unsafe { asm!("dmb sy", options(nostack)) };
}

struct VirtioMmio(VirtAddr);

impl VirtioMmio {
    fn r32(&self, off: usize) -> u32 {
        unsafe { core::ptr::read_volatile((self.0.as_usize() + off) as *const u32) }
    }

    fn w32(&self, off: usize, val: u32) {
        unsafe { core::ptr::write_volatile((self.0.as_usize() + off) as *mut u32, val) }
    }

    fn w64_pair(&self, lo_off: usize, hi_off: usize, val: u64) {
        self.w32(lo_off, val as u32);
        self.w32(hi_off, (val >> 32) as u32);
    }
}

struct VirtioBlk {
    mmio: VirtioMmio,
    dma: *mut DmaArea,
    dma_pa: PhysAddr,
    avail_idx: u16,
    used_idx: u16,
    has_flush: bool,
    capacity_blocks: u64,
}

impl VirtioBlk {
    fn init(mmio_va: VirtAddr, dma_va: VirtAddr, dma_pa: PhysAddr) -> Result<Self, SysError> {
        let mut dev = Self {
            mmio: VirtioMmio(mmio_va),
            dma: dma_va.as_usize() as *mut DmaArea,
            dma_pa,
            avail_idx: 0,
            used_idx: 0,
            has_flush: false,
            capacity_blocks: 0,
        };

        if dev.mmio.r32(0x000) != 0x7472_6976
            || dev.mmio.r32(0x004) < 2
            || dev.mmio.r32(0x008) != 2
        {
            return Err(SysError::NotFound);
        }

        // Reset, acknowledge, negotiate VIRTIO_F_VERSION_1 + optional FLUSH.
        dev.mmio.w32(0x070, 0);
        while dev.mmio.r32(0x070) != 0 {}
        dev.mmio.w32(0x070, STATUS_ACK | STATUS_DRIVER);

        dev.mmio.w32(0x014, 0);
        let feat0 = dev.mmio.r32(0x010);
        dev.mmio.w32(0x014, 1);
        let feat1 = dev.mmio.r32(0x010);
        if feat1 & VIRTIO_F_VERSION_1_WORD1 == 0 {
            return Err(SysError::Io);
        }
        dev.has_flush = feat0 & VIRTIO_BLK_F_FLUSH != 0;

        dev.mmio.w32(0x024, 0);
        dev.mmio.w32(0x020, feat0 & VIRTIO_BLK_F_FLUSH);
        dev.mmio.w32(0x024, 1);
        dev.mmio.w32(0x020, VIRTIO_F_VERSION_1_WORD1);

        dev.mmio
            .w32(0x070, STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK);
        if dev.mmio.r32(0x070) & STATUS_FEATURES_OK == 0 {
            return Err(SysError::Io);
        }

        // Configure VirtQueue 0 using compiler-checked DmaArea field offsets.
        dev.mmio.w32(0x030, 0);
        if (dev.mmio.r32(0x034) as usize) < QUEUE_SIZE {
            return Err(SysError::Io);
        }
        dev.mmio.w32(0x038, QUEUE_SIZE as u32);
        dev.mmio.w64_pair(0x080, 0x084, dev.dma_phys(offset_of!(DmaArea, descs)));
        dev.mmio.w64_pair(0x090, 0x094, dev.dma_phys(offset_of!(DmaArea, avail)));
        dev.mmio.w64_pair(0x0A0, 0x0A4, dev.dma_phys(offset_of!(DmaArea, used)));
        dev.mmio.w32(0x044, 1);

        dev.mmio.w32(
            0x070,
            STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK,
        );

        let cap_lo = dev.mmio.r32(0x100) as u64;
        let cap_hi = dev.mmio.r32(0x104) as u64;
        dev.capacity_blocks = ((cap_hi << 32) | cap_lo) / SECTORS_PER_BLOCK;
        Ok(dev)
    }

    #[inline]
    fn dma_phys(&self, field_offset: usize) -> u64 {
        self.dma_pa.add(field_offset as u64).as_u64()
    }

    fn dma_data_mut(&mut self) -> &mut [u8; BLOCK_SIZE] {
        unsafe { &mut (*self.dma).data }
    }

    fn submit(&mut self, req_type: u32, lba: u64) -> Result<(), SysError> {
        let hdr_pa = self.dma_phys(offset_of!(DmaArea, hdr));
        let data_pa = self.dma_phys(offset_of!(DmaArea, data));
        let status_pa = self.dma_phys(offset_of!(DmaArea, status));

        unsafe {
            let dma = self.dma;
            core::ptr::write_volatile(
                &raw mut (*dma).hdr,
                VirtioBlkReqHeader {
                    req_type,
                    reserved: 0,
                    sector: lba * SECTORS_PER_BLOCK,
                },
            );
            core::ptr::write_volatile(&raw mut (*dma).status, 0xFF);

            let descs = &raw mut (*dma).descs as *mut VirtqDesc;
            if req_type == VIRTIO_BLK_T_FLUSH {
                core::ptr::write_volatile(
                    descs.add(0),
                    VirtqDesc { addr: hdr_pa, len: 16, flags: VRING_DESC_F_NEXT, next: 1 },
                );
                core::ptr::write_volatile(
                    descs.add(1),
                    VirtqDesc { addr: status_pa, len: 1, flags: VRING_DESC_F_WRITE, next: 0 },
                );
            } else {
                let data_flags = if req_type == VIRTIO_BLK_T_IN {
                    VRING_DESC_F_NEXT | VRING_DESC_F_WRITE
                } else {
                    VRING_DESC_F_NEXT
                };
                core::ptr::write_volatile(
                    descs.add(0),
                    VirtqDesc { addr: hdr_pa, len: 16, flags: VRING_DESC_F_NEXT, next: 1 },
                );
                core::ptr::write_volatile(
                    descs.add(1),
                    VirtqDesc { addr: data_pa, len: BLOCK_SIZE as u32, flags: data_flags, next: 2 },
                );
                core::ptr::write_volatile(
                    descs.add(2),
                    VirtqDesc { addr: status_pa, len: 1, flags: VRING_DESC_F_WRITE, next: 0 },
                );
            }

            let slot = (self.avail_idx as usize) % QUEUE_SIZE;
            core::ptr::write_volatile(&raw mut (*dma).avail.ring[slot], 0);
            dmb_sy();
            self.avail_idx = self.avail_idx.wrapping_add(1);
            core::ptr::write_volatile(&raw mut (*dma).avail.idx, self.avail_idx);
            dmb_sy();
        }

        self.mmio.w32(0x050, 0);

        let expected = self.used_idx.wrapping_add(1);
        loop {
            dmb_sy();
            let cur = unsafe { core::ptr::read_volatile(&raw const (*self.dma).used.idx) };
            if cur == expected {
                break;
            }
        }
        self.used_idx = expected;

        let isr = self.mmio.r32(0x060);
        if isr != 0 {
            self.mmio.w32(0x064, isr);
        }

        let st = unsafe { core::ptr::read_volatile(&raw const (*self.dma).status) };
        if st == 0 { Ok(()) } else { Err(SysError::Io) }
    }
}

#[derive(Clone, Copy)]
struct Region {
    start_lba: u64,
    blocks: u64,
}

impl Region {
    fn for_badge(badge: Badge) -> Result<Self, SysError> {
        match badge {
            Badge(1) => Ok(Self {
                start_lba: 0,
                blocks: 4,
            }),
            _ => Err(SysError::Perm),
        }
    }

    fn resolve(self, rel_lba: u64) -> Result<u64, SysError> {
        if rel_lba >= self.blocks {
            return Err(SysError::OutOfBounds);
        }
        Ok(self.start_lba + rel_lba)
    }
}

fn handle_request(
    blk: &mut VirtioBlk,
    shm: &mut [u8; BLOCK_SIZE],
    badge: Badge,
    words: [u64; 4],
) -> Result<(), SysError> {
    let region = Region::for_badge(badge)?;
    match BlkReq::from_words(words)? {
        BlkReq::Read { lba } => {
            let abs_lba = region.resolve(lba)?;
            blk.submit(VIRTIO_BLK_T_IN, abs_lba)?;
            shm.copy_from_slice(blk.dma_data_mut());
            Ok(())
        }
        BlkReq::Write { lba } => {
            let abs_lba = region.resolve(lba)?;
            blk.dma_data_mut().copy_from_slice(shm);
            blk.submit(VIRTIO_BLK_T_OUT, abs_lba)
        }
        BlkReq::Flush => {
            if blk.has_flush {
                blk.submit(VIRTIO_BLK_T_FLUSH, 0)
            } else {
                Ok(())
            }
        }
    }
}

fn run() -> Result<(), SysError> {
    let mmio_va = user::map_mmio(BLKD_CAP_MMIO, MMIO_VA)?;
    let shm_va = user::map_shared(BLKD_CAP_SHM, SHM_VA)?;
    let dma_pa = user::alloc_dma(2, DMA_VA)?;

    let mut blk = VirtioBlk::init(mmio_va, DMA_VA, dma_pa)?;
    if blk.capacity_blocks < 4 {
        return Err(SysError::Io);
    }

    let shm = unsafe { &mut *(shm_va.as_usize() as *mut [u8; BLOCK_SIZE]) };
    uprintln!("EL0[blkd]: virtio-blk v2 ready in ring 3");

    loop {
        let (badge, words) = user::ipc_recv(BLKD_CAP_EP)?;
        let status = match handle_request(&mut blk, shm, badge, words) {
            Ok(()) => 0u64,
            Err(e) => e.to_raw() as u64,
        };
        let _ = user::ipc_reply([status, 0, 0, 0]);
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
