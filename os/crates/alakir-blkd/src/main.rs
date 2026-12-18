#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

use alakir_syscall::{
    BLKD_CAP_EP, BLKD_CAP_MMIO, BLKD_CAP_SHM, BLKD_OP_FLUSH, BLKD_OP_READ, BLKD_OP_WRITE,
    ERR_INVALID_ARG, ERR_IO, ERR_OUT_OF_BOUNDS, ERR_PERM, user,
};

const MMIO_VA: u64 = 0x0050_0000;
const SHM_VA: u64 = 0x0060_0000;
const DMA_VA: u64 = 0x0070_0000;
const BLOCK_SIZE: usize = 4096;
const SECTORS_PER_BLOCK: u64 = 8; // 8 * 512B = 4 KiB
const QUEUE_SIZE: usize = 16;

// VirtIO-MMIO v2 register offsets
const REG_MAGIC: usize = 0x000;
const REG_VERSION: usize = 0x004;
const REG_DEVICE_ID: usize = 0x008;
const REG_DEVICE_FEATURES: usize = 0x010;
const REG_DEVICE_FEATURES_SEL: usize = 0x014;
const REG_DRIVER_FEATURES: usize = 0x020;
const REG_DRIVER_FEATURES_SEL: usize = 0x024;
const REG_QUEUE_SEL: usize = 0x030;
const REG_QUEUE_NUM_MAX: usize = 0x034;
const REG_QUEUE_NUM: usize = 0x038;
const REG_QUEUE_READY: usize = 0x044;
const REG_QUEUE_NOTIFY: usize = 0x050;
const REG_INTERRUPT_STATUS: usize = 0x060;
const REG_INTERRUPT_ACK: usize = 0x064;
const REG_STATUS: usize = 0x070;
const REG_QUEUE_DESC_LOW: usize = 0x080;
const REG_QUEUE_DESC_HIGH: usize = 0x084;
const REG_QUEUE_DRIVER_LOW: usize = 0x090;
const REG_QUEUE_DRIVER_HIGH: usize = 0x094;
const REG_QUEUE_DEVICE_LOW: usize = 0x0A0;
const REG_QUEUE_DEVICE_HIGH: usize = 0x0A4;
const REG_CONFIG_CAPACITY_LOW: usize = 0x100;
const REG_CONFIG_CAPACITY_HIGH: usize = 0x104;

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

// Layout inside 2 contiguous DMA pages (page 0 = rings + req hdr/status, page 1 = 4 KiB data).
const OFF_DESC: usize = 0x0000;
const OFF_AVAIL: usize = 0x0100;
const OFF_USED: usize = 0x0200;
const OFF_HDR: usize = 0x0400;
const OFF_STATUS: usize = 0x0410;
const OFF_DATA: usize = 0x1000;

#[inline(always)]
fn dmb_sy() {
    unsafe { asm!("dmb sy", options(nostack)) };
}

struct VirtioBlk {
    mmio: usize,
    dma_va: usize,
    dma_pa: u64,
    avail_idx: u16,
    used_idx: u16,
    has_flush: bool,
    capacity_blocks: u64,
}

impl VirtioBlk {
    fn r32(&self, off: usize) -> u32 {
        unsafe { core::ptr::read_volatile((self.mmio + off) as *const u32) }
    }

    fn w32(&self, off: usize, val: u32) {
        unsafe { core::ptr::write_volatile((self.mmio + off) as *mut u32, val) }
    }

    fn init(mmio: usize, dma_va: usize, dma_pa: u64) -> Option<Self> {
        let mut dev = Self {
            mmio,
            dma_va,
            dma_pa,
            avail_idx: 0,
            used_idx: 0,
            has_flush: false,
            capacity_blocks: 0,
        };

        if dev.r32(REG_MAGIC) != 0x7472_6976 || dev.r32(REG_VERSION) < 2 || dev.r32(REG_DEVICE_ID) != 2 {
            return None;
        }

        // 1. Reset device
        dev.w32(REG_STATUS, 0);
        while dev.r32(REG_STATUS) != 0 {}

        // 2. Acknowledge + Driver
        dev.w32(REG_STATUS, STATUS_ACK | STATUS_DRIVER);

        // 3. Negotiate features: VIRTIO_F_VERSION_1 + optional FLUSH
        dev.w32(REG_DEVICE_FEATURES_SEL, 0);
        let feat0 = dev.r32(REG_DEVICE_FEATURES);
        dev.w32(REG_DEVICE_FEATURES_SEL, 1);
        let feat1 = dev.r32(REG_DEVICE_FEATURES);
        if feat1 & VIRTIO_F_VERSION_1_WORD1 == 0 {
            return None;
        }
        dev.has_flush = feat0 & VIRTIO_BLK_F_FLUSH != 0;

        dev.w32(REG_DRIVER_FEATURES_SEL, 0);
        dev.w32(REG_DRIVER_FEATURES, feat0 & VIRTIO_BLK_F_FLUSH);
        dev.w32(REG_DRIVER_FEATURES_SEL, 1);
        dev.w32(REG_DRIVER_FEATURES, VIRTIO_F_VERSION_1_WORD1);

        dev.w32(REG_STATUS, STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK);
        if dev.r32(REG_STATUS) & STATUS_FEATURES_OK == 0 {
            return None;
        }

        // 4. Configure VirtQueue 0
        dev.w32(REG_QUEUE_SEL, 0);
        let qmax = dev.r32(REG_QUEUE_NUM_MAX) as usize;
        if qmax < QUEUE_SIZE {
            return None;
        }
        dev.w32(REG_QUEUE_NUM, QUEUE_SIZE as u32);

        let desc_pa = dma_pa + OFF_DESC as u64;
        let avail_pa = dma_pa + OFF_AVAIL as u64;
        let used_pa = dma_pa + OFF_USED as u64;

        dev.w32(REG_QUEUE_DESC_LOW, desc_pa as u32);
        dev.w32(REG_QUEUE_DESC_HIGH, (desc_pa >> 32) as u32);
        dev.w32(REG_QUEUE_DRIVER_LOW, avail_pa as u32);
        dev.w32(REG_QUEUE_DRIVER_HIGH, (avail_pa >> 32) as u32);
        dev.w32(REG_QUEUE_DEVICE_LOW, used_pa as u32);
        dev.w32(REG_QUEUE_DEVICE_HIGH, (used_pa >> 32) as u32);
        dev.w32(REG_QUEUE_READY, 1);

        // 5. Device live
        dev.w32(
            REG_STATUS,
            STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK,
        );

        let cap_lo = dev.r32(REG_CONFIG_CAPACITY_LOW) as u64;
        let cap_hi = dev.r32(REG_CONFIG_CAPACITY_HIGH) as u64;
        dev.capacity_blocks = ((cap_hi << 32) | cap_lo) / SECTORS_PER_BLOCK;

        Some(dev)
    }

    fn submit(&mut self, req_type: u32, lba: u64) -> Result<(), i64> {
        let hdr = (self.dma_va + OFF_HDR) as *mut VirtioBlkReqHeader;
        let status = (self.dma_va + OFF_STATUS) as *mut u8;
        let descs = (self.dma_va + OFF_DESC) as *mut VirtqDesc;
        let avail = (self.dma_va + OFF_AVAIL) as *mut VirtqAvail;
        let used = (self.dma_va + OFF_USED) as *const VirtqUsed;

        unsafe {
            core::ptr::write_volatile(
                hdr,
                VirtioBlkReqHeader {
                    req_type,
                    reserved: 0,
                    sector: lba * SECTORS_PER_BLOCK,
                },
            );
            core::ptr::write_volatile(status, 0xFF);

            if req_type == VIRTIO_BLK_T_FLUSH {
                core::ptr::write_volatile(
                    descs.add(0),
                    VirtqDesc {
                        addr: self.dma_pa + OFF_HDR as u64,
                        len: 16,
                        flags: VRING_DESC_F_NEXT,
                        next: 1,
                    },
                );
                core::ptr::write_volatile(
                    descs.add(1),
                    VirtqDesc {
                        addr: self.dma_pa + OFF_STATUS as u64,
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
                    descs.add(0),
                    VirtqDesc {
                        addr: self.dma_pa + OFF_HDR as u64,
                        len: 16,
                        flags: VRING_DESC_F_NEXT,
                        next: 1,
                    },
                );
                core::ptr::write_volatile(
                    descs.add(1),
                    VirtqDesc {
                        addr: self.dma_pa + OFF_DATA as u64,
                        len: BLOCK_SIZE as u32,
                        flags: data_flags,
                        next: 2,
                    },
                );
                core::ptr::write_volatile(
                    descs.add(2),
                    VirtqDesc {
                        addr: self.dma_pa + OFF_STATUS as u64,
                        len: 1,
                        flags: VRING_DESC_F_WRITE,
                        next: 0,
                    },
                );
            }

            let slot = (self.avail_idx as usize) % QUEUE_SIZE;
            core::ptr::write_volatile(&raw mut (*avail).ring[slot], 0);
            dmb_sy();
            self.avail_idx = self.avail_idx.wrapping_add(1);
            core::ptr::write_volatile(&raw mut (*avail).idx, self.avail_idx);
            dmb_sy();
        }

        self.w32(REG_QUEUE_NOTIFY, 0);

        let expected = self.used_idx.wrapping_add(1);
        loop {
            dmb_sy();
            let cur = unsafe { core::ptr::read_volatile(&raw const (*used).idx) };
            if cur == expected {
                break;
            }
        }
        self.used_idx = expected;

        let isr = self.r32(REG_INTERRUPT_STATUS);
        if isr != 0 {
            self.w32(REG_INTERRUPT_ACK, isr);
        }

        let st = unsafe { core::ptr::read_volatile(status) };
        if st == 0 { Ok(()) } else { Err(ERR_IO) }
    }

    fn dma_data_ptr(&self) -> *mut u8 {
        (self.dma_va + OFF_DATA) as *mut u8
    }
}

/// Map EL1-stamped caller `badge` to its authorized `(start_lba, block_count)` region.
fn region_for_badge(badge: u64) -> Option<(u64, u64)> {
    match badge {
        1 => Some((0, 4)), // Client badge 1 -> blocks 0..4 (16 KiB) only
        _ => None,
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(_arg0: u64) -> ! {
    let mmio_va = user::map_mmio(BLKD_CAP_MMIO, MMIO_VA);
    if mmio_va < 0 {
        user::write(b"EL0[blkd]: FAIL map_mmio\n");
        user::exit(1);
    }
    let shm_va = user::map_shared(BLKD_CAP_SHM, SHM_VA);
    if shm_va < 0 {
        user::write(b"EL0[blkd]: FAIL map_shared\n");
        user::exit(2);
    }
    let dma_pa = user::alloc_dma(2, DMA_VA);
    if dma_pa < 0 {
        user::write(b"EL0[blkd]: FAIL alloc_dma\n");
        user::exit(3);
    }

    let Some(mut blk) = VirtioBlk::init(mmio_va as usize, DMA_VA as usize, dma_pa as u64) else {
        user::write(b"EL0[blkd]: FAIL virtio-blk init\n");
        user::exit(4);
    };
    if blk.capacity_blocks < 4 {
        user::write(b"EL0[blkd]: FAIL disk too small\n");
        user::exit(5);
    }

    user::write(b"EL0[blkd]: virtio-blk v2 ready in ring 3\n");

    loop {
        let (badge_or_err, msg) = user::ipc_recv(BLKD_CAP_EP);
        if badge_or_err < 0 {
            user::write(b"EL0[blkd]: FAIL ipc_recv\n");
            user::exit(6);
        }
        let badge = badge_or_err as u64;
        let op = msg[0];
        let rel_lba = msg[1];

        let status: i64 = match region_for_badge(badge) {
            None => ERR_PERM,
            Some((start_lba, block_count)) => match op {
                BLKD_OP_READ => {
                    if rel_lba >= block_count {
                        ERR_OUT_OF_BOUNDS
                    } else {
                        match blk.submit(VIRTIO_BLK_T_IN, start_lba + rel_lba) {
                            Ok(()) => {
                                unsafe {
                                    core::ptr::copy_nonoverlapping(
                                        blk.dma_data_ptr(),
                                        shm_va as *mut u8,
                                        BLOCK_SIZE,
                                    );
                                }
                                0
                            }
                            Err(e) => e,
                        }
                    }
                }
                BLKD_OP_WRITE => {
                    if rel_lba >= block_count {
                        ERR_OUT_OF_BOUNDS
                    } else {
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                shm_va as *const u8,
                                blk.dma_data_ptr(),
                                BLOCK_SIZE,
                            );
                        }
                        match blk.submit(VIRTIO_BLK_T_OUT, start_lba + rel_lba) {
                            Ok(()) => 0,
                            Err(e) => e,
                        }
                    }
                }
                BLKD_OP_FLUSH => {
                    if blk.has_flush {
                        match blk.submit(VIRTIO_BLK_T_FLUSH, 0) {
                            Ok(()) => 0,
                            Err(e) => e,
                        }
                    } else {
                        0
                    }
                }
                _ => ERR_INVALID_ARG,
            },
        };

        let _ = user::ipc_reply([status as u64, 0, 0, 0]);
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    user::write(b"EL0[blkd]: panic\n");
    user::exit(101);
}
