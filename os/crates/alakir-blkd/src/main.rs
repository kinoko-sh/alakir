#![no_std]
#![no_main]

use core::mem::offset_of;
use core::panic::PanicInfo;

use alakir_syscall::{
    BLKD_CAP_EP, BLKD_CAP_MMIO, BLKD_CAP_SHM_CLIENT, BLKD_CAP_SHM_WASM, Badge, BlkReq,
    CLIENT_BLK_BADGE, MappedMmio, PhysAddr, SysError, VirtAddr, WASM_BLK_BADGE, uprintln,
    user::{self, SharedPage},
};
use alakir_virtio::{
    VIRTQ_AVAIL_F_NO_INTERRUPT, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE, VirtioPci, VirtqAvail,
    VirtqDesc, VirtqUsed, dmb_sy,
};

const MMIO_VA: VirtAddr = VirtAddr(0x0050_0000);
const SHM_CLIENT_VA: VirtAddr = VirtAddr(0x0060_0000);
const SHM_WASM_VA: VirtAddr = VirtAddr(0x0060_1000);
const DMA_VA: VirtAddr = VirtAddr(0x0070_0000);
const BLOCK_SIZE: usize = 4096;
const SECTORS_PER_BLOCK: u64 = 8; // 8 * 512B = 4 KiB
const QUEUE_SIZE: usize = 16;
const SUBMIT_SPIN_LIMIT: usize = 1_000_000;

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
    hdr: VirtioBlkReqHeader,
    status: u8,
}

#[repr(C, align(4096))]
struct DmaArea {
    meta: DmaMeta,
    data: [u8; BLOCK_SIZE],
}

const _: () = assert!(core::mem::size_of::<DmaArea>() == 2 * BLOCK_SIZE);

struct VirtioBlk {
    pci: VirtioPci,
    notify_off: u16,
    dma: *mut DmaArea,
    dma_pa: PhysAddr,
    avail_idx: u16,
    used_idx: u16,
    has_flush: bool,
    capacity_blocks: u64,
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

        // VirtIO §2.4.1: read 64-bit capacity consistently via config_generation.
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
            capacity_blocks: capacity_sectors / SECTORS_PER_BLOCK,
        })
    }

    #[inline]
    fn dma_phys(&self, field_offset: usize) -> u64 {
        self.dma_pa.add(field_offset as u64).as_u64()
    }

    fn dma_data_ptr(&self) -> *mut u8 {
        unsafe { (&raw mut (*self.dma).data) as *mut u8 }
    }

    fn submit(&mut self, req_type: u32, lba: u64) -> Result<(), SysError> {
        let sector = lba
            .checked_mul(SECTORS_PER_BLOCK)
            .ok_or(SysError::OutOfBounds)?;
        let hdr_pa = self.dma_phys(offset_of!(DmaArea, meta) + offset_of!(DmaMeta, hdr));
        let data_pa = self.dma_phys(offset_of!(DmaArea, data));
        let status_pa = self.dma_phys(offset_of!(DmaArea, meta) + offset_of!(DmaMeta, status));

        unsafe {
            // Zero DMA bounce buffer before reads so stale bytes from another badge can never leak.
            if req_type == VIRTIO_BLK_T_IN {
                core::ptr::write_bytes(self.dma_data_ptr(), 0, BLOCK_SIZE);
            }

            let meta = &raw mut (*self.dma).meta;
            core::ptr::write_volatile(
                &raw mut (*meta).hdr,
                VirtioBlkReqHeader {
                    req_type,
                    reserved: 0,
                    sector,
                },
            );
            core::ptr::write_volatile(&raw mut (*meta).status, 0xFF);

            let descs = &raw mut (*meta).descs as *mut VirtqDesc;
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
            core::ptr::write_volatile(&raw mut (*meta).avail.ring[slot], 0);
            dmb_sy();
            self.avail_idx = self.avail_idx.wrapping_add(1);
            core::ptr::write_volatile(&raw mut (*meta).avail.idx, self.avail_idx);
        }

        self.pci.notify(0, self.notify_off)?;

        let expected = self.used_idx.wrapping_add(1);
        let mut completed = false;
        for _ in 0..SUBMIT_SPIN_LIMIT {
            let cur = unsafe { core::ptr::read_volatile(&raw const (*self.dma).meta.used.idx) };
            if cur == expected {
                completed = true;
                break;
            }
            user::yield_now();
        }
        if !completed {
            return Err(SysError::Io);
        }
        dmb_sy();

        let used_slot = (self.used_idx as usize) % QUEUE_SIZE;
        let elem = unsafe {
            core::ptr::read_volatile(&raw const (*self.dma).meta.used.ring[used_slot])
        };
        self.used_idx = expected;

        if elem.id != 0 {
            return Err(SysError::Io);
        }
        if req_type == VIRTIO_BLK_T_IN && (elem.len as usize) < BLOCK_SIZE + 1 {
            return Err(SysError::Io);
        }

        let st = unsafe { core::ptr::read_volatile(&raw const (*self.dma).meta.status) };
        if st == 0 { Ok(()) } else { Err(SysError::Io) }
    }
}

#[derive(Clone, Copy)]
struct ClientBinding {
    start_lba: u64,
    blocks: u64,
    shm: SharedPage,
}

impl ClientBinding {
    fn resolve(self, rel_lba: u64, capacity_blocks: u64) -> Result<u64, SysError> {
        if rel_lba >= self.blocks {
            return Err(SysError::OutOfBounds);
        }
        let abs = self.start_lba.checked_add(rel_lba).ok_or(SysError::OutOfBounds)?;
        if abs >= capacity_blocks {
            return Err(SysError::OutOfBounds);
        }
        Ok(abs)
    }
}

fn binding_for_badge(
    badge: Badge,
    shm_client: SharedPage,
    shm_wasm: SharedPage,
) -> Result<ClientBinding, SysError> {
    match badge {
        CLIENT_BLK_BADGE => Ok(ClientBinding {
            start_lba: 0,
            blocks: 4,
            shm: shm_client,
        }),
        WASM_BLK_BADGE => Ok(ClientBinding {
            start_lba: 4,
            blocks: 4,
            shm: shm_wasm,
        }),
        _ => Err(SysError::Perm),
    }
}

fn handle_request(
    blk: &mut VirtioBlk,
    binding: ClientBinding,
    words: [u64; 4],
) -> Result<(), SysError> {
    match BlkReq::from_words(words)? {
        BlkReq::Read { lba } => {
            let abs_lba = binding.resolve(lba, blk.capacity_blocks)?;
            blk.submit(VIRTIO_BLK_T_IN, abs_lba)?;
            unsafe { binding.shm.copy_from_raw(blk.dma_data_ptr(), BLOCK_SIZE) };
            Ok(())
        }
        BlkReq::Write { lba } => {
            let abs_lba = binding.resolve(lba, blk.capacity_blocks)?;
            unsafe { binding.shm.copy_to_raw(blk.dma_data_ptr(), BLOCK_SIZE) };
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
    let mmio = user::map_mmio(BLKD_CAP_MMIO, MMIO_VA)?;
    // Verify EL1 rejects SYS_WRITE over UserDevice MMIO BAR pages.
    if user::write_raw(mmio.base(), 16) != Err(SysError::Fault) {
        uprintln!("EL0[blkd]: FAIL SYS_WRITE on MMIO page was not rejected");
        return Err(SysError::Fault);
    }

    let shm_client = user::map_shared(BLKD_CAP_SHM_CLIENT, SHM_CLIENT_VA)?;
    let shm_wasm = user::map_shared(BLKD_CAP_SHM_WASM, SHM_WASM_VA)?;
    let dma_pa = user::alloc_dma(2, DMA_VA)?;

    let mut blk = VirtioBlk::init(mmio, DMA_VA, dma_pa)?;
    if blk.capacity_blocks < 8 {
        return Err(SysError::Io);
    }

    uprintln!("EL0[blkd]: virtio-blk-pci ready in ring 3");

    loop {
        let (badge, words) = user::ipc_recv(BLKD_CAP_EP)?;
        let status = match binding_for_badge(badge, shm_client, shm_wasm)
            .and_then(|binding| handle_request(&mut blk, binding, words))
        {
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
