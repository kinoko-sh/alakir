//! Minimal EL1 modern VirtIO-RNG PCI 1.0+ hardware entropy source (`SYS_GETRANDOM`).
//!
//! Uses a single 4 KiB DMA page and 1-slot split VirtQueue to pull genuine host CSPRNG
//! entropy from QEMU's `virtio-rng-pci` device. Fails closed (`SysError::Io`) if absent
//! or unresponsive—never silently falls back to predictable boot uptime.

use core::mem::offset_of;

use alakir_syscall::{MAX_GETRANDOM_LEN, PhysAddr, SysError};

use crate::cap::KernelCap;
use crate::mmio::{self, dmb_sy, dsb_sy};
use crate::pci;
use crate::pmm::{self, phys_to_virt};
use crate::spin::SpinLock;
use crate::timer;

const RNG_TIMEOUT_MS: u64 = 500;
const RNG_MAX_POLL_ITERS: u32 = 10_000_000;

const QUEUE_SIZE: usize = 4;
const STATUS_ACK: u8 = 1;
const STATUS_DRIVER: u8 = 2;
const STATUS_DRIVER_OK: u8 = 4;
const STATUS_FEATURES_OK: u8 = 8;
const VIRTIO_F_VERSION_1_WORD1: u32 = 1 << 0;
const VRING_DESC_F_WRITE: u16 = 2;
const VIRTQ_AVAIL_F_NO_INTERRUPT: u16 = 1;

#[repr(C, align(16))]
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

#[repr(C, align(4096))]
struct RngDmaPage {
    descs: [VirtqDesc; QUEUE_SIZE],
    avail: VirtqAvail,
    _pad0: [u8; 64],
    used: VirtqUsed,
    _pad1: [u8; 64],
    buf: [u8; MAX_GETRANDOM_LEN],
}

const _: () = assert!(core::mem::size_of::<RngDmaPage>() <= 4096);

struct VirtioRng {
    pci_bdf: u16,
    bar_va: usize,
    bar_bytes: u64,
    common_va: usize,
    notify_va: usize,
    notify_off: u16,
    notify_mult: u32,
    dma: *mut RngDmaPage,
    dma_pa: PhysAddr,
    avail_idx: u16,
    used_idx: u16,
}

impl VirtioRng {
    fn reset_and_disable(&self) {
        w8(self.common_va + 0x14, 0);
        for _ in 0..100_000 {
            if r8(self.common_va + 0x14) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        dsb_sy();
        pci::disable_bus_master(self.pci_bdf);
    }
    /// Reset and re-initialize VirtIO-RNG virtqueue 0 cleanly after a device timeout so
    /// `avail_idx` and `used_idx` can NEVER desync and hand out stale/scrubbed bytes.
    fn reset_and_reinit(&mut self) -> Result<(), SysError> {
        w8(self.common_va + 0x14, 0);
        for _ in 0..10_000 {
            if r8(self.common_va + 0x14) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        // Fail closed if the device refuses reset so we never zero DMA memory while DMA is active.
        if r8(self.common_va + 0x14) != 0 {
            return Err(SysError::Io);
        }
        w8(self.common_va + 0x14, STATUS_ACK);
        w8(self.common_va + 0x14, STATUS_ACK | STATUS_DRIVER);

        w32(self.common_va, 1);
        let dev_hi = r32(self.common_va + 0x04);
        if dev_hi & VIRTIO_F_VERSION_1_WORD1 == 0 {
            return Err(SysError::Io);
        }
        w32(self.common_va + 0x08, 0);
        w32(self.common_va + 0x0C, 0);
        w32(self.common_va + 0x08, 1);
        w32(self.common_va + 0x0C, VIRTIO_F_VERSION_1_WORD1);

        w8(
            self.common_va + 0x14,
            STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK,
        );
        if r8(self.common_va + 0x14) & STATUS_FEATURES_OK == 0 {
            return Err(SysError::Io);
        }

        unsafe {
            core::ptr::write_bytes(self.dma.cast::<u8>(), 0, 4096);
            core::ptr::write_volatile(&raw mut (*self.dma).avail.flags, VIRTQ_AVAIL_F_NO_INTERRUPT);
        }

        w16(self.common_va + 0x16, 0);
        let max_q = r16(self.common_va + 0x18);
        if max_q < QUEUE_SIZE as u16 {
            return Err(SysError::Io);
        }
        let q_notify_off = r16(self.common_va + 0x1E);
        let notify_rel = (self.notify_off as u64)
            .checked_add(
                (q_notify_off as u64)
                    .checked_mul(self.notify_mult as u64)
                    .ok_or(SysError::OutOfBounds)?,
            )
            .ok_or(SysError::OutOfBounds)?;
        if notify_rel + 2 > self.bar_bytes {
            return Err(SysError::OutOfBounds);
        }
        self.notify_va = self.bar_va + (notify_rel as usize);

        let desc_pa = self.dma_pa.add(offset_of!(RngDmaPage, descs) as u64).as_u64();
        let avail_pa = self.dma_pa.add(offset_of!(RngDmaPage, avail) as u64).as_u64();
        let used_pa = self.dma_pa.add(offset_of!(RngDmaPage, used) as u64).as_u64();
        w16(self.common_va + 0x18, QUEUE_SIZE as u16);
        w32(self.common_va + 0x20, desc_pa as u32);
        w32(self.common_va + 0x24, (desc_pa >> 32) as u32);
        w32(self.common_va + 0x28, avail_pa as u32);
        w32(self.common_va + 0x2C, (avail_pa >> 32) as u32);
        w32(self.common_va + 0x30, used_pa as u32);
        w32(self.common_va + 0x34, (used_pa >> 32) as u32);
        dsb_sy();
        w16(self.common_va + 0x1C, 1);

        w8(
            self.common_va + 0x14,
            STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK,
        );
        self.avail_idx = 0;
        self.used_idx = 0;
        Ok(())
    }
}

// Safety: VirtioRng is exclusively accessed under `RNG` spinlock across EL1 cores.
unsafe impl Send for VirtioRng {}

static RNG: SpinLock<Option<VirtioRng>> = SpinLock::new(None);

#[inline(always)]
fn r8(addr: usize) -> u8 {
    unsafe { mmio::r8(addr) }
}
#[inline(always)]
fn w8(addr: usize, v: u8) {
    unsafe { mmio::w8(addr, v) }
}
#[inline(always)]
fn r16(addr: usize) -> u16 {
    unsafe { mmio::r16(addr) }
}
#[inline(always)]
fn w16(addr: usize, v: u16) {
    unsafe { mmio::w16(addr, v) }
}
#[inline(always)]
fn r32(addr: usize) -> u32 {
    unsafe { mmio::r32(addr) }
}
#[inline(always)]
fn w32(addr: usize, v: u32) {
    unsafe { mmio::w32(addr, v) }
}

/// Initialize EL1 `virtio-rng-pci` from the BAR discovered during PCIe ECAM scan.
pub fn init(cap: Option<KernelCap>) -> Result<(), SysError> {
    let Some(KernelCap::Mmio {
        paddr,
        pages,
        pci_bdf,
        layout,
        ..
    }) = cap
    else {
        return Err(SysError::NotFound);
    };
    let bar_bytes = (pages as u64) * 4096;
    if (layout.common_off as u64) + 0x38 > bar_bytes {
        pci::disable_bus_master(pci_bdf);
        return Err(SysError::OutOfBounds);
    }
    let bar_va = phys_to_virt(paddr) as usize;
    let common_va = bar_va + (layout.common_off as usize);
    let fail = |err: SysError| -> Result<(), SysError> {
        w8(common_va + 0x14, 0);
        for _ in 0..100_000 {
            if r8(common_va + 0x14) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        dsb_sy();
        pci::disable_bus_master(pci_bdf);
        Err(err)
    };

    // Reset -> ACKNOWLEDGE -> DRIVER
    w8(common_va + 0x14, 0);
    let mut reset_ok = false;
    for _ in 0..100_000 {
        if r8(common_va + 0x14) == 0 {
            reset_ok = true;
            break;
        }
        core::hint::spin_loop();
    }
    if !reset_ok {
        return fail(SysError::Io);
    }
    w8(common_va + 0x14, STATUS_ACK);
    w8(common_va + 0x14, STATUS_ACK | STATUS_DRIVER);

    // Negotiate mandatory VIRTIO_F_VERSION_1 (feature word 1 bit 0).
    w32(common_va, 1);
    if r32(common_va + 0x04) & VIRTIO_F_VERSION_1_WORD1 == 0 {
        return fail(SysError::Io);
    }
    w32(common_va + 0x08, 0);
    w32(common_va + 0x0C, 0);
    w32(common_va + 0x08, 1);
    w32(common_va + 0x0C, VIRTIO_F_VERSION_1_WORD1);

    w8(common_va + 0x14, STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK);
    if r8(common_va + 0x14) & STATUS_FEATURES_OK == 0 {
        return fail(SysError::Io);
    }

    let Some(dma_pa) = pmm::alloc_contiguous_dma_zeroed(1) else {
        return fail(SysError::NoMem);
    };
    let dma = phys_to_virt(dma_pa).cast::<RngDmaPage>();

    // Configure VirtQueue 0 (entropy requestq).
    w16(common_va + 0x16, 0);
    let max_size = r16(common_va + 0x18);
    if max_size < QUEUE_SIZE as u16 {
        return fail(SysError::Io);
    }
    w16(common_va + 0x18, QUEUE_SIZE as u16);
    let notify_off = r16(common_va + 0x1E);
    let Some(notify_rel) = (notify_off as u64)
        .checked_mul(layout.notify_mult as u64)
        .and_then(|d| (layout.notify_off as u64).checked_add(d))
    else {
        return fail(SysError::OutOfBounds);
    };
    if notify_rel + 2 > bar_bytes {
        return fail(SysError::OutOfBounds);
    }
    let notify_va = bar_va + (notify_rel as usize);

    let desc_pa = dma_pa.add(offset_of!(RngDmaPage, descs) as u64).as_u64();
    let avail_pa = dma_pa.add(offset_of!(RngDmaPage, avail) as u64).as_u64();
    let used_pa = dma_pa.add(offset_of!(RngDmaPage, used) as u64).as_u64();
    w32(common_va + 0x20, desc_pa as u32);
    w32(common_va + 0x24, (desc_pa >> 32) as u32);
    w32(common_va + 0x28, avail_pa as u32);
    w32(common_va + 0x2C, (avail_pa >> 32) as u32);
    w32(common_va + 0x30, used_pa as u32);
    w32(common_va + 0x34, (used_pa >> 32) as u32);
    unsafe {
        core::ptr::write_volatile(&raw mut (*dma).avail.flags, VIRTQ_AVAIL_F_NO_INTERRUPT);
    }
    dsb_sy();
    w16(common_va + 0x1C, 1);

    w8(
        common_va + 0x14,
        STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK,
    );

    *RNG.lock() = Some(VirtioRng {
        pci_bdf,
        bar_va,
        bar_bytes,
        common_va,
        notify_va,
        notify_off: layout.notify_off,
        notify_mult: layout.notify_mult,
        dma,
        dma_pa,
        avail_idx: 0,
        used_idx: 0,
    });
    Ok(())
}

/// Fill `out` (`1..=MAX_GETRANDOM_LEN` bytes) directly from `virtio-rng-pci`.
/// Fails closed with `SysError::Io` if hardware RNG is uninitialized or stalls.
pub fn fill_bytes(out: &mut [u8]) -> Result<(), SysError> {
    if out.is_empty() || out.len() > MAX_GETRANDOM_LEN {
        return Err(SysError::InvalidArg);
    }
    let mut guard = RNG.lock();
    let Some(dev) = guard.as_mut() else {
        return Err(SysError::Io);
    };

    let mut filled = 0usize;
    let mut attempts = 0usize;
    while filled < out.len() {
        attempts += 1;
        if attempts > 8 {
            return Err(SysError::Io);
        }
        let want = out.len() - filled;
        let buf_pa = dev.dma_pa.add(offset_of!(RngDmaPage, buf) as u64).as_u64();

        unsafe {
            let desc_ptr = &raw mut (*dev.dma).descs[0];
            core::ptr::write_volatile(
                desc_ptr,
                VirtqDesc {
                    addr: buf_pa,
                    len: want as u32,
                    flags: VRING_DESC_F_WRITE,
                    next: 0,
                },
            );
            let ring_idx = (dev.avail_idx as usize) % QUEUE_SIZE;
            core::ptr::write_volatile(&raw mut (*dev.dma).avail.ring[ring_idx], 0u16);
            dmb_sy();
            dev.avail_idx = dev.avail_idx.wrapping_add(1);
            core::ptr::write_volatile(&raw mut (*dev.dma).avail.idx, dev.avail_idx);
        }
        dsb_sy();
        w16(dev.notify_va, 0);

        let deadline_ms = timer::uptime_ms().saturating_add(RNG_TIMEOUT_MS);
        let mut completed = false;
        let mut iters = 0u32;
        loop {
            let hw_used = unsafe { core::ptr::read_volatile(&raw const (*dev.dma).used.idx) };
            if hw_used != dev.used_idx {
                completed = true;
                break;
            }
            iters = iters.saturating_add(1);
            if timer::uptime_ms() >= deadline_ms || iters >= RNG_MAX_POLL_ITERS {
                break;
            }
            core::hint::spin_loop();
        }
        if !completed {
            // Device timed out with descriptor in flight: reset & resync virtqueue so subsequent
            // calls can NEVER read stale/scrubbed bytes from a desynced ring (fail closed if reset fails).
            if dev.reset_and_reinit().is_err() {
                *guard = None;
            }
            return Err(SysError::Io);
        }
        dmb_sy();
        let used_ring_idx = (dev.used_idx as usize) % QUEUE_SIZE;
        let elem = unsafe { core::ptr::read_volatile(&raw const (*dev.dma).used.ring[used_ring_idx]) };
        dev.used_idx = dev.used_idx.wrapping_add(1);

        if elem.id != 0 {
            if dev.reset_and_reinit().is_err() {
                *guard = None;
            }
            return Err(SysError::Io);
        }
        let got = (elem.len as usize).min(want);
        if got == 0 {
            return Err(SysError::Io);
        }
        unsafe {
            let src = &raw mut (*dev.dma).buf[0];
            core::ptr::copy_nonoverlapping(src, out.as_mut_ptr().add(filled), got);
            // Scrub DMA staging buffer immediately after copying out.
            core::ptr::write_bytes(src, 0, got);
        }
        filled += got;
    }
    Ok(())
}

/// Quiesce VirtIO-RNG DMA cleanly before system power-off (fail closed for any future callers).
pub fn quiesce() {
    let mut guard = RNG.lock();
    if let Some(dev) = guard.take() {
        dev.reset_and_disable();
    }
}

/// Non-blocking panic-path quiesce for VirtIO-RNG (avoids deadlock if panic occurred inside `RNG`).
pub fn try_quiesce() {
    if let Some(mut guard) = RNG.try_lock_bounded(100_000)
        && let Some(dev) = guard.take()
    {
        dev.reset_and_disable();
    }
}
