#![no_std]

//! Minimal modern VirtIO-PCI 1.0+ transport and split VirtQueue primitives for EL0 drivers.

use core::arch::asm;

use alakir_syscall::{MappedMmio, PhysAddr, SysError, user};

pub const STATUS_ACK: u8 = 1;
pub const STATUS_DRIVER: u8 = 2;
pub const STATUS_DRIVER_OK: u8 = 4;
pub const STATUS_FEATURES_OK: u8 = 8;
pub const STATUS_FAILED: u8 = 0x80;

pub const VIRTIO_F_VERSION_1_WORD1: u32 = 1 << 0;

pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;
pub const VIRTQ_AVAIL_F_NO_INTERRUPT: u16 = 1;

const COMMON_CFG_MIN_BYTES: u64 = 0x38;
const RESET_SPIN_LIMIT: usize = 100_000;

#[inline(always)]
pub fn dmb_sy() {
    unsafe { asm!("dmb sy", options(nostack)) };
}

#[inline(always)]
pub fn dsb_sy() {
    unsafe { asm!("dsb sy", options(nostack)) };
}

/// VirtIO 1.1 §2.7.5 split virtqueue descriptor (16-byte aligned).
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct VirtqDesc {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

#[repr(C)]
pub struct VirtqAvail<const N: usize> {
    pub flags: u16,
    pub idx: u16,
    pub ring: [u16; N],
    pub used_event: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VirtqUsedElem {
    pub id: u32,
    pub len: u32,
}

#[repr(C)]
pub struct VirtqUsed<const N: usize> {
    pub flags: u16,
    pub idx: u16,
    pub ring: [VirtqUsedElem; N],
    pub avail_event: u16,
}

/// Modern VirtIO-PCI 1.0+ BAR transport handle (VirtIO §4.1.4).
#[derive(Clone, Copy)]
pub struct VirtioPci {
    mmio: MappedMmio,
}

impl VirtioPci {
    /// Validate that all VirtIO-PCI capability windows fit strictly inside the mapped BAR
    /// and satisfy ARM64 Device-nGnRnE natural alignment requirements.
    pub fn new(mmio: MappedMmio) -> Result<Self, SysError> {
        let bar = mmio.bar_bytes();
        let l = mmio.layout();
        let aligned = (l.common_off & 3) == 0
            && (l.notify_off & 1) == 0
            && (l.notify_mult & 1) == 0
            && (l.device_off & 3) == 0;
        let ok = aligned
            && (l.common_off as u64).checked_add(COMMON_CFG_MIN_BYTES).is_some_and(|e| e <= bar)
            && (l.notify_off as u64).checked_add(2).is_some_and(|e| e <= bar)
            && (l.isr_off as u64).checked_add(1).is_some_and(|e| e <= bar)
            && (l.device_off as u64).checked_add(8).is_some_and(|e| e <= bar);
        if !ok {
            return Err(SysError::OutOfBounds);
        }
        Ok(Self { mmio })
    }

    #[inline]
    fn common_addr(&self, off: usize) -> usize {
        self.mmio.base().as_usize() + (self.mmio.layout().common_off as usize) + off
    }

    #[inline]
    fn checked_device_addr(&self, off: usize, size: usize) -> Result<usize, SysError> {
        let rel = (self.mmio.layout().device_off as u64)
            .checked_add(off as u64)
            .ok_or(SysError::OutOfBounds)?;
        let end = rel.checked_add(size as u64).ok_or(SysError::OutOfBounds)?;
        if end > self.mmio.bar_bytes() {
            return Err(SysError::OutOfBounds);
        }
        Ok(self.mmio.base().as_usize() + rel as usize)
    }

    #[inline]
    fn checked_notify_addr(&self, notify_off: u16) -> Result<usize, SysError> {
        let l = self.mmio.layout();
        let delta = (notify_off as u64)
            .checked_mul(l.notify_mult as u64)
            .ok_or(SysError::OutOfBounds)?;
        let rel = (l.notify_off as u64)
            .checked_add(delta)
            .ok_or(SysError::OutOfBounds)?;
        let end = rel.checked_add(2).ok_or(SysError::OutOfBounds)?;
        if end > self.mmio.bar_bytes() {
            return Err(SysError::OutOfBounds);
        }
        Ok(self.mmio.base().as_usize() + rel as usize)
    }

    // Explicit unsigned non-writeback ARM64 MMIO instructions so LLVM can NEVER fold checks into
    // `ldrsb`/`ldrsh` or emit writeback MMIO loads that break KVM Stage-2 MMIO emulation.
    #[inline(always)]
    fn r8(&self, addr: usize) -> u8 {
        let v: u32;
        unsafe {
            asm!("ldrb {v:w}, [{addr}]", addr = in(reg) addr, v = out(reg) v, options(nostack, preserves_flags));
        }
        v as u8
    }

    #[inline(always)]
    fn w8(&self, addr: usize, v: u8) {
        let val = v as u32;
        unsafe {
            asm!("strb {val:w}, [{addr}]", addr = in(reg) addr, val = in(reg) val, options(nostack, preserves_flags));
        }
    }

    #[inline(always)]
    fn r16(&self, addr: usize) -> u16 {
        let v: u32;
        unsafe {
            asm!("ldrh {v:w}, [{addr}]", addr = in(reg) addr, v = out(reg) v, options(nostack, preserves_flags));
        }
        v as u16
    }

    #[inline(always)]
    fn w16(&self, addr: usize, v: u16) {
        let val = v as u32;
        unsafe {
            asm!("strh {val:w}, [{addr}]", addr = in(reg) addr, val = in(reg) val, options(nostack, preserves_flags));
        }
    }

    #[inline(always)]
    fn r32(&self, addr: usize) -> u32 {
        let v: u32;
        unsafe {
            asm!("ldr {v:w}, [{addr}]", addr = in(reg) addr, v = out(reg) v, options(nostack, preserves_flags));
        }
        v
    }

    #[inline(always)]
    fn w32(&self, addr: usize, v: u32) {
        unsafe {
            asm!("str {v:w}, [{addr}]", addr = in(reg) addr, v = in(reg) v, options(nostack, preserves_flags));
        }
    }

    fn w64_pair(&self, lo_off: usize, hi_off: usize, val: u64) {
        self.w32(self.common_addr(lo_off), val as u32);
        self.w32(self.common_addr(hi_off), (val >> 32) as u32);
    }

    pub fn device_status(&self) -> u8 {
        self.r8(self.common_addr(0x14))
    }

    pub fn set_device_status(&self, status: u8) {
        self.w8(self.common_addr(0x14), status);
    }

    /// Quiesce the device cleanly (halts all DMA before exit/shutdown).
    pub fn reset(&self) {
        self.set_device_status(0);
        for _ in 0..RESET_SPIN_LIMIT {
            if self.device_status() == 0 {
                return;
            }
            user::yield_now();
        }
    }

    pub fn config_generation(&self) -> u8 {
        self.r8(self.common_addr(0x15))
    }

    pub fn device_cfg_u8(&self, off: usize) -> Result<u8, SysError> {
        Ok(self.r8(self.checked_device_addr(off, 1)?))
    }

    pub fn device_cfg_u32(&self, off: usize) -> Result<u32, SysError> {
        Ok(self.r32(self.checked_device_addr(off, 4)?))
    }

    pub fn ack_isr(&self) -> u8 {
        self.r8(self.mmio.base().as_usize() + (self.mmio.layout().isr_off as usize))
    }

    /// Reset device and negotiate `want_word0` features + mandatory `VIRTIO_F_VERSION_1`.
    pub fn reset_and_negotiate(&self, want_word0: u32) -> Result<u32, SysError> {
        // VirtIO 1.1 §3.1.1: Reset -> ACKNOWLEDGE -> DRIVER (distinct writes).
        self.set_device_status(0);
        let mut reset_ok = false;
        for _ in 0..RESET_SPIN_LIMIT {
            if self.device_status() == 0 {
                reset_ok = true;
                break;
            }
            user::yield_now();
        }
        if !reset_ok {
            return Err(SysError::Io);
        }

        self.set_device_status(STATUS_ACK);
        self.set_device_status(STATUS_ACK | STATUS_DRIVER);

        self.w32(self.common_addr(0x00), 0);
        let feat0 = self.r32(self.common_addr(0x04));
        self.w32(self.common_addr(0x00), 1);
        let feat1 = self.r32(self.common_addr(0x04));
        if feat1 & VIRTIO_F_VERSION_1_WORD1 == 0 {
            self.set_device_status(STATUS_FAILED);
            return Err(SysError::Io);
        }

        let accepted0 = feat0 & want_word0;
        self.w32(self.common_addr(0x08), 0);
        self.w32(self.common_addr(0x0C), accepted0);
        self.w32(self.common_addr(0x08), 1);
        self.w32(self.common_addr(0x0C), VIRTIO_F_VERSION_1_WORD1);

        self.set_device_status(STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK);
        if self.device_status() & STATUS_FEATURES_OK == 0 {
            self.set_device_status(STATUS_FAILED);
            return Err(SysError::Io);
        }
        Ok(accepted0)
    }

    /// Configure a split VirtQueue, validating queue bounds and doorbell address inside the BAR.
    pub fn setup_queue(
        &self,
        queue_idx: u16,
        queue_size: u16,
        desc_pa: PhysAddr,
        avail_pa: PhysAddr,
        used_pa: PhysAddr,
    ) -> Result<u16, SysError> {
        if queue_size == 0 || !queue_size.is_power_of_two() {
            return Err(SysError::InvalidArg);
        }
        let num_queues = self.r16(self.common_addr(0x12));
        if queue_idx >= num_queues {
            return Err(SysError::OutOfBounds);
        }

        self.w16(self.common_addr(0x16), queue_idx);
        let max_size = self.r16(self.common_addr(0x18));
        if max_size < queue_size {
            return Err(SysError::Io);
        }
        self.w16(self.common_addr(0x18), queue_size);
        let notify_off = self.r16(self.common_addr(0x1E));
        // Validate doorbell address fits strictly inside the mapped BAR before enabling queue.
        let _ = self.checked_notify_addr(notify_off)?;

        self.w64_pair(0x20, 0x24, desc_pa.as_u64());
        self.w64_pair(0x28, 0x2C, avail_pa.as_u64());
        self.w64_pair(0x30, 0x34, used_pa.as_u64());
        self.w16(self.common_addr(0x1C), 1); // queue_enable = 1
        Ok(notify_off)
    }

    pub fn driver_ok(&self) {
        self.set_device_status(STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK);
    }

    /// Ring a VirtQueue doorbell after ensuring all prior Normal DMA writes are globally visible.
    pub fn notify(&self, queue_idx: u16, notify_off: u16) -> Result<(), SysError> {
        let addr = self.checked_notify_addr(notify_off)?;
        dsb_sy();
        self.w16(addr, queue_idx);
        Ok(())
    }
}
