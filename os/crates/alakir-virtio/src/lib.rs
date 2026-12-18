#![no_std]

//! Minimal modern VirtIO-PCI 1.0+ transport and split VirtQueue primitives for EL0 drivers.

use core::arch::asm;

use alakir_syscall::{MappedMmio, PhysAddr, SysError};

pub const STATUS_ACK: u8 = 1;
pub const STATUS_DRIVER: u8 = 2;
pub const STATUS_DRIVER_OK: u8 = 4;
pub const STATUS_FEATURES_OK: u8 = 8;

pub const VIRTIO_F_VERSION_1_WORD1: u32 = 1 << 0;

pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;

#[inline(always)]
pub fn dmb_sy() {
    unsafe { asm!("dmb sy", options(nostack)) };
}

#[inline(always)]
pub fn dsb_sy() {
    unsafe { asm!("dsb sy", options(nostack)) };
}

#[repr(C)]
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
    pub const fn new(mmio: MappedMmio) -> Self {
        Self { mmio }
    }

    #[inline]
    fn common_addr(&self, off: usize) -> usize {
        self.mmio.base.as_usize() + (self.mmio.layout.common_off as usize) + off
    }

    #[inline]
    fn device_addr(&self, off: usize) -> usize {
        self.mmio.base.as_usize() + (self.mmio.layout.device_off as usize) + off
    }

    #[inline]
    fn r8(&self, addr: usize) -> u8 {
        unsafe { core::ptr::read_volatile(addr as *const u8) }
    }

    #[inline]
    fn w8(&self, addr: usize, v: u8) {
        unsafe { core::ptr::write_volatile(addr as *mut u8, v) }
    }

    #[inline]
    fn r16(&self, addr: usize) -> u16 {
        unsafe { core::ptr::read_volatile(addr as *const u16) }
    }

    #[inline]
    fn w16(&self, addr: usize, v: u16) {
        unsafe { core::ptr::write_volatile(addr as *mut u16, v) }
    }

    #[inline]
    fn r32(&self, addr: usize) -> u32 {
        unsafe { core::ptr::read_volatile(addr as *const u32) }
    }

    #[inline]
    fn w32(&self, addr: usize, v: u32) {
        unsafe { core::ptr::write_volatile(addr as *mut u32, v) }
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

    pub fn config_generation(&self) -> u8 {
        self.r8(self.common_addr(0x15))
    }

    pub fn device_cfg_u8(&self, off: usize) -> u8 {
        self.r8(self.device_addr(off))
    }

    pub fn device_cfg_u32(&self, off: usize) -> u32 {
        self.r32(self.device_addr(off))
    }

    pub fn ack_isr(&self) -> u8 {
        self.r8(self.mmio.base.as_usize() + (self.mmio.layout.isr_off as usize))
    }

    /// Reset device and negotiate `want_word0` features + mandatory `VIRTIO_F_VERSION_1`.
    /// Returns the accepted feature bits from feature word 0.
    pub fn reset_and_negotiate(&self, want_word0: u32) -> Result<u32, SysError> {
        // VirtIO 1.1 §3.1.1: Reset -> ACKNOWLEDGE -> DRIVER (distinct writes).
        self.set_device_status(0);
        while self.device_status() != 0 {}
        self.set_device_status(STATUS_ACK);
        self.set_device_status(STATUS_ACK | STATUS_DRIVER);

        self.w32(self.common_addr(0x00), 0);
        let feat0 = self.r32(self.common_addr(0x04));
        self.w32(self.common_addr(0x00), 1);
        let feat1 = self.r32(self.common_addr(0x04));
        if feat1 & VIRTIO_F_VERSION_1_WORD1 == 0 {
            return Err(SysError::Io);
        }

        let accepted0 = feat0 & want_word0;
        self.w32(self.common_addr(0x08), 0);
        self.w32(self.common_addr(0x0C), accepted0);
        self.w32(self.common_addr(0x08), 1);
        self.w32(self.common_addr(0x0C), VIRTIO_F_VERSION_1_WORD1);

        self.set_device_status(STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK);
        if self.device_status() & STATUS_FEATURES_OK == 0 {
            return Err(SysError::Io);
        }
        Ok(accepted0)
    }

    /// Configure a split VirtQueue and return its `queue_notify_off` doorbell index.
    pub fn setup_queue(
        &self,
        queue_idx: u16,
        queue_size: u16,
        desc_pa: PhysAddr,
        avail_pa: PhysAddr,
        used_pa: PhysAddr,
    ) -> Result<u16, SysError> {
        self.w16(self.common_addr(0x16), queue_idx);
        let max_size = self.r16(self.common_addr(0x18));
        if max_size < queue_size {
            return Err(SysError::Io);
        }
        self.w16(self.common_addr(0x18), queue_size);
        let notify_off = self.r16(self.common_addr(0x1E));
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
    pub fn notify(&self, queue_idx: u16, notify_off: u16) {
        dsb_sy();
        let addr = self.mmio.base.as_usize()
            + (self.mmio.layout.notify_off as usize)
            + (notify_off as usize) * (self.mmio.layout.notify_mult as usize);
        self.w16(addr, queue_idx);
    }
}
