//! Minimal PCIe ECAM Bus 0 discovery for modern VirtIO-PCI 1.0+ devices on QEMU `virt`.
//!
//! Each discovered device is assigned a unique, 64 KiB-aligned MMIO BAR in `0x1000_0000+`
//! so EL0 drivers (`blkd`, `netd`) receive strictly page-isolated hardware MMIO capabilities.

use alakir_syscall::{PhysAddr, VirtioPciLayout};

use crate::cap::KernelCap;
use crate::mmu::PCIE_ECAM_BASE;
use crate::pmm::{PAGE_SIZE, align_up, phys_to_virt};

const PCI_VENDOR_VIRTIO: u16 = 0x1AF4;
const PCI_DEV_VIRTIO_NET_MODERN: u16 = 0x1041;
const PCI_DEV_VIRTIO_BLK_MODERN: u16 = 0x1042;

const PCI_CAP_ID_VENDOR: u8 = 0x09;
const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;

/// QEMU `virt` 32-bit PCI MMIO window (`0x1000_0000 .. 0x3EFF_FFFF`).
const PCI_MMIO_WINDOW_BASE: u64 = 0x1000_0000;
const PCI_MMIO_WINDOW_LIMIT: u64 = 0x3EF0_0000;
const BAR_ISOLATION_STRIDE: u64 = 0x1_0000; // 64 KiB isolation between device BARs

pub struct DiscoveredDevices {
    pub blk: Option<KernelCap>,
    pub net: Option<KernelCap>,
}

struct PciFunc {
    base: usize,
}

impl PciFunc {
    fn bus0_dev(dev: u64) -> Self {
        let pa = PCIE_ECAM_BASE.add(dev << 15);
        Self {
            base: phys_to_virt(pa) as usize,
        }
    }

    fn r8(&self, off: usize) -> u8 {
        unsafe { core::ptr::read_volatile((self.base + off) as *const u8) }
    }

    fn r16(&self, off: usize) -> u16 {
        unsafe { core::ptr::read_volatile((self.base + off) as *const u16) }
    }

    fn w16(&self, off: usize, v: u16) {
        unsafe { core::ptr::write_volatile((self.base + off) as *mut u16, v) }
    }

    fn r32(&self, off: usize) -> u32 {
        unsafe { core::ptr::read_volatile((self.base + off) as *const u32) }
    }

    fn w32(&self, off: usize, v: u32) {
        unsafe { core::ptr::write_volatile((self.base + off) as *mut u32, v) }
    }

    /// Walk PCI capability list for modern VirtIO-PCI caps and assign a page-isolated BAR.
    fn configure_virtio_bar(&self, next_mmio_pa: &mut u64) -> Option<KernelCap> {
        let status = self.r16(0x06);
        if status & (1 << 4) == 0 {
            return None; // No capabilities list
        }

        let mut target_bar: Option<u8> = None;
        let mut common_off: Option<u16> = None;
        let mut notify_off: Option<u16> = None;
        let mut isr_off: Option<u16> = None;
        let mut device_off: Option<u16> = None;
        let mut notify_mult: u32 = 0;

        let mut cap = (self.r8(0x34) & !0x3) as usize;
        let mut steps = 0;
        while cap != 0 && steps < 48 {
            steps += 1;
            let cap_id = self.r8(cap);
            let next = (self.r8(cap + 1) & !0x3) as usize;

            if cap_id == PCI_CAP_ID_VENDOR {
                let cfg_type = self.r8(cap + 3);
                let bar = self.r8(cap + 4);
                let offset = self.r32(cap + 8);
                if offset <= u16::MAX as u32 {
                    match cfg_type {
                        VIRTIO_PCI_CAP_COMMON_CFG => {
                            target_bar = Some(bar);
                            common_off = Some(offset as u16);
                        }
                        VIRTIO_PCI_CAP_NOTIFY_CFG => {
                            notify_off = Some(offset as u16);
                            notify_mult = self.r32(cap + 16);
                        }
                        VIRTIO_PCI_CAP_ISR_CFG => {
                            isr_off = Some(offset as u16);
                        }
                        VIRTIO_PCI_CAP_DEVICE_CFG => {
                            device_off = Some(offset as u16);
                        }
                        _ => {}
                    }
                }
            }
            cap = next;
        }

        let bar_idx = target_bar?;
        if bar_idx >= 6 {
            return None;
        }
        let layout = VirtioPciLayout {
            common_off: common_off?,
            notify_off: notify_off?,
            isr_off: isr_off?,
            device_off: device_off?,
            notify_mult,
        };

        // Disable memory decoding while probing BAR size.
        let orig_cmd = self.r16(0x04);
        self.w16(0x04, orig_cmd & !0x3);

        let bar_reg = 0x10 + (bar_idx as usize) * 4;
        let orig_lo = self.r32(bar_reg);
        if orig_lo & 0x1 != 0 {
            return None; // Expected memory BAR, not I/O BAR
        }
        let is_64bit = (orig_lo & 0x6) == 0x4;

        self.w32(bar_reg, 0xFFFF_FFFF);
        if is_64bit {
            self.w32(bar_reg + 4, 0xFFFF_FFFF);
        }
        let mask_lo = self.r32(bar_reg) & !0xF;
        let bar_size = ((!mask_lo).wrapping_add(1) as u64).max(PAGE_SIZE);

        let bar_pa = align_up(*next_mmio_pa, bar_size.max(BAR_ISOLATION_STRIDE));
        let bar_end = bar_pa.checked_add(bar_size)?;
        if bar_end > PCI_MMIO_WINDOW_LIMIT {
            return None;
        }
        *next_mmio_pa = align_up(bar_end, BAR_ISOLATION_STRIDE);

        self.w32(bar_reg, bar_pa as u32);
        if is_64bit {
            self.w32(bar_reg + 4, (bar_pa >> 32) as u32);
        }

        // Enable Memory Space (bit 1) + Bus Master (bit 2) + INTx Disable (bit 10).
        self.w16(0x04, (orig_cmd & !0x1) | (1 << 1) | (1 << 2) | (1 << 10));

        Some(KernelCap::Mmio {
            paddr: PhysAddr(bar_pa),
            pages: (bar_size / PAGE_SIZE) as u32,
            layout,
        })
    }
}

/// Scan PCIe Bus 0 for modern VirtIO-PCI Block and Net devices, assigning isolated BARs.
pub fn probe_virtio_pci() -> DiscoveredDevices {
    let mut next_mmio_pa = PCI_MMIO_WINDOW_BASE;
    let mut found = DiscoveredDevices {
        blk: None,
        net: None,
    };

    for dev in 0..32u64 {
        let f = PciFunc::bus0_dev(dev);
        let vendor = f.r16(0x00);
        if vendor != PCI_VENDOR_VIRTIO {
            continue;
        }
        let device = f.r16(0x02);
        match device {
            PCI_DEV_VIRTIO_BLK_MODERN if found.blk.is_none() => {
                found.blk = f.configure_virtio_bar(&mut next_mmio_pa);
            }
            PCI_DEV_VIRTIO_NET_MODERN if found.net.is_none() => {
                found.net = f.configure_virtio_bar(&mut next_mmio_pa);
            }
            _ => {}
        }
    }

    found
}
