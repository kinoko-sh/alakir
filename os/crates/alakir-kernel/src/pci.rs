//! Minimal PCIe ECAM Bus 0 discovery for modern VirtIO-PCI 1.0+ devices on QEMU `virt`.
//!
//! Each discovered device is assigned a unique, 64 KiB-aligned MMIO BAR in `0x1000_0000+`
//! so EL0 drivers (`blkd`, `netd`) receive strictly page-isolated hardware MMIO BARs.
//! Note: full DMA isolation against a compromised Bus-Master driver requires an SMMU/IOMMU.

use alakir_syscall::{PhysAddr, VirtioPciLayout};

use crate::cap::KernelCap;
use crate::mmu::PCIE_ECAM_BASE;
use crate::pmm::{PAGE_SIZE, checked_align_up, phys_to_virt};

const PCI_VENDOR_VIRTIO: u16 = 0x1AF4;
const PCI_DEV_VIRTIO_NET_MODERN: u16 = 0x1041;
const PCI_DEV_VIRTIO_BLK_MODERN: u16 = 0x1042;
const PCI_DEV_VIRTIO_RNG_MODERN: u16 = 0x1044;

const PCI_CAP_ID_MSI: u8 = 0x05;
const PCI_CAP_ID_VENDOR: u8 = 0x09;
const PCI_CAP_ID_MSIX: u8 = 0x11;
const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;

/// QEMU `virt` 32-bit PCI MMIO window mapped by EL1 (`mmu::PCI_MMIO_EL1_BASE .. +2 MiB`).
const PCI_MMIO_WINDOW_BASE: u64 = 0x1000_0000;
const PCI_MMIO_WINDOW_LIMIT: u64 = 0x1020_0000;
/// Non-overlapping parking range inside QEMU `virt`'s 32-bit PCI MMIO window (`0x1020_0000..0x3EF0_0000`)
/// for sibling VirtIO BARs (e.g. MSI-X BAR1) so enabled `MSE=1` devices never collide at `0x0000_0000`.
const PCI_PARK_WINDOW_BASE: u64 = 0x1020_0000;
const PCI_PARK_WINDOW_LIMIT: u64 = 0x3EF0_0000;
const BAR_ISOLATION_STRIDE: u64 = 0x1_0000; // 64 KiB isolation between device BARs
const MAX_MMIO_BAR_BYTES: u64 = 32 * PAGE_SIZE; // Matches proc::MAX_ALLOC_PAGES (128 KiB)
const VIRTIO_COMMON_DEVICE_STATUS_OFF: u64 = 0x14;

pub struct DiscoveredDevices {
    pub blk: Option<KernelCap>,
    pub net: Option<KernelCap>,
    pub rng: Option<KernelCap>,
}

struct PciFunc {
    base: usize,
}

impl PciFunc {
    fn bus0_dev_func(dev: u8, func: u8) -> Self {
        let pa = PCIE_ECAM_BASE.add(((dev as u64) << 15) | ((func as u64) << 12));
        Self {
            base: phys_to_virt(pa) as usize,
        }
    }

    fn bus0_dev(dev: u8) -> Self {
        Self::bus0_dev_func(dev, 0)
    }

    /// Clear PCI MSI (Cap `0x05`) and MSI-X (Cap `0x11`) enable bits so firmware-configured
    /// interrupt vectors cannot fire stray memory writes after `ExitBootServices`.
    fn disable_msi_msix(&self) {
        let status = self.r16(0x06);
        if status & (1 << 4) == 0 {
            return;
        }
        let mut cap = (self.r8(0x34) & !0x3) as usize;
        let mut steps = 0;
        while cap != 0 && steps < 48 {
            steps += 1;
            if !(0x40..=0xFC).contains(&cap) {
                break;
            }
            let cap_id = self.r8(cap);
            let next = (self.r8(cap + 1) & !0x3) as usize;
            if cap_id == PCI_CAP_ID_MSI {
                let ctrl = self.r16(cap + 2);
                self.w16(cap + 2, ctrl & !0x0001);
            } else if cap_id == PCI_CAP_ID_MSIX {
                let ctrl = self.r16(cap + 2);
                self.w16(cap + 2, ctrl & !(1 << 15));
            }
            cap = next;
        }
    }

    /// Park any non-selected MMIO BARs (such as VirtIO's BAR1 MSI-X table) at unique addresses in
    /// `[PCI_PARK_WINDOW_BASE .. PCI_PARK_WINDOW_LIMIT)` so enabling `MSE=1` never causes BAR
    /// collisions at PA `0x0000_0000`.
    fn park_sibling_bars(&self, skip_bar: u8, skip_64bit: bool, park_pa: &mut u64) {
        let mut b: u8 = 0;
        while b < 6 {
            if b == skip_bar {
                b += if skip_64bit { 2 } else { 1 };
                continue;
            }
            let reg = 0x10 + (b as usize) * 4;
            let orig_lo = self.r32(reg);
            if (orig_lo & 0x1) != 0 {
                // I/O BAR (unused, I/O space stays disabled).
                b += 1;
                continue;
            }
            let is_64 = (orig_lo & 0x6) == 0x4 && b <= 4;
            self.w32(reg, 0xFFFF_FFFF);
            if is_64 {
                self.w32(reg + 4, 0xFFFF_FFFF);
            }
            let mask_lo = self.r32(reg) & !0xF;
            let mask_hi = if is_64 { self.r32(reg + 4) } else { 0xFFFF_FFFF };
            let full_mask = ((mask_hi as u64) << 32) | (mask_lo as u64);
            if full_mask != 0 && full_mask != u64::MAX {
                let sz = (!full_mask).wrapping_add(1);
                if sz.is_power_of_two() && sz <= 16 * 1024 * 1024 {
                    let align = sz.max(BAR_ISOLATION_STRIDE);
                    if let Some(pa) = checked_align_up(*park_pa, align)
                        && let Some(end) = pa.checked_add(sz)
                        && end <= PCI_PARK_WINDOW_LIMIT
                    {
                        self.w32(reg, pa as u32);
                        if is_64 {
                            self.w32(reg + 4, (pa >> 32) as u32);
                        }
                        *park_pa = checked_align_up(end, BAR_ISOLATION_STRIDE)
                            .unwrap_or(PCI_PARK_WINDOW_LIMIT);
                        b += if is_64 { 2 } else { 1 };
                        continue;
                    }
                }
            }
            self.w32(reg, 0);
            if is_64 {
                self.w32(reg + 4, 0);
            }
            b += if is_64 { 2 } else { 1 };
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
    fn configure_virtio_bar(
        &self,
        dev: u8,
        next_mmio_pa: &mut u64,
        park_mmio_pa: &mut u64,
        require_device_cfg: bool,
    ) -> Option<KernelCap> {
        // Only handle standard Type-0 PCI endpoints.
        if (self.r8(0x0E) & 0x7F) != 0 {
            return None;
        }
        let status = self.r16(0x06);
        if status & (1 << 4) == 0 {
            return None; // No capabilities list
        }

        // Track `(bar, offset, length)` for the first usable instance of each VirtIO cap.
        let mut common: Option<(u8, u16, u32)> = None;
        let mut notify: Option<(u8, u16, u32, u32)> = None;
        let mut isr: Option<(u8, u16, u32)> = None;
        let mut device: Option<(u8, u16, u32)> = None;

        let mut cap = (self.r8(0x34) & !0x3) as usize;
        let mut steps = 0;
        while cap != 0 && steps < 48 {
            steps += 1;
            if !(0x40..=0xFC).contains(&cap) {
                break;
            }
            let cap_id = self.r8(cap);
            let next = (self.r8(cap + 1) & !0x3) as usize;

            if cap_id == PCI_CAP_ID_VENDOR {
                let cap_len = self.r8(cap + 2) as usize;
                let cfg_type = self.r8(cap + 3);
                let min_len = if cfg_type == VIRTIO_PCI_CAP_NOTIFY_CFG {
                    20
                } else {
                    16
                };
                if cap_len >= min_len && cap.checked_add(cap_len).is_some_and(|e| e <= 0x100) {
                    let bar = self.r8(cap + 4);
                    let offset = self.r32(cap + 8);
                    let length = self.r32(cap + 12);
                    if bar < 6 && offset <= u16::MAX as u32 && length > 0 {
                        match cfg_type {
                            VIRTIO_PCI_CAP_COMMON_CFG if common.is_none() => {
                                common = Some((bar, offset as u16, length));
                            }
                            VIRTIO_PCI_CAP_NOTIFY_CFG if notify.is_none() => {
                                let mult = self.r32(cap + 16);
                                notify = Some((bar, offset as u16, length, mult));
                            }
                            VIRTIO_PCI_CAP_ISR_CFG if isr.is_none() => {
                                isr = Some((bar, offset as u16, length));
                            }
                            VIRTIO_PCI_CAP_DEVICE_CFG if device.is_none() => {
                                device = Some((bar, offset as u16, length));
                            }
                            _ => {}
                        }
                    }
                }
            }
            cap = next;
        }

        let (bar_idx, common_off, common_len) = common?;
        let (notify_bar, notify_off, notify_len, notify_mult) = notify?;
        let (isr_bar, isr_off, isr_len) = isr?;
        let (device_bar, device_off, device_len) = match device {
            Some(d) => d,
            None if !require_device_cfg => (bar_idx, 0, 0),
            None => return None,
        };

        // All present VirtIO capability windows must reside on the same BAR.
        if notify_bar != bar_idx || isr_bar != bar_idx || device_bar != bar_idx {
            return None;
        }

        let orig_cmd = self.r16(0x04);
        self.w16(0x04, orig_cmd & !0x3);

        let bar_reg = 0x10 + (bar_idx as usize) * 4;
        let orig_lo = self.r32(bar_reg);
        if orig_lo & 0x1 != 0 {
            self.w16(0x04, orig_cmd);
            return None; // Expected memory BAR, not I/O BAR
        }
        let is_64bit = (orig_lo & 0x6) == 0x4;
        if is_64bit && bar_idx > 4 {
            // BAR5 cannot be 64-bit without overwriting CardBus CIS at 0x28.
            self.w16(0x04, orig_cmd);
            return None;
        }
        let orig_hi = if is_64bit { self.r32(bar_reg + 4) } else { 0 };

        let restore_and_fail = || {
            self.w32(bar_reg, orig_lo);
            if is_64bit {
                self.w32(bar_reg + 4, orig_hi);
            }
            self.w16(0x04, orig_cmd);
        };

        // Size full 32-bit or 64-bit BAR mask.
        self.w32(bar_reg, 0xFFFF_FFFF);
        if is_64bit {
            self.w32(bar_reg + 4, 0xFFFF_FFFF);
        }
        let mask_lo = self.r32(bar_reg) & !0xF;
        let mask_hi = if is_64bit {
            self.r32(bar_reg + 4)
        } else {
            0xFFFF_FFFF
        };
        let full_mask = ((mask_hi as u64) << 32) | (mask_lo as u64);
        if full_mask == 0 || full_mask == u64::MAX {
            restore_and_fail();
            return None;
        }
        let bar_size = (!full_mask).wrapping_add(1);
        if !bar_size.is_power_of_two() || !(PAGE_SIZE..=MAX_MMIO_BAR_BYTES).contains(&bar_size) {
            restore_and_fail();
            return None;
        }

        // Validate every VirtIO cap window + minimum struct size fits inside `bar_size`.
        let cap_fits = |off: u16, len: u32, min_bytes: u64| -> bool {
            let need = (len as u64).max(min_bytes);
            (off as u64).checked_add(need).is_some_and(|e| e <= bar_size)
        };
        if !cap_fits(common_off, common_len, 0x38)
            || !cap_fits(notify_off, notify_len, 2)
            || !cap_fits(isr_off, isr_len, 1)
            || (require_device_cfg && !cap_fits(device_off, device_len, 8))
        {
            restore_and_fail();
            return None;
        }

        let align = bar_size.max(BAR_ISOLATION_STRIDE);
        let Some(bar_pa) = checked_align_up(*next_mmio_pa, align) else {
            restore_and_fail();
            return None;
        };
        let Some(bar_end) = bar_pa.checked_add(bar_size) else {
            restore_and_fail();
            return None;
        };
        if bar_end > PCI_MMIO_WINDOW_LIMIT {
            restore_and_fail();
            return None;
        }
        let Some(next_cursor) = checked_align_up(bar_end, BAR_ISOLATION_STRIDE) else {
            restore_and_fail();
            return None;
        };
        *next_mmio_pa = next_cursor;

        self.disable_msi_msix();
        self.park_sibling_bars(bar_idx, is_64bit, park_mmio_pa);

        self.w32(bar_reg, bar_pa as u32);
        if is_64bit {
            self.w32(bar_reg + 4, (bar_pa >> 32) as u32);
        }

        // Enable Memory Space (bit 1) + INTx Disable (bit 10) WITHOUT Bus Master first,
        // then perform a full VirtIO 1.0 hardware reset (`device_status = 0`) so no firmware
        // (e.g. EDK2 VirtioBlkDxe/VirtioNetDxe) VirtQueues can DMA into reclaimed EL1/EL0 RAM!
        let cmd_mem_only = (orig_cmd & !0x0007) | (1 << 1) | (1 << 10);
        self.w16(0x04, cmd_mem_only);

        let status_ptr = phys_to_virt(
            PhysAddr(bar_pa + u64::from(common_off) + VIRTIO_COMMON_DEVICE_STATUS_OFF),
        );
        unsafe { core::ptr::write_volatile(status_ptr, 0u8) };
        let mut reset_ok = false;
        for _ in 0..100_000u32 {
            if unsafe { core::ptr::read_volatile(status_ptr) } == 0 {
                reset_ok = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !reset_ok {
            restore_and_fail();
            return None;
        }
        unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) };

        // Device is now cleanly reset (`device_status == 0`); safe to enable Bus Master (bit 2).
        self.w16(0x04, cmd_mem_only | (1 << 2));

        Some(KernelCap::Mmio {
            paddr: PhysAddr(bar_pa),
            pages: (bar_size / PAGE_SIZE) as u32,
            pci_dev: dev,
            layout: VirtioPciLayout {
                common_off,
                notify_off,
                isr_off,
                device_off,
                notify_mult,
            },
        })
    }
}

/// Disable Memory Space and Bus Master on a PCI device when its owning driver exits or faults.
pub fn disable_bus_master(pci_dev: u8) {
    if pci_dev < 32 {
        let f = PciFunc::bus0_dev(pci_dev);
        let cmd = f.r16(0x04);
        f.w16(0x04, cmd & !0x0006);
    }
}

/// Read the hardware MAC address directly from `virtio-net-pci`'s `device_cfg[0..6]` in EL1
/// before handing the BAR to EL0 `netd`, deriving trusted `(node_id, cluster_size)`.
pub fn read_trusted_cluster_cfg(net_cap: &KernelCap) -> (u64, u8) {
    if let KernelCap::Mmio { paddr, layout, .. } = *net_cap {
        let base = phys_to_virt(paddr.add(layout.device_off as u64));
        let mut mac = [0u8; 6];
        for (i, b) in mac.iter_mut().enumerate() {
            *b = unsafe { core::ptr::read_volatile(base.add(i)) };
        }
        if mac[0] == 0x52 && mac[1] == 0x54 && mac[2] == 0xA1 && (1..=3).contains(&mac[5]) {
            return (mac[5] as u64, 3u8);
        }
    }
    (1u64, 1u8)
}

/// Scan PCIe Bus 0 for modern VirtIO-PCI Block, Net, and RNG devices, assigning isolated BARs.
/// Quiesces EVERY Bus-0 function (including multi-function `func 1..7`, Type-1 bridges, MSI/MSI-X,
/// and Expansion ROM BARs) before reassigning BARs inside `0x1000_0000..0x1020_0000`.
pub fn probe_virtio_pci() -> DiscoveredDevices {
    // Pass 1: unconditionally quiesce all Bus-0 devices/functions & bridges so no firmware-enabled
    // DMA, MSI/MSI-X, Option ROM, or bridge memory window can fire or alias our 2 MiB MMIO window.
    for dev in 0..32u8 {
        let f0 = PciFunc::bus0_dev_func(dev, 0);
        if f0.r16(0x00) == 0xFFFF {
            continue;
        }
        let multi_fn = (f0.r8(0x0E) & 0x80) != 0;
        let max_func = if multi_fn { 8u8 } else { 1u8 };
        for func in 0..max_func {
            let f = PciFunc::bus0_dev_func(dev, func);
            if f.r16(0x00) == 0xFFFF {
                continue;
            }
            let cmd = f.r16(0x04);
            f.w16(0x04, (cmd & !0x0007) | (1 << 10));
            f.disable_msi_msix();
            let hdr_type = f.r8(0x0E) & 0x7F;
            if hdr_type == 0 {
                // Clear Expansion ROM BAR (e.g. QEMU virtio-net PXE Option ROM).
                f.w32(0x30, 0);
            } else if hdr_type == 1 {
                // Disable Type-1 PCI-to-PCI bridge Memory & Prefetchable windows (limit < base)
                // and Expansion ROM BAR.
                f.w32(0x20, 0x0000_FFF0);
                f.w32(0x24, 0x0000_FFF0);
                f.w32(0x28, 0);
                f.w32(0x2C, 0);
                f.w32(0x38, 0);
            }
        }
    }

    let mut next_mmio_pa = PCI_MMIO_WINDOW_BASE;
    let mut park_mmio_pa = PCI_PARK_WINDOW_BASE;
    let mut found = DiscoveredDevices {
        blk: None,
        net: None,
        rng: None,
    };

    for dev in 0..32u8 {
        let f = PciFunc::bus0_dev(dev);
        let vendor = f.r16(0x00);
        if vendor != PCI_VENDOR_VIRTIO {
            continue;
        }
        let device = f.r16(0x02);
        match device {
            PCI_DEV_VIRTIO_BLK_MODERN if found.blk.is_none() => {
                found.blk = f.configure_virtio_bar(dev, &mut next_mmio_pa, &mut park_mmio_pa, true);
            }
            PCI_DEV_VIRTIO_NET_MODERN if found.net.is_none() => {
                found.net = f.configure_virtio_bar(dev, &mut next_mmio_pa, &mut park_mmio_pa, true);
            }
            PCI_DEV_VIRTIO_RNG_MODERN if found.rng.is_none() => {
                found.rng =
                    f.configure_virtio_bar(dev, &mut next_mmio_pa, &mut park_mmio_pa, false);
            }
            _ => {}
        }
    }

    found
}
