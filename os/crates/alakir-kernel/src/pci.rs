//! Multi-bus PCIe ECAM discovery (`Bus 0..15`, including `pcie-root-port` bridges) for modern
//! VirtIO-PCI 1.0+ devices on QEMU `virt` and KVM ARM64 cloud VMs (e.g. Hetzner CAX21).
//!
//! Each discovered VirtIO device receives a unique, 64 KiB-isolated MMIO BAR inside EL1's
//! 16 MiB PCI MMIO window (`0x1000_0000 .. 0x1100_0000`):
//! - Bus `0` endpoints use `[0x1000_0000 .. 0x1010_0000)` (1 MiB, zero overlap with secondary buses)
//! - Secondary bus `b in 1..16` endpoints behind a `pcie-root-port` bridge use dedicated 1 MiB
//!   bridge window `[0x1000_0000 + b * 0x10_0000 .. +0x10_0000)`
//!
//! Security & firmware hygiene:
//! - Pass 1 unconditionally quiesces EVERY device/function on Buses `0..15` (clearing IO/MEM/BM,
//!   disabling INTx/MSI/MSI-X, clearing Expansion ROM BARs, and closing unused Type-1 bridges).
//! - Pass 2 opens ONLY the exact parent `pcie-root-port` bridge for each claimed VirtIO device,
//!   parks sibling MMIO BARs off `0x0000_0000`, performs a full VirtIO 1.0 hardware reset
//!   (`common_cfg.device_status = 0`) BEFORE enabling `Bus Master`, and accepts both
//!   `virtio-blk-pci` (`0x1042`) and `virtio-scsi-pci` (`0x1048`) as the storage controller.

use alakir_syscall::{
    PhysAddr, VIRTIO_PCI_DEV_BLK, VIRTIO_PCI_DEV_NET, VIRTIO_PCI_DEV_RNG, VIRTIO_PCI_DEV_SCSI,
    VirtioPciLayout,
};

use crate::cap::KernelCap;
use crate::mmu::{PCIE_ECAM_BASE, PCIE_ECAM_BUSES};
use crate::pmm::{PAGE_SIZE, checked_align_up, phys_to_virt};

const PCI_VENDOR_VIRTIO: u16 = 0x1AF4;

const PCI_CAP_ID_MSI: u8 = 0x05;
const PCI_CAP_ID_VENDOR: u8 = 0x09;
const PCI_CAP_ID_MSIX: u8 = 0x11;
const VIRTIO_PCI_CAP_COMMON_CFG: u8 = 1;
const VIRTIO_PCI_CAP_NOTIFY_CFG: u8 = 2;
const VIRTIO_PCI_CAP_ISR_CFG: u8 = 3;
const VIRTIO_PCI_CAP_DEVICE_CFG: u8 = 4;

/// QEMU `virt` / KVM 32-bit PCI MMIO window mapped by EL1 (`0x1000_0000 .. 0x1100_0000`, 16 MiB).
/// Partitioned into sixteen 1 MiB slots: slot `b` belongs exclusively to PCI Bus `b` (`0..15`).
const PCI_MMIO_WINDOW_BASE: u64 = 0x1000_0000;
const PCI_BUS_WINDOW_STRIDE: u64 = 0x10_0000; // 1 MiB (matches PCI-to-PCI bridge 1 MiB granularity)
/// Upper parking range inside QEMU `virt`'s 32-bit PCI MMIO space for Bus-0 sibling BARs.
const PCI_BUS0_PARK_BASE: u64 = 0x1100_0000;
const PCI_BUS0_PARK_LIMIT: u64 = 0x3EF0_0000;
const BAR_ISOLATION_STRIDE: u64 = 0x1_0000; // 64 KiB isolation between device BARs
const MAX_MMIO_BAR_BYTES: u64 = 32 * PAGE_SIZE; // Matches proc::MAX_ALLOC_PAGES (128 KiB)
const VIRTIO_COMMON_DEVICE_STATUS_OFF: u64 = 0x14;

pub struct DiscoveredDevices {
    pub blk: Option<KernelCap>,
    pub net: Option<KernelCap>,
    pub rng: Option<KernelCap>,
    pub gpu: Option<KernelCap>,
}

#[inline]
const fn pack_bdf(bus: u8, dev: u8, func: u8) -> u16 {
    ((bus as u16) << 8) | (((dev & 0x1F) as u16) << 3) | ((func & 0x07) as u16)
}

#[inline]
const fn unpack_bdf(bdf: u16) -> (u8, u8, u8) {
    ((bdf >> 8) as u8, ((bdf >> 3) & 0x1F) as u8, (bdf & 0x07) as u8)
}

struct PciFunc {
    base: usize,
}

impl PciFunc {
    fn ecam(bus: u8, dev: u8, func: u8) -> Self {
        let off = ((bus as u64) << 20) | ((dev as u64) << 15) | ((func as u64) << 12);
        let pa = PCIE_ECAM_BASE.add(off);
        Self {
            base: phys_to_virt(pa) as usize,
        }
    }

    #[inline(always)]
    fn r8(&self, off: usize) -> u8 {
        unsafe { crate::mmio::r8(self.base + off) }
    }

    #[inline(always)]
    fn r16(&self, off: usize) -> u16 {
        unsafe { crate::mmio::r16(self.base + off) }
    }

    #[inline(always)]
    fn w16(&self, off: usize, v: u16) {
        unsafe { crate::mmio::w16(self.base + off, v) }
    }

    #[inline(always)]
    fn r32(&self, off: usize) -> u32 {
        unsafe { crate::mmio::r32(self.base + off) }
    }

    #[inline(always)]
    fn w32(&self, off: usize, v: u32) {
        unsafe { crate::mmio::w32(self.base + off, v) }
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
    /// `[park_pa .. park_limit)` so enabling `MSE=1` never causes BAR collisions at PA `0x0000_0000`.
    fn park_sibling_bars(
        &self,
        skip_bar: u8,
        skip_64bit: bool,
        park_pa: &mut u64,
        park_limit: u64,
    ) {
        let mut b: u8 = 0;
        while b < 6 {
            if b == skip_bar {
                b += if skip_64bit { 2 } else { 1 };
                continue;
            }
            let reg = 0x10 + (b as usize) * 4;
            let orig_lo = self.r32(reg);
            if (orig_lo & 0x1) != 0 {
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
                        && end <= park_limit
                    {
                        self.w32(reg, pa as u32);
                        if is_64 {
                            self.w32(reg + 4, (pa >> 32) as u32);
                        }
                        *park_pa = checked_align_up(end, BAR_ISOLATION_STRIDE).unwrap_or(park_limit);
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

    /// Close a Type-1 `pcie-root-port` bridge completely (IO/MEM/BM off, all windows closed).
    fn close_bridge(&self) {
        let cmd = self.r16(0x04);
        self.w16(0x04, (cmd & !0x0007) | (1 << 10));
        self.disable_msi_msix();
        // Close 16-bit + 32-bit I/O window (`limit < base`).
        self.w16(0x1C, 0x00F0);
        self.w32(0x30, 0);
        // Close 32-bit non-prefetchable and 64-bit prefetchable memory windows (`limit < base`).
        self.w32(0x20, 0x0000_FFF0);
        self.w32(0x24, 0x0000_FFF0);
        self.w32(0x28, 0);
        self.w32(0x2C, 0);
        // Clear Option ROM BAR and Bridge Control (VGA/ISA forwarding bits).
        self.w32(0x38, 0);
        self.w16(0x3E, 0);
    }

    /// Open a Type-1 `pcie-root-port` bridge's 32-bit non-prefetchable Memory Window (`0x20`)
    /// over `[win_base .. win_base + 1 MiB)` and enable Memory Space + Bus Master + INTx Disable.
    /// Returns `true` if the bridge was newly opened (was not already forwarding Memory Space).
    fn open_bridge_window(&self, win_base: u64) -> bool {
        let was_open = (self.r16(0x04) & (1 << 1)) != 0;
        let win_limit = win_base + PCI_BUS_WINDOW_STRIDE - 1;
        // Close I/O window and Bridge Control VGA/ISA forwarding.
        self.w16(0x1C, 0x00F0);
        self.w32(0x30, 0);
        self.w16(0x3E, 0);
        // PCI-to-PCI bridge 0x20: bits [15:4] = base[31:20], bits [31:20] = limit[31:20].
        let mem_base_limit = (((win_limit >> 16) as u32) & 0xFFF0) << 16
            | (((win_base >> 16) as u32) & 0xFFF0);
        self.w32(0x20, mem_base_limit);
        // Keep Prefetchable Memory Window closed (`limit < base`) so all BARs stay in 32-bit EL1 space.
        self.w32(0x24, 0x0000_FFF0);
        self.w32(0x28, 0);
        self.w32(0x2C, 0);
        // Clear any bridge BAR0/BAR1 (unused by AlakirOS) so it cannot alias downstream BARs.
        self.w32(0x10, 0);
        self.w32(0x14, 0);
        let cmd = self.r16(0x04);
        self.w16(0x04, (cmd & !0x0007) | (1 << 1) | (1 << 2) | (1 << 10));
        !was_open
    }

    /// Walk PCI capability list for modern VirtIO-PCI caps and assign a page-isolated BAR.
    #[allow(clippy::too_many_arguments)]
    fn configure_virtio_bar(
        &self,
        bus: u8,
        dev: u8,
        func: u8,
        device_id: u16,
        next_mmio_pa: &mut u64,
        mmio_limit: u64,
        park_mmio_pa: &mut u64,
        park_limit: u64,
        parent_bridge: Option<(u8, u8)>,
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

        if notify_bar != bar_idx || isr_bar != bar_idx || device_bar != bar_idx {
            return None;
        }
        if (common_off & 3) != 0
            || (notify_off & 1) != 0
            || (notify_mult & 1) != 0
            || (require_device_cfg && (device_off & 3) != 0)
        {
            return None;
        }

        let orig_cmd = self.r16(0x04);
        self.w16(0x04, orig_cmd & !0x7);

        let bar_reg = 0x10 + (bar_idx as usize) * 4;
        let orig_lo = self.r32(bar_reg);
        if orig_lo & 0x1 != 0 {
            self.w16(0x04, orig_cmd);
            return None; // Expected memory BAR, not I/O BAR
        }
        let is_64bit = (orig_lo & 0x6) == 0x4;
        if is_64bit && bar_idx > 4 {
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
        if bar_end > mmio_limit {
            restore_and_fail();
            return None;
        }
        let Some(next_cursor) = checked_align_up(bar_end, BAR_ISOLATION_STRIDE) else {
            restore_and_fail();
            return None;
        };
        *next_mmio_pa = next_cursor;

        // If behind a Bus-0 `pcie-root-port` bridge, open that bridge's dedicated 1 MiB MMIO window
        // BEFORE accessing the endpoint's `common_cfg` for hardware reset!
        let opened_parent_bridge = if let Some((b_dev, b_func)) = parent_bridge {
            let win_base = PCI_MMIO_WINDOW_BASE + (bus as u64) * PCI_BUS_WINDOW_STRIDE;
            PciFunc::ecam(0, b_dev, b_func).open_bridge_window(win_base)
        } else {
            false
        };

        self.disable_msi_msix();
        self.park_sibling_bars(bar_idx, is_64bit, park_mmio_pa, park_limit);

        self.w32(bar_reg, bar_pa as u32);
        if is_64bit {
            self.w32(bar_reg + 4, (bar_pa >> 32) as u32);
        }

        // Enable Memory Space (bit 1) + INTx Disable (bit 10) WITHOUT Bus Master first,
        // then perform a full VirtIO 1.0 hardware reset (`device_status = 0`) so no firmware
        // (e.g. EDK2 VirtioScsiDxe/VirtioBlkDxe/VirtioNetDxe) VirtQueues can DMA into EL1/EL0 RAM!
        let cmd_mem_only = (orig_cmd & !0x0007) | (1 << 1) | (1 << 10);
        self.w16(0x04, cmd_mem_only);

        let status_addr = phys_to_virt(PhysAddr(
            bar_pa + u64::from(common_off) + VIRTIO_COMMON_DEVICE_STATUS_OFF,
        )) as usize;
        unsafe { crate::mmio::w8(status_addr, 0u8) };
        let mut reset_ok = false;
        for _ in 0..100_000u32 {
            if unsafe { crate::mmio::r8(status_addr) } == 0 {
                reset_ok = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !reset_ok {
            crate::kprintln!(
                "EL1: WARN pci {:02x}:{:02x}.{} dev={:#x} virtio reset timed out (bar_pa={:#x} off={:#x})",
                bus, dev, func, device_id, bar_pa, common_off
            );
            restore_and_fail();
            if opened_parent_bridge && let Some((b_dev, b_func)) = parent_bridge {
                PciFunc::ecam(0, b_dev, b_func).close_bridge();
            }
            return None;
        }
        unsafe { core::arch::asm!("dsb sy", options(nostack, preserves_flags)) };

        // Device is now cleanly reset (`device_status == 0`); safe to enable Bus Master (bit 2).
        self.w16(0x04, cmd_mem_only | (1 << 2));

        Some(KernelCap::Mmio {
            paddr: PhysAddr(bar_pa),
            pages: (bar_size / PAGE_SIZE) as u32,
            pci_bdf: pack_bdf(bus, dev, func),
            device_id,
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
pub fn disable_bus_master(pci_bdf: u16) {
    let (bus, dev, func) = unpack_bdf(pci_bdf);
    if (bus as usize) < PCIE_ECAM_BUSES && dev < 32 && func < 8 {
        let f = PciFunc::ecam(bus, dev, func);
        let cmd = f.r16(0x04);
        f.w16(0x04, cmd & !0x0006);
    }
}

/// Read the hardware MAC address directly from `virtio-net-pci`'s `device_cfg[0..6]` in EL1
/// before handing the BAR to EL0 `netd`, deriving authoritative `(node_id, cluster_size)`.
///
/// Supports optional compile-time cloud cluster configuration (`ALAKIR_NODE_ID` +
/// `ALAKIR_CLUSTER_SIZE`, or unified `ALAKIR_CLUSTER_MACS`), failing closed on invalid or
/// unrecognized host MACs while preserving the QEMU `52:54:A1:...` convention when unset.
pub fn read_trusted_cluster_cfg(net_cap: &KernelCap) -> (u64, u8) {
    let static_cfg = alakir_os_abi::parse_static_node_cfg(
        env!("ALAKIR_NODE_ID"),
        env!("ALAKIR_CLUSTER_SIZE"),
    )
    .expect("invalid compile-time ALAKIR_NODE_ID / ALAKIR_CLUSTER_SIZE (fail-closed)");
    let mac_map = alakir_os_abi::parse_cluster_macs(env!("ALAKIR_CLUSTER_MACS"))
        .expect("invalid compile-time ALAKIR_CLUSTER_MACS (fail-closed)");

    let mut mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    if let KernelCap::Mmio { paddr, layout, .. } = *net_cap {
        let common = phys_to_virt(paddr.add(layout.common_off as u64)) as usize;
        unsafe {
            crate::mmio::w32(common, 0);
        }
        let dev_features_lo = unsafe { crate::mmio::r32(common + 0x04) };
        // VirtIO 1.0 §5.1.3: only read `device_cfg[0..6]` when `VIRTIO_NET_F_MAC` (bit 5) is offered,
        // matching `VirtioNet::init` in `alakir-netd`.
        if (dev_features_lo & (1 << 5)) != 0 {
            let base = phys_to_virt(paddr.add(layout.device_off as u64)) as usize;
            for (i, b) in mac.iter_mut().enumerate() {
                *b = unsafe { crate::mmio::r8(base + i) };
            }
        }
    }
    alakir_os_abi::resolve_cluster_identity(mac, static_cfg, mac_map)
        .expect("cluster identity resolution failed (unrecognized NIC MAC or conflicting config)")
}

/// Scan PCIe Buses `0..15` (including devices behind Bus-0 `pcie-root-port` bridges) for modern
/// VirtIO-PCI Block/SCSI, Net, and RNG devices, assigning 64 KiB-isolated BARs.
pub fn probe_virtio_pci() -> DiscoveredDevices {
    let mut bridge_for_bus: [Option<(u8, u8)>; PCIE_ECAM_BUSES] = [None; PCIE_ECAM_BUSES];

    // Pass 1a: deterministically enumerate all Bus-0 Type-1 bridges (assigning clean non-overlapping
    // secondary/subordinate bus numbers `1..15` so both firmware-padded hotplug bridges and
    // unconfigured `-kernel` root ports work identically) and quiesce every function on Bus 0
    // (skipping the PCIe Host Bridge `class=0x06, subclass=0x00`).
    let mut next_sec_bus: u8 = 1;
    for dev in 0..32u8 {
        let f0 = PciFunc::ecam(0, dev, 0);
        if f0.r16(0x00) == 0xFFFF {
            continue;
        }
        let max_func = if (f0.r8(0x0E) & 0x80) != 0 { 8u8 } else { 1u8 };
        for func in 0..max_func {
            let f = PciFunc::ecam(0, dev, func);
            if f.r16(0x00) == 0xFFFF {
                continue;
            }
            let base_class = f.r8(0x0B);
            let sub_class = f.r8(0x0A);
            let hdr_type = f.r8(0x0E) & 0x7F;
            if hdr_type == 1 {
                f.close_bridge();
                if (next_sec_bus as usize) < PCIE_ECAM_BUSES {
                    let b = next_sec_bus;
                    next_sec_bus += 1;
                    // Program Primary=0, Secondary=b, Subordinate=b (keeping latency timer 0).
                    f.w32(0x18, (u32::from(b) << 16) | (u32::from(b) << 8));
                    bridge_for_bus[b as usize] = Some((dev, func));
                } else {
                    // Beyond our 16-bus ECAM map: keep secondary/subordinate buses unrouted.
                    f.w32(0x18, 0);
                }
            } else if !(base_class == 0x06 && sub_class == 0x00) {
                let cmd = f.r16(0x04);
                f.w16(0x04, (cmd & !0x0007) | (1 << 10));
                f.disable_msi_msix();
                if hdr_type == 0 {
                    f.w32(0x30, 0);
                }
            }
        }
    }

    // Pass 1b: quiesce every downstream function behind discovered Bus-0 root ports (Buses 1..15).
    for bus in 1..(PCIE_ECAM_BUSES as u8) {
        if bridge_for_bus[bus as usize].is_none() {
            continue;
        }
        for dev in 0..32u8 {
            let f0 = PciFunc::ecam(bus, dev, 0);
            if f0.r16(0x00) == 0xFFFF {
                continue;
            }
            let max_func = if (f0.r8(0x0E) & 0x80) != 0 { 8u8 } else { 1u8 };
            for func in 0..max_func {
                let f = PciFunc::ecam(bus, dev, func);
                if f.r16(0x00) == 0xFFFF {
                    continue;
                }
                let hdr_type = f.r8(0x0E) & 0x7F;
                if hdr_type == 1 {
                    f.close_bridge();
                } else {
                    let cmd = f.r16(0x04);
                    f.w16(0x04, (cmd & !0x0007) | (1 << 10));
                    f.disable_msi_msix();
                    if hdr_type == 0 {
                        f.w32(0x30, 0);
                    }
                }
            }
        }
    }

    // Pass 2: claim modern VirtIO-Blk (or VirtIO-SCSI fallback), VirtIO-Net, and VirtIO-RNG
    // across Bus 0 and all discovered root-port secondary buses (1..15).
    // Track per-bus active & sibling-park cursors persistently across Pass 2 and `scsi_candidate`
    // so two VirtIO devices sharing one bus can NEVER collide.
    let mut bus_next_pa = [0u64; PCIE_ECAM_BUSES];
    let mut bus_active_limit = [0u64; PCIE_ECAM_BUSES];
    let mut bus_park_pa = [0u64; PCIE_ECAM_BUSES];
    let mut bus_park_limit = [0u64; PCIE_ECAM_BUSES];
    for b in 0..PCIE_ECAM_BUSES {
        let win_base = PCI_MMIO_WINDOW_BASE + (b as u64) * PCI_BUS_WINDOW_STRIDE;
        bus_next_pa[b] = win_base;
        if b == 0 {
            bus_active_limit[b] = win_base + PCI_BUS_WINDOW_STRIDE;
            bus_park_pa[b] = PCI_BUS0_PARK_BASE;
            bus_park_limit[b] = PCI_BUS0_PARK_LIMIT;
        } else {
            // Secondary buses split their 1 MiB window cleanly: lower 512 KiB active, upper 512 KiB parked.
            bus_active_limit[b] = win_base + (PCI_BUS_WINDOW_STRIDE / 2);
            bus_park_pa[b] = win_base + (PCI_BUS_WINDOW_STRIDE / 2);
            bus_park_limit[b] = win_base + PCI_BUS_WINDOW_STRIDE;
        }
    }

    let mut found = DiscoveredDevices {
        blk: None,
        net: None,
        rng: None,
        gpu: None,
    };
    let mut scsi_candidate: Option<(u8, u8, u8)> = None;

    for bus in 0..(PCIE_ECAM_BUSES as u8) {
        let b = bus as usize;
        if bus > 0 && bridge_for_bus[b].is_none() {
            continue;
        }
        let parent_bridge = if bus > 0 { bridge_for_bus[b] } else { None };

        for dev in 0..32u8 {
            let f0 = PciFunc::ecam(bus, dev, 0);
            if f0.r16(0x00) == 0xFFFF {
                continue;
            }
            let max_func = if (f0.r8(0x0E) & 0x80) != 0 { 8u8 } else { 1u8 };
            for func in 0..max_func {
                let f = PciFunc::ecam(bus, dev, func);
                if f.r16(0x00) != PCI_VENDOR_VIRTIO {
                    continue;
                }
                let device = f.r16(0x02);
                match device {
                    VIRTIO_PCI_DEV_BLK if found.blk.is_none() => {
                        found.blk = f.configure_virtio_bar(
                            bus,
                            dev,
                            func,
                            device,
                            &mut bus_next_pa[b],
                            bus_active_limit[b],
                            &mut bus_park_pa[b],
                            bus_park_limit[b],
                            parent_bridge,
                            true,
                        );
                    }
                    VIRTIO_PCI_DEV_SCSI if scsi_candidate.is_none() => {
                        scsi_candidate = Some((bus, dev, func));
                    }
                    VIRTIO_PCI_DEV_NET if found.net.is_none() => {
                        found.net = f.configure_virtio_bar(
                            bus,
                            dev,
                            func,
                            device,
                            &mut bus_next_pa[b],
                            bus_active_limit[b],
                            &mut bus_park_pa[b],
                            bus_park_limit[b],
                            parent_bridge,
                            true,
                        );
                    }
                    VIRTIO_PCI_DEV_RNG if found.rng.is_none() => {
                        found.rng = f.configure_virtio_bar(
                            bus,
                            dev,
                            func,
                            device,
                            &mut bus_next_pa[b],
                            bus_active_limit[b],
                            &mut bus_park_pa[b],
                            bus_park_limit[b],
                            parent_bridge,
                            false,
                        );
                    }
                    crate::gpu::VIRTIO_PCI_DEV_GPU if found.gpu.is_none() => {
                        found.gpu = f.configure_virtio_bar(
                            bus,
                            dev,
                            func,
                            device,
                            &mut bus_next_pa[b],
                            bus_active_limit[b],
                            &mut bus_park_pa[b],
                            bus_park_limit[b],
                            parent_bridge,
                            false,
                        );
                    }
                    _ => {}
                }
            }
        }
    }

    // If no `virtio-blk-pci` (`0x1042`) was found, attach `virtio-scsi-pci` (`0x1048`) as the block
    // controller using that bus's persistent cursor so it never collides with sibling devices!
    if found.blk.is_none()
        && let Some((bus, dev, func)) = scsi_candidate
    {
        let b = bus as usize;
        let parent_bridge = if bus > 0 { bridge_for_bus[b] } else { None };
        let f = PciFunc::ecam(bus, dev, func);
        found.blk = f.configure_virtio_bar(
            bus,
            dev,
            func,
            VIRTIO_PCI_DEV_SCSI,
            &mut bus_next_pa[b],
            bus_active_limit[b],
            &mut bus_park_pa[b],
            bus_park_limit[b],
            parent_bridge,
            true,
        );
    }

    found
}
