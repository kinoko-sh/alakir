use core::arch::asm;

use alakir_syscall::{KERNEL_VMA_BASE, PhysAddr, SysError, VirtAddr};

use crate::gic::{GICC_PHYS, GICD_PHYS};
use crate::pmm::{
    self, PAGE_SIZE, RAM_BASE, RAM_SIZE, align_down, align_up, phys_to_virt, virt_to_phys,
};
use crate::uart::UART0_PHYS;

const DESC_VALID: u64 = 1 << 0;
const DESC_TABLE: u64 = 1 << 1; // L1/L2 table entries AND L3 4 KiB page entries
const DESC_AF: u64 = 1 << 10;
const SH_INNER: u64 = 0b11 << 8;

const ATTR_MASK: u64 = 0b111 << 2;
const ATTR_DEVICE: u64 = 0 << 2; // MAIR Attr0 = Device-nGnRnE
const ATTR_NORMAL: u64 = 1 << 2; // MAIR Attr1 = Normal WBWA

const AP_EL1_RW: u64 = 0b00 << 6;
const AP_EL0_RW: u64 = 0b01 << 6;
const AP_EL1_RO: u64 = 0b10 << 6;
const AP_EL0_RO: u64 = 0b11 << 6;
const AP_EL0_BIT: u64 = 1 << 6;

const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;

const ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;
const BLOCK_2M: u64 = 2 * 1024 * 1024;

/// QEMU `virt` PCIe ECAM Bus 0 base (2 MiB covers all 32 devices on Bus 0).
pub const PCIE_ECAM_BASE: PhysAddr = PhysAddr(0x0040_1000_0000);
/// QEMU `virt` 32-bit PCI MMIO BAR window mapped in EL1 (2 MiB covers 32 isolated 64 KiB BARs).
pub const PCI_MMIO_EL1_BASE: PhysAddr = PhysAddr(0x1000_0000);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PagePerm {
    KernelDevice,
    KernelRx,
    KernelRo,
    KernelRw,
    UserDevice,
    UserRx,
    UserRo,
    UserRw,
}

impl PagePerm {
    const fn attrs(self) -> u64 {
        match self {
            PagePerm::KernelDevice => DESC_AF | ATTR_DEVICE | AP_EL1_RW | PXN | UXN,
            PagePerm::KernelRx => DESC_AF | SH_INNER | ATTR_NORMAL | AP_EL1_RO | UXN,
            PagePerm::KernelRo => DESC_AF | SH_INNER | ATTR_NORMAL | AP_EL1_RO | PXN | UXN,
            PagePerm::KernelRw => DESC_AF | SH_INNER | ATTR_NORMAL | AP_EL1_RW | PXN | UXN,
            PagePerm::UserDevice => DESC_AF | ATTR_DEVICE | AP_EL0_RW | PXN | UXN,
            PagePerm::UserRx => DESC_AF | SH_INNER | ATTR_NORMAL | AP_EL0_RO | PXN,
            PagePerm::UserRo => DESC_AF | SH_INNER | ATTR_NORMAL | AP_EL0_RO | PXN | UXN,
            PagePerm::UserRw => DESC_AF | SH_INNER | ATTR_NORMAL | AP_EL0_RW | PXN | UXN,
        }
    }
}

#[derive(Clone, Copy)]
pub struct PageTable {
    root: PhysAddr,
}

impl PageTable {
    pub fn new() -> Result<Self, SysError> {
        let root = pmm::alloc_zeroed().ok_or(SysError::NoMem)?;
        Ok(Self { root })
    }

    pub const fn root_paddr(&self) -> PhysAddr {
        self.root
    }

    fn table_ref(&self, pa: PhysAddr) -> &[u64; 512] {
        unsafe { &*(phys_to_virt(pa) as *const [u64; 512]) }
    }

    fn table_mut(&mut self, pa: PhysAddr) -> &mut [u64; 512] {
        unsafe { &mut *(phys_to_virt(pa) as *mut [u64; 512]) }
    }

    fn next_table(&mut self, parent: PhysAddr, index: usize) -> Result<PhysAddr, SysError> {
        let entry = self.table_ref(parent)[index];
        if entry & DESC_VALID != 0 {
            if entry & DESC_TABLE == 0 {
                return Err(SysError::InvalidArg);
            }
            return Ok(PhysAddr(entry & ADDR_MASK));
        }
        let child = pmm::alloc_zeroed().ok_or(SysError::NoMem)?;
        self.table_mut(parent)[index] = (child.as_u64() & ADDR_MASK) | DESC_TABLE | DESC_VALID;
        Ok(child)
    }

    /// Map a single 4 KiB page (`va` -> `pa`) with strict W^X permissions.
    pub fn map_page(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        perm: PagePerm,
    ) -> Result<(), SysError> {
        if !va.is_aligned(PAGE_SIZE) || !pa.is_aligned(PAGE_SIZE) {
            return Err(SysError::InvalidArg);
        }
        let raw_va = va.as_u64();
        let l1_idx = ((raw_va >> 30) & 0x1FF) as usize;
        let l2_idx = ((raw_va >> 21) & 0x1FF) as usize;
        let l3_idx = ((raw_va >> 12) & 0x1FF) as usize;

        let l2 = self.next_table(self.root, l1_idx)?;
        let l3 = self.next_table(l2, l2_idx)?;
        self.table_mut(l3)[l3_idx] = (pa.as_u64() & ADDR_MASK) | perm.attrs() | DESC_TABLE | DESC_VALID;
        Ok(())
    }

    /// Map a 2 MiB-aligned region using an L2 block descriptor.
    pub fn map_2m_block(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        perm: PagePerm,
    ) -> Result<(), SysError> {
        if !va.is_aligned(BLOCK_2M) || !pa.is_aligned(BLOCK_2M) {
            return Err(SysError::InvalidArg);
        }
        let raw_va = va.as_u64();
        let l1_idx = ((raw_va >> 30) & 0x1FF) as usize;
        let l2_idx = ((raw_va >> 21) & 0x1FF) as usize;

        let l2 = self.next_table(self.root, l1_idx)?;
        self.table_mut(l2)[l2_idx] = (pa.as_u64() & ADDR_MASK) | perm.attrs() | DESC_VALID;
        Ok(())
    }

    fn lookup_l3_entry(&self, va: VirtAddr) -> Option<u64> {
        let raw_va = va.as_u64();
        if raw_va >= (1u64 << 39) {
            return None;
        }
        let l1_idx = ((raw_va >> 30) & 0x1FF) as usize;
        let l2_idx = ((raw_va >> 21) & 0x1FF) as usize;
        let l3_idx = ((raw_va >> 12) & 0x1FF) as usize;

        let l1_e = self.table_ref(self.root)[l1_idx];
        if l1_e & (DESC_VALID | DESC_TABLE) != (DESC_VALID | DESC_TABLE) {
            return None;
        }
        let l2_e = self.table_ref(PhysAddr(l1_e & ADDR_MASK))[l2_idx];
        if l2_e & (DESC_VALID | DESC_TABLE) != (DESC_VALID | DESC_TABLE) {
            return None;
        }
        let l3_e = self.table_ref(PhysAddr(l2_e & ADDR_MASK))[l3_idx];
        if l3_e & (DESC_VALID | DESC_TABLE) != (DESC_VALID | DESC_TABLE) {
            return None;
        }
        Some(l3_e)
    }

    /// Returns true if any 4 KiB page (RAM or Device MMIO) is mapped at `va` in `TTBR0`.
    pub fn is_user_mapped(&self, va: VirtAddr) -> bool {
        self.lookup_l3_entry(va).is_some()
    }

    /// Translate an EL0 Normal-RAM virtual address to its physical address.
    /// Rejects unmapped addresses, kernel VAs, EL1-only pages, AND `UserDevice` MMIO pages.
    pub fn translate_user_ram(&self, va: VirtAddr) -> Option<PhysAddr> {
        let l3_e = self.lookup_l3_entry(va)?;
        if l3_e & AP_EL0_BIT == 0 {
            return None;
        }
        if (l3_e & ATTR_MASK) != ATTR_NORMAL {
            return None;
        }
        Some(PhysAddr((l3_e & ADDR_MASK) | (va.as_u64() & (PAGE_SIZE - 1))))
    }

    /// Translate a writable EL0 Normal-RAM virtual address (`AP_EL0_RW` + `ATTR_NORMAL`).
    /// Rejects kernel VAs, MMIO BARs, AND read-only `.text`/`.rodata` pages.
    pub fn translate_user_ram_writable(&self, va: VirtAddr) -> Option<PhysAddr> {
        let l3_e = self.lookup_l3_entry(va)?;
        if (l3_e & (0b11 << 6)) != AP_EL0_RW {
            return None;
        }
        if (l3_e & ATTR_MASK) != ATTR_NORMAL {
            return None;
        }
        Some(PhysAddr((l3_e & ADDR_MASK) | (va.as_u64() & (PAGE_SIZE - 1))))
    }
}

unsafe extern "C" {
    static __text_start: u8;
    static __text_end: u8;
    static __rodata_start: u8;
    static __rodata_end: u8;
    static __data_start: u8;
    static __kernel_end: u8;
}

/// Replace the temporary 1 GiB boot table in `TTBR1_EL1` with strict 4 KiB W^X mappings.
pub fn install_kernel_wx_tables() {
    let mut pt = PageTable::new().expect("OOM building kernel page table");

    pt.map_page(
        VirtAddr(KERNEL_VMA_BASE + UART0_PHYS),
        PhysAddr(UART0_PHYS),
        PagePerm::KernelDevice,
    )
    .expect("map UART");

    // QEMU `virt` GICv2 Distributor (0x0800_0000) & CPU Interface (0x0801_0000), 8 KiB each.
    for i in 0..2u64 {
        pt.map_page(
            VirtAddr(KERNEL_VMA_BASE + GICD_PHYS + i * PAGE_SIZE),
            PhysAddr(GICD_PHYS + i * PAGE_SIZE),
            PagePerm::KernelDevice,
        )
        .expect("map GICD");
        pt.map_page(
            VirtAddr(KERNEL_VMA_BASE + GICC_PHYS + i * PAGE_SIZE),
            PhysAddr(GICC_PHYS + i * PAGE_SIZE),
            PagePerm::KernelDevice,
        )
        .expect("map GICC");
    }

    // QEMU `virt` PCIe ECAM Bus 0 (2 MiB Device-nGnRnE) for EL1 PCI discovery only.
    pt.map_2m_block(
        VirtAddr(KERNEL_VMA_BASE + PCIE_ECAM_BASE.as_u64()),
        PCIE_ECAM_BASE,
        PagePerm::KernelDevice,
    )
    .expect("map PCIe ECAM");

    // QEMU `virt` PCI MMIO BAR window (2 MiB Device-nGnRnE) for EL1 VirtIO-RNG & MAC readback.
    pt.map_2m_block(
        VirtAddr(KERNEL_VMA_BASE + PCI_MMIO_EL1_BASE.as_u64()),
        PCI_MMIO_EL1_BASE,
        PagePerm::KernelDevice,
    )
    .expect("map PCI MMIO window");

    let text_start = VirtAddr((&raw const __text_start) as u64);
    let text_end = VirtAddr((&raw const __text_end) as u64);
    let rodata_start = VirtAddr((&raw const __rodata_start) as u64);
    let rodata_end = VirtAddr((&raw const __rodata_end) as u64);
    let data_start = VirtAddr((&raw const __data_start) as u64);
    let kernel_end = VirtAddr((&raw const __kernel_end) as u64);

    map_range_4k(&mut pt, text_start, text_end, PagePerm::KernelRx);
    map_range_4k(&mut pt, rodata_start, rodata_end, PagePerm::KernelRo);
    map_range_4k(&mut pt, data_start, kernel_end, PagePerm::KernelRw);

    let free_phys_start = align_up(virt_to_phys(kernel_end).as_u64(), PAGE_SIZE);
    let ram_phys_end = RAM_BASE + RAM_SIZE;
    let first_2m = align_up(free_phys_start, BLOCK_2M).min(ram_phys_end);

    map_range_4k(
        &mut pt,
        VirtAddr(KERNEL_VMA_BASE + free_phys_start),
        VirtAddr(KERNEL_VMA_BASE + first_2m),
        PagePerm::KernelRw,
    );

    let mut pa = first_2m;
    while pa + BLOCK_2M <= ram_phys_end {
        pt.map_2m_block(
            VirtAddr(KERNEL_VMA_BASE + pa),
            PhysAddr(pa),
            PagePerm::KernelRw,
        )
        .expect("map 2M kernel RAM");
        pa += BLOCK_2M;
    }

    unsafe {
        asm!(
            "dsb ishst",
            "msr ttbr1_el1, {root}",
            "isb",
            "tlbi vmalle1",
            "dsb ish",
            "isb",
            root = in(reg) pt.root_paddr().as_u64(),
            options(nostack),
        );
    }
}

fn map_range_4k(pt: &mut PageTable, start: VirtAddr, end: VirtAddr, perm: PagePerm) {
    let mut raw = align_down(start.as_u64(), PAGE_SIZE);
    let raw_end = align_up(end.as_u64(), PAGE_SIZE);
    while raw < raw_end {
        let va = VirtAddr(raw);
        pt.map_page(va, virt_to_phys(va), perm)
            .expect("map kernel 4K page");
        raw += PAGE_SIZE;
    }
}

/// Switch `TTBR0_EL1` to an EL0 address space (or disable TTBR0 walks safely when `None`).
pub fn switch_user_ttbr0(root: Option<PhysAddr>) {
    unsafe {
        let mut tcr: u64;
        asm!("mrs {}, tcr_el1", out(reg) tcr, options(nomem, nostack));
        match root {
            None => {
                // Disable TTBR0 walks (EPD0=1) BEFORE zeroing TTBR0_EL1.
                tcr |= 1 << 7;
                asm!(
                    "msr tcr_el1, {tcr}",
                    "isb",
                    "msr ttbr0_el1, xzr",
                    "isb",
                    "tlbi vmalle1",
                    "dsb ish",
                    "isb",
                    tcr = in(reg) tcr,
                    options(nostack),
                );
            }
            Some(pa) => {
                // Publish table writes, load TTBR0_EL1, then clear EPD0=0.
                tcr &= !(1 << 7);
                asm!(
                    "dsb ishst",
                    "msr ttbr0_el1, {root}",
                    "isb",
                    "msr tcr_el1, {tcr}",
                    "isb",
                    "tlbi vmalle1",
                    "dsb ish",
                    "isb",
                    root = in(reg) pa.as_u64(),
                    tcr = in(reg) tcr,
                    options(nostack),
                );
            }
        }
    }
}

/// Clean D-cache to PoU using architectural `CTR_EL0.DminLine` and invalidate I-cache.
pub fn sync_icache_for_range(vaddr: *const u8, len: usize) {
    let ctr: u64;
    unsafe { asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack)) };
    let dmin_words = (ctr >> 16) & 0xF;
    let line_size = 4u64 << dmin_words;

    let start = (vaddr as u64) & !(line_size - 1);
    let end = align_up((vaddr as u64) + (len as u64), line_size);
    let mut addr = start;
    unsafe {
        while addr < end {
            asm!("dc cvau, {}", in(reg) addr, options(nostack));
            addr += line_size;
        }
        asm!("dsb ish", "ic iallu", "dsb ish", "isb", options(nostack));
    }
}
