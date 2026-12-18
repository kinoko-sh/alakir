use core::arch::asm;

use alakir_syscall::{KERNEL_VMA_BASE, PhysAddr, VirtAddr};

use crate::pmm::{
    self, PAGE_SIZE, RAM_BASE, RAM_SIZE, align_down, align_up, phys_to_virt, virt_to_phys,
};
use crate::uart::UART0_PHYS;

const DESC_VALID: u64 = 1 << 0;
const DESC_TABLE: u64 = 1 << 1; // For L1/L2 table entries AND L3 4 KiB page entries
const DESC_AF: u64 = 1 << 10;
const SH_INNER: u64 = 0b11 << 8;

const ATTR_DEVICE: u64 = 0 << 2; // MAIR Attr0 = Device-nGnRnE
const ATTR_NORMAL: u64 = 1 << 2; // MAIR Attr1 = Normal WBWA

const AP_EL1_RW: u64 = 0b00 << 6;
const AP_EL0_RW: u64 = 0b01 << 6;
const AP_EL1_RO: u64 = 0b10 << 6;
const AP_EL0_RO: u64 = 0b11 << 6;

const PXN: u64 = 1 << 53;
const UXN: u64 = 1 << 54;

const ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;
const BLOCK_2M: u64 = 2 * 1024 * 1024;

pub const VIRTIO_MMIO_BASE: PhysAddr = PhysAddr(0x0A00_0000);
pub const VIRTIO_MMIO_PAGES: u64 = 4; // 32 slots * 0x200 = 16 KiB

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
    pub fn new() -> Self {
        let root = pmm::alloc_zeroed().expect("OOM allocating L1 page table");
        Self { root }
    }

    pub const fn root_paddr(&self) -> PhysAddr {
        self.root
    }

    fn table_mut(pa: PhysAddr) -> &'static mut [u64; 512] {
        unsafe { &mut *(phys_to_virt(pa) as *mut [u64; 512]) }
    }

    fn next_table(parent: PhysAddr, index: usize) -> PhysAddr {
        let entries = Self::table_mut(parent);
        let entry = entries[index];
        if entry & DESC_VALID != 0 {
            assert!(
                entry & DESC_TABLE != 0,
                "attempted to walk through block mapping"
            );
            return PhysAddr(entry & ADDR_MASK);
        }
        let child = pmm::alloc_zeroed().expect("OOM allocating page table");
        entries[index] = (child.as_u64() & ADDR_MASK) | DESC_TABLE | DESC_VALID;
        child
    }

    /// Map a single 4 KiB page (`va` -> `pa`) with strict W^X permissions.
    pub fn map_page(&mut self, va: VirtAddr, pa: PhysAddr, perm: PagePerm) {
        assert!(va.is_aligned(PAGE_SIZE) && pa.is_aligned(PAGE_SIZE));
        let raw_va = va.as_u64();
        let l1_idx = ((raw_va >> 30) & 0x1FF) as usize;
        let l2_idx = ((raw_va >> 21) & 0x1FF) as usize;
        let l3_idx = ((raw_va >> 12) & 0x1FF) as usize;

        let l2 = Self::next_table(self.root, l1_idx);
        let l3 = Self::next_table(l2, l2_idx);
        let entries = Self::table_mut(l3);
        entries[l3_idx] = (pa.as_u64() & ADDR_MASK) | perm.attrs() | DESC_TABLE | DESC_VALID;
    }

    /// Map a 2 MiB-aligned region using an L2 block descriptor.
    pub fn map_2m_block(&mut self, va: VirtAddr, pa: PhysAddr, perm: PagePerm) {
        assert!(va.is_aligned(BLOCK_2M) && pa.is_aligned(BLOCK_2M));
        let raw_va = va.as_u64();
        let l1_idx = ((raw_va >> 30) & 0x1FF) as usize;
        let l2_idx = ((raw_va >> 21) & 0x1FF) as usize;

        let l2 = Self::next_table(self.root, l1_idx);
        let entries = Self::table_mut(l2);
        entries[l2_idx] = (pa.as_u64() & ADDR_MASK) | perm.attrs() | DESC_VALID;
    }

    /// Translate an EL0 virtual address in this `TTBR0` table to its physical address.
    /// Returns `None` if `va` is in kernel space (`>= 2^39`) or not EL0-accessible.
    pub fn translate_user(&self, va: VirtAddr) -> Option<PhysAddr> {
        let raw_va = va.as_u64();
        if raw_va >= (1u64 << 39) {
            return None;
        }
        let l1_idx = ((raw_va >> 30) & 0x1FF) as usize;
        let l2_idx = ((raw_va >> 21) & 0x1FF) as usize;
        let l3_idx = ((raw_va >> 12) & 0x1FF) as usize;

        let l1_e = Self::table_mut(self.root)[l1_idx];
        if l1_e & (DESC_VALID | DESC_TABLE) != (DESC_VALID | DESC_TABLE) {
            return None;
        }
        let l2_e = Self::table_mut(PhysAddr(l1_e & ADDR_MASK))[l2_idx];
        if l2_e & (DESC_VALID | DESC_TABLE) != (DESC_VALID | DESC_TABLE) {
            return None;
        }
        let l3_e = Self::table_mut(PhysAddr(l2_e & ADDR_MASK))[l3_idx];
        if l3_e & (DESC_VALID | DESC_TABLE) != (DESC_VALID | DESC_TABLE) {
            return None;
        }
        // Require EL0 access bit (AP[1] = bit 6 must be 1 for EL0_RW or EL0_RO).
        if l3_e & (1 << 6) == 0 {
            return None;
        }
        Some(PhysAddr((l3_e & ADDR_MASK) | (raw_va & (PAGE_SIZE - 1))))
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

/// Replace the temporary 1 GiB boot table in `TTBR1_EL1` with strict W^X mappings.
pub fn install_kernel_wx_tables() -> PageTable {
    let mut pt = PageTable::new();

    // PL011 UART0 (Device-nGnRnE, EL1-only, PXN+UXN)
    pt.map_page(
        VirtAddr(KERNEL_VMA_BASE + UART0_PHYS),
        PhysAddr(UART0_PHYS),
        PagePerm::KernelDevice,
    );

    // QEMU `virt` virtio-mmio region (32 slots = 16 KiB) for EL1 boot probe only.
    for i in 0..VIRTIO_MMIO_PAGES {
        let pa = VIRTIO_MMIO_BASE.add(i * PAGE_SIZE);
        pt.map_page(
            VirtAddr(KERNEL_VMA_BASE + pa.as_u64()),
            pa,
            PagePerm::KernelDevice,
        );
    }

    let text_start = VirtAddr((&raw const __text_start) as u64);
    let text_end = VirtAddr((&raw const __text_end) as u64);
    let rodata_start = VirtAddr((&raw const __rodata_start) as u64);
    let rodata_end = VirtAddr((&raw const __rodata_end) as u64);
    let data_start = VirtAddr((&raw const __data_start) as u64);
    let kernel_end = VirtAddr((&raw const __kernel_end) as u64);

    map_range_4k(&mut pt, text_start, text_end, PagePerm::KernelRx);
    map_range_4k(&mut pt, rodata_start, rodata_end, PagePerm::KernelRo);
    map_range_4k(&mut pt, data_start, kernel_end, PagePerm::KernelRw);

    // Map remaining physical RAM in TTBR1 as EL1-only RW+PXN so phys_to_virt always works.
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
        );
        pa += BLOCK_2M;
    }

    unsafe {
        asm!(
            "msr ttbr1_el1, {root}",
            "dsb ish",
            "isb",
            "tlbi vmalle1",
            "dsb ish",
            "isb",
            root = in(reg) pt.root_paddr().as_u64(),
            options(nostack),
        );
    }

    pt
}

fn map_range_4k(pt: &mut PageTable, start: VirtAddr, end: VirtAddr, perm: PagePerm) {
    let mut raw = align_down(start.as_u64(), PAGE_SIZE);
    let raw_end = align_up(end.as_u64(), PAGE_SIZE);
    while raw < raw_end {
        let va = VirtAddr(raw);
        pt.map_page(va, virt_to_phys(va), perm);
        raw += PAGE_SIZE;
    }
}

/// Switch `TTBR0_EL1` to a user process address space (or disable TTBR0 walks when `None`).
pub fn switch_user_ttbr0(root: Option<PhysAddr>) {
    let raw_root = root.map_or(0, PhysAddr::as_u64);
    unsafe {
        let mut tcr: u64;
        asm!("mrs {}, tcr_el1", out(reg) tcr, options(nomem, nostack));
        if root.is_none() {
            tcr |= 1 << 7; // EPD0 = 1: disable TTBR0 walks (catches null derefs)
        } else {
            tcr &= !(1 << 7);
        }
        asm!(
            "msr ttbr0_el1, {root}",
            "msr tcr_el1, {tcr}",
            "dsb ish",
            "isb",
            "tlbi vmalle1",
            "dsb ish",
            "isb",
            root = in(reg) raw_root,
            tcr = in(reg) tcr,
            options(nostack),
        );
    }
}

/// Clean D-cache to PoU and invalidate I-cache after loading executable EL0 pages.
pub fn sync_icache_for_range(vaddr: *const u8, len: usize) {
    let start = (vaddr as u64) & !63;
    let end = align_up((vaddr as u64) + (len as u64), 64);
    let mut addr = start;
    unsafe {
        while addr < end {
            asm!("dc cvau, {}", in(reg) addr, options(nostack));
            addr += 64;
        }
        asm!("dsb ish", "ic iallu", "dsb ish", "isb", options(nostack));
    }
}
