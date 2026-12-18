use core::arch::asm;

use alakir_syscall::KERNEL_VMA_BASE;

use crate::pmm::{self, PAGE_SIZE, RAM_BASE, RAM_SIZE, align_down, align_up, phys_to_virt, virt_to_phys};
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

pub const VIRTIO_MMIO_BASE: u64 = 0x0A00_0000;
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
    root_paddr: u64,
}

impl PageTable {
    pub fn new() -> Self {
        let root_paddr = pmm::alloc_zeroed().expect("OOM allocating L1 page table");
        Self { root_paddr }
    }

    pub fn root_paddr(&self) -> u64 {
        self.root_paddr
    }

    fn table_mut(paddr: u64) -> &'static mut [u64; 512] {
        unsafe { &mut *(phys_to_virt(paddr) as *mut [u64; 512]) }
    }

    fn next_table(parent_paddr: u64, index: usize) -> u64 {
        let entries = Self::table_mut(parent_paddr);
        let entry = entries[index];
        if entry & DESC_VALID != 0 {
            assert!(
                entry & DESC_TABLE != 0,
                "attempted to walk through block mapping"
            );
            return entry & ADDR_MASK;
        }
        let child = pmm::alloc_zeroed().expect("OOM allocating page table");
        entries[index] = (child & ADDR_MASK) | DESC_TABLE | DESC_VALID;
        child
    }

    /// Map a single 4 KiB page (`va` -> `pa`) with strict W^X permissions.
    pub fn map_page(&mut self, va: u64, pa: u64, perm: PagePerm) {
        assert!(va.is_multiple_of(PAGE_SIZE) && pa.is_multiple_of(PAGE_SIZE));
        let l1_idx = ((va >> 30) & 0x1FF) as usize;
        let l2_idx = ((va >> 21) & 0x1FF) as usize;
        let l3_idx = ((va >> 12) & 0x1FF) as usize;

        let l2 = Self::next_table(self.root_paddr, l1_idx);
        let l3 = Self::next_table(l2, l2_idx);
        let entries = Self::table_mut(l3);
        entries[l3_idx] = (pa & ADDR_MASK) | perm.attrs() | DESC_TABLE | DESC_VALID;
    }

    /// Map a 2 MiB-aligned region using an L2 block descriptor.
    pub fn map_2m_block(&mut self, va: u64, pa: u64, perm: PagePerm) {
        assert!(va.is_multiple_of(BLOCK_2M) && pa.is_multiple_of(BLOCK_2M));
        let l1_idx = ((va >> 30) & 0x1FF) as usize;
        let l2_idx = ((va >> 21) & 0x1FF) as usize;

        let l2 = Self::next_table(self.root_paddr, l1_idx);
        let entries = Self::table_mut(l2);
        // L2 block descriptor has bits [1:0] = 0b01 (VALID, not TABLE).
        entries[l2_idx] = (pa & ADDR_MASK) | perm.attrs() | DESC_VALID;
    }

    /// Translate a user virtual address in this `TTBR0` table to its physical address.
    /// Returns `None` if `va` is in kernel space (`>= 2^39`) or not mapped as EL0-accessible.
    pub fn translate_user(&self, va: u64) -> Option<u64> {
        if va >= (1u64 << 39) {
            return None;
        }
        let l1_idx = ((va >> 30) & 0x1FF) as usize;
        let l2_idx = ((va >> 21) & 0x1FF) as usize;
        let l3_idx = ((va >> 12) & 0x1FF) as usize;

        let l1_e = Self::table_mut(self.root_paddr)[l1_idx];
        if l1_e & (DESC_VALID | DESC_TABLE) != (DESC_VALID | DESC_TABLE) {
            return None;
        }
        let l2_e = Self::table_mut(l1_e & ADDR_MASK)[l2_idx];
        if l2_e & (DESC_VALID | DESC_TABLE) != (DESC_VALID | DESC_TABLE) {
            return None;
        }
        let l3_e = Self::table_mut(l2_e & ADDR_MASK)[l3_idx];
        if l3_e & (DESC_VALID | DESC_TABLE) != (DESC_VALID | DESC_TABLE) {
            return None;
        }
        // Require EL0 access bit (AP[1] = bit 6 must be 1 for EL0_RW or EL0_RO).
        if l3_e & (1 << 6) == 0 {
            return None;
        }
        Some((l3_e & ADDR_MASK) | (va & (PAGE_SIZE - 1)))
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
    pt.map_page(KERNEL_VMA_BASE + UART0_PHYS, UART0_PHYS, PagePerm::KernelDevice);

    // QEMU `virt` virtio-mmio region (32 slots = 16 KiB) for EL1 boot probe only.
    for i in 0..VIRTIO_MMIO_PAGES {
        let pa = VIRTIO_MMIO_BASE + i * PAGE_SIZE;
        pt.map_page(KERNEL_VMA_BASE + pa, pa, PagePerm::KernelDevice);
    }

    let text_start = (&raw const __text_start) as u64;
    let text_end = (&raw const __text_end) as u64;
    let rodata_start = (&raw const __rodata_start) as u64;
    let rodata_end = (&raw const __rodata_end) as u64;
    let data_start = (&raw const __data_start) as u64;
    let kernel_end = (&raw const __kernel_end) as u64;

    map_range_4k(&mut pt, text_start, text_end, PagePerm::KernelRx);
    map_range_4k(&mut pt, rodata_start, rodata_end, PagePerm::KernelRo);
    map_range_4k(&mut pt, data_start, kernel_end, PagePerm::KernelRw);

    // Map remaining physical RAM in TTBR1 as EL1-only RW+PXN so phys_to_virt always works.
    let free_phys_start = align_up(virt_to_phys(kernel_end), PAGE_SIZE);
    let ram_phys_end = RAM_BASE + RAM_SIZE;
    let first_2m = align_up(free_phys_start, BLOCK_2M).min(ram_phys_end);

    map_range_4k(
        &mut pt,
        KERNEL_VMA_BASE + free_phys_start,
        KERNEL_VMA_BASE + first_2m,
        PagePerm::KernelRw,
    );

    let mut pa = first_2m;
    while pa + BLOCK_2M <= ram_phys_end {
        pt.map_2m_block(KERNEL_VMA_BASE + pa, pa, PagePerm::KernelRw);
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
            root = in(reg) pt.root_paddr(),
            options(nostack),
        );
    }

    pt
}

fn map_range_4k(pt: &mut PageTable, start_va: u64, end_va: u64, perm: PagePerm) {
    let mut va = align_down(start_va, PAGE_SIZE);
    let end = align_up(end_va, PAGE_SIZE);
    while va < end {
        pt.map_page(va, virt_to_phys(va), perm);
        va += PAGE_SIZE;
    }
}

/// Switch `TTBR0_EL1` to a user process address space (or disable TTBR0 walks when `0`).
pub fn switch_user_ttbr0(root_paddr: u64) {
    unsafe {
        let mut tcr: u64;
        asm!("mrs {}, tcr_el1", out(reg) tcr, options(nomem, nostack));
        if root_paddr == 0 {
            tcr |= 1 << 7; // EPD0 = 1: disable TTBR0 walks completely (catches null derefs!)
        } else {
            tcr &= !(1 << 7); // EPD0 = 0: enable TTBR0 walks
        }
        asm!(
            "msr ttbr0_el1, {root}",
            "msr tcr_el1, {tcr}",
            "dsb ish",
            "isb",
            "tlbi vmalle1",
            "dsb ish",
            "isb",
            root = in(reg) root_paddr,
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
