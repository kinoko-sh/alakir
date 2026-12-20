use core::arch::asm;

use alakir_syscall::{KERNEL_VMA_BASE, PhysAddr, SysError, VirtAddr};

use crate::gic::{GICD_PHYS, GICD_SIZE, GICR_PHYS, GICR_STRIDE};
use crate::percpu::{
    CPU_STACK_BYTES, CPU_STACK_PAGES, CPU_STACK_SLOT_STRIDE, CPU_STACK_VA_BASE, MAX_CPUS,
};
use crate::pmm::{
    self, PAGE_SIZE, RAM_BASE, align_down, align_up, phys_to_virt, virt_to_phys,
};
use crate::timer::PL031_PHYS;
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
/// ARMv8 Stage-1 software-defined L3 PTE bit `[55]` marking private EL0 frames owned by this process
/// (ELF segments, stack, and anonymous heap). Borrowed mappings (MMIO, SHM, DMA) NEVER set this bit.
const PTE_SW_OWNED: u64 = 1 << 55;
/// ARMv8 Stage-1 software-defined L3 PTE bit `[56]` marking private anonymous pages allocated via
/// `SYS_MAP_ANON`. Strictly disjoint from ELF/stack/MMIO/SHM/DMA so `SYS_UNMAP_ANON` can NEVER
/// unmap non-anonymous pages.
const PTE_SW_ANON: u64 = 1 << 56;

const ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;
const BLOCK_2M: u64 = 2 * 1024 * 1024;

/// QEMU `virt` / KVM PCIe ECAM base (16 MiB mapped in EL1 covers Buses `0..15`).
pub const PCIE_ECAM_BASE: PhysAddr = PhysAddr(0x0040_1000_0000);
pub const PCIE_ECAM_BUSES: usize = 16;
/// QEMU `virt` / KVM 32-bit PCI MMIO BAR window mapped in EL1 (16 MiB covers Bus 0 + root-port Buses 1..15).
pub const PCI_MMIO_EL1_BASE: PhysAddr = PhysAddr(0x1000_0000);
pub const PCI_MMIO_EL1_BLOCKS_2M: usize = 8;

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

/// Non-`Copy` owning handle to an ARMv8 Stage-1 page-table hierarchy.
/// Consumed by `reclaim_user_address_space(self)` so freed tables can never be reused.
pub struct PageTable {
    root: PhysAddr,
    owner_pid: u16,
    pt_frames: u64,
    pt_quota: u64,
}

/// Lightweight read-only view over a live `TTBR0` root (used on lock-free `SYS_WRITE`/`SYS_GETRANDOM`
/// fast paths; exposes zero mutation or page-table allocation methods).
#[derive(Clone, Copy)]
pub struct PageTableView {
    root: PhysAddr,
}

#[inline]
fn read_pte(table_pa: PhysAddr, index: usize) -> u64 {
    unsafe { core::ptr::read_volatile((phys_to_virt(table_pa) as *const u64).add(index)) }
}

#[inline]
fn write_pte(table_pa: PhysAddr, index: usize, val: u64) {
    unsafe { core::ptr::write_volatile((phys_to_virt(table_pa) as *mut u64).add(index), val) }
}

fn lookup_l3_entry_raw(root: PhysAddr, va: VirtAddr) -> Option<u64> {
    let raw_va = va.as_u64();
    if raw_va >= (1u64 << 39) {
        return None;
    }
    let l1_idx = ((raw_va >> 30) & 0x1FF) as usize;
    let l2_idx = ((raw_va >> 21) & 0x1FF) as usize;
    let l3_idx = ((raw_va >> 12) & 0x1FF) as usize;

    let l1_e = read_pte(root, l1_idx);
    if l1_e & (DESC_VALID | DESC_TABLE) != (DESC_VALID | DESC_TABLE) {
        return None;
    }
    let l2_e = read_pte(PhysAddr(l1_e & ADDR_MASK), l2_idx);
    if l2_e & (DESC_VALID | DESC_TABLE) != (DESC_VALID | DESC_TABLE) {
        return None;
    }
    let l3_e = read_pte(PhysAddr(l2_e & ADDR_MASK), l3_idx);
    if l3_e & (DESC_VALID | DESC_TABLE) != (DESC_VALID | DESC_TABLE) {
        return None;
    }
    Some(l3_e)
}

impl PageTableView {
    #[inline]
    pub const fn from_root(root: PhysAddr) -> Self {
        Self { root }
    }

    /// Translate an EL0 Normal-RAM virtual address to its physical address.
    /// Rejects unmapped addresses, kernel VAs, EL1-only pages, AND `UserDevice` MMIO pages.
    pub fn translate_user_ram(&self, va: VirtAddr) -> Option<PhysAddr> {
        let l3_e = lookup_l3_entry_raw(self.root, va)?;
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
        let l3_e = lookup_l3_entry_raw(self.root, va)?;
        if (l3_e & (0b11 << 6)) != AP_EL0_RW {
            return None;
        }
        if (l3_e & ATTR_MASK) != ATTR_NORMAL {
            return None;
        }
        Some(PhysAddr((l3_e & ADDR_MASK) | (va.as_u64() & (PAGE_SIZE - 1))))
    }
}

impl PageTable {
    pub fn new_kernel() -> Result<Self, SysError> {
        let root = pmm::alloc_kernel_zeroed().ok_or(SysError::NoMem)?;
        Ok(Self {
            root,
            owner_pid: 0,
            pt_frames: 1,
            pt_quota: u64::MAX,
        })
    }

    pub fn new_user(owner_pid: u16, pt_quota: u64) -> Result<Self, SysError> {
        assert!(owner_pid != 0, "user PageTable requires non-zero owner_pid");
        assert!(pt_quota >= 1, "user PageTable requires pt_quota >= 1");
        let root = pmm::alloc_pt_zeroed(owner_pid).ok_or(SysError::NoMem)?;
        Ok(Self {
            root,
            owner_pid,
            pt_frames: 1,
            pt_quota,
        })
    }

    pub const fn view(&self) -> PageTableView {
        PageTableView::from_root(self.root)
    }

    pub const fn root_paddr(&self) -> PhysAddr {
        self.root
    }

    pub const fn owner_pid(&self) -> u16 {
        self.owner_pid
    }

    pub const fn remaining_pt_quota(&self) -> u64 {
        self.pt_quota.saturating_sub(self.pt_frames)
    }

    fn next_table(&mut self, parent: PhysAddr, index: usize) -> Result<PhysAddr, SysError> {
        let entry = read_pte(parent, index);
        if entry & DESC_VALID != 0 {
            if entry & DESC_TABLE == 0 {
                return Err(SysError::InvalidArg);
            }
            return Ok(PhysAddr(entry & ADDR_MASK));
        }
        if self.pt_frames >= self.pt_quota {
            return Err(SysError::NoMem);
        }
        let child = if self.owner_pid == 0 {
            pmm::alloc_kernel_zeroed().ok_or(SysError::NoMem)?
        } else {
            pmm::alloc_pt_zeroed(self.owner_pid).ok_or(SysError::NoMem)?
        };
        self.pt_frames += 1;
        // Publish zeroing stores to `child` BEFORE linking it into a potentially live TTBR0 tree.
        unsafe { asm!("dsb ishst", options(nostack)) };
        write_pte(parent, index, (child.as_u64() & ADDR_MASK) | DESC_TABLE | DESC_VALID);
        Ok(child)
    }

    fn map_page_inner(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        perm: PagePerm,
        sw_bits: u64,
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
        if self.owner_pid != 0 && (read_pte(l3, l3_idx) & DESC_VALID) != 0 {
            return Err(SysError::InvalidArg);
        }
        write_pte(
            l3,
            l3_idx,
            (pa.as_u64() & ADDR_MASK) | perm.attrs() | sw_bits | DESC_TABLE | DESC_VALID,
        );
        Ok(())
    }

    /// Map a kernel or borrowed EL0 4 KiB page (`MMIO`, `SHM`, `DMA`) without `PTE_SW_OWNED`.
    pub fn map_page(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        perm: PagePerm,
    ) -> Result<(), SysError> {
        self.map_page_inner(va, pa, perm, 0)
    }

    /// Map a private EL0 4 KiB page (`ELF`, stack) tagged with `PTE_SW_OWNED`
    /// so `reclaim_user_address_space` frees it deterministically on process termination.
    pub fn map_owned_page(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        perm: PagePerm,
    ) -> Result<(), SysError> {
        assert!(self.owner_pid != 0, "map_owned_page requires a user PageTable");
        self.map_page_inner(va, pa, perm, PTE_SW_OWNED)
    }

    /// Map a private anonymous EL0 4 KiB page (`SYS_MAP_ANON`) tagged with `PTE_SW_OWNED | PTE_SW_ANON`.
    /// Enforces strict W^X: only `UserRo` or `UserRw` permissions are permitted (never executable).
    pub fn map_anon_page(
        &mut self,
        va: VirtAddr,
        pa: PhysAddr,
        perm: PagePerm,
    ) -> Result<(), SysError> {
        assert!(self.owner_pid != 0, "map_anon_page requires a user PageTable");
        assert!(
            matches!(perm, PagePerm::UserRo | PagePerm::UserRw),
            "anonymous pages must be strictly non-executable Normal RAM"
        );
        self.map_page_inner(va, pa, perm, PTE_SW_OWNED | PTE_SW_ANON)
    }

    /// Returns true iff `va` is mapped with `PTE_SW_OWNED | PTE_SW_ANON`.
    pub fn is_anon_mapped(&self, va: VirtAddr) -> bool {
        self.lookup_l3_entry(va)
            .is_some_and(|e| (e & (PTE_SW_OWNED | PTE_SW_ANON)) == (PTE_SW_OWNED | PTE_SW_ANON))
    }

    fn clear_l3_pte_if_anon(&mut self, va: VirtAddr) -> Option<u64> {
        let raw_va = va.as_u64();
        if !va.is_aligned(PAGE_SIZE) || raw_va >= (1u64 << 39) {
            return None;
        }
        let l1_idx = ((raw_va >> 30) & 0x1FF) as usize;
        let l2_idx = ((raw_va >> 21) & 0x1FF) as usize;
        let l3_idx = ((raw_va >> 12) & 0x1FF) as usize;

        let l1_e = read_pte(self.root, l1_idx);
        if l1_e & (DESC_VALID | DESC_TABLE) != (DESC_VALID | DESC_TABLE) {
            return None;
        }
        let l2_e = read_pte(PhysAddr(l1_e & ADDR_MASK), l2_idx);
        if l2_e & (DESC_VALID | DESC_TABLE) != (DESC_VALID | DESC_TABLE) {
            return None;
        }
        let l3_pa = PhysAddr(l2_e & ADDR_MASK);
        let old = read_pte(l3_pa, l3_idx);
        if old & (DESC_VALID | DESC_TABLE) != (DESC_VALID | DESC_TABLE)
            || (old & (PTE_SW_OWNED | PTE_SW_ANON)) != (PTE_SW_OWNED | PTE_SW_ANON)
        {
            return None;
        }
        write_pte(l3_pa, l3_idx, 0);
        Some(old)
    }

    /// Clear a contiguous range of `PTE_SW_OWNED | PTE_SW_ANON` 4 KiB pages, broadcast SMP TLBI
    /// (`dsb ishst; tlbi ...; dsb ish; isb`), and ONLY THEN free their physical frames back to PMM.
    pub fn unmap_anon_range_and_free(&mut self, va: VirtAddr, pages: u64) {
        let owner_pid = self.owner_pid;
        assert!(owner_pid != 0, "unmap_anon_range_and_free requires user PageTable");
        let mut offset = 0u64;
        while offset < pages {
            let batch = (pages - offset).min(64) as usize;
            let mut freed_pas = [PhysAddr(0); 64];
            let mut count = 0usize;
            for i in 0..batch {
                let page_va = va.add((offset + i as u64) * PAGE_SIZE);
                if let Some(old) = self.clear_l3_pte_if_anon(page_va) {
                    freed_pas[count] = PhysAddr(old & ADDR_MASK);
                    count += 1;
                }
            }
            if count > 0 {
                if count <= 8 {
                    unsafe { asm!("dsb ishst", options(nostack)) };
                    for i in 0..batch {
                        let page_va = va.add((offset + i as u64) * PAGE_SIZE);
                        let va_operand = (page_va.as_u64() >> 12) & 0x0FFF_FFFF_FFFF;
                        unsafe {
                            asm!("tlbi vae1is, {va}", va = in(reg) va_operand, options(nostack))
                        };
                    }
                    unsafe { asm!("dsb ish", "isb", options(nostack)) };
                } else {
                    unsafe {
                        asm!(
                            "dsb ishst",
                            "tlbi vmalle1is",
                            "dsb ish",
                            "isb",
                            options(nostack),
                        );
                    }
                }
                for pa in &freed_pas[..count] {
                    pmm::free_owned_or_pt(*pa, owner_pid);
                }
            }
            offset += batch as u64;
        }
    }

    /// Clear a single 4 KiB L3 PTE and broadcast Inner-Shareable TLB invalidation (`tlbi vae1is`).
    /// Returns the prior L3 descriptor if the page was mapped.
    pub fn unmap_page_raw(&mut self, va: VirtAddr) -> Option<u64> {
        let raw_va = va.as_u64();
        if !va.is_aligned(PAGE_SIZE) || raw_va >= (1u64 << 39) {
            return None;
        }
        let l1_idx = ((raw_va >> 30) & 0x1FF) as usize;
        let l2_idx = ((raw_va >> 21) & 0x1FF) as usize;
        let l3_idx = ((raw_va >> 12) & 0x1FF) as usize;

        let l1_e = read_pte(self.root, l1_idx);
        if l1_e & (DESC_VALID | DESC_TABLE) != (DESC_VALID | DESC_TABLE) {
            return None;
        }
        let l2_e = read_pte(PhysAddr(l1_e & ADDR_MASK), l2_idx);
        if l2_e & (DESC_VALID | DESC_TABLE) != (DESC_VALID | DESC_TABLE) {
            return None;
        }
        let l3_pa = PhysAddr(l2_e & ADDR_MASK);
        let old = read_pte(l3_pa, l3_idx);
        if old & (DESC_VALID | DESC_TABLE) != (DESC_VALID | DESC_TABLE) {
            return None;
        }
        write_pte(l3_pa, l3_idx, 0);
        let va_operand = (raw_va >> 12) & 0x0FFF_FFFF_FFFF;
        unsafe {
            asm!(
                "dsb ishst",
                "tlbi vae1is, {va}",
                "dsb ish",
                "isb",
                va = in(reg) va_operand,
                options(nostack),
            );
        }
        Some(old)
    }

    /// Reclaim every `PTE_SW_OWNED` data frame and every L3/L2/L1 page-table frame belonging
    /// to this EL0 address space. Borrowed mappings (`MMIO`, `SHM`, `DMA`) are skipped.
    ///
    /// # Safety Contract (Enforced by Caller)
    /// No CPU may still hold `self.root` in `TTBR0_EL1` (the caller MUST have executed
    /// `switch_user_ttbr0(None)` or switched to another root first).
    pub fn reclaim_user_address_space(self) {
        let owner_pid = self.owner_pid;
        assert!(owner_pid != 0, "cannot reclaim kernel or non-owned PageTable");

        // Broadcast full Inner-Shareable TLB + walk-cache + I-cache invalidation BEFORE freeing
        // any table or executable data frame back to PMM.
        unsafe {
            asm!(
                "dsb ishst",
                "tlbi vmalle1is",
                "ic ialluis",
                "dsb ish",
                "isb",
                options(nostack),
            );
        }

        for l1_idx in 0..512 {
            let l1_e = read_pte(self.root, l1_idx);
            if l1_e & (DESC_VALID | DESC_TABLE) != (DESC_VALID | DESC_TABLE) {
                continue;
            }
            let l2_pa = PhysAddr(l1_e & ADDR_MASK);
            for l2_idx in 0..512 {
                let l2_e = read_pte(l2_pa, l2_idx);
                if l2_e & (DESC_VALID | DESC_TABLE) != (DESC_VALID | DESC_TABLE) {
                    continue;
                }
                let l3_pa = PhysAddr(l2_e & ADDR_MASK);
                for l3_idx in 0..512 {
                    let l3_e = read_pte(l3_pa, l3_idx);
                    if l3_e & (DESC_VALID | DESC_TABLE) != (DESC_VALID | DESC_TABLE) {
                        continue;
                    }
                    if (l3_e & PTE_SW_OWNED) != 0 {
                        pmm::free_owned_or_pt(PhysAddr(l3_e & ADDR_MASK), owner_pid);
                    }
                }
                pmm::free_owned_or_pt(l3_pa, owner_pid);
            }
            pmm::free_owned_or_pt(l2_pa, owner_pid);
        }
        pmm::free_owned_or_pt(self.root, owner_pid);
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
        write_pte(l2, l2_idx, (pa.as_u64() & ADDR_MASK) | perm.attrs() | DESC_VALID);
        Ok(())
    }

    fn lookup_l3_entry(&self, va: VirtAddr) -> Option<u64> {
        lookup_l3_entry_raw(self.root, va)
    }

    /// Returns true if any 4 KiB page (RAM or Device MMIO) is mapped at `va` in `TTBR0`.
    pub fn is_user_mapped(&self, va: VirtAddr) -> bool {
        self.lookup_l3_entry(va).is_some()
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

/// Physical root of the strict 4 KiB W^X `TTBR1_EL1` table published by CPU 0 before `CPU_ON`.
#[unsafe(no_mangle)]
pub static mut KERNEL_TTBR1_PA: u64 = 0;

/// Replace the temporary 1 GiB boot table in `TTBR1_EL1` with strict 4 KiB W^X mappings,
/// map GICv3 `GICD` (64 KiB) + `GICR` (`num_cpus * 128 KiB`), and map guarded 64 KiB EL1 stacks
/// for all secondary CPUs `1..num_cpus`. All `TTBR1_EL1` mappings are frozen BEFORE `PSCI CPU_ON`.
pub fn install_kernel_wx_tables(num_cpus: usize) -> (usize, [u64; MAX_CPUS]) {
    let mut pt = PageTable::new_kernel().expect("OOM building kernel page table");

    pt.map_page(
        VirtAddr(KERNEL_VMA_BASE + UART0_PHYS),
        PhysAddr(UART0_PHYS),
        PagePerm::KernelDevice,
    )
    .expect("map UART");

    // QEMU `virt` / ARM SBSA PrimeCell PL031 RTC (0x0901_0000, 4 KiB) for real UTC wall-clock.
    pt.map_page(
        VirtAddr(KERNEL_VMA_BASE + PL031_PHYS),
        PhysAddr(PL031_PHYS),
        PagePerm::KernelDevice,
    )
    .expect("map PL031 RTC");

    // QEMU `virt` GICv3 Distributor (0x0800_0000, full 64 KiB).
    let gicd_pages = GICD_SIZE / PAGE_SIZE;
    for i in 0..gicd_pages {
        pt.map_page(
            VirtAddr(KERNEL_VMA_BASE + GICD_PHYS + i * PAGE_SIZE),
            PhysAddr(GICD_PHYS + i * PAGE_SIZE),
            PagePerm::KernelDevice,
        )
        .expect("map GICD");
    }

    // QEMU `virt` / Ampere Altra GICv3/v4 Redistributors (0x080A_0000).
    // Map `2 * GICR_STRIDE` (256 KiB) per CPU (clamped to the GICR aperture below UART 0x0900_0000)
    // so both GICv3 (128 KiB/CPU) and GICv4 (`GICR_TYPER.VLPIS == 1`, 256 KiB/CPU) fit safely.
    let cpus = num_cpus.clamp(1, MAX_CPUS);
    let gicr_bytes = ((cpus as u64) * 2 * GICR_STRIDE).min(0x00F6_0000);
    let gicr_pages = gicr_bytes / PAGE_SIZE;
    for i in 0..gicr_pages {
        pt.map_page(
            VirtAddr(KERNEL_VMA_BASE + GICR_PHYS + i * PAGE_SIZE),
            PhysAddr(GICR_PHYS + i * PAGE_SIZE),
            PagePerm::KernelDevice,
        )
        .expect("map GICR");
    }

    // Guarded 64 KiB EL1 stacks for secondary CPUs (`1..cpus`), each preceded by a 64 KiB unmapped guard.
    let mut stack_tops = [0u64; MAX_CPUS];
    for (i, top_slot) in stack_tops.iter_mut().enumerate().take(cpus).skip(1) {
        let slot_base = CPU_STACK_VA_BASE + (i as u64) * CPU_STACK_SLOT_STRIDE;
        let stack_base = slot_base + CPU_STACK_BYTES;
        for p in 0..CPU_STACK_PAGES {
            let pa = pmm::alloc_kernel_zeroed().expect("OOM allocating secondary CPU stack");
            pt.map_page(
                VirtAddr(stack_base + p * PAGE_SIZE),
                pa,
                PagePerm::KernelRw,
            )
            .expect("map secondary CPU stack");
        }
        *top_slot = stack_base + CPU_STACK_BYTES;
    }

    // QEMU `virt` / KVM PCIe ECAM Buses 0..15 (16 MiB = 8 x 2 MiB Device-nGnRnE) for EL1 PCI discovery.
    for i in 0..(PCIE_ECAM_BUSES / 2) {
        let pa = PCIE_ECAM_BASE.add((i as u64) * BLOCK_2M);
        pt.map_2m_block(
            VirtAddr(KERNEL_VMA_BASE + pa.as_u64()),
            pa,
            PagePerm::KernelDevice,
        )
        .expect("map PCIe ECAM");
    }

    // QEMU `virt` / KVM 32-bit PCI MMIO BAR window (16 MiB = 8 x 2 MiB Device-nGnRnE) for EL1 VirtIO reset/RNG/MAC.
    for i in 0..PCI_MMIO_EL1_BLOCKS_2M {
        let pa = PCI_MMIO_EL1_BASE.add((i as u64) * BLOCK_2M);
        pt.map_2m_block(
            VirtAddr(KERNEL_VMA_BASE + pa.as_u64()),
            pa,
            PagePerm::KernelDevice,
        )
        .expect("map PCI MMIO window");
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

    let free_phys_start = align_up(virt_to_phys(kernel_end).as_u64(), PAGE_SIZE);
    let ram_phys_end = RAM_BASE + pmm::ram_size_bytes();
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
    if pa < ram_phys_end {
        map_range_4k(
            &mut pt,
            VirtAddr(KERNEL_VMA_BASE + pa),
            VirtAddr(KERNEL_VMA_BASE + ram_phys_end),
            PagePerm::KernelRw,
        );
    }

    let root_pa = pt.root_paddr().as_u64();
    unsafe {
        core::ptr::write_volatile(&raw mut KERNEL_TTBR1_PA, root_pa);
        asm!(
            "dsb ishst",
            "msr ttbr1_el1, {root}",
            "isb",
            "tlbi vmalle1",
            "dsb ish",
            "isb",
            root = in(reg) root_pa,
            options(nostack),
        );
    }
    (gicr_bytes as usize, stack_tops)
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
                // ARMv8 ASID-0 Break-Before-Make: disable TTBR0 walks (EPD0=1) and flush local
                // ASID-0 TLB entries BEFORE loading the new TTBR0_EL1 root, then re-enable EPD0=0.
                let tcr_off = tcr | (1 << 7);
                let tcr_on = tcr & !(1 << 7);
                asm!(
                    "dsb ishst",
                    "msr tcr_el1, {tcr_off}",
                    "isb",
                    "tlbi vmalle1",
                    "dsb ish",
                    "msr ttbr0_el1, {root}",
                    "isb",
                    "msr tcr_el1, {tcr_on}",
                    "isb",
                    tcr_off = in(reg) tcr_off,
                    root = in(reg) pa.as_u64(),
                    tcr_on = in(reg) tcr_on,
                    options(nostack),
                );
            }
        }
    }
}

/// Clean D-cache to PoU and broadcast I-cache invalidation across all Inner-Shareable CPUs.
/// Uses `ic ivau` on PIPT L1 I-caches (`CTR_EL0.L1Ip == 0b11`) and `ic ialluis` on VIPT/VPIPT
/// so writes through a kernel `TTBR1` alias never leave stale user `TTBR0` I-cache lines.
pub fn sync_icache_for_range(vaddr: *const u8, len: usize) {
    let ctr: u64;
    unsafe { asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack)) };
    let dmin_words = (ctr >> 16) & 0xF;
    let imin_words = ctr & 0xF;
    let l1ip = (ctr >> 14) & 0b11;
    let dline = 4u64 << dmin_words;
    let iline = 4u64 << imin_words;

    let dstart = (vaddr as u64) & !(dline - 1);
    let dend = align_up((vaddr as u64) + (len as u64), dline);
    let mut addr = dstart;
    unsafe {
        while addr < dend {
            asm!("dc cvau, {}", in(reg) addr, options(nostack));
            addr += dline;
        }
        asm!("dsb ish", options(nostack));

        if l1ip == 0b11 {
            let istart = (vaddr as u64) & !(iline - 1);
            let iend = align_up((vaddr as u64) + (len as u64), iline);
            let mut iaddr = istart;
            while iaddr < iend {
                asm!("ic ivau, {}", in(reg) iaddr, options(nostack));
                iaddr += iline;
            }
        } else {
            asm!("ic ialluis", options(nostack));
        }
        asm!("dsb ish", "isb", options(nostack));
    }
}
