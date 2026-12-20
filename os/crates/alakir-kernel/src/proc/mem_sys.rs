//! EL1 memory-mapping & user-buffer syscalls (`SYS_WRITE`, `SYS_GETRANDOM`,
//! `SYS_MAP_MMIO`, `SYS_MAP_SHARED`, `SYS_ALLOC_DMA`, `SYS_MAP_ANON`, `SYS_UNMAP_ANON`).

use core::arch::asm;

use alakir_syscall::{
    ANON_PROT_RO, ANON_PROT_RW, CapSlot, MAX_GETRANDOM_LEN, MAX_MAP_ANON_PAGES, PhysAddr, SysError,
    USER_ANON_HEAP_BASE, USER_ANON_HEAP_END, USER_ANON_LARGE_BASE, USER_STACK_END,
    USER_STACK_GUARD_VA, USER_VA_MIN, VirtAddr,
};

use crate::cap::KernelCap;
use crate::mmu::{self, PagePerm, PageTable, PageTableView};
use crate::pmm::{self, PAGE_SIZE, phys_to_virt};
use crate::rng;
use crate::uart::Uart;

use super::{
    MAX_ALLOC_PAGES, MAX_DYNAMIC_MAPPED_PAGES, MAX_SHARED_PAGES, MAX_WRITE_LEN, Scheduler,
};

/// Dynamic upper bound of the `va_hint == 0` auto-allocation wrap window:
/// - `< 256 MiB` RAM (`pt_quota = 128`): `128 MiB` (64 L3 tables max, never exhausts PT quota!).
/// - `>= 256 MiB` RAM (`pt_quota = 384`): `256 MiB` (128 L3 tables max, >= 2x 128 MiB anon quota).
fn anon_auto_window_end() -> u64 {
    if pmm::ram_size_bytes() >= 256 * 1024 * 1024 {
        USER_ANON_LARGE_BASE + 256 * 1024 * 1024
    } else {
        USER_ANON_LARGE_BASE + 128 * 1024 * 1024
    }
}

pub(super) fn validate_free_user_va_range(
    pt: &PageTable,
    mapped_pages: u64,
    va: VirtAddr,
    pages: u64,
    max_pages: u64,
) -> Result<(), SysError> {
    if pages == 0 || pages > max_pages || !va.is_aligned(PAGE_SIZE) {
        return Err(SysError::InvalidArg);
    }
    if mapped_pages.saturating_add(pages) > MAX_DYNAMIC_MAPPED_PAGES {
        return Err(SysError::NoMem);
    }
    let start = va.as_u64();
    if start < USER_VA_MIN {
        return Err(SysError::InvalidArg);
    }
    let end = start
        .checked_add(pages * PAGE_SIZE)
        .ok_or(SysError::InvalidArg)?;
    // Enforce disjoint VA layout: MMIO/SHM/DMA must live strictly below the anonymous heap window
    // (`< 0x1000_0000`, preventing 512 GiB L1/L2 page-table spray) and outside stack + guard page.
    if end > USER_ANON_HEAP_BASE {
        return Err(SysError::InvalidArg);
    }
    if start < USER_STACK_END && end > USER_STACK_GUARD_VA {
        return Err(SysError::InvalidArg);
    }
    for i in 0..pages {
        if pt.is_user_mapped(va.add(i * PAGE_SIZE)) {
            return Err(SysError::InvalidArg);
        }
    }
    Ok(())
}

/// Map `pages` contiguous physical frames at `target_va` with transactional partial-map rollback.
fn map_contiguous_user_range(
    s: &mut Scheduler,
    cur: usize,
    target_va: VirtAddr,
    paddr: PhysAddr,
    pages: u64,
    perm: PagePerm,
) -> Result<(), SysError> {
    let pt = s.procs[cur].page_table.as_mut().unwrap();
    let mut done = 0u64;
    let mut map_err = None;
    for i in 0..pages {
        if let Err(e) = pt.map_page(
            target_va.add(i * PAGE_SIZE),
            paddr.add(i * PAGE_SIZE),
            perm,
        ) {
            map_err = Some(e);
            break;
        }
        done += 1;
    }
    if let Some(e) = map_err {
        for j in 0..done {
            let _ = pt.unmap_page_raw(target_va.add(j * PAGE_SIZE));
        }
        return Err(e);
    }
    let root = pt.root_paddr();
    s.procs[cur].dynamic_mapped_pages += done;
    mmu::switch_user_ttbr0(Some(root));
    Ok(())
}

/// Walk a user buffer across 4 KiB page boundaries using `translate`, invoking `visit(pa, offset, chunk)`.
fn for_each_user_chunk(
    user_ptr: VirtAddr,
    len: usize,
    translate: impl Fn(VirtAddr) -> Option<PhysAddr>,
    mut visit: impl FnMut(PhysAddr, usize, usize),
) -> Result<(), SysError> {
    let mut offset = 0usize;
    let mut va = user_ptr;
    while offset < len {
        let pa = translate(va).ok_or(SysError::Fault)?;
        let page_rem = (PAGE_SIZE - (va.as_u64() & (PAGE_SIZE - 1))) as usize;
        let chunk = (len - offset).min(page_rem);
        visit(pa, offset, chunk);
        va = va.add(chunk as u64);
        offset += chunk;
    }
    Ok(())
}

pub(super) fn handle_sys_write(
    pt: PageTableView,
    user_ptr: VirtAddr,
    len: u64,
) -> Result<u64, SysError> {
    let len = len as usize;
    if len == 0 {
        return Ok(0);
    }
    if len > MAX_WRITE_LEN {
        return Err(SysError::InvalidArg);
    }
    user_ptr.checked_add(len as u64).ok_or(SysError::Fault)?;

    // Pass 1: Validate every spanned page is EL0-accessible Normal RAM (rejects MMIO & kernel VAs).
    for_each_user_chunk(user_ptr, len, |va| pt.translate_user_ram(va), |_, _, _| {})?;

    // Pass 2: Emit all validated page chunks atomically under one `UART_LOCK` acquisition,
    // using volatile byte reads so concurrent SharedMem/DMA mutations never trigger `&[u8]` UB.
    Uart::with_user_writer(|writer| {
        for_each_user_chunk(
            user_ptr,
            len,
            |va| pt.translate_user_ram(va),
            |pa, _, chunk| unsafe {
                writer.write_user_raw(phys_to_virt(pa), chunk);
            },
        )?;
        Ok(len as u64)
    })
}

pub(super) fn handle_sys_getrandom(
    pt: PageTableView,
    user_ptr: VirtAddr,
    len: u64,
) -> Result<u64, SysError> {
    let len = len as usize;
    if len == 0 || len > MAX_GETRANDOM_LEN {
        return Err(SysError::InvalidArg);
    }
    user_ptr.checked_add(len as u64).ok_or(SysError::Fault)?;

    // Pass 1: Verify every spanned page is WRITABLE EL0 Normal RAM (rejects MMIO, .text, kernel VAs).
    for_each_user_chunk(
        user_ptr,
        len,
        |va| pt.translate_user_ram_writable(va),
        |_, _, _| {},
    )?;

    let mut tmp = [0u8; MAX_GETRANDOM_LEN];
    let fill_res = rng::fill_bytes(&mut tmp[..len]);
    let copy_res = match fill_res {
        Ok(()) => for_each_user_chunk(
            user_ptr,
            len,
            |va| pt.translate_user_ram_writable(va),
            |pa, copied, chunk| unsafe {
                let dst = phys_to_virt(pa);
                for i in 0..chunk {
                    core::ptr::write_volatile(dst.add(i), tmp[copied + i]);
                }
            },
        ),
        Err(e) => Err(e),
    };
    unsafe {
        core::ptr::write_volatile(&raw mut tmp, [0u8; MAX_GETRANDOM_LEN]);
    }
    copy_res?;
    Ok(len as u64)
}

pub(super) fn handle_sys_map_mmio(
    s: &mut Scheduler,
    cur: usize,
    cap_slot: CapSlot,
    target_va: VirtAddr,
) -> Result<(u64, u64, u64, u64, u64), SysError> {
    let Some(KernelCap::Mmio {
        paddr,
        pages,
        device_id,
        layout,
        ..
    }) = s.procs[cur].caps.get(cap_slot)
    else {
        return Err(SysError::Perm);
    };
    let mapped = s.procs[cur].dynamic_mapped_pages;
    let pt = s.procs[cur].page_table.as_ref().unwrap();
    validate_free_user_va_range(pt, mapped, target_va, pages as u64, MAX_ALLOC_PAGES)?;
    map_contiguous_user_range(s, cur, target_va, paddr, pages as u64, PagePerm::UserDevice)?;
    Ok((
        target_va.as_u64(),
        layout.pack_offsets(),
        layout.notify_mult as u64,
        (pages as u64) * PAGE_SIZE,
        device_id as u64,
    ))
}

pub(super) fn handle_sys_map_shared(
    s: &mut Scheduler,
    cur: usize,
    cap_slot: CapSlot,
    target_va: VirtAddr,
) -> Result<(u64, u64), SysError> {
    let Some(KernelCap::SharedMem { paddr, pages, rw }) = s.procs[cur].caps.get(cap_slot) else {
        return Err(SysError::Perm);
    };
    let mapped = s.procs[cur].dynamic_mapped_pages;
    let pt = s.procs[cur].page_table.as_ref().unwrap();
    validate_free_user_va_range(pt, mapped, target_va, pages as u64, MAX_SHARED_PAGES)?;
    let perm = if rw { PagePerm::UserRw } else { PagePerm::UserRo };
    map_contiguous_user_range(s, cur, target_va, paddr, pages as u64, perm)?;
    Ok((target_va.as_u64(), (pages as u64) * PAGE_SIZE))
}

pub(super) fn handle_sys_alloc_dma(
    s: &mut Scheduler,
    cur: usize,
    pages: u64,
    target_va: VirtAddr,
) -> Result<u64, SysError> {
    if !s.procs[cur].caps.has_mmio() {
        return Err(SysError::Perm);
    }
    let mapped = s.procs[cur].dynamic_mapped_pages;
    let pt = s.procs[cur].page_table.as_ref().unwrap();
    validate_free_user_va_range(pt, mapped, target_va, pages, MAX_ALLOC_PAGES)?;
    // Pre-check worst-case L2+L3 page-table budget before allocating non-recyclable DMA frames.
    let worst_pt_frames = pages.div_ceil(512).saturating_add(2);
    if pt.remaining_pt_quota() < worst_pt_frames || pmm::free_4k_frames() < worst_pt_frames as usize
    {
        return Err(SysError::NoMem);
    }
    let paddr = pmm::alloc_contiguous_dma_zeroed(pages as usize).ok_or(SysError::NoMem)?;
    map_contiguous_user_range(s, cur, target_va, paddr, pages, PagePerm::UserRw)?;
    Ok(paddr.as_u64())
}

fn scan_unmapped_anon_run(pt: &PageTable, from_idx: u64, to_idx: u64, pages: u64) -> Option<VirtAddr> {
    let mut i = from_idx;
    while i.saturating_add(pages) <= to_idx {
        let mut run = 0u64;
        while run < pages {
            let va = VirtAddr(USER_ANON_LARGE_BASE + (i + run) * PAGE_SIZE);
            if pt.is_user_mapped(va) {
                i = i + run + 1;
                break;
            }
            run += 1;
        }
        if run == pages {
            return Some(VirtAddr(USER_ANON_LARGE_BASE + i * PAGE_SIZE));
        }
    }
    None
}

fn advance_anon_cursor(cursor: u64, mapped_start: u64, mapped_end: u64) -> u64 {
    let guard_end = mapped_end.saturating_add(PAGE_SIZE);
    let win_end = anon_auto_window_end();
    if cursor >= mapped_start && cursor < guard_end {
        if guard_end >= win_end {
            USER_ANON_LARGE_BASE
        } else {
            guard_end
        }
    } else {
        cursor
    }
}

pub(super) fn handle_sys_map_anon(
    s: &mut Scheduler,
    cur: usize,
    va_hint: VirtAddr,
    pages: u64,
    prot: u64,
) -> Result<u64, SysError> {
    if pages == 0 || pages > MAX_MAP_ANON_PAGES {
        return Err(SysError::InvalidArg);
    }
    let perm = match prot {
        ANON_PROT_RO => PagePerm::UserRo,
        ANON_PROT_RW => PagePerm::UserRw,
        _ => return Err(SysError::InvalidArg),
    };
    let mapped = s.procs[cur].anon_mapped_pages;
    let quota = s.procs[cur].anon_quota_pages;
    if mapped.checked_add(pages).is_none_or(|t| t > quota) {
        return Err(SysError::NoMem);
    }

    let win_end = anon_auto_window_end();
    let target_va = {
        let pt = s.procs[cur].page_table.as_ref().unwrap();
        if va_hint.as_u64() == 0 {
            let window_pages = (win_end - USER_ANON_LARGE_BASE) / PAGE_SIZE;
            if pages > window_pages {
                return Err(SysError::NoMem);
            }
            let cur_va = s.procs[cur]
                .anon_next_va
                .clamp(USER_ANON_LARGE_BASE, win_end);
            let start_idx = ((cur_va - USER_ANON_LARGE_BASE) / PAGE_SIZE) % window_pages;
            let wrap_end = start_idx
                .saturating_add(pages.saturating_sub(1))
                .min(window_pages);
            scan_unmapped_anon_run(pt, start_idx, window_pages, pages)
                .or_else(|| scan_unmapped_anon_run(pt, 0, wrap_end, pages))
                .ok_or(SysError::NoMem)?
        } else {
            let start = va_hint.as_u64();
            if !va_hint.is_aligned(PAGE_SIZE) || start < USER_ANON_HEAP_BASE {
                return Err(SysError::InvalidArg);
            }
            let end = start
                .checked_add(pages * PAGE_SIZE)
                .ok_or(SysError::InvalidArg)?;
            if end > USER_ANON_HEAP_END {
                return Err(SysError::InvalidArg);
            }
            for i in 0..pages {
                if pt.is_user_mapped(va_hint.add(i * PAGE_SIZE)) {
                    return Err(SysError::InvalidArg);
                }
            }
            va_hint
        }
    };

    let owner_pid = cur as u16;
    let pt = s.procs[cur].page_table.as_mut().unwrap();
    let mut done = 0u64;
    let mut map_err: Option<SysError> = None;
    for i in 0..pages {
        let Some(pa) = pmm::alloc_owned_zeroed(owner_pid) else {
            map_err = Some(SysError::NoMem);
            break;
        };
        if let Err(e) = pt.map_anon_page(target_va.add(i * PAGE_SIZE), pa, perm) {
            pmm::free_owned_or_pt(pa, owner_pid);
            map_err = Some(e);
            break;
        }
        done += 1;
    }
    if let Some(e) = map_err {
        if done > 0 {
            pt.unmap_anon_range_and_free(target_va, done);
        }
        return Err(e);
    }

    // Ensure all newly installed L1/L2/L3 PTEs are visible to the hardware page-table walker.
    unsafe { asm!("dsb ishst", "isb", options(nostack)) };
    s.procs[cur].anon_mapped_pages = mapped + pages;
    let mapped_start = target_va.as_u64();
    let mapped_end = mapped_start + pages * PAGE_SIZE;
    if va_hint.as_u64() == 0 {
        let next = mapped_end.saturating_add(PAGE_SIZE);
        s.procs[cur].anon_next_va = if next >= win_end {
            USER_ANON_LARGE_BASE
        } else {
            next
        };
    } else if (USER_ANON_LARGE_BASE..win_end).contains(&mapped_start) {
        s.procs[cur].anon_next_va =
            advance_anon_cursor(s.procs[cur].anon_next_va, mapped_start, mapped_end);
    }
    Ok(mapped_start)
}

pub(super) fn handle_sys_unmap_anon(
    s: &mut Scheduler,
    cur: usize,
    va: VirtAddr,
    pages: u64,
) -> Result<u64, SysError> {
    if pages == 0 || pages > MAX_MAP_ANON_PAGES || !va.is_aligned(PAGE_SIZE) {
        return Err(SysError::InvalidArg);
    }
    let start = va.as_u64();
    if start < USER_ANON_HEAP_BASE {
        return Err(SysError::InvalidArg);
    }
    let end = start
        .checked_add(pages * PAGE_SIZE)
        .ok_or(SysError::InvalidArg)?;
    if end > USER_ANON_HEAP_END {
        return Err(SysError::InvalidArg);
    }

    let pt = s.procs[cur].page_table.as_mut().unwrap();
    // Pass 1: strict all-or-nothing check that every page is an owned anonymous page.
    for i in 0..pages {
        if !pt.is_anon_mapped(va.add(i * PAGE_SIZE)) {
            return Err(SysError::InvalidArg);
        }
    }
    // Pass 2: clear PTEs -> SMP TLBI -> free physical frames back to PMM.
    pt.unmap_anon_range_and_free(va, pages);
    s.procs[cur].anon_mapped_pages = s.procs[cur]
        .anon_mapped_pages
        .checked_sub(pages)
        .expect("anon_mapped_pages underflow");
    Ok(0)
}
