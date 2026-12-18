//! EL1 memory-mapping & user-buffer syscalls (`SYS_WRITE`, `SYS_GETRANDOM`,
//! `SYS_MAP_MMIO`, `SYS_MAP_SHARED`, `SYS_ALLOC_DMA`).

use alakir_syscall::{
    CapSlot, MAX_GETRANDOM_LEN, PhysAddr, SysError, USER_ANON_HEAP_BASE, USER_ANON_HEAP_END,
    USER_STACK_END, USER_STACK_GUARD_VA, USER_VA_MAX, USER_VA_MIN, VirtAddr,
};

use crate::cap::KernelCap;
use crate::mmu::{self, PagePerm, PageTable};
use crate::pmm::{self, PAGE_SIZE, phys_to_virt};
use crate::rng;
use crate::uart::Uart;

use super::{MAX_ALLOC_PAGES, MAX_DYNAMIC_MAPPED_PAGES, MAX_SHARED_PAGES, MAX_WRITE_LEN, Scheduler};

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
    if end > USER_VA_MAX {
        return Err(SysError::InvalidArg);
    }
    // Enforce disjoint VA layout: reject stack + guard page and reserved anonymous heap window.
    if start < USER_STACK_END && end > USER_STACK_GUARD_VA {
        return Err(SysError::InvalidArg);
    }
    if start < USER_ANON_HEAP_END && end > USER_ANON_HEAP_BASE {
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
    pt: &PageTable,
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

    // Pass 2: Emit all validated page chunks atomically under one `UART_LOCK` acquisition.
    Uart::with_user_writer(|writer| {
        for_each_user_chunk(
            user_ptr,
            len,
            |va| pt.translate_user_ram(va),
            |pa, _, chunk| {
                let slice = unsafe { core::slice::from_raw_parts(phys_to_virt(pa), chunk) };
                writer.write_user_bytes(slice);
            },
        )?;
        Ok(len as u64)
    })
}

pub(super) fn handle_sys_getrandom(
    pt: &PageTable,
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
                core::ptr::copy_nonoverlapping(tmp.as_ptr().add(copied), phys_to_virt(pa), chunk);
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
) -> Result<(u64, u64, u64, u64), SysError> {
    let Some(KernelCap::Mmio {
        paddr,
        pages,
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
    let paddr = pmm::alloc_contiguous_dma_zeroed(pages as usize).ok_or(SysError::NoMem)?;
    map_contiguous_user_range(s, cur, target_va, paddr, pages, PagePerm::UserRw)?;
    Ok(paddr.as_u64())
}
