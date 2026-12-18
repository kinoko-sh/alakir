use core::sync::atomic::{AtomicU64, Ordering};

use alakir_syscall::{KERNEL_VMA_BASE, PhysAddr, VirtAddr};

pub const PAGE_SIZE: u64 = 4096;
pub const RAM_BASE: u64 = 0x4000_0000;
pub const RAM_SIZE: u64 = 128 * 1024 * 1024; // 128 MiB default QEMU virt RAM

static NEXT_FRAME: AtomicU64 = AtomicU64::new(0);
static END_FRAME: AtomicU64 = AtomicU64::new(0);

#[inline]
pub const fn checked_align_up(addr: u64, align: u64) -> Option<u64> {
    match addr.checked_add(align - 1) {
        Some(v) => Some(v & !(align - 1)),
        None => None,
    }
}

#[inline]
pub const fn align_up(addr: u64, align: u64) -> u64 {
    checked_align_up(addr, align).expect("align_up overflow")
}

#[inline]
pub const fn align_down(addr: u64, align: u64) -> u64 {
    addr & !(align - 1)
}

#[inline]
pub const fn phys_to_virt(pa: PhysAddr) -> *mut u8 {
    (KERNEL_VMA_BASE + pa.as_u64()) as *mut u8
}

#[inline]
pub const fn virt_to_phys(va: VirtAddr) -> PhysAddr {
    PhysAddr(va.as_u64() - KERNEL_VMA_BASE)
}

/// Initialize the 4 KiB physical frame allocator after the kernel image.
pub fn init(free_start: PhysAddr) {
    let start = align_up(free_start.as_u64(), PAGE_SIZE);
    let end = RAM_BASE + RAM_SIZE;
    assert!(start < end, "no free RAM for frame allocator");
    NEXT_FRAME.store(start, Ordering::SeqCst);
    END_FRAME.store(end, Ordering::SeqCst);
}

/// Allocate one zeroed 4 KiB physical page frame.
pub fn alloc_zeroed() -> Option<PhysAddr> {
    alloc_contiguous_zeroed(1)
}

/// Allocate `pages` contiguous zeroed 4 KiB physical frames without poisoning state on OOM.
pub fn alloc_contiguous_zeroed(pages: usize) -> Option<PhysAddr> {
    if pages == 0 {
        return None;
    }
    let bytes = (pages as u64).checked_mul(PAGE_SIZE)?;
    let end = END_FRAME.load(Ordering::SeqCst);

    let mut cur = NEXT_FRAME.load(Ordering::SeqCst);
    loop {
        let next = cur.checked_add(bytes)?;
        if next > end {
            return None;
        }
        match NEXT_FRAME.compare_exchange_weak(cur, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => break,
            Err(observed) => cur = observed,
        }
    }

    let pa = PhysAddr(cur);
    unsafe {
        core::ptr::write_bytes(phys_to_virt(pa), 0, bytes as usize);
    }
    Some(pa)
}
