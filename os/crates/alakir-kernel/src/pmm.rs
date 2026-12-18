use core::sync::atomic::{AtomicU64, Ordering};
use alakir_syscall::KERNEL_VMA_BASE;

pub const PAGE_SIZE: u64 = 4096;
pub const RAM_BASE: u64 = 0x4000_0000;
pub const RAM_SIZE: u64 = 128 * 1024 * 1024; // 128 MiB default QEMU virt RAM

static NEXT_FRAME: AtomicU64 = AtomicU64::new(0);
static END_FRAME: AtomicU64 = AtomicU64::new(0);

#[inline]
pub const fn align_up(addr: u64, align: u64) -> u64 {
    (addr + align - 1) & !(align - 1)
}

#[inline]
pub const fn align_down(addr: u64, align: u64) -> u64 {
    addr & !(align - 1)
}

#[inline]
pub const fn phys_to_virt(paddr: u64) -> *mut u8 {
    (KERNEL_VMA_BASE + paddr) as *mut u8
}

#[inline]
pub const fn virt_to_phys(vaddr: u64) -> u64 {
    vaddr - KERNEL_VMA_BASE
}

/// Initialize the 4 KiB bump frame allocator after the kernel image.
pub fn init(free_start_paddr: u64) {
    let start = align_up(free_start_paddr, PAGE_SIZE);
    let end = RAM_BASE + RAM_SIZE;
    assert!(start < end, "no free RAM for frame allocator");
    NEXT_FRAME.store(start, Ordering::SeqCst);
    END_FRAME.store(end, Ordering::SeqCst);
}

/// Allocate one zeroed 4 KiB physical page frame and return its physical address.
pub fn alloc_zeroed() -> Option<u64> {
    alloc_contiguous_zeroed(1)
}

/// Allocate `pages` contiguous zeroed 4 KiB physical frames and return the base physical address.
pub fn alloc_contiguous_zeroed(pages: usize) -> Option<u64> {
    if pages == 0 {
        return None;
    }
    let bytes = (pages as u64).checked_mul(PAGE_SIZE)?;
    let paddr = NEXT_FRAME.fetch_add(bytes, Ordering::SeqCst);
    if paddr.checked_add(bytes)? > END_FRAME.load(Ordering::SeqCst) {
        return None;
    }
    unsafe {
        core::ptr::write_bytes(phys_to_virt(paddr), 0, bytes as usize);
    }
    Some(paddr)
}
