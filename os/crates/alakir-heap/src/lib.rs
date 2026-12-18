#![no_std]

//! Growing single-VA EL0 `#[global_allocator]` backed by EL1 `SYS_MAP_ANON` / `SYS_UNMAP_ANON`.
//!
//! Two-tier design eliminating both static `.bss` megabyte arenas and large-object fragmentation:
//! 1. **Small-object contiguous arena (`< 64 KiB`, or rare `align > 4 KiB`)**:
//!    - Grows contiguously (`brk`-style) from `USER_ANON_HEAP_BASE` (`0x1000_0000`) in `>= 64 KiB`
//!      page-aligned increments via explicit `va_hint` calls to `PageSource::map_pages`.
//!    - Offset-based first-fit coalescing free-list (`usize`, `NONE = usize::MAX`), strict-provenance
//!      header lookup from `arena_base_ptr`, in-place `realloc`, and automatic tail shrinking when
//!      `>= 128 KiB` of trailing free pages accumulate above the `64 KiB` floor.
//! 2. **Large direct mappings (`>= 64 KiB` and `align <= 4 KiB`)**:
//!    - Mapped directly from EL1 (`va_hint == 0`, upper anon window `0x3000_0000..`) with zero
//!      header overhead, unmapped immediately on `dealloc`, and extended/shrunk in-place on `realloc`.
//!
//! Zero external dependencies; 100% unit-testable on any host architecture via a custom `PageSource`.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

pub const PAGE_SIZE: usize = 4096;
pub const LARGE_THRESHOLD: usize = 64 * 1024;
const HEADER_ALIGN: usize = 16;
const NONE: usize = usize::MAX;
const ARENA_GROW_MIN_BYTES: usize = 64 * 1024;
const ARENA_KEEP_MIN_BYTES: usize = 64 * 1024;
const ARENA_SHRINK_MIN_BYTES: usize = 128 * 1024;
const ARENA_MAX_BYTES: usize = 256 * 1024 * 1024;

/// Backing anonymous page source (implemented by `SyscallPageSource` on AlakirOS EL0 and by
/// deterministic quota-enforcing mocks in host `cargo test` suites).
pub trait PageSource: Sync {
    /// Preferred base address for the contiguous small-object arena (must be `PAGE_SIZE`-aligned
    /// and non-zero).
    fn arena_base_hint(&self) -> usize;

    /// Map `pages` zeroed 4 KiB pages.
    /// - `va_hint == 0`: choose any unmapped VA disjoint from the contiguous small-object arena.
    /// - `va_hint != 0`: map strictly at `va_hint`, or return null if unavailable/over-quota.
    ///
    /// # Safety
    /// - Caller guarantees `pages > 0` and any non-zero `va_hint` is `PAGE_SIZE`-aligned.
    /// - Implementations MUST guarantee that contiguous `map_pages(va_hint, ...)` calls extending
    ///   an existing mapping remain provenance-compatible with pointers derived from the base
    ///   pointer (trivially satisfied on bare-metal virtual memory and monolithic mock backing buffers).
    unsafe fn map_pages(&self, va_hint: usize, pages: usize) -> *mut u8;

    /// Unmap `pages` 4 KiB pages previously returned by `map_pages` starting at `ptr`.
    ///
    /// # Safety
    /// Caller guarantees `ptr..ptr + pages * PAGE_SIZE` is currently mapped and no longer referenced.
    unsafe fn unmap_pages(&self, ptr: *mut u8, pages: usize);
}

#[repr(C, align(16))]
struct FreeNode {
    size: usize, // Total block size in bytes, including this FreeNode header
    next: usize, // Arena byte offset of next FreeNode, or `NONE`
}

#[repr(C, align(16))]
struct AllocHeader {
    block_offset: usize, // Byte offset from arena base to the allocated block start
    block_size: usize,   // Total bytes owned by this allocation
}

struct HeapState {
    arena_base: *mut u8,
    arena_committed: usize,
    head: usize, // Arena byte offset of first FreeNode, or `NONE` (0 when `arena_committed == 0`)
}

/// Growing single-VA EL0 allocator parameterized over a [`PageSource`].
pub struct DynamicEl0Heap<P: PageSource> {
    in_use: AtomicBool,
    state: UnsafeCell<HeapState>,
    source: P,
}

// Safety: all mutable access to `state` and arena metadata is serialized by `in_use`.
unsafe impl<P: PageSource> Sync for DynamicEl0Heap<P> {}

struct ReentrancyGuard<'a>(&'a AtomicBool);

impl Drop for ReentrancyGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

#[inline]
const fn align_up(v: usize, align: usize) -> Option<usize> {
    match v.checked_add(align - 1) {
        Some(x) => Some(x & !(align - 1)),
        None => None,
    }
}

#[inline]
const fn pages_for_bytes(bytes: usize) -> Option<usize> {
    match align_up(bytes, PAGE_SIZE) {
        Some(aligned) => Some(aligned / PAGE_SIZE),
        None => None,
    }
}

#[inline]
const fn is_large_layout(size: usize, align: usize) -> bool {
    size >= LARGE_THRESHOLD && align <= PAGE_SIZE
}

impl<P: PageSource> DynamicEl0Heap<P> {
    /// Construct a new empty heap. All state fields are zero so `static` instances live in `.bss`
    /// with zero ELF file size overhead.
    pub const fn new(source: P) -> Self {
        Self {
            in_use: AtomicBool::new(false),
            state: UnsafeCell::new(HeapState {
                arena_base: ptr::null_mut(),
                arena_committed: 0,
                head: 0,
            }),
            source,
        }
    }

    #[inline]
    fn is_in_arena(state: &HeapState, ptr: *mut u8) -> bool {
        if state.arena_committed == 0 {
            return false;
        }
        let base = state.arena_base.addr();
        let addr = ptr.addr();
        addr >= base && addr < base + state.arena_committed
    }

    #[inline]
    unsafe fn node_at(state: &HeapState, offset: usize) -> *mut FreeNode {
        unsafe { state.arena_base.add(offset).cast::<FreeNode>() }
    }

    unsafe fn insert_free(&self, state: &mut HeapState, start_off: usize, size: usize) {
        if size < core::mem::size_of::<FreeNode>() {
            return;
        }
        let node = unsafe { Self::node_at(state, start_off) };
        unsafe {
            (*node).size = size;
            (*node).next = NONE;
        }

        let mut prev = NONE;
        let mut cur = state.head;
        while cur != NONE && cur < start_off {
            prev = cur;
            cur = unsafe { (*Self::node_at(state, cur)).next };
        }

        unsafe { (*node).next = cur };
        if prev == NONE {
            state.head = start_off;
        } else {
            unsafe { (*Self::node_at(state, prev)).next = start_off };
        }

        // Coalesce with next block.
        if cur != NONE && start_off + size == cur {
            let cur_node = unsafe { Self::node_at(state, cur) };
            unsafe {
                (*node).size += (*cur_node).size;
                (*node).next = (*cur_node).next;
            }
        }

        // Coalesce with previous block.
        if prev != NONE {
            let prev_node = unsafe { Self::node_at(state, prev) };
            let prev_end = prev + unsafe { (*prev_node).size };
            if prev_end == start_off {
                unsafe {
                    (*prev_node).size += (*node).size;
                    (*prev_node).next = (*node).next;
                }
            }
        }
    }

    unsafe fn alloc_from_freelist(
        &self,
        state: &mut HeapState,
        size: usize,
        align: usize,
    ) -> *mut u8 {
        if state.arena_committed == 0 {
            return ptr::null_mut();
        }
        let align = align.max(HEADER_ALIGN);
        let hdr_size = core::mem::size_of::<AllocHeader>();
        let min_free = core::mem::size_of::<FreeNode>();
        let base_addr = state.arena_base.addr();

        let mut prev = NONE;
        let mut cur = state.head;
        while cur != NONE {
            let cur_node = unsafe { Self::node_at(state, cur) };
            let blk_off = cur;
            let blk_size = unsafe { (*cur_node).size };
            let blk_end_off = blk_off + blk_size;

            let Some(min_payload_addr) = base_addr
                .checked_add(blk_off)
                .and_then(|v| v.checked_add(hdr_size))
            else {
                return ptr::null_mut();
            };
            let Some(payload_addr) = align_up(min_payload_addr, align) else {
                return ptr::null_mut();
            };
            let payload_off = payload_addr - base_addr;
            let Some(payload_end_off) = payload_off
                .checked_add(size)
                .and_then(|v| align_up(v, HEADER_ALIGN))
            else {
                return ptr::null_mut();
            };

            if payload_end_off <= blk_end_off {
                let next = unsafe { (*cur_node).next };
                let hdr_off = payload_off - hdr_size;
                let lead_pad = hdr_off - blk_off;

                let (own_start_off, lead_free) = if lead_pad >= min_free {
                    (hdr_off, Some((blk_off, lead_pad)))
                } else {
                    (blk_off, None)
                };

                let trail_rem = blk_end_off - payload_end_off;
                let (own_size, trail_free) = if trail_rem >= min_free {
                    (payload_end_off - own_start_off, Some((payload_end_off, trail_rem)))
                } else {
                    (blk_end_off - own_start_off, None)
                };

                if prev == NONE {
                    state.head = next;
                } else {
                    unsafe { (*Self::node_at(state, prev)).next = next };
                }
                if let Some((lo, ls)) = lead_free {
                    unsafe { self.insert_free(state, lo, ls) };
                }
                if let Some((to, ts)) = trail_free {
                    unsafe { self.insert_free(state, to, ts) };
                }

                let hdr = unsafe { state.arena_base.add(hdr_off).cast::<AllocHeader>() };
                unsafe {
                    (*hdr).block_offset = own_start_off;
                    (*hdr).block_size = own_size;
                }
                return unsafe { state.arena_base.add(payload_off) };
            }

            prev = cur;
            cur = unsafe { (*cur_node).next };
        }
        ptr::null_mut()
    }

    unsafe fn grow_arena(&self, state: &mut HeapState, min_bytes: usize) -> bool {
        let Some(grow_bytes) = align_up(min_bytes.max(ARENA_GROW_MIN_BYTES), PAGE_SIZE) else {
            return false;
        };
        if state
            .arena_committed
            .checked_add(grow_bytes)
            .is_none_or(|total| total > ARENA_MAX_BYTES)
        {
            return false;
        }
        let pages = grow_bytes / PAGE_SIZE;
        let hint = if state.arena_committed == 0 {
            self.source.arena_base_hint()
        } else {
            let Some(next_va) = state.arena_base.addr().checked_add(state.arena_committed) else {
                return false;
            };
            next_va
        };
        let mapped = unsafe { self.source.map_pages(hint, pages) };
        if mapped.is_null() {
            return false;
        }
        if state.arena_committed == 0 {
            state.arena_base = mapped;
            state.head = NONE;
        } else if mapped.addr() != hint {
            unsafe { self.source.unmap_pages(mapped, pages) };
            return false;
        }
        let old_committed = state.arena_committed;
        state.arena_committed += grow_bytes;
        unsafe { self.insert_free(state, old_committed, grow_bytes) };
        true
    }

    unsafe fn maybe_shrink_arena(&self, state: &mut HeapState) {
        if state.arena_committed <= ARENA_KEEP_MIN_BYTES || state.head == NONE {
            return;
        }
        let mut prev = NONE;
        let mut cur = state.head;
        loop {
            let next = unsafe { (*Self::node_at(state, cur)).next };
            if next == NONE {
                break;
            }
            prev = cur;
            cur = next;
        }
        let last_node = unsafe { Self::node_at(state, cur) };
        let last_size = unsafe { (*last_node).size };
        if cur + last_size != state.arena_committed {
            return;
        }
        let Some(keep_end) = align_up(cur.max(ARENA_KEEP_MIN_BYTES), PAGE_SIZE) else {
            return;
        };
        if state.arena_committed < keep_end.saturating_add(ARENA_SHRINK_MIN_BYTES) {
            return;
        }
        let shrink_bytes = state.arena_committed - keep_end;
        if keep_end == cur {
            if prev == NONE {
                state.head = NONE;
            } else {
                unsafe { (*Self::node_at(state, prev)).next = NONE };
            }
        } else {
            // Both `keep_end` (4 KiB multiple) and `cur` (16 B multiple) are 16 B aligned,
            // so `keep_end - cur >= 16 == size_of::<FreeNode>()`.
            unsafe { (*last_node).size = keep_end - cur };
        }
        state.arena_committed = keep_end;
        unsafe {
            self.source
                .unmap_pages(state.arena_base.add(keep_end), shrink_bytes / PAGE_SIZE);
        }
    }

    unsafe fn alloc_small_inner(&self, state: &mut HeapState, size: usize, align: usize) -> *mut u8 {
        let p = unsafe { self.alloc_from_freelist(state, size, align) };
        if !p.is_null() {
            return p;
        }
        let req_bytes = size
            .saturating_add(align.max(HEADER_ALIGN))
            .saturating_add(core::mem::size_of::<AllocHeader>())
            .saturating_add(core::mem::size_of::<FreeNode>());
        if !unsafe { self.grow_arena(state, req_bytes) } {
            return ptr::null_mut();
        }
        unsafe { self.alloc_from_freelist(state, size, align) }
    }

    unsafe fn alloc_inner(&self, state: &mut HeapState, size: usize, align: usize) -> *mut u8 {
        if is_large_layout(size, align) {
            let Some(pages) = pages_for_bytes(size) else {
                return ptr::null_mut();
            };
            return unsafe { self.source.map_pages(0, pages) };
        }
        unsafe { self.alloc_small_inner(state, size.max(1), align) }
    }

    unsafe fn dealloc_small_inner(&self, state: &mut HeapState, ptr: *mut u8) {
        let hdr_size = core::mem::size_of::<AllocHeader>();
        let payload_off = ptr
            .addr()
            .checked_sub(state.arena_base.addr())
            .expect("DynamicEl0Heap::dealloc pointer below arena");
        assert!(
            payload_off >= hdr_size && payload_off <= state.arena_committed,
            "DynamicEl0Heap::dealloc pointer out of arena bounds"
        );
        // Re-derive AllocHeader from arena base provenance (never step backward off caller's ptr).
        let hdr = unsafe {
            state
                .arena_base
                .add(payload_off - hdr_size)
                .cast::<AllocHeader>()
        };
        let (blk_off, blk_size) = unsafe { ((*hdr).block_offset, (*hdr).block_size) };
        unsafe {
            self.insert_free(state, blk_off, blk_size);
            self.maybe_shrink_arena(state);
        }
    }

    unsafe fn dealloc_inner(&self, state: &mut HeapState, ptr: *mut u8, layout: Layout) {
        if Self::is_in_arena(state, ptr) {
            unsafe { self.dealloc_small_inner(state, ptr) };
        } else {
            assert!(
                ptr.addr().is_multiple_of(PAGE_SIZE)
                    && is_large_layout(layout.size(), layout.align()),
                "DynamicEl0Heap::dealloc invalid large pointer or layout"
            );
            let pages = pages_for_bytes(layout.size()).expect("large layout overflow");
            unsafe { self.source.unmap_pages(ptr, pages) };
        }
    }

    /// Try to resize a small-arena allocation in place (shrink or absorb adjacent next free block).
    unsafe fn try_realloc_small_in_place(
        &self,
        state: &mut HeapState,
        ptr: *mut u8,
        new_size: usize,
    ) -> bool {
        let hdr_size = core::mem::size_of::<AllocHeader>();
        let min_free = core::mem::size_of::<FreeNode>();
        let payload_off = ptr.addr() - state.arena_base.addr();
        let hdr_off = payload_off - hdr_size;
        let hdr = unsafe { state.arena_base.add(hdr_off).cast::<AllocHeader>() };
        let (blk_off, blk_size) = unsafe { ((*hdr).block_offset, (*hdr).block_size) };
        let blk_end = blk_off + blk_size;

        let Some(new_end) = payload_off
            .checked_add(new_size.max(1))
            .and_then(|v| align_up(v, HEADER_ALIGN))
        else {
            return false;
        };

        if new_end <= blk_end {
            // Already fits — optionally split off trailing free space on shrink.
            let rem = blk_end - new_end;
            if rem >= min_free {
                unsafe {
                    (*hdr).block_size = new_end - blk_off;
                    self.insert_free(state, new_end, rem);
                    self.maybe_shrink_arena(state);
                }
            }
            return true;
        }

        // Check if the immediately following free block starts at `blk_end` and covers the delta.
        let need = new_end - blk_end;
        let mut prev = NONE;
        let mut cur = state.head;
        while cur != NONE && cur < blk_end {
            prev = cur;
            cur = unsafe { (*Self::node_at(state, cur)).next };
        }
        if cur != blk_end {
            return false;
        }
        let next_node = unsafe { Self::node_at(state, cur) };
        let next_size = unsafe { (*next_node).size };
        if next_size < need {
            return false;
        }
        let after = unsafe { (*next_node).next };
        if prev == NONE {
            state.head = after;
        } else {
            unsafe { (*Self::node_at(state, prev)).next = after };
        }
        let rem = next_size - need;
        if rem >= min_free {
            unsafe {
                (*hdr).block_size = new_end - blk_off;
                self.insert_free(state, new_end, rem);
            }
        } else {
            unsafe {
                (*hdr).block_size = (blk_end + next_size) - blk_off;
            }
        }
        true
    }
}

unsafe impl<P: PageSource> GlobalAlloc for DynamicEl0Heap<P> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if self.in_use.swap(true, Ordering::Acquire) {
            return ptr::null_mut();
        }
        let _guard = ReentrancyGuard(&self.in_use);
        let state = unsafe { &mut *self.state.get() };
        unsafe { self.alloc_inner(state, layout.size(), layout.align()) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() {
            return;
        }
        assert!(
            !self.in_use.swap(true, Ordering::Acquire),
            "re-entrant DynamicEl0Heap::dealloc"
        );
        let _guard = ReentrancyGuard(&self.in_use);
        let state = unsafe { &mut *self.state.get() };
        unsafe { self.dealloc_inner(state, ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if ptr.is_null() {
            return match Layout::from_size_align(new_size, layout.align()) {
                Ok(l) => unsafe { self.alloc(l) },
                Err(_) => ptr::null_mut(),
            };
        }
        if self.in_use.swap(true, Ordering::Acquire) {
            return ptr::null_mut();
        }
        let _guard = ReentrancyGuard(&self.in_use);
        let state = unsafe { &mut *self.state.get() };

        let in_arena = Self::is_in_arena(state, ptr);
        let want_large = is_large_layout(new_size, layout.align());

        if in_arena && !want_large {
            if unsafe { self.try_realloc_small_in_place(state, ptr, new_size) } {
                return ptr;
            }
        } else if !in_arena && want_large {
            let Some(old_pages) = pages_for_bytes(layout.size()) else {
                return ptr::null_mut();
            };
            let Some(new_pages) = pages_for_bytes(new_size) else {
                return ptr::null_mut();
            };
            if new_pages == old_pages {
                return ptr;
            }
            if new_pages < old_pages {
                let tail = unsafe { ptr.add(new_pages * PAGE_SIZE) };
                unsafe { self.source.unmap_pages(tail, old_pages - new_pages) };
                return ptr;
            }
            // Try zero-copy in-place extension right after the current large mapping.
            if let Some(ext_hint) = ptr.addr().checked_add(old_pages * PAGE_SIZE) {
                let ext = unsafe { self.source.map_pages(ext_hint, new_pages - old_pages) };
                if !ext.is_null() {
                    if ext.addr() == ext_hint {
                        return ptr;
                    }
                    unsafe { self.source.unmap_pages(ext, new_pages - old_pages) };
                }
            }
        }

        // Fallback: allocate new block, copy preserved bytes, free old block.
        let new_ptr = unsafe { self.alloc_inner(state, new_size, layout.align()) };
        if !new_ptr.is_null() {
            let copy_len = layout.size().min(new_size);
            if copy_len > 0 {
                unsafe { ptr::copy_nonoverlapping(ptr, new_ptr, copy_len) };
            }
            unsafe { self.dealloc_inner(state, ptr, layout) };
        }
        new_ptr
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
mod os_backend {
    use core::ptr;

    use alakir_syscall::{
        ANON_PROT_RW, MAX_MAP_ANON_PAGES, USER_ANON_HEAP_BASE, VirtAddr, user,
    };

    use super::{DynamicEl0Heap, PAGE_SIZE, PageSource};

    /// Bare-metal AlakirOS EL0 page source backed by `SYS_MAP_ANON` / `SYS_UNMAP_ANON`.
    pub struct SyscallPageSource;

    impl PageSource for SyscallPageSource {
        #[inline]
        fn arena_base_hint(&self) -> usize {
            USER_ANON_HEAP_BASE as usize
        }

        #[inline]
        unsafe fn map_pages(&self, va_hint: usize, pages: usize) -> *mut u8 {
            match user::map_anon(VirtAddr(va_hint as u64), pages as u64, ANON_PROT_RW) {
                Ok(va) => va.as_usize() as *mut u8,
                Err(_) => ptr::null_mut(),
            }
        }

        #[inline]
        unsafe fn unmap_pages(&self, ptr: *mut u8, pages: usize) {
            // Chunk unmaps strictly at `MAX_MAP_ANON_PAGES` (16 MiB) so shrinking a >16 MiB
            // small arena or freeing a >16 MiB realloc-extended large mapping never fails EL1
            // bounds checks or desyncs allocator state from EL1 PTEs.
            let max_chunk = MAX_MAP_ANON_PAGES as usize;
            let mut offset = 0usize;
            while offset < pages {
                let chunk = (pages - offset).min(max_chunk);
                let va = VirtAddr((ptr.addr() + offset * PAGE_SIZE) as u64);
                user::unmap_anon(va, chunk as u64)
                    .expect("SyscallPageSource::unmap_pages failed");
                offset += chunk;
            }
        }
    }

    pub type OsHeap = DynamicEl0Heap<SyscallPageSource>;

    impl OsHeap {
        pub const fn new_os() -> Self {
            Self::new(SyscallPageSource)
        }
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "none"))]
pub use os_backend::{OsHeap, SyscallPageSource};

#[cfg(test)]
mod tests {
    extern crate std;

    use core::alloc::{GlobalAlloc, Layout};
    use std::boxed::Box;
    use std::sync::Mutex;
    use std::vec;
    use std::vec::Vec;

    use super::*;

    /// Deterministic host mock of EL1's `SYS_MAP_ANON` / `SYS_UNMAP_ANON`:
    /// - Backing memory is split into a contiguous small-arena VA window and a separate large-object
    ///   VA window, both 4 KiB-aligned.
    /// - Enforces an exact page quota, zeroes newly mapped pages, poisons unmapped pages, and
    ///   rejects double-map / double-unmap via assertions!
    struct MockPageSource {
        arena_mem: Box<[u8]>,
        large_mem: Box<[u8]>,
        arena_base: usize,
        large_base: usize,
        arena_pages: usize,
        large_pages: usize,
        quota_pages: usize,
        max_call_pages: usize,
        inner: Mutex<MockInner>,
    }

    struct MockInner {
        arena_mapped: Vec<bool>,
        large_mapped: Vec<bool>,
        mapped_total: usize,
        large_cursor: usize,
        map_calls: usize,
        unmap_calls: usize,
    }

    unsafe impl Sync for MockPageSource {}

    impl MockPageSource {
        fn new(arena_pages: usize, large_pages: usize, quota_pages: usize) -> Self {
            Self::with_max_call(arena_pages, large_pages, quota_pages, 4096)
        }

        fn with_max_call(
            arena_pages: usize,
            large_pages: usize,
            quota_pages: usize,
            max_call_pages: usize,
        ) -> Self {
            // Over-allocate by 1 page so we can align base strictly to `PAGE_SIZE`.
            let arena_mem = vec![0u8; (arena_pages + 1) * PAGE_SIZE].into_boxed_slice();
            let large_mem = vec![0u8; (large_pages + 1) * PAGE_SIZE].into_boxed_slice();
            let arena_base = align_up(arena_mem.as_ptr().addr(), PAGE_SIZE).unwrap();
            let large_base = align_up(large_mem.as_ptr().addr(), PAGE_SIZE).unwrap();
            Self {
                arena_mem,
                large_mem,
                arena_base,
                large_base,
                arena_pages,
                large_pages,
                quota_pages,
                max_call_pages,
                inner: Mutex::new(MockInner {
                    arena_mapped: vec![false; arena_pages],
                    large_mapped: vec![false; large_pages],
                    mapped_total: 0,
                    large_cursor: 0,
                    map_calls: 0,
                    unmap_calls: 0,
                }),
            }
        }

        fn mapped_pages(&self) -> usize {
            self.inner.lock().unwrap().mapped_total
        }

        fn stats(&self) -> (usize, usize, usize) {
            let g = self.inner.lock().unwrap();
            (g.mapped_total, g.map_calls, g.unmap_calls)
        }

        fn ptr_for_arena(&self, page_idx: usize) -> *mut u8 {
            let off = (self.arena_base - self.arena_mem.as_ptr().addr()) + page_idx * PAGE_SIZE;
            unsafe { (self.arena_mem.as_ptr() as *mut u8).add(off) }
        }

        fn ptr_for_large(&self, page_idx: usize) -> *mut u8 {
            let off = (self.large_base - self.large_mem.as_ptr().addr()) + page_idx * PAGE_SIZE;
            unsafe { (self.large_mem.as_ptr() as *mut u8).add(off) }
        }
    }

    impl PageSource for MockPageSource {
        fn arena_base_hint(&self) -> usize {
            self.arena_base
        }

        unsafe fn map_pages(&self, va_hint: usize, pages: usize) -> *mut u8 {
            assert!(pages > 0);
            if pages > self.max_call_pages {
                return ptr::null_mut();
            }
            let mut g = self.inner.lock().unwrap();
            if g.mapped_total + pages > self.quota_pages {
                return ptr::null_mut();
            }
            if va_hint == 0 {
                // Scan large window with wrap-around (including runs straddling `large_cursor`),
                // leaving 1 guard page after allocation.
                let mut found = None;
                let wrap_end = g
                    .large_cursor
                    .saturating_add(pages.saturating_sub(1))
                    .min(self.large_pages);
                for pass in 0..2 {
                    let (start, end) = if pass == 0 {
                        (g.large_cursor, self.large_pages)
                    } else {
                        (0, wrap_end)
                    };
                    let mut i = start;
                    while i + pages <= end {
                        if g.large_mapped[i..i + pages].iter().all(|&m| !m) {
                            found = Some(i);
                            break;
                        }
                        i += 1;
                    }
                    if found.is_some() {
                        break;
                    }
                }
                let Some(idx) = found else {
                    return ptr::null_mut();
                };
                for m in &mut g.large_mapped[idx..idx + pages] {
                    *m = true;
                }
                g.mapped_total += pages;
                g.map_calls += 1;
                g.large_cursor = if idx + pages + 1 >= self.large_pages {
                    0
                } else {
                    idx + pages + 1
                };
                let p = self.ptr_for_large(idx);
                unsafe { ptr::write_bytes(p, 0, pages * PAGE_SIZE) };
                p
            } else if va_hint >= self.arena_base
                && va_hint < self.arena_base + self.arena_pages * PAGE_SIZE
            {
                assert!(va_hint.is_multiple_of(PAGE_SIZE));
                let idx = (va_hint - self.arena_base) / PAGE_SIZE;
                if idx + pages > self.arena_pages
                    || g.arena_mapped[idx..idx + pages].iter().any(|&m| m)
                {
                    return ptr::null_mut();
                }
                for m in &mut g.arena_mapped[idx..idx + pages] {
                    *m = true;
                }
                g.mapped_total += pages;
                g.map_calls += 1;
                let p = self.ptr_for_arena(idx);
                unsafe { ptr::write_bytes(p, 0, pages * PAGE_SIZE) };
                p
            } else if va_hint >= self.large_base
                && va_hint < self.large_base + self.large_pages * PAGE_SIZE
            {
                assert!(va_hint.is_multiple_of(PAGE_SIZE));
                let idx = (va_hint - self.large_base) / PAGE_SIZE;
                if idx + pages > self.large_pages
                    || g.large_mapped[idx..idx + pages].iter().any(|&m| m)
                {
                    return ptr::null_mut();
                }
                for m in &mut g.large_mapped[idx..idx + pages] {
                    *m = true;
                }
                g.mapped_total += pages;
                g.map_calls += 1;
                let p = self.ptr_for_large(idx);
                unsafe { ptr::write_bytes(p, 0, pages * PAGE_SIZE) };
                p
            } else {
                ptr::null_mut()
            }
        }

        unsafe fn unmap_pages(&self, ptr: *mut u8, pages: usize) {
            assert!(pages > 0 && ptr.addr().is_multiple_of(PAGE_SIZE));
            // Mirror `SyscallPageSource`: chunk unmaps at `max_call_pages` just like EL1 `MAX_MAP_ANON_PAGES`.
            let mut offset = 0usize;
            while offset < pages {
                let chunk = (pages - offset).min(self.max_call_pages);
                assert!(chunk <= self.max_call_pages);
                let mut g = self.inner.lock().unwrap();
                let addr = ptr.addr() + offset * PAGE_SIZE;
                if addr >= self.arena_base && addr < self.arena_base + self.arena_pages * PAGE_SIZE
                {
                    let idx = (addr - self.arena_base) / PAGE_SIZE;
                    assert!(idx + chunk <= self.arena_pages);
                    for m in &mut g.arena_mapped[idx..idx + chunk] {
                        assert!(*m, "double unmap in arena");
                        *m = false;
                    }
                    unsafe { ptr::write_bytes(self.ptr_for_arena(idx), 0xFE, chunk * PAGE_SIZE) };
                } else if addr >= self.large_base
                    && addr < self.large_base + self.large_pages * PAGE_SIZE
                {
                    let idx = (addr - self.large_base) / PAGE_SIZE;
                    assert!(idx + chunk <= self.large_pages);
                    for m in &mut g.large_mapped[idx..idx + chunk] {
                        assert!(*m, "double unmap in large region");
                        *m = false;
                    }
                    unsafe { ptr::write_bytes(self.ptr_for_large(idx), 0xFE, chunk * PAGE_SIZE) };
                } else {
                    panic!("unmap_pages out of range: {addr:#x}");
                }
                g.mapped_total = g.mapped_total.checked_sub(chunk).unwrap();
                g.unmap_calls += 1;
                offset += chunk;
            }
        }
    }

    fn free_stats(heap: &DynamicEl0Heap<MockPageSource>) -> (usize, usize, usize) {
        let state = unsafe { &*heap.state.get() };
        let mut blocks = 0usize;
        let mut total = 0usize;
        let mut cur = if state.arena_committed == 0 {
            NONE
        } else {
            state.head
        };
        while cur != NONE {
            blocks += 1;
            let node = unsafe { DynamicEl0Heap::<MockPageSource>::node_at(state, cur) };
            total += unsafe { (*node).size };
            cur = unsafe { (*node).next };
        }
        (blocks, total, state.arena_committed)
    }

    #[test]
    fn small_arena_grows_coalesces_and_shrinks_tail() {
        let heap = DynamicEl0Heap::new(MockPageSource::new(256, 256, 256));
        assert_eq!(heap.source.mapped_pages(), 0);

        let l = Layout::from_size_align(16 * 1024, 16).unwrap();
        let mut ptrs = Vec::new();
        for i in 0..20u8 {
            let p = unsafe { heap.alloc(l) };
            assert!(!p.is_null());
            unsafe { core::slice::from_raw_parts_mut(p, l.size()).fill(i) };
            ptrs.push(p);
        }
        let peak_pages = heap.source.mapped_pages();
        assert!(peak_pages >= 80, "expected >=80 mapped pages, got {peak_pages}");

        for (i, p) in ptrs.drain(..).enumerate() {
            let s = unsafe { core::slice::from_raw_parts(p, l.size()) };
            assert!(s.iter().all(|&b| b == i as u8));
            unsafe { heap.dealloc(p, l) };
        }
        // Tail shrink must have returned excess pages back down to the 64 KiB floor!
        assert_eq!(heap.source.mapped_pages(), ARENA_KEEP_MIN_BYTES / PAGE_SIZE);
        assert_eq!(free_stats(&heap), (1, ARENA_KEEP_MIN_BYTES, ARENA_KEEP_MIN_BYTES));
    }

    #[test]
    fn large_allocations_map_and_unmap_directly_with_zero_leak() {
        let heap = DynamicEl0Heap::new(MockPageSource::new(128, 512, 256));
        let l = Layout::from_size_align(248 * 1024, 4096).unwrap();

        for round in 0..8u8 {
            let p = unsafe { heap.alloc(l) };
            assert!(!p.is_null());
            assert_eq!(p.addr() % PAGE_SIZE, 0);
            assert_eq!(heap.source.mapped_pages(), 62);
            unsafe {
                core::slice::from_raw_parts_mut(p, l.size()).fill(round ^ 0xA5);
                heap.dealloc(p, l);
            }
            assert_eq!(heap.source.mapped_pages(), 0);
        }
    }

    #[test]
    fn realloc_handles_in_place_small_large_and_cross_tier() {
        let heap = DynamicEl0Heap::new(MockPageSource::new(256, 512, 512));

        // 1. Small -> larger small (in-place!) -> large -> extended large (in-place!) -> shrunk large -> small.
        let l1 = Layout::from_size_align(1024, 16).unwrap();
        let p1 = unsafe { heap.alloc(l1) };
        assert!(!p1.is_null());
        unsafe { core::slice::from_raw_parts_mut(p1, 1024).fill(0x11) };

        let p2 = unsafe { heap.realloc(p1, l1, 8192) };
        assert_eq!(p2, p1, "small realloc with adjacent free tail should stay in-place");
        assert!(unsafe { core::slice::from_raw_parts(p2, 1024) }.iter().all(|&b| b == 0x11));

        // Cross into large tier (8 KiB -> 96 KiB).
        let l2 = Layout::from_size_align(8192, 16).unwrap();
        let p3 = unsafe { heap.realloc(p2, l2, 96 * 1024) };
        assert!(!p3.is_null() && p3 != p2);
        assert_eq!(p3.addr() % PAGE_SIZE, 0);
        assert!(unsafe { core::slice::from_raw_parts(p3, 1024) }.iter().all(|&b| b == 0x11));
        unsafe { core::slice::from_raw_parts_mut(p3, 96 * 1024).fill(0x22) };

        // Extend large in-place (96 KiB -> 160 KiB).
        let l3 = Layout::from_size_align(96 * 1024, 16).unwrap();
        let p4 = unsafe { heap.realloc(p3, l3, 160 * 1024) };
        assert_eq!(p4, p3, "large realloc into free successor pages should extend in-place");
        assert!(unsafe { core::slice::from_raw_parts(p4, 96 * 1024) }.iter().all(|&b| b == 0x22));

        // Shrink large in-place (160 KiB -> 80 KiB) releases 20 pages immediately.
        let l4 = Layout::from_size_align(160 * 1024, 16).unwrap();
        let mapped_before = heap.source.mapped_pages();
        let p5 = unsafe { heap.realloc(p4, l4, 80 * 1024) };
        assert_eq!(p5, p4);
        assert_eq!(heap.source.mapped_pages(), mapped_before - 20);
        assert!(unsafe { core::slice::from_raw_parts(p5, 80 * 1024) }.iter().all(|&b| b == 0x22));

        // Shrink back to small tier (80 KiB -> 2048 B).
        let l5 = Layout::from_size_align(80 * 1024, 16).unwrap();
        let p6 = unsafe { heap.realloc(p5, l5, 2048) };
        assert!(!p6.is_null() && p6 != p5);
        assert!(unsafe { core::slice::from_raw_parts(p6, 2048) }.iter().all(|&b| b == 0x22));

        unsafe { heap.dealloc(p6, Layout::from_size_align(2048, 16).unwrap()) };
        assert_eq!(heap.source.mapped_pages(), ARENA_KEEP_MIN_BYTES / PAGE_SIZE);
    }

    #[test]
    fn quota_oom_and_reentrancy_fail_cleanly() {
        // Strict 32-page (128 KiB) quota.
        let heap = DynamicEl0Heap::new(MockPageSource::new(64, 64, 32));
        let l_big = Layout::from_size_align(96 * 1024, 16).unwrap();
        let p1 = unsafe { heap.alloc(l_big) };
        assert!(!p1.is_null());
        // Second 96 KiB exceeds 128 KiB quota -> must return null without panicking.
        assert!(unsafe { heap.alloc(l_big) }.is_null());

        // Releasing first frees all 24 pages -> second succeeds!
        unsafe { heap.dealloc(p1, l_big) };
        assert_eq!(heap.source.mapped_pages(), 0);
        let p2 = unsafe { heap.alloc(l_big) };
        assert!(!p2.is_null());
        unsafe { heap.dealloc(p2, l_big) };
        assert_eq!(heap.source.mapped_pages(), 0);

        // Re-entrancy guard returns null cleanly.
        let z = Layout::from_size_align(32, 16).unwrap();
        heap.in_use.store(true, Ordering::SeqCst);
        assert!(unsafe { heap.alloc(z) }.is_null());
        heap.in_use.store(false, Ordering::SeqCst);
    }

    #[test]
    fn randomized_mixed_small_large_stress_zero_corruption_and_reclaim() {
        let heap = DynamicEl0Heap::new(MockPageSource::new(512, 1024, 512));
        let mut live: Vec<(*mut u8, Layout, u8)> = Vec::new();
        let mut rng: u64 = 0xDEAD_BEEF_CAFE_BABE;
        let mut next_rng = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        for step in 0..800 {
            let op = next_rng() % 10;
            if op < 5 && live.len() < 48 {
                let is_large = (next_rng() % 5) == 0;
                let size = if is_large {
                    LARGE_THRESHOLD + ((next_rng() as usize) % (96 * 1024))
                } else {
                    1 + ((next_rng() as usize) % 8192)
                };
                let align = 1usize << ((next_rng() % 13) as usize); // 1 ..= 4096
                let layout = Layout::from_size_align(size, align).unwrap();
                let p = unsafe { heap.alloc(layout) };
                if !p.is_null() {
                    assert_eq!(p.addr() % align, 0);
                    let tag = (step as u8).wrapping_mul(37).wrapping_add(1);
                    unsafe { core::slice::from_raw_parts_mut(p, size).fill(tag) };
                    live.push((p, layout, tag));
                }
            } else if op < 7 && !live.is_empty() {
                let idx = (next_rng() as usize) % live.len();
                let (p, old_l, tag) = live.swap_remove(idx);
                let new_size = if (next_rng() % 3) == 0 {
                    LARGE_THRESHOLD + ((next_rng() as usize) % (64 * 1024))
                } else {
                    1 + ((next_rng() as usize) % 12_000)
                };
                let q = unsafe { heap.realloc(p, old_l, new_size) };
                if !q.is_null() {
                    let check = old_l.size().min(new_size);
                    assert!(unsafe { core::slice::from_raw_parts(q, check) }
                        .iter()
                        .all(|&b| b == tag));
                    unsafe { core::slice::from_raw_parts_mut(q, new_size).fill(tag) };
                    live.push((q, Layout::from_size_align(new_size, old_l.align()).unwrap(), tag));
                } else {
                    // OOM on realloc must leave original block intact!
                    assert!(unsafe { core::slice::from_raw_parts(p, old_l.size()) }
                        .iter()
                        .all(|&b| b == tag));
                    live.push((p, old_l, tag));
                }
            } else if !live.is_empty() {
                let idx = (next_rng() as usize) % live.len();
                let (p, l, tag) = live.swap_remove(idx);
                assert!(unsafe { core::slice::from_raw_parts(p, l.size()) }
                    .iter()
                    .all(|&b| b == tag));
                unsafe { heap.dealloc(p, l) };
            }
        }

        for (p, l, tag) in live.drain(..) {
            assert!(unsafe { core::slice::from_raw_parts(p, l.size()) }
                .iter()
                .all(|&b| b == tag));
            unsafe { heap.dealloc(p, l) };
        }
        let (mapped, maps, unmaps) = heap.source.stats();
        let (free_blocks, free_bytes, committed) = free_stats(&heap);
        assert!(maps > 0 && unmaps > 0);
        assert_eq!(free_blocks, 1, "small arena must coalesce into 1 free block");
        assert_eq!(free_bytes, committed, "zero leaked small-arena bytes");
        assert_eq!(
            mapped,
            committed / PAGE_SIZE,
            "zero leaked large direct mappings"
        );
        assert!(
            committed < ARENA_KEEP_MIN_BYTES + ARENA_SHRINK_MIN_BYTES,
            "arena tail must stay bounded by shrink hysteresis (got {committed})"
        );
    }

    #[test]
    fn chunked_unmap_above_max_call_and_straddling_wraparound() {
        // 1. Small arena grows past `max_call_pages` (32 pages = 128 KiB), then shrinks in chunks.
        let heap = DynamicEl0Heap::new(MockPageSource::with_max_call(128, 128, 128, 32));
        let l = Layout::from_size_align(32 * 1024, 16).unwrap();
        let mut ptrs = Vec::new();
        for _ in 0..8 {
            let p = unsafe { heap.alloc(l) };
            assert!(!p.is_null());
            ptrs.push(p);
        }
        assert!(heap.source.mapped_pages() > 64);
        for p in ptrs {
            unsafe { heap.dealloc(p, l) };
        }
        assert_eq!(heap.source.mapped_pages(), ARENA_KEEP_MIN_BYTES / PAGE_SIZE);

        // 2. Large allocation extended past `max_call_pages` (32 -> 48 pages) unmaps cleanly.
        let l_big = Layout::from_size_align(128 * 1024, 4096).unwrap();
        let p = unsafe { heap.alloc(l_big) };
        assert!(!p.is_null());
        let p2 = unsafe { heap.realloc(p, l_big, 192 * 1024) };
        assert_eq!(p2, p);
        unsafe { heap.dealloc(p2, Layout::from_size_align(192 * 1024, 4096).unwrap()) };
        assert_eq!(heap.source.mapped_pages(), ARENA_KEEP_MIN_BYTES / PAGE_SIZE);

        // 3. Straddling wrap-around: window = 40 pages, cursor at 20, free hole at [1..39) (len 38).
        let src = MockPageSource::new(16, 40, 64);
        let a = unsafe { src.map_pages(src.large_base, 1) };
        let b = unsafe { src.map_pages(src.large_base + 39 * PAGE_SIZE, 1) };
        assert!(!a.is_null() && !b.is_null());
        src.inner.lock().unwrap().large_cursor = 20;
        let run = unsafe { src.map_pages(0, 38) };
        assert_eq!(run.addr(), src.large_base + PAGE_SIZE);
        unsafe {
            src.unmap_pages(run, 38);
            src.unmap_pages(b, 1);
            src.unmap_pages(a, 1);
        }
        assert_eq!(src.mapped_pages(), 0);
    }
}
