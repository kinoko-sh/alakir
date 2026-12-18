#![no_std]

//! Minimal first-fit coalescing free-list `#[global_allocator]` over a static EL0 arena.
//!
//! - Zero external dependencies; usable in both bare-metal `aarch64-unknown-none` EL0 binaries
//!   and host `cargo test` suites.
//! - Offset-based free list (`usize`, `NONE = usize::MAX`): zero self-referential pointers,
//!   completely safe to move by value.
//! - Strict-provenance pointer derivation: `dealloc` re-derives `AllocHeader` from
//!   `self.arena_base()` via `.addr()` (never stepping outside caller-narrowed `Unique<T>` provenance)
//!   and bounds-checks the pointer against the arena.
//! - Guarded by an `AtomicBool` re-entrancy lock so re-entrant calls never alias `&mut FreeListState`.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

const HEADER_ALIGN: usize = 16;
const NONE: usize = usize::MAX;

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

#[repr(C, align(4096))]
struct Arena<const N: usize>([u8; N]);

struct FreeListState {
    initialized: bool,
    head: usize, // Arena byte offset of first FreeNode, or `NONE`
}

/// Static first-fit coalescing free-list allocator backed by an `N`-byte page-aligned arena.
pub struct El0Heap<const N: usize> {
    in_use: AtomicBool,
    state: UnsafeCell<FreeListState>,
    arena: UnsafeCell<Arena<N>>,
}

// Safety: `El0Heap` serializes all access to `state` and `arena` via the `in_use` `AtomicBool`
// guard (no aliasing `&mut FreeListState` is ever constructed concurrently or re-entrantly).
unsafe impl<const N: usize> Sync for El0Heap<N> {}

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

impl<const N: usize> Default for El0Heap<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> El0Heap<N> {
    pub const fn new() -> Self {
        assert!(N >= 4096 && N.is_multiple_of(HEADER_ALIGN));
        Self {
            in_use: AtomicBool::new(false),
            // Keep all fields all-zero so static `El0Heap<N>` arenas live in `.bss` (`filesz = 0`)
            // rather than inflating every EL0 ELF's `.data` segment by megabytes of zero bytes.
            // `ensure_init` initializes `head` and the root `FreeNode` on first allocation.
            state: UnsafeCell::new(FreeListState {
                initialized: false,
                head: 0,
            }),
            arena: UnsafeCell::new(Arena([0; N])),
        }
    }

    #[inline]
    fn arena_base(&self) -> *mut u8 {
        self.arena.get().cast::<u8>()
    }

    #[inline]
    unsafe fn node_at(&self, offset: usize) -> *mut FreeNode {
        unsafe { self.arena_base().add(offset).cast::<FreeNode>() }
    }

    unsafe fn ensure_init(&self, state: &mut FreeListState) {
        if !state.initialized {
            let start = unsafe { self.node_at(0) };
            unsafe {
                (*start).size = N;
                (*start).next = NONE;
            }
            state.head = 0;
            state.initialized = true;
        }
    }

    unsafe fn insert_free(&self, state: &mut FreeListState, start_off: usize, size: usize) {
        if size < core::mem::size_of::<FreeNode>() {
            return;
        }
        let node = unsafe { self.node_at(start_off) };
        unsafe {
            (*node).size = size;
            (*node).next = NONE;
        }

        // Insert sorted by arena offset and coalesce adjacent free blocks.
        let mut prev = NONE;
        let mut cur = state.head;
        while cur != NONE && cur < start_off {
            prev = cur;
            cur = unsafe { (*self.node_at(cur)).next };
        }

        unsafe { (*node).next = cur };
        if prev == NONE {
            state.head = start_off;
        } else {
            unsafe { (*self.node_at(prev)).next = start_off };
        }

        // Coalesce with next block.
        if cur != NONE && start_off + size == cur {
            let cur_node = unsafe { self.node_at(cur) };
            unsafe {
                (*node).size += (*cur_node).size;
                (*node).next = (*cur_node).next;
            }
        }

        // Coalesce with previous block.
        if prev != NONE {
            let prev_node = unsafe { self.node_at(prev) };
            let prev_end = prev + unsafe { (*prev_node).size };
            if prev_end == start_off {
                unsafe {
                    (*prev_node).size += (*node).size;
                    (*prev_node).next = (*node).next;
                }
            }
        }
    }
}

unsafe impl<const N: usize> GlobalAlloc for El0Heap<N> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if self.in_use.swap(true, Ordering::Acquire) {
            // Re-entrant or concurrent allocation attempt: fail safely instead of aliasing UB.
            return ptr::null_mut();
        }
        let _guard = ReentrancyGuard(&self.in_use);

        let state = unsafe { &mut *self.state.get() };
        unsafe { self.ensure_init(state) };

        let align = layout.align().max(HEADER_ALIGN);
        let size = layout.size().max(1);
        let hdr_size = core::mem::size_of::<AllocHeader>();
        let min_free = core::mem::size_of::<FreeNode>();
        let base_addr = self.arena_base().addr();

        let mut prev = NONE;
        let mut cur = state.head;

        while cur != NONE {
            let cur_node = unsafe { self.node_at(cur) };
            let blk_off = cur;
            let blk_size = unsafe { (*cur_node).size };
            let blk_end_off = blk_off + blk_size;

            // Compute payload alignment against the real base address, then translate back to offset.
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

                // Unlink `cur` from free list before re-inserting split fragments.
                if prev == NONE {
                    state.head = next;
                } else {
                    unsafe { (*self.node_at(prev)).next = next };
                }

                if let Some((lo, ls)) = lead_free {
                    unsafe { self.insert_free(state, lo, ls) };
                }
                if let Some((to, ts)) = trail_free {
                    unsafe { self.insert_free(state, to, ts) };
                }

                let hdr = unsafe { self.arena_base().add(hdr_off).cast::<AllocHeader>() };
                unsafe {
                    (*hdr).block_offset = own_start_off;
                    (*hdr).block_size = own_size;
                }
                return unsafe { self.arena_base().add(payload_off) };
            }

            prev = cur;
            cur = unsafe { (*cur_node).next };
        }

        ptr::null_mut()
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        if ptr.is_null() {
            return;
        }
        assert!(
            !self.in_use.swap(true, Ordering::Acquire),
            "re-entrant El0Heap::dealloc"
        );
        let _guard = ReentrancyGuard(&self.in_use);

        let state = unsafe { &mut *self.state.get() };
        let hdr_size = core::mem::size_of::<AllocHeader>();
        let base = self.arena_base();
        let payload_off = ptr
            .addr()
            .checked_sub(base.addr())
            .expect("El0Heap::dealloc pointer below arena");
        assert!(
            payload_off >= hdr_size && payload_off <= N,
            "El0Heap::dealloc pointer out of arena bounds"
        );
        // Re-derive AllocHeader from arena base provenance (never step backward off caller's narrowed ptr).
        let hdr = unsafe { base.add(payload_off - hdr_size).cast::<AllocHeader>() };
        let (blk_off, blk_size) = unsafe { ((*hdr).block_offset, (*hdr).block_size) };
        unsafe { self.insert_free(state, blk_off, blk_size) };
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::alloc::{GlobalAlloc, Layout};
    use std::vec::Vec;

    use super::*;

    fn free_stats<const N: usize>(heap: &El0Heap<N>) -> (usize, usize) {
        let state = unsafe { &*heap.state.get() };
        let mut blocks = 0usize;
        let mut total = 0usize;
        let mut cur = state.head;
        while cur != NONE {
            blocks += 1;
            let node = unsafe { heap.node_at(cur) };
            total += unsafe { (*node).size };
            cur = unsafe { (*node).next };
        }
        (blocks, total)
    }

    #[test]
    fn coalesce_all_four_neighbor_orders_and_reclaim_full_arena() {
        const N: usize = 64 * 1024;
        let heap = El0Heap::<N>::new();
        let l = Layout::from_size_align(1024, 16).unwrap();

        let p1 = unsafe { heap.alloc(l) };
        let p2 = unsafe { heap.alloc(l) };
        let p3 = unsafe { heap.alloc(l) };
        assert!(!p1.is_null() && !p2.is_null() && !p3.is_null());

        // Exercise narrowed `&mut [u8]` retagging before dealloc (Stacked/Tree Borrows).
        unsafe {
            core::slice::from_raw_parts_mut(p1, 1024).fill(0xAA);
            core::slice::from_raw_parts_mut(p2, 1024).fill(0xBB);
            core::slice::from_raw_parts_mut(p3, 1024).fill(0xCC);
            heap.dealloc(p2, l);
            heap.dealloc(p1, l);
            heap.dealloc(p3, l);
        }
        assert_eq!(free_stats(&heap), (1, N));
    }

    #[test]
    fn movable_heap_stays_valid_after_move() {
        const N: usize = 16 * 1024;
        let heap = El0Heap::<N>::new();
        let l = Layout::from_size_align(64, 16).unwrap();
        let p = unsafe { heap.alloc(l) };
        unsafe { heap.dealloc(p, l) };

        // Move initialized heap into a Box (different address) and allocate again.
        let moved = std::boxed::Box::new(heap);
        let q = unsafe { moved.alloc(l) };
        assert!(!q.is_null());
        unsafe {
            core::slice::from_raw_parts_mut(q, 64).fill(0x55);
            moved.dealloc(q, l);
        }
        assert_eq!(free_stats(&moved), (1, N));
    }

    #[test]
    fn large_alignment_splits_leading_padding_and_reclaims() {
        const N: usize = 64 * 1024;
        let heap = El0Heap::<N>::new();
        let small = Layout::from_size_align(32, 16).unwrap();
        let page = Layout::from_size_align(4096, 4096).unwrap();

        let a = unsafe { heap.alloc(small) };
        let b = unsafe { heap.alloc(page) };
        assert!(!a.is_null() && !b.is_null());
        assert_eq!(b.addr() % 4096, 0);

        // Leading gap between `a` and `b` should be usable for small allocations.
        let c = unsafe { heap.alloc(small) };
        assert!(!c.is_null());
        assert!(c.addr() > a.addr() && c.addr() < b.addr());

        unsafe {
            heap.dealloc(c, small);
            heap.dealloc(b, page);
            heap.dealloc(a, small);
        }
        assert_eq!(free_stats(&heap), (1, N));
    }

    #[test]
    fn zero_size_and_oom_and_reentrancy_handled_safely() {
        const N: usize = 8192;
        let heap = El0Heap::<N>::new();
        let z = Layout::from_size_align(0, 1).unwrap();
        let p = unsafe { heap.alloc(z) };
        assert!(!p.is_null());
        unsafe { heap.dealloc(p, z) };
        assert_eq!(free_stats(&heap), (1, N));

        let huge = Layout::from_size_align(N, 16).unwrap();
        assert!(unsafe { heap.alloc(huge) }.is_null());

        // Simulate re-entrancy: alloc must fail cleanly with null instead of UB.
        heap.in_use.store(true, Ordering::SeqCst);
        assert!(unsafe { heap.alloc(z) }.is_null());
        heap.in_use.store(false, Ordering::SeqCst);
        assert_eq!(free_stats(&heap), (1, N));
    }

    #[test]
    fn randomized_stress_no_overlap_no_corruption_full_reclaim() {
        const N: usize = 256 * 1024;
        let heap = El0Heap::<N>::new();
        let mut live: Vec<(*mut u8, Layout, u8)> = Vec::new();
        let mut rng: u64 = 0xDEAD_BEEF_CAFE_BABE;
        let mut next_rng = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        for step in 0..10_000u64 {
            let do_alloc = live.is_empty() || (live.len() < 64 && next_rng() % 3 != 0);
            if do_alloc {
                let align = 1usize << (next_rng() % 13); // 1 ..= 4096
                let size = (next_rng() as usize) % 4096;
                let layout = Layout::from_size_align(size, align).unwrap();
                let ptr = unsafe { heap.alloc(layout) };
                if !ptr.is_null() {
                    assert_eq!(ptr.addr() % align, 0);
                    let start = ptr.addr();
                    let end = start + size.max(1);
                    for &(op, ol, _) in &live {
                        let os = op.addr();
                        let oe = os + ol.size().max(1);
                        assert!(end <= os || oe <= start, "overlap detected");
                    }
                    let tag = (step & 0xFF) as u8;
                    if size > 0 {
                        unsafe { core::slice::from_raw_parts_mut(ptr, size).fill(tag) };
                    }
                    live.push((ptr, layout, tag));
                }
            } else {
                let idx = (next_rng() as usize) % live.len();
                let (ptr, layout, tag) = live.swap_remove(idx);
                if layout.size() > 0 {
                    let slice = unsafe { core::slice::from_raw_parts(ptr, layout.size()) };
                    assert!(slice.iter().all(|&b| b == tag), "memory corruption");
                }
                unsafe { heap.dealloc(ptr, layout) };
            }
        }

        for (ptr, layout, tag) in live.drain(..) {
            if layout.size() > 0 {
                let slice = unsafe { core::slice::from_raw_parts(ptr, layout.size()) };
                assert!(slice.iter().all(|&b| b == tag));
            }
            unsafe { heap.dealloc(ptr, layout) };
        }
        assert_eq!(free_stats(&heap), (1, N));
    }
}
