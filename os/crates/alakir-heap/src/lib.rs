#![no_std]

//! Minimal first-fit coalescing free-list `#[global_allocator]` over a static EL0 arena.
//!
//! - Zero external dependencies; usable in both bare-metal `aarch64-unknown-none` EL0 binaries
//!   and host `cargo test` suites.
//! - Strict-provenance pointer arithmetic (`base.add(off)` / `offset_from`) with zero `usize -> ptr` casts.
//! - Guarded by an `AtomicBool` re-entrancy lock so re-entrant calls can never alias `&mut FreeListState`.
//! - Splits both leading alignment padding and trailing slack (`>= size_of::<FreeNode>()`) back onto the free list.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr;
use core::sync::atomic::{AtomicBool, Ordering};

const HEADER_ALIGN: usize = 16;

#[repr(C, align(16))]
struct FreeNode {
    size: usize, // Total block size in bytes, including this FreeNode header
    next: *mut FreeNode,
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
    head: *mut FreeNode,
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
            state: UnsafeCell::new(FreeListState {
                initialized: false,
                head: ptr::null_mut(),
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

    #[inline]
    unsafe fn node_offset(&self, node: *mut FreeNode) -> usize {
        unsafe { node.cast::<u8>().offset_from(self.arena_base()) as usize }
    }

    unsafe fn ensure_init(&self, state: &mut FreeListState) {
        if !state.initialized {
            let start = unsafe { self.node_at(0) };
            unsafe {
                (*start).size = N;
                (*start).next = ptr::null_mut();
            }
            state.head = start;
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
            (*node).next = ptr::null_mut();
        }

        // Insert sorted by arena offset and coalesce adjacent free blocks.
        let mut prev: *mut FreeNode = ptr::null_mut();
        let mut cur = state.head;
        while !cur.is_null() && unsafe { self.node_offset(cur) } < start_off {
            prev = cur;
            cur = unsafe { (*cur).next };
        }

        unsafe { (*node).next = cur };
        if prev.is_null() {
            state.head = node;
        } else {
            unsafe { (*prev).next = node };
        }

        // Coalesce with next block.
        if !cur.is_null() && start_off + size == unsafe { self.node_offset(cur) } {
            unsafe {
                (*node).size += (*cur).size;
                (*node).next = (*cur).next;
            }
        }

        // Coalesce with previous block.
        if !prev.is_null() {
            let prev_end = unsafe { self.node_offset(prev) + (*prev).size };
            if prev_end == start_off {
                unsafe {
                    (*prev).size += (*node).size;
                    (*prev).next = (*node).next;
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
        let base_addr = self.arena_base() as usize;

        let mut prev: *mut FreeNode = ptr::null_mut();
        let mut cur = state.head;

        while !cur.is_null() {
            let blk_off = unsafe { self.node_offset(cur) };
            let blk_size = unsafe { (*cur).size };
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
                let next = unsafe { (*cur).next };
                let hdr_off = payload_off - hdr_size;
                let lead_pad = hdr_off - blk_off;

                // Split leading alignment padding back onto the free list if large enough.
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
                if prev.is_null() {
                    state.head = next;
                } else {
                    unsafe { (*prev).next = next };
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
            cur = unsafe { (*cur).next };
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
        let hdr = unsafe { ptr.sub(hdr_size).cast::<AllocHeader>() };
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
        while !cur.is_null() {
            blocks += 1;
            total += unsafe { (*cur).size };
            cur = unsafe { (*cur).next };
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

        // Free middle (neither), then left (coalesce next), then right (coalesce both -> 1 block).
        unsafe {
            heap.dealloc(p2, l);
            heap.dealloc(p1, l);
            heap.dealloc(p3, l);
        }
        assert_eq!(free_stats(&heap), (1, N));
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
        assert_eq!((b as usize) % 4096, 0);

        // Leading gap between `a` and `b` should be usable for small allocations.
        let c = unsafe { heap.alloc(small) };
        assert!(!c.is_null());
        assert!((c as usize) > (a as usize) && (c as usize) < (b as usize));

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
                    assert_eq!((ptr as usize) % align, 0);
                    let start = ptr as usize;
                    let end = start + size.max(1);
                    for &(op, ol, _) in &live {
                        let os = op as usize;
                        let oe = os + ol.size().max(1);
                        assert!(end <= os || oe <= start, "overlap detected");
                    }
                    let tag = (step & 0xFF) as u8;
                    unsafe { core::ptr::write_bytes(ptr, tag, size) };
                    live.push((ptr, layout, tag));
                }
            } else {
                let idx = (next_rng() as usize) % live.len();
                let (ptr, layout, tag) = live.swap_remove(idx);
                let slice = unsafe { core::slice::from_raw_parts(ptr, layout.size()) };
                assert!(slice.iter().all(|&b| b == tag), "memory corruption");
                unsafe { heap.dealloc(ptr, layout) };
            }
        }

        for (ptr, layout, tag) in live.drain(..) {
            let slice = unsafe { core::slice::from_raw_parts(ptr, layout.size()) };
            assert!(slice.iter().all(|&b| b == tag));
            unsafe { heap.dealloc(ptr, layout) };
        }
        assert_eq!(free_stats(&heap), (1, N));
    }
}
