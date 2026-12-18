//! Minimal first-fit coalescing free-list `#[global_allocator]` over a static 4 MiB EL0 arena.
//! Single-threaded EL0 process; zero external dependencies.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr;

const HEAP_BYTES: usize = 4 * 1024 * 1024;
const HEADER_ALIGN: usize = 16;

#[repr(C, align(16))]
struct FreeNode {
    size: usize, // Total block size including this FreeNode header
    next: *mut FreeNode,
}

#[repr(C, align(16))]
struct AllocHeader {
    block_start: usize,
    block_size: usize,
}

#[repr(C, align(4096))]
struct Arena([u8; HEAP_BYTES]);

struct FreeListState {
    initialized: bool,
    head: *mut FreeNode,
}

pub struct El0Heap {
    state: UnsafeCell<FreeListState>,
    arena: UnsafeCell<Arena>,
}

unsafe impl Sync for El0Heap {}

impl El0Heap {
    pub const fn new() -> Self {
        Self {
            state: UnsafeCell::new(FreeListState {
                initialized: false,
                head: ptr::null_mut(),
            }),
            arena: UnsafeCell::new(Arena([0; HEAP_BYTES])),
        }
    }

    unsafe fn ensure_init(&self, state: &mut FreeListState) {
        if !state.initialized {
            let start = self.arena.get() as *mut FreeNode;
            unsafe {
                (*start).size = HEAP_BYTES;
                (*start).next = ptr::null_mut();
            }
            state.head = start;
            state.initialized = true;
        }
    }

    unsafe fn insert_free(&self, state: &mut FreeListState, start: usize, size: usize) {
        let node = start as *mut FreeNode;
        unsafe {
            (*node).size = size;
            (*node).next = ptr::null_mut();
        }

        // Insert sorted by address and coalesce adjacent free blocks.
        let mut prev: *mut FreeNode = ptr::null_mut();
        let mut cur = state.head;
        while !cur.is_null() && (cur as usize) < start {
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
        if !cur.is_null() && start + size == cur as usize {
            unsafe {
                (*node).size += (*cur).size;
                (*node).next = (*cur).next;
            }
        }

        // Coalesce with prev block.
        if !prev.is_null() {
            let prev_end = (prev as usize) + unsafe { (*prev).size };
            if prev_end == start {
                unsafe {
                    (*prev).size += (*node).size;
                    (*prev).next = (*node).next;
                }
            }
        }
    }
}

#[inline]
const fn align_up(v: usize, align: usize) -> Option<usize> {
    match v.checked_add(align - 1) {
        Some(x) => Some(x & !(align - 1)),
        None => None,
    }
}

unsafe impl GlobalAlloc for El0Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let state = unsafe { &mut *self.state.get() };
        unsafe { self.ensure_init(state) };

        let align = layout.align().max(HEADER_ALIGN);
        let size = layout.size().max(1);
        let hdr_size = core::mem::size_of::<AllocHeader>();
        let min_free = core::mem::size_of::<FreeNode>();

        let mut prev: *mut FreeNode = ptr::null_mut();
        let mut cur = state.head;

        while !cur.is_null() {
            let blk_start = cur as usize;
            let blk_size = unsafe { (*cur).size };
            let blk_end = blk_start + blk_size;

            // Place AllocHeader immediately before the aligned payload pointer.
            let Some(payload) = blk_start
                .checked_add(hdr_size)
                .and_then(|v| align_up(v, align))
            else {
                return ptr::null_mut();
            };
            let Some(payload_end) = payload.checked_add(size).and_then(|v| align_up(v, HEADER_ALIGN))
            else {
                return ptr::null_mut();
            };

            if payload_end <= blk_end {
                let next = unsafe { (*cur).next };
                let rem = blk_end - payload_end;

                let alloc_size = if rem >= min_free {
                    let rem_node = payload_end as *mut FreeNode;
                    unsafe {
                        (*rem_node).size = rem;
                        (*rem_node).next = next;
                    }
                    if prev.is_null() {
                        state.head = rem_node;
                    } else {
                        unsafe { (*prev).next = rem_node };
                    }
                    payload_end - blk_start
                } else {
                    if prev.is_null() {
                        state.head = next;
                    } else {
                        unsafe { (*prev).next = next };
                    }
                    blk_size
                };

                let hdr = (payload - hdr_size) as *mut AllocHeader;
                unsafe {
                    (*hdr).block_start = blk_start;
                    (*hdr).block_size = alloc_size;
                }
                return payload as *mut u8;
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
        let state = unsafe { &mut *self.state.get() };
        let hdr_size = core::mem::size_of::<AllocHeader>();
        let hdr = (ptr as usize - hdr_size) as *const AllocHeader;
        let (blk_start, blk_size) = unsafe { ((*hdr).block_start, (*hdr).block_size) };
        unsafe { self.insert_free(state, blk_start, blk_size) };
    }
}
