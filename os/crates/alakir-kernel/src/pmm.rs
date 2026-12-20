//! EL1 Physical Memory Manager (PMM) with dynamic RAM sizing (64 MiB .. 4 GiB),
//! disjoint contiguous and 4 KiB recycling zones, and a dynamically-placed per-frame
//! ownership state array (zero static `.bss` bloat, zero heap `alloc`).
//!
//! Locking discipline:
//! - `PMM` is strictly a **leaf** `SpinLock` (`SCHED_LOCK -> PMM_LOCK`).
//! - Never log (`UART_LOCK`) or acquire `SCHED_LOCK` while holding `PMM`.
//! - Frame zeroing always executes **outside** `PMM` so lock hold times stay O(1).

use alakir_syscall::{KERNEL_VMA_BASE, PhysAddr, VirtAddr};

use crate::spin::SpinLock;

pub const PAGE_SIZE: u64 = 4096;
pub const RAM_BASE: u64 = 0x4000_0000;
pub const MIN_RAM_SIZE: u64 = 128 * 1024 * 1024; // 128 MiB minimum bootable footprint
pub const DEFAULT_RAM_SIZE: u64 = 128 * 1024 * 1024; // 128 MiB fallback when no DTB/BootInfo
pub const MAX_RAM_SIZE: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB maximum (1,048,576 frames)

/// Dedicated 8 MiB contiguous zone (2,048 frames) reserved exclusively for DMA & SHM.
/// Kept disjoint from the 4 KiB recycling free list so 4 KiB churn can never fragment DMA.
pub const CONTIG_ZONE_PAGES: usize = 2048;
const CONTIG_BITMAP_WORDS: usize = CONTIG_ZONE_PAGES / 64;

const _: () = assert!(CONTIG_ZONE_PAGES.is_multiple_of(64));

const TAG_KERNEL: u8 = 0;
const TAG_FREE_4K: u8 = 1;
const TAG_FREE_CONTIG: u8 = 2;
const TAG_OWNED: u8 = 3;
const TAG_PAGE_TABLE: u8 = 4;
const TAG_SHM: u8 = 5;
const TAG_DMA: u8 = 6;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct FrameMeta {
    tag: u8,
    _pad: u8,
    owner_pid: u16,
}

impl FrameMeta {
    const fn new(tag: u8, owner_pid: u16) -> Self {
        Self {
            tag,
            _pad: 0,
            owner_pid,
        }
    }
}

struct PmmState {
    initialized: bool,
    ram_size: u64,
    total_frames: usize,
    contig_start_idx: usize,
    contig_free: usize,
    contig_bitmap: [u64; CONTIG_BITMAP_WORDS],
    zone_4k_start_idx: usize,
    zone_4k_total: usize,
    free_stack: *mut u32,
    free_top: usize,
    meta: *mut FrameMeta,
}

// Safety: `meta` and `free_stack` point to static kernel-owned physical RAM inside
// `[kernel_end_phys .. usable_start]` that is never freed or aliased outside `PMM.lock()`.
unsafe impl Send for PmmState {}

impl PmmState {
    const fn new() -> Self {
        Self {
            initialized: false,
            ram_size: DEFAULT_RAM_SIZE,
            total_frames: 0,
            contig_start_idx: 0,
            contig_free: 0,
            contig_bitmap: [0; CONTIG_BITMAP_WORDS],
            zone_4k_start_idx: 0,
            zone_4k_total: 0,
            free_stack: core::ptr::null_mut(),
            free_top: 0,
            meta: core::ptr::null_mut(),
        }
    }

    #[inline]
    fn idx_to_pa(idx: usize) -> PhysAddr {
        PhysAddr(RAM_BASE + (idx as u64) * PAGE_SIZE)
    }

    #[inline]
    fn pa_to_idx(&self, pa: PhysAddr) -> Option<usize> {
        let raw = pa.as_u64();
        if !pa.is_aligned(PAGE_SIZE) || !(RAM_BASE..RAM_BASE + self.ram_size).contains(&raw) {
            return None;
        }
        Some(((raw - RAM_BASE) / PAGE_SIZE) as usize)
    }

    #[inline]
    fn meta_at(&self, idx: usize) -> FrameMeta {
        assert!(idx < self.total_frames, "PMM meta index out of bounds");
        unsafe { *self.meta.add(idx) }
    }

    #[inline]
    fn set_meta(&mut self, idx: usize, val: FrameMeta) {
        assert!(idx < self.total_frames, "PMM meta index out of bounds");
        unsafe {
            *self.meta.add(idx) = val;
        }
    }

    #[inline]
    fn stack_get(&self, pos: usize) -> u32 {
        assert!(pos < self.total_frames, "PMM free_stack read out of bounds");
        unsafe { *self.free_stack.add(pos) }
    }

    #[inline]
    fn stack_set(&mut self, pos: usize, idx: u32) {
        assert!(pos < self.total_frames, "PMM free_stack write out of bounds");
        unsafe {
            *self.free_stack.add(pos) = idx;
        }
    }

    fn alloc_4k_raw(&mut self, tag: u8, owner_pid: u16) -> Option<PhysAddr> {
        debug_assert!(self.initialized);
        if self.free_top == 0 {
            return None;
        }
        self.free_top -= 1;
        let idx = self.stack_get(self.free_top) as usize;
        assert!(
            idx >= self.zone_4k_start_idx && idx < self.total_frames,
            "PMM free_stack index out of 4K zone"
        );
        assert!(
            self.meta_at(idx).tag == TAG_FREE_4K,
            "PMM free_stack corruption: popped non-Free4k frame"
        );
        self.set_meta(idx, FrameMeta::new(tag, owner_pid));
        Some(Self::idx_to_pa(idx))
    }

    fn alloc_contig_raw(&mut self, pages: usize, tag: u8) -> Option<PhysAddr> {
        debug_assert!(self.initialized);
        if pages == 0 || pages > self.contig_free {
            return None;
        }

        // First-fit contiguous run scan over the 2,048-page bitmap.
        let mut run_start = 0usize;
        let mut run_len = 0usize;
        for bit in 0..CONTIG_ZONE_PAGES {
            let word = bit / 64;
            let mask = 1u64 << (bit % 64);
            if self.contig_bitmap[word] & mask == 0 {
                if run_len == 0 {
                    run_start = bit;
                }
                run_len += 1;
                if run_len == pages {
                    for off in 0..pages {
                        let b = run_start + off;
                        self.contig_bitmap[b / 64] |= 1u64 << (b % 64);
                        let frame_idx = self.contig_start_idx + b;
                        assert!(
                            self.meta_at(frame_idx).tag == TAG_FREE_CONTIG,
                            "PMM contiguous bitmap/meta mismatch"
                        );
                        self.set_meta(frame_idx, FrameMeta::new(tag, 0));
                    }
                    self.contig_free -= pages;
                    return Some(Self::idx_to_pa(self.contig_start_idx + run_start));
                }
            } else {
                run_len = 0;
            }
        }
        None
    }

    fn try_free_owned_or_pt(&mut self, pa: PhysAddr, expected_pid: u16) -> Result<(), &'static str> {
        if !self.initialized {
            return Err("pmm not initialized");
        }
        if expected_pid == 0 {
            return Err("invalid owner_pid 0");
        }
        let idx = self.pa_to_idx(pa).ok_or("unaligned or out-of-RAM frame")?;
        if idx < self.zone_4k_start_idx {
            return Err("frame outside 4K recycling zone");
        }
        let m = self.meta_at(idx);
        match m.tag {
            TAG_OWNED | TAG_PAGE_TABLE => {}
            TAG_FREE_4K => return Err("double free of 4K frame"),
            TAG_KERNEL => return Err("attempted free of Kernel frame"),
            TAG_DMA => return Err("attempted free of DMA frame"),
            TAG_SHM => return Err("attempted free of SHM frame"),
            _ => return Err("attempted free of invalid frame tag"),
        }
        if m.owner_pid != expected_pid {
            return Err("frame owner_pid mismatch");
        }
        if self.free_top >= self.zone_4k_total {
            return Err("4K free stack overflow");
        }
        self.set_meta(idx, FrameMeta::new(TAG_FREE_4K, 0));
        let top = self.free_top;
        self.stack_set(top, idx as u32);
        self.free_top = top + 1;
        Ok(())
    }
}

static PMM: SpinLock<PmmState> = SpinLock::new(PmmState::new());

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

#[inline]
fn zero_frames(pa: PhysAddr, pages: usize) {
    let bytes = pages * (PAGE_SIZE as usize);
    unsafe {
        core::ptr::write_bytes(phys_to_virt(pa), 0, bytes);
    }
}

/// Initialize the dynamic two-zone physical frame allocator after the kernel image.
/// Places `meta` and `free_stack` directly after `free_start` (tagged `TAG_KERNEL`, never freed)
/// so PMM scales smoothly from 128 MiB to 4 GiB with zero static `.bss` bloat.
pub fn init(free_start: PhysAddr, detected_ram_size: u64) {
    assert!(
        detected_ram_size >= MIN_RAM_SIZE,
        "physical RAM {} MiB is below minimum {} MiB (refusing to fabricate RAM)",
        detected_ram_size / (1024 * 1024),
        MIN_RAM_SIZE / (1024 * 1024)
    );
    let ram_size = align_down(detected_ram_size.min(MAX_RAM_SIZE), PAGE_SIZE);
    let total_frames = (ram_size / PAGE_SIZE) as usize;
    let ram_end = RAM_BASE + ram_size;

    let meta_pa = align_up(free_start.as_u64(), PAGE_SIZE);
    let meta_bytes = align_up(
        (total_frames * core::mem::size_of::<FrameMeta>()) as u64,
        PAGE_SIZE,
    );
    let stack_pa = meta_pa.checked_add(meta_bytes).expect("PMM meta overflow");
    let stack_bytes = align_up(
        (total_frames * core::mem::size_of::<u32>()) as u64,
        PAGE_SIZE,
    );
    let usable_start = stack_pa
        .checked_add(stack_bytes)
        .expect("PMM stack overflow");

    assert!(
        meta_pa >= RAM_BASE && usable_start < ram_end,
        "free_start + PMM metadata out of physical RAM bounds"
    );

    let usable_start_idx = ((usable_start - RAM_BASE) / PAGE_SIZE) as usize;
    let contig_end = usable_start_idx + CONTIG_ZONE_PAGES;
    assert!(
        contig_end < total_frames,
        "insufficient RAM for PMM contiguous + 4K zones"
    );

    // Zero PMM metadata arrays (every frame `0..usable_start_idx` starts as `TAG_KERNEL`, pid 0).
    unsafe {
        core::ptr::write_bytes(phys_to_virt(PhysAddr(meta_pa)), 0, meta_bytes as usize);
        core::ptr::write_bytes(phys_to_virt(PhysAddr(stack_pa)), 0, stack_bytes as usize);
    }

    let mut st = PMM.lock();
    assert!(!st.initialized, "PMM::init called twice");
    st.ram_size = ram_size;
    st.total_frames = total_frames;
    st.meta = phys_to_virt(PhysAddr(meta_pa)) as *mut FrameMeta;
    st.free_stack = phys_to_virt(PhysAddr(stack_pa)) as *mut u32;
    st.contig_start_idx = usable_start_idx;
    st.contig_free = CONTIG_ZONE_PAGES;
    st.contig_bitmap = [0; CONTIG_BITMAP_WORDS];
    st.zone_4k_start_idx = contig_end;
    st.zone_4k_total = total_frames - contig_end;
    st.free_top = 0;

    for idx in usable_start_idx..contig_end {
        st.set_meta(idx, FrameMeta::new(TAG_FREE_CONTIG, 0));
    }
    // Push high-to-low so allocations pop lower physical addresses first.
    for idx in (contig_end..total_frames).rev() {
        st.set_meta(idx, FrameMeta::new(TAG_FREE_4K, 0));
        let top = st.free_top;
        st.stack_set(top, idx as u32);
        st.free_top = top + 1;
    }
    st.initialized = true;
}

/// Detected and active physical RAM size in bytes (`MIN_RAM_SIZE ..= MAX_RAM_SIZE`).
pub fn ram_size_bytes() -> u64 {
    PMM.lock().ram_size
}

/// Allocate one zeroed 4 KiB frame permanently owned by the kernel (TTBR1 tables, EL1 stacks).
/// Decrements `zone_4k_total` so `total_4k_frames()` tracks the exact EL0-allocatable 4K pool.
pub fn alloc_kernel_zeroed() -> Option<PhysAddr> {
    let pa = {
        let mut st = PMM.lock();
        let pa = st.alloc_4k_raw(TAG_KERNEL, 0)?;
        st.zone_4k_total = st.zone_4k_total.saturating_sub(1);
        pa
    };
    zero_frames(pa, 1);
    Some(pa)
}

/// Allocate one zeroed 4 KiB private data/code/stack frame owned by EL0 `owner_pid`.
pub fn alloc_owned_zeroed(owner_pid: u16) -> Option<PhysAddr> {
    assert!(owner_pid != 0, "alloc_owned_zeroed requires non-zero pid");
    let pa = PMM.lock().alloc_4k_raw(TAG_OWNED, owner_pid)?;
    zero_frames(pa, 1);
    Some(pa)
}

/// Allocate one zeroed 4 KiB L1/L2/L3 page-table frame owned by EL0 `owner_pid`.
pub fn alloc_pt_zeroed(owner_pid: u16) -> Option<PhysAddr> {
    assert!(owner_pid != 0, "alloc_pt_zeroed requires non-zero pid");
    let pa = PMM.lock().alloc_4k_raw(TAG_PAGE_TABLE, owner_pid)?;
    zero_frames(pa, 1);
    Some(pa)
}

/// Allocate `pages` contiguous zeroed DMA frames from the dedicated contiguous zone.
/// DMA frames are NEVER recycled without an SMMU/IOMMU.
pub fn alloc_contiguous_dma_zeroed(pages: usize) -> Option<PhysAddr> {
    let pa = PMM.lock().alloc_contig_raw(pages, TAG_DMA)?;
    zero_frames(pa, pages);
    Some(pa)
}

/// Allocate `pages` contiguous zeroed SHM frames from the dedicated contiguous zone.
pub fn alloc_contiguous_shm_zeroed(pages: usize) -> Option<PhysAddr> {
    let pa = PMM.lock().alloc_contig_raw(pages, TAG_SHM)?;
    zero_frames(pa, pages);
    Some(pa)
}

/// Checked variant of `free_owned_or_pt` returning `Err` on ownership/state violations.
pub fn try_free_owned_or_pt(pa: PhysAddr, expected_pid: u16) -> Result<(), &'static str> {
    PMM.lock().try_free_owned_or_pt(pa, expected_pid)
}

/// Return a reclaimed `Owned` or `PageTable` frame to the 4 KiB recycling free list.
/// Panics immediately on double-free, wrong `expected_pid`, or invalid frame state.
pub fn free_owned_or_pt(pa: PhysAddr, expected_pid: u16) {
    if let Err(reason) = try_free_owned_or_pt(pa, expected_pid) {
        panic!(
            "PMM invalid free (pa={:#x}, expected_pid={}): {}",
            pa.as_u64(),
            expected_pid,
            reason
        );
    }
}

/// Current number of free 4 KiB frames in the recycling zone (exact leak-detection oracle).
pub fn free_4k_frames() -> usize {
    PMM.lock().free_top
}

/// Total capacity of the 4 KiB recycling zone in frames.
pub fn total_4k_frames() -> usize {
    PMM.lock().zone_4k_total
}

/// Current number of free 4 KiB frames in the dedicated contiguous DMA/SHM zone.
pub fn free_contig_frames() -> usize {
    PMM.lock().contig_free
}

/// Boot-time negative self-tests proving frame ownership enforcement and zero-leak recycling.
pub fn run_self_tests() {
    let base_4k = free_4k_frames();
    let base_contig = free_contig_frames();
    let (contig_sample_pa, meta_sample_pa) = {
        let st = PMM.lock();
        (
            PmmState::idx_to_pa(st.contig_start_idx),
            virt_to_phys(VirtAddr(st.meta as u64)),
        )
    };

    let f_owned = alloc_owned_zeroed(999).expect("pmm self-test alloc_owned");
    let f_pt = alloc_pt_zeroed(999).expect("pmm self-test alloc_pt");
    assert_eq!(free_4k_frames(), base_4k - 2);

    // Negative checks: wrong PID, Kernel frame, PMM metadata frame, Contig zone frame, unaligned PA.
    assert!(try_free_owned_or_pt(f_owned, 998).is_err());
    assert!(try_free_owned_or_pt(PhysAddr(RAM_BASE), 999).is_err());
    assert!(try_free_owned_or_pt(meta_sample_pa, 999).is_err());
    assert!(try_free_owned_or_pt(contig_sample_pa, 999).is_err());
    assert!(try_free_owned_or_pt(PhysAddr(f_owned.as_u64() + 16), 999).is_err());
    assert_eq!(free_4k_frames(), base_4k - 2);

    // Valid frees restore exact baseline.
    free_owned_or_pt(f_owned, 999);
    free_owned_or_pt(f_pt, 999);
    assert_eq!(free_4k_frames(), base_4k);
    assert_eq!(free_contig_frames(), base_contig);

    // Double-free is strictly rejected without mutating free count.
    assert!(try_free_owned_or_pt(f_owned, 999).is_err());
    assert!(try_free_owned_or_pt(f_pt, 999).is_err());
    assert_eq!(free_4k_frames(), base_4k);
}
