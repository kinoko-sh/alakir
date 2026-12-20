//! Minimal zero-`alloc`, zero-`.bss`-bloat VirtIO 1.0 GPU (`1af4:1050`) 2D text console (640x480, 80x48).
//!
//! Gives headless KVM/QEMU cloud VMs without serial console access (such as Hetzner Cloud CAX21
//! VNC) a live EL1/EL0 text console AND crimson panic screen using 5 standard VirtIO-GPU 2D
//! `controlq` commands (OASIS VirtIO 1.2 §5.7):
//! - DMA ring (`1` page) and 640x480 framebuffer (`300` pages) are dynamically allocated from the
//!   PMM contiguous DMA zone ONLY when a `virtio-gpu-pci` device is present (0 bytes `.bss` cost
//!   when absent).
//! - Backed by a compact `80x48` (3,840 B) text cell grid so bursts & scrolls never copy 1.2 MiB
//!   per newline; `flush_screen()` rasterizes and transfers ONLY the dirty character-row strip.
//! - Uses explicit unsigned non-writeback ARM64 MMIO (`crate::mmio`), full `dmb sy` / `dsb sy`
//!   DMA ordering barriers, `timer::uptime_ms()` deadlines, and fail-closed hardware quiesce on
//!   any error or timeout.

use core::mem::offset_of;
use core::sync::atomic::{AtomicBool, Ordering};

use alakir_syscall::PhysAddr;

use crate::cap::KernelCap;
use crate::mmio::{self, dmb_sy, dsb_sy};
use crate::pci;
use crate::pmm::{self, phys_to_virt};
use crate::spin::SpinLock;
use crate::timer;

pub const VIRTIO_PCI_DEV_GPU: u16 = 0x1050;

const FB_W: usize = 640;
const FB_H: usize = 480;
const FB_PIXELS: usize = FB_W * FB_H;
const FB_BYTES: usize = FB_PIXELS * 4;
const FB_PAGES: usize = FB_BYTES / 4096;
const _: () = assert!(FB_BYTES.is_multiple_of(4096));

const CHAR_W: usize = 8;
const CHAR_H: usize = 10;
const COLS: usize = FB_W / CHAR_W; // 80
const ROWS: usize = FB_H / CHAR_H; // 48

// VirtIO 1.2 status & feature bits
const STATUS_ACK: u8 = 1;
const STATUS_DRIVER: u8 = 2;
const STATUS_DRIVER_OK: u8 = 4;
const STATUS_FEATURES_OK: u8 = 8;
const VIRTIO_F_VERSION_1_WORD1: u32 = 1 << 0;

// VirtIO 1.2 §5.7 GPU 2D command constants
const VIRTIO_GPU_CMD_RESOURCE_CREATE_2D: u32 = 0x0101;
const VIRTIO_GPU_CMD_SET_SCANOUT: u32 = 0x0103;
const VIRTIO_GPU_CMD_RESOURCE_FLUSH: u32 = 0x0104;
const VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D: u32 = 0x0105;
const VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING: u32 = 0x0106;
const VIRTIO_GPU_RESP_OK_NODATA: u32 = 0x1100;
const VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM: u32 = 2;
const RESOURCE_ID: u32 = 1;

const GPU_CMD_TIMEOUT_MS: u64 = 250;
const GPU_CMD_MAX_POLL_ITERS: u32 = 10_000_000;

const BG_COLOR: u32 = 0x0010_141C; // Deep slate background
const FG_COLOR: u32 = 0x00E6_EDF3; // Crisp off-white text
const PANIC_BG: u32 = 0x0058_111A; // Deep crimson panic screen

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct VqDesc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
struct VqAvail {
    flags: u16,
    idx: u16,
    ring: [u16; 8],
    used_event: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VqUsedElem {
    id: u32,
    len: u32,
}

#[repr(C)]
struct VqUsed {
    flags: u16,
    idx: u16,
    ring: [VqUsedElem; 8],
    avail_event: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct GpuCtrlHdr {
    typ: u32,
    flags: u32,
    fence_id: u64,
    ctx_id: u32,
    ring_idx: u8,
    pad: [u8; 3],
}

impl GpuCtrlHdr {
    const fn new(typ: u32) -> Self {
        Self {
            typ,
            flags: 0,
            fence_id: 0,
            ctx_id: 0,
            ring_idx: 0,
            pad: [0; 3],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct GpuRect {
    x: u32,
    y: u32,
    width: u32,
    height: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CmdCreate2d {
    hdr: GpuCtrlHdr,
    resource_id: u32,
    format: u32,
    width: u32,
    height: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CmdAttachBacking {
    hdr: GpuCtrlHdr,
    resource_id: u32,
    nr_entries: u32,
    addr: u64,
    length: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CmdSetScanout {
    hdr: GpuCtrlHdr,
    r: GpuRect,
    scanout_id: u32,
    resource_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CmdTransfer2d {
    hdr: GpuCtrlHdr,
    r: GpuRect,
    offset: u64,
    resource_id: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CmdFlush {
    hdr: GpuCtrlHdr,
    r: GpuRect,
    resource_id: u32,
    padding: u32,
}

#[repr(C, align(4096))]
struct GpuDma {
    descs: [VqDesc; 8],
    avail: VqAvail,
    _pad0: [u8; 64],
    used: VqUsed,
    _pad1: [u8; 64],
    req_buf: [u8; 128],
    _pad2: [u8; 64],
    resp_buf: [u8; 64],
}

const _: () = assert!(core::mem::size_of::<GpuDma>() <= 4096);

struct GpuState {
    active: bool,
    pci_bdf: u16,
    bar_bytes: u64,
    common: usize,
    notify: usize,
    notify_off: u16,
    notify_mult: u32,
    q_notify_off: u16,
    dma: *mut GpuDma,
    dma_pa: PhysAddr,
    fb: *mut u32,
    fb_pa: PhysAddr,
    avail_idx: u16,
    used_idx: u16,
    col: usize,
    row: usize,
    bg: u32,
    cells: [[u8; COLS]; ROWS],
    dirty_row_lo: usize,
    dirty_row_hi: usize,
}

// Safety: `dma` and `fb` point to kernel-owned PMM contiguous DMA pages exclusively accessed
// under `GPU_LOCK` (never freed without an SMMU/IOMMU).
unsafe impl Send for GpuState {}

static GPU_ACTIVE: AtomicBool = AtomicBool::new(false);
static GPU_LOCK: SpinLock<GpuState> = SpinLock::new(GpuState {
    active: false,
    pci_bdf: 0,
    bar_bytes: 0,
    common: 0,
    notify: 0,
    notify_off: 0,
    notify_mult: 0,
    q_notify_off: 0,
    dma: core::ptr::null_mut(),
    dma_pa: PhysAddr(0),
    fb: core::ptr::null_mut(),
    fb_pa: PhysAddr(0),
    avail_idx: 0,
    used_idx: 0,
    col: 0,
    row: 0,
    bg: BG_COLOR,
    cells: [[b' '; COLS]; ROWS],
    dirty_row_lo: ROWS,
    dirty_row_hi: 0,
});

#[inline(always)]
fn c_r8(common: usize, off: usize) -> u8 {
    unsafe { mmio::r8(common + off) }
}
#[inline(always)]
fn c_w8(common: usize, off: usize, v: u8) {
    unsafe { mmio::w8(common + off, v) }
}
#[inline(always)]
fn c_r16(common: usize, off: usize) -> u16 {
    unsafe { mmio::r16(common + off) }
}
#[inline(always)]
fn c_w16(common: usize, off: usize, v: u16) {
    unsafe { mmio::w16(common + off, v) }
}
#[inline(always)]
fn c_r32(common: usize, off: usize) -> u32 {
    unsafe { mmio::r32(common + off) }
}
#[inline(always)]
fn c_w32(common: usize, off: usize, v: u32) {
    unsafe { mmio::w32(common + off, v) }
}
#[inline(always)]
fn c_w64(common: usize, off: usize, v: u64) {
    c_w32(common, off, v as u32);
    c_w32(common, off + 4, (v >> 32) as u32);
}

fn reset_and_quiesce_hw(common: usize, pci_bdf: u16) {
    if common != 0 {
        c_w8(common, 0x14, 0);
        for _ in 0..100_000 {
            if c_r8(common, 0x14) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        dsb_sy();
    }
    pci::disable_bus_master(pci_bdf);
}

impl GpuState {
    fn disable_hardware(&mut self) {
        self.active = false;
        GPU_ACTIVE.store(false, Ordering::Release);
        reset_and_quiesce_hw(self.common, self.pci_bdf);
    }

    fn reset_and_setup_hw(&mut self) -> bool {
        if self.common == 0 || self.dma.is_null() || self.fb.is_null() {
            return false;
        }
        let common = self.common;
        // Reset -> ACKNOWLEDGE -> DRIVER (VirtIO 1.2 §3.1.1)
        c_w8(common, 0x14, 0);
        let mut reset_ok = false;
        for _ in 0..100_000 {
            if c_r8(common, 0x14) == 0 {
                reset_ok = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !reset_ok {
            return false;
        }
        dsb_sy();
        c_w8(common, 0x14, STATUS_ACK);
        c_w8(common, 0x14, STATUS_ACK | STATUS_DRIVER);

        // Verify at least 1 queue (`controlq = 0`) and mandatory `VIRTIO_F_VERSION_1`.
        if c_r16(common, 0x12) < 1 {
            return false;
        }
        c_w32(common, 0x00, 1);
        if (c_r32(common, 0x04) & VIRTIO_F_VERSION_1_WORD1) == 0 {
            return false;
        }
        c_w32(common, 0x08, 0);
        c_w32(common, 0x0C, 0);
        c_w32(common, 0x08, 1);
        c_w32(common, 0x0C, VIRTIO_F_VERSION_1_WORD1);
        c_w8(common, 0x14, STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK);
        if (c_r8(common, 0x14) & STATUS_FEATURES_OK) == 0 {
            return false;
        }

        // Zero DMA page while device is reset (no active DMA) and disable queue interrupts.
        unsafe {
            core::ptr::write_bytes(self.dma.cast::<u8>(), 0, 4096);
            core::ptr::write_volatile(&raw mut (*self.dma).avail.flags, 1u16);
        }

        c_w16(common, 0x16, 0); // controlq = 0
        if c_r16(common, 0x18) < 8 {
            return false;
        }
        let q_notify_off = c_r16(common, 0x1E);
        let notify_end = (self.notify_off as u64)
            .checked_add((q_notify_off as u64).saturating_mul(self.notify_mult as u64))
            .and_then(|o| o.checked_add(2));
        if notify_end.is_none_or(|e| e > self.bar_bytes) {
            return false;
        }
        self.q_notify_off = q_notify_off;

        let dma_pa = self.dma_pa.as_u64();
        let descs_pa = dma_pa + offset_of!(GpuDma, descs) as u64;
        let avail_pa = dma_pa + offset_of!(GpuDma, avail) as u64;
        let used_pa = dma_pa + offset_of!(GpuDma, used) as u64;

        c_w16(common, 0x18, 8);
        c_w64(common, 0x20, descs_pa);
        c_w64(common, 0x28, avail_pa);
        c_w64(common, 0x30, used_pa);
        dsb_sy();
        c_w16(common, 0x1C, 1); // queue_enable
        c_w8(
            common,
            0x14,
            STATUS_ACK | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK,
        );

        self.avail_idx = 0;
        self.used_idx = 0;
        self.active = true;

        let create = CmdCreate2d {
            hdr: GpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_CREATE_2D),
            resource_id: RESOURCE_ID,
            format: VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
            width: FB_W as u32,
            height: FB_H as u32,
        };
        let attach = CmdAttachBacking {
            hdr: GpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING),
            resource_id: RESOURCE_ID,
            nr_entries: 1,
            addr: self.fb_pa.as_u64(),
            length: FB_BYTES as u32,
            padding: 0,
        };
        let scanout = CmdSetScanout {
            hdr: GpuCtrlHdr::new(VIRTIO_GPU_CMD_SET_SCANOUT),
            r: GpuRect {
                x: 0,
                y: 0,
                width: FB_W as u32,
                height: FB_H as u32,
            },
            scanout_id: 0,
            resource_id: RESOURCE_ID,
        };
        self.send_cmd(&create) && self.send_cmd(&attach) && self.send_cmd(&scanout)
    }

    fn send_cmd<T: Copy>(&mut self, cmd: &T) -> bool {
        if !self.active || self.dma.is_null() {
            return false;
        }
        let len = core::mem::size_of::<T>();
        if len > 128 {
            return false;
        }
        let dma = self.dma;
        let dma_pa = self.dma_pa.as_u64();
        let req_pa = dma_pa + offset_of!(GpuDma, req_buf) as u64;
        let resp_pa = dma_pa + offset_of!(GpuDma, resp_buf) as u64;
        unsafe {
            core::ptr::copy_nonoverlapping(
                (cmd as *const T) as *const u8,
                (&raw mut (*dma).req_buf) as *mut u8,
                len,
            );
            core::ptr::write_bytes((&raw mut (*dma).resp_buf) as *mut u8, 0, 64);
            core::ptr::write_volatile(
                &raw mut (*dma).descs[0],
                VqDesc {
                    addr: req_pa,
                    len: len as u32,
                    flags: 1, // NEXT
                    next: 1,
                },
            );
            core::ptr::write_volatile(
                &raw mut (*dma).descs[1],
                VqDesc {
                    addr: resp_pa,
                    len: 24, // sizeof(GpuCtrlHdr)
                    flags: 2, // WRITE
                    next: 0,
                },
            );
            let slot = (self.avail_idx as usize) % 8;
            core::ptr::write_volatile(&raw mut (*dma).avail.ring[slot], 0);
            dmb_sy();
            self.avail_idx = self.avail_idx.wrapping_add(1);
            core::ptr::write_volatile(&raw mut (*dma).avail.idx, self.avail_idx);
        }
        // Order Normal-RAM `avail.idx` store strictly before Device-MMIO doorbell store.
        dsb_sy();
        let n_off = (self.q_notify_off as usize) * (self.notify_mult as usize);
        unsafe { mmio::w16(self.notify + n_off, 0) };

        let deadline_ms = timer::uptime_ms().saturating_add(GPU_CMD_TIMEOUT_MS);
        let mut completed = false;
        let mut iters = 0u32;
        loop {
            let hw_used = unsafe { core::ptr::read_volatile(&raw const (*dma).used.idx) };
            if hw_used != self.used_idx {
                completed = true;
                break;
            }
            iters = iters.saturating_add(1);
            if timer::uptime_ms() >= deadline_ms || iters >= GPU_CMD_MAX_POLL_ITERS {
                break;
            }
            core::hint::spin_loop();
        }
        if !completed {
            self.disable_hardware();
            return false;
        }
        dmb_sy();
        let used_slot = (self.used_idx as usize) % 8;
        let elem = unsafe { core::ptr::read_volatile(&raw const (*dma).used.ring[used_slot]) };
        self.used_idx = self.used_idx.wrapping_add(1);
        if elem.id != 0 || elem.len < 24 {
            self.disable_hardware();
            return false;
        }
        let resp_typ = unsafe {
            u32::from_le_bytes([
                core::ptr::read_volatile(&raw const (*dma).resp_buf[0]),
                core::ptr::read_volatile(&raw const (*dma).resp_buf[1]),
                core::ptr::read_volatile(&raw const (*dma).resp_buf[2]),
                core::ptr::read_volatile(&raw const (*dma).resp_buf[3]),
            ])
        };
        if resp_typ != VIRTIO_GPU_RESP_OK_NODATA {
            self.disable_hardware();
            return false;
        }
        true
    }

    #[inline]
    fn mark_dirty_rows(&mut self, lo: usize, hi: usize) {
        if lo < self.dirty_row_lo {
            self.dirty_row_lo = lo;
        }
        if hi > self.dirty_row_hi {
            self.dirty_row_hi = hi.min(ROWS);
        }
    }

    fn clear(&mut self, color: u32) {
        self.bg = color;
        self.col = 0;
        self.row = 0;
        for row in &mut self.cells {
            row.fill(b' ');
        }
        self.dirty_row_lo = 0;
        self.dirty_row_hi = ROWS;
    }

    fn scroll_up(&mut self) {
        self.cells.copy_within(1..ROWS, 0);
        self.cells[ROWS - 1].fill(b' ');
        self.dirty_row_lo = 0;
        self.dirty_row_hi = ROWS;
    }

    fn put_char(&mut self, b: u8) {
        if !self.active {
            return;
        }
        if b == b'\r' {
            return;
        }
        if b == b'\n' {
            self.col = 0;
            self.row += 1;
            if self.row >= ROWS {
                self.scroll_up();
                self.row = ROWS - 1;
            }
            return;
        }
        if b == b'\t' {
            let spaces = 4 - (self.col & 3);
            for _ in 0..spaces {
                self.put_char(b' ');
            }
            return;
        }
        if self.col >= COLS {
            self.col = 0;
            self.row += 1;
            if self.row >= ROWS {
                self.scroll_up();
                self.row = ROWS - 1;
            }
        }
        self.cells[self.row][self.col] = b;
        self.mark_dirty_rows(self.row, self.row + 1);
        self.col += 1;
    }

    fn rasterize_dirty_rows(&self, r0: usize, r1: usize) {
        if self.fb.is_null() {
            return;
        }
        let fb = self.fb;
        let bg = self.bg;
        for row in r0..r1 {
            let base_y = row * CHAR_H;
            // Clear entire character row band to background first (fast linear write).
            let start_px = base_y * FB_W;
            let count_px = CHAR_H * FB_W;
            unsafe {
                for px in 0..count_px {
                    *fb.add(start_px + px) = bg;
                }
            }
            let line = &self.cells[row];
            for (col, &ch) in line.iter().enumerate() {
                if ch == b' ' {
                    continue;
                }
                let glyph = glyph_5x7(ch);
                let base_x = col * CHAR_W;
                unsafe {
                    for (gy, &bits) in glyph.iter().enumerate() {
                        if bits == 0 {
                            continue;
                        }
                        let py = (base_y + gy + 1) * FB_W + base_x + 1;
                        for gx in 0..5usize {
                            if (bits & (1u8 << (4 - gx))) != 0 {
                                *fb.add(py + gx) = FG_COLOR;
                            }
                        }
                    }
                }
            }
        }
    }

    fn flush_screen(&mut self) {
        if !self.active || self.dirty_row_lo >= self.dirty_row_hi {
            return;
        }
        let r0 = self.dirty_row_lo;
        let r1 = self.dirty_row_hi.min(ROWS);
        self.rasterize_dirty_rows(r0, r1);
        // Ensure framebuffer pixel stores are visible to VirtIO-GPU host DMA before TRANSFER_TO_HOST_2D.
        dmb_sy();
        let rect = GpuRect {
            x: 0,
            y: (r0 * CHAR_H) as u32,
            width: FB_W as u32,
            height: ((r1 - r0) * CHAR_H) as u32,
        };
        let xfer = CmdTransfer2d {
            hdr: GpuCtrlHdr::new(VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D),
            r: rect,
            offset: ((r0 * CHAR_H) * FB_W * 4) as u64,
            resource_id: RESOURCE_ID,
            padding: 0,
        };
        if !self.send_cmd(&xfer) {
            return;
        }
        let fl = CmdFlush {
            hdr: GpuCtrlHdr::new(VIRTIO_GPU_CMD_RESOURCE_FLUSH),
            r: rect,
            resource_id: RESOURCE_ID,
            padding: 0,
        };
        if !self.send_cmd(&fl) {
            return;
        }
        self.dirty_row_lo = ROWS;
        self.dirty_row_hi = 0;
    }
}

pub fn is_active() -> bool {
    GPU_ACTIVE.load(Ordering::Acquire)
}

/// Quiesce VirtIO-GPU cleanly before `psci::system_off()` on graceful shutdown.
pub fn quiesce() {
    GPU_ACTIVE.store(false, Ordering::Release);
    let mut st = GPU_LOCK.lock();
    if st.active || st.common != 0 {
        st.disable_hardware();
        st.common = 0;
    }
}

/// Initialize the VirtIO 1.0 GPU 2D console if `gpu_cap` was discovered on PCIe buses `0..15`.
/// Returns `Some(bar_paddr)` on success; fails closed (reset + disable PCI Bus Master) on any error.
pub fn init(gpu_cap: Option<KernelCap>) -> Option<u64> {
    let Some(KernelCap::Mmio {
        paddr,
        pages,
        pci_bdf,
        device_id,
        layout,
    }) = gpu_cap
    else {
        return None;
    };
    if device_id != VIRTIO_PCI_DEV_GPU {
        pci::disable_bus_master(pci_bdf);
        return None;
    }
    let bar_bytes = (pages as u64) * 4096;
    if (layout.common_off as u64)
        .checked_add(0x38)
        .is_none_or(|e| e > bar_bytes)
    {
        pci::disable_bus_master(pci_bdf);
        return None;
    }

    let common = phys_to_virt(paddr.add(layout.common_off as u64)) as usize;
    let notify = phys_to_virt(paddr.add(layout.notify_off as u64)) as usize;

    let mut st = GPU_LOCK.lock();
    let Some(dma_pa) = pmm::alloc_contiguous_dma_zeroed(1) else {
        reset_and_quiesce_hw(common, pci_bdf);
        return None;
    };
    let Some(fb_pa) = pmm::alloc_contiguous_dma_zeroed(FB_PAGES) else {
        reset_and_quiesce_hw(common, pci_bdf);
        return None;
    };

    st.pci_bdf = pci_bdf;
    st.bar_bytes = bar_bytes;
    st.common = common;
    st.notify = notify;
    st.notify_off = layout.notify_off;
    st.notify_mult = layout.notify_mult;
    st.dma_pa = dma_pa;
    st.dma = phys_to_virt(dma_pa).cast::<GpuDma>();
    st.fb_pa = fb_pa;
    st.fb = phys_to_virt(fb_pa).cast::<u32>();

    if !st.reset_and_setup_hw() {
        st.disable_hardware();
        return None;
    }
    st.clear(BG_COLOR);
    st.flush_screen();
    if !st.active {
        return None;
    }
    drop(st);
    GPU_ACTIVE.store(true, Ordering::Release);
    Some(paddr.as_u64())
}

/// Write a chronological pair of byte slices to the live VirtIO-GPU console under a single
/// `GPU_LOCK` acquisition, flushing the dirty row strip at most once if `\n` was seen.
pub fn write_bytes_pair(first: &[u8], second: &[u8]) {
    if !GPU_ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let Some(mut st) = GPU_LOCK.try_lock_bounded(500_000) else {
        return;
    };
    if !st.active {
        return;
    }
    let mut saw_nl = false;
    for &b in first.iter().chain(second.iter()) {
        if b == b'\n' {
            saw_nl = true;
        }
        st.put_char(b);
    }
    if saw_nl {
        st.flush_screen();
    }
}

/// Count how many 80-column visual lines `(first, second)` occupies without allocating.
fn count_visual_lines(first: &[u8], second: &[u8]) -> usize {
    let mut lines = 1usize;
    let mut col = 0usize;
    for &b in first.iter().chain(second.iter()) {
        match b {
            b'\r' => {}
            b'\n' => {
                lines += 1;
                col = 0;
            }
            b'\t' => {
                let spaces = 4 - (col & 3);
                for _ in 0..spaces {
                    if col >= COLS {
                        lines += 1;
                        col = 0;
                    }
                    col += 1;
                }
            }
            _ => {
                if col >= COLS {
                    lines += 1;
                    col = 0;
                }
                col += 1;
            }
        }
    }
    if col == 0 && lines > 1 {
        lines -= 1;
    }
    lines
}

/// Atomically take exclusive GPU ownership on fatal panic/trap (after all secondary CPUs are
/// parked), pin the crimson panic banner on row 0, and render the exact newest `ROWS - 1` (`47`)
/// visual lines from the chronological console ring slices `(first, second)`.
pub fn render_panic_screen_slices(first: &[u8], second: &[u8]) {
    if !GPU_ACTIVE.swap(false, Ordering::AcqRel) {
        return;
    }
    let (mut st, need_reinit) = match GPU_LOCK.try_lock_bounded(1_000_000) {
        Some(g) => (g, false),
        None => {
            // Only reachable if the single panicking core itself panicked while holding GPU_LOCK
            // (all other CPUs have already been parked by the SMP panic coordinator).
            unsafe { GPU_LOCK.force_unlock() };
            (GPU_LOCK.lock(), true)
        }
    };
    if need_reinit && !st.reset_and_setup_hw() {
        st.disable_hardware();
        return;
    }
    if !st.active {
        return;
    }

    st.clear(PANIC_BG);
    let banner = b"=== ALAKIROS KERNEL PANIC / TRAP LOG (HALTED FOR INSPECTION) ===";
    let blen = banner.len().min(COLS);
    st.cells[0][..blen].copy_from_slice(&banner[..blen]);

    let body_rows = ROWS - 1;
    let total_lines = count_visual_lines(first, second);
    let skip_lines = total_lines.saturating_sub(body_rows);

    let mut line_idx = 0usize;
    let mut col = 0usize;
    for &b in first.iter().chain(second.iter()) {
        match b {
            b'\r' => {}
            b'\n' => {
                line_idx += 1;
                col = 0;
            }
            b'\t' => {
                let spaces = 4 - (col & 3);
                for _ in 0..spaces {
                    if col >= COLS {
                        line_idx += 1;
                        col = 0;
                    }
                    if line_idx >= skip_lines {
                        let r = 1 + (line_idx - skip_lines);
                        if r < ROWS {
                            st.cells[r][col] = b' ';
                        }
                    }
                    col += 1;
                }
            }
            _ => {
                if col >= COLS {
                    line_idx += 1;
                    col = 0;
                }
                if line_idx >= skip_lines {
                    let r = 1 + (line_idx - skip_lines);
                    if r < ROWS {
                        let safe = if (0x20..=0x7E).contains(&b) { b } else { b'?' };
                        st.cells[r][col] = safe;
                    }
                }
                col += 1;
            }
        }
    }

    st.dirty_row_lo = 0;
    st.dirty_row_hi = ROWS;
    st.flush_screen();
}

/// Compact 5x7 ASCII bitmap font (32..=126), MSB = leftmost pixel (bit 4..0).
const fn glyph_5x7(ch: u8) -> [u8; 7] {
    match ch {
        b' ' => [0, 0, 0, 0, 0, 0, 0],
        b'!' => [4, 4, 4, 4, 4, 0, 4],
        b'"' => [10, 10, 0, 0, 0, 0, 0],
        b'#' => [10, 31, 10, 10, 31, 10, 0],
        b'$' => [4, 15, 20, 14, 5, 30, 4],
        b'%' => [25, 26, 4, 4, 11, 19, 0],
        b'&' => [12, 18, 20, 8, 21, 18, 13],
        b'\'' => [4, 4, 0, 0, 0, 0, 0],
        b'(' => [2, 4, 8, 8, 8, 4, 2],
        b')' => [8, 4, 2, 2, 2, 4, 8],
        b'*' => [0, 4, 21, 14, 21, 4, 0],
        b'+' => [0, 4, 4, 31, 4, 4, 0],
        b',' => [0, 0, 0, 0, 4, 4, 8],
        b'-' => [0, 0, 0, 31, 0, 0, 0],
        b'.' => [0, 0, 0, 0, 0, 12, 12],
        b'/' => [1, 2, 2, 4, 8, 8, 16],
        b'0' => [14, 17, 19, 21, 25, 17, 14],
        b'1' => [4, 12, 4, 4, 4, 4, 14],
        b'2' => [14, 17, 1, 2, 4, 8, 31],
        b'3' => [31, 2, 4, 2, 1, 17, 14],
        b'4' => [2, 6, 10, 18, 31, 2, 2],
        b'5' => [31, 16, 30, 1, 1, 17, 14],
        b'6' => [6, 8, 16, 30, 17, 17, 14],
        b'7' => [31, 1, 2, 4, 8, 8, 8],
        b'8' => [14, 17, 17, 14, 17, 17, 14],
        b'9' => [14, 17, 17, 15, 1, 2, 12],
        b':' => [0, 12, 12, 0, 12, 12, 0],
        b';' => [0, 4, 4, 0, 4, 4, 8],
        b'<' => [2, 4, 8, 16, 8, 4, 2],
        b'=' => [0, 0, 31, 0, 31, 0, 0],
        b'>' => [8, 4, 2, 1, 2, 4, 8],
        b'?' => [14, 17, 1, 2, 4, 0, 4],
        b'@' => [14, 17, 23, 21, 23, 16, 14],
        b'A' => [14, 17, 17, 31, 17, 17, 17],
        b'B' => [30, 17, 17, 30, 17, 17, 30],
        b'C' => [14, 17, 16, 16, 16, 17, 14],
        b'D' => [28, 18, 17, 17, 17, 18, 28],
        b'E' => [31, 16, 16, 30, 16, 16, 31],
        b'F' => [31, 16, 16, 30, 16, 16, 16],
        b'G' => [14, 17, 16, 23, 17, 17, 15],
        b'H' => [17, 17, 17, 31, 17, 17, 17],
        b'I' => [14, 4, 4, 4, 4, 4, 14],
        b'J' => [7, 2, 2, 2, 2, 18, 12],
        b'K' => [17, 18, 20, 24, 20, 18, 17],
        b'L' => [16, 16, 16, 16, 16, 16, 31],
        b'M' => [17, 27, 21, 21, 17, 17, 17],
        b'N' => [17, 25, 21, 19, 17, 17, 17],
        b'O' => [14, 17, 17, 17, 17, 17, 14],
        b'P' => [30, 17, 17, 30, 16, 16, 16],
        b'Q' => [14, 17, 17, 17, 21, 18, 13],
        b'R' => [30, 17, 17, 30, 20, 18, 17],
        b'S' => [15, 16, 16, 14, 1, 1, 30],
        b'T' => [31, 4, 4, 4, 4, 4, 4],
        b'U' => [17, 17, 17, 17, 17, 17, 14],
        b'V' => [17, 17, 17, 17, 17, 10, 4],
        b'W' => [17, 17, 17, 21, 21, 27, 17],
        b'X' => [17, 17, 10, 4, 10, 17, 17],
        b'Y' => [17, 17, 10, 4, 4, 4, 4],
        b'Z' => [31, 1, 2, 4, 8, 16, 31],
        b'[' => [14, 8, 8, 8, 8, 8, 14],
        b'\\' => [16, 8, 8, 4, 2, 2, 1],
        b']' => [14, 2, 2, 2, 2, 2, 14],
        b'^' => [4, 10, 17, 0, 0, 0, 0],
        b'_' => [0, 0, 0, 0, 0, 0, 31],
        b'`' => [8, 4, 0, 0, 0, 0, 0],
        b'a' => [0, 0, 14, 1, 15, 17, 15],
        b'b' => [16, 16, 30, 17, 17, 17, 30],
        b'c' => [0, 0, 14, 16, 16, 17, 14],
        b'd' => [1, 1, 15, 17, 17, 17, 15],
        b'e' => [0, 0, 14, 17, 31, 16, 14],
        b'f' => [6, 8, 28, 8, 8, 8, 8],
        b'g' => [0, 15, 17, 17, 15, 1, 14],
        b'h' => [16, 16, 30, 17, 17, 17, 17],
        b'i' => [4, 0, 12, 4, 4, 4, 14],
        b'j' => [2, 0, 6, 2, 2, 18, 12],
        b'k' => [16, 16, 18, 20, 24, 20, 18],
        b'l' => [12, 4, 4, 4, 4, 4, 14],
        b'm' => [0, 0, 26, 21, 21, 21, 17],
        b'n' => [0, 0, 30, 17, 17, 17, 17],
        b'o' => [0, 0, 14, 17, 17, 17, 14],
        b'p' => [0, 30, 17, 17, 30, 16, 16],
        b'q' => [0, 15, 17, 17, 15, 1, 1],
        b'r' => [0, 0, 22, 24, 16, 16, 16],
        b's' => [0, 0, 15, 16, 14, 1, 30],
        b't' => [8, 8, 28, 8, 8, 9, 6],
        b'u' => [0, 0, 17, 17, 17, 19, 13],
        b'v' => [0, 0, 17, 17, 17, 10, 4],
        b'w' => [0, 0, 17, 17, 21, 21, 10],
        b'x' => [0, 0, 17, 10, 4, 10, 17],
        b'y' => [0, 17, 17, 15, 1, 2, 12],
        b'z' => [0, 0, 31, 2, 4, 8, 31],
        b'{' => [2, 4, 4, 8, 4, 4, 2],
        b'|' => [4, 4, 4, 4, 4, 4, 4],
        b'}' => [8, 4, 4, 2, 4, 4, 8],
        b'~' => [0, 0, 8, 21, 2, 0, 0],
        _ => [31, 17, 17, 17, 17, 17, 31],
    }
}
