//! SMP-safe PL011 UART0 console driver with whole-line locking, batched VirtIO-GPU mirroring,
//! and EL0 anti-spoofing.
//!
//! Holding `UART_LOCK` across each complete kernel line (`kprintln!`) and each EL0 `SYS_WRITE`
//! buffer guarantees cores never interleave mid-line and EL0 can never forge `^EL1:` output.

use core::fmt::{self, Write};

use alakir_syscall::KERNEL_VMA_BASE;

use crate::mmio;
use crate::spin::SpinLock;

/// QEMU `virt` PL011 UART0 physical address.
pub const UART0_PHYS: u64 = 0x0900_0000;
const UART0_VIRT: usize = (KERNEL_VMA_BASE + UART0_PHYS) as usize;
const UART_DR: usize = 0x00;
const UART_FR: usize = 0x18;
const UART_FR_TXFF: u32 = 1 << 5;

const CONSOLE_RING_CAP: usize = 16 * 1024;

struct UartState {
    at_line_start: bool,
    ring: [u8; CONSOLE_RING_CAP],
    ring_pos: usize,
    ring_wrapped: bool,
}

impl UartState {
    /// Return the chronological 1-2 slices of all recorded console bytes in the 16 KiB ring.
    fn chronological_slices(&self) -> (&[u8], &[u8]) {
        if self.ring_wrapped {
            (&self.ring[self.ring_pos..], &self.ring[..self.ring_pos])
        } else {
            (&self.ring[..self.ring_pos], &[])
        }
    }

    /// Return the chronological 1-2 slices covering the `written` bytes appended starting at
    /// `start_pos` (clamped to `CONSOLE_RING_CAP` if a single batch exceeded 16 KiB).
    fn recent_slices(&self, start_pos: usize, written: usize) -> (&[u8], &[u8]) {
        if written == 0 {
            return (&[], &[]);
        }
        if written >= CONSOLE_RING_CAP {
            return self.chronological_slices();
        }
        let end = start_pos + written;
        if end <= CONSOLE_RING_CAP {
            (&self.ring[start_pos..end], &[])
        } else {
            (&self.ring[start_pos..], &self.ring[..end - CONSOLE_RING_CAP])
        }
    }
}

static UART_LOCK: SpinLock<UartState> = SpinLock::new(UartState {
    at_line_start: true,
    ring: [0u8; CONSOLE_RING_CAP],
    ring_pos: 0,
    ring_wrapped: false,
});

struct RawUart<'a> {
    state: &'a mut UartState,
    written: usize,
}

impl<'a> RawUart<'a> {
    #[inline]
    fn new(state: &'a mut UartState) -> Self {
        Self { state, written: 0 }
    }

    #[inline]
    fn put_byte(&mut self, b: u8) {
        let p = self.state.ring_pos;
        self.state.ring[p] = b;
        let next = p + 1;
        if next >= CONSOLE_RING_CAP {
            self.state.ring_pos = 0;
            self.state.ring_wrapped = true;
        } else {
            self.state.ring_pos = next;
        }
        self.written = self.written.saturating_add(1);
        unsafe {
            while mmio::r32(UART0_VIRT + UART_FR) & UART_FR_TXFF != 0 {}
            mmio::w32(UART0_VIRT + UART_DR, b as u32);
        }
        self.state.at_line_start = b == b'\n';
    }

    fn write_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.put_byte(b);
        }
    }
}

impl Write for RawUart<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.write_bytes(s.as_bytes());
        Ok(())
    }
}

pub struct Uart;

impl Uart {
    /// Emit one complete EL1 kernel line atomically under `UART_LOCK`, guaranteeing column 0,
    /// and mirror the entire line to the VirtIO-GPU console in a single batched flush.
    pub fn write_kernel_line(args: fmt::Arguments<'_>) {
        let mut guard = UART_LOCK.lock();
        let start_pos = guard.ring_pos;
        let written = {
            let mut raw = RawUart::new(&mut guard);
            if !raw.state.at_line_start {
                raw.put_byte(b'\n');
            }
            let _ = raw.write_fmt(args);
            raw.put_byte(b'\n');
            raw.written
        };
        let (s1, s2) = guard.recent_slices(start_pos, written);
        crate::gpu::write_bytes_pair(s1, s2);
    }

    /// Emit a fatal panic/trap line to PL011 + the 16 KiB console ring WITHOUT live GPU mirroring
    /// (the caller renders the entire crimson panic screen atomically right after).
    /// Must only be invoked by the single SMP panic winner after secondary CPUs have been parked.
    pub fn write_panic_line(args: fmt::Arguments<'_>) {
        let mut guard = match UART_LOCK.try_lock_bounded(1_000_000) {
            Some(g) => g,
            None => {
                unsafe { UART_LOCK.force_unlock() };
                UART_LOCK.lock()
            }
        };
        let mut raw = RawUart::new(&mut guard);
        if !raw.state.at_line_start {
            raw.put_byte(b'\n');
        }
        let _ = raw.write_fmt(args);
        raw.put_byte(b'\n');
    }

    /// Replay all early-boot console lines recorded before `gpu::init()` onto the live GPU console
    /// directly from the ring slices (zero extra `.bss` copy buffer).
    pub fn replay_ring_to_gpu() {
        let guard = UART_LOCK.lock();
        let (s1, s2) = guard.chronological_slices();
        crate::gpu::write_bytes_pair(s1, s2);
    }

    /// Render the crimson panic screen directly from the 16 KiB console ring slices (zero extra
    /// `.bss` copy buffer and zero 9-byte truncation). Must only be called by the single SMP panic
    /// winner after secondary CPUs are parked.
    pub fn render_ring_panic_screen() {
        let guard = match UART_LOCK.try_lock_bounded(1_000_000) {
            Some(g) => g,
            None => {
                unsafe { UART_LOCK.force_unlock() };
                UART_LOCK.lock()
            }
        };
        let (s1, s2) = guard.chronological_slices();
        crate::gpu::render_panic_screen_slices(s1, s2);
    }

    /// Emit EL0-originated chunks atomically under a single `UART_LOCK` acquisition so multi-page
    /// `SYS_WRITE` calls never interleave across cores or let EL0 forge `^EL1:` lines, mirroring
    /// to VirtIO-GPU in a single batched flush at the end of the syscall.
    pub fn with_user_writer<R>(f: impl FnOnce(&mut UserUartWriter<'_>) -> R) -> R {
        let mut guard = UART_LOCK.lock();
        let start_pos = guard.ring_pos;
        let (res, written) = {
            let mut writer = UserUartWriter(RawUart::new(&mut guard));
            let r = f(&mut writer);
            (r, writer.0.written)
        };
        let (s1, s2) = guard.recent_slices(start_pos, written);
        crate::gpu::write_bytes_pair(s1, s2);
        res
    }
}

pub struct UserUartWriter<'a>(RawUart<'a>);

impl UserUartWriter<'_> {
    /// Emit `len` bytes read via `read_volatile` from EL0 Normal RAM (avoids constructing `&[u8]`
    /// over `SharedMem` or DMA-accessible RAM that another core or PCI device may concurrently mutate).
    ///
    /// # Safety
    /// `ptr..ptr+len` must point to validated, readable kernel-alias Normal RAM.
    pub unsafe fn write_user_raw(&mut self, ptr: *const u8, len: usize) {
        for i in 0..len {
            let b = unsafe { core::ptr::read_volatile(ptr.add(i)) };
            if self.0.state.at_line_start {
                self.0.write_bytes(b"U| ");
            }
            let safe = match b {
                b'\n' | b'\t' | 0x20..=0x7E => b,
                _ => b'?',
            };
            self.0.put_byte(safe);
        }
    }
}

#[macro_export]
macro_rules! kprintln {
    () => {{
        $crate::uart::Uart::write_kernel_line(format_args!(""));
    }};
    ($($arg:tt)*) => {{
        $crate::uart::Uart::write_kernel_line(format_args!($($arg)*));
    }};
}
