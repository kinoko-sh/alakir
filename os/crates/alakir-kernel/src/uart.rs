//! SMP-safe PL011 UART0 console driver with whole-line locking and EL0 anti-spoofing.
//!
//! Holding `UART_LOCK` across each complete kernel line (`kprintln!`) and each EL0 `SYS_WRITE`
//! buffer guarantees cores never interleave mid-line and EL0 can never forge `^EL1:` output.

use core::fmt::{self, Write};

use alakir_syscall::KERNEL_VMA_BASE;

use crate::spin::SpinLock;

/// QEMU `virt` PL011 UART0 physical address.
pub const UART0_PHYS: u64 = 0x0900_0000;
const UART0_VIRT: usize = (KERNEL_VMA_BASE + UART0_PHYS) as usize;
const UART_DR: usize = 0x00;
const UART_FR: usize = 0x18;
const UART_FR_TXFF: u32 = 1 << 5;

struct UartState {
    at_line_start: bool,
}

static UART_LOCK: SpinLock<UartState> = SpinLock::new(UartState {
    at_line_start: true,
});

struct RawUart<'a>(&'a mut UartState);

impl RawUart<'_> {
    #[inline]
    fn put_byte(&mut self, b: u8) {
        unsafe {
            let fr = (UART0_VIRT + UART_FR) as *const u32;
            let dr = (UART0_VIRT + UART_DR) as *mut u32;
            while core::ptr::read_volatile(fr) & UART_FR_TXFF != 0 {}
            core::ptr::write_volatile(dr, b as u32);
        }
        self.0.at_line_start = b == b'\n';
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
    /// Emit one complete EL1 kernel line atomically under `UART_LOCK`, guaranteeing column 0.
    pub fn write_kernel_line(args: fmt::Arguments<'_>) {
        let mut guard = UART_LOCK.lock();
        let mut raw = RawUart(&mut guard);
        if !raw.0.at_line_start {
            raw.put_byte(b'\n');
        }
        let _ = raw.write_fmt(args);
        raw.put_byte(b'\n');
    }

    /// Emit a fatal panic/trap line using a bounded try-lock + force-unlock fallback so a panic
    /// triggered while holding `UART_LOCK` never deadlocks diagnostics.
    pub fn write_panic_line(args: fmt::Arguments<'_>) {
        let mut guard = match UART_LOCK.try_lock_bounded(1_000_000) {
            Some(g) => g,
            None => {
                unsafe { UART_LOCK.force_unlock() };
                UART_LOCK.lock()
            }
        };
        let mut raw = RawUart(&mut guard);
        if !raw.0.at_line_start {
            raw.put_byte(b'\n');
        }
        let _ = raw.write_fmt(args);
        raw.put_byte(b'\n');
    }

    /// Emit EL0-originated chunks atomically under a single `UART_LOCK` acquisition so multi-page
    /// `SYS_WRITE` calls never interleave across cores or let EL0 forge `^EL1:` lines.
    pub fn with_user_writer<R>(f: impl FnOnce(&mut UserUartWriter<'_>) -> R) -> R {
        let mut guard = UART_LOCK.lock();
        let mut writer = UserUartWriter(RawUart(&mut guard));
        f(&mut writer)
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
            if self.0.0.at_line_start {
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
