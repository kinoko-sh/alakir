use core::fmt::{self, Write};
use core::sync::atomic::{AtomicBool, Ordering};

use alakir_syscall::KERNEL_VMA_BASE;

/// QEMU `virt` PL011 UART0 physical address.
pub const UART0_PHYS: u64 = 0x0900_0000;
const UART0_VIRT: usize = (KERNEL_VMA_BASE + UART0_PHYS) as usize;
const UART_DR: usize = 0x00;
const UART_FR: usize = 0x18;
const UART_FR_TXFF: u32 = 1 << 5;

/// Global UART column-0 state shared across EL1 and all EL0 processes so no EL0 process
/// can forge an unprefixed `^EL1:` line via interleaved partial writes.
static AT_LINE_START: AtomicBool = AtomicBool::new(true);

pub struct Uart;

impl Uart {
    #[inline]
    pub fn put_byte(b: u8) {
        unsafe {
            let fr = (UART0_VIRT + UART_FR) as *const u32;
            let dr = (UART0_VIRT + UART_DR) as *mut u32;
            while core::ptr::read_volatile(fr) & UART_FR_TXFF != 0 {}
            core::ptr::write_volatile(dr, b as u32);
        }
        AT_LINE_START.store(b == b'\n', Ordering::Relaxed);
    }

    pub fn write_bytes(bytes: &[u8]) {
        for &b in bytes {
            Self::put_byte(b);
        }
    }

    /// Emit EL0-originated bytes, unconditionally prefixing column 0 with `U| ` and restricting
    /// output to printable ASCII + `\n`/`\t` (blocking `\r`, ESC, C1 controls `0x80..=0x9F`, and
    /// Unicode line separators) so EL0 cannot spoof `^EL1:` log lines or inject terminal escapes.
    pub fn write_user_bytes(bytes: &[u8]) {
        for &b in bytes {
            if AT_LINE_START.load(Ordering::Relaxed) {
                Self::write_bytes(b"U| ");
            }
            let safe = match b {
                b'\n' | b'\t' | 0x20..=0x7E => b,
                _ => b'?',
            };
            Self::put_byte(safe);
        }
    }

    /// Ensure an EL1 kernel log starts on a fresh column-0 line even if EL0 left a partial line.
    #[inline]
    pub fn ensure_kernel_line_start() {
        if !AT_LINE_START.load(Ordering::Relaxed) {
            Self::put_byte(b'\n');
        }
    }
}

impl Write for Uart {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        Self::write_bytes(s.as_bytes());
        Ok(())
    }
}

#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => {{
        use core::fmt::Write;
        let _ = write!($crate::uart::Uart, $($arg)*);
    }};
}

#[macro_export]
macro_rules! kprintln {
    () => {{
        $crate::uart::Uart::ensure_kernel_line_start();
        $crate::kprint!("\n");
    }};
    ($($arg:tt)*) => {{
        $crate::uart::Uart::ensure_kernel_line_start();
        $crate::kprint!($($arg)*);
        $crate::kprint!("\n");
    }};
}
