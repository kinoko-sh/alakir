use core::fmt::{self, Write};
use alakir_syscall::KERNEL_VMA_BASE;

/// QEMU `virt` PL011 UART0 physical address.
pub const UART0_PHYS: u64 = 0x0900_0000;
const UART0_VIRT: usize = (KERNEL_VMA_BASE + UART0_PHYS) as usize;
const UART_DR: usize = 0x00;
const UART_FR: usize = 0x18;
const UART_FR_TXFF: u32 = 1 << 5;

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
    }

    pub fn write_bytes(bytes: &[u8]) {
        for &b in bytes {
            Self::put_byte(b);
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
    () => ($crate::kprint!("\n"));
    ($($arg:tt)*) => {{
        $crate::kprint!($($arg)*);
        $crate::kprint!("\n");
    }};
}
