#![no_std]

//! Shared EL1 <-> EL0 syscall numbers and AArch64 `svc #0` ABI.
//!
//! Register convention:
//!   x8       = syscall number
//!   x0 .. x5 = arguments
//!   x0       = return value (negative errno on error)

pub const SYS_WRITE: u64 = 1;
pub const SYS_CLOCK_MS: u64 = 2;
pub const SYS_EXIT: u64 = 3;

pub const ERR_INVALID_ARG: i64 = -1;
pub const ERR_FAULT: i64 = -2;
pub const ERR_UNKNOWN_SYSCALL: i64 = -3;

/// Kernel virtual address base (`TTBR1_EL1`). Exposed so EL0 tests can
/// explicitly probe kernel isolation without duplicating the magic constant.
pub const KERNEL_VMA_BASE: u64 = 0xFFFF_FF80_0000_0000;

/// EL0 test modes passed in `x0` to `alakir-init::_start(mode)`.
pub const INIT_MODE_HELLO: u64 = 0;
pub const INIT_MODE_FAULT_KERNEL_READ: u64 = 1;
pub const INIT_MODE_FAULT_WX_WRITE: u64 = 2;

#[cfg(target_arch = "aarch64")]
pub mod user {
    use core::arch::asm;
    use super::{SYS_CLOCK_MS, SYS_EXIT, SYS_WRITE};

    #[inline(always)]
    pub fn write(bytes: &[u8]) -> i64 {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_WRITE,
                inlateout("x0") bytes.as_ptr() as u64 => ret,
                in("x1") bytes.len() as u64,
                options(nostack),
            );
        }
        ret
    }

    #[inline(always)]
    pub fn clock_ms() -> u64 {
        let ret: u64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_CLOCK_MS,
                lateout("x0") ret,
                options(nostack),
            );
        }
        ret
    }

    #[inline(always)]
    pub fn exit(code: u64) -> ! {
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_EXIT,
                in("x0") code,
                options(noreturn, nostack),
            );
        }
    }
}
