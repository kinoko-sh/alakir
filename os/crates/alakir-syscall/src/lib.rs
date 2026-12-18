#![no_std]

//! Shared EL1 <-> EL0 syscall numbers, capability slot conventions, and `blkd` IPC protocol.
//!
//! AArch64 `svc #0` register convention:
//!   x8       = syscall number
//!   x0 .. x4 = arguments (and multi-word return values for IPC)
//!   x0       = status / primary return value (negative errno on error)

pub const SYS_WRITE: u64 = 1;
pub const SYS_CLOCK_MS: u64 = 2;
pub const SYS_EXIT: u64 = 3;
pub const SYS_SPAWN: u64 = 4;
pub const SYS_GRANT: u64 = 5;
pub const SYS_NEW_ENDPOINT: u64 = 6;
pub const SYS_NEW_SHARED: u64 = 7;
pub const SYS_MAP_MMIO: u64 = 8;
pub const SYS_MAP_SHARED: u64 = 9;
pub const SYS_ALLOC_DMA: u64 = 10;
pub const SYS_IPC_CALL: u64 = 11;
pub const SYS_IPC_RECV: u64 = 12;
pub const SYS_IPC_REPLY: u64 = 13;
pub const SYS_WAIT_EXIT: u64 = 14;

pub const ERR_INVALID_ARG: i64 = -1;
pub const ERR_FAULT: i64 = -2;
pub const ERR_UNKNOWN_SYSCALL: i64 = -3;
pub const ERR_PERM: i64 = -4;
pub const ERR_NO_MEM: i64 = -5;
pub const ERR_NOT_FOUND: i64 = -6;
pub const ERR_OUT_OF_BOUNDS: i64 = -7;
pub const ERR_IO: i64 = -8;

/// Kernel virtual address base (`TTBR1_EL1`).
pub const KERNEL_VMA_BASE: u64 = 0xFFFF_FF80_0000_0000;

/// Embedded ELF image IDs accepted by `SYS_SPAWN`.
pub const ELF_INIT: u64 = 0;
pub const ELF_SUPERVISOR: u64 = 1;
pub const ELF_BLKD: u64 = 2;
pub const ELF_CLIENT: u64 = 3;

/// EL0 test modes passed in `x0` to `alakir-init::_start(mode)`.
pub const INIT_MODE_HELLO: u64 = 0;
pub const INIT_MODE_FAULT_KERNEL_READ: u64 = 1;
pub const INIT_MODE_FAULT_WX_WRITE: u64 = 2;

/// Well-known capability slot indices handed to PID 1 (`supervisor`) by EL1 at boot.
pub const SUP_CAP_ROOT: u64 = 0;
pub const SUP_CAP_BLK_MMIO: u64 = 1;

/// Well-known capability slot indices granted by `supervisor` to `blkd`.
pub const BLKD_CAP_MMIO: u64 = 0;
pub const BLKD_CAP_EP: u64 = 1;
pub const BLKD_CAP_SHM: u64 = 2;

/// Well-known capability slot indices granted by `supervisor` to `client`.
pub const CLIENT_CAP_BLK_EP: u64 = 0;
pub const CLIENT_CAP_SHM: u64 = 1;

/// `blkd` IPC opcodes (passed in `m0`; `m1` = 4 KiB block LBA relative to badge region).
pub const BLKD_OP_READ: u64 = 1;
pub const BLKD_OP_WRITE: u64 = 2;
pub const BLKD_OP_FLUSH: u64 = 3;

#[cfg(target_arch = "aarch64")]
pub mod user {
    use core::arch::asm;

    use super::*;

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

    #[inline(always)]
    pub fn spawn(elf_id: u64, arg0: u64) -> i64 {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_SPAWN,
                inlateout("x0") elf_id => ret,
                in("x1") arg0,
                options(nostack),
            );
        }
        ret
    }

    #[inline(always)]
    pub fn grant(target_pid: u64, src_slot: u64, dst_slot: u64, badge_or_ro: u64) -> i64 {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_GRANT,
                inlateout("x0") target_pid => ret,
                in("x1") src_slot,
                in("x2") dst_slot,
                in("x3") badge_or_ro,
                options(nostack),
            );
        }
        ret
    }

    #[inline(always)]
    pub fn new_endpoint(owner_pid: u64, caller_slot: u64, owner_slot: u64) -> i64 {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_NEW_ENDPOINT,
                inlateout("x0") owner_pid => ret,
                in("x1") caller_slot,
                in("x2") owner_slot,
                options(nostack),
            );
        }
        ret
    }

    #[inline(always)]
    pub fn new_shared(pages: u64, dst_slot: u64) -> i64 {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_NEW_SHARED,
                inlateout("x0") pages => ret,
                in("x1") dst_slot,
                options(nostack),
            );
        }
        ret
    }

    #[inline(always)]
    pub fn map_mmio(cap_slot: u64, target_va: u64) -> i64 {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_MAP_MMIO,
                inlateout("x0") cap_slot => ret,
                in("x1") target_va,
                options(nostack),
            );
        }
        ret
    }

    #[inline(always)]
    pub fn map_shared(cap_slot: u64, target_va: u64) -> i64 {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_MAP_SHARED,
                inlateout("x0") cap_slot => ret,
                in("x1") target_va,
                options(nostack),
            );
        }
        ret
    }

    #[inline(always)]
    pub fn alloc_dma(pages: u64, target_va: u64) -> i64 {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_ALLOC_DMA,
                inlateout("x0") pages => ret,
                in("x1") target_va,
                options(nostack),
            );
        }
        ret
    }

    #[inline(always)]
    pub fn ipc_call(cap_slot: u64, msg: [u64; 4]) -> (i64, [u64; 4]) {
        let status: i64;
        let (r0, r1, r2, r3): (u64, u64, u64, u64);
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_IPC_CALL,
                inlateout("x0") cap_slot => status,
                inlateout("x1") msg[0] => r0,
                inlateout("x2") msg[1] => r1,
                inlateout("x3") msg[2] => r2,
                inlateout("x4") msg[3] => r3,
                options(nostack),
            );
        }
        (status, [r0, r1, r2, r3])
    }

    #[inline(always)]
    pub fn ipc_recv(cap_slot: u64) -> (i64, [u64; 4]) {
        let badge_or_err: i64;
        let (m0, m1, m2, m3): (u64, u64, u64, u64);
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_IPC_RECV,
                inlateout("x0") cap_slot => badge_or_err,
                lateout("x1") m0,
                lateout("x2") m1,
                lateout("x3") m2,
                lateout("x4") m3,
                options(nostack),
            );
        }
        (badge_or_err, [m0, m1, m2, m3])
    }

    #[inline(always)]
    pub fn ipc_reply(reply: [u64; 4]) -> i64 {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_IPC_REPLY,
                inlateout("x0") reply[0] => ret,
                in("x1") reply[1],
                in("x2") reply[2],
                in("x3") reply[3],
                options(nostack),
            );
        }
        ret
    }

    #[inline(always)]
    pub fn wait_exit(target_pid: u64) -> i64 {
        let ret: i64;
        unsafe {
            asm!(
                "svc #0",
                in("x8") SYS_WAIT_EXIT,
                inlateout("x0") target_pid => ret,
                options(nostack),
            );
        }
        ret
    }
}
