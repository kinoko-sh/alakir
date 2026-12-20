//! Explicit unsigned, non-writeback ARM64 MMIO accessors (`ldrb`/`strb`/`ldrh`/`strh`/`ldr`/`str`).
//!
//! Matching Linux's `arch/arm64/include/asm/io.h`, emitting explicit single-register `[addr]`
//! unsigned load/store instructions guarantees LLVM can NEVER:
//! - fold bit-7/bit-15 tests into sign-extending `ldrsb`/`ldrsh` (which breaks real-silicon
//!   ARM64 KVM Stage-2 ECAM emulation on Ampere Altra), or
//! - emit negative-offset `ldur`/`stur` or post-index writeback loads (`[xN], #1`) whose
//!   `ESR_EL2.ISV` syndrome bit is `0` under ARM64 KVM Stage-2 MMIO traps.

use core::arch::asm;

#[inline(always)]
pub fn dmb_sy() {
    unsafe { asm!("dmb sy", options(nostack)) };
}

#[inline(always)]
pub fn dsb_sy() {
    unsafe { asm!("dsb sy", options(nostack)) };
}

#[inline(always)]
pub unsafe fn r8(addr: usize) -> u8 {
    let v: u32;
    unsafe {
        asm!(
            "ldrb {v:w}, [{addr}]",
            addr = in(reg) addr,
            v = out(reg) v,
            options(nostack, preserves_flags),
        );
    }
    v as u8
}

#[inline(always)]
pub unsafe fn w8(addr: usize, v: u8) {
    let val = v as u32;
    unsafe {
        asm!(
            "strb {val:w}, [{addr}]",
            addr = in(reg) addr,
            val = in(reg) val,
            options(nostack, preserves_flags),
        );
    }
}

#[inline(always)]
pub unsafe fn r16(addr: usize) -> u16 {
    let v: u32;
    unsafe {
        asm!(
            "ldrh {v:w}, [{addr}]",
            addr = in(reg) addr,
            v = out(reg) v,
            options(nostack, preserves_flags),
        );
    }
    v as u16
}

#[inline(always)]
pub unsafe fn w16(addr: usize, v: u16) {
    let val = v as u32;
    unsafe {
        asm!(
            "strh {val:w}, [{addr}]",
            addr = in(reg) addr,
            val = in(reg) val,
            options(nostack, preserves_flags),
        );
    }
}

#[inline(always)]
pub unsafe fn r32(addr: usize) -> u32 {
    let v: u32;
    unsafe {
        asm!(
            "ldr {v:w}, [{addr}]",
            addr = in(reg) addr,
            v = out(reg) v,
            options(nostack, preserves_flags),
        );
    }
    v
}

#[inline(always)]
pub unsafe fn w32(addr: usize, v: u32) {
    unsafe {
        asm!(
            "str {v:w}, [{addr}]",
            addr = in(reg) addr,
            v = in(reg) v,
            options(nostack, preserves_flags),
        );
    }
}

#[inline(always)]
pub unsafe fn r64(addr: usize) -> u64 {
    let v: u64;
    unsafe {
        asm!(
            "ldr {v:x}, [{addr}]",
            addr = in(reg) addr,
            v = out(reg) v,
            options(nostack, preserves_flags),
        );
    }
    v
}
