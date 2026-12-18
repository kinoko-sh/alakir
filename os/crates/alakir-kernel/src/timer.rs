use core::arch::asm;

#[inline]
pub fn freq_hz() -> u64 {
    let f: u64;
    unsafe { asm!("mrs {}, cntfrq_el0", out(reg) f, options(nomem, nostack)) };
    f
}

#[inline]
pub fn ticks() -> u64 {
    let t: u64;
    // ARMv8 ARM D11.2.2: `isb` prevents speculative out-of-order reads of `cntvct_el0`.
    unsafe {
        asm!(
            "isb",
            "mrs {}, cntvct_el0",
            out(reg) t,
            options(nomem, nostack),
        )
    };
    t
}

pub fn uptime_ms() -> u64 {
    let f = freq_hz() as u128;
    if f == 0 {
        return 0;
    }
    ((ticks() as u128 * 1000) / f) as u64
}

/// Arm the ARM Generic EL1 Virtual Timer (PPI INTID 27) to fire after `ms` milliseconds.
/// Uses `CNTV_*_EL0` so preemption works identically on QEMU TCG, Apple Silicon HVF, KVM, and bare metal.
pub fn arm_quantum_ms(ms: u64) {
    let f = freq_hz();
    if f == 0 {
        disarm();
        return;
    }
    // `CNTV_TVAL_EL0` is signed 32-bit (sign-extended); clamp to `i32::MAX` so values never go negative.
    let delta = ((f as u128 * ms as u128) / 1000).clamp(1, i32::MAX as u128) as u64;
    unsafe {
        asm!(
            "msr cntv_tval_el0, {delta}",
            "msr cntv_ctl_el0, {ctl}",
            "isb",
            delta = in(reg) delta,
            ctl = in(reg) 1u64, // ENABLE=1, IMASK=0
            options(nostack),
        );
    }
}

/// Disarm the EL1 Virtual Timer so no timer IRQs fire outside EL0 execution.
pub fn disarm() {
    unsafe {
        asm!(
            "msr cntv_ctl_el0, xzr",
            "isb",
            options(nostack),
        );
    }
}
