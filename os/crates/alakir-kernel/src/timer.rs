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
    unsafe { asm!("mrs {}, cntpct_el0", out(reg) t, options(nomem, nostack)) };
    t
}

pub fn uptime_ms() -> u64 {
    let f = freq_hz() as u128;
    if f == 0 {
        return 0;
    }
    ((ticks() as u128 * 1000) / f) as u64
}
