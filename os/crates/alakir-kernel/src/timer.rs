use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

use alakir_syscall::KERNEL_VMA_BASE;

/// QEMU `virt` / ARM SBSA PrimeCell PL031 RTC physical base (`RTCDR` at offset `0x000`).
pub const PL031_PHYS: u64 = 0x0901_0000;
/// Fallback UTC baseline (2026-01-01T00:00:00Z) if PL031 RTC reads 0 or implausibly old.
const FALLBACK_EPOCH_SECS: u64 = 1_767_225_600;
/// Reject RTC values older than `FALLBACK_EPOCH_SECS` (2026-01-01, strictly after Cluster PKI
/// `not_before = 2025-01-01`) so misconfigured RTC hardware never triggers `CertNotValidYet`.
const MIN_PLAUSIBLE_EPOCH_SECS: u64 = FALLBACK_EPOCH_SECS;
/// Reject bus-float (`0xFFFF_FFFF` = Feb 2106) or corrupt future timestamps (`> 2099-12-31Z`)
/// so bogus RTC values never cause instant `CertExpired` failures across all TLS/SigV4 checks.
const MAX_PLAUSIBLE_EPOCH_SECS: u64 = 4_102_444_799;

static BOOT_UNIX_MS: AtomicU64 = AtomicU64::new(FALLBACK_EPOCH_SECS * 1000);
static BOOT_UPTIME_MS: AtomicU64 = AtomicU64::new(0);

/// Anchor `wall_clock_ms()` using UEFI `RuntimeServices->GetTime()` (if provided via
/// `AlakirBootInfo.boot_unix_secs`) or ARM PrimeCell PL031 `RTCDR` (ONLY when `allow_pl031` is
/// true, avoiding an unmapped MMIO external abort on ACPI-only VMs without PL031), advancing
/// monotonically with millisecond resolution from `CNTVCT_EL0`.
pub fn init_wall_clock(uefi_unix_secs: u64, allow_pl031: bool) -> (u64, &'static str) {
    let (unix_secs, source) =
        if (MIN_PLAUSIBLE_EPOCH_SECS..=MAX_PLAUSIBLE_EPOCH_SECS).contains(&uefi_unix_secs) {
            (uefi_unix_secs, "uefi-rtc")
        } else if allow_pl031 {
            let raw_secs =
                unsafe { crate::mmio::r32((KERNEL_VMA_BASE + PL031_PHYS) as usize) } as u64;
            if raw_secs != (u32::MAX as u64)
                && (MIN_PLAUSIBLE_EPOCH_SECS..=MAX_PLAUSIBLE_EPOCH_SECS).contains(&raw_secs)
            {
                (raw_secs, "pl031")
            } else {
                (FALLBACK_EPOCH_SECS, "fallback")
            }
        } else {
            (FALLBACK_EPOCH_SECS, "fallback")
        };
    let anchor_uptime = uptime_ms();
    BOOT_UPTIME_MS.store(anchor_uptime, Ordering::Release);
    BOOT_UNIX_MS.store(unix_secs.saturating_mul(1000), Ordering::Release);
    (unix_secs, source)
}

/// Real UTC wall-clock time in milliseconds since Unix epoch (monotonically non-decreasing).
#[inline]
pub fn wall_clock_ms() -> u64 {
    let base_unix = BOOT_UNIX_MS.load(Ordering::Acquire);
    let base_up = BOOT_UPTIME_MS.load(Ordering::Acquire);
    base_unix.saturating_add(uptime_ms().saturating_sub(base_up))
}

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

/// Convert milliseconds to hardware `CNTVCT_EL0` ticks (minimum 1 tick when `freq_hz > 0`).
#[inline]
pub fn ms_to_ticks(ms: u64) -> u64 {
    let f = freq_hz() as u128;
    if f == 0 {
        return 0;
    }
    ((f * ms as u128) / 1000).max(1) as u64
}

/// Arm the ARM Generic EL1 Virtual Timer (PPI INTID 27) to fire after `delta_ticks` counter ticks.
/// Uses `CNTV_*_EL0` so preemption and timed idle wakeups work identically on QEMU TCG, HVF, KVM, and bare metal.
pub fn arm_ticks(delta_ticks: u64) {
    if freq_hz() == 0 {
        disarm();
        return;
    }
    // `CNTV_TVAL_EL0` is signed 32-bit (sign-extended); clamp to `1..=i32::MAX` so values never go negative.
    let delta = delta_ticks.clamp(1, i32::MAX as u64);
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

/// Arm the ARM Generic EL1 Virtual Timer (PPI INTID 27) to fire after `ms` milliseconds.
pub fn arm_quantum_ms(ms: u64) {
    let delta = ms_to_ticks(ms);
    if delta == 0 {
        disarm();
        return;
    }
    arm_ticks(delta);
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
