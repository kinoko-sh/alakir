//! ARM PSCI 0.2+ power-state management (`CPU_ON`, `CPU_OFF`, `AFFINITY_INFO`, `SYSTEM_OFF`).
//! Selects `hvc #0` vs `smc #0` dynamically from the DTB `/psci/method` property.

use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::fdt::PsciConduit;

const PSCI_0_2_FN_CPU_OFF: u64 = 0x8400_0002;
const PSCI_0_2_FN64_CPU_ON: u64 = 0xC400_0003;
const PSCI_0_2_FN64_AFFINITY_INFO: u64 = 0xC400_0004;
const PSCI_0_2_FN_SYSTEM_OFF: u64 = 0x8400_0008;

pub const PSCI_SUCCESS: i64 = 0;
pub const PSCI_ALREADY_ON: i64 = -4;
pub const AFFINITY_OFF: i64 = 1;

static USE_SMC: AtomicBool = AtomicBool::new(false);

pub fn set_conduit(conduit: PsciConduit) {
    USE_SMC.store(conduit == PsciConduit::Smc, Ordering::Release);
}

#[inline]
fn call(fn_id: u64, arg0: u64, arg1: u64, arg2: u64) -> i64 {
    let ret: i64;
    if USE_SMC.load(Ordering::Acquire) {
        unsafe {
            asm!(
                "smc #0",
                inlateout("x0") fn_id => ret,
                in("x1") arg0,
                in("x2") arg1,
                in("x3") arg2,
                options(nostack),
            );
        }
    } else {
        unsafe {
            asm!(
                "hvc #0",
                inlateout("x0") fn_id => ret,
                in("x1") arg0,
                in("x2") arg1,
                in("x3") arg2,
                options(nostack),
            );
        }
    }
    ret
}

/// Power on secondary CPU identified by hardware `target_mpidr`, jumping to `entry_phys(context_id)`.
pub fn cpu_on(target_mpidr: u64, entry_phys: u64, context_id: u64) -> Result<(), i64> {
    let ret = call(PSCI_0_2_FN64_CPU_ON, target_mpidr, entry_phys, context_id);
    if ret == PSCI_SUCCESS || ret == PSCI_ALREADY_ON {
        Ok(())
    } else {
        Err(ret)
    }
}

/// Query PSCI `AFFINITY_INFO` for `target_mpidr` (`0 = ON`, `1 = OFF`, `2 = ON_PENDING`).
pub fn affinity_info(target_mpidr: u64) -> i64 {
    call(PSCI_0_2_FN64_AFFINITY_INFO, target_mpidr, 0, 0)
}

/// Power off the calling secondary CPU cleanly before system shutdown.
pub fn cpu_off() -> ! {
    let _ = call(PSCI_0_2_FN_CPU_OFF, 0, 0, 0);
    loop {
        unsafe { asm!("wfi", options(nomem, nostack)) };
    }
}

/// Shut down the machine cleanly via PSCI `SYSTEM_OFF`.
pub fn system_off() -> ! {
    let _ = call(PSCI_0_2_FN_SYSTEM_OFF, 0, 0, 0);
    loop {
        unsafe { asm!("wfi", options(nomem, nostack)) };
    }
}
