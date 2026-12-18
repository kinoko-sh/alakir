use core::arch::asm;

const PSCI_0_2_FN_SYSTEM_OFF: u64 = 0x8400_0008;

/// Shut down QEMU `virt` cleanly via PSCI SYSTEM_OFF (`hvc #0`).
pub fn system_off() -> ! {
    unsafe {
        asm!(
            "hvc #0",
            in("x0") PSCI_0_2_FN_SYSTEM_OFF,
            options(noreturn, nostack),
        );
    }
}
