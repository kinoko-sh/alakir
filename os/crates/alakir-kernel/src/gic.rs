//! Minimal ARM GICv2 driver for QEMU `virt` (`GICD = 0x0800_0000`, `GICC = 0x0801_0000`).
//! Enables PPI 30 (ARM Generic EL1 Physical Timer) for preemptive EL0 scheduling.

use core::arch::asm;

use alakir_syscall::KERNEL_VMA_BASE;

pub const GICD_PHYS: u64 = 0x0800_0000;
pub const GICC_PHYS: u64 = 0x0801_0000;
pub const IRQ_EL1_PHYS_TIMER: u32 = 30;

const GICD_VIRT: usize = (KERNEL_VMA_BASE + GICD_PHYS) as usize;
const GICC_VIRT: usize = (KERNEL_VMA_BASE + GICC_PHYS) as usize;

const GICD_CTLR: usize = 0x000;
const GICD_ISENABLER0: usize = 0x100;
const GICD_ICENABLER0: usize = 0x180;
const GICD_ICPENDR0: usize = 0x280;
const GICD_IPRIORITYR: usize = 0x400;

const GICC_CTLR: usize = 0x000;
const GICC_PMR: usize = 0x004;
const GICC_IAR: usize = 0x00C;
const GICC_EOIR: usize = 0x010;

#[inline]
unsafe fn write_u32(addr: usize, val: u32) {
    unsafe { core::ptr::write_volatile(addr as *mut u32, val) };
}

#[inline]
unsafe fn read_u32(addr: usize) -> u32 {
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

/// Initialize GICv2 Distributor + CPU interface and unmask EL1 Physical Timer PPI (INTID 30).
pub fn init() {
    unsafe {
        write_u32(GICD_VIRT + GICD_CTLR, 0);
        // Disable and clear all SGI/PPI lines before unmasking only INTID 30.
        write_u32(GICD_VIRT + GICD_ICENABLER0, 0xFFFF_FFFF);
        write_u32(GICD_VIRT + GICD_ICPENDR0, 0xFFFF_FFFF);
        // Enable INTID 30 (PPI 14: Non-secure EL1 physical timer).
        write_u32(GICD_VIRT + GICD_ISENABLER0, 1u32 << IRQ_EL1_PHYS_TIMER);
        // Set priority 0x80 for INTID 30 (byte-accessible GICD_IPRIORITYR).
        core::ptr::write_volatile(
            (GICD_VIRT + GICD_IPRIORITYR + IRQ_EL1_PHYS_TIMER as usize) as *mut u8,
            0x80,
        );
        write_u32(GICD_VIRT + GICD_CTLR, 1);

        // Allow all interrupt priorities on CPU 0 and enable CPU interface.
        write_u32(GICC_VIRT + GICC_PMR, 0xFF);
        write_u32(GICC_VIRT + GICC_CTLR, 1);
        asm!("dsb sy", options(nostack));
    }
}

/// Acknowledge highest-priority pending IRQ. Returns raw `GICC_IAR` value (INTID in bits [9:0]).
#[inline]
pub fn ack() -> u32 {
    unsafe { read_u32(GICC_VIRT + GICC_IAR) }
}

/// Signal End-Of-Interrupt for a previously acknowledged `iar`.
#[inline]
pub fn eoi(iar: u32) {
    unsafe {
        write_u32(GICC_VIRT + GICC_EOIR, iar);
        asm!("dsb sy", options(nostack));
    }
}
