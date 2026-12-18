#![no_std]
#![no_main]

mod elf;
mod mmu;
mod pmm;
mod proc;
mod psci;
mod timer;
mod uart;

use core::arch::global_asm;
use core::panic::PanicInfo;

use alakir_syscall::{
    INIT_MODE_FAULT_KERNEL_READ, INIT_MODE_FAULT_WX_WRITE, INIT_MODE_HELLO,
};

use crate::pmm::virt_to_phys;
use crate::proc::{Process, ProcessOutcome};

global_asm!(include_str!("boot.S"));
global_asm!(include_str!("vectors.S"));

static INIT_ELF: &[u8] = include_bytes!(env!("ALAKIR_INIT_ELF"));

unsafe extern "C" {
    static __kernel_end: u8;
}

#[unsafe(no_mangle)]
extern "C" fn kernel_main(dtb_paddr: u64) -> ! {
    kprintln!("EL1: AlakirOS microkernel booted (dtb={:#x}, timer_hz={})", dtb_paddr, timer::freq_hz());

    let kernel_end_phys = virt_to_phys((&raw const __kernel_end) as u64);
    pmm::init(kernel_end_phys);
    let _kernel_pt = mmu::install_kernel_wx_tables();
    kprintln!("EL1: strict 4 KiB W^X TTBR1_EL1 active (free_ram_start={:#x})", kernel_end_phys);

    // 1. Happy path: EL0 prints via syscall, verifies kernel pointer rejection, exits 0.
    let mut p1 = Process::from_elf(1, INIT_ELF, INIT_MODE_HELLO);
    match p1.run() {
        ProcessOutcome::Exited(0) => kprintln!("EL1: process {} exited cleanly (code=0)", p1.pid),
        other => panic!("process {} unexpected outcome: {other:?}", p1.pid),
    }

    // 2. Hardware isolation: EL0 tries to read EL1 TTBR1 kernel memory -> Data Abort (EC=0x24).
    let mut p2 = Process::from_elf(2, INIT_ELF, INIT_MODE_FAULT_KERNEL_READ);
    match p2.run() {
        ProcessOutcome::Fault { ec: 0x24, esr, far, elr } => {
            kprintln!(
                "EL1: trapped EL0 kernel-read fault (pid={}, ec=0x24, esr={:#x}, far={:#x}, elr={:#x})",
                p2.pid, esr, far, elr
            );
        }
        other => panic!("process {} expected EC=0x24 fault, got: {other:?}", p2.pid),
    }

    // 3. Hardware W^X isolation: EL0 tries to overwrite its own RX .text page -> Data Abort (EC=0x24).
    let mut p3 = Process::from_elf(3, INIT_ELF, INIT_MODE_FAULT_WX_WRITE);
    match p3.run() {
        ProcessOutcome::Fault { ec: 0x24, esr, far, elr } => {
            kprintln!(
                "EL1: trapped EL0 W^X violation (pid={}, ec=0x24, esr={:#x}, far={:#x}, elr={:#x})",
                p3.pid, esr, far, elr
            );
        }
        other => panic!("process {} expected EC=0x24 W^X fault, got: {other:?}", p3.pid),
    }

    kprintln!("EL1: ALL SLICE 01 CHECKS PASSED");
    psci::system_off();
}

#[unsafe(no_mangle)]
extern "C" fn el1_trap_handler(esr: u64, far: u64, elr: u64) -> ! {
    kprintln!("EL1 FATAL SYNC TRAP: esr={:#x} far={:#x} elr={:#x}", esr, far, elr);
    psci::system_off();
}

#[unsafe(no_mangle)]
extern "C" fn el1_unhandled_handler(esr: u64, far: u64, elr: u64) -> ! {
    kprintln!("EL1 FATAL UNHANDLED VECTOR: esr={:#x} far={:#x} elr={:#x}", esr, far, elr);
    psci::system_off();
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kprintln!("EL1 PANIC: {}", info);
    psci::system_off();
}
