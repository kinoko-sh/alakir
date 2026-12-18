#![no_std]
#![no_main]

mod cap;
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
    INIT_MODE_FAULT_KERNEL_READ, INIT_MODE_FAULT_WX_WRITE, INIT_MODE_HELLO, VirtAddr,
};

use crate::cap::{KernelCap, VirtioDeviceId};
use crate::pmm::virt_to_phys;
use crate::proc::ProcessOutcome;

global_asm!(include_str!("boot.S"));
global_asm!(include_str!("vectors.S"));

static INIT_ELF: &[u8] = include_bytes!(env!("ALAKIR_INIT_ELF"));
static SUPERVISOR_ELF: &[u8] = include_bytes!(env!("ALAKIR_SUPERVISOR_ELF"));
static BLKD_ELF: &[u8] = include_bytes!(env!("ALAKIR_BLKD_ELF"));
static CLIENT_ELF: &[u8] = include_bytes!(env!("ALAKIR_CLIENT_ELF"));

unsafe extern "C" {
    static __kernel_end: u8;
}

#[unsafe(no_mangle)]
extern "C" fn kernel_main(dtb_paddr: u64) -> ! {
    kprintln!(
        "EL1: AlakirOS microkernel booted (dtb={:#x}, timer_hz={})",
        dtb_paddr,
        timer::freq_hz()
    );

    let kernel_end_phys = virt_to_phys(VirtAddr((&raw const __kernel_end) as u64));
    pmm::init(kernel_end_phys);
    let _kernel_pt = mmu::install_kernel_wx_tables();
    kprintln!(
        "EL1: strict 4 KiB W^X TTBR1_EL1 active (free_ram_start={:#x})",
        kernel_end_phys.as_u64()
    );

    // Slice 01 regression checks: EL0 hello + kernel-read fault + W^X write fault.
    match proc::run_single_elf(INIT_ELF, INIT_MODE_HELLO) {
        ProcessOutcome::Exited(0) => kprintln!("EL1: process 1 exited cleanly (code=0)"),
        other => panic!("process 1 unexpected outcome: {other:?}"),
    }
    match proc::run_single_elf(INIT_ELF, INIT_MODE_FAULT_KERNEL_READ) {
        ProcessOutcome::Fault {
            ec: 0x24,
            esr,
            far,
            elr,
        } => {
            kprintln!(
                "EL1: trapped EL0 kernel-read fault (pid=2, ec=0x24, esr={:#x}, far={:#x}, elr={:#x})",
                esr, far, elr
            );
        }
        other => panic!("process 2 expected EC=0x24 fault, got: {other:?}"),
    }
    match proc::run_single_elf(INIT_ELF, INIT_MODE_FAULT_WX_WRITE) {
        ProcessOutcome::Fault {
            ec: 0x24,
            esr,
            far,
            elr,
        } => {
            kprintln!(
                "EL1: trapped EL0 W^X violation (pid=3, ec=0x24, esr={:#x}, far={:#x}, elr={:#x})",
                esr, far, elr
            );
        }
        other => panic!("process 3 expected EC=0x24 W^X fault, got: {other:?}"),
    }

    // Slice 02: Probe virtio-blk MMIO and boot EL0 supervisor -> blkd + client.
    let blk_mmio = cap::probe_virtio_mmio(VirtioDeviceId::Block);
    if let Some(KernelCap::Mmio { paddr, offset, .. }) = blk_mmio {
        kprintln!(
            "EL1: discovered virtio-blk at {:#x} (page={:#x}, off={:#x})",
            paddr.as_u64() + offset as u64,
            paddr.as_u64(),
            offset
        );
    } else {
        panic!("no virtio-blk v2 device found on virtio-mmio bus");
    }

    let elfs = [INIT_ELF, SUPERVISOR_ELF, BLKD_ELF, CLIENT_ELF];
    match proc::run_system(elfs, blk_mmio) {
        ProcessOutcome::Exited(0) => kprintln!("EL1: supervisor exited cleanly (code=0)"),
        other => panic!("supervisor unexpected outcome: {other:?}"),
    }

    kprintln!("EL1: ALL SLICE 02 CHECKS PASSED");
    psci::system_off();
}

#[unsafe(no_mangle)]
extern "C" fn el1_trap_handler(esr: u64, far: u64, elr: u64) -> ! {
    kprintln!(
        "EL1 FATAL SYNC TRAP: esr={:#x} far={:#x} elr={:#x}",
        esr, far, elr
    );
    psci::system_off();
}

#[unsafe(no_mangle)]
extern "C" fn el1_unhandled_handler(esr: u64, far: u64, elr: u64) -> ! {
    kprintln!(
        "EL1 FATAL UNHANDLED VECTOR: esr={:#x} far={:#x} elr={:#x}",
        esr, far, elr
    );
    psci::system_off();
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kprintln!("EL1 PANIC: {}", info);
    psci::system_off();
}
