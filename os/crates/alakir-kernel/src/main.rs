#![no_std]
#![no_main]

mod cap;
mod elf;
mod gic;
mod mmu;
mod pci;
mod pmm;
mod proc;
mod psci;
mod rng;
mod timer;
mod uart;

use core::arch::global_asm;
use core::panic::PanicInfo;

use alakir_syscall::{
    INIT_MODE_FAULT_KERNEL_READ, INIT_MODE_FAULT_WX_WRITE, INIT_MODE_HELLO, INIT_MODE_PREEMPT_SPIN,
    VirtAddr, pack_boot_cluster_cfg,
};

use crate::cap::KernelCap;
use crate::pmm::virt_to_phys;
use crate::proc::ProcessOutcome;

global_asm!(include_str!("boot.S"));
global_asm!(include_str!("vectors.S"));

static INIT_ELF: &[u8] = include_bytes!(env!("ALAKIR_INIT_ELF"));
static SUPERVISOR_ELF: &[u8] = include_bytes!(env!("ALAKIR_SUPERVISOR_ELF"));
static BLKD_ELF: &[u8] = include_bytes!(env!("ALAKIR_BLKD_ELF"));
static CLIENT_ELF: &[u8] = include_bytes!(env!("ALAKIR_CLIENT_ELF"));
static NETD_ELF: &[u8] = include_bytes!(env!("ALAKIR_NETD_ELF"));
static WASM_SYS_ELF: &[u8] = include_bytes!(env!("ALAKIR_WASM_SYS_ELF"));
static TLSD_ELF: &[u8] = include_bytes!(env!("ALAKIR_TLSD_ELF"));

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
    mmu::install_kernel_wx_tables();
    gic::init();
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

    // Slice 06: Verify GICv2 + ARM Generic Timer preempts a zero-syscall EL0 CPU loop cleanly.
    let before_irqs = proc::preempt_irq_count();
    match proc::run_single_elf(INIT_ELF, INIT_MODE_PREEMPT_SPIN) {
        ProcessOutcome::Exited(0) => {
            let delta = proc::preempt_irq_count().saturating_sub(before_irqs);
            assert!(delta >= 1, "expected >=1 timer preemption IRQ during spin loop");
            kprintln!(
                "EL1: GICv2 + ARM timer preemption verified (preempt_irqs={}, quantum_ms=5)",
                delta
            );
        }
        other => panic!("preempt spin unexpected outcome: {other:?}"),
    }

    // Slice 03+10b: Discover page-isolated VirtIO-PCI devices (blk, net, rng) over PCIe ECAM Bus 0.
    let devs = pci::probe_virtio_pci();
    match devs.blk {
        Some(KernelCap::Mmio { paddr, pages, .. }) => kprintln!(
            "EL1: discovered virtio-blk-pci BAR at {:#x} ({} pages)",
            paddr.as_u64(),
            pages
        ),
        _ => panic!("no modern virtio-blk-pci device found on PCIe bus 0"),
    }
    let net_cap = match devs.net {
        Some(cap @ KernelCap::Mmio { paddr, pages, .. }) => {
            kprintln!(
                "EL1: discovered virtio-net-pci BAR at {:#x} ({} pages)",
                paddr.as_u64(),
                pages
            );
            cap
        }
        _ => panic!("no modern virtio-net-pci device found on PCIe bus 0"),
    };
    rng::init(devs.rng).expect("modern virtio-rng-pci required for hardware CSPRNG (fail-closed)");
    let mut probe_entropy = [0u8; 8];
    rng::fill_bytes(&mut probe_entropy).expect("virtio-rng-pci failed startup self-test");
    kprintln!("EL1: virtio-rng-pci hardware entropy ready (SYS_GETRANDOM active)");

    let (node_id, cluster_size) = pci::read_trusted_cluster_cfg(&net_cap);
    let boot_cfg = pack_boot_cluster_cfg(node_id, cluster_size);
    kprintln!(
        "EL1: trusted cluster identity derived from PCI NIC (node={}, cluster={})",
        node_id,
        cluster_size
    );

    let elfs = [
        INIT_ELF,
        SUPERVISOR_ELF,
        BLKD_ELF,
        CLIENT_ELF,
        NETD_ELF,
        WASM_SYS_ELF,
        TLSD_ELF,
    ];
    match proc::run_system(elfs, devs.blk, Some(net_cap), boot_cfg) {
        ProcessOutcome::Exited(0) => kprintln!("EL1: supervisor exited cleanly (code=0)"),
        other => panic!("supervisor unexpected outcome: {other:?}"),
    }
    rng::quiesce();

    kprintln!(
        "EL1: ALL SLICE 10 CHECKS PASSED (total_preempt_irqs={})",
        proc::preempt_irq_count()
    );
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
