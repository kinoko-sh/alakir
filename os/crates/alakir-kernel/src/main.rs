#![no_std]
#![no_main]

mod cap;
mod elf;
mod fdt;
mod gic;
mod gpu;
mod mmio;
mod mmu;
mod pci;
mod percpu;
mod pmm;
mod proc;
mod psci;
mod rng;
mod spin;
mod timer;
mod uart;

use core::arch::global_asm;
use core::fmt;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

use alakir_syscall::{
    INIT_MODE_ANON_MEM_TEST, INIT_MODE_EXIT_SILENT, INIT_MODE_FAULT_KERNEL_READ,
    INIT_MODE_FAULT_WX_WRITE, INIT_MODE_HELLO, INIT_MODE_PREEMPT_SPIN, VirtAddr,
    pack_boot_cluster_cfg,
};

use crate::cap::KernelCap;
use crate::fdt::PsciConduit;
use crate::pmm::virt_to_phys;
use crate::proc::ProcessOutcome;
use crate::uart::Uart;

global_asm!(include_str!("boot.S"));
global_asm!(include_str!("vectors.S"));

static INIT_ELF: &[u8] = include_bytes!(env!("ALAKIR_INIT_ELF"));
static SUPERVISOR_ELF: &[u8] = include_bytes!(env!("ALAKIR_SUPERVISOR_ELF"));
static BLKD_ELF: &[u8] = include_bytes!(env!("ALAKIR_BLKD_ELF"));
static CLIENT_ELF: &[u8] = include_bytes!(env!("ALAKIR_CLIENT_ELF"));
static NETD_ELF: &[u8] = include_bytes!(env!("ALAKIR_NETD_ELF"));
static WASM_SYS_ELF: &[u8] = include_bytes!(env!("ALAKIR_WASM_SYS_ELF"));
static TLSD_ELF: &[u8] = include_bytes!(env!("ALAKIR_TLSD_ELF"));
static WASM_WORKER_ELF: &[u8] = include_bytes!(env!("ALAKIR_WASM_WORKER_ELF"));
static INGRESSD_ELF: &[u8] = include_bytes!(env!("ALAKIR_INGRESSD_ELF"));

static MAPPED_GICR_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" {
    static __kernel_end: u8;
    static __stack_top: u8;
    fn secondary_start_phys() -> u64;
}

#[unsafe(no_mangle)]
extern "C" fn secondary_main(cpu_idx: u64) -> ! {
    let idx = cpu_idx as usize;
    let gicr_bytes = MAPPED_GICR_BYTES.load(Ordering::Acquire);
    gic::init_cpu(gicr_bytes);
    percpu::slot(idx).online.store(true, Ordering::Release);
    proc::secondary_entry_loop();
}

#[unsafe(no_mangle)]
extern "C" fn kernel_main(dtb_paddr: u64, booted_from_el2: u64) -> ! {
    let boot_mpidr = percpu::read_mpidr_affinity();
    percpu::init_bsp(boot_mpidr, (&raw const __stack_top) as u64);

    // Parse BootInfo/DTB while the boot 4 GiB RAM mapping covers `0x4000_0000..0x1_3FFF_FFFF`.
    // When booted as a bare ELF (`x0 == 0`, no DTB in RAM), discover hardware CPU MPIDRs
    // directly from the GICv3 Redistributor `GICR_TYPER` table (`0x080A_0000`).
    let mut topo = fdt::parse(dtb_paddr, boot_mpidr, booted_from_el2 != 0);
    if !topo.from_dtb {
        gic::discover_cpus_from_gicr(&mut topo);
    }
    psci::set_conduit(topo.psci_conduit);
    let conduit_str = match topo.psci_conduit {
        PsciConduit::Hvc => "hvc",
        PsciConduit::Smc => "smc",
    };

    kprintln!(
        "EL1: AlakirOS microkernel booted (arg={:#x}, timer_hz={}, cpus={}, src={}, ram_mib={} ({}), psci={})",
        dtb_paddr,
        timer::freq_hz(),
        topo.cpu_count,
        if topo.from_uefi {
            "uefi"
        } else if topo.from_dtb {
            "dtb"
        } else {
            "gicr"
        },
        topo.ram_size / (1024 * 1024),
        topo.ram_source.as_str(),
        conduit_str
    );

    let kernel_end_phys = virt_to_phys(VirtAddr((&raw const __kernel_end) as u64));
    pmm::init(kernel_end_phys, topo.ram_size);
    let (gicr_bytes, stack_tops) = mmu::install_kernel_wx_tables(topo.cpu_count);
    MAPPED_GICR_BYTES.store(gicr_bytes, Ordering::Release);
    // Quiesce ALL firmware-enabled PCIe devices (Buses 0..15) and reset VirtIO controllers
    // IMMEDIATELY after TTBR1_EL1 maps ECAM/MMIO, BEFORE reclaiming UEFI BootServicesData
    // frames in PMM self-tests or EL0 runs so lingering UEFI DMA rings can never corrupt RAM!
    let devs = pci::probe_virtio_pci();
    if let Some(gpu_bar) = gpu::init(devs.gpu) {
        Uart::replay_ring_to_gpu();
        kprintln!(
            "EL1: virtio-gpu-pci 640x480 console active (bar={:#x})",
            gpu_bar
        );
    }
    let allow_pl031 = !topo.from_uefi || topo.from_dtb;
    let (boot_unix_secs, rtc_src) = timer::init_wall_clock(topo.boot_unix_secs, allow_pl031);
    gic::init_distributor();
    gic::init_cpu(gicr_bytes);
    kprintln!(
        "EL1: strict 4 KiB W^X TTBR1_EL1 + GICv3 active (free_ram_start={:#x}, free_4k_frames={}/{}, free_contig_frames={}, utc_secs={}, rtc={})",
        kernel_end_phys.as_u64(),
        pmm::free_4k_frames(),
        pmm::total_4k_frames(),
        pmm::free_contig_frames(),
        boot_unix_secs,
        rtc_src
    );

    pmm::run_self_tests();
    let baseline_4k = pmm::free_4k_frames();

    // Run single-core Slice 01/06 isolation & timer-preemption checks BEFORE bringing secondaries online.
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

    let before_irqs = proc::preempt_irq_count();
    match proc::run_single_elf(INIT_ELF, INIT_MODE_PREEMPT_SPIN) {
        ProcessOutcome::Exited(0) => {
            let delta = proc::preempt_irq_count().saturating_sub(before_irqs);
            assert!(delta >= 1, "expected >=1 timer preemption IRQ during spin loop");
            kprintln!(
                "EL1: GICv3 + ARM timer preemption verified (preempt_irqs={}, quantum_ms=5)",
                delta
            );
        }
        other => panic!("preempt spin unexpected outcome: {other:?}"),
    }

    assert_eq!(
        pmm::free_4k_frames(),
        baseline_4k,
        "PMM leaked frames across single-ELF isolation/fault checks"
    );

    // Slice 16a-2 gate proof: verify `SYS_MAP_ANON` / `SYS_UNMAP_ANON`, W^X/bounds/quota checks,
    // credit-back on unmap, and 100% zero-leak reclamation of lingering anon pages on process exit.
    match proc::run_single_elf(INIT_ELF, INIT_MODE_ANON_MEM_TEST) {
        ProcessOutcome::Exited(0) => {
            let after_anon = pmm::free_4k_frames();
            assert_eq!(
                after_anon, baseline_4k,
                "PMM leaked frames across INIT_MODE_ANON_MEM_TEST: before={baseline_4k}, after={after_anon}"
            );
            kprintln!(
                "EL1: SYS_MAP_ANON/SYS_UNMAP_ANON + quota + zero-leak verified (free_4k_frames={})",
                after_anon
            );
        }
        other => panic!("anon mem test unexpected outcome: {other:?}"),
    }

    // Slice 16a-1 gate proof: 1,000x EL0 spawn/exit must reclaim 100% of owned + PT frames
    // (>35,000 frame alloc/free cycles, exceeding the entire 32,768-frame 128 MiB physical RAM).
    const ZERO_LEAK_ITERS: usize = 1000;
    for iter in 0..ZERO_LEAK_ITERS {
        match proc::run_single_elf(INIT_ELF, INIT_MODE_EXIT_SILENT) {
            ProcessOutcome::Exited(0) => {}
            other => panic!("PMM zero-leak iter {iter} unexpected outcome: {other:?}"),
        }
    }
    let after_zero_leak = pmm::free_4k_frames();
    assert_eq!(
        after_zero_leak, baseline_4k,
        "PMM frame leak across {ZERO_LEAK_ITERS}x spawn/exit: before={baseline_4k}, after={after_zero_leak}"
    );
    kprintln!(
        "EL1: PMM zero-leak verified ({}x spawn/exit, free_4k_frames={} unchanged)",
        ZERO_LEAK_ITERS,
        after_zero_leak
    );

    // Report page-isolated VirtIO-PCI devices (already quiesced & reset at boot).
    match devs.blk {
        Some(KernelCap::Mmio {
            paddr,
            pages,
            device_id,
            ..
        }) => {
            let name = if device_id == alakir_syscall::VIRTIO_PCI_DEV_SCSI {
                "virtio-scsi-pci"
            } else {
                "virtio-blk-pci"
            };
            kprintln!(
                "EL1: discovered {} BAR at {:#x} ({} pages)",
                name,
                paddr.as_u64(),
                pages
            );
        }
        _ => panic!("no modern virtio-blk-pci or virtio-scsi-pci device found on PCIe buses 0..15"),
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
        _ => panic!("no modern virtio-net-pci device found on PCIe buses 0..15"),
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

    // Bring secondary CPUs online via PSCI CPU_ON (all TTBR1_EL1 mappings & stacks are already frozen).
    percpu::set_discovered_count(topo.cpu_count);
    let entry_phys = unsafe { secondary_start_phys() };
    let mut online = 1usize;
    for (i, &stack_top) in stack_tops.iter().enumerate().take(topo.cpu_count).skip(1) {
        percpu::init_secondary_slot(i, topo.cpus[i], stack_top);
        unsafe { core::arch::asm!("dsb ishst", options(nostack)) };
        match psci::cpu_on(topo.cpus[i], entry_phys, i as u64) {
            Ok(()) => {
                let mut ready = false;
                let deadline_ms = timer::uptime_ms().saturating_add(1000);
                while timer::uptime_ms() < deadline_ms {
                    if percpu::slot(i).online.load(Ordering::Acquire) {
                        ready = true;
                        break;
                    }
                    core::hint::spin_loop();
                }
                if ready {
                    online += 1;
                } else {
                    kprintln!(
                        "EL1: WARN secondary CPU {} (mpidr={:#x}) timed out waiting for online",
                        i,
                        topo.cpus[i]
                    );
                }
            }
            Err(code) => {
                kprintln!(
                    "EL1: WARN PSCI CPU_ON failed for CPU {} (mpidr={:#x}, err={})",
                    i,
                    topo.cpus[i],
                    code
                );
            }
        }
    }
    kprintln!(
        "EL1: GICv3 SMP active ({}/{} CPUs online via PSCI CPU_ON, entry={:#x})",
        online,
        topo.cpu_count,
        entry_phys
    );

    let elfs = [
        INIT_ELF,
        SUPERVISOR_ELF,
        BLKD_ELF,
        CLIENT_ELF,
        NETD_ELF,
        WASM_SYS_ELF,
        TLSD_ELF,
        WASM_WORKER_ELF,
        INGRESSD_ELF,
    ];
    match proc::run_system(elfs, devs.blk, Some(net_cap), boot_cfg) {
        ProcessOutcome::Exited(0) => kprintln!("EL1: supervisor exited cleanly (code=0)"),
        other => panic!("supervisor unexpected outcome: {other:?}"),
    }
    let after_system_4k = pmm::free_4k_frames();
    assert_eq!(
        after_system_4k, baseline_4k,
        "PMM leaked 4K frames across SMP run_system lifecycle: before={baseline_4k}, after={after_system_4k}"
    );
    rng::quiesce();
    let peak_online = percpu::online_count();
    proc::shutdown_secondaries();
    assert_eq!(
        percpu::online_count(),
        1,
        "secondary CPUs must be offline after shutdown_secondaries"
    );

    kprintln!(
        "EL1: ALL SLICE 11 CHECKS PASSED (online_cpus={}, smp_active_cpus={}, total_preempt_irqs={}, total_ipis={})",
        peak_online,
        percpu::active_el0_cpus(),
        proc::preempt_irq_count(),
        percpu::total_ipi_irqs()
    );
    gpu::quiesce();
    psci::system_off();
}

static PANIC_OWNER: AtomicU32 = AtomicU32::new(u32::MAX);

fn claim_panic_and_halt(args: fmt::Arguments<'_>) -> ! {
    unsafe { core::arch::asm!("msr daifset, #0xf", "isb", options(nomem, nostack)) };
    let me = percpu::try_current();
    let my_cpu = me.map_or(0, |p| p.cpu_idx);
    proc::broadcast_panic_stop();

    if PANIC_OWNER
        .compare_exchange(u32::MAX, my_cpu, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        // Another CPU already owns the fatal panic/trap report; park cleanly without touching locks.
        if let Some(p) = me {
            p.panicked_parked.store(true, Ordering::Release);
        }
        loop {
            unsafe { core::arch::asm!("msr daifset, #0xf", "wfe", options(nomem, nostack)) };
        }
    }

    proc::wait_for_other_cpus_parked_and_quiesce(my_cpu);
    Uart::write_panic_line(args);

    if gpu::is_active() {
        Uart::render_ring_panic_screen();
        #[cfg(not(feature = "test-hooks"))]
        {
            // Keep the crimson VNC panic screen alive so operators can inspect the exact trap/panic line.
            loop {
                unsafe { core::arch::asm!("msr daifset, #0xf", "wfe", options(nomem, nostack)) };
            }
        }
    }
    psci::system_off();
}

#[unsafe(no_mangle)]
extern "C" fn el1_trap_handler(esr: u64, far: u64, elr: u64) -> ! {
    claim_panic_and_halt(format_args!(
        "EL1 FATAL SYNC TRAP: esr={:#x} far={:#x} elr={:#x}",
        esr, far, elr
    ));
}

#[unsafe(no_mangle)]
extern "C" fn el1_unhandled_handler(esr: u64, far: u64, elr: u64) -> ! {
    claim_panic_and_halt(format_args!(
        "EL1 FATAL UNHANDLED VECTOR: esr={:#x} far={:#x} elr={:#x}",
        esr, far, elr
    ));
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    claim_panic_and_halt(format_args!("EL1 PANIC: {}", info));
}
