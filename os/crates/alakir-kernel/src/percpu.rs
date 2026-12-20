//! Per-CPU EL1 kernel state reachable in O(1) via `TPIDR_EL1`.
//!
//! Layout contract shared with `vectors.S` and `boot.S` (verified by compile-time `offset_of!`):
//!   offset 0: `saved_sp: u64`  (used by `enter_el0` / `el0_exit_to_kernel`)
//!   offset 8: `stack_top: u64` (used by `_secondary_start` after enabling MMU)

use core::arch::asm;
use core::mem::offset_of;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use alakir_syscall::KERNEL_VMA_BASE;

/// Maximum supported CPU cores (GICv3 scales cleanly to 64+ cores; unused slots allocate 0 stacks).
pub const MAX_CPUS: usize = 64;

/// 64 KiB EL1 kernel stack per secondary CPU (matching CPU 0's 64 KiB stack in `linker.ld`),
/// placed above a 64 KiB unmapped guard region in a dedicated VA window.
pub const CPU_STACK_PAGES: u64 = 16;
pub const CPU_STACK_BYTES: u64 = CPU_STACK_PAGES * 4096;
pub const CPU_STACK_SLOT_STRIDE: u64 = 2 * CPU_STACK_BYTES; // 64 KiB guard + 64 KiB stack
pub const CPU_STACK_VA_BASE: u64 = KERNEL_VMA_BASE + 0x0010_0000_0000;

#[repr(C, align(64))]
pub struct PerCpu {
    /// Offset 0: Saved EL1 SP across `enter_el0` -> `el0_exit_to_kernel`.
    pub saved_sp: u64,
    /// Offset 8: Top of this CPU's guarded 64 KiB EL1 stack.
    pub stack_top: u64,
    /// Offset 16: Dense logical CPU index (`0..online_count`).
    pub cpu_idx: u32,
    /// Offset 20: PID currently running on this CPU (`0` = idle/none).
    pub current_pid: AtomicU32,
    /// Physical `TTBR0_EL1` root of `current_pid` (cached for lock-free fast-path syscalls).
    pub current_pt_root: AtomicU64,
    /// Hardware MPIDR affinity (`Aff3|Aff2|Aff1|Aff0`).
    pub mpidr: AtomicU64,
    /// Round-robin scheduler scan cursor local to this CPU.
    pub scan_cursor: AtomicU32,
    /// Set true by each core once its GICv3 redistributor + CPU interface are live.
    pub online: AtomicBool,
    /// True while this core is executing in EL0 (`enter_el0` active).
    pub in_el0: AtomicBool,
    /// True while this core is inside `proc::run_cpu_loop()`.
    pub in_run_loop: AtomicBool,
    /// True while this core is parked in `wfi` waiting for work.
    pub idle: AtomicBool,
    /// Set true once this core has permanently parked in DAIF-masked `wfe` during fatal panic halt.
    pub panicked_parked: AtomicBool,
    /// Per-CPU ARM Generic Timer preemption IRQ counter.
    pub timer_irqs: AtomicU64,
    /// Per-CPU GICv3 SGI reschedule IPI counter.
    pub ipi_irqs: AtomicU64,
    /// Per-CPU EL0 entry counter (proves genuine multi-core EL0 execution).
    pub el0_entries: AtomicU64,
}

const _: () = assert!(offset_of!(PerCpu, saved_sp) == 0);
const _: () = assert!(offset_of!(PerCpu, stack_top) == 8);

impl PerCpu {
    const fn new() -> Self {
        Self {
            saved_sp: 0,
            stack_top: 0,
            cpu_idx: 0,
            current_pid: AtomicU32::new(0),
            current_pt_root: AtomicU64::new(0),
            mpidr: AtomicU64::new(0),
            scan_cursor: AtomicU32::new(1),
            online: AtomicBool::new(false),
            in_el0: AtomicBool::new(false),
            in_run_loop: AtomicBool::new(false),
            idle: AtomicBool::new(false),
            panicked_parked: AtomicBool::new(false),
            timer_irqs: AtomicU64::new(0),
            ipi_irqs: AtomicU64::new(0),
            el0_entries: AtomicU64::new(0),
        }
    }
}

#[unsafe(no_mangle)]
pub static mut PERCPU_TABLE: [PerCpu; MAX_CPUS] = [const { PerCpu::new() }; MAX_CPUS];

/// Direct pointer table indexed by `cpu_idx` for `_secondary_start` in `boot.S`
/// (avoids hardcoding `size_of::<PerCpu>()` in assembly).
#[unsafe(no_mangle)]
pub static mut SECONDARY_PERCPU_PTRS: [u64; MAX_CPUS] = [0; MAX_CPUS];

/// Total CPU slots discovered from DTB (`0..discovered_count`); check `slot(i).online` for live cores.
static DISCOVERED_CPUS: AtomicUsize = AtomicUsize::new(1);

#[inline]
pub fn read_mpidr_affinity() -> u64 {
    let raw: u64;
    unsafe { asm!("mrs {}, mpidr_el1", out(reg) raw, options(nomem, nostack)) };
    crate::fdt::mpidr_affinity(raw)
}

/// Initialize CPU 0's `PerCpu` slot and install its pointer in `TPIDR_EL1`.
pub fn init_bsp(mpidr: u64, bsp_stack_top: u64) {
    unsafe {
        let p = &raw mut PERCPU_TABLE[0];
        (*p).cpu_idx = 0;
        (*p).stack_top = bsp_stack_top;
        (*p).mpidr.store(mpidr, Ordering::Relaxed);
        (*p).online.store(true, Ordering::Release);
        asm!("msr tpidr_el1, {}", in(reg) p as u64, options(nostack));
        asm!("isb", options(nostack));
    }
}

/// Pre-populate a secondary CPU's `PerCpu` slot before `PSCI CPU_ON`.
pub fn init_secondary_slot(cpu_idx: usize, mpidr: u64, stack_top: u64) {
    assert!(cpu_idx > 0 && cpu_idx < MAX_CPUS);
    unsafe {
        let p = &raw mut PERCPU_TABLE[cpu_idx];
        (*p).cpu_idx = cpu_idx as u32;
        (*p).stack_top = stack_top;
        (*p).mpidr.store(mpidr, Ordering::Relaxed);
        (*p).scan_cursor.store((cpu_idx as u32) + 1, Ordering::Relaxed);
        SECONDARY_PERCPU_PTRS[cpu_idx] = p as u64;
    }
}

#[inline(always)]
pub fn try_current() -> Option<&'static PerCpu> {
    let ptr: u64;
    unsafe { asm!("mrs {}, tpidr_el1", out(reg) ptr, options(nomem, nostack)) };
    if ptr == 0 {
        None
    } else {
        Some(unsafe { &*(ptr as *const PerCpu) })
    }
}

#[inline(always)]
pub fn current() -> &'static PerCpu {
    try_current().expect("TPIDR_EL1 not initialized")
}

#[inline]
pub fn slot(idx: usize) -> &'static PerCpu {
    unsafe { &*(&raw const PERCPU_TABLE).cast::<PerCpu>().add(idx) }
}

pub fn set_discovered_count(n: usize) {
    DISCOVERED_CPUS.store(n.clamp(1, MAX_CPUS), Ordering::Release);
}

#[inline]
pub fn discovered_count() -> usize {
    DISCOVERED_CPUS.load(Ordering::Acquire)
}

pub fn online_count() -> usize {
    let n = discovered_count();
    (0..n)
        .filter(|&i| slot(i).online.load(Ordering::Acquire))
        .count()
}

pub fn total_timer_irqs() -> u64 {
    let n = discovered_count();
    let mut sum = 0u64;
    for i in 0..n {
        sum = sum.saturating_add(slot(i).timer_irqs.load(Ordering::Relaxed));
    }
    sum
}

pub fn total_ipi_irqs() -> u64 {
    let n = discovered_count();
    let mut sum = 0u64;
    for i in 0..n {
        sum = sum.saturating_add(slot(i).ipi_irqs.load(Ordering::Relaxed));
    }
    sum
}

pub fn active_el0_cpus() -> usize {
    let n = discovered_count();
    let mut count = 0usize;
    for i in 0..n {
        if slot(i).el0_entries.load(Ordering::Relaxed) > 0 {
            count += 1;
        }
    }
    count
}
