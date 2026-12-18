use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};

use alakir_syscall::{
    Badge, CapSlot, ELF_COUNT, ElfId, MAX_GETRANDOM_LEN, MAX_GRANT_BADGE, NOTIFY_BADGE, PhysAddr,
    SUP_CAP_BLK_MMIO, SUP_CAP_NET_MMIO, SUP_CAP_ROOT, SYS_ALLOC_DMA, SYS_CLOCK_MS, SYS_EXIT,
    SYS_GETRANDOM, SYS_GRANT, SYS_IPC_CALL, SYS_IPC_RECV, SYS_IPC_REPLY, SYS_MAP_MMIO,
    SYS_MAP_SHARED, SYS_NEW_ENDPOINT, SYS_NEW_SHARED, SYS_NOTIFY, SYS_SPAWN, SYS_START,
    SYS_WAIT_EXIT, SYS_WRITE, SYS_YIELD, SysError, USER_ANON_HEAP_BASE, USER_ANON_HEAP_END,
    USER_STACK_BASE, USER_STACK_END, USER_STACK_GUARD_VA, USER_STACK_PAGES, USER_VA_MAX,
    USER_VA_MIN, VirtAddr,
};

use crate::cap::{CapTable, KernelCap, RIGHT_RECV, RIGHT_SEND};
use crate::elf;
use crate::gic::{self, IRQ_EL1_VIRT_TIMER, IRQ_SGI_RESCHED};
use crate::mmu::{self, PagePerm, PageTable};
use crate::pci;
use crate::percpu;
use crate::pmm::{self, PAGE_SIZE, phys_to_virt};
use crate::psci;
use crate::rng;
use crate::spin::SpinLock;
use crate::timer;
use crate::uart::Uart;

pub const MAX_PROCS: usize = 16;

const MAX_WRITE_LEN: usize = 4096;
const MAX_ALLOC_PAGES: u64 = 32;
const MAX_SHARED_PAGES: u64 = 64; // 256 KiB max per SYS_NEW_SHARED (DeployShm)
const MAX_ELF_IMAGE_PAGES: u64 = 5120; // Per-process static ELF image quota (20 MiB)
const MAX_DYNAMIC_MAPPED_PAGES: u64 = 512; // Per-process dynamic MMIO/SHM/DMA mapping quota (2 MiB)

const PREEMPT_QUANTUM_MS: u64 = 5;

static SYSTEM_ACTIVE: AtomicBool = AtomicBool::new(false);
static SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);
static FINAL_HALT: AtomicBool = AtomicBool::new(false);

/// Total hardware ARM Generic Timer preemption IRQs handled across all online CPUs.
pub fn preempt_irq_count() -> u64 {
    percpu::total_timer_irqs()
}

/// ESR_EL1 Exception Class (bits [31:26]).
const EC_SVC_AARCH64: u64 = 0x15;

/// Matches `vectors.S` TrapFrame layout (816 bytes, 16-byte aligned).
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct TrapFrame {
    pub x: [u64; 31],
    pub sp_el0: u64,
    pub elr_el1: u64,
    pub spsr_el1: u64,
    pub tpidr_el0: u64,
    pub fpcr: u64,
    pub fpsr: u64,
    pub _pad: u64,
    pub q: [[u64; 2]; 32],
}

const _: () = assert!(core::mem::size_of::<TrapFrame>() == 816);

impl TrapFrame {
    const fn zeroed() -> Self {
        Self {
            x: [0; 31],
            sp_el0: 0,
            elr_el1: 0,
            spsr_el1: 0,
            tpidr_el0: 0,
            fpcr: 0,
            fpsr: 0,
            _pad: 0,
            q: [[0; 2]; 32],
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum ProcessOutcome {
    Exited(u64),
    Fault { ec: u64, esr: u64, far: u64, elr: u64 },
}

#[derive(Clone, Copy)]
enum ProcState {
    Free,
    Suspended,
    Ready,
    Running { _cpu: usize },
    BlockedRecv,
    BlockedCall { target_pid: usize, badge: Badge, msg: [u64; 4] },
    BlockedReply { target_pid: usize },
    BlockedWaitExit { target_pid: usize },
    Exited(u64),
    Faulted,
}

#[derive(Clone, Copy)]
struct ProcSlot {
    state: ProcState,
    generation: u64,
    page_table: Option<PageTable>,
    frame: TrapFrame,
    caps: CapTable,
    reply_to: Option<usize>,
    notify_word: u64,
    prefer_sync_ipc: bool,
    dynamic_mapped_pages: u64,
    ipc_scan_cursor: usize,
}

impl ProcSlot {
    const fn empty() -> Self {
        Self {
            state: ProcState::Free,
            generation: 0,
            page_table: None,
            frame: TrapFrame::zeroed(),
            caps: CapTable::empty(),
            reply_to: None,
            notify_word: 0,
            prefer_sync_ipc: false,
            dynamic_mapped_pages: 0,
            ipc_scan_cursor: 1,
        }
    }
}

struct Scheduler {
    procs: [ProcSlot; MAX_PROCS],
    root_pid: usize,
    next_gen: u64,
    root_outcome: Option<ProcessOutcome>,
    shutdown: bool,
    elfs: [&'static [u8]; ELF_COUNT],
}

impl Scheduler {
    const fn new() -> Self {
        Self {
            procs: [ProcSlot::empty(); MAX_PROCS],
            root_pid: 0,
            next_gen: 1,
            root_outcome: None,
            shutdown: false,
            elfs: [&[]; ELF_COUNT],
        }
    }

    fn reset(&mut self, elfs: [&'static [u8]; ELF_COUNT]) {
        for slot in &self.procs {
            assert!(
                slot.page_table.is_none(),
                "Scheduler::reset called with unreclaimed EL0 PageTable"
            );
        }
        self.procs = [ProcSlot::empty(); MAX_PROCS];
        self.root_pid = 0;
        self.next_gen = 1;
        self.root_outcome = None;
        self.shutdown = false;
        self.elfs = elfs;
    }

    /// Reclaim all remaining live/zombie EL0 address spaces after every CPU has exited EL0
    /// and disabled `TTBR0_EL1`.
    fn reclaim_all_remaining_procs(&mut self) {
        for i in 1..MAX_PROCS {
            if let Some(pt) = self.procs[i].page_table.take() {
                pt.reclaim_user_address_space();
            }
            self.procs[i] = ProcSlot::empty();
        }
    }

    /// True if any PID other than `exclude` is runnable (`Ready`) or currently `Running` on another CPU.
    fn has_other_active(&self, exclude: usize) -> bool {
        (1..MAX_PROCS).any(|i| {
            i != exclude
                && matches!(
                    self.procs[i].state,
                    ProcState::Ready | ProcState::Running { .. }
                )
        })
    }

    fn any_active(&self) -> bool {
        (1..MAX_PROCS).any(|i| {
            matches!(
                self.procs[i].state,
                ProcState::Ready | ProcState::Running { .. }
            )
        })
    }

    fn any_ready(&self) -> bool {
        (1..MAX_PROCS).any(|i| matches!(self.procs[i].state, ProcState::Ready))
    }

    /// True if any OTHER live process holds a `RIGHT_SEND` capability to `(owner, owner_gen)`.
    /// Prevents a process from blocking forever in `ipc_recv` on an unshared self-endpoint
    /// even when other cores are actively running unrelated processes under SMP.
    fn has_external_sender(&self, owner: usize, owner_gen: u64) -> bool {
        for i in 1..MAX_PROCS {
            if i == owner
                || matches!(
                    self.procs[i].state,
                    ProcState::Free | ProcState::Exited(_) | ProcState::Faulted
                )
            {
                continue;
            }
            for cap in self.procs[i].caps.iter() {
                if let KernelCap::Endpoint {
                    owner: cap_owner,
                    owner_gen: cap_gen,
                    rights,
                    ..
                } = *cap
                    && cap_owner == owner
                    && cap_gen == owner_gen
                    && (rights & RIGHT_SEND) != 0
                {
                    return true;
                }
            }
        }
        false
    }

    fn quiesce_mmio(&self, pid: usize) {
        for cap in self.procs[pid].caps.iter() {
            if let KernelCap::Mmio { pci_dev, .. } = *cap {
                pci::disable_bus_master(pci_dev);
            }
        }
    }

    fn quiesce_all_mmio(&self) {
        for pid in 1..MAX_PROCS {
            self.quiesce_mmio(pid);
        }
    }

    fn require_allocated_pid(&self, raw_pid: u64) -> Result<usize, SysError> {
        let pid = raw_pid as usize;
        if pid == 0 || pid >= MAX_PROCS || matches!(self.procs[pid].state, ProcState::Free) {
            return Err(SysError::NotFound);
        }
        Ok(pid)
    }

    fn require_runnable_pid(&self, raw_pid: u64) -> Result<usize, SysError> {
        let pid = self.require_allocated_pid(raw_pid)?;
        if matches!(self.procs[pid].state, ProcState::Exited(_) | ProcState::Faulted) {
            return Err(SysError::NotFound);
        }
        Ok(pid)
    }

    fn spawn(&mut self, elf: ElfId, arg0: u64, start_ready: bool) -> Result<usize, SysError> {
        let elf_bytes = self.elfs[elf as usize];
        if elf_bytes.is_empty() {
            return Err(SysError::NotFound);
        }
        let pid = (1..MAX_PROCS)
            .find(|&i| matches!(self.procs[i].state, ProcState::Free))
            .ok_or(SysError::NoMem)?;

        let mut pt = PageTable::new_user(pid as u16)?;
        let load_res = elf::load_elf_into_user_pt(
            elf_bytes,
            &mut pt,
            USER_VA_MIN,
            USER_VA_MAX,
            USER_STACK_GUARD_VA,
            USER_STACK_END,
            MAX_ELF_IMAGE_PAGES,
        );
        let (entry, _elf_pages) = match load_res {
            Ok(v) => v,
            Err(_) => {
                pt.reclaim_user_address_space();
                return Err(SysError::NoMem);
            }
        };

        let stack_base = VirtAddr(USER_STACK_BASE);
        for i in 0..USER_STACK_PAGES {
            let Some(pa) = pmm::alloc_owned_zeroed(pid as u16) else {
                pt.reclaim_user_address_space();
                return Err(SysError::NoMem);
            };
            if let Err(e) = pt.map_owned_page(stack_base.add(i * PAGE_SIZE), pa, PagePerm::UserRw) {
                pmm::free_owned_or_pt(pa, pid as u16);
                pt.reclaim_user_address_space();
                return Err(e);
            }
        }

        let mut frame = TrapFrame::zeroed();
        frame.sp_el0 = USER_STACK_END;
        frame.elr_el1 = entry.as_u64();
        frame.spsr_el1 = 0; // EL0t, DAIF unmasked
        frame.x[0] = arg0;

        let generation = self.next_gen;
        self.next_gen = self.next_gen.wrapping_add(1).max(1);
        self.procs[pid] = ProcSlot {
            state: if start_ready {
                ProcState::Ready
            } else {
                ProcState::Suspended
            },
            generation,
            page_table: Some(pt),
            frame,
            caps: CapTable::empty(),
            reply_to: None,
            notify_word: 0,
            prefer_sync_ipc: false,
            dynamic_mapped_pages: 0,
            ipc_scan_cursor: 1,
        };
        Ok(pid)
    }

    fn pick_next_ready(&self, cpu: usize, prefer: Option<usize>) -> Option<usize> {
        if let Some(p) = prefer
            && p > 0
            && p < MAX_PROCS
            && matches!(self.procs[p].state, ProcState::Ready)
        {
            return Some(p);
        }
        let cursor = percpu::slot(cpu).scan_cursor.load(Ordering::Relaxed) as usize;
        for offset in 0..MAX_PROCS {
            let idx = (cursor + offset) % MAX_PROCS;
            if idx != 0 && matches!(self.procs[idx].state, ProcState::Ready) {
                percpu::slot(cpu)
                    .scan_cursor
                    .store(((idx + 1) % MAX_PROCS) as u32, Ordering::Relaxed);
                return Some(idx);
            }
        }
        None
    }

    fn wake_waiters_on_termination(
        &mut self,
        pid: usize,
        exit_result: Result<u64, SysError>,
    ) -> bool {
        let wait_encoded = encode_result(exit_result);
        let ipc_err = if exit_result.is_err() {
            SysError::Fault
        } else {
            SysError::NotFound
        };
        let mut reaped = false;
        let mut woke_any = false;
        for i in 1..MAX_PROCS {
            match self.procs[i].state {
                ProcState::BlockedWaitExit { target_pid } if target_pid == pid => {
                    self.procs[i].frame.x[0] = wait_encoded;
                    self.procs[i].state = ProcState::Ready;
                    reaped = true;
                    woke_any = true;
                }
                ProcState::BlockedCall { target_pid, .. }
                | ProcState::BlockedReply { target_pid }
                    if target_pid == pid =>
                {
                    self.procs[i].frame.x[0] = encode_result(Err(ipc_err));
                    self.procs[i].state = ProcState::Ready;
                    woke_any = true;
                }
                _ => {}
            }
        }
        if reaped && pid != self.root_pid {
            self.procs[pid] = ProcSlot::empty();
        }
        woke_any
    }
}

static SCHED: SpinLock<Scheduler> = SpinLock::new(Scheduler::new());

unsafe extern "C" {
    fn enter_el0(frame: &TrapFrame) -> u64;
}

/// Scoped exclusive access to the SMP EL1 scheduler under `SCHED` ticket spinlock.
#[inline]
fn with_sched<R>(f: impl FnOnce(&mut Scheduler) -> R) -> R {
    let mut guard = SCHED.lock();
    f(&mut guard)
}

#[derive(Clone, Copy)]
enum WakeAction {
    None,
    One(u64),
    Broadcast,
}

impl WakeAction {
    #[inline]
    fn fire(self) {
        match self {
            Self::None => {}
            Self::One(mpidr) => gic::send_resched_ipi_to(mpidr),
            Self::Broadcast => gic::broadcast_resched_ipi(),
        }
    }
}

fn find_idle_cpu_mpidr(exclude_cpu: usize) -> Option<u64> {
    let n = percpu::discovered_count();
    for i in 0..n {
        if i == exclude_cpu {
            continue;
        }
        let s = percpu::slot(i);
        if s.online.load(Ordering::Acquire) && s.idle.load(Ordering::Acquire) {
            return Some(s.mpidr.load(Ordering::Relaxed));
        }
    }
    None
}

#[inline]
const fn encode_result(res: Result<u64, SysError>) -> u64 {
    match res {
        Ok(v) => v,
        Err(e) => e.to_raw() as u64,
    }
}

/// Per-CPU scheduling loop executed by CPU 0 (during `run_single_elf` / `run_system`) and
/// concurrently by all online secondary CPUs (during `run_system`).
fn run_cpu_loop() {
    let me = percpu::current();
    let cpu = me.cpu_idx as usize;
    me.in_run_loop.store(true, Ordering::Release);

    loop {
        if SHUTDOWN_FLAG.load(Ordering::Acquire) || FINAL_HALT.load(Ordering::Acquire) {
            break;
        }

        let (picked, shutting_down, wake) = with_sched(|s| {
            if s.shutdown {
                me.idle.store(false, Ordering::Release);
                return (None, true, WakeAction::None);
            }
            if let Some(pid) = s.pick_next_ready(cpu, None) {
                s.procs[pid].state = ProcState::Running { _cpu: cpu };
                let root_paddr = s.procs[pid].page_table.unwrap().root_paddr();
                let frame = s.procs[pid].frame;
                me.current_pid.store(pid as u32, Ordering::Relaxed);
                me.current_pt_root
                    .store(root_paddr.as_u64(), Ordering::Relaxed);
                me.idle.store(false, Ordering::Release);
                me.in_el0.store(true, Ordering::Release);
                let wake = if s.any_ready() {
                    find_idle_cpu_mpidr(cpu).map_or(WakeAction::None, WakeAction::One)
                } else {
                    WakeAction::None
                };
                (Some((root_paddr, frame)), false, wake)
            } else {
                // No Ready process for this CPU right now. Check global deadlock atomically.
                me.current_pid.store(0, Ordering::Relaxed);
                me.current_pt_root.store(0, Ordering::Relaxed);
                if !s.any_active() {
                    if s.root_outcome.is_none() {
                        s.root_outcome = Some(ProcessOutcome::Exited(255));
                    }
                    s.shutdown = true;
                    SHUTDOWN_FLAG.store(true, Ordering::Release);
                    me.idle.store(false, Ordering::Release);
                    return (None, true, WakeAction::Broadcast);
                }
                me.idle.store(true, Ordering::Release);
                (None, false, WakeAction::None)
            }
        });
        wake.fire();

        if let Some((root_paddr, frame)) = picked {
            me.el0_entries.fetch_add(1, Ordering::Relaxed);
            mmu::switch_user_ttbr0(Some(root_paddr));
            timer::arm_quantum_ms(PREEMPT_QUANTUM_MS);
            let _ = unsafe { enter_el0(&frame) };
            timer::disarm();
            mmu::switch_user_ttbr0(None);
            me.current_pid.store(0, Ordering::Relaxed);
            me.current_pt_root.store(0, Ordering::Relaxed);
            me.in_el0.store(false, Ordering::Release);
        } else {
            if shutting_down
                || SHUTDOWN_FLAG.load(Ordering::Acquire)
                || FINAL_HALT.load(Ordering::Acquire)
            {
                break;
            }
            // Keep DAIF.I permanently masked in EL1: GICv3 still wakes `wfi` on a pending SGI 0,
            // eliminating both EL1 IRQ preemption complexity and the unmask-before-WFI race.
            timer::disarm();
            mmu::switch_user_ttbr0(None);
            unsafe { asm!("wfi", options(nomem, nostack)) };
            gic::drain_pending();
        }
    }
    me.idle.store(false, Ordering::Release);
    me.in_el0.store(false, Ordering::Release);
    me.in_run_loop.store(false, Ordering::Release);
}

/// Entry loop for secondary CPUs once their GICv3 redistributor and CPU interface are live.
pub fn secondary_entry_loop() -> ! {
    let me = percpu::current();
    loop {
        if FINAL_HALT.load(Ordering::Acquire) {
            me.idle.store(false, Ordering::Release);
            me.in_el0.store(false, Ordering::Release);
            me.online.store(false, Ordering::Release);
            psci::cpu_off();
        }
        if SYSTEM_ACTIVE.load(Ordering::Acquire) && !SHUTDOWN_FLAG.load(Ordering::Acquire) {
            run_cpu_loop();
            continue;
        }
        me.idle.store(true, Ordering::Release);
        if FINAL_HALT.load(Ordering::Acquire)
            || (SYSTEM_ACTIVE.load(Ordering::Acquire) && !SHUTDOWN_FLAG.load(Ordering::Acquire))
        {
            me.idle.store(false, Ordering::Release);
            continue;
        }
        unsafe { asm!("wfi", options(nomem, nostack)) };
        gic::drain_pending();
    }
}

/// Park all online secondary CPUs via SGI 0 + `PSCI_CPU_OFF` before `PSCI_SYSTEM_OFF`.
pub fn shutdown_secondaries() {
    let n = percpu::discovered_count();
    if n <= 1 {
        return;
    }
    FINAL_HALT.store(true, Ordering::Release);
    gic::broadcast_resched_ipi();
    let deadline_ms = timer::uptime_ms().saturating_add(1000);
    let mut next_kick_ms = timer::uptime_ms().saturating_add(5);
    while timer::uptime_ms() < deadline_ms {
        let mut all_offline = true;
        for i in 1..n {
            let s = percpu::slot(i);
            if s.online.load(Ordering::Acquire) {
                all_offline = false;
            }
        }
        if all_offline {
            break;
        }
        let now = timer::uptime_ms();
        if now >= next_kick_ms {
            gic::broadcast_resched_ipi();
            next_kick_ms = now.saturating_add(5);
        }
        core::hint::spin_loop();
    }
    // Best-effort confirm each secondary has reached PSCI AFFINITY_OFF before SYSTEM_OFF.
    let psci_deadline = timer::uptime_ms().saturating_add(100);
    for i in 1..n {
        let mpidr = percpu::slot(i).mpidr.load(Ordering::Relaxed);
        while timer::uptime_ms() < psci_deadline
            && psci::affinity_info(mpidr) != psci::AFFINITY_OFF
        {
            core::hint::spin_loop();
        }
    }
}

/// Run a single standalone EL0 binary to completion on CPU 0 (before secondary CPUs are brought online).
pub fn run_single_elf(elf_bytes: &'static [u8], arg0: u64) -> ProcessOutcome {
    SHUTDOWN_FLAG.store(false, Ordering::Release);
    with_sched(|s| {
        let mut elfs: [&'static [u8]; ELF_COUNT] = [&[]; ELF_COUNT];
        elfs[ElfId::Init as usize] = elf_bytes;
        s.reset(elfs);
        let pid = s
            .spawn(ElfId::Init, arg0, true)
            .expect("failed to spawn single ELF");
        s.root_pid = pid;
    });

    run_cpu_loop();

    let outcome = with_sched(|s| {
        s.quiesce_all_mmio();
        s.reclaim_all_remaining_procs();
        s.root_outcome.expect("EL0 returned without outcome")
    });
    SHUTDOWN_FLAG.store(false, Ordering::Release);
    outcome
}

/// Boot the multi-process system across all online SMP cores with PID 1 (`supervisor`).
pub fn run_system(
    elfs: [&'static [u8]; ELF_COUNT],
    blk_mmio: Option<KernelCap>,
    net_mmio: Option<KernelCap>,
    boot_cfg_arg0: u64,
) -> ProcessOutcome {
    SHUTDOWN_FLAG.store(false, Ordering::Release);
    with_sched(|s| {
        s.reset(elfs);
        let sup_pid = s
            .spawn(ElfId::Supervisor, boot_cfg_arg0, true)
            .expect("failed to spawn supervisor");
        assert_eq!(sup_pid, 1);
        s.procs[sup_pid]
            .caps
            .set(SUP_CAP_ROOT, KernelCap::Root)
            .unwrap();
        if let Some(mmio) = blk_mmio {
            s.procs[sup_pid].caps.set(SUP_CAP_BLK_MMIO, mmio).unwrap();
        }
        if let Some(mmio) = net_mmio {
            s.procs[sup_pid].caps.set(SUP_CAP_NET_MMIO, mmio).unwrap();
        }
        s.root_pid = sup_pid;
    });

    SYSTEM_ACTIVE.store(true, Ordering::Release);
    gic::broadcast_resched_ipi();
    run_cpu_loop();

    // Wait until every secondary core has exited EL0 and `run_cpu_loop()` before quiescing DMA.
    let n = percpu::discovered_count();
    for i in 1..n {
        let s = percpu::slot(i);
        while s.in_el0.load(Ordering::Acquire) || s.in_run_loop.load(Ordering::Acquire) {
            gic::broadcast_resched_ipi();
            core::hint::spin_loop();
        }
    }
    unsafe { asm!("dsb ish", options(nostack)) };

    SYSTEM_ACTIVE.store(false, Ordering::Release);
    let outcome = with_sched(|s| {
        s.quiesce_all_mmio();
        s.reclaim_all_remaining_procs();
        s.root_outcome.expect("supervisor returned without outcome")
    });
    // Keep `SHUTDOWN_FLAG` set until a future `run_system()` / `run_single_elf()` clears it so
    // any secondary waking late from `wfi` inside `run_cpu_loop()` always observes shutdown.
    outcome
}

fn validate_free_user_va_range(
    pt: &PageTable,
    mapped_pages: u64,
    va: VirtAddr,
    pages: u64,
    max_pages: u64,
) -> Result<(), SysError> {
    if pages == 0 || pages > max_pages || !va.is_aligned(PAGE_SIZE) {
        return Err(SysError::InvalidArg);
    }
    if mapped_pages.saturating_add(pages) > MAX_DYNAMIC_MAPPED_PAGES {
        return Err(SysError::NoMem);
    }
    if va.as_u64() < USER_VA_MIN {
        return Err(SysError::InvalidArg);
    }
    let end = va
        .as_u64()
        .checked_add(pages * PAGE_SIZE)
        .ok_or(SysError::InvalidArg)?;
    if end > USER_VA_MAX {
        return Err(SysError::InvalidArg);
    }
    // Enforce disjoint VA layout: reject stack + guard page and reserved anonymous heap window.
    let start = va.as_u64();
    if start < USER_STACK_END && end > USER_STACK_GUARD_VA {
        return Err(SysError::InvalidArg);
    }
    if start < USER_ANON_HEAP_END && end > USER_ANON_HEAP_BASE {
        return Err(SysError::InvalidArg);
    }
    for i in 0..pages {
        if pt.is_user_mapped(va.add(i * PAGE_SIZE)) {
            return Err(SysError::InvalidArg);
        }
    }
    Ok(())
}

fn handle_sys_write(pt: &PageTable, user_ptr: VirtAddr, len: u64) -> Result<u64, SysError> {
    let len = len as usize;
    if len == 0 {
        return Ok(0);
    }
    if len > MAX_WRITE_LEN {
        return Err(SysError::InvalidArg);
    }
    user_ptr
        .checked_add(len as u64)
        .ok_or(SysError::Fault)?;

    // Pass 1: Validate every spanned page is EL0-accessible Normal RAM (rejects MMIO & kernel VAs).
    let mut check_rem = len;
    let mut check_va = user_ptr;
    while check_rem > 0 {
        let _ = pt.translate_user_ram(check_va).ok_or(SysError::Fault)?;
        let page_rem = (PAGE_SIZE - (check_va.as_u64() & (PAGE_SIZE - 1))) as usize;
        let chunk = check_rem.min(page_rem);
        check_va = check_va.add(chunk as u64);
        check_rem -= chunk;
    }

    // Pass 2: Emit all validated page chunks atomically under one `UART_LOCK` acquisition.
    Uart::with_user_writer(|writer| {
        let mut remaining = len;
        let mut va = user_ptr;
        while remaining > 0 {
            let pa = pt.translate_user_ram(va).ok_or(SysError::Fault)?;
            let page_rem = (PAGE_SIZE - (va.as_u64() & (PAGE_SIZE - 1))) as usize;
            let chunk = remaining.min(page_rem);
            let slice = unsafe { core::slice::from_raw_parts(phys_to_virt(pa), chunk) };
            writer.write_user_bytes(slice);
            va = va.add(chunk as u64);
            remaining -= chunk;
        }
        Ok(len as u64)
    })
}

fn handle_sys_getrandom(pt: &PageTable, user_ptr: VirtAddr, len: u64) -> Result<u64, SysError> {
    let len = len as usize;
    if len == 0 || len > MAX_GETRANDOM_LEN {
        return Err(SysError::InvalidArg);
    }
    user_ptr.checked_add(len as u64).ok_or(SysError::Fault)?;

    // Pass 1: Verify every spanned page is WRITABLE EL0 Normal RAM (rejects MMIO, .text, kernel VAs).
    let mut check_rem = len;
    let mut check_va = user_ptr;
    while check_rem > 0 {
        let _ = pt.translate_user_ram_writable(check_va).ok_or(SysError::Fault)?;
        let page_rem = (PAGE_SIZE - (check_va.as_u64() & (PAGE_SIZE - 1))) as usize;
        let chunk = check_rem.min(page_rem);
        check_va = check_va.add(chunk as u64);
        check_rem -= chunk;
    }

    let mut tmp = [0u8; MAX_GETRANDOM_LEN];
    let fill_res = rng::fill_bytes(&mut tmp[..len]);
    if let Err(e) = fill_res {
        unsafe {
            core::ptr::write_volatile(&raw mut tmp, [0u8; MAX_GETRANDOM_LEN]);
        }
        return Err(e);
    }

    // Pass 2: Copy validated random bytes into EL0 Normal RAM and scrub stack staging buffer.
    let mut copied = 0usize;
    let mut va = user_ptr;
    while copied < len {
        let Some(pa) = pt.translate_user_ram_writable(va) else {
            unsafe {
                core::ptr::write_volatile(&raw mut tmp, [0u8; MAX_GETRANDOM_LEN]);
            }
            return Err(SysError::Fault);
        };
        let page_rem = (PAGE_SIZE - (va.as_u64() & (PAGE_SIZE - 1))) as usize;
        let chunk = (len - copied).min(page_rem);
        unsafe {
            core::ptr::copy_nonoverlapping(tmp.as_ptr().add(copied), phys_to_virt(pa), chunk);
        }
        va = va.add(chunk as u64);
        copied += chunk;
    }
    unsafe {
        core::ptr::write_volatile(&raw mut tmp, [0u8; MAX_GETRANDOM_LEN]);
    }
    Ok(len as u64)
}

fn handle_sys_grant(
    s: &mut Scheduler,
    cur: usize,
    target_pid: u64,
    src_slot: CapSlot,
    dst_slot: CapSlot,
    badge_or_ro: u64,
) -> Result<u64, SysError> {
    if !s.procs[cur].caps.has_root() {
        return Err(SysError::Perm);
    }
    let tpid = s.require_runnable_pid(target_pid)?;
    s.procs[tpid].caps.validate_empty(dst_slot)?;
    let src_cap = s.procs[cur].caps.get(src_slot).ok_or(SysError::Perm)?;

    // Attenuation-only transfer; Root can never be granted; Mmio is MOVED so only one driver owns a BAR.
    let mut move_src = false;
    let granted = match src_cap {
        KernelCap::Root => return Err(SysError::Perm),
        KernelCap::Endpoint {
            owner,
            owner_gen,
            badge,
            rights,
        } => {
            let new_badge = if rights & RIGHT_RECV != 0 {
                if badge_or_ro > MAX_GRANT_BADGE {
                    return Err(SysError::InvalidArg);
                }
                Badge(badge_or_ro)
            } else {
                badge
            };
            KernelCap::Endpoint {
                owner,
                owner_gen,
                badge: new_badge,
                rights: RIGHT_SEND,
            }
        }
        KernelCap::Mmio {
            paddr,
            pages,
            pci_dev,
            layout,
        } => {
            move_src = true;
            KernelCap::Mmio {
                paddr,
                pages,
                pci_dev,
                layout,
            }
        }
        KernelCap::SharedMem { paddr, pages, rw } => KernelCap::SharedMem {
            paddr,
            pages,
            rw: rw && badge_or_ro == 0,
        },
    };

    s.procs[tpid].caps.set(dst_slot, granted)?;
    if move_src {
        let _ = s.procs[cur].caps.take(src_slot);
    }
    Ok(0)
}

fn handle_sys_new_endpoint(
    s: &mut Scheduler,
    cur: usize,
    owner_pid: u64,
    caller_slot: CapSlot,
    owner_slot: CapSlot,
) -> Result<u64, SysError> {
    let owner = if owner_pid == 0 {
        cur
    } else {
        if !s.procs[cur].caps.has_root() {
            return Err(SysError::Perm);
        }
        s.require_runnable_pid(owner_pid)?
    };
    // Validate BOTH destination slots before mutating either.
    s.procs[cur].caps.validate_empty(caller_slot)?;
    if owner != cur {
        s.procs[owner].caps.validate_empty(owner_slot)?;
    }

    let ep = KernelCap::Endpoint {
        owner,
        owner_gen: s.procs[owner].generation,
        badge: Badge(0),
        rights: RIGHT_SEND | RIGHT_RECV,
    };
    s.procs[cur].caps.set(caller_slot, ep)?;
    if owner != cur {
        s.procs[owner].caps.set(owner_slot, ep)?;
    }
    Ok(0)
}

fn handle_sys_new_shared(
    s: &mut Scheduler,
    cur: usize,
    pages: u64,
    dst_slot: CapSlot,
) -> Result<u64, SysError> {
    if !s.procs[cur].caps.has_root() {
        return Err(SysError::Perm);
    }
    if pages == 0 || pages > MAX_SHARED_PAGES {
        return Err(SysError::InvalidArg);
    }
    s.procs[cur].caps.validate_empty(dst_slot)?;

    let paddr = pmm::alloc_contiguous_shm_zeroed(pages as usize).ok_or(SysError::NoMem)?;
    let cap = KernelCap::SharedMem {
        paddr,
        pages: pages as u32,
        rw: true,
    };
    s.procs[cur].caps.set(dst_slot, cap)?;
    Ok(0)
}

fn handle_sys_map_mmio(
    s: &mut Scheduler,
    cur: usize,
    cap_slot: CapSlot,
    target_va: VirtAddr,
) -> Result<(u64, u64, u64, u64), SysError> {
    let Some(KernelCap::Mmio {
        paddr,
        pages,
        layout,
        ..
    }) = s.procs[cur].caps.get(cap_slot)
    else {
        return Err(SysError::Perm);
    };
    let mapped = s.procs[cur].dynamic_mapped_pages;
    let pt = s.procs[cur].page_table.as_mut().unwrap();
    validate_free_user_va_range(pt, mapped, target_va, pages as u64, MAX_ALLOC_PAGES)?;
    let mut done = 0u64;
    let mut map_err = None;
    for i in 0..(pages as u64) {
        if let Err(e) = pt.map_page(
            target_va.add(i * PAGE_SIZE),
            paddr.add(i * PAGE_SIZE),
            PagePerm::UserDevice,
        ) {
            map_err = Some(e);
            break;
        }
        done += 1;
    }
    if let Some(e) = map_err {
        for j in 0..done {
            let _ = pt.unmap_page_raw(target_va.add(j * PAGE_SIZE));
        }
        return Err(e);
    }
    let root = pt.root_paddr();
    s.procs[cur].dynamic_mapped_pages += done;
    mmu::switch_user_ttbr0(Some(root));
    Ok((
        target_va.as_u64(),
        layout.pack_offsets(),
        layout.notify_mult as u64,
        (pages as u64) * PAGE_SIZE,
    ))
}

fn handle_sys_map_shared(
    s: &mut Scheduler,
    cur: usize,
    cap_slot: CapSlot,
    target_va: VirtAddr,
) -> Result<(u64, u64), SysError> {
    let Some(KernelCap::SharedMem { paddr, pages, rw }) = s.procs[cur].caps.get(cap_slot) else {
        return Err(SysError::Perm);
    };
    let mapped = s.procs[cur].dynamic_mapped_pages;
    let pt = s.procs[cur].page_table.as_mut().unwrap();
    validate_free_user_va_range(pt, mapped, target_va, pages as u64, MAX_SHARED_PAGES)?;
    let perm = if rw { PagePerm::UserRw } else { PagePerm::UserRo };
    let mut done = 0u64;
    let mut map_err = None;
    for i in 0..(pages as u64) {
        if let Err(e) = pt.map_page(
            target_va.add(i * PAGE_SIZE),
            paddr.add(i * PAGE_SIZE),
            perm,
        ) {
            map_err = Some(e);
            break;
        }
        done += 1;
    }
    if let Some(e) = map_err {
        for j in 0..done {
            let _ = pt.unmap_page_raw(target_va.add(j * PAGE_SIZE));
        }
        return Err(e);
    }
    let root = pt.root_paddr();
    s.procs[cur].dynamic_mapped_pages += done;
    mmu::switch_user_ttbr0(Some(root));
    Ok((target_va.as_u64(), (pages as u64) * PAGE_SIZE))
}

fn handle_sys_alloc_dma(
    s: &mut Scheduler,
    cur: usize,
    pages: u64,
    target_va: VirtAddr,
) -> Result<u64, SysError> {
    if !s.procs[cur].caps.has_mmio() {
        return Err(SysError::Perm);
    }
    let mapped = s.procs[cur].dynamic_mapped_pages;
    let pt = s.procs[cur].page_table.as_mut().unwrap();
    validate_free_user_va_range(pt, mapped, target_va, pages, MAX_ALLOC_PAGES)?;
    let paddr = pmm::alloc_contiguous_dma_zeroed(pages as usize).ok_or(SysError::NoMem)?;
    let mut done = 0u64;
    let mut map_err = None;
    for i in 0..pages {
        if let Err(e) = pt.map_page(
            target_va.add(i * PAGE_SIZE),
            paddr.add(i * PAGE_SIZE),
            PagePerm::UserRw,
        ) {
            map_err = Some(e);
            break;
        }
        done += 1;
    }
    if let Some(e) = map_err {
        for j in 0..done {
            let _ = pt.unmap_page_raw(target_va.add(j * PAGE_SIZE));
        }
        return Err(e);
    }
    let root = pt.root_paddr();
    s.procs[cur].dynamic_mapped_pages += done;
    mmu::switch_user_ttbr0(Some(root));
    Ok(paddr.as_u64())
}

fn handle_sys_ipc_call(s: &mut Scheduler, cur: usize) -> Option<usize> {
    let cap_slot = CapSlot(s.procs[cur].frame.x[0]);
    let msg = [
        s.procs[cur].frame.x[1],
        s.procs[cur].frame.x[2],
        s.procs[cur].frame.x[3],
        s.procs[cur].frame.x[4],
    ];
    let Some(KernelCap::Endpoint {
        owner,
        owner_gen,
        badge,
        rights,
    }) = s.procs[cur].caps.get(cap_slot)
    else {
        s.procs[cur].frame.x[0] = encode_result(Err(SysError::Perm));
        return Some(cur);
    };
    if rights & RIGHT_SEND == 0 || owner == 0 || owner >= MAX_PROCS {
        s.procs[cur].frame.x[0] = encode_result(Err(SysError::Perm));
        return Some(cur);
    }
    if s.procs[owner].generation != owner_gen {
        s.procs[cur].frame.x[0] = encode_result(Err(SysError::NotFound));
        return Some(cur);
    }
    if owner == cur {
        s.procs[cur].frame.x[0] = encode_result(Err(SysError::InvalidArg));
        return Some(cur);
    }

    match s.procs[owner].state {
        ProcState::BlockedRecv => {
            s.procs[owner].frame.x[0] = badge.0;
            s.procs[owner].frame.x[1..5].copy_from_slice(&msg);
            s.procs[owner].reply_to = Some(cur);
            s.procs[owner].state = ProcState::Ready;
            s.procs[cur].state = ProcState::BlockedReply { target_pid: owner };
            Some(owner)
        }
        ProcState::Free | ProcState::Exited(_) | ProcState::Faulted => {
            s.procs[cur].frame.x[0] = encode_result(Err(SysError::NotFound));
            Some(cur)
        }
        _ => {
            // Never deadlock the entire system if no other process is Ready or Running on another core.
            if !s.has_other_active(cur) {
                s.procs[cur].frame.x[0] = encode_result(Err(SysError::Fault));
                return Some(cur);
            }
            s.procs[cur].state = ProcState::BlockedCall {
                target_pid: owner,
                badge,
                msg,
            };
            None
        }
    }
}

fn handle_sys_notify(s: &mut Scheduler, cur: usize, cap_slot: CapSlot) -> Result<u64, SysError> {
    let Some(KernelCap::Endpoint {
        owner,
        owner_gen,
        badge,
        rights,
    }) = s.procs[cur].caps.get(cap_slot)
    else {
        return Err(SysError::Perm);
    };
    if rights & RIGHT_SEND == 0 || owner == 0 || owner >= MAX_PROCS {
        return Err(SysError::Perm);
    }
    if owner == cur || badge.0 == 0 || badge.0 > MAX_GRANT_BADGE {
        return Err(SysError::InvalidArg);
    }
    if s.procs[owner].generation != owner_gen
        || matches!(
            s.procs[owner].state,
            ProcState::Free | ProcState::Exited(_) | ProcState::Faulted
        )
    {
        return Err(SysError::NotFound);
    }

    s.procs[owner].notify_word |= badge.0;
    if matches!(s.procs[owner].state, ProcState::BlockedRecv) {
        let word = s.procs[owner].notify_word;
        s.procs[owner].notify_word = 0;
        s.procs[owner].frame.x[0] = NOTIFY_BADGE.0;
        s.procs[owner].frame.x[1] = word;
        s.procs[owner].frame.x[2] = 0;
        s.procs[owner].frame.x[3] = 0;
        s.procs[owner].frame.x[4] = 0;
        s.procs[owner].state = ProcState::Ready;
    }
    Ok(0)
}

fn handle_sys_ipc_recv(s: &mut Scheduler, cur: usize) -> Option<usize> {
    if s.procs[cur].reply_to.is_some() {
        s.procs[cur].frame.x[0] = encode_result(Err(SysError::InvalidArg));
        return Some(cur);
    }
    let cap_slot = CapSlot(s.procs[cur].frame.x[0]);
    let Some(KernelCap::Endpoint {
        owner,
        owner_gen,
        rights,
        ..
    }) = s.procs[cur].caps.get(cap_slot)
    else {
        s.procs[cur].frame.x[0] = encode_result(Err(SysError::Perm));
        return Some(cur);
    };
    if rights & RIGHT_RECV == 0 || owner != cur || s.procs[cur].generation != owner_gen {
        s.procs[cur].frame.x[0] = encode_result(Err(SysError::Perm));
        return Some(cur);
    }

    // Alternate priority between async notifications and queued synchronous callers
    // so neither an async notify flood nor a sync IPC flood can starve the other.
    if s.procs[cur].prefer_sync_ipc && deliver_blocked_call(s, cur) {
        return Some(cur);
    }
    if deliver_pending_notify(s, cur) || deliver_blocked_call(s, cur) {
        return Some(cur);
    }

    // Never allow a process to deadlock the last runnable/running slot or block forever on an
    // unshared self-endpoint that no other live process holds a `RIGHT_SEND` capability to.
    if !s.has_other_active(cur) || !s.has_external_sender(cur, owner_gen) {
        s.procs[cur].frame.x[0] = encode_result(Err(SysError::Fault));
        return Some(cur);
    }

    s.procs[cur].state = ProcState::BlockedRecv;
    None
}

fn deliver_pending_notify(s: &mut Scheduler, cur: usize) -> bool {
    if s.procs[cur].notify_word == 0 {
        return false;
    }
    let word = s.procs[cur].notify_word;
    s.procs[cur].notify_word = 0;
    s.procs[cur].prefer_sync_ipc = true;
    s.procs[cur].frame.x[0] = NOTIFY_BADGE.0;
    s.procs[cur].frame.x[1] = word;
    s.procs[cur].frame.x[2] = 0;
    s.procs[cur].frame.x[3] = 0;
    s.procs[cur].frame.x[4] = 0;
    true
}

fn deliver_blocked_call(s: &mut Scheduler, cur: usize) -> bool {
    let start = s.procs[cur].ipc_scan_cursor;
    for offset in 0..MAX_PROCS {
        let caller = (start + offset) % MAX_PROCS;
        if caller == 0 {
            continue;
        }
        if let ProcState::BlockedCall {
            target_pid,
            badge,
            msg,
        } = s.procs[caller].state
            && target_pid == cur
        {
            s.procs[cur].ipc_scan_cursor = (caller + 1) % MAX_PROCS;
            s.procs[cur].prefer_sync_ipc = false;
            s.procs[cur].frame.x[0] = badge.0;
            s.procs[cur].frame.x[1..5].copy_from_slice(&msg);
            s.procs[cur].reply_to = Some(caller);
            s.procs[caller].state = ProcState::BlockedReply { target_pid: cur };
            return true;
        }
    }
    false
}

fn handle_sys_ipc_reply(s: &mut Scheduler, cur: usize) -> Result<u64, SysError> {
    let caller = s.procs[cur].reply_to.take().ok_or(SysError::InvalidArg)?;
    let reply = [
        s.procs[cur].frame.x[0],
        s.procs[cur].frame.x[1],
        s.procs[cur].frame.x[2],
        s.procs[cur].frame.x[3],
    ];
    if matches!(
        s.procs[caller].state,
        ProcState::BlockedReply { target_pid } if target_pid == cur
    ) {
        s.procs[caller].frame.x[0] = 0;
        s.procs[caller].frame.x[1..5].copy_from_slice(&reply);
        s.procs[caller].state = ProcState::Ready;
    }
    Ok(0)
}

fn handle_sys_wait_exit(s: &mut Scheduler, cur: usize, target_pid: u64) -> Option<usize> {
    if !s.procs[cur].caps.has_root() {
        s.procs[cur].frame.x[0] = encode_result(Err(SysError::Perm));
        return Some(cur);
    }
    let tpid = match s.require_allocated_pid(target_pid) {
        Ok(p) if p != cur => p,
        Ok(_) => {
            s.procs[cur].frame.x[0] = encode_result(Err(SysError::InvalidArg));
            return Some(cur);
        }
        Err(e) => {
            s.procs[cur].frame.x[0] = encode_result(Err(e));
            return Some(cur);
        }
    };
    match s.procs[tpid].state {
        ProcState::Exited(code) => {
            s.procs[tpid] = ProcSlot::empty();
            s.procs[cur].frame.x[0] = code;
            Some(cur)
        }
        ProcState::Faulted => {
            s.procs[tpid] = ProcSlot::empty();
            s.procs[cur].frame.x[0] = encode_result(Err(SysError::Fault));
            Some(cur)
        }
        _ => {
            if !s.has_other_active(cur) {
                s.procs[cur].frame.x[0] = encode_result(Err(SysError::Fault));
                return Some(cur);
            }
            s.procs[cur].state = ProcState::BlockedWaitExit { target_pid: tpid };
            None
        }
    }
}

/// Called from `vectors.S` on any synchronous exception from EL0.
#[unsafe(no_mangle)]
extern "C" fn el0_sync_handler(frame: &mut TrapFrame) -> u64 {
    let esr: u64;
    let far: u64;
    unsafe {
        asm!("mrs {}, esr_el1", out(reg) esr, options(nomem, nostack));
        asm!("mrs {}, far_el1", out(reg) far, options(nomem, nostack));
    }

    let me = percpu::current();
    let cpu = me.cpu_idx as usize;
    let ec = (esr >> 26) & 0x3F;

    // Fast-path I/O & clock syscalls run WITHOUT holding `SCHED_LOCK`:
    // while `cur` is `Running { cpu }`, this core has exclusive ownership of `frame` and its `PageTable`.
    if ec == EC_SVC_AARCH64 && !SHUTDOWN_FLAG.load(Ordering::Acquire) {
        match frame.x[8] {
            SYS_CLOCK_MS => {
                frame.x[0] = timer::uptime_ms();
                return 0;
            }
            SYS_WRITE => {
                let pt = PageTable::from_root(PhysAddr(me.current_pt_root.load(Ordering::Relaxed)));
                let res = handle_sys_write(&pt, VirtAddr(frame.x[0]), frame.x[1]);
                frame.x[0] = encode_result(res);
                if !SHUTDOWN_FLAG.load(Ordering::Acquire) {
                    return 0;
                }
            }
            SYS_GETRANDOM => {
                let pt = PageTable::from_root(PhysAddr(me.current_pt_root.load(Ordering::Relaxed)));
                let res = handle_sys_getrandom(&pt, VirtAddr(frame.x[0]), frame.x[1]);
                frame.x[0] = encode_result(res);
                if !SHUTDOWN_FLAG.load(Ordering::Acquire) {
                    return 0;
                }
            }
            _ => {}
        }
    }

    let (ret_code, wake) = with_sched(|s| {
        let cur = me.current_pid.load(Ordering::Relaxed) as usize;
        s.procs[cur].frame = *frame;

        if s.shutdown {
            if matches!(s.procs[cur].state, ProcState::Running { .. }) {
                s.procs[cur].state = ProcState::Ready;
            }
            me.current_pid.store(0, Ordering::Relaxed);
            me.current_pt_root.store(0, Ordering::Relaxed);
            return (1u64, WakeAction::None);
        }

        let prefer_next: Option<usize>;
        let mut woke_another = false;
        let mut ttbr0_cleared = false;

        if ec != EC_SVC_AARCH64 {
            let outcome = ProcessOutcome::Fault {
                ec,
                esr,
                far,
                elr: frame.elr_el1,
            };
            s.quiesce_mmio(cur);
            let dead_pt = s.procs[cur].page_table.take();
            s.procs[cur].caps = CapTable::empty();
            s.procs[cur].state = ProcState::Faulted;
            woke_another |= s.wake_waiters_on_termination(cur, Err(SysError::Fault));
            // Switch TTBR0 away BEFORE reclaiming any page-table or owned frames so
            // speculative EL1 walks can never touch a recycled frame.
            me.current_pid.store(0, Ordering::Relaxed);
            me.current_pt_root.store(0, Ordering::Relaxed);
            mmu::switch_user_ttbr0(None);
            ttbr0_cleared = true;
            if let Some(pt) = dead_pt {
                pt.reclaim_user_address_space();
            }
            if cur == s.root_pid {
                s.root_outcome = Some(outcome);
                s.shutdown = true;
                SHUTDOWN_FLAG.store(true, Ordering::Release);
                return (1u64, WakeAction::Broadcast);
            }
            crate::kprintln!(
                "EL1: EL0 process faulted (cpu={}, pid={}, ec={:#x}, esr={:#x}, far={:#x}, elr={:#x})",
                cpu, cur, ec, esr, far, frame.elr_el1
            );
            prefer_next = None;
        } else {
            let nr = s.procs[cur].frame.x[8];
            let a0 = s.procs[cur].frame.x[0];
            let a1 = s.procs[cur].frame.x[1];
            let a2 = s.procs[cur].frame.x[2];
            let a3 = s.procs[cur].frame.x[3];

            match nr {
                SYS_EXIT => {
                    // Mask exit code to u32 so children cannot spoof negative SysError values.
                    let code = a0 & 0xFFFF_FFFF;
                    s.quiesce_mmio(cur);
                    let dead_pt = s.procs[cur].page_table.take();
                    s.procs[cur].caps = CapTable::empty();
                    s.procs[cur].state = ProcState::Exited(code);
                    woke_another |= s.wake_waiters_on_termination(cur, Ok(code));
                    // Switch TTBR0 away BEFORE reclaiming dying page tables and owned frames.
                    me.current_pid.store(0, Ordering::Relaxed);
                    me.current_pt_root.store(0, Ordering::Relaxed);
                    mmu::switch_user_ttbr0(None);
                    ttbr0_cleared = true;
                    if let Some(pt) = dead_pt {
                        pt.reclaim_user_address_space();
                    }
                    if cur == s.root_pid {
                        s.root_outcome = Some(ProcessOutcome::Exited(code));
                        s.shutdown = true;
                        SHUTDOWN_FLAG.store(true, Ordering::Release);
                        return (1u64, WakeAction::Broadcast);
                    }
                    prefer_next = None;
                }
                SYS_IPC_CALL => {
                    prefer_next = handle_sys_ipc_call(s, cur);
                    woke_another = prefer_next.is_some_and(|p| p != cur);
                }
                SYS_IPC_RECV => prefer_next = handle_sys_ipc_recv(s, cur),
                SYS_WAIT_EXIT => prefer_next = handle_sys_wait_exit(s, cur, a0),
                SYS_YIELD => {
                    s.procs[cur].frame.x[0] = 0;
                    s.procs[cur].state = ProcState::Ready;
                    prefer_next = None;
                }
                SYS_MAP_MMIO => {
                    match handle_sys_map_mmio(s, cur, CapSlot(a0), VirtAddr(a1)) {
                        Ok((va, packed, mult, bar_bytes)) => {
                            s.procs[cur].frame.x[0] = va;
                            s.procs[cur].frame.x[1] = packed;
                            s.procs[cur].frame.x[2] = mult;
                            s.procs[cur].frame.x[3] = bar_bytes;
                        }
                        Err(e) => {
                            s.procs[cur].frame.x[0] = encode_result(Err(e));
                        }
                    }
                    prefer_next = Some(cur);
                }
                SYS_MAP_SHARED => {
                    match handle_sys_map_shared(s, cur, CapSlot(a0), VirtAddr(a1)) {
                        Ok((va, bytes)) => {
                            s.procs[cur].frame.x[0] = va;
                            s.procs[cur].frame.x[1] = bytes;
                        }
                        Err(e) => {
                            s.procs[cur].frame.x[0] = encode_result(Err(e));
                        }
                    }
                    prefer_next = Some(cur);
                }
                _ => {
                    let res: Result<u64, SysError> = match nr {
                        SYS_WRITE => {
                            let pt = s.procs[cur].page_table.unwrap();
                            handle_sys_write(&pt, VirtAddr(a0), a1)
                        }
                        SYS_CLOCK_MS => Ok(timer::uptime_ms()),
                        SYS_GETRANDOM => {
                            let pt = s.procs[cur].page_table.unwrap();
                            handle_sys_getrandom(&pt, VirtAddr(a0), a1)
                        }
                        SYS_SPAWN => {
                            if !s.procs[cur].caps.has_root() {
                                Err(SysError::Perm)
                            } else {
                                ElfId::from_raw(a0)
                                    .and_then(|elf| s.spawn(elf, a1, false))
                                    .map(|pid| pid as u64)
                            }
                        }
                        SYS_START => {
                            if !s.procs[cur].caps.has_root() {
                                Err(SysError::Perm)
                            } else {
                                s.require_runnable_pid(a0).and_then(|tpid| {
                                    if matches!(s.procs[tpid].state, ProcState::Suspended) {
                                        s.procs[tpid].state = ProcState::Ready;
                                        woke_another = true;
                                        Ok(0)
                                    } else {
                                        Err(SysError::InvalidArg)
                                    }
                                })
                            }
                        }
                        SYS_GRANT => handle_sys_grant(s, cur, a0, CapSlot(a1), CapSlot(a2), a3),
                        SYS_NEW_ENDPOINT => {
                            handle_sys_new_endpoint(s, cur, a0, CapSlot(a1), CapSlot(a2))
                        }
                        SYS_NEW_SHARED => handle_sys_new_shared(s, cur, a0, CapSlot(a1)),
                        SYS_ALLOC_DMA => handle_sys_alloc_dma(s, cur, a0, VirtAddr(a1)),
                        SYS_IPC_REPLY => {
                            let r = handle_sys_ipc_reply(s, cur);
                            if r.is_ok() {
                                woke_another = true;
                            }
                            r
                        }
                        SYS_NOTIFY => {
                            let r = handle_sys_notify(s, cur, CapSlot(a0));
                            if r.is_ok() {
                                woke_another = true;
                            }
                            r
                        }
                        _ => Err(SysError::UnknownSyscall),
                    };
                    s.procs[cur].frame.x[0] = encode_result(res);
                    prefer_next = Some(cur);
                }
            }
        }

        // Fast stay-on-current path when `cur` remains `Running { cpu }`.
        if prefer_next == Some(cur) && matches!(s.procs[cur].state, ProcState::Running { .. }) {
            *frame = s.procs[cur].frame;
            let wake = if woke_another && s.any_ready() {
                find_idle_cpu_mpidr(cpu).map_or(WakeAction::None, WakeAction::One)
            } else {
                WakeAction::None
            };
            return (0u64, wake);
        }

        let Some(next) = s.pick_next_ready(cpu, prefer_next) else {
            // No Ready PID available for this core: exit EL0 so `run_cpu_loop` idles in `wfi`
            // (or triggers global deadlock shutdown if zero cores remain active).
            me.current_pid.store(0, Ordering::Relaxed);
            me.current_pt_root.store(0, Ordering::Relaxed);
            if !s.any_active() {
                if s.root_outcome.is_none() {
                    s.root_outcome = Some(ProcessOutcome::Exited(255));
                }
                s.shutdown = true;
                SHUTDOWN_FLAG.store(true, Ordering::Release);
                return (1u64, WakeAction::Broadcast);
            }
            return (1u64, WakeAction::None);
        };

        s.procs[next].state = ProcState::Running { _cpu: cpu };
        if next != cur || ttbr0_cleared {
            let next_root = s.procs[next].page_table.unwrap().root_paddr();
            mmu::switch_user_ttbr0(Some(next_root));
            me.current_pid.store(next as u32, Ordering::Relaxed);
            me.current_pt_root
                .store(next_root.as_u64(), Ordering::Relaxed);
            timer::arm_quantum_ms(PREEMPT_QUANTUM_MS);
        }
        *frame = s.procs[next].frame;
        let wake = if woke_another && s.any_ready() {
            find_idle_cpu_mpidr(cpu).map_or(WakeAction::None, WakeAction::One)
        } else {
            WakeAction::None
        };
        (0u64, wake)
    });

    wake.fire();
    ret_code
}

/// Called from `vectors.S` on any IRQ taken while executing in EL0 (DAIF.I is hardware-masked in EL1).
#[unsafe(no_mangle)]
extern "C" fn el0_irq_handler(frame: &mut TrapFrame) -> u64 {
    let intid = gic::ack();
    if intid >= 1020 {
        return 0;
    }

    let me = percpu::current();
    let cpu = me.cpu_idx as usize;
    let is_timer = intid == IRQ_EL1_VIRT_TIMER;
    if is_timer {
        timer::arm_quantum_ms(PREEMPT_QUANTUM_MS);
        me.timer_irqs.fetch_add(1, Ordering::Relaxed);
    } else if intid == IRQ_SGI_RESCHED {
        me.ipi_irqs.fetch_add(1, Ordering::Relaxed);
    }
    gic::eoi(intid);

    if SHUTDOWN_FLAG.load(Ordering::Acquire) {
        return with_sched(|s| {
            let cur = me.current_pid.load(Ordering::Relaxed) as usize;
            if cur != 0 {
                s.procs[cur].frame = *frame;
                if matches!(s.procs[cur].state, ProcState::Running { .. }) {
                    s.procs[cur].state = ProcState::Ready;
                }
            }
            me.current_pid.store(0, Ordering::Relaxed);
            me.current_pt_root.store(0, Ordering::Relaxed);
            1u64
        });
    }

    if !is_timer {
        return 0;
    }

    with_sched(|s| {
        if s.shutdown {
            let cur = me.current_pid.load(Ordering::Relaxed) as usize;
            if cur != 0 {
                s.procs[cur].frame = *frame;
                if matches!(s.procs[cur].state, ProcState::Running { .. }) {
                    s.procs[cur].state = ProcState::Ready;
                }
            }
            me.current_pid.store(0, Ordering::Relaxed);
            me.current_pt_root.store(0, Ordering::Relaxed);
            return 1u64;
        }
        let cur = me.current_pid.load(Ordering::Relaxed) as usize;
        s.procs[cur].frame = *frame;
        s.procs[cur].state = ProcState::Ready;

        // Rotate to another Ready PID if one is waiting; otherwise resume `cur`.
        let next = s.pick_next_ready(cpu, None).unwrap_or(cur);
        s.procs[next].state = ProcState::Running { _cpu: cpu };
        if next != cur {
            let next_root = s.procs[next].page_table.unwrap().root_paddr();
            mmu::switch_user_ttbr0(Some(next_root));
            me.current_pid.store(next as u32, Ordering::Relaxed);
            me.current_pt_root
                .store(next_root.as_u64(), Ordering::Relaxed);
            *frame = s.procs[next].frame;
        }
        0u64
    })
}
