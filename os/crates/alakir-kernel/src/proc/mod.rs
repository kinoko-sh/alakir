//! EL1 SMP process scheduler, EL0 trap/IRQ dispatch, and safe address-space lifecycle.

mod ipc;
mod mem_sys;

use core::arch::asm;
use core::sync::atomic::{AtomicBool, Ordering};

use alakir_syscall::{
    Badge, CapSlot, ELF_COUNT, ElfId, PhysAddr, SUP_CAP_BLK_MMIO, SUP_CAP_NET_MMIO, SUP_CAP_ROOT,
    SYS_ALLOC_DMA, SYS_CLOCK_MS, SYS_EXIT, SYS_GETRANDOM, SYS_GRANT, SYS_IPC_CALL, SYS_IPC_RECV,
    SYS_IPC_RECV_TIMEOUT, SYS_IPC_REPLY, SYS_MAP_ANON, SYS_MAP_MMIO, SYS_MAP_SHARED,
    SYS_NEW_ENDPOINT, SYS_NEW_SHARED, SYS_NOTIFY, SYS_SPAWN, SYS_START, SYS_UNMAP_ANON,
    SYS_WAIT_EXIT, SYS_WALL_CLOCK_MS, SYS_WRITE, SYS_YIELD, SysError, USER_ANON_LARGE_BASE,
    USER_STACK_BASE, USER_STACK_END, USER_STACK_GUARD_VA, USER_STACK_PAGES, USER_VA_MAX,
    USER_VA_MIN, VirtAddr,
};

use crate::cap::{CapTable, KernelCap, RIGHT_SEND};
use crate::elf;
use crate::gic::{self, IRQ_EL1_VIRT_TIMER, IRQ_SGI_RESCHED};
use crate::mmu::{self, PagePerm, PageTable, PageTableView};
use crate::pci;
use crate::percpu::{self, PerCpu};
use crate::pmm::{self, PAGE_SIZE};
use crate::psci;
use crate::spin::SpinLock;
use crate::timer;

pub const MAX_PROCS: usize = 16;

pub(super) const MAX_WRITE_LEN: usize = 4096;
pub(super) const MAX_ALLOC_PAGES: u64 = 32;
pub(super) const MAX_SHARED_PAGES: u64 = 256; // 1 MiB max per SYS_NEW_SHARED (NetWasmChannel w/ 32 KiB slab pools)
const MAX_ELF_IMAGE_PAGES: u64 = 5120; // Per-process static ELF image quota (20 MiB)
pub(super) const MAX_DYNAMIC_MAPPED_PAGES: u64 = 1024; // Per-process dynamic MMIO/SHM/DMA quota (4 MiB)

/// Committed no-overcommit anonymous memory quota per EL0 binary:
/// - On 128 MiB (`ram_mib < 256`): `wasm-sys` (24 MiB) + 2x `wasm-worker` (48 MiB) + `tlsd` (16 MiB) = 88 MiB,
///   strictly bounded below the ~104 MiB physical 4 KiB PMM zone (enforced globally at `SYS_SPAWN`).
/// - On >= 256 MiB VPS RAM: scales proportionally (`wasm-sys` & `wasm-worker` up to 128 MiB each,
///   `tlsd` up to 64 MiB), still strictly no-overcommit globally.
///
/// Heapless services (`supervisor`, `blkd`, `client`, `netd`, `ingressd`) receive zero anonymous quota.
fn anon_quota_pages_for(elf: ElfId) -> u64 {
    let ram_mib = pmm::ram_size_bytes() / (1024 * 1024);
    let large = ram_mib >= 256;
    match elf {
        ElfId::WasmSys | ElfId::WasmWorker => {
            if large {
                (ram_mib / 5).clamp(24, 128) * 256
            } else {
                6144 // 24 MiB
            }
        }
        ElfId::Tlsd => {
            if large {
                (ram_mib / 8).clamp(16, 64) * 256
            } else {
                4096 // 16 MiB
            }
        }
        ElfId::Init => 512, // 2 MiB (EL1/EL0 self-tests)
        ElfId::Supervisor | ElfId::Blkd | ElfId::Client | ElfId::Netd | ElfId::Ingressd => 0,
    }
}

/// Hard per-process page-table frame ceiling (L1 + L2 + L3) preventing VA-spray PMM exhaustion.
fn pt_quota_pages_for(elf: ElfId) -> u64 {
    let ram_mib = pmm::ram_size_bytes() / (1024 * 1024);
    match elf {
        ElfId::WasmSys | ElfId::WasmWorker | ElfId::Tlsd => {
            if ram_mib >= 256 {
                384 // <= 1.5 MiB PT frames (covers 128 MiB small arena + 256 MiB rotating large VA window)
            } else {
                128 // <= 512 KiB PT frames each
            }
        }
        ElfId::Init
        | ElfId::Supervisor
        | ElfId::Blkd
        | ElfId::Client
        | ElfId::Netd
        | ElfId::Ingressd => 32,
    }
}

const PREEMPT_QUANTUM_MS: u64 = 5;

static SYSTEM_ACTIVE: AtomicBool = AtomicBool::new(false);
static SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);
static FINAL_HALT: AtomicBool = AtomicBool::new(false);
static PANIC_HALT: AtomicBool = AtomicBool::new(false);

/// Park the calling CPU permanently with DAIF masked, timer disarmed, and TTBR0 disabled
/// during a fatal kernel panic/trap (never acquires `SCHED_LOCK`).
fn park_this_cpu_for_panic(me: &PerCpu) -> ! {
    unsafe { asm!("msr daifset, #0xf", "isb", options(nomem, nostack)) };
    timer::disarm();
    mmu::switch_user_ttbr0(None);
    me.current_pid.store(0, Ordering::Relaxed);
    me.current_pt_root.store(0, Ordering::Relaxed);
    me.in_el0.store(false, Ordering::Release);
    me.in_run_loop.store(false, Ordering::Release);
    me.idle.store(false, Ordering::Release);
    me.panicked_parked.store(true, Ordering::Release);
    loop {
        unsafe { asm!("msr daifset, #0xf", "wfe", options(nomem, nostack)) };
    }
}

/// Immediately signal all online CPUs to stop EL0/scheduler activity and park on fatal panic.
pub fn broadcast_panic_stop() {
    PANIC_HALT.store(true, Ordering::Release);
    SHUTDOWN_FLAG.store(true, Ordering::Release);
    FINAL_HALT.store(true, Ordering::Release);
    gic::broadcast_resched_ipi();
}

/// Wait briefly for all other online CPUs to park in `park_this_cpu_for_panic`, then best-effort
/// quiesce all EL0 PCI Bus Master devices and VirtIO-RNG without blocking or `force_unlock()`.
pub fn wait_for_other_cpus_parked_and_quiesce(owner_cpu: u32) {
    let n = percpu::discovered_count();
    let deadline_ms = timer::uptime_ms().saturating_add(50);
    let mut next_kick_ms = timer::uptime_ms().saturating_add(2);
    while timer::uptime_ms() < deadline_ms {
        let mut all_parked = true;
        for i in 0..n {
            if i as u32 == owner_cpu {
                continue;
            }
            let s = percpu::slot(i);
            if s.online.load(Ordering::Acquire) && !s.panicked_parked.load(Ordering::Acquire) {
                all_parked = false;
                break;
            }
        }
        if all_parked {
            break;
        }
        let now = timer::uptime_ms();
        if now >= next_kick_ms {
            gic::broadcast_resched_ipi();
            next_kick_ms = now.saturating_add(2);
        }
        core::hint::spin_loop();
    }
    if let Some(s) = SCHED.try_lock_bounded(100_000) {
        s.quiesce_all_mmio();
    }
    crate::rng::try_quiesce();
}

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
pub(super) enum ProcState {
    Free,
    Suspended,
    Ready,
    Running { _cpu: usize },
    BlockedRecv { deadline_ticks: Option<u64> },
    BlockedCall { target_pid: usize, badge: Badge, msg: [u64; 4] },
    BlockedReply { target_pid: usize },
    BlockedWaitExit { target_pid: usize },
    Exited(u64),
    Faulted,
}

pub(super) struct ProcSlot {
    pub(super) state: ProcState,
    pub(super) generation: u64,
    pub(super) page_table: Option<PageTable>,
    pub(super) frame: TrapFrame,
    pub(super) caps: CapTable,
    pub(super) reply_to: Option<usize>,
    pub(super) notify_word: u64,
    pub(super) prefer_sync_ipc: bool,
    pub(super) dynamic_mapped_pages: u64,
    pub(super) anon_mapped_pages: u64,
    pub(super) anon_quota_pages: u64,
    pub(super) anon_next_va: u64,
    pub(super) reserved_4k_pages: u64,
    pub(super) ipc_scan_cursor: usize,
}

impl ProcSlot {
    pub(super) const fn empty() -> Self {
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
            anon_mapped_pages: 0,
            anon_quota_pages: 0,
            anon_next_va: USER_ANON_LARGE_BASE,
            reserved_4k_pages: 0,
            ipc_scan_cursor: 1,
        }
    }
}

pub(super) struct Scheduler {
    pub(super) procs: [ProcSlot; MAX_PROCS],
    root_pid: usize,
    next_gen: u64,
    committed_4k_pages: u64,
    root_outcome: Option<ProcessOutcome>,
    shutdown: bool,
    idle_timer_cpu: Option<usize>,
    idle_timer_deadline_ticks: u64,
    elfs: [&'static [u8]; ELF_COUNT],
}

impl Scheduler {
    const fn new() -> Self {
        Self {
            procs: [const { ProcSlot::empty() }; MAX_PROCS],
            root_pid: 0,
            next_gen: 1,
            committed_4k_pages: 0,
            root_outcome: None,
            shutdown: false,
            idle_timer_cpu: None,
            idle_timer_deadline_ticks: 0,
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
        self.procs = [const { ProcSlot::empty() }; MAX_PROCS];
        self.root_pid = 0;
        self.next_gen = 1;
        self.committed_4k_pages = 0;
        self.root_outcome = None;
        self.shutdown = false;
        self.idle_timer_cpu = None;
        self.idle_timer_deadline_ticks = 0;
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
        self.committed_4k_pages = 0;
    }

    pub(super) fn has_other_active(&self, exclude: usize) -> bool {
        (1..MAX_PROCS).any(|i| {
            i != exclude
                && matches!(
                    self.procs[i].state,
                    ProcState::Ready
                        | ProcState::Running { .. }
                        | ProcState::BlockedRecv {
                            deadline_ticks: Some(_)
                        }
                )
        })
    }

    fn any_active(&self) -> bool {
        (1..MAX_PROCS).any(|i| {
            matches!(
                self.procs[i].state,
                ProcState::Ready
                    | ProcState::Running { .. }
                    | ProcState::BlockedRecv {
                        deadline_ticks: Some(_)
                    }
            )
        })
    }

    fn wake_expired_timers(&mut self, now_ticks: u64) -> bool {
        let mut woke_any = false;
        for i in 1..MAX_PROCS {
            if let ProcState::BlockedRecv {
                deadline_ticks: Some(deadline),
            } = self.procs[i].state
                && now_ticks >= deadline
            {
                self.procs[i].frame.x[0] = encode_result(Err(SysError::TimedOut));
                self.procs[i].frame.x[1] = 0;
                self.procs[i].frame.x[2] = 0;
                self.procs[i].frame.x[3] = 0;
                self.procs[i].frame.x[4] = 0;
                self.procs[i].state = ProcState::Ready;
                woke_any = true;
            }
        }
        woke_any
    }

    fn next_timer_deadline_ticks(&self) -> Option<u64> {
        let mut earliest: Option<u64> = None;
        for i in 1..MAX_PROCS {
            if let ProcState::BlockedRecv {
                deadline_ticks: Some(deadline),
            } = self.procs[i].state
            {
                earliest = Some(match earliest {
                    Some(cur) => cur.min(deadline),
                    None => deadline,
                });
            }
        }
        earliest
    }

    /// Wake an idle CPU if a newly-armed timed waiter needs a shorter hardware timer deadline
    /// than the currently armed idle timer owner (or if no idle CPU currently owns the timer).
    fn wake_idle_for_timer(&self, cpu: usize, deadline_ticks: u64, now_ticks: u64) -> WakeAction {
        if let Some(owner_cpu) = self.idle_timer_cpu {
            if owner_cpu != cpu
                && (deadline_ticks < self.idle_timer_deadline_ticks
                    || self.idle_timer_deadline_ticks <= now_ticks)
            {
                let s = percpu::slot(owner_cpu);
                if s.online.load(Ordering::Acquire) && s.idle.load(Ordering::Acquire) {
                    return WakeAction::One(s.mpidr.load(Ordering::Relaxed));
                }
                if self.idle_timer_deadline_ticks <= now_ticks {
                    return find_idle_cpu_mpidr(cpu).map_or(WakeAction::None, WakeAction::One);
                }
            }
            WakeAction::None
        } else {
            find_idle_cpu_mpidr(cpu).map_or(WakeAction::None, WakeAction::One)
        }
    }

    fn any_ready(&self) -> bool {
        (1..MAX_PROCS).any(|i| matches!(self.procs[i].state, ProcState::Ready))
    }

    pub(super) fn has_external_sender(&self, owner: usize, owner_gen: u64) -> bool {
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
            if let KernelCap::Mmio { pci_bdf, .. } = *cap {
                pci::disable_bus_master(pci_bdf);
            }
        }
    }

    fn quiesce_all_mmio(&self) {
        for pid in 1..MAX_PROCS {
            self.quiesce_mmio(pid);
        }
    }

    pub(super) fn require_allocated_pid(&self, raw_pid: u64) -> Result<usize, SysError> {
        let pid = raw_pid as usize;
        if pid == 0 || pid >= MAX_PROCS || matches!(self.procs[pid].state, ProcState::Free) {
            return Err(SysError::NotFound);
        }
        Ok(pid)
    }

    pub(super) fn require_runnable_pid(&self, raw_pid: u64) -> Result<usize, SysError> {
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

        let anon_quota = anon_quota_pages_for(elf);
        let pt_quota = pt_quota_pages_for(elf);
        let mut pt = PageTable::new_user(pid as u16, pt_quota)?;
        let load_res = elf::load_elf_into_user_pt(
            elf_bytes,
            &mut pt,
            USER_VA_MIN,
            USER_VA_MAX,
            USER_STACK_GUARD_VA,
            USER_STACK_END,
            MAX_ELF_IMAGE_PAGES,
        );
        let (entry, elf_pages) = match load_res {
            Ok(v) => v,
            Err(_) => {
                pt.reclaim_user_address_space();
                return Err(SysError::NoMem);
            }
        };

        // Global no-overcommit admission: reserve ELF + stack + anon quota + PT quota against
        // total physical 4 KiB PMM frames before admitting the new process.
        let reserved_4k = elf_pages
            .saturating_add(USER_STACK_PAGES)
            .saturating_add(anon_quota)
            .saturating_add(pt_quota);
        let Some(new_committed) = self.committed_4k_pages.checked_add(reserved_4k) else {
            pt.reclaim_user_address_space();
            return Err(SysError::NoMem);
        };
        if new_committed > (pmm::total_4k_frames() as u64) {
            pt.reclaim_user_address_space();
            return Err(SysError::NoMem);
        }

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

        self.committed_4k_pages = new_committed;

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
            anon_mapped_pages: 0,
            anon_quota_pages: anon_quota,
            anon_next_va: USER_ANON_LARGE_BASE,
            reserved_4k_pages: reserved_4k,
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

    /// Single audited termination sequence shared by EL0 faults and `SYS_EXIT`:
    /// quiesce MMIO -> detach `page_table` -> clear caps -> transition state + wake waiters ->
    /// clear per-CPU pointers + disable `TTBR0_EL1` -> reclaim owned & PT frames.
    fn terminate_current_proc(
        &mut self,
        me: &PerCpu,
        cur: usize,
        terminal_state: ProcState,
        exit_result: Result<u64, SysError>,
    ) -> bool {
        self.quiesce_mmio(cur);
        let dead_pt = self.procs[cur].page_table.take();
        let released = self.procs[cur].reserved_4k_pages;
        self.procs[cur].reserved_4k_pages = 0;
        self.committed_4k_pages = self
            .committed_4k_pages
            .checked_sub(released)
            .expect("committed_4k_pages underflow");
        self.procs[cur].caps = CapTable::empty();
        self.procs[cur].state = terminal_state;
        let woke = self.wake_waiters_on_termination(cur, exit_result);
        me.current_pid.store(0, Ordering::Relaxed);
        me.current_pt_root.store(0, Ordering::Relaxed);
        mmu::switch_user_ttbr0(None);
        if let Some(pt) = dead_pt {
            pt.reclaim_user_address_space();
        }
        woke
    }

    fn park_on_shutdown(&mut self, me: &PerCpu, frame: &TrapFrame) {
        let cur = me.current_pid.load(Ordering::Relaxed) as usize;
        if cur != 0 {
            self.procs[cur].frame = *frame;
            if matches!(self.procs[cur].state, ProcState::Running { .. }) {
                self.procs[cur].state = ProcState::Ready;
            }
        }
        me.current_pid.store(0, Ordering::Relaxed);
        me.current_pt_root.store(0, Ordering::Relaxed);
        mmu::switch_user_ttbr0(None);
    }

    fn wake_idle_if_ready(&self, cpu: usize, should_wake: bool) -> WakeAction {
        if should_wake && self.any_ready() {
            find_idle_cpu_mpidr(cpu).map_or(WakeAction::None, WakeAction::One)
        } else {
            WakeAction::None
        }
    }
}

static SCHED: SpinLock<Scheduler> = SpinLock::new(Scheduler::new());

unsafe extern "C" {
    fn enter_el0(frame: &TrapFrame) -> u64;
}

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
pub(super) const fn encode_result(res: Result<u64, SysError>) -> u64 {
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

        let (picked, shutting_down, wake, arm_idle_ticks) = with_sched(|s| {
            let now_ticks = timer::ticks();
            if s.shutdown {
                if s.idle_timer_cpu == Some(cpu) {
                    s.idle_timer_cpu = None;
                }
                me.idle.store(false, Ordering::Release);
                return (None, true, WakeAction::None, None);
            }
            let _ = s.wake_expired_timers(now_ticks);
            if let Some(pid) = s.pick_next_ready(cpu, None) {
                if s.idle_timer_cpu == Some(cpu) {
                    s.idle_timer_cpu = None;
                }
                s.procs[pid].state = ProcState::Running { _cpu: cpu };
                let root_paddr = s.procs[pid].page_table.as_ref().unwrap().root_paddr();
                let frame = s.procs[pid].frame;
                me.current_pid.store(pid as u32, Ordering::Relaxed);
                me.current_pt_root
                    .store(root_paddr.as_u64(), Ordering::Relaxed);
                me.idle.store(false, Ordering::Release);
                me.in_el0.store(true, Ordering::Release);
                let need_idle_timer =
                    s.idle_timer_cpu.is_none() && s.next_timer_deadline_ticks().is_some();
                let wake = if s.any_ready() || need_idle_timer {
                    find_idle_cpu_mpidr(cpu).map_or(WakeAction::None, WakeAction::One)
                } else {
                    WakeAction::None
                };
                (Some((root_paddr, frame)), false, wake, None)
            } else {
                me.current_pid.store(0, Ordering::Relaxed);
                me.current_pt_root.store(0, Ordering::Relaxed);
                if !s.any_active() {
                    if s.idle_timer_cpu == Some(cpu) {
                        s.idle_timer_cpu = None;
                    }
                    if s.root_outcome.is_none() {
                        s.root_outcome = Some(ProcessOutcome::Exited(255));
                    }
                    s.shutdown = true;
                    SHUTDOWN_FLAG.store(true, Ordering::Release);
                    me.idle.store(false, Ordering::Release);
                    return (None, true, WakeAction::Broadcast, None);
                }
                // Single-CPU timer ownership: at most one idle CPU arms its EL1 Virtual Timer
                // (PPI 27) for the earliest timed `BlockedRecv` deadline while sibling cores stay
                // in deep uninterrupted `wfi`.
                let max_idle_ticks = timer::ms_to_ticks(50).max(1);
                let arm_ticks = if let Some(min_d) = s.next_timer_deadline_ticks() {
                    let delta = min_d.saturating_sub(now_ticks).clamp(1, max_idle_ticks);
                    let armed_until = now_ticks.saturating_add(delta);
                    if s.idle_timer_cpu.is_none()
                        || s.idle_timer_cpu == Some(cpu)
                        || armed_until < s.idle_timer_deadline_ticks
                        || s.idle_timer_deadline_ticks <= now_ticks
                    {
                        s.idle_timer_cpu = Some(cpu);
                        s.idle_timer_deadline_ticks = armed_until;
                        Some(delta)
                    } else {
                        None
                    }
                } else {
                    if s.idle_timer_cpu == Some(cpu) {
                        s.idle_timer_cpu = None;
                    }
                    None
                };
                me.idle.store(true, Ordering::Release);
                (None, false, WakeAction::None, arm_ticks)
            }
        });
        wake.fire();

        if let Some((root_paddr, frame)) = picked {
            if PANIC_HALT.load(Ordering::Acquire) {
                park_this_cpu_for_panic(me);
            }
            me.el0_entries.fetch_add(1, Ordering::Relaxed);
            mmu::switch_user_ttbr0(Some(root_paddr));
            timer::arm_quantum_ms(PREEMPT_QUANTUM_MS);
            let _ = unsafe { enter_el0(&frame) };
            timer::disarm();
            mmu::switch_user_ttbr0(None);
            me.current_pid.store(0, Ordering::Relaxed);
            me.current_pt_root.store(0, Ordering::Relaxed);
            me.in_el0.store(false, Ordering::Release);
            if PANIC_HALT.load(Ordering::Acquire) {
                park_this_cpu_for_panic(me);
            }
        } else {
            if PANIC_HALT.load(Ordering::Acquire) {
                park_this_cpu_for_panic(me);
            }
            if shutting_down
                || SHUTDOWN_FLAG.load(Ordering::Acquire)
                || FINAL_HALT.load(Ordering::Acquire)
            {
                break;
            }
            mmu::switch_user_ttbr0(None);
            if let Some(delta) = arm_idle_ticks {
                timer::arm_ticks(delta);
                unsafe { asm!("wfi", options(nomem, nostack)) };
                // Disarm level-triggered PPI 27 BEFORE `gic::drain_pending()` so EOI clears it cleanly.
                timer::disarm();
            } else {
                timer::disarm();
                unsafe { asm!("wfi", options(nomem, nostack)) };
            }
            gic::drain_pending();
            me.idle.store(false, Ordering::Release);
            if PANIC_HALT.load(Ordering::Acquire) {
                park_this_cpu_for_panic(me);
            }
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
        if PANIC_HALT.load(Ordering::Acquire) {
            park_this_cpu_for_panic(me);
        }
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
            if percpu::slot(i).online.load(Ordering::Acquire) {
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
    with_sched(|s| {
        s.quiesce_all_mmio();
        s.reclaim_all_remaining_procs();
        s.root_outcome.expect("supervisor returned without outcome")
    })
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
    if PANIC_HALT.load(Ordering::Acquire) {
        park_this_cpu_for_panic(me);
    }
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
            SYS_WALL_CLOCK_MS => {
                frame.x[0] = timer::wall_clock_ms();
                return 0;
            }
            SYS_WRITE => {
                let pt = PageTableView::from_root(PhysAddr(me.current_pt_root.load(Ordering::Relaxed)));
                let res = mem_sys::handle_sys_write(pt, VirtAddr(frame.x[0]), frame.x[1]);
                frame.x[0] = encode_result(res);
                if PANIC_HALT.load(Ordering::Acquire) {
                    park_this_cpu_for_panic(me);
                }
                if !SHUTDOWN_FLAG.load(Ordering::Acquire) {
                    return 0;
                }
            }
            SYS_GETRANDOM => {
                let pt = PageTableView::from_root(PhysAddr(me.current_pt_root.load(Ordering::Relaxed)));
                let res = mem_sys::handle_sys_getrandom(pt, VirtAddr(frame.x[0]), frame.x[1]);
                frame.x[0] = encode_result(res);
                if PANIC_HALT.load(Ordering::Acquire) {
                    park_this_cpu_for_panic(me);
                }
                if !SHUTDOWN_FLAG.load(Ordering::Acquire) {
                    return 0;
                }
            }
            _ => {}
        }
    }

    let (ret_code, wake_ready, wake_timer) = with_sched(|s| {
        if s.shutdown {
            s.park_on_shutdown(me, frame);
            return (1u64, WakeAction::None, WakeAction::None);
        }
        let cur = me.current_pid.load(Ordering::Relaxed) as usize;
        s.procs[cur].frame = *frame;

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
            woke_another |=
                s.terminate_current_proc(me, cur, ProcState::Faulted, Err(SysError::Fault));
            ttbr0_cleared = true;
            if cur == s.root_pid {
                s.root_outcome = Some(outcome);
                s.shutdown = true;
                SHUTDOWN_FLAG.store(true, Ordering::Release);
                return (1u64, WakeAction::Broadcast, WakeAction::None);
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
                    woke_another |=
                        s.terminate_current_proc(me, cur, ProcState::Exited(code), Ok(code));
                    ttbr0_cleared = true;
                    if cur == s.root_pid {
                        s.root_outcome = Some(ProcessOutcome::Exited(code));
                        s.shutdown = true;
                        SHUTDOWN_FLAG.store(true, Ordering::Release);
                        return (1u64, WakeAction::Broadcast, WakeAction::None);
                    }
                    prefer_next = None;
                }
                SYS_IPC_CALL => {
                    prefer_next = ipc::handle_sys_ipc_call(s, cur);
                    woke_another = prefer_next.is_some_and(|p| p != cur);
                }
                SYS_IPC_RECV => prefer_next = ipc::handle_sys_ipc_recv(s, cur, None),
                SYS_IPC_RECV_TIMEOUT => prefer_next = ipc::handle_sys_ipc_recv(s, cur, Some(a1)),
                SYS_WAIT_EXIT => prefer_next = ipc::handle_sys_wait_exit(s, cur, a0),
                SYS_YIELD => {
                    s.procs[cur].frame.x[0] = 0;
                    s.procs[cur].state = ProcState::Ready;
                    prefer_next = None;
                }
                SYS_MAP_MMIO => {
                    match mem_sys::handle_sys_map_mmio(s, cur, CapSlot(a0), VirtAddr(a1)) {
                        Ok((va, packed, mult, bar_bytes, dev_id)) => {
                            s.procs[cur].frame.x[0] = va;
                            s.procs[cur].frame.x[1] = packed;
                            s.procs[cur].frame.x[2] = mult;
                            s.procs[cur].frame.x[3] = bar_bytes;
                            s.procs[cur].frame.x[4] = dev_id;
                        }
                        Err(e) => s.procs[cur].frame.x[0] = encode_result(Err(e)),
                    }
                    prefer_next = Some(cur);
                }
                SYS_MAP_SHARED => {
                    match mem_sys::handle_sys_map_shared(s, cur, CapSlot(a0), VirtAddr(a1)) {
                        Ok((va, bytes)) => {
                            s.procs[cur].frame.x[0] = va;
                            s.procs[cur].frame.x[1] = bytes;
                        }
                        Err(e) => s.procs[cur].frame.x[0] = encode_result(Err(e)),
                    }
                    prefer_next = Some(cur);
                }
                _ => {
                    let res: Result<u64, SysError> = match nr {
                        SYS_WRITE => {
                            let pt = s.procs[cur].page_table.as_ref().unwrap().view();
                            mem_sys::handle_sys_write(pt, VirtAddr(a0), a1)
                        }
                        SYS_CLOCK_MS => Ok(timer::uptime_ms()),
                        SYS_WALL_CLOCK_MS => Ok(timer::wall_clock_ms()),
                        SYS_GETRANDOM => {
                            let pt = s.procs[cur].page_table.as_ref().unwrap().view();
                            mem_sys::handle_sys_getrandom(pt, VirtAddr(a0), a1)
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
                        SYS_GRANT => {
                            ipc::handle_sys_grant(s, cur, a0, CapSlot(a1), CapSlot(a2), a3)
                        }
                        SYS_NEW_ENDPOINT => {
                            ipc::handle_sys_new_endpoint(s, cur, a0, CapSlot(a1), CapSlot(a2))
                        }
                        SYS_NEW_SHARED => ipc::handle_sys_new_shared(s, cur, a0, CapSlot(a1)),
                        SYS_ALLOC_DMA => mem_sys::handle_sys_alloc_dma(s, cur, a0, VirtAddr(a1)),
                        SYS_MAP_ANON => {
                            mem_sys::handle_sys_map_anon(s, cur, VirtAddr(a0), a1, a2)
                        }
                        SYS_UNMAP_ANON => mem_sys::handle_sys_unmap_anon(s, cur, VirtAddr(a0), a1),
                        SYS_IPC_REPLY => {
                            let r = ipc::handle_sys_ipc_reply(s, cur);
                            if r.is_ok() {
                                woke_another = true;
                            }
                            r
                        }
                        SYS_NOTIFY => {
                            let r = ipc::handle_sys_notify(s, cur, CapSlot(a0));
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
            let wake = s.wake_idle_if_ready(cpu, woke_another);
            return (0u64, wake, WakeAction::None);
        }

        let now_ticks = timer::ticks();
        woke_another |= s.wake_expired_timers(now_ticks);
        let new_timer_deadline = match s.procs[cur].state {
            ProcState::BlockedRecv {
                deadline_ticks: Some(d),
            } => Some(d),
            _ => None,
        };
        let Some(next) = s.pick_next_ready(cpu, prefer_next) else {
            // CRITICAL SMP invariant: disable TTBR0_EL1 BEFORE releasing `SCHED_LOCK` so another
            // core cannot wake, exit, and reclaim `cur`'s page tables while our speculative walker
            // still points at `cur.root` with `EPD0 == 0`.
            me.current_pid.store(0, Ordering::Relaxed);
            me.current_pt_root.store(0, Ordering::Relaxed);
            if !ttbr0_cleared {
                mmu::switch_user_ttbr0(None);
            }
            if !s.any_active() {
                if s.root_outcome.is_none() {
                    s.root_outcome = Some(ProcessOutcome::Exited(255));
                }
                s.shutdown = true;
                SHUTDOWN_FLAG.store(true, Ordering::Release);
                return (1u64, WakeAction::Broadcast, WakeAction::None);
            }
            return (1u64, WakeAction::None, WakeAction::None);
        };

        s.procs[next].state = ProcState::Running { _cpu: cpu };
        if next != cur || ttbr0_cleared {
            let next_root = s.procs[next].page_table.as_ref().unwrap().root_paddr();
            mmu::switch_user_ttbr0(Some(next_root));
            me.current_pid.store(next as u32, Ordering::Relaxed);
            me.current_pt_root
                .store(next_root.as_u64(), Ordering::Relaxed);
            timer::arm_quantum_ms(PREEMPT_QUANTUM_MS);
        }
        *frame = s.procs[next].frame;
        let wake_ready = s.wake_idle_if_ready(cpu, woke_another);
        let wake_timer = match new_timer_deadline {
            Some(d) => s.wake_idle_for_timer(cpu, d, now_ticks),
            None => WakeAction::None,
        };
        (0u64, wake_ready, wake_timer)
    });

    wake_ready.fire();
    let skip_timer_wake = matches!(wake_ready, WakeAction::Broadcast)
        || matches!((wake_ready, wake_timer), (WakeAction::One(a), WakeAction::One(b)) if a == b);
    if !skip_timer_wake {
        wake_timer.fire();
    }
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

    if PANIC_HALT.load(Ordering::Acquire) {
        park_this_cpu_for_panic(me);
    }

    if SHUTDOWN_FLAG.load(Ordering::Acquire) {
        return with_sched(|s| {
            s.park_on_shutdown(me, frame);
            1u64
        });
    }

    if !is_timer {
        return 0;
    }

    let (ret_code, wake) = with_sched(|s| {
        if s.shutdown {
            s.park_on_shutdown(me, frame);
            return (1u64, WakeAction::None);
        }
        let woke_timer = s.wake_expired_timers(timer::ticks());
        let cur = me.current_pid.load(Ordering::Relaxed) as usize;
        s.procs[cur].frame = *frame;
        s.procs[cur].state = ProcState::Ready;

        // Rotate to another Ready PID if one is waiting; otherwise resume `cur`.
        let next = s.pick_next_ready(cpu, None).unwrap_or(cur);
        s.procs[next].state = ProcState::Running { _cpu: cpu };
        if next != cur {
            let next_root = s.procs[next].page_table.as_ref().unwrap().root_paddr();
            mmu::switch_user_ttbr0(Some(next_root));
            me.current_pid.store(next as u32, Ordering::Relaxed);
            me.current_pt_root
                .store(next_root.as_u64(), Ordering::Relaxed);
            *frame = s.procs[next].frame;
        }
        let wake = s.wake_idle_if_ready(cpu, woke_timer);
        (0u64, wake)
    });
    wake.fire();
    ret_code
}
