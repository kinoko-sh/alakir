use core::arch::asm;

use alakir_syscall::{
    ELF_BLKD, ELF_CLIENT, ELF_INIT, ELF_SUPERVISOR, ERR_FAULT, ERR_INVALID_ARG, ERR_NO_MEM,
    ERR_NOT_FOUND, ERR_PERM, ERR_UNKNOWN_SYSCALL, SYS_ALLOC_DMA, SYS_CLOCK_MS, SYS_EXIT,
    SYS_GRANT, SYS_IPC_CALL, SYS_IPC_RECV, SYS_IPC_REPLY, SYS_MAP_MMIO, SYS_MAP_SHARED,
    SYS_NEW_ENDPOINT, SYS_NEW_SHARED, SYS_SPAWN, SYS_WAIT_EXIT, SYS_WRITE,
};

use crate::cap::{CapTable, KernelCap, RIGHT_RECV, RIGHT_SEND};
use crate::elf;
use crate::mmu::{self, PagePerm, PageTable};
use crate::pmm::{self, PAGE_SIZE, phys_to_virt};
use crate::timer;
use crate::uart::Uart;

pub const MAX_PROCS: usize = 8;

const USER_STACK_BASE: u64 = 0x0000_0000_0080_0000;
const USER_STACK_PAGES: u64 = 4; // 16 KiB EL0 stack
const USER_VA_MIN: u64 = 0x0000_0000_0010_0000;
const USER_VA_MAX: u64 = 1u64 << 39;
const MAX_WRITE_LEN: usize = 4096;
const MAX_ALLOC_PAGES: u64 = 16;

/// ESR_EL1 Exception Class (bits [31:26]).
const EC_SVC_AARCH64: u64 = 0x15;

/// Matches `vectors.S` TrapFrame layout (272 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TrapFrame {
    pub x: [u64; 31],
    pub sp_el0: u64,
    pub elr_el1: u64,
    pub spsr_el1: u64,
}

impl TrapFrame {
    const fn zeroed() -> Self {
        Self {
            x: [0; 31],
            sp_el0: 0,
            elr_el1: 0,
            spsr_el1: 0,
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
    Ready,
    BlockedRecv { ep_owner: usize },
    BlockedCall { target_pid: usize, badge: u64, msg: [u64; 4] },
    BlockedReply { target_pid: usize },
    BlockedWaitExit { target_pid: usize },
    Exited(u64),
    Faulted,
}

#[derive(Clone, Copy)]
struct ProcSlot {
    state: ProcState,
    page_table: Option<PageTable>,
    frame: TrapFrame,
    caps: CapTable,
    reply_to: Option<usize>,
}

impl ProcSlot {
    const fn empty() -> Self {
        Self {
            state: ProcState::Free,
            page_table: None,
            frame: TrapFrame::zeroed(),
            caps: CapTable::empty(),
            reply_to: None,
        }
    }
}

struct Scheduler {
    procs: [ProcSlot; MAX_PROCS],
    current: usize,
    root_pid: usize,
    root_outcome: Option<ProcessOutcome>,
    elfs: [&'static [u8]; 4],
}

impl Scheduler {
    const fn new() -> Self {
        Self {
            procs: [ProcSlot::empty(); MAX_PROCS],
            current: 0,
            root_pid: 0,
            root_outcome: None,
            elfs: [&[]; 4],
        }
    }

    fn reset(&mut self, elfs: [&'static [u8]; 4]) {
        self.procs = [ProcSlot::empty(); MAX_PROCS];
        self.current = 0;
        self.root_pid = 0;
        self.root_outcome = None;
        self.elfs = elfs;
    }

    fn spawn(&mut self, elf_id: u64, arg0: u64) -> Result<usize, i64> {
        let Some(&elf_bytes) = self.elfs.get(elf_id as usize) else {
            return Err(ERR_INVALID_ARG);
        };
        if elf_bytes.is_empty() {
            return Err(ERR_NOT_FOUND);
        }
        // Reserve slot 0 as unused so valid PIDs start at 1.
        let pid = (1..MAX_PROCS)
            .find(|&i| matches!(self.procs[i].state, ProcState::Free))
            .ok_or(ERR_NO_MEM)?;

        let mut pt = PageTable::new();
        let entry = elf::load_elf_into_user_pt(elf_bytes, &mut pt).map_err(|_| ERR_NO_MEM)?;

        for i in 0..USER_STACK_PAGES {
            let pa = pmm::alloc_zeroed().ok_or(ERR_NO_MEM)?;
            pt.map_page(USER_STACK_BASE + i * PAGE_SIZE, pa, PagePerm::UserRw);
        }

        let mut frame = TrapFrame::zeroed();
        frame.sp_el0 = USER_STACK_BASE + USER_STACK_PAGES * PAGE_SIZE;
        frame.elr_el1 = entry;
        frame.spsr_el1 = 0; // EL0t, DAIF unmasked
        frame.x[0] = arg0;

        self.procs[pid] = ProcSlot {
            state: ProcState::Ready,
            page_table: Some(pt),
            frame,
            caps: CapTable::empty(),
            reply_to: None,
        };
        Ok(pid)
    }

    fn pick_next_ready(&self, prefer: Option<usize>) -> Option<usize> {
        if let Some(p) = prefer
            && p < MAX_PROCS
            && matches!(self.procs[p].state, ProcState::Ready)
        {
            return Some(p);
        }
        for offset in 1..=MAX_PROCS {
            let idx = (self.current + offset) % MAX_PROCS;
            if idx != 0 && matches!(self.procs[idx].state, ProcState::Ready) {
                return Some(idx);
            }
        }
        None
    }

    fn wake_waiters_on_termination(&mut self, pid: usize, status: i64, is_fault: bool) {
        for i in 1..MAX_PROCS {
            match self.procs[i].state {
                ProcState::BlockedWaitExit { target_pid } if target_pid == pid => {
                    self.procs[i].frame.x[0] = status as u64;
                    self.procs[i].state = ProcState::Ready;
                }
                ProcState::BlockedCall { target_pid, .. }
                | ProcState::BlockedReply { target_pid }
                    if target_pid == pid && is_fault =>
                {
                    self.procs[i].frame.x[0] = ERR_FAULT as u64;
                    self.procs[i].state = ProcState::Ready;
                }
                _ => {}
            }
        }
    }
}

struct SyncScheduler(core::cell::UnsafeCell<Scheduler>);
unsafe impl Sync for SyncScheduler {}

static SCHED: SyncScheduler = SyncScheduler(core::cell::UnsafeCell::new(Scheduler::new()));

unsafe extern "C" {
    fn enter_el0(frame: &TrapFrame) -> u64;
}

fn sched_mut() -> &'static mut Scheduler {
    // Safety: AlakirOS EL1 runs single-core with interrupts masked during trap handling.
    unsafe { &mut *SCHED.0.get() }
}

/// Run a single standalone EL0 binary to completion (used by Slice 01 isolation checks).
pub fn run_single_elf(elf_bytes: &'static [u8], arg0: u64) -> ProcessOutcome {
    let s = sched_mut();
    s.reset([elf_bytes, &[], &[], &[]]);
    let pid = s.spawn(ELF_INIT, arg0).expect("failed to spawn single ELF");
    s.root_pid = pid;
    s.current = pid;

    let pt = s.procs[pid].page_table.unwrap();
    let frame = s.procs[pid].frame;
    mmu::switch_user_ttbr0(pt.root_paddr());
    let _ = unsafe { enter_el0(&frame) };
    mmu::switch_user_ttbr0(0);

    s.root_outcome.expect("EL0 returned without outcome")
}

/// Boot the multi-process system with PID 1 (`supervisor`) holding `Root` + optional `blk_mmio`.
pub fn run_system(
    elfs: [&'static [u8]; 4],
    blk_mmio: Option<KernelCap>,
) -> ProcessOutcome {
    let s = sched_mut();
    s.reset(elfs);
    let sup_pid = s
        .spawn(ELF_SUPERVISOR, 0)
        .expect("failed to spawn supervisor");
    assert_eq!(sup_pid, 1);
    s.procs[sup_pid].caps.set(0, KernelCap::Root);
    if let Some(mmio) = blk_mmio {
        s.procs[sup_pid].caps.set(1, mmio);
    }

    s.root_pid = sup_pid;
    s.current = sup_pid;

    let pt = s.procs[sup_pid].page_table.unwrap();
    let frame = s.procs[sup_pid].frame;
    mmu::switch_user_ttbr0(pt.root_paddr());
    let _ = unsafe { enter_el0(&frame) };
    mmu::switch_user_ttbr0(0);

    s.root_outcome.expect("supervisor returned without outcome")
}

fn validate_free_user_va_range(pt: &PageTable, va: u64, pages: u64) -> bool {
    if pages == 0 || pages > MAX_ALLOC_PAGES || !va.is_multiple_of(PAGE_SIZE) {
        return false;
    }
    if va < USER_VA_MIN {
        return false;
    }
    let Some(end) = va.checked_add(pages * PAGE_SIZE) else {
        return false;
    };
    if end > USER_VA_MAX {
        return false;
    }
    for i in 0..pages {
        if pt.translate_user(va + i * PAGE_SIZE).is_some() {
            return false;
        }
    }
    true
}

fn handle_sys_write(pt: &PageTable, user_ptr: u64, len: u64) -> i64 {
    let len = len as usize;
    if len == 0 {
        return 0;
    }
    if len > MAX_WRITE_LEN {
        return ERR_INVALID_ARG;
    }
    if user_ptr.checked_add(len as u64).is_none() {
        return ERR_FAULT;
    }

    let mut remaining = len;
    let mut va = user_ptr;
    while remaining > 0 {
        let Some(pa) = pt.translate_user(va) else {
            return ERR_FAULT;
        };
        let page_rem = (PAGE_SIZE - (va & (PAGE_SIZE - 1))) as usize;
        let chunk = remaining.min(page_rem);
        let slice = unsafe { core::slice::from_raw_parts(phys_to_virt(pa), chunk) };
        Uart::write_bytes(slice);
        va += chunk as u64;
        remaining -= chunk;
    }
    len as i64
}

fn handle_sys_grant(
    s: &mut Scheduler,
    cur: usize,
    target_pid: u64,
    src_slot: u64,
    dst_slot: u64,
    badge_or_ro: u64,
) -> i64 {
    if !s.procs[cur].caps.has_root() {
        return ERR_PERM;
    }
    let tpid = target_pid as usize;
    if tpid == 0 || tpid >= MAX_PROCS || matches!(s.procs[tpid].state, ProcState::Free) {
        return ERR_NOT_FOUND;
    }
    let Some(src_cap) = s.procs[cur].caps.get(src_slot as usize) else {
        return ERR_PERM;
    };

    // Enforce attenuation-only rules; Root can never be transferred.
    let granted = match src_cap {
        KernelCap::Root => return ERR_PERM,
        KernelCap::Endpoint {
            owner,
            badge,
            rights,
        } => {
            // Only the mintable endpoint holder (RIGHT_RECV) can assign a fresh badge.
            let new_badge = if rights & RIGHT_RECV != 0 {
                badge_or_ro
            } else {
                badge
            };
            KernelCap::Endpoint {
                owner,
                badge: new_badge,
                rights: RIGHT_SEND,
            }
        }
        KernelCap::Mmio {
            paddr,
            pages,
            offset,
        } => KernelCap::Mmio {
            paddr,
            pages,
            offset,
        },
        KernelCap::SharedMem { paddr, pages, rw } => KernelCap::SharedMem {
            paddr,
            pages,
            rw: rw && badge_or_ro == 0,
        },
    };

    if s.procs[tpid].caps.set(dst_slot as usize, granted) {
        0
    } else {
        ERR_INVALID_ARG
    }
}

fn handle_sys_new_endpoint(
    s: &mut Scheduler,
    cur: usize,
    owner_pid: u64,
    caller_slot: u64,
    owner_slot: u64,
) -> i64 {
    let owner = if owner_pid == 0 {
        cur
    } else {
        if !s.procs[cur].caps.has_root() {
            return ERR_PERM;
        }
        owner_pid as usize
    };
    if owner == 0 || owner >= MAX_PROCS || matches!(s.procs[owner].state, ProcState::Free) {
        return ERR_NOT_FOUND;
    }
    let ep = KernelCap::Endpoint {
        owner,
        badge: 0,
        rights: RIGHT_SEND | RIGHT_RECV,
    };
    if !s.procs[cur].caps.set(caller_slot as usize, ep) {
        return ERR_INVALID_ARG;
    }
    if owner != cur && !s.procs[owner].caps.set(owner_slot as usize, ep) {
        return ERR_INVALID_ARG;
    }
    0
}

fn handle_sys_new_shared(s: &mut Scheduler, cur: usize, pages: u64, dst_slot: u64) -> i64 {
    if pages == 0 || pages > MAX_ALLOC_PAGES {
        return ERR_INVALID_ARG;
    }
    let Some(paddr) = pmm::alloc_contiguous_zeroed(pages as usize) else {
        return ERR_NO_MEM;
    };
    let cap = KernelCap::SharedMem {
        paddr,
        pages: pages as u32,
        rw: true,
    };
    if s.procs[cur].caps.set(dst_slot as usize, cap) {
        0
    } else {
        ERR_INVALID_ARG
    }
}

fn handle_sys_map_mmio(s: &mut Scheduler, cur: usize, cap_slot: u64, target_va: u64) -> i64 {
    let Some(KernelCap::Mmio {
        paddr,
        pages,
        offset,
    }) = s.procs[cur].caps.get(cap_slot as usize)
    else {
        return ERR_PERM;
    };
    let pt = s.procs[cur].page_table.as_mut().unwrap();
    if !validate_free_user_va_range(pt, target_va, pages as u64) {
        return ERR_INVALID_ARG;
    }
    for i in 0..(pages as u64) {
        pt.map_page(
            target_va + i * PAGE_SIZE,
            paddr + i * PAGE_SIZE,
            PagePerm::UserDevice,
        );
    }
    mmu::switch_user_ttbr0(pt.root_paddr());
    (target_va + offset as u64) as i64
}

fn handle_sys_map_shared(s: &mut Scheduler, cur: usize, cap_slot: u64, target_va: u64) -> i64 {
    let Some(KernelCap::SharedMem { paddr, pages, rw }) = s.procs[cur].caps.get(cap_slot as usize)
    else {
        return ERR_PERM;
    };
    let pt = s.procs[cur].page_table.as_mut().unwrap();
    if !validate_free_user_va_range(pt, target_va, pages as u64) {
        return ERR_INVALID_ARG;
    }
    let perm = if rw { PagePerm::UserRw } else { PagePerm::UserRo };
    for i in 0..(pages as u64) {
        pt.map_page(target_va + i * PAGE_SIZE, paddr + i * PAGE_SIZE, perm);
    }
    mmu::switch_user_ttbr0(pt.root_paddr());
    target_va as i64
}

fn handle_sys_alloc_dma(s: &mut Scheduler, cur: usize, pages: u64, target_va: u64) -> i64 {
    // Only processes holding a hardware MMIO capability may allocate physical DMA buffers.
    if !s.procs[cur].caps.has_mmio() {
        return ERR_PERM;
    }
    let pt = s.procs[cur].page_table.as_mut().unwrap();
    if !validate_free_user_va_range(pt, target_va, pages) {
        return ERR_INVALID_ARG;
    }
    let Some(paddr) = pmm::alloc_contiguous_zeroed(pages as usize) else {
        return ERR_NO_MEM;
    };
    for i in 0..pages {
        pt.map_page(
            target_va + i * PAGE_SIZE,
            paddr + i * PAGE_SIZE,
            PagePerm::UserRw,
        );
    }
    mmu::switch_user_ttbr0(pt.root_paddr());
    paddr as i64
}

fn handle_sys_ipc_call(s: &mut Scheduler, cur: usize) -> Option<usize> {
    let cap_slot = s.procs[cur].frame.x[0] as usize;
    let msg = [
        s.procs[cur].frame.x[1],
        s.procs[cur].frame.x[2],
        s.procs[cur].frame.x[3],
        s.procs[cur].frame.x[4],
    ];
    let Some(KernelCap::Endpoint {
        owner,
        badge,
        rights,
    }) = s.procs[cur].caps.get(cap_slot)
    else {
        s.procs[cur].frame.x[0] = ERR_PERM as u64;
        return Some(cur);
    };
    if rights & RIGHT_SEND == 0 || owner == 0 || owner >= MAX_PROCS {
        s.procs[cur].frame.x[0] = ERR_PERM as u64;
        return Some(cur);
    }

    match s.procs[owner].state {
        ProcState::BlockedRecv { ep_owner } if ep_owner == owner => {
            // Direct IPC handoff: deliver EL1-stamped badge + payload straight to server.
            s.procs[owner].frame.x[0] = badge;
            s.procs[owner].frame.x[1] = msg[0];
            s.procs[owner].frame.x[2] = msg[1];
            s.procs[owner].frame.x[3] = msg[2];
            s.procs[owner].frame.x[4] = msg[3];
            s.procs[owner].reply_to = Some(cur);
            s.procs[owner].state = ProcState::Ready;
            s.procs[cur].state = ProcState::BlockedReply { target_pid: owner };
            Some(owner)
        }
        ProcState::Free | ProcState::Exited(_) | ProcState::Faulted => {
            s.procs[cur].frame.x[0] = ERR_NOT_FOUND as u64;
            Some(cur)
        }
        _ => {
            s.procs[cur].state = ProcState::BlockedCall {
                target_pid: owner,
                badge,
                msg,
            };
            None
        }
    }
}

fn handle_sys_ipc_recv(s: &mut Scheduler, cur: usize) -> Option<usize> {
    let cap_slot = s.procs[cur].frame.x[0] as usize;
    let Some(KernelCap::Endpoint { owner, rights, .. }) = s.procs[cur].caps.get(cap_slot) else {
        s.procs[cur].frame.x[0] = ERR_PERM as u64;
        return Some(cur);
    };
    if rights & RIGHT_RECV == 0 || owner != cur {
        s.procs[cur].frame.x[0] = ERR_PERM as u64;
        return Some(cur);
    }

    // Check if any caller is already queued in BlockedCall for this server.
    for caller in 1..MAX_PROCS {
        if let ProcState::BlockedCall {
            target_pid,
            badge,
            msg,
        } = s.procs[caller].state
            && target_pid == cur
        {
            s.procs[cur].frame.x[0] = badge;
            s.procs[cur].frame.x[1] = msg[0];
            s.procs[cur].frame.x[2] = msg[1];
            s.procs[cur].frame.x[3] = msg[2];
            s.procs[cur].frame.x[4] = msg[3];
            s.procs[cur].reply_to = Some(caller);
            s.procs[caller].state = ProcState::BlockedReply { target_pid: cur };
            return Some(cur);
        }
    }

    s.procs[cur].state = ProcState::BlockedRecv { ep_owner: cur };
    None
}

fn handle_sys_ipc_reply(s: &mut Scheduler, cur: usize) -> Option<usize> {
    let Some(caller) = s.procs[cur].reply_to.take() else {
        s.procs[cur].frame.x[0] = ERR_INVALID_ARG as u64;
        return Some(cur);
    };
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
        s.procs[caller].frame.x[1] = reply[0];
        s.procs[caller].frame.x[2] = reply[1];
        s.procs[caller].frame.x[3] = reply[2];
        s.procs[caller].frame.x[4] = reply[3];
        s.procs[caller].state = ProcState::Ready;
    }
    s.procs[cur].frame.x[0] = 0;
    Some(cur)
}

fn handle_sys_wait_exit(s: &mut Scheduler, cur: usize, target_pid: u64) -> Option<usize> {
    if !s.procs[cur].caps.has_root() {
        s.procs[cur].frame.x[0] = ERR_PERM as u64;
        return Some(cur);
    }
    let tpid = target_pid as usize;
    if tpid == 0 || tpid >= MAX_PROCS {
        s.procs[cur].frame.x[0] = ERR_NOT_FOUND as u64;
        return Some(cur);
    }
    match s.procs[tpid].state {
        ProcState::Free => {
            s.procs[cur].frame.x[0] = ERR_NOT_FOUND as u64;
            Some(cur)
        }
        ProcState::Exited(code) => {
            s.procs[cur].frame.x[0] = code;
            Some(cur)
        }
        ProcState::Faulted => {
            s.procs[cur].frame.x[0] = ERR_FAULT as u64;
            Some(cur)
        }
        _ => {
            s.procs[cur].state = ProcState::BlockedWaitExit { target_pid: tpid };
            None
        }
    }
}

/// Called from `vectors.S` on any synchronous exception from EL0.
/// Returns `0` to resume EL0 (possibly after switching to another process!),
/// or `1` to unwind back to `kernel_main`.
#[unsafe(no_mangle)]
extern "C" fn el0_sync_handler(frame: &mut TrapFrame) -> u64 {
    let esr: u64;
    let far: u64;
    unsafe {
        asm!("mrs {}, esr_el1", out(reg) esr, options(nomem, nostack));
        asm!("mrs {}, far_el1", out(reg) far, options(nomem, nostack));
    }

    let s = sched_mut();
    let cur = s.current;
    s.procs[cur].frame = *frame;

    let ec = (esr >> 26) & 0x3F;
    let prefer_next: Option<usize>;

    if ec != EC_SVC_AARCH64 {
        let outcome = ProcessOutcome::Fault {
            ec,
            esr,
            far,
            elr: frame.elr_el1,
        };
        s.procs[cur].state = ProcState::Faulted;
        s.wake_waiters_on_termination(cur, ERR_FAULT, true);
        if cur == s.root_pid {
            s.root_outcome = Some(outcome);
            return 1;
        }
        prefer_next = None;
    } else {
        let nr = s.procs[cur].frame.x[8];
        let a0 = s.procs[cur].frame.x[0];
        let a1 = s.procs[cur].frame.x[1];
        let a2 = s.procs[cur].frame.x[2];
        let a3 = s.procs[cur].frame.x[3];

        match nr {
            SYS_WRITE => {
                let pt = s.procs[cur].page_table.unwrap();
                s.procs[cur].frame.x[0] = handle_sys_write(&pt, a0, a1) as u64;
                prefer_next = Some(cur);
            }
            SYS_CLOCK_MS => {
                s.procs[cur].frame.x[0] = timer::uptime_ms();
                prefer_next = Some(cur);
            }
            SYS_EXIT => {
                s.procs[cur].state = ProcState::Exited(a0);
                s.wake_waiters_on_termination(cur, a0 as i64, false);
                if cur == s.root_pid {
                    s.root_outcome = Some(ProcessOutcome::Exited(a0));
                    return 1;
                }
                prefer_next = None;
            }
            SYS_SPAWN => {
                let ret = if !s.procs[cur].caps.has_root() {
                    ERR_PERM
                } else {
                    match s.spawn(a0, a1) {
                        Ok(pid) => pid as i64,
                        Err(e) => e,
                    }
                };
                s.procs[cur].frame.x[0] = ret as u64;
                prefer_next = Some(cur);
            }
            SYS_GRANT => {
                s.procs[cur].frame.x[0] = handle_sys_grant(s, cur, a0, a1, a2, a3) as u64;
                prefer_next = Some(cur);
            }
            SYS_NEW_ENDPOINT => {
                s.procs[cur].frame.x[0] = handle_sys_new_endpoint(s, cur, a0, a1, a2) as u64;
                prefer_next = Some(cur);
            }
            SYS_NEW_SHARED => {
                s.procs[cur].frame.x[0] = handle_sys_new_shared(s, cur, a0, a1) as u64;
                prefer_next = Some(cur);
            }
            SYS_MAP_MMIO => {
                s.procs[cur].frame.x[0] = handle_sys_map_mmio(s, cur, a0, a1) as u64;
                prefer_next = Some(cur);
            }
            SYS_MAP_SHARED => {
                s.procs[cur].frame.x[0] = handle_sys_map_shared(s, cur, a0, a1) as u64;
                prefer_next = Some(cur);
            }
            SYS_ALLOC_DMA => {
                s.procs[cur].frame.x[0] = handle_sys_alloc_dma(s, cur, a0, a1) as u64;
                prefer_next = Some(cur);
            }
            SYS_IPC_CALL => {
                prefer_next = handle_sys_ipc_call(s, cur);
            }
            SYS_IPC_RECV => {
                prefer_next = handle_sys_ipc_recv(s, cur);
            }
            SYS_IPC_REPLY => {
                prefer_next = handle_sys_ipc_reply(s, cur);
            }
            SYS_WAIT_EXIT => {
                prefer_next = handle_sys_wait_exit(s, cur, a0);
            }
            _ => {
                s.procs[cur].frame.x[0] = ERR_UNKNOWN_SYSCALL as u64;
                prefer_next = Some(cur);
            }
        }
    }

    let Some(next) = s.pick_next_ready(prefer_next) else {
        // No runnable processes left (e.g. deadlock).
        s.root_outcome = Some(ProcessOutcome::Exited(255));
        return 1;
    };

    if next != cur {
        let next_pt = s.procs[next].page_table.unwrap();
        mmu::switch_user_ttbr0(next_pt.root_paddr());
        s.current = next;
    }
    *frame = s.procs[next].frame;
    0
}

#[allow(dead_code)]
const _ASSERT_ELF_IDS: () = {
    assert!(ELF_INIT == 0);
    assert!(ELF_SUPERVISOR == 1);
    assert!(ELF_BLKD == 2);
    assert!(ELF_CLIENT == 3);
};
