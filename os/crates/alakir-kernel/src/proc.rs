use core::arch::asm;

use alakir_syscall::{
    Badge, CapSlot, ElfId, SUP_CAP_BLK_MMIO, SUP_CAP_ROOT, SYS_ALLOC_DMA, SYS_CLOCK_MS, SYS_EXIT,
    SYS_GRANT, SYS_IPC_CALL, SYS_IPC_RECV, SYS_IPC_REPLY, SYS_MAP_MMIO, SYS_MAP_SHARED,
    SYS_NEW_ENDPOINT, SYS_NEW_SHARED, SYS_SPAWN, SYS_WAIT_EXIT, SYS_WRITE, SysError, VirtAddr,
};

use crate::cap::{CapTable, KernelCap, RIGHT_RECV, RIGHT_SEND};
use crate::elf;
use crate::mmu::{self, PagePerm, PageTable};
use crate::pmm::{self, PAGE_SIZE, phys_to_virt};
use crate::timer;
use crate::uart::Uart;

pub const MAX_PROCS: usize = 8;

const USER_STACK_BASE: VirtAddr = VirtAddr(0x0000_0000_0080_0000);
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
    BlockedCall { target_pid: usize, badge: Badge, msg: [u64; 4] },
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

    fn require_live_pid(&self, raw_pid: u64) -> Result<usize, SysError> {
        let pid = raw_pid as usize;
        if pid == 0 || pid >= MAX_PROCS || matches!(self.procs[pid].state, ProcState::Free) {
            return Err(SysError::NotFound);
        }
        Ok(pid)
    }

    fn spawn(&mut self, elf: ElfId, arg0: u64) -> Result<usize, SysError> {
        let elf_bytes = self.elfs[elf as usize];
        if elf_bytes.is_empty() {
            return Err(SysError::NotFound);
        }
        let pid = (1..MAX_PROCS)
            .find(|&i| matches!(self.procs[i].state, ProcState::Free))
            .ok_or(SysError::NoMem)?;

        let mut pt = PageTable::new();
        let entry = elf::load_elf_into_user_pt(elf_bytes, &mut pt).map_err(|_| SysError::NoMem)?;

        for i in 0..USER_STACK_PAGES {
            let pa = pmm::alloc_zeroed().ok_or(SysError::NoMem)?;
            pt.map_page(USER_STACK_BASE.add(i * PAGE_SIZE), pa, PagePerm::UserRw);
        }

        let mut frame = TrapFrame::zeroed();
        frame.sp_el0 = USER_STACK_BASE.add(USER_STACK_PAGES * PAGE_SIZE).as_u64();
        frame.elr_el1 = entry.as_u64();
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

    fn wake_waiters_on_termination(&mut self, pid: usize, result: Result<u64, SysError>) {
        let encoded = encode_result(result);
        let is_fault = result.is_err();
        for i in 1..MAX_PROCS {
            match self.procs[i].state {
                ProcState::BlockedWaitExit { target_pid } if target_pid == pid => {
                    self.procs[i].frame.x[0] = encoded;
                    self.procs[i].state = ProcState::Ready;
                }
                ProcState::BlockedCall { target_pid, .. }
                | ProcState::BlockedReply { target_pid }
                    if target_pid == pid && is_fault =>
                {
                    self.procs[i].frame.x[0] = encode_result(Err(SysError::Fault));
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

#[inline]
const fn encode_result(res: Result<u64, SysError>) -> u64 {
    match res {
        Ok(v) => v,
        Err(e) => e.to_raw() as u64,
    }
}

/// Run a single standalone EL0 binary to completion (used by Slice 01 isolation checks).
pub fn run_single_elf(elf_bytes: &'static [u8], arg0: u64) -> ProcessOutcome {
    let s = sched_mut();
    s.reset([elf_bytes, &[], &[], &[]]);
    let pid = s
        .spawn(ElfId::Init, arg0)
        .expect("failed to spawn single ELF");
    s.root_pid = pid;
    s.current = pid;

    let pt = s.procs[pid].page_table.unwrap();
    let frame = s.procs[pid].frame;
    mmu::switch_user_ttbr0(Some(pt.root_paddr()));
    let _ = unsafe { enter_el0(&frame) };
    mmu::switch_user_ttbr0(None);

    s.root_outcome.expect("EL0 returned without outcome")
}

/// Boot the multi-process system with PID 1 (`supervisor`) holding `Root` + optional `blk_mmio`.
pub fn run_system(elfs: [&'static [u8]; 4], blk_mmio: Option<KernelCap>) -> ProcessOutcome {
    let s = sched_mut();
    s.reset(elfs);
    let sup_pid = s
        .spawn(ElfId::Supervisor, 0)
        .expect("failed to spawn supervisor");
    assert_eq!(sup_pid, 1);
    s.procs[sup_pid]
        .caps
        .set(SUP_CAP_ROOT, KernelCap::Root)
        .unwrap();
    if let Some(mmio) = blk_mmio {
        s.procs[sup_pid].caps.set(SUP_CAP_BLK_MMIO, mmio).unwrap();
    }

    s.root_pid = sup_pid;
    s.current = sup_pid;

    let pt = s.procs[sup_pid].page_table.unwrap();
    let frame = s.procs[sup_pid].frame;
    mmu::switch_user_ttbr0(Some(pt.root_paddr()));
    let _ = unsafe { enter_el0(&frame) };
    mmu::switch_user_ttbr0(None);

    s.root_outcome.expect("supervisor returned without outcome")
}

fn validate_free_user_va_range(pt: &PageTable, va: VirtAddr, pages: u64) -> Result<(), SysError> {
    if pages == 0 || pages > MAX_ALLOC_PAGES || !va.is_aligned(PAGE_SIZE) {
        return Err(SysError::InvalidArg);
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
    for i in 0..pages {
        if pt.translate_user(va.add(i * PAGE_SIZE)).is_some() {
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
        .as_u64()
        .checked_add(len as u64)
        .ok_or(SysError::Fault)?;

    let mut remaining = len;
    let mut va = user_ptr;
    while remaining > 0 {
        let pa = pt.translate_user(va).ok_or(SysError::Fault)?;
        let page_rem = (PAGE_SIZE - (va.as_u64() & (PAGE_SIZE - 1))) as usize;
        let chunk = remaining.min(page_rem);
        let slice = unsafe { core::slice::from_raw_parts(phys_to_virt(pa), chunk) };
        Uart::write_bytes(slice);
        va = va.add(chunk as u64);
        remaining -= chunk;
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
    let tpid = s.require_live_pid(target_pid)?;
    let src_cap = s.procs[cur].caps.get(src_slot).ok_or(SysError::Perm)?;

    // Attenuation-only transfer; Root can never be granted.
    let granted = match src_cap {
        KernelCap::Root => return Err(SysError::Perm),
        KernelCap::Endpoint {
            owner,
            badge,
            rights,
        } => {
            let new_badge = if rights & RIGHT_RECV != 0 {
                Badge(badge_or_ro)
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

    s.procs[tpid].caps.set(dst_slot, granted)?;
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
        s.require_live_pid(owner_pid)?
    };
    let ep = KernelCap::Endpoint {
        owner,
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
    if pages == 0 || pages > MAX_ALLOC_PAGES {
        return Err(SysError::InvalidArg);
    }
    let paddr = pmm::alloc_contiguous_zeroed(pages as usize).ok_or(SysError::NoMem)?;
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
) -> Result<u64, SysError> {
    let Some(KernelCap::Mmio {
        paddr,
        pages,
        offset,
    }) = s.procs[cur].caps.get(cap_slot)
    else {
        return Err(SysError::Perm);
    };
    let pt = s.procs[cur].page_table.as_mut().unwrap();
    validate_free_user_va_range(pt, target_va, pages as u64)?;
    for i in 0..(pages as u64) {
        pt.map_page(
            target_va.add(i * PAGE_SIZE),
            paddr.add(i * PAGE_SIZE),
            PagePerm::UserDevice,
        );
    }
    mmu::switch_user_ttbr0(Some(pt.root_paddr()));
    Ok(target_va.add(offset as u64).as_u64())
}

fn handle_sys_map_shared(
    s: &mut Scheduler,
    cur: usize,
    cap_slot: CapSlot,
    target_va: VirtAddr,
) -> Result<u64, SysError> {
    let Some(KernelCap::SharedMem { paddr, pages, rw }) = s.procs[cur].caps.get(cap_slot) else {
        return Err(SysError::Perm);
    };
    let pt = s.procs[cur].page_table.as_mut().unwrap();
    validate_free_user_va_range(pt, target_va, pages as u64)?;
    let perm = if rw { PagePerm::UserRw } else { PagePerm::UserRo };
    for i in 0..(pages as u64) {
        pt.map_page(
            target_va.add(i * PAGE_SIZE),
            paddr.add(i * PAGE_SIZE),
            perm,
        );
    }
    mmu::switch_user_ttbr0(Some(pt.root_paddr()));
    Ok(target_va.as_u64())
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
    let pt = s.procs[cur].page_table.as_mut().unwrap();
    validate_free_user_va_range(pt, target_va, pages)?;
    let paddr = pmm::alloc_contiguous_zeroed(pages as usize).ok_or(SysError::NoMem)?;
    for i in 0..pages {
        pt.map_page(
            target_va.add(i * PAGE_SIZE),
            paddr.add(i * PAGE_SIZE),
            PagePerm::UserRw,
        );
    }
    mmu::switch_user_ttbr0(Some(pt.root_paddr()));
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

    match s.procs[owner].state {
        ProcState::BlockedRecv { ep_owner } if ep_owner == owner => {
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
    let cap_slot = CapSlot(s.procs[cur].frame.x[0]);
    let Some(KernelCap::Endpoint { owner, rights, .. }) = s.procs[cur].caps.get(cap_slot) else {
        s.procs[cur].frame.x[0] = encode_result(Err(SysError::Perm));
        return Some(cur);
    };
    if rights & RIGHT_RECV == 0 || owner != cur {
        s.procs[cur].frame.x[0] = encode_result(Err(SysError::Perm));
        return Some(cur);
    }

    for caller in 1..MAX_PROCS {
        if let ProcState::BlockedCall {
            target_pid,
            badge,
            msg,
        } = s.procs[caller].state
            && target_pid == cur
        {
            s.procs[cur].frame.x[0] = badge.0;
            s.procs[cur].frame.x[1..5].copy_from_slice(&msg);
            s.procs[cur].reply_to = Some(caller);
            s.procs[caller].state = ProcState::BlockedReply { target_pid: cur };
            return Some(cur);
        }
    }

    s.procs[cur].state = ProcState::BlockedRecv { ep_owner: cur };
    None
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
    let tpid = match s.require_live_pid(target_pid) {
        Ok(p) => p,
        Err(e) => {
            s.procs[cur].frame.x[0] = encode_result(Err(e));
            return Some(cur);
        }
    };
    match s.procs[tpid].state {
        ProcState::Exited(code) => {
            s.procs[cur].frame.x[0] = code;
            Some(cur)
        }
        ProcState::Faulted => {
            s.procs[cur].frame.x[0] = encode_result(Err(SysError::Fault));
            Some(cur)
        }
        _ => {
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
        s.wake_waiters_on_termination(cur, Err(SysError::Fault));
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
            SYS_EXIT => {
                s.procs[cur].state = ProcState::Exited(a0);
                s.wake_waiters_on_termination(cur, Ok(a0));
                if cur == s.root_pid {
                    s.root_outcome = Some(ProcessOutcome::Exited(a0));
                    return 1;
                }
                prefer_next = None;
            }
            SYS_IPC_CALL => prefer_next = handle_sys_ipc_call(s, cur),
            SYS_IPC_RECV => prefer_next = handle_sys_ipc_recv(s, cur),
            SYS_WAIT_EXIT => prefer_next = handle_sys_wait_exit(s, cur, a0),
            _ => {
                let res: Result<u64, SysError> = match nr {
                    SYS_WRITE => {
                        let pt = s.procs[cur].page_table.unwrap();
                        handle_sys_write(&pt, VirtAddr(a0), a1)
                    }
                    SYS_CLOCK_MS => Ok(timer::uptime_ms()),
                    SYS_SPAWN => {
                        if !s.procs[cur].caps.has_root() {
                            Err(SysError::Perm)
                        } else {
                            ElfId::from_raw(a0)
                                .and_then(|elf| s.spawn(elf, a1))
                                .map(|pid| pid as u64)
                        }
                    }
                    SYS_GRANT => handle_sys_grant(s, cur, a0, CapSlot(a1), CapSlot(a2), a3),
                    SYS_NEW_ENDPOINT => {
                        handle_sys_new_endpoint(s, cur, a0, CapSlot(a1), CapSlot(a2))
                    }
                    SYS_NEW_SHARED => handle_sys_new_shared(s, cur, a0, CapSlot(a1)),
                    SYS_MAP_MMIO => handle_sys_map_mmio(s, cur, CapSlot(a0), VirtAddr(a1)),
                    SYS_MAP_SHARED => handle_sys_map_shared(s, cur, CapSlot(a0), VirtAddr(a1)),
                    SYS_ALLOC_DMA => handle_sys_alloc_dma(s, cur, a0, VirtAddr(a1)),
                    SYS_IPC_REPLY => handle_sys_ipc_reply(s, cur),
                    _ => Err(SysError::UnknownSyscall),
                };
                s.procs[cur].frame.x[0] = encode_result(res);
                prefer_next = Some(cur);
            }
        }
    }

    let Some(next) = s.pick_next_ready(prefer_next) else {
        s.root_outcome = Some(ProcessOutcome::Exited(255));
        return 1;
    };

    if next != cur {
        let next_pt = s.procs[next].page_table.unwrap();
        mmu::switch_user_ttbr0(Some(next_pt.root_paddr()));
        s.current = next;
    }
    *frame = s.procs[next].frame;
    0
}
