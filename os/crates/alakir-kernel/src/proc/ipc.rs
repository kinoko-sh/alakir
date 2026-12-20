//! EL1 capability transfer, shared-memory creation, synchronous IPC, async notifications,
//! and child-exit reaping syscalls.

use alakir_syscall::{
    Badge, CapSlot, MAX_GRANT_BADGE, MAX_IPC_RECV_TIMEOUT_MS, NOTIFY_BADGE, SysError,
};

use crate::cap::{KernelCap, RIGHT_RECV, RIGHT_SEND};
use crate::pmm;
use crate::timer;

use super::{MAX_PROCS, MAX_SHARED_PAGES, ProcSlot, ProcState, Scheduler, encode_result};

pub(super) fn handle_sys_grant(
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
            pci_bdf,
            device_id,
            layout,
        } => {
            move_src = true;
            KernelCap::Mmio {
                paddr,
                pages,
                pci_bdf,
                device_id,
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

pub(super) fn handle_sys_new_endpoint(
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

pub(super) fn handle_sys_new_shared(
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

pub(super) fn handle_sys_ipc_call(s: &mut Scheduler, cur: usize) -> Option<usize> {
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
        ProcState::BlockedRecv { .. } => {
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

pub(super) fn handle_sys_notify(
    s: &mut Scheduler,
    cur: usize,
    cap_slot: CapSlot,
) -> Result<u64, SysError> {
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
    if matches!(s.procs[owner].state, ProcState::BlockedRecv { .. }) {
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

pub(super) fn handle_sys_ipc_recv(
    s: &mut Scheduler,
    cur: usize,
    timeout_ms: Option<u64>,
) -> Option<usize> {
    if s.procs[cur].reply_to.is_some() {
        s.procs[cur].frame.x[0] = encode_result(Err(SysError::InvalidArg));
        return Some(cur);
    }
    if let Some(ms) = timeout_ms
        && (ms == 0 || ms > MAX_IPC_RECV_TIMEOUT_MS)
    {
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

    // Alternate priority between async notifications and queued synchronous callers.
    if s.procs[cur].prefer_sync_ipc && deliver_blocked_call(s, cur) {
        return Some(cur);
    }
    if deliver_pending_notify(s, cur) || deliver_blocked_call(s, cur) {
        return Some(cur);
    }

    let deadline_ticks = match timeout_ms {
        Some(ms) => {
            let delta = timer::ms_to_ticks(ms);
            if delta == 0 {
                s.procs[cur].frame.x[0] = encode_result(Err(SysError::TimedOut));
                return Some(cur);
            }
            Some(timer::ticks().saturating_add(delta))
        }
        None => {
            // Never deadlock the last runnable/running slot or block forever on an unshared self-endpoint.
            if !s.has_other_active(cur) || !s.has_external_sender(cur, owner_gen) {
                s.procs[cur].frame.x[0] = encode_result(Err(SysError::Fault));
                return Some(cur);
            }
            None
        }
    };

    s.procs[cur].state = ProcState::BlockedRecv { deadline_ticks };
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

pub(super) fn handle_sys_ipc_reply(s: &mut Scheduler, cur: usize) -> Result<u64, SysError> {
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

pub(super) fn handle_sys_wait_exit(
    s: &mut Scheduler,
    cur: usize,
    target_pid: u64,
) -> Option<usize> {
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
