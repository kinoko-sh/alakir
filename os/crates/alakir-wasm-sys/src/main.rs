#![no_std]
#![no_main]

extern crate alloc;

use alloc::boxed::Box;
use core::panic::PanicInfo;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

use alakir_heap::El0Heap;
use alakir_os_abi::{
    ActorCmd, BLOCK_SIZE, CmdBatchIter, MAX_ACTOR_IO_LEN, MAX_HTTP_BODY_LEN, MAX_NET_IPC_REQ_LEN,
    TAG_IN_BLK_FLUSH_DONE, TAG_IN_BLK_WRITE_DONE, decode_http_wire, encode_blk_read_done,
    encode_blk_status_done, encode_http_input,
};
use alakir_ring::{
    BLK_OP_FLUSH, BLK_OP_READ, BLK_OP_WRITE, BLK_PAYLOAD_BYTES, BLK_RING_CAP, BlkCqe, BlkSqe,
    Consumer, NET_PAYLOAD_BYTES, NET_RING_CAP, NetCqe, NetSqe, NetWasmChannel, Producer,
    WasmBlkChannel,
};
use alakir_syscall::{
    BLKD_WASM_BADGE, CapSlot, ElfId, MAX_CAPS, NETD_WASM_BADGE, NOTIFY_BADGE, SysError, VirtAddr,
    WASM_CAP_BLK_EP, WASM_CAP_EP, WASM_CAP_SHM_BLK, WASM_CAP_SHM_NET, uprintln, user,
};
use wasmtime::{
    Config, Engine, Instance, Memory, Module, Store, StoreLimits, StoreLimitsBuilder, Trap,
    TypedFunc,
};

const TAG: &str = "EL0[wasm-sys]";

#[global_allocator]
static HEAP: El0Heap<{ 4 * 1024 * 1024 }> = El0Heap::new();

static WASMTIME_TLS: AtomicPtr<u8> = AtomicPtr::new(ptr::null_mut());

// Safety: `alakir-wasm-sys` is strictly single-threaded in EL0 with no signal/upcall re-entrancy.
// If multi-threading is ever added, migrate this slot to AArch64 `TPIDR_EL0`.
#[unsafe(no_mangle)]
pub extern "C" fn wasmtime_tls_get() -> *mut u8 {
    WASMTIME_TLS.load(Ordering::Relaxed)
}

#[unsafe(no_mangle)]
pub extern "C" fn wasmtime_tls_set(p: *mut u8) {
    WASMTIME_TLS.store(p, Ordering::Relaxed);
}

static COUNTER_CWASM: &[u8] = include_bytes!(env!("ALAKIR_COUNTER_CWASM"));

// Spaced 1 MiB apart so multi-page NetWasmChannel (9 pages) and WasmBlkChannel (17 pages)
// never overlap each other, the 4 MiB `.bss` arena (~0x0086_0000), or USER_STACK_BASE (0x0200_0000).
const SHM_NET_VA: VirtAddr = VirtAddr(0x0100_0000);
const SHM_BLK_VA: VirtAddr = VirtAddr(0x0110_0000);

const STEP_FUEL: u64 = 500_000;
const ACTOR_MAX_MEM_BYTES: usize = 256 * 1024; // 4 Wasm pages (counter-actor links with 16 KiB stack)
const MAX_CONSECUTIVE_BLK_STEPS: u32 = 24;

struct ActorInstance {
    store: Store<StoreLimits>,
    memory: Memory,
    alloc_fn: TypedFunc<u32, u32>,
    step_fn: TypedFunc<(u32, u32), u64>,
}

/// Reusable scratch buffers allocated once on the heap (zero per-request allocation churn).
struct Scratch {
    in_buf: [u8; 16 + BLOCK_SIZE],
    out_buf: [u8; MAX_ACTOR_IO_LEN],
}

enum StepError {
    Trap(Option<Trap>),
    Bounds,
    Host,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BlkIoKind {
    Read,
    Write,
    Flush,
}

#[derive(Clone, Copy)]
struct InFlightIo {
    host_io_id: u64,
    actor_io_id: u64,
    kind: BlkIoKind,
}

struct ActorRuntime {
    engine: Engine,
    module: Module,
    inst: Option<ActorInstance>,
    scratch: Box<Scratch>,
}

impl ActorRuntime {
    fn new(cwasm: &[u8]) -> Result<Self, SysError> {
        // Must match `os/tools/wasm-aot/src/main.rs` Config verbatim.
        let mut cfg = Config::new();
        cfg.target("pulley64").map_err(|e| {
            uprintln!("{TAG}: cfg.target err: {e}");
            SysError::Io
        })?;
        cfg.consume_fuel(true);
        cfg.signals_based_traps(false);
        cfg.memory_reservation(0);
        cfg.memory_reservation_for_growth(0);
        cfg.memory_guard_size(0);
        cfg.memory_init_cow(false);
        cfg.memory_may_move(true);
        cfg.wasm_multi_memory(false);
        cfg.max_wasm_stack(64 * 1024);

        let engine = Engine::new(&cfg).map_err(|e| {
            uprintln!("{TAG}: Engine::new err: {e}");
            SysError::Io
        })?;
        // Safety: `Module::deserialize` trusts that `cwasm` is unmodified output of
        // `Engine::precompile_module` from the exact matching `wasmtime` version (`=42.0.2`).
        // `COUNTER_CWASM` is embedded at build time via `wasm-aot` — NEVER deserialize
        // untrusted bytes from disk or network without cryptographic/build verification.
        let module = unsafe { Module::deserialize(&engine, cwasm) }.map_err(|e| {
            uprintln!("{TAG}: Module::deserialize err: {e}");
            SysError::Io
        })?;
        let inst = Self::instantiate(&engine, &module)?;
        let scratch = Box::new(Scratch {
            in_buf: [0; 16 + BLOCK_SIZE],
            out_buf: [0; MAX_ACTOR_IO_LEN],
        });
        Ok(Self {
            engine,
            module,
            inst: Some(inst),
            scratch,
        })
    }

    fn instantiate(engine: &Engine, module: &Module) -> Result<ActorInstance, SysError> {
        let limits = StoreLimitsBuilder::new()
            .memory_size(ACTOR_MAX_MEM_BYTES)
            .memories(1)
            .tables(4)
            .table_elements(1024)
            .instances(1)
            .build();
        let mut store = Store::new(engine, limits);
        store.limiter(|l| l);
        store.set_fuel(STEP_FUEL).map_err(|e| {
            uprintln!("{TAG}: set_fuel err: {e}");
            SysError::Io
        })?;

        // Zero host imports (`&[]`): Wasm actor has zero ambient I/O.
        let instance = Instance::new(&mut store, module, &[]).map_err(|e| {
            uprintln!("{TAG}: Instance::new err: {e}");
            SysError::Io
        })?;
        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or(SysError::InvalidArg)?;
        let alloc_fn = instance
            .get_typed_func::<u32, u32>(&mut store, "alakir_alloc")
            .map_err(|_| SysError::InvalidArg)?;
        let step_fn = instance
            .get_typed_func::<(u32, u32), u64>(&mut store, "alakir_step")
            .map_err(|_| SysError::InvalidArg)?;
        Ok(ActorInstance {
            store,
            memory,
            alloc_fn,
            step_fn,
        })
    }

    fn drop_store(&mut self) {
        self.inst = None;
    }

    fn reinstantiate(&mut self) -> Result<(), SysError> {
        self.inst = None;
        self.inst = Some(Self::instantiate(&self.engine, &self.module)?);
        Ok(())
    }

    /// Execute one fuel-bounded pure Wasm step reading `scratch.in_buf[..in_len]`
    /// and writing output into `scratch.out_buf[..out_len]`.
    fn step(&mut self, in_len: usize) -> Result<usize, StepError> {
        let inst = self.inst.as_mut().ok_or(StepError::Host)?;
        inst.store
            .set_fuel(STEP_FUEL)
            .map_err(|_| StepError::Host)?;
        let len_u32 = u32::try_from(in_len).map_err(|_| StepError::Host)?;
        let in_ptr = inst
            .alloc_fn
            .call(&mut inst.store, len_u32)
            .map_err(|e| StepError::Trap(e.downcast_ref::<Trap>().copied()))?;
        if in_ptr == 0 {
            return Err(StepError::Bounds);
        }
        inst.memory
            .write(&mut inst.store, in_ptr as usize, &self.scratch.in_buf[..in_len])
            .map_err(|_| StepError::Bounds)?;

        let packed = inst
            .step_fn
            .call(&mut inst.store, (in_ptr, len_u32))
            .map_err(|e| StepError::Trap(e.downcast_ref::<Trap>().copied()))?;
        let out_ptr = (packed >> 32) as usize;
        let out_len = (packed & 0xFFFF_FFFF) as usize;
        if out_len > MAX_ACTOR_IO_LEN {
            return Err(StepError::Bounds);
        }

        inst.memory
            .read(&inst.store, out_ptr, &mut self.scratch.out_buf[..out_len])
            .map_err(|_| StepError::Bounds)?;
        Ok(out_len)
    }
}

fn make_cqe(req_id: u64, status: u16, body: &[u8]) -> NetCqe {
    let mut cqe = NetCqe {
        req_id,
        status,
        len: body.len() as u16,
        _pad: 0,
        data: [0; NET_PAYLOAD_BYTES],
    };
    cqe.data[..body.len()].copy_from_slice(body);
    cqe
}

/// Host state coordinating concurrent HTTP requests, in-flight block I/O, and safe reset quiesce.
struct Dispatcher {
    actor: ActorRuntime,
    net_cq: Producer<NetCqe, NET_RING_CAP>,
    blk_sq: Producer<BlkSqe, BLK_RING_CAP>,
    active_reqs: [Option<u64>; NET_RING_CAP],
    inflight_ios: [Option<InFlightIo>; BLK_RING_CAP],
    next_host_io_id: u64,
    orphaned_ios: usize,
    resetting: bool,
    consecutive_blk_steps: u32,
    blk_pushed: bool,
}

impl Dispatcher {
    fn push_net_cqe(&mut self, cqe: NetCqe) {
        if self.net_cq.try_push(cqe).is_err() {
            uprintln!("{TAG}: FAIL netd CQ ring full/corrupt — exiting loudly");
            user::exit(1);
        }
    }

    fn track_req(&mut self, req_id: u64) -> bool {
        if let Some(slot) = self.active_reqs.iter_mut().find(|s| s.is_none()) {
            *slot = Some(req_id);
            true
        } else {
            false
        }
    }

    fn untrack_req(&mut self, req_id: u64) {
        for slot in &mut self.active_reqs {
            if *slot == Some(req_id) {
                *slot = None;
                return;
            }
        }
    }

    fn has_active_req_room(&self) -> bool {
        self.active_reqs.iter().any(Option::is_none)
    }

    /// Abort the Wasm Store, fail every currently tracked HTTP request with 500, and enter
    /// **reset quiesce** so the fresh Store never runs while orphaned VirtIO Writes are in flight.
    fn abort_and_begin_reset(&mut self, reason: &str, body: &[u8]) {
        uprintln!("{TAG}: Wasm actor aborted ({reason}) — resetting Store");
        self.actor.drop_store();

        for i in 0..NET_RING_CAP {
            if let Some(req_id) = self.active_reqs[i].take() {
                self.push_net_cqe(make_cqe(req_id, 500, body));
            }
        }
        for slot in &mut self.inflight_ios {
            if slot.take().is_some() {
                self.orphaned_ios += 1;
            }
        }
        self.consecutive_blk_steps = 0;
        self.resetting = true;
        self.try_finish_reset();
    }

    fn try_finish_reset(&mut self) {
        if self.resetting && self.orphaned_ios == 0 {
            if self.actor.reinstantiate().is_err() {
                uprintln!("{TAG}: FAIL actor reset after abort — exiting loudly");
                user::exit(1);
            }
            self.resetting = false;
        }
    }

    fn submit_blk(&mut self, actor_io_id: u64, kind: BlkIoKind, lba: u64, data: Option<&[u8; BLOCK_SIZE]>) -> bool {
        let Some(slot_idx) = self.inflight_ios.iter().position(Option::is_none) else {
            return false;
        };
        let host_io_id = self.next_host_io_id;
        self.next_host_io_id = self.next_host_io_id.wrapping_add(1).max(1);

        let mut sqe = BlkSqe {
            io_id: host_io_id,
            lba,
            op: match kind {
                BlkIoKind::Read => BLK_OP_READ,
                BlkIoKind::Write => BLK_OP_WRITE,
                BlkIoKind::Flush => BLK_OP_FLUSH,
            },
            _pad: 0,
            data: [0; BLK_PAYLOAD_BYTES],
        };
        if let Some(bytes) = data {
            sqe.data.copy_from_slice(bytes);
        }
        if self.blk_sq.try_push(sqe).is_err() {
            return false;
        }
        self.inflight_ios[slot_idx] = Some(InFlightIo {
            host_io_id,
            actor_io_id,
            kind,
        });
        self.blk_pushed = true;
        true
    }

    /// Step the actor with `self.actor.scratch.in_buf[..in_len]` and execute every emitted command.
    fn step_and_dispatch(&mut self, in_len: usize) {
        let out_len = match self.actor.step(in_len) {
            Ok(n) => n,
            Err(StepError::Trap(trap)) => {
                let name = match trap {
                    Some(Trap::OutOfFuel) => "OutOfFuel",
                    Some(Trap::UnreachableCodeReached) => "UnreachableCodeReached",
                    _ => "Trap",
                };
                self.abort_and_begin_reset(name, b"wasm trap\n");
                return;
            }
            Err(StepError::Bounds) => {
                self.abort_and_begin_reset("Bounds", b"wasm bounds\n");
                return;
            }
            Err(StepError::Host) => {
                self.abort_and_begin_reset("HostErr", b"wasm host err\n");
                return;
            }
        };

        // Validate entire command batch before executing any side-effecting command.
        if CmdBatchIter::new(&self.actor.scratch.out_buf[..out_len]).is_none() {
            self.abort_and_begin_reset("BadCmd", b"bad actor cmd\n");
            return;
        }

        // Copy validated out_buf slice into a temporary fixed buffer? No — iterate by offset
        // without borrowing `&self.actor` across `self.submit_blk` / `self.push_net_cqe`!
        let count = u16::from_le_bytes([
            self.actor.scratch.out_buf[0],
            self.actor.scratch.out_buf[1],
        ]);
        let mut pos = 2usize;
        for _ in 0..count {
            let clen = u16::from_le_bytes([
                self.actor.scratch.out_buf[pos],
                self.actor.scratch.out_buf[pos + 1],
            ]) as usize;
            let start = pos + 2;
            let end = start + clen;
            pos = end;

            let cmd = match alakir_os_abi::decode_cmd(&self.actor.scratch.out_buf[start..end]) {
                Some(c) => c,
                None => {
                    self.abort_and_begin_reset("BadCmd", b"bad actor cmd\n");
                    return;
                }
            };

            match cmd {
                ActorCmd::BlockRead { io_id, lba } => {
                    if !self.submit_blk(io_id, BlkIoKind::Read, lba, None) {
                        self.abort_and_begin_reset("BlkQueueFull", b"blk queue full\n");
                        return;
                    }
                }
                ActorCmd::BlockWrite { io_id, lba, data } => {
                    // Copy out of `out_buf` before mutably borrowing `self`.
                    let mut tmp = [0u8; BLOCK_SIZE];
                    tmp.copy_from_slice(data);
                    if !self.submit_blk(io_id, BlkIoKind::Write, lba, Some(&tmp)) {
                        self.abort_and_begin_reset("BlkQueueFull", b"blk queue full\n");
                        return;
                    }
                }
                ActorCmd::BlockFlush { io_id } => {
                    if !self.submit_blk(io_id, BlkIoKind::Flush, 0, None) {
                        self.abort_and_begin_reset("BlkQueueFull", b"blk queue full\n");
                        return;
                    }
                }
                ActorCmd::ReplyHttp {
                    req_id,
                    status,
                    body,
                } => {
                    if !(200..=599).contains(&status)
                        || ((status == 204 || status == 304) && !body.is_empty())
                    {
                        self.abort_and_begin_reset("BadStatus", b"bad status\n");
                        return;
                    }
                    if body.len() > MAX_HTTP_BODY_LEN {
                        self.abort_and_begin_reset("BodyTooLarge", b"body too large\n");
                        return;
                    }
                    let cqe = make_cqe(req_id, status, body);
                    self.untrack_req(req_id);
                    self.consecutive_blk_steps = 0;
                    self.push_net_cqe(cqe);
                }
            }
        }
    }

    fn on_blk_cqe(&mut self, cqe: &BlkCqe) {
        if self.resetting {
            self.orphaned_ios = self.orphaned_ios.saturating_sub(1);
            self.try_finish_reset();
            return;
        }
        let Some(idx) = self
            .inflight_ios
            .iter()
            .position(|s| s.is_some_and(|io| io.host_io_id == cqe.io_id))
        else {
            return;
        };
        let io = self.inflight_ios[idx].take().unwrap();
        let ok = cqe.status == 0;

        self.consecutive_blk_steps = self.consecutive_blk_steps.saturating_add(1);
        if self.consecutive_blk_steps > MAX_CONSECUTIVE_BLK_STEPS {
            self.abort_and_begin_reset("TooManyTurns", b"too many turns\n");
            return;
        }

        let encoded = match io.kind {
            BlkIoKind::Read => {
                encode_blk_read_done(&mut self.actor.scratch.in_buf, io.actor_io_id, ok, &cqe.data)
            }
            BlkIoKind::Write => encode_blk_status_done(
                &mut self.actor.scratch.in_buf,
                TAG_IN_BLK_WRITE_DONE,
                io.actor_io_id,
                ok,
            ),
            BlkIoKind::Flush => encode_blk_status_done(
                &mut self.actor.scratch.in_buf,
                TAG_IN_BLK_FLUSH_DONE,
                io.actor_io_id,
                ok,
            ),
        };
        let Some(in_len) = encoded else {
            self.abort_and_begin_reset("EncodeErr", b"encode err\n");
            return;
        };
        self.step_and_dispatch(in_len);
    }

    fn on_net_sqe(&mut self, sqe: &NetSqe) {
        let req_len = sqe.len as usize;
        if !(5..=MAX_NET_IPC_REQ_LEN).contains(&req_len) || req_len > NET_PAYLOAD_BYTES {
            self.push_net_cqe(make_cqe(sqe.req_id, 400, b"bad ipc\n"));
            return;
        }
        let Some((method, path)) = decode_http_wire(&sqe.data[..req_len]) else {
            self.push_net_cqe(make_cqe(sqe.req_id, 400, b"bad ipc\n"));
            return;
        };
        if !self.track_req(sqe.req_id) {
            self.push_net_cqe(make_cqe(sqe.req_id, 503, b"busy\n"));
            return;
        }
        let Some(in_len) = encode_http_input(&mut self.actor.scratch.in_buf, sqe.req_id, method, path)
        else {
            self.untrack_req(sqe.req_id);
            self.push_net_cqe(make_cqe(sqe.req_id, 400, b"bad ipc\n"));
            return;
        };
        self.step_and_dispatch(in_len);
    }
}

/// Startup negative self-check: verify `blkd` rejects out-of-bounds Read & Write (LBA 4) over
/// the async `WasmBlkChannel` ring before opening the event loop.
fn verify_blk_bounds(
    blk_sq: &mut Producer<BlkSqe, BLK_RING_CAP>,
    blk_cq: &mut Consumer<BlkCqe, BLK_RING_CAP>,
) -> Result<(), SysError> {
    for (id, op) in [(1u64, BLK_OP_READ), (2u64, BLK_OP_WRITE)] {
        let sqe = BlkSqe {
            io_id: id,
            lba: 4,
            op,
            _pad: 0,
            data: [0; BLK_PAYLOAD_BYTES],
        };
        blk_sq.try_push(sqe).map_err(|_| SysError::Fault)?;
    }
    user::notify(WASM_CAP_BLK_EP)?;

    let mut checked = 0usize;
    while checked < 2 {
        while let Some(cqe) = blk_cq.try_pop().map_err(|_| SysError::Fault)? {
            if SysError::from_raw(cqe.status) != Err(SysError::OutOfBounds) {
                uprintln!("{TAG}: FAIL out-of-bounds async blk op not rejected");
                return Err(SysError::Fault);
            }
            checked += 1;
        }
        if checked < 2 {
            let (badge, words) = user::ipc_recv(WASM_CAP_EP)?;
            if badge != NOTIFY_BADGE {
                let _ = user::ipc_reply([SysError::Perm.to_raw() as u64, 0, 0, 0]);
            } else if words[0] & BLKD_WASM_BADGE.0 == 0 {
                // Keep waiting until blkd signals completions.
                user::yield_now();
            }
        }
    }
    Ok(())
}

fn run() -> Result<(), SysError> {
    // Full 32-slot zero-MMIO self-check, empty slots 4..32 check, + DMA/Root denial checks.
    for slot in 0..(MAX_CAPS as u64) {
        user::expect_err(
            user::map_mmio(CapSlot(slot), VirtAddr(0x0050_0000)),
            SysError::Perm,
            TAG,
            "map_mmio",
        )?;
        if slot >= 4 {
            user::expect_err(
                user::map_shared(CapSlot(slot), VirtAddr(0x0120_0000)),
                SysError::Perm,
                TAG,
                "empty slot map_shared",
            )?;
            user::expect_err(
                user::ipc_call(CapSlot(slot), [0; 4]),
                SysError::Perm,
                TAG,
                "empty slot ipc_call",
            )?;
        }
    }
    user::expect_err(
        user::alloc_dma(1, VirtAddr(0x0070_0000)),
        SysError::Perm,
        TAG,
        "alloc_dma",
    )?;
    user::expect_err(user::spawn(ElfId::Init, 0), SysError::Perm, TAG, "spawn")?;
    user::expect_err(
        user::new_shared(1, CapSlot(5)),
        SysError::Perm,
        TAG,
        "new_shared",
    )?;

    let shm_net = user::map_shared(WASM_CAP_SHM_NET, SHM_NET_VA)?;
    if shm_net.len() < core::mem::size_of::<NetWasmChannel>() {
        return Err(SysError::InvalidArg);
    }
    let net_chan = shm_net.as_ptr().cast::<NetWasmChannel>();
    let mut net_sq = unsafe { Consumer::new(&raw const (*net_chan).sq) };
    let net_cq = unsafe { Producer::new(&raw const (*net_chan).cq) };

    let shm_blk = user::map_shared(WASM_CAP_SHM_BLK, SHM_BLK_VA)?;
    if shm_blk.len() < core::mem::size_of::<WasmBlkChannel>() {
        return Err(SysError::InvalidArg);
    }
    let blk_chan = shm_blk.as_ptr().cast::<WasmBlkChannel>();
    let mut blk_sq = unsafe { Producer::new(&raw const (*blk_chan).sq) };
    let mut blk_cq = unsafe { Consumer::new(&raw const (*blk_chan).cq) };

    verify_blk_bounds(&mut blk_sq, &mut blk_cq)?;

    let actor = ActorRuntime::new(COUNTER_CWASM)?;
    let mut disp = Dispatcher {
        actor,
        net_cq,
        blk_sq,
        active_reqs: [None; NET_RING_CAP],
        inflight_ios: [None; BLK_RING_CAP],
        next_host_io_id: 100,
        orphaned_ios: 0,
        resetting: false,
        consecutive_blk_steps: 0,
        blk_pushed: false,
    };

    uprintln!("{TAG}: wasmtime pulley64 ready in ring 3 (zero MMIO, cap_checks=ok, async-rings)");

    loop {
        let mut did_work = false;

        // 1. Drain completed async block I/Os from `blkd` CQ ring.
        for _ in 0..BLK_RING_CAP {
            let cqe = match blk_cq.try_pop() {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(_) => {
                    uprintln!("{TAG}: FAIL blkd CQ ring corrupt — exiting loudly");
                    return Err(SysError::Fault);
                }
            };
            did_work = true;
            disp.on_blk_cqe(&cqe);
        }

        // 2. If not quiescing after a reset, drain incoming HTTP requests from `netd` SQ ring.
        if !disp.resetting {
            for _ in 0..NET_RING_CAP {
                if disp.resetting || !disp.has_active_req_room() {
                    break;
                }
                let sqe = match net_sq.try_pop() {
                    Ok(Some(s)) => s,
                    Ok(None) => break,
                    Err(_) => {
                        uprintln!("{TAG}: FAIL netd SQ ring corrupt — exiting loudly");
                        return Err(SysError::Fault);
                    }
                };
                did_work = true;
                disp.on_net_sqe(&sqe);
            }
        }

        // 3. Batch-notify `blkd` once if any block SQEs were enqueued this tick.
        if disp.blk_pushed {
            disp.blk_pushed = false;
            if let Err(e) = user::notify(WASM_CAP_BLK_EP) {
                uprintln!("{TAG}: FAIL blkd notify error {e} — exiting loudly");
                return Err(e);
            }
        }

        // 4. Sleep in `ipc_recv` when both rings are idle (wakes on netd OR blkd notify).
        if !did_work {
            let (badge, words) = user::ipc_recv(WASM_CAP_EP)?;
            if badge == NOTIFY_BADGE {
                let _mask = words[0] & (NETD_WASM_BADGE.0 | BLKD_WASM_BADGE.0);
            } else {
                // Sync IPC on #wasm is disabled (only supervisor's negative Badge(0) probe reaches here).
                let _ = user::ipc_reply([SysError::Perm.to_raw() as u64, 0, 0, 0]);
            }
        }
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(_arg0: u64) -> ! {
    match run() {
        Ok(()) => user::exit(0),
        Err(e) => {
            uprintln!("{TAG}: FAIL {e}");
            user::exit(1);
        }
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    uprintln!("{TAG}: panic: {info}");
    user::exit(101);
}
