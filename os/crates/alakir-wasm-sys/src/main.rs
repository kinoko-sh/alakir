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
    ReleaseSuperblock, SUPERBLOCK_LBA_A, SUPERBLOCK_LBA_B, TAG_IN_BLK_FLUSH_DONE,
    TAG_IN_BLK_WRITE_DONE, decode_http_wire, encode_blk_read_done, encode_blk_status_done,
    encode_http_input,
};
use alakir_ring::{
    BLK_OP_FLUSH, BLK_OP_READ, BLK_OP_WRITE, BLK_PAYLOAD_BYTES, BLK_RING_CAP, BlkCqe, BlkSqe,
    Consumer, NET_PAYLOAD_BYTES, NET_RING_CAP, NetCqe, NetSqe, NetWasmChannel, Producer, RingErr,
    WasmBlkChannel,
};
use alakir_syscall::{
    BLKD_WASM_BADGE, CapSlot, ElfId, MAX_CAPS, NETD_WASM_BADGE, NOTIFY_BADGE, SysError, VirtAddr,
    WASM_CAP_BLK_EP, WASM_CAP_EP, WASM_CAP_SHM_BLK, WASM_CAP_SHM_NET, WASM_TOTAL_BLOCKS, uprintln,
    user,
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

static COUNTER_V1_CWASM: &[u8] = include_bytes!(env!("ALAKIR_COUNTER_CWASM"));
static COUNTER_V2_CWASM: &[u8] = include_bytes!(env!("ALAKIR_COUNTER_V2_CWASM"));
static COUNTER_V3_CWASM: &[u8] = include_bytes!(env!("ALAKIR_COUNTER_V3_CWASM"));

// Spaced 1 MiB apart so multi-page NetWasmChannel (9 pages) and WasmBlkChannel (17 pages)
// never overlap each other, the 4 MiB `.bss` arena (~0x0086_0000), or USER_STACK_BASE (0x0200_0000).
const SHM_NET_VA: VirtAddr = VirtAddr(0x0100_0000);
const SHM_BLK_VA: VirtAddr = VirtAddr(0x0110_0000);

const STEP_FUEL: u64 = 500_000;
const ACTOR_MAX_MEM_BYTES: usize = 256 * 1024; // 4 Wasm pages (counter-actor links with 16 KiB stack)
const MAX_CONSECUTIVE_BLK_STEPS: u32 = 24;
const REQ_TIMEOUT_MS: u64 = 3_000;
const STATE_SNAPSHOT_LEN: usize = 48;

#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum Release {
    V1,
    V2,
    V3Broken,
}

impl Release {
    #[allow(dead_code)]
    const fn id(self) -> u32 {
        match self {
            Self::V1 => 1,
            Self::V2 => 2,
            Self::V3Broken => 3,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
            Self::V2 => "v2",
            Self::V3Broken => "v3",
        }
    }

    const fn cwasm(self) -> &'static [u8] {
        match self {
            Self::V1 => COUNTER_V1_CWASM,
            Self::V2 => COUNTER_V2_CWASM,
            Self::V3Broken => COUNTER_V3_CWASM,
        }
    }

    const fn from_id(id: u32) -> Option<Self> {
        match id {
            1 => Some(Self::V1),
            2 => Some(Self::V2),
            _ => None,
        }
    }
}

struct ActorInstance {
    store: Store<StoreLimits>,
    memory: Memory,
    alloc_fn: TypedFunc<u32, u32>,
    step_fn: TypedFunc<(u32, u32), u64>,
    export_fn: TypedFunc<(), u64>,
    import_fn: TypedFunc<(u32, u32), u32>,
    health_fn: TypedFunc<(), u32>,
}

impl ActorInstance {
    fn instantiate(engine: &Engine, module: &Module) -> Result<Self, SysError> {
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
        let export_fn = instance
            .get_typed_func::<(), u64>(&mut store, "alakir_export_state")
            .map_err(|_| SysError::InvalidArg)?;
        let import_fn = instance
            .get_typed_func::<(u32, u32), u32>(&mut store, "alakir_import_state")
            .map_err(|_| SysError::InvalidArg)?;
        let health_fn = instance
            .get_typed_func::<(), u32>(&mut store, "alakir_healthcheck")
            .map_err(|_| SysError::InvalidArg)?;
        Ok(Self {
            store,
            memory,
            alloc_fn,
            step_fn,
            export_fn,
            import_fn,
            health_fn,
        })
    }

    #[allow(dead_code)]
    fn export_state(&mut self) -> Result<[u8; STATE_SNAPSHOT_LEN], SysError> {
        self.store.set_fuel(STEP_FUEL).map_err(|_| SysError::Io)?;
        let packed = self
            .export_fn
            .call(&mut self.store, ())
            .map_err(|_| SysError::Fault)?;
        let ptr = (packed >> 32) as usize;
        let len = (packed & 0xFFFF_FFFF) as usize;
        if len != STATE_SNAPSHOT_LEN {
            return Err(SysError::Fault);
        }
        let mut snap = [0u8; STATE_SNAPSHOT_LEN];
        self.memory
            .read(&self.store, ptr, &mut snap)
            .map_err(|_| SysError::Fault)?;
        Ok(snap)
    }

    fn import_state(&mut self, snap: &[u8; STATE_SNAPSHOT_LEN]) -> Result<(), SysError> {
        self.store.set_fuel(STEP_FUEL).map_err(|_| SysError::Io)?;
        let ptr = self
            .alloc_fn
            .call(&mut self.store, STATE_SNAPSHOT_LEN as u32)
            .map_err(|_| SysError::Fault)?;
        if ptr == 0 {
            return Err(SysError::NoMem);
        }
        self.memory
            .write(&mut self.store, ptr as usize, snap)
            .map_err(|_| SysError::Fault)?;
        let ok = self
            .import_fn
            .call(&mut self.store, (ptr, STATE_SNAPSHOT_LEN as u32))
            .map_err(|_| SysError::Fault)?;
        if ok == 1 { Ok(()) } else { Err(SysError::Fault) }
    }

    #[allow(dead_code)]
    fn healthcheck(&mut self) -> Result<(), SysError> {
        self.store.set_fuel(STEP_FUEL).map_err(|_| SysError::Io)?;
        let ok = self
            .health_fn
            .call(&mut self.store, ())
            .map_err(|_| SysError::Fault)?;
        if ok == 1 { Ok(()) } else { Err(SysError::Fault) }
    }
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
struct TrackedReq {
    req_id: u64,
    deadline_ms: u64,
}

#[derive(Clone, Copy)]
struct InFlightIo {
    host_io_id: u64,
    actor_io_id: u64,
    kind: BlkIoKind,
}

struct ActorRuntime {
    engine: Engine,
    #[allow(dead_code)]
    release: Release,
    module: Module,
    inst: Option<ActorInstance>,
    hot_swaps: u32,
    scratch: Box<Scratch>,
}

impl ActorRuntime {
    fn new(release: Release, hot_swaps: u32) -> Result<Self, SysError> {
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
        let module = Self::deserialize_release(&engine, release)?;
        let mut inst = ActorInstance::instantiate(&engine, &module)?;
        if hot_swaps > 0 {
            let mut snap = [0u8; STATE_SNAPSHOT_LEN];
            snap[0..4].copy_from_slice(&2u32.to_le_bytes()); // version=2: boot restore
            snap[4..8].copy_from_slice(&hot_swaps.to_le_bytes());
            inst.import_state(&snap)?;
        }
        let scratch = Box::new(Scratch {
            in_buf: [0; 16 + BLOCK_SIZE],
            out_buf: [0; MAX_ACTOR_IO_LEN],
        });
        Ok(Self {
            engine,
            release,
            module,
            inst: Some(inst),
            hot_swaps,
            scratch,
        })
    }

    fn deserialize_release(engine: &Engine, release: Release) -> Result<Module, SysError> {
        // Safety: `Module::deserialize` trusts unmodified `wasm-aot` output from matching
        // `wasmtime =42.0.2`. Only build-time embedded verified `.cwasm` slices are passed here.
        unsafe { Module::deserialize(engine, release.cwasm()) }.map_err(|e| {
            uprintln!("{TAG}: Module::deserialize({}) err: {e}", release.name());
            SysError::Io
        })
    }

    fn drop_store(&mut self) {
        self.inst = None;
    }

    fn reinstantiate(&mut self) -> Result<(), SysError> {
        self.inst = None;
        let mut inst = ActorInstance::instantiate(&self.engine, &self.module)?;
        if self.hot_swaps > 0 {
            let mut snap = [0u8; STATE_SNAPSHOT_LEN];
            snap[0..4].copy_from_slice(&2u32.to_le_bytes());
            snap[4..8].copy_from_slice(&self.hot_swaps.to_le_bytes());
            inst.import_state(&snap)?;
        }
        self.inst = Some(inst);
        Ok(())
    }

    /// Erlang live upgrade preparation: export state from live Store, instantiate candidate in
    /// parallel, migrate state, and run watchdog healthcheck. Leaves live Store 100% untouched on error!
    #[allow(dead_code)]
    fn prepare_upgrade(&mut self, target: Release) -> Result<(Module, ActorInstance, u32), SysError> {
        let live = self.inst.as_mut().ok_or(SysError::Fault)?;
        let snapshot = live.export_state()?;

        let cand_mod = Self::deserialize_release(&self.engine, target)?;
        let mut cand_inst = ActorInstance::instantiate(&self.engine, &cand_mod)?;
        cand_inst.import_state(&snapshot)?;
        cand_inst.healthcheck()?;

        Ok((cand_mod, cand_inst, self.hot_swaps.saturating_add(1)))
    }

    #[allow(dead_code)]
    fn commit_upgrade(&mut self, target: Release, module: Module, inst: ActorInstance, swaps: u32) {
        self.inst = Some(inst);
        self.module = module;
        self.release = target;
        self.hot_swaps = swaps;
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

/// Blocking single-op helper used ONLY during startup A/B superblock recovery and quiesced
/// admin upgrade commits (when `inflight_ios` is strictly empty).
fn sync_blk_op(
    blk_sq: &mut Producer<BlkSqe, BLK_RING_CAP>,
    blk_cq: &mut Consumer<BlkCqe, BLK_RING_CAP>,
    io_id: u64,
    op: u32,
    lba: u64,
    write_data: Option<&[u8; BLOCK_SIZE]>,
) -> Result<BlkCqe, SysError> {
    let mut sqe = BlkSqe {
        io_id,
        lba,
        op,
        _pad: 0,
        data: [0; BLK_PAYLOAD_BYTES],
    };
    if let Some(d) = write_data {
        sqe.data.copy_from_slice(d);
    }
    blk_sq.try_push(sqe).map_err(|_| SysError::Fault)?;
    user::notify(WASM_CAP_BLK_EP)?;

    loop {
        while let Some(cqe) = blk_cq.try_pop().map_err(|_| SysError::Fault)? {
            if cqe.io_id == io_id {
                return Ok(cqe);
            }
        }
        let (badge, words) = user::ipc_recv(WASM_CAP_EP)?;
        if badge != NOTIFY_BADGE {
            let _ = user::ipc_reply([SysError::Perm.to_raw() as u64, 0, 0, 0]);
        } else if words[0] & BLKD_WASM_BADGE.0 == 0 {
            user::yield_now();
        }
    }
}

/// Host state coordinating concurrent HTTP requests, in-flight block I/O, reset quiesce, and live upgrades.
struct Dispatcher {
    actor: ActorRuntime,
    net_cq: Producer<NetCqe, NET_RING_CAP>,
    blk_sq: Producer<BlkSqe, BLK_RING_CAP>,
    active_reqs: [Option<TrackedReq>; NET_RING_CAP],
    inflight_ios: [Option<InFlightIo>; BLK_RING_CAP],
    orphaned_io_ids: [Option<u64>; BLK_RING_CAP],
    next_host_io_id: u64,
    resetting: bool,
    reset_deadline_ms: u64,
    consecutive_blk_steps: u32,
    blk_pushed: bool,
    #[allow(dead_code)]
    superblock_seq: u64,
}

impl Dispatcher {
    fn push_net_cqe(&mut self, cqe: NetCqe) {
        if self.net_cq.try_push(cqe).is_err() {
            uprintln!("{TAG}: FAIL netd CQ ring full/corrupt — exiting loudly");
            user::exit(1);
        }
    }

    fn track_req(&mut self, req_id: u64, now_ms: u64) -> bool {
        if let Some(slot) = self.active_reqs.iter_mut().find(|s| s.is_none()) {
            *slot = Some(TrackedReq {
                req_id,
                deadline_ms: now_ms.saturating_add(REQ_TIMEOUT_MS),
            });
            true
        } else {
            false
        }
    }

    fn untrack_req(&mut self, req_id: u64) -> bool {
        for slot in &mut self.active_reqs {
            if slot.is_some_and(|r| r.req_id == req_id) {
                *slot = None;
                return true;
            }
        }
        false
    }

    fn active_req_count(&self) -> usize {
        self.active_reqs.iter().filter(|s| s.is_some()).count()
    }

    fn has_active_reqs(&self) -> bool {
        self.active_reqs.iter().any(Option::is_some)
    }

    fn inflight_ios_empty(&self) -> bool {
        self.inflight_ios.iter().all(Option::is_none)
    }

    /// Backpressure gate: reserve 1 `net_cq` slot for every tracked active request PLUS 1 for
    /// the next SQE so `push_net_cqe` can never overflow `net_cq`, even on mass abort/reset.
    fn can_accept_net_req(&self) -> Result<bool, RingErr> {
        let used_cq = self.net_cq.used_slots()?;
        let active = self.active_req_count();
        Ok(active < NET_RING_CAP && active + used_cq < NET_RING_CAP)
    }

    fn reap_expired_reqs(&mut self, now_ms: u64) {
        if self.resetting {
            if now_ms >= self.reset_deadline_ms {
                uprintln!("{TAG}: FAIL reset quiesce timed out (blkd unresponsive) — exiting loudly");
                user::exit(1);
            }
            return;
        }
        if self
            .active_reqs
            .iter()
            .any(|s| s.is_some_and(|r| now_ms >= r.deadline_ms))
        {
            self.abort_and_begin_reset("ReqTimeout", b"actor timeout\n");
        }
    }

    #[allow(dead_code)]
    fn is_quiesced(&self) -> bool {
        self.active_reqs.iter().all(Option::is_none)
            && self.inflight_ios.iter().all(Option::is_none)
            && self.orphaned_io_ids.iter().all(Option::is_none)
            && !self.resetting
    }

    fn next_io_id(&mut self) -> u64 {
        let id = self.next_host_io_id;
        self.next_host_io_id = self.next_host_io_id.wrapping_add(1).max(1);
        id
    }

    /// Abort the Wasm Store, fail every currently tracked HTTP request with 500, and enter
    /// **reset quiesce** so the fresh Store never runs while orphaned VirtIO Writes are in flight.
    fn abort_and_begin_reset(&mut self, reason: &str, body: &[u8]) {
        uprintln!("{TAG}: Wasm actor aborted ({reason}) — resetting Store");
        self.actor.drop_store();

        for i in 0..NET_RING_CAP {
            if let Some(req) = self.active_reqs[i].take() {
                self.push_net_cqe(make_cqe(req.req_id, 500, body));
            }
        }
        for slot in &mut self.inflight_ios {
            if let Some(io) = slot.take()
                && let Some(dst) = self.orphaned_io_ids.iter_mut().find(|o| o.is_none())
            {
                *dst = Some(io.host_io_id);
            }
        }
        self.consecutive_blk_steps = 0;
        self.resetting = true;
        self.reset_deadline_ms = user::clock_ms().saturating_add(REQ_TIMEOUT_MS);
        self.try_finish_reset();
    }

    fn try_finish_reset(&mut self) {
        if self.resetting && self.orphaned_io_ids.iter().all(Option::is_none) {
            if self.actor.reinstantiate().is_err() {
                uprintln!("{TAG}: FAIL actor reset after abort — exiting loudly");
                user::exit(1);
            }
            self.resetting = false;
        }
    }

    fn submit_blk(
        &mut self,
        actor_io_id: u64,
        kind: BlkIoKind,
        lba: u64,
        data: Option<&[u8; BLOCK_SIZE]>,
    ) -> bool {
        // Restrict guest actors strictly to app data region (relative LBAs 0..4);
        // LBAs 4..6 are reserved exclusively for host A/B release superblocks!
        if kind != BlkIoKind::Flush && lba >= 4 {
            return false;
        }
        let Some(slot_idx) = self.inflight_ios.iter().position(Option::is_none) else {
            return false;
        };
        let host_io_id = self.next_io_id();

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
        match self.blk_sq.try_push(sqe) {
            Ok(()) => {}
            Err(RingErr::Full) => return false,
            Err(RingErr::CorruptPeer) => {
                uprintln!("{TAG}: FAIL blkd SQ ring corrupt — exiting loudly");
                user::exit(1);
            }
        }
        self.inflight_ios[slot_idx] = Some(InFlightIo {
            host_io_id,
            actor_io_id,
            kind,
        });
        self.blk_pushed = true;
        true
    }

    #[allow(dead_code)]
    fn handle_admin_upgrade(
        &mut self,
        req_id: u64,
        target: Release,
        blk_cq: &mut Consumer<BlkCqe, BLK_RING_CAP>,
    ) {
        if !self.is_quiesced() {
            self.push_net_cqe(make_cqe(req_id, 409, b"upgrade busy\n"));
            return;
        }
        let prev = self.actor.release;
        match self.actor.prepare_upgrade(target) {
            Ok((cand_mod, cand_inst, new_swaps)) => {
                // Commit A/B ping-pong superblock + Flush before swapping live actor.
                let next_seq = self.superblock_seq.saturating_add(1);
                let sb = ReleaseSuperblock {
                    seq: next_seq,
                    release_id: target.id(),
                    hot_swaps: new_swaps,
                };
                let mut block = [0u8; BLOCK_SIZE];
                sb.encode(&mut block);
                let target_lba = ReleaseSuperblock::target_lba_for_seq(next_seq);

                let w_id = self.next_io_id();
                let f_id = self.next_io_id();
                let persisted = sync_blk_op(
                    &mut self.blk_sq,
                    blk_cq,
                    w_id,
                    BLK_OP_WRITE,
                    target_lba,
                    Some(&block),
                )
                .is_ok_and(|c| c.status == 0)
                    && sync_blk_op(&mut self.blk_sq, blk_cq, f_id, BLK_OP_FLUSH, 0, None)
                        .is_ok_and(|c| c.status == 0);

                if !persisted {
                    uprintln!(
                        "{TAG}: hot-upgrade to {} rejected (superblock write/flush error) — rolled back to {}",
                        target.name(),
                        prev.name()
                    );
                    self.push_net_cqe(make_cqe(req_id, 500, b"superblock error\n"));
                    return;
                }

                self.superblock_seq = next_seq;
                self.actor
                    .commit_upgrade(target, cand_mod, cand_inst, new_swaps);
                uprintln!(
                    "{TAG}: hot-upgrade committed ({} -> {}, seq={}, swaps={})",
                    prev.name(),
                    target.name(),
                    next_seq,
                    new_swaps
                );
                let body: &[u8] = match target {
                    Release::V1 => b"upgraded to v1\n",
                    Release::V2 => b"upgraded to v2\n",
                    Release::V3Broken => b"upgraded to v3\n",
                };
                self.push_net_cqe(make_cqe(req_id, 200, body));
            }
            Err(_) => {
                uprintln!(
                    "{TAG}: hot-upgrade to {} rejected — rolled back to {} (state preserved)",
                    target.name(),
                    prev.name()
                );
                let body: &[u8] = match prev {
                    Release::V1 => b"upgrade rolled back to v1\n",
                    Release::V2 => b"upgrade rolled back to v2\n",
                    Release::V3Broken => b"upgrade rolled back to v3\n",
                };
                self.push_net_cqe(make_cqe(req_id, 500, body));
            }
        }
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

        // Pass 1: Read-only semantic validation over the entire batch before executing ANY
        // side effect (zero partial block writes or forged/duplicate HTTP replies on error).
        let Some(iter) = CmdBatchIter::new(&self.actor.scratch.out_buf[..out_len]) else {
            self.abort_and_begin_reset("BadCmd", b"bad actor cmd\n");
            return;
        };
        let free_blk_slots = self.inflight_ios.iter().filter(|s| s.is_none()).count();
        let used_blk_sq = match self.blk_sq.used_slots() {
            Ok(u) => u,
            Err(_) => {
                uprintln!("{TAG}: FAIL blkd SQ ring corrupt — exiting loudly");
                user::exit(1);
            }
        };
        let free_blk_sq = BLK_RING_CAP.saturating_sub(used_blk_sq);
        let max_blk_cmds = free_blk_slots.min(free_blk_sq);
        let mut blk_cmds = 0usize;
        let mut seen_replies = [0u64; NET_RING_CAP];
        let mut seen_reply_len = 0usize;

        for cmd in iter {
            match cmd {
                ActorCmd::BlockRead { lba, .. } | ActorCmd::BlockWrite { lba, .. } => {
                    if lba >= 4 {
                        self.abort_and_begin_reset("BadLba", b"bad lba\n");
                        return;
                    }
                    blk_cmds += 1;
                    if blk_cmds > max_blk_cmds {
                        self.abort_and_begin_reset("BlkQueueFull", b"blk queue full\n");
                        return;
                    }
                }
                ActorCmd::BlockFlush { .. } => {
                    blk_cmds += 1;
                    if blk_cmds > max_blk_cmds {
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
                    let is_tracked = self
                        .active_reqs
                        .iter()
                        .any(|s| s.is_some_and(|r| r.req_id == req_id));
                    let is_dup = seen_replies[..seen_reply_len].contains(&req_id);
                    if !is_tracked || is_dup || seen_reply_len >= NET_RING_CAP {
                        self.abort_and_begin_reset("BadReqId", b"bad req id\n");
                        return;
                    }
                    seen_replies[seen_reply_len] = req_id;
                    seen_reply_len += 1;
                }
            }
        }

        // Pass 2: Execute validated commands atomically.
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
                    let cqe = make_cqe(req_id, status, body);
                    let _ = self.untrack_req(req_id);
                    self.consecutive_blk_steps = 0;
                    self.push_net_cqe(cqe);
                }
            }
        }
    }

    fn on_blk_cqe(&mut self, cqe: &BlkCqe) {
        if self.resetting {
            if let Some(slot) = self
                .orphaned_io_ids
                .iter_mut()
                .find(|o| **o == Some(cqe.io_id))
            {
                *slot = None;
                self.try_finish_reset();
            }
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

    fn on_net_sqe(
        &mut self,
        sqe: &NetSqe,
        now_ms: u64,
        _blk_cq: &mut Consumer<BlkCqe, BLK_RING_CAP>,
    ) {
        let req_len = sqe.len as usize;
        if !(5..=MAX_NET_IPC_REQ_LEN).contains(&req_len) || req_len > NET_PAYLOAD_BYTES {
            self.push_net_cqe(make_cqe(sqe.req_id, 400, b"bad ipc\n"));
            return;
        }
        let Some((method, path)) = decode_http_wire(&sqe.data[..req_len]) else {
            self.push_net_cqe(make_cqe(sqe.req_id, 400, b"bad ipc\n"));
            return;
        };

        // Control-plane hot-upgrade HTTP triggers gated behind `test-hooks` until Slice 09
        // (`tlsd` mTLS / signed control-plane authentication) replaces unauthenticated HTTP.
        #[cfg(feature = "test-hooks")]
        if method == b"POST" && path == b"/admin/upgrade/v2" {
            self.handle_admin_upgrade(sqe.req_id, Release::V2, _blk_cq);
            return;
        }
        #[cfg(feature = "test-hooks")]
        if method == b"POST" && path == b"/admin/upgrade/v3" {
            self.handle_admin_upgrade(sqe.req_id, Release::V3Broken, _blk_cq);
            return;
        }

        if !self.track_req(sqe.req_id, now_ms) {
            self.push_net_cqe(make_cqe(sqe.req_id, 503, b"busy\n"));
            return;
        }
        let Some(in_len) =
            encode_http_input(&mut self.actor.scratch.in_buf, sqe.req_id, method, path)
        else {
            let _ = self.untrack_req(sqe.req_id);
            self.push_net_cqe(make_cqe(sqe.req_id, 400, b"bad ipc\n"));
            return;
        };
        self.step_and_dispatch(in_len);
    }
}

/// Startup negative self-check: verify `blkd` rejects sync IPC from `WASM_BLK_BADGE` (`Perm`)
/// and out-of-bounds Read/Write (`WASM_TOTAL_BLOCKS` & `u64::MAX`) over `WasmBlkChannel`,
/// then recover latest committed release from A/B superblocks.
fn init_storage_and_recover_release(
    blk_sq: &mut Producer<BlkSqe, BLK_RING_CAP>,
    blk_cq: &mut Consumer<BlkCqe, BLK_RING_CAP>,
) -> Result<(Release, u64, u32), SysError> {
    // Sync IPC on #blk is strictly reserved for `CLIENT_BLK_BADGE`; `WASM_BLK_BADGE` must get Perm.
    let sync_reply = user::ipc_call(WASM_CAP_BLK_EP, [1, 0, 0, 0])?;
    if SysError::from_raw(sync_reply[0] as i64) != Err(SysError::Perm) {
        uprintln!("{TAG}: FAIL blkd accepted sync ipc_call from wasm-sys badge");
        return Err(SysError::Fault);
    }

    // Region is relative LBAs 0..WASM_TOTAL_BLOCKS -> boundary & u64::MAX must be rejected.
    let mut id = 1u64;
    for lba in [WASM_TOTAL_BLOCKS, u64::MAX] {
        for op in [BLK_OP_READ, BLK_OP_WRITE] {
            let cqe = sync_blk_op(blk_sq, blk_cq, id, op, lba, None)?;
            id += 1;
            if SysError::from_raw(cqe.status) != Err(SysError::OutOfBounds) {
                uprintln!("{TAG}: FAIL out-of-bounds async blk op not rejected (lba={lba})");
                return Err(SysError::Fault);
            }
        }
    }

    let cqe_a = sync_blk_op(blk_sq, blk_cq, id, BLK_OP_READ, SUPERBLOCK_LBA_A, None)?;
    let cqe_b = sync_blk_op(blk_sq, blk_cq, id + 1, BLK_OP_READ, SUPERBLOCK_LBA_B, None)?;
    let sb_a = (cqe_a.status == 0)
        .then(|| ReleaseSuperblock::decode(&cqe_a.data))
        .flatten();
    let sb_b = (cqe_b.status == 0)
        .then(|| ReleaseSuperblock::decode(&cqe_b.data))
        .flatten();

    if let Some(sb) = ReleaseSuperblock::pick_latest(sb_a, sb_b)
        && let Some(rel) = Release::from_id(sb.release_id)
    {
        return Ok((rel, sb.seq, sb.hot_swaps));
    }
    Ok((Release::V1, 0, 0))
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

    let (boot_release, boot_seq, boot_swaps) =
        init_storage_and_recover_release(&mut blk_sq, &mut blk_cq)?;

    let actor = ActorRuntime::new(boot_release, boot_swaps)?;
    let mut disp = Dispatcher {
        actor,
        net_cq,
        blk_sq,
        active_reqs: [None; NET_RING_CAP],
        inflight_ios: [None; BLK_RING_CAP],
        orphaned_io_ids: [None; BLK_RING_CAP],
        next_host_io_id: 100,
        resetting: false,
        reset_deadline_ms: 0,
        consecutive_blk_steps: 0,
        blk_pushed: false,
        superblock_seq: boot_seq,
    };

    uprintln!(
        "{TAG}: wasmtime pulley64 ready in ring 3 (release={}, seq={}, swaps={}, zero MMIO, cap_checks=ok, async-rings)",
        boot_release.name(),
        boot_seq,
        boot_swaps
    );

    loop {
        let mut did_work = false;
        let now_ms = user::clock_ms();
        disp.reap_expired_reqs(now_ms);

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

        // 2. If not quiescing after a reset, drain incoming HTTP requests from `netd` SQ ring
        //    only while `net_cq` has guaranteed reserved room for every active request + 1.
        if !disp.resetting {
            for _ in 0..NET_RING_CAP {
                if disp.resetting {
                    break;
                }
                let has_room = match disp.can_accept_net_req() {
                    Ok(ok) => ok,
                    Err(_) => {
                        uprintln!("{TAG}: FAIL netd CQ ring corrupt — exiting loudly");
                        return Err(SysError::Fault);
                    }
                };
                if !has_room {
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
                disp.on_net_sqe(&sqe, now_ms, &mut blk_cq);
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

        // 4. Sleep in `ipc_recv` when both rings are idle — EXCEPT while resetting (so quiesce
        //    deadline & blkd liveness are enforced) or when requests are stranded with zero I/O.
        if !did_work {
            if disp.resetting || (disp.has_active_reqs() && disp.inflight_ios_empty()) {
                if disp.resetting && let Err(e) = user::notify(WASM_CAP_BLK_EP) {
                    uprintln!("{TAG}: FAIL blkd died during reset quiesce ({e}) — exiting loudly");
                    return Err(e);
                }
                user::yield_now();
                continue;
            }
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
