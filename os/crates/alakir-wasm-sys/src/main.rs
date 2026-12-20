#![no_std]
#![no_main]

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::panic::PanicInfo;

use alakir_heap::OsHeap;
use alakir_os_abi::{
    ActorCmd, ActorInput, BLOCK_SIZE, CMD_ERR_CAP_DENIED, CMD_ERR_IO, CMD_ERR_TIMEOUT,
    CmdBatchIter, DO_STATE_OP_GET, DO_STATE_OP_PUT, EGRESS_TARGET_S3, MAX_ACTOR_IO_LEN,
    MAX_EGRESS_BODY_LEN, MAX_EGRESS_PATH_LEN, MAX_HTTP_BODY_LEN, MAX_NET_IPC_REQ_LEN,
    MAX_PEER_MSG_LEN, MAX_USER_EGRESS_RESP_BYTES, ReleaseSuperblock, SUPERBLOCK_LBA_A,
    SUPERBLOCK_LBA_B, TAG_IN_BLK_FLUSH_DONE, TAG_IN_BLK_WRITE_DONE, TAG_IN_CLUSTER_CFG,
    TAG_IN_EGRESS_DONE, TAG_IN_PEER_MSG, TAG_IN_PG_QUERY, WorkerSysReq, decode_http_wire,
    decode_input, decode_pg_wire, decode_worker_sys_req, encode_blk_read_done,
    encode_blk_status_done, encode_cluster_cfg, encode_disk_cfg, encode_do_state_op_input,
    encode_egress_done, encode_egress_wire, encode_http_input, encode_pg_input, encode_tick_input,
    encode_user_db_query_input,
};
use alakir_ring::{
    BLK_OP_CAPACITY, BLK_OP_FLUSH, BLK_OP_READ, BLK_OP_WRITE, BLK_RING_CAP, BlkCqe, BlkSqe,
    Consumer, INTERNAL_WASM_REQ_BIT, NET_RING_CAP, NET_SLAB_BYTES, NetCqProducer, NetSqConsumer,
    NetWasmChannel, Producer, RingErr, TLS_WASM_CQE_EGRESS, TLS_WASM_CQE_PEER, WasmBlkChannel,
};
use alakir_syscall::{
    BLKD_WASM_BADGE, NETD_WASM_BADGE, NOTIFY_BADGE, SysError, TLSD_WASM_BADGE, VirtAddr,
    WASM_CAP_BLK_EP, WASM_CAP_EP, WASM_CAP_NET_EP, WASM_CAP_SHM_BLK, WASM_CAP_SHM_NET,
    WASM_CAP_SHM_TLS, WASM_CAP_SHM_W0, WASM_CAP_SHM_W1, WASM_CAP_TLS_EP, WASM_CAP_WORKER0_EP,
    WASM_CAP_WORKER1_EP, WASM_CORE_RAFT_BLOCKS, WASM_CORE_RAFT_LBA_BASE, WASM_COUNTER_BLOCKS,
    WASM_MINI_NEON_BLOCKS, WASM_MINI_NEON_LBA_BASE, WASM_TOTAL_BLOCKS, WORKER0_WASM_BADGE,
    WORKER1_WASM_BADGE, WORKER_COUNT, uprintln, user,
};
use alakir_wasm_host::{GuestInstance, StepError, build_engine};
use wasmtime::{Engine, Module, Trap};

const TAG: &str = "EL0[wasm-sys]";

#[global_allocator]
static HEAP: OsHeap = OsHeap::new_os();

static COUNTER_V1_CWASM: &[u8] = include_bytes!(env!("ALAKIR_COUNTER_CWASM"));
static COUNTER_V2_CWASM: &[u8] = include_bytes!(env!("ALAKIR_COUNTER_V2_CWASM"));
#[cfg(feature = "test-hooks")]
static COUNTER_V3_CWASM: &[u8] = include_bytes!(env!("ALAKIR_COUNTER_V3_CWASM"));
static CORE_RAFT_CWASM: &[u8] = include_bytes!(env!("ALAKIR_CORE_RAFT_CWASM"));
static MINI_NEON_CWASM: &[u8] = include_bytes!(env!("ALAKIR_MINI_NEON_CWASM"));

// Placed above `USER_STACK_BASE` (0x0200_0000..0x0202_0000) so the 12 MiB `.bss` heap and
// embedded `.cwasm` artifacts have ample headroom below stack with zero VA overlap.
const SHM_NET_VA: VirtAddr = VirtAddr(0x0300_0000);
const SHM_BLK_VA: VirtAddr = VirtAddr(0x0310_0000);
const SHM_TLS_VA: VirtAddr = VirtAddr(0x0320_0000);
const SHM_W0_VA: VirtAddr = VirtAddr(0x0330_0000);
const SHM_W1_VA: VirtAddr = VirtAddr(0x0340_0000);

const WORKER_SYS_REQ_BIT: u64 = 1u64 << 61;
const MAX_PENDING_WORKER_CQES: usize = 16;
const MAX_ACTIVE_REQS: usize = 32;
/// Reserved active request slots exclusively for mTLS `tlsd` (`/_internal/app-floor/*`, `/admin/*`)
/// so public `:8080` / `:5432` or worker DB traffic can never starve the control plane.
const TLS_RESERVED_REQS: usize = 4;
const MAX_DO_LOCKS: usize = 16;
const DO_LOCK_TTL_MS: u64 = 4_000;

const COUNTER_STEP_FUEL: u64 = 500_000;
const COUNTER_MAX_MEM_BYTES: usize = 256 * 1024; // 4 Wasm pages (counter-actor links with 16 KiB stack)
const COUNTER_MAX_BLK_STEPS: u32 = 24;

// Trusted Ring-3 system actors (`core-raft`, `mini-neon`) get a very high finite fuel ceiling
// (250M instructions = 62.5x old 4M cap) so heavy multi-page SQL scans & S3 compaction never
// spuriously trap `OutOfFuel`, while a runaway bug in one actor still cannot starve the other.
// Memory caps (3 MiB + 8 MiB) keep worst-case `OsHeap::realloc` growth spikes safely inside
// `ElfId::WasmSys`'s hard 24 MiB EL1 anonymous memory quota.
const CORE_RAFT_STEP_FUEL: u64 = 250_000_000;
const CORE_RAFT_MAX_MEM_BYTES: usize = 3 * 1024 * 1024; // 48 Wasm pages for alakir-core Raft + ClusterState
const CORE_RAFT_MAX_BLK_STEPS: u32 = 128; // Allows full 64-block WAL scan + election flush on boot

const MINI_NEON_STEP_FUEL: u64 = 250_000_000;
const MINI_NEON_MAX_MEM_BYTES: usize = 8 * 1024 * 1024; // 128 Wasm pages (3 MiB S3 layer cache + PageServerCore)
const MINI_NEON_MAX_BLK_STEPS: u32 = 128; // Allows full 64-block WAL scan + flush on boot

const REQ_TIMEOUT_MS: u64 = 5_000;
const EGRESS_WATCHDOG_MS: u64 = 4_500;
const RAFT_TICK_INTERVAL_MS: u64 = 50;
const MINI_NEON_TICK_INTERVAL_MS: u64 = 250;
const STATE_SNAPSHOT_LEN: usize = 48;
const MAX_INFLIGHT_EGRESS: usize = 4;
const EXPIRED_RAFT_RING_CAP: usize = 64;

#[inline(never)]
fn scrub_bytes(buf: &mut [u8]) {
    for b in buf {
        unsafe {
            core::ptr::write_volatile(b, 0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActorId {
    Counter,
    CoreRaft,
    MiniNeon,
}

impl ActorId {
    const fn name(self) -> &'static str {
        match self {
            Self::Counter => "counter",
            Self::CoreRaft => "core-raft",
            Self::MiniNeon => "mini-neon",
        }
    }

    const fn lba_base(self) -> u64 {
        match self {
            Self::Counter => 0,
            Self::CoreRaft => WASM_CORE_RAFT_LBA_BASE,
            Self::MiniNeon => WASM_MINI_NEON_LBA_BASE,
        }
    }

    const fn lba_len(self) -> u64 {
        match self {
            Self::Counter => WASM_COUNTER_BLOCKS,
            Self::CoreRaft => WASM_CORE_RAFT_BLOCKS,
            Self::MiniNeon => WASM_MINI_NEON_BLOCKS,
        }
    }

    const fn max_mem_bytes(self) -> usize {
        match self {
            Self::Counter => COUNTER_MAX_MEM_BYTES,
            Self::CoreRaft => CORE_RAFT_MAX_MEM_BYTES,
            Self::MiniNeon => MINI_NEON_MAX_MEM_BYTES,
        }
    }

    const fn step_fuel(self) -> u64 {
        match self {
            Self::Counter => COUNTER_STEP_FUEL,
            Self::CoreRaft => CORE_RAFT_STEP_FUEL,
            Self::MiniNeon => MINI_NEON_STEP_FUEL,
        }
    }

    const fn max_consecutive_blk_steps(self) -> u32 {
        match self {
            Self::Counter => COUNTER_MAX_BLK_STEPS,
            Self::CoreRaft => CORE_RAFT_MAX_BLK_STEPS,
            Self::MiniNeon => MINI_NEON_MAX_BLK_STEPS,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Release {
    V1,
    V2,
    #[cfg(feature = "test-hooks")]
    V3Broken,
}

impl Release {
    const fn id(self) -> u32 {
        match self {
            Self::V1 => 1,
            Self::V2 => 2,
            #[cfg(feature = "test-hooks")]
            Self::V3Broken => 3,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::V1 => "v1",
            Self::V2 => "v2",
            #[cfg(feature = "test-hooks")]
            Self::V3Broken => "v3",
        }
    }

    const fn cwasm(self) -> &'static [u8] {
        match self {
            Self::V1 => COUNTER_V1_CWASM,
            Self::V2 => COUNTER_V2_CWASM,
            #[cfg(feature = "test-hooks")]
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
    guest: GuestInstance,
    step_fuel: u64,
}

impl ActorInstance {
    fn instantiate(
        engine: &Engine,
        module: &Module,
        max_mem_bytes: usize,
        step_fuel: u64,
    ) -> Result<Self, SysError> {
        let guest = GuestInstance::instantiate(
            engine,
            module,
            max_mem_bytes,
            step_fuel,
            "alakir_step",
            "alakir_healthcheck",
            true,
        )?;
        Ok(Self { guest, step_fuel })
    }

    fn export_state(&mut self) -> Result<[u8; STATE_SNAPSHOT_LEN], SysError> {
        self.guest.export_state(self.step_fuel)
    }

    fn import_state(&mut self, snap: &[u8; STATE_SNAPSHOT_LEN]) -> Result<(), SysError> {
        self.guest.import_state(self.step_fuel, snap)
    }

    fn healthcheck(&mut self) -> Result<(), SysError> {
        self.guest.healthcheck(self.step_fuel)
    }

    fn step(&mut self, in_buf: &[u8], out_buf: &mut [u8]) -> Result<usize, StepError> {
        self.guest.step_with_fuel(self.step_fuel, in_buf, out_buf)
    }
}

/// Reusable scratch buffers allocated once on the heap (zero per-request allocation churn).
struct Scratch {
    in_buf: Box<[u8]>,
    out_buf: Box<[u8]>,
    blk_tmp: [u8; BLOCK_SIZE],
    egress_wire: Box<[u8]>,
}

impl Scratch {
    fn new() -> Self {
        Self {
            in_buf: alloc::vec![0u8; MAX_ACTOR_IO_LEN].into_boxed_slice(),
            out_buf: alloc::vec![0u8; MAX_ACTOR_IO_LEN].into_boxed_slice(),
            blk_tmp: [0u8; BLOCK_SIZE],
            egress_wire: alloc::vec![0u8; NET_SLAB_BYTES].into_boxed_slice(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BlkIoKind {
    Read,
    Write,
    Flush,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplyDest {
    Net,
    Tls,
    Worker(usize),
}

#[derive(Clone, Copy)]
struct TrackedReq {
    actor: ActorId,
    /// Internal `req_id` delivered into the Wasm actor.
    req_id: u64,
    /// Original caller `req_id` returned on `dest`'s CQ (differs from `req_id` for `Worker(_)`).
    orig_req_id: u64,
    deadline_ms: u64,
    dest: ReplyDest,
    /// Optional `(slot_idx, lock_gen)` of a per-key DO write lock to release once this `DoPut` completes.
    unlock_do_lock: Option<(u8, u64)>,
}

struct DoKeyLock {
    key: Vec<u8>,
    worker_id: usize,
    gen_id: u64,
    expires_ms: u64,
}

#[derive(Clone, Copy)]
struct InFlightIo {
    actor: ActorId,
    host_io_id: u64,
    actor_io_id: u64,
    kind: BlkIoKind,
}

#[derive(Clone, Copy)]
struct InFlightEgress {
    actor: ActorId,
    host_io_id: u64,
    actor_io_id: u64,
    deadline_ms: u64,
}

struct ActorSlot {
    id: ActorId,
    release: Release,
    module: Module,
    inst: Option<ActorInstance>,
    hot_swaps: u32,
    resetting: bool,
    reset_deadline_ms: u64,
    consecutive_blk_steps: u32,
    orphaned_io_ids: [Option<u64>; BLK_RING_CAP],
}

impl ActorSlot {
    fn new(
        engine: &Engine,
        id: ActorId,
        release: Release,
        cwasm: &[u8],
        hot_swaps: u32,
    ) -> Result<Self, SysError> {
        let module = deserialize_cwasm(engine, id.name(), cwasm)?;
        let mut inst = ActorInstance::instantiate(
            engine,
            &module,
            id.max_mem_bytes(),
            id.step_fuel(),
        )?;
        if hot_swaps > 0 {
            let mut snap = [0u8; STATE_SNAPSHOT_LEN];
            snap[0..4].copy_from_slice(&2u32.to_le_bytes()); // version=2: boot restore
            snap[4..8].copy_from_slice(&hot_swaps.to_le_bytes());
            inst.import_state(&snap)?;
        }
        Ok(Self {
            id,
            release,
            module,
            inst: Some(inst),
            hot_swaps,
            resetting: false,
            reset_deadline_ms: 0,
            consecutive_blk_steps: 0,
            orphaned_io_ids: [None; BLK_RING_CAP],
        })
    }

    fn orphaned_io_count(&self) -> usize {
        self.orphaned_io_ids.iter().filter(|s| s.is_some()).count()
    }

    fn reinstantiate(&mut self, engine: &Engine) -> Result<(), SysError> {
        self.inst = None;
        let mut inst = ActorInstance::instantiate(
            engine,
            &self.module,
            self.id.max_mem_bytes(),
            self.id.step_fuel(),
        )?;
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
    fn prepare_upgrade(
        &mut self,
        engine: &Engine,
        target: Release,
    ) -> Result<(Module, ActorInstance, u32), SysError> {
        let live = self.inst.as_mut().ok_or(SysError::Fault)?;
        let mut snapshot = live.export_state()?;
        // Stamp host-authoritative `hot_swaps` so a guest cannot desynchronize superblock state.
        snapshot[4..8].copy_from_slice(&self.hot_swaps.to_le_bytes());

        let cand_mod = deserialize_cwasm(engine, target.name(), target.cwasm())?;
        let mut cand_inst = ActorInstance::instantiate(
            engine,
            &cand_mod,
            self.id.max_mem_bytes(),
            self.id.step_fuel(),
        )?;
        cand_inst.import_state(&snapshot)?;
        cand_inst.healthcheck()?;

        Ok((cand_mod, cand_inst, self.hot_swaps.saturating_add(1)))
    }

    fn commit_upgrade(&mut self, target: Release, module: Module, inst: ActorInstance, swaps: u32) {
        self.inst = Some(inst);
        self.module = module;
        self.release = target;
        self.hot_swaps = swaps;
    }
}

fn deserialize_cwasm(engine: &Engine, label: &str, bytes: &[u8]) -> Result<Module, SysError> {
    // Safety: `Module::deserialize` trusts unmodified `wasm-aot` output from matching
    // `wasmtime =42.0.2`. Only build-time embedded verified `.cwasm` slices are passed here.
    unsafe { Module::deserialize(engine, bytes) }.map_err(|e| {
        uprintln!("{TAG}: Module::deserialize({label}) err: {e}");
        SysError::Io
    })
}

struct SysReply {
    req_id: u64,
    status: u16,
    body: Vec<u8>,
}

#[inline]
fn make_cqe(req_id: u64, status: u16, body: &[u8]) -> SysReply {
    SysReply {
        req_id,
        status,
        body: body.to_vec(),
    }
}

#[inline]
fn make_dest_err_cqe(
    dest: ReplyDest,
    orig_req_id: u64,
    http_status: u16,
    http_body: &[u8],
    worker_err: u8,
) -> SysReply {
    match dest {
        ReplyDest::Worker(_) => make_cqe(orig_req_id, 0, &[worker_err]),
        ReplyDest::Net | ReplyDest::Tls => make_cqe(orig_req_id, http_status, http_body),
    }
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
    let mut sqe = BlkSqe::new(io_id, lba, op);
    if let Some(d) = write_data {
        sqe.data.copy_from_slice(d);
    }
    blk_sq.try_push(sqe).map_err(|_| SysError::Fault)?;
    user::notify(WASM_CAP_BLK_EP)?;

    let deadline_ms = user::clock_ms().saturating_add(REQ_TIMEOUT_MS);
    loop {
        while let Some(cqe) = blk_cq.try_pop().map_err(|_| SysError::Fault)? {
            if cqe.io_id == io_id {
                return Ok(cqe);
            }
        }
        if user::clock_ms() >= deadline_ms {
            return Err(SysError::Io);
        }
        // Probe blkd liveness so peer death is caught immediately instead of spinning to timeout.
        user::notify(WASM_CAP_BLK_EP)?;
        user::yield_now();
    }
}

/// Host state coordinating multiple isolated Wasm actors (`counter` + `core-raft` + `mini-neon`),
/// concurrent HTTP/PG requests, in-flight block I/O, per-actor reset quiesce, and live upgrades.
struct Dispatcher {
    engine: Engine,
    counter: ActorSlot,
    core_raft: ActorSlot,
    mini_neon: ActorSlot,
    scratch: Scratch,
    net_cq: NetCqProducer,
    tls_cq: NetCqProducer,
    worker_cq: [NetCqProducer; WORKER_COUNT],
    pending_net_cqes: VecDeque<SysReply>,
    pending_tls_cqes: VecDeque<SysReply>,
    pending_worker_cqes: [VecDeque<SysReply>; WORKER_COUNT],
    worker_pushed: [bool; WORKER_COUNT],
    worker_dead: [bool; WORKER_COUNT],
    next_worker_req_seq: u64,
    do_locks: [Option<DoKeyLock>; MAX_DO_LOCKS],
    next_do_lock_gen: u64,
    blk_sq: Producer<BlkSqe, BLK_RING_CAP>,
    active_reqs: [Option<TrackedReq>; MAX_ACTIVE_REQS],
    inflight_ios: [Option<InFlightIo>; BLK_RING_CAP],
    inflight_egress: [Option<InFlightEgress>; MAX_INFLIGHT_EGRESS],
    next_host_io_id: u64,
    blk_pushed: bool,
    tls_pushed: bool,
    net_pushed: bool,
    last_raft_tick_ms: u64,
    last_neon_tick_ms: u64,
    superblock_seq: u64,
    mini_neon_blocks: u64,
    cluster_cfg: Option<(u64, u8)>,
    expired_raft_reqs: [u64; EXPIRED_RAFT_RING_CAP],
    expired_raft_cursor: usize,
}

impl Dispatcher {
    fn actor_lba_len(&self, id: ActorId) -> u64 {
        match id {
            ActorId::MiniNeon => self.mini_neon_blocks,
            _ => id.lba_len(),
        }
    }

    fn actor_max_blk_steps(&self, id: ActorId) -> u32 {
        match id {
            ActorId::MiniNeon => (self.mini_neon_blocks.min(2048) as u32)
                .saturating_add(64)
                .max(512),
            _ => id.max_consecutive_blk_steps(),
        }
    }

    fn actor_slot(&self, id: ActorId) -> &ActorSlot {
        match id {
            ActorId::Counter => &self.counter,
            ActorId::CoreRaft => &self.core_raft,
            ActorId::MiniNeon => &self.mini_neon,
        }
    }

    fn actor_slot_mut(&mut self, id: ActorId) -> &mut ActorSlot {
        match id {
            ActorId::Counter => &mut self.counter,
            ActorId::CoreRaft => &mut self.core_raft,
            ActorId::MiniNeon => &mut self.mini_neon,
        }
    }

    fn any_resetting(&self) -> bool {
        self.counter.resetting || self.core_raft.resetting || self.mini_neon.resetting
    }

    fn flush_pending_cqes(&mut self) -> bool {
        let mut did = false;
        while let Some(cqe) = self.pending_net_cqes.pop_front() {
            match self.net_cq.try_send(cqe.req_id, cqe.status, &cqe.body) {
                Ok(()) => {
                    self.net_pushed = true;
                    did = true;
                }
                Err(RingErr::Full) => {
                    self.pending_net_cqes.push_front(cqe);
                    break;
                }
                Err(RingErr::TooLarge) => {
                    let fb = make_cqe(cqe.req_id, 502, b"reply too large\n");
                    match self.net_cq.try_send(fb.req_id, fb.status, &fb.body) {
                        Ok(()) => {
                            self.net_pushed = true;
                            did = true;
                        }
                        Err(RingErr::Full) => {
                            self.pending_net_cqes.push_front(fb);
                            break;
                        }
                        Err(_) => {
                            uprintln!("{TAG}: FAIL netd CQ ring corrupt -- exiting loudly");
                            user::exit(1);
                        }
                    }
                }
                Err(RingErr::CorruptPeer) => {
                    uprintln!("{TAG}: FAIL netd CQ ring corrupt -- exiting loudly");
                    user::exit(1);
                }
            }
        }
        while let Some(cqe) = self.pending_tls_cqes.pop_front() {
            match self.tls_cq.try_send(cqe.req_id, cqe.status, &cqe.body) {
                Ok(()) => {
                    self.tls_pushed = true;
                    did = true;
                }
                Err(RingErr::Full) => {
                    self.pending_tls_cqes.push_front(cqe);
                    break;
                }
                Err(RingErr::TooLarge) => {
                    let fb = make_cqe(cqe.req_id, 502, b"reply too large\n");
                    match self.tls_cq.try_send(fb.req_id, fb.status, &fb.body) {
                        Ok(()) => {
                            self.tls_pushed = true;
                            did = true;
                        }
                        Err(RingErr::Full) => {
                            self.pending_tls_cqes.push_front(fb);
                            break;
                        }
                        Err(_) => {
                            uprintln!("{TAG}: FAIL tlsd CQ ring corrupt -- exiting loudly");
                            user::exit(1);
                        }
                    }
                }
                Err(RingErr::CorruptPeer) => {
                    uprintln!("{TAG}: FAIL tlsd CQ ring corrupt -- exiting loudly");
                    user::exit(1);
                }
            }
        }
        for w in 0..WORKER_COUNT {
            if self.worker_dead[w] {
                self.pending_worker_cqes[w].clear();
                continue;
            }
            while let Some(cqe) = self.pending_worker_cqes[w].pop_front() {
                match self.worker_cq[w].try_send(cqe.req_id, cqe.status, &cqe.body) {
                    Ok(()) => {
                        self.worker_pushed[w] = true;
                        did = true;
                    }
                    Err(RingErr::Full) => {
                        self.pending_worker_cqes[w].push_front(cqe);
                        break;
                    }
                    Err(RingErr::TooLarge) => {
                        let fb = make_cqe(cqe.req_id, 0, &[CMD_ERR_IO]);
                        match self.worker_cq[w].try_send(fb.req_id, fb.status, &fb.body) {
                            Ok(()) => {
                                self.worker_pushed[w] = true;
                                did = true;
                            }
                            Err(RingErr::Full) => {
                                self.pending_worker_cqes[w].push_front(fb);
                                break;
                            }
                            Err(_) => {
                                uprintln!("{TAG}: quarantining corrupt wasm-worker-{w} sys CQ ring");
                                self.worker_dead[w] = true;
                                self.pending_worker_cqes[w].clear();
                                self.release_worker_do_locks(w);
                                break;
                            }
                        }
                    }
                    Err(RingErr::CorruptPeer) => {
                        uprintln!("{TAG}: quarantining corrupt wasm-worker-{w} sys CQ ring");
                        self.worker_dead[w] = true;
                        self.pending_worker_cqes[w].clear();
                        self.release_worker_do_locks(w);
                        break;
                    }
                }
            }
        }
        did
    }

    fn push_worker_cqe(&mut self, w: usize, cqe: SysReply) {
        if w >= WORKER_COUNT || self.worker_dead[w] {
            return;
        }
        if self.pending_worker_cqes[w].is_empty() {
            match self.worker_cq[w].try_send(cqe.req_id, cqe.status, &cqe.body) {
                Ok(()) => {
                    self.worker_pushed[w] = true;
                    return;
                }
                Err(RingErr::Full) => {}
                Err(RingErr::TooLarge) => {
                    let fb = make_cqe(cqe.req_id, 0, &[CMD_ERR_IO]);
                    match self.worker_cq[w].try_send(fb.req_id, fb.status, &fb.body) {
                        Ok(()) => {
                            self.worker_pushed[w] = true;
                            return;
                        }
                        Err(RingErr::Full) => {
                            if self.pending_worker_cqes[w].len() < MAX_PENDING_WORKER_CQES {
                                self.pending_worker_cqes[w].push_back(fb);
                            }
                            return;
                        }
                        Err(_) => {
                            uprintln!("{TAG}: quarantining corrupt wasm-worker-{w} sys CQ ring");
                            self.worker_dead[w] = true;
                            self.release_worker_do_locks(w);
                            return;
                        }
                    }
                }
                Err(RingErr::CorruptPeer) => {
                    uprintln!("{TAG}: quarantining corrupt wasm-worker-{w} sys CQ ring");
                    self.worker_dead[w] = true;
                    self.release_worker_do_locks(w);
                    return;
                }
            }
        }
        if self.pending_worker_cqes[w].len() < MAX_PENDING_WORKER_CQES {
            self.pending_worker_cqes[w].push_back(cqe);
        }
    }

    fn push_net_cqe(&mut self, cqe: SysReply) {
        if self.pending_net_cqes.is_empty() {
            match self.net_cq.try_send(cqe.req_id, cqe.status, &cqe.body) {
                Ok(()) => {
                    self.net_pushed = true;
                    return;
                }
                Err(RingErr::Full) => {}
                Err(RingErr::TooLarge) => {
                    let fb = make_cqe(cqe.req_id, 502, b"reply too large\n");
                    match self.net_cq.try_send(fb.req_id, fb.status, &fb.body) {
                        Ok(()) => {
                            self.net_pushed = true;
                            return;
                        }
                        Err(RingErr::Full) => {
                            self.pending_net_cqes.push_back(fb);
                            return;
                        }
                        Err(_) => {
                            uprintln!("{TAG}: FAIL netd CQ ring corrupt -- exiting loudly");
                            user::exit(1);
                        }
                    }
                }
                Err(RingErr::CorruptPeer) => {
                    uprintln!("{TAG}: FAIL netd CQ ring corrupt -- exiting loudly");
                    user::exit(1);
                }
            }
        }
        self.pending_net_cqes.push_back(cqe);
    }

    fn push_tls_cqe(&mut self, cqe: SysReply) {
        if self.pending_tls_cqes.is_empty() {
            match self.tls_cq.try_send(cqe.req_id, cqe.status, &cqe.body) {
                Ok(()) => {
                    self.tls_pushed = true;
                    return;
                }
                Err(RingErr::Full) => {}
                Err(RingErr::TooLarge) => {
                    let fb = make_cqe(cqe.req_id, 502, b"reply too large\n");
                    match self.tls_cq.try_send(fb.req_id, fb.status, &fb.body) {
                        Ok(()) => {
                            self.tls_pushed = true;
                            return;
                        }
                        Err(RingErr::Full) => {
                            self.pending_tls_cqes.push_back(fb);
                            return;
                        }
                        Err(_) => {
                            uprintln!("{TAG}: FAIL tlsd CQ ring corrupt -- exiting loudly");
                            user::exit(1);
                        }
                    }
                }
                Err(RingErr::CorruptPeer) => {
                    uprintln!("{TAG}: FAIL tlsd CQ ring corrupt -- exiting loudly");
                    user::exit(1);
                }
            }
        }
        self.pending_tls_cqes.push_back(cqe);
    }

    /// Best-effort peer RPC transmit over authenticated `tls_cq` (`status == 0`), reserving
    /// headroom for admin mTLS HTTP responses (Raft retries dropped RPCs cleanly).
    fn try_push_peer_cqe(&mut self, cqe: SysReply) {
        if !self.pending_tls_cqes.is_empty() {
            return;
        }
        let used = match self.tls_cq.used_slots() {
            Ok(u) => u,
            Err(_) => {
                uprintln!("{TAG}: FAIL tlsd CQ ring corrupt -- exiting loudly");
                user::exit(1);
            }
        };
        if used + 2 >= NET_RING_CAP {
            return;
        }
        match self.tls_cq.try_send(cqe.req_id, cqe.status, &cqe.body) {
            Ok(()) => self.tls_pushed = true,
            Err(RingErr::Full | RingErr::TooLarge) => {}
            Err(RingErr::CorruptPeer) => {
                uprintln!("{TAG}: FAIL tlsd CQ ring corrupt -- exiting loudly");
                user::exit(1);
            }
        }
    }

    fn release_worker_do_locks(&mut self, w: usize) {
        for slot in &mut self.do_locks {
            if slot.as_ref().is_some_and(|l| l.worker_id == w) {
                *slot = None;
            }
        }
    }

    fn release_do_lock_ref(&mut self, lock_ref: Option<(u8, u64)>) {
        if let Some((idx, gen_id)) = lock_ref
            && let Some(slot) = self.do_locks.get_mut(idx as usize)
            && slot.as_ref().is_some_and(|l| l.gen_id == gen_id)
        {
            *slot = None;
        }
    }

    fn expire_do_locks(&mut self, now_ms: u64) {
        for slot in &mut self.do_locks {
            if slot
                .as_ref()
                .is_some_and(|l| now_ms >= l.expires_ms || self.worker_dead[l.worker_id])
            {
                *slot = None;
            }
        }
    }

    fn track_req(
        &mut self,
        actor: ActorId,
        req_id: u64,
        orig_req_id: u64,
        now_ms: u64,
        dest: ReplyDest,
    ) -> bool {
        self.track_req_with_unlock(actor, req_id, orig_req_id, now_ms, dest, None)
    }

    fn track_req_with_unlock(
        &mut self,
        actor: ActorId,
        req_id: u64,
        orig_req_id: u64,
        now_ms: u64,
        dest: ReplyDest,
        unlock_do_lock: Option<(u8, u64)>,
    ) -> bool {
        // Reserve `TLS_RESERVED_REQS` slots exclusively for `ReplyDest::Tls`.
        if dest != ReplyDest::Tls
            && self.active_total_req_count() >= MAX_ACTIVE_REQS - TLS_RESERVED_REQS
        {
            return false;
        }
        // Reject duplicate active `(actor, req_id)` to eliminate any req_id aliasing.
        if self
            .active_reqs
            .iter()
            .any(|s| s.is_some_and(|r| r.actor == actor && r.req_id == req_id))
        {
            return false;
        }
        if let Some(slot) = self.active_reqs.iter_mut().find(|s| s.is_none()) {
            *slot = Some(TrackedReq {
                actor,
                req_id,
                orig_req_id,
                deadline_ms: now_ms.saturating_add(REQ_TIMEOUT_MS),
                dest,
                unlock_do_lock,
            });
            true
        } else {
            false
        }
    }

    fn untrack_req(&mut self, actor: ActorId, req_id: u64) -> Option<TrackedReq> {
        for slot in &mut self.active_reqs {
            if slot.is_some_and(|r| r.actor == actor && r.req_id == req_id) {
                let tracked = slot.take();
                if let Some(t) = tracked {
                    self.release_do_lock_ref(t.unlock_do_lock);
                }
                return tracked;
            }
        }
        None
    }

    fn active_net_req_count(&self) -> usize {
        self.active_reqs
            .iter()
            .filter(|s| s.is_some_and(|r| r.dest == ReplyDest::Net))
            .count()
    }

    fn active_tls_req_count(&self) -> usize {
        self.active_reqs
            .iter()
            .filter(|s| s.is_some_and(|r| r.dest == ReplyDest::Tls))
            .count()
    }

    fn active_worker_req_count(&self, w: usize) -> usize {
        self.active_reqs
            .iter()
            .filter(|s| s.is_some_and(|r| r.dest == ReplyDest::Worker(w)))
            .count()
    }

    fn active_total_req_count(&self) -> usize {
        self.active_reqs.iter().filter(|s| s.is_some()).count()
    }

    fn has_active_reqs(&self) -> bool {
        self.active_reqs.iter().any(Option::is_some)
            || self.inflight_egress.iter().any(Option::is_some)
            || !self.pending_net_cqes.is_empty()
            || !self.pending_tls_cqes.is_empty()
            || self.pending_worker_cqes.iter().any(|q| !q.is_empty())
    }

    fn actor_inflight_empty(&self, id: ActorId) -> bool {
        self.inflight_ios
            .iter()
            .all(|s| s.is_none_or(|io| io.actor != id))
    }

    /// Backpressure gate: reserve 1 `net_cq` slot for every tracked active net request PLUS 1 for
    /// the next SQE so `push_net_cqe` stays bounded even on mass abort/reset or slab saturation.
    fn can_accept_net_req(&self) -> Result<bool, RingErr> {
        let used_cq = self.net_cq.used_slots()?;
        let active_net = self.active_net_req_count();
        let active_total = self.active_total_req_count();
        Ok(self.pending_net_cqes.is_empty()
            && active_total < MAX_ACTIVE_REQS - TLS_RESERVED_REQS
            && active_net + used_cq < NET_RING_CAP)
    }

    fn can_accept_worker_req(&self, w: usize) -> Result<bool, RingErr> {
        let used_cq = self.worker_cq[w].used_slots()?;
        let active_w = self.active_worker_req_count(w);
        let active_total = self.active_total_req_count();
        Ok(self.pending_worker_cqes[w].is_empty()
            && active_total < MAX_ACTIVE_REQS - TLS_RESERVED_REQS
            && active_w + used_cq < NET_RING_CAP)
    }

    fn push_reply_cqe(&mut self, dest: ReplyDest, cqe: SysReply) {
        match dest {
            ReplyDest::Net => self.push_net_cqe(cqe),
            ReplyDest::Tls => self.push_tls_cqe(cqe),
            ReplyDest::Worker(w) => self.push_worker_cqe(w, cqe),
        }
    }

    fn alloc_worker_req_id(&mut self) -> u64 {
        let seq = (self.next_worker_req_seq & ((1u64 << 60) - 1)).max(1);
        self.next_worker_req_seq = seq.wrapping_add(1).max(1);
        WORKER_SYS_REQ_BIT | seq
    }

    fn reap_expired_reqs(&mut self, now_ms: u64) {
        for id in [ActorId::Counter, ActorId::CoreRaft, ActorId::MiniNeon] {
            let slot = self.actor_slot(id);
            if slot.resetting && now_ms >= slot.reset_deadline_ms {
                uprintln!(
                    "{TAG}: FAIL {} reset quiesce timed out (blkd unresponsive) -- exiting loudly",
                    id.name()
                );
                user::exit(1);
            }
        }
        // Egress watchdog: if `tlsd` drops or stalls an outbound S3 request beyond
        // `EGRESS_WATCHDOG_MS`, synthesize `EgressDone(status=0)` so stateful actors never wedge.
        let mut expired_egress = [(ActorId::Counter, 0u64); MAX_INFLIGHT_EGRESS];
        let mut expired_egress_len = 0usize;
        for slot in &mut self.inflight_egress {
            if slot.is_some_and(|eg| now_ms >= eg.deadline_ms)
                && let Some(eg) = slot.take()
            {
                expired_egress[expired_egress_len] = (eg.actor, eg.actor_io_id);
                expired_egress_len += 1;
            }
        }
        for &(actor, actor_io_id) in &expired_egress[..expired_egress_len] {
            if !self.actor_slot(actor).resetting
                && let Some(in_len) = encode_egress_done(&mut self.scratch.in_buf, actor_io_id, 0, b"")
            {
                self.step_and_dispatch(actor, in_len);
            }
        }

        for id in [ActorId::Counter, ActorId::CoreRaft, ActorId::MiniNeon] {
            if self.actor_slot(id).resetting {
                continue;
            }
            if matches!(id, ActorId::CoreRaft | ActorId::MiniNeon) {
                // Never reset resident stateful actors (`core-raft` / `mini-neon`) just because
                // an individual request timed out during a minority partition or slow S3 round trip!
                let msg: &[u8] = if id == ActorId::CoreRaft {
                    b"raft timeout\n"
                } else {
                    b"pg timeout\n"
                };
                for i in 0..MAX_ACTIVE_REQS {
                    if self.active_reqs[i]
                        .is_some_and(|r| r.actor == id && now_ms >= r.deadline_ms)
                        && let Some(req) = self.active_reqs[i].take()
                    {
                        self.release_do_lock_ref(req.unlock_do_lock);
                        self.expired_raft_reqs[self.expired_raft_cursor] = req.req_id;
                        self.expired_raft_cursor =
                            (self.expired_raft_cursor + 1) % EXPIRED_RAFT_RING_CAP;
                        self.push_reply_cqe(
                            req.dest,
                            make_dest_err_cqe(
                                req.dest,
                                req.orig_req_id,
                                504,
                                msg,
                                CMD_ERR_TIMEOUT,
                            ),
                        );
                    }
                }
            } else if self
                .active_reqs
                .iter()
                .any(|s| s.is_some_and(|r| r.actor == id && now_ms >= r.deadline_ms))
            {
                self.abort_and_begin_reset(id, "ReqTimeout", b"actor timeout\n");
            }
        }
    }

    fn is_quiesced_for_upgrade(&self) -> bool {
        self.active_reqs
            .iter()
            .all(|s| s.is_none_or(|r| r.actor != ActorId::Counter))
            && self.inflight_ios.iter().all(Option::is_none)
            && self.counter.orphaned_io_ids.iter().all(Option::is_none)
            && self.core_raft.orphaned_io_ids.iter().all(Option::is_none)
            && self.mini_neon.orphaned_io_ids.iter().all(Option::is_none)
            && !self.any_resetting()
    }

    fn next_io_id(&mut self) -> u64 {
        let id = self.next_host_io_id;
        self.next_host_io_id = self.next_host_io_id.wrapping_add(1).max(1);
        id
    }

    /// Abort one actor's Store, fail ONLY that actor's tracked HTTP requests with 500, and enter
    /// per-actor **reset quiesce** so the fresh Store never runs while orphaned Writes are in flight.
    fn abort_and_begin_reset(&mut self, actor: ActorId, reason: &str, body: &[u8]) {
        uprintln!("{TAG}: Wasm actor aborted ({reason}) -- resetting Store");
        self.actor_slot_mut(actor).inst = None;

        for i in 0..MAX_ACTIVE_REQS {
            if self.active_reqs[i].is_some_and(|r| r.actor == actor)
                && let Some(req) = self.active_reqs[i].take()
            {
                self.release_do_lock_ref(req.unlock_do_lock);
                self.push_reply_cqe(
                    req.dest,
                    make_dest_err_cqe(req.dest, req.orig_req_id, 500, body, CMD_ERR_IO),
                );
            }
        }
        let mut orphaned = [None; BLK_RING_CAP];
        let mut n = 0;
        for slot in &mut self.inflight_ios {
            if slot.is_some_and(|io| io.actor == actor)
                && let Some(io) = slot.take()
            {
                orphaned[n] = Some(io.host_io_id);
                n += 1;
            }
        }
        for slot in &mut self.inflight_egress {
            if slot.is_some_and(|eg| eg.actor == actor) {
                *slot = None;
            }
        }
        let deadline = user::clock_ms().saturating_add(REQ_TIMEOUT_MS);
        let a = self.actor_slot_mut(actor);
        for id in orphaned.into_iter().flatten() {
            if let Some(dst) = a.orphaned_io_ids.iter_mut().find(|o| o.is_none()) {
                *dst = Some(id);
            }
        }
        a.consecutive_blk_steps = 0;
        a.resetting = true;
        a.reset_deadline_ms = deadline;
        self.try_finish_reset(actor);
    }

    fn try_finish_reset(&mut self, actor: ActorId) {
        let ready = {
            let a = self.actor_slot(actor);
            a.resetting && a.orphaned_io_ids.iter().all(Option::is_none)
        };
        if ready {
            let res = match actor {
                ActorId::Counter => self.counter.reinstantiate(&self.engine),
                ActorId::CoreRaft => self.core_raft.reinstantiate(&self.engine),
                ActorId::MiniNeon => self.mini_neon.reinstantiate(&self.engine),
            };
            if res.is_err() {
                uprintln!("{TAG}: FAIL {} actor reset after abort -- exiting loudly", actor.name());
                user::exit(1);
            }
            self.actor_slot_mut(actor).resetting = false;
            // Replay cached ClusterCfg immediately into a fresh CoreRaft Store so a reset can
            // never fall back to standalone 1-node Leader defaults (split-brain defense).
            if actor == ActorId::CoreRaft
                && let Some((node_id, cluster_size)) = self.cluster_cfg
                && let Some(in_len) =
                    encode_cluster_cfg(&mut self.scratch.in_buf, node_id, cluster_size)
            {
                self.step_and_dispatch(ActorId::CoreRaft, in_len);
            } else if actor == ActorId::MiniNeon
                && let Some(in_len) =
                    encode_disk_cfg(&mut self.scratch.in_buf, self.mini_neon_blocks)
            {
                self.step_and_dispatch(ActorId::MiniNeon, in_len);
            }
        }
    }

    fn free_blk_slots(&self) -> usize {
        let inflight = self.inflight_ios.iter().filter(|s| s.is_some()).count();
        let orphaned = self.counter.orphaned_io_count()
            + self.core_raft.orphaned_io_count()
            + self.mini_neon.orphaned_io_count();
        BLK_RING_CAP.saturating_sub(inflight + orphaned)
    }

    fn free_egress_slots(&self) -> usize {
        self.inflight_egress.iter().filter(|s| s.is_none()).count()
    }

    fn submit_blk(
        &mut self,
        actor: ActorId,
        actor_io_id: u64,
        kind: BlkIoKind,
        rel_lba: u64,
        use_blk_tmp: bool,
    ) -> bool {
        if (kind != BlkIoKind::Flush && rel_lba >= self.actor_lba_len(actor))
            || self.free_blk_slots() == 0
        {
            return false;
        }
        let blkd_lba = if kind == BlkIoKind::Flush {
            0
        } else {
            actor.lba_base() + rel_lba
        };
        let Some(slot_idx) = self.inflight_ios.iter().position(Option::is_none) else {
            return false;
        };
        let host_io_id = self.next_io_id();

        let op = match kind {
            BlkIoKind::Read => BLK_OP_READ,
            BlkIoKind::Write => BLK_OP_WRITE,
            BlkIoKind::Flush => BLK_OP_FLUSH,
        };
        let mut sqe = BlkSqe::new(host_io_id, blkd_lba, op);
        if use_blk_tmp {
            sqe.data.copy_from_slice(&self.scratch.blk_tmp);
        }
        match self.blk_sq.try_push(sqe) {
            Ok(()) => {}
            Err(RingErr::Full | RingErr::TooLarge) => return false,
            Err(RingErr::CorruptPeer) => {
                uprintln!("{TAG}: FAIL blkd SQ ring corrupt -- exiting loudly");
                user::exit(1);
            }
        }
        self.inflight_ios[slot_idx] = Some(InFlightIo {
            actor,
            host_io_id,
            actor_io_id,
            kind,
        });
        self.blk_pushed = true;
        true
    }

    fn handle_admin_upgrade(
        &mut self,
        req_id: u64,
        target: Release,
        blk_cq: &mut Consumer<BlkCqe, BLK_RING_CAP>,
    ) {
        if !self.is_quiesced_for_upgrade() {
            self.push_tls_cqe(make_cqe(req_id, 409, b"upgrade busy\n"));
            return;
        }
        let prev = self.counter.release;
        match self.counter.prepare_upgrade(&self.engine, target) {
            Ok((cand_mod, cand_inst, new_swaps)) => {
                // Commit A/B ping-pong superblock + Flush before swapping live actor.
                let Some(next_seq) = self.superblock_seq.checked_add(1) else {
                    self.push_tls_cqe(make_cqe(req_id, 500, b"superblock seq overflow\n"));
                    return;
                };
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
                let write_cqe = match sync_blk_op(
                    &mut self.blk_sq,
                    blk_cq,
                    w_id,
                    BLK_OP_WRITE,
                    target_lba,
                    Some(&block),
                ) {
                    Ok(c) => c,
                    Err(e) => {
                        // A timed-out or fatal write may still land on disk; never claim clean rollback.
                        uprintln!("{TAG}: FAIL superblock write error ({e}) -- exiting loudly");
                        user::exit(1);
                    }
                };
                if write_cqe.status != 0 {
                    uprintln!(
                        "{TAG}: hot-upgrade to {} rejected (superblock write error) -- rolled back to {}",
                        target.name(),
                        prev.name()
                    );
                    self.push_tls_cqe(make_cqe(req_id, 500, b"superblock error\n"));
                    return;
                }

                // Write succeeded on the alternate slot; if Flush fails, do NOT claim a clean
                // rollback while `next_seq` may sit on disk -- fail loudly instead.
                let flush_ok = match sync_blk_op(&mut self.blk_sq, blk_cq, f_id, BLK_OP_FLUSH, 0, None) {
                    Ok(c) => c.status == 0,
                    Err(_) => false,
                };
                if !flush_ok {
                    uprintln!(
                        "{TAG}: FAIL superblock flush failed after write (seq={next_seq}) -- exiting loudly"
                    );
                    user::exit(1);
                }

                self.superblock_seq = next_seq;
                self.counter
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
                    #[cfg(feature = "test-hooks")]
                    Release::V3Broken => b"upgraded to v3\n",
                };
                self.push_tls_cqe(make_cqe(req_id, 200, body));
            }
            Err(_) => {
                uprintln!(
                    "{TAG}: hot-upgrade to {} rejected -- rolled back to {} (state preserved)",
                    target.name(),
                    prev.name()
                );
                let body: &[u8] = match prev {
                    Release::V1 => b"upgrade rolled back to v1\n",
                    Release::V2 => b"upgrade rolled back to v2\n",
                    #[cfg(feature = "test-hooks")]
                    Release::V3Broken => b"upgrade rolled back to v3\n",
                };
                self.push_tls_cqe(make_cqe(req_id, 500, body));
            }
        }
    }

    /// Step `actor` with `self.scratch.in_buf[..in_len]` and atomically validate + dispatch commands.
    /// Drains any synthetically rejected egress completions iteratively (zero stack recursion).
    fn step_and_dispatch(&mut self, actor: ActorId, initial_in_len: usize) {
        self.step_and_dispatch_req(actor, initial_in_len, None);
    }

    fn step_and_dispatch_req(
        &mut self,
        actor: ActorId,
        initial_in_len: usize,
        trigger_req: Option<(u64, u64, ReplyDest)>,
    ) {
        let mut pending_rejected = [0u64; NET_RING_CAP];
        let mut pending_head = 0usize;
        let mut pending_tail = 0usize;
        let mut next_in_len = Some(initial_in_len);
        let mut cur_trigger = trigger_req;

        while let Some(in_len) = next_in_len {
            let step_res = match actor {
                ActorId::Counter => self
                    .counter
                    .inst
                    .as_mut()
                    .ok_or(StepError::Host)
                    .and_then(|i| i.step(&self.scratch.in_buf[..in_len], &mut self.scratch.out_buf)),
                ActorId::CoreRaft => self
                    .core_raft
                    .inst
                    .as_mut()
                    .ok_or(StepError::Host)
                    .and_then(|i| i.step(&self.scratch.in_buf[..in_len], &mut self.scratch.out_buf)),
                ActorId::MiniNeon => self
                    .mini_neon
                    .inst
                    .as_mut()
                    .ok_or(StepError::Host)
                    .and_then(|i| i.step(&self.scratch.in_buf[..in_len], &mut self.scratch.out_buf)),
            };

            let out_len = match step_res {
                Ok(n) => n,
                Err(StepError::Trap(trap)) => {
                    let name = match trap {
                        Some(Trap::OutOfFuel) => "OutOfFuel",
                        Some(Trap::UnreachableCodeReached) => "UnreachableCodeReached",
                        _ => "Trap",
                    };
                    self.abort_and_begin_reset(actor, name, b"wasm trap\n");
                    return;
                }
                Err(StepError::CopyOutOfFuel) => {
                    self.abort_and_begin_reset(actor, "CopyOutOfFuel", b"copy fuel\n");
                    return;
                }
                Err(StepError::InputTooLarge) => {
                    if let Some((req_id, orig_req_id, dest)) = cur_trigger.take() {
                        let _ = self.untrack_req(actor, req_id);
                        self.push_reply_cqe(
                            dest,
                            make_dest_err_cqe(
                                dest,
                                orig_req_id,
                                413,
                                b"payload too large\n",
                                CMD_ERR_IO,
                            ),
                        );
                    } else {
                        self.abort_and_begin_reset(actor, "InputTooLarge", b"payload too large\n");
                    }
                    return;
                }
                Err(StepError::Bounds) => {
                    self.abort_and_begin_reset(actor, "Bounds", b"wasm bounds\n");
                    return;
                }
                Err(StepError::Host) => {
                    self.abort_and_begin_reset(actor, "HostErr", b"wasm host err\n");
                    return;
                }
            };
            cur_trigger = None;

            // Pass 1: Read-only semantic validation over the entire batch before ANY side effect
            // (zero partial block writes, zero cross-actor LBA escape, zero forged/duplicate replies).
            let Some(iter) = CmdBatchIter::new(&self.scratch.out_buf[..out_len]) else {
                self.abort_and_begin_reset(actor, "BadCmd", b"bad actor cmd\n");
                return;
            };
            let free_blk_slots = self.free_blk_slots();
            let used_blk_sq = match self.blk_sq.used_slots() {
                Ok(u) => u,
                Err(_) => {
                    uprintln!("{TAG}: FAIL blkd SQ ring corrupt -- exiting loudly");
                    user::exit(1);
                }
            };
            let free_blk_sq = BLK_RING_CAP.saturating_sub(used_blk_sq);
            let max_blk_cmds = free_blk_slots.min(free_blk_sq);
            let used_tls_cq = match self.tls_cq.used_slots() {
                Ok(u) => u,
                Err(_) => {
                    uprintln!("{TAG}: FAIL tlsd CQ ring corrupt -- exiting loudly");
                    user::exit(1);
                }
            };
            let free_tls_egress = self
                .free_egress_slots()
                .min(NET_RING_CAP.saturating_sub(used_tls_cq.saturating_add(2)));
            let max_lba = self.actor_lba_len(actor);
            let mut blk_cmds = 0usize;
            let mut seen_replies = [0u64; NET_RING_CAP];
            let mut seen_reply_len = 0usize;

            for cmd in iter {
                match cmd {
                    ActorCmd::BlockRead { lba, .. } | ActorCmd::BlockWrite { lba, .. } => {
                        if lba >= max_lba {
                            self.abort_and_begin_reset(actor, "BadLba", b"bad lba\n");
                            return;
                        }
                        blk_cmds += 1;
                        if blk_cmds > max_blk_cmds {
                            self.abort_and_begin_reset(actor, "BlkQueueFull", b"blk queue full\n");
                            return;
                        }
                    }
                    ActorCmd::BlockFlush { .. } => {
                        blk_cmds += 1;
                        if blk_cmds > max_blk_cmds {
                            self.abort_and_begin_reset(actor, "BlkQueueFull", b"blk queue full\n");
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
                            self.abort_and_begin_reset(actor, "BadStatus", b"bad status\n");
                            return;
                        }
                        let tracked_dest = self
                            .active_reqs
                            .iter()
                            .flatten()
                            .find(|r| r.actor == actor && r.req_id == req_id)
                            .map(|r| r.dest);
                        let is_tracked = tracked_dest.is_some();
                        let max_body = if actor == ActorId::MiniNeon
                            && matches!(tracked_dest, Some(ReplyDest::Worker(_)))
                        {
                            MAX_USER_EGRESS_RESP_BYTES
                        } else {
                            MAX_HTTP_BODY_LEN
                        };
                        if body.len() > max_body {
                            self.abort_and_begin_reset(actor, "BodyTooLarge", b"body too large\n");
                            return;
                        }
                        let is_dup = seen_replies[..seen_reply_len].contains(&req_id);
                        // For `CoreRaft`/`MiniNeon`, allow dropping late replies ONLY for req_ids
                        // that genuinely timed out in `expired_raft_reqs`.
                        let untracked_ok = matches!(actor, ActorId::CoreRaft | ActorId::MiniNeon)
                            && req_id != 0
                            && self.expired_raft_reqs.contains(&req_id);
                        if (!is_tracked && !untracked_ok)
                            || is_dup
                            || seen_reply_len >= NET_RING_CAP
                        {
                            self.abort_and_begin_reset(actor, "BadReqId", b"bad req id\n");
                            return;
                        }
                        seen_replies[seen_reply_len] = req_id;
                        seen_reply_len += 1;
                    }
                    ActorCmd::SendPeer { to, payload } => {
                        // Only `core-raft` holds peer-network send authority; `counter` cannot send RPCs.
                        if actor != ActorId::CoreRaft
                            || !(1..=3).contains(&to)
                            || payload.len() > MAX_PEER_MSG_LEN
                        {
                            self.abort_and_begin_reset(actor, "BadCmd", b"bad actor cmd\n");
                            return;
                        }
                    }
                    ActorCmd::EgressHttp {
                        target_id,
                        method,
                        path,
                        body,
                        ..
                    } => {
                        // Capability-gated egress: ONLY `core-raft` and `mini-neon` hold `EGRESS_TARGET_S3`.
                        if !matches!(actor, ActorId::CoreRaft | ActorId::MiniNeon)
                            || target_id != EGRESS_TARGET_S3
                            || !matches!(method, b"GET" | b"PUT" | b"DELETE")
                            || path.is_empty()
                            || path[0] != b'/'
                            || path.len() > MAX_EGRESS_PATH_LEN
                            || body.len() > MAX_EGRESS_BODY_LEN
                        {
                            self.abort_and_begin_reset(actor, "BadCmd", b"bad actor cmd\n");
                            return;
                        }
                        // Transient egress saturation is handled fail-closed in Pass 2 by delivering
                        // `EgressDone(status=0)` instead of resetting stateful actors.
                    }
                    ActorCmd::UserCap { .. }
                    | ActorCmd::ReplyHttpV2 { .. }
                    | ActorCmd::ReplyDo { .. } => {
                        self.abort_and_begin_reset(actor, "BadCmd", b"bad actor cmd\n");
                        return;
                    }
                }
            }

            // Pass 2: Execute validated commands atomically.
            let mut sent_egress = 0usize;
            let now_ms = user::clock_ms();
            let count = u16::from_le_bytes([self.scratch.out_buf[0], self.scratch.out_buf[1]]);
            let mut pos = 2usize;
            for _ in 0..count {
                let Some((range, next_pos)) =
                    alakir_os_abi::next_cmd_batch_range(&self.scratch.out_buf[..out_len], pos)
                else {
                    self.abort_and_begin_reset(actor, "BadCmd", b"bad actor cmd\n");
                    return;
                };
                pos = next_pos;

                let cmd = match alakir_os_abi::decode_cmd(&self.scratch.out_buf[range]) {
                    Some(c) => c,
                    None => {
                        self.abort_and_begin_reset(actor, "BadCmd", b"bad actor cmd\n");
                        return;
                    }
                };

                match cmd {
                    ActorCmd::BlockRead { io_id, lba } => {
                        if !self.submit_blk(actor, io_id, BlkIoKind::Read, lba, false) {
                            self.abort_and_begin_reset(actor, "BlkQueueFull", b"blk queue full\n");
                            return;
                        }
                    }
                    ActorCmd::BlockWrite { io_id, lba, data } => {
                        self.scratch.blk_tmp.copy_from_slice(data);
                        if !self.submit_blk(actor, io_id, BlkIoKind::Write, lba, true) {
                            self.abort_and_begin_reset(actor, "BlkQueueFull", b"blk queue full\n");
                            return;
                        }
                    }
                    ActorCmd::BlockFlush { io_id } => {
                        if !self.submit_blk(actor, io_id, BlkIoKind::Flush, 0, false) {
                            self.abort_and_begin_reset(actor, "BlkQueueFull", b"blk queue full\n");
                            return;
                        }
                    }
                    ActorCmd::ReplyHttp {
                        req_id,
                        status,
                        body,
                    } => {
                        let mut cqe = make_cqe(0, status, body);
                        if let Some(tracked) = self.untrack_req(actor, req_id) {
                            self.actor_slot_mut(actor).consecutive_blk_steps = 0;
                            cqe.req_id = tracked.orig_req_id;
                            self.push_reply_cqe(tracked.dest, cqe);
                        } else if matches!(actor, ActorId::CoreRaft | ActorId::MiniNeon) {
                            // Drop late reply for an individually timed-out stateful actor request cleanly.
                            for slot in &mut self.expired_raft_reqs {
                                if *slot == req_id {
                                    *slot = 0;
                                    break;
                                }
                            }
                        }
                    }
                    ActorCmd::SendPeer { to, payload } => {
                        let cqe = make_cqe(to, TLS_WASM_CQE_PEER, payload);
                        self.try_push_peer_cqe(cqe);
                    }
                    ActorCmd::EgressHttp {
                        io_id,
                        target_id,
                        method,
                        path,
                        body,
                    } => {
                        if sent_egress >= free_tls_egress {
                            if pending_tail < pending_rejected.len() {
                                pending_rejected[pending_tail] = io_id;
                                pending_tail += 1;
                            }
                            continue;
                        }
                        let Some(slot_idx) = self.inflight_egress.iter().position(Option::is_none)
                        else {
                            if pending_tail < pending_rejected.len() {
                                pending_rejected[pending_tail] = io_id;
                                pending_tail += 1;
                            }
                            continue;
                        };
                        let Some(wlen) = encode_egress_wire(
                            &mut self.scratch.egress_wire,
                            target_id,
                            method,
                            path,
                            body,
                        ) else {
                            self.abort_and_begin_reset(actor, "BadCmd", b"bad actor cmd\n");
                            return;
                        };
                        let host_io_id = self.next_io_id();
                        self.inflight_egress[slot_idx] = Some(InFlightEgress {
                            actor,
                            host_io_id,
                            actor_io_id: io_id,
                            deadline_ms: now_ms.saturating_add(EGRESS_WATCHDOG_MS),
                        });
                        sent_egress += 1;
                        let cqe = make_cqe(
                            host_io_id,
                            TLS_WASM_CQE_EGRESS,
                            &self.scratch.egress_wire[..wlen],
                        );
                        self.push_tls_cqe(cqe);
                    }
                    ActorCmd::UserCap { .. }
                    | ActorCmd::ReplyHttpV2 { .. }
                    | ActorCmd::ReplyDo { .. } => {
                        self.abort_and_begin_reset(actor, "BadCmd", b"bad actor cmd\n");
                        return;
                    }
                }
            }

            // Prepare next iterative synthetic `EgressDone(status=0)` if any egress was rejected.
            next_in_len = None;
            while pending_head < pending_tail {
                let io_id = pending_rejected[pending_head];
                pending_head += 1;
                if let Some(len) = encode_egress_done(&mut self.scratch.in_buf, io_id, 0, b"") {
                    next_in_len = Some(len);
                    break;
                }
            }
        }
        // Reset per-wave block-turn counter once all of this actor's block I/Os have drained so
        // 3-node Raft followers replicating >64 peer entries never trip `TooManyTurns`.
        if self.actor_inflight_empty(actor) {
            self.actor_slot_mut(actor).consecutive_blk_steps = 0;
        }
    }

    fn deliver_raft_tick(&mut self, now_ms: u64) {
        if self.core_raft.resetting {
            return;
        }
        self.last_raft_tick_ms = now_ms;
        if let Some(in_len) = encode_tick_input(&mut self.scratch.in_buf, now_ms) {
            self.step_and_dispatch(ActorId::CoreRaft, in_len);
        }
    }

    fn deliver_mini_neon_tick(&mut self, now_ms: u64) {
        if self.mini_neon.resetting {
            return;
        }
        self.last_neon_tick_ms = now_ms;
        if let Some(in_len) = encode_tick_input(&mut self.scratch.in_buf, now_ms) {
            self.step_and_dispatch(ActorId::MiniNeon, in_len);
        }
    }

    fn on_blk_cqe(&mut self, cqe: &BlkCqe) {
        // First check if this CQE finishes an orphaned I/O for a resetting actor.
        for id in [ActorId::Counter, ActorId::CoreRaft, ActorId::MiniNeon] {
            let matched = if let Some(slot) = self
                .actor_slot_mut(id)
                .orphaned_io_ids
                .iter_mut()
                .find(|o| **o == Some(cqe.io_id))
            {
                *slot = None;
                true
            } else {
                false
            };
            if matched {
                self.try_finish_reset(id);
                return;
            }
        }

        let Some(idx) = self
            .inflight_ios
            .iter()
            .position(|s| s.is_some_and(|io| io.host_io_id == cqe.io_id))
        else {
            return;
        };
        let io = self.inflight_ios[idx].take().unwrap();
        let actor = io.actor;
        let ok = cqe.status == 0;

        let steps = {
            let a = self.actor_slot_mut(actor);
            a.consecutive_blk_steps = a.consecutive_blk_steps.saturating_add(1);
            a.consecutive_blk_steps
        };
        if steps > self.actor_max_blk_steps(actor) {
            self.abort_and_begin_reset(actor, "TooManyTurns", b"too many turns\n");
            return;
        }

        let encoded = match io.kind {
            BlkIoKind::Read => {
                encode_blk_read_done(&mut self.scratch.in_buf, io.actor_io_id, ok, &cqe.data)
            }
            BlkIoKind::Write => encode_blk_status_done(
                &mut self.scratch.in_buf,
                TAG_IN_BLK_WRITE_DONE,
                io.actor_io_id,
                ok,
            ),
            BlkIoKind::Flush => encode_blk_status_done(
                &mut self.scratch.in_buf,
                TAG_IN_BLK_FLUSH_DONE,
                io.actor_io_id,
                ok,
            ),
        };
        let Some(in_len) = encoded else {
            self.abort_and_begin_reset(actor, "EncodeErr", b"encode err\n");
            return;
        };
        self.step_and_dispatch(actor, in_len);
    }

    /// Handle mTLS-authenticated control/peer frames arriving strictly over `SHM_TLS_WASM` from `tlsd`.
    /// `netd` has ZERO capability to map `SHM_TLS_WASM`, enforcing a hardware MMU trust boundary.
    fn on_tls_sqe(
        &mut self,
        req_id: u64,
        data: &[u8],
        blk_cq: &mut Consumer<BlkCqe, BLK_RING_CAP>,
        now_ms: u64,
    ) {
        let req_len = data.len();
        if !(1..=MAX_NET_IPC_REQ_LEN).contains(&req_len) {
            if req_id != 0 {
                self.push_tls_cqe(make_cqe(req_id, 400, b"bad ipc\n"));
            }
            return;
        }

        // Peer Raft RPCs, ClusterCfg, and S3 EgressDone arrive exclusively over `SHM_TLS_WASM`.
        if data[0] == TAG_IN_CLUSTER_CFG {
            if self.cluster_cfg.is_none()
                && let Some(ActorInput::ClusterCfg {
                    node_id,
                    cluster_size,
                }) = decode_input(data)
            {
                self.cluster_cfg = Some((node_id, cluster_size));
                if !self.core_raft.resetting && req_len <= self.scratch.in_buf.len() {
                    self.scratch.in_buf[..req_len].copy_from_slice(data);
                    self.step_and_dispatch(ActorId::CoreRaft, req_len);
                }
            }
            return;
        }
        if data[0] == TAG_IN_PEER_MSG {
            if !self.core_raft.resetting && req_len <= self.scratch.in_buf.len() {
                self.scratch.in_buf[..req_len].copy_from_slice(data);
                self.step_and_dispatch(ActorId::CoreRaft, req_len);
            }
            return;
        }
        if data[0] == TAG_IN_EGRESS_DONE {
            if let Some(ActorInput::EgressDone {
                io_id: host_io_id,
                status,
                body,
            }) = decode_input(data)
                && let Some(idx) = self
                    .inflight_egress
                    .iter()
                    .position(|s| s.is_some_and(|eg| eg.host_io_id == host_io_id))
            {
                let eg = self.inflight_egress[idx].take().unwrap();
                if !self.actor_slot(eg.actor).resetting {
                    // Fail-closed synthetic status=0 if S3 reply exceeds guest `in_buf` capacity
                    // so the actor never stalls waiting for a dropped `EgressDone`.
                    let in_len = encode_egress_done(
                        &mut self.scratch.in_buf,
                        eg.actor_io_id,
                        status,
                        body,
                    )
                    .or_else(|| {
                        encode_egress_done(&mut self.scratch.in_buf, eg.actor_io_id, 0, b"")
                    });
                    if let Some(in_len) = in_len {
                        self.step_and_dispatch(eg.actor, in_len);
                    }
                }
            }
            return;
        }

        let Some((method, path, body)) = decode_http_wire(data) else {
            self.push_tls_cqe(make_cqe(req_id, 400, b"bad ipc\n"));
            return;
        };
        if (req_id & WORKER_SYS_REQ_BIT) != 0 {
            self.push_tls_cqe(make_cqe(req_id, 400, b"bad req id\n"));
            return;
        }

        // Authenticated internal AppFloor control plane (`/_internal/app-floor/<app>` & `/_internal/app-floors`):
        // ONLY accepted when tagged with `INTERNAL_WASM_REQ_BIT` by `tlsd` itself (external `:8443`
        // `admin.pem` sessions have `conn_id < 1<<62` and MUST NEVER mutate AppFloor directly!).
        if path.starts_with(b"/_internal/") {
            let valid_internal = path == b"/_internal/app-floors"
                || path.starts_with(b"/_internal/app-floor/");
            if (req_id & INTERNAL_WASM_REQ_BIT) == 0 || !valid_internal {
                self.push_tls_cqe(make_cqe(req_id, 403, b"forbidden\n"));
                return;
            }
            self.dispatch_http_to_actor(
                ActorId::CoreRaft,
                req_id,
                method,
                path,
                body,
                now_ms,
                true,
            );
            return;
        }
        // Authenticated mTLS Admin control plane (`admin.alakir.internal` verified by `tlsd`).
        if path.starts_with(b"/admin/pg/") {
            self.dispatch_http_to_actor(
                ActorId::MiniNeon,
                req_id,
                method,
                path,
                body,
                now_ms,
                true,
            );
            return;
        }
        if method == b"POST" && path == b"/admin/upgrade/v2" {
            self.handle_admin_upgrade(req_id, Release::V2, blk_cq);
            return;
        }
        if method == b"POST" && path == b"/admin/upgrade/v1" {
            self.handle_admin_upgrade(req_id, Release::V1, blk_cq);
            return;
        }
        #[cfg(feature = "test-hooks")]
        if method == b"POST" && path == b"/admin/upgrade/v3" {
            self.handle_admin_upgrade(req_id, Release::V3Broken, blk_cq);
            return;
        }
        if method == b"GET" && path == b"/admin/status" {
            let body: &[u8] = match self.counter.release {
                Release::V1 => b"release=v1\n",
                Release::V2 => b"release=v2\n",
                #[cfg(feature = "test-hooks")]
                Release::V3Broken => b"release=v3\n",
            };
            self.push_tls_cqe(make_cqe(req_id, 200, body));
            return;
        }
        self.push_tls_cqe(make_cqe(req_id, 404, b"not found\n"));
    }

    /// Handle untrusted public HTTP frames arriving over `SHM_NET_WASM` from `netd`.
    /// Structurally rejects `ClusterCfg`, `PeerMsg`, `EgressDone`, and all `/admin/*` control routes.
    fn on_net_sqe(&mut self, req_id: u64, data: &[u8], now_ms: u64) {
        let req_len = data.len();
        if (req_id & WORKER_SYS_REQ_BIT) != 0 {
            if req_id != 0 {
                self.push_net_cqe(make_cqe(req_id, 400, b"bad req id\n"));
            }
            return;
        }
        if !(5..=MAX_NET_IPC_REQ_LEN).contains(&req_len) {
            if req_id != 0 {
                self.push_net_cqe(make_cqe(req_id, 400, b"bad ipc\n"));
            }
            return;
        }
        if data[0] == TAG_IN_CLUSTER_CFG
            || data[0] == TAG_IN_PEER_MSG
            || data[0] == TAG_IN_EGRESS_DONE
        {
            if req_id != 0 {
                self.push_net_cqe(make_cqe(req_id, 403, b"forbidden\n"));
            }
            return;
        }
        if data[0] == TAG_IN_PG_QUERY {
            let Some((branch, sql)) = decode_pg_wire(data) else {
                self.push_net_cqe(make_cqe(req_id, 400, b"bad pg ipc\n"));
                return;
            };
            if self.mini_neon.resetting {
                self.push_net_cqe(make_cqe(req_id, 503, b"pg resetting\n"));
                return;
            }
            if !self.track_req(ActorId::MiniNeon, req_id, req_id, now_ms, ReplyDest::Net) {
                self.push_net_cqe(make_cqe(req_id, 503, b"busy\n"));
                return;
            }
            let Some(in_len) = encode_pg_input(&mut self.scratch.in_buf, req_id, branch, sql)
            else {
                let _ = self.untrack_req(ActorId::MiniNeon, req_id);
                self.push_net_cqe(make_cqe(req_id, 413, b"query too large\n"));
                return;
            };
            self.step_and_dispatch_req(
                ActorId::MiniNeon,
                in_len,
                Some((req_id, req_id, ReplyDest::Net)),
            );
            return;
        }
        if (req_id & INTERNAL_WASM_REQ_BIT) != 0 {
            self.push_net_cqe(make_cqe(req_id, 400, b"bad req id\n"));
            return;
        }
        let Some((method, path, body)) = decode_http_wire(data) else {
            self.push_net_cqe(make_cqe(req_id, 400, b"bad ipc\n"));
            return;
        };

        // Public untrusted HTTP (`:8080`) MUST NEVER reach privileged `/pg/*`, `/admin/*`, or `/_internal/*`.
        if path.starts_with(b"/pg/")
            || path.starts_with(b"/admin/")
            || path.starts_with(b"/_internal/")
        {
            self.push_net_cqe(make_cqe(req_id, 403, b"forbidden\n"));
            return;
        }

        let target = if path.starts_with(b"/raft/") {
            ActorId::CoreRaft
        } else {
            ActorId::Counter
        };
        self.dispatch_http_to_actor(target, req_id, method, path, body, now_ms, false);
    }

    /// Handle capability-authorized `caps.db` & `caps.dos` state RPCs from isolated
    /// `wasm-worker-{0,1}` over `SHM_SYS_WORKER{0,1}`, routing strictly to `mini-neon`
    /// and enforcing per-key exclusive DO write locks across SMP workers.
    fn on_worker_sqe(&mut self, w: usize, cap_req_id: u64, data: &[u8], now_ms: u64) {
        let Some(req) = decode_worker_sys_req(data) else {
            self.push_worker_cqe(w, make_cqe(cap_req_id, 0, &[CMD_ERR_CAP_DENIED]));
            return;
        };
        self.expire_do_locks(now_ms);

        // `DoUnlock` releases a per-key write lock directly in `wasm-sys` without stepping `mini-neon`.
        if let WorkerSysReq::DoUnlock { full_key } = req {
            for slot in &mut self.do_locks {
                if slot
                    .as_ref()
                    .is_some_and(|l| l.worker_id == w && l.key.as_slice() == full_key)
                {
                    *slot = None;
                }
            }
            self.push_worker_cqe(w, make_cqe(cap_req_id, 200, b""));
            return;
        }

        if self.mini_neon.resetting {
            self.push_worker_cqe(w, make_cqe(cap_req_id, 0, &[CMD_ERR_IO]));
            return;
        }

        // Per-key exclusive lock acquisition (`DoGet { lock_rw: true }`) or release-on-commit (`DoPut`).
        let mut acquired_lock: Option<(u8, u64)> = None;
        let mut unlock_on_complete: Option<(u8, u64)> = None;
        match req {
            WorkerSysReq::DoGet {
                full_key,
                lock_rw: true,
            } => {
                if let Some(existing) = self
                    .do_locks
                    .iter_mut()
                    .flatten()
                    .find(|l| l.key.as_slice() == full_key)
                {
                    if existing.worker_id != w {
                        self.push_worker_cqe(w, make_cqe(cap_req_id, 423, b"do locked"));
                        return;
                    }
                    existing.expires_ms = now_ms.saturating_add(DO_LOCK_TTL_MS);
                } else {
                    let Some(free_idx) = self.do_locks.iter().position(Option::is_none) else {
                        self.push_worker_cqe(w, make_cqe(cap_req_id, 423, b"do lock busy"));
                        return;
                    };
                    let mut owned_key = Vec::new();
                    if owned_key.try_reserve_exact(full_key.len()).is_err() {
                        self.push_worker_cqe(w, make_cqe(cap_req_id, 0, &[CMD_ERR_IO]));
                        return;
                    }
                    owned_key.extend_from_slice(full_key);
                    let gen_id = self.next_do_lock_gen;
                    self.next_do_lock_gen = self.next_do_lock_gen.wrapping_add(1).max(1);
                    self.do_locks[free_idx] = Some(DoKeyLock {
                        key: owned_key,
                        worker_id: w,
                        gen_id,
                        expires_ms: now_ms.saturating_add(DO_LOCK_TTL_MS),
                    });
                    acquired_lock = Some((free_idx as u8, gen_id));
                }
            }
            WorkerSysReq::DoPut { full_key, .. } => {
                for (i, slot) in self.do_locks.iter().enumerate() {
                    if let Some(l) = slot.as_ref()
                        && l.key.as_slice() == full_key
                    {
                        if l.worker_id != w {
                            self.push_worker_cqe(w, make_cqe(cap_req_id, 409, b"do lock conflict"));
                            return;
                        }
                        unlock_on_complete = Some((i as u8, l.gen_id));
                        break;
                    }
                }
            }
            _ => {}
        }

        let internal_id = self.alloc_worker_req_id();
        let dest = ReplyDest::Worker(w);
        if !self.track_req_with_unlock(
            ActorId::MiniNeon,
            internal_id,
            cap_req_id,
            now_ms,
            dest,
            unlock_on_complete,
        ) {
            self.release_do_lock_ref(acquired_lock);
            self.release_do_lock_ref(unlock_on_complete);
            self.push_worker_cqe(w, make_cqe(cap_req_id, 0, &[CMD_ERR_IO]));
            return;
        }
        let encoded = match req {
            WorkerSysReq::QueryDb {
                timeline,
                sql,
                max_rows,
                scope_col,
                scope_val,
            } => encode_user_db_query_input(
                &mut self.scratch.in_buf,
                internal_id,
                timeline,
                sql,
                max_rows,
                scope_col,
                scope_val,
            ),
            WorkerSysReq::DoGet { full_key, .. } => encode_do_state_op_input(
                &mut self.scratch.in_buf,
                internal_id,
                DO_STATE_OP_GET,
                full_key,
                0,
                b"",
            ),
            WorkerSysReq::DoPut {
                full_key,
                expected_ver,
                state,
            } => encode_do_state_op_input(
                &mut self.scratch.in_buf,
                internal_id,
                DO_STATE_OP_PUT,
                full_key,
                expected_ver,
                state,
            ),
            WorkerSysReq::DoUnlock { .. } => None,
        };
        let Some(in_len) = encoded else {
            let _ = self.untrack_req(ActorId::MiniNeon, internal_id);
            self.release_do_lock_ref(acquired_lock);
            self.push_worker_cqe(w, make_cqe(cap_req_id, 0, &[CMD_ERR_IO]));
            return;
        };
        self.step_and_dispatch_req(
            ActorId::MiniNeon,
            in_len,
            Some((internal_id, cap_req_id, dest)),
        );
        scrub_bytes(&mut self.scratch.in_buf[..in_len]);
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_http_to_actor(
        &mut self,
        actor: ActorId,
        req_id: u64,
        method: &[u8],
        path: &[u8],
        body: &[u8],
        now_ms: u64,
        reply_to_tls: bool,
    ) {
        let dest = if reply_to_tls {
            ReplyDest::Tls
        } else {
            ReplyDest::Net
        };
        let resetting_msg: &[u8] = match actor {
            ActorId::CoreRaft => b"raft resetting\n",
            ActorId::MiniNeon => b"pg resetting\n",
            ActorId::Counter => b"busy\n",
        };
        if self.actor_slot(actor).resetting {
            self.push_reply_cqe(dest, make_cqe(req_id, 503, resetting_msg));
            return;
        }
        // Keep `core-raft`'s logical clock fresh to the millisecond before lease/KV/AppFloor ops.
        if actor == ActorId::CoreRaft && now_ms > self.last_raft_tick_ms {
            self.deliver_raft_tick(now_ms);
            if self.core_raft.resetting {
                self.push_reply_cqe(dest, make_cqe(req_id, 503, resetting_msg));
                return;
            }
        }
        if !self.track_req(actor, req_id, req_id, now_ms, dest) {
            self.push_reply_cqe(dest, make_cqe(req_id, 503, b"busy\n"));
            return;
        }
        let Some(in_len) = encode_http_input(&mut self.scratch.in_buf, req_id, method, path, body)
        else {
            let _ = self.untrack_req(actor, req_id);
            self.push_reply_cqe(dest, make_cqe(req_id, 413, b"payload too large\n"));
            return;
        };
        self.step_and_dispatch_req(actor, in_len, Some((req_id, req_id, dest)));
    }
}

/// Startup negative self-check: verify `blkd` rejects sync IPC from `WASM_BLK_BADGE` (`Perm`),
/// query probed dynamic VirtIO-Blk capacity (`BLK_OP_CAPACITY`), verify out-of-bounds Read/Write
/// (`wasm_blocks` & `u64::MAX`) over `WasmBlkChannel`, then recover latest committed release.
fn init_storage_and_recover_release(
    blk_sq: &mut Producer<BlkSqe, BLK_RING_CAP>,
    blk_cq: &mut Consumer<BlkCqe, BLK_RING_CAP>,
) -> Result<(Release, u64, u32, u64), SysError> {
    let sync_reply = user::ipc_call(WASM_CAP_BLK_EP, [1, 0, 0, 0])?;
    if SysError::from_raw(sync_reply[0] as i64) != Err(SysError::Perm) {
        uprintln!("{TAG}: FAIL blkd accepted sync ipc_call from wasm-sys badge");
        return Err(SysError::Fault);
    }

    let mut id = 1u64;
    let cap_cqe = sync_blk_op(blk_sq, blk_cq, id, BLK_OP_CAPACITY, 0, None)?;
    id += 1;
    if cap_cqe.status != 0 {
        uprintln!("{TAG}: FAIL blkd capacity query failed");
        return Err(SysError::Io);
    }
    let wasm_blocks = u64::from_le_bytes(cap_cqe.data[0..8].try_into().unwrap());
    if wasm_blocks < WASM_TOTAL_BLOCKS {
        uprintln!("{TAG}: FAIL probed disk capacity too small ({wasm_blocks} < {WASM_TOTAL_BLOCKS})");
        return Err(SysError::Io);
    }

    for lba in [wasm_blocks, u64::MAX] {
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
    if cqe_a.status != 0 || cqe_b.status != 0 {
        uprintln!("{TAG}: FAIL A/B superblock read failed");
        return Err(SysError::Io);
    }
    let sb_a = ReleaseSuperblock::decode(&cqe_a.data);
    let sb_b = ReleaseSuperblock::decode(&cqe_b.data);

    if let Some(sb) = ReleaseSuperblock::pick_latest(sb_a, sb_b) {
        let Some(rel) = Release::from_id(sb.release_id) else {
            uprintln!("{TAG}: FAIL unknown committed release_id={} in superblock", sb.release_id);
            return Err(SysError::Io);
        };
        return Ok((rel, sb.seq, sb.hot_swaps, wasm_blocks));
    }
    Ok((Release::V1, 0, 0, wasm_blocks))
}

fn run() -> Result<(), SysError> {
    // Full 32-slot zero-MMIO self-check, empty slots 11..32 check, + DMA/Root denial checks.
    user::verify_cap_hygiene(
        TAG,
        11,
        true,
        VirtAddr(0x0050_0000),
        VirtAddr(0x0350_0000),
        VirtAddr(0x0070_0000),
    )?;

    let net_chan = user::map_shared_typed::<NetWasmChannel>(WASM_CAP_SHM_NET, SHM_NET_VA)?;
    let (mut net_sq, net_cq) = unsafe { NetWasmChannel::split_server(net_chan) };

    let tls_chan = user::map_shared_typed::<NetWasmChannel>(WASM_CAP_SHM_TLS, SHM_TLS_VA)?;
    let (mut tls_sq, tls_cq) = unsafe { NetWasmChannel::split_server(tls_chan) };

    let blk_chan = user::map_shared_typed::<WasmBlkChannel>(WASM_CAP_SHM_BLK, SHM_BLK_VA)?;
    let (mut blk_sq, mut blk_cq) = unsafe { WasmBlkChannel::split_client(blk_chan) };

    let w0_chan = user::map_shared_typed::<NetWasmChannel>(WASM_CAP_SHM_W0, SHM_W0_VA)?;
    let (w0_sq, w0_cq) = unsafe { NetWasmChannel::split_server(w0_chan) };
    let w1_chan = user::map_shared_typed::<NetWasmChannel>(WASM_CAP_SHM_W1, SHM_W1_VA)?;
    let (w1_sq, w1_cq) = unsafe { NetWasmChannel::split_server(w1_chan) };
    let mut worker_sq: [NetSqConsumer; WORKER_COUNT] = [w0_sq, w1_sq];

    let (boot_release, boot_seq, boot_swaps, wasm_blocks) =
        init_storage_and_recover_release(&mut blk_sq, &mut blk_cq)?;
    let mini_neon_blocks = wasm_blocks
        .saturating_sub(WASM_MINI_NEON_LBA_BASE)
        .max(WASM_MINI_NEON_BLOCKS);

    let engine = build_engine()?;
    let counter = ActorSlot::new(
        &engine,
        ActorId::Counter,
        boot_release,
        boot_release.cwasm(),
        boot_swaps,
    )?;
    let core_raft = ActorSlot::new(
        &engine,
        ActorId::CoreRaft,
        Release::V1,
        CORE_RAFT_CWASM,
        0,
    )?;
    let mini_neon = ActorSlot::new(
        &engine,
        ActorId::MiniNeon,
        Release::V1,
        MINI_NEON_CWASM,
        0,
    )?;
    let scratch = Scratch::new();
    let mut ipc_buf = alloc::vec![0u8; NET_SLAB_BYTES].into_boxed_slice();

    let mut disp = Dispatcher {
        engine,
        counter,
        core_raft,
        mini_neon,
        scratch,
        net_cq,
        tls_cq,
        worker_cq: [w0_cq, w1_cq],
        pending_net_cqes: VecDeque::new(),
        pending_tls_cqes: VecDeque::new(),
        pending_worker_cqes: [VecDeque::new(), VecDeque::new()],
        worker_pushed: [false; WORKER_COUNT],
        worker_dead: [false; WORKER_COUNT],
        next_worker_req_seq: 1,
        do_locks: core::array::from_fn(|_| None),
        next_do_lock_gen: 1,
        blk_sq,
        active_reqs: [None; MAX_ACTIVE_REQS],
        inflight_ios: [None; BLK_RING_CAP],
        inflight_egress: [None; MAX_INFLIGHT_EGRESS],
        next_host_io_id: 100,
        blk_pushed: false,
        tls_pushed: false,
        net_pushed: false,
        last_raft_tick_ms: 0,
        last_neon_tick_ms: 0,
        superblock_seq: boot_seq,
        mini_neon_blocks,
        cluster_cfg: None,
        expired_raft_reqs: [0; EXPIRED_RAFT_RING_CAP],
        expired_raft_cursor: 0,
    };

    // Inform `mini-neon` of the host-probed block region size BEFORE boot recovery starts.
    if let Some(in_len) = encode_disk_cfg(&mut disp.scratch.in_buf, disp.mini_neon_blocks) {
        disp.step_and_dispatch(ActorId::MiniNeon, in_len);
    }

    uprintln!(
        "{TAG}: wasmtime pulley64 ready in ring 3 (release={}, seq={}, swaps={}, disk_blocks={}, neon_blocks={}, actors=counter+core-raft+mini-neon, zero MMIO, cap_checks=ok, async-rings+mtls)",
        boot_release.name(),
        boot_seq,
        boot_swaps,
        wasm_blocks,
        mini_neon_blocks
    );

    loop {
        let mut did_work = disp.flush_pending_cqes();
        let mut backpressured =
            !disp.pending_net_cqes.is_empty() || !disp.pending_tls_cqes.is_empty();
        let now_ms = user::clock_ms();
        disp.reap_expired_reqs(now_ms);

        // 1. Drain completed async block I/Os from `blkd` CQ ring.
        for _ in 0..BLK_RING_CAP {
            let cqe = match blk_cq.try_pop() {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(_) => {
                    uprintln!("{TAG}: FAIL blkd CQ ring corrupt -- exiting loudly");
                    return Err(SysError::Fault);
                }
            };
            did_work = true;
            disp.on_blk_cqe(&cqe);
        }

        // 2. Periodic Raft tick (every 50 ms) & Mini-Neon watchdog tick (every 250 ms).
        if now_ms >= disp.last_raft_tick_ms.saturating_add(RAFT_TICK_INTERVAL_MS)
            && !disp.core_raft.resetting
            && disp.actor_inflight_empty(ActorId::CoreRaft)
        {
            did_work = true;
            disp.deliver_raft_tick(now_ms);
        }
        if now_ms >= disp.last_neon_tick_ms.saturating_add(MINI_NEON_TICK_INTERVAL_MS)
            && !disp.mini_neon.resetting
        {
            did_work = true;
            disp.deliver_mini_neon_tick(now_ms);
        }

        // 3a. Drain mTLS-authenticated control & peer Raft frames from `tlsd` (`SHM_TLS_WASM`).
        if !disp.any_resetting() {
            for _ in 0..NET_RING_CAP {
                if disp.any_resetting() {
                    break;
                }
                let used_tls_cq = match disp.tls_cq.used_slots() {
                    Ok(u) => u,
                    Err(_) => {
                        uprintln!("{TAG}: FAIL tlsd CQ ring corrupt -- exiting loudly");
                        return Err(SysError::Fault);
                    }
                };
                if !disp.pending_tls_cqes.is_empty()
                    || used_tls_cq + disp.active_tls_req_count() >= NET_RING_CAP
                {
                    backpressured = true;
                    break;
                }
                let (req_id, plen) = match tls_sq.try_recv(&mut ipc_buf) {
                    Ok(Some(v)) => v,
                    Ok(None) => break,
                    Err(_) => {
                        uprintln!("{TAG}: FAIL tlsd SQ ring corrupt -- exiting loudly");
                        return Err(SysError::Fault);
                    }
                };
                did_work = true;
                disp.on_tls_sqe(req_id, &ipc_buf[..plen], &mut blk_cq, now_ms);
            }
        }

        // 3b. Drain untrusted public HTTP requests from `netd` (`SHM_NET_WASM`)
        //     only while `net_cq` has guaranteed reserved room for every active request + 1.
        if !disp.any_resetting() {
            for _ in 0..NET_RING_CAP {
                if disp.any_resetting() {
                    break;
                }
                let has_room = match disp.can_accept_net_req() {
                    Ok(ok) => ok,
                    Err(_) => {
                        uprintln!("{TAG}: FAIL netd CQ ring corrupt -- exiting loudly");
                        return Err(SysError::Fault);
                    }
                };
                if !has_room {
                    backpressured = true;
                    break;
                }
                let (req_id, plen) = match net_sq.try_recv(&mut ipc_buf) {
                    Ok(Some(v)) => v,
                    Ok(None) => break,
                    Err(_) => {
                        uprintln!("{TAG}: FAIL netd SQ ring corrupt -- exiting loudly");
                        return Err(SysError::Fault);
                    }
                };
                did_work = true;
                disp.on_net_sqe(req_id, &ipc_buf[..plen], now_ms);
            }
        }

        // 3c. Drain capability-authorized `caps.db` & `caps.dos` state RPCs from isolated
        //     `wasm-worker-{0,1}` (`SHM_SYS_WORKER{0,1}`).
        if !disp.mini_neon.resetting {
            for (w, sq) in worker_sq.iter_mut().enumerate() {
                if disp.worker_dead[w] {
                    continue;
                }
                for _ in 0..NET_RING_CAP {
                    if disp.mini_neon.resetting {
                        break;
                    }
                    let has_room = match disp.can_accept_worker_req(w) {
                        Ok(ok) => ok,
                        Err(_) => {
                            uprintln!("{TAG}: quarantining corrupt wasm-worker-{w} sys CQ ring");
                            disp.worker_dead[w] = true;
                            disp.release_worker_do_locks(w);
                            break;
                        }
                    };
                    if !has_room {
                        backpressured = true;
                        break;
                    }
                    let (cap_req_id, plen) = match sq.try_recv(&mut ipc_buf) {
                        Ok(Some(v)) => v,
                        Ok(None) => break,
                        Err(_) => {
                            uprintln!("{TAG}: quarantining corrupt wasm-worker-{w} sys SQ ring");
                            disp.worker_dead[w] = true;
                            disp.release_worker_do_locks(w);
                            break;
                        }
                    };
                    did_work = true;
                    disp.on_worker_sqe(w, cap_req_id, &ipc_buf[..plen], now_ms);
                    scrub_bytes(&mut ipc_buf[..plen]);
                }
            }
        }

        // 4. Batch-notify `blkd`, `tlsd`, and `wasm-worker-{0,1}` once if any SQEs/CQEs were enqueued.
        if disp.blk_pushed {
            disp.blk_pushed = false;
            if let Err(e) = user::notify(WASM_CAP_BLK_EP) {
                uprintln!("{TAG}: FAIL blkd notify error {e} -- exiting loudly");
                return Err(e);
            }
        }
        if disp.tls_pushed {
            disp.tls_pushed = false;
            if let Err(e) = user::notify(WASM_CAP_TLS_EP) {
                uprintln!("{TAG}: FAIL tlsd notify error {e} -- exiting loudly");
                return Err(e);
            }
        }
        if disp.net_pushed {
            disp.net_pushed = false;
            let _ = user::notify(WASM_CAP_NET_EP);
        }
        for (w, ep) in [WASM_CAP_WORKER0_EP, WASM_CAP_WORKER1_EP].into_iter().enumerate() {
            if disp.worker_pushed[w] {
                disp.worker_pushed[w] = false;
                if !disp.worker_dead[w] && user::notify(ep).is_err() {
                    disp.worker_dead[w] = true;
                }
            }
        }

        // 5. Sleep in `ipc_recv` ONLY when completely idle (no active requests, no reset quiesce,
        //    and not backpressured on CQ), so `REQ_TIMEOUT_MS` and CQ drains stay live.
        if !did_work {
            if disp.any_resetting() || backpressured || disp.has_active_reqs() {
                if disp.any_resetting() && let Err(e) = user::notify(WASM_CAP_BLK_EP) {
                    uprintln!("{TAG}: FAIL blkd died during reset quiesce ({e}) -- exiting loudly");
                    return Err(e);
                }
                user::yield_now();
                continue;
            }
            let (badge, words) = user::ipc_recv(WASM_CAP_EP)?;
            if badge == NOTIFY_BADGE {
                let _mask = words[0]
                    & (NETD_WASM_BADGE.0
                        | BLKD_WASM_BADGE.0
                        | TLSD_WASM_BADGE.0
                        | WORKER0_WASM_BADGE.0
                        | WORKER1_WASM_BADGE.0);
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
