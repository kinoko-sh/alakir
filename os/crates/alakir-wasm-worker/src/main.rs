#![no_std]
#![no_main]

//! Isolated multi-core Ring-3 EL0 user-Wasm worker runtime (`alakir-wasm-worker`).
//!
//! Security & Isolation Model:
//! - Spawned as `WORKER_COUNT` completely separate EL0 processes (`wasm-worker-0`, `wasm-worker-1`)
//!   with separate `TTBR0_EL1` page tables, scheduled across all physical SMP cores by EL1 GICv3.
//! - Holds ZERO MMIO, ZERO DMA, ZERO `#blk` WAL, and ZERO private key capabilities.
//! - Maps `DeployShm` strictly `ReadOnly` (`PagePerm::UserRo`, self-verified on boot via
//!   `SYS_GETRANDOM` -> `SysError::Fault`), copies deploy bundles via volatile seqlock reads into
//!   a pre-allocated private staging buffer (zero TOCTOU, zero per-deploy heap churn), enforces
//!   monotonic `version > existing.version` anti-downgrade, and independently verifies the Ed25519
//!   signature against `deploy.pub` BEFORE calling `unsafe { Module::deserialize(...) }`.
//! - Uses a 2-phase commit protocol (`PREPARE` -> `COMMIT` | `ABORT`) so both workers converge on
//!   the exact same `(app, version)` set with zero split-brain on partial failure.
//! - Enforces fuel (`2_000_000`), linear memory (`512 KiB`), stack (`64 KiB`), zero host imports,
//!   and strict HTTP-reply-only `ActorCmd` filtering (forbidding block/peer/egress commands).

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use core::panic::PanicInfo;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering, fence};

use alakir_heap::El0Heap;
use alakir_os_abi::{
    ActorCmd, CmdBatchIter, MAX_ACTOR_IO_LEN, MAX_HTTP_BODY_LEN, decode_http_wire,
    encode_http_input, is_valid_app_name, parse_deploy_bundle,
};
use alakir_ring::{
    Consumer, DEPLOY_OP_ABORT, DEPLOY_OP_COMMIT, DEPLOY_OP_PREPARE, DEPLOY_SHM_APP_NAME_CAP,
    DEPLOY_SHM_MAX_BUNDLE, DeployShm, NET_PAYLOAD_BYTES, NET_RING_CAP, NetCqe, NetWasmChannel,
    Producer, RingErr, WorkerAckShm,
};
use alakir_syscall::{
    CapSlot, ElfId, MAX_CAPS, NOTIFY_BADGE, SysError, VirtAddr, WORKER_CAP_EP, WORKER_CAP_SHM_ACK,
    WORKER_CAP_SHM_DEPLOY, WORKER_CAP_SHM_NET, WORKER_CAP_TLS_EP, uprintln, user,
};
use alakir_tls_crypto::verify_deploy_signature;
use wasmtime::{
    Config, Engine, Instance, Memory, Module, Store, StoreLimits, StoreLimitsBuilder, Trap,
    TypedFunc,
};

#[global_allocator]
static HEAP: El0Heap<{ 6 * 1024 * 1024 }> = El0Heap::new();

static WASMTIME_TLS: AtomicPtr<u8> = AtomicPtr::new(ptr::null_mut());

// Safety: Each `alakir-wasm-worker` EL0 process is strictly single-threaded with no signal re-entrancy.
#[unsafe(no_mangle)]
pub extern "C" fn wasmtime_tls_get() -> *mut u8 {
    WASMTIME_TLS.load(Ordering::Relaxed)
}

#[unsafe(no_mangle)]
pub extern "C" fn wasmtime_tls_set(p: *mut u8) {
    WASMTIME_TLS.store(p, Ordering::Relaxed);
}

static DEPLOY_PUBKEY_RAW: &[u8] = include_bytes!(env!("ALAKIR_DEPLOY_PUB"));

const SHM_NET_VA: VirtAddr = VirtAddr(0x0300_0000);
const SHM_DEPLOY_VA: VirtAddr = VirtAddr(0x0310_0000);
const SHM_ACK_VA: VirtAddr = VirtAddr(0x0320_0000);

const MAX_USER_APPS: usize = 4;
const USER_STEP_FUEL: u64 = 2_000_000;
const USER_MAX_MEM_BYTES: usize = 512 * 1024; // 8 Wasm pages per user app

fn build_engine() -> Result<Engine, SysError> {
    let mut cfg = Config::new();
    cfg.target("pulley64").map_err(|_| SysError::Io)?;
    cfg.consume_fuel(true);
    cfg.signals_based_traps(false);
    cfg.memory_reservation(0);
    cfg.memory_reservation_for_growth(0);
    cfg.memory_guard_size(0);
    cfg.memory_init_cow(false);
    cfg.memory_may_move(true);
    cfg.wasm_multi_memory(false);
    cfg.max_wasm_stack(64 * 1024);
    Engine::new(&cfg).map_err(|_| SysError::Io)
}

enum StepErr {
    Trap(Option<Trap>),
    Bounds,
    Host,
}

struct WorkerInstance {
    store: Store<StoreLimits>,
    memory: Memory,
    alloc_fn: TypedFunc<u32, u32>,
    step_fn: TypedFunc<(u32, u32), u64>,
    health_fn: TypedFunc<(), u32>,
}

impl WorkerInstance {
    fn instantiate(engine: &Engine, module: &Module) -> Result<Self, SysError> {
        let limits = StoreLimitsBuilder::new()
            .memory_size(USER_MAX_MEM_BYTES)
            .memories(1)
            .tables(4)
            .table_elements(1024)
            .instances(1)
            .build();
        let mut store = Store::new(engine, limits);
        store.limiter(|l| l);
        store.set_fuel(USER_STEP_FUEL).map_err(|_| SysError::Io)?;

        // Zero host imports: user Wasm has zero ambient I/O.
        let instance = Instance::new(&mut store, module, &[]).map_err(|_| SysError::Io)?;
        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or(SysError::InvalidArg)?;
        let alloc_fn = instance
            .get_typed_func::<u32, u32>(&mut store, "alakir_alloc")
            .map_err(|_| SysError::InvalidArg)?;
        let step_fn = instance
            .get_typed_func::<(u32, u32), u64>(&mut store, "alakir_step")
            .map_err(|_| SysError::InvalidArg)?;
        let health_fn = instance
            .get_typed_func::<(), u32>(&mut store, "alakir_healthcheck")
            .map_err(|_| SysError::InvalidArg)?;
        Ok(Self {
            store,
            memory,
            alloc_fn,
            step_fn,
            health_fn,
        })
    }

    fn healthcheck(&mut self) -> Result<(), SysError> {
        self.store
            .set_fuel(USER_STEP_FUEL)
            .map_err(|_| SysError::Io)?;
        let ok = self
            .health_fn
            .call(&mut self.store, ())
            .map_err(|_| SysError::Fault)?;
        if ok == 1 { Ok(()) } else { Err(SysError::Fault) }
    }

    fn step(&mut self, in_buf: &[u8], out_buf: &mut [u8; MAX_ACTOR_IO_LEN]) -> Result<usize, StepErr> {
        self.store
            .set_fuel(USER_STEP_FUEL)
            .map_err(|_| StepErr::Host)?;
        let len_u32 = u32::try_from(in_buf.len()).map_err(|_| StepErr::Host)?;
        let in_ptr = self
            .alloc_fn
            .call(&mut self.store, len_u32)
            .map_err(|e| StepErr::Trap(e.downcast_ref::<Trap>().copied()))?;
        if in_ptr == 0 {
            return Err(StepErr::Bounds);
        }
        self.memory
            .write(&mut self.store, in_ptr as usize, in_buf)
            .map_err(|_| StepErr::Bounds)?;
        let packed = self
            .step_fn
            .call(&mut self.store, (in_ptr, len_u32))
            .map_err(|e| StepErr::Trap(e.downcast_ref::<Trap>().copied()))?;
        let out_ptr = (packed >> 32) as usize;
        let out_len = (packed & 0xFFFF_FFFF) as usize;
        if out_len > MAX_ACTOR_IO_LEN {
            return Err(StepErr::Bounds);
        }
        self.memory
            .read(&self.store, out_ptr, &mut out_buf[..out_len])
            .map_err(|_| StepErr::Bounds)?;
        Ok(out_len)
    }
}

struct AppSlot {
    version: u32,
    module: Module,
    /// `None` if re-instantiation after a trap failed (fails closed with 503; never reuses poisoned Store).
    inst: Option<WorkerInstance>,
}

struct StagedDeploy {
    prepare_seq: u64,
    app_name: String,
    slot: AppSlot,
}

fn make_cqe(req_id: u64, status: u16, body: &[u8]) -> NetCqe {
    let n = body.len().min(NET_PAYLOAD_BYTES);
    let mut cqe = NetCqe {
        req_id,
        status,
        len: n as u16,
        _pad: 0,
        data: [0u8; NET_PAYLOAD_BYTES],
    };
    cqe.data[..n].copy_from_slice(&body[..n]);
    cqe
}

fn split_worker_route(path: &[u8]) -> Option<(&[u8], &[u8])> {
    let rest = path.strip_prefix(b"/w/")?;
    match rest.iter().position(|&b| b == b'/' || b == b'?') {
        Some(pos) => {
            let app = &rest[..pos];
            let sub = &rest[pos..];
            (!app.is_empty()).then_some((app, sub))
        }
        None => (!rest.is_empty()).then_some((rest, b"/")),
    }
}

/// Volatile copy-once byte copy out of shared memory (never constructs `&[u8]` over SHM).
unsafe fn volatile_copy_from_shm(src: *const u8, dst: &mut [u8]) {
    for (i, slot) in dst.iter_mut().enumerate() {
        *slot = unsafe { ptr::read_volatile(src.add(i)) };
    }
}

/// Read a consistent even seqlock snapshot from `ReadOnly` `DeployShm` into caller-owned staging buffers.
/// Returns `Ok(Some((seq, op, app_len, bundle_len)))` if a new stable even `seq > last_seq` was captured,
/// `Ok(None)` if no new stable sequence is ready yet (or writer is mid-update).
fn try_read_deploy_seqlock(
    shm: *const DeployShm,
    last_seq: u64,
    name_buf: &mut [u8; DEPLOY_SHM_APP_NAME_CAP],
    bundle_buf: &mut [u8; DEPLOY_SHM_MAX_BUNDLE],
) -> Option<(u64, u32, usize, usize)> {
    for _ in 0..4 {
        let s1 = unsafe { (*shm).seq.load(Ordering::Acquire) };
        if s1 == last_seq || (s1 & 1) == 1 {
            return None;
        }
        let op = unsafe { ptr::read_volatile(&raw const (*shm).op) };
        let app_len = unsafe { ptr::read_volatile(&raw const (*shm).app_len) } as usize;
        let bundle_len = unsafe { ptr::read_volatile(&raw const (*shm).bundle_len) } as usize;
        if op == DEPLOY_OP_PREPARE {
            if app_len == 0
                || app_len > DEPLOY_SHM_APP_NAME_CAP
                || bundle_len == 0
                || bundle_len > DEPLOY_SHM_MAX_BUNDLE
            {
                fence(Ordering::Acquire);
                let s2 = unsafe { (*shm).seq.load(Ordering::Relaxed) };
                if s1 != s2 {
                    continue;
                }
                return Some((s1, op, 0, 0));
            }
            unsafe {
                volatile_copy_from_shm(
                    (&raw const (*shm).app_name).cast::<u8>(),
                    &mut name_buf[..app_len],
                );
                volatile_copy_from_shm(
                    (&raw const (*shm).bundle).cast::<u8>(),
                    &mut bundle_buf[..bundle_len],
                );
            }
        }
        fence(Ordering::Acquire);
        let s2 = unsafe { (*shm).seq.load(Ordering::Relaxed) };
        if s1 == s2 {
            return Some((s1, op, app_len, bundle_len));
        }
    }
    None
}

fn run(worker_id: u64) -> Result<(), SysError> {
    // Full 32-slot capability hygiene self-check: ZERO MMIO/DMA/Root/#blk/keys; slots 5..32 empty.
    for slot in 0..(MAX_CAPS as u64) {
        user::expect_err(
            user::map_mmio(CapSlot(slot), VirtAddr(0x0400_0000)),
            SysError::Perm,
            "EL0[wasm-worker]",
            "map_mmio",
        )?;
        if slot >= 5 {
            user::expect_err(
                user::map_shared(CapSlot(slot), VirtAddr(0x0340_0000)),
                SysError::Perm,
                "EL0[wasm-worker]",
                "empty slot map_shared",
            )?;
            user::expect_err(
                user::ipc_call(CapSlot(slot), [0; 4]),
                SysError::Perm,
                "EL0[wasm-worker]",
                "empty slot ipc_call",
            )?;
        }
    }
    user::expect_err(
        user::alloc_dma(1, VirtAddr(0x0410_0000)),
        SysError::Perm,
        "EL0[wasm-worker]",
        "alloc_dma",
    )?;
    user::expect_err(
        user::spawn(ElfId::Init, 0),
        SysError::Perm,
        "EL0[wasm-worker]",
        "spawn",
    )?;
    user::expect_err(
        user::new_shared(1, CapSlot(6)),
        SysError::Perm,
        "EL0[wasm-worker]",
        "new_shared",
    )?;

    let deploy_pubkey: [u8; 32] = DEPLOY_PUBKEY_RAW
        .try_into()
        .map_err(|_| SysError::InvalidArg)?;

    let shm_net = user::map_shared(WORKER_CAP_SHM_NET, SHM_NET_VA)?;
    if shm_net.len() < core::mem::size_of::<NetWasmChannel>() {
        return Err(SysError::NoMem);
    }
    let shm_dep = user::map_shared(WORKER_CAP_SHM_DEPLOY, SHM_DEPLOY_VA)?;
    if shm_dep.len() < core::mem::size_of::<DeployShm>() {
        return Err(SysError::NoMem);
    }
    // Verify EL1 genuinely mapped `DeployShm` as `PagePerm::UserRo` (SYS_GETRANDOM requires writable RAM).
    user::expect_err(
        user::getrandom_raw(SHM_DEPLOY_VA, 16),
        SysError::Fault,
        "EL0[wasm-worker]",
        "deploy shm UserRo check",
    )?;
    let shm_ack = user::map_shared(WORKER_CAP_SHM_ACK, SHM_ACK_VA)?;
    if shm_ack.len() < core::mem::size_of::<WorkerAckShm>() {
        return Err(SysError::NoMem);
    }

    let net_ch = shm_net.as_ptr().cast::<NetWasmChannel>();
    let mut net_sq = unsafe { Consumer::new(&raw const (*net_ch).sq) };
    let mut net_cq = unsafe { Producer::new(&raw const (*net_ch).cq) };
    let deploy_shm = shm_dep.as_ptr().cast::<DeployShm>();
    let ack_ptr = shm_ack.as_ptr().cast::<WorkerAckShm>();
    unsafe {
        (*ack_ptr).worker_id.store(worker_id as u32, Ordering::Relaxed);
    }

    let engine = build_engine()?;
    let mut apps: BTreeMap<String, AppSlot> = BTreeMap::new();
    let mut staged: Option<StagedDeploy> = None;
    let mut last_deploy_seq = 0u64;
    let mut in_buf = Box::new([0u8; MAX_ACTOR_IO_LEN]);
    let mut out_buf = Box::new([0u8; MAX_ACTOR_IO_LEN]);
    // Pre-allocated private deploy staging buffer (zero per-deploy 248 KiB heap allocation/fragmentation).
    let mut deploy_name_buf = [0u8; DEPLOY_SHM_APP_NAME_CAP];
    let mut deploy_bundle_buf = Box::new([0u8; DEPLOY_SHM_MAX_BUNDLE]);
    let mut pending_cqes: VecDeque<NetCqe> = VecDeque::new();

    uprintln!(
        "EL0[wasm-worker-{worker_id}]: ready in ring 3 (pulley64, Ed25519 verified deploy, zero MMIO, zero #blk)"
    );

    loop {
        let mut did_work = false;

        // 1. Check for a new 2-phase seqlock deploy command (`PREPARE` / `COMMIT` / `ABORT`).
        if let Some((cur_seq, op, app_len, bundle_len)) = try_read_deploy_seqlock(
            deploy_shm,
            last_deploy_seq,
            &mut deploy_name_buf,
            &mut deploy_bundle_buf,
        ) {
            last_deploy_seq = cur_seq;
            did_work = true;
            let ok = match op {
                DEPLOY_OP_PREPARE => {
                    staged = None;
                    if app_len == 0 || bundle_len == 0 {
                        false
                    } else {
                        match prepare_deploy(
                            worker_id,
                            &engine,
                            &deploy_pubkey,
                            &deploy_name_buf[..app_len],
                            &deploy_bundle_buf[..bundle_len],
                            &apps,
                        ) {
                            Some((app_name, slot)) => {
                                staged = Some(StagedDeploy {
                                    prepare_seq: cur_seq,
                                    app_name,
                                    slot,
                                });
                                true
                            }
                            None => false,
                        }
                    }
                }
                DEPLOY_OP_COMMIT => {
                    if let Some(st) = staged.take() {
                        let ver = st.slot.version;
                        let name = st.app_name;
                        apps.insert(name.clone(), st.slot);
                        uprintln!("EL0[wasm-worker-{worker_id}]: loaded user app '{name}' v{ver}");
                        let _ = st.prepare_seq;
                        true
                    } else {
                        false
                    }
                }
                DEPLOY_OP_ABORT => {
                    staged = None;
                    true
                }
                _ => false,
            };
            unsafe {
                (*ack_ptr)
                    .deployed_apps
                    .store(apps.len() as u32, Ordering::Relaxed);
                (*ack_ptr)
                    .ack_ok
                    .store(if ok { 1 } else { 0 }, Ordering::Relaxed);
                (*ack_ptr).ack_seq.store(cur_seq, Ordering::Release);
            }
            if let Err(e) = user::notify(WORKER_CAP_TLS_EP) {
                uprintln!("EL0[wasm-worker-{worker_id}]: FAIL tlsd notify {e}");
                return Err(e);
            }
        }

        // 2. Drain any queued CQEs back to `netd`.
        while let Some(cqe) = pending_cqes.pop_front() {
            match net_cq.try_push(cqe) {
                Ok(()) => did_work = true,
                Err(RingErr::Full) => {
                    pending_cqes.push_front(cqe);
                    break;
                }
                Err(RingErr::CorruptPeer) => {
                    uprintln!("EL0[wasm-worker-{worker_id}]: FAIL netd CQ corrupt");
                    return Err(SysError::Fault);
                }
            }
        }

        // 3. Process inbound HTTP requests routed to `/w/<app>[/<subpath>]`.
        for _ in 0..NET_RING_CAP {
            if pending_cqes.len() >= NET_RING_CAP {
                break;
            }
            let sqe = match net_sq.try_pop() {
                Ok(Some(s)) => s,
                Ok(None) => break,
                Err(_) => {
                    uprintln!("EL0[wasm-worker-{worker_id}]: FAIL netd SQ corrupt");
                    return Err(SysError::Fault);
                }
            };
            did_work = true;
            let cqe = dispatch_request(
                worker_id,
                &engine,
                &mut apps,
                ack_ptr,
                sqe.req_id,
                &sqe.data[..(sqe.len as usize).min(NET_PAYLOAD_BYTES)],
                &mut in_buf,
                &mut out_buf,
            );
            match net_cq.try_push(cqe) {
                Ok(()) => {}
                Err(RingErr::Full) => pending_cqes.push_back(cqe),
                Err(RingErr::CorruptPeer) => {
                    uprintln!("EL0[wasm-worker-{worker_id}]: FAIL netd CQ corrupt");
                    return Err(SysError::Fault);
                }
            }
        }

        if did_work {
            continue;
        }
        // Never sleep in `ipc_recv` while completed replies remain queued for `netd` (`netd`
        // drains `worker_cq` without notifying workers).
        if !pending_cqes.is_empty() {
            user::yield_now();
            continue;
        }
        // If `tlsd` is currently mid-seqlock write (`seq` odd), yield rather than sleep.
        if (unsafe { (*deploy_shm).seq.load(Ordering::Acquire) } & 1) == 1 {
            user::yield_now();
            continue;
        }

        // 4. Block cleanly in EL1 until `netd` or `tlsd` notifies us.
        //    Unconditionally reject ANY synchronous `ipc_call` (`badge != NOTIFY_BADGE`) with Perm!
        match user::ipc_recv(WORKER_CAP_EP) {
            Ok((badge, _words)) => {
                if badge != NOTIFY_BADGE {
                    let _ = user::ipc_reply([SysError::Perm.to_raw() as u64, 0, 0, 0]);
                }
            }
            Err(SysError::Fault) => {
                // No external senders left (system shutting down cleanly).
                return Ok(());
            }
            Err(e) => return Err(e),
        }
    }
}

fn prepare_deploy(
    worker_id: u64,
    engine: &Engine,
    pubkey: &[u8; 32],
    app_bytes: &[u8],
    local_bundle: &[u8],
    apps: &BTreeMap<String, AppSlot>,
) -> Option<(String, AppSlot)> {
    if !is_valid_app_name(app_bytes) {
        return None;
    }
    let app_name = core::str::from_utf8(app_bytes).ok()?;
    if !apps.contains_key(app_name) && apps.len() >= MAX_USER_APPS {
        return None;
    }

    let parsed = parse_deploy_bundle(local_bundle)?;
    // Anti-downgrade / replay protection: enforce strictly monotonic version per app!
    if let Some(existing) = apps.get(app_name)
        && parsed.version <= existing.version
    {
        uprintln!(
            "EL0[wasm-worker-{worker_id}]: rejected downgrade/replay for '{app_name}' (v{} <= v{})",
            parsed.version,
            existing.version
        );
        return None;
    }

    // Independent Ed25519 signature verification BEFORE calling `unsafe { Module::deserialize }`!
    if !verify_deploy_signature(pubkey, app_bytes, parsed.version, parsed.sig, parsed.cwasm) {
        uprintln!("EL0[wasm-worker-{worker_id}]: rejected unsigned/tampered deploy for '{app_name}'");
        return None;
    }

    // Safety: `parsed.cwasm` was cryptographically signed by the cluster's trusted Ed25519 deploy key
    // (`deploy.pub`) using matching `wasmtime =42.0.2` (`wasm-aot`) Pulley64 configuration.
    let module = match unsafe { Module::deserialize(engine, parsed.cwasm) } {
        Ok(m) => m,
        Err(_) => {
            uprintln!("EL0[wasm-worker-{worker_id}]: deploy '{app_name}' deserialize failed");
            return None;
        }
    };
    let mut inst = match WorkerInstance::instantiate(engine, &module) {
        Ok(i) => i,
        Err(e) => {
            uprintln!("EL0[wasm-worker-{worker_id}]: deploy '{app_name}' instantiate failed ({e})");
            return None;
        }
    };
    if inst.healthcheck().is_err() {
        uprintln!(
            "EL0[wasm-worker-{worker_id}]: deploy '{app_name}' v{} failed healthcheck -- rolled back",
            parsed.version
        );
        return None;
    }

    Some((
        String::from(app_name),
        AppSlot {
            version: parsed.version,
            module,
            inst: Some(inst),
        },
    ))
}

#[allow(clippy::too_many_arguments)]
fn dispatch_request(
    worker_id: u64,
    engine: &Engine,
    apps: &mut BTreeMap<String, AppSlot>,
    ack_ptr: *const WorkerAckShm,
    req_id: u64,
    wire: &[u8],
    in_buf: &mut [u8; MAX_ACTOR_IO_LEN],
    out_buf: &mut [u8; MAX_ACTOR_IO_LEN],
) -> NetCqe {
    let Some((method, path, body)) = decode_http_wire(wire) else {
        return make_cqe(req_id, 400, b"bad ipc\n");
    };
    let Some((app_bytes, subpath)) = split_worker_route(path) else {
        return make_cqe(req_id, 404, b"bad worker route\n");
    };
    let Ok(app_name) = core::str::from_utf8(app_bytes) else {
        return make_cqe(req_id, 400, b"bad app name\n");
    };
    let Some(slot) = apps.get_mut(app_name) else {
        return make_cqe(req_id, 404, b"app not deployed\n");
    };
    // Lazy recovery if a previous post-trap re-instantiation failed; never serve from a poisoned Store.
    if slot.inst.is_none() {
        match WorkerInstance::instantiate(engine, &slot.module) {
            Ok(fresh) => slot.inst = Some(fresh),
            Err(_) => return make_cqe(req_id, 503, b"worker unavailable\n"),
        }
    }

    let Some(in_len) = encode_http_input(in_buf, req_id, method, subpath, body) else {
        return make_cqe(req_id, 400, b"req too large\n");
    };

    unsafe {
        (*ack_ptr).reqs_served.fetch_add(1, Ordering::Relaxed);
    }
    let step_res = slot
        .inst
        .as_mut()
        .expect("inst checked Some")
        .step(&in_buf[..in_len], out_buf);
    match step_res {
        Ok(out_len) => {
            let Some(mut iter) = CmdBatchIter::new(&out_buf[..out_len]) else {
                reset_app(worker_id, engine, app_name, slot, ack_ptr, "BadCmd");
                return make_cqe(req_id, 500, b"worker bad cmd\n");
            };
            match (iter.next(), iter.next()) {
                (
                    Some(ActorCmd::ReplyHttp {
                        req_id: r_id,
                        status,
                        body: r_body,
                    }),
                    None,
                ) if r_id == req_id
                    && (200..=599).contains(&status)
                    && !((status == 204 || status == 304) && !r_body.is_empty())
                    && r_body.len() <= MAX_HTTP_BODY_LEN =>
                {
                    make_cqe(req_id, status, r_body)
                }
                _ => {
                    // User workers have ZERO block/peer/egress privileges; reject any non-ReplyHttp cmd!
                    reset_app(worker_id, engine, app_name, slot, ack_ptr, "ForbiddenCmd");
                    make_cqe(req_id, 500, b"worker bad cmd\n")
                }
            }
        }
        Err(StepErr::Trap(trap)) => {
            let reason = match trap {
                Some(Trap::OutOfFuel) => "OutOfFuel",
                Some(Trap::UnreachableCodeReached) => "Unreachable",
                _ => "Trap",
            };
            reset_app(worker_id, engine, app_name, slot, ack_ptr, reason);
            make_cqe(req_id, 500, b"worker trap\n")
        }
        Err(StepErr::Bounds) => {
            reset_app(worker_id, engine, app_name, slot, ack_ptr, "Bounds");
            make_cqe(req_id, 500, b"worker bounds\n")
        }
        Err(StepErr::Host) => {
            reset_app(worker_id, engine, app_name, slot, ack_ptr, "Host");
            make_cqe(req_id, 500, b"worker error\n")
        }
    }
}

fn reset_app(
    worker_id: u64,
    engine: &Engine,
    app_name: &str,
    slot: &mut AppSlot,
    ack_ptr: *const WorkerAckShm,
    reason: &str,
) {
    unsafe {
        (*ack_ptr).traps_total.fetch_add(1, Ordering::Relaxed);
    }
    uprintln!(
        "EL0[wasm-worker-{worker_id}]: app '{app_name}' v{} aborted ({reason}) -- resetting Store",
        slot.version
    );
    // Drop the old poisoned Store FIRST to reclaim linear memory before re-instantiating!
    slot.inst = None;
    if let Ok(fresh) = WorkerInstance::instantiate(engine, &slot.module) {
        slot.inst = Some(fresh);
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(worker_id: u64) -> ! {
    match run(worker_id) {
        Ok(()) => user::exit(0),
        Err(e) => {
            uprintln!("EL0[wasm-worker-{worker_id}]: fatal {e}");
            user::exit(1);
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    uprintln!("EL0[wasm-worker]: panic");
    user::exit(99);
}
