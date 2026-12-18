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
//!   monotonic `version` anti-downgrade & `ALKRAP01 -> ALKRWM01` non-downgrade, and independently
//!   verifies `pulley_abi_hash`, Ed25519 signature against `deploy.pub`, per-module SHA-256, and
//!   `validate_manifest` BEFORE calling `unsafe { Module::deserialize(...) }`.
//! - Uses a bound 2-phase commit protocol (`PREPARE` -> `COMMIT(target_seq, version)` | `ABORT`)
//!   with idempotent `StagedAction::Noop` for identical `(version, format, body_sha256)` redeploys.
//! - Instantiates every object in an `ALKRAP01` app into its OWN isolated Wasmtime `Store` with
//!   per-object `StoreLimits` (`max_memory_kib * 1024`), total-per-request fuel (`max_fuel`),
//!   zero host imports, strict `/w/<app>/<object>[/<subpath>]` routing, and deny-by-default
//!   multi-turn `ActorCmd::UserCap` -> `ActorInput::CmdErr` capability authorization.

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::panic::PanicInfo;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering, fence};

use alakir_app_manifest::{
    ObjectCaps, ObjectKind, ObjectLimits, parse_app_bundle, validate_manifest,
};
use alakir_heap::El0Heap;
use alakir_os_abi::{
    APP_BUNDLE_MAGIC, APP_FORMAT_AP01, APP_FORMAT_WM01, ActorCmd, CMD_ERR_CAP_DENIED,
    CMD_ERR_NOT_IMPLEMENTED, CmdBatchIter, MAX_ACTOR_IO_LEN, MAX_APP_MODULES, MAX_HTTP_BODY_LEN,
    OS_DEFAULT_TURNS, OS_MAX_APP_TOTAL_MEM_KIB, PULLEY_ABI_HASH, decode_http_wire,
    encode_cmd_err_input, encode_http_input, is_valid_app_name, parse_deploy_bundle,
};
use alakir_ring::{
    ACK_ERR_ABI, ACK_ERR_BUDGET, ACK_ERR_DOWNGRADE, ACK_ERR_HEALTHCHECK, ACK_ERR_LIMITS,
    ACK_ERR_PARSE, ACK_ERR_SIG, ACK_ERR_STALE_SEQ, ACK_ERR_STALE_VER, ACK_OK, Consumer,
    DEPLOY_OP_ABORT, DEPLOY_OP_COMMIT, DEPLOY_OP_PREPARE, DEPLOY_SHM_APP_NAME_CAP,
    DEPLOY_SHM_MAX_BUNDLE, DeployShm, MAX_WORKER_ACK_APPS, NET_PAYLOAD_BYTES, NET_RING_CAP, NetCqe,
    NetWasmChannel, Producer, RingErr, WorkerAckShm,
};
use alakir_syscall::{
    CapSlot, ElfId, MAX_CAPS, NOTIFY_BADGE, SysError, VirtAddr, WORKER_CAP_EP, WORKER_CAP_SHM_ACK,
    WORKER_CAP_SHM_DEPLOY, WORKER_CAP_SHM_NET, WORKER_CAP_TLS_EP, uprintln, user,
};
use alakir_tls_crypto::{sha256_bytes, verify_app_manifest, verify_deploy_signature};
use wasmtime::{
    Engine, Instance, Memory, Module, Store, StoreLimits, StoreLimitsBuilder, Trap, TypedFunc,
};

// 12 MiB `.bss` heap: comfortably fits 4 live 512 KiB apps + 1 staged 2PC candidate + per-Store
// 64 KiB Pulley stacks & `MallocMemory` growth headroom with zero kernel ELF filesz bloat.
#[global_allocator]
static HEAP: El0Heap<{ 12 * 1024 * 1024 }> = El0Heap::new();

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

const MAX_USER_APPS: usize = MAX_WORKER_ACK_APPS;
const USER_STEP_FUEL: u64 = 2_000_000;
const USER_MAX_MEM_KIB: u32 = 512;
const MAX_USER_CAPS_PER_BATCH: usize = 4;
const MAX_QUEUED_CMD_ERRS: usize = 16;

fn build_engine() -> Result<Engine, SysError> {
    let cfg = alakir_pulley_cfg::build_pulley_config().map_err(|_| SysError::Io)?;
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
    fn instantiate(
        engine: &Engine,
        module: &Module,
        max_memory_bytes: usize,
        init_fuel: u64,
        step_export: &str,
        health_export: &str,
    ) -> Result<Self, SysError> {
        let limits = StoreLimitsBuilder::new()
            .memory_size(max_memory_bytes)
            .memories(1)
            .tables(4)
            .table_elements(1024)
            .instances(1)
            .build();
        let mut store = Store::new(engine, limits);
        store.limiter(|l| l);
        store.set_fuel(init_fuel).map_err(|_| SysError::Io)?;

        // Zero host imports: user Wasm has zero ambient I/O.
        let instance = Instance::new(&mut store, module, &[]).map_err(|_| SysError::Io)?;
        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or(SysError::InvalidArg)?;
        let alloc_fn = instance
            .get_typed_func::<u32, u32>(&mut store, "alakir_alloc")
            .map_err(|_| SysError::InvalidArg)?;
        let step_fn = instance
            .get_typed_func::<(u32, u32), u64>(&mut store, step_export)
            .map_err(|_| SysError::InvalidArg)?;
        let health_fn = instance
            .get_typed_func::<(), u32>(&mut store, health_export)
            .map_err(|_| SysError::InvalidArg)?;
        Ok(Self {
            store,
            memory,
            alloc_fn,
            step_fn,
            health_fn,
        })
    }

    fn healthcheck(&mut self, fuel: u64) -> Result<(), SysError> {
        self.store.set_fuel(fuel).map_err(|_| SysError::Io)?;
        let ok = self
            .health_fn
            .call(&mut self.store, ())
            .map_err(|_| SysError::Fault)?;
        if ok == 1 { Ok(()) } else { Err(SysError::Fault) }
    }

    fn set_request_fuel(&mut self, fuel: u64) -> Result<(), StepErr> {
        self.store.set_fuel(fuel).map_err(|_| StepErr::Host)
    }

    /// Execute one turn without resetting fuel (fuel is a total per-request budget set on Turn 1).
    fn step_turn(
        &mut self,
        in_buf: &[u8],
        out_buf: &mut [u8; MAX_ACTOR_IO_LEN],
    ) -> Result<usize, StepErr> {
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

fn export_names(export: &str) -> (String, String) {
    if export.is_empty() {
        (
            String::from("alakir_step"),
            String::from("alakir_healthcheck"),
        )
    } else {
        (
            format!("alakir_step_{export}"),
            format!("alakir_healthcheck_{export}"),
        )
    }
}

struct LiveObject {
    name: String,
    kind: ObjectKind,
    module_idx: usize,
    export: String,
    limits: ObjectLimits,
    caps: ObjectCaps,
    /// `None` if re-instantiation after a trap failed (fails closed with 503; never reuses poisoned Store).
    inst: Option<WorkerInstance>,
}

impl LiveObject {
    fn instantiate_fresh(&mut self, engine: &Engine, modules: &[Module]) -> Result<(), SysError> {
        let module = modules.get(self.module_idx).ok_or(SysError::InvalidArg)?;
        let (step_name, health_name) = export_names(&self.export);
        let max_mem = (self.limits.max_memory_kib as usize).saturating_mul(1024);
        let inst = WorkerInstance::instantiate(
            engine,
            module,
            max_mem,
            self.limits.max_fuel,
            &step_name,
            &health_name,
        )?;
        self.inst = Some(inst);
        Ok(())
    }
}

struct AppSlot {
    version: u64,
    format: u8,
    body_sha256: [u8; 32],
    modules: Vec<Module>,
    objects: Vec<LiveObject>,
    reqs: u64,
    traps: u64,
}

enum StagedAction {
    Swap(AppSlot),
    Noop,
}

struct StagedDeploy {
    prepare_seq: u64,
    app_name: String,
    version: u64,
    action: StagedAction,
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

/// Split `/w/<app>[/<rest>]` -> `(app, rest_with_leading_slash_or_query)`.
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

/// Split `/<object>[/<subpath>]` -> `(object, subpath)`.
fn split_object_subroute(rest: &[u8]) -> Option<(&[u8], &[u8])> {
    let after_slash = rest.strip_prefix(b"/")?;
    if after_slash.is_empty() {
        return None;
    }
    match after_slash.iter().position(|&b| b == b'/' || b == b'?') {
        Some(pos) => {
            let obj = &after_slash[..pos];
            let sub = &after_slash[pos..];
            (!obj.is_empty()).then_some((obj, sub))
        }
        None => Some((after_slash, b"/")),
    }
}

/// Volatile copy-once byte copy out of shared memory (never constructs `&[u8]` over SHM).
unsafe fn volatile_copy_from_shm(src: *const u8, dst: &mut [u8]) {
    for (i, slot) in dst.iter_mut().enumerate() {
        *slot = unsafe { ptr::read_volatile(src.add(i)) };
    }
}

struct CapturedDeploy {
    seq: u64,
    op: u32,
    target_seq: u64,
    target_version: u64,
    app_len: usize,
    bundle_len: usize,
}

/// Read a consistent even seqlock snapshot from `ReadOnly` `DeployShm` into caller-owned staging buffers.
fn try_read_deploy_seqlock(
    shm: *const DeployShm,
    last_seq: u64,
    name_buf: &mut [u8; DEPLOY_SHM_APP_NAME_CAP],
    bundle_buf: &mut [u8; DEPLOY_SHM_MAX_BUNDLE],
) -> Option<CapturedDeploy> {
    for _ in 0..4 {
        let s1 = unsafe { (*shm).seq.load(Ordering::Acquire) };
        if s1 == last_seq || (s1 & 1) == 1 {
            return None;
        }
        let op = unsafe { ptr::read_volatile(&raw const (*shm).op) };
        let app_len = unsafe { ptr::read_volatile(&raw const (*shm).app_len) } as usize;
        let bundle_len = unsafe { ptr::read_volatile(&raw const (*shm).bundle_len) } as usize;
        let target_seq = unsafe { ptr::read_volatile(&raw const (*shm).target_seq) };
        let target_version = unsafe { ptr::read_volatile(&raw const (*shm).target_version) };

        let valid_name = (1..=DEPLOY_SHM_APP_NAME_CAP).contains(&app_len);
        if valid_name {
            unsafe {
                volatile_copy_from_shm(
                    (&raw const (*shm).app_name).cast::<u8>(),
                    &mut name_buf[..app_len],
                );
            }
        }
        if op == DEPLOY_OP_PREPARE {
            if !valid_name || bundle_len == 0 || bundle_len > DEPLOY_SHM_MAX_BUNDLE {
                fence(Ordering::Acquire);
                let s2 = unsafe { (*shm).seq.load(Ordering::Relaxed) };
                if s1 != s2 {
                    continue;
                }
                return Some(CapturedDeploy {
                    seq: s1,
                    op,
                    target_seq,
                    target_version,
                    app_len: 0,
                    bundle_len: 0,
                });
            }
            unsafe {
                volatile_copy_from_shm(
                    (&raw const (*shm).bundle).cast::<u8>(),
                    &mut bundle_buf[..bundle_len],
                );
            }
        }
        fence(Ordering::Acquire);
        let s2 = unsafe { (*shm).seq.load(Ordering::Relaxed) };
        if s1 == s2 {
            return Some(CapturedDeploy {
                seq: s1,
                op,
                target_seq,
                target_version,
                app_len: if valid_name { app_len } else { 0 },
                bundle_len,
            });
        }
    }
    None
}

fn publish_app_summaries(ack_ptr: *const WorkerAckShm, apps: &BTreeMap<String, AppSlot>) {
    let mut idx = 0usize;
    for (name, slot) in apps.iter().take(MAX_WORKER_ACK_APPS) {
        let entry = unsafe { &(*ack_ptr).apps[idx] };
        let cur = entry.seq.load(Ordering::Relaxed);
        let odd = cur.wrapping_add(1) | 1;
        let even = odd.wrapping_add(1);
        entry.seq.store(odd, Ordering::Release);
        fence(Ordering::Release);
        let bytes = name.as_bytes();
        let copy_len = bytes.len().min(DEPLOY_SHM_APP_NAME_CAP);
        for (i, b) in bytes[..copy_len].iter().enumerate() {
            entry.app_name[i].store(*b, Ordering::Relaxed);
        }
        for i in copy_len..DEPLOY_SHM_APP_NAME_CAP {
            entry.app_name[i].store(0, Ordering::Relaxed);
        }
        entry.app_len.store(copy_len as u8, Ordering::Relaxed);
        entry.format.store(slot.format, Ordering::Relaxed);
        entry
            .object_count
            .store(slot.objects.len().min(u8::MAX as usize) as u8, Ordering::Relaxed);
        entry.version.store(slot.version, Ordering::Relaxed);
        entry.reqs.store(slot.reqs, Ordering::Relaxed);
        entry.traps.store(slot.traps, Ordering::Relaxed);
        entry.active.store(1, Ordering::Relaxed);
        entry.seq.store(even, Ordering::Release);
        idx += 1;
    }
    while idx < MAX_WORKER_ACK_APPS {
        let entry = unsafe { &(*ack_ptr).apps[idx] };
        let cur = entry.seq.load(Ordering::Relaxed);
        let odd = cur.wrapping_add(1) | 1;
        let even = odd.wrapping_add(1);
        entry.seq.store(odd, Ordering::Release);
        fence(Ordering::Release);
        entry.active.store(0, Ordering::Relaxed);
        entry.app_len.store(0, Ordering::Relaxed);
        entry.format.store(0, Ordering::Relaxed);
        entry.object_count.store(0, Ordering::Relaxed);
        entry.version.store(0, Ordering::Relaxed);
        entry.reqs.store(0, Ordering::Relaxed);
        entry.traps.store(0, Ordering::Relaxed);
        entry.seq.store(even, Ordering::Release);
        idx += 1;
    }
    unsafe {
        (*ack_ptr)
            .deployed_apps
            .store(apps.len() as u32, Ordering::Relaxed);
    }
}

fn update_app_counters(
    ack_ptr: *const WorkerAckShm,
    apps: &BTreeMap<String, AppSlot>,
    app_name: &str,
) {
    if let Some((idx, (_, slot))) = apps
        .iter()
        .take(MAX_WORKER_ACK_APPS)
        .enumerate()
        .find(|(_, (name, _))| name.as_str() == app_name)
    {
        let entry = unsafe { &(*ack_ptr).apps[idx] };
        entry.reqs.store(slot.reqs, Ordering::Relaxed);
        entry.traps.store(slot.traps, Ordering::Relaxed);
    }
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
    let mut desynced = false;
    let worker_bit = 1u32.checked_shl(worker_id as u32).unwrap_or(0);
    let mut in_buf = Box::new([0u8; MAX_ACTOR_IO_LEN]);
    let mut out_buf = Box::new([0u8; MAX_ACTOR_IO_LEN]);
    // Pre-allocated private deploy staging buffer (zero per-deploy 248 KiB heap allocation/fragmentation).
    let mut deploy_name_buf = [0u8; DEPLOY_SHM_APP_NAME_CAP];
    let mut deploy_bundle_buf = Box::new([0u8; DEPLOY_SHM_MAX_BUNDLE]);
    let mut pending_cqes: VecDeque<NetCqe> = VecDeque::new();

    uprintln!(
        "EL0[wasm-worker-{worker_id}]: ready in ring 3 (pulley64, ALKRAP01+ALKRWM01 Ed25519 verified, per-object Store isolation)"
    );

    loop {
        let mut did_work = false;

        // 0. If `tlsd` quarantined this worker (e.g. after 30 s deploy timeout), evict all live
        //    Stores and exit cleanly so `netd` observes `SysError::Fault` and stops routing `/w/*`
        //    to us (zero stale/revoked version split-brain!).
        if (unsafe { (*deploy_shm).quarantined_mask.load(Ordering::Acquire) } & worker_bit) != 0 {
            drop(staged.take());
            apps.clear();
            publish_app_summaries(ack_ptr, &apps);
            unsafe {
                (*ack_ptr).desynced.store(1, Ordering::Release);
            }
            uprintln!("EL0[wasm-worker-{worker_id}]: quarantined by tlsd -- exiting cleanly");
            return Ok(());
        }

        // 1. Check for a new 2-phase seqlock deploy command (`PREPARE` / `COMMIT` / `ABORT`).
        if let Some(cap) = try_read_deploy_seqlock(
            deploy_shm,
            last_deploy_seq,
            &mut deploy_name_buf,
            &mut deploy_bundle_buf,
        ) {
            let seq_gap = last_deploy_seq != 0 && cap.seq != last_deploy_seq.wrapping_add(2);
            last_deploy_seq = cap.seq;
            did_work = true;
            let ack_code = if seq_gap || desynced {
                desynced = true;
                staged = None;
                apps.clear();
                publish_app_summaries(ack_ptr, &apps);
                unsafe {
                    (*ack_ptr).desynced.store(1, Ordering::Release);
                }
                ACK_ERR_STALE_SEQ
            } else {
                match cap.op {
                    DEPLOY_OP_PREPARE => {
                        staged = None;
                        if cap.app_len == 0 || cap.bundle_len == 0 {
                            ACK_ERR_PARSE
                        } else {
                            match prepare_deploy(
                                worker_id,
                                cap.seq,
                                &engine,
                                &deploy_pubkey,
                                &deploy_name_buf[..cap.app_len],
                                &deploy_bundle_buf[..cap.bundle_len],
                                &apps,
                            ) {
                                Ok(st) => {
                                    staged = Some(st);
                                    ACK_OK
                                }
                                Err(code) => code,
                            }
                        }
                    }
                    DEPLOY_OP_COMMIT => {
                        let target_app = &deploy_name_buf[..cap.app_len];
                        let matches_staged = staged.as_ref().is_some_and(|st| {
                            st.prepare_seq == cap.target_seq
                                && st.version == cap.target_version
                                && st.app_name.as_bytes() == target_app
                        });
                        if matches_staged {
                            let st = staged.take().expect("checked Some");
                            let ver = st.version;
                            let name = st.app_name;
                            match st.action {
                                StagedAction::Swap(slot) => {
                                    let objs = slot.objects.len();
                                    let fmt = if slot.format == APP_FORMAT_AP01 {
                                        "ALKRAP01"
                                    } else {
                                        "ALKRWM01"
                                    };
                                    apps.insert(name.clone(), slot);
                                    publish_app_summaries(ack_ptr, &apps);
                                    uprintln!(
                                        "EL0[wasm-worker-{worker_id}]: loaded user app '{name}' v{ver} ({fmt}, objects={objs})"
                                    );
                                }
                                StagedAction::Noop => {
                                    publish_app_summaries(ack_ptr, &apps);
                                    uprintln!(
                                        "EL0[wasm-worker-{worker_id}]: idempotent commit '{name}' v{ver} (unchanged)"
                                    );
                                }
                            }
                            ACK_OK
                        } else {
                            uprintln!(
                                "EL0[wasm-worker-{worker_id}]: rejected stale COMMIT target_seq={} target_ver={} -- marking desynced",
                                cap.target_seq,
                                cap.target_version
                            );
                            desynced = true;
                            staged = None;
                            apps.clear();
                            publish_app_summaries(ack_ptr, &apps);
                            unsafe {
                                (*ack_ptr).desynced.store(1, Ordering::Release);
                            }
                            ACK_ERR_STALE_SEQ
                        }
                    }
                    DEPLOY_OP_ABORT => {
                        let target_app = &deploy_name_buf[..cap.app_len];
                        let should_drop = cap.target_seq == 0
                            || staged.as_ref().is_some_and(|st| {
                                st.prepare_seq == cap.target_seq
                                    && (cap.target_version == 0
                                        || st.version == cap.target_version)
                                    && (target_app.is_empty()
                                        || st.app_name.as_bytes() == target_app)
                            });
                        if should_drop {
                            staged = None;
                        }
                        ACK_OK
                    }
                    _ => ACK_ERR_PARSE,
                }
            };
            unsafe {
                (*ack_ptr)
                    .staged_version
                    .store(staged.as_ref().map_or(0, |s| s.version), Ordering::Relaxed);
                (*ack_ptr)
                    .deployed_apps
                    .store(apps.len() as u32, Ordering::Relaxed);
                (*ack_ptr).ack_code.store(ack_code, Ordering::Relaxed);
                (*ack_ptr)
                    .ack_ok
                    .store(u32::from(ack_code == ACK_OK), Ordering::Relaxed);
                (*ack_ptr).ack_seq.store(cap.seq, Ordering::Release);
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

        // 3. Process inbound HTTP requests routed to `/w/<app>[/<object>][/<subpath>]`.
        //    Check `DeployShm` between EVERY request so an unauthenticated `/w/*` flood can
        //    never delay `DEPLOY_OP_PREPARE` / quarantine behind a 16-request batch!
        for _ in 0..NET_RING_CAP {
            if pending_cqes.len() >= NET_RING_CAP
                || unsafe { (*deploy_shm).seq.load(Ordering::Acquire) } != last_deploy_seq
                || (unsafe { (*deploy_shm).quarantined_mask.load(Ordering::Acquire) } & worker_bit)
                    != 0
            {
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
            let cqe = if desynced {
                make_cqe(sqe.req_id, 503, b"worker desynced\n")
            } else {
                dispatch_request(
                    worker_id,
                    &engine,
                    &mut apps,
                    ack_ptr,
                    sqe.req_id,
                    &sqe.data[..(sqe.len as usize).min(NET_PAYLOAD_BYTES)],
                    &mut in_buf,
                    &mut out_buf,
                )
            };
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
        if !pending_cqes.is_empty() {
            user::yield_now();
            continue;
        }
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
                return Ok(());
            }
            Err(e) => return Err(e),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn prepare_deploy(
    worker_id: u64,
    prepare_seq: u64,
    engine: &Engine,
    pubkey: &[u8; 32],
    app_bytes: &[u8],
    local_bundle: &[u8],
    apps: &BTreeMap<String, AppSlot>,
) -> Result<StagedDeploy, u32> {
    if !is_valid_app_name(app_bytes) {
        return Err(ACK_ERR_PARSE);
    }
    let app_name = core::str::from_utf8(app_bytes).map_err(|_| ACK_ERR_PARSE)?;

    if local_bundle.starts_with(APP_BUNDLE_MAGIC) {
        prepare_alkrap01(worker_id, prepare_seq, engine, pubkey, app_name, local_bundle, apps)
    } else if local_bundle.starts_with(b"ALKRWM01") {
        prepare_alkrwm01(
            worker_id,
            prepare_seq,
            engine,
            pubkey,
            app_name,
            app_bytes,
            local_bundle,
            apps,
        )
    } else {
        Err(ACK_ERR_PARSE)
    }
}

fn prepare_alkrap01(
    worker_id: u64,
    prepare_seq: u64,
    engine: &Engine,
    pubkey: &[u8; 32],
    app_name: &str,
    local_bundle: &[u8],
    apps: &BTreeMap<String, AppSlot>,
) -> Result<StagedDeploy, u32> {
    let parsed = parse_app_bundle(local_bundle).map_err(|_| ACK_ERR_PARSE)?;
    if parsed.manifest.app_name != app_name {
        return Err(ACK_ERR_PARSE);
    }
    if parsed.manifest.pulley_abi_hash != PULLEY_ABI_HASH {
        uprintln!(
            "EL0[wasm-worker-{worker_id}]: rejected ALKRAP01 '{app_name}' pulley_abi_hash mismatch"
        );
        return Err(ACK_ERR_ABI);
    }
    if !verify_app_manifest(pubkey, parsed.sig, parsed.manifest_bytes) {
        uprintln!("EL0[wasm-worker-{worker_id}]: rejected unsigned/tampered ALKRAP01 '{app_name}'");
        return Err(ACK_ERR_SIG);
    }
    if parsed.manifest.modules.len() != parsed.modules.len()
        || parsed.modules.len() > MAX_APP_MODULES
    {
        return Err(ACK_ERR_PARSE);
    }
    for (meta, blob) in parsed.manifest.modules.iter().zip(parsed.modules.iter()) {
        if sha256_bytes(blob) != meta.cwasm_sha256 {
            uprintln!("EL0[wasm-worker-{worker_id}]: rejected ALKRAP01 '{app_name}' module SHA-256 mismatch");
            return Err(ACK_ERR_SIG);
        }
    }
    if validate_manifest(&parsed.manifest).is_err() {
        return Err(ACK_ERR_LIMITS);
    }

    let body_sha256 = sha256_bytes(parsed.manifest_bytes);
    if let Some(existing) = apps.get(app_name) {
        if parsed.manifest.version == existing.version
            && existing.format == APP_FORMAT_AP01
            && existing.body_sha256 == body_sha256
        {
            return Ok(StagedDeploy {
                prepare_seq,
                app_name: String::from(app_name),
                version: parsed.manifest.version,
                action: StagedAction::Noop,
            });
        }
        if parsed.manifest.version <= existing.version {
            uprintln!(
                "EL0[wasm-worker-{worker_id}]: rejected downgrade/replay for '{app_name}' (v{} <= v{})",
                parsed.manifest.version,
                existing.version
            );
            return Err(ACK_ERR_STALE_VER);
        }
    } else if apps.len() >= MAX_USER_APPS {
        return Err(ACK_ERR_BUDGET);
    }

    // Pre-deserialize memory ceiling double-check.
    let total_mem_kib: u32 = parsed
        .manifest
        .objects
        .iter()
        .try_fold(0u32, |acc, o| acc.checked_add(o.limits.max_memory_kib))
        .ok_or(ACK_ERR_BUDGET)?;
    if total_mem_kib > OS_MAX_APP_TOTAL_MEM_KIB {
        return Err(ACK_ERR_BUDGET);
    }

    // Safety: Every `.cwasm` blob's SHA-256 is bound inside `ManifestBody`, whose Ed25519
    // signature and `pulley_abi_hash` were just verified on a private heap copy!
    let mut modules: Vec<Module> = Vec::with_capacity(parsed.modules.len());
    for blob in &parsed.modules {
        let m = unsafe { Module::deserialize(engine, blob) }.map_err(|_| {
            uprintln!("EL0[wasm-worker-{worker_id}]: ALKRAP01 '{app_name}' deserialize failed");
            ACK_ERR_ABI
        })?;
        modules.push(m);
    }

    // Instantiate EVERY declared object in its own isolated Store and run its healthcheck.
    let mut objects: Vec<LiveObject> = Vec::with_capacity(parsed.manifest.objects.len());
    for spec in &parsed.manifest.objects {
        let module_idx = usize::from(spec.module_idx);
        let module = modules.get(module_idx).ok_or(ACK_ERR_PARSE)?;
        let (step_name, health_name) = export_names(&spec.export);
        let max_mem = (spec.limits.max_memory_kib as usize).saturating_mul(1024);
        let mut inst = WorkerInstance::instantiate(
            engine,
            module,
            max_mem,
            spec.limits.max_fuel,
            &step_name,
            &health_name,
        )
        .map_err(|e| {
            uprintln!(
                "EL0[wasm-worker-{worker_id}]: ALKRAP01 '{app_name}.{}' instantiate failed ({e})",
                spec.name
            );
            ACK_ERR_HEALTHCHECK
        })?;
        if inst.healthcheck(spec.limits.max_fuel).is_err() {
            uprintln!(
                "EL0[wasm-worker-{worker_id}]: ALKRAP01 '{app_name}.{}' v{} failed healthcheck -- rolled back",
                spec.name,
                parsed.manifest.version
            );
            return Err(ACK_ERR_HEALTHCHECK);
        }
        objects.push(LiveObject {
            name: spec.name.clone(),
            kind: spec.kind,
            module_idx,
            export: spec.export.clone(),
            limits: spec.limits,
            caps: spec.caps.clone(),
            inst: Some(inst),
        });
    }

    Ok(StagedDeploy {
        prepare_seq,
        app_name: String::from(app_name),
        version: parsed.manifest.version,
        action: StagedAction::Swap(AppSlot {
            version: parsed.manifest.version,
            format: APP_FORMAT_AP01,
            body_sha256,
            modules,
            objects,
            reqs: 0,
            traps: 0,
        }),
    })
}

#[allow(clippy::too_many_arguments)]
fn prepare_alkrwm01(
    worker_id: u64,
    prepare_seq: u64,
    engine: &Engine,
    pubkey: &[u8; 32],
    app_name: &str,
    app_bytes: &[u8],
    local_bundle: &[u8],
    apps: &BTreeMap<String, AppSlot>,
) -> Result<StagedDeploy, u32> {
    let parsed = parse_deploy_bundle(local_bundle).ok_or(ACK_ERR_PARSE)?;
    let ver = u64::from(parsed.version);
    if ver == 0 {
        return Err(ACK_ERR_PARSE);
    }
    if !verify_deploy_signature(pubkey, app_bytes, parsed.version, parsed.sig, parsed.cwasm) {
        uprintln!("EL0[wasm-worker-{worker_id}]: rejected unsigned/tampered ALKRWM01 '{app_name}'");
        return Err(ACK_ERR_SIG);
    }
    let body_sha256 = sha256_bytes(parsed.cwasm);

    if let Some(existing) = apps.get(app_name) {
        if existing.format == APP_FORMAT_AP01 {
            uprintln!(
                "EL0[wasm-worker-{worker_id}]: rejected ALKRAP01->ALKRWM01 downgrade for '{app_name}'"
            );
            return Err(ACK_ERR_DOWNGRADE);
        }
        if ver == existing.version && existing.body_sha256 == body_sha256 {
            return Ok(StagedDeploy {
                prepare_seq,
                app_name: String::from(app_name),
                version: ver,
                action: StagedAction::Noop,
            });
        }
        if ver <= existing.version {
            uprintln!(
                "EL0[wasm-worker-{worker_id}]: rejected downgrade/replay for '{app_name}' (v{ver} <= v{})",
                existing.version
            );
            return Err(ACK_ERR_STALE_VER);
        }
    } else if apps.len() >= MAX_USER_APPS {
        return Err(ACK_ERR_BUDGET);
    }

    // Safety: `parsed.cwasm` was cryptographically signed by `deploy.pub`.
    let module = unsafe { Module::deserialize(engine, parsed.cwasm) }.map_err(|_| {
        uprintln!("EL0[wasm-worker-{worker_id}]: deploy '{app_name}' deserialize failed");
        ACK_ERR_ABI
    })?;
    let limits = ObjectLimits {
        max_fuel: USER_STEP_FUEL,
        max_memory_kib: USER_MAX_MEM_KIB,
        max_turns: OS_DEFAULT_TURNS,
        reply_timeout_ms: 4_000,
    };
    let mut inst = WorkerInstance::instantiate(
        engine,
        &module,
        (limits.max_memory_kib as usize) * 1024,
        limits.max_fuel,
        "alakir_step",
        "alakir_healthcheck",
    )
    .map_err(|e| {
        uprintln!("EL0[wasm-worker-{worker_id}]: deploy '{app_name}' instantiate failed ({e})");
        ACK_ERR_HEALTHCHECK
    })?;
    if inst.healthcheck(limits.max_fuel).is_err() {
        uprintln!(
            "EL0[wasm-worker-{worker_id}]: deploy '{app_name}' v{ver} failed healthcheck -- rolled back"
        );
        return Err(ACK_ERR_HEALTHCHECK);
    }

    let modules = vec![module];
    let objects = vec![LiveObject {
        name: String::from("default"),
        kind: ObjectKind::Worker,
        module_idx: 0,
        export: String::new(),
        limits,
        caps: ObjectCaps::default(),
        inst: Some(inst),
    }];

    Ok(StagedDeploy {
        prepare_seq,
        app_name: String::from(app_name),
        version: ver,
        action: StagedAction::Swap(AppSlot {
            version: ver,
            format: APP_FORMAT_WM01,
            body_sha256,
            modules,
            objects,
            reqs: 0,
            traps: 0,
        }),
    })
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
    let Some((app_bytes, rest_after_app)) = split_worker_route(path) else {
        return make_cqe(req_id, 404, b"bad worker route\n");
    };
    let Ok(app_name) = core::str::from_utf8(app_bytes) else {
        return make_cqe(req_id, 400, b"bad app name\n");
    };

    let cqe = {
        let Some(slot) = apps.get_mut(app_name) else {
            return make_cqe(req_id, 404, b"app not deployed\n");
        };

        // Resolve target object and subpath:
        // - Legacy ALKRWM01: `/w/<app>[/<subpath>]` -> object 0
        // - Manifest ALKRAP01: strictly `/w/<app>/<object>[/<subpath>]` (`Worker` kind only)
        let (obj_idx, subpath) = if slot.format == APP_FORMAT_AP01 {
            let Some((obj_bytes, sub)) = split_object_subroute(rest_after_app) else {
                return make_cqe(req_id, 404, b"object not found\n");
            };
            let Some(idx) = slot
                .objects
                .iter()
                .position(|o| o.name.as_bytes() == obj_bytes && o.kind == ObjectKind::Worker)
            else {
                return make_cqe(req_id, 404, b"object not found\n");
            };
            (idx, sub)
        } else {
            if slot.objects.is_empty() {
                return make_cqe(req_id, 503, b"worker unavailable\n");
            }
            (0usize, rest_after_app)
        };

        // Lazy recovery for ONLY the targeted object; never touch sibling objects' Stores!
        if slot.objects[obj_idx].inst.is_none()
            && slot.objects[obj_idx]
                .instantiate_fresh(engine, &slot.modules)
                .is_err()
        {
            return make_cqe(req_id, 503, b"worker unavailable\n");
        }

        let Some(first_in_len) = encode_http_input(in_buf, req_id, method, subpath, body) else {
            return make_cqe(req_id, 400, b"req too large\n");
        };

        slot.reqs = slot.reqs.saturating_add(1);
        unsafe {
            (*ack_ptr).reqs_served.fetch_add(1, Ordering::Relaxed);
        }

        // Set total per-request fuel budget ONCE on Turn 1 (never refilled across turns).
        let max_fuel = slot.objects[obj_idx].limits.max_fuel;
        let max_turns = usize::from(slot.objects[obj_idx].limits.max_turns.max(1));
        if slot.objects[obj_idx]
            .inst
            .as_mut()
            .expect("inst checked Some")
            .set_request_fuel(max_fuel)
            .is_err()
        {
            reset_object(worker_id, engine, app_name, slot, obj_idx, ack_ptr, "Fuel");
            make_cqe(req_id, 500, b"worker error\n")
        } else {
            run_multi_turn(
                worker_id,
                engine,
                app_name,
                slot,
                obj_idx,
                ack_ptr,
                req_id,
                max_turns,
                first_in_len,
                in_buf,
                out_buf,
            )
        }
    };

    update_app_counters(ack_ptr, apps, app_name);
    cqe
}

#[allow(clippy::too_many_arguments)]
fn run_multi_turn(
    worker_id: u64,
    engine: &Engine,
    app_name: &str,
    slot: &mut AppSlot,
    obj_idx: usize,
    ack_ptr: *const WorkerAckShm,
    req_id: u64,
    max_turns: usize,
    first_in_len: usize,
    in_buf: &mut [u8; MAX_ACTOR_IO_LEN],
    out_buf: &mut [u8; MAX_ACTOR_IO_LEN],
) -> NetCqe {
    let mut cmd_errs: VecDeque<(u64, u8)> = VecDeque::new();
    let mut cur_in_len = first_in_len;
    let req_start_ms = user::clock_ms();
    let reply_timeout_ms = u64::from(slot.objects[obj_idx].limits.reply_timeout_ms);

    for turn in 0..max_turns {
        if turn > 0 {
            if user::clock_ms().saturating_sub(req_start_ms) > reply_timeout_ms {
                reset_object(worker_id, engine, app_name, slot, obj_idx, ack_ptr, "Timeout");
                return make_cqe(req_id, 504, b"worker timeout\n");
            }
            let Some((io_id, code)) = cmd_errs.pop_front() else {
                reset_object(worker_id, engine, app_name, slot, obj_idx, ack_ptr, "NoReply");
                return make_cqe(req_id, 500, b"worker bad cmd\n");
            };
            let Some(n) = encode_cmd_err_input(in_buf, io_id, code) else {
                reset_object(worker_id, engine, app_name, slot, obj_idx, ack_ptr, "EncodeErr");
                return make_cqe(req_id, 500, b"worker error\n");
            };
            cur_in_len = n;
        }

        let step_res = slot.objects[obj_idx]
            .inst
            .as_mut()
            .expect("inst checked Some")
            .step_turn(&in_buf[..cur_in_len], out_buf);

        let out_len = match step_res {
            Ok(n) => n,
            Err(StepErr::Trap(trap)) => {
                let reason = match trap {
                    Some(Trap::OutOfFuel) => "OutOfFuel",
                    Some(Trap::UnreachableCodeReached) => "Unreachable",
                    _ => "Trap",
                };
                reset_object(worker_id, engine, app_name, slot, obj_idx, ack_ptr, reason);
                return make_cqe(req_id, 500, b"worker trap\n");
            }
            Err(StepErr::Bounds) => {
                reset_object(worker_id, engine, app_name, slot, obj_idx, ack_ptr, "Bounds");
                return make_cqe(req_id, 500, b"worker bounds\n");
            }
            Err(StepErr::Host) => {
                reset_object(worker_id, engine, app_name, slot, obj_idx, ack_ptr, "Host");
                return make_cqe(req_id, 500, b"worker error\n");
            }
        };

        let Some(iter) = CmdBatchIter::new(&out_buf[..out_len]) else {
            reset_object(worker_id, engine, app_name, slot, obj_idx, ack_ptr, "BadCmd");
            return make_cqe(req_id, 500, b"worker bad cmd\n");
        };

        let mut reply: Option<NetCqe> = None;
        let mut user_caps_in_batch = 0usize;
        let mut batch_fatal: Option<(&'static str, bool)> = None;

        for cmd in iter {
            match cmd {
                ActorCmd::ReplyHttp {
                    req_id: r_id,
                    status,
                    body: r_body,
                } => {
                    if reply.is_some()
                        || user_caps_in_batch > 0
                        || r_id != req_id
                        || !(200..=599).contains(&status)
                        || ((status == 204 || status == 304) && !r_body.is_empty())
                        || r_body.len() > MAX_HTTP_BODY_LEN
                    {
                        batch_fatal = Some(("BadReply", false));
                        break;
                    }
                    reply = Some(make_cqe(req_id, status, r_body));
                }
                ActorCmd::UserCap {
                    tag,
                    io_id,
                    op,
                    target,
                    payload: _,
                } => {
                    if reply.is_some()
                        || user_caps_in_batch >= MAX_USER_CAPS_PER_BATCH
                        || cmd_errs.len() >= MAX_QUEUED_CMD_ERRS
                    {
                        batch_fatal = Some(("BadUserCapBatch", false));
                        break;
                    }
                    user_caps_in_batch += 1;
                    if slot.objects[obj_idx].caps.authorize(tag, op, target) {
                        cmd_errs.push_back((io_id, CMD_ERR_NOT_IMPLEMENTED));
                    } else {
                        unsafe {
                            (*ack_ptr).caps_denied_total.fetch_add(1, Ordering::Relaxed);
                        }
                        cmd_errs.push_back((io_id, CMD_ERR_CAP_DENIED));
                    }
                }
                ActorCmd::BlockRead { .. }
                | ActorCmd::BlockWrite { .. }
                | ActorCmd::BlockFlush { .. }
                | ActorCmd::SendPeer { .. }
                | ActorCmd::EgressHttp { .. } => {
                    // System-only commands are immediately fatal for user workers!
                    batch_fatal = Some(("ForbiddenSysCmd", true));
                    break;
                }
            }
        }

        if let Some((reason, is_cap_deny)) = batch_fatal {
            if is_cap_deny {
                unsafe {
                    (*ack_ptr).caps_denied_total.fetch_add(1, Ordering::Relaxed);
                }
            }
            reset_object(worker_id, engine, app_name, slot, obj_idx, ack_ptr, reason);
            return make_cqe(req_id, 500, b"worker bad cmd\n");
        }

        if let Some(cqe) = reply {
            return cqe;
        }
        if cmd_errs.is_empty() {
            reset_object(worker_id, engine, app_name, slot, obj_idx, ack_ptr, "EmptyBatch");
            return make_cqe(req_id, 500, b"worker bad cmd\n");
        }
    }

    reset_object(worker_id, engine, app_name, slot, obj_idx, ack_ptr, "MaxTurns");
    make_cqe(req_id, 500, b"worker max turns\n")
}

fn reset_object(
    worker_id: u64,
    engine: &Engine,
    app_name: &str,
    slot: &mut AppSlot,
    obj_idx: usize,
    ack_ptr: *const WorkerAckShm,
    reason: &str,
) {
    slot.traps = slot.traps.saturating_add(1);
    unsafe {
        (*ack_ptr).traps_total.fetch_add(1, Ordering::Relaxed);
    }
    uprintln!(
        "EL0[wasm-worker-{worker_id}]: app '{app_name}.{}' v{} aborted ({reason}) -- resetting Store",
        slot.objects[obj_idx].name,
        slot.version
    );
    // Drop ONLY the targeted object's poisoned Store FIRST to reclaim linear memory before re-instantiating!
    slot.objects[obj_idx].inst = None;
    let _ = slot.objects[obj_idx].instantiate_fresh(engine, &slot.modules);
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
