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
use core::fmt::Write as _;
use core::panic::PanicInfo;
use core::ptr;
use core::sync::atomic::{Ordering, fence};

use alakir_app_manifest::{
    APP_MANIFEST_FORMAT_V2, AuthorizedCap, AuthorizedCapKind, CallerContext, CapGate, ObjectCaps,
    ObjectKind, ObjectLimits, RawUserCap, extract_do_target_obj, parse_app_bundle,
    validate_manifest,
};
use alakir_heap::OsHeap;
use alakir_os_abi::{
    APP_BUNDLE_MAGIC, APP_FORMAT_AP01, APP_FORMAT_AP02, APP_FORMAT_WM01, ActorCmd, CAP_CAS_READ,
    CMD_ERR_CAP_DENIED, CMD_ERR_IO, CMD_ERR_NOT_FOUND, CMD_ERR_NOT_IMPLEMENTED, CMD_ERR_TIMEOUT,
    CmdBatchIter, DB_OP_BRANCH, DB_OP_SELECT, DB_OP_TIME_TRAVEL, DO_MODE_CAST, DO_MODE_RO,
    EGRESS_METHOD_GET, EGRESS_METHOD_HEAD, FmtBuf, MAX_ACTOR_IO_LEN, MAX_APP_BUNDLE_BYTES,
    MAX_APP_MODULES, MAX_NET_IPC_CHUNKED_LEN, MAX_USER_ACTOR_IO_LEN, OS_DEFAULT_TURNS,
    OS_MAX_APP_TOTAL_MEM_KIB, OS_MAX_REPLY_TIMEOUT_MS, PULLEY_ABI_HASH, decode_http_wire,
    decode_http_wire_v2, encode_cmd_err_input, encode_cqe_http_v2, encode_do_call_input,
    encode_http_input, encode_http_input_v2, encode_user_cap_done, encode_worker_cap_read_secret,
    encode_worker_cap_user_egress, encode_worker_sys_do_get, encode_worker_sys_do_put,
    encode_worker_sys_do_unlock, encode_worker_sys_query_db, is_valid_app_name,
    is_valid_cmd_err_code, is_valid_http_reply, is_valid_http_reply_v2, parse_deploy_bundle,
};
use alakir_ring::{
    ACK_ERR_ABI, ACK_ERR_BUDGET, ACK_ERR_DOWNGRADE, ACK_ERR_HEALTHCHECK, ACK_ERR_LIMITS,
    ACK_ERR_PARSE, ACK_ERR_SIG, ACK_ERR_STALE_SEQ, ACK_ERR_STALE_VER, ACK_OK, DEPLOY_OP_ABORT,
    DEPLOY_OP_CHUNK, DEPLOY_OP_COMMIT, DEPLOY_OP_PREPARE, DEPLOY_SHM_APP_NAME_CAP,
    DEPLOY_SHM_MAX_BUNDLE, DeployShm, MAX_WORKER_ACK_APPS, NET_RING_CAP, NET_SLAB_BYTES,
    NetCqConsumer, NetCqProducer, NetSqConsumer, NetSqProducer, NetWasmChannel,
    RING_FLAG_CHUNK_CONT, RING_FLAG_CHUNK_END, RING_FLAG_CHUNK_START, RING_FLAG_HTTP_V2, RingErr,
    WorkerAckShm, volatile_copy_from_shm,
};
use alakir_syscall::{
    CapSlot, NOTIFY_BADGE, SysError, VirtAddr, WORKER_CAP_EP, WORKER_CAP_INGRESS_EP,
    WORKER_CAP_NET_EP,
    WORKER_CAP_SHM_ACK, WORKER_CAP_SHM_DEPLOY, WORKER_CAP_SHM_INGRESS, WORKER_CAP_SHM_NET,
    WORKER_CAP_SHM_SYS, WORKER_CAP_SHM_TLS, WORKER_CAP_SYS_EP, WORKER_CAP_TLS_EP, uprintln, user,
};
use alakir_tls_crypto::{sha256_bytes, verify_app_manifest, verify_deploy_signature};
use alakir_wasm_host::{GuestInstance, StepError, build_engine};
use wasmtime::{Engine, Module, Trap};
use zeroize::{Zeroize, Zeroizing};

// Growing single-VA EL0 heap backed by EL1 `SYS_MAP_ANON` / `SYS_UNMAP_ANON` (24 MiB committed quota;
// zero static `.bss` megabyte arena, immediate physical reclamation of >= 64 KiB Wasm/deploy buffers).
#[global_allocator]
static HEAP: OsHeap = OsHeap::new_os();

static DEPLOY_PUBKEY_RAW: &[u8] = include_bytes!(env!("ALAKIR_DEPLOY_PUB"));

const SHM_NET_VA: VirtAddr = VirtAddr(0x0300_0000);
const SHM_DEPLOY_VA: VirtAddr = VirtAddr(0x0310_0000);
const SHM_ACK_VA: VirtAddr = VirtAddr(0x0320_0000);
const SHM_TLS_VA: VirtAddr = VirtAddr(0x0330_0000);
const SHM_SYS_VA: VirtAddr = VirtAddr(0x0340_0000);
const SHM_INGRESS_VA: VirtAddr = VirtAddr(0x0350_0000);
const MAX_DO_NEST_DEPTH: u8 = 2;
type DoIoBufPair = (Box<[u8]>, Box<[u8]>);

struct DoReplyData {
    status: u16,
    save_state: bool,
    state: Zeroizing<Vec<u8>>,
    body: Zeroizing<Vec<u8>>,
}

const MAX_USER_APPS: usize = MAX_WORKER_ACK_APPS;
/// Worker-wide aggregate memory ceiling (`live Wasm linear mem + 1.5x live .cwasm + staged deploy
/// peak <= 19 MiB`), leaving >= 5 MiB headroom inside EL1's hard 24 MiB `WasmWorker` anon quota
/// for Wasmtime `Engine`, static I/O scratch buffers, and allocator metadata.
const WORKER_MAX_TOTAL_BUDGET_KIB: u32 = 19 * 1024;
const USER_STEP_FUEL: u64 = 2_000_000;
const USER_MAX_MEM_KIB: u32 = 512;
const MAX_USER_CAPS_PER_BATCH: usize = 4;
const MAX_QUEUED_CMD_ERRS: usize = 16;
const MAX_RX_CHUNK_STREAMS: usize = 4;
const MAX_IPC_CHUNKS: u16 = 16;
const RX_CHUNK_TIMEOUT_MS: u64 = 15_000;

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
    max_io: usize,
    /// Last Durable Object instance key executed in `inst` (for `ObjectKind::Do`); switching keys
    /// re-instantiates a fresh `Store` so linear memory never leaks across `$self` tenants!
    last_do_key: Option<String>,
    /// `None` if re-instantiation after a trap failed (fails closed with 503; never reuses poisoned Store).
    inst: Option<GuestInstance>,
}

impl LiveObject {
    fn instantiate_fresh(&mut self, engine: &Engine, modules: &[Module]) -> Result<(), SysError> {
        let module = modules.get(self.module_idx).ok_or(SysError::InvalidArg)?;
        let (step_name, health_name) = export_names(&self.export);
        let max_mem = (self.limits.max_memory_kib as usize).saturating_mul(1024);
        let inst = GuestInstance::instantiate_with_max_io(
            engine,
            module,
            max_mem,
            self.limits.max_fuel,
            &step_name,
            &health_name,
            false,
            self.max_io,
        )?;
        self.inst = Some(inst);
        Ok(())
    }
}

fn worker_total_budget_kib(apps: &BTreeMap<String, AppSlot>) -> u32 {
    apps.values().fold(0u32, |acc, slot| {
        let obj_mem = slot.objects.iter().fold(0u32, |a, o| {
            a.saturating_add(o.limits.max_memory_kib)
        });
        // Account for both Wasm linear memory and deserialized Pulley64 `.cwasm` footprint (~1.5x).
        let cwasm_overhead = slot.cwasm_kib.saturating_mul(3) / 2;
        acc.saturating_add(obj_mem).saturating_add(cwasm_overhead)
    })
}

struct AppSlot {
    version: u64,
    format: u8,
    body_sha256: [u8; 32],
    cwasm_kib: u32,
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

/// Private reassembly buffer for multi-MiB bundles streamed via `DEPLOY_OP_CHUNK` (`> 248 KiB`,
/// up to `MAX_APP_BUNDLE_BYTES`). Always allocated with fallible `try_reserve_exact` and dropped
/// immediately after `DEPLOY_OP_PREPARE` finishes deserializing.
struct ChunkRx {
    app: String,
    total_len: usize,
    buf: Vec<u8>,
}

enum ReplyBody {
    Static(&'static [u8]),
    Owned(Vec<u8>),
}

impl ReplyBody {
    #[inline]
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Static(s) => s,
            Self::Owned(v) => v.as_slice(),
        }
    }
}

struct WorkerReply {
    req_id: u64,
    status: u16,
    is_v2: bool,
    body: ReplyBody,
    tx_off: usize,
}

#[inline]
fn make_cqe(req_id: u64, status: u16, body: &'static [u8]) -> WorkerReply {
    WorkerReply {
        req_id,
        status,
        is_v2: false,
        body: ReplyBody::Static(body),
        tx_off: 0,
    }
}

fn make_cqe_owned(req_id: u64, status: u16, body: &[u8]) -> WorkerReply {
    let mut v = Vec::new();
    if v.try_reserve_exact(body.len()).is_err() {
        return make_cqe(req_id, 503, b"worker busy\n");
    }
    v.extend_from_slice(body);
    WorkerReply {
        req_id,
        status,
        is_v2: false,
        body: ReplyBody::Owned(v),
        tx_off: 0,
    }
}

fn make_cqe_v2(req_id: u64, status: u16, headers: &[u8], body: &[u8]) -> Option<WorkerReply> {
    let total = 2usize.checked_add(headers.len())?.checked_add(body.len())?;
    if total > MAX_NET_IPC_CHUNKED_LEN {
        return None;
    }
    let mut buf = Vec::new();
    if buf.try_reserve_exact(total).is_err() {
        return Some(make_cqe(req_id, 503, b"worker busy\n"));
    }
    buf.resize(total, 0);
    let n = encode_cqe_http_v2(&mut buf, headers, body)?;
    buf.truncate(n);
    Some(WorkerReply {
        req_id,
        status,
        is_v2: true,
        body: ReplyBody::Owned(buf),
        tx_off: 0,
    })
}

enum RxChunkState {
    Accum {
        seq: u64,
        started_ms: u64,
        chunks: u16,
        buf: Vec<u8>,
    },
    Rejected {
        seq: u64,
        started_ms: u64,
    },
}

impl RxChunkState {
    fn age_key(&self) -> (u64, u64) {
        match *self {
            Self::Accum {
                seq, started_ms, ..
            }
            | Self::Rejected { seq, started_ms } => (started_ms, seq),
        }
    }
}

/// Stream a `WorkerReply` (single-frame `<= 32 KiB` or multi-chunk `> 32 KiB`) into `net_cq`.
/// Emits `RING_FLAG_CHUNK_START` on chunk 0, `CHUNK_CONT` on middle chunks, and `CHUNK_END` on
/// the final chunk. Returns `Ok(true)` if completely sent, `Ok(false)` if ring filled mid-stream,
/// or `Err(())` on corrupt peer ring.
fn try_pump_reply(net_cq: &mut NetCqProducer, reply: &mut WorkerReply) -> Result<bool, ()> {
    let base_flag = if reply.is_v2 {
        RING_FLAG_HTTP_V2 as u16
    } else {
        0u16
    };
    let bytes = reply.body.as_slice();
    if reply.tx_off == 0 && bytes.len() <= NET_SLAB_BYTES {
        match net_cq.try_send_flags(reply.req_id, reply.status, base_flag, bytes) {
            Ok(()) => Ok(true),
            Err(RingErr::Full) => Ok(false),
            Err(RingErr::TooLarge | RingErr::CorruptPeer) => Err(()),
        }
    } else {
        while reply.tx_off < bytes.len() {
            let rem = bytes.len() - reply.tx_off;
            let take = rem.min(NET_SLAB_BYTES);
            let is_end = reply.tx_off + take == bytes.len();
            let chunk_flag = if reply.tx_off == 0 {
                RING_FLAG_CHUNK_START as u16
            } else if is_end {
                RING_FLAG_CHUNK_END as u16
            } else {
                RING_FLAG_CHUNK_CONT as u16
            };
            let chunk = &bytes[reply.tx_off..reply.tx_off + take];
            match net_cq.try_send_flags(reply.req_id, reply.status, base_flag | chunk_flag, chunk) {
                Ok(()) => reply.tx_off += take,
                Err(RingErr::Full) => return Ok(false),
                Err(RingErr::TooLarge | RingErr::CorruptPeer) => return Err(()),
            }
        }
        Ok(true)
    }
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
    bundle_buf: &mut [u8],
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
        if op == DEPLOY_OP_PREPARE || op == DEPLOY_OP_CHUNK {
            let chunk_bad = op == DEPLOY_OP_CHUNK && bundle_len == 0;
            if !valid_name || chunk_bad || bundle_len > DEPLOY_SHM_MAX_BUNDLE {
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
            if bundle_len > 0 {
                unsafe {
                    volatile_copy_from_shm(
                        (&raw const (*shm).bundle).cast::<u8>(),
                        &mut bundle_buf[..bundle_len],
                    );
                }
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
        fence(Ordering::SeqCst);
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
        fence(Ordering::SeqCst);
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
    // Full 32-slot capability hygiene self-check: ZERO MMIO/DMA/Root/#blk/keys; slots 11..32 empty.
    user::verify_cap_hygiene(
        "EL0[wasm-worker]",
        11,
        true,
        VirtAddr(0x0400_0000),
        VirtAddr(0x0360_0000),
        VirtAddr(0x0410_0000),
    )?;

    let deploy_pubkey: [u8; 32] = DEPLOY_PUBKEY_RAW
        .try_into()
        .map_err(|_| SysError::InvalidArg)?;

    let net_ch = user::map_shared_typed::<NetWasmChannel>(WORKER_CAP_SHM_NET, SHM_NET_VA)?;
    let deploy_shm = user::map_shared_typed::<DeployShm>(WORKER_CAP_SHM_DEPLOY, SHM_DEPLOY_VA)?;
    // Verify EL1 genuinely mapped `DeployShm` as `PagePerm::UserRo` (SYS_GETRANDOM requires writable RAM).
    user::verify_ro_shm("EL0[wasm-worker]", SHM_DEPLOY_VA, "deploy shm UserRo check")?;
    let ack_ptr = user::map_shared_typed::<WorkerAckShm>(WORKER_CAP_SHM_ACK, SHM_ACK_VA)?;
    let tls_ch = user::map_shared_typed::<NetWasmChannel>(WORKER_CAP_SHM_TLS, SHM_TLS_VA)?;
    let sys_ch = user::map_shared_typed::<NetWasmChannel>(WORKER_CAP_SHM_SYS, SHM_SYS_VA)?;
    let ingress_ch =
        user::map_shared_typed::<NetWasmChannel>(WORKER_CAP_SHM_INGRESS, SHM_INGRESS_VA)?;

    let (net_sq, net_cq) = unsafe { NetWasmChannel::split_server(net_ch) };
    let (ingress_sq, ingress_cq) = unsafe { NetWasmChannel::split_server(ingress_ch) };
    let (mut tls_sq, mut tls_cq) = unsafe { NetWasmChannel::split_client(tls_ch) };
    let (mut sys_sq, mut sys_cq) = unsafe { NetWasmChannel::split_client(sys_ch) };
    struct HttpChannel {
        label: &'static str,
        sq: NetSqConsumer,
        cq: NetCqProducer,
        notify_ep: Option<CapSlot>,
        fatal_on_corrupt: bool,
        dead: bool,
        pending_cqes: VecDeque<WorkerReply>,
        rx_chunks: BTreeMap<u64, RxChunkState>,
    }
    let mut http_chans = [
        HttpChannel {
            label: "netd",
            sq: net_sq,
            cq: net_cq,
            notify_ep: Some(WORKER_CAP_NET_EP),
            fatal_on_corrupt: true,
            dead: false,
            pending_cqes: VecDeque::new(),
            rx_chunks: BTreeMap::new(),
        },
        HttpChannel {
            label: "ingressd",
            sq: ingress_sq,
            cq: ingress_cq,
            notify_ep: Some(WORKER_CAP_INGRESS_EP),
            fatal_on_corrupt: false,
            dead: false,
            pending_cqes: VecDeque::new(),
            rx_chunks: BTreeMap::new(),
        },
    ];
    let mut cap_buf = alloc::vec![0u8; NET_SLAB_BYTES].into_boxed_slice();
    let mut next_cap_req_id = 1u64;
    unsafe {
        (*ack_ptr).worker_id.store(worker_id as u32, Ordering::Relaxed);
    }

    let engine = build_engine()?;
    let mut apps: BTreeMap<String, AppSlot> = BTreeMap::new();
    let mut staged: Option<StagedDeploy> = None;
    let mut chunk_rx: Option<ChunkRx> = None;
    let mut last_deploy_seq = 0u64;
    let mut desynced = false;
    let worker_bit = 1u32.checked_shl(worker_id as u32).unwrap_or(0);
    let mut in_buf = alloc::vec![0u8; MAX_USER_ACTOR_IO_LEN].into_boxed_slice();
    let mut out_buf = alloc::vec![0u8; MAX_USER_ACTOR_IO_LEN].into_boxed_slice();
    // Pre-allocated reusable 32 KiB DO scratch buffer pairs (zero per-call OOM/heap churn).
    let mut do_bufs: [DoIoBufPair; MAX_DO_NEST_DEPTH as usize] = core::array::from_fn(|_| {
        (
            alloc::vec![0u8; MAX_ACTOR_IO_LEN].into_boxed_slice(),
            alloc::vec![0u8; MAX_ACTOR_IO_LEN].into_boxed_slice(),
        )
    });
    let mut ipc_buf = alloc::vec![0u8; NET_SLAB_BYTES].into_boxed_slice();
    // Pre-allocated private deploy staging buffer (heap-allocated via vec! so no 248 KiB stack temporary).
    let mut deploy_name_buf = [0u8; DEPLOY_SHM_APP_NAME_CAP];
    let mut deploy_bundle_buf = alloc::vec![0u8; DEPLOY_SHM_MAX_BUNDLE].into_boxed_slice();
    let mut next_rx_seq = 1u64;

    uprintln!(
        "EL0[wasm-worker-{worker_id}]: ready in ring 3 (pulley64, ALKRAP01+ALKRWM01 Ed25519 verified, per-object Store isolation)"
    );

    loop {
        let mut did_work = false;

        // 0. If `tlsd` quarantined this worker (e.g. after 30 s deploy timeout), evict all live
        //    Stores and exit cleanly so `netd`/`ingressd` observe `SysError::Fault` and stop routing
        //    to us (zero stale/revoked version split-brain!).
        if (unsafe { (*deploy_shm).quarantined_mask.load(Ordering::Acquire) } & worker_bit) != 0 {
            drop(staged.take());
            drop(chunk_rx.take());
            apps.clear();
            for ch in &mut http_chans {
                ch.rx_chunks.clear();
            }
            publish_app_summaries(ack_ptr, &apps);
            unsafe {
                (*ack_ptr).desynced.store(1, Ordering::Release);
            }
            uprintln!("EL0[wasm-worker-{worker_id}]: quarantined by tlsd -- exiting cleanly");
            return Ok(());
        }

        // 0b. Unconditionally drain & zeroize any orphaned late completions on `SHM_TLS_WORKER`
        //     and `SHM_SYS_WORKER` CQs so stale CQ slabs can NEVER wedge `tlsd` or `wasm-sys`!
        for _ in 0..NET_RING_CAP {
            match tls_cq.try_recv(&mut cap_buf) {
                Ok(Some((_, _, plen))) => {
                    cap_buf[..plen].zeroize();
                    did_work = true;
                }
                Ok(None) | Err(_) => break,
            }
        }
        for _ in 0..NET_RING_CAP {
            match sys_cq.try_recv(&mut cap_buf) {
                Ok(Some((_, _, plen))) => {
                    cap_buf[..plen].zeroize();
                    did_work = true;
                }
                Ok(None) | Err(_) => break,
            }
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
                chunk_rx = None;
                apps.clear();
                for ch in &mut http_chans {
                    ch.rx_chunks.clear();
                }
                publish_app_summaries(ack_ptr, &apps);
                unsafe {
                    (*ack_ptr).desynced.store(1, Ordering::Release);
                }
                ACK_ERR_STALE_SEQ
            } else {
                match cap.op {
                    DEPLOY_OP_CHUNK => {
                        let offset = cap.target_seq as usize;
                        let total_len = cap.target_version as usize;
                        let app_bytes = &deploy_name_buf[..cap.app_len];
                        if cap.app_len == 0
                            || !is_valid_app_name(app_bytes)
                            || cap.bundle_len == 0
                            || cap.bundle_len > DEPLOY_SHM_MAX_BUNDLE
                            || total_len <= DEPLOY_SHM_MAX_BUNDLE
                            || total_len > MAX_APP_BUNDLE_BYTES
                            || offset.checked_add(cap.bundle_len).is_none_or(|e| e > total_len)
                        {
                            chunk_rx = None;
                            ACK_ERR_PARSE
                        } else if offset == 0 {
                            staged = None;
                            chunk_rx = None;
                            let mut buf = Vec::new();
                            if buf.try_reserve_exact(total_len).is_err() {
                                ACK_ERR_BUDGET
                            } else if let Ok(app_str) = core::str::from_utf8(app_bytes) {
                                buf.extend_from_slice(&deploy_bundle_buf[..cap.bundle_len]);
                                chunk_rx = Some(ChunkRx {
                                    app: String::from(app_str),
                                    total_len,
                                    buf,
                                });
                                ACK_OK
                            } else {
                                ACK_ERR_PARSE
                            }
                        } else if let Some(rx) = chunk_rx.as_mut()
                            && rx.app.as_bytes() == app_bytes
                            && rx.total_len == total_len
                            && rx.buf.len() == offset
                        {
                            rx.buf.extend_from_slice(&deploy_bundle_buf[..cap.bundle_len]);
                            ACK_OK
                        } else {
                            chunk_rx = None;
                            ACK_ERR_PARSE
                        }
                    }
                    DEPLOY_OP_PREPARE => {
                        staged = None;
                        if cap.app_len == 0 {
                            chunk_rx = None;
                            ACK_ERR_PARSE
                        } else if cap.bundle_len > 0 {
                            // Fast single-shot path (`<= DEPLOY_SHM_MAX_BUNDLE`).
                            chunk_rx = None;
                            match prepare_deploy(
                                worker_id,
                                cap.seq,
                                &engine,
                                &deploy_pubkey,
                                &deploy_name_buf[..cap.app_len],
                                &deploy_bundle_buf[..cap.bundle_len],
                                None,
                                &apps,
                            ) {
                                Ok(st) => {
                                    staged = Some(st);
                                    ACK_OK
                                }
                                Err(code) => code,
                            }
                        } else if let Some(rx) = chunk_rx.take()
                            && rx.app.as_bytes() == &deploy_name_buf[..cap.app_len]
                            && rx.buf.len() == rx.total_len
                            && (rx.total_len as u64) == cap.target_seq
                        {
                            // Chunked multi-MiB path: `rx.buf` is moved in and dropped IMMEDIATELY
                            // after `Module::deserialize` (before any `GuestInstance::instantiate`)
                            // so EL1 unmaps the 4 MiB buffer before Wasm linear memories allocate!
                            match prepare_deploy(
                                worker_id,
                                cap.seq,
                                &engine,
                                &deploy_pubkey,
                                &deploy_name_buf[..cap.app_len],
                                &[],
                                Some(rx.buf),
                                &apps,
                            ) {
                                Ok(st) => {
                                    staged = Some(st);
                                    ACK_OK
                                }
                                Err(code) => code,
                            }
                        } else {
                            chunk_rx = None;
                            ACK_ERR_PARSE
                        }
                    }
                    DEPLOY_OP_COMMIT => {
                        chunk_rx = None;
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
                                    let fmt = match slot.format {
                                        APP_FORMAT_AP02 => "ALKRAP01-v2",
                                        APP_FORMAT_AP01 => "ALKRAP01",
                                        _ => "ALKRWM01",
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
                            for ch in &mut http_chans {
                                ch.rx_chunks.clear();
                            }
                            publish_app_summaries(ack_ptr, &apps);
                            unsafe {
                                (*ack_ptr).desynced.store(1, Ordering::Release);
                            }
                            ACK_ERR_STALE_SEQ
                        }
                    }
                    DEPLOY_OP_ABORT => {
                        chunk_rx = None;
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

        // 2 & 3. Drain queued CQEs and process inbound HTTP requests on BOTH `netd` (:8080)
        //        and `ingressd` (:443) channels symmetrically!
        for ch in &mut http_chans {
            if ch.dead {
                continue;
            }
            let mut notify_peer = false;
            while let Some(mut cqe) = ch.pending_cqes.pop_front() {
                let prev_off = cqe.tx_off;
                match try_pump_reply(&mut ch.cq, &mut cqe) {
                    Ok(true) => {
                        did_work = true;
                        notify_peer = true;
                    }
                    Ok(false) => {
                        if cqe.tx_off > prev_off {
                            did_work = true;
                            notify_peer = true;
                        }
                        ch.pending_cqes.push_front(cqe);
                        break;
                    }
                    Err(()) => {
                        if ch.fatal_on_corrupt {
                            uprintln!("EL0[wasm-worker-{worker_id}]: FAIL {} CQ corrupt", ch.label);
                            return Err(SysError::Fault);
                        }
                        uprintln!(
                            "EL0[wasm-worker-{worker_id}]: quarantining dead {} channel (CQ corrupt)",
                            ch.label
                        );
                        ch.dead = true;
                        ch.pending_cqes.clear();
                        ch.rx_chunks.clear();
                        break;
                    }
                }
            }
            if ch.dead {
                continue;
            }

            if !ch.rx_chunks.is_empty() {
                let now_ms = user::clock_ms();
                ch.rx_chunks.retain(|_, st| {
                    now_ms.saturating_sub(st.age_key().0) <= RX_CHUNK_TIMEOUT_MS
                });
            }
            for _ in 0..NET_RING_CAP {
                if !ch.pending_cqes.is_empty()
                    || unsafe { (*deploy_shm).seq.load(Ordering::Acquire) } != last_deploy_seq
                    || (unsafe { (*deploy_shm).quarantined_mask.load(Ordering::Acquire) }
                        & worker_bit)
                        != 0
                {
                    break;
                }
                let (req_id, sq_flags, plen) = match ch.sq.try_recv_flags(&mut ipc_buf) {
                    Ok(Some(v)) => v,
                    Ok(None) => break,
                    Err(_) => {
                        if ch.fatal_on_corrupt {
                            uprintln!("EL0[wasm-worker-{worker_id}]: FAIL {} SQ corrupt", ch.label);
                            return Err(SysError::Fault);
                        }
                        uprintln!(
                            "EL0[wasm-worker-{worker_id}]: quarantining dead {} channel (SQ corrupt)",
                            ch.label
                        );
                        ch.dead = true;
                        ch.pending_cqes.clear();
                        ch.rx_chunks.clear();
                        break;
                    }
                };
                did_work = true;
                let is_start = (sq_flags & RING_FLAG_CHUNK_START) != 0;
                let is_cont = (sq_flags & RING_FLAG_CHUNK_CONT) != 0;
                let is_end = (sq_flags & RING_FLAG_CHUNK_END) != 0;
                let assembled: Option<Vec<u8>> = if is_start {
                    let now_ms = user::clock_ms();
                    let seq = next_rx_seq;
                    next_rx_seq = next_rx_seq.wrapping_add(1).max(1);
                    if !ch.rx_chunks.contains_key(&req_id)
                        && ch.rx_chunks.len() >= MAX_RX_CHUNK_STREAMS
                        && let Some((&oldest_id, _)) =
                            ch.rx_chunks.iter().min_by_key(|(_, st)| st.age_key())
                    {
                        ch.rx_chunks.remove(&oldest_id);
                    }
                    if plen > MAX_NET_IPC_CHUNKED_LEN {
                        ch.rx_chunks
                            .insert(req_id, RxChunkState::Rejected { seq, started_ms: now_ms });
                        ch.pending_cqes
                            .push_back(make_cqe(req_id, 413, b"payload too large\n"));
                    } else {
                        let mut buf = Vec::new();
                        if buf.try_reserve_exact(plen).is_err() {
                            ch.rx_chunks
                                .insert(req_id, RxChunkState::Rejected { seq, started_ms: now_ms });
                            ch.pending_cqes
                                .push_back(make_cqe(req_id, 503, b"worker busy\n"));
                        } else {
                            buf.extend_from_slice(&ipc_buf[..plen]);
                            ch.rx_chunks.insert(
                                req_id,
                                RxChunkState::Accum {
                                    seq,
                                    started_ms: now_ms,
                                    chunks: 1,
                                    buf,
                                },
                            );
                        }
                    }
                    continue;
                } else if is_cont {
                    if let Some(state) = ch.rx_chunks.get_mut(&req_id) {
                        let fail_status: Option<(u16, &'static [u8], u64, u64)> = match state {
                            RxChunkState::Rejected { .. } => None,
                            RxChunkState::Accum {
                                seq,
                                started_ms,
                                chunks,
                                buf,
                            } => {
                                *chunks = chunks.saturating_add(1);
                                if *chunks >= MAX_IPC_CHUNKS
                                    || buf.len().saturating_add(plen) > MAX_NET_IPC_CHUNKED_LEN
                                {
                                    Some((413, b"payload too large\n", *seq, *started_ms))
                                } else if buf.try_reserve_exact(plen).is_err() {
                                    Some((503, b"worker busy\n", *seq, *started_ms))
                                } else {
                                    buf.extend_from_slice(&ipc_buf[..plen]);
                                    None
                                }
                            }
                        };
                        if let Some((status, msg, seq, started_ms)) = fail_status {
                            *state = RxChunkState::Rejected { seq, started_ms };
                            ch.pending_cqes.push_back(make_cqe(req_id, status, msg));
                        }
                    }
                    continue;
                } else if is_end {
                    match ch.rx_chunks.remove(&req_id) {
                        Some(RxChunkState::Accum {
                            chunks, mut buf, ..
                        }) => {
                            if chunks >= MAX_IPC_CHUNKS
                                || buf.len().saturating_add(plen) > MAX_NET_IPC_CHUNKED_LEN
                            {
                                ch.pending_cqes
                                    .push_back(make_cqe(req_id, 413, b"payload too large\n"));
                                continue;
                            }
                            if buf.try_reserve_exact(plen).is_err() {
                                ch.pending_cqes
                                    .push_back(make_cqe(req_id, 503, b"worker busy\n"));
                                continue;
                            }
                            buf.extend_from_slice(&ipc_buf[..plen]);
                            Some(buf)
                        }
                        Some(RxChunkState::Rejected { .. }) => continue,
                        None => {
                            ch.pending_cqes
                                .push_back(make_cqe(req_id, 400, b"bad chunk\n"));
                            continue;
                        }
                    }
                } else {
                    ch.rx_chunks.remove(&req_id);
                    None
                };

                let wire_slice: &[u8] = match &assembled {
                    Some(v) => v.as_slice(),
                    None => &ipc_buf[..plen],
                };
                let mut cqe = if desynced {
                    make_cqe(req_id, 503, b"worker desynced\n")
                } else {
                    let mut cap_ch = CapChannels {
                        deploy_shm,
                        worker_bit,
                        tls_sq: &mut tls_sq,
                        tls_cq: &mut tls_cq,
                        sys_sq: &mut sys_sq,
                        sys_cq: &mut sys_cq,
                        cap_buf: &mut cap_buf,
                        next_cap_req_id: &mut next_cap_req_id,
                    };
                    dispatch_request(
                        worker_id,
                        &engine,
                        &mut apps,
                        ack_ptr,
                        &mut cap_ch,
                        &mut do_bufs,
                        req_id,
                        wire_slice,
                        &mut in_buf,
                        &mut out_buf,
                    )
                };
                drop(assembled);
                let prev_off = cqe.tx_off;
                match try_pump_reply(&mut ch.cq, &mut cqe) {
                    Ok(true) => notify_peer = true,
                    Ok(false) => {
                        if cqe.tx_off > prev_off {
                            notify_peer = true;
                        }
                        ch.pending_cqes.push_back(cqe);
                    }
                    Err(()) => {
                        if ch.fatal_on_corrupt {
                            uprintln!("EL0[wasm-worker-{worker_id}]: FAIL {} CQ corrupt", ch.label);
                            return Err(SysError::Fault);
                        }
                        uprintln!(
                            "EL0[wasm-worker-{worker_id}]: quarantining dead {} channel (CQ corrupt)",
                            ch.label
                        );
                        ch.dead = true;
                        ch.pending_cqes.clear();
                        ch.rx_chunks.clear();
                        break;
                    }
                }
            }
            if !ch.dead && notify_peer && let Some(ep) = ch.notify_ep && user::notify(ep).is_err() {
                uprintln!(
                    "EL0[wasm-worker-{worker_id}]: quarantining dead {} channel (notify error)",
                    ch.label
                );
                ch.dead = true;
                ch.pending_cqes.clear();
                ch.rx_chunks.clear();
            }
        }

        if did_work {
            continue;
        }
        if http_chans
            .iter()
            .any(|ch| !ch.dead && !ch.pending_cqes.is_empty())
        {
            user::yield_now();
            continue;
        }
        if unsafe { (*deploy_shm).seq.load(Ordering::Acquire) } != last_deploy_seq {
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
    inline_bundle: &[u8],
    chunk_buf: Option<Vec<u8>>,
    apps: &BTreeMap<String, AppSlot>,
) -> Result<StagedDeploy, u32> {
    if !is_valid_app_name(app_bytes) {
        return Err(ACK_ERR_PARSE);
    }
    let app_name = core::str::from_utf8(app_bytes).map_err(|_| ACK_ERR_PARSE)?;
    let first8 = chunk_buf.as_deref().unwrap_or(inline_bundle);

    if first8.starts_with(APP_BUNDLE_MAGIC) {
        prepare_alkrap01(
            worker_id,
            prepare_seq,
            engine,
            pubkey,
            app_name,
            inline_bundle,
            chunk_buf,
            apps,
        )
    } else if first8.starts_with(b"ALKRWM01") {
        prepare_alkrwm01(
            worker_id,
            prepare_seq,
            engine,
            pubkey,
            app_name,
            app_bytes,
            inline_bundle,
            chunk_buf,
            apps,
        )
    } else {
        Err(ACK_ERR_PARSE)
    }
}

#[allow(clippy::too_many_arguments)]
fn prepare_alkrap01(
    worker_id: u64,
    prepare_seq: u64,
    engine: &Engine,
    pubkey: &[u8; 32],
    app_name: &str,
    inline_bundle: &[u8],
    chunk_buf: Option<Vec<u8>>,
    apps: &BTreeMap<String, AppSlot>,
) -> Result<StagedDeploy, u32> {
    let chunk_kib = chunk_buf
        .as_ref()
        .map_or(0u32, |v| v.capacity().div_ceil(1024) as u32);
    let (manifest, new_format, body_sha256, new_cwasm_kib, modules) = {
        let local_bundle = chunk_buf.as_deref().unwrap_or(inline_bundle);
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
        let mut total_cwasm_bytes = 0usize;
        for (meta, blob) in parsed.manifest.modules.iter().zip(parsed.modules.iter()) {
            if sha256_bytes(blob) != meta.cwasm_sha256 {
                uprintln!("EL0[wasm-worker-{worker_id}]: rejected ALKRAP01 '{app_name}' module SHA-256 mismatch");
                return Err(ACK_ERR_SIG);
            }
            total_cwasm_bytes = total_cwasm_bytes.saturating_add(blob.len());
        }
        if validate_manifest(&parsed.manifest).is_err() {
            return Err(ACK_ERR_LIMITS);
        }

        let body_sha256 = sha256_bytes(parsed.manifest_bytes);
        let new_format = if parsed.manifest.format_version == APP_MANIFEST_FORMAT_V2 {
            APP_FORMAT_AP02
        } else {
            APP_FORMAT_AP01
        };
        if let Some(existing) = apps.get(app_name) {
            if new_format < existing.format {
                uprintln!(
                    "EL0[wasm-worker-{worker_id}]: rejected format downgrade for '{app_name}' ({new_format} < {})",
                    existing.format
                );
                return Err(ACK_ERR_DOWNGRADE);
            }
            if parsed.manifest.version == existing.version
                && existing.format == new_format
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

        // Pre-deserialize per-app AND worker-wide aggregate budget check covering BOTH peaks:
        //  1) Deserialize peak: `live_budget + chunk_buf + 1.5x new_cwasm`
        //  2) Instantiate peak (after `chunk_buf` is unmapped): `live_budget + 1.5x new_cwasm + new_mem`
        let total_mem_kib: u32 = parsed
            .manifest
            .objects
            .iter()
            .try_fold(0u32, |acc, o| acc.checked_add(o.limits.max_memory_kib))
            .ok_or(ACK_ERR_BUDGET)?;
        let new_cwasm_kib = total_cwasm_bytes.div_ceil(1024) as u32;
        let new_deser_kib = new_cwasm_kib.saturating_mul(3) / 2;
        let live_budget = worker_total_budget_kib(apps);
        let deser_peak = live_budget
            .checked_add(chunk_kib)
            .and_then(|v| v.checked_add(new_deser_kib));
        let inst_peak = live_budget
            .checked_add(new_deser_kib)
            .and_then(|v| v.checked_add(total_mem_kib));
        if total_mem_kib > OS_MAX_APP_TOTAL_MEM_KIB
            || deser_peak.is_none_or(|sum| sum > WORKER_MAX_TOTAL_BUDGET_KIB)
            || inst_peak.is_none_or(|sum| sum > WORKER_MAX_TOTAL_BUDGET_KIB)
        {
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
        (parsed.manifest, new_format, body_sha256, new_cwasm_kib, modules)
    };
    // Immediately unmap any multi-MiB chunk reassembly buffer back to EL1 BEFORE instantiating
    // any guest linear memory!
    drop(chunk_buf);

    // Instantiate EVERY declared object in its own isolated Store and run its healthcheck.
    let obj_max_io = if new_format == APP_FORMAT_AP02 {
        MAX_USER_ACTOR_IO_LEN
    } else {
        MAX_ACTOR_IO_LEN
    };
    let mut objects: Vec<LiveObject> = Vec::with_capacity(manifest.objects.len());
    for spec in &manifest.objects {
        let module_idx = usize::from(spec.module_idx);
        let module = modules.get(module_idx).ok_or(ACK_ERR_PARSE)?;
        let (step_name, health_name) = export_names(&spec.export);
        let max_mem = (spec.limits.max_memory_kib as usize).saturating_mul(1024);
        let mut inst = GuestInstance::instantiate_with_max_io(
            engine,
            module,
            max_mem,
            spec.limits.max_fuel,
            &step_name,
            &health_name,
            false,
            obj_max_io,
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
                manifest.version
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
            max_io: obj_max_io,
            last_do_key: None,
            inst: Some(inst),
        });
    }

    Ok(StagedDeploy {
        prepare_seq,
        app_name: String::from(app_name),
        version: manifest.version,
        action: StagedAction::Swap(AppSlot {
            version: manifest.version,
            format: new_format,
            body_sha256,
            cwasm_kib: new_cwasm_kib,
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
    inline_bundle: &[u8],
    chunk_buf: Option<Vec<u8>>,
    apps: &BTreeMap<String, AppSlot>,
) -> Result<StagedDeploy, u32> {
    let chunk_kib = chunk_buf
        .as_ref()
        .map_or(0u32, |v| v.capacity().div_ceil(1024) as u32);
    let (ver, body_sha256, new_cwasm_kib, module) = {
        let local_bundle = chunk_buf.as_deref().unwrap_or(inline_bundle);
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
            if existing.format > APP_FORMAT_WM01 {
                uprintln!(
                    "EL0[wasm-worker-{worker_id}]: rejected format downgrade to ALKRWM01 for '{app_name}'"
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

        let new_cwasm_kib = parsed.cwasm.len().div_ceil(1024) as u32;
        let new_deser_kib = new_cwasm_kib.saturating_mul(3) / 2;
        let live_budget = worker_total_budget_kib(apps);
        let deser_peak = live_budget
            .checked_add(chunk_kib)
            .and_then(|v| v.checked_add(new_deser_kib));
        let inst_peak = live_budget
            .checked_add(new_deser_kib)
            .and_then(|v| v.checked_add(USER_MAX_MEM_KIB));
        if deser_peak.is_none_or(|sum| sum > WORKER_MAX_TOTAL_BUDGET_KIB)
            || inst_peak.is_none_or(|sum| sum > WORKER_MAX_TOTAL_BUDGET_KIB)
        {
            return Err(ACK_ERR_BUDGET);
        }

        // Safety: `parsed.cwasm` was cryptographically signed by `deploy.pub`.
        let module = unsafe { Module::deserialize(engine, parsed.cwasm) }.map_err(|_| {
            uprintln!("EL0[wasm-worker-{worker_id}]: deploy '{app_name}' deserialize failed");
            ACK_ERR_ABI
        })?;
        (ver, body_sha256, new_cwasm_kib, module)
    };
    drop(chunk_buf);
    let limits = ObjectLimits {
        max_fuel: USER_STEP_FUEL,
        max_memory_kib: USER_MAX_MEM_KIB,
        max_turns: OS_DEFAULT_TURNS,
        reply_timeout_ms: 4_000,
    };
    let mut inst = GuestInstance::instantiate(
        engine,
        &module,
        (limits.max_memory_kib as usize) * 1024,
        limits.max_fuel,
        "alakir_step",
        "alakir_healthcheck",
        false,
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
        max_io: MAX_ACTOR_IO_LEN,
        last_do_key: None,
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
            cwasm_kib: new_cwasm_kib,
            modules,
            objects,
            reqs: 0,
            traps: 0,
        }),
    })
}

struct CapChannels<'a> {
    deploy_shm: *const DeployShm,
    worker_bit: u32,
    tls_sq: &'a mut NetSqProducer,
    tls_cq: &'a mut NetCqConsumer,
    sys_sq: &'a mut NetSqProducer,
    sys_cq: &'a mut NetCqConsumer,
    cap_buf: &'a mut [u8],
    next_cap_req_id: &'a mut u64,
}

#[allow(clippy::too_many_arguments)]
fn dispatch_request(
    worker_id: u64,
    engine: &Engine,
    apps: &mut BTreeMap<String, AppSlot>,
    ack_ptr: *const WorkerAckShm,
    caps: &mut CapChannels<'_>,
    do_bufs: &mut [DoIoBufPair],
    req_id: u64,
    wire: &[u8],
    in_buf: &mut [u8],
    out_buf: &mut [u8],
) -> WorkerReply {
    let (method, path, headers, body): (&[u8], &[u8], &[u8], &[u8]) =
        if let Some(v2) = decode_http_wire_v2(wire) {
            (v2.method, v2.path, v2.headers, v2.body)
        } else if let Some((m, p, b)) = decode_http_wire(wire) {
            (m, p, &[], b)
        } else {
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
        // - Manifest ALKRAP01 (v1 & v2): strictly `/w/<app>/<object>[/<subpath>]` (`Worker` kind only)
        let (obj_idx, subpath) = if slot.format >= APP_FORMAT_AP01 {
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

        let first_in_len = if slot.format == APP_FORMAT_AP02 {
            let now_unix_ms = user::wall_clock_ms();
            let mut rand_seed = [0u8; 32];
            if user::getrandom(&mut rand_seed) != Ok(32) {
                return make_cqe(req_id, 503, b"rng unavailable\n");
            }
            let encoded = encode_http_input_v2(
                in_buf,
                req_id,
                now_unix_ms,
                &rand_seed,
                method,
                subpath,
                headers,
                body,
            );
            rand_seed.zeroize();
            let Some(n) = encoded else {
                return make_cqe(req_id, 413, b"payload too large\n");
            };
            n
        } else {
            let Some(n) = encode_http_input(in_buf, req_id, method, subpath, body) else {
                return make_cqe(req_id, 413, b"payload too large\n");
            };
            n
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
            .set_fuel(max_fuel)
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
                caps,
                do_bufs,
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

enum TurnInput {
    Err {
        io_id: u64,
        code: u8,
    },
    Done {
        io_id: u64,
        status: u16,
        payload: Zeroizing<Vec<u8>>,
    },
}

fn try_copy_zeroizing(src: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(src.len()).ok()?;
    out.extend_from_slice(src);
    Some(out)
}

/// Reserve a turn-delivery margin (`(rem / 4).clamp(1, 250)` ms when `rem >= 2`) before
/// `parent_deadline_ms` so timed-out sub-caps deliver `ActorInput::CmdErr(Timeout)` cleanly
/// on the next turn instead of tripping the hard `504 worker timeout` Store abort.
#[inline]
fn sub_cap_deadline(now_ms: u64, parent_deadline_ms: u64) -> u64 {
    let rem = parent_deadline_ms.saturating_sub(now_ms);
    if rem <= 1 {
        return now_ms.saturating_add(1);
    }
    let margin = (rem / 4).clamp(1, 250);
    now_ms.saturating_add(rem.saturating_sub(margin).max(1))
}

/// Synchronously execute one capability RPC over `SHM_TLS_WORKER` or `SHM_SYS_WORKER`
/// bounded by `deadline_ms` and worker quarantine.
#[allow(clippy::too_many_arguments)]
fn call_ring_cap(
    deploy_shm: *const DeployShm,
    worker_bit: u32,
    notify_ep: CapSlot,
    sq: &mut NetSqProducer,
    cq: &mut NetCqConsumer,
    buf: &mut [u8],
    next_cap_req_id: &mut u64,
    io_id: u64,
    wire_len: usize,
    deadline_ms: u64,
) -> TurnInput {
    let cap_req_id = *next_cap_req_id;
    *next_cap_req_id = next_cap_req_id.wrapping_add(1).max(1);
    if sq.try_send(cap_req_id, &buf[..wire_len]).is_err() {
        buf[..wire_len].zeroize();
        let _ = user::notify(notify_ep);
        for _ in 0..NET_RING_CAP {
            match cq.try_recv(buf) {
                Ok(Some((_, _, n))) => buf[..n].zeroize(),
                _ => break,
            }
        }
        return TurnInput::Err {
            io_id,
            code: CMD_ERR_IO,
        };
    }
    buf[..wire_len].zeroize();
    if user::notify(notify_ep).is_err() {
        return TurnInput::Err {
            io_id,
            code: CMD_ERR_IO,
        };
    }
    loop {
        if (unsafe { (*deploy_shm).quarantined_mask.load(Ordering::Acquire) } & worker_bit) != 0 {
            return TurnInput::Err {
                io_id,
                code: CMD_ERR_IO,
            };
        }
        match cq.try_recv(buf) {
            Ok(Some((rid, status, plen))) => {
                if rid != cap_req_id {
                    buf[..plen].zeroize();
                    continue;
                }
                if status == 0 {
                    let code = if plen >= 1 && is_valid_cmd_err_code(buf[0]) {
                        buf[0]
                    } else {
                        CMD_ERR_IO
                    };
                    buf[..plen].zeroize();
                    return TurnInput::Err { io_id, code };
                }
                let Some(payload) = try_copy_zeroizing(&buf[..plen]) else {
                    buf[..plen].zeroize();
                    return TurnInput::Err {
                        io_id,
                        code: CMD_ERR_IO,
                    };
                };
                buf[..plen].zeroize();
                return TurnInput::Done {
                    io_id,
                    status,
                    payload,
                };
            }
            Ok(None) => {
                if user::clock_ms() >= deadline_ms {
                    return TurnInput::Err {
                        io_id,
                        code: CMD_ERR_TIMEOUT,
                    };
                }
                user::yield_now();
            }
            Err(_) => {
                return TurnInput::Err {
                    io_id,
                    code: CMD_ERR_IO,
                };
            }
        }
    }
}

fn drain_stale_cap_cqs(caps: &mut CapChannels<'_>) {
    for _ in 0..NET_RING_CAP {
        match caps.tls_cq.try_recv(caps.cap_buf) {
            Ok(Some((_, _, n))) => caps.cap_buf[..n].zeroize(),
            _ => break,
        }
    }
    for _ in 0..NET_RING_CAP {
        match caps.sys_cq.try_recv(caps.cap_buf) {
            Ok(Some((_, _, n))) => caps.cap_buf[..n].zeroize(),
            _ => break,
        }
    }
}

fn release_do_lock_best_effort(caps: &mut CapChannels<'_>, full_key: &[u8]) {
    let Some(n) = encode_worker_sys_do_unlock(caps.cap_buf, full_key) else {
        return;
    };
    let dl = user::clock_ms().saturating_add(200);
    let _ = call_ring_cap(
        caps.deploy_shm,
        caps.worker_bit,
        WORKER_CAP_SYS_EP,
        caps.sys_sq,
        caps.sys_cq,
        caps.cap_buf,
        caps.next_cap_req_id,
        0,
        n,
        dl,
    );
}

/// Owned Durable Object invocation extracted exclusively from a `CapGate`-authorized `CallDo`.
struct AuthorizedDoCall {
    io_id: u64,
    target_object: String,
    method: String,
    key: String,
    mode: u8,
    allow_create: bool,
    payload: Zeroizing<Vec<u8>>,
}

/// Sequentially ordered capability execution plan constructed strictly from `AuthorizedCap` proof
/// tokens (preserving exact `0..len` batch causal & FIFO order across mixed DO + immediate caps).
enum PendingAction {
    ImmediateErr {
        io_id: u64,
        code: u8,
        count_deny: bool,
    },
    TlsCap {
        io_id: u64,
        wire: Zeroizing<Vec<u8>>,
    },
    SysCap {
        io_id: u64,
        wire: Zeroizing<Vec<u8>>,
    },
    InvokeDo(AuthorizedDoCall),
}

/// Single compile-time-sealed capability planner for all user compute objects.
/// Only reachable with an `AuthorizedCap` proof token produced by `CapGate::authorize`.
/// When `ro_only` is true (inside a `DO_MODE_RO` invocation), all mutating sub-capabilities are
/// denied fail-closed.
#[allow(clippy::too_many_arguments)]
fn plan_authorized_cap(
    auth: AuthorizedCap<'_>,
    app_version: u64,
    obj_name: &str,
    io_id: u64,
    parent_deadline_ms: u64,
    ro_only: bool,
    scratch: &mut [u8],
) -> PendingAction {
    let now_ms = user::clock_ms();
    if now_ms >= parent_deadline_ms {
        return PendingAction::ImmediateErr {
            io_id,
            code: CMD_ERR_TIMEOUT,
            count_deny: false,
        };
    }
    if ro_only {
        let mutating = match auth.kind() {
            AuthorizedCapKind::QueryDb { op, .. } => (*op & !(DB_OP_SELECT | DB_OP_TIME_TRAVEL)) != 0,
            AuthorizedCapKind::CallDo { mode, .. } => *mode != DO_MODE_RO,
            AuthorizedCapKind::UserEgress { method, .. } => {
                (*method & !(EGRESS_METHOD_GET | EGRESS_METHOD_HEAD)) != 0
            }
            AuthorizedCapKind::CasOp { op, .. } => *op != CAP_CAS_READ,
            AuthorizedCapKind::StreamAppend { .. } | AuthorizedCapKind::LeaseOp { .. } => true,
            AuthorizedCapKind::ReadSecret { .. } => false,
        };
        if mutating {
            return PendingAction::ImmediateErr {
                io_id,
                code: CMD_ERR_CAP_DENIED,
                count_deny: true,
            };
        }
    }
    match auth.kind() {
        AuthorizedCapKind::ReadSecret { app, secret } => {
            let Some(n) = encode_worker_cap_read_secret(
                scratch,
                app.as_bytes(),
                app_version,
                obj_name.as_bytes(),
                secret.as_bytes(),
            ) else {
                return PendingAction::ImmediateErr {
                    io_id,
                    code: CMD_ERR_CAP_DENIED,
                    count_deny: true,
                };
            };
            let wire = try_copy_zeroizing(&scratch[..n]);
            scratch[..n].zeroize();
            match wire {
                Some(wire) => PendingAction::TlsCap { io_id, wire },
                None => PendingAction::ImmediateErr {
                    io_id,
                    code: CMD_ERR_IO,
                    count_deny: false,
                },
            }
        }
        AuthorizedCapKind::UserEgress {
            app,
            host,
            method,
            path,
            body,
            max_resp_bytes,
            ..
        } => {
            let cap_dl = sub_cap_deadline(now_ms, parent_deadline_ms);
            let rem_ms = cap_dl
                .saturating_sub(now_ms)
                .clamp(1, u64::from(OS_MAX_REPLY_TIMEOUT_MS)) as u32;
            let Some(n) = encode_worker_cap_user_egress(
                scratch,
                app.as_bytes(),
                app_version,
                obj_name.as_bytes(),
                host.as_bytes(),
                *method,
                *max_resp_bytes,
                rem_ms,
                path.as_bytes(),
                body,
            ) else {
                return PendingAction::ImmediateErr {
                    io_id,
                    code: CMD_ERR_CAP_DENIED,
                    count_deny: true,
                };
            };
            let wire = try_copy_zeroizing(&scratch[..n]);
            scratch[..n].zeroize();
            match wire {
                Some(wire) => PendingAction::TlsCap { io_id, wire },
                None => PendingAction::ImmediateErr {
                    io_id,
                    code: CMD_ERR_IO,
                    count_deny: false,
                },
            }
        }
        AuthorizedCapKind::QueryDb {
            app,
            db,
            branch,
            op,
            sql,
            max_rows,
            row_scope,
            ..
        } => {
            if (*op & DB_OP_BRANCH) != 0 {
                return PendingAction::ImmediateErr {
                    io_id,
                    code: CMD_ERR_NOT_IMPLEMENTED,
                    count_deny: false,
                };
            }
            let mut timeline = FmtBuf::<128>::new();
            if write!(timeline, "u/{app}/{db}/{branch}").is_err() {
                return PendingAction::ImmediateErr {
                    io_id,
                    code: CMD_ERR_CAP_DENIED,
                    count_deny: true,
                };
            }
            let (scol, sval) = match row_scope {
                Some(rs) => (rs.column.as_bytes(), rs.principal.as_bytes()),
                None => (b"".as_slice(), b"".as_slice()),
            };
            let Some(n) = encode_worker_sys_query_db(
                scratch,
                timeline.as_bytes(),
                sql,
                *max_rows,
                scol,
                sval,
            ) else {
                return PendingAction::ImmediateErr {
                    io_id,
                    code: CMD_ERR_CAP_DENIED,
                    count_deny: true,
                };
            };
            let wire = try_copy_zeroizing(&scratch[..n]);
            scratch[..n].zeroize();
            match wire {
                Some(wire) => PendingAction::SysCap { io_id, wire },
                None => PendingAction::ImmediateErr {
                    io_id,
                    code: CMD_ERR_IO,
                    count_deny: false,
                },
            }
        }
        AuthorizedCapKind::CallDo {
            target_object,
            method,
            key,
            mode,
            allow_create,
            payload,
            ..
        } => {
            let Some(owned_payload) = try_copy_zeroizing(payload) else {
                return PendingAction::ImmediateErr {
                    io_id,
                    code: CMD_ERR_IO,
                    count_deny: false,
                };
            };
            PendingAction::InvokeDo(AuthorizedDoCall {
                io_id,
                target_object: String::from(*target_object),
                method: String::from(*method),
                key: String::from(*key),
                mode: *mode,
                allow_create: *allow_create,
                payload: owned_payload,
            })
        }
        AuthorizedCapKind::CasOp { .. }
        | AuthorizedCapKind::StreamAppend { .. }
        | AuthorizedCapKind::LeaseOp { .. } => PendingAction::ImmediateErr {
            io_id,
            code: CMD_ERR_NOT_IMPLEMENTED,
            count_deny: false,
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_pending_actions(
    worker_id: u64,
    engine: &Engine,
    app_name: &str,
    slot: &mut AppSlot,
    ack_ptr: *const WorkerAckShm,
    caps: &mut CapChannels<'_>,
    do_bufs: &mut [DoIoBufPair],
    do_calls_by_target: &mut BTreeMap<String, u16>,
    active_do_mask: u8,
    parent_deadline_ms: u64,
    actions: Vec<PendingAction>,
    turn_inputs: &mut VecDeque<TurnInput>,
) {
    for action in actions {
        let res = match action {
            PendingAction::ImmediateErr {
                io_id,
                code,
                count_deny,
            } => {
                if count_deny {
                    unsafe {
                        (*ack_ptr).caps_denied_total.fetch_add(1, Ordering::Relaxed);
                    }
                }
                TurnInput::Err { io_id, code }
            }
            PendingAction::TlsCap { io_id, wire } => {
                drain_stale_cap_cqs(caps);
                let now_ms = user::clock_ms();
                if now_ms >= parent_deadline_ms {
                    TurnInput::Err {
                        io_id,
                        code: CMD_ERR_TIMEOUT,
                    }
                } else if wire.len() > caps.cap_buf.len() {
                    TurnInput::Err {
                        io_id,
                        code: CMD_ERR_IO,
                    }
                } else {
                    caps.cap_buf[..wire.len()].copy_from_slice(&wire);
                    let dl = sub_cap_deadline(now_ms, parent_deadline_ms);
                    let out = call_ring_cap(
                        caps.deploy_shm,
                        caps.worker_bit,
                        WORKER_CAP_TLS_EP,
                        caps.tls_sq,
                        caps.tls_cq,
                        caps.cap_buf,
                        caps.next_cap_req_id,
                        io_id,
                        wire.len(),
                        dl,
                    );
                    if let TurnInput::Err {
                        code: CMD_ERR_CAP_DENIED,
                        ..
                    } = out
                    {
                        unsafe {
                            (*ack_ptr).caps_denied_total.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    out
                }
            }
            PendingAction::SysCap { io_id, wire } => {
                drain_stale_cap_cqs(caps);
                let now_ms = user::clock_ms();
                if now_ms >= parent_deadline_ms {
                    TurnInput::Err {
                        io_id,
                        code: CMD_ERR_TIMEOUT,
                    }
                } else if wire.len() > caps.cap_buf.len() {
                    TurnInput::Err {
                        io_id,
                        code: CMD_ERR_IO,
                    }
                } else {
                    caps.cap_buf[..wire.len()].copy_from_slice(&wire);
                    let dl = sub_cap_deadline(now_ms, parent_deadline_ms);
                    let out = call_ring_cap(
                        caps.deploy_shm,
                        caps.worker_bit,
                        WORKER_CAP_SYS_EP,
                        caps.sys_sq,
                        caps.sys_cq,
                        caps.cap_buf,
                        caps.next_cap_req_id,
                        io_id,
                        wire.len(),
                        dl,
                    );
                    if let TurnInput::Err {
                        code: CMD_ERR_CAP_DENIED,
                        ..
                    } = out
                    {
                        unsafe {
                            (*ack_ptr).caps_denied_total.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    out
                }
            }
            PendingAction::InvokeDo(inv) => execute_do_invocation(
                worker_id,
                engine,
                app_name,
                slot,
                ack_ptr,
                caps,
                do_bufs,
                do_calls_by_target,
                active_do_mask,
                inv,
                parent_deadline_ms,
            ),
        };
        turn_inputs.push_back(res);
    }
}

/// Execute an intra-app Durable Object invocation (`AuthorizedDoCall`) in the target DO's isolated
/// `Store`, serialized per key across SMP workers by `wasm-sys` exclusive write locks and backed
/// by strongly consistent atomic-CAS state in `mini-neon` (`_do_state`).
#[allow(clippy::too_many_arguments)]
fn execute_do_invocation(
    worker_id: u64,
    engine: &Engine,
    app_name: &str,
    slot: &mut AppSlot,
    ack_ptr: *const WorkerAckShm,
    caps: &mut CapChannels<'_>,
    do_bufs: &mut [DoIoBufPair],
    do_calls_by_target: &mut BTreeMap<String, u16>,
    active_do_mask: u8,
    inv: AuthorizedDoCall,
    req_deadline_ms: u64,
) -> TurnInput {
    let io_id = inv.io_id;
    let Some(((do_in_buf, do_out_buf), rest_do_bufs)) = do_bufs.split_first_mut() else {
        return TurnInput::Err {
            io_id,
            code: CMD_ERR_CAP_DENIED,
        };
    };
    let Some(target_idx) = slot
        .objects
        .iter()
        .position(|o| o.name == inv.target_object && o.kind == ObjectKind::Do)
    else {
        return TurnInput::Err {
            io_id,
            code: CMD_ERR_NOT_FOUND,
        };
    };
    // Block re-entrant calls into an already-active DO Store (`A -> A` or `A -> B -> A`).
    let target_bit = 1u8.checked_shl(target_idx as u32).unwrap_or(0);
    if target_bit == 0 || (active_do_mask & target_bit) != 0 {
        return TurnInput::Err {
            io_id,
            code: CMD_ERR_CAP_DENIED,
        };
    }
    let next_do_mask = active_do_mask | target_bit;

    // Bound DO execution by both its own `limits.reply_timeout_ms` AND outer turn-delivery margin!
    let start_ms = user::clock_ms();
    if start_ms >= req_deadline_ms {
        return TurnInput::Err {
            io_id,
            code: CMD_ERR_TIMEOUT,
        };
    }
    let do_own_dl =
        start_ms.saturating_add(u64::from(slot.objects[target_idx].limits.reply_timeout_ms));
    let do_deadline_ms = do_own_dl.min(sub_cap_deadline(start_ms, req_deadline_ms));

    // 1. Acquire per-key exclusive write lock (for RW/CAST) & load authoritative persisted state.
    let mut full_key = FmtBuf::<256>::new();
    if write!(full_key, "{app_name}:{}:{}", inv.target_object, inv.key).is_err() {
        return TurnInput::Err {
            io_id,
            code: CMD_ERR_CAP_DENIED,
        };
    }
    let lock_rw = inv.mode != DO_MODE_RO;
    let (exists, ver, cur_state) = loop {
        drain_stale_cap_cqs(caps);
        let now_ms = user::clock_ms();
        if now_ms >= do_deadline_ms {
            return TurnInput::Err {
                io_id,
                code: CMD_ERR_TIMEOUT,
            };
        }
        let Some(get_n) = encode_worker_sys_do_get(caps.cap_buf, full_key.as_bytes(), lock_rw)
        else {
            return TurnInput::Err {
                io_id,
                code: CMD_ERR_CAP_DENIED,
            };
        };
        let get_dl = sub_cap_deadline(now_ms, do_deadline_ms);
        match call_ring_cap(
            caps.deploy_shm,
            caps.worker_bit,
            WORKER_CAP_SYS_EP,
            caps.sys_sq,
            caps.sys_cq,
            caps.cap_buf,
            caps.next_cap_req_id,
            io_id,
            get_n,
            get_dl,
        ) {
            TurnInput::Done { status: 423, .. } => {
                // Contended per-key DO lock held by peer worker -> yield cleanly and retry!
                if user::clock_ms() >= do_deadline_ms {
                    return TurnInput::Err {
                        io_id,
                        code: CMD_ERR_TIMEOUT,
                    };
                }
                user::yield_now();
            }
            TurnInput::Done {
                status: 200,
                payload,
                ..
            } if payload.len() >= 9 => {
                let ex = payload[0] == 1;
                let v = u64::from_le_bytes(payload[1..9].try_into().unwrap_or([0; 8]));
                let Some(st_copy) = try_copy_zeroizing(&payload[9..]) else {
                    if lock_rw {
                        release_do_lock_best_effort(caps, full_key.as_bytes());
                    }
                    return TurnInput::Err {
                        io_id,
                        code: CMD_ERR_IO,
                    };
                };
                break (ex, v, st_copy);
            }
            TurnInput::Err { code, .. } => return TurnInput::Err { io_id, code },
            _ => {
                return TurnInput::Err {
                    io_id,
                    code: CMD_ERR_IO,
                };
            }
        }
    };

    if !exists && !inv.allow_create {
        if lock_rw {
            release_do_lock_best_effort(caps, full_key.as_bytes());
        }
        return TurnInput::Err {
            io_id,
            code: CMD_ERR_NOT_FOUND,
        };
    }

    // 2. Ensure target DO's `Store` is strictly isolated per instance key (`$self`):
    //    switching keys re-instantiates a fresh `Store` so linear memory never leaks across tenants!
    let key_changed = slot.objects[target_idx].last_do_key.as_deref() != Some(inv.key.as_str());
    if slot.objects[target_idx].inst.is_none() || key_changed {
        slot.objects[target_idx].inst = None;
        if slot.objects[target_idx]
            .instantiate_fresh(engine, &slot.modules)
            .is_err()
        {
            slot.objects[target_idx].last_do_key = None;
            if lock_rw {
                release_do_lock_best_effort(caps, full_key.as_bytes());
            }
            return TurnInput::Err {
                io_id,
                code: CMD_ERR_IO,
            };
        }
        slot.objects[target_idx].last_do_key = Some(inv.key.clone());
    }
    let max_fuel = slot.objects[target_idx].limits.max_fuel;
    let max_turns = usize::from(slot.objects[target_idx].limits.max_turns.max(1));
    if slot.objects[target_idx]
        .inst
        .as_mut()
        .expect("do inst checked Some")
        .set_fuel(max_fuel)
        .is_err()
    {
        reset_object(worker_id, engine, app_name, slot, target_idx, ack_ptr, "Fuel");
        if lock_rw {
            release_do_lock_best_effort(caps, full_key.as_bytes());
        }
        return TurnInput::Err {
            io_id,
            code: CMD_ERR_IO,
        };
    }

    let call_id = *caps.next_cap_req_id;
    *caps.next_cap_req_id = caps.next_cap_req_id.wrapping_add(1).max(1);
    let now_unix_ms = user::wall_clock_ms();
    let mut rand_seed = [0u8; 32];
    if user::getrandom(&mut rand_seed) != Ok(32) {
        if lock_rw {
            release_do_lock_best_effort(caps, full_key.as_bytes());
        }
        return TurnInput::Err {
            io_id,
            code: CMD_ERR_IO,
        };
    }
    let encoded_first = encode_do_call_input(
        do_in_buf,
        call_id,
        inv.mode,
        now_unix_ms,
        &rand_seed,
        inv.key.as_bytes(),
        inv.method.as_bytes(),
        &cur_state,
        &inv.payload,
    );
    rand_seed.zeroize();
    let Some(mut cur_in_len) = encoded_first else {
        do_in_buf.zeroize();
        if lock_rw {
            release_do_lock_best_effort(caps, full_key.as_bytes());
        }
        return TurnInput::Err {
            io_id,
            code: CMD_ERR_IO,
        };
    };

    let mut turn_inputs: VecDeque<TurnInput> = VecDeque::new();

    for turn in 0..max_turns {
        if turn > 0 {
            if user::clock_ms() >= do_deadline_ms {
                reset_object(worker_id, engine, app_name, slot, target_idx, ack_ptr, "DoTimeout");
                if lock_rw {
                    release_do_lock_best_effort(caps, full_key.as_bytes());
                }
                return TurnInput::Err {
                    io_id,
                    code: CMD_ERR_TIMEOUT,
                };
            }
            let Some(next_in) = turn_inputs.pop_front() else {
                reset_object(worker_id, engine, app_name, slot, target_idx, ack_ptr, "DoNoReply");
                if lock_rw {
                    release_do_lock_best_effort(caps, full_key.as_bytes());
                }
                return TurnInput::Err {
                    io_id,
                    code: CMD_ERR_IO,
                };
            };
            let encoded = match next_in {
                TurnInput::Err {
                    io_id: sub_io,
                    code,
                } => encode_cmd_err_input(do_in_buf, sub_io, code),
                TurnInput::Done {
                    io_id: sub_io,
                    status,
                    payload,
                } => encode_user_cap_done(do_in_buf, sub_io, status, &payload),
            };
            let Some(n) = encoded else {
                do_in_buf.zeroize();
                reset_object(worker_id, engine, app_name, slot, target_idx, ack_ptr, "DoEncode");
                if lock_rw {
                    release_do_lock_best_effort(caps, full_key.as_bytes());
                }
                return TurnInput::Err {
                    io_id,
                    code: CMD_ERR_IO,
                };
            };
            cur_in_len = n;
        }

        let step_res = slot.objects[target_idx]
            .inst
            .as_mut()
            .expect("do inst checked Some")
            .step_turn(&do_in_buf[..cur_in_len], do_out_buf);
        do_in_buf[..cur_in_len].zeroize();

        let out_len = match step_res {
            Ok(n) => n,
            Err(StepError::Trap(trap)) => {
                let reason = match trap {
                    Some(Trap::OutOfFuel) => "DoOutOfFuel",
                    Some(Trap::UnreachableCodeReached) => "DoUnreachable",
                    _ => "DoTrap",
                };
                reset_object(worker_id, engine, app_name, slot, target_idx, ack_ptr, reason);
                if lock_rw {
                    release_do_lock_best_effort(caps, full_key.as_bytes());
                }
                return TurnInput::Err {
                    io_id,
                    code: CMD_ERR_IO,
                };
            }
            Err(StepError::InputTooLarge) if turn == 0 => {
                if lock_rw {
                    release_do_lock_best_effort(caps, full_key.as_bytes());
                }
                return TurnInput::Err {
                    io_id,
                    code: CMD_ERR_IO,
                };
            }
            Err(_) => {
                reset_object(worker_id, engine, app_name, slot, target_idx, ack_ptr, "DoStepErr");
                if lock_rw {
                    release_do_lock_best_effort(caps, full_key.as_bytes());
                }
                return TurnInput::Err {
                    io_id,
                    code: CMD_ERR_IO,
                };
            }
        };

        let Some(iter) = CmdBatchIter::new(&do_out_buf[..out_len]) else {
            do_out_buf[..out_len].zeroize();
            reset_object(worker_id, engine, app_name, slot, target_idx, ack_ptr, "DoBadCmd");
            if lock_rw {
                release_do_lock_best_effort(caps, full_key.as_bytes());
            }
            return TurnInput::Err {
                io_id,
                code: CMD_ERR_IO,
            };
        };

        let mut do_reply: Option<DoReplyData> = None;
        let mut pending_caps: Vec<RawUserCap<'_>> = Vec::with_capacity(MAX_USER_CAPS_PER_BATCH);
        let mut fatal: Option<(&'static str, bool)> = None;

        for cmd in iter {
            match cmd {
                ActorCmd::ReplyDo {
                    call_id: rid,
                    status,
                    save_state,
                    state,
                    body,
                } => {
                    if do_reply.is_some()
                        || !pending_caps.is_empty()
                        || rid != call_id
                        || !(200..=599).contains(&status)
                    {
                        fatal = Some(("DoBadReply", false));
                        break;
                    }
                    // Enforce `DO_MODE_RO` immutability at runtime: RO calls CANNOT save state!
                    if inv.mode == DO_MODE_RO && save_state {
                        fatal = Some(("DoRoWriteDenied", true));
                        break;
                    }
                    let Some(state_owned) = try_copy_zeroizing(state) else {
                        fatal = Some(("DoOom", false));
                        break;
                    };
                    let body_owned = if inv.mode == DO_MODE_CAST {
                        Zeroizing::new(Vec::new())
                    } else {
                        let Some(b) = try_copy_zeroizing(body) else {
                            fatal = Some(("DoOom", false));
                            break;
                        };
                        b
                    };
                    do_reply = Some(DoReplyData {
                        status,
                        save_state,
                        state: state_owned,
                        body: body_owned,
                    });
                }
                ActorCmd::UserCap {
                    tag,
                    io_id: sub_io,
                    op,
                    target,
                    payload,
                } => {
                    if do_reply.is_some()
                        || pending_caps.len() >= MAX_USER_CAPS_PER_BATCH
                        || turn_inputs.len() + pending_caps.len() >= MAX_QUEUED_CMD_ERRS
                    {
                        fatal = Some(("DoBadCapBatch", false));
                        break;
                    }
                    pending_caps.push(RawUserCap {
                        tag,
                        io_id: sub_io,
                        op,
                        target,
                        payload,
                    });
                }
                _ => {
                    fatal = Some(("DoForbiddenCmd", true));
                    break;
                }
            }
        }

        if let Some((reason, is_cap_deny)) = fatal {
            do_out_buf[..out_len].zeroize();
            if is_cap_deny {
                unsafe {
                    (*ack_ptr).caps_denied_total.fetch_add(1, Ordering::Relaxed);
                }
            }
            reset_object(worker_id, engine, app_name, slot, target_idx, ack_ptr, reason);
            if lock_rw {
                release_do_lock_best_effort(caps, full_key.as_bytes());
            }
            return TurnInput::Err {
                io_id,
                code: if is_cap_deny {
                    CMD_ERR_CAP_DENIED
                } else {
                    CMD_ERR_IO
                },
            };
        }

        if let Some(DoReplyData {
            status,
            save_state,
            state: new_state,
            body: reply_body,
        }) = do_reply
        {
            do_out_buf[..out_len].zeroize();
            if save_state {
                drain_stale_cap_cqs(caps);
                let now_ms = user::clock_ms();
                if now_ms >= do_deadline_ms {
                    if lock_rw {
                        release_do_lock_best_effort(caps, full_key.as_bytes());
                    }
                    return TurnInput::Err {
                        io_id,
                        code: CMD_ERR_TIMEOUT,
                    };
                }
                let Some(put_n) = encode_worker_sys_do_put(
                    caps.cap_buf,
                    full_key.as_bytes(),
                    ver,
                    &new_state,
                ) else {
                    if lock_rw {
                        release_do_lock_best_effort(caps, full_key.as_bytes());
                    }
                    return TurnInput::Err {
                        io_id,
                        code: CMD_ERR_IO,
                    };
                };
                let put_dl = sub_cap_deadline(now_ms, do_deadline_ms);
                // `DoPut` releases the per-key lock atomically in `wasm-sys` upon completion.
                match call_ring_cap(
                    caps.deploy_shm,
                    caps.worker_bit,
                    WORKER_CAP_SYS_EP,
                    caps.sys_sq,
                    caps.sys_cq,
                    caps.cap_buf,
                    caps.next_cap_req_id,
                    io_id,
                    put_n,
                    put_dl,
                ) {
                    TurnInput::Done { status: 200, .. } => {}
                    TurnInput::Err { code, .. } => {
                        if lock_rw {
                            release_do_lock_best_effort(caps, full_key.as_bytes());
                        }
                        return TurnInput::Err { io_id, code };
                    }
                    _ => {
                        if lock_rw {
                            release_do_lock_best_effort(caps, full_key.as_bytes());
                        }
                        return TurnInput::Err {
                            io_id,
                            code: CMD_ERR_IO,
                        };
                    }
                }
            } else if lock_rw {
                release_do_lock_best_effort(caps, full_key.as_bytes());
            }
            if inv.mode == DO_MODE_CAST {
                return TurnInput::Done {
                    io_id,
                    status: 202,
                    payload: Zeroizing::new(Vec::new()),
                };
            }
            return TurnInput::Done {
                io_id,
                status,
                payload: reply_body,
            };
        }

        // Pass 2 inside DO: authorize sub-caps with `instance_key: Some(&inv.key)` (`$self` binding!)
        // and plan all actions BEFORE releasing `&slot.objects` so mixed batches execute in exact order!
        let mut actions: Vec<PendingAction> = Vec::with_capacity(pending_caps.len());
        {
            let do_obj = &slot.objects[target_idx];
            let ro_only = inv.mode == DO_MODE_RO;
            for raw_cap in pending_caps {
                let sub_io = raw_cap.io_id;
                let per_target_calls = extract_do_target_obj(raw_cap.target)
                    .and_then(|t| do_calls_by_target.get(t).copied())
                    .unwrap_or(0);
                let do_caller = CallerContext {
                    app_name,
                    object_name: do_obj.name.as_str(),
                    object_kind: do_obj.kind,
                    caps: &do_obj.caps,
                    instance_key: Some(inv.key.as_str()),
                    auth_sub: None,
                    do_calls_used: per_target_calls,
                };
                match CapGate::authorize(&do_caller, raw_cap) {
                    Ok(auth) => {
                        if !ro_only
                            && let AuthorizedCapKind::CallDo { target_object, .. } = auth.kind()
                        {
                            let entry = do_calls_by_target
                                .entry(String::from(*target_object))
                                .or_insert(0);
                            *entry = entry.saturating_add(1);
                        } else if ro_only
                            && let AuthorizedCapKind::CallDo {
                                target_object,
                                mode,
                                ..
                            } = auth.kind()
                            && *mode == DO_MODE_RO
                        {
                            let entry = do_calls_by_target
                                .entry(String::from(*target_object))
                                .or_insert(0);
                            *entry = entry.saturating_add(1);
                        }
                        actions.push(plan_authorized_cap(
                            auth,
                            slot.version,
                            do_obj.name.as_str(),
                            sub_io,
                            do_deadline_ms,
                            ro_only,
                            caps.cap_buf,
                        ));
                    }
                    Err(_) => {
                        actions.push(PendingAction::ImmediateErr {
                            io_id: sub_io,
                            code: CMD_ERR_CAP_DENIED,
                            count_deny: true,
                        });
                    }
                }
            }
        }
        do_out_buf[..out_len].zeroize();
        execute_pending_actions(
            worker_id,
            engine,
            app_name,
            slot,
            ack_ptr,
            caps,
            rest_do_bufs,
            do_calls_by_target,
            next_do_mask,
            do_deadline_ms,
            actions,
            &mut turn_inputs,
        );
        if turn_inputs.is_empty() {
            reset_object(worker_id, engine, app_name, slot, target_idx, ack_ptr, "DoEmptyBatch");
            if lock_rw {
                release_do_lock_best_effort(caps, full_key.as_bytes());
            }
            return TurnInput::Err {
                io_id,
                code: CMD_ERR_IO,
            };
        }
    }

    reset_object(worker_id, engine, app_name, slot, target_idx, ack_ptr, "DoTooManyTurns");
    if lock_rw {
        release_do_lock_best_effort(caps, full_key.as_bytes());
    }
    TurnInput::Err {
        io_id,
        code: CMD_ERR_IO,
    }
}

#[allow(clippy::too_many_arguments)]
fn run_multi_turn(
    worker_id: u64,
    engine: &Engine,
    app_name: &str,
    slot: &mut AppSlot,
    obj_idx: usize,
    ack_ptr: *const WorkerAckShm,
    caps: &mut CapChannels<'_>,
    do_bufs: &mut [DoIoBufPair],
    req_id: u64,
    max_turns: usize,
    first_in_len: usize,
    in_buf: &mut [u8],
    out_buf: &mut [u8],
) -> WorkerReply {
    let mut turn_inputs: VecDeque<TurnInput> = VecDeque::new();
    let mut cur_in_len = first_in_len;
    let mut do_calls_by_target: BTreeMap<String, u16> = BTreeMap::new();
    let req_start_ms = user::clock_ms();
    let reply_timeout_ms = u64::from(slot.objects[obj_idx].limits.reply_timeout_ms);
    let req_deadline_ms = req_start_ms.saturating_add(reply_timeout_ms);

    for turn in 0..max_turns {
        if turn > 0 {
            if user::clock_ms() >= req_deadline_ms {
                reset_object(worker_id, engine, app_name, slot, obj_idx, ack_ptr, "Timeout");
                return make_cqe(req_id, 504, b"worker timeout\n");
            }
            let Some(next_in) = turn_inputs.pop_front() else {
                reset_object(worker_id, engine, app_name, slot, obj_idx, ack_ptr, "NoReply");
                return make_cqe(req_id, 500, b"worker bad cmd\n");
            };
            let encoded = match next_in {
                TurnInput::Err { io_id, code } => encode_cmd_err_input(in_buf, io_id, code),
                TurnInput::Done {
                    io_id,
                    status,
                    payload,
                } => encode_user_cap_done(in_buf, io_id, status, &payload),
            };
            let Some(n) = encoded else {
                in_buf.zeroize();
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
        in_buf[..cur_in_len].zeroize();

        let out_len = match step_res {
            Ok(n) => n,
            Err(StepError::Trap(trap)) => {
                let reason = match trap {
                    Some(Trap::OutOfFuel) => "OutOfFuel",
                    Some(Trap::UnreachableCodeReached) => "Unreachable",
                    _ => "Trap",
                };
                reset_object(worker_id, engine, app_name, slot, obj_idx, ack_ptr, reason);
                return make_cqe(req_id, 500, b"worker trap\n");
            }
            Err(StepError::CopyOutOfFuel) => {
                reset_object(worker_id, engine, app_name, slot, obj_idx, ack_ptr, "CopyOutOfFuel");
                return make_cqe(req_id, 500, b"worker copy fuel\n");
            }
            Err(StepError::InputTooLarge) => {
                if turn == 0 {
                    // Input exceeded instance's dynamic I/O cap (or guest declined alloc):
                    // return 413 cleanly WITHOUT resetting the object's Store.
                    return make_cqe(req_id, 413, b"payload too large\n");
                }
                // On turn > 0 (tiny CmdErr input), declining alloc indicates dirty/OOM state.
                reset_object(worker_id, engine, app_name, slot, obj_idx, ack_ptr, "AllocFailed");
                return make_cqe(req_id, 500, b"worker error\n");
            }
            Err(StepError::Bounds) => {
                reset_object(worker_id, engine, app_name, slot, obj_idx, ack_ptr, "Bounds");
                return make_cqe(req_id, 500, b"worker bounds\n");
            }
            Err(StepError::Host) => {
                reset_object(worker_id, engine, app_name, slot, obj_idx, ack_ptr, "Host");
                return make_cqe(req_id, 500, b"worker error\n");
            }
        };

        let Some(iter) = CmdBatchIter::new(&out_buf[..out_len]) else {
            out_buf[..out_len].zeroize();
            reset_object(worker_id, engine, app_name, slot, obj_idx, ack_ptr, "BadCmd");
            return make_cqe(req_id, 500, b"worker bad cmd\n");
        };

        // Pass 1: Validate the ENTIRE command batch atomically before authorizing or dispatching
        // any `UserCap` (prevents partial side-effects if a later command in the batch is fatal).
        let mut reply: Option<WorkerReply> = None;
        let mut pending_caps: Vec<RawUserCap<'_>> = Vec::with_capacity(MAX_USER_CAPS_PER_BATCH);
        let mut batch_fatal: Option<(&'static str, bool)> = None;

        for cmd in iter {
            match cmd {
                ActorCmd::ReplyHttp {
                    req_id: r_id,
                    status,
                    body: r_body,
                } => {
                    if reply.is_some()
                        || !pending_caps.is_empty()
                        || r_id != req_id
                        || !is_valid_http_reply(status, r_body.len())
                    {
                        batch_fatal = Some(("BadReply", false));
                        break;
                    }
                    reply = Some(make_cqe_owned(req_id, status, r_body));
                }
                ActorCmd::ReplyHttpV2 {
                    req_id: r_id,
                    status,
                    headers: r_hdrs,
                    body: r_body,
                } => {
                    if slot.format != APP_FORMAT_AP02
                        || reply.is_some()
                        || !pending_caps.is_empty()
                        || r_id != req_id
                        || !is_valid_http_reply_v2(status, r_hdrs, r_body.len())
                    {
                        batch_fatal = Some(("BadReply", false));
                        break;
                    }
                    let Some(cqe_v2) = make_cqe_v2(req_id, status, r_hdrs, r_body) else {
                        batch_fatal = Some(("BadReply", false));
                        break;
                    };
                    reply = Some(cqe_v2);
                }
                ActorCmd::UserCap {
                    tag,
                    io_id,
                    op,
                    target,
                    payload,
                } => {
                    if reply.is_some()
                        || pending_caps.len() >= MAX_USER_CAPS_PER_BATCH
                        || turn_inputs.len() + pending_caps.len() >= MAX_QUEUED_CMD_ERRS
                    {
                        batch_fatal = Some(("BadUserCapBatch", false));
                        break;
                    }
                    pending_caps.push(RawUserCap {
                        tag,
                        io_id,
                        op,
                        target,
                        payload,
                    });
                }
                ActorCmd::BlockRead { .. }
                | ActorCmd::BlockWrite { .. }
                | ActorCmd::BlockFlush { .. }
                | ActorCmd::SendPeer { .. }
                | ActorCmd::EgressHttp { .. }
                | ActorCmd::ReplyDo { .. } => {
                    // System-only / DO-only commands are immediately fatal for HTTP workers!
                    batch_fatal = Some(("ForbiddenSysCmd", true));
                    break;
                }
            }
        }

        if let Some((reason, is_cap_deny)) = batch_fatal {
            out_buf[..out_len].zeroize();
            if is_cap_deny {
                unsafe {
                    (*ack_ptr).caps_denied_total.fetch_add(1, Ordering::Relaxed);
                }
            }
            reset_object(worker_id, engine, app_name, slot, obj_idx, ack_ptr, reason);
            return make_cqe(req_id, 500, b"worker bad cmd\n");
        }

        if let Some(cqe) = reply {
            out_buf[..out_len].zeroize();
            return cqe;
        }

        // Pass 2: Authorize & plan ALL buffered `UserCap`s through the single sealed `CapGate`,
        // then execute sequentially in exact `0..len` batch order!
        let mut actions: Vec<PendingAction> = Vec::with_capacity(pending_caps.len());
        {
            let obj = &slot.objects[obj_idx];
            for raw_cap in pending_caps {
                let io_id = raw_cap.io_id;
                let per_target_calls = extract_do_target_obj(raw_cap.target)
                    .and_then(|t| do_calls_by_target.get(t).copied())
                    .unwrap_or(0);
                let caller = CallerContext {
                    app_name,
                    object_name: obj.name.as_str(),
                    object_kind: obj.kind,
                    caps: &obj.caps,
                    instance_key: None,
                    auth_sub: None,
                    do_calls_used: per_target_calls,
                };
                match CapGate::authorize(&caller, raw_cap) {
                    Ok(auth) => {
                        if let AuthorizedCapKind::CallDo { target_object, .. } = auth.kind() {
                            let entry = do_calls_by_target
                                .entry(String::from(*target_object))
                                .or_insert(0);
                            *entry = entry.saturating_add(1);
                        }
                        actions.push(plan_authorized_cap(
                            auth,
                            slot.version,
                            obj.name.as_str(),
                            io_id,
                            req_deadline_ms,
                            false,
                            caps.cap_buf,
                        ));
                    }
                    Err(_) => {
                        actions.push(PendingAction::ImmediateErr {
                            io_id,
                            code: CMD_ERR_CAP_DENIED,
                            count_deny: true,
                        });
                    }
                }
            }
        }
        out_buf[..out_len].zeroize();
        execute_pending_actions(
            worker_id,
            engine,
            app_name,
            slot,
            ack_ptr,
            caps,
            do_bufs,
            &mut do_calls_by_target,
            0,
            req_deadline_ms,
            actions,
            &mut turn_inputs,
        );

        if turn_inputs.is_empty() {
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
    slot.objects[obj_idx].last_do_key = None;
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
