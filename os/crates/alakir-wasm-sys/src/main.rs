#![no_std]
#![no_main]

extern crate alloc;

use alloc::boxed::Box;
use core::panic::PanicInfo;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

use alakir_heap::El0Heap;
use alakir_os_abi::{
    ActorCmd, BLOCK_SIZE, MAX_ACTOR_IO_LEN, MAX_HTTP_BODY_LEN, MAX_NET_IPC_REQ_LEN,
    TAG_IN_BLK_FLUSH_DONE, TAG_IN_BLK_WRITE_DONE, decode_cmd, decode_http_input,
    encode_blk_read_done, encode_blk_status_done,
};
use alakir_ring::{
    Consumer, NET_PAYLOAD_BYTES, NET_RING_CAP, NetCqe, NetSqe, NetWasmChannel, Producer,
};
use alakir_syscall::{
    BlkReq, CapSlot, ElfId, MAX_CAPS, NETD_WASM_BADGE, NOTIFY_BADGE, SysError, VirtAddr,
    WASM_CAP_BLK_EP, WASM_CAP_EP, WASM_CAP_SHM_BLK, WASM_CAP_SHM_NET, uprintln,
    user::{self, SharedPage},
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
const MAX_TURNS_PER_REQ: usize = 8;

struct ActorInstance {
    store: Store<StoreLimits>,
    memory: Memory,
    alloc_fn: TypedFunc<u32, u32>,
    step_fn: TypedFunc<(u32, u32), u64>,
}

/// Reusable scratch buffers allocated once on the heap (zero per-request allocation churn).
struct Scratch {
    in_buf: [u8; 2 + BLOCK_SIZE],
    out_buf: [u8; MAX_ACTOR_IO_LEN],
    blk_buf: [u8; BLOCK_SIZE],
}

enum StepError {
    Trap(Option<Trap>),
    Bounds,
    Host,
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
            in_buf: [0; 2 + BLOCK_SIZE],
            out_buf: [0; MAX_ACTOR_IO_LEN],
            blk_buf: [0; BLOCK_SIZE],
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

    fn reset(&mut self) -> Result<(), SysError> {
        // Drop old Store + linear memory before allocating replacement so heap never peaks 2x.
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

fn abort_and_reset(actor: &mut ActorRuntime, req_id: u64, reason: &str, body: &[u8]) -> NetCqe {
    uprintln!("{TAG}: Wasm actor aborted ({reason}) — resetting Store");
    if actor.reset().is_err() {
        uprintln!("{TAG}: FAIL actor reset after abort — exiting loudly");
        user::exit(1);
    }
    make_cqe(req_id, 500, body)
}

fn blk_call_or_die(req: BlkReq) -> bool {
    match user::blk_call(WASM_CAP_BLK_EP, req) {
        Ok(()) => true,
        Err(SysError::NotFound | SysError::Fault) => {
            uprintln!("{TAG}: FAIL blkd died — exiting loudly");
            user::exit(1);
        }
        Err(_) => false,
    }
}

/// Drive the Wasm actor multi-turn state machine for one HTTP request dequeued from `NetWasmChannel`.
fn handle_http_sqe(actor: &mut ActorRuntime, shm_blk: SharedPage, sqe: &NetSqe) -> NetCqe {
    let req_len = sqe.len as usize;
    if !(5..=MAX_NET_IPC_REQ_LEN).contains(&req_len) || req_len > NET_PAYLOAD_BYTES {
        return make_cqe(sqe.req_id, 400, b"bad ipc\n");
    }
    if decode_http_input(&sqe.data[..req_len]).is_none() {
        return make_cqe(sqe.req_id, 400, b"bad ipc\n");
    }
    actor.scratch.in_buf[..req_len].copy_from_slice(&sqe.data[..req_len]);
    let mut in_len = req_len;

    for _ in 0..MAX_TURNS_PER_REQ {
        let out_len = match actor.step(in_len) {
            Ok(n) => n,
            Err(StepError::Trap(trap)) => {
                let name = match trap {
                    Some(Trap::OutOfFuel) => "OutOfFuel",
                    Some(Trap::UnreachableCodeReached) => "UnreachableCodeReached",
                    _ => "Trap",
                };
                return abort_and_reset(actor, sqe.req_id, name, b"wasm trap\n");
            }
            Err(StepError::Bounds) => {
                return abort_and_reset(actor, sqe.req_id, "Bounds", b"wasm bounds\n");
            }
            Err(StepError::Host) => {
                return abort_and_reset(actor, sqe.req_id, "HostErr", b"wasm host err\n");
            }
        };

        let next_in_len = match decode_cmd(&actor.scratch.out_buf[..out_len]) {
            Some(ActorCmd::BlockRead { lba }) => {
                let ok = blk_call_or_die(BlkReq::Read { lba });
                if ok {
                    shm_blk.read_into(0, &mut actor.scratch.blk_buf);
                } else {
                    actor.scratch.blk_buf.fill(0);
                }
                encode_blk_read_done(&mut actor.scratch.in_buf, ok, &actor.scratch.blk_buf)
            }
            Some(ActorCmd::BlockWrite { lba, data }) => {
                shm_blk.write_from(0, data);
                let ok = blk_call_or_die(BlkReq::Write { lba });
                encode_blk_status_done(&mut actor.scratch.in_buf, TAG_IN_BLK_WRITE_DONE, ok)
            }
            Some(ActorCmd::BlockFlush) => {
                let ok = blk_call_or_die(BlkReq::Flush);
                encode_blk_status_done(&mut actor.scratch.in_buf, TAG_IN_BLK_FLUSH_DONE, ok)
            }
            Some(ActorCmd::ReplyHttp { status, body }) => {
                if !(200..=599).contains(&status)
                    || ((status == 204 || status == 304) && !body.is_empty())
                {
                    return abort_and_reset(actor, sqe.req_id, "BadStatus", b"bad status\n");
                }
                if body.len() > MAX_HTTP_BODY_LEN {
                    return abort_and_reset(actor, sqe.req_id, "BodyTooLarge", b"body too large\n");
                }
                return make_cqe(sqe.req_id, status, body);
            }
            None => {
                return abort_and_reset(actor, sqe.req_id, "BadCmd", b"bad actor cmd\n");
            }
        };

        let Some(n) = next_in_len else {
            return abort_and_reset(actor, sqe.req_id, "EncodeErr", b"encode err\n");
        };
        in_len = n;
    }

    abort_and_reset(actor, sqe.req_id, "TooManyTurns", b"too many turns\n")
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
    // Safety: kernel mapped zero-initialized shared region >= size_of::<NetWasmChannel>();
    // wasm-sys is the sole SQ consumer and sole CQ producer.
    let mut net_sq = unsafe { Consumer::new(&raw const (*net_chan).sq) };
    let mut net_cq = unsafe { Producer::new(&raw const (*net_chan).cq) };

    let shm_blk = user::map_shared(WASM_CAP_SHM_BLK, SHM_BLK_VA)?;

    // Verify badge=2 block region bounds for both reads and writes (relative LBA 0..4 only).
    user::expect_err(
        user::blk_call(WASM_CAP_BLK_EP, BlkReq::Read { lba: 4 }),
        SysError::OutOfBounds,
        TAG,
        "out-of-bounds block read",
    )?;
    user::expect_err(
        user::blk_call(WASM_CAP_BLK_EP, BlkReq::Write { lba: 4 }),
        SysError::OutOfBounds,
        TAG,
        "out-of-bounds block write",
    )?;

    let mut actor = ActorRuntime::new(COUNTER_CWASM)?;
    uprintln!("{TAG}: wasmtime pulley64 ready in ring 3 (zero MMIO, cap_checks=ok, async-net-ring)");

    loop {
        let (badge, words) = user::ipc_recv(WASM_CAP_EP)?;
        if badge == NOTIFY_BADGE {
            if words[0] & NETD_WASM_BADGE.0 != 0 {
                for _ in 0..NET_RING_CAP {
                    let sqe = match net_sq.try_pop() {
                        Ok(Some(s)) => s,
                        Ok(None) => break,
                        Err(_) => {
                            uprintln!("{TAG}: FAIL netd SQ ring corrupt");
                            return Err(SysError::Fault);
                        }
                    };
                    let cqe = handle_http_sqe(&mut actor, shm_blk, &sqe);
                    if net_cq.try_push(cqe).is_err() {
                        uprintln!("{TAG}: FAIL netd CQ ring full/corrupt");
                        return Err(SysError::Fault);
                    }
                }
            }
        } else {
            // Sync IPC on #wasm is disabled (only supervisor's negative Badge(0) probe reaches here).
            let _ = user::ipc_reply([SysError::Perm.to_raw() as u64, 0, 0, 0]);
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
