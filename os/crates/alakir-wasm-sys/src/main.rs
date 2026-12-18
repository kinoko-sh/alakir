#![no_std]
#![no_main]

extern crate alloc;

mod heap;

use alloc::vec;
use alloc::vec::Vec;
use core::panic::PanicInfo;
use core::ptr;
use core::sync::atomic::{AtomicPtr, Ordering};

use alakir_os_abi::{
    ActorCmd, BLOCK_SIZE, TAG_IN_BLK_FLUSH_DONE, TAG_IN_BLK_WRITE_DONE, WASM_OP_HTTP, decode_cmd,
    encode_blk_read_done, encode_blk_status_done, encode_http_input,
};
use alakir_syscall::{
    BlkReq, CapSlot, ElfId, SysError, VirtAddr, WASM_CAP_BLK_EP, WASM_CAP_EP, WASM_CAP_SHM_BLK,
    WASM_CAP_SHM_NET, uprintln,
    user::{self, SharedPage},
};
use wasmtime::{
    Config, Engine, Instance, Memory, Module, Store, StoreLimits, StoreLimitsBuilder, TypedFunc,
};

#[global_allocator]
static HEAP: heap::El0Heap = heap::El0Heap::new();

static WASMTIME_TLS: AtomicPtr<u8> = AtomicPtr::new(ptr::null_mut());

#[unsafe(no_mangle)]
pub extern "C" fn wasmtime_tls_get() -> *mut u8 {
    WASMTIME_TLS.load(Ordering::Relaxed)
}

#[unsafe(no_mangle)]
pub extern "C" fn wasmtime_tls_set(p: *mut u8) {
    WASMTIME_TLS.store(p, Ordering::Relaxed);
}

static COUNTER_CWASM: &[u8] = include_bytes!(env!("ALAKIR_COUNTER_CWASM"));

const SHM_NET_VA: VirtAddr = VirtAddr(0x0100_0000);
const SHM_BLK_VA: VirtAddr = VirtAddr(0x0100_1000);

const STEP_FUEL: u64 = 500_000;
const ACTOR_MAX_MEM_BYTES: usize = 2 * 1024 * 1024;
const MAX_TURNS_PER_REQ: usize = 8;

struct ActorInstance {
    store: Store<StoreLimits>,
    memory: Memory,
    alloc_fn: TypedFunc<u32, u32>,
    step_fn: TypedFunc<(u32, u32), u64>,
}

struct ActorRuntime {
    engine: Engine,
    module: Module,
    inst: Option<ActorInstance>,
}

impl ActorRuntime {
    fn new(cwasm: &[u8]) -> Result<Self, SysError> {
        let mut cfg = Config::new();
        cfg.target("pulley64").map_err(|e| {
            uprintln!("EL0[wasm-sys]: cfg.target err: {e}");
            SysError::Io
        })?;
        cfg.consume_fuel(true);
        cfg.signals_based_traps(false);
        cfg.memory_reservation(0);
        cfg.memory_reservation_for_growth(0);
        cfg.memory_guard_size(0);
        cfg.memory_init_cow(false);
        cfg.memory_may_move(true);

        let engine = Engine::new(&cfg).map_err(|e| {
            uprintln!("EL0[wasm-sys]: Engine::new err: {e}");
            SysError::Io
        })?;
        // Safety: `cwasm` is precompiled by `wasm-aot` at build time for matching wasmtime 42 pulley64.
        let module = unsafe { Module::deserialize(&engine, cwasm) }.map_err(|e| {
            uprintln!("EL0[wasm-sys]: Module::deserialize err: {e}");
            SysError::Io
        })?;
        let inst = Self::instantiate(&engine, &module)?;
        Ok(Self {
            engine,
            module,
            inst: Some(inst),
        })
    }

    fn instantiate(engine: &Engine, module: &Module) -> Result<ActorInstance, SysError> {
        let limits = StoreLimitsBuilder::new()
            .memory_size(ACTOR_MAX_MEM_BYTES)
            .tables(4)
            .table_elements(1024)
            .instances(1)
            .build();
        let mut store = Store::new(engine, limits);
        store.limiter(|l| l);
        store.set_fuel(STEP_FUEL).map_err(|e| {
            uprintln!("EL0[wasm-sys]: set_fuel err: {e}");
            SysError::Io
        })?;

        // Zero host imports (`&[]`): Wasm actor has zero ambient I/O.
        let instance = Instance::new(&mut store, module, &[]).map_err(|e| {
            uprintln!("EL0[wasm-sys]: Instance::new err: {e}");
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

    /// Execute one fuel-bounded pure Wasm step. Returns `Err(SysError::Fault)` on any Wasm trap.
    fn step(&mut self, input: &[u8]) -> Result<Vec<u8>, SysError> {
        let inst = self.inst.as_mut().ok_or(SysError::Fault)?;
        inst.store.set_fuel(STEP_FUEL).map_err(|_| SysError::Io)?;
        let len_u32 = u32::try_from(input.len()).map_err(|_| SysError::InvalidArg)?;
        let in_ptr = inst
            .alloc_fn
            .call(&mut inst.store, len_u32)
            .map_err(|_| SysError::Fault)?;
        if in_ptr == 0 {
            return Err(SysError::NoMem);
        }
        inst.memory
            .write(&mut inst.store, in_ptr as usize, input)
            .map_err(|_| SysError::Fault)?;

        let packed = inst
            .step_fn
            .call(&mut inst.store, (in_ptr, len_u32))
            .map_err(|_| SysError::Fault)?;
        let out_ptr = (packed >> 32) as usize;
        let out_len = (packed & 0xFFFF_FFFF) as usize;
        if out_len > 8192 {
            return Err(SysError::Fault);
        }

        let mut out = vec![0u8; out_len];
        inst.memory
            .read(&inst.store, out_ptr, &mut out)
            .map_err(|_| SysError::Fault)?;
        Ok(out)
    }
}

fn expect_err<T>(res: Result<T, SysError>, expected: SysError, label: &str) -> Result<(), SysError> {
    match res {
        Err(e) if e == expected => Ok(()),
        _ => {
            uprintln!("EL0[wasm-sys]: FAIL {label} expected {expected}");
            Err(SysError::Fault)
        }
    }
}

/// Drive the Wasm actor multi-turn state machine for one HTTP request from `netd`.
fn handle_http_ipc(
    actor: &mut ActorRuntime,
    shm_net: SharedPage,
    shm_blk: SharedPage,
    req_len: usize,
) -> [u64; 4] {
    if !(4..=1024).contains(&req_len) {
        shm_net.write_from(0, b"bad ipc");
        return [400, 7, 0, 0];
    }
    let mut raw = [0u8; 1024];
    shm_net.read_into(0, &mut raw[..req_len]);
    let mlen = u16::from_le_bytes([raw[0], raw[1]]) as usize;
    let plen = u16::from_le_bytes([raw[2], raw[3]]) as usize;
    let Some(end) = 4usize.checked_add(mlen).and_then(|v| v.checked_add(plen)) else {
        shm_net.write_from(0, b"bad ipc");
        return [400, 7, 0, 0];
    };
    if end > req_len {
        shm_net.write_from(0, b"bad ipc");
        return [400, 7, 0, 0];
    }
    let method = &raw[4..4 + mlen];
    let path = &raw[4 + mlen..end];

    let mut in_buf = vec![0u8; 2 + BLOCK_SIZE];
    let Some(mut in_len) = encode_http_input(&mut in_buf, method, path) else {
        shm_net.write_from(0, b"encode err");
        return [500, 10, 0, 0];
    };

    for _ in 0..MAX_TURNS_PER_REQ {
        let out = match actor.step(&in_buf[..in_len]) {
            Ok(bytes) => bytes,
            Err(_) => {
                uprintln!("EL0[wasm-sys]: Wasm actor trapped (fuel/fault) — resetting Store");
                if actor.reset().is_err() {
                    uprintln!("EL0[wasm-sys]: FAIL actor reset after trap");
                }
                shm_net.write_from(0, b"wasm trap\n");
                return [500, 10, 0, 0];
            }
        };

        match decode_cmd(&out) {
            Some(ActorCmd::BlockRead { lba }) => {
                let ok = user::blk_call(WASM_CAP_BLK_EP, BlkReq::Read { lba }).is_ok();
                let mut blk = [0u8; BLOCK_SIZE];
                if ok {
                    shm_blk.read_into(0, &mut blk);
                }
                in_len = encode_blk_read_done(&mut in_buf, ok, &blk).unwrap_or(0);
            }
            Some(ActorCmd::BlockWrite { lba, data }) => {
                shm_blk.write_from(0, data);
                let ok = user::blk_call(WASM_CAP_BLK_EP, BlkReq::Write { lba }).is_ok();
                in_len = encode_blk_status_done(&mut in_buf, TAG_IN_BLK_WRITE_DONE, ok).unwrap_or(0);
            }
            Some(ActorCmd::BlockFlush) => {
                let ok = user::blk_call(WASM_CAP_BLK_EP, BlkReq::Flush).is_ok();
                in_len = encode_blk_status_done(&mut in_buf, TAG_IN_BLK_FLUSH_DONE, ok).unwrap_or(0);
            }
            Some(ActorCmd::ReplyHttp {
                status,
                shutdown,
                body,
            }) => {
                let blen = body.len().min(BLOCK_SIZE);
                shm_net.write_from(0, &body[..blen]);
                return [status as u64, blen as u64, shutdown as u64, 0];
            }
            None => {
                shm_net.write_from(0, b"bad actor cmd\n");
                return [500, 14, 0, 0];
            }
        }
    }

    shm_net.write_from(0, b"too many turns\n");
    [500, 15, 0, 0]
}

fn run() -> Result<(), SysError> {
    // Negative capability checks: wasm-sys holds ZERO MMIO, DMA, or Root caps!
    expect_err(
        user::map_mmio(CapSlot(0), VirtAddr(0x0050_0000)),
        SysError::Perm,
        "map_mmio",
    )?;
    expect_err(
        user::alloc_dma(1, VirtAddr(0x0070_0000)),
        SysError::Perm,
        "alloc_dma",
    )?;
    expect_err(user::spawn(ElfId::Init, 0), SysError::Perm, "spawn")?;
    expect_err(
        user::new_shared(1, CapSlot(5)),
        SysError::Perm,
        "new_shared",
    )?;

    let shm_net = user::map_shared(WASM_CAP_SHM_NET, SHM_NET_VA)?;
    let shm_blk = user::map_shared(WASM_CAP_SHM_BLK, SHM_BLK_VA)?;

    // Verify badge=2 block region bounds (only blocks 0..4 relative = 4..8 absolute).
    expect_err(
        user::blk_call(WASM_CAP_BLK_EP, BlkReq::Write { lba: 4 }),
        SysError::OutOfBounds,
        "out-of-bounds block write",
    )?;

    let mut actor = ActorRuntime::new(COUNTER_CWASM)?;
    uprintln!("EL0[wasm-sys]: wasmtime pulley64 ready in ring 3 (zero MMIO, cap_checks=ok)");

    loop {
        let (_badge, words) = user::ipc_recv(WASM_CAP_EP)?;
        let reply = match words[0] {
            WASM_OP_HTTP => handle_http_ipc(&mut actor, shm_net, shm_blk, words[1] as usize),
            _ => [400, 0, 0, 0],
        };
        let _ = user::ipc_reply(reply);
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(_arg0: u64) -> ! {
    match run() {
        Ok(()) => user::exit(0),
        Err(e) => {
            uprintln!("EL0[wasm-sys]: FAIL {e}");
            user::exit(1);
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    uprintln!("EL0[wasm-sys]: panic");
    user::exit(101);
}
