#![no_std]

//! Pure Elm-style WebAssembly actor for AlakirOS (`wasm32-unknown-unknown`, zero host imports).
//!
//! Exports only `memory`, `alakir_alloc`, and `alakir_step`.
//! Zero ambient authority (no shutdown, no MMIO, no direct I/O).
//!
//! State machine per HTTP request:
//!   - `GET /`      -> BlockRead(0) -> BlockWrite(0, count+1) -> BlockFlush -> ReplyHttp(200)
//!   - other GET    -> ReplyHttp(404)
//!   - other method -> ReplyHttp(405)
//!
//! With `--features test-hooks` enabled (QEMU verification only):
//!   - `GET /loop`       -> infinite loop (Wasmtime `OutOfFuel` trap)
//!   - `GET /trap`       -> `unreachable` (`UnreachableCodeReached` trap)
//!   - `GET /oom`        -> `memory.grow(10)` (verifies `StoreLimits` refuses growth)
//!   - `GET /bad-cmd`    -> invalid command tag `0xFF` (verifies non-trap Store reset)
//!   - `GET /many-turns` -> unbounded `BlockRead(0)` loop (verifies turn-limit Store reset)
//!   - `GET /bad-ptr`    -> out-of-bounds `(out_ptr, out_len)` (verifies host bounds check)

use core::cell::UnsafeCell;
use core::fmt::Write;
use core::panic::PanicInfo;

use alakir_os_abi::{
    ActorInput, BLOCK_SIZE, FmtBuf, MAX_ACTOR_IO_LEN, decode_input, encode_cmd_blk_flush,
    encode_cmd_blk_read, encode_cmd_blk_write, encode_cmd_reply_http,
};

const MAGIC: &[u8; 8] = b"ALKRWSM1";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Idle,
    AwaitingRead,
    AwaitingWrite(u64),
    AwaitingFlush(u64),
    #[cfg(feature = "test-hooks")]
    InfiniteTurns,
}

struct WasmCell<T>(UnsafeCell<T>);
// Safety: `wasm32-unknown-unknown` without atomics is strictly single-threaded.
unsafe impl<T> Sync for WasmCell<T> {}

// Single-threaded Wasm32 linear-memory I/O & actor state buffers (no allocator needed).
static IN_BUF: WasmCell<[u8; MAX_ACTOR_IO_LEN]> = WasmCell(UnsafeCell::new([0; MAX_ACTOR_IO_LEN]));
static OUT_BUF: WasmCell<[u8; MAX_ACTOR_IO_LEN]> =
    WasmCell(UnsafeCell::new([0; MAX_ACTOR_IO_LEN]));
static PHASE: WasmCell<Phase> = WasmCell(UnsafeCell::new(Phase::Idle));

enum StepResult {
    Encoded(usize),
    #[cfg(feature = "test-hooks")]
    RawPacked(u64),
}

fn update(phase: Phase, input: ActorInput<'_>, out: &mut [u8; MAX_ACTOR_IO_LEN]) -> (Phase, StepResult) {
    match input {
        ActorInput::HttpReq { method, path } => {
            // Fresh HTTP request always resets any stale in-flight phase.
            match (method, path) {
                (b"GET", b"/") => (
                    Phase::AwaitingRead,
                    StepResult::Encoded(encode_cmd_blk_read(out, 0).unwrap_or(0)),
                ),
                #[cfg(feature = "test-hooks")]
                (b"GET", b"/loop") => {
                    let mut x = 0u64;
                    loop {
                        x = x.wrapping_add(1);
                        core::hint::black_box(x);
                    }
                }
                #[cfg(feature = "test-hooks")]
                (b"GET", b"/trap") => core::arch::wasm32::unreachable(),
                #[cfg(feature = "test-hooks")]
                (b"GET", b"/oom") => {
                    // Attempting to grow by 10 pages (640 KiB) must be denied by StoreLimits (256 KiB).
                    let prev = core::arch::wasm32::memory_grow(0, 10);
                    if prev == usize::MAX {
                        (
                            Phase::Idle,
                            StepResult::Encoded(
                                encode_cmd_reply_http(out, 500, b"oom denied\n").unwrap_or(0),
                            ),
                        )
                    } else {
                        (
                            Phase::Idle,
                            StepResult::Encoded(
                                encode_cmd_reply_http(out, 200, b"oom allowed\n").unwrap_or(0),
                            ),
                        )
                    }
                }
                #[cfg(feature = "test-hooks")]
                (b"GET", b"/bad-cmd") => {
                    out[0] = 0xFF;
                    (Phase::Idle, StepResult::Encoded(1))
                }
                #[cfg(feature = "test-hooks")]
                (b"GET", b"/many-turns") => (
                    Phase::InfiniteTurns,
                    StepResult::Encoded(encode_cmd_blk_read(out, 0).unwrap_or(0)),
                ),
                #[cfg(feature = "test-hooks")]
                (b"GET", b"/bad-ptr") => (
                    Phase::Idle,
                    StepResult::RawPacked((0xFFFF_0000u64 << 32) | 64),
                ),
                (b"GET", _) => (
                    Phase::Idle,
                    StepResult::Encoded(encode_cmd_reply_http(out, 404, b"not found").unwrap_or(0)),
                ),
                _ => (
                    Phase::Idle,
                    StepResult::Encoded(
                        encode_cmd_reply_http(out, 405, b"method not allowed").unwrap_or(0),
                    ),
                ),
            }
        }
        ActorInput::BlockReadDone { ok, data } => match phase {
            Phase::AwaitingRead if ok => {
                let prev = if &data[0..8] == MAGIC {
                    u64::from_le_bytes(data[8..16].try_into().unwrap())
                } else {
                    0
                };
                let next = prev.saturating_add(1);
                let mut block = [0u8; BLOCK_SIZE];
                block[0..8].copy_from_slice(MAGIC);
                block[8..16].copy_from_slice(&next.to_le_bytes());
                (
                    Phase::AwaitingWrite(next),
                    StepResult::Encoded(encode_cmd_blk_write(out, 0, &block).unwrap_or(0)),
                )
            }
            #[cfg(feature = "test-hooks")]
            Phase::InfiniteTurns => (
                Phase::InfiniteTurns,
                StepResult::Encoded(encode_cmd_blk_read(out, 0).unwrap_or(0)),
            ),
            _ => (
                Phase::Idle,
                StepResult::Encoded(
                    encode_cmd_reply_http(out, 500, b"block read error").unwrap_or(0),
                ),
            ),
        },
        ActorInput::BlockWriteDone { ok } => match phase {
            Phase::AwaitingWrite(next) if ok => (
                Phase::AwaitingFlush(next),
                StepResult::Encoded(encode_cmd_blk_flush(out).unwrap_or(0)),
            ),
            _ => (
                Phase::Idle,
                StepResult::Encoded(
                    encode_cmd_reply_http(out, 500, b"block write error").unwrap_or(0),
                ),
            ),
        },
        ActorInput::BlockFlushDone { ok } => match phase {
            Phase::AwaitingFlush(count) if ok => {
                let mut body = FmtBuf::<64>::new();
                let _ = writeln!(body, "alakir-os wasm counter={count}");
                (
                    Phase::Idle,
                    StepResult::Encoded(
                        encode_cmd_reply_http(out, 200, body.as_bytes()).unwrap_or(0),
                    ),
                )
            }
            _ => (
                Phase::Idle,
                StepResult::Encoded(
                    encode_cmd_reply_http(out, 500, b"block flush error").unwrap_or(0),
                ),
            ),
        },
    }
}

/// Host writes encoded `ActorInput` bytes into the returned pointer.
#[unsafe(no_mangle)]
pub extern "C" fn alakir_alloc(len: u32) -> u32 {
    if (len as usize) > MAX_ACTOR_IO_LEN {
        return 0;
    }
    IN_BUF.0.get() as u32
}

/// Pure state transition: validates `(ptr, len)` against `IN_BUF`, decodes `ActorInput`,
/// writes `ActorCmd` into `OUT_BUF`, and returns `(out_ptr << 32) | out_len`.
#[unsafe(no_mangle)]
pub extern "C" fn alakir_step(ptr: u32, len: u32) -> u64 {
    let expected_ptr = IN_BUF.0.get() as u32;
    let len_usize = len as usize;
    let out = unsafe { &mut *OUT_BUF.0.get() };

    if ptr != expected_ptr || len_usize > MAX_ACTOR_IO_LEN {
        unsafe { *PHASE.0.get() = Phase::Idle };
        let n = encode_cmd_reply_http(out, 400, b"bad input ptr").unwrap_or(0);
        return ((out.as_ptr() as u32 as u64) << 32) | (n as u64);
    }

    // Safety: validated `ptr == IN_BUF` and `len <= MAX_ACTOR_IO_LEN`; disjoint from `OUT_BUF`.
    let input_bytes = unsafe { &(&*IN_BUF.0.get())[..len_usize] };
    let cur_phase = unsafe { *PHASE.0.get() };

    let (next_phase, res) = match decode_input(input_bytes) {
        Some(ev) => update(cur_phase, ev, out),
        None => (
            Phase::Idle,
            StepResult::Encoded(encode_cmd_reply_http(out, 400, b"bad actor input").unwrap_or(0)),
        ),
    };
    unsafe { *PHASE.0.get() = next_phase };

    match res {
        StepResult::Encoded(out_len) => ((out.as_ptr() as u32 as u64) << 32) | (out_len as u64),
        #[cfg(feature = "test-hooks")]
        StepResult::RawPacked(packed) => packed,
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}
