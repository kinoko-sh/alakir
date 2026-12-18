#![no_std]

//! Pure Elm-style WebAssembly actor for AlakirOS (`wasm32-unknown-unknown`, zero host imports).
//!
//! Exports only `memory`, `alakir_alloc`, and `alakir_step`.
//! State machine per HTTP request:
//!   - `GET /`         -> BlockRead(0) -> BlockWrite(0, count+1) -> BlockFlush -> ReplyHttp(200)
//!   - `GET /loop`     -> intentional infinite loop (proves Wasmtime fuel sandboxing)
//!   - `POST /shutdown`-> ReplyHttp(200, "bye\n", shutdown=true)
//!   - other GET       -> ReplyHttp(404)
//!   - other method    -> ReplyHttp(405)

use core::cell::UnsafeCell;
use core::fmt::Write;
use core::panic::PanicInfo;

use alakir_os_abi::{
    BLOCK_SIZE, TAG_IN_BLK_FLUSH_DONE, TAG_IN_BLK_READ_DONE, TAG_IN_BLK_WRITE_DONE,
    TAG_IN_HTTP_REQ, decode_http_input, encode_cmd_blk_flush, encode_cmd_blk_read,
    encode_cmd_blk_write, encode_cmd_reply_http,
};

const MAGIC: &[u8; 8] = b"ALKRWSM1";

struct WasmCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for WasmCell<T> {}

// Single-threaded Wasm32 linear-memory I/O & actor state buffers (no allocator needed).
static IN_BUF: WasmCell<[u8; 8192]> = WasmCell(UnsafeCell::new([0; 8192]));
static OUT_BUF: WasmCell<[u8; 8192]> = WasmCell(UnsafeCell::new([0; 8192]));
static PENDING_COUNT: WasmCell<u64> = WasmCell(UnsafeCell::new(0));

struct FmtBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> FmtBuf<N> {
    const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl<const N: usize> Write for FmtBuf<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for &b in s.as_bytes() {
            if self.len >= N {
                return Err(core::fmt::Error);
            }
            self.buf[self.len] = b;
            self.len += 1;
        }
        Ok(())
    }
}

/// Host writes encoded `ActorInput` bytes into the returned pointer.
#[unsafe(no_mangle)]
pub extern "C" fn alakir_alloc(len: u32) -> u32 {
    if (len as usize) > 8192 {
        return 0;
    }
    IN_BUF.0.get() as u32
}

/// Pure state transition: reads `ActorInput` from `ptr..ptr+len`, writes `ActorCmd` into `OUT_BUF`,
/// and returns `(out_ptr << 32) | out_len`.
#[unsafe(no_mangle)]
pub extern "C" fn alakir_step(ptr: u32, len: u32) -> u64 {
    let input = unsafe { core::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let out = unsafe { &mut *OUT_BUF.0.get() };

    let out_len = match input.first().copied() {
        Some(TAG_IN_HTTP_REQ) => match decode_http_input(input) {
            Some((b"GET", b"/")) => encode_cmd_blk_read(out, 0).unwrap_or(0),
            Some((b"GET", b"/loop")) => {
                // Intentional infinite loop: must trap on Wasmtime fuel exhaustion.
                let mut x = 0u64;
                loop {
                    x = x.wrapping_add(1);
                    core::hint::black_box(x);
                }
            }
            Some((b"POST", b"/shutdown")) => {
                encode_cmd_reply_http(out, 200, true, b"bye\n").unwrap_or(0)
            }
            Some((b"GET", _)) => {
                encode_cmd_reply_http(out, 404, false, b"not found").unwrap_or(0)
            }
            Some(_) => encode_cmd_reply_http(out, 405, false, b"method not allowed").unwrap_or(0),
            None => encode_cmd_reply_http(out, 400, false, b"bad request").unwrap_or(0),
        },
        Some(TAG_IN_BLK_READ_DONE) => {
            if input.len() < 2 + BLOCK_SIZE || input[1] == 0 {
                encode_cmd_reply_http(out, 500, false, b"block read error").unwrap_or(0)
            } else {
                let data = &input[2..2 + BLOCK_SIZE];
                let prev = if &data[0..8] == MAGIC {
                    u64::from_le_bytes(data[8..16].try_into().unwrap())
                } else {
                    0
                };
                let next = prev.saturating_add(1);
                unsafe { *PENDING_COUNT.0.get() = next };

                let mut block = [0u8; BLOCK_SIZE];
                block[0..8].copy_from_slice(MAGIC);
                block[8..16].copy_from_slice(&next.to_le_bytes());
                encode_cmd_blk_write(out, 0, &block).unwrap_or(0)
            }
        }
        Some(TAG_IN_BLK_WRITE_DONE) => {
            if input.len() < 2 || input[1] == 0 {
                encode_cmd_reply_http(out, 500, false, b"block write error").unwrap_or(0)
            } else {
                encode_cmd_blk_flush(out).unwrap_or(0)
            }
        }
        Some(TAG_IN_BLK_FLUSH_DONE) => {
            if input.len() < 2 || input[1] == 0 {
                encode_cmd_reply_http(out, 500, false, b"block flush error").unwrap_or(0)
            } else {
                let count = unsafe { *PENDING_COUNT.0.get() };
                let mut body = FmtBuf::<64>::new();
                let _ = writeln!(body, "alakir-os wasm counter={count}");
                encode_cmd_reply_http(out, 200, false, body.as_bytes()).unwrap_or(0)
            }
        }
        _ => encode_cmd_reply_http(out, 500, false, b"unknown actor input").unwrap_or(0),
    };

    let out_ptr = out.as_ptr() as u32 as u64;
    (out_ptr << 32) | (out_len as u64)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}
