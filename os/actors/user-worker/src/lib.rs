#![no_std]

//! External user WebAssembly workload for AlakirOS (`wasm32-unknown-unknown`, zero host imports).
//!
//! NOT embedded in the AlakirOS kernel or `wasm-worker` image: compiled offline to Pulley64 `.cwasm`,
//! Ed25519-signed with `wasm-aot --sign`, and dynamically deployed at runtime over `:8443` mTLS
//! (`POST /admin/deploy/<app>`) across the multi-core `alakir-wasm-worker` EL0 process pool.

use core::cell::UnsafeCell;
use core::fmt::Write;
use core::hint::black_box;
use core::panic::PanicInfo;

use alakir_os_abi::{ActorInput, CmdBatchWriter, FmtBuf, MAX_ACTOR_IO_LEN, decode_input};

struct SyncCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}

static IN_BUF: SyncCell<[u8; MAX_ACTOR_IO_LEN]> = SyncCell(UnsafeCell::new([0u8; MAX_ACTOR_IO_LEN]));
static OUT_BUF: SyncCell<[u8; MAX_ACTOR_IO_LEN]> = SyncCell(UnsafeCell::new([0u8; MAX_ACTOR_IO_LEN]));

#[unsafe(no_mangle)]
pub extern "C" fn alakir_alloc(len: u32) -> u32 {
    if (len as usize) > MAX_ACTOR_IO_LEN {
        return 0;
    }
    IN_BUF.0.get() as u32
}

fn parse_usize(s: &[u8]) -> Option<usize> {
    if s.is_empty() {
        return None;
    }
    let mut acc = 0usize;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as usize)?;
    }
    Some(acc)
}

#[unsafe(no_mangle)]
pub extern "C" fn alakir_step(ptr: u32, len: u32) -> u64 {
    let expected_ptr = IN_BUF.0.get() as u32;
    let len = len as usize;
    if ptr != expected_ptr || len > MAX_ACTOR_IO_LEN {
        return 0;
    }
    let in_slice = unsafe { &(&*IN_BUF.0.get())[..len] };
    let out_buf = unsafe { &mut *OUT_BUF.0.get() };
    let mut batch = CmdBatchWriter::new(out_buf);

    let Some(ActorInput::HttpReq {
        req_id,
        method,
        path,
        body,
    }) = decode_input(in_slice)
    else {
        return 0;
    };

    if method == b"GET" && (path == b"/" || path == b"/hello") {
        #[cfg(feature = "v2")]
        let greeting: &[u8] = b"user-worker v2\n";
        #[cfg(not(feature = "v2"))]
        let greeting: &[u8] = b"user-worker v1\n";
        let _ = batch.push_reply_http(req_id, 200, greeting);
    } else if method == b"POST" && path == b"/echo" {
        let mut resp = FmtBuf::<512>::new();
        let _ = resp.push_bytes(b"echo:");
        let _ = resp.push_bytes(body);
        let _ = resp.push_bytes(b"\n");
        let _ = batch.push_reply_http(req_id, 200, resp.as_bytes());
    } else if method == b"GET"
        && let Some(n_bytes) = path.strip_prefix(b"/cpu/")
        && let Some(iters) = parse_usize(n_bytes)
    {
        let iters = iters.min(40_000);
        let mut acc = 0x9E37_79B9_7F4A_7C15u64 ^ (iters as u64);
        for i in 0..iters {
            acc = black_box(acc.wrapping_mul(6364136223846793005).wrapping_add(i as u64 ^ 1));
            acc ^= acc >> 17;
        }
        let mut resp = FmtBuf::<128>::new();
        let _ = writeln!(resp, "cpu n={iters} digest={acc:016x}");
        let _ = batch.push_reply_http(req_id, 200, resp.as_bytes());
    } else if method == b"GET" && path == b"/trap" {
        core::arch::wasm32::unreachable();
    } else if method == b"GET" && path == b"/loop" {
        let mut x = 1u64;
        loop {
            x = black_box(x.wrapping_add(1));
        }
    } else if method == b"GET" && path == b"/bad-cmd" {
        // Attempt to emit a privileged `#blk` read command -- MUST be rejected by `alakir-wasm-worker`!
        let _ = batch.push_blk_read(1, 0);
    } else {
        let _ = batch.push_reply_http(req_id, 404, b"not found\n");
    }

    let out_len = batch.finish().unwrap_or(0);
    ((out_buf.as_ptr() as u32 as u64) << 32) | (out_len as u64)
}

#[unsafe(no_mangle)]
pub extern "C" fn alakir_healthcheck() -> u32 {
    #[cfg(feature = "v3-broken")]
    {
        0
    }
    #[cfg(not(feature = "v3-broken"))]
    {
        1
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}
