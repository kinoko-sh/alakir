#![no_std]

//! External user WebAssembly workload for AlakirOS (`wasm32-unknown-unknown`, zero host imports).
//!
//! NOT embedded in the AlakirOS kernel or `wasm-worker` image: compiled offline to Pulley64 `.cwasm`,
//! Ed25519-signed with `wasm-aot --sign`, and dynamically deployed at runtime over `:8443` mTLS
//! (`POST /admin/deploy/<app>`) across the multi-core `alakir-wasm-worker` EL0 process pool.

use core::fmt::Write;
use core::hint::black_box;

use alakir_os_abi::guest::GuestIoBufs;
use alakir_os_abi::{ActorInput, FmtBuf, MAX_ACTOR_IO_LEN, export_guest_alloc, wasm_trap_panic_handler};

static IO: GuestIoBufs<MAX_ACTOR_IO_LEN> = GuestIoBufs::new();

export_guest_alloc!(IO);
wasm_trap_panic_handler!();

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
    unsafe {
        IO.step(ptr, len, |event, batch| {
            let ActorInput::HttpReq {
                req_id,
                method,
                path,
                body,
            } = event
            else {
                return;
            };

            if method == b"GET" && (path == b"/" || path == b"/hello") {
                #[cfg(feature = "v2")]
                let greeting: &[u8] = b"user-worker v2\n";
                #[cfg(not(feature = "v2"))]
                let greeting: &[u8] = b"user-worker v1\n";
                let _ = batch.push_reply_http(req_id, 200, greeting);
            } else if method == b"POST" && path == b"/echo" {
                if body.len() > 514 {
                    let _ = batch.push_reply_http(req_id, 413, b"echo body too large\n");
                } else {
                    let mut resp = FmtBuf::<520>::new();
                    let _ = resp.push_bytes(b"echo:");
                    let _ = resp.push_bytes(body);
                    let _ = resp.push_bytes(b"\n");
                    let _ = batch.push_reply_http(req_id, 200, resp.as_bytes());
                }
            } else if method == b"POST" && path == b"/len" {
                let mut resp = FmtBuf::<64>::new();
                let _ = writeln!(resp, "len={}", body.len());
                let _ = batch.push_reply_http(req_id, 200, resp.as_bytes());
            } else if method == b"GET" && path == b"/slab-reply" {
                // Deterministic 3,000-byte reply exercising CQ-direction (>1 KiB) slab IPC.
                static REPLY: [u8; 3000] = [b'S'; 3000];
                let _ = batch.push_reply_http(req_id, 200, &REPLY);
            } else if method == b"GET" && path == b"/big-reply" {
                // Deterministic 12,000-byte reply exercising >8 KiB dynamic guest I/O + CQ slab IPC.
                static BIG_REPLY: [u8; 12_000] = [b'B'; 12_000];
                let _ = batch.push_reply_http(req_id, 200, &BIG_REPLY);
            } else if method == b"GET"
                && let Some(n_bytes) = path.strip_prefix(b"/cpu/")
                && let Some(iters) = parse_usize(n_bytes)
            {
                let iters = iters.min(40_000);
                let mut acc = 0x9E37_79B9_7F4A_7C15u64 ^ (iters as u64);
                for i in 0..iters {
                    acc = black_box(
                        acc.wrapping_mul(6364136223846793005)
                            .wrapping_add(i as u64 ^ 1),
                    );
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
        })
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn alakir_healthcheck() -> u32 {
    if cfg!(feature = "v3-broken") { 0 } else { 1 }
}
