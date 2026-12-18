#![no_std]

//! Multi-object pure-Wasm user app (`multi-app`) sharing a single compiled `.cwasm` module
//! across two isolated compute objects (`worker.edge` and `worker.restricted`) with distinct
//! least-privilege capabilities (`alakir.toml`).
//!
//! Zero host imports; exercises multi-turn `ActorCmd::UserCap` -> `ActorInput::CmdErr`
//! (`CapDenied` vs `NotImplemented`), sibling `Store` memory/trap isolation, and 2PC atomic
//! multi-object rollback (`v3-broken` fails `alakir_healthcheck_restricted` while `edge` passes).

use core::cell::UnsafeCell;
use core::fmt::Write as _;

use alakir_os_abi::{
    ActorInput, CAP_DB_RO, CAP_DB_RW, CMD_ERR_CAP_DENIED, CMD_ERR_NOT_IMPLEMENTED, CmdBatchWriter,
    FmtBuf, MAX_ACTOR_IO_LEN, TAG_CMD_QUERY_DB, TAG_CMD_USER_EGRESS, decode_input,
};

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

struct Cell<T>(UnsafeCell<T>);
// Safety: `wasm32-unknown-unknown` without atomics is strictly single-threaded per Store.
unsafe impl<T> Sync for Cell<T> {}

static IN_BUF: Cell<[u8; MAX_ACTOR_IO_LEN]> = Cell(UnsafeCell::new([0; MAX_ACTOR_IO_LEN]));
static OUT_BUF: Cell<[u8; MAX_ACTOR_IO_LEN]> = Cell(UnsafeCell::new([0; MAX_ACTOR_IO_LEN]));

#[derive(Clone, Copy)]
struct PendingReq {
    req_id: u64,
    io_id: u64,
    label: &'static str,
}

struct StoreState {
    bump_counter: u64,
    next_io_id: u64,
    pending: Option<PendingReq>,
}

static STATE: Cell<StoreState> = Cell(UnsafeCell::new(StoreState {
    bump_counter: 0,
    next_io_id: 1,
    pending: None,
}));

const VERSION_STR: &str = if cfg!(feature = "v2") {
    "v2"
} else if cfg!(feature = "v3-broken") {
    "v3"
} else {
    "v1"
};

#[unsafe(no_mangle)]
pub extern "C" fn alakir_alloc(len: u32) -> u32 {
    if (len as usize) > MAX_ACTOR_IO_LEN {
        return 0;
    }
    IN_BUF.0.get() as u32
}

fn step_common(ptr: u32, len: u32, is_edge: bool) -> u64 {
    let expected = IN_BUF.0.get() as u32;
    let out = unsafe { &mut *OUT_BUF.0.get() };
    let len_usize = len as usize;
    if ptr != expected || len_usize > MAX_ACTOR_IO_LEN {
        return (OUT_BUF.0.get() as u64) << 32;
    }
    let inp = unsafe { &(&*IN_BUF.0.get())[..len_usize] };
    let Some(event) = decode_input(inp) else {
        return (OUT_BUF.0.get() as u64) << 32;
    };
    let st = unsafe { &mut *STATE.0.get() };
    let mut batch = CmdBatchWriter::new(out);

    match event {
        ActorInput::HttpReq {
            req_id,
            method,
            path,
            ..
        } => {
            st.pending = None;
            if method != b"GET" {
                let _ = batch.push_reply_http(req_id, 405, b"method not allowed\n");
            } else if path == b"/hello" || path == b"/" {
                let mut msg = FmtBuf::<64>::new();
                let who = if is_edge { "edge" } else { "restricted" };
                let _ = writeln!(msg, "{who} {VERSION_STR}");
                let _ = batch.push_reply_http(req_id, 200, msg.as_bytes());
            } else if path == b"/bump" {
                st.bump_counter = st.bump_counter.saturating_add(1);
                let mut msg = FmtBuf::<64>::new();
                let who = if is_edge { "edge" } else { "restricted" };
                let _ = writeln!(msg, "{who} count={}", st.bump_counter);
                let _ = batch.push_reply_http(req_id, 200, msg.as_bytes());
            } else if path == b"/trap" {
                #[cfg(target_arch = "wasm32")]
                core::arch::wasm32::unreachable();
                #[cfg(not(target_arch = "wasm32"))]
                unreachable!();
            } else if path == b"/bad-sys" {
                let _ = batch.push_blk_read(1, 0);
            } else if path == b"/db-ok" {
                let io_id = st.next_io_id;
                st.next_io_id = st.next_io_id.wrapping_add(1).max(1);
                st.pending = Some(PendingReq {
                    req_id,
                    io_id,
                    label: "db main ro",
                });
                let _ = batch.push_user_cap(TAG_CMD_QUERY_DB, io_id, CAP_DB_RO, b"main", b"SELECT 1");
            } else if path == b"/db-denied" {
                let io_id = st.next_io_id;
                st.next_io_id = st.next_io_id.wrapping_add(1).max(1);
                st.pending = Some(PendingReq {
                    req_id,
                    io_id,
                    label: "db other ro",
                });
                let _ =
                    batch.push_user_cap(TAG_CMD_QUERY_DB, io_id, CAP_DB_RO, b"other", b"SELECT 1");
            } else if path == b"/db-rw-denied" {
                let io_id = st.next_io_id;
                st.next_io_id = st.next_io_id.wrapping_add(1).max(1);
                st.pending = Some(PendingReq {
                    req_id,
                    io_id,
                    label: "db main rw",
                });
                let _ = batch.push_user_cap(
                    TAG_CMD_QUERY_DB,
                    io_id,
                    CAP_DB_RO | CAP_DB_RW,
                    b"main",
                    b"INSERT",
                );
            } else if path == b"/egress-ok" {
                let io_id = st.next_io_id;
                st.next_io_id = st.next_io_id.wrapping_add(1).max(1);
                st.pending = Some(PendingReq {
                    req_id,
                    io_id,
                    label: "egress stripe",
                });
                let _ = batch.push_user_cap(
                    TAG_CMD_USER_EGRESS,
                    io_id,
                    1,
                    b"api.stripe.com",
                    b"GET /v1",
                );
            } else if path == b"/egress-denied" {
                let io_id = st.next_io_id;
                st.next_io_id = st.next_io_id.wrapping_add(1).max(1);
                st.pending = Some(PendingReq {
                    req_id,
                    io_id,
                    label: "egress evil",
                });
                let _ = batch.push_user_cap(
                    TAG_CMD_USER_EGRESS,
                    io_id,
                    1,
                    b"evil.example.com",
                    b"GET /",
                );
            } else {
                let _ = batch.push_reply_http(req_id, 404, b"not found\n");
            }
        }
        ActorInput::CmdErr { io_id, code } => {
            if let Some(p) = st.pending.take()
                && p.io_id == io_id
            {
                let code_str = match code {
                    CMD_ERR_CAP_DENIED => "CapDenied",
                    CMD_ERR_NOT_IMPLEMENTED => "NotImplemented",
                    _ => "Unknown",
                };
                let mut msg = FmtBuf::<96>::new();
                let _ = writeln!(msg, "{}: {code_str}", p.label);
                let _ = batch.push_reply_http(p.req_id, 200, msg.as_bytes());
            }
        }
        _ => {}
    }

    let out_len = batch.finish().unwrap_or(0);
    ((OUT_BUF.0.get() as u64) << 32) | (out_len as u64)
}

#[unsafe(no_mangle)]
pub extern "C" fn alakir_step_edge(ptr: u32, len: u32) -> u64 {
    step_common(ptr, len, true)
}

#[unsafe(no_mangle)]
pub extern "C" fn alakir_healthcheck_edge() -> u32 {
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn alakir_step_restricted(ptr: u32, len: u32) -> u64 {
    step_common(ptr, len, false)
}

#[unsafe(no_mangle)]
pub extern "C" fn alakir_healthcheck_restricted() -> u32 {
    if cfg!(feature = "v3-broken") { 0 } else { 1 }
}
