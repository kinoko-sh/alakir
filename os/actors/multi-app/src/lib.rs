#![no_std]

//! Multi-object pure-Wasm user app (`multi-app`) sharing a single compiled `.cwasm` module
//! across two isolated compute objects (`worker.edge` and `worker.restricted`) with distinct
//! least-privilege capabilities (`alakir.toml`).

use core::fmt::Write as _;

use alakir_os_abi::guest::{GuestIoBufs, WasmCell};
use alakir_os_abi::{
    ActorInput, CAP_DB_RO, CAP_DB_RW, CMD_ERR_CAP_DENIED, CMD_ERR_NOT_IMPLEMENTED, DB_OP_DELETE,
    DB_OP_INSERT, DB_OP_SELECT, DO_MODE_RO, DO_MODE_RW, EGRESS_METHOD_GET, EGRESS_METHOD_POST,
    FmtBuf, SECRET_OP_READ, TAG_CMD_CALL_DO, TAG_CMD_QUERY_DB, TAG_CMD_READ_SECRET,
    TAG_CMD_USER_EGRESS, export_guest_alloc, wasm_trap_panic_handler,
};

wasm_trap_panic_handler!();

static IO: GuestIoBufs<8192> = GuestIoBufs::new();
export_guest_alloc!(IO);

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

impl StoreState {
    fn next_io(&mut self) -> u64 {
        let id = self.next_io_id;
        self.next_io_id = self.next_io_id.wrapping_add(1).max(1);
        id
    }
}

static STATE: WasmCell<StoreState> = WasmCell::new(StoreState {
    bump_counter: 0,
    next_io_id: 1,
    pending: None,
});

const VERSION_STR: &str = if cfg!(feature = "v2") {
    "v2"
} else if cfg!(feature = "v3-broken") {
    "v3"
} else {
    "v1"
};

fn step_common(ptr: u32, len: u32, is_edge: bool) -> u64 {
    unsafe {
        IO.step(ptr, len, |event, batch| {
            let st = &mut *STATE.get();
            match event {
                ActorInput::HttpReq {
                    req_id,
                    method,
                    path,
                    ..
                } => {
                    st.pending = None;
                    let who = if is_edge { "edge" } else { "restricted" };
                    if method != b"GET" {
                        let _ = batch.push_reply_http(req_id, 405, b"method not allowed\n");
                    } else if path == b"/hello" || path == b"/" {
                        let mut msg = FmtBuf::<64>::new();
                        let _ = writeln!(msg, "{who} {VERSION_STR}");
                        let _ = batch.push_reply_http(req_id, 200, msg.as_bytes());
                    } else if path == b"/bump" {
                        st.bump_counter = st.bump_counter.saturating_add(1);
                        let mut msg = FmtBuf::<64>::new();
                        let _ = writeln!(msg, "{who} count={}", st.bump_counter);
                        let _ = batch.push_reply_http(req_id, 200, msg.as_bytes());
                    } else if path == b"/trap" {
                        #[cfg(target_arch = "wasm32")]
                        core::arch::wasm32::unreachable();
                        #[cfg(not(target_arch = "wasm32"))]
                        unreachable!();
                    } else if path == b"/bad-sys" {
                        let _ = batch.push_blk_read(1, 0);
                    } else if let Some((tag, op, target, payload, label)) = match path {
                        b"/db-ok" => Some((
                            TAG_CMD_QUERY_DB,
                            CAP_DB_RO,
                            b"main".as_slice(),
                            b"SELECT 1".as_slice(),
                            "db main ro",
                        )),
                        b"/db-denied" => Some((
                            TAG_CMD_QUERY_DB,
                            CAP_DB_RO,
                            b"other".as_slice(),
                            b"SELECT 1".as_slice(),
                            "db other ro",
                        )),
                        b"/db-rw-denied" => Some((
                            TAG_CMD_QUERY_DB,
                            CAP_DB_RO | CAP_DB_RW,
                            b"main".as_slice(),
                            b"INSERT".as_slice(),
                            "db main rw",
                        )),
                        b"/egress-ok" => Some((
                            TAG_CMD_USER_EGRESS,
                            1,
                            b"api.stripe.com".as_slice(),
                            b"GET /v1".as_slice(),
                            "egress stripe",
                        )),
                        b"/egress-denied" => Some((
                            TAG_CMD_USER_EGRESS,
                            1,
                            b"evil.example.com".as_slice(),
                            b"GET /".as_slice(),
                            "egress evil",
                        )),
                        // Slice 17a: granular `schema = 2` CapGate probes!
                        b"/v2-rev-insert" => Some((
                            TAG_CMD_QUERY_DB,
                            DB_OP_INSERT,
                            b"main/main/revenue_events".as_slice(),
                            b"INSERT INTO revenue_events VALUES (1)".as_slice(),
                            "v2 rev insert",
                        )),
                        b"/v2-rev-delete" => Some((
                            TAG_CMD_QUERY_DB,
                            DB_OP_DELETE,
                            b"main/main/revenue_events".as_slice(),
                            b"DELETE FROM revenue_events".as_slice(),
                            "v2 rev delete",
                        )),
                        b"/v2-rev-spoof" => Some((
                            TAG_CMD_QUERY_DB,
                            DB_OP_SELECT,
                            b"main/main/revenue_events".as_slice(),
                            b"DELETE FROM revenue_events".as_slice(),
                            "v2 rev spoof",
                        )),
                        b"/v2-egress-get" => Some((
                            TAG_CMD_USER_EGRESS,
                            EGRESS_METHOD_GET,
                            b"appleid.apple.com".as_slice(),
                            b"/auth/keys".as_slice(),
                            "v2 egress get",
                        )),
                        b"/v2-egress-post" => Some((
                            TAG_CMD_USER_EGRESS,
                            EGRESS_METHOD_POST,
                            b"appleid.apple.com".as_slice(),
                            b"/auth/keys".as_slice(),
                            "v2 egress post",
                        )),
                        b"/v2-egress-badpath" => Some((
                            TAG_CMD_USER_EGRESS,
                            EGRESS_METHOD_GET,
                            b"appleid.apple.com".as_slice(),
                            b"/evil".as_slice(),
                            "v2 egress badpath",
                        )),
                        b"/v2-egress-gemini" => Some((
                            TAG_CMD_USER_EGRESS,
                            EGRESS_METHOD_POST,
                            b"generativelanguage.googleapis.com".as_slice(),
                            b"/v1beta/models/flash:generateContent\0{}".as_slice(),
                            "v2 egress gemini",
                        )),
                        b"/v2-secret-jwt" => Some((
                            TAG_CMD_READ_SECRET,
                            SECRET_OP_READ,
                            b"JWT_SECRET".as_slice(),
                            b"".as_slice(),
                            "v2 secret jwt",
                        )),
                        b"/v2-secret-gemini" => Some((
                            TAG_CMD_READ_SECRET,
                            SECRET_OP_READ,
                            b"GEMINI_API_KEY".as_slice(),
                            b"".as_slice(),
                            "v2 secret gemini",
                        )),
                        b"/v2-sess-ok" => Some((
                            TAG_CMD_QUERY_DB,
                            DB_OP_SELECT,
                            b"main/main/sessions".as_slice(),
                            b"SELECT id, rev FROM sessions".as_slice(),
                            "v2 sess ok",
                        )),
                        b"/v2-sess-star-spoof" => Some((
                            TAG_CMD_QUERY_DB,
                            DB_OP_SELECT,
                            b"main/main/sessions".as_slice(),
                            b"cols=id\0SELECT * FROM sessions".as_slice(),
                            "v2 sess star spoof",
                        )),
                        b"/v2-sess-col-spoof" => Some((
                            TAG_CMD_QUERY_DB,
                            DB_OP_SELECT,
                            b"main/main/sessions".as_slice(),
                            b"cols=id\0SELECT email FROM sessions".as_slice(),
                            "v2 sess col spoof",
                        )),
                        b"/v2-do-ro-ok" => Some((
                            TAG_CMD_CALL_DO,
                            DO_MODE_RO,
                            b"billing/get_entitlement@acct/1".as_slice(),
                            b"{}".as_slice(),
                            "v2 do ro ok",
                        )),
                        b"/v2-do-rw-denied" => Some((
                            TAG_CMD_CALL_DO,
                            DO_MODE_RW,
                            b"billing/refund@acct/1".as_slice(),
                            b"{}".as_slice(),
                            "v2 do rw denied",
                        )),
                        b"/v2-do-key-denied" => Some((
                            TAG_CMD_CALL_DO,
                            DO_MODE_RO,
                            b"billing/get_entitlement@other/1".as_slice(),
                            b"{}".as_slice(),
                            "v2 do key denied",
                        )),
                        _ => None,
                    } {
                        let io_id = st.next_io();
                        st.pending = Some(PendingReq {
                            req_id,
                            io_id,
                            label,
                        });
                        let _ = batch.push_user_cap(tag, io_id, op, target, payload);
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
        })
    }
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
