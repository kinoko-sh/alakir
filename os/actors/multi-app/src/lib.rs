#![no_std]

//! Multi-object pure-Wasm user app (`multi-app`) sharing a single compiled `.cwasm` module
//! across two isolated compute objects (`worker.edge` and `worker.restricted`) with distinct
//! least-privilege capabilities (`alakir.toml`).

use core::fmt::Write as _;

use alakir_os_abi::guest::{GuestIoBufs, WasmCell};
use alakir_os_abi::{
    ActorInput, CAP_DB_RO, CAP_DB_RW, CMD_ERR_CAP_DENIED, CMD_ERR_IO, CMD_ERR_NOT_FOUND,
    CMD_ERR_NOT_IMPLEMENTED, CMD_ERR_TIMEOUT, DB_OP_DELETE, DB_OP_INSERT, DB_OP_SELECT,
    DO_MODE_RO, DO_MODE_RW, EGRESS_METHOD_GET, EGRESS_METHOD_HEAD, EGRESS_METHOD_POST, FmtBuf,
    HttpHeaderWriter, SECRET_OP_READ, TAG_CMD_CALL_DO, TAG_CMD_QUERY_DB, TAG_CMD_READ_SECRET,
    TAG_CMD_REPLY_HTTP_V2, TAG_CMD_USER_EGRESS, export_guest_alloc, find_http_header,
    wasm_trap_panic_handler,
};

wasm_trap_panic_handler!();

#[cfg(feature = "large-io")]
static IO: GuestIoBufs<270_336> = GuestIoBufs::new();
#[cfg(not(feature = "large-io"))]
static IO: GuestIoBufs<8192> = GuestIoBufs::new();
export_guest_alloc!(IO);

/// Slice 17b-2 test fixture: deterministic non-zero 320 KiB data section that pushes the compiled
/// Pulley64 `.cwasm` bundle past `DEPLOY_SHM_MAX_BUNDLE` (248 KiB), exercising multi-chunk
/// `DEPLOY_OP_CHUNK` transfers and multi-chunk S3 CAS persistence/cold-reboot auto-reload!
#[cfg(feature = "big-bundle")]
const fn make_big_pad() -> [u8; 320 * 1024] {
    let mut buf = [0u8; 320 * 1024];
    let mut i = 0;
    while i < buf.len() {
        buf[i] = ((i * 31) ^ 0x5A) as u8;
        i += 1;
    }
    buf
}

#[cfg(feature = "big-bundle")]
static BIG_PAD: [u8; 320 * 1024] = make_big_pad();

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
            if let Some(req) = event.as_http_req() {
                let req_id = req.req_id;
                let method = req.method;
                let path = req.path;
                let headers = req.headers;
                let body = req.body;
                st.pending = None;
                let who = if is_edge { "edge" } else { "restricted" };
                if method == b"GET" && path == b"/runtime-ctx" {
                    // Slice 18: return real UTC wall-clock (`now_unix_ms`) + 32-byte hardware CSPRNG seed!
                    // Fail closed (501) on legacy v1 `HttpReq` where `now_unix_ms`/`rand_seed` are `None`.
                    let (Some(now_unix_ms), Some(rand_seed)) = (req.now_unix_ms, req.rand_seed) else {
                        let _ = batch.push_reply_http(req_id, 501, b"v2 runtime ctx required\n");
                        return;
                    };
                    let mut hbuf = [0u8; 128];
                    let mut hw = HttpHeaderWriter::new_response(&mut hbuf);
                    let _ = hw.push(b"content-type", b"application/json");
                    let hwire = hw.finish().unwrap_or(&[]);
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    let mut hex_seed = [0u8; 64];
                    for (i, &b) in rand_seed.iter().enumerate() {
                        hex_seed[i * 2] = HEX[(b >> 4) as usize];
                        hex_seed[i * 2 + 1] = HEX[(b & 0x0F) as usize];
                    }
                    let hex_str = core::str::from_utf8(&hex_seed).unwrap_or("");
                    let mut msg = FmtBuf::<256>::new();
                    let _ = write!(
                        msg,
                        "{{\"now_unix_ms\":{now_unix_ms},\"rand_hex\":\"{hex_str}\"}}"
                    );
                    let _ = batch.push_reply_http_v2(req_id, 200, hwire, msg.as_bytes());
                } else if method == b"DELETE" && path == b"/account" {
                    let auth = find_http_header(headers, b"authorization")
                        .and_then(|v| core::str::from_utf8(v).ok())
                        .unwrap_or("");
                    let mut hbuf = [0u8; 256];
                    let mut hw = HttpHeaderWriter::new_response(&mut hbuf);
                    let _ = hw.push(b"content-type", b"application/json");
                    let _ = hw.push(b"cache-control", b"no-store");
                    let hwire = hw.finish().unwrap_or(&[]);
                    let mut msg = FmtBuf::<256>::new();
                    let _ = write!(
                        msg,
                        "{{\"deleted\":true,\"auth\":\"{auth}\",\"bytes\":{}}}",
                        body.len()
                    );
                    let _ = batch.push_reply_http_v2(req_id, 200, hwire, msg.as_bytes());
                } else if method == b"PATCH" && path == b"/item" {
                    let mut hbuf = [0u8; 128];
                    let mut hw = HttpHeaderWriter::new_response(&mut hbuf);
                    let _ = hw.push(b"content-type", b"application/json");
                    let hwire = hw.finish().unwrap_or(&[]);
                    let mut msg = FmtBuf::<128>::new();
                    let _ = write!(msg, "{{\"patched\":true,\"bytes\":{}}}", body.len());
                    let _ = batch.push_reply_http_v2(req_id, 200, hwire, msg.as_bytes());
                } else if method == b"POST" && path == b"/echo-large" {
                    let mut hbuf = [0u8; 256];
                    let mut len_str = FmtBuf::<32>::new();
                    let _ = write!(len_str, "{}", body.len());
                    let mut hw = HttpHeaderWriter::new_response(&mut hbuf);
                    let _ = hw.push(b"content-type", b"application/octet-stream");
                    let _ = hw.push(b"x-echo-len", len_str.as_bytes());
                    let hwire = hw.finish().unwrap_or(&[]);
                    let _ = batch.push_reply_http_v2(req_id, 200, hwire, body);
                } else if method != b"GET" && method != b"HEAD" {
                    let _ = batch.push_reply_http(req_id, 405, b"method not allowed\n");
                } else if path == b"/headers" {
                    let auth = find_http_header(headers, b"authorization")
                        .and_then(|v| core::str::from_utf8(v).ok())
                        .unwrap_or("");
                    let admin = find_http_header(headers, b"x-admin-key")
                        .and_then(|v| core::str::from_utf8(v).ok())
                        .unwrap_or("");
                    let host = find_http_header(headers, b"host")
                        .and_then(|v| core::str::from_utf8(v).ok())
                        .unwrap_or("");
                    let spoof = find_http_header(headers, b"x-alakir-spoof").is_some();
                    let uspoof = find_http_header(headers, b"x_alakir_spoof").is_some();
                    let hop = find_http_header(headers, b"x-hop-secret").is_some();
                    let mut hbuf = [0u8; 256];
                    let mut hw = HttpHeaderWriter::new_response(&mut hbuf);
                    let _ = hw.push(b"content-type", b"application/json");
                    let _ = hw.push(b"cache-control", b"no-store");
                    let _ = hw.push(b"x-app-trace", b"trace-17b");
                    let hwire = hw.finish().unwrap_or(&[]);
                    let mut msg = FmtBuf::<512>::new();
                    let _ = write!(
                        msg,
                        "{{\"auth\":\"{auth}\",\"admin\":\"{admin}\",\"host\":\"{host}\",\"spoof\":{spoof},\"uspoof\":{uspoof},\"hop\":{hop}}}"
                    );
                    let _ = batch.push_reply_http_v2(req_id, 200, hwire, msg.as_bytes());
                } else if path == b"/no-content" {
                    let mut hbuf = [0u8; 128];
                    let mut hw = HttpHeaderWriter::new_response(&mut hbuf);
                    let _ = hw.push(b"x-app-trace", b"204-ok");
                    let hwire = hw.finish().unwrap_or(&[]);
                    let _ = batch.push_reply_http_v2(req_id, 204, hwire, b"");
                } else if path == b"/dup-ct" {
                    // Deliberately emit raw `ReplyHttpV2` with duplicate `content-type` headers
                    // to verify `wasm-worker` aborts with 500 and resets the Store!
                    let _ = batch.push_with(|b| {
                        let n1 = b"content-type";
                        let v1 = b"application/json";
                        let v2 = b"text/html";
                        let hlen = 2 + (4 + n1.len() + v1.len()) + (4 + n1.len() + v2.len());
                        let total = 1 + 8 + 2 + 2 + 4 + hlen + 2;
                        if b.len() < total {
                            return None;
                        }
                        b[0] = TAG_CMD_REPLY_HTTP_V2;
                        b[1..9].copy_from_slice(&req_id.to_le_bytes());
                        b[9..11].copy_from_slice(&200u16.to_le_bytes());
                        b[11..13].copy_from_slice(&(hlen as u16).to_le_bytes());
                        b[13..17].copy_from_slice(&2u32.to_le_bytes());
                        let mut o = 17;
                        b[o..o + 2].copy_from_slice(&2u16.to_le_bytes());
                        o += 2;
                        for v in [v1.as_slice(), v2.as_slice()] {
                            b[o..o + 2].copy_from_slice(&(n1.len() as u16).to_le_bytes());
                            o += 2;
                            b[o..o + 2].copy_from_slice(&(v.len() as u16).to_le_bytes());
                            o += 2;
                            b[o..o + n1.len()].copy_from_slice(n1);
                            o += n1.len();
                            b[o..o + v.len()].copy_from_slice(v);
                            o += v.len();
                        }
                        b[o..o + 2].copy_from_slice(b"ok");
                        Some(total)
                    });
                } else if path == b"/bad-resp-hdr" {
                    // Deliberately emit a raw `ReplyHttpV2` smuggling forbidden `content-length: 0`
                    // to verify `wasm-worker` aborts with 500 and resets the Store!
                    let _ = batch.push_with(|b| {
                        let name = b"content-length";
                        let val = b"0";
                        let hlen = 2 + 4 + name.len() + val.len();
                        let total = 1 + 8 + 2 + 2 + 4 + hlen + 2;
                        if b.len() < total {
                            return None;
                        }
                        b[0] = TAG_CMD_REPLY_HTTP_V2;
                        b[1..9].copy_from_slice(&req_id.to_le_bytes());
                        b[9..11].copy_from_slice(&200u16.to_le_bytes());
                        b[11..13].copy_from_slice(&(hlen as u16).to_le_bytes());
                        b[13..17].copy_from_slice(&2u32.to_le_bytes());
                        let mut o = 17;
                        b[o..o + 2].copy_from_slice(&1u16.to_le_bytes());
                        o += 2;
                        b[o..o + 2].copy_from_slice(&(name.len() as u16).to_le_bytes());
                        o += 2;
                        b[o..o + 2].copy_from_slice(&(val.len() as u16).to_le_bytes());
                        o += 2;
                        b[o..o + name.len()].copy_from_slice(name);
                        o += name.len();
                        b[o..o + val.len()].copy_from_slice(val);
                        o += val.len();
                        b[o..o + 2].copy_from_slice(b"ok");
                        Some(total)
                    });
                } else if path == b"/hello" || path == b"/" {
                        #[cfg(feature = "big-bundle")]
                        let _keep = core::hint::black_box(
                            BIG_PAD[(req_id as usize) % BIG_PAD.len()],
                        );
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
                        b"/v2-egress-head" => Some((
                            TAG_CMD_USER_EGRESS,
                            EGRESS_METHOD_HEAD,
                            b"appleid.apple.com".as_slice(),
                            b"/auth/keys".as_slice(),
                            "v2 egress head",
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
            } else if let ActorInput::CmdErr { io_id, code } = event
                && let Some(p) = st.pending.take()
                && p.io_id == io_id
            {
                let code_str = match code {
                    CMD_ERR_CAP_DENIED => "CapDenied",
                    CMD_ERR_NOT_IMPLEMENTED => "NotImplemented",
                    CMD_ERR_NOT_FOUND => "NotFound",
                    CMD_ERR_IO => "IoErr",
                    CMD_ERR_TIMEOUT => "Timeout",
                    _ => "Unknown",
                };
                let mut msg = FmtBuf::<96>::new();
                let _ = writeln!(msg, "{}: {code_str}", p.label);
                let _ = batch.push_reply_http(p.req_id, 200, msg.as_bytes());
            } else if let ActorInput::UserCapDone {
                io_id,
                status,
                payload,
            } = event
                && let Some(p) = st.pending.take()
                && p.io_id == io_id
            {
                let val = core::str::from_utf8(payload).unwrap_or("<bin>");
                let mut msg = FmtBuf::<512>::new();
                let _ = writeln!(msg, "{}: Ok({status})={val}", p.label);
                let _ = batch.push_reply_http(p.req_id, 200, msg.as_bytes());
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
