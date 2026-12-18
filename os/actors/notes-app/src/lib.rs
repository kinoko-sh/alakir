#![no_std]

//! Small 2-object pure-Wasm notes app (`app = "notes"`) deployed via `alakir.toml` + `alakir-deploy`.
//!
//! - `worker.web`:   GET `/`, GET/POST/DELETE `/notes`, GET `/stats` (in-memory ring of 8 notes).
//! - `worker.probe`: isolated zero-cap sibling `Store` (GET `/`, GET `/try-db` -> CapDenied, GET `/trap`).

use core::fmt::Write as _;

use alakir_os_abi::guest::{GuestIoBufs, WasmCell};
use alakir_os_abi::{
    ActorInput, CAP_DB_RO, CMD_ERR_CAP_DENIED, CMD_ERR_NOT_IMPLEMENTED, FmtBuf, MAX_HTTP_BODY_LEN,
    TAG_CMD_QUERY_DB, export_guest_alloc, wasm_trap_panic_handler,
};

wasm_trap_panic_handler!();

static IO: GuestIoBufs = GuestIoBufs::new();
export_guest_alloc!(IO);

const MAX_NOTES: usize = 8;
const MAX_NOTE_LEN: usize = 48;

#[derive(Clone, Copy)]
struct Note {
    id: u64,
    len: u8,
    text: [u8; MAX_NOTE_LEN],
}

impl Note {
    const fn empty() -> Self {
        Self {
            id: 0,
            len: 0,
            text: [0; MAX_NOTE_LEN],
        }
    }
}

struct State {
    reqs: u64,
    next_id: u64,
    count: usize,
    notes: [Note; MAX_NOTES],
    pending_cap: Option<(u64, u64)>, // (req_id, io_id)
}

static STATE: WasmCell<State> = WasmCell::new(State {
    reqs: 0,
    next_id: 1,
    count: 0,
    notes: [Note::empty(); MAX_NOTES],
    pending_cap: None,
});

#[unsafe(no_mangle)]
pub extern "C" fn alakir_step_web(ptr: u32, len: u32) -> u64 {
    unsafe {
        IO.step(ptr, len, |event, batch| {
            let st = &mut *STATE.get();
            let ActorInput::HttpReq {
                req_id,
                method,
                path,
                body,
            } = event
            else {
                return;
            };
            st.reqs = st.reqs.saturating_add(1);
            match (method, path) {
                (b"GET", b"/") => {
                    let msg = b"AlakirOS notes app (worker.web)\n\
                                Endpoints:\n  \
                                GET    /w/notes/web/notes\n  \
                                POST   /w/notes/web/notes   (body = note text)\n  \
                                DELETE /w/notes/web/notes\n  \
                                GET    /w/notes/web/stats\n  \
                                GET    /w/notes/probe/try-db\n  \
                                GET    /w/notes/probe/trap\n";
                    let _ = batch.push_reply_http(req_id, 200, msg);
                }
                (b"GET", b"/stats") => {
                    let mut buf = FmtBuf::<128>::new();
                    let _ = writeln!(buf, "app=notes obj=web reqs={} notes={}", st.reqs, st.count);
                    let _ = batch.push_reply_http(req_id, 200, buf.as_bytes());
                }
                (b"GET", b"/notes") => {
                    let mut buf = FmtBuf::<MAX_HTTP_BODY_LEN>::new();
                    if st.count == 0 {
                        let _ = writeln!(buf, "(no notes yet -- POST /w/notes/web/notes with a body)");
                    } else {
                        for note in &st.notes[..st.count] {
                            let s = core::str::from_utf8(&note.text[..note.len as usize])
                                .unwrap_or("<bin>");
                            let _ = writeln!(buf, "#{}: {s}", note.id);
                        }
                    }
                    let _ = batch.push_reply_http(req_id, 200, buf.as_bytes());
                }
                (b"POST", b"/notes") => {
                    let trimmed = body.trim_ascii();
                    if trimmed.is_empty() {
                        let _ = batch.push_reply_http(req_id, 400, b"empty note body\n");
                    } else {
                        let take = trimmed.len().min(MAX_NOTE_LEN);
                        let id = st.next_id;
                        st.next_id = st.next_id.saturating_add(1);
                        let mut note = Note::empty();
                        note.id = id;
                        note.len = take as u8;
                        note.text[..take].copy_from_slice(&trimmed[..take]);
                        if st.count < MAX_NOTES {
                            st.notes[st.count] = note;
                            st.count += 1;
                        } else {
                            st.notes.copy_within(1..MAX_NOTES, 0);
                            st.notes[MAX_NOTES - 1] = note;
                        }
                        let mut buf = FmtBuf::<128>::new();
                        let s = core::str::from_utf8(&note.text[..take]).unwrap_or("<bin>");
                        let _ = writeln!(buf, "created #{id}: {s}");
                        let _ = batch.push_reply_http(req_id, 200, buf.as_bytes());
                    }
                }
                (b"DELETE", b"/notes") => {
                    st.count = 0;
                    let _ = batch.push_reply_http(req_id, 200, b"cleared\n");
                }
                _ => {
                    let _ = batch.push_reply_http(req_id, 404, b"not found\n");
                }
            }
        })
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn alakir_healthcheck_web() -> u32 {
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn alakir_step_probe(ptr: u32, len: u32) -> u64 {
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
                    st.pending_cap = None;
                    if method != b"GET" {
                        let _ = batch.push_reply_http(req_id, 405, b"method not allowed\n");
                    } else if path == b"/" {
                        let _ = batch.push_reply_http(
                            req_id,
                            200,
                            b"notes.probe ok (zero caps, isolated Store)\n",
                        );
                    } else if path == b"/try-db" {
                        let io_id = st.next_id;
                        st.next_id = st.next_id.wrapping_add(1).max(1);
                        st.pending_cap = Some((req_id, io_id));
                        let _ = batch.push_user_cap(
                            TAG_CMD_QUERY_DB,
                            io_id,
                            CAP_DB_RO,
                            b"main",
                            b"SELECT 1",
                        );
                    } else if path == b"/trap" {
                        #[cfg(target_arch = "wasm32")]
                        core::arch::wasm32::unreachable();
                        #[cfg(not(target_arch = "wasm32"))]
                        unreachable!();
                    } else {
                        let _ = batch.push_reply_http(req_id, 404, b"not found\n");
                    }
                }
                ActorInput::CmdErr { io_id, code } => {
                    if let Some((req_id, pend_io)) = st.pending_cap.take()
                        && pend_io == io_id
                    {
                        let label = match code {
                            CMD_ERR_CAP_DENIED => "CapDenied",
                            CMD_ERR_NOT_IMPLEMENTED => "NotImplemented",
                            _ => "Unknown",
                        };
                        let mut buf = FmtBuf::<64>::new();
                        let _ = writeln!(buf, "probe db main: {label}");
                        let _ = batch.push_reply_http(req_id, 200, buf.as_bytes());
                    }
                }
                _ => {}
            }
        })
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn alakir_healthcheck_probe() -> u32 {
    1
}
