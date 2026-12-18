#![no_std]

//! Small 2-object pure-Wasm notes app (`app = "notes"`) deployed via `alakir.toml` + `alakir-deploy`.
//!
//! - `worker.web`:   GET `/`, GET/POST/DELETE `/notes`, GET `/stats` (in-memory ring of 12 notes).
//! - `worker.probe`: isolated zero-cap sibling `Store` (GET `/`, GET `/try-db` -> CapDenied, GET `/trap`).

use core::cell::UnsafeCell;
use core::fmt::Write as _;

use alakir_os_abi::{
    ActorInput, CAP_DB_RO, CMD_ERR_CAP_DENIED, CMD_ERR_NOT_IMPLEMENTED, CmdBatchWriter, FmtBuf,
    MAX_ACTOR_IO_LEN, MAX_HTTP_BODY_LEN, TAG_CMD_QUERY_DB, decode_input,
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

static STATE: Cell<State> = Cell(UnsafeCell::new(State {
    reqs: 0,
    next_id: 1,
    count: 0,
    notes: [Note::empty(); MAX_NOTES],
    pending_cap: None,
}));

#[unsafe(no_mangle)]
pub extern "C" fn alakir_alloc(len: u32) -> u32 {
    if (len as usize) > MAX_ACTOR_IO_LEN {
        return 0;
    }
    IN_BUF.0.get() as u32
}

#[unsafe(no_mangle)]
pub extern "C" fn alakir_step_web(ptr: u32, len: u32) -> u64 {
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

    if let ActorInput::HttpReq {
        req_id,
        method,
        path,
        body,
    } = event
    {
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
                        for i in 0..(MAX_NOTES - 1) {
                            st.notes[i] = st.notes[i + 1];
                        }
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
    }

    let out_len = batch.finish().unwrap_or(0);
    ((OUT_BUF.0.get() as u64) << 32) | (out_len as u64)
}

#[unsafe(no_mangle)]
pub extern "C" fn alakir_healthcheck_web() -> u32 {
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn alakir_step_probe(ptr: u32, len: u32) -> u64 {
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
                let _ =
                    batch.push_user_cap(TAG_CMD_QUERY_DB, io_id, CAP_DB_RO, b"main", b"SELECT 1");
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

    let out_len = batch.finish().unwrap_or(0);
    ((OUT_BUF.0.get() as u64) << 32) | (out_len as u64)
}

#[unsafe(no_mangle)]
pub extern "C" fn alakir_healthcheck_probe() -> u32 {
    1
}
