#![no_std]
#![no_main]

//! Isolated, strictly heapless Ring-3 EL0 public HTTP/HTTPS ingress router (`alakir-ingressd`).
//!
//! Security boundary:
//! - `anon_quota_pages = 0` (ZERO `alloc`, ZERO `SYS_MAP_ANON`, strictly bounded static `.bss`).
//! - Holds ZERO MMIO, ZERO DMA, ZERO `#blk`, ZERO `DeployShm`, ZERO TLS private keys,
//!   ZERO app secrets, and ZERO `wasm-sys` (Raft/Mini-Neon) capabilities.
//! - Receives:
//!     1. Decrypted `:443` plaintext + negotiated SNI + trusted route/ACME control updates from
//!        `tlsd` over `SHM_TLS_INGRESS`.
//!     2. Raw `:80` HTTP streams from `netd` over `SHM_NET_INGRESS` (ACME HTTP-01 + `308` redirect).
//! - Enforces strict `SNI == Host` (421 Misdirected Request on mismatch), longest segment-safe
//!   `path_prefix` routing, strips `X-Alakir-*`/hop-by-hop/spoofed `X-Forwarded-Proto`, injects
//!   authoritative `x-forwarded-proto: https`, and dispatches `/w/<app>/<obj><path>` round-robin
//!   to `wasm-worker-{0,1}` with full 256 KiB chunked HTTP v2 support.

use core::cell::UnsafeCell;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, Ordering};

use alakir_ingressd::router::{
    AcmeTable, MAX_ROUTE_HOST_LEN, RouteTable, format_public_http80_response,
    is_safe_public_req_path, verify_sni_matches_host,
};
use alakir_os_abi::{
    FmtBuf, MAX_HTTP_BODY_LEN, MAX_HTTP_HEADER_BYTES, MAX_HTTP_REQ_BODY_LEN,
    MAX_HTTP_REQ_BODY_LEN_V2, MAX_HTTP_RESP_BODY_LEN_V2, MAX_NET_IPC_CHUNKED_LEN,
    TAG_IN_HTTP_REQ_V2, decode_cqe_http_v2, decode_ingress_acme_ctl, decode_ingress_route_ctl,
    encode_http_headers_from_raw_ex, encode_http_wire_v2, find_http_header_end,
    is_valid_http_reply, normalize_dns_host, parse_http_request_head_with_max_body,
    write_http_response_head, write_http_response_head_v2,
};
use alakir_ring::{
    Consumer, INGRESS_CTL_APP_SYNC_BEGIN, INGRESS_CTL_APP_SYNC_ROUTE, INGRESS_CTL_SET_ACME,
    NET_RING_CAP, NET_SLAB_BYTES, NetCqConsumer, NetSqProducer, NetTlsChannel, NetWasmChannel,
    Producer, RING_FLAG_CHUNK_CONT, RING_FLAG_CHUNK_END, RING_FLAG_CHUNK_START, RING_FLAG_HTTP_V2,
    RingErr, TLS_CHUNK_BYTES, TLS_NET_CLOSE, TLS_NET_CLOSED, TLS_NET_OPEN_SERVER_PUBLIC_HTTP,
    TLS_NET_OPEN_SERVER_PUBLIC_HTTPS, TLS_NET_RX_DATA, TLS_NET_RX_EOF, TLS_NET_TX_ACK,
    TLS_NET_TX_DATA, TLS_RING_CAP, TlsNetRec,
};
use alakir_syscall::{
    ANON_PROT_RW, INGRESS_CAP_EP, INGRESS_CAP_NET_EP, INGRESS_CAP_SHM_NET, INGRESS_CAP_SHM_TLS,
    INGRESS_CAP_SHM_WORKER0, INGRESS_CAP_SHM_WORKER1, INGRESS_CAP_TLS_EP, INGRESS_CAP_WORKER0_EP,
    INGRESS_CAP_WORKER1_EP, NETD_INGRESS_BADGE, NOTIFY_BADGE, SysError, TLSD_INGRESS_BADGE,
    VirtAddr, WORKER_COUNT, WORKER0_INGRESS_BADGE, WORKER1_INGRESS_BADGE, uprintln, user,
};

const TAG: &str = "EL0[ingressd]";

const SHM_NET_VA: VirtAddr = VirtAddr(0x0300_0000);
const SHM_TLS_VA: VirtAddr = VirtAddr(0x0310_0000);
const SHM_WORKER0_VA: VirtAddr = VirtAddr(0x0320_0000);
const SHM_WORKER1_VA: VirtAddr = VirtAddr(0x0330_0000);

const MAX_HTTPS_CONNS: usize = 6;
const MAX_HTTP80_CONNS: usize = 4;
const LARGE_HTTP_SLOTS: usize = 4;
const HTTP_REQ_BUF_LEN: usize = MAX_HTTP_HEADER_BYTES + MAX_HTTP_REQ_BODY_LEN;
const HTTP_RESP_BUF_LEN: usize = MAX_HTTP_BODY_LEN + 256;
const HTTP_RESP_HEAD_CAP: usize = MAX_HTTP_HEADER_BYTES + 512;
const LARGE_HTTP_BUF_LEN: usize = MAX_NET_IPC_CHUNKED_LEN;
const HTTP80_REQ_BUF_LEN: usize = MAX_HTTP_HEADER_BYTES;
const HTTP80_RESP_BUF_LEN: usize = 2048;
const MAX_REWRITTEN_PATH_LEN: usize = 2176;
const MAX_IPC_CHUNKS: u16 = 16;

const INITIAL_INGRESS_TX_CREDIT: usize = 16 * 1024;
const INITIAL_HTTP80_TX_CREDIT: usize = 4 * 1024;
const PENDING_CLOSE_CAP: usize = 8;
const HTTPS_IDLE_TIMEOUT_MS: u64 = 5_000;
const HTTPS_HARD_TIMEOUT_MS: u64 = 20_000;
const HTTP80_TIMEOUT_MS: u64 = 4_000;

const _: () = assert!(WORKER_COUNT == 2);
const _: () = assert!(HTTP_RESP_HEAD_CAP + MAX_HTTP_REQ_BODY_LEN_V2 <= LARGE_HTTP_BUF_LEN);
const _: () = assert!(HTTP_RESP_HEAD_CAP + MAX_HTTP_RESP_BODY_LEN_V2 <= LARGE_HTTP_BUF_LEN);

struct TakeOnce<T> {
    taken: AtomicBool,
    val: UnsafeCell<T>,
}
unsafe impl<T: Send> Sync for TakeOnce<T> {}

impl<T> TakeOnce<T> {
    const fn new(val: T) -> Self {
        Self {
            taken: AtomicBool::new(false),
            val: UnsafeCell::new(val),
        }
    }

    fn take(&self) -> Option<&'static mut T> {
        if self.taken.swap(true, Ordering::AcqRel) {
            return None;
        }
        Some(unsafe { &mut *self.val.get() })
    }
}

struct IngressScratch {
    routes: RouteTable,
    acme: AcmeTable,
    https_req_bufs: [[u8; HTTP_REQ_BUF_LEN]; MAX_HTTPS_CONNS],
    http80_req_bufs: [[u8; HTTP80_REQ_BUF_LEN]; MAX_HTTP80_CONNS],
    http80_resp_bufs: [[u8; HTTP80_RESP_BUF_LEN]; MAX_HTTP80_CONNS],
    large_bufs: [[u8; LARGE_HTTP_BUF_LEN]; LARGE_HTTP_SLOTS],
    ipc_buf: [u8; NET_SLAB_BYTES],
    hdr_wire_buf: [u8; MAX_HTTP_HEADER_BYTES],
    resp_head_buf: [u8; HTTP_RESP_HEAD_CAP],
    resp_buf: FmtBuf<HTTP_RESP_BUF_LEN>,
    rewritten_path: [u8; MAX_REWRITTEN_PATH_LEN],
}

static SCRATCH: TakeOnce<IngressScratch> = TakeOnce::new(IngressScratch {
    routes: RouteTable::new(),
    acme: AcmeTable::new(),
    https_req_bufs: [[0; HTTP_REQ_BUF_LEN]; MAX_HTTPS_CONNS],
    http80_req_bufs: [[0; HTTP80_REQ_BUF_LEN]; MAX_HTTP80_CONNS],
    http80_resp_bufs: [[0; HTTP80_RESP_BUF_LEN]; MAX_HTTP80_CONNS],
    large_bufs: [[0; LARGE_HTTP_BUF_LEN]; LARGE_HTTP_SLOTS],
    ipc_buf: [0; NET_SLAB_BYTES],
    hdr_wire_buf: [0; MAX_HTTP_HEADER_BYTES],
    resp_head_buf: [0; HTTP_RESP_HEAD_CAP],
    resp_buf: FmtBuf::new(),
    rewritten_path: [0; MAX_REWRITTEN_PATH_LEN],
});

const _: () = assert!(core::mem::size_of::<IngressScratch>() < 2 * 1024 * 1024);

struct HttpsConn {
    active: bool,
    conn_id: u64,
    generation: u32,
    sni: [u8; MAX_ROUTE_HOST_LEN],
    sni_len: u8,
    req_len: usize,
    req_is_head: bool,
    large_slot: Option<usize>,
    in_flight_req_id: Option<u64>,
    in_flight_worker: Option<usize>,
    sq_tx_off: usize,
    sq_tx_len: usize,
    cq_receiving_chunks: bool,
    cq_rx_len: usize,
    cq_chunks: u16,
    cq_status: u16,
    cq_is_v2: bool,
    tx_in_large: bool,
    tx_off: usize,
    tx_len: usize,
    tx_credit: usize,
    replied: bool,
    need_close: bool,
    deadline_ms: u64,
    hard_deadline_ms: u64,
}

impl HttpsConn {
    const fn empty() -> Self {
        Self {
            active: false,
            conn_id: 0,
            generation: 0,
            sni: [0; MAX_ROUTE_HOST_LEN],
            sni_len: 0,
            req_len: 0,
            req_is_head: false,
            large_slot: None,
            in_flight_req_id: None,
            in_flight_worker: None,
            sq_tx_off: 0,
            sq_tx_len: 0,
            cq_receiving_chunks: false,
            cq_rx_len: 0,
            cq_chunks: 0,
            cq_status: 0,
            cq_is_v2: false,
            tx_in_large: false,
            tx_off: 0,
            tx_len: 0,
            tx_credit: 0,
            replied: false,
            need_close: false,
            deadline_ms: 0,
            hard_deadline_ms: 0,
        }
    }

    fn sni(&self) -> &[u8] {
        &self.sni[..usize::from(self.sni_len)]
    }
}

struct Http80Conn {
    active: bool,
    conn_id: u64,
    req_len: usize,
    tx_off: usize,
    tx_len: usize,
    tx_credit: usize,
    replied: bool,
    need_close: bool,
    deadline_ms: u64,
}

impl Http80Conn {
    const fn empty() -> Self {
        Self {
            active: false,
            conn_id: 0,
            req_len: 0,
            tx_off: 0,
            tx_len: 0,
            tx_credit: 0,
            replied: false,
            need_close: false,
            deadline_ms: 0,
        }
    }
}

fn alloc_large_slot(used: &mut [bool; LARGE_HTTP_SLOTS]) -> Option<usize> {
    for (idx, flag) in used.iter_mut().enumerate() {
        if !*flag {
            *flag = true;
            return Some(idx);
        }
    }
    None
}

fn release_large_slot(conn: &mut HttpsConn, used: &mut [bool; LARGE_HTTP_SLOTS]) {
    if let Some(s) = conn.large_slot.take() {
        used[s] = false;
    }
    conn.tx_in_large = false;
    conn.sq_tx_off = 0;
    conn.sq_tx_len = 0;
    conn.cq_receiving_chunks = false;
    conn.cq_rx_len = 0;
    conn.cq_chunks = 0;
}

fn reset_https_conn(conn: &mut HttpsConn, used: &mut [bool; LARGE_HTTP_SLOTS]) {
    conn.in_flight_worker = None;
    conn.in_flight_req_id = None;
    release_large_slot(conn, used);
    conn.active = false;
    conn.conn_id = 0;
    conn.sni_len = 0;
    conn.req_len = 0;
    conn.req_is_head = false;
    conn.tx_off = 0;
    conn.tx_len = 0;
    conn.tx_credit = 0;
    conn.replied = false;
    conn.need_close = false;
    conn.deadline_ms = 0;
    conn.hard_deadline_ms = 0;
}

fn count_worker_inflight(https_conns: &[HttpsConn; MAX_HTTPS_CONNS]) -> [usize; WORKER_COUNT] {
    let mut counts = [0usize; WORKER_COUNT];
    for c in https_conns {
        if c.active
            && let Some(w) = c.in_flight_worker
            && w < WORKER_COUNT
        {
            counts[w] = counts[w].saturating_add(1);
        }
    }
    counts
}

fn push_pending_close(
    cq: &mut Producer<TlsNetRec, TLS_RING_CAP>,
    pending: &mut [u64; PENDING_CLOSE_CAP],
    cid: u64,
    notify: &mut bool,
) -> Result<(), SysError> {
    if cid == 0 {
        return Ok(());
    }
    match cq.try_push(TlsNetRec::ctrl(cid, TLS_NET_CLOSE, 0)) {
        Ok(()) => {
            *notify = true;
            Ok(())
        }
        Err(RingErr::Full | RingErr::TooLarge) => {
            if !pending.contains(&cid)
                && let Some(slot) = pending.iter_mut().find(|x| **x == 0)
            {
                *slot = cid;
            }
            Ok(())
        }
        Err(RingErr::CorruptPeer) => Err(SysError::Fault),
    }
}

fn flush_pending_closes(
    cq: &mut Producer<TlsNetRec, TLS_RING_CAP>,
    pending: &mut [u64; PENDING_CLOSE_CAP],
    notify: &mut bool,
) -> Result<bool, SysError> {
    let mut did = false;
    for slot in pending.iter_mut() {
        let cid = *slot;
        if cid == 0 {
            continue;
        }
        match cq.try_push(TlsNetRec::ctrl(cid, TLS_NET_CLOSE, 0)) {
            Ok(()) => {
                *slot = 0;
                *notify = true;
                did = true;
            }
            Err(RingErr::Full | RingErr::TooLarge) => break,
            Err(RingErr::CorruptPeer) => return Err(SysError::Fault),
        }
    }
    Ok(did)
}

fn sweep_dead_worker_conns(
    dead_worker: usize,
    https_conns: &mut [HttpsConn; MAX_HTTPS_CONNS],
    https_req_bufs: &mut [[u8; HTTP_REQ_BUF_LEN]; MAX_HTTPS_CONNS],
    large_used: &mut [bool; LARGE_HTTP_SLOTS],
    now_ms: u64,
) {
    for (idx, conn) in https_conns.iter_mut().enumerate() {
        if conn.active && !conn.replied && conn.in_flight_worker == Some(dead_worker) {
            conn.in_flight_req_id = None;
            conn.in_flight_worker = None;
            let resp = write_static_response(503, "worker unavailable\n", conn.req_is_head);
            stage_small_https_reply(
                conn,
                &mut https_req_bufs[idx],
                large_used,
                resp.as_bytes(),
                now_ms,
            );
        }
    }
}

fn write_static_response(status: u16, body: &str, is_head: bool) -> FmtBuf<256> {
    let mut resp = FmtBuf::<256>::new();
    let _ = write_http_response_head(&mut resp, status, body.len());
    if !is_head {
        let _ = resp.push_bytes(body.as_bytes());
    }
    resp
}

fn stage_small_https_reply(
    conn: &mut HttpsConn,
    req_buf: &mut [u8; HTTP_REQ_BUF_LEN],
    used: &mut [bool; LARGE_HTTP_SLOTS],
    bytes: &[u8],
    now_ms: u64,
) {
    release_large_slot(conn, used);
    if bytes.len() <= req_buf.len() {
        req_buf[..bytes.len()].copy_from_slice(bytes);
        conn.tx_in_large = false;
        conn.tx_off = 0;
        conn.tx_len = bytes.len();
    } else {
        conn.tx_off = 0;
        conn.tx_len = 0;
    }
    conn.replied = true;
    conn.need_close = true;
    conn.deadline_ms = now_ms
        .saturating_add(HTTPS_IDLE_TIMEOUT_MS)
        .min(conn.hard_deadline_ms);
}

fn pick_healthy_worker(
    inflight: &[usize; WORKER_COUNT],
    dead: &[bool; WORKER_COUNT],
    rr: &mut usize,
) -> Option<[usize; WORKER_COUNT]> {
    let first = *rr % WORKER_COUNT;
    let second = (first + 1) % WORKER_COUNT;
    let order = if !dead[first] && !dead[second] {
        if inflight[second] < inflight[first] {
            [second, first]
        } else {
            [first, second]
        }
    } else if !dead[first] {
        [first, second]
    } else if !dead[second] {
        [second, first]
    } else {
        return None;
    };
    *rr = (*rr + 1) % WORKER_COUNT;
    Some(order)
}

fn pump_chunked_sq(
    conn: &mut HttpsConn,
    large_bufs: &[[u8; LARGE_HTTP_BUF_LEN]; LARGE_HTTP_SLOTS],
    large_used: &mut [bool; LARGE_HTTP_SLOTS],
    worker_sq: &mut [NetSqProducer; WORKER_COUNT],
    worker_dead: &mut [bool; WORKER_COUNT],
    worker_eps: [alakir_syscall::CapSlot; WORKER_COUNT],
) -> Result<bool, ()> {
    if conn.sq_tx_off >= conn.sq_tx_len {
        return Ok(false);
    }
    let (Some(req_id), Some(w), Some(slot)) =
        (conn.in_flight_req_id, conn.in_flight_worker, conn.large_slot)
    else {
        return Err(());
    };
    if worker_dead[w] {
        return Err(());
    }
    let mut sent_any = false;
    while conn.sq_tx_off < conn.sq_tx_len {
        let rem = conn.sq_tx_len - conn.sq_tx_off;
        let take = rem.min(NET_SLAB_BYTES);
        let is_end = conn.sq_tx_off + take == conn.sq_tx_len;
        let flag = if conn.sq_tx_off == 0 {
            RING_FLAG_CHUNK_START
        } else if is_end {
            RING_FLAG_CHUNK_END
        } else {
            RING_FLAG_CHUNK_CONT
        };
        let chunk = &large_bufs[slot][conn.sq_tx_off..conn.sq_tx_off + take];
        match worker_sq[w].try_send_flags(req_id, flag, chunk) {
            Ok(()) => {
                conn.sq_tx_off += take;
                sent_any = true;
                if is_end {
                    // Release large staging buffer immediately once final SQ chunk is queued!
                    release_large_slot(conn, large_used);
                    break;
                }
            }
            Err(RingErr::Full) => break,
            Err(RingErr::TooLarge) => return Err(()),
            Err(RingErr::CorruptPeer) => {
                uprintln!("{TAG}: quarantining corrupt wasm-worker-{w} SQ ring");
                worker_dead[w] = true;
                return Err(());
            }
        }
    }
    if sent_any && let Err(e) = user::notify(worker_eps[w]) {
        uprintln!("{TAG}: quarantining dead wasm-worker-{w} on notify ({e})");
        worker_dead[w] = true;
        return Err(());
    }
    Ok(sent_any)
}

#[allow(clippy::too_many_arguments)]
fn stage_worker_http_reply(
    conn: &mut HttpsConn,
    req_buf: &mut [u8; HTTP_REQ_BUF_LEN],
    large_bufs: &mut [[u8; LARGE_HTTP_BUF_LEN]; LARGE_HTTP_SLOTS],
    large_used: &mut [bool; LARGE_HTTP_SLOTS],
    resp_head_buf: &mut [u8; HTTP_RESP_HEAD_CAP],
    resp_buf: &mut FmtBuf<HTTP_RESP_BUF_LEN>,
    status: u16,
    is_v2: bool,
    payload_in_large: bool,
    payload_slice: &[u8],
    now_ms: u64,
) {
    let is_head = conn.req_is_head;
    if !is_v2 {
        if payload_in_large {
            let bad = write_static_response(502, "bad gateway\n", is_head);
            stage_small_https_reply(conn, req_buf, large_used, bad.as_bytes(), now_ms);
            return;
        }
        resp_buf.clear();
        let bytes = if is_valid_http_reply(status, payload_slice.len())
            && write_http_response_head(resp_buf, status, payload_slice.len())
            && (is_head || resp_buf.push_bytes(payload_slice))
        {
            resp_buf.as_bytes()
        } else {
            resp_buf.clear();
            let msg = b"bad gateway\n";
            let _ = write_http_response_head(resp_buf, 502, msg.len());
            if !is_head {
                let _ = resp_buf.push_bytes(msg);
            }
            resp_buf.as_bytes()
        };
        stage_small_https_reply(conn, req_buf, large_used, bytes, now_ms);
        return;
    }

    let parsed = if payload_in_large {
        let Some(s) = conn.large_slot else {
            let bad = write_static_response(502, "bad gateway\n", is_head);
            stage_small_https_reply(conn, req_buf, large_used, bad.as_bytes(), now_ms);
            return;
        };
        decode_cqe_http_v2(&large_bufs[s][..conn.cq_rx_len])
            .map(|(h, b)| (h.len(), b.len(), 2 + h.len()))
    } else {
        decode_cqe_http_v2(payload_slice).map(|(h, b)| (h.len(), b.len(), 2 + h.len()))
    };

    let Some((hlen, blen, body_off)) = parsed else {
        let bad = write_static_response(502, "bad gateway\n", is_head);
        stage_small_https_reply(conn, req_buf, large_used, bad.as_bytes(), now_ms);
        return;
    };

    let hdr_bytes: &[u8] = if payload_in_large {
        let s = conn.large_slot.unwrap();
        &large_bufs[s][2..2 + hlen]
    } else {
        &payload_slice[2..2 + hlen]
    };

    let Some(head_len) = write_http_response_head_v2(resp_head_buf, status, hdr_bytes, blen) else {
        let bad = write_static_response(502, "bad gateway\n", is_head);
        stage_small_https_reply(conn, req_buf, large_used, bad.as_bytes(), now_ms);
        return;
    };

    let wire_body_len = if is_head { 0 } else { blen };
    let total_len = head_len + wire_body_len;

    if !payload_in_large && total_len <= req_buf.len() {
        release_large_slot(conn, large_used);
        req_buf[..head_len].copy_from_slice(&resp_head_buf[..head_len]);
        if wire_body_len > 0 {
            req_buf[head_len..total_len]
                .copy_from_slice(&payload_slice[body_off..body_off + wire_body_len]);
        }
        conn.tx_in_large = false;
        conn.tx_off = 0;
        conn.tx_len = total_len;
        conn.replied = true;
        conn.need_close = true;
        conn.deadline_ms = now_ms
            .saturating_add(HTTPS_IDLE_TIMEOUT_MS)
            .min(conn.hard_deadline_ms);
        return;
    }

    if total_len > LARGE_HTTP_BUF_LEN {
        let bad = write_static_response(502, "bad gateway\n", is_head);
        stage_small_https_reply(conn, req_buf, large_used, bad.as_bytes(), now_ms);
        return;
    }

    let slot = match conn.large_slot {
        Some(s) => s,
        None => match alloc_large_slot(large_used) {
            Some(s) => {
                conn.large_slot = Some(s);
                s
            }
            None => {
                let busy = write_static_response(503, "busy\n", is_head);
                stage_small_https_reply(conn, req_buf, large_used, busy.as_bytes(), now_ms);
                return;
            }
        },
    };

    if payload_in_large {
        if wire_body_len > 0 {
            large_bufs[slot].copy_within(body_off..body_off + wire_body_len, head_len);
        }
        large_bufs[slot][..head_len].copy_from_slice(&resp_head_buf[..head_len]);
    } else {
        large_bufs[slot][..head_len].copy_from_slice(&resp_head_buf[..head_len]);
        if wire_body_len > 0 {
            large_bufs[slot][head_len..total_len]
                .copy_from_slice(&payload_slice[body_off..body_off + wire_body_len]);
        }
    }

    conn.tx_in_large = true;
    conn.tx_off = 0;
    conn.tx_len = total_len;
    conn.replied = true;
    conn.need_close = true;
    conn.deadline_ms = now_ms
        .saturating_add(HTTPS_IDLE_TIMEOUT_MS)
        .min(conn.hard_deadline_ms);
}

#[allow(clippy::too_many_arguments)]
fn try_process_https_request(
    conn_idx: usize,
    conn: &mut HttpsConn,
    req_buf: &mut [u8; HTTP_REQ_BUF_LEN],
    large_bufs: &mut [[u8; LARGE_HTTP_BUF_LEN]; LARGE_HTTP_SLOTS],
    large_used: &mut [bool; LARGE_HTTP_SLOTS],
    routes: &RouteTable,
    ipc_buf: &mut [u8; NET_SLAB_BYTES],
    hdr_wire_buf: &mut [u8; MAX_HTTP_HEADER_BYTES],
    rewritten_path: &mut [u8; MAX_REWRITTEN_PATH_LEN],
    worker_sq: &mut [NetSqProducer; WORKER_COUNT],
    worker_inflight: &[usize; WORKER_COUNT],
    worker_dead: &mut [bool; WORKER_COUNT],
    worker_rr: &mut usize,
    worker_eps: [alakir_syscall::CapSlot; WORKER_COUNT],
    now_ms: u64,
) {
    if conn.replied || conn.in_flight_req_id.is_some() {
        return;
    }
    let rx_slice: &[u8] = match conn.large_slot {
        Some(s) => &large_bufs[s][..conn.req_len],
        None => &req_buf[..conn.req_len],
    };
    let early_is_head = rx_slice.starts_with(b"HEAD ");
    let Some(header_end) = find_http_header_end(rx_slice) else {
        if conn.req_len >= MAX_HTTP_HEADER_BYTES {
            let resp = write_static_response(431, "headers too large\n", early_is_head);
            stage_small_https_reply(conn, req_buf, large_used, resp.as_bytes(), now_ms);
        }
        return;
    };
    if header_end > MAX_HTTP_HEADER_BYTES {
        let resp = write_static_response(431, "headers too large\n", early_is_head);
        stage_small_https_reply(conn, req_buf, large_used, resp.as_bytes(), now_ms);
        return;
    }

    let (method_copy, m_len, req_path_copy, p_len, content_len) =
        match parse_http_request_head_with_max_body(
            &rx_slice[..header_end],
            MAX_HTTP_REQ_BODY_LEN_V2,
        ) {
            Ok((m, p, cl)) => {
                if m.len() > 16 || p.len() > 2048 {
                    let resp = write_static_response(400, "bad request\n", early_is_head);
                    stage_small_https_reply(conn, req_buf, large_used, resp.as_bytes(), now_ms);
                    return;
                }
                let mut mc = [0u8; 16];
                mc[..m.len()].copy_from_slice(m);
                let mut pc = [0u8; 2048];
                pc[..p.len()].copy_from_slice(p);
                (mc, m.len(), pc, p.len(), cl)
            }
            Err(status) => {
                let msg = if status == 413 {
                    "payload too large\n"
                } else if status == 431 {
                    "headers too large\n"
                } else {
                    "bad request\n"
                };
                let resp = write_static_response(status, msg, early_is_head);
                stage_small_https_reply(conn, req_buf, large_used, resp.as_bytes(), now_ms);
                return;
            }
        };

    let method = &method_copy[..m_len];
    let req_path = &req_path_copy[..p_len];
    conn.req_is_head = method == b"HEAD";
    let is_head = conn.req_is_head;

    // 1. Anti-domain-fronting: strict `TLS SNI == HTTP Host` (lowercased, port-stripped).
    let mut norm_host = [0u8; MAX_ROUTE_HOST_LEN];
    let host_len = match verify_sni_matches_host(conn.sni(), &rx_slice[..header_end], &mut norm_host)
    {
        Ok(n) => n,
        Err(421) => {
            let resp = write_static_response(421, "misdirected request\n", is_head);
            stage_small_https_reply(conn, req_buf, large_used, resp.as_bytes(), now_ms);
            return;
        }
        Err(_) => {
            let resp = write_static_response(400, "bad request\n", is_head);
            stage_small_https_reply(conn, req_buf, large_used, resp.as_bytes(), now_ms);
            return;
        }
    };
    let host = &norm_host[..host_len];

    // 1b. Reject dot-segments (`.`, `..`), `//`, and `\` before prefix routing.
    if !is_safe_public_req_path(req_path) {
        let resp = write_static_response(400, "bad request\n", is_head);
        stage_small_https_reply(conn, req_buf, large_used, resp.as_bytes(), now_ms);
        return;
    }

    // 2. Longest-prefix segment-safe route lookup & `/w/<app>/<obj><req_path>` rewrite.
    let Some(route) = routes.match_route(host, req_path) else {
        let resp = write_static_response(404, "not found\n", is_head);
        stage_small_https_reply(conn, req_buf, large_used, resp.as_bytes(), now_ms);
        return;
    };
    let Some(rw_len) = RouteTable::rewrite_worker_path(route, req_path, rewritten_path) else {
        let resp = write_static_response(400, "path too long\n", is_head);
        stage_small_https_reply(conn, req_buf, large_used, resp.as_bytes(), now_ms);
        return;
    };
    let worker_path = &rewritten_path[..rw_len];

    // 3. Enforce total request length & deferred `large_slot` promotion (anti-Slowloris).
    let total_needed = header_end.saturating_add(content_len);
    if total_needed > LARGE_HTTP_BUF_LEN {
        let resp = write_static_response(413, "payload too large\n", is_head);
        stage_small_https_reply(conn, req_buf, large_used, resp.as_bytes(), now_ms);
        return;
    }
    if conn.large_slot.is_none()
        && total_needed > req_buf.len()
        && conn.req_len >= req_buf.len()
    {
        if let Some(s) = alloc_large_slot(large_used) {
            large_bufs[s][..conn.req_len].copy_from_slice(&req_buf[..conn.req_len]);
            conn.large_slot = Some(s);
        } else {
            let resp = write_static_response(503, "busy\n", is_head);
            stage_small_https_reply(conn, req_buf, large_used, resp.as_bytes(), now_ms);
            return;
        }
    }
    if conn.req_len < total_needed {
        return;
    }

    // 4. Full request arrived! Encode canonical HTTP v2 headers with authoritative `x-forwarded-proto: https`.
    let full_rx: &[u8] = match conn.large_slot {
        Some(s) => &large_bufs[s][..total_needed],
        None => &req_buf[..total_needed],
    };
    let Some(hdr_len) =
        encode_http_headers_from_raw_ex(&full_rx[..header_end], hdr_wire_buf, Some(b"https"))
    else {
        let resp = write_static_response(431, "headers too large\n", is_head);
        stage_small_https_reply(conn, req_buf, large_used, resp.as_bytes(), now_ms);
        return;
    };

    let wire_head_len = 11 + m_len + rw_len + hdr_len;
    let wire_len = wire_head_len + content_len;
    if wire_len > LARGE_HTTP_BUF_LEN {
        let resp = write_static_response(413, "payload too large\n", is_head);
        stage_small_https_reply(conn, req_buf, large_used, resp.as_bytes(), now_ms);
        return;
    }

    conn.generation = conn.generation.wrapping_add(1).max(1);
    let req_id = ((conn_idx as u64) << 32) | u64::from(conn.generation);

    let Some(order) = pick_healthy_worker(worker_inflight, worker_dead, worker_rr) else {
        let resp = write_static_response(503, "workers unavailable\n", is_head);
        stage_small_https_reply(conn, req_buf, large_used, resp.as_bytes(), now_ms);
        return;
    };

    if wire_len <= NET_SLAB_BYTES {
        let body = &full_rx[header_end..total_needed];
        let Some(frame_len) =
            encode_http_wire_v2(ipc_buf, method, worker_path, &hdr_wire_buf[..hdr_len], body)
        else {
            let resp = write_static_response(413, "payload too large\n", is_head);
            stage_small_https_reply(conn, req_buf, large_used, resp.as_bytes(), now_ms);
            return;
        };
        release_large_slot(conn, large_used);
        for w in order {
            if worker_dead[w] {
                continue;
            }
            match worker_sq[w].try_send(req_id, &ipc_buf[..frame_len]) {
                Ok(()) => match user::notify(worker_eps[w]) {
                    Ok(()) => {
                        conn.in_flight_req_id = Some(req_id);
                        conn.in_flight_worker = Some(w);
                        conn.deadline_ms = now_ms
                            .saturating_add(HTTPS_IDLE_TIMEOUT_MS)
                            .min(conn.hard_deadline_ms);
                        return;
                    }
                    Err(e) => {
                        uprintln!("{TAG}: quarantining dead wasm-worker-{w} on notify ({e})");
                        worker_dead[w] = true;
                        continue;
                    }
                },
                Err(RingErr::Full) => continue,
                Err(RingErr::TooLarge) => {
                    let resp = write_static_response(413, "payload too large\n", is_head);
                    stage_small_https_reply(conn, req_buf, large_used, resp.as_bytes(), now_ms);
                    return;
                }
                Err(RingErr::CorruptPeer) => {
                    uprintln!("{TAG}: quarantining corrupt wasm-worker-{w} SQ ring");
                    worker_dead[w] = true;
                    continue;
                }
            }
        }
        let resp = write_static_response(503, "busy\n", is_head);
        stage_small_https_reply(conn, req_buf, large_used, resp.as_bytes(), now_ms);
    } else {
        // Large (> 32 KiB) request: assemble `TAG_IN_HTTP_REQ_V2` in-place inside `large_bufs[slot]`
        // and stream 32 KiB chunks over `NetWasmChannel` SQ.
        let slot = match conn.large_slot {
            Some(s) => s,
            None => match alloc_large_slot(large_used) {
                Some(s) => {
                    large_bufs[s][..total_needed].copy_from_slice(&req_buf[..total_needed]);
                    conn.large_slot = Some(s);
                    s
                }
                None => {
                    let resp = write_static_response(503, "busy\n", is_head);
                    stage_small_https_reply(conn, req_buf, large_used, resp.as_bytes(), now_ms);
                    return;
                }
            },
        };
        large_bufs[slot].copy_within(header_end..total_needed, wire_head_len);
        let dst = &mut large_bufs[slot];
        dst[0] = TAG_IN_HTTP_REQ_V2;
        dst[1..3].copy_from_slice(&(m_len as u16).to_le_bytes());
        dst[3..5].copy_from_slice(&(rw_len as u16).to_le_bytes());
        dst[5..7].copy_from_slice(&(hdr_len as u16).to_le_bytes());
        dst[7..11].copy_from_slice(&(content_len as u32).to_le_bytes());
        let mut o = 11;
        dst[o..o + m_len].copy_from_slice(method);
        o += m_len;
        dst[o..o + rw_len].copy_from_slice(worker_path);
        o += rw_len;
        dst[o..o + hdr_len].copy_from_slice(&hdr_wire_buf[..hdr_len]);

        for w in order {
            if worker_dead[w] {
                continue;
            }
            conn.in_flight_req_id = Some(req_id);
            conn.in_flight_worker = Some(w);
            conn.sq_tx_off = 0;
            conn.sq_tx_len = wire_len;
            match pump_chunked_sq(
                conn,
                large_bufs,
                large_used,
                worker_sq,
                worker_dead,
                worker_eps,
            ) {
                Ok(true) => {
                    conn.deadline_ms = now_ms
                        .saturating_add(HTTPS_IDLE_TIMEOUT_MS)
                        .min(conn.hard_deadline_ms);
                    return;
                }
                Ok(false) => {
                    conn.in_flight_req_id = None;
                    conn.in_flight_worker = None;
                    conn.sq_tx_off = 0;
                    conn.sq_tx_len = 0;
                    continue;
                }
                Err(()) => {
                    let already_sent = conn.sq_tx_off > 0;
                    conn.in_flight_req_id = None;
                    conn.in_flight_worker = None;
                    conn.sq_tx_off = 0;
                    conn.sq_tx_len = 0;
                    // Never retry on the sibling worker if chunk 0+ was already sent (no duplicate exec!).
                    if already_sent {
                        break;
                    }
                    continue;
                }
            }
        }
        let resp = write_static_response(503, "busy\n", is_head);
        stage_small_https_reply(conn, req_buf, large_used, resp.as_bytes(), now_ms);
    }
}

#[allow(clippy::too_many_arguments)]
fn drain_tls_sq(
    tls_sq: &mut Consumer<TlsNetRec, TLS_RING_CAP>,
    tls_cq: &mut Producer<TlsNetRec, TLS_RING_CAP>,
    tls_pending_close: &mut [u64; PENDING_CLOSE_CAP],
    notify_tlsd: &mut bool,
    scratch: &mut IngressScratch,
    https_conns: &mut [HttpsConn; MAX_HTTPS_CONNS],
    large_used: &mut [bool; LARGE_HTTP_SLOTS],
    worker_sq: &mut [NetSqProducer; WORKER_COUNT],
    worker_dead: &mut [bool; WORKER_COUNT],
    worker_rr: &mut usize,
    worker_eps: [alakir_syscall::CapSlot; WORKER_COUNT],
    now_ms: u64,
) -> Result<bool, SysError> {
    let mut did_work = false;
    for _ in 0..(TLS_RING_CAP * 2) {
        let rec = match tls_sq.try_pop() {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(RingErr::CorruptPeer) => {
                uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                return Err(SysError::Fault);
            }
            Err(_) => break,
        };
        did_work = true;
        let payload = rec.payload();

        match rec.op {
            INGRESS_CTL_APP_SYNC_BEGIN => {
                if rec.conn_id == 0 && rec.arg <= u32::from(u8::MAX) {
                    let ok = scratch.routes.begin_app_sync(payload, rec.arg as u8);
                    if !ok {
                        uprintln!("{TAG}: WARN rejected invalid route sync begin");
                    }
                }
            }
            INGRESS_CTL_APP_SYNC_ROUTE => {
                if rec.conn_id == 0
                    && let Some(r) = decode_ingress_route_ctl(payload)
                    && !scratch
                        .routes
                        .push_app_route(r.app, r.object, r.host, r.path_prefix)
                {
                    uprintln!("{TAG}: WARN rejected route sync entry (collision/limit)");
                }
            }
            INGRESS_CTL_SET_ACME => {
                if rec.conn_id == 0
                    && let Some((tok, val)) = decode_ingress_acme_ctl(payload)
                {
                    if rec.arg == 0 {
                        let _ = scratch.acme.remove(tok);
                    } else {
                        let _ = scratch.acme.set(tok, val);
                    }
                }
            }
            TLS_NET_OPEN_SERVER_PUBLIC_HTTPS => {
                let cid = rec.conn_id;
                let mut norm = [0u8; MAX_ROUTE_HOST_LEN];
                let valid_sni = cid != 0
                    && normalize_dns_host(payload, &mut norm)
                        .is_some_and(|n| n == payload.len() && &norm[..n] == payload);
                if !valid_sni {
                    push_pending_close(tls_cq, tls_pending_close, cid, notify_tlsd)?;
                    continue;
                }
                if https_conns.iter().any(|c| c.active && c.conn_id == cid) {
                    continue;
                }
                if let Some(slot) = https_conns.iter_mut().find(|c| !c.active) {
                    slot.active = true;
                    slot.conn_id = cid;
                    slot.sni[..payload.len()].copy_from_slice(payload);
                    slot.sni_len = payload.len() as u8;
                    slot.req_len = 0;
                    slot.req_is_head = false;
                    slot.large_slot = None;
                    slot.in_flight_req_id = None;
                    slot.in_flight_worker = None;
                    slot.sq_tx_off = 0;
                    slot.sq_tx_len = 0;
                    slot.cq_receiving_chunks = false;
                    slot.cq_rx_len = 0;
                    slot.cq_chunks = 0;
                    slot.tx_in_large = false;
                    slot.tx_off = 0;
                    slot.tx_len = 0;
                    slot.tx_credit = INITIAL_INGRESS_TX_CREDIT;
                    slot.replied = false;
                    slot.need_close = false;
                    slot.deadline_ms = now_ms.saturating_add(HTTPS_IDLE_TIMEOUT_MS);
                    slot.hard_deadline_ms = now_ms.saturating_add(HTTPS_HARD_TIMEOUT_MS);
                } else {
                    push_pending_close(tls_cq, tls_pending_close, cid, notify_tlsd)?;
                }
            }
            TLS_NET_RX_DATA => {
                let cid = rec.conn_id;
                if let Some(idx) = https_conns.iter().position(|c| c.active && c.conn_id == cid) {
                    let inflight_snap = count_worker_inflight(https_conns);
                    let conn = &mut https_conns[idx];
                    if conn.replied || conn.in_flight_req_id.is_some() {
                        continue;
                    }
                    conn.deadline_ms = now_ms
                        .saturating_add(HTTPS_IDLE_TIMEOUT_MS)
                        .min(conn.hard_deadline_ms);
                    let mut overflow = false;
                    let mut rem = payload;
                    while !rem.is_empty() && !conn.replied && conn.in_flight_req_id.is_none() {
                        if let Some(ls) = conn.large_slot {
                            let avail = LARGE_HTTP_BUF_LEN.saturating_sub(conn.req_len);
                            if rem.len() > avail {
                                overflow = true;
                                break;
                            }
                            scratch.large_bufs[ls][conn.req_len..conn.req_len + rem.len()]
                                .copy_from_slice(rem);
                            conn.req_len += rem.len();
                            break;
                        } else {
                            let avail = HTTP_REQ_BUF_LEN.saturating_sub(conn.req_len);
                            let take = rem.len().min(avail);
                            if take > 0 {
                                scratch.https_req_bufs[idx][conn.req_len..conn.req_len + take]
                                    .copy_from_slice(&rem[..take]);
                                conn.req_len += take;
                                rem = &rem[take..];
                            }
                            if !rem.is_empty() {
                                // Validate headers (`SNI == Host`, route, Content-Length) BEFORE
                                // allocating a `large_slot` so invalid/unrouted/421 requests never
                                // contend for or pin `large_used`!
                                try_process_https_request(
                                    idx,
                                    conn,
                                    &mut scratch.https_req_bufs[idx],
                                    &mut scratch.large_bufs,
                                    large_used,
                                    &scratch.routes,
                                    &mut scratch.ipc_buf,
                                    &mut scratch.hdr_wire_buf,
                                    &mut scratch.rewritten_path,
                                    worker_sq,
                                    &inflight_snap,
                                    worker_dead,
                                    worker_rr,
                                    worker_eps,
                                    now_ms,
                                );
                                if conn.replied || conn.in_flight_req_id.is_some() {
                                    break;
                                }
                                if conn.large_slot.is_none() {
                                    let is_head =
                                        scratch.https_req_bufs[idx][..conn.req_len].starts_with(b"HEAD ");
                                    if find_http_header_end(&scratch.https_req_bufs[idx][..conn.req_len])
                                        .is_none()
                                    {
                                        let resp = write_static_response(
                                            431,
                                            "headers too large\n",
                                            is_head,
                                        );
                                        stage_small_https_reply(
                                            conn,
                                            &mut scratch.https_req_bufs[idx],
                                            large_used,
                                            resp.as_bytes(),
                                            now_ms,
                                        );
                                        break;
                                    }
                                    if let Some(s) = alloc_large_slot(large_used) {
                                        scratch.large_bufs[s][..conn.req_len]
                                            .copy_from_slice(&scratch.https_req_bufs[idx][..conn.req_len]);
                                        conn.large_slot = Some(s);
                                    } else {
                                        let resp = write_static_response(503, "busy\n", is_head);
                                        stage_small_https_reply(
                                            conn,
                                            &mut scratch.https_req_bufs[idx],
                                            large_used,
                                            resp.as_bytes(),
                                            now_ms,
                                        );
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    if overflow {
                        let is_head = conn.req_is_head;
                        let resp = write_static_response(413, "payload too large\n", is_head);
                        stage_small_https_reply(
                            conn,
                            &mut scratch.https_req_bufs[idx],
                            large_used,
                            resp.as_bytes(),
                            now_ms,
                        );
                    } else if !conn.replied && conn.in_flight_req_id.is_none() {
                        try_process_https_request(
                            idx,
                            conn,
                            &mut scratch.https_req_bufs[idx],
                            &mut scratch.large_bufs,
                            large_used,
                            &scratch.routes,
                            &mut scratch.ipc_buf,
                            &mut scratch.hdr_wire_buf,
                            &mut scratch.rewritten_path,
                            worker_sq,
                            &inflight_snap,
                            worker_dead,
                            worker_rr,
                            worker_eps,
                            now_ms,
                        );
                    }
                }
            }
            TLS_NET_RX_EOF => {
                // Client half-closed TCP before sending a complete HTTP request -> reclaim slot in 0 ms!
                let cid = rec.conn_id;
                if let Some(conn) = https_conns.iter_mut().find(|c| c.active && c.conn_id == cid)
                    && !conn.replied
                    && conn.in_flight_req_id.is_none()
                {
                    push_pending_close(tls_cq, tls_pending_close, cid, notify_tlsd)?;
                    reset_https_conn(conn, large_used);
                }
            }
            TLS_NET_TX_ACK => {
                let cid = rec.conn_id;
                if let Some(conn) = https_conns.iter_mut().find(|c| c.active && c.conn_id == cid) {
                    conn.tx_credit = conn
                        .tx_credit
                        .saturating_add(rec.arg as usize)
                        .min(INITIAL_INGRESS_TX_CREDIT);
                }
            }
            TLS_NET_CLOSED => {
                let cid = rec.conn_id;
                if let Some(conn) = https_conns.iter_mut().find(|c| c.active && c.conn_id == cid) {
                    reset_https_conn(conn, large_used);
                }
            }
            _ => {}
        }
    }
    Ok(did_work)
}

fn drain_net_http80_sq(
    net_sq: &mut Consumer<TlsNetRec, TLS_RING_CAP>,
    net_cq: &mut Producer<TlsNetRec, TLS_RING_CAP>,
    net_pending_close: &mut [u64; PENDING_CLOSE_CAP],
    notify_netd: &mut bool,
    scratch: &mut IngressScratch,
    http80_conns: &mut [Http80Conn; MAX_HTTP80_CONNS],
    now_ms: u64,
) -> Result<bool, SysError> {
    let mut did_work = false;
    for _ in 0..(TLS_RING_CAP * 2) {
        let rec = match net_sq.try_pop() {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(RingErr::CorruptPeer) => {
                uprintln!("{TAG}: netd SQ ring corrupt -- exiting loudly");
                return Err(SysError::Fault);
            }
            Err(_) => break,
        };
        did_work = true;
        let payload = rec.payload();
        let cid = rec.conn_id;

        match rec.op {
            TLS_NET_OPEN_SERVER_PUBLIC_HTTP => {
                if cid == 0 || http80_conns.iter().any(|c| c.active && c.conn_id == cid) {
                    continue;
                }
                if let Some(slot) = http80_conns.iter_mut().find(|c| !c.active) {
                    slot.active = true;
                    slot.conn_id = cid;
                    slot.req_len = 0;
                    slot.tx_off = 0;
                    slot.tx_len = 0;
                    slot.tx_credit = INITIAL_HTTP80_TX_CREDIT;
                    slot.replied = false;
                    slot.need_close = false;
                    slot.deadline_ms = now_ms.saturating_add(HTTP80_TIMEOUT_MS);
                } else {
                    push_pending_close(net_cq, net_pending_close, cid, notify_netd)?;
                }
            }
            TLS_NET_RX_DATA => {
                if let Some(idx) = http80_conns.iter().position(|c| c.active && c.conn_id == cid) {
                    let conn = &mut http80_conns[idx];
                    if conn.replied {
                        continue;
                    }
                    let avail = HTTP80_REQ_BUF_LEN.saturating_sub(conn.req_len);
                    let take = payload.len().min(avail);
                    scratch.http80_req_bufs[idx][conn.req_len..conn.req_len + take]
                        .copy_from_slice(&payload[..take]);
                    conn.req_len += take;

                    let rx = &scratch.http80_req_bufs[idx][..conn.req_len];
                    let early_is_head = rx.starts_with(b"HEAD ");
                    let Some(header_end) = find_http_header_end(rx) else {
                        if conn.req_len >= HTTP80_REQ_BUF_LEN {
                            let resp =
                                write_static_response(431, "headers too large\n", early_is_head);
                            let b = resp.as_bytes();
                            scratch.http80_resp_bufs[idx][..b.len()].copy_from_slice(b);
                            conn.tx_off = 0;
                            conn.tx_len = b.len();
                            conn.replied = true;
                            conn.need_close = true;
                        }
                        continue;
                    };

                    let mut out = FmtBuf::<HTTP80_RESP_BUF_LEN>::new();
                    // `:80` never buffers request bodies (immediately redirects/responds and closes),
                    // so pass `usize::MAX` to ensure large POST/PUT still receive `308 Permanent Redirect`.
                    match parse_http_request_head_with_max_body(&rx[..header_end], usize::MAX) {
                        Ok((method, path, _)) => {
                            format_public_http80_response(
                                &scratch.routes,
                                &scratch.acme,
                                method,
                                path,
                                &rx[..header_end],
                                &mut out,
                            );
                        }
                        Err(status) => {
                            let msg = if status == 431 {
                                "headers too large\n"
                            } else {
                                "bad request\n"
                            };
                            let _ = write_http_response_head(&mut out, status, msg.len());
                            if !early_is_head {
                                let _ = out.push_bytes(msg.as_bytes());
                            }
                        }
                    }
                    let b = out.as_bytes();
                    scratch.http80_resp_bufs[idx][..b.len()].copy_from_slice(b);
                    conn.tx_off = 0;
                    conn.tx_len = b.len();
                    conn.replied = true;
                    conn.need_close = true;
                }
            }
            TLS_NET_RX_EOF => {
                // Client half-closed `:80` before sending a complete HTTP head -> reclaim slot in 0 ms!
                if let Some(conn) = http80_conns.iter_mut().find(|c| c.active && c.conn_id == cid)
                    && !conn.replied
                {
                    push_pending_close(net_cq, net_pending_close, cid, notify_netd)?;
                    *conn = Http80Conn::empty();
                }
            }
            TLS_NET_TX_ACK => {
                if let Some(conn) = http80_conns.iter_mut().find(|c| c.active && c.conn_id == cid) {
                    conn.tx_credit = conn
                        .tx_credit
                        .saturating_add(rec.arg as usize)
                        .min(INITIAL_HTTP80_TX_CREDIT);
                }
            }
            TLS_NET_CLOSED => {
                if let Some(conn) = http80_conns.iter_mut().find(|c| c.active && c.conn_id == cid) {
                    *conn = Http80Conn::empty();
                }
            }
            _ => {}
        }
    }
    Ok(did_work)
}

#[allow(clippy::too_many_arguments)]
fn drain_worker_cqs(
    worker_cq: &mut [NetCqConsumer; WORKER_COUNT],
    worker_dead: &mut [bool; WORKER_COUNT],
    https_conns: &mut [HttpsConn; MAX_HTTPS_CONNS],
    scratch: &mut IngressScratch,
    large_used: &mut [bool; LARGE_HTTP_SLOTS],
    now_ms: u64,
) -> bool {
    let mut did_work = false;
    for w in 0..WORKER_COUNT {
        if worker_dead[w] {
            continue;
        }
        for _ in 0..NET_RING_CAP {
            match worker_cq[w].try_recv_flags(&mut scratch.ipc_buf) {
                Ok(Some((req_id, status, flags, len))) => {
                    did_work = true;
                    let is_start = (flags as u32 & RING_FLAG_CHUNK_START) != 0;
                    let is_cont = (flags as u32 & RING_FLAG_CHUNK_CONT) != 0;
                    let is_end = (flags as u32 & RING_FLAG_CHUNK_END) != 0;
                    let is_v2 = (flags as u32 & RING_FLAG_HTTP_V2) != 0;

                    let Some(idx) = https_conns.iter().position(|c| {
                        c.active
                            && !c.replied
                            && c.in_flight_req_id == Some(req_id)
                            && c.in_flight_worker == Some(w)
                    }) else {
                        continue;
                    };
                    let conn = &mut https_conns[idx];

                    // Guard against early worker CQE while chunked SQ is still streaming:
                    // reject multi-chunk early CQEs with 502, and release SQ `large_slot` before
                    // staging any single-frame early error CQE so buffers can never alias!
                    if conn.sq_tx_off < conn.sq_tx_len {
                        conn.in_flight_req_id = None;
                        conn.in_flight_worker = None;
                        release_large_slot(conn, large_used);
                        if is_start || is_cont || is_end {
                            let bad = write_static_response(502, "bad gateway\n", conn.req_is_head);
                            stage_small_https_reply(
                                conn,
                                &mut scratch.https_req_bufs[idx],
                                large_used,
                                bad.as_bytes(),
                                now_ms,
                            );
                        } else {
                            stage_worker_http_reply(
                                conn,
                                &mut scratch.https_req_bufs[idx],
                                &mut scratch.large_bufs,
                                large_used,
                                &mut scratch.resp_head_buf,
                                &mut scratch.resp_buf,
                                status,
                                is_v2,
                                false,
                                &scratch.ipc_buf[..len],
                                now_ms,
                            );
                        }
                        continue;
                    }

                    if is_start || is_cont || is_end {
                        if is_start {
                            if conn.cq_receiving_chunks || !is_v2 {
                                conn.in_flight_req_id = None;
                                conn.in_flight_worker = None;
                                let bad =
                                    write_static_response(502, "bad gateway\n", conn.req_is_head);
                                stage_small_https_reply(
                                    conn,
                                    &mut scratch.https_req_bufs[idx],
                                    large_used,
                                    bad.as_bytes(),
                                    now_ms,
                                );
                                continue;
                            }
                            let slot = match conn.large_slot {
                                Some(s) => s,
                                None => match alloc_large_slot(large_used) {
                                    Some(s) => {
                                        conn.large_slot = Some(s);
                                        s
                                    }
                                    None => {
                                        conn.in_flight_req_id = None;
                                        conn.in_flight_worker = None;
                                        let busy = write_static_response(
                                            503,
                                            "busy\n",
                                            conn.req_is_head,
                                        );
                                        stage_small_https_reply(
                                            conn,
                                            &mut scratch.https_req_bufs[idx],
                                            large_used,
                                            busy.as_bytes(),
                                            now_ms,
                                        );
                                        continue;
                                    }
                                },
                            };
                            conn.cq_receiving_chunks = true;
                            conn.cq_rx_len = 0;
                            conn.cq_chunks = 0;
                            conn.cq_status = status;
                            conn.cq_is_v2 = is_v2;
                            if len > LARGE_HTTP_BUF_LEN {
                                conn.in_flight_req_id = None;
                                conn.in_flight_worker = None;
                                let bad =
                                    write_static_response(502, "bad gateway\n", conn.req_is_head);
                                stage_small_https_reply(
                                    conn,
                                    &mut scratch.https_req_bufs[idx],
                                    large_used,
                                    bad.as_bytes(),
                                    now_ms,
                                );
                                continue;
                            }
                            scratch.large_bufs[slot][..len].copy_from_slice(&scratch.ipc_buf[..len]);
                            conn.cq_rx_len = len;
                            conn.cq_chunks = 1;
                            conn.deadline_ms = now_ms
                                .saturating_add(HTTPS_IDLE_TIMEOUT_MS)
                                .min(conn.hard_deadline_ms);
                            continue;
                        }

                        if !conn.cq_receiving_chunks
                            || conn.cq_status != status
                            || conn.cq_is_v2 != is_v2
                            || conn.cq_chunks >= MAX_IPC_CHUNKS
                            || conn.cq_rx_len.saturating_add(len) > LARGE_HTTP_BUF_LEN
                            || conn.large_slot.is_none()
                        {
                            conn.in_flight_req_id = None;
                            conn.in_flight_worker = None;
                            let bad = write_static_response(502, "bad gateway\n", conn.req_is_head);
                            stage_small_https_reply(
                                conn,
                                &mut scratch.https_req_bufs[idx],
                                large_used,
                                bad.as_bytes(),
                                now_ms,
                            );
                            continue;
                        }
                        let slot = conn.large_slot.unwrap();
                        scratch.large_bufs[slot][conn.cq_rx_len..conn.cq_rx_len + len]
                            .copy_from_slice(&scratch.ipc_buf[..len]);
                        conn.cq_rx_len += len;
                        conn.cq_chunks += 1;
                        conn.deadline_ms = now_ms
                            .saturating_add(HTTPS_IDLE_TIMEOUT_MS)
                            .min(conn.hard_deadline_ms);

                        if is_end {
                            conn.in_flight_req_id = None;
                            conn.in_flight_worker = None;
                            let st = conn.cq_status;
                            let v2 = conn.cq_is_v2;
                            stage_worker_http_reply(
                                conn,
                                &mut scratch.https_req_bufs[idx],
                                &mut scratch.large_bufs,
                                large_used,
                                &mut scratch.resp_head_buf,
                                &mut scratch.resp_buf,
                                st,
                                v2,
                                true,
                                &[],
                                now_ms,
                            );
                        }
                    } else if conn.cq_receiving_chunks {
                        // Interleaved non-chunked CQE while chunk stream active -> protocol violation (502)!
                        conn.in_flight_req_id = None;
                        conn.in_flight_worker = None;
                        let bad = write_static_response(502, "bad gateway\n", conn.req_is_head);
                        stage_small_https_reply(
                            conn,
                            &mut scratch.https_req_bufs[idx],
                            large_used,
                            bad.as_bytes(),
                            now_ms,
                        );
                    } else {
                        conn.in_flight_req_id = None;
                        conn.in_flight_worker = None;
                        stage_worker_http_reply(
                            conn,
                            &mut scratch.https_req_bufs[idx],
                            &mut scratch.large_bufs,
                            large_used,
                            &mut scratch.resp_head_buf,
                            &mut scratch.resp_buf,
                            status,
                            is_v2,
                            false,
                            &scratch.ipc_buf[..len],
                            now_ms,
                        );
                    }
                }
                Ok(None) => break,
                Err(RingErr::CorruptPeer | RingErr::TooLarge) => {
                    uprintln!("{TAG}: quarantining corrupt wasm-worker-{w} CQ ring");
                    worker_dead[w] = true;
                    sweep_dead_worker_conns(
                        w,
                        https_conns,
                        &mut scratch.https_req_bufs,
                        large_used,
                        now_ms,
                    );
                    break;
                }
                Err(RingErr::Full) => break,
            }
        }
    }
    did_work
}

fn run() -> Result<(), SysError> {
    let net_chan = user::map_shared_typed::<NetTlsChannel>(INGRESS_CAP_SHM_NET, SHM_NET_VA)?;
    let (mut net_sq, mut net_cq) = unsafe { NetTlsChannel::split_tlsd(net_chan) };

    let tls_chan = user::map_shared_typed::<NetTlsChannel>(INGRESS_CAP_SHM_TLS, SHM_TLS_VA)?;
    let (mut tls_sq, mut tls_cq) = unsafe { NetTlsChannel::split_tlsd(tls_chan) };

    let w0_chan =
        user::map_shared_typed::<NetWasmChannel>(INGRESS_CAP_SHM_WORKER0, SHM_WORKER0_VA)?;
    let w1_chan =
        user::map_shared_typed::<NetWasmChannel>(INGRESS_CAP_SHM_WORKER1, SHM_WORKER1_VA)?;
    let (w0_sq, w0_cq) = unsafe { NetWasmChannel::split_client(w0_chan) };
    let (w1_sq, w1_cq) = unsafe { NetWasmChannel::split_client(w1_chan) };
    let mut worker_sq = [w0_sq, w1_sq];
    let mut worker_cq = [w0_cq, w1_cq];
    let worker_eps = [INGRESS_CAP_WORKER0_EP, INGRESS_CAP_WORKER1_EP];

    // Verify strict least-privilege isolation: zero MMIO across all 32 slots, slots 9..32 empty,
    // zero DMA, zero Root, and zero anonymous heap quota (100% heapless!).
    user::verify_cap_hygiene(
        TAG,
        9,
        true,
        VirtAddr(0x0120_0000),
        VirtAddr(0x0340_0000),
        VirtAddr(0x0130_0000),
    )?;
    user::expect_err(
        user::map_anon(VirtAddr(0), 1, ANON_PROT_RW),
        SysError::NoMem,
        TAG,
        "heapless ingressd zero anon quota",
    )?;

    let scratch = SCRATCH.take().ok_or(SysError::Fault)?;
    let mut https_conns = [const { HttpsConn::empty() }; MAX_HTTPS_CONNS];
    let mut http80_conns = [const { Http80Conn::empty() }; MAX_HTTP80_CONNS];
    let mut large_used = [false; LARGE_HTTP_SLOTS];
    let mut worker_dead = [false; WORKER_COUNT];
    let mut worker_rr = 0usize;
    let mut tls_pending_close = [0u64; PENDING_CLOSE_CAP];
    let mut net_pending_close = [0u64; PENDING_CLOSE_CAP];

    uprintln!(
        "{TAG}: heapless public HTTP/HTTPS router ready in ring 3 (zero alloc, zero MMIO, zero keys, zero #blk)"
    );

    loop {
        let mut did_work = false;
        let mut notify_tlsd = false;
        let mut notify_netd = false;
        let now_ms = user::clock_ms();

        // 0. Flush any deferred `TLS_NET_CLOSE` frames first so rejected/EOF slots never strand.
        if flush_pending_closes(&mut tls_cq, &mut tls_pending_close, &mut notify_tlsd)? {
            did_work = true;
        }
        if flush_pending_closes(&mut net_cq, &mut net_pending_close, &mut notify_netd)? {
            did_work = true;
        }

        // 1. Drain trusted control updates & decrypted `:443` streams from `tlsd`.
        if drain_tls_sq(
            &mut tls_sq,
            &mut tls_cq,
            &mut tls_pending_close,
            &mut notify_tlsd,
            scratch,
            &mut https_conns,
            &mut large_used,
            &mut worker_sq,
            &mut worker_dead,
            &mut worker_rr,
            worker_eps,
            now_ms,
        )? {
            did_work = true;
        }

        // 2. Drain raw `:80` HTTP streams (ACME HTTP-01 / `308` redirect) from `netd`.
        if drain_net_http80_sq(
            &mut net_sq,
            &mut net_cq,
            &mut net_pending_close,
            &mut notify_netd,
            scratch,
            &mut http80_conns,
            now_ms,
        )? {
            did_work = true;
        }

        // 3. Pump any multi-chunk (> 32 KiB) SQ requests still streaming into `wasm-worker-{0,1}`.
        for (idx, conn) in https_conns.iter_mut().enumerate() {
            if conn.active && !conn.replied && conn.sq_tx_off < conn.sq_tx_len {
                match pump_chunked_sq(
                    conn,
                    &scratch.large_bufs,
                    &mut large_used,
                    &mut worker_sq,
                    &mut worker_dead,
                    worker_eps,
                ) {
                    Ok(true) => did_work = true,
                    Ok(false) => {}
                    Err(()) => {
                        conn.in_flight_worker = None;
                        conn.in_flight_req_id = None;
                        let resp = write_static_response(503, "busy\n", conn.req_is_head);
                        stage_small_https_reply(
                            conn,
                            &mut scratch.https_req_bufs[idx],
                            &mut large_used,
                            resp.as_bytes(),
                            now_ms,
                        );
                        did_work = true;
                    }
                }
            }
        }

        // 4. Drain completed responses from `wasm-worker-{0,1}` + fail any conns on quarantined workers.
        if drain_worker_cqs(
            &mut worker_cq,
            &mut worker_dead,
            &mut https_conns,
            scratch,
            &mut large_used,
            now_ms,
        ) {
            did_work = true;
        }
        for (w, &dead) in worker_dead.iter().enumerate() {
            if dead {
                sweep_dead_worker_conns(
                    w,
                    &mut https_conns,
                    &mut scratch.https_req_bufs,
                    &mut large_used,
                    now_ms,
                );
            }
        }

        // 5. Pump `:443` TX responses back to `tlsd` under credit flow control, + timeout sweep.
        for (idx, conn) in https_conns.iter_mut().enumerate() {
            if !conn.active {
                continue;
            }
            if !conn.replied
                && (now_ms >= conn.deadline_ms || now_ms >= conn.hard_deadline_ms)
            {
                let status = if conn.in_flight_req_id.is_some() { 504 } else { 408 };
                let msg = if status == 504 {
                    "gateway timeout\n"
                } else {
                    "request timeout\n"
                };
                conn.in_flight_worker = None;
                conn.in_flight_req_id = None;
                let resp = write_static_response(status, msg, conn.req_is_head);
                stage_small_https_reply(
                    conn,
                    &mut scratch.https_req_bufs[idx],
                    &mut large_used,
                    resp.as_bytes(),
                    now_ms,
                );
                did_work = true;
            } else if conn.replied && now_ms >= conn.hard_deadline_ms {
                // Hard timeout while draining response -> force close!
                match tls_cq.try_push(TlsNetRec::ctrl(conn.conn_id, TLS_NET_CLOSE, 0)) {
                    Ok(()) => {
                        notify_tlsd = true;
                        reset_https_conn(conn, &mut large_used);
                        did_work = true;
                    }
                    Err(RingErr::Full | RingErr::TooLarge) => {}
                    Err(RingErr::CorruptPeer) => return Err(SysError::Fault),
                }
                continue;
            }

            while conn.tx_off < conn.tx_len && conn.tx_credit > 0 {
                let src: &[u8] = if conn.tx_in_large {
                    let Some(s) = conn.large_slot else {
                        conn.tx_off = conn.tx_len;
                        break;
                    };
                    &scratch.large_bufs[s][conn.tx_off..conn.tx_len]
                } else {
                    &scratch.https_req_bufs[idx][conn.tx_off..conn.tx_len]
                };
                let take = src.len().min(TLS_CHUNK_BYTES).min(conn.tx_credit);
                let rec = TlsNetRec::with_data(conn.conn_id, TLS_NET_TX_DATA, 0, &src[..take]);
                match tls_cq.try_push(rec) {
                    Ok(()) => {
                        conn.tx_off += take;
                        conn.tx_credit = conn.tx_credit.saturating_sub(take);
                        notify_tlsd = true;
                        did_work = true;
                    }
                    Err(RingErr::Full) => break,
                    Err(_) => return Err(SysError::Fault),
                }
            }

            if conn.tx_off >= conn.tx_len && conn.need_close {
                match tls_cq.try_push(TlsNetRec::ctrl(conn.conn_id, TLS_NET_CLOSE, 0)) {
                    Ok(()) => {
                        notify_tlsd = true;
                        reset_https_conn(conn, &mut large_used);
                        did_work = true;
                    }
                    Err(RingErr::Full) => {}
                    Err(_) => return Err(SysError::Fault),
                }
            }
        }

        // 6. Pump `:80` TX responses back to `netd` under credit flow control, + timeout sweep.
        for (idx, conn) in http80_conns.iter_mut().enumerate() {
            if !conn.active {
                continue;
            }
            if now_ms >= conn.deadline_ms {
                match net_cq.try_push(TlsNetRec::ctrl(conn.conn_id, TLS_NET_CLOSE, 0)) {
                    Ok(()) => {
                        *conn = Http80Conn::empty();
                        notify_netd = true;
                        did_work = true;
                    }
                    Err(RingErr::Full | RingErr::TooLarge) => {}
                    Err(RingErr::CorruptPeer) => return Err(SysError::Fault),
                }
                continue;
            }

            while conn.tx_off < conn.tx_len && conn.tx_credit > 0 {
                let src = &scratch.http80_resp_bufs[idx][conn.tx_off..conn.tx_len];
                let take = src.len().min(TLS_CHUNK_BYTES).min(conn.tx_credit);
                let rec = TlsNetRec::with_data(conn.conn_id, TLS_NET_TX_DATA, 0, &src[..take]);
                match net_cq.try_push(rec) {
                    Ok(()) => {
                        conn.tx_off += take;
                        conn.tx_credit = conn.tx_credit.saturating_sub(take);
                        notify_netd = true;
                        did_work = true;
                    }
                    Err(RingErr::Full) => break,
                    Err(_) => return Err(SysError::Fault),
                }
            }

            if conn.tx_off >= conn.tx_len && conn.need_close {
                match net_cq.try_push(TlsNetRec::ctrl(conn.conn_id, TLS_NET_CLOSE, 0)) {
                    Ok(()) => {
                        *conn = Http80Conn::empty();
                        notify_netd = true;
                        did_work = true;
                    }
                    Err(RingErr::Full) => {}
                    Err(_) => return Err(SysError::Fault),
                }
            }
        }

        if notify_tlsd {
            let _ = user::notify(INGRESS_CAP_TLS_EP);
        }
        if notify_netd {
            let _ = user::notify(INGRESS_CAP_NET_EP);
        }

        let has_active = https_conns.iter().any(|c| c.active)
            || http80_conns.iter().any(|c| c.active)
            || tls_pending_close.iter().any(|&c| c != 0)
            || net_pending_close.iter().any(|&c| c != 0);
        if !did_work {
            if has_active {
                user::yield_now();
                continue;
            }
            match user::ipc_recv(INGRESS_CAP_EP) {
                Ok((badge, words)) => {
                    if badge == NOTIFY_BADGE {
                        let _mask = words[0]
                            & (NETD_INGRESS_BADGE.0
                                | TLSD_INGRESS_BADGE.0
                                | WORKER0_INGRESS_BADGE.0
                                | WORKER1_INGRESS_BADGE.0);
                    } else {
                        let _ = user::ipc_reply([SysError::Perm.to_raw() as u64, 0, 0, 0]);
                    }
                }
                Err(SysError::NotFound) => return Ok(()),
                Err(e) => return Err(e),
            }
        }
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(_arg0: u64) -> ! {
    match run() {
        Ok(()) => user::exit(0),
        Err(e) => {
            uprintln!("{TAG}: FAIL {e}");
            user::exit(1);
        }
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    uprintln!("{TAG}: panic: {info}");
    user::exit(101);
}
