#![no_std]
#![no_main]

use core::cell::UnsafeCell;
use core::fmt::Write as _;
use core::mem::offset_of;
use core::net::Ipv4Addr;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, Ordering};

use alakir_os_abi::{
    FmtBuf, MAX_HTTP_BODY_LEN, MAX_HTTP_REQ_BODY_LEN, MAX_PG_BRANCH_LEN, encode_http_wire,
    encode_pg_wire, find_http_header_end, is_valid_app_name, parse_http_request_head,
};
use alakir_ring::{
    Consumer, NET_PAYLOAD_BYTES, NET_RING_CAP, NetCqe, NetSqe, NetTlsChannel, NetWasmChannel,
    Producer, RingErr, TLS_CHUNK_BYTES, TLS_NET_CLOSE, TLS_NET_CLOSED, TLS_NET_OPEN_CLIENT_EGRESS,
    TLS_NET_OPEN_CLIENT_PEER, TLS_NET_OPEN_SERVER_ADMIN, TLS_NET_OPEN_SERVER_PEER, TLS_NET_RX_DATA,
    TLS_NET_TX_DATA, TLS_RING_CAP, TlsNetRec,
};
use alakir_syscall::{
    CapSlot, ElfId, MAX_CAPS, MappedMmio, NETD_CAP_MMIO, NETD_CAP_SHM_TLS, NETD_CAP_SHM_WASM,
    NETD_CAP_SHM_WORKER0, NETD_CAP_SHM_WORKER1, NETD_CAP_TLS_EP, NETD_CAP_WASM_EP,
    NETD_CAP_WORKER0_EP, NETD_CAP_WORKER1_EP, PhysAddr, SysError, VirtAddr, WORKER_COUNT, uprintln,
    user,
};
use alakir_virtio::{
    VIRTQ_AVAIL_F_NO_INTERRUPT, VRING_DESC_F_WRITE, VirtioPci, VirtqAvail, VirtqDesc, VirtqUsed,
    dmb_sy,
};
use xarxa::tcp::{State as TcpState, TcpHandle};
use xarxa::time::{Duration, Instant};
use xarxa::wire::IpAddr;
use xarxa::{Stack, StaticPool};
use xarxa_driver::{
    Capabilities, ChecksumCapabilities, Driver, DriverBuf, HardwareAddress, LinkState, Medium,
    RxWanted,
};

const MMIO_VA: VirtAddr = VirtAddr(0x0050_0000);
const SHM_VA: VirtAddr = VirtAddr(0x0060_0000);
const SHM_TLS_VA: VirtAddr = VirtAddr(0x0064_0000);
const SHM_WORKER0_VA: VirtAddr = VirtAddr(0x0068_0000);
const SHM_WORKER1_VA: VirtAddr = VirtAddr(0x006C_0000);
const DMA_VA: VirtAddr = VirtAddr(0x0070_0000);

const QUEUE_SIZE: usize = 16;
const SLOT_BYTES: usize = 2048;
const VIRTIO_NET_HDR_LEN: usize = 12;
const VIRTIO_NET_F_MAC: u32 = 1 << 5;

const TAG: &str = "EL0[netd]";
const HTTP_PORT: u16 = 8080;
const ADMIN_TLS_PORT: u16 = 8443;
const PEER_PORT: u16 = 9000;
const PG_PORT: u16 = 5432;
const MAX_CONNS: usize = 8;
const MAX_PG_CONNS: usize = 4;
const MAX_ADMIN_TLS_CONNS: usize = 2;
const MAX_PEER_IN_CONNS: usize = 4;
const MAX_PEER_OUT_CONNS: usize = 3;
const MAX_EGRESS_TLS_CONNS: usize = 4;
const MAX_TLS_SOCKS: usize =
    MAX_ADMIN_TLS_CONNS + MAX_PEER_IN_CONNS + MAX_PEER_OUT_CONNS + MAX_EGRESS_TLS_CONNS;
const PG_REQ_ID_BIT: u64 = 1u64 << 62;
const PG_SSL_REQUEST_CODE: u32 = 8087_7103;
const PG_PROTO_V3: u32 = 0x0003_0000;
const PG_BUF_LEN: usize = 1024;
const PG_STARTUP_TIMEOUT_MS: u64 = 4_000;
const PG_MSG_TIMEOUT_MS: u64 = 4_000;
const PG_IDLE_TIMEOUT_MS: u64 = 30_000;
const PG_QUERY_TIMEOUT_MS: u64 = 6_000;
const _: () = assert!((MAX_CONNS as u64) < (PG_REQ_ID_BIT >> 32));
const PEER_TICK_NOTIFY_MS: u64 = 50;
const PEER_RECONNECT_MS: u64 = 200;
const PEER_IDLE_TIMEOUT_MS: u64 = 10_000;
const TX_STASH_MAX_STALL_MS: u64 = 1_500;
const TLS_TX_STASH_CAP: usize = 2048;
const CONN_IDLE_TIMEOUT_MS: u64 = 4_000;
const ADMIN_TLS_TIMEOUT_MS: u64 = 45_000;
const EGRESS_TLS_TIMEOUT_MS: u64 = 6_000;
const CONN_CLOSE_GRACE_MS: u64 = 1_000;
const MAX_HTTP_HEADER_BYTES: usize = 1024;
const HTTP_REQ_BUF_LEN: usize = MAX_HTTP_HEADER_BYTES + MAX_HTTP_REQ_BODY_LEN;
const HTTP_RESP_BUF_LEN: usize = 1024;
const _: () = assert!(128 + MAX_HTTP_BODY_LEN <= HTTP_RESP_BUF_LEN);
const _: () = assert!(WORKER_COUNT == 2);

#[repr(C, align(4096))]
struct NetDmaMeta {
    rx_descs: [VirtqDesc; QUEUE_SIZE],
    rx_avail: VirtqAvail<QUEUE_SIZE>,
    rx_used: VirtqUsed<QUEUE_SIZE>,
    tx_descs: [VirtqDesc; QUEUE_SIZE],
    tx_avail: VirtqAvail<QUEUE_SIZE>,
    tx_used: VirtqUsed<QUEUE_SIZE>,
}

#[repr(C, align(4096))]
struct NetDmaArea {
    meta: NetDmaMeta,
    rx_bufs: [[u8; SLOT_BYTES]; QUEUE_SIZE],
    tx_bufs: [[u8; SLOT_BYTES]; QUEUE_SIZE],
}

const NET_DMA_PAGES: u64 = (core::mem::size_of::<NetDmaArea>() / 4096) as u64;
const _: () = assert!(core::mem::size_of::<NetDmaArea>().is_multiple_of(4096));

struct VirtioNet {
    pci: VirtioPci,
    rx_notify_off: u16,
    tx_notify_off: u16,
    mac: [u8; 6],
    dma: *mut NetDmaArea,
    dma_pa: PhysAddr,
    rx_avail_idx: u16,
    rx_used_idx: u16,
    tx_avail_idx: u16,
    tx_used_idx: u16,
    tx_free: [bool; QUEUE_SIZE],
    rx_stash: [Option<DriverBuf>; 4],
}

impl VirtioNet {
    fn init(mmio: MappedMmio, dma_va: VirtAddr, dma_pa: PhysAddr) -> Result<Self, SysError> {
        let pci = VirtioPci::new(mmio)?;
        let accepted = pci.reset_and_negotiate(VIRTIO_NET_F_MAC)?;
        let mac = if accepted & VIRTIO_NET_F_MAC != 0 {
            [
                pci.device_cfg_u8(0)?,
                pci.device_cfg_u8(1)?,
                pci.device_cfg_u8(2)?,
                pci.device_cfg_u8(3)?,
                pci.device_cfg_u8(4)?,
                pci.device_cfg_u8(5)?,
            ]
        } else {
            [0x52, 0x54, 0x00, 0x12, 0x34, 0x56]
        };

        let dma = dma_va.as_usize() as *mut NetDmaArea;
        unsafe {
            core::ptr::write_volatile(
                &raw mut (*dma).meta.rx_avail.flags,
                VIRTQ_AVAIL_F_NO_INTERRUPT,
            );
            core::ptr::write_volatile(
                &raw mut (*dma).meta.tx_avail.flags,
                VIRTQ_AVAIL_F_NO_INTERRUPT,
            );
        }

        let meta_off = offset_of!(NetDmaArea, meta);
        let rx_notify_off = pci.setup_queue(
            0,
            QUEUE_SIZE as u16,
            dma_pa.add((meta_off + offset_of!(NetDmaMeta, rx_descs)) as u64),
            dma_pa.add((meta_off + offset_of!(NetDmaMeta, rx_avail)) as u64),
            dma_pa.add((meta_off + offset_of!(NetDmaMeta, rx_used)) as u64),
        )?;
        let tx_notify_off = pci.setup_queue(
            1,
            QUEUE_SIZE as u16,
            dma_pa.add((meta_off + offset_of!(NetDmaMeta, tx_descs)) as u64),
            dma_pa.add((meta_off + offset_of!(NetDmaMeta, tx_avail)) as u64),
            dma_pa.add((meta_off + offset_of!(NetDmaMeta, tx_used)) as u64),
        )?;
        pci.driver_ok();

        let mut dev = Self {
            pci,
            rx_notify_off,
            tx_notify_off,
            mac,
            dma,
            dma_pa,
            rx_avail_idx: 0,
            rx_used_idx: 0,
            tx_avail_idx: 0,
            tx_used_idx: 0,
            tx_free: [true; QUEUE_SIZE],
            rx_stash: [const { None }; 4],
        };

        for slot in 0..QUEUE_SIZE {
            dev.post_rx_slot(slot);
        }
        dev.pci.notify(0, dev.rx_notify_off)?;
        Ok(dev)
    }

    #[inline]
    fn rx_buf_pa(&self, slot: usize) -> u64 {
        self.dma_pa
            .add((offset_of!(NetDmaArea, rx_bufs) + slot * SLOT_BYTES) as u64)
            .as_u64()
    }

    #[inline]
    fn tx_buf_pa(&self, slot: usize) -> u64 {
        self.dma_pa
            .add((offset_of!(NetDmaArea, tx_bufs) + slot * SLOT_BYTES) as u64)
            .as_u64()
    }

    fn post_rx_slot(&mut self, slot: usize) {
        unsafe {
            let meta = &raw mut (*self.dma).meta;
            let descs = &raw mut (*meta).rx_descs as *mut VirtqDesc;
            core::ptr::write_volatile(
                descs.add(slot),
                VirtqDesc {
                    addr: self.rx_buf_pa(slot),
                    len: SLOT_BYTES as u32,
                    flags: VRING_DESC_F_WRITE,
                    next: 0,
                },
            );
            let ring_idx = (self.rx_avail_idx as usize) % QUEUE_SIZE;
            core::ptr::write_volatile(&raw mut (*meta).rx_avail.ring[ring_idx], slot as u16);
            dmb_sy();
            self.rx_avail_idx = self.rx_avail_idx.wrapping_add(1);
            core::ptr::write_volatile(&raw mut (*meta).rx_avail.idx, self.rx_avail_idx);
        }
    }

    fn reclaim_tx(&mut self) {
        // Bound iterations to QUEUE_SIZE so a corrupt hw_idx cannot spin 65k times.
        for _ in 0..QUEUE_SIZE {
            let hw_idx =
                unsafe { core::ptr::read_volatile(&raw const (*self.dma).meta.tx_used.idx) };
            if hw_idx == self.tx_used_idx {
                break;
            }
            dmb_sy();
            let ring_idx = (self.tx_used_idx as usize) % QUEUE_SIZE;
            let elem = unsafe {
                core::ptr::read_volatile(&raw const (*self.dma).meta.tx_used.ring[ring_idx])
            };
            let slot = elem.id as usize;
            if slot < QUEUE_SIZE {
                self.tx_free[slot] = true;
            }
            self.tx_used_idx = self.tx_used_idx.wrapping_add(1);
        }
    }
}

impl Driver for VirtioNet {
    fn capabilities(&self) -> Capabilities {
        let mut caps = Capabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1514;
        caps.checksum = ChecksumCapabilities::default();
        caps.tx_headroom = 0;
        caps
    }

    fn hardware_address(&self) -> HardwareAddress {
        HardwareAddress::Ethernet(self.mac)
    }

    fn link_state(&mut self) -> LinkState {
        LinkState::Up
    }

    fn rx_wanted(&mut self) -> RxWanted {
        let empty = self.rx_stash.iter().filter(|s| s.is_none()).count();
        let held = self.rx_stash.len() - empty;
        RxWanted {
            count: empty,
            starved: held == 0,
        }
    }

    fn rx_give(&mut self, buf: DriverBuf) {
        for slot in &mut self.rx_stash {
            if slot.is_none() {
                *slot = Some(buf);
                return;
            }
        }
    }

    fn receive(&mut self) -> Option<DriverBuf> {
        // Apply backpressure: if we have no stash buffer, leave packets in the VirtIO RX ring.
        let stash_idx = self.rx_stash.iter().position(Option::is_some)?;

        for _ in 0..QUEUE_SIZE {
            let hw_idx =
                unsafe { core::ptr::read_volatile(&raw const (*self.dma).meta.rx_used.idx) };
            if hw_idx == self.rx_used_idx {
                return None;
            }
            dmb_sy();
            let ring_idx = (self.rx_used_idx as usize) % QUEUE_SIZE;
            let elem = unsafe {
                core::ptr::read_volatile(&raw const (*self.dma).meta.rx_used.ring[ring_idx])
            };
            self.rx_used_idx = self.rx_used_idx.wrapping_add(1);

            let slot = elem.id as usize;
            let total_len = (elem.len as usize).min(SLOT_BYTES);
            let mut delivered: Option<DriverBuf> = None;

            if slot < QUEUE_SIZE && total_len > VIRTIO_NET_HDR_LEN {
                let frame_len = total_len - VIRTIO_NET_HDR_LEN;
                let fits = self.rx_stash[stash_idx]
                    .as_ref()
                    .is_some_and(|b| frame_len <= b.capacity());
                if fits {
                    let mut buf = self.rx_stash[stash_idx].take().unwrap();
                    buf.reserve(0);
                    buf.set_len(frame_len);
                    unsafe {
                        let src = &raw const (*self.dma).rx_bufs[slot][VIRTIO_NET_HDR_LEN];
                        core::ptr::copy_nonoverlapping(src, buf.as_mut_ptr(), frame_len);
                    }
                    delivered = Some(buf);
                }
            }

            if slot < QUEUE_SIZE {
                self.post_rx_slot(slot);
                let _ = self.pci.notify(0, self.rx_notify_off);
            }

            if delivered.is_some() {
                return delivered;
            }
        }
        None
    }

    fn can_transmit(&mut self) -> bool {
        self.reclaim_tx();
        self.tx_free.iter().any(|&f| f)
    }

    fn transmit(&mut self, buf: DriverBuf) -> Result<(), DriverBuf> {
        self.reclaim_tx();
        let Some(slot) = self.tx_free.iter().position(|&f| f) else {
            return Err(buf);
        };
        let frame_len = buf.len();
        if VIRTIO_NET_HDR_LEN + frame_len > SLOT_BYTES {
            return Ok(());
        }
        self.tx_free[slot] = false;

        unsafe {
            let dst = (&raw mut (*self.dma).tx_bufs[slot]) as *mut u8;
            core::ptr::write_bytes(dst, 0, VIRTIO_NET_HDR_LEN);
            core::ptr::copy_nonoverlapping(buf.as_ptr(), dst.add(VIRTIO_NET_HDR_LEN), frame_len);

            let meta = &raw mut (*self.dma).meta;
            let descs = &raw mut (*meta).tx_descs as *mut VirtqDesc;
            core::ptr::write_volatile(
                descs.add(slot),
                VirtqDesc {
                    addr: self.tx_buf_pa(slot),
                    len: (VIRTIO_NET_HDR_LEN + frame_len) as u32,
                    flags: 0,
                    next: 0,
                },
            );
            let ring_idx = (self.tx_avail_idx as usize) % QUEUE_SIZE;
            core::ptr::write_volatile(&raw mut (*meta).tx_avail.ring[ring_idx], slot as u16);
            dmb_sy();
            self.tx_avail_idx = self.tx_avail_idx.wrapping_add(1);
            core::ptr::write_volatile(&raw mut (*meta).tx_avail.idx, self.tx_avail_idx);
        }
        let _ = self.pci.notify(1, self.tx_notify_off);
        Ok(())
    }
}

/// One-shot static cell guaranteeing `StaticPool` can only ever be borrowed once.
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
        // Safety: `taken` guarantees unique `'static` access.
        Some(unsafe { &mut *self.val.get() })
    }
}

struct NetBufs {
    http_rx: [[u8; 2048]; MAX_CONNS],
    http_tx: [[u8; 1024]; MAX_CONNS],
    pg_rx: [[u8; 2048]; MAX_PG_CONNS],
    pg_tx: [[u8; 2048]; MAX_PG_CONNS],
    tls_rx: [[u8; 4096]; MAX_TLS_SOCKS],
    tls_tx: [[u8; 16384]; MAX_TLS_SOCKS],
}

static POOL: TakeOnce<StaticPool<1536, 32, 16>> = TakeOnce::new(StaticPool::new());
static NET_BUFS: TakeOnce<NetBufs> = TakeOnce::new(NetBufs {
    http_rx: [[0; 2048]; MAX_CONNS],
    http_tx: [[0; 1024]; MAX_CONNS],
    pg_rx: [[0; 2048]; MAX_PG_CONNS],
    pg_tx: [[0; 2048]; MAX_PG_CONNS],
    tls_rx: [[0; 4096]; MAX_TLS_SOCKS],
    tls_tx: [[0; 16384]; MAX_TLS_SOCKS],
});

struct PgConnSlot {
    handle: TcpHandle,
    active: bool,
    started: bool,
    closing: bool,
    in_ext_error: bool,
    generation: u32,
    branch: [u8; MAX_PG_BRANCH_LEN],
    branch_len: usize,
    rx_buf: [u8; PG_BUF_LEN],
    rx_len: usize,
    in_flight_req_id: Option<u64>,
    deadline_ms: u64,
}

fn pg_startup_ok_bytes() -> FmtBuf<160> {
    let mut out = FmtBuf::<160>::new();
    // AuthenticationOk ('R', len=8, 0)
    let _ = out.push_bytes(&[b'R', 0, 0, 0, 8, 0, 0, 0, 0]);
    // ParameterStatus ('S'): server_version = 16.0-alakir-mini-neon
    const P_VER: &[u8] = b"server_version\x0016.0-alakir-mini-neon\0";
    let _ = out.push_bytes(b"S");
    let _ = out.push_bytes(&((P_VER.len() + 4) as u32).to_be_bytes());
    let _ = out.push_bytes(P_VER);
    // ParameterStatus ('S'): client_encoding = UTF8
    const P_ENC: &[u8] = b"client_encoding\0UTF8\0";
    let _ = out.push_bytes(b"S");
    let _ = out.push_bytes(&((P_ENC.len() + 4) as u32).to_be_bytes());
    let _ = out.push_bytes(P_ENC);
    // ReadyForQuery ('Z', len=5, 'I')
    let _ = out.push_bytes(&[b'Z', 0, 0, 0, 5, b'I']);
    out
}

fn pg_error_bytes(
    severity: &[u8; 5],
    sqlstate: &[u8; 5],
    msg: &[u8],
    with_ready: bool,
) -> FmtBuf<192> {
    let mut out = FmtBuf::<192>::new();
    let msg = &msg[..msg.len().min(140)];
    // Payload: 'S'<5B>\0 'V'<5B>\0 'C'<5B>\0 'M'<msg>\0 \0
    // Exact byte count: 7 + 7 + 7 + 1 + msg.len() + 2 = 24 + msg.len().
    let payload_len = 24 + msg.len();
    let _ = out.push_bytes(b"E");
    let _ = out.push_bytes(&((payload_len + 4) as u32).to_be_bytes());
    let _ = out.push_bytes(b"S");
    let _ = out.push_bytes(severity);
    let _ = out.push_bytes(b"\0V");
    let _ = out.push_bytes(severity);
    let _ = out.push_bytes(b"\0C");
    let _ = out.push_bytes(sqlstate);
    let _ = out.push_bytes(b"\0M");
    let _ = out.push_bytes(msg);
    let _ = out.push_bytes(&[0, 0]);
    if with_ready {
        let _ = out.push_bytes(&[b'Z', 0, 0, 0, 5, b'I']);
    }
    out
}

fn pg_error_ready_bytes(sqlstate: &[u8; 5], msg: &[u8]) -> FmtBuf<192> {
    pg_error_bytes(b"ERROR", sqlstate, msg, true)
}

fn pg_fatal_bytes(sqlstate: &[u8; 5], msg: &[u8]) -> FmtBuf<192> {
    pg_error_bytes(b"FATAL", sqlstate, msg, false)
}

/// Extract `database` parameter from a PG v3 StartupMessage parameter list (`k\0v\0...\0`).
fn parse_pg_startup_database(params: &[u8]) -> Option<&[u8]> {
    let mut pos = 0usize;
    while pos < params.len() {
        let k_end = params[pos..].iter().position(|&b| b == 0)?;
        let key = &params[pos..pos + k_end];
        pos += k_end + 1;
        if key.is_empty() {
            break;
        }
        let v_end = params[pos..].iter().position(|&b| b == 0)?;
        let val = &params[pos..pos + v_end];
        pos += v_end + 1;
        if key == b"database" && !val.is_empty() {
            return Some(val);
        }
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReqTarget {
    WasmSys,
    Worker(usize),
}

struct ConnSlot {
    handle: TcpHandle,
    active: bool,
    generation: u32,
    in_flight_req_id: Option<u64>,
    in_flight_target: Option<ReqTarget>,
    req_buf: [u8; HTTP_REQ_BUF_LEN],
    req_len: usize,
    replied: bool,
    deadline_ms: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TlsSockKind {
    Admin,
    PeerIn,
    PeerOut { remote_node: u64 },
    Egress,
}

struct TlsSock {
    handle: TcpHandle,
    kind: TlsSockKind,
    busy: bool,
    conn_id: u64,
    pending_closed_cid: u64,
    awaiting_connect: bool,
    closing: bool,
    next_connect_ms: u64,
    deadline_ms: u64,
    tx_stash_off: usize,
    tx_stash_len: usize,
    tx_stash_since_ms: u64,
}

static TLS_TX_STASH: TakeOnce<[[u8; TLS_TX_STASH_CAP]; MAX_TLS_SOCKS]> =
    TakeOnce::new([[0u8; TLS_TX_STASH_CAP]; MAX_TLS_SOCKS]);

const fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Content Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    }
}

fn write_static_response(status: u16, body: &str) -> FmtBuf<HTTP_RESP_BUF_LEN> {
    let mut resp = FmtBuf::<HTTP_RESP_BUF_LEN>::new();
    let _ = write!(
        resp,
        "HTTP/1.1 {} {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        reason_phrase(status),
        body.len(),
        body
    );
    resp
}

fn format_cqe_response(cqe: &NetCqe) -> FmtBuf<HTTP_RESP_BUF_LEN> {
    let status = cqe.status;
    let body_len = cqe.len as usize;
    if !(200..=599).contains(&status)
        || body_len > MAX_HTTP_BODY_LEN
        || ((status == 204 || status == 304) && body_len > 0)
    {
        return write_static_response(502, "bad gateway\n");
    }

    let mut resp = FmtBuf::<HTTP_RESP_BUF_LEN>::new();
    let hdr_ok = if status == 204 || status == 304 {
        write!(
            resp,
            "HTTP/1.1 {} {}\r\nConnection: close\r\n\r\n",
            status,
            reason_phrase(status)
        )
        .is_ok()
    } else {
        write!(
            resp,
            "HTTP/1.1 {} {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            status,
            reason_phrase(status),
            body_len
        )
        .is_ok()
    };
    if !hdr_ok || !resp.push_bytes(&cqe.data[..body_len]) {
        return write_static_response(502, "bad gateway\n");
    }
    resp
}

enum SubmitOutcome {
    Enqueued(u64, ReqTarget),
    Immediate(u16, &'static str),
}

/// Non-blocking enqueue of a parsed HTTP request onto either `SHM_NET_WASM` (`wasm-sys`)
/// or least-loaded round-robin `SHM_NET_WORKER{0,1}` (`wasm-worker-{0,1}` for `/w/*`).
/// Dead/corrupt user workers are quarantined cleanly (never crashing `netd` or node ingress!).
#[allow(clippy::too_many_arguments)]
fn enqueue_http_request(
    method: &[u8],
    path: &[u8],
    body: &[u8],
    req_id: u64,
    net_sq: &mut Producer<NetSqe, NET_RING_CAP>,
    worker_sq: &mut [Producer<NetSqe, NET_RING_CAP>; WORKER_COUNT],
    worker_inflight: &mut [usize; WORKER_COUNT],
    worker_dead: &mut [bool; WORKER_COUNT],
    worker_rr: &mut usize,
    _now_ms: u64,
    _shutdown_deadline_ms: &mut Option<u64>,
) -> Result<SubmitOutcome, SysError> {
    #[cfg(feature = "test-hooks")]
    if method == b"POST" && path == b"/shutdown" {
        *_shutdown_deadline_ms = Some(_now_ms.saturating_add(150));
        return Ok(SubmitOutcome::Immediate(200, "bye\n"));
    }

    let mut sqe = NetSqe {
        req_id,
        len: 0,
        _pad: 0,
        data: [0; NET_PAYLOAD_BYTES],
    };
    let Some(frame_len) = encode_http_wire(&mut sqe.data, method, path, body) else {
        return Ok(SubmitOutcome::Immediate(431, ""));
    };
    sqe.len = frame_len as u32;

    if path.starts_with(b"/w/") {
        // Least-loaded healthy worker selection with round-robin tie-breaker.
        let first = match (worker_dead[0], worker_dead[1]) {
            (true, true) => return Ok(SubmitOutcome::Immediate(503, "workers unavailable\n")),
            (true, false) => 1,
            (false, true) => 0,
            (false, false) => {
                if worker_inflight[0] < worker_inflight[1] {
                    0
                } else if worker_inflight[1] < worker_inflight[0] {
                    1
                } else {
                    let pick = *worker_rr % WORKER_COUNT;
                    *worker_rr = worker_rr.wrapping_add(1);
                    pick
                }
            }
        };
        let order = [first, 1 - first];
        let eps = [NETD_CAP_WORKER0_EP, NETD_CAP_WORKER1_EP];
        for w in order {
            if worker_dead[w] {
                continue;
            }
            match worker_sq[w].try_push(sqe) {
                Ok(()) => match user::notify(eps[w]) {
                    Ok(()) => {
                        worker_inflight[w] = worker_inflight[w].saturating_add(1);
                        return Ok(SubmitOutcome::Enqueued(req_id, ReqTarget::Worker(w)));
                    }
                    Err(e) => {
                        uprintln!("{TAG}: quarantining dead wasm-worker-{w} on notify ({e})");
                        worker_dead[w] = true;
                        worker_inflight[w] = 0;
                        continue;
                    }
                },
                Err(RingErr::Full) => continue,
                Err(RingErr::CorruptPeer) => {
                    uprintln!("{TAG}: quarantining corrupt wasm-worker-{w} SQ ring");
                    worker_dead[w] = true;
                    worker_inflight[w] = 0;
                    continue;
                }
            }
        }
        return Ok(SubmitOutcome::Immediate(503, "busy\n"));
    }

    match net_sq.try_push(sqe) {
        Ok(()) => {
            user::notify(NETD_CAP_WASM_EP)?;
            Ok(SubmitOutcome::Enqueued(req_id, ReqTarget::WasmSys))
        }
        Err(RingErr::Full) => Ok(SubmitOutcome::Immediate(503, "busy\n")),
        Err(RingErr::CorruptPeer) => Err(SysError::Fault),
    }
}

fn run() -> Result<(), SysError> {
    let mmio = user::map_mmio(NETD_CAP_MMIO, MMIO_VA)?;
    // Verify EL1 rejects SYS_WRITE over UserDevice MMIO BAR pages.
    if user::write_raw(mmio.base(), 16) != Err(SysError::Fault) {
        uprintln!("EL0[netd]: FAIL SYS_WRITE on MMIO page was not rejected");
        return Err(SysError::Fault);
    }

    let shm = user::map_shared(NETD_CAP_SHM_WASM, SHM_VA)?;
    if shm.len() < core::mem::size_of::<NetWasmChannel>() {
        return Err(SysError::InvalidArg);
    }
    let chan = shm.as_ptr().cast::<NetWasmChannel>();
    // Safety: kernel mapped a zero-initialized page-aligned region >= size_of::<NetWasmChannel>();
    // netd is the sole SQ producer and sole CQ consumer.
    let mut net_sq = unsafe { Producer::new(&raw const (*chan).sq) };
    let mut net_cq = unsafe { Consumer::new(&raw const (*chan).cq) };

    let shm_tls = user::map_shared(NETD_CAP_SHM_TLS, SHM_TLS_VA)?;
    if shm_tls.len() < core::mem::size_of::<NetTlsChannel>() {
        return Err(SysError::InvalidArg);
    }
    let tls_chan = shm_tls.as_ptr().cast::<NetTlsChannel>();
    let mut tls_sq = unsafe { Producer::new(&raw const (*tls_chan).sq) };
    let mut tls_cq = unsafe { Consumer::new(&raw const (*tls_chan).cq) };

    let shm_w0 = user::map_shared(NETD_CAP_SHM_WORKER0, SHM_WORKER0_VA)?;
    if shm_w0.len() < core::mem::size_of::<NetWasmChannel>() {
        return Err(SysError::InvalidArg);
    }
    let w0_chan = shm_w0.as_ptr().cast::<NetWasmChannel>();
    let shm_w1 = user::map_shared(NETD_CAP_SHM_WORKER1, SHM_WORKER1_VA)?;
    if shm_w1.len() < core::mem::size_of::<NetWasmChannel>() {
        return Err(SysError::InvalidArg);
    }
    let w1_chan = shm_w1.as_ptr().cast::<NetWasmChannel>();
    let mut worker_sq = [
        unsafe { Producer::new(&raw const (*w0_chan).sq) },
        unsafe { Producer::new(&raw const (*w1_chan).sq) },
    ];
    let mut worker_cq = [
        unsafe { Consumer::new(&raw const (*w0_chan).cq) },
        unsafe { Consumer::new(&raw const (*w1_chan).cq) },
    ];
    let mut worker_inflight = [0usize; WORKER_COUNT];
    let mut worker_dead = [false; WORKER_COUNT];
    let mut worker_rr = 0usize;

    // Full 32-slot hygiene check: netd has ZERO Root, ZERO #blk, ZERO SHM_TLS_WASM (slots 9..32 empty).
    user::expect_err(user::spawn(ElfId::Init, 0), SysError::Perm, TAG, "spawn")?;
    user::expect_err(
        user::new_shared(1, CapSlot(9)),
        SysError::Perm,
        TAG,
        "new_shared",
    )?;
    for slot in 9..(MAX_CAPS as u64) {
        user::expect_err(
            user::ipc_call(CapSlot(slot), [0; 4]),
            SysError::Perm,
            TAG,
            "empty slot ipc_call",
        )?;
        user::expect_err(
            user::map_mmio(CapSlot(slot), VirtAddr(0x0051_0000)),
            SysError::Perm,
            TAG,
            "empty slot map_mmio",
        )?;
        user::expect_err(
            user::map_shared(CapSlot(slot), VirtAddr(0x0080_0000)),
            SysError::Perm,
            TAG,
            "empty slot map_shared",
        )?;
    }

    let dma_pa = user::alloc_dma(NET_DMA_PAGES, DMA_VA)?;
    let mut driver = VirtioNet::init(mmio, DMA_VA, dma_pa)?;
    let pci_handle = driver.pci;
    let mac = driver.mac;

    // Alakir 3-node cluster identity encoded in locally-administered MAC `52:54:a1:<base_hi>:<base_lo>:<node_id>`.
    // Default QEMU MAC `52:54:00:12:34:56` runs single-node mode (100% Slice 01..08 compatible).
    let (node_id, cluster_size, peer_base_port) =
        if mac[0] == 0x52 && mac[1] == 0x54 && mac[2] == 0xA1 && (1..=3).contains(&mac[5]) {
            (mac[5] as u64, 3u8, u16::from_be_bytes([mac[3], mac[4]]))
        } else {
            (1u64, 1u8, 0u16)
        };

    uprintln!(
        "EL0[netd]: virtio-net-pci ready in ring 3 (mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, node={}, cluster={})",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], node_id, cluster_size,
    );

    // Seed TCP ISN generator strictly from EL1 hardware VirtIO-RNG (`SYS_GETRANDOM`).
    let mut seed_bytes = [0u8; 8];
    if user::getrandom(&mut seed_bytes)? != 8 {
        return Err(SysError::Io);
    }
    let seed = u64::from_le_bytes(seed_bytes);

    let pool = POOL.take().ok_or(SysError::Fault)?;
    let bufs = NET_BUFS.take().ok_or(SysError::Fault)?;
    let mut stack = Stack::new(pool, seed);
    let iface = stack
        .add_iface_borrowed(&mut driver)
        .map_err(|_| SysError::Io)?;
    stack
        .iface(iface)
        .set_dhcpv4(Some(Default::default()))
        .map_err(|_| SysError::Io)?;

    let listener = stack.add_tcp_listener().map_err(|_| SysError::NoMem)?;
    stack
        .tcp_listener(listener)
        .listen(HTTP_PORT)
        .map_err(|_| SysError::Io)?;

    let admin_listener = stack.add_tcp_listener().map_err(|_| SysError::NoMem)?;
    stack
        .tcp_listener(admin_listener)
        .listen(ADMIN_TLS_PORT)
        .map_err(|_| SysError::Io)?;

    let pg_listener = stack.add_tcp_listener().map_err(|_| SysError::NoMem)?;
    stack
        .tcp_listener(pg_listener)
        .listen(PG_PORT)
        .map_err(|_| SysError::Io)?;

    let peer_listener = if cluster_size > 1 {
        let pl = stack.add_tcp_listener().map_err(|_| SysError::NoMem)?;
        stack
            .tcp_listener(pl)
            .listen(PEER_PORT)
            .map_err(|_| SysError::Io)?;
        Some(pl)
    } else {
        None
    };

    let mut handles = [None; MAX_CONNS];
    for (slot, (rx, tx)) in handles
        .iter_mut()
        .zip(bufs.http_rx.iter_mut().zip(bufs.http_tx.iter_mut()))
    {
        *slot = Some(
            stack
                .add_tcp_socket_with_bufs(rx, tx)
                .map_err(|_| SysError::NoMem)?,
        );
    }
    let mut conns = handles.map(|h| ConnSlot {
        handle: h.unwrap(),
        active: false,
        generation: 0,
        in_flight_req_id: None,
        in_flight_target: None,
        req_buf: [0; HTTP_REQ_BUF_LEN],
        req_len: 0,
        replied: false,
        deadline_ms: 0,
    });

    let mut pg_handles = [None; MAX_PG_CONNS];
    for (slot, (rx, tx)) in pg_handles
        .iter_mut()
        .zip(bufs.pg_rx.iter_mut().zip(bufs.pg_tx.iter_mut()))
    {
        *slot = Some(
            stack
                .add_tcp_socket_with_bufs(rx, tx)
                .map_err(|_| SysError::NoMem)?,
        );
    }
    let mut pg_conns = pg_handles.map(|h| PgConnSlot {
        handle: h.unwrap(),
        active: false,
        started: false,
        closing: false,
        in_ext_error: false,
        generation: 0,
        branch: [0; MAX_PG_BRANCH_LEN],
        branch_len: 0,
        rx_buf: [0; PG_BUF_LEN],
        rx_len: 0,
        in_flight_req_id: None,
        deadline_ms: 0,
    });

    let mut tls_handles = [None; MAX_TLS_SOCKS];
    for (slot, (rx, tx)) in tls_handles
        .iter_mut()
        .zip(bufs.tls_rx.iter_mut().zip(bufs.tls_tx.iter_mut()))
    {
        *slot = Some(
            stack
                .add_tcp_socket_with_bufs(rx, tx)
                .map_err(|_| SysError::NoMem)?,
        );
    }
    let peer_out_start = MAX_ADMIN_TLS_CONNS + MAX_PEER_IN_CONNS;
    let egress_start = peer_out_start + MAX_PEER_OUT_CONNS;
    let mut tls_socks: [TlsSock; MAX_TLS_SOCKS] = core::array::from_fn(|i| {
        let kind = if i < MAX_ADMIN_TLS_CONNS {
            TlsSockKind::Admin
        } else if i < peer_out_start {
            TlsSockKind::PeerIn
        } else if i < egress_start {
            let peer_idx = i - peer_out_start;
            TlsSockKind::PeerOut {
                remote_node: (peer_idx + 1) as u64,
            }
        } else {
            TlsSockKind::Egress
        };
        TlsSock {
            handle: tls_handles[i].unwrap(),
            kind,
            busy: false,
            conn_id: 0,
            pending_closed_cid: 0,
            awaiting_connect: false,
            closing: false,
            next_connect_ms: 0,
            deadline_ms: 0,
            tx_stash_off: 0,
            tx_stash_len: 0,
            tx_stash_since_ms: 0,
        }
    });
    let tls_tx_stashes = TLS_TX_STASH.take().ok_or(SysError::Fault)?;

    let mut next_tls_conn_id = 1u64;
    let mut ip_logged = false;
    let mut last_tick_notify_ms = 0u64;
    let mut shutdown_deadline_ms: Option<u64> = None;

    loop {
        let now_ms = user::clock_ms();
        stack.poll(Instant::from_millis(now_ms as u32));

        if !ip_logged
            && let Some(entry) = stack.iface(iface).ip_addrs().first().copied()
            && let IpAddr::V4(v4) = entry.cidr.address()
        {
            let o = v4.octets();
            uprintln!(
                "EL0[netd]: dhcpv4 up ip={}.{}.{}.{}/{}, listening on :{} (http) and :{} (mTLS admin)",
                o[0], o[1], o[2], o[3],
                entry.cidr.prefix_len(),
                HTTP_PORT,
                ADMIN_TLS_PORT
            );
            ip_logged = true;
        }

        // Accept queued plain HTTP (:8080) connections (stop once shutting down).
        if shutdown_deadline_ms.is_none() {
            for conn in &mut conns {
                if conn.active {
                    continue;
                }
                let Some(token) = stack.tcp_listener(listener).accept() else {
                    break;
                };
                let mut sock = stack.tcp_socket(conn.handle);
                if sock.accept(token).is_ok() {
                    sock.set_timeout(Some(Duration::from_secs(4)));
                    conn.active = true;
                    conn.in_flight_req_id = None;
                    conn.in_flight_target = None;
                    conn.req_len = 0;
                    conn.replied = false;
                    conn.deadline_ms = now_ms.saturating_add(CONN_IDLE_TIMEOUT_MS);
                }
            }

            // Accept queued native PostgreSQL v3 (:5432) connections.
            for pg in &mut pg_conns {
                if pg.active {
                    continue;
                }
                let Some(token) = stack.tcp_listener(pg_listener).accept() else {
                    break;
                };
                let mut sock = stack.tcp_socket(pg.handle);
                if sock.accept(token).is_ok() {
                    sock.set_timeout(Some(Duration::from_secs(30)));
                    pg.active = true;
                    pg.started = false;
                    pg.closing = false;
                    pg.in_ext_error = false;
                    pg.branch_len = 0;
                    pg.rx_len = 0;
                    pg.in_flight_req_id = None;
                    pg.deadline_ms = now_ms.saturating_add(PG_STARTUP_TIMEOUT_MS);
                }
            }
        }

        // 0. Flush any deferred `TLS_NET_CLOSED` notifications before accepting/reading new data
        //    so `tlsd` never leaks session slots on transient `tls_sq` saturation.
        let mut notify_tlsd = false;
        for slot in &mut tls_socks {
            if slot.pending_closed_cid != 0 {
                match tls_sq.try_push(TlsNetRec {
                    conn_id: slot.pending_closed_cid,
                    op: TLS_NET_CLOSED,
                    arg: 0,
                    len: 0,
                    _pad: 0,
                    data: [0; TLS_CHUNK_BYTES],
                }) {
                    Ok(()) => {
                        slot.pending_closed_cid = 0;
                        slot.busy = false;
                        notify_tlsd = true;
                    }
                    Err(RingErr::Full) => break,
                    Err(RingErr::CorruptPeer) => {
                        uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                        drop(stack);
                        pci_handle.reset();
                        return Err(SysError::Fault);
                    }
                }
            }
        }

        // Bridge opaque TLS ciphertext sockets (:8443 admin mTLS + :9000 Raft peer mTLS) <-> `tlsd`.
        if shutdown_deadline_ms.is_none() {
            // 1. Accept inbound :8443 Admin mTLS connections.
            for slot in &mut tls_socks {
                if slot.kind != TlsSockKind::Admin || slot.busy {
                    continue;
                }
                let Some(token) = stack.tcp_listener(admin_listener).accept() else {
                    break;
                };
                let mut sock = stack.tcp_socket(slot.handle);
                if sock.accept(token).is_ok() {
                    sock.set_timeout(Some(Duration::from_secs(12)));
                    let cid = next_tls_conn_id;
                    next_tls_conn_id = next_tls_conn_id.wrapping_add(1).max(1);
                    let open_rec = TlsNetRec {
                        conn_id: cid,
                        op: TLS_NET_OPEN_SERVER_ADMIN,
                        arg: 0,
                        len: 0,
                        _pad: 0,
                        data: [0; TLS_CHUNK_BYTES],
                    };
                    match tls_sq.try_push(open_rec) {
                        Ok(()) => {
                            slot.busy = true;
                            slot.conn_id = cid;
                            slot.closing = false;
                            slot.deadline_ms = now_ms.saturating_add(ADMIN_TLS_TIMEOUT_MS);
                            notify_tlsd = true;
                        }
                        Err(RingErr::Full) => sock.abort(),
                        Err(RingErr::CorruptPeer) => {
                            uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                            drop(stack);
                            pci_handle.reset();
                            return Err(SysError::Fault);
                        }
                    }
                }
            }

            // 2. Maintain :9000 Raft peer mTLS mesh in 3-node cluster mode (after DHCPv4 is up).
            if cluster_size > 1 && ip_logged {
                if let Some(pl) = peer_listener {
                    for slot in &mut tls_socks {
                        if slot.kind != TlsSockKind::PeerIn || slot.busy {
                            continue;
                        }
                        let Some(token) = stack.tcp_listener(pl).accept() else {
                            break;
                        };
                        let mut sock = stack.tcp_socket(slot.handle);
                        if sock.accept(token).is_ok() {
                            sock.set_timeout(Some(Duration::from_secs(10)));
                            let cid = next_tls_conn_id;
                            next_tls_conn_id = next_tls_conn_id.wrapping_add(1).max(1);
                            let open_rec = TlsNetRec {
                                conn_id: cid,
                                op: TLS_NET_OPEN_SERVER_PEER,
                                arg: 0,
                                len: 0,
                                _pad: 0,
                                data: [0; TLS_CHUNK_BYTES],
                            };
                            match tls_sq.try_push(open_rec) {
                                Ok(()) => {
                                    slot.busy = true;
                                    slot.conn_id = cid;
                                    slot.closing = false;
                                    slot.tx_stash_off = 0;
                                    slot.tx_stash_len = 0;
                                    slot.deadline_ms = now_ms.saturating_add(PEER_IDLE_TIMEOUT_MS);
                                    notify_tlsd = true;
                                }
                                Err(RingErr::Full) => sock.abort(),
                                Err(RingErr::CorruptPeer) => {
                                    uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                                    drop(stack);
                                    pci_handle.reset();
                                    return Err(SysError::Fault);
                                }
                            }
                        }
                    }
                }

                // Keep persistent outbound peer TCP sockets connected & hand off to `tlsd` once Established.
                for slot in &mut tls_socks {
                    let TlsSockKind::PeerOut { remote_node } = slot.kind else {
                        continue;
                    };
                    if remote_node == node_id {
                        continue;
                    }
                    let mut sock = stack.tcp_socket(slot.handle);
                    if !slot.busy {
                        if matches!(sock.state(), TcpState::CloseWait | TcpState::TimeWait) {
                            sock.abort();
                        }
                        if !sock.is_open() && now_ms >= slot.next_connect_ms {
                            let remote_port = peer_base_port.wrapping_add(remote_node as u16);
                            let _ = sock.connect(
                                (IpAddr::V4(Ipv4Addr::new(10, 0, 2, 2)), remote_port),
                                0u16,
                            );
                            sock.set_timeout(Some(Duration::from_secs(10)));
                            slot.next_connect_ms = now_ms.saturating_add(PEER_RECONNECT_MS);
                        } else if sock.state() == TcpState::Established {
                            let cid = next_tls_conn_id;
                            next_tls_conn_id = next_tls_conn_id.wrapping_add(1).max(1);
                            let open_rec = TlsNetRec {
                                conn_id: cid,
                                op: TLS_NET_OPEN_CLIENT_PEER,
                                arg: remote_node as u32,
                                len: 0,
                                _pad: 0,
                                data: [0; TLS_CHUNK_BYTES],
                            };
                            match tls_sq.try_push(open_rec) {
                                Ok(()) => {
                                    slot.busy = true;
                                    slot.conn_id = cid;
                                    slot.closing = false;
                                    slot.tx_stash_off = 0;
                                    slot.tx_stash_len = 0;
                                    slot.deadline_ms = now_ms.saturating_add(PEER_IDLE_TIMEOUT_MS);
                                    notify_tlsd = true;
                                }
                                Err(RingErr::Full) => {}
                                Err(RingErr::CorruptPeer) => {
                                    uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                                    drop(stack);
                                    pci_handle.reset();
                                    return Err(SysError::Fault);
                                }
                            }
                        }
                    }
                }

                // Periodic 50 ms Raft tick wakeup so `core-raft` drives heartbeats/elections when idle.
                if now_ms >= last_tick_notify_ms.saturating_add(PEER_TICK_NOTIFY_MS) {
                    last_tick_notify_ms = now_ms;
                    if let Err(e) = user::notify(NETD_CAP_WASM_EP) {
                        uprintln!("{TAG}: wasm-sys tick notify fatal {e} -- exiting loudly");
                        drop(stack);
                        pci_handle.reset();
                        return Err(e);
                    }
                }
            }
        }

        // 2b. Flush per-slot stashed TLS TX ciphertext; abort ONLY an errored or chronically
        //     stalled socket (`TX_STASH_MAX_STALL_MS`) so one slow peer never head-of-line blocks
        //     other Raft peers, admin mTLS, or S3 egress!
        for (sidx, slot) in tls_socks.iter_mut().enumerate() {
            if slot.busy && !slot.closing && slot.tx_stash_off < slot.tx_stash_len {
                let mut sock = stack.tcp_socket(slot.handle);
                let stash = &tls_tx_stashes[sidx];
                let mut abort_slot = false;
                match sock.send_slice(&stash[slot.tx_stash_off..slot.tx_stash_len]) {
                    Ok(n) => {
                        slot.tx_stash_off += n;
                        if n > 0
                            && matches!(slot.kind, TlsSockKind::PeerIn | TlsSockKind::PeerOut { .. })
                        {
                            slot.deadline_ms = now_ms.saturating_add(PEER_IDLE_TIMEOUT_MS);
                        }
                        if slot.tx_stash_off >= slot.tx_stash_len {
                            slot.tx_stash_off = 0;
                            slot.tx_stash_len = 0;
                            slot.tx_stash_since_ms = 0;
                        } else if now_ms >= slot.tx_stash_since_ms.saturating_add(TX_STASH_MAX_STALL_MS) {
                            abort_slot = true;
                        }
                    }
                    Err(_) => {
                        abort_slot = true;
                    }
                }
                if abort_slot {
                    let cid = slot.conn_id;
                    slot.conn_id = 0;
                    slot.awaiting_connect = false;
                    slot.closing = true;
                    slot.tx_stash_off = 0;
                    slot.tx_stash_len = 0;
                    slot.tx_stash_since_ms = 0;
                    slot.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
                    sock.abort();
                    match tls_sq.try_push(TlsNetRec {
                        conn_id: cid,
                        op: TLS_NET_CLOSED,
                        arg: 0,
                        len: 0,
                        _pad: 0,
                        data: [0; TLS_CHUNK_BYTES],
                    }) {
                        Ok(()) => notify_tlsd = true,
                        Err(RingErr::Full) => slot.pending_closed_cid = cid,
                        Err(RingErr::CorruptPeer) => {
                            uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                            drop(stack);
                            pci_handle.reset();
                            return Err(SysError::Fault);
                        }
                    }
                }
            }
        }

        // 3. Always drain outbound egress connect requests, encrypted TX ciphertext, and close
        //    commands from `tlsd` (per-slot TX backpressure avoids global head-of-line blocking).
        for _ in 0..TLS_RING_CAP {
            let rec = match tls_cq.try_pop() {
                Ok(Some(r)) => r,
                Ok(None) => break,
                Err(_) => {
                    uprintln!("{TAG}: tlsd CQ ring corrupt -- exiting loudly");
                    drop(stack);
                    pci_handle.reset();
                    return Err(SysError::Fault);
                }
            };
            if rec.op == TLS_NET_OPEN_CLIENT_EGRESS {
                let port = rec.arg as u16;
                let opened = if ip_logged
                    && shutdown_deadline_ms.is_none()
                    && rec.conn_id != 0
                    && port != 0
                    && rec.len == 4
                    && let Some(slot) = tls_socks
                        .iter_mut()
                        .find(|s| s.kind == TlsSockKind::Egress && !s.busy)
                {
                    let mut sock = stack.tcp_socket(slot.handle);
                    let ip = Ipv4Addr::new(rec.data[0], rec.data[1], rec.data[2], rec.data[3]);
                    if !sock.is_open() && sock.connect((IpAddr::V4(ip), port), 0u16).is_ok() {
                        sock.set_timeout(Some(Duration::from_secs(6)));
                        slot.busy = true;
                        slot.conn_id = rec.conn_id;
                        slot.awaiting_connect = true;
                        slot.closing = false;
                        slot.tx_stash_off = 0;
                        slot.tx_stash_len = 0;
                        slot.tx_stash_since_ms = 0;
                        slot.deadline_ms = now_ms.saturating_add(EGRESS_TLS_TIMEOUT_MS);
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if !opened {
                    match tls_sq.try_push(TlsNetRec {
                        conn_id: rec.conn_id,
                        op: TLS_NET_CLOSED,
                        arg: 0,
                        len: 0,
                        _pad: 0,
                        data: [0; TLS_CHUNK_BYTES],
                    }) {
                        Ok(()) => notify_tlsd = true,
                        Err(RingErr::Full) => {}
                        Err(RingErr::CorruptPeer) => {
                            uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                            drop(stack);
                            pci_handle.reset();
                            return Err(SysError::Fault);
                        }
                    }
                }
                continue;
            }
            let Some((sidx, slot)) = tls_socks
                .iter_mut()
                .enumerate()
                .find(|(_, s)| s.busy && !s.closing && s.conn_id == rec.conn_id)
            else {
                continue;
            };
            let mut sock = stack.tcp_socket(slot.handle);
            match rec.op {
                TLS_NET_TX_DATA => {
                    let len = (rec.len as usize).min(TLS_CHUNK_BYTES);
                    if len > 0 {
                        let mut abort_slot = false;
                        let stash = &mut tls_tx_stashes[sidx];
                        if slot.tx_stash_off < slot.tx_stash_len {
                            // Compact existing per-slot stash and append if within per-slot cap.
                            let rem = slot.tx_stash_len - slot.tx_stash_off;
                            if slot.tx_stash_off > 0 {
                                stash.copy_within(slot.tx_stash_off..slot.tx_stash_len, 0);
                                slot.tx_stash_off = 0;
                                slot.tx_stash_len = rem;
                            }
                            if rem + len <= TLS_TX_STASH_CAP {
                                stash[rem..rem + len].copy_from_slice(&rec.data[..len]);
                                slot.tx_stash_len = rem + len;
                            } else {
                                abort_slot = true;
                            }
                        } else {
                            match sock.send_slice(&rec.data[..len]) {
                                Ok(n) if n == len => {
                                    if matches!(
                                        slot.kind,
                                        TlsSockKind::PeerIn | TlsSockKind::PeerOut { .. }
                                    ) {
                                        slot.deadline_ms = now_ms.saturating_add(PEER_IDLE_TIMEOUT_MS);
                                    }
                                }
                                Ok(n) => {
                                    let rem = len - n;
                                    stash[..rem].copy_from_slice(&rec.data[n..len]);
                                    slot.tx_stash_off = 0;
                                    slot.tx_stash_len = rem;
                                    slot.tx_stash_since_ms = now_ms;
                                    if n > 0
                                        && matches!(
                                            slot.kind,
                                            TlsSockKind::PeerIn | TlsSockKind::PeerOut { .. }
                                        )
                                    {
                                        slot.deadline_ms = now_ms.saturating_add(PEER_IDLE_TIMEOUT_MS);
                                    }
                                }
                                Err(_) => {
                                    abort_slot = true;
                                }
                            }
                        }
                        if abort_slot {
                            let cid = slot.conn_id;
                            slot.conn_id = 0;
                            slot.awaiting_connect = false;
                            slot.closing = true;
                            slot.tx_stash_off = 0;
                            slot.tx_stash_len = 0;
                            slot.tx_stash_since_ms = 0;
                            slot.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
                            sock.abort();
                            match tls_sq.try_push(TlsNetRec {
                                conn_id: cid,
                                op: TLS_NET_CLOSED,
                                arg: 0,
                                len: 0,
                                _pad: 0,
                                data: [0; TLS_CHUNK_BYTES],
                            }) {
                                Ok(()) => notify_tlsd = true,
                                Err(RingErr::Full) => slot.pending_closed_cid = cid,
                                Err(RingErr::CorruptPeer) => {
                                    uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                                    drop(stack);
                                    pci_handle.reset();
                                    return Err(SysError::Fault);
                                }
                            }
                        }
                    }
                }
                TLS_NET_CLOSE => {
                    slot.conn_id = 0;
                    slot.awaiting_connect = false;
                    slot.closing = true;
                    slot.tx_stash_off = 0;
                    slot.tx_stash_len = 0;
                    slot.tx_stash_since_ms = 0;
                    slot.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
                    sock.close();
                }
                _ => {}
            }
        }

        // 4. Notify established egress sockets, pump inbound ciphertext -> `tlsd` (`SHM_NET_TLS` SQ),
        //    and reap closed / timed-out TLS sockets cleanly.
        for slot in &mut tls_socks {
            if !slot.busy || slot.pending_closed_cid != 0 {
                continue;
            }
            let mut sock = stack.tcp_socket(slot.handle);
            if !slot.closing && slot.conn_id != 0 {
                if slot.awaiting_connect && sock.state() == TcpState::Established {
                    match tls_sq.try_push(TlsNetRec {
                        conn_id: slot.conn_id,
                        op: TLS_NET_OPEN_CLIENT_EGRESS,
                        arg: 0,
                        len: 0,
                        _pad: 0,
                        data: [0; TLS_CHUNK_BYTES],
                    }) {
                        Ok(()) => {
                            slot.awaiting_connect = false;
                            notify_tlsd = true;
                        }
                        Err(RingErr::Full) => {}
                        Err(RingErr::CorruptPeer) => {
                            uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                            drop(stack);
                            pci_handle.reset();
                            return Err(SysError::Fault);
                        }
                    }
                }
                if !slot.awaiting_connect {
                    while sock.can_recv() {
                        let used = match tls_sq.used_slots() {
                            Ok(u) => u,
                            Err(_) => {
                                uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                                drop(stack);
                                pci_handle.reset();
                                return Err(SysError::Fault);
                            }
                        };
                        // Reserve 2 `tls_sq` slots for control/CLOSED notifications.
                        if used + 2 >= TLS_RING_CAP {
                            break;
                        }
                        let mut rx_rec = TlsNetRec {
                            conn_id: slot.conn_id,
                            op: TLS_NET_RX_DATA,
                            arg: 0,
                            len: 0,
                            _pad: 0,
                            data: [0; TLS_CHUNK_BYTES],
                        };
                        match sock.recv_slice(&mut rx_rec.data) {
                            Ok(n) if n > 0 => {
                                if matches!(slot.kind, TlsSockKind::PeerIn | TlsSockKind::PeerOut { .. }) {
                                    slot.deadline_ms = now_ms.saturating_add(PEER_IDLE_TIMEOUT_MS);
                                }
                                rx_rec.len = n as u32;
                                match tls_sq.try_push(rx_rec) {
                                    Ok(()) => notify_tlsd = true,
                                    Err(RingErr::Full) => break,
                                    Err(RingErr::CorruptPeer) => {
                                        uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                                        drop(stack);
                                        pci_handle.reset();
                                        return Err(SysError::Fault);
                                    }
                                }
                            }
                            _ => break,
                        }
                    }
                }
                if now_ms >= slot.deadline_ms {
                    sock.abort();
                }
            } else if slot.closing && now_ms >= slot.deadline_ms {
                sock.abort();
            }

            // Never abort an active Admin session on client half-close (`CloseWait`) while awaiting
            // `wasm-sys` reply; only abort `CloseWait` once closing or on non-Admin drained sockets.
            if sock.state() == TcpState::TimeWait
                || (sock.state() == TcpState::CloseWait
                    && !sock.can_recv()
                    && (slot.closing || slot.kind != TlsSockKind::Admin))
            {
                sock.abort();
            }
            if !sock.is_open() {
                let old_cid = slot.conn_id;
                slot.conn_id = 0;
                slot.awaiting_connect = false;
                slot.closing = false;
                slot.tx_stash_off = 0;
                slot.tx_stash_len = 0;
                if old_cid != 0 {
                    match tls_sq.try_push(TlsNetRec {
                        conn_id: old_cid,
                        op: TLS_NET_CLOSED,
                        arg: 0,
                        len: 0,
                        _pad: 0,
                        data: [0; TLS_CHUNK_BYTES],
                    }) {
                        Ok(()) => {
                            slot.busy = false;
                            notify_tlsd = true;
                        }
                        Err(RingErr::Full) => {
                            // Keep slot busy until `TLS_NET_CLOSED` is delivered on the next poll.
                            slot.pending_closed_cid = old_cid;
                        }
                        Err(RingErr::CorruptPeer) => {
                            uprintln!("{TAG}: tlsd SQ ring corrupt -- exiting loudly");
                            drop(stack);
                            pci_handle.reset();
                            return Err(SysError::Fault);
                        }
                    }
                } else {
                    slot.busy = false;
                }
            }
        }

        if notify_tlsd && let Err(e) = user::notify(NETD_CAP_TLS_EP) {
            uprintln!("{TAG}: tlsd notify fatal {e} -- exiting loudly");
            drop(stack);
            pci_handle.reset();
            return Err(e);
        }

        // Drain completed plain HTTP (:8080) & native PostgreSQL v3 (:5432) responses from `wasm-sys` CQ ring.
        for _ in 0..NET_RING_CAP {
            let cqe = match net_cq.try_pop() {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(_) => {
                    uprintln!("{TAG}: wasm-sys CQ ring corrupt -- exiting loudly");
                    drop(stack);
                    pci_handle.reset();
                    return Err(SysError::Fault);
                }
            };
            if (cqe.req_id & PG_REQ_ID_BIT) != 0 {
                let pg_idx = ((cqe.req_id & !PG_REQ_ID_BIT) >> 32) as usize;
                if let Some(pg) = pg_conns.get_mut(pg_idx)
                    && pg.active
                    && pg.in_flight_req_id == Some(cqe.req_id)
                {
                    pg.in_flight_req_id = None;
                    pg.deadline_ms = now_ms.saturating_add(PG_IDLE_TIMEOUT_MS);
                    let mut sock = stack.tcp_socket(pg.handle);
                    if cqe.status == 200 {
                        let plen = (cqe.len as usize).min(NET_PAYLOAD_BYTES);
                        if sock.send_slice(&cqe.data[..plen]) != Ok(plen) {
                            sock.abort();
                        }
                    } else if cqe.status == 504 {
                        // Ambiguous timeout (an in-flight write may still commit): report FATAL
                        // 08006 (connection failure / outcome unknown) and close rather than
                        // sending ReadyForQuery as if the statement definitively rolled back.
                        let err = pg_fatal_bytes(b"08006", b"query timeout (outcome unknown)");
                        let b = err.as_bytes();
                        if sock.send_slice(b) == Ok(b.len()) {
                            sock.close();
                        } else {
                            sock.abort();
                        }
                        pg.closing = true;
                        pg.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
                    } else {
                        let err = pg_error_ready_bytes(b"58000", b"mini-neon host error");
                        let b = err.as_bytes();
                        if sock.send_slice(b) != Ok(b.len()) {
                            sock.abort();
                        }
                    }
                }
                continue;
            }
            let idx = (cqe.req_id >> 32) as usize;
            if let Some(conn) = conns.get_mut(idx)
                && conn.active
                && conn.in_flight_req_id == Some(cqe.req_id)
                && conn.in_flight_target == Some(ReqTarget::WasmSys)
            {
                conn.in_flight_req_id = None;
                conn.in_flight_target = None;
                let resp = format_cqe_response(&cqe);
                let bytes = resp.as_bytes();
                let mut sock = stack.tcp_socket(conn.handle);
                if sock.send_slice(bytes) == Ok(bytes.len()) {
                    sock.close();
                } else {
                    sock.abort();
                }
                conn.replied = true;
                conn.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
            }
        }
        for (w, wcq) in worker_cq.iter_mut().enumerate() {
            if worker_dead[w] {
                continue;
            }
            for _ in 0..NET_RING_CAP {
                let cqe = match wcq.try_pop() {
                    Ok(Some(c)) => c,
                    Ok(None) => break,
                    Err(_) => {
                        uprintln!("{TAG}: quarantining corrupt wasm-worker-{w} CQ ring");
                        worker_dead[w] = true;
                        worker_inflight[w] = 0;
                        break;
                    }
                };
                // Track `worker_inflight[w]` strictly by ring push/pop (even for late/timed-out CQEs).
                worker_inflight[w] = worker_inflight[w].saturating_sub(1);
                let idx = (cqe.req_id >> 32) as usize;
                if let Some(conn) = conns.get_mut(idx)
                    && conn.active
                    && conn.in_flight_req_id == Some(cqe.req_id)
                    && conn.in_flight_target == Some(ReqTarget::Worker(w))
                {
                    conn.in_flight_req_id = None;
                    conn.in_flight_target = None;
                    let resp = format_cqe_response(&cqe);
                    let bytes = resp.as_bytes();
                    let mut sock = stack.tcp_socket(conn.handle);
                    if sock.send_slice(bytes) == Ok(bytes.len()) {
                        sock.close();
                    } else {
                        sock.abort();
                    }
                    conn.replied = true;
                    conn.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
                }
            }
        }
        // Fail any active HTTP connections awaiting a newly quarantined dead worker with 502.
        for conn in &mut conns {
            if conn.active
                && !conn.replied
                && let Some(ReqTarget::Worker(w)) = conn.in_flight_target
                && worker_dead[w]
            {
                conn.in_flight_req_id = None;
                conn.in_flight_target = None;
                let resp = write_static_response(502, "worker unavailable\n");
                let bytes = resp.as_bytes();
                let mut sock = stack.tcp_socket(conn.handle);
                if sock.send_slice(bytes) == Ok(bytes.len()) {
                    sock.close();
                } else {
                    sock.abort();
                }
                conn.replied = true;
                conn.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
            }
        }

        for (conn_idx, conn) in conns.iter_mut().enumerate() {
            if !conn.active {
                continue;
            }
            let mut sock = stack.tcp_socket(conn.handle);

            if !conn.replied
                && conn.in_flight_req_id.is_none()
                && sock.can_recv()
                && conn.req_len < conn.req_buf.len()
                && let Ok(n) = sock.recv_slice(&mut conn.req_buf[conn.req_len..])
            {
                conn.req_len += n;
            }

            if !conn.replied {
                if let Some(_req_id) = conn.in_flight_req_id {
                    if now_ms >= conn.deadline_ms {
                        conn.in_flight_req_id = None;
                        conn.in_flight_target = None;
                        let resp = write_static_response(504, "gateway timeout\n");
                        let bytes = resp.as_bytes();
                        if sock.send_slice(bytes) == Ok(bytes.len()) {
                            sock.close();
                        } else {
                            sock.abort();
                        }
                        conn.replied = true;
                        conn.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
                    }
                } else if let Some(header_end) = find_http_header_end(&conn.req_buf[..conn.req_len]) {
                    if header_end > MAX_HTTP_HEADER_BYTES {
                        let msg = b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        if sock.send_slice(msg) == Ok(msg.len()) {
                            sock.close();
                        } else {
                            sock.abort();
                        }
                        conn.replied = true;
                        conn.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
                    } else {
                        match parse_http_request_head(&conn.req_buf[..header_end]) {
                            Err(status) => {
                                let msg = if status == 413 {
                                    "payload too large\n"
                                } else {
                                    "bad request"
                                };
                                let resp = write_static_response(status, msg);
                                let bytes = resp.as_bytes();
                                if sock.send_slice(bytes) == Ok(bytes.len()) {
                                    sock.close();
                                } else {
                                    sock.abort();
                                }
                                conn.replied = true;
                                conn.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
                            }
                            Ok((method, path, content_len)) => {
                                let total_needed = header_end + content_len;
                                if conn.req_len >= total_needed {
                                    conn.generation = conn.generation.wrapping_add(1).max(1);
                                    let req_id =
                                        ((conn_idx as u64) << 32) | (conn.generation as u64);
                                    let body = &conn.req_buf[header_end..total_needed];
                                    let outcome = match enqueue_http_request(
                                        method,
                                        path,
                                        body,
                                        req_id,
                                        &mut net_sq,
                                        &mut worker_sq,
                                        &mut worker_inflight,
                                        &mut worker_dead,
                                        &mut worker_rr,
                                        now_ms,
                                        &mut shutdown_deadline_ms,
                                    ) {
                                        Ok(o) => o,
                                        Err(e) => {
                                            uprintln!("{TAG}: wasm/worker async ring fatal {e} -- exiting loudly");
                                            drop(stack);
                                            pci_handle.reset();
                                            return Err(e);
                                        }
                                    };
                                    match outcome {
                                        SubmitOutcome::Enqueued(req_id, target) => {
                                            conn.in_flight_req_id = Some(req_id);
                                            conn.in_flight_target = Some(target);
                                            conn.deadline_ms =
                                                now_ms.saturating_add(CONN_IDLE_TIMEOUT_MS);
                                        }
                                        SubmitOutcome::Immediate(status, body) => {
                                            let resp = write_static_response(status, body);
                                            let bytes = resp.as_bytes();
                                            if sock.send_slice(bytes) == Ok(bytes.len()) {
                                                sock.close();
                                            } else {
                                                sock.abort();
                                            }
                                            conn.replied = true;
                                            conn.deadline_ms =
                                                now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
                                        }
                                    }
                                } else if sock.state() == TcpState::CloseWait
                                    || now_ms >= conn.deadline_ms
                                {
                                    sock.abort();
                                }
                            }
                        }
                    }
                } else if conn.req_len >= MAX_HTTP_HEADER_BYTES {
                    let msg = b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    if sock.send_slice(msg) == Ok(msg.len()) {
                        sock.close();
                    } else {
                        sock.abort();
                    }
                    conn.replied = true;
                    conn.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
                } else if sock.state() == TcpState::CloseWait || now_ms >= conn.deadline_ms {
                    sock.abort();
                }
            } else if now_ms >= conn.deadline_ms {
                sock.abort();
            }

            if sock.state() == TcpState::TimeWait {
                sock.abort();
            }
            // Wait until `!sock.is_open()` (all pending RST/FIN frames flushed by poll())
            // before reusing this socket slot for `accept()`.
            if !sock.is_open() {
                conn.active = false;
                conn.in_flight_req_id = None;
                conn.in_flight_target = None;
            }
        }

        // Pump persistent native PostgreSQL v3 (:5432) sessions -> `wasm-sys` (`ActorId::MiniNeon`).
        for (pg_idx, pg) in pg_conns.iter_mut().enumerate() {
            if !pg.active {
                continue;
            }
            let mut sock = stack.tcp_socket(pg.handle);
            let prev_rx_len = pg.rx_len;
            if !pg.closing
                && sock.can_recv()
                && pg.rx_len < pg.rx_buf.len()
                && let Ok(n) = sock.recv_slice(&mut pg.rx_buf[pg.rx_len..])
                && n > 0
            {
                pg.rx_len += n;
                // Only start a bounded per-message deadline when transitioning from idle
                // (`prev_rx_len == 0`) after startup; never extend startup or partial-frame
                // deadlines on trickle writes (slowloris protection).
                if pg.started && pg.in_flight_req_id.is_none() && prev_rx_len == 0 {
                    pg.deadline_ms = now_ms.saturating_add(PG_MSG_TIMEOUT_MS);
                }
            }

            if pg.closing {
                if now_ms >= pg.deadline_ms {
                    sock.abort();
                }
            } else if let Some(_req_id) = pg.in_flight_req_id {
                if now_ms >= pg.deadline_ms {
                    pg.in_flight_req_id = None;
                    let err = pg_fatal_bytes(b"08006", b"query timeout (outcome unknown)");
                    let b = err.as_bytes();
                    if sock.send_slice(b) == Ok(b.len()) {
                        sock.close();
                    } else {
                        sock.abort();
                    }
                    pg.closing = true;
                    pg.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
                }
            } else if !pg.started {
                let mut complete_frame = false;
                if pg.rx_len >= 8 {
                    let msg_len = u32::from_be_bytes([
                        pg.rx_buf[0],
                        pg.rx_buf[1],
                        pg.rx_buf[2],
                        pg.rx_buf[3],
                    ]) as usize;
                    let code = u32::from_be_bytes([
                        pg.rx_buf[4],
                        pg.rx_buf[5],
                        pg.rx_buf[6],
                        pg.rx_buf[7],
                    ]);
                    if !(8..=PG_BUF_LEN).contains(&msg_len) {
                        sock.abort();
                    } else if pg.rx_len >= msg_len {
                        complete_frame = true;
                        if msg_len == 8 && code == PG_SSL_REQUEST_CODE {
                            pg.rx_buf.copy_within(8..pg.rx_len, 0);
                            pg.rx_len -= 8;
                            if sock.send_slice(b"N") != Ok(1) {
                                sock.abort();
                            }
                        } else if code == PG_PROTO_V3 {
                            let db = parse_pg_startup_database(&pg.rx_buf[8..msg_len])
                                .unwrap_or(b"main");
                            if !is_valid_app_name(db) || db.len() > MAX_PG_BRANCH_LEN {
                                pg.rx_buf.copy_within(msg_len..pg.rx_len, 0);
                                pg.rx_len -= msg_len;
                                let err = pg_fatal_bytes(b"3D000", b"invalid branch name");
                                let b = err.as_bytes();
                                if sock.send_slice(b) == Ok(b.len()) {
                                    sock.close();
                                } else {
                                    sock.abort();
                                }
                                pg.closing = true;
                                pg.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
                            } else {
                                pg.branch[..db.len()].copy_from_slice(db);
                                pg.branch_len = db.len();
                                pg.rx_buf.copy_within(msg_len..pg.rx_len, 0);
                                pg.rx_len -= msg_len;
                                pg.started = true;
                                pg.deadline_ms = now_ms.saturating_add(if pg.rx_len > 0 {
                                    PG_MSG_TIMEOUT_MS
                                } else {
                                    PG_IDLE_TIMEOUT_MS
                                });
                                let ok = pg_startup_ok_bytes();
                                let b = ok.as_bytes();
                                if sock.send_slice(b) != Ok(b.len()) {
                                    sock.abort();
                                }
                            }
                        } else {
                            sock.abort();
                        }
                    }
                }
                if !complete_frame
                    && !pg.closing
                    && (now_ms >= pg.deadline_ms
                        || (sock.state() == TcpState::CloseWait && !sock.can_recv()))
                {
                    sock.abort();
                }
            } else {
                let mut complete_frame = false;
                if pg.rx_len >= 5 {
                    let tag = pg.rx_buf[0];
                    let body_len = u32::from_be_bytes([
                        pg.rx_buf[1],
                        pg.rx_buf[2],
                        pg.rx_buf[3],
                        pg.rx_buf[4],
                    ]) as usize;
                    let total = body_len.saturating_add(1);
                    if body_len < 4 || total > PG_BUF_LEN {
                        sock.abort();
                    } else if pg.rx_len >= total {
                        complete_frame = true;
                        match tag {
                            b'X' => {
                                pg.rx_buf.copy_within(total..pg.rx_len, 0);
                                pg.rx_len -= total;
                                sock.close();
                                pg.closing = true;
                                pg.deadline_ms = now_ms.saturating_add(CONN_CLOSE_GRACE_MS);
                            }
                            b'S' => {
                                // Extended Query Protocol Sync: clear error state and emit single 'Z'.
                                pg.rx_buf.copy_within(total..pg.rx_len, 0);
                                pg.rx_len -= total;
                                pg.in_ext_error = false;
                                pg.deadline_ms = now_ms.saturating_add(if pg.rx_len > 0 {
                                    PG_MSG_TIMEOUT_MS
                                } else {
                                    PG_IDLE_TIMEOUT_MS
                                });
                                if sock.send_slice(&[b'Z', 0, 0, 0, 5, b'I']) != Ok(6) {
                                    sock.abort();
                                }
                            }
                            b'Q' => {
                                pg.in_ext_error = false;
                                let mut sql_end = total;
                                if sql_end > 5 && pg.rx_buf[sql_end - 1] == 0 {
                                    sql_end -= 1;
                                }
                                pg.generation = pg.generation.wrapping_add(1).max(1);
                                let req_id = PG_REQ_ID_BIT
                                    | ((pg_idx as u64) << 32)
                                    | (pg.generation as u64);
                                let mut sqe = NetSqe {
                                    req_id,
                                    len: 0,
                                    _pad: 0,
                                    data: [0; NET_PAYLOAD_BYTES],
                                };
                                let encoded = encode_pg_wire(
                                    &mut sqe.data,
                                    &pg.branch[..pg.branch_len],
                                    &pg.rx_buf[5..sql_end],
                                );
                                pg.rx_buf.copy_within(total..pg.rx_len, 0);
                                pg.rx_len -= total;
                                if let Some(n) = encoded {
                                    sqe.len = n as u32;
                                    match net_sq.try_push(sqe) {
                                        Ok(()) => {
                                            if let Err(e) = user::notify(NETD_CAP_WASM_EP) {
                                                uprintln!("{TAG}: wasm-sys pg notify fatal {e}");
                                                drop(stack);
                                                pci_handle.reset();
                                                return Err(e);
                                            }
                                            pg.in_flight_req_id = Some(req_id);
                                            pg.deadline_ms =
                                                now_ms.saturating_add(PG_QUERY_TIMEOUT_MS);
                                        }
                                        Err(RingErr::Full) => {
                                            pg.deadline_ms = now_ms.saturating_add(PG_IDLE_TIMEOUT_MS);
                                            let err = pg_error_ready_bytes(b"53300", b"server busy");
                                            let b = err.as_bytes();
                                            if sock.send_slice(b) != Ok(b.len()) {
                                                sock.abort();
                                            }
                                        }
                                        Err(RingErr::CorruptPeer) => {
                                            uprintln!("{TAG}: wasm-sys SQ ring corrupt -- exiting loudly");
                                            drop(stack);
                                            pci_handle.reset();
                                            return Err(SysError::Fault);
                                        }
                                    }
                                } else {
                                    pg.deadline_ms = now_ms.saturating_add(PG_IDLE_TIMEOUT_MS);
                                    let err = pg_error_ready_bytes(b"54000", b"query too large");
                                    let b = err.as_bytes();
                                    if sock.send_slice(b) != Ok(b.len()) {
                                        sock.abort();
                                    }
                                }
                            }
                            b'P' | b'B' | b'D' | b'E' | b'C' | b'H' | b'F' => {
                                // Extended Query Protocol message: send one ErrorResponse without
                                // 'Z', then discard subsequent messages until Sync ('S') restores
                                // framing per PostgreSQL v3 spec.
                                pg.rx_buf.copy_within(total..pg.rx_len, 0);
                                pg.rx_len -= total;
                                pg.deadline_ms = now_ms.saturating_add(if pg.rx_len > 0 {
                                    PG_MSG_TIMEOUT_MS
                                } else {
                                    PG_IDLE_TIMEOUT_MS
                                });
                                if !pg.in_ext_error {
                                    pg.in_ext_error = true;
                                    let err = pg_error_bytes(
                                        b"ERROR",
                                        b"0A000",
                                        b"simple query protocol only",
                                        false,
                                    );
                                    let b = err.as_bytes();
                                    if sock.send_slice(b) != Ok(b.len()) {
                                        sock.abort();
                                    }
                                }
                            }
                            _ => {
                                pg.rx_buf.copy_within(total..pg.rx_len, 0);
                                pg.rx_len -= total;
                                pg.deadline_ms = now_ms.saturating_add(PG_IDLE_TIMEOUT_MS);
                                let err =
                                    pg_error_ready_bytes(b"0A000", b"simple query protocol only");
                                let b = err.as_bytes();
                                if sock.send_slice(b) != Ok(b.len()) {
                                    sock.abort();
                                }
                            }
                        }
                    }
                }
                if !complete_frame
                    && !pg.closing
                    && (now_ms >= pg.deadline_ms
                        || (sock.state() == TcpState::CloseWait && !sock.can_recv()))
                {
                    sock.abort();
                }
            }

            if sock.state() == TcpState::TimeWait {
                sock.abort();
            }
            if !sock.is_open() {
                pg.active = false;
                pg.started = false;
                pg.closing = false;
                pg.in_ext_error = false;
                pg.in_flight_req_id = None;
            }
        }

        stack.poll(Instant::from_millis(user::clock_ms() as u32));

        let shutdown_ready = shutdown_deadline_ms.is_some_and(|deadline| {
            (conns.iter().all(|c| !c.active) && pg_conns.iter().all(|p| !p.active))
                || user::clock_ms() >= deadline
        });
        if shutdown_ready {
            drop(stack);
            // Quiesce VirtIO-Net DMA cleanly before exiting.
            pci_handle.reset();
            uprintln!("EL0[netd]: shutdown complete");
            return Ok(());
        }

        user::yield_now();
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(_arg0: u64) -> ! {
    match run() {
        Ok(()) => user::exit(0),
        Err(e) => {
            uprintln!("EL0[netd]: FAIL {e}");
            user::exit(1);
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    uprintln!("EL0[netd]: panic");
    user::exit(101);
}
