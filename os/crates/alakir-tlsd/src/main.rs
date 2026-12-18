#![no_std]
#![no_main]

//! Isolated Ring-3 TLS 1.3 mTLS daemon (`alakir-tlsd`) for AlakirOS.
//!
//! Security boundary:
//! - Holds ZERO MMIO, ZERO DMA, ZERO `#blk` disk caps, ZERO Wasm runtime, ZERO Root cap.
//! - Exclusively holds the node's Ed25519 private key + cluster CA certificate (`netd` sees only
//!   ciphertext; `wasm-sys` sees only mTLS-authenticated plaintext over `SHM_TLS_WASM`).
//! - Terminates TLS 1.3 mTLS (`TLS_CHACHA20_POLY1305_SHA256`, X25519, Ed25519) for:
//!     1. `:9000` Raft peer-to-peer mesh (strictly requires `node-{1,2,3}.alakir.internal` SAN)
//!     2. `:8443` Admin control plane (strictly requires `admin.alakir.internal` SAN)

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::panic::PanicInfo;

use alakir_heap::El0Heap;
use alakir_os_abi::{
    FmtBuf, MAX_HTTP_BODY_LEN, MAX_PEER_MSG_LEN, encode_cluster_cfg, encode_http_wire,
    encode_peer_msg,
};
use alakir_ring::{
    Consumer, NET_PAYLOAD_BYTES, NET_RING_CAP, NetSqe, NetTlsChannel, NetWasmChannel, Producer,
    RingErr, TLS_CHUNK_BYTES, TLS_NET_CLOSE, TLS_NET_CLOSED, TLS_NET_CLUSTER_CFG,
    TLS_NET_OPEN_CLIENT_PEER, TLS_NET_OPEN_SERVER_ADMIN, TLS_NET_OPEN_SERVER_PEER, TLS_NET_RX_DATA,
    TLS_NET_TX_DATA, TLS_RING_CAP, TlsNetRec,
};
use alakir_syscall::{
    CapSlot, ElfId, MAX_CAPS, NETD_TLSD_BADGE, NOTIFY_BADGE, SysError, TLSD_CAP_EP,
    TLSD_CAP_SHM_NET, TLSD_CAP_SHM_WASM, TLSD_CAP_WASM_EP, VirtAddr, WASM_TLSD_BADGE, uprintln,
    user,
};
use alakir_tls_crypto::{
    build_mtls_client_config, build_mtls_server_config, cert_matches_dns_name, seed_rng,
    set_uptime_secs,
};
use rustls::client::UnbufferedClientConnection;
use rustls::server::UnbufferedServerConnection;
use rustls::unbuffered::{ConnectionState, EncryptError, UnbufferedStatus};
use rustls::{ClientConfig, ServerConfig};
use rustls_pki_types::ServerName;
use sha2::{Digest, Sha256};

const TAG: &str = "EL0[tlsd]";

#[global_allocator]
static HEAP: El0Heap<{ 2 * 1024 * 1024 }> = El0Heap::new();

// Above `USER_STACK_BASE` (0x0200_0000..0x0202_0000).
const SHM_NET_VA: VirtAddr = VirtAddr(0x0300_0000);
const SHM_WASM_VA: VirtAddr = VirtAddr(0x0310_0000);

const MAX_TLS_SESSIONS: usize = 12;
const MAX_CIPHER_BUF: usize = 16 * 1024;
const MAX_PLAIN_BUF: usize = 4 * 1024;
const MAX_TX_PLAIN_QUEUE: usize = 8;
const PEER_FRAME_HDR: usize = 4; // [b'A', b'R', len_lo, len_hi] (sender authenticated via X.509 SAN!)

static CA_DER: &[u8] = include_bytes!(env!("ALAKIR_CA_DER"));
static NODE1_DER: &[u8] = include_bytes!(env!("ALAKIR_NODE1_DER"));
static NODE1_KEY_DER: &[u8] = include_bytes!(env!("ALAKIR_NODE1_KEY_DER"));
static NODE2_DER: &[u8] = include_bytes!(env!("ALAKIR_NODE2_DER"));
static NODE2_KEY_DER: &[u8] = include_bytes!(env!("ALAKIR_NODE2_KEY_DER"));
static NODE3_DER: &[u8] = include_bytes!(env!("ALAKIR_NODE3_DER"));
static NODE3_KEY_DER: &[u8] = include_bytes!(env!("ALAKIR_NODE3_KEY_DER"));

fn node_identity(node_id: u64) -> (&'static [u8], &'static [u8]) {
    match node_id {
        2 => (NODE2_DER, NODE2_KEY_DER),
        3 => (NODE3_DER, NODE3_KEY_DER),
        _ => (NODE1_DER, NODE1_KEY_DER),
    }
}

fn node_dns_name(node_id: u64) -> Option<&'static str> {
    match node_id {
        1 => Some("node-1.alakir.internal"),
        2 => Some("node-2.alakir.internal"),
        3 => Some("node-3.alakir.internal"),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TlsRole {
    ServerPeer,
    ClientPeer { remote_node: u64 },
    ServerAdmin,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthedPeer {
    Node(u64),
    Admin,
}

enum TlsConn {
    Server(UnbufferedServerConnection),
    Client(UnbufferedClientConnection),
}

struct TlsSession {
    conn_id: u64,
    role: TlsRole,
    conn: TlsConn,
    authed: Option<AuthedPeer>,
    rx_cipher: Vec<u8>,
    tx_cipher: VecDeque<u8>,
    rx_plain: Vec<u8>,
    tx_plain: VecDeque<Vec<u8>>,
    admin_req_sent: bool,
    closing: bool,
    close_after_tx: bool,
}

impl TlsSession {
    fn new_server(conn_id: u64, role: TlsRole, cfg: Arc<ServerConfig>) -> Option<Self> {
        let conn = UnbufferedServerConnection::new(cfg).ok()?;
        Some(Self {
            conn_id,
            role,
            conn: TlsConn::Server(conn),
            authed: None,
            rx_cipher: Vec::new(),
            tx_cipher: VecDeque::new(),
            rx_plain: Vec::new(),
            tx_plain: VecDeque::new(),
            admin_req_sent: false,
            closing: false,
            close_after_tx: false,
        })
    }

    fn new_client(conn_id: u64, remote_node: u64, cfg: Arc<ClientConfig>) -> Option<Self> {
        let dns = node_dns_name(remote_node)?;
        let server_name = ServerName::try_from(dns).ok()?.to_owned();
        let conn = UnbufferedClientConnection::new(cfg, server_name).ok()?;
        Some(Self {
            conn_id,
            role: TlsRole::ClientPeer { remote_node },
            conn: TlsConn::Client(conn),
            authed: None,
            rx_cipher: Vec::new(),
            tx_cipher: VecDeque::new(),
            rx_plain: Vec::new(),
            tx_plain: VecDeque::new(),
            admin_req_sent: false,
            closing: false,
            close_after_tx: false,
        })
    }

    /// Authenticate peer X.509 certificate strictly against the expected SAN for `self.role`.
    fn verify_peer_identity(&mut self, self_node_id: u64) -> bool {
        if self.authed.is_some() {
            return true;
        }
        match self.role {
            TlsRole::ClientPeer { remote_node } => {
                // Client already verified server SAN `node-{remote_node}.alakir.internal` during handshake.
                self.authed = Some(AuthedPeer::Node(remote_node));
                true
            }
            TlsRole::ServerPeer => {
                let TlsConn::Server(ref s) = self.conn else {
                    return false;
                };
                let Some(certs) = s.peer_certificates() else {
                    return false;
                };
                let Some(leaf) = certs.first() else {
                    return false;
                };
                for cand in 1..=3u64 {
                    if cand == self_node_id {
                        continue;
                    }
                    if let Some(dns) = node_dns_name(cand)
                        && cert_matches_dns_name(leaf.as_ref(), CA_DER, dns)
                    {
                        self.authed = Some(AuthedPeer::Node(cand));
                        return true;
                    }
                }
                false
            }
            TlsRole::ServerAdmin => {
                let TlsConn::Server(ref s) = self.conn else {
                    return false;
                };
                let Some(certs) = s.peer_certificates() else {
                    return false;
                };
                let Some(leaf) = certs.first() else {
                    return false;
                };
                if cert_matches_dns_name(leaf.as_ref(), CA_DER, "admin.alakir.internal") {
                    self.authed = Some(AuthedPeer::Admin);
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Step the sans-IO `rustls` state machine, pumping encrypted records into `tx_cipher`
    /// and decrypted plaintext into `rx_plain`.
    fn drive(&mut self, self_node_id: u64, scratch: &mut [u8; 4096]) {
        for _ in 0..16 {
            if self.closing {
                return;
            }
            let authed = self.authed.is_some();
            let step = match &mut self.conn {
                TlsConn::Server(s) => step_tls_records(
                    s.process_tls_records(&mut self.rx_cipher),
                    authed,
                    &mut self.tx_cipher,
                    &mut self.rx_plain,
                    &mut self.tx_plain,
                    scratch,
                ),
                TlsConn::Client(c) => step_tls_records(
                    c.process_tls_records(&mut self.rx_cipher),
                    authed,
                    &mut self.tx_cipher,
                    &mut self.rx_plain,
                    &mut self.tx_plain,
                    scratch,
                ),
            };
            if step.discard > 0 {
                self.rx_cipher.drain(..step.discard);
            }
            if step.close {
                self.rx_plain.clear();
                self.closing = true;
                return;
            }
            if step.verify_peer && !self.verify_peer_identity(self_node_id) {
                uprintln!("{TAG}: rejected peer with unauthorized certificate SAN");
                self.rx_plain.clear();
                self.closing = true;
                return;
            }
            if !step.progressed || step.stop {
                break;
            }
        }
    }
}

struct StepOutcome {
    discard: usize,
    progressed: bool,
    stop: bool,
    close: bool,
    verify_peer: bool,
}

fn step_tls_records<Data>(
    status: UnbufferedStatus<'_, '_, Data>,
    authed: bool,
    tx_cipher: &mut VecDeque<u8>,
    rx_plain: &mut Vec<u8>,
    tx_plain: &mut VecDeque<Vec<u8>>,
    scratch: &mut [u8; 4096],
) -> StepOutcome {
    let UnbufferedStatus { discard, state } = status;
    let mut out = StepOutcome {
        discard,
        progressed: discard > 0,
        stop: false,
        close: false,
        verify_peer: false,
    };
    match state {
        Ok(ConnectionState::EncodeTlsData(mut enc)) => {
            if tx_cipher.len() + 2048 > MAX_CIPHER_BUF {
                out.stop = true;
            } else if let Ok(n) = enc.encode(scratch) {
                tx_cipher.extend(&scratch[..n]);
                out.progressed = true;
            } else {
                out.close = true;
                out.stop = true;
            }
        }
        Ok(ConnectionState::TransmitTlsData(mut tx)) => {
            if authed
                && let Some(mut app) = tx.may_encrypt_app_data()
                && let Some(front) = tx_plain.front()
                && tx_cipher.len() + front.len() + 64 <= MAX_CIPHER_BUF
                && let Ok(n) = app.encrypt(front, scratch)
            {
                tx_cipher.extend(&scratch[..n]);
                let _ = tx_plain.pop_front();
                out.progressed = true;
            }
            tx.done();
            out.progressed = true;
        }
        Ok(ConnectionState::ReadTraffic(mut rd)) => {
            if !authed {
                out.verify_peer = true;
            }
            while let Some(res) = rd.next_record() {
                match res {
                    Ok(rec) => {
                        if rx_plain.len() + rec.payload.len() > MAX_PLAIN_BUF {
                            out.close = true;
                            out.stop = true;
                            break;
                        }
                        rx_plain.extend_from_slice(rec.payload);
                        out.progressed = true;
                    }
                    Err(_) => {
                        out.close = true;
                        out.stop = true;
                        break;
                    }
                }
            }
        }
        Ok(ConnectionState::WriteTraffic(mut wt)) => {
            if !authed {
                // Verify peer SAN after dropping `wt`, then loop to encrypt `tx_plain`.
                out.verify_peer = true;
                out.progressed = true;
            } else if let Some(front) = tx_plain.front() {
                if tx_cipher.len() + front.len() + 64 > MAX_CIPHER_BUF {
                    out.stop = true;
                } else {
                    match wt.encrypt(front, scratch) {
                        Ok(n) => {
                            tx_cipher.extend(&scratch[..n]);
                            let _ = tx_plain.pop_front();
                            out.progressed = true;
                        }
                        Err(EncryptError::InsufficientSize(_)) => {
                            out.stop = true;
                        }
                        Err(_) => {
                            out.close = true;
                            out.stop = true;
                        }
                    }
                }
            } else {
                out.stop = true;
            }
        }
        Ok(ConnectionState::BlockedHandshake) => {
            out.stop = true;
        }
        Ok(ConnectionState::Closed) | Err(_) => {
            out.close = true;
            out.stop = true;
        }
        Ok(_) => {
            out.stop = true;
        }
    }
    out
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_valid_path_byte(b: u8) -> bool {
    (0x21..=0x7E).contains(&b)
}

fn parse_admin_http(req: &[u8]) -> Option<(&[u8], &[u8])> {
    let crlf = req.windows(2).position(|w| w == b"\r\n")?;
    let first_line = &req[..crlf];
    let mut parts = first_line.split(|&b| b == b' ');
    let method = parts.next()?;
    let path = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some()
        || method.is_empty()
        || path.is_empty()
        || !method.iter().all(|&b| is_http_token_byte(b))
        || path[0] != b'/'
        || !path.iter().all(|&b| is_valid_path_byte(b))
        || (version != b"HTTP/1.1" && version != b"HTTP/1.0")
    {
        return None;
    }
    Some((method, path))
}

const fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

fn format_http_response(status: u16, body: &[u8]) -> Vec<u8> {
    let mut hdr = FmtBuf::<256>::new();
    let _ = write!(
        hdr,
        "HTTP/1.1 {} {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        reason_phrase(status),
        body.len()
    );
    let mut out = Vec::with_capacity(hdr.as_bytes().len() + body.len());
    out.extend_from_slice(hdr.as_bytes());
    out.extend_from_slice(body);
    out
}

fn run() -> Result<(), SysError> {
    // Full 32-slot zero-MMIO self-check, empty slots 4..32 check, + DMA/Root denial checks.
    for slot in 0..(MAX_CAPS as u64) {
        user::expect_err(
            user::map_mmio(CapSlot(slot), VirtAddr(0x0050_0000)),
            SysError::Perm,
            TAG,
            "map_mmio",
        )?;
        if slot >= 4 {
            user::expect_err(
                user::map_shared(CapSlot(slot), VirtAddr(0x0320_0000)),
                SysError::Perm,
                TAG,
                "empty slot map_shared",
            )?;
            user::expect_err(
                user::ipc_call(CapSlot(slot), [0; 4]),
                SysError::Perm,
                TAG,
                "empty slot ipc_call",
            )?;
        }
    }
    user::expect_err(
        user::alloc_dma(1, VirtAddr(0x0070_0000)),
        SysError::Perm,
        TAG,
        "alloc_dma",
    )?;
    user::expect_err(user::spawn(ElfId::Init, 0), SysError::Perm, TAG, "spawn")?;
    user::expect_err(
        user::new_shared(1, CapSlot(5)),
        SysError::Perm,
        TAG,
        "new_shared",
    )?;

    let shm_net = user::map_shared(TLSD_CAP_SHM_NET, SHM_NET_VA)?;
    if shm_net.len() < core::mem::size_of::<NetTlsChannel>() {
        return Err(SysError::InvalidArg);
    }
    let net_chan = shm_net.as_ptr().cast::<NetTlsChannel>();
    let mut net_sq = unsafe { Consumer::new(&raw const (*net_chan).sq) };
    let mut net_cq = unsafe { Producer::new(&raw const (*net_chan).cq) };

    let shm_wasm = user::map_shared(TLSD_CAP_SHM_WASM, SHM_WASM_VA)?;
    if shm_wasm.len() < core::mem::size_of::<NetWasmChannel>() {
        return Err(SysError::InvalidArg);
    }
    let wasm_chan = shm_wasm.as_ptr().cast::<NetWasmChannel>();
    let mut wasm_sq = unsafe { Producer::new(&raw const (*wasm_chan).sq) };
    let mut wasm_cq = unsafe { Consumer::new(&raw const (*wasm_chan).cq) };

    let mut self_node_id = 1u64;
    let mut srv_cfg: Option<Arc<ServerConfig>> = None;
    let mut cli_cfg: Option<Arc<ClientConfig>> = None;
    let mut sessions: [Option<TlsSession>; MAX_TLS_SESSIONS] = [const { None }; MAX_TLS_SESSIONS];
    let mut scratch = [0u8; 4096];

    uprintln!("{TAG}: rustls 0.23 TLS 1.3 mTLS ready in ring 3 (zero MMIO, zero DMA, zero #blk)");

    loop {
        let mut did_work = false;
        let mut notify_wasm = false;
        let now_ms = user::clock_ms();
        set_uptime_secs(now_ms / 1000);

        // 1. Drain inbound TCP events & ciphertext from `netd` (`SHM_NET_TLS`).
        for _ in 0..TLS_RING_CAP {
            let rec = match net_sq.try_pop() {
                Ok(Some(r)) => r,
                Ok(None) => break,
                Err(_) => {
                    uprintln!("{TAG}: FAIL netd TLS SQ ring corrupt -- exiting loudly");
                    return Err(SysError::Fault);
                }
            };
            did_work = true;

            match rec.op {
                TLS_NET_CLUSTER_CFG => {
                    self_node_id = rec.conn_id.clamp(1, 3);
                    let cluster_size = (rec.arg as u8).clamp(1, 3);
                    let (cert_der, key_der) = node_identity(self_node_id);

                    // Mix node key, node id, cluster size, and uptime into ChaCha20 CSPRNG.
                    let mut h = Sha256::new();
                    h.update(b"ALAKIR-TLSD-RNG-V1");
                    h.update(self_node_id.to_le_bytes());
                    h.update([cluster_size]);
                    h.update(now_ms.to_le_bytes());
                    h.update(key_der);
                    let mut seed = [0u8; 32];
                    seed.copy_from_slice(&h.finalize());
                    seed_rng(seed);

                    srv_cfg = Some(
                        build_mtls_server_config(CA_DER, cert_der, key_der)
                            .map_err(|_| SysError::Fault)?,
                    );
                    cli_cfg = Some(
                        build_mtls_client_config(CA_DER, cert_der, key_der)
                            .map_err(|_| SysError::Fault)?,
                    );

                    // Forward ClusterCfg over authenticated `SHM_TLS_WASM` to `core-raft`.
                    let mut sqe = NetSqe {
                        req_id: 0,
                        len: 0,
                        _pad: 0,
                        data: [0; NET_PAYLOAD_BYTES],
                    };
                    if let Some(n) = encode_cluster_cfg(&mut sqe.data, self_node_id, cluster_size) {
                        sqe.len = n as u32;
                        match wasm_sq.try_push(sqe) {
                            Ok(()) => notify_wasm = true,
                            Err(RingErr::Full) => {}
                            Err(RingErr::CorruptPeer) => {
                                uprintln!("{TAG}: FAIL wasm-sys SQ ring corrupt");
                                return Err(SysError::Fault);
                            }
                        }
                    }
                    uprintln!(
                        "{TAG}: mTLS PKI loaded (node-{self_node_id}.alakir.internal, cluster={cluster_size})"
                    );
                }
                TLS_NET_OPEN_SERVER_PEER | TLS_NET_OPEN_SERVER_ADMIN => {
                    let role = if rec.op == TLS_NET_OPEN_SERVER_PEER {
                        TlsRole::ServerPeer
                    } else {
                        TlsRole::ServerAdmin
                    };
                    // Drop any stale slot with same conn_id.
                    for s in &mut sessions {
                        if s.as_ref().is_some_and(|x| x.conn_id == rec.conn_id) {
                            *s = None;
                        }
                    }
                    let placed = if let Some(cfg) = srv_cfg.clone()
                        && let Some(dst) = sessions.iter_mut().find(|s| s.is_none())
                        && let Some(sess) = TlsSession::new_server(rec.conn_id, role, cfg)
                    {
                        *dst = Some(sess);
                        true
                    } else {
                        false
                    };
                    if !placed {
                        let _ = net_cq.try_push(TlsNetRec {
                            conn_id: rec.conn_id,
                            op: TLS_NET_CLOSE,
                            arg: 0,
                            len: 0,
                            _pad: 0,
                            data: [0; TLS_CHUNK_BYTES],
                        });
                    }
                }
                TLS_NET_OPEN_CLIENT_PEER => {
                    let remote_node = rec.arg as u64;
                    for s in &mut sessions {
                        if s.as_ref().is_some_and(|x| x.conn_id == rec.conn_id) {
                            *s = None;
                        }
                    }
                    let placed = if let Some(cfg) = cli_cfg.clone()
                        && let Some(dst) = sessions.iter_mut().find(|s| s.is_none())
                        && let Some(mut sess) =
                            TlsSession::new_client(rec.conn_id, remote_node, cfg)
                    {
                        sess.drive(self_node_id, &mut scratch);
                        *dst = Some(sess);
                        true
                    } else {
                        false
                    };
                    if !placed {
                        let _ = net_cq.try_push(TlsNetRec {
                            conn_id: rec.conn_id,
                            op: TLS_NET_CLOSE,
                            arg: 0,
                            len: 0,
                            _pad: 0,
                            data: [0; TLS_CHUNK_BYTES],
                        });
                    }
                }
                TLS_NET_RX_DATA => {
                    let len = (rec.len as usize).min(TLS_CHUNK_BYTES);
                    if let Some(sess) = sessions
                        .iter_mut()
                        .flatten()
                        .find(|s| s.conn_id == rec.conn_id)
                    {
                        if sess.rx_cipher.len() + len > MAX_CIPHER_BUF {
                            sess.closing = true;
                        } else {
                            sess.rx_cipher.extend_from_slice(&rec.data[..len]);
                            sess.drive(self_node_id, &mut scratch);
                        }
                    }
                }
                TLS_NET_CLOSED => {
                    for s in &mut sessions {
                        if s.as_ref().is_some_and(|x| x.conn_id == rec.conn_id) {
                            *s = None;
                        }
                    }
                }
                _ => {}
            }
        }

        // 2. Drain outbound Raft peer RPCs (`status == 0`) & admin HTTP replies from `wasm-sys`.
        for _ in 0..NET_RING_CAP {
            let cqe = match wasm_cq.try_pop() {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(_) => {
                    uprintln!("{TAG}: FAIL wasm-sys TLS CQ ring corrupt -- exiting loudly");
                    return Err(SysError::Fault);
                }
            };
            did_work = true;
            let plen = (cqe.len as usize).min(NET_PAYLOAD_BYTES);

            if cqe.status == 0 {
                // Outbound Raft peer RPC: encrypt into established `ClientPeer` session for `to_node`.
                let to_node = cqe.req_id;
                if plen <= MAX_PEER_MSG_LEN
                    && let Some(sess) = sessions.iter_mut().flatten().find(|s| {
                        !s.closing
                            && matches!(s.role, TlsRole::ClientPeer { remote_node } if remote_node == to_node)
                    })
                    && sess.tx_plain.len() < MAX_TX_PLAIN_QUEUE
                {
                    let mut frame = Vec::with_capacity(PEER_FRAME_HDR + plen);
                    frame.push(b'A');
                    frame.push(b'R');
                    frame.extend_from_slice(&(plen as u16).to_le_bytes());
                    frame.extend_from_slice(&cqe.data[..plen]);
                    sess.tx_plain.push_back(frame);
                    sess.drive(self_node_id, &mut scratch);
                }
            } else {
                // Authenticated admin HTTP response: format HTTP/1.1, encrypt, then close session.
                let body_len = plen.min(MAX_HTTP_BODY_LEN);
                if let Some(sess) = sessions
                    .iter_mut()
                    .flatten()
                    .find(|s| s.conn_id == cqe.req_id && s.role == TlsRole::ServerAdmin)
                {
                    let http = format_http_response(cqe.status, &cqe.data[..body_len]);
                    sess.tx_plain.push_back(http);
                    sess.close_after_tx = true;
                    sess.drive(self_node_id, &mut scratch);
                }
            }
        }

        // 3. Drive sessions, dispatch decrypted plaintext to `wasm-sys`, and flush ciphertext to `netd`.
        for slot in &mut sessions {
            let Some(sess) = slot.as_mut() else {
                continue;
            };
            sess.drive(self_node_id, &mut scratch);

            // Process decrypted application plaintext.
            if !sess.closing && !sess.rx_plain.is_empty() {
                match sess.authed {
                    Some(AuthedPeer::Node(from_node)) => {
                        while sess.rx_plain.len() >= PEER_FRAME_HDR {
                            if sess.rx_plain[0] != b'A' || sess.rx_plain[1] != b'R' {
                                sess.closing = true;
                                break;
                            }
                            let plen =
                                u16::from_le_bytes([sess.rx_plain[2], sess.rx_plain[3]]) as usize;
                            if plen > MAX_PEER_MSG_LEN {
                                sess.closing = true;
                                break;
                            }
                            let total = PEER_FRAME_HDR + plen;
                            if sess.rx_plain.len() < total {
                                break;
                            }
                            let mut sqe = NetSqe {
                                req_id: 0,
                                len: 0,
                                _pad: 0,
                                data: [0; NET_PAYLOAD_BYTES],
                            };
                            if let Some(n) = encode_peer_msg(
                                &mut sqe.data,
                                from_node,
                                &sess.rx_plain[PEER_FRAME_HDR..total],
                            ) {
                                sqe.len = n as u32;
                                match wasm_sq.try_push(sqe) {
                                    Ok(()) => notify_wasm = true,
                                    Err(RingErr::Full) => {} // Raft retries dropped RPCs.
                                    Err(RingErr::CorruptPeer) => {
                                        uprintln!("{TAG}: FAIL wasm-sys SQ ring corrupt");
                                        return Err(SysError::Fault);
                                    }
                                }
                            }
                            sess.rx_plain.drain(..total);
                            did_work = true;
                        }
                    }
                    Some(AuthedPeer::Admin) => {
                        if !sess.admin_req_sent && find_header_end(&sess.rx_plain).is_some() {
                            sess.admin_req_sent = true;
                            if let Some((method, path)) = parse_admin_http(&sess.rx_plain) {
                                let mut sqe = NetSqe {
                                    req_id: sess.conn_id,
                                    len: 0,
                                    _pad: 0,
                                    data: [0; NET_PAYLOAD_BYTES],
                                };
                                if let Some(n) = encode_http_wire(&mut sqe.data, method, path) {
                                    sqe.len = n as u32;
                                    match wasm_sq.try_push(sqe) {
                                        Ok(()) => notify_wasm = true,
                                        Err(RingErr::Full) => {
                                            sess.tx_plain.push_back(format_http_response(
                                                503,
                                                b"busy\n",
                                            ));
                                            sess.close_after_tx = true;
                                        }
                                        Err(RingErr::CorruptPeer) => {
                                            return Err(SysError::Fault);
                                        }
                                    }
                                } else {
                                    sess.tx_plain
                                        .push_back(format_http_response(400, b"bad request\n"));
                                    sess.close_after_tx = true;
                                }
                            } else {
                                sess.tx_plain
                                    .push_back(format_http_response(400, b"bad request\n"));
                                sess.close_after_tx = true;
                            }
                            sess.rx_plain.clear();
                            sess.drive(self_node_id, &mut scratch);
                            did_work = true;
                        } else if !sess.admin_req_sent && sess.rx_plain.len() > 2048 {
                            sess.closing = true;
                        }
                    }
                    None => {}
                }
            }

            // Flush encrypted ciphertext chunks to `netd` (`SHM_NET_TLS` CQ).
            while !sess.tx_cipher.is_empty() {
                let take = sess.tx_cipher.len().min(TLS_CHUNK_BYTES);
                let mut rec = TlsNetRec {
                    conn_id: sess.conn_id,
                    op: TLS_NET_TX_DATA,
                    arg: 0,
                    len: take as u32,
                    _pad: 0,
                    data: [0; TLS_CHUNK_BYTES],
                };
                for i in 0..take {
                    rec.data[i] = sess.tx_cipher[i];
                }
                match net_cq.try_push(rec) {
                    Ok(()) => {
                        for _ in 0..take {
                            let _ = sess.tx_cipher.pop_front();
                        }
                        did_work = true;
                    }
                    Err(RingErr::Full) => break,
                    Err(RingErr::CorruptPeer) => {
                        uprintln!("{TAG}: FAIL netd TLS CQ ring corrupt -- exiting loudly");
                        return Err(SysError::Fault);
                    }
                }
            }

            // Once admin response (or TLS error) has flushed all ciphertext, tell `netd` to close.
            let done_closing = (sess.closing || (sess.close_after_tx && sess.tx_plain.is_empty()))
                && sess.tx_cipher.is_empty();
            if done_closing {
                let close_rec = TlsNetRec {
                    conn_id: sess.conn_id,
                    op: TLS_NET_CLOSE,
                    arg: 0,
                    len: 0,
                    _pad: 0,
                    data: [0; TLS_CHUNK_BYTES],
                };
                if net_cq.try_push(close_rec).is_ok() {
                    *slot = None;
                    did_work = true;
                }
            }
        }

        if notify_wasm && let Err(e) = user::notify(TLSD_CAP_WASM_EP) {
            uprintln!("{TAG}: FAIL wasm-sys notify error {e} -- exiting loudly");
            return Err(e);
        }

        // Sleep in `ipc_recv` only when idle and no pending ciphertext awaits `net_cq` room.
        let has_pending_tx = sessions
            .iter()
            .flatten()
            .any(|s| !s.tx_cipher.is_empty() || s.closing || s.close_after_tx);
        if !did_work {
            if has_pending_tx {
                user::yield_now();
                continue;
            }
            let (badge, words) = user::ipc_recv(TLSD_CAP_EP)?;
            if badge == NOTIFY_BADGE {
                let _mask = words[0] & (NETD_TLSD_BADGE.0 | WASM_TLSD_BADGE.0);
            } else {
                let _ = user::ipc_reply([SysError::Perm.to_raw() as u64, 0, 0, 0]);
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
