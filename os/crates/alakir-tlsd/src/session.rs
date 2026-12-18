//! TLS 1.3 sans-IO session state machine, PKI identity lookup, HTTP/1.1 admin & S3 SigV4
//! framing, and `net_cq` / `wasm_sq` outbound queue helpers for `alakir-tlsd`.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::sync::Arc;
use alloc::vec::Vec;

use alakir_os_abi::{
    FmtBuf, HttpRespParse, MAX_EGRESS_BODY_LEN, encode_egress_done, find_http_header_end,
    parse_http_response, write_http_response_head,
};
use alakir_ring::{
    NetSqProducer, Producer, RingErr, TLS_RING_CAP, TlsNetRec,
};
use alakir_syscall::{SysError, uprintln};
use alakir_tls_crypto::sigv4::{SigV4Params, format_amz_datetime, sign_request};
use alakir_tls_crypto::{cert_matches_dns_name, current_unix_secs};
use rustls::client::UnbufferedClientConnection;
use rustls::server::UnbufferedServerConnection;
use rustls::unbuffered::{ConnectionState, EncryptError, UnbufferedStatus};
use rustls::{ClientConfig, ServerConfig};
use rustls_pki_types::ServerName;

use crate::TAG;

pub(crate) const MAX_TLS_SESSIONS: usize = 16;
pub(crate) const MAX_ADMIN_SESSIONS: usize = 2; // Cap admin slots so admin traffic can never starve :9000 Raft peers
pub(crate) const MAX_CIPHER_BUF: usize = 36 * 1024; // >= 2x RFC 8446 max record (16,645 B) + headroom
pub(crate) const MAX_PLAIN_BUF: usize = 16 * 1024;
pub(crate) const MAX_EGRESS_PLAIN_BUF: usize = 28 * 1024; // Fits 24 KiB S3 response body + headers
pub(crate) const MAX_TLS_TX_PLAIN_CHUNK: usize = 3800; // Always fits inside 4 KiB rustls scratch + AEAD tag
pub(crate) const MAX_ADMIN_HEADER_BYTES: usize = 2048;
/// Initial pre-header `rx_plain` cap for `ServerAdmin`: fits 1 full 16 KiB TLS 1.3 record + headers
/// before headers are parsed, preventing pre-header memory amplification on the 4 MiB `tlsd` heap.
pub(crate) const INITIAL_ADMIN_PLAIN_CAP: usize = 18 * 1024;
pub(crate) const MAX_TX_PLAIN_QUEUE: usize = 8;
pub(crate) const HANDSHAKE_TIMEOUT_MS: u64 = 5_000;
pub(crate) const ADMIN_REQ_TIMEOUT_MS: u64 = 10_000;
pub(crate) const ADMIN_DEPLOY_SESSION_TIMEOUT_MS: u64 = 40_000;
pub(crate) const EGRESS_TIMEOUT_MS: u64 = 3_500;
pub(crate) const PEER_FRAME_HDR: usize = 4; // [b'A', b'R', len_lo, len_hi] (sender authenticated via X.509 SAN!)

// S3 SigV4 credentials live strictly inside Ring-3 `tlsd` (zero S3 secrets in `netd`/`wasm-sys`/Wasm).
pub(crate) const S3_HOST_SNI: &str = "s3.alakir.internal";
const S3_REGION: &str = "us-east-1";
const S3_ACCESS_KEY: &str = "AKIAALAKIRTEST000001";
const S3_SECRET_KEY: &str = "alakir-dev-s3-secret-key-0000000000000000";

pub(crate) static CA_DER: &[u8] = include_bytes!(env!("ALAKIR_CA_DER"));
static NODE1_DER: &[u8] = include_bytes!(env!("ALAKIR_NODE1_DER"));
static NODE1_KEY_DER: &[u8] = include_bytes!(env!("ALAKIR_NODE1_KEY_DER"));
static NODE2_DER: &[u8] = include_bytes!(env!("ALAKIR_NODE2_DER"));
static NODE2_KEY_DER: &[u8] = include_bytes!(env!("ALAKIR_NODE2_KEY_DER"));
static NODE3_DER: &[u8] = include_bytes!(env!("ALAKIR_NODE3_DER"));
static NODE3_KEY_DER: &[u8] = include_bytes!(env!("ALAKIR_NODE3_KEY_DER"));

pub(crate) fn node_identity(node_id: u64) -> Option<(&'static [u8], &'static [u8])> {
    match node_id {
        1 => Some((NODE1_DER, NODE1_KEY_DER)),
        2 => Some((NODE2_DER, NODE2_KEY_DER)),
        3 => Some((NODE3_DER, NODE3_KEY_DER)),
        _ => None,
    }
}

pub(crate) fn node_dns_name(node_id: u64) -> Option<&'static str> {
    match node_id {
        1 => Some("node-1.alakir.internal"),
        2 => Some("node-2.alakir.internal"),
        3 => Some("node-3.alakir.internal"),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TlsRole {
    ServerPeer,
    ClientPeer { remote_node: u64 },
    ServerAdmin,
    ClientEgress { host_io_id: u64 },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthedPeer {
    Node(u64),
    Admin,
    Egress,
}

pub(crate) enum TlsConn {
    Server(UnbufferedServerConnection),
    Client(UnbufferedClientConnection),
}

pub(crate) struct TlsSession {
    pub(crate) conn_id: u64,
    pub(crate) role: TlsRole,
    pub(crate) conn: TlsConn,
    pub(crate) authed: Option<AuthedPeer>,
    pub(crate) awaiting_tcp: bool,
    pub(crate) created_ms: u64,
    pub(crate) rx_cipher: Vec<u8>,
    pub(crate) tx_cipher: VecDeque<u8>,
    pub(crate) rx_plain: Vec<u8>,
    pub(crate) rx_plain_cap: usize,
    pub(crate) tx_plain: VecDeque<Vec<u8>>,
    pub(crate) admin_headers_checked: bool,
    pub(crate) admin_req_sent: bool,
    pub(crate) egress_replied: bool,
    pub(crate) peer_closed: bool,
    pub(crate) close_notify_sent: bool,
    pub(crate) closing: bool,
    pub(crate) close_after_tx: bool,
}

impl TlsSession {
    fn new_base(
        conn_id: u64,
        role: TlsRole,
        conn: TlsConn,
        awaiting_tcp: bool,
        rx_plain_cap: usize,
        tx_plain: VecDeque<Vec<u8>>,
        now_ms: u64,
    ) -> Self {
        Self {
            conn_id,
            role,
            conn,
            authed: None,
            awaiting_tcp,
            created_ms: now_ms,
            rx_cipher: Vec::new(),
            tx_cipher: VecDeque::new(),
            rx_plain: Vec::new(),
            rx_plain_cap,
            tx_plain,
            admin_headers_checked: false,
            admin_req_sent: false,
            egress_replied: false,
            peer_closed: false,
            close_notify_sent: false,
            closing: false,
            close_after_tx: false,
        }
    }

    pub(crate) fn new_server(
        conn_id: u64,
        role: TlsRole,
        cfg: Arc<ServerConfig>,
        now_ms: u64,
    ) -> Option<Self> {
        let conn = UnbufferedServerConnection::new(cfg).ok()?;
        let rx_cap = if role == TlsRole::ServerAdmin {
            INITIAL_ADMIN_PLAIN_CAP
        } else {
            MAX_PLAIN_BUF
        };
        Some(Self::new_base(
            conn_id,
            role,
            TlsConn::Server(conn),
            false,
            rx_cap,
            VecDeque::new(),
            now_ms,
        ))
    }

    pub(crate) fn new_client_peer(
        conn_id: u64,
        remote_node: u64,
        cfg: Arc<ClientConfig>,
        now_ms: u64,
    ) -> Option<Self> {
        let dns = node_dns_name(remote_node)?;
        let server_name = ServerName::try_from(dns).ok()?.to_owned();
        let conn = UnbufferedClientConnection::new(cfg, server_name).ok()?;
        Some(Self::new_base(
            conn_id,
            TlsRole::ClientPeer { remote_node },
            TlsConn::Client(conn),
            false,
            MAX_PLAIN_BUF,
            VecDeque::new(),
            now_ms,
        ))
    }

    pub(crate) fn new_client_egress(
        conn_id: u64,
        host_io_id: u64,
        sni: &str,
        cfg: Arc<ClientConfig>,
        http_req: Vec<u8>,
        now_ms: u64,
    ) -> Option<Self> {
        let server_name = ServerName::try_from(sni).ok()?.to_owned();
        let conn = UnbufferedClientConnection::new(cfg, server_name).ok()?;
        let mut tx_plain = VecDeque::new();
        for chunk in http_req.chunks(MAX_TLS_TX_PLAIN_CHUNK) {
            tx_plain.push_back(chunk.to_vec());
        }
        Some(Self::new_base(
            conn_id,
            TlsRole::ClientEgress { host_io_id },
            TlsConn::Client(conn),
            true,
            MAX_EGRESS_PLAIN_BUF,
            tx_plain,
            now_ms,
        ))
    }

    /// Queue an HTTP/1.1 admin response (chunked into <=3800 B TLS records) and mark for close.
    pub(crate) fn queue_admin_reply(&mut self, status: u16, body: &[u8]) {
        let resp = format_http_response(status, body);
        for chunk in resp.chunks(MAX_TLS_TX_PLAIN_CHUNK) {
            self.tx_plain.push_back(chunk.to_vec());
        }
        self.close_after_tx = true;
    }

    /// Reject an incoming `:8443` admin request immediately, releasing `rx_plain` and driving TLS.
    pub(crate) fn reject_admin_request(
        &mut self,
        status: u16,
        body: &[u8],
        self_node_id: u64,
        scratch: &mut [u8; 4096],
    ) {
        self.admin_req_sent = true;
        self.rx_plain_cap = 0;
        self.queue_admin_reply(status, body);
        self.rx_plain = Vec::new();
        self.drive(self_node_id, scratch);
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
            TlsRole::ClientEgress { .. } => {
                // Client already verified server SAN (`s3.alakir.internal`) against Cluster CA.
                self.authed = Some(AuthedPeer::Egress);
                true
            }
            TlsRole::ServerPeer => {
                let TlsConn::Server(ref s) = self.conn else {
                    return false;
                };
                let Some(leaf) = s.peer_certificates().and_then(|c| c.first()) else {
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
                let Some(leaf) = s.peer_certificates().and_then(|c| c.first()) else {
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

    /// Step the sans-IO `rustls` state machine. Checks `tx_cipher` headroom BEFORE calling
    /// `process_tls_records` so `EncodeTlsData` is never dropped unencoded (rustls 0.23 invariant).
    pub(crate) fn drive(&mut self, self_node_id: u64, scratch: &mut [u8; 4096]) {
        if self.awaiting_tcp {
            return;
        }
        for _ in 0..16 {
            if self.closing {
                return;
            }
            if self.tx_cipher.len() + scratch.len() > MAX_CIPHER_BUF {
                return;
            }
            let authed = self.authed.is_some();
            let max_plain_buf = self.rx_plain_cap;
            let want_close_notify = self.close_after_tx
                && self.tx_plain.is_empty()
                && !self.close_notify_sent
                && authed;
            let step = match &mut self.conn {
                TlsConn::Server(s) => step_tls_records(
                    s.process_tls_records(&mut self.rx_cipher),
                    authed,
                    want_close_notify,
                    max_plain_buf,
                    &mut self.tx_cipher,
                    &mut self.rx_plain,
                    &mut self.tx_plain,
                    scratch,
                ),
                TlsConn::Client(c) => step_tls_records(
                    c.process_tls_records(&mut self.rx_cipher),
                    authed,
                    want_close_notify,
                    max_plain_buf,
                    &mut self.tx_cipher,
                    &mut self.rx_plain,
                    &mut self.tx_plain,
                    scratch,
                ),
            };
            if step.discard > 0 {
                self.rx_cipher.drain(..step.discard);
            }
            if step.sent_close_notify {
                self.close_notify_sent = true;
            }
            if step.peer_closed {
                self.peer_closed = true;
                if matches!(self.role, TlsRole::ServerPeer | TlsRole::ClientPeer { .. }) {
                    self.closing = true;
                    return;
                }
            }
            if step.close {
                if !matches!(self.role, TlsRole::ClientEgress { .. }) {
                    self.rx_plain.clear();
                }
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
            // Pause `ServerAdmin` decryption as soon as HTTP headers are complete so step 3 can
            // validate headers & raise `rx_plain_cap` (or reject early) before decrypting record 2+.
            if self.role == TlsRole::ServerAdmin
                && !self.admin_headers_checked
                && find_http_header_end(&self.rx_plain).is_some()
            {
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
    peer_closed: bool,
    verify_peer: bool,
    sent_close_notify: bool,
}

#[allow(clippy::too_many_arguments)]
fn step_tls_records<Data>(
    status: UnbufferedStatus<'_, '_, Data>,
    authed: bool,
    want_close_notify: bool,
    max_plain_buf: usize,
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
        peer_closed: false,
        verify_peer: false,
        sent_close_notify: false,
    };
    match state {
        Ok(ConnectionState::EncodeTlsData(mut enc)) => {
            // Caller already guaranteed `tx_cipher.len() + scratch.len() <= MAX_CIPHER_BUF`.
            if let Ok(n) = enc.encode(scratch) {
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
                        if rx_plain.len() + rec.payload.len() > max_plain_buf {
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
            } else if want_close_notify {
                if let Ok(n) = wt.queue_close_notify(scratch) {
                    tx_cipher.extend(&scratch[..n]);
                }
                out.sent_close_notify = true;
                out.stop = true;
            } else {
                out.stop = true;
            }
        }
        Ok(ConnectionState::BlockedHandshake) => {
            out.stop = true;
        }
        Ok(ConnectionState::PeerClosed) => {
            out.peer_closed = true;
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

/// Reject browser cross-site requests on `:8443` mTLS admin endpoints (CSRF defense-in-depth).
pub(crate) fn has_cross_site_browser_headers(head: &[u8]) -> bool {
    let Some(crlf) = head.windows(2).position(|w| w == b"\r\n") else {
        return true;
    };
    let mut rest = &head[crlf + 2..];
    while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
        let line = &rest[..pos];
        rest = &rest[pos + 2..];
        if line.is_empty() {
            break;
        }
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = &line[..colon];
            let val = line[colon + 1..].trim_ascii();
            if name.eq_ignore_ascii_case(b"origin") {
                return true;
            }
            if name.eq_ignore_ascii_case(b"sec-fetch-site") && !val.eq_ignore_ascii_case(b"none") {
                return true;
            }
        }
    }
    false
}

/// Parse `<a.b.c.d>:<port>` body for `POST /admin/egress/s3`.
pub(crate) fn parse_ipv4_port(body: &[u8]) -> Option<([u8; 4], u16)> {
    let s = core::str::from_utf8(body).ok()?.trim();
    let (ip_s, port_s) = s.split_once(':')?;
    let port = port_s.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    let mut octets = [0u8; 4];
    let mut parts = ip_s.split('.');
    for o in &mut octets {
        *o = parts.next()?.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some((octets, port))
}

/// Strict outbound HTTP/1.x response parser delegating to `alakir_os_abi::parse_http_response`.
/// Returns `Some((status, body))` when complete, or `Some((0, []))` on invalid/truncated/chunked/oversize.
pub(crate) fn try_parse_http_response(buf: &[u8], eof: bool) -> Option<(u16, Vec<u8>)> {
    match parse_http_response(buf, eof) {
        HttpRespParse::Incomplete => None,
        HttpRespParse::Complete { status, body } => Some((status, body.to_vec())),
        HttpRespParse::Invalid => Some((0, Vec::new())),
    }
}

/// Format an AWS Signature Version 4 signed HTTP/1.1 S3 request.
pub(crate) fn build_signed_s3_http_request(method: &str, path: &str, body: &[u8]) -> Vec<u8> {
    let (date_stamp, amz_date) = format_amz_datetime(current_unix_secs());
    let (uri, query) = match path.split_once('?') {
        Some((u, q)) => (u, q),
        None => (path, ""),
    };
    let sig = sign_request(&SigV4Params {
        method,
        canonical_uri: uri,
        canonical_query: query,
        host: S3_HOST_SNI,
        region: S3_REGION,
        service: "s3",
        access_key: S3_ACCESS_KEY,
        secret_key: S3_SECRET_KEY,
        date_stamp: &date_stamp,
        amz_date: &amz_date,
        payload: body,
    });
    let head = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {S3_HOST_SNI}\r\n\
         x-amz-date: {}\r\n\
         x-amz-content-sha256: {}\r\n\
         Authorization: {}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        sig.amz_date,
        sig.payload_sha256,
        sig.authorization,
        body.len()
    );
    let mut out = Vec::with_capacity(head.len() + body.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(body);
    out
}

pub(crate) fn format_http_response(status: u16, body: &[u8]) -> Vec<u8> {
    let mut hdr = FmtBuf::<256>::new();
    let _ = write_http_response_head(&mut hdr, status, body.len());
    let mut out = Vec::with_capacity(hdr.as_bytes().len() + body.len());
    out.extend_from_slice(hdr.as_bytes());
    if status != 204 && status != 304 {
        out.extend_from_slice(body);
    }
    out
}

pub(crate) fn push_egress_done(
    wasm_sq: &mut NetSqProducer,
    ipc_buf: &mut [u8],
    pending: &mut VecDeque<(u64, u16, Vec<u8>)>,
    notify_wasm: &mut bool,
    io_id: u64,
    status: u16,
    body: Vec<u8>,
) -> Result<(), SysError> {
    if !pending.is_empty() {
        if pending.len() < 16 {
            pending.push_back((io_id, status, body));
        }
        return Ok(());
    }
    let take = body.len().min(MAX_EGRESS_BODY_LEN);
    let encoded = encode_egress_done(ipc_buf, io_id, status, &body[..take]);
    let n = match encoded {
        Some(n) => n,
        None => encode_egress_done(ipc_buf, io_id, 0, b"").unwrap_or(0),
    };
    if n > 0 {
        match wasm_sq.try_send(0, &ipc_buf[..n]) {
            Ok(()) => *notify_wasm = true,
            Err(RingErr::Full) => {
                if pending.len() < 16 {
                    pending.push_back((io_id, status, body));
                }
            }
            Err(RingErr::TooLarge) => {
                // Fail-closed synthetic status=0 completion always fits inline.
                if let Some(en) = encode_egress_done(ipc_buf, io_id, 0, b"") {
                    match wasm_sq.try_send(0, &ipc_buf[..en]) {
                        Ok(()) => *notify_wasm = true,
                        Err(RingErr::Full) if pending.len() < 16 => {
                            pending.push_back((io_id, 0, Vec::new()));
                        }
                        Err(RingErr::CorruptPeer) => return Err(SysError::Fault),
                        Err(_) => {}
                    }
                }
            }
            Err(RingErr::CorruptPeer) => return Err(SysError::Fault),
        }
    }
    Ok(())
}

pub(crate) fn push_net_cq_or_queue(
    net_cq: &mut Producer<TlsNetRec, TLS_RING_CAP>,
    pending: &mut VecDeque<TlsNetRec>,
    rec: TlsNetRec,
) -> Result<(), SysError> {
    if pending.is_empty() {
        match net_cq.try_push(rec) {
            Ok(()) => Ok(()),
            Err(RingErr::Full | RingErr::TooLarge) => {
                if pending.len() < 32 {
                    pending.push_back(rec);
                }
                Ok(())
            }
            Err(RingErr::CorruptPeer) => Err(SysError::Fault),
        }
    } else {
        if pending.len() < 32 {
            pending.push_back(rec);
        }
        Ok(())
    }
}
