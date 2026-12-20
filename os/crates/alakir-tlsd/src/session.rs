//! TLS 1.3 sans-IO session state machine, PKI identity lookup, HTTP/1.1 admin & S3 SigV4
//! framing, and `net_cq` / `wasm_sq` outbound queue helpers for `alakir-tlsd`.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;

use alakir_os_abi::{
    FmtBuf, HttpRespHeadParse, MAX_APP_BUNDLE_BYTES, MAX_EGRESS_BODY_LEN,
    MAX_HTTP_HEADER_BYTES, MAX_USER_EGRESS_RESP_BYTES, OS_MAX_REPLY_TIMEOUT_MS, encode_egress_done,
    find_http_header_end, parse_http_response_head_info, write_http_response_head,
};
use alakir_ring::{
    NetSqProducer, Producer, RingErr, TLS_RING_CAP, TlsNetRec,
};
use alakir_syscall::{SysError, uprintln};
use alakir_tls_crypto::{
    CapturedSni, SniCertResolver, build_public_https_server_config, cert_matches_dns_name,
};
use rustls::client::UnbufferedClientConnection;
use rustls::crypto::CryptoProvider;
use rustls::server::UnbufferedServerConnection;
use rustls::unbuffered::{ConnectionState, EncryptError, UnbufferedStatus};
use rustls::{ClientConfig, ServerConfig};
use rustls_pki_types::ServerName;
use zeroize::{Zeroize, Zeroizing};

use crate::TAG;

pub(crate) const MAX_TLS_SESSIONS: usize = 24;
pub(crate) const MAX_ADMIN_SESSIONS: usize = 2; // Cap admin slots so admin traffic can never starve :9000 Raft peers
pub(crate) const MAX_PUBLIC_HTTPS_SESSIONS: usize = 6; // Cap public :443 slots so public traffic can never starve Admin/Raft/S3
pub(crate) const MAX_USER_EGRESS_SESSIONS: usize = 2; // At most 1 per worker; reserves >=4 netd egress sockets for S3/CAS!
pub(crate) const TLS_SCRATCH_BYTES: usize = 18_432; // Fits full RFC 8446 16,645 B multi-cert TLS 1.3 flight!
pub(crate) const MAX_CIPHER_BUF: usize = 40 * 1024; // >= 22 KiB buffered + 18 KiB scratch headroom
pub(crate) const MAX_EGRESS_HDR_BYTES: usize = 8 * 1024; // Fits real-world API headers (CSP/HSTS/NEL/cookies)
/// Initial per-connection TCP TX credit (`< 28 KiB` `netd` `tls_tx` socket buffer), replenished
/// via `TLS_NET_TX_ACK` as TCP ACKs drain `netd`'s send queue.
pub(crate) const INITIAL_TLS_TX_CREDIT: usize = 20 * 1024;
pub(crate) const MAX_PLAIN_BUF: usize = 16 * 1024;
pub(crate) const MAX_EGRESS_PLAIN_BUF: usize = MAX_EGRESS_BODY_LEN + MAX_EGRESS_HDR_BYTES; // Fits 24 KiB S3 body + 8 KiB cloud headers
pub(crate) const MAX_BUNDLE_S3_PLAIN_BUF: usize = MAX_APP_BUNDLE_BYTES + MAX_HTTP_HEADER_BYTES;
pub(crate) const MAX_TLS_TX_PLAIN_CHUNK: usize = 3800; // Always fits inside 4 KiB rustls scratch + AEAD tag
pub(crate) const MAX_ADMIN_HEADER_BYTES: usize = 2048;
/// Initial pre-header `rx_plain` cap for `ServerAdmin`: fits 1 full 16 KiB TLS 1.3 record + headers
/// before headers are parsed, preventing pre-header memory amplification on the `tlsd` heap.
pub(crate) const INITIAL_ADMIN_PLAIN_CAP: usize = 18 * 1024;
pub(crate) const MAX_TX_PLAIN_QUEUE: usize = 8;
pub(crate) const HANDSHAKE_TIMEOUT_MS: u64 = 5_000;
pub(crate) const ADMIN_REQ_TIMEOUT_MS: u64 = 10_000;
pub(crate) const ADMIN_DEPLOY_SESSION_TIMEOUT_MS: u64 = 75_000;
pub(crate) const PUBLIC_HTTPS_TIMEOUT_MS: u64 = 25_000;
pub(crate) const EGRESS_TIMEOUT_MS: u64 = 3_500;
/// Strictly `<= OS_MAX_REPLY_TIMEOUT_MS` (3.5 s < `netd`'s 6 s socket timeout) so `tlsd` times out
/// cleanly before `netd` aborts and returns `CMD_ERR_TIMEOUT`.
pub(crate) const USER_EGRESS_TIMEOUT_MS: u64 = OS_MAX_REPLY_TIMEOUT_MS as u64;
pub(crate) const BUNDLE_S3_TIMEOUT_MS: u64 = 20_000;
pub(crate) const ACME_HTTP_TIMEOUT_MS: u64 = 10_000;
pub(crate) const MAX_ACME_RESP_BYTES: usize = 32 * 1024;
pub(crate) const PEER_FRAME_HDR: usize = 4; // [b'A', b'R', len_lo, len_hi] (sender authenticated via X.509 SAN!)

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
pub(crate) enum S3BundleOp {
    Put,
    Get,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TlsRole {
    ServerPeer,
    ClientPeer { remote_node: u64 },
    ServerAdmin,
    ServerPublicHttps,
    ClientEgress { host_io_id: u64 },
    ClientS3Bundle { op: S3BundleOp },
    ClientUserEgress {
        worker_idx: usize,
        cap_req_id: u64,
        max_resp_bytes: usize,
        timeout_ms: u64,
        is_head: bool,
    },
    ClientAcme {
        job_gen: u64,
        is_head: bool,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AuthedPeer {
    Node(u64),
    Admin,
    PublicHttps,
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
    pub(crate) tx_credit: usize,
    pub(crate) rx_plain: Vec<u8>,
    pub(crate) rx_plain_cap: usize,
    pub(crate) tx_plain: VecDeque<Vec<u8>>,
    /// Zero-copy streaming body source for multi-MiB S3 bundle PUTs (`(body, next_off)`).
    pub(crate) tx_stream: Option<(Vec<u8>, usize)>,
    pub(crate) s3_rx_reserved: bool,
    pub(crate) admin_headers_checked: bool,
    pub(crate) admin_req_sent: bool,
    pub(crate) egress_replied: bool,
    pub(crate) peer_closed: bool,
    pub(crate) close_notify_sent: bool,
    pub(crate) closing: bool,
    pub(crate) close_after_tx: bool,
    /// Per-session negotiated SNI slot for `TlsRole::ServerPublicHttps` (1-to-1 bound).
    pub(crate) captured_sni: Option<Arc<CapturedSni>>,
    pub(crate) ingress_opened: bool,
    pub(crate) peer_rx_eof: bool,
    pub(crate) ingress_eof_sent: bool,
    pub(crate) ingress_tx_received: u64,
    pub(crate) ingress_tx_acked: u64,
}

impl Drop for TlsSession {
    fn drop(&mut self) {
        for chunk in &mut self.tx_plain {
            chunk.zeroize();
        }
        self.rx_plain.zeroize();
        self.rx_cipher.zeroize();
    }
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
            tx_credit: INITIAL_TLS_TX_CREDIT,
            rx_plain: Vec::new(),
            rx_plain_cap,
            tx_plain,
            tx_stream: None,
            s3_rx_reserved: false,
            admin_headers_checked: false,
            admin_req_sent: false,
            egress_replied: false,
            peer_closed: false,
            close_notify_sent: false,
            closing: false,
            close_after_tx: false,
            captured_sni: None,
            ingress_opened: false,
            peer_rx_eof: false,
            ingress_eof_sent: false,
            ingress_tx_received: 0,
            ingress_tx_acked: 0,
        }
    }

    pub(crate) fn new_server_public_https(
        conn_id: u64,
        provider: Arc<CryptoProvider>,
        sni_store: Arc<SniCertResolver>,
        now_ms: u64,
    ) -> Option<Self> {
        let (cfg, captured) = build_public_https_server_config(provider, sni_store).ok()?;
        let conn = UnbufferedServerConnection::new(cfg).ok()?;
        // 20 KiB fits 1 full 16 KiB TLS 1.3 record; `drive()` pauses whenever `rx_plain` is
        // non-empty so decrypted plaintext streams directly into `SHM_TLS_INGRESS` with backpressure.
        let mut sess = Self::new_base(
            conn_id,
            TlsRole::ServerPublicHttps,
            TlsConn::Server(conn),
            false,
            20 * 1024,
            VecDeque::new(),
            now_ms,
        );
        sess.captured_sni = Some(captured);
        Some(sess)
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
        http_req: Zeroizing<Vec<u8>>,
        now_ms: u64,
    ) -> Option<Self> {
        let server_name = ServerName::try_from(sni).ok()?.to_owned();
        let conn = UnbufferedClientConnection::new(cfg, server_name).ok()?;
        let mut tx_plain: VecDeque<Vec<u8>> = VecDeque::new();
        for chunk in http_req.chunks(MAX_TLS_TX_PLAIN_CHUNK) {
            let mut v = Vec::new();
            if v.try_reserve_exact(chunk.len()).is_err() {
                for prev in &mut tx_plain {
                    prev.zeroize();
                }
                return None;
            }
            v.extend_from_slice(chunk);
            tx_plain.push_back(v);
        }
        drop(http_req);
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

    pub(crate) fn new_client_s3_bundle(
        conn_id: u64,
        op: S3BundleOp,
        sni: &str,
        cfg: Arc<ClientConfig>,
        http_head: Zeroizing<Vec<u8>>,
        body_stream: Option<Vec<u8>>,
        now_ms: u64,
    ) -> Option<Self> {
        let server_name = ServerName::try_from(sni).ok()?.to_owned();
        let conn = UnbufferedClientConnection::new(cfg, server_name).ok()?;
        let mut tx_plain: VecDeque<Vec<u8>> = VecDeque::new();
        for chunk in http_head.chunks(MAX_TLS_TX_PLAIN_CHUNK) {
            let mut v = Vec::new();
            if v.try_reserve_exact(chunk.len()).is_err() {
                for prev in &mut tx_plain {
                    prev.zeroize();
                }
                return None;
            }
            v.extend_from_slice(chunk);
            tx_plain.push_back(v);
        }
        drop(http_head);
        // Start S3 bundle GET with `INITIAL_ADMIN_PLAIN_CAP` (18 KiB) until response headers are
        // strictly parsed and `Content-Length` is validated, preventing pre-header OOM amplification.
        let rx_cap = if op == S3BundleOp::Get {
            INITIAL_ADMIN_PLAIN_CAP
        } else {
            MAX_EGRESS_PLAIN_BUF
        };
        let mut sess = Self::new_base(
            conn_id,
            TlsRole::ClientS3Bundle { op },
            TlsConn::Client(conn),
            true,
            rx_cap,
            tx_plain,
            now_ms,
        );
        if let Some(body) = body_stream
            && !body.is_empty()
        {
            sess.tx_stream = Some((body, 0));
        }
        Some(sess)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_client_user_egress(
        conn_id: u64,
        worker_idx: usize,
        cap_req_id: u64,
        max_resp_bytes: usize,
        timeout_ms: u32,
        is_head: bool,
        sni: &str,
        cfg: Arc<ClientConfig>,
        http_head: Zeroizing<Vec<u8>>,
        body: Vec<u8>,
        now_ms: u64,
    ) -> Option<Self> {
        let server_name = ServerName::try_from(sni).ok()?.to_owned();
        let conn = UnbufferedClientConnection::new(cfg, server_name).ok()?;
        let mut tx_plain: VecDeque<Vec<u8>> = VecDeque::new();
        for chunk in http_head.chunks(MAX_TLS_TX_PLAIN_CHUNK) {
            let mut v = Vec::new();
            if v.try_reserve_exact(chunk.len()).is_err() {
                for prev in &mut tx_plain {
                    prev.zeroize();
                }
                return None;
            }
            v.extend_from_slice(chunk);
            tx_plain.push_back(v);
        }
        drop(http_head);
        let capped_resp = max_resp_bytes.min(MAX_USER_EGRESS_RESP_BYTES);
        let capped_timeout = (timeout_ms as u64).clamp(1, USER_EGRESS_TIMEOUT_MS);
        let rx_cap = capped_resp.saturating_add(MAX_EGRESS_HDR_BYTES);
        let mut sess = Self::new_base(
            conn_id,
            TlsRole::ClientUserEgress {
                worker_idx,
                cap_req_id,
                max_resp_bytes: capped_resp,
                timeout_ms: capped_timeout,
                is_head,
            },
            TlsConn::Client(conn),
            true,
            rx_cap,
            tx_plain,
            now_ms,
        );
        if !body.is_empty() {
            sess.tx_stream = Some((body, 0));
        }
        Some(sess)
    }

    pub(crate) fn new_client_acme(
        conn_id: u64,
        job_gen: u64,
        is_head: bool,
        sni: &str,
        cfg: Arc<ClientConfig>,
        http_req: Vec<u8>,
        now_ms: u64,
    ) -> Option<Self> {
        let server_name = ServerName::try_from(sni).ok()?.to_owned();
        let conn = UnbufferedClientConnection::new(cfg, server_name).ok()?;
        let mut tx_plain: VecDeque<Vec<u8>> = VecDeque::new();
        for chunk in http_req.chunks(MAX_TLS_TX_PLAIN_CHUNK) {
            let mut v = Vec::new();
            if v.try_reserve_exact(chunk.len()).is_err() {
                return None;
            }
            v.extend_from_slice(chunk);
            tx_plain.push_back(v);
        }
        let rx_cap = MAX_ACME_RESP_BYTES.saturating_add(MAX_EGRESS_HDR_BYTES);
        Some(Self::new_base(
            conn_id,
            TlsRole::ClientAcme { job_gen, is_head },
            TlsConn::Client(conn),
            true,
            rx_cap,
            tx_plain,
            now_ms,
        ))
    }

    /// Immediately drop and zeroize all pending TX plaintext, streaming body, and ciphertext buffers.
    pub(crate) fn abort_tx(&mut self) {
        self.tx_stream = None;
        for chunk in &mut self.tx_plain {
            chunk.zeroize();
        }
        self.tx_plain.clear();
        self.tx_cipher.clear();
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
        scratch: &mut [u8; TLS_SCRATCH_BYTES],
    ) {
        self.admin_req_sent = true;
        self.rx_plain_cap = 0;
        self.queue_admin_reply(status, body);
        self.rx_plain.zeroize();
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
            TlsRole::ClientEgress { .. }
            | TlsRole::ClientS3Bundle { .. }
            | TlsRole::ClientUserEgress { .. }
            | TlsRole::ClientAcme { .. } => {
                // Client already verified server SAN against trusted CA roots during handshake.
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
            TlsRole::ServerPublicHttps => {
                // Public HTTPS (`:443`) requires a validated SNI hostname resolved by `SniCertResolver`
                // during `ClientHello` (fail-closed if SNI missing or unmatched).
                if self.captured_sni.as_ref().and_then(|c| c.get()).is_some() {
                    self.authed = Some(AuthedPeer::PublicHttps);
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Step the sans-IO `rustls` state machine. Checks `tx_cipher` headroom BEFORE calling
    /// `process_tls_records` so `EncodeTlsData` is never dropped unencoded (rustls 0.23 invariant).
    pub(crate) fn drive(&mut self, self_node_id: u64, scratch: &mut [u8; TLS_SCRATCH_BYTES]) {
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
            // Refill at most one <=3800 B TLS chunk from `tx_stream` on demand (zero 4 MiB copy!).
            if self.authed.is_some()
                && self.tx_plain.is_empty()
                && let Some((ref buf, ref mut off)) = self.tx_stream
            {
                if *off < buf.len() {
                    let end = (*off + MAX_TLS_TX_PLAIN_CHUNK).min(buf.len());
                    let mut chunk = Vec::new();
                    if chunk.try_reserve_exact(end - *off).is_err() {
                        self.closing = true;
                        self.abort_tx();
                        return;
                    }
                    chunk.extend_from_slice(&buf[*off..end]);
                    self.tx_plain.push_back(chunk);
                    *off = end;
                }
                if *off >= buf.len() {
                    self.tx_stream = None;
                }
            }
            let authed = self.authed.is_some();
            let max_plain_buf = self.rx_plain_cap;
            let want_close_notify = self.close_after_tx
                && self.tx_plain.is_empty()
                && self.tx_stream.is_none()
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
                // rustls decrypts TLS 1.3 records in-place inside `rx_cipher`: zeroize before draining!
                self.rx_cipher[..step.discard].zeroize();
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
                // Fail-closed on ANY TLS/AEAD error, OOM, or `rx_plain_cap` overflow (even on
                // `ClientUserEgress`!). Legitimate TLS EOF uses `step.peer_closed`, never `step.close`.
                self.rx_plain.zeroize();
                self.rx_plain.clear();
                self.closing = true;
                return;
            }
            // For multi-MiB S3 bundle GETs, enforce strict 4 KiB header cap BEFORE raising `rx_plain_cap`
            // from 18 KiB, and pre-reserve exact `hdr_end + Content-Length` on HTTP 200 so `Vec` growth
            // never doubles 4 MiB -> 8 MiB or panics on OOM.
            if matches!(
                self.role,
                TlsRole::ClientS3Bundle {
                    op: S3BundleOp::Get
                }
            ) && !self.s3_rx_reserved
                && (find_http_header_end(&self.rx_plain).is_some()
                    || self.rx_plain.len() > MAX_EGRESS_HDR_BYTES)
            {
                let non_200 = peek_http_status_code(&self.rx_plain).is_some_and(|st| st != 200);
                if non_200 {
                    // Allow bounded error responses (`403`/`404`/`500`, including chunked XML from
                    // Ceph RGW / HOS / R2) to complete inside `INITIAL_ADMIN_PLAIN_CAP` (18 KiB)
                    // so `BootReloadState` observes the exact HTTP status code.
                    self.s3_rx_reserved = true;
                } else {
                    match parse_http_response_head_info(&self.rx_plain, MAX_APP_BUNDLE_BYTES) {
                        HttpRespHeadParse::Head {
                            status: 200,
                            hdr_end,
                            content_len: Some(cl),
                        } if (1..=MAX_APP_BUNDLE_BYTES).contains(&cl) => {
                            let need = hdr_end.saturating_add(cl);
                            let extra = need.saturating_sub(self.rx_plain.len());
                            if need > MAX_BUNDLE_S3_PLAIN_BUF
                                || self.rx_plain.try_reserve_exact(extra).is_err()
                            {
                                self.rx_plain.zeroize();
                                self.rx_plain.clear();
                                self.closing = true;
                                return;
                            }
                            self.rx_plain_cap = need;
                            self.s3_rx_reserved = true;
                        }
                        HttpRespHeadParse::Incomplete
                            if self.rx_plain.len() <= MAX_HTTP_HEADER_BYTES => {}
                        _ => {
                            // Reject 200 without valid non-zero Content-Length, >4 KiB headers, or malformed head.
                            self.rx_plain.zeroize();
                            self.rx_plain.clear();
                            self.closing = true;
                            return;
                        }
                    }
                }
            }
            if step.verify_peer && !self.verify_peer_identity(self_node_id) {
                uprintln!("{TAG}: rejected peer with unauthorized certificate SAN");
                self.rx_plain.zeroize();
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
            // Pause `ServerPublicHttps` decryption whenever `rx_plain` holds plaintext so `main.rs`
            // flushes decrypted chunks to `ingressd` before decrypting the next 16 KiB TLS record.
            if self.role == TlsRole::ServerPublicHttps && !self.rx_plain.is_empty() {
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
    scratch: &mut [u8; TLS_SCRATCH_BYTES],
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
                if tx_cipher.try_reserve(n).is_err() {
                    out.close = true;
                    out.stop = true;
                } else {
                    tx_cipher.extend(&scratch[..n]);
                    out.progressed = true;
                }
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
                if tx_cipher.try_reserve(n).is_err() {
                    out.close = true;
                    out.stop = true;
                } else {
                    tx_cipher.extend(&scratch[..n]);
                    if let Some(mut sent) = tx_plain.pop_front() {
                        sent.zeroize();
                    }
                    out.progressed = true;
                }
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
                        let Some(needed) = rx_plain.len().checked_add(rec.payload.len()) else {
                            out.close = true;
                            out.stop = true;
                            break;
                        };
                        if needed > max_plain_buf {
                            out.close = true;
                            out.stop = true;
                            break;
                        }
                        if needed > rx_plain.capacity() {
                            let target_cap = needed
                                .checked_next_power_of_two()
                                .unwrap_or(max_plain_buf)
                                .min(max_plain_buf);
                            if rx_plain
                                .try_reserve_exact(target_cap.saturating_sub(rx_plain.len()))
                                .is_err()
                            {
                                out.close = true;
                                out.stop = true;
                                break;
                            }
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
                            if tx_cipher.try_reserve(n).is_err() {
                                out.close = true;
                                out.stop = true;
                            } else {
                                tx_cipher.extend(&scratch[..n]);
                                if let Some(mut sent) = tx_plain.pop_front() {
                                    sent.zeroize();
                                }
                                out.progressed = true;
                            }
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
                if let Ok(n) = wt.queue_close_notify(scratch)
                    && tx_cipher.try_reserve(n).is_ok()
                {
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

/// Parse the 3-digit HTTP/1.x status code from the response status line if present.
pub(crate) fn peek_http_status_code(buf: &[u8]) -> Option<u16> {
    let line_end = buf.windows(2).position(|w| w == b"\r\n")?;
    let line = &buf[..line_end];
    if line.len() < 12 || (!line.starts_with(b"HTTP/1.1 ") && !line.starts_with(b"HTTP/1.0 ")) {
        return None;
    }
    let code = &line[9..12];
    if !code.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let st = (code[0] - b'0') as u16 * 100
        + (code[1] - b'0') as u16 * 10
        + (code[2] - b'0') as u16;
    (100..=599).contains(&st).then_some(st)
}

/// Strict outbound HTTP/1.x response parser supporting bounded RFC 9112 chunked transfer encoding
/// and up to `MAX_EGRESS_HDR_BYTES` (8 KiB) headers (required by Ceph RGW / HOS / R2 error XML).
/// Returns `Some((status, body))` when complete, or `Some((0, []))` on invalid/truncated/oversize.
pub(crate) fn try_parse_http_response(buf: &[u8], eof: bool) -> Option<(u16, Vec<u8>)> {
    match crate::acme::try_parse_http_response_strict(buf, eof, false, MAX_EGRESS_BODY_LEN) {
        Ok(Some(resp)) => Some((resp.status, resp.body)),
        Ok(None) => None,
        Err(()) => Some((0, Vec::new())),
    }
}

/// Zero-copy in-place HTTP/1.x response parser for multi-MiB S3 bundle downloads (`max_body = MAX_APP_BUNDLE_BYTES`).
/// - For HTTP `200` bundle downloads: drains the response header in-place from `rx_plain` so a 4 MiB bundle is never duplicated.
/// - For non-`200` responses (e.g. chunked XML `403`/`404`/`503` from Ceph RGW / HOS / R2) and `PUT` replies:
///   delegates to `try_parse_http_response_strict` so real status codes are preserved instead of collapsing to `status = 0`.
pub(crate) fn try_take_http_response_in_place(
    rx_plain: &mut Vec<u8>,
    eof: bool,
    max_body: usize,
) -> Option<(u16, Vec<u8>)> {
    if max_body <= MAX_EGRESS_BODY_LEN
        || peek_http_status_code(rx_plain).is_some_and(|st| st != 200)
    {
        let res = try_parse_http_response(rx_plain, eof)?;
        rx_plain.clear();
        return Some(res);
    }
    let (status, hdr_end, cl_opt) = match parse_http_response_head_info(rx_plain, max_body) {
        HttpRespHeadParse::Head {
            status,
            hdr_end,
            content_len,
        } => (status, hdr_end, content_len),
        HttpRespHeadParse::Incomplete => {
            return if eof && !rx_plain.is_empty() {
                rx_plain.clear();
                Some((0, Vec::new()))
            } else {
                None
            };
        }
        HttpRespHeadParse::Invalid => {
            rx_plain.clear();
            return Some((0, Vec::new()));
        }
    };
    let body_len = rx_plain.len().saturating_sub(hdr_end);
    if status == 204 || status == 304 {
        rx_plain.clear();
        return if body_len == 0 {
            Some((status, Vec::new()))
        } else {
            Some((0, Vec::new()))
        };
    }
    if let Some(cl) = cl_opt {
        if body_len < cl {
            return if eof {
                rx_plain.clear();
                Some((0, Vec::new()))
            } else {
                None
            };
        }
        if body_len > cl {
            rx_plain.clear();
            return Some((0, Vec::new()));
        }
        let mut body = core::mem::take(rx_plain);
        body.drain(..hdr_end);
        return Some((status, body));
    }
    if eof {
        if rx_plain.len().saturating_sub(hdr_end) > max_body {
            rx_plain.clear();
            return Some((0, Vec::new()));
        }
        let mut body = core::mem::take(rx_plain);
        body.drain(..hdr_end);
        return Some((status, body));
    }
    None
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
) -> Result<bool, SysError> {
    if pending.is_empty() {
        match net_cq.try_push(rec) {
            Ok(()) => {
                let _ = alakir_syscall::user::notify(alakir_syscall::TLSD_CAP_NET_EP);
                Ok(true)
            }
            Err(RingErr::Full | RingErr::TooLarge) => {
                if pending.len() < 32 && pending.try_reserve(1).is_ok() {
                    pending.push_back(rec);
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            Err(RingErr::CorruptPeer) => Err(SysError::Fault),
        }
    } else if pending.len() < 32 && pending.try_reserve(1).is_ok() {
        pending.push_back(rec);
        Ok(true)
    } else {
        Ok(false)
    }
}
