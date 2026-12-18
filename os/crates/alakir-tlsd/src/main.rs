#![no_std]
#![no_main]

//! Isolated Ring-3 TLS 1.3 mTLS & S3 Egress daemon (`alakir-tlsd`) for AlakirOS.
//!
//! Security boundary:
//! - Holds ZERO MMIO, ZERO DMA, ZERO `#blk` disk caps, ZERO Wasm runtime, ZERO Root cap.
//! - Exclusively holds Ed25519 TLS private keys, Cluster CA, and S3 SigV4 credentials (`netd` sees
//!   only ciphertext; `wasm-sys` sees only mTLS-authenticated plaintext & capability-gated egress).
//! - Terminates TLS 1.3 (`TLS_CHACHA20_POLY1305_SHA256`, X25519, Ed25519) for:
//!     1. `:9000` Raft peer-to-peer mTLS mesh (`node-{1,2,3}.alakir.internal` SAN)
//!     2. `:8443` Admin control plane mTLS (`admin.alakir.internal` SAN + CSRF/RFC 9112 checks)
//!     3. Outbound capability-gated S3 HTTPS egress (`s3.alakir.internal` SAN + AWS SigV4)

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::panic::PanicInfo;
use core::ptr;
use core::sync::atomic::{Ordering, fence};

use alakir_app_manifest::{parse_app_bundle, validate_manifest};
use alakir_heap::El0Heap;
use alakir_os_abi::{
    APP_BUNDLE_MAGIC, APP_FORMAT_AP01, APP_FORMAT_WM01, EGRESS_TARGET_S3, FmtBuf, HttpRespParse,
    MAX_APP_BUNDLE_BYTES, MAX_DEPLOY_APP_NAME_LEN, MAX_EGRESS_BODY_LEN, MAX_HTTP_BODY_LEN,
    MAX_HTTP_REQ_BODY_LEN, MAX_PEER_MSG_LEN, PULLEY_ABI_HASH, decode_egress_wire,
    encode_cluster_cfg, encode_egress_done, encode_http_wire, encode_peer_msg,
    find_http_header_end, is_valid_app_name, parse_deploy_bundle,
    parse_http_request_head_with_max_body, parse_http_response,
};
use alakir_ring::{
    ACK_ERR_ABI, ACK_ERR_BUDGET, ACK_ERR_DOWNGRADE, ACK_ERR_HEALTHCHECK, ACK_ERR_LIMITS,
    ACK_ERR_PARSE, ACK_ERR_SIG, ACK_ERR_STALE_SEQ, ACK_ERR_STALE_VER, ACK_OK, Consumer,
    DEPLOY_OP_ABORT, DEPLOY_OP_COMMIT, DEPLOY_OP_PREPARE, DEPLOY_SHM_APP_NAME_CAP,
    DEPLOY_SHM_MAX_BUNDLE, DeployShm, INTERNAL_WASM_REQ_BIT, MAX_WORKER_ACK_APPS,
    NET_PAYLOAD_BYTES, NET_RING_CAP, NetSqe, NetTlsChannel, NetWasmChannel, Producer, RingErr,
    TLS_CHUNK_BYTES, TLS_NET_CLOSE, TLS_NET_CLOSED, TLS_NET_OPEN_CLIENT_EGRESS,
    TLS_NET_OPEN_CLIENT_PEER, TLS_NET_OPEN_SERVER_ADMIN, TLS_NET_OPEN_SERVER_PEER, TLS_NET_RX_DATA,
    TLS_NET_TX_DATA, TLS_RING_CAP, TLS_WASM_CQE_EGRESS, TLS_WASM_CQE_PEER, TlsNetRec, WorkerAckShm,
};
use alakir_syscall::{
    CapSlot, ElfId, MAX_CAPS, NETD_TLSD_BADGE, NOTIFY_BADGE, SysError, TLSD_CAP_EP,
    TLSD_CAP_SHM_DEPLOY, TLSD_CAP_SHM_NET, TLSD_CAP_SHM_WACK0, TLSD_CAP_SHM_WACK1,
    TLSD_CAP_SHM_WASM, TLSD_CAP_WASM_EP, TLSD_CAP_WORKER0_EP, TLSD_CAP_WORKER1_EP, VirtAddr,
    WASM_TLSD_BADGE, WORKER_COUNT, WORKER_TLSD_BADGE, unpack_boot_cluster_cfg, uprintln, user,
};
use alakir_tls_crypto::sigv4::{SigV4Params, format_amz_datetime, sign_request};
use alakir_tls_crypto::{
    build_mtls_client_config, build_mtls_server_config, build_tls_client_config,
    cert_matches_dns_name, current_unix_secs, seed_rng, set_uptime_secs, sha256_bytes,
    verify_app_manifest, verify_deploy_signature,
};
use rustls::client::UnbufferedClientConnection;
use rustls::server::UnbufferedServerConnection;
use rustls::unbuffered::{ConnectionState, EncryptError, UnbufferedStatus};
use rustls::{ClientConfig, ServerConfig};
use rustls_pki_types::ServerName;
use zeroize::Zeroize;

const TAG: &str = "EL0[tlsd]";

#[global_allocator]
static HEAP: El0Heap<{ 4 * 1024 * 1024 }> = El0Heap::new();

// Above `USER_STACK_BASE` (0x0200_0000..0x0202_0000).
const SHM_NET_VA: VirtAddr = VirtAddr(0x0300_0000);
const SHM_WASM_VA: VirtAddr = VirtAddr(0x0310_0000);
const SHM_DEPLOY_VA: VirtAddr = VirtAddr(0x0320_0000);
const SHM_WACK0_VA: VirtAddr = VirtAddr(0x0330_0000);
const SHM_WACK1_VA: VirtAddr = VirtAddr(0x0331_0000);

const MAX_TLS_SESSIONS: usize = 16;
const MAX_ADMIN_SESSIONS: usize = 2; // Cap admin slots so admin traffic can never starve :9000 Raft peers
const MAX_CIPHER_BUF: usize = 36 * 1024; // >= 2x RFC 8446 max record (16,645 B) + headroom
const MAX_PLAIN_BUF: usize = 16 * 1024;
const MAX_ADMIN_HEADER_BYTES: usize = 2048;
/// Initial pre-header `rx_plain` cap for `ServerAdmin`: fits 1 full 16 KiB TLS 1.3 record + headers
/// before headers are parsed, preventing pre-header memory amplification on the 4 MiB `tlsd` heap.
const INITIAL_ADMIN_PLAIN_CAP: usize = 18 * 1024;
const MAX_TX_PLAIN_QUEUE: usize = 8;
const HANDSHAKE_TIMEOUT_MS: u64 = 5_000;
const ADMIN_REQ_TIMEOUT_MS: u64 = 10_000;
const ADMIN_DEPLOY_SESSION_TIMEOUT_MS: u64 = 40_000;
const EGRESS_TIMEOUT_MS: u64 = 3_500;
const DEPLOY_PHASE_TIMEOUT_MS: u64 = 5_000;
const DEPLOY_QUARANTINE_TIMEOUT_MS: u64 = 30_000;
const PEER_FRAME_HDR: usize = 4; // [b'A', b'R', len_lo, len_hi] (sender authenticated via X.509 SAN!)
const APP_FLOOR_WIRE_LEN: usize = 8 + 1 + 32;

const _: () = assert!(WORKER_COUNT == 2);
const _: () = assert!(
    MAX_APP_BUNDLE_BYTES <= DEPLOY_SHM_MAX_BUNDLE
        && MAX_DEPLOY_APP_NAME_LEN <= DEPLOY_SHM_APP_NAME_CAP
);

const fn deploy_prepare_timeout_ms(object_count: usize) -> u64 {
    let ms = 10_000u64.saturating_add((object_count as u64).saturating_mul(1_000));
    if ms > 20_000 { 20_000 } else { ms }
}

// S3 SigV4 credentials live strictly inside Ring-3 `tlsd` (zero S3 secrets in `netd`/`wasm-sys`/Wasm).
const S3_HOST_SNI: &str = "s3.alakir.internal";
const S3_REGION: &str = "us-east-1";
const S3_ACCESS_KEY: &str = "AKIAALAKIRTEST000001";
const S3_SECRET_KEY: &str = "alakir-dev-s3-secret-key-0000000000000000";

static CA_DER: &[u8] = include_bytes!(env!("ALAKIR_CA_DER"));
static NODE1_DER: &[u8] = include_bytes!(env!("ALAKIR_NODE1_DER"));
static NODE1_KEY_DER: &[u8] = include_bytes!(env!("ALAKIR_NODE1_KEY_DER"));
static NODE2_DER: &[u8] = include_bytes!(env!("ALAKIR_NODE2_DER"));
static NODE2_KEY_DER: &[u8] = include_bytes!(env!("ALAKIR_NODE2_KEY_DER"));
static NODE3_DER: &[u8] = include_bytes!(env!("ALAKIR_NODE3_DER"));
static NODE3_KEY_DER: &[u8] = include_bytes!(env!("ALAKIR_NODE3_KEY_DER"));
static DEPLOY_PUBKEY_RAW: &[u8] = include_bytes!(env!("ALAKIR_DEPLOY_PUB"));

enum DeployPhase {
    CheckingFloor {
        req_id: u64,
        bundle: Vec<u8>,
    },
    Preparing {
        prepare_seq: u64,
        timeout_ms: u64,
    },
    SettingFloor {
        req_id: u64,
        prepare_seq: u64,
    },
    Committing,
    Aborting {
        status: u16,
        msg: String,
    },
}

struct ActiveDeploy {
    conn_id: u64,
    deploy_num: u64,
    phase_seq: u64,
    phase: DeployPhase,
    app: String,
    version: u64,
    format: u8,
    body_sha256: [u8; 32],
    object_count: usize,
    phase_started_ms: u64,
}

/// Held after a `DEPLOY_OP_PREPARE` timeout so `DeployShm` is NEVER overwritten while a slow
/// worker might still be reading it. Once the late ack arrives (or after 30 s quarantine),
/// `tlsd` publishes a bound `DEPLOY_OP_ABORT(prepare_seq, app, version)` and releases the fence.
struct FenceWaitAbort {
    prepare_seq: u64,
    app: String,
    version: u64,
    started_ms: u64,
    abort_sent: bool,
}

struct PendingAppInspect {
    req_id: u64,
    conn_id: u64,
    app: String,
    started_ms: u64,
}

struct ValidatedBundle {
    version: u64,
    format: u8,
    body_sha256: [u8; 32],
    object_count: usize,
    cwasm_len: usize,
}

#[derive(Clone, Copy)]
struct AppFloorWire {
    version: u64,
    format: u8,
    body_sha256: [u8; 32],
}

impl AppFloorWire {
    fn encode(&self) -> [u8; APP_FLOOR_WIRE_LEN] {
        let mut out = [0u8; APP_FLOOR_WIRE_LEN];
        out[0..8].copy_from_slice(&self.version.to_le_bytes());
        out[8] = self.format;
        out[9..41].copy_from_slice(&self.body_sha256);
        out
    }

    fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() != APP_FLOOR_WIRE_LEN {
            return None;
        }
        let version = u64::from_le_bytes(buf[0..8].try_into().ok()?);
        let format = buf[8];
        if version == 0 || !matches!(format, APP_FORMAT_WM01 | APP_FORMAT_AP01) {
            return None;
        }
        let body_sha256: [u8; 32] = buf[9..41].try_into().ok()?;
        Some(Self {
            version,
            format,
            body_sha256,
        })
    }
}

fn validate_incoming_bundle(
    pubkey: &[u8; 32],
    app_bytes: &[u8],
    body: &[u8],
) -> Result<ValidatedBundle, (u16, &'static [u8])> {
    if body.starts_with(APP_BUNDLE_MAGIC) {
        let parsed = parse_app_bundle(body).map_err(|_| (400u16, &b"bad app bundle\n"[..]))?;
        if parsed.manifest.app_name.as_bytes() != app_bytes {
            return Err((400, b"app name mismatch\n"));
        }
        if parsed.manifest.pulley_abi_hash != PULLEY_ABI_HASH {
            return Err((422, b"pulley abi hash mismatch\n"));
        }
        if !verify_app_manifest(pubkey, parsed.sig, parsed.manifest_bytes) {
            uprintln!("{TAG}: rejected unsigned/tampered ALKRAP01 bundle");
            return Err((403, b"invalid deploy signature\n"));
        }
        if parsed.manifest.modules.len() != parsed.modules.len() {
            return Err((400, b"bad app bundle\n"));
        }
        let mut total_cwasm = 0usize;
        for (meta, blob) in parsed.manifest.modules.iter().zip(parsed.modules.iter()) {
            if sha256_bytes(blob) != meta.cwasm_sha256 {
                uprintln!("{TAG}: rejected ALKRAP01 module SHA-256 mismatch");
                return Err((403, b"invalid module digest\n"));
            }
            total_cwasm = total_cwasm.saturating_add(blob.len());
        }
        if validate_manifest(&parsed.manifest).is_err() {
            return Err((400, b"invalid app manifest\n"));
        }
        Ok(ValidatedBundle {
            version: parsed.manifest.version,
            format: APP_FORMAT_AP01,
            body_sha256: sha256_bytes(parsed.manifest_bytes),
            object_count: parsed.manifest.objects.len(),
            cwasm_len: total_cwasm,
        })
    } else if body.starts_with(b"ALKRWM01") {
        let parsed = parse_deploy_bundle(body).ok_or((400u16, &b"bad deploy bundle\n"[..]))?;
        if parsed.version == 0 {
            return Err((400, b"bad deploy version\n"));
        }
        if !verify_deploy_signature(pubkey, app_bytes, parsed.version, parsed.sig, parsed.cwasm) {
            uprintln!("{TAG}: rejected unsigned/tampered deploy bundle");
            return Err((403, b"invalid deploy signature\n"));
        }
        Ok(ValidatedBundle {
            version: u64::from(parsed.version),
            format: APP_FORMAT_WM01,
            body_sha256: sha256_bytes(parsed.cwasm),
            object_count: 1,
            cwasm_len: parsed.cwasm.len(),
        })
    } else {
        Err((400, b"bad deploy bundle\n"))
    }
}

const fn map_ack_code_to_http(code: u32) -> u16 {
    match code {
        ACK_ERR_ABI => 422,
        ACK_ERR_SIG => 403,
        ACK_ERR_STALE_VER | ACK_ERR_DOWNGRADE | ACK_ERR_STALE_SEQ => 409,
        ACK_ERR_BUDGET => 507,
        ACK_ERR_PARSE | ACK_ERR_LIMITS => 400,
        ACK_ERR_HEALTHCHECK => 500,
        _ => 500,
    }
}

const fn ack_code_label(code: u32) -> &'static str {
    match code {
        ACK_OK => "ok",
        ACK_ERR_PARSE => "parse",
        ACK_ERR_ABI => "abi",
        ACK_ERR_SIG => "sig",
        ACK_ERR_STALE_VER => "stale_ver",
        ACK_ERR_DOWNGRADE => "downgrade",
        ACK_ERR_HEALTHCHECK => "healthcheck",
        ACK_ERR_BUDGET => "budget",
        ACK_ERR_LIMITS => "limits",
        ACK_ERR_STALE_SEQ => "stale_seq",
        _ => "err",
    }
}

#[derive(Clone, Copy)]
struct WorkerAppSnapshot {
    format: u8,
    object_count: u8,
    version: u64,
    reqs: u64,
    traps: u64,
}

fn read_worker_app_slot(ack: *const WorkerAckShm, target: &str) -> Option<WorkerAppSnapshot> {
    for i in 0..MAX_WORKER_ACK_APPS {
        let entry = unsafe { &(*ack).apps[i] };
        for _ in 0..4 {
            let s1 = entry.seq.load(Ordering::Acquire);
            if (s1 & 1) == 1 {
                continue;
            }
            let active = entry.active.load(Ordering::Relaxed);
            let len = (entry.app_len.load(Ordering::Relaxed) as usize).min(DEPLOY_SHM_APP_NAME_CAP);
            let mut name_buf = [0u8; DEPLOY_SHM_APP_NAME_CAP];
            for (j, slot) in name_buf[..len].iter_mut().enumerate() {
                *slot = entry.app_name[j].load(Ordering::Relaxed);
            }
            let snap = WorkerAppSnapshot {
                format: entry.format.load(Ordering::Relaxed),
                object_count: entry.object_count.load(Ordering::Relaxed),
                version: entry.version.load(Ordering::Relaxed),
                reqs: entry.reqs.load(Ordering::Relaxed),
                traps: entry.traps.load(Ordering::Relaxed),
            };
            fence(Ordering::Acquire);
            let s2 = entry.seq.load(Ordering::Relaxed);
            if s1 != s2 {
                continue;
            }
            if active == 1 && &name_buf[..len] == target.as_bytes() {
                return Some(snap);
            }
            break;
        }
    }
    None
}

fn list_worker_apps(wacks: [*const WorkerAckShm; WORKER_COUNT]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for ack in wacks {
        for i in 0..MAX_WORKER_ACK_APPS {
            let entry = unsafe { &(*ack).apps[i] };
            for _ in 0..4 {
                let s1 = entry.seq.load(Ordering::Acquire);
                if (s1 & 1) == 1 {
                    continue;
                }
                let active = entry.active.load(Ordering::Relaxed);
                let len =
                    (entry.app_len.load(Ordering::Relaxed) as usize).min(DEPLOY_SHM_APP_NAME_CAP);
                let mut buf = [0u8; DEPLOY_SHM_APP_NAME_CAP];
                for (j, slot) in buf[..len].iter_mut().enumerate() {
                    *slot = entry.app_name[j].load(Ordering::Relaxed);
                }
                fence(Ordering::Acquire);
                let s2 = entry.seq.load(Ordering::Relaxed);
                if s1 != s2 {
                    continue;
                }
                if active == 1
                    && is_valid_app_name(&buf[..len])
                    && let Ok(s) = core::str::from_utf8(&buf[..len])
                    && !names.iter().any(|n| n == s)
                {
                    names.push(String::from(s));
                }
                break;
            }
        }
    }
    names.sort();
    names
}

fn format_app_status_line(
    app: &str,
    floor: Option<AppFloorWire>,
    wacks: [*const WorkerAckShm; WORKER_COUNT],
) -> String {
    let s0 = read_worker_app_slot(wacks[0], app);
    let s1 = read_worker_app_slot(wacks[1], app);
    let caps_denied = unsafe { (*wacks[0]).caps_denied_total.load(Ordering::Relaxed) }
        .saturating_add(unsafe { (*wacks[1]).caps_denied_total.load(Ordering::Relaxed) });
    let (fv, ff) = floor.map_or((0, 0), |f| (f.version, f.format));
    format!(
        "app={app} floor_version={fv} floor_format={ff} w0_ver={} w0_objs={} w0_reqs={} w0_traps={} w1_ver={} w1_objs={} w1_reqs={} w1_traps={} caps_denied={caps_denied}\n",
        s0.map_or(0, |s| s.version),
        s0.map_or(0, |s| s.object_count),
        s0.map_or(0, |s| s.reqs),
        s0.map_or(0, |s| s.traps),
        s1.map_or(0, |s| s.version),
        s1.map_or(0, |s| s.object_count),
        s1.map_or(0, |s| s.reqs),
        s1.map_or(0, |s| s.traps),
    )
}

fn send_internal_wasm_http(
    wasm_sq: &mut Producer<NetSqe, NET_RING_CAP>,
    notify_wasm: &mut bool,
    req_id: u64,
    method: &[u8],
    path: &[u8],
    body: &[u8],
) -> Result<bool, SysError> {
    let mut sqe = NetSqe {
        req_id,
        len: 0,
        _pad: 0,
        data: [0; NET_PAYLOAD_BYTES],
    };
    let Some(n) = encode_http_wire(&mut sqe.data, method, path, body) else {
        return Ok(false);
    };
    sqe.len = n as u32;
    match wasm_sq.try_push(sqe) {
        Ok(()) => {
            *notify_wasm = true;
            Ok(true)
        }
        Err(RingErr::Full) => Ok(false),
        Err(RingErr::CorruptPeer) => Err(SysError::Fault),
    }
}

fn reply_admin_session(
    sessions: &mut [Option<TlsSession>; MAX_TLS_SESSIONS],
    conn_id: u64,
    self_node_id: u64,
    scratch: &mut [u8; 4096],
    status: u16,
    body: &[u8],
) {
    if let Some(sess) = sessions
        .iter_mut()
        .flatten()
        .find(|s| s.conn_id == conn_id && s.role == TlsRole::ServerAdmin)
    {
        sess.tx_plain.push_back(format_http_response(status, body));
        sess.close_after_tx = true;
        sess.drive(self_node_id, scratch);
    }
}

fn node_identity(node_id: u64) -> Option<(&'static [u8], &'static [u8])> {
    match node_id {
        1 => Some((NODE1_DER, NODE1_KEY_DER)),
        2 => Some((NODE2_DER, NODE2_KEY_DER)),
        3 => Some((NODE3_DER, NODE3_KEY_DER)),
        _ => None,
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
    ClientEgress { host_io_id: u64 },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AuthedPeer {
    Node(u64),
    Admin,
    Egress,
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
    awaiting_tcp: bool,
    created_ms: u64,
    rx_cipher: Vec<u8>,
    tx_cipher: VecDeque<u8>,
    rx_plain: Vec<u8>,
    rx_plain_cap: usize,
    tx_plain: VecDeque<Vec<u8>>,
    admin_headers_checked: bool,
    admin_req_sent: bool,
    egress_replied: bool,
    peer_closed: bool,
    close_notify_sent: bool,
    closing: bool,
    close_after_tx: bool,
}

impl TlsSession {
    fn new_server(
        conn_id: u64,
        role: TlsRole,
        cfg: Arc<ServerConfig>,
        now_ms: u64,
    ) -> Option<Self> {
        let conn = UnbufferedServerConnection::new(cfg).ok()?;
        Some(Self {
            conn_id,
            role,
            conn: TlsConn::Server(conn),
            authed: None,
            awaiting_tcp: false,
            created_ms: now_ms,
            rx_cipher: Vec::new(),
            tx_cipher: VecDeque::new(),
            rx_plain: Vec::new(),
            rx_plain_cap: if role == TlsRole::ServerAdmin {
                INITIAL_ADMIN_PLAIN_CAP
            } else {
                MAX_PLAIN_BUF
            },
            tx_plain: VecDeque::new(),
            admin_headers_checked: false,
            admin_req_sent: false,
            egress_replied: false,
            peer_closed: false,
            close_notify_sent: false,
            closing: false,
            close_after_tx: false,
        })
    }

    fn new_client_peer(
        conn_id: u64,
        remote_node: u64,
        cfg: Arc<ClientConfig>,
        now_ms: u64,
    ) -> Option<Self> {
        let dns = node_dns_name(remote_node)?;
        let server_name = ServerName::try_from(dns).ok()?.to_owned();
        let conn = UnbufferedClientConnection::new(cfg, server_name).ok()?;
        Some(Self {
            conn_id,
            role: TlsRole::ClientPeer { remote_node },
            conn: TlsConn::Client(conn),
            authed: None,
            awaiting_tcp: false,
            created_ms: now_ms,
            rx_cipher: Vec::new(),
            tx_cipher: VecDeque::new(),
            rx_plain: Vec::new(),
            rx_plain_cap: MAX_PLAIN_BUF,
            tx_plain: VecDeque::new(),
            admin_headers_checked: false,
            admin_req_sent: false,
            egress_replied: false,
            peer_closed: false,
            close_notify_sent: false,
            closing: false,
            close_after_tx: false,
        })
    }

    fn new_client_egress(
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
        tx_plain.push_back(http_req);
        Some(Self {
            conn_id,
            role: TlsRole::ClientEgress { host_io_id },
            conn: TlsConn::Client(conn),
            authed: None,
            awaiting_tcp: true,
            created_ms: now_ms,
            rx_cipher: Vec::new(),
            tx_cipher: VecDeque::new(),
            rx_plain: Vec::new(),
            rx_plain_cap: MAX_PLAIN_BUF,
            tx_plain,
            admin_headers_checked: false,
            admin_req_sent: false,
            egress_replied: false,
            peer_closed: false,
            close_notify_sent: false,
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
            TlsRole::ClientEgress { .. } => {
                // Client already verified server SAN (`s3.alakir.internal`) against Cluster CA.
                self.authed = Some(AuthedPeer::Egress);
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

    /// Step the sans-IO `rustls` state machine. Checks `tx_cipher` headroom BEFORE calling
    /// `process_tls_records` so `EncodeTlsData` is never dropped unencoded (rustls 0.23 invariant).
    fn drive(&mut self, self_node_id: u64, scratch: &mut [u8; 4096]) {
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
fn has_cross_site_browser_headers(head: &[u8]) -> bool {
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
fn parse_ipv4_port(body: &[u8]) -> Option<([u8; 4], u16)> {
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
fn try_parse_http_response(buf: &[u8], eof: bool) -> Option<(u16, Vec<u8>)> {
    match parse_http_response(buf, eof) {
        HttpRespParse::Incomplete => None,
        HttpRespParse::Complete { status, body } => Some((status, body.to_vec())),
        HttpRespParse::Invalid => Some((0, Vec::new())),
    }
}

/// Format an AWS Signature Version 4 signed HTTP/1.1 S3 request.
fn build_signed_s3_http_request(method: &str, path: &str, body: &[u8]) -> Vec<u8> {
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

const fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Content Too Large",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        507 => "Insufficient Storage",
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

fn push_egress_done(
    wasm_sq: &mut Producer<NetSqe, NET_RING_CAP>,
    pending: &mut VecDeque<(u64, u16, Vec<u8>)>,
    notify_wasm: &mut bool,
    io_id: u64,
    status: u16,
    body: Vec<u8>,
) -> Result<(), SysError> {
    let mut sqe = NetSqe {
        req_id: 0,
        len: 0,
        _pad: 0,
        data: [0; NET_PAYLOAD_BYTES],
    };
    let take = body.len().min(MAX_EGRESS_BODY_LEN);
    if let Some(n) = encode_egress_done(&mut sqe.data, io_id, status, &body[..take]) {
        sqe.len = n as u32;
        match wasm_sq.try_push(sqe) {
            Ok(()) => *notify_wasm = true,
            Err(RingErr::Full) => {
                if pending.len() < 16 {
                    pending.push_back((io_id, status, body));
                }
            }
            Err(RingErr::CorruptPeer) => return Err(SysError::Fault),
        }
    }
    Ok(())
}

fn push_net_cq_or_queue(
    net_cq: &mut Producer<TlsNetRec, TLS_RING_CAP>,
    pending: &mut VecDeque<TlsNetRec>,
    rec: TlsNetRec,
) -> Result<(), SysError> {
    if pending.is_empty() {
        match net_cq.try_push(rec) {
            Ok(()) => Ok(()),
            Err(RingErr::Full) => {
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

/// Volatile byte copy into `DeployShm` (never relies on non-volatile `memcpy` on shared memory).
unsafe fn volatile_copy_to_shm(src: &[u8], dst: *mut u8) {
    for (i, &b) in src.iter().enumerate() {
        unsafe { ptr::write_volatile(dst.add(i), b) };
    }
}

/// Publish a 2-phase deploy command (`PREPARE` / `COMMIT` / `ABORT`) under an even/odd seqlock.
/// Returns the committed even sequence number (`last_seq` advances by +2).
#[allow(clippy::too_many_arguments)]
fn publish_deploy_seqlock(
    shm: *mut DeployShm,
    last_seq: &mut u64,
    op: u32,
    target_seq: u64,
    target_version: u64,
    app: &[u8],
    bundle: &[u8],
) -> Option<u64> {
    if app.len() > DEPLOY_SHM_APP_NAME_CAP || bundle.len() > DEPLOY_SHM_MAX_BUNDLE {
        return None;
    }
    let odd = last_seq.checked_add(1)?;
    let even = odd.checked_add(1)?;
    // Safety: `tlsd` is the sole ReadWrite writer to `DeployShm` and never publishes until every
    // non-quarantined worker has acked `>= fenced_seq`; odd/even seqlock provides secondary tear
    // detection on the reader side.
    unsafe {
        (*shm).seq.store(odd, Ordering::Release);
        fence(Ordering::SeqCst);
        ptr::write_volatile(&raw mut (*shm).op, op);
        ptr::write_volatile(&raw mut (*shm).app_len, app.len() as u32);
        ptr::write_volatile(&raw mut (*shm).bundle_len, bundle.len() as u32);
        ptr::write_volatile(&raw mut (*shm).target_seq, target_seq);
        ptr::write_volatile(&raw mut (*shm).target_version, target_version);
        if !app.is_empty() {
            volatile_copy_to_shm(app, (&raw mut (*shm).app_name).cast::<u8>());
        }
        if !bundle.is_empty() {
            volatile_copy_to_shm(bundle, (&raw mut (*shm).bundle).cast::<u8>());
        }
        (*shm).seq.store(even, Ordering::Release);
    }
    *last_seq = even;
    Some(even)
}

fn workers_caught_up(
    wacks: [*const WorkerAckShm; WORKER_COUNT],
    worker_dead: [bool; WORKER_COUNT],
    target_seq: u64,
) -> bool {
    if target_seq == 0 {
        return true;
    }
    for w in 0..WORKER_COUNT {
        if worker_dead[w] {
            continue;
        }
        let s = unsafe { (*wacks[w]).ack_seq.load(Ordering::Acquire) };
        if s < target_seq {
            return false;
        }
    }
    true
}

fn notify_workers(worker_dead: &mut [bool; WORKER_COUNT]) -> bool {
    let eps = [TLSD_CAP_WORKER0_EP, TLSD_CAP_WORKER1_EP];
    let mut all_ok = true;
    for w in 0..WORKER_COUNT {
        if worker_dead[w] {
            all_ok = false;
            continue;
        }
        if let Err(e) = user::notify(eps[w]) {
            uprintln!("{TAG}: quarantining dead wasm-worker-{w} on notify ({e})");
            worker_dead[w] = true;
            all_ok = false;
        }
    }
    all_ok
}

fn run(boot_cfg: u64) -> Result<(), SysError> {
    // Full 32-slot zero-MMIO self-check, empty slots 9..32 check, + DMA/Root denial checks.
    for slot in 0..(MAX_CAPS as u64) {
        user::expect_err(
            user::map_mmio(CapSlot(slot), VirtAddr(0x0050_0000)),
            SysError::Perm,
            TAG,
            "map_mmio",
        )?;
        if slot >= 9 {
            user::expect_err(
                user::map_shared(CapSlot(slot), VirtAddr(0x0340_0000)),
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
        user::new_shared(1, CapSlot(9)),
        SysError::Perm,
        TAG,
        "new_shared",
    )?;

    // Authoritative `(node_id, cluster_size)` comes strictly from EL1 -> supervisor `arg0`
    // (untrusted `netd` can NEVER select or alter `tlsd` identity or Raft cluster topology).
    let Some((self_node_id, cluster_size)) = unpack_boot_cluster_cfg(boot_cfg) else {
        uprintln!("{TAG}: FAIL invalid boot_cfg={boot_cfg:#x} from supervisor");
        return Err(SysError::InvalidArg);
    };
    let Some((cert_der, key_der)) = node_identity(self_node_id) else {
        return Err(SysError::InvalidArg);
    };

    // Seed ChaCha20 CSPRNG strictly from EL1 hardware VirtIO-RNG (`SYS_GETRANDOM`, fail-closed).
    // Never mixes static private keys or predictable uptime_ms as primary entropy!
    let mut seed_a = [0u8; 32];
    let mut seed_b = [0u8; 32];
    if user::getrandom(&mut seed_a)? != 32 || user::getrandom(&mut seed_b)? != 32 {
        return Err(SysError::Io);
    }
    seed_rng(seed_a);
    seed_rng(seed_b);
    seed_a.zeroize();
    seed_b.zeroize();

    let srv_cfg = build_mtls_server_config(CA_DER, cert_der, key_der).map_err(|_| SysError::Fault)?;
    let cli_cfg = build_mtls_client_config(CA_DER, cert_der, key_der).map_err(|_| SysError::Fault)?;
    let egress_cli_cfg = build_tls_client_config(CA_DER).map_err(|_| SysError::Fault)?;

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

    let shm_deploy = user::map_shared(TLSD_CAP_SHM_DEPLOY, SHM_DEPLOY_VA)?;
    if shm_deploy.len() < core::mem::size_of::<DeployShm>() {
        return Err(SysError::InvalidArg);
    }
    let deploy_shm = shm_deploy.as_ptr().cast::<DeployShm>();

    let shm_wack0 = user::map_shared(TLSD_CAP_SHM_WACK0, SHM_WACK0_VA)?;
    if shm_wack0.len() < core::mem::size_of::<WorkerAckShm>() {
        return Err(SysError::InvalidArg);
    }
    // Verify EL1 mapped `WorkerAckShm` strictly `PagePerm::UserRo` in `tlsd`!
    user::expect_err(
        user::getrandom_raw(SHM_WACK0_VA, 16),
        SysError::Fault,
        TAG,
        "wack0 UserRo check",
    )?;
    let wack0 = shm_wack0.as_ptr().cast::<WorkerAckShm>() as *const WorkerAckShm;

    let shm_wack1 = user::map_shared(TLSD_CAP_SHM_WACK1, SHM_WACK1_VA)?;
    if shm_wack1.len() < core::mem::size_of::<WorkerAckShm>() {
        return Err(SysError::InvalidArg);
    }
    user::expect_err(
        user::getrandom_raw(SHM_WACK1_VA, 16),
        SysError::Fault,
        TAG,
        "wack1 UserRo check",
    )?;
    let wack1 = shm_wack1.as_ptr().cast::<WorkerAckShm>() as *const WorkerAckShm;
    let wacks = [wack0, wack1];

    let deploy_pubkey: [u8; 32] = DEPLOY_PUBKEY_RAW
        .try_into()
        .map_err(|_| SysError::InvalidArg)?;
    let mut deploy_seqlock = 0u64;
    let mut fenced_seq = 0u64;
    let mut next_deploy_num = 1u64;
    let mut next_internal_req_seq = 1u64;
    let mut worker_dead = [false; WORKER_COUNT];
    let mut active_deploy: Option<ActiveDeploy> = None;
    let mut fence_wait: Option<FenceWaitAbort> = None;
    let mut deploy_upload_conn: Option<u64> = None;
    let mut pending_app_inspects: Vec<PendingAppInspect> = Vec::new();

    let mut s3_endpoint: Option<([u8; 4], u16)> = None;
    let mut next_egress_seq = 1u64;
    let mut pending_cluster_cfg: Option<(u64, u8)> = Some((self_node_id, cluster_size));
    let mut pending_net_cq: VecDeque<TlsNetRec> = VecDeque::new();
    let mut pending_egress_replies: VecDeque<(u64, u16, Vec<u8>)> = VecDeque::new();
    let mut sessions: [Option<TlsSession>; MAX_TLS_SESSIONS] = [const { None }; MAX_TLS_SESSIONS];
    let mut scratch = [0u8; 4096];

    uprintln!("{TAG}: rustls 0.23 TLS 1.3 mTLS ready in ring 3 (zero MMIO, zero DMA, zero #blk)");
    uprintln!(
        "{TAG}: mTLS PKI loaded (node-{self_node_id}.alakir.internal, cluster={cluster_size}, hw-rng=ok)"
    );

    loop {
        let mut did_work = false;
        let mut notify_wasm = false;
        let now_ms = user::clock_ms();
        set_uptime_secs(now_ms / 1000);

        // 0-fence. Drive deferred `FenceWaitAbort` after a `PREPARE` timeout: NEVER touch
        //          `DeployShm` until late worker acks arrive or 30 s quarantine releases the fence,
        //          then immediately publish a bound `DEPLOY_OP_ABORT(prepare_seq, app, version)`.
        if let Some(fw) = fence_wait.as_mut() {
            if !fw.abort_sent {
                if workers_caught_up(wacks, worker_dead, fw.prepare_seq) {
                    if let Some(aseq) = publish_deploy_seqlock(
                        deploy_shm,
                        &mut deploy_seqlock,
                        DEPLOY_OP_ABORT,
                        fw.prepare_seq,
                        fw.version,
                        fw.app.as_bytes(),
                        &[],
                    ) {
                        fenced_seq = aseq;
                        fw.abort_sent = true;
                        fw.started_ms = now_ms;
                        let _ = notify_workers(&mut worker_dead);
                        did_work = true;
                    }
                } else if now_ms.saturating_sub(fw.started_ms) >= DEPLOY_QUARANTINE_TIMEOUT_MS {
                    let eps = [TLSD_CAP_WORKER0_EP, TLSD_CAP_WORKER1_EP];
                    for w in 0..WORKER_COUNT {
                        if !worker_dead[w] {
                            let s = unsafe { (*wacks[w]).ack_seq.load(Ordering::Acquire) };
                            if s < fw.prepare_seq {
                                uprintln!("{TAG}: quarantining wedged wasm-worker-{w} after 30s deploy timeout");
                                worker_dead[w] = true;
                                unsafe {
                                    (*deploy_shm)
                                        .quarantined_mask
                                        .fetch_or(1u32 << w, Ordering::Release);
                                }
                                let _ = user::notify(eps[w]);
                            }
                        }
                    }
                    if worker_dead.iter().all(|&d| d) {
                        fence_wait = None;
                    } else if let Some(aseq) = publish_deploy_seqlock(
                        deploy_shm,
                        &mut deploy_seqlock,
                        DEPLOY_OP_ABORT,
                        fw.prepare_seq,
                        fw.version,
                        fw.app.as_bytes(),
                        &[],
                    ) {
                        fenced_seq = aseq;
                        fw.abort_sent = true;
                        fw.started_ms = now_ms;
                        let _ = notify_workers(&mut worker_dead);
                    }
                    did_work = true;
                }
            } else if workers_caught_up(wacks, worker_dead, fenced_seq) {
                fence_wait = None;
                did_work = true;
            } else if now_ms.saturating_sub(fw.started_ms) >= DEPLOY_QUARANTINE_TIMEOUT_MS {
                let eps = [TLSD_CAP_WORKER0_EP, TLSD_CAP_WORKER1_EP];
                for w in 0..WORKER_COUNT {
                    if !worker_dead[w] {
                        let s = unsafe { (*wacks[w]).ack_seq.load(Ordering::Acquire) };
                        if s < fenced_seq {
                            uprintln!("{TAG}: quarantining wedged wasm-worker-{w} after 30s abort timeout");
                            worker_dead[w] = true;
                            unsafe {
                                (*deploy_shm)
                                    .quarantined_mask
                                    .fetch_or(1u32 << w, Ordering::Release);
                            }
                            let _ = user::notify(eps[w]);
                        }
                    }
                }
                fence_wait = None;
                did_work = true;
            }
        }

        // Expire any timed-out `GET /admin/apps/<app>` internal floor reads cleanly.
        let mut insp_idx = 0usize;
        while insp_idx < pending_app_inspects.len() {
            if now_ms.saturating_sub(pending_app_inspects[insp_idx].started_ms)
                >= DEPLOY_PHASE_TIMEOUT_MS
            {
                let expired = pending_app_inspects.swap_remove(insp_idx);
                reply_admin_session(
                    &mut sessions,
                    expired.conn_id,
                    self_node_id,
                    &mut scratch,
                    503,
                    b"raft floor timeout\n",
                );
                did_work = true;
            } else {
                insp_idx += 1;
            }
        }

        // 0. Drive 2-phase seqlock deploy (`CheckingFloor` -> `Preparing` -> `SettingFloor` -> `Committing` | `Aborting`)
        //    so both workers and `core-raft` AppFloor converge atomically with zero split-brain.
        if active_deploy.is_some() {
            enum DeployAction {
                None,
                FailImmediate {
                    status: u16,
                    msg: String,
                },
                PrepareTimeout,
                PostFloor {
                    prepare_seq: u64,
                },
                SendAbort {
                    prepare_seq: u64,
                    status: u16,
                    msg: String,
                },
                FinishCommit,
                FinishAbort,
                PhaseTimeoutFence,
            }

            let action = {
                let dep = active_deploy.as_ref().unwrap();
                match &dep.phase {
                    DeployPhase::CheckingFloor { .. } => {
                        if now_ms.saturating_sub(dep.phase_started_ms) >= DEPLOY_PHASE_TIMEOUT_MS {
                            DeployAction::FailImmediate {
                                status: 503,
                                msg: String::from("raft floor timeout\n"),
                            }
                        } else {
                            DeployAction::None
                        }
                    }
                    DeployPhase::Preparing {
                        prepare_seq,
                        timeout_ms,
                    } => {
                        if workers_caught_up(wacks, worker_dead, dep.phase_seq) {
                            let mut err_code: Option<u32> = None;
                            let mut live_count = 0usize;
                            let mut c0 = ACK_OK;
                            let mut c1 = ACK_OK;
                            for w in 0..WORKER_COUNT {
                                if worker_dead[w] {
                                    continue;
                                }
                                live_count += 1;
                                let c = unsafe { (*wacks[w]).ack_code.load(Ordering::Relaxed) };
                                if w == 0 {
                                    c0 = c;
                                } else {
                                    c1 = c;
                                }
                                if c != ACK_OK && err_code.is_none() {
                                    err_code = Some(c);
                                }
                            }
                            if live_count == 0 {
                                DeployAction::FailImmediate {
                                    status: 503,
                                    msg: String::from("worker unavailable\n"),
                                }
                            } else if let Some(code) = err_code {
                                DeployAction::SendAbort {
                                    prepare_seq: *prepare_seq,
                                    status: map_ack_code_to_http(code),
                                    msg: format!(
                                        "deploy failed {} v{} (w0={} w1={})\n",
                                        dep.app,
                                        dep.version,
                                        if worker_dead[0] { "dead" } else { ack_code_label(c0) },
                                        if worker_dead[1] { "dead" } else { ack_code_label(c1) },
                                    ),
                                }
                            } else {
                                DeployAction::PostFloor {
                                    prepare_seq: *prepare_seq,
                                }
                            }
                        } else if now_ms.saturating_sub(dep.phase_started_ms) >= *timeout_ms {
                            DeployAction::PrepareTimeout
                        } else {
                            DeployAction::None
                        }
                    }
                    DeployPhase::SettingFloor { prepare_seq, .. } => {
                        if now_ms.saturating_sub(dep.phase_started_ms) >= DEPLOY_PHASE_TIMEOUT_MS {
                            DeployAction::SendAbort {
                                prepare_seq: *prepare_seq,
                                status: 504,
                                msg: String::from(
                                    "deploy floor outcome unknown (retry same bundle)\n",
                                ),
                            }
                        } else {
                            DeployAction::None
                        }
                    }
                    DeployPhase::Committing => {
                        if workers_caught_up(wacks, worker_dead, dep.phase_seq) {
                            DeployAction::FinishCommit
                        } else if now_ms.saturating_sub(dep.phase_started_ms)
                            >= DEPLOY_PHASE_TIMEOUT_MS
                        {
                            DeployAction::PhaseTimeoutFence
                        } else {
                            DeployAction::None
                        }
                    }
                    DeployPhase::Aborting { .. } => {
                        if workers_caught_up(wacks, worker_dead, dep.phase_seq) {
                            DeployAction::FinishAbort
                        } else if now_ms.saturating_sub(dep.phase_started_ms)
                            >= DEPLOY_PHASE_TIMEOUT_MS
                        {
                            DeployAction::PhaseTimeoutFence
                        } else {
                            DeployAction::None
                        }
                    }
                }
            };

            match action {
                DeployAction::None => {}
                DeployAction::FailImmediate { status, msg } => {
                    let dep = active_deploy.take().unwrap();
                    reply_admin_session(
                        &mut sessions,
                        dep.conn_id,
                        self_node_id,
                        &mut scratch,
                        status,
                        msg.as_bytes(),
                    );
                    did_work = true;
                }
                DeployAction::PrepareTimeout => {
                    let dep = active_deploy.take().unwrap();
                    let pseq = match dep.phase {
                        DeployPhase::Preparing { prepare_seq, .. } => prepare_seq,
                        _ => dep.phase_seq,
                    };
                    fenced_seq = pseq;
                    fence_wait = Some(FenceWaitAbort {
                        prepare_seq: pseq,
                        app: dep.app,
                        version: dep.version,
                        started_ms: now_ms,
                        abort_sent: false,
                    });
                    reply_admin_session(
                        &mut sessions,
                        dep.conn_id,
                        self_node_id,
                        &mut scratch,
                        504,
                        b"deploy timeout (outcome unknown)\n",
                    );
                    did_work = true;
                }
                DeployAction::PostFloor { prepare_seq } => {
                    let dep = active_deploy.as_mut().unwrap();
                    let req_id = INTERNAL_WASM_REQ_BIT | next_internal_req_seq;
                    next_internal_req_seq = next_internal_req_seq.wrapping_add(1).max(1);
                    let floor_path = format!("/_internal/app-floor/{}", dep.app);
                    let wire = AppFloorWire {
                        version: dep.version,
                        format: dep.format,
                        body_sha256: dep.body_sha256,
                    }
                    .encode();
                    if send_internal_wasm_http(
                        &mut wasm_sq,
                        &mut notify_wasm,
                        req_id,
                        b"POST",
                        floor_path.as_bytes(),
                        &wire,
                    )? {
                        dep.phase = DeployPhase::SettingFloor {
                            req_id,
                            prepare_seq,
                        };
                        dep.phase_started_ms = now_ms;
                    } else if let Some(aseq) = publish_deploy_seqlock(
                        deploy_shm,
                        &mut deploy_seqlock,
                        DEPLOY_OP_ABORT,
                        prepare_seq,
                        dep.version,
                        dep.app.as_bytes(),
                        &[],
                    ) {
                        dep.phase = DeployPhase::Aborting {
                            status: 503,
                            msg: String::from("raft floor ring busy\n"),
                        };
                        dep.phase_seq = aseq;
                        dep.phase_started_ms = now_ms;
                        let _ = notify_workers(&mut worker_dead);
                    }
                    did_work = true;
                }
                DeployAction::SendAbort {
                    prepare_seq,
                    status,
                    msg,
                } => {
                    let dep = active_deploy.as_mut().unwrap();
                    if let Some(aseq) = publish_deploy_seqlock(
                        deploy_shm,
                        &mut deploy_seqlock,
                        DEPLOY_OP_ABORT,
                        prepare_seq,
                        dep.version,
                        dep.app.as_bytes(),
                        &[],
                    ) {
                        dep.phase = DeployPhase::Aborting { status, msg };
                        dep.phase_seq = aseq;
                        dep.phase_started_ms = now_ms;
                        let _ = notify_workers(&mut worker_dead);
                    } else {
                        let dep = active_deploy.take().unwrap();
                        reply_admin_session(
                            &mut sessions,
                            dep.conn_id,
                            self_node_id,
                            &mut scratch,
                            500,
                            b"deploy sequence exhausted\n",
                        );
                    }
                    did_work = true;
                }
                DeployAction::FinishCommit => {
                    let dep = active_deploy.take().unwrap();
                    let mut live_ok = 0usize;
                    let mut all_ok = true;
                    let c0 = unsafe { (*wack0).ack_code.load(Ordering::Relaxed) };
                    let c1 = unsafe { (*wack1).ack_code.load(Ordering::Relaxed) };
                    for (w, &dead) in worker_dead.iter().enumerate() {
                        if dead {
                            continue;
                        }
                        let c = if w == 0 { c0 } else { c1 };
                        if c == ACK_OK {
                            live_ok += 1;
                        } else {
                            all_ok = false;
                        }
                    }
                    let (status, msg) = if all_ok && live_ok > 0 {
                        (
                            200u16,
                            format!(
                                "deployed {} v{} seq={} workers={live_ok}\n",
                                dep.app, dep.version, dep.deploy_num
                            ),
                        )
                    } else {
                        (
                            500u16,
                            format!(
                                "deploy commit failed {} v{} (w0={} w1={})\n",
                                dep.app,
                                dep.version,
                                if worker_dead[0] { "dead" } else { ack_code_label(c0) },
                                if worker_dead[1] { "dead" } else { ack_code_label(c1) },
                            ),
                        )
                    };
                    reply_admin_session(
                        &mut sessions,
                        dep.conn_id,
                        self_node_id,
                        &mut scratch,
                        status,
                        msg.as_bytes(),
                    );
                    did_work = true;
                }
                DeployAction::FinishAbort => {
                    let dep = active_deploy.take().unwrap();
                    let (status, msg) = match dep.phase {
                        DeployPhase::Aborting { status, msg } => (status, msg),
                        _ => (500, String::from("deploy aborted\n")),
                    };
                    reply_admin_session(
                        &mut sessions,
                        dep.conn_id,
                        self_node_id,
                        &mut scratch,
                        status,
                        msg.as_bytes(),
                    );
                    did_work = true;
                }
                DeployAction::PhaseTimeoutFence => {
                    let dep = active_deploy.take().unwrap();
                    fenced_seq = dep.phase_seq;
                    // Arm `fence_wait` with `abort_sent: true` so the 30 s quarantine timer
                    // ALWAYS releases the fence if a worker wedged during COMMIT or ABORT!
                    fence_wait = Some(FenceWaitAbort {
                        prepare_seq: dep.phase_seq,
                        app: dep.app,
                        version: dep.version,
                        started_ms: now_ms,
                        abort_sent: true,
                    });
                    reply_admin_session(
                        &mut sessions,
                        dep.conn_id,
                        self_node_id,
                        &mut scratch,
                        504,
                        b"deploy timeout (outcome unknown)\n",
                    );
                    did_work = true;
                }
            }
        }

        // 0a. Flush any deferred control/close records to `net_cq`.
        while let Some(front) = pending_net_cq.front().copied() {
            match net_cq.try_push(front) {
                Ok(()) => {
                    let _ = pending_net_cq.pop_front();
                    did_work = true;
                }
                Err(RingErr::Full) => break,
                Err(RingErr::CorruptPeer) => {
                    uprintln!("{TAG}: FAIL netd TLS CQ ring corrupt -- exiting loudly");
                    return Err(SysError::Fault);
                }
            }
        }

        // 0b. Flush any deferred `ClusterCfg` or `EgressDone` replies to `wasm_sq`.
        if let Some((nid, csize)) = pending_cluster_cfg {
            let mut sqe = NetSqe {
                req_id: 0,
                len: 0,
                _pad: 0,
                data: [0; NET_PAYLOAD_BYTES],
            };
            if let Some(n) = encode_cluster_cfg(&mut sqe.data, nid, csize) {
                sqe.len = n as u32;
                match wasm_sq.try_push(sqe) {
                    Ok(()) => {
                        pending_cluster_cfg = None;
                        notify_wasm = true;
                        did_work = true;
                    }
                    Err(RingErr::Full) => {}
                    Err(RingErr::CorruptPeer) => return Err(SysError::Fault),
                }
            }
        }
        while let Some((io_id, status, body)) = pending_egress_replies.pop_front() {
            let mut sqe = NetSqe {
                req_id: 0,
                len: 0,
                _pad: 0,
                data: [0; NET_PAYLOAD_BYTES],
            };
            let take = body.len().min(MAX_EGRESS_BODY_LEN);
            if let Some(n) = encode_egress_done(&mut sqe.data, io_id, status, &body[..take]) {
                sqe.len = n as u32;
                match wasm_sq.try_push(sqe) {
                    Ok(()) => {
                        notify_wasm = true;
                        did_work = true;
                    }
                    Err(RingErr::Full) => {
                        pending_egress_replies.push_front((io_id, status, body));
                        break;
                    }
                    Err(RingErr::CorruptPeer) => return Err(SysError::Fault),
                }
            }
        }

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
                TLS_NET_OPEN_SERVER_PEER | TLS_NET_OPEN_SERVER_ADMIN => {
                    let role = if rec.op == TLS_NET_OPEN_SERVER_PEER {
                        TlsRole::ServerPeer
                    } else {
                        TlsRole::ServerAdmin
                    };
                    if deploy_upload_conn == Some(rec.conn_id) {
                        deploy_upload_conn = None;
                    }
                    for s in &mut sessions {
                        if s.as_ref().is_some_and(|x| x.conn_id == rec.conn_id) {
                            *s = None;
                        }
                    }
                    let admin_cap_ok = role != TlsRole::ServerAdmin
                        || sessions
                            .iter()
                            .flatten()
                            .filter(|s| s.role == TlsRole::ServerAdmin)
                            .count()
                            < MAX_ADMIN_SESSIONS;
                    let placed = if admin_cap_ok
                        && let Some(dst) = sessions.iter_mut().find(|s| s.is_none())
                        && let Some(sess) =
                            TlsSession::new_server(rec.conn_id, role, srv_cfg.clone(), now_ms)
                    {
                        *dst = Some(sess);
                        true
                    } else {
                        false
                    };
                    if !placed {
                        push_net_cq_or_queue(
                            &mut net_cq,
                            &mut pending_net_cq,
                            TlsNetRec {
                                conn_id: rec.conn_id,
                                op: TLS_NET_CLOSE,
                                arg: 0,
                                len: 0,
                                _pad: 0,
                                data: [0; TLS_CHUNK_BYTES],
                            },
                        )?;
                    }
                }
                TLS_NET_OPEN_CLIENT_PEER => {
                    let remote_node = rec.arg as u64;
                    // Evict any existing session with the same conn_id OR same ClientPeer remote_node
                    // so a stale peer session can never shadow a fresh reconnect!
                    for s in &mut sessions {
                        if s.as_ref().is_some_and(|x| {
                            x.conn_id == rec.conn_id
                                || matches!(x.role, TlsRole::ClientPeer { remote_node: r } if r == remote_node)
                        }) {
                            *s = None;
                        }
                    }
                    let placed = if let Some(dst) = sessions.iter_mut().find(|s| s.is_none())
                        && let Some(mut sess) = TlsSession::new_client_peer(
                            rec.conn_id,
                            remote_node,
                            cli_cfg.clone(),
                            now_ms,
                        )
                    {
                        sess.drive(self_node_id, &mut scratch);
                        *dst = Some(sess);
                        true
                    } else {
                        false
                    };
                    if !placed {
                        push_net_cq_or_queue(
                            &mut net_cq,
                            &mut pending_net_cq,
                            TlsNetRec {
                                conn_id: rec.conn_id,
                                op: TLS_NET_CLOSE,
                                arg: 0,
                                len: 0,
                                _pad: 0,
                                data: [0; TLS_CHUNK_BYTES],
                            },
                        )?;
                    }
                }
                TLS_NET_OPEN_CLIENT_EGRESS => {
                    // `netd` confirms TCP Established for a `tlsd`-initiated egress socket: start ClientHello!
                    if let Some(sess) = sessions
                        .iter_mut()
                        .flatten()
                        .find(|s| s.conn_id == rec.conn_id && matches!(s.role, TlsRole::ClientEgress { .. }))
                    {
                        sess.awaiting_tcp = false;
                        sess.drive(self_node_id, &mut scratch);
                    }
                }
                TLS_NET_RX_DATA => {
                    let len = (rec.len as usize).min(TLS_CHUNK_BYTES);
                    let mut pause_for_admin_hdrs = false;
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
                            if sess.role == TlsRole::ServerAdmin
                                && !sess.admin_headers_checked
                                && find_http_header_end(&sess.rx_plain).is_some()
                            {
                                pause_for_admin_hdrs = true;
                            }
                        }
                    }
                    if pause_for_admin_hdrs {
                        break;
                    }
                }
                TLS_NET_CLOSED => {
                    if deploy_upload_conn == Some(rec.conn_id) {
                        deploy_upload_conn = None;
                    }
                    for s in &mut sessions {
                        if s.as_ref().is_some_and(|x| x.conn_id == rec.conn_id)
                            && let Some(mut sess) = s.take()
                            && let TlsRole::ClientEgress { host_io_id } = sess.role
                            && !sess.egress_replied
                        {
                            sess.drive(self_node_id, &mut scratch);
                            // Only treat EOF as authenticated HTTP termination if TLS 1.3
                            // `close_notify` (`sess.peer_closed`) was received (RFC 8446 §6.1).
                            let (st, body) = try_parse_http_response(&sess.rx_plain, sess.peer_closed)
                                .unwrap_or((0, Vec::new()));
                            push_egress_done(
                                &mut wasm_sq,
                                &mut pending_egress_replies,
                                &mut notify_wasm,
                                host_io_id,
                                st,
                                body,
                            )?;
                        }
                    }
                }
                _ => {}
            }
        }

        // 2. Drain outbound Raft peer RPCs (`status=0`), S3 egress requests (`status=1`),
        //    and Admin HTTP responses (`status>=200`) from `wasm-sys`.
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

            if cqe.status == TLS_WASM_CQE_PEER {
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
            } else if cqe.status == TLS_WASM_CQE_EGRESS {
                let host_io_id = cqe.req_id;
                let opened = if let Some(req) = decode_egress_wire(&cqe.data[..plen])
                    && req.target_id == EGRESS_TARGET_S3
                    && let Some((ip, port)) = s3_endpoint
                    && let Ok(method) = core::str::from_utf8(req.method)
                    && matches!(method, "GET" | "PUT" | "DELETE")
                    && let Ok(path) = core::str::from_utf8(req.path)
                    && path.starts_with('/')
                    && path.bytes().all(|b| (0x21..=0x7E).contains(&b))
                    && let Some(dst) = sessions.iter_mut().find(|s| s.is_none())
                {
                    let cid = (1u64 << 63) | next_egress_seq;
                    next_egress_seq = next_egress_seq.wrapping_add(1).max(1);
                    let http_req = build_signed_s3_http_request(method, path, req.body);
                    if let Some(sess) = TlsSession::new_client_egress(
                        cid,
                        host_io_id,
                        S3_HOST_SNI,
                        egress_cli_cfg.clone(),
                        http_req,
                        now_ms,
                    ) {
                        let mut open_rec = TlsNetRec {
                            conn_id: cid,
                            op: TLS_NET_OPEN_CLIENT_EGRESS,
                            arg: port as u32,
                            len: 4,
                            _pad: 0,
                            data: [0; TLS_CHUNK_BYTES],
                        };
                        open_rec.data[0..4].copy_from_slice(&ip);
                        push_net_cq_or_queue(&mut net_cq, &mut pending_net_cq, open_rec)?;
                        *dst = Some(sess);
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                if !opened {
                    push_egress_done(
                        &mut wasm_sq,
                        &mut pending_egress_replies,
                        &mut notify_wasm,
                        host_io_id,
                        0,
                        Vec::new(),
                    )?;
                }
            } else if (cqe.req_id & INTERNAL_WASM_REQ_BIT) != 0 {
                // Internal `core-raft` AppFloor reply (`GET` or `POST /_internal/app-floor/<app>`).
                let resp_body = &cqe.data[..plen];
                let mut handled_deploy = false;
                if let Some(dep) = active_deploy.as_ref() {
                    match &dep.phase {
                        DeployPhase::CheckingFloor { req_id, .. } if *req_id == cqe.req_id => {
                            handled_deploy = true;
                            let mut dep = active_deploy.take().unwrap();
                            let bundle = match dep.phase {
                                DeployPhase::CheckingFloor { bundle, .. } => bundle,
                                _ => Vec::new(),
                            };
                            let floor_check: Result<(), (u16, &'static [u8])> = if cqe.status == 404
                            {
                                Ok(())
                            } else if cqe.status == 200
                                && let Some(floor) = AppFloorWire::decode(resp_body)
                            {
                                if floor.format == APP_FORMAT_AP01
                                    && dep.format == APP_FORMAT_WM01
                                {
                                    Err((409, b"downgrade from ALKRAP01 rejected\n"))
                                } else if dep.version < floor.version {
                                    Err((409, b"stale app version\n"))
                                } else if dep.version == floor.version
                                    && (dep.format != floor.format
                                        || dep.body_sha256 != floor.body_sha256)
                                {
                                    Err((409, b"version hash mismatch\n"))
                                } else {
                                    Ok(())
                                }
                            } else {
                                Err((503, b"raft floor unavailable\n"))
                            };
                            match floor_check {
                                Err((st, msg)) => {
                                    reply_admin_session(
                                        &mut sessions,
                                        dep.conn_id,
                                        self_node_id,
                                        &mut scratch,
                                        st,
                                        msg,
                                    );
                                }
                                Ok(()) => {
                                    if worker_dead.iter().all(|&d| d) {
                                        reply_admin_session(
                                            &mut sessions,
                                            dep.conn_id,
                                            self_node_id,
                                            &mut scratch,
                                            503,
                                            b"worker unavailable\n",
                                        );
                                    } else if fence_wait.is_some()
                                        || !workers_caught_up(wacks, worker_dead, fenced_seq)
                                    {
                                        reply_admin_session(
                                            &mut sessions,
                                            dep.conn_id,
                                            self_node_id,
                                            &mut scratch,
                                            409,
                                            b"deploy in progress\n",
                                        );
                                    } else if let Some(prep_seq) = publish_deploy_seqlock(
                                        deploy_shm,
                                        &mut deploy_seqlock,
                                        DEPLOY_OP_PREPARE,
                                        0,
                                        dep.version,
                                        dep.app.as_bytes(),
                                        &bundle,
                                    ) {
                                        drop(bundle);
                                        let _ = notify_workers(&mut worker_dead);
                                        if worker_dead.iter().all(|&d| d) {
                                            fenced_seq = prep_seq;
                                            reply_admin_session(
                                                &mut sessions,
                                                dep.conn_id,
                                                self_node_id,
                                                &mut scratch,
                                                503,
                                                b"worker unavailable\n",
                                            );
                                        } else {
                                            dep.phase_seq = prep_seq;
                                            dep.phase = DeployPhase::Preparing {
                                                prepare_seq: prep_seq,
                                                timeout_ms: deploy_prepare_timeout_ms(
                                                    dep.object_count,
                                                ),
                                            };
                                            dep.phase_started_ms = now_ms;
                                            active_deploy = Some(dep);
                                        }
                                    } else {
                                        reply_admin_session(
                                            &mut sessions,
                                            dep.conn_id,
                                            self_node_id,
                                            &mut scratch,
                                            500,
                                            b"deploy staging error\n",
                                        );
                                    }
                                }
                            }
                        }
                        DeployPhase::SettingFloor {
                            req_id,
                            prepare_seq,
                        } if *req_id == cqe.req_id => {
                            handled_deploy = true;
                            let pseq = *prepare_seq;
                            let dep = active_deploy.as_mut().unwrap();
                            let floor_matched = cqe.status == 200
                                && AppFloorWire::decode(resp_body).is_some_and(|f| {
                                    f.version == dep.version
                                        && f.format == dep.format
                                        && f.body_sha256 == dep.body_sha256
                                });
                            if floor_matched {
                                if let Some(cseq) = publish_deploy_seqlock(
                                    deploy_shm,
                                    &mut deploy_seqlock,
                                    DEPLOY_OP_COMMIT,
                                    pseq,
                                    dep.version,
                                    dep.app.as_bytes(),
                                    &[],
                                ) {
                                    dep.phase = DeployPhase::Committing;
                                    dep.phase_seq = cseq;
                                    dep.phase_started_ms = now_ms;
                                    let _ = notify_workers(&mut worker_dead);
                                } else {
                                    let dep = active_deploy.take().unwrap();
                                    reply_admin_session(
                                        &mut sessions,
                                        dep.conn_id,
                                        self_node_id,
                                        &mut scratch,
                                        500,
                                        b"deploy sequence exhausted\n",
                                    );
                                }
                            } else {
                                let (abort_status, abort_msg) = match cqe.status {
                                    409 => (409, String::from("app floor conflict\n")),
                                    413 => (413, String::from("app floor quota exceeded\n")),
                                    _ => (
                                        504,
                                        String::from(
                                            "deploy floor outcome unknown (retry same bundle)\n",
                                        ),
                                    ),
                                };
                                if let Some(aseq) = publish_deploy_seqlock(
                                    deploy_shm,
                                    &mut deploy_seqlock,
                                    DEPLOY_OP_ABORT,
                                    pseq,
                                    dep.version,
                                    dep.app.as_bytes(),
                                    &[],
                                ) {
                                    dep.phase = DeployPhase::Aborting {
                                        status: abort_status,
                                        msg: abort_msg,
                                    };
                                    dep.phase_seq = aseq;
                                    dep.phase_started_ms = now_ms;
                                    let _ = notify_workers(&mut worker_dead);
                                } else {
                                    let dep = active_deploy.take().unwrap();
                                    reply_admin_session(
                                        &mut sessions,
                                        dep.conn_id,
                                        self_node_id,
                                        &mut scratch,
                                        abort_status,
                                        abort_msg.as_bytes(),
                                    );
                                }
                            }
                        }
                        _ => {}
                    }
                }
                if !handled_deploy
                    && let Some(pos) = pending_app_inspects
                        .iter()
                        .position(|p| p.req_id == cqe.req_id)
                {
                    let insp = pending_app_inspects.swap_remove(pos);
                    if cqe.status == 200 {
                        let floor = AppFloorWire::decode(resp_body);
                        let line = format_app_status_line(&insp.app, floor, wacks);
                        reply_admin_session(
                            &mut sessions,
                            insp.conn_id,
                            self_node_id,
                            &mut scratch,
                            200,
                            line.as_bytes(),
                        );
                    } else if cqe.status == 404 {
                        let s0 = read_worker_app_slot(wacks[0], &insp.app);
                        let s1 = read_worker_app_slot(wacks[1], &insp.app);
                        if s0.is_some() || s1.is_some() {
                            let line = format_app_status_line(&insp.app, None, wacks);
                            reply_admin_session(
                                &mut sessions,
                                insp.conn_id,
                                self_node_id,
                                &mut scratch,
                                200,
                                line.as_bytes(),
                            );
                        } else {
                            reply_admin_session(
                                &mut sessions,
                                insp.conn_id,
                                self_node_id,
                                &mut scratch,
                                404,
                                b"app not found\n",
                            );
                        }
                    } else {
                        reply_admin_session(
                            &mut sessions,
                            insp.conn_id,
                            self_node_id,
                            &mut scratch,
                            503,
                            b"raft floor unavailable\n",
                        );
                    }
                }
            } else {
                // Authenticated admin HTTP response: format HTTP/1.1, encrypt, close_notify, then close.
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

        // 3. Drive sessions, enforce handshake/egress timeouts, dispatch plaintext, flush ciphertext.
        for slot in &mut sessions {
            let Some(sess) = slot.as_mut() else {
                continue;
            };
            // Close stalled unauthenticated handshakes (:9000 slowloris defense), timed-out egress,
            // and stalled/idle post-handshake `:8443` admin sessions.
            if !sess.closing {
                let elapsed = now_ms.saturating_sub(sess.created_ms);
                let admin_timeout = if active_deploy
                    .as_ref()
                    .is_some_and(|d| d.conn_id == sess.conn_id)
                {
                    ADMIN_DEPLOY_SESSION_TIMEOUT_MS
                } else {
                    ADMIN_REQ_TIMEOUT_MS
                };
                if (sess.authed.is_none() && elapsed >= HANDSHAKE_TIMEOUT_MS)
                    || (sess.role == TlsRole::ServerAdmin && elapsed >= admin_timeout)
                    || (matches!(sess.role, TlsRole::ClientEgress { .. })
                        && elapsed >= EGRESS_TIMEOUT_MS)
                {
                    sess.closing = true;
                }
            }

            sess.drive(self_node_id, &mut scratch);

            // Clean up admin sessions whose peer sent TLS `close_notify` with 0 or incomplete bytes.
            if !sess.closing
                && sess.role == TlsRole::ServerAdmin
                && !sess.admin_req_sent
                && sess.peer_closed
            {
                sess.rx_plain = Vec::new();
                sess.rx_plain_cap = 0;
                sess.closing = true;
            }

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
                        if !sess.admin_req_sent {
                            if let Some(hdr_end) = find_http_header_end(&sess.rx_plain) {
                                if hdr_end > MAX_ADMIN_HEADER_BYTES {
                                    sess.admin_req_sent = true;
                                    sess.rx_plain_cap = 0;
                                    sess.tx_plain
                                        .push_back(format_http_response(431, b"headers too large\n"));
                                    sess.close_after_tx = true;
                                    sess.rx_plain = Vec::new();
                                    sess.drive(self_node_id, &mut scratch);
                                    did_work = true;
                                } else if has_cross_site_browser_headers(&sess.rx_plain[..hdr_end])
                                {
                                    sess.admin_req_sent = true;
                                    sess.rx_plain_cap = 0;
                                    sess.tx_plain
                                        .push_back(format_http_response(403, b"csrf rejected\n"));
                                    sess.close_after_tx = true;
                                    sess.rx_plain = Vec::new();
                                    sess.drive(self_node_id, &mut scratch);
                                    did_work = true;
                                } else {
                                    match parse_http_request_head_with_max_body(
                                        &sess.rx_plain[..hdr_end],
                                        MAX_APP_BUNDLE_BYTES,
                                    ) {
                                        Err(status) => {
                                            sess.admin_req_sent = true;
                                            sess.rx_plain_cap = 0;
                                            let msg: &[u8] = if status == 413 {
                                                b"payload too large\n"
                                            } else {
                                                b"bad request\n"
                                            };
                                            sess.tx_plain
                                                .push_back(format_http_response(status, msg));
                                            sess.close_after_tx = true;
                                            sess.rx_plain = Vec::new();
                                            sess.drive(self_node_id, &mut scratch);
                                            did_work = true;
                                        }
                                        Ok((method, path, cl)) => {
                                            let is_deploy = method == b"POST"
                                                && path.starts_with(b"/admin/deploy/");
                                            let total_needed = hdr_end + cl;

                                            // Pre-body admission: reject oversize non-deploy bodies,
                                            // invalid app names, concurrent deploy uploads (429),
                                            // active/fenced deploys (409), dead workers (503), or OOM
                                            // BEFORE allocating or buffering up to 248 KiB!
                                            let mut early_err: Option<(u16, &'static [u8])> = None;
                                            let mut need_reserve = false;
                                            if !is_deploy && cl > MAX_HTTP_REQ_BODY_LEN {
                                                early_err = Some((413, b"payload too large\n"));
                                            } else if sess.rx_plain.len() > total_needed {
                                                early_err = Some((400, b"bad request\n"));
                                            } else if !sess.admin_headers_checked {
                                                if is_deploy {
                                                    let app_bytes = &path[b"/admin/deploy/".len()..];
                                                    if !is_valid_app_name(app_bytes) {
                                                        early_err = Some((400, b"bad app name\n"));
                                                    } else if worker_dead.iter().all(|&d| d) {
                                                        early_err =
                                                            Some((503, b"worker unavailable\n"));
                                                    } else if deploy_upload_conn
                                                        .is_some_and(|cid| cid != sess.conn_id)
                                                    {
                                                        early_err = Some((
                                                            429,
                                                            b"concurrent deploy upload rejected\n",
                                                        ));
                                                    } else if active_deploy.is_some()
                                                        || fence_wait.is_some()
                                                        || !workers_caught_up(
                                                            wacks,
                                                            worker_dead,
                                                            fenced_seq,
                                                        )
                                                    {
                                                        early_err =
                                                            Some((409, b"deploy in progress\n"));
                                                    }
                                                }
                                                if early_err.is_none() {
                                                    if sess.rx_plain.len() < total_needed {
                                                        need_reserve = true;
                                                    } else {
                                                        sess.admin_headers_checked = true;
                                                    }
                                                }
                                            }

                                            if early_err.is_none() && need_reserve {
                                                let extra =
                                                    total_needed.saturating_sub(sess.rx_plain.len());
                                                if sess.rx_plain.try_reserve_exact(extra).is_err() {
                                                    early_err = Some((503, b"out of memory\n"));
                                                } else {
                                                    if is_deploy {
                                                        deploy_upload_conn = Some(sess.conn_id);
                                                    }
                                                    sess.rx_plain_cap = total_needed;
                                                    sess.admin_headers_checked = true;
                                                    sess.drive(self_node_id, &mut scratch);
                                                    did_work = true;
                                                }
                                                if let Some((status, msg)) = early_err {
                                                    sess.admin_req_sent = true;
                                                    sess.rx_plain_cap = 0;
                                                    sess.tx_plain.push_back(format_http_response(
                                                        status, msg,
                                                    ));
                                                    sess.close_after_tx = true;
                                                    sess.rx_plain = Vec::new();
                                                    sess.drive(self_node_id, &mut scratch);
                                                    did_work = true;
                                                }
                                            } else if let Some((status, msg)) = early_err {
                                                sess.admin_req_sent = true;
                                                sess.rx_plain_cap = 0;
                                                sess.tx_plain
                                                    .push_back(format_http_response(status, msg));
                                                sess.close_after_tx = true;
                                                sess.rx_plain = Vec::new();
                                                sess.drive(self_node_id, &mut scratch);
                                                did_work = true;
                                            } else if sess.rx_plain.len() == total_needed {
                                                sess.admin_req_sent = true;
                                                sess.rx_plain_cap = 0;
                                                if deploy_upload_conn == Some(sess.conn_id) {
                                                    deploy_upload_conn = None;
                                                }
                                                let body = &sess.rx_plain[hdr_end..total_needed];
                                                if method == b"POST" && path == b"/admin/egress/s3" {
                                                    if let Some((ip, port)) = parse_ipv4_port(body) {
                                                        s3_endpoint = Some((ip, port));
                                                        uprintln!(
                                                            "{TAG}: configured S3 egress {}.{}.{}.{}:{port} (SNI={S3_HOST_SNI})",
                                                            ip[0], ip[1], ip[2], ip[3]
                                                        );
                                                        sess.tx_plain.push_back(
                                                            format_http_response(
                                                                200,
                                                                b"s3 configured\n",
                                                            ),
                                                        );
                                                    } else {
                                                        sess.tx_plain.push_back(
                                                            format_http_response(
                                                                400,
                                                                b"bad s3 endpoint\n",
                                                            ),
                                                        );
                                                    }
                                                    sess.close_after_tx = true;
                                                } else if method == b"GET" && path == b"/admin/workers" {
                                                    // Note: worker counters are untrusted self-reported telemetry.
                                                    let msg = format!(
                                                        "w0_reqs={} w0_apps={} w0_traps={} w0_caps_denied={} w1_reqs={} w1_apps={} w1_traps={} w1_caps_denied={}\n",
                                                        unsafe { (*wack0).reqs_served.load(Ordering::Relaxed) },
                                                        unsafe { (*wack0).deployed_apps.load(Ordering::Relaxed) },
                                                        unsafe { (*wack0).traps_total.load(Ordering::Relaxed) },
                                                        unsafe { (*wack0).caps_denied_total.load(Ordering::Relaxed) },
                                                        unsafe { (*wack1).reqs_served.load(Ordering::Relaxed) },
                                                        unsafe { (*wack1).deployed_apps.load(Ordering::Relaxed) },
                                                        unsafe { (*wack1).traps_total.load(Ordering::Relaxed) },
                                                        unsafe { (*wack1).caps_denied_total.load(Ordering::Relaxed) },
                                                    );
                                                    sess.tx_plain.push_back(format_http_response(
                                                        200,
                                                        msg.as_bytes(),
                                                    ));
                                                    sess.close_after_tx = true;
                                                } else if method == b"GET" && path == b"/admin/apps" {
                                                    let names = list_worker_apps(wacks);
                                                    let caps_denied = unsafe {
                                                        (*wack0)
                                                            .caps_denied_total
                                                            .load(Ordering::Relaxed)
                                                    }
                                                    .saturating_add(unsafe {
                                                        (*wack1)
                                                            .caps_denied_total
                                                            .load(Ordering::Relaxed)
                                                    });
                                                    let mut msg = String::new();
                                                    if names.is_empty() {
                                                        let _ = writeln!(
                                                            msg,
                                                            "apps=0 caps_denied={caps_denied}"
                                                        );
                                                    } else {
                                                        for name in &names {
                                                            let s0 = read_worker_app_slot(
                                                                wacks[0], name,
                                                            );
                                                            let s1 = read_worker_app_slot(
                                                                wacks[1], name,
                                                            );
                                                            let fmt = s0
                                                                .or(s1)
                                                                .map_or(0, |s| s.format);
                                                            let _ = writeln!(
                                                                msg,
                                                                "app={name} format={fmt} w0_ver={} w0_objs={} w0_reqs={} w0_traps={} w1_ver={} w1_objs={} w1_reqs={} w1_traps={}",
                                                                s0.map_or(0, |s| s.version),
                                                                s0.map_or(0, |s| s.object_count),
                                                                s0.map_or(0, |s| s.reqs),
                                                                s0.map_or(0, |s| s.traps),
                                                                s1.map_or(0, |s| s.version),
                                                                s1.map_or(0, |s| s.object_count),
                                                                s1.map_or(0, |s| s.reqs),
                                                                s1.map_or(0, |s| s.traps),
                                                            );
                                                        }
                                                        let _ = writeln!(
                                                            msg,
                                                            "caps_denied={caps_denied}"
                                                        );
                                                    }
                                                    sess.tx_plain.push_back(format_http_response(
                                                        200,
                                                        msg.as_bytes(),
                                                    ));
                                                    sess.close_after_tx = true;
                                                } else if method == b"GET"
                                                    && let Some(app_bytes) =
                                                        path.strip_prefix(b"/admin/apps/")
                                                {
                                                    if !is_valid_app_name(app_bytes)
                                                        || pending_app_inspects.len()
                                                            >= MAX_ADMIN_SESSIONS
                                                    {
                                                        let (st, m): (u16, &[u8]) =
                                                            if !is_valid_app_name(app_bytes) {
                                                                (400, b"bad app name\n")
                                                            } else {
                                                                (503, b"busy\n")
                                                            };
                                                        sess.tx_plain.push_back(
                                                            format_http_response(st, m),
                                                        );
                                                        sess.close_after_tx = true;
                                                    } else {
                                                        let app_str = String::from(
                                                            core::str::from_utf8(app_bytes)
                                                                .unwrap_or("app"),
                                                        );
                                                        let req_id = INTERNAL_WASM_REQ_BIT
                                                            | next_internal_req_seq;
                                                        next_internal_req_seq =
                                                            next_internal_req_seq
                                                                .wrapping_add(1)
                                                                .max(1);
                                                        let floor_path = format!(
                                                            "/_internal/app-floor/{app_str}"
                                                        );
                                                        if send_internal_wasm_http(
                                                            &mut wasm_sq,
                                                            &mut notify_wasm,
                                                            req_id,
                                                            b"GET",
                                                            floor_path.as_bytes(),
                                                            b"",
                                                        )? {
                                                            pending_app_inspects.push(
                                                                PendingAppInspect {
                                                                    req_id,
                                                                    conn_id: sess.conn_id,
                                                                    app: app_str,
                                                                    started_ms: now_ms,
                                                                },
                                                            );
                                                        } else {
                                                            sess.tx_plain.push_back(
                                                                format_http_response(
                                                                    503, b"busy\n",
                                                                ),
                                                            );
                                                            sess.close_after_tx = true;
                                                        }
                                                    }
                                                } else if is_deploy {
                                                    let app_bytes = &path[b"/admin/deploy/".len()..];
                                                    if !is_valid_app_name(app_bytes) {
                                                        sess.tx_plain.push_back(format_http_response(
                                                            400,
                                                            b"bad app name\n",
                                                        ));
                                                        sess.close_after_tx = true;
                                                    } else if worker_dead.iter().all(|&d| d) {
                                                        sess.tx_plain.push_back(format_http_response(
                                                            503,
                                                            b"worker unavailable\n",
                                                        ));
                                                        sess.close_after_tx = true;
                                                    } else if active_deploy.is_some()
                                                        || fence_wait.is_some()
                                                        || !workers_caught_up(
                                                            wacks,
                                                            worker_dead,
                                                            fenced_seq,
                                                        )
                                                    {
                                                        sess.tx_plain.push_back(format_http_response(
                                                            409,
                                                            b"deploy in progress\n",
                                                        ));
                                                        sess.close_after_tx = true;
                                                    } else {
                                                        match validate_incoming_bundle(
                                                            &deploy_pubkey,
                                                            app_bytes,
                                                            body,
                                                        ) {
                                                            Err((st, msg)) => {
                                                                sess.tx_plain.push_back(
                                                                    format_http_response(st, msg),
                                                                );
                                                                sess.close_after_tx = true;
                                                            }
                                                            Ok(valid) => {
                                                                let app_str = String::from(
                                                                    core::str::from_utf8(app_bytes)
                                                                        .unwrap_or("app"),
                                                                );
                                                                let req_id = INTERNAL_WASM_REQ_BIT
                                                                    | next_internal_req_seq;
                                                                next_internal_req_seq =
                                                                    next_internal_req_seq
                                                                        .wrapping_add(1)
                                                                        .max(1);
                                                                let floor_path = format!(
                                                                    "/_internal/app-floor/{app_str}"
                                                                );
                                                                if send_internal_wasm_http(
                                                                    &mut wasm_sq,
                                                                    &mut notify_wasm,
                                                                    req_id,
                                                                    b"GET",
                                                                    floor_path.as_bytes(),
                                                                    b"",
                                                                )? {
                                                                    let deploy_num = next_deploy_num;
                                                                    next_deploy_num = next_deploy_num
                                                                        .wrapping_add(1)
                                                                        .max(1);
                                                                    // Reuse `sess.rx_plain` allocation in-place (zero 248 KiB double-copy!).
                                                                    let mut bundle = core::mem::take(
                                                                        &mut sess.rx_plain,
                                                                    );
                                                                    bundle.drain(..hdr_end);
                                                                    let fmt_lbl = if valid.format
                                                                        == APP_FORMAT_AP01
                                                                    {
                                                                        "ALKRAP01"
                                                                    } else {
                                                                        "ALKRWM01"
                                                                    };
                                                                    uprintln!(
                                                                        "{TAG}: verified Ed25519 {fmt_lbl} deploy '{app_str}' v{} ({}B cwasm, objs={}) seq={deploy_num}",
                                                                        valid.version,
                                                                        valid.cwasm_len,
                                                                        valid.object_count
                                                                    );
                                                                    active_deploy =
                                                                        Some(ActiveDeploy {
                                                                            conn_id: sess.conn_id,
                                                                            deploy_num,
                                                                            phase_seq: 0,
                                                                            phase: DeployPhase::CheckingFloor {
                                                                                req_id,
                                                                                bundle,
                                                                            },
                                                                            app: app_str,
                                                                            version: valid.version,
                                                                            format: valid.format,
                                                                            body_sha256: valid
                                                                                .body_sha256,
                                                                            object_count: valid
                                                                                .object_count,
                                                                            phase_started_ms: now_ms,
                                                                        });
                                                                } else {
                                                                    sess.tx_plain.push_back(
                                                                        format_http_response(
                                                                            503,
                                                                            b"raft floor ring busy\n",
                                                                        ),
                                                                    );
                                                                    sess.close_after_tx = true;
                                                                }
                                                            }
                                                        }
                                                    }
                                                } else if path.starts_with(b"/_internal/") {
                                                    // External `:8443` `admin.pem` sessions MUST NEVER reach
                                                    // internal `tlsd`-only endpoints (bypasses Ed25519 deploy key!).
                                                    sess.tx_plain.push_back(format_http_response(
                                                        403,
                                                        b"forbidden\n",
                                                    ));
                                                    sess.close_after_tx = true;
                                                } else {
                                                    let mut sqe = NetSqe {
                                                        req_id: sess.conn_id,
                                                        len: 0,
                                                        _pad: 0,
                                                        data: [0; NET_PAYLOAD_BYTES],
                                                    };
                                                    if let Some(n) = encode_http_wire(
                                                        &mut sqe.data,
                                                        method,
                                                        path,
                                                        body,
                                                    ) {
                                                        sqe.len = n as u32;
                                                        match wasm_sq.try_push(sqe) {
                                                            Ok(()) => notify_wasm = true,
                                                            Err(RingErr::Full) => {
                                                                sess.tx_plain.push_back(
                                                                    format_http_response(
                                                                        503, b"busy\n",
                                                                    ),
                                                                );
                                                                sess.close_after_tx = true;
                                                            }
                                                            Err(RingErr::CorruptPeer) => {
                                                                return Err(SysError::Fault);
                                                            }
                                                        }
                                                    } else {
                                                        sess.tx_plain.push_back(
                                                            format_http_response(
                                                                400,
                                                                b"bad request\n",
                                                            ),
                                                        );
                                                        sess.close_after_tx = true;
                                                    }
                                                }
                                                sess.rx_plain = Vec::new();
                                                sess.drive(self_node_id, &mut scratch);
                                                did_work = true;
                                            }
                                        }
                                    }
                                }
                            } else if sess.rx_plain.len() > MAX_ADMIN_HEADER_BYTES {
                                sess.admin_req_sent = true;
                                sess.rx_plain_cap = 0;
                                sess.tx_plain
                                    .push_back(format_http_response(431, b"headers too large\n"));
                                sess.close_after_tx = true;
                                sess.rx_plain = Vec::new();
                                sess.drive(self_node_id, &mut scratch);
                                did_work = true;
                            }
                        }
                    }
                    Some(AuthedPeer::Egress) => {
                        if let TlsRole::ClientEgress { host_io_id } = sess.role
                            && !sess.egress_replied
                            && let Some((st, body)) =
                                try_parse_http_response(&sess.rx_plain, sess.peer_closed)
                        {
                            sess.egress_replied = true;
                            sess.close_after_tx = true;
                            sess.rx_plain.clear();
                            push_egress_done(
                                &mut wasm_sq,
                                &mut pending_egress_replies,
                                &mut notify_wasm,
                                host_io_id,
                                st,
                                body,
                            )?;
                            sess.drive(self_node_id, &mut scratch);
                            did_work = true;
                        }
                    }
                    None => {}
                }
            }

            // If an egress session closed/failed before delivering a reply, send status=0 error cleanly.
            if let TlsRole::ClientEgress { host_io_id } = sess.role
                && !sess.egress_replied
                && (sess.closing || sess.peer_closed)
            {
                // Only allow close-delimited HTTP completion when TLS `close_notify` arrived.
                let (st, body) =
                    try_parse_http_response(&sess.rx_plain, sess.peer_closed)
                        .unwrap_or((0, Vec::new()));
                sess.egress_replied = true;
                sess.closing = true;
                push_egress_done(
                    &mut wasm_sq,
                    &mut pending_egress_replies,
                    &mut notify_wasm,
                    host_io_id,
                    st,
                    body,
                )?;
                did_work = true;
            }

            // Flush encrypted ciphertext chunks to `netd` (`SHM_NET_TLS` CQ).
            if pending_net_cq.is_empty() {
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
            }

            // Once response (including TLS 1.3 close_notify) or TLS error flushed all ciphertext, close.
            let done_closing = (sess.closing
                || (sess.close_after_tx
                    && sess.tx_plain.is_empty()
                    && (sess.close_notify_sent || sess.authed.is_none())))
                && sess.tx_cipher.is_empty()
                && pending_net_cq.is_empty();
            if done_closing {
                let close_rec = TlsNetRec {
                    conn_id: sess.conn_id,
                    op: TLS_NET_CLOSE,
                    arg: 0,
                    len: 0,
                    _pad: 0,
                    data: [0; TLS_CHUNK_BYTES],
                };
                match net_cq.try_push(close_rec) {
                    Ok(()) => {
                        if deploy_upload_conn == Some(sess.conn_id) {
                            deploy_upload_conn = None;
                        }
                        *slot = None;
                        did_work = true;
                    }
                    Err(RingErr::Full) => {}
                    Err(RingErr::CorruptPeer) => {
                        uprintln!("{TAG}: FAIL netd TLS CQ ring corrupt -- exiting loudly");
                        return Err(SysError::Fault);
                    }
                }
            }
        }

        if notify_wasm && let Err(e) = user::notify(TLSD_CAP_WASM_EP) {
            uprintln!("{TAG}: FAIL wasm-sys notify error {e} -- exiting loudly");
            return Err(e);
        }

        // Sleep in `ipc_recv` only when completely idle (zero pending TX, zero active handshakes/egress/deploys).
        let has_pending_work = active_deploy.is_some()
            || fence_wait.is_some()
            || deploy_upload_conn.is_some()
            || !pending_app_inspects.is_empty()
            || !pending_net_cq.is_empty()
            || pending_cluster_cfg.is_some()
            || !pending_egress_replies.is_empty()
            || sessions.iter().flatten().any(|s| {
                !s.tx_cipher.is_empty()
                    || !s.tx_plain.is_empty()
                    || s.closing
                    || s.close_after_tx
                    || s.authed.is_none()
                    || s.role == TlsRole::ServerAdmin
                    || matches!(s.role, TlsRole::ClientEgress { .. })
            });
        if !did_work {
            if has_pending_work {
                user::yield_now();
                continue;
            }
            let (badge, words) = user::ipc_recv(TLSD_CAP_EP)?;
            if badge == NOTIFY_BADGE {
                let _mask = words[0] & (NETD_TLSD_BADGE.0 | WASM_TLSD_BADGE.0 | WORKER_TLSD_BADGE.0);
            } else {
                let _ = user::ipc_reply([SysError::Perm.to_raw() as u64, 0, 0, 0]);
            }
        }
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(arg0: u64) -> ! {
    match run(arg0) {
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
