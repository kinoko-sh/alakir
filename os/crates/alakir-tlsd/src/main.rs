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

mod acme;
mod caps;
mod deploy;
mod session;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::panic::PanicInfo;
use core::sync::atomic::Ordering;

use alakir_heap::OsHeap;
use alakir_os_abi::{
    APP_FORMAT_AP01, APP_FORMAT_AP02, AppFloorListIter, AppFloorWire, CMD_ERR_CAP_DENIED,
    CMD_ERR_IO, CMD_ERR_NOT_FOUND, CMD_ERR_TIMEOUT, EGRESS_METHOD_HEAD, EGRESS_TARGET_S3,
    MAX_APP_BUNDLE_BYTES, MAX_EGRESS_BODY_LEN, MAX_HTTP_BODY_LEN, MAX_HTTP_REQ_BODY_LEN,
    MAX_PEER_MSG_LEN, WorkerCapReq, decode_egress_wire, decode_worker_cap_req, encode_cluster_cfg,
    encode_egress_done, encode_http_wire, encode_ingress_acme_ctl, encode_ingress_route_ctl,
    encode_peer_msg, find_http_header_end, format_s3_app_bundle_path, is_valid_acme_key_auth,
    is_valid_acme_token, is_valid_app_name, is_valid_hostname, normalize_dns_host,
    parse_http_request_head_with_max_body,
};
use alakir_ring::{
    ACK_OK, DEPLOY_OP_ABORT, DEPLOY_OP_CHUNK, DEPLOY_OP_COMMIT, DEPLOY_OP_PREPARE,
    DEPLOY_SHM_MAX_BUNDLE, DeployShm, INGRESS_CTL_APP_SYNC_BEGIN, INGRESS_CTL_APP_SYNC_ROUTE,
    INGRESS_CTL_SET_ACME, INTERNAL_WASM_REQ_BIT, NET_RING_CAP, NET_SLAB_BYTES, NetCqProducer,
    NetSqConsumer, NetTlsChannel, NetWasmChannel, RingErr, TLS_CHUNK_BYTES, TLS_NET_CLOSE,
    TLS_NET_CLOSED, TLS_NET_DNS_QUERY, TLS_NET_DNS_RESULT, TLS_NET_DNS_SET_SERVER,
    TLS_NET_OPEN_CLIENT_EGRESS, TLS_NET_OPEN_CLIENT_PEER, TLS_NET_OPEN_SERVER_ADMIN,
    TLS_NET_OPEN_SERVER_PEER, TLS_NET_OPEN_SERVER_PUBLIC_HTTPS, TLS_NET_RX_DATA, TLS_NET_RX_EOF,
    TLS_NET_TX_ACK, TLS_NET_TX_DATA, TLS_RING_CAP, TLS_WASM_CQE_EGRESS, TLS_WASM_CQE_PEER,
    TlsNetRec, WorkerAckShm,
};
use alakir_syscall::{
    INGRESS_TLSD_BADGE, NETD_TLSD_BADGE, NOTIFY_BADGE, SysError, TLSD_CAP_EP, TLSD_CAP_INGRESS_EP,
    TLSD_CAP_NET_EP, TLSD_CAP_SHM_DEPLOY, TLSD_CAP_SHM_INGRESS, TLSD_CAP_SHM_NET,
    TLSD_CAP_SHM_WACK0, TLSD_CAP_SHM_WACK1, TLSD_CAP_SHM_WASM, TLSD_CAP_SHM_WCAP0,
    TLSD_CAP_SHM_WCAP1, TLSD_CAP_WASM_EP, TLSD_CAP_WORKER0_EP, TLSD_CAP_WORKER1_EP, VirtAddr,
    WASM_TLSD_BADGE, WORKER_COUNT, WORKER_TLSD_BADGE, unpack_boot_cluster_cfg, uprintln, user,
};
use alakir_tls_crypto::{
    AcmeP256Key, MAX_PUBLIC_CERT_PEM_BYTES, MAX_PUBLIC_TLS_CERTS, S3EndpointConfig,
    SniCertResolver, build_mtls_client_config, build_mtls_server_config,
    build_public_egress_client_config, build_tls_client_config, crypto_provider,
    current_unix_secs, parse_s3_config_body, random_u32, seed_rng, set_wall_clock_secs,
};
use zeroize::{Zeroize, Zeroizing};

use crate::acme::{
    ACME_JOB_TIMEOUT_MS, AcmeHttpResponse, AcmeJob, AcmePhase, AcmeStepOutcome,
    DEFAULT_ACME_DIRECTORY_URL, DNS_WAIT_TIMEOUT_MS, DnsCache, MAX_PENDING_DNS_WAITERS,
    MAX_PENDING_DNS_WAITS, PendingDnsKind, PendingDnsWait, is_valid_dns_server_ipv4,
    parse_https_url, try_parse_acme_http_response, try_parse_http_response_strict,
};

use crate::caps::{
    ALLOW_QEMU_SLIRP_GATEWAY, AppPolicySlot, EgressHostTable, SecretStore,
    build_user_egress_http_head, is_allowed_egress_ipv4,
};

use crate::deploy::{
    ActiveDeploy, AppRouteEntry, BootReloadState, DEPLOY_PHASE_TIMEOUT_MS,
    DEPLOY_QUARANTINE_TIMEOUT_MS, DeployPhase, FenceWaitAbort, PendingAppInspect, ack_code_label,
    deploy_prepare_timeout_ms, exceeds_global_route_limit, format_app_status_line,
    has_cross_app_route_conflict, list_worker_apps, map_ack_code_to_http, notify_workers,
    publish_deploy_seqlock, quarantine_stale_workers, read_worker_app_slot, reply_admin_session,
    send_internal_wasm_http, start_bundle_publish, validate_incoming_bundle, workers_caught_up,
    workers_have_app_version,
};
use crate::session::{
    ACME_HTTP_TIMEOUT_MS, ADMIN_DEPLOY_SESSION_TIMEOUT_MS, ADMIN_REQ_TIMEOUT_MS, AuthedPeer,
    BUNDLE_S3_TIMEOUT_MS, CA_DER, EGRESS_TIMEOUT_MS, HANDSHAKE_TIMEOUT_MS, INITIAL_TLS_TX_CREDIT,
    MAX_ADMIN_HEADER_BYTES, MAX_ADMIN_SESSIONS, MAX_CIPHER_BUF, MAX_PUBLIC_HTTPS_SESSIONS,
    MAX_TLS_SESSIONS, MAX_TX_PLAIN_QUEUE, MAX_USER_EGRESS_SESSIONS, PEER_FRAME_HDR,
    PUBLIC_HTTPS_TIMEOUT_MS, S3BundleOp, TLS_SCRATCH_BYTES, TlsRole, TlsSession,
    has_cross_site_browser_headers, node_identity, parse_ipv4_port, push_egress_done,
    push_net_cq_or_queue, try_parse_http_response, try_take_http_response_in_place,
};

pub(crate) const TAG: &str = "EL0[tlsd]";

#[global_allocator]
static HEAP: OsHeap = OsHeap::new_os();

// Above `USER_STACK_BASE` (0x0200_0000..0x0202_0000).
const SHM_NET_VA: VirtAddr = VirtAddr(0x0300_0000);
const SHM_WASM_VA: VirtAddr = VirtAddr(0x0310_0000);
const SHM_DEPLOY_VA: VirtAddr = VirtAddr(0x0320_0000);
const SHM_WACK0_VA: VirtAddr = VirtAddr(0x0330_0000);
const SHM_WACK1_VA: VirtAddr = VirtAddr(0x0331_0000);
const SHM_WCAP0_VA: VirtAddr = VirtAddr(0x0340_0000);
const SHM_WCAP1_VA: VirtAddr = VirtAddr(0x0350_0000);
const SHM_INGRESS_VA: VirtAddr = VirtAddr(0x0360_0000);

static DEPLOY_PUBKEY_RAW: &[u8] = include_bytes!(env!("ALAKIR_DEPLOY_PUB"));

const RESERVED_CONN_ID_MASK: u64 = (1u64 << 63) | INTERNAL_WASM_REQ_BIT;
const CONN_ID_SEQ_MASK: u64 = INTERNAL_WASM_REQ_BIT - 1;

fn alloc_internal_req_id(next: &mut u64) -> u64 {
    let seq = ((*next) & CONN_ID_SEQ_MASK).max(1);
    let next_seq = seq.wrapping_add(1) & CONN_ID_SEQ_MASK;
    *next = if next_seq == 0 { 1 } else { next_seq };
    INTERNAL_WASM_REQ_BIT | seq
}

fn alloc_egress_conn_id(next: &mut u64) -> u64 {
    let seq = ((*next) & CONN_ID_SEQ_MASK).max(1);
    let next_seq = seq.wrapping_add(1) & CONN_ID_SEQ_MASK;
    *next = if next_seq == 0 { 1 } else { next_seq };
    (1u64 << 63) | seq
}

const MAX_PENDING_WORKER_CAP_CQ: usize = 16;
const INITIAL_INGRESS_TX_CREDIT: usize = 16 * 1024;
const MAX_PENDING_INGRESS_CTL: usize = 96;
const MAX_PENDING_INGRESS_STREAM: usize = 64;

/// Zero-allocation error reply + zeroizing payload reply queued for `SHM_TLS_WORKER{0,1}` CQ.
enum WorkerCapReply {
    Err { cap_req_id: u64, code: u8 },
    Ok { cap_req_id: u64, status: u16, body: Vec<u8> },
}

impl WorkerCapReply {
    fn zeroize_payload(&mut self) {
        if let Self::Ok { body, .. } = self {
            body.zeroize();
        }
    }
}

/// Push a worker capability reply into the bounded queue (drops & zeroizes oldest on saturation
/// so timed-out completions can NEVER grow `pending_worker_cap_cq` unboundedly!).
fn push_worker_cap_reply(q: &mut VecDeque<WorkerCapReply>, reply: WorkerCapReply) {
    while q.len() >= MAX_PENDING_WORKER_CAP_CQ {
        if let Some(mut dropped) = q.pop_front() {
            dropped.zeroize_payload();
        }
    }
    q.push_back(reply);
}

fn abort_session_by_id(sessions: &mut [Option<TlsSession>; MAX_TLS_SESSIONS], cid: u64) {
    if cid == 0 {
        return;
    }
    if let Some(sess) = sessions.iter_mut().flatten().find(|s| s.conn_id == cid) {
        sess.egress_replied = true;
        sess.closing = true;
        sess.abort_tx();
        sess.rx_plain.zeroize();
        sess.rx_plain.clear();
    }
}

fn push_ingress_ctl(pending: &mut VecDeque<TlsNetRec>, rec: TlsNetRec) -> bool {
    if pending.len() >= MAX_PENDING_INGRESS_CTL || pending.try_reserve(1).is_err() {
        return false;
    }
    pending.push_back(rec);
    true
}

fn push_ingress_stream(pending: &mut VecDeque<TlsNetRec>, rec: TlsNetRec) -> bool {
    if pending.len() >= MAX_PENDING_INGRESS_STREAM || pending.try_reserve(1).is_err() {
        return false;
    }
    pending.push_back(rec);
    true
}

fn push_ingress_closed(pending: &mut VecDeque<TlsNetRec>, cid: u64) {
    if cid == 0 {
        return;
    }
    let open_still_queued = pending
        .iter()
        .any(|r| r.conn_id == cid && r.op == TLS_NET_OPEN_SERVER_PUBLIC_HTTPS);
    if open_still_queued {
        pending.retain(|r| r.conn_id != cid);
        return;
    }
    pending.retain(|r| !(r.conn_id == cid && matches!(r.op, TLS_NET_RX_DATA | TLS_NET_RX_EOF)));
    if pending.try_reserve(1).is_ok() {
        pending.push_back(TlsNetRec::ctrl(cid, TLS_NET_CLOSED, 0));
    }
}

fn purge_acme_dns_waits(pending_dns_waits: &mut Vec<PendingDnsWait>, target_gen: u64) {
    let mut i = 0;
    while i < pending_dns_waits.len() {
        if matches!(
            pending_dns_waits[i].kind,
            PendingDnsKind::Acme { job_gen, .. } if job_gen == target_gen
        ) {
            let mut old = pending_dns_waits.swap_remove(i);
            old.zeroize_secrets();
        } else {
            i += 1;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn purge_s3_dns_waits(
    pending_dns_waits: &mut Vec<PendingDnsWait>,
    wasm_sq: &mut alakir_ring::NetSqProducer,
    ipc_buf: &mut [u8],
    pending_egress_replies: &mut VecDeque<(u64, u16, Vec<u8>)>,
    notify_wasm: &mut bool,
    pending_s3_bundle_done: &mut VecDeque<(u64, S3BundleOp, u16, Vec<u8>)>,
) -> Result<(), SysError> {
    let mut i = 0;
    while i < pending_dns_waits.len() {
        if matches!(
            pending_dns_waits[i].kind,
            PendingDnsKind::S3Egress { .. } | PendingDnsKind::S3Bundle { .. }
        ) {
            let mut old = pending_dns_waits.swap_remove(i);
            old.zeroize_secrets();
            match old.kind {
                PendingDnsKind::S3Egress { host_io_id, .. } => {
                    push_egress_done(
                        wasm_sq,
                        ipc_buf,
                        pending_egress_replies,
                        notify_wasm,
                        host_io_id,
                        0,
                        Vec::new(),
                    )?;
                }
                PendingDnsKind::S3Bundle { cid, op, .. } => {
                    pending_s3_bundle_done.push_back((cid, op, 0, Vec::new()));
                }
                _ => {}
            }
        } else {
            i += 1;
        }
    }
    Ok(())
}

fn count_distinct_dns_queries(pending: &[PendingDnsWait]) -> usize {
    let mut distinct = [0u64; MAX_PENDING_DNS_WAITERS];
    let mut n = 0usize;
    for w in pending {
        if !distinct[..n].contains(&w.query_id) && n < distinct.len() {
            distinct[n] = w.query_id;
            n += 1;
        }
    }
    n
}

/// Queue a live UDP DNS lookup with host coalescing and S3 query-slot reservation:
/// - If an in-flight lookup for `(dns_epoch, host)` already exists, coalesce onto its `query_id`
///   without sending a duplicate UDP query (up to `MAX_PENDING_DNS_WAITERS` total waiters).
/// - Otherwise allocate a new `query_id`, reserving >=1 distinct query slot for S3 (`is_s3 = true`)
///   so user-worker/ACME lookups can never starve S3/deploy resolution.
#[allow(clippy::too_many_arguments)]
fn enqueue_dns_wait(
    pending_dns_waits: &mut Vec<PendingDnsWait>,
    net_cq: &mut alakir_ring::Producer<TlsNetRec, TLS_RING_CAP>,
    pending_net_cq: &mut VecDeque<TlsNetRec>,
    next_dns_query_id: &mut u64,
    dns_epoch: u64,
    host: String,
    now_ms: u64,
    is_s3: bool,
    kind: PendingDnsKind,
) -> Result<Result<(), PendingDnsKind>, SysError> {
    if pending_dns_waits.len() >= MAX_PENDING_DNS_WAITERS {
        return Ok(Err(kind));
    }
    if let Some(existing) = pending_dns_waits
        .iter()
        .find(|w| w.dns_epoch == dns_epoch && w.host.eq_ignore_ascii_case(&host))
    {
        let qid = existing.query_id;
        pending_dns_waits.push(PendingDnsWait {
            query_id: qid,
            dns_epoch,
            host,
            started_ms: now_ms,
            kind,
        });
        return Ok(Ok(()));
    }
    let distinct_limit = if is_s3 {
        MAX_PENDING_DNS_WAITS
    } else {
        MAX_PENDING_DNS_WAITS.saturating_sub(1)
    };
    if count_distinct_dns_queries(pending_dns_waits) >= distinct_limit {
        return Ok(Err(kind));
    }
    let qid = *next_dns_query_id;
    *next_dns_query_id = next_dns_query_id.wrapping_add(1).max(1);
    let dns_rand = random_u32().unwrap_or(qid as u32);
    if push_net_cq_or_queue(
        net_cq,
        pending_net_cq,
        TlsNetRec::with_data(qid, TLS_NET_DNS_QUERY, dns_rand, host.as_bytes()),
    )? {
        pending_dns_waits.push(PendingDnsWait {
            query_id: qid,
            dns_epoch,
            host,
            started_ms: now_ms,
            kind,
        });
        Ok(Ok(()))
    } else {
        Ok(Err(kind))
    }
}

fn resolve_s3_ip_immediate(
    cfg: &S3EndpointConfig,
    egress_hosts: &EgressHostTable,
    dns_cache: &mut DnsCache,
    now_ms: u64,
) -> Option<[u8; 4]> {
    if let Some(ip) = cfg.static_ip {
        return Some(ip);
    }
    if let Some((ip, ep)) = egress_hosts.resolve(&cfg.host)
        && cfg.port == ep
    {
        return Some(ip);
    }
    dns_cache.get(&cfg.host, now_ms)
}

#[allow(clippy::too_many_arguments)]
fn open_s3_egress_session(
    sessions: &mut [Option<TlsSession>; MAX_TLS_SESSIONS],
    net_cq: &mut alakir_ring::Producer<TlsNetRec, TLS_RING_CAP>,
    pending_net_cq: &mut VecDeque<TlsNetRec>,
    next_egress_seq: &mut u64,
    host_io_id: u64,
    host: &str,
    ip: [u8; 4],
    port: u16,
    cli_cfg: Arc<rustls::ClientConfig>,
    http_req: Zeroizing<Vec<u8>>,
    started_ms: u64,
) -> Result<bool, SysError> {
    let Some(dst) = sessions.iter_mut().find(|s| s.is_none()) else {
        return Ok(false);
    };
    let cid = alloc_egress_conn_id(next_egress_seq);
    let Some(sess) =
        TlsSession::new_client_egress(cid, host_io_id, host, cli_cfg, http_req, started_ms)
    else {
        return Ok(false);
    };
    let open_rec = TlsNetRec::with_data(cid, TLS_NET_OPEN_CLIENT_EGRESS, port as u32, &ip);
    if push_net_cq_or_queue(net_cq, pending_net_cq, open_rec)? {
        *dst = Some(sess);
        Ok(true)
    } else {
        Ok(false)
    }
}

#[allow(clippy::too_many_arguments)]
fn open_s3_bundle_session(
    sessions: &mut [Option<TlsSession>; MAX_TLS_SESSIONS],
    net_cq: &mut alakir_ring::Producer<TlsNetRec, TLS_RING_CAP>,
    pending_net_cq: &mut VecDeque<TlsNetRec>,
    cid: u64,
    op: S3BundleOp,
    host: &str,
    ip: [u8; 4],
    port: u16,
    cli_cfg: Arc<rustls::ClientConfig>,
    http_head: Zeroizing<Vec<u8>>,
    body_stream: Option<Vec<u8>>,
    started_ms: u64,
) -> Result<bool, SysError> {
    let Some(dst) = sessions.iter_mut().find(|s| s.is_none()) else {
        return Ok(false);
    };
    let Some(sess) =
        TlsSession::new_client_s3_bundle(cid, op, host, cli_cfg, http_head, body_stream, started_ms)
    else {
        return Ok(false);
    };
    let open_rec = TlsNetRec::with_data(cid, TLS_NET_OPEN_CLIENT_EGRESS, port as u32, &ip);
    if push_net_cq_or_queue(net_cq, pending_net_cq, open_rec)? {
        *dst = Some(sess);
        Ok(true)
    } else {
        Ok(false)
    }
}

#[allow(clippy::too_many_arguments)]
fn quarantine_ingressd(
    ingress_dead: &mut bool,
    sessions: &mut [Option<TlsSession>; MAX_TLS_SESSIONS],
    pending_ctl: &mut VecDeque<TlsNetRec>,
    pending_stream: &mut VecDeque<TlsNetRec>,
    acme_job: &mut Option<AcmeJob>,
    acme_last_status: &mut String,
    deferred_acme_cleanup: &mut Option<String>,
    pending_dns_waits: &mut Vec<PendingDnsWait>,
    reason: &str,
) {
    if !*ingress_dead {
        uprintln!("{TAG}: quarantining ingressd ({reason}) -- closing :443 sessions");
    }
    *ingress_dead = true;
    pending_ctl.clear();
    pending_stream.clear();
    *deferred_acme_cleanup = None;
    if let Some(failed) = acme_job.take() {
        if let Some(cid) = failed.active_cid {
            abort_session_by_id(sessions, cid);
        }
        purge_acme_dns_waits(pending_dns_waits, failed.job_gen);
        *acme_last_status = format!("error host={} ingress unavailable\n", failed.host);
    }
    for sess in sessions.iter_mut().flatten() {
        if sess.role == TlsRole::ServerPublicHttps {
            sess.closing = true;
            sess.ingress_opened = false;
            sess.abort_tx();
            sess.rx_plain.zeroize();
            sess.rx_plain.clear();
        }
    }
}

fn queue_app_routes_sync(
    pending_ctl: &mut VecDeque<TlsNetRec>,
    app: &str,
    routes: &[AppRouteEntry],
) -> bool {
    let mut encoded: Vec<TlsNetRec> = Vec::new();
    if encoded.try_reserve_exact(routes.len()).is_err() {
        return false;
    }
    let mut buf = [0u8; TLS_CHUNK_BYTES];
    for (obj, host, prefix) in routes {
        if let Some(n) = encode_ingress_route_ctl(
            &mut buf,
            app.as_bytes(),
            obj.as_bytes(),
            host.as_bytes(),
            prefix.as_bytes(),
        ) {
            encoded.push(TlsNetRec::with_data(
                0,
                INGRESS_CTL_APP_SYNC_ROUTE,
                0,
                &buf[..n],
            ));
        }
    }
    if encoded.len() != routes.len() {
        uprintln!(
            "{TAG}: WARN dropped {} unencodable route(s) for '{app}' during ingress sync",
            routes.len().saturating_sub(encoded.len())
        );
    }
    let total = 1usize.saturating_add(encoded.len());
    if pending_ctl.len().saturating_add(total) > MAX_PENDING_INGRESS_CTL
        || pending_ctl.try_reserve(total).is_err()
    {
        return false;
    }
    pending_ctl.push_back(TlsNetRec::with_data(
        0,
        INGRESS_CTL_APP_SYNC_BEGIN,
        encoded.len() as u32,
        app.as_bytes(),
    ));
    for rec in encoded {
        pending_ctl.push_back(rec);
    }
    true
}

fn cleanup_acme_challenge(
    job: &mut AcmeJob,
    ingress_dead: bool,
    pending_ingress_ctl: &mut VecDeque<TlsNetRec>,
    deferred_acme_cleanup: &mut Option<String>,
) {
    if job.token_installed
        && !ingress_dead
        && let Some(ref tok) = job.chall_token
    {
        let mut del_buf = [0u8; TLS_CHUNK_BYTES];
        if let Some(del_n) = encode_ingress_acme_ctl(&mut del_buf, tok.as_bytes(), b"") {
            // Strip any un-flushed install (`arg == 1`) for the same token before deleting.
            let tok_b = tok.as_bytes();
            pending_ingress_ctl.retain(|r| {
                !(r.op == INGRESS_CTL_SET_ACME
                    && r.arg == 1
                    && r.payload().len() >= 2 + tok_b.len()
                    && r.payload()[0] as usize == tok_b.len()
                    && &r.payload()[2..2 + tok_b.len()] == tok_b)
            });
            if !push_ingress_ctl(
                pending_ingress_ctl,
                TlsNetRec::with_data(0, INGRESS_CTL_SET_ACME, 0, &del_buf[..del_n]),
            ) {
                *deferred_acme_cleanup = Some(tok.clone());
            }
        }
    }
    job.token_installed = false;
}

#[allow(clippy::too_many_arguments)]
fn start_user_egress_session(
    sessions: &mut [Option<TlsSession>; MAX_TLS_SESSIONS],
    net_cq: &mut alakir_ring::Producer<TlsNetRec, TLS_RING_CAP>,
    pending_net_cq: &mut VecDeque<TlsNetRec>,
    next_egress_seq: &mut u64,
    worker_idx: usize,
    cap_req_id: u64,
    eff_max: usize,
    timeout_ms: u32,
    is_head: bool,
    host_s: &str,
    ip: [u8; 4],
    port: u16,
    cli_cfg: Arc<rustls::ClientConfig>,
    http_head: Zeroizing<Vec<u8>>,
    body_owned: Vec<u8>,
    now_ms: u64,
) -> Result<bool, SysError> {
    let active_user_egress = sessions
        .iter()
        .flatten()
        .filter(|s| !s.closing && matches!(s.role, TlsRole::ClientUserEgress { .. }))
        .count();
    if active_user_egress < MAX_USER_EGRESS_SESSIONS
        && let Some(dst) = sessions.iter_mut().find(|s| s.is_none())
    {
        let cid = alloc_egress_conn_id(next_egress_seq);
        if let Some(sess) = TlsSession::new_client_user_egress(
            cid,
            worker_idx,
            cap_req_id,
            eff_max,
            timeout_ms,
            is_head,
            host_s,
            cli_cfg,
            http_head,
            body_owned,
            now_ms,
        ) {
            let open_rec = TlsNetRec::with_data(cid, TLS_NET_OPEN_CLIENT_EGRESS, port as u32, &ip);
            if !push_net_cq_or_queue(net_cq, pending_net_cq, open_rec)? {
                return Ok(false);
            }
            *dst = Some(sess);
            return Ok(true);
        }
    }
    Ok(false)
}

fn run(boot_cfg: u64) -> Result<(), SysError> {
    // Full 32-slot zero-MMIO self-check, empty slots 14..32 check, + DMA/Root denial checks.
    user::verify_cap_hygiene(
        TAG,
        14,
        true,
        VirtAddr(0x0050_0000),
        VirtAddr(0x0370_0000),
        VirtAddr(0x0070_0000),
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
    let public_egress_cli_cfg =
        build_public_egress_client_config(ALLOW_QEMU_SLIRP_GATEWAY.then_some(CA_DER))
            .map_err(|_| SysError::Fault)?;
    let public_crypto_provider = crypto_provider();
    let sni_store = Arc::new(SniCertResolver::new());

    let net_chan = user::map_shared_typed::<NetTlsChannel>(TLSD_CAP_SHM_NET, SHM_NET_VA)?;
    let (mut net_sq, mut net_cq) = unsafe { NetTlsChannel::split_tlsd(net_chan) };

    let ingress_chan =
        user::map_shared_typed::<NetTlsChannel>(TLSD_CAP_SHM_INGRESS, SHM_INGRESS_VA)?;
    let (mut ingress_sq, mut ingress_cq) = unsafe { NetTlsChannel::split_netd(ingress_chan) };
    let mut pending_ingress_ctl: VecDeque<TlsNetRec> = VecDeque::new();
    let mut pending_ingress_stream: VecDeque<TlsNetRec> = VecDeque::new();
    let mut ingress_dead = false;
    let mut app_routes: BTreeMap<String, Vec<AppRouteEntry>> = BTreeMap::new();

    let wasm_chan = user::map_shared_typed::<NetWasmChannel>(TLSD_CAP_SHM_WASM, SHM_WASM_VA)?;
    let (mut wasm_sq, mut wasm_cq) = unsafe { NetWasmChannel::split_client(wasm_chan) };

    let deploy_shm = user::map_shared_typed::<DeployShm>(TLSD_CAP_SHM_DEPLOY, SHM_DEPLOY_VA)?;

    let wack0 = user::map_shared_typed::<WorkerAckShm>(TLSD_CAP_SHM_WACK0, SHM_WACK0_VA)?
        as *const WorkerAckShm;
    // Verify EL1 mapped `WorkerAckShm` strictly `PagePerm::UserRo` in `tlsd`!
    user::verify_ro_shm(TAG, SHM_WACK0_VA, "wack0 UserRo check")?;

    let wack1 = user::map_shared_typed::<WorkerAckShm>(TLSD_CAP_SHM_WACK1, SHM_WACK1_VA)?
        as *const WorkerAckShm;
    user::verify_ro_shm(TAG, SHM_WACK1_VA, "wack1 UserRo check")?;
    let wacks = [wack0, wack1];

    let wcap0_chan = user::map_shared_typed::<NetWasmChannel>(TLSD_CAP_SHM_WCAP0, SHM_WCAP0_VA)?;
    let (wcap0_sq, wcap0_cq) = unsafe { NetWasmChannel::split_server(wcap0_chan) };
    let wcap1_chan = user::map_shared_typed::<NetWasmChannel>(TLSD_CAP_SHM_WCAP1, SHM_WCAP1_VA)?;
    let (wcap1_sq, wcap1_cq) = unsafe { NetWasmChannel::split_server(wcap1_chan) };
    let mut worker_cap_sq: [NetSqConsumer; WORKER_COUNT] = [wcap0_sq, wcap1_sq];
    let mut worker_cap_cq: [NetCqProducer; WORKER_COUNT] = [wcap0_cq, wcap1_cq];
    let mut pending_worker_cap_cq: [VecDeque<WorkerCapReply>; WORKER_COUNT] =
        [VecDeque::new(), VecDeque::new()];
    let mut app_policies: BTreeMap<String, AppPolicySlot> = BTreeMap::new();
    let mut secret_store = SecretStore::default();
    let mut egress_hosts = EgressHostTable::default();

    let deploy_pubkey: [u8; 32] = DEPLOY_PUBKEY_RAW
        .try_into()
        .map_err(|_| SysError::InvalidArg)?;
    let mut deploy_seqlock = 0u64;
    let mut fenced_seq = 0u64;
    let mut next_deploy_num = 1u64;
    let mut next_internal_req_seq = 1u64;
    let mut worker_dead = [false; WORKER_COUNT];
    let mut active_deploy: Option<ActiveDeploy> = None;
    let mut boot_reload: BootReloadState = BootReloadState::Idle;
    let mut boot_reload_dirty = false;
    let mut fence_wait: Option<FenceWaitAbort> = None;
    let mut deploy_upload_conn: Option<u64> = None;
    let mut pending_app_inspects: Vec<PendingAppInspect> = Vec::new();
    let mut pending_s3_bundle_done: VecDeque<(u64, S3BundleOp, u16, Vec<u8>)> = VecDeque::new();

    let mut s3_cfg: Option<S3EndpointConfig> = None;
    let mut s3_gen: u64 = 1;
    let mut dns_cache = DnsCache::default();
    let mut dns_server_override: Option<([u8; 4], u16)> = None;
    let mut dns_epoch = 1u64;
    let mut pending_dns_waits: Vec<PendingDnsWait> = Vec::new();
    let mut next_dns_query_id = 1u64;
    let mut acme_job: Option<AcmeJob> = None;
    let mut acme_acct: Option<(String, AcmeP256Key, Option<String>)> = None;
    let mut deferred_acme_cleanup: Option<String> = None;
    let mut next_acme_job_gen = 1u64;
    let mut acme_last_status = String::from("idle\n");
    let mut pending_acme_done: VecDeque<(u64, Result<AcmeHttpResponse, &'static str>)> =
        VecDeque::new();
    let mut next_egress_seq = 1u64;
    let mut pending_cluster_cfg: Option<(u64, u8)> = Some((self_node_id, cluster_size));
    let mut pending_net_cq: VecDeque<TlsNetRec> = VecDeque::new();
    let mut pending_egress_replies: VecDeque<(u64, u16, Vec<u8>)> = VecDeque::new();
    let mut sessions: [Option<TlsSession>; MAX_TLS_SESSIONS] = [const { None }; MAX_TLS_SESSIONS];
    let mut scratch = alloc::boxed::Box::new([0u8; TLS_SCRATCH_BYTES]);
    let mut ipc_buf = alloc::vec![0u8; NET_SLAB_BYTES].into_boxed_slice();

    set_wall_clock_secs(user::wall_clock_ms() / 1000);
    uprintln!("{TAG}: rustls 0.23 TLS 1.3 mTLS ready in ring 3 (zero MMIO, zero DMA, zero #blk)");
    uprintln!(
        "{TAG}: mTLS PKI loaded (node-{self_node_id}.alakir.internal, cluster={cluster_size}, hw-rng=ok)"
    );

    loop {
        let mut did_work = false;
        let mut notify_wasm = false;
        let mut notify_ingress = false;
        let mut notify_worker = [false; WORKER_COUNT];
        let now_ms = user::clock_ms();
        set_wall_clock_secs(user::wall_clock_ms() / 1000);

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
                    quarantine_stale_workers(
                        deploy_shm,
                        wacks,
                        &mut worker_dead,
                        fw.prepare_seq,
                        "deploy",
                    );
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
                quarantine_stale_workers(
                    deploy_shm,
                    wacks,
                    &mut worker_dead,
                    fenced_seq,
                    "abort",
                );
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

        // 0-acme-cleanup. Retry any deferred ACME HTTP-01 challenge deletion if ingress_ctl was full.
        if !ingress_dead
            && let Some(ref tok) = deferred_acme_cleanup
        {
            let mut del_buf = [0u8; TLS_CHUNK_BYTES];
            if let Some(del_n) = encode_ingress_acme_ctl(&mut del_buf, tok.as_bytes(), b"")
                && push_ingress_ctl(
                    &mut pending_ingress_ctl,
                    TlsNetRec::with_data(0, INGRESS_CTL_SET_ACME, 0, &del_buf[..del_n]),
                )
            {
                deferred_acme_cleanup = None;
                did_work = true;
            }
        }

        // 0-dns. Expire timed-out live UDP DNS queries cleanly (fail-closed).
        let mut dns_idx = 0usize;
        while dns_idx < pending_dns_waits.len() {
            if now_ms.saturating_sub(pending_dns_waits[dns_idx].started_ms) >= DNS_WAIT_TIMEOUT_MS {
                let mut expired = pending_dns_waits.swap_remove(dns_idx);
                expired.zeroize_secrets();
                match expired.kind {
                    PendingDnsKind::UserEgress {
                        worker_idx,
                        cap_req_id,
                        ..
                    } => {
                        push_worker_cap_reply(
                            &mut pending_worker_cap_cq[worker_idx],
                            WorkerCapReply::Err {
                                cap_req_id,
                                code: CMD_ERR_TIMEOUT,
                            },
                        );
                    }
                    PendingDnsKind::Acme { job_gen, .. } => {
                        if acme_job.as_ref().is_some_and(|j| j.job_gen == job_gen) {
                            let mut job = acme_job.take().unwrap();
                            cleanup_acme_challenge(
                                &mut job,
                                ingress_dead,
                                &mut pending_ingress_ctl,
                                &mut deferred_acme_cleanup,
                            );
                            acme_last_status = format!("error host={} dns timeout\n", job.host);
                            uprintln!("{TAG}: ACME failed for '{}': dns timeout", job.host);
                        }
                    }
                    PendingDnsKind::S3Egress { host_io_id, .. } => {
                        push_egress_done(
                            &mut wasm_sq,
                            &mut ipc_buf,
                            &mut pending_egress_replies,
                            &mut notify_wasm,
                            host_io_id,
                            0,
                            Vec::new(),
                        )?;
                    }
                    PendingDnsKind::S3Bundle { cid, op, .. } => {
                        pending_s3_bundle_done.push_back((cid, op, 0, Vec::new()));
                    }
                }
                did_work = true;
            } else {
                dns_idx += 1;
            }
        }

        // 0-acme. Consume completed ACME HTTP responses and drive the active RFC 8555 ACME job.
        while let Some((jgen, res)) = pending_acme_done.pop_front() {
            did_work = true;
            if !acme_job.as_ref().is_some_and(|j| j.job_gen == jgen) {
                continue;
            }
            let job = acme_job.as_mut().unwrap();
            job.active_cid = None;
            let outcome = match res {
                Ok(resp) => job.on_response(resp, now_ms),
                Err(msg) => AcmeStepOutcome::Failed(String::from(msg)),
            };
            if job.kid.is_some()
                && acme_acct
                    .as_ref()
                    .is_none_or(|(u, _, k)| u != &job.directory_url || k.is_none())
            {
                acme_acct = Some((
                    job.directory_url.clone(),
                    job.acct_key.clone(),
                    job.kid.clone(),
                ));
            }
            match outcome {
                AcmeStepOutcome::Continue => {}
                AcmeStepOutcome::InstallChallenge { token, key_auth } => {
                    let mut buf = [0u8; TLS_CHUNK_BYTES];
                    let ok = !ingress_dead
                        && encode_ingress_acme_ctl(&mut buf, token.as_bytes(), key_auth.as_bytes())
                            .is_some_and(|n| {
                                push_ingress_ctl(
                                    &mut pending_ingress_ctl,
                                    TlsNetRec::with_data(0, INGRESS_CTL_SET_ACME, 1, &buf[..n]),
                                )
                            });
                    if ok {
                        if deferred_acme_cleanup.as_deref() == Some(token.as_str()) {
                            deferred_acme_cleanup = None;
                        }
                        job.token_installed = true;
                        // Give `ingressd` 50 ms to consume `INGRESS_CTL_SET_ACME` before triggering ACME server validation.
                        job.wait_until_ms = now_ms.saturating_add(50);
                        uprintln!("{TAG}: ACME installed HTTP-01 challenge for '{}'", job.host);
                    } else {
                        let mut failed = acme_job.take().unwrap();
                        purge_acme_dns_waits(&mut pending_dns_waits, failed.job_gen);
                        cleanup_acme_challenge(
                            &mut failed,
                            ingress_dead,
                            &mut pending_ingress_ctl,
                            &mut deferred_acme_cleanup,
                        );
                        acme_last_status = format!("error host={} ingress acme busy\n", failed.host);
                    }
                }
                AcmeStepOutcome::InstallCert {
                    host,
                    cert_chain_pem,
                } => {
                    let mut done_job = acme_job.take().unwrap();
                    purge_acme_dns_waits(&mut pending_dns_waits, done_job.job_gen);
                    let install_res = sni_store.insert_cert_chain_and_p256_key(
                        &host,
                        &cert_chain_pem,
                        &done_job.leaf_key,
                    );
                    cleanup_acme_challenge(
                        &mut done_job,
                        ingress_dead,
                        &mut pending_ingress_ctl,
                        &mut deferred_acme_cleanup,
                    );
                    match install_res {
                        Ok(()) => {
                            uprintln!(
                                "{TAG}: ACME HTTP-01 issued & installed ECDSA P-256 TLS cert for '{host}'"
                            );
                            acme_last_status = format!("ok host={host}\n");
                        }
                        Err(e) => {
                            uprintln!("{TAG}: ACME cert validation failed for '{host}': {e}");
                            acme_last_status = format!("error host={host} {e}\n");
                        }
                    }
                }
                AcmeStepOutcome::Failed(reason) => {
                    let mut failed = acme_job.take().unwrap();
                    if let Some(cid) = failed.active_cid {
                        abort_session_by_id(&mut sessions, cid);
                    }
                    purge_acme_dns_waits(&mut pending_dns_waits, failed.job_gen);
                    cleanup_acme_challenge(
                        &mut failed,
                        ingress_dead,
                        &mut pending_ingress_ctl,
                        &mut deferred_acme_cleanup,
                    );
                    uprintln!("{TAG}: ACME failed for '{}': {reason}", failed.host);
                    acme_last_status = format!("error host={} {reason}\n", failed.host);
                }
            }
        }
        if let Some(job_ref) = acme_job.as_ref() {
            if now_ms.saturating_sub(job_ref.started_ms) >= ACME_JOB_TIMEOUT_MS {
                let mut failed = acme_job.take().unwrap();
                if let Some(cid) = failed.active_cid {
                    abort_session_by_id(&mut sessions, cid);
                }
                purge_acme_dns_waits(&mut pending_dns_waits, failed.job_gen);
                cleanup_acme_challenge(
                    &mut failed,
                    ingress_dead,
                    &mut pending_ingress_ctl,
                    &mut deferred_acme_cleanup,
                );
                uprintln!("{TAG}: ACME timed out for '{}'", failed.host);
                acme_last_status = format!("error host={} timeout\n", failed.host);
                did_work = true;
            } else if job_ref.active_cid.is_none()
                && !job_ref.awaiting_dns
                && now_ms >= job_ref.wait_until_ms
                && !(job_ref.phase == AcmePhase::TriggerChallenge
                    && !pending_ingress_ctl.is_empty())
                && sessions.iter().any(|s| s.is_none())
                && pending_dns_waits.len() < MAX_PENDING_DNS_WAITERS
            {
                let spec_res = acme_job.as_mut().unwrap().build_next_request();
                match spec_res {
                    Err(e) => {
                        let mut failed = acme_job.take().unwrap();
                        purge_acme_dns_waits(&mut pending_dns_waits, failed.job_gen);
                        cleanup_acme_challenge(
                            &mut failed,
                            ingress_dead,
                            &mut pending_ingress_ctl,
                            &mut deferred_acme_cleanup,
                        );
                        acme_last_status = format!("error host={} {e}\n", failed.host);
                        did_work = true;
                    }
                    Ok(spec) => {
                        if let Some((req_host, req_port, _)) = parse_https_url(&spec.url) {
                            let resolved = egress_hosts
                                .resolve(&req_host)
                                .and_then(|(ip, ep)| {
                                    (req_port == 443 || req_port == ep).then_some((ip, ep))
                                })
                                .or_else(|| dns_cache.get(&req_host, now_ms).map(|ip| (ip, req_port)));
                            if let Some((ip, port)) = resolved {
                                if let Some(dst) = sessions.iter_mut().find(|s| s.is_none()) {
                                    let job = acme_job.as_mut().unwrap();
                                    let cid = alloc_egress_conn_id(&mut next_egress_seq);
                                    if let Some(sess) = TlsSession::new_client_acme(
                                        cid,
                                        job.job_gen,
                                        spec.is_head,
                                        &req_host,
                                        public_egress_cli_cfg.clone(),
                                        spec.raw_http,
                                        now_ms,
                                    ) {
                                        let open_rec = TlsNetRec::with_data(
                                            cid,
                                            TLS_NET_OPEN_CLIENT_EGRESS,
                                            port as u32,
                                            &ip,
                                        );
                                        if push_net_cq_or_queue(
                                            &mut net_cq,
                                            &mut pending_net_cq,
                                            open_rec,
                                        )? {
                                            *dst = Some(sess);
                                            job.active_cid = Some(cid);
                                        } else {
                                            let mut failed = acme_job.take().unwrap();
                                            purge_acme_dns_waits(
                                                &mut pending_dns_waits,
                                                failed.job_gen,
                                            );
                                            cleanup_acme_challenge(
                                                &mut failed,
                                                ingress_dead,
                                                &mut pending_ingress_ctl,
                                                &mut deferred_acme_cleanup,
                                            );
                                            acme_last_status = format!(
                                                "error host={} net ring full\n",
                                                failed.host
                                            );
                                        }
                                        did_work = true;
                                    } else {
                                        let mut failed = acme_job.take().unwrap();
                                        purge_acme_dns_waits(&mut pending_dns_waits, failed.job_gen);
                                        cleanup_acme_challenge(
                                            &mut failed,
                                            ingress_dead,
                                            &mut pending_ingress_ctl,
                                            &mut deferred_acme_cleanup,
                                        );
                                        acme_last_status =
                                            format!("error host={} tls session failed\n", failed.host);
                                        did_work = true;
                                    }
                                }
                            } else {
                                let job_gen = acme_job.as_ref().unwrap().job_gen;
                                match enqueue_dns_wait(
                                    &mut pending_dns_waits,
                                    &mut net_cq,
                                    &mut pending_net_cq,
                                    &mut next_dns_query_id,
                                    dns_epoch,
                                    req_host,
                                    now_ms,
                                    false,
                                    PendingDnsKind::Acme {
                                        job_gen,
                                        port: req_port,
                                        is_head: spec.is_head,
                                        http_req: spec.raw_http,
                                    },
                                )? {
                                    Ok(()) => {
                                        acme_job.as_mut().unwrap().awaiting_dns = true;
                                    }
                                    Err(_) => {
                                        let mut failed = acme_job.take().unwrap();
                                        purge_acme_dns_waits(&mut pending_dns_waits, failed.job_gen);
                                        cleanup_acme_challenge(
                                            &mut failed,
                                            ingress_dead,
                                            &mut pending_ingress_ctl,
                                            &mut deferred_acme_cleanup,
                                        );
                                        acme_last_status =
                                            format!("error host={} dns ring full\n", failed.host);
                                    }
                                }
                                did_work = true;
                            }
                        } else {
                            let mut failed = acme_job.take().unwrap();
                            purge_acme_dns_waits(&mut pending_dns_waits, failed.job_gen);
                            cleanup_acme_challenge(
                                &mut failed,
                                ingress_dead,
                                &mut pending_ingress_ctl,
                                &mut deferred_acme_cleanup,
                            );
                            acme_last_status = format!("error host={} bad acme url\n", failed.host);
                            did_work = true;
                        }
                    }
                }
            }
        }

        // 0-s3-bundle. Consume completed internal S3 CAS bundle PUT/GET replies without holding a
        //              mutable borrow on `sessions`.
        while let Some((cid, op, status, body)) = pending_s3_bundle_done.pop_front() {
            did_work = true;
            match op {
                S3BundleOp::Put => {
                    if let Some(dep) = active_deploy.as_mut()
                        && let DeployPhase::UploadingS3 {
                            prepare_seq,
                            egress_conn_id,
                        } = dep.phase
                        && egress_conn_id == cid
                    {
                        if matches!(status, 200 | 201 | 204) {
                            uprintln!(
                                "{TAG}: persisted '{}' v{} bundle to S3 CAS",
                                dep.app,
                                dep.version
                            );
                            let req_id = alloc_internal_req_id(&mut next_internal_req_seq);
                            let floor_path = format!("/_internal/app-floor/{}", dep.app);
                            let wire = AppFloorWire {
                                version: dep.version,
                                format: dep.format,
                                body_sha256: dep.body_sha256,
                            }
                            .encode();
                            if send_internal_wasm_http(
                                &mut wasm_sq,
                                &mut ipc_buf,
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
                            uprintln!(
                                "{TAG}: S3 CAS upload failed for '{}' v{} (status={status}) -- aborting deploy",
                                dep.app,
                                dep.version
                            );
                            if let Some(aseq) = publish_deploy_seqlock(
                                deploy_shm,
                                &mut deploy_seqlock,
                                DEPLOY_OP_ABORT,
                                prepare_seq,
                                dep.version,
                                dep.app.as_bytes(),
                                &[],
                            ) {
                                dep.phase = DeployPhase::Aborting {
                                    status: 502,
                                    msg: String::from("s3 bundle upload failed\n"),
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
                                    500,
                                    b"deploy sequence exhausted\n",
                                );
                            }
                        }
                    }
                }
                S3BundleOp::Get => {
                    let matches_fetch = matches!(
                        boot_reload,
                        BootReloadState::FetchingBundle { egress_conn_id, .. } if egress_conn_id == cid
                    );
                    if matches_fetch
                        && let BootReloadState::FetchingBundle {
                            app,
                            floor,
                            app_retries,
                            pending,
                            ..
                        } = core::mem::replace(&mut boot_reload, BootReloadState::Done)
                    {
                        if s3_cfg.is_none() {
                            boot_reload = BootReloadState::Done;
                            continue;
                        }
                        let mut next_pending = pending;
                        if status != 200 {
                            let transient = status == 0
                                || status == 429
                                || (500..=599).contains(&status);
                            if transient && app_retries < 5 {
                                uprintln!(
                                    "{TAG}: cold-reboot S3 GET transient failure for '{app}' v{} (status={status}, retry={})",
                                    floor.version,
                                    app_retries + 1
                                );
                                next_pending.push_back((app, floor, app_retries + 1));
                                boot_reload = BootReloadState::Queue {
                                    pending: next_pending,
                                    retry_at_ms: now_ms.saturating_add(250),
                                };
                            } else {
                                uprintln!(
                                    "{TAG}: cold-reboot S3 GET failed for '{app}' v{} (status={status})",
                                    floor.version
                                );
                                boot_reload = BootReloadState::Queue {
                                    pending: next_pending,
                                    retry_at_ms: now_ms,
                                };
                            }
                        } else if workers_have_app_version(wacks, worker_dead, &app, floor.version) {
                            boot_reload = BootReloadState::Queue {
                                pending: next_pending,
                                retry_at_ms: now_ms,
                            };
                        } else {
                            match validate_incoming_bundle(&deploy_pubkey, app.as_bytes(), &body) {
                                Ok(mut valid)
                                    if valid.version == floor.version
                                        && valid.format == floor.format
                                        && valid.body_sha256 == floor.body_sha256 =>
                                {
                                    if active_deploy.is_some()
                                        || fence_wait.is_some()
                                        || deploy_upload_conn.is_some()
                                        || !workers_caught_up(wacks, worker_dead, fenced_seq)
                                    {
                                        // Manual deploy took priority: re-queue and retry after it finishes.
                                        next_pending.push_front((app, floor, app_retries));
                                        boot_reload = BootReloadState::Queue {
                                            pending: next_pending,
                                            retry_at_ms: now_ms,
                                        };
                                    } else if worker_dead.iter().all(|&d| d) {
                                        boot_reload = BootReloadState::Done;
                                    } else {
                                        if has_cross_app_route_conflict(
                                            &app_routes,
                                            &app,
                                            &valid.routes,
                                        ) || exceeds_global_route_limit(
                                            &app_routes,
                                            &app,
                                            &valid.routes,
                                        ) {
                                            uprintln!(
                                                "{TAG}: WARN cold-reboot '{app}' v{} routes conflict or exceed global cap -- skipping public routes",
                                                valid.version
                                            );
                                            valid.routes.clear();
                                        }
                                        if let Some((pseq, phase)) = start_bundle_publish(
                                            deploy_shm,
                                            &mut deploy_seqlock,
                                            &app,
                                            valid.version,
                                            valid.object_count,
                                            body,
                                            false,
                                        ) {
                                            let _ = notify_workers(&mut worker_dead);
                                            let deploy_num = next_deploy_num;
                                            next_deploy_num = next_deploy_num.wrapping_add(1).max(1);
                                            active_deploy = Some(ActiveDeploy {
                                                conn_id: 0,
                                                is_boot_reload: true,
                                                deploy_num,
                                                phase_seq: pseq,
                                                phase,
                                                app,
                                                version: valid.version,
                                                format: valid.format,
                                                body_sha256: valid.body_sha256,
                                                object_count: valid.object_count,
                                                cap_policy: valid.cap_policy,
                                                routes: valid.routes,
                                                phase_started_ms: now_ms,
                                            });
                                            boot_reload = BootReloadState::Deploying {
                                                pending: next_pending,
                                            };
                                        } else {
                                            boot_reload = BootReloadState::Queue {
                                                pending: next_pending,
                                                retry_at_ms: now_ms,
                                            };
                                        }
                                    }
                                }
                                _ => {
                                    uprintln!(
                                        "{TAG}: rejected tampered/mismatched S3 CAS bundle for '{app}' v{} (fail-closed)",
                                        floor.version
                                    );
                                    boot_reload = BootReloadState::Queue {
                                        pending: next_pending,
                                        retry_at_ms: now_ms,
                                    };
                                }
                            }
                        }
                    }
                }
            }
        }

        // 0-reload. Drive verified cold-reboot app auto-reload from S3 CAS (`BootReloadState`).
        match &boot_reload {
            BootReloadState::RetryWait { .. } if s3_cfg.is_none() => {
                boot_reload = BootReloadState::Done;
                did_work = true;
            }
            BootReloadState::RetryWait {
                retry_at_ms,
                retries,
            } if now_ms >= *retry_at_ms && s3_cfg.is_some() => {
                let retries = *retries;
                let req_id = alloc_internal_req_id(&mut next_internal_req_seq);
                if send_internal_wasm_http(
                    &mut wasm_sq,
                    &mut ipc_buf,
                    &mut notify_wasm,
                    req_id,
                    b"GET",
                    b"/_internal/app-floors",
                    b"",
                )? {
                    boot_reload = BootReloadState::ListingFloors {
                        req_id,
                        started_ms: now_ms,
                        retries,
                    };
                    did_work = true;
                }
            }
            BootReloadState::ListingFloors {
                started_ms,
                retries,
                ..
            } if now_ms.saturating_sub(*started_ms) >= DEPLOY_PHASE_TIMEOUT_MS => {
                let retries = *retries;
                if retries < 20 {
                    boot_reload = BootReloadState::RetryWait {
                        retry_at_ms: now_ms.saturating_add(250),
                        retries: retries + 1,
                    };
                } else {
                    boot_reload = BootReloadState::Done;
                }
                did_work = true;
            }
            BootReloadState::FetchingBundle { started_ms, .. }
                if now_ms.saturating_sub(*started_ms) >= BUNDLE_S3_TIMEOUT_MS + 5_000 =>
            {
                if let BootReloadState::FetchingBundle {
                    app,
                    floor,
                    app_retries,
                    egress_conn_id,
                    mut pending,
                    ..
                } = core::mem::replace(&mut boot_reload, BootReloadState::Done)
                {
                    abort_session_by_id(&mut sessions, egress_conn_id);
                    if app_retries < 5 {
                        pending.push_back((app, floor, app_retries + 1));
                        boot_reload = BootReloadState::Queue {
                            pending,
                            retry_at_ms: now_ms.saturating_add(250),
                        };
                    } else if !pending.is_empty() {
                        boot_reload = BootReloadState::Queue {
                            pending,
                            retry_at_ms: now_ms,
                        };
                    }
                    did_work = true;
                }
            }
            BootReloadState::Queue { retry_at_ms, .. }
                if now_ms >= *retry_at_ms
                    && active_deploy.is_none()
                    && fence_wait.is_none()
                    && deploy_upload_conn.is_none()
                    && workers_caught_up(wacks, worker_dead, fenced_seq) =>
            {
                if let BootReloadState::Queue { mut pending, .. } =
                    core::mem::replace(&mut boot_reload, BootReloadState::Done)
                {
                    if s3_cfg.is_none() || worker_dead.iter().all(|&d| d) {
                        boot_reload = BootReloadState::Done;
                    } else {
                        while let Some((app, floor, app_retries)) = pending.pop_front() {
                            if workers_have_app_version(wacks, worker_dead, &app, floor.version) {
                                continue;
                            }
                            let Some(cfg) = s3_cfg.as_ref() else {
                                break;
                            };
                            let Some(s3_path) = format_s3_app_bundle_path(
                                app.as_bytes(),
                                floor.version,
                                &floor.body_sha256,
                            ) else {
                                continue;
                            };
                            let Some(head) = cfg.build_signed_http_head(
                                "GET",
                                s3_path.as_str(),
                                b"",
                                current_unix_secs(),
                            ) else {
                                continue;
                            };
                            let cli_cfg = if cfg.use_webpki {
                                public_egress_cli_cfg.clone()
                            } else {
                                egress_cli_cfg.clone()
                            };
                            let cid = alloc_egress_conn_id(&mut next_egress_seq);
                            let started = if let Some(ip) = resolve_s3_ip_immediate(
                                cfg,
                                &egress_hosts,
                                &mut dns_cache,
                                now_ms,
                            ) {
                                open_s3_bundle_session(
                                    &mut sessions,
                                    &mut net_cq,
                                    &mut pending_net_cq,
                                    cid,
                                    S3BundleOp::Get,
                                    &cfg.host,
                                    ip,
                                    cfg.port,
                                    cli_cfg,
                                    head,
                                    None,
                                    now_ms,
                                )?
                            } else {
                                enqueue_dns_wait(
                                    &mut pending_dns_waits,
                                    &mut net_cq,
                                    &mut pending_net_cq,
                                    &mut next_dns_query_id,
                                    dns_epoch,
                                    cfg.host.clone(),
                                    now_ms,
                                    true,
                                    PendingDnsKind::S3Bundle {
                                        s3_gen,
                                        cid,
                                        op: S3BundleOp::Get,
                                        port: cfg.port,
                                        use_webpki: cfg.use_webpki,
                                        http_head: head,
                                        body_stream: None,
                                    },
                                )?
                                .is_ok()
                            };
                            if started {
                                boot_reload = BootReloadState::FetchingBundle {
                                    app,
                                    floor,
                                    app_retries,
                                    egress_conn_id: cid,
                                    started_ms: now_ms,
                                    pending,
                                };
                                did_work = true;
                                break;
                            }
                            // No free TLS session or DNS slot right now: re-queue and retry after brief backoff.
                            pending.push_front((app, floor, app_retries));
                            boot_reload = BootReloadState::Queue {
                                pending,
                                retry_at_ms: now_ms.saturating_add(50),
                            };
                            break;
                        }
                    }
                }
            }
            BootReloadState::Deploying { .. } if active_deploy.is_none() => {
                if let BootReloadState::Deploying { pending } =
                    core::mem::replace(&mut boot_reload, BootReloadState::Done)
                {
                    if boot_reload_dirty {
                        boot_reload_dirty = false;
                        boot_reload = BootReloadState::RetryWait {
                            retry_at_ms: now_ms,
                            retries: 0,
                        };
                    } else if pending.is_empty() {
                        boot_reload = BootReloadState::Done;
                    } else {
                        boot_reload = BootReloadState::Queue {
                            pending,
                            retry_at_ms: now_ms,
                        };
                    }
                    did_work = true;
                }
            }
            _ => {}
        }

        // 0. Drive 2-phase seqlock deploy (`CheckingFloor` -> `StreamingChunks` -> `Preparing` -> `UploadingS3` -> `SettingFloor` -> `Committing` | `Aborting`)
        //    so both workers, S3 CAS, and `core-raft` AppFloor converge atomically with zero split-brain.
        if active_deploy.is_some() {
            enum DeployAction {
                None,
                FailImmediate {
                    status: u16,
                    msg: String,
                },
                NextChunkOrPrepare,
                PrepareTimeout,
                StartS3Upload {
                    prepare_seq: u64,
                },
                PostFloor {
                    prepare_seq: u64,
                },
                CommitBootReload {
                    prepare_seq: u64,
                },
                SendAbort {
                    prepare_seq: u64,
                    abort_egress_cid: Option<u64>,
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
                    DeployPhase::StreamingChunks { .. } => {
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
                                    prepare_seq: 0,
                                    abort_egress_cid: None,
                                    status: map_ack_code_to_http(code),
                                    msg: format!(
                                        "deploy chunk failed {} v{} (w0={} w1={})\n",
                                        dep.app,
                                        dep.version,
                                        if worker_dead[0] { "dead" } else { ack_code_label(c0) },
                                        if worker_dead[1] { "dead" } else { ack_code_label(c1) },
                                    ),
                                }
                            } else {
                                DeployAction::NextChunkOrPrepare
                            }
                        } else if now_ms.saturating_sub(dep.phase_started_ms)
                            >= DEPLOY_PHASE_TIMEOUT_MS
                        {
                            DeployAction::PrepareTimeout
                        } else {
                            DeployAction::None
                        }
                    }
                    DeployPhase::Preparing {
                        prepare_seq,
                        timeout_ms,
                        bundle,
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
                                    abort_egress_cid: None,
                                    status: map_ack_code_to_http(code),
                                    msg: format!(
                                        "deploy failed {} v{} (w0={} w1={})\n",
                                        dep.app,
                                        dep.version,
                                        if worker_dead[0] { "dead" } else { ack_code_label(c0) },
                                        if worker_dead[1] { "dead" } else { ack_code_label(c1) },
                                    ),
                                }
                            } else if dep.is_boot_reload {
                                DeployAction::CommitBootReload {
                                    prepare_seq: *prepare_seq,
                                }
                            } else if s3_cfg.is_some() && bundle.is_some() {
                                DeployAction::StartS3Upload {
                                    prepare_seq: *prepare_seq,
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
                    DeployPhase::UploadingS3 {
                        prepare_seq,
                        egress_conn_id,
                    } => {
                        if now_ms.saturating_sub(dep.phase_started_ms) >= BUNDLE_S3_TIMEOUT_MS {
                            DeployAction::SendAbort {
                                prepare_seq: *prepare_seq,
                                abort_egress_cid: Some(*egress_conn_id),
                                status: 504,
                                msg: String::from("s3 bundle upload timeout\n"),
                            }
                        } else {
                            DeployAction::None
                        }
                    }
                    DeployPhase::SettingFloor { prepare_seq, .. } => {
                        if now_ms.saturating_sub(dep.phase_started_ms) >= DEPLOY_PHASE_TIMEOUT_MS {
                            DeployAction::SendAbort {
                                prepare_seq: *prepare_seq,
                                abort_egress_cid: None,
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
                DeployAction::NextChunkOrPrepare => {
                    let dep = active_deploy.as_mut().unwrap();
                    let prev_phase = core::mem::replace(&mut dep.phase, DeployPhase::Committing);
                    if let DeployPhase::StreamingChunks {
                        bundle,
                        next_offset,
                    } = prev_phase
                    {
                        if next_offset < bundle.len() {
                            let end = next_offset
                                .saturating_add(DEPLOY_SHM_MAX_BUNDLE)
                                .min(bundle.len());
                            if let Some(cseq) = publish_deploy_seqlock(
                                deploy_shm,
                                &mut deploy_seqlock,
                                DEPLOY_OP_CHUNK,
                                next_offset as u64,
                                bundle.len() as u64,
                                dep.app.as_bytes(),
                                &bundle[next_offset..end],
                            ) {
                                dep.phase_seq = cseq;
                                dep.phase = DeployPhase::StreamingChunks {
                                    bundle,
                                    next_offset: end,
                                };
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
                        } else if let Some(prep_seq) = publish_deploy_seqlock(
                            deploy_shm,
                            &mut deploy_seqlock,
                            DEPLOY_OP_PREPARE,
                            bundle.len() as u64,
                            dep.version,
                            dep.app.as_bytes(),
                            &[],
                        ) {
                            // Always retain `bundle` across `Preparing` on non-reload deploys so a
                            // concurrent `POST /admin/egress/s3` mid-deploy still persists to S3 CAS.
                            let retained = (!dep.is_boot_reload).then_some(bundle);
                            dep.phase_seq = prep_seq;
                            dep.phase = DeployPhase::Preparing {
                                prepare_seq: prep_seq,
                                timeout_ms: deploy_prepare_timeout_ms(dep.object_count),
                                bundle: retained,
                            };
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
                    }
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
                DeployAction::StartS3Upload { prepare_seq } => {
                    let dep = active_deploy.as_mut().unwrap();
                    let bundle_opt = match &mut dep.phase {
                        DeployPhase::Preparing { bundle, .. } => bundle.take(),
                        _ => None,
                    };
                    let started = if let (Some(bundle), Some(cfg)) = (bundle_opt, s3_cfg.as_ref())
                        && let Some(s3_path) = format_s3_app_bundle_path(
                            dep.app.as_bytes(),
                            dep.version,
                            &dep.body_sha256,
                        )
                        && let Some(head) = cfg.build_signed_http_head(
                            "PUT",
                            s3_path.as_str(),
                            &bundle,
                            current_unix_secs(),
                        )
                    {
                        let cli_cfg = if cfg.use_webpki {
                            public_egress_cli_cfg.clone()
                        } else {
                            egress_cli_cfg.clone()
                        };
                        let cid = alloc_egress_conn_id(&mut next_egress_seq);
                        let ok = if let Some(ip) = resolve_s3_ip_immediate(
                            cfg,
                            &egress_hosts,
                            &mut dns_cache,
                            now_ms,
                        ) {
                            open_s3_bundle_session(
                                &mut sessions,
                                &mut net_cq,
                                &mut pending_net_cq,
                                cid,
                                S3BundleOp::Put,
                                &cfg.host,
                                ip,
                                cfg.port,
                                cli_cfg,
                                head,
                                Some(bundle),
                                now_ms,
                            )?
                        } else {
                            enqueue_dns_wait(
                                &mut pending_dns_waits,
                                &mut net_cq,
                                &mut pending_net_cq,
                                &mut next_dns_query_id,
                                dns_epoch,
                                cfg.host.clone(),
                                now_ms,
                                true,
                                PendingDnsKind::S3Bundle {
                                    s3_gen,
                                    cid,
                                    op: S3BundleOp::Put,
                                    port: cfg.port,
                                    use_webpki: cfg.use_webpki,
                                    http_head: head,
                                    body_stream: Some(bundle),
                                },
                            )?
                            .is_ok()
                        };
                        if ok {
                            dep.phase = DeployPhase::UploadingS3 {
                                prepare_seq,
                                egress_conn_id: cid,
                            };
                            dep.phase_started_ms = now_ms;
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if !started {
                        if let Some(aseq) = publish_deploy_seqlock(
                            deploy_shm,
                            &mut deploy_seqlock,
                            DEPLOY_OP_ABORT,
                            prepare_seq,
                            dep.version,
                            dep.app.as_bytes(),
                            &[],
                        ) {
                            dep.phase = DeployPhase::Aborting {
                                status: 502,
                                msg: String::from("s3 bundle upload failed\n"),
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
                                500,
                                b"deploy sequence exhausted\n",
                            );
                        }
                    }
                    did_work = true;
                }
                DeployAction::CommitBootReload { prepare_seq } => {
                    let dep = active_deploy.as_mut().unwrap();
                    if let Some(cseq) = publish_deploy_seqlock(
                        deploy_shm,
                        &mut deploy_seqlock,
                        DEPLOY_OP_COMMIT,
                        prepare_seq,
                        dep.version,
                        dep.app.as_bytes(),
                        &[],
                    ) {
                        app_policies
                            .entry(dep.app.clone())
                            .or_default()
                            .stage_commit(dep.version, dep.cap_policy.clone());
                        dep.phase = DeployPhase::Committing;
                        dep.phase_seq = cseq;
                        dep.phase_started_ms = now_ms;
                        let _ = notify_workers(&mut worker_dead);
                    } else {
                        active_deploy = None;
                    }
                    did_work = true;
                }
                DeployAction::PostFloor { prepare_seq } => {
                    let dep = active_deploy.as_mut().unwrap();
                    let req_id = alloc_internal_req_id(&mut next_internal_req_seq);
                    let floor_path = format!("/_internal/app-floor/{}", dep.app);
                    let wire = AppFloorWire {
                        version: dep.version,
                        format: dep.format,
                        body_sha256: dep.body_sha256,
                    }
                    .encode();
                    if send_internal_wasm_http(
                        &mut wasm_sq,
                        &mut ipc_buf,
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
                DeployAction::SendAbort {
                    prepare_seq,
                    abort_egress_cid,
                    status,
                    msg,
                } => {
                    if let Some(ecid) = abort_egress_cid {
                        abort_session_by_id(&mut sessions, ecid);
                    }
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
                    if live_ok > 0 {
                        if let Some(slot) = app_policies.get_mut(&dep.app) {
                            slot.finish_commit();
                        }
                        app_routes.insert(dep.app.clone(), dep.routes.clone());
                        if !ingress_dead
                            && !queue_app_routes_sync(
                                &mut pending_ingress_ctl,
                                &dep.app,
                                &dep.routes,
                            )
                        {
                            uprintln!(
                                "{TAG}: WARN ingressd control queue full while syncing routes for '{}'",
                                dep.app
                            );
                        }
                    } else if let Some(slot) = app_policies.get_mut(&dep.app) {
                        slot.abort_commit();
                    }
                    if dep.is_boot_reload {
                        if all_ok && live_ok > 0 {
                            uprintln!(
                                "{TAG}: cold-reboot reloaded '{}' v{} from S3 CAS (verified Ed25519 + AppFloor SHA-256, workers={live_ok})",
                                dep.app,
                                dep.version
                            );
                        } else {
                            uprintln!(
                                "{TAG}: cold-reboot reload commit failed '{}' v{} (w0={} w1={})",
                                dep.app,
                                dep.version,
                                if worker_dead[0] { "dead" } else { ack_code_label(c0) },
                                if worker_dead[1] { "dead" } else { ack_code_label(c1) },
                            );
                        }
                    } else {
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
                    }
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

        // 0a. Flush any deferred control/close records to `net_cq` and `ingress_sq`.
        let mut notify_netd = false;
        while let Some(front) = pending_net_cq.front().copied() {
            match net_cq.try_push(front) {
                Ok(()) => {
                    let _ = pending_net_cq.pop_front();
                    notify_netd = true;
                    did_work = true;
                }
                Err(RingErr::Full | RingErr::TooLarge) => break,
                Err(RingErr::CorruptPeer) => {
                    uprintln!("{TAG}: FAIL netd TLS CQ ring corrupt -- exiting loudly");
                    return Err(SysError::Fault);
                }
            }
        }
        if !ingress_dead {
            while let Some(front) = pending_ingress_ctl.front().copied() {
                match ingress_sq.try_push(front) {
                    Ok(()) => {
                        let _ = pending_ingress_ctl.pop_front();
                        notify_ingress = true;
                        did_work = true;
                    }
                    Err(RingErr::Full | RingErr::TooLarge) => break,
                    Err(RingErr::CorruptPeer) => {
                        quarantine_ingressd(
                            &mut ingress_dead,
                            &mut sessions,
                            &mut pending_ingress_ctl,
                            &mut pending_ingress_stream,
                            &mut acme_job,
                            &mut acme_last_status,
                            &mut deferred_acme_cleanup,
                            &mut pending_dns_waits,
                            "SQ ring corrupt",
                        );
                        break;
                    }
                }
            }
        }
        if !ingress_dead && pending_ingress_ctl.is_empty() {
            while let Some(front) = pending_ingress_stream.front().copied() {
                match ingress_sq.try_push(front) {
                    Ok(()) => {
                        let _ = pending_ingress_stream.pop_front();
                        notify_ingress = true;
                        did_work = true;
                    }
                    Err(RingErr::Full | RingErr::TooLarge) => break,
                    Err(RingErr::CorruptPeer) => {
                        quarantine_ingressd(
                            &mut ingress_dead,
                            &mut sessions,
                            &mut pending_ingress_ctl,
                            &mut pending_ingress_stream,
                            &mut acme_job,
                            &mut acme_last_status,
                            &mut deferred_acme_cleanup,
                            &mut pending_dns_waits,
                            "SQ ring corrupt",
                        );
                        break;
                    }
                }
            }
        }

        // 0a2. Drain decrypted `:443` TX responses and close directives from `ingressd` (`SHM_TLS_INGRESS` CQ).
        if !ingress_dead {
            for _ in 0..TLS_RING_CAP {
                let rec = match ingress_cq.try_pop() {
                    Ok(Some(r)) => r,
                    Ok(None) => break,
                    Err(_) => {
                        quarantine_ingressd(
                            &mut ingress_dead,
                            &mut sessions,
                            &mut pending_ingress_ctl,
                            &mut pending_ingress_stream,
                            &mut acme_job,
                            &mut acme_last_status,
                            &mut deferred_acme_cleanup,
                            &mut pending_dns_waits,
                            "CQ ring corrupt",
                        );
                        break;
                    }
                };
                did_work = true;
                let Some(sess) = sessions.iter_mut().flatten().find(|s| {
                    s.conn_id == rec.conn_id
                        && s.role == TlsRole::ServerPublicHttps
                        && !s.closing
                }) else {
                    continue;
                };
                match rec.op {
                    TLS_NET_TX_DATA => {
                        let payload = rec.payload();
                        if !payload.is_empty() && !sess.close_after_tx {
                            let in_tlsd: usize = sess.tx_plain.iter().map(|v| v.len()).sum();
                            if in_tlsd.saturating_add(payload.len()) > INITIAL_INGRESS_TX_CREDIT
                                || sess.tx_plain.len() >= 32
                            {
                                sess.closing = true;
                            } else if let Some(back) = sess.tx_plain.back_mut()
                                && back.len().saturating_add(payload.len()) <= 3800
                                && back.try_reserve(payload.len()).is_ok()
                            {
                                back.extend_from_slice(payload);
                                sess.ingress_tx_received = sess
                                    .ingress_tx_received
                                    .saturating_add(payload.len() as u64);
                                sess.drive(self_node_id, &mut scratch);
                            } else if sess.tx_plain.try_reserve(1).is_err() {
                                sess.closing = true;
                            } else {
                                let mut v = Vec::new();
                                if v.try_reserve_exact(payload.len()).is_err() {
                                    sess.closing = true;
                                } else {
                                    v.extend_from_slice(payload);
                                    sess.tx_plain.push_back(v);
                                    sess.ingress_tx_received = sess
                                        .ingress_tx_received
                                        .saturating_add(payload.len() as u64);
                                    sess.drive(self_node_id, &mut scratch);
                                }
                            }
                        }
                    }
                    TLS_NET_CLOSE => {
                        sess.close_after_tx = true;
                        sess.drive(self_node_id, &mut scratch);
                    }
                    _ => {}
                }
            }
        }

        // 0b. Flush any deferred `ClusterCfg` or `EgressDone` replies to `wasm_sq`.
        if let Some((nid, csize)) = pending_cluster_cfg
            && let Some(n) = encode_cluster_cfg(&mut ipc_buf, nid, csize)
        {
            match wasm_sq.try_send(0, &ipc_buf[..n]) {
                Ok(()) => {
                    pending_cluster_cfg = None;
                    notify_wasm = true;
                    did_work = true;
                }
                Err(RingErr::Full | RingErr::TooLarge) => {}
                Err(RingErr::CorruptPeer) => return Err(SysError::Fault),
            }
        }
        while let Some((io_id, status, body)) = pending_egress_replies.pop_front() {
            let take = body.len().min(MAX_EGRESS_BODY_LEN);
            if let Some(n) = encode_egress_done(&mut ipc_buf, io_id, status, &body[..take]) {
                match wasm_sq.try_send(0, &ipc_buf[..n]) {
                    Ok(()) => {
                        notify_wasm = true;
                        did_work = true;
                    }
                    Err(RingErr::Full) => {
                        pending_egress_replies.push_front((io_id, status, body));
                        break;
                    }
                    Err(RingErr::TooLarge) => {}
                    Err(RingErr::CorruptPeer) => return Err(SysError::Fault),
                }
            }
        }

        // 0c. Flush pending capability replies and drain inbound capability requests (`caps.secrets`
        //     & `caps.egress` with opaque `inject_secret`) from isolated `wasm-worker-{0,1}`.
        for w in 0..WORKER_COUNT {
            if worker_dead[w] {
                for mut rep in pending_worker_cap_cq[w].drain(..) {
                    rep.zeroize_payload();
                }
                continue;
            }
            while let Some(mut rep) = pending_worker_cap_cq[w].pop_front() {
                let send_res = match rep {
                    WorkerCapReply::Err { cap_req_id, code } => {
                        worker_cap_cq[w].try_send(cap_req_id, 0, &[code])
                    }
                    WorkerCapReply::Ok {
                        cap_req_id,
                        status,
                        ref body,
                    } => worker_cap_cq[w].try_send(cap_req_id, status, body),
                };
                match send_res {
                    Ok(()) => {
                        rep.zeroize_payload();
                        notify_worker[w] = true;
                        did_work = true;
                    }
                    Err(RingErr::Full) => {
                        pending_worker_cap_cq[w].push_front(rep);
                        break;
                    }
                    Err(RingErr::TooLarge) => {
                        let cid = match rep {
                            WorkerCapReply::Err { cap_req_id, .. }
                            | WorkerCapReply::Ok { cap_req_id, .. } => cap_req_id,
                        };
                        rep.zeroize_payload();
                        let _ = worker_cap_cq[w].try_send(cid, 0, &[CMD_ERR_IO]);
                        notify_worker[w] = true;
                        did_work = true;
                    }
                    Err(RingErr::CorruptPeer) => {
                        rep.zeroize_payload();
                        uprintln!("{TAG}: quarantining corrupt wasm-worker-{w} cap CQ ring");
                        worker_dead[w] = true;
                        break;
                    }
                }
            }
            if worker_dead[w] {
                continue;
            }
            for _ in 0..NET_RING_CAP {
                if pending_worker_cap_cq[w].len() >= MAX_PENDING_WORKER_CAP_CQ {
                    break;
                }
                let (cap_req_id, plen) = match worker_cap_sq[w].try_recv(&mut ipc_buf) {
                    Ok(Some(v)) => v,
                    Ok(None) => break,
                    Err(_) => {
                        uprintln!("{TAG}: quarantining corrupt wasm-worker-{w} cap SQ ring");
                        worker_dead[w] = true;
                        break;
                    }
                };
                did_work = true;
                let Some(cap_req) = decode_worker_cap_req(&ipc_buf[..plen]) else {
                    push_worker_cap_reply(
                        &mut pending_worker_cap_cq[w],
                        WorkerCapReply::Err {
                            cap_req_id,
                            code: CMD_ERR_CAP_DENIED,
                        },
                    );
                    continue;
                };
                match cap_req {
                    WorkerCapReq::ReadSecret {
                        app,
                        app_version,
                        obj,
                        secret,
                    } => {
                        let (Ok(app_s), Ok(obj_s), Ok(sec_s)) = (
                            core::str::from_utf8(app),
                            core::str::from_utf8(obj),
                            core::str::from_utf8(secret),
                        ) else {
                            push_worker_cap_reply(
                                &mut pending_worker_cap_cq[w],
                                WorkerCapReply::Err {
                                    cap_req_id,
                                    code: CMD_ERR_CAP_DENIED,
                                },
                            );
                            continue;
                        };
                        if !app_policies
                            .get(app_s)
                            .and_then(|slot| slot.policy_for_version(app_version))
                            .is_some_and(|p| p.authorize_read_secret(obj_s, sec_s))
                        {
                            push_worker_cap_reply(
                                &mut pending_worker_cap_cq[w],
                                WorkerCapReply::Err {
                                    cap_req_id,
                                    code: CMD_ERR_CAP_DENIED,
                                },
                            );
                            continue;
                        }
                        if let Some(val) = secret_store.get(app_s, sec_s) {
                            let mut copy = Vec::new();
                            if copy.try_reserve_exact(val.len()).is_ok() {
                                copy.extend_from_slice(val);
                                push_worker_cap_reply(
                                    &mut pending_worker_cap_cq[w],
                                    WorkerCapReply::Ok {
                                        cap_req_id,
                                        status: 200,
                                        body: copy,
                                    },
                                );
                            } else {
                                push_worker_cap_reply(
                                    &mut pending_worker_cap_cq[w],
                                    WorkerCapReply::Err {
                                        cap_req_id,
                                        code: CMD_ERR_IO,
                                    },
                                );
                            }
                        } else {
                            push_worker_cap_reply(
                                &mut pending_worker_cap_cq[w],
                                WorkerCapReply::Err {
                                    cap_req_id,
                                    code: CMD_ERR_NOT_FOUND,
                                },
                            );
                        }
                    }
                    WorkerCapReq::UserEgress {
                        app,
                        app_version,
                        obj,
                        host,
                        method_bit,
                        max_resp_bytes,
                        timeout_ms,
                        path,
                        body,
                    } => {
                        let (Ok(app_s), Ok(obj_s), Ok(host_s), Ok(path_s)) = (
                            core::str::from_utf8(app),
                            core::str::from_utf8(obj),
                            core::str::from_utf8(host),
                            core::str::from_utf8(path),
                        ) else {
                            push_worker_cap_reply(
                                &mut pending_worker_cap_cq[w],
                                WorkerCapReply::Err {
                                    cap_req_id,
                                    code: CMD_ERR_CAP_DENIED,
                                },
                            );
                            continue;
                        };
                        let Some(auth) = app_policies
                            .get(app_s)
                            .and_then(|slot| slot.policy_for_version(app_version))
                            .and_then(|p| {
                                p.authorize_user_egress(obj_s, host_s, method_bit, path_s, body.len())
                            })
                        else {
                            push_worker_cap_reply(
                                &mut pending_worker_cap_cq[w],
                                WorkerCapReply::Err {
                                    cap_req_id,
                                    code: CMD_ERR_CAP_DENIED,
                                },
                            );
                            continue;
                        };
                        let inject_hdr: Option<(&str, &[u8])> = match auth.inject_secret {
                            Some((ref hdr, ref sec_name)) => {
                                let Some(sec_val) = secret_store.get(app_s, sec_name) else {
                                    push_worker_cap_reply(
                                        &mut pending_worker_cap_cq[w],
                                        WorkerCapReply::Err {
                                            cap_req_id,
                                            code: CMD_ERR_NOT_FOUND,
                                        },
                                    );
                                    continue;
                                };
                                Some((hdr.as_str(), sec_val))
                            }
                            None => None,
                        };
                        let resolved_target = egress_hosts
                            .resolve(host_s)
                            .or_else(|| dns_cache.get(host_s, now_ms).map(|ip| (ip, 443u16)));
                        let Some(http_head) = build_user_egress_http_head(
                            auth.method_str,
                            host_s,
                            path_s,
                            body,
                            inject_hdr,
                        ) else {
                            push_worker_cap_reply(
                                &mut pending_worker_cap_cq[w],
                                WorkerCapReply::Err {
                                    cap_req_id,
                                    code: CMD_ERR_IO,
                                },
                            );
                            continue;
                        };
                        let mut body_owned = Vec::new();
                        if !body.is_empty() {
                            if body_owned.try_reserve_exact(body.len()).is_err() {
                                push_worker_cap_reply(
                                    &mut pending_worker_cap_cq[w],
                                    WorkerCapReply::Err {
                                        cap_req_id,
                                        code: CMD_ERR_IO,
                                    },
                                );
                                continue;
                            }
                            body_owned.extend_from_slice(body);
                        }
                        // Each worker is synchronous: cancel any orphaned prior `ClientUserEgress`
                        // or pending DNS wait for this `worker_idx` so stale lookups never accumulate!
                        for old in sessions.iter_mut().flatten() {
                            if matches!(
                                old.role,
                                TlsRole::ClientUserEgress { worker_idx, .. } if worker_idx == w
                            ) {
                                old.egress_replied = true;
                                old.closing = true;
                                old.abort_tx();
                                old.rx_plain.zeroize();
                                old.rx_plain.clear();
                            }
                        }
                        let mut pw_i = 0;
                        while pw_i < pending_dns_waits.len() {
                            if matches!(
                                pending_dns_waits[pw_i].kind,
                                PendingDnsKind::UserEgress { worker_idx, .. } if worker_idx == w
                            ) {
                                let mut old_w = pending_dns_waits.swap_remove(pw_i);
                                old_w.zeroize_secrets();
                            } else {
                                pw_i += 1;
                            }
                        }
                        let eff_max = (max_resp_bytes as usize).min(auth.max_resp_bytes);
                        if let Some((ip, port)) = resolved_target {
                            let opened = start_user_egress_session(
                                &mut sessions,
                                &mut net_cq,
                                &mut pending_net_cq,
                                &mut next_egress_seq,
                                w,
                                cap_req_id,
                                eff_max,
                                timeout_ms,
                                method_bit == EGRESS_METHOD_HEAD,
                                host_s,
                                ip,
                                port,
                                public_egress_cli_cfg.clone(),
                                http_head,
                                body_owned,
                                now_ms,
                            )?;
                            if !opened {
                                push_worker_cap_reply(
                                    &mut pending_worker_cap_cq[w],
                                    WorkerCapReply::Err {
                                        cap_req_id,
                                        code: CMD_ERR_IO,
                                    },
                                );
                            }
                        } else {
                            if let Err(mut rejected) = enqueue_dns_wait(
                                &mut pending_dns_waits,
                                &mut net_cq,
                                &mut pending_net_cq,
                                &mut next_dns_query_id,
                                dns_epoch,
                                String::from(host_s),
                                now_ms,
                                false,
                                PendingDnsKind::UserEgress {
                                    worker_idx: w,
                                    cap_req_id,
                                    max_resp_bytes: eff_max,
                                    timeout_ms,
                                    is_head: method_bit == EGRESS_METHOD_HEAD,
                                    http_head,
                                    body: body_owned,
                                },
                            )? {
                                if let PendingDnsKind::UserEgress {
                                    ref mut http_head,
                                    ref mut body,
                                    ..
                                } = rejected
                                {
                                    http_head.zeroize();
                                    body.zeroize();
                                }
                                push_worker_cap_reply(
                                    &mut pending_worker_cap_cq[w],
                                    WorkerCapReply::Err {
                                        cap_req_id,
                                        code: CMD_ERR_IO,
                                    },
                                );
                            }
                        }
                    }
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
                TLS_NET_OPEN_SERVER_PEER
                | TLS_NET_OPEN_SERVER_ADMIN
                | TLS_NET_OPEN_SERVER_PUBLIC_HTTPS => {
                    if rec.conn_id == 0 || (rec.conn_id & RESERVED_CONN_ID_MASK) != 0 {
                        push_net_cq_or_queue(
                            &mut net_cq,
                            &mut pending_net_cq,
                            TlsNetRec::ctrl(rec.conn_id, TLS_NET_CLOSE, 0),
                        )?;
                        continue;
                    }
                    let role = if rec.op == TLS_NET_OPEN_SERVER_PEER {
                        TlsRole::ServerPeer
                    } else if rec.op == TLS_NET_OPEN_SERVER_ADMIN {
                        TlsRole::ServerAdmin
                    } else {
                        TlsRole::ServerPublicHttps
                    };
                    if deploy_upload_conn == Some(rec.conn_id) {
                        deploy_upload_conn = None;
                    }
                    for s in &mut sessions {
                        if s.as_ref().is_some_and(|x| x.conn_id == rec.conn_id)
                            && let Some(old) = s.take()
                            && old.role == TlsRole::ServerPublicHttps
                            && old.ingress_opened
                            && !ingress_dead
                        {
                            push_ingress_closed(&mut pending_ingress_stream, old.conn_id);
                        }
                    }
                    let cap_ok = match role {
                        TlsRole::ServerAdmin => {
                            sessions
                                .iter()
                                .flatten()
                                .filter(|s| s.role == TlsRole::ServerAdmin)
                                .count()
                                < MAX_ADMIN_SESSIONS
                        }
                        TlsRole::ServerPublicHttps => {
                            !ingress_dead
                                && sessions
                                    .iter()
                                    .flatten()
                                    .filter(|s| s.role == TlsRole::ServerPublicHttps)
                                    .count()
                                    < MAX_PUBLIC_HTTPS_SESSIONS
                        }
                        _ => true,
                    };
                    let placed = if cap_ok && let Some(dst) = sessions.iter_mut().find(|s| s.is_none()) {
                        let new_sess = if role == TlsRole::ServerPublicHttps {
                            TlsSession::new_server_public_https(
                                rec.conn_id,
                                public_crypto_provider.clone(),
                                sni_store.clone(),
                                now_ms,
                            )
                        } else {
                            TlsSession::new_server(rec.conn_id, role, srv_cfg.clone(), now_ms)
                        };
                        if let Some(sess) = new_sess {
                            *dst = Some(sess);
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if !placed {
                        push_net_cq_or_queue(
                            &mut net_cq,
                            &mut pending_net_cq,
                            TlsNetRec::ctrl(rec.conn_id, TLS_NET_CLOSE, 0),
                        )?;
                    }
                }
                TLS_NET_OPEN_CLIENT_PEER => {
                    if rec.conn_id == 0 || (rec.conn_id & RESERVED_CONN_ID_MASK) != 0 {
                        push_net_cq_or_queue(
                            &mut net_cq,
                            &mut pending_net_cq,
                            TlsNetRec::ctrl(rec.conn_id, TLS_NET_CLOSE, 0),
                        )?;
                        continue;
                    }
                    let remote_node = rec.arg as u64;
                    // Evict any existing session with the same conn_id OR same ClientPeer remote_node
                    // so a stale peer session can never shadow a fresh reconnect!
                    for s in &mut sessions {
                        if s.as_ref().is_some_and(|x| {
                            x.conn_id == rec.conn_id
                                || matches!(x.role, TlsRole::ClientPeer { remote_node: r } if r == remote_node)
                        }) && let Some(old) = s.take()
                            && old.role == TlsRole::ServerPublicHttps
                            && old.ingress_opened
                            && !ingress_dead
                        {
                            push_ingress_closed(&mut pending_ingress_stream, old.conn_id);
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
                            TlsNetRec::ctrl(rec.conn_id, TLS_NET_CLOSE, 0),
                        )?;
                    }
                }
                TLS_NET_OPEN_CLIENT_EGRESS => {
                    // `netd` confirms TCP Established for a `tlsd`-initiated egress socket: start ClientHello!
                    if let Some(sess) = sessions
                        .iter_mut()
                        .flatten()
                        .find(|s| {
                            s.conn_id == rec.conn_id
                                && matches!(
                                    s.role,
                                    TlsRole::ClientEgress { .. }
                                        | TlsRole::ClientS3Bundle { .. }
                                        | TlsRole::ClientUserEgress { .. }
                                        | TlsRole::ClientAcme { .. }
                                )
                        })
                    {
                        sess.awaiting_tcp = false;
                        sess.drive(self_node_id, &mut scratch);
                    }
                }
                TLS_NET_DNS_RESULT => {
                    let payload = rec.payload();
                    let mut chosen_ip: Option<[u8; 4]> = None;
                    let mut had_any_ip = false;
                    if rec.arg > 0 && payload.len() >= 4 && payload.len().is_multiple_of(4) {
                        for &ip in payload.as_chunks::<4>().0 {
                            had_any_ip = true;
                            if is_allowed_egress_ipv4(ip, ALLOW_QEMU_SLIRP_GATEWAY) {
                                chosen_ip = Some(ip);
                                break;
                            }
                        }
                    }
                    let mut logged_ssrf = false;
                    while let Some(pos) = pending_dns_waits
                        .iter()
                        .position(|w| w.query_id == rec.conn_id)
                    {
                        let mut wait = pending_dns_waits.swap_remove(pos);
                        if wait.dns_epoch != dns_epoch {
                            wait.zeroize_secrets();
                            match wait.kind {
                                PendingDnsKind::UserEgress {
                                    worker_idx,
                                    cap_req_id,
                                    ..
                                } => {
                                    push_worker_cap_reply(
                                        &mut pending_worker_cap_cq[worker_idx],
                                        WorkerCapReply::Err {
                                            cap_req_id,
                                            code: CMD_ERR_IO,
                                        },
                                    );
                                }
                                PendingDnsKind::Acme { job_gen, .. } => {
                                    if let Some(job) =
                                        acme_job.as_mut().filter(|j| j.job_gen == job_gen)
                                    {
                                        job.awaiting_dns = false;
                                    }
                                    pending_acme_done
                                        .push_back((job_gen, Err("dns server changed")));
                                }
                                PendingDnsKind::S3Egress { host_io_id, .. } => {
                                    push_egress_done(
                                        &mut wasm_sq,
                                        &mut ipc_buf,
                                        &mut pending_egress_replies,
                                        &mut notify_wasm,
                                        host_io_id,
                                        0,
                                        Vec::new(),
                                    )?;
                                }
                                PendingDnsKind::S3Bundle { cid, op, .. } => {
                                    pending_s3_bundle_done.push_back((cid, op, 0, Vec::new()));
                                }
                            }
                            continue;
                        }
                        if let Some(ip) = chosen_ip {
                            dns_cache.insert(&wait.host, ip, rec.arg, now_ms);
                            match wait.kind {
                                PendingDnsKind::UserEgress {
                                    worker_idx,
                                    cap_req_id,
                                    max_resp_bytes,
                                    timeout_ms,
                                    is_head,
                                    http_head,
                                    body,
                                } => {
                                    let opened = start_user_egress_session(
                                        &mut sessions,
                                        &mut net_cq,
                                        &mut pending_net_cq,
                                        &mut next_egress_seq,
                                        worker_idx,
                                        cap_req_id,
                                        max_resp_bytes,
                                        timeout_ms,
                                        is_head,
                                        &wait.host,
                                        ip,
                                        443,
                                        public_egress_cli_cfg.clone(),
                                        http_head,
                                        body,
                                        now_ms,
                                    )?;
                                    if !opened {
                                        push_worker_cap_reply(
                                            &mut pending_worker_cap_cq[worker_idx],
                                            WorkerCapReply::Err {
                                                cap_req_id,
                                                code: CMD_ERR_IO,
                                            },
                                        );
                                    }
                                }
                                PendingDnsKind::Acme {
                                    job_gen,
                                    port,
                                    is_head,
                                    http_req,
                                } => {
                                    if acme_job.as_ref().is_some_and(|j| j.job_gen == job_gen) {
                                        let job = acme_job.as_mut().unwrap();
                                        job.awaiting_dns = false;
                                        let opened = if let Some(dst) =
                                            sessions.iter_mut().find(|s| s.is_none())
                                        {
                                            let cid = alloc_egress_conn_id(&mut next_egress_seq);
                                            if let Some(sess) = TlsSession::new_client_acme(
                                                cid,
                                                job_gen,
                                                is_head,
                                                &wait.host,
                                                public_egress_cli_cfg.clone(),
                                                http_req,
                                                now_ms,
                                            ) {
                                                let open_rec = TlsNetRec::with_data(
                                                    cid,
                                                    TLS_NET_OPEN_CLIENT_EGRESS,
                                                    port as u32,
                                                    &ip,
                                                );
                                                if push_net_cq_or_queue(
                                                    &mut net_cq,
                                                    &mut pending_net_cq,
                                                    open_rec,
                                                )? {
                                                    *dst = Some(sess);
                                                    job.active_cid = Some(cid);
                                                    true
                                                } else {
                                                    false
                                                }
                                            } else {
                                                false
                                            }
                                        } else {
                                            false
                                        };
                                        if !opened {
                                            pending_acme_done
                                                .push_back((job_gen, Err("acme session full")));
                                        }
                                    }
                                }
                                PendingDnsKind::S3Egress {
                                    s3_gen: w_gen,
                                    host_io_id,
                                    port,
                                    use_webpki,
                                    http_req,
                                } => {
                                    let opened = if w_gen == s3_gen {
                                        let cli_cfg = if use_webpki {
                                            public_egress_cli_cfg.clone()
                                        } else {
                                            egress_cli_cfg.clone()
                                        };
                                        open_s3_egress_session(
                                            &mut sessions,
                                            &mut net_cq,
                                            &mut pending_net_cq,
                                            &mut next_egress_seq,
                                            host_io_id,
                                            &wait.host,
                                            ip,
                                            port,
                                            cli_cfg,
                                            http_req,
                                            wait.started_ms,
                                        )?
                                    } else {
                                        false
                                    };
                                    if !opened {
                                        push_egress_done(
                                            &mut wasm_sq,
                                            &mut ipc_buf,
                                            &mut pending_egress_replies,
                                            &mut notify_wasm,
                                            host_io_id,
                                            0,
                                            Vec::new(),
                                        )?;
                                    }
                                }
                                PendingDnsKind::S3Bundle {
                                    s3_gen: w_gen,
                                    cid,
                                    op,
                                    port,
                                    use_webpki,
                                    http_head,
                                    body_stream,
                                } => {
                                    let opened = if w_gen == s3_gen {
                                        let cli_cfg = if use_webpki {
                                            public_egress_cli_cfg.clone()
                                        } else {
                                            egress_cli_cfg.clone()
                                        };
                                        open_s3_bundle_session(
                                            &mut sessions,
                                            &mut net_cq,
                                            &mut pending_net_cq,
                                            cid,
                                            op,
                                            &wait.host,
                                            ip,
                                            port,
                                            cli_cfg,
                                            http_head,
                                            body_stream,
                                            wait.started_ms,
                                        )?
                                    } else {
                                        false
                                    };
                                    if !opened {
                                        pending_s3_bundle_done.push_back((cid, op, 0, Vec::new()));
                                    }
                                }
                            }
                        } else {
                            let ssrf_blocked = had_any_ip;
                            if ssrf_blocked && !logged_ssrf {
                                logged_ssrf = true;
                                uprintln!(
                                    "{TAG}: blocked DNS SSRF/rebinding result for '{}' (fail-closed)",
                                    wait.host
                                );
                            }
                            wait.zeroize_secrets();
                            match wait.kind {
                                PendingDnsKind::UserEgress {
                                    worker_idx,
                                    cap_req_id,
                                    ..
                                } => {
                                    push_worker_cap_reply(
                                        &mut pending_worker_cap_cq[worker_idx],
                                        WorkerCapReply::Err {
                                            cap_req_id,
                                            code: if ssrf_blocked {
                                                CMD_ERR_CAP_DENIED
                                            } else {
                                                CMD_ERR_IO
                                            },
                                        },
                                    );
                                }
                                PendingDnsKind::Acme { job_gen, .. } => {
                                    if let Some(job) =
                                        acme_job.as_mut().filter(|j| j.job_gen == job_gen)
                                    {
                                        job.awaiting_dns = false;
                                    }
                                    pending_acme_done.push_back((
                                        job_gen,
                                        Err(if ssrf_blocked {
                                            "dns ssrf blocked"
                                        } else {
                                            "dns lookup failed"
                                        }),
                                    ));
                                }
                                PendingDnsKind::S3Egress { host_io_id, .. } => {
                                    push_egress_done(
                                        &mut wasm_sq,
                                        &mut ipc_buf,
                                        &mut pending_egress_replies,
                                        &mut notify_wasm,
                                        host_io_id,
                                        0,
                                        Vec::new(),
                                    )?;
                                }
                                PendingDnsKind::S3Bundle { cid, op, .. } => {
                                    pending_s3_bundle_done.push_back((cid, op, 0, Vec::new()));
                                }
                            }
                        }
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
                        if sess.rx_cipher.len() + len > MAX_CIPHER_BUF
                            || sess.rx_cipher.try_reserve(len).is_err()
                        {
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
                TLS_NET_RX_EOF => {
                    if let Some(sess) = sessions
                        .iter_mut()
                        .flatten()
                        .find(|s| s.conn_id == rec.conn_id)
                    {
                        if sess.authed.is_none() {
                            sess.closing = true;
                        } else if sess.role == TlsRole::ServerPublicHttps {
                            sess.peer_rx_eof = true;
                        }
                    }
                }
                TLS_NET_TX_ACK => {
                    if let Some(sess) = sessions
                        .iter_mut()
                        .flatten()
                        .find(|s| s.conn_id == rec.conn_id)
                    {
                        sess.tx_credit = sess
                            .tx_credit
                            .saturating_add(rec.arg as usize)
                            .min(INITIAL_TLS_TX_CREDIT);
                    }
                }
                TLS_NET_CLOSED => {
                    if deploy_upload_conn == Some(rec.conn_id) {
                        deploy_upload_conn = None;
                    }
                    for s in &mut sessions {
                        if s.as_ref().is_some_and(|x| x.conn_id == rec.conn_id)
                            && let Some(mut sess) = s.take()
                        {
                            match sess.role {
                                TlsRole::ServerPublicHttps => {
                                    if sess.ingress_opened && !ingress_dead {
                                        push_ingress_closed(
                                            &mut pending_ingress_stream,
                                            sess.conn_id,
                                        );
                                    }
                                }
                                TlsRole::ClientEgress { host_io_id } if !sess.egress_replied => {
                                    // Clear TX queues so full `tx_cipher` cannot block decrypting buffered RX!
                                    sess.abort_tx();
                                    loop {
                                        let before = sess.rx_cipher.len();
                                        sess.drive(self_node_id, &mut scratch);
                                        if sess.rx_cipher.is_empty()
                                            || sess.rx_cipher.len() >= before
                                        {
                                            break;
                                        }
                                    }
                                    // Only treat EOF as authenticated HTTP termination if TLS 1.3
                                    // `close_notify` (`sess.peer_closed`) was received (RFC 8446 §6.1).
                                    let (st, body) =
                                        try_parse_http_response(&sess.rx_plain, sess.peer_closed)
                                            .unwrap_or((0, Vec::new()));
                                    push_egress_done(
                                        &mut wasm_sq,
                                        &mut ipc_buf,
                                        &mut pending_egress_replies,
                                        &mut notify_wasm,
                                        host_io_id,
                                        st,
                                        body,
                                    )?;
                                }
                                TlsRole::ClientS3Bundle { op } if !sess.egress_replied => {
                                    sess.abort_tx();
                                    loop {
                                        let before = sess.rx_cipher.len();
                                        sess.drive(self_node_id, &mut scratch);
                                        if sess.rx_cipher.is_empty()
                                            || sess.rx_cipher.len() >= before
                                        {
                                            break;
                                        }
                                    }
                                    let max_b = if op == S3BundleOp::Get {
                                        MAX_APP_BUNDLE_BYTES
                                    } else {
                                        MAX_EGRESS_BODY_LEN
                                    };
                                    let (st, body) = try_take_http_response_in_place(
                                        &mut sess.rx_plain,
                                        sess.peer_closed,
                                        max_b,
                                    )
                                    .unwrap_or((0, Vec::new()));
                                    pending_s3_bundle_done.push_back((sess.conn_id, op, st, body));
                                }
                                TlsRole::ClientUserEgress {
                                    worker_idx,
                                    cap_req_id,
                                    max_resp_bytes,
                                    is_head,
                                    ..
                                } if !sess.egress_replied => {
                                    sess.abort_tx();
                                    loop {
                                        let before = sess.rx_cipher.len();
                                        sess.drive(self_node_id, &mut scratch);
                                        if sess.rx_cipher.is_empty()
                                            || sess.rx_cipher.len() >= before
                                        {
                                            break;
                                        }
                                    }
                                    match try_parse_http_response_strict(
                                        &sess.rx_plain,
                                        sess.peer_closed,
                                        is_head,
                                        max_resp_bytes,
                                    ) {
                                        Ok(Some(resp)) => {
                                            push_worker_cap_reply(
                                                &mut pending_worker_cap_cq[worker_idx],
                                                WorkerCapReply::Ok {
                                                    cap_req_id,
                                                    status: resp.status,
                                                    body: resp.body,
                                                },
                                            );
                                        }
                                        _ => {
                                            push_worker_cap_reply(
                                                &mut pending_worker_cap_cq[worker_idx],
                                                WorkerCapReply::Err {
                                                    cap_req_id,
                                                    code: CMD_ERR_IO,
                                                },
                                            );
                                        }
                                    }
                                }
                                TlsRole::ClientAcme { job_gen, is_head }
                                    if !sess.egress_replied =>
                                {
                                    sess.abort_tx();
                                    loop {
                                        let before = sess.rx_cipher.len();
                                        sess.drive(self_node_id, &mut scratch);
                                        if sess.rx_cipher.is_empty()
                                            || sess.rx_cipher.len() >= before
                                        {
                                            break;
                                        }
                                    }
                                    let res = match try_parse_acme_http_response(
                                        &sess.rx_plain,
                                        sess.peer_closed,
                                        is_head,
                                    ) {
                                        Ok(Some(r)) => Ok(r),
                                        _ => Err("acme http io error"),
                                    };
                                    pending_acme_done.push_back((job_gen, res));
                                }
                                _ => {}
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        // 2. Drain outbound Raft peer RPCs (`status=0`), S3 egress requests (`status=1`),
        //    and Admin HTTP responses (`status>=200`) from `wasm-sys`.
        for _ in 0..NET_RING_CAP {
            let (cqe_req_id, cqe_status, plen) = match wasm_cq.try_recv(&mut ipc_buf) {
                Ok(Some(v)) => v,
                Ok(None) => break,
                Err(_) => {
                    uprintln!("{TAG}: FAIL wasm-sys TLS CQ ring corrupt -- exiting loudly");
                    return Err(SysError::Fault);
                }
            };
            did_work = true;

            if cqe_status == TLS_WASM_CQE_PEER {
                let to_node = cqe_req_id;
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
                    frame.extend_from_slice(&ipc_buf[..plen]);
                    sess.tx_plain.push_back(frame);
                    sess.drive(self_node_id, &mut scratch);
                }
            } else if cqe_status == TLS_WASM_CQE_EGRESS {
                let host_io_id = cqe_req_id;
                let opened = if let Some(req) = decode_egress_wire(&ipc_buf[..plen])
                    && req.target_id == EGRESS_TARGET_S3
                    && let Some(cfg) = s3_cfg.as_ref()
                    && let Ok(method) = core::str::from_utf8(req.method)
                    && matches!(method, "GET" | "PUT" | "DELETE")
                    && let Ok(path) = core::str::from_utf8(req.path)
                    && let Some(http_req) =
                        cfg.build_signed_http_request(method, path, req.body, current_unix_secs())
                {
                    let cli_cfg = if cfg.use_webpki {
                        public_egress_cli_cfg.clone()
                    } else {
                        egress_cli_cfg.clone()
                    };
                    if let Some(ip) =
                        resolve_s3_ip_immediate(cfg, &egress_hosts, &mut dns_cache, now_ms)
                    {
                        open_s3_egress_session(
                            &mut sessions,
                            &mut net_cq,
                            &mut pending_net_cq,
                            &mut next_egress_seq,
                            host_io_id,
                            &cfg.host,
                            ip,
                            cfg.port,
                            cli_cfg,
                            http_req,
                            now_ms,
                        )?
                    } else {
                        enqueue_dns_wait(
                            &mut pending_dns_waits,
                            &mut net_cq,
                            &mut pending_net_cq,
                            &mut next_dns_query_id,
                            dns_epoch,
                            cfg.host.clone(),
                            now_ms,
                            true,
                            PendingDnsKind::S3Egress {
                                s3_gen,
                                host_io_id,
                                port: cfg.port,
                                use_webpki: cfg.use_webpki,
                                http_req,
                            },
                        )?
                        .is_ok()
                    }
                } else {
                    false
                };
                if !opened {
                    push_egress_done(
                        &mut wasm_sq,
                        &mut ipc_buf,
                        &mut pending_egress_replies,
                        &mut notify_wasm,
                        host_io_id,
                        0,
                        Vec::new(),
                    )?;
                }
            } else if (cqe_req_id & INTERNAL_WASM_REQ_BIT) != 0 {
                // Internal `core-raft` AppFloor reply (`GET` or `POST /_internal/app-floor/<app>`).
                let resp_body = &ipc_buf[..plen];
                let mut handled_deploy = false;
                if let Some(dep) = active_deploy.as_ref() {
                    match &dep.phase {
                        DeployPhase::CheckingFloor { req_id, .. } if *req_id == cqe_req_id => {
                            handled_deploy = true;
                            let mut dep = active_deploy.take().unwrap();
                            let bundle = match dep.phase {
                                DeployPhase::CheckingFloor { bundle, .. } => bundle,
                                _ => Vec::new(),
                            };
                            let floor_check: Result<(), (u16, &'static [u8])> = if cqe_status == 404
                            {
                                Ok(())
                            } else if cqe_status == 200
                                && let Some(floor) = AppFloorWire::decode(resp_body)
                            {
                                if dep.format < floor.format {
                                    Err((409, b"bundle format downgrade rejected\n"))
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
                                    } else if let Some((pseq, phase)) = start_bundle_publish(
                                        deploy_shm,
                                        &mut deploy_seqlock,
                                        &dep.app,
                                        dep.version,
                                        dep.object_count,
                                        bundle,
                                        !dep.is_boot_reload,
                                    ) {
                                        let _ = notify_workers(&mut worker_dead);
                                        if worker_dead.iter().all(|&d| d) {
                                            fenced_seq = pseq;
                                            reply_admin_session(
                                                &mut sessions,
                                                dep.conn_id,
                                                self_node_id,
                                                &mut scratch,
                                                503,
                                                b"worker unavailable\n",
                                            );
                                        } else {
                                            dep.phase_seq = pseq;
                                            dep.phase = phase;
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
                        } if *req_id == cqe_req_id => {
                            handled_deploy = true;
                            let pseq = *prepare_seq;
                            let dep = active_deploy.as_mut().unwrap();
                            let floor_matched = cqe_status == 200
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
                                    app_policies
                                        .entry(dep.app.clone())
                                        .or_default()
                                        .stage_commit(dep.version, dep.cap_policy.clone());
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
                                let (abort_status, abort_msg) = match cqe_status {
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
                    && let BootReloadState::ListingFloors {
                        req_id, retries, ..
                    } = boot_reload
                    && req_id == cqe_req_id
                {
                    handled_deploy = true;
                    if cqe_status == 200
                        && let Some(iter) = AppFloorListIter::new(resp_body)
                    {
                        let mut pending = VecDeque::new();
                        for (name_bytes, floor) in iter {
                            if let Ok(name) = core::str::from_utf8(name_bytes)
                                && !workers_have_app_version(wacks, worker_dead, name, floor.version)
                            {
                                pending.push_back((String::from(name), floor, 0u8));
                            }
                        }
                        if pending.is_empty() {
                            boot_reload = BootReloadState::Done;
                        } else {
                            uprintln!(
                                "{TAG}: cold-reboot auto-reload queued {} app(s) from core-raft AppFloor",
                                pending.len()
                            );
                            boot_reload = BootReloadState::Queue {
                                pending,
                                retry_at_ms: now_ms,
                            };
                        }
                    } else if retries < 20 {
                        boot_reload = BootReloadState::RetryWait {
                            retry_at_ms: now_ms.saturating_add(250),
                            retries: retries + 1,
                        };
                    } else {
                        boot_reload = BootReloadState::Done;
                    }
                }
                if !handled_deploy
                    && let Some(pos) = pending_app_inspects
                        .iter()
                        .position(|p| p.req_id == cqe_req_id)
                {
                    let insp = pending_app_inspects.swap_remove(pos);
                    if cqe_status == 200 {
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
                    } else if cqe_status == 404 {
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
                reply_admin_session(
                    &mut sessions,
                    cqe_req_id,
                    self_node_id,
                    &mut scratch,
                    cqe_status,
                    &ipc_buf[..body_len],
                );
            }
        }

        // 3. Drive sessions, enforce handshake/egress timeouts, dispatch plaintext, flush ciphertext.
        let mut abort_all_s3_sessions = false;
        for slot in &mut sessions {
            let Some(sess) = slot.as_mut() else {
                continue;
            };
            // Close stalled unauthenticated handshakes (:9000 slowloris defense), timed-out egress,
            // and stalled/idle post-handshake `:8443` admin sessions.
            if !sess.closing {
                let elapsed = now_ms.saturating_sub(sess.created_ms);
                let admin_timeout = if deploy_upload_conn == Some(sess.conn_id)
                    || active_deploy
                        .as_ref()
                        .is_some_and(|d| d.conn_id == sess.conn_id)
                {
                    ADMIN_DEPLOY_SESSION_TIMEOUT_MS
                } else {
                    ADMIN_REQ_TIMEOUT_MS
                };
                if (sess.authed.is_none() && elapsed >= HANDSHAKE_TIMEOUT_MS)
                    || (sess.role == TlsRole::ServerAdmin && elapsed >= admin_timeout)
                    || (sess.role == TlsRole::ServerPublicHttps
                        && elapsed >= PUBLIC_HTTPS_TIMEOUT_MS)
                    || (matches!(sess.role, TlsRole::ClientEgress { .. })
                        && elapsed >= EGRESS_TIMEOUT_MS)
                    || (matches!(sess.role, TlsRole::ClientS3Bundle { .. })
                        && elapsed >= BUNDLE_S3_TIMEOUT_MS)
                    || matches!(
                        sess.role,
                        TlsRole::ClientUserEgress { timeout_ms, .. } if elapsed >= timeout_ms
                    )
                    || (matches!(sess.role, TlsRole::ClientAcme { .. })
                        && elapsed >= ACME_HTTP_TIMEOUT_MS)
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
                sess.rx_plain.zeroize();
                sess.rx_plain = Vec::new();
                sess.rx_plain_cap = 0;
                sess.closing = true;
            }

            // Handle authenticated public HTTPS (`:443`) stream shuttle <-> `ingressd` (ZERO HTTP parsing in `tlsd`!).
            if !sess.closing && sess.authed == Some(AuthedPeer::PublicHttps) {
                if ingress_dead {
                    sess.closing = true;
                } else if !sess.ingress_opened {
                    if let Some(sni) = sess.captured_sni.as_ref().and_then(|c| c.get())
                        && pending_ingress_stream.len() < 48
                        && push_ingress_stream(
                            &mut pending_ingress_stream,
                            TlsNetRec::with_data(
                                sess.conn_id,
                                TLS_NET_OPEN_SERVER_PUBLIC_HTTPS,
                                0,
                                sni.as_bytes(),
                            ),
                        )
                    {
                        sess.ingress_opened = true;
                        did_work = true;
                    } else {
                        sess.closing = true;
                    }
                }
                if !sess.closing && sess.ingress_opened {
                    while !sess.rx_plain.is_empty() && pending_ingress_stream.len() < 32 {
                        let take = sess.rx_plain.len().min(TLS_CHUNK_BYTES);
                        if !push_ingress_stream(
                            &mut pending_ingress_stream,
                            TlsNetRec::with_data(
                                sess.conn_id,
                                TLS_NET_RX_DATA,
                                0,
                                &sess.rx_plain[..take],
                            ),
                        ) {
                            break;
                        }
                        sess.rx_plain[..take].zeroize();
                        sess.rx_plain.drain(..take);
                        did_work = true;
                        if sess.rx_plain.is_empty() && !sess.rx_cipher.is_empty() {
                            sess.drive(self_node_id, &mut scratch);
                        }
                    }
                    if (sess.peer_rx_eof || sess.peer_closed)
                        && sess.rx_cipher.is_empty()
                        && sess.rx_plain.is_empty()
                        && !sess.ingress_eof_sent
                        && push_ingress_stream(
                            &mut pending_ingress_stream,
                            TlsNetRec::ctrl(sess.conn_id, TLS_NET_RX_EOF, 0),
                        )
                    {
                        sess.ingress_eof_sent = true;
                        did_work = true;
                    }
                    // Replenish TX credit back to `ingressd` as plaintext chunks encrypt into TLS records.
                    let in_tlsd: u64 = sess.tx_plain.iter().map(|v| v.len() as u64).sum();
                    let drained = sess.ingress_tx_received.saturating_sub(in_tlsd);
                    let ack_delta = drained.saturating_sub(sess.ingress_tx_acked);
                    if (ack_delta >= 4096 || (ack_delta > 0 && in_tlsd == 0))
                        && pending_ingress_ctl.len() < MAX_PENDING_INGRESS_CTL.saturating_sub(8)
                    {
                        let send_ack = ack_delta.min(u32::MAX as u64) as u32;
                        if push_ingress_ctl(
                            &mut pending_ingress_ctl,
                            TlsNetRec::ctrl(sess.conn_id, TLS_NET_TX_ACK, send_ack),
                        ) {
                            sess.ingress_tx_acked =
                                sess.ingress_tx_acked.saturating_add(u64::from(send_ack));
                            did_work = true;
                        }
                    }
                }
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
                            if let Some(n) = encode_peer_msg(
                                &mut ipc_buf,
                                from_node,
                                &sess.rx_plain[PEER_FRAME_HDR..total],
                            ) {
                                match wasm_sq.try_send(0, &ipc_buf[..n]) {
                                    Ok(()) => notify_wasm = true,
                                    Err(RingErr::Full | RingErr::TooLarge) => {} // Raft retries dropped RPCs.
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
                                    sess.reject_admin_request(
                                        431,
                                        b"headers too large\n",
                                        self_node_id,
                                        &mut scratch,
                                    );
                                    did_work = true;
                                } else if has_cross_site_browser_headers(&sess.rx_plain[..hdr_end])
                                {
                                    sess.reject_admin_request(
                                        403,
                                        b"csrf rejected\n",
                                        self_node_id,
                                        &mut scratch,
                                    );
                                    did_work = true;
                                } else {
                                    match parse_http_request_head_with_max_body(
                                        &sess.rx_plain[..hdr_end],
                                        MAX_APP_BUNDLE_BYTES,
                                    ) {
                                        Err(status) => {
                                            let msg: &[u8] = if status == 413 {
                                                b"payload too large\n"
                                            } else {
                                                b"bad request\n"
                                            };
                                            sess.reject_admin_request(
                                                status,
                                                msg,
                                                self_node_id,
                                                &mut scratch,
                                            );
                                            did_work = true;
                                        }
                                        Ok((method, path, cl)) => {
                                            let is_deploy = method == b"POST"
                                                && path.starts_with(b"/admin/deploy/");
                                            let is_cert_put = method == b"PUT"
                                                && path.starts_with(b"/admin/certs/");
                                            let max_non_deploy = if is_cert_put {
                                                MAX_PUBLIC_CERT_PEM_BYTES
                                            } else {
                                                MAX_HTTP_REQ_BODY_LEN
                                            };
                                            let total_needed = hdr_end + cl;

                                            // Pre-body admission: reject oversize non-deploy bodies,
                                            // invalid app names, concurrent deploy uploads (429),
                                            // active/fenced deploys (409), dead workers (503), or OOM
                                            // BEFORE allocating or buffering up to 248 KiB!
                                            let mut early_err: Option<(u16, &'static [u8])> = None;
                                            let mut need_reserve = false;
                                            if !is_deploy && cl > max_non_deploy {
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
                                                        || !matches!(
                                                            boot_reload,
                                                            BootReloadState::Idle
                                                                | BootReloadState::Done
                                                        )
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
                                                    sess.reject_admin_request(
                                                        status,
                                                        msg,
                                                        self_node_id,
                                                        &mut scratch,
                                                    );
                                                    did_work = true;
                                                }
                                            } else if let Some((status, msg)) = early_err {
                                                sess.reject_admin_request(
                                                    status,
                                                    msg,
                                                    self_node_id,
                                                    &mut scratch,
                                                );
                                                did_work = true;
                                            } else if sess.rx_plain.len() == total_needed {
                                                sess.admin_req_sent = true;
                                                sess.rx_plain_cap = 0;
                                                if deploy_upload_conn == Some(sess.conn_id) {
                                                    deploy_upload_conn = None;
                                                }
                                                let body = &sess.rx_plain[hdr_end..total_needed];
                                                if path == b"/admin/egress/s3" {
                                                    match method {
                                                        b"GET" => {
                                                            if let Some(cfg) = s3_cfg.as_ref() {
                                                                let summary = cfg.safe_summary();
                                                                sess.queue_admin_reply(
                                                                    200,
                                                                    summary.as_bytes(),
                                                                );
                                                            } else {
                                                                sess.queue_admin_reply(
                                                                    200,
                                                                    b"unconfigured\n",
                                                                );
                                                            }
                                                        }
                                                        b"DELETE" => {
                                                            if !body.is_empty() {
                                                                sess.queue_admin_reply(
                                                                    400,
                                                                    b"unexpected body\n",
                                                                );
                                                            } else {
                                                                if let Some(old) = s3_cfg.take() {
                                                                    dns_cache.remove(&old.host);
                                                                }
                                                                s3_gen =
                                                                    s3_gen.wrapping_add(1).max(1);
                                                                purge_s3_dns_waits(
                                                                    &mut pending_dns_waits,
                                                                    &mut wasm_sq,
                                                                    &mut ipc_buf,
                                                                    &mut pending_egress_replies,
                                                                    &mut notify_wasm,
                                                                    &mut pending_s3_bundle_done,
                                                                )?;
                                                                abort_all_s3_sessions = true;
                                                                boot_reload_dirty = false;
                                                                match &mut boot_reload {
                                                                    BootReloadState::Deploying {
                                                                        pending,
                                                                    } => {
                                                                        pending.clear();
                                                                    }
                                                                    BootReloadState::Idle => {}
                                                                    _ => {
                                                                        boot_reload =
                                                                            BootReloadState::Done;
                                                                    }
                                                                }
                                                                uprintln!(
                                                                    "{TAG}: cleared S3 egress config"
                                                                );
                                                                sess.queue_admin_reply(
                                                                    200,
                                                                    b"s3 cleared\n",
                                                                );
                                                            }
                                                        }
                                                        b"POST" => {
                                                            if let Ok(cfg) = parse_s3_config_body(
                                                                body,
                                                                ALLOW_QEMU_SLIRP_GATEWAY,
                                                                |ip| {
                                                                    is_allowed_egress_ipv4(
                                                                        ip,
                                                                        ALLOW_QEMU_SLIRP_GATEWAY,
                                                                    )
                                                                },
                                                            ) {
                                                                if let Some(old) = s3_cfg.as_ref() {
                                                                    dns_cache.remove(&old.host);
                                                                }
                                                                dns_cache.remove(&cfg.host);
                                                                s3_gen =
                                                                    s3_gen.wrapping_add(1).max(1);
                                                                purge_s3_dns_waits(
                                                                    &mut pending_dns_waits,
                                                                    &mut wasm_sq,
                                                                    &mut ipc_buf,
                                                                    &mut pending_egress_replies,
                                                                    &mut notify_wasm,
                                                                    &mut pending_s3_bundle_done,
                                                                )?;
                                                                abort_all_s3_sessions = true;
                                                                let summary = cfg.safe_summary();
                                                                s3_cfg = Some(cfg);
                                                                match &boot_reload {
                                                                    BootReloadState::Deploying {
                                                                        ..
                                                                    } => {
                                                                        boot_reload_dirty = true;
                                                                    }
                                                                    _ => {
                                                                        boot_reload_dirty = false;
                                                                        boot_reload =
                                                                            BootReloadState::RetryWait {
                                                                                retry_at_ms: now_ms,
                                                                                retries: 0,
                                                                            };
                                                                    }
                                                                }
                                                                uprintln!(
                                                                    "{TAG}: configured S3 egress {}",
                                                                    summary.trim_end()
                                                                );
                                                                sess.queue_admin_reply(
                                                                    200,
                                                                    b"s3 configured\n",
                                                                );
                                                            } else {
                                                                sess.queue_admin_reply(
                                                                    400,
                                                                    b"bad s3 endpoint\n",
                                                                );
                                                            }
                                                        }
                                                        _ => {
                                                            sess.queue_admin_reply(
                                                                405,
                                                                b"method not allowed\n",
                                                            );
                                                        }
                                                    }
                                                } else if method == b"GET"
                                                    && path == b"/admin/egress/hosts"
                                                {
                                                    let mut out = String::new();
                                                    for h in egress_hosts.list_hosts() {
                                                        out.push_str(&h);
                                                        out.push('\n');
                                                    }
                                                    sess.queue_admin_reply(200, out.as_bytes());
                                                } else if let Some(host_bytes) =
                                                    path.strip_prefix(b"/admin/egress/host/")
                                                {
                                                    if method == b"POST" {
                                                        if let (Ok(host_s), Some((ip, port))) = (
                                                            core::str::from_utf8(host_bytes),
                                                            parse_ipv4_port(body),
                                                        ) {
                                                            match egress_hosts.set(
                                                                host_s,
                                                                ip,
                                                                port,
                                                                ALLOW_QEMU_SLIRP_GATEWAY,
                                                            ) {
                                                                Ok(()) => {
                                                                    uprintln!(
                                                                        "{TAG}: configured egress host '{host_s}' -> {}.{}.{}.{}:{port}",
                                                                        ip[0], ip[1], ip[2], ip[3]
                                                                    );
                                                                    sess.queue_admin_reply(
                                                                        200,
                                                                        b"egress host configured\n",
                                                                    );
                                                                }
                                                                Err((st, msg)) => {
                                                                    sess.queue_admin_reply(st, msg);
                                                                }
                                                            }
                                                        } else {
                                                            sess.queue_admin_reply(
                                                                400,
                                                                b"bad egress host\n",
                                                            );
                                                        }
                                                    } else if method == b"DELETE" {
                                                        if !body.is_empty() {
                                                            sess.queue_admin_reply(
                                                                400,
                                                                b"unexpected body\n",
                                                            );
                                                        } else if let Ok(host_s) =
                                                            core::str::from_utf8(host_bytes)
                                                        {
                                                            match egress_hosts.delete(host_s) {
                                                                Ok(true) => {
                                                                    uprintln!(
                                                                        "{TAG}: deleted egress host '{host_s}'"
                                                                    );
                                                                    sess.queue_admin_reply(
                                                                        200,
                                                                        b"egress host deleted\n",
                                                                    );
                                                                }
                                                                Ok(false) => {
                                                                    sess.queue_admin_reply(
                                                                        404,
                                                                        b"egress host not found\n",
                                                                    );
                                                                }
                                                                Err((st, msg)) => {
                                                                    sess.queue_admin_reply(st, msg);
                                                                }
                                                            }
                                                        } else {
                                                            sess.queue_admin_reply(
                                                                400,
                                                                b"bad egress host\n",
                                                            );
                                                        }
                                                    } else {
                                                        sess.queue_admin_reply(
                                                            405,
                                                            b"method not allowed\n",
                                                        );
                                                    }
                                                } else if let Some(sec_rest) =
                                                    path.strip_prefix(b"/admin/secrets/")
                                                {
                                                    if method == b"GET" {
                                                        if is_valid_app_name(sec_rest)
                                                            && let Ok(app_s) =
                                                                core::str::from_utf8(sec_rest)
                                                        {
                                                            let names =
                                                                secret_store.list_names(app_s);
                                                            let mut out = String::new();
                                                            for n in names {
                                                                out.push_str(&n);
                                                                out.push('\n');
                                                            }
                                                            sess.queue_admin_reply(
                                                                200,
                                                                out.as_bytes(),
                                                            );
                                                        } else {
                                                            sess.queue_admin_reply(
                                                                400,
                                                                b"bad app name\n",
                                                            );
                                                        }
                                                    } else if let Some(slash) =
                                                        sec_rest.iter().position(|&b| b == b'/')
                                                    {
                                                        let app_b = &sec_rest[..slash];
                                                        let name_b = &sec_rest[slash + 1..];
                                                        if let (Ok(app_s), Ok(name_s)) = (
                                                            core::str::from_utf8(app_b),
                                                            core::str::from_utf8(name_b),
                                                        ) {
                                                            if method == b"PUT" {
                                                                match secret_store
                                                                    .set(app_s, name_s, body)
                                                                {
                                                                    Ok(()) => {
                                                                        uprintln!(
                                                                            "{TAG}: stored secret '{app_s}/{name_s}' ({}B)",
                                                                            body.len()
                                                                        );
                                                                        sess.queue_admin_reply(
                                                                            200,
                                                                            b"secret stored\n",
                                                                        );
                                                                    }
                                                                    Err((st, msg)) => {
                                                                        sess.queue_admin_reply(
                                                                            st, msg,
                                                                        );
                                                                    }
                                                                }
                                                            } else if method == b"DELETE" {
                                                                if !body.is_empty() {
                                                                    sess.queue_admin_reply(
                                                                        400,
                                                                        b"unexpected body\n",
                                                                    );
                                                                } else {
                                                                    match secret_store
                                                                        .delete(app_s, name_s)
                                                                    {
                                                                        Ok(true) => {
                                                                            uprintln!(
                                                                                "{TAG}: deleted secret '{app_s}/{name_s}'"
                                                                            );
                                                                            sess.queue_admin_reply(
                                                                                200,
                                                                                b"secret deleted\n",
                                                                            );
                                                                        }
                                                                        Ok(false) => {
                                                                            sess.queue_admin_reply(
                                                                                404,
                                                                                b"secret not found\n",
                                                                            );
                                                                        }
                                                                        Err((st, msg)) => {
                                                                            sess.queue_admin_reply(
                                                                                st, msg,
                                                                            );
                                                                        }
                                                                    }
                                                                }
                                                            } else {
                                                                sess.queue_admin_reply(
                                                                    405,
                                                                    b"method not allowed\n",
                                                                );
                                                            }
                                                        } else {
                                                            sess.queue_admin_reply(
                                                                400,
                                                                b"bad secret path\n",
                                                            );
                                                        }
                                                    } else {
                                                        sess.queue_admin_reply(
                                                            400,
                                                            b"bad secret path\n",
                                                        );
                                                    }
                                                } else if method == b"GET"
                                                    && path == b"/admin/certs"
                                                {
                                                    let mut out = String::new();
                                                    for h in sni_store.list_hosts() {
                                                        out.push_str(&h);
                                                        out.push('\n');
                                                    }
                                                    sess.queue_admin_reply(200, out.as_bytes());
                                                } else if let Some(host_bytes) =
                                                    path.strip_prefix(b"/admin/certs/")
                                                {
                                                    let mut norm = [0u8; 253];
                                                    if !host_bytes.contains(&b':')
                                                        && let Some(hlen) =
                                                            normalize_dns_host(host_bytes, &mut norm)
                                                        && is_valid_hostname(&norm[..hlen])
                                                        && let Ok(host_s) =
                                                            core::str::from_utf8(&norm[..hlen])
                                                    {
                                                        if method == b"PUT" {
                                                            match sni_store.insert_pem(host_s, body)
                                                            {
                                                                Ok(()) => {
                                                                    uprintln!(
                                                                        "{TAG}: installed public TLS cert for SNI '{host_s}'"
                                                                    );
                                                                    sess.queue_admin_reply(
                                                                        200,
                                                                        b"cert installed\n",
                                                                    );
                                                                }
                                                                Err("cert store full") => {
                                                                    sess.queue_admin_reply(
                                                                        507,
                                                                        b"cert store full\n",
                                                                    );
                                                                }
                                                                Err(msg) => {
                                                                    let m = format!("{msg}\n");
                                                                    sess.queue_admin_reply(
                                                                        400,
                                                                        m.as_bytes(),
                                                                    );
                                                                }
                                                            }
                                                        } else if method == b"DELETE" {
                                                            if !body.is_empty() {
                                                                sess.queue_admin_reply(
                                                                    400,
                                                                    b"unexpected body\n",
                                                                );
                                                            } else if sni_store.remove(host_s) {
                                                                uprintln!(
                                                                    "{TAG}: deleted public TLS cert for SNI '{host_s}'"
                                                                );
                                                                sess.queue_admin_reply(
                                                                    200,
                                                                    b"cert deleted\n",
                                                                );
                                                            } else {
                                                                sess.queue_admin_reply(
                                                                    404,
                                                                    b"cert not found\n",
                                                                );
                                                            }
                                                        } else {
                                                            sess.queue_admin_reply(
                                                                405,
                                                                b"method not allowed\n",
                                                            );
                                                        }
                                                    } else {
                                                        sess.queue_admin_reply(
                                                            400,
                                                            b"bad cert host\n",
                                                        );
                                                    }
                                                } else if path == b"/admin/dns" {
                                                    if method == b"GET" {
                                                        let msg = match dns_server_override {
                                                            Some((ip, port)) => format!(
                                                                "server={}.{}.{}.{}:{port} cache={}\n",
                                                                ip[0],
                                                                ip[1],
                                                                ip[2],
                                                                ip[3],
                                                                dns_cache.len()
                                                            ),
                                                            None => format!(
                                                                "server=dhcp cache={}\n",
                                                                dns_cache.len()
                                                            ),
                                                        };
                                                        sess.queue_admin_reply(
                                                            200,
                                                            msg.as_bytes(),
                                                        );
                                                    } else if method == b"POST" {
                                                    if body.is_empty() {
                                                        if push_net_cq_or_queue(
                                                            &mut net_cq,
                                                            &mut pending_net_cq,
                                                            TlsNetRec::ctrl(
                                                                0,
                                                                TLS_NET_DNS_SET_SERVER,
                                                                0,
                                                            ),
                                                        )? {
                                                            dns_server_override = None;
                                                            dns_cache.clear();
                                                            dns_epoch =
                                                                dns_epoch.wrapping_add(1).max(1);
                                                            for mut old_w in
                                                                pending_dns_waits.drain(..)
                                                            {
                                                                old_w.zeroize_secrets();
                                                                match old_w.kind {
                                                                    PendingDnsKind::UserEgress {
                                                                        worker_idx,
                                                                        cap_req_id,
                                                                        ..
                                                                    } => {
                                                                        push_worker_cap_reply(
                                                                            &mut pending_worker_cap_cq
                                                                                [worker_idx],
                                                                            WorkerCapReply::Err {
                                                                                cap_req_id,
                                                                                code: CMD_ERR_IO,
                                                                            },
                                                                        );
                                                                    }
                                                                    PendingDnsKind::Acme {
                                                                        job_gen,
                                                                        ..
                                                                    } => {
                                                                        if let Some(job) = acme_job
                                                                            .as_mut()
                                                                            .filter(|j| {
                                                                                j.job_gen == job_gen
                                                                            })
                                                                        {
                                                                            job.awaiting_dns =
                                                                                false;
                                                                        }
                                                                        pending_acme_done.push_back(
                                                                            (
                                                                                job_gen,
                                                                                Err(
                                                                                    "dns server changed",
                                                                                ),
                                                                            ),
                                                                        );
                                                                    }
                                                                    PendingDnsKind::S3Egress {
                                                                        host_io_id,
                                                                        ..
                                                                    } => {
                                                                        push_egress_done(
                                                                            &mut wasm_sq,
                                                                            &mut ipc_buf,
                                                                            &mut pending_egress_replies,
                                                                            &mut notify_wasm,
                                                                            host_io_id,
                                                                            0,
                                                                            Vec::new(),
                                                                        )?;
                                                                    }
                                                                    PendingDnsKind::S3Bundle {
                                                                        cid,
                                                                        op,
                                                                        ..
                                                                    } => {
                                                                        pending_s3_bundle_done
                                                                            .push_back((
                                                                                cid,
                                                                                op,
                                                                                0,
                                                                                Vec::new(),
                                                                            ));
                                                                    }
                                                                }
                                                            }
                                                            sess.queue_admin_reply(
                                                                200,
                                                                b"dns reset to dhcp\n",
                                                            );
                                                        } else {
                                                            sess.queue_admin_reply(503, b"busy\n");
                                                        }
                                                    } else if let Some((ip, port)) =
                                                        parse_ipv4_port(body)
                                                        && is_valid_dns_server_ipv4(ip, port)
                                                    {
                                                        if push_net_cq_or_queue(
                                                            &mut net_cq,
                                                            &mut pending_net_cq,
                                                            TlsNetRec::with_data(
                                                                0,
                                                                TLS_NET_DNS_SET_SERVER,
                                                                u32::from(port),
                                                                &ip,
                                                            ),
                                                        )? {
                                                            dns_server_override = Some((ip, port));
                                                            dns_cache.clear();
                                                            dns_epoch =
                                                                dns_epoch.wrapping_add(1).max(1);
                                                            for mut old_w in
                                                                pending_dns_waits.drain(..)
                                                            {
                                                                old_w.zeroize_secrets();
                                                                match old_w.kind {
                                                                    PendingDnsKind::UserEgress {
                                                                        worker_idx,
                                                                        cap_req_id,
                                                                        ..
                                                                    } => {
                                                                        push_worker_cap_reply(
                                                                            &mut pending_worker_cap_cq
                                                                                [worker_idx],
                                                                            WorkerCapReply::Err {
                                                                                cap_req_id,
                                                                                code: CMD_ERR_IO,
                                                                            },
                                                                        );
                                                                    }
                                                                    PendingDnsKind::Acme {
                                                                        job_gen,
                                                                        ..
                                                                    } => {
                                                                        if let Some(job) = acme_job
                                                                            .as_mut()
                                                                            .filter(|j| {
                                                                                j.job_gen == job_gen
                                                                            })
                                                                        {
                                                                            job.awaiting_dns =
                                                                                false;
                                                                        }
                                                                        pending_acme_done.push_back(
                                                                            (
                                                                                job_gen,
                                                                                Err(
                                                                                    "dns server changed",
                                                                                ),
                                                                            ),
                                                                        );
                                                                    }
                                                                    PendingDnsKind::S3Egress {
                                                                        host_io_id,
                                                                        ..
                                                                    } => {
                                                                        push_egress_done(
                                                                            &mut wasm_sq,
                                                                            &mut ipc_buf,
                                                                            &mut pending_egress_replies,
                                                                            &mut notify_wasm,
                                                                            host_io_id,
                                                                            0,
                                                                            Vec::new(),
                                                                        )?;
                                                                    }
                                                                    PendingDnsKind::S3Bundle {
                                                                        cid,
                                                                        op,
                                                                        ..
                                                                    } => {
                                                                        pending_s3_bundle_done
                                                                            .push_back((
                                                                                cid,
                                                                                op,
                                                                                0,
                                                                                Vec::new(),
                                                                            ));
                                                                    }
                                                                }
                                                            }
                                                            uprintln!(
                                                                "{TAG}: configured DNS server {}.{}.{}.{}:{port}",
                                                                ip[0],
                                                                ip[1],
                                                                ip[2],
                                                                ip[3]
                                                            );
                                                            sess.queue_admin_reply(
                                                                200,
                                                                b"dns configured\n",
                                                            );
                                                        } else {
                                                            sess.queue_admin_reply(503, b"busy\n");
                                                        }
                                                    } else {
                                                        sess.queue_admin_reply(
                                                            400,
                                                            b"bad dns server\n",
                                                        );
                                                    }
                                                    } else {
                                                        sess.queue_admin_reply(
                                                            405,
                                                            b"method not allowed\n",
                                                        );
                                                    }
                                                } else if method == b"GET"
                                                    && path == b"/admin/acme/status"
                                                {
                                                    let msg = if let Some(ref j) = acme_job {
                                                        format!("in_progress host={}\n", j.host)
                                                    } else {
                                                        acme_last_status.clone()
                                                    };
                                                    sess.queue_admin_reply(200, msg.as_bytes());
                                                } else if method == b"POST"
                                                    && let Some(host_bytes) =
                                                        path.strip_prefix(b"/admin/acme/issue/")
                                                {
                                                    let mut norm = [0u8; 253];
                                                    if ingress_dead {
                                                        sess.queue_admin_reply(
                                                            503,
                                                            b"ingress unavailable\n",
                                                        );
                                                    } else if acme_job.is_some() {
                                                        sess.queue_admin_reply(
                                                            409,
                                                            b"acme issuance in progress\n",
                                                        );
                                                    } else if !host_bytes.contains(&b':')
                                                        && let Some(hlen) = normalize_dns_host(
                                                            host_bytes,
                                                            &mut norm,
                                                        )
                                                        && is_valid_hostname(&norm[..hlen])
                                                        && let Ok(host_s) =
                                                            core::str::from_utf8(&norm[..hlen])
                                                    {
                                                        let dir_str = if body.is_empty() {
                                                            Ok(DEFAULT_ACME_DIRECTORY_URL)
                                                        } else {
                                                            core::str::from_utf8(body)
                                                                .map(str::trim)
                                                                .map_err(|_| ())
                                                        };
                                                        if !sni_store.contains_host(host_s)
                                                            && sni_store.len()
                                                                >= MAX_PUBLIC_TLS_CERTS
                                                        {
                                                            sess.queue_admin_reply(
                                                                507,
                                                                b"cert store full\n",
                                                            );
                                                        } else if let Ok(dir) = dir_str
                                                            && parse_https_url(dir).is_some()
                                                        {
                                                            let jgen = next_acme_job_gen;
                                                            next_acme_job_gen = next_acme_job_gen
                                                                .wrapping_add(1)
                                                                .max(1);
                                                            let cached = acme_acct.as_ref().and_then(
                                                                |(u, k, kid)| {
                                                                    (u == dir).then(|| {
                                                                        (k.clone(), kid.clone())
                                                                    })
                                                                },
                                                            );
                                                            match AcmeJob::new(
                                                                jgen,
                                                                String::from(host_s),
                                                                String::from(dir),
                                                                cached,
                                                                now_ms,
                                                            ) {
                                                                Ok(job) => {
                                                                    uprintln!(
                                                                        "{TAG}: starting ACME HTTP-01 issuance for '{host_s}' via {dir}"
                                                                    );
                                                                    acme_job = Some(job);
                                                                    sess.queue_admin_reply(
                                                                        202,
                                                                        b"acme issuance started\n",
                                                                    );
                                                                }
                                                                Err(msg) => {
                                                                    let m = format!("{msg}\n");
                                                                    sess.queue_admin_reply(
                                                                        500,
                                                                        m.as_bytes(),
                                                                    );
                                                                }
                                                            }
                                                        } else {
                                                            sess.queue_admin_reply(
                                                                400,
                                                                b"bad acme directory url\n",
                                                            );
                                                        }
                                                    } else {
                                                        sess.queue_admin_reply(
                                                            400,
                                                            b"bad acme host\n",
                                                        );
                                                    }
                                                } else if let Some(tok_bytes) =
                                                    path.strip_prefix(b"/admin/acme/")
                                                {
                                                    if !is_valid_acme_token(tok_bytes) {
                                                        sess.queue_admin_reply(
                                                            400,
                                                            b"bad acme token\n",
                                                        );
                                                    } else if method == b"PUT" {
                                                        let val = body
                                                            .strip_suffix(b"\r\n")
                                                            .or_else(|| body.strip_suffix(b"\n"))
                                                            .unwrap_or(body);
                                                        let mut buf = [0u8; TLS_CHUNK_BYTES];
                                                        if ingress_dead {
                                                            sess.queue_admin_reply(
                                                                503,
                                                                b"ingress unavailable\n",
                                                            );
                                                        } else if is_valid_acme_key_auth(val)
                                                            && let Some(n) = encode_ingress_acme_ctl(
                                                                &mut buf, tok_bytes, val,
                                                            )
                                                        {
                                                            if push_ingress_ctl(
                                                                &mut pending_ingress_ctl,
                                                                TlsNetRec::with_data(
                                                                    0,
                                                                    INGRESS_CTL_SET_ACME,
                                                                    1,
                                                                    &buf[..n],
                                                                ),
                                                            ) {
                                                                sess.queue_admin_reply(
                                                                    200,
                                                                    b"acme challenge set\n",
                                                                );
                                                            } else {
                                                                sess.queue_admin_reply(
                                                                    503,
                                                                    b"ingress queue busy\n",
                                                                );
                                                            }
                                                        } else {
                                                            sess.queue_admin_reply(
                                                                400,
                                                                b"bad acme key authorization\n",
                                                            );
                                                        }
                                                    } else if method == b"DELETE" {
                                                        let mut buf = [0u8; TLS_CHUNK_BYTES];
                                                        if ingress_dead {
                                                            sess.queue_admin_reply(
                                                                503,
                                                                b"ingress unavailable\n",
                                                            );
                                                        } else if let Some(n) =
                                                            encode_ingress_acme_ctl(
                                                                &mut buf, tok_bytes, b"",
                                                            )
                                                        {
                                                            if push_ingress_ctl(
                                                                &mut pending_ingress_ctl,
                                                                TlsNetRec::with_data(
                                                                    0,
                                                                    INGRESS_CTL_SET_ACME,
                                                                    0,
                                                                    &buf[..n],
                                                                ),
                                                            ) {
                                                                sess.queue_admin_reply(
                                                                    200,
                                                                    b"acme challenge deleted\n",
                                                                );
                                                            } else {
                                                                sess.queue_admin_reply(
                                                                    503,
                                                                    b"ingress queue busy\n",
                                                                );
                                                            }
                                                        } else {
                                                            sess.queue_admin_reply(
                                                                400,
                                                                b"bad acme token\n",
                                                            );
                                                        }
                                                    } else {
                                                        sess.queue_admin_reply(
                                                            405,
                                                            b"method not allowed\n",
                                                        );
                                                    }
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
                                                    sess.queue_admin_reply(200, msg.as_bytes());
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
                                                    sess.queue_admin_reply(200, msg.as_bytes());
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
                                                        sess.queue_admin_reply(st, m);
                                                    } else {
                                                        let app_str = String::from(
                                                            core::str::from_utf8(app_bytes)
                                                                .unwrap_or("app"),
                                                        );
                                                        let req_id = alloc_internal_req_id(
                                                            &mut next_internal_req_seq,
                                                        );
                                                        let floor_path = format!(
                                                            "/_internal/app-floor/{app_str}"
                                                        );
                                                        if send_internal_wasm_http(
                                                            &mut wasm_sq,
                                                            &mut ipc_buf,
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
                                                            sess.queue_admin_reply(503, b"busy\n");
                                                        }
                                                    }
                                                } else if is_deploy {
                                                    let app_bytes = &path[b"/admin/deploy/".len()..];
                                                    if !is_valid_app_name(app_bytes) {
                                                        sess.queue_admin_reply(
                                                            400,
                                                            b"bad app name\n",
                                                        );
                                                    } else if worker_dead.iter().all(|&d| d) {
                                                        sess.queue_admin_reply(
                                                            503,
                                                            b"worker unavailable\n",
                                                        );
                                                    } else if active_deploy.is_some()
                                                        || fence_wait.is_some()
                                                        || !matches!(
                                                            boot_reload,
                                                            BootReloadState::Idle
                                                                | BootReloadState::Done
                                                        )
                                                        || !workers_caught_up(
                                                            wacks,
                                                            worker_dead,
                                                            fenced_seq,
                                                        )
                                                    {
                                                        sess.queue_admin_reply(
                                                            409,
                                                            b"deploy in progress\n",
                                                        );
                                                    } else {
                                                        match validate_incoming_bundle(
                                                            &deploy_pubkey,
                                                            app_bytes,
                                                            body,
                                                        ) {
                                                            Err((st, msg)) => {
                                                                sess.queue_admin_reply(st, msg);
                                                            }
                                                            Ok(valid) => {
                                                                let app_str = String::from(
                                                                    core::str::from_utf8(app_bytes)
                                                                        .unwrap_or("app"),
                                                                );
                                                                if has_cross_app_route_conflict(
                                                                    &app_routes,
                                                                    &app_str,
                                                                    &valid.routes,
                                                                ) {
                                                                    uprintln!(
                                                                        "{TAG}: rejected deploy '{app_str}' due to cross-app route conflict (409)"
                                                                    );
                                                                    sess.queue_admin_reply(
                                                                        409,
                                                                        b"route already owned by another app\n",
                                                                    );
                                                                } else if exceeds_global_route_limit(
                                                                    &app_routes,
                                                                    &app_str,
                                                                    &valid.routes,
                                                                ) {
                                                                    uprintln!(
                                                                        "{TAG}: rejected deploy '{app_str}' due to public route cap (507)"
                                                                    );
                                                                    sess.queue_admin_reply(
                                                                        507,
                                                                        b"public route table full\n",
                                                                    );
                                                                } else {
                                                                let req_id = alloc_internal_req_id(
                                                                    &mut next_internal_req_seq,
                                                                );
                                                                let floor_path = format!(
                                                                    "/_internal/app-floor/{app_str}"
                                                                );
                                                                if send_internal_wasm_http(
                                                                    &mut wasm_sq,
                                                                    &mut ipc_buf,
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
                                                                    let fmt_lbl = match valid.format {
                                                                        APP_FORMAT_AP02 => {
                                                                            "ALKRAP01-v2"
                                                                        }
                                                                        APP_FORMAT_AP01 => {
                                                                            "ALKRAP01"
                                                                        }
                                                                        _ => "ALKRWM01",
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
                                                                            is_boot_reload: false,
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
                                                                            cap_policy: valid
                                                                                .cap_policy,
                                                                            routes: valid.routes,
                                                                            phase_started_ms: now_ms,
                                                                        });
                                                                } else {
                                                                    sess.queue_admin_reply(
                                                                        503,
                                                                        b"raft floor ring busy\n",
                                                                    );
                                                                }
                                                                }
                                                            }
                                                        }
                                                    }
                                                } else if path.starts_with(b"/_internal/") {
                                                    // External `:8443` `admin.pem` sessions MUST NEVER reach
                                                    // internal `tlsd`-only endpoints (bypasses Ed25519 deploy key!).
                                                    sess.queue_admin_reply(403, b"forbidden\n");
                                                } else {
                                                    if let Some(n) = encode_http_wire(
                                                        &mut ipc_buf,
                                                        method,
                                                        path,
                                                        body,
                                                    ) {
                                                        match wasm_sq.try_send(sess.conn_id, &ipc_buf[..n]) {
                                                            Ok(()) => notify_wasm = true,
                                                            Err(RingErr::Full) => {
                                                                sess.queue_admin_reply(
                                                                    503, b"busy\n",
                                                                );
                                                            }
                                                            Err(RingErr::TooLarge) => {
                                                                sess.queue_admin_reply(
                                                                    413,
                                                                    b"payload too large\n",
                                                                );
                                                            }
                                                            Err(RingErr::CorruptPeer) => {
                                                                return Err(SysError::Fault);
                                                            }
                                                        }
                                                    } else {
                                                        sess.queue_admin_reply(
                                                            400,
                                                            b"bad request\n",
                                                        );
                                                    }
                                                }
                                                sess.rx_plain.zeroize();
                                                sess.rx_plain = Vec::new();
                                                sess.drive(self_node_id, &mut scratch);
                                                did_work = true;
                                            }
                                        }
                                    }
                                }
                            } else if sess.rx_plain.len() > MAX_ADMIN_HEADER_BYTES {
                                sess.reject_admin_request(
                                    431,
                                    b"headers too large\n",
                                    self_node_id,
                                    &mut scratch,
                                );
                                did_work = true;
                            }
                        }
                    }
                    Some(AuthedPeer::Egress) => match sess.role {
                        TlsRole::ClientEgress { host_io_id }
                            if !sess.egress_replied =>
                        {
                            if let Some((st, body)) =
                                try_parse_http_response(&sess.rx_plain, sess.peer_closed)
                            {
                                sess.egress_replied = true;
                                sess.close_after_tx = true;
                                sess.rx_plain.clear();
                                push_egress_done(
                                    &mut wasm_sq,
                                    &mut ipc_buf,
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
                        TlsRole::ClientS3Bundle { op } if !sess.egress_replied => {
                            let max_b = if op == S3BundleOp::Get {
                                MAX_APP_BUNDLE_BYTES
                            } else {
                                MAX_EGRESS_BODY_LEN
                            };
                            if let Some((st, body)) = try_take_http_response_in_place(
                                &mut sess.rx_plain,
                                sess.peer_closed,
                                max_b,
                            ) {
                                sess.egress_replied = true;
                                sess.abort_tx();
                                sess.close_after_tx = true;
                                pending_s3_bundle_done.push_back((sess.conn_id, op, st, body));
                                sess.drive(self_node_id, &mut scratch);
                                did_work = true;
                            }
                        }
                        TlsRole::ClientUserEgress {
                            worker_idx,
                            cap_req_id,
                            max_resp_bytes,
                            is_head,
                            ..
                        } if !sess.egress_replied => {
                            match try_parse_http_response_strict(
                                &sess.rx_plain,
                                sess.peer_closed,
                                is_head,
                                max_resp_bytes,
                            ) {
                                Ok(Some(resp)) => {
                                    sess.egress_replied = true;
                                    sess.abort_tx();
                                    sess.rx_plain.zeroize();
                                    sess.rx_plain.clear();
                                    sess.close_after_tx = true;
                                    push_worker_cap_reply(
                                        &mut pending_worker_cap_cq[worker_idx],
                                        WorkerCapReply::Ok {
                                            cap_req_id,
                                            status: resp.status,
                                            body: resp.body,
                                        },
                                    );
                                    sess.drive(self_node_id, &mut scratch);
                                    did_work = true;
                                }
                                Ok(None) => {}
                                Err(()) => {
                                    sess.egress_replied = true;
                                    sess.abort_tx();
                                    sess.rx_plain.zeroize();
                                    sess.rx_plain.clear();
                                    // Immediately tear down bad/oversize/smuggled upstream without
                                    // waiting on peer `tx_credit`!
                                    sess.closing = true;
                                    push_worker_cap_reply(
                                        &mut pending_worker_cap_cq[worker_idx],
                                        WorkerCapReply::Err {
                                            cap_req_id,
                                            code: CMD_ERR_IO,
                                        },
                                    );
                                    did_work = true;
                                }
                            }
                        }
                        TlsRole::ClientAcme { job_gen, is_head } if !sess.egress_replied => {
                            match try_parse_acme_http_response(
                                &sess.rx_plain,
                                sess.peer_closed,
                                is_head,
                            ) {
                                Ok(Some(resp)) => {
                                    sess.egress_replied = true;
                                    sess.abort_tx();
                                    sess.rx_plain.clear();
                                    sess.close_after_tx = true;
                                    pending_acme_done.push_back((job_gen, Ok(resp)));
                                    sess.drive(self_node_id, &mut scratch);
                                    did_work = true;
                                }
                                Ok(None) => {}
                                Err(()) => {
                                    sess.egress_replied = true;
                                    sess.closing = true;
                                    sess.abort_tx();
                                    sess.rx_plain.clear();
                                    pending_acme_done.push_back((job_gen, Err("malformed acme http")));
                                    did_work = true;
                                }
                            }
                        }
                        _ => {}
                    },
                    Some(AuthedPeer::PublicHttps) | None => {}
                }
            }

            // If an egress or S3 bundle session closed/failed before delivering a reply, complete fail-closed.
            if !sess.egress_replied && (sess.closing || sess.peer_closed) {
                match sess.role {
                    TlsRole::ClientEgress { host_io_id } => {
                        // Only allow close-delimited HTTP completion when TLS `close_notify` arrived.
                        let (st, body) =
                            try_parse_http_response(&sess.rx_plain, sess.peer_closed)
                                .unwrap_or((0, Vec::new()));
                        sess.egress_replied = true;
                        sess.closing = true;
                        push_egress_done(
                            &mut wasm_sq,
                            &mut ipc_buf,
                            &mut pending_egress_replies,
                            &mut notify_wasm,
                            host_io_id,
                            st,
                            body,
                        )?;
                        did_work = true;
                    }
                    TlsRole::ClientS3Bundle { op } => {
                        let max_b = if op == S3BundleOp::Get {
                            MAX_APP_BUNDLE_BYTES
                        } else {
                            MAX_EGRESS_BODY_LEN
                        };
                        let (st, body) = try_take_http_response_in_place(
                            &mut sess.rx_plain,
                            sess.peer_closed,
                            max_b,
                        )
                        .unwrap_or((0, Vec::new()));
                        sess.egress_replied = true;
                        sess.closing = true;
                        pending_s3_bundle_done.push_back((sess.conn_id, op, st, body));
                        did_work = true;
                    }
                    TlsRole::ClientUserEgress {
                        worker_idx,
                        cap_req_id,
                        max_resp_bytes,
                        timeout_ms,
                        is_head,
                    } => {
                        let parsed = try_parse_http_response_strict(
                            &sess.rx_plain,
                            sess.peer_closed,
                            is_head,
                            max_resp_bytes,
                        );
                        let elapsed = now_ms.saturating_sub(sess.created_ms);
                        let timed_out = (sess.authed.is_none() && elapsed >= HANDSHAKE_TIMEOUT_MS)
                            || elapsed >= timeout_ms;
                        sess.egress_replied = true;
                        sess.closing = true;
                        match parsed {
                            Ok(Some(resp)) => {
                                push_worker_cap_reply(
                                    &mut pending_worker_cap_cq[worker_idx],
                                    WorkerCapReply::Ok {
                                        cap_req_id,
                                        status: resp.status,
                                        body: resp.body,
                                    },
                                );
                            }
                            _ => {
                                let code = if timed_out {
                                    CMD_ERR_TIMEOUT
                                } else {
                                    CMD_ERR_IO
                                };
                                push_worker_cap_reply(
                                    &mut pending_worker_cap_cq[worker_idx],
                                    WorkerCapReply::Err { cap_req_id, code },
                                );
                            }
                        }
                        did_work = true;
                    }
                    TlsRole::ClientAcme { job_gen, is_head } => {
                        let res = match try_parse_acme_http_response(
                            &sess.rx_plain,
                            sess.peer_closed,
                            is_head,
                        ) {
                            Ok(Some(r)) => Ok(r),
                            _ => Err("acme http closed"),
                        };
                        sess.egress_replied = true;
                        sess.closing = true;
                        pending_acme_done.push_back((job_gen, res));
                        did_work = true;
                    }
                    _ => {}
                }
            }

            // On forced close (timeout/error/OOM), immediately release any buffered TX/RX so a
            // stalled peer with `tx_credit == 0` can never wedge `done_closing` or leak `tx_stream`.
            if sess.closing {
                sess.abort_tx();
                sess.rx_plain.zeroize();
                sess.rx_plain.clear();
            }

            // Flush encrypted ciphertext chunks to `netd` (`SHM_NET_TLS` CQ), bounded by per-conn
            // TCP TX credit (`TLS_NET_TX_ACK`) so multi-MiB TLS streams never overflow `netd`'s stash!
            if !sess.closing && pending_net_cq.is_empty() {
                while !sess.tx_cipher.is_empty() && sess.tx_credit > 0 {
                    let take = sess
                        .tx_cipher
                        .len()
                        .min(TLS_CHUNK_BYTES)
                        .min(sess.tx_credit);
                    let mut rec = TlsNetRec::ctrl(sess.conn_id, TLS_NET_TX_DATA, 0);
                    rec.len = take as u32;
                    for i in 0..take {
                        rec.data[i] = sess.tx_cipher[i];
                    }
                    match net_cq.try_push(rec) {
                        Ok(()) => {
                            sess.tx_credit -= take;
                            for _ in 0..take {
                                let _ = sess.tx_cipher.pop_front();
                            }
                            notify_netd = true;
                            did_work = true;
                        }
                        Err(RingErr::Full | RingErr::TooLarge) => break,
                        Err(RingErr::CorruptPeer) => {
                            uprintln!("{TAG}: FAIL netd TLS CQ ring corrupt -- exiting loudly");
                            return Err(SysError::Fault);
                        }
                    }
                }
            }

            // Once forced-closed OR graceful response (+ TLS 1.3 close_notify) flushed all ciphertext, close.
            let done_closing = (sess.closing
                || (sess.close_after_tx
                    && sess.tx_plain.is_empty()
                    && sess.tx_stream.is_none()
                    && (sess.close_notify_sent || sess.authed.is_none())
                    && sess.tx_cipher.is_empty()))
                && pending_net_cq.is_empty();
            if done_closing {
                let close_rec = TlsNetRec::ctrl(sess.conn_id, TLS_NET_CLOSE, 0);
                match net_cq.try_push(close_rec) {
                    Ok(()) => {
                        if deploy_upload_conn == Some(sess.conn_id) {
                            deploy_upload_conn = None;
                        }
                        if sess.role == TlsRole::ServerPublicHttps
                            && sess.ingress_opened
                            && !ingress_dead
                        {
                            push_ingress_closed(&mut pending_ingress_stream, sess.conn_id);
                        }
                        *slot = None;
                        notify_netd = true;
                        did_work = true;
                    }
                    Err(RingErr::Full | RingErr::TooLarge) => {}
                    Err(RingErr::CorruptPeer) => {
                        uprintln!("{TAG}: FAIL netd TLS CQ ring corrupt -- exiting loudly");
                        return Err(SysError::Fault);
                    }
                }
            }
        }
        if abort_all_s3_sessions {
            for s in sessions.iter_mut().flatten() {
                match s.role {
                    TlsRole::ClientEgress { host_io_id } => {
                        s.closing = true;
                        s.abort_tx();
                        s.rx_plain.zeroize();
                        s.rx_plain.clear();
                        if !s.egress_replied {
                            s.egress_replied = true;
                            push_egress_done(
                                &mut wasm_sq,
                                &mut ipc_buf,
                                &mut pending_egress_replies,
                                &mut notify_wasm,
                                host_io_id,
                                0,
                                Vec::new(),
                            )?;
                        }
                        did_work = true;
                    }
                    TlsRole::ClientS3Bundle { op } => {
                        s.closing = true;
                        s.abort_tx();
                        s.rx_plain.zeroize();
                        s.rx_plain.clear();
                        if !s.egress_replied {
                            s.egress_replied = true;
                            pending_s3_bundle_done.push_back((s.conn_id, op, 0, Vec::new()));
                        }
                        did_work = true;
                    }
                    _ => {}
                }
            }
        }

        // Flush any ingress records queued during this tick before notifying `ingressd`.
        if !ingress_dead {
            while let Some(front) = pending_ingress_ctl.front().copied() {
                match ingress_sq.try_push(front) {
                    Ok(()) => {
                        let _ = pending_ingress_ctl.pop_front();
                        notify_ingress = true;
                        did_work = true;
                    }
                    Err(RingErr::Full | RingErr::TooLarge) => break,
                    Err(RingErr::CorruptPeer) => {
                        quarantine_ingressd(
                            &mut ingress_dead,
                            &mut sessions,
                            &mut pending_ingress_ctl,
                            &mut pending_ingress_stream,
                            &mut acme_job,
                            &mut acme_last_status,
                            &mut deferred_acme_cleanup,
                            &mut pending_dns_waits,
                            "SQ ring corrupt",
                        );
                        break;
                    }
                }
            }
        }
        if !ingress_dead && pending_ingress_ctl.is_empty() {
            while let Some(front) = pending_ingress_stream.front().copied() {
                match ingress_sq.try_push(front) {
                    Ok(()) => {
                        let _ = pending_ingress_stream.pop_front();
                        notify_ingress = true;
                        did_work = true;
                    }
                    Err(RingErr::Full | RingErr::TooLarge) => break,
                    Err(RingErr::CorruptPeer) => {
                        quarantine_ingressd(
                            &mut ingress_dead,
                            &mut sessions,
                            &mut pending_ingress_ctl,
                            &mut pending_ingress_stream,
                            &mut acme_job,
                            &mut acme_last_status,
                            &mut deferred_acme_cleanup,
                            &mut pending_dns_waits,
                            "SQ ring corrupt",
                        );
                        break;
                    }
                }
            }
        }

        if notify_netd {
            let _ = user::notify(TLSD_CAP_NET_EP);
        }
        if notify_wasm && let Err(e) = user::notify(TLSD_CAP_WASM_EP) {
            uprintln!("{TAG}: FAIL wasm-sys notify error {e} -- exiting loudly");
            return Err(e);
        }
        if notify_ingress && !ingress_dead && let Err(e) = user::notify(TLSD_CAP_INGRESS_EP) {
            quarantine_ingressd(
                &mut ingress_dead,
                &mut sessions,
                &mut pending_ingress_ctl,
                &mut pending_ingress_stream,
                &mut acme_job,
                &mut acme_last_status,
                &mut deferred_acme_cleanup,
                &mut pending_dns_waits,
                "notify error",
            );
            let _ = e;
        }
        let worker_eps = [TLSD_CAP_WORKER0_EP, TLSD_CAP_WORKER1_EP];
        for w in 0..WORKER_COUNT {
            if notify_worker[w] && !worker_dead[w] && let Err(e) = user::notify(worker_eps[w]) {
                uprintln!("{TAG}: quarantining dead wasm-worker-{w} on cap notify ({e})");
                worker_dead[w] = true;
            }
        }

        // Sleep in `ipc_recv` only when completely idle (zero pending runnable TX, zero active handshakes/egress/deploys).
        let has_pending_work = active_deploy.is_some()
            || !matches!(boot_reload, BootReloadState::Idle | BootReloadState::Done)
            || !pending_s3_bundle_done.is_empty()
            || acme_job.is_some()
            || deferred_acme_cleanup.is_some()
            || !pending_dns_waits.is_empty()
            || !pending_acme_done.is_empty()
            || fence_wait.is_some()
            || deploy_upload_conn.is_some()
            || !pending_app_inspects.is_empty()
            || !pending_net_cq.is_empty()
            || (!ingress_dead
                && (!pending_ingress_ctl.is_empty() || !pending_ingress_stream.is_empty()))
            || pending_cluster_cfg.is_some()
            || !pending_egress_replies.is_empty()
            || pending_worker_cap_cq.iter().any(|q| !q.is_empty())
            || sessions.iter().flatten().any(|s| {
                (!s.tx_cipher.is_empty() && s.tx_credit > 0)
                    || ((!s.tx_plain.is_empty() || s.tx_stream.is_some())
                        && s.tx_cipher.len() + TLS_SCRATCH_BYTES <= MAX_CIPHER_BUF)
                    || s.closing
                    || s.close_after_tx
                    || s.authed.is_none()
                    || s.role == TlsRole::ServerAdmin
                    || s.role == TlsRole::ServerPublicHttps
                    || matches!(
                        s.role,
                        TlsRole::ClientEgress { .. }
                            | TlsRole::ClientS3Bundle { .. }
                            | TlsRole::ClientUserEgress { .. }
                            | TlsRole::ClientAcme { .. }
                    )
            });
        if !did_work {
            if has_pending_work {
                user::yield_now();
                continue;
            }
            let (badge, words) = user::ipc_recv(TLSD_CAP_EP)?;
            if badge == NOTIFY_BADGE {
                let _mask = words[0]
                    & (NETD_TLSD_BADGE.0
                        | WASM_TLSD_BADGE.0
                        | WORKER_TLSD_BADGE.0
                        | INGRESS_TLSD_BADGE.0);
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
