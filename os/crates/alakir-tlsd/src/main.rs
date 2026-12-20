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

mod deploy;
mod session;

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::panic::PanicInfo;
use core::sync::atomic::Ordering;

use alakir_heap::OsHeap;
use alakir_os_abi::{
    APP_FORMAT_AP01, APP_FORMAT_AP02, AppFloorListIter, AppFloorWire, EGRESS_TARGET_S3,
    MAX_APP_BUNDLE_BYTES, MAX_EGRESS_BODY_LEN, MAX_HTTP_BODY_LEN, MAX_HTTP_REQ_BODY_LEN,
    MAX_PEER_MSG_LEN, decode_egress_wire, encode_cluster_cfg, encode_egress_done, encode_http_wire,
    encode_peer_msg, find_http_header_end, format_s3_app_bundle_path, is_valid_app_name,
    parse_http_request_head_with_max_body,
};
use alakir_ring::{
    ACK_OK, DEPLOY_OP_ABORT, DEPLOY_OP_CHUNK, DEPLOY_OP_COMMIT, DEPLOY_OP_PREPARE,
    DEPLOY_SHM_MAX_BUNDLE, DeployShm, INTERNAL_WASM_REQ_BIT, NET_RING_CAP, NET_SLAB_BYTES,
    NetTlsChannel, NetWasmChannel, RingErr, TLS_CHUNK_BYTES, TLS_NET_CLOSE, TLS_NET_CLOSED,
    TLS_NET_OPEN_CLIENT_EGRESS, TLS_NET_OPEN_CLIENT_PEER, TLS_NET_OPEN_SERVER_ADMIN,
    TLS_NET_OPEN_SERVER_PEER, TLS_NET_RX_DATA, TLS_NET_TX_ACK, TLS_NET_TX_DATA, TLS_RING_CAP,
    TLS_WASM_CQE_EGRESS, TLS_WASM_CQE_PEER, TlsNetRec, WorkerAckShm,
};
use alakir_syscall::{
    NETD_TLSD_BADGE, NOTIFY_BADGE, SysError, TLSD_CAP_EP, TLSD_CAP_SHM_DEPLOY, TLSD_CAP_SHM_NET,
    TLSD_CAP_SHM_WACK0, TLSD_CAP_SHM_WACK1, TLSD_CAP_SHM_WASM, TLSD_CAP_WASM_EP, VirtAddr,
    WASM_TLSD_BADGE, WORKER_COUNT, WORKER_TLSD_BADGE, unpack_boot_cluster_cfg, uprintln, user,
};
use alakir_tls_crypto::{
    build_mtls_client_config, build_mtls_server_config, build_tls_client_config, seed_rng,
    set_uptime_secs,
};
use zeroize::Zeroize;

use crate::deploy::{
    ActiveDeploy, BootReloadState, DEPLOY_PHASE_TIMEOUT_MS, DEPLOY_QUARANTINE_TIMEOUT_MS,
    DeployPhase, FenceWaitAbort, PendingAppInspect, ack_code_label, deploy_prepare_timeout_ms,
    format_app_status_line, list_worker_apps, map_ack_code_to_http, notify_workers,
    publish_deploy_seqlock, quarantine_stale_workers, read_worker_app_slot, reply_admin_session,
    send_internal_wasm_http, start_bundle_publish, validate_incoming_bundle, workers_caught_up,
    workers_have_app_version,
};
use crate::session::{
    ADMIN_DEPLOY_SESSION_TIMEOUT_MS, ADMIN_REQ_TIMEOUT_MS, AuthedPeer, BUNDLE_S3_TIMEOUT_MS,
    CA_DER, EGRESS_TIMEOUT_MS, HANDSHAKE_TIMEOUT_MS, INITIAL_TLS_TX_CREDIT, MAX_ADMIN_HEADER_BYTES,
    MAX_ADMIN_SESSIONS, MAX_CIPHER_BUF, MAX_TLS_SESSIONS, MAX_TX_PLAIN_QUEUE, PEER_FRAME_HDR,
    S3_HOST_SNI, S3BundleOp, TlsRole, TlsSession, build_signed_s3_http_head,
    build_signed_s3_http_request, has_cross_site_browser_headers, node_identity, parse_ipv4_port,
    push_egress_done, push_net_cq_or_queue, try_parse_http_response,
    try_take_http_response_in_place,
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

fn abort_session_by_id(sessions: &mut [Option<TlsSession>; MAX_TLS_SESSIONS], cid: u64) {
    if cid == 0 {
        return;
    }
    if let Some(sess) = sessions.iter_mut().flatten().find(|s| s.conn_id == cid) {
        sess.egress_replied = true;
        sess.closing = true;
        sess.abort_tx();
        sess.rx_plain.clear();
    }
}

fn run(boot_cfg: u64) -> Result<(), SysError> {
    // Full 32-slot zero-MMIO self-check, empty slots 9..32 check, + DMA/Root denial checks.
    user::verify_cap_hygiene(
        TAG,
        9,
        true,
        VirtAddr(0x0050_0000),
        VirtAddr(0x0340_0000),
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

    let net_chan = user::map_shared_typed::<NetTlsChannel>(TLSD_CAP_SHM_NET, SHM_NET_VA)?;
    let (mut net_sq, mut net_cq) = unsafe { NetTlsChannel::split_tlsd(net_chan) };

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

    let mut s3_endpoint: Option<([u8; 4], u16)> = None;
    let mut next_egress_seq = 1u64;
    let mut pending_cluster_cfg: Option<(u64, u8)> = Some((self_node_id, cluster_size));
    let mut pending_net_cq: VecDeque<TlsNetRec> = VecDeque::new();
    let mut pending_egress_replies: VecDeque<(u64, u16, Vec<u8>)> = VecDeque::new();
    let mut sessions: [Option<TlsSession>; MAX_TLS_SESSIONS] = [const { None }; MAX_TLS_SESSIONS];
    let mut scratch = [0u8; 4096];
    let mut ipc_buf = alloc::vec![0u8; NET_SLAB_BYTES].into_boxed_slice();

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
                                Ok(valid)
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
                                    } else if let Some((pseq, phase)) = start_bundle_publish(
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
            BootReloadState::RetryWait {
                retry_at_ms,
                retries,
            } if now_ms >= *retry_at_ms && s3_endpoint.is_some() => {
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
                    if s3_endpoint.is_none() || worker_dead.iter().all(|&d| d) {
                        boot_reload = BootReloadState::Done;
                    } else {
                        while let Some((app, floor, app_retries)) = pending.pop_front() {
                            if workers_have_app_version(wacks, worker_dead, &app, floor.version) {
                                continue;
                            }
                            let Some((ip, port)) = s3_endpoint else {
                                break;
                            };
                            let Some(s3_path) = format_s3_app_bundle_path(
                                app.as_bytes(),
                                floor.version,
                                &floor.body_sha256,
                            ) else {
                                continue;
                            };
                            if let Some(dst) = sessions.iter_mut().find(|s| s.is_none()) {
                                let cid = alloc_egress_conn_id(&mut next_egress_seq);
                                let head = build_signed_s3_http_head("GET", s3_path.as_str(), b"");
                                if let Some(sess) = TlsSession::new_client_s3_bundle(
                                    cid,
                                    S3BundleOp::Get,
                                    S3_HOST_SNI,
                                    egress_cli_cfg.clone(),
                                    head,
                                    None,
                                    now_ms,
                                ) {
                                    let open_rec = TlsNetRec::with_data(
                                        cid,
                                        TLS_NET_OPEN_CLIENT_EGRESS,
                                        port as u32,
                                        &ip,
                                    );
                                    push_net_cq_or_queue(
                                        &mut net_cq,
                                        &mut pending_net_cq,
                                        open_rec,
                                    )?;
                                    *dst = Some(sess);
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
                            }
                            // No free TLS session slot right now: re-queue and retry after brief backoff.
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
                            } else if s3_endpoint.is_some() && bundle.is_some() {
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
                    let started = if let (Some(bundle), Some((ip, port))) =
                        (bundle_opt, s3_endpoint)
                        && let Some(s3_path) = format_s3_app_bundle_path(
                            dep.app.as_bytes(),
                            dep.version,
                            &dep.body_sha256,
                        )
                        && let Some(dst) = sessions.iter_mut().find(|s| s.is_none())
                    {
                        let cid = alloc_egress_conn_id(&mut next_egress_seq);
                        let head = build_signed_s3_http_head("PUT", s3_path.as_str(), &bundle);
                        if let Some(sess) = TlsSession::new_client_s3_bundle(
                            cid,
                            S3BundleOp::Put,
                            S3_HOST_SNI,
                            egress_cli_cfg.clone(),
                            head,
                            Some(bundle),
                            now_ms,
                        ) {
                            let open_rec = TlsNetRec::with_data(
                                cid,
                                TLS_NET_OPEN_CLIENT_EGRESS,
                                port as u32,
                                &ip,
                            );
                            push_net_cq_or_queue(&mut net_cq, &mut pending_net_cq, open_rec)?;
                            *dst = Some(sess);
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

        // 0a. Flush any deferred control/close records to `net_cq`.
        while let Some(front) = pending_net_cq.front().copied() {
            match net_cq.try_push(front) {
                Ok(()) => {
                    let _ = pending_net_cq.pop_front();
                    did_work = true;
                }
                Err(RingErr::Full | RingErr::TooLarge) => break,
                Err(RingErr::CorruptPeer) => {
                    uprintln!("{TAG}: FAIL netd TLS CQ ring corrupt -- exiting loudly");
                    return Err(SysError::Fault);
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
                                    TlsRole::ClientEgress { .. } | TlsRole::ClientS3Bundle { .. }
                                )
                        })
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
                    && let Some((ip, port)) = s3_endpoint
                    && let Ok(method) = core::str::from_utf8(req.method)
                    && matches!(method, "GET" | "PUT" | "DELETE")
                    && let Ok(path) = core::str::from_utf8(req.path)
                    && path.starts_with('/')
                    && path.bytes().all(|b| (0x21..=0x7E).contains(&b))
                    && let Some(dst) = sessions.iter_mut().find(|s| s.is_none())
                {
                    let cid = alloc_egress_conn_id(&mut next_egress_seq);
                    let http_req = build_signed_s3_http_request(method, path, req.body);
                    if let Some(sess) = TlsSession::new_client_egress(
                        cid,
                        host_io_id,
                        S3_HOST_SNI,
                        egress_cli_cfg.clone(),
                        http_req,
                        now_ms,
                    ) {
                        let open_rec = TlsNetRec::with_data(
                            cid,
                            TLS_NET_OPEN_CLIENT_EGRESS,
                            port as u32,
                            &ip,
                        );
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
        let mut abort_s3_cids: Vec<u64> = Vec::new();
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
                    || (matches!(sess.role, TlsRole::ClientEgress { .. })
                        && elapsed >= EGRESS_TIMEOUT_MS)
                    || (matches!(sess.role, TlsRole::ClientS3Bundle { .. })
                        && elapsed >= BUNDLE_S3_TIMEOUT_MS)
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
                                                        || matches!(
                                                            boot_reload,
                                                            BootReloadState::FetchingBundle { .. }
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
                                                if method == b"POST" && path == b"/admin/egress/s3" {
                                                    if let Some((ip, port)) = parse_ipv4_port(body) {
                                                        s3_endpoint = Some((ip, port));
                                                        match &boot_reload {
                                                            BootReloadState::FetchingBundle {
                                                                egress_conn_id,
                                                                ..
                                                            } => {
                                                                abort_s3_cids.push(*egress_conn_id);
                                                                boot_reload_dirty = false;
                                                                boot_reload =
                                                                    BootReloadState::RetryWait {
                                                                        retry_at_ms: now_ms,
                                                                        retries: 0,
                                                                    };
                                                            }
                                                            BootReloadState::Deploying { .. } => {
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
                                                            "{TAG}: configured S3 egress {}.{}.{}.{}:{port} (SNI={S3_HOST_SNI})",
                                                            ip[0], ip[1], ip[2], ip[3]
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
                                                        || matches!(
                                                            boot_reload,
                                                            BootReloadState::FetchingBundle { .. }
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
                                sess.tx_stream = None;
                                sess.tx_plain.clear();
                                sess.close_after_tx = true;
                                pending_s3_bundle_done.push_back((sess.conn_id, op, st, body));
                                sess.drive(self_node_id, &mut scratch);
                                did_work = true;
                            }
                        }
                        _ => {}
                    },
                    None => {}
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
                    _ => {}
                }
            }

            // On forced close (timeout/error/OOM), immediately release any buffered TX/RX so a
            // stalled peer with `tx_credit == 0` can never wedge `done_closing` or leak `tx_stream`.
            if sess.closing {
                sess.abort_tx();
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
                        *slot = None;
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
        for cid in abort_s3_cids {
            abort_session_by_id(&mut sessions, cid);
            did_work = true;
        }

        if notify_wasm && let Err(e) = user::notify(TLSD_CAP_WASM_EP) {
            uprintln!("{TAG}: FAIL wasm-sys notify error {e} -- exiting loudly");
            return Err(e);
        }

        // Sleep in `ipc_recv` only when completely idle (zero pending runnable TX, zero active handshakes/egress/deploys).
        let has_pending_work = active_deploy.is_some()
            || !matches!(boot_reload, BootReloadState::Idle | BootReloadState::Done)
            || !pending_s3_bundle_done.is_empty()
            || fence_wait.is_some()
            || deploy_upload_conn.is_some()
            || !pending_app_inspects.is_empty()
            || !pending_net_cq.is_empty()
            || pending_cluster_cfg.is_some()
            || !pending_egress_replies.is_empty()
            || sessions.iter().flatten().any(|s| {
                (!s.tx_cipher.is_empty() && s.tx_credit > 0)
                    || ((!s.tx_plain.is_empty() || s.tx_stream.is_some())
                        && s.tx_cipher.len() + 4096 <= MAX_CIPHER_BUF)
                    || s.closing
                    || s.close_after_tx
                    || s.authed.is_none()
                    || s.role == TlsRole::ServerAdmin
                    || matches!(
                        s.role,
                        TlsRole::ClientEgress { .. } | TlsRole::ClientS3Bundle { .. }
                    )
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
