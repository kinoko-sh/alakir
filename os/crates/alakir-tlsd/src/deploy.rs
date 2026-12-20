//! 2-phase seqlock deploy coordinator, Ed25519 bundle admission, worker ack telemetry,
//! quarantine fencing, and internal `core-raft` AppFloor RPC helpers for `alakir-tlsd`.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ptr;
use core::sync::atomic::{Ordering, fence};

use alakir_app_manifest::{APP_MANIFEST_FORMAT_V2, ObjectKind, parse_app_bundle, validate_manifest};
use alakir_os_abi::{
    APP_BUNDLE_MAGIC, APP_FORMAT_AP01, APP_FORMAT_AP02, APP_FORMAT_WM01, AppFloorWire,
    MAX_DEPLOY_APP_NAME_LEN, PULLEY_ABI_HASH, encode_http_wire, is_valid_app_name,
    parse_deploy_bundle,
};
use alakir_ring::{
    ACK_ERR_ABI, ACK_ERR_BUDGET, ACK_ERR_DOWNGRADE, ACK_ERR_HEALTHCHECK, ACK_ERR_LIMITS,
    ACK_ERR_PARSE, ACK_ERR_SIG, ACK_ERR_STALE_SEQ, ACK_ERR_STALE_VER, ACK_OK, AppSlotSnapshot,
    DEPLOY_OP_CHUNK, DEPLOY_OP_PREPARE, DEPLOY_SHM_APP_NAME_CAP, DEPLOY_SHM_MAX_BUNDLE, DeployShm,
    MAX_WORKER_ACK_APPS, NetSqProducer, RingErr, WorkerAckShm, volatile_copy_to_shm,
};
use alakir_syscall::{
    SysError, TLSD_CAP_WORKER0_EP, TLSD_CAP_WORKER1_EP, WORKER_COUNT, uprintln, user,
};
use alakir_tls_crypto::{sha256_bytes, verify_app_manifest, verify_deploy_signature};

use crate::TAG;
use crate::caps::AppCapPolicy;
use crate::session::{MAX_TLS_SESSIONS, TLS_SCRATCH_BYTES, TlsRole, TlsSession};

/// Exceeds `OS_MAX_REPLY_TIMEOUT_MS` (3.5 s) + 2x Wasm fuel turns so an in-flight `call_tlsd_cap`
/// on a worker never triggers a spurious 2PC deploy phase timeout.
pub(crate) const DEPLOY_PHASE_TIMEOUT_MS: u64 = 8_000;
pub(crate) const DEPLOY_QUARANTINE_TIMEOUT_MS: u64 = 30_000;

const _: () = assert!(WORKER_COUNT == 2);
const _: () = assert!(MAX_DEPLOY_APP_NAME_LEN <= DEPLOY_SHM_APP_NAME_CAP);

pub(crate) const fn deploy_prepare_timeout_ms(object_count: usize) -> u64 {
    let ms = 10_000u64.saturating_add((object_count as u64).saturating_mul(1_000));
    if ms > 20_000 { 20_000 } else { ms }
}

pub(crate) enum DeployPhase {
    CheckingFloor {
        req_id: u64,
        bundle: Vec<u8>,
    },
    /// Multi-MiB bundle (`> DEPLOY_SHM_MAX_BUNDLE`) streaming 248 KiB `DEPLOY_OP_CHUNK` frames.
    StreamingChunks {
        bundle: Vec<u8>,
        next_offset: usize,
    },
    Preparing {
        prepare_seq: u64,
        timeout_ms: u64,
        /// Retained across `PREPARE` ONLY when S3 CAS upload is pending (moved zero-copy to PUT).
        bundle: Option<Vec<u8>>,
    },
    UploadingS3 {
        prepare_seq: u64,
        egress_conn_id: u64,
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

/// `(object_name, host, path_prefix)` route owned by an `ALKRAP01` app.
pub(crate) type AppRouteEntry = (String, String, String);

pub(crate) struct ActiveDeploy {
    pub(crate) conn_id: u64,
    pub(crate) is_boot_reload: bool,
    pub(crate) deploy_num: u64,
    pub(crate) phase_seq: u64,
    pub(crate) phase: DeployPhase,
    pub(crate) app: String,
    pub(crate) version: u64,
    pub(crate) format: u8,
    pub(crate) body_sha256: [u8; 32],
    pub(crate) object_count: usize,
    pub(crate) cap_policy: AppCapPolicy,
    pub(crate) routes: Vec<AppRouteEntry>,
    pub(crate) phase_started_ms: u64,
}

/// Verified cold-reboot app auto-reload state machine driven by `tlsd` once S3 egress is configured.
/// Fetches durable `AppFloor`s from `core-raft`, pulls matching bundles from S3 CAS, independently
/// re-verifies Ed25519 + `AppFloorWire` `(version, format, body_sha256)`, and runs 2PC into workers.
pub(crate) enum BootReloadState {
    Idle,
    RetryWait {
        retry_at_ms: u64,
        retries: u8,
    },
    ListingFloors {
        req_id: u64,
        started_ms: u64,
        retries: u8,
    },
    Queue {
        /// `(app_name, floor, transient_s3_retries)`
        pending: VecDeque<(String, AppFloorWire, u8)>,
        retry_at_ms: u64,
    },
    FetchingBundle {
        app: String,
        floor: AppFloorWire,
        app_retries: u8,
        egress_conn_id: u64,
        started_ms: u64,
        pending: VecDeque<(String, AppFloorWire, u8)>,
    },
    Deploying {
        pending: VecDeque<(String, AppFloorWire, u8)>,
    },
    Done,
}

/// Begin publishing `bundle` into `DeployShm` (single-shot `DEPLOY_OP_PREPARE` when `<= 248 KiB`,
/// or chunk 0 via `DEPLOY_OP_CHUNK` when `> 248 KiB`). Returns `(phase_seq, next_phase)`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn start_bundle_publish(
    deploy_shm: *mut DeployShm,
    deploy_seqlock: &mut u64,
    app: &str,
    version: u64,
    object_count: usize,
    bundle: Vec<u8>,
    retain_for_s3: bool,
) -> Option<(u64, DeployPhase)> {
    if bundle.len() <= DEPLOY_SHM_MAX_BUNDLE {
        let prep_seq = publish_deploy_seqlock(
            deploy_shm,
            deploy_seqlock,
            DEPLOY_OP_PREPARE,
            0,
            version,
            app.as_bytes(),
            &bundle,
        )?;
        let retained = retain_for_s3.then_some(bundle);
        Some((
            prep_seq,
            DeployPhase::Preparing {
                prepare_seq: prep_seq,
                timeout_ms: deploy_prepare_timeout_ms(object_count),
                bundle: retained,
            },
        ))
    } else {
        let first_len = bundle.len().min(DEPLOY_SHM_MAX_BUNDLE);
        let chunk_seq = publish_deploy_seqlock(
            deploy_shm,
            deploy_seqlock,
            DEPLOY_OP_CHUNK,
            0,
            bundle.len() as u64,
            app.as_bytes(),
            &bundle[..first_len],
        )?;
        Some((
            chunk_seq,
            DeployPhase::StreamingChunks {
                bundle,
                next_offset: first_len,
            },
        ))
    }
}

/// Check if all live workers have already loaded `app` at `>= floor.version`.
pub(crate) fn workers_have_app_version(
    wacks: [*const WorkerAckShm; WORKER_COUNT],
    worker_dead: [bool; WORKER_COUNT],
    app: &str,
    version: u64,
) -> bool {
    let mut live = 0usize;
    for w in 0..WORKER_COUNT {
        if worker_dead[w] {
            continue;
        }
        live += 1;
        if !read_worker_app_slot(wacks[w], app).is_some_and(|s| s.version >= version) {
            return false;
        }
    }
    live > 0
}

/// Held after a `DEPLOY_OP_PREPARE` timeout so `DeployShm` is NEVER overwritten while a slow
/// worker might still be reading it. Once the late ack arrives (or after 30 s quarantine),
/// `tlsd` publishes a bound `DEPLOY_OP_ABORT(prepare_seq, app, version)` and releases the fence.
pub(crate) struct FenceWaitAbort {
    pub(crate) prepare_seq: u64,
    pub(crate) app: String,
    pub(crate) version: u64,
    pub(crate) started_ms: u64,
    pub(crate) abort_sent: bool,
}

pub(crate) struct PendingAppInspect {
    pub(crate) req_id: u64,
    pub(crate) conn_id: u64,
    pub(crate) app: String,
    pub(crate) started_ms: u64,
}

pub(crate) struct ValidatedBundle {
    pub(crate) version: u64,
    pub(crate) format: u8,
    pub(crate) body_sha256: [u8; 32],
    pub(crate) object_count: usize,
    pub(crate) cwasm_len: usize,
    pub(crate) cap_policy: AppCapPolicy,
    pub(crate) routes: Vec<AppRouteEntry>,
}

/// Maximum total public routes accepted across all apps (matches `alakir-ingressd::router::MAX_ROUTES`).
pub(crate) const MAX_PUBLIC_INGRESS_ROUTES: usize = 64;

/// Check if any OTHER live app already owns any `(host, path_prefix)` in `incoming`.
/// Enforces cross-app route exclusivity (`409 Conflict` on deploy).
pub(crate) fn has_cross_app_route_conflict(
    live_routes: &alloc::collections::BTreeMap<String, Vec<AppRouteEntry>>,
    incoming_app: &str,
    incoming: &[AppRouteEntry],
) -> bool {
    for (other_app, other_routes) in live_routes {
        if other_app == incoming_app {
            continue;
        }
        for (_, h_a, p_a) in other_routes {
            for (_, h_b, p_b) in incoming {
                if h_a == h_b && p_a == p_b {
                    return true;
                }
            }
        }
    }
    false
}

/// Check if replacing `incoming_app`'s routes with `incoming` would exceed `MAX_PUBLIC_INGRESS_ROUTES`.
pub(crate) fn exceeds_global_route_limit(
    live_routes: &alloc::collections::BTreeMap<String, Vec<AppRouteEntry>>,
    incoming_app: &str,
    incoming: &[AppRouteEntry],
) -> bool {
    let other_count: usize = live_routes
        .iter()
        .filter(|(app, _)| app.as_str() != incoming_app)
        .map(|(_, rs)| rs.len())
        .sum();
    other_count.saturating_add(incoming.len()) > MAX_PUBLIC_INGRESS_ROUTES
}

pub(crate) fn validate_incoming_bundle(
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
        let format = if parsed.manifest.format_version == APP_MANIFEST_FORMAT_V2 {
            APP_FORMAT_AP02
        } else {
            APP_FORMAT_AP01
        };
        let cap_policy = AppCapPolicy::from_manifest(&parsed.manifest);
        let mut routes = Vec::new();
        for obj in &parsed.manifest.objects {
            if obj.kind == ObjectKind::Worker {
                for r in &obj.routes {
                    routes.push((obj.name.clone(), r.host.clone(), r.path_prefix.clone()));
                }
            }
        }
        Ok(ValidatedBundle {
            version: parsed.manifest.version,
            format,
            body_sha256: sha256_bytes(parsed.manifest_bytes),
            object_count: parsed.manifest.objects.len(),
            cwasm_len: total_cwasm,
            cap_policy,
            routes,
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
            cap_policy: AppCapPolicy::default(),
            routes: Vec::new(),
        })
    } else {
        Err((400, b"bad deploy bundle\n"))
    }
}

pub(crate) const fn map_ack_code_to_http(code: u32) -> u16 {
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

pub(crate) const fn ack_code_label(code: u32) -> &'static str {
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

pub(crate) fn read_worker_app_slot(ack: *const WorkerAckShm, target: &str) -> Option<AppSlotSnapshot> {
    for i in 0..MAX_WORKER_ACK_APPS {
        let entry = unsafe { &(*ack).apps[i] };
        if let Some(snap) = entry.read_seqlock()
            && snap.name_bytes() == target.as_bytes()
        {
            return Some(snap);
        }
    }
    None
}

pub(crate) fn list_worker_apps(wacks: [*const WorkerAckShm; WORKER_COUNT]) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for ack in wacks {
        for i in 0..MAX_WORKER_ACK_APPS {
            let entry = unsafe { &(*ack).apps[i] };
            if let Some(snap) = entry.read_seqlock() {
                let nb = snap.name_bytes();
                if is_valid_app_name(nb)
                    && let Ok(s) = core::str::from_utf8(nb)
                    && !names.iter().any(|n| n == s)
                {
                    names.push(String::from(s));
                }
            }
        }
    }
    names.sort();
    names
}

pub(crate) fn format_app_status_line(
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

pub(crate) fn send_internal_wasm_http(
    wasm_sq: &mut NetSqProducer,
    ipc_buf: &mut [u8],
    notify_wasm: &mut bool,
    req_id: u64,
    method: &[u8],
    path: &[u8],
    body: &[u8],
) -> Result<bool, SysError> {
    let Some(n) = encode_http_wire(ipc_buf, method, path, body) else {
        return Ok(false);
    };
    match wasm_sq.try_send(req_id, &ipc_buf[..n]) {
        Ok(()) => {
            *notify_wasm = true;
            Ok(true)
        }
        Err(RingErr::Full | RingErr::TooLarge) => Ok(false),
        Err(RingErr::CorruptPeer) => Err(SysError::Fault),
    }
}

pub(crate) fn reply_admin_session(
    sessions: &mut [Option<TlsSession>; MAX_TLS_SESSIONS],
    conn_id: u64,
    self_node_id: u64,
    scratch: &mut [u8; TLS_SCRATCH_BYTES],
    status: u16,
    body: &[u8],
) {
    if conn_id == 0 {
        return;
    }
    if let Some(sess) = sessions
        .iter_mut()
        .flatten()
        .find(|s| s.conn_id == conn_id && s.role == TlsRole::ServerAdmin)
    {
        sess.queue_admin_reply(status, body);
        sess.drive(self_node_id, scratch);
    }
}

/// Publish a 2-phase deploy command (`PREPARE` / `COMMIT` / `ABORT`) under an even/odd seqlock.
/// Returns the committed even sequence number (`last_seq` advances by +2).
#[allow(clippy::too_many_arguments)]
pub(crate) fn publish_deploy_seqlock(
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
            volatile_copy_to_shm((&raw mut (*shm).app_name).cast::<u8>(), app);
        }
        if !bundle.is_empty() {
            volatile_copy_to_shm((&raw mut (*shm).bundle).cast::<u8>(), bundle);
        }
        (*shm).seq.store(even, Ordering::Release);
    }
    *last_seq = even;
    Some(even)
}

pub(crate) fn workers_caught_up(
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

pub(crate) fn notify_workers(worker_dead: &mut [bool; WORKER_COUNT]) -> bool {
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

/// Quarantine any live worker whose `ack_seq` is still behind `target_seq` after a 30 s fence timeout.
pub(crate) fn quarantine_stale_workers(
    deploy_shm: *mut DeployShm,
    wacks: [*const WorkerAckShm; WORKER_COUNT],
    worker_dead: &mut [bool; WORKER_COUNT],
    target_seq: u64,
    reason: &str,
) {
    let eps = [TLSD_CAP_WORKER0_EP, TLSD_CAP_WORKER1_EP];
    for w in 0..WORKER_COUNT {
        if !worker_dead[w] {
            let s = unsafe { (*wacks[w]).ack_seq.load(Ordering::Acquire) };
            if s < target_seq {
                uprintln!("{TAG}: quarantining wedged wasm-worker-{w} after 30s {reason} timeout");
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
}
