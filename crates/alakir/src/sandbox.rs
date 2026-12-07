//! Ephemeral Sandbox Runtime (`/v1/sandbox/{exec,start,http}` on `ALAKIR_SOCK`).
//!
//! Native-code sibling of Elm-Wasm Request Workers: zero Core Raft writes, ~10–15 ms spawn,
//! bounded local CAS layer LRU (`ALSB\x01`), Linux cgroup v2 + namespaces + OverlayFS isolation
//! (with automatic graceful fallback on macOS / unprivileged test environments), Unix-socket
//! allowlisted HTTP CONNECT egress proxy (zero iptables/veth, DNS-rebinding SSRF protected),
//! and per-sandbox Mini-Neon `<db>/<branch>` forwarding.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use alakir_core::capabilities::Capabilities;
#[cfg(target_os = "linux")]
use alakir_core::sandbox::ResolvedSandboxLimits;
use alakir_core::sandbox::{
    SandboxExecRequest, SandboxExecResponse, SandboxPoolState, SandboxSessionMeta,
    SandboxStartRequest, SandboxStartResponse, SandboxTimings, host_matches_pattern,
    is_forbidden_egress_host, is_forbidden_egress_ip, validate_exec_request, validate_link_target,
    validate_relative_path, validate_start_request,
};
use alakir_core::types::{AllocId, CasDigest, DbName, NodeId, bytes_serde};
use base64::Engine as _;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{CONNECTION, HeaderName, HeaderValue, TRANSFER_ENCODING, UPGRADE};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::process::Child;

use crate::api::{CacheUsage, NodeSandboxSnapshot, SandboxExecSummary, SandboxSessionInfo};
use crate::cas::CasStore;
use crate::http::{HttpRequest, HttpResponse};

/// Binary header magic for immutable CAS sandbox filesystem layers (`ALSB` + version 1).
pub const LAYER_MAGIC: &[u8; 5] = b"ALSB\x01";

/// Default local disk LRU ceiling for unpacked CAS sandbox layers (1 GiB).
pub const DEFAULT_LAYER_CACHE_BYTES: u64 = 1024 * 1024 * 1024;

/// Maximum stdout / stderr bytes captured per sandbox execution (4 MiB each).
const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// Maximum inline diff bytes returned in `SandboxExecResponse` (16 MiB total).
const MAX_DIFF_TOTAL_BYTES: usize = 16 * 1024 * 1024;

/// Maximum time to wait for a `start` preview sandbox to answer TCP/HTTP on its declared port.
const START_READY_TIMEOUT: Duration = Duration::from_secs(30);

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

// ── ALSB\x01 Compact Binary Layer Codec & Bounded Local Disk LRU ─────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum LayerEntry {
    Dir {
        path: String,
        mode: u32,
    },
    File {
        path: String,
        mode: u32,
        #[serde(with = "bytes_serde")]
        data: Vec<u8>,
    },
    Symlink {
        path: String,
        target: String,
    },
}

/// Encode a directory tree into an immutable `ALSB\x01 || CBOR` CAS layer blob.
/// Skips OverlayFS whiteout char devices (`0/0`) and rejects escaping symlinks.
pub fn pack_dir_to_layer(root: &Path) -> io::Result<Vec<u8>> {
    let mut entries = Vec::new();
    collect_layer_entries(root, root, &mut entries)?;
    let mut out = Vec::from(LAYER_MAGIC.as_slice());
    ciborium::into_writer(&entries, &mut out)
        .map_err(|e| io::Error::other(format!("encode ALSB layer: {e}")))?;
    Ok(out)
}

fn collect_layer_entries(base: &Path, cur: &Path, out: &mut Vec<LayerEntry>) -> io::Result<()> {
    let mut children: Vec<_> = fs::read_dir(cur)?.collect::<Result<Vec<_>, _>>()?;
    children.sort_by_key(|e| e.file_name());
    for entry in children {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let rel = path
            .strip_prefix(base)
            .map_err(|e| io::Error::other(e.to_string()))?
            .to_string_lossy()
            .replace('\\', "/");
        if validate_relative_path(&rel).is_err() {
            continue;
        }
        let ft = meta.file_type();
        if ft.is_symlink() {
            let target = fs::read_link(&path)?.to_string_lossy().into_owned();
            if validate_link_target(&rel, &target, false).is_ok() {
                out.push(LayerEntry::Symlink { path: rel, target });
            }
        } else if ft.is_dir() {
            out.push(LayerEntry::Dir {
                path: rel,
                mode: meta.permissions().mode() & 0o777,
            });
            collect_layer_entries(base, &path, out)?;
        } else if ft.is_file() {
            let data = fs::read(&path)?;
            out.push(LayerEntry::File {
                path: rel,
                mode: meta.permissions().mode() & 0o777,
                data,
            });
        }
        // Character devices (OverlayFS whiteouts) and sockets/FIFOs are intentionally omitted.
    }
    Ok(())
}

/// Validate and unpack an `ALSB\x01` layer blob into an empty destination directory.
pub fn unpack_layer_to_dir(bytes: &[u8], dst: &Path) -> io::Result<u64> {
    if bytes.len() < LAYER_MAGIC.len() || &bytes[..LAYER_MAGIC.len()] != LAYER_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid sandbox layer magic (expected ALSB\\x01)",
        ));
    }
    let entries: Vec<LayerEntry> =
        ciborium::from_reader(&bytes[LAYER_MAGIC.len()..]).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("decode ALSB layer: {e}"),
            )
        })?;
    // Validate ALL paths & links BEFORE touching the filesystem (fail-closed).
    for e in &entries {
        match e {
            LayerEntry::Dir { path, .. } | LayerEntry::File { path, .. } => {
                validate_relative_path(path)
                    .map_err(|m| io::Error::new(io::ErrorKind::InvalidData, m))?;
            }
            LayerEntry::Symlink { path, target } => {
                validate_link_target(path, target, false)
                    .map_err(|m| io::Error::new(io::ErrorKind::InvalidData, m))?;
            }
        }
    }
    fs::create_dir_all(dst)?;
    let mut total_bytes: u64 = 0;
    for e in entries {
        match e {
            LayerEntry::Dir { path, mode } => {
                let p = dst.join(&path);
                fs::create_dir_all(&p)?;
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode((mode & 0o777) | 0o555));
            }
            LayerEntry::File { path, mode, data } => {
                let p = dst.join(&path);
                if let Some(parent) = p.parent() {
                    fs::create_dir_all(parent)?;
                }
                total_bytes = total_bytes.saturating_add(data.len() as u64);
                fs::write(&p, &data)?;
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode((mode & 0o777) | 0o444));
            }
            LayerEntry::Symlink { path, target } => {
                let p = dst.join(&path);
                if let Some(parent) = p.parent() {
                    fs::create_dir_all(parent)?;
                }
                let _ = fs::remove_file(&p);
                std::os::unix::fs::symlink(&target, &p)?;
            }
        }
    }
    ensure_readable_tree(dst);
    Ok(total_bytes)
}

/// Ensure a directory tree (unpacked CAS layer or inline-file lowerdir) is traversable and
/// readable by unprivileged sandbox processes (`UID 65534`), even when the daemon runs under
/// a restrictive systemd `UMask` (e.g. `0077`) or when an `ALSB` layer omits explicit `Dir` entries.
fn ensure_readable_tree(root: &Path) {
    let Ok(meta) = fs::symlink_metadata(root) else {
        return;
    };
    let ft = meta.file_type();
    if ft.is_symlink() {
        return;
    }
    if ft.is_dir() {
        let cur = meta.permissions().mode() & 0o777;
        let _ = fs::set_permissions(root, fs::Permissions::from_mode(cur | 0o555));
        if let Ok(rd) = fs::read_dir(root) {
            for ent in rd.flatten() {
                ensure_readable_tree(&ent.path());
            }
        }
    } else if ft.is_file() {
        let cur = meta.permissions().mode() & 0o777;
        let _ = fs::set_permissions(root, fs::Permissions::from_mode(cur | 0o444));
    }
}

#[derive(Default)]
struct LayerLruState {
    tick: u64,
    total_bytes: u64,
    /// `hex -> (size_bytes, last_tick)`
    entries: BTreeMap<String, (u64, u64)>,
    /// Active mount refcounts preventing LRU eviction while a sandbox uses a layer.
    pins: HashMap<String, usize>,
}

/// Bounded local disk LRU cache of unpacked read-only CAS sandbox layers.
pub struct LayerCache {
    dir: PathBuf,
    max_bytes: u64,
    cas: Arc<CasStore>,
    state: Arc<Mutex<LayerLruState>>,
}

/// RAII pin keeping an unpacked layer directory alive while mounted in a sandbox.
pub struct LayerPin {
    hex: String,
    pub path: PathBuf,
    state: Arc<Mutex<LayerLruState>>,
}

impl Drop for LayerPin {
    fn drop(&mut self) {
        let mut st = self.state.lock().unwrap();
        if let Some(n) = st.pins.get_mut(&self.hex) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                st.pins.remove(&self.hex);
            }
        }
    }
}

impl LayerCache {
    pub fn new(dir: PathBuf, max_bytes: u64, cas: Arc<CasStore>) -> Self {
        let _ = fs::create_dir_all(&dir);
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o755));
        let mut st = LayerLruState::default();
        if let Ok(rd) = fs::read_dir(&dir) {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if name.len() == 64 && ent.path().is_dir() {
                    ensure_readable_tree(&ent.path());
                    let sz = dir_disk_bytes(&ent.path());
                    st.tick += 1;
                    st.total_bytes = st.total_bytes.saturating_add(sz);
                    st.entries.insert(name, (sz, st.tick));
                } else if name.starts_with("tmp-") {
                    let _ = fs::remove_dir_all(ent.path());
                }
            }
        }
        Self {
            dir,
            max_bytes,
            cas,
            state: Arc::new(Mutex::new(st)),
        }
    }

    /// Return current local layer cache disk usage.
    pub fn usage(&self) -> CacheUsage {
        let st = self.state.lock().unwrap();
        CacheUsage::new(st.total_bytes, self.max_bytes, st.entries.len(), "bytes")
    }

    /// Ensure `digest` is unpacked locally and return a pinned read-only directory path.
    pub async fn acquire(&self, digest: &CasDigest) -> io::Result<LayerPin> {
        let hex = digest
            .hex()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid layer digest"))?
            .to_string();
        let target = self.dir.join(&hex);

        // Fast hit path.
        {
            let mut st = self.state.lock().unwrap();
            if target.is_dir() && st.entries.contains_key(&hex) {
                st.tick += 1;
                let tick = st.tick;
                if let Some(e) = st.entries.get_mut(&hex) {
                    e.1 = tick;
                }
                *st.pins.entry(hex.clone()).or_default() += 1;
                return Ok(LayerPin {
                    hex,
                    path: target,
                    state: self.state.clone(),
                });
            }
        }

        // Miss: fetch from CasStore and unpack atomically via tmp dir + rename.
        let blob = self.cas.get(digest).await?;
        let tmp = self.dir.join(format!("tmp-{}-{}", &hex[..12], now_ms()));
        let tmp_clone = tmp.clone();
        let target_clone = target.clone();
        let unpacked_bytes = tokio::task::spawn_blocking(move || -> io::Result<u64> {
            let sz = match unpack_layer_to_dir(&blob, &tmp_clone) {
                Ok(n) => n,
                Err(e) => {
                    let _ = fs::remove_dir_all(&tmp_clone);
                    return Err(e);
                }
            };
            if fs::rename(&tmp_clone, &target_clone).is_err() {
                // Concurrent unpack of the same immutable digest won the race.
                let _ = fs::remove_dir_all(&tmp_clone);
            }
            Ok(sz)
        })
        .await
        .map_err(|e| io::Error::other(format!("unpack join error: {e}")))??;

        let mut st = self.state.lock().unwrap();
        st.tick += 1;
        let tick = st.tick;
        if let Some((old_sz, _)) = st.entries.insert(hex.clone(), (unpacked_bytes, tick)) {
            st.total_bytes = st.total_bytes.saturating_sub(old_sz);
        }
        st.total_bytes = st.total_bytes.saturating_add(unpacked_bytes);
        *st.pins.entry(hex.clone()).or_default() += 1;
        self.evict_locked(&mut st);

        Ok(LayerPin {
            hex,
            path: target,
            state: self.state.clone(),
        })
    }

    fn evict_locked(&self, st: &mut LayerLruState) {
        while st.total_bytes > self.max_bytes {
            let victim = st
                .entries
                .iter()
                .filter(|(k, _)| !st.pins.contains_key(*k))
                .min_by_key(|(_, (_, tick))| *tick)
                .map(|(k, (sz, _))| (k.clone(), *sz));
            let Some((hex, sz)) = victim else {
                break;
            };
            st.entries.remove(&hex);
            st.total_bytes = st.total_bytes.saturating_sub(sz);
            let _ = fs::remove_dir_all(self.dir.join(&hex));
        }
    }
}

fn dir_disk_bytes(dir: &Path) -> u64 {
    let mut sum = 0u64;
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if let Ok(m) = fs::symlink_metadata(&p) {
                if m.is_file() {
                    sum = sum.saturating_add(m.len());
                } else if m.is_dir() {
                    sum = sum.saturating_add(dir_disk_bytes(&p));
                }
            }
        }
    }
    sum
}

// ── Host-Side Unix-Socket HTTP CONNECT Egress Proxy (SSRF-Hardened) ──────────

pub struct EgressProxyGuard {
    log: Arc<Mutex<Vec<String>>>,
    task: tokio::task::JoinHandle<()>,
}

impl EgressProxyGuard {
    pub fn spawn(sock_path: &Path, allowed_hosts: Vec<String>) -> io::Result<Self> {
        let _ = fs::remove_file(sock_path);
        let listener = UnixListener::bind(sock_path)?;
        let _ = fs::set_permissions(sock_path, fs::Permissions::from_mode(0o666));
        let log = Arc::new(Mutex::new(Vec::new()));
        let log_clone = log.clone();
        let allowed = Arc::new(allowed_hosts);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let allowed = allowed.clone();
                let log = log_clone.clone();
                tokio::spawn(async move {
                    let _ = handle_proxy_conn(stream, &allowed, &log).await;
                });
            }
        });
        Ok(Self { log, task })
    }

    pub fn take_log(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
}

impl Drop for EgressProxyGuard {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn handle_proxy_conn(
    stream: UnixStream,
    allowed_hosts: &[String],
    log: &Arc<Mutex<Vec<String>>>,
) -> io::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).await? == 0 {
        return Ok(());
    }
    // Drain request headers up to blank line.
    let mut hdr = String::new();
    loop {
        hdr.clear();
        if reader.read_line(&mut hdr).await? == 0 || hdr == "\r\n" || hdr == "\n" {
            break;
        }
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if method != "CONNECT" {
        let mut s = reader.into_inner();
        let _ = s
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    }

    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) => (
            h.trim_start_matches('[')
                .trim_end_matches(']')
                .to_ascii_lowercase(),
            p.parse::<u16>().unwrap_or(0),
        ),
        None => (target.to_ascii_lowercase(), 443),
    };
    let port_ok = matches!(port, 80 | 443);
    let host_ok = !is_forbidden_egress_host(&host)
        && allowed_hosts.iter().any(|p| host_matches_pattern(&host, p));
    if !port_ok || !host_ok {
        log.lock().unwrap().push(format!("deny {host}:{port}"));
        let mut s = reader.into_inner();
        let _ = s
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    }

    // DNS-rebinding SSRF guard: resolve on host and reject ANY non-global IP!
    let addrs: Vec<SocketAddr> = match tokio::net::lookup_host((host.as_str(), port)).await {
        Ok(it) => it.collect(),
        Err(_) => {
            log.lock().unwrap().push(format!("deny {host}:{port}"));
            let mut s = reader.into_inner();
            let _ = s
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        }
    };
    let Some(global_addr) = addrs
        .iter()
        .copied()
        .find(|a| !is_forbidden_egress_ip(a.ip()))
    else {
        log.lock().unwrap().push(format!("deny {host}:{port}"));
        let mut s = reader.into_inner();
        let _ = s
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    };
    if addrs.iter().any(|a| is_forbidden_egress_ip(a.ip())) {
        log.lock().unwrap().push(format!("deny {host}:{port}"));
        let mut s = reader.into_inner();
        let _ = s
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    }

    let mut upstream = match tokio::time::timeout(
        Duration::from_secs(10),
        TcpStream::connect(global_addr),
    )
    .await
    {
        Ok(Ok(s)) => s,
        _ => {
            let mut s = reader.into_inner();
            let _ = s
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        }
    };

    log.lock().unwrap().push(format!("allow {host}:{port}"));
    let mut client = reader.into_inner();
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

// ── Host-Side Mini-Neon Unix Forwarder ───────────────────────────────────────

struct UnixTcpForwarder {
    task: tokio::task::JoinHandle<()>,
}

impl UnixTcpForwarder {
    fn spawn(sock_path: &Path, upstream: SocketAddr) -> io::Result<Self> {
        let _ = fs::remove_file(sock_path);
        let listener = UnixListener::bind(sock_path)?;
        let _ = fs::set_permissions(sock_path, fs::Permissions::from_mode(0o666));
        let task = tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                tokio::spawn(async move {
                    if let Ok(mut target) = TcpStream::connect(upstream).await {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
                    }
                });
            }
        });
        Ok(Self { task })
    }
}

impl Drop for UnixTcpForwarder {
    fn drop(&mut self) {
        self.task.abort();
    }
}

// ── Sandbox Execution Plan & Workspace Diffing ───────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxInitConfig {
    pub work_dir: PathBuf,
    pub tmp_dir: PathBuf,
    pub cmd: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub store_path: Option<String>,
    pub isolate_net: bool,
    pub egress_sock: Option<PathBuf>,
    pub pg_sock: Option<PathBuf>,
    pub pg_db_path: Option<String>,
    pub pg_password: Option<String>,
    pub preview_sock: Option<PathBuf>,
    pub preview_port: Option<u16>,
    pub cgroup_dir: Option<PathBuf>,
}

fn materialize_inline_files(
    dir: &Path,
    files: &BTreeMap<String, String>,
    files_b64: &BTreeMap<String, String>,
) -> io::Result<()> {
    for (rel, text) in files {
        let p = dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&p, text.as_bytes())?;
    }
    for (rel, b64) in files_b64 {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("bad base64 for {rel}: {e}"),
                )
            })?;
        let p = dir.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&p, &raw)?;
    }
    ensure_readable_tree(dir);
    Ok(())
}

/// Snapshot of `(relative_path -> (size, sha256_bytes))` used to compute O(changed) diffs on
/// platforms/environments without kernel OverlayFS (`macOS` or rootless Linux containers).
fn snapshot_dir_hashes(root: &Path) -> io::Result<BTreeMap<String, Vec<u8>>> {
    let mut out = BTreeMap::new();
    snapshot_walk(root, root, &mut out)?;
    Ok(out)
}

fn snapshot_walk(base: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) -> io::Result<()> {
    for ent in fs::read_dir(cur)? {
        let ent = ent?;
        let p = ent.path();
        let meta = fs::symlink_metadata(&p)?;
        let rel = p
            .strip_prefix(base)
            .map_err(|e| io::Error::other(e.to_string()))?
            .to_string_lossy()
            .replace('\\', "/");
        if meta.file_type().is_dir() {
            snapshot_walk(base, &p, out)?;
        } else if meta.file_type().is_file() {
            let bytes = fs::read(&p)?;
            let dig = ring::digest::digest(&ring::digest::SHA256, &bytes);
            out.insert(rel, dig.as_ref().to_vec());
        }
    }
    Ok(())
}

fn diff_against_snapshot(
    root: &Path,
    before: &BTreeMap<String, Vec<u8>>,
) -> io::Result<(BTreeMap<String, String>, Vec<String>)> {
    let after = snapshot_dir_hashes(root)?;
    let mut changed = BTreeMap::new();
    let mut deleted = Vec::new();
    let mut total_bytes = 0usize;
    for (rel, dig) in &after {
        if before.get(rel) != Some(dig) {
            let bytes = fs::read(root.join(rel))?;
            if total_bytes.saturating_add(bytes.len()) <= MAX_DIFF_TOTAL_BYTES {
                total_bytes += bytes.len();
                changed.insert(
                    rel.clone(),
                    base64::engine::general_purpose::STANDARD.encode(&bytes),
                );
            }
        }
    }
    for rel in before.keys() {
        if !after.contains_key(rel) {
            deleted.push(rel.clone());
        }
    }
    Ok((changed, deleted))
}

#[cfg(target_os = "linux")]
fn collect_overlay_upper_diff(upper: &Path) -> io::Result<(BTreeMap<String, String>, Vec<String>)> {
    use std::os::unix::fs::MetadataExt;
    let mut changed = BTreeMap::new();
    let mut deleted = Vec::new();
    let mut total_bytes = 0usize;
    fn walk(
        base: &Path,
        cur: &Path,
        changed: &mut BTreeMap<String, String>,
        deleted: &mut Vec<String>,
        total_bytes: &mut usize,
    ) -> io::Result<()> {
        for ent in fs::read_dir(cur)? {
            let ent = ent?;
            let p = ent.path();
            let meta = fs::symlink_metadata(&p)?;
            let rel = p
                .strip_prefix(base)
                .map_err(|e| io::Error::other(e.to_string()))?
                .to_string_lossy()
                .replace('\\', "/");
            // OverlayFS represents deleted lowerdir entries as 0/0 character device whiteouts.
            let mode_type = meta.mode() & libc::S_IFMT;
            if mode_type == libc::S_IFCHR && meta.rdev() == 0 {
                deleted.push(rel);
            } else if meta.file_type().is_dir() {
                walk(base, &p, changed, deleted, total_bytes)?;
            } else if meta.file_type().is_file() {
                let bytes = fs::read(&p)?;
                if total_bytes.saturating_add(bytes.len()) <= MAX_DIFF_TOTAL_BYTES {
                    *total_bytes += bytes.len();
                    changed.insert(
                        rel,
                        base64::engine::general_purpose::STANDARD.encode(&bytes),
                    );
                }
            }
        }
        Ok(())
    }
    walk(upper, upper, &mut changed, &mut deleted, &mut total_bytes)?;
    deleted.sort();
    Ok((changed, deleted))
}

// ── Linux Cgroup v2 + OverlayFS Mount Helpers ────────────────────────────────

#[cfg(target_os = "linux")]
struct LinuxCgroup {
    dir: PathBuf,
}

#[cfg(target_os = "linux")]
impl LinuxCgroup {
    fn try_create(id: &str, limits: &ResolvedSandboxLimits) -> Option<Self> {
        let root = Path::new("/sys/fs/cgroup");
        if !root.join("cgroup.controllers").is_file() {
            return None;
        }
        let parent = root.join("alakir-sandboxes");
        let _ = fs::create_dir_all(&parent);
        let _ = fs::write(parent.join("cgroup.subtree_control"), "+memory +cpu +pids");
        let dir = parent.join(id);
        fs::create_dir_all(&dir).ok()?;
        let mem_bytes = limits.memory_mb.saturating_mul(1024 * 1024);
        let _ = fs::write(dir.join("memory.max"), mem_bytes.to_string());
        let cpu_quota = (limits.cpu_millicores as u64).saturating_mul(100);
        let _ = fs::write(dir.join("cpu.max"), format!("{cpu_quota} 100000"));
        let _ = fs::write(dir.join("pids.max"), "256");
        Some(Self { dir })
    }

    fn kill_and_cleanup(&self) {
        let _ = fs::write(self.dir.join("cgroup.kill"), "1");
        let _ = fs::remove_dir(&self.dir);
    }
}

#[cfg(target_os = "linux")]
impl Drop for LinuxCgroup {
    fn drop(&mut self) {
        self.kill_and_cleanup();
    }
}

#[cfg(target_os = "linux")]
struct OverlayMount {
    merged: PathBuf,
    upper: PathBuf,
    mounted_tmpfs: bool,
    mounted_overlay: bool,
}

#[cfg(target_os = "linux")]
const SANDBOX_NOBODY_ID: u32 = 65534;

#[cfg(target_os = "linux")]
fn chown_path_nobody(path: &Path) {
    use std::ffi::CString;
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    if let Ok(c) = CString::new(path.to_string_lossy().as_bytes()) {
        unsafe {
            libc::lchown(c.as_ptr(), SANDBOX_NOBODY_ID, SANDBOX_NOBODY_ID);
        }
    }
}

#[cfg(target_os = "linux")]
fn chown_tree_nobody(root: &Path) {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    chown_path_nobody(root);
    if let Ok(entries) = fs::read_dir(root) {
        for ent in entries.flatten() {
            let p = ent.path();
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if meta.file_type().is_dir() {
                    chown_tree_nobody(&p);
                } else {
                    chown_path_nobody(&p);
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl OverlayMount {
    fn try_mount(
        run_dir: &Path,
        lower_dirs: &[PathBuf],
        files: &BTreeMap<String, String>,
        files_b64: &BTreeMap<String, String>,
        disk_mb: u64,
    ) -> Option<Self> {
        use std::ffi::CString;
        let lower_base = run_dir.join("lower_base");
        let scratch = run_dir.join("scratch");
        let merged = run_dir.join("merged");
        fs::create_dir_all(&lower_base).ok()?;
        fs::create_dir_all(&scratch).ok()?;
        fs::create_dir_all(&merged).ok()?;
        let _ = fs::set_permissions(&merged, fs::Permissions::from_mode(0o755));
        // Materialize inline input files into the topmost read-only lowerdir (`lower_base`) so
        // `upper` starts completely empty, unmodified inline files stay out of diffs, and deleting
        // an inline file produces a clean OverlayFS whiteout in `upper`.
        materialize_inline_files(&lower_base, files, files_b64).ok()?;
        let _ = fs::set_permissions(&lower_base, fs::Permissions::from_mode(0o755));

        // Mount bounded tmpfs for upper + workdir if permitted.
        let mut mounted_tmpfs = false;
        let scratch_c = CString::new(scratch.to_string_lossy().as_bytes()).ok()?;
        let tmpfs_opts = CString::new(format!("size={}m,mode=0755", disk_mb.max(16))).ok()?;
        let tmpfs_type = CString::new("tmpfs").ok()?;
        let tmpfs_src = CString::new("alakir-sb-tmpfs").ok()?;
        let rc = unsafe {
            libc::mount(
                tmpfs_src.as_ptr(),
                scratch_c.as_ptr(),
                tmpfs_type.as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV,
                tmpfs_opts.as_ptr() as *const libc::c_void,
            )
        };
        if rc == 0 {
            mounted_tmpfs = true;
        }

        let upper = scratch.join("upper");
        let work = scratch.join("work");
        fs::create_dir_all(&upper).ok()?;
        fs::create_dir_all(&work).ok()?;
        chown_path_nobody(&upper);
        let _ = fs::set_permissions(&upper, fs::Permissions::from_mode(0o755));

        // OverlayFS lowerdir order is top-to-bottom: inline `lower_base` has highest precedence,
        // followed by requested CAS layers in reverse order (last requested layer wins).
        let mut lowers: Vec<String> = Vec::with_capacity(lower_dirs.len() + 1);
        lowers.push(lower_base.to_string_lossy().into_owned());
        for p in lower_dirs.iter().rev() {
            lowers.push(p.to_string_lossy().into_owned());
        }
        let opts = format!(
            "lowerdir={},upperdir={},workdir={}",
            lowers.join(":"),
            upper.display(),
            work.display()
        );
        let ovl_src = CString::new("overlay").ok()?;
        let ovl_type = CString::new("overlay").ok()?;
        let merged_c = CString::new(merged.to_string_lossy().as_bytes()).ok()?;
        let opts_c = CString::new(opts).ok()?;
        let rc_ovl = unsafe {
            libc::mount(
                ovl_src.as_ptr(),
                merged_c.as_ptr(),
                ovl_type.as_ptr(),
                libc::MS_NOSUID | libc::MS_NODEV,
                opts_c.as_ptr() as *const libc::c_void,
            )
        };
        if rc_ovl != 0 {
            if mounted_tmpfs {
                unsafe {
                    libc::umount2(scratch_c.as_ptr(), libc::MNT_DETACH);
                }
            }
            return None;
        }
        Some(Self {
            merged,
            upper,
            mounted_tmpfs,
            mounted_overlay: true,
        })
    }
}

#[cfg(target_os = "linux")]
impl Drop for OverlayMount {
    fn drop(&mut self) {
        use std::ffi::CString;
        if self.mounted_overlay
            && let Ok(c) = CString::new(self.merged.to_string_lossy().as_bytes())
        {
            unsafe {
                libc::umount2(c.as_ptr(), libc::MNT_DETACH);
            }
        }
        if self.mounted_tmpfs
            && let Some(parent) = self.upper.parent()
            && let Ok(c) = CString::new(parent.to_string_lossy().as_bytes())
        {
            unsafe {
                libc::umount2(c.as_ptr(), libc::MNT_DETACH);
            }
        }
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for ent in fs::read_dir(src)? {
        let ent = ent?;
        let from = ent.path();
        let to = dst.join(ent.file_name());
        let meta = fs::symlink_metadata(&from)?;
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&from)?;
            let _ = fs::remove_file(&to);
            std::os::unix::fs::symlink(target, &to)?;
        } else if meta.file_type().is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else if meta.file_type().is_file() {
            fs::copy(&from, &to)?;
            let _ = fs::set_permissions(&to, meta.permissions());
        }
    }
    Ok(())
}

// ── Live Preview Session Handle ──────────────────────────────────────────────

struct LiveSession {
    child: Child,
    run_dir: PathBuf,
    dial: SessionDial,
    _pins: Vec<LayerPin>,
    _egress_proxy: Option<EgressProxyGuard>,
    _egress_bridge: Option<tokio::task::JoinHandle<()>>,
    _pg_fwd: Option<UnixTcpForwarder>,
    #[cfg(target_os = "linux")]
    _overlay: Option<OverlayMount>,
    #[cfg(target_os = "linux")]
    _cgroup: Option<LinuxCgroup>,
}

#[derive(Clone)]
enum SessionDial {
    Unix(PathBuf),
    Tcp(u16),
}

impl Drop for LiveSession {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(pid) = self.child.id() {
            unsafe {
                libc::kill(-(pid as i32), libc::SIGKILL);
            }
        }
        let _ = self.child.start_kill();
        if let Some(t) = &self._egress_bridge {
            t.abort();
        }
        #[cfg(target_os = "linux")]
        if let Some(cg) = &self._cgroup {
            cg.kill_and_cleanup();
        }
        let _ = fs::remove_dir_all(&self.run_dir);
    }
}

// ── Main Ephemeral Sandbox Engine ────────────────────────────────────────────

/// Resolver callback used to look up a node's local Mini-Neon pgwire socket + DB password.
pub type DbEndpointResolver = Arc<
    dyn Fn(
            DbName,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Option<(SocketAddr, Option<String>)>> + Send>,
        > + Send
        + Sync,
>;

const MAX_RECENT_EXECS: usize = 64;

#[derive(Debug, Clone)]
struct SessionDetail {
    cmd: Vec<String>,
    started_at_ms: u64,
    db: Option<String>,
    egress: Vec<String>,
}

#[derive(Debug, Clone)]
struct RecentExecEntry {
    id: String,
    alloc_id: AllocId,
    cmd: Vec<String>,
    exit_code: i32,
    timed_out: bool,
    duration_ms: u64,
    layer_digest: Option<CasDigest>,
    db: Option<String>,
    connects: Vec<String>,
    started_at_ms: u64,
    finished_at_ms: u64,
}

pub struct SandboxEngine {
    runs_dir: PathBuf,
    cas: Arc<CasStore>,
    layers: Arc<LayerCache>,
    pool: Arc<Mutex<SandboxPoolState>>,
    live_sessions: Arc<tokio::sync::Mutex<HashMap<String, LiveSession>>>,
    session_details: Arc<Mutex<HashMap<String, SessionDetail>>>,
    recent_execs: Arc<Mutex<VecDeque<RecentExecEntry>>>,
    next_id: AtomicU64,
    db_resolver: Option<DbEndpointResolver>,
    /// When `false` (e.g. macOS or `--mock-runtime`), runs child directly in temp dir without Linux namespaces.
    use_linux_isolation: bool,
    /// Path to `alakir` binary when `use_linux_isolation` is enabled.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    alakir_bin: Option<PathBuf>,
}

impl SandboxEngine {
    pub fn new(
        data_dir: &Path,
        cas: Arc<CasStore>,
        db_resolver: Option<DbEndpointResolver>,
        use_linux_isolation: bool,
    ) -> Arc<Self> {
        let preferred_runs = data_dir.join("sandbox-runs");
        // macOS `sockaddr_un.sun_path` is capped at 104 bytes; fall back to a short `/tmp` dir
        // when `data_dir` is deeply nested so `egress.sock` / `pg.sock` / `preview.sock` always fit.
        let runs_dir = if preferred_runs.to_string_lossy().len() + 36 < 100 {
            preferred_runs
        } else {
            let mut nonce = [0u8; 6];
            let _ = getrandom::getrandom(&mut nonce);
            let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
            PathBuf::from(format!("/tmp/ak-sb-{hex}"))
        };
        let _ = fs::remove_dir_all(&runs_dir);
        let _ = fs::create_dir_all(&runs_dir);
        let _ = fs::set_permissions(&runs_dir, fs::Permissions::from_mode(0o755));
        let cache_bytes = std::env::var("ALAKIR_SANDBOX_CACHE_MB")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map(|mb| mb.saturating_mul(1024 * 1024))
            .unwrap_or(DEFAULT_LAYER_CACHE_BYTES);
        let layers = Arc::new(LayerCache::new(
            data_dir.join("sandbox-layers"),
            cache_bytes,
            cas.clone(),
        ));
        let alakir_bin = if cfg!(target_os = "linux") && use_linux_isolation {
            std::env::var("ALAKIR_SANDBOX_BIN")
                .ok()
                .map(PathBuf::from)
                .filter(|p| p.is_file())
                .or_else(|| {
                    std::env::current_exe().ok().filter(|p| {
                        p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n == "alakir")
                    })
                })
        } else {
            None
        };
        let effective_linux_isolation = cfg!(target_os = "linux") && alakir_bin.is_some();
        let engine = Arc::new(Self {
            runs_dir,
            cas,
            layers,
            pool: Arc::new(Mutex::new(SandboxPoolState::default())),
            live_sessions: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            session_details: Arc::new(Mutex::new(HashMap::new())),
            recent_execs: Arc::new(Mutex::new(VecDeque::new())),
            next_id: AtomicU64::new(1),
            db_resolver,
            use_linux_isolation: effective_linux_isolation,
            alakir_bin,
        });
        // Spawn periodic idle session reaper.
        let weak = Arc::downgrade(&engine);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(2));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let Some(eng) = weak.upgrade() else {
                    break;
                };
                eng.reap_idle_sessions().await;
            }
        });
        engine
    }

    pub async fn reap_idle_sessions(&self) {
        let expired = self.pool.lock().unwrap().reap_idle(now_ms());
        if expired.is_empty() {
            return;
        }
        let mut sessions = self.live_sessions.lock().await;
        let mut details = self.session_details.lock().unwrap();
        for id in expired {
            sessions.remove(&id);
            details.remove(&id);
        }
    }

    pub async fn drain_alloc(&self, alloc_id: AllocId) {
        let ids = self.pool.lock().unwrap().drain_alloc(alloc_id);
        let mut sessions = self.live_sessions.lock().await;
        let mut details = self.session_details.lock().unwrap();
        for id in ids {
            sessions.remove(&id);
            details.remove(&id);
        }
    }

    pub async fn shutdown_all(&self) {
        let mut sessions = self.live_sessions.lock().await;
        sessions.clear();
        self.session_details.lock().unwrap().clear();
        let mut pool = self.pool.lock().unwrap();
        pool.sessions.clear();
        pool.active_execs.clear();
        if self.runs_dir.starts_with("/tmp/ak-sb-") {
            let _ = fs::remove_dir_all(&self.runs_dir);
        }
    }

    /// Snapshot live sandbox pool state, active preview sessions, and recent exec history.
    pub fn snapshot(
        &self,
        node_id: NodeId,
        alloc_services: &BTreeMap<AllocId, String>,
    ) -> NodeSandboxSnapshot {
        let (node_max_concurrent, active_execs, metas) = {
            let pool = self.pool.lock().unwrap();
            let active_execs: u32 = pool.active_execs.values().copied().sum();
            let metas: Vec<SandboxSessionMeta> = pool.sessions.values().cloned().collect();
            (pool.node_max_concurrent, active_execs, metas)
        };
        let details = self.session_details.lock().unwrap().clone();
        let mut sessions: Vec<SandboxSessionInfo> = metas
            .into_iter()
            .map(|m| {
                let d = details.get(&m.id);
                SandboxSessionInfo {
                    id: m.id,
                    node_id,
                    alloc_id: m.alloc_id,
                    service: alloc_services.get(&m.alloc_id).cloned(),
                    port: m.port,
                    cmd: d.map(|x| x.cmd.clone()).unwrap_or_default(),
                    started_at_ms: d.map(|x| x.started_at_ms).unwrap_or(m.last_used_ms),
                    last_used_ms: m.last_used_ms,
                    idle_timeout_ms: m.idle_timeout_ms,
                    db: d.and_then(|x| x.db.clone()),
                    egress: d.map(|x| x.egress.clone()).unwrap_or_default(),
                }
            })
            .collect();
        sessions.sort_by(|a, b| {
            b.last_used_ms
                .cmp(&a.last_used_ms)
                .then_with(|| a.id.cmp(&b.id))
        });

        let recent_execs: Vec<SandboxExecSummary> = self
            .recent_execs
            .lock()
            .unwrap()
            .iter()
            .map(|e| SandboxExecSummary {
                id: e.id.clone(),
                node_id,
                alloc_id: e.alloc_id,
                service: alloc_services.get(&e.alloc_id).cloned(),
                cmd: e.cmd.clone(),
                exit_code: e.exit_code,
                timed_out: e.timed_out,
                duration_ms: e.duration_ms,
                layer_digest: e.layer_digest.clone(),
                db: e.db.clone(),
                connects: e.connects.clone(),
                started_at_ms: e.started_at_ms,
                finished_at_ms: e.finished_at_ms,
            })
            .collect();

        NodeSandboxSnapshot {
            node_id,
            linux_isolation: self.use_linux_isolation,
            node_max_concurrent,
            active_execs,
            layer_cache: self.layers.usage(),
            sessions,
            recent_execs,
        }
    }

    /// Operator-initiated stop of any live preview sandbox session on this node.
    pub async fn stop_operator(&self, id: &str) -> Result<(), (u16, String)> {
        let removed = {
            let mut pool = self.pool.lock().unwrap();
            pool.sessions.remove(id).is_some()
        };
        if !removed {
            return Err((404, format!("sandbox session '{id}' not found")));
        }
        self.session_details.lock().unwrap().remove(id);
        self.live_sessions.lock().await.remove(id);
        Ok(())
    }

    fn alloc_sandbox_id(&self, prefix: &str) -> String {
        let n = self.next_id.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}-{}-{n}", std::process::id())
    }

    /// Execute a one-shot ephemeral sandbox (`POST /v1/sandbox/exec`).
    pub async fn exec(
        &self,
        alloc_id: AllocId,
        caps: Option<&Capabilities>,
        req: SandboxExecRequest,
    ) -> Result<SandboxExecResponse, (u16, String)> {
        let limits = validate_exec_request(&req, caps).map_err(|e| (403, e))?;
        let alloc_max = caps
            .and_then(|c| c.sandbox.as_ref())
            .map_or(1, |s| s.max_concurrent);

        self.pool
            .lock()
            .unwrap()
            .try_acquire_exec(alloc_id, alloc_max)
            .map_err(|e| (429, e))?;
        struct ExecSlotGuard {
            pool: Arc<Mutex<SandboxPoolState>>,
            alloc_id: AllocId,
        }
        impl Drop for ExecSlotGuard {
            fn drop(&mut self) {
                self.pool.lock().unwrap().release_exec(self.alloc_id);
            }
        }
        let _slot = ExecSlotGuard {
            pool: self.pool.clone(),
            alloc_id,
        };

        let t_total = Instant::now();
        let started_at_ms = now_ms();
        let sb_id = self.alloc_sandbox_id("sbx");
        let run_dir = self.runs_dir.join(&sb_id);
        fs::create_dir_all(&run_dir).map_err(|e| (500, format!("create run_dir: {e}")))?;
        struct DirCleanup(PathBuf);
        impl Drop for DirCleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _dir_cleanup = DirCleanup(run_dir.clone());

        // 1. Fetch & pin requested read-only CAS layers.
        let mut pins = Vec::with_capacity(req.layers.len());
        for d in &req.layers {
            let pin = self
                .layers
                .acquire(d)
                .await
                .map_err(|e| (404, format!("acquire sandbox layer {d}: {e}")))?;
            pins.push(pin);
        }
        let layer_paths: Vec<PathBuf> = pins.iter().map(|p| p.path.clone()).collect();

        // 2. Prepare OverlayFS (Linux) or copy-in fallback workspace.
        let tmp_dir = run_dir.join("tmp");
        fs::create_dir_all(&tmp_dir).map_err(|e| (500, format!("create tmp_dir: {e}")))?;
        let _ = fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o777));
        #[cfg(target_os = "linux")]
        chown_path_nobody(&tmp_dir);

        #[cfg(target_os = "linux")]
        let overlay = if self.use_linux_isolation {
            OverlayMount::try_mount(
                &run_dir,
                &layer_paths,
                &req.files,
                &req.files_b64,
                limits.disk_mb,
            )
        } else {
            None
        };
        #[cfg(target_os = "linux")]
        let using_overlay = overlay.is_some();
        #[cfg(not(target_os = "linux"))]
        let using_overlay = false;

        let work_dir = {
            #[cfg(target_os = "linux")]
            {
                if let Some(ref ovl) = overlay {
                    ovl.merged.clone()
                } else {
                    let w = run_dir.join("work");
                    fs::create_dir_all(&w).map_err(|e| (500, format!("create work_dir: {e}")))?;
                    for lp in &layer_paths {
                        copy_dir_recursive(lp, &w)
                            .map_err(|e| (500, format!("copy layer into work_dir: {e}")))?;
                    }
                    materialize_inline_files(&w, &req.files, &req.files_b64)
                        .map_err(|e| (400, format!("materialize files: {e}")))?;
                    chown_tree_nobody(&w);
                    w
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let w = run_dir.join("work");
                fs::create_dir_all(&w).map_err(|e| (500, format!("create work_dir: {e}")))?;
                for lp in &layer_paths {
                    copy_dir_recursive(lp, &w)
                        .map_err(|e| (500, format!("copy layer into work_dir: {e}")))?;
                }
                materialize_inline_files(&w, &req.files, &req.files_b64)
                    .map_err(|e| (400, format!("materialize files: {e}")))?;
                w
            }
        };

        let baseline_snapshot = if !using_overlay {
            Some(
                snapshot_dir_hashes(&work_dir)
                    .map_err(|e| (500, format!("snapshot baseline: {e}")))?,
            )
        } else {
            None
        };

        // 3. Optional Unix-socket egress proxy & Mini-Neon branch forwarder.
        let egress_sock = if !limits.allowed_egress.is_empty() {
            let p = run_dir.join("egress.sock");
            Some((
                p.clone(),
                EgressProxyGuard::spawn(&p, limits.allowed_egress.clone())
                    .map_err(|e| (500, format!("spawn egress proxy: {e}")))?,
            ))
        } else {
            None
        };
        let direct_egress_bridge = if !self.use_linux_isolation {
            if let Some((ref sock, _)) = egress_sock {
                let (port, task) = spawn_tcp_to_unix_bridge_handle(sock.clone())
                    .await
                    .map_err(|e| (500, format!("spawn direct egress bridge: {e}")))?;
                Some((format!("http://127.0.0.1:{port}"), task))
            } else {
                None
            }
        } else {
            None
        };

        let (pg_sock, pg_db_path, pg_password, _pg_fwd, direct_pg_url) =
            self.setup_db_forwarder(&run_dir, req.db.as_ref()).await?;

        #[cfg(target_os = "linux")]
        let cgroup = if self.use_linux_isolation {
            LinuxCgroup::try_create(&sb_id, &limits)
        } else {
            None
        };

        let setup_ms = t_total.elapsed().as_millis() as u64;
        let t_exec = Instant::now();

        // 4. Spawn isolated process (`alakir _sandbox-init` on Linux, or direct child on macOS/mock).
        let mut child = self.spawn_sandbox_process(
            &run_dir,
            &work_dir,
            &tmp_dir,
            &req.cmd,
            &req.env,
            req.store_path.as_ref().map(|s| s.0.clone()),
            egress_sock.as_ref().map(|(p, _)| p.clone()),
            direct_egress_bridge.as_ref().map(|(u, _)| u.clone()),
            pg_sock,
            pg_db_path,
            pg_password,
            direct_pg_url,
            None,
            None,
            #[cfg(target_os = "linux")]
            cgroup.as_ref().map(|c| c.dir.clone()),
        )?;

        let mut stdout_pipe = child.stdout.take();
        let mut stderr_pipe = child.stderr.take();
        let stdout_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            if let Some(mut p) = stdout_pipe.take() {
                let mut limited = (&mut p).take(MAX_OUTPUT_BYTES as u64);
                let _ = limited.read_to_end(&mut buf).await;
            }
            buf
        });
        let stderr_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            if let Some(mut p) = stderr_pipe.take() {
                let mut limited = (&mut p).take(MAX_OUTPUT_BYTES as u64);
                let _ = limited.read_to_end(&mut buf).await;
            }
            buf
        });

        let timeout = Duration::from_millis(limits.timeout_ms);
        let (exit_code, timed_out) = match tokio::time::timeout(timeout, child.wait()).await {
            Ok(Ok(status)) => (status.code().unwrap_or(-1), false),
            Ok(Err(e)) => return Err((500, format!("wait sandbox child: {e}"))),
            Err(_) => {
                // Kill the entire process group first so grandchildren (e.g. `sh -c "sleep 10"`)
                // cannot outlive `_sandbox-init` or keep stdout/stderr pipes open when cgroup v2 is unavailable.
                #[cfg(target_os = "linux")]
                if let Some(pid) = child.id() {
                    unsafe {
                        libc::kill(-(pid as i32), libc::SIGKILL);
                    }
                }
                let _ = child.kill().await;
                #[cfg(target_os = "linux")]
                if let Some(ref cg) = cgroup {
                    cg.kill_and_cleanup();
                }
                (-1, true)
            }
        };
        let exec_ms = t_exec.elapsed().as_millis() as u64;
        let (stdout, stderr) = if timed_out {
            let so = tokio::time::timeout(Duration::from_millis(200), stdout_task)
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default();
            let se = tokio::time::timeout(Duration::from_millis(200), stderr_task)
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_default();
            (so, se)
        } else {
            (
                stdout_task.await.unwrap_or_default(),
                stderr_task.await.unwrap_or_default(),
            )
        };

        // 5. Compute file diffs & optionally capture CAS layer.
        let t_diff = Instant::now();
        let (diff_files_b64, deleted_paths) = {
            #[cfg(target_os = "linux")]
            {
                if let Some(ref ovl) = overlay {
                    collect_overlay_upper_diff(&ovl.upper)
                        .map_err(|e| (500, format!("collect overlay diff: {e}")))?
                } else {
                    diff_against_snapshot(&work_dir, baseline_snapshot.as_ref().unwrap())
                        .map_err(|e| (500, format!("diff sandbox work_dir: {e}")))?
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                diff_against_snapshot(&work_dir, baseline_snapshot.as_ref().unwrap())
                    .map_err(|e| (500, format!("diff sandbox work_dir: {e}")))?
            }
        };

        let layer_digest = if req.capture_layer && !timed_out && exit_code == 0 {
            let pack_src = {
                #[cfg(target_os = "linux")]
                {
                    overlay
                        .as_ref()
                        .map(|o| o.upper.clone())
                        .unwrap_or_else(|| work_dir.clone())
                }
                #[cfg(not(target_os = "linux"))]
                {
                    work_dir.clone()
                }
            };
            let packed = tokio::task::spawn_blocking(move || pack_dir_to_layer(&pack_src))
                .await
                .map_err(|e| (500, format!("pack layer join: {e}")))?
                .map_err(|e| (500, format!("pack layer: {e}")))?;
            let digest = self
                .cas
                .put(&packed)
                .await
                .map_err(|e| (500, format!("store captured layer in CAS: {e}")))?;
            Some(digest)
        } else {
            None
        };

        if let Some((_, task)) = direct_egress_bridge {
            task.abort();
        }
        let connects = egress_sock
            .as_ref()
            .map(|(_, g)| g.take_log())
            .unwrap_or_default();
        let diff_ms = t_diff.elapsed().as_millis() as u64;
        let total_ms = t_total.elapsed().as_millis() as u64;
        let finished_at_ms = now_ms();
        {
            let mut rec = self.recent_execs.lock().unwrap();
            rec.push_front(RecentExecEntry {
                id: sb_id,
                alloc_id,
                cmd: req.cmd.clone(),
                exit_code,
                timed_out,
                duration_ms: total_ms,
                layer_digest: layer_digest.clone(),
                db: req
                    .db
                    .as_ref()
                    .map(|d| format!("{}/{}", d.db.0, d.branch.0)),
                connects: connects.clone(),
                started_at_ms,
                finished_at_ms,
            });
            while rec.len() > MAX_RECENT_EXECS {
                rec.pop_back();
            }
        }

        Ok(SandboxExecResponse {
            exit_code,
            timed_out,
            stdout_b64: base64::engine::general_purpose::STANDARD.encode(&stdout),
            stderr_b64: base64::engine::general_purpose::STANDARD.encode(&stderr),
            diff_files_b64,
            deleted_paths,
            layer_digest,
            connects,
            timings: SandboxTimings {
                setup_ms,
                exec_ms,
                diff_ms,
                total_ms,
            },
        })
    }

    /// Start an idle-reaped HTTP preview sandbox (`POST /v1/sandbox/start`).
    pub async fn start(
        &self,
        alloc_id: AllocId,
        caps: Option<&Capabilities>,
        req: SandboxStartRequest,
    ) -> Result<SandboxStartResponse, (u16, String)> {
        let limits = validate_start_request(&req, caps).map_err(|e| (403, e))?;
        let alloc_max = caps
            .and_then(|c| c.sandbox.as_ref())
            .map_or(1, |s| s.max_concurrent);

        let sb_id = self.alloc_sandbox_id("sbp");
        let started_at_ms = now_ms();
        let meta = SandboxSessionMeta {
            id: sb_id.clone(),
            alloc_id,
            port: req.port,
            last_used_ms: started_at_ms,
            idle_timeout_ms: limits.timeout_ms,
        };
        self.pool
            .lock()
            .unwrap()
            .try_register_session(meta, alloc_max)
            .map_err(|e| (429, e))?;

        let t0 = Instant::now();
        let run_dir = self.runs_dir.join(&sb_id);
        let res: Result<LiveSession, (u16, String)> = async {
            fs::create_dir_all(&run_dir).map_err(|e| (500, format!("create run_dir: {e}")))?;
            let mut pins = Vec::with_capacity(req.layers.len());
            for d in &req.layers {
                let pin = self
                    .layers
                    .acquire(d)
                    .await
                    .map_err(|e| (404, format!("acquire sandbox layer {d}: {e}")))?;
                pins.push(pin);
            }
            let layer_paths: Vec<PathBuf> = pins.iter().map(|p| p.path.clone()).collect();
            let tmp_dir = run_dir.join("tmp");
            fs::create_dir_all(&tmp_dir).map_err(|e| (500, format!("create tmp_dir: {e}")))?;
            let _ = fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o755));
            let _ = fs::set_permissions(&tmp_dir, fs::Permissions::from_mode(0o777));
            #[cfg(target_os = "linux")]
            chown_path_nobody(&tmp_dir);

            #[cfg(target_os = "linux")]
            let overlay = if self.use_linux_isolation {
                OverlayMount::try_mount(
                    &run_dir,
                    &layer_paths,
                    &req.files,
                    &req.files_b64,
                    limits.disk_mb,
                )
            } else {
                None
            };
            let work_dir = {
                #[cfg(target_os = "linux")]
                {
                    if let Some(ref ovl) = overlay {
                        ovl.merged.clone()
                    } else {
                        let w = run_dir.join("work");
                        fs::create_dir_all(&w)
                            .map_err(|e| (500, format!("create work_dir: {e}")))?;
                        for lp in &layer_paths {
                            copy_dir_recursive(lp, &w)
                                .map_err(|e| (500, format!("copy layer: {e}")))?;
                        }
                        materialize_inline_files(&w, &req.files, &req.files_b64)
                            .map_err(|e| (400, format!("materialize files: {e}")))?;
                        chown_tree_nobody(&w);
                        w
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let w = run_dir.join("work");
                    fs::create_dir_all(&w).map_err(|e| (500, format!("create work_dir: {e}")))?;
                    for lp in &layer_paths {
                        copy_dir_recursive(lp, &w)
                            .map_err(|e| (500, format!("copy layer: {e}")))?;
                    }
                    materialize_inline_files(&w, &req.files, &req.files_b64)
                        .map_err(|e| (400, format!("materialize files: {e}")))?;
                    w
                }
            };

            let egress_proxy = if !limits.allowed_egress.is_empty() {
                let p = run_dir.join("egress.sock");
                Some((
                    p.clone(),
                    EgressProxyGuard::spawn(&p, limits.allowed_egress.clone())
                        .map_err(|e| (500, format!("spawn egress proxy: {e}")))?,
                ))
            } else {
                None
            };
            let direct_egress_bridge = if !self.use_linux_isolation {
                if let Some((ref sock, _)) = egress_proxy {
                    let (port, task) = spawn_tcp_to_unix_bridge_handle(sock.clone())
                        .await
                        .map_err(|e| (500, format!("spawn direct egress bridge: {e}")))?;
                    Some((format!("http://127.0.0.1:{port}"), task))
                } else {
                    None
                }
            } else {
                None
            };
            let (pg_sock, pg_db_path, pg_password, pg_fwd, direct_pg_url) =
                self.setup_db_forwarder(&run_dir, req.db.as_ref()).await?;

            #[cfg(target_os = "linux")]
            let cgroup = if self.use_linux_isolation {
                LinuxCgroup::try_create(&sb_id, &limits)
            } else {
                None
            };

            let (preview_sock, dial) = if self.use_linux_isolation {
                let p = run_dir.join("preview.sock");
                (Some(p.clone()), SessionDial::Unix(p))
            } else {
                (None, SessionDial::Tcp(req.port))
            };

            let mut child = self.spawn_sandbox_process(
                &run_dir,
                &work_dir,
                &tmp_dir,
                &req.cmd,
                &req.env,
                req.store_path.as_ref().map(|s| s.0.clone()),
                egress_proxy.as_ref().map(|(p, _)| p.clone()),
                direct_egress_bridge.as_ref().map(|(u, _)| u.clone()),
                pg_sock,
                pg_db_path,
                pg_password,
                direct_pg_url,
                preview_sock,
                Some(req.port),
                #[cfg(target_os = "linux")]
                cgroup.as_ref().map(|c| c.dir.clone()),
            )?;

            // Wait until the preview app accepts connections on its port (or exits early).
            let deadline = Instant::now() + START_READY_TIMEOUT;
            loop {
                if let Ok(Some(st)) = child.try_wait() {
                    return Err((
                        422,
                        format!("sandbox preview exited early with status {st}"),
                    ));
                }
                let ready = match &dial {
                    SessionDial::Tcp(port) => {
                        TcpStream::connect(("127.0.0.1", *port)).await.is_ok()
                    }
                    SessionDial::Unix(p) => UnixStream::connect(p).await.is_ok(),
                };
                if ready {
                    break;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill().await;
                    return Err((504, "sandbox preview did not become ready in time".into()));
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }

            Ok(LiveSession {
                child,
                run_dir: run_dir.clone(),
                dial,
                _pins: pins,
                _egress_proxy: egress_proxy.map(|(_, g)| g),
                _egress_bridge: direct_egress_bridge.map(|(_, t)| t),
                _pg_fwd: pg_fwd,
                #[cfg(target_os = "linux")]
                _overlay: overlay,
                #[cfg(target_os = "linux")]
                _cgroup: cgroup,
            })
        }
        .await;

        match res {
            Ok(session) => {
                self.session_details.lock().unwrap().insert(
                    sb_id.clone(),
                    SessionDetail {
                        cmd: req.cmd.clone(),
                        started_at_ms,
                        db: req
                            .db
                            .as_ref()
                            .map(|d| format!("{}/{}", d.db.0, d.branch.0)),
                        egress: req.egress.clone(),
                    },
                );
                self.live_sessions
                    .lock()
                    .await
                    .insert(sb_id.clone(), session);
                Ok(SandboxStartResponse {
                    id: sb_id,
                    ready_ms: t0.elapsed().as_millis() as u64,
                })
            }
            Err(e) => {
                self.pool.lock().unwrap().remove_session(&sb_id, alloc_id);
                let _ = fs::remove_dir_all(&run_dir);
                Err(e)
            }
        }
    }

    /// Stop a preview sandbox owned by `alloc_id` (`DELETE /v1/sandbox/<id>`).
    pub async fn stop(&self, alloc_id: AllocId, id: &str) -> Result<(), (u16, String)> {
        if self
            .pool
            .lock()
            .unwrap()
            .remove_session(id, alloc_id)
            .is_none()
        {
            return Err((404, format!("sandbox session '{id}' not found")));
        }
        self.session_details.lock().unwrap().remove(id);
        self.live_sessions.lock().await.remove(id);
        Ok(())
    }

    /// Proxy an HTTP request into a live preview sandbox (`ANY /v1/sandbox/<id>/http/<*rest>`).
    pub async fn proxy_http(
        &self,
        alloc_id: AllocId,
        id: &str,
        sub_path: &str,
        req: &HttpRequest,
    ) -> HttpResponse {
        if self
            .pool
            .lock()
            .unwrap()
            .touch_session(id, alloc_id, now_ms())
            .is_none()
        {
            return HttpResponse::error(404, format!("sandbox session '{id}' not found"));
        }
        let dial = {
            let mut sessions = self.live_sessions.lock().await;
            let Some(sess) = sessions.get_mut(id) else {
                return HttpResponse::error(404, format!("sandbox session '{id}' not found"));
            };
            if sess.child.try_wait().ok().flatten().is_some() {
                sessions.remove(id);
                self.pool.lock().unwrap().remove_session(id, alloc_id);
                return HttpResponse::error(502, "sandbox preview process exited");
            }
            sess.dial.clone()
        };

        let uri = if sub_path.starts_with('/') {
            sub_path.to_string()
        } else {
            format!("/{sub_path}")
        };
        let mut builder = hyper::Request::builder()
            .method(req.method.as_str())
            .uri(&uri)
            .header("host", "127.0.0.1");
        for (k, v) in &req.headers {
            let kl = k.to_ascii_lowercase();
            if matches!(
                kl.as_str(),
                "host" | "connection" | "transfer-encoding" | "upgrade" | "content-length"
            ) {
                continue;
            }
            if let (Ok(hn), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                builder = builder.header(hn, hv);
            }
        }
        let Ok(hreq) = builder.body(Full::new(Bytes::from(req.body.clone()))) else {
            return HttpResponse::error(400, "invalid sandbox proxy request");
        };

        let res = match dial {
            SessionDial::Tcp(port) => match TcpStream::connect(("127.0.0.1", port)).await {
                Ok(s) => send_http1_over(s, hreq).await,
                Err(e) => Err(io::Error::other(e)),
            },
            SessionDial::Unix(p) => match UnixStream::connect(&p).await {
                Ok(s) => send_http1_over(s, hreq).await,
                Err(e) => Err(io::Error::other(e)),
            },
        };
        match res {
            Ok(resp) => resp,
            Err(e) => HttpResponse::error(502, format!("sandbox proxy error: {e}")),
        }
    }

    async fn setup_db_forwarder(
        &self,
        run_dir: &Path,
        db: Option<&alakir_core::sandbox::SandboxDbAttach>,
    ) -> Result<
        (
            Option<PathBuf>,
            Option<String>,
            Option<String>,
            Option<UnixTcpForwarder>,
            Option<String>,
        ),
        (u16, String),
    > {
        let Some(att) = db else {
            return Ok((None, None, None, None, None));
        };
        let Some(resolver) = &self.db_resolver else {
            return Err((503, "database attachment not available on this node".into()));
        };
        let Some((pg_addr, password)) = resolver(att.db.clone()).await else {
            return Err((
                404,
                format!("database '{}' pgwire listener not ready", att.db.0),
            ));
        };
        let db_path = if att.branch.0 == "main" {
            att.db.0.clone()
        } else {
            format!("{}/{}", att.db.0, att.branch.0)
        };
        if self.use_linux_isolation {
            let sock = run_dir.join("pg.sock");
            let fwd = UnixTcpForwarder::spawn(&sock, pg_addr)
                .map_err(|e| (500, format!("spawn pg forwarder: {e}")))?;
            Ok((Some(sock), Some(db_path), password, Some(fwd), None))
        } else {
            let auth = match &password {
                Some(pw) if !pw.is_empty() => format!("postgres:{pw}@"),
                _ => "postgres@".to_string(),
            };
            let url = format!(
                "postgresql://{auth}127.0.0.1:{}/{db_path}?sslmode=disable",
                pg_addr.port()
            );
            Ok((None, None, None, None, Some(url)))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_sandbox_process(
        &self,
        run_dir: &Path,
        work_dir: &Path,
        tmp_dir: &Path,
        cmd: &[String],
        env: &BTreeMap<String, String>,
        store_path: Option<String>,
        egress_sock: Option<PathBuf>,
        direct_egress_url: Option<String>,
        pg_sock: Option<PathBuf>,
        pg_db_path: Option<String>,
        pg_password: Option<String>,
        direct_pg_url: Option<String>,
        preview_sock: Option<PathBuf>,
        preview_port: Option<u16>,
        #[cfg(target_os = "linux")] cgroup_dir: Option<PathBuf>,
    ) -> Result<Child, (u16, String)> {
        if self.use_linux_isolation {
            #[cfg(target_os = "linux")]
            {
                let cfg = SandboxInitConfig {
                    work_dir: work_dir.to_path_buf(),
                    tmp_dir: tmp_dir.to_path_buf(),
                    cmd: cmd.to_vec(),
                    env: env.clone(),
                    store_path,
                    isolate_net: true,
                    egress_sock,
                    pg_sock,
                    pg_db_path,
                    pg_password,
                    preview_sock,
                    preview_port,
                    cgroup_dir,
                };
                let cfg_path = run_dir.join("init.json");
                let cfg_bytes = serde_json::to_vec(&cfg)
                    .map_err(|e| (500, format!("encode init config: {e}")))?;
                fs::write(&cfg_path, cfg_bytes)
                    .map_err(|e| (500, format!("write init config: {e}")))?;
                let exe = self
                    .alakir_bin
                    .clone()
                    .ok_or_else(|| (500, "alakir binary unavailable for _sandbox-init".into()))?;
                let mut c = tokio::process::Command::new(exe);
                c.arg("_sandbox-init")
                    .arg(&cfg_path)
                    .process_group(0)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .kill_on_drop(true);
                return c
                    .spawn()
                    .map_err(|e| (500, format!("spawn _sandbox-init: {e}")));
            }
        }

        // Mock / macOS / non-isolated fallback: direct child in `work_dir` with sanitized env.
        let _ = (
            run_dir,
            egress_sock,
            pg_sock,
            pg_db_path,
            pg_password,
            preview_sock,
        );
        let mut c = tokio::process::Command::new(&cmd[0]);
        c.args(&cmd[1..])
            .current_dir(work_dir)
            .process_group(0)
            .env_clear()
            .env("HOME", tmp_dir)
            .env("TMPDIR", tmp_dir)
            .env("PATH", build_sandbox_path(store_path.as_deref()))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        if let Some(url) = direct_egress_url {
            c.env("HTTP_PROXY", &url)
                .env("HTTPS_PROXY", &url)
                .env("http_proxy", &url)
                .env("https_proxy", &url);
        }
        if let Some(url) = direct_pg_url {
            c.env("DATABASE_URL", url);
        }
        if let Some(port) = preview_port {
            c.env("PORT", port.to_string());
        }
        for (k, v) in env {
            c.env(k, v);
        }
        c.spawn()
            .map_err(|e| (500, format!("spawn sandbox command '{}': {e}", cmd[0])))
    }
}

const DEFAULT_SANDBOX_PATH: &str = "/run/current-system/sw/bin:/usr/local/bin:/usr/bin:/bin";

fn build_sandbox_path(store_path: Option<&str>) -> String {
    build_sandbox_path_with_env(store_path, std::env::var("PATH").ok().as_deref())
}

fn build_sandbox_path_with_env(store_path: Option<&str>, env_path: Option<&str>) -> String {
    let mut entries: Vec<String> = Vec::new();
    let mut push_unique = |dir: &str| {
        if !dir.is_empty() && !entries.iter().any(|e| e == dir) {
            entries.push(dir.to_string());
        }
    };
    if let Some(sp) = store_path {
        push_unique(&format!("{sp}/bin"));
    }
    if let Some(raw) = env_path {
        for dir in raw.split(':') {
            push_unique(dir);
        }
    }
    for dir in DEFAULT_SANDBOX_PATH.split(':') {
        push_unique(dir);
    }
    entries.join(":")
}

async fn send_http1_over<S>(io: S, req: hyper::Request<Full<Bytes>>) -> io::Result<HttpResponse>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
        .await
        .map_err(|e| io::Error::other(format!("http1 handshake: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| io::Error::other(format!("http1 request: {e}")))?;
    let status = resp.status().as_u16();
    let mut headers = Vec::new();
    for (k, v) in resp.headers() {
        if *k == CONNECTION || *k == TRANSFER_ENCODING || *k == UPGRADE {
            continue;
        }
        if let Ok(val) = v.to_str() {
            headers.push((k.as_str().to_string(), val.to_string()));
        }
    }
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| io::Error::other(format!("read body: {e}")))?
        .to_bytes()
        .to_vec();
    let mut out = HttpResponse::bytes(status, "application/octet-stream", body);
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("content-length") {
            out.extra_headers.push((k, v));
        }
    }
    Ok(out)
}

// ── Internal `_sandbox-init` Entrypoint (Linux Namespaces + Bridges) ─────────

/// Internal entrypoint invoked by `SandboxEngine` as `alakir _sandbox-init <init.json>`.
pub async fn run_sandbox_init_cli(cfg_path: &Path) -> io::Result<()> {
    let raw = fs::read(cfg_path)?;
    let cfg: SandboxInitConfig = serde_json::from_slice(&raw)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("parse init.json: {e}")))?;

    #[cfg(target_os = "linux")]
    {
        // 1. Move self into cgroup v2 before spawning child so all descendants inherit limits.
        if let Some(ref cg_dir) = cfg.cgroup_dir {
            let _ = fs::write(cg_dir.join("cgroup.procs"), std::process::id().to_string());
        }

        // 2. Unshare network + mount + IPC + UTS namespaces when permitted (root / CAP_SYS_ADMIN).
        let mut ns_flags = libc::CLONE_NEWNS | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS;
        if cfg.isolate_net {
            ns_flags |= libc::CLONE_NEWNET;
        }
        let unshared = unsafe { libc::unshare(ns_flags) } == 0;
        if unshared && cfg.isolate_net {
            bring_up_loopback_linux();
        }
    }

    // 3. Inside the isolated netns, spawn tiny loopback TCP <-> host Unix socket bridges
    //    for allowed egress proxy, Mini-Neon DB branch, and HTTP preview ingress.
    let mut extra_env: BTreeMap<String, String> = BTreeMap::new();
    if let Some(ref egress_sock) = cfg.egress_sock {
        let port = spawn_tcp_to_unix_bridge(egress_sock.clone()).await?;
        let url = format!("http://127.0.0.1:{port}");
        extra_env.insert("HTTP_PROXY".into(), url.clone());
        extra_env.insert("HTTPS_PROXY".into(), url.clone());
        extra_env.insert("http_proxy".into(), url.clone());
        extra_env.insert("https_proxy".into(), url);
    }
    if let Some(ref pg_sock) = cfg.pg_sock
        && let Some(ref db_path) = cfg.pg_db_path
    {
        let port = spawn_tcp_to_unix_bridge(pg_sock.clone()).await?;
        let auth = match &cfg.pg_password {
            Some(pw) if !pw.is_empty() => format!("postgres:{pw}@"),
            _ => "postgres@".to_string(),
        };
        extra_env.insert(
            "DATABASE_URL".into(),
            format!("postgresql://{auth}127.0.0.1:{port}/{db_path}?sslmode=disable"),
        );
    }
    if let Some(port) = cfg.preview_port {
        extra_env.insert("PORT".into(), port.to_string());
    }

    // 4. Spawn the sandboxed command with NO_NEW_PRIVS & unprivileged UID/GID (on Linux when root).
    let mut cmd = tokio::process::Command::new(&cfg.cmd[0]);
    cmd.args(&cfg.cmd[1..])
        .current_dir(&cfg.work_dir)
        .env_clear()
        .env("HOME", &cfg.tmp_dir)
        .env("TMPDIR", &cfg.tmp_dir)
        .env("PATH", build_sandbox_path(cfg.store_path.as_deref()))
        .stdin(std::process::Stdio::null());
    for (k, v) in &cfg.env {
        cmd.env(k, v);
    }
    for (k, v) in &extra_env {
        cmd.env(k, v);
    }

    #[cfg(target_os = "linux")]
    unsafe {
        let is_root = libc::geteuid() == 0;
        cmd.pre_exec(move || {
            let _ = libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
            if is_root {
                let _ = libc::setgroups(0, std::ptr::null());
                let _ = libc::setgid(65534);
                let _ = libc::setuid(65534);
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn()?;
    if let Some(preview_sock) = cfg.preview_sock
        && let Some(port) = cfg.preview_port
    {
        // Only bind `preview.sock` once the sandboxed server is actively accepting on `127.0.0.1:port`
        // so the host-side readiness probe cannot race ahead of server startup.
        tokio::spawn(async move {
            loop {
                if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                    let _ = spawn_unix_to_tcp_bridge(preview_sock, port);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        });
    }

    let status = child.wait().await?;
    std::process::exit(status.code().unwrap_or(1));
}

#[cfg(target_os = "linux")]
fn bring_up_loopback_linux() {
    let ip_bin = crate::runtime::resolve_bin("ip");
    let _ = std::process::Command::new(&ip_bin)
        .args(["link", "set", "lo", "up"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    let _ = std::process::Command::new(&ip_bin)
        .args(["addr", "replace", "127.0.0.1/8", "dev", "lo"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

async fn spawn_tcp_to_unix_bridge(unix_path: PathBuf) -> io::Result<u16> {
    let (port, _task) = spawn_tcp_to_unix_bridge_handle(unix_path).await?;
    Ok(port)
}

async fn spawn_tcp_to_unix_bridge_handle(
    unix_path: PathBuf,
) -> io::Result<(u16, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let task = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let p = unix_path.clone();
            tokio::spawn(async move {
                if let Ok(mut unix) = UnixStream::connect(&p).await {
                    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut unix).await;
                }
            });
        }
    });
    Ok((port, task))
}

fn spawn_unix_to_tcp_bridge(unix_path: PathBuf, port: u16) -> io::Result<()> {
    let _ = fs::remove_file(&unix_path);
    let listener = UnixListener::bind(&unix_path)?;
    let _ = fs::set_permissions(&unix_path, fs::Permissions::from_mode(0o666));
    tokio::spawn(async move {
        while let Ok((mut unix, _)) = listener.accept().await {
            tokio::spawn(async move {
                if let Ok(mut tcp) = TcpStream::connect(("127.0.0.1", port)).await {
                    let _ = tokio::io::copy_bidirectional(&mut unix, &mut tcp).await;
                }
            });
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::build_sandbox_path_with_env;

    #[test]
    fn sandbox_path_appends_standard_dirs_under_minimal_nixos_env() {
        let p = build_sandbox_path_with_env(
            Some("/nix/store/abc-tool"),
            Some("/nix/store/xyz-iproute2/bin:/usr/local/bin"),
        );
        let parts: Vec<&str> = p.split(':').collect();
        assert_eq!(parts[0], "/nix/store/abc-tool/bin");
        assert_eq!(parts[1], "/nix/store/xyz-iproute2/bin");
        assert!(parts.contains(&"/run/current-system/sw/bin"));
        assert!(parts.contains(&"/usr/local/bin"));
        assert!(parts.contains(&"/usr/bin"));
        assert!(parts.contains(&"/bin"));
        // Deduplicated: `/usr/local/bin` only appears once.
        assert_eq!(parts.iter().filter(|&&d| d == "/usr/local/bin").count(), 1);
    }

    #[test]
    fn sandbox_path_handles_missing_or_empty_env() {
        let p = build_sandbox_path_with_env(None, None);
        assert_eq!(p, "/run/current-system/sw/bin:/usr/local/bin:/usr/bin:/bin");
        let p2 = build_sandbox_path_with_env(None, Some(""));
        assert_eq!(
            p2,
            "/run/current-system/sw/bin:/usr/local/bin:/usr/bin:/bin"
        );
    }

    #[test]
    fn unpack_layer_and_inline_files_make_implicit_dirs_world_readable() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = std::env::temp_dir().join(format!(
            "alakir-sb-perms-{}-{}",
            std::process::id(),
            super::now_ms()
        ));
        let _ = std::fs::remove_dir_all(&tmp);

        // Build an ALSB layer containing ONLY a nested file entry (no explicit Dir entry)
        // with restrictive 0o600 mode, mirroring layers packed from flat file maps.
        let entries = vec![super::LayerEntry::File {
            path: "src/nested/checkout.ts".into(),
            mode: 0o600,
            data: b"export const ok = true;\n".to_vec(),
        }];
        let mut blob = super::LAYER_MAGIC.to_vec();
        ciborium::into_writer(&entries, &mut blob).unwrap();

        let unpacked = tmp.join("layer");
        super::unpack_layer_to_dir(&blob, &unpacked).unwrap();
        let src_mode = std::fs::metadata(unpacked.join("src"))
            .unwrap()
            .permissions()
            .mode();
        let nested_mode = std::fs::metadata(unpacked.join("src/nested"))
            .unwrap()
            .permissions()
            .mode();
        let file_mode = std::fs::metadata(unpacked.join("src/nested/checkout.ts"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(src_mode & 0o555, 0o555, "implicit parent dir must be o+rx");
        assert_eq!(nested_mode & 0o555, 0o555, "nested parent dir must be o+rx");
        assert_eq!(file_mode & 0o444, 0o444, "unpacked file must be o+r");

        // Same guarantee for inline files materialized into OverlayFS lower_base.
        let inline_dir = tmp.join("inline");
        std::fs::create_dir_all(&inline_dir).unwrap();
        let mut files = std::collections::BTreeMap::new();
        files.insert("app/sub/index.ts".into(), "console.log(1);\n".into());
        super::materialize_inline_files(&inline_dir, &files, &std::collections::BTreeMap::new())
            .unwrap();
        let app_mode = std::fs::metadata(inline_dir.join("app/sub"))
            .unwrap()
            .permissions()
            .mode();
        let idx_mode = std::fs::metadata(inline_dir.join("app/sub/index.ts"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(app_mode & 0o555, 0o555, "inline parent dir must be o+rx");
        assert_eq!(idx_mode & 0o444, 0o444, "inline file must be o+r");

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
