//! Pure, sans-IO Ephemeral Sandbox specifications, capability validation, SSRF/path guards,
//! and deterministic concurrency/idle-session state machine.
//!
//! Ephemeral Sandboxes are the native-code sibling of Elm-Wasm Request Workers:
//! zero Core Raft writes, ~10–15 ms spawn, OverlayFS read-only CAS layers + bounded tmpfs
//! scratch, cgroup v2 resource ceilings, and deny-by-default egress/DB capabilities.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::capabilities::{Capabilities, CasOp};
use crate::types::{AllocId, BranchName, CasDigest, DbName, StorePath};

/// Hard node-wide ceilings enforced even if a capability requests higher bounds.
pub const HARD_MAX_CONCURRENT: u32 = 128;
pub const HARD_MAX_MEMORY_MB: u64 = 16_384;
pub const HARD_MAX_CPU_MILLICORES: u32 = 16_000;
pub const HARD_MAX_TIMEOUT_MS: u64 = 15 * 60 * 1_000;
pub const HARD_MAX_IDLE_TIMEOUT_MS: u64 = 60 * 60 * 1_000;
pub const HARD_MAX_DISK_MB: u64 = 4_096;
pub const MAX_LAYERS_PER_SANDBOX: usize = 8;
pub const MAX_INLINE_FILES: usize = 4_096;
pub const MAX_ENV_VARS: usize = 256;
pub const MAX_PATH_BYTES: usize = 4_096;

#[cfg(feature = "serde")]
fn default_max_concurrent() -> u32 {
    8
}
#[cfg(feature = "serde")]
fn default_max_memory_mb() -> u64 {
    512
}
#[cfg(feature = "serde")]
fn default_max_cpu_millicores() -> u32 {
    1_000
}
#[cfg(feature = "serde")]
fn default_max_timeout_ms() -> u64 {
    60_000
}
#[cfg(feature = "serde")]
fn default_max_disk_mb() -> u64 {
    512
}
#[cfg(feature = "serde")]
fn default_idle_timeout_ms() -> u64 {
    600_000
}
#[cfg(feature = "serde")]
fn default_main_branch() -> BranchName {
    BranchName::main()
}

/// Deny-by-default capability block granting a workload access to `/v1/sandbox/*` on `ALAKIR_SOCK`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct SandboxCapability {
    #[cfg_attr(feature = "serde", serde(default = "default_max_concurrent"))]
    pub max_concurrent: u32,
    #[cfg_attr(feature = "serde", serde(default = "default_max_memory_mb"))]
    pub max_memory_mb: u64,
    #[cfg_attr(feature = "serde", serde(default = "default_max_cpu_millicores"))]
    pub max_cpu_millicores: u32,
    #[cfg_attr(feature = "serde", serde(default = "default_max_timeout_ms"))]
    pub max_timeout_ms: u64,
    #[cfg_attr(feature = "serde", serde(default = "default_max_disk_mb"))]
    pub max_disk_mb: u64,
    /// Permit `capture_layer: true` (packs OverlayFS upperdir into S3 CAS; also requires `cas: ["write"]`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub allow_capture_layer: bool,
    /// Outbound HTTPS CONNECT allowlist inside sandboxes (empty = 100% air-gapped loopback-only netns).
    #[cfg_attr(feature = "serde", serde(default))]
    pub egress: Vec<String>,
    /// Managed Postgres databases whose CoW branches may be attached to sandboxes as `DATABASE_URL`.
    #[cfg_attr(feature = "serde", serde(default))]
    pub databases: Vec<DbName>,
}

impl Default for SandboxCapability {
    fn default() -> Self {
        Self {
            max_concurrent: 8,
            max_memory_mb: 512,
            max_cpu_millicores: 1_000,
            max_timeout_ms: 60_000,
            max_disk_mb: 512,
            allow_capture_layer: false,
            egress: Vec::new(),
            databases: Vec::new(),
        }
    }
}

impl SandboxCapability {
    pub fn allows_egress_host(&self, host: &str) -> bool {
        let host_lc = host.to_ascii_lowercase();
        if is_forbidden_egress_host(&host_lc) {
            return false;
        }
        self.egress
            .iter()
            .any(|pat| host_matches_pattern(&host_lc, pat))
    }

    pub fn allows_database(&self, db: &DbName) -> bool {
        self.databases.iter().any(|d| d == db)
    }
}

/// Optional Mini-Neon database branch attached to a sandbox as `DATABASE_URL`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SandboxDbAttach {
    pub db: DbName,
    #[cfg_attr(feature = "serde", serde(default = "default_main_branch"))]
    pub branch: BranchName,
}

/// One-shot ephemeral sandbox execution request (`POST /v1/sandbox/exec`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SandboxExecRequest {
    /// Argv executed inside `/work` (e.g. `["node", "--test", "a.test.ts"]` or `["sh", "-c", "..."]`).
    pub cmd: Vec<String>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub env: BTreeMap<String, String>,
    /// Optional Nix store path whose `/bin` is prepended to `PATH` inside the sandbox.
    #[cfg_attr(feature = "serde", serde(default))]
    pub store_path: Option<StorePath>,
    /// Ordered read-only CAS `.tar.zst` layers mounted under `/work` as OverlayFS lowerdirs.
    #[cfg_attr(feature = "serde", serde(default))]
    pub layers: Vec<CasDigest>,
    /// UTF-8 inline files materialized into `/work` before execution.
    #[cfg_attr(feature = "serde", serde(default))]
    pub files: BTreeMap<String, String>,
    /// Base64-encoded binary inline files materialized into `/work` before execution.
    #[cfg_attr(feature = "serde", serde(default))]
    pub files_b64: BTreeMap<String, String>,
    /// Optional Mini-Neon `<db>/<branch>` exposed exclusively via a local forwarder (`DATABASE_URL`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub db: Option<SandboxDbAttach>,
    /// Subset of `capabilities.sandbox.egress` hosts reachable via the sandbox's Unix-socket proxy.
    #[cfg_attr(feature = "serde", serde(default))]
    pub egress: Vec<String>,
    /// When true, pack the resulting OverlayFS upperdir as a `.tar.zst` CAS layer and return its digest.
    #[cfg_attr(feature = "serde", serde(default))]
    pub capture_layer: bool,
    #[cfg_attr(feature = "serde", serde(default))]
    pub timeout_ms: Option<u64>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub memory_mb: Option<u64>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub cpu_millicores: Option<u32>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub disk_mb: Option<u64>,
}

/// Long-lived idle-reaped HTTP preview sandbox request (`POST /v1/sandbox/start`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SandboxStartRequest {
    pub cmd: Vec<String>,
    /// Loopback TCP port inside the sandbox that the app listens on (`1..=65535`).
    pub port: u16,
    #[cfg_attr(feature = "serde", serde(default = "default_idle_timeout_ms"))]
    pub idle_timeout_ms: u64,
    #[cfg_attr(feature = "serde", serde(default))]
    pub env: BTreeMap<String, String>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub store_path: Option<StorePath>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub layers: Vec<CasDigest>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub files: BTreeMap<String, String>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub files_b64: BTreeMap<String, String>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub db: Option<SandboxDbAttach>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub egress: Vec<String>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub memory_mb: Option<u64>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub cpu_millicores: Option<u32>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub disk_mb: Option<u64>,
}

/// Breakdown of where a sandbox execution's time went (milliseconds).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SandboxTimings {
    pub setup_ms: u64,
    pub exec_ms: u64,
    pub diff_ms: u64,
    pub total_ms: u64,
}

/// Response from `POST /v1/sandbox/exec`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SandboxExecResponse {
    pub exit_code: i32,
    #[cfg_attr(feature = "serde", serde(default))]
    pub timed_out: bool,
    #[cfg_attr(feature = "serde", serde(default))]
    pub stdout_b64: String,
    #[cfg_attr(feature = "serde", serde(default))]
    pub stderr_b64: String,
    /// Added or modified files in OverlayFS upperdir (`relative path -> base64 bytes`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub diff_files_b64: BTreeMap<String, String>,
    /// Relative paths deleted (OverlayFS whiteouts) during execution.
    #[cfg_attr(feature = "serde", serde(default))]
    pub deleted_paths: Vec<String>,
    /// Populated when `capture_layer: true` and `exit_code == 0`.
    #[cfg_attr(feature = "serde", serde(default))]
    pub layer_digest: Option<CasDigest>,
    /// Audit log of proxy CONNECT decisions (`"allow host:port"` / `"deny host:port"`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub connects: Vec<String>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub timings: SandboxTimings,
}

/// Response from `POST /v1/sandbox/start`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct SandboxStartResponse {
    pub id: String,
    pub ready_ms: u64,
}

/// Validated, clamped execution limits returned by `validate_exec_request` / `validate_start_request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSandboxLimits {
    pub memory_mb: u64,
    pub cpu_millicores: u32,
    pub disk_mb: u64,
    pub timeout_ms: u64,
    pub allowed_egress: Vec<String>,
}

/// Wildcard-aware hostname pattern matcher (`"*"`, `"*.example.com"`, or exact `"api.example.com"`).
pub fn host_matches_pattern(host_lc: &str, pat: &str) -> bool {
    let pat_lc = pat.to_ascii_lowercase();
    if pat_lc == "*" {
        true
    } else if let Some(suffix) = pat_lc.strip_prefix("*.") {
        host_lc == suffix
            || (host_lc.len() > suffix.len()
                && host_lc.ends_with(suffix)
                && host_lc.as_bytes()[host_lc.len() - suffix.len() - 1] == b'.')
    } else {
        host_lc == pat_lc
    }
}

/// Fail-closed SSRF guard: returns `true` for loopback, RFC1918, CGNAT, link-local/IMDS,
/// ULA IPv6, multicast, unspecified, `.local`, `.alakir`, and `alakir.internal`.
pub fn is_forbidden_egress_host(host: &str) -> bool {
    let h = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if h.is_empty()
        || h == "localhost"
        || h.ends_with(".localhost")
        || h == "alakir.internal"
        || h.ends_with(".alakir")
        || h.ends_with(".alakir.internal")
        || h.ends_with(".local")
        || h.ends_with(".internal")
        || h == "metadata.google.internal"
    {
        return true;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return is_forbidden_egress_ip(ip);
    }
    false
}

/// Returns `true` if `ip` is non-global (loopback, private, link-local/IMDS, CGNAT, WireGuard, etc.).
pub fn is_forbidden_egress_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4(v4),
        IpAddr::V6(v6) => is_forbidden_ipv6(v6),
    }
}

fn is_forbidden_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_unspecified()
        || (a == 100 && (64..=127).contains(&b)) // RFC 6598 CGNAT (100.64.0.0/10)
        || a == 0
        || (a == 192 && b == 0) // 192.0.0.0/24 & 192.0.2.0/24
        || (a == 198 && (b == 18 || b == 19)) // Benchmarking 198.18.0.0/15
        || a >= 240
}

fn is_forbidden_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_forbidden_ipv4(mapped);
    }
    let seg0 = v6.segments()[0];
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        || (seg0 & 0xfe00) == 0xfc00 // ULA fc00::/7
        || (seg0 & 0xffc0) == 0xfe80 // Link-local fe80::/10
}

/// Validate a sandbox-relative file path (must stay strictly inside `/work`).
pub fn validate_relative_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.len() > MAX_PATH_BYTES {
        return Err(format!("invalid sandbox path length: {path:?}"));
    }
    if path.starts_with('/') || path.ends_with('/') || path.contains('\\') || path.contains('\0') {
        return Err(format!("invalid sandbox path: {path:?}"));
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("path traversal or empty segment in {path:?}"));
        }
    }
    Ok(())
}

/// Validate that a symlink or hardlink inside a CAS layer tarball never escapes the layer root.
pub fn validate_link_target(
    entry_path: &str,
    link_target: &str,
    is_hardlink: bool,
) -> Result<(), String> {
    validate_relative_path(entry_path)?;
    if link_target.is_empty()
        || link_target.starts_with('/')
        || link_target.contains('\\')
        || link_target.contains('\0')
    {
        return Err(format!(
            "layer link {entry_path:?} -> {link_target:?} escapes layer root"
        ));
    }
    // Symlinks resolve relative to the link's parent directory; hardlinks resolve from root.
    let mut depth: usize = if is_hardlink {
        0
    } else {
        entry_path.rsplit_once('/').map_or(0, |(parent, _)| {
            parent.split('/').filter(|s| !s.is_empty()).count()
        })
    };
    for seg in link_target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                depth = depth.checked_sub(1).ok_or_else(|| {
                    format!("layer link {entry_path:?} -> {link_target:?} escapes layer root")
                })?;
            }
            _ => depth += 1,
        }
    }
    Ok(())
}

/// Validate an optional Nix store path (must be a clean `/nix/store/<entry>` path).
pub fn validate_store_path(path: &StorePath) -> Result<(), String> {
    let Some(rest) = path.0.strip_prefix("/nix/store/") else {
        return Err(format!(
            "sandbox store_path must start with /nix/store/: {:?}",
            path.0
        ));
    };
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains("..")
        || rest.contains('\0')
        || rest
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(format!("invalid sandbox store_path: {:?}", path.0));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_common(
    cmd: &[String],
    env: &BTreeMap<String, String>,
    store_path: Option<&StorePath>,
    layers: &[CasDigest],
    files: &BTreeMap<String, String>,
    files_b64: &BTreeMap<String, String>,
    db: Option<&SandboxDbAttach>,
    egress: &[String],
    capture_layer: bool,
    req_memory_mb: Option<u64>,
    req_cpu_millicores: Option<u32>,
    req_disk_mb: Option<u64>,
    req_timeout_ms: u64,
    max_timeout_cap_ms: u64,
    caps: Option<&Capabilities>,
) -> Result<ResolvedSandboxLimits, String> {
    let Some(sandbox_cap) = caps.and_then(|c| c.sandbox.as_ref()) else {
        return Err("capability denied: sandbox not declared in capabilities.sandbox".into());
    };
    if cmd.is_empty() || cmd[0].is_empty() {
        return Err("sandbox cmd must be non-empty".into());
    }
    if env.len() > MAX_ENV_VARS {
        return Err(format!("sandbox env exceeds limit of {MAX_ENV_VARS}"));
    }
    for (k, v) in env {
        if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
            return Err(format!("invalid sandbox env var {k:?}"));
        }
    }
    if let Some(sp) = store_path {
        validate_store_path(sp)?;
    }
    if layers.len() > MAX_LAYERS_PER_SANDBOX {
        return Err(format!(
            "sandbox layers exceeds max of {MAX_LAYERS_PER_SANDBOX}"
        ));
    }
    for d in layers {
        if !d.is_valid() {
            return Err(format!("invalid sandbox layer CasDigest: {d}"));
        }
    }
    if !layers.is_empty() && caps.is_some_and(|c| !c.allows_cas(CasOp::Read)) {
        return Err("capability denied: mounting CAS layers requires capabilities.cas read".into());
    }
    if capture_layer {
        if !sandbox_cap.allow_capture_layer {
            return Err(
                "capability denied: capture_layer not enabled in capabilities.sandbox".into(),
            );
        }
        if caps.is_some_and(|c| !c.allows_cas(CasOp::Write)) {
            return Err("capability denied: capture_layer requires capabilities.cas write".into());
        }
    }
    if files.len().saturating_add(files_b64.len()) > MAX_INLINE_FILES {
        return Err(format!(
            "sandbox inline files exceeds limit of {MAX_INLINE_FILES}"
        ));
    }
    for p in files.keys().chain(files_b64.keys()) {
        validate_relative_path(p)?;
    }
    if let Some(att) = db {
        if !sandbox_cap.allows_database(&att.db) {
            return Err(format!(
                "capability denied: database '{}' not declared in capabilities.sandbox.databases",
                att.db.0
            ));
        }
        if att.branch.0.is_empty()
            || att.branch.0.len() > 64
            || att.branch.0.contains('/')
            || att.branch.0.contains("..")
        {
            return Err(format!("invalid sandbox db branch {:?}", att.branch.0));
        }
    }
    let mut allowed_egress = Vec::with_capacity(egress.len());
    for host in egress {
        let host_lc = host.trim().to_ascii_lowercase();
        if is_forbidden_egress_host(&host_lc) {
            return Err(format!(
                "capability denied: egress host '{host_lc}' is forbidden (loopback/private/internal)"
            ));
        }
        if !sandbox_cap.allows_egress_host(&host_lc) {
            return Err(format!(
                "capability denied: egress host '{host_lc}' not declared in capabilities.sandbox.egress"
            ));
        }
        allowed_egress.push(host_lc);
    }

    let cap_mem = sandbox_cap.max_memory_mb.clamp(32, HARD_MAX_MEMORY_MB);
    let cap_cpu = sandbox_cap
        .max_cpu_millicores
        .clamp(100, HARD_MAX_CPU_MILLICORES);
    let cap_disk = sandbox_cap.max_disk_mb.clamp(16, HARD_MAX_DISK_MB);

    let memory_mb = req_memory_mb.unwrap_or(cap_mem);
    if memory_mb == 0 || memory_mb > cap_mem {
        return Err(format!(
            "sandbox memory_mb {memory_mb} exceeds capability limit {cap_mem}"
        ));
    }
    let cpu_millicores = req_cpu_millicores.unwrap_or(cap_cpu);
    if cpu_millicores == 0 || cpu_millicores > cap_cpu {
        return Err(format!(
            "sandbox cpu_millicores {cpu_millicores} exceeds capability limit {cap_cpu}"
        ));
    }
    let disk_mb = req_disk_mb.unwrap_or(cap_disk);
    if disk_mb == 0 || disk_mb > cap_disk {
        return Err(format!(
            "sandbox disk_mb {disk_mb} exceeds capability limit {cap_disk}"
        ));
    }
    if req_timeout_ms == 0 || req_timeout_ms > max_timeout_cap_ms {
        return Err(format!(
            "sandbox timeout_ms {req_timeout_ms} exceeds capability limit {max_timeout_cap_ms}"
        ));
    }

    Ok(ResolvedSandboxLimits {
        memory_mb,
        cpu_millicores,
        disk_mb,
        timeout_ms: req_timeout_ms,
        allowed_egress,
    })
}

/// Fail-closed validation for `POST /v1/sandbox/exec`.
pub fn validate_exec_request(
    req: &SandboxExecRequest,
    caps: Option<&Capabilities>,
) -> Result<ResolvedSandboxLimits, String> {
    let cap_timeout = caps
        .and_then(|c| c.sandbox.as_ref())
        .map(|s| s.max_timeout_ms.clamp(1_000, HARD_MAX_TIMEOUT_MS))
        .unwrap_or(0);
    let timeout_ms = req.timeout_ms.unwrap_or(cap_timeout);
    validate_common(
        &req.cmd,
        &req.env,
        req.store_path.as_ref(),
        &req.layers,
        &req.files,
        &req.files_b64,
        req.db.as_ref(),
        &req.egress,
        req.capture_layer,
        req.memory_mb,
        req.cpu_millicores,
        req.disk_mb,
        timeout_ms,
        cap_timeout,
        caps,
    )
}

/// Fail-closed validation for `POST /v1/sandbox/start`.
pub fn validate_start_request(
    req: &SandboxStartRequest,
    caps: Option<&Capabilities>,
) -> Result<ResolvedSandboxLimits, String> {
    if req.port == 0 {
        return Err("sandbox start port must be in 1..=65535".into());
    }
    validate_common(
        &req.cmd,
        &req.env,
        req.store_path.as_ref(),
        &req.layers,
        &req.files,
        &req.files_b64,
        req.db.as_ref(),
        &req.egress,
        false,
        req.memory_mb,
        req.cpu_millicores,
        req.disk_mb,
        req.idle_timeout_ms,
        HARD_MAX_IDLE_TIMEOUT_MS,
        caps,
    )
}

/// Pure, deterministic per-node sandbox slot & idle preview session tracker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxSessionMeta {
    pub id: String,
    pub alloc_id: AllocId,
    pub port: u16,
    pub last_used_ms: u64,
    pub idle_timeout_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxPoolState {
    pub node_max_concurrent: u32,
    pub active_execs: BTreeMap<AllocId, u32>,
    pub sessions: BTreeMap<String, SandboxSessionMeta>,
}

impl Default for SandboxPoolState {
    fn default() -> Self {
        Self::new(HARD_MAX_CONCURRENT)
    }
}

impl SandboxPoolState {
    pub fn new(node_max_concurrent: u32) -> Self {
        Self {
            node_max_concurrent: node_max_concurrent.clamp(1, HARD_MAX_CONCURRENT),
            active_execs: BTreeMap::new(),
            sessions: BTreeMap::new(),
        }
    }

    pub fn total_active(&self) -> u32 {
        let execs: u32 = self.active_execs.values().copied().sum();
        execs.saturating_add(self.sessions.len() as u32)
    }

    pub fn alloc_active(&self, alloc_id: AllocId) -> u32 {
        let execs = self.active_execs.get(&alloc_id).copied().unwrap_or(0);
        let sess = self
            .sessions
            .values()
            .filter(|s| s.alloc_id == alloc_id)
            .count() as u32;
        execs.saturating_add(sess)
    }

    pub fn try_acquire_exec(&mut self, alloc_id: AllocId, alloc_max: u32) -> Result<(), String> {
        let cap = alloc_max.clamp(1, HARD_MAX_CONCURRENT);
        if self.total_active() >= self.node_max_concurrent {
            return Err("node sandbox concurrency limit reached".into());
        }
        if self.alloc_active(alloc_id) >= cap {
            return Err(format!(
                "allocation sandbox concurrency limit ({cap}) reached"
            ));
        }
        *self.active_execs.entry(alloc_id).or_default() += 1;
        Ok(())
    }

    pub fn release_exec(&mut self, alloc_id: AllocId) {
        if let Some(c) = self.active_execs.get_mut(&alloc_id) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                self.active_execs.remove(&alloc_id);
            }
        }
    }

    pub fn try_register_session(
        &mut self,
        meta: SandboxSessionMeta,
        alloc_max: u32,
    ) -> Result<(), String> {
        let cap = alloc_max.clamp(1, HARD_MAX_CONCURRENT);
        if self.sessions.contains_key(&meta.id) {
            return Err(format!("sandbox session '{}' already exists", meta.id));
        }
        if self.total_active() >= self.node_max_concurrent {
            return Err("node sandbox concurrency limit reached".into());
        }
        if self.alloc_active(meta.alloc_id) >= cap {
            return Err(format!(
                "allocation sandbox concurrency limit ({cap}) reached"
            ));
        }
        self.sessions.insert(meta.id.clone(), meta);
        Ok(())
    }

    /// Touch a live session only if owned by `alloc_id` (enforces cross-allocation isolation!).
    pub fn touch_session(&mut self, id: &str, alloc_id: AllocId, now_ms: u64) -> Option<u16> {
        let s = self.sessions.get_mut(id)?;
        if s.alloc_id != alloc_id {
            return None;
        }
        s.last_used_ms = s.last_used_ms.max(now_ms);
        Some(s.port)
    }

    pub fn remove_session(&mut self, id: &str, alloc_id: AllocId) -> Option<SandboxSessionMeta> {
        if self
            .sessions
            .get(id)
            .is_some_and(|s| s.alloc_id == alloc_id)
        {
            self.sessions.remove(id)
        } else {
            None
        }
    }

    /// Remove and return IDs of all sessions whose idle timeout has elapsed at `now_ms`.
    pub fn reap_idle(&mut self, now_ms: u64) -> Vec<String> {
        let expired: Vec<String> = self
            .sessions
            .values()
            .filter(|s| now_ms.saturating_sub(s.last_used_ms) >= s.idle_timeout_ms)
            .map(|s| s.id.clone())
            .collect();
        for id in &expired {
            self.sessions.remove(id);
        }
        expired
    }

    /// Remove and return all session IDs owned by a stopped allocation.
    pub fn drain_alloc(&mut self, alloc_id: AllocId) -> Vec<String> {
        let ids: Vec<String> = self
            .sessions
            .values()
            .filter(|s| s.alloc_id == alloc_id)
            .map(|s| s.id.clone())
            .collect();
        for id in &ids {
            self.sessions.remove(id);
        }
        self.active_execs.remove(&alloc_id);
        ids
    }

    /// All currently active session IDs (sorted).
    pub fn session_ids(&self) -> BTreeSet<String> {
        self.sessions.keys().cloned().collect()
    }
}
