#![no_std]

//! Canonical `no_std` + `alloc` binary codec, validator, and single sealed capability chokepoint
//! (`CapGate`) for AlakirOS `ALKRAP01` declarative app manifests (`format_version = 1` & `2`).
//!
//! Kept in its own crate separate from zero-`alloc` `alakir-os-abi` so Cargo workspace feature
//! unification never pulls `extern crate alloc` into zero-heap EL0 processes (`netd`, `blkd`, etc.).

extern crate alloc;

pub mod cap_gate;
pub mod tls_caps;

pub use cap_gate::{
    AuthorizedCap, AuthorizedCapKind, CallerContext, CapGate, CapReject, EnforcedRowScope,
    RawUserCap, egress_method_str, extract_do_target_obj,
};

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use alakir_os_abi::{
    APP_BUNDLE_MAGIC, APP_ENVELOPE_HEADER_LEN, CAP_CAS_READ, CAP_CAS_WRITE, CAP_DB_BRANCH,
    CAP_DB_RO, CAP_DB_RW, CAP_DO_CALL, CAP_DO_CAST, CAP_STREAM_CONSUME, CAP_STREAM_PRODUCE,
    CAS_OP_ALL_MASK, CAS_OP_DELETE, DB_OP_ALL_MASK, DO_MODE_ALL_MASK, DO_MODE_RO,
    EGRESS_METHOD_ALL_MASK,
    LEASE_OP_ALL_MASK, MAX_APP_BUNDLE_BYTES, MAX_APP_MANIFEST_BYTES, MAX_APP_MODULES,
    MAX_APP_TOTAL_CWASM_BYTES, MAX_CAP_ENTRIES, MAX_CRONS_PER_OBJECT, MAX_DATABASES_PER_APP,
    MAX_OBJECTS_PER_APP, MAX_ROUTES_PER_OBJECT, MAX_SECRETS_PER_APP, MAX_STREAMS_PER_APP,
    MAX_SUB_CAP_ITEMS, OS_DEFAULT_FUEL, OS_DEFAULT_OBJECT_MEM_KIB, OS_DEFAULT_REPLY_TIMEOUT_MS,
    OS_DEFAULT_TURNS, OS_MAX_APP_TOTAL_MEM_KIB, OS_MAX_CAS_MAX_OBJECT_BYTES, OS_MAX_DB_MAX_ROWS,
    OS_MAX_DO_MAX_CALLS_PER_REQ, OS_MAX_DO_MAX_PAYLOAD_BYTES, OS_MAX_EGRESS_MAX_BYTES, OS_MAX_FUEL,
    OS_MAX_LEASE_MAX_TTL_MS, OS_MAX_OBJECT_MEM_KIB, OS_MAX_REPLY_TIMEOUT_MS,
    OS_MAX_STREAM_MAX_EVENT_BYTES, OS_MAX_TURNS, PULLEY_ABI_HASH, STREAM_OP_ALL_MASK,
    is_valid_app_name, is_valid_branch_pattern, is_valid_cas_prefix_pattern,
    is_valid_do_key_pattern, is_valid_egress_path_pattern, is_valid_egress_pattern,
    is_valid_event_type, is_valid_export_name, is_valid_hostname, is_valid_inject_header_name,
    is_valid_lease_pattern, is_valid_method_name, is_valid_route_path_prefix, is_valid_secret_name,
    is_valid_sql_ident,
};

pub const APP_MANIFEST_FORMAT_V1: u16 = 1;
pub const APP_MANIFEST_FORMAT_V2: u16 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ObjectKind {
    Worker = 1,
    Do = 2,
    Workflow = 3,
}

impl ObjectKind {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Worker),
            2 => Some(Self::Do),
            3 => Some(Self::Workflow),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleMeta {
    pub cwasm_sha256: [u8; 32],
    pub cwasm_len: u32,
    pub wasm_sha256: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DbSpec {
    pub name: String,
    pub idle_suspend_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamSpec {
    pub name: String,
    pub retention_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectLimits {
    pub max_fuel: u64,
    pub max_memory_kib: u32,
    pub max_turns: u16,
    pub reply_timeout_ms: u32,
}

impl Default for ObjectLimits {
    fn default() -> Self {
        Self {
            max_fuel: OS_DEFAULT_FUEL,
            max_memory_kib: OS_DEFAULT_OBJECT_MEM_KIB,
            max_turns: OS_DEFAULT_TURNS,
            reply_timeout_ms: OS_DEFAULT_REPLY_TIMEOUT_MS,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteSpec {
    pub host: String,
    pub path_prefix: String,
}

/// Legacy `ALKRAP01` `format_version = 1` coarse `(target, ops)` capability entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetOps {
    pub target: String,
    pub ops: u8,
}

/// Legacy `ALKRAP01` `format_version = 1` capability set (preserved for rolling upgrades).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjectCapsV1 {
    pub cas_ops: u8,
    pub dos: Vec<TargetOps>,
    pub dbs: Vec<TargetOps>,
    pub streams: Vec<TargetOps>,
    pub leases: Vec<String>,
    pub secrets: Vec<String>,
    pub egress: Vec<String>,
}

/// Principal source for OS-enforced row-level / key-level scoping (`$self` or `$auth.sub`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PrincipalBind {
    SelfKey = 1,
    AuthSub = 2,
}

impl PrincipalBind {
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::SelfKey),
            2 => Some(Self::AuthSub),
            _ => None,
        }
    }
}

/// OS-enforced tenant/principal Row-Level Security scope on a `DbCapRule`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowScope {
    pub column: String,
    pub bind: PrincipalBind,
}

/// Granular `format_version = 2` database capability rule (strictly fail-closed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DbCapRule {
    pub db: String,
    pub table: String,
    pub branches: Vec<String>,
    pub ops: u8,
    /// `None` = all columns on `table`; `Some(list)` = ONLY listed columns (`Some([])` = denied!).
    pub columns: Option<Vec<String>>,
    pub row_scope: Option<RowScope>,
    pub max_rows: u32,
}

/// Granular `format_version = 2` Durable Object / Workflow capability rule (strictly fail-closed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoCapRule {
    pub target: String,
    pub methods: Vec<String>,
    pub mode: u8,
    pub key_pat: String,
    pub allow_create: bool,
    pub max_payload_bytes: u32,
    pub max_calls_per_req: u16,
}

/// Opaque secret header injected by `tlsd` on matching outbound HTTPS egress requests so the
/// Wasm worker NEVER holds the raw API key in linear memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretHeaderInjection {
    pub header: String,
    pub secret: String,
}

/// Granular `format_version = 2` outbound HTTPS egress capability rule (strictly fail-closed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressCapRule {
    pub host: String,
    pub methods: u8,
    pub paths: Vec<String>,
    pub inject_secret: Option<SecretHeaderInjection>,
    pub max_req_bytes: u32,
    pub max_resp_bytes: u32,
}

/// Granular `format_version = 2` CAS object-storage capability rule (strictly fail-closed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CasCapRule {
    pub prefixes: Vec<String>,
    pub ops: u8,
    pub immutable: bool,
    pub max_object_bytes: u32,
}

/// Granular `format_version = 2` stream capability rule (strictly fail-closed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamCapRule {
    pub stream: String,
    pub ops: u8,
    /// `None` = any event type; `Some(list)` = ONLY listed event types (`Some([])` = denied!).
    pub event_types: Option<Vec<String>>,
    pub max_event_bytes: u32,
}

/// Granular `format_version = 2` Chubby lease capability rule (strictly fail-closed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseCapRule {
    pub keys: Vec<String>,
    pub ops: u8,
    pub max_ttl_ms: u32,
}

/// Granular `ALKRAP01` `format_version = 2` capability set (all 7 families, strictly fail-closed).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjectCapsV2 {
    pub dbs: Vec<DbCapRule>,
    pub dos: Vec<DoCapRule>,
    pub egress: Vec<EgressCapRule>,
    /// Direct-read secret allowlist only (secrets ONLY used via `egress.inject_secret` are NOT here).
    pub secrets: Vec<String>,
    pub cas: Vec<CasCapRule>,
    pub streams: Vec<StreamCapRule>,
    pub leases: Vec<LeaseCapRule>,
}

/// Per-object capability specification (`V1` legacy or `V2` granular fail-closed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObjectCaps {
    V1(ObjectCapsV1),
    V2(ObjectCapsV2),
}

impl Default for ObjectCaps {
    fn default() -> Self {
        Self::V1(ObjectCapsV1::default())
    }
}

impl ObjectCaps {
    pub fn empty_v2() -> Self {
        Self::V2(ObjectCapsV2::default())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectSpec {
    pub name: String,
    pub kind: ObjectKind,
    pub module_idx: u16,
    pub export: String,
    pub idle_hibernate_ms: u64,
    pub limits: ObjectLimits,
    pub routes: Vec<RouteSpec>,
    pub crons: Vec<String>,
    pub caps: ObjectCaps,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestBody {
    pub format_version: u16,
    pub flags: u16,
    pub app_name: String,
    pub version: u64,
    pub pulley_abi_hash: [u8; 32],
    pub modules: Vec<ModuleMeta>,
    pub databases: Vec<DbSpec>,
    pub streams: Vec<StreamSpec>,
    pub secrets: Vec<String>,
    pub objects: Vec<ObjectSpec>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppBundle<'a> {
    pub sig: &'a [u8; 64],
    pub manifest_bytes: &'a [u8],
    pub manifest: ManifestBody,
    pub modules: Vec<&'a [u8]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManifestError {
    BadMagic,
    BadLength,
    TrailingBytes,
    UnsupportedFormatVersion,
    NonZeroFlags,
    InvalidUtf8,
    UnsortedOrDuplicate,
    TooManyItems,
    ManifestTooLarge,
    BundleTooLarge,
    AbiMismatch,
    InvalidAppName,
    InvalidVersion,
    InvalidModuleTable,
    UnreferencedModule,
    DuplicateModuleDigest,
    InvalidDatabaseName,
    InvalidStreamName,
    InvalidSecretName,
    InvalidObjectName,
    InvalidObjectKind,
    InvalidExportName,
    InvalidModuleIndex,
    WorkerHibernateNonZero,
    LimitsOutOfBounds,
    TotalMemoryExceeded,
    RouteOnNonWorker,
    InvalidRoute,
    CronsNotImplemented,
    CapsVersionMismatch,
    InvalidCapOps,
    EmptyCapList,
    InvalidSqlIdent,
    InvalidBranchPattern,
    InvalidPrincipalBind,
    InvalidMethodName,
    InvalidKeyPattern,
    InvalidEgressPath,
    InvalidInjectHeader,
    InvalidCasPrefix,
    InvalidEventType,
    UnknownDoTarget,
    DoTargetIsWorker,
    UnknownDatabaseTarget,
    UnknownStreamTarget,
    InvalidLeasePattern,
    UnknownSecretTarget,
    InvalidEgressPattern,
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BadMagic => "bad ALKRAP01 magic",
            Self::BadLength => "bad ALKRAP01 length",
            Self::TrailingBytes => "trailing bytes in manifest/bundle",
            Self::UnsupportedFormatVersion => "unsupported manifest format_version",
            Self::NonZeroFlags => "non-zero reserved flags",
            Self::InvalidUtf8 => "invalid UTF-8 string",
            Self::UnsortedOrDuplicate => "unsorted or duplicate list entry",
            Self::TooManyItems => "list exceeds hard limit",
            Self::ManifestTooLarge => "manifest exceeds 8 KiB limit",
            Self::BundleTooLarge => "bundle exceeds 4 MiB limit",
            Self::AbiMismatch => "pulley_abi_hash mismatch",
            Self::InvalidAppName => "invalid app name",
            Self::InvalidVersion => "version must be > 0",
            Self::InvalidModuleTable => "invalid module table",
            Self::UnreferencedModule => "unreferenced module in table",
            Self::DuplicateModuleDigest => "duplicate cwasm_sha256 in module table",
            Self::InvalidDatabaseName => "invalid database name",
            Self::InvalidStreamName => "invalid stream name",
            Self::InvalidSecretName => "invalid secret name",
            Self::InvalidObjectName => "invalid object name",
            Self::InvalidObjectKind => "invalid object kind",
            Self::InvalidExportName => "invalid export name",
            Self::InvalidModuleIndex => "object module_idx out of bounds",
            Self::WorkerHibernateNonZero => "worker idle_hibernate_ms must be 0",
            Self::LimitsOutOfBounds => "object limits out of bounds",
            Self::TotalMemoryExceeded => "sum(max_memory_kib) exceeds app memory ceiling",
            Self::RouteOnNonWorker => "routes are only permitted on worker objects",
            Self::InvalidRoute => "invalid route host or path_prefix",
            Self::CronsNotImplemented => "crons are not implemented yet",
            Self::CapsVersionMismatch => "object caps variant does not match format_version",
            Self::InvalidCapOps => "invalid or zero capability op bits",
            Self::EmptyCapList => "empty capability sub-list (fail-closed)",
            Self::InvalidSqlIdent => "invalid SQL table or column identifier",
            Self::InvalidBranchPattern => "invalid database branch pattern",
            Self::InvalidPrincipalBind => "invalid principal binding ($self invalid on worker)",
            Self::InvalidMethodName => "invalid DO RPC method name",
            Self::InvalidKeyPattern => "invalid DO/lease key pattern",
            Self::InvalidEgressPath => "invalid egress path pattern",
            Self::InvalidInjectHeader => "invalid or forbidden egress inject_secret header",
            Self::InvalidCasPrefix => "invalid CAS prefix pattern",
            Self::InvalidEventType => "invalid stream event_type identifier",
            Self::UnknownDoTarget => "caps.dos target does not exist",
            Self::DoTargetIsWorker => "caps.dos cannot target a worker object",
            Self::UnknownDatabaseTarget => "caps.db target not declared in [db.*]",
            Self::UnknownStreamTarget => "caps.streams target not declared in [stream.*]",
            Self::InvalidLeasePattern => "invalid caps.leases pattern",
            Self::UnknownSecretTarget => "secret not declared in top-level secrets",
            Self::InvalidEgressPattern => "invalid caps.egress pattern",
        })
    }
}

fn push_len_str8(out: &mut Vec<u8>, s: &str) -> Result<(), ManifestError> {
    let len = u8::try_from(s.len()).map_err(|_| ManifestError::BadLength)?;
    out.push(len);
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn push_sorted_str_list(
    out: &mut Vec<u8>,
    items: &[String],
    max_len: usize,
) -> Result<(), ManifestError> {
    check_sorted_unique_keys(items, max_len, |s| s.as_bytes())?;
    out.extend_from_slice(&(items.len() as u16).to_le_bytes());
    for s in items {
        push_len_str8(out, s)?;
    }
    Ok(())
}

fn check_sorted_unique_keys<'a, T: 'a, K: Ord>(
    items: &'a [T],
    max_len: usize,
    key_fn: impl Fn(&'a T) -> K,
) -> Result<(), ManifestError> {
    if items.len() > max_len {
        return Err(ManifestError::TooManyItems);
    }
    let mut prev: Option<K> = None;
    for item in items {
        let k = key_fn(item);
        if let Some(p) = &prev
            && *p >= k
        {
            return Err(ManifestError::UnsortedOrDuplicate);
        }
        prev = Some(k);
    }
    Ok(())
}

fn encode_caps_v1(out: &mut Vec<u8>, caps: &ObjectCapsV1) -> Result<(), ManifestError> {
    check_sorted_unique_keys(&caps.dos, MAX_CAP_ENTRIES, |x| x.target.as_bytes())?;
    check_sorted_unique_keys(&caps.dbs, MAX_CAP_ENTRIES, |x| x.target.as_bytes())?;
    check_sorted_unique_keys(&caps.streams, MAX_CAP_ENTRIES, |x| x.target.as_bytes())?;
    out.push(caps.cas_ops);
    out.extend_from_slice(&(caps.dos.len() as u16).to_le_bytes());
    for d in &caps.dos {
        push_len_str8(out, &d.target)?;
        out.push(d.ops);
    }
    out.extend_from_slice(&(caps.dbs.len() as u16).to_le_bytes());
    for d in &caps.dbs {
        push_len_str8(out, &d.target)?;
        out.push(d.ops);
    }
    out.extend_from_slice(&(caps.streams.len() as u16).to_le_bytes());
    for s in &caps.streams {
        push_len_str8(out, &s.target)?;
        out.push(s.ops);
    }
    push_sorted_str_list(out, &caps.leases, MAX_CAP_ENTRIES)?;
    push_sorted_str_list(out, &caps.secrets, MAX_CAP_ENTRIES)?;
    push_sorted_str_list(out, &caps.egress, MAX_CAP_ENTRIES)?;
    Ok(())
}

fn encode_caps_v2(out: &mut Vec<u8>, caps: &ObjectCapsV2) -> Result<(), ManifestError> {
    // 1. DB rules (sorted unique by `(db, table, branches, ops)`).
    check_sorted_unique_keys(&caps.dbs, MAX_CAP_ENTRIES, |r| {
        (r.db.as_bytes(), r.table.as_bytes(), r.branches.as_slice(), r.ops)
    })?;
    out.extend_from_slice(&(caps.dbs.len() as u16).to_le_bytes());
    for r in &caps.dbs {
        push_len_str8(out, &r.db)?;
        push_len_str8(out, &r.table)?;
        push_sorted_str_list(out, &r.branches, MAX_SUB_CAP_ITEMS)?;
        out.push(r.ops);
        match &r.columns {
            None => out.push(0),
            Some(cols) => {
                out.push(1);
                push_sorted_str_list(out, cols, MAX_SUB_CAP_ITEMS)?;
            }
        }
        match &r.row_scope {
            None => out.push(0),
            Some(rs) => {
                out.push(1);
                push_len_str8(out, &rs.column)?;
                out.push(rs.bind as u8);
            }
        }
        out.extend_from_slice(&r.max_rows.to_le_bytes());
    }

    // 2. DO rules (sorted unique by `(target, key_pat, mode, methods)`).
    check_sorted_unique_keys(&caps.dos, MAX_CAP_ENTRIES, |r| {
        (
            r.target.as_bytes(),
            r.key_pat.as_bytes(),
            r.mode,
            r.methods.as_slice(),
        )
    })?;
    out.extend_from_slice(&(caps.dos.len() as u16).to_le_bytes());
    for r in &caps.dos {
        push_len_str8(out, &r.target)?;
        push_sorted_str_list(out, &r.methods, MAX_SUB_CAP_ITEMS)?;
        out.push(r.mode);
        push_len_str8(out, &r.key_pat)?;
        out.push(u8::from(r.allow_create));
        out.extend_from_slice(&r.max_payload_bytes.to_le_bytes());
        out.extend_from_slice(&r.max_calls_per_req.to_le_bytes());
    }

    // 3. Egress rules (sorted unique by `(host, methods, paths)`).
    check_sorted_unique_keys(&caps.egress, MAX_CAP_ENTRIES, |r| {
        (r.host.as_bytes(), r.methods, r.paths.as_slice())
    })?;
    out.extend_from_slice(&(caps.egress.len() as u16).to_le_bytes());
    for r in &caps.egress {
        push_len_str8(out, &r.host)?;
        out.push(r.methods);
        push_sorted_str_list(out, &r.paths, MAX_SUB_CAP_ITEMS)?;
        match &r.inject_secret {
            None => out.push(0),
            Some(inj) => {
                out.push(1);
                push_len_str8(out, &inj.header)?;
                push_len_str8(out, &inj.secret)?;
            }
        }
        out.extend_from_slice(&r.max_req_bytes.to_le_bytes());
        out.extend_from_slice(&r.max_resp_bytes.to_le_bytes());
    }

    // 4. Direct-read secrets.
    push_sorted_str_list(out, &caps.secrets, MAX_CAP_ENTRIES)?;

    // 5. CAS rules (sorted unique by `(prefixes, ops, immutable)`).
    check_sorted_unique_keys(&caps.cas, MAX_CAP_ENTRIES, |r| {
        (r.prefixes.as_slice(), r.ops, r.immutable)
    })?;
    out.extend_from_slice(&(caps.cas.len() as u16).to_le_bytes());
    for r in &caps.cas {
        push_sorted_str_list(out, &r.prefixes, MAX_SUB_CAP_ITEMS)?;
        out.push(r.ops);
        out.push(u8::from(r.immutable));
        out.extend_from_slice(&r.max_object_bytes.to_le_bytes());
    }

    // 6. Stream rules (sorted unique by `(stream, ops)`).
    check_sorted_unique_keys(&caps.streams, MAX_CAP_ENTRIES, |r| {
        (r.stream.as_bytes(), r.ops)
    })?;
    out.extend_from_slice(&(caps.streams.len() as u16).to_le_bytes());
    for r in &caps.streams {
        push_len_str8(out, &r.stream)?;
        out.push(r.ops);
        match &r.event_types {
            None => out.push(0),
            Some(evs) => {
                out.push(1);
                push_sorted_str_list(out, evs, MAX_SUB_CAP_ITEMS)?;
            }
        }
        out.extend_from_slice(&r.max_event_bytes.to_le_bytes());
    }

    // 7. Lease rules (sorted unique by `(keys, ops)`).
    check_sorted_unique_keys(&caps.leases, MAX_CAP_ENTRIES, |r| {
        (r.keys.as_slice(), r.ops)
    })?;
    out.extend_from_slice(&(caps.leases.len() as u16).to_le_bytes());
    for r in &caps.leases {
        push_sorted_str_list(out, &r.keys, MAX_SUB_CAP_ITEMS)?;
        out.push(r.ops);
        out.extend_from_slice(&r.max_ttl_ms.to_le_bytes());
    }

    Ok(())
}

/// Encode `ManifestBody` (`format_version = 1` or `2`) into canonical little-endian binary form.
pub fn encode_manifest_body(m: &ManifestBody) -> Result<Vec<u8>, ManifestError> {
    if !matches!(m.format_version, APP_MANIFEST_FORMAT_V1 | APP_MANIFEST_FORMAT_V2) {
        return Err(ManifestError::UnsupportedFormatVersion);
    }
    if m.flags != 0 {
        return Err(ManifestError::NonZeroFlags);
    }
    if m.modules.is_empty() || m.modules.len() > MAX_APP_MODULES {
        return Err(ManifestError::InvalidModuleTable);
    }
    if m.objects.is_empty() || m.objects.len() > MAX_OBJECTS_PER_APP {
        return Err(ManifestError::TooManyItems);
    }
    check_sorted_unique_keys(&m.databases, MAX_DATABASES_PER_APP, |d| d.name.as_bytes())?;
    check_sorted_unique_keys(&m.streams, MAX_STREAMS_PER_APP, |s| s.name.as_bytes())?;
    check_sorted_unique_keys(&m.secrets, MAX_SECRETS_PER_APP, |s| s.as_bytes())?;
    check_sorted_unique_keys(&m.objects, MAX_OBJECTS_PER_APP, |o| o.name.as_bytes())?;

    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(&m.format_version.to_le_bytes());
    out.extend_from_slice(&m.flags.to_le_bytes());
    push_len_str8(&mut out, &m.app_name)?;
    out.extend_from_slice(&m.version.to_le_bytes());
    out.extend_from_slice(&m.pulley_abi_hash);

    out.extend_from_slice(&(m.modules.len() as u16).to_le_bytes());
    for md in &m.modules {
        out.extend_from_slice(&md.cwasm_sha256);
        out.extend_from_slice(&md.cwasm_len.to_le_bytes());
        out.extend_from_slice(&md.wasm_sha256);
    }

    out.extend_from_slice(&(m.databases.len() as u16).to_le_bytes());
    for db in &m.databases {
        push_len_str8(&mut out, &db.name)?;
        out.extend_from_slice(&db.idle_suspend_ms.to_le_bytes());
    }

    out.extend_from_slice(&(m.streams.len() as u16).to_le_bytes());
    for st in &m.streams {
        push_len_str8(&mut out, &st.name)?;
        out.extend_from_slice(&st.retention_ms.to_le_bytes());
    }

    push_sorted_str_list(&mut out, &m.secrets, MAX_SECRETS_PER_APP)?;

    out.extend_from_slice(&(m.objects.len() as u16).to_le_bytes());
    for obj in &m.objects {
        check_sorted_unique_keys(&obj.routes, MAX_ROUTES_PER_OBJECT, |r| {
            (r.host.as_bytes(), r.path_prefix.as_bytes())
        })?;
        check_sorted_unique_keys(&obj.crons, MAX_CRONS_PER_OBJECT, |c| c.as_bytes())?;

        push_len_str8(&mut out, &obj.name)?;
        out.push(obj.kind as u8);
        out.extend_from_slice(&obj.module_idx.to_le_bytes());
        push_len_str8(&mut out, &obj.export)?;
        out.extend_from_slice(&obj.idle_hibernate_ms.to_le_bytes());
        out.extend_from_slice(&obj.limits.max_fuel.to_le_bytes());
        out.extend_from_slice(&obj.limits.max_memory_kib.to_le_bytes());
        out.extend_from_slice(&obj.limits.max_turns.to_le_bytes());
        out.extend_from_slice(&obj.limits.reply_timeout_ms.to_le_bytes());

        out.extend_from_slice(&(obj.routes.len() as u16).to_le_bytes());
        for r in &obj.routes {
            push_len_str8(&mut out, &r.host)?;
            push_len_str8(&mut out, &r.path_prefix)?;
        }

        push_sorted_str_list(&mut out, &obj.crons, MAX_CRONS_PER_OBJECT)?;

        match (m.format_version, &obj.caps) {
            (APP_MANIFEST_FORMAT_V1, ObjectCaps::V1(c)) => encode_caps_v1(&mut out, c)?,
            (APP_MANIFEST_FORMAT_V2, ObjectCaps::V2(c)) => encode_caps_v2(&mut out, c)?,
            _ => return Err(ManifestError::CapsVersionMismatch),
        }
    }

    if out.len() > MAX_APP_MANIFEST_BYTES {
        return Err(ManifestError::ManifestTooLarge);
    }
    Ok(out)
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], ManifestError> {
        let end = self.pos.checked_add(n).ok_or(ManifestError::BadLength)?;
        let slice = self.buf.get(self.pos..end).ok_or(ManifestError::BadLength)?;
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, ManifestError> {
        Ok(self.take(1)?[0])
    }

    fn bool_u8(&mut self) -> Result<bool, ManifestError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ManifestError::BadLength),
        }
    }

    fn u16(&mut self) -> Result<u16, ManifestError> {
        let b: [u8; 2] = self.take(2)?.try_into().map_err(|_| ManifestError::BadLength)?;
        Ok(u16::from_le_bytes(b))
    }

    fn u32(&mut self) -> Result<u32, ManifestError> {
        let b: [u8; 4] = self.take(4)?.try_into().map_err(|_| ManifestError::BadLength)?;
        Ok(u32::from_le_bytes(b))
    }

    fn u64(&mut self) -> Result<u64, ManifestError> {
        let b: [u8; 8] = self.take(8)?.try_into().map_err(|_| ManifestError::BadLength)?;
        Ok(u64::from_le_bytes(b))
    }

    fn hash32(&mut self) -> Result<[u8; 32], ManifestError> {
        self.take(32)?.try_into().map_err(|_| ManifestError::BadLength)
    }

    fn len_str8(&mut self) -> Result<String, ManifestError> {
        let len = self.u8()? as usize;
        let bytes = self.take(len)?;
        let s = core::str::from_utf8(bytes).map_err(|_| ManifestError::InvalidUtf8)?;
        Ok(String::from(s))
    }

    fn read_target_ops_list(&mut self, max_len: usize) -> Result<Vec<TargetOps>, ManifestError> {
        let count = self.u16()? as usize;
        if count > max_len {
            return Err(ManifestError::TooManyItems);
        }
        let mut out: Vec<TargetOps> = Vec::with_capacity(count);
        for _ in 0..count {
            let target = self.len_str8()?;
            let ops = self.u8()?;
            if let Some(prev) = out.last()
                && prev.target.as_bytes() >= target.as_bytes()
            {
                return Err(ManifestError::UnsortedOrDuplicate);
            }
            out.push(TargetOps { target, ops });
        }
        Ok(out)
    }

    fn read_sorted_str_list(&mut self, max_len: usize) -> Result<Vec<String>, ManifestError> {
        let count = self.u16()? as usize;
        if count > max_len {
            return Err(ManifestError::TooManyItems);
        }
        let mut out: Vec<String> = Vec::with_capacity(count);
        for _ in 0..count {
            let s = self.len_str8()?;
            if let Some(prev) = out.last()
                && prev.as_bytes() >= s.as_bytes()
            {
                return Err(ManifestError::UnsortedOrDuplicate);
            }
            out.push(s);
        }
        Ok(out)
    }

    fn read_caps_v1(&mut self) -> Result<ObjectCapsV1, ManifestError> {
        let cas_ops = self.u8()?;
        let dos = self.read_target_ops_list(MAX_CAP_ENTRIES)?;
        let dbs = self.read_target_ops_list(MAX_CAP_ENTRIES)?;
        let streams = self.read_target_ops_list(MAX_CAP_ENTRIES)?;
        let leases = self.read_sorted_str_list(MAX_CAP_ENTRIES)?;
        let secrets = self.read_sorted_str_list(MAX_CAP_ENTRIES)?;
        let egress = self.read_sorted_str_list(MAX_CAP_ENTRIES)?;
        Ok(ObjectCapsV1 {
            cas_ops,
            dos,
            dbs,
            streams,
            leases,
            secrets,
            egress,
        })
    }

    fn read_caps_v2(&mut self) -> Result<ObjectCapsV2, ManifestError> {
        // 1. DB rules
        let db_count = self.u16()? as usize;
        if db_count > MAX_CAP_ENTRIES {
            return Err(ManifestError::TooManyItems);
        }
        let mut dbs: Vec<DbCapRule> = Vec::with_capacity(db_count);
        for _ in 0..db_count {
            let db = self.len_str8()?;
            let table = self.len_str8()?;
            let branches = self.read_sorted_str_list(MAX_SUB_CAP_ITEMS)?;
            let ops = self.u8()?;
            if let Some(prev) = dbs.last()
                && (
                    prev.db.as_bytes(),
                    prev.table.as_bytes(),
                    prev.branches.as_slice(),
                    prev.ops,
                ) >= (db.as_bytes(), table.as_bytes(), branches.as_slice(), ops)
            {
                return Err(ManifestError::UnsortedOrDuplicate);
            }
            let columns = if self.bool_u8()? {
                Some(self.read_sorted_str_list(MAX_SUB_CAP_ITEMS)?)
            } else {
                None
            };
            let row_scope = if self.bool_u8()? {
                let column = self.len_str8()?;
                let bind = PrincipalBind::from_u8(self.u8()?)
                    .ok_or(ManifestError::InvalidPrincipalBind)?;
                Some(RowScope { column, bind })
            } else {
                None
            };
            let max_rows = self.u32()?;
            dbs.push(DbCapRule {
                db,
                table,
                branches,
                ops,
                columns,
                row_scope,
                max_rows,
            });
        }

        // 2. DO rules
        let do_count = self.u16()? as usize;
        if do_count > MAX_CAP_ENTRIES {
            return Err(ManifestError::TooManyItems);
        }
        let mut dos: Vec<DoCapRule> = Vec::with_capacity(do_count);
        for _ in 0..do_count {
            let target = self.len_str8()?;
            let methods = self.read_sorted_str_list(MAX_SUB_CAP_ITEMS)?;
            let mode = self.u8()?;
            let key_pat = self.len_str8()?;
            if let Some(prev) = dos.last()
                && (
                    prev.target.as_bytes(),
                    prev.key_pat.as_bytes(),
                    prev.mode,
                    prev.methods.as_slice(),
                ) >= (target.as_bytes(), key_pat.as_bytes(), mode, methods.as_slice())
            {
                return Err(ManifestError::UnsortedOrDuplicate);
            }
            let allow_create = self.bool_u8()?;
            let max_payload_bytes = self.u32()?;
            let max_calls_per_req = self.u16()?;
            dos.push(DoCapRule {
                target,
                methods,
                mode,
                key_pat,
                allow_create,
                max_payload_bytes,
                max_calls_per_req,
            });
        }

        // 3. Egress rules
        let eg_count = self.u16()? as usize;
        if eg_count > MAX_CAP_ENTRIES {
            return Err(ManifestError::TooManyItems);
        }
        let mut egress: Vec<EgressCapRule> = Vec::with_capacity(eg_count);
        for _ in 0..eg_count {
            let host = self.len_str8()?;
            let methods = self.u8()?;
            let paths = self.read_sorted_str_list(MAX_SUB_CAP_ITEMS)?;
            if let Some(prev) = egress.last()
                && (prev.host.as_bytes(), prev.methods, prev.paths.as_slice())
                    >= (host.as_bytes(), methods, paths.as_slice())
            {
                return Err(ManifestError::UnsortedOrDuplicate);
            }
            let inject_secret = if self.bool_u8()? {
                let header = self.len_str8()?;
                let secret = self.len_str8()?;
                Some(SecretHeaderInjection { header, secret })
            } else {
                None
            };
            let max_req_bytes = self.u32()?;
            let max_resp_bytes = self.u32()?;
            egress.push(EgressCapRule {
                host,
                methods,
                paths,
                inject_secret,
                max_req_bytes,
                max_resp_bytes,
            });
        }

        // 4. Direct-read secrets
        let secrets = self.read_sorted_str_list(MAX_CAP_ENTRIES)?;

        // 5. CAS rules
        let cas_count = self.u16()? as usize;
        if cas_count > MAX_CAP_ENTRIES {
            return Err(ManifestError::TooManyItems);
        }
        let mut cas: Vec<CasCapRule> = Vec::with_capacity(cas_count);
        for _ in 0..cas_count {
            let prefixes = self.read_sorted_str_list(MAX_SUB_CAP_ITEMS)?;
            let ops = self.u8()?;
            let immutable = self.bool_u8()?;
            if let Some(prev) = cas.last()
                && (prev.prefixes.as_slice(), prev.ops, prev.immutable)
                    >= (prefixes.as_slice(), ops, immutable)
            {
                return Err(ManifestError::UnsortedOrDuplicate);
            }
            let max_object_bytes = self.u32()?;
            cas.push(CasCapRule {
                prefixes,
                ops,
                immutable,
                max_object_bytes,
            });
        }

        // 6. Stream rules
        let st_count = self.u16()? as usize;
        if st_count > MAX_CAP_ENTRIES {
            return Err(ManifestError::TooManyItems);
        }
        let mut streams: Vec<StreamCapRule> = Vec::with_capacity(st_count);
        for _ in 0..st_count {
            let stream = self.len_str8()?;
            let ops = self.u8()?;
            if let Some(prev) = streams.last()
                && (prev.stream.as_bytes(), prev.ops) >= (stream.as_bytes(), ops)
            {
                return Err(ManifestError::UnsortedOrDuplicate);
            }
            let event_types = if self.bool_u8()? {
                Some(self.read_sorted_str_list(MAX_SUB_CAP_ITEMS)?)
            } else {
                None
            };
            let max_event_bytes = self.u32()?;
            streams.push(StreamCapRule {
                stream,
                ops,
                event_types,
                max_event_bytes,
            });
        }

        // 7. Lease rules
        let lease_count = self.u16()? as usize;
        if lease_count > MAX_CAP_ENTRIES {
            return Err(ManifestError::TooManyItems);
        }
        let mut leases: Vec<LeaseCapRule> = Vec::with_capacity(lease_count);
        for _ in 0..lease_count {
            let keys = self.read_sorted_str_list(MAX_SUB_CAP_ITEMS)?;
            let ops = self.u8()?;
            if let Some(prev) = leases.last()
                && (prev.keys.as_slice(), prev.ops) >= (keys.as_slice(), ops)
            {
                return Err(ManifestError::UnsortedOrDuplicate);
            }
            let max_ttl_ms = self.u32()?;
            leases.push(LeaseCapRule {
                keys,
                ops,
                max_ttl_ms,
            });
        }

        Ok(ObjectCapsV2 {
            dbs,
            dos,
            egress,
            secrets,
            cas,
            streams,
            leases,
        })
    }

    fn is_eof(&self) -> bool {
        self.pos == self.buf.len()
    }
}

/// Strictly decode canonical `ManifestBody` bytes (`format_version = 1` or `2`, `flags == 0`,
/// bounded counts, strictly sorted-unique lists, and exact length with zero trailing bytes).
pub fn decode_manifest_body(buf: &[u8]) -> Result<ManifestBody, ManifestError> {
    if buf.is_empty() || buf.len() > MAX_APP_MANIFEST_BYTES {
        return Err(ManifestError::BadLength);
    }
    let mut cur = Cursor::new(buf);
    let format_version = cur.u16()?;
    if !matches!(format_version, APP_MANIFEST_FORMAT_V1 | APP_MANIFEST_FORMAT_V2) {
        return Err(ManifestError::UnsupportedFormatVersion);
    }
    let flags = cur.u16()?;
    if flags != 0 {
        return Err(ManifestError::NonZeroFlags);
    }
    let app_name = cur.len_str8()?;
    let version = cur.u64()?;
    let pulley_abi_hash = cur.hash32()?;

    let mod_count = cur.u16()? as usize;
    if mod_count == 0 || mod_count > MAX_APP_MODULES {
        return Err(ManifestError::InvalidModuleTable);
    }
    let mut modules = Vec::with_capacity(mod_count);
    for _ in 0..mod_count {
        let cwasm_sha256 = cur.hash32()?;
        let cwasm_len = cur.u32()?;
        let wasm_sha256 = cur.hash32()?;
        modules.push(ModuleMeta {
            cwasm_sha256,
            cwasm_len,
            wasm_sha256,
        });
    }

    let db_count = cur.u16()? as usize;
    if db_count > MAX_DATABASES_PER_APP {
        return Err(ManifestError::TooManyItems);
    }
    let mut databases: Vec<DbSpec> = Vec::with_capacity(db_count);
    for _ in 0..db_count {
        let name = cur.len_str8()?;
        let idle_suspend_ms = cur.u64()?;
        if let Some(prev) = databases.last()
            && prev.name.as_bytes() >= name.as_bytes()
        {
            return Err(ManifestError::UnsortedOrDuplicate);
        }
        databases.push(DbSpec {
            name,
            idle_suspend_ms,
        });
    }

    let st_count = cur.u16()? as usize;
    if st_count > MAX_STREAMS_PER_APP {
        return Err(ManifestError::TooManyItems);
    }
    let mut streams: Vec<StreamSpec> = Vec::with_capacity(st_count);
    for _ in 0..st_count {
        let name = cur.len_str8()?;
        let retention_ms = cur.u64()?;
        if let Some(prev) = streams.last()
            && prev.name.as_bytes() >= name.as_bytes()
        {
            return Err(ManifestError::UnsortedOrDuplicate);
        }
        streams.push(StreamSpec { name, retention_ms });
    }

    let secrets = cur.read_sorted_str_list(MAX_SECRETS_PER_APP)?;

    let obj_count = cur.u16()? as usize;
    if obj_count == 0 || obj_count > MAX_OBJECTS_PER_APP {
        return Err(ManifestError::TooManyItems);
    }
    let mut objects: Vec<ObjectSpec> = Vec::with_capacity(obj_count);
    for _ in 0..obj_count {
        let name = cur.len_str8()?;
        if let Some(prev) = objects.last()
            && prev.name.as_bytes() >= name.as_bytes()
        {
            return Err(ManifestError::UnsortedOrDuplicate);
        }
        let kind = ObjectKind::from_u8(cur.u8()?).ok_or(ManifestError::InvalidObjectKind)?;
        let module_idx = cur.u16()?;
        let export = cur.len_str8()?;
        let idle_hibernate_ms = cur.u64()?;
        let limits = ObjectLimits {
            max_fuel: cur.u64()?,
            max_memory_kib: cur.u32()?,
            max_turns: cur.u16()?,
            reply_timeout_ms: cur.u32()?,
        };

        let r_count = cur.u16()? as usize;
        if r_count > MAX_ROUTES_PER_OBJECT {
            return Err(ManifestError::TooManyItems);
        }
        let mut routes: Vec<RouteSpec> = Vec::with_capacity(r_count);
        for _ in 0..r_count {
            let host = cur.len_str8()?;
            let path_prefix = cur.len_str8()?;
            if let Some(prev) = routes.last()
                && (prev.host.as_bytes(), prev.path_prefix.as_bytes())
                    >= (host.as_bytes(), path_prefix.as_bytes())
            {
                return Err(ManifestError::UnsortedOrDuplicate);
            }
            routes.push(RouteSpec { host, path_prefix });
        }

        let crons = cur.read_sorted_str_list(MAX_CRONS_PER_OBJECT)?;

        let caps = if format_version == APP_MANIFEST_FORMAT_V1 {
            ObjectCaps::V1(cur.read_caps_v1()?)
        } else {
            ObjectCaps::V2(cur.read_caps_v2()?)
        };

        objects.push(ObjectSpec {
            name,
            kind,
            module_idx,
            export,
            idle_hibernate_ms,
            limits,
            routes,
            crons,
            caps,
        });
    }

    if !cur.is_eof() {
        return Err(ManifestError::TrailingBytes);
    }

    Ok(ManifestBody {
        format_version,
        flags,
        app_name,
        version,
        pulley_abi_hash,
        modules,
        databases,
        streams,
        secrets,
        objects,
    })
}

fn validate_caps_v1(m: &ManifestBody, caps: &ObjectCapsV1) -> Result<(), ManifestError> {
    if (caps.cas_ops & !(CAP_CAS_READ | CAP_CAS_WRITE)) != 0 {
        return Err(ManifestError::InvalidCapOps);
    }
    check_sorted_unique_keys(&caps.dos, MAX_CAP_ENTRIES, |x| x.target.as_bytes())?;
    for d in &caps.dos {
        if d.ops == 0 || (d.ops & !(CAP_DO_CALL | CAP_DO_CAST)) != 0 {
            return Err(ManifestError::InvalidCapOps);
        }
        if !is_valid_app_name(d.target.as_bytes()) {
            return Err(ManifestError::UnknownDoTarget);
        }
        let Some(target_obj) = m.objects.iter().find(|o| o.name == d.target) else {
            return Err(ManifestError::UnknownDoTarget);
        };
        if target_obj.kind == ObjectKind::Worker {
            return Err(ManifestError::DoTargetIsWorker);
        }
    }
    check_sorted_unique_keys(&caps.dbs, MAX_CAP_ENTRIES, |x| x.target.as_bytes())?;
    for d in &caps.dbs {
        let valid = CAP_DB_RO | CAP_DB_RW | CAP_DB_BRANCH;
        if d.ops == 0 || (d.ops & !valid) != 0 {
            return Err(ManifestError::InvalidCapOps);
        }
        if (d.ops & CAP_DB_RW) != 0 && (d.ops & CAP_DB_RO) == 0 {
            return Err(ManifestError::InvalidCapOps);
        }
        if !m.databases.iter().any(|db| db.name == d.target) {
            return Err(ManifestError::UnknownDatabaseTarget);
        }
    }
    check_sorted_unique_keys(&caps.streams, MAX_CAP_ENTRIES, |x| x.target.as_bytes())?;
    for s in &caps.streams {
        if s.ops == 0 || (s.ops & !(CAP_STREAM_PRODUCE | CAP_STREAM_CONSUME)) != 0 {
            return Err(ManifestError::InvalidCapOps);
        }
        if !m.streams.iter().any(|st| st.name == s.target) {
            return Err(ManifestError::UnknownStreamTarget);
        }
    }
    check_sorted_unique_keys(&caps.leases, MAX_CAP_ENTRIES, |x| x.as_bytes())?;
    for l in &caps.leases {
        if !is_valid_lease_pattern(l.as_bytes()) {
            return Err(ManifestError::InvalidLeasePattern);
        }
    }
    check_sorted_unique_keys(&caps.secrets, MAX_CAP_ENTRIES, |x| x.as_bytes())?;
    for s in &caps.secrets {
        if !is_valid_secret_name(s.as_bytes()) || !m.secrets.iter().any(|top| top == s) {
            return Err(ManifestError::UnknownSecretTarget);
        }
    }
    check_sorted_unique_keys(&caps.egress, MAX_CAP_ENTRIES, |x| x.as_bytes())?;
    for e in &caps.egress {
        if !is_valid_egress_pattern(e.as_bytes()) {
            return Err(ManifestError::InvalidEgressPattern);
        }
    }
    Ok(())
}

fn validate_caps_v2(
    m: &ManifestBody,
    caller_kind: ObjectKind,
    caps: &ObjectCapsV2,
) -> Result<(), ManifestError> {
    // 1. DB rules (strictly fail-closed: non-zero ops, non-empty branches, valid table/cols, non-zero max_rows).
    check_sorted_unique_keys(&caps.dbs, MAX_CAP_ENTRIES, |r| {
        (r.db.as_bytes(), r.table.as_bytes(), r.branches.as_slice(), r.ops)
    })?;
    for r in &caps.dbs {
        if !m.databases.iter().any(|db| db.name == r.db) {
            return Err(ManifestError::UnknownDatabaseTarget);
        }
        if !is_valid_sql_ident(r.table.as_bytes()) {
            return Err(ManifestError::InvalidSqlIdent);
        }
        if r.branches.is_empty() {
            return Err(ManifestError::EmptyCapList);
        }
        check_sorted_unique_keys(&r.branches, MAX_SUB_CAP_ITEMS, |b| b.as_bytes())?;
        for b in &r.branches {
            if !is_valid_branch_pattern(b.as_bytes()) {
                return Err(ManifestError::InvalidBranchPattern);
            }
        }
        if r.ops == 0 || (r.ops & !DB_OP_ALL_MASK) != 0 {
            return Err(ManifestError::InvalidCapOps);
        }
        if let Some(cols) = &r.columns {
            if cols.is_empty() {
                return Err(ManifestError::EmptyCapList);
            }
            check_sorted_unique_keys(cols, MAX_SUB_CAP_ITEMS, |c| c.as_bytes())?;
            for c in cols {
                if !is_valid_sql_ident(c.as_bytes()) {
                    return Err(ManifestError::InvalidSqlIdent);
                }
            }
        }
        if let Some(rs) = &r.row_scope {
            if !is_valid_sql_ident(rs.column.as_bytes()) {
                return Err(ManifestError::InvalidSqlIdent);
            }
            if rs.bind == PrincipalBind::SelfKey && caller_kind == ObjectKind::Worker {
                return Err(ManifestError::InvalidPrincipalBind);
            }
        }
        if r.max_rows == 0 || r.max_rows > OS_MAX_DB_MAX_ROWS {
            return Err(ManifestError::LimitsOutOfBounds);
        }
    }

    // 2. DO rules (non-empty methods, non-zero mode, valid key_pat, intra-app non-Worker target).
    check_sorted_unique_keys(&caps.dos, MAX_CAP_ENTRIES, |r| {
        (
            r.target.as_bytes(),
            r.key_pat.as_bytes(),
            r.mode,
            r.methods.as_slice(),
        )
    })?;
    for r in &caps.dos {
        if !is_valid_app_name(r.target.as_bytes()) {
            return Err(ManifestError::UnknownDoTarget);
        }
        let Some(target_obj) = m.objects.iter().find(|o| o.name == r.target) else {
            return Err(ManifestError::UnknownDoTarget);
        };
        if target_obj.kind == ObjectKind::Worker {
            return Err(ManifestError::DoTargetIsWorker);
        }
        if r.methods.is_empty() {
            return Err(ManifestError::EmptyCapList);
        }
        check_sorted_unique_keys(&r.methods, MAX_SUB_CAP_ITEMS, |mth| mth.as_bytes())?;
        for mth in &r.methods {
            if !is_valid_method_name(mth.as_bytes()) {
                return Err(ManifestError::InvalidMethodName);
            }
        }
        if r.mode == 0 || (r.mode & !DO_MODE_ALL_MASK) != 0 {
            return Err(ManifestError::InvalidCapOps);
        }
        // Fail closed: read-only DO calls must never grant instance creation.
        if r.allow_create && r.mode == DO_MODE_RO {
            return Err(ManifestError::InvalidCapOps);
        }
        if !is_valid_do_key_pattern(r.key_pat.as_bytes()) {
            return Err(ManifestError::InvalidKeyPattern);
        }
        if r.key_pat == "$self" && caller_kind == ObjectKind::Worker {
            return Err(ManifestError::InvalidPrincipalBind);
        }
        if r.max_payload_bytes == 0
            || r.max_payload_bytes > OS_MAX_DO_MAX_PAYLOAD_BYTES
            || r.max_calls_per_req == 0
            || r.max_calls_per_req > OS_MAX_DO_MAX_CALLS_PER_REQ
        {
            return Err(ManifestError::LimitsOutOfBounds);
        }
    }

    // 3. Egress rules (valid host, non-zero methods, non-empty paths, validated inject_secret).
    check_sorted_unique_keys(&caps.egress, MAX_CAP_ENTRIES, |r| {
        (r.host.as_bytes(), r.methods, r.paths.as_slice())
    })?;
    for r in &caps.egress {
        if !is_valid_egress_pattern(r.host.as_bytes()) {
            return Err(ManifestError::InvalidEgressPattern);
        }
        if r.methods == 0 || (r.methods & !EGRESS_METHOD_ALL_MASK) != 0 {
            return Err(ManifestError::InvalidCapOps);
        }
        if r.paths.is_empty() {
            return Err(ManifestError::EmptyCapList);
        }
        check_sorted_unique_keys(&r.paths, MAX_SUB_CAP_ITEMS, |p| p.as_bytes())?;
        for p in &r.paths {
            if !is_valid_egress_path_pattern(p.as_bytes()) {
                return Err(ManifestError::InvalidEgressPath);
            }
        }
        if let Some(inj) = &r.inject_secret {
            // Forbid secret injection on wildcard hosts (`*.example.com`) to prevent subdomain exfiltration!
            if r.host.starts_with("*.") || !is_valid_hostname(r.host.as_bytes()) {
                return Err(ManifestError::InvalidEgressPattern);
            }
            if !is_valid_inject_header_name(inj.header.as_bytes()) {
                return Err(ManifestError::InvalidInjectHeader);
            }
            if !is_valid_secret_name(inj.secret.as_bytes())
                || !m.secrets.iter().any(|top| top == &inj.secret)
            {
                return Err(ManifestError::UnknownSecretTarget);
            }
        }
        if r.max_req_bytes == 0
            || r.max_req_bytes > OS_MAX_EGRESS_MAX_BYTES
            || r.max_resp_bytes == 0
            || r.max_resp_bytes > OS_MAX_EGRESS_MAX_BYTES
        {
            return Err(ManifestError::LimitsOutOfBounds);
        }
    }

    // 4. Direct-read secrets.
    check_sorted_unique_keys(&caps.secrets, MAX_CAP_ENTRIES, |s| s.as_bytes())?;
    for s in &caps.secrets {
        if !is_valid_secret_name(s.as_bytes()) || !m.secrets.iter().any(|top| top == s) {
            return Err(ManifestError::UnknownSecretTarget);
        }
    }

    // 5. CAS rules (sorted unique by `(prefixes, ops, immutable)`).
    check_sorted_unique_keys(&caps.cas, MAX_CAP_ENTRIES, |r| {
        (r.prefixes.as_slice(), r.ops, r.immutable)
    })?;
    for r in &caps.cas {
        if r.prefixes.is_empty() {
            return Err(ManifestError::EmptyCapList);
        }
        check_sorted_unique_keys(&r.prefixes, MAX_SUB_CAP_ITEMS, |p| p.as_bytes())?;
        for p in &r.prefixes {
            if !is_valid_cas_prefix_pattern(p.as_bytes()) {
                return Err(ManifestError::InvalidCasPrefix);
            }
            if p.ends_with("/$self/*") && caller_kind == ObjectKind::Worker {
                return Err(ManifestError::InvalidPrincipalBind);
            }
        }
        if r.ops == 0 || (r.ops & !CAS_OP_ALL_MASK) != 0 {
            return Err(ManifestError::InvalidCapOps);
        }
        if r.immutable && (r.ops & CAS_OP_DELETE) != 0 {
            return Err(ManifestError::InvalidCapOps);
        }
        if r.max_object_bytes == 0 || r.max_object_bytes > OS_MAX_CAS_MAX_OBJECT_BYTES {
            return Err(ManifestError::LimitsOutOfBounds);
        }
    }

    // 6. Stream rules (sorted unique by `(stream, ops)`).
    check_sorted_unique_keys(&caps.streams, MAX_CAP_ENTRIES, |r| {
        (r.stream.as_bytes(), r.ops)
    })?;
    for r in &caps.streams {
        if !m.streams.iter().any(|st| st.name == r.stream) {
            return Err(ManifestError::UnknownStreamTarget);
        }
        if r.ops == 0 || (r.ops & !STREAM_OP_ALL_MASK) != 0 {
            return Err(ManifestError::InvalidCapOps);
        }
        if let Some(evs) = &r.event_types {
            if evs.is_empty() {
                return Err(ManifestError::EmptyCapList);
            }
            check_sorted_unique_keys(evs, MAX_SUB_CAP_ITEMS, |e| e.as_bytes())?;
            for e in evs {
                if !is_valid_event_type(e.as_bytes()) {
                    return Err(ManifestError::InvalidEventType);
                }
            }
        }
        if r.max_event_bytes == 0 || r.max_event_bytes > OS_MAX_STREAM_MAX_EVENT_BYTES {
            return Err(ManifestError::LimitsOutOfBounds);
        }
    }

    // 7. Lease rules (sorted unique by `(keys, ops)`).
    check_sorted_unique_keys(&caps.leases, MAX_CAP_ENTRIES, |r| {
        (r.keys.as_slice(), r.ops)
    })?;
    for r in &caps.leases {
        if r.keys.is_empty() {
            return Err(ManifestError::EmptyCapList);
        }
        check_sorted_unique_keys(&r.keys, MAX_SUB_CAP_ITEMS, |k| k.as_bytes())?;
        for k in &r.keys {
            if !is_valid_do_key_pattern(k.as_bytes()) {
                return Err(ManifestError::InvalidLeasePattern);
            }
            if k == "$self" && caller_kind == ObjectKind::Worker {
                return Err(ManifestError::InvalidPrincipalBind);
            }
        }
        if r.ops == 0 || (r.ops & !LEASE_OP_ALL_MASK) != 0 {
            return Err(ManifestError::InvalidCapOps);
        }
        if r.max_ttl_ms == 0 || r.max_ttl_ms > OS_MAX_LEASE_MAX_TTL_MS {
            return Err(ManifestError::LimitsOutOfBounds);
        }
    }

    Ok(())
}

/// Fail-closed semantic validator shared verbatim by `alakir-deploy`, `alakir-tlsd`, and
/// `alakir-wasm-worker`. Enforces every identifier, limit, memory ceiling, reference, and
/// capability invariant for both `format_version = 1` and `format_version = 2`.
pub fn validate_manifest(m: &ManifestBody) -> Result<(), ManifestError> {
    if !matches!(m.format_version, APP_MANIFEST_FORMAT_V1 | APP_MANIFEST_FORMAT_V2) {
        return Err(ManifestError::UnsupportedFormatVersion);
    }
    if m.flags != 0 {
        return Err(ManifestError::NonZeroFlags);
    }
    if !is_valid_app_name(m.app_name.as_bytes()) {
        return Err(ManifestError::InvalidAppName);
    }
    if m.version == 0 || m.version > u64::from(u32::MAX) {
        return Err(ManifestError::InvalidVersion);
    }
    if m.pulley_abi_hash != PULLEY_ABI_HASH {
        return Err(ManifestError::AbiMismatch);
    }
    if m.modules.is_empty() || m.modules.len() > MAX_APP_MODULES {
        return Err(ManifestError::InvalidModuleTable);
    }

    let mut total_cwasm: usize = 0;
    for (i, md) in m.modules.iter().enumerate() {
        let len = md.cwasm_len as usize;
        if len == 0 || len > MAX_APP_TOTAL_CWASM_BYTES {
            return Err(ManifestError::InvalidModuleTable);
        }
        total_cwasm = total_cwasm
            .checked_add(len)
            .ok_or(ManifestError::BundleTooLarge)?;
        if total_cwasm > MAX_APP_TOTAL_CWASM_BYTES {
            return Err(ManifestError::BundleTooLarge);
        }
        for other in &m.modules[i + 1..] {
            if md.cwasm_sha256 == other.cwasm_sha256 {
                return Err(ManifestError::DuplicateModuleDigest);
            }
        }
    }

    check_sorted_unique_keys(&m.databases, MAX_DATABASES_PER_APP, |d| d.name.as_bytes())?;
    for db in &m.databases {
        if !is_valid_app_name(db.name.as_bytes()) {
            return Err(ManifestError::InvalidDatabaseName);
        }
    }

    check_sorted_unique_keys(&m.streams, MAX_STREAMS_PER_APP, |s| s.name.as_bytes())?;
    for st in &m.streams {
        if !is_valid_app_name(st.name.as_bytes()) {
            return Err(ManifestError::InvalidStreamName);
        }
    }

    check_sorted_unique_keys(&m.secrets, MAX_SECRETS_PER_APP, |s| s.as_bytes())?;
    for sec in &m.secrets {
        if !is_valid_secret_name(sec.as_bytes()) {
            return Err(ManifestError::InvalidSecretName);
        }
    }

    if m.objects.is_empty() || m.objects.len() > MAX_OBJECTS_PER_APP {
        return Err(ManifestError::TooManyItems);
    }
    check_sorted_unique_keys(&m.objects, MAX_OBJECTS_PER_APP, |o| o.name.as_bytes())?;

    let mut module_used = [false; MAX_APP_MODULES];
    let mut total_mem_kib: u32 = 0;
    let mut seen_routes: Vec<(&[u8], &[u8])> = Vec::new();

    for obj in &m.objects {
        if !is_valid_app_name(obj.name.as_bytes()) {
            return Err(ManifestError::InvalidObjectName);
        }
        let midx = obj.module_idx as usize;
        if midx >= m.modules.len() {
            return Err(ManifestError::InvalidModuleIndex);
        }
        module_used[midx] = true;

        if !obj.export.is_empty() && !is_valid_export_name(obj.export.as_bytes()) {
            return Err(ManifestError::InvalidExportName);
        }
        if obj.kind == ObjectKind::Worker && obj.idle_hibernate_ms != 0 {
            return Err(ManifestError::WorkerHibernateNonZero);
        }

        let lim = obj.limits;
        if lim.max_fuel == 0
            || lim.max_fuel > OS_MAX_FUEL
            || lim.max_memory_kib < 64
            || lim.max_memory_kib > OS_MAX_OBJECT_MEM_KIB
            || !lim.max_memory_kib.is_multiple_of(64)
            || lim.max_turns == 0
            || lim.max_turns > OS_MAX_TURNS
            || lim.reply_timeout_ms == 0
            || lim.reply_timeout_ms > OS_MAX_REPLY_TIMEOUT_MS
        {
            return Err(ManifestError::LimitsOutOfBounds);
        }
        total_mem_kib = total_mem_kib
            .checked_add(lim.max_memory_kib)
            .ok_or(ManifestError::TotalMemoryExceeded)?;
        if total_mem_kib > OS_MAX_APP_TOTAL_MEM_KIB {
            return Err(ManifestError::TotalMemoryExceeded);
        }

        check_sorted_unique_keys(&obj.routes, MAX_ROUTES_PER_OBJECT, |r| {
            (r.host.as_bytes(), r.path_prefix.as_bytes())
        })?;
        if !obj.routes.is_empty() && obj.kind != ObjectKind::Worker {
            return Err(ManifestError::RouteOnNonWorker);
        }
        for r in &obj.routes {
            if !is_valid_hostname(r.host.as_bytes())
                || !is_valid_route_path_prefix(r.path_prefix.as_bytes())
            {
                return Err(ManifestError::InvalidRoute);
            }
            let key = (r.host.as_bytes(), r.path_prefix.as_bytes());
            if seen_routes.contains(&key) {
                return Err(ManifestError::UnsortedOrDuplicate);
            }
            seen_routes.push(key);
        }
        if !obj.crons.is_empty() {
            return Err(ManifestError::CronsNotImplemented);
        }

        match (m.format_version, &obj.caps) {
            (APP_MANIFEST_FORMAT_V1, ObjectCaps::V1(c)) => validate_caps_v1(m, c)?,
            (APP_MANIFEST_FORMAT_V2, ObjectCaps::V2(c)) => validate_caps_v2(m, obj.kind, c)?,
            _ => return Err(ManifestError::CapsVersionMismatch),
        }
    }

    if module_used[..m.modules.len()].iter().any(|&u| !u) {
        return Err(ManifestError::UnreferencedModule);
    }

    Ok(())
}

/// Assemble a complete signed `ALKRAP01` bundle from canonical `manifest_bytes`, Ed25519
/// signature, and deduplicated `.cwasm` module blobs.
pub fn assemble_app_bundle(
    manifest_bytes: &[u8],
    sig: &[u8; 64],
    modules: &[&[u8]],
) -> Result<Vec<u8>, ManifestError> {
    if manifest_bytes.is_empty() || manifest_bytes.len() > MAX_APP_MANIFEST_BYTES {
        return Err(ManifestError::ManifestTooLarge);
    }
    let mut total = APP_ENVELOPE_HEADER_LEN
        .checked_add(manifest_bytes.len())
        .ok_or(ManifestError::BundleTooLarge)?;
    let mut cwasm_total = 0usize;
    for m in modules {
        cwasm_total = cwasm_total
            .checked_add(m.len())
            .ok_or(ManifestError::BundleTooLarge)?;
        total = total
            .checked_add(m.len())
            .ok_or(ManifestError::BundleTooLarge)?;
    }
    if cwasm_total > MAX_APP_TOTAL_CWASM_BYTES || total > MAX_APP_BUNDLE_BYTES {
        return Err(ManifestError::BundleTooLarge);
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(APP_BUNDLE_MAGIC);
    out.extend_from_slice(&(manifest_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(sig);
    out.extend_from_slice(manifest_bytes);
    for m in modules {
        out.extend_from_slice(m);
    }
    Ok(out)
}

/// Strictly parse an `ALKRAP01` binary app bundle (exact framing, zero trailing bytes, canonical
/// sorted-unique `ManifestBody`).
pub fn parse_app_bundle(buf: &[u8]) -> Result<AppBundle<'_>, ManifestError> {
    if buf.len() < APP_ENVELOPE_HEADER_LEN || buf.len() > MAX_APP_BUNDLE_BYTES {
        return Err(ManifestError::BadLength);
    }
    if &buf[0..8] != APP_BUNDLE_MAGIC {
        return Err(ManifestError::BadMagic);
    }
    let manifest_len = u32::from_le_bytes(
        buf[8..12]
            .try_into()
            .map_err(|_| ManifestError::BadLength)?,
    ) as usize;
    if manifest_len == 0 || manifest_len > MAX_APP_MANIFEST_BYTES {
        return Err(ManifestError::BadLength);
    }
    let sig: &[u8; 64] = buf[12..76]
        .try_into()
        .map_err(|_| ManifestError::BadLength)?;
    let manifest_end = APP_ENVELOPE_HEADER_LEN
        .checked_add(manifest_len)
        .ok_or(ManifestError::BadLength)?;
    if manifest_end > buf.len() {
        return Err(ManifestError::BadLength);
    }
    let manifest_bytes = &buf[APP_ENVELOPE_HEADER_LEN..manifest_end];
    let manifest = decode_manifest_body(manifest_bytes)?;

    let mut pos = manifest_end;
    let mut cwasm_total = 0usize;
    let mut modules = Vec::with_capacity(manifest.modules.len());
    for md in &manifest.modules {
        let mlen = md.cwasm_len as usize;
        if mlen == 0 || mlen > MAX_APP_TOTAL_CWASM_BYTES {
            return Err(ManifestError::InvalidModuleTable);
        }
        cwasm_total = cwasm_total
            .checked_add(mlen)
            .ok_or(ManifestError::BundleTooLarge)?;
        if cwasm_total > MAX_APP_TOTAL_CWASM_BYTES {
            return Err(ManifestError::BundleTooLarge);
        }
        let end = pos.checked_add(mlen).ok_or(ManifestError::BadLength)?;
        if end > buf.len() {
            return Err(ManifestError::BadLength);
        }
        modules.push(&buf[pos..end]);
        pos = end;
    }
    if pos != buf.len() {
        return Err(ManifestError::TrailingBytes);
    }

    Ok(AppBundle {
        sig,
        manifest_bytes,
        manifest,
        modules,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alakir_os_abi::{
        CAS_OP_READ, CAS_OP_WRITE, DB_OP_DELETE, DB_OP_INSERT, DB_OP_SELECT, DB_OP_TIME_TRAVEL,
        DB_OP_UPDATE, DO_MODE_CAST, DO_MODE_RO, DO_MODE_RW, DO_REQ_FLAG_CREATE,
        EGRESS_METHOD_GET, EGRESS_METHOD_POST, LEASE_OP_ACQUIRE, LEASE_OP_READ, SECRET_OP_READ,
        STREAM_OP_PRODUCE, TAG_CMD_CALL_DO, TAG_CMD_CAS_OP, TAG_CMD_CAST_DO, TAG_CMD_LEASE_OP,
        TAG_CMD_QUERY_DB, TAG_CMD_READ_SECRET, TAG_CMD_STREAM_APPEND, TAG_CMD_USER_EGRESS,
    };
    use alloc::vec;

    #[test]
    fn alkrap01_v1_manifest_codec_validation_caps_and_fuzzer() {
        let make_valid = || ManifestBody {
            format_version: APP_MANIFEST_FORMAT_V1,
            flags: 0,
            app_name: String::from("katarineko"),
            version: 1,
            pulley_abi_hash: PULLEY_ABI_HASH,
            modules: vec![
                ModuleMeta {
                    cwasm_sha256: [0x11; 32],
                    cwasm_len: 12,
                    wasm_sha256: [0xAA; 32],
                },
                ModuleMeta {
                    cwasm_sha256: [0x22; 32],
                    cwasm_len: 8,
                    wasm_sha256: [0xBB; 32],
                },
            ],
            databases: vec![DbSpec {
                name: String::from("main"),
                idle_suspend_ms: 60_000,
            }],
            streams: vec![StreamSpec {
                name: String::from("events"),
                retention_ms: 86_400_000,
            }],
            secrets: vec![String::from("STRIPE_KEY")],
            objects: vec![
                ObjectSpec {
                    name: String::from("billing"),
                    kind: ObjectKind::Do,
                    module_idx: 1,
                    export: String::from("billing"),
                    idle_hibernate_ms: 30_000,
                    limits: ObjectLimits {
                        max_fuel: 2_000_000,
                        max_memory_kib: 128,
                        max_turns: 8,
                        reply_timeout_ms: 2_000,
                    },
                    routes: vec![],
                    crons: vec![],
                    caps: ObjectCaps::V1(ObjectCapsV1 {
                        cas_ops: CAP_CAS_READ,
                        dos: vec![],
                        dbs: vec![TargetOps {
                            target: String::from("main"),
                            ops: CAP_DB_RO | CAP_DB_RW,
                        }],
                        streams: vec![TargetOps {
                            target: String::from("events"),
                            ops: CAP_STREAM_PRODUCE,
                        }],
                        leases: vec![String::from("billing/*")],
                        secrets: vec![String::from("STRIPE_KEY")],
                        egress: vec![String::from("api.stripe.com")],
                    }),
                },
                ObjectSpec {
                    name: String::from("edge"),
                    kind: ObjectKind::Worker,
                    module_idx: 0,
                    export: String::new(),
                    idle_hibernate_ms: 0,
                    limits: ObjectLimits {
                        max_fuel: 2_000_000,
                        max_memory_kib: 256,
                        max_turns: 8,
                        reply_timeout_ms: 2_000,
                    },
                    routes: vec![RouteSpec {
                        host: String::from("app.example.com"),
                        path_prefix: String::from("/api"),
                    }],
                    crons: vec![],
                    caps: ObjectCaps::V1(ObjectCapsV1 {
                        cas_ops: CAP_CAS_READ,
                        dos: vec![TargetOps {
                            target: String::from("billing"),
                            ops: CAP_DO_CALL,
                        }],
                        dbs: vec![TargetOps {
                            target: String::from("main"),
                            ops: CAP_DB_RO,
                        }],
                        streams: vec![],
                        leases: vec![],
                        secrets: vec![],
                        egress: vec![],
                    }),
                },
            ],
        };

        let m = make_valid();
        validate_manifest(&m).expect("valid v1 manifest");
        let mbytes = encode_manifest_body(&m).expect("encode");
        assert_eq!(decode_manifest_body(&mbytes).unwrap(), m);

        let sig = [0x42u8; 64];
        let mod0 = [0xA1u8; 12];
        let mod1 = [0xB2u8; 8];
        let bundle = assemble_app_bundle(&mbytes, &sig, &[&mod0, &mod1]).expect("assemble");
        let parsed = parse_app_bundle(&bundle).expect("parse bundle");
        assert_eq!(parsed.manifest, m);

        // Sealed CapGate authorization checks on v1 manifest.
        let edge_ctx = CallerContext {
            app_name: "katarineko",
            object_name: "edge",
            object_kind: ObjectKind::Worker,
            caps: &m.objects[1].caps,
            instance_key: None,
            auth_sub: None,
            do_calls_used: 0,
        };
        assert!(CapGate::authorize(
            &edge_ctx,
            RawUserCap {
                tag: TAG_CMD_CALL_DO,
                io_id: 1,
                op: CAP_DO_CALL,
                target: b"billing",
                payload: b"",
            }
        )
        .is_ok());
        assert_eq!(
            CapGate::authorize(
                &edge_ctx,
                RawUserCap {
                    tag: TAG_CMD_CAST_DO,
                    io_id: 2,
                    op: CAP_DO_CAST,
                    target: b"billing",
                    payload: b"",
                }
            ),
            Err(CapReject::Denied)
        );
        assert!(CapGate::authorize(
            &edge_ctx,
            RawUserCap {
                tag: TAG_CMD_QUERY_DB,
                io_id: 3,
                op: CAP_DB_RO,
                target: b"main",
                payload: b"SELECT 1",
            }
        )
        .is_ok());
        assert_eq!(
            CapGate::authorize(
                &edge_ctx,
                RawUserCap {
                    tag: TAG_CMD_QUERY_DB,
                    io_id: 4,
                    op: CAP_DB_RO | CAP_DB_RW,
                    target: b"main",
                    payload: b"INSERT",
                }
            ),
            Err(CapReject::Denied)
        );

        let billing_ctx = CallerContext {
            app_name: "katarineko",
            object_name: "billing",
            object_kind: ObjectKind::Do,
            caps: &m.objects[0].caps,
            instance_key: Some("u1"),
            auth_sub: None,
            do_calls_used: 0,
        };
        assert!(CapGate::authorize(
            &billing_ctx,
            RawUserCap {
                tag: TAG_CMD_USER_EGRESS,
                io_id: 5,
                op: EGRESS_METHOD_GET,
                target: b"api.stripe.com",
                payload: b"GET /v1",
            }
        )
        .is_ok());
        assert_eq!(
            CapGate::authorize(
                &billing_ctx,
                RawUserCap {
                    tag: TAG_CMD_USER_EGRESS,
                    io_id: 6,
                    op: EGRESS_METHOD_GET,
                    target: b"evil.com",
                    payload: b"GET /",
                }
            ),
            Err(CapReject::Denied)
        );
    }

    fn make_valid_v2() -> ManifestBody {
        ManifestBody {
            format_version: APP_MANIFEST_FORMAT_V2,
            flags: 0,
            app_name: String::from("katari"),
            version: 2,
            pulley_abi_hash: PULLEY_ABI_HASH,
            modules: vec![ModuleMeta {
                cwasm_sha256: [0x33; 32],
                cwasm_len: 16,
                wasm_sha256: [0xCC; 32],
            }],
            databases: vec![DbSpec {
                name: String::from("main"),
                idle_suspend_ms: 60_000,
            }],
            streams: vec![StreamSpec {
                name: String::from("events"),
                retention_ms: 86_400_000,
            }],
            secrets: vec![
                String::from("ADMIN_API_KEY"),
                String::from("GEMINI_API_KEY"),
                String::from("JWT_SECRET"),
            ],
            objects: vec![
                ObjectSpec {
                    name: String::from("billing"),
                    kind: ObjectKind::Do,
                    module_idx: 0,
                    export: String::from("billing"),
                    idle_hibernate_ms: 30_000,
                    limits: ObjectLimits {
                        max_fuel: 2_000_000,
                        max_memory_kib: 128,
                        max_turns: 8,
                        reply_timeout_ms: 2_000,
                    },
                    routes: vec![],
                    crons: vec![],
                    caps: ObjectCaps::V2(ObjectCapsV2 {
                        dbs: vec![
                            DbCapRule {
                                db: String::from("main"),
                                table: String::from("revenue_events"),
                                branches: vec![String::from("main")],
                                ops: DB_OP_SELECT | DB_OP_INSERT,
                                columns: None,
                                row_scope: None,
                                max_rows: 100,
                            },
                            DbCapRule {
                                db: String::from("main"),
                                table: String::from("sessions"),
                                branches: vec![String::from("main")],
                                ops: DB_OP_SELECT | DB_OP_INSERT | DB_OP_UPDATE,
                                columns: Some(vec![String::from("id"), String::from("rev")]),
                                row_scope: Some(RowScope {
                                    column: String::from("user_id"),
                                    bind: PrincipalBind::SelfKey,
                                }),
                                max_rows: 50,
                            },
                        ],
                        dos: vec![DoCapRule {
                            target: String::from("billing"),
                            methods: vec![String::from("reconcile")],
                            mode: DO_MODE_RW | DO_MODE_CAST,
                            key_pat: String::from("$self"),
                            allow_create: false,
                            max_payload_bytes: 4096,
                            max_calls_per_req: 4,
                        }],
                        egress: vec![
                            EgressCapRule {
                                host: String::from("appleid.apple.com"),
                                methods: EGRESS_METHOD_GET,
                                paths: vec![String::from("/auth/keys")],
                                inject_secret: None,
                                max_req_bytes: 1024,
                                max_resp_bytes: 16384,
                            },
                            EgressCapRule {
                                host: String::from("generativelanguage.googleapis.com"),
                                methods: EGRESS_METHOD_POST,
                                paths: vec![
                                    String::from("/v1beta/auth_tokens"),
                                    String::from("/v1beta/models/*"),
                                ],
                                inject_secret: Some(SecretHeaderInjection {
                                    header: String::from("x-goog-api-key"),
                                    secret: String::from("GEMINI_API_KEY"),
                                }),
                                max_req_bytes: 65536,
                                max_resp_bytes: 65536,
                            },
                        ],
                        // NOTE: GEMINI_API_KEY intentionally NOT directly readable!
                        secrets: vec![String::from("JWT_SECRET")],
                        cas: vec![
                            CasCapRule {
                                prefixes: vec![String::from("avatars/$self/*")],
                                ops: CAS_OP_READ | CAS_OP_WRITE,
                                immutable: true,
                                max_object_bytes: 8192,
                            },
                            CasCapRule {
                                prefixes: vec![String::from("public/*")],
                                ops: CAS_OP_READ,
                                immutable: false,
                                max_object_bytes: 16384,
                            },
                        ],
                        streams: vec![StreamCapRule {
                            stream: String::from("events"),
                            ops: STREAM_OP_PRODUCE,
                            event_types: Some(vec![String::from("billing.charged")]),
                            max_event_bytes: 4096,
                        }],
                        leases: vec![
                            LeaseCapRule {
                                keys: vec![String::from("$self")],
                                ops: LEASE_OP_ACQUIRE | LEASE_OP_READ,
                                max_ttl_ms: 30_000,
                            },
                            LeaseCapRule {
                                keys: vec![String::from("billing/*")],
                                ops: LEASE_OP_READ,
                                max_ttl_ms: 15_000,
                            },
                        ],
                    }),
                },
                ObjectSpec {
                    name: String::from("edge"),
                    kind: ObjectKind::Worker,
                    module_idx: 0,
                    export: String::from("edge"),
                    idle_hibernate_ms: 0,
                    limits: ObjectLimits {
                        max_fuel: 2_000_000,
                        max_memory_kib: 128,
                        max_turns: 8,
                        reply_timeout_ms: 2_000,
                    },
                    routes: vec![],
                    crons: vec![],
                    caps: ObjectCaps::empty_v2(),
                },
            ],
        }
    }

    #[test]
    fn alkrap01_v2_codec_validation_and_strict_fail_closed_capgate() {
        let m = make_valid_v2();
        validate_manifest(&m).expect("valid v2 manifest");
        let bytes = encode_manifest_body(&m).expect("encode v2");
        assert_eq!(decode_manifest_body(&bytes).unwrap(), m);

        let sig = [0x99u8; 64];
        let mod0 = [0x55u8; 16];
        let bundle = assemble_app_bundle(&bytes, &sig, &[&mod0]).expect("assemble v2");
        assert_eq!(parse_app_bundle(&bundle).unwrap().manifest, m);

        // 1. Empty caps (`edge` has `ObjectCaps::empty_v2()`): EVERY family MUST fail closed!
        let empty_ctx = CallerContext {
            app_name: "katari",
            object_name: "edge",
            object_kind: ObjectKind::Worker,
            caps: &m.objects[1].caps,
            instance_key: None,
            auth_sub: Some("u42"),
            do_calls_used: 0,
        };
        for cmd in [
            RawUserCap {
                tag: TAG_CMD_QUERY_DB,
                io_id: 1,
                op: DB_OP_SELECT,
                target: b"main/main/revenue_events",
                payload: b"SELECT * FROM revenue_events",
            },
            RawUserCap {
                tag: TAG_CMD_CALL_DO,
                io_id: 2,
                op: DO_MODE_RO,
                target: b"billing/reconcile@u42",
                payload: b"",
            },
            RawUserCap {
                tag: TAG_CMD_USER_EGRESS,
                io_id: 3,
                op: EGRESS_METHOD_GET,
                target: b"appleid.apple.com",
                payload: b"/auth/keys",
            },
            RawUserCap {
                tag: TAG_CMD_READ_SECRET,
                io_id: 4,
                op: SECRET_OP_READ,
                target: b"JWT_SECRET",
                payload: b"",
            },
            RawUserCap {
                tag: TAG_CMD_CAS_OP,
                io_id: 5,
                op: CAS_OP_READ,
                target: b"avatars/u42/pic.png",
                payload: b"",
            },
            RawUserCap {
                tag: TAG_CMD_STREAM_APPEND,
                io_id: 6,
                op: STREAM_OP_PRODUCE,
                target: b"events/billing.charged",
                payload: b"{}",
            },
            RawUserCap {
                tag: TAG_CMD_LEASE_OP,
                io_id: 7,
                op: LEASE_OP_READ,
                target: b"u42",
                payload: b"",
            },
        ] {
            assert_eq!(
                CapGate::authorize(&empty_ctx, cmd),
                Err(CapReject::Denied),
                "empty caps must deny tag={}",
                cmd.tag
            );
        }

        // 2. Runtime fail-closed on empty sub-fields EVEN WITHOUT `validate_manifest`:
        //    `table = "users"` with `ops = 0`, `columns = Some([])`, `methods = []`, `paths = []`, etc.
        let degenerate_caps = ObjectCaps::V2(ObjectCapsV2 {
            dbs: vec![
                DbCapRule {
                    db: String::from("main"),
                    table: String::from("users"),
                    branches: vec![String::from("main")],
                    ops: 0, // EMPTY OPS => as if table was NOT declared!
                    columns: None,
                    row_scope: None,
                    max_rows: 100,
                },
                DbCapRule {
                    db: String::from("main"),
                    table: String::from("empty_cols"),
                    branches: vec![String::from("main")],
                    ops: DB_OP_SELECT,
                    columns: Some(vec![]), // EMPTY COLUMNS => ZERO columns allowed!
                    row_scope: None,
                    max_rows: 100,
                },
            ],
            dos: vec![DoCapRule {
                target: String::from("billing"),
                methods: vec![], // EMPTY METHODS => NEVER wildcard!
                mode: DO_MODE_RO,
                key_pat: String::from("u42"),
                allow_create: true,
                max_payload_bytes: 1024,
                max_calls_per_req: 4,
            }],
            egress: vec![EgressCapRule {
                host: String::from("appleid.apple.com"),
                methods: EGRESS_METHOD_GET,
                paths: vec![], // EMPTY PATHS => NEVER wildcard!
                inject_secret: None,
                max_req_bytes: 1024,
                max_resp_bytes: 1024,
            }],
            secrets: vec![],
            cas: vec![CasCapRule {
                prefixes: vec![], // EMPTY PREFIXES => denied!
                ops: CAS_OP_READ,
                immutable: false,
                max_object_bytes: 1024,
            }],
            streams: vec![StreamCapRule {
                stream: String::from("events"),
                ops: STREAM_OP_PRODUCE,
                event_types: Some(vec![]), // EMPTY event_types => denied!
                max_event_bytes: 1024,
            }],
            leases: vec![LeaseCapRule {
                keys: vec![], // EMPTY keys => denied!
                ops: LEASE_OP_READ,
                max_ttl_ms: 1000,
            }],
        });
        let deg_ctx = CallerContext {
            app_name: "katari",
            object_name: "billing",
            object_kind: ObjectKind::Do,
            caps: &degenerate_caps,
            instance_key: Some("u42"),
            auth_sub: None,
            do_calls_used: 0,
        };
        assert_eq!(
            CapGate::authorize(
                &deg_ctx,
                RawUserCap {
                    tag: TAG_CMD_QUERY_DB,
                    io_id: 1,
                    op: DB_OP_SELECT,
                    target: b"main/main/users",
                    payload: b"SELECT * FROM users",
                }
            ),
            Err(CapReject::Denied)
        );
        assert_eq!(
            CapGate::authorize(
                &deg_ctx,
                RawUserCap {
                    tag: TAG_CMD_QUERY_DB,
                    io_id: 2,
                    op: DB_OP_SELECT,
                    target: b"main/main/empty_cols",
                    payload: b"cols=id\0SELECT id FROM empty_cols",
                }
            ),
            Err(CapReject::Denied)
        );
        assert_eq!(
            CapGate::authorize(
                &deg_ctx,
                RawUserCap {
                    tag: TAG_CMD_CALL_DO,
                    io_id: 3,
                    op: DO_MODE_RO,
                    target: b"billing/reconcile@u42",
                    payload: b"",
                }
            ),
            Err(CapReject::Denied)
        );
        assert_eq!(
            CapGate::authorize(
                &deg_ctx,
                RawUserCap {
                    tag: TAG_CMD_USER_EGRESS,
                    io_id: 4,
                    op: EGRESS_METHOD_GET,
                    target: b"appleid.apple.com",
                    payload: b"/auth/keys",
                }
            ),
            Err(CapReject::Denied)
        );
        assert_eq!(
            CapGate::authorize(
                &deg_ctx,
                RawUserCap {
                    tag: TAG_CMD_STREAM_APPEND,
                    io_id: 5,
                    op: STREAM_OP_PRODUCE,
                    target: b"events/billing.charged",
                    payload: b"{}",
                }
            ),
            Err(CapReject::Denied)
        );
        assert_eq!(
            CapGate::authorize(
                &deg_ctx,
                RawUserCap {
                    tag: TAG_CMD_CAS_OP,
                    io_id: 6,
                    op: CAS_OP_READ,
                    target: b"avatars/u42/pic.png",
                    payload: b"",
                }
            ),
            Err(CapReject::Denied)
        );
        assert_eq!(
            CapGate::authorize(
                &deg_ctx,
                RawUserCap {
                    tag: TAG_CMD_LEASE_OP,
                    io_id: 7,
                    op: LEASE_OP_READ,
                    target: b"u42",
                    payload: b"",
                }
            ),
            Err(CapReject::Denied)
        );
        // Zero-limit runtime guards (even without `validate_manifest`) MUST fail closed!
        let zero_limit_caps = ObjectCaps::V2(ObjectCapsV2 {
            dbs: vec![DbCapRule {
                db: String::from("main"),
                table: String::from("users"),
                branches: vec![String::from("main")],
                ops: DB_OP_SELECT,
                columns: None,
                row_scope: None,
                max_rows: 0,
            }],
            dos: vec![DoCapRule {
                target: String::from("billing"),
                methods: vec![String::from("reconcile")],
                mode: DO_MODE_RO,
                key_pat: String::from("u42"),
                allow_create: false,
                max_payload_bytes: 0,
                max_calls_per_req: 0,
            }],
            egress: vec![EgressCapRule {
                host: String::from("appleid.apple.com"),
                methods: EGRESS_METHOD_GET,
                paths: vec![String::from("/auth/keys")],
                inject_secret: None,
                max_req_bytes: 0,
                max_resp_bytes: 0,
            }],
            secrets: vec![],
            cas: vec![CasCapRule {
                prefixes: vec![String::from("avatars/*")],
                ops: CAS_OP_READ,
                immutable: false,
                max_object_bytes: 0,
            }],
            streams: vec![StreamCapRule {
                stream: String::from("events"),
                ops: STREAM_OP_PRODUCE,
                event_types: None,
                max_event_bytes: 0,
            }],
            leases: vec![LeaseCapRule {
                keys: vec![String::from("u42")],
                ops: LEASE_OP_READ,
                max_ttl_ms: 0,
            }],
        });
        let zl_ctx = CallerContext {
            app_name: "katari",
            object_name: "billing",
            object_kind: ObjectKind::Do,
            caps: &zero_limit_caps,
            instance_key: Some("u42"),
            auth_sub: None,
            do_calls_used: 0,
        };
        for cmd in [
            RawUserCap {
                tag: TAG_CMD_QUERY_DB,
                io_id: 1,
                op: DB_OP_SELECT,
                target: b"main/main/users",
                payload: b"SELECT id FROM users",
            },
            RawUserCap {
                tag: TAG_CMD_CALL_DO,
                io_id: 2,
                op: DO_MODE_RO,
                target: b"billing/reconcile@u42",
                payload: b"",
            },
            RawUserCap {
                tag: TAG_CMD_USER_EGRESS,
                io_id: 3,
                op: EGRESS_METHOD_GET,
                target: b"appleid.apple.com",
                payload: b"/auth/keys",
            },
            RawUserCap {
                tag: TAG_CMD_CAS_OP,
                io_id: 4,
                op: CAS_OP_READ,
                target: b"avatars/a.png",
                payload: b"",
            },
            RawUserCap {
                tag: TAG_CMD_STREAM_APPEND,
                io_id: 5,
                op: STREAM_OP_PRODUCE,
                target: b"events",
                payload: b"",
            },
            RawUserCap {
                tag: TAG_CMD_LEASE_OP,
                io_id: 6,
                op: LEASE_OP_READ,
                target: b"u42",
                payload: b"",
            },
        ] {
            assert_eq!(CapGate::authorize(&zl_ctx, cmd), Err(CapReject::Denied));
        }

        // 3. Surgical granular checks on `billing` DO (`instance_key = "u42"`):
        let ctx = CallerContext {
            app_name: "katari",
            object_name: "billing",
            object_kind: ObjectKind::Do,
            caps: &m.objects[0].caps,
            instance_key: Some("u42"),
            auth_sub: None,
            do_calls_used: 0,
        };
        // Append-only `revenue_events`: INSERT allowed, DELETE & UPDATE & DDL & table-spoof DENIED!
        assert!(CapGate::authorize(
            &ctx,
            RawUserCap {
                tag: TAG_CMD_QUERY_DB,
                io_id: 10,
                op: DB_OP_INSERT,
                target: b"main/main/revenue_events",
                payload: b"INSERT INTO revenue_events VALUES (1)",
            }
        )
        .is_ok());
        assert_eq!(
            CapGate::authorize(
                &ctx,
                RawUserCap {
                    tag: TAG_CMD_QUERY_DB,
                    io_id: 11,
                    op: DB_OP_DELETE,
                    target: b"main/main/revenue_events",
                    payload: b"DELETE FROM revenue_events",
                }
            ),
            Err(CapReject::Denied)
        );
        // Verb spoofing: declaring `DB_OP_SELECT` while sending `DELETE FROM revenue_events` -> DENIED!
        assert_eq!(
            CapGate::authorize(
                &ctx,
                RawUserCap {
                    tag: TAG_CMD_QUERY_DB,
                    io_id: 12,
                    op: DB_OP_SELECT,
                    target: b"main/main/revenue_events",
                    payload: b"DELETE FROM revenue_events",
                }
            ),
            Err(CapReject::Denied)
        );
        // Table spoofing: target `revenue_events` with SQL `INSERT INTO users` -> DENIED!
        assert_eq!(
            CapGate::authorize(
                &ctx,
                RawUserCap {
                    tag: TAG_CMD_QUERY_DB,
                    io_id: 13,
                    op: DB_OP_INSERT,
                    target: b"main/main/revenue_events",
                    payload: b"INSERT INTO users VALUES (1)",
                }
            ),
            Err(CapReject::Denied)
        );
        // Multi-statement smuggling -> DENIED!
        assert_eq!(
            CapGate::authorize(
                &ctx,
                RawUserCap {
                    tag: TAG_CMD_QUERY_DB,
                    io_id: 14,
                    op: DB_OP_SELECT,
                    target: b"main/main/revenue_events",
                    payload: b"SELECT * FROM revenue_events; DROP TABLE users",
                }
            ),
            Err(CapReject::Denied)
        );
        // Time-travel `AT LSN` without `DB_OP_TIME_TRAVEL` -> DENIED!
        assert_eq!(
            CapGate::authorize(
                &ctx,
                RawUserCap {
                    tag: TAG_CMD_QUERY_DB,
                    io_id: 15,
                    op: DB_OP_SELECT,
                    target: b"main/main/revenue_events",
                    payload: b"SELECT * FROM revenue_events AT LSN 1",
                }
            ),
            Err(CapReject::Denied)
        );
        assert_eq!(
            CapGate::authorize(
                &ctx,
                RawUserCap {
                    tag: TAG_CMD_QUERY_DB,
                    io_id: 15,
                    op: DB_OP_SELECT | DB_OP_TIME_TRAVEL,
                    target: b"main/main/revenue_events",
                    payload: b"SELECT * FROM revenue_events AT LSN 1",
                }
            ),
            Err(CapReject::Denied)
        );
        // Column PII restriction + `$self` row_scope on `sessions`:
        let auth_sess = CapGate::authorize(
            &ctx,
            RawUserCap {
                tag: TAG_CMD_QUERY_DB,
                io_id: 16,
                op: DB_OP_SELECT,
                target: b"main/main/sessions",
                payload: b"cols=id,rev;rows=20\0SELECT id, rev FROM sessions",
            },
        )
        .expect("allowed cols + $self scope");
        match auth_sess.kind() {
            AuthorizedCapKind::QueryDb {
                allowed_columns,
                row_scope,
                max_rows,
                ..
            } => {
                assert_eq!(
                    *allowed_columns,
                    Some(&[String::from("id"), String::from("rev")][..])
                );
                assert_eq!(
                    *row_scope,
                    Some(EnforcedRowScope {
                        column: "user_id",
                        principal: "u42"
                    })
                );
                assert_eq!(*max_rows, 20);
            }
            other => panic!("unexpected: {other:?}"),
        }
        // Dual-review C1/C2: Spoofing `cols=id` while SQL reads `*` or unauthorized `email` -> DENIED!
        for spoof_sql in [
            b"cols=id\0SELECT * FROM sessions".as_slice(),
            b"cols=id\0SELECT email FROM sessions".as_slice(),
            b"cols=id\0SELECT id FROM sessions WHERE email = 'a'".as_slice(),
            b"cols=id\0INSERT INTO sessions VALUES (1, 2)".as_slice(),
            b"cols=id\0UPDATE sessions SET email = 'x'".as_slice(),
            b"SELECT * FROM sessions".as_slice(),
            b"SELECT email FROM sessions".as_slice(),
        ] {
            let op = if spoof_sql.windows(6).any(|w| w == b"INSERT") {
                DB_OP_INSERT
            } else if spoof_sql.windows(6).any(|w| w == b"UPDATE") {
                DB_OP_UPDATE
            } else {
                DB_OP_SELECT
            };
            assert!(
                CapGate::authorize(
                    &ctx,
                    RawUserCap {
                        tag: TAG_CMD_QUERY_DB,
                        io_id: 170,
                        op,
                        target: b"main/main/sessions",
                        payload: spoof_sql,
                    }
                )
                .is_err(),
                "column spoof must fail closed: {:?}",
                core::str::from_utf8(spoof_sql)
            );
        }
        // Dual-review C2/C3: SQL quote-desync, multi-table, subquery, `FROM(users)`, no-FROM,
        // `AT LSN(1)`, embedded NUL, and `BRANCH` evasions MUST ALL fail closed!
        for evasion_sql in [
            b"SELECT E'\\'' FROM revenue_events; DROP TABLE users --'".as_slice(),
            b"SELECT $$a; DROP TABLE users$$ FROM revenue_events".as_slice(),
            b"SELECT ' FROM revenue_events ', * FROM users".as_slice(),
            b"SELECT * FROM(users)".as_slice(),
            b"SELECT * FROM revenue_events, users".as_slice(),
            b"SELECT * FROM revenue_events JOIN users ON revenue_events.id = users.id".as_slice(),
            b"SELECT * FROM revenue_events WHERE id IN (SELECT id FROM users)".as_slice(),
            b"SELECT * FROM revenue_events UNION SELECT * FROM users".as_slice(),
            b"SELECT pg_read_file('/etc/passwd')".as_slice(),
            b"SELECT 1".as_slice(),
            b"SELECT * FROM revenue_events AT LSN(1)".as_slice(),
            b"SELECT id FROM revenue_events\0; DROP TABLE users".as_slice(),
            b"cols=id;cols=rev\0SELECT id FROM revenue_events".as_slice(),
            b"rows=10;rows=20\0SELECT id FROM revenue_events".as_slice(),
        ] {
            assert!(
                CapGate::authorize(
                    &ctx,
                    RawUserCap {
                        tag: TAG_CMD_QUERY_DB,
                        io_id: 171,
                        op: DB_OP_SELECT,
                        target: b"main/main/revenue_events",
                        payload: evasion_sql,
                    }
                )
                .is_err(),
                "SQL evasion must fail closed: {evasion_sql:?}"
            );
        }
        assert!(
            CapGate::authorize(
                &ctx,
                RawUserCap {
                    tag: TAG_CMD_QUERY_DB,
                    io_id: 172,
                    op: DB_OP_INSERT,
                    target: b"main/main/revenue_events",
                    payload: b"INSERT INTO revenue_events SELECT * FROM users",
                }
            )
            .is_err()
        );
        // Exact op check: over-broad `DB_OP_SELECT | DB_OP_INSERT` on a SELECT -> DENIED!
        assert_eq!(
            CapGate::authorize(
                &ctx,
                RawUserCap {
                    tag: TAG_CMD_QUERY_DB,
                    io_id: 173,
                    op: DB_OP_SELECT | DB_OP_INSERT,
                    target: b"main/main/revenue_events",
                    payload: b"SELECT * FROM revenue_events",
                }
            ),
            Err(CapReject::Denied)
        );
        // Unexpected non-empty payload on READ_SECRET & CAS_OP_READ -> MalformedRequest!
        assert_eq!(
            CapGate::authorize(
                &ctx,
                RawUserCap {
                    tag: TAG_CMD_READ_SECRET,
                    io_id: 174,
                    op: SECRET_OP_READ,
                    target: b"JWT_SECRET",
                    payload: b"extra",
                }
            ),
            Err(CapReject::MalformedRequest)
        );
        assert_eq!(
            CapGate::authorize(
                &ctx,
                RawUserCap {
                    tag: TAG_CMD_CAS_OP,
                    io_id: 175,
                    op: CAS_OP_READ,
                    target: b"avatars/u42/a.png",
                    payload: b"extra",
                }
            ),
            Err(CapReject::MalformedRequest)
        );
        // Stateless Worker with forged `instance_key = Some(...)` -> DENIED at runtime!
        let forged_worker_ctx = CallerContext {
            app_name: "katari",
            object_name: "edge",
            object_kind: ObjectKind::Worker,
            caps: &m.objects[0].caps,
            instance_key: Some("u42"),
            auth_sub: None,
            do_calls_used: 0,
        };
        assert_eq!(
            CapGate::authorize(
                &forged_worker_ctx,
                RawUserCap {
                    tag: TAG_CMD_CALL_DO,
                    io_id: 176,
                    op: DO_MODE_RW,
                    target: b"billing/reconcile@u42",
                    payload: b"",
                }
            ),
            Err(CapReject::Denied)
        );
        // DO fanout budget (`do_calls_used >= max_calls_per_req`) -> LimitExceeded!
        let mut fanout_ctx = ctx;
        fanout_ctx.do_calls_used = 4;
        assert_eq!(
            CapGate::authorize(
                &fanout_ctx,
                RawUserCap {
                    tag: TAG_CMD_CALL_DO,
                    io_id: 177,
                    op: DO_MODE_RW,
                    target: b"billing/reconcile@u42",
                    payload: b"ok",
                }
            ),
            Err(CapReject::LimitExceeded)
        );
        // Unlisted column `payload_json` -> DENIED! Omitting `cols=` -> DENIED! Exceeding max_rows -> LimitExceeded!
        assert_eq!(
            CapGate::authorize(
                &ctx,
                RawUserCap {
                    tag: TAG_CMD_QUERY_DB,
                    io_id: 17,
                    op: DB_OP_SELECT,
                    target: b"main/main/sessions",
                    payload: b"cols=id,payload_json\0SELECT id, payload_json FROM sessions",
                }
            ),
            Err(CapReject::Denied)
        );
        assert_eq!(
            CapGate::authorize(
                &ctx,
                RawUserCap {
                    tag: TAG_CMD_QUERY_DB,
                    io_id: 18,
                    op: DB_OP_SELECT,
                    target: b"main/main/sessions",
                    payload: b"SELECT * FROM sessions",
                }
            ),
            Err(CapReject::Denied)
        );
        assert_eq!(
            CapGate::authorize(
                &ctx,
                RawUserCap {
                    tag: TAG_CMD_QUERY_DB,
                    io_id: 19,
                    op: DB_OP_SELECT,
                    target: b"main/main/sessions",
                    payload: b"cols=id;rows=51\0SELECT id FROM sessions",
                }
            ),
            Err(CapReject::LimitExceeded)
        );

        // DO `$self` IDOR immunity + `allow_create = false`:
        assert!(CapGate::authorize(
            &ctx,
            RawUserCap {
                tag: TAG_CMD_CALL_DO,
                io_id: 20,
                op: DO_MODE_RW,
                target: b"billing/reconcile@u42",
                payload: b"ok",
            }
        )
        .is_ok());
        // Cross-user IDOR (`@u99` != `$self` `"u42"`) -> DENIED!
        assert_eq!(
            CapGate::authorize(
                &ctx,
                RawUserCap {
                    tag: TAG_CMD_CALL_DO,
                    io_id: 21,
                    op: DO_MODE_RW,
                    target: b"billing/reconcile@u99",
                    payload: b"ok",
                }
            ),
            Err(CapReject::Denied)
        );
        // `create = true` when `allow_create = false` -> DENIED!
        assert_eq!(
            CapGate::authorize(
                &ctx,
                RawUserCap {
                    tag: TAG_CMD_CALL_DO,
                    io_id: 22,
                    op: DO_MODE_RW | DO_REQ_FLAG_CREATE,
                    target: b"billing/reconcile@u42",
                    payload: b"ok",
                }
            ),
            Err(CapReject::Denied)
        );
        // Wrong method `refund` -> DENIED!
        assert_eq!(
            CapGate::authorize(
                &ctx,
                RawUserCap {
                    tag: TAG_CMD_CALL_DO,
                    io_id: 23,
                    op: DO_MODE_RW,
                    target: b"billing/refund@u42",
                    payload: b"ok",
                }
            ),
            Err(CapReject::Denied)
        );

        // Egress opaque secret injection (`GEMINI_API_KEY` injected on POST `/v1beta/models/gemini:generateContent`,
        // NEVER readable directly via `TAG_CMD_READ_SECRET`!):
        let auth_eg = CapGate::authorize(
            &ctx,
            RawUserCap {
                tag: TAG_CMD_USER_EGRESS,
                io_id: 30,
                op: EGRESS_METHOD_POST,
                target: b"generativelanguage.googleapis.com",
                payload: b"/v1beta/models/gemini-2.5-flash:generateContent\0{\"contents\":[]}",
            },
        )
        .expect("allowed gemini egress");
        match auth_eg.kind() {
            AuthorizedCapKind::UserEgress { inject_secret, .. } => {
                assert_eq!(
                    *inject_secret,
                    Some(&SecretHeaderInjection {
                        header: String::from("x-goog-api-key"),
                        secret: String::from("GEMINI_API_KEY"),
                    })
                );
            }
            other => panic!("unexpected: {other:?}"),
        }
        // Wrong method (`GET` instead of `POST`) or traversal path -> DENIED/Malformed!
        assert_eq!(
            CapGate::authorize(
                &ctx,
                RawUserCap {
                    tag: TAG_CMD_USER_EGRESS,
                    io_id: 31,
                    op: EGRESS_METHOD_GET,
                    target: b"generativelanguage.googleapis.com",
                    payload: b"/v1beta/models/gemini",
                }
            ),
            Err(CapReject::Denied)
        );
        assert_eq!(
            CapGate::authorize(
                &ctx,
                RawUserCap {
                    tag: TAG_CMD_USER_EGRESS,
                    io_id: 32,
                    op: EGRESS_METHOD_POST,
                    target: b"generativelanguage.googleapis.com",
                    payload: b"/v1beta/models/../admin",
                }
            ),
            Err(CapReject::MalformedRequest)
        );
        // Direct read of `GEMINI_API_KEY` DENIED while `JWT_SECRET` ALLOWED!
        assert_eq!(
            CapGate::authorize(
                &ctx,
                RawUserCap {
                    tag: TAG_CMD_READ_SECRET,
                    io_id: 33,
                    op: SECRET_OP_READ,
                    target: b"GEMINI_API_KEY",
                    payload: b"",
                }
            ),
            Err(CapReject::Denied)
        );
        assert!(CapGate::authorize(
            &ctx,
            RawUserCap {
                tag: TAG_CMD_READ_SECRET,
                io_id: 34,
                op: SECRET_OP_READ,
                target: b"JWT_SECRET",
                payload: b"",
            }
        )
        .is_ok());

        // CAS `$self` + `immutable` blocks `DELETE` and cross-user keys!
        assert!(CapGate::authorize(
            &ctx,
            RawUserCap {
                tag: TAG_CMD_CAS_OP,
                io_id: 40,
                op: CAS_OP_WRITE,
                target: b"avatars/u42/a.png",
                payload: b"png",
            }
        )
        .is_ok());
        assert_eq!(
            CapGate::authorize(
                &ctx,
                RawUserCap {
                    tag: TAG_CMD_CAS_OP,
                    io_id: 41,
                    op: CAS_OP_WRITE,
                    target: b"avatars/u99/a.png",
                    payload: b"png",
                }
            ),
            Err(CapReject::Denied)
        );
        assert_eq!(
            CapGate::authorize(
                &ctx,
                RawUserCap {
                    tag: TAG_CMD_CAS_OP,
                    io_id: 42,
                    op: CAS_OP_DELETE,
                    target: b"avatars/u42/a.png",
                    payload: b"",
                }
            ),
            Err(CapReject::Denied)
        );

        // Stream event_type allowlist & Lease TTL cap:
        assert!(CapGate::authorize(
            &ctx,
            RawUserCap {
                tag: TAG_CMD_STREAM_APPEND,
                io_id: 50,
                op: STREAM_OP_PRODUCE,
                target: b"events/billing.charged",
                payload: b"{}",
            }
        )
        .is_ok());
        assert_eq!(
            CapGate::authorize(
                &ctx,
                RawUserCap {
                    tag: TAG_CMD_STREAM_APPEND,
                    io_id: 51,
                    op: STREAM_OP_PRODUCE,
                    target: b"events/admin.spoofed",
                    payload: b"{}",
                }
            ),
            Err(CapReject::Denied)
        );
        assert!(CapGate::authorize(
            &ctx,
            RawUserCap {
                tag: TAG_CMD_LEASE_OP,
                io_id: 60,
                op: LEASE_OP_ACQUIRE,
                target: b"u42",
                payload: &10_000u32.to_le_bytes(),
            }
        )
        .is_ok());
        assert_eq!(
            CapGate::authorize(
                &ctx,
                RawUserCap {
                    tag: TAG_CMD_LEASE_OP,
                    io_id: 61,
                    op: LEASE_OP_ACQUIRE,
                    target: b"u42",
                    payload: &60_000u32.to_le_bytes(),
                }
            ),
            Err(CapReject::LimitExceeded)
        );

        // Manifest validation rejections for fail-closed v2 rules:
        let mut bad = make_valid_v2();
        if let ObjectCaps::V2(ref mut c) = bad.objects[0].caps {
            c.dbs[0].ops = 0;
        }
        assert_eq!(validate_manifest(&bad), Err(ManifestError::InvalidCapOps));

        let mut bad = make_valid_v2();
        if let ObjectCaps::V2(ref mut c) = bad.objects[0].caps {
            c.egress[0].paths.clear();
        }
        assert_eq!(validate_manifest(&bad), Err(ManifestError::EmptyCapList));

        let mut bad = make_valid_v2();
        if let ObjectCaps::V2(ref mut c) = bad.objects[0].caps {
            c.egress[1].inject_secret.as_mut().unwrap().header = String::from("host");
        }
        assert_eq!(
            validate_manifest(&bad),
            Err(ManifestError::InvalidInjectHeader)
        );

        let mut bad = make_valid_v2();
        if let ObjectCaps::V2(ref mut c) = bad.objects[1].caps {
            c.dos.push(DoCapRule {
                target: String::from("billing"),
                methods: vec![String::from("reconcile")],
                mode: DO_MODE_RO,
                key_pat: String::from("$self"), // $self forbidden on stateless Worker!
                allow_create: false,
                max_payload_bytes: 1024,
                max_calls_per_req: 4,
            });
        }
        assert_eq!(
            validate_manifest(&bad),
            Err(ManifestError::InvalidPrincipalBind)
        );

        // Dual-review H2: unsorted/duplicate `cas` and `leases` rejected by encode & validate!
        let mut bad = make_valid_v2();
        if let ObjectCaps::V2(ref mut c) = bad.objects[0].caps {
            c.cas.reverse();
        }
        assert_eq!(validate_manifest(&bad), Err(ManifestError::UnsortedOrDuplicate));
        assert_eq!(encode_manifest_body(&bad), Err(ManifestError::UnsortedOrDuplicate));

        let mut bad = make_valid_v2();
        if let ObjectCaps::V2(ref mut c) = bad.objects[0].caps {
            c.leases.reverse();
        }
        assert_eq!(validate_manifest(&bad), Err(ManifestError::UnsortedOrDuplicate));
        assert_eq!(encode_manifest_body(&bad), Err(ManifestError::UnsortedOrDuplicate));

        // Dual-review H3: wildcard `*.domain` + `inject_secret` rejected at BOTH validate & runtime!
        let mut bad = make_valid_v2();
        if let ObjectCaps::V2(ref mut c) = bad.objects[0].caps {
            c.egress[1].host = String::from("*.googleapis.com");
            c.egress.sort_by(|a, b| {
                (a.host.as_bytes(), a.methods, a.paths.as_slice()).cmp(&(
                    b.host.as_bytes(),
                    b.methods,
                    b.paths.as_slice(),
                ))
            });
        }
        assert_eq!(
            validate_manifest(&bad),
            Err(ManifestError::InvalidEgressPattern)
        );
        let bad_egress_ctx = CallerContext {
            app_name: "katari",
            object_name: "billing",
            object_kind: ObjectKind::Do,
            caps: &bad.objects[0].caps,
            instance_key: Some("u42"),
            auth_sub: None,
            do_calls_used: 0,
        };
        assert_eq!(
            CapGate::authorize(
                &bad_egress_ctx,
                RawUserCap {
                    tag: TAG_CMD_USER_EGRESS,
                    io_id: 200,
                    op: EGRESS_METHOD_POST,
                    target: b"evil.googleapis.com",
                    payload: b"/v1beta/models/flash\0{}",
                }
            ),
            Err(CapReject::Denied)
        );

        // Dual-review M2/M5: `allow_create = true` with `DO_MODE_RO` & `version > u32::MAX` rejected!
        let mut bad = make_valid_v2();
        if let ObjectCaps::V2(ref mut c) = bad.objects[0].caps {
            c.dos[0].mode = DO_MODE_RO;
            c.dos[0].allow_create = true;
        }
        assert_eq!(validate_manifest(&bad), Err(ManifestError::InvalidCapOps));

        let mut bad = make_valid_v2();
        bad.version = u64::from(u32::MAX) + 1;
        assert_eq!(validate_manifest(&bad), Err(ManifestError::InvalidVersion));

        // Slice 19 dual-review H1 + H6 regression:
        // 1. Keyword-named columns (`text`, `timestamp`, `default`, `first`, `end`, `limit`) MUST NOT
        //    bypass `DbCapRule.columns` in SELECT / UPDATE / DELETE / ORDER BY.
        // 2. `CAST(id AS TEXT)` still succeeds when `id` is allowed.
        // 3. Hierarchical branches (`main/pr/42/sessions`) parse & match `pr/*`.
        let kw_caps = ObjectCaps::V2(ObjectCapsV2 {
            dbs: vec![DbCapRule {
                db: String::from("main"),
                table: String::from("sessions"),
                branches: vec![String::from("main"), String::from("pr/*")],
                ops: DB_OP_SELECT | DB_OP_UPDATE | DB_OP_DELETE,
                columns: Some(vec![String::from("id")]),
                row_scope: None,
                max_rows: 100,
            }],
            ..ObjectCapsV2::default()
        });
        let kw_ctx = CallerContext {
            app_name: "multi",
            object_name: "edge",
            object_kind: ObjectKind::Worker,
            caps: &kw_caps,
            instance_key: None,
            auth_sub: None,
            do_calls_used: 0,
        };
        for (op, sql) in [
            (DB_OP_SELECT, b"SELECT id, text FROM sessions".as_slice()),
            (DB_OP_SELECT, b"SELECT id, timestamp FROM sessions".as_slice()),
            (DB_OP_SELECT, b"SELECT id, default FROM sessions".as_slice()),
            (DB_OP_SELECT, b"SELECT id, first FROM sessions".as_slice()),
            (DB_OP_SELECT, b"SELECT id, end FROM sessions".as_slice()),
            (DB_OP_SELECT, b"SELECT id FROM sessions WHERE text = 'x'".as_slice()),
            (DB_OP_SELECT, b"SELECT id FROM sessions ORDER BY timestamp DESC".as_slice()),
            (DB_OP_UPDATE, b"UPDATE sessions SET text = 'x' WHERE id = 1".as_slice()),
            (DB_OP_DELETE, b"DELETE FROM sessions WHERE limit = 1".as_slice()),
        ] {
            assert_eq!(
                CapGate::authorize(
                    &kw_ctx,
                    RawUserCap {
                        tag: TAG_CMD_QUERY_DB,
                        io_id: 300,
                        op,
                        target: b"main/main/sessions",
                        payload: sql,
                    }
                ),
                Err(CapReject::Denied),
                "keyword column bypass must be denied: {:?}",
                core::str::from_utf8(sql)
            );
        }
        assert!(
            CapGate::authorize(
                &kw_ctx,
                RawUserCap {
                    tag: TAG_CMD_QUERY_DB,
                    io_id: 301,
                    op: DB_OP_SELECT,
                    target: b"main/pr/42/sessions",
                    payload: b"SELECT CAST(id AS TEXT) AS id_s FROM sessions WHERE id = 1 ORDER BY id DESC",
                }
            )
            .is_ok()
        );

        // Dual-review M1/M4: V1 hardening (multi-bit op, verb mismatch, write SQL under CAP_DB_RO).
        let v1_caps = ObjectCaps::V1(ObjectCapsV1 {
            dbs: vec![TargetOps {
                target: String::from("main"),
                ops: CAP_DB_RO,
            }],
            egress: vec![String::from("api.stripe.com")],
            cas_ops: CAP_CAS_READ | CAP_CAS_WRITE,
            ..ObjectCapsV1::default()
        });
        let v1_ctx = CallerContext {
            app_name: "demo",
            object_name: "edge",
            object_kind: ObjectKind::Worker,
            caps: &v1_caps,
            instance_key: None,
            auth_sub: None,
            do_calls_used: 0,
        };
        assert_eq!(
            CapGate::authorize(
                &v1_ctx,
                RawUserCap {
                    tag: TAG_CMD_USER_EGRESS,
                    io_id: 201,
                    op: EGRESS_METHOD_GET | EGRESS_METHOD_POST,
                    target: b"api.stripe.com",
                    payload: b"/v1",
                }
            ),
            Err(CapReject::InvalidOp)
        );
        assert_eq!(
            CapGate::authorize(
                &v1_ctx,
                RawUserCap {
                    tag: TAG_CMD_USER_EGRESS,
                    io_id: 202,
                    op: EGRESS_METHOD_GET,
                    target: b"api.stripe.com",
                    payload: b"POST /v1",
                }
            ),
            Err(CapReject::Denied)
        );
        assert_eq!(
            CapGate::authorize(
                &v1_ctx,
                RawUserCap {
                    tag: TAG_CMD_QUERY_DB,
                    io_id: 203,
                    op: CAP_DB_RO,
                    target: b"main",
                    payload: b"DELETE FROM users",
                }
            ),
            Err(CapReject::Denied)
        );
        assert_eq!(
            CapGate::authorize(
                &v1_ctx,
                RawUserCap {
                    tag: TAG_CMD_CAS_OP,
                    io_id: 204,
                    op: CAP_CAS_READ | CAP_CAS_WRITE,
                    target: b"a/b",
                    payload: b"",
                }
            ),
            Err(CapReject::InvalidOp)
        );
    }

    #[test]
    fn fuzz_capgate_100k_adversarial_and_v2_bundle_decoder() {
        let m = make_valid_v2();
        let bytes = encode_manifest_body(&m).unwrap();
        let bundle = assemble_app_bundle(&bytes, &[0x77; 64], &[&[0x12; 16]]).unwrap();

        let empty_ctx = CallerContext {
            app_name: "katari",
            object_name: "edge",
            object_kind: ObjectKind::Worker,
            caps: &m.objects[1].caps,
            instance_key: None,
            auth_sub: None,
            do_calls_used: 0,
        };
        let billing_ctx = CallerContext {
            app_name: "katari",
            object_name: "billing",
            object_kind: ObjectKind::Do,
            caps: &m.objects[0].caps,
            instance_key: Some("u42"),
            auth_sub: Some("u42"),
            do_calls_used: 0,
        };

        let targets: &[&[u8]] = &[
            b"",
            b"main/main/revenue_events",
            b"main/main/users",
            b"main/dev/revenue_events",
            b"main/main/sessions",
            b"billing/reconcile@u42",
            b"billing/reconcile@u99",
            b"billing/refund@u42",
            b"appleid.apple.com",
            b"generativelanguage.googleapis.com",
            b"evil.com",
            b"localhost",
            b"JWT_SECRET",
            b"GEMINI_API_KEY",
            b"ALAKIR_MASTER_KEY",
            b"avatars/u42/a.png",
            b"avatars/u99/a.png",
            b"avatars/../etc/passwd",
            b"events/billing.charged",
            b"events/evil",
            b"u42",
            b"u99",
        ];
        let payloads: &[&[u8]] = &[
            b"",
            b"SELECT * FROM revenue_events",
            b"INSERT INTO revenue_events VALUES (1)",
            b"DELETE FROM revenue_events",
            b"DROP TABLE revenue_events",
            b"SELECT * FROM revenue_events; DROP TABLE users",
            b"SELECT E'\\'' FROM revenue_events; DROP TABLE users --'",
            b"SELECT $$x; DROP TABLE users$$ FROM revenue_events",
            b"SELECT ' FROM revenue_events ', * FROM users",
            b"SELECT * FROM(users)",
            b"SELECT * FROM revenue_events, users",
            b"SELECT * FROM revenue_events JOIN users ON revenue_events.id = users.id",
            b"SELECT * FROM revenue_events WHERE id IN (SELECT id FROM users)",
            b"SELECT pg_read_file('/etc/passwd')",
            b"cols=id,rev;rows=10\0SELECT id, rev FROM sessions",
            b"cols=id\0SELECT * FROM sessions",
            b"cols=id\0SELECT email FROM sessions",
            b"cols=id,secret\0SELECT id, secret FROM sessions",
            b"SELECT * FROM sessions",
            b"/auth/keys",
            b"/v1beta/models/flash:generateContent\0{}",
            b"/v1beta/models/.\0{}",
            b"/v1beta/./models/flash\0{}",
            b"/v1beta/models/../secret\0{}",
            b"GET /v1",
            &[0x10, 0x27, 0x00, 0x00],
            &[0xFF, 0xFF, 0xFF, 0x00],
        ];
        let tags: &[u8] = &[
            0,
            1,
            TAG_CMD_CALL_DO,
            TAG_CMD_CAST_DO,
            TAG_CMD_QUERY_DB,
            TAG_CMD_STREAM_APPEND,
            TAG_CMD_CAS_OP,
            TAG_CMD_LEASE_OP,
            TAG_CMD_USER_EGRESS,
            TAG_CMD_READ_SECRET,
            24,
            255,
        ];

        let mut state = 0x17A0_CAFE_BABE_F00Du64;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        let mut allowed_billing = 0usize;
        let mut family_mask: u8 = 0;
        for i in 0..100_000usize {
            let tag = tags[(next_u64() as usize) % tags.len()];
            let op = if i % 4 == 0 {
                (next_u64() & 0xFF) as u8
            } else {
                1u8 << ((next_u64() as usize) % 8)
            };
            let target = targets[(next_u64() as usize) % targets.len()];
            let payload = payloads[(next_u64() as usize) % payloads.len()];
            let raw = RawUserCap {
                tag,
                io_id: i as u64,
                op,
                target,
                payload,
            };

            // INVARIANT 1: Empty caps (`edge`) MUST NEVER authorize ANY command across 100k trials!
            assert!(
                CapGate::authorize(&empty_ctx, raw).is_err(),
                "FAIL-CLOSED VIOLATION: empty caps allowed {raw:?}"
            );

            // INVARIANT 2: `billing` MUST NEVER authorize forbidden ops/targets/secrets!
            if let Ok(auth) = CapGate::authorize(&billing_ctx, raw) {
                allowed_billing += 1;
                match auth.kind() {
                    AuthorizedCapKind::QueryDb {
                        table,
                        op,
                        allowed_columns,
                        sql,
                        ..
                    } => {
                        family_mask |= 1 << 0;
                        assert_ne!(*table, Some("users"));
                        assert!(
                            !sql.windows(5).any(|w| w.eq_ignore_ascii_case(b"users")),
                            "multi-table leak: {:?}",
                            core::str::from_utf8(sql)
                        );
                        if *table == Some("revenue_events") {
                            assert_eq!(*op & (DB_OP_DELETE | DB_OP_UPDATE | DB_OP_TIME_TRAVEL), 0);
                        }
                        if *table == Some("sessions") {
                            assert!(allowed_columns.is_some());
                            assert!(!sql.contains(&b'*'));
                            assert!(!sql.windows(5).any(|w| w.eq_ignore_ascii_case(b"email")));
                        }
                    }
                    AuthorizedCapKind::CallDo { method, key, allow_create, .. } => {
                        family_mask |= 1 << 1;
                        assert_eq!(*method, "reconcile");
                        assert_eq!(*key, "u42");
                        assert!(!*allow_create);
                    }
                    AuthorizedCapKind::ReadSecret { secret, .. } => {
                        family_mask |= 1 << 2;
                        assert_eq!(*secret, "JWT_SECRET");
                    }
                    AuthorizedCapKind::UserEgress { host, path, .. } => {
                        family_mask |= 1 << 3;
                        assert_ne!(*host, "evil.com");
                        assert_ne!(*host, "localhost");
                        assert!(!path.contains("/.") && !path.contains(".."));
                    }
                    AuthorizedCapKind::CasOp { key, op, .. } => {
                        family_mask |= 1 << 4;
                        assert!(key.starts_with("avatars/u42/") || key.starts_with("public/"));
                        assert_ne!(*op, CAS_OP_DELETE);
                    }
                    AuthorizedCapKind::StreamAppend { event_type, .. } => {
                        family_mask |= 1 << 5;
                        assert_eq!(*event_type, Some("billing.charged"));
                    }
                    AuthorizedCapKind::LeaseOp { key, ttl_ms, .. } => {
                        family_mask |= 1 << 6;
                        assert_eq!(*key, "u42");
                        assert!(*ttl_ms <= 30_000);
                    }
                }
            }
        }
        assert!(
            allowed_billing >= 150 && family_mask == 0x7F,
            "fuzzer coverage gap: allowed={allowed_billing} family_mask={family_mask:#x}"
        );

        // 5,000-case binary mutation fuzzer on V2 `parse_app_bundle` & `decode_manifest_body`.
        for i in 0..5_000usize {
            let mut mutated = bundle.clone();
            let flips = 1 + ((next_u64() as usize) % 4);
            for _ in 0..flips {
                let idx = (next_u64() as usize) % mutated.len();
                mutated[idx] ^= (1u8 << ((next_u64() as usize) % 8)).max(1);
            }
            if i % 8 == 0 && mutated.len() > 1 {
                let n = (next_u64() as usize) % mutated.len();
                mutated.truncate(n);
            }
            if let Ok(parsed) = parse_app_bundle(&mutated) {
                let reenc = encode_manifest_body(&parsed.manifest).unwrap();
                assert_eq!(reenc.as_slice(), parsed.manifest_bytes);
                let _ = validate_manifest(&parsed.manifest);
            }
            if let Ok(dec) = decode_manifest_body(&mutated) {
                let _ = validate_manifest(&dec);
            }
        }
    }
}
