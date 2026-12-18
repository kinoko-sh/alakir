#![no_std]

//! Canonical `no_std` + `alloc` binary codec, validator, and fail-closed capability evaluator
//! for AlakirOS `ALKRAP01` declarative app manifests (`alakir.toml`).
//!
//! Kept in its own crate separate from zero-`alloc` `alakir-os-abi` so Cargo workspace feature
//! unification never pulls `extern crate alloc` into zero-heap EL0 processes (`netd`, `blkd`, etc.).

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use alakir_os_abi::{
    APP_BUNDLE_MAGIC, APP_ENVELOPE_HEADER_LEN, CAP_CAS_READ, CAP_CAS_WRITE, CAP_DB_BRANCH,
    CAP_DB_RO, CAP_DB_RW, CAP_DO_CALL, CAP_DO_CAST, CAP_STREAM_CONSUME, CAP_STREAM_PRODUCE,
    MAX_APP_BUNDLE_BYTES, MAX_APP_MANIFEST_BYTES, MAX_APP_MODULES, MAX_APP_TOTAL_CWASM_BYTES,
    MAX_CAP_ENTRIES, MAX_CRONS_PER_OBJECT, MAX_DATABASES_PER_APP, MAX_OBJECTS_PER_APP,
    MAX_ROUTES_PER_OBJECT, MAX_SECRETS_PER_APP, MAX_STREAMS_PER_APP, OS_DEFAULT_FUEL,
    OS_DEFAULT_OBJECT_MEM_KIB, OS_DEFAULT_REPLY_TIMEOUT_MS, OS_DEFAULT_TURNS, OS_MAX_APP_TOTAL_MEM_KIB,
    OS_MAX_FUEL, OS_MAX_OBJECT_MEM_KIB, OS_MAX_REPLY_TIMEOUT_MS, OS_MAX_TURNS, PULLEY_ABI_HASH,
    TAG_CMD_CALL_DO, TAG_CMD_CAS_OP, TAG_CMD_CAST_DO, TAG_CMD_LEASE_OP, TAG_CMD_QUERY_DB,
    TAG_CMD_STREAM_APPEND, TAG_CMD_USER_EGRESS, egress_host_matches, is_valid_app_name,
    is_valid_egress_pattern, is_valid_export_name, is_valid_hostname, is_valid_lease_key,
    is_valid_lease_pattern, is_valid_route_path_prefix, is_valid_secret_name, lease_key_matches,
};

pub const APP_MANIFEST_FORMAT_V1: u16 = 1;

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetOps {
    pub target: String,
    pub ops: u8,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObjectCaps {
    pub cas_ops: u8,
    pub dos: Vec<TargetOps>,
    pub dbs: Vec<TargetOps>,
    pub streams: Vec<TargetOps>,
    pub leases: Vec<String>,
    pub secrets: Vec<String>,
    pub egress: Vec<String>,
}

impl ObjectCaps {
    /// Fail-closed authorization for user-capability commands (`TAG_CMD_CALL_DO..=TAG_CMD_USER_EGRESS`).
    pub fn authorize(&self, tag: u8, op: u8, target: &[u8]) -> bool {
        match tag {
            TAG_CMD_CALL_DO => {
                op == CAP_DO_CALL
                    && self
                        .dos
                        .iter()
                        .any(|d| d.target.as_bytes() == target && (d.ops & CAP_DO_CALL) != 0)
            }
            TAG_CMD_CAST_DO => {
                op == CAP_DO_CAST
                    && self
                        .dos
                        .iter()
                        .any(|d| d.target.as_bytes() == target && (d.ops & CAP_DO_CAST) != 0)
            }
            TAG_CMD_QUERY_DB => {
                // SQL queries require `RO` or `RO | RW` (never `BRANCH` alone via query).
                let valid_op = op == CAP_DB_RO || op == (CAP_DB_RO | CAP_DB_RW);
                valid_op
                    && self
                        .dbs
                        .iter()
                        .any(|d| d.target.as_bytes() == target && (d.ops & op) == op)
            }
            TAG_CMD_STREAM_APPEND => {
                // Stream append strictly requires `CAP_STREAM_PRODUCE` (never `CONSUME` alone).
                op == CAP_STREAM_PRODUCE
                    && self
                        .streams
                        .iter()
                        .any(|s| s.target.as_bytes() == target && (s.ops & CAP_STREAM_PRODUCE) != 0)
            }
            TAG_CMD_CAS_OP => {
                let valid_mask = CAP_CAS_READ | CAP_CAS_WRITE;
                op != 0 && (op & !valid_mask) == 0 && (self.cas_ops & op) == op
            }
            TAG_CMD_LEASE_OP => {
                op != 0
                    && is_valid_lease_key(target)
                    && self
                        .leases
                        .iter()
                        .any(|pat| lease_key_matches(pat.as_bytes(), target))
            }
            TAG_CMD_USER_EGRESS => {
                op != 0
                    && is_valid_hostname(target)
                    && self
                        .egress
                        .iter()
                        .any(|pat| egress_host_matches(pat.as_bytes(), target))
            }
            _ => false,
        }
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
    InvalidCapOps,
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
            Self::BundleTooLarge => "bundle exceeds 248 KiB limit",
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
            Self::TotalMemoryExceeded => "sum(max_memory_kib) exceeds 512 KiB app ceiling",
            Self::RouteOnNonWorker => "routes are only permitted on worker objects",
            Self::InvalidRoute => "invalid route host or path_prefix",
            Self::CronsNotImplemented => "crons are not implemented in v1",
            Self::InvalidCapOps => "invalid capability op bits",
            Self::UnknownDoTarget => "caps.dos target does not exist",
            Self::DoTargetIsWorker => "caps.dos cannot target a worker object",
            Self::UnknownDatabaseTarget => "caps.db target not declared in [db.*]",
            Self::UnknownStreamTarget => "caps.streams target not declared in [stream.*]",
            Self::InvalidLeasePattern => "invalid caps.leases pattern",
            Self::UnknownSecretTarget => "caps.secrets target not declared in top-level secrets",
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

/// Encode `ManifestBody` into canonical little-endian binary form (strictly sorted-unique).
pub fn encode_manifest_body(m: &ManifestBody) -> Result<Vec<u8>, ManifestError> {
    if m.format_version != APP_MANIFEST_FORMAT_V1 {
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

    out.extend_from_slice(&(m.secrets.len() as u16).to_le_bytes());
    for sec in &m.secrets {
        push_len_str8(&mut out, sec)?;
    }

    out.extend_from_slice(&(m.objects.len() as u16).to_le_bytes());
    for obj in &m.objects {
        check_sorted_unique_keys(&obj.routes, MAX_ROUTES_PER_OBJECT, |r| {
            (r.host.as_bytes(), r.path_prefix.as_bytes())
        })?;
        check_sorted_unique_keys(&obj.crons, MAX_CRONS_PER_OBJECT, |c| c.as_bytes())?;
        check_sorted_unique_keys(&obj.caps.dos, MAX_CAP_ENTRIES, |x| x.target.as_bytes())?;
        check_sorted_unique_keys(&obj.caps.dbs, MAX_CAP_ENTRIES, |x| x.target.as_bytes())?;
        check_sorted_unique_keys(&obj.caps.streams, MAX_CAP_ENTRIES, |x| x.target.as_bytes())?;
        check_sorted_unique_keys(&obj.caps.leases, MAX_CAP_ENTRIES, |x| x.as_bytes())?;
        check_sorted_unique_keys(&obj.caps.secrets, MAX_CAP_ENTRIES, |x| x.as_bytes())?;
        check_sorted_unique_keys(&obj.caps.egress, MAX_CAP_ENTRIES, |x| x.as_bytes())?;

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

        out.extend_from_slice(&(obj.crons.len() as u16).to_le_bytes());
        for c in &obj.crons {
            push_len_str8(&mut out, c)?;
        }

        out.push(obj.caps.cas_ops);
        out.extend_from_slice(&(obj.caps.dos.len() as u16).to_le_bytes());
        for d in &obj.caps.dos {
            push_len_str8(&mut out, &d.target)?;
            out.push(d.ops);
        }
        out.extend_from_slice(&(obj.caps.dbs.len() as u16).to_le_bytes());
        for d in &obj.caps.dbs {
            push_len_str8(&mut out, &d.target)?;
            out.push(d.ops);
        }
        out.extend_from_slice(&(obj.caps.streams.len() as u16).to_le_bytes());
        for s in &obj.caps.streams {
            push_len_str8(&mut out, &s.target)?;
            out.push(s.ops);
        }
        out.extend_from_slice(&(obj.caps.leases.len() as u16).to_le_bytes());
        for l in &obj.caps.leases {
            push_len_str8(&mut out, l)?;
        }
        out.extend_from_slice(&(obj.caps.secrets.len() as u16).to_le_bytes());
        for s in &obj.caps.secrets {
            push_len_str8(&mut out, s)?;
        }
        out.extend_from_slice(&(obj.caps.egress.len() as u16).to_le_bytes());
        for e in &obj.caps.egress {
            push_len_str8(&mut out, e)?;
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

    fn is_eof(&self) -> bool {
        self.pos == self.buf.len()
    }
}

/// Strictly decode canonical `ManifestBody` bytes (enforces `format_version == 1`, `flags == 0`,
/// bounded counts, strictly sorted-unique lists, and exact length with zero trailing bytes).
pub fn decode_manifest_body(buf: &[u8]) -> Result<ManifestBody, ManifestError> {
    if buf.is_empty() || buf.len() > MAX_APP_MANIFEST_BYTES {
        return Err(ManifestError::BadLength);
    }
    let mut cur = Cursor::new(buf);
    let format_version = cur.u16()?;
    if format_version != APP_MANIFEST_FORMAT_V1 {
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

        let cas_ops = cur.u8()?;
        let dos = cur.read_target_ops_list(MAX_CAP_ENTRIES)?;
        let dbs = cur.read_target_ops_list(MAX_CAP_ENTRIES)?;
        let streams = cur.read_target_ops_list(MAX_CAP_ENTRIES)?;
        let leases = cur.read_sorted_str_list(MAX_CAP_ENTRIES)?;
        let obj_secrets = cur.read_sorted_str_list(MAX_CAP_ENTRIES)?;
        let egress = cur.read_sorted_str_list(MAX_CAP_ENTRIES)?;

        objects.push(ObjectSpec {
            name,
            kind,
            module_idx,
            export,
            idle_hibernate_ms,
            limits,
            routes,
            crons,
            caps: ObjectCaps {
                cas_ops,
                dos,
                dbs,
                streams,
                leases,
                secrets: obj_secrets,
                egress,
            },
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

/// Fail-closed semantic validator shared verbatim by `alakir-deploy`, `alakir-tlsd`, and
/// `alakir-wasm-worker`. Enforces every identifier, limit, memory ceiling, reference, and
/// capability invariant in Slice 14/15.
pub fn validate_manifest(m: &ManifestBody) -> Result<(), ManifestError> {
    if m.format_version != APP_MANIFEST_FORMAT_V1 {
        return Err(ManifestError::UnsupportedFormatVersion);
    }
    if m.flags != 0 {
        return Err(ManifestError::NonZeroFlags);
    }
    if !is_valid_app_name(m.app_name.as_bytes()) {
        return Err(ManifestError::InvalidAppName);
    }
    if m.version == 0 {
        return Err(ManifestError::InvalidVersion);
    }
    if m.pulley_abi_hash != PULLEY_ABI_HASH {
        return Err(ManifestError::AbiMismatch);
    }
    if m.modules.is_empty() || m.modules.len() > MAX_APP_MODULES {
        return Err(ManifestError::InvalidModuleTable);
    }

    // Unique cwasm_sha256 & bounded total .cwasm size.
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

        // Resource limits (attenuation-only, never silently clamped).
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

        // Routes & crons.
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

        // Capabilities (7 primitives, deny-by-default).
        let caps = &obj.caps;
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
            // Canonical bit rule: RW MUST imply RO.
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
    }

    // Zero dead blobs: every module in the table must be referenced by at least one object.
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
/// sorted-unique `ManifestBody`). Callers MUST subsequently verify `sig` via `verify_app_manifest`,
/// `pulley_abi_hash == PULLEY_ABI_HASH`, per-module `SHA-256(modules[i]) == cwasm_sha256`, and
/// `validate_manifest(&bundle.manifest)` BEFORE calling `unsafe { Module::deserialize(...) }`.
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
    use alloc::vec;

    #[test]
    fn alkrap01_manifest_codec_validation_caps_and_fuzzer() {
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
                    caps: ObjectCaps {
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
                    },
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
                    caps: ObjectCaps {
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
                    },
                },
            ],
        };

        let m = make_valid();
        validate_manifest(&m).expect("valid manifest");
        let mbytes = encode_manifest_body(&m).expect("encode");
        assert_eq!(decode_manifest_body(&mbytes).unwrap(), m);

        let sig = [0x42u8; 64];
        let mod0 = [0xA1u8; 12];
        let mod1 = [0xB2u8; 8];
        let bundle = assemble_app_bundle(&mbytes, &sig, &[&mod0, &mod1]).expect("assemble");
        let parsed = parse_app_bundle(&bundle).expect("parse bundle");
        assert_eq!(parsed.sig, &sig);
        assert_eq!(parsed.manifest, m);
        assert_eq!(parsed.modules, vec![&mod0[..], &mod1[..]]);

        // Capability authorization checks (deny-by-default).
        let edge_caps = &m.objects[1].caps;
        assert!(edge_caps.authorize(TAG_CMD_CALL_DO, CAP_DO_CALL, b"billing"));
        assert!(!edge_caps.authorize(TAG_CMD_CAST_DO, CAP_DO_CAST, b"billing"));
        assert!(edge_caps.authorize(TAG_CMD_QUERY_DB, CAP_DB_RO, b"main"));
        assert!(!edge_caps.authorize(TAG_CMD_QUERY_DB, CAP_DB_RW, b"main"));
        assert!(!edge_caps.authorize(TAG_CMD_QUERY_DB, CAP_DB_RO, b"other"));
        let billing_caps = &m.objects[0].caps;
        assert!(billing_caps.authorize(TAG_CMD_LEASE_OP, 1, b"billing/acct1"));
        assert!(!billing_caps.authorize(TAG_CMD_LEASE_OP, 1, b"other/acct1"));
        assert!(billing_caps.authorize(TAG_CMD_USER_EGRESS, 1, b"api.stripe.com"));
        assert!(!billing_caps.authorize(TAG_CMD_USER_EGRESS, 1, b"evil.com"));

        // Semantic rejection matrix.
        let mut bad = make_valid();
        bad.objects[0].caps.dbs[0].ops = CAP_DB_RW; // RW without RO
        assert_eq!(validate_manifest(&bad), Err(ManifestError::InvalidCapOps));

        let mut bad = make_valid();
        bad.objects[0].limits.max_memory_kib = 320; // 320 + 256 = 576 > 512
        assert_eq!(
            validate_manifest(&bad),
            Err(ManifestError::TotalMemoryExceeded)
        );

        let mut bad = make_valid();
        bad.objects[0].routes.push(RouteSpec {
            host: String::from("a.example.com"),
            path_prefix: String::from("/"),
        });
        assert_eq!(
            validate_manifest(&bad),
            Err(ManifestError::RouteOnNonWorker)
        );

        let mut bad = make_valid();
        bad.objects[1].caps.dos[0].target = String::from("edge"); // targeting Worker
        assert_eq!(
            validate_manifest(&bad),
            Err(ManifestError::DoTargetIsWorker)
        );

        let mut bad = make_valid();
        bad.objects[1].crons.push(String::from("* * * * *"));
        assert_eq!(
            validate_manifest(&bad),
            Err(ManifestError::CronsNotImplemented)
        );

        let mut bad = make_valid();
        bad.modules[1].cwasm_sha256 = bad.modules[0].cwasm_sha256;
        assert_eq!(
            validate_manifest(&bad),
            Err(ManifestError::DuplicateModuleDigest)
        );

        let mut bad = make_valid();
        bad.objects[0].module_idx = 0; // module 1 now unreferenced
        assert_eq!(
            validate_manifest(&bad),
            Err(ManifestError::UnreferencedModule)
        );

        let mut bad = make_valid();
        bad.pulley_abi_hash[0] ^= 1;
        assert_eq!(validate_manifest(&bad), Err(ManifestError::AbiMismatch));

        let mut bad = make_valid();
        bad.objects.reverse(); // unsorted objects
        assert_eq!(
            encode_manifest_body(&bad),
            Err(ManifestError::UnsortedOrDuplicate)
        );

        // Trailing byte in bundle rejected.
        let mut trailing = bundle.clone();
        trailing.push(0);
        assert_eq!(
            parse_app_bundle(&trailing),
            Err(ManifestError::TrailingBytes)
        );

        // 10,000-case deterministic seeded fuzzer on `parse_app_bundle` & `decode_manifest_body`.
        let mut state = 0xD1CE_5EED_4242_9001u64;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for i in 0..10_000usize {
            let mut mutated = if i % 2 == 0 {
                bundle.clone()
            } else {
                let len = (next_u64() as usize) % 256;
                let mut v = vec![0u8; len];
                for b in &mut v {
                    *b = (next_u64() & 0xFF) as u8;
                }
                v
            };
            if i % 2 == 0 {
                let flips = 1 + ((next_u64() as usize) % 4);
                for _ in 0..flips {
                    let idx = (next_u64() as usize) % mutated.len();
                    mutated[idx] ^= (1u8 << ((next_u64() as usize) % 8)).max(1);
                }
                if i % 10 == 0 && mutated.len() > 1 {
                    let new_len = (next_u64() as usize) % mutated.len();
                    mutated.truncate(new_len);
                }
            }
            if let Ok(parsed) = parse_app_bundle(&mutated) {
                let reenc = encode_manifest_body(&parsed.manifest).unwrap();
                assert_eq!(reenc.as_slice(), parsed.manifest_bytes);
            }
            let _ = decode_manifest_body(&mutated);
        }
    }
}
