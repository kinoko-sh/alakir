use std::collections::BTreeMap;
use std::fmt;

use crate::capabilities::Capabilities;

/// Maximum inline payload size in DO shard Raft `inbox`/`outbox` before spilling to S3 CAS.
pub const CAS_SPILL_THRESHOLD_BYTES: usize = 16 * 1024;
/// Maximum encrypted secret size accepted in Core Raft `ClusterState.secrets`.
pub const MAX_SECRET_BYTES: usize = 64 * 1024;
/// Maximum inline value size accepted in Core Raft `ClusterState.kv`.
pub const MAX_KV_VALUE_BYTES: usize = 64 * 1024;

/// Serde helper that serializes `Vec<u8>` as raw binary bytes in binary formats (CBOR)
/// while remaining backwards-compatible with legacy JSON integer arrays on deserialization.
#[cfg(feature = "serde")]
pub mod bytes_serde {
    use serde::de::{self, SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};
    use std::fmt;

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(bytes)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BytesOrSeqVisitor;

        impl<'de> Visitor<'de> for BytesOrSeqVisitor {
            type Value = Vec<u8>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a byte string or sequence of u8")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(v.to_vec())
            }

            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                Ok(v)
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(out)
            }
        }

        deserializer.deserialize_any(BytesOrSeqVisitor)
    }
}

/// Content-addressed SHA-256 digest in canonical form `"sha256:<64 lowercase hex>"`.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(transparent))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct CasDigest(pub String);

impl CasDigest {
    pub fn from_hex(hex: impl AsRef<str>) -> Option<Self> {
        let h = hex.as_ref().to_ascii_lowercase();
        let d = Self(format!("sha256:{h}"));
        d.is_valid().then_some(d)
    }

    pub fn is_valid(&self) -> bool {
        let Some(hex) = self.0.strip_prefix("sha256:") else {
            return false;
        };
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    pub fn hex(&self) -> Option<&str> {
        self.is_valid()
            .then(|| self.0.strip_prefix("sha256:").unwrap())
    }

    /// Relative object key inside the S3 CAS target (`cas/sha256/<hex>`).
    pub fn object_key(&self) -> Option<String> {
        self.hex().map(|h| format!("cas/sha256/{h}"))
    }
}

impl fmt::Display for CasDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Payload stored either inline (when small) or spilled to the S3 CAS (when `> CAS_SPILL_THRESHOLD_BYTES`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum BlobRef {
    Inline(
        #[cfg_attr(feature = "serde", serde(with = "bytes_serde"))]
        #[cfg_attr(feature = "ts", specta(type = Vec<u8>))]
        Vec<u8>,
    ),
    Cas {
        digest: CasDigest,
        len: u64,
    },
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for BlobRef {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::{self, MapAccess, SeqAccess, Visitor};

        #[derive(serde::Deserialize)]
        struct BytesWrap(#[serde(with = "bytes_serde")] Vec<u8>);

        #[derive(serde::Deserialize)]
        struct CasFields {
            digest: CasDigest,
            len: u64,
        }

        struct BlobRefVisitor;

        impl<'de> Visitor<'de> for BlobRefVisitor {
            type Value = BlobRef;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a BlobRef enum ({Inline: ...} or {Cas: ...}) or legacy raw byte array")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(BlobRef::Inline(v.to_vec()))
            }

            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                Ok(BlobRef::Inline(v))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(BlobRef::Inline(out))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let key: String = map
                    .next_key()?
                    .ok_or_else(|| de::Error::custom("empty BlobRef map"))?;
                match key.as_str() {
                    "Inline" => {
                        let BytesWrap(bytes) = map.next_value()?;
                        Ok(BlobRef::Inline(bytes))
                    }
                    "Cas" => {
                        let CasFields { digest, len } = map.next_value()?;
                        Ok(BlobRef::Cas { digest, len })
                    }
                    other => Err(de::Error::unknown_variant(other, &["Inline", "Cas"])),
                }
            }
        }

        deserializer.deserialize_any(BlobRefVisitor)
    }
}

impl BlobRef {
    pub fn inline(bytes: impl Into<Vec<u8>>) -> Self {
        Self::Inline(bytes.into())
    }

    pub fn cas(digest: CasDigest, len: u64) -> Self {
        Self::Cas { digest, len }
    }

    pub fn as_inline(&self) -> Option<&[u8]> {
        match self {
            Self::Inline(b) => Some(b),
            Self::Cas { .. } => None,
        }
    }

    pub fn cas_digest(&self) -> Option<&CasDigest> {
        match self {
            Self::Inline(_) => None,
            Self::Cas { digest, .. } => Some(digest),
        }
    }

    pub fn byte_len(&self) -> u64 {
        match self {
            Self::Inline(b) => b.len() as u64,
            Self::Cas { len, .. } => *len,
        }
    }
}

impl From<Vec<u8>> for BlobRef {
    fn from(v: Vec<u8>) -> Self {
        Self::Inline(v)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(transparent))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct NodeId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(transparent))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct AllocId(pub u64);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(transparent))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct ServiceName(pub String);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(transparent))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct SecretName(pub String);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(transparent))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct StreamName(pub String);

impl StreamName {
    pub fn is_valid(&self) -> bool {
        let b = self.0.as_bytes();
        !b.is_empty()
            && b.len() <= 64
            && (b[0].is_ascii_lowercase() || b[0] == b'_')
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
    }
}

impl fmt::Display for StreamName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(transparent))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DbName(pub String);

impl DbName {
    pub fn is_valid(&self) -> bool {
        let b = self.0.as_bytes();
        !b.is_empty()
            && b.len() <= 48
            && b[0].is_ascii_lowercase()
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
    }

    pub fn env_suffix(&self) -> String {
        self.0
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_uppercase()
                } else {
                    '_'
                }
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(transparent))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct WorkerName(pub String);

impl WorkerName {
    pub fn is_valid(&self) -> bool {
        let b = self.0.as_bytes();
        !b.is_empty()
            && b.len() <= 48
            && b[0].is_ascii_lowercase()
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
    }
}

/// Validate an optional `app` or `environment` grouping label (`1..=64` ASCII bytes matching
/// `[a-z0-9][a-z0-9._-]*`). Leading `_` is reserved for internal system apps (`_ci`, `_temporal`),
/// and `/`, whitespace, quotes, and control characters are rejected so labels are URL-, DNS-, and UI-safe.
pub fn is_valid_app_label(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_' || *c == b'.'
        })
}

/// Validate an `(app, environment)` metadata pair: labels must satisfy [`is_valid_app_label`]
/// when present, and `environment` cannot be set without `app`.
pub fn validate_app_environment(
    app: Option<&str>,
    environment: Option<&str>,
) -> Result<(), String> {
    if let Some(a) = app {
        if !is_valid_app_label(a) {
            return Err(format!(
                "invalid app label {a:?}: expected 1..=64 chars matching [a-z0-9][a-z0-9._-]*"
            ));
        }
    } else if environment.is_some() {
        return Err("environment cannot be set without app".to_string());
    }
    if let Some(e) = environment
        && !is_valid_app_label(e)
    {
        return Err(format!(
            "invalid environment label {e:?}: expected 1..=64 chars matching [a-z0-9][a-z0-9._-]*"
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(transparent))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct ShardId(pub u16);

pub fn db_url_secret_name(name: &DbName) -> SecretName {
    SecretName(format!("db/{}/url", name.0))
}

pub fn db_password_secret_name(name: &DbName) -> SecretName {
    SecretName(format!("db/{}/password", name.0))
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(transparent))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct Domain(pub String);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(transparent))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct StorePath(pub String);

/// IPv4 address on the cluster WireGuard mesh (e.g. 10.100.x.y).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct WgIp(pub [u8; 4]);

impl fmt::Display for WgIp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d] = self.0;
        write!(f, "{a}.{b}.{c}.{d}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum NodeRole {
    Voter,
    Worker,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum NodeStatus {
    Ready,
    Draining,
    Down,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct Resources {
    pub memory_mb: u64,
    pub cpu_millicores: u32,
}

impl Resources {
    pub const ZERO: Self = Self {
        memory_mb: 0,
        cpu_millicores: 0,
    };

    pub const fn new(memory_mb: u64, cpu_millicores: u32) -> Self {
        Self {
            memory_mb,
            cpu_millicores,
        }
    }

    pub fn saturating_add(self, rhs: Self) -> Self {
        Self {
            memory_mb: self.memory_mb.saturating_add(rhs.memory_mb),
            cpu_millicores: self.cpu_millicores.saturating_add(rhs.cpu_millicores),
        }
    }

    pub fn saturating_sub(self, rhs: Self) -> Self {
        Self {
            memory_mb: self.memory_mb.saturating_sub(rhs.memory_mb),
            cpu_millicores: self.cpu_millicores.saturating_sub(rhs.cpu_millicores),
        }
    }

    pub fn fits(self, need: Self) -> bool {
        self.memory_mb >= need.memory_mb && self.cpu_millicores >= need.cpu_millicores
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct Node {
    pub id: NodeId,
    pub role: NodeRole,
    pub wg_pubkey: String,
    pub wg_ip: WgIp,
    pub control_addr: String,
    pub labels: BTreeMap<String, String>,
    pub capacity: Resources,
    pub status: NodeStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum UpdateStrategy {
    #[default]
    Rolling,
    Recreate,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct Route {
    pub host: Domain,
    pub path_prefix: String,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub auth: Option<crate::auth::RouteAuth>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum HealthCheck {
    HttpGet { path: String },
    Tcp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct ServiceSpec {
    pub name: ServiceName,
    pub store_path: StorePath,
    pub exec: Vec<String>,
    pub replicas: u32,
    #[cfg_attr(feature = "serde", serde(default))]
    pub routes: Vec<Route>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub healthcheck: Option<HealthCheck>,
    pub resources: Resources,
    #[cfg_attr(feature = "serde", serde(default))]
    pub env: BTreeMap<String, String>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub secrets: Vec<SecretName>,
    /// Environment variables injected from cluster secrets (`ENV_VAR -> SecretName`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub secret_env: BTreeMap<String, SecretName>,
    /// Managed Postgres databases bound to this service (auto-injects `DATABASE_URL` via secrets).
    #[cfg_attr(feature = "serde", serde(default))]
    pub databases: Vec<DbName>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub placement: BTreeMap<String, String>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub strategy: UpdateStrategy,
    /// Optional stable internal TCP port exposed via `<service>.alakir` VIP (defaults to 80).
    #[cfg_attr(feature = "serde", serde(default))]
    pub internal_port: Option<u16>,
    /// Optional one-shot pre-deploy migration job that must succeed before serving allocations
    /// for a new generation start.
    #[cfg_attr(feature = "serde", serde(default))]
    pub pre_deploy: Option<JobSpec>,
    /// Optional deny-by-default capability set enforced at deploy time and via `ALAKIR_SOCK`.
    #[cfg_attr(feature = "serde", serde(default))]
    pub capabilities: Option<Capabilities>,
    /// Daemon-internal marker for isolated CI `alakir _ci-exec` jobs (rejected on public APIs).
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "std::ops::Not::not")
    )]
    pub internal_ci: bool,
    /// Optional immutable S3 CAS code bundle materialized at `$ALAKIR_BUNDLE` before exec.
    #[cfg_attr(feature = "serde", serde(default))]
    pub bundle_digest: Option<CasDigest>,
    /// Optional logical application name grouping related services, workers, and jobs.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub app: Option<String>,
    /// Optional environment/stage name within `app` (e.g. `"prod"`, `"staging"`, `"pr-42"`).
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub environment: Option<String>,
}

impl ServiceSpec {
    pub fn effective_internal_port(&self) -> u16 {
        self.internal_port.unwrap_or(80)
    }

    /// Combine explicit `secret_env` with auto-generated `DATABASE_URL` bindings for `self.databases`.
    pub fn effective_secret_env(&self) -> BTreeMap<String, SecretName> {
        let mut out = self.secret_env.clone();
        for db in &self.databases {
            let secret = db_url_secret_name(db);
            out.entry(format!("DATABASE_URL_{}", db.env_suffix()))
                .or_insert_with(|| secret.clone());
        }
        if self.databases.len() == 1 {
            out.entry("DATABASE_URL".to_string())
                .or_insert_with(|| db_url_secret_name(&self.databases[0]));
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct JobRunId(pub u64);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct CronName(pub String);

#[cfg(feature = "serde")]
fn default_job_retries() -> u32 {
    3
}

/// Specification for a cluster-wide one-shot job (manual run, `pre_deploy` migration, or cron).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct JobSpec {
    pub name: String,
    pub store_path: StorePath,
    pub exec: Vec<String>,
    pub resources: Resources,
    #[cfg_attr(feature = "serde", serde(default))]
    pub env: BTreeMap<String, String>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub secrets: Vec<SecretName>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub secret_env: BTreeMap<String, SecretName>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub databases: Vec<DbName>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub placement: BTreeMap<String, String>,
    #[cfg_attr(feature = "serde", serde(default = "default_job_retries"))]
    pub max_retries: u32,
    /// Optional deny-by-default capability set enforced at deploy time and via `ALAKIR_SOCK`.
    #[cfg_attr(feature = "serde", serde(default))]
    pub capabilities: Option<Capabilities>,
    /// Daemon-internal marker for isolated CI `alakir _ci-exec` jobs (rejected on public APIs).
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "std::ops::Not::not")
    )]
    pub internal_ci: bool,
    /// Optional immutable S3 CAS code bundle materialized at `$ALAKIR_BUNDLE` before exec.
    #[cfg_attr(feature = "serde", serde(default))]
    pub bundle_digest: Option<CasDigest>,
    /// Optional logical application name grouping related services, workers, and jobs.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub app: Option<String>,
    /// Optional environment/stage name within `app` (e.g. `"prod"`, `"staging"`, `"pr-42"`).
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub environment: Option<String>,
}

/// Registered immutable one-shot Job definition (separated from individual `JobRun` executions).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct JobDef {
    pub name: String,
    pub generation: u64,
    pub spec: JobSpec,
    pub created_at_ms: u64,
}

impl JobSpec {
    /// Project a `JobSpec` into a `ServiceSpec` so `Alloc`, resource accounting, and credential
    /// rendering stay completely unified.
    pub fn to_alloc_spec(&self) -> ServiceSpec {
        ServiceSpec {
            name: ServiceName(format!("job:{}", self.name)),
            store_path: self.store_path.clone(),
            exec: self.exec.clone(),
            replicas: 1,
            routes: Vec::new(),
            healthcheck: None,
            resources: self.resources,
            env: self.env.clone(),
            secrets: self.secrets.clone(),
            secret_env: self.secret_env.clone(),
            databases: self.databases.clone(),
            placement: self.placement.clone(),
            strategy: UpdateStrategy::Recreate,
            internal_port: None,
            pre_deploy: None,
            capabilities: self.capabilities.clone(),
            internal_ci: self.internal_ci,
            bundle_digest: self.bundle_digest.clone(),
            app: self.app.clone(),
            environment: self.environment.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum JobTrigger {
    Manual,
    Cron {
        name: CronName,
        slot_ms: u64,
    },
    PreDeploy {
        service: ServiceName,
        generation: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum JobStatus {
    Pending,
    Running { alloc_id: AllocId },
    Succeeded,
    Failed(String),
}

impl JobStatus {
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed(_))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct JobRun {
    pub id: JobRunId,
    pub spec: JobSpec,
    pub trigger: JobTrigger,
    pub attempts: u32,
    pub status: JobStatus,
    pub created_at_ms: u64,
    pub finished_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum ConcurrencyPolicy {
    #[default]
    Forbid,
    Replace,
    Allow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct CronJob {
    pub name: CronName,
    pub schedule: String,
    pub job: JobSpec,
    #[cfg_attr(feature = "serde", serde(default))]
    pub concurrency: ConcurrencyPolicy,
    #[cfg_attr(feature = "serde", serde(default))]
    pub paused: bool,
    #[cfg_attr(feature = "serde", serde(default))]
    pub created_at_ms: u64,
    #[cfg_attr(feature = "serde", serde(default))]
    pub last_scheduled_slot_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum AllocKind {
    #[default]
    Service,
    OneShot {
        job_run_id: JobRunId,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct ServiceRevision {
    pub generation: u64,
    pub spec: ServiceSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct Service {
    pub name: ServiceName,
    pub generation: u64,
    pub spec: ServiceSpec,
    pub history: Vec<ServiceRevision>,
    pub failed_attempts: u32,
}

/// Leader-owned desired lifecycle state of an immutable allocation.
/// Monotonic: `Run -> Drain -> Stop`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum AllocDesired {
    Run,
    Drain { since_ms: u64 },
    Stop,
}

impl AllocDesired {
    pub(crate) fn rank(self) -> u8 {
        match self {
            Self::Run => 0,
            Self::Drain { .. } => 1,
            Self::Stop => 2,
        }
    }
}

/// Agent-owned observed state of an allocation on its assigned node.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum AllocObserved {
    Unknown,
    Pulling,
    Starting,
    Healthy,
    /// Clean exit (code 0) for a `OneShot` allocation.
    Succeeded,
    Unhealthy(String),
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct SecretEntry {
    pub version: u64,
    #[cfg_attr(feature = "serde", serde(with = "bytes_serde"))]
    #[cfg_attr(feature = "ts", specta(type = Vec<u8>))]
    pub ciphertext: Vec<u8>,
}

/// Versioned metadata entry in Alakir's Raft-replicated CAS-KV store (Chubby primitive).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct KvEntry {
    pub version: u64,
    #[cfg_attr(feature = "serde", serde(with = "bytes_serde"))]
    #[cfg_attr(feature = "ts", specta(type = Vec<u8>))]
    pub value: Vec<u8>,
    pub updated_at_ms: u64,
}

/// Coarse-grained distributed lease with a strictly monotonic fencing token (Chubby primitive).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct Lease {
    pub name: String,
    pub holder: String,
    /// Strictly increasing across all acquisitions ever (1, 2, 3, ...); never reused.
    pub fence_token: u64,
    pub expires_at_ms: u64,
    pub ttl_ms: u64,
}

impl Lease {
    pub fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_ms
    }
}

#[cfg(feature = "serde")]
fn default_pg_replicas() -> u32 {
    1
}

#[cfg(feature = "serde")]
fn default_pg_lease_ttl_ms() -> u64 {
    10_000
}

#[cfg(feature = "serde")]
fn default_pg_fence_margin_ms() -> u64 {
    2_000
}

/// Optional S3 / local object-store target for a Managed Postgres (Mini-Neon) database.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct PgArchiveConfig {
    /// Destination URI: `s3://<bucket>/<prefix>` or `file:///path/to/archive`.
    pub target: String,
    #[cfg_attr(feature = "serde", serde(default))]
    pub endpoint: Option<String>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub region: Option<String>,
    /// Optional cluster secret containing JSON `{"access_key_id":"...","secret_access_key":"..."}`.
    #[cfg_attr(feature = "serde", serde(default))]
    pub credentials_secret: Option<SecretName>,
}

/// Branch / timeline name for a Managed Postgres database (default: `"main"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct BranchName(pub String);

impl BranchName {
    pub fn main() -> Self {
        Self("main".to_string())
    }
}

/// Stateless compute lifecycle state for a Managed Postgres branch (supports Scale-to-Zero).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum PgComputeState {
    #[default]
    Active,
    Suspending,
    Suspended,
    Waking,
}

/// Replicated Raft metadata for one Copy-on-Write branch of a Managed Postgres database.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct PgBranch {
    pub name: BranchName,
    #[cfg_attr(feature = "serde", serde(default))]
    pub parent: Option<BranchName>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub fork_lsn: u64,
    #[cfg_attr(feature = "serde", serde(default))]
    pub compute_state: PgComputeState,
    #[cfg_attr(feature = "serde", serde(default))]
    pub committed_lsn: u64,
    #[cfg_attr(feature = "serde", serde(default))]
    pub disk_consistent_lsn: u64,
    #[cfg_attr(feature = "serde", serde(default))]
    pub last_fence_token: u64,
    #[cfg_attr(feature = "serde", serde(default))]
    pub active_compute: Option<NodeId>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub last_activity_ms: u64,
    pub created_at_ms: u64,
}

/// Specification for a Managed Postgres (Mini-Neon) database: Multi-Raft Safekeeper WAL quorum
/// + S3 LSM PageServer + stateless `pgwire` compute with O(1) CoW branching and scale-to-zero.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct PgSpec {
    pub name: DbName,
    #[cfg_attr(feature = "serde", serde(default = "default_pg_replicas"))]
    pub replicas: u32,
    /// Local `pgwire` TCP port on each member node (`0` = auto-assign starting at `5432`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub pg_port: u16,
    #[cfg_attr(feature = "serde", serde(default = "default_pg_lease_ttl_ms"))]
    pub lease_ttl_ms: u64,
    #[cfg_attr(feature = "serde", serde(default = "default_pg_fence_margin_ms"))]
    pub fence_margin_ms: u64,
    #[cfg_attr(feature = "serde", serde(default))]
    pub placement: BTreeMap<String, String>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub archive: Option<PgArchiveConfig>,
    /// Optional scale-to-zero idle timeout for stateless compute branches.
    #[cfg_attr(feature = "serde", serde(default))]
    pub idle_suspend_ms: Option<u64>,
}

impl PgSpec {
    pub fn new(name: impl Into<String>, replicas: u32) -> Self {
        Self {
            name: DbName(name.into()),
            replicas: replicas.max(1),
            pg_port: 0,
            lease_ttl_ms: 10_000,
            fence_margin_ms: 2_000,
            placement: BTreeMap::new(),
            archive: None,
            idle_suspend_ms: None,
        }
    }
}

/// Replicated cluster state for a Managed Postgres (Mini-Neon) database.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct Database {
    pub spec: PgSpec,
    pub members: Vec<NodeId>,
    pub url_secret: SecretName,
    pub password_secret: SecretName,
    /// Copy-on-Write branches (always contains `"main"` once created).
    #[cfg_attr(feature = "serde", serde(default))]
    pub branches: BTreeMap<BranchName, PgBranch>,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct Alloc {
    pub id: AllocId,
    #[cfg_attr(feature = "serde", serde(default))]
    pub kind: AllocKind,
    pub service: ServiceName,
    pub generation: u64,
    pub node_id: NodeId,
    pub port: u16,
    pub spec: ServiceSpec,
    /// Snapshot of referenced secret versions when this allocation was created.
    #[cfg_attr(feature = "serde", serde(default))]
    pub secret_versions: BTreeMap<SecretName, u64>,
    pub desired: AllocDesired,
    pub observed: AllocObserved,
}

impl Alloc {
    /// Returns `true` for daemon-internal CI `alakir _ci-exec` one-shot allocations.
    ///
    /// Accepts both the explicit `internal_ci` marker (Release N+) and legacy `N-1`
    /// Raft allocations during mixed-version rolling upgrades (public APIs on N reject
    /// `internal_ci`, `ALAKIR_CI_JOB`, and empty `store_path`).
    pub fn is_internal_ci(&self) -> bool {
        matches!(self.kind, AllocKind::OneShot { .. })
            && (self.spec.internal_ci
                || (self.spec.store_path.0.is_empty()
                    && self.spec.env.get("ALAKIR_CI_JOB").map(String::as_str) == Some("1")
                    && self.spec.exec.get(1).map(String::as_str) == Some("_ci-exec")))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct TlsCert {
    pub domain: Domain,
    #[cfg_attr(feature = "serde", serde(with = "bytes_serde"))]
    #[cfg_attr(feature = "ts", specta(type = Vec<u8>))]
    pub cert_pem: Vec<u8>,
    #[cfg_attr(feature = "serde", serde(with = "bytes_serde"))]
    #[cfg_attr(feature = "ts", specta(type = Vec<u8>))]
    pub key_encrypted: Vec<u8>,
    pub expires_at_ms: u64,
}

/// Periodic / on-change status report sent from a node agent to the leader.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct NodeReport {
    pub node_id: NodeId,
    pub allocs: BTreeMap<AllocId, AllocObserved>,
}

#[cfg(feature = "serde")]
fn default_do_hibernate_ms() -> u64 {
    30_000
}

#[cfg(feature = "serde")]
fn default_do_max_fuel() -> u64 {
    10_000_000
}

#[cfg(feature = "serde")]
fn default_do_max_memory_mb() -> u32 {
    32
}

/// Configuration for one Durable Object class exported by a Worker Wasm bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DoClassSpec {
    pub name: String,
    #[cfg_attr(feature = "serde", serde(default = "default_do_hibernate_ms"))]
    pub idle_hibernate_ms: u64,
    #[cfg_attr(feature = "serde", serde(default = "default_do_max_fuel"))]
    pub max_fuel: u64,
    #[cfg_attr(feature = "serde", serde(default = "default_do_max_memory_mb"))]
    pub max_memory_mb: u32,
    /// When true, this class is an ephemeral Workflow (invocable via `alakir run` and cleans up via `DestroySelf`).
    #[cfg_attr(feature = "serde", serde(default))]
    pub workflow: bool,
}

impl DoClassSpec {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            idle_hibernate_ms: 30_000,
            max_fuel: 10_000_000,
            max_memory_mb: 32,
            workflow: false,
        }
    }

    pub fn workflow(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            idle_hibernate_ms: 30_000,
            max_fuel: 10_000_000,
            max_memory_mb: 32,
            workflow: true,
        }
    }
}

/// HTTP route targeting either a stateless Worker or a Durable Object class.
///
/// When `do_class` is `Some(class)`, the first path segment after `path_prefix` selects
/// the Durable Object `id` (e.g. `path_prefix = "/rooms"` + `/rooms/abc/inc` -> `id = "abc"`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct WorkerRoute {
    pub host: Domain,
    pub path_prefix: String,
    #[cfg_attr(feature = "serde", serde(default))]
    pub do_class: Option<String>,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub auth: Option<crate::auth::RouteAuth>,
}

/// Execution runtime flavour for a deployed Worker / Durable Object module.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum WorkerRuntime {
    #[default]
    Wasm,
    Js,
}

/// Physical Durable Object target bound to a logical DO name in [`ResourceBindings::dos`].
///
/// Accepts either `"Class"` (same worker), `"worker/Class"`, or `{ worker?, class }` in JSON/Nix.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DoTargetBinding {
    #[cfg_attr(feature = "ts", specta(optional))]
    pub worker: Option<WorkerName>,
    pub class: String,
}

impl DoTargetBinding {
    pub fn parse(spec: &str) -> Self {
        let trimmed = spec.trim();
        match trimmed.split_once('/') {
            Some((w, c)) if !w.trim().is_empty() => Self {
                worker: Some(WorkerName(w.trim().to_string())),
                class: c.trim().to_string(),
            },
            Some((_, c)) => Self {
                worker: None,
                class: c.trim().to_string(),
            },
            None => Self {
                worker: None,
                class: trimmed.to_string(),
            },
        }
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for DoTargetBinding {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        #[derive(serde::Serialize)]
        struct Helper<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            worker: &'a Option<WorkerName>,
            class: &'a str,
        }
        Helper {
            worker: &self.worker,
            class: &self.class,
        }
        .serialize(serializer)
    }
}

#[cfg(feature = "serde")]
impl<'de> serde::Deserialize<'de> for DoTargetBinding {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::{self, MapAccess, Visitor};
        use std::fmt;

        struct DoTargetVisitor;

        impl<'de> Visitor<'de> for DoTargetVisitor {
            type Value = DoTargetBinding;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(
                    "a DO target string (\"Class\" or \"worker/Class\") or { worker?, class }",
                )
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                let parsed = DoTargetBinding::parse(v);
                if parsed.class.is_empty() {
                    return Err(de::Error::custom(format!(
                        "invalid DO target binding '{v}': class must be non-empty"
                    )));
                }
                Ok(parsed)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut worker: Option<WorkerName> = None;
                let mut class: Option<String> = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "worker" => worker = map.next_value()?,
                        "class" | "name" => class = Some(map.next_value()?),
                        _ => {
                            let _: serde::de::IgnoredAny = map.next_value()?;
                        }
                    }
                }
                let class = class.ok_or_else(|| de::Error::missing_field("class"))?;
                if class.trim().is_empty() {
                    return Err(de::Error::custom(
                        "invalid DO target binding: class must be non-empty",
                    ));
                }
                Ok(DoTargetBinding { worker, class })
            }
        }

        deserializer.deserialize_any(DoTargetVisitor)
    }
}

/// Logical-to-physical resource bindings ("code declares logical names; flake binds concrete env targets").
///
/// Resolved by `DoRuntime` **before** capability checks and effect execution so one compiled
/// `.wasm` binary can deploy unchanged across `prod`, `dev`, and `pr-N` environments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct ResourceBindings {
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "BTreeMap::is_empty")
    )]
    #[cfg_attr(feature = "ts", specta(optional))]
    pub databases: BTreeMap<String, DbName>,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "BTreeMap::is_empty")
    )]
    #[cfg_attr(feature = "ts", specta(optional))]
    pub jobs: BTreeMap<String, String>,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "BTreeMap::is_empty")
    )]
    #[cfg_attr(feature = "ts", specta(optional))]
    pub streams: BTreeMap<String, StreamName>,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "BTreeMap::is_empty")
    )]
    #[cfg_attr(feature = "ts", specta(optional))]
    pub services: BTreeMap<String, ServiceName>,
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "BTreeMap::is_empty")
    )]
    #[cfg_attr(feature = "ts", specta(optional))]
    pub dos: BTreeMap<String, DoTargetBinding>,
}

impl ResourceBindings {
    pub fn is_empty(&self) -> bool {
        self.databases.is_empty()
            && self.jobs.is_empty()
            && self.streams.is_empty()
            && self.services.is_empty()
            && self.dos.is_empty()
    }

    pub fn resolve_db<'a>(&'a self, logical: &'a str) -> &'a str {
        self.databases
            .get(logical)
            .map(|d| d.0.as_str())
            .unwrap_or(logical)
    }

    pub fn resolve_job<'a>(&'a self, logical: &'a str) -> &'a str {
        self.jobs
            .get(logical)
            .map(String::as_str)
            .unwrap_or(logical)
    }

    pub fn resolve_stream<'a>(&'a self, logical: &'a str) -> &'a str {
        self.streams
            .get(logical)
            .map(|s| s.0.as_str())
            .unwrap_or(logical)
    }

    pub fn resolve_service<'a>(&'a self, logical: &'a str) -> &'a str {
        self.services
            .get(logical)
            .map(|s| s.0.as_str())
            .unwrap_or(logical)
    }

    /// Resolve a `(worker, class)` DO target through `bindings.dos`, defaulting an empty
    /// `target_worker` to `self_worker`.
    pub fn resolve_do(
        &self,
        self_worker: &WorkerName,
        target_worker: &str,
        target_class: &str,
    ) -> (WorkerName, String) {
        if !target_worker.is_empty() {
            let qualified = format!("{target_worker}/{target_class}");
            if let Some(bound) = self.dos.get(&qualified) {
                return (
                    bound.worker.clone().unwrap_or_else(|| self_worker.clone()),
                    bound.class.clone(),
                );
            }
        }
        if (target_worker.is_empty() || target_worker == self_worker.0)
            && let Some(bound) = self.dos.get(target_class)
        {
            return (
                bound.worker.clone().unwrap_or_else(|| self_worker.clone()),
                bound.class.clone(),
            );
        }
        let worker = if target_worker.is_empty() {
            self_worker.clone()
        } else {
            WorkerName(target_worker.to_string())
        };
        (worker, target_class.to_string())
    }
}

/// Specification for a deployed Worker (stateless edge handler + optional DO classes).
///
/// Binary artifacts (`wasm`/JS bundle and optional static `assets` manifest) live in the S3 CAS;
/// Raft stores ONLY their immutable `CasDigest` pointers so `ClusterState` stays tiny.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct WorkerSpec {
    pub name: WorkerName,
    /// Execution flavour (`wasm` = zero-import Elm-Wasm; `js` = bundled JS/TS `ObjectHost` worker).
    #[cfg_attr(feature = "serde", serde(default))]
    pub runtime: WorkerRuntime,
    /// SHA-256 CAS digest of the compiled `wasm32-unknown-unknown` module.
    /// Defaults to empty when deserializing pre-CAS legacy snapshots that embedded `wasm_bytes`.
    #[cfg_attr(feature = "serde", serde(default))]
    pub wasm_digest: CasDigest,
    /// Exact byte length of the Wasm module stored in CAS (for UI/CLI visibility).
    #[cfg_attr(feature = "serde", serde(default))]
    pub wasm_len: u64,
    /// Optional SHA-256 CAS digest of the Worker's static assets manifest JSON.
    #[cfg_attr(feature = "serde", serde(default))]
    pub assets_digest: Option<CasDigest>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub routes: Vec<WorkerRoute>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub do_classes: Vec<DoClassSpec>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub env: BTreeMap<String, String>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub secret_env: BTreeMap<String, SecretName>,
    /// Cluster secrets required to exist before this Worker deploy is accepted.
    #[cfg_attr(feature = "serde", serde(default))]
    pub required_secrets: Vec<SecretName>,
    #[cfg_attr(feature = "serde", serde(default))]
    pub databases: Vec<DbName>,
    /// Optional default Wasm fuel cap for stateless/request invocations (defaults to 10_000_000).
    #[cfg_attr(feature = "serde", serde(default))]
    pub max_fuel: Option<u64>,
    /// Optional default Wasm memory limit in MiB for stateless/request invocations (defaults to 32).
    #[cfg_attr(feature = "serde", serde(default))]
    pub max_memory_mb: Option<u32>,
    /// Optional default HTTP reply timeout in milliseconds for DO updates (defaults to 5_000).
    #[cfg_attr(feature = "serde", serde(default))]
    pub reply_timeout_ms: Option<u64>,
    /// Optional deny-by-default capability set enforced at deploy time and on every Wasm `Cmd`.
    #[cfg_attr(feature = "serde", serde(default))]
    pub capabilities: Option<Capabilities>,
    /// Logical-to-physical resource bindings resolved before capability checks at runtime.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "ResourceBindings::is_empty")
    )]
    #[cfg_attr(feature = "ts", specta(optional))]
    pub bindings: ResourceBindings,
    /// Optional logical application name grouping related services, workers, and jobs.
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub app: Option<String>,
    /// Optional environment/stage name within `app` (e.g. `"prod"`, `"staging"`, `"pr-42"`).
    #[cfg_attr(
        feature = "serde",
        serde(default, skip_serializing_if = "Option::is_none")
    )]
    pub environment: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct WorkerRevision {
    pub generation: u64,
    pub spec: WorkerSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct Worker {
    pub name: WorkerName,
    pub generation: u64,
    pub spec: WorkerSpec,
    pub history: Vec<WorkerRevision>,
    pub created_at_ms: u64,
}

/// Replicated topology entry for one range-sharded Durable Object storage shard (RF=3).
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DoShardSpec {
    pub id: ShardId,
    /// Inclusive lower bound of the 64-bit hash range owned by this shard.
    pub start_hash: u64,
    /// Inclusive upper bound of the 64-bit hash range owned by this shard.
    pub end_hash: u64,
    /// Balanced RF=3 replica nodes running this shard's Multi-Raft group + S3 PageServer.
    pub members: Vec<NodeId>,
}

impl DoShardSpec {
    pub fn contains_hash(&self, hash: u64) -> bool {
        hash >= self.start_hash && hash <= self.end_hash
    }
}
