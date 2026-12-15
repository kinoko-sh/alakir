//! Pure HTTP wire DTOs for the Alakir control-plane API and optional TypeScript schema export.
//!
//! Kept free of runtime I/O (`tokio`, `hyper`, `wasmtime`, `rustls`) so UI TypeScript generation
//! (`--features ts`) builds in seconds and Nix builds remain cached across daemon edits.

use std::collections::BTreeMap;

pub use alakir_core::alerts::{ActiveAlert, AlertEvent, AlertEventKind, AlertRule, AlertSeverity};
use alakir_core::capabilities::Capabilities;
use alakir_core::ci::{CiRunState, FuzzSuiteSpec, ImpureEffectSpec};
use alakir_core::diff::{Backend, ServiceEndpoint};
use alakir_core::do_shard::{ObjectKey, StepCommit};
pub use alakir_core::fuzz::FuzzReport;
use alakir_core::safekeeper::Lsn;
use alakir_core::state::ClusterState;
use alakir_core::streams::{StreamMode, StreamSpec};
use alakir_core::types::{
    AllocId, CasDigest, ConcurrencyPolicy, Database, DbName, DoClassSpec, DoShardSpec, Domain,
    JobSpec, JobStatus, NodeId, PgBranch, PgSpec, SecretName, ServiceName, ServiceSpec, ShardId,
    StreamName, WgIp, WorkerName, WorkerRoute, WorkerRuntime, WorkerSpec,
};
use alakir_sdk::{
    HttpRequest as SdkHttpRequest, HttpResponse as SdkHttpResponse, LogLevel as SdkLogLevel,
};
use serde::{Deserialize, Serialize};

// ── Core Cluster & Control Plane DTOs ─────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct VersionResponse {
    pub version: String,
    pub node_id: NodeId,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct RouteView {
    pub host: Domain,
    pub path_prefix: String,
    pub backends: Vec<Backend>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct StateResponse {
    pub node_id: NodeId,
    pub is_leader: bool,
    /// True when this node is Leader, has committed an entry in its current term (Ongaro §5.4.2/§8),
    /// and has applied all entries through `commit_index`.
    #[serde(default)]
    pub leader_ready: bool,
    pub leader_id: Option<NodeId>,
    pub term: u64,
    pub applied_index: u64,
    #[serde(default)]
    pub durable_applied_index: u64,
    #[serde(default)]
    pub voters: Vec<NodeId>,
    #[serde(default)]
    pub learners: Vec<NodeId>,
    pub state: ClusterState,
    pub routes: Vec<RouteView>,
    #[serde(default)]
    pub service_endpoints: BTreeMap<ServiceName, ServiceEndpoint>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct RollbackRequest {
    pub name: ServiceName,
    pub target_generation: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct SetSecretRequest {
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct UpsertCronRequest {
    pub schedule: String,
    pub job: JobSpec,
    #[serde(default)]
    pub concurrency: ConcurrencyPolicy,
    #[serde(default)]
    pub paused: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct KvCasRequest {
    #[serde(default)]
    pub expected_version: Option<u64>,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct LeaseAcquireRequest {
    pub name: String,
    pub holder: String,
    pub ttl_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct LeaseRenewRequest {
    pub name: String,
    pub holder: String,
    pub fence_token: u64,
    pub ttl_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct LeaseReleaseRequest {
    pub name: String,
    pub holder: String,
    pub fence_token: u64,
}

// ── Managed Postgres (Mini-Neon) DTOs ─────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct NeonBranchStatus {
    pub db: String,
    pub branch: String,
    pub parent: Option<String>,
    pub fork_lsn: Lsn,
    pub committed_lsn: Lsn,
    pub disk_consistent_lsn: Lsn,
    pub flushed_to_s3_lsn: Lsn,
    pub max_fence_token: u64,
    pub safekeeper_leader: Option<NodeId>,
    pub is_safekeeper_leader: bool,
    pub delta_layers: usize,
    pub image_layers: usize,
    pub buffered_wal: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DatabaseView {
    pub database: Database,
    pub vip: WgIp,
    pub port: u16,
    pub active_primary: Option<NodeId>,
    pub fence_token: u64,
    pub lease_expires_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DatabaseUrlResponse {
    pub name: DbName,
    pub url: String,
    pub vip: WgIp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct CreateBranchRequest {
    pub name: String,
    #[serde(default = "default_main_branch")]
    pub parent: String,
    #[serde(default)]
    pub fork_lsn: Option<u64>,
}

fn default_main_branch() -> String {
    "main".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct SqlQueryRequest {
    pub sql: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct QueryResult {
    pub columns: Vec<String>,
    #[serde(default)]
    pub col_oids: Vec<u32>,
    pub rows: Vec<Vec<Option<String>>>,
    pub command_tag: String,
    pub lsn: Lsn,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct PageFetchRequest {
    pub rel: u32,
    pub blkno: u32,
    #[serde(default)]
    pub lsn: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct PageFetchResponse {
    pub lsn: u64,
    pub page_b64: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct GcRequest {
    #[serde(default)]
    pub pitr_horizons: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct GcResponse {
    pub deleted_layers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct BranchView {
    pub meta: PgBranch,
    pub storage: Option<NeonBranchStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct LogsResponse {
    pub service: ServiceName,
    pub logs: BTreeMap<AllocId, String>,
}

// ── Host, Cgroup, Cache, Disk & S3 Cost DTOs ──────────────────────────────────

/// Live cgroup v2 + systemd resource counters for a running allocation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct UnitMetrics {
    pub pid: u32,
    pub memory_bytes: u64,
    pub memory_peak_bytes: u64,
    pub cpu_usage_ns: u64,
    pub tasks: u64,
    pub restarts: u32,
    pub started_at_ms: u64,
}

/// Live host-level OS resource counters (from `/proc` on Linux).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct HostMetrics {
    pub mem_total_bytes: u64,
    pub mem_used_bytes: u64,
    pub load_avg: [f64; 3],
    pub uptime_secs: u64,
    pub cpu_cores: u32,
    /// Host-wide CPU utilization percentage (`0.0..=100.0`) derived from `/proc/stat` deltas.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_usage_pct: Option<f64>,
}

/// Live usage and capacity snapshot for a single bounded LRU cache on a node.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct CacheUsage {
    pub used: u64,
    pub capacity: u64,
    pub usage_pct: f64,
    pub entries: usize,
    pub unit: String,
}

impl CacheUsage {
    pub fn new(used: u64, capacity: u64, entries: usize, unit: impl Into<String>) -> Self {
        let usage_pct = if capacity == 0 {
            0.0
        } else {
            ((used as f64 / capacity as f64) * 100.0 * 10.0).round() / 10.0
        };
        Self {
            used,
            capacity,
            usage_pct,
            entries,
            unit: unit.into(),
        }
    }
}

/// Aggregated cache usage across CAS disk LRU, Mini-Neon compute/PageServer, and DO shards.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct NodeCacheMetrics {
    pub cas_disk: CacheUsage,
    pub neon_page_cache: CacheUsage,
    pub neon_layer_cache: CacheUsage,
    pub do_layer_cache: CacheUsage,
}

/// Single category in a node's disk breakdown (e.g., `nix-store`, `nix-cache`, `cas`, `do-shards`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DiskCategory {
    pub id: String,
    pub label: String,
    pub path: String,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cap_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Cached per-node filesystem usage and per-subsystem disk breakdown (sampled off the hot path).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct NodeDiskMetrics {
    pub mount: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub avail_bytes: u64,
    pub usage_pct: f64,
    #[serde(default)]
    pub sampled_at_ms: u64,
    #[serde(default)]
    pub breakdown: Vec<DiskCategory>,
}

/// AWS S3 Standard pricing (USD): Class A (`PUT`/`LIST`), Class B (`GET`/`HEAD`), Storage.
pub const AWS_S3_PUT_LIST_PER_1K_USD: f64 = 0.005;
pub const AWS_S3_GET_HEAD_PER_1K_USD: f64 = 0.0004;
pub const AWS_S3_STORAGE_PER_GB_MONTH_USD: f64 = 0.023;
const SECONDS_PER_MONTH: f64 = 30.0 * 86_400.0;

/// Raw S3 operation & byte transfer counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct S3OpCounts {
    #[serde(default)]
    pub puts: u64,
    #[serde(default)]
    pub lists: u64,
    #[serde(default)]
    pub gets: u64,
    #[serde(default)]
    pub range_gets: u64,
    #[serde(default)]
    pub heads: u64,
    #[serde(default)]
    pub deletes: u64,
    #[serde(default)]
    pub bytes_put: u64,
    #[serde(default)]
    pub bytes_get: u64,
}

impl S3OpCounts {
    pub fn add_assign(&mut self, other: &Self) {
        self.puts = self.puts.saturating_add(other.puts);
        self.lists = self.lists.saturating_add(other.lists);
        self.gets = self.gets.saturating_add(other.gets);
        self.range_gets = self.range_gets.saturating_add(other.range_gets);
        self.heads = self.heads.saturating_add(other.heads);
        self.deletes = self.deletes.saturating_add(other.deletes);
        self.bytes_put = self.bytes_put.saturating_add(other.bytes_put);
        self.bytes_get = self.bytes_get.saturating_add(other.bytes_get);
    }

    pub fn class_a_ops(&self) -> u64 {
        self.puts.saturating_add(self.lists)
    }

    pub fn class_b_ops(&self) -> u64 {
        self.gets
            .saturating_add(self.range_gets)
            .saturating_add(self.heads)
    }

    /// Accumulated AWS S3 request cost in USD for these operation counts.
    pub fn request_cost_usd(&self) -> f64 {
        let a = (self.class_a_ops() as f64 / 1000.0) * AWS_S3_PUT_LIST_PER_1K_USD;
        let b = (self.class_b_ops() as f64 / 1000.0) * AWS_S3_GET_HEAD_PER_1K_USD;
        a + b
    }
}

/// AWS S3 pricing rates included alongside cost metrics so UIs and API consumers stay self-documenting.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct S3PricingRates {
    pub pricing_model: String,
    pub put_list_per_1k_usd: f64,
    pub get_head_per_1k_usd: f64,
    pub delete_per_1k_usd: f64,
    pub storage_per_gb_month_usd: f64,
}

impl Default for S3PricingRates {
    fn default() -> Self {
        Self {
            pricing_model: "aws-s3-standard".to_string(),
            put_list_per_1k_usd: AWS_S3_PUT_LIST_PER_1K_USD,
            get_head_per_1k_usd: AWS_S3_GET_HEAD_PER_1K_USD,
            delete_per_1k_usd: 0.0,
            storage_per_gb_month_usd: AWS_S3_STORAGE_PER_GB_MONTH_USD,
        }
    }
}

/// Live S3 operation & AWS S3 Standard cost breakdown for one node (or summed across a cluster).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct S3CostSnapshot {
    #[serde(default)]
    pub uptime_secs: u64,
    #[serde(default)]
    pub total: S3OpCounts,
    /// Per-subsystem breakdown (`do_shards`, `postgres`, `cas`, `other`).
    #[serde(default)]
    pub by_subsystem: BTreeMap<String, S3OpCounts>,
    /// Live known S3 storage bytes (DO packfiles led by this node + CAS).
    #[serde(default)]
    pub storage_bytes: u64,
    /// Accumulated AWS S3 request cost in USD since process start.
    #[serde(default)]
    pub request_cost_usd: f64,
    /// Projected 30-day AWS S3 request cost in USD at the observed run rate.
    #[serde(default)]
    pub projected_monthly_request_cost_usd: f64,
    /// Estimated monthly AWS S3 storage cost in USD (`storage_bytes / 1e9 * $0.023`).
    #[serde(default)]
    pub estimated_monthly_storage_cost_usd: f64,
    /// Combined projected monthly AWS S3 cost in USD (requests + storage).
    #[serde(default)]
    pub estimated_monthly_total_usd: f64,
    #[serde(default)]
    pub rates: S3PricingRates,
}

impl S3CostSnapshot {
    pub fn from_buckets(
        by_subsystem: BTreeMap<String, S3OpCounts>,
        storage_bytes: u64,
        uptime_secs: u64,
    ) -> Self {
        let mut total = S3OpCounts::default();
        for c in by_subsystem.values() {
            total.add_assign(c);
        }
        let request_cost_usd = total.request_cost_usd();
        let projected_monthly_request_cost_usd = if uptime_secs > 0 {
            request_cost_usd * (SECONDS_PER_MONTH / uptime_secs as f64)
        } else {
            0.0
        };
        let estimated_monthly_storage_cost_usd =
            (storage_bytes as f64 / 1_000_000_000.0) * AWS_S3_STORAGE_PER_GB_MONTH_USD;
        let estimated_monthly_total_usd =
            projected_monthly_request_cost_usd + estimated_monthly_storage_cost_usd;
        Self {
            uptime_secs,
            total,
            by_subsystem,
            storage_bytes,
            request_cost_usd,
            projected_monthly_request_cost_usd,
            estimated_monthly_storage_cost_usd,
            estimated_monthly_total_usd,
            rates: S3PricingRates::default(),
        }
    }

    /// Aggregate multiple nodes' `S3CostSnapshot`s into one cluster-wide AWS S3 cost view.
    pub fn merge_cluster<'a>(nodes: impl IntoIterator<Item = &'a S3CostSnapshot>) -> Self {
        let mut by_subsystem: BTreeMap<String, S3OpCounts> = BTreeMap::new();
        let mut total = S3OpCounts::default();
        let mut storage_bytes = 0u64;
        let mut max_uptime = 0u64;
        let mut request_cost_usd = 0.0;
        let mut projected_monthly_request_cost_usd = 0.0;
        for n in nodes {
            max_uptime = max_uptime.max(n.uptime_secs);
            storage_bytes = storage_bytes.saturating_add(n.storage_bytes);
            total.add_assign(&n.total);
            request_cost_usd += n.request_cost_usd;
            projected_monthly_request_cost_usd += n.projected_monthly_request_cost_usd;
            for (k, v) in &n.by_subsystem {
                by_subsystem.entry(k.clone()).or_default().add_assign(v);
            }
        }
        let estimated_monthly_storage_cost_usd =
            (storage_bytes as f64 / 1_000_000_000.0) * AWS_S3_STORAGE_PER_GB_MONTH_USD;
        Self {
            uptime_secs: max_uptime,
            total,
            by_subsystem,
            storage_bytes,
            request_cost_usd,
            projected_monthly_request_cost_usd,
            estimated_monthly_storage_cost_usd,
            estimated_monthly_total_usd: projected_monthly_request_cost_usd
                + estimated_monthly_storage_cost_usd,
            rates: S3PricingRates::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct MetricsResponse {
    pub node_id: NodeId,
    pub timestamp_ms: u64,
    pub host: HostMetrics,
    pub allocs: BTreeMap<AllocId, UnitMetrics>,
    #[serde(default)]
    pub caches: NodeCacheMetrics,
    #[serde(default)]
    pub s3_cost: S3CostSnapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk: Option<NodeDiskMetrics>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct ClusterS3CostResponse {
    pub timestamp_ms: u64,
    pub cluster_total: S3CostSnapshot,
    pub nodes: BTreeMap<NodeId, S3CostSnapshot>,
    #[serde(default)]
    pub node_disks: BTreeMap<NodeId, NodeDiskMetrics>,
}

/// Live operator alerts and recent transitions returned by `GET /v1/alerts`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct AlertsResponse {
    pub configured: bool,
    pub evaluated_at_ms: u64,
    pub active: Vec<ActiveAlert>,
    pub recent: Vec<AlertEvent>,
}

/// Response returned by `POST /v1/alerts/test`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct AlertTestResponse {
    pub sent: bool,
    pub message: String,
}

// ── Content-Addressable Store (CAS) API DTOs ──────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct CasPutResponse {
    pub digest: CasDigest,
    pub len: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct CasMissingRequest {
    pub digests: Vec<CasDigest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct CasMissingResponse {
    pub missing: Vec<CasDigest>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct CasGcRequest {
    #[serde(default)]
    pub grace_window_ms: Option<u64>,
}

// ── Workers & Durable Objects API DTOs ────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DeployWorkerRequest {
    pub name: WorkerName,
    #[serde(default)]
    pub runtime: WorkerRuntime,
    #[serde(default)]
    pub wasm_digest: Option<CasDigest>,
    #[serde(default)]
    pub wasm_len: Option<u64>,
    #[serde(default)]
    pub wasm_b64: Option<String>,
    #[serde(default)]
    pub assets_digest: Option<CasDigest>,
    #[serde(default)]
    pub routes: Vec<WorkerRoute>,
    #[serde(default)]
    pub do_classes: Vec<DoClassSpec>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub secret_env: BTreeMap<String, SecretName>,
    #[serde(default)]
    pub required_secrets: Vec<SecretName>,
    #[serde(default)]
    pub databases: Vec<DbName>,
    #[serde(default)]
    pub max_fuel: Option<u64>,
    #[serde(default)]
    pub max_memory_mb: Option<u32>,
    #[serde(default)]
    pub reply_timeout_ms: Option<u64>,
    #[serde(default)]
    pub capabilities: Option<Capabilities>,
    #[serde(
        default,
        skip_serializing_if = "alakir_core::types::ResourceBindings::is_empty"
    )]
    #[cfg_attr(feature = "ts", specta(optional))]
    pub bindings: alakir_core::types::ResourceBindings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct WorkerView {
    pub name: WorkerName,
    #[serde(default)]
    pub runtime: WorkerRuntime,
    pub generation: u64,
    pub wasm_digest: CasDigest,
    pub wasm_len: u64,
    #[serde(default)]
    pub assets_digest: Option<CasDigest>,
    pub routes: Vec<WorkerRoute>,
    pub do_classes: Vec<DoClassSpec>,
    #[serde(default)]
    pub max_fuel: Option<u64>,
    #[serde(default)]
    pub max_memory_mb: Option<u32>,
    #[serde(default)]
    pub reply_timeout_ms: Option<u64>,
    #[serde(default)]
    pub capabilities: Option<Capabilities>,
    #[serde(
        default,
        skip_serializing_if = "alakir_core::types::ResourceBindings::is_empty"
    )]
    #[cfg_attr(feature = "ts", specta(optional))]
    pub bindings: alakir_core::types::ResourceBindings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct WorkersListResponse {
    pub workers: Vec<WorkerView>,
    pub shards: Vec<DoShardSpec>,
}

/// Observability snapshot for one active object inside a shard (powers `GET /v1/do/shards`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DoObjectStatus {
    pub key: ObjectKey,
    pub owner: Option<NodeId>,
    pub fence_token: u64,
    pub lease_expires_at_ms: u64,
    pub committed_lsn: Lsn,
    pub flushed_to_s3_lsn: Lsn,
    pub inbox_len: usize,
    pub outbox_len: usize,
    pub alarms_len: usize,
}

/// Filter & pagination parameters for `GET /v1/do/objects`.
#[derive(Debug, Clone, Default)]
pub struct DoObjectQuery {
    pub worker: Option<String>,
    pub class: Option<String>,
    pub q: Option<String>,
    pub state: Option<String>,
    pub offset: usize,
    pub limit: usize,
}

/// One row returned by the paginated `GET /v1/do/objects` endpoint (active or hibernated on S3).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DoObjectListItem {
    pub shard_id: ShardId,
    pub key: ObjectKey,
    pub worker: String,
    pub class: String,
    pub id: String,
    pub owner: Option<NodeId>,
    pub committed_lsn: Lsn,
    pub flushed_to_s3_lsn: Lsn,
    pub inbox_len: usize,
    pub outbox_len: usize,
    pub alarms_len: usize,
    pub hibernated: bool,
}

/// Paginated response for `GET /v1/do/objects`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DoObjectsPage {
    pub total_all: usize,
    pub total: usize,
    pub active_count: usize,
    pub hibernated_count: usize,
    pub alarms_count: usize,
    pub classes: Vec<String>,
    pub offset: usize,
    pub limit: usize,
    pub items: Vec<DoObjectListItem>,
}

/// Observability snapshot for one storage shard (powers `GET /v1/do/shards` & Kinoko checks).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DoShardStatus {
    pub shard_id: ShardId,
    pub leader: Option<NodeId>,
    pub is_leader: bool,
    pub term: u64,
    pub next_fence_token: u64,
    pub active_objects: usize,
    #[serde(default)]
    pub hibernated_count: usize,
    pub cached_timelines: usize,
    pub cached_layers: usize,
    pub max_cached_layers: usize,
    pub buffered_wal: usize,
    #[serde(default)]
    pub packed_layers: usize,
    #[serde(default)]
    pub pack_files: usize,
    #[serde(default)]
    pub pack_bytes: u64,
    #[serde(default)]
    pub s3_manifest_gen: u64,
    pub objects: Vec<DoObjectStatus>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DoHttpCallRequest {
    pub request: SdkHttpRequest,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DoHttpCallResponse {
    pub lsn: u64,
    pub response: SdkHttpResponse,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DoCallRequest {
    #[serde(default)]
    pub from: Option<ObjectKey>,
    pub payload_b64: String,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DoCallResponse {
    pub lsn: u64,
    pub payload_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct WorkerLogEntryView {
    pub ts_ms: u64,
    pub worker: WorkerName,
    pub class: String,
    pub object_id: Option<String>,
    pub level: SdkLogLevel,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct WorkerLogsResponse {
    pub worker: WorkerName,
    pub entries: Vec<WorkerLogEntryView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DoViewResponse {
    pub lsn: u64,
    pub response: Option<SdkHttpResponse>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DoStateResponse {
    pub lsn: u64,
    pub state_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DoEnqueueRequest {
    pub key: ObjectKey,
    #[serde(default)]
    pub dedup: Option<(ObjectKey, u64)>,
    #[serde(default)]
    pub payload_b64: Option<String>,
    #[serde(default)]
    pub payload_cas: Option<CasDigest>,
    #[serde(default)]
    pub payload_len: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DoPutStateRequest {
    pub state_b64: String,
    #[serde(default)]
    pub expected_lsn: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DoForkRequest {
    pub dst_id: String,
    #[serde(default)]
    pub lsn: Option<u64>,
    #[serde(default)]
    pub override_state_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DoForkResponse {
    pub src: ObjectKey,
    pub dst: ObjectKey,
    pub src_lsn: u64,
    pub dst_lsn: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DoEvictResponse {
    pub key: ObjectKey,
    pub evicted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DoCompactResponse {
    pub shard_id: ShardId,
    pub flushed_objects: usize,
    pub compacted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoRawStepRequest {
    pub commit: StepCommit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct DoRawStepResponse {
    pub status: String,
    #[serde(default)]
    pub lsn: Option<u64>,
    #[serde(default)]
    pub current_token: Option<u64>,
    #[serde(default)]
    pub current_lsn: Option<u64>,
}

// ── Unified App Bundle Deploy & `alakir run` DTOs ─────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct CronDeploySpec {
    pub name: String,
    pub schedule: String,
    pub job: JobSpec,
    #[serde(default)]
    pub concurrency: ConcurrencyPolicy,
    #[serde(default)]
    pub paused: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct AppDeployRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    #[serde(default)]
    pub databases: Vec<PgSpec>,
    #[serde(default)]
    pub streams: Vec<StreamSpec>,
    #[serde(default)]
    pub auth_realms: Vec<alakir_core::auth::AuthRealmSpec>,
    #[serde(default)]
    pub services: Vec<ServiceSpec>,
    #[serde(default)]
    pub workers: Vec<WorkerSpec>,
    #[serde(default)]
    pub jobs: Vec<JobSpec>,
    #[serde(default)]
    pub crons: Vec<CronDeploySpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct AppDeployResponse {
    pub ok: bool,
    pub databases: usize,
    #[serde(default)]
    pub streams: usize,
    #[serde(default)]
    pub auth_realms: usize,
    pub services: usize,
    pub workers: usize,
    pub jobs: usize,
    pub crons: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct RunJobByNameRequest {
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

/// Compact batch lookup request for `POST /v1/jobs/status`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct JobStatusBatchRequest {
    #[serde(default)]
    pub ids: Vec<u64>,
}

/// Lightweight per-job status view returned by `POST /v1/jobs/status` & `GET /v1/jobs/<id>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct JobStatusEntry {
    pub id: u64,
    pub status: JobStatus,
    pub node_id: Option<NodeId>,
    pub attempts: u32,
    pub finished_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct JobStatusBatchResponse {
    pub next_job_id: u64,
    pub jobs: BTreeMap<u64, JobStatusEntry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct RunWorkloadRequest {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub input: Option<String>,
    #[serde(default)]
    pub input_b64: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub async_mode: bool,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct RunWorkloadResponse {
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub job_run_id: Option<u64>,
    #[serde(default)]
    pub worker: Option<String>,
    #[serde(default)]
    pub class: Option<String>,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub lsn: Option<u64>,
    #[serde(default)]
    pub output_utf8: Option<String>,
    #[serde(default)]
    pub output_b64: Option<String>,
}

// ── Alakir Streams API DTOs ───────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct StreamsListResponse {
    pub streams: Vec<StreamSpec>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct StreamAppendItem {
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub key_b64: Option<String>,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
    #[serde(default)]
    pub payload_utf8: Option<String>,
    #[serde(default)]
    pub payload_b64: Option<String>,
    #[serde(default)]
    pub ts_ns: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct StreamAppendRequest {
    #[serde(default)]
    pub partition: Option<u32>,
    #[serde(default)]
    pub records: Vec<StreamAppendItem>,
    #[serde(default)]
    pub key: Option<String>,
    #[serde(default)]
    pub key_b64: Option<String>,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
    #[serde(default)]
    pub payload_utf8: Option<String>,
    #[serde(default)]
    pub payload_b64: Option<String>,
    #[serde(default)]
    pub ts_ns: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct StreamAppendResponse {
    pub stream: StreamName,
    pub partition: u32,
    pub offsets: Vec<u64>,
    #[serde(default)]
    pub dropped: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct StreamRecordJson {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<u64>,
    pub partition: u32,
    pub offset: u64,
    pub ts_ns: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_b64: Option<String>,
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_utf8: Option<String>,
    pub payload_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct StreamReadResponse {
    pub stream: StreamName,
    pub mode: StreamMode,
    #[serde(default)]
    pub partition: Option<u32>,
    #[serde(default)]
    pub next_offset: Option<u64>,
    pub records: Vec<StreamRecordJson>,
    #[serde(default)]
    pub groups: BTreeMap<String, u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub partial: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ring_covered_since_ns: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct StreamGroupPollRequest {
    pub consumer_id: String,
    #[serde(default)]
    pub partition: Option<u32>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub lease_ttl_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct StreamGroupPollResponse {
    pub stream: StreamName,
    pub group: String,
    pub partition: u32,
    pub committed_offset: u64,
    pub next_offset: u64,
    pub records: Vec<StreamRecordJson>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct StreamGroupCommitRequest {
    pub partition: u32,
    pub next_offset: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct StreamGroupCommitResponse {
    pub stream: StreamName,
    pub group: String,
    pub partition: u32,
    pub committed_offset: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct StreamStatsResponse {
    pub stream: StreamName,
    pub mode: StreamMode,
    pub partitions: u32,
    pub local_ring_len: usize,
    pub local_next_offset: u64,
    pub dropped_records: u64,
}

// ── CI & Nix Binary Cache API DTOs ────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct StartCiRunRequest {
    pub repo: String,
    pub flake_ref: String,
    #[serde(default)]
    pub attrs: Vec<String>,
    #[serde(default)]
    pub effects: Vec<ImpureEffectSpec>,
    #[serde(default)]
    pub fuzz_suites: Vec<FuzzSuiteSpec>,
    #[serde(default)]
    pub git_rev: Option<String>,
    #[serde(default)]
    pub git_ref: Option<String>,
    #[serde(default)]
    pub trigger: Option<String>,
    #[serde(default)]
    pub installation_id: Option<u64>,
    #[serde(default)]
    pub no_cache: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct CiWebhookResponse {
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct InvalidateCiRunRequest {
    #[serde(default)]
    pub node_ids: Vec<String>,
    #[serde(default)]
    pub all: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct InvalidateCiRunResponse {
    pub invalidated_hashes: usize,
    pub run: CiRunState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct NixCacheMissingRequest {
    pub hashes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct NixCacheMissingResponse {
    pub missing: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct NixCacheInvalidateRequest {
    pub hashes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct NixCacheInvalidateResponse {
    pub invalidated: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct NixCachePubkeyResponse {
    pub key_name: String,
    pub public_key: String,
    pub cache_info: String,
}

// ── Telemetry (Logs & Distributed Traces) DTOs ────────────────────────────────

/// Causal link across asynchronous handoffs (`CastDo`, `SetAlarm`, Temporal activities).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct SpanLink {
    pub trace_id: String,
    pub span_id: String,
}

/// Unified distributed trace span stored in `_telemetry`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct TelemetrySpan {
    pub trace_id: String,
    pub span_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<SpanLink>,
    pub service: String,
    pub node_id: u64,
    pub kind: String,
    pub name: String,
    pub start_ns: u64,
    pub end_ns: u64,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub attrs: BTreeMap<String, serde_json::Value>,
}

/// Unified structured log entry stored in `_telemetry` (auto-correlated with active trace/span).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct TelemetryLog {
    pub ts_ns: u64,
    pub level: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span_id: Option<String>,
    pub service: String,
    pub node_id: u64,
    pub source: String,
    pub body: String,
    #[serde(default)]
    pub attrs: BTreeMap<String, serde_json::Value>,
}

/// Response for `GET /v1/telemetry/logs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct TelemetryLogsResponse {
    pub logs: Vec<TelemetryLog>,
}

/// Compact summary row returned by `GET /v1/telemetry/traces`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct TraceSummary {
    pub trace_id: String,
    pub root_name: String,
    pub root_service: String,
    pub start_ns: u64,
    pub end_ns: u64,
    pub duration_ms: f64,
    pub span_count: usize,
    pub has_error: bool,
    pub services: Vec<String>,
}

/// Response for `GET /v1/telemetry/traces`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct TelemetryTracesResponse {
    pub traces: Vec<TraceSummary>,
}

/// Full stitched waterfall + correlated logs returned by `GET /v1/telemetry/traces/<trace_id>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct TraceDetailResponse {
    pub trace_id: String,
    pub start_ns: u64,
    pub end_ns: u64,
    pub duration_ms: f64,
    pub spans: Vec<TelemetrySpan>,
    pub logs: Vec<TelemetryLog>,
}

// ── TypeScript Export (`--features ts`) ───────────────────────────────────────

// ── Ephemeral Sandbox Observability DTOs ──────────────────────────────────────

/// Live idle-reaped HTTP preview sandbox session on a node.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct SandboxSessionInfo {
    pub id: String,
    pub node_id: NodeId,
    pub alloc_id: AllocId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    pub port: u16,
    #[serde(default)]
    pub cmd: Vec<String>,
    pub started_at_ms: u64,
    pub last_used_ms: u64,
    pub idle_timeout_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db: Option<String>,
    #[serde(default)]
    pub egress: Vec<String>,
}

/// Recent completed one-shot ephemeral sandbox execution summary (bounded in-memory ring).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct SandboxExecSummary {
    pub id: String,
    pub node_id: NodeId,
    pub alloc_id: AllocId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default)]
    pub cmd: Vec<String>,
    pub exit_code: i32,
    pub timed_out: bool,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub layer_digest: Option<CasDigest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db: Option<String>,
    #[serde(default)]
    pub connects: Vec<String>,
    pub started_at_ms: u64,
    pub finished_at_ms: u64,
}

/// Per-node Ephemeral Sandbox pool, layer cache, live sessions, and recent exec history.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct NodeSandboxSnapshot {
    pub node_id: NodeId,
    pub linux_isolation: bool,
    pub node_max_concurrent: u32,
    pub active_execs: u32,
    pub layer_cache: CacheUsage,
    #[serde(default)]
    pub sessions: Vec<SandboxSessionInfo>,
    #[serde(default)]
    pub recent_execs: Vec<SandboxExecSummary>,
}

/// Cluster-wide Ephemeral Sandbox overview (`GET /v1/sandboxes`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct ClusterSandboxesResponse {
    pub timestamp_ms: u64,
    #[serde(default)]
    pub nodes: BTreeMap<NodeId, NodeSandboxSnapshot>,
    #[serde(default)]
    pub sessions: Vec<SandboxSessionInfo>,
    #[serde(default)]
    pub recent_execs: Vec<SandboxExecSummary>,
}

#[cfg(feature = "ts")]
pub mod ts_export {
    use std::borrow::Cow;

    use super::*;
    use alakir_core::ci::CiRepoState;
    use specta::datatype::{
        DataType, Fields, NamedReferenceType, Primitive, Reference, Struct, Tuple,
    };
    use specta::{Format, FormatError, Types};
    use specta_typescript::Typescript;

    /// Wraps `specta_serde::Format` and maps 64-bit / pointer-sized integers and finite floats
    /// to standard JSON `number` (`Primitive::u32`) since Alakir's HTTP API speaks JSON numbers.
    struct JsonNumberFormat;

    fn rewrite_dt(dt: &mut DataType) {
        match dt {
            DataType::Primitive(p) => match p {
                Primitive::i64
                | Primitive::u64
                | Primitive::isize
                | Primitive::usize
                | Primitive::f32
                | Primitive::f64 => *p = Primitive::u32,
                _ => {}
            },
            DataType::List(l) => rewrite_dt(&mut l.ty),
            DataType::Map(m) => {
                rewrite_dt(m.key_ty_mut());
                rewrite_dt(m.value_ty_mut());
            }
            DataType::Nullable(inner) => rewrite_dt(inner),
            DataType::Struct(Struct { fields, .. }) => rewrite_fields(fields),
            DataType::Enum(e) => {
                for (_, variant) in &mut e.variants {
                    rewrite_fields(&mut variant.fields);
                }
            }
            DataType::Tuple(Tuple { elements, .. }) => {
                for el in elements {
                    rewrite_dt(el);
                }
            }
            DataType::Intersection(parts) => {
                for p in parts {
                    rewrite_dt(p);
                }
            }
            DataType::Reference(Reference::Named(nr)) => match &mut nr.inner {
                NamedReferenceType::Inline { dt, .. } => rewrite_dt(dt),
                NamedReferenceType::Reference { generics, .. } => {
                    for (_, g) in generics {
                        rewrite_dt(g);
                    }
                }
                NamedReferenceType::Recursive(_) => {}
            },
            DataType::Reference(Reference::Opaque(_)) | DataType::Generic(_) => {}
        }
    }

    fn rewrite_fields(fields: &mut Fields) {
        match fields {
            Fields::Unit => {}
            Fields::Unnamed(u) => {
                for f in &mut u.fields {
                    if let Some(ty) = &mut f.ty {
                        rewrite_dt(ty);
                    }
                }
            }
            Fields::Named(n) => {
                for (_, f) in &mut n.fields {
                    if let Some(ty) = &mut f.ty {
                        rewrite_dt(ty);
                    }
                }
            }
        }
    }

    impl Format for JsonNumberFormat {
        fn map_types(&'_ self, types: &Types) -> Result<Cow<'_, Types>, FormatError> {
            let mut mapped = specta_serde::Format.map_types(types)?.into_owned();
            mapped.iter_mut(|ndt| {
                if let Some(ty) = &mut ndt.ty {
                    rewrite_dt(ty);
                }
            });
            Ok(Cow::Owned(mapped))
        }

        fn map_type(
            &'_ self,
            types: &Types,
            dt: &DataType,
        ) -> Result<Cow<'_, DataType>, FormatError> {
            let mut mapped = specta_serde::Format.map_type(types, dt)?.into_owned();
            rewrite_dt(&mut mapped);
            Ok(Cow::Owned(mapped))
        }
    }

    /// Build the `specta::Types` registry containing every HTTP API DTO and reachable core type.
    pub fn api_types() -> Types {
        Types::default()
            .register::<VersionResponse>()
            .register::<StateResponse>()
            .register::<RollbackRequest>()
            .register::<SetSecretRequest>()
            .register::<UpsertCronRequest>()
            .register::<KvCasRequest>()
            .register::<LeaseAcquireRequest>()
            .register::<LeaseRenewRequest>()
            .register::<LeaseReleaseRequest>()
            .register::<DatabaseView>()
            .register::<DatabaseUrlResponse>()
            .register::<CreateBranchRequest>()
            .register::<SqlQueryRequest>()
            .register::<QueryResult>()
            .register::<PageFetchRequest>()
            .register::<PageFetchResponse>()
            .register::<GcRequest>()
            .register::<GcResponse>()
            .register::<BranchView>()
            .register::<LogsResponse>()
            .register::<MetricsResponse>()
            .register::<ClusterS3CostResponse>()
            .register::<CasPutResponse>()
            .register::<CasMissingRequest>()
            .register::<CasMissingResponse>()
            .register::<CasGcRequest>()
            .register::<DeployWorkerRequest>()
            .register::<WorkerView>()
            .register::<WorkersListResponse>()
            .register::<DoObjectStatus>()
            .register::<DoObjectListItem>()
            .register::<DoObjectsPage>()
            .register::<DoShardStatus>()
            .register::<DoHttpCallRequest>()
            .register::<DoHttpCallResponse>()
            .register::<DoCallRequest>()
            .register::<DoCallResponse>()
            .register::<WorkerLogEntryView>()
            .register::<WorkerLogsResponse>()
            .register::<DoViewResponse>()
            .register::<DoStateResponse>()
            .register::<DoEnqueueRequest>()
            .register::<DoPutStateRequest>()
            .register::<DoForkRequest>()
            .register::<DoForkResponse>()
            .register::<DoEvictResponse>()
            .register::<DoCompactResponse>()
            .register::<DoRawStepResponse>()
            .register::<AppDeployRequest>()
            .register::<AppDeployResponse>()
            .register::<RunJobByNameRequest>()
            .register::<JobStatusBatchRequest>()
            .register::<JobStatusBatchResponse>()
            .register::<RunWorkloadRequest>()
            .register::<RunWorkloadResponse>()
            .register::<StreamsListResponse>()
            .register::<StreamAppendRequest>()
            .register::<StreamAppendResponse>()
            .register::<StreamRecordJson>()
            .register::<StreamReadResponse>()
            .register::<StreamGroupPollRequest>()
            .register::<StreamGroupPollResponse>()
            .register::<StreamGroupCommitRequest>()
            .register::<StreamGroupCommitResponse>()
            .register::<StreamStatsResponse>()
            .register::<StartCiRunRequest>()
            .register::<CiWebhookResponse>()
            .register::<InvalidateCiRunRequest>()
            .register::<InvalidateCiRunResponse>()
            .register::<CiRepoState>()
            .register::<CiRunState>()
            .register::<FuzzReport>()
            .register::<NixCacheMissingRequest>()
            .register::<NixCacheMissingResponse>()
            .register::<NixCacheInvalidateRequest>()
            .register::<NixCacheInvalidateResponse>()
            .register::<NixCachePubkeyResponse>()
            .register::<TelemetryLogsResponse>()
            .register::<TelemetryTracesResponse>()
            .register::<TraceDetailResponse>()
            .register::<NodeSandboxSnapshot>()
            .register::<ClusterSandboxesResponse>()
            .register::<AlertsResponse>()
            .register::<AlertTestResponse>()
            .register::<alakir_core::auth::AuthRealmSpec>()
            .register::<AuthUserView>()
            .register::<CreateAuthInviteRequest>()
            .register::<CreateAuthInviteResponse>()
            .register::<UpdateAuthUserRequest>()
    }

    /// Render every registered Alakir API DTO into one self-contained TypeScript module.
    pub fn export_ts_string() -> Result<String, specta_typescript::Error> {
        let exporter = Typescript::new()
            .header("// Auto-generated by `alakir-api` (`export_ts`) — do not edit manually.");
        exporter.export(&api_types(), JsonNumberFormat)
    }
}

// ── Edge Auth DTOs ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct AuthUserView {
    pub realm: String,
    pub id: String,
    pub email: String,
    pub roles: Vec<String>,
    pub disabled: bool,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct CreateAuthInviteRequest {
    pub email: String,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub host: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct CreateAuthInviteResponse {
    pub id: String,
    pub realm: String,
    pub email: String,
    pub roles: Vec<String>,
    pub token: String,
    pub url: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct UpdateAuthUserRequest {
    #[serde(default)]
    pub disabled: Option<bool>,
    #[serde(default)]
    pub roles: Option<Vec<String>>,
}

#[cfg(all(test, feature = "ts"))]
mod tests {
    use super::ts_export::export_ts_string;

    #[test]
    fn ts_export_contains_all_root_dtos_without_bigint() {
        let ts = export_ts_string().expect("specta TypeScript export should succeed");
        for expected in [
            "export type StateResponse",
            "export type MetricsResponse",
            "export type ClusterS3CostResponse",
            "export type DoShardStatus",
            "export type DoObjectsPage",
            "export type QueryResult",
            "export type TelemetryLogsResponse",
            "export type TraceDetailResponse",
            "export type StreamReadResponse",
            "export type CiRepoState",
            "export type CiRunState",
            "export type FuzzReport",
            "export type NixCachePubkeyResponse",
            "export type ClusterSandboxesResponse",
            "export type AlertsResponse",
            "export type AlertTestResponse",
        ] {
            assert!(
                ts.contains(expected),
                "expected generated TS to contain `{expected}`"
            );
        }
        assert!(
            !ts.contains("bigint"),
            "JSON wire numbers must export as `number`, never `bigint`"
        );
    }
}
