//! Layer 2B — Alakir Streams (`Local` best-effort + `Durable` WarpStream-style S3-batched engine).
//!
//! Both modes share:
//! - Immutable `ALST\x01` binary segments with 2 KiB key bloom + tag header indexes.
//! - Bounded local disk LRU cache for immutable segments.
//! - Unified read + SSE live-tail + retention GC engine.
//!
//! Write paths:
//! - [`StreamMode::Local`]: 1 partition per `node_id`, lock-free RAM ring → periodic S3 flush,
//!   zero Raft/Leases, survives consensus & S3 outages (powers `_telemetry`).
//! - [`StreamMode::Durable`]: `partitions` (default `1`), strictly at-least-once v1, Chubby Lease
//!   (`stream/<name>/<p>`) elects 1 batching writer + S3 `If-Match` / `If-None-Match` on
//!   `manifest.cbor` (zero Raft payload bytes, UpCloud/AWS/R2 compatible).

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use alakir_core::state::{ClusterState, Command};
use alakir_core::streams::{
    NewStreamRecord, PartitionManifest, StreamMode, StreamRecord, StreamSpec, TELEMETRY_STREAM,
    consumer_group_lease_name, decode_segment_filtered, encode_segment, route_partition,
    stream_lease_name,
};
use alakir_core::types::{Lease, NodeId, NodeStatus, StreamName};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use tokio::io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, Notify, broadcast, mpsc, oneshot, watch};

use crate::api::{
    ApiClient, StreamAppendItem, StreamAppendRequest, StreamAppendResponse,
    StreamGroupCommitRequest, StreamGroupCommitResponse, StreamGroupPollRequest,
    StreamGroupPollResponse, StreamReadResponse, StreamRecordJson, StreamStatsResponse,
    StreamsListResponse,
};
use crate::do_backend::{DoDaemonReq, percent_decode_segment};
use crate::http::{HttpRequest, HttpResponse};
use crate::pg_archive::{
    ArchiveTarget, PutCondOutcome, PutCondition, S3Credentials, delete_object, get_object,
    get_object_with_etag, list_objects, put_object, put_object_conditional,
};
use crate::wal::atomic_write_file;

/// Default local disk LRU cache ceiling for immutable `ALST\x01` segments (256 MiB).
pub const DEFAULT_STREAM_CACHE_BYTES: u64 = 256 * 1024 * 1024;
const DEFAULT_LOCAL_RING_RECORDS: usize = 8_192;
const DEFAULT_LOCAL_MAX_PENDING_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_LOCAL_FLUSH_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_LOCAL_FLUSH_MS: u64 = 30_000;
const DEFAULT_DURABLE_BATCH_MS: u64 = 25;
const DEFAULT_DURABLE_BATCH_MAX_RECORDS: usize = 128;
const DEFAULT_DURABLE_BATCH_MAX_BYTES: usize = 1024 * 1024;
const DEFAULT_WRITER_LEASE_TTL_MS: u64 = 10_000;
const DEFAULT_CG_LEASE_TTL_MS: u64 = 15_000;
const LIVE_BROADCAST_CAP: usize = 2_048;

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

fn utc_date_hour(ts_ms: u64) -> (String, String) {
    let secs = (ts_ms / 1000) as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400) as u64;
    let hh = rem / 3600;
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (format!("{y:04}{m:02}{d:02}"), format!("{hh:02}"))
}

fn parse_node_holder(holder: &str) -> Option<NodeId> {
    holder
        .strip_prefix("node-")
        .and_then(|s| s.parse::<u64>().ok())
        .map(NodeId)
}

fn record_approx_bytes(r: &StreamRecord) -> usize {
    64 + r.key.len()
        + r.payload.len()
        + r.tags
            .iter()
            .map(|(k, v)| k.len() + v.len() + 16)
            .sum::<usize>()
}

/// Snapshot of cluster streams, live peer API addresses, and active leases pushed by `DaemonCtx`.
#[derive(Debug, Clone)]
pub struct StreamClusterSnapshot {
    pub self_node_id: NodeId,
    pub ready: bool,
    pub api_token: Option<String>,
    pub streams: BTreeMap<StreamName, StreamSpec>,
    pub nodes: BTreeMap<NodeId, String>,
    pub leases: BTreeMap<String, Lease>,
}

impl StreamClusterSnapshot {
    pub fn from_cluster_state(
        self_node_id: NodeId,
        api_token: Option<String>,
        state: &ClusterState,
    ) -> Self {
        let mut streams = state.streams.clone();
        streams
            .entry(StreamName(TELEMETRY_STREAM.to_string()))
            .or_insert_with(StreamSpec::telemetry);
        let nodes = state
            .nodes
            .values()
            .filter(|n| n.status != NodeStatus::Down)
            .filter_map(|n| n.labels.get("_api_addr").cloned().map(|addr| (n.id, addr)))
            .collect();
        Self {
            self_node_id,
            ready: !state.nodes.is_empty(),
            api_token,
            streams,
            nodes,
            leases: state.leases.clone(),
        }
    }
}

/// Bounded local disk LRU cache for immutable `ALST\x01` S3 segments.
struct SegmentCache {
    cache_dir: PathBuf,
    max_bytes: u64,
    lru: StdMutex<SegmentLru>,
}

#[derive(Default)]
struct SegmentLru {
    tick: u64,
    total_bytes: u64,
    entries: BTreeMap<String, (u64, u64)>,
}

impl SegmentCache {
    fn new(cache_dir: PathBuf, max_bytes: u64) -> Self {
        let _ = fs::create_dir_all(&cache_dir);
        let mut lru = SegmentLru::default();
        if let Ok(rd) = fs::read_dir(&cache_dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_file()
                    && p.extension().and_then(|s| s.to_str()) != Some("tmp")
                    && let Some(name) = p.file_name().and_then(|s| s.to_str())
                    && let Ok(meta) = entry.metadata()
                {
                    let len = meta.len();
                    lru.tick += 1;
                    lru.total_bytes = lru.total_bytes.saturating_add(len);
                    lru.entries.insert(name.to_string(), (len, lru.tick));
                }
            }
        }
        Self {
            cache_dir,
            max_bytes,
            lru: StdMutex::new(lru),
        }
    }

    fn cache_file_name(s3_key: &str) -> String {
        s3_key.replace('/', "__")
    }

    fn get(&self, s3_key: &str) -> Option<Vec<u8>> {
        let fname = Self::cache_file_name(s3_key);
        let path = self.cache_dir.join(&fname);
        let bytes = fs::read(&path).ok()?;
        let mut lru = self.lru.lock().unwrap();
        lru.tick += 1;
        let tick = lru.tick;
        let len = bytes.len() as u64;
        if let Some(entry) = lru.entries.get_mut(&fname) {
            entry.1 = tick;
        } else {
            lru.total_bytes = lru.total_bytes.saturating_add(len);
            lru.entries.insert(fname, (len, tick));
        }
        Some(bytes)
    }

    fn put(&self, s3_key: &str, bytes: &[u8]) {
        let fname = Self::cache_file_name(s3_key);
        if atomic_write_file(&self.cache_dir, &fname, bytes).is_err() {
            return;
        }
        let len = bytes.len() as u64;
        let mut lru = self.lru.lock().unwrap();
        lru.tick += 1;
        let tick = lru.tick;
        if let Some((old_len, old_tick)) = lru.entries.get_mut(&fname) {
            let prev = *old_len;
            *old_len = len;
            *old_tick = tick;
            lru.total_bytes = lru.total_bytes.saturating_sub(prev).saturating_add(len);
        } else {
            lru.total_bytes = lru.total_bytes.saturating_add(len);
            lru.entries.insert(fname.clone(), (len, tick));
        }
        while lru.total_bytes > self.max_bytes && lru.entries.len() > 1 {
            let victim = lru
                .entries
                .iter()
                .filter(|(k, _)| k.as_str() != fname.as_str())
                .min_by_key(|(_, (_, t))| *t)
                .map(|(k, _)| k.clone());
            let Some(v) = victim else { break };
            if let Some((vlen, _)) = lru.entries.remove(&v) {
                lru.total_bytes = lru.total_bytes.saturating_sub(vlen);
                let _ = fs::remove_file(self.cache_dir.join(&v));
            }
        }
    }

    fn remove(&self, s3_key: &str) {
        let fname = Self::cache_file_name(s3_key);
        let mut lru = self.lru.lock().unwrap();
        if let Some((vlen, _)) = lru.entries.remove(&fname) {
            lru.total_bytes = lru.total_bytes.saturating_sub(vlen);
        }
        let _ = fs::remove_file(self.cache_dir.join(&fname));
    }
}

struct LocalPartitionInner {
    next_offset: u64,
    ring: VecDeque<StreamRecord>,
    pending: Vec<StreamRecord>,
    pending_bytes: usize,
}

struct LocalPartition {
    inner: StdMutex<LocalPartitionInner>,
    flush_lock: tokio::sync::Mutex<()>,
    dropped_records: AtomicU64,
    live_tx: broadcast::Sender<StreamRecord>,
    flush_notify: Notify,
    max_pending_bytes: usize,
    flush_bytes: usize,
    started_at_ns: u64,
}

impl LocalPartition {
    fn new(max_pending_bytes: usize, flush_bytes: usize) -> Self {
        let (live_tx, _) = broadcast::channel(LIVE_BROADCAST_CAP);
        // Anchor local offsets to `(epoch_ms << 12)` (53-bit JS-safe, 4096 rec/ms = 4M rec/s)
        // so a restarted node never collides with its pre-crash S3 segments and stays monotonic!
        let initial_offset = (now_ms() & 0x0fff_ffff_ffff) << 12;
        Self {
            inner: StdMutex::new(LocalPartitionInner {
                next_offset: initial_offset,
                ring: VecDeque::with_capacity(256),
                pending: Vec::new(),
                pending_bytes: 0,
            }),
            flush_lock: tokio::sync::Mutex::new(()),
            dropped_records: AtomicU64::new(0),
            live_tx,
            flush_notify: Notify::new(),
            max_pending_bytes,
            flush_bytes,
            started_at_ns: now_ns(),
        }
    }

    /// Lock-free / non-blocking best-effort append. Never blocks on S3 or Raft; drops + counts on flood.
    fn append_nonblocking(&self, rec: NewStreamRecord) -> Option<u64> {
        let mut guard = match self.inner.try_lock() {
            Ok(g) => g,
            Err(_) => {
                // Brief contention: fall back to blocking mutex (always microseconds, no I/O under lock).
                self.inner.lock().unwrap()
            }
        };
        let offset = guard.next_offset;
        let sr = StreamRecord {
            offset,
            ts_ns: rec.ts_ns,
            key: rec.key,
            tags: rec.tags,
            payload: rec.payload,
        };
        let approx = record_approx_bytes(&sr);
        if guard.pending_bytes.saturating_add(approx) > self.max_pending_bytes {
            self.dropped_records.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        guard.next_offset = offset + 1;
        if guard.ring.len() >= DEFAULT_LOCAL_RING_RECORDS {
            guard.ring.pop_front();
        }
        guard.ring.push_back(sr.clone());
        guard.pending.push(sr.clone());
        guard.pending_bytes = guard.pending_bytes.saturating_add(approx);
        let should_flush = guard.pending_bytes >= self.flush_bytes;
        drop(guard);
        let _ = self.live_tx.send(sr);
        if should_flush {
            self.flush_notify.notify_one();
        }
        Some(offset)
    }

    fn drain_pending(&self) -> (Vec<StreamRecord>, usize) {
        let mut guard = self.inner.lock().unwrap();
        let drained = std::mem::take(&mut guard.pending);
        let bytes = std::mem::replace(&mut guard.pending_bytes, 0);
        (drained, bytes)
    }

    fn restore_pending_on_failure(&self, mut failed: Vec<StreamRecord>) {
        if failed.is_empty() {
            return;
        }
        let mut guard = self.inner.lock().unwrap();
        let current = std::mem::take(&mut guard.pending);
        failed.extend(current);
        let mut total = failed.iter().map(record_approx_bytes).sum::<usize>();
        let mut dropped = 0u64;
        let mut start = 0usize;
        while total > self.max_pending_bytes && start < failed.len() {
            total = total.saturating_sub(record_approx_bytes(&failed[start]));
            start += 1;
            dropped += 1;
        }
        if start > 0 {
            failed.drain(..start);
            self.dropped_records.fetch_add(dropped, Ordering::Relaxed);
        }
        guard.pending = failed;
        guard.pending_bytes = total;
    }

    fn snapshot_ring(&self) -> (Vec<StreamRecord>, u64, u64) {
        let guard = self.inner.lock().unwrap();
        let covered_since_ns = if guard.ring.len() < DEFAULT_LOCAL_RING_RECORDS {
            self.started_at_ns
        } else {
            guard
                .ring
                .front()
                .map(|r| r.ts_ns)
                .unwrap_or(self.started_at_ns)
        };
        (
            guard.ring.iter().cloned().collect(),
            guard.next_offset,
            covered_since_ns,
        )
    }

    fn stats(&self) -> (usize, u64, u64) {
        let guard = self.inner.lock().unwrap();
        (
            guard.ring.len(),
            guard.next_offset,
            self.dropped_records.load(Ordering::Relaxed),
        )
    }
}

struct PendingAppend {
    records: Vec<NewStreamRecord>,
    reply: oneshot::Sender<Result<Vec<u64>, String>>,
}

struct PendingGroupCommit {
    group: String,
    next_offset: u64,
    reply: oneshot::Sender<Result<u64, String>>,
}

struct WriterLeaseState {
    fence_token: u64,
    acquired_mono: Instant,
    ttl_ms: u64,
    margin_ms: u64,
}

impl WriterLeaseState {
    fn is_valid(&self) -> bool {
        let safe_ms = self.ttl_ms.saturating_sub(self.margin_ms);
        self.acquired_mono.elapsed() < Duration::from_millis(safe_ms)
    }

    fn needs_renew(&self) -> bool {
        self.acquired_mono.elapsed() >= Duration::from_millis(self.ttl_ms / 2)
    }
}

struct DurablePartitionState {
    lease: Option<WriterLeaseState>,
    manifest: Option<(PartitionManifest, Option<String>)>,
}

struct DurablePartitionWriter {
    stream: StreamName,
    partition: u32,
    pending_appends: StdMutex<Vec<PendingAppend>>,
    pending_commits: StdMutex<Vec<PendingGroupCommit>>,
    flush_lock: AsyncMutex<DurablePartitionState>,
    notify: Notify,
}

impl DurablePartitionWriter {
    fn new(stream: StreamName, partition: u32) -> Self {
        Self {
            stream,
            partition,
            pending_appends: StdMutex::new(Vec::new()),
            pending_commits: StdMutex::new(Vec::new()),
            flush_lock: AsyncMutex::new(DurablePartitionState {
                lease: None,
                manifest: None,
            }),
            notify: Notify::new(),
        }
    }
}

/// Core runtime engine for both `Local` and `Durable` Alakir Streams.
pub struct StreamEngine {
    target: ArchiveTarget,
    cache: SegmentCache,
    state_rx: watch::Receiver<Arc<StreamClusterSnapshot>>,
    control_tx: mpsc::Sender<DoDaemonReq>,
    local_streams: StdMutex<BTreeMap<StreamName, Arc<LocalPartition>>>,
    durable_writers: StdMutex<BTreeMap<(StreamName, u32), Arc<DurablePartitionWriter>>>,
    durable_live: StdMutex<BTreeMap<(StreamName, u32), broadcast::Sender<StreamRecord>>>,
    local_flush_ms: u64,
    local_max_pending_bytes: usize,
    durable_batch_ms: u64,
    writer_lease_ttl_ms: u64,
}

impl StreamEngine {
    pub fn new(
        target: ArchiveTarget,
        cache_dir: PathBuf,
        max_cache_bytes: u64,
        state_rx: watch::Receiver<Arc<StreamClusterSnapshot>>,
        control_tx: mpsc::Sender<DoDaemonReq>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Arc<Self> {
        let local_flush_ms = std::env::var("ALAKIR_STREAMS_LOCAL_FLUSH_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(DEFAULT_LOCAL_FLUSH_MS);
        let local_max_pending_bytes = std::env::var("ALAKIR_STREAMS_LOCAL_MAX_PENDING_BYTES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(DEFAULT_LOCAL_MAX_PENDING_BYTES);
        let durable_batch_ms = std::env::var("ALAKIR_STREAMS_BATCH_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(DEFAULT_DURABLE_BATCH_MS);
        let writer_lease_ttl_ms = std::env::var("ALAKIR_STREAMS_LEASE_TTL_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(DEFAULT_WRITER_LEASE_TTL_MS);

        let engine = Arc::new(Self {
            target,
            cache: SegmentCache::new(cache_dir, max_cache_bytes),
            state_rx,
            control_tx,
            local_streams: StdMutex::new(BTreeMap::new()),
            durable_writers: StdMutex::new(BTreeMap::new()),
            durable_live: StdMutex::new(BTreeMap::new()),
            local_flush_ms,
            local_max_pending_bytes,
            durable_batch_ms,
            writer_lease_ttl_ms,
        });

        // Ensure built-in `_telemetry` local partition is ready immediately (even before Raft settles).
        let _ = engine.get_or_create_local(&StreamName(TELEMETRY_STREAM.to_string()));

        // Background Local flush & retention loop.
        {
            let eng = engine.clone();
            let mut sd = shutdown_rx.clone();
            tokio::spawn(async move {
                let mut tick =
                    tokio::time::interval(Duration::from_millis(eng.local_flush_ms.max(50)));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    tokio::select! {
                        _ = sd.changed() => {
                            let _ = eng.flush_all_local().await;
                            break;
                        }
                        _ = tick.tick() => {
                            let _ = eng.flush_all_local().await;
                            eng.run_local_retention_gc().await;
                        }
                    }
                }
            });
        }

        engine
    }

    pub fn default_target(data_dir: &Path) -> ArchiveTarget {
        if let Ok(uri) = std::env::var("ALAKIR_STREAMS_S3_TARGET")
            && !uri.is_empty()
        {
            return archive_target_from_env(
                uri,
                "ALAKIR_STREAMS_S3_ENDPOINT",
                "ALAKIR_STREAMS_S3_REGION",
            );
        }
        if let Ok(uri) = std::env::var("ALAKIR_CAS_S3_TARGET")
            && !uri.is_empty()
        {
            return archive_target_from_env(uri, "ALAKIR_CAS_S3_ENDPOINT", "ALAKIR_CAS_S3_REGION");
        }
        if let Ok(uri) = std::env::var("ALAKIR_DO_S3_TARGET")
            && !uri.is_empty()
        {
            return archive_target_from_env(uri, "ALAKIR_DO_S3_ENDPOINT", "ALAKIR_DO_S3_REGION");
        }
        ArchiveTarget::file(data_dir.join("streams-s3"))
    }

    pub fn default_max_cache_bytes() -> u64 {
        std::env::var("ALAKIR_STREAMS_CACHE_BYTES")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(DEFAULT_STREAM_CACHE_BYTES)
    }

    pub fn snapshot(&self) -> Arc<StreamClusterSnapshot> {
        self.state_rx.borrow().clone()
    }

    pub fn stream_spec(&self, name: &StreamName) -> Option<StreamSpec> {
        if name.0 == TELEMETRY_STREAM {
            return Some(
                self.snapshot()
                    .streams
                    .get(name)
                    .cloned()
                    .unwrap_or_else(StreamSpec::telemetry),
            );
        }
        self.snapshot().streams.get(name).cloned()
    }

    fn resolve_stream_spec(&self, name: &StreamName) -> Result<StreamSpec, (u16, String)> {
        if let Some(spec) = self.stream_spec(name) {
            return Ok(spec);
        }
        if !self.snapshot().ready {
            return Err((
                503,
                format!(
                    "node catching up with cluster state for stream '{}'",
                    name.0
                ),
            ));
        }
        Err((404, format!("unknown stream '{}'", name.0)))
    }

    pub fn list_streams(&self) -> Vec<StreamSpec> {
        self.snapshot().streams.values().cloned().collect()
    }

    fn get_or_create_local(&self, name: &StreamName) -> Arc<LocalPartition> {
        let mut guard = self.local_streams.lock().unwrap();
        guard
            .entry(name.clone())
            .or_insert_with(|| {
                Arc::new(LocalPartition::new(
                    self.local_max_pending_bytes,
                    DEFAULT_LOCAL_FLUSH_BYTES.min(self.local_max_pending_bytes),
                ))
            })
            .clone()
    }

    fn durable_live_tx(
        &self,
        stream: &StreamName,
        partition: u32,
    ) -> broadcast::Sender<StreamRecord> {
        let mut guard = self.durable_live.lock().unwrap();
        guard
            .entry((stream.clone(), partition))
            .or_insert_with(|| broadcast::channel(LIVE_BROADCAST_CAP).0)
            .clone()
    }

    fn get_or_spawn_durable_writer(
        self: &Arc<Self>,
        stream: &StreamName,
        partition: u32,
    ) -> Arc<DurablePartitionWriter> {
        let mut guard = self.durable_writers.lock().unwrap();
        let key = (stream.clone(), partition);
        if let Some(w) = guard.get(&key) {
            return w.clone();
        }
        let writer = Arc::new(DurablePartitionWriter::new(stream.clone(), partition));
        guard.insert(key, writer.clone());
        drop(guard);

        let eng = self.clone();
        let w = writer.clone();
        tokio::spawn(async move {
            eng.durable_writer_loop(w).await;
        });
        writer
    }

    /// Non-blocking `Local` stream append (used by `_telemetry` hot paths & daemon tracing layer).
    pub fn append_local_nonblocking(
        &self,
        stream: &StreamName,
        rec: NewStreamRecord,
    ) -> Option<u64> {
        let lp = self.get_or_create_local(stream);
        lp.append_nonblocking(rec)
    }

    /// Unified append entry point for both `Local` and `Durable` streams.
    pub async fn append(
        self: &Arc<Self>,
        stream: &StreamName,
        explicit_partition: Option<u32>,
        records: Vec<NewStreamRecord>,
        forwarded: bool,
    ) -> Result<StreamAppendResponse, (u16, String)> {
        if records.is_empty() {
            return Err((400, "append requires at least one record".to_string()));
        }
        let spec = self.resolve_stream_spec(stream)?;

        match spec.mode {
            StreamMode::Local => {
                let snap = self.snapshot();
                let lp = self.get_or_create_local(stream);
                let mut offsets = Vec::with_capacity(records.len());
                let mut dropped = 0u64;
                for rec in records {
                    if let Some(off) = lp.append_nonblocking(rec) {
                        offsets.push(off);
                    } else {
                        dropped += 1;
                    }
                }
                Ok(StreamAppendResponse {
                    stream: stream.clone(),
                    partition: snap.self_node_id.0 as u32,
                    offsets,
                    dropped,
                })
            }
            StreamMode::Durable => {
                let partition = match explicit_partition {
                    Some(p) if p < spec.partitions => p,
                    Some(p) => {
                        return Err((
                            400,
                            format!("partition {p} out of range 0..{}", spec.partitions),
                        ));
                    }
                    None => route_partition(&records[0].key, spec.partitions),
                };

                // Try forwarding if a peer holds the lease, otherwise commit locally; on 409
                // lease-conflict (follower Raft snapshot lagged by a few ms), wait briefly for the
                // lease entry to replicate and forward to the owner!
                let mut rx_state = self.state_rx.clone();
                let mut last_err = String::new();
                for attempt in 0..4u8 {
                    if !forwarded
                        && let Some(owner_addr) = self.durable_peer_owner_addr(stream, partition)
                    {
                        let snap = self.snapshot();
                        let req_body = StreamAppendRequest {
                            partition: Some(partition),
                            records: records.iter().map(new_record_to_item).collect(),
                            ..Default::default()
                        };
                        let client = ApiClient::new(owner_addr).with_token(snap.api_token.clone());
                        let path = format!(
                            "/v1/streams/{}/append?partition={partition}&forwarded=1",
                            stream.0
                        );
                        if let Ok(Ok(resp)) = tokio::time::timeout(
                            Duration::from_secs(3),
                            client.post::<StreamAppendRequest, StreamAppendResponse>(
                                &path, &req_body,
                            ),
                        )
                        .await
                        {
                            return Ok(resp);
                        }
                    }

                    let writer = self.get_or_spawn_durable_writer(stream, partition);
                    let (tx, rx) = oneshot::channel();
                    {
                        let mut q = writer.pending_appends.lock().unwrap();
                        q.push(PendingAppend {
                            records: records.clone(),
                            reply: tx,
                        });
                    }
                    writer.notify.notify_one();
                    match tokio::time::timeout(Duration::from_secs(15), rx).await {
                        Ok(Ok(Ok(offsets))) => {
                            return Ok(StreamAppendResponse {
                                stream: stream.clone(),
                                partition,
                                offsets,
                                dropped: 0,
                            });
                        }
                        Ok(Ok(Err(e))) if !forwarded && attempt < 3 && e.contains("HTTP 409") => {
                            last_err = e;
                            let _ =
                                tokio::time::timeout(Duration::from_millis(80), rx_state.changed())
                                    .await;
                        }
                        Ok(Ok(Err(e))) => return Err((503, e)),
                        Ok(Err(_)) => return Err((503, "partition writer cancelled".to_string())),
                        Err(_) => return Err((504, "durable stream append timed out".to_string())),
                    }
                }
                Err((503, last_err))
            }
        }
    }

    /// Monotonically commit a consumer group offset on a `Durable` stream partition.
    pub async fn commit_group_offset(
        self: &Arc<Self>,
        stream: &StreamName,
        group: &str,
        partition: u32,
        next_offset: u64,
        forwarded: bool,
    ) -> Result<StreamGroupCommitResponse, (u16, String)> {
        let spec = self.resolve_stream_spec(stream)?;
        if spec.mode != StreamMode::Durable {
            return Err((
                400,
                format!(
                    "stream '{}' is Local and does not support consumer groups",
                    stream.0
                ),
            ));
        }
        if partition >= spec.partitions {
            return Err((
                400,
                format!("partition {partition} out of range 0..{}", spec.partitions),
            ));
        }
        let mut rx_state = self.state_rx.clone();
        let mut last_err = String::new();
        for attempt in 0..4u8 {
            if !forwarded && let Some(owner_addr) = self.durable_peer_owner_addr(stream, partition)
            {
                let snap = self.snapshot();
                let client = ApiClient::new(owner_addr).with_token(snap.api_token.clone());
                let path = format!(
                    "/v1/streams/{}/groups/{}/commit?forwarded=1",
                    crate::http::percent_encode_component(&stream.0),
                    crate::http::percent_encode_component(group),
                );
                let body = StreamGroupCommitRequest {
                    partition,
                    next_offset,
                };
                if let Ok(Ok(resp)) = tokio::time::timeout(
                    Duration::from_secs(3),
                    client
                        .post::<StreamGroupCommitRequest, StreamGroupCommitResponse>(&path, &body),
                )
                .await
                {
                    return Ok(resp);
                }
            }

            let writer = self.get_or_spawn_durable_writer(stream, partition);
            let (tx, rx) = oneshot::channel();
            {
                let mut q = writer.pending_commits.lock().unwrap();
                q.push(PendingGroupCommit {
                    group: group.to_string(),
                    next_offset,
                    reply: tx,
                });
            }
            writer.notify.notify_one();
            match tokio::time::timeout(Duration::from_secs(15), rx).await {
                Ok(Ok(Ok(committed_offset))) => {
                    return Ok(StreamGroupCommitResponse {
                        stream: stream.clone(),
                        group: group.to_string(),
                        partition,
                        committed_offset,
                    });
                }
                Ok(Ok(Err(e))) if !forwarded && attempt < 3 && e.contains("HTTP 409") => {
                    last_err = e;
                    let _ =
                        tokio::time::timeout(Duration::from_millis(80), rx_state.changed()).await;
                }
                Ok(Ok(Err(e))) => return Err((409, e)),
                Ok(Err(_)) => return Err((503, "partition writer cancelled".to_string())),
                Err(_) => return Err((504, "consumer group commit timed out".to_string())),
            }
        }
        Err((503, last_err))
    }

    /// Poll records for a consumer group, claiming a partition via Chubby Lease when `partition` is `None`.
    pub async fn poll_group(
        self: &Arc<Self>,
        stream: &StreamName,
        group: &str,
        req: StreamGroupPollRequest,
    ) -> Result<StreamGroupPollResponse, (u16, String)> {
        let spec = self.resolve_stream_spec(stream)?;
        if spec.mode != StreamMode::Durable {
            return Err((
                400,
                format!(
                    "stream '{}' is Local and does not support consumer groups",
                    stream.0
                ),
            ));
        }
        if req.consumer_id.is_empty() {
            return Err((400, "consumer_id must not be empty".to_string()));
        }
        let ttl_ms = req
            .lease_ttl_ms
            .unwrap_or(DEFAULT_CG_LEASE_TTL_MS)
            .clamp(1_000, 120_000);
        let partition = match req.partition {
            Some(p) if p < spec.partitions => p,
            Some(p) => {
                return Err((
                    400,
                    format!("partition {p} out of range 0..{}", spec.partitions),
                ));
            }
            None => {
                self.claim_consumer_group_partition(
                    stream,
                    group,
                    &req.consumer_id,
                    spec.partitions,
                    ttl_ms,
                )
                .await?
            }
        };

        let (manifest, _) = self
            .load_durable_manifest(stream, partition)
            .await
            .map_err(|e| (503, format!("load manifest: {e}")))?;
        let committed_offset = manifest.groups.get(group).copied().unwrap_or(0);
        let limit = req.limit.unwrap_or(100).clamp(1, 5_000);
        let records = self
            .read_durable_from_manifest(
                &manifest,
                partition,
                committed_offset,
                None,
                None,
                None,
                &BTreeMap::new(),
                limit,
            )
            .await
            .map_err(|e| (503, format!("read segments: {e}")))?;

        Ok(StreamGroupPollResponse {
            stream: stream.clone(),
            group: group.to_string(),
            partition,
            committed_offset,
            next_offset: manifest.next_offset,
            records,
        })
    }

    async fn claim_consumer_group_partition(
        &self,
        stream: &StreamName,
        group: &str,
        consumer_id: &str,
        partitions: u32,
        ttl_ms: u64,
    ) -> Result<u32, (u16, String)> {
        let snap = self.snapshot();
        let now = now_ms();
        // Prefer a partition already held by this consumer_id, then unclaimed/expired ones.
        let mut order: Vec<u32> = Vec::with_capacity(partitions as usize);
        for p in 0..partitions {
            let lname = consumer_group_lease_name(stream, group, p);
            if snap
                .leases
                .get(&lname)
                .is_some_and(|l| l.holder == consumer_id && l.expires_at_ms > now)
            {
                order.push(p);
            }
        }
        for p in 0..partitions {
            if !order.contains(&p) {
                order.push(p);
            }
        }
        for p in order {
            let lname = consumer_group_lease_name(stream, group, p);
            if let Some(existing) = snap.leases.get(&lname)
                && existing.holder == consumer_id
                && existing.expires_at_ms > now
                && self
                    .renew_lease(&lname, consumer_id, existing.fence_token, ttl_ms)
                    .await
                    .is_ok()
            {
                return Ok(p);
            }
            if self
                .acquire_lease(&lname, consumer_id, ttl_ms)
                .await
                .is_ok()
            {
                return Ok(p);
            }
        }
        Err((
            409,
            format!(
                "all {} partitions of stream '{}' are currently leased in group '{group}'",
                partitions, stream.0
            ),
        ))
    }

    /// Read records from either a `Durable` or `Local` stream.
    #[allow(clippy::too_many_arguments)]
    pub async fn read(
        self: &Arc<Self>,
        stream: &StreamName,
        partition: Option<u32>,
        from_offset: u64,
        since_ns: Option<u64>,
        until_ns: Option<u64>,
        key_filter: Option<Vec<u8>>,
        tag_filter: BTreeMap<String, String>,
        limit: usize,
        local_only: bool,
    ) -> Result<StreamReadResponse, (u16, String)> {
        self.read_with_options(
            stream,
            partition,
            from_offset,
            since_ns,
            until_ns,
            key_filter,
            tag_filter,
            limit,
            local_only,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn read_with_options(
        self: &Arc<Self>,
        stream: &StreamName,
        partition: Option<u32>,
        from_offset: u64,
        since_ns: Option<u64>,
        until_ns: Option<u64>,
        key_filter: Option<Vec<u8>>,
        tag_filter: BTreeMap<String, String>,
        limit: usize,
        local_only: bool,
        ring_only: bool,
    ) -> Result<StreamReadResponse, (u16, String)> {
        let spec = self.resolve_stream_spec(stream)?;
        let limit = limit.clamp(1, 10_000);

        match spec.mode {
            StreamMode::Durable => {
                let p = partition.unwrap_or(0);
                if p >= spec.partitions {
                    return Err((
                        400,
                        format!("partition {p} out of range 0..{}", spec.partitions),
                    ));
                }
                let (manifest, _) = self
                    .load_durable_manifest(stream, p)
                    .await
                    .map_err(|e| (503, format!("load manifest: {e}")))?;
                let records = self
                    .read_durable_from_manifest(
                        &manifest,
                        p,
                        from_offset,
                        since_ns,
                        until_ns,
                        key_filter.as_deref(),
                        &tag_filter,
                        limit,
                    )
                    .await
                    .map_err(|e| (503, format!("read segments: {e}")))?;
                Ok(StreamReadResponse {
                    stream: stream.clone(),
                    mode: StreamMode::Durable,
                    partition: Some(p),
                    next_offset: Some(manifest.next_offset),
                    records,
                    groups: manifest.groups,
                    partial: false,
                    ring_covered_since_ns: None,
                })
            }
            StreamMode::Local => {
                let snap = self.snapshot();
                let self_id = snap.self_node_id;
                let mut by_node_offset: BTreeMap<(u64, u64), StreamRecordJson> = BTreeMap::new();
                let mut partial = false;

                // 1. Read own live RAM ring first.
                let lp = self.get_or_create_local(stream);
                let (ring_recs, local_next, self_covered_since_ns) = lp.snapshot_ring();
                let ring_min_off = ring_recs.first().map(|r| r.offset);
                for r in ring_recs {
                    if r.offset >= from_offset
                        && since_ns.is_none_or(|s| r.ts_ns >= s)
                        && until_ns.is_none_or(|u| r.ts_ns <= u)
                        && key_filter.as_deref().is_none_or(|k| r.key.as_slice() == k)
                        && tag_filter
                            .iter()
                            .all(|(tk, tv)| r.tags.get(tk).is_some_and(|v| v == tv))
                    {
                        let off = r.offset;
                        by_node_offset.insert(
                            (self_id.0, off),
                            record_to_json(Some(self_id.0), self_id.0 as u32, r),
                        );
                    }
                }

                // 2. For cluster-wide reads, fan out `ring_only=1` to live peers BEFORE touching S3.
                //    If every live node's RAM ring already covers `since_ns`, we avoid S3 completely!
                let mut cluster_ring_covered = self_covered_since_ns;
                let mut all_rings_cover_since =
                    since_ns.is_some_and(|s| self_covered_since_ns <= s);
                if !local_only {
                    let peers: Vec<(NodeId, String)> = snap
                        .nodes
                        .iter()
                        .filter(|(id, _)| **id != self_id)
                        .map(|(id, addr)| (*id, addr.clone()))
                        .collect();
                    let mut handles = Vec::with_capacity(peers.len());
                    let qs = build_read_query(
                        from_offset,
                        since_ns,
                        until_ns,
                        key_filter.as_deref(),
                        &tag_filter,
                        limit,
                        true,
                        true,
                    );
                    let path = format!("/v1/streams/{}/read?{qs}", stream.0);
                    for (pid, addr) in peers {
                        let tok = snap.api_token.clone();
                        let pth = path.clone();
                        handles.push(tokio::spawn(async move {
                            let client = ApiClient::new(addr).with_token(tok);
                            let res = tokio::time::timeout(
                                Duration::from_secs(2),
                                client.get::<StreamReadResponse>(&pth),
                            )
                            .await;
                            match res {
                                Ok(Ok(resp)) => {
                                    Ok((pid.0, resp.records, resp.ring_covered_since_ns))
                                }
                                _ => Err(()),
                            }
                        }));
                    }
                    for h in handles {
                        match h.await {
                            Ok(Ok((pid, recs, peer_covered))) => {
                                match peer_covered {
                                    Some(pc) => {
                                        cluster_ring_covered = cluster_ring_covered.max(pc);
                                        if since_ns.is_none_or(|s| pc > s) {
                                            all_rings_cover_since = false;
                                        }
                                    }
                                    None => {
                                        all_rings_cover_since = false;
                                    }
                                }
                                for rec in recs {
                                    let nid = rec.node_id.unwrap_or(pid);
                                    by_node_offset.insert((nid, rec.offset), rec);
                                }
                            }
                            _ => {
                                partial = true;
                                all_rings_cover_since = false;
                            }
                        }
                    }
                }

                // 3. S3 segment scan (only when live RAM rings don't already cover `[since_ns, now]`).
                let need_s3 = !ring_only
                    && !all_rings_cover_since
                    && (!local_only
                        || ring_min_off.is_none_or(|m| from_offset < m)
                        || since_ns.is_none_or(|s| self_covered_since_ns > s)
                        || key_filter.is_some());
                if need_s3 {
                    // Cluster-wide reads scan ALL nodes' S3 segments directly so flushed data from
                    // crashed or S3-partitioned peers stays queryable with a single S3 listing.
                    let prefix = if local_only {
                        format!("streams/{}/n{}/", stream.0, self_id.0)
                    } else {
                        format!("streams/{}/", stream.0)
                    };
                    let since_ms = since_ns.map(|s| s / 1_000_000);
                    let until_ms = until_ns.map(|u| u / 1_000_000);
                    // Generous 5-minute segment span pad so a segment whose first record predates
                    // `since_ms` but whose tail overlaps `since_ms` is never wrongly pruned.
                    const SEG_SPAN_PAD_MS: u64 = 300_000;
                    match list_objects(&self.target, &prefix).await {
                        Ok(objects) => {
                            let mut candidates: Vec<(u64, String)> = objects
                                .into_iter()
                                .filter(|obj| obj.key.ends_with(".alst"))
                                .filter_map(|obj| {
                                    let ts_ms = parse_local_s3_ts_ms(&obj.key).unwrap_or(0);
                                    if let Some(sm) = since_ms
                                        && ts_ms > 0
                                        && ts_ms.saturating_add(SEG_SPAN_PAD_MS) < sm
                                    {
                                        return None;
                                    }
                                    if let Some(um) = until_ms
                                        && ts_ms > 0
                                        && ts_ms > um.saturating_add(60_000)
                                    {
                                        return None;
                                    }
                                    Some((ts_ms, obj.key))
                                })
                                .collect();
                            // Scan NEWEST segments first so bounded `limit` queries stop early!
                            candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

                            const FETCH_CONCURRENCY: usize = 16;
                            for chunk in candidates.chunks(FETCH_CONCURRENCY) {
                                // Early stop for non-key queries once we already hold `limit`
                                // records strictly newer than the newest segment in this chunk.
                                if key_filter.is_none() && by_node_offset.len() >= limit {
                                    let chunk_max_ts_ns = chunk[0]
                                        .0
                                        .saturating_add(SEG_SPAN_PAD_MS)
                                        .saturating_mul(1_000_000);
                                    if chunk[0].0 > 0 {
                                        let mut ts_list: Vec<u64> =
                                            by_node_offset.values().map(|r| r.ts_ns).collect();
                                        ts_list.sort_unstable();
                                        let cutoff_idx = ts_list.len().saturating_sub(limit);
                                        if ts_list[cutoff_idx] > chunk_max_ts_ns {
                                            break;
                                        }
                                    }
                                }

                                let mut futs = Vec::with_capacity(chunk.len());
                                for (_, key) in chunk {
                                    let key_owned = key.clone();
                                    let engine = Arc::clone(self);
                                    futs.push(tokio::spawn(async move {
                                        let res = engine.fetch_segment_cached(&key_owned).await;
                                        (key_owned, res)
                                    }));
                                }
                                for f in futs {
                                    match f.await {
                                        Ok((obj_key, Ok(seg_bytes))) => {
                                            let seg_node_id =
                                                parse_local_s3_node_id(&stream.0, &obj_key)
                                                    .unwrap_or(self_id.0);
                                            if let Ok((hdr, recs)) = decode_segment_filtered(
                                                &seg_bytes,
                                                from_offset,
                                                key_filter.as_deref(),
                                                &tag_filter,
                                            ) && hdr.overlaps_time(since_ns, until_ns)
                                            {
                                                for r in recs {
                                                    if since_ns.is_none_or(|s| r.ts_ns >= s)
                                                        && until_ns.is_none_or(|u| r.ts_ns <= u)
                                                    {
                                                        let off = r.offset;
                                                        by_node_offset.insert(
                                                            (seg_node_id, off),
                                                            record_to_json(
                                                                Some(seg_node_id),
                                                                seg_node_id as u32,
                                                                r,
                                                            ),
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                        _ => {
                                            partial = true;
                                        }
                                    }
                                }
                            }
                        }
                        Err(_) => {
                            partial = true;
                        }
                    }
                }

                let mut all_records: Vec<StreamRecordJson> = by_node_offset.into_values().collect();
                all_records.sort_by_key(|r| (r.ts_ns, r.node_id.unwrap_or(0), r.offset));
                if all_records.len() > limit {
                    let drop_n = all_records.len() - limit;
                    all_records.drain(..drop_n);
                }

                Ok(StreamReadResponse {
                    stream: stream.clone(),
                    mode: StreamMode::Local,
                    partition: local_only.then_some(self_id.0 as u32),
                    next_offset: local_only.then_some(local_next),
                    records: all_records,
                    groups: BTreeMap::new(),
                    partial,
                    ring_covered_since_ns: Some(if local_only {
                        self_covered_since_ns
                    } else {
                        cluster_ring_covered
                    }),
                })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn read_durable_from_manifest(
        &self,
        manifest: &PartitionManifest,
        partition: u32,
        from_offset: u64,
        since_ns: Option<u64>,
        until_ns: Option<u64>,
        key_filter: Option<&[u8]>,
        tag_filter: &BTreeMap<String, String>,
        limit: usize,
    ) -> io::Result<Vec<StreamRecordJson>> {
        let mut out = Vec::new();
        for seg in &manifest.segments {
            if seg.max_offset < from_offset {
                continue;
            }
            if let Some(s) = since_ns
                && seg.max_ts_ns < s
            {
                continue;
            }
            if let Some(u) = until_ns
                && seg.min_ts_ns > u
            {
                continue;
            }
            let bytes = self.fetch_segment_cached(&seg.key).await?;
            let (_, matched) = decode_segment_filtered(&bytes, from_offset, key_filter, tag_filter)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            for r in matched {
                if since_ns.is_none_or(|s| r.ts_ns >= s) && until_ns.is_none_or(|u| r.ts_ns <= u) {
                    out.push(record_to_json(None, partition, r));
                    if out.len() >= limit {
                        return Ok(out);
                    }
                }
            }
        }
        Ok(out)
    }

    async fn fetch_segment_cached(&self, s3_key: &str) -> io::Result<Vec<u8>> {
        if let Some(bytes) = self.cache.get(s3_key) {
            return Ok(bytes);
        }
        let bytes = get_object(&self.target, s3_key).await?;
        self.cache.put(s3_key, &bytes);
        Ok(bytes)
    }

    /// Flush all buffered `Local` stream segments to S3 immediately (used on timer, shutdown, tests).
    pub async fn flush_all_local(&self) -> io::Result<usize> {
        let entries: Vec<(StreamName, Arc<LocalPartition>)> = {
            let guard = self.local_streams.lock().unwrap();
            guard.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        let mut flushed_segments = 0usize;
        for (name, lp) in entries {
            if self.flush_local_partition(&name, &lp).await?.is_some() {
                flushed_segments += 1;
            }
        }
        Ok(flushed_segments)
    }

    pub async fn flush_local_stream(
        &self,
        stream: &StreamName,
    ) -> io::Result<Option<(u64, u64, usize)>> {
        let lp = {
            let guard = self.local_streams.lock().unwrap();
            guard.get(stream).cloned()
        };
        let Some(lp) = lp else {
            return Ok(None);
        };
        self.flush_local_partition(stream, &lp).await
    }

    async fn flush_local_partition(
        &self,
        stream: &StreamName,
        lp: &Arc<LocalPartition>,
    ) -> io::Result<Option<(u64, u64, usize)>> {
        // Serialize S3 flushes per local partition so a failed flush restoring `pending` can never
        // reorder or interleave gaps with a concurrent flush (background timer vs explicit `/flush`).
        let _flush_guard = lp.flush_lock.lock().await;
        let (records, _) = lp.drain_pending();
        if records.is_empty() {
            return Ok(None);
        }
        let first_offset = records[0].offset;
        let last_offset = records.last().map(|r| r.offset).unwrap_or(first_offset);
        let count = records.len();
        let ts_ms = records[0].ts_ns / 1_000_000;
        let (day, hour) = utc_date_hour(ts_ms);
        let node_id = self.snapshot().self_node_id.0;
        let s3_key = format!(
            "streams/{}/n{node_id}/{day}/{hour}/{ts_ms:013}-{first_offset:016x}.alst",
            stream.0
        );
        let (_, seg_bytes) = match encode_segment(&records) {
            Ok(v) => v,
            Err(e) => {
                lp.restore_pending_on_failure(records);
                return Err(io::Error::new(io::ErrorKind::InvalidData, e));
            }
        };
        if let Err(e) = put_object(&self.target, &s3_key, seg_bytes.clone()).await {
            lp.restore_pending_on_failure(records);
            return Err(e);
        }
        self.cache.put(&s3_key, &seg_bytes);
        Ok(Some((first_offset, last_offset, count)))
    }

    async fn run_local_retention_gc(&self) {
        let snap = self.snapshot();
        let self_id = snap.self_node_id.0;
        let now = now_ms();
        for spec in snap.streams.values() {
            if spec.mode != StreamMode::Local || spec.retention_ms == 0 {
                continue;
            }
            let cutoff_ms = now.saturating_sub(spec.retention_ms);
            let prefix = format!("streams/{}/n{self_id}/", spec.name.0);
            let Ok(objs) = list_objects(&self.target, &prefix).await else {
                continue;
            };
            for obj in objs {
                if obj.last_modified_ms > 0 && obj.last_modified_ms < cutoff_ms {
                    let _ = delete_object(&self.target, &obj.key).await;
                    self.cache.remove(&obj.key);
                }
            }
        }
    }

    pub fn stats(&self, stream: &StreamName) -> Result<StreamStatsResponse, (u16, String)> {
        let spec = self.resolve_stream_spec(stream)?;
        let (ring_len, next_off, dropped) = {
            let guard = self.local_streams.lock().unwrap();
            guard.get(stream).map_or((0, 0, 0), |lp| lp.stats())
        };
        Ok(StreamStatsResponse {
            stream: stream.clone(),
            mode: spec.mode,
            partitions: spec.partitions,
            local_ring_len: ring_len,
            local_next_offset: next_off,
            dropped_records: dropped,
        })
    }

    // ── Durable Partition Writer Loop (Chubby Lease + S3 If-Match) ───────────

    fn durable_peer_owner_addr(&self, stream: &StreamName, partition: u32) -> Option<String> {
        let snap = self.snapshot();
        let lname = stream_lease_name(stream, partition);
        let lease = snap.leases.get(&lname)?;
        if lease.expires_at_ms <= now_ms().saturating_add(1_000) {
            return None;
        }
        let owner_id = parse_node_holder(&lease.holder)?;
        if owner_id == snap.self_node_id {
            return None;
        }
        snap.nodes.get(&owner_id).cloned()
    }

    async fn durable_writer_loop(self: Arc<Self>, writer: Arc<DurablePartitionWriter>) {
        loop {
            writer.notify.notified().await;
            // Short group-commit window to coalesce concurrent appends/commits into 1 S3 PUT.
            if self.durable_batch_ms > 0 {
                tokio::time::sleep(Duration::from_millis(self.durable_batch_ms)).await;
            }
            loop {
                let (appends, commits) = {
                    let mut qa = writer.pending_appends.lock().unwrap();
                    let mut qc = writer.pending_commits.lock().unwrap();
                    if qa.is_empty() && qc.is_empty() {
                        break;
                    }
                    // Take up to batch budget.
                    let mut take_a = Vec::new();
                    let mut rec_count = 0usize;
                    let mut byte_count = 0usize;
                    while !qa.is_empty() {
                        let next_recs = qa[0].records.len();
                        let next_bytes: usize = qa[0]
                            .records
                            .iter()
                            .map(|r| r.key.len() + r.payload.len() + 64)
                            .sum();
                        if !take_a.is_empty()
                            && (rec_count + next_recs > DEFAULT_DURABLE_BATCH_MAX_RECORDS
                                || byte_count + next_bytes > DEFAULT_DURABLE_BATCH_MAX_BYTES)
                        {
                            break;
                        }
                        rec_count += next_recs;
                        byte_count += next_bytes;
                        take_a.push(qa.remove(0));
                    }
                    let take_c = std::mem::take(&mut *qc);
                    (take_a, take_c)
                };
                self.flush_durable_batch(&writer, appends, commits).await;
            }
        }
    }

    async fn flush_durable_batch(
        &self,
        writer: &Arc<DurablePartitionWriter>,
        appends: Vec<PendingAppend>,
        commits: Vec<PendingGroupCommit>,
    ) {
        let mut st = writer.flush_lock.lock().await;
        let lname = stream_lease_name(&writer.stream, writer.partition);
        let holder = format!("node-{}", self.snapshot().self_node_id.0);

        // Retry loop handles a single clean 412 reload when our lease is still newest.
        for attempt in 0..2 {
            // 1. Ensure we hold a locally self-fenced Chubby Lease.
            let fence_token = match self.ensure_writer_lease(&mut st, &lname, &holder).await {
                Ok(f) => f,
                Err(e) => {
                    fail_pending(appends, commits, e);
                    return;
                }
            };

            // 2. Ensure manifest + ETag is loaded from S3.
            if st.manifest.is_none() {
                match self
                    .load_durable_manifest(&writer.stream, writer.partition)
                    .await
                {
                    Ok((m, etag)) => {
                        if m.fence_token > fence_token {
                            st.lease = None;
                            fail_pending(
                                appends,
                                commits,
                                format!("deposed by newer fence {} > {fence_token}", m.fence_token),
                            );
                            return;
                        }
                        st.manifest = Some((m, etag));
                    }
                    Err(e) => {
                        fail_pending(appends, commits, format!("load S3 manifest failed: {e}"));
                        return;
                    }
                }
            }

            let (cur_manifest, cur_etag) = st.manifest.as_ref().unwrap().clone();

            // 3. Pure state transitions: prepare segment flush + group commits + optional retention GC.
            let flat_records: Vec<NewStreamRecord> = appends
                .iter()
                .flat_map(|a| a.records.iter().cloned())
                .collect();

            let mut seg_upload: Option<(String, Vec<u8>, Vec<StreamRecord>)> = None;
            let mut all_offsets: Vec<u64> = Vec::new();
            let mut next_manifest = cur_manifest.clone();

            if !flat_records.is_empty() {
                let sname = writer.stream.0.clone();
                let part = writer.partition;
                match next_manifest.prepare_flush(fence_token, flat_records.clone(), |base, f| {
                    format!("streams/{sname}/p{part}/seg-{base:016x}-{f:08x}.alst")
                }) {
                    Ok((m2, _hdr, seg_bytes, offsets)) => {
                        let seg_key = m2.segments.last().unwrap().key.clone();
                        let committed_recs: Vec<StreamRecord> = flat_records
                            .iter()
                            .zip(offsets.iter())
                            .map(|(r, &off)| StreamRecord {
                                offset: off,
                                ts_ns: r.ts_ns,
                                key: r.key.clone(),
                                tags: r.tags.clone(),
                                payload: r.payload.clone(),
                            })
                            .collect();
                        seg_upload = Some((seg_key, seg_bytes, committed_recs));
                        all_offsets = offsets;
                        next_manifest = m2;
                    }
                    Err(e) => {
                        fail_pending(appends, commits, e.to_string());
                        return;
                    }
                }
            }

            let mut commit_results: Vec<Result<u64, String>> = Vec::with_capacity(commits.len());
            for c in &commits {
                match next_manifest.commit_group_offset(fence_token, &c.group, c.next_offset) {
                    Ok(m2) => {
                        let val = m2.groups.get(&c.group).copied().unwrap_or(c.next_offset);
                        next_manifest = m2;
                        commit_results.push(Ok(val));
                    }
                    Err(e) => commit_results.push(Err(e.to_string())),
                }
            }

            // Retention GC (piggybacked on flush so expired segments disappear with 0 extra PUTs).
            let mut gc_delete_keys: Vec<String> = Vec::new();
            if let Some(spec) = self.stream_spec(&writer.stream)
                && spec.retention_ms > 0
            {
                let cutoff_ns =
                    now_ns().saturating_sub(spec.retention_ms.saturating_mul(1_000_000));
                if let Ok((m_gc, deleted)) = next_manifest.apply_retention(fence_token, cutoff_ns)
                    && !deleted.is_empty()
                {
                    next_manifest = m_gc;
                    gc_delete_keys = deleted;
                }
            }

            // 4. Re-verify local monotonic self-fencing right before S3 writes!
            if !st.lease.as_ref().is_some_and(WriterLeaseState::is_valid) {
                st.lease = None;
                st.manifest = None;
                if attempt == 0 {
                    continue;
                }
                fail_pending(
                    appends,
                    commits,
                    "writer lease expired before S3 commit".into(),
                );
                return;
            }

            // 5. PUT immutable segment to S3 first (crash before manifest PUT leaves harmless orphan).
            if let Some((ref seg_key, ref seg_bytes, _)) = seg_upload {
                if let Err(e) = put_object(&self.target, seg_key, seg_bytes.clone()).await {
                    fail_pending(appends, commits, format!("S3 segment PUT failed: {e}"));
                    return;
                }
                self.cache.put(seg_key, seg_bytes);
            }

            // 6. Conditional PUT `manifest.cbor` via `If-None-Match` / `If-Match`.
            let mut manifest_bytes = Vec::new();
            if let Err(e) = ciborium::into_writer(&next_manifest, &mut manifest_bytes) {
                fail_pending(appends, commits, format!("encode manifest CBOR: {e}"));
                return;
            }
            let cond = match cur_etag {
                None => PutCondition::IfNoneMatch,
                Some(etag) => PutCondition::IfMatch(etag),
            };
            let manifest_key = durable_manifest_key(&writer.stream, writer.partition);
            match put_object_conditional(&self.target, &manifest_key, manifest_bytes, cond).await {
                Ok(PutCondOutcome::Written(new_etag)) => {
                    st.manifest = Some((next_manifest, new_etag));
                    // Broadcast live committed records to SSE tailers.
                    if let Some((_, _, committed_recs)) = seg_upload {
                        let tx = self.durable_live_tx(&writer.stream, writer.partition);
                        for r in committed_recs {
                            let _ = tx.send(r);
                        }
                    }
                    // Ack all waiting appends & commits!
                    let mut cursor = 0usize;
                    for a in appends {
                        let n = a.records.len();
                        let slice = all_offsets[cursor..cursor + n].to_vec();
                        cursor += n;
                        let _ = a.reply.send(Ok(slice));
                    }
                    for (c, res) in commits.into_iter().zip(commit_results) {
                        let _ = c.reply.send(res);
                    }
                    // Safe post-manifest S3 deletion of retention-expired segments.
                    for old_key in gc_delete_keys {
                        let _ = delete_object(&self.target, &old_key).await;
                        self.cache.remove(&old_key);
                    }
                    return;
                }
                Ok(PutCondOutcome::PreconditionFailed) => {
                    // Another writer updated S3! Invalidate cached manifest & re-check fence.
                    st.manifest = None;
                    if attempt == 0 {
                        continue;
                    }
                    st.lease = None;
                    fail_pending(
                        appends,
                        commits,
                        "S3 If-Match conflict (partition ownership changed)".to_string(),
                    );
                    return;
                }
                Err(e) => {
                    // Network error during manifest PUT: drop cached manifest so next flush reloads truth.
                    st.manifest = None;
                    fail_pending(appends, commits, format!("S3 manifest PUT failed: {e}"));
                    return;
                }
            }
        }
    }

    async fn ensure_writer_lease(
        &self,
        st: &mut DurablePartitionState,
        lease_name: &str,
        holder: &str,
    ) -> Result<u64, String> {
        let ttl_ms = self.writer_lease_ttl_ms.max(2_000);
        let margin_ms = (ttl_ms / 4).max(500);
        if let Some(ref mut cur) = st.lease
            && cur.is_valid()
        {
            if !cur.needs_renew() {
                return Ok(cur.fence_token);
            }
            let started = Instant::now();
            if let Ok(lease) = self
                .renew_lease(lease_name, holder, cur.fence_token, ttl_ms)
                .await
            {
                cur.fence_token = lease.fence_token;
                cur.acquired_mono = started;
                cur.ttl_ms = ttl_ms;
                cur.margin_ms = margin_ms;
                return Ok(lease.fence_token);
            }
            st.lease = None;
            st.manifest = None;
        }
        let started = Instant::now();
        let lease = self.acquire_lease(lease_name, holder, ttl_ms).await?;
        let fence = lease.fence_token;
        st.lease = Some(WriterLeaseState {
            fence_token: fence,
            acquired_mono: started,
            ttl_ms,
            margin_ms,
        });
        st.manifest = None; // Always reload manifest fresh on new lease acquisition!
        Ok(fence)
    }

    async fn acquire_lease(&self, name: &str, holder: &str, ttl_ms: u64) -> Result<Lease, String> {
        let (tx, rx) = oneshot::channel();
        self.control_tx
            .send(DoDaemonReq::ProposeControl {
                cmd: Command::AcquireLease {
                    name: name.to_string(),
                    holder: holder.to_string(),
                    ttl_ms,
                    now_ms: now_ms(),
                    generation: None,
                },
                reply: tx,
            })
            .await
            .map_err(|_| "daemon shutting down".to_string())?;
        let resp = tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .map_err(|_| "acquire lease timed out".to_string())?
            .map_err(|_| "acquire lease channel dropped".to_string())?;
        if resp.status == 200 {
            serde_json::from_slice::<Lease>(&resp.body)
                .map_err(|e| format!("decode lease response: {e}"))
        } else {
            Err(format!(
                "acquire lease '{name}' failed (HTTP {}): {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            ))
        }
    }

    async fn renew_lease(
        &self,
        name: &str,
        holder: &str,
        fence_token: u64,
        ttl_ms: u64,
    ) -> Result<Lease, String> {
        let (tx, rx) = oneshot::channel();
        self.control_tx
            .send(DoDaemonReq::ProposeControl {
                cmd: Command::RenewLease {
                    name: name.to_string(),
                    holder: holder.to_string(),
                    fence_token,
                    ttl_ms,
                    now_ms: now_ms(),
                },
                reply: tx,
            })
            .await
            .map_err(|_| "daemon shutting down".to_string())?;
        let resp = tokio::time::timeout(Duration::from_secs(3), rx)
            .await
            .map_err(|_| "renew lease timed out".to_string())?
            .map_err(|_| "renew lease channel dropped".to_string())?;
        if resp.status == 200 {
            serde_json::from_slice::<Lease>(&resp.body)
                .map_err(|e| format!("decode renew lease response: {e}"))
        } else {
            Err(format!(
                "renew lease '{name}' failed (HTTP {})",
                resp.status
            ))
        }
    }

    async fn load_durable_manifest(
        &self,
        stream: &StreamName,
        partition: u32,
    ) -> io::Result<(PartitionManifest, Option<String>)> {
        let key = durable_manifest_key(stream, partition);
        match get_object_with_etag(&self.target, &key).await {
            Ok((bytes, etag)) => {
                let m: PartitionManifest = ciborium::from_reader(bytes.as_slice())
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                Ok((m, etag))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                Ok((PartitionManifest::default(), None))
            }
            Err(e) => Err(e),
        }
    }

    // ── HTTP & SSE Handlers ──────────────────────────────────────────────────

    /// Handle non-streaming `/v1/streams/*` data-plane requests off the Raft thread.
    pub async fn handle_http_data(
        self: &Arc<Self>,
        req: &HttpRequest,
        segs: &[&str],
        query: &str,
    ) -> Option<HttpResponse> {
        match (req.method.as_str(), segs) {
            ("GET", ["v1", "streams"]) => Some(HttpResponse::json(
                200,
                &StreamsListResponse {
                    streams: self.list_streams(),
                },
            )),
            ("POST", ["v1", "streams", raw_name, "append"]) => {
                let stream = StreamName(percent_decode_segment(raw_name));
                let body: StreamAppendRequest = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => return Some(HttpResponse::error(400, format!("invalid JSON: {e}"))),
                };
                let records = match decode_append_request(&body) {
                    Ok(r) => r,
                    Err(e) => return Some(HttpResponse::error(400, e)),
                };
                let q_part = query_param(query, "partition").and_then(|v| v.parse::<u32>().ok());
                let forwarded = query_param(query, "forwarded").as_deref() == Some("1");
                let partition = body.partition.or(q_part);
                match self.append(&stream, partition, records, forwarded).await {
                    Ok(resp) => Some(HttpResponse::json(200, &resp)),
                    Err((code, msg)) => Some(HttpResponse::error(code, msg)),
                }
            }
            ("GET", ["v1", "streams", raw_name, "read"]) => {
                let stream = StreamName(percent_decode_segment(raw_name));
                let params = parse_read_params(query);
                match self
                    .read_with_options(
                        &stream,
                        params.partition,
                        params.from_offset,
                        params.since_ns,
                        params.until_ns,
                        params.key_filter,
                        params.tag_filter,
                        params.limit,
                        params.local_only,
                        params.ring_only,
                    )
                    .await
                {
                    Ok(resp) => Some(HttpResponse::json(200, &resp)),
                    Err((code, msg)) => Some(HttpResponse::error(code, msg)),
                }
            }
            ("POST", ["v1", "streams", raw_name, "groups", raw_group, "poll"]) => {
                let stream = StreamName(percent_decode_segment(raw_name));
                let group = percent_decode_segment(raw_group);
                let body: StreamGroupPollRequest = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => return Some(HttpResponse::error(400, format!("invalid JSON: {e}"))),
                };
                match self.poll_group(&stream, &group, body).await {
                    Ok(resp) => Some(HttpResponse::json(200, &resp)),
                    Err((code, msg)) => Some(HttpResponse::error(code, msg)),
                }
            }
            ("POST", ["v1", "streams", raw_name, "groups", raw_group, "commit"]) => {
                let stream = StreamName(percent_decode_segment(raw_name));
                let group = percent_decode_segment(raw_group);
                let body: StreamGroupCommitRequest = match serde_json::from_slice(&req.body) {
                    Ok(v) => v,
                    Err(e) => return Some(HttpResponse::error(400, format!("invalid JSON: {e}"))),
                };
                let forwarded = query_param(query, "forwarded").as_deref() == Some("1");
                match self
                    .commit_group_offset(
                        &stream,
                        &group,
                        body.partition,
                        body.next_offset,
                        forwarded,
                    )
                    .await
                {
                    Ok(resp) => Some(HttpResponse::json(200, &resp)),
                    Err((code, msg)) => Some(HttpResponse::error(code, msg)),
                }
            }
            ("POST", ["v1", "streams", raw_name, "flush"]) => {
                let stream = StreamName(percent_decode_segment(raw_name));
                match self.flush_local_stream(&stream).await {
                    Ok(Some((first_offset, last_offset, records))) => Some(HttpResponse::json(
                        200,
                        &serde_json::json!({
                            "ok": true,
                            "flushed": true,
                            "first_offset": first_offset,
                            "last_offset": last_offset,
                            "records": records
                        }),
                    )),
                    Ok(None) => Some(HttpResponse::json(
                        200,
                        &serde_json::json!({ "ok": true, "flushed": false }),
                    )),
                    Err(e) => Some(HttpResponse::error(503, format!("flush failed: {e}"))),
                }
            }
            ("GET", ["v1", "streams", raw_name, "stats"]) => {
                let stream = StreamName(percent_decode_segment(raw_name));
                match self.stats(&stream) {
                    Ok(resp) => Some(HttpResponse::json(200, &resp)),
                    Err((code, msg)) => Some(HttpResponse::error(code, msg)),
                }
            }
            _ => None,
        }
    }

    /// Stream live SSE events (`GET /v1/streams/<name>/tail`) directly to the client socket.
    pub async fn serve_sse_tail<S: AsyncWrite + Unpin>(
        self: &Arc<Self>,
        stream_name: &StreamName,
        query: &str,
        socket: &mut S,
        mut shutdown_rx: watch::Receiver<bool>,
    ) {
        let Some(spec) = self.stream_spec(stream_name) else {
            let resp = HttpResponse::error(404, format!("unknown stream '{}'", stream_name.0));
            let _ = crate::http::write_http_response_stream(socket, &resp).await;
            return;
        };
        let params = parse_read_params(query);
        let snap = self.snapshot();
        let self_id = snap.self_node_id;

        // Subscribe BEFORE replaying so no records are missed between replay and live stream.
        let mut local_rx = match spec.mode {
            StreamMode::Local => self.get_or_create_local(stream_name).live_tx.subscribe(),
            StreamMode::Durable => self
                .durable_live_tx(stream_name, params.partition.unwrap_or(0))
                .subscribe(),
        };

        let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";
        if socket.write_all(headers.as_bytes()).await.is_err() {
            return;
        }
        let _ = socket.flush().await;

        // Optional initial catch-up replay if `from_offset` or `since_ns` or `replay=1` requested.
        let mut seen_local_max: Option<u64> = None;
        let do_replay = query_param(query, "from_offset").is_some()
            || params.since_ns.is_some()
            || query_param(query, "replay").as_deref() == Some("1");
        if do_replay
            && let Ok(initial) = self
                .read(
                    stream_name,
                    params.partition,
                    params.from_offset,
                    params.since_ns,
                    params.until_ns,
                    params.key_filter.clone(),
                    params.tag_filter.clone(),
                    params.limit,
                    params.local_only,
                )
                .await
        {
            for rec in initial.records {
                if rec.node_id == Some(self_id.0) || spec.mode == StreamMode::Durable {
                    seen_local_max = Some(seen_local_max.map_or(rec.offset, |m| m.max(rec.offset)));
                }
                if !write_sse_record(socket, &rec).await {
                    return;
                }
            }
        }

        // For cluster-wide Local tail, fan out SSE to peer nodes and merge into a single channel.
        let (peer_tx, mut peer_rx) = mpsc::channel::<StreamRecordJson>(512);
        let mut peer_tasks = Vec::new();
        if spec.mode == StreamMode::Local && !params.local_only {
            let peer_qs = build_read_query(
                params.from_offset,
                None,
                params.until_ns,
                params.key_filter.as_deref(),
                &params.tag_filter,
                params.limit,
                true,
                false,
            );
            let peer_path = format!("/v1/streams/{}/tail?{peer_qs}", stream_name.0);
            for (pid, addr) in &snap.nodes {
                if *pid == self_id {
                    continue;
                }
                let addr = addr.clone();
                let tok = snap.api_token.clone();
                let path = peer_path.clone();
                let tx = peer_tx.clone();
                peer_tasks.push(tokio::spawn(async move {
                    let _ = relay_peer_sse(&addr, tok.as_deref(), &path, tx).await;
                }));
            }
        }
        drop(peer_tx);

        let mut keepalive = tokio::time::interval(Duration::from_secs(15));
        keepalive.tick().await;
        let part_num = match spec.mode {
            StreamMode::Local => self_id.0 as u32,
            StreamMode::Durable => params.partition.unwrap_or(0),
        };
        let node_tag = (spec.mode == StreamMode::Local).then_some(self_id.0);

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = keepalive.tick() => {
                    if socket.write_all(b": keepalive\n\n").await.is_err() || socket.flush().await.is_err() {
                        break;
                    }
                }
                recv = local_rx.recv() => {
                    match recv {
                        Ok(r) => {
                            if seen_local_max.is_some_and(|m| r.offset <= m) {
                                continue;
                            }
                            if !record_matches_filters(
                                &r,
                                params.from_offset,
                                params.since_ns,
                                params.until_ns,
                                params.key_filter.as_deref(),
                                &params.tag_filter,
                            ) {
                                continue;
                            }
                            let json = record_to_json(node_tag, part_num, r);
                            if !write_sse_record(socket, &json).await {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
                Some(peer_rec) = peer_rx.recv() => {
                    if !write_sse_record(socket, &peer_rec).await {
                        break;
                    }
                }
            }
        }
        for t in peer_tasks {
            t.abort();
        }
    }
}

async fn write_sse_record<S: AsyncWrite + Unpin>(socket: &mut S, rec: &StreamRecordJson) -> bool {
    let Ok(line) = serde_json::to_string(rec) else {
        return true;
    };
    let frame = format!("data: {line}\n\n");
    socket.write_all(frame.as_bytes()).await.is_ok() && socket.flush().await.is_ok()
}

async fn relay_peer_sse(
    addr: &str,
    api_token: Option<&str>,
    path: &str,
    tx: mpsc::Sender<StreamRecordJson>,
) -> io::Result<()> {
    let host_port = addr
        .strip_prefix("http://")
        .or_else(|| addr.strip_prefix("https://"))
        .unwrap_or(addr)
        .trim_end_matches('/');
    let mut stream = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(host_port))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "peer SSE connect timeout"))??;
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n");
    if let Some(tok) = api_token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    // Skip HTTP response headers.
    loop {
        line.clear();
        if reader.read_line(&mut line).await? == 0 || line == "\r\n" || line == "\n" {
            break;
        }
    }
    loop {
        line.clear();
        if reader.read_line(&mut line).await? == 0 {
            break;
        }
        if let Some(json_str) = line.strip_prefix("data: ")
            && let Ok(rec) = serde_json::from_str::<StreamRecordJson>(json_str.trim())
            && tx.send(rec).await.is_err()
        {
            break;
        }
    }
    Ok(())
}

fn record_matches_filters(
    r: &StreamRecord,
    from_offset: u64,
    since_ns: Option<u64>,
    until_ns: Option<u64>,
    key_filter: Option<&[u8]>,
    tag_filter: &BTreeMap<String, String>,
) -> bool {
    r.offset >= from_offset
        && since_ns.is_none_or(|s| r.ts_ns >= s)
        && until_ns.is_none_or(|u| r.ts_ns <= u)
        && key_filter.is_none_or(|k| r.key.as_slice() == k)
        && tag_filter
            .iter()
            .all(|(tk, tv)| r.tags.get(tk).is_some_and(|v| v == tv))
}

fn durable_manifest_key(stream: &StreamName, partition: u32) -> String {
    format!("streams/{}/p{partition}/manifest.cbor", stream.0)
}

fn fail_pending(appends: Vec<PendingAppend>, commits: Vec<PendingGroupCommit>, msg: String) {
    for a in appends {
        let _ = a.reply.send(Err(msg.clone()));
    }
    for c in commits {
        let _ = c.reply.send(Err(msg.clone()));
    }
}

pub fn decode_append_request(req: &StreamAppendRequest) -> Result<Vec<NewStreamRecord>, String> {
    if !req.records.is_empty() {
        return req.records.iter().map(decode_append_item).collect();
    }
    if req.payload_utf8.is_some() || req.payload_b64.is_some() {
        let item = StreamAppendItem {
            key: req.key.clone(),
            key_b64: req.key_b64.clone(),
            tags: req.tags.clone(),
            payload_utf8: req.payload_utf8.clone(),
            payload_b64: req.payload_b64.clone(),
            ts_ns: req.ts_ns,
        };
        return Ok(vec![decode_append_item(&item)?]);
    }
    Err("append body must provide 'records' or 'payload_utf8'/'payload_b64'".to_string())
}

fn decode_append_item(item: &StreamAppendItem) -> Result<NewStreamRecord, String> {
    let key = if let Some(b64) = &item.key_b64 {
        B64.decode(b64)
            .map_err(|e| format!("invalid key_b64: {e}"))?
    } else if let Some(k) = &item.key {
        k.as_bytes().to_vec()
    } else {
        Vec::new()
    };
    let payload = if let Some(b64) = &item.payload_b64 {
        B64.decode(b64)
            .map_err(|e| format!("invalid payload_b64: {e}"))?
    } else if let Some(s) = &item.payload_utf8 {
        s.as_bytes().to_vec()
    } else {
        Vec::new()
    };
    Ok(NewStreamRecord {
        ts_ns: item.ts_ns.unwrap_or_else(now_ns),
        key,
        tags: item.tags.clone(),
        payload,
    })
}

fn new_record_to_item(r: &NewStreamRecord) -> StreamAppendItem {
    StreamAppendItem {
        key: None,
        key_b64: (!r.key.is_empty()).then(|| B64.encode(&r.key)),
        tags: r.tags.clone(),
        payload_utf8: None,
        payload_b64: Some(B64.encode(&r.payload)),
        ts_ns: Some(r.ts_ns),
    }
}

fn record_to_json(node_id: Option<u64>, partition: u32, r: StreamRecord) -> StreamRecordJson {
    let (key, key_b64) = if r.key.is_empty() {
        (None, None)
    } else if let Ok(s) = String::from_utf8(r.key.clone()) {
        (Some(s), None)
    } else {
        (None, Some(B64.encode(&r.key)))
    };
    let payload_utf8 = String::from_utf8(r.payload.clone()).ok();
    let payload_b64 = B64.encode(&r.payload);
    StreamRecordJson {
        node_id,
        partition,
        offset: r.offset,
        ts_ns: r.ts_ns,
        key,
        key_b64,
        tags: r.tags,
        payload_utf8,
        payload_b64,
    }
}

struct ReadParams {
    partition: Option<u32>,
    from_offset: u64,
    since_ns: Option<u64>,
    until_ns: Option<u64>,
    key_filter: Option<Vec<u8>>,
    tag_filter: BTreeMap<String, String>,
    limit: usize,
    local_only: bool,
    ring_only: bool,
}

fn parse_local_s3_node_id(stream: &str, key: &str) -> Option<u64> {
    let prefix = format!("streams/{stream}/n");
    let rest = key.strip_prefix(&prefix)?;
    let (num, _) = rest.split_once('/')?;
    num.parse::<u64>().ok()
}

fn parse_local_s3_ts_ms(key: &str) -> Option<u64> {
    let fname = key.rsplit('/').next()?;
    let (ts_str, _) = fname.split_once('-')?;
    ts_str.parse::<u64>().ok()
}

fn parse_read_params(query: &str) -> ReadParams {
    let partition = query_param(query, "partition").and_then(|v| v.parse::<u32>().ok());
    let from_offset = query_param(query, "from_offset")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let since_ns = query_param(query, "since_ns").and_then(|v| v.parse::<u64>().ok());
    let until_ns = query_param(query, "until_ns").and_then(|v| v.parse::<u64>().ok());
    let key_filter = if let Some(b64) = query_param(query, "key_b64") {
        B64.decode(b64).ok()
    } else {
        query_param(query, "key").map(|s| s.into_bytes())
    };
    let limit = query_param(query, "limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(200);
    let local_only = matches!(
        query_param(query, "local_only").as_deref(),
        Some("1" | "true")
    );
    let ring_only = matches!(
        query_param(query, "ring_only").as_deref(),
        Some("1" | "true")
    );
    let mut tag_filter = BTreeMap::new();
    for pair in query.split('&') {
        if let Some(raw) = pair.strip_prefix("tag=") {
            let decoded = percent_decode_segment(raw);
            if let Some((k, v)) = decoded.split_once(':') {
                tag_filter.insert(k.to_string(), v.to_string());
            } else if let Some((k, v)) = decoded.split_once('=') {
                tag_filter.insert(k.to_string(), v.to_string());
            }
        }
    }
    ReadParams {
        partition,
        from_offset,
        since_ns,
        until_ns,
        key_filter,
        tag_filter,
        limit,
        local_only,
        ring_only,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_read_query(
    from_offset: u64,
    since_ns: Option<u64>,
    until_ns: Option<u64>,
    key_filter: Option<&[u8]>,
    tag_filter: &BTreeMap<String, String>,
    limit: usize,
    local_only: bool,
    ring_only: bool,
) -> String {
    let mut parts = vec![
        format!("from_offset={from_offset}"),
        format!("limit={limit}"),
    ];
    if let Some(s) = since_ns {
        parts.push(format!("since_ns={s}"));
    }
    if let Some(u) = until_ns {
        parts.push(format!("until_ns={u}"));
    }
    if let Some(k) = key_filter {
        parts.push(format!(
            "key_b64={}",
            crate::http::percent_encode_component(&B64.encode(k))
        ));
    }
    for (tk, tv) in tag_filter {
        parts.push(format!(
            "tag={}:{}",
            crate::http::percent_encode_component(tk),
            crate::http::percent_encode_component(tv),
        ));
    }
    if local_only {
        parts.push("local_only=1".to_string());
    }
    if ring_only {
        parts.push("ring_only=1".to_string());
    }
    parts.join("&")
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(percent_decode_segment(v));
        }
    }
    None
}

fn archive_target_from_env(uri: String, endpoint_var: &str, region_var: &str) -> ArchiveTarget {
    let endpoint = std::env::var(endpoint_var)
        .ok()
        .or_else(|| std::env::var("ALAKIR_S3_ENDPOINT").ok())
        .filter(|s| !s.is_empty());
    let region = std::env::var(region_var)
        .ok()
        .or_else(|| std::env::var("ALAKIR_S3_REGION").ok())
        .or_else(|| std::env::var("AWS_REGION").ok())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "us-east-1".to_string());
    let creds = match (
        std::env::var("AWS_ACCESS_KEY_ID").ok(),
        std::env::var("AWS_SECRET_ACCESS_KEY").ok(),
    ) {
        (Some(ak), Some(sk)) if !ak.is_empty() && !sk.is_empty() => Some(S3Credentials {
            access_key_id: ak,
            secret_access_key: sk,
            session_token: std::env::var("AWS_SESSION_TOKEN")
                .ok()
                .filter(|s| !s.is_empty()),
        }),
        _ => None,
    };
    ArchiveTarget {
        uri,
        endpoint,
        region,
        creds,
    }
}
