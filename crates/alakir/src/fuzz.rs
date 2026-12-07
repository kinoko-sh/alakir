//! In-Alakir Model Checking & Fuzzing Engine for Wasm DO + Mini-Neon + Streams apps.
//!
//! Architecture:
//! - **In-Memory Branchable Mini-Neon (`InMemNeonBackend`):** Reuses real `NeonCompute` +
//!   `PageServerCore`. Every world snapshot records `(branch_id, lsn)` per DB; branching from
//!   any frontier snapshot calls `PageServerCore::branch_timeline` in O(1) CoW time.
//! - **In-Memory Streams (`InMemStreams`):** Append-only per-partition record log reusing
//!   `alakir_core::streams::route_partition`.
//! - **Uniform `PendingCmd` Fault Queue:** Every `Cmd` emitted by a DO enters `in_flight`
//!   stamped with `created_at_ms = world.now_ms`. The fuzzer finalizes any in-flight `Cmd` at
//!   any time with Success, Failure, Ambiguous (commit + return error), or Duplicate delivery.
//! - **UCB1 Multi-Armed Bandit Explorer (`BanditFrontier`) + Trace Shrinker:** Explores rare /
//!   high-yield `steering_key` buckets, branches via O(1) snapshots, settles to verify `Eventually`
//!   properties, and shrinks any failing trace into a minimal deterministic counterexample.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use alakir_core::fuzz::{
    BanditConfig, BanditFrontier, DeterministicRng, FuzzCounterexample, FuzzMove, FuzzPropertyKind,
    FuzzPropertyResult, FuzzPropertyStatus, FuzzReport, FuzzStateDiff, FuzzStats, FuzzStatus,
    FuzzTraceStep,
};
use alakir_core::pageserver::{LayerObject, PageServerConfig, PageServerCore};
use alakir_core::safekeeper::{CommittedWalEntry, Lsn, PageId, WalEntry};
use alakir_core::streams::route_partition;
use alakir_core::types::{BranchName, DbName};
use alakir_sdk::fuzz::{
    ActionInput, FuzzModelSpec, ObserveInput, ObserveOutput, ObservedStreamRecord, PropertyKind,
    WorldInject,
};
use alakir_sdk::{Cmd, EffectOutput, Msg, ObjectKey as SdkObjectKey, StepContext, StepInput};
use tokio::sync::Mutex;

use crate::cas::CasStore;
use crate::do_runtime::{CompiledModule, WasmActorEngine};
use crate::neon_compute::{NeonCompute, NeonComputeBackend};
use crate::runtime::BoxFuture;

const FUZZ_MAX_FUEL: u64 = 50_000_000;
const FUZZ_MAX_MEMORY_MB: u32 = 64;

/// Configuration for [`run_wasm_fuzz`].
///
/// Fuzzing is time-driven by default: exploration runs for `duration_ms` and the entire run
/// (exploration + branch/snapshot settling + counterexample shrinking) is capped at `time_limit_ms`.
/// Set `max_steps` only when you want an explicit deterministic step ceiling (e.g. unit tests or replay).
#[derive(Debug, Clone)]
pub struct FuzzConfig {
    pub seed: u64,
    /// Target active fuzzing duration in milliseconds (e.g. 5 minutes = `300_000`).
    pub duration_ms: u64,
    /// Hard wall-clock limit in milliseconds including final settling and shrinking.
    pub time_limit_ms: u64,
    /// Optional deterministic step ceiling (`None` = unlimited, time-driven).
    pub max_steps: Option<u64>,
    pub max_frontier_buckets: usize,
    /// Active steps per branch before settling and consulting the UCB1 bandit to branch.
    pub steps_per_branch: u64,
    /// Enable platform-level fault injection (`FailCmd`, `Ambiguous`, `DuplicateCmd`, `EvictDo`).
    pub enable_faults: bool,
    /// Stop immediately on the first violated property (`false` by default: keep fuzzing for the
    /// full `duration_ms` to uncover additional violated properties and shorter counterexamples).
    pub fail_fast: bool,
}

impl Default for FuzzConfig {
    fn default() -> Self {
        let (duration_ms, time_limit_ms) = alakir_core::fuzz::resolve_time_budget_ms(None, None);
        Self {
            seed: 0x5EED_FA22,
            duration_ms,
            time_limit_ms,
            max_steps: None,
            max_frontier_buckets: 48,
            steps_per_branch: 24,
            enable_faults: true,
            fail_fast: false,
        }
    }
}

// ── In-Memory Branchable Mini-Neon Backend ────────────────────────────────────

struct InMemDbState {
    pageserver: PageServerCore,
    layers: BTreeMap<String, LayerObject>,
    branch_lsns: BTreeMap<String, Lsn>,
}

impl InMemDbState {
    fn new(root_branch: &str) -> Self {
        let mut ps = PageServerCore::new(PageServerConfig::default());
        ps.create_root_timeline(root_branch)
            .expect("create root timeline");
        let mut branch_lsns = BTreeMap::new();
        branch_lsns.insert(root_branch.to_string(), 0);
        Self {
            pageserver: ps,
            layers: BTreeMap::new(),
            branch_lsns,
        }
    }
}

/// Multi-DB, O(1) CoW-branchable in-memory `NeonComputeBackend` built on `PageServerCore`.
pub struct InMemNeonBackend {
    dbs: Mutex<BTreeMap<String, InMemDbState>>,
}

impl Default for InMemNeonBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemNeonBackend {
    pub fn new() -> Self {
        Self {
            dbs: Mutex::new(BTreeMap::new()),
        }
    }

    pub async fn ensure_db(&self, name: &str, root_branch: &str) {
        let mut dbs = self.dbs.lock().await;
        dbs.entry(name.to_string())
            .or_insert_with(|| InMemDbState::new(root_branch));
    }

    /// Capture immutable `(branch, lsn)` snapshot pointers for every DB (O(num_dbs)).
    pub async fn snapshot_handles(&self, active_branch: &str) -> BTreeMap<String, (String, Lsn)> {
        let dbs = self.dbs.lock().await;
        dbs.iter()
            .map(|(db, st)| {
                let lsn = st.branch_lsns.get(active_branch).copied().unwrap_or(0);
                (db.clone(), (active_branch.to_string(), lsn))
            })
            .collect()
    }

    /// O(1) CoW fork of every DB from `handles` onto `new_branch`.
    pub async fn fork_all_from(
        &self,
        handles: &BTreeMap<String, (String, Lsn)>,
        new_branch: &str,
    ) -> Result<(), String> {
        let mut dbs = self.dbs.lock().await;
        for (db, (parent_branch, fork_lsn)) in handles {
            let Some(st) = dbs.get_mut(db) else {
                continue;
            };
            st.pageserver
                .branch_timeline(new_branch, parent_branch, Some(*fork_lsn))
                .map_err(|e| format!("branch_timeline({db}/{new_branch}): {e:?}"))?;
            st.branch_lsns.insert(new_branch.to_string(), *fork_lsn);
        }
        Ok(())
    }
}

impl NeonComputeBackend for InMemNeonBackend {
    fn ensure_awake<'a>(
        &'a self,
        db: &'a DbName,
        branch: &'a BranchName,
    ) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move {
            let mut dbs = self.dbs.lock().await;
            let st = dbs
                .entry(db.0.clone())
                .or_insert_with(|| InMemDbState::new(&branch.0));
            if !st.branch_lsns.contains_key(&branch.0) {
                let _ = st.pageserver.create_root_timeline(&branch.0);
                st.branch_lsns.insert(branch.0.clone(), 0);
            }
            Ok(())
        })
    }

    fn fence_token<'a>(
        &'a self,
        _db: &'a DbName,
        _branch: &'a BranchName,
    ) -> BoxFuture<'a, io::Result<u64>> {
        Box::pin(async { Ok(1) })
    }

    fn committed_lsn<'a>(
        &'a self,
        db: &'a DbName,
        branch: &'a BranchName,
    ) -> BoxFuture<'a, io::Result<Lsn>> {
        Box::pin(async move {
            let dbs = self.dbs.lock().await;
            Ok(dbs
                .get(&db.0)
                .and_then(|st| st.branch_lsns.get(&branch.0))
                .copied()
                .unwrap_or(0))
        })
    }

    fn get_page<'a>(
        &'a self,
        db: &'a DbName,
        branch: &'a BranchName,
        page_id: PageId,
        lsn: Option<Lsn>,
    ) -> BoxFuture<'a, io::Result<(Lsn, Vec<u8>)>> {
        Box::pin(async move {
            let dbs = self.dbs.lock().await;
            let st = dbs
                .get(&db.0)
                .ok_or_else(|| io::Error::other(format!("unknown db {}", db.0)))?;
            let resolved =
                lsn.unwrap_or_else(|| st.branch_lsns.get(&branch.0).copied().unwrap_or(0));
            let bytes = st
                .pageserver
                .get_page_at_lsn(&branch.0, page_id, resolved, |id| st.layers.get(id))
                .map_err(|e| io::Error::other(format!("{e:?}")))?;
            Ok((resolved, bytes))
        })
    }

    fn append_wal<'a>(
        &'a self,
        db: &'a DbName,
        branch: &'a BranchName,
        entry: WalEntry,
    ) -> BoxFuture<'a, Result<CommittedWalEntry, String>> {
        Box::pin(async move {
            let mut dbs = self.dbs.lock().await;
            let st = dbs
                .entry(db.0.clone())
                .or_insert_with(|| InMemDbState::new(&branch.0));
            let cur_lsn = st.branch_lsns.get(&branch.0).copied().unwrap_or(0);
            if let Some(expected) = entry.expected_lsn
                && expected != cur_lsn
            {
                return Err(format!(
                    "lsn_conflict: expected_lsn={expected} current_lsn={cur_lsn}"
                ));
            }
            let next_lsn = cur_lsn + 1;
            let committed = CommittedWalEntry {
                lsn: next_lsn,
                fence_token: entry.fence_token,
                tx_id: entry.tx_id,
                records: entry.records,
            };
            let _ = st.pageserver.create_root_timeline(&branch.0);
            if let Some(flushed) = st
                .pageserver
                .ingest_wal(&branch.0, &committed)
                .map_err(|e| format!("ingest_wal: {e:?}"))?
            {
                st.layers.insert(flushed.id().to_string(), flushed);
            }
            st.branch_lsns.insert(branch.0.clone(), next_lsn);
            Ok(committed)
        })
    }
}

// ── In-Memory Streams & SimWorld ──────────────────────────────────────────────

#[derive(Debug, Clone, Default)]
struct InMemStreams {
    partitions: BTreeMap<String, u32>,
    records: BTreeMap<(String, u32), Vec<ObservedStreamRecord>>,
}

impl InMemStreams {
    fn create(&mut self, name: &str, partitions: u32) {
        self.partitions.insert(name.to_string(), partitions.max(1));
    }

    fn append(
        &mut self,
        stream: &str,
        key: Vec<u8>,
        tags: BTreeMap<String, String>,
        payload: Vec<u8>,
    ) -> Result<(u32, u64), String> {
        let parts = self
            .partitions
            .get(stream)
            .copied()
            .ok_or_else(|| format!("unknown stream '{stream}'"))?;
        let part = route_partition(&key, parts);
        let log = self.records.entry((stream.to_string(), part)).or_default();
        let offset = log.len() as u64;
        log.push(ObservedStreamRecord {
            offset,
            key,
            tags,
            payload,
        });
        Ok((part, offset))
    }

    fn read(&self, stream: &str, partition: u32) -> Vec<ObservedStreamRecord> {
        self.records
            .get(&(stream.to_string(), partition))
            .cloned()
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, Default)]
struct SimDoSlot {
    state: Vec<u8>,
    alarms: BTreeMap<String, u64>,
    destroyed: bool,
}

#[derive(Debug, Clone)]
struct SimLease {
    holder: String,
    fence_token: u64,
    expires_at_ms: u64,
}

/// Every emitted DO `Cmd` enters `SimWorld::in_flight` stamped with `created_at_ms`.
#[derive(Debug, Clone)]
struct PendingCmd {
    source: SdkObjectKey,
    created_at_ms: u64,
    cmd: Cmd,
    /// When `cmd` is a `CallDo` reply routed back to `reply_to` with `effect_id`.
    reply_ctx: Option<(SdkObjectKey, u64)>,
}

impl PendingCmd {
    fn kind_name(&self) -> &'static str {
        match &self.cmd {
            Cmd::ReplyHttp { .. } => "ReplyHttp",
            Cmd::ReplyCall { .. } => "ReplyCall",
            Cmd::CallDo { .. } => "CallDo",
            Cmd::CastDo { .. } => "CastDo",
            Cmd::SendDo { .. } => "SendDo",
            Cmd::HttpFetch { .. } => "HttpFetch",
            Cmd::QueryDb { .. } => "QueryDb",
            Cmd::CasPut { .. } => "CasPut",
            Cmd::CasGet { .. } => "CasGet",
            Cmd::CasPin { .. } => "CasPin",
            Cmd::CasUnpin { .. } => "CasUnpin",
            Cmd::ReadAsset { .. } => "ReadAsset",
            Cmd::AcquireLease { .. } => "AcquireLease",
            Cmd::RenewLease { .. } => "RenewLease",
            Cmd::ReleaseLease { .. } => "ReleaseLease",
            Cmd::StreamAppend { .. } => "StreamAppend",
            Cmd::RunJob { .. } => "RunJob",
            Cmd::SetAlarm { .. } => "SetAlarm",
            Cmd::CancelAlarm { .. } => "CancelAlarm",
            Cmd::DestroySelf => "DestroySelf",
        }
    }

    fn target_label(&self) -> String {
        match &self.cmd {
            Cmd::CallDo { target, .. }
            | Cmd::CastDo { target, .. }
            | Cmd::SendDo { target, .. } => target.timeline_id(),
            Cmd::QueryDb { db, .. } => format!("db:{db}"),
            Cmd::StreamAppend { stream, .. } => format!("stream:{stream}"),
            Cmd::HttpFetch { url, .. } => url.clone(),
            Cmd::AcquireLease { name, .. }
            | Cmd::RenewLease { name, .. }
            | Cmd::ReleaseLease { name, .. } => format!("lease:{name}"),
            Cmd::CasPut { .. } | Cmd::CasGet { .. } => "cas".into(),
            Cmd::ReplyCall { call_id, .. } => format!("call#{call_id}"),
            _ => self.source.timeline_id(),
        }
    }

    fn can_fail(&self) -> bool {
        matches!(
            &self.cmd,
            Cmd::QueryDb { .. }
                | Cmd::StreamAppend { .. }
                | Cmd::CallDo { .. }
                | Cmd::HttpFetch { .. }
                | Cmd::CasPut { .. }
                | Cmd::CasGet { .. }
                | Cmd::AcquireLease { .. }
                | Cmd::RenewLease { .. }
                | Cmd::ReleaseLease { .. }
        )
    }

    fn can_be_ambiguous(&self) -> bool {
        matches!(
            &self.cmd,
            Cmd::QueryDb { .. } | Cmd::StreamAppend { .. } | Cmd::CallDo { .. }
        )
    }

    fn can_duplicate(&self) -> bool {
        matches!(
            &self.cmd,
            Cmd::CastDo { .. } | Cmd::SendDo { .. } | Cmd::StreamAppend { .. }
        )
    }
}

/// Complete, cloneable state of one simulation branch (Mini-Neon lives in shared `PageServerCore`
/// addressed by `db_branch` for O(1) CoW branching).
#[derive(Debug, Clone)]
struct SimWorld {
    branch_id: u64,
    db_branch: String,
    now_ms: u64,
    next_cmd_id: u64,
    next_call_id: u64,
    next_fence_token: u64,
    dos: BTreeMap<String, SimDoSlot>,
    in_flight: BTreeMap<u64, PendingCmd>,
    pending_calls: BTreeMap<u64, (SdkObjectKey, u64)>,
    streams: InMemStreams,
    cas: BTreeMap<String, Vec<u8>>,
    leases: BTreeMap<String, SimLease>,
    lease_hwm: BTreeMap<String, u64>,
    trace: Vec<FuzzTraceStep>,
}

impl SimWorld {
    fn new(spec: &FuzzModelSpec, branch_id: u64, db_branch: String) -> Self {
        let mut streams = InMemStreams::default();
        for s in &spec.streams {
            streams.create(&s.name, s.partitions);
        }
        Self {
            branch_id,
            db_branch,
            now_ms: 1_000,
            next_cmd_id: 1,
            next_call_id: 1,
            next_fence_token: 1,
            dos: BTreeMap::new(),
            in_flight: BTreeMap::new(),
            pending_calls: BTreeMap::new(),
            streams,
            cas: BTreeMap::new(),
            leases: BTreeMap::new(),
            lease_hwm: BTreeMap::new(),
            trace: Vec::new(),
        }
    }

    fn do_key_str(class: &str, id: &str) -> String {
        format!("{class}/{id}")
    }

    fn has_any_alarms(&self) -> bool {
        self.dos.values().any(|slot| !slot.alarms.is_empty())
    }

    fn next_alarm_ms(&self) -> Option<u64> {
        self.dos
            .values()
            .flat_map(|s| s.alarms.values().copied())
            .min()
    }

    fn is_quiescent(&self) -> bool {
        self.in_flight.is_empty() && !self.has_any_alarms()
    }

    fn enqueue_cmds(&mut self, source: &SdkObjectKey, cmds: Vec<Cmd>, diff: &mut FuzzStateDiff) {
        let slot_key = Self::do_key_str(&source.class, &source.id);
        for cmd in cmds {
            match cmd {
                Cmd::ReplyHttp { .. } => {}
                Cmd::SetAlarm { fire_at_ms, tag } => {
                    self.dos
                        .entry(slot_key.clone())
                        .or_default()
                        .alarms
                        .insert(tag.clone(), fire_at_ms);
                    diff.do_changes
                        .push(format!("{slot_key}: SetAlarm({tag} @{fire_at_ms}ms)"));
                }
                Cmd::CancelAlarm { tag } => {
                    if let Some(slot) = self.dos.get_mut(&slot_key) {
                        slot.alarms.remove(&tag);
                    }
                    diff.do_changes
                        .push(format!("{slot_key}: CancelAlarm({tag})"));
                }
                Cmd::DestroySelf => {
                    let slot = self.dos.entry(slot_key.clone()).or_default();
                    slot.destroyed = true;
                    slot.state.clear();
                    slot.alarms.clear();
                    diff.do_changes.push(format!("{slot_key}: DestroySelf"));
                }
                Cmd::ReplyCall { call_id, payload } => {
                    let reply_ctx = self.pending_calls.remove(&call_id);
                    if reply_ctx.is_some() {
                        let id = self.next_cmd_id;
                        self.next_cmd_id += 1;
                        self.in_flight.insert(
                            id,
                            PendingCmd {
                                source: source.clone(),
                                created_at_ms: self.now_ms,
                                cmd: Cmd::ReplyCall { call_id, payload },
                                reply_ctx,
                            },
                        );
                    }
                }
                other => {
                    let id = self.next_cmd_id;
                    self.next_cmd_id += 1;
                    let kind = PendingCmd {
                        source: source.clone(),
                        created_at_ms: self.now_ms,
                        cmd: other,
                        reply_ctx: None,
                    };
                    diff.do_changes.push(format!(
                        "{slot_key}: emitted #{} {} -> {}",
                        id,
                        kind.kind_name(),
                        kind.target_label()
                    ));
                    self.in_flight.insert(id, kind);
                }
            }
        }
        diff.in_flight_count = self.in_flight.len() as u32;
    }
}

#[derive(Clone)]
struct FrontierSnapshot {
    world: SimWorld,
    db_handles: BTreeMap<String, (String, Lsn)>,
    last_obs: ObserveOutput,
}

type SqlObserveCacheKey = (String, String, Lsn, String);
type SqlObserveRows = Vec<Vec<Option<String>>>;

/// Shared execution harness holding the compiled Wasm module and shared CoW Mini-Neon backend.
struct FuzzRuntime {
    engine: Arc<WasmActorEngine>,
    compiled: CompiledModule,
    spec: FuzzModelSpec,
    neon_backend: Arc<InMemNeonBackend>,
    neon_compute: NeonCompute,
    sql_observe_cache: Mutex<BTreeMap<SqlObserveCacheKey, SqlObserveRows>>,
    next_branch_id: u64,
}

impl FuzzRuntime {
    async fn new(wasm_bytes: &[u8]) -> Result<Self, String> {
        static SHARED_ENGINE: std::sync::OnceLock<Result<Arc<WasmActorEngine>, String>> =
            std::sync::OnceLock::new();
        let engine = SHARED_ENGINE
            .get_or_init(|| {
                WasmActorEngine::new()
                    .map(Arc::new)
                    .map_err(|e| e.to_string())
            })
            .as_ref()
            .map(Arc::clone)
            .map_err(Clone::clone)?;
        let digest = CasStore::compute_digest(wasm_bytes);
        let compiled = engine
            .get_or_compile(&digest, wasm_bytes)
            .map_err(|e| e.to_string())?;
        if !engine.has_fuzz_abi(&compiled) {
            return Err(
                "wasm module does not export alakir_fuzz_spec / alakir_fuzz_observe / alakir_fuzz_action"
                    .into(),
            );
        }
        let spec = engine
            .run_fuzz_spec(&compiled, FUZZ_MAX_FUEL, FUZZ_MAX_MEMORY_MB)
            .map_err(|e| format!("alakir_fuzz_spec failed: {e}"))?;
        let neon_backend = Arc::new(InMemNeonBackend::new());
        let backend_dyn: Arc<dyn NeonComputeBackend> = neon_backend.clone();
        let neon_compute = NeonCompute::new(backend_dyn);
        Ok(Self {
            engine,
            compiled,
            spec,
            neon_backend,
            neon_compute,
            sql_observe_cache: Mutex::new(BTreeMap::new()),
            next_branch_id: 1,
        })
    }

    async fn make_initial_world(&mut self, rng: &mut DeterministicRng) -> Result<SimWorld, String> {
        let branch_id = self.next_branch_id;
        self.next_branch_id += 1;
        let db_branch = format!("b{branch_id}");
        for db in &self.spec.databases {
            self.neon_backend.ensure_db(&db.name, &db_branch).await;
            let db_name = DbName(db.name.clone());
            let br_name = BranchName(db_branch.clone());
            for sql in &db.seed_sql {
                self.neon_compute
                    .execute_sql(&db_name, &br_name, sql)
                    .await
                    .map_err(|e| format!("seed SQL on db '{}' failed: {e}", db.name))?;
            }
        }
        let mut world = SimWorld::new(&self.spec, branch_id, db_branch);
        let mut diff = FuzzStateDiff::default();
        for inj in self.spec.initial_injects.clone() {
            self.apply_inject(&mut world, inj, rng, &mut diff).await?;
        }
        Ok(world)
    }

    async fn fork_world(&mut self, snap: &FrontierSnapshot) -> Result<SimWorld, String> {
        let branch_id = self.next_branch_id;
        self.next_branch_id += 1;
        let db_branch = format!("b{branch_id}");
        self.neon_backend
            .fork_all_from(&snap.db_handles, &db_branch)
            .await?;
        let mut w = snap.world.clone();
        w.branch_id = branch_id;
        w.db_branch = db_branch;
        Ok(w)
    }

    fn step_do(
        &self,
        world: &mut SimWorld,
        class: &str,
        id: &str,
        msg: Msg,
        rng: &mut DeterministicRng,
        diff: &mut FuzzStateDiff,
    ) -> Result<(), String> {
        let slot_key = SimWorld::do_key_str(class, id);
        let prev_state = world.dos.entry(slot_key.clone()).or_default().state.clone();
        let seed_bytes = [rng.next_u64().to_le_bytes(), rng.next_u64().to_le_bytes()].concat();
        let self_key = SdkObjectKey::new(self.spec.worker.clone(), class, id);
        let out = self
            .engine
            .run_step(
                &self.compiled,
                &StepInput {
                    class: class.to_string(),
                    state: prev_state.clone(),
                    msg,
                    ctx: StepContext {
                        now_ms: world.now_ms,
                        rng_seed: seed_bytes,
                        env: BTreeMap::new(),
                        self_key: Some(self_key.clone()),
                        worker: self.spec.worker.clone(),
                    },
                },
                FUZZ_MAX_FUEL,
                FUZZ_MAX_MEMORY_MB,
            )
            .map_err(|e| format!("DO step {slot_key} failed: {e}"))?;

        if out.state != prev_state {
            diff.do_changes.push(format!(
                "{slot_key}: state {}B -> {}B",
                prev_state.len(),
                out.state.len()
            ));
        }
        world.dos.entry(slot_key).or_default().state = out.state;
        world.enqueue_cmds(&self_key, out.cmds, diff);
        Ok(())
    }

    async fn apply_inject(
        &self,
        world: &mut SimWorld,
        inject: WorldInject,
        rng: &mut DeterministicRng,
        diff: &mut FuzzStateDiff,
    ) -> Result<(), String> {
        match inject {
            WorldInject::DoMsg { class, id, msg } => {
                self.step_do(world, &class, &id, msg, rng, diff)?;
            }
            WorldInject::ExecSql { db, sql } => {
                self.neon_compute
                    .execute_sql(
                        &DbName(db.clone()),
                        &BranchName(world.db_branch.clone()),
                        &sql,
                    )
                    .await
                    .map_err(|e| format!("ExecSql({db}): {e}"))?;
                diff.db_changes.push(format!("{db}: {sql}"));
            }
            WorldInject::AppendStream {
                stream,
                key,
                tags,
                payload,
            } => {
                let (part, off) = world.streams.append(&stream, key, tags, payload)?;
                diff.stream_changes
                    .push(format!("{stream}[p{part}@{off}]: appended"));
            }
        }
        diff.in_flight_count = world.in_flight.len() as u32;
        Ok(())
    }

    async fn observe_world(&self, world: &SimWorld) -> Result<ObserveOutput, String> {
        let mut do_states = BTreeMap::new();
        for target in &self.spec.observe.dos {
            let k = SimWorld::do_key_str(&target.class, &target.id);
            let bytes = world
                .dos
                .get(&k)
                .map(|s| s.state.clone())
                .unwrap_or_default();
            do_states.insert(k, bytes);
        }
        let mut db_rows = BTreeMap::new();
        let br_name = BranchName(world.db_branch.clone());
        for q in &self.spec.observe.sql {
            let db_name = DbName(q.db.clone());
            let lsn = self
                .neon_backend
                .committed_lsn(&db_name, &br_name)
                .await
                .unwrap_or(0);
            let cache_key = (q.db.clone(), world.db_branch.clone(), lsn, q.sql.clone());
            let cached = { self.sql_observe_cache.lock().await.get(&cache_key).cloned() };
            let rows = if let Some(hit) = cached {
                hit
            } else {
                let res = self
                    .neon_compute
                    .execute_sql(&db_name, &br_name, &q.sql)
                    .await
                    .map_err(|e| format!("observe SQL '{}': {e}", q.alias))?;
                let mut cache = self.sql_observe_cache.lock().await;
                if cache.len() >= 2048 {
                    cache.clear();
                }
                cache.insert(cache_key, res.rows.clone());
                res.rows
            };
            db_rows.insert(q.alias.clone(), rows);
        }
        let mut stream_records = BTreeMap::new();
        for st in &self.spec.observe.streams {
            stream_records.insert(
                st.alias.clone(),
                world.streams.read(&st.stream, st.partition),
            );
        }
        let in_flight_kinds: Vec<String> = world
            .in_flight
            .values()
            .map(|c| c.kind_name().to_string())
            .collect();
        let input = ObserveInput {
            now_ms: world.now_ms,
            is_quiescent: world.is_quiescent(),
            in_flight_count: world.in_flight.len() as u32,
            in_flight_kinds,
            do_states,
            db_rows,
            stream_records,
        };
        self.engine
            .run_fuzz_observe(&self.compiled, &input, FUZZ_MAX_FUEL, FUZZ_MAX_MEMORY_MB)
            .map_err(|e| format!("alakir_fuzz_observe failed: {e}"))
    }

    async fn execute_cmd_success(
        &self,
        world: &mut SimWorld,
        pending: &PendingCmd,
        rng: &mut DeterministicRng,
        diff: &mut FuzzStateDiff,
    ) -> Result<Option<(SdkObjectKey, u64, EffectOutput)>, String> {
        match &pending.cmd {
            Cmd::QueryDb {
                id,
                db,
                sql,
                params,
                ..
            } => {
                let res = self
                    .neon_compute
                    .execute_sql_with_params(
                        &DbName(db.clone()),
                        &BranchName(world.db_branch.clone()),
                        sql,
                        params,
                    )
                    .await;
                let effect_out = match res {
                    Ok(qr) => {
                        diff.db_changes.push(format!("{db}: {sql} [ok]"));
                        EffectOutput::DbRows {
                            columns: qr.columns,
                            rows: qr.rows,
                        }
                    }
                    Err(e) => {
                        diff.db_changes.push(format!("{db}: {sql} [err: {e}]"));
                        EffectOutput::DbErr(e)
                    }
                };
                Ok(Some((pending.source.clone(), *id, effect_out)))
            }
            Cmd::StreamAppend {
                id,
                stream,
                key,
                tags,
                payload,
            } => {
                let out =
                    match world
                        .streams
                        .append(stream, key.clone(), tags.clone(), payload.clone())
                    {
                        Ok((partition, offset)) => {
                            diff.stream_changes
                                .push(format!("{stream}[p{partition}@{offset}]: appended"));
                            EffectOutput::StreamOffset { partition, offset }
                        }
                        Err(e) => EffectOutput::StreamErr(e),
                    };
                Ok(Some((pending.source.clone(), *id, out)))
            }
            Cmd::CastDo { target, payload } => {
                self.step_do(
                    world,
                    &target.class,
                    &target.id,
                    Msg::Cast {
                        from: Some(pending.source.clone()),
                        payload: payload.clone(),
                    },
                    rng,
                    diff,
                )?;
                Ok(None)
            }
            Cmd::SendDo { target, payload } => {
                self.step_do(
                    world,
                    &target.class,
                    &target.id,
                    Msg::Actor {
                        from: pending.source.clone(),
                        payload: payload.clone(),
                    },
                    rng,
                    diff,
                )?;
                Ok(None)
            }
            Cmd::CallDo {
                id,
                target,
                payload,
                ..
            } => {
                let call_id = world.next_call_id;
                world.next_call_id += 1;
                world
                    .pending_calls
                    .insert(call_id, (pending.source.clone(), *id));
                self.step_do(
                    world,
                    &target.class,
                    &target.id,
                    Msg::Call {
                        from: Some(pending.source.clone()),
                        call_id,
                        payload: payload.clone(),
                    },
                    rng,
                    diff,
                )?;
                Ok(None)
            }
            Cmd::ReplyCall { payload, .. } => {
                if let Some((caller, eff_id)) = &pending.reply_ctx {
                    Ok(Some((
                        caller.clone(),
                        *eff_id,
                        EffectOutput::DoReply {
                            payload: payload.clone(),
                        },
                    )))
                } else {
                    Ok(None)
                }
            }
            Cmd::HttpFetch {
                id, url, detached, ..
            } => {
                if *detached {
                    return Ok(None);
                }
                let resp = self
                    .spec
                    .http_mocks
                    .iter()
                    .find(|m| url.starts_with(&m.url_prefix))
                    .map(|m| EffectOutput::Http {
                        status: m.status,
                        headers: BTreeMap::new(),
                        body: m.body.clone(),
                    })
                    .unwrap_or_else(|| EffectOutput::Http {
                        status: 200,
                        headers: BTreeMap::new(),
                        body: Vec::new(),
                    });
                Ok(Some((pending.source.clone(), *id, resp)))
            }
            Cmd::CasPut { id, data } => {
                let digest = CasStore::compute_digest(data).0;
                world.cas.insert(digest.clone(), data.clone());
                Ok(Some((
                    pending.source.clone(),
                    *id,
                    EffectOutput::CasPutOk { digest },
                )))
            }
            Cmd::CasGet { id, digest } => {
                let out = match world.cas.get(digest) {
                    Some(data) => EffectOutput::CasBytes {
                        data: data.clone(),
                        content_type: None,
                    },
                    None => EffectOutput::CasNotFound,
                };
                Ok(Some((pending.source.clone(), *id, out)))
            }
            Cmd::AcquireLease {
                id,
                name,
                holder,
                ttl_ms,
                generation,
            } => {
                let out = if let Some(g) = generation {
                    let hwm = world.lease_hwm.get(name).copied().unwrap_or(0);
                    if *g <= hwm {
                        EffectOutput::LeaseStale {
                            high_water_mark: hwm,
                        }
                    } else if let Some(cur) = world.leases.get(name)
                        && cur.expires_at_ms > world.now_ms
                        && cur.holder != *holder
                    {
                        EffectOutput::LeaseConflict
                    } else {
                        world.lease_hwm.insert(name.clone(), *g);
                        let token = world.next_fence_token;
                        world.next_fence_token += 1;
                        let expires = world.now_ms.saturating_add(*ttl_ms);
                        world.leases.insert(
                            name.clone(),
                            SimLease {
                                holder: holder.clone(),
                                fence_token: token,
                                expires_at_ms: expires,
                            },
                        );
                        EffectOutput::LeaseOk {
                            name: name.clone(),
                            holder: holder.clone(),
                            fence_token: token,
                            expires_at_ms: expires,
                        }
                    }
                } else if let Some(cur) = world.leases.get(name)
                    && cur.expires_at_ms > world.now_ms
                    && cur.holder != *holder
                {
                    EffectOutput::LeaseConflict
                } else {
                    let token = world.next_fence_token;
                    world.next_fence_token += 1;
                    let expires = world.now_ms.saturating_add(*ttl_ms);
                    world.leases.insert(
                        name.clone(),
                        SimLease {
                            holder: holder.clone(),
                            fence_token: token,
                            expires_at_ms: expires,
                        },
                    );
                    EffectOutput::LeaseOk {
                        name: name.clone(),
                        holder: holder.clone(),
                        fence_token: token,
                        expires_at_ms: expires,
                    }
                };
                Ok(Some((pending.source.clone(), *id, out)))
            }
            Cmd::RenewLease {
                id,
                name,
                holder,
                fence_token,
                ttl_ms,
            } => {
                let out = match world.leases.get_mut(name) {
                    Some(cur) if cur.holder == *holder && cur.fence_token == *fence_token => {
                        cur.expires_at_ms = world.now_ms.saturating_add(*ttl_ms);
                        EffectOutput::LeaseOk {
                            name: name.clone(),
                            holder: holder.clone(),
                            fence_token: *fence_token,
                            expires_at_ms: cur.expires_at_ms,
                        }
                    }
                    _ => EffectOutput::LeaseConflict,
                };
                Ok(Some((pending.source.clone(), *id, out)))
            }
            Cmd::ReleaseLease {
                id,
                name,
                holder,
                fence_token,
            } => {
                let matches = world
                    .leases
                    .get(name)
                    .is_some_and(|c| c.holder == *holder && c.fence_token == *fence_token);
                let out = if matches {
                    world.leases.remove(name);
                    EffectOutput::LeaseReleased
                } else {
                    EffectOutput::LeaseConflict
                };
                Ok(Some((pending.source.clone(), *id, out)))
            }
            Cmd::ReadAsset { id, .. } => Ok(Some((
                pending.source.clone(),
                *id,
                EffectOutput::CasNotFound,
            ))),
            Cmd::RunJob { id, .. } => Ok(Some((
                pending.source.clone(),
                *id,
                EffectOutput::JobStarted { job_run_id: 1 },
            ))),
            _ => Ok(None),
        }
    }

    fn cmd_failure_effect(
        pending: &PendingCmd,
        error: &str,
    ) -> Option<(SdkObjectKey, u64, EffectOutput)> {
        match &pending.cmd {
            Cmd::QueryDb { id, .. } => Some((
                pending.source.clone(),
                *id,
                EffectOutput::DbErr(error.to_string()),
            )),
            Cmd::StreamAppend { id, .. } => Some((
                pending.source.clone(),
                *id,
                EffectOutput::StreamErr(error.to_string()),
            )),
            Cmd::CallDo { id, .. } => Some((
                pending.source.clone(),
                *id,
                EffectOutput::DoErr(error.to_string()),
            )),
            Cmd::HttpFetch { id, detached, .. } if !detached => Some((
                pending.source.clone(),
                *id,
                EffectOutput::HttpErr(error.to_string()),
            )),
            Cmd::CasPut { id, .. } | Cmd::CasGet { id, .. } => Some((
                pending.source.clone(),
                *id,
                EffectOutput::CasErr(error.to_string()),
            )),
            Cmd::AcquireLease { id, .. }
            | Cmd::RenewLease { id, .. }
            | Cmd::ReleaseLease { id, .. } => {
                Some((pending.source.clone(), *id, EffectOutput::LeaseConflict))
            }
            _ => None,
        }
    }

    /// Execute one concrete [`FuzzMove`] on `world` (used identically by exploration AND replay/shrinking).
    async fn apply_move(
        &self,
        world: &mut SimWorld,
        mv: &FuzzMove,
        obs_json: &str,
        rng: &mut DeterministicRng,
    ) -> Result<(bool, FuzzStateDiff), String> {
        let mut diff = FuzzStateDiff::default();
        match mv {
            FuzzMove::Action { name, args_json } => {
                let act_out = self
                    .engine
                    .run_fuzz_action(
                        &self.compiled,
                        &ActionInput {
                            name: name.clone(),
                            args_json: args_json.clone(),
                            obs_json: obs_json.to_string(),
                            now_ms: world.now_ms,
                        },
                        FUZZ_MAX_FUEL,
                        FUZZ_MAX_MEMORY_MB,
                    )
                    .map_err(|e| format!("alakir_fuzz_action({name}): {e}"))?;
                if !act_out.enabled {
                    return Ok((false, diff));
                }
                for inj in act_out.injects {
                    self.apply_inject(world, inj, rng, &mut diff).await?;
                }
                Ok((true, diff))
            }
            FuzzMove::CompleteCmd { cmd_id, .. } => {
                let Some(pending) = world.in_flight.remove(cmd_id) else {
                    return Ok((false, diff));
                };
                if let Some((target_do, eff_id, result)) = self
                    .execute_cmd_success(world, &pending, rng, &mut diff)
                    .await?
                {
                    self.step_do(
                        world,
                        &target_do.class,
                        &target_do.id,
                        Msg::EffectResult { id: eff_id, result },
                        rng,
                        &mut diff,
                    )?;
                }
                diff.in_flight_count = world.in_flight.len() as u32;
                Ok((true, diff))
            }
            FuzzMove::FailCmd {
                cmd_id,
                error,
                ambiguous,
                ..
            } => {
                let Some(pending) = world.in_flight.remove(cmd_id) else {
                    return Ok((false, diff));
                };
                if *ambiguous {
                    // Commit side effect first, discard real reply, deliver error to caller!
                    let _ = self
                        .execute_cmd_success(world, &pending, rng, &mut diff)
                        .await?;
                }
                if let Some((target_do, eff_id, err_out)) =
                    Self::cmd_failure_effect(&pending, error)
                {
                    self.step_do(
                        world,
                        &target_do.class,
                        &target_do.id,
                        Msg::EffectResult {
                            id: eff_id,
                            result: err_out,
                        },
                        rng,
                        &mut diff,
                    )?;
                }
                diff.in_flight_count = world.in_flight.len() as u32;
                Ok((true, diff))
            }
            FuzzMove::DuplicateCmd { cmd_id, .. } => {
                let Some(pending) = world.in_flight.get(cmd_id).cloned() else {
                    return Ok((false, diff));
                };
                // Execute a duplicate delivery while leaving the original in-flight (or vice versa).
                let _ = self
                    .execute_cmd_success(world, &pending, rng, &mut diff)
                    .await?;
                diff.in_flight_count = world.in_flight.len() as u32;
                Ok((true, diff))
            }
            FuzzMove::AdvanceClock { delta_ms, .. } => {
                world.now_ms = world.now_ms.saturating_add(*delta_ms);
                let mut due: Vec<(String, String, u64)> = Vec::new();
                for (slot_key, slot) in &world.dos {
                    for (tag, &at_ms) in &slot.alarms {
                        if at_ms <= world.now_ms {
                            due.push((slot_key.clone(), tag.clone(), at_ms));
                        }
                    }
                }
                for (slot_key, tag, at_ms) in due {
                    if let Some(slot) = world.dos.get_mut(&slot_key) {
                        slot.alarms.remove(&tag);
                    }
                    if let Some((class, id)) = slot_key.split_once('/') {
                        self.step_do(
                            world,
                            class,
                            id,
                            Msg::Alarm {
                                tag: tag.clone(),
                                fired_at_ms: at_ms,
                            },
                            rng,
                            &mut diff,
                        )?;
                    }
                }
                diff.in_flight_count = world.in_flight.len() as u32;
                Ok((true, diff))
            }
            FuzzMove::EvictDo { key } => {
                let Some(slot) = world.dos.get(key) else {
                    return Ok((false, diff));
                };
                // Verify serialized state round-trips cleanly via cold `view` probe.
                if let Some((class, id)) = key.split_once('/') {
                    let bytes = slot.state.clone();
                    let _ = self.engine.run_view(
                        &self.compiled,
                        &alakir_sdk::ViewInput {
                            class: class.to_string(),
                            state: bytes.clone(),
                            req: alakir_sdk::HttpRequest::get(0, "/"),
                            ctx: alakir_sdk::ViewContext {
                                now_ms: world.now_ms,
                                env: BTreeMap::new(),
                                self_key: Some(SdkObjectKey::new(
                                    self.spec.worker.clone(),
                                    class,
                                    id,
                                )),
                                worker: self.spec.worker.clone(),
                            },
                        },
                        FUZZ_MAX_FUEL,
                        FUZZ_MAX_MEMORY_MB,
                    );
                    diff.do_changes.push(format!(
                        "{key}: cold evicted & re-hydrated ({}B)",
                        bytes.len()
                    ));
                }
                diff.in_flight_count = world.in_flight.len() as u32;
                Ok((true, diff))
            }
        }
    }

    /// Deterministically drain all remaining `in_flight` commands and due alarms (no new faults)
    /// to evaluate `Eventually` properties on a quiescent world.
    async fn settle_for_eventually(
        &self,
        world: &mut SimWorld,
        rng: &mut DeterministicRng,
    ) -> Result<ObserveOutput, String> {
        let mut guard = 0usize;
        while !world.is_quiescent() && guard < 128 {
            guard += 1;
            if let Some(first_id) = world.in_flight.keys().next().copied() {
                let mv = FuzzMove::CompleteCmd {
                    cmd_id: first_id,
                    kind: String::new(),
                    source: String::new(),
                    target: String::new(),
                    created_at_ms: 0,
                    completed_at_ms: world.now_ms,
                };
                let _ = self.apply_move(world, &mv, "{}", rng).await?;
            } else if let Some(next_at) = world.next_alarm_ms() {
                let delta = next_at.saturating_sub(world.now_ms).max(1);
                let mv = FuzzMove::AdvanceClock {
                    delta_ms: delta,
                    fired_alarms: vec![],
                };
                let _ = self.apply_move(world, &mv, "{}", rng).await?;
            } else {
                break;
            }
        }
        self.observe_world(world).await
    }

    /// Replay a candidate sequence of moves from a fresh initial world and return the trace if it
    /// reproduces `target_prop_id` violation (either `Always` mid-trace or `Eventually` after settle).
    async fn replay_reproduces(
        &mut self,
        moves: &[FuzzMove],
        target_prop_id: &str,
        target_kind: FuzzPropertyKind,
        seed: u64,
    ) -> Result<Option<(String, Vec<FuzzTraceStep>)>, String> {
        let mut rng = DeterministicRng::new(seed);
        let mut world = self.make_initial_world(&mut rng).await?;
        let mut obs = self.observe_world(&world).await?;
        let mut steps = Vec::new();
        for (i, mv) in moves.iter().enumerate() {
            let (applied, diff) = self
                .apply_move(&mut world, mv, &obs.obs_json, &mut rng)
                .await?;
            if !applied {
                continue;
            }
            obs = self.observe_world(&world).await?;
            steps.push(FuzzTraceStep {
                step: (i + 1) as u64,
                now_ms: world.now_ms,
                branch_id: world.branch_id,
                mv: mv.clone(),
                steering_key: obs.steering_key.clone(),
                obs_summary: obs.summary.clone(),
                state_diff: diff,
            });
            if target_kind == FuzzPropertyKind::Always
                && let Some(ev) = obs
                    .properties
                    .iter()
                    .find(|p| p.id == target_prop_id && !p.passed)
            {
                return Ok(Some((
                    ev.message
                        .clone()
                        .unwrap_or_else(|| format!("property '{target_prop_id}' violated")),
                    steps,
                )));
            }
        }
        if target_kind == FuzzPropertyKind::Eventually {
            let settled = if world.is_quiescent() {
                obs
            } else {
                self.settle_for_eventually(&mut world, &mut rng).await?
            };
            if let Some(ev) = settled
                .properties
                .iter()
                .find(|p| p.id == target_prop_id && !p.passed)
            {
                return Ok(Some((
                    ev.message.clone().unwrap_or_else(|| {
                        format!("eventually property '{target_prop_id}' violated")
                    }),
                    steps,
                )));
            }
        }
        Ok(None)
    }

    /// Delta-debugging trace shrinker: tries removing chunks then individual steps while preserving
    /// deterministic reproduction of the exact violated property (stops early at `deadline`).
    async fn shrink_trace(
        &mut self,
        original_steps: &[FuzzTraceStep],
        target_prop_id: &str,
        target_kind: FuzzPropertyKind,
        seed: u64,
        deadline: Instant,
    ) -> Vec<FuzzTraceStep> {
        let mut best_moves: Vec<FuzzMove> = original_steps.iter().map(|s| s.mv.clone()).collect();
        let mut best_trace: Vec<FuzzTraceStep> = original_steps.to_vec();

        // Phase 0: binary-search shortest reproducing prefix (rapidly strips trailing settle noise).
        let (mut lo, mut hi) = (1usize, best_moves.len());
        while lo < hi && Instant::now() < deadline {
            let mid = lo + (hi - lo) / 2;
            if let Ok(Some((_, tr))) = self
                .replay_reproduces(&best_moves[..mid], target_prop_id, target_kind, seed)
                .await
            {
                best_moves = tr.iter().map(|s| s.mv.clone()).collect();
                best_trace = tr;
                hi = best_moves.len();
            } else {
                lo = mid + 1;
            }
        }

        // Phase 1: binary chunk removal (fast for long traces).
        let mut chunk = best_moves.len() / 2;
        while chunk >= 1 && best_moves.len() > 2 && Instant::now() < deadline {
            let mut idx = 0;
            let mut improved = false;
            while idx < best_moves.len() && Instant::now() < deadline {
                let end = (idx + chunk).min(best_moves.len());
                let mut cand = Vec::with_capacity(best_moves.len() - (end - idx));
                cand.extend_from_slice(&best_moves[..idx]);
                cand.extend_from_slice(&best_moves[end..]);
                if !cand.is_empty()
                    && let Ok(Some((_, tr))) = self
                        .replay_reproduces(&cand, target_prop_id, target_kind, seed)
                        .await
                {
                    best_moves = tr.iter().map(|s| s.mv.clone()).collect();
                    best_trace = tr;
                    improved = true;
                    break;
                }
                idx += chunk;
            }
            if !improved {
                chunk /= 2;
            }
        }
        best_trace
    }

    /// Run a settling period on `world`: inject zero new app actions and resolve every in-flight
    /// `PendingCmd` into success, timeout/failure, or ambiguous (up to `fault_budget`), firing due
    /// alarms until quiescent (or `max_settle_steps` reached). Records every settle move onto
    /// `world.trace` and evaluates `Always`, `Sometimes`, and quiescent `Eventually` properties.
    #[allow(clippy::too_many_arguments)]
    async fn settle_world_to_quiescence(
        &self,
        world: &mut SimWorld,
        cfg: &FuzzConfig,
        mut fault_budget: u32,
        max_settle_steps: usize,
        rng: &mut DeterministicRng,
        prop_results: &mut BTreeMap<String, FuzzPropertyResult>,
        stats: &mut FuzzStats,
        seen_buckets: &mut BTreeSet<String>,
        step_counter: &mut u64,
        failures: &mut BTreeMap<String, FuzzFailure>,
    ) -> Result<(), String> {
        if world.is_quiescent() {
            return Ok(());
        }
        let mut obs = self.observe_world(world).await?;
        for _ in 0..max_settle_steps {
            if world.is_quiescent() {
                break;
            }
            let Some(mv) = pick_settle_move(world, cfg, &mut fault_budget, rng) else {
                break;
            };
            let (ok, diff) = self.apply_move(world, &mv, &obs.obs_json, rng).await?;
            if !ok {
                continue;
            }
            *step_counter += 1;
            let step = *step_counter;
            record_move_stats(stats, &mv);
            obs = self.observe_world(world).await?;
            seen_buckets.insert(obs.steering_key.clone());
            world.trace.push(FuzzTraceStep {
                step,
                now_ms: world.now_ms,
                branch_id: world.branch_id,
                mv,
                steering_key: obs.steering_key.clone(),
                obs_summary: obs.summary.clone(),
                state_diff: diff,
            });
            let (_, step_fails) =
                record_property_evals(&obs, world.is_quiescent(), step, &world.trace, prop_results);
            merge_failures(failures, step_fails);
            if cfg.fail_fast && !failures.is_empty() {
                return Ok(());
            }
        }
        Ok(())
    }
}

type FuzzFailure = (String, FuzzPropertyKind, String, Vec<FuzzTraceStep>);

fn merge_failures(failures: &mut BTreeMap<String, FuzzFailure>, new_failures: Vec<FuzzFailure>) {
    for fail in new_failures {
        let prop_id = fail.0.clone();
        match failures.get(&prop_id) {
            Some(existing) if existing.3.len() <= fail.3.len() => {}
            _ => {
                failures.insert(prop_id, fail);
            }
        }
    }
}

fn record_move_stats(stats: &mut FuzzStats, mv: &FuzzMove) {
    stats.total_steps += 1;
    match mv {
        FuzzMove::Action { .. } => stats.actions_run += 1,
        FuzzMove::CompleteCmd { .. } => stats.cmds_completed += 1,
        FuzzMove::FailCmd { ambiguous, .. } => {
            if *ambiguous {
                stats.cmds_ambiguous += 1;
            } else {
                stats.cmds_failed += 1;
            }
        }
        FuzzMove::DuplicateCmd { .. } => stats.cmds_duplicated += 1,
        FuzzMove::AdvanceClock { .. } => stats.clock_jumps += 1,
        FuzzMove::EvictDo { .. } => stats.evictions += 1,
    }
}

fn record_property_evals(
    obs: &ObserveOutput,
    is_quiescent: bool,
    step: u64,
    trace: &[FuzzTraceStep],
    prop_results: &mut BTreeMap<String, FuzzPropertyResult>,
) -> (f64, Vec<FuzzFailure>) {
    let mut reward_delta = 0.0f64;
    let mut failures = Vec::new();
    for ev in &obs.properties {
        let Some(pr) = prop_results.get_mut(&ev.id) else {
            continue;
        };
        match pr.kind {
            FuzzPropertyKind::Always => {
                pr.hits += 1;
                if pr.first_hit_step.is_none() {
                    pr.first_hit_step = Some(step);
                }
                if !ev.passed {
                    pr.status = FuzzPropertyStatus::Failed;
                    let msg = ev
                        .message
                        .clone()
                        .unwrap_or_else(|| format!("always '{}' violated", pr.name));
                    if pr.violation.is_none() {
                        pr.violation = Some(msg.clone());
                    }
                    failures.push((pr.id.clone(), FuzzPropertyKind::Always, msg, trace.to_vec()));
                }
            }
            FuzzPropertyKind::Sometimes => {
                if ev.passed {
                    if pr.status == FuzzPropertyStatus::Unreached {
                        reward_delta += 2.0;
                        pr.first_hit_step = Some(step);
                    }
                    pr.status = FuzzPropertyStatus::Passed;
                    pr.hits += 1;
                }
            }
            FuzzPropertyKind::Eventually => {
                if is_quiescent {
                    pr.hits += 1;
                    if pr.first_hit_step.is_none() {
                        pr.first_hit_step = Some(step);
                    }
                    if !ev.passed {
                        pr.status = FuzzPropertyStatus::Failed;
                        let msg = ev
                            .message
                            .clone()
                            .unwrap_or_else(|| format!("eventually '{}' violated", pr.name));
                        if pr.violation.is_none() {
                            pr.violation = Some(msg.clone());
                        }
                        failures.push((
                            pr.id.clone(),
                            FuzzPropertyKind::Eventually,
                            msg,
                            trace.to_vec(),
                        ));
                    }
                }
            }
        }
    }
    (reward_delta, failures)
}

fn pick_action_move(spec: &FuzzModelSpec, rng: &mut DeterministicRng) -> Option<FuzzMove> {
    if spec.actions.is_empty() {
        return None;
    }
    let act = &spec.actions[rng.gen_range(spec.actions.len())];
    let mut args = serde_json::Map::new();
    for (k, vals) in &act.domains {
        if vals.is_empty() {
            continue;
        }
        let raw = &vals[rng.gen_range(vals.len())];
        let val = serde_json::from_str::<serde_json::Value>(raw)
            .unwrap_or_else(|_| serde_json::Value::String(raw.clone()));
        args.insert(k.clone(), val);
    }
    Some(FuzzMove::Action {
        name: act.name.clone(),
        args_json: serde_json::Value::Object(args).to_string(),
    })
}

fn make_cmd_fail_move(cmd_id: u64, pending: &PendingCmd, rng: &mut DeterministicRng) -> FuzzMove {
    let ambiguous = pending.can_be_ambiguous() && rng.gen_bool(1, 2);
    let timeout = rng.gen_bool(1, 2);
    let error = match &pending.cmd {
        Cmd::QueryDb { .. } => {
            if ambiguous {
                "connection reset after commit (ambiguous)".into()
            } else if timeout {
                "query timeout".into()
            } else {
                "40001: serialization failure".into()
            }
        }
        Cmd::StreamAppend { .. } => "stream write timeout".into(),
        Cmd::CallDo { .. } => "do call timeout".into(),
        Cmd::HttpFetch { .. } => "http fetch timeout".into(),
        _ => "injected transient fault".into(),
    };
    FuzzMove::FailCmd {
        cmd_id,
        kind: pending.kind_name().into(),
        source: pending.source.timeline_id(),
        error,
        ambiguous,
    }
}

/// Settling-period move picker: injects zero new app actions and drains all in-flight `PendingCmd`s
/// into resolved outcomes (success, timeout/failure, or ambiguous) + fires due alarms until quiescent.
fn pick_settle_move(
    world: &SimWorld,
    cfg: &FuzzConfig,
    fault_budget: &mut u32,
    rng: &mut DeterministicRng,
) -> Option<FuzzMove> {
    if !world.in_flight.is_empty() {
        let ids: Vec<u64> = world.in_flight.keys().copied().collect();
        let cmd_id = ids[rng.gen_range(ids.len())];
        let pending = &world.in_flight[&cmd_id];
        if cfg.enable_faults && *fault_budget > 0 && pending.can_fail() && rng.gen_bool(1, 3) {
            *fault_budget -= 1;
            return Some(make_cmd_fail_move(cmd_id, pending, rng));
        }
        return Some(FuzzMove::CompleteCmd {
            cmd_id,
            kind: pending.kind_name().into(),
            source: pending.source.timeline_id(),
            target: pending.target_label(),
            created_at_ms: pending.created_at_ms,
            completed_at_ms: world.now_ms,
        });
    }
    if world.has_any_alarms() {
        let next_at = world.next_alarm_ms().unwrap_or(world.now_ms + 50);
        let delta = next_at.saturating_sub(world.now_ms).max(1);
        let target_ms = world.now_ms.saturating_add(delta);
        let fired: Vec<String> = world
            .dos
            .iter()
            .flat_map(|(k, slot)| {
                slot.alarms
                    .iter()
                    .filter(move |(_, at)| **at <= target_ms)
                    .map(move |(tag, _)| format!("{k}:{tag}"))
            })
            .collect();
        return Some(FuzzMove::AdvanceClock {
            delta_ms: delta,
            fired_alarms: fired,
        });
    }
    None
}

fn pick_move(
    spec: &FuzzModelSpec,
    world: &SimWorld,
    cfg: &FuzzConfig,
    rng: &mut DeterministicRng,
) -> Option<FuzzMove> {
    let has_in_flight = !world.in_flight.is_empty();
    let has_alarms = world.has_any_alarms();
    let has_dos = !world.dos.is_empty();

    // Weighted choice balancing app actions, PendingCmd completions/faults, clock jumps, & evictions.
    let roll = rng.gen_range(100);
    if has_in_flight && roll < 50 {
        let ids: Vec<u64> = world.in_flight.keys().copied().collect();
        let cmd_id = ids[rng.gen_range(ids.len())];
        let pending = &world.in_flight[&cmd_id];

        if cfg.enable_faults {
            let fault_roll = rng.gen_range(100);
            if fault_roll < 15 && pending.can_duplicate() {
                return Some(FuzzMove::DuplicateCmd {
                    cmd_id,
                    kind: pending.kind_name().into(),
                    source: pending.source.timeline_id(),
                });
            }
            if fault_roll < 35 && pending.can_fail() {
                return Some(make_cmd_fail_move(cmd_id, pending, rng));
            }
        }
        return Some(FuzzMove::CompleteCmd {
            cmd_id,
            kind: pending.kind_name().into(),
            source: pending.source.timeline_id(),
            target: pending.target_label(),
            created_at_ms: pending.created_at_ms,
            completed_at_ms: world.now_ms,
        });
    }

    if has_alarms && roll < 68 {
        let next_at = world.next_alarm_ms().unwrap_or(world.now_ms + 50);
        let delta = next_at.saturating_sub(world.now_ms).max(1) + (rng.next_u64() % 25);
        let target_ms = world.now_ms.saturating_add(delta);
        let fired: Vec<String> = world
            .dos
            .iter()
            .flat_map(|(k, slot)| {
                slot.alarms
                    .iter()
                    .filter(move |(_, at)| **at <= target_ms)
                    .map(move |(tag, _)| format!("{k}:{tag}"))
            })
            .collect();
        return Some(FuzzMove::AdvanceClock {
            delta_ms: delta,
            fired_alarms: fired,
        });
    }

    if cfg.enable_faults && has_dos && (68..74).contains(&roll) {
        let keys: Vec<String> = world.dos.keys().cloned().collect();
        let key = keys[rng.gen_range(keys.len())].clone();
        return Some(FuzzMove::EvictDo { key });
    }

    if let Some(act) = pick_action_move(spec, rng) {
        return Some(act);
    }

    if has_in_flight {
        let cmd_id = *world.in_flight.keys().next().unwrap();
        let pending = &world.in_flight[&cmd_id];
        return Some(FuzzMove::CompleteCmd {
            cmd_id,
            kind: pending.kind_name().into(),
            source: pending.source.timeline_id(),
            target: pending.target_label(),
            created_at_ms: pending.created_at_ms,
            completed_at_ms: world.now_ms,
        });
    }

    None
}

fn convert_prop_kind(k: PropertyKind) -> FuzzPropertyKind {
    match k {
        PropertyKind::Always => FuzzPropertyKind::Always,
        PropertyKind::Sometimes => FuzzPropertyKind::Sometimes,
        PropertyKind::Eventually => FuzzPropertyKind::Eventually,
    }
}

/// Run the full UCB1 multi-armed bandit fuzzer against a Wasm module exporting Alakir's Fuzz ABI.
pub async fn run_wasm_fuzz(wasm_bytes: &[u8], cfg: FuzzConfig) -> Result<FuzzReport, String> {
    let mut rt = FuzzRuntime::new(wasm_bytes).await?;
    let start = Instant::now();
    let mut rng = DeterministicRng::new(cfg.seed);

    let mut prop_results: BTreeMap<String, FuzzPropertyResult> = BTreeMap::new();
    for decl in &rt.spec.properties {
        let kind = convert_prop_kind(decl.kind);
        let initial_status = match kind {
            FuzzPropertyKind::Sometimes => FuzzPropertyStatus::Unreached,
            FuzzPropertyKind::Always | FuzzPropertyKind::Eventually => FuzzPropertyStatus::Passed,
        };
        prop_results.insert(
            decl.id.clone(),
            FuzzPropertyResult {
                id: decl.id.clone(),
                name: decl.name.clone(),
                what: decl.what.clone(),
                kind,
                status: initial_status,
                hits: 0,
                first_hit_step: None,
                violation: None,
            },
        );
    }

    let mut stats = FuzzStats::default();
    let mut bandit = BanditFrontier::new(BanditConfig {
        max_buckets: cfg.max_frontier_buckets,
        ..Default::default()
    });
    let mut frontier: BTreeMap<String, FrontierSnapshot> = BTreeMap::new();

    let mut world = rt.make_initial_world(&mut rng).await?;
    let mut obs = rt.observe_world(&world).await?;
    let init_handles = rt.neon_backend.snapshot_handles(&world.db_branch).await;
    bandit.observe(&obs.steering_key);
    frontier.insert(
        obs.steering_key.clone(),
        FrontierSnapshot {
            world: world.clone(),
            db_handles: init_handles,
            last_obs: obs.clone(),
        },
    );
    let mut seen_buckets: BTreeSet<String> = BTreeSet::new();
    seen_buckets.insert(obs.steering_key.clone());

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum BranchPhase {
        Active,
        Settling {
            fault_budget: u32,
            steps_left: u32,
            switch_after: bool,
        },
    }

    let hard_deadline = start + Duration::from_millis(cfg.time_limit_ms);
    let fuzz_start = Instant::now();
    let fuzz_deadline = (fuzz_start + Duration::from_millis(cfg.duration_ms)).min(hard_deadline);
    let mut active_arm = obs.steering_key.clone();
    let mut branch_reward = 0.0f64;
    let mut steps_on_branch = 0u64;
    let mut settled_mid_branch = false;
    let mut phase = BranchPhase::Active;
    let mut failures: BTreeMap<String, FuzzFailure> = BTreeMap::new();
    let mut step_counter = 0u64;

    loop {
        if Instant::now() >= fuzz_deadline {
            break;
        }
        if let Some(max_steps) = cfg.max_steps
            && step_counter >= max_steps
        {
            break;
        }

        // Transition Active -> Settling mid-branch (then continue Active post-settle) and at
        // end-of-branch (then switch arms via UCB1 bandit once quiescent).
        if phase == BranchPhase::Active {
            let mid_point = (cfg.steps_per_branch / 2).max(4);
            if !settled_mid_branch && steps_on_branch >= mid_point && !world.is_quiescent() {
                settled_mid_branch = true;
                phase = BranchPhase::Settling {
                    fault_budget: if cfg.enable_faults {
                        rng.gen_range(3) as u32
                    } else {
                        0
                    },
                    steps_left: 32,
                    switch_after: false,
                };
            } else if steps_on_branch >= cfg.steps_per_branch {
                if !world.is_quiescent() {
                    phase = BranchPhase::Settling {
                        fault_budget: if cfg.enable_faults {
                            rng.gen_range(3) as u32
                        } else {
                            0
                        },
                        steps_left: 64,
                        switch_after: true,
                    };
                } else if !frontier.is_empty() {
                    bandit.record_reward(&active_arm, branch_reward);
                    if let Some(next_key) = bandit.select().map(str::to_string)
                        && let Some(snap) = frontier.get(&next_key).cloned()
                    {
                        world = rt.fork_world(&snap).await?;
                        obs = snap.last_obs;
                        active_arm = next_key;
                        branch_reward = 0.0;
                        steps_on_branch = 0;
                        settled_mid_branch = false;
                        stats.branches_created += 1;
                    }
                }
            }
        }

        // Pick next move according to Active vs Settling phase.
        let mut applied_mv: Option<(FuzzMove, FuzzStateDiff)> = None;
        match &mut phase {
            BranchPhase::Settling {
                fault_budget,
                steps_left,
                ..
            } => {
                if !world.is_quiescent() && *steps_left > 0 {
                    *steps_left -= 1;
                    if let Some(mv) = pick_settle_move(&world, &cfg, fault_budget, &mut rng) {
                        let (ok, diff) = rt
                            .apply_move(&mut world, &mv, &obs.obs_json, &mut rng)
                            .await?;
                        if ok {
                            applied_mv = Some((mv, diff));
                        }
                    }
                }
            }
            BranchPhase::Active => {
                // Try up to 4 move draws in case an action's precondition (`when`) is disabled.
                for _ in 0..4 {
                    let Some(mv) = pick_move(&rt.spec, &world, &cfg, &mut rng) else {
                        break;
                    };
                    let (ok, diff) = rt
                        .apply_move(&mut world, &mv, &obs.obs_json, &mut rng)
                        .await?;
                    if ok {
                        applied_mv = Some((mv, diff));
                        break;
                    }
                }
            }
        }
        let Some((mv, diff)) = applied_mv else {
            // Quiescent or no enabled move -> transition out of Settling or force branch end.
            match phase {
                BranchPhase::Settling { switch_after, .. } => {
                    phase = BranchPhase::Active;
                    if switch_after {
                        steps_on_branch = cfg.steps_per_branch;
                    }
                }
                BranchPhase::Active => {
                    steps_on_branch = cfg.steps_per_branch;
                }
            }
            continue;
        };

        step_counter += 1;
        let step = step_counter;
        record_move_stats(&mut stats, &mv);
        if phase == BranchPhase::Active {
            steps_on_branch += 1;
        }

        obs = rt.observe_world(&world).await?;
        world.trace.push(FuzzTraceStep {
            step,
            now_ms: world.now_ms,
            branch_id: world.branch_id,
            mv,
            steering_key: obs.steering_key.clone(),
            obs_summary: obs.summary.clone(),
            state_diff: diff,
        });

        // Evaluate Always / Sometimes / Eventually properties before updating frontier so broken
        // states don't pollute healthy frontier snapshots.
        let (reward_delta, step_fails) = record_property_evals(
            &obs,
            world.is_quiescent(),
            step,
            &world.trace,
            &mut prop_results,
        );
        branch_reward += reward_delta;
        let step_had_failure = !step_fails.is_empty();
        if step_had_failure {
            merge_failures(&mut failures, step_fails);
            if cfg.fail_fast {
                break;
            }
        }

        // Update bandit frontier & rewards (skip adding already-broken states to frontier).
        if !step_had_failure {
            let (is_new, evicted) = bandit.observe(&obs.steering_key);
            if let Some(ev_key) = evicted {
                frontier.remove(&ev_key);
            }
            if seen_buckets.insert(obs.steering_key.clone()) {
                branch_reward += 1.0;
            }
            if is_new || !frontier.contains_key(&obs.steering_key) {
                let db_handles = rt.neon_backend.snapshot_handles(&world.db_branch).await;
                frontier.insert(
                    obs.steering_key.clone(),
                    FrontierSnapshot {
                        world: world.clone(),
                        db_handles,
                        last_obs: obs.clone(),
                    },
                );
            }
        } else {
            seen_buckets.insert(obs.steering_key.clone());
            // Let a broken branch settle to check `Eventually` properties, then switch to a fresh arm.
            if phase == BranchPhase::Active {
                if !world.is_quiescent() {
                    phase = BranchPhase::Settling {
                        fault_budget: if cfg.enable_faults {
                            rng.gen_range(2) as u32
                        } else {
                            0
                        },
                        steps_left: 48,
                        switch_after: true,
                    };
                } else {
                    steps_on_branch = cfg.steps_per_branch;
                }
            }
        }

        // Complete settling phase immediately once quiescent (or budget exhausted).
        if let BranchPhase::Settling {
            steps_left,
            switch_after,
            ..
        } = phase
            && (world.is_quiescent() || steps_left == 0)
        {
            phase = BranchPhase::Active;
            if switch_after && !frontier.is_empty() {
                bandit.record_reward(&active_arm, branch_reward);
                if let Some(next_key) = bandit.select().map(str::to_string)
                    && let Some(snap) = frontier.get(&next_key).cloned()
                {
                    world = rt.fork_world(&snap).await?;
                    obs = snap.last_obs;
                    active_arm = next_key;
                    branch_reward = 0.0;
                    steps_on_branch = 0;
                    settled_mid_branch = false;
                    stats.branches_created += 1;
                }
            }
        }
    }

    // End-of-branch settling period on the final active branch (resolves all pending cmds into
    // failed/timeout/success + fires alarms until quiescent).
    if !(cfg.fail_fast && !failures.is_empty()) {
        bandit.record_reward(&active_arm, branch_reward);
        let fault_budget = if cfg.enable_faults {
            rng.gen_range(3) as u32
        } else {
            0
        };
        rt.settle_world_to_quiescence(
            &mut world,
            &cfg,
            fault_budget,
            64,
            &mut rng,
            &mut prop_results,
            &mut stats,
            &mut seen_buckets,
            &mut step_counter,
            &mut failures,
        )
        .await?;
    }

    // Settling period from each interesting non-quiescent frontier snapshot (O(1) CoW fork),
    // ensuring `Eventually` properties hold when any discovered interesting state drains to rest.
    if !(cfg.fail_fast && !failures.is_empty()) {
        let interesting_snaps: Vec<FrontierSnapshot> = frontier
            .values()
            .filter(|snap| !snap.world.is_quiescent())
            .cloned()
            .collect();
        for snap in interesting_snaps {
            if Instant::now() >= hard_deadline || (cfg.fail_fast && !failures.is_empty()) {
                break;
            }
            let mut snap_world = rt.fork_world(&snap).await?;
            stats.branches_created += 1;
            let fault_budget = if cfg.enable_faults {
                rng.gen_range(3) as u32
            } else {
                0
            };
            rt.settle_world_to_quiescence(
                &mut snap_world,
                &cfg,
                fault_budget,
                64,
                &mut rng,
                &mut prop_results,
                &mut stats,
                &mut seen_buckets,
                &mut step_counter,
                &mut failures,
            )
            .await?;
        }
    }

    let failure_list: Vec<FuzzFailure> = failures.into_values().collect();
    let total_failures = failure_list.len();
    let mut counterexamples = Vec::with_capacity(total_failures);
    for (idx, (prop_id, prop_kind, message, orig_trace)) in failure_list.into_iter().enumerate() {
        let prop_name = prop_results
            .get(&prop_id)
            .map(|p| p.name.clone())
            .unwrap_or_else(|| prop_id.clone());
        let original_steps = orig_trace.len() as u64;
        let remaining_items = (total_failures - idx) as u32;
        let now = Instant::now();
        let per_item_deadline = hard_deadline
            .checked_duration_since(now)
            .map(|rem| now + rem / remaining_items.max(1))
            .unwrap_or(now);
        let minimized_steps = rt
            .shrink_trace(
                &orig_trace,
                &prop_id,
                prop_kind,
                cfg.seed,
                per_item_deadline,
            )
            .await;
        counterexamples.push(FuzzCounterexample {
            property_id: prop_id,
            property_name: prop_name,
            message,
            seed: cfg.seed,
            original_steps,
            minimized_steps,
        });
    }
    let counterexample = counterexamples.first().cloned();

    stats.unique_buckets = seen_buckets.len() as u64;
    stats.elapsed_ms = start.elapsed().as_millis() as u64;
    stats.top_buckets = bandit.top_stats(8);

    let properties: Vec<FuzzPropertyResult> = prop_results.into_values().collect();
    let any_failed = !counterexamples.is_empty()
        || properties
            .iter()
            .any(|p| p.status != FuzzPropertyStatus::Passed);
    let status = if any_failed {
        FuzzStatus::Failed
    } else {
        FuzzStatus::Passed
    };

    Ok(FuzzReport {
        model_name: rt.spec.name,
        seed: cfg.seed,
        status,
        properties,
        stats,
        counterexample,
        counterexamples,
    })
}

/// Run `workers` parallel deterministic seeds (`seed + 0..workers`) and merge property coverage,
/// exploration stats, and distinct property counterexamples across all workers (aborts early only
/// when `cfg.fail_fast` is set).
pub async fn run_wasm_fuzz_parallel(
    wasm_bytes: &[u8],
    cfg: FuzzConfig,
    workers: usize,
) -> Result<FuzzReport, String> {
    let workers = workers.max(1);
    if workers == 1 {
        return run_wasm_fuzz(wasm_bytes, cfg).await;
    }

    let fail_fast = cfg.fail_fast;
    let start = Instant::now();
    let shared_wasm = Arc::new(wasm_bytes.to_vec());
    let mut set = tokio::task::JoinSet::new();
    for i in 0..workers {
        let bytes = Arc::clone(&shared_wasm);
        let mut wcfg = cfg.clone();
        wcfg.seed = cfg.seed.wrapping_add(i as u64);
        set.spawn(async move { run_wasm_fuzz(&bytes, wcfg).await });
    }

    let mut reports = Vec::with_capacity(workers);
    while let Some(joined) = set.join_next().await {
        let rep = joined.map_err(|e| format!("fuzz worker panicked: {e}"))??;
        if fail_fast && !rep.all_counterexamples().is_empty() {
            set.abort_all();
            return Ok(rep);
        }
        reports.push(rep);
    }

    let mut merged = reports.remove(0);
    let mut best_ces: BTreeMap<String, FuzzCounterexample> = BTreeMap::new();
    for ce in merged.all_counterexamples().into_iter().cloned() {
        best_ces.insert(ce.property_id.clone(), ce);
    }
    for other in reports {
        merged.stats.total_steps += other.stats.total_steps;
        merged.stats.branches_created += other.stats.branches_created;
        merged.stats.unique_buckets = merged.stats.unique_buckets.max(other.stats.unique_buckets);
        merged.stats.actions_run += other.stats.actions_run;
        merged.stats.cmds_completed += other.stats.cmds_completed;
        merged.stats.cmds_failed += other.stats.cmds_failed;
        merged.stats.cmds_ambiguous += other.stats.cmds_ambiguous;
        merged.stats.cmds_duplicated += other.stats.cmds_duplicated;
        merged.stats.clock_jumps += other.stats.clock_jumps;
        merged.stats.evictions += other.stats.evictions;

        for ce in other.all_counterexamples().into_iter().cloned() {
            match best_ces.get(&ce.property_id) {
                Some(cur) if cur.minimized_steps.len() <= ce.minimized_steps.len() => {}
                _ => {
                    best_ces.insert(ce.property_id.clone(), ce);
                }
            }
        }

        for op in other.properties {
            if let Some(mp) = merged.properties.iter_mut().find(|p| p.id == op.id) {
                mp.hits += op.hits;
                mp.first_hit_step = match (mp.first_hit_step, op.first_hit_step) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
                if mp.kind == FuzzPropertyKind::Sometimes && op.status == FuzzPropertyStatus::Passed
                {
                    mp.status = FuzzPropertyStatus::Passed;
                } else if op.status == FuzzPropertyStatus::Failed {
                    mp.status = FuzzPropertyStatus::Failed;
                    mp.violation = mp.violation.take().or(op.violation);
                }
            }
        }
    }
    merged.counterexamples = best_ces.into_values().collect();
    merged.counterexample = merged.counterexamples.first().cloned();
    merged.stats.elapsed_ms = start.elapsed().as_millis() as u64;
    merged.status = if merged.counterexamples.is_empty()
        && merged
            .properties
            .iter()
            .all(|p| p.status == FuzzPropertyStatus::Passed)
    {
        FuzzStatus::Passed
    } else {
        FuzzStatus::Failed
    };
    Ok(merged)
}

/// Render a human-friendly, scannable terminal report for `alakir fuzz` and CI logs.
pub fn format_fuzz_report(report: &FuzzReport, wasm_hint: &str, color: bool) -> String {
    let paint = |code: &str, text: &str| -> String {
        if color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    };
    let bold = |s: &str| paint("1", s);
    let dim = |s: &str| paint("2", s);
    let green = |s: &str| paint("1;32", s);
    let red = |s: &str| paint("1;31", s);
    let yellow = |s: &str| paint("1;33", s);
    let cyan = |s: &str| paint("1;36", s);
    let magenta = |s: &str| paint("1;35", s);

    let mut out = String::new();
    let verdict = match report.status {
        FuzzStatus::Passed => green("PASS"),
        FuzzStatus::Failed => red("FAIL"),
        FuzzStatus::Timeout => yellow("TIMEOUT"),
    };
    let s = &report.stats;
    out.push_str(&format!(
        "{} {} {}\n",
        dim("──"),
        bold(&format!("alakir fuzz · {}", report.model_name)),
        dim("────────────────────────────────────────")
    ));
    out.push_str(&format!(
        "  {}  seed={} · {} · {} steps · {} branches · {} buckets\n",
        verdict,
        bold(&report.seed.to_string()),
        bold(&alakir_core::fuzz::format_duration_ms(s.elapsed_ms)),
        s.total_steps,
        s.branches_created,
        s.unique_buckets,
    ));
    out.push_str(&format!(
        "  {}\n\n",
        dim(&format!(
            "cmds: {} ok · {} fail · {} ambig · {} dup · {} clock · {} evict",
            s.cmds_completed,
            s.cmds_failed,
            s.cmds_ambiguous,
            s.cmds_duplicated,
            s.clock_jumps,
            s.evictions
        ))
    ));

    out.push_str(&format!("{}\n", bold("Properties")));
    let mut props = report.properties.clone();
    props.sort_by_key(|p| (p.kind, p.id.clone()));
    for p in &props {
        let (icon, status_note) = match p.status {
            FuzzPropertyStatus::Passed => (green("✓"), String::new()),
            FuzzPropertyStatus::Failed => (red("✗"), red("  FAILED")),
            FuzzPropertyStatus::Unreached => (yellow("○"), yellow("  unreached")),
        };
        let kind_lbl = match p.kind {
            FuzzPropertyKind::Always => cyan("ALWAYS    "),
            FuzzPropertyKind::Eventually => magenta("EVENTUALLY"),
            FuzzPropertyKind::Sometimes => dim("SOMETIMES "),
        };
        out.push_str(&format!(
            "  {} {}  {:<44} {:>5} hits{}\n",
            icon, kind_lbl, p.name, p.hits, status_note
        ));
        if let Some(v) = &p.violation {
            out.push_str(&format!("               {} {}\n", red("└─"), red(v)));
        }
    }

    for (ce_idx, ce) in report.all_counterexamples().into_iter().enumerate() {
        let heading = if report.all_counterexamples().len() > 1 {
            format!("Counterexample #{} · {}", ce_idx + 1, ce.property_name)
        } else {
            format!("Counterexample · {}", ce.property_name)
        };
        out.push_str(&format!(
            "\n{} {}\n",
            red(&heading),
            dim(&format!(
                "(shrunk {} → {} steps, seed={})",
                ce.original_steps,
                ce.minimized_steps.len(),
                ce.seed
            ))
        ));
        out.push_str(&format!("  {}\n\n", red(&ce.message)));

        for (idx, st) in ce.minimized_steps.iter().enumerate() {
            let (tag, detail) = match &st.mv {
                FuzzMove::Action { name, args_json } => {
                    (magenta("ACTION   "), format!("{name}({args_json})"))
                }
                FuzzMove::CompleteCmd {
                    cmd_id,
                    kind,
                    target,
                    created_at_ms,
                    completed_at_ms,
                    ..
                } => (
                    green("CMD OK   "),
                    format!(
                        "#{cmd_id} {kind} -> {target} (+{}ms)",
                        completed_at_ms.saturating_sub(*created_at_ms)
                    ),
                ),
                FuzzMove::FailCmd {
                    cmd_id,
                    kind,
                    error,
                    ambiguous,
                    ..
                } => (
                    red(if *ambiguous { "AMBIGUOUS" } else { "CMD FAIL " }),
                    format!("#{cmd_id} {kind}: {error}"),
                ),
                FuzzMove::DuplicateCmd {
                    cmd_id,
                    kind,
                    source,
                } => (
                    yellow("DUP CMD  "),
                    format!("#{cmd_id} {kind} from {source}"),
                ),
                FuzzMove::AdvanceClock {
                    delta_ms,
                    fired_alarms,
                } => {
                    let al = if fired_alarms.is_empty() {
                        String::new()
                    } else {
                        format!(" · {} alarm(s)", fired_alarms.len())
                    };
                    (cyan("CLOCK    "), format!("+{delta_ms}ms{al}"))
                }
                FuzzMove::EvictDo { key } => (dim("EVICT    "), format!("cold wake {key}")),
            };
            let marker = if idx + 1 == ce.minimized_steps.len() {
                red("▶")
            } else {
                " ".to_string()
            };
            out.push_str(&format!(
                " {} {:>3}  {:>7}  {}  {}\n",
                marker,
                dim(&format!("#{}", idx + 1)),
                dim(&format!("+{}ms", st.now_ms)),
                tag,
                detail
            ));
            if !st.obs_summary.is_empty() {
                out.push_str(&format!(
                    "                    {}\n",
                    dim(&format!("obs: {}", st.obs_summary))
                ));
            }
            for line in &st.state_diff.do_changes {
                out.push_str(&format!("                    {} {line}\n", magenta("do:")));
            }
            for line in &st.state_diff.db_changes {
                out.push_str(&format!("                    {} {line}\n", cyan("db:")));
            }
            for line in &st.state_diff.stream_changes {
                out.push_str(&format!("                    {} {line}\n", yellow("st:")));
            }
        }
    }

    if !report.all_green() {
        out.push_str(&format!(
            "\n{}\n  alakir fuzz {} --seed {} --max-steps {}\n",
            bold("Replay"),
            wasm_hint,
            report.seed,
            report.stats.total_steps.max(1)
        ));
    }

    out
}
