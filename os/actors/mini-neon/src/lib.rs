#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]

//! Resident `mini-neon` Postgres WebAssembly actor for AlakirOS (`wasm32-unknown-unknown`, zero host imports).
//!
//! Runs unmodified `alakir_core::safekeeper::SafekeeperGroup` + `alakir_core::pageserver::PageServerCore`
//! inside Ring-3 Wasm with:
//! - Raw 4 KiB VirtIO-Blk WAL persistence + A/B CRC32C meta superblocks (`LBAs 0..64`)
//! - Strict monotonic Chubby compute fencing (`FencedRejection` -> PG error `40001`)
//! - O(1) Copy-on-Write timeline branching (`BRANCH <name> [AT LSN <n>]`) and time-travel `GetPage@LSN`
//! - Real TLS 1.3 + AWS SigV4 S3 immutable `DeltaLayer` uploads (`FLUSH S3`) and cold layer hydration (`GET`)
//! - Native PostgreSQL v3 wire protocol (`:5432`) and HTTP `/pg/*` control endpoints

mod codec;
mod page_store;
mod pgwire;
mod sql;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;

use alakir_core::pageserver::{
    EphemeralLayer, LayerObject, PageServerConfig, PageServerCore, PageServerError, Timeline,
};
use alakir_core::raft::{RaftConfig, RaftEvent};
use alakir_core::safekeeper::{CommittedWalEntry, Lsn, PageId, SafekeeperGroup, WalEntry, WalRecord};
use alakir_core::types::NodeId;
use alakir_os_abi::{
    ActorInput, BLOCK_SIZE, CmdBatchWriter, EGRESS_TARGET_S3, FmtBuf, MAX_ACTOR_IO_LEN,
    is_valid_app_name,
};

use codec::{
    META_LBA_A, META_LBA_B, MetaSnapshot, TOTAL_LBAS, WAL_LBA_START, WAL_SLOTS, WalBlockRecord,
    decode_meta_block, decode_s3_delta_layer, decode_wal_block, encode_meta_block,
    encode_s3_delta_layer, encode_wal_block, pick_latest_meta,
};
use page_store::{
    CATALOG_PAGE, MAX_TABLES, SLOT_BYTES, decode_catalog, decode_rows, encode_catalog_slot,
    encode_deleted_row_slot, encode_row_slot, find_free_row_slot,
};
use pgwire::PgWireBuf;
use sql::{Stmt, parse_sql};

const MAX_QUEUED_REQS: usize = 8;
const MAX_WAL_RECORDS_PER_ENTRY: usize = 6;
const MAX_LAYER_CACHE_ENTRIES: usize = 16;
const MIN_PUMP_BATCH_BYTES: usize = codec::MAX_DELTA_LAYER_BYTES + 320;
const ERROR_REPLY_HEADROOM: usize = 1024;
const _: () = assert!(MIN_PUMP_BATCH_BYTES <= MAX_ACTOR_IO_LEN);
const TASK_WATCHDOG_MS: u64 = 4_750;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplyKind {
    PgWire,
    HttpText,
}

#[derive(Clone)]
struct IncomingReq {
    req_id: u64,
    kind: ReplyKind,
    privileged: bool,
    branch: String,
    sql: String,
}

enum BootPhase {
    Uninitialized,
    Recovering {
        meta_a: Option<MetaSnapshot>,
        meta_b: Option<MetaSnapshot>,
        next_wal_lba: u64,
        wal_records: Vec<WalBlockRecord>,
    },
    Running,
    Failed(&'static str),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IoOp {
    FlushBeforeRecover,
    ReadMetaA,
    ReadMetaB,
    ScanWal(u64),
    WriteWal,
    FlushWal,
    WriteMeta,
    FlushMeta,
}

enum MetaRollback {
    Branch {
        new_branch: String,
    },
    FlushS3 {
        timeline: String,
        prev_timeline: Box<Timeline>,
        prev_sk_flushed_lsn: Lsn,
        layer_id: String,
        chunks_flushed: usize,
        continue_flush: bool,
    },
}

enum ActiveTask {
    /// Writing a committed WAL entry (BlockWrite + BlockFlush) before ingesting & replying.
    CommitWal {
        req: IncomingReq,
        timeline: String,
        committed: CommittedWalEntry,
        tag: String,
        slot_idx: usize,
        prev_wal_seq: u64,
        prev_fence: u64,
        prev_sk: Box<SafekeeperGroup>,
    },
    /// Writing updated A/B Meta Superblock (after `BRANCH` or `FLUSH S3`).
    CommitMeta {
        req: IncomingReq,
        next_seq: u64,
        reply_tag: String,
        rollback: MetaRollback,
    },
    /// Uploading a flushed `DeltaLayer` chunk to S3 via TLS 1.3 + AWS SigV4 `PUT`.
    UploadS3 {
        req: IncomingReq,
        io_id: u64,
        timeline: String,
        prev_timeline: Box<Timeline>,
        layer: Box<LayerObject>,
        chunks_flushed: usize,
        continue_flush: bool,
    },
    /// Hydrating a cold S3 `DeltaLayer` via `GET`, then resuming `req` seamlessly.
    FetchS3ForReq {
        req: IncomingReq,
        io_id: u64,
        layer_id: String,
        fetches_done: usize,
    },
}

#[derive(Clone)]
struct WalSlotOccupancy {
    timeline_id: String,
    lsn: Lsn,
}

struct MiniNeonActor {
    phase: BootPhase,
    pageserver: PageServerCore,
    safekeepers: BTreeMap<String, SafekeeperGroup>,
    layer_cache: BTreeMap<String, LayerObject>,
    layer_cache_order: VecDeque<String>,
    wal_slots: Vec<Option<WalSlotOccupancy>>,
    meta_seq: u64,
    wal_seq: u64,
    active_fence: u64,
    next_tx_id: u64,
    next_io_id: u64,
    s3_puts: u64,
    s3_gets: u64,
    now_ms: u64,
    task_started_ms: u64,
    io_inflight: Option<(u64, IoOp)>,
    active_task: Option<ActiveTask>,
    queued_reqs: VecDeque<IncomingReq>,
}

fn new_elected_safekeeper(timeline_id: &str, fork_lsn: Lsn, fence_token: u64) -> SafekeeperGroup {
    let mut voters = BTreeSet::new();
    voters.insert(NodeId(1));
    let mut sk = if fork_lsn > 0 {
        SafekeeperGroup::new_branched(
            timeline_id,
            fork_lsn,
            NodeId(1),
            voters,
            RaftConfig::default(),
            0x4E45_4F4E,
        )
    } else {
        SafekeeperGroup::new(
            timeline_id,
            NodeId(1),
            voters,
            RaftConfig::default(),
            0x4E45_4F4E,
        )
    };
    // Elect single-node Safekeeper Raft leader deterministically.
    for _ in 0..32 {
        if sk.is_leader() {
            break;
        }
        let _ = sk.step(RaftEvent::Tick);
    }
    sk.horizon.max_fence_token = fence_token;
    sk
}

impl MiniNeonActor {
    fn new() -> Self {
        // Keep auto-flush disabled until explicit `FLUSH S3` so small writes stay deterministic
        // unless operator flushes; we still flush through unmodified `PageServerCore::flush_ephemeral`.
        let cfg = PageServerConfig {
            flush_threshold_entries: usize::MAX,
            ..Default::default()
        };
        Self {
            phase: BootPhase::Uninitialized,
            pageserver: PageServerCore::new(cfg),
            safekeepers: BTreeMap::new(),
            layer_cache: BTreeMap::new(),
            layer_cache_order: VecDeque::new(),
            wal_slots: vec![None; WAL_SLOTS as usize],
            meta_seq: 0,
            wal_seq: 0,
            active_fence: 1,
            next_tx_id: 1,
            next_io_id: 1,
            s3_puts: 0,
            s3_gets: 0,
            now_ms: 0,
            task_started_ms: 0,
            io_inflight: None,
            active_task: None,
            queued_reqs: VecDeque::new(),
        }
    }

    fn cache_insert(&mut self, layer_id: String, obj: LayerObject) {
        if !self.layer_cache.contains_key(&layer_id) {
            while self.layer_cache.len() >= MAX_LAYER_CACHE_ENTRIES {
                let Some(evict) = self.layer_cache_order.pop_front() else {
                    break;
                };
                self.layer_cache.remove(&evict);
            }
            self.layer_cache_order.push_back(layer_id.clone());
        }
        self.layer_cache.insert(layer_id, obj);
    }

    fn clear_cache(&mut self) -> usize {
        let n = self.layer_cache.len();
        self.layer_cache.clear();
        self.layer_cache_order.clear();
        n
    }

    fn sync_fence_to_safekeepers(&mut self) {
        for sk in self.safekeepers.values_mut() {
            sk.horizon.max_fence_token = self.active_fence;
        }
    }

    fn find_layer_meta(&self, layer_id: &str) -> Option<(&str, Lsn, Lsn)> {
        for (tl_id, tl) in &self.pageserver.timelines {
            if let Some(m) = tl.delta_layers.iter().find(|d| d.id == layer_id) {
                return Some((tl_id.as_str(), m.start_lsn, m.end_lsn));
            }
        }
        None
    }

    fn max_s3_fetches_for_branch(&self, branch: &str) -> usize {
        let mut total = 0usize;
        let mut cur = Some(branch);
        let mut hops = 0usize;
        while let Some(name) = cur {
            if hops >= 32 {
                break;
            }
            hops += 1;
            let Some(tl) = self.pageserver.timelines.get(name) else {
                break;
            };
            total = total.saturating_add(tl.delta_layers.len());
            cur = tl.parent.as_deref();
        }
        total.clamp(8, 128)
    }

    fn alloc_io_id(&mut self) -> u64 {
        let id = self.next_io_id;
        self.next_io_id = self.next_io_id.wrapping_add(1).max(1);
        id
    }

    fn alloc_tx_id(&mut self) -> u64 {
        let id = self.next_tx_id;
        self.next_tx_id = self.next_tx_id.wrapping_add(1).max(1);
        id
    }

    fn ensure_root_timeline(&mut self) {
        if !self.pageserver.timelines.contains_key("main") {
            let _ = self.pageserver.create_root_timeline("main");
        }
        if !self.safekeepers.contains_key("main") {
            self.safekeepers.insert(
                "main".to_string(),
                new_elected_safekeeper("main", 0, self.active_fence),
            );
        }
    }

    fn start_boot_recovery(&mut self, batch: &mut CmdBatchWriter<'_>) {
        if !matches!(self.phase, BootPhase::Uninitialized) {
            return;
        }
        // Issue a barrier `BlockFlush` BEFORE reading meta/WAL so any uncommitted writes from a
        // prior crashed instance are settled cleanly before recovery scans disk.
        let io_id = self.alloc_io_id();
        if !batch.push_blk_flush(io_id) {
            return;
        }
        self.phase = BootPhase::Recovering {
            meta_a: None,
            meta_b: None,
            next_wal_lba: WAL_LBA_START,
            wal_records: Vec::new(),
        };
        self.io_inflight = Some((io_id, IoOp::FlushBeforeRecover));
        self.task_started_ms = self.now_ms;
    }

    fn fail_boot_recovery(&mut self, reason: &'static str, batch: &mut CmdBatchWriter<'_>) {
        self.phase = BootPhase::Failed(reason);
        self.io_inflight = None;
        self.active_task = None;
        while let Some(req) = self.queued_reqs.pop_front() {
            if batch.remaining_bytes() < ERROR_REPLY_HEADROOM {
                self.queued_reqs.push_front(req);
                break;
            }
            self.reply_error(&req, "57P03", reason, batch);
        }
    }

    fn finish_boot_recovery(
        &mut self,
        meta_a: Option<MetaSnapshot>,
        meta_b: Option<MetaSnapshot>,
        mut wal_records: Vec<WalBlockRecord>,
        batch: &mut CmdBatchWriter<'_>,
    ) {
        self.pageserver = PageServerCore::new(PageServerConfig {
            flush_threshold_entries: usize::MAX,
            ..Default::default()
        });
        self.safekeepers.clear();
        self.clear_cache();
        self.wal_slots = vec![None; WAL_SLOTS as usize];
        self.meta_seq = 0;
        self.wal_seq = 0;
        self.active_fence = 1;

        if let Some(meta) = pick_latest_meta(meta_a, meta_b) {
            self.meta_seq = meta.seq;
            self.active_fence = meta.active_fence.max(1);
            self.wal_seq = meta.wal_seq;
            for tl in meta.timelines {
                let id = tl.id.clone();
                let start_lsn = tl.disk_consistent_lsn.max(tl.fork_lsn);
                let mut sk = new_elected_safekeeper(&id, start_lsn, self.active_fence);
                sk.horizon.flushed_to_s3_lsn = tl.disk_consistent_lsn;
                self.pageserver.timelines.insert(id.clone(), tl);
                self.safekeepers.insert(id, sk);
            }
        }
        self.ensure_root_timeline();

        // Replay valid raw WAL blocks in strictly ascending `wal_seq` order for each timeline.
        wal_records.sort_by_key(|r| r.wal_seq);
        for rec in wal_records {
            self.wal_seq = self.wal_seq.max(rec.wal_seq);
            self.active_fence = self.active_fence.max(rec.entry.fence_token);
            let slot_idx = ((rec.wal_seq - 1) % WAL_SLOTS) as usize;
            self.wal_slots[slot_idx] = Some(WalSlotOccupancy {
                timeline_id: rec.timeline_id.clone(),
                lsn: rec.entry.lsn,
            });
            let Some(tl) = self.pageserver.timelines.get(&rec.timeline_id) else {
                continue;
            };
            if rec.entry.lsn <= tl.last_record_lsn {
                continue;
            }
            if rec.entry.lsn != tl.last_record_lsn + 1 {
                self.fail_boot_recovery("WAL gap detected on recovery", batch);
                return;
            }
            if self
                .pageserver
                .ingest_wal_with_flush(&rec.timeline_id, &rec.entry, false)
                .is_err()
            {
                self.fail_boot_recovery("WAL ingest failed on recovery", batch);
                return;
            }
            if let Some(sk) = self.safekeepers.get_mut(&rec.timeline_id) {
                sk.horizon.committed_lsn = rec.entry.lsn;
                sk.horizon.max_fence_token = sk.horizon.max_fence_token.max(rec.entry.fence_token);
            }
        }
        for sk in self.safekeepers.values_mut() {
            sk.horizon.max_fence_token = sk.horizon.max_fence_token.max(self.active_fence);
        }
        self.phase = BootPhase::Running;
    }

    fn build_meta_snapshot(&self, next_seq: u64) -> MetaSnapshot {
        MetaSnapshot {
            seq: next_seq,
            active_fence: self.active_fence,
            wal_seq: self.wal_seq,
            timelines: self
                .pageserver
                .timelines
                .values()
                .map(|t| t.durable_snapshot())
                .collect(),
        }
    }

    fn rollback_meta_mutation(&mut self, rollback: MetaRollback) {
        match rollback {
            MetaRollback::Branch { new_branch } => {
                self.pageserver.timelines.remove(&new_branch);
                self.safekeepers.remove(&new_branch);
            }
            MetaRollback::FlushS3 {
                timeline,
                prev_timeline,
                prev_sk_flushed_lsn,
                layer_id,
                ..
            } => {
                self.pageserver.timelines.insert(timeline.clone(), *prev_timeline);
                if let Some(sk) = self.safekeepers.get_mut(&timeline) {
                    sk.horizon.flushed_to_s3_lsn = prev_sk_flushed_lsn;
                }
                self.layer_cache.remove(&layer_id);
            }
        }
    }

    fn start_meta_commit(
        &mut self,
        req: IncomingReq,
        reply_tag: String,
        rollback: MetaRollback,
        batch: &mut CmdBatchWriter<'_>,
    ) {
        let next_seq = self.meta_seq.saturating_add(1);
        let snap = self.build_meta_snapshot(next_seq);
        let mut block = [0u8; BLOCK_SIZE];
        if !encode_meta_block(&snap, &mut block) {
            self.rollback_meta_mutation(rollback);
            self.reply_error(&req, "54000", "meta superblock full", batch);
            return;
        }
        let lba = MetaSnapshot::target_lba_for_seq(next_seq);
        let io_id = self.alloc_io_id();
        if !batch.push_blk_write(io_id, lba, &block) {
            self.rollback_meta_mutation(rollback);
            self.queued_reqs.push_front(req);
            return;
        }
        // NOTE: Do NOT advance `self.meta_seq` until `BlockFlushDone { ok: true }` so a failed
        // write/flush NEVER alternates away from the failed slot onto the only intact superblock.
        self.io_inflight = Some((io_id, IoOp::WriteMeta));
        self.task_started_ms = self.now_ms;
        self.active_task = Some(ActiveTask::CommitMeta {
            req,
            next_seq,
            reply_tag,
            rollback,
        });
    }

    fn reply_cmd_ok(&self, req: &IncomingReq, tag: &str, batch: &mut CmdBatchWriter<'_>) {
        match req.kind {
            ReplyKind::PgWire => {
                let mut w = PgWireBuf::new();
                let _ = w.push_cmd_complete(tag);
                let _ = w.push_ready();
                let _ = batch.push_reply_http(req.req_id, 200, &w.into_bytes());
            }
            ReplyKind::HttpText => {
                let mut out = FmtBuf::<512>::new();
                let _ = writeln!(out, "{tag}");
                let _ = batch.push_reply_http(req.req_id, 200, out.as_bytes());
            }
        }
    }

    fn reply_rows(
        &self,
        req: &IncomingReq,
        cols: &[&str],
        rows: &[Vec<String>],
        batch: &mut CmdBatchWriter<'_>,
    ) {
        match req.kind {
            ReplyKind::PgWire => {
                let mut w = PgWireBuf::new();
                let mut ok = w.push_row_desc(cols);
                for row in rows {
                    let refs: Vec<&str> = row.iter().map(String::as_str).collect();
                    if !w.push_data_row(&refs) {
                        ok = false;
                        break;
                    }
                }
                let mut tag = FmtBuf::<32>::new();
                let _ = write!(tag, "SELECT {}", rows.len());
                ok = ok && w.push_cmd_complete(tag.as_str()) && w.push_ready();
                if ok {
                    let _ = batch.push_reply_http(req.req_id, 200, &w.into_bytes());
                } else {
                    let err = PgWireBuf::finish_error("54000", "result too large");
                    let _ = batch.push_reply_http(req.req_id, 200, &err);
                }
            }
            ReplyKind::HttpText => {
                let mut out = String::with_capacity(256);
                let mut ok = true;
                for (i, c) in cols.iter().enumerate() {
                    if i > 0 {
                        out.push('\t');
                    }
                    out.push_str(c);
                    if out.len() > pgwire::MAX_PG_WIRE_BYTES {
                        ok = false;
                        break;
                    }
                }
                if ok {
                    out.push('\n');
                    if out.len() > pgwire::MAX_PG_WIRE_BYTES {
                        ok = false;
                    }
                }
                if ok {
                    'rows: for row in rows {
                        for (i, v) in row.iter().enumerate() {
                            if i > 0 {
                                out.push('\t');
                            }
                            out.push_str(v);
                            if out.len() > pgwire::MAX_PG_WIRE_BYTES {
                                ok = false;
                                break 'rows;
                            }
                        }
                        out.push('\n');
                        if out.len() > pgwire::MAX_PG_WIRE_BYTES {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok {
                    let _ = batch.push_reply_http(req.req_id, 200, out.as_bytes());
                } else {
                    self.reply_error(req, "54000", "result too large", batch);
                }
            }
        }
    }

    fn reply_error(
        &self,
        req: &IncomingReq,
        sqlstate: &str,
        msg: &str,
        batch: &mut CmdBatchWriter<'_>,
    ) {
        match req.kind {
            ReplyKind::PgWire => {
                let bytes = PgWireBuf::finish_error(sqlstate, msg);
                let _ = batch.push_reply_http(req.req_id, 200, &bytes);
            }
            ReplyKind::HttpText => {
                let status = match sqlstate {
                    "40001" => 409,
                    "42501" => 403,
                    "57P03" | "53300" => 503,
                    "53100" | "58030" => 500,
                    _ => 400,
                };
                let mut out = FmtBuf::<512>::new();
                let _ = writeln!(out, "ERROR {sqlstate}: {msg}");
                let _ = batch.push_reply_http(req.req_id, status, out.as_bytes());
            }
        }
    }

    fn read_page(
        &self,
        timeline: &str,
        page_id: PageId,
        target_lsn: Lsn,
    ) -> Result<Vec<u8>, PageServerError> {
        let cache = &self.layer_cache;
        self.pageserver
            .get_page_at_lsn(timeline, page_id, target_lsn, |id| cache.get(id))
    }

    fn begin_s3_fetch_for_req(
        &mut self,
        req: IncomingReq,
        layer_id: String,
        fetches_done: usize,
        batch: &mut CmdBatchWriter<'_>,
    ) {
        let max_fetches = self.max_s3_fetches_for_branch(&req.branch);
        if fetches_done >= max_fetches {
            self.reply_error(&req, "58030", "s3 fetch limit exceeded", batch);
            return;
        }
        let mut path = FmtBuf::<256>::new();
        if write!(path, "/alakir-os/neon/{layer_id}").is_err() {
            self.reply_error(&req, "58030", "s3 layer path too long", batch);
            return;
        }
        let io_id = self.alloc_io_id();
        if !batch.push_egress_http(io_id, EGRESS_TARGET_S3, b"GET", path.as_bytes(), b"") {
            self.queued_reqs.push_front(req);
            return;
        }
        self.task_started_ms = self.now_ms;
        self.active_task = Some(ActiveTask::FetchS3ForReq {
            req,
            io_id,
            layer_id,
            fetches_done: fetches_done + 1,
        });
    }

    /// Flush the largest LSN prefix of `timeline`'s ephemeral layer that encodes inside
    /// `MAX_EGRESS_BODY_LEN` (with CRC32C), chaining additional chunks after each durable commit.
    fn start_s3_flush_chunk(
        &mut self,
        req: IncomingReq,
        timeline: String,
        chunks_flushed: usize,
        batch: &mut CmdBatchWriter<'_>,
    ) {
        let Some(prev_timeline) = self.pageserver.timelines.get(&timeline).cloned() else {
            self.reply_error(&req, "3D000", "unknown branch", batch);
            return;
        };
        if prev_timeline.ephemeral.is_empty() {
            if chunks_flushed == 0 {
                self.reply_cmd_ok(&req, "FLUSH 0", batch);
            } else {
                let mut tag = FmtBuf::<64>::new();
                let _ = write!(
                    tag,
                    "FLUSHED chunks={chunks_flushed} lsn={}",
                    prev_timeline.disk_consistent_lsn
                );
                self.reply_cmd_ok(&req, tag.as_str(), batch);
            }
            return;
        }

        // Collect all candidate split LSNs in ascending order (always ending at `end_lsn`).
        let start_lsn = prev_timeline.ephemeral.start_lsn;
        let end_lsn = prev_timeline.ephemeral.end_lsn;
        let mut candidate_lsns: BTreeSet<Lsn> = BTreeSet::new();
        for ops in prev_timeline.ephemeral.ops.values() {
            for &(lsn, _) in ops {
                candidate_lsns.insert(lsn);
            }
        }
        for truncs in prev_timeline.ephemeral.rel_truncations.values() {
            for &(lsn, _) in truncs {
                candidate_lsns.insert(lsn);
            }
        }
        candidate_lsns.insert(end_lsn);
        let lsns: Vec<Lsn> = candidate_lsns.into_iter().collect();

        // Pick the largest LSN prefix whose encoded DeltaLayer fits in `MAX_EGRESS_BODY_LEN`.
        let mut chosen: Option<(Lsn, LayerObject, Vec<u8>, bool)> = None;
        for &split_lsn in lsns.iter().rev() {
            // Restore clean `prev_timeline` before each candidate trial.
            self.pageserver
                .timelines
                .insert(timeline.clone(), prev_timeline.clone());
            let mut tail_opt: Option<EphemeralLayer> = None;
            if split_lsn < end_lsn {
                let tl = self.pageserver.timelines.get_mut(&timeline).unwrap();
                let orig = core::mem::take(&mut tl.ephemeral);
                let mut head = EphemeralLayer {
                    start_lsn,
                    end_lsn: split_lsn,
                    entry_count: (split_lsn.saturating_sub(start_lsn) + 1) as usize,
                    ops: BTreeMap::new(),
                    rel_truncations: BTreeMap::new(),
                };
                let mut tail = EphemeralLayer {
                    start_lsn: split_lsn + 1,
                    end_lsn,
                    entry_count: (end_lsn.saturating_sub(split_lsn)) as usize,
                    ops: BTreeMap::new(),
                    rel_truncations: BTreeMap::new(),
                };
                for (pid, ops) in orig.ops {
                    let mut h_ops = Vec::new();
                    let mut t_ops = Vec::new();
                    for (lsn, op) in ops {
                        if lsn <= split_lsn {
                            h_ops.push((lsn, op));
                        } else {
                            t_ops.push((lsn, op));
                        }
                    }
                    if !h_ops.is_empty() {
                        head.ops.insert(pid, h_ops);
                    }
                    if !t_ops.is_empty() {
                        tail.ops.insert(pid, t_ops);
                    }
                }
                for (rel, truncs) in orig.rel_truncations {
                    let mut h_tr = Vec::new();
                    let mut t_tr = Vec::new();
                    for (lsn, nb) in truncs {
                        if lsn <= split_lsn {
                            h_tr.push((lsn, nb));
                        } else {
                            t_tr.push((lsn, nb));
                        }
                    }
                    if !h_tr.is_empty() {
                        head.rel_truncations.insert(rel, h_tr);
                    }
                    if !t_tr.is_empty() {
                        tail.rel_truncations.insert(rel, t_tr);
                    }
                }
                tl.ephemeral = head;
                tail_opt = Some(tail);
            }

            let Ok(Some(flushed)) = self.pageserver.flush_ephemeral(&timeline) else {
                continue;
            };
            if let Some(tail) = tail_opt
                && let Some(tl) = self.pageserver.timelines.get_mut(&timeline)
            {
                tl.ephemeral = tail;
            }
            if let LayerObject::Delta(ref delta) = flushed
                && let Some(encoded) = encode_s3_delta_layer(delta)
            {
                chosen = Some((split_lsn, flushed, encoded, split_lsn < end_lsn));
                break;
            }
        }

        let Some((_split_lsn, flushed, encoded, continue_flush)) = chosen else {
            self.pageserver.timelines.insert(timeline, prev_timeline);
            self.reply_error(&req, "54000", "delta layer exceeds S3 egress cap", batch);
            return;
        };

        let mut path = FmtBuf::<256>::new();
        if write!(path, "/alakir-os/neon/{}", flushed.id()).is_err() {
            self.pageserver.timelines.insert(timeline, prev_timeline);
            self.reply_error(&req, "54000", "layer path too long", batch);
            return;
        }
        let io_id = self.alloc_io_id();
        if !batch.push_egress_http(io_id, EGRESS_TARGET_S3, b"PUT", path.as_bytes(), &encoded) {
            self.pageserver.timelines.insert(timeline, prev_timeline);
            self.queued_reqs.push_front(req);
            return;
        }
        self.task_started_ms = self.now_ms;
        self.active_task = Some(ActiveTask::UploadS3 {
            req,
            io_id,
            timeline,
            prev_timeline: Box::new(prev_timeline),
            layer: Box::new(flushed),
            chunks_flushed,
            continue_flush,
        });
    }

    fn propose_and_write_wal(
        &mut self,
        req: IncomingReq,
        fence_token: u64,
        records: Vec<WalRecord>,
        tag: String,
        batch: &mut CmdBatchWriter<'_>,
    ) {
        let timeline = req.branch.clone();
        if !self.safekeepers.contains_key(&timeline) {
            self.reply_error(&req, "3D000", "unknown branch", batch);
            return;
        }
        if records.len() > MAX_WAL_RECORDS_PER_ENTRY {
            self.reply_error(
                &req,
                "54000",
                "statement modifies too many rows for single WAL entry",
                batch,
            );
            return;
        }

        // Guard against WAL ring wraparound: never overwrite a slot whose entry has not yet been
        // durably flushed to S3 (`disk_consistent_lsn >= slot.lsn`)!
        let next_wal_seq = self.wal_seq.saturating_add(1);
        let slot_idx = ((next_wal_seq - 1) % WAL_SLOTS) as usize;
        if let Some(occ) = &self.wal_slots[slot_idx]
            && let Some(occ_tl) = self.pageserver.timelines.get(&occ.timeline_id)
            && occ.lsn > occ_tl.disk_consistent_lsn
        {
            self.reply_error(
                &req,
                "53100",
                "WAL ring full: run FLUSH S3 to checkpoint",
                batch,
            );
            return;
        }

        // Pre-validate WAL block size BEFORE mutating `SafekeeperGroup` so an oversized entry
        // can NEVER advance `sk.committed_lsn` ahead of `pageserver.last_record_lsn`.
        let precheck_rec = WalBlockRecord {
            wal_seq: next_wal_seq,
            timeline_id: timeline.clone(),
            entry: CommittedWalEntry {
                lsn: 0,
                fence_token,
                tx_id: 0,
                records: records.clone(),
            },
        };
        let mut block = [0u8; BLOCK_SIZE];
        if !encode_wal_block(&precheck_rec, &mut block) {
            self.reply_error(&req, "54000", "wal record too large", batch);
            return;
        }

        let prev_sk = self.safekeepers.get(&timeline).unwrap().clone();
        let prev_fence = self.active_fence;
        let prev_wal_seq = self.wal_seq;

        let tx_id = self.alloc_tx_id();
        let sk = self.safekeepers.get_mut(&timeline).unwrap();
        let step_out = match sk.propose_wal(WalEntry {
            fence_token,
            tx_id,
            expected_lsn: None,
            records,
        }) {
            Ok(o) => o,
            Err(e) => {
                self.safekeepers.insert(timeline, prev_sk);
                self.reply_error(&req, "58000", e, batch);
                return;
            }
        };
        if let Some(rej) = step_out.fenced_rejections.first() {
            let mut msg = FmtBuf::<96>::new();
            let _ = write!(
                msg,
                "stale fence token {} < {}",
                rej.attempted_token, rej.current_token
            );
            self.reply_error(&req, "40001", msg.as_str(), batch);
            return;
        }
        let Some(committed) = step_out.newly_committed.into_iter().next() else {
            self.safekeepers.insert(timeline, prev_sk);
            self.reply_error(&req, "58000", "safekeeper did not commit", batch);
            return;
        };

        let wal_rec = WalBlockRecord {
            wal_seq: next_wal_seq,
            timeline_id: timeline.clone(),
            entry: committed.clone(),
        };
        if !encode_wal_block(&wal_rec, &mut block) {
            self.safekeepers.insert(timeline, prev_sk);
            self.reply_error(&req, "54000", "wal record too large", batch);
            return;
        }

        let lba = WAL_LBA_START + (slot_idx as u64);
        let io_id = self.alloc_io_id();
        if !batch.push_blk_write(io_id, lba, &block) {
            self.safekeepers.insert(timeline, prev_sk);
            self.queued_reqs.push_front(req);
            return;
        }
        self.wal_seq = next_wal_seq;
        self.io_inflight = Some((io_id, IoOp::WriteWal));
        self.task_started_ms = self.now_ms;
        self.active_task = Some(ActiveTask::CommitWal {
            req,
            timeline,
            committed,
            tag,
            slot_idx,
            prev_wal_seq,
            prev_fence,
            prev_sk: Box::new(prev_sk),
        });
    }

    fn require_write_fence(
        &self,
        req: &IncomingReq,
        fence_override: Option<u64>,
        batch: &mut CmdBatchWriter<'_>,
    ) -> Option<u64> {
        match fence_override {
            Some(tok) => {
                if tok < self.active_fence {
                    let mut msg = FmtBuf::<96>::new();
                    let _ = write!(msg, "stale fence token {tok} < {}", self.active_fence);
                    self.reply_error(req, "40001", msg.as_str(), batch);
                    None
                } else {
                    Some(tok)
                }
            }
            None => {
                // Once fenced (`active_fence > 1`), writes MUST explicitly carry `WITH FENCE <tok>`
                // so a stale/zombie compute omitting a fence token can never bypass fencing!
                if self.active_fence > 1 {
                    let mut msg = FmtBuf::<96>::new();
                    let _ = write!(
                        msg,
                        "missing fence token (active fence is {})",
                        self.active_fence
                    );
                    self.reply_error(req, "40001", msg.as_str(), batch);
                    None
                } else {
                    Some(self.active_fence)
                }
            }
        }
    }

    fn execute_req(
        &mut self,
        req: IncomingReq,
        fetches_done: usize,
        batch: &mut CmdBatchWriter<'_>,
    ) {
        let parsed = match parse_sql(&req.sql) {
            Ok(p) => p,
            Err(e) => {
                self.reply_error(&req, "42601", e, batch);
                return;
            }
        };

        // Privileged control operations (`FENCE`, `BRANCH`, `FLUSH S3`, `EVICT CACHE`) require
        // mTLS-authenticated `/admin/pg/sql` over `SHM_TLS_WASM`; untrusted `:5432` is rejected.
        if !req.privileged
            && matches!(
                parsed.stmt,
                Stmt::Fence { .. } | Stmt::Branch { .. } | Stmt::FlushS3 | Stmt::EvictCache
            )
        {
            self.reply_error(
                &req,
                "42501",
                "privileged operation requires mTLS /admin/pg/sql",
                batch,
            );
            return;
        }

        match parsed.stmt {
            Stmt::Empty => match req.kind {
                ReplyKind::PgWire => {
                    let mut w = PgWireBuf::new();
                    let _ = w.push_empty_query();
                    let _ = w.push_ready();
                    let _ = batch.push_reply_http(req.req_id, 200, &w.into_bytes());
                }
                ReplyKind::HttpText => {
                    let _ = batch.push_reply_http(req.req_id, 200, b"ok\n");
                }
            },
            Stmt::SelectOne => {
                self.reply_rows(&req, &["?column?"], &[vec!["1".to_string()]], batch);
            }
            Stmt::SelectVersion => {
                self.reply_rows(
                    &req,
                    &["version"],
                    &[vec!["AlakirOS Mini-Neon PostgreSQL 15.0 (wasm32)".to_string()]],
                    batch,
                );
            }
            Stmt::ShowStatus => {
                let Some(tl) = self.pageserver.timelines.get(&req.branch) else {
                    self.reply_error(&req, "3D000", "unknown branch", batch);
                    return;
                };
                let row = vec![
                    tl.id.clone(),
                    tl.last_record_lsn.to_string(),
                    tl.disk_consistent_lsn.to_string(),
                    self.active_fence.to_string(),
                    tl.delta_layers.len().to_string(),
                    self.layer_cache.len().to_string(),
                    self.s3_puts.to_string(),
                    self.s3_gets.to_string(),
                ];
                self.reply_rows(
                    &req,
                    &[
                        "branch",
                        "lsn",
                        "s3_lsn",
                        "fence",
                        "layers",
                        "cached",
                        "s3_puts",
                        "s3_gets",
                    ],
                    &[row],
                    batch,
                );
            }
            Stmt::EvictCache => {
                let n = self.clear_cache();
                let mut tag = FmtBuf::<48>::new();
                let _ = write!(tag, "EVICTED {n}");
                self.reply_cmd_ok(&req, tag.as_str(), batch);
            }
            Stmt::Fence { token } => {
                if token < self.active_fence {
                    let mut msg = FmtBuf::<96>::new();
                    let _ = write!(msg, "stale fence token {token} < {}", self.active_fence);
                    self.reply_error(&req, "40001", msg.as_str(), batch);
                    return;
                }
                let mut tag = FmtBuf::<32>::new();
                let _ = write!(tag, "FENCE {token}");
                self.propose_and_write_wal(
                    req,
                    token,
                    vec![WalRecord::EpochMarker { fence_token: token }],
                    tag.as_str().to_string(),
                    batch,
                );
            }
            Stmt::Branch { new_branch, at_lsn } => {
                if let Some(tok) = parsed.fence_override
                    && tok < self.active_fence
                {
                    let mut msg = FmtBuf::<96>::new();
                    let _ = write!(msg, "stale fence token {tok} < {}", self.active_fence);
                    self.reply_error(&req, "40001", msg.as_str(), batch);
                    return;
                }
                let fork_lsn = match self
                    .pageserver
                    .branch_timeline(&new_branch, &req.branch, at_lsn)
                {
                    Ok(lsn) => lsn,
                    Err(e) => {
                        let mut msg = FmtBuf::<96>::new();
                        let _ = write!(msg, "{e}");
                        self.reply_error(&req, "42P04", msg.as_str(), batch);
                        return;
                    }
                };
                self.safekeepers.insert(
                    new_branch.clone(),
                    new_elected_safekeeper(&new_branch, fork_lsn, self.active_fence),
                );
                let mut tag = FmtBuf::<48>::new();
                let _ = write!(tag, "BRANCH {new_branch} {fork_lsn}");
                self.start_meta_commit(
                    req,
                    tag.as_str().to_string(),
                    MetaRollback::Branch { new_branch },
                    batch,
                );
            }
            Stmt::FlushS3 => {
                if let Some(tok) = parsed.fence_override
                    && tok < self.active_fence
                {
                    let mut msg = FmtBuf::<96>::new();
                    let _ = write!(msg, "stale fence token {tok} < {}", self.active_fence);
                    self.reply_error(&req, "40001", msg.as_str(), batch);
                    return;
                }
                let timeline = req.branch.clone();
                self.start_s3_flush_chunk(req, timeline, 0, batch);
            }
            Stmt::CreateTable { table, cols } => {
                let Some(fence_token) = self.require_write_fence(&req, parsed.fence_override, batch)
                else {
                    return;
                };
                let Some(tl) = self.pageserver.timelines.get(&req.branch) else {
                    self.reply_error(&req, "3D000", "unknown branch", batch);
                    return;
                };
                let lsn = tl.last_record_lsn;
                let cat_page = match self.read_page(&req.branch, CATALOG_PAGE, lsn) {
                    Ok(p) => p,
                    Err(PageServerError::MissingLayerObject(lid)) => {
                        self.begin_s3_fetch_for_req(req, lid, fetches_done, batch);
                        return;
                    }
                    Err(e) => {
                        let mut msg = FmtBuf::<96>::new();
                        let _ = write!(msg, "{e}");
                        self.reply_error(&req, "58000", msg.as_str(), batch);
                        return;
                    }
                };
                let tables = decode_catalog(&cat_page);
                if tables.iter().any(|t| t.name == table) {
                    self.reply_error(&req, "42P07", "table already exists", batch);
                    return;
                }
                let used_slots: BTreeSet<usize> = tables.iter().map(|t| t.slot_idx).collect();
                let Some(slot_idx) = (0..MAX_TABLES).find(|i| !used_slots.contains(i)) else {
                    self.reply_error(&req, "54000", "catalog full", batch);
                    return;
                };
                let rel = (slot_idx as u32) + 1;
                let Some(patch) = encode_catalog_slot(rel, &table, &cols) else {
                    self.reply_error(&req, "42602", "table/column name exceeds limit", batch);
                    return;
                };
                self.propose_and_write_wal(
                    req,
                    fence_token,
                    vec![WalRecord::PageDelta {
                        page_id: CATALOG_PAGE,
                        offset: (slot_idx * SLOT_BYTES) as u16,
                        patch: patch.to_vec(),
                    }],
                    "CREATE TABLE".to_string(),
                    batch,
                );
            }
            Stmt::Insert { table, vals } => {
                let Some(fence_token) = self.require_write_fence(&req, parsed.fence_override, batch)
                else {
                    return;
                };
                let Some(tl) = self.pageserver.timelines.get(&req.branch) else {
                    self.reply_error(&req, "3D000", "unknown branch", batch);
                    return;
                };
                let lsn = tl.last_record_lsn;
                let cat_page = match self.read_page(&req.branch, CATALOG_PAGE, lsn) {
                    Ok(p) => p,
                    Err(PageServerError::MissingLayerObject(lid)) => {
                        self.begin_s3_fetch_for_req(req, lid, fetches_done, batch);
                        return;
                    }
                    Err(e) => {
                        let mut msg = FmtBuf::<96>::new();
                        let _ = write!(msg, "{e}");
                        self.reply_error(&req, "58000", msg.as_str(), batch);
                        return;
                    }
                };
                let tables = decode_catalog(&cat_page);
                let Some(tmeta) = tables.iter().find(|t| t.name == table) else {
                    self.reply_error(&req, "42P01", "relation does not exist", batch);
                    return;
                };
                if vals.len() != tmeta.cols.len() {
                    self.reply_error(&req, "42601", "column count mismatch", batch);
                    return;
                }
                let data_pid = PageId::new(tmeta.rel, 0);
                let data_page = match self.read_page(&req.branch, data_pid, lsn) {
                    Ok(p) => p,
                    Err(PageServerError::MissingLayerObject(lid)) => {
                        self.begin_s3_fetch_for_req(req, lid, fetches_done, batch);
                        return;
                    }
                    Err(e) => {
                        let mut msg = FmtBuf::<96>::new();
                        let _ = write!(msg, "{e}");
                        self.reply_error(&req, "58000", msg.as_str(), batch);
                        return;
                    }
                };
                let Some(slot_idx) = find_free_row_slot(&data_page) else {
                    self.reply_error(&req, "54000", "table page full", batch);
                    return;
                };
                let Some(patch) = encode_row_slot(&vals) else {
                    self.reply_error(&req, "22001", "value exceeds 14 bytes", batch);
                    return;
                };
                self.propose_and_write_wal(
                    req,
                    fence_token,
                    vec![WalRecord::PageDelta {
                        page_id: data_pid,
                        offset: (slot_idx * SLOT_BYTES) as u16,
                        patch: patch.to_vec(),
                    }],
                    "INSERT 0 1".to_string(),
                    batch,
                );
            }
            Stmt::Select {
                table,
                filter,
                at_lsn,
            } => {
                let Some(tl) = self.pageserver.timelines.get(&req.branch) else {
                    self.reply_error(&req, "3D000", "unknown branch", batch);
                    return;
                };
                let target_lsn = at_lsn.unwrap_or(tl.last_record_lsn);
                let cat_page = match self.read_page(&req.branch, CATALOG_PAGE, target_lsn) {
                    Ok(p) => p,
                    Err(PageServerError::MissingLayerObject(lid)) => {
                        self.begin_s3_fetch_for_req(req, lid, fetches_done, batch);
                        return;
                    }
                    Err(e) => {
                        let mut msg = FmtBuf::<96>::new();
                        let _ = write!(msg, "{e}");
                        self.reply_error(&req, "58000", msg.as_str(), batch);
                        return;
                    }
                };
                let tables = decode_catalog(&cat_page);
                let Some(tmeta) = tables.iter().find(|t| t.name == table) else {
                    self.reply_error(&req, "42P01", "relation does not exist", batch);
                    return;
                };
                let filter_idx = if let Some((ref fcol, _)) = filter {
                    let Some(idx) = tmeta.cols.iter().position(|c| c == fcol) else {
                        self.reply_error(&req, "42703", "unknown column in WHERE", batch);
                        return;
                    };
                    Some(idx)
                } else {
                    None
                };
                let data_pid = PageId::new(tmeta.rel, 0);
                let data_page = match self.read_page(&req.branch, data_pid, target_lsn) {
                    Ok(p) => p,
                    Err(PageServerError::MissingLayerObject(lid)) => {
                        self.begin_s3_fetch_for_req(req, lid, fetches_done, batch);
                        return;
                    }
                    Err(e) => {
                        let mut msg = FmtBuf::<96>::new();
                        let _ = write!(msg, "{e}");
                        self.reply_error(&req, "58000", msg.as_str(), batch);
                        return;
                    }
                };
                let mut out_rows = Vec::new();
                for r in decode_rows(&data_page) {
                    if let (Some(idx), Some((_, fval))) = (filter_idx, &filter)
                        && r.vals.get(idx).map(String::as_str) != Some(fval.as_str())
                    {
                        continue;
                    }
                    out_rows.push(r.vals);
                }
                let col_refs: Vec<&str> = tmeta.cols.iter().map(String::as_str).collect();
                self.reply_rows(&req, &col_refs, &out_rows, batch);
            }
            Stmt::Update {
                table,
                set_col,
                set_val,
                filter,
            } => {
                let Some(fence_token) = self.require_write_fence(&req, parsed.fence_override, batch)
                else {
                    return;
                };
                let Some(tl) = self.pageserver.timelines.get(&req.branch) else {
                    self.reply_error(&req, "3D000", "unknown branch", batch);
                    return;
                };
                let lsn = tl.last_record_lsn;
                let cat_page = match self.read_page(&req.branch, CATALOG_PAGE, lsn) {
                    Ok(p) => p,
                    Err(PageServerError::MissingLayerObject(lid)) => {
                        self.begin_s3_fetch_for_req(req, lid, fetches_done, batch);
                        return;
                    }
                    Err(e) => {
                        let mut msg = FmtBuf::<96>::new();
                        let _ = write!(msg, "{e}");
                        self.reply_error(&req, "58000", msg.as_str(), batch);
                        return;
                    }
                };
                let tables = decode_catalog(&cat_page);
                let Some(tmeta) = tables.iter().find(|t| t.name == table) else {
                    self.reply_error(&req, "42P01", "relation does not exist", batch);
                    return;
                };
                let Some(set_idx) = tmeta.cols.iter().position(|c| c == &set_col) else {
                    self.reply_error(&req, "42703", "unknown column in SET", batch);
                    return;
                };
                let filter_idx = if let Some((ref fcol, _)) = filter {
                    let Some(idx) = tmeta.cols.iter().position(|c| c == fcol) else {
                        self.reply_error(&req, "42703", "unknown column in WHERE", batch);
                        return;
                    };
                    Some(idx)
                } else {
                    None
                };
                let data_pid = PageId::new(tmeta.rel, 0);
                let data_page = match self.read_page(&req.branch, data_pid, lsn) {
                    Ok(p) => p,
                    Err(PageServerError::MissingLayerObject(lid)) => {
                        self.begin_s3_fetch_for_req(req, lid, fetches_done, batch);
                        return;
                    }
                    Err(e) => {
                        let mut msg = FmtBuf::<96>::new();
                        let _ = write!(msg, "{e}");
                        self.reply_error(&req, "58000", msg.as_str(), batch);
                        return;
                    }
                };
                let mut records = Vec::new();
                for mut r in decode_rows(&data_page) {
                    if let (Some(idx), Some((_, fval))) = (filter_idx, &filter)
                        && r.vals.get(idx).map(String::as_str) != Some(fval.as_str())
                    {
                        continue;
                    }
                    if set_idx < r.vals.len() {
                        r.vals[set_idx] = set_val.clone();
                    }
                    let Some(patch) = encode_row_slot(&r.vals) else {
                        self.reply_error(&req, "22001", "value exceeds 14 bytes", batch);
                        return;
                    };
                    records.push(WalRecord::PageDelta {
                        page_id: data_pid,
                        offset: (r.slot_idx * SLOT_BYTES) as u16,
                        patch: patch.to_vec(),
                    });
                }
                if records.is_empty() {
                    self.reply_cmd_ok(&req, "UPDATE 0", batch);
                    return;
                }
                let mut tag = FmtBuf::<32>::new();
                let _ = write!(tag, "UPDATE {}", records.len());
                self.propose_and_write_wal(req, fence_token, records, tag.as_str().to_string(), batch);
            }
            Stmt::Delete { table, filter } => {
                let Some(fence_token) = self.require_write_fence(&req, parsed.fence_override, batch)
                else {
                    return;
                };
                let Some(tl) = self.pageserver.timelines.get(&req.branch) else {
                    self.reply_error(&req, "3D000", "unknown branch", batch);
                    return;
                };
                let lsn = tl.last_record_lsn;
                let cat_page = match self.read_page(&req.branch, CATALOG_PAGE, lsn) {
                    Ok(p) => p,
                    Err(PageServerError::MissingLayerObject(lid)) => {
                        self.begin_s3_fetch_for_req(req, lid, fetches_done, batch);
                        return;
                    }
                    Err(e) => {
                        let mut msg = FmtBuf::<96>::new();
                        let _ = write!(msg, "{e}");
                        self.reply_error(&req, "58000", msg.as_str(), batch);
                        return;
                    }
                };
                let tables = decode_catalog(&cat_page);
                let Some(tmeta) = tables.iter().find(|t| t.name == table) else {
                    self.reply_error(&req, "42P01", "relation does not exist", batch);
                    return;
                };
                let filter_idx = if let Some((ref fcol, _)) = filter {
                    let Some(idx) = tmeta.cols.iter().position(|c| c == fcol) else {
                        self.reply_error(&req, "42703", "unknown column in WHERE", batch);
                        return;
                    };
                    Some(idx)
                } else {
                    None
                };
                let data_pid = PageId::new(tmeta.rel, 0);
                let data_page = match self.read_page(&req.branch, data_pid, lsn) {
                    Ok(p) => p,
                    Err(PageServerError::MissingLayerObject(lid)) => {
                        self.begin_s3_fetch_for_req(req, lid, fetches_done, batch);
                        return;
                    }
                    Err(e) => {
                        let mut msg = FmtBuf::<96>::new();
                        let _ = write!(msg, "{e}");
                        self.reply_error(&req, "58000", msg.as_str(), batch);
                        return;
                    }
                };
                let mut records = Vec::new();
                for r in decode_rows(&data_page) {
                    if let (Some(idx), Some((_, fval))) = (filter_idx, &filter)
                        && r.vals.get(idx).map(String::as_str) != Some(fval.as_str())
                    {
                        continue;
                    }
                    records.push(WalRecord::PageDelta {
                        page_id: data_pid,
                        offset: (r.slot_idx * SLOT_BYTES) as u16,
                        patch: encode_deleted_row_slot().to_vec(),
                    });
                }
                if records.is_empty() {
                    self.reply_cmd_ok(&req, "DELETE 0", batch);
                    return;
                }
                let mut tag = FmtBuf::<32>::new();
                let _ = write!(tag, "DELETE {}", records.len());
                self.propose_and_write_wal(req, fence_token, records, tag.as_str().to_string(), batch);
            }
        }
    }

    fn pump(&mut self, batch: &mut CmdBatchWriter<'_>) {
        if let BootPhase::Failed(reason) = self.phase {
            while let Some(req) = self.queued_reqs.pop_front() {
                if batch.remaining_bytes() < ERROR_REPLY_HEADROOM {
                    self.queued_reqs.push_front(req);
                    break;
                }
                self.reply_error(&req, "57P03", reason, batch);
            }
            return;
        }
        if !matches!(self.phase, BootPhase::Running) {
            return;
        }
        while self.active_task.is_none()
            && self.io_inflight.is_none()
            && batch.remaining_bytes() >= MIN_PUMP_BATCH_BYTES
        {
            let Some(next_req) = self.queued_reqs.pop_front() else {
                break;
            };
            let rem_before = batch.remaining_bytes();
            self.execute_req(next_req, 0, batch);
            if self.active_task.is_none()
                && self.io_inflight.is_none()
                && batch.remaining_bytes() == rem_before
            {
                break;
            }
        }
    }

    fn enqueue_req(&mut self, req: IncomingReq, batch: &mut CmdBatchWriter<'_>) {
        if let BootPhase::Failed(reason) = self.phase {
            self.reply_error(&req, "57P03", reason, batch);
            return;
        }
        if self.queued_reqs.len() >= MAX_QUEUED_REQS {
            self.reply_error(&req, "53300", "mini-neon queue full", batch);
            return;
        }
        self.queued_reqs.push_back(req);
        if matches!(self.phase, BootPhase::Uninitialized) {
            self.start_boot_recovery(batch);
        } else {
            self.pump(batch);
        }
    }

    fn handle_http(
        &mut self,
        req_id: u64,
        method: &[u8],
        path: &[u8],
        body: &[u8],
        batch: &mut CmdBatchWriter<'_>,
    ) {
        let Ok(path_str) = core::str::from_utf8(path) else {
            let _ = batch.push_reply_http(req_id, 400, b"bad path\n");
            return;
        };
        let (route, query) = path_str.split_once('?').unwrap_or((path_str, ""));
        // Only mTLS-authenticated `/admin/pg/*` routes are accepted over HTTP (`wasm-sys`
        // enforces that `/admin/pg/*` arrives exclusively over `SHM_TLS_WASM`).
        let privileged = route.starts_with("/admin/pg/");
        if !privileged {
            let _ = batch.push_reply_http(req_id, 403, b"forbidden\n");
            return;
        }
        let mut branch_raw = "main";
        for part in query.split('&') {
            if let Some(val) = part.strip_prefix("branch=")
                && !val.is_empty()
            {
                branch_raw = val;
                break;
            }
        }
        let branch = branch_raw.to_ascii_lowercase();
        if !is_valid_app_name(branch.as_bytes()) {
            let _ = batch.push_reply_http(req_id, 400, b"invalid branch name\n");
            return;
        }

        if method == b"GET" && route == "/admin/pg/status" {
            self.enqueue_req(
                IncomingReq {
                    req_id,
                    kind: ReplyKind::HttpText,
                    privileged: true,
                    branch,
                    sql: "SHOW STATUS".to_string(),
                },
                batch,
            );
            return;
        }
        if method == b"POST" && route == "/admin/pg/sql" {
            let Ok(sql_str) = core::str::from_utf8(body) else {
                let _ = batch.push_reply_http(req_id, 400, b"non-utf8 sql\n");
                return;
            };
            self.enqueue_req(
                IncomingReq {
                    req_id,
                    kind: ReplyKind::HttpText,
                    privileged: true,
                    branch,
                    sql: sql_str.to_string(),
                },
                batch,
            );
            return;
        }
        let _ = batch.push_reply_http(req_id, 404, b"not found\n");
    }

    fn step(&mut self, input: ActorInput<'_>, out: &mut [u8]) -> usize {
        let mut batch = CmdBatchWriter::new(out);

        match input {
            ActorInput::PgQuery {
                req_id,
                branch,
                sql,
            } => {
                let branch_str = core::str::from_utf8(branch)
                    .unwrap_or("main")
                    .to_ascii_lowercase();
                if !is_valid_app_name(branch_str.as_bytes()) {
                    let err = PgWireBuf::finish_error("3D000", "invalid branch name");
                    let _ = batch.push_reply_http(req_id, 200, &err);
                    return batch.finish().unwrap_or(0);
                }
                let Ok(sql_str) = core::str::from_utf8(sql) else {
                    let err = PgWireBuf::finish_error("22021", "invalid UTF-8 query");
                    let _ = batch.push_reply_http(req_id, 200, &err);
                    return batch.finish().unwrap_or(0);
                };
                self.enqueue_req(
                    IncomingReq {
                        req_id,
                        kind: ReplyKind::PgWire,
                        privileged: false,
                        branch: branch_str,
                        sql: sql_str.to_string(),
                    },
                    &mut batch,
                );
            }
            ActorInput::HttpReq {
                req_id,
                method,
                path,
                body,
            } => {
                self.handle_http(req_id, method, path, body, &mut batch);
            }
            ActorInput::BlockReadDone { io_id, ok, data } => {
                let Some((exp_id, op)) = self.io_inflight else {
                    return batch.finish().unwrap_or(0);
                };
                if exp_id != io_id {
                    return batch.finish().unwrap_or(0);
                }
                self.io_inflight = None;
                if !ok {
                    // Fail closed on ANY read error during recovery: NEVER treat an I/O error
                    // as an empty disk (which would roll back fencing or clobber slot A/B).
                    if matches!(self.phase, BootPhase::Recovering { .. }) {
                        self.fail_boot_recovery("disk read error during recovery", &mut batch);
                    }
                    return batch.finish().unwrap_or(0);
                }
                let mut finished = None;
                if let BootPhase::Recovering {
                    meta_a,
                    meta_b,
                    next_wal_lba,
                    wal_records,
                } = &mut self.phase
                {
                    match op {
                        IoOp::ReadMetaA => {
                            *meta_a = decode_meta_block(data);
                            let next_id = self.alloc_io_id();
                            if batch.push_blk_read(next_id, META_LBA_B) {
                                self.io_inflight = Some((next_id, IoOp::ReadMetaB));
                                self.task_started_ms = self.now_ms;
                            } else {
                                self.fail_boot_recovery("recovery cmd batch overflow", &mut batch);
                            }
                        }
                        IoOp::ReadMetaB => {
                            *meta_b = decode_meta_block(data);
                            let lba = *next_wal_lba;
                            let next_id = self.alloc_io_id();
                            if batch.push_blk_read(next_id, lba) {
                                self.io_inflight = Some((next_id, IoOp::ScanWal(lba)));
                                self.task_started_ms = self.now_ms;
                            } else {
                                self.fail_boot_recovery("recovery cmd batch overflow", &mut batch);
                            }
                        }
                        IoOp::ScanWal(cur_lba) => {
                            if let Some(rec) = decode_wal_block(data) {
                                wal_records.push(rec);
                            }
                            let next = cur_lba + 1;
                            if next < TOTAL_LBAS {
                                *next_wal_lba = next;
                                let next_id = self.alloc_io_id();
                                if batch.push_blk_read(next_id, next) {
                                    self.io_inflight = Some((next_id, IoOp::ScanWal(next)));
                                    self.task_started_ms = self.now_ms;
                                } else {
                                    self.fail_boot_recovery(
                                        "recovery cmd batch overflow",
                                        &mut batch,
                                    );
                                }
                            } else {
                                finished = Some((
                                    meta_a.take(),
                                    meta_b.take(),
                                    core::mem::take(wal_records),
                                ));
                            }
                        }
                        _ => {}
                    }
                }
                if let Some((a, b, wals)) = finished {
                    self.finish_boot_recovery(a, b, wals, &mut batch);
                    self.pump(&mut batch);
                }
            }
            ActorInput::BlockWriteDone { io_id, ok } => {
                let Some((exp_id, op)) = self.io_inflight else {
                    return batch.finish().unwrap_or(0);
                };
                if exp_id != io_id {
                    return batch.finish().unwrap_or(0);
                }
                self.io_inflight = None;
                if !ok {
                    if let Some(task) = self.active_task.take() {
                        match task {
                            ActiveTask::CommitWal {
                                req,
                                timeline,
                                prev_wal_seq,
                                prev_fence,
                                prev_sk,
                                ..
                            } => {
                                // Roll back uncommitted in-memory Safekeeper state on Write failure!
                                self.wal_seq = prev_wal_seq;
                                self.active_fence = prev_fence;
                                self.safekeepers.insert(timeline, *prev_sk);
                                self.sync_fence_to_safekeepers();
                                self.reply_error(&req, "58030", "block write error", &mut batch);
                            }
                            ActiveTask::CommitMeta { req, rollback, .. } => {
                                self.rollback_meta_mutation(rollback);
                                self.reply_error(&req, "58030", "meta write error", &mut batch);
                            }
                            ActiveTask::UploadS3 {
                                req,
                                timeline,
                                prev_timeline,
                                ..
                            } => {
                                self.pageserver.timelines.insert(timeline, *prev_timeline);
                                self.reply_error(&req, "58030", "block write error", &mut batch);
                            }
                            ActiveTask::FetchS3ForReq { req, .. } => {
                                self.reply_error(&req, "58030", "block write error", &mut batch);
                            }
                        }
                    }
                    self.pump(&mut batch);
                    return batch.finish().unwrap_or(0);
                }
                let next_op = match op {
                    IoOp::WriteWal => IoOp::FlushWal,
                    IoOp::WriteMeta => IoOp::FlushMeta,
                    _ => return batch.finish().unwrap_or(0),
                };
                let fid = self.alloc_io_id();
                if batch.push_blk_flush(fid) {
                    self.io_inflight = Some((fid, next_op));
                    self.task_started_ms = self.now_ms;
                } else {
                    // Fail closed if flush cannot be enqueued after write.
                    self.fail_boot_recovery("flush batch overflow after write", &mut batch);
                }
            }
            ActorInput::BlockFlushDone { io_id, ok } => {
                let Some((exp_id, op)) = self.io_inflight else {
                    return batch.finish().unwrap_or(0);
                };
                if exp_id != io_id {
                    return batch.finish().unwrap_or(0);
                }
                self.io_inflight = None;
                if op == IoOp::FlushBeforeRecover {
                    if !ok {
                        self.fail_boot_recovery("barrier flush failed on recovery", &mut batch);
                        return batch.finish().unwrap_or(0);
                    }
                    let next_id = self.alloc_io_id();
                    if batch.push_blk_read(next_id, META_LBA_A) {
                        self.io_inflight = Some((next_id, IoOp::ReadMetaA));
                        self.task_started_ms = self.now_ms;
                    } else {
                        self.fail_boot_recovery("recovery cmd batch overflow", &mut batch);
                    }
                    return batch.finish().unwrap_or(0);
                }
                match (op, self.active_task.take()) {
                    (
                        IoOp::FlushWal,
                        Some(ActiveTask::CommitWal {
                            req,
                            timeline,
                            committed,
                            tag,
                            slot_idx,
                            ..
                        }),
                    ) => {
                        if !ok {
                            // Postgres fsync-failure discipline: post-write flush outcome is
                            // ambiguous on disk; fail the request and re-recover from disk so
                            // memory can NEVER diverge from persisted blocks!
                            self.reply_error(&req, "58030", "wal flush error", &mut batch);
                            self.phase = BootPhase::Uninitialized;
                            self.start_boot_recovery(&mut batch);
                            return batch.finish().unwrap_or(0);
                        }
                        self.active_fence = self.active_fence.max(committed.fence_token);
                        self.sync_fence_to_safekeepers();
                        self.wal_slots[slot_idx] = Some(WalSlotOccupancy {
                            timeline_id: timeline.clone(),
                            lsn: committed.lsn,
                        });
                        if let Err(e) = self
                            .pageserver
                            .ingest_wal_with_flush(&timeline, &committed, false)
                        {
                            let mut msg = FmtBuf::<96>::new();
                            let _ = write!(msg, "pageserver ingest: {e}");
                            self.reply_error(&req, "58000", msg.as_str(), &mut batch);
                            self.phase = BootPhase::Uninitialized;
                            self.start_boot_recovery(&mut batch);
                            return batch.finish().unwrap_or(0);
                        }
                        self.reply_cmd_ok(&req, &tag, &mut batch);
                    }
                    (
                        IoOp::FlushMeta,
                        Some(ActiveTask::CommitMeta {
                            req,
                            next_seq,
                            reply_tag,
                            rollback,
                        }),
                    ) => {
                        if !ok {
                            // Do NOT advance `meta_seq` and roll back in-memory mutation!
                            self.rollback_meta_mutation(rollback);
                            self.reply_error(&req, "58030", "meta flush error", &mut batch);
                        } else {
                            // Advance A/B meta_seq ONLY AFTER BlockFlush succeeded durably!
                            self.meta_seq = next_seq;
                            if let MetaRollback::FlushS3 {
                                timeline,
                                chunks_flushed,
                                continue_flush,
                                ..
                            } = rollback
                            {
                                if let Some(sk) = self.safekeepers.get_mut(&timeline) {
                                    let _ = sk.compact_flushed();
                                }
                                if continue_flush {
                                    self.start_s3_flush_chunk(
                                        req,
                                        timeline,
                                        chunks_flushed + 1,
                                        &mut batch,
                                    );
                                    return batch.finish().unwrap_or(0);
                                }
                            }
                            self.reply_cmd_ok(&req, &reply_tag, &mut batch);
                        }
                    }
                    _ => {}
                }
                self.pump(&mut batch);
            }
            ActorInput::EgressDone {
                io_id,
                status,
                body,
            } => {
                let Some(task) = self.active_task.take() else {
                    return batch.finish().unwrap_or(0);
                };
                match task {
                    ActiveTask::UploadS3 {
                        req,
                        io_id: exp_id,
                        timeline,
                        prev_timeline,
                        layer,
                        chunks_flushed,
                        continue_flush,
                    } if exp_id == io_id => {
                        if !(200..300).contains(&status) {
                            // Atomic rollback: keep ephemeral layer intact when S3 PUT fails!
                            self.pageserver.timelines.insert(timeline, *prev_timeline);
                            let mut msg = FmtBuf::<96>::new();
                            let _ = write!(msg, "s3 PUT failed (status={status})");
                            self.reply_error(&req, "58030", msg.as_str(), &mut batch);
                            self.pump(&mut batch);
                            return batch.finish().unwrap_or(0);
                        }
                        self.s3_puts = self.s3_puts.saturating_add(1);
                        let lid = layer.id().to_string();
                        let end_lsn = match layer.as_ref() {
                            LayerObject::Delta(d) => d.end_lsn,
                            LayerObject::Image(i) => i.lsn,
                        };
                        self.cache_insert(lid.clone(), *layer);
                        let prev_sk_flushed_lsn = self
                            .safekeepers
                            .get(&timeline)
                            .map(|sk| sk.horizon.flushed_to_s3_lsn)
                            .unwrap_or(0);
                        if let Some(sk) = self.safekeepers.get_mut(&timeline) {
                            let _ = sk.propose_s3_horizon(end_lsn);
                        }
                        let mut tag = FmtBuf::<96>::new();
                        let _ = write!(tag, "FLUSHED {lid} lsn={end_lsn}");
                        self.start_meta_commit(
                            req,
                            tag.as_str().to_string(),
                            MetaRollback::FlushS3 {
                                timeline,
                                prev_timeline,
                                prev_sk_flushed_lsn,
                                layer_id: lid,
                                chunks_flushed,
                                continue_flush,
                            },
                            &mut batch,
                        );
                    }
                    ActiveTask::FetchS3ForReq {
                        req,
                        io_id: exp_id,
                        layer_id,
                        fetches_done,
                    } if exp_id == io_id => {
                        if !(200..300).contains(&status) {
                            let mut msg = FmtBuf::<96>::new();
                            let _ = write!(msg, "s3 GET failed (status={status})");
                            self.reply_error(&req, "58030", msg.as_str(), &mut batch);
                            self.pump(&mut batch);
                            return batch.finish().unwrap_or(0);
                        }
                        let Some(delta) = decode_s3_delta_layer(&layer_id, body) else {
                            self.reply_error(&req, "58030", "corrupt s3 delta layer", &mut batch);
                            self.pump(&mut batch);
                            return batch.finish().unwrap_or(0);
                        };
                        // Validate decoded layer's `(timeline_id, start_lsn, end_lsn)` against
                        // the committed `DeltaLayerMeta` so a compromised S3 cannot substitute layers!
                        let meta_ok = self.find_layer_meta(&layer_id).is_some_and(
                            |(exp_tl, exp_start, exp_end)| {
                                delta.timeline_id == exp_tl
                                    && delta.start_lsn == exp_start
                                    && delta.end_lsn == exp_end
                            },
                        );
                        if !meta_ok {
                            self.reply_error(
                                &req,
                                "58030",
                                "s3 delta layer metadata mismatch",
                                &mut batch,
                            );
                            self.pump(&mut batch);
                            return batch.finish().unwrap_or(0);
                        }
                        self.s3_gets = self.s3_gets.saturating_add(1);
                        self.cache_insert(layer_id, LayerObject::Delta(delta));
                        // Re-execute the paused SQL query now that the cold layer is hydrated!
                        self.execute_req(req, fetches_done, &mut batch);
                        self.pump(&mut batch);
                    }
                    other => {
                        self.active_task = Some(other);
                    }
                }
            }
            ActorInput::Tick { now_ms } => {
                self.now_ms = now_ms;
                // Watchdog for stalled egress tasks (e.g. if `tlsd` restarted and dropped completion).
                if self.io_inflight.is_none()
                    && self.task_started_ms > 0
                    && now_ms.saturating_sub(self.task_started_ms) >= TASK_WATCHDOG_MS
                    && let Some(task) = self.active_task.take()
                {
                    match task {
                        ActiveTask::UploadS3 {
                            req,
                            timeline,
                            prev_timeline,
                            ..
                        } => {
                            self.pageserver.timelines.insert(timeline, *prev_timeline);
                            self.reply_error(&req, "58030", "s3 upload watchdog timeout", &mut batch);
                        }
                        ActiveTask::FetchS3ForReq { req, .. } => {
                            self.reply_error(&req, "58030", "s3 fetch watchdog timeout", &mut batch);
                        }
                        other => {
                            self.active_task = Some(other);
                        }
                    }
                }
                self.pump(&mut batch);
            }
            ActorInput::ClusterCfg { .. }
            | ActorInput::PeerMsg { .. }
            | ActorInput::CmdErr { .. } => {}
        }

        batch.finish().unwrap_or(0)
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm_exports {
    use super::*;
    use alakir_os_abi::guest::WasmCell;
    use alakir_os_abi::{decode_input, define_dynamic_guest_io, export_noop_snapshot_and_health};

    define_dynamic_guest_io!(IO, MAX_ACTOR_IO_LEN);
    static ACTOR: WasmCell<Option<MiniNeonActor>> = WasmCell::new(None);

    export_noop_snapshot_and_health!(IO);

    #[unsafe(no_mangle)]
    pub extern "C" fn alakir_step(ptr: u32, len: u32) -> u64 {
        let Some(inp) = (unsafe { IO.validated_in(ptr, len) }) else {
            return IO.pack_out(0);
        };
        let Some(event) = decode_input(inp) else {
            return IO.pack_out(0);
        };
        let slot = unsafe { &mut *ACTOR.get() };
        let actor = slot.get_or_insert_with(MiniNeonActor::new);
        let out_len = unsafe { IO.with_out_mut(|out| actor.step(event, out)) };
        IO.pack_out(out_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alakir_os_abi::{ActorCmd, CmdBatchIter};

    struct Harness {
        actor: MiniNeonActor,
        disk: Vec<[u8; BLOCK_SIZE]>,
        s3: BTreeMap<String, Vec<u8>>,
        next_req: u64,
        fail_next_read: bool,
        fail_next_write: bool,
        fail_next_flush: bool,
    }

    impl Harness {
        fn new() -> Self {
            Self {
                actor: MiniNeonActor::new(),
                disk: vec![[0u8; BLOCK_SIZE]; TOTAL_LBAS as usize],
                s3: BTreeMap::new(),
                next_req: 1,
                fail_next_read: false,
                fail_next_write: false,
                fail_next_flush: false,
            }
        }

        fn reboot(&mut self) {
            self.actor = MiniNeonActor::new();
        }

        fn drive_until_reply(&mut self, req_id: u64, initial_n: usize, out: &mut [u8]) -> (u16, Vec<u8>) {
            let mut n = initial_n;
            for _ in 0..400 {
                let mut cmds: Vec<(u8, u64, u64, Vec<u8>, String, String)> = Vec::new();
                for cmd in CmdBatchIter::new(&out[..n]).unwrap() {
                    match cmd {
                        ActorCmd::ReplyHttp {
                            req_id: rid,
                            status,
                            body,
                        } => {
                            assert_eq!(rid, req_id);
                            return (status, body.to_vec());
                        }
                        ActorCmd::BlockRead { io_id, lba } => {
                            cmds.push((1, io_id, lba, Vec::new(), String::new(), String::new()));
                        }
                        ActorCmd::BlockWrite { io_id, lba, data } => {
                            cmds.push((2, io_id, lba, data.to_vec(), String::new(), String::new()));
                        }
                        ActorCmd::BlockFlush { io_id } => {
                            cmds.push((3, io_id, 0, Vec::new(), String::new(), String::new()));
                        }
                        ActorCmd::EgressHttp {
                            io_id,
                            target_id,
                            method,
                            path,
                            body,
                        } => {
                            assert_eq!(target_id, EGRESS_TARGET_S3);
                            cmds.push((
                                4,
                                io_id,
                                0,
                                body.to_vec(),
                                String::from_utf8(method.to_vec()).unwrap(),
                                String::from_utf8(path.to_vec()).unwrap(),
                            ));
                        }
                        ActorCmd::SendPeer { .. } | ActorCmd::UserCap { .. } => {
                            panic!("unexpected cmd")
                        }
                    }
                }
                assert!(!cmds.is_empty(), "actor stalled without replying");
                for (kind, io_id, lba, data, method, path) in cmds {
                    n = match kind {
                        1 => {
                            let ok = !core::mem::take(&mut self.fail_next_read);
                            let blk = self.disk[lba as usize];
                            self.actor.step(
                                ActorInput::BlockReadDone {
                                    io_id,
                                    ok,
                                    data: &blk,
                                },
                                out,
                            )
                        }
                        2 => {
                            let ok = !core::mem::take(&mut self.fail_next_write);
                            if ok {
                                self.disk[lba as usize].copy_from_slice(&data);
                            }
                            self.actor
                                .step(ActorInput::BlockWriteDone { io_id, ok }, out)
                        }
                        3 => {
                            let ok = !core::mem::take(&mut self.fail_next_flush);
                            self.actor
                                .step(ActorInput::BlockFlushDone { io_id, ok }, out)
                        }
                        4 => {
                            let (st, resp) = match method.as_str() {
                                "PUT" => {
                                    self.s3.insert(path, data);
                                    (200u16, b"ok".to_vec())
                                }
                                "GET" => match self.s3.get(&path) {
                                    Some(v) => (200u16, v.clone()),
                                    None => (404u16, b"not found".to_vec()),
                                },
                                _ => (405u16, Vec::new()),
                            };
                            self.actor.step(
                                ActorInput::EgressDone {
                                    io_id,
                                    status: st,
                                    body: &resp,
                                },
                                out,
                            )
                        }
                        _ => unreachable!(),
                    };
                }
            }
            panic!("exceeded max steps");
        }

        fn sql(&mut self, branch: &str, query: &str) -> (u16, String) {
            let req_id = self.next_req;
            self.next_req += 1;
            let mut out = vec![0u8; MAX_ACTOR_IO_LEN];
            let n = self.actor.step(
                ActorInput::HttpReq {
                    req_id,
                    method: b"POST",
                    path: format!("/admin/pg/sql?branch={branch}").as_bytes(),
                    body: query.as_bytes(),
                },
                &mut out,
            );
            let (st, body) = self.drive_until_reply(req_id, n, &mut out);
            (st, String::from_utf8_lossy(&body).to_string())
        }

        fn pg_query(&mut self, branch: &str, query: &str) -> Vec<u8> {
            let req_id = self.next_req;
            self.next_req += 1;
            let mut out = vec![0u8; MAX_ACTOR_IO_LEN];
            let n = self.actor.step(
                ActorInput::PgQuery {
                    req_id,
                    branch: branch.as_bytes(),
                    sql: query.as_bytes(),
                },
                &mut out,
            );
            let (st, body) = self.drive_until_reply(req_id, n, &mut out);
            assert_eq!(st, 200);
            body
        }
    }

    #[test]
    fn e2e_sql_fencing_branching_s3_and_reboot() {
        let mut h = Harness::new();

        // 1. CREATE TABLE + INSERT + SELECT + UPDATE
        assert_eq!(h.sql("main", "CREATE TABLE users (id INT, name TEXT)").0, 200);
        assert_eq!(h.sql("main", "INSERT INTO users VALUES (1, 'alice')").0, 200);
        assert_eq!(h.sql("main", "INSERT INTO users VALUES (2, 'bob')").0, 200);
        let (st, body) = h.sql("main", "SELECT * FROM users");
        assert_eq!(st, 200);
        assert!(body.contains("1\talice\n"), "got: {body}");
        assert!(body.contains("2\tbob\n"), "got: {body}");

        // 2. Zombie-compute fencing: advance fence to 5, reject BOTH stale fence 4 AND omitted fence!
        let (st, body) = h.sql("main", "FENCE 5");
        assert_eq!(st, 200, "got: {body}");
        let (st, body) = h.sql("main", "WITH FENCE 4 INSERT INTO users VALUES (9, 'zombie')");
        assert_eq!(st, 409, "stale zombie must be rejected with 409/40001: {body}");
        assert!(body.contains("40001"));
        let (st, body) = h.sql("main", "INSERT INTO users VALUES (9, 'no_fence')");
        assert_eq!(st, 409, "omitted fence after FENCE 5 must be rejected: {body}");
        assert!(body.contains("40001"));

        // 2b. Unprivileged :5432 PG client MUST be rejected (42501) on FENCE/BRANCH/FLUSH/EVICT!
        for priv_cmd in ["FENCE 99", "BRANCH evil", "FLUSH S3", "EVICT CACHE"] {
            let wire = h.pg_query("main", priv_cmd);
            let text = String::from_utf8_lossy(&wire);
            assert!(text.contains("42501"), "expected 42501 for {priv_cmd}: {text:?}");
        }

        // 3. O(1) CoW Branching + isolation (using valid fence 5)
        let (st, body) = h.sql("main", "BRANCH dev");
        assert_eq!(st, 200, "got: {body}");
        assert_eq!(
            h.sql("dev", "WITH FENCE 5 UPDATE users SET name = 'bobby' WHERE id = 2")
                .0,
            200
        );
        assert_eq!(
            h.sql("dev", "WITH FENCE 5 INSERT INTO users VALUES (3, 'carol')")
                .0,
            200
        );

        let (_, main_rows) = h.sql("main", "SELECT * FROM users");
        assert!(
            main_rows.contains("2\tbob\n") && !main_rows.contains("carol"),
            "main mutated: {main_rows}"
        );
        let (_, dev_rows) = h.sql("dev", "SELECT * FROM users");
        assert!(
            dev_rows.contains("2\tbobby\n") && dev_rows.contains("3\tcarol\n"),
            "dev wrong: {dev_rows}"
        );

        // 4. Time-travel `GetPage@LSN` (at LSN 2, only alice exists, not bob!)
        let (st, tt_rows) = h.sql("main", "SELECT * FROM users AT LSN 2");
        assert_eq!(st, 200);
        assert!(
            tt_rows.contains("1\talice\n") && !tt_rows.contains("bob"),
            "time-travel wrong: {tt_rows}"
        );

        // 5. FLUSH S3 -> EVICT CACHE -> SELECT triggers cold S3 GET!
        let (st, fbody) = h.sql("main", "FLUSH S3");
        assert_eq!(st, 200, "flush failed: {fbody}");
        assert_eq!(h.s3.len(), 1);
        let (st, ebody) = h.sql("main", "EVICT CACHE");
        assert_eq!(st, 200, "evict failed: {ebody}");
        assert_eq!(h.actor.layer_cache.len(), 0);
        let (st, cold_rows) = h.sql("main", "SELECT * FROM users");
        assert_eq!(st, 200, "cold read failed: {cold_rows}");
        assert!(cold_rows.contains("1\talice\n") && cold_rows.contains("2\tbob\n"));
        assert_eq!(h.actor.s3_gets, 1);

        // 6. Cold reboot: survives BOTH flushed S3 DeltaLayers on `main` AND unflushed WAL on `dev`!
        h.reboot();
        let (st, rb_main) = h.sql("main", "SELECT * FROM users");
        assert_eq!(st, 200, "reboot main failed: {rb_main}");
        assert!(rb_main.contains("1\talice\n") && rb_main.contains("2\tbob\n"));
        let (st, rb_dev) = h.sql("dev", "SELECT * FROM users");
        assert_eq!(st, 200, "reboot dev failed: {rb_dev}");
        assert!(rb_dev.contains("2\tbobby\n") && rb_dev.contains("3\tcarol\n"));
    }

    #[test]
    fn wal_wraparound_chunked_s3_flush_and_oversize_update_safety() {
        let mut h = Harness::new();
        assert_eq!(h.sql("main", "CREATE TABLE kv (k INT, v TEXT)").0, 200);
        // Insert 12 rows (exceeding single 512 B S3 DeltaLayer AND >6 row batch cap).
        for i in 1..=12 {
            let (st, body) = h.sql("main", &format!("INSERT INTO kv VALUES ({i}, 'val{i}')"));
            assert_eq!(st, 200, "insert {i} failed: {body}");
        }
        // Oversize UPDATE modifying 12 rows (> MAX_WAL_RECORDS_PER_ENTRY=6) MUST fail cleanly
        // with 54000 WITHOUT advancing Safekeeper LSN or bricking subsequent writes!
        let (st, body) = h.sql("main", "UPDATE kv SET v = 'boom'");
        assert_eq!(st, 400, "oversize update should fail: {body}");
        assert!(body.contains("54000"), "expected 54000: {body}");
        // Branch MUST still accept subsequent writes cleanly (zero MissingWalGap)!
        let (st, body) = h.sql("main", "INSERT INTO kv VALUES (13, 'ok13')");
        assert_eq!(st, 200, "post-oversize insert failed (bricked!): {body}");

        // Seed 6 rows, checkpoint to free WAL slots and exercise WAL wraparound, then write
        // 60 x 6-row updates (~27 KiB > MAX_DELTA_LAYER_BYTES = 24 KiB) to force multi-chunk S3!
        for _ in 0..6 {
            let (st, body) = h.sql("main", "INSERT INTO kv VALUES (99, 'seed')");
            assert_eq!(st, 200, "seed insert failed: {body}");
        }
        assert_eq!(h.sql("main", "FLUSH S3").0, 200);
        let chunks_before = h.s3.len();
        for u in 1..=60 {
            let (st, body) = h.sql("main", &format!("UPDATE kv SET v = 'u{u}' WHERE k = 99"));
            assert_eq!(st, 200, "multi-row update {u} failed: {body}");
        }

        // FLUSH S3 MUST succeed cleanly with a >20 KiB DeltaLayer (within 24 KiB S3 egress cap)!
        let (st, body) = h.sql("main", "FLUSH S3");
        assert_eq!(st, 200, "large FLUSH S3 failed: {body}");
        assert!(h.s3.len() > chunks_before, "expected new S3 layer after flush");
        let max_layer_bytes = h.s3.values().map(Vec::len).max().unwrap_or(0);
        assert!(
            max_layer_bytes > 20_000 && max_layer_bytes <= codec::MAX_DELTA_LAYER_BYTES,
            "expected >20 KiB DeltaLayer, got {max_layer_bytes}"
        );

        // Evict + cold reboot -> verify all rows hydrate cleanly from multi-chunk S3!
        h.reboot();
        let (st, body) = h.sql("main", "SELECT * FROM kv WHERE k = 13");
        assert_eq!(st, 200, "cold multi-chunk select failed: {body}");
        assert!(body.contains("13\tok13\n"), "got: {body}");

        // Tampered S3 layer (1-byte flip) MUST fail CRC32C cleanly with 58030!
        assert_eq!(h.sql("main", "EVICT CACHE").0, 200);
        let first_key = h.s3.keys().next().unwrap().clone();
        h.s3.get_mut(&first_key).unwrap()[10] ^= 0xFF;
        let (st, body) = h.sql("main", "SELECT * FROM kv WHERE k = 1");
        assert_eq!(st, 500, "tampered S3 layer must fail: {body}");
        assert!(body.contains("58030"), "expected 58030: {body}");
    }

    #[test]
    fn wal_ring_full_and_recovery_io_error_fail_closed() {
        let mut h = Harness::new();
        assert_eq!(h.sql("main", "CREATE TABLE t (id INT)").0, 200);
        // Fill the remaining 61 WAL slots (total 62 = WAL_SLOTS).
        for i in 1..=61 {
            let (st, body) = h.sql("main", &format!("INSERT INTO t VALUES ({i})"));
            assert_eq!(st, 200, "slot {i} failed: {body}");
        }
        // 63rd write without FLUSH S3 MUST be rejected with 53100 rather than overwriting LSN 1!
        let (st, body) = h.sql("main", "INSERT INTO t VALUES (62)");
        assert_eq!(st, 500, "expected WAL ring full error: {body}");
        assert!(body.contains("53100"), "expected 53100: {body}");

        // Block write error MUST roll back Safekeeper without bricking the branch.
        assert_eq!(h.sql("main", "FLUSH S3").0, 200);
        h.fail_next_write = true;
        let (st, body) = h.sql("main", "INSERT INTO t VALUES (62)");
        assert_eq!(st, 500, "expected write error: {body}");
        assert!(body.contains("58030"));
        let (st, body) = h.sql("main", "INSERT INTO t VALUES (62)");
        assert_eq!(st, 200, "post-write-error insert must succeed: {body}");

        // Recovery read error MUST fail closed (57P03), never silently booting empty!
        h.reboot();
        h.fail_next_read = true;
        let (st, body) = h.sql("main", "SELECT * FROM t WHERE id = 1");
        assert_eq!(st, 503, "recovery read error must fail closed with 503/57P03: {body}");
        assert!(body.contains("57P03"));
    }

    #[test]
    fn sql_parser_respects_quotes_and_escapes() {
        let mut h = Harness::new();
        assert_eq!(h.sql("main", "CREATE TABLE notes (id INT, txt TEXT)").0, 200);
        // Keyword ' WHERE ' inside quotes must not confuse parser!
        let (st, body) = h.sql("main", "INSERT INTO notes VALUES (1, 'a WHERE b')");
        assert_eq!(st, 200, "quoted WHERE failed: {body}");
        let (st, body) = h.sql("main", "SELECT * FROM notes WHERE txt = 'a WHERE b'");
        assert_eq!(st, 200, "select quoted WHERE failed: {body}");
        assert!(body.contains("1\ta WHERE b\n"), "got: {body}");
    }
}
