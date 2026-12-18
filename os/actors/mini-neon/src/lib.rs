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
mod pgwire;
mod sql;

#[cfg(target_arch = "wasm32")]
use std::cell::UnsafeCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;

use alakir_core::pageserver::{
    LayerObject, PageServerConfig, PageServerCore, PageServerError, Timeline,
};
use alakir_core::raft::{RaftConfig, RaftEvent};
use alakir_core::safekeeper::{CommittedWalEntry, Lsn, PageId, SafekeeperGroup, WalEntry, WalRecord};
use alakir_core::types::NodeId;
#[cfg(target_arch = "wasm32")]
use alakir_os_abi::decode_input;
use alakir_os_abi::{
    ActorInput, BLOCK_SIZE, CmdBatchWriter, EGRESS_TARGET_S3, FmtBuf, MAX_ACTOR_IO_LEN,
    MAX_HTTP_BODY_LEN,
};

use codec::{
    META_LBA_A, META_LBA_B, MetaSnapshot, TOTAL_LBAS, WAL_LBA_START, WAL_SLOTS, WalBlockRecord,
    decode_meta_block, decode_s3_delta_layer, decode_wal_block, encode_meta_block,
    encode_s3_delta_layer, encode_wal_block, pick_latest_meta,
};
use pgwire::PgWireBuf;
use sql::{
    CATALOG_PAGE, MAX_TABLES, SLOT_BYTES, Stmt, decode_catalog, decode_rows, encode_catalog_slot,
    encode_deleted_row_slot, encode_row_slot, find_free_row_slot, parse_sql,
};

const MAX_QUEUED_REQS: usize = 8;
const MAX_S3_FETCH_ATTEMPTS: usize = 8;

fn fmt_str<const N: usize>(b: &FmtBuf<N>) -> &str {
    core::str::from_utf8(b.as_bytes()).unwrap_or("")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplyKind {
    PgWire,
    HttpText,
}

#[derive(Clone)]
struct IncomingReq {
    req_id: u64,
    kind: ReplyKind,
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
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum IoOp {
    ReadMetaA,
    ReadMetaB,
    ScanWal(u64),
    WriteWal,
    FlushWal,
    WriteMeta,
    FlushMeta,
}

enum ActiveTask {
    /// Writing a committed WAL entry (BlockWrite + BlockFlush) before ingesting & replying.
    CommitWal {
        req: IncomingReq,
        timeline: String,
        committed: CommittedWalEntry,
        tag: String,
    },
    /// Writing updated A/B Meta Superblock (after `BRANCH`, `FENCE`, or `FLUSH S3`).
    CommitMeta {
        req: IncomingReq,
        reply_tag: String,
    },
    /// Uploading a flushed `DeltaLayer` to S3 via TLS 1.3 + AWS SigV4 `PUT`.
    UploadS3 {
        req: IncomingReq,
        io_id: u64,
        timeline: String,
        prev_timeline: Box<Timeline>,
        layer: Box<LayerObject>,
    },
    /// Hydrating a cold S3 `DeltaLayer` via `GET`, then resuming `req` seamlessly.
    FetchS3ForReq {
        req: IncomingReq,
        io_id: u64,
        layer_id: String,
        fetches_done: usize,
    },
}

struct MiniNeonActor {
    phase: BootPhase,
    pageserver: PageServerCore,
    safekeepers: BTreeMap<String, SafekeeperGroup>,
    layer_cache: BTreeMap<String, LayerObject>,
    meta_seq: u64,
    wal_seq: u64,
    active_fence: u64,
    next_tx_id: u64,
    next_io_id: u64,
    s3_puts: u64,
    s3_gets: u64,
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
            meta_seq: 0,
            wal_seq: 0,
            active_fence: 1,
            next_tx_id: 1,
            next_io_id: 1,
            s3_puts: 0,
            s3_gets: 0,
            io_inflight: None,
            active_task: None,
            queued_reqs: VecDeque::new(),
        }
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
        self.phase = BootPhase::Recovering {
            meta_a: None,
            meta_b: None,
            next_wal_lba: WAL_LBA_START,
            wal_records: Vec::new(),
        };
        let io_id = self.alloc_io_id();
        self.io_inflight = Some((io_id, IoOp::ReadMetaA));
        let _ = batch.push_blk_read(io_id, META_LBA_A);
    }

    fn finish_boot_recovery(
        &mut self,
        meta_a: Option<MetaSnapshot>,
        meta_b: Option<MetaSnapshot>,
        mut wal_records: Vec<WalBlockRecord>,
    ) {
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
            let Some(tl) = self.pageserver.timelines.get(&rec.timeline_id) else {
                continue;
            };
            if rec.entry.lsn <= tl.last_record_lsn {
                continue;
            }
            if rec.entry.lsn == tl.last_record_lsn + 1
                && self
                    .pageserver
                    .ingest_wal_with_flush(&rec.timeline_id, &rec.entry, false)
                    .is_ok()
                && let Some(sk) = self.safekeepers.get_mut(&rec.timeline_id)
            {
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

    fn start_meta_commit(
        &mut self,
        req: IncomingReq,
        reply_tag: String,
        batch: &mut CmdBatchWriter<'_>,
    ) {
        let next_seq = self.meta_seq.saturating_add(1);
        let snap = self.build_meta_snapshot(next_seq);
        let mut block = [0u8; BLOCK_SIZE];
        if !encode_meta_block(&snap, &mut block) {
            self.reply_error(&req, "54000", "meta superblock full", batch);
            return;
        }
        self.meta_seq = next_seq;
        let lba = MetaSnapshot::target_lba_for_seq(next_seq);
        let io_id = self.alloc_io_id();
        self.io_inflight = Some((io_id, IoOp::WriteMeta));
        self.active_task = Some(ActiveTask::CommitMeta { req, reply_tag });
        let _ = batch.push_blk_write(io_id, lba, &block);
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
                let mut out = FmtBuf::<MAX_HTTP_BODY_LEN>::new();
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
                let mut emitted = 0usize;
                for row in rows {
                    let refs: Vec<&str> = row.iter().map(String::as_str).collect();
                    if !w.push_data_row(&refs) {
                        break;
                    }
                    emitted += 1;
                }
                let mut tag = FmtBuf::<32>::new();
                let _ = write!(tag, "SELECT {emitted}");
                ok = ok && w.push_cmd_complete(fmt_str(&tag)) && w.push_ready();
                if ok {
                    let _ = batch.push_reply_http(req.req_id, 200, &w.into_bytes());
                } else {
                    let err = PgWireBuf::finish_error("54000", "result too large");
                    let _ = batch.push_reply_http(req.req_id, 200, &err);
                }
            }
            ReplyKind::HttpText => {
                let mut out = FmtBuf::<MAX_HTTP_BODY_LEN>::new();
                for (i, c) in cols.iter().enumerate() {
                    if i > 0 {
                        let _ = out.write_str("\t");
                    }
                    let _ = out.write_str(c);
                }
                let _ = out.write_str("\n");
                for row in rows {
                    for (i, v) in row.iter().enumerate() {
                        if i > 0 {
                            let _ = out.write_str("\t");
                        }
                        let _ = out.write_str(v);
                    }
                    let _ = out.write_str("\n");
                }
                let _ = batch.push_reply_http(req.req_id, 200, out.as_bytes());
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
                let status = if sqlstate == "40001" { 409 } else { 400 };
                let mut out = FmtBuf::<MAX_HTTP_BODY_LEN>::new();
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
        if fetches_done >= MAX_S3_FETCH_ATTEMPTS {
            self.reply_error(&req, "58030", "s3 fetch limit exceeded", batch);
            return;
        }
        let mut path = FmtBuf::<256>::new();
        if write!(path, "/alakir-os/neon/{layer_id}").is_err() {
            self.reply_error(&req, "58030", "s3 layer path too long", batch);
            return;
        }
        let io_id = self.alloc_io_id();
        self.active_task = Some(ActiveTask::FetchS3ForReq {
            req,
            io_id,
            layer_id,
            fetches_done: fetches_done + 1,
        });
        let _ = batch.push_egress_http(io_id, EGRESS_TARGET_S3, b"GET", path.as_bytes(), b"");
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
        let tx_id = self.alloc_tx_id();
        let Some(sk) = self.safekeepers.get_mut(&timeline) else {
            self.reply_error(&req, "3D000", "unknown branch", batch);
            return;
        };
        let step_out = match sk.propose_wal(WalEntry {
            fence_token,
            tx_id,
            expected_lsn: None,
            records,
        }) {
            Ok(o) => o,
            Err(e) => {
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
            self.reply_error(&req, "40001", fmt_str(&msg), batch);
            return;
        }
        let Some(committed) = step_out.newly_committed.into_iter().next() else {
            self.reply_error(&req, "58000", "safekeeper did not commit", batch);
            return;
        };
        self.active_fence = self.active_fence.max(committed.fence_token);
        for other in self.safekeepers.values_mut() {
            other.horizon.max_fence_token = other.horizon.max_fence_token.max(self.active_fence);
        }

        let next_wal_seq = self.wal_seq.saturating_add(1);
        let wal_rec = WalBlockRecord {
            wal_seq: next_wal_seq,
            timeline_id: timeline.clone(),
            entry: committed.clone(),
        };
        let mut block = [0u8; BLOCK_SIZE];
        if !encode_wal_block(&wal_rec, &mut block) {
            self.reply_error(&req, "54000", "wal record too large", batch);
            return;
        }
        self.wal_seq = next_wal_seq;
        let lba = WAL_LBA_START + ((next_wal_seq - 1) % WAL_SLOTS);
        let io_id = self.alloc_io_id();
        self.io_inflight = Some((io_id, IoOp::WriteWal));
        self.active_task = Some(ActiveTask::CommitWal {
            req,
            timeline,
            committed,
            tag,
        });
        let _ = batch.push_blk_write(io_id, lba, &block);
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
        let fence_token = parsed.fence_override.unwrap_or(self.active_fence);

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
                let n = self.layer_cache.len();
                self.layer_cache.clear();
                let mut tag = FmtBuf::<48>::new();
                let _ = write!(tag, "EVICTED {n}");
                self.reply_cmd_ok(&req, fmt_str(&tag), batch);
            }
            Stmt::Fence { token } => {
                if token < self.active_fence {
                    let mut msg = FmtBuf::<96>::new();
                    let _ = write!(msg, "stale fence token {token} < {}", self.active_fence);
                    self.reply_error(&req, "40001", fmt_str(&msg), batch);
                    return;
                }
                let mut tag = FmtBuf::<32>::new();
                let _ = write!(tag, "FENCE {token}");
                self.propose_and_write_wal(
                    req,
                    token,
                    vec![WalRecord::EpochMarker { fence_token: token }],
                    fmt_str(&tag).to_string(),
                    batch,
                );
            }
            Stmt::Branch { new_branch, at_lsn } => {
                let fork_lsn = match self
                    .pageserver
                    .branch_timeline(&new_branch, &req.branch, at_lsn)
                {
                    Ok(lsn) => lsn,
                    Err(e) => {
                        let mut msg = FmtBuf::<96>::new();
                        let _ = write!(msg, "{e}");
                        self.reply_error(&req, "42P04", fmt_str(&msg), batch);
                        return;
                    }
                };
                self.safekeepers.insert(
                    new_branch.clone(),
                    new_elected_safekeeper(&new_branch, fork_lsn, self.active_fence),
                );
                let mut tag = FmtBuf::<48>::new();
                let _ = write!(tag, "BRANCH {new_branch} {fork_lsn}");
                self.start_meta_commit(req, fmt_str(&tag).to_string(), batch);
            }
            Stmt::FlushS3 => {
                let timeline = req.branch.clone();
                let Some(prev_timeline) = self.pageserver.timelines.get(&timeline).cloned() else {
                    self.reply_error(&req, "3D000", "unknown branch", batch);
                    return;
                };
                let flushed = match self.pageserver.flush_ephemeral(&timeline) {
                    Ok(Some(layer)) => layer,
                    Ok(None) => {
                        self.reply_cmd_ok(&req, "FLUSH 0", batch);
                        return;
                    }
                    Err(e) => {
                        let mut msg = FmtBuf::<96>::new();
                        let _ = write!(msg, "{e}");
                        self.reply_error(&req, "58030", fmt_str(&msg), batch);
                        return;
                    }
                };
                let LayerObject::Delta(ref delta) = flushed else {
                    self.pageserver.timelines.insert(timeline, prev_timeline);
                    self.reply_error(&req, "58030", "unexpected layer kind", batch);
                    return;
                };
                let Some(encoded) = encode_s3_delta_layer(delta) else {
                    self.pageserver.timelines.insert(timeline, prev_timeline);
                    self.reply_error(&req, "54000", "delta layer exceeds 512B S3 egress cap", batch);
                    return;
                };
                let mut path = FmtBuf::<256>::new();
                if write!(path, "/alakir-os/neon/{}", delta.id).is_err() {
                    self.pageserver.timelines.insert(timeline, prev_timeline);
                    self.reply_error(&req, "54000", "layer path too long", batch);
                    return;
                }
                let io_id = self.alloc_io_id();
                self.active_task = Some(ActiveTask::UploadS3 {
                    req,
                    io_id,
                    timeline,
                    prev_timeline: Box::new(prev_timeline),
                    layer: Box::new(flushed),
                });
                let _ = batch.push_egress_http(
                    io_id,
                    EGRESS_TARGET_S3,
                    b"PUT",
                    path.as_bytes(),
                    &encoded,
                );
            }
            Stmt::CreateTable { table, cols } => {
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
                        self.reply_error(&req, "58000", fmt_str(&msg), batch);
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
                        self.reply_error(&req, "58000", fmt_str(&msg), batch);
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
                        self.reply_error(&req, "58000", fmt_str(&msg), batch);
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
                        self.reply_error(&req, "58000", fmt_str(&msg), batch);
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
                        self.reply_error(&req, "58000", fmt_str(&msg), batch);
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
                        self.reply_error(&req, "58000", fmt_str(&msg), batch);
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
                        self.reply_error(&req, "58000", fmt_str(&msg), batch);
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
                self.propose_and_write_wal(req, fence_token, records, fmt_str(&tag).to_string(), batch);
            }
            Stmt::Delete { table, filter } => {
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
                        self.reply_error(&req, "58000", fmt_str(&msg), batch);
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
                        self.reply_error(&req, "58000", fmt_str(&msg), batch);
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
                self.propose_and_write_wal(req, fence_token, records, fmt_str(&tag).to_string(), batch);
            }
        }
    }

    fn pump(&mut self, batch: &mut CmdBatchWriter<'_>) {
        if !matches!(self.phase, BootPhase::Running) {
            return;
        }
        while self.active_task.is_none() && self.io_inflight.is_none() {
            let Some(next_req) = self.queued_reqs.pop_front() else {
                break;
            };
            self.execute_req(next_req, 0, batch);
        }
    }

    fn enqueue_req(&mut self, req: IncomingReq, batch: &mut CmdBatchWriter<'_>) {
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
        let branch = query
            .strip_prefix("branch=")
            .filter(|b| !b.is_empty())
            .unwrap_or("main")
            .to_ascii_lowercase();

        if method == b"GET" && route == "/pg/status" {
            self.enqueue_req(
                IncomingReq {
                    req_id,
                    kind: ReplyKind::HttpText,
                    branch,
                    sql: "SHOW STATUS".to_string(),
                },
                batch,
            );
            return;
        }
        if method == b"POST" && route == "/pg/sql" {
            let Ok(sql_str) = core::str::from_utf8(body) else {
                let _ = batch.push_reply_http(req_id, 400, b"non-utf8 sql\n");
                return;
            };
            self.enqueue_req(
                IncomingReq {
                    req_id,
                    kind: ReplyKind::HttpText,
                    branch,
                    sql: sql_str.to_string(),
                },
                batch,
            );
            return;
        }
        let _ = batch.push_reply_http(req_id, 404, b"not found\n");
    }

    fn step(&mut self, input: ActorInput<'_>, out: &mut [u8; MAX_ACTOR_IO_LEN]) -> usize {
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
                let Ok(sql_str) = core::str::from_utf8(sql) else {
                    let err = PgWireBuf::finish_error("22021", "invalid UTF-8 query");
                    let _ = batch.push_reply_http(req_id, 200, &err);
                    return batch.finish().unwrap_or(0);
                };
                self.enqueue_req(
                    IncomingReq {
                        req_id,
                        kind: ReplyKind::PgWire,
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
                            if ok {
                                *meta_a = decode_meta_block(data);
                            }
                            let next_id = self.alloc_io_id();
                            self.io_inflight = Some((next_id, IoOp::ReadMetaB));
                            let _ = batch.push_blk_read(next_id, META_LBA_B);
                        }
                        IoOp::ReadMetaB => {
                            if ok {
                                *meta_b = decode_meta_block(data);
                            }
                            let lba = *next_wal_lba;
                            let next_id = self.alloc_io_id();
                            self.io_inflight = Some((next_id, IoOp::ScanWal(lba)));
                            let _ = batch.push_blk_read(next_id, lba);
                        }
                        IoOp::ScanWal(cur_lba) => {
                            if ok && let Some(rec) = decode_wal_block(data) {
                                wal_records.push(rec);
                            }
                            let next = cur_lba + 1;
                            if next < TOTAL_LBAS {
                                *next_wal_lba = next;
                                let next_id = self.alloc_io_id();
                                self.io_inflight = Some((next_id, IoOp::ScanWal(next)));
                                let _ = batch.push_blk_read(next_id, next);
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
                    self.finish_boot_recovery(a, b, wals);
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
                        let req = match task {
                            ActiveTask::CommitWal { req, .. }
                            | ActiveTask::CommitMeta { req, .. }
                            | ActiveTask::UploadS3 { req, .. }
                            | ActiveTask::FetchS3ForReq { req, .. } => req,
                        };
                        self.reply_error(&req, "58030", "block write error", &mut batch);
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
                self.io_inflight = Some((fid, next_op));
                let _ = batch.push_blk_flush(fid);
            }
            ActorInput::BlockFlushDone { io_id, ok } => {
                let Some((exp_id, op)) = self.io_inflight else {
                    return batch.finish().unwrap_or(0);
                };
                if exp_id != io_id {
                    return batch.finish().unwrap_or(0);
                }
                self.io_inflight = None;
                match (op, self.active_task.take()) {
                    (
                        IoOp::FlushWal,
                        Some(ActiveTask::CommitWal {
                            req,
                            timeline,
                            committed,
                            tag,
                        }),
                    ) => {
                        if !ok {
                            self.reply_error(&req, "58030", "wal flush error", &mut batch);
                        } else if let Err(e) = self
                            .pageserver
                            .ingest_wal_with_flush(&timeline, &committed, false)
                        {
                            let mut msg = FmtBuf::<96>::new();
                            let _ = write!(msg, "pageserver ingest: {e}");
                            self.reply_error(&req, "58000", fmt_str(&msg), &mut batch);
                        } else {
                            self.reply_cmd_ok(&req, &tag, &mut batch);
                        }
                    }
                    (
                        IoOp::FlushMeta,
                        Some(ActiveTask::CommitMeta { req, reply_tag }),
                    ) => {
                        if !ok {
                            self.reply_error(&req, "58030", "meta flush error", &mut batch);
                        } else {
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
                    } if exp_id == io_id => {
                        if !(200..300).contains(&status) {
                            // Atomic rollback: keep ephemeral layer intact when S3 PUT fails!
                            self.pageserver.timelines.insert(timeline, *prev_timeline);
                            let mut msg = FmtBuf::<96>::new();
                            let _ = write!(msg, "s3 PUT failed (status={status})");
                            self.reply_error(&req, "58030", fmt_str(&msg), &mut batch);
                            self.pump(&mut batch);
                            return batch.finish().unwrap_or(0);
                        }
                        self.s3_puts = self.s3_puts.saturating_add(1);
                        let lid = layer.id().to_string();
                        let end_lsn = match layer.as_ref() {
                            LayerObject::Delta(d) => d.end_lsn,
                            LayerObject::Image(i) => i.lsn,
                        };
                        self.layer_cache.insert(lid.clone(), *layer);
                        if let Some(sk) = self.safekeepers.get_mut(&timeline) {
                            let _ = sk.propose_s3_horizon(end_lsn);
                        }
                        let mut tag = FmtBuf::<96>::new();
                        let _ = write!(tag, "FLUSHED {lid} lsn={end_lsn}");
                        self.start_meta_commit(req, fmt_str(&tag).to_string(), &mut batch);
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
                            self.reply_error(&req, "58030", fmt_str(&msg), &mut batch);
                            self.pump(&mut batch);
                            return batch.finish().unwrap_or(0);
                        }
                        let Some(delta) = decode_s3_delta_layer(&layer_id, body) else {
                            self.reply_error(&req, "58030", "corrupt s3 delta layer", &mut batch);
                            self.pump(&mut batch);
                            return batch.finish().unwrap_or(0);
                        };
                        self.s3_gets = self.s3_gets.saturating_add(1);
                        self.layer_cache.insert(layer_id, LayerObject::Delta(delta));
                        // Re-execute the paused SQL query now that the cold layer is hydrated!
                        self.execute_req(req, fetches_done, &mut batch);
                        self.pump(&mut batch);
                    }
                    other => {
                        self.active_task = Some(other);
                    }
                }
            }
            ActorInput::Tick { .. }
            | ActorInput::ClusterCfg { .. }
            | ActorInput::PeerMsg { .. } => {}
        }

        batch.finish().unwrap_or(0)
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm_exports {
    use super::*;

    struct WasmCell<T>(UnsafeCell<T>);
    // Safety: `wasm32-unknown-unknown` without atomics is strictly single-threaded.
    unsafe impl<T> Sync for WasmCell<T> {}

    static IN_BUF: WasmCell<[u8; MAX_ACTOR_IO_LEN]> =
        WasmCell(UnsafeCell::new([0; MAX_ACTOR_IO_LEN]));
    static OUT_BUF: WasmCell<[u8; MAX_ACTOR_IO_LEN]> =
        WasmCell(UnsafeCell::new([0; MAX_ACTOR_IO_LEN]));
    static SNAP_BUF: WasmCell<[u8; 48]> = WasmCell(UnsafeCell::new([0; 48]));
    static ACTOR: WasmCell<Option<MiniNeonActor>> = WasmCell(UnsafeCell::new(None));

    #[unsafe(no_mangle)]
    pub extern "C" fn alakir_alloc(len: u32) -> u32 {
        if (len as usize) > MAX_ACTOR_IO_LEN {
            return 0;
        }
        IN_BUF.0.get() as u32
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn alakir_step(ptr: u32, len: u32) -> u64 {
        let expected_ptr = IN_BUF.0.get() as u32;
        let len_usize = len as usize;
        let out = unsafe { &mut *OUT_BUF.0.get() };
        if ptr != expected_ptr || len_usize > MAX_ACTOR_IO_LEN {
            return ((OUT_BUF.0.get() as u64) << 32) | 0;
        }
        let inp = unsafe { &(&*IN_BUF.0.get())[..len_usize] };
        let Some(event) = decode_input(inp) else {
            return ((OUT_BUF.0.get() as u64) << 32) | 0;
        };
        let slot = unsafe { &mut *ACTOR.0.get() };
        let actor = slot.get_or_insert_with(MiniNeonActor::new);
        let out_len = actor.step(event, out);
        ((OUT_BUF.0.get() as u64) << 32) | (out_len as u64)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn alakir_export_state() -> u64 {
        ((SNAP_BUF.0.get() as u64) << 32) | 48u64
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn alakir_import_state(_ptr: u32, len: u32) -> u32 {
        u32::from(len != 48)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn alakir_healthcheck() -> u32 {
        1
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
    }

    impl Harness {
        fn new() -> Self {
            Self {
                actor: MiniNeonActor::new(),
                disk: vec![[0u8; BLOCK_SIZE]; TOTAL_LBAS as usize],
                s3: BTreeMap::new(),
                next_req: 1,
            }
        }

        fn reboot(&mut self) {
            self.actor = MiniNeonActor::new();
        }

        fn sql(&mut self, branch: &str, query: &str) -> (u16, String) {
            let req_id = self.next_req;
            self.next_req += 1;
            let mut out = [0u8; MAX_ACTOR_IO_LEN];
            let mut n = self.actor.step(
                ActorInput::HttpReq {
                    req_id,
                    method: b"POST",
                    path: format!("/pg/sql?branch={branch}").as_bytes(),
                    body: query.as_bytes(),
                },
                &mut out,
            );
            for _ in 0..200 {
                let mut cmds: Vec<(u8, u64, u64, Vec<u8>, u16, String, String)> = Vec::new();
                for cmd in CmdBatchIter::new(&out[..n]).unwrap() {
                    match cmd {
                        ActorCmd::ReplyHttp {
                            req_id: rid,
                            status,
                            body,
                        } => {
                            assert_eq!(rid, req_id);
                            return (status, String::from_utf8_lossy(body).to_string());
                        }
                        ActorCmd::BlockRead { io_id, lba } => {
                            cmds.push((1, io_id, lba, Vec::new(), 0, String::new(), String::new()));
                        }
                        ActorCmd::BlockWrite { io_id, lba, data } => {
                            cmds.push((2, io_id, lba, data.to_vec(), 0, String::new(), String::new()));
                        }
                        ActorCmd::BlockFlush { io_id } => {
                            cmds.push((3, io_id, 0, Vec::new(), 0, String::new(), String::new()));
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
                                0,
                                String::from_utf8(method.to_vec()).unwrap(),
                                String::from_utf8(path.to_vec()).unwrap(),
                            ));
                        }
                        ActorCmd::SendPeer { .. } => panic!("unexpected SendPeer"),
                    }
                }
                assert!(!cmds.is_empty(), "actor stalled without replying");
                for (kind, io_id, lba, data, _, method, path) in cmds {
                    n = match kind {
                        1 => {
                            let blk = self.disk[lba as usize];
                            self.actor.step(
                                ActorInput::BlockReadDone {
                                    io_id,
                                    ok: true,
                                    data: &blk,
                                },
                                &mut out,
                            )
                        }
                        2 => {
                            self.disk[lba as usize].copy_from_slice(&data);
                            self.actor
                                .step(ActorInput::BlockWriteDone { io_id, ok: true }, &mut out)
                        }
                        3 => self
                            .actor
                            .step(ActorInput::BlockFlushDone { io_id, ok: true }, &mut out),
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
                                &mut out,
                            )
                        }
                        _ => unreachable!(),
                    };
                }
            }
            panic!("exceeded max steps");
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

        // 2. Zombie-compute fencing: advance fence to 5, reject stale fence 4!
        let (st, body) = h.sql("main", "FENCE 5");
        assert_eq!(st, 200, "got: {body}");
        let (st, body) = h.sql("main", "WITH FENCE 4 INSERT INTO users VALUES (9, 'zombie')");
        assert_eq!(st, 409, "stale zombie must be rejected with 409/40001: {body}");
        assert!(body.contains("40001"));

        // 3. O(1) CoW Branching + isolation
        let (st, body) = h.sql("main", "BRANCH dev");
        assert_eq!(st, 200, "got: {body}");
        assert_eq!(h.sql("dev", "UPDATE users SET name = 'bobby' WHERE id = 2").0, 200);
        assert_eq!(h.sql("dev", "INSERT INTO users VALUES (3, 'carol')").0, 200);

        let (_, main_rows) = h.sql("main", "SELECT * FROM users");
        assert!(main_rows.contains("2\tbob\n") && !main_rows.contains("carol"), "main mutated: {main_rows}");
        let (_, dev_rows) = h.sql("dev", "SELECT * FROM users");
        assert!(dev_rows.contains("2\tbobby\n") && dev_rows.contains("3\tcarol\n"), "dev wrong: {dev_rows}");

        // 4. Time-travel `GetPage@LSN` (at LSN 2, only alice exists, not bob!)
        let (st, tt_rows) = h.sql("main", "SELECT * FROM users AT LSN 2");
        assert_eq!(st, 200);
        assert!(tt_rows.contains("1\talice\n") && !tt_rows.contains("bob"), "time-travel wrong: {tt_rows}");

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
}
