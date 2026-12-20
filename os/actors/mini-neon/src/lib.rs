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

mod catalog;
mod codec;
mod page_store;
mod pgwire;
mod sql;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;

use alakir_core::pageserver::{
    EphemeralLayer, LayerObject, PageOp, PageServerConfig, PageServerCore, PageServerError,
    Timeline,
};
use alakir_core::raft::{RaftConfig, RaftEvent};
use alakir_core::safekeeper::{
    CommittedWalEntry, Lsn, PAGE_SIZE, PageId, SafekeeperGroup, WalEntry, WalRecord,
};
use alakir_core::types::NodeId;
use alakir_os_abi::{
    ActorInput, BLOCK_SIZE, CmdBatchWriter, DO_STATE_OP_GET, DO_STATE_OP_PUT, EGRESS_TARGET_S3,
    FmtBuf, MAX_ACTOR_IO_LEN, MAX_USER_EGRESS_RESP_BYTES, is_valid_app_name,
    is_valid_do_full_key, is_valid_user_db_timeline,
};

use codec::{
    META_LBA_A, META_LBA_B, MetaSnapshot, TOTAL_LBAS, WAL_LBA_START, WAL_SLOTS, WalBlockRecord,
    WalChunk, check_s3_flushable, decode_meta_block, decode_s3_delta_layer, decode_wal_chunk,
    encode_meta_block, encode_s3_delta_layer, encode_wal_blocks, pick_latest_meta,
    reassemble_wal_chunks_with_slots, recommended_wal_slots, wal_blocks_needed,
};
use page_store::{
    CATALOG_PAGE, FLAG_CATALOG_PAGE, FLAG_DATA_PAGE, MAX_PAGES_PER_TABLE, MAX_TABLES, SlottedPage,
    decode_catalog, decode_rows_on_page, encode_catalog_tuple, encode_row_tuple,
};
use pgwire::PgWireBuf;
use sql::{Stmt, parse_sql};

const MAX_QUEUED_REQS: usize = 64;
const MAX_USER_TIMELINES: usize = 16;
const MAX_TIMELINES_PER_APP: usize = 4;
const MAX_SCAN_ROWS: usize = 65_536;
const MAX_SCAN_ROWS_PG: usize = 16_384;
const DO_STATE_TIMELINE: &str = "_do";
const DO_STATE_TABLE: &str = "_do_state";
const DO_STATE_REL: u32 = 1;
/// Byte-bounded S3 layer cache cap (3 MiB in production inside 8 MiB mini-neon linear memory;
/// 256 KiB under unit tests so eviction & non-thrashing tests exercise cache pressure deterministically).
#[cfg(not(test))]
const MAX_LAYER_CACHE_BYTES: usize = 3 * 1024 * 1024;
#[cfg(test)]
const MAX_LAYER_CACHE_BYTES: usize = 256 * 1024;
const MIN_PUMP_BATCH_BYTES: usize = codec::MAX_DELTA_LAYER_BYTES + 320;
const ERROR_REPLY_HEADROOM: usize = 1024;
const _: () = assert!(MIN_PUMP_BATCH_BYTES <= MAX_ACTOR_IO_LEN);
const TASK_WATCHDOG_MS: u64 = 4_750;

fn layer_byte_size(obj: &LayerObject) -> usize {
    match obj {
        LayerObject::Delta(d) => {
            let mut total = 64usize
                .saturating_add(d.id.len())
                .saturating_add(d.timeline_id.len());
            for ops in d.ops.values() {
                for (_, op) in ops {
                    total = total.saturating_add(16);
                    match op {
                        PageOp::Image(bytes) => total = total.saturating_add(bytes.len()),
                        PageOp::Delta { patch, .. } => total = total.saturating_add(patch.len()),
                        PageOp::Truncate => {}
                    }
                }
            }
            for truncs in d.rel_truncations.values() {
                total = total.saturating_add(truncs.len().saturating_mul(16));
            }
            total
        }
        LayerObject::Image(img) => {
            64usize
                .saturating_add(img.id.len())
                .saturating_add(img.pages.len().saturating_mul(PAGE_SIZE + 16))
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReplyKind {
    PgWire,
    HttpText,
    UserJson,
    DoStateGet,
    DoStatePut(u64),
}

#[derive(Clone)]
enum DoStateReq {
    Get {
        key: String,
    },
    Put {
        key: String,
        expected_ver: u64,
        state: Vec<u8>,
    },
}

#[derive(Clone)]
struct IncomingReq {
    req_id: u64,
    kind: ReplyKind,
    privileged: bool,
    /// True ONLY for internal capability RPCs (`UserDbQuery` / `DoStateOp`) from `wasm-worker`.
    is_internal_cap: bool,
    branch: String,
    sql: String,
    max_rows: Option<usize>,
    row_scope: Option<(String, String)>,
    do_req: Option<DoStateReq>,
    auto_flush_retries: u8,
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        let n = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

fn b64_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some((b - b'A') as u32),
        b'a'..=b'z' => Some((b - b'a' + 26) as u32),
        b'0'..=b'9' => Some((b - b'0' + 52) as u32),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn b64_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let chunks = bytes.as_chunks::<4>().0;
    let last_idx = chunks.len().saturating_sub(1);
    let mut out = Vec::with_capacity(chunks.len() * 3);
    for (ci, chunk) in chunks.iter().enumerate() {
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        if chunk[2] == b'=' {
            if ci != last_idx || chunk[3] != b'=' || (b & 0x0F) != 0 {
                return None;
            }
            out.push(((a << 2) | (b >> 4)) as u8);
        } else if chunk[3] == b'=' {
            if ci != last_idx {
                return None;
            }
            let c = b64_val(chunk[2])?;
            if (c & 0x03) != 0 {
                return None;
            }
            out.push(((a << 2) | (b >> 4)) as u8);
            out.push((((b & 0x0F) << 4) | (c >> 2)) as u8);
        } else {
            let c = b64_val(chunk[2])?;
            let d = b64_val(chunk[3])?;
            out.push(((a << 2) | (b >> 4)) as u8);
            out.push((((b & 0x0F) << 4) | (c >> 2)) as u8);
            out.push((((c & 0x03) << 6) | d) as u8);
        }
    }
    Some(out)
}

enum BootPhase {
    Uninitialized,
    Recovering {
        meta_a: Option<MetaSnapshot>,
        meta_b: Option<MetaSnapshot>,
        wal_slot_count: u64,
        next_wal_lba: u64,
        wal_chunks: Vec<(u64, WalChunk)>,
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

struct CompactedDelta {
    start: usize,
    end: usize,
    delta: alakir_core::pageserver::DeltaLayer,
    encoded: Vec<u8>,
    superseded: Vec<String>,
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
        superseded_layers: Vec<String>,
        compacted_layer: Option<Box<LayerObject>>,
    },
}

enum ActiveTask {
    /// Writing a committed 1..=5-block WAL entry (BlockWrites + BlockFlush) before ingesting & replying.
    CommitWal {
        req: IncomingReq,
        timeline: String,
        committed: CommittedWalEntry,
        tag: String,
        base_wal_seq: u64,
        block_count: u16,
        stamped_meta_seq: Option<u64>,
        remaining_blocks: VecDeque<(u64, [u8; BLOCK_SIZE])>,
    },
    /// Writing updated A/B Meta Superblock (after `BRANCH` or `FLUSH S3`).
    CommitMeta {
        req: IncomingReq,
        next_seq: u64,
        reply_tag: String,
        rollback: MetaRollback,
    },
    /// Uploading a flushed or compacted `DeltaLayer` chunk to S3 via TLS 1.3 + AWS SigV4 `PUT`.
    UploadS3 {
        req: IncomingReq,
        io_id: u64,
        timeline: String,
        prev_timeline: Box<Timeline>,
        layer: Box<LayerObject>,
        chunks_flushed: usize,
        continue_flush: bool,
        superseded_layers: Vec<String>,
    },
    /// Hydrating a cold S3 `DeltaLayer` via `GET` for background compaction after reboot/eviction.
    FetchS3ForCompact {
        req: IncomingReq,
        io_id: u64,
        layer_id: String,
        fetches_done: usize,
    },
    /// Hydrating a cold S3 `DeltaLayer` via `GET`, carrying already-materialized pages and pinned
    /// layers so multi-layer cold reads never evict their own working set or thrash!
    FetchS3ForReq {
        req: IncomingReq,
        io_id: u64,
        layer_id: String,
        fetches_done: usize,
        req_pages: BTreeMap<PageId, Vec<u8>>,
        pinned_layers: BTreeSet<String>,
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
    layer_cache: BTreeMap<String, (LayerObject, usize)>,
    layer_cache_order: VecDeque<String>,
    layer_cache_bytes: usize,
    disk_total_blocks: u64,
    wal_slot_count: u64,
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
    auto_flush_waiter: Option<IncomingReq>,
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
            layer_cache_bytes: 0,
            disk_total_blocks: TOTAL_LBAS,
            wal_slot_count: WAL_SLOTS,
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
            auto_flush_waiter: None,
        }
    }

    fn cache_insert_with_pins(
        &mut self,
        layer_id: String,
        obj: LayerObject,
        pinned: Option<&BTreeSet<String>>,
    ) {
        let new_bytes = layer_byte_size(&obj);
        if let Some((_, old_bytes)) = self.layer_cache.remove(&layer_id) {
            self.layer_cache_bytes = self.layer_cache_bytes.saturating_sub(old_bytes);
            self.layer_cache_order.retain(|k| k != &layer_id);
        }
        self.evict_for_budget(new_bytes, pinned);
        self.layer_cache_order.push_back(layer_id.clone());
        self.layer_cache.insert(layer_id, (obj, new_bytes));
        self.layer_cache_bytes = self.layer_cache_bytes.saturating_add(new_bytes);
    }

    fn cache_insert(&mut self, layer_id: String, obj: LayerObject) {
        self.cache_insert_with_pins(layer_id, obj, None);
    }

    fn evict_for_budget(&mut self, incoming_bytes: usize, pinned: Option<&BTreeSet<String>>) {
        while self.layer_cache_bytes.saturating_add(incoming_bytes) > MAX_LAYER_CACHE_BYTES {
            let Some(pos) = self
                .layer_cache_order
                .iter()
                .position(|k| pinned.is_none_or(|p| !p.contains(k)))
            else {
                // All currently cached layers are pinned by the active page reconstruction;
                // `trim_cache()` will restore `<= MAX_LAYER_CACHE_BYTES` as soon as it finishes.
                break;
            };
            let evict = self.layer_cache_order.remove(pos).unwrap();
            if let Some((_, evicted_bytes)) = self.layer_cache.remove(&evict) {
                self.layer_cache_bytes = self.layer_cache_bytes.saturating_sub(evicted_bytes);
            }
        }
    }

    fn trim_cache(&mut self) {
        self.evict_for_budget(0, None);
    }

    fn cache_remove(&mut self, layer_id: &str) {
        if let Some((_, old_bytes)) = self.layer_cache.remove(layer_id) {
            self.layer_cache_bytes = self.layer_cache_bytes.saturating_sub(old_bytes);
            self.layer_cache_order.retain(|k| k != layer_id);
        }
    }

    fn clear_cache(&mut self) -> usize {
        let n = self.layer_cache.len();
        self.layer_cache.clear();
        self.layer_cache_order.clear();
        self.layer_cache_bytes = 0;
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
        for root_tl in ["main", DO_STATE_TIMELINE] {
            if !self.pageserver.timelines.contains_key(root_tl) {
                let _ = self.pageserver.create_root_timeline(root_tl);
            }
            if !self.safekeepers.contains_key(root_tl) {
                self.safekeepers.insert(
                    root_tl.to_string(),
                    new_elected_safekeeper(root_tl, 0, self.active_fence),
                );
            }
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
            wal_slot_count: WAL_SLOTS,
            next_wal_lba: WAL_LBA_START,
            wal_chunks: Vec::new(),
        };
        self.io_inflight = Some((io_id, IoOp::FlushBeforeRecover));
        self.task_started_ms = self.now_ms;
    }

    fn fail_boot_recovery(&mut self, reason: &'static str, batch: &mut CmdBatchWriter<'_>) {
        self.phase = BootPhase::Failed(reason);
        self.io_inflight = None;
        self.active_task = None;
        if let Some(waiter) = self.auto_flush_waiter.take() {
            self.queued_reqs.push_front(waiter);
        }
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
        wal_slot_count: u64,
        mut wal_records: Vec<WalBlockRecord>,
        batch: &mut CmdBatchWriter<'_>,
    ) {
        self.pageserver = PageServerCore::new(PageServerConfig {
            flush_threshold_entries: usize::MAX,
            ..Default::default()
        });
        self.safekeepers.clear();
        self.clear_cache();
        self.wal_slot_count = wal_slot_count;
        self.wal_slots = vec![None; wal_slot_count as usize];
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

        // Replay valid reassembled multi-block WAL records in strictly ascending `wal_seq` order.
        wal_records.sort_by_key(|r| r.wal_seq);
        for rec in wal_records {
            let Some(end_block_seq) = rec
                .wal_seq
                .checked_add(u64::from(rec.block_count).saturating_sub(1))
            else {
                continue;
            };
            self.wal_seq = self.wal_seq.max(end_block_seq);
            self.active_fence = self.active_fence.max(rec.entry.fence_token);
            for i in 0..u64::from(rec.block_count) {
                if let Some(seq) = rec.wal_seq.checked_add(i)
                    && let Some(zb) = seq.checked_sub(1)
                {
                    let slot_idx = (zb % self.wal_slot_count) as usize;
                    self.wal_slots[slot_idx] = Some(WalSlotOccupancy {
                        timeline_id: rec.timeline_id.clone(),
                        lsn: rec.entry.lsn,
                    });
                }
            }
            if !self.pageserver.timelines.contains_key(&rec.timeline_id) {
                if rec.timeline_id == DO_STATE_TIMELINE
                    || is_valid_user_db_timeline(rec.timeline_id.as_bytes())
                {
                    if rec.entry.lsn == 1 {
                        let _ = self.pageserver.create_root_timeline(&rec.timeline_id);
                        self.safekeepers.insert(
                            rec.timeline_id.clone(),
                            new_elected_safekeeper(&rec.timeline_id, 0, self.active_fence),
                        );
                    } else {
                        self.fail_boot_recovery("WAL gap detected on auto-timeline recovery", batch);
                        return;
                    }
                } else {
                    continue;
                }
            }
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
            wal_slots: self.wal_slot_count,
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
                self.cache_remove(&layer_id);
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

    fn reply_cmd_ok(&mut self, req: &IncomingReq, tag: &str, batch: &mut CmdBatchWriter<'_>) {
        if req.req_id == 0 {
            if let Some(waiter) = self.auto_flush_waiter.take() {
                self.queued_reqs.push_front(waiter);
            }
            return;
        }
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
            ReplyKind::UserJson => {
                let affected: u64 = tag
                    .split_whitespace()
                    .last()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                let mut out = String::with_capacity(64);
                out.push_str("{\"tag\":");
                push_json_str(&mut out, tag);
                let _ = write!(out, ",\"affected\":{affected}}}");
                let _ = batch.push_reply_http(req.req_id, 200, out.as_bytes());
            }
            ReplyKind::DoStatePut(new_ver) => {
                let _ = batch.push_reply_http(req.req_id, 200, &new_ver.to_le_bytes());
            }
            ReplyKind::DoStateGet => {}
        }
    }

    fn reply_rows(
        &mut self,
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
            ReplyKind::UserJson => {
                let mut out = String::with_capacity(256);
                out.push_str("{\"cols\":[");
                for (i, c) in cols.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    push_json_str(&mut out, c);
                }
                out.push_str("],\"rows\":[");
                let mut ok = out.len() <= MAX_USER_EGRESS_RESP_BYTES;
                if ok {
                    for (ri, row) in rows.iter().enumerate() {
                        if ri > 0 {
                            out.push(',');
                        }
                        out.push('[');
                        for (ci, v) in row.iter().enumerate() {
                            if ci > 0 {
                                out.push(',');
                            }
                            push_json_str(&mut out, v);
                        }
                        out.push(']');
                        if out.len() + 2 > MAX_USER_EGRESS_RESP_BYTES {
                            ok = false;
                            break;
                        }
                    }
                }
                out.push_str("]}");
                if ok && out.len() <= MAX_USER_EGRESS_RESP_BYTES {
                    let _ = batch.push_reply_http(req.req_id, 200, out.as_bytes());
                } else {
                    self.reply_error(req, "54000", "result too large", batch);
                }
            }
            ReplyKind::DoStateGet | ReplyKind::DoStatePut(_) => {}
        }
    }

    fn reply_rows_opt(
        &mut self,
        req: &IncomingReq,
        cols: &[&str],
        rows: &[Vec<Option<String>>],
        batch: &mut CmdBatchWriter<'_>,
    ) {
        match req.kind {
            ReplyKind::PgWire => {
                let mut w = PgWireBuf::new();
                let mut ok = w.push_row_desc(cols);
                for row in rows {
                    let refs: Vec<Option<&str>> = row.iter().map(|v| v.as_deref()).collect();
                    if !w.push_data_row_opt(&refs) {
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
                            if let Some(s) = v {
                                out.push_str(s);
                            }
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
            ReplyKind::UserJson | ReplyKind::DoStateGet | ReplyKind::DoStatePut(_) => {
                self.reply_error(req, "0A000", "unsupported catalog query", batch);
            }
        }
    }

    fn reply_error(
        &mut self,
        req: &IncomingReq,
        sqlstate: &str,
        msg: &str,
        batch: &mut CmdBatchWriter<'_>,
    ) {
        if req.req_id == 0 {
            if let Some(waiter) = self.auto_flush_waiter.take() {
                let mut wmsg = FmtBuf::<96>::new();
                let _ = write!(wmsg, "WAL ring full (auto-flush failed: {msg})");
                self.reply_error(&waiter, "53100", wmsg.as_str(), batch);
            }
            return;
        }
        match req.kind {
            ReplyKind::PgWire => {
                let bytes = PgWireBuf::finish_error(sqlstate, msg);
                let _ = batch.push_reply_http(req.req_id, 200, &bytes);
            }
            ReplyKind::HttpText | ReplyKind::UserJson | ReplyKind::DoStateGet | ReplyKind::DoStatePut(_) => {
                let status = match sqlstate {
                    "40001" | "23505" => 409,
                    "42501" => 403,
                    "42P01" => 404,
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

    /// Read `page_id` at `target_lsn` using the per-request materialized page map (avoiding
    /// redundant cross-page S3 walks) and true LRU promotion on `layer_cache` hits.
    fn read_page_cached(
        &mut self,
        timeline: &str,
        page_id: PageId,
        target_lsn: Lsn,
        req_pages: &mut BTreeMap<PageId, Vec<u8>>,
    ) -> Result<Vec<u8>, PageServerError> {
        if let Some(p) = req_pages.get(&page_id) {
            return Ok(p.clone());
        }
        let mut touched: Vec<String> = Vec::new();
        let res = {
            let cache = &self.layer_cache;
            self.pageserver
                .get_page_at_lsn(timeline, page_id, target_lsn, |id| {
                    if let Some((obj, _)) = cache.get(id) {
                        touched.push(id.to_string());
                        Some(obj)
                    } else {
                        None
                    }
                })
        };
        // True LRU: promote hit layers to the MRU tail of `layer_cache_order`.
        for id in touched {
            if let Some(pos) = self.layer_cache_order.iter().position(|k| k == &id) {
                let key = self.layer_cache_order.remove(pos).unwrap();
                self.layer_cache_order.push_back(key);
            }
        }
        if let Ok(ref page) = res {
            req_pages.insert(page_id, page.clone());
        }
        res
    }

    fn begin_s3_fetch_for_req(
        &mut self,
        req: IncomingReq,
        layer_id: String,
        fetches_done: usize,
        req_pages: BTreeMap<PageId, Vec<u8>>,
        mut pinned_layers: BTreeSet<String>,
        batch: &mut CmdBatchWriter<'_>,
    ) {
        let max_fetches = self.max_s3_fetches_for_branch(&req.branch);
        if fetches_done >= max_fetches {
            self.trim_cache();
            self.reply_error(&req, "58030", "s3 fetch limit exceeded", batch);
            return;
        }
        let mut path = FmtBuf::<256>::new();
        if write!(path, "/alakir-os/neon/{layer_id}").is_err() {
            self.trim_cache();
            self.reply_error(&req, "58030", "s3 layer path too long", batch);
            return;
        }
        let io_id = self.alloc_io_id();
        if !batch.push_egress_http(io_id, EGRESS_TARGET_S3, b"GET", path.as_bytes(), b"") {
            self.trim_cache();
            self.queued_reqs.push_front(req);
            return;
        }
        pinned_layers.insert(layer_id.clone());
        self.task_started_ms = self.now_ms;
        self.active_task = Some(ActiveTask::FetchS3ForReq {
            req,
            io_id,
            layer_id,
            fetches_done: fetches_done + 1,
            req_pages,
            pinned_layers,
        });
    }

    /// Pre-check that the 4 KiB A/B `MetaSnapshot` superblock can fit at least 8 additional
    /// flushed `DeltaLayerMeta` entries on `timeline`, so multi-chunk `FLUSH S3` chains on
    /// large 2+ KiB rows trigger proactive compaction well before the superblock fills.
    fn meta_has_headroom_for_flush(&self, timeline: &str) -> bool {
        let mut snap = self.build_meta_snapshot(self.meta_seq.saturating_add(1));
        if let Some(tl) = snap.timelines.iter_mut().find(|t| t.id == timeline) {
            for k in 1..=8u64 {
                let seq = tl.next_layer_seq.saturating_add(k);
                let end = tl.last_record_lsn.saturating_add(k);
                tl.delta_layers.push(alakir_core::pageserver::DeltaLayerMeta {
                    id: format!("delta/{timeline}/{end:016x}-{end:016x}-{seq:06}.json"),
                    start_lsn: end,
                    end_lsn: end,
                    min_page: Some(PageId::new(1, 0)),
                    max_page: Some(PageId::new(1, 7)),
                    has_truncations: false,
                    entry_count: 1,
                });
            }
        }
        let mut block = [0u8; BLOCK_SIZE];
        encode_meta_block(&snap, &mut block)
    }

    fn timeline_has_children(&self, tl_id: &str) -> bool {
        self.pageserver
            .timelines
            .values()
            .any(|t| t.parent.as_deref() == Some(tl_id))
    }

    /// Build a compacted S3 `DeltaLayer` merging a contiguous cached run `delta_layers[start..end]`
    /// (`end - start >= 2`) on a childless timeline so `MetaSnapshot` never fills permanently under
    /// sustained writes. On a root timeline starting at index 0, all ops fold down to ONE latest
    /// RLE-compressed `PageOp::Image` per touched `PageId`.
    fn build_compacted_delta_layer(&self, tl_id: &str) -> Option<CompactedDelta> {
        if self.timeline_has_children(tl_id) {
            return None;
        }
        let tl = self.pageserver.timelines.get(tl_id)?;
        let n = tl.delta_layers.len();
        if n < 2 {
            return None;
        }
        let next_seq = tl.next_layer_seq;

        let apply_delta_to_page = |page: &mut Vec<u8>, op: &PageOp| match op {
            PageOp::Image(img) => {
                page.resize(PAGE_SIZE, 0);
                let copy = img.len().min(PAGE_SIZE);
                page[..copy].copy_from_slice(&img[..copy]);
                page[copy..].fill(0);
            }
            PageOp::Delta { offset, patch } => {
                let s = *offset as usize;
                if s < PAGE_SIZE {
                    let e = s.saturating_add(patch.len()).min(PAGE_SIZE);
                    page[s..e].copy_from_slice(&patch[..e - s]);
                }
            }
            PageOp::Truncate => {
                page.fill(0);
            }
        };

        for start in 0..(n - 1) {
            let cached_delta = |idx: usize| -> Option<&alakir_core::pageserver::DeltaLayer> {
                match self.layer_cache.get(&tl.delta_layers[idx].id) {
                    Some((LayerObject::Delta(d), _)) => Some(d),
                    _ => None,
                }
            };
            if cached_delta(start).is_none() || cached_delta(start + 1).is_none() {
                continue;
            }
            let start_lsn = tl.delta_layers[start].start_lsn;

            if start == 0 && tl.parent.is_none() {
                // Root-base compaction: every page starts all-zero before `delta_layers[0]`,
                // so we materialize each touched PageId into ONE final PageOp::Image at `end_lsn`,
                // strictly interleaving `rel_truncations` with `d.ops` in LSN order (matching
                // `scan_ops_descending`: a truncation at `tlsn` zeroes any ops with `lsn < tlsn`
                // and does not wipe ops written at `lsn >= tlsn`).
                let mut pages: BTreeMap<PageId, Vec<u8>> = BTreeMap::new();
                let mut best: Option<(usize, alakir_core::pageserver::DeltaLayer, Vec<u8>)> = None;

                for idx in 0..n {
                    let Some(d) = cached_delta(idx) else {
                        break;
                    };
                    let mut next_pages = pages.clone();
                    // Collect all PageIds touched by `d.ops` OR affected by `d.rel_truncations`.
                    let mut touched: BTreeSet<PageId> = d.ops.keys().copied().collect();
                    for (&rel, truncs) in &d.rel_truncations {
                        for &pid in next_pages.keys() {
                            if pid.rel == rel
                                && truncs.iter().any(|&(_, new_nblocks)| pid.blkno >= new_nblocks)
                            {
                                touched.insert(pid);
                            }
                        }
                    }
                    for pid in touched {
                        let page = next_pages
                            .entry(pid)
                            .or_insert_with(|| vec![0u8; PAGE_SIZE]);
                        let mut events: Vec<(Lsn, bool, Option<&PageOp>)> = Vec::new();
                        if let Some(ops) = d.ops.get(&pid) {
                            for (lsn, op) in ops {
                                events.push((*lsn, false, Some(op)));
                            }
                        }
                        if let Some(truncs) = d.rel_truncations.get(&pid.rel) {
                            for &(tlsn, new_nblocks) in truncs {
                                if pid.blkno >= new_nblocks {
                                    events.push((tlsn, true, None));
                                }
                            }
                        }
                        // Sort ascending by LSN; at equal LSN, truncation happens BEFORE writes (`false` > `true` -> `true` first).
                        events.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
                        for (_, is_trunc, op_opt) in events {
                            if is_trunc {
                                page.fill(0);
                            } else if let Some(op) = op_opt {
                                apply_delta_to_page(page, op);
                            }
                        }
                    }
                    let end_lsn = d.end_lsn;
                    let mut ops_out: BTreeMap<PageId, Vec<(Lsn, PageOp)>> = BTreeMap::new();
                    for (&pid, page) in &next_pages {
                        ops_out.insert(pid, vec![(end_lsn, PageOp::Image(page.clone()))]);
                    }
                    let cand = alakir_core::pageserver::DeltaLayer {
                        id: format!(
                            "delta/{tl_id}/{start_lsn:016x}-{end_lsn:016x}-{next_seq:06}.json"
                        ),
                        timeline_id: tl_id.to_string(),
                        start_lsn,
                        end_lsn,
                        ops: ops_out,
                        rel_truncations: BTreeMap::new(),
                    };
                    if let Some(encoded) = encode_s3_delta_layer(&cand) {
                        pages = next_pages;
                        if idx >= 1 {
                            best = Some((idx + 1, cand, encoded));
                        }
                    } else {
                        break;
                    }
                }
                if let Some((end, delta, encoded)) = best {
                    let superseded = tl.delta_layers[0..end]
                        .iter()
                        .map(|m| m.id.clone())
                        .collect();
                    return Some(CompactedDelta {
                        start,
                        end,
                        delta,
                        encoded,
                        superseded,
                    });
                }
            } else {
                // Sliding-window compaction for non-zero start or branched timeline:
                // fold ops per PageId whenever an Image appears in the window.
                let mut ops_acc: BTreeMap<PageId, Vec<(Lsn, PageOp)>> = BTreeMap::new();
                let mut truncs_acc: BTreeMap<u32, Vec<(Lsn, u32)>> = BTreeMap::new();
                let mut best: Option<(usize, alakir_core::pageserver::DeltaLayer, Vec<u8>)> = None;

                for idx in start..n {
                    let Some(d) = cached_delta(idx) else {
                        break;
                    };
                    let mut next_ops = ops_acc.clone();
                    let mut next_truncs = truncs_acc.clone();
                    for (&rel, trs) in &d.rel_truncations {
                        next_truncs.entry(rel).or_default().extend_from_slice(trs);
                    }
                    for (&pid, ops) in &d.ops {
                        let entry = next_ops.entry(pid).or_default();
                        let has_rel_trunc = next_truncs.contains_key(&pid.rel);
                        for (lsn, op) in ops {
                            if !has_rel_trunc {
                                match op {
                                    PageOp::Image(img) => {
                                        let mut p = vec![0u8; PAGE_SIZE];
                                        let c = img.len().min(PAGE_SIZE);
                                        p[..c].copy_from_slice(&img[..c]);
                                        entry.clear();
                                        entry.push((*lsn, PageOp::Image(p)));
                                    }
                                    PageOp::Delta { offset, patch } => {
                                        if let Some((img_lsn, PageOp::Image(page))) = entry.last_mut()
                                        {
                                            let s = *offset as usize;
                                            if s < PAGE_SIZE {
                                                let e = s.saturating_add(patch.len()).min(PAGE_SIZE);
                                                page[s..e].copy_from_slice(&patch[..e - s]);
                                            }
                                            *img_lsn = *lsn;
                                        } else {
                                            entry.push((*lsn, op.clone()));
                                        }
                                    }
                                    PageOp::Truncate => {
                                        entry.clear();
                                        entry.push((*lsn, PageOp::Truncate));
                                    }
                                }
                            } else {
                                entry.push((*lsn, op.clone()));
                            }
                        }
                    }
                    let end_lsn = d.end_lsn;
                    let cand = alakir_core::pageserver::DeltaLayer {
                        id: format!(
                            "delta/{tl_id}/{start_lsn:016x}-{end_lsn:016x}-{next_seq:06}.json"
                        ),
                        timeline_id: tl_id.to_string(),
                        start_lsn,
                        end_lsn,
                        ops: next_ops.clone(),
                        rel_truncations: next_truncs.clone(),
                    };
                    if let Some(encoded) = encode_s3_delta_layer(&cand) {
                        ops_acc = next_ops;
                        truncs_acc = next_truncs;
                        if idx > start {
                            best = Some((idx + 1, cand, encoded));
                        }
                    } else {
                        break;
                    }
                }
                if let Some((end, delta, encoded)) = best {
                    let superseded = tl.delta_layers[start..end]
                        .iter()
                        .map(|m| m.id.clone())
                        .collect();
                    return Some(CompactedDelta {
                        start,
                        end,
                        delta,
                        encoded,
                        superseded,
                    });
                }
            }
        }
        None
    }

    /// Pick the childless timeline with the most `DeltaLayer`s that can compact at least 2 layers
    /// into 1 and start an atomic S3 upload + `CommitMeta` replacement. If all adjacent layers are
    /// cold (e.g. right after cold reboot or LRU eviction), hydrate the first missing layer from S3
    /// so compaction never permanently bricks writes.
    fn try_start_delta_compaction(
        &mut self,
        req: IncomingReq,
        fetches_done: usize,
        batch: &mut CmdBatchWriter<'_>,
    ) -> bool {
        let mut candidates: Vec<(usize, String)> = self
            .pageserver
            .timelines
            .iter()
            .filter(|(id, tl)| tl.delta_layers.len() >= 2 && !self.timeline_has_children(id))
            .map(|(id, tl)| (tl.delta_layers.len(), id.clone()))
            .collect();
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

        for (_, tl_id) in &candidates {
            let Some(CompactedDelta {
                start,
                end,
                delta,
                encoded,
                superseded,
            }) = self.build_compacted_delta_layer(tl_id)
            else {
                continue;
            };
            let Some(prev_timeline) = self.pageserver.timelines.get(tl_id).cloned() else {
                continue;
            };
            let meta = delta.meta();
            let mut path = FmtBuf::<256>::new();
            if write!(path, "/alakir-os/neon/{}", delta.id).is_err() {
                continue;
            }
            let io_id = self.alloc_io_id();
            if !batch.push_egress_http(io_id, EGRESS_TARGET_S3, b"PUT", path.as_bytes(), &encoded) {
                return false;
            }
            if let Some(tl) = self.pageserver.timelines.get_mut(tl_id) {
                tl.gc_cutoff_lsn = tl.gc_cutoff_lsn.max(delta.end_lsn);
                tl.delta_layers.splice(start..end, core::iter::once(meta));
                tl.next_layer_seq = tl.next_layer_seq.saturating_add(1);
                tl.index_generation = tl.index_generation.saturating_add(1);
            }
            self.task_started_ms = self.now_ms;
            self.active_task = Some(ActiveTask::UploadS3 {
                req,
                io_id,
                timeline: tl_id.clone(),
                prev_timeline: Box::new(prev_timeline),
                layer: Box::new(LayerObject::Delta(delta)),
                chunks_flushed: 0,
                continue_flush: false,
                superseded_layers: superseded,
            });
            return true;
        }

        // Cold-cache fallback: hydrate the oldest uncached layer on the fullest childless timeline
        // (up to 4 fetches) so post-reboot compaction can merge adjacent layers cleanly!
        if fetches_done < 4 {
            for (_, tl_id) in &candidates {
                if let Some(tl) = self.pageserver.timelines.get(tl_id)
                    && let Some(cold) = tl
                        .delta_layers
                        .iter()
                        .find(|d| !self.layer_cache.contains_key(&d.id))
                {
                    let lid = cold.id.clone();
                    let mut path = FmtBuf::<256>::new();
                    if write!(path, "/alakir-os/neon/{lid}").is_err() {
                        continue;
                    }
                    let io_id = self.alloc_io_id();
                    if !batch.push_egress_http(io_id, EGRESS_TARGET_S3, b"GET", path.as_bytes(), b"")
                    {
                        return false;
                    }
                    self.task_started_ms = self.now_ms;
                    self.active_task = Some(ActiveTask::FetchS3ForCompact {
                        req,
                        io_id,
                        layer_id: lid,
                        fetches_done: fetches_done + 1,
                    });
                    return true;
                }
            }
        }
        false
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
        // Fast-path probes the full flush (`lsns.last()`) first; if too large, binary-searches
        // `lsns[..lsns.len() - 1]` in O(log N) probes instead of O(N) linear scan!
        let try_split = |this: &mut Self, split_lsn: Lsn| -> Option<(LayerObject, Vec<u8>, bool)> {
            this.pageserver
                .timelines
                .insert(timeline.clone(), prev_timeline.clone());
            let mut tail_opt: Option<EphemeralLayer> = None;
            if split_lsn < end_lsn {
                let tl = this.pageserver.timelines.get_mut(&timeline).unwrap();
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

            let flushed = this.pageserver.flush_ephemeral(&timeline).ok().flatten()?;
            if let Some(tail) = tail_opt
                && let Some(tl) = this.pageserver.timelines.get_mut(&timeline)
            {
                tl.ephemeral = tail;
            }
            if let LayerObject::Delta(ref delta) = flushed
                && let Some(encoded) = encode_s3_delta_layer(delta)
            {
                return Some((flushed, encoded, split_lsn < end_lsn));
            }
            None
        };

        let mut chosen: Option<(Lsn, LayerObject, Vec<u8>, bool)> = None;
        if let Some(&full_lsn) = lsns.last() {
            if let Some((flushed, encoded, cont)) = try_split(self, full_lsn) {
                chosen = Some((full_lsn, flushed, encoded, cont));
            } else if lsns.len() > 1 {
                // Binary search for the largest index in `0..lsns.len() - 1` that fits.
                let mut lo = 0usize;
                let mut hi = lsns.len() - 1; // exclusive upper bound (full_lsn already failed)
                let mut best_idx: Option<usize> = None;
                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    if try_split(self, lsns[mid]).is_some() {
                        best_idx = Some(mid);
                        lo = mid + 1;
                    } else {
                        hi = mid;
                    }
                }
                if let Some(idx) = best_idx
                    && let Some((flushed, encoded, cont)) = try_split(self, lsns[idx])
                {
                    chosen = Some((lsns[idx], flushed, encoded, cont));
                }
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
            superseded_layers: Vec::new(),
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
        self.propose_and_write_wal_ex(req, fence_token, records, tag, None, false, batch);
    }

    #[allow(clippy::too_many_arguments)]
    fn propose_and_write_wal_ex(
        &mut self,
        mut req: IncomingReq,
        fence_token: u64,
        records: Vec<WalRecord>,
        tag: String,
        orig_do_req: Option<DoStateReq>,
        created_tl: bool,
        batch: &mut CmdBatchWriter<'_>,
    ) {
        let timeline = req.branch.clone();
        let rollback_tl = |actor: &mut Self| {
            if created_tl {
                actor.pageserver.timelines.remove(&timeline);
                actor.safekeepers.remove(&timeline);
            }
        };
        if !self.safekeepers.contains_key(&timeline) {
            self.reply_error(&req, "3D000", "unknown branch", batch);
            return;
        }

        // S3 Flushability Invariant: pre-check BEFORE mutating Safekeeper or disk that BOTH:
        // 1. This transaction's standalone single-LSN DeltaLayer fits inside `MAX_DELTA_LAYER_BYTES`, AND
        // 2. The A/B MetaSnapshot superblock still has room to record a flushed `DeltaLayerMeta`.
        if !check_s3_flushable(&timeline, &records) {
            rollback_tl(self);
            self.reply_error(
                &req,
                "54000",
                "transaction exceeds S3 flushability cap",
                batch,
            );
            return;
        }
        if !self.meta_has_headroom_for_flush(&timeline) {
            rollback_tl(self);
            // Automatically compact oldest cached S3 DeltaLayers on the fullest childless timeline
            // before rejecting writes with `meta superblock layer cap reached`!
            if req.auto_flush_retries < 4 && self.auto_flush_waiter.is_none() {
                let synth = IncomingReq {
                    req_id: 0,
                    kind: ReplyKind::HttpText,
                    privileged: true,
                    is_internal_cap: true,
                    branch: timeline.clone(),
                    sql: "COMPACT S3".to_string(),
                    max_rows: None,
                    row_scope: None,
                    do_req: None,
                    auto_flush_retries: 0,
                };
                if self.try_start_delta_compaction(synth, 0, batch) {
                    req.do_req = orig_do_req;
                    req.auto_flush_retries = req.auto_flush_retries.saturating_add(1);
                    self.auto_flush_waiter = Some(req);
                    return;
                }
            }
            self.reply_error(
                &req,
                "54000",
                "meta superblock layer cap reached",
                batch,
            );
            return;
        }

        // Pre-validate multi-block WAL sizing (`1..=MAX_WAL_BLOCKS_PER_ENTRY`) BEFORE mutating
        // `SafekeeperGroup` so an oversized entry can NEVER advance `sk.committed_lsn`.
        let base_wal_seq = self.wal_seq.saturating_add(1);
        let Some(block_count) = wal_blocks_needed(&timeline, &records) else {
            rollback_tl(self);
            self.reply_error(&req, "54000", "wal record too large", batch);
            return;
        };

        // Guard against WAL ring wraparound across ALL `block_count` contiguous ring slots:
        // never overwrite ANY slot whose entry has not yet been durably flushed to S3!
        // For `_do` and `u/...` timelines (and internal cap writes), automatically trigger an S3
        // `DeltaLayer` flush on the blocking timeline and transparently replay this write once durable!
        for i in 0..u64::from(block_count) {
            let slot_idx = ((base_wal_seq + i - 1) % self.wal_slot_count) as usize;
            let blocking_tl = self.wal_slots[slot_idx].as_ref().and_then(|occ| {
                let occ_tl = self.pageserver.timelines.get(&occ.timeline_id)?;
                if occ.lsn > occ_tl.disk_consistent_lsn {
                    Some(occ.timeline_id.clone())
                } else {
                    None
                }
            });
            if let Some(occ_tl_id) = blocking_tl {
                rollback_tl(self);
                let is_auto_flushable = occ_tl_id == DO_STATE_TIMELINE
                    || occ_tl_id.starts_with("u/")
                    || req.is_internal_cap;
                if is_auto_flushable
                    && req.auto_flush_retries < 4
                    && self.auto_flush_waiter.is_none()
                    && self
                        .pageserver
                        .timelines
                        .get(&occ_tl_id)
                        .is_some_and(|t| !t.ephemeral.is_empty())
                {
                    req.do_req = orig_do_req;
                    req.auto_flush_retries = req.auto_flush_retries.saturating_add(1);
                    self.auto_flush_waiter = Some(req);
                    let synth = IncomingReq {
                        req_id: 0,
                        kind: ReplyKind::HttpText,
                        privileged: true,
                        is_internal_cap: true,
                        branch: occ_tl_id.clone(),
                        sql: "FLUSH S3".to_string(),
                        max_rows: None,
                        row_scope: None,
                        do_req: None,
                        auto_flush_retries: 0,
                    };
                    self.start_s3_flush_chunk(synth, occ_tl_id, 0, batch);
                    return;
                }
                let mut msg = FmtBuf::<96>::new();
                let _ = write!(msg, "WAL ring full: run FLUSH S3 on branch {occ_tl_id}");
                self.reply_error(&req, "53100", msg.as_str(), batch);
                return;
            }
        }

        let prev_sk = self.safekeepers.get(&timeline).unwrap().clone();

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
                self.safekeepers.insert(timeline.clone(), prev_sk);
                rollback_tl(self);
                self.reply_error(&req, "58000", e, batch);
                return;
            }
        };
        if let Some(rej) = step_out.fenced_rejections.first() {
            rollback_tl(self);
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
            self.safekeepers.insert(timeline.clone(), prev_sk);
            rollback_tl(self);
            self.reply_error(&req, "58000", "safekeeper did not commit", batch);
            return;
        };

        let wal_rec = WalBlockRecord {
            wal_seq: base_wal_seq,
            block_count,
            timeline_id: timeline.clone(),
            entry: committed.clone(),
        };
        let Some(blocks) = encode_wal_blocks(&wal_rec) else {
            self.safekeepers.insert(timeline.clone(), prev_sk);
            rollback_tl(self);
            self.reply_error(&req, "54000", "wal record too large", batch);
            return;
        };
        let actual_count = blocks.len() as u16;
        let mut remaining_blocks: VecDeque<(u64, [u8; BLOCK_SIZE])> = blocks
            .into_iter()
            .enumerate()
            .map(|(i, blk)| {
                let slot = (base_wal_seq + i as u64 - 1) % self.wal_slot_count;
                (WAL_LBA_START + slot, blk)
            })
            .collect();
        // Stamp an initial `NEONMT04` superblock (`seq = 1`, `wal_slots = self.wal_slot_count`)
        // BEFORE the very first WAL write on dynamic (> 62-slot) disks so any subsequent disk
        // shrink fails closed even if `FLUSH S3` has never been run yet!
        let mut stamped_meta_seq = None;
        if self.meta_seq == 0 && self.wal_slot_count > WAL_SLOTS {
            let init_snap = self.build_meta_snapshot(1);
            let mut meta_blk = [0u8; BLOCK_SIZE];
            if encode_meta_block(&init_snap, &mut meta_blk) {
                remaining_blocks.push_front((MetaSnapshot::target_lba_for_seq(1), meta_blk));
                stamped_meta_seq = Some(1);
            }
        }
        let Some((first_lba, first_blk)) = remaining_blocks.pop_front() else {
            self.safekeepers.insert(timeline.clone(), prev_sk);
            rollback_tl(self);
            self.reply_error(&req, "58000", "empty wal block batch", batch);
            return;
        };

        let io_id = self.alloc_io_id();
        if !batch.push_blk_write(io_id, first_lba, &first_blk) {
            self.safekeepers.insert(timeline.clone(), prev_sk);
            rollback_tl(self);
            req.do_req = orig_do_req;
            self.queued_reqs.push_front(req);
            return;
        }
        self.wal_seq = base_wal_seq.saturating_add(u64::from(actual_count) - 1);
        self.io_inflight = Some((io_id, IoOp::WriteWal));
        self.task_started_ms = self.now_ms;
        self.active_task = Some(ActiveTask::CommitWal {
            req,
            timeline,
            committed,
            tag,
            base_wal_seq,
            block_count: actual_count,
            stamped_meta_seq,
            remaining_blocks,
        });
    }

    /// Lazily create an isolated per-app root timeline (`u/<app>/<db>/<branch>`), enforcing both
    /// global (`MAX_USER_TIMELINES`) and per-app (`MAX_TIMELINES_PER_APP`) caps plus `MetaSnapshot`
    /// 4 KiB superblock headroom. Returns `(ok, newly_created)`.
    fn ensure_user_root_timeline(&mut self, timeline_id: &str) -> (bool, bool) {
        if self.pageserver.timelines.contains_key(timeline_id) {
            return (true, false);
        }
        if !is_valid_user_db_timeline(timeline_id.as_bytes()) {
            return (false, false);
        }
        let user_tl_count = self
            .pageserver
            .timelines
            .keys()
            .filter(|k| k.starts_with("u/"))
            .count();
        if user_tl_count >= MAX_USER_TIMELINES {
            return (false, false);
        }
        // Extract `u/<app>/` prefix for per-app quota.
        let app_prefix_len = timeline_id[2..]
            .find('/')
            .map(|p| 2 + p + 1)
            .unwrap_or(timeline_id.len());
        let app_prefix = &timeline_id[..app_prefix_len];
        let app_tl_count = self
            .pageserver
            .timelines
            .keys()
            .filter(|k| k.starts_with(app_prefix))
            .count();
        if app_tl_count >= MAX_TIMELINES_PER_APP {
            return (false, false);
        }
        if self.pageserver.create_root_timeline(timeline_id).is_err() {
            return (false, false);
        }
        if !self.meta_has_headroom_for_flush(timeline_id) {
            self.pageserver.timelines.remove(timeline_id);
            return (false, false);
        }
        self.safekeepers.insert(
            timeline_id.to_string(),
            new_elected_safekeeper(timeline_id, 0, self.active_fence),
        );
        (true, true)
    }

    /// Execute a Durable Object state Get/CAS-Put on the hidden `_do` timeline (`_do_state` table,
    /// `rel = 1`, `k TEXT, ver BIGINT, b64 TEXT`), reusing `SlottedPage` + `NEONWL02` WAL + S3!
    fn execute_do_state_req(
        &mut self,
        mut req: IncomingReq,
        do_req: DoStateReq,
        fetches_done: usize,
        mut req_pages: BTreeMap<PageId, Vec<u8>>,
        pinned_layers: BTreeSet<String>,
        batch: &mut CmdBatchWriter<'_>,
    ) {
        match do_req {
            DoStateReq::Get { key } => {
                let Some(tl) = self.pageserver.timelines.get(DO_STATE_TIMELINE) else {
                    // Timeline not yet created -> DO does not exist (`exists = 0, ver = 0`).
                    let _ = batch.push_reply_http(req.req_id, 200, &[0u8; 9]);
                    return;
                };
                let lsn = tl.last_record_lsn;
                let cat_page = match self.read_page_cached(DO_STATE_TIMELINE, CATALOG_PAGE, lsn, &mut req_pages) {
                    Ok(p) => p,
                    Err(PageServerError::MissingLayerObject(lid)) => {
                        req.do_req = Some(DoStateReq::Get { key });
                        self.begin_s3_fetch_for_req(req, lid, fetches_done, req_pages, pinned_layers, batch);
                        return;
                    }
                    Err(e) => {
                        self.trim_cache();
                        let mut msg = FmtBuf::<96>::new();
                        let _ = write!(msg, "{e}");
                        self.reply_error(&req, "58000", msg.as_str(), batch);
                        return;
                    }
                };
                let tables = decode_catalog(&cat_page);
                let Some(tmeta) = tables.iter().find(|t| t.name == DO_STATE_TABLE) else {
                    self.trim_cache();
                    let _ = batch.push_reply_http(req.req_id, 200, &[0u8; 9]);
                    return;
                };
                for blkno in 0..tmeta.page_count {
                    let pid = PageId::new(tmeta.rel, blkno);
                    let raw = match self.read_page_cached(DO_STATE_TIMELINE, pid, lsn, &mut req_pages) {
                        Ok(p) => p,
                        Err(PageServerError::MissingLayerObject(lid)) => {
                            req.do_req = Some(DoStateReq::Get { key });
                            self.begin_s3_fetch_for_req(req, lid, fetches_done, req_pages, pinned_layers, batch);
                            return;
                        }
                        Err(e) => {
                            self.trim_cache();
                            let mut msg = FmtBuf::<96>::new();
                            let _ = write!(msg, "{e}");
                            self.reply_error(&req, "58000", msg.as_str(), batch);
                            return;
                        }
                    };
                    for r in decode_rows_on_page(blkno, &raw) {
                        if r.vals.first().map(String::as_str) == Some(key.as_str()) {
                            let Some(ver) = r
                                .vals
                                .get(1)
                                .and_then(|s| s.parse::<u64>().ok())
                                .filter(|&v| v > 0)
                            else {
                                self.trim_cache();
                                self.reply_error(&req, "58000", "corrupt do version", batch);
                                return;
                            };
                            let raw_b64 = r.vals.get(2).map(String::as_str).unwrap_or("");
                            let Some(decoded) = b64_decode(raw_b64) else {
                                self.trim_cache();
                                self.reply_error(&req, "58000", "corrupt do state", batch);
                                return;
                            };
                            self.trim_cache();
                            let mut resp = Vec::with_capacity(9 + decoded.len());
                            resp.push(1u8);
                            resp.extend_from_slice(&ver.to_le_bytes());
                            resp.extend_from_slice(&decoded);
                            let _ = batch.push_reply_http(req.req_id, 200, &resp);
                            return;
                        }
                    }
                }
                self.trim_cache();
                let _ = batch.push_reply_http(req.req_id, 200, &[0u8; 9]);
            }
            DoStateReq::Put {
                key,
                expected_ver,
                state,
            } => {
                let Some(new_ver) = expected_ver.checked_add(1) else {
                    self.reply_error(&req, "22003", "do version overflow", batch);
                    return;
                };
                self.ensure_root_timeline();
                let fence_token = self.active_fence;
                let lsn = self.pageserver.timelines[DO_STATE_TIMELINE].last_record_lsn;
                let cat_page = match self.read_page_cached(DO_STATE_TIMELINE, CATALOG_PAGE, lsn, &mut req_pages) {
                    Ok(p) => p,
                    Err(PageServerError::MissingLayerObject(lid)) => {
                        req.do_req = Some(DoStateReq::Put {
                            key,
                            expected_ver,
                            state,
                        });
                        self.begin_s3_fetch_for_req(req, lid, fetches_done, req_pages, pinned_layers, batch);
                        return;
                    }
                    Err(e) => {
                        self.trim_cache();
                        let mut msg = FmtBuf::<96>::new();
                        let _ = write!(msg, "{e}");
                        self.reply_error(&req, "58000", msg.as_str(), batch);
                        return;
                    }
                };
                let tables = decode_catalog(&cat_page);
                let mut records: Vec<WalRecord> = Vec::new();
                let row_vals = vec![key.clone(), format!("{new_ver}"), b64_encode(&state)];
                let Some(tup) = encode_row_tuple(&row_vals) else {
                    self.trim_cache();
                    self.reply_error(&req, "22001", "do state exceeds tuple limit", batch);
                    return;
                };
                if let Some(tmeta) = tables.iter().find(|t| t.name == DO_STATE_TABLE) {
                    let mut pages: Vec<SlottedPage> = Vec::with_capacity(tmeta.page_count as usize);
                    for blkno in 0..tmeta.page_count {
                        let pid = PageId::new(tmeta.rel, blkno);
                        let raw = match self.read_page_cached(DO_STATE_TIMELINE, pid, lsn, &mut req_pages) {
                            Ok(p) => p,
                            Err(PageServerError::MissingLayerObject(lid)) => {
                                req.do_req = Some(DoStateReq::Put {
                                    key,
                                    expected_ver,
                                    state,
                                });
                                self.begin_s3_fetch_for_req(req, lid, fetches_done, req_pages, pinned_layers, batch);
                                return;
                            }
                            Err(e) => {
                                self.trim_cache();
                                let mut msg = FmtBuf::<96>::new();
                                let _ = write!(msg, "{e}");
                                self.reply_error(&req, "58000", msg.as_str(), batch);
                                return;
                            }
                        };
                        let Some(sp) = SlottedPage::open(&raw, FLAG_DATA_PAGE) else {
                            self.trim_cache();
                            self.reply_error(&req, "58000", "corrupt do page", batch);
                            return;
                        };
                        pages.push(sp);
                    }
                    self.trim_cache();
                    // Locate existing key (if any) and verify atomic CAS `cur_ver == expected_ver`!
                    let mut found: Option<(u32, usize, u64)> = None;
                    'scan: for blkno in 0..tmeta.page_count {
                        for r in decode_rows_on_page(blkno, pages[blkno as usize].as_bytes()) {
                            if r.vals.first().map(String::as_str) == Some(key.as_str()) {
                                let Some(cur_ver) = r
                                    .vals
                                    .get(1)
                                    .and_then(|s| s.parse::<u64>().ok())
                                    .filter(|&v| v > 0)
                                else {
                                    self.reply_error(&req, "58000", "corrupt do version", batch);
                                    return;
                                };
                                found = Some((blkno, r.slot_idx, cur_ver));
                                break 'scan;
                            }
                        }
                    }
                    match (found, expected_ver) {
                        (None, 0) => {}
                        (Some((_, _, cv)), ev) if cv == ev => {}
                        _ => {
                            self.reply_error(&req, "40001", "do state cas conflict", batch);
                            return;
                        }
                    }
                    if let Some((blkno, slot_idx, _)) = found {
                        let pid = PageId::new(tmeta.rel, blkno);
                        if let Some(recs) =
                            pages[blkno as usize].update_slot_in_page_with_wal(pid, slot_idx, &tup)
                        {
                            records.extend(recs);
                        } else {
                            if let Some(del_recs) = pages[blkno as usize].delete_slot(pid, slot_idx) {
                                records.extend(del_recs);
                            } else {
                                records.push(pages[blkno as usize].to_page_image(pid));
                            }
                            let mut placed = false;
                            for b2 in 0..tmeta.page_count {
                                if b2 == blkno {
                                    continue;
                                }
                                let p2 = PageId::new(tmeta.rel, b2);
                                if let Some((_, ins_recs)) = pages[b2 as usize].insert_tuple(p2, &tup) {
                                    records.extend(ins_recs);
                                    placed = true;
                                    break;
                                }
                            }
                            if !placed {
                                if tmeta.page_count >= MAX_PAGES_PER_TABLE {
                                    self.reply_error(&req, "54000", "do table page limit reached", batch);
                                    return;
                                }
                                let nb = tmeta.page_count;
                                let npid = PageId::new(tmeta.rel, nb);
                                let mut nsp =
                                    SlottedPage::open(&[0u8; PAGE_SIZE], FLAG_DATA_PAGE).expect("z");
                                let Some((_, nrecs)) = nsp.insert_tuple(npid, &tup) else {
                                    self.reply_error(&req, "22001", "do row too large", batch);
                                    return;
                                };
                                records.extend(nrecs);
                                let Some(mut cat_sp) = SlottedPage::open(&cat_page, FLAG_CATALOG_PAGE) else {
                                    self.reply_error(&req, "58000", "corrupt do catalog", batch);
                                    return;
                                };
                                let Some(ncat) = encode_catalog_tuple(
                                    tmeta.rel,
                                    nb + 1,
                                    &tmeta.name,
                                    &tmeta.cols,
                                    &tmeta.col_types,
                                ) else {
                                    self.reply_error(&req, "58000", "do catalog encode failed", batch);
                                    return;
                                };
                                if !cat_sp.update_slot_in_page(tmeta.slot_idx, &ncat) {
                                    self.reply_error(&req, "54000", "do catalog full", batch);
                                    return;
                                }
                                records.push(cat_sp.to_page_image(CATALOG_PAGE));
                            }
                        }
                    } else {
                        // Insert new DO key: probe tail pages first for O(1) appends; if full and
                        // at `MAX_PAGES_PER_TABLE`, fall back to scanning head pages `0..start_b`
                        // so deleted head slots are reclaimed instead of failing prematurely.
                        let mut placed = false;
                        let start_b = if tmeta.page_count <= 4 {
                            0
                        } else {
                            tmeta.page_count.saturating_sub(2)
                        };
                        for b2 in (start_b..tmeta.page_count).rev() {
                            let p2 = PageId::new(tmeta.rel, b2);
                            if let Some((_, recs)) = pages[b2 as usize].insert_tuple(p2, &tup) {
                                records.extend(recs);
                                placed = true;
                                break;
                            }
                        }
                        if !placed && tmeta.page_count >= MAX_PAGES_PER_TABLE && start_b > 0 {
                            for b2 in 0..start_b {
                                let p2 = PageId::new(tmeta.rel, b2);
                                if let Some((_, recs)) = pages[b2 as usize].insert_tuple(p2, &tup) {
                                    records.extend(recs);
                                    placed = true;
                                    break;
                                }
                            }
                        }
                        if !placed {
                            if tmeta.page_count >= MAX_PAGES_PER_TABLE {
                                self.reply_error(&req, "54000", "do table page limit reached", batch);
                                return;
                            }
                            let nb = tmeta.page_count;
                            let npid = PageId::new(tmeta.rel, nb);
                            let mut nsp =
                                SlottedPage::open(&[0u8; PAGE_SIZE], FLAG_DATA_PAGE).expect("z");
                            let Some((_, nrecs)) = nsp.insert_tuple(npid, &tup) else {
                                self.reply_error(&req, "22001", "do row too large", batch);
                                return;
                            };
                            records.extend(nrecs);
                            let Some(mut cat_sp) = SlottedPage::open(&cat_page, FLAG_CATALOG_PAGE) else {
                                self.reply_error(&req, "58000", "corrupt do catalog", batch);
                                return;
                            };
                            let Some(ncat) = encode_catalog_tuple(
                                tmeta.rel,
                                nb + 1,
                                &tmeta.name,
                                &tmeta.cols,
                                &tmeta.col_types,
                            ) else {
                                self.reply_error(&req, "58000", "do catalog encode failed", batch);
                                return;
                            };
                            if !cat_sp.update_slot_in_page(tmeta.slot_idx, &ncat) {
                                self.reply_error(&req, "54000", "do catalog full", batch);
                                return;
                            }
                            records.push(cat_sp.to_page_image(CATALOG_PAGE));
                        }
                    }
                } else {
                    // First DO write ever: check `expected_ver == 0` and create `_do_state` + row atomically!
                    self.trim_cache();
                    if expected_ver != 0 {
                        self.reply_error(&req, "40001", "do state cas conflict", batch);
                        return;
                    }
                    let cols = vec!["k".to_string(), "ver".to_string(), "b64".to_string()];
                    let ctypes = vec![
                        page_store::ColType::Text,
                        page_store::ColType::Int8,
                        page_store::ColType::Text,
                    ];
                    let Some(ctup) = encode_catalog_tuple(DO_STATE_REL, 1, DO_STATE_TABLE, &cols, &ctypes) else {
                        self.reply_error(&req, "58000", "do catalog encode failed", batch);
                        return;
                    };
                    let Some(mut cat_sp) = SlottedPage::open(&cat_page, FLAG_CATALOG_PAGE) else {
                        self.reply_error(&req, "58000", "corrupt do catalog", batch);
                        return;
                    };
                    let Some((_, crecs)) = cat_sp.insert_tuple(CATALOG_PAGE, &ctup) else {
                        self.reply_error(&req, "54000", "do catalog full", batch);
                        return;
                    };
                    records.extend(crecs);
                    let pid = PageId::new(DO_STATE_REL, 0);
                    let mut sp = SlottedPage::open(&[0u8; PAGE_SIZE], FLAG_DATA_PAGE).expect("z");
                    let Some((_, drecs)) = sp.insert_tuple(pid, &tup) else {
                        self.reply_error(&req, "22001", "do row too large", batch);
                        return;
                    };
                    records.extend(drecs);
                }
                req.kind = ReplyKind::DoStatePut(new_ver);
                self.propose_and_write_wal_ex(
                    req,
                    fence_token,
                    records,
                    "DO PUT".to_string(),
                    Some(DoStateReq::Put {
                        key,
                        expected_ver,
                        state,
                    }),
                    false,
                    batch,
                );
            }
        }
    }

    fn require_write_fence(
        &mut self,
        req: &IncomingReq,
        fence_override: Option<u64>,
        batch: &mut CmdBatchWriter<'_>,
    ) -> Option<u64> {
        if req.is_internal_cap {
            return Some(self.active_fence);
        }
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
        mut req: IncomingReq,
        fetches_done: usize,
        mut req_pages: BTreeMap<PageId, Vec<u8>>,
        pinned_layers: BTreeSet<String>,
        batch: &mut CmdBatchWriter<'_>,
    ) {
        if let Some(do_req) = req.do_req.take() {
            self.execute_do_state_req(req, do_req, fetches_done, req_pages, pinned_layers, batch);
            return;
        }
        if req.req_id == 0 && req.privileged && req.is_internal_cap && req.sql == "COMPACT S3" {
            if !self.try_start_delta_compaction(req, fetches_done, batch)
                && let Some(waiter) = self.auto_flush_waiter.take()
            {
                self.reply_error(&waiter, "54000", "meta superblock layer cap reached", batch);
            }
            return;
        }
        if req.privileged && !req.is_internal_cap && req.sql == "SHOW STORAGE" {
            let mut out = FmtBuf::<128>::new();
            let _ = writeln!(
                out,
                "disk_blocks={} wal_slots={} wal_seq={}",
                self.disk_total_blocks, self.wal_slot_count, self.wal_seq
            );
            let _ = batch.push_reply_http(req.req_id, 200, out.as_str().as_bytes());
            return;
        }
        let parsed = match parse_sql(&req.sql) {
            Ok(p) => p,
            Err(e) => {
                self.trim_cache();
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
                ReplyKind::UserJson => {
                    let _ = batch.push_reply_http(req.req_id, 200, b"{\"tag\":\"OK\",\"affected\":0}");
                }
                ReplyKind::DoStateGet | ReplyKind::DoStatePut(_) => {}
            },
            Stmt::SelectOne => {
                self.reply_rows(&req, &["?column?"], &[vec!["1".to_string()]], batch);
            }
            Stmt::SelectVersion => {
                self.reply_rows(
                    &req,
                    &["version"],
                    &[vec![
                        "PostgreSQL 16.0-alakir-mini-neon (AlakirOS wasm32)".to_string(),
                    ]],
                    batch,
                );
            }
            Stmt::SelectCurrentDatabase => {
                if !self.pageserver.timelines.contains_key(&req.branch) {
                    self.reply_error(&req, "3D000", "unknown branch", batch);
                    return;
                }
                self.reply_rows(
                    &req,
                    &["current_database"],
                    &[vec![req.branch.clone()]],
                    batch,
                );
            }
            Stmt::SelectCurrentSchema => {
                self.reply_rows(
                    &req,
                    &["current_schema"],
                    &[vec!["public".to_string()]],
                    batch,
                );
            }
            Stmt::SelectCurrentUser => {
                self.reply_rows(
                    &req,
                    &["current_user"],
                    &[vec!["alakir".to_string()]],
                    batch,
                );
            }
            Stmt::ShowParam(param) => {
                let (col, val) = match param.as_str() {
                    "server_version" => ("server_version", "16.0-alakir-mini-neon"),
                    "server_version_num" => ("server_version_num", "160000"),
                    "server_encoding" => ("server_encoding", "UTF8"),
                    "client_encoding" => ("client_encoding", "UTF8"),
                    "standard_conforming_strings" => ("standard_conforming_strings", "on"),
                    "search_path" => ("search_path", "\"$user\", public"),
                    "transaction_isolation" => ("transaction_isolation", "read committed"),
                    "datestyle" | "date_style" => ("DateStyle", "ISO, MDY"),
                    "timezone" | "time_zone" => ("TimeZone", "UTC"),
                    "integer_datetimes" => ("integer_datetimes", "on"),
                    "default_transaction_read_only" => ("default_transaction_read_only", "off"),
                    _ => {
                        let mut msg = FmtBuf::<96>::new();
                        let _ = write!(msg, "unrecognized configuration parameter \"{param}\"");
                        self.reply_error(&req, "42704", msg.as_str(), batch);
                        return;
                    }
                };
                self.reply_rows(&req, &[col], &[vec![val.to_string()]], batch);
            }
            Stmt::SetParam => {
                self.reply_cmd_ok(&req, "SET", batch);
            }
            Stmt::Unsupported(msg) => {
                self.trim_cache();
                self.reply_error(&req, "0A000", msg, batch);
            }
            Stmt::Catalog(cq) => {
                let Some(tl) = self.pageserver.timelines.get(&req.branch) else {
                    self.trim_cache();
                    self.reply_error(&req, "3D000", "unknown branch", batch);
                    return;
                };
                let tables = if cq.needs_catalog_page() {
                    let lsn = tl.last_record_lsn;
                    match self.read_page_cached(&req.branch, CATALOG_PAGE, lsn, &mut req_pages) {
                        Ok(p) => decode_catalog(&p),
                        Err(PageServerError::MissingLayerObject(lid)) => {
                            self.begin_s3_fetch_for_req(
                                req,
                                lid,
                                fetches_done,
                                req_pages,
                                pinned_layers,
                                batch,
                            );
                            return;
                        }
                        Err(e) => {
                            self.trim_cache();
                            if req.privileged {
                                let mut msg = FmtBuf::<96>::new();
                                let _ = write!(msg, "{e}");
                                self.reply_error(&req, "58000", msg.as_str(), batch);
                            } else {
                                self.reply_error(&req, "58000", "storage read error", batch);
                            }
                            return;
                        }
                    }
                } else {
                    Vec::new()
                };
                // Branch privacy: unprivileged `:5432` clients only see their connected branch;
                // mTLS-authenticated `/admin/pg/sql` sees public Copy-on-Write branches (excluding
                // internal `_do` and per-app `u/...` timelines).
                let branches: Vec<String> = if req.privileged {
                    self.pageserver
                        .timelines
                        .keys()
                        .filter(|k| *k != DO_STATE_TIMELINE && !k.starts_with("u/"))
                        .cloned()
                        .collect()
                } else {
                    vec![req.branch.clone()]
                };
                let res = catalog::eval_catalog_query(&cq, &tables, &branches, &req.branch);
                self.trim_cache();
                self.reply_rows_opt(&req, &res.cols, &res.rows, batch);
            }
            Stmt::ShowStatus => {
                if req.is_internal_cap {
                    self.reply_error(&req, "42501", "SHOW STATUS not permitted for user caps", batch);
                    return;
                }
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
                    self.layer_cache_bytes.to_string(),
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
                        "cache_bytes",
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
            Stmt::CreateTable {
                table,
                if_not_exists,
                cols,
                col_types,
            } => {
                let Some(fence_token) = self.require_write_fence(&req, parsed.fence_override, batch)
                else {
                    return;
                };
                let created_tl = if req.is_internal_cap && req.branch.starts_with("u/") {
                    let (ok, created) = self.ensure_user_root_timeline(&req.branch);
                    if !ok {
                        self.reply_error(&req, "54000", "timeline limit reached", batch);
                        return;
                    }
                    created
                } else {
                    false
                };
                let rollback_new_tl = |actor: &mut Self, br: &str| {
                    if created_tl {
                        actor.pageserver.timelines.remove(br);
                        actor.safekeepers.remove(br);
                    }
                };
                let Some(tl) = self.pageserver.timelines.get(&req.branch) else {
                    self.reply_error(&req, "3D000", "unknown branch", batch);
                    return;
                };
                let lsn = tl.last_record_lsn;
                let cat_page = match self.read_page_cached(&req.branch, CATALOG_PAGE, lsn, &mut req_pages) {
                    Ok(p) => p,
                    Err(PageServerError::MissingLayerObject(lid)) => {
                        self.begin_s3_fetch_for_req(req, lid, fetches_done, req_pages, pinned_layers, batch);
                        return;
                    }
                    Err(e) => {
                        self.trim_cache();
                        rollback_new_tl(self, &req.branch);
                        let mut msg = FmtBuf::<96>::new();
                        let _ = write!(msg, "{e}");
                        self.reply_error(&req, "58000", msg.as_str(), batch);
                        return;
                    }
                };
                self.trim_cache();
                let tables = decode_catalog(&cat_page);
                if tables.iter().any(|t| t.name == table) {
                    if if_not_exists {
                        self.reply_cmd_ok(&req, "CREATE TABLE", batch);
                    } else {
                        self.reply_error(&req, "42P07", "table already exists", batch);
                    }
                    return;
                }
                if tables.len() >= MAX_TABLES {
                    rollback_new_tl(self, &req.branch);
                    self.reply_error(&req, "54000", "catalog full", batch);
                    return;
                }
                let rel = tables.iter().map(|t| t.rel).max().unwrap_or(0).saturating_add(1);
                let Some(tup) = encode_catalog_tuple(rel, 1, &table, &cols, &col_types) else {
                    rollback_new_tl(self, &req.branch);
                    self.reply_error(&req, "42602", "table/column definition exceeds limit", batch);
                    return;
                };
                let Some(mut cat_sp) = SlottedPage::open(&cat_page, FLAG_CATALOG_PAGE) else {
                    rollback_new_tl(self, &req.branch);
                    self.reply_error(&req, "58000", "corrupt catalog page", batch);
                    return;
                };
                let Some((_, records)) = cat_sp.insert_tuple(CATALOG_PAGE, &tup) else {
                    rollback_new_tl(self, &req.branch);
                    self.reply_error(&req, "54000", "catalog page full", batch);
                    return;
                };
                self.propose_and_write_wal_ex(
                    req,
                    fence_token,
                    records,
                    "CREATE TABLE".to_string(),
                    None,
                    created_tl,
                    batch,
                );
            }
            Stmt::Insert {
                table,
                cols: insert_cols,
                vals,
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
                let cat_page = match self.read_page_cached(&req.branch, CATALOG_PAGE, lsn, &mut req_pages) {
                    Ok(p) => p,
                    Err(PageServerError::MissingLayerObject(lid)) => {
                        self.begin_s3_fetch_for_req(req, lid, fetches_done, req_pages, pinned_layers, batch);
                        return;
                    }
                    Err(e) => {
                        self.trim_cache();
                        let mut msg = FmtBuf::<96>::new();
                        let _ = write!(msg, "{e}");
                        self.reply_error(&req, "58000", msg.as_str(), batch);
                        return;
                    }
                };
                let tables = decode_catalog(&cat_page);
                let Some(tmeta) = tables.iter().find(|t| t.name == table) else {
                    self.trim_cache();
                    self.reply_error(&req, "42P01", "relation does not exist", batch);
                    return;
                };
                let full_vals: Vec<String> = if let Some(ref ic) = insert_cols {
                    let mut row = vec![String::new(); tmeta.cols.len()];
                    for (col_name, val) in ic.iter().zip(vals) {
                        let Some(idx) = tmeta.cols.iter().position(|c| c == col_name) else {
                            self.trim_cache();
                            self.reply_error(&req, "42703", "unknown column in INSERT", batch);
                            return;
                        };
                        row[idx] = val;
                    }
                    row
                } else {
                    if vals.len() != tmeta.cols.len() {
                        self.trim_cache();
                        self.reply_error(&req, "42601", "column count mismatch", batch);
                        return;
                    }
                    vals
                };
                // Enforce `row_scope` on INSERT: `scope_col` MUST exist and equal `scope_val`!
                if let Some((ref scol, ref sval)) = req.row_scope {
                    let Some(sidx) = tmeta.cols.iter().position(|c| c == scol) else {
                        self.trim_cache();
                        self.reply_error(&req, "42501", "row scope column missing", batch);
                        return;
                    };
                    if full_vals.get(sidx).map(String::as_str) != Some(sval.as_str()) {
                        self.trim_cache();
                        self.reply_error(&req, "42501", "row scope violation on INSERT", batch);
                        return;
                    }
                }
                let Some(tup) = encode_row_tuple(&full_vals) else {
                    self.trim_cache();
                    self.reply_error(&req, "22001", "row exceeds 3584-byte tuple limit", batch);
                    return;
                };
                // Probe tail pages first (O(1) append without hydrating cold head pages on large
                // tables; small tables <= 4 pages still scan all pages). When hitting
                // `MAX_PAGES_PER_TABLE`, fall back to scanning `0..start_blk` so deleted head pages
                // are reclaimed rather than permanently leaked.
                let mut records: Option<Vec<WalRecord>> = None;
                let start_blk = if tmeta.page_count <= 4 {
                    0
                } else {
                    tmeta.page_count.saturating_sub(2)
                };
                for blkno in (start_blk..tmeta.page_count).rev() {
                    let pid = PageId::new(tmeta.rel, blkno);
                    let raw = match self.read_page_cached(&req.branch, pid, lsn, &mut req_pages) {
                        Ok(p) => p,
                        Err(PageServerError::MissingLayerObject(lid)) => {
                            self.begin_s3_fetch_for_req(req, lid, fetches_done, req_pages, pinned_layers, batch);
                            return;
                        }
                        Err(e) => {
                            self.trim_cache();
                            let mut msg = FmtBuf::<96>::new();
                            let _ = write!(msg, "{e}");
                            self.reply_error(&req, "58000", msg.as_str(), batch);
                            return;
                        }
                    };
                    let Some(mut sp) = SlottedPage::open(&raw, FLAG_DATA_PAGE) else {
                        self.trim_cache();
                        self.reply_error(&req, "58000", "corrupt data page", batch);
                        return;
                    };
                    if let Some((_, recs)) = sp.insert_tuple(pid, &tup) {
                        records = Some(recs);
                        break;
                    }
                }
                if records.is_none() && tmeta.page_count >= MAX_PAGES_PER_TABLE && start_blk > 0 {
                    for blkno in 0..start_blk {
                        let pid = PageId::new(tmeta.rel, blkno);
                        let raw = match self.read_page_cached(&req.branch, pid, lsn, &mut req_pages) {
                            Ok(p) => p,
                            Err(PageServerError::MissingLayerObject(lid)) => {
                                self.begin_s3_fetch_for_req(req, lid, fetches_done, req_pages, pinned_layers, batch);
                                return;
                            }
                            Err(e) => {
                                self.trim_cache();
                                let mut msg = FmtBuf::<96>::new();
                                let _ = write!(msg, "{e}");
                                self.reply_error(&req, "58000", msg.as_str(), batch);
                                return;
                            }
                        };
                        let Some(mut sp) = SlottedPage::open(&raw, FLAG_DATA_PAGE) else {
                            self.trim_cache();
                            self.reply_error(&req, "58000", "corrupt data page", batch);
                            return;
                        };
                        if let Some((_, recs)) = sp.insert_tuple(pid, &tup) {
                            records = Some(recs);
                            break;
                        }
                    }
                }
                self.trim_cache();
                let final_records = if let Some(recs) = records {
                    recs
                } else {
                    if tmeta.page_count >= MAX_PAGES_PER_TABLE {
                        self.reply_error(&req, "54000", "table page limit reached", batch);
                        return;
                    }
                    let new_blkno = tmeta.page_count;
                    let new_pid = PageId::new(tmeta.rel, new_blkno);
                    let mut new_sp =
                        SlottedPage::open(&[0u8; PAGE_SIZE], FLAG_DATA_PAGE).expect("zero page");
                    let Some((_, mut recs)) = new_sp.insert_tuple(new_pid, &tup) else {
                        self.reply_error(&req, "22001", "row exceeds page capacity", batch);
                        return;
                    };
                    let Some(mut cat_sp) = SlottedPage::open(&cat_page, FLAG_CATALOG_PAGE) else {
                        self.reply_error(&req, "58000", "corrupt catalog page", batch);
                        return;
                    };
                    let Some(new_cat_tup) = encode_catalog_tuple(
                        tmeta.rel,
                        new_blkno + 1,
                        &tmeta.name,
                        &tmeta.cols,
                        &tmeta.col_types,
                    ) else {
                        self.reply_error(&req, "58000", "catalog encode failed", batch);
                        return;
                    };
                    if !cat_sp.update_slot_in_page(tmeta.slot_idx, &new_cat_tup) {
                        self.reply_error(&req, "54000", "catalog page full", batch);
                        return;
                    }
                    recs.push(cat_sp.to_page_image(CATALOG_PAGE));
                    recs
                };
                self.propose_and_write_wal(
                    req,
                    fence_token,
                    final_records,
                    "INSERT 0 1".to_string(),
                    batch,
                );
            }
            Stmt::Select {
                table,
                proj,
                filters,
                order_by,
                limit,
                at_lsn,
            } => {
                let Some(tl) = self.pageserver.timelines.get(&req.branch) else {
                    self.reply_error(&req, "42P01", "relation does not exist", batch);
                    return;
                };
                let target_lsn = at_lsn.unwrap_or(tl.last_record_lsn);
                let cat_page = match self.read_page_cached(&req.branch, CATALOG_PAGE, target_lsn, &mut req_pages) {
                    Ok(p) => p,
                    Err(PageServerError::MissingLayerObject(lid)) => {
                        self.begin_s3_fetch_for_req(req, lid, fetches_done, req_pages, pinned_layers, batch);
                        return;
                    }
                    Err(e) => {
                        self.trim_cache();
                        let mut msg = FmtBuf::<96>::new();
                        let _ = write!(msg, "{e}");
                        self.reply_error(&req, "58000", msg.as_str(), batch);
                        return;
                    }
                };
                let tables = decode_catalog(&cat_page);
                let Some(tmeta) = tables.iter().find(|t| t.name == table) else {
                    self.trim_cache();
                    self.reply_error(&req, "42P01", "relation does not exist", batch);
                    return;
                };
                // Resolve projection column indices
                let proj_indices: Vec<usize> = if let Some(ref pcols) = proj {
                    let mut idxs = Vec::with_capacity(pcols.len());
                    for pc in pcols {
                        let Some(idx) = tmeta.cols.iter().position(|c| c == pc) else {
                            self.trim_cache();
                            self.reply_error(&req, "42703", "unknown column in SELECT", batch);
                            return;
                        };
                        idxs.push(idx);
                    }
                    idxs
                } else {
                    (0..tmeta.cols.len()).collect()
                };
                // Resolve WHERE AND filters + mandatory `row_scope` predicate
                let mut resolved_filters: Vec<(usize, String)> = Vec::with_capacity(filters.len() + 1);
                for (fcol, fval) in &filters {
                    let Some(idx) = tmeta.cols.iter().position(|c| c == fcol) else {
                        self.trim_cache();
                        self.reply_error(&req, "42703", "unknown column in WHERE", batch);
                        return;
                    };
                    resolved_filters.push((idx, fval.clone()));
                }
                if let Some((ref scol, ref sval)) = req.row_scope {
                    let Some(idx) = tmeta.cols.iter().position(|c| c == scol) else {
                        self.trim_cache();
                        self.reply_error(&req, "42501", "row scope column missing", batch);
                        return;
                    };
                    resolved_filters.push((idx, sval.clone()));
                }
                let order_idx = if let Some((ref ocol, desc)) = order_by {
                    let Some(idx) = tmeta.cols.iter().position(|c| c == ocol) else {
                        self.trim_cache();
                        self.reply_error(&req, "42703", "unknown column in ORDER BY", batch);
                        return;
                    };
                    Some((idx, desc))
                } else {
                    None
                };
                let eff_limit = match (limit, req.max_rows) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };
                let mut matched_rows: Vec<Vec<String>> = Vec::new();
                let mut scanned_rows: usize = 0;
                'scan_pages: for blkno in 0..tmeta.page_count {
                    let data_pid = PageId::new(tmeta.rel, blkno);
                    let data_page = match self.read_page_cached(&req.branch, data_pid, target_lsn, &mut req_pages) {
                        Ok(p) => p,
                        Err(PageServerError::MissingLayerObject(lid)) => {
                            self.begin_s3_fetch_for_req(req, lid, fetches_done, req_pages, pinned_layers, batch);
                            return;
                        }
                        Err(e) => {
                            self.trim_cache();
                            let mut msg = FmtBuf::<96>::new();
                            let _ = write!(msg, "{e}");
                            self.reply_error(&req, "58000", msg.as_str(), batch);
                            return;
                        }
                    };
                    for r in decode_rows_on_page(blkno, &data_page) {
                        scanned_rows = scanned_rows.saturating_add(1);
                        let scan_cap = if req.kind == ReplyKind::PgWire && !req.privileged {
                            MAX_SCAN_ROWS_PG
                        } else {
                            MAX_SCAN_ROWS
                        };
                        if scanned_rows > scan_cap {
                            self.trim_cache();
                            self.reply_error(&req, "54000", "query scan limit exceeded", batch);
                            return;
                        }
                        if !resolved_filters
                            .iter()
                            .all(|(idx, fval)| r.vals.get(*idx).map(String::as_str) == Some(fval.as_str()))
                        {
                            continue;
                        }
                        matched_rows.push(r.vals);
                        if order_idx.is_none()
                            && let Some(lim) = eff_limit
                            && matched_rows.len() >= lim
                        {
                            break 'scan_pages;
                        }
                    }
                }
                self.trim_cache();
                if let Some((oidx, desc)) = order_idx {
                    let is_num = matches!(
                        tmeta.col_types.get(oidx),
                        Some(page_store::ColType::Int4 | page_store::ColType::Int8)
                    );
                    matched_rows.sort_by(|a, b| {
                        let va = a.get(oidx).map(String::as_str).unwrap_or("");
                        let vb = b.get(oidx).map(String::as_str).unwrap_or("");
                        // Strict total order: valid i64s sort numerically before non-numeric strings.
                        let ord = if is_num {
                            match (va.parse::<i64>(), vb.parse::<i64>()) {
                                (Ok(na), Ok(nb)) => na.cmp(&nb),
                                (Ok(_), Err(_)) => core::cmp::Ordering::Less,
                                (Err(_), Ok(_)) => core::cmp::Ordering::Greater,
                                (Err(_), Err(_)) => va.cmp(vb),
                            }
                        } else {
                            va.cmp(vb)
                        };
                        if desc { ord.reverse() } else { ord }
                    });
                }
                if let Some(lim) = eff_limit {
                    matched_rows.truncate(lim);
                }
                let out_rows: Vec<Vec<String>> = matched_rows
                    .into_iter()
                    .map(|row| {
                        proj_indices
                            .iter()
                            .map(|&i| row.get(i).cloned().unwrap_or_default())
                            .collect()
                    })
                    .collect();
                let col_refs: Vec<&str> = proj_indices
                    .iter()
                    .map(|&i| tmeta.cols[i].as_str())
                    .collect();
                self.reply_rows(&req, &col_refs, &out_rows, batch);
            }
            Stmt::Update {
                table,
                sets,
                filters,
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
                let cat_page = match self.read_page_cached(&req.branch, CATALOG_PAGE, lsn, &mut req_pages) {
                    Ok(p) => p,
                    Err(PageServerError::MissingLayerObject(lid)) => {
                        self.begin_s3_fetch_for_req(req, lid, fetches_done, req_pages, pinned_layers, batch);
                        return;
                    }
                    Err(e) => {
                        self.trim_cache();
                        let mut msg = FmtBuf::<96>::new();
                        let _ = write!(msg, "{e}");
                        self.reply_error(&req, "58000", msg.as_str(), batch);
                        return;
                    }
                };
                let tables = decode_catalog(&cat_page);
                let Some(tmeta) = tables.iter().find(|t| t.name == table) else {
                    self.trim_cache();
                    self.reply_error(&req, "42P01", "relation does not exist", batch);
                    return;
                };
                let mut resolved_sets: Vec<(usize, String)> = Vec::with_capacity(sets.len());
                for (scol, sval) in &sets {
                    let Some(idx) = tmeta.cols.iter().position(|c| c == scol) else {
                        self.trim_cache();
                        self.reply_error(&req, "42703", "unknown column in SET", batch);
                        return;
                    };
                    if let Some((ref rcol, ref rval)) = req.row_scope
                        && scol == rcol
                        && sval != rval
                    {
                        self.trim_cache();
                        self.reply_error(&req, "42501", "row scope violation on UPDATE", batch);
                        return;
                    }
                    resolved_sets.push((idx, sval.clone()));
                }
                let mut resolved_filters: Vec<(usize, String)> = Vec::with_capacity(filters.len() + 1);
                for (fcol, fval) in &filters {
                    let Some(idx) = tmeta.cols.iter().position(|c| c == fcol) else {
                        self.trim_cache();
                        self.reply_error(&req, "42703", "unknown column in WHERE", batch);
                        return;
                    };
                    resolved_filters.push((idx, fval.clone()));
                }
                if let Some((ref rcol, ref rval)) = req.row_scope {
                    let Some(idx) = tmeta.cols.iter().position(|c| c == rcol) else {
                        self.trim_cache();
                        self.reply_error(&req, "42501", "row scope column missing", batch);
                        return;
                    };
                    resolved_filters.push((idx, rval.clone()));
                }

                let mut pages: Vec<SlottedPage> = Vec::with_capacity(tmeta.page_count as usize);
                for blkno in 0..tmeta.page_count {
                    let pid = PageId::new(tmeta.rel, blkno);
                    let raw = match self.read_page_cached(&req.branch, pid, lsn, &mut req_pages) {
                        Ok(p) => p,
                        Err(PageServerError::MissingLayerObject(lid)) => {
                            self.begin_s3_fetch_for_req(req, lid, fetches_done, req_pages, pinned_layers, batch);
                            return;
                        }
                        Err(e) => {
                            self.trim_cache();
                            let mut msg = FmtBuf::<96>::new();
                            let _ = write!(msg, "{e}");
                            self.reply_error(&req, "58000", msg.as_str(), batch);
                            return;
                        }
                    };
                    let Some(sp) = SlottedPage::open(&raw, FLAG_DATA_PAGE) else {
                        self.trim_cache();
                        self.reply_error(&req, "58000", "corrupt data page", batch);
                        return;
                    };
                    pages.push(sp);
                }
                self.trim_cache();

                let mut dirty_pages: BTreeSet<u32> = BTreeSet::new();
                let mut page_compact_deltas: BTreeMap<u32, Option<Vec<WalRecord>>> = BTreeMap::new();
                let mut relocated: Vec<Vec<u8>> = Vec::new();
                let mut updated_count = 0usize;
                for blkno in 0..tmeta.page_count {
                    let pid = PageId::new(tmeta.rel, blkno);
                    let rows = decode_rows_on_page(blkno, pages[blkno as usize].as_bytes());
                    let mut page_updates = 0usize;
                    let mut page_deltas: Vec<WalRecord> = Vec::new();
                    let mut needs_image = false;
                    for mut r in rows {
                        if !resolved_filters
                            .iter()
                            .all(|(idx, fval)| r.vals.get(*idx).map(String::as_str) == Some(fval.as_str()))
                        {
                            continue;
                        }
                        for (sidx, sval) in &resolved_sets {
                            if *sidx < r.vals.len() {
                                r.vals[*sidx] = sval.clone();
                            }
                        }
                        let Some(new_tup) = encode_row_tuple(&r.vals) else {
                            self.reply_error(
                                &req,
                                "22001",
                                "row exceeds 3584-byte tuple limit",
                                batch,
                            );
                            return;
                        };
                        updated_count += 1;
                        page_updates += 1;
                        dirty_pages.insert(blkno);
                        if let Some(recs) =
                            pages[blkno as usize].update_slot_in_page_with_wal(pid, r.slot_idx, &new_tup)
                        {
                            if recs.iter().any(|w| matches!(w, WalRecord::PageImage { .. })) {
                                needs_image = true;
                            } else if !needs_image {
                                page_deltas.extend(recs);
                            }
                        } else {
                            let _ = pages[blkno as usize].delete_slot(pid, r.slot_idx);
                            needs_image = true;
                            relocated.push(new_tup);
                        }
                    }
                    if page_updates > 0 {
                        let delta_bytes: usize = page_deltas
                            .iter()
                            .map(|w| match w {
                                WalRecord::PageDelta { patch, .. } => patch.len() + 16,
                                _ => PAGE_SIZE,
                            })
                            .sum();
                        if !needs_image && delta_bytes < PAGE_SIZE / 2 {
                            page_compact_deltas.insert(blkno, Some(page_deltas));
                        } else {
                            page_compact_deltas.insert(blkno, None);
                        }
                    }
                }
                if updated_count == 0 {
                    self.reply_cmd_ok(&req, "UPDATE 0", batch);
                    return;
                }

                let mut new_page_count = tmeta.page_count;
                for tup in relocated {
                    let mut placed = false;
                    for blkno in 0..new_page_count {
                        let pid = PageId::new(tmeta.rel, blkno);
                        if pages[blkno as usize].insert_tuple(pid, &tup).is_some() {
                            dirty_pages.insert(blkno);
                            page_compact_deltas.insert(blkno, None);
                            placed = true;
                            break;
                        }
                    }
                    if !placed {
                        if new_page_count >= MAX_PAGES_PER_TABLE {
                            self.reply_error(&req, "54000", "table page limit reached", batch);
                            return;
                        }
                        let blkno = new_page_count;
                        let pid = PageId::new(tmeta.rel, blkno);
                        let mut sp =
                            SlottedPage::open(&[0u8; PAGE_SIZE], FLAG_DATA_PAGE).expect("zero");
                        if sp.insert_tuple(pid, &tup).is_none() {
                            self.reply_error(&req, "22001", "row exceeds page capacity", batch);
                            return;
                        }
                        pages.push(sp);
                        dirty_pages.insert(blkno);
                        page_compact_deltas.insert(blkno, None);
                        new_page_count += 1;
                    }
                }

                let mut records: Vec<WalRecord> = Vec::new();
                for blkno in dirty_pages {
                    let pid = PageId::new(tmeta.rel, blkno);
                    if let Some(Some(deltas)) = page_compact_deltas.remove(&blkno) {
                        records.extend(deltas);
                    } else {
                        records.push(pages[blkno as usize].to_page_image(pid));
                    }
                }
                if new_page_count > tmeta.page_count {
                    let Some(mut cat_sp) = SlottedPage::open(&cat_page, FLAG_CATALOG_PAGE) else {
                        self.reply_error(&req, "58000", "corrupt catalog page", batch);
                        return;
                    };
                    let Some(new_cat_tup) = encode_catalog_tuple(
                        tmeta.rel,
                        new_page_count,
                        &tmeta.name,
                        &tmeta.cols,
                        &tmeta.col_types,
                    ) else {
                        self.reply_error(&req, "58000", "catalog encode failed", batch);
                        return;
                    };
                    if !cat_sp.update_slot_in_page(tmeta.slot_idx, &new_cat_tup) {
                        self.reply_error(&req, "54000", "catalog page full", batch);
                        return;
                    }
                    records.push(cat_sp.to_page_image(CATALOG_PAGE));
                }

                let mut tag = FmtBuf::<32>::new();
                let _ = write!(tag, "UPDATE {updated_count}");
                self.propose_and_write_wal(req, fence_token, records, tag.as_str().to_string(), batch);
            }
            Stmt::Delete { table, filters } => {
                let Some(fence_token) = self.require_write_fence(&req, parsed.fence_override, batch)
                else {
                    return;
                };
                let Some(tl) = self.pageserver.timelines.get(&req.branch) else {
                    self.reply_error(&req, "3D000", "unknown branch", batch);
                    return;
                };
                let lsn = tl.last_record_lsn;
                let cat_page = match self.read_page_cached(&req.branch, CATALOG_PAGE, lsn, &mut req_pages) {
                    Ok(p) => p,
                    Err(PageServerError::MissingLayerObject(lid)) => {
                        self.begin_s3_fetch_for_req(req, lid, fetches_done, req_pages, pinned_layers, batch);
                        return;
                    }
                    Err(e) => {
                        self.trim_cache();
                        let mut msg = FmtBuf::<96>::new();
                        let _ = write!(msg, "{e}");
                        self.reply_error(&req, "58000", msg.as_str(), batch);
                        return;
                    }
                };
                let tables = decode_catalog(&cat_page);
                let Some(tmeta) = tables.iter().find(|t| t.name == table) else {
                    self.trim_cache();
                    self.reply_error(&req, "42P01", "relation does not exist", batch);
                    return;
                };
                let mut resolved_filters: Vec<(usize, String)> = Vec::with_capacity(filters.len() + 1);
                for (fcol, fval) in &filters {
                    let Some(idx) = tmeta.cols.iter().position(|c| c == fcol) else {
                        self.trim_cache();
                        self.reply_error(&req, "42703", "unknown column in WHERE", batch);
                        return;
                    };
                    resolved_filters.push((idx, fval.clone()));
                }
                if let Some((ref rcol, ref rval)) = req.row_scope {
                    let Some(idx) = tmeta.cols.iter().position(|c| c == rcol) else {
                        self.trim_cache();
                        self.reply_error(&req, "42501", "row scope column missing", batch);
                        return;
                    };
                    resolved_filters.push((idx, rval.clone()));
                }

                let mut records: Vec<WalRecord> = Vec::new();
                let mut deleted_count = 0usize;
                for blkno in 0..tmeta.page_count {
                    let pid = PageId::new(tmeta.rel, blkno);
                    let raw = match self.read_page_cached(&req.branch, pid, lsn, &mut req_pages) {
                        Ok(p) => p,
                        Err(PageServerError::MissingLayerObject(lid)) => {
                            self.begin_s3_fetch_for_req(req, lid, fetches_done, req_pages, pinned_layers, batch);
                            return;
                        }
                        Err(e) => {
                            self.trim_cache();
                            let mut msg = FmtBuf::<96>::new();
                            let _ = write!(msg, "{e}");
                            self.reply_error(&req, "58000", msg.as_str(), batch);
                            return;
                        }
                    };
                    let Some(mut sp) = SlottedPage::open(&raw, FLAG_DATA_PAGE) else {
                        self.trim_cache();
                        self.reply_error(&req, "58000", "corrupt data page", batch);
                        return;
                    };
                    let matching: Vec<usize> = decode_rows_on_page(blkno, sp.as_bytes())
                        .into_iter()
                        .filter(|r| {
                            resolved_filters
                                .iter()
                                .all(|(idx, fval)| r.vals.get(*idx).map(String::as_str) == Some(fval.as_str()))
                        })
                        .map(|r| r.slot_idx)
                        .collect();
                    if !matching.is_empty() {
                        deleted_count += matching.len();
                        records.extend(sp.delete_slots_compact(pid, &matching));
                    }
                }
                self.trim_cache();
                if deleted_count == 0 {
                    self.reply_cmd_ok(&req, "DELETE 0", batch);
                    return;
                }
                let mut tag = FmtBuf::<32>::new();
                let _ = write!(tag, "DELETE {deleted_count}");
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
            self.execute_req(next_req, 0, BTreeMap::new(), BTreeSet::new(), batch);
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
        let branch = if branch_raw == DO_STATE_TIMELINE
            || is_valid_user_db_timeline(branch_raw.as_bytes())
        {
            branch_raw.to_string()
        } else {
            let lower = branch_raw.to_ascii_lowercase();
            if !is_valid_app_name(lower.as_bytes()) {
                let _ = batch.push_reply_http(req_id, 400, b"invalid branch name\n");
                return;
            }
            lower
        };

        if method == b"GET" && route == "/admin/pg/storage" {
            self.enqueue_req(
                IncomingReq {
                    req_id,
                    kind: ReplyKind::HttpText,
                    privileged: true,
                    is_internal_cap: false,
                    branch,
                    sql: "SHOW STORAGE".to_string(),
                    max_rows: None,
                    row_scope: None,
                    do_req: None,
                    auto_flush_retries: 0,
                },
                batch,
            );
            return;
        }
        if method == b"GET" && route == "/admin/pg/status" {
            self.enqueue_req(
                IncomingReq {
                    req_id,
                    kind: ReplyKind::HttpText,
                    privileged: true,
                    is_internal_cap: false,
                    branch,
                    sql: "SHOW STATUS".to_string(),
                    max_rows: None,
                    row_scope: None,
                    do_req: None,
                    auto_flush_retries: 0,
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
                    is_internal_cap: false,
                    branch,
                    sql: sql_str.to_string(),
                    max_rows: None,
                    row_scope: None,
                    do_req: None,
                    auto_flush_retries: 0,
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
            ActorInput::DiskCfg { total_blocks } => {
                if matches!(self.phase, BootPhase::Uninitialized) {
                    if total_blocks < TOTAL_LBAS {
                        self.fail_boot_recovery("disk smaller than minimum WAL layout", &mut batch);
                    } else {
                        self.disk_total_blocks = total_blocks;
                        self.wal_slot_count = recommended_wal_slots(total_blocks);
                        self.wal_slots = vec![None; self.wal_slot_count as usize];
                        self.start_boot_recovery(&mut batch);
                    }
                }
            }
            ActorInput::PgQuery {
                req_id,
                branch,
                sql,
            } => {
                let Ok(branch_utf8) = core::str::from_utf8(branch) else {
                    let err = PgWireBuf::finish_error("3D000", "invalid UTF-8 branch name");
                    let _ = batch.push_reply_http(req_id, 200, &err);
                    return batch.finish().unwrap_or(0);
                };
                let branch_str = branch_utf8.to_ascii_lowercase();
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
                        is_internal_cap: false,
                        branch: branch_str,
                        sql: sql_str.to_string(),
                        max_rows: None,
                        row_scope: None,
                        do_req: None,
                        auto_flush_retries: 0,
                    },
                    &mut batch,
                );
            }
            ActorInput::UserDbQuery {
                req_id,
                timeline,
                sql,
                max_rows,
                scope_col,
                scope_val,
            } => {
                let (Ok(tl_s), Ok(sql_s)) = (
                    core::str::from_utf8(timeline),
                    core::str::from_utf8(sql),
                ) else {
                    let _ = batch.push_reply_http(req_id, 400, b"invalid utf8\n");
                    return batch.finish().unwrap_or(0);
                };
                if !is_valid_user_db_timeline(timeline) {
                    let _ = batch.push_reply_http(req_id, 400, b"invalid user timeline\n");
                    return batch.finish().unwrap_or(0);
                }
                let row_scope = if !scope_col.is_empty() {
                    let (Ok(sc), Ok(sv)) = (
                        core::str::from_utf8(scope_col),
                        core::str::from_utf8(scope_val),
                    ) else {
                        let _ = batch.push_reply_http(req_id, 400, b"invalid scope\n");
                        return batch.finish().unwrap_or(0);
                    };
                    Some((sc.to_ascii_lowercase(), sv.to_string()))
                } else {
                    None
                };
                self.enqueue_req(
                    IncomingReq {
                        req_id,
                        kind: ReplyKind::UserJson,
                        privileged: false,
                        is_internal_cap: true,
                        branch: tl_s.to_string(),
                        sql: sql_s.to_string(),
                        max_rows: Some(max_rows as usize),
                        row_scope,
                        do_req: None,
                        auto_flush_retries: 0,
                    },
                    &mut batch,
                );
            }
            ActorInput::DoStateOp {
                req_id,
                op,
                key,
                expected_ver,
                state,
            } => {
                if !is_valid_do_full_key(key) {
                    let _ = batch.push_reply_http(req_id, 400, b"invalid do key\n");
                    return batch.finish().unwrap_or(0);
                }
                let Ok(key_s) = core::str::from_utf8(key) else {
                    let _ = batch.push_reply_http(req_id, 400, b"invalid do key\n");
                    return batch.finish().unwrap_or(0);
                };
                let (kind, do_req) = match op {
                    DO_STATE_OP_GET => (
                        ReplyKind::DoStateGet,
                        DoStateReq::Get {
                            key: key_s.to_string(),
                        },
                    ),
                    DO_STATE_OP_PUT => {
                        let Some(next_ver) = expected_ver.checked_add(1) else {
                            let _ = batch.push_reply_http(req_id, 400, b"do version overflow\n");
                            return batch.finish().unwrap_or(0);
                        };
                        (
                            ReplyKind::DoStatePut(next_ver),
                            DoStateReq::Put {
                                key: key_s.to_string(),
                                expected_ver,
                                state: state.to_vec(),
                            },
                        )
                    }
                    _ => {
                        let _ = batch.push_reply_http(req_id, 400, b"bad do state op\n");
                        return batch.finish().unwrap_or(0);
                    }
                };
                self.enqueue_req(
                    IncomingReq {
                        req_id,
                        kind,
                        privileged: false,
                        is_internal_cap: true,
                        branch: DO_STATE_TIMELINE.to_string(),
                        sql: String::new(),
                        max_rows: None,
                        row_scope: None,
                        do_req: Some(do_req),
                        auto_flush_retries: 0,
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
                let mut fail_reason: Option<&'static str> = None;
                let disk_total = self.disk_total_blocks;
                if let BootPhase::Recovering {
                    meta_a,
                    meta_b,
                    wal_slot_count,
                    next_wal_lba,
                    wal_chunks,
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
                                fail_reason = Some("recovery cmd batch overflow");
                            }
                        }
                        IoOp::ReadMetaB => {
                            *meta_b = decode_meta_block(data);
                            let chosen_slots = match pick_latest_meta(meta_a.clone(), meta_b.clone())
                            {
                                Some(m) => m.wal_slots,
                                None => recommended_wal_slots(disk_total),
                            };
                            if WAL_LBA_START.saturating_add(chosen_slots) > disk_total {
                                fail_reason = Some("disk smaller than persisted WAL ring");
                            } else {
                                *wal_slot_count = chosen_slots;
                                let lba = *next_wal_lba;
                                let next_id = self.alloc_io_id();
                                if batch.push_blk_read(next_id, lba) {
                                    self.io_inflight = Some((next_id, IoOp::ScanWal(lba)));
                                    self.task_started_ms = self.now_ms;
                                } else {
                                    fail_reason = Some("recovery cmd batch overflow");
                                }
                            }
                        }
                        IoOp::ScanWal(cur_lba) => {
                            if let Some(chunk) = decode_wal_chunk(data) {
                                wal_chunks.push((cur_lba, chunk));
                            }
                            let next = cur_lba + 1;
                            let scan_end = WAL_LBA_START + *wal_slot_count;
                            if next < scan_end {
                                *next_wal_lba = next;
                                let next_id = self.alloc_io_id();
                                if batch.push_blk_read(next_id, next) {
                                    self.io_inflight = Some((next_id, IoOp::ScanWal(next)));
                                    self.task_started_ms = self.now_ms;
                                } else {
                                    fail_reason = Some("recovery cmd batch overflow");
                                }
                            } else {
                                let raw_chunks = core::mem::take(wal_chunks);
                                let mut ws = *wal_slot_count;
                                // Backward-compatibility for pre-Slice-23 superblock-less disks (>= 32 MiB)
                                // that wrapped WAL entries modulo 62 without writing a NEONMT04 superblock.
                                if meta_a.is_none()
                                    && meta_b.is_none()
                                    && ws > WAL_SLOTS
                                    && !raw_chunks.iter().any(|(lba, _)| *lba >= TOTAL_LBAS)
                                    && raw_chunks.iter().any(|(lba, ch)| {
                                        ch.base_block_seq > WAL_SLOTS
                                            && ch.base_block_seq
                                                .checked_add(u64::from(ch.chunk_idx))
                                                .and_then(|s| s.checked_sub(1))
                                                .is_some_and(|zb| WAL_LBA_START + (zb % WAL_SLOTS) == *lba)
                                    })
                                {
                                    ws = WAL_SLOTS;
                                }
                                let wals = reassemble_wal_chunks_with_slots(raw_chunks, ws);
                                finished = Some((meta_a.take(), meta_b.take(), ws, wals));
                            }
                        }
                        _ => {}
                    }
                }
                if let Some(reason) = fail_reason {
                    self.fail_boot_recovery(reason, &mut batch);
                } else if let Some((a, b, ws, wals)) = finished {
                    self.finish_boot_recovery(a, b, ws, wals, &mut batch);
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
                            ActiveTask::CommitWal { req, .. } => {
                                // Disk outcome of an errored BlockWrite is ambiguous (a late chunk
                                // may have landed on disk); reply 58030 and re-recover from disk so
                                // memory can NEVER diverge from persisted blocks!
                                self.reply_error(&req, "58030", "block write error", &mut batch);
                                self.phase = BootPhase::Uninitialized;
                                self.start_boot_recovery(&mut batch);
                                return batch.finish().unwrap_or(0);
                            }
                            ActiveTask::CommitMeta { req, .. } => {
                                // Meta write error outcome is likewise ambiguous on disk; re-recover.
                                self.reply_error(&req, "58030", "meta write error", &mut batch);
                                self.phase = BootPhase::Uninitialized;
                                self.start_boot_recovery(&mut batch);
                                return batch.finish().unwrap_or(0);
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
                            ActiveTask::FetchS3ForReq { req, .. }
                            | ActiveTask::FetchS3ForCompact { req, .. } => {
                                self.reply_error(&req, "58030", "block write error", &mut batch);
                            }
                        }
                    }
                    self.pump(&mut batch);
                    return batch.finish().unwrap_or(0);
                }
                if op == IoOp::WriteWal {
                    let next_blk = if let Some(ActiveTask::CommitWal {
                        remaining_blocks,
                        ..
                    }) = self.active_task.as_mut()
                    {
                        remaining_blocks.pop_front()
                    } else {
                        None
                    };
                    if let Some((next_lba, next_data)) = next_blk {
                        let next_id = self.alloc_io_id();
                        if batch.push_blk_write(next_id, next_lba, &next_data) {
                            self.io_inflight = Some((next_id, IoOp::WriteWal));
                            self.task_started_ms = self.now_ms;
                        } else {
                            if let Some(ActiveTask::CommitWal { req, .. }) = self.active_task.take() {
                                self.reply_error(&req, "58030", "wal batch overflow", &mut batch);
                            }
                            self.fail_boot_recovery("wal multi-block batch overflow", &mut batch);
                        }
                        return batch.finish().unwrap_or(0);
                    }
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
                            base_wal_seq,
                            block_count,
                            stamped_meta_seq,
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
                        if let Some(mseq) = stamped_meta_seq {
                            self.meta_seq = self.meta_seq.max(mseq);
                        }
                        self.active_fence = self.active_fence.max(committed.fence_token);
                        self.sync_fence_to_safekeepers();
                        for i in 0..u64::from(block_count) {
                            let slot_idx = ((base_wal_seq + i - 1) % self.wal_slot_count) as usize;
                            self.wal_slots[slot_idx] = Some(WalSlotOccupancy {
                                timeline_id: timeline.clone(),
                                lsn: committed.lsn,
                            });
                        }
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
                            // Postgres fsync-failure discipline: `WriteMeta` already succeeded on
                            // the alternate A/B slot, so disk outcome is ambiguous; reply 58030
                            // and re-recover from disk (never roll back `next_layer_seq` in memory
                            // when the new superblock may already be durable on disk!).
                            self.reply_error(&req, "58030", "meta flush error", &mut batch);
                            self.phase = BootPhase::Uninitialized;
                            self.start_boot_recovery(&mut batch);
                            return batch.finish().unwrap_or(0);
                        } else {
                            // Advance A/B meta_seq ONLY AFTER BlockFlush succeeded durably!
                            self.meta_seq = next_seq;
                            if let MetaRollback::FlushS3 {
                                timeline,
                                layer_id,
                                chunks_flushed,
                                continue_flush,
                                superseded_layers,
                                compacted_layer,
                                ..
                            } = rollback
                            {
                                for old_lid in &superseded_layers {
                                    self.cache_remove(old_lid);
                                }
                                if let Some(clayer) = compacted_layer {
                                    self.cache_insert(layer_id, *clayer);
                                }
                                if superseded_layers.is_empty()
                                    && let Some(sk) = self.safekeepers.get_mut(&timeline)
                                {
                                    let _ = sk.compact_flushed();
                                }
                                if continue_flush {
                                    if !self.meta_has_headroom_for_flush(&timeline)
                                        && !self.timeline_has_children(&timeline)
                                        && self.auto_flush_waiter.is_none()
                                    {
                                        self.auto_flush_waiter = Some(req);
                                        let synth = IncomingReq {
                                            req_id: 0,
                                            kind: ReplyKind::HttpText,
                                            privileged: true,
                                            is_internal_cap: true,
                                            branch: timeline,
                                            sql: "COMPACT S3".to_string(),
                                            max_rows: None,
                                            row_scope: None,
                                            do_req: None,
                                            auto_flush_retries: 0,
                                        };
                                        if self.try_start_delta_compaction(synth, 0, &mut batch) {
                                            return batch.finish().unwrap_or(0);
                                        }
                                        let waiter = self.auto_flush_waiter.take().unwrap();
                                        self.reply_error(
                                            &waiter,
                                            "54000",
                                            "meta superblock layer cap reached",
                                            &mut batch,
                                        );
                                        return batch.finish().unwrap_or(0);
                                    }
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
                        superseded_layers,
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
                        let compacted_layer = if superseded_layers.is_empty() {
                            self.cache_insert(lid.clone(), *layer);
                            None
                        } else {
                            Some(layer)
                        };
                        let prev_sk_flushed_lsn = self
                            .safekeepers
                            .get(&timeline)
                            .map(|sk| sk.horizon.flushed_to_s3_lsn)
                            .unwrap_or(0);
                        if superseded_layers.is_empty()
                            && let Some(sk) = self.safekeepers.get_mut(&timeline)
                        {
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
                                superseded_layers,
                                compacted_layer,
                            },
                            &mut batch,
                        );
                    }
                    ActiveTask::FetchS3ForCompact {
                        req,
                        io_id: exp_id,
                        layer_id,
                        fetches_done,
                    } if exp_id == io_id => {
                        if !(200..300).contains(&status) {
                            self.reply_error(&req, "58030", "s3 compact GET failed", &mut batch);
                            self.pump(&mut batch);
                            return batch.finish().unwrap_or(0);
                        }
                        self.s3_gets = self.s3_gets.saturating_add(1);
                        let Some(delta) = decode_s3_delta_layer(&layer_id, body) else {
                            self.reply_error(&req, "58030", "corrupt s3 delta layer", &mut batch);
                            self.pump(&mut batch);
                            return batch.finish().unwrap_or(0);
                        };
                        self.cache_insert(layer_id, LayerObject::Delta(delta));
                        if !self.try_start_delta_compaction(req, fetches_done, &mut batch)
                            && let Some(waiter) = self.auto_flush_waiter.take()
                        {
                            self.reply_error(
                                &waiter,
                                "54000",
                                "meta superblock layer cap reached",
                                &mut batch,
                            );
                        }
                    }
                    ActiveTask::FetchS3ForReq {
                        req,
                        io_id: exp_id,
                        layer_id,
                        fetches_done,
                        req_pages,
                        pinned_layers,
                    } if exp_id == io_id => {
                        if !(200..300).contains(&status) {
                            self.trim_cache();
                            let mut msg = FmtBuf::<96>::new();
                            let _ = write!(msg, "s3 GET failed (status={status})");
                            self.reply_error(&req, "58030", msg.as_str(), &mut batch);
                            self.pump(&mut batch);
                            return batch.finish().unwrap_or(0);
                        }
                        let Some(delta) = decode_s3_delta_layer(&layer_id, body) else {
                            self.trim_cache();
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
                            self.trim_cache();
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
                        self.cache_insert_with_pins(
                            layer_id,
                            LayerObject::Delta(delta),
                            Some(&pinned_layers),
                        );
                        // Resume the paused SQL query with already-materialized pages + pinned layers!
                        self.execute_req(req, fetches_done, req_pages, pinned_layers, &mut batch);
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
                        ActiveTask::FetchS3ForReq { req, .. }
                        | ActiveTask::FetchS3ForCompact { req, .. } => {
                            self.trim_cache();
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
            | ActorInput::CmdErr { .. }
            | ActorInput::HttpReqV2 { .. }
            | ActorInput::UserCapDone { .. }
            | ActorInput::DoCall { .. } => {}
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
        fail_write_after_n: Option<usize>,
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
                fail_write_after_n: None,
                fail_next_flush: false,
            }
        }

        fn reboot(&mut self) {
            self.actor = MiniNeonActor::new();
        }

        fn deliver_disk_cfg(&mut self, total_blocks: u64) {
            let mut out = vec![0u8; MAX_ACTOR_IO_LEN];
            let mut n = self
                .actor
                .step(ActorInput::DiskCfg { total_blocks }, &mut out);
            for _ in 0..800 {
                let mut cmds: Vec<(u8, u64, u64, Vec<u8>)> = Vec::new();
                for cmd in CmdBatchIter::new(&out[..n]).unwrap() {
                    match cmd {
                        ActorCmd::BlockRead { io_id, lba } => cmds.push((1, io_id, lba, Vec::new())),
                        ActorCmd::BlockWrite { io_id, lba, data } => {
                            cmds.push((2, io_id, lba, data.to_vec()))
                        }
                        ActorCmd::BlockFlush { io_id } => cmds.push((3, io_id, 0, Vec::new())),
                        other => panic!("unexpected cmd during DiskCfg recovery: {other:?}"),
                    }
                }
                if cmds.is_empty() {
                    return;
                }
                for (kind, io_id, lba, data) in cmds {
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
                                &mut out,
                            )
                        }
                        2 => {
                            let ok = !core::mem::take(&mut self.fail_next_write);
                            if ok {
                                self.disk[lba as usize].copy_from_slice(&data);
                            }
                            self.actor
                                .step(ActorInput::BlockWriteDone { io_id, ok }, &mut out)
                        }
                        3 => {
                            let ok = !core::mem::take(&mut self.fail_next_flush);
                            self.actor
                                .step(ActorInput::BlockFlushDone { io_id, ok }, &mut out)
                        }
                        _ => unreachable!(),
                    };
                }
            }
            panic!("DiskCfg recovery exceeded max steps");
        }

        fn drive_until_reply(&mut self, req_id: u64, initial_n: usize, out: &mut [u8]) -> (u16, Vec<u8>) {
            let mut n = initial_n;
            let mut reply: Option<(u16, Vec<u8>)> = None;
            for _ in 0..800 {
                let mut cmds: Vec<(u8, u64, u64, Vec<u8>, String, String)> = Vec::new();
                for cmd in CmdBatchIter::new(&out[..n]).unwrap() {
                    match cmd {
                        ActorCmd::ReplyHttp {
                            req_id: rid,
                            status,
                            body,
                        } => {
                            assert_eq!(rid, req_id);
                            reply = Some((status, body.to_vec()));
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
                        ActorCmd::SendPeer { .. }
                        | ActorCmd::UserCap { .. }
                        | ActorCmd::ReplyHttpV2 { .. }
                        | ActorCmd::ReplyDo { .. } => {
                            panic!("unexpected cmd")
                        }
                    }
                }
                if cmds.is_empty() {
                    if let Some(r) = reply {
                        return r;
                    }
                    panic!("actor stalled without replying");
                }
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
                            let ok = if let Some(rem) = self.fail_write_after_n.as_mut() {
                                if *rem == 0 {
                                    self.fail_write_after_n = None;
                                    false
                                } else {
                                    *rem -= 1;
                                    true
                                }
                            } else {
                                !core::mem::take(&mut self.fail_next_write)
                            };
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
        // Insert 12 rows including >14B values (previously impossible before Slice 16c!).
        for i in 1..=12 {
            let (st, body) = h.sql(
                "main",
                &format!("INSERT INTO kv VALUES ({i}, 'hello from psql value #{i}')"),
            );
            assert_eq!(st, 200, "insert {i} failed: {body}");
        }
        // Multi-row UPDATE across 12 rows on 1 slotted page now SUCCEEDS atomically via 2-block PageImage!
        let (st, body) = h.sql("main", "UPDATE kv SET v = 'updated across all 12 rows cleanly'");
        assert_eq!(st, 200, "12-row slotted-page update should succeed: {body}");
        assert!(body.contains("UPDATE 12"), "got: {body}");

        // Oversize tuple (> 3584 B) MUST fail cleanly with 22001 WITHOUT bricking subsequent writes!
        let giant = "Z".repeat(3700);
        let (st, body) = h.sql("main", &format!("INSERT INTO kv VALUES (999, '{giant}')"));
        assert_eq!(st, 400, "oversize tuple should fail: {body}");
        assert!(body.contains("22001"), "expected 22001: {body}");
        let (st, body) = h.sql("main", "INSERT INTO kv VALUES (13, 'ok13-after-oversize')");
        assert_eq!(st, 200, "post-oversize insert failed (bricked!): {body}");

        // Fill 6 pages with large (~1.8 KiB) rows so an UPDATE touching all 6 pages exceeds the
        // 5-block WAL / 24 KiB S3 Flushability cap -> MUST fail with 54000 without bricking!
        assert_eq!(h.sql("main", "FLUSH S3").0, 200);
        assert_eq!(h.sql("main", "CREATE TABLE big (id INT, body TEXT)").0, 200);
        let blob1800 = "M".repeat(1800);
        for i in 1..=12 {
            let (st, body) = h.sql("main", &format!("INSERT INTO big VALUES ({i}, '{blob1800}')"));
            assert_eq!(st, 200, "big insert {i} failed: {body}");
        }
        let (st, body) = h.sql("main", "UPDATE big SET body = 'touch-all-6-pages'");
        assert_eq!(st, 200, "compact non-compacted 6-page update should succeed: {body}");
        // Force a 6-page COMPACTING update (growing small values past page capacity across 6 pages)
        // which exceeds 5-block WAL / 24 KiB S3 cap -> MUST fail with 54000 without bricking!
        let giant1900 = "G".repeat(1900);
        let (st, body) = h.sql("main", &format!("UPDATE big SET body = '{giant1900}'"));
        assert_eq!(st, 400, "6-page compacting update must fail flushability/wal cap: {body}");
        assert!(body.contains("54000"), "expected 54000: {body}");
        // Subsequent write MUST still succeed (zero MissingWalGap)!
        let (st, body) = h.sql("main", "INSERT INTO kv VALUES (14, 'still-healthy')");
        assert_eq!(st, 200, "post-54000 insert failed: {body}");

        // Write > 27 KiB of variable-length rows in unflushed WAL (3 rows/page x 8 pages = 24),
        // then FLUSH S3 MUST split into >= 2 distinct <= 24 KiB S3 DeltaLayer chunks cleanly!
        let chunks_before = h.s3.len();
        let blob1250 = "D".repeat(1250);
        assert_eq!(h.sql("main", "CREATE TABLE chunks (id INT, data TEXT)").0, 200);
        for i in 1..=22 {
            let (st, body) = h.sql(
                "main",
                &format!("INSERT INTO chunks VALUES ({i}, '{blob1250}')"),
            );
            assert_eq!(st, 200, "chunk insert {i} failed: {body}");
        }
        let (st, body) = h.sql("main", "FLUSH S3");
        assert_eq!(st, 200, "multi-chunk FLUSH S3 failed: {body}");
        let added_chunks = h.s3.len() - chunks_before;
        assert!(
            added_chunks >= 2,
            "expected >= 2 S3 chunks for >27 KiB WAL, got {added_chunks}"
        );
        for v in h.s3.values() {
            assert!(v.len() <= codec::MAX_DELTA_LAYER_BYTES);
        }

        // Evict + cold reboot -> verify all rows hydrate cleanly from multi-chunk S3!
        h.reboot();
        let (st, body) = h.sql("main", "SELECT * FROM kv WHERE k = 13");
        assert_eq!(st, 200, "cold multi-chunk select failed: {body}");
        assert!(body.contains("13\tok13-after-oversize\n"), "got: {body}");
        let (st, body) = h.sql("main", "SELECT * FROM chunks WHERE id = 22");
        assert_eq!(st, 200, "cold chunk select failed: {body}");
        assert!(body.contains(&format!("22\t{blob1250}\n")));

        // Tampered S3 layer (1-byte flip) MUST fail CRC32C cleanly with 58030!
        assert_eq!(h.sql("main", "EVICT CACHE").0, 200);
        assert_eq!(h.actor.layer_cache_bytes, 0);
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

    /// Differential PBT + Multi-Block Torn-Write Crash Recovery + S3 Flushability Model Checker.
    /// Drives randomized variable-length `INSERT` / `UPDATE` (growing, shrinking, cross-page
    /// relocation) / `DELETE` / `BRANCH` / `FLUSH S3` / `EVICT CACHE` / mid-WAL torn crashes +
    /// cold reboots, asserting 100% equivalence against a simple reference `BTreeMap` oracle!
    #[test]
    fn differential_pbt_slotted_pages_multiblock_wal_torn_crash_and_s3_hydration() {
        fn parse_select_rows(body: &str) -> Vec<Vec<String>> {
            let mut rows: Vec<Vec<String>> = body
                .lines()
                .skip(1) // header
                .filter(|l| !l.is_empty())
                .map(|l| l.split('\t').map(String::from).collect())
                .collect();
            rows.sort();
            rows
        }

        fn check_cache_invariants(actor: &MiniNeonActor) {
            let sum: usize = actor.layer_cache.values().map(|(_, b)| *b).sum();
            assert_eq!(actor.layer_cache_bytes, sum, "layer_cache_bytes drift");
            assert!(
                actor.layer_cache_bytes <= MAX_LAYER_CACHE_BYTES,
                "layer_cache_bytes {} > {}",
                actor.layer_cache_bytes,
                MAX_LAYER_CACHE_BYTES
            );
        }

        for seed in [0x16C0_0001u64, 0x16C0_0002u64, 0x16C0_0003u64] {
            let mut rng = seed;
            let mut next = || {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                rng
            };

            let mut h = Harness::new();
            // Reference oracle: branch -> table -> Vec<Vec<String>> (sorted rows).
            let mut oracle: BTreeMap<String, BTreeMap<String, Vec<Vec<String>>>> = BTreeMap::new();
            oracle.insert("main".to_string(), BTreeMap::new());

            assert_eq!(
                h.sql("main", "CREATE TABLE notes (id INT PRIMARY KEY, tag TEXT, body TEXT)")
                    .0,
                200
            );
            oracle
                .get_mut("main")
                .unwrap()
                .insert("notes".to_string(), Vec::new());

            // Seed the exact `psql` rows from the bug report first!
            for (id, tag, body) in [
                ("1", "psql", "hello from psql"),
                ("2", "wal", "stored in virtio-blk wal"),
            ] {
                let (st, resp) = h.sql(
                    "main",
                    &format!("INSERT INTO notes VALUES ({id}, '{tag}', '{body}')"),
                );
                assert_eq!(st, 200, "seed insert failed: {resp}");
                oracle
                    .get_mut("main")
                    .unwrap()
                    .get_mut("notes")
                    .unwrap()
                    .push(vec![id.to_string(), tag.to_string(), body.to_string()]);
            }

            let mut next_id = 3u64;
            let mut branches = vec!["main".to_string()];
            let mut torn_crashes_injected = 0usize;
            let mut flushes_done = 0usize;
            let mut reboots_done = 0usize;

            for step in 0..140u64 {
                let br = branches[(next() as usize) % branches.len()].clone();
                let op = next() % 20;

                if op < 7 {
                    // Variable-length INSERT (10 B .. 1400 B -> triggers multi-page growth & compaction).
                    let id = next_id;
                    next_id += 1;
                    let tag = format!("t{}", next() % 6);
                    let len = match next() % 5 {
                        0 => 0,
                        1 => 25,
                        2 => 180,
                        3 => 650,
                        _ => 1350,
                    };
                    let ch = (b'a' + ((next() % 26) as u8)) as char;
                    let body: String = core::iter::repeat_n(ch, len).collect();
                    let (st, resp) = h.sql(
                        &br,
                        &format!("INSERT INTO notes VALUES ({id}, '{tag}', '{body}')"),
                    );
                    if st == 200 {
                        oracle
                            .get_mut(&br)
                            .unwrap()
                            .get_mut("notes")
                            .unwrap()
                            .push(vec![id.to_string(), tag, body]);
                    } else if resp.contains("53100") {
                        // WAL ring full -> S3 Flushability Invariant guarantees FLUSH S3 succeeds!
                        let (fst, fresp) = h.sql(&br, "FLUSH S3");
                        assert_eq!(fst, 200, "S3 Flushability Invariant violated: {fresp}");
                        flushes_done += 1;
                    } else {
                        assert!(
                            resp.contains("54000"),
                            "unexpected INSERT failure at step {step}: {st} {resp}"
                        );
                    }
                } else if op < 12 {
                    // UPDATE (including growing a small value into 1.1 KiB -> compaction & cross-page relocation!).
                    let rows_in_br = oracle.get(&br).unwrap().get("notes").unwrap();
                    let inject_torn = torn_crashes_injected < 3 && !rows_in_br.is_empty();
                    let target_tag = if inject_torn {
                        rows_in_br[(next() as usize) % rows_in_br.len()][1].clone()
                    } else {
                        format!("t{}", next() % 6)
                    };
                    let len = if next() % 3 == 0 { 1100 } else { 32 };
                    let ch = (b'A' + ((next() % 26) as u8)) as char;
                    let new_body: String = core::iter::repeat_n(ch, len).collect();
                    // Inject mid-WAL torn write (write block 0 to disk, fail block 1!) + immediate reboot!
                    if inject_torn {
                        h.fail_write_after_n = Some(1);
                    }
                    let (st, resp) = h.sql(
                        &br,
                        &format!("UPDATE notes SET body = '{new_body}' WHERE tag = '{target_tag}'"),
                    );
                    h.fail_write_after_n = None;
                    if st == 200 {
                        for row in oracle.get_mut(&br).unwrap().get_mut("notes").unwrap() {
                            if row[1] == target_tag {
                                row[2] = new_body.clone();
                            }
                        }
                    } else if resp.contains("58030") {
                        // Torn write failed -> reboot immediately and verify atomic pre-crash state!
                        torn_crashes_injected += 1;
                        h.reboot();
                        reboots_done += 1;
                    } else if resp.contains("53100") {
                        let (fst, fresp) = h.sql(&br, "FLUSH S3");
                        assert_eq!(fst, 200, "S3 Flushability Invariant violated: {fresp}");
                        flushes_done += 1;
                    } else {
                        assert!(
                            resp.contains("54000"),
                            "unexpected UPDATE failure at step {step}: {st} {resp}"
                        );
                    }
                } else if op < 15 {
                    // DELETE matching a tag (creates tombstones & triggers subsequent slot reuse/compaction).
                    let target_tag = format!("t{}", next() % 6);
                    let (st, resp) = h.sql(
                        &br,
                        &format!("DELETE FROM notes WHERE tag = '{target_tag}'"),
                    );
                    if st == 200 {
                        oracle
                            .get_mut(&br)
                            .unwrap()
                            .get_mut("notes")
                            .unwrap()
                            .retain(|r| r[1] != target_tag);
                    } else if resp.contains("53100") {
                        let (fst, fresp) = h.sql(&br, "FLUSH S3");
                        assert_eq!(fst, 200, "S3 Flushability Invariant violated: {fresp}");
                        flushes_done += 1;
                    } else {
                        assert!(
                            resp.contains("54000"),
                            "unexpected DELETE failure at step {step}: {st} {resp}"
                        );
                    }
                } else if op < 17 {
                    // FLUSH S3 + EVICT CACHE (proves S3 Flushability Invariant + cold hydration!).
                    let (fst, fresp) = h.sql(&br, "FLUSH S3");
                    assert_eq!(fst, 200, "FLUSH S3 MUST ALWAYS SUCCEED: {fresp}");
                    flushes_done += 1;
                    assert_eq!(h.sql(&br, "EVICT CACHE").0, 200);
                    assert_eq!(h.actor.layer_cache_bytes, 0);
                } else if op == 17 && branches.len() < 3 {
                    // O(1) CoW BRANCH + clone oracle state.
                    let new_br = format!("br{}", branches.len());
                    let (st, resp) = h.sql(&br, &format!("BRANCH {new_br}"));
                    assert_eq!(st, 200, "BRANCH failed: {resp}");
                    let cloned = oracle.get(&br).unwrap().clone();
                    oracle.insert(new_br.clone(), cloned);
                    branches.push(new_br);
                } else {
                    // Cold reboot mid-workload!
                    h.reboot();
                    reboots_done += 1;
                }

                check_cache_invariants(&h.actor);

                // Every 10 steps (and after every reboot), verify EXACT equivalence vs `OracleDb`
                // on ALL live branches (using a WHERE or full SELECT if <= 16 KiB reply cap)!
                if step % 10 == 0 || op >= 17 {
                    for bname in &branches {
                        let expected_all = oracle.get(bname).unwrap().get("notes").unwrap();
                        let approx_bytes: usize =
                            expected_all.iter().map(|r| r[0].len() + r[1].len() + r[2].len() + 4).sum();
                        if approx_bytes < 14_000 {
                            let (st, body) = h.sql(bname, "SELECT * FROM notes");
                            assert_eq!(st, 200, "SELECT on {bname} step {step} failed: {body}");
                            let got = parse_select_rows(&body);
                            let mut exp = expected_all.clone();
                            exp.sort();
                            assert_eq!(
                                got, exp,
                                "DIFFERENTIAL MISMATCH seed={seed:#x} step={step} branch={bname}"
                            );
                        } else {
                            // Verify per-tag slice when full table exceeds 16 KiB single-reply wire cap.
                            for t in 0..6 {
                                let tag = format!("t{t}");
                                let mut exp: Vec<Vec<String>> = expected_all
                                    .iter()
                                    .filter(|r| r[1] == tag)
                                    .cloned()
                                    .collect();
                                exp.sort();
                                let tag_bytes: usize =
                                    exp.iter().map(|r| r[0].len() + r[1].len() + r[2].len() + 4).sum();
                                if tag_bytes < 14_000 {
                                    let (st, body) = h.sql(
                                        bname,
                                        &format!("SELECT * FROM notes WHERE tag = '{tag}'"),
                                    );
                                    assert_eq!(st, 200, "SELECT WHERE on {bname}: {body}");
                                    assert_eq!(
                                        parse_select_rows(&body),
                                        exp,
                                        "DIFFERENTIAL WHERE MISMATCH seed={seed:#x} step={step}"
                                    );
                                }
                            }
                        }
                        check_cache_invariants(&h.actor);
                    }
                }
            }

            // Final flush + evict + cold reboot + full oracle check across all branches!
            for bname in &branches {
                let (fst, fresp) = h.sql(bname, "FLUSH S3");
                assert_eq!(fst, 200, "final FLUSH S3 failed on {bname}: {fresp}");
            }
            h.reboot();
            for bname in &branches {
                let expected_all = oracle.get(bname).unwrap().get("notes").unwrap();
                for tag in ["psql", "wal", "t0", "t1", "t2", "t3", "t4", "t5"] {
                    let mut exp: Vec<Vec<String>> = expected_all
                        .iter()
                        .filter(|r| r[1] == tag)
                        .cloned()
                        .collect();
                    exp.sort();
                    let tag_bytes: usize =
                        exp.iter().map(|r| r[0].len() + r[1].len() + r[2].len() + 4).sum();
                    if tag_bytes < 14_000 {
                        let (st, body) =
                            h.sql(bname, &format!("SELECT * FROM notes WHERE tag = '{tag}'"));
                        assert_eq!(st, 200, "final cold SELECT failed: {body}");
                        assert_eq!(parse_select_rows(&body), exp);
                    }
                }
            }
            assert!(flushes_done >= 2 && reboots_done >= 2 && torn_crashes_injected >= 1);
        }
    }

    #[test]
    fn bulk_delete_across_6_pages_and_flush_failure_disk_truth_recovery() {
        let mut h = Harness::new();
        assert_eq!(h.sql("main", "CREATE TABLE big (id INT, body TEXT)").0, 200);
        let blob = "X".repeat(1800);
        // 16 x 1800B rows span 8 distinct 4 KiB slotted pages (> 24 KiB even with RLE)!
        for i in 1..=16 {
            assert_eq!(
                h.sql("main", &format!("INSERT INTO big VALUES ({i}, '{blob}')")).0,
                200
            );
        }
        // Bulk DELETE across ALL 8 pages MUST succeed via compact line-pointer deltas (not 8 PageImages)!
        let (st, body) = h.sql("main", "DELETE FROM big");
        assert_eq!(st, 200, "8-page bulk DELETE failed: {body}");
        assert!(body.contains("DELETE 16"), "got: {body}");
        let (st, rows) = h.sql("main", "SELECT * FROM big");
        assert_eq!(st, 200);
        assert_eq!(rows.lines().count(), 1, "expected 0 rows after DELETE 12: {rows}");

        // FlushWal failure MUST re-recover cleanly from disk (disk has the written WAL block -> converges!).
        h.fail_next_flush = true;
        let (st, body) = h.sql("main", "INSERT INTO big VALUES (99, 'after-flush-fail')");
        assert_eq!(st, 500, "expected 58030 on flush fail: {body}");
        assert!(body.contains("58030"));
        // Subsequent query succeeds cleanly (no wedged actor) and reflects exact disk truth!
        let (st, rows) = h.sql("main", "SELECT * FROM big WHERE id = 99");
        assert_eq!(st, 200, "post-FlushWal-fail select failed: {rows}");
        assert!(rows.contains("99\tafter-flush-fail\n"), "disk-truth recovery missed written block: {rows}");

        // FlushMeta failure MUST ALSO re-recover cleanly from disk (zero S3 key overwrite on retry!).
        // 12 x 1800B inserts + delete + insert span 2 S3 chunks: first chunk (seq 000001) had
        // WriteMeta hit disk before FlushMeta failed, so disk-truth recovery adopts seq 000001
        // and the next FLUSH S3 advances cleanly to seq 000002 without overwriting seq 000001.
        let s3_keys_before: usize = h.s3.len();
        h.fail_next_flush = true;
        let (st, body) = h.sql("main", "FLUSH S3");
        assert_eq!(st, 500, "expected 58030 on FlushMeta fail: {body}");
        assert!(body.contains("58030"));
        assert_eq!(h.s3.len(), s3_keys_before + 1);
        let (st, body) = h.sql("main", "FLUSH S3");
        assert_eq!(st, 200, "post-FlushMeta-fail FLUSH S3 chunk 2 failed: {body}");
        assert!(
            body.contains("-000002.json"),
            "expected seq 000002 without overwriting 000001, got: {body}"
        );
        assert_eq!(h.s3.len(), s3_keys_before + 2);
        let (st, body) = h.sql("main", "FLUSH S3");
        assert_eq!(st, 200, "final FLUSH S3 failed: {body}");
        assert!(body.contains("FLUSH 0"), "expected FLUSH 0, got: {body}");

        // Single-chunk FlushMeta failure -> disk already has new meta -> next FLUSH S3 is immediately FLUSH 0!
        assert_eq!(h.sql("main", "INSERT INTO big VALUES (100, 'tiny')").0, 200);
        let s3_keys_single = h.s3.len();
        h.fail_next_flush = true;
        let (st, body) = h.sql("main", "FLUSH S3");
        assert_eq!(st, 500, "expected 58030 on single-chunk FlushMeta fail: {body}");
        assert!(body.contains("58030"));
        assert_eq!(h.s3.len(), s3_keys_single + 1);
        let (st, body) = h.sql("main", "FLUSH S3");
        assert_eq!(st, 200, "post-single-chunk-FlushMeta-fail FLUSH S3 failed: {body}");
        assert!(
            body.contains("FLUSH 0"),
            "expected FLUSH 0 after single-chunk disk-truth recovery, got: {body}"
        );
        assert_eq!(h.s3.len(), s3_keys_single + 1, "must not overwrite or duplicate S3 layer");
    }

    #[test]
    fn cold_hydration_above_256k_cache_budget_never_thrashes() {
        let mut h = Harness::new();
        assert_eq!(h.sql("main", "CREATE TABLE items (id INT, body TEXT)").0, 200);
        let payload = "P".repeat(1200);
        // Create 18 distinct S3 DeltaLayers totaling > 300 KiB (> MAX_LAYER_CACHE_BYTES = 256 KiB)
        // touching the same table across multiple pages!
        for round in 1..=18u32 {
            let (st, body) = h.sql(
                "main",
                &format!("INSERT INTO items VALUES ({round}, '{payload}')"),
            );
            assert_eq!(st, 200, "round {round} insert failed: {body}");
            let (st, fbody) = h.sql("main", "FLUSH S3");
            assert_eq!(st, 200, "round {round} FLUSH S3 failed: {fbody}");
        }
        assert!(h.s3.len() >= 18);

        // Cold reboot + empty cache -> SELECT & UPDATE must hydrate across ALL >256 KiB layers
        // WITHOUT thrashing or hitting `s3 fetch limit exceeded`, and trim back <= 256 KiB!
        h.reboot();
        let (st, body) = h.sql("main", "SELECT * FROM items WHERE id = 1");
        assert_eq!(st, 200, "cold multi-layer SELECT failed (thrash!): {body}");
        assert!(body.contains(&format!("1\t{payload}\n")));
        assert!(
            h.actor.layer_cache_bytes <= MAX_LAYER_CACHE_BYTES,
            "cache not trimmed after SELECT: {}",
            h.actor.layer_cache_bytes
        );

        assert_eq!(h.sql("main", "EVICT CACHE").0, 200);
        let (st, ubody) = h.sql("main", "UPDATE items SET body = 'updated-cold' WHERE id = 18");
        assert_eq!(st, 200, "cold multi-layer UPDATE failed (thrash!): {ubody}");
        assert!(ubody.contains("UPDATE 1"));
        assert!(h.actor.layer_cache_bytes <= MAX_LAYER_CACHE_BYTES);
    }

    #[test]
    fn wraparound_torn_multiblock_wal_and_at_lsn_time_travel() {
        let mut h = Harness::new();
        assert_eq!(h.sql("main", "CREATE TABLE log (id INT, msg TEXT)").0, 200);
        // Advance wal_seq right up to slot 61 (just before the 62-slot ring wraparound!).
        for i in 1..=60 {
            assert_eq!(h.sql("main", &format!("INSERT INTO log VALUES ({i}, 'm{i}')")).0, 200);
        }
        assert_eq!(h.sql("main", "FLUSH S3").0, 200);

        // Create a multi-page table so a growing UPDATE produces a multi-block WAL entry wrapping
        // across physical ring boundary `slot 61 -> slot 0`!
        assert_eq!(h.sql("main", "CREATE TABLE docs (id INT, body TEXT)").0, 200);
        let lsn_before_growth = h.actor.pageserver.timelines["main"].last_record_lsn;
        let b1500 = "W".repeat(1500);
        for i in 1..=3 {
            assert_eq!(
                h.sql("main", &format!("INSERT INTO docs VALUES ({i}, '{b1500}')")).0,
                200
            );
        }
        // Inject a torn write across the wraparound boundary (chunk 0 writes, chunk 1 fails),
        // then continue writing LIVE without rebooting, AND then reboot and verify!
        h.fail_write_after_n = Some(1);
        let b2500 = "Q".repeat(2500);
        let (st, body) = h.sql("main", &format!("UPDATE docs SET body = '{b2500}' WHERE id = 1"));
        h.fail_write_after_n = None;
        assert_eq!(st, 500, "expected torn write 58030: {body}");
        assert!(body.contains("58030"));

        // Continue writing live after torn-write disk-truth recovery, then cold reboot!
        let (st, body) = h.sql("main", "INSERT INTO docs VALUES (4, 'live-after-wrap-tear')");
        assert_eq!(st, 200, "post-tear live insert failed: {body}");
        h.reboot();
        let (st, rows) = h.sql("main", "SELECT * FROM docs WHERE id = 4");
        assert_eq!(st, 200, "reboot after wrap-tear failed: {rows}");
        assert!(rows.contains("4\tlive-after-wrap-tear\n"));
        // Row 1 MUST still have its pre-tear value `b1500` (atomic rollback of torn multi-block WAL)!
        let (st, rows1) = h.sql("main", "SELECT * FROM docs WHERE id = 1");
        assert_eq!(st, 200);
        assert!(rows1.contains(&format!("1\t{b1500}\n")));

        // Verify `AT LSN` time-travel before `page_count` grew to 2 returns 0 rows cleanly!
        let (st, tt) = h.sql("main", &format!("SELECT * FROM docs AT LSN {lsn_before_growth}"));
        assert_eq!(st, 200, "AT LSN before page_count growth failed: {tt}");
        assert_eq!(tt.lines().count(), 1, "expected 0 rows at creation LSN, got: {tt}");
    }

    /// Strict PG v3 backend wire decoder: verifies exact message lengths, parses `'T'`/`'D'`/`'C'`/`'E'`/`'I'`,
    /// and asserts the final frame is ALWAYS `'Z'` (`ReadyForQuery('I')`).
    fn decode_pg_wire(wire: &[u8]) -> (Vec<String>, Vec<Vec<Option<String>>>, Option<String>, Option<String>) {
        let mut pos = 0usize;
        let mut cols = Vec::new();
        let mut rows = Vec::new();
        let mut cmd_tag = None;
        let mut err_code = None;
        let mut saw_ready = false;
        while pos < wire.len() {
            assert!(!saw_ready, "trailing bytes after ReadyForQuery");
            let tag = wire[pos];
            assert!(pos + 5 <= wire.len(), "truncated PG frame header");
            let mlen = u32::from_be_bytes(wire[pos + 1..pos + 5].try_into().unwrap()) as usize;
            assert!(mlen >= 4 && pos + 1 + mlen <= wire.len(), "invalid PG frame len={mlen}");
            let payload = &wire[pos + 5..pos + 1 + mlen];
            pos += 1 + mlen;
            match tag {
                b'T' => {
                    let ncols = i16::from_be_bytes(payload[0..2].try_into().unwrap()) as usize;
                    let mut p = 2usize;
                    for _ in 0..ncols {
                        let nul = payload[p..].iter().position(|&b| b == 0).unwrap();
                        cols.push(std::str::from_utf8(&payload[p..p + nul]).unwrap().to_string());
                        p += nul + 1 + 18;
                    }
                    assert_eq!(p, payload.len());
                }
                b'D' => {
                    let ncols = i16::from_be_bytes(payload[0..2].try_into().unwrap()) as usize;
                    let mut p = 2usize;
                    let mut row = Vec::with_capacity(ncols);
                    for _ in 0..ncols {
                        let vlen = i32::from_be_bytes(payload[p..p + 4].try_into().unwrap());
                        p += 4;
                        if vlen == -1 {
                            row.push(None);
                        } else {
                            let ul = vlen as usize;
                            row.push(Some(
                                std::str::from_utf8(&payload[p..p + ul]).unwrap().to_string(),
                            ));
                            p += ul;
                        }
                    }
                    assert_eq!(p, payload.len());
                    rows.push(row);
                }
                b'C' => {
                    assert_eq!(payload.last().copied(), Some(0));
                    cmd_tag = Some(
                        std::str::from_utf8(&payload[..payload.len() - 1])
                            .unwrap()
                            .to_string(),
                    );
                }
                b'I' => {
                    assert!(payload.is_empty());
                }
                b'E' => {
                    let mut p = 0usize;
                    while p < payload.len() && payload[p] != 0 {
                        let ftype = payload[p];
                        p += 1;
                        let nul = payload[p..].iter().position(|&b| b == 0).unwrap();
                        if ftype == b'C' {
                            err_code = Some(
                                std::str::from_utf8(&payload[p..p + nul]).unwrap().to_string(),
                            );
                        }
                        p += nul + 1;
                    }
                }
                b'Z' => {
                    assert_eq!(payload, b"I");
                    saw_ready = true;
                }
                other => panic!("unexpected PG wire tag {other:#x}"),
            }
        }
        assert!(saw_ready, "PG wire response missing ReadyForQuery ('Z')");
        (cols, rows, cmd_tag, err_code)
    }

    #[test]
    fn psql_catalog_pg_wire_branch_isolation_and_cold_s3_hydration() {
        let mut h = Harness::new();
        assert_eq!(
            h.sql("main", "CREATE TABLE users (id INT, active BOOL, score BIGINT, name TEXT)").0,
            200
        );
        assert_eq!(h.sql("main", "BRANCH dev").0, 200);
        // Diverge schemas across branches: `notes` only on `main`, `dev_only` only on `dev`!
        assert_eq!(
            h.sql("main", "CREATE TABLE notes (id INT PRIMARY KEY, body TEXT)").0,
            200
        );
        assert_eq!(
            h.sql("dev", "CREATE TABLE dev_only (k INT, payload BYTEA)").0,
            200
        );
        assert_eq!(
            h.sql("main", "INSERT INTO public.notes VALUES (1, 'pg_catalog.pg_class')").0,
            200
        );

        // Verify `SELECT * FROM public.notes WHERE body = 'pg_catalog.pg_class'` is NOT hijacked!
        let (cols, rows, tag, err) = decode_pg_wire(&h.pg_query(
            "main",
            "SELECT * FROM public.notes WHERE body = 'pg_catalog.pg_class'",
        ));
        assert!(err.is_none());
        assert_eq!(cols, vec!["id", "body"]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][1].as_deref(), Some("pg_catalog.pg_class"));
        assert_eq!(tag.as_deref(), Some("SELECT 1"));

        // Flush `main` to S3 and simulate a FULL COLD REBOOT (empty RAM cache)!
        assert_eq!(h.sql("main", "FLUSH S3").0, 200);
        h.reboot();

        // Immediately run verbatim psql `\d` BEFORE any SELECT -> must auto-hydrate CATALOG_PAGE from S3!
        let q_d = r#"SELECT n.nspname as "Schema",
  c.relname as "Name",
  CASE c.relkind WHEN 'r' THEN 'table' END as "Type",
  pg_catalog.pg_get_userbyid(c.relowner) as "Owner"
FROM pg_catalog.pg_class c
     LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r','p','v','m','S','f','')
  AND n.nspname <> 'pg_catalog'
  AND pg_catalog.pg_table_is_visible(c.oid)
ORDER BY 1,2;"#;
        let (cols, rows, tag, err) = decode_pg_wire(&h.pg_query("main", q_d));
        assert!(err.is_none(), "cold \\d failed: {err:?}");
        assert_eq!(cols, vec!["Schema", "Name", "Type", "Owner"]);
        assert_eq!(tag.as_deref(), Some("SELECT 2"));
        assert_eq!(rows[0][1].as_deref(), Some("notes"));
        assert_eq!(rows[1][1].as_deref(), Some("users"));
        assert!(h.actor.s3_gets >= 1, "cold \\d must hydrate CATALOG_PAGE from S3");

        // Per-branch catalog isolation: `\d` on `dev` sees `dev_only` & `users` (NOT `notes`)!
        let (_, dev_rows, _, err) = decode_pg_wire(&h.pg_query("dev", q_d));
        assert!(err.is_none());
        let dev_names: Vec<&str> = dev_rows.iter().map(|r| r[1].as_deref().unwrap()).collect();
        assert_eq!(dev_names, vec!["dev_only", "users"]);

        // Full `\d notes` 3-step lookup over PG wire (with real SQL NULL `-1` in `adsrc`/`attcollation`)!
        let q_find = r#"SELECT c.oid, n.nspname, c.relname FROM pg_catalog.pg_class c
LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE c.relname OPERATOR(pg_catalog.~) '^(notes)$' COLLATE pg_catalog.default
  AND pg_catalog.pg_table_is_visible(c.oid) ORDER BY 2, 3;"#;
        let (_, find_rows, _, err) = decode_pg_wire(&h.pg_query("main", q_find));
        assert!(err.is_none() && find_rows.len() == 1);
        let notes_oid = find_rows[0][0].as_deref().unwrap();

        let q_attrs = format!(
            r#"SELECT a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod),
  (SELECT pg_catalog.pg_get_expr(d.adbin, d.adrelid, true) FROM pg_catalog.pg_attrdef d WHERE d.adrelid = a.attrelid AND d.adnum = a.attnum AND a.atthasdef),
  a.attnotnull,
  (SELECT c.collname FROM pg_catalog.pg_collation c, pg_catalog.pg_type t WHERE c.oid = a.attcollation AND t.oid = a.atttypid AND a.attcollation <> t.typcollation) AS attcollation,
  a.attidentity, a.attgenerated
FROM pg_catalog.pg_attribute a WHERE a.attrelid = '{notes_oid}' AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum;"#
        );
        let (_, attr_rows, _, err) = decode_pg_wire(&h.pg_query("main", &q_attrs));
        assert!(err.is_none() && attr_rows.len() == 2);
        assert_eq!(attr_rows[0][0].as_deref(), Some("id"));
        assert_eq!(attr_rows[0][1].as_deref(), Some("integer"));
        assert_eq!(attr_rows[0][2], None); // real PG v3 SQL NULL (-1)
        assert_eq!(attr_rows[1][0].as_deref(), Some("body"));
        assert_eq!(attr_rows[1][1].as_deref(), Some("text"));

        // Session helpers (`SELECT current_database()`, `SHOW ...`, allowlisted `SET ...`, `\l` branch privacy!)
        let (_, db_rows, _, err) = decode_pg_wire(&h.pg_query("dev", "SELECT current_database();"));
        assert!(err.is_none() && db_rows[0][0].as_deref() == Some("dev"));
        let (_, _, _, err) = decode_pg_wire(&h.pg_query("nonexistent", "SELECT current_database();"));
        assert_eq!(err.as_deref(), Some("3D000"));
        let (_, _, _, err) = decode_pg_wire(&h.pg_query("nonexistent", q_d));
        assert_eq!(err.as_deref(), Some("3D000"));

        let (_, ver_rows, _, err) = decode_pg_wire(&h.pg_query("main", "SHOW server_version;"));
        assert!(err.is_none() && ver_rows[0][0].as_deref() == Some("16.0-alakir-mini-neon"));
        let (_, _, set_tag, err) = decode_pg_wire(&h.pg_query("main", "SET client_encoding = 'UTF8';"));
        assert!(err.is_none() && set_tag.as_deref() == Some("SET"));
        let (_, _, set_app_tag, err) = decode_pg_wire(&h.pg_query("main", "SET application_name = 'a;b';"));
        assert!(err.is_none() && set_app_tag.as_deref() == Some("SET"));
        // Security/encoding-mutating `SET` MUST fail closed with `0A000`!
        for bad_set in [
            "SET default_transaction_read_only = on;",
            "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY;",
            "SET client_encoding = 'LATIN1';",
            "SET search_path = other;",
            "SET ROLE admin;",
        ] {
            let (_, _, _, err) = decode_pg_wire(&h.pg_query("main", bad_set));
            assert_eq!(err.as_deref(), Some("0A000"), "bad SET must fail closed: {bad_set}");
        }

        // Branch privacy: unprivileged `:5432` `\l` sees ONLY its connected branch (`main`),
        // whereas mTLS-privileged `/admin/pg/sql` `\l` sees ALL branches (`dev` + `main`)!
        let q_l = "SELECT d.datname as \"Name\", pg_catalog.pg_encoding_to_char(d.encoding) as \"Encoding\" FROM pg_catalog.pg_database d ORDER BY 1;";
        let (_, l_rows, _, err) = decode_pg_wire(&h.pg_query("main", q_l));
        assert!(err.is_none());
        let l_names: Vec<&str> = l_rows.iter().map(|r| r[0].as_deref().unwrap()).collect();
        assert_eq!(l_names, vec!["main"]);
        let (st, admin_l) = h.sql("main", q_l);
        assert_eq!(st, 200);
        assert!(admin_l.contains("dev\t") && admin_l.contains("main\t"), "admin \\l missing branches: {admin_l}");

        // Cold S3 fetch failure on `\d` (missing S3 object) -> clean `58030` error with `'Z'` (zero hang)!
        h.s3.clear();
        assert_eq!(h.sql("main", "EVICT CACHE").0, 200);
        let (_, _, _, err) = decode_pg_wire(&h.pg_query("main", q_d));
        assert_eq!(err.as_deref(), Some("58030"));
    }

    #[test]
    fn fuzz_pg_wire_catalog_always_emits_valid_ready_for_query() {
        let mut h = Harness::new();
        assert_eq!(h.sql("main", "CREATE TABLE t1 (id INT, body TEXT)").0, 200);
        let pieces = [
            "SELECT ",
            "* FROM ",
            "SHOW ",
            "SET ",
            "c.oid, n.nspname, c.relname ",
            "c.relchecks, c.relkind ",
            "a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod) ",
            "FROM pg_catalog.pg_class c ",
            "FROM pg_catalog.pg_attribute a ",
            "FROM pg_catalog.pg_namespace n ",
            "FROM pg_catalog.pg_database d ",
            "FROM pg_catalog.pg_roles r ",
            "FROM pg_catalog.pg_type t ",
            "FROM pg_catalog.pg_extension e ",
            "FROM information_schema.tables ",
            "FROM information_schema.columns ",
            "WHERE c.oid = '16385' ",
            "WHERE c.relname ~ '^(t.*)$' ",
            "WHERE c.relname OPERATOR(pg_catalog.~) E'^(a\\.b)$' ",
            "WHERE NOT relname = 't1' ",
            "WHERE table_name LIKE 't%' ",
            "/* pg_catalog.pg_class */ ",
            "-- comment\n",
            "server_version",
            "unknown_param",
            "client_encoding = 'UTF8'",
            "default_transaction_read_only = on",
            "; FENCE 999",
            "''''",
            "'unterminated",
            "   ",
        ];
        let mut seed = 0xDEAD_BEEF_16D0u64;
        let mut next = || -> usize {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as usize
        };
        for _ in 0..1_000 {
            let n = 1 + (next() % 6);
            let mut q = String::new();
            for _ in 0..n {
                q.push_str(pieces[next() % pieces.len()]);
            }
            let wire = h.pg_query("main", &q);
            // Must ALWAYS decode as valid PG v3 frames terminating with ReadyForQuery('I')!
            let _ = decode_pg_wire(&wire);
        }
        // Privileged smuggling attempts over `:5432` MUST all fail closed!
        for (smuggle, expected_code) in [
            ("FENCE 999", "42501"),
            ("WITH FENCE 99 FENCE 99", "42501"),
            ("SET application_name = 'x'; FENCE 99", "42601"),
            ("SELECT * FROM pg_catalog.pg_class; BRANCH evil", "42601"),
        ] {
            let (_, _, _, err) = decode_pg_wire(&h.pg_query("main", smuggle));
            assert_eq!(err.as_deref(), Some(expected_code), "smuggle {smuggle:?} got {err:?}");
        }

        // Verify `reply_rows_opt` `54000 result too large` overflow STILL emits valid `'Z'` ReadyForQuery!
        let cols_16: String = (0..16)
            .map(|i| format!("c{i:02}_abcdef TEXT"))
            .collect::<Vec<_>>()
            .join(", ");
        for t in 0..15 {
            assert_eq!(
                h.sql("main", &format!("CREATE TABLE wide_{t:02} ({cols_16})")).0,
                200
            );
        }
        let wire_ovf = h.pg_query("main", "SELECT * FROM information_schema.columns");
        let (_, _, _, err_ovf) = decode_pg_wire(&wire_ovf);
        assert_eq!(err_ovf.as_deref(), Some("54000"), "expected 54000 overflow on giant catalog result");
    }

    #[test]
    fn user_db_query_row_scope_and_do_state_cas_reboot_persistence() {
        let mut h = Harness::new();
        let run_user_db = |h: &mut Harness,
                           tl: &str,
                           sql: &str,
                           max_rows: u32,
                           scol: &str,
                           sval: &str|
         -> (u16, String) {
            let rid = h.next_req;
            h.next_req += 1;
            let mut in_buf = vec![0u8; MAX_ACTOR_IO_LEN];
            let mut out = vec![0u8; MAX_ACTOR_IO_LEN];
            let n = alakir_os_abi::encode_user_db_query_input(
                &mut in_buf,
                rid,
                tl.as_bytes(),
                sql.as_bytes(),
                max_rows,
                scol.as_bytes(),
                sval.as_bytes(),
            )
            .expect("encode user_db_query");
            let init_n = h.actor.step(alakir_os_abi::decode_input(&in_buf[..n]).unwrap(), &mut out);
            let (st, raw) = h.drive_until_reply(rid, init_n, &mut out);
            (st, String::from_utf8_lossy(&raw).into_owned())
        };
        let run_do_op = |h: &mut Harness, op: u8, key: &str, ver: u64, state: &[u8]| -> (u16, Vec<u8>) {
            let rid = h.next_req;
            h.next_req += 1;
            let mut in_buf = vec![0u8; MAX_ACTOR_IO_LEN];
            let mut out = vec![0u8; MAX_ACTOR_IO_LEN];
            let n = alakir_os_abi::encode_do_state_op_input(
                &mut in_buf,
                rid,
                op,
                key.as_bytes(),
                ver,
                state,
            )
            .expect("encode do_state_op");
            let init_n = h.actor.step(alakir_os_abi::decode_input(&in_buf[..n]).unwrap(), &mut out);
            h.drive_until_reply(rid, init_n, &mut out)
        };

        // 1. System `:5432` table `users` on `main` is strictly isolated from `u/katari/main/main`!
        assert_eq!(h.sql("main", "CREATE TABLE users (id INT, name TEXT)").0, 200);
        assert_eq!(h.sql("main", "INSERT INTO users VALUES (1, 'sys-only')").0, 200);
        assert_eq!(run_user_db(&mut h, "u/katari/main/main", "SELECT id FROM users", 10, "", "").0, 404);

        // 2. Per-app DDL (`IF NOT EXISTS`), explicit-column INSERT, SELECT cols + WHERE AND + ORDER BY + LIMIT!
        let (st, body) = run_user_db(
            &mut h,
            "u/katari/main/main",
            "CREATE TABLE IF NOT EXISTS events (id INT PRIMARY KEY, acct_id TEXT NOT NULL, amount INT, note TEXT)",
            100,
            "",
            "",
        );
        assert_eq!(st, 200, "{body}");
        assert_eq!(
            run_user_db(
                &mut h,
                "u/katari/main/main",
                "CREATE TABLE IF NOT EXISTS events (id INT, acct_id TEXT, amount INT, note TEXT)",
                100,
                "",
                "",
            )
            .0,
            200
        );
        assert_eq!(
            run_user_db(
                &mut h,
                "u/katari/main/main",
                "INSERT INTO events (id, acct_id, amount, note) VALUES (1, 'acct/1', 10, 'first')",
                100,
                "acct_id",
                "acct/1",
            )
            .0,
            200
        );
        assert_eq!(
            run_user_db(
                &mut h,
                "u/katari/main/main",
                "INSERT INTO events (id, acct_id, amount, note) VALUES (2, 'acct/1', 30, 'second')",
                100,
                "acct_id",
                "acct/1",
            )
            .0,
            200
        );
        assert_eq!(
            run_user_db(
                &mut h,
                "u/katari/main/main",
                "INSERT INTO events (id, acct_id, amount, note) VALUES (3, 'acct/2', 99, 'other')",
                100,
                "acct_id",
                "acct/2",
            )
            .0,
            200
        );
        // Row-scope violation on INSERT (acct/1 trying to insert acct/2) MUST fail closed (403)!
        assert_eq!(
            run_user_db(
                &mut h,
                "u/katari/main/main",
                "INSERT INTO events (id, acct_id, amount, note) VALUES (4, 'acct/2', 5, 'spoof')",
                100,
                "acct_id",
                "acct/1",
            )
            .0,
            403
        );
        // Scoped SELECT with projection + ORDER BY DESC + LIMIT 1 + max_rows!
        let (st, js) = run_user_db(
            &mut h,
            "u/katari/main/main",
            "SELECT id, amount FROM events ORDER BY amount DESC LIMIT 1",
            10,
            "acct_id",
            "acct/1",
        );
        assert_eq!(st, 200);
        assert_eq!(js, r#"{"cols":["id","amount"],"rows":[["2","30"]]}"#);
        // Scoped UPDATE multi-SET cannot mutate scope column or other accounts' rows!
        assert_eq!(
            run_user_db(
                &mut h,
                "u/katari/main/main",
                "UPDATE events SET acct_id = 'acct/2' WHERE id = 1",
                10,
                "acct_id",
                "acct/1",
            )
            .0,
            403
        );
        let (st, js) = run_user_db(
            &mut h,
            "u/katari/main/main",
            "UPDATE events SET amount = 50, note = 'bumped' WHERE id = 1",
            10,
            "acct_id",
            "acct/1",
        );
        assert_eq!(st, 200);
        assert_eq!(js, r#"{"tag":"UPDATE 1","affected":1}"#);
        // Scoped DELETE for acct/1 MUST NOT delete acct/2!
        let (st, js) = run_user_db(
            &mut h,
            "u/katari/main/main",
            "DELETE FROM events WHERE id = 3",
            10,
            "acct_id",
            "acct/1",
        );
        assert_eq!(st, 200);
        assert_eq!(js, r#"{"tag":"DELETE 0","affected":0}"#);

        // 3. Durable Object state GET / CAS PUT / conflict 409 / binary roundtrip!
        let (st, raw) = run_do_op(&mut h, DO_STATE_OP_GET, "multi:billing:acct/1", 0, b"");
        assert_eq!(st, 200);
        assert_eq!(raw, vec![0u8; 9]); // not found

        // Wrong expected_ver=1 on non-existent DO MUST fail with 409 CAS conflict!
        assert_eq!(run_do_op(&mut h, DO_STATE_OP_PUT, "multi:billing:acct/1", 1, b"\x00\xFFhi").0, 409);
        let (st, raw) = run_do_op(&mut h, DO_STATE_OP_PUT, "multi:billing:acct/1", 0, b"\x00\xFFhi");
        assert_eq!(st, 200);
        assert_eq!(u64::from_le_bytes(raw.try_into().unwrap()), 1);
        // Stale ver=0 MUST fail with 409 CAS conflict!
        assert_eq!(run_do_op(&mut h, DO_STATE_OP_PUT, "multi:billing:acct/1", 0, b"stale").0, 409);
        let (st, raw) = run_do_op(&mut h, DO_STATE_OP_PUT, "multi:billing:acct/1", 1, b"bal=40");
        assert_eq!(st, 200);
        assert_eq!(u64::from_le_bytes(raw.try_into().unwrap()), 2);

        // 4. Cold reboot recovery MUST preserve BOTH `u/katari/main/main` AND `_do` state!
        h.reboot();
        let (st, js) = run_user_db(
            &mut h,
            "u/katari/main/main",
            "SELECT id, amount, note FROM events WHERE id = 1 AND note = 'bumped'",
            10,
            "acct_id",
            "acct/1",
        );
        assert_eq!(st, 200);
        assert_eq!(js, r#"{"cols":["id","amount","note"],"rows":[["1","50","bumped"]]}"#);
        let (st, raw) = run_do_op(&mut h, DO_STATE_OP_GET, "multi:billing:acct/1", 0, b"");
        assert_eq!(st, 200);
        assert_eq!(raw[0], 1);
        assert_eq!(u64::from_le_bytes(raw[1..9].try_into().unwrap()), 2);
        assert_eq!(&raw[9..], b"bal=40");

        // 5. Dual-review C1 + C2 + M3 + M4 regressions:
        // (a) UTF-8 char-boundary safety on CREATE TABLE (no panic!)
        assert!(parse_sql("CREATE TABLE aaaaaaaaaaaaaé (id INT)").is_err());
        // (b) Strict base64 validation (reject mid-stream `=` and non-zero pad bits)
        assert!(b64_decode("AA==AA==").is_none());
        assert!(b64_decode("AB==").is_none());
        assert_eq!(b64_decode("AA=="), Some(vec![0u8]));
        // (c) `values_json` column name + newline SQL + reject arithmetic expression `qty + 1`!
        assert_eq!(
            run_user_db(
                &mut h,
                "u/katari/main/main",
                "CREATE TABLE IF NOT EXISTS kv (\n\tid INT,\n\tvalues_json TEXT\n)",
                10,
                "",
                "",
            )
            .0,
            200
        );
        assert_eq!(
            run_user_db(
                &mut h,
                "u/katari/main/main",
                "INSERT INTO kv (id, values_json) VALUES (2, 'two')",
                10,
                "",
                "",
            )
            .0,
            200
        );
        assert_eq!(
            run_user_db(
                &mut h,
                "u/katari/main/main",
                "INSERT INTO kv (id, values_json) VALUES (10, 'ten')",
                10,
                "",
                "",
            )
            .0,
            200
        );
        assert_eq!(
            run_user_db(
                &mut h,
                "u/katari/main/main",
                "INSERT INTO kv (id, values_json) VALUES ('1a', 'str')",
                10,
                "",
                "",
            )
            .0,
            200
        );
        // Non-transitive numeric/string ORDER BY MUST sort cleanly without panicking!
        let (st, js) = run_user_db(
            &mut h,
            "u/katari/main/main",
            "SELECT id FROM kv ORDER BY id ASC",
            10,
            "",
            "",
        );
        assert_eq!(st, 200);
        assert_eq!(js, r#"{"cols":["id"],"rows":[["2"],["10"],["1a"]]}"#);
        // Expression `id = id + 1` MUST fail with 400 (42601), NEVER silently write literal `"id + 1"`!
        assert_eq!(
            run_user_db(
                &mut h,
                "u/katari/main/main",
                "UPDATE kv SET id = id + 1 WHERE id = 2",
                10,
                "",
                "",
            )
            .0,
            400
        );
        // (d) C1: > 70 DO writes exceed WAL_SLOTS=62 -> automatic S3 DeltaLayer flush keeps going
        //     without bricking, and cold reboot + cold S3 hydration recovers the latest version!
        let mut ver = 2u64;
        for step in 0..70u64 {
            let val = format!("bal={}", 50 + step);
            let (st, raw) = run_do_op(&mut h, DO_STATE_OP_PUT, "multi:billing:acct/1", ver, val.as_bytes());
            assert_eq!(st, 200, "auto-flush DO put #{step} failed");
            ver = u64::from_le_bytes(raw.try_into().unwrap());
        }
        assert_eq!(ver, 72);
        assert!(h.actor.s3_puts >= 1, "expected automatic S3 flush past 62 WAL slots");
        h.reboot();
        let (st, raw) = run_do_op(&mut h, DO_STATE_OP_GET, "multi:billing:acct/1", 0, b"");
        assert_eq!(st, 200);
        assert_eq!(raw[0], 1);
        assert_eq!(u64::from_le_bytes(raw[1..9].try_into().unwrap()), 72);
        assert_eq!(&raw[9..], b"bal=119");
    }

    #[test]
    fn auto_compaction_sustains_past_meta_layer_cap_and_cold_reboot() {
        let mut h = Harness::new();
        assert_eq!(h.sql("main", "CREATE TABLE items (id INT, body TEXT)").0, 200);
        // Force 95 explicit S3 flushes on a root timeline (> ~81-layer 4 KiB MetaSnapshot cap!)
        // to prove automatic DeltaLayer compaction collapses layers cleanly with zero data loss!
        for round in 1..=95u32 {
            let (st, b) = h.sql(
                "main",
                &format!("INSERT INTO items VALUES ({round}, 'row-{round}')"),
            );
            assert_eq!(st, 200, "insert #{round} failed: {b}");
            let (st, fb) = h.sql("main", "FLUSH S3");
            assert_eq!(st, 200, "flush #{round} failed: {fb}");
        }
        let layers_after = h.actor.pageserver.timelines["main"].delta_layers.len();
        assert!(
            layers_after < 50,
            "expected compaction to keep delta_layers well below 50, got {layers_after}"
        );
        // Cold reboot + empty cache must hydrate every single row 1..=95 accurately!
        h.reboot();
        let (st, rows) = h.sql("main", "SELECT id, body FROM items ORDER BY id ASC");
        assert_eq!(st, 200, "post-reboot select failed: {rows}");
        let parsed: Vec<Vec<&str>> = rows
            .lines()
            .skip(1)
            .map(|l| l.split('\t').collect())
            .collect();
        assert_eq!(parsed.len(), 95, "expected all 95 rows after compaction + reboot");
        assert_eq!(parsed[0], vec!["1", "row-1"]);
        assert_eq!(parsed[94], vec!["95", "row-95"]);
        // C3: Historical AT LSN strictly below `gc_cutoff_lsn` MUST fail closed (never return 0 rows)!
        let gc_cut = h.actor.pageserver.timelines["main"].gc_cutoff_lsn;
        assert!(gc_cut > 1, "expected gc_cutoff_lsn persisted across reboot, got {gc_cut}");
        let (st_old, body_old) = h.sql("main", "SELECT id FROM items AT LSN 2");
        assert_ne!(st_old, 200, "AT LSN below gc_cutoff_lsn must fail closed, got: {body_old}");
        // C4: Post-reboot cold-cache writes + flushes MUST still hydrate & compact cleanly!
        assert_eq!(h.sql("main", "EVICT CACHE").0, 200);
        for round in 96..=170u32 {
            let (st, b) = h.sql(
                "main",
                &format!("INSERT INTO items VALUES ({round}, 'cold-{round}')"),
            );
            assert_eq!(st, 200, "post-reboot cold insert #{round} failed: {b}");
            let (st, fb) = h.sql("main", "FLUSH S3");
            assert_eq!(st, 200, "post-reboot cold flush #{round} failed: {fb}");
        }
        // Neon #6: OP_RLE_IMAGE amplification bomb (>512 KiB decoded in <24 KiB wire) MUST be rejected!
        let mut bomb = Vec::new();
        bomb.extend_from_slice(b"NEONDL01");
        bomb.extend_from_slice(&(4u16).to_le_bytes());
        bomb.extend_from_slice(b"main");
        bomb.extend_from_slice(&1u64.to_le_bytes());
        bomb.extend_from_slice(&200u64.to_le_bytes());
        bomb.extend_from_slice(&1u16.to_le_bytes()); // 1 page
        bomb.extend_from_slice(&1u32.to_le_bytes());
        bomb.extend_from_slice(&0u32.to_le_bytes());
        bomb.extend_from_slice(&200u16.to_le_bytes()); // 200 * 4 KiB = 800 KiB > 512 KiB cap!
        for lsn in 1..=200u64 {
            bomb.extend_from_slice(&lsn.to_le_bytes());
            bomb.push(4); // OP_RLE_IMAGE
            bomb.extend_from_slice(&2u16.to_le_bytes()); // 2 bytes: count = 0
            bomb.extend_from_slice(&0u16.to_le_bytes());
        }
        bomb.extend_from_slice(&0u16.to_le_bytes()); // 0 rel_truncations
        let crc = alakir_os_abi::crc32c(&bomb);
        bomb.extend_from_slice(&crc.to_le_bytes());
        assert!(
            decode_s3_delta_layer("delta/main/bomb.json", &bomb).is_none(),
            "RLE amplification bomb must fail closed"
        );
    }

    #[test]
    fn dynamic_wal_sizing_and_reboot_persistence() {
        let mut h = Harness::new();
        // Simulate a 64 MiB VirtIO-Blk disk (16,384 4 KiB blocks) -> recommends 254 WAL slots (1 MiB ring).
        let big_blocks = 16_384u64;
        h.disk.resize(big_blocks as usize, [0u8; BLOCK_SIZE]);
        h.deliver_disk_cfg(big_blocks);

        assert_eq!(
            h.sql("main", "CREATE TABLE bigwal (id INT PRIMARY KEY, body TEXT)").0,
            200
        );
        assert_eq!(h.actor.wal_slot_count, 254);
        assert!(h.actor.meta_seq >= 1, "initial NEONMT04 must be stamped on first WAL write");

        // Write 110 rows WITHOUT flushing to S3 (> old 62-slot WAL limit!) — must succeed cleanly!
        for i in 1..=110u32 {
            let (st, b) = h.sql("main", &format!("INSERT INTO bigwal VALUES ({i}, 'wal-{i}')"));
            assert_eq!(st, 200, "dynamic WAL insert #{i} failed: {b}");
        }

        // Shrinking disk even BEFORE the first FLUSH S3 MUST fail closed (initial NEONMT04 stamped wal_slots=254)!
        h.actor = MiniNeonActor::new();
        h.deliver_disk_cfg(TOTAL_LBAS);
        let (st_pre_flush_shrunk, err_pre_flush_shrunk) = h.sql("main", "SELECT id FROM bigwal");
        assert_ne!(
            st_pre_flush_shrunk, 200,
            "shrunk disk before first FLUSH S3 must fail closed, got: {err_pre_flush_shrunk}"
        );

        // Reboot against the full 64 MiB disk -> all 110 rows survive!
        h.actor = MiniNeonActor::new();
        h.deliver_disk_cfg(big_blocks);
        let (st, rows) = h.sql("main", "SELECT id, body FROM bigwal ORDER BY id ASC");
        assert_eq!(st, 200, "post-reboot select failed: {rows}");
        assert_eq!(h.actor.wal_slot_count, 254);
        assert_eq!(rows.lines().count(), 111); // header + 110 rows

        // Persist a NEONMT04 superblock via FLUSH S3, then shrink disk to 64 blocks -> must fail closed!
        assert_eq!(h.sql("main", "FLUSH S3").0, 200);
        h.actor = MiniNeonActor::new();
        h.deliver_disk_cfg(TOTAL_LBAS);
        let (st_shrunk, err_shrunk) = h.sql("main", "SELECT id FROM bigwal");
        assert_ne!(st_shrunk, 200, "shrunk disk must fail closed, got: {err_shrunk}");
    }
}
