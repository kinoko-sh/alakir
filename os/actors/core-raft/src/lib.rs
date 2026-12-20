#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]

//! Resident `core-raft` WebAssembly actor for AlakirOS (`wasm32-unknown-unknown`, zero host imports).
//!
//! Runs the real, unmodified `alakir_core::raft::RaftNode` + `alakir_core::state::ClusterState`
//! (Chubby leases with strictly monotonic fencing tokens & CAS-KV) inside Ring-3 Wasm, persisting
//! HardState (A/B CRC32C superblocks), Snapshot (A/B CRC32C superblocks), and a 60-slot ring WAL
//! to raw 4 KiB VirtIO-Blk blocks.

mod rpc;
mod wal;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;

use alakir_core::raft::{
    HardState, LogEntry, LogPayload, MembershipConfig, PersistEffect, RaftConfig, RaftEffect,
    RaftEvent, RaftMsg, RaftNode, RaftRole, Snapshot,
};
use alakir_core::state::{ClusterState, Command, CommandOutcome};
use alakir_core::types::NodeId;
use alakir_os_abi::{
    ActorInput, BLOCK_SIZE, CmdBatchWriter, EGRESS_TARGET_S3, FmtBuf, MAX_ACTOR_IO_LEN,
    MAX_EGRESS_BODY_LEN, MAX_HTTP_BODY_LEN, is_valid_app_name,
};
use rpc::PeerWireMsg;
use wal::{AppFloorEntry, RaftCmd};

const MAX_QUEUED_REQS: usize = 16;
const MAX_UNCOMMITTED_ENTRIES: u64 = 16;
const MAX_PENDING_SENDS: usize = 32;
const MAX_PENDING_REPLIES: usize = 64;
const RAFT_HTTP_REPLY_CAP: usize = 768;
const MAX_REPLY_BATCH_BODY: usize = MAX_ACTOR_IO_LEN - 64;
const MAX_CONCURRENT_EGRESS: usize = 4;
// Compile-time guarantee that the worst-case `GET /_internal/app-floors` list (every app slot
// populated with a max-length 32-byte name) fits inside a single `:9000` `MSG_FLOOR_RESP` frame.
const _: () = assert!(
    2 + wal::MAX_APP_FLOORS * (1 + alakir_os_abi::MAX_DEPLOY_APP_NAME_LEN + wal::APP_FLOOR_WIRE_LEN)
        <= alakir_os_abi::MAX_PEER_MSG_LEN - 13
);
const RAFT_TICK_MIN_INTERVAL_MS: u64 = 50;
const RECOVER_RETRY_DELAY_MS: u64 = 50;
const REQ_INTERNAL_TIMEOUT_MS: u64 = 2_500;
const COMPACT_INTERVAL: u64 = 24;

#[derive(Clone, Copy, PartialEq, Eq)]
enum IoOp {
    FlushBeforeRecover,
    ReadHardA,
    ReadHardB,
    ReadSnapA,
    ReadSnapB,
    ScanSlot { slot: u64 },
    ScrubWrite,
    ScrubFlush,
    Write,
    Flush { snap_idx: u64 },
}

struct RecoverState {
    hard_a: Option<(u64, HardState)>,
    hard_b: Option<(u64, HardState)>,
    hard_state: HardState,
    snap_a: Option<(u64, Snapshot<Vec<u8>>)>,
    snap_b: Option<(u64, Snapshot<Vec<u8>>)>,
    snapshot: Option<(u64, Snapshot<Vec<u8>>)>,
    found_entries: BTreeMap<u64, (u64, LogEntry<RaftCmd>)>,
    final_entries: Vec<LogEntry<RaftCmd>>,
    scrub_lbas: VecDeque<u64>,
}

enum BootPhase {
    Uninitialized,
    Recovering(Box<RecoverState>),
    Running,
}

enum PendingDiskIo {
    Write {
        lba: u64,
        block: Box<[u8; BLOCK_SIZE]>,
    },
    /// Ordered flush barrier; `snap_idx > 0` advances `durable_snapshot_index` ONLY when
    /// this exact flush barrier completes via `BlockFlushDone`.
    Flush {
        snap_idx: u64,
    },
}

#[derive(Clone, Copy)]
enum ReplyDest {
    Http(u64),
    Peer { to: u64, corr_id: u64 },
}

enum ProposalKind {
    KvCas { key: String },
    KvDelete,
    AcquireLease,
    RenewLease,
    ReleaseLease,
    SetAppFloor { app: String },
}

struct PendingProposal {
    dest: ReplyDest,
    term: u64,
    deadline_ms: u64,
    kind: ProposalKind,
}

#[allow(clippy::enum_variant_names)]
enum ReadKind {
    KvGet { key: String },
    LeaseGet { name: String },
    AppFloorGet { app: String },
    AppFloorList,
}

struct PendingRead {
    dest: ReplyDest,
    deadline_ms: u64,
    kind: ReadKind,
}

struct PendingFloorForward {
    req_id: u64,
    leader: u64,
    deadline_ms: u64,
}

struct PendingEgress {
    req_id: u64,
    deadline_ms: u64,
}

struct QueuedHttpReq {
    req_id: u64,
    deadline_ms: u64,
    method: String,
    path: String,
    body: Vec<u8>,
}

struct PendingReply {
    req_id: u64,
    status: u16,
    body: Vec<u8>,
}

struct CoreRaftActor {
    node_id: Option<NodeId>,
    cluster_size: u8,
    phase: BootPhase,
    raft: Option<RaftNode<RaftCmd, Vec<u8>>>,
    state: ClusterState,
    app_floors: BTreeMap<String, AppFloorEntry>,
    hard_state_seq: u64,
    snapshot_seq: u64,
    durable_snapshot_index: u64,
    /// Snapshot index strictly preceded by an explicit `PendingDiskIo::Flush { snap_idx }` barrier.
    barrier_snapshot_index: u64,
    max_wal_index: u64,
    last_applied: u64,
    /// Deterministic max timestamp of all committed commands/snapshots applied up to `last_applied`.
    committed_clock_ms: u64,
    clock_offset_ms: u64,
    raw_uptime_ms: u64,
    now_ms: u64,
    leader_since_raw_ms: u64,
    /// Leases `(name, fence_token)` granted or renewed during our own current leadership term.
    owned_leases: BTreeSet<(String, u64)>,
    last_raft_tick_ms: u64,
    recover_retry_after_ms: u64,
    next_io_id: u64,
    next_read_id: u64,
    next_floor_corr_id: u64,
    io_inflight: Option<(u64, IoOp)>,
    pending_disk_io: VecDeque<PendingDiskIo>,
    needs_flush: bool,
    pending_sends: VecDeque<(u64, Vec<u8>)>,
    pending_snapshot_apply: Option<Snapshot<Vec<u8>>>,
    pending_apply: Vec<LogEntry<RaftCmd>>,
    pending_proposals: BTreeMap<u64, PendingProposal>,
    pending_reads: BTreeMap<u64, PendingRead>,
    pending_floor_forwards: BTreeMap<u64, PendingFloorForward>,
    pending_egress: BTreeMap<u64, PendingEgress>,
    ready_reads: Vec<(u64, u64)>, // (read_id, read_index)
    queued_reqs: VecDeque<QueuedHttpReq>,
    pending_replies: VecDeque<PendingReply>,
}

impl CoreRaftActor {
    fn new() -> Self {
        Self {
            node_id: None,
            cluster_size: 0,
            phase: BootPhase::Uninitialized,
            raft: None,
            state: ClusterState::new(),
            app_floors: BTreeMap::new(),
            hard_state_seq: 0,
            snapshot_seq: 0,
            durable_snapshot_index: 0,
            barrier_snapshot_index: 0,
            max_wal_index: 0,
            last_applied: 0,
            committed_clock_ms: 0,
            clock_offset_ms: 0,
            raw_uptime_ms: 0,
            now_ms: 0,
            leader_since_raw_ms: 0,
            owned_leases: BTreeSet::new(),
            last_raft_tick_ms: 0,
            recover_retry_after_ms: 0,
            next_io_id: 1,
            next_read_id: 1,
            next_floor_corr_id: 1,
            io_inflight: None,
            pending_disk_io: VecDeque::new(),
            needs_flush: false,
            pending_sends: VecDeque::new(),
            pending_snapshot_apply: None,
            pending_apply: Vec::new(),
            pending_proposals: BTreeMap::new(),
            pending_reads: BTreeMap::new(),
            pending_floor_forwards: BTreeMap::new(),
            pending_egress: BTreeMap::new(),
            ready_reads: Vec::new(),
            queued_reqs: VecDeque::new(),
            pending_replies: VecDeque::new(),
        }
    }

    fn alloc_io_id(&mut self) -> u64 {
        let id = self.next_io_id;
        self.next_io_id = self.next_io_id.wrapping_add(1).max(1);
        id
    }

    fn alloc_read_id(&mut self) -> u64 {
        let id = self.next_read_id;
        self.next_read_id = self.next_read_id.wrapping_add(1).max(1);
        id
    }

    fn alloc_floor_corr_id(&mut self) -> u64 {
        let seq = self.next_floor_corr_id & 0xFFFF_FFFF;
        self.next_floor_corr_id = seq.wrapping_add(1).max(1);
        // Mix current Raft term, last_applied, and uptime into the high 32 bits so an actor
        // Store reset can never collide with an in-flight leader FloorResp!
        let term = self.raft.as_ref().map_or(0, RaftNode::current_term);
        let hi = (term.wrapping_mul(0x9E37_79B9)
            ^ self.last_applied.wrapping_mul(0x85EB_CA6B)
            ^ self.raw_uptime_ms)
            & 0xFFFF_FFFF;
        (hi << 32) | seq
    }

    fn queue_reply(&mut self, req_id: u64, status: u16, body: &[u8]) {
        if self.pending_replies.len() >= MAX_PENDING_REPLIES {
            return;
        }
        let take = body.len().min(MAX_HTTP_BODY_LEN).min(MAX_REPLY_BATCH_BODY);
        self.pending_replies.push_back(PendingReply {
            req_id,
            status,
            body: body[..take].to_vec(),
        });
    }

    fn queue_dest_reply(&mut self, dest: ReplyDest, status: u16, body: &[u8]) {
        match dest {
            ReplyDest::Http(req_id) => self.queue_reply(req_id, status, body),
            ReplyDest::Peer { to, corr_id } => {
                if self.pending_sends.len() < MAX_PENDING_SENDS
                    && let Some(wire) = rpc::encode_floor_resp(corr_id, status, body)
                {
                    self.pending_sends.push_back((to, wire));
                }
            }
        }
    }

    fn drain_replies(&mut self, batch: &mut CmdBatchWriter<'_>) {
        while let Some(r) = self.pending_replies.pop_front() {
            if !batch.push_reply_http(r.req_id, r.status, &r.body) {
                self.pending_replies.push_front(r);
                return;
            }
        }
    }

    /// Keep logical lease clock (`self.now_ms`) strictly >= every committed timestamp across
    /// cold reboots, leader failovers, follower replication, and installed snapshots.
    fn advance_clock_floor(&mut self, floor_ms: u64) {
        let min_offset = floor_ms.saturating_sub(self.raw_uptime_ms);
        if min_offset > self.clock_offset_ms {
            self.clock_offset_ms = min_offset;
        }
        let logical = self.clock_offset_ms.saturating_add(self.raw_uptime_ms);
        if logical > self.now_ms {
            self.now_ms = logical;
        }
    }

    fn command_timestamp(cmd: &RaftCmd) -> u64 {
        match cmd {
            RaftCmd::Core(
                Command::KvCas { now_ms, .. }
                | Command::AcquireLease { now_ms, .. }
                | Command::RenewLease { now_ms, .. },
            ) => *now_ms,
            _ => 0,
        }
    }

    fn advance_clock_from_applied_command(&mut self, cmd: &RaftCmd) {
        let ts = Self::command_timestamp(cmd);
        if ts > self.committed_clock_ms {
            self.committed_clock_ms = ts;
        }
        if ts > 0 {
            self.advance_clock_floor(ts);
        }
    }

    fn advance_clock_from_state(&mut self, state: &ClusterState, snap_clock_ms: u64) {
        let mut max_ts = snap_clock_ms;
        for v in state.kv.values() {
            if v.updated_at_ms > max_ts {
                max_ts = v.updated_at_ms;
            }
        }
        for l in state.leases.values() {
            // `expires_at_ms - ttl_ms` is the lease grant/renew timestamp; floor to at least that
            // so a newly rebooted leader never issues timestamps older than active leases while
            // never artificially expiring active leases either!
            let granted_at = l.expires_at_ms.saturating_sub(l.ttl_ms);
            if granted_at > max_ts {
                max_ts = granted_at;
            }
        }
        if max_ts > self.committed_clock_ms {
            self.committed_clock_ms = max_ts;
        }
        if max_ts > 0 {
            self.advance_clock_floor(max_ts);
        }
    }

    fn start_boot_recovery(&mut self, batch: &mut CmdBatchWriter<'_>) {
        if !matches!(self.phase, BootPhase::Uninitialized)
            || self.node_id.is_none()
            || self.io_inflight.is_some()
        {
            return;
        }
        self.phase = BootPhase::Recovering(Box::new(RecoverState {
            hard_a: None,
            hard_b: None,
            hard_state: HardState::default(),
            snap_a: None,
            snap_b: None,
            snapshot: None,
            found_entries: BTreeMap::new(),
            final_entries: Vec::new(),
            scrub_lbas: VecDeque::new(),
        }));
        // Issue a barrier flush before reading any persisted blocks so unflushed device
        // write-back cache lines cannot diverge from durable storage across a reset.
        let io_id = self.alloc_io_id();
        self.io_inflight = Some((io_id, IoOp::FlushBeforeRecover));
        let _ = batch.push_blk_flush(io_id);
    }

    fn finish_boot_recovery(
        &mut self,
        hard_state: HardState,
        snapshot: Option<(u64, Snapshot<Vec<u8>>)>,
        entries: Vec<LogEntry<RaftCmd>>,
        batch: &mut CmdBatchWriter<'_>,
    ) {
        let Some(node_id) = self.node_id else {
            self.fail_all_pending(b"unconfigured node\n", batch);
            return;
        };

        let (snap_seq, snap_opt, restored_state, restored_floors, snap_clock_ms) = match snapshot {
            Some((seq, s)) => match wal::decode_cluster_state(&s.data) {
                Some((st, floors, clk)) => (seq, Some(s), st, floors, clk),
                None => {
                    self.fail_all_pending(b"corrupt snapshot payload\n", batch);
                    return;
                }
            },
            None => (0, None, ClusterState::new(), BTreeMap::new(), 0),
        };

        let snap_idx = snap_opt.as_ref().map_or(0, |s| s.last_included_index);
        self.snapshot_seq = snap_seq;
        self.durable_snapshot_index = snap_idx;
        self.barrier_snapshot_index = snap_idx;
        self.last_applied = snap_idx;
        self.committed_clock_ms = snap_clock_ms;
        self.state = restored_state;
        self.app_floors = restored_floors;
        self.owned_leases.clear();
        self.max_wal_index = entries.last().map_or(snap_idx, |e| e.index);

        // Preserve local logical lease clock floor across cold reboots from both snapshot & WAL,
        // WITHOUT pre-advancing deterministic `committed_clock_ms` past unapplied WAL entries!
        let snapshot_state = self.state.clone();
        self.advance_clock_from_state(&snapshot_state, snap_clock_ms);
        for e in &entries {
            if let LogPayload::Command(cmd) = &e.payload {
                let ts = Self::command_timestamp(cmd);
                if ts > 0 {
                    self.advance_clock_floor(ts);
                }
            }
        }

        let cfg = RaftConfig {
            heartbeat_interval: 2,
            election_timeout_min: if self.cluster_size > 1 { 6 } else { 4 },
            election_timeout_max: if self.cluster_size > 1 { 12 } else { 6 },
            // Strictly 1 entry per AppendEntries so even max-size 512B KV entries always fit in 960B frames.
            max_entries_per_append: 1,
        };
        let voters: Vec<NodeId> = if self.cluster_size == 3 {
            vec![NodeId(1), NodeId(2), NodeId(3)]
        } else {
            vec![node_id]
        };
        let seed = 0xA1A8_0009u64 ^ node_id.0.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut node = RaftNode::from_persisted(
            node_id,
            cfg,
            MembershipConfig::new(voters),
            hard_state,
            snap_opt,
            entries,
            seed,
        );
        let mut all_effects = Vec::new();
        if self.cluster_size == 1 {
            // Single-node cluster elects itself Leader immediately on boot.
            for _ in 0..(cfg.election_timeout_max + 2) {
                let effs = node.step(RaftEvent::Tick);
                all_effects.extend(effs);
                if node.role() == RaftRole::Leader {
                    break;
                }
            }
        }
        self.raft = Some(node);
        self.phase = BootPhase::Running;
        if !self.ingest_raft_effects(all_effects) {
            self.fail_all_pending(b"wal full or encode error\n", batch);
        }
    }

    fn queue_zero_range(&mut self, from_idx: u64, to_idx: u64) {
        if from_idx == 0 || to_idx < from_idx {
            return;
        }
        let count = (to_idx - from_idx + 1).min(wal::WAL_SLOTS);
        for offset in (0..count).rev() {
            let idx = from_idx + offset;
            if let Some(lba) = wal::entry_lba(idx) {
                self.pending_disk_io.push_back(PendingDiskIo::Write {
                    lba,
                    block: Box::new([0u8; BLOCK_SIZE]),
                });
                self.needs_flush = true;
            }
        }
    }

    /// Translate `RaftEffect`s into ordered disk writes/flushes, buffered sends, and buffered applies.
    /// Returns `false` (fail-closed) if any `PersistEffect` cannot be encoded or exceeds WAL capacity.
    #[must_use]
    fn ingest_raft_effects(&mut self, effects: Vec<RaftEffect<RaftCmd, Vec<u8>>>) -> bool {
        for eff in effects {
            match eff {
                RaftEffect::Persist(PersistEffect::HardState(hs)) => {
                    self.hard_state_seq = self.hard_state_seq.saturating_add(1);
                    let mut block = Box::new([0u8; BLOCK_SIZE]);
                    wal::encode_hard_state(self.hard_state_seq, &hs, &mut block);
                    self.pending_disk_io.push_back(PendingDiskIo::Write {
                        lba: wal::hard_state_lba_for_seq(self.hard_state_seq),
                        block,
                    });
                    self.needs_flush = true;
                }
                RaftEffect::Persist(PersistEffect::Entries(entries)) => {
                    for entry in entries {
                        // Never wrap around and overwrite a WAL ring slot unless a snapshot
                        // covering the old entry is already durable OR strictly preceded by an
                        // ordered `PendingDiskIo::Flush { snap_idx }` barrier in `pending_disk_io`!
                        let safe_floor = self
                            .durable_snapshot_index
                            .max(self.barrier_snapshot_index);
                        if entry.index > safe_floor.saturating_add(wal::WAL_SLOTS) {
                            return false;
                        }
                        let Some(lba) = wal::entry_lba(entry.index) else {
                            return false;
                        };
                        let mut block = Box::new([0u8; BLOCK_SIZE]);
                        if wal::encode_entry(&entry, &mut block).is_none() {
                            return false;
                        }
                        if entry.index > self.max_wal_index {
                            self.max_wal_index = entry.index;
                        }
                        self.pending_disk_io
                            .push_back(PendingDiskIo::Write { lba, block });
                        self.needs_flush = true;
                    }
                }
                RaftEffect::Persist(PersistEffect::TruncateEntriesFrom(from_idx)) => {
                    // Zero tail blocks high-to-low so a crash mid-truncate never leaves a hole
                    // before valid entries and replacement writes cannot resurrect truncated tail entries.
                    let lower = from_idx.max(self.durable_snapshot_index.saturating_add(1));
                    if lower > 0 && self.max_wal_index >= lower {
                        self.queue_zero_range(lower, self.max_wal_index);
                        self.max_wal_index = lower.saturating_sub(1);
                    }
                }
                RaftEffect::Persist(PersistEffect::Snapshot(snap)) => {
                    // If `RaftNode::install_snapshot` discarded divergent uncommitted entries past
                    // `snap.last_included_index`, zero those stale WAL blocks AND flush a barrier
                    // BEFORE writing the new snapshot superblock so a crash can NEVER resurrect
                    // divergent tail entries on top of the new snapshot!
                    let raft_last = self
                        .raft
                        .as_ref()
                        .map_or(snap.last_included_index, |r| r.last_log_index());
                    if self.max_wal_index > raft_last {
                        self.queue_zero_range(raft_last.saturating_add(1), self.max_wal_index);
                        self.pending_disk_io
                            .push_back(PendingDiskIo::Flush { snap_idx: 0 });
                        self.max_wal_index = raft_last;
                    }
                    self.snapshot_seq = self.snapshot_seq.saturating_add(1);
                    let mut block = Box::new([0u8; BLOCK_SIZE]);
                    if wal::encode_snapshot_block(self.snapshot_seq, &snap, &mut block).is_none() {
                        return false;
                    }
                    if snap.last_included_index > self.max_wal_index {
                        self.max_wal_index = snap.last_included_index;
                    }
                    self.pending_disk_io.push_back(PendingDiskIo::Write {
                        lba: wal::snapshot_lba_for_seq(self.snapshot_seq),
                        block,
                    });
                    // Insert an explicit ordered flush barrier bound to `snap.last_included_index`
                    // so (1) no overlapping earlier flush can falsely promote `durable_snapshot_index`
                    // and (2) no subsequent wrapped WAL entry write can execute before this flush!
                    self.pending_disk_io.push_back(PendingDiskIo::Flush {
                        snap_idx: snap.last_included_index,
                    });
                    self.barrier_snapshot_index =
                        self.barrier_snapshot_index.max(snap.last_included_index);
                    self.needs_flush = false;
                }
                RaftEffect::ApplySnapshot(snap) => {
                    self.pending_snapshot_apply = Some(snap);
                }
                RaftEffect::ApplyEntries(entries) => {
                    self.pending_apply.extend(entries);
                }
                RaftEffect::ReadReady {
                    read_id,
                    read_index,
                } => {
                    self.ready_reads.push((read_id, read_index));
                }
                RaftEffect::Send { to, msg } => {
                    if self.pending_sends.len() < MAX_PENDING_SENDS
                        && let Some(bytes) = rpc::encode_raft_msg(&msg)
                    {
                        self.pending_sends.push_back((to.0, bytes));
                    }
                }
                RaftEffect::BecameLeader { .. } => {
                    // Start a Chubby-style failover grace period using local raw monotonic uptime
                    // so inherited leases can NEVER be prematurely taken over due to clock skew.
                    self.leader_since_raw_ms = self.raw_uptime_ms;
                    self.owned_leases.clear();
                }
            }
        }
        true
    }

    /// Fail all pending work and reset strictly back to cold WAL recovery so a disk error can
    /// never leave split-brain in-memory `RaftNode`/`ClusterState` or reissue fencing tokens.
    /// Recovery restarts automatically on the next `Tick` after `RECOVER_RETRY_DELAY_MS`.
    fn fail_all_pending(&mut self, msg: &[u8], batch: &mut CmdBatchWriter<'_>) {
        self.phase = BootPhase::Uninitialized;
        self.raft = None;
        self.state = ClusterState::new();
        self.app_floors.clear();
        self.last_applied = 0;
        self.hard_state_seq = 0;
        self.snapshot_seq = 0;
        self.durable_snapshot_index = 0;
        self.barrier_snapshot_index = 0;
        self.max_wal_index = 0;
        self.committed_clock_ms = 0;
        self.owned_leases.clear();
        self.io_inflight = None;
        self.pending_disk_io.clear();
        self.needs_flush = false;
        self.pending_sends.clear();
        self.pending_snapshot_apply = None;
        self.pending_apply.clear();
        self.recover_retry_after_ms = self.raw_uptime_ms.saturating_add(RECOVER_RETRY_DELAY_MS);

        let proposals = core::mem::take(&mut self.pending_proposals);
        for (_, p) in proposals {
            self.queue_dest_reply(p.dest, 500, msg);
        }
        let reads = core::mem::take(&mut self.pending_reads);
        for (_, r) in reads {
            self.queue_dest_reply(r.dest, 500, msg);
        }
        let forwards = core::mem::take(&mut self.pending_floor_forwards);
        for (_, f) in forwards {
            self.queue_reply(f.req_id, 503, msg);
        }
        let egress = core::mem::take(&mut self.pending_egress);
        for (_, e) in egress {
            self.queue_reply(e.req_id, 500, msg);
        }
        self.ready_reads.clear();
        while let Some(q) = self.queued_reqs.pop_front() {
            self.queue_reply(q.req_id, 500, msg);
        }
        self.drain_replies(batch);
    }

    /// Expire individual stalled requests cleanly (`504 raft timeout`) without resetting Raft.
    fn expire_timed_out_reqs(&mut self) {
        let now = self.raw_uptime_ms;
        let expired_props: Vec<u64> = self
            .pending_proposals
            .iter()
            .filter(|(_, p)| now >= p.deadline_ms)
            .map(|(&idx, _)| idx)
            .collect();
        for idx in expired_props {
            if let Some(p) = self.pending_proposals.remove(&idx) {
                self.queue_dest_reply(p.dest, 504, b"raft timeout\n");
            }
        }

        let expired_reads: Vec<u64> = self
            .pending_reads
            .iter()
            .filter(|(_, r)| now >= r.deadline_ms)
            .map(|(&id, _)| id)
            .collect();
        if !expired_reads.is_empty() {
            for id in expired_reads {
                if let Some(r) = self.pending_reads.remove(&id) {
                    self.queue_dest_reply(r.dest, 504, b"raft timeout\n");
                }
            }
            self.ready_reads
                .retain(|(rid, _)| self.pending_reads.contains_key(rid));
        }

        let expired_fwds: Vec<u64> = self
            .pending_floor_forwards
            .iter()
            .filter(|(_, f)| now >= f.deadline_ms)
            .map(|(&id, _)| id)
            .collect();
        for id in expired_fwds {
            if let Some(f) = self.pending_floor_forwards.remove(&id) {
                self.queue_reply(f.req_id, 503, b"leader forward timeout\n");
            }
        }

        let expired_egress: Vec<u64> = self
            .pending_egress
            .iter()
            .filter(|(_, e)| now >= e.deadline_ms)
            .map(|(&id, _)| id)
            .collect();
        for id in expired_egress {
            if let Some(e) = self.pending_egress.remove(&id) {
                self.queue_reply(e.req_id, 504, b"egress timeout\n");
            }
        }

        let mut keep = VecDeque::with_capacity(self.queued_reqs.len());
        while let Some(q) = self.queued_reqs.pop_front() {
            if now >= q.deadline_ms {
                self.queue_reply(q.req_id, 504, b"raft timeout\n");
            } else {
                keep.push_back(q);
            }
        }
        self.queued_reqs = keep;
    }

    /// Compact the 60-slot WAL ring into an A/B `Snapshot` superblock once `COMPACT_INTERVAL`
    /// committed entries have been applied since the last durable snapshot.
    fn maybe_compact(&mut self, batch: &mut CmdBatchWriter<'_>) -> bool {
        if self.last_applied < self.durable_snapshot_index.saturating_add(COMPACT_INTERVAL) {
            return false;
        }
        if !self.pending_apply.is_empty() || self.pending_snapshot_apply.is_some() {
            return false;
        }
        let Some(data) =
            wal::encode_cluster_state(&self.state, &self.app_floors, self.committed_clock_ms)
        else {
            return false;
        };
        let Some(raft) = self.raft.as_mut() else {
            return false;
        };
        if self.last_applied <= raft.snapshot_index() || self.last_applied > raft.commit_index() {
            return false;
        }
        let snap = Snapshot {
            last_included_index: self.last_applied,
            last_included_term: 0,
            config: MembershipConfig::new([]),
            data,
        };
        let effs = raft.step(RaftEvent::CompactLog(snap));
        if effs.is_empty() {
            return false;
        }
        if !self.ingest_raft_effects(effs) {
            self.fail_all_pending(b"snapshot encode error\n", batch);
            return false;
        }
        true
    }

    /// Strict durability pump:
    /// 1. Drain all `pending_writes` one 4 KiB block at a time (fits inside 8 KiB `OUT_BUF`).
    /// 2. Issue `BlockFlush` and wait for `BlockFlushDone`.
    /// 3. ONLY after flush succeeds, transmit peer RPCs, apply snapshots & committed entries,
    ///    compact WAL when due, serve linearizable reads, drain replies, and dequeue HTTP requests.
    fn pump(&mut self, batch: &mut CmdBatchWriter<'_>) {
        if !matches!(self.phase, BootPhase::Running) {
            self.drain_replies(batch);
            return;
        }
        loop {
            if self.io_inflight.is_some() {
                self.drain_replies(batch);
                return;
            }
            if let Some(op) = self.pending_disk_io.pop_front() {
                match op {
                    PendingDiskIo::Write { lba, block } => {
                        if batch.remaining_bytes() < BLOCK_SIZE + 32 {
                            self.pending_disk_io
                                .push_front(PendingDiskIo::Write { lba, block });
                            return;
                        }
                        let io_id = self.alloc_io_id();
                        self.io_inflight = Some((io_id, IoOp::Write));
                        let _ = batch.push_blk_write(io_id, lba, &block);
                        self.drain_replies(batch);
                        return;
                    }
                    PendingDiskIo::Flush { snap_idx } => {
                        if batch.remaining_bytes() < 32 {
                            self.pending_disk_io
                                .push_front(PendingDiskIo::Flush { snap_idx });
                            return;
                        }
                        let io_id = self.alloc_io_id();
                        self.io_inflight = Some((io_id, IoOp::Flush { snap_idx }));
                        let _ = batch.push_blk_flush(io_id);
                        self.drain_replies(batch);
                        return;
                    }
                }
            }
            if self.needs_flush {
                if batch.remaining_bytes() < 32 {
                    return;
                }
                self.needs_flush = false;
                let io_id = self.alloc_io_id();
                self.io_inflight = Some((io_id, IoOp::Flush { snap_idx: 0 }));
                let _ = batch.push_blk_flush(io_id);
                self.drain_replies(batch);
                return;
            }

            // WAL & snapshots are 100% durably flushed: safe to transmit peer RPCs (Raft §5),
            // apply snapshots & committed entries, compact, and reply!
            for _ in 0..4 {
                let Some((to, payload)) = self.pending_sends.pop_front() else {
                    break;
                };
                if !batch.push_send_peer(to, &payload) {
                    self.pending_sends.push_front((to, payload));
                    return;
                }
            }

            if let Some(snap) = self.pending_snapshot_apply.take() {
                let Some((decoded, floors, snap_clk)) = wal::decode_cluster_state(&snap.data) else {
                    self.fail_all_pending(b"corrupt snapshot apply\n", batch);
                    return;
                };
                self.state = decoded;
                self.app_floors = floors;
                self.owned_leases.clear();
                let snap_state = self.state.clone();
                self.advance_clock_from_state(&snap_state, snap_clk);
                wal::prune_expired_leases(&mut self.state, self.committed_clock_ms);
                if snap.last_included_index > self.last_applied {
                    self.last_applied = snap.last_included_index;
                }
                // Discard any queued log entries superseded by this snapshot.
                self.pending_apply
                    .retain(|e| e.index > snap.last_included_index);
                // Any proposal superseded by a follower snapshot came from a lost leadership term.
                let superseded: Vec<u64> = self
                    .pending_proposals
                    .keys()
                    .copied()
                    .filter(|&idx| idx <= snap.last_included_index)
                    .collect();
                for idx in superseded {
                    if let Some(prop) = self.pending_proposals.remove(&idx) {
                        self.queue_dest_reply(prop.dest, 503, b"proposal overwritten\n");
                    }
                }
            }

            if !self.pending_apply.is_empty() {
                let entries = core::mem::take(&mut self.pending_apply);
                for entry in entries {
                    if entry.index <= self.last_applied {
                        continue;
                    }
                    let outcome = match &entry.payload {
                        LogPayload::Command(RaftCmd::Core(cmd)) => {
                            self.advance_clock_from_applied_command(&RaftCmd::Core(cmd.clone()));
                            // Deterministically prune expired leases at `committed_clock_ms` on
                            // every replica so `ClusterState` stays bounded & identical across nodes!
                            wal::prune_expired_leases(&mut self.state, self.committed_clock_ms);
                            self.state.apply_mut(cmd)
                        }
                        LogPayload::Command(RaftCmd::SetAppFloor { app, entry: floor }) => {
                            if wal::apply_app_floor(&mut self.app_floors, app, *floor) {
                                CommandOutcome::Ok
                            } else {
                                CommandOutcome::Conflict
                            }
                        }
                        LogPayload::Noop | LogPayload::Config(_) => CommandOutcome::Ok,
                    };
                    self.last_applied = entry.index;
                    if let Some(prop) = self.pending_proposals.remove(&entry.index) {
                        if prop.term == entry.term {
                            if let CommandOutcome::Lease(ref l) = outcome {
                                self.owned_leases.insert((l.name.clone(), l.fence_token));
                            }
                            self.queue_proposal_reply(prop, entry.index, outcome);
                        } else {
                            self.queue_dest_reply(prop.dest, 503, b"proposal overwritten\n");
                        }
                    }
                }
            }

            // Compact the 60-slot ring WAL into A/B Snapshot whenever due.
            if self.maybe_compact(batch) {
                continue;
            }

            // If leadership was lost, fail any uncommitted proposals/reads immediately.
            if self
                .raft
                .as_ref()
                .is_some_and(|r| r.role() != RaftRole::Leader)
            {
                self.owned_leases.clear();
                let props = core::mem::take(&mut self.pending_proposals);
                for (_, p) in props {
                    self.queue_dest_reply(p.dest, 503, b"proposal indeterminate\n");
                }
                let reads = core::mem::take(&mut self.pending_reads);
                for (_, r) in reads {
                    self.queue_dest_reply(r.dest, 503, b"not leader\n");
                }
                self.ready_reads.clear();
            }

            // Serve linearizable ReadIndex queries whose `read_index` is now applied.
            if !self.ready_reads.is_empty() {
                let mut still_waiting = Vec::new();
                let ready = core::mem::take(&mut self.ready_reads);
                for (read_id, read_index) in ready {
                    if self.last_applied >= read_index {
                        if let Some(pr) = self.pending_reads.remove(&read_id) {
                            self.queue_read_reply(pr);
                        }
                    } else {
                        still_waiting.push((read_id, read_index));
                    }
                }
                self.ready_reads = still_waiting;
            }

            self.drain_replies(batch);
            if !self.pending_replies.is_empty() {
                return;
            }

            // Dequeue next HTTP request ONLY while `OUT_BUF` has room for a 4 KiB BlockWrite + reply.
            if batch.remaining_bytes() < BLOCK_SIZE + 64 + RAFT_HTTP_REPLY_CAP {
                return;
            }
            let Some(q) = self.queued_reqs.pop_front() else {
                return;
            };
            self.dispatch_http(q.req_id, q.deadline_ms, &q.method, &q.path, &q.body, batch);
            // Loop back to immediately submit any WAL writes generated by `dispatch_http`.
        }
    }

    fn queue_status_reply(&mut self, req_id: u64) {
        let Some(raft) = self.raft.as_ref() else {
            self.queue_reply(req_id, 503, b"not ready\n");
            return;
        };
        let role = match raft.role() {
            RaftRole::Leader => "Leader",
            RaftRole::Follower => "Follower",
            RaftRole::Candidate => "Candidate",
            RaftRole::PreCandidate => "PreCandidate",
        };
        let leader = raft.leader_id().map_or(0, |id| id.0);
        let digest = wal::state_digest(&self.state, &self.app_floors);
        let mut buf = FmtBuf::<256>::new();
        let _ = writeln!(
            buf,
            "role={role} term={} leader={leader} commit={} applied={} snap={} node={} kv={} leases={} hash={digest:08x}",
            raft.current_term(),
            raft.commit_index(),
            self.last_applied,
            self.durable_snapshot_index,
            raft.id.0,
            self.state.kv.len(),
            self.state.leases.len(),
        );
        self.queue_reply(req_id, 200, buf.as_bytes());
    }

    fn queue_read_reply(&mut self, pr: PendingRead) {
        let mut buf = FmtBuf::<RAFT_HTTP_REPLY_CAP>::new();
        match pr.kind {
            ReadKind::KvGet { key } => {
                if let Some(entry) = self.state.kv.get(&key) {
                    let val = core::str::from_utf8(&entry.value).unwrap_or("<bin>");
                    let _ = writeln!(buf, "kv key={key} val={val} ver={}", entry.version);
                    self.queue_dest_reply(pr.dest, 200, buf.as_bytes());
                } else {
                    self.queue_dest_reply(pr.dest, 404, b"not found\n");
                }
            }
            ReadKind::LeaseGet { name } => {
                if let Some(lease) = self.state.leases.get(&name) {
                    let expired = lease.is_expired(self.now_ms);
                    let _ = writeln!(
                        buf,
                        "lease name={} holder={} fence={} exp={} expired={}",
                        lease.name, lease.holder, lease.fence_token, lease.expires_at_ms, expired
                    );
                    self.queue_dest_reply(pr.dest, 200, buf.as_bytes());
                } else {
                    self.queue_dest_reply(pr.dest, 404, b"not found\n");
                }
            }
            ReadKind::AppFloorGet { app } => {
                if let Some(floor) = self.app_floors.get(&app) {
                    let wire = floor.encode();
                    self.queue_dest_reply(pr.dest, 200, &wire);
                } else {
                    self.queue_dest_reply(pr.dest, 404, b"not found\n");
                }
            }
            ReadKind::AppFloorList => {
                let mut out = Vec::with_capacity(
                    2 + self.app_floors.len()
                        * (1 + alakir_os_abi::MAX_DEPLOY_APP_NAME_LEN + wal::APP_FLOOR_WIRE_LEN),
                );
                let count = self.app_floors.len().min(u16::MAX as usize) as u16;
                out.extend_from_slice(&count.to_le_bytes());
                for (name, floor) in &self.app_floors {
                    out.push(name.len() as u8);
                    out.extend_from_slice(name.as_bytes());
                    out.extend_from_slice(&floor.encode());
                }
                self.queue_dest_reply(pr.dest, 200, &out);
            }
        }
    }

    fn queue_proposal_reply(
        &mut self,
        prop: PendingProposal,
        log_idx: u64,
        outcome: CommandOutcome,
    ) {
        let mut buf = FmtBuf::<RAFT_HTTP_REPLY_CAP>::new();
        match (prop.kind, outcome) {
            (ProposalKind::KvCas { key }, CommandOutcome::Kv(entry)) => {
                let val = core::str::from_utf8(&entry.value).unwrap_or("<bin>");
                let _ = writeln!(buf, "kv key={key} val={val} ver={} idx={log_idx}", entry.version);
                self.queue_dest_reply(prop.dest, 200, buf.as_bytes());
            }
            (ProposalKind::KvDelete, CommandOutcome::Ok) => {
                let _ = writeln!(buf, "deleted idx={log_idx}");
                self.queue_dest_reply(prop.dest, 200, buf.as_bytes());
            }
            (ProposalKind::AcquireLease | ProposalKind::RenewLease, CommandOutcome::Lease(lease)) => {
                let _ = writeln!(
                    buf,
                    "lease name={} holder={} fence={} exp={} idx={log_idx}",
                    lease.name, lease.holder, lease.fence_token, lease.expires_at_ms
                );
                self.queue_dest_reply(prop.dest, 200, buf.as_bytes());
            }
            (ProposalKind::ReleaseLease, CommandOutcome::Ok) => {
                let _ = writeln!(buf, "released idx={log_idx}");
                self.queue_dest_reply(prop.dest, 200, buf.as_bytes());
            }
            (ProposalKind::SetAppFloor { app }, CommandOutcome::Ok) => {
                if let Some(floor) = self.app_floors.get(&app) {
                    let wire = floor.encode();
                    self.queue_dest_reply(prop.dest, 200, &wire);
                } else {
                    self.queue_dest_reply(prop.dest, 500, b"floor missing after apply\n");
                }
            }
            (_, CommandOutcome::LeaseStale { high_water_mark }) => {
                let _ = writeln!(buf, "stale hwm={high_water_mark}");
                self.queue_dest_reply(prop.dest, 409, buf.as_bytes());
            }
            (_, CommandOutcome::Conflict) => {
                self.queue_dest_reply(prop.dest, 409, b"conflict\n");
            }
            _ => {
                self.queue_dest_reply(prop.dest, 500, b"unexpected outcome\n");
            }
        }
    }

    fn start_read_index_dest(
        &mut self,
        dest: ReplyDest,
        deadline_ms: u64,
        kind: ReadKind,
        batch: &mut CmdBatchWriter<'_>,
    ) {
        if self.pending_reads.len() >= MAX_QUEUED_REQS {
            self.queue_dest_reply(dest, 503, b"read backlog full\n");
            return;
        }
        let read_id = self.alloc_read_id();
        let Some(raft) = self.raft.as_mut() else {
            self.queue_dest_reply(dest, 503, b"not ready\n");
            return;
        };
        if !raft.can_serve_linearizable_read() {
            self.queue_dest_reply(dest, 503, b"not leader\n");
            return;
        }
        let effs = raft.step(RaftEvent::ReadIndex(read_id));
        self.pending_reads.insert(
            read_id,
            PendingRead {
                dest,
                deadline_ms,
                kind,
            },
        );
        if !self.ingest_raft_effects(effs) {
            self.fail_all_pending(b"wal error\n", batch);
        }
    }

    fn start_read_index(
        &mut self,
        req_id: u64,
        deadline_ms: u64,
        kind: ReadKind,
        batch: &mut CmdBatchWriter<'_>,
    ) {
        self.start_read_index_dest(ReplyDest::Http(req_id), deadline_ms, kind, batch);
    }

    fn propose_raft_cmd(
        &mut self,
        dest: ReplyDest,
        deadline_ms: u64,
        cmd: RaftCmd,
        kind: ProposalKind,
        batch: &mut CmdBatchWriter<'_>,
    ) {
        if !wal::validate_raft_cmd(&cmd) {
            self.queue_dest_reply(dest, 400, b"invalid command args\n");
            return;
        }
        let Some(raft) = self.raft.as_mut() else {
            self.queue_dest_reply(dest, 503, b"not ready\n");
            return;
        };
        if raft.role() != RaftRole::Leader {
            self.queue_dest_reply(dest, 503, b"not leader\n");
            return;
        }
        if let RaftCmd::Core(Command::AcquireLease {
            ref name,
            ref holder,
            generation,
            ..
        }) = cmd
        {
            if let Some(g) = generation
                && let Some(&hwm) = self.state.lease_generations.get(name)
                && g <= hwm
            {
                let mut buf = FmtBuf::<64>::new();
                let _ = writeln!(buf, "stale hwm={hwm}");
                self.queue_dest_reply(dest, 409, buf.as_bytes());
                return;
            }
            if let Some(existing) = self.state.leases.get(name)
                && existing.holder != *holder
                && !self
                    .owned_leases
                    .contains(&(name.clone(), existing.fence_token))
                && self.raw_uptime_ms < self.leader_since_raw_ms.saturating_add(existing.ttl_ms)
            {
                self.queue_dest_reply(dest, 409, b"lease grace period\n");
                return;
            }
        }

        let is_shrink = matches!(
            cmd,
            RaftCmd::Core(Command::KvDelete { .. } | Command::ReleaseLease { .. })
        );
        if !is_shrink {
            let mut preview = self.state.clone();
            let mut preview_floors = self.app_floors.clone();
            // Prune strictly at `committed_clock_ms` (exact match with real `apply`, preventing
            // preview/apply divergence that could overshoot `MAX_SNAPSHOT_DATA_LEN`!).
            let mut preview_clk = self.committed_clock_ms;
            for idx in self.last_applied.saturating_add(1)..=raft.last_log_index() {
                if let Some(LogEntry {
                    payload: LogPayload::Command(c),
                    ..
                }) = raft.entry_at(idx)
                {
                    match c {
                        RaftCmd::Core(core_cmd) => {
                            if let Command::KvCas { now_ms, .. }
                                | Command::AcquireLease { now_ms, .. }
                                | Command::RenewLease { now_ms, .. } = core_cmd
                            {
                                preview_clk = preview_clk.max(*now_ms);
                            }
                            wal::prune_expired_leases(&mut preview, preview_clk);
                            preview.apply_mut(core_cmd);
                        }
                        RaftCmd::SetAppFloor { app, entry } => {
                            let _ = wal::apply_app_floor(&mut preview_floors, app, *entry);
                        }
                    }
                }
            }
            match &cmd {
                RaftCmd::Core(core_cmd) => {
                    if let Command::KvCas { now_ms, .. }
                        | Command::AcquireLease { now_ms, .. }
                        | Command::RenewLease { now_ms, .. } = core_cmd
                    {
                        preview_clk = preview_clk.max(*now_ms);
                    }
                    wal::prune_expired_leases(&mut preview, preview_clk);
                    preview.apply_mut(core_cmd);
                    // Reserve `APP_FLOORS_RESERVED_BYTES` so public `:8080` KV/leases can never
                    // starve authenticated `:8443` AppFloor proposals!
                    let empty_floors = BTreeMap::new();
                    let core_ok = wal::encode_cluster_state(&preview, &empty_floors, preview_clk)
                        .is_some_and(|b| {
                            b.len() <= wal::MAX_SNAPSHOT_DATA_LEN - wal::APP_FLOORS_RESERVED_BYTES
                        });
                    if !core_ok
                        || wal::encode_cluster_state(&preview, &preview_floors, preview_clk)
                            .is_none()
                    {
                        self.queue_dest_reply(dest, 413, b"state budget exceeded\n");
                        return;
                    }
                }
                RaftCmd::SetAppFloor { app, entry } => {
                    if !preview_floors.contains_key(app)
                        && preview_floors.len() >= wal::MAX_APP_FLOORS
                    {
                        self.queue_dest_reply(dest, 413, b"app floor quota exceeded\n");
                        return;
                    }
                    let _ = wal::apply_app_floor(&mut preview_floors, app, *entry);
                    if wal::encode_cluster_state(&preview, &preview_floors, preview_clk).is_none() {
                        self.queue_dest_reply(dest, 413, b"state budget exceeded\n");
                        return;
                    }
                }
            }
        }

        let next_idx = raft.last_log_index().saturating_add(1);
        if !is_shrink
            && raft.last_log_index().saturating_sub(raft.commit_index()) >= MAX_UNCOMMITTED_ENTRIES
        {
            self.queue_dest_reply(dest, 503, b"raft backlog full\n");
            return;
        }
        let reserve = if is_shrink { 2 } else { 4 };
        let max_safe_idx = self
            .durable_snapshot_index
            .saturating_add(wal::WAL_SLOTS - reserve);
        if next_idx > max_safe_idx {
            if self.last_applied > self.durable_snapshot_index {
                self.queue_dest_reply(dest, 503, b"wal compacting\n");
            } else {
                self.queue_dest_reply(dest, 507, b"wal full\n");
            }
            return;
        }
        let proposed_term = raft.current_term();
        let effs = raft.step(RaftEvent::Propose(cmd));
        let proposed_idx = raft.last_log_index();
        if proposed_idx != next_idx {
            self.queue_dest_reply(dest, 503, b"propose rejected\n");
            return;
        }
        self.pending_proposals.insert(
            proposed_idx,
            PendingProposal {
                dest,
                term: proposed_term,
                deadline_ms,
                kind,
            },
        );
        if !self.ingest_raft_effects(effs) {
            self.fail_all_pending(b"wal encode error\n", batch);
        }
    }

    fn propose_cmd(
        &mut self,
        req_id: u64,
        deadline_ms: u64,
        cmd: Command,
        kind: ProposalKind,
        batch: &mut CmdBatchWriter<'_>,
    ) {
        self.propose_raft_cmd(ReplyDest::Http(req_id), deadline_ms, RaftCmd::Core(cmd), kind, batch);
    }

    fn dispatch_http(
        &mut self,
        req_id: u64,
        deadline_ms: u64,
        method: &str,
        raw_path: &str,
        body: &[u8],
        batch: &mut CmdBatchWriter<'_>,
    ) {
        let (path, query) = match raw_path.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (raw_path, None),
        };
        let cas_expected = match query {
            None => Some(None),
            Some(q) => parse_cas_query(q).map(Some),
        };

        // Authenticated internal AppFloor listing (`GET /_internal/app-floors`, for verified cold-reboot reload).
        if path == "/_internal/app-floors" {
            if query.is_some() {
                self.queue_reply(req_id, 400, b"unexpected query\n");
                return;
            }
            if method != "GET" {
                self.queue_reply(req_id, 405, b"method not allowed\n");
                return;
            }
            let is_leader = self
                .raft
                .as_ref()
                .is_some_and(|r| r.role() == RaftRole::Leader);
            if is_leader {
                self.start_read_index(req_id, deadline_ms, ReadKind::AppFloorList, batch);
                return;
            }
            let leader = self.raft.as_ref().and_then(RaftNode::leader_id);
            let self_id = self.node_id;
            if let (Some(ldr), Some(me)) = (leader, self_id)
                && ldr != me
                && self.pending_sends.len() < MAX_PENDING_SENDS
                && self.pending_floor_forwards.len() < MAX_QUEUED_REQS
            {
                let corr_id = self.alloc_floor_corr_id();
                if let Some(wire) = rpc::encode_floor_req(corr_id, "", None) {
                    self.pending_floor_forwards.insert(
                        corr_id,
                        PendingFloorForward {
                            req_id,
                            leader: ldr.0,
                            deadline_ms,
                        },
                    );
                    self.pending_sends.push_back((ldr.0, wire));
                    return;
                }
            }
            self.queue_reply(req_id, 503, b"no raft leader\n");
            return;
        }

        // Authenticated internal AppFloor control plane (`/_internal/app-floor/<app>`, strictly
        // reachable over `SHM_TLS_WASM`, never `:8080`). Followers forward over `:9000` mTLS mesh!
        if let Some(app) = path.strip_prefix("/_internal/app-floor/") {
            if query.is_some() || !is_valid_app_name(app.as_bytes()) {
                self.queue_reply(req_id, 400, b"bad app name\n");
                return;
            }
            let set_entry = match method {
                "GET" => None,
                "POST" => {
                    let Some(e) = AppFloorEntry::decode(body) else {
                        self.queue_reply(req_id, 400, b"bad app floor payload\n");
                        return;
                    };
                    Some(e)
                }
                _ => {
                    self.queue_reply(req_id, 405, b"method not allowed\n");
                    return;
                }
            };
            let is_leader = self
                .raft
                .as_ref()
                .is_some_and(|r| r.role() == RaftRole::Leader);
            if is_leader {
                match set_entry {
                    None => self.start_read_index(
                        req_id,
                        deadline_ms,
                        ReadKind::AppFloorGet {
                            app: app.to_string(),
                        },
                        batch,
                    ),
                    Some(entry) => self.propose_raft_cmd(
                        ReplyDest::Http(req_id),
                        deadline_ms,
                        RaftCmd::SetAppFloor {
                            app: app.to_string(),
                            entry,
                        },
                        ProposalKind::SetAppFloor {
                            app: app.to_string(),
                        },
                        batch,
                    ),
                }
                return;
            }
            let leader = self.raft.as_ref().and_then(RaftNode::leader_id);
            let self_id = self.node_id;
            if let (Some(ldr), Some(me)) = (leader, self_id)
                && ldr != me
                && self.pending_sends.len() < MAX_PENDING_SENDS
                && self.pending_floor_forwards.len() < MAX_QUEUED_REQS
            {
                let corr_id = self.alloc_floor_corr_id();
                if let Some(wire) = rpc::encode_floor_req(corr_id, app, set_entry) {
                    self.pending_floor_forwards.insert(
                        corr_id,
                        PendingFloorForward {
                            req_id,
                            leader: ldr.0,
                            deadline_ms,
                        },
                    );
                    self.pending_sends.push_back((ldr.0, wire));
                    return;
                }
            }
            self.queue_reply(req_id, 503, b"no raft leader\n");
            return;
        }

        if method == "GET" && path == "/raft/status" {
            if query.is_some() {
                self.queue_reply(req_id, 400, b"unexpected query\n");
                return;
            }
            self.queue_status_reply(req_id);
            return;
        }

        // Capability-gated S3 object storage egress (`POST /raft/s3/<key>` with body, `GET /raft/s3/<key>`).
        if let Some(key) = path.strip_prefix("/raft/s3/") {
            let valid_key = !key.is_empty()
                && key.len() <= 128
                && key != "."
                && key != ".."
                && !key.contains("..")
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
            if query.is_some() || !valid_key {
                self.queue_reply(req_id, 400, b"bad s3 key\n");
                return;
            }
            if self.pending_egress.len() >= MAX_CONCURRENT_EGRESS {
                self.queue_reply(req_id, 503, b"egress busy\n");
                return;
            }
            let s3_path = format!("/alakir-os/{key}");
            match method {
                "POST" | "PUT" => {
                    if body.is_empty() || body.len() > MAX_EGRESS_BODY_LEN {
                        self.queue_reply(req_id, 400, b"bad s3 body\n");
                        return;
                    }
                    let io_id = self.alloc_io_id();
                    if batch.push_egress_http(
                        io_id,
                        EGRESS_TARGET_S3,
                        b"PUT",
                        s3_path.as_bytes(),
                        body,
                    ) {
                        self.pending_egress.insert(
                            io_id,
                            PendingEgress {
                                req_id,
                                deadline_ms,
                            },
                        );
                    } else {
                        self.queue_reply(req_id, 503, b"egress busy\n");
                    }
                }
                "GET" => {
                    let io_id = self.alloc_io_id();
                    if batch.push_egress_http(
                        io_id,
                        EGRESS_TARGET_S3,
                        b"GET",
                        s3_path.as_bytes(),
                        b"",
                    ) {
                        self.pending_egress.insert(
                            io_id,
                            PendingEgress {
                                req_id,
                                deadline_ms,
                            },
                        );
                    } else {
                        self.queue_reply(req_id, 503, b"egress busy\n");
                    }
                }
                _ => {
                    self.queue_reply(req_id, 405, b"method not allowed\n");
                }
            }
            return;
        }

        if let Some(rest) = path.strip_prefix("/raft/kv/") {
            match method {
                "GET" => {
                    if query.is_some() || rest.is_empty() || rest.contains('/') {
                        self.queue_reply(req_id, 400, b"bad key\n");
                        return;
                    }
                    self.start_read_index(
                        req_id,
                        deadline_ms,
                        ReadKind::KvGet {
                            key: rest.to_string(),
                        },
                        batch,
                    );
                }
                "POST" => {
                    let Some(expected_version) = cas_expected else {
                        self.queue_reply(req_id, 400, b"bad cas query\n");
                        return;
                    };
                    // Support BOTH `POST /raft/kv/<k>/<v>` AND `POST /raft/kv/<k>` with HTTP body!
                    let (key, val_bytes): (&str, &[u8]) = if let Some((k, v)) = rest.split_once('/')
                    {
                        if !body.is_empty() || v.is_empty() || v.contains('/') {
                            self.queue_reply(req_id, 400, b"bad kv args\n");
                            return;
                        }
                        (k, v.as_bytes())
                    } else {
                        if body.is_empty() {
                            self.queue_reply(req_id, 400, b"expected /raft/kv/<k>/<v> or body\n");
                            return;
                        }
                        (rest, body)
                    };
                    if key.is_empty() {
                        self.queue_reply(req_id, 400, b"bad kv args\n");
                        return;
                    }
                    self.propose_cmd(
                        req_id,
                        deadline_ms,
                        Command::KvCas {
                            key: key.to_string(),
                            expected_version,
                            value: val_bytes.to_vec(),
                            now_ms: self.now_ms,
                        },
                        ProposalKind::KvCas {
                            key: key.to_string(),
                        },
                        batch,
                    );
                }
                "DELETE" => {
                    let Some(expected_version) = cas_expected else {
                        self.queue_reply(req_id, 400, b"bad cas query\n");
                        return;
                    };
                    if rest.is_empty() || rest.contains('/') {
                        self.queue_reply(req_id, 400, b"bad key\n");
                        return;
                    }
                    self.propose_cmd(
                        req_id,
                        deadline_ms,
                        Command::KvDelete {
                            key: rest.to_string(),
                            expected_version,
                        },
                        ProposalKind::KvDelete,
                        batch,
                    );
                }
                _ => {
                    self.queue_reply(req_id, 405, b"method not allowed\n");
                }
            }
            return;
        }

        if let Some(rest) = path.strip_prefix("/raft/lease/") {
            if query.is_some() {
                self.queue_reply(req_id, 400, b"unexpected query\n");
                return;
            }
            if method == "GET" {
                if rest.is_empty() || rest.contains('/') {
                    self.queue_reply(req_id, 400, b"bad lease name\n");
                    return;
                }
                self.start_read_index(
                    req_id,
                    deadline_ms,
                    ReadKind::LeaseGet {
                        name: rest.to_string(),
                    },
                    batch,
                );
                return;
            }
            if method == "POST" {
                let segs: Vec<&str> = rest.split('/').collect();
                match segs.as_slice() {
                    ["acquire", name, holder, ttl_s] => {
                        let Ok(ttl_ms) = ttl_s.parse::<u64>() else {
                            self.queue_reply(req_id, 400, b"bad ttl\n");
                            return;
                        };
                        self.propose_cmd(
                            req_id,
                            deadline_ms,
                            Command::AcquireLease {
                                name: (*name).to_string(),
                                holder: (*holder).to_string(),
                                ttl_ms,
                                now_ms: self.now_ms,
                                generation: None,
                            },
                            ProposalKind::AcquireLease,
                            batch,
                        );
                        return;
                    }
                    ["acquire", name, holder, ttl_s, gen_s] => {
                        let (Ok(ttl_ms), Ok(lease_gen)) =
                            (ttl_s.parse::<u64>(), gen_s.parse::<u64>())
                        else {
                            self.queue_reply(req_id, 400, b"bad acquire args\n");
                            return;
                        };
                        self.propose_cmd(
                            req_id,
                            deadline_ms,
                            Command::AcquireLease {
                                name: (*name).to_string(),
                                holder: (*holder).to_string(),
                                ttl_ms,
                                now_ms: self.now_ms,
                                generation: Some(lease_gen),
                            },
                            ProposalKind::AcquireLease,
                            batch,
                        );
                        return;
                    }
                    ["renew", name, holder, fence_s, ttl_s] => {
                        let (Ok(fence_token), Ok(ttl_ms)) =
                            (fence_s.parse::<u64>(), ttl_s.parse::<u64>())
                        else {
                            self.queue_reply(req_id, 400, b"bad renew args\n");
                            return;
                        };
                        self.propose_cmd(
                            req_id,
                            deadline_ms,
                            Command::RenewLease {
                                name: (*name).to_string(),
                                holder: (*holder).to_string(),
                                fence_token,
                                ttl_ms,
                                now_ms: self.now_ms,
                            },
                            ProposalKind::RenewLease,
                            batch,
                        );
                        return;
                    }
                    ["release", name, holder, fence_s] => {
                        let Ok(fence_token) = fence_s.parse::<u64>() else {
                            self.queue_reply(req_id, 400, b"bad fence\n");
                            return;
                        };
                        self.propose_cmd(
                            req_id,
                            deadline_ms,
                            Command::ReleaseLease {
                                name: (*name).to_string(),
                                holder: (*holder).to_string(),
                                fence_token,
                            },
                            ProposalKind::ReleaseLease,
                            batch,
                        );
                        return;
                    }
                    _ => {
                        self.queue_reply(req_id, 400, b"bad lease route\n");
                        return;
                    }
                }
            }
            self.queue_reply(req_id, 405, b"method not allowed\n");
            return;
        }

        self.queue_reply(req_id, 404, b"not found\n");
    }

    fn issue_next_scrub_or_finish(&mut self, batch: &mut CmdBatchWriter<'_>) {
        let next_lba = if let BootPhase::Recovering(r) = &mut self.phase {
            r.scrub_lbas.pop_front()
        } else {
            None
        };
        if let Some(lba) = next_lba {
            let io_id = self.alloc_io_id();
            self.io_inflight = Some((io_id, IoOp::ScrubWrite));
            let zero = [0u8; BLOCK_SIZE];
            let _ = batch.push_blk_write(io_id, lba, &zero);
        } else {
            let io_id = self.alloc_io_id();
            self.io_inflight = Some((io_id, IoOp::ScrubFlush));
            let _ = batch.push_blk_flush(io_id);
        }
    }

    fn handle_input(&mut self, input: ActorInput<'_>, out: &mut [u8]) -> usize {
        let mut batch = CmdBatchWriter::new(out);

        match input {
            ActorInput::ClusterCfg {
                node_id,
                cluster_size,
            } => {
                if self.node_id.is_none()
                    && (1..=3).contains(&node_id)
                    && (1..=3).contains(&cluster_size)
                {
                    self.node_id = Some(NodeId(node_id));
                    self.cluster_size = cluster_size;
                    self.start_boot_recovery(&mut batch);
                }
            }
            ActorInput::PeerMsg { from, payload } => {
                if matches!(self.phase, BootPhase::Running)
                    && let Some(wire_msg) = rpc::decode_peer_wire_msg(payload)
                {
                    match wire_msg {
                        PeerWireMsg::Raft(msg) => {
                            if let Some(raft) = self.raft.as_mut() {
                                // Bind Raft payload `candidate_id` / `leader_id` strictly to mTLS `from`.
                                let sender_ok = match &msg {
                                    RaftMsg::VoteReq(r) => r.candidate_id == NodeId(from),
                                    RaftMsg::AppendReq(r) => r.leader_id == NodeId(from),
                                    RaftMsg::SnapshotReq(r) => r.leader_id == NodeId(from),
                                    _ => true,
                                };
                                if !sender_ok {
                                    self.drain_replies(&mut batch);
                                    return batch.finish().unwrap_or(0);
                                }
                                let effs = raft.step(RaftEvent::Message {
                                    from: NodeId(from),
                                    msg,
                                });
                                if !self.ingest_raft_effects(effs) {
                                    self.fail_all_pending(b"wal error\n", &mut batch);
                                } else {
                                    self.pump(&mut batch);
                                }
                            }
                        }
                        PeerWireMsg::FloorReq { corr_id, app, set } => {
                            let dest = ReplyDest::Peer { to: from, corr_id };
                            let deadline_ms =
                                self.raw_uptime_ms.saturating_add(REQ_INTERNAL_TIMEOUT_MS);
                            match set {
                                None if app.is_empty() => self.start_read_index_dest(
                                    dest,
                                    deadline_ms,
                                    ReadKind::AppFloorList,
                                    &mut batch,
                                ),
                                None => self.start_read_index_dest(
                                    dest,
                                    deadline_ms,
                                    ReadKind::AppFloorGet { app },
                                    &mut batch,
                                ),
                                Some(entry) => self.propose_raft_cmd(
                                    dest,
                                    deadline_ms,
                                    RaftCmd::SetAppFloor {
                                        app: app.clone(),
                                        entry,
                                    },
                                    ProposalKind::SetAppFloor { app },
                                    &mut batch,
                                ),
                            }
                            self.pump(&mut batch);
                        }
                        PeerWireMsg::FloorResp {
                            corr_id,
                            status,
                            body,
                        } => {
                            if self
                                .pending_floor_forwards
                                .get(&corr_id)
                                .is_some_and(|fwd| fwd.leader == from)
                                && let Some(fwd) = self.pending_floor_forwards.remove(&corr_id)
                            {
                                self.queue_reply(fwd.req_id, status, &body);
                            }
                            self.pump(&mut batch);
                        }
                    }
                }
            }
            ActorInput::EgressDone {
                io_id,
                status,
                body,
            } => {
                if let Some(pe) = self.pending_egress.remove(&io_id) {
                    if status == 0 {
                        self.queue_reply(pe.req_id, 502, b"s3 egress error\n");
                    } else {
                        self.queue_reply(pe.req_id, status, body);
                    }
                }
                self.drain_replies(&mut batch);
            }
            ActorInput::Tick { now_ms } => {
                if now_ms > self.raw_uptime_ms {
                    self.raw_uptime_ms = now_ms;
                }
                let adjusted = self.clock_offset_ms.saturating_add(self.raw_uptime_ms);
                if adjusted > self.now_ms {
                    self.now_ms = adjusted;
                }
                self.expire_timed_out_reqs();
                match self.phase {
                    BootPhase::Uninitialized => {
                        // Automatically restart cold WAL recovery on Tick after a transient disk
                        // error so Followers never remain permanently deaf without HTTP traffic.
                        if self.node_id.is_some()
                            && self.raw_uptime_ms >= self.recover_retry_after_ms
                        {
                            self.start_boot_recovery(&mut batch);
                        }
                        self.drain_replies(&mut batch);
                    }
                    BootPhase::Recovering(_) => {
                        self.drain_replies(&mut batch);
                    }
                    BootPhase::Running => {
                        // Rate-limit `RaftEvent::Tick` to >= 50 ms so high-rate HTTP clock syncs
                        // never accelerate Raft election/heartbeat ticks.
                        if self.raw_uptime_ms
                            >= self.last_raft_tick_ms.saturating_add(RAFT_TICK_MIN_INTERVAL_MS)
                            && let Some(raft) = self.raft.as_mut()
                        {
                            self.last_raft_tick_ms = self.raw_uptime_ms;
                            let effs = raft.step(RaftEvent::Tick);
                            if !self.ingest_raft_effects(effs) {
                                self.fail_all_pending(b"wal error\n", &mut batch);
                                return batch.finish().unwrap_or(0);
                            }
                        }
                        self.pump(&mut batch);
                    }
                }
            }
            ActorInput::HttpReq {
                req_id,
                method,
                path,
                body,
            } => {
                let (Ok(m), Ok(p)) = (core::str::from_utf8(method), core::str::from_utf8(path))
                else {
                    self.queue_reply(req_id, 400, b"non-utf8 request\n");
                    self.drain_replies(&mut batch);
                    return batch.finish().unwrap_or(0);
                };
                if self.queued_reqs.len() >= MAX_QUEUED_REQS {
                    self.queue_reply(req_id, 503, b"raft queue full\n");
                    self.drain_replies(&mut batch);
                    return batch.finish().unwrap_or(0);
                }
                self.queued_reqs.push_back(QueuedHttpReq {
                    req_id,
                    deadline_ms: self.raw_uptime_ms.saturating_add(REQ_INTERNAL_TIMEOUT_MS),
                    method: m.to_string(),
                    path: p.to_string(),
                    body: body.to_vec(),
                });
                if matches!(self.phase, BootPhase::Uninitialized) {
                    // Only recover once trusted `ClusterCfg` has arrived (never default to 1-node Leader!).
                    if self.node_id.is_some() {
                        self.start_boot_recovery(&mut batch);
                    }
                    self.drain_replies(&mut batch);
                } else {
                    self.pump(&mut batch);
                }
            }
            ActorInput::BlockReadDone { io_id, ok, data } => {
                let Some((exp_id, op)) = self.io_inflight else {
                    self.drain_replies(&mut batch);
                    return batch.finish().unwrap_or(0);
                };
                if exp_id != io_id
                    || !matches!(
                        op,
                        IoOp::ReadHardA
                            | IoOp::ReadHardB
                            | IoOp::ReadSnapA
                            | IoOp::ReadSnapB
                            | IoOp::ScanSlot { .. }
                    )
                {
                    self.drain_replies(&mut batch);
                    return batch.finish().unwrap_or(0);
                }
                self.io_inflight = None;

                if !ok {
                    self.fail_all_pending(b"wal read error\n", &mut batch);
                    return batch.finish().unwrap_or(0);
                }

                match op {
                    IoOp::ReadHardA => {
                        if let BootPhase::Recovering(r) = &mut self.phase {
                            r.hard_a = wal::decode_hard_state(data);
                        }
                        let next_id = self.alloc_io_id();
                        self.io_inflight = Some((next_id, IoOp::ReadHardB));
                        let _ = batch.push_blk_read(next_id, wal::HARD_STATE_LBA_B);
                    }
                    IoOp::ReadHardB => {
                        if let BootPhase::Recovering(r) = &mut self.phase {
                            r.hard_b = wal::decode_hard_state(data);
                            let (seq, hs) =
                                wal::pick_latest_hard_state(r.hard_a.clone(), r.hard_b.clone());
                            self.hard_state_seq = seq;
                            r.hard_state = hs;
                        }
                        let next_id = self.alloc_io_id();
                        self.io_inflight = Some((next_id, IoOp::ReadSnapA));
                        let _ = batch.push_blk_read(next_id, wal::SNAPSHOT_LBA_A);
                    }
                    IoOp::ReadSnapA => {
                        if let BootPhase::Recovering(r) = &mut self.phase {
                            r.snap_a = wal::decode_snapshot_block(data)
                                .filter(|(_, s)| wal::decode_cluster_state(&s.data).is_some());
                        }
                        let next_id = self.alloc_io_id();
                        self.io_inflight = Some((next_id, IoOp::ReadSnapB));
                        let _ = batch.push_blk_read(next_id, wal::SNAPSHOT_LBA_B);
                    }
                    IoOp::ReadSnapB => {
                        if let BootPhase::Recovering(r) = &mut self.phase {
                            r.snap_b = wal::decode_snapshot_block(data)
                                .filter(|(_, s)| wal::decode_cluster_state(&s.data).is_some());
                            r.snapshot = wal::pick_latest_snapshot(r.snap_a.clone(), r.snap_b.clone());
                        }
                        let next_id = self.alloc_io_id();
                        self.io_inflight = Some((next_id, IoOp::ScanSlot { slot: 0 }));
                        let _ = batch.push_blk_read(next_id, wal::LOG_BASE_LBA);
                    }
                    IoOp::ScanSlot { slot } => {
                        let lba = wal::LOG_BASE_LBA + slot;
                        enum ScanOutcome {
                            NextSlot(u64),
                            ScrubThenFinish,
                            Ready(HardState, Option<(u64, Snapshot<Vec<u8>>)>, Vec<LogEntry<RaftCmd>>),
                        }
                        let outcome = if let BootPhase::Recovering(r) = &mut self.phase {
                            if let Some(e) = wal::decode_entry(data)
                                && wal::entry_lba(e.index) == Some(lba)
                            {
                                if e.term > 0 && e.term <= r.hard_state.current_term {
                                    r.found_entries.insert(e.index, (lba, e));
                                } else {
                                    // Unflushed HardState crash artifact (`e.term > current_term`):
                                    // scrub before Running so it can NEVER resurrect once term catches up!
                                    r.scrub_lbas.push_back(lba);
                                }
                            }
                            if slot + 1 < wal::WAL_SLOTS {
                                ScanOutcome::NextSlot(slot + 1)
                            } else {
                                // Build maximal contiguous valid prefix from `snapshot_index + 1`
                                // and collect any orphaned/truncated tail entries past a gap.
                                let (snap_idx, snap_term) = r
                                    .snapshot
                                    .as_ref()
                                    .map_or((0, 0), |(_, s)| {
                                        (s.last_included_index, s.last_included_term)
                                    });
                                let mut entries = Vec::new();
                                let mut expected = snap_idx.saturating_add(1);
                                let mut prev_term = snap_term;
                                while let Some((_, e)) = r.found_entries.get(&expected) {
                                    if e.term < prev_term {
                                        break;
                                    }
                                    prev_term = e.term;
                                    entries.push(e.clone());
                                    expected += 1;
                                }
                                let recovered_last = entries.last().map_or(snap_idx, |e| e.index);
                                // Scrub any valid entries with `index > recovered_last` (orphaned
                                // tail past a gap or partial truncate) high-to-low before Running!
                                let mut orphans: Vec<(u64, u64)> = r
                                    .found_entries
                                    .iter()
                                    .filter(|&(&idx, _)| idx > recovered_last)
                                    .map(|(&idx, &(slot_lba, _))| (idx, slot_lba))
                                    .collect();
                                orphans.sort_by_key(|a| core::cmp::Reverse(a.0));
                                for (_, orphan_lba) in orphans {
                                    r.scrub_lbas.push_back(orphan_lba);
                                }
                                if !r.scrub_lbas.is_empty() {
                                    r.final_entries = entries;
                                    ScanOutcome::ScrubThenFinish
                                } else {
                                    ScanOutcome::Ready(
                                        r.hard_state.clone(),
                                        r.snapshot.clone(),
                                        entries,
                                    )
                                }
                            }
                        } else {
                            return batch.finish().unwrap_or(0);
                        };

                        match outcome {
                            ScanOutcome::NextSlot(next_slot) => {
                                let next_id = self.alloc_io_id();
                                self.io_inflight = Some((next_id, IoOp::ScanSlot { slot: next_slot }));
                                let _ = batch.push_blk_read(next_id, wal::LOG_BASE_LBA + next_slot);
                            }
                            ScanOutcome::ScrubThenFinish => {
                                self.issue_next_scrub_or_finish(&mut batch);
                            }
                            ScanOutcome::Ready(hs, snap, entries) => {
                                self.finish_boot_recovery(hs, snap, entries, &mut batch);
                                self.pump(&mut batch);
                            }
                        }
                    }
                    IoOp::FlushBeforeRecover
                    | IoOp::ScrubWrite
                    | IoOp::ScrubFlush
                    | IoOp::Write
                    | IoOp::Flush { .. } => {}
                }
                self.drain_replies(&mut batch);
            }
            ActorInput::BlockWriteDone { io_id, ok } => {
                let Some((exp_id, op)) = self.io_inflight else {
                    self.drain_replies(&mut batch);
                    return batch.finish().unwrap_or(0);
                };
                if exp_id != io_id || !matches!(op, IoOp::Write | IoOp::ScrubWrite) {
                    self.drain_replies(&mut batch);
                    return batch.finish().unwrap_or(0);
                }
                self.io_inflight = None;
                if !ok {
                    self.fail_all_pending(b"wal write error\n", &mut batch);
                } else if op == IoOp::ScrubWrite {
                    self.issue_next_scrub_or_finish(&mut batch);
                    self.drain_replies(&mut batch);
                } else {
                    self.pump(&mut batch);
                }
            }
            ActorInput::BlockFlushDone { io_id, ok } => {
                let Some((exp_id, op)) = self.io_inflight else {
                    self.drain_replies(&mut batch);
                    return batch.finish().unwrap_or(0);
                };
                if exp_id != io_id
                    || !matches!(
                        op,
                        IoOp::Flush { .. } | IoOp::FlushBeforeRecover | IoOp::ScrubFlush
                    )
                {
                    self.drain_replies(&mut batch);
                    return batch.finish().unwrap_or(0);
                }
                self.io_inflight = None;
                if !ok {
                    self.fail_all_pending(b"wal flush error\n", &mut batch);
                    return batch.finish().unwrap_or(0);
                }
                match op {
                    IoOp::FlushBeforeRecover => {
                        let next_id = self.alloc_io_id();
                        self.io_inflight = Some((next_id, IoOp::ReadHardA));
                        let _ = batch.push_blk_read(next_id, wal::HARD_STATE_LBA_A);
                        self.drain_replies(&mut batch);
                    }
                    IoOp::ScrubFlush => {
                        let ready = if let BootPhase::Recovering(r) = &mut self.phase {
                            Some((
                                r.hard_state.clone(),
                                r.snapshot.clone(),
                                core::mem::take(&mut r.final_entries),
                            ))
                        } else {
                            None
                        };
                        if let Some((hs, snap, entries)) = ready {
                            self.finish_boot_recovery(hs, snap, entries, &mut batch);
                            self.pump(&mut batch);
                        }
                    }
                    IoOp::Flush { snap_idx } => {
                        if snap_idx > self.durable_snapshot_index {
                            self.durable_snapshot_index = snap_idx;
                        }
                        self.pump(&mut batch);
                    }
                    _ => {}
                }
            }
            ActorInput::PgQuery { .. }
            | ActorInput::CmdErr { .. }
            | ActorInput::UserCapDone { .. }
            | ActorInput::DoCall { .. }
            | ActorInput::UserDbQuery { .. }
            | ActorInput::DoStateOp { .. }
            | ActorInput::HttpReqV2 { .. }
            | ActorInput::DiskCfg { .. } => {}
        }

        batch.finish().unwrap_or(0)
    }
}

fn parse_cas_query(q: &str) -> Option<u64> {
    let val = q.strip_prefix("cas=")?;
    val.parse::<u64>().ok()
}

#[cfg(target_arch = "wasm32")]
mod wasm_exports {
    use super::*;
    use alakir_os_abi::guest::WasmCell;
    use alakir_os_abi::{decode_input, define_dynamic_guest_io, export_noop_snapshot_and_health};

    define_dynamic_guest_io!(IO, MAX_ACTOR_IO_LEN);
    static ACTOR: WasmCell<Option<CoreRaftActor>> = WasmCell::new(None);

    export_noop_snapshot_and_health!(IO);

    #[unsafe(no_mangle)]
    pub extern "C" fn alakir_step(ptr: u32, len: u32) -> u64 {
        let actor_slot = unsafe { &mut *ACTOR.get() };
        let actor = actor_slot.get_or_insert_with(CoreRaftActor::new);
        let out_len = unsafe {
            IO.with_out_mut(|out| {
                if let Some(in_bytes) = IO.validated_in(ptr, len)
                    && let Some(ev) = decode_input(in_bytes)
                {
                    actor.handle_input(ev, out)
                } else {
                    CmdBatchWriter::new(out).finish().unwrap_or(0)
                }
            })
        };
        IO.pack_out(out_len)
    }
}

#[cfg(test)]
mod tests {
    use alakir_os_abi::{ActorCmd, CmdBatchIter};

    use super::*;
    use alakir_os_abi::{APP_FORMAT_AP01, APP_FORMAT_WM01};

    struct TestHarness {
        actor: CoreRaftActor,
        disk: Vec<[u8; BLOCK_SIZE]>,
        flushes: usize,
        fail_next_read: bool,
        replies: Vec<(u64, u16, String)>,
        raw_replies: Vec<(u64, u16, Vec<u8>)>,
        sent_peers: Vec<(u64, Vec<u8>)>,
    }

    impl TestHarness {
        fn new(cluster_size: u8) -> Self {
            Self {
                actor: CoreRaftActor::new(),
                disk: vec![[0u8; BLOCK_SIZE]; 64],
                flushes: 0,
                fail_next_read: false,
                replies: Vec::new(),
                raw_replies: Vec::new(),
                sent_peers: Vec::new(),
            }
            .init(1, cluster_size)
        }

        fn with_disk(node_id: u64, cluster_size: u8, disk: Vec<[u8; BLOCK_SIZE]>) -> Self {
            Self {
                actor: CoreRaftActor::new(),
                disk,
                flushes: 0,
                fail_next_read: false,
                replies: Vec::new(),
                raw_replies: Vec::new(),
                sent_peers: Vec::new(),
            }
            .init(node_id, cluster_size)
        }

        fn init(mut self, node_id: u64, cluster_size: u8) -> Self {
            self.step(ActorInput::ClusterCfg {
                node_id,
                cluster_size,
            });
            self
        }

        fn step(&mut self, input: ActorInput<'_>) {
            let mut queue: VecDeque<OwnedInput> = VecDeque::new();
            let mut out = vec![0u8; MAX_ACTOR_IO_LEN];
            let n = self.actor.handle_input(input, &mut out);
            self.process_out(&out[..n], &mut queue);
            while let Some(next) = queue.pop_front() {
                let n = match &next {
                    OwnedInput::Read { io_id, ok, data } => self.actor.handle_input(
                        ActorInput::BlockReadDone {
                            io_id: *io_id,
                            ok: *ok,
                            data,
                        },
                        &mut out,
                    ),
                    OwnedInput::Write { io_id, ok } => self.actor.handle_input(
                        ActorInput::BlockWriteDone {
                            io_id: *io_id,
                            ok: *ok,
                        },
                        &mut out,
                    ),
                    OwnedInput::Flush { io_id, ok } => self.actor.handle_input(
                        ActorInput::BlockFlushDone {
                            io_id: *io_id,
                            ok: *ok,
                        },
                        &mut out,
                    ),
                };
                self.process_out(&out[..n], &mut queue);
            }
        }

        fn process_out(&mut self, bytes: &[u8], queue: &mut VecDeque<OwnedInput>) {
            let iter = CmdBatchIter::new(bytes).expect("core-raft emitted invalid cmd batch");
            for cmd in iter {
                match cmd {
                    ActorCmd::ReplyHttp {
                        req_id,
                        status,
                        body,
                    } => {
                        self.replies
                            .push((req_id, status, String::from_utf8_lossy(body).into_owned()));
                        self.raw_replies.push((req_id, status, body.to_vec()));
                    }
                    ActorCmd::BlockRead { io_id, lba } => {
                        if self.fail_next_read {
                            self.fail_next_read = false;
                            queue.push_back(OwnedInput::Read {
                                io_id,
                                ok: false,
                                data: Box::new([0u8; BLOCK_SIZE]),
                            });
                        } else {
                            let blk = self.disk[lba as usize];
                            queue.push_back(OwnedInput::Read {
                                io_id,
                                ok: true,
                                data: Box::new(blk),
                            });
                        }
                    }
                    ActorCmd::BlockWrite { io_id, lba, data } => {
                        self.disk[lba as usize].copy_from_slice(data);
                        queue.push_back(OwnedInput::Write { io_id, ok: true });
                    }
                    ActorCmd::BlockFlush { io_id } => {
                        self.flushes += 1;
                        queue.push_back(OwnedInput::Flush { io_id, ok: true });
                    }
                    ActorCmd::SendPeer { to, payload } => {
                        self.sent_peers.push((to, payload.to_vec()));
                    }
                    ActorCmd::EgressHttp { .. }
                    | ActorCmd::UserCap { .. }
                    | ActorCmd::ReplyHttpV2 { .. }
                    | ActorCmd::ReplyDo { .. } => {}
                }
            }
        }

        fn http(&mut self, req_id: u64, method: &str, path: &str, body: &[u8]) -> (u16, String) {
            self.replies.clear();
            self.raw_replies.clear();
            self.step(ActorInput::HttpReq {
                req_id,
                method: method.as_bytes(),
                path: path.as_bytes(),
                body,
            });
            self.replies
                .iter()
                .find(|(id, _, _)| *id == req_id)
                .map(|(_, st, b)| (*st, b.clone()))
                .expect("expected reply")
        }

        fn http_raw(
            &mut self,
            req_id: u64,
            method: &str,
            path: &str,
            body: &[u8],
        ) -> (u16, Vec<u8>) {
            self.replies.clear();
            self.raw_replies.clear();
            self.step(ActorInput::HttpReq {
                req_id,
                method: method.as_bytes(),
                path: path.as_bytes(),
                body,
            });
            self.raw_replies
                .iter()
                .find(|(id, _, _)| *id == req_id)
                .map(|(_, st, b)| (*st, b.clone()))
                .expect("expected reply")
        }
    }

    enum OwnedInput {
        Read {
            io_id: u64,
            ok: bool,
            data: Box<[u8; BLOCK_SIZE]>,
        },
        Write {
            io_id: u64,
            ok: bool,
        },
        Flush {
            io_id: u64,
            ok: bool,
        },
    }

    /// Bug #1: Exceeding the old 62-entry WAL cap must auto-compact via A/B snapshots and survive reboot.
    #[test]
    fn bug1_wal_compaction_past_100_writes_and_cold_reboot() {
        let mut h = TestHarness::new(1);
        assert!(h.flushes >= 1, "boot must issue barrier flush before recovery");
        for i in 1u64..=105 {
            let path = format!("/raft/kv/counter/v{i}");
            let (st, body) = h.http(i, "POST", &path, b"");
            assert_eq!(st, 200, "write {i} failed: {body}");
        }
        assert!(
            h.actor.durable_snapshot_index >= 72,
            "expected WAL compaction snapshots, got snap={}",
            h.actor.durable_snapshot_index
        );

        // Cold reboot from the exact persisted 64-block raw disk image.
        let disk = h.disk.clone();
        let mut h2 = TestHarness::with_disk(1, 1, disk);
        let (st, body) = h2.http(200, "GET", "/raft/kv/counter", b"");
        assert_eq!(st, 200);
        assert!(body.contains("val=v105 ver=105"), "unexpected body: {body}");
    }

    /// Bug #2: Transient block error during recovery must auto-recover on Tick without HTTP traffic.
    #[test]
    fn bug2_transient_disk_error_recovers_on_tick_without_http() {
        let mut h = TestHarness {
            actor: CoreRaftActor::new(),
            disk: vec![[0u8; BLOCK_SIZE]; 64],
            flushes: 0,
            fail_next_read: true,
            replies: Vec::new(),
            raw_replies: Vec::new(),
            sent_peers: Vec::new(),
        };
        h.step(ActorInput::ClusterCfg {
            node_id: 1,
            cluster_size: 3,
        });
        assert!(matches!(h.actor.phase, BootPhase::Uninitialized));
        // Advance time past RECOVER_RETRY_DELAY_MS with ONLY Tick (no HTTP request!).
        h.step(ActorInput::Tick { now_ms: 100 });
        assert!(
            matches!(h.actor.phase, BootPhase::Running),
            "actor must auto-recover on Tick without waiting for HTTP"
        );
    }

    /// Bug #3: Stalled proposal on minority/stalled leader times out individually (504) without
    /// resetting Raft state or nuking the actor.
    #[test]
    fn bug3_internal_request_timeout_preserves_raft_state() {
        let mut h = TestHarness::new(3);
        // Simulate a request queued while in Follower/Uninitialized or awaiting quorum.
        h.step(ActorInput::Tick { now_ms: 100 });
        h.step(ActorInput::HttpReq {
            req_id: 42,
            method: b"POST",
            path: b"/raft/s3/slowkey",
            body: b"abc",
        });
        assert!(h.actor.pending_egress.len() == 1);
        h.replies.clear();
        h.step(ActorInput::Tick {
            now_ms: 100 + REQ_INTERNAL_TIMEOUT_MS + 10,
        });
        assert_eq!(h.replies.len(), 1);
        assert_eq!(h.replies[0].0, 42);
        assert_eq!(h.replies[0].1, 504);
        assert!(matches!(h.actor.phase, BootPhase::Running));
    }

    /// Bug #4 & #5: Boot recovery flushes first AND scrubs orphaned tail WAL entries past a gap
    /// so they can never resurrect on a future reboot.
    #[test]
    fn bug4_and_bug5_flush_before_recover_and_scrub_stale_tail_entries() {
        let mut h = TestHarness::new(1);
        let (st, _) = h.http(1, "POST", "/raft/kv/a/1", b"");
        assert_eq!(st, 200);
        let last_idx = h.actor.last_applied;
        // Inject a stale orphaned WAL block past a 1-block gap (simulating crash mid-truncate).
        let orphan_idx = last_idx + 2;
        let orphan_lba = wal::entry_lba(orphan_idx).unwrap() as usize;
        let orphan = LogEntry {
            index: orphan_idx,
            term: 1,
            payload: LogPayload::Command(RaftCmd::Core(Command::KvCas {
                key: "ghost".into(),
                expected_version: None,
                value: b"resurrected".to_vec(),
                now_ms: 999,
            })),
        };
        wal::encode_entry(&orphan, &mut h.disk[orphan_lba]).unwrap();

        // Reboot: recovery must flush first, detect the gap, and ZERO the orphaned tail block!
        let mut h2 = TestHarness::with_disk(1, 1, h.disk.clone());
        assert!(h2.flushes >= 2, "expected pre-recover flush + post-scrub flush");
        assert_eq!(
            wal::decode_entry(&h2.disk[orphan_lba]),
            None,
            "orphaned tail WAL block must be scrubbed on recovery"
        );
        let (st, _) = h2.http(2, "GET", "/raft/kv/ghost", b"");
        assert_eq!(st, 404);
    }

    /// Bug #12: Applying a command with a higher timestamp dynamically advances the logical clock
    /// floor so newly acquired/checked leases never regress in time.
    #[test]
    fn bug12_dynamic_lease_clock_floor_advances_on_apply() {
        let mut h = TestHarness::new(1);
        h.step(ActorInput::Tick { now_ms: 100 });
        assert_eq!(h.actor.now_ms, 100);
        h.actor
            .advance_clock_from_applied_command(&RaftCmd::Core(Command::AcquireLease {
                name: "l".into(),
                holder: "n2".into(),
                ttl_ms: 5000,
                now_ms: 50_000,
                generation: None,
            }));
        assert!(h.actor.now_ms >= 50_000);
        // Subsequent small uptime tick must preserve the elevated logical floor.
        h.step(ActorInput::Tick { now_ms: 150 });
        assert!(h.actor.now_ms >= 50_050);
    }

    /// Layer 1 PBT: Fuzz WAL recovery over 200 corrupted, sector-torn, and gapped raw disk images.
    #[test]
    fn fuzzed_wal_recovery_never_panics_and_scrubs_orphans() {
        let mut rng = 0xF00D_CAFE_BABE_1234u64;
        let next_u64 = |s: &mut u64| {
            *s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = *s;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };

        // Start from a valid compacted 40-write disk image, then apply random sector tears & gaps.
        let mut base = TestHarness::new(1);
        for i in 1u64..=40 {
            let path = format!("/raft/kv/k{}/v{i}", i % 5);
            let (st, _) = base.http(i, "POST", &path, b"");
            assert_eq!(st, 200);
        }

        for _ in 0..200 {
            let mut disk = base.disk.clone();
            let mutations = 1 + (next_u64(&mut rng) % 6);
            for _ in 0..mutations {
                let lba = (next_u64(&mut rng) % 64) as usize;
                let sector = ((next_u64(&mut rng) % 8) as usize) * 512;
                match next_u64(&mut rng) % 3 {
                    0 => disk[lba][sector..sector + 512].fill(0),
                    1 => {
                        for b in &mut disk[lba][sector..sector + 512] {
                            *b ^= 0xA5;
                        }
                    }
                    _ => {
                        // Drop a random WAL entry in-place to create a gap before higher entries.
                        if lba >= wal::LOG_BASE_LBA as usize {
                            disk[lba].fill(0);
                        }
                    }
                }
            }

            let h = TestHarness::with_disk(1, 1, disk);
            assert!(
                matches!(h.actor.phase, BootPhase::Running),
                "recovery must always succeed cleanly from any corrupt/torn disk"
            );
            let last_idx = h.actor.raft.as_ref().unwrap().last_log_index();
            // After recovery + scrub, NO WAL slot on disk may hold a valid entry with index > last_idx
            // OR with term > current_term!
            let cur_term = h.actor.raft.as_ref().unwrap().current_term();
            for lba in wal::LOG_BASE_LBA..(wal::LOG_BASE_LBA + wal::WAL_SLOTS) {
                if let Some(e) = wal::decode_entry(&h.disk[lba as usize])
                    && wal::entry_lba(e.index) == Some(lba)
                {
                    assert!(
                        e.term <= cur_term,
                        "unscrubbed future-term entry term={} > cur_term={}",
                        e.term,
                        cur_term
                    );
                    assert!(
                        e.index <= last_idx,
                        "unscrubbed orphan entry index={} > last_idx={} at lba={}",
                        e.index,
                        last_idx,
                        lba
                    );
                }
            }
        }

        // Verify untouched compacted disk ALWAYS recovers every committed key (non-vacuous check).
        let mut intact = TestHarness::with_disk(1, 1, base.disk.clone());
        let (st, body) = intact.http(999, "GET", "/raft/kv/k0", b"");
        assert_eq!(st, 200, "intact disk lost committed key: {body}");
        assert!(body.contains("val=v40"), "unexpected value: {body}");
    }

    /// Dual-review C1 / Neon #5 regression: 2x500 B KV writes must NOT wedge compaction;
    /// admission rejects the second oversized write with 413, and 70+ subsequent writes + DELETE work.
    #[test]
    fn review_c1_snapshot_budget_admission_prevents_permanent_wedge() {
        let mut h = TestHarness::new(1);
        let big = vec![b'x'; 500];
        let (st1, _) = h.http(1, "POST", "/raft/kv/a", &big);
        assert_eq!(st1, 200);
        let (st2, body2) = h.http(2, "POST", "/raft/kv/b", &big);
        assert_eq!(st2, 413, "expected 413 state budget exceeded, got {st2} {body2}");
        // Cluster stays 100% healthy past 70 writes + compaction + delete!
        for i in 3u64..=75 {
            let path = format!("/raft/kv/small/v{i}");
            let (st, b) = h.http(i, "POST", &path, b"");
            assert_eq!(st, 200, "write {i} wedged: {b}");
        }
        assert!(h.actor.durable_snapshot_index >= 48);
        let (st_del, _) = h.http(200, "DELETE", "/raft/kv/a", b"");
        assert_eq!(st_del, 200);
    }

    /// Dual-review Neon #4 regression: a WAL entry with `e.term > hard_state.current_term`
    /// (unflushed HardState crash) MUST be scrubbed on boot recovery so it can never resurrect.
    #[test]
    fn review_neon4_future_term_wal_entry_scrubbed_on_boot() {
        let mut h = TestHarness::new(1);
        let (st, _) = h.http(1, "POST", "/raft/kv/ok/1", b"");
        assert_eq!(st, 200);
        let future_idx = h.actor.last_applied + 1;
        let future_lba = wal::entry_lba(future_idx).unwrap() as usize;
        let phantom = LogEntry {
            index: future_idx,
            term: 99, // > current_term (1)
            payload: LogPayload::Command(RaftCmd::Core(Command::KvCas {
                key: "phantom".into(),
                expected_version: None,
                value: b"ghost".to_vec(),
                now_ms: 100,
            })),
        };
        wal::encode_entry(&phantom, &mut h.disk[future_lba]).unwrap();

        // Reboot as a 3-node follower (no automatic Noop append) and assert the block is zeroed!
        let h2 = TestHarness::with_disk(1, 3, h.disk.clone());
        assert_eq!(
            wal::decode_entry(&h2.disk[future_lba]),
            None,
            "future-term WAL entry must be scrubbed during boot recovery"
        );
    }

    /// Dual-review H2 / Neon #9 regression: newly elected Leader with a much higher raw uptime
    /// MUST honor a Chubby grace period for inherited leases before allowing takeover by another holder.
    #[test]
    fn review_h2_chubby_failover_grace_period_blocks_premature_takeover() {
        let mut h = TestHarness::new(1);
        h.step(ActorInput::Tick { now_ms: 1_000 });
        let (st, b) = h.http(1, "POST", "/raft/lease/acquire/lock/w1/5000", b"");
        assert_eq!(st, 200, "{b}");

        // Cold reboot onto a node whose uptime is already 60 seconds ahead (simulating failover
        // to a longer-running peer with unsynchronized clock!).
        let mut h2 = TestHarness::with_disk(1, 1, h.disk.clone());
        h2.step(ActorInput::Tick { now_ms: 60_000 });
        h2.actor.leader_since_raw_ms = 60_000;
        // Immediate competing acquire MUST be rejected with 409 during the 5000 ms grace window!
        let (st_early, b_early) = h2.http(2, "POST", "/raft/lease/acquire/lock/w2/5000", b"");
        assert_eq!(
            st_early, 409,
            "inherited lease must reject competing takeover during grace period: {b_early}"
        );

        // Once 5000 ms of real monotonic uptime elapses under the new Leader, takeover succeeds!
        h2.step(ActorInput::Tick { now_ms: 65_100 });
        let (st_ok, b_ok) = h2.http(3, "POST", "/raft/lease/acquire/lock/w2/5000", b"");
        assert_eq!(st_ok, 200, "takeover must succeed after grace period: {b_ok}");
    }

    /// Dual-review Neon #1 regression: completing an earlier non-snapshot flush MUST NOT
    /// prematurely promote `durable_snapshot_index` before the snapshot's own flush barrier finishes.
    #[test]
    fn review_neon1_overlapping_flush_does_not_promote_durable_snapshot() {
        let mut actor = CoreRaftActor::new();
        let mut out = vec![0u8; MAX_ACTOR_IO_LEN];
        let mut h = TestHarness::new(1);
        // Simulate an older flush in-flight (`snap_idx: 0`) while a snapshot barrier (`snap_idx: 24`)
        // is queued behind it in `pending_disk_io`.
        actor.phase = BootPhase::Running;
        actor.durable_snapshot_index = 0;
        actor.barrier_snapshot_index = 24;
        actor.io_inflight = Some((77, IoOp::Flush { snap_idx: 0 }));
        let _ = actor.handle_input(
            ActorInput::BlockFlushDone {
                io_id: 77,
                ok: true,
            },
            &mut out,
        );
        assert_eq!(
            actor.durable_snapshot_index, 0,
            "non-snapshot flush must NEVER advance durable_snapshot_index"
        );
        // Only the flush bound to `snap_idx: 24` advances `durable_snapshot_index`.
        actor.io_inflight = Some((78, IoOp::Flush { snap_idx: 24 }));
        let _ = actor.handle_input(
            ActorInput::BlockFlushDone {
                io_id: 78,
                ok: true,
            },
            &mut out,
        );
        assert_eq!(actor.durable_snapshot_index, 24);
        let _ = h.http(1, "GET", "/raft/status", b"");
    }

    /// Slice 15: AppFloor atomic CAS, anti-downgrade, idempotent redeploy, snapshot/reboot survival.
    #[test]
    fn slice15_app_floor_cas_downgrade_and_snapshot_persistence() {
        let mut h = TestHarness::new(1);
        // Absent floor initially -> 404.
        let (st0, _) = h.http_raw(1, "GET", "/_internal/app-floor/multi", b"");
        assert_eq!(st0, 404);

        // Set v1 AP01 (`APP_FORMAT_AP01`).
        let e1 = AppFloorEntry {
            version: 1,
            format: APP_FORMAT_AP01,
            body_sha256: [0x11; 32],
        };
        let (st1, b1) = h.http_raw(2, "POST", "/_internal/app-floor/multi", &e1.encode());
        assert_eq!(st1, 200);
        assert_eq!(AppFloorEntry::decode(&b1), Some(e1));

        // Idempotent same-version same-hash redeploy -> 200.
        let (st_idem, b_idem) =
            h.http_raw(3, "POST", "/_internal/app-floor/multi", &e1.encode());
        assert_eq!(st_idem, 200);
        assert_eq!(AppFloorEntry::decode(&b_idem), Some(e1));

        // Same version with different hash -> 409!
        let e1_bad = AppFloorEntry {
            version: 1,
            format: APP_FORMAT_AP01,
            body_sha256: [0x22; 32],
        };
        let (st_mis, _) = h.http_raw(
            4,
            "POST",
            "/_internal/app-floor/multi",
            &e1_bad.encode(),
        );
        assert_eq!(st_mis, 409, "same version different hash must fail 409");

        // Upgrade to v2 AP01 -> 200.
        let e2 = AppFloorEntry {
            version: 2,
            format: APP_FORMAT_AP01,
            body_sha256: [0x33; 32],
        };
        let (st2, b2) = h.http_raw(5, "POST", "/_internal/app-floor/multi", &e2.encode());
        assert_eq!(st2, 200);
        assert_eq!(AppFloorEntry::decode(&b2), Some(e2));

        // Replay v1 -> 409!
        let (st_old, _) = h.http_raw(6, "POST", "/_internal/app-floor/multi", &e1.encode());
        assert_eq!(st_old, 409, "version downgrade must fail 409");

        // Downgrade AP01 -> WM01 even at v3 -> 409!
        let e_wm = AppFloorEntry {
            version: 3,
            format: APP_FORMAT_WM01,
            body_sha256: [0x33; 32],
        };
        let (st_dg, _) = h.http_raw(7, "POST", "/_internal/app-floor/multi", &e_wm.encode());
        assert_eq!(st_dg, 409, "AP01->WM01 downgrade must fail 409");

        // Push enough writes to trigger ALKRCS02 snapshot compaction and cold-reboot!
        for i in 10u64..=65 {
            let path = format!("/raft/kv/snap{}/v{i}", i % 4);
            let (st, b) = h.http(i, "POST", &path, b"");
            assert_eq!(st, 200, "write {i}: {b}");
        }
        assert!(h.actor.durable_snapshot_index >= 48);

        let mut rebooted = TestHarness::with_disk(1, 1, h.disk.clone());
        let (st_r, b_r) = rebooted.http_raw(100, "GET", "/_internal/app-floor/multi", b"");
        assert_eq!(st_r, 200);
        assert_eq!(
            AppFloorEntry::decode(&b_r),
            Some(e2),
            "AppFloor lost after ALKRCS02 snapshot reboot"
        );
        // Slice 17b-2: GET /_internal/app-floors returns all durable floors for cold-reboot reload.
        let (st_l, b_l) = rebooted.http_raw(101, "GET", "/_internal/app-floors", b"");
        assert_eq!(st_l, 200);
        let listed: Vec<_> = alakir_os_abi::AppFloorListIter::new(&b_l)
            .expect("valid app-floors list")
            .collect();
        assert_eq!(listed, vec![(b"multi".as_slice(), e2)]);
    }

    /// Slice 15: 3-node cluster follower forwards GET/POST `/_internal/app-floor/<app>`
    /// over `:9000` (`MSG_FLOOR_REQ`/`MSG_FLOOR_RESP`) to the leader and returns the answer.
    #[test]
    fn slice15_three_node_follower_forwards_app_floor_to_leader() {
        let mut nodes = [
            TestHarness::with_disk(1, 3, vec![[0u8; BLOCK_SIZE]; 64]),
            TestHarness::with_disk(2, 3, vec![[0u8; BLOCK_SIZE]; 64]),
            TestHarness::with_disk(3, 3, vec![[0u8; BLOCK_SIZE]; 64]),
        ];

        let pump = |nodes: &mut [TestHarness; 3]| {
            for _ in 0..32 {
                let mut msgs: Vec<(u64, u64, Vec<u8>)> = Vec::new();
                for idx in 0..3 {
                    let from = (idx + 1) as u64;
                    for (to, payload) in nodes[idx].sent_peers.drain(..) {
                        msgs.push((from, to, payload));
                    }
                }
                if msgs.is_empty() {
                    break;
                }
                for (from, to, payload) in msgs {
                    let dst = (to as usize).saturating_sub(1);
                    if dst < 3 {
                        nodes[dst].step(ActorInput::PeerMsg {
                            from,
                            payload: &payload,
                        });
                    }
                }
            }
        };

        // Tick node 1 until it wins election (and let heartbeats establish leader_id on followers).
        let mut now = 0u64;
        for _ in 0..40 {
            now += 100;
            nodes[0].step(ActorInput::Tick { now_ms: now });
            pump(&mut nodes);
            if nodes[0].actor.raft.as_ref().unwrap().role() == RaftRole::Leader
                && nodes[1].actor.raft.as_ref().unwrap().leader_id() == Some(NodeId(1))
                && nodes[2].actor.raft.as_ref().unwrap().leader_id() == Some(NodeId(1))
            {
                break;
            }
        }
        assert_eq!(
            nodes[0].actor.raft.as_ref().unwrap().role(),
            RaftRole::Leader,
            "node 1 should be leader"
        );
        assert_eq!(
            nodes[1].actor.raft.as_ref().unwrap().role(),
            RaftRole::Follower
        );

        // Send GET /_internal/app-floors to FOLLOWER node 3 BEFORE any apps exist (0 apps -> empty list).
        nodes[2].step(ActorInput::HttpReq {
            req_id: 500,
            method: b"GET",
            path: b"/_internal/app-floors",
            body: b"",
        });
        pump(&mut nodes);
        let reply_empty = nodes[2]
            .raw_replies
            .iter()
            .find(|(id, _, _)| *id == 500)
            .cloned()
            .expect("follower must reply to forwarded empty GET app-floors");
        assert_eq!(reply_empty.1, 200);
        assert_eq!(
            alakir_os_abi::AppFloorListIter::new(&reply_empty.2)
                .expect("valid empty list")
                .count(),
            0
        );

        // Send POST /_internal/app-floor/multi directly to FOLLOWER node 2!
        let e1 = AppFloorEntry {
            version: 1,
            format: APP_FORMAT_AP01,
            body_sha256: [0xAA; 32],
        };
        nodes[1].step(ActorInput::HttpReq {
            req_id: 501,
            method: b"POST",
            path: b"/_internal/app-floor/multi",
            body: &e1.encode(),
        });
        pump(&mut nodes);
        let reply_post = nodes[1]
            .raw_replies
            .iter()
            .find(|(id, _, _)| *id == 501)
            .cloned()
            .expect("follower must reply to forwarded POST app-floor");
        assert_eq!(reply_post.1, 200);
        assert_eq!(AppFloorEntry::decode(&reply_post.2), Some(e1));

        // Send GET /_internal/app-floor/multi to FOLLOWER node 3!
        nodes[2].step(ActorInput::HttpReq {
            req_id: 502,
            method: b"GET",
            path: b"/_internal/app-floor/multi",
            body: b"",
        });
        pump(&mut nodes);
        let reply_get = nodes[2]
            .raw_replies
            .iter()
            .find(|(id, _, _)| *id == 502)
            .cloned()
            .expect("follower must reply to forwarded GET app-floor");
        assert_eq!(reply_get.1, 200);
        assert_eq!(AppFloorEntry::decode(&reply_get.2), Some(e1));

        // Send GET /_internal/app-floors to FOLLOWER node 3 -> forwarded to leader!
        nodes[2].step(ActorInput::HttpReq {
            req_id: 503,
            method: b"GET",
            path: b"/_internal/app-floors",
            body: b"",
        });
        pump(&mut nodes);
        let reply_list = nodes[2]
            .raw_replies
            .iter()
            .find(|(id, _, _)| *id == 503)
            .cloned()
            .expect("follower must reply to forwarded GET app-floors");
        assert_eq!(reply_list.1, 200);
        let listed: Vec<_> = alakir_os_abi::AppFloorListIter::new(&reply_list.2)
            .expect("valid forwarded app-floors list")
            .collect();
        assert_eq!(listed, vec![(b"multi".as_slice(), e1)]);

        // Fill all 4 app floor slots with max-length (32-char) names and verify follower-forwarded
        // `GET /_internal/app-floors` still fits cleanly inside a single `:9000` `MSG_FLOOR_RESP`!
        let max_names = [
            "app-aaaaaaaaaaaaaaaaaaaaaaaaaaa1",
            "app-bbbbbbbbbbbbbbbbbbbbbbbbbbb2",
            "app-ccccccccccccccccccccccccccc3",
        ];
        for (idx, name) in max_names.iter().enumerate() {
            let entry = AppFloorEntry {
                version: (idx + 2) as u64,
                format: alakir_os_abi::APP_FORMAT_AP02,
                body_sha256: [(idx as u8) + 0xB0; 32],
            };
            let req_id = 510 + idx as u64;
            let path = format!("/_internal/app-floor/{name}");
            nodes[1].step(ActorInput::HttpReq {
                req_id,
                method: b"POST",
                path: path.as_bytes(),
                body: &entry.encode(),
            });
            pump(&mut nodes);
            let rep = nodes[1]
                .raw_replies
                .iter()
                .find(|(id, _, _)| *id == req_id)
                .cloned()
                .expect("follower must reply to max-len POST app-floor");
            assert_eq!(rep.1, 200);
        }
        nodes[2].step(ActorInput::HttpReq {
            req_id: 520,
            method: b"GET",
            path: b"/_internal/app-floors",
            body: b"",
        });
        pump(&mut nodes);
        let reply_full = nodes[2]
            .raw_replies
            .iter()
            .find(|(id, _, _)| *id == 520)
            .cloned()
            .expect("follower must reply to 4-app max-len GET app-floors");
        assert_eq!(reply_full.1, 200);
        let full_list: Vec<_> = alakir_os_abi::AppFloorListIter::new(&reply_full.2)
            .expect("valid 4-app max-len list")
            .collect();
        assert_eq!(full_list.len(), wal::MAX_APP_FLOORS);
    }
}
