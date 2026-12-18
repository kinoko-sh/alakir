#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]

//! Resident `core-raft` WebAssembly actor for AlakirOS (`wasm32-unknown-unknown`, zero host imports).
//!
//! Runs the real, unmodified `alakir_core::raft::RaftNode` + `alakir_core::state::ClusterState`
//! (Chubby leases with strictly monotonic fencing tokens & CAS-KV) inside Ring-3 Wasm, persisting
//! HardState (A/B CRC32C superblocks) and Raft log entries to raw 4 KiB VirtIO-Blk WAL blocks.

mod rpc;
mod wal;

#[cfg(target_arch = "wasm32")]
use std::cell::UnsafeCell;
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;

use alakir_core::raft::{
    HardState, LogEntry, LogPayload, MembershipConfig, PersistEffect, RaftConfig, RaftEffect,
    RaftEvent, RaftMsg, RaftNode, RaftRole,
};
use alakir_core::state::{ClusterState, Command, CommandOutcome};
use alakir_core::types::NodeId;
#[cfg(target_arch = "wasm32")]
use alakir_os_abi::decode_input;
use alakir_os_abi::{
    ActorInput, BLOCK_SIZE, CmdBatchWriter, EGRESS_TARGET_S3, FmtBuf, MAX_ACTOR_IO_LEN,
    MAX_EGRESS_BODY_LEN, MAX_HTTP_BODY_LEN,
};

const MAX_QUEUED_REQS: usize = 16;
const MAX_PENDING_SENDS: usize = 32;
const RAFT_TICK_MIN_INTERVAL_MS: u64 = 50;

#[derive(Clone, Copy, PartialEq, Eq)]
enum IoOp {
    ReadHardA,
    ReadHardB,
    ScanLog { next_idx: u64, prev_term: u64 },
    Write,
    Flush,
}

enum BootPhase {
    Uninitialized,
    Recovering {
        hard_a: Option<(u64, HardState)>,
        hard_b: Option<(u64, HardState)>,
        hard_state: HardState,
        entries: Vec<LogEntry<Command>>,
    },
    Running,
}

struct PendingWrite {
    lba: u64,
    block: Box<[u8; BLOCK_SIZE]>,
}

enum ProposalKind {
    KvCas { key: String },
    KvDelete,
    AcquireLease,
    RenewLease,
    ReleaseLease,
}

struct PendingProposal {
    req_id: u64,
    term: u64,
    kind: ProposalKind,
}

enum ReadKind {
    KvGet { key: String },
    LeaseGet { name: String },
}

struct PendingRead {
    req_id: u64,
    kind: ReadKind,
}

struct QueuedHttpReq {
    req_id: u64,
    method: String,
    path: String,
    body: Vec<u8>,
}

struct CoreRaftActor {
    node_id: Option<NodeId>,
    cluster_size: u8,
    phase: BootPhase,
    raft: Option<RaftNode<Command, ()>>,
    state: ClusterState,
    hard_state_seq: u64,
    max_wal_index: u64,
    last_applied: u64,
    clock_offset_ms: u64,
    now_ms: u64,
    last_raft_tick_ms: u64,
    next_io_id: u64,
    next_read_id: u64,
    io_inflight: Option<(u64, IoOp)>,
    pending_writes: VecDeque<PendingWrite>,
    needs_flush: bool,
    pending_sends: VecDeque<(u64, Vec<u8>)>,
    pending_apply: Vec<LogEntry<Command>>,
    pending_proposals: BTreeMap<u64, PendingProposal>,
    pending_reads: BTreeMap<u64, PendingRead>,
    pending_egress: BTreeMap<u64, u64>, // io_id -> http req_id
    ready_reads: Vec<(u64, u64)>,       // (read_id, read_index)
    queued_reqs: VecDeque<QueuedHttpReq>,
}

impl CoreRaftActor {
    fn new() -> Self {
        Self {
            node_id: None,
            cluster_size: 0,
            phase: BootPhase::Uninitialized,
            raft: None,
            state: ClusterState::new(),
            hard_state_seq: 0,
            max_wal_index: 0,
            last_applied: 0,
            clock_offset_ms: 0,
            now_ms: 0,
            last_raft_tick_ms: 0,
            next_io_id: 1,
            next_read_id: 1,
            io_inflight: None,
            pending_writes: VecDeque::new(),
            needs_flush: false,
            pending_sends: VecDeque::new(),
            pending_apply: Vec::new(),
            pending_proposals: BTreeMap::new(),
            pending_reads: BTreeMap::new(),
            pending_egress: BTreeMap::new(),
            ready_reads: Vec::new(),
            queued_reqs: VecDeque::new(),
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

    fn start_boot_recovery(&mut self, batch: &mut CmdBatchWriter<'_>) {
        if !matches!(self.phase, BootPhase::Uninitialized) || self.node_id.is_none() {
            return;
        }
        self.phase = BootPhase::Recovering {
            hard_a: None,
            hard_b: None,
            hard_state: HardState::default(),
            entries: Vec::new(),
        };
        let io_id = self.alloc_io_id();
        self.io_inflight = Some((io_id, IoOp::ReadHardA));
        let _ = batch.push_blk_read(io_id, wal::HARD_STATE_LBA_A);
    }

    fn finish_boot_recovery(
        &mut self,
        hard_state: HardState,
        entries: Vec<LogEntry<Command>>,
        batch: &mut CmdBatchWriter<'_>,
    ) {
        let Some(node_id) = self.node_id else {
            self.fail_all_pending(b"unconfigured node\n", batch);
            return;
        };
        self.max_wal_index = entries.last().map_or(0, |e| e.index);
        // Preserve logical lease clock monotonicity across cold reboots by seeding
        // `clock_offset_ms` from the highest timestamp committed in the recovered WAL.
        let mut max_ts = 0u64;
        for e in &entries {
            if let LogPayload::Command(cmd) = &e.payload {
                let ts = match cmd {
                    Command::KvCas { now_ms, .. }
                    | Command::AcquireLease { now_ms, .. }
                    | Command::RenewLease { now_ms, .. } => *now_ms,
                    _ => 0,
                };
                if ts > max_ts {
                    max_ts = ts;
                }
            }
        }
        self.clock_offset_ms = self.clock_offset_ms.max(max_ts);
        self.now_ms = self.now_ms.max(self.clock_offset_ms);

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
            None,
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

    /// Translate `RaftEffect`s into WAL writes, buffered sends, and buffered applies.
    /// Returns `false` (fail-closed) if any `PersistEffect` cannot be encoded or exceeds WAL capacity.
    #[must_use]
    fn ingest_raft_effects(&mut self, effects: Vec<RaftEffect<Command, ()>>) -> bool {
        for eff in effects {
            match eff {
                RaftEffect::Persist(PersistEffect::HardState(hs)) => {
                    self.hard_state_seq = self.hard_state_seq.saturating_add(1);
                    let mut block = Box::new([0u8; BLOCK_SIZE]);
                    wal::encode_hard_state(self.hard_state_seq, &hs, &mut block);
                    self.pending_writes.push_back(PendingWrite {
                        lba: wal::hard_state_lba_for_seq(self.hard_state_seq),
                        block,
                    });
                    self.needs_flush = true;
                }
                RaftEffect::Persist(PersistEffect::Entries(entries)) => {
                    for entry in entries {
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
                        self.pending_writes.push_back(PendingWrite { lba, block });
                        self.needs_flush = true;
                    }
                }
                RaftEffect::Persist(PersistEffect::TruncateEntriesFrom(from_idx)) => {
                    // Zero tail blocks high-to-low so a crash mid-truncate never leaves a hole
                    // before valid entries and replacement writes cannot resurrect truncated tail entries.
                    if from_idx > 0 && self.max_wal_index >= from_idx {
                        let top = self.max_wal_index.min(wal::MAX_WAL_ENTRIES);
                        for idx in (from_idx..=top).rev() {
                            if let Some(lba) = wal::entry_lba(idx) {
                                self.pending_writes.push_back(PendingWrite {
                                    lba,
                                    block: Box::new([0u8; BLOCK_SIZE]),
                                });
                                self.needs_flush = true;
                            }
                        }
                        self.max_wal_index = from_idx.saturating_sub(1);
                    }
                }
                RaftEffect::Persist(PersistEffect::Snapshot(_)) => {}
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
                RaftEffect::ApplySnapshot(_) | RaftEffect::BecameLeader { .. } => {}
            }
        }
        true
    }

    /// Fail all pending work and reset strictly back to cold WAL recovery so a disk error can
    /// never leave split-brain in-memory `RaftNode`/`ClusterState` or reissue fencing tokens.
    fn fail_all_pending(&mut self, msg: &[u8], batch: &mut CmdBatchWriter<'_>) {
        self.phase = BootPhase::Uninitialized;
        self.raft = None;
        self.state = ClusterState::new();
        self.last_applied = 0;
        self.hard_state_seq = 0;
        self.max_wal_index = 0;
        self.io_inflight = None;
        self.pending_writes.clear();
        self.needs_flush = false;
        self.pending_sends.clear();
        self.pending_apply.clear();
        let proposals = core::mem::take(&mut self.pending_proposals);
        for (_, p) in proposals {
            let _ = batch.push_reply_http(p.req_id, 500, msg);
        }
        let reads = core::mem::take(&mut self.pending_reads);
        for (_, r) in reads {
            let _ = batch.push_reply_http(r.req_id, 500, msg);
        }
        let egress = core::mem::take(&mut self.pending_egress);
        for (_, req_id) in egress {
            let _ = batch.push_reply_http(req_id, 500, msg);
        }
        self.ready_reads.clear();
        while let Some(q) = self.queued_reqs.pop_front() {
            let _ = batch.push_reply_http(q.req_id, 500, msg);
        }
    }

    /// Strict durability pump:
    /// 1. Drain all `pending_writes` one 4 KiB block at a time (fits inside 8 KiB `OUT_BUF`).
    /// 2. Issue `BlockFlush` and wait for `BlockFlushDone`.
    /// 3. ONLY after flush succeeds, apply `pending_apply` to `ClusterState`, reply to committed
    ///    proposals, serve linearizable reads, and dequeue the next HTTP request!
    fn pump(&mut self, batch: &mut CmdBatchWriter<'_>) {
        if !matches!(self.phase, BootPhase::Running) {
            return;
        }
        loop {
            if self.io_inflight.is_some() {
                return;
            }
            if let Some(w) = self.pending_writes.pop_front() {
                if batch.remaining_bytes() < BLOCK_SIZE + 32 {
                    self.pending_writes.push_front(w);
                    return;
                }
                let io_id = self.alloc_io_id();
                self.io_inflight = Some((io_id, IoOp::Write));
                let _ = batch.push_blk_write(io_id, w.lba, &w.block);
                return;
            }
            if self.needs_flush {
                if batch.remaining_bytes() < 32 {
                    return;
                }
                self.needs_flush = false;
                let io_id = self.alloc_io_id();
                self.io_inflight = Some((io_id, IoOp::Flush));
                let _ = batch.push_blk_flush(io_id);
                return;
            }

            // WAL is 100% durably flushed: safe to transmit peer RPCs (Raft §5 ordering),
            // apply committed entries, and reply!
            for _ in 0..4 {
                let Some((to, payload)) = self.pending_sends.pop_front() else {
                    break;
                };
                if !batch.push_send_peer(to, &payload) {
                    self.pending_sends.push_front((to, payload));
                    return;
                }
            }

            if !self.pending_apply.is_empty() {
                let entries = core::mem::take(&mut self.pending_apply);
                for entry in entries {
                    let outcome = match &entry.payload {
                        LogPayload::Command(cmd) => self.state.apply_mut(cmd),
                        LogPayload::Noop | LogPayload::Config(_) => CommandOutcome::Ok,
                    };
                    if entry.index > self.last_applied {
                        self.last_applied = entry.index;
                    }
                    if let Some(prop) = self.pending_proposals.remove(&entry.index) {
                        if prop.term == entry.term {
                            reply_proposal(prop, entry.index, outcome, batch);
                        } else {
                            let _ = batch.push_reply_http(prop.req_id, 503, b"proposal overwritten\n");
                        }
                    }
                }
            }

            // If leadership was lost, fail any uncommitted proposals/reads immediately.
            if self
                .raft
                .as_ref()
                .is_some_and(|r| r.role() != RaftRole::Leader)
            {
                let props = core::mem::take(&mut self.pending_proposals);
                for (_, p) in props {
                    let _ = batch.push_reply_http(p.req_id, 503, b"not leader\n");
                }
                let reads = core::mem::take(&mut self.pending_reads);
                for (_, r) in reads {
                    let _ = batch.push_reply_http(r.req_id, 503, b"not leader\n");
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
                            self.reply_read(pr, batch);
                        }
                    } else {
                        still_waiting.push((read_id, read_index));
                    }
                }
                self.ready_reads = still_waiting;
            }

            // Dequeue next HTTP request ONLY while `OUT_BUF` still has guaranteed room for a
            // full 4 KiB BlockWrite + HTTP reply (prevents `CmdBatchWriter` overflow).
            if batch.remaining_bytes() < BLOCK_SIZE + 64 + MAX_HTTP_BODY_LEN {
                return;
            }
            let Some(q) = self.queued_reqs.pop_front() else {
                return;
            };
            self.dispatch_http(q.req_id, &q.method, &q.path, &q.body, batch);
            // Loop back to immediately submit any WAL writes generated by `dispatch_http`.
        }
    }

    fn reply_status(&self, req_id: u64, batch: &mut CmdBatchWriter<'_>) {
        let Some(raft) = self.raft.as_ref() else {
            let _ = batch.push_reply_http(req_id, 503, b"not ready\n");
            return;
        };
        let role = match raft.role() {
            RaftRole::Leader => "Leader",
            RaftRole::Follower => "Follower",
            RaftRole::Candidate => "Candidate",
            RaftRole::PreCandidate => "PreCandidate",
        };
        let leader = raft.leader_id().map_or(0, |id| id.0);
        let mut buf = FmtBuf::<256>::new();
        let _ = writeln!(
            buf,
            "role={role} term={} leader={leader} commit={} applied={} node={} kv={} leases={}",
            raft.current_term(),
            raft.commit_index(),
            self.last_applied,
            raft.id.0,
            self.state.kv.len(),
            self.state.leases.len(),
        );
        let _ = batch.push_reply_http(req_id, 200, buf.as_bytes());
    }

    fn reply_read(&self, pr: PendingRead, batch: &mut CmdBatchWriter<'_>) {
        let mut buf = FmtBuf::<MAX_HTTP_BODY_LEN>::new();
        match pr.kind {
            ReadKind::KvGet { key } => {
                if let Some(entry) = self.state.kv.get(&key) {
                    let val = core::str::from_utf8(&entry.value).unwrap_or("<bin>");
                    let _ = writeln!(buf, "kv key={key} val={val} ver={}", entry.version);
                    let _ = batch.push_reply_http(pr.req_id, 200, buf.as_bytes());
                } else {
                    let _ = batch.push_reply_http(pr.req_id, 404, b"not found\n");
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
                    let _ = batch.push_reply_http(pr.req_id, 200, buf.as_bytes());
                } else {
                    let _ = batch.push_reply_http(pr.req_id, 404, b"not found\n");
                }
            }
        }
    }

    fn start_read_index(&mut self, req_id: u64, kind: ReadKind, batch: &mut CmdBatchWriter<'_>) {
        let read_id = self.alloc_read_id();
        let Some(raft) = self.raft.as_mut() else {
            let _ = batch.push_reply_http(req_id, 503, b"not ready\n");
            return;
        };
        if !raft.can_serve_linearizable_read() {
            let _ = batch.push_reply_http(req_id, 503, b"not leader\n");
            return;
        }
        let effs = raft.step(RaftEvent::ReadIndex(read_id));
        self.pending_reads
            .insert(read_id, PendingRead { req_id, kind });
        if !self.ingest_raft_effects(effs) {
            self.fail_all_pending(b"wal error\n", batch);
        }
    }

    fn propose_cmd(
        &mut self,
        req_id: u64,
        cmd: Command,
        kind: ProposalKind,
        batch: &mut CmdBatchWriter<'_>,
    ) {
        if !wal::validate_command(&cmd) {
            let _ = batch.push_reply_http(req_id, 400, b"invalid command args\n");
            return;
        }
        let Some(raft) = self.raft.as_mut() else {
            let _ = batch.push_reply_http(req_id, 503, b"not ready\n");
            return;
        };
        if raft.role() != RaftRole::Leader {
            let _ = batch.push_reply_http(req_id, 503, b"not leader\n");
            return;
        }
        let next_idx = raft.last_log_index().saturating_add(1);
        // Reserve the final WAL slot so a post-reboot leader election Noop always fits.
        if next_idx >= wal::MAX_WAL_ENTRIES || wal::entry_lba(next_idx).is_none() {
            let _ = batch.push_reply_http(req_id, 507, b"wal full\n");
            return;
        }
        let proposed_term = raft.current_term();
        let effs = raft.step(RaftEvent::Propose(cmd));
        let proposed_idx = raft.last_log_index();
        if proposed_idx != next_idx {
            let _ = batch.push_reply_http(req_id, 503, b"propose rejected\n");
            return;
        }
        self.pending_proposals.insert(
            proposed_idx,
            PendingProposal {
                req_id,
                term: proposed_term,
                kind,
            },
        );
        if !self.ingest_raft_effects(effs) {
            self.fail_all_pending(b"wal encode error\n", batch);
        }
    }

    fn dispatch_http(
        &mut self,
        req_id: u64,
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

        if method == "GET" && path == "/raft/status" {
            if query.is_some() {
                let _ = batch.push_reply_http(req_id, 400, b"unexpected query\n");
                return;
            }
            self.reply_status(req_id, batch);
            return;
        }

        // Capability-gated S3 object storage egress (`POST /raft/s3/<key>` with body, `GET /raft/s3/<key>`).
        if let Some(key) = path.strip_prefix("/raft/s3/") {
            let valid_key = !key.is_empty()
                && key.len() <= 128
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
            if query.is_some() || !valid_key {
                let _ = batch.push_reply_http(req_id, 400, b"bad s3 key\n");
                return;
            }
            let s3_path = format!("/alakir-os/{key}");
            match method {
                "POST" | "PUT" => {
                    if body.is_empty() || body.len() > MAX_EGRESS_BODY_LEN {
                        let _ = batch.push_reply_http(req_id, 400, b"bad s3 body\n");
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
                        self.pending_egress.insert(io_id, req_id);
                    } else {
                        let _ = batch.push_reply_http(req_id, 503, b"egress busy\n");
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
                        self.pending_egress.insert(io_id, req_id);
                    } else {
                        let _ = batch.push_reply_http(req_id, 503, b"egress busy\n");
                    }
                }
                _ => {
                    let _ = batch.push_reply_http(req_id, 405, b"method not allowed\n");
                }
            }
            return;
        }

        if let Some(rest) = path.strip_prefix("/raft/kv/") {
            match method {
                "GET" => {
                    if query.is_some() || rest.is_empty() || rest.contains('/') {
                        let _ = batch.push_reply_http(req_id, 400, b"bad key\n");
                        return;
                    }
                    self.start_read_index(
                        req_id,
                        ReadKind::KvGet {
                            key: rest.to_string(),
                        },
                        batch,
                    );
                }
                "POST" => {
                    let Some(expected_version) = cas_expected else {
                        let _ = batch.push_reply_http(req_id, 400, b"bad cas query\n");
                        return;
                    };
                    // Support BOTH `POST /raft/kv/<k>/<v>` AND `POST /raft/kv/<k>` with HTTP body!
                    let (key, val_bytes): (&str, &[u8]) = if let Some((k, v)) = rest.split_once('/')
                    {
                        if !body.is_empty() || v.is_empty() || v.contains('/') {
                            let _ = batch.push_reply_http(req_id, 400, b"bad kv args\n");
                            return;
                        }
                        (k, v.as_bytes())
                    } else {
                        if body.is_empty() {
                            let _ =
                                batch.push_reply_http(req_id, 400, b"expected /raft/kv/<k>/<v> or body\n");
                            return;
                        }
                        (rest, body)
                    };
                    if key.is_empty() {
                        let _ = batch.push_reply_http(req_id, 400, b"bad kv args\n");
                        return;
                    }
                    self.propose_cmd(
                        req_id,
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
                        let _ = batch.push_reply_http(req_id, 400, b"bad cas query\n");
                        return;
                    };
                    if rest.is_empty() || rest.contains('/') {
                        let _ = batch.push_reply_http(req_id, 400, b"bad key\n");
                        return;
                    }
                    self.propose_cmd(
                        req_id,
                        Command::KvDelete {
                            key: rest.to_string(),
                            expected_version,
                        },
                        ProposalKind::KvDelete,
                        batch,
                    );
                }
                _ => {
                    let _ = batch.push_reply_http(req_id, 405, b"method not allowed\n");
                }
            }
            return;
        }

        if let Some(rest) = path.strip_prefix("/raft/lease/") {
            if query.is_some() {
                let _ = batch.push_reply_http(req_id, 400, b"unexpected query\n");
                return;
            }
            if method == "GET" {
                if rest.is_empty() || rest.contains('/') {
                    let _ = batch.push_reply_http(req_id, 400, b"bad lease name\n");
                    return;
                }
                self.start_read_index(
                    req_id,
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
                            let _ = batch.push_reply_http(req_id, 400, b"bad ttl\n");
                            return;
                        };
                        self.propose_cmd(
                            req_id,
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
                            let _ = batch.push_reply_http(req_id, 400, b"bad acquire args\n");
                            return;
                        };
                        self.propose_cmd(
                            req_id,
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
                            let _ = batch.push_reply_http(req_id, 400, b"bad renew args\n");
                            return;
                        };
                        self.propose_cmd(
                            req_id,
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
                            let _ = batch.push_reply_http(req_id, 400, b"bad fence\n");
                            return;
                        };
                        self.propose_cmd(
                            req_id,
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
                        let _ = batch.push_reply_http(req_id, 400, b"bad lease route\n");
                        return;
                    }
                }
            }
            let _ = batch.push_reply_http(req_id, 405, b"method not allowed\n");
            return;
        }

        let _ = batch.push_reply_http(req_id, 404, b"not found\n");
    }

    fn handle_input(&mut self, input: ActorInput<'_>, out: &mut [u8; MAX_ACTOR_IO_LEN]) -> usize {
        let mut batch = CmdBatchWriter::new(out);

        match input {
            ActorInput::ClusterCfg {
                node_id,
                cluster_size,
            } => {
                if self.node_id.is_none() && (1..=3).contains(&node_id) && (1..=3).contains(&cluster_size) {
                    self.node_id = Some(NodeId(node_id));
                    self.cluster_size = cluster_size;
                    self.start_boot_recovery(&mut batch);
                }
            }
            ActorInput::PeerMsg { from, payload } => {
                if matches!(self.phase, BootPhase::Running)
                    && let Some(msg) = rpc::decode_raft_msg(payload)
                    && let Some(raft) = self.raft.as_mut()
                {
                    // Bind Raft payload `candidate_id` / `leader_id` strictly to the mTLS-verified `from`.
                    let sender_ok = match &msg {
                        RaftMsg::VoteReq(r) => r.candidate_id == NodeId(from),
                        RaftMsg::AppendReq(r) => r.leader_id == NodeId(from),
                        _ => true,
                    };
                    if !sender_ok {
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
            ActorInput::EgressDone {
                io_id,
                status,
                body,
            } => {
                if let Some(req_id) = self.pending_egress.remove(&io_id) {
                    if status == 0 {
                        let _ = batch.push_reply_http(req_id, 502, b"s3 egress error\n");
                    } else {
                        let take = body.len().min(MAX_HTTP_BODY_LEN);
                        let _ = batch.push_reply_http(req_id, status, &body[..take]);
                    }
                }
            }
            ActorInput::Tick { now_ms } => {
                let adjusted = self.clock_offset_ms.saturating_add(now_ms);
                if adjusted > self.now_ms {
                    self.now_ms = adjusted;
                }
                match self.phase {
                    BootPhase::Uninitialized | BootPhase::Recovering { .. } => {}
                    BootPhase::Running => {
                        // Rate-limit `RaftEvent::Tick` to >= 50 ms so high-rate HTTP clock syncs
                        // never accelerate Raft election/heartbeat ticks.
                        if self.now_ms >= self.last_raft_tick_ms.saturating_add(RAFT_TICK_MIN_INTERVAL_MS)
                            && let Some(raft) = self.raft.as_mut()
                        {
                            self.last_raft_tick_ms = self.now_ms;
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
                    let _ = batch.push_reply_http(req_id, 400, b"non-utf8 request\n");
                    return batch.finish().unwrap_or(0);
                };
                if self.queued_reqs.len() >= MAX_QUEUED_REQS {
                    let _ = batch.push_reply_http(req_id, 503, b"raft queue full\n");
                    return batch.finish().unwrap_or(0);
                }
                self.queued_reqs.push_back(QueuedHttpReq {
                    req_id,
                    method: m.to_string(),
                    path: p.to_string(),
                    body: body.to_vec(),
                });
                if matches!(self.phase, BootPhase::Uninitialized) {
                    // Only recover once trusted `ClusterCfg` has arrived (never default to 1-node Leader!).
                    if self.node_id.is_some() {
                        self.start_boot_recovery(&mut batch);
                    }
                } else {
                    self.pump(&mut batch);
                }
            }
            ActorInput::BlockReadDone { io_id, ok, data } => {
                let Some((exp_id, op)) = self.io_inflight else {
                    return batch.finish().unwrap_or(0);
                };
                if exp_id != io_id
                    || !matches!(
                        op,
                        IoOp::ReadHardA | IoOp::ReadHardB | IoOp::ScanLog { .. }
                    )
                {
                    return batch.finish().unwrap_or(0);
                }
                self.io_inflight = None;

                if !ok {
                    self.phase = BootPhase::Uninitialized;
                    self.fail_all_pending(b"wal read error\n", &mut batch);
                    return batch.finish().unwrap_or(0);
                }

                match op {
                    IoOp::ReadHardA => {
                        if let BootPhase::Recovering { hard_a, .. } = &mut self.phase {
                            *hard_a = wal::decode_hard_state(data);
                        }
                        let next_id = self.alloc_io_id();
                        self.io_inflight = Some((next_id, IoOp::ReadHardB));
                        let _ = batch.push_blk_read(next_id, wal::HARD_STATE_LBA_B);
                    }
                    IoOp::ReadHardB => {
                        if let BootPhase::Recovering {
                            hard_a,
                            hard_b,
                            hard_state,
                            ..
                        } = &mut self.phase
                        {
                            *hard_b = wal::decode_hard_state(data);
                            let (seq, hs) = wal::pick_latest_hard_state(hard_a.clone(), hard_b.clone());
                            self.hard_state_seq = seq;
                            *hard_state = hs;
                        }
                        let next_id = self.alloc_io_id();
                        self.io_inflight = Some((
                            next_id,
                            IoOp::ScanLog {
                                next_idx: 1,
                                prev_term: 0,
                            },
                        ));
                        let _ = batch.push_blk_read(next_id, wal::LOG_BASE_LBA);
                    }
                    IoOp::ScanLog {
                        next_idx,
                        prev_term,
                    } => {
                        let done = if let BootPhase::Recovering {
                            hard_state,
                            entries,
                            ..
                        } = &mut self.phase
                        {
                            match wal::decode_entry(data) {
                                Some(e)
                                    if e.index == next_idx
                                        && e.term > 0
                                        && e.term >= prev_term
                                        && e.term <= hard_state.current_term =>
                                {
                                    let next_prev_term = e.term;
                                    entries.push(e);
                                    if let Some(next_lba) = wal::entry_lba(next_idx + 1) {
                                        let next_id = self.alloc_io_id();
                                        self.io_inflight = Some((
                                            next_id,
                                            IoOp::ScanLog {
                                                next_idx: next_idx + 1,
                                                prev_term: next_prev_term,
                                            },
                                        ));
                                        let _ = batch.push_blk_read(next_id, next_lba);
                                        None
                                    } else {
                                        Some((
                                            hard_state.clone(),
                                            core::mem::take(entries),
                                        ))
                                    }
                                }
                                _ => Some((hard_state.clone(), core::mem::take(entries))),
                            }
                        } else {
                            None
                        };

                        if let Some((hs, entries)) = done {
                            self.finish_boot_recovery(hs, entries, &mut batch);
                            self.pump(&mut batch);
                        }
                    }
                    IoOp::Write | IoOp::Flush => {}
                }
            }
            ActorInput::BlockWriteDone { io_id, ok } => {
                if self.io_inflight != Some((io_id, IoOp::Write)) {
                    return batch.finish().unwrap_or(0);
                }
                self.io_inflight = None;
                if !ok {
                    self.fail_all_pending(b"wal write error\n", &mut batch);
                } else {
                    self.pump(&mut batch);
                }
            }
            ActorInput::BlockFlushDone { io_id, ok } => {
                if self.io_inflight != Some((io_id, IoOp::Flush)) {
                    return batch.finish().unwrap_or(0);
                }
                self.io_inflight = None;
                if !ok {
                    self.fail_all_pending(b"wal flush error\n", &mut batch);
                } else {
                    self.pump(&mut batch);
                }
            }
            ActorInput::PgQuery { .. } => {}
        }

        batch.finish().unwrap_or(0)
    }
}

fn parse_cas_query(q: &str) -> Option<u64> {
    let val = q.strip_prefix("cas=")?;
    val.parse::<u64>().ok()
}

fn reply_proposal(
    prop: PendingProposal,
    log_idx: u64,
    outcome: CommandOutcome,
    batch: &mut CmdBatchWriter<'_>,
) {
    let mut buf = FmtBuf::<MAX_HTTP_BODY_LEN>::new();
    match (prop.kind, outcome) {
        (ProposalKind::KvCas { key }, CommandOutcome::Kv(entry)) => {
            let val = core::str::from_utf8(&entry.value).unwrap_or("<bin>");
            let _ = writeln!(buf, "kv key={key} val={val} ver={} idx={log_idx}", entry.version);
            let _ = batch.push_reply_http(prop.req_id, 200, buf.as_bytes());
        }
        (ProposalKind::KvDelete, CommandOutcome::Ok) => {
            let _ = writeln!(buf, "deleted idx={log_idx}");
            let _ = batch.push_reply_http(prop.req_id, 200, buf.as_bytes());
        }
        (ProposalKind::AcquireLease | ProposalKind::RenewLease, CommandOutcome::Lease(lease)) => {
            let _ = writeln!(
                buf,
                "lease name={} holder={} fence={} exp={} idx={log_idx}",
                lease.name, lease.holder, lease.fence_token, lease.expires_at_ms
            );
            let _ = batch.push_reply_http(prop.req_id, 200, buf.as_bytes());
        }
        (ProposalKind::ReleaseLease, CommandOutcome::Ok) => {
            let _ = writeln!(buf, "released idx={log_idx}");
            let _ = batch.push_reply_http(prop.req_id, 200, buf.as_bytes());
        }
        (_, CommandOutcome::LeaseStale { high_water_mark }) => {
            let _ = writeln!(buf, "stale hwm={high_water_mark}");
            let _ = batch.push_reply_http(prop.req_id, 409, buf.as_bytes());
        }
        (_, CommandOutcome::Conflict) => {
            let _ = batch.push_reply_http(prop.req_id, 409, b"conflict\n");
        }
        _ => {
            let _ = batch.push_reply_http(prop.req_id, 500, b"unexpected outcome\n");
        }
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
    static ACTOR: WasmCell<Option<CoreRaftActor>> = WasmCell(UnsafeCell::new(None));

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
            let batch = CmdBatchWriter::new(out);
            let n = batch.finish().unwrap_or(0);
            return ((out.as_ptr() as u32 as u64) << 32) | (n as u64);
        }

        let input_bytes = unsafe { &(&*IN_BUF.0.get())[..len_usize] };
        let actor_slot = unsafe { &mut *ACTOR.0.get() };
        let actor = actor_slot.get_or_insert_with(CoreRaftActor::new);

        let out_len = match decode_input(input_bytes) {
            Some(ev) => actor.handle_input(ev, out),
            None => {
                let batch = CmdBatchWriter::new(out);
                batch.finish().unwrap_or(0)
            }
        };
        ((out.as_ptr() as u32 as u64) << 32) | (out_len as u64)
    }

    /// Export minimal 48-byte snapshot (durable state lives on the Raft WAL and replays on start).
    #[unsafe(no_mangle)]
    pub extern "C" fn alakir_export_state() -> u64 {
        let out = unsafe { &mut *OUT_BUF.0.get() };
        out[0..48].fill(0);
        out[0..4].copy_from_slice(&1u32.to_le_bytes());
        ((out.as_ptr() as u32 as u64) << 32) | 48u64
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn alakir_import_state(ptr: u32, len: u32) -> u32 {
        let expected_ptr = IN_BUF.0.get() as u32;
        if ptr != expected_ptr || len != 48 {
            return 0;
        }
        1
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn alakir_healthcheck() -> u32 {
        1
    }
}
