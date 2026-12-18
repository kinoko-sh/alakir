//! Crash-safe 4 KiB raw-block WAL + A/B Snapshot codec for `core-raft` (zero filesystem, CRC32C-verified).
//!
//! Actor-relative LBA layout (64 blocks = 256 KiB):
//! - LBA `0`, `1`: ping-pong A/B `HardState` superblock (`ALKRRF01`)
//! - LBA `2`, `3`: ping-pong A/B `Snapshot<Vec<u8>>` superblock (`ALKRSN01`)
//! - LBA `4..64`: 60-slot ring-buffer Raft `LogEntry<Command>` blocks (`ALKRLE01`, 1 entry per 4 KiB block)

use std::collections::{BTreeMap, BTreeSet};

use alakir_core::raft::{
    ConfigChange, HardState, LogEntry, LogPayload, MembershipConfig, Snapshot,
};
use alakir_core::state::{ClusterState, Command};
use alakir_core::types::{KvEntry, Lease, NodeId};
use alakir_os_abi::{
    APP_FORMAT_AP01, APP_FORMAT_WM01, BLOCK_SIZE, MAX_DEPLOY_APP_NAME_LEN, crc32c, crc32c_update,
    is_valid_app_name,
};

pub const HARD_STATE_LBA_A: u64 = 0;
pub const HARD_STATE_LBA_B: u64 = 1;
pub const SNAPSHOT_LBA_A: u64 = 2;
pub const SNAPSHOT_LBA_B: u64 = 3;
pub const LOG_BASE_LBA: u64 = 4;
pub const WAL_SLOTS: u64 = 60; // LBAs 4..64 (ring buffer compacted via A/B Snapshot!)
pub const MAX_SNAPSHOT_DATA_LEN: usize = 890; // Fits inside 960B InstallSnapshot RPC frame (37B hdr)
pub const APP_FLOORS_RESERVED_BYTES: usize = 300; // Guarantees 4 max-len (32B) AppFloor entries
pub const MAX_APP_FLOORS: usize = 4;

const HARD_STATE_MAGIC: &[u8; 8] = b"ALKRRF01";
const SNAPSHOT_MAGIC: &[u8; 8] = b"ALKRSN01";
const CLUSTER_STATE_MAGIC_V1: &[u8; 8] = b"ALKRCS01";
const CLUSTER_STATE_MAGIC_V2: &[u8; 8] = b"ALKRCS02";
const LOG_ENTRY_MAGIC: &[u8; 8] = b"ALKRLE01";

const PAYLOAD_NOOP: u8 = 0;
const PAYLOAD_CONFIG: u8 = 1;
const PAYLOAD_KV_CAS: u8 = 2;
const PAYLOAD_KV_DELETE: u8 = 3;
const PAYLOAD_ACQUIRE_LEASE: u8 = 4;
const PAYLOAD_RENEW_LEASE: u8 = 5;
const PAYLOAD_RELEASE_LEASE: u8 = 6;
const PAYLOAD_SET_APP_FLOOR: u8 = 7;

pub const APP_FLOOR_WIRE_LEN: usize = 8 + 1 + 32; // version: u64 + format: u8 + body_sha256: [u8; 32]

/// Persisted monotonic per-app deployment version floor replicated in `core-raft`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppFloorEntry {
    pub version: u64,
    pub format: u8,
    pub body_sha256: [u8; 32],
}

impl AppFloorEntry {
    pub fn encode_wire(&self) -> [u8; APP_FLOOR_WIRE_LEN] {
        let mut out = [0u8; APP_FLOOR_WIRE_LEN];
        out[0..8].copy_from_slice(&self.version.to_le_bytes());
        out[8] = self.format;
        out[9..41].copy_from_slice(&self.body_sha256);
        out
    }

    pub fn decode_wire(buf: &[u8]) -> Option<Self> {
        if buf.len() != APP_FLOOR_WIRE_LEN {
            return None;
        }
        let version = u64::from_le_bytes(buf[0..8].try_into().ok()?);
        let format = buf[8];
        if version == 0
            || version > u64::from(u32::MAX)
            || !matches!(format, APP_FORMAT_WM01 | APP_FORMAT_AP01)
        {
            return None;
        }
        let body_sha256: [u8; 32] = buf[9..41].try_into().ok()?;
        Some(Self {
            version,
            format,
            body_sha256,
        })
    }
}

/// Replicated command envelope for `core-raft` (wrapping `alakir_core::state::Command` plus
/// internal authenticated `AppFloor` CAS mutations).
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum RaftCmd {
    Core(Command),
    SetAppFloor {
        app: String,
        entry: AppFloorEntry,
    },
}

/// Atomic CAS at Raft `apply` time:
/// - Rejects `ALKRAP01 -> ALKRWM01` downgrade.
/// - Accepts iff `new.version > existing.version` OR `(same version && same format && same body_sha256)`.
pub fn apply_app_floor(
    floors: &mut BTreeMap<String, AppFloorEntry>,
    app: &str,
    new: AppFloorEntry,
) -> bool {
    if new.version == 0
        || new.version > u64::from(u32::MAX)
        || !matches!(new.format, APP_FORMAT_WM01 | APP_FORMAT_AP01)
        || !is_valid_app_name(app.as_bytes())
    {
        return false;
    }
    if let Some(existing) = floors.get(app) {
        if existing.format == APP_FORMAT_AP01 && new.format == APP_FORMAT_WM01 {
            return false;
        }
        if new.version > existing.version {
            floors.insert(String::from(app), new);
            true
        } else {
            new.version == existing.version
                && new.format == existing.format
                && new.body_sha256 == existing.body_sha256
        }
    } else if floors.len() >= MAX_APP_FLOORS {
        false
    } else {
        floors.insert(String::from(app), new);
        true
    }
}

pub const MAX_STR_LEN: usize = 128;
pub const MAX_VAL_LEN: usize = 512;
pub const MAX_LEASE_TTL_MS: u64 = 300_000;

/// Validate that `cmd` is supported by the WAL codec, has non-empty identifiers, and fits
/// strictly inside both the 4 KiB WAL block and `MAX_HTTP_BODY_LEN` (768 B) formatted replies.
pub fn validate_command(cmd: &Command) -> bool {
    match cmd {
        Command::KvCas { key, value, .. } => {
            !key.is_empty() && key.len() <= MAX_STR_LEN && value.len() <= MAX_VAL_LEN
        }
        Command::KvDelete { key, .. } => !key.is_empty() && key.len() <= MAX_STR_LEN,
        Command::AcquireLease {
            name,
            holder,
            ttl_ms,
            ..
        }
        | Command::RenewLease {
            name,
            holder,
            ttl_ms,
            ..
        } => {
            !name.is_empty()
                && !holder.is_empty()
                && name.len() <= MAX_STR_LEN
                && holder.len() <= MAX_STR_LEN
                && *ttl_ms > 0
                && *ttl_ms <= MAX_LEASE_TTL_MS
        }
        Command::ReleaseLease { name, holder, .. } => {
            !name.is_empty()
                && !holder.is_empty()
                && name.len() <= MAX_STR_LEN
                && holder.len() <= MAX_STR_LEN
        }
        _ => false,
    }
}

pub const fn hard_state_lba_for_seq(seq: u64) -> u64 {
    if seq & 1 == 1 {
        HARD_STATE_LBA_A
    } else {
        HARD_STATE_LBA_B
    }
}

pub const fn snapshot_lba_for_seq(seq: u64) -> u64 {
    if seq & 1 == 1 {
        SNAPSHOT_LBA_A
    } else {
        SNAPSHOT_LBA_B
    }
}

/// Map any non-zero Raft log index into its ring-buffer LBA in `4..64`.
pub const fn entry_lba(index: u64) -> Option<u64> {
    if index == 0 {
        return None;
    }
    Some(LOG_BASE_LBA + ((index - 1) % WAL_SLOTS))
}

/// Encode Raft `HardState` + monotonic A/B `seq` into a zeroed 4 KiB block with trailing CRC32C.
pub fn encode_hard_state(seq: u64, hs: &HardState, block: &mut [u8; BLOCK_SIZE]) {
    block.fill(0);
    block[0..8].copy_from_slice(HARD_STATE_MAGIC);
    block[8..16].copy_from_slice(&seq.to_le_bytes());
    block[16..24].copy_from_slice(&hs.current_term.to_le_bytes());
    match hs.voted_for {
        Some(NodeId(id)) => {
            block[24] = 1;
            block[32..40].copy_from_slice(&id.to_le_bytes());
        }
        None => {
            block[24] = 0;
        }
    }
    let crc = crc32c(&block[0..40]);
    block[40..44].copy_from_slice(&crc.to_le_bytes());
}

/// Decode and CRC32C-verify a `HardState` superblock. Returns `None` on fresh/corrupt/torn blocks.
pub fn decode_hard_state(block: &[u8; BLOCK_SIZE]) -> Option<(u64, HardState)> {
    if &block[0..8] != HARD_STATE_MAGIC {
        return None;
    }
    let expected_crc = u32::from_le_bytes(block[40..44].try_into().ok()?);
    if crc32c(&block[0..40]) != expected_crc {
        return None;
    }
    let seq = u64::from_le_bytes(block[8..16].try_into().ok()?);
    if seq == 0 {
        return None;
    }
    let current_term = u64::from_le_bytes(block[16..24].try_into().ok()?);
    let voted_for = match block[24] {
        0 => None,
        1 => Some(NodeId(u64::from_le_bytes(block[32..40].try_into().ok()?))),
        _ => return None,
    };
    Some((
        seq,
        HardState {
            current_term,
            voted_for,
        },
    ))
}

pub fn pick_latest_hard_state(
    a: Option<(u64, HardState)>,
    b: Option<(u64, HardState)>,
) -> (u64, HardState) {
    match (a, b) {
        (Some(xa), Some(xb)) => {
            if xb.0 > xa.0 {
                xb
            } else {
                xa
            }
        }
        (Some(xa), None) => xa,
        (None, Some(xb)) => xb,
        (None, None) => (0, HardState::default()),
    }
}

struct Enc<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Enc<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn put_u8(&mut self, v: u8) -> Option<()> {
        *self.buf.get_mut(self.pos)? = v;
        self.pos += 1;
        Some(())
    }

    fn put_u16(&mut self, v: u16) -> Option<()> {
        let end = self.pos.checked_add(2)?;
        self.buf.get_mut(self.pos..end)?.copy_from_slice(&v.to_le_bytes());
        self.pos = end;
        Some(())
    }

    fn put_u64(&mut self, v: u64) -> Option<()> {
        let end = self.pos.checked_add(8)?;
        self.buf.get_mut(self.pos..end)?.copy_from_slice(&v.to_le_bytes());
        self.pos = end;
        Some(())
    }

    fn put_opt_u64(&mut self, v: Option<u64>) -> Option<()> {
        match v {
            None => self.put_u8(0),
            Some(x) => {
                self.put_u8(1)?;
                self.put_u64(x)
            }
        }
    }

    fn put_bytes(&mut self, bytes: &[u8], max: usize) -> Option<()> {
        if bytes.len() > max {
            return None;
        }
        let len = u16::try_from(bytes.len()).ok()?;
        self.put_u16(len)?;
        let end = self.pos.checked_add(bytes.len())?;
        self.buf.get_mut(self.pos..end)?.copy_from_slice(bytes);
        self.pos = end;
        Some(())
    }
}

struct Dec<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Dec<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn get_u8(&mut self) -> Option<u8> {
        let v = *self.buf.get(self.pos)?;
        self.pos += 1;
        Some(v)
    }

    fn get_u16(&mut self) -> Option<u16> {
        let end = self.pos.checked_add(2)?;
        let v = u16::from_le_bytes(self.buf.get(self.pos..end)?.try_into().ok()?);
        self.pos = end;
        Some(v)
    }

    fn get_u64(&mut self) -> Option<u64> {
        let end = self.pos.checked_add(8)?;
        let v = u64::from_le_bytes(self.buf.get(self.pos..end)?.try_into().ok()?);
        self.pos = end;
        Some(v)
    }

    fn get_opt_u64(&mut self) -> Option<Option<u64>> {
        match self.get_u8()? {
            0 => Some(None),
            1 => Some(Some(self.get_u64()?)),
            _ => None,
        }
    }

    fn get_bytes(&mut self, max: usize) -> Option<Vec<u8>> {
        let len = self.get_u16()? as usize;
        if len > max {
            return None;
        }
        let end = self.pos.checked_add(len)?;
        let slice = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(slice.to_vec())
    }

    fn get_string(&mut self, max: usize) -> Option<String> {
        let bytes = self.get_bytes(max)?;
        String::from_utf8(bytes).ok()
    }

    fn finish(self) -> Option<()> {
        (self.pos == self.buf.len()).then_some(())
    }
}

pub fn validate_raft_cmd(cmd: &RaftCmd) -> bool {
    match cmd {
        RaftCmd::Core(c) => validate_command(c),
        RaftCmd::SetAppFloor { app, entry } => {
            is_valid_app_name(app.as_bytes())
                && entry.version > 0
                && matches!(entry.format, APP_FORMAT_WM01 | APP_FORMAT_AP01)
        }
    }
}

/// Encode a `LogPayload<RaftCmd>` into `buf`, returning bytes written.
pub fn encode_payload(payload: &LogPayload<RaftCmd>, buf: &mut [u8]) -> Option<usize> {
    let mut enc = Enc::new(buf);
    match payload {
        LogPayload::Noop => {
            enc.put_u8(PAYLOAD_NOOP)?;
        }
        LogPayload::Config(cfg) => {
            enc.put_u8(PAYLOAD_CONFIG)?;
            match *cfg {
                ConfigChange::AddVoter(NodeId(id)) => {
                    enc.put_u8(1)?;
                    enc.put_u64(id)?;
                }
                ConfigChange::AddLearner(NodeId(id)) => {
                    enc.put_u8(2)?;
                    enc.put_u64(id)?;
                }
                ConfigChange::RemoveMember(NodeId(id)) => {
                    enc.put_u8(3)?;
                    enc.put_u64(id)?;
                }
            }
        }
        LogPayload::Command(RaftCmd::Core(cmd)) => match cmd {
            Command::KvCas {
                key,
                expected_version,
                value,
                now_ms,
            } => {
                enc.put_u8(PAYLOAD_KV_CAS)?;
                enc.put_bytes(key.as_bytes(), MAX_STR_LEN)?;
                enc.put_opt_u64(*expected_version)?;
                enc.put_bytes(value, MAX_VAL_LEN)?;
                enc.put_u64(*now_ms)?;
            }
            Command::KvDelete {
                key,
                expected_version,
            } => {
                enc.put_u8(PAYLOAD_KV_DELETE)?;
                enc.put_bytes(key.as_bytes(), MAX_STR_LEN)?;
                enc.put_opt_u64(*expected_version)?;
            }
            Command::AcquireLease {
                name,
                holder,
                ttl_ms,
                now_ms,
                generation,
            } => {
                enc.put_u8(PAYLOAD_ACQUIRE_LEASE)?;
                enc.put_bytes(name.as_bytes(), MAX_STR_LEN)?;
                enc.put_bytes(holder.as_bytes(), MAX_STR_LEN)?;
                enc.put_u64(*ttl_ms)?;
                enc.put_u64(*now_ms)?;
                enc.put_opt_u64(*generation)?;
            }
            Command::RenewLease {
                name,
                holder,
                fence_token,
                ttl_ms,
                now_ms,
            } => {
                enc.put_u8(PAYLOAD_RENEW_LEASE)?;
                enc.put_bytes(name.as_bytes(), MAX_STR_LEN)?;
                enc.put_bytes(holder.as_bytes(), MAX_STR_LEN)?;
                enc.put_u64(*fence_token)?;
                enc.put_u64(*ttl_ms)?;
                enc.put_u64(*now_ms)?;
            }
            Command::ReleaseLease {
                name,
                holder,
                fence_token,
            } => {
                enc.put_u8(PAYLOAD_RELEASE_LEASE)?;
                enc.put_bytes(name.as_bytes(), MAX_STR_LEN)?;
                enc.put_bytes(holder.as_bytes(), MAX_STR_LEN)?;
                enc.put_u64(*fence_token)?;
            }
            _ => return None,
        },
        LogPayload::Command(RaftCmd::SetAppFloor { app, entry }) => {
            enc.put_u8(PAYLOAD_SET_APP_FLOOR)?;
            enc.put_bytes(app.as_bytes(), MAX_DEPLOY_APP_NAME_LEN)?;
            enc.put_u64(entry.version)?;
            enc.put_u8(entry.format)?;
            for &b in &entry.body_sha256 {
                enc.put_u8(b)?;
            }
        }
    }
    Some(enc.pos)
}

/// Decode a `LogPayload<RaftCmd>` from an exact byte slice.
pub fn decode_payload(buf: &[u8]) -> Option<LogPayload<RaftCmd>> {
    let mut dec = Dec::new(buf);
    let tag = dec.get_u8()?;
    let payload = match tag {
        PAYLOAD_NOOP => LogPayload::Noop,
        PAYLOAD_CONFIG => {
            let kind = dec.get_u8()?;
            let id = NodeId(dec.get_u64()?);
            let change = match kind {
                1 => ConfigChange::AddVoter(id),
                2 => ConfigChange::AddLearner(id),
                3 => ConfigChange::RemoveMember(id),
                _ => return None,
            };
            LogPayload::Config(change)
        }
        PAYLOAD_KV_CAS => {
            let key = dec.get_string(MAX_STR_LEN)?;
            let expected_version = dec.get_opt_u64()?;
            let value = dec.get_bytes(MAX_VAL_LEN)?;
            let now_ms = dec.get_u64()?;
            LogPayload::Command(RaftCmd::Core(Command::KvCas {
                key,
                expected_version,
                value,
                now_ms,
            }))
        }
        PAYLOAD_KV_DELETE => {
            let key = dec.get_string(MAX_STR_LEN)?;
            let expected_version = dec.get_opt_u64()?;
            LogPayload::Command(RaftCmd::Core(Command::KvDelete {
                key,
                expected_version,
            }))
        }
        PAYLOAD_ACQUIRE_LEASE => {
            let name = dec.get_string(MAX_STR_LEN)?;
            let holder = dec.get_string(MAX_STR_LEN)?;
            let ttl_ms = dec.get_u64()?;
            let now_ms = dec.get_u64()?;
            let generation = dec.get_opt_u64()?;
            LogPayload::Command(RaftCmd::Core(Command::AcquireLease {
                name,
                holder,
                ttl_ms,
                now_ms,
                generation,
            }))
        }
        PAYLOAD_RENEW_LEASE => {
            let name = dec.get_string(MAX_STR_LEN)?;
            let holder = dec.get_string(MAX_STR_LEN)?;
            let fence_token = dec.get_u64()?;
            let ttl_ms = dec.get_u64()?;
            let now_ms = dec.get_u64()?;
            LogPayload::Command(RaftCmd::Core(Command::RenewLease {
                name,
                holder,
                fence_token,
                ttl_ms,
                now_ms,
            }))
        }
        PAYLOAD_RELEASE_LEASE => {
            let name = dec.get_string(MAX_STR_LEN)?;
            let holder = dec.get_string(MAX_STR_LEN)?;
            let fence_token = dec.get_u64()?;
            LogPayload::Command(RaftCmd::Core(Command::ReleaseLease {
                name,
                holder,
                fence_token,
            }))
        }
        PAYLOAD_SET_APP_FLOOR => {
            let app = dec.get_string(MAX_DEPLOY_APP_NAME_LEN)?;
            let version = dec.get_u64()?;
            let format = dec.get_u8()?;
            let mut body_sha256 = [0u8; 32];
            for b in &mut body_sha256 {
                *b = dec.get_u8()?;
            }
            if !is_valid_app_name(app.as_bytes())
                || version == 0
                || !matches!(format, APP_FORMAT_WM01 | APP_FORMAT_AP01)
            {
                return None;
            }
            LogPayload::Command(RaftCmd::SetAppFloor {
                app,
                entry: AppFloorEntry {
                    version,
                    format,
                    body_sha256,
                },
            })
        }
        _ => return None,
    };
    dec.finish()?;
    Some(payload)
}

/// Encode one Raft `LogEntry<RaftCmd>` into a zeroed 4 KiB block with CRC32C integrity.
pub fn encode_entry(entry: &LogEntry<RaftCmd>, block: &mut [u8; BLOCK_SIZE]) -> Option<()> {
    block.fill(0);
    block[0..8].copy_from_slice(LOG_ENTRY_MAGIC);
    block[8..16].copy_from_slice(&entry.index.to_le_bytes());
    block[16..24].copy_from_slice(&entry.term.to_le_bytes());

    let payload_len = encode_payload(&entry.payload, &mut block[32..])?;
    let len_u16 = u16::try_from(payload_len).ok()?;
    block[24..26].copy_from_slice(&len_u16.to_le_bytes());
    // CRC32C covers contiguous [0..32+payload_len] with zeroed CRC slot [28..32].
    block[28..32].fill(0);
    let crc = crc32c(&block[0..32 + payload_len]);
    block[28..32].copy_from_slice(&crc.to_le_bytes());
    Some(())
}

/// Decode and CRC32C-verify one Raft `LogEntry<RaftCmd>` block.
pub fn decode_entry(block: &[u8; BLOCK_SIZE]) -> Option<LogEntry<RaftCmd>> {
    if &block[0..8] != LOG_ENTRY_MAGIC {
        return None;
    }
    let index = u64::from_le_bytes(block[8..16].try_into().ok()?);
    let term = u64::from_le_bytes(block[16..24].try_into().ok()?);
    let payload_len = u16::from_le_bytes(block[24..26].try_into().ok()?) as usize;
    let end = 32usize.checked_add(payload_len)?;
    if index == 0 || term == 0 || end > BLOCK_SIZE {
        return None;
    }
    let expected_crc = u32::from_le_bytes(block[28..32].try_into().ok()?);

    // Streaming CRC32C over [0..28] + zeroed CRC slot [28..32] + payload [32..end] (zero 4 KiB stack copy).
    let mut crc = !0u32;
    crc = crc32c_update(crc, &block[..28]);
    crc = crc32c_update(crc, &[0u8; 4]);
    crc = crc32c_update(crc, &block[32..end]);
    if !crc != expected_crc {
        return None;
    }

    let payload = decode_payload(&block[32..end])?;
    Some(LogEntry {
        index,
        term,
        payload,
    })
}

/// Deterministically prune leases expired at `committed_clock_ms` (which is derived strictly
/// from committed log timestamps and therefore identical across all replicas at any log index).
pub fn prune_expired_leases(state: &mut ClusterState, committed_clock_ms: u64) {
    state
        .leases
        .retain(|_, lease| lease.expires_at_ms > committed_clock_ms);
}

/// Deterministic CRC32C digest of the full replicated state (`ClusterState` + `app_floors`).
pub fn state_digest(state: &ClusterState, app_floors: &BTreeMap<String, AppFloorEntry>) -> u32 {
    let mut crc = !0u32;
    crc = crc32c_update(crc, &state.next_fence_token.to_le_bytes());
    crc = crc32c_update(crc, &(state.kv.len() as u32).to_le_bytes());
    for (k, v) in &state.kv {
        crc = crc32c_update(crc, &(k.len() as u16).to_le_bytes());
        crc = crc32c_update(crc, k.as_bytes());
        crc = crc32c_update(crc, &v.version.to_le_bytes());
        crc = crc32c_update(crc, &(v.value.len() as u16).to_le_bytes());
        crc = crc32c_update(crc, &v.value);
    }
    crc = crc32c_update(crc, &(state.leases.len() as u32).to_le_bytes());
    for (name, l) in &state.leases {
        crc = crc32c_update(crc, &(name.len() as u16).to_le_bytes());
        crc = crc32c_update(crc, name.as_bytes());
        crc = crc32c_update(crc, &(l.holder.len() as u16).to_le_bytes());
        crc = crc32c_update(crc, l.holder.as_bytes());
        crc = crc32c_update(crc, &l.fence_token.to_le_bytes());
        crc = crc32c_update(crc, &l.expires_at_ms.to_le_bytes());
        crc = crc32c_update(crc, &l.ttl_ms.to_le_bytes());
    }
    crc = crc32c_update(crc, &(state.lease_generations.len() as u32).to_le_bytes());
    for (name, &lease_gen) in &state.lease_generations {
        crc = crc32c_update(crc, &(name.len() as u16).to_le_bytes());
        crc = crc32c_update(crc, name.as_bytes());
        crc = crc32c_update(crc, &lease_gen.to_le_bytes());
    }
    if !app_floors.is_empty() {
        crc = crc32c_update(crc, &(app_floors.len() as u32).to_le_bytes());
        for (app, floor) in app_floors {
            crc = crc32c_update(crc, &(app.len() as u16).to_le_bytes());
            crc = crc32c_update(crc, app.as_bytes());
            crc = crc32c_update(crc, &floor.encode_wire());
        }
    }
    !crc
}

/// Encode `ClusterState` + `app_floors` + `committed_clock_ms` into a compact deterministic binary
/// payload (`<= MAX_SNAPSHOT_DATA_LEN`). Uses `ALKRCS01` when `app_floors` is empty and `ALKRCS02`
/// when `app_floors` is non-empty (backward-compatible rolling upgrade).
pub fn encode_cluster_state(
    state: &ClusterState,
    app_floors: &BTreeMap<String, AppFloorEntry>,
    committed_clock_ms: u64,
) -> Option<Vec<u8>> {
    let mut buf = [0u8; MAX_SNAPSHOT_DATA_LEN];
    let mut enc = Enc::new(&mut buf);
    let magic = if app_floors.is_empty() {
        CLUSTER_STATE_MAGIC_V1
    } else {
        CLUSTER_STATE_MAGIC_V2
    };
    for &b in magic {
        enc.put_u8(b)?;
    }
    enc.put_u64(committed_clock_ms)?;
    enc.put_u64(state.next_fence_token)?;
    enc.put_u16(u16::try_from(state.kv.len()).ok()?)?;
    for (k, v) in &state.kv {
        enc.put_bytes(k.as_bytes(), MAX_STR_LEN)?;
        enc.put_u64(v.version)?;
        enc.put_u64(v.updated_at_ms)?;
        enc.put_bytes(&v.value, MAX_VAL_LEN)?;
    }
    enc.put_u16(u16::try_from(state.leases.len()).ok()?)?;
    for (name, l) in &state.leases {
        enc.put_bytes(name.as_bytes(), MAX_STR_LEN)?;
        enc.put_bytes(l.holder.as_bytes(), MAX_STR_LEN)?;
        enc.put_u64(l.fence_token)?;
        enc.put_u64(l.expires_at_ms)?;
        enc.put_u64(l.ttl_ms)?;
    }
    enc.put_u16(u16::try_from(state.lease_generations.len()).ok()?)?;
    for (name, &lease_gen) in &state.lease_generations {
        enc.put_bytes(name.as_bytes(), MAX_STR_LEN)?;
        enc.put_u64(lease_gen)?;
    }
    if !app_floors.is_empty() {
        enc.put_u16(u16::try_from(app_floors.len()).ok()?)?;
        for (app, floor) in app_floors {
            enc.put_bytes(app.as_bytes(), MAX_DEPLOY_APP_NAME_LEN)?;
            for &b in &floor.encode_wire() {
                enc.put_u8(b)?;
            }
        }
    }
    let len = enc.pos;
    Some(buf[..len].to_vec())
}

/// Decode a `ClusterState` + `app_floors` + `committed_clock_ms` snapshot payload (`ALKRCS01` or `ALKRCS02`).
pub fn decode_cluster_state(
    bytes: &[u8],
) -> Option<(ClusterState, BTreeMap<String, AppFloorEntry>, u64)> {
    if bytes.len() < 8 {
        return None;
    }
    let is_v2 = if &bytes[..8] == CLUSTER_STATE_MAGIC_V1 {
        false
    } else if &bytes[..8] == CLUSTER_STATE_MAGIC_V2 {
        true
    } else {
        return None;
    };
    let mut dec = Dec::new(&bytes[8..]);
    let committed_clock_ms = dec.get_u64()?;
    let mut st = ClusterState::new();
    st.next_fence_token = dec.get_u64()?.max(1);
    let kv_count = dec.get_u16()? as usize;
    for _ in 0..kv_count {
        let key = dec.get_string(MAX_STR_LEN)?;
        let version = dec.get_u64()?;
        let updated_at_ms = dec.get_u64()?;
        let value = dec.get_bytes(MAX_VAL_LEN)?;
        st.kv.insert(
            key,
            KvEntry {
                version,
                value,
                updated_at_ms,
            },
        );
    }
    let lease_count = dec.get_u16()? as usize;
    for _ in 0..lease_count {
        let name = dec.get_string(MAX_STR_LEN)?;
        let holder = dec.get_string(MAX_STR_LEN)?;
        let fence_token = dec.get_u64()?;
        let expires_at_ms = dec.get_u64()?;
        let ttl_ms = dec.get_u64()?;
        st.leases.insert(
            name.clone(),
            Lease {
                name,
                holder,
                fence_token,
                expires_at_ms,
                ttl_ms,
            },
        );
    }
    let hwm_count = dec.get_u16()? as usize;
    for _ in 0..hwm_count {
        let name = dec.get_string(MAX_STR_LEN)?;
        let lease_gen = dec.get_u64()?;
        st.lease_generations.insert(name, lease_gen);
    }
    let mut app_floors = BTreeMap::new();
    if is_v2 {
        let af_count = dec.get_u16()? as usize;
        for _ in 0..af_count {
            let app = dec.get_string(MAX_DEPLOY_APP_NAME_LEN)?;
            let mut raw = [0u8; APP_FLOOR_WIRE_LEN];
            for b in &mut raw {
                *b = dec.get_u8()?;
            }
            let entry = AppFloorEntry::decode_wire(&raw)?;
            if !is_valid_app_name(app.as_bytes()) {
                return None;
            }
            app_floors.insert(app, entry);
        }
    }
    dec.finish()?;
    Some((st, app_floors, committed_clock_ms))
}

/// Encode `Snapshot<Vec<u8>>` into a zeroed 4 KiB A/B superblock (`ALKRSN01` + CRC32C).
pub fn encode_snapshot_block(
    seq: u64,
    snap: &Snapshot<Vec<u8>>,
    block: &mut [u8; BLOCK_SIZE],
) -> Option<()> {
    block.fill(0);
    let mut payload = [0u8; BLOCK_SIZE - 24];
    let mut enc = Enc::new(&mut payload);
    enc.put_u64(seq)?;
    enc.put_u64(snap.last_included_index)?;
    enc.put_u64(snap.last_included_term)?;
    enc.put_u16(u16::try_from(snap.config.voters.len()).ok()?)?;
    for v in &snap.config.voters {
        enc.put_u64(v.0)?;
    }
    enc.put_u16(u16::try_from(snap.config.learners.len()).ok()?)?;
    for l in &snap.config.learners {
        enc.put_u64(l.0)?;
    }
    enc.put_bytes(&snap.data, MAX_SNAPSHOT_DATA_LEN)?;
    let plen = enc.pos;
    let end = 16usize.checked_add(plen)?;
    if end > BLOCK_SIZE {
        return None;
    }
    block[0..8].copy_from_slice(SNAPSHOT_MAGIC);
    block[8..12].copy_from_slice(&(plen as u32).to_le_bytes());
    block[16..end].copy_from_slice(&payload[..plen]);
    let mut crc = !0u32;
    crc = crc32c_update(crc, &block[..12]);
    crc = crc32c_update(crc, &[0u8; 4]);
    crc = crc32c_update(crc, &block[16..end]);
    block[12..16].copy_from_slice(&(!crc).to_le_bytes());
    Some(())
}

/// Decode and CRC32C-verify an A/B `Snapshot<Vec<u8>>` superblock.
pub fn decode_snapshot_block(block: &[u8; BLOCK_SIZE]) -> Option<(u64, Snapshot<Vec<u8>>)> {
    if &block[0..8] != SNAPSHOT_MAGIC {
        return None;
    }
    let plen = u32::from_le_bytes(block[8..12].try_into().ok()?) as usize;
    let end = 16usize.checked_add(plen)?;
    if end > BLOCK_SIZE {
        return None;
    }
    let expected_crc = u32::from_le_bytes(block[12..16].try_into().ok()?);
    let mut crc = !0u32;
    crc = crc32c_update(crc, &block[..12]);
    crc = crc32c_update(crc, &[0u8; 4]);
    crc = crc32c_update(crc, &block[16..end]);
    if !crc != expected_crc {
        return None;
    }
    let mut dec = Dec::new(&block[16..end]);
    let seq = dec.get_u64()?;
    if seq == 0 {
        return None;
    }
    let last_included_index = dec.get_u64()?;
    let last_included_term = dec.get_u64()?;
    let vcount = dec.get_u16()? as usize;
    let mut voters = BTreeSet::new();
    for _ in 0..vcount {
        voters.insert(NodeId(dec.get_u64()?));
    }
    let lcount = dec.get_u16()? as usize;
    let mut learners = BTreeSet::new();
    for _ in 0..lcount {
        learners.insert(NodeId(dec.get_u64()?));
    }
    let data = dec.get_bytes(MAX_SNAPSHOT_DATA_LEN)?;
    dec.finish()?;
    Some((
        seq,
        Snapshot {
            last_included_index,
            last_included_term,
            config: MembershipConfig { voters, learners },
            data,
        },
    ))
}

pub fn pick_latest_snapshot(
    a: Option<(u64, Snapshot<Vec<u8>>)>,
    b: Option<(u64, Snapshot<Vec<u8>>)>,
) -> Option<(u64, Snapshot<Vec<u8>>)> {
    match (a, b) {
        (Some(xa), Some(xb)) => Some(if xb.0 > xa.0 { xb } else { xa }),
        (Some(xa), None) => Some(xa),
        (None, Some(xb)) => Some(xb),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hard_state_ab_roundtrip_and_torn_write_recovery() {
        let mut a = [0u8; BLOCK_SIZE];
        let mut b = [0u8; BLOCK_SIZE];
        let hs1 = HardState {
            current_term: 1,
            voted_for: Some(NodeId(1)),
        };
        let hs2 = HardState {
            current_term: 2,
            voted_for: None,
        };
        encode_hard_state(1, &hs1, &mut a);
        encode_hard_state(2, &hs2, &mut b);
        assert_eq!(
            pick_latest_hard_state(decode_hard_state(&a), decode_hard_state(&b)),
            (2, hs2)
        );
        b[19] ^= 0x55; // corrupt slot B
        assert_eq!(decode_hard_state(&b), None);
        assert_eq!(
            pick_latest_hard_state(decode_hard_state(&a), decode_hard_state(&b)),
            (1, hs1)
        );
    }

    #[test]
    fn log_entry_variants_roundtrip_and_crc_tamper_rejected() {
        let entries = [
            LogEntry {
                index: 1,
                term: 1,
                payload: LogPayload::Noop,
            },
            LogEntry {
                index: 2,
                term: 1,
                payload: LogPayload::Command(RaftCmd::Core(Command::KvCas {
                    key: "hello".into(),
                    expected_version: Some(0),
                    value: b"world".to_vec(),
                    now_ms: 42,
                })),
            },
            LogEntry {
                index: 3,
                term: 2,
                payload: LogPayload::Command(RaftCmd::Core(Command::AcquireLease {
                    name: "pg/main".into(),
                    holder: "node-1".into(),
                    ttl_ms: 5000,
                    now_ms: 100,
                    generation: Some(7),
                })),
            },
            LogEntry {
                index: 4,
                term: 2,
                payload: LogPayload::Command(RaftCmd::Core(Command::ReleaseLease {
                    name: "pg/main".into(),
                    holder: "node-1".into(),
                    fence_token: 1,
                })),
            },
            LogEntry {
                index: 5,
                term: 2,
                payload: LogPayload::Command(RaftCmd::Core(Command::RenewLease {
                    name: "pg/main".into(),
                    holder: "node-1".into(),
                    fence_token: 1,
                    ttl_ms: 8000,
                    now_ms: 200,
                })),
            },
            LogEntry {
                index: 6,
                term: 2,
                payload: LogPayload::Command(RaftCmd::Core(Command::KvDelete {
                    key: "hello".into(),
                    expected_version: Some(1),
                })),
            },
            LogEntry {
                index: 7,
                term: 3,
                payload: LogPayload::Config(ConfigChange::AddVoter(NodeId(2))),
            },
            LogEntry {
                index: 8,
                term: 3,
                payload: LogPayload::Command(RaftCmd::SetAppFloor {
                    app: "multi".into(),
                    entry: AppFloorEntry {
                        version: 2,
                        format: APP_FORMAT_AP01,
                        body_sha256: [0xAB; 32],
                    },
                }),
            },
        ];

        for e in entries {
            let mut blk = [0u8; BLOCK_SIZE];
            encode_entry(&e, &mut blk).unwrap();
            assert_eq!(decode_entry(&blk), Some(e));
            blk[32] ^= 0xFF;
            assert_eq!(decode_entry(&blk), None);
        }

        // term == 0 must be rejected.
        let mut bad = [0u8; BLOCK_SIZE];
        encode_entry(
            &LogEntry {
                index: 1,
                term: 0,
                payload: LogPayload::Noop,
            },
            &mut bad,
        )
        .unwrap();
        assert_eq!(decode_entry(&bad), None);
    }

    #[test]
    fn snapshot_ab_and_cluster_state_roundtrip() {
        let mut st = ClusterState::new();
        st.apply_mut(&Command::KvCas {
            key: "k1".into(),
            expected_version: Some(0),
            value: b"v1".to_vec(),
            now_ms: 1234,
        });
        st.apply_mut(&Command::AcquireLease {
            name: "pg".into(),
            holder: "n1".into(),
            ttl_ms: 5000,
            now_ms: 1234,
            generation: Some(3),
        });
        let empty_floors = BTreeMap::new();
        let data = encode_cluster_state(&st, &empty_floors, 9876).unwrap();
        assert_eq!(&data[..8], CLUSTER_STATE_MAGIC_V1);
        let (dec_st, dec_floors, dec_clk) = decode_cluster_state(&data).unwrap();
        assert_eq!(dec_clk, 9876);
        assert!(dec_floors.is_empty());
        assert_eq!(dec_st.kv.len(), 1);
        assert_eq!(dec_st.leases.len(), 1);
        assert_eq!(dec_st.next_fence_token, st.next_fence_token);
        assert_eq!(dec_st.lease_generations.get("pg"), Some(&3));
        assert_eq!(state_digest(&dec_st, &dec_floors), state_digest(&st, &empty_floors));

        let mut floors = BTreeMap::new();
        assert!(apply_app_floor(
            &mut floors,
            "multi",
            AppFloorEntry {
                version: 1,
                format: APP_FORMAT_AP01,
                body_sha256: [0x11; 32],
            }
        ));
        assert!(!apply_app_floor(
            &mut floors,
            "multi",
            AppFloorEntry {
                version: 2,
                format: APP_FORMAT_WM01,
                body_sha256: [0x22; 32],
            }
        ));
        assert!(apply_app_floor(
            &mut floors,
            "multi",
            AppFloorEntry {
                version: 1,
                format: APP_FORMAT_AP01,
                body_sha256: [0x11; 32],
            }
        ));
        assert!(!apply_app_floor(
            &mut floors,
            "multi",
            AppFloorEntry {
                version: 1,
                format: APP_FORMAT_AP01,
                body_sha256: [0x99; 32],
            }
        ));
        let data_v2 = encode_cluster_state(&st, &floors, 9876).unwrap();
        assert_eq!(&data_v2[..8], CLUSTER_STATE_MAGIC_V2);
        let (dec_st2, dec_floors2, dec_clk2) = decode_cluster_state(&data_v2).unwrap();
        assert_eq!(dec_clk2, 9876);
        assert_eq!(dec_floors2, floors);
        assert_eq!(state_digest(&dec_st2, &dec_floors2), state_digest(&st, &floors));

        let snap1 = Snapshot {
            last_included_index: 24,
            last_included_term: 2,
            config: MembershipConfig::new([NodeId(1), NodeId(2), NodeId(3)]),
            data: data.clone(),
        };
        let snap2 = Snapshot {
            last_included_index: 48,
            last_included_term: 3,
            config: MembershipConfig::new([NodeId(1), NodeId(2), NodeId(3)]),
            data,
        };
        let mut a = [0u8; BLOCK_SIZE];
        let mut b = [0u8; BLOCK_SIZE];
        encode_snapshot_block(1, &snap1, &mut a).unwrap();
        encode_snapshot_block(2, &snap2, &mut b).unwrap();
        assert_eq!(
            pick_latest_snapshot(decode_snapshot_block(&a), decode_snapshot_block(&b)),
            Some((2, snap2))
        );
        b[20] ^= 0xAA;
        assert_eq!(decode_snapshot_block(&b), None);
        assert_eq!(
            pick_latest_snapshot(decode_snapshot_block(&a), decode_snapshot_block(&b)),
            Some((1, snap1))
        );
    }
}
