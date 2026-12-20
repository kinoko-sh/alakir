//! Compact deterministic binary codecs for:
//! 1. A/B Meta Superblocks (`NEONMT01` + CRC32C) in actor-relative LBAs `0..2`
//! 2. Raw 4 KiB WAL blocks (`NEONWL01` + CRC32C) in actor-relative LBAs `2..64`
//! 3. Compact S3 `DeltaLayer` objects (`NEONDL01`) fitting inside `MAX_DELTA_LAYER_BYTES`

use std::collections::BTreeMap;

use alakir_core::pageserver::{DeltaLayer, DeltaLayerMeta, PageOp, Timeline};
use alakir_core::safekeeper::{CommittedWalEntry, Lsn, PageId, WalRecord};
use alakir_os_abi::{
    BLOCK_SIZE, MAX_ACTOR_IO_LEN, MAX_EGRESS_BODY_LEN, ab_lba_for_seq, crc32c, pick_latest_ab,
};

/// Maximum encoded S3 `DeltaLayer` size that fits inside both `MAX_EGRESS_BODY_LEN`
/// and the current guest `OUT_BUF` command batch envelope.
pub const MAX_DELTA_LAYER_BYTES: usize = if MAX_EGRESS_BODY_LEN < MAX_ACTOR_IO_LEN - 512 {
    MAX_EGRESS_BODY_LEN
} else {
    MAX_ACTOR_IO_LEN - 512
};

pub const META_LBA_A: u64 = 0;
pub const META_LBA_B: u64 = 1;
pub const WAL_LBA_START: u64 = 2;
pub const WAL_SLOTS: u64 = 62;
/// Maximum dynamic WAL ring slots (`254` = ~1 MiB WAL ring = 4x default `62` slots).
/// Bounded strictly so full-ring cold-reboot recovery + `EphemeralLayer` fits comfortably inside
/// `MINI_NEON_MAX_MEM_BYTES` (`8 MiB`) with zero OOM crash-loop risk and fast recovery.
pub const MAX_WAL_SLOTS: u64 = 254;
pub const TOTAL_LBAS: u64 = WAL_LBA_START + WAL_SLOTS;
/// Maximum number of 4 KiB WAL ring blocks spanned by one atomic multi-block transaction.
pub const MAX_WAL_BLOCKS_PER_ENTRY: usize = 5;

/// Compute the deterministic dynamic WAL ring slot count (`62` or `254`) for a freshly formatted
/// disk of `total_blocks` 4 KiB blocks. Once persisted in `NEONMT04` (stamped atomically on the
/// first WAL write), reboots always honor the persisted `wal_slots`.
pub fn recommended_wal_slots(total_blocks: u64) -> u64 {
    let avail = total_blocks.saturating_sub(WAL_LBA_START);
    let target = if total_blocks >= 8_192 {
        MAX_WAL_SLOTS // >= 32 MiB disk -> 1 MiB WAL ring (254 slots)
    } else {
        WAL_SLOTS // 62 slots (default 248 KiB WAL ring on 16 MiB disks)
    };
    target.min(avail).clamp(WAL_SLOTS, MAX_WAL_SLOTS)
}

const META_MAGIC_V2: &[u8; 8] = b"NEONMT02";
const META_MAGIC_V3: &[u8; 8] = b"NEONMT03";
const META_MAGIC: &[u8; 8] = b"NEONMT04";
const MAX_DECODED_DELTA_BYTES: usize = 512 * 1024;
const WAL_MAGIC_V2: &[u8; 8] = b"NEONWL02";
const DELTA_MAGIC: &[u8; 8] = b"NEONDL01";

const WAL_CHUNK_HEADER_BYTES: usize = 32;
const WAL_CHUNK_CAPACITY: usize = BLOCK_SIZE - WAL_CHUNK_HEADER_BYTES - 4;

const REC_PAGE_IMAGE: u8 = 1;
const REC_PAGE_DELTA: u8 = 2;
const REC_TRUNCATE_REL: u8 = 3;
const REC_EPOCH_MARKER: u8 = 4;

const OP_FULL_IMAGE: u8 = 1;
const OP_PATCH: u8 = 2;
const OP_TRUNCATE: u8 = 3;
const OP_RLE_IMAGE: u8 = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetaSnapshot {
    pub seq: u64,
    pub active_fence: u64,
    pub wal_seq: u64,
    pub wal_slots: u64,
    pub timelines: Vec<Timeline>,
}

impl MetaSnapshot {
    pub const fn target_lba_for_seq(seq: u64) -> u64 {
        ab_lba_for_seq(META_LBA_A, META_LBA_B, seq)
    }
}

/// Seal `[magic:8 | payload_len:u32 | payload | crc32c:u32]` into a zeroed 4 KiB block.
fn seal_crc_block(magic: &[u8; 8], payload: &[u8], block: &mut [u8; BLOCK_SIZE]) -> bool {
    let total = 12usize.saturating_add(payload.len()).saturating_add(4);
    if total > BLOCK_SIZE {
        return false;
    }
    block.fill(0);
    block[0..8].copy_from_slice(magic);
    block[8..12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    block[12..12 + payload.len()].copy_from_slice(payload);
    let crc = crc32c(&block[0..12 + payload.len()]);
    block[12 + payload.len()..16 + payload.len()].copy_from_slice(&crc.to_le_bytes());
    true
}

/// Verify magic + length + CRC32C on a 4 KiB block and return its payload slice.
fn open_crc_block<'a>(magic: &[u8; 8], block: &'a [u8; BLOCK_SIZE]) -> Option<&'a [u8]> {
    if &block[0..8] != magic {
        return None;
    }
    let plen = u32::from_le_bytes(block[8..12].try_into().ok()?) as usize;
    let crc_off = 12usize.checked_add(plen)?;
    if crc_off.checked_add(4)? > BLOCK_SIZE {
        return None;
    }
    let expected_crc = u32::from_le_bytes(block[crc_off..crc_off + 4].try_into().ok()?);
    if crc32c(&block[0..crc_off]) != expected_crc {
        return None;
    }
    Some(&block[12..crc_off])
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalBlockRecord {
    /// Starting physical block sequence number (`>= 1`) of chunk 0 in the circular WAL ring.
    pub wal_seq: u64,
    /// Number of contiguous 4 KiB ring blocks occupied by this entry (`1..=MAX_WAL_BLOCKS_PER_ENTRY`).
    pub block_count: u16,
    pub timeline_id: String,
    pub entry: CommittedWalEntry,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalChunk {
    pub base_block_seq: u64,
    pub chunk_idx: u16,
    pub chunk_count: u16,
    pub total_len: u32,
    pub entry_crc: u32,
    pub data: Vec<u8>,
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.buf.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }

    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    fn str_u16(&mut self) -> Option<String> {
        let len = self.u16()? as usize;
        let bytes = self.take(len)?;
        std::str::from_utf8(bytes).ok().map(String::from)
    }

    fn bytes_u16(&mut self) -> Option<Vec<u8>> {
        let len = self.u16()? as usize;
        Some(self.take(len)?.to_vec())
    }

    fn is_eof(&self) -> bool {
        self.pos == self.buf.len()
    }
}

fn push_str_u16(out: &mut Vec<u8>, s: &str) -> bool {
    let Ok(len) = u16::try_from(s.len()) else {
        return false;
    };
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    true
}

fn push_bytes_u16(out: &mut Vec<u8>, b: &[u8]) -> bool {
    let Ok(len) = u16::try_from(b.len()) else {
        return false;
    };
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(b);
    true
}

/// Encode `MetaSnapshot` into a zeroed 4 KiB block with CRC32C footer (`[MAGIC|len:u32|payload|crc:u32]`).
pub fn encode_meta_block(snap: &MetaSnapshot, block: &mut [u8; BLOCK_SIZE]) -> bool {
    let mut payload = Vec::with_capacity(512);
    payload.extend_from_slice(&snap.seq.to_le_bytes());
    payload.extend_from_slice(&snap.active_fence.to_le_bytes());
    payload.extend_from_slice(&snap.wal_seq.to_le_bytes());
    let Ok(wal_slots_u32) = u32::try_from(snap.wal_slots.clamp(WAL_SLOTS, MAX_WAL_SLOTS)) else {
        return false;
    };
    payload.extend_from_slice(&wal_slots_u32.to_le_bytes());
    let Ok(tl_count) = u16::try_from(snap.timelines.len()) else {
        return false;
    };
    payload.extend_from_slice(&tl_count.to_le_bytes());

    for tl in &snap.timelines {
        if !push_str_u16(&mut payload, &tl.id) {
            return false;
        }
        match &tl.parent {
            Some(p) => {
                payload.push(1);
                if !push_str_u16(&mut payload, p) {
                    return false;
                }
            }
            None => payload.push(0),
        }
        payload.extend_from_slice(&tl.fork_lsn.to_le_bytes());
        payload.extend_from_slice(&tl.disk_consistent_lsn.to_le_bytes());
        payload.extend_from_slice(&tl.next_layer_seq.to_le_bytes());
        payload.extend_from_slice(&tl.index_generation.to_le_bytes());
        payload.extend_from_slice(&tl.gc_cutoff_lsn.to_le_bytes());
        let Ok(d_count) = u16::try_from(tl.delta_layers.len()) else {
            return false;
        };
        payload.extend_from_slice(&d_count.to_le_bytes());
        for d in &tl.delta_layers {
            // Compactly encode canonical `delta/{tl}/{start:016x}-{end:016x}-{seq:06}.json`
            // layer IDs as `(tag=1, seq:u64)` (~47 B saved per layer -> ~95 layers per 4 KiB block).
            let canonical_prefix = format!(
                "delta/{}/{:016x}-{:016x}-",
                tl.id, d.start_lsn, d.end_lsn
            );
            if let Some(rest) = d.id.strip_prefix(&canonical_prefix)
                && let Some(seq_str) = rest.strip_suffix(".json")
                && seq_str.len() == 6
                && let Ok(seq) = seq_str.parse::<u64>()
                && format!("{canonical_prefix}{seq:06}.json") == d.id
            {
                payload.push(1);
                payload.extend_from_slice(&seq.to_le_bytes());
            } else {
                payload.push(0);
                if !push_str_u16(&mut payload, &d.id) {
                    return false;
                }
            }
            payload.extend_from_slice(&d.start_lsn.to_le_bytes());
            payload.extend_from_slice(&d.end_lsn.to_le_bytes());
            match d.min_page {
                Some(p) => {
                    payload.push(1);
                    payload.extend_from_slice(&p.rel.to_le_bytes());
                    payload.extend_from_slice(&p.blkno.to_le_bytes());
                }
                None => payload.push(0),
            }
            match d.max_page {
                Some(p) => {
                    payload.push(1);
                    payload.extend_from_slice(&p.rel.to_le_bytes());
                    payload.extend_from_slice(&p.blkno.to_le_bytes());
                }
                None => payload.push(0),
            }
            payload.push(u8::from(d.has_truncations));
            payload.extend_from_slice(&(d.entry_count as u32).to_le_bytes());
        }
    }

    seal_crc_block(META_MAGIC, &payload, block)
}

pub fn decode_meta_block(block: &[u8; BLOCK_SIZE]) -> Option<MetaSnapshot> {
    let (has_gc_cutoff, has_wal_slots, raw) = if let Some(b) = open_crc_block(META_MAGIC, block) {
        (true, true, b)
    } else if let Some(b) = open_crc_block(META_MAGIC_V3, block) {
        (true, false, b)
    } else {
        (false, false, open_crc_block(META_MAGIC_V2, block)?)
    };
    let mut cur = Cursor::new(raw);
    let seq = cur.u64()?;
    if seq == 0 {
        return None;
    }
    let active_fence = cur.u64()?;
    let wal_seq = cur.u64()?;
    let wal_slots = if has_wal_slots {
        let ws = u64::from(cur.u32()?);
        if !(WAL_SLOTS..=MAX_WAL_SLOTS).contains(&ws) {
            return None;
        }
        ws
    } else {
        WAL_SLOTS
    };
    let tl_count = cur.u16()? as usize;
    let mut timelines = Vec::with_capacity(tl_count.min(cur.remaining() / 32).min(64));
    for _ in 0..tl_count {
        let id = cur.str_u16()?;
        let parent = match cur.u8()? {
            0 => None,
            1 => Some(cur.str_u16()?),
            _ => return None,
        };
        let fork_lsn = cur.u64()?;
        let disk_consistent_lsn = cur.u64()?;
        let next_layer_seq = cur.u64()?;
        let index_generation = cur.u64()?;
        let gc_cutoff_lsn = if has_gc_cutoff { cur.u64()? } else { 0 };
        let d_count = cur.u16()? as usize;
        let mut delta_layers = Vec::with_capacity(d_count.min(cur.remaining() / 24).min(64));
        for _ in 0..d_count {
            let id_kind = cur.u8()?;
            let (raw_id, seq_opt) = match id_kind {
                0 => (Some(cur.str_u16()?), None),
                1 => (None, Some(cur.u64()?)),
                _ => return None,
            };
            let start_lsn = cur.u64()?;
            let end_lsn = cur.u64()?;
            let did = match (raw_id, seq_opt) {
                (Some(s), None) => s,
                (None, Some(seq)) => {
                    format!("delta/{id}/{start_lsn:016x}-{end_lsn:016x}-{seq:06}.json")
                }
                _ => return None,
            };
            let min_page = match cur.u8()? {
                0 => None,
                1 => Some(PageId::new(cur.u32()?, cur.u32()?)),
                _ => return None,
            };
            let max_page = match cur.u8()? {
                0 => None,
                1 => Some(PageId::new(cur.u32()?, cur.u32()?)),
                _ => return None,
            };
            let has_truncations = match cur.u8()? {
                0 => false,
                1 => true,
                _ => return None,
            };
            let entry_count = cur.u32()? as usize;
            delta_layers.push(DeltaLayerMeta {
                id: did,
                start_lsn,
                end_lsn,
                min_page,
                max_page,
                has_truncations,
                entry_count,
            });
        }
        let mut tl = match parent {
            Some(p) => Timeline::new_branch(id, p, fork_lsn),
            None => Timeline::new_root(id),
        };
        tl.disk_consistent_lsn = disk_consistent_lsn;
        tl.last_record_lsn = disk_consistent_lsn.max(fork_lsn);
        tl.next_layer_seq = next_layer_seq;
        tl.index_generation = index_generation;
        tl.gc_cutoff_lsn = gc_cutoff_lsn;
        tl.delta_layers = delta_layers;
        timelines.push(tl);
    }
    if !cur.is_eof() {
        return None;
    }
    Some(MetaSnapshot {
        seq,
        active_fence,
        wal_seq,
        wal_slots,
        timelines,
    })
}

pub fn pick_latest_meta(a: Option<MetaSnapshot>, b: Option<MetaSnapshot>) -> Option<MetaSnapshot> {
    pick_latest_ab(a, b, |m| m.seq)
}

/// Compute the exact number of 4 KiB `NEONWL02` ring blocks needed for `(timeline_id, records)`
/// without allocating or computing CRCs. Returns `None` if any field or total chunk count overflows.
pub fn wal_blocks_needed(timeline_id: &str, records: &[WalRecord]) -> Option<u16> {
    let tl_len = u16::try_from(timeline_id.len()).ok()? as usize;
    let _rcount = u16::try_from(records.len()).ok()?;
    let mut payload_len: usize = 8 + 2 + tl_len + 8 + 8 + 8 + 2;
    for r in records {
        let rec_len = match r {
            WalRecord::PageImage { data, .. } => {
                1usize.checked_add(4 + 4 + 2)?.checked_add(u16::try_from(data.len()).ok()? as usize)?
            }
            WalRecord::PageDelta { patch, .. } => {
                1usize.checked_add(4 + 4 + 2 + 2)?.checked_add(u16::try_from(patch.len()).ok()? as usize)?
            }
            WalRecord::TruncateRel { .. } => 1 + 4 + 4,
            WalRecord::EpochMarker { .. } => 1 + 8,
        };
        payload_len = payload_len.checked_add(rec_len)?;
    }
    let _ = u32::try_from(payload_len).ok()?;
    let chunk_count = payload_len.div_ceil(WAL_CHUNK_CAPACITY).max(1);
    if chunk_count > MAX_WAL_BLOCKS_PER_ENTRY {
        return None;
    }
    Some(chunk_count as u16)
}

/// Serialize a `WalBlockRecord` into `1..=MAX_WAL_BLOCKS_PER_ENTRY` CRC32C-sealed 4 KiB blocks
/// (`NEONWL02`) with an overall `entry_crc` so any torn multi-block crash is cleanly discarded.
pub fn encode_wal_blocks(rec: &WalBlockRecord) -> Option<Vec<[u8; BLOCK_SIZE]>> {
    if rec.wal_seq == 0 {
        return None;
    }
    let mut payload = Vec::with_capacity(256);
    payload.extend_from_slice(&rec.wal_seq.to_le_bytes());
    if !push_str_u16(&mut payload, &rec.timeline_id) {
        return None;
    }
    payload.extend_from_slice(&rec.entry.lsn.to_le_bytes());
    payload.extend_from_slice(&rec.entry.fence_token.to_le_bytes());
    payload.extend_from_slice(&rec.entry.tx_id.to_le_bytes());
    let rcount = u16::try_from(rec.entry.records.len()).ok()?;
    payload.extend_from_slice(&rcount.to_le_bytes());
    for r in &rec.entry.records {
        match r {
            WalRecord::PageImage { page_id, data } => {
                payload.push(REC_PAGE_IMAGE);
                payload.extend_from_slice(&page_id.rel.to_le_bytes());
                payload.extend_from_slice(&page_id.blkno.to_le_bytes());
                if !push_bytes_u16(&mut payload, data) {
                    return None;
                }
            }
            WalRecord::PageDelta {
                page_id,
                offset,
                patch,
            } => {
                payload.push(REC_PAGE_DELTA);
                payload.extend_from_slice(&page_id.rel.to_le_bytes());
                payload.extend_from_slice(&page_id.blkno.to_le_bytes());
                payload.extend_from_slice(&offset.to_le_bytes());
                if !push_bytes_u16(&mut payload, patch) {
                    return None;
                }
            }
            WalRecord::TruncateRel { rel, new_nblocks } => {
                payload.push(REC_TRUNCATE_REL);
                payload.extend_from_slice(&rel.to_le_bytes());
                payload.extend_from_slice(&new_nblocks.to_le_bytes());
            }
            WalRecord::EpochMarker { fence_token } => {
                payload.push(REC_EPOCH_MARKER);
                payload.extend_from_slice(&fence_token.to_le_bytes());
            }
        }
    }

    let total_len = u32::try_from(payload.len()).ok()?;
    let chunk_count = payload.len().div_ceil(WAL_CHUNK_CAPACITY).max(1);
    if chunk_count > MAX_WAL_BLOCKS_PER_ENTRY {
        return None;
    }
    let entry_crc = crc32c(&payload);
    let mut blocks = Vec::with_capacity(chunk_count);
    for chunk_idx in 0..chunk_count {
        let start = chunk_idx * WAL_CHUNK_CAPACITY;
        let end = (start + WAL_CHUNK_CAPACITY).min(payload.len());
        let slice = &payload[start..end];
        let mut block = [0u8; BLOCK_SIZE];
        block[0..8].copy_from_slice(WAL_MAGIC_V2);
        block[8..12].copy_from_slice(&(slice.len() as u32).to_le_bytes());
        block[12..20].copy_from_slice(&rec.wal_seq.to_le_bytes());
        block[20..22].copy_from_slice(&(chunk_idx as u16).to_le_bytes());
        block[22..24].copy_from_slice(&(chunk_count as u16).to_le_bytes());
        block[24..28].copy_from_slice(&total_len.to_le_bytes());
        block[28..32].copy_from_slice(&entry_crc.to_le_bytes());
        block[32..32 + slice.len()].copy_from_slice(slice);
        let crc_off = 32 + slice.len();
        let block_crc = crc32c(&block[0..crc_off]);
        block[crc_off..crc_off + 4].copy_from_slice(&block_crc.to_le_bytes());
        blocks.push(block);
    }
    Some(blocks)
}

/// Verify per-block CRC32C and decode one `NEONWL02` WAL chunk from a raw 4 KiB block.
pub fn decode_wal_chunk(block: &[u8; BLOCK_SIZE]) -> Option<WalChunk> {
    if &block[0..8] != WAL_MAGIC_V2 {
        return None;
    }
    let chunk_len = u32::from_le_bytes(block[8..12].try_into().ok()?) as usize;
    if chunk_len > WAL_CHUNK_CAPACITY {
        return None;
    }
    let crc_off = WAL_CHUNK_HEADER_BYTES.checked_add(chunk_len)?;
    let expected_crc = u32::from_le_bytes(block[crc_off..crc_off + 4].try_into().ok()?);
    if crc32c(&block[0..crc_off]) != expected_crc {
        return None;
    }
    let base_block_seq = u64::from_le_bytes(block[12..20].try_into().ok()?);
    let chunk_idx = u16::from_le_bytes(block[20..22].try_into().ok()?);
    let chunk_count = u16::from_le_bytes(block[22..24].try_into().ok()?);
    let total_len = u32::from_le_bytes(block[24..28].try_into().ok()?);
    let entry_crc = u32::from_le_bytes(block[28..32].try_into().ok()?);
    if base_block_seq == 0
        || chunk_count == 0
        || (chunk_count as usize) > MAX_WAL_BLOCKS_PER_ENTRY
        || chunk_idx >= chunk_count
        || base_block_seq.checked_add(u64::from(chunk_count - 1)).is_none()
        || (total_len as usize) > MAX_WAL_BLOCKS_PER_ENTRY * WAL_CHUNK_CAPACITY
    {
        return None;
    }
    Some(WalChunk {
        base_block_seq,
        chunk_idx,
        chunk_count,
        total_len,
        entry_crc,
        data: block[WAL_CHUNK_HEADER_BYTES..crc_off].to_vec(),
    })
}

fn decode_wal_payload(payload: &[u8], expected_wal_seq: u64, block_count: u16) -> Option<WalBlockRecord> {
    let mut cur = Cursor::new(payload);
    let wal_seq = cur.u64()?;
    if wal_seq == 0 || wal_seq != expected_wal_seq {
        return None;
    }
    let timeline_id = cur.str_u16()?;
    let lsn = cur.u64()?;
    let fence_token = cur.u64()?;
    let tx_id = cur.u64()?;
    let rcount = cur.u16()? as usize;
    let mut records = Vec::with_capacity(rcount.min(cur.remaining() / 9).min(128));
    for _ in 0..rcount {
        match cur.u8()? {
            REC_PAGE_IMAGE => {
                let page_id = PageId::new(cur.u32()?, cur.u32()?);
                let data = cur.bytes_u16()?;
                records.push(WalRecord::PageImage { page_id, data });
            }
            REC_PAGE_DELTA => {
                let page_id = PageId::new(cur.u32()?, cur.u32()?);
                let offset = cur.u16()?;
                let patch = cur.bytes_u16()?;
                records.push(WalRecord::PageDelta {
                    page_id,
                    offset,
                    patch,
                });
            }
            REC_TRUNCATE_REL => {
                let rel = cur.u32()?;
                let new_nblocks = cur.u32()?;
                records.push(WalRecord::TruncateRel { rel, new_nblocks });
            }
            REC_EPOCH_MARKER => {
                let ft = cur.u64()?;
                records.push(WalRecord::EpochMarker { fence_token: ft });
            }
            _ => return None,
        }
    }
    if !cur.is_eof() {
        return None;
    }
    Some(WalBlockRecord {
        wal_seq,
        block_count,
        timeline_id,
        entry: CommittedWalEntry {
            lsn,
            fence_token,
            tx_id,
            records,
        },
    })
}

/// Reassemble complete, physical-LBA-verified, full-entry CRC32C-verified multi-block WAL records
/// from raw scanned `(lba, WalChunk)` pairs. Incomplete or torn entries are cleanly discarded,
/// and keying by `(base_block_seq, chunk_count, total_len, entry_crc)` ensures a stale torn chunk
/// from an aborted write can never poison a distinct complete entry.
pub fn reassemble_wal_chunks(chunks: Vec<(u64, WalChunk)>) -> Vec<WalBlockRecord> {
    reassemble_wal_chunks_with_slots(chunks, WAL_SLOTS)
}

pub fn reassemble_wal_chunks_with_slots(
    chunks: Vec<(u64, WalChunk)>,
    wal_slots: u64,
) -> Vec<WalBlockRecord> {
    let slots = wal_slots.clamp(WAL_SLOTS, MAX_WAL_SLOTS);
    let mut groups: BTreeMap<(u64, u16, u32, u32), Vec<WalChunk>> = BTreeMap::new();
    for (lba, ch) in chunks {
        // Verify each chunk sits at the exact physical ring LBA for `(base_block_seq + chunk_idx)`.
        let Some(expected_seq) = ch.base_block_seq.checked_add(u64::from(ch.chunk_idx)) else {
            continue;
        };
        let Some(zero_based) = expected_seq.checked_sub(1) else {
            continue;
        };
        let expected_lba = WAL_LBA_START + (zero_based % slots);
        if lba != expected_lba {
            continue;
        }
        groups
            .entry((ch.base_block_seq, ch.chunk_count, ch.total_len, ch.entry_crc))
            .or_default()
            .push(ch);
    }

    let mut complete = Vec::new();
    for ((base_seq, cnt, total_len, entry_crc), mut group) in groups {
        if group.len() != cnt as usize {
            continue;
        }
        group.sort_by_key(|c| c.chunk_idx);
        if !group
            .iter()
            .enumerate()
            .all(|(i, c)| c.chunk_idx as usize == i)
        {
            continue;
        }
        let mut payload = Vec::with_capacity(total_len as usize);
        for c in &group {
            payload.extend_from_slice(&c.data);
        }
        if payload.len() != total_len as usize || crc32c(&payload) != entry_crc {
            continue;
        }
        if let Some(rec) = decode_wal_payload(&payload, base_seq, cnt) {
            complete.push(rec);
        }
    }
    complete.sort_by_key(|r| r.wal_seq);
    complete
}

/// S3 Flushability Invariant pre-check: returns `true` iff a standalone single-LSN `DeltaLayer`
/// containing `records` fits inside `MAX_DELTA_LAYER_BYTES` (`24 KiB`).
pub fn check_s3_flushable(timeline_id: &str, records: &[WalRecord]) -> bool {
    let mut ops: BTreeMap<PageId, Vec<(Lsn, PageOp)>> = BTreeMap::new();
    let mut rel_truncations: BTreeMap<u32, Vec<(Lsn, u32)>> = BTreeMap::new();
    let probe_lsn: Lsn = u64::MAX;
    for r in records {
        match r {
            WalRecord::PageImage { page_id, data } => {
                // Match `EphemeralLayer::push_wal` which zero-pads/truncates images to `PAGE_SIZE`.
                let mut page = vec![0u8; alakir_core::safekeeper::PAGE_SIZE];
                let n = data.len().min(page.len());
                page[..n].copy_from_slice(&data[..n]);
                ops.entry(*page_id)
                    .or_default()
                    .push((probe_lsn, PageOp::Image(page)));
            }
            WalRecord::PageDelta {
                page_id,
                offset,
                patch,
            } => {
                ops.entry(*page_id).or_default().push((
                    probe_lsn,
                    PageOp::Delta {
                        offset: *offset,
                        patch: patch.clone(),
                    },
                ));
            }
            WalRecord::TruncateRel { rel, new_nblocks } => {
                rel_truncations
                    .entry(*rel)
                    .or_default()
                    .push((probe_lsn, *new_nblocks));
            }
            WalRecord::EpochMarker { .. } => {}
        }
    }
    let probe = DeltaLayer {
        id: String::new(),
        timeline_id: timeline_id.to_string(),
        start_lsn: probe_lsn,
        end_lsn: probe_lsn,
        ops,
        rel_truncations,
    };
    encode_s3_delta_layer(&probe).is_some()
}

/// Encode a `PAGE_SIZE` page as non-zero runs (`[count:u16 | (off:u16, len:u16, bytes)*]`),
/// coalescing gaps of <= 4 zero bytes. Returns `None` unless strictly smaller than raw `PAGE_SIZE`.
fn encode_rle_image(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() != alakir_core::safekeeper::PAGE_SIZE {
        return None;
    }
    let mut runs: Vec<(u16, u16)> = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        while i < data.len() && data[i] == 0 {
            i += 1;
        }
        if i >= data.len() {
            break;
        }
        let start = i;
        while i < data.len() {
            if data[i] != 0 {
                i += 1;
            } else {
                let mut z = i;
                while z < data.len() && data[z] == 0 && (z - i) <= 4 {
                    z += 1;
                }
                if z < data.len() && data[z] != 0 && (z - i) <= 4 {
                    i = z;
                } else {
                    break;
                }
            }
        }
        runs.push((start as u16, (i - start) as u16));
    }
    let est = 2usize + runs.iter().map(|&(_, l)| 4 + l as usize).sum::<usize>();
    if est + 2 >= data.len() {
        return None;
    }
    let count = u16::try_from(runs.len()).ok()?;
    let mut out = Vec::with_capacity(est);
    out.extend_from_slice(&count.to_le_bytes());
    for (off, len) in runs {
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        let s = off as usize;
        out.extend_from_slice(&data[s..s + len as usize]);
    }
    Some(out)
}

fn decode_rle_image(raw: &[u8]) -> Option<Vec<u8>> {
    let mut cur = Cursor::new(raw);
    let count = cur.u16()? as usize;
    let mut page = vec![0u8; alakir_core::safekeeper::PAGE_SIZE];
    let mut prev_end = 0usize;
    for _ in 0..count {
        let off = cur.u16()? as usize;
        let len = cur.u16()? as usize;
        if off < prev_end || len == 0 {
            return None;
        }
        let end = off.checked_add(len)?;
        if end > page.len() {
            return None;
        }
        let chunk = cur.take(len)?;
        page[off..end].copy_from_slice(chunk);
        prev_end = end;
    }
    if !cur.is_eof() {
        return None;
    }
    Some(page)
}

/// Encode an immutable `DeltaLayer` for S3 upload (`<= MAX_DELTA_LAYER_BYTES`).
pub fn encode_s3_delta_layer(delta: &DeltaLayer) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(DELTA_MAGIC);
    if !push_str_u16(&mut out, &delta.timeline_id) {
        return None;
    }
    out.extend_from_slice(&delta.start_lsn.to_le_bytes());
    out.extend_from_slice(&delta.end_lsn.to_le_bytes());
    let pcount = u16::try_from(delta.ops.len()).ok()?;
    out.extend_from_slice(&pcount.to_le_bytes());
    for (pid, ops) in &delta.ops {
        out.extend_from_slice(&pid.rel.to_le_bytes());
        out.extend_from_slice(&pid.blkno.to_le_bytes());
        let ocount = u16::try_from(ops.len()).ok()?;
        out.extend_from_slice(&ocount.to_le_bytes());
        for (lsn, op) in ops {
            out.extend_from_slice(&lsn.to_le_bytes());
            match op {
                PageOp::Image(data) => {
                    if let Some(rle) = encode_rle_image(data) {
                        out.push(OP_RLE_IMAGE);
                        if !push_bytes_u16(&mut out, &rle) {
                            return None;
                        }
                    } else {
                        out.push(OP_FULL_IMAGE);
                        if !push_bytes_u16(&mut out, data) {
                            return None;
                        }
                    }
                }
                PageOp::Delta { offset, patch } => {
                    out.push(OP_PATCH);
                    out.extend_from_slice(&offset.to_le_bytes());
                    if !push_bytes_u16(&mut out, patch) {
                        return None;
                    }
                }
                PageOp::Truncate => {
                    out.push(OP_TRUNCATE);
                }
            }
            if out.len().saturating_add(4) > MAX_DELTA_LAYER_BYTES {
                return None;
            }
        }
    }
    let tcount = u16::try_from(delta.rel_truncations.len()).ok()?;
    out.extend_from_slice(&tcount.to_le_bytes());
    for (&rel, truncs) in &delta.rel_truncations {
        out.extend_from_slice(&rel.to_le_bytes());
        let n = u16::try_from(truncs.len()).ok()?;
        out.extend_from_slice(&n.to_le_bytes());
        for &(lsn, new_nblocks) in truncs {
            out.extend_from_slice(&lsn.to_le_bytes());
            out.extend_from_slice(&new_nblocks.to_le_bytes());
        }
        if out.len().saturating_add(4) > MAX_DELTA_LAYER_BYTES {
            return None;
        }
    }
    if out.len().saturating_add(4) > MAX_DELTA_LAYER_BYTES {
        return None;
    }
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    Some(out)
}

/// Decode and CRC32C-verify an immutable `DeltaLayer` fetched back from S3.
pub fn decode_s3_delta_layer(layer_id: &str, bytes: &[u8]) -> Option<DeltaLayer> {
    if bytes.len() < 12 || &bytes[0..8] != DELTA_MAGIC {
        return None;
    }
    let crc_off = bytes.len() - 4;
    let expected_crc = u32::from_le_bytes(bytes[crc_off..].try_into().ok()?);
    if crc32c(&bytes[..crc_off]) != expected_crc {
        return None;
    }
    let mut cur = Cursor::new(&bytes[8..crc_off]);
    let timeline_id = cur.str_u16()?;
    let start_lsn = cur.u64()?;
    let end_lsn = cur.u64()?;
    if start_lsn > end_lsn {
        return None;
    }
    let pcount = cur.u16()? as usize;
    let mut decoded_bytes: usize = 0;
    let mut ops: BTreeMap<PageId, Vec<(Lsn, PageOp)>> = BTreeMap::new();
    for _ in 0..pcount {
        let pid = PageId::new(cur.u32()?, cur.u32()?);
        let ocount = cur.u16()? as usize;
        let mut page_ops = Vec::with_capacity(ocount.min(cur.remaining() / 9).min(64));
        for _ in 0..ocount {
            let lsn = cur.u64()?;
            let op = match cur.u8()? {
                OP_FULL_IMAGE => {
                    let img = cur.bytes_u16()?;
                    decoded_bytes = decoded_bytes.checked_add(img.len())?;
                    if decoded_bytes > MAX_DECODED_DELTA_BYTES {
                        return None;
                    }
                    PageOp::Image(img)
                }
                OP_RLE_IMAGE => {
                    decoded_bytes = decoded_bytes.checked_add(alakir_core::safekeeper::PAGE_SIZE)?;
                    if decoded_bytes > MAX_DECODED_DELTA_BYTES {
                        return None;
                    }
                    let rle = cur.bytes_u16()?;
                    PageOp::Image(decode_rle_image(&rle)?)
                }
                OP_PATCH => {
                    let offset = cur.u16()?;
                    let patch = cur.bytes_u16()?;
                    decoded_bytes = decoded_bytes.checked_add(patch.len())?;
                    if decoded_bytes > MAX_DECODED_DELTA_BYTES {
                        return None;
                    }
                    PageOp::Delta { offset, patch }
                }
                OP_TRUNCATE => PageOp::Truncate,
                _ => return None,
            };
            page_ops.push((lsn, op));
        }
        ops.insert(pid, page_ops);
    }
    let tcount = cur.u16()? as usize;
    let mut rel_truncations: BTreeMap<u32, Vec<(Lsn, u32)>> = BTreeMap::new();
    for _ in 0..tcount {
        let rel = cur.u32()?;
        let n = cur.u16()? as usize;
        let mut truncs = Vec::with_capacity(n.min(cur.remaining() / 12).min(64));
        for _ in 0..n {
            truncs.push((cur.u64()?, cur.u32()?));
        }
        rel_truncations.insert(rel, truncs);
    }
    if !cur.is_eof() {
        return None;
    }
    Some(DeltaLayer {
        id: layer_id.to_string(),
        timeline_id,
        start_lsn,
        end_lsn,
        ops,
        rel_truncations,
    })
}
