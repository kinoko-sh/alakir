//! Compact deterministic binary codecs for:
//! 1. A/B Meta Superblocks (`NEONMT01` + CRC32C) in actor-relative LBAs `0..2`
//! 2. Raw 4 KiB WAL blocks (`NEONWL01` + CRC32C) in actor-relative LBAs `2..64`
//! 3. Compact S3 `DeltaLayer` objects (`NEONDL01`) fitting inside `MAX_EGRESS_BODY_LEN` (512 B)

use std::collections::BTreeMap;

use alakir_core::pageserver::{DeltaLayer, DeltaLayerMeta, PageOp, Timeline};
use alakir_core::safekeeper::{CommittedWalEntry, Lsn, PageId, WalRecord};
use alakir_os_abi::{BLOCK_SIZE, MAX_EGRESS_BODY_LEN, crc32c};

pub const META_LBA_A: u64 = 0;
pub const META_LBA_B: u64 = 1;
pub const WAL_LBA_START: u64 = 2;
pub const WAL_SLOTS: u64 = 62;
pub const TOTAL_LBAS: u64 = WAL_LBA_START + WAL_SLOTS;

const META_MAGIC: &[u8; 8] = b"NEONMT01";
const WAL_MAGIC: &[u8; 8] = b"NEONWL01";
const DELTA_MAGIC: &[u8; 8] = b"NEONDL01";

const REC_PAGE_IMAGE: u8 = 1;
const REC_PAGE_DELTA: u8 = 2;
const REC_TRUNCATE_REL: u8 = 3;
const REC_EPOCH_MARKER: u8 = 4;

const OP_FULL_IMAGE: u8 = 1;
const OP_PATCH: u8 = 2;
const OP_TRUNCATE: u8 = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetaSnapshot {
    pub seq: u64,
    pub active_fence: u64,
    pub wal_seq: u64,
    pub timelines: Vec<Timeline>,
}

impl MetaSnapshot {
    pub const fn target_lba_for_seq(seq: u64) -> u64 {
        if seq & 1 == 1 { META_LBA_A } else { META_LBA_B }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalBlockRecord {
    pub wal_seq: u64,
    pub timeline_id: String,
    pub entry: CommittedWalEntry,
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
        let Ok(d_count) = u16::try_from(tl.delta_layers.len()) else {
            return false;
        };
        payload.extend_from_slice(&d_count.to_le_bytes());
        for d in &tl.delta_layers {
            if !push_str_u16(&mut payload, &d.id) {
                return false;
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

    let total = 12usize.saturating_add(payload.len()).saturating_add(4);
    if total > BLOCK_SIZE {
        return false;
    }
    block.fill(0);
    block[0..8].copy_from_slice(META_MAGIC);
    block[8..12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    block[12..12 + payload.len()].copy_from_slice(&payload);
    let crc = crc32c(&block[0..12 + payload.len()]);
    block[12 + payload.len()..16 + payload.len()].copy_from_slice(&crc.to_le_bytes());
    true
}

pub fn decode_meta_block(block: &[u8; BLOCK_SIZE]) -> Option<MetaSnapshot> {
    if &block[0..8] != META_MAGIC {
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
    let mut cur = Cursor::new(&block[12..crc_off]);
    let seq = cur.u64()?;
    if seq == 0 {
        return None;
    }
    let active_fence = cur.u64()?;
    let wal_seq = cur.u64()?;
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
        let d_count = cur.u16()? as usize;
        let mut delta_layers = Vec::with_capacity(d_count.min(cur.remaining() / 24).min(64));
        for _ in 0..d_count {
            let did = cur.str_u16()?;
            let start_lsn = cur.u64()?;
            let end_lsn = cur.u64()?;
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
        timelines,
    })
}

pub fn pick_latest_meta(a: Option<MetaSnapshot>, b: Option<MetaSnapshot>) -> Option<MetaSnapshot> {
    match (a, b) {
        (Some(x), Some(y)) => Some(if y.seq > x.seq { y } else { x }),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

pub fn encode_wal_block(rec: &WalBlockRecord, block: &mut [u8; BLOCK_SIZE]) -> bool {
    let mut payload = Vec::with_capacity(256);
    payload.extend_from_slice(&rec.wal_seq.to_le_bytes());
    if !push_str_u16(&mut payload, &rec.timeline_id) {
        return false;
    }
    payload.extend_from_slice(&rec.entry.lsn.to_le_bytes());
    payload.extend_from_slice(&rec.entry.fence_token.to_le_bytes());
    payload.extend_from_slice(&rec.entry.tx_id.to_le_bytes());
    let Ok(rcount) = u16::try_from(rec.entry.records.len()) else {
        return false;
    };
    payload.extend_from_slice(&rcount.to_le_bytes());
    for r in &rec.entry.records {
        match r {
            WalRecord::PageImage { page_id, data } => {
                payload.push(REC_PAGE_IMAGE);
                payload.extend_from_slice(&page_id.rel.to_le_bytes());
                payload.extend_from_slice(&page_id.blkno.to_le_bytes());
                if !push_bytes_u16(&mut payload, data) {
                    return false;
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
                    return false;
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

    let total = 12usize.saturating_add(payload.len()).saturating_add(4);
    if total > BLOCK_SIZE {
        return false;
    }
    block.fill(0);
    block[0..8].copy_from_slice(WAL_MAGIC);
    block[8..12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    block[12..12 + payload.len()].copy_from_slice(&payload);
    let crc = crc32c(&block[0..12 + payload.len()]);
    block[12 + payload.len()..16 + payload.len()].copy_from_slice(&crc.to_le_bytes());
    true
}

pub fn decode_wal_block(block: &[u8; BLOCK_SIZE]) -> Option<WalBlockRecord> {
    if &block[0..8] != WAL_MAGIC {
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
    let mut cur = Cursor::new(&block[12..crc_off]);
    let wal_seq = cur.u64()?;
    if wal_seq == 0 {
        return None;
    }
    let timeline_id = cur.str_u16()?;
    let lsn = cur.u64()?;
    let fence_token = cur.u64()?;
    let tx_id = cur.u64()?;
    let rcount = cur.u16()? as usize;
    let mut records = Vec::with_capacity(rcount.min(cur.remaining() / 9).min(64));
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
        timeline_id,
        entry: CommittedWalEntry {
            lsn,
            fence_token,
            tx_id,
            records,
        },
    })
}

/// Encode an immutable `DeltaLayer` for S3 upload (`<= MAX_EGRESS_BODY_LEN` = 512 bytes).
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
                    out.push(OP_FULL_IMAGE);
                    if !push_bytes_u16(&mut out, data) {
                        return None;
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
    }
    if out.len().saturating_add(4) > MAX_EGRESS_BODY_LEN {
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
    let mut ops: BTreeMap<PageId, Vec<(Lsn, PageOp)>> = BTreeMap::new();
    for _ in 0..pcount {
        let pid = PageId::new(cur.u32()?, cur.u32()?);
        let ocount = cur.u16()? as usize;
        let mut page_ops = Vec::with_capacity(ocount.min(cur.remaining() / 9).min(64));
        for _ in 0..ocount {
            let lsn = cur.u64()?;
            let op = match cur.u8()? {
                OP_FULL_IMAGE => PageOp::Image(cur.bytes_u16()?),
                OP_PATCH => {
                    let offset = cur.u16()?;
                    let patch = cur.bytes_u16()?;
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
