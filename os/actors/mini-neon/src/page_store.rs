//! Variable-length 4 KiB slotted page storage layout for `mini-neon` (Slice `16c`).
//!
//! Layout of each 4 KiB page (`PAGE_SIZE = 4096`):
//! ```text
//! [0..4]   magic      = b"SLTP" (all-zero page is treated as an empty initialized page)
//! [4..6]   flags      = u16 LE (0 = data page, 1 = catalog page)
//! [6..8]   slot_count = u16 LE (line-pointer entries growing forward from offset 16)
//! [8..10]  free_end   = u16 LE (lowest tuple offset; starts at 4096, grows backward)
//! [10..12] live_count = u16 LE (count of non-tombstoned slots)
//! [12..16] reserved   = u32 LE (0)
//! [16 .. 16 + slot_count * 4] line pointers: `(off: u16 LE, len: u16 LE)` (`off == 0` => deleted)
//! [free_end .. 4096]          packed variable-length tuples
//! ```
//!
//! - Catalog page `PageId(0, 0)`: variable-length table descriptors (`rel`, `page_count`, `name`,
//!   up to `MAX_COLS = 16` columns with names up to 63 B and SQL type tags).
//! - Table data pages `PageId(rel, 0..page_count)`: variable-length row tuples up to
//!   `MAX_TUPLE_BYTES = 3584` B (~3.5 KiB per row), with in-page compaction preserving live slot IDs.

use alakir_core::safekeeper::{PAGE_SIZE, PageId, WalRecord};

pub const CATALOG_PAGE: PageId = PageId::new(0, 0);
pub const SLOTTED_MAGIC: [u8; 4] = *b"SLTP";
pub const HEADER_BYTES: usize = 16;
pub const LINE_PTR_BYTES: usize = 4;

pub const FLAG_DATA_PAGE: u16 = 0;
pub const FLAG_CATALOG_PAGE: u16 = 1;

pub const MAX_TABLES: usize = 64;
pub const MAX_PAGES_PER_TABLE: u32 = 512; // 2 MiB per table (fits safely inside mini-neon 8 MiB Wasm RAM even on full-table UPDATE)
pub const MAX_COLS: usize = 16;
pub const MAX_TABLE_NAME: usize = 63;
pub const MAX_COL_NAME: usize = 63;
pub const MAX_TUPLE_BYTES: usize = 3584;

/// Compact SQL column type tags stored in the catalog tuple (also surfaced in Slice `16d` `pg_catalog`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ColType {
    Int4 = 1,
    Text = 2,
    Bool = 3,
    Int8 = 4,
    Bytea = 5,
}

impl ColType {
    pub fn from_sql_type(raw: &str) -> Self {
        let base = raw
            .split('(')
            .next()
            .unwrap_or(raw)
            .trim()
            .to_ascii_uppercase();
        match base.as_str() {
            "BIGINT" | "INT8" | "BIGSERIAL" => Self::Int8,
            "INT" | "INT4" | "INTEGER" | "SERIAL" | "SMALLINT" | "INT2" | "SMALLSERIAL" => {
                Self::Int4
            }
            "BOOL" | "BOOLEAN" => Self::Bool,
            "BYTEA" => Self::Bytea,
            _ => Self::Text,
        }
    }

    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Int4,
            3 => Self::Bool,
            4 => Self::Int8,
            5 => Self::Bytea,
            _ => Self::Text,
        }
    }

    pub const fn pg_type_oid(self) -> u32 {
        match self {
            Self::Int4 => 23,
            Self::Text => 25,
            Self::Bool => 16,
            Self::Int8 => 20,
            Self::Bytea => 17,
        }
    }

    pub const fn pg_typname(self) -> &'static str {
        match self {
            Self::Int4 => "int4",
            Self::Text => "text",
            Self::Bool => "bool",
            Self::Int8 => "int8",
            Self::Bytea => "bytea",
        }
    }

    pub const fn pg_format_type(self) -> &'static str {
        match self {
            Self::Int4 => "integer",
            Self::Text => "text",
            Self::Bool => "boolean",
            Self::Int8 => "bigint",
            Self::Bytea => "bytea",
        }
    }

    pub const fn pg_typlen(self) -> i16 {
        match self {
            Self::Int4 => 4,
            Self::Int8 => 8,
            Self::Bool => 1,
            Self::Text | Self::Bytea => -1,
        }
    }

    pub const fn pg_attstorage(self) -> &'static str {
        match self {
            Self::Int4 | Self::Int8 | Self::Bool => "p",
            Self::Text | Self::Bytea => "x",
        }
    }

    pub const ALL: [Self; 5] = [Self::Bool, Self::Bytea, Self::Int8, Self::Int4, Self::Text];
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableMeta {
    pub slot_idx: usize,
    pub rel: u32,
    pub page_count: u32,
    pub name: String,
    pub cols: Vec<String>,
    pub col_types: Vec<ColType>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowSlot {
    pub blkno: u32,
    pub slot_idx: usize,
    pub vals: Vec<String>,
}

#[derive(Clone, Copy, Debug)]
struct PageHeader {
    flags: u16,
    slot_count: u16,
    free_end: u16,
    live_count: u16,
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(off..off + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn write_u16_le(buf: &mut [u8], off: usize, val: u16) {
    buf[off..off + 2].copy_from_slice(&val.to_le_bytes());
}

fn is_all_zero(page: &[u8]) -> bool {
    page.iter().all(|&b| b == 0)
}

fn read_header(page: &[u8]) -> Option<PageHeader> {
    if page.len() != PAGE_SIZE {
        return None;
    }
    if is_all_zero(page) {
        return Some(PageHeader {
            flags: FLAG_DATA_PAGE,
            slot_count: 0,
            free_end: PAGE_SIZE as u16,
            live_count: 0,
        });
    }
    if page[0..4] != SLOTTED_MAGIC {
        return None;
    }
    let flags = read_u16_le(page, 4)?;
    let slot_count = read_u16_le(page, 6)?;
    let free_end = read_u16_le(page, 8)?;
    let live_count = read_u16_le(page, 10)?;
    let lp_end = HEADER_BYTES.checked_add((slot_count as usize).checked_mul(LINE_PTR_BYTES)?)?;
    if (free_end as usize) < lp_end || (free_end as usize) > PAGE_SIZE || live_count > slot_count {
        return None;
    }
    Some(PageHeader {
        flags,
        slot_count,
        free_end,
        live_count,
    })
}

fn write_header(page: &mut [u8], hdr: PageHeader) {
    page[0..4].copy_from_slice(&SLOTTED_MAGIC);
    write_u16_le(page, 4, hdr.flags);
    write_u16_le(page, 6, hdr.slot_count);
    write_u16_le(page, 8, hdr.free_end);
    write_u16_le(page, 10, hdr.live_count);
    page[12..16].fill(0);
}

fn read_line_ptr(page: &[u8], idx: usize) -> Option<(u16, u16)> {
    let off = HEADER_BYTES.checked_add(idx.checked_mul(LINE_PTR_BYTES)?)?;
    let tup_off = read_u16_le(page, off)?;
    let tup_len = read_u16_le(page, off + 2)?;
    Some((tup_off, tup_len))
}

fn write_line_ptr(page: &mut [u8], idx: usize, tup_off: u16, tup_len: u16) {
    let off = HEADER_BYTES + idx * LINE_PTR_BYTES;
    write_u16_le(page, off, tup_off);
    write_u16_le(page, off + 2, tup_len);
}

/// Mutable handle over a 4 KiB slotted page supporting insert, update, delete, compaction,
/// and compact WAL delta/image emission.
#[derive(Clone)]
pub struct SlottedPage {
    buf: [u8; PAGE_SIZE],
    hdr: PageHeader,
    /// True if compaction or multi-slot mutation happened (emit a single `PageImage`).
    dirty_full_image: bool,
}

impl SlottedPage {
    pub fn open(raw: &[u8], default_flags: u16) -> Option<Self> {
        if raw.len() != PAGE_SIZE {
            return None;
        }
        let mut buf = [0u8; PAGE_SIZE];
        buf.copy_from_slice(raw);
        let was_zero = is_all_zero(&buf);
        let mut hdr = read_header(&buf)?;
        if was_zero {
            hdr.flags = default_flags;
            write_header(&mut buf, hdr);
        } else {
            // Strictly validate EVERY line pointer (`0..slot_count`) and exact `live_count`
            // so corrupt/overlapping/OOB pages are rejected cleanly at `open` (never panic later).
            let mut counted_live = 0u16;
            for idx in 0..(hdr.slot_count as usize) {
                let (off, len) = read_line_ptr(&buf, idx)?;
                if off == 0 && len == 0 {
                    continue;
                }
                if off == 0 || len == 0 {
                    return None;
                }
                let start = off as usize;
                let end = start.checked_add(len as usize)?;
                if start < hdr.free_end as usize || end > PAGE_SIZE {
                    return None;
                }
                counted_live = counted_live.checked_add(1)?;
            }
            if counted_live != hdr.live_count {
                return None;
            }
        }
        Some(Self {
            buf,
            hdr,
            dirty_full_image: false,
        })
    }

    pub fn as_bytes(&self) -> &[u8; PAGE_SIZE] {
        &self.buf
    }

    pub fn iter_live(&self) -> Vec<(usize, &[u8])> {
        let min_off = self.hdr.free_end as usize;
        let mut out = Vec::with_capacity(self.hdr.live_count as usize);
        for idx in 0..(self.hdr.slot_count as usize) {
            let Some((off, len)) = read_line_ptr(&self.buf, idx) else {
                break;
            };
            if off == 0 || len == 0 {
                continue;
            }
            let start = off as usize;
            let Some(end) = start.checked_add(len as usize) else {
                continue;
            };
            if start < min_off || end > PAGE_SIZE {
                continue;
            }
            out.push((idx, &self.buf[start..end]));
        }
        out
    }

    /// Compact all live tuples tightly toward `PAGE_SIZE`, preserving every live slot's `slot_idx`.
    /// Trims trailing tombstone slots from `slot_count` so repeated delete/insert churn never leaks line pointers.
    /// Returns `false` (leaving `self` untouched) if corrupt overlapping tuples exceed page capacity.
    pub fn compact(&mut self) -> bool {
        let min_off = self.hdr.free_end as usize;
        let mut live: Vec<(usize, Vec<u8>)> = Vec::with_capacity(self.hdr.live_count as usize);
        let mut highest_live: Option<usize> = None;
        for idx in 0..(self.hdr.slot_count as usize) {
            let Some((off, len)) = read_line_ptr(&self.buf, idx) else {
                continue;
            };
            if off == 0 || len == 0 {
                continue;
            }
            let start = off as usize;
            let Some(end) = start.checked_add(len as usize) else {
                return false;
            };
            if start < min_off || end > PAGE_SIZE {
                return false;
            }
            live.push((idx, self.buf[start..end].to_vec()));
            highest_live = Some(idx);
        }

        let new_slot_count = highest_live.map_or(0, |h| h + 1);
        let new_lp_end = HEADER_BYTES + new_slot_count * LINE_PTR_BYTES;
        let total_live_bytes: usize = live.iter().map(|(_, b)| b.len()).sum();
        if new_lp_end.saturating_add(total_live_bytes) > PAGE_SIZE {
            return false;
        }
        // Zero everything after header before re-packing.
        self.buf[HEADER_BYTES..].fill(0);
        let mut cursor = PAGE_SIZE;
        let mut count = 0u16;
        for (idx, bytes) in live {
            cursor -= bytes.len();
            self.buf[cursor..cursor + bytes.len()].copy_from_slice(&bytes);
            write_line_ptr(&mut self.buf, idx, cursor as u16, bytes.len() as u16);
            count += 1;
        }
        self.hdr.slot_count = new_slot_count as u16;
        self.hdr.free_end = cursor as u16;
        self.hdr.live_count = count;
        write_header(&mut self.buf, self.hdr);
        self.dirty_full_image = true;
        true
    }

    fn find_tombstone(&self) -> Option<usize> {
        for idx in 0..(self.hdr.slot_count as usize) {
            if let Some((0, _)) = read_line_ptr(&self.buf, idx) {
                return Some(idx);
            }
        }
        None
    }

    /// Insert a tuple, reusing a tombstone line pointer if present and compacting on demand.
    /// Transactional: if `None` is returned, `self` is NOT mutated.
    /// Returns `(slot_idx, compact_wal_records)` (`PageDelta`s when uncompacted, `PageImage` if compacted).
    pub fn insert_tuple(&mut self, page_id: PageId, tuple: &[u8]) -> Option<(usize, Vec<WalRecord>)> {
        if tuple.is_empty() || tuple.len() > MAX_TUPLE_BYTES {
            return None;
        }
        let reuse = self.find_tombstone();
        let extra_lp = if reuse.is_some() { 0 } else { LINE_PTR_BYTES };
        let lp_end = HEADER_BYTES + (self.hdr.slot_count as usize) * LINE_PTR_BYTES;
        let free_space = (self.hdr.free_end as usize).saturating_sub(lp_end);
        let mut working = if tuple.len() + extra_lp > free_space {
            let mut trial = self.clone();
            if !trial.compact() {
                return None;
            }
            trial
        } else {
            self.clone()
        };

        let reuse = working.find_tombstone();
        let extra_lp = if reuse.is_some() { 0 } else { LINE_PTR_BYTES };
        let lp_end = HEADER_BYTES + (working.hdr.slot_count as usize) * LINE_PTR_BYTES;
        let free_space = (working.hdr.free_end as usize).saturating_sub(lp_end);
        if tuple.len() + extra_lp > free_space {
            return None;
        }

        let slot_idx = match reuse {
            Some(i) => i,
            None => {
                let i = working.hdr.slot_count as usize;
                working.hdr.slot_count = working.hdr.slot_count.checked_add(1)?;
                i
            }
        };
        let new_off = (working.hdr.free_end as usize).checked_sub(tuple.len())?;
        working.buf[new_off..new_off + tuple.len()].copy_from_slice(tuple);
        write_line_ptr(&mut working.buf, slot_idx, new_off as u16, tuple.len() as u16);
        working.hdr.free_end = new_off as u16;
        working.hdr.live_count = working.hdr.live_count.checked_add(1)?;
        write_header(&mut working.buf, working.hdr);

        let recs = if working.dirty_full_image {
            vec![WalRecord::PageImage {
                page_id,
                data: working.buf.to_vec(),
            }]
        } else {
            let lp_off = HEADER_BYTES + slot_idx * LINE_PTR_BYTES;
            vec![
                WalRecord::PageDelta {
                    page_id,
                    offset: 0,
                    patch: working.buf[0..HEADER_BYTES].to_vec(),
                },
                WalRecord::PageDelta {
                    page_id,
                    offset: lp_off as u16,
                    patch: working.buf[lp_off..lp_off + LINE_PTR_BYTES].to_vec(),
                },
                WalRecord::PageDelta {
                    page_id,
                    offset: new_off as u16,
                    patch: tuple.to_vec(),
                },
            ]
        };
        *self = working;
        Some((slot_idx, recs))
    }

    /// Update an existing live `slot_idx` in place (if new tuple fits) or by compacting the page.
    /// Returns `Some(compact_wal_records)` (`PageDelta`s when uncompacted, `PageImage` if compacted),
    /// or `None` (leaving `self` untouched) if the updated tuple no longer fits even after compaction.
    pub fn update_slot_in_page_with_wal(
        &mut self,
        page_id: PageId,
        slot_idx: usize,
        new_tuple: &[u8],
    ) -> Option<Vec<WalRecord>> {
        if new_tuple.is_empty()
            || new_tuple.len() > MAX_TUPLE_BYTES
            || slot_idx >= self.hdr.slot_count as usize
        {
            return None;
        }
        let (old_off, old_len) = read_line_ptr(&self.buf, slot_idx)?;
        if old_off == 0 || old_len == 0 {
            return None;
        }
        let old_start = old_off as usize;
        let old_end = old_start.checked_add(old_len as usize)?;
        if old_start < self.hdr.free_end as usize || old_end > PAGE_SIZE {
            return None;
        }
        let lp_off = HEADER_BYTES + slot_idx * LINE_PTR_BYTES;

        // Fast path 1: overwrite in place if `new_tuple.len() <= old_len`.
        if new_tuple.len() <= old_len as usize {
            self.buf[old_start..old_start + new_tuple.len()].copy_from_slice(new_tuple);
            write_line_ptr(&mut self.buf, slot_idx, old_off, new_tuple.len() as u16);
            return Some(if self.dirty_full_image {
                vec![self.to_page_image(page_id)]
            } else {
                vec![
                    WalRecord::PageDelta {
                        page_id,
                        offset: lp_off as u16,
                        patch: self.buf[lp_off..lp_off + LINE_PTR_BYTES].to_vec(),
                    },
                    WalRecord::PageDelta {
                        page_id,
                        offset: old_off,
                        patch: new_tuple.to_vec(),
                    },
                ]
            });
        }
        // Fast path 2: allocate from free region if space suffices without compaction.
        let lp_end = HEADER_BYTES + (self.hdr.slot_count as usize) * LINE_PTR_BYTES;
        if new_tuple.len() <= (self.hdr.free_end as usize).saturating_sub(lp_end) {
            let new_off = (self.hdr.free_end as usize) - new_tuple.len();
            self.buf[new_off..new_off + new_tuple.len()].copy_from_slice(new_tuple);
            write_line_ptr(&mut self.buf, slot_idx, new_off as u16, new_tuple.len() as u16);
            self.hdr.free_end = new_off as u16;
            write_header(&mut self.buf, self.hdr);
            return Some(if self.dirty_full_image {
                vec![self.to_page_image(page_id)]
            } else {
                vec![
                    WalRecord::PageDelta {
                        page_id,
                        offset: 0,
                        patch: self.buf[0..HEADER_BYTES].to_vec(),
                    },
                    WalRecord::PageDelta {
                        page_id,
                        offset: lp_off as u16,
                        patch: self.buf[lp_off..lp_off + LINE_PTR_BYTES].to_vec(),
                    },
                    WalRecord::PageDelta {
                        page_id,
                        offset: new_off as u16,
                        patch: new_tuple.to_vec(),
                    },
                ]
            });
        }
        // Slow path: tentatively delete old tuple bytes, compact page, check if new tuple fits.
        let mut trial = self.clone();
        write_line_ptr(&mut trial.buf, slot_idx, 0, 0);
        trial.hdr.live_count = trial.hdr.live_count.saturating_sub(1);
        if !trial.compact() {
            return None;
        }
        let needed_lp = if slot_idx >= trial.hdr.slot_count as usize {
            (slot_idx + 1 - trial.hdr.slot_count as usize) * LINE_PTR_BYTES
        } else {
            0
        };
        let trial_lp_end = HEADER_BYTES + (trial.hdr.slot_count as usize) * LINE_PTR_BYTES;
        let trial_free = (trial.hdr.free_end as usize).saturating_sub(trial_lp_end);
        if new_tuple.len() + needed_lp > trial_free {
            return None;
        }
        if slot_idx >= trial.hdr.slot_count as usize {
            trial.hdr.slot_count = (slot_idx + 1) as u16;
        }
        let new_off = (trial.hdr.free_end as usize) - new_tuple.len();
        trial.buf[new_off..new_off + new_tuple.len()].copy_from_slice(new_tuple);
        write_line_ptr(&mut trial.buf, slot_idx, new_off as u16, new_tuple.len() as u16);
        trial.hdr.free_end = new_off as u16;
        trial.hdr.live_count += 1;
        write_header(&mut trial.buf, trial.hdr);
        trial.dirty_full_image = true;
        *self = trial;
        Some(vec![self.to_page_image(page_id)])
    }

    pub fn update_slot_in_page(&mut self, slot_idx: usize, new_tuple: &[u8]) -> bool {
        self.update_slot_in_page_with_wal(CATALOG_PAGE, slot_idx, new_tuple)
            .is_some()
    }

    /// Tombstone `slot_idx` (marks `off = 0, len = 0`, decrements `live_count`).
    /// Returns compact `PageDelta`s for single-slot delete.
    pub fn delete_slot(&mut self, page_id: PageId, slot_idx: usize) -> Option<Vec<WalRecord>> {
        if slot_idx >= self.hdr.slot_count as usize {
            return None;
        }
        let (off, len) = read_line_ptr(&self.buf, slot_idx)?;
        if off == 0 || len == 0 {
            return None;
        }
        write_line_ptr(&mut self.buf, slot_idx, 0, 0);
        self.hdr.live_count = self.hdr.live_count.saturating_sub(1);
        write_header(&mut self.buf, self.hdr);
        let lp_off = HEADER_BYTES + slot_idx * LINE_PTR_BYTES;
        Some(vec![
            WalRecord::PageDelta {
                page_id,
                offset: 0,
                patch: self.buf[0..HEADER_BYTES].to_vec(),
            },
            WalRecord::PageDelta {
                page_id,
                offset: lp_off as u16,
                patch: [0u8; LINE_PTR_BYTES].to_vec(),
            },
        ])
    }

    /// Emit compact `PageDelta`s for a batch of deleted `slot_indices` on this page (1 header delta
    /// + `N` 4-byte line-pointer deltas), switching to a `PageImage` only if deltas exceed `PAGE_SIZE`.
    pub fn delete_slots_compact(
        &mut self,
        page_id: PageId,
        slot_indices: &[usize],
    ) -> Vec<WalRecord> {
        let mut deleted = Vec::with_capacity(slot_indices.len());
        for &slot_idx in slot_indices {
            if slot_idx < self.hdr.slot_count as usize
                && let Some((off, len)) = read_line_ptr(&self.buf, slot_idx)
                && off != 0
                && len != 0
            {
                write_line_ptr(&mut self.buf, slot_idx, 0, 0);
                self.hdr.live_count = self.hdr.live_count.saturating_sub(1);
                deleted.push(slot_idx);
            }
        }
        if deleted.is_empty() {
            return Vec::new();
        }
        write_header(&mut self.buf, self.hdr);
        // Each line-pointer delta takes ~17 bytes on WAL/S3 wire; > 200 deletes on one page -> PageImage.
        if deleted.len() > 200 {
            return vec![self.to_page_image(page_id)];
        }
        let mut recs = Vec::with_capacity(1 + deleted.len());
        recs.push(WalRecord::PageDelta {
            page_id,
            offset: 0,
            patch: self.buf[0..HEADER_BYTES].to_vec(),
        });
        for slot_idx in deleted {
            let lp_off = HEADER_BYTES + slot_idx * LINE_PTR_BYTES;
            recs.push(WalRecord::PageDelta {
                page_id,
                offset: lp_off as u16,
                patch: [0u8; LINE_PTR_BYTES].to_vec(),
            });
        }
        recs
    }

    pub fn to_page_image(&self, page_id: PageId) -> WalRecord {
        WalRecord::PageImage {
            page_id,
            data: self.buf.to_vec(),
        }
    }
}

/// Encode a catalog table descriptor tuple (rejects `rel == 0` which aliases `CATALOG_PAGE`).
pub fn encode_catalog_tuple(
    rel: u32,
    page_count: u32,
    name: &str,
    cols: &[String],
    col_types: &[ColType],
) -> Option<Vec<u8>> {
    if rel == 0
        || name.is_empty()
        || name.len() > MAX_TABLE_NAME
        || cols.is_empty()
        || cols.len() > MAX_COLS
        || cols.len() != col_types.len()
        || page_count == 0
        || page_count > MAX_PAGES_PER_TABLE
    {
        return None;
    }
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&rel.to_le_bytes());
    out.extend_from_slice(&page_count.to_le_bytes());
    out.push(name.len() as u8);
    out.extend_from_slice(name.as_bytes());
    out.push(cols.len() as u8);
    for (c, &ty) in cols.iter().zip(col_types.iter()) {
        if c.is_empty() || c.len() > MAX_COL_NAME {
            return None;
        }
        out.push(c.len() as u8);
        out.extend_from_slice(c.as_bytes());
        out.push(ty as u8);
    }
    if out.len() > MAX_TUPLE_BYTES {
        return None;
    }
    Some(out)
}

pub fn decode_catalog(page: &[u8]) -> Vec<TableMeta> {
    let Some(sp) = SlottedPage::open(page, FLAG_CATALOG_PAGE) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (slot_idx, tup) in sp.iter_live() {
        if tup.len() < 10 {
            continue;
        }
        let rel = u32::from_le_bytes([tup[0], tup[1], tup[2], tup[3]]);
        if rel == 0 {
            continue;
        }
        let page_count = u32::from_le_bytes([tup[4], tup[5], tup[6], tup[7]]).clamp(1, MAX_PAGES_PER_TABLE);
        let nlen = tup[8] as usize;
        if 9 + nlen + 1 > tup.len() || nlen == 0 || nlen > MAX_TABLE_NAME {
            continue;
        }
        let Ok(name) = std::str::from_utf8(&tup[9..9 + nlen]) else {
            continue;
        };
        let col_count = tup[9 + nlen] as usize;
        if col_count == 0 || col_count > MAX_COLS {
            continue;
        }
        let mut pos = 10 + nlen;
        let mut cols = Vec::with_capacity(col_count);
        let mut col_types = Vec::with_capacity(col_count);
        let mut valid = true;
        for _ in 0..col_count {
            if pos >= tup.len() {
                valid = false;
                break;
            }
            let clen = tup[pos] as usize;
            pos += 1;
            if clen == 0 || clen > MAX_COL_NAME || pos + clen + 1 > tup.len() {
                valid = false;
                break;
            }
            let Ok(cname) = std::str::from_utf8(&tup[pos..pos + clen]) else {
                valid = false;
                break;
            };
            pos += clen;
            let ty = ColType::from_u8(tup[pos]);
            pos += 1;
            cols.push(cname.to_string());
            col_types.push(ty);
        }
        if valid && pos == tup.len() {
            out.push(TableMeta {
                slot_idx,
                rel,
                page_count,
                name: name.to_string(),
                cols,
                col_types,
            });
        }
    }
    out
}

/// Encode a variable-length row tuple (`<= MAX_TUPLE_BYTES` = 3584 bytes).
pub fn encode_row_tuple(vals: &[String]) -> Option<Vec<u8>> {
    if vals.is_empty() || vals.len() > MAX_COLS {
        return None;
    }
    let mut out = Vec::with_capacity(32);
    out.push(vals.len() as u8);
    for v in vals {
        let len = u16::try_from(v.len()).ok()?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(v.as_bytes());
        if out.len() > MAX_TUPLE_BYTES {
            return None;
        }
    }
    Some(out)
}

pub fn decode_row_tuple(tup: &[u8]) -> Option<Vec<String>> {
    if tup.is_empty() {
        return None;
    }
    let col_count = tup[0] as usize;
    if col_count == 0 || col_count > MAX_COLS {
        return None;
    }
    let mut pos = 1usize;
    let mut vals = Vec::with_capacity(col_count);
    for _ in 0..col_count {
        let vlen = read_u16_le(tup, pos)? as usize;
        pos += 2;
        let end = pos.checked_add(vlen)?;
        let bytes = tup.get(pos..end)?;
        let s = std::str::from_utf8(bytes).ok()?;
        vals.push(s.to_string());
        pos = end;
    }
    if pos != tup.len() {
        return None;
    }
    Some(vals)
}

pub fn decode_rows_on_page(blkno: u32, page: &[u8]) -> Vec<RowSlot> {
    let Some(sp) = SlottedPage::open(page, FLAG_DATA_PAGE) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (slot_idx, tup) in sp.iter_live() {
        if let Some(vals) = decode_row_tuple(tup) {
            out.push(RowSlot {
                blkno,
                slot_idx,
                vals,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn slotted_page_randomized_oracle_and_compaction_fuzzer() {
        let pid = PageId::new(1, 0);
        let mut page = SlottedPage::open(&[0u8; PAGE_SIZE], FLAG_DATA_PAGE).unwrap();
        let mut oracle: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
        let mut rng = 0x16C0_5107_FEED_BEEFu64;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };

        for step in 0..2_000u64 {
            // Re-open fresh handle each step (as production does) so `dirty_full_image` resets
            // and BOTH compact `PageDelta` replay AND `PageImage` compaction replay are fuzzed!
            page = SlottedPage::open(page.as_bytes(), FLAG_DATA_PAGE).expect("reopen valid");
            let op = next() % 10;
            if op < 5 {
                // Insert variable-length tuple (1..=600 B, occasionally hitting MAX_TUPLE_BYTES).
                let len = if step % 97 == 0 {
                    MAX_TUPLE_BYTES
                } else {
                    1 + (next() as usize % 600)
                };
                let data = vec![(step as u8).wrapping_mul(37) ^ 0xA5; len];
                let prev = page.clone();
                if let Some((slot_idx, recs)) = page.insert_tuple(pid, &data) {
                    assert!(!recs.is_empty());
                    // Verify applying WAL records to `prev` reproduces exact `page` bytes!
                    let mut replayed = *prev.as_bytes();
                    for r in &recs {
                        match r {
                            WalRecord::PageImage { data: img, .. } => replayed.copy_from_slice(img),
                            WalRecord::PageDelta { offset, patch, .. } => {
                                let o = *offset as usize;
                                replayed[o..o + patch.len()].copy_from_slice(patch);
                            }
                            _ => unreachable!(),
                        }
                    }
                    assert_eq!(&replayed, page.as_bytes(), "WAL replay diverged on insert");
                    oracle.insert(slot_idx, data);
                } else {
                    // Failed insert_tuple MUST NOT mutate `page` bytes!
                    assert_eq!(page.as_bytes(), prev.as_bytes(), "failed insert mutated page!");
                }
            } else if op < 8 && !oracle.is_empty() {
                // Update an existing slot (shrinking, growing in-place, and compacting) + WAL replay check!
                let keys: Vec<usize> = oracle.keys().copied().collect();
                let slot_idx = keys[(next() as usize) % keys.len()];
                let len = 1 + (next() as usize % 900);
                let data = vec![(step as u8).wrapping_mul(19) ^ 0x5C; len];
                let prev = page.clone();
                if let Some(recs) = page.update_slot_in_page_with_wal(pid, slot_idx, &data) {
                    let mut replayed = *prev.as_bytes();
                    for r in &recs {
                        match r {
                            WalRecord::PageImage { data: img, .. } => replayed.copy_from_slice(img),
                            WalRecord::PageDelta { offset, patch, .. } => {
                                let o = *offset as usize;
                                replayed[o..o + patch.len()].copy_from_slice(patch);
                            }
                            _ => unreachable!(),
                        }
                    }
                    assert_eq!(&replayed, page.as_bytes(), "WAL replay diverged on update");
                    oracle.insert(slot_idx, data);
                } else {
                    assert_eq!(page.as_bytes(), prev.as_bytes(), "failed update mutated page!");
                }
            } else if !oracle.is_empty() {
                // Delete an existing slot and verify WAL delta replay.
                let keys: Vec<usize> = oracle.keys().copied().collect();
                let slot_idx = keys[(next() as usize) % keys.len()];
                let prev = page.clone();
                let recs = page.delete_slot(pid, slot_idx).expect("delete live slot");
                let mut replayed = *prev.as_bytes();
                for r in &recs {
                    if let WalRecord::PageDelta { offset, patch, .. } = r {
                        let o = *offset as usize;
                        replayed[o..o + patch.len()].copy_from_slice(patch);
                    }
                }
                assert_eq!(&replayed, page.as_bytes(), "WAL replay diverged on delete");
                oracle.remove(&slot_idx);
            }

            // Re-open from raw bytes and assert 100% equivalence with `oracle`.
            let reopened = SlottedPage::open(page.as_bytes(), FLAG_DATA_PAGE).expect("valid page");
            let live: BTreeMap<usize, Vec<u8>> = reopened
                .iter_live()
                .into_iter()
                .map(|(k, v)| (k, v.to_vec()))
                .collect();
            assert_eq!(live, oracle, "slotted page diverged at step {step}");
        }

        // Verify rel == 0 rejection, empty-string & UTF-8 tuple roundtrip, and ColType matching.
        assert!(encode_catalog_tuple(0, 1, "bad", &["id".into()], &[ColType::Int4]).is_none());
        assert_eq!(ColType::from_sql_type("INTERVAL"), ColType::Text);
        assert_eq!(ColType::from_sql_type("INET"), ColType::Text);
        assert_eq!(ColType::from_sql_type("INTEGER"), ColType::Int4);
        assert_eq!(ColType::from_sql_type("BIGINT"), ColType::Int8);
        let utf8_vals = vec!["".to_string(), "café 🚀".to_string(), "x".repeat(3500)];
        let encoded = encode_row_tuple(&utf8_vals).expect("utf8+empty+3500B tuple");
        assert_eq!(decode_row_tuple(&encoded), Some(utf8_vals));
    }

    #[test]
    fn corrupt_slotted_pages_never_panic() {
        let mut rng = 0xDEAD_C0DE_16C0_0001u64;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        let pid = PageId::new(1, 0);
        let mut buf = [0u8; PAGE_SIZE];
        for i in 0..5_000 {
            if i % 2 == 0 {
                buf[0..4].copy_from_slice(&SLOTTED_MAGIC);
            } else {
                buf[0..4].copy_from_slice(&(next() as u32).to_le_bytes());
            }
            for chunk in buf[4..128].chunks_exact_mut(8) {
                chunk.copy_from_slice(&next().to_le_bytes());
            }
            let _ = decode_catalog(&buf);
            let _ = decode_rows_on_page(0, &buf);
            if let Some(mut sp) = SlottedPage::open(&buf, FLAG_DATA_PAGE) {
                let _ = sp.insert_tuple(pid, b"probe");
                let _ = sp.update_slot_in_page_with_wal(pid, 0, b"hi");
                let _ = sp.delete_slot(pid, 0);
                let _ = sp.compact();
            }
        }
    }
}
