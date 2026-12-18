//! Compact 4 KiB page storage layout for `mini-neon` (isolated from SQL parsing so Slice `16c`
//! can swap fixed 48-byte slots for variable-length 4 KiB slotted pages cleanly).
//!
//! Current layout:
//! - Catalog page `PageId(0, 0)`: up to `MAX_TABLES` (16) table descriptors (`48` bytes each).
//! - Table data page `PageId(rel, 0)`: up to `MAX_ROWS` (85) rows (`48` bytes each).

use alakir_core::safekeeper::{PAGE_SIZE, PageId};

pub const CATALOG_PAGE: PageId = PageId::new(0, 0);
pub const SLOT_BYTES: usize = 48;
pub const MAX_TABLES: usize = 16;
pub const MAX_ROWS: usize = PAGE_SIZE / SLOT_BYTES; // 85

pub const MAX_TABLE_NAME: usize = 13;
pub const MAX_COL_NAME: usize = 8;
const MAX_VAL_LEN: usize = 14;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableMeta {
    pub slot_idx: usize,
    pub rel: u32,
    pub name: String,
    pub cols: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowSlot {
    pub slot_idx: usize,
    pub vals: Vec<String>,
}

pub fn decode_catalog(page: &[u8]) -> Vec<TableMeta> {
    let mut out = Vec::new();
    for idx in 0..MAX_TABLES {
        let off = idx * SLOT_BYTES;
        if off + SLOT_BYTES > page.len() {
            break;
        }
        let slot = &page[off..off + SLOT_BYTES];
        if slot[0] != 1 {
            continue;
        }
        let rel = u32::from_le_bytes([slot[1], slot[2], slot[3], slot[4]]);
        let col_count = (slot[5] as usize).min(3);
        let nlen = (slot[6] as usize).min(MAX_TABLE_NAME);
        let Ok(name) = std::str::from_utf8(&slot[7..7 + nlen]) else {
            continue;
        };
        let mut cols = Vec::with_capacity(col_count);
        for c in 0..col_count {
            let c_off = 20 + c * 9;
            let clen = (slot[c_off] as usize).min(MAX_COL_NAME);
            if let Ok(cname) = std::str::from_utf8(&slot[c_off + 1..c_off + 1 + clen]) {
                cols.push(cname.to_string());
            }
        }
        out.push(TableMeta {
            slot_idx: idx,
            rel,
            name: name.to_string(),
            cols,
        });
    }
    out
}

pub fn encode_catalog_slot(rel: u32, name: &str, cols: &[String]) -> Option<[u8; SLOT_BYTES]> {
    if name.is_empty() || name.len() > MAX_TABLE_NAME || cols.is_empty() || cols.len() > 3 {
        return None;
    }
    let mut slot = [0u8; SLOT_BYTES];
    slot[0] = 1;
    slot[1..5].copy_from_slice(&rel.to_le_bytes());
    slot[5] = cols.len() as u8;
    slot[6] = name.len() as u8;
    slot[7..7 + name.len()].copy_from_slice(name.as_bytes());
    for (i, c) in cols.iter().enumerate() {
        if c.is_empty() || c.len() > MAX_COL_NAME {
            return None;
        }
        let off = 20 + i * 9;
        slot[off] = c.len() as u8;
        slot[off + 1..off + 1 + c.len()].copy_from_slice(c.as_bytes());
    }
    Some(slot)
}

pub fn decode_rows(page: &[u8]) -> Vec<RowSlot> {
    let mut out = Vec::new();
    for idx in 0..MAX_ROWS {
        let off = idx * SLOT_BYTES;
        if off + SLOT_BYTES > page.len() {
            break;
        }
        let slot = &page[off..off + SLOT_BYTES];
        if slot[0] != 1 {
            continue;
        }
        let col_count = (slot[1] as usize).min(3);
        let mut vals = Vec::with_capacity(col_count);
        for c in 0..col_count {
            let v_off = 2 + c * 15;
            let vlen = (slot[v_off] as usize).min(MAX_VAL_LEN);
            let s = std::str::from_utf8(&slot[v_off + 1..v_off + 1 + vlen]).unwrap_or("");
            vals.push(s.to_string());
        }
        out.push(RowSlot {
            slot_idx: idx,
            vals,
        });
    }
    out
}

pub fn find_free_row_slot(page: &[u8]) -> Option<usize> {
    for idx in 0..MAX_ROWS {
        let off = idx * SLOT_BYTES;
        if off + SLOT_BYTES <= page.len() && page[off] == 0 {
            return Some(idx);
        }
    }
    None
}

pub fn encode_row_slot(vals: &[String]) -> Option<[u8; SLOT_BYTES]> {
    if vals.is_empty() || vals.len() > 3 {
        return None;
    }
    let mut slot = [0u8; SLOT_BYTES];
    slot[0] = 1;
    slot[1] = vals.len() as u8;
    for (i, v) in vals.iter().enumerate() {
        if v.len() > MAX_VAL_LEN {
            return None;
        }
        let off = 2 + i * 15;
        slot[off] = v.len() as u8;
        slot[off + 1..off + 1 + v.len()].copy_from_slice(v.as_bytes());
    }
    Some(slot)
}

pub fn encode_deleted_row_slot() -> [u8; SLOT_BYTES] {
    [0u8; SLOT_BYTES]
}
