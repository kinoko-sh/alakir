//! Compact 4 KiB page-backed SQL engine over `alakir_core::pageserver::PageServerCore`.
//!
//! Page layout (strictly 48-byte slots so every mutation is a compact `WalRecord::PageDelta`):
//! - Catalog page `PageId(0, 0)`: up to `MAX_TABLES` (16) table descriptors (`48` bytes each).
//! - Table data page `PageId(rel, 0)`: up to `MAX_ROWS` (84) rows (`48` bytes each).

use alakir_core::safekeeper::{Lsn, PAGE_SIZE, PageId};

pub const CATALOG_PAGE: PageId = PageId::new(0, 0);
pub const SLOT_BYTES: usize = 48;
pub const MAX_TABLES: usize = 16;
pub const MAX_ROWS: usize = PAGE_SIZE / SLOT_BYTES; // 85

const MAX_TABLE_NAME: usize = 13;
const MAX_COL_NAME: usize = 8;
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stmt {
    Empty,
    SelectOne,
    SelectVersion,
    ShowStatus,
    CreateTable {
        table: String,
        cols: Vec<String>,
    },
    Insert {
        table: String,
        vals: Vec<String>,
    },
    Select {
        table: String,
        filter: Option<(String, String)>,
        at_lsn: Option<Lsn>,
    },
    Update {
        table: String,
        set_col: String,
        set_val: String,
        filter: Option<(String, String)>,
    },
    Delete {
        table: String,
        filter: Option<(String, String)>,
    },
    Branch {
        new_branch: String,
        at_lsn: Option<Lsn>,
    },
    Fence {
        token: u64,
    },
    FlushS3,
    EvictCache,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedSql {
    pub fence_override: Option<u64>,
    pub stmt: Stmt,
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

fn unquote(raw: &str) -> Result<String, &'static str> {
    let s = raw.trim();
    let val = if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        s[1..s.len() - 1].replace("''", "'")
    } else if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s[1..s.len() - 1].replace("\"\"", "\"")
    } else {
        s.to_string()
    };
    if val
        .bytes()
        .any(|b| b == 0 || b == b'\t' || b == b'\r' || b == b'\n')
    {
        return Err("control character not allowed in value");
    }
    Ok(val)
}

fn split_csv(raw: &str) -> Result<Vec<String>, &'static str> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\'' => {
                cur.push(ch);
                if in_quote && chars.peek() == Some(&'\'') {
                    // SQL `''` escaped single quote inside string literal.
                    cur.push(chars.next().unwrap());
                } else {
                    in_quote = !in_quote;
                }
            }
            ',' if !in_quote => {
                parts.push(cur.trim().to_string());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    if in_quote {
        return Err("unterminated string literal");
    }
    if !cur.trim().is_empty() {
        parts.push(cur.trim().to_string());
    }
    Ok(parts)
}

fn parse_eq_clause(raw: &str) -> Result<(String, String), &'static str> {
    let (lhs, rhs) = raw.split_once('=').ok_or("expected col = val")?;
    let col = lhs.trim().to_ascii_lowercase();
    let val = unquote(rhs)?;
    if col.is_empty() {
        return Err("empty column name");
    }
    Ok((col, val))
}

/// Quote-aware ASCII case-insensitive keyword search (never matches inside `'...'` literals).
fn find_keyword_ci(s: &str, kw: &str) -> Option<usize> {
    let sb = s.as_bytes();
    let kb = kw.as_bytes();
    if kb.is_empty() || kb.len() > sb.len() {
        return None;
    }
    let mut in_quote = false;
    let mut i = 0usize;
    while i < sb.len() {
        if sb[i] == b'\'' {
            if in_quote && i + 1 < sb.len() && sb[i + 1] == b'\'' {
                i += 2;
                continue;
            }
            in_quote = !in_quote;
            i += 1;
            continue;
        }
        if !in_quote
            && i + kb.len() <= sb.len()
            && sb[i..i + kb.len()].eq_ignore_ascii_case(kb)
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn parse_at_lsn(raw: &str) -> Result<(&str, Option<Lsn>), &'static str> {
    if let Some(idx) = find_keyword_ci(raw, " AT LSN ") {
        let head = raw[..idx].trim();
        let lsn_str = raw[idx + 8..].trim();
        let lsn = lsn_str.parse::<Lsn>().map_err(|_| "invalid LSN")?;
        Ok((head, Some(lsn)))
    } else {
        Ok((raw.trim(), None))
    }
}

fn is_valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub fn parse_sql(input: &str) -> Result<ParsedSql, &'static str> {
    let mut s = input.trim();
    while let Some(stripped) = s.strip_suffix(';') {
        s = stripped.trim();
    }
    if s.is_empty() {
        return Ok(ParsedSql {
            fence_override: None,
            stmt: Stmt::Empty,
        });
    }

    // Optional `WITH FENCE <token> <stmt>` prefix for testing zombie-compute fencing!
    let mut fence_override = None;
    let upper = s.to_ascii_uppercase();
    if upper.starts_with("WITH FENCE ") {
        let rest = s[11..].trim_start();
        let sp = rest.find(char::is_whitespace).ok_or("expected SQL after WITH FENCE <token>")?;
        let tok = rest[..sp].parse::<u64>().map_err(|_| "invalid fence token")?;
        fence_override = Some(tok);
        s = rest[sp..].trim();
    }

    let upper = s.to_ascii_uppercase();
    if upper == "SELECT 1" {
        return Ok(ParsedSql {
            fence_override,
            stmt: Stmt::SelectOne,
        });
    }
    if upper == "SELECT VERSION()" {
        return Ok(ParsedSql {
            fence_override,
            stmt: Stmt::SelectVersion,
        });
    }
    if upper == "SHOW STATUS" {
        return Ok(ParsedSql {
            fence_override,
            stmt: Stmt::ShowStatus,
        });
    }
    if upper == "FLUSH S3" {
        return Ok(ParsedSql {
            fence_override,
            stmt: Stmt::FlushS3,
        });
    }
    if upper == "EVICT CACHE" {
        return Ok(ParsedSql {
            fence_override,
            stmt: Stmt::EvictCache,
        });
    }
    if upper.starts_with("FENCE ") {
        let tok = s[6..].trim().parse::<u64>().map_err(|_| "invalid fence token")?;
        if tok == 0 {
            return Err("fence token must be > 0");
        }
        return Ok(ParsedSql {
            fence_override,
            stmt: Stmt::Fence { token: tok },
        });
    }
    if upper.starts_with("BRANCH ") {
        let (head, at_lsn) = parse_at_lsn(&s[7..])?;
        let name = head.trim().to_ascii_lowercase();
        if !is_valid_ident(&name) || name.len() > 24 {
            return Err("invalid branch name");
        }
        return Ok(ParsedSql {
            fence_override,
            stmt: Stmt::Branch {
                new_branch: name,
                at_lsn,
            },
        });
    }
    if upper.starts_with("CREATE TABLE ") {
        let rest = s[13..].trim();
        let open = rest.find('(').ok_or("missing '(' in CREATE TABLE")?;
        let close = rest.rfind(')').ok_or("missing ')' in CREATE TABLE")?;
        if close <= open {
            return Err("malformed column list");
        }
        let table = rest[..open].trim().to_ascii_lowercase();
        if !is_valid_ident(&table) || table.len() > MAX_TABLE_NAME {
            return Err("invalid table name");
        }
        let raw_cols = split_csv(&rest[open + 1..close])?;
        if raw_cols.is_empty() || raw_cols.len() > 3 {
            return Err("tables support 1..=3 columns");
        }
        let mut cols = Vec::with_capacity(raw_cols.len());
        for c in raw_cols {
            let cname = c
                .split_whitespace()
                .next()
                .ok_or("empty column")?
                .to_ascii_lowercase();
            if !is_valid_ident(&cname) || cname.len() > MAX_COL_NAME {
                return Err("invalid column name");
            }
            if cols.iter().any(|existing: &String| existing == &cname) {
                return Err("duplicate column name");
            }
            cols.push(cname);
        }
        return Ok(ParsedSql {
            fence_override,
            stmt: Stmt::CreateTable { table, cols },
        });
    }
    if upper.starts_with("INSERT INTO ") {
        let rest = s[12..].trim();
        let v_idx = find_keyword_ci(rest, " VALUES").ok_or("missing VALUES")?;
        let table_part = rest[..v_idx].trim();
        if table_part.contains('(') {
            return Err("explicit column list in INSERT not supported");
        }
        let table = table_part.to_ascii_lowercase();
        if !is_valid_ident(&table) {
            return Err("invalid table name");
        }
        let val_part = rest[v_idx + 7..].trim();
        let open = val_part.find('(').ok_or("missing '(' after VALUES")?;
        let close = val_part.rfind(')').ok_or("missing ')' after VALUES")?;
        if close <= open {
            return Err("malformed VALUES");
        }
        let mut vals = Vec::new();
        for v in split_csv(&val_part[open + 1..close])? {
            vals.push(unquote(&v)?);
        }
        if vals.is_empty() || vals.len() > 3 {
            return Err("invalid VALUES count");
        }
        return Ok(ParsedSql {
            fence_override,
            stmt: Stmt::Insert { table, vals },
        });
    }
    if upper.starts_with("SELECT * FROM ") {
        let (head, at_lsn) = parse_at_lsn(&s[14..])?;
        let (table_str, filter) = if let Some(w_idx) = find_keyword_ci(head, " WHERE ") {
            (head[..w_idx].trim(), Some(parse_eq_clause(&head[w_idx + 7..])?))
        } else {
            (head.trim(), None)
        };
        let table = table_str.to_ascii_lowercase();
        if !is_valid_ident(&table) {
            return Err("invalid table name");
        }
        return Ok(ParsedSql {
            fence_override,
            stmt: Stmt::Select {
                table,
                filter,
                at_lsn,
            },
        });
    }
    if upper.starts_with("UPDATE ") {
        let rest = s[7..].trim();
        let set_idx = find_keyword_ci(rest, " SET ").ok_or("missing SET")?;
        let table = rest[..set_idx].trim().to_ascii_lowercase();
        if !is_valid_ident(&table) {
            return Err("invalid table name");
        }
        let after_set = &rest[set_idx + 5..];
        let (set_part, filter) = if let Some(w_idx) = find_keyword_ci(after_set, " WHERE ") {
            (
                after_set[..w_idx].trim(),
                Some(parse_eq_clause(&after_set[w_idx + 7..])?),
            )
        } else {
            (after_set.trim(), None)
        };
        let (set_col, set_val) = parse_eq_clause(set_part)?;
        return Ok(ParsedSql {
            fence_override,
            stmt: Stmt::Update {
                table,
                set_col,
                set_val,
                filter,
            },
        });
    }
    if upper.starts_with("DELETE FROM ") {
        let rest = s[12..].trim();
        let (table_str, filter) = if let Some(w_idx) = find_keyword_ci(rest, " WHERE ") {
            (rest[..w_idx].trim(), Some(parse_eq_clause(&rest[w_idx + 7..])?))
        } else {
            (rest.trim(), None)
        };
        let table = table_str.to_ascii_lowercase();
        if !is_valid_ident(&table) {
            return Err("invalid table name");
        }
        return Ok(ParsedSql {
            fence_override,
            stmt: Stmt::Delete { table, filter },
        });
    }
    Err("unsupported SQL statement")
}
