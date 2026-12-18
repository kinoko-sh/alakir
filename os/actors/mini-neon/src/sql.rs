//! Compact SQL statement AST and parser for `mini-neon`.

use alakir_core::safekeeper::Lsn;

use crate::page_store::{ColType, MAX_COL_NAME, MAX_COLS, MAX_TABLE_NAME};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stmt {
    Empty,
    SelectOne,
    SelectVersion,
    ShowStatus,
    CreateTable {
        table: String,
        cols: Vec<String>,
        col_types: Vec<ColType>,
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
        if raw_cols.is_empty() || raw_cols.len() > MAX_COLS {
            return Err("tables support 1..=16 columns");
        }
        let mut cols = Vec::with_capacity(raw_cols.len());
        let mut col_types = Vec::with_capacity(raw_cols.len());
        for c in raw_cols {
            let mut toks = c.split_whitespace();
            let cname = toks.next().ok_or("empty column")?.to_ascii_lowercase();
            if !is_valid_ident(&cname) || cname.len() > MAX_COL_NAME {
                return Err("invalid column name");
            }
            if cols.iter().any(|existing: &String| existing == &cname) {
                return Err("duplicate column name");
            }
            let ctype = toks.next().map_or(ColType::Text, ColType::from_sql_type);
            cols.push(cname);
            col_types.push(ctype);
        }
        return Ok(ParsedSql {
            fence_override,
            stmt: Stmt::CreateTable {
                table,
                cols,
                col_types,
            },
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
        if vals.is_empty() || vals.len() > MAX_COLS {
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
