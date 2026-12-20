//! Compact SQL statement AST and parser for `mini-neon`.

use alakir_core::safekeeper::Lsn;

use crate::catalog::{CatalogParse, CatalogQuery, parse_catalog_query};
use crate::page_store::{ColType, MAX_COL_NAME, MAX_COLS, MAX_TABLE_NAME};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stmt {
    Empty,
    SelectOne,
    SelectVersion,
    SelectCurrentDatabase,
    SelectCurrentSchema,
    SelectCurrentUser,
    ShowStatus,
    ShowParam(String),
    SetParam,
    Catalog(CatalogQuery),
    Unsupported(&'static str),
    CreateTable {
        table: String,
        if_not_exists: bool,
        cols: Vec<String>,
        col_types: Vec<ColType>,
    },
    Insert {
        table: String,
        cols: Option<Vec<String>>,
        vals: Vec<String>,
    },
    Select {
        table: String,
        /// `None` => `SELECT *`, `Some(cols)` => explicit column projection.
        proj: Option<Vec<String>>,
        filters: Vec<(String, String)>,
        /// Optional `(column, descending)` sort.
        order_by: Option<(String, bool)>,
        limit: Option<usize>,
        at_lsn: Option<Lsn>,
    },
    Update {
        table: String,
        sets: Vec<(String, String)>,
        filters: Vec<(String, String)>,
    },
    Delete {
        table: String,
        filters: Vec<(String, String)>,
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
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                    out.push('\'');
                } else {
                    return Err("unescaped quote in string literal");
                }
            } else {
                out.push(ch);
            }
        }
        out
    } else if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    out.push('"');
                } else {
                    return Err("unescaped double quote in literal");
                }
            } else {
                out.push(ch);
            }
        }
        out
    } else {
        if s.is_empty() {
            return Err("empty value");
        }
        let is_num = {
            let b = s.as_bytes();
            let digits = if b[0] == b'-' { &b[1..] } else { b };
            let mut dots = 0usize;
            !digits.is_empty()
                && digits.iter().all(|&c| {
                    if c == b'.' {
                        dots += 1;
                        dots <= 1
                    } else {
                        c.is_ascii_digit()
                    }
                })
                && !digits.starts_with(b".")
                && !digits.ends_with(b".")
        };
        let is_simple_word = s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        if !is_num && !is_simple_word {
            return Err("unsupported SQL expression");
        }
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
    let mut saw_comma = false;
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
                let t = cur.trim();
                if t.is_empty() {
                    return Err("empty CSV item");
                }
                parts.push(t.to_string());
                cur.clear();
                saw_comma = true;
            }
            _ => cur.push(ch),
        }
    }
    if in_quote {
        return Err("unterminated string literal");
    }
    let tail = cur.trim();
    if tail.is_empty() {
        if saw_comma {
            return Err("trailing comma in list");
        }
    } else {
        parts.push(tail.to_string());
    }
    Ok(parts)
}

fn parse_eq_clause(raw: &str) -> Result<(String, String), &'static str> {
    let (lhs, rhs) = raw.split_once('=').ok_or("expected col = val")?;
    let lhs_t = lhs.trim();
    if lhs_t.ends_with('!') || lhs_t.ends_with('<') || lhs_t.ends_with('>') {
        return Err("only '=' predicates are supported");
    }
    let col = lhs_t.to_ascii_lowercase();
    let val = unquote(rhs)?;
    if !is_valid_ident(&col) {
        return Err("invalid column name in predicate");
    }
    Ok((col, val))
}

/// Parse one or more `col = val` predicates joined by `AND` (quote-aware, up to 8 predicates).
fn parse_where_and(raw: &str) -> Result<Vec<(String, String)>, &'static str> {
    let mut out = Vec::new();
    let mut rest = raw.trim();
    if rest.is_empty() {
        return Err("empty WHERE clause");
    }
    loop {
        if out.len() >= 8 {
            return Err("too many WHERE predicates");
        }
        if let Some(idx) = find_keyword_ci(rest, " AND ") {
            out.push(parse_eq_clause(&rest[..idx])?);
            rest = rest[idx + 5..].trim();
        } else {
            out.push(parse_eq_clause(rest)?);
            break;
        }
    }
    Ok(out)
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

fn has_semicolon_outside_quotes(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut in_sq = false;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            if in_sq && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                i += 2;
                continue;
            }
            in_sq = !in_sq;
        } else if !in_sq && bytes[i] == b';' {
            return true;
        }
        i += 1;
    }
    in_sq // Treat unterminated quote as invalid.
}

/// Allowlist-only `SET <param> (=|TO) <val>` validator so security/encoding settings like
/// `SET default_transaction_read_only = on` or `SET ROLE` fail closed with SQLSTATE `0A000`.
fn parse_safe_set(rest: &str) -> Stmt {
    let trimmed = rest.trim();
    if trimmed.is_empty() || trimmed.len() > 256 || has_semicolon_outside_quotes(trimmed) {
        return Stmt::Unsupported("SET statement not supported");
    }
    // Split `<param> = <val>` or `<param> TO <val>` (case-insensitive `TO`).
    let (raw_param, raw_val) = if let Some((l, r)) = trimmed.split_once('=') {
        (l.trim(), r.trim())
    } else if let Some(idx) = find_keyword_ci(trimmed, " TO ") {
        (trimmed[..idx].trim(), trimmed[idx + 4..].trim())
    } else {
        return Stmt::Unsupported("SET parameter not supported");
    };
    let param = raw_param.to_ascii_lowercase();
    let val = match unquote(raw_val) {
        Ok(v) => v,
        Err(_) => return Stmt::Unsupported("invalid SET value"),
    };
    let val_upper = val.trim().to_ascii_uppercase();
    let allowed = match param.as_str() {
        "application_name"
        | "extra_float_digits"
        | "client_min_messages"
        | "statement_timeout"
        | "lock_timeout"
        | "idle_in_transaction_session_timeout" => true,
        "client_encoding" => matches!(val_upper.as_str(), "UTF8" | "UTF-8" | "UNICODE"),
        "timezone" | "time_zone" => matches!(val_upper.as_str(), "UTC" | "GMT" | "DEFAULT"),
        "datestyle" | "date_style" => {
            matches!(val_upper.as_str(), "ISO" | "ISO, MDY" | "DEFAULT")
        }
        "search_path" => matches!(
            val.trim().to_ascii_lowercase().as_str(),
            "public" | "\"$user\", public" | "$user, public" | "default"
        ),
        "standard_conforming_strings" => matches!(val_upper.as_str(), "ON" | "TRUE" | "DEFAULT"),
        _ => false,
    };
    if allowed {
        Stmt::SetParam
    } else {
        Stmt::Unsupported("SET parameter or value not supported")
    }
}

/// Collapse unquoted ASCII whitespace (`\t`, `\r`, `\n`) to single `' '` while preserving `'...'`.
fn normalize_unquoted_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_quote = false;
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\'' {
            out.push(ch);
            if in_quote && chars.peek() == Some(&'\'') {
                out.push(chars.next().unwrap());
            } else {
                in_quote = !in_quote;
            }
        } else if !in_quote && matches!(ch, '\t' | '\r' | '\n') {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Find `" VALUES"` followed strictly by whitespace or `'('` outside quotes.
fn find_values_kw(s: &str) -> Option<usize> {
    let sb = s.as_bytes();
    let kb = b" VALUES";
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
            && i + kb.len() < sb.len()
            && sb[i..i + kb.len()].eq_ignore_ascii_case(kb)
            && matches!(sb[i + kb.len()], b' ' | b'(')
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Strip an optional leading `public.` schema qualifier from a lowercased table name.
fn normalize_table_ident(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    lower.strip_prefix("public.").unwrap_or(&lower).to_string()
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
    if upper == "SELECT CURRENT_DATABASE()" {
        return Ok(ParsedSql {
            fence_override,
            stmt: Stmt::SelectCurrentDatabase,
        });
    }
    if upper == "SELECT CURRENT_SCHEMA()" {
        return Ok(ParsedSql {
            fence_override,
            stmt: Stmt::SelectCurrentSchema,
        });
    }
    if upper == "SELECT CURRENT_USER"
        || upper == "SELECT SESSION_USER"
        || upper == "SELECT USER"
    {
        return Ok(ParsedSql {
            fence_override,
            stmt: Stmt::SelectCurrentUser,
        });
    }
    if upper.starts_with("SHOW ") {
        let param = s[5..].trim().to_ascii_lowercase();
        if param == "status" {
            return Ok(ParsedSql {
                fence_override,
                stmt: Stmt::ShowStatus,
            });
        }
        if !is_valid_ident(&param) {
            return Err("invalid SHOW parameter");
        }
        return Ok(ParsedSql {
            fence_override,
            stmt: Stmt::ShowParam(param),
        });
    }
    if upper.starts_with("SET ") {
        if has_semicolon_outside_quotes(s) {
            return Err("multi-statement SET not supported");
        }
        return Ok(ParsedSql {
            fence_override,
            stmt: parse_safe_set(&s[4..]),
        });
    }
    match parse_catalog_query(s) {
        CatalogParse::Parsed(cat) => {
            return Ok(ParsedSql {
                fence_override,
                stmt: Stmt::Catalog(cat),
            });
        }
        CatalogParse::Unsupported(msg) => {
            return Ok(ParsedSql {
                fence_override,
                stmt: Stmt::Unsupported(msg),
            });
        }
        CatalogParse::NotCatalog => {}
    }
    let norm_owned = normalize_unquoted_ws(s);
    let s = norm_owned.trim();
    let upper = s.to_ascii_uppercase();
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
        let mut rest = s[13..].trim();
        let if_not_exists = if rest.len() >= 14
            && rest.as_bytes()[..14].eq_ignore_ascii_case(b"IF NOT EXISTS ")
        {
            rest = rest[14..].trim();
            true
        } else {
            false
        };
        let open = rest.find('(').ok_or("missing '(' in CREATE TABLE")?;
        let close = rest.rfind(')').ok_or("missing ')' in CREATE TABLE")?;
        if close <= open || !rest[close + 1..].trim().is_empty() {
            return Err("malformed column list");
        }
        let table = normalize_table_ident(&rest[..open]);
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
                if_not_exists,
                cols,
                col_types,
            },
        });
    }
    if upper.starts_with("INSERT INTO ") {
        let rest = s[12..].trim();
        let v_idx = find_values_kw(rest).ok_or("missing VALUES")?;
        let table_part = rest[..v_idx].trim();
        let (table_str, insert_cols) = if let Some(open) = table_part.find('(') {
            let close = table_part.rfind(')').ok_or("missing ')' in INSERT column list")?;
            if close <= open || !table_part[close + 1..].trim().is_empty() {
                return Err("malformed INSERT column list");
            }
            let raw_cols = split_csv(&table_part[open + 1..close])?;
            if raw_cols.is_empty() || raw_cols.len() > MAX_COLS {
                return Err("invalid INSERT column count");
            }
            let mut cols = Vec::with_capacity(raw_cols.len());
            for c in raw_cols {
                let cname = c.trim().to_ascii_lowercase();
                if !is_valid_ident(&cname) || cols.iter().any(|e| e == &cname) {
                    return Err("invalid or duplicate INSERT column");
                }
                cols.push(cname);
            }
            (table_part[..open].trim(), Some(cols))
        } else {
            (table_part, None)
        };
        let table = normalize_table_ident(table_str);
        if !is_valid_ident(&table) {
            return Err("invalid table name");
        }
        let val_part = rest[v_idx + 7..].trim();
        let open = val_part.find('(').ok_or("missing '(' after VALUES")?;
        let close = val_part.rfind(')').ok_or("missing ')' after VALUES")?;
        if close <= open || !val_part[close + 1..].trim().is_empty() {
            return Err("malformed VALUES");
        }
        let mut vals = Vec::new();
        for v in split_csv(&val_part[open + 1..close])? {
            vals.push(unquote(&v)?);
        }
        if vals.is_empty() || vals.len() > MAX_COLS {
            return Err("invalid VALUES count");
        }
        if let Some(ref cols) = insert_cols
            && cols.len() != vals.len()
        {
            return Err("INSERT column/value count mismatch");
        }
        return Ok(ParsedSql {
            fence_override,
            stmt: Stmt::Insert {
                table,
                cols: insert_cols,
                vals,
            },
        });
    }
    if upper.starts_with("SELECT ")
        && let Some(from_idx) = find_keyword_ci(&s[7..], " FROM ")
    {
        let after_sel = &s[7..];
        let proj_raw = after_sel[..from_idx].trim();
        let proj = if proj_raw == "*" {
            None
        } else {
            let parts = split_csv(proj_raw)?;
            if parts.is_empty() || parts.len() > MAX_COLS {
                return Err("invalid SELECT projection");
            }
            let mut cols = Vec::with_capacity(parts.len());
            for p in parts {
                let cname = p.trim().to_ascii_lowercase();
                if !is_valid_ident(&cname) {
                    return Err("invalid SELECT column");
                }
                cols.push(cname);
            }
            Some(cols)
        };
        let after_from = after_sel[from_idx + 6..].trim();
        // Peel optional `LIMIT n` from the tail.
        let (before_limit, limit) = if let Some(l_idx) = find_keyword_ci(after_from, " LIMIT ") {
            let n = after_from[l_idx + 7..]
                .trim()
                .parse::<usize>()
                .map_err(|_| "invalid LIMIT")?;
            (after_from[..l_idx].trim(), Some(n))
        } else {
            (after_from, None)
        };
        // Peel optional `ORDER BY col [ASC|DESC]` from the tail.
        let (before_order, order_by) =
            if let Some(o_idx) = find_keyword_ci(before_limit, " ORDER BY ") {
                let ob_str = before_limit[o_idx + 10..].trim();
                let mut ob_parts = ob_str.split_whitespace();
                let col = ob_parts.next().ok_or("missing ORDER BY column")?.to_ascii_lowercase();
                if !is_valid_ident(&col) {
                    return Err("invalid ORDER BY column");
                }
                let desc = match ob_parts.next() {
                    None => false,
                    Some(dir) if dir.eq_ignore_ascii_case("ASC") => false,
                    Some(dir) if dir.eq_ignore_ascii_case("DESC") => true,
                    Some(_) => return Err("invalid ORDER BY direction"),
                };
                if ob_parts.next().is_some() {
                    return Err("unsupported multi-column ORDER BY");
                }
                (before_limit[..o_idx].trim(), Some((col, desc)))
            } else {
                (before_limit, None)
            };
        // Peel optional `WHERE ...` (supports `c1 = v1 AND c2 = v2 ...`).
        let (before_where, filters) = if let Some(w_idx) = find_keyword_ci(before_order, " WHERE ")
        {
            (
                before_order[..w_idx].trim(),
                parse_where_and(&before_order[w_idx + 7..])?,
            )
        } else {
            (before_order, Vec::new())
        };
        let (table_str, at_lsn) = parse_at_lsn(before_where)?;
        let table = normalize_table_ident(table_str);
        if !is_valid_ident(&table) {
            return Err("invalid table name");
        }
        return Ok(ParsedSql {
            fence_override,
            stmt: Stmt::Select {
                table,
                proj,
                filters,
                order_by,
                limit,
                at_lsn,
            },
        });
    }
    if upper.starts_with("UPDATE ") {
        let rest = s[7..].trim();
        let set_idx = find_keyword_ci(rest, " SET ").ok_or("missing SET")?;
        let table = normalize_table_ident(&rest[..set_idx]);
        if !is_valid_ident(&table) {
            return Err("invalid table name");
        }
        let after_set = &rest[set_idx + 5..];
        let (set_part, filters) = if let Some(w_idx) = find_keyword_ci(after_set, " WHERE ") {
            (
                after_set[..w_idx].trim(),
                parse_where_and(&after_set[w_idx + 7..])?,
            )
        } else {
            (after_set.trim(), Vec::new())
        };
        let raw_sets = split_csv(set_part)?;
        if raw_sets.is_empty() || raw_sets.len() > MAX_COLS {
            return Err("invalid SET clause");
        }
        let mut sets = Vec::with_capacity(raw_sets.len());
        for s_item in raw_sets {
            sets.push(parse_eq_clause(&s_item)?);
        }
        return Ok(ParsedSql {
            fence_override,
            stmt: Stmt::Update {
                table,
                sets,
                filters,
            },
        });
    }
    if upper.starts_with("DELETE FROM ") {
        let rest = s[12..].trim();
        let (table_str, filters) = if let Some(w_idx) = find_keyword_ci(rest, " WHERE ") {
            (
                rest[..w_idx].trim(),
                parse_where_and(&rest[w_idx + 7..])?,
            )
        } else {
            (rest.trim(), Vec::new())
        };
        let table = normalize_table_ident(table_str);
        if !is_valid_ident(&table) {
            return Err("invalid table name");
        }
        return Ok(ParsedSql {
            fence_override,
            stmt: Stmt::Delete { table, filters },
        });
    }
    Err("unsupported SQL statement")
}
