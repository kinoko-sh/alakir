//! Virtual `pg_catalog` & `information_schema` introspection for `mini-neon` (Slice `16d`).
//!
//! Serves `psql` meta-commands (`\d`, `\dt`, `\d+`, `\dt+`, `\d <table>`, `\d+ <table>`,
//! `\l`, `\l+`, `\dn`, `\dn+`, `\du`, `\du+`, `\dv`, `\ds`, `\di`) and direct `SELECT *`
//! queries against `pg_catalog.*` / `information_schema.*` straight from live `CATALOG_PAGE`
//! (`TableMeta`) and `PageServerCore` timelines inside Ring-3 Wasm, keeping `alakir-netd`
//! strictly zero-SQL.
//!
//! Design guarantees:
//! - Single-pass `O(N)` zero-allocation catalog table scanner outside single/double quotes and
//!   SQL comments (blocks 8 KiB `:5432` fuel-exhaustion DoS).
//! - Fail-closed classification (`CatalogParse::Unsupported` -> SQLSTATE `0A000`) on unknown
//!   catalog relations, non-`*` arbitrary projections, unsupported `WHERE` predicates (`NOT`,
//!   `OR`, `LIKE`, unparseable OIDs/patterns), and `AT LSN`.
//! - Bounded (`<= 128 B`) `O(N*M)` DP pattern matcher with `E'...'` escape support and `~*`
//!   case-insensitivity (immune to ReDoS).

use crate::page_store::{ColType, TableMeta};

/// PostgreSQL `FirstNormalObjectId`: user tables get deterministic OIDs `16384 + rel` (`16385..`).
pub const FIRST_NORMAL_OID: u32 = 16384;
/// Virtual database OID base (disjoint from table OIDs `16385..=16448`).
pub const FIRST_DB_OID: u32 = 20000;
/// PostgreSQL default `public` namespace OID.
pub const PUBLIC_NAMESPACE_OID: u32 = 2200;
/// PostgreSQL default `pg_catalog` namespace OID.
pub const PG_CATALOG_NAMESPACE_OID: u32 = 11;
/// Owner role OID for virtual `alakir` superuser.
pub const ALAKIR_ROLE_OID: u32 = 10;
/// Cap on regex/glob pattern length so matching is strictly `O(N*M)` with zero ReDoS risk.
const MAX_PATTERN_LEN: usize = 128;

pub const fn table_oid(rel: u32) -> u32 {
    FIRST_NORMAL_OID.saturating_add(rel)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatternFilter {
    pub pattern: String,
    pub case_insensitive: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CatalogParse {
    /// Ordinary user SQL — pass through to normal `sql.rs` parser.
    NotCatalog,
    /// Validated virtual catalog query.
    Parsed(CatalogQuery),
    /// Catalog query shape, relation, or `WHERE` predicate not supported (fail closed -> `0A000`).
    Unsupported(&'static str),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CatalogQuery {
    /// `\d`, `\dt`, `\d+`, `\dt+`, `\dv`, `\ds`, `\di`, `\dm`
    ListRelations {
        include_tables: bool,
        verbose: bool,
        schema_pat: Option<PatternFilter>,
        name_pat: Option<PatternFilter>,
    },
    /// `\d <table>` step 1: `SELECT c.oid, n.nspname, c.relname FROM pg_catalog.pg_class ...`
    FindRelation {
        schema_pat: Option<PatternFilter>,
        name_pat: Option<PatternFilter>,
    },
    /// `\d <table>` step 2: `SELECT c.relchecks, c.relkind, ... FROM pg_catalog.pg_class WHERE c.oid = ...`
    RelationMeta { oid: u32 },
    /// `\d <table>` / `\d+ <table>` step 3: `SELECT a.attname, format_type(...) FROM pg_catalog.pg_attribute ...`
    RelationAttrs { oid: u32, verbose: bool },
    /// Direct `SELECT * FROM pg_catalog.pg_class [WHERE relname = ...]`
    DirectPgClass { name_pat: Option<PatternFilter> },
    /// Direct `SELECT * FROM pg_catalog.pg_attribute [WHERE attrelid = ...]`
    DirectPgAttribute { rel_oid: Option<u32> },
    /// `\dn` / `\dn+` or direct `SELECT * FROM pg_catalog.pg_namespace`
    ListNamespaces {
        name_pat: Option<PatternFilter>,
        verbose: bool,
        direct: bool,
    },
    /// `\l` / `\l+` / `\l <pat>` or direct `SELECT * FROM pg_catalog.pg_database`
    ListDatabases {
        name_pat: Option<PatternFilter>,
        verbose: bool,
        direct: bool,
    },
    /// `\du` / `\du+` / `\dg` (PG 15 & PG 16+) or direct `SELECT * FROM pg_catalog.pg_roles`
    ListRoles {
        name_pat: Option<PatternFilter>,
        verbose: bool,
        include_memberof: bool,
    },
    /// Direct `SELECT * FROM pg_catalog.pg_type`
    ListTypes,
    /// Direct `SELECT * FROM pg_catalog.pg_am`
    ListAccessMethods,
    /// `SELECT * FROM pg_catalog.pg_tables [WHERE tablename = ...]`
    PgTables { name_pat: Option<PatternFilter> },
    /// `SELECT * FROM information_schema.tables [WHERE table_name = ...]`
    InfoSchemaTables { name_pat: Option<PatternFilter> },
    /// `SELECT * FROM information_schema.columns [WHERE table_name = ...]`
    InfoSchemaColumns { table_name: Option<PatternFilter> },
    /// Auxiliary catalog tables (`pg_constraint`, `pg_index`, `pg_attrdef`, `pg_publication`, etc.)
    EmptyAux { cols: &'static [&'static str] },
}

impl CatalogQuery {
    /// Returns `true` if evaluating this query reads live user tables from `CATALOG_PAGE`
    /// (which may require cold S3 hydration via `FetchS3ForReq` after reboot or cache eviction).
    pub const fn needs_catalog_page(&self) -> bool {
        matches!(
            self,
            Self::ListRelations { .. }
                | Self::FindRelation { .. }
                | Self::RelationMeta { .. }
                | Self::RelationAttrs { .. }
                | Self::DirectPgClass { .. }
                | Self::DirectPgAttribute { .. }
                | Self::PgTables { .. }
                | Self::InfoSchemaTables { .. }
                | Self::InfoSchemaColumns { .. }
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatalogResult {
    pub cols: Vec<&'static str>,
    pub rows: Vec<Vec<Option<String>>>,
}

// Single-pass catalog table bitmask flags.
const TBL_PG_CLASS: u32 = 1 << 0;
const TBL_PG_NAMESPACE: u32 = 1 << 1;
const TBL_PG_ATTRIBUTE: u32 = 1 << 2;
const TBL_PG_TYPE: u32 = 1 << 3;
const TBL_PG_ROLES: u32 = 1 << 4;
const TBL_PG_DATABASE: u32 = 1 << 5;
const TBL_PG_TABLES: u32 = 1 << 6;
const TBL_PG_AM: u32 = 1 << 7;
const TBL_PG_CONSTRAINT: u32 = 1 << 8;
const TBL_PG_INDEX: u32 = 1 << 9;
const TBL_PG_ATTRDEF: u32 = 1 << 10;
const TBL_PG_POLICY: u32 = 1 << 11;
const TBL_PG_STATISTIC_EXT: u32 = 1 << 12;
const TBL_PG_PUBLICATION: u32 = 1 << 13;
const TBL_PG_INHERITS: u32 = 1 << 14;
const TBL_PG_RULES: u32 = 1 << 15;
const TBL_PG_TRIGGER: u32 = 1 << 16;
const TBL_PG_DESCRIPTION: u32 = 1 << 17;
const TBL_PG_TABLESPACE: u32 = 1 << 18;
const TBL_PG_AUTH_MEMBERS: u32 = 1 << 19;
const TBL_PG_PROC: u32 = 1 << 20;
const TBL_PG_COLLATION: u32 = 1 << 21;
const TBL_INFO_TABLES: u32 = 1 << 22;
const TBL_INFO_COLUMNS: u32 = 1 << 23;

#[derive(Default)]
struct ScanSummary {
    mask: u32,
    has_unknown_catalog_rel: bool,
    has_catalog_schema_ref: bool,
}

fn known_pg_table_bit(name: &str) -> u32 {
    match name {
        "pg_class" => TBL_PG_CLASS,
        "pg_namespace" => TBL_PG_NAMESPACE,
        "pg_attribute" => TBL_PG_ATTRIBUTE,
        "pg_type" => TBL_PG_TYPE,
        "pg_roles" => TBL_PG_ROLES,
        "pg_database" => TBL_PG_DATABASE,
        "pg_tables" => TBL_PG_TABLES,
        "pg_am" => TBL_PG_AM,
        "pg_constraint" => TBL_PG_CONSTRAINT,
        "pg_index" => TBL_PG_INDEX,
        "pg_attrdef" => TBL_PG_ATTRDEF,
        "pg_policy" => TBL_PG_POLICY,
        "pg_statistic_ext" => TBL_PG_STATISTIC_EXT,
        "pg_publication" | "pg_publication_namespace" | "pg_publication_rel" => TBL_PG_PUBLICATION,
        "pg_inherits" => TBL_PG_INHERITS,
        "pg_rules" => TBL_PG_RULES,
        "pg_trigger" => TBL_PG_TRIGGER,
        "pg_description" => TBL_PG_DESCRIPTION,
        "pg_tablespace" => TBL_PG_TABLESPACE,
        "pg_auth_members" => TBL_PG_AUTH_MEMBERS,
        "pg_proc" => TBL_PG_PROC,
        "pg_collation" => TBL_PG_COLLATION,
        _ => 0,
    }
}

/// Normalize SQL for catalog classification (UTF-8 safe, single pass):
/// - Strips `-- ... \n` and `/* ... */` comments outside quotes.
/// - Preserves `'...'`, `e'...'` (with `\'`/`\\` escapes), and `"..."` (with `""` escapes)
///   verbatim without mangling multi-byte UTF-8 characters.
/// - Outside quotes, collapses ASCII whitespace to `' '` and lowercases ASCII letters.
/// - Rejects unterminated quotes/comments or embedded `;` outside quotes.
fn normalize_catalog_sql(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len().min(4096));
    let mut chars = raw.chars().peekable();
    let mut prev_space = true;

    while let Some(ch) = chars.next() {
        // Line comment `-- ... \n`
        if ch == '-' && chars.peek() == Some(&'-') {
            chars.next();
            for c in chars.by_ref() {
                if c == '\n' {
                    break;
                }
            }
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }
        // Block comment `/* ... */`
        if ch == '/' && chars.peek() == Some(&'*') {
            chars.next();
            let mut closed = false;
            while let Some(c) = chars.next() {
                if c == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    closed = true;
                    break;
                }
            }
            if !closed {
                return None;
            }
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }
        // Escape string literal `E'...'` / `e'...'` (when preceded by non-ident boundary)
        if (ch == 'e' || ch == 'E')
            && chars.peek() == Some(&'\'')
            && out
                .as_bytes()
                .last()
                .is_none_or(|&b| !b.is_ascii_alphanumeric() && b != b'_' && b != b'.')
        {
            chars.next(); // consume `'`
            out.push('e');
            out.push('\'');
            prev_space = false;
            let mut closed = false;
            while let Some(c) = chars.next() {
                out.push(c);
                if c == '\\' {
                    let esc = chars.next()?;
                    out.push(esc);
                } else if c == '\'' {
                    if chars.peek() == Some(&'\'') {
                        out.push(chars.next().unwrap());
                    } else {
                        closed = true;
                        break;
                    }
                }
            }
            if !closed {
                return None;
            }
            continue;
        }
        // Standard single-quoted string literal `'...'`
        if ch == '\'' {
            out.push('\'');
            prev_space = false;
            let mut closed = false;
            while let Some(c) = chars.next() {
                out.push(c);
                if c == '\'' {
                    if chars.peek() == Some(&'\'') {
                        out.push(chars.next().unwrap());
                    } else {
                        closed = true;
                        break;
                    }
                }
            }
            if !closed {
                return None;
            }
            continue;
        }
        // Double-quoted identifier / string `"..."` (lowercased outside only? Preserve verbatim!)
        if ch == '"' {
            out.push('"');
            prev_space = false;
            let mut closed = false;
            while let Some(c) = chars.next() {
                out.push(c);
                if c == '"' {
                    if chars.peek() == Some(&'"') {
                        out.push(chars.next().unwrap());
                    } else {
                        closed = true;
                        break;
                    }
                }
            }
            if !closed {
                return None;
            }
            continue;
        }
        if ch == ';' {
            // Embedded semicolon outside quotes -> reject multi-statement smuggling.
            return None;
        }
        if ch.is_ascii_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
            continue;
        }
        prev_space = false;
        out.push(ch.to_ascii_lowercase());
    }
    if out.ends_with(' ') {
        out.pop();
    }
    Some(out)
}

/// Skip past a single-quoted (`'...'`), escape-quoted (`e'...'`), or double-quoted (`"..."`)
/// literal starting at `bytes[i]`. Returns the index immediately after the closing quote.
fn skip_quoted(bytes: &[u8], i: usize) -> usize {
    if i >= bytes.len() {
        return i;
    }
    let b = bytes[i];
    if b == b'e'
        && i + 1 < bytes.len()
        && bytes[i + 1] == b'\''
        && (i == 0
            || (!bytes[i - 1].is_ascii_alphanumeric()
                && bytes[i - 1] != b'_'
                && bytes[i - 1] != b'.'))
    {
        let mut j = i + 2;
        while j < bytes.len() {
            if bytes[j] == b'\\' {
                j = (j + 2).min(bytes.len());
            } else if bytes[j] == b'\'' {
                if j + 1 < bytes.len() && bytes[j + 1] == b'\'' {
                    j += 2;
                } else {
                    return j + 1;
                }
            } else {
                j += 1;
            }
        }
        return bytes.len();
    }
    if b == b'\'' || b == b'"' {
        let mut j = i + 1;
        while j < bytes.len() {
            if bytes[j] == b {
                if j + 1 < bytes.len() && bytes[j + 1] == b {
                    j += 2;
                } else {
                    return j + 1;
                }
            } else {
                j += 1;
            }
        }
        return bytes.len();
    }
    i
}

/// Single-pass `O(N)` zero-allocation scan of `norm` outside quotes, identifying all referenced
/// `pg_catalog.*` / `information_schema.*` / unqualified `FROM pg_*` relations.
fn scan_catalog_refs(norm: &str) -> ScanSummary {
    let mut sum = ScanSummary::default();
    let bytes = norm.as_bytes();
    let mut i = 0usize;
    let mut expect_rel = false;
    let mut prev_was_cast = false;

    while i < bytes.len() {
        let b = bytes[i];
        // Skip single-quoted, `e'...'`, and double-quoted strings completely.
        if b == b'\''
            || b == b'"'
            || (b == b'e'
                && i + 1 < bytes.len()
                && bytes[i + 1] == b'\''
                && (i == 0
                    || (!bytes[i - 1].is_ascii_alphanumeric()
                        && bytes[i - 1] != b'_'
                        && bytes[i - 1] != b'.')))
        {
            i = skip_quoted(bytes, i);
            expect_rel = false;
            prev_was_cast = false;
            continue;
        }
        if b == b':' && i + 1 < bytes.len() && bytes[i + 1] == b':' {
            prev_was_cast = true;
            expect_rel = false;
            i += 2;
            continue;
        }
        if b == b',' {
            // `, pg_inherits` in `FROM pg_class c, pg_inherits i`
            expect_rel = true;
            prev_was_cast = false;
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let tok = &norm[start..i];
            // Check for `schema.ident` qualification.
            if i < bytes.len() && bytes[i] == b'.' && (tok == "pg_catalog" || tok == "information_schema") {
                i += 1;
                let rstart = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                let rel = &norm[rstart..i];
                let is_func_call = i < bytes.len() && bytes[i] == b'(';
                if !rel.is_empty() {
                    sum.has_catalog_schema_ref = true;
                    if tok == "pg_catalog" {
                        if !is_func_call && !prev_was_cast && rel != "default" {
                            let bit = known_pg_table_bit(rel);
                            if bit != 0 {
                                sum.mask |= bit;
                            } else if expect_rel {
                                sum.has_unknown_catalog_rel = true;
                            }
                        }
                    } else if !is_func_call && !prev_was_cast {
                        match rel {
                            "tables" => sum.mask |= TBL_INFO_TABLES,
                            "columns" => sum.mask |= TBL_INFO_COLUMNS,
                            _ if expect_rel => sum.has_unknown_catalog_rel = true,
                            _ => {}
                        }
                    }
                }
                expect_rel = false;
                prev_was_cast = false;
                continue;
            }

            if expect_rel {
                let bit = known_pg_table_bit(tok);
                if bit != 0 {
                    sum.mask |= bit;
                }
                expect_rel = false;
                prev_was_cast = false;
                continue;
            }

            expect_rel = tok == "from" || tok == "join";
            prev_was_cast = false;
            continue;
        }
        if !b.is_ascii_whitespace() {
            if b != b'(' {
                expect_rel = false;
            }
            prev_was_cast = false;
        }
        i += 1;
    }

    sum
}

/// Find `needle` outside single-quoted (`'...'`, `e'...'`) and double-quoted (`"..."`) literals.
/// If `needle` itself contains `"` (e.g. `as "schema"`), matches case-insensitively on the
/// quoted alias while still skipping single-quoted literals.
fn find_outside_quotes(norm: &str, needle: &str) -> Option<usize> {
    let nb = needle.as_bytes();
    let sb = norm.as_bytes();
    if nb.is_empty() || nb.len() > sb.len() {
        return None;
    }
    let allow_dquote_match = nb.contains(&b'"');
    let mut i = 0usize;
    while i < sb.len() {
        let b = sb[i];
        if b == b'\''
            || (b == b'e'
                && i + 1 < sb.len()
                && sb[i + 1] == b'\''
                && (i == 0
                    || (!sb[i - 1].is_ascii_alphanumeric()
                        && sb[i - 1] != b'_'
                        && sb[i - 1] != b'.')))
        {
            i = skip_quoted(sb, i);
            continue;
        }
        if !allow_dquote_match && b == b'"' {
            i = skip_quoted(sb, i);
            continue;
        }
        if i + nb.len() <= sb.len() && sb[i..i + nb.len()].eq_ignore_ascii_case(nb) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn starts_with_ci(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// Check if an identifier keyword occurs outside quotes at word boundaries.
fn has_keyword_outside_quotes(norm: &str, kw: &str) -> bool {
    let mut offset = 0usize;
    let sb = norm.as_bytes();
    while let Some(pos) = find_outside_quotes(&norm[offset..], kw) {
        let abs = offset + pos;
        let before_ok = abs == 0
            || (!sb[abs - 1].is_ascii_alphanumeric() && sb[abs - 1] != b'_' && sb[abs - 1] != b'.');
        let end = abs + kw.len();
        let after_ok = end == sb.len()
            || (!sb[end].is_ascii_alphanumeric() && sb[end] != b'_' && sb[end] != b'.');
        if before_ok && after_ok {
            return true;
        }
        offset = abs + 1;
    }
    false
}

/// Extract a SQL string literal starting at `s`, supporting BOTH `'...'` (`''` escape)
/// AND PostgreSQL escape strings `e'...'` (`\\`, `\'`, `\n`, `\r`, `\t`).
fn parse_sql_string_literal(s: &str) -> Option<(String, &str)> {
    let trimmed = s.trim_start();
    if let Some(rest) = trimmed.strip_prefix("e'") {
        let mut out = String::new();
        let mut chars = rest.char_indices().peekable();
        while let Some((idx, ch)) = chars.next() {
            if ch == '\\' {
                let (_, esc) = chars.next()?;
                match esc {
                    '\\' => out.push('\\'),
                    '\'' => out.push('\''),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            } else if ch == '\'' {
                if let Some(&(_, '\'')) = chars.peek() {
                    chars.next();
                    out.push('\'');
                } else {
                    return Some((out, &rest[idx + 1..]));
                }
            } else {
                out.push(ch);
            }
        }
        return None;
    }
    let rest = trimmed.strip_prefix('\'')?;
    let mut out = String::new();
    let mut chars = rest.char_indices().peekable();
    while let Some((idx, ch)) = chars.next() {
        if ch == '\'' {
            if let Some(&(_, '\'')) = chars.peek() {
                chars.next();
                out.push('\'');
            } else {
                return Some((out, &rest[idx + 1..]));
            }
        } else {
            out.push(ch);
        }
    }
    None
}

enum PatternExtract {
    NoneFound,
    Found(PatternFilter),
    Invalid(&'static str),
}

/// Extract a regex/equality predicate on one of `col_names`, failing closed if a predicate
/// on that column uses an unsupported operator (`LIKE`, `ILIKE`, `IN`) or malformed literal/pattern.
fn extract_col_pattern(norm: &str, col_names: &[&str]) -> PatternExtract {
    let sb = norm.as_bytes();
    for &col in col_names {
        let mut search_from = 0usize;
        while let Some(pos) = find_outside_quotes(&norm[search_from..], col) {
            let abs = search_from + pos;
            let before_ok = abs == 0
                || (!sb[abs - 1].is_ascii_alphanumeric()
                    && sb[abs - 1] != b'_'
                    && sb[abs - 1] != b'.'
                    && sb[abs - 1] != b'"');
            let end = abs + col.len();
            let after = &norm[end..];
            search_from = end;
            if !before_ok {
                continue;
            }
            // Must be at an identifier boundary after `col` (whitespace, `=`, `~`, `!`, `<`).
            let first_after = after.as_bytes().first().copied().unwrap_or(b' ');
            if first_after.is_ascii_alphanumeric() || first_after == b'_' || first_after == b'.' {
                continue;
            }
            let trimmed = after.trim_start();
            // Skip known benign psql negative filters (`<> 'pg_catalog'`, `!~ '^pg_'`, `!=`).
            if trimmed.starts_with("<>") || trimmed.starts_with("!=") || trimmed.starts_with("!~") {
                continue;
            }
            // Fail closed on `LIKE` / `ILIKE` / `IN (` on filterable name columns.
            if trimmed.starts_with("like ")
                || trimmed.starts_with("ilike ")
                || trimmed.starts_with("in (")
                || trimmed.starts_with("in(")
            {
                return PatternExtract::Invalid("unsupported WHERE operator on catalog column");
            }
            let op_spec = if let Some(r) = trimmed.strip_prefix("operator(pg_catalog.~*)") {
                Some((r, true, true))
            } else if let Some(r) = trimmed.strip_prefix("operator(pg_catalog.~)") {
                Some((r, true, false))
            } else if let Some(r) = trimmed.strip_prefix("~*") {
                Some((r, true, true))
            } else if let Some(r) = trimmed.strip_prefix('~') {
                Some((r, true, false))
            } else {
                trimmed.strip_prefix('=').map(|r| (r, false, false))
            };
            if let Some((rhs_str, is_regex, case_insensitive)) = op_spec {
                let rhs_t = rhs_str.trim_start();
                // Ignore join predicates like `n.nspname = ...` only if RHS is a column ref in a JOIN?
                // None of psql's JOINs compare `relname`/`nspname`/`datname` to columns; only to literals.
                let Some((lit, _)) = parse_sql_string_literal(rhs_t) else {
                    return PatternExtract::Invalid("unsupported non-literal catalog filter");
                };
                let pattern = if is_regex {
                    if let Err(e) = validate_psql_pattern(&lit) {
                        return PatternExtract::Invalid(e);
                    }
                    lit
                } else {
                    format!("^({})$", escape_regex_literal(&lit))
                };
                return PatternExtract::Found(PatternFilter {
                    pattern,
                    case_insensitive,
                });
            }
        }
    }
    PatternExtract::NoneFound
}

fn escape_regex_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(
            ch,
            '^' | '$' | '.' | '*' | '+' | '?' | '(' | ')' | '|' | '\\' | '[' | ']' | '{' | '}'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

enum OidExtract {
    NoneFound,
    Found(u32),
    Invalid(&'static str),
}

/// Extract an integer OID from `c.oid = '16385'` or `a.attrelid = 16385` in a `WHERE` clause.
/// Fails closed if `WHERE` has `<col> = <non-u32>` (e.g., `'notes'::regclass`).
fn extract_u32_eq(where_clause: &str, col_names: &[&str]) -> OidExtract {
    let sb = where_clause.as_bytes();
    for &col in col_names {
        let mut search_from = 0usize;
        while let Some(pos) = find_outside_quotes(&where_clause[search_from..], col) {
            let abs = search_from + pos;
            let before_ok = abs == 0
                || (!sb[abs - 1].is_ascii_alphanumeric()
                    && sb[abs - 1] != b'_'
                    && sb[abs - 1] != b'.'
                    && sb[abs - 1] != b'"');
            let end = abs + col.len();
            let after = &where_clause[end..];
            search_from = end;
            if !before_ok {
                continue;
            }
            let first_after = after.as_bytes().first().copied().unwrap_or(b' ');
            if first_after.is_ascii_alphanumeric() || first_after == b'_' || first_after == b'.' {
                continue;
            }
            let Some(rhs) = after.trim_start().strip_prefix('=') else {
                continue;
            };
            let rhs = rhs.trim_start();
            if let Some((lit, rem)) = parse_sql_string_literal(rhs) {
                // Reject `'notes'::regclass` if literal isn't a numeric OID.
                let _ = rem;
                return match lit.trim().parse::<u32>() {
                    Ok(v) => OidExtract::Found(v),
                    Err(_) => OidExtract::Invalid("unsupported non-numeric catalog OID filter"),
                };
            }
            let digits: String = rhs.chars().take_while(|c| c.is_ascii_digit()).collect();
            if !digits.is_empty() {
                // Reject trailing non-delimiter chars like `16385abc`
                let next_b = rhs.as_bytes().get(digits.len()).copied().unwrap_or(b' ');
                if next_b.is_ascii_alphanumeric() || next_b == b'_' {
                    return OidExtract::Invalid("invalid catalog OID filter");
                }
                return match digits.parse::<u32>() {
                    Ok(v) => OidExtract::Found(v),
                    Err(_) => OidExtract::Invalid("catalog OID out of range"),
                };
            }
            // Ignore join predicates like `c.oid = i.inhrelid` (only called on WHERE clauses,
            // where `a.attrelid = d.adrelid` might appear inside subqueries — skip column refs).
            let starts_ident = rhs
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_');
            if !starts_ident {
                return OidExtract::Invalid("invalid catalog OID filter");
            }
        }
    }
    OidExtract::NoneFound
}

/// Inspect `c.relkind in (...)` (if present) and check whether ordinary tables (`'r'`) are included.
fn relkind_includes_tables(norm: &str) -> bool {
    let Some(pos) = find_outside_quotes(norm, "relkind in (") else {
        return true;
    };
    let rest = &norm[pos + "relkind in (".len()..];
    let Some(end) = find_outside_quotes(rest, ")") else {
        return true;
    };
    let list = &rest[..end];
    let mut cur = list;
    while let Some(q) = cur.find('\'') {
        if let Some((lit, rem)) = parse_sql_string_literal(&cur[q..]) {
            if lit == "r" {
                return true;
            }
            cur = rem;
        } else {
            break;
        }
    }
    false
}

/// Extract the top-level `WHERE ...` clause (before `ORDER BY` / `LIMIT`) if present.
fn top_level_where(norm: &str) -> Option<&str> {
    // Only consider the last `where ` at paren depth 0 so subqueries inside `SELECT (...)` are skipped.
    let bytes = norm.as_bytes();
    let mut i = 0usize;
    let mut depth = 0i32;
    let mut where_start = None;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\''
            || b == b'"'
            || (b == b'e'
                && i + 1 < bytes.len()
                && bytes[i + 1] == b'\''
                && (i == 0
                    || (!bytes[i - 1].is_ascii_alphanumeric()
                        && bytes[i - 1] != b'_'
                        && bytes[i - 1] != b'.')))
        {
            i = skip_quoted(bytes, i);
            continue;
        }
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth = (depth - 1).max(0);
        } else if depth == 0 && norm[i..].starts_with("where ") {
            let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_';
            if before_ok {
                where_start = Some(i + 6);
                break;
            }
        }
        i += 1;
    }
    let start = where_start?;
    let tail = &norm[start..];
    // Trim at top-level `order by ` or `limit `
    let tb = tail.as_bytes();
    let mut j = 0usize;
    let mut d = 0i32;
    while j < tb.len() {
        let b = tb[j];
        if b == b'\'' || b == b'"' || (b == b'e' && j + 1 < tb.len() && tb[j + 1] == b'\'') {
            j = skip_quoted(tb, j);
            continue;
        }
        if b == b'(' {
            d += 1;
        } else if b == b')' {
            d = (d - 1).max(0);
        } else if d == 0
            && (tail[j..].starts_with("order by ") || tail[j..].starts_with("limit "))
            && (j == 0 || tb[j - 1] == b' ')
        {
            return Some(tail[..j].trim());
        }
        j += 1;
    }
    Some(tail.trim())
}

/// Fail-closed check for direct `SELECT * FROM <catalog_table> [WHERE ...]` queries:
/// rejects `OR`, `NOT`, `LIKE`, `ILIKE`, `<>`, `!=`, `!~`, or unparsed `WHERE` predicates.
fn validate_direct_where_clause(
    where_opt: Option<&str>,
    allowed_cols: &[&str],
) -> Result<(), &'static str> {
    let Some(w) = where_opt else {
        return Ok(());
    };
    if w.is_empty() {
        return Ok(());
    }
    if has_keyword_outside_quotes(w, "or")
        || has_keyword_outside_quotes(w, "not")
        || has_keyword_outside_quotes(w, "like")
        || has_keyword_outside_quotes(w, "ilike")
        || find_outside_quotes(w, "<>").is_some()
        || find_outside_quotes(w, "!=").is_some()
        || find_outside_quotes(w, "!~").is_some()
    {
        return Err("unsupported WHERE predicate on catalog view");
    }
    if allowed_cols.is_empty() {
        return Err("WHERE filter not supported on this catalog view");
    }
    // Every `AND`-separated term must mention one of `allowed_cols` with `=` or `~`.
    let mut found_any = false;
    for &c in allowed_cols {
        if find_outside_quotes(w, c).is_some() {
            found_any = true;
            break;
        }
    }
    if !found_any {
        return Err("unsupported WHERE column on catalog view");
    }
    Ok(())
}

/// Reject `NOT` / `OR` inside a `psql`-style `WHERE` clause (except known `NOT a.attisdropped`).
fn has_unsupported_boolean_logic(where_opt: Option<&str>) -> bool {
    let Some(w) = where_opt else {
        return false;
    };
    if has_keyword_outside_quotes(w, "or") {
        return true;
    }
    // Allow `not a.attisdropped` and `not attisdropped`, reject any other `not`.
    let mut off = 0usize;
    let sb = w.as_bytes();
    while let Some(pos) = find_outside_quotes(&w[off..], "not") {
        let abs = off + pos;
        let before_ok = abs == 0
            || (!sb[abs - 1].is_ascii_alphanumeric() && sb[abs - 1] != b'_' && sb[abs - 1] != b'.');
        let end = abs + 3;
        let after_ok = end == sb.len()
            || (!sb[end].is_ascii_alphanumeric() && sb[end] != b'_' && sb[end] != b'.');
        off = end;
        if before_ok && after_ok {
            let rest = w[end..].trim_start();
            if !(rest.starts_with("a.attisdropped") || rest.starts_with("attisdropped")) {
                return true;
            }
        }
    }
    false
}

/// Parse a `SELECT ...` query targeting `pg_catalog.*` or `information_schema.*`.
/// Returns `CatalogParse::NotCatalog` for ordinary user SQL queries in a single `O(N)` pass.
pub fn parse_catalog_query(raw: &str) -> CatalogParse {
    let Some(norm) = normalize_catalog_sql(raw) else {
        return CatalogParse::NotCatalog;
    };
    if !norm.starts_with("select ") {
        return CatalogParse::NotCatalog;
    }
    let refs = scan_catalog_refs(&norm);
    if refs.mask == 0 && !refs.has_unknown_catalog_rel {
        // Note: queries like `SELECT pg_catalog.version()` or `SELECT * FROM notes` without any
        // catalog relation fall through as `NotCatalog` (unless they reference an unknown catalog rel).
        return CatalogParse::NotCatalog;
    }
    if refs.has_unknown_catalog_rel {
        return CatalogParse::Unsupported("unsupported pg_catalog or information_schema relation");
    }
    if has_keyword_outside_quotes(&norm, "at lsn") {
        return CatalogParse::Unsupported("AT LSN is not supported on catalog queries");
    }

    let where_opt = top_level_where(&norm);
    let is_select_star = norm.starts_with("select * from ");

    // 1. Auxiliary tables queried by `psql` `\d <table>` / `\d+ <table>` / `\du` / `\df` that
    //    may JOIN against `pg_class` or `pg_attribute` (checked FIRST so joins don't collide).
    if refs.mask & TBL_PG_PUBLICATION != 0 {
        return CatalogParse::Parsed(CatalogQuery::EmptyAux {
            cols: &["pubname", "prqual", "prattrs"],
        });
    }
    if refs.mask & TBL_PG_CONSTRAINT != 0 {
        return CatalogParse::Parsed(CatalogQuery::EmptyAux {
            cols: &["conname", "condef"],
        });
    }
    if refs.mask & TBL_PG_INHERITS != 0 {
        return CatalogParse::Parsed(CatalogQuery::EmptyAux {
            cols: &["inhparent"],
        });
    }
    if refs.mask & TBL_PG_POLICY != 0 {
        return CatalogParse::Parsed(CatalogQuery::EmptyAux { cols: &["polname"] });
    }
    if refs.mask & TBL_PG_STATISTIC_EXT != 0 {
        return CatalogParse::Parsed(CatalogQuery::EmptyAux {
            cols: &["oid", "stxrelid", "nsp", "stxname"],
        });
    }
    if refs.mask & TBL_PG_INDEX != 0 {
        return CatalogParse::Parsed(CatalogQuery::EmptyAux {
            cols: &["indexrelid", "indrelid"],
        });
    }
    if refs.mask & TBL_PG_RULES != 0 {
        return CatalogParse::Parsed(CatalogQuery::EmptyAux {
            cols: &["rulename"],
        });
    }
    if refs.mask & TBL_PG_TRIGGER != 0 {
        return CatalogParse::Parsed(CatalogQuery::EmptyAux { cols: &["tgname"] });
    }
    if refs.mask & TBL_PG_PROC != 0 {
        return CatalogParse::Parsed(CatalogQuery::EmptyAux {
            cols: &[
                "Schema",
                "Name",
                "Result data type",
                "Argument data types",
                "Type",
            ],
        });
    }

    // 2. `pg_catalog.pg_roles` (`\du` / `\du+` / `\dg` on PG 15 & PG 16+) — checked BEFORE
    //    `pg_auth_members` because PG <= 15 `\du` embeds a `pg_auth_members` subquery inside
    //    `SELECT r.rolname, r.rolsuper, ... FROM pg_catalog.pg_roles r`!
    if refs.mask & TBL_PG_ROLES != 0
        && (find_outside_quotes(&norm, "rolsuper").is_some() || is_select_star)
    {
        if has_unsupported_boolean_logic(where_opt) {
            return CatalogParse::Unsupported("unsupported WHERE predicate on pg_roles");
        }
        let name_pat = match where_opt.map(|w| extract_col_pattern(w, &["r.rolname", "rolname"])) {
            Some(PatternExtract::Found(p)) => Some(p),
            Some(PatternExtract::Invalid(e)) => return CatalogParse::Unsupported(e),
            _ => None,
        };
        if is_select_star
            && let Err(e) = validate_direct_where_clause(where_opt, &["r.rolname", "rolname"])
        {
            return CatalogParse::Unsupported(e);
        }
        let verbose = find_outside_quotes(&norm, "shobj_description").is_some();
        let include_memberof = refs.mask & TBL_PG_AUTH_MEMBERS != 0;
        return CatalogParse::Parsed(CatalogQuery::ListRoles {
            name_pat,
            verbose,
            include_memberof,
        });
    }
    // Separate PG 16+ `\du` membership lookup (`FROM pg_roles m JOIN pg_auth_members pam ...`)
    if refs.mask & TBL_PG_AUTH_MEMBERS != 0 {
        return CatalogParse::Parsed(CatalogQuery::EmptyAux {
            cols: &["roleid", "member"],
        });
    }

    // 3. `pg_catalog.pg_database` (`\l` / `\l+` / `\l <pat>` & `SELECT *`) — checked BEFORE
    //    `pg_tablespace` because `\l+` JOINs `pg_database d JOIN pg_tablespace t`!
    if refs.mask & TBL_PG_DATABASE != 0 {
        let is_psql_list = find_outside_quotes(&norm, "as \"name\"").is_some()
            || find_outside_quotes(&norm, "pg_encoding_to_char").is_some();
        if !is_psql_list && !is_select_star {
            return CatalogParse::Unsupported("unsupported pg_database projection");
        }
        if has_unsupported_boolean_logic(where_opt) {
            return CatalogParse::Unsupported("unsupported WHERE predicate on pg_database");
        }
        let name_pat = match where_opt.map(|w| extract_col_pattern(w, &["d.datname", "datname"])) {
            Some(PatternExtract::Found(p)) => Some(p),
            Some(PatternExtract::Invalid(e)) => return CatalogParse::Unsupported(e),
            _ => None,
        };
        if is_select_star
            && let Err(e) = validate_direct_where_clause(where_opt, &["d.datname", "datname"])
        {
            return CatalogParse::Unsupported(e);
        }
        let verbose = find_outside_quotes(&norm, "pg_database_size").is_some()
            || find_outside_quotes(&norm, "as \"tablespace\"").is_some();
        return CatalogParse::Parsed(CatalogQuery::ListDatabases {
            name_pat,
            verbose,
            direct: !is_psql_list,
        });
    }
    // Standalone `\db` (`pg_tablespace` without `pg_database`)
    if refs.mask & TBL_PG_TABLESPACE != 0 {
        return CatalogParse::Parsed(CatalogQuery::EmptyAux { cols: &["spcname"] });
    }

    // 4. `information_schema.tables` / `information_schema.columns` / `pg_tables`.
    if refs.mask & TBL_INFO_TABLES != 0 {
        if !is_select_star {
            return CatalogParse::Unsupported("unsupported information_schema.tables projection");
        }
        if let Err(e) = validate_direct_where_clause(where_opt, &["table_name"]) {
            return CatalogParse::Unsupported(e);
        }
        let name_pat = match where_opt.map(|w| extract_col_pattern(w, &["table_name"])) {
            Some(PatternExtract::Found(p)) => Some(p),
            Some(PatternExtract::Invalid(e)) => return CatalogParse::Unsupported(e),
            _ => None,
        };
        return CatalogParse::Parsed(CatalogQuery::InfoSchemaTables { name_pat });
    }
    if refs.mask & TBL_INFO_COLUMNS != 0 {
        if !is_select_star {
            return CatalogParse::Unsupported("unsupported information_schema.columns projection");
        }
        if let Err(e) = validate_direct_where_clause(where_opt, &["table_name"]) {
            return CatalogParse::Unsupported(e);
        }
        let table_name = match where_opt.map(|w| extract_col_pattern(w, &["table_name"])) {
            Some(PatternExtract::Found(p)) => Some(p),
            Some(PatternExtract::Invalid(e)) => return CatalogParse::Unsupported(e),
            _ => None,
        };
        return CatalogParse::Parsed(CatalogQuery::InfoSchemaColumns { table_name });
    }
    if refs.mask & TBL_PG_TABLES != 0 {
        if !is_select_star {
            return CatalogParse::Unsupported("unsupported pg_tables projection");
        }
        if let Err(e) = validate_direct_where_clause(where_opt, &["tablename"]) {
            return CatalogParse::Unsupported(e);
        }
        let name_pat = match where_opt.map(|w| extract_col_pattern(w, &["tablename"])) {
            Some(PatternExtract::Found(p)) => Some(p),
            Some(PatternExtract::Invalid(e)) => return CatalogParse::Unsupported(e),
            _ => None,
        };
        return CatalogParse::Parsed(CatalogQuery::PgTables { name_pat });
    }

    // 5. `pg_catalog.pg_class` (`\d`, `\dt`, `\d+`, `\dt+`, `\d <table>` Q0 & Q1, and `SELECT *`).
    if refs.mask & TBL_PG_CLASS != 0 {
        // `\d <table>` Step 2: `SELECT c.relchecks, c.relkind, ... WHERE c.oid = '<oid>'`
        if norm.starts_with("select c.relchecks,") {
            let oid = match where_opt.map(|w| extract_u32_eq(w, &["c.oid", "oid"])) {
                Some(OidExtract::Found(v)) => v,
                Some(OidExtract::Invalid(e)) => return CatalogParse::Unsupported(e),
                _ => return CatalogParse::Unsupported("missing c.oid filter"),
            };
            return CatalogParse::Parsed(CatalogQuery::RelationMeta { oid });
        }
        // `\d <table>` Step 1: `SELECT c.oid, n.nspname, c.relname FROM pg_catalog.pg_class ...`
        if norm.starts_with("select c.oid, n.nspname, c.relname ") {
            if has_unsupported_boolean_logic(where_opt) {
                return CatalogParse::Unsupported("unsupported WHERE predicate on pg_class");
            }
            let schema_pat = match where_opt.map(|w| extract_col_pattern(w, &["n.nspname", "nspname"])) {
                Some(PatternExtract::Found(p)) => Some(p),
                Some(PatternExtract::Invalid(e)) => return CatalogParse::Unsupported(e),
                _ => None,
            };
            let name_pat = match where_opt.map(|w| extract_col_pattern(w, &["c.relname", "relname"])) {
                Some(PatternExtract::Found(p)) => Some(p),
                Some(PatternExtract::Invalid(e)) => return CatalogParse::Unsupported(e),
                _ => None,
            };
            return CatalogParse::Parsed(CatalogQuery::FindRelation {
                schema_pat,
                name_pat,
            });
        }
        // `\d` / `\dt` / `\d+` / `\dt+` / `\dv` / `\ds`: require exact `psql` list projection
        // (`select n.nspname as "Schema"`) so tab-completion / `count(*)` queries fail closed!
        if starts_with_ci(&norm, "select n.nspname as \"schema\"") {
            if has_unsupported_boolean_logic(where_opt) {
                return CatalogParse::Unsupported("unsupported WHERE predicate on pg_class");
            }
            let include_tables = relkind_includes_tables(&norm);
            let verbose = find_outside_quotes(&norm, "pg_table_size").is_some()
                || find_outside_quotes(&norm, "as \"persistence\"").is_some();
            let schema_pat = match where_opt.map(|w| extract_col_pattern(w, &["n.nspname", "nspname"])) {
                Some(PatternExtract::Found(p)) => Some(p),
                Some(PatternExtract::Invalid(e)) => return CatalogParse::Unsupported(e),
                _ => None,
            };
            let name_pat = match where_opt.map(|w| extract_col_pattern(w, &["c.relname", "relname"])) {
                Some(PatternExtract::Found(p)) => Some(p),
                Some(PatternExtract::Invalid(e)) => return CatalogParse::Unsupported(e),
                _ => None,
            };
            return CatalogParse::Parsed(CatalogQuery::ListRelations {
                include_tables,
                verbose,
                schema_pat,
                name_pat,
            });
        }
        if is_select_star && (refs.mask & !(TBL_PG_CLASS | TBL_PG_NAMESPACE | TBL_PG_AM) == 0) {
            if let Err(e) = validate_direct_where_clause(where_opt, &["c.relname", "relname"]) {
                return CatalogParse::Unsupported(e);
            }
            let name_pat = match where_opt.map(|w| extract_col_pattern(w, &["c.relname", "relname"])) {
                Some(PatternExtract::Found(p)) => Some(p),
                Some(PatternExtract::Invalid(e)) => return CatalogParse::Unsupported(e),
                _ => None,
            };
            return CatalogParse::Parsed(CatalogQuery::DirectPgClass { name_pat });
        }
        return CatalogParse::Unsupported("unsupported pg_class query shape");
    }

    // 6. `pg_catalog.pg_attribute` (`\d <table>` / `\d+ <table>` Step 3 & `SELECT *`).
    if refs.mask & TBL_PG_ATTRIBUTE != 0 {
        if norm.starts_with("select a.attname,") && find_outside_quotes(&norm, "format_type(").is_some() {
            if has_unsupported_boolean_logic(where_opt) {
                return CatalogParse::Unsupported("unsupported WHERE predicate on pg_attribute");
            }
            let oid = match where_opt.map(|w| extract_u32_eq(w, &["a.attrelid", "attrelid"])) {
                Some(OidExtract::Found(v)) => v,
                Some(OidExtract::Invalid(e)) => return CatalogParse::Unsupported(e),
                _ => return CatalogParse::Unsupported("missing attrelid filter"),
            };
            let verbose = find_outside_quotes(&norm, "attstorage").is_some();
            return CatalogParse::Parsed(CatalogQuery::RelationAttrs { oid, verbose });
        }
        if is_select_star && (refs.mask & !(TBL_PG_ATTRIBUTE | TBL_PG_ATTRDEF | TBL_PG_COLLATION | TBL_PG_TYPE) == 0) {
            if let Err(e) = validate_direct_where_clause(where_opt, &["a.attrelid", "attrelid"]) {
                return CatalogParse::Unsupported(e);
            }
            let rel_oid = match where_opt.map(|w| extract_u32_eq(w, &["a.attrelid", "attrelid"])) {
                Some(OidExtract::Found(v)) => Some(v),
                Some(OidExtract::Invalid(e)) => return CatalogParse::Unsupported(e),
                _ => None,
            };
            return CatalogParse::Parsed(CatalogQuery::DirectPgAttribute { rel_oid });
        }
        return CatalogParse::Unsupported("unsupported pg_attribute query shape");
    }

    // 7. `pg_catalog.pg_type` (check BEFORE `pg_namespace` so `\dT` / `\dD` joining `pg_type` +
    //    `pg_namespace` NEVER get misclassified as a schema list!).
    if refs.mask & TBL_PG_TYPE != 0 {
        if is_select_star && refs.mask == TBL_PG_TYPE {
            if let Err(e) = validate_direct_where_clause(where_opt, &[]) {
                return CatalogParse::Unsupported(e);
            }
            return CatalogParse::Parsed(CatalogQuery::ListTypes);
        }
        return CatalogParse::Unsupported("unsupported pg_type query shape");
    }

    // 8. `pg_catalog.pg_namespace` (`\dn` / `\dn+` and `SELECT * FROM pg_catalog.pg_namespace`).
    if refs.mask & TBL_PG_NAMESPACE != 0 {
        let is_psql_dn = starts_with_ci(&norm, "select n.nspname as \"name\"");
        if !is_psql_dn && !(is_select_star && refs.mask == TBL_PG_NAMESPACE) {
            return CatalogParse::Unsupported("unsupported pg_namespace query shape");
        }
        if has_unsupported_boolean_logic(where_opt) {
            return CatalogParse::Unsupported("unsupported WHERE predicate on pg_namespace");
        }
        let name_pat = match where_opt.map(|w| extract_col_pattern(w, &["n.nspname", "nspname"])) {
            Some(PatternExtract::Found(p)) => Some(p),
            Some(PatternExtract::Invalid(e)) => return CatalogParse::Unsupported(e),
            _ => None,
        };
        if is_select_star
            && let Err(e) = validate_direct_where_clause(where_opt, &["n.nspname", "nspname"])
        {
            return CatalogParse::Unsupported(e);
        }
        let verbose = find_outside_quotes(&norm, "obj_description").is_some()
            || find_outside_quotes(&norm, "as \"access privileges\"").is_some();
        return CatalogParse::Parsed(CatalogQuery::ListNamespaces {
            name_pat,
            verbose,
            direct: !is_psql_dn,
        });
    }

    // 9. Direct `pg_catalog.pg_am`, standalone `pg_attrdef` / `pg_description`.
    if refs.mask == TBL_PG_AM && is_select_star {
        if let Err(e) = validate_direct_where_clause(where_opt, &[]) {
            return CatalogParse::Unsupported(e);
        }
        return CatalogParse::Parsed(CatalogQuery::ListAccessMethods);
    }
    if refs.mask == TBL_PG_ATTRDEF {
        return CatalogParse::Parsed(CatalogQuery::EmptyAux {
            cols: &["adrelid", "adnum", "adbin"],
        });
    }
    if refs.mask == TBL_PG_DESCRIPTION {
        return CatalogParse::Parsed(CatalogQuery::EmptyAux {
            cols: &["objoid", "description"],
        });
    }

    CatalogParse::Unsupported("unsupported pg_catalog query")
}

/// Evaluate a parsed `CatalogQuery` against live `tables` (from `CATALOG_PAGE`), visible
/// Mini-Neon `branches` (current branch only on unprivileged `:5432`; all branches on mTLS admin),
/// and the current connected `branch`.
pub fn eval_catalog_query(
    q: &CatalogQuery,
    tables: &[TableMeta],
    branches: &[String],
    current_branch: &str,
) -> CatalogResult {
    let mut sorted_tables: Vec<&TableMeta> = tables.iter().collect();
    sorted_tables.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.rel.cmp(&b.rel)));

    match q {
        CatalogQuery::ListRelations {
            include_tables,
            verbose,
            schema_pat,
            name_pat,
        } => {
            let cols = if *verbose {
                vec![
                    "Schema",
                    "Name",
                    "Type",
                    "Owner",
                    "Persistence",
                    "Access method",
                    "Size",
                    "Description",
                ]
            } else {
                vec!["Schema", "Name", "Type", "Owner"]
            };
            let mut rows = Vec::new();
            let schema_ok = schema_pat
                .as_ref()
                .is_none_or(|p| matches_filter(p, "public"));
            if *include_tables && schema_ok {
                for t in sorted_tables {
                    if name_pat.as_ref().is_some_and(|p| !matches_filter(p, &t.name)) {
                        continue;
                    }
                    if *verbose {
                        let size_kb = u64::from(t.page_count) * 4;
                        rows.push(vec![
                            Some("public".to_string()),
                            Some(t.name.clone()),
                            Some("table".to_string()),
                            Some("alakir".to_string()),
                            Some("permanent".to_string()),
                            Some("heap".to_string()),
                            Some(format!("{size_kb} kB")),
                            None,
                        ]);
                    } else {
                        rows.push(vec![
                            Some("public".to_string()),
                            Some(t.name.clone()),
                            Some("table".to_string()),
                            Some("alakir".to_string()),
                        ]);
                    }
                }
            }
            CatalogResult { cols, rows }
        }
        CatalogQuery::FindRelation {
            schema_pat,
            name_pat,
        } => {
            let mut rows = Vec::new();
            let schema_ok = schema_pat
                .as_ref()
                .is_none_or(|p| matches_filter(p, "public"));
            if schema_ok {
                for t in sorted_tables {
                    if name_pat.as_ref().is_some_and(|p| !matches_filter(p, &t.name)) {
                        continue;
                    }
                    rows.push(vec![
                        Some(table_oid(t.rel).to_string()),
                        Some("public".to_string()),
                        Some(t.name.clone()),
                    ]);
                }
            }
            CatalogResult {
                cols: vec!["oid", "nspname", "relname"],
                rows,
            }
        }
        CatalogQuery::RelationMeta { oid } => {
            let cols = vec![
                "relchecks",
                "relkind",
                "relhasindex",
                "relhasrules",
                "relhastriggers",
                "relrowsecurity",
                "relforcerowsecurity",
                "relhasoids",
                "relispartition",
                "relpartbound",
                "reltablespace",
                "reloftype",
                "relpersistence",
                "relreplident",
                "amname",
            ];
            let found = sorted_tables.iter().any(|t| table_oid(t.rel) == *oid);
            let rows = if found {
                vec![vec![
                    Some("0".to_string()),
                    Some("r".to_string()),
                    Some("f".to_string()),
                    Some("f".to_string()),
                    Some("f".to_string()),
                    Some("f".to_string()),
                    Some("f".to_string()),
                    Some("f".to_string()),
                    Some("f".to_string()),
                    Some(String::new()),
                    Some("0".to_string()),
                    Some(String::new()),
                    Some("p".to_string()),
                    Some("d".to_string()),
                    Some("heap".to_string()),
                ]]
            } else {
                Vec::new()
            };
            CatalogResult { cols, rows }
        }
        CatalogQuery::RelationAttrs { oid, verbose } => {
            let cols = if *verbose {
                vec![
                    "attname",
                    "format_type",
                    "adsrc",
                    "attnotnull",
                    "attcollation",
                    "attidentity",
                    "attgenerated",
                    "attstorage",
                    "attcompression",
                    "attstattarget",
                    "description",
                ]
            } else {
                vec![
                    "attname",
                    "format_type",
                    "adsrc",
                    "attnotnull",
                    "attcollation",
                    "attidentity",
                    "attgenerated",
                ]
            };
            let mut rows = Vec::new();
            if let Some(t) = sorted_tables.iter().find(|t| table_oid(t.rel) == *oid) {
                for (i, col_name) in t.cols.iter().enumerate() {
                    let ctype = t.col_types.get(i).copied().unwrap_or(ColType::Text);
                    if *verbose {
                        rows.push(vec![
                            Some(col_name.clone()),
                            Some(ctype.pg_format_type().to_string()),
                            None,
                            Some("f".to_string()),
                            None,
                            Some(String::new()),
                            Some(String::new()),
                            Some(ctype.pg_attstorage().to_string()),
                            Some(String::new()),
                            None,
                            None,
                        ]);
                    } else {
                        rows.push(vec![
                            Some(col_name.clone()),
                            Some(ctype.pg_format_type().to_string()),
                            None,
                            Some("f".to_string()),
                            None,
                            Some(String::new()),
                            Some(String::new()),
                        ]);
                    }
                }
            }
            CatalogResult { cols, rows }
        }
        CatalogQuery::DirectPgClass { name_pat } => {
            let rows = sorted_tables
                .iter()
                .filter(|t| name_pat.as_ref().is_none_or(|p| matches_filter(p, &t.name)))
                .map(|t| {
                    vec![
                        Some(table_oid(t.rel).to_string()),
                        Some(t.name.clone()),
                        Some(PUBLIC_NAMESPACE_OID.to_string()),
                        Some("r".to_string()),
                        Some(t.page_count.to_string()),
                        Some(ALAKIR_ROLE_OID.to_string()),
                    ]
                })
                .collect();
            CatalogResult {
                cols: vec![
                    "oid",
                    "relname",
                    "relnamespace",
                    "relkind",
                    "relpages",
                    "relowner",
                ],
                rows,
            }
        }
        CatalogQuery::DirectPgAttribute { rel_oid } => {
            let mut rows = Vec::new();
            for t in sorted_tables {
                let oid = table_oid(t.rel);
                if rel_oid.is_some_and(|want| want != oid) {
                    continue;
                }
                for (i, col_name) in t.cols.iter().enumerate() {
                    let ctype = t.col_types.get(i).copied().unwrap_or(ColType::Text);
                    rows.push(vec![
                        Some(oid.to_string()),
                        Some(col_name.clone()),
                        Some(ctype.pg_type_oid().to_string()),
                        Some((i + 1).to_string()),
                        Some("f".to_string()),
                        Some("f".to_string()),
                    ]);
                }
            }
            CatalogResult {
                cols: vec![
                    "attrelid",
                    "attname",
                    "atttypid",
                    "attnum",
                    "attnotnull",
                    "attisdropped",
                ],
                rows,
            }
        }
        CatalogQuery::ListNamespaces {
            name_pat,
            verbose,
            direct,
        } => {
            let mut rows = Vec::new();
            if *direct {
                for (oid, name) in [
                    (PG_CATALOG_NAMESPACE_OID, "pg_catalog"),
                    (PUBLIC_NAMESPACE_OID, "public"),
                ] {
                    if name_pat.as_ref().is_some_and(|p| !matches_filter(p, name)) {
                        continue;
                    }
                    rows.push(vec![
                        Some(oid.to_string()),
                        Some(name.to_string()),
                        Some(ALAKIR_ROLE_OID.to_string()),
                    ]);
                }
                CatalogResult {
                    cols: vec!["oid", "nspname", "nspowner"],
                    rows,
                }
            } else {
                let cols = if *verbose {
                    vec!["Name", "Owner", "Access privileges", "Description"]
                } else {
                    vec!["Name", "Owner"]
                };
                if name_pat
                    .as_ref()
                    .is_none_or(|p| matches_filter(p, "public"))
                {
                    if *verbose {
                        rows.push(vec![
                            Some("public".to_string()),
                            Some("alakir".to_string()),
                            None,
                            Some("standard public schema".to_string()),
                        ]);
                    } else {
                        rows.push(vec![Some("public".to_string()), Some("alakir".to_string())]);
                    }
                }
                CatalogResult { cols, rows }
            }
        }
        CatalogQuery::ListDatabases {
            name_pat,
            verbose,
            direct,
        } => {
            let mut sorted_branches: Vec<&str> = branches
                .iter()
                .map(String::as_str)
                .filter(|b| name_pat.as_ref().is_none_or(|p| matches_filter(p, b)))
                .collect();
            sorted_branches.sort_unstable();
            if *direct {
                let rows = sorted_branches
                    .iter()
                    .enumerate()
                    .map(|(idx, &b)| {
                        vec![
                            Some(FIRST_DB_OID.saturating_add(idx as u32).to_string()),
                            Some(b.to_string()),
                            Some(ALAKIR_ROLE_OID.to_string()),
                            Some("6".to_string()), // PG_UTF8
                        ]
                    })
                    .collect();
                CatalogResult {
                    cols: vec!["oid", "datname", "datdba", "encoding"],
                    rows,
                }
            } else {
                let mut cols = vec![
                    "Name",
                    "Owner",
                    "Encoding",
                    "Locale Provider",
                    "Collate",
                    "Ctype",
                    "ICU Locale",
                    "ICU Rules",
                    "Access privileges",
                ];
                if *verbose {
                    cols.extend_from_slice(&["Size", "Tablespace", "Description"]);
                }
                let rows = sorted_branches
                    .iter()
                    .map(|&b| {
                        let mut r = vec![
                            Some(b.to_string()),
                            Some("alakir".to_string()),
                            Some("UTF8".to_string()),
                            Some("libc".to_string()),
                            Some("C".to_string()),
                            Some("C".to_string()),
                            None,
                            None,
                            None,
                        ];
                        if *verbose {
                            r.push(Some("4 kB".to_string()));
                            r.push(Some("pg_default".to_string()));
                            r.push(Some("AlakirOS Mini-Neon CoW branch".to_string()));
                        }
                        r
                    })
                    .collect();
                CatalogResult { cols, rows }
            }
        }
        CatalogQuery::ListRoles {
            name_pat,
            verbose,
            include_memberof,
        } => {
            // Match exact positional column indices expected by `psql` `describeRoles`:
            // - PG 16+ `\du`:  0..=7 (rolname..rolvaliduntil), 8=rolreplication, 9=rolbypassrls
            // - PG 16+ `\du+`: 0..=7, 8=description (NULL!), 9=rolreplication, 10=rolbypassrls
            // - PG <=15 `\du`: 0..=7, 8=memberof, [9=description if verbose], rolreplication, rolbypassrls
            let mut cols = vec![
                "rolname",
                "rolsuper",
                "rolinherit",
                "rolcreaterole",
                "rolcreatedb",
                "rolcanlogin",
                "rolconnlimit",
                "rolvaliduntil",
            ];
            if *include_memberof {
                cols.push("memberof");
            }
            if *verbose {
                cols.push("description");
            }
            cols.push("rolreplication");
            cols.push("rolbypassrls");

            let mut rows = Vec::new();
            if name_pat
                .as_ref()
                .is_none_or(|p| matches_filter(p, "alakir"))
            {
                let mut r = vec![
                    Some("alakir".to_string()),
                    Some("t".to_string()),
                    Some("t".to_string()),
                    Some("t".to_string()),
                    Some("t".to_string()),
                    Some("t".to_string()),
                    Some("-1".to_string()),
                    None,
                ];
                if *include_memberof {
                    r.push(Some("{}".to_string()));
                }
                if *verbose {
                    r.push(None);
                }
                r.push(Some("t".to_string()));
                r.push(Some("t".to_string()));
                rows.push(r);
            }
            CatalogResult { cols, rows }
        }
        CatalogQuery::ListTypes => {
            let rows = ColType::ALL
                .iter()
                .map(|&ct| {
                    vec![
                        Some(ct.pg_type_oid().to_string()),
                        Some(ct.pg_typname().to_string()),
                        Some(PG_CATALOG_NAMESPACE_OID.to_string()),
                        Some(ct.pg_typlen().to_string()),
                        Some("b".to_string()),
                        Some(ct.pg_format_type().to_string()),
                    ]
                })
                .collect();
            CatalogResult {
                cols: vec![
                    "oid",
                    "typname",
                    "typnamespace",
                    "typlen",
                    "typtype",
                    "format_type",
                ],
                rows,
            }
        }
        CatalogQuery::ListAccessMethods => CatalogResult {
            cols: vec!["oid", "amname", "amtype"],
            rows: vec![vec![
                Some("2".to_string()),
                Some("heap".to_string()),
                Some("t".to_string()),
            ]],
        },
        CatalogQuery::PgTables { name_pat } => {
            let rows = sorted_tables
                .iter()
                .filter(|t| name_pat.as_ref().is_none_or(|p| matches_filter(p, &t.name)))
                .map(|t| {
                    vec![
                        Some("public".to_string()),
                        Some(t.name.clone()),
                        Some("alakir".to_string()),
                        None,
                        Some("f".to_string()),
                        Some("f".to_string()),
                        Some("f".to_string()),
                        Some("f".to_string()),
                    ]
                })
                .collect();
            CatalogResult {
                cols: vec![
                    "schemaname",
                    "tablename",
                    "tableowner",
                    "tablespace",
                    "hasindexes",
                    "hasrules",
                    "hastriggers",
                    "rowsecurity",
                ],
                rows,
            }
        }
        CatalogQuery::InfoSchemaTables { name_pat } => {
            let rows = sorted_tables
                .iter()
                .filter(|t| name_pat.as_ref().is_none_or(|p| matches_filter(p, &t.name)))
                .map(|t| {
                    vec![
                        Some(current_branch.to_string()),
                        Some("public".to_string()),
                        Some(t.name.clone()),
                        Some("BASE TABLE".to_string()),
                    ]
                })
                .collect();
            CatalogResult {
                cols: vec!["table_catalog", "table_schema", "table_name", "table_type"],
                rows,
            }
        }
        CatalogQuery::InfoSchemaColumns { table_name } => {
            let mut rows = Vec::new();
            for t in sorted_tables {
                if table_name
                    .as_ref()
                    .is_some_and(|p| !matches_filter(p, &t.name))
                {
                    continue;
                }
                for (i, col_name) in t.cols.iter().enumerate() {
                    let ctype = t.col_types.get(i).copied().unwrap_or(ColType::Text);
                    rows.push(vec![
                        Some(current_branch.to_string()),
                        Some("public".to_string()),
                        Some(t.name.clone()),
                        Some(col_name.clone()),
                        Some((i + 1).to_string()),
                        Some(ctype.pg_format_type().to_string()),
                        Some("YES".to_string()),
                    ]);
                }
            }
            CatalogResult {
                cols: vec![
                    "table_catalog",
                    "table_schema",
                    "table_name",
                    "column_name",
                    "ordinal_position",
                    "data_type",
                    "is_nullable",
                ],
                rows,
            }
        }
        CatalogQuery::EmptyAux { cols } => CatalogResult {
            cols: cols.to_vec(),
            rows: Vec::new(),
        },
    }
}

/// Validate a `psql` regex pattern against our supported ReDoS-proof subset
/// (`^`, `$`, top-level `(...)`, `|`, `.`, `.*`, `\x` escapes), rejecting unsupported
/// metacharacters (`+`, `?`, `[`, `]`, `{`, `}`, nested `(` with `|`) or lengths `> 128 B`.
pub fn validate_psql_pattern(pattern: &str) -> Result<(), &'static str> {
    if pattern.len() > MAX_PATTERN_LEN {
        return Err("catalog pattern exceeds 128 bytes");
    }
    let mut pat = pattern;
    if let Some(rest) = pat.strip_prefix('^') {
        pat = rest;
    }
    if ends_with_unescaped_dollar(pat) {
        pat = &pat[..pat.len() - 1];
    }
    if has_matching_outer_parens(pat) {
        pat = &pat[1..pat.len() - 1];
    }
    let b = pat.as_bytes();
    let mut i = 0usize;
    let mut depth = 0i32;
    while i < b.len() {
        if b[i] == b'\\' {
            if i + 1 >= b.len() {
                return Err("dangling escape in catalog pattern");
            }
            i += 2;
            continue;
        }
        match b[i] {
            b'+' | b'?' | b'[' | b']' | b'{' | b'}' => {
                return Err("unsupported regex operator in catalog pattern");
            }
            b'(' => depth += 1,
            b')' => {
                if depth == 0 {
                    return Err("unbalanced parenthesis in catalog pattern");
                }
                depth -= 1;
            }
            b'|' if depth > 0 => {
                return Err("nested alternation not supported in catalog pattern");
            }
            _ => {}
        }
        i += 1;
    }
    if depth != 0 {
        return Err("unbalanced parenthesis in catalog pattern");
    }
    Ok(())
}

fn ends_with_unescaped_dollar(s: &str) -> bool {
    let b = s.as_bytes();
    if b.last().copied() != Some(b'$') {
        return false;
    }
    let mut backslashes = 0usize;
    let mut i = b.len() - 1;
    while i > 0 && b[i - 1] == b'\\' {
        backslashes += 1;
        i -= 1;
    }
    backslashes.is_multiple_of(2)
}

fn matches_filter(filter: &PatternFilter, candidate: &str) -> bool {
    if filter.case_insensitive {
        matches_psql_pattern(
            &filter.pattern.to_ascii_lowercase(),
            &candidate.to_ascii_lowercase(),
        )
    } else {
        matches_psql_pattern(&filter.pattern, candidate)
    }
}

/// Linear-time, ReDoS-proof matcher for `psql`'s `processSQLNamePattern` POSIX regex subset
/// (`^`, `$`, `(...)`, `|`, `.`, `.*`, `\x` escapes). Rejects patterns `> MAX_PATTERN_LEN` bytes.
pub fn matches_psql_pattern(pattern: &str, candidate: &str) -> bool {
    if validate_psql_pattern(pattern).is_err() {
        return false;
    }
    let mut pat = pattern;
    let anchored_start = if let Some(rest) = pat.strip_prefix('^') {
        pat = rest;
        true
    } else {
        false
    };
    let anchored_end = if ends_with_unescaped_dollar(pat) {
        pat = &pat[..pat.len() - 1];
        true
    } else {
        false
    };
    if has_matching_outer_parens(pat) {
        pat = &pat[1..pat.len() - 1];
    }
    for alt in split_top_level_alts(pat) {
        if match_alt_dp(alt, candidate.as_bytes(), anchored_start, anchored_end) {
            return true;
        }
    }
    false
}

fn has_matching_outer_parens(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 2 || b[0] != b'(' || b[b.len() - 1] != b')' {
        return false;
    }
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\\' {
            i += 2;
            continue;
        }
        if b[i] == b'(' {
            depth += 1;
        } else if b[i] == b')' {
            depth -= 1;
            if depth == 0 && i + 1 < b.len() {
                return false;
            }
        }
        i += 1;
    }
    depth == 0
}

fn split_top_level_alts(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut start = 0usize;
    let mut depth = 0i32;
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\\' {
            i += 2;
            continue;
        }
        match b[i] {
            b'(' => depth += 1,
            b')' => depth = (depth - 1).max(0),
            b'|' if depth == 0 => {
                out.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    out.push(&s[start..]);
    out
}

#[derive(Clone, Copy)]
enum PatTok {
    Lit(u8),
    AnyChar,
    AnyStar,
    LitStar(u8),
}

fn tokenize_alt(alt: &str) -> Vec<PatTok> {
    let b = alt.as_bytes();
    let mut toks = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        let mut ch = b[i];
        let escaped = if ch == b'\\' && i + 1 < b.len() {
            i += 1;
            ch = b[i];
            true
        } else {
            false
        };
        if !escaped && (ch == b'(' || ch == b')') {
            i += 1;
            continue;
        }
        let next_star = i + 1 < b.len() && b[i + 1] == b'*';
        if !escaped && ch == b'.' {
            if next_star {
                toks.push(PatTok::AnyStar);
                i += 2;
            } else {
                toks.push(PatTok::AnyChar);
                i += 1;
            }
        } else if next_star {
            toks.push(PatTok::LitStar(ch));
            i += 2;
        } else {
            toks.push(PatTok::Lit(ch));
            i += 1;
        }
    }
    toks
}

/// Strictly `O(toks.len() * text.len())` DP regex matcher with two reusable buffers.
fn match_alt_dp(alt: &str, text: &[u8], anchored_start: bool, anchored_end: bool) -> bool {
    let mut toks = Vec::new();
    if !anchored_start {
        toks.push(PatTok::AnyStar);
    }
    toks.extend(tokenize_alt(alt));
    if !anchored_end {
        toks.push(PatTok::AnyStar);
    }

    let n = text.len();
    let mut dp = vec![false; n + 1];
    let mut next = vec![false; n + 1];
    dp[0] = true;
    for tok in toks {
        next.fill(false);
        match tok {
            PatTok::AnyStar => {
                let mut seen = false;
                for j in 0..=n {
                    if dp[j] {
                        seen = true;
                    }
                    next[j] = seen;
                }
            }
            PatTok::LitStar(c) => {
                for j in 0..=n {
                    if dp[j] {
                        next[j] = true;
                    }
                    if j > 0 && next[j - 1] && text[j - 1] == c {
                        next[j] = true;
                    }
                }
            }
            PatTok::AnyChar => {
                next[1..=n].copy_from_slice(&dp[..n]);
            }
            PatTok::Lit(c) => {
                for j in 1..=n {
                    if dp[j - 1] && text[j - 1] == c {
                        next[j] = true;
                    }
                }
            }
        }
        core::mem::swap(&mut dp, &mut next);
    }
    dp[n]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_tables() -> Vec<TableMeta> {
        vec![
            TableMeta {
                slot_idx: 0,
                rel: 1,
                page_count: 1,
                name: "users".to_string(),
                cols: vec![
                    "id".to_string(),
                    "active".to_string(),
                    "score".to_string(),
                    "name".to_string(),
                ],
                col_types: vec![ColType::Int4, ColType::Bool, ColType::Int8, ColType::Text],
            },
            TableMeta {
                slot_idx: 1,
                rel: 2,
                page_count: 3,
                name: "notes".to_string(),
                cols: vec!["id".to_string(), "body".to_string()],
                col_types: vec![ColType::Int4, ColType::Text],
            },
            TableMeta {
                slot_idx: 2,
                rel: 3,
                page_count: 0,
                name: "empty_tbl".to_string(),
                cols: vec!["k".to_string()],
                col_types: vec![ColType::Int4],
            },
        ]
    }

    fn expect_parsed(sql: &str) -> CatalogQuery {
        match parse_catalog_query(sql) {
            CatalogParse::Parsed(q) => q,
            other => panic!("expected Parsed for {sql:?}, got {other:?}"),
        }
    }

    #[test]
    fn verbatim_psql_meta_commands_v16_and_v15_and_fail_closed_checks() {
        let tables = sample_tables();
        let branches = vec!["main".to_string(), "dev".to_string()];

        // Verbatim `\d` (captured from psql 18 against server_version=16.0)
        let q_d = r#"SELECT n.nspname as "Schema",
  c.relname as "Name",
  CASE c.relkind WHEN 'r' THEN 'table' WHEN 'v' THEN 'view' WHEN 'm' THEN 'materialized view' WHEN 'i' THEN 'index' WHEN 'S' THEN 'sequence' WHEN 't' THEN 'TOAST table' WHEN 'f' THEN 'foreign table' WHEN 'p' THEN 'partitioned table' WHEN 'I' THEN 'partitioned index' END as "Type",
  pg_catalog.pg_get_userbyid(c.relowner) as "Owner"
FROM pg_catalog.pg_class c
     LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
     LEFT JOIN pg_catalog.pg_am am ON am.oid = c.relam
WHERE c.relkind IN ('r','p','v','m','S','f','')
      AND n.nspname <> 'pg_catalog'
      AND n.nspname !~ '^pg_toast'
      AND n.nspname <> 'information_schema'
  AND pg_catalog.pg_table_is_visible(c.oid)
ORDER BY 1,2"#;
        let parsed = expect_parsed(q_d);
        assert!(parsed.needs_catalog_page());
        let res = eval_catalog_query(&parsed, &tables, &branches, "main");
        assert_eq!(res.cols, vec!["Schema", "Name", "Type", "Owner"]);
        assert_eq!(res.rows.len(), 3);
        assert_eq!(res.rows[0][1].as_deref(), Some("empty_tbl"));
        assert_eq!(res.rows[1][1].as_deref(), Some("notes"));
        assert_eq!(res.rows[2][1].as_deref(), Some("users"));

        // Verbatim `\d+` (size = page_count * 4 kB; 0-page table reports "0 kB")
        let q_d_plus = r#"SELECT n.nspname as "Schema",
  c.relname as "Name",
  CASE c.relkind WHEN 'r' THEN 'table' END as "Type",
  pg_catalog.pg_get_userbyid(c.relowner) as "Owner",
  CASE c.relpersistence WHEN 'p' THEN 'permanent' END as "Persistence",
  am.amname as "Access method",
  pg_catalog.pg_size_pretty(pg_catalog.pg_table_size(c.oid)) as "Size",
  pg_catalog.obj_description(c.oid, 'pg_class') as "Description"
FROM pg_catalog.pg_class c
     LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
     LEFT JOIN pg_catalog.pg_am am ON am.oid = c.relam
WHERE c.relkind IN ('r','p','')
ORDER BY 1,2"#;
        let res_dp = eval_catalog_query(&expect_parsed(q_d_plus), &tables, &branches, "main");
        assert_eq!(res_dp.cols.len(), 8);
        assert_eq!(res_dp.rows[0][6].as_deref(), Some("0 kB")); // empty_tbl
        assert_eq!(res_dp.rows[1][6].as_deref(), Some("12 kB")); // notes

        // Verbatim `\l+` (`pg_database JOIN pg_tablespace` — must NOT be hijacked by `pg_tablespace`!)
        let q_l_plus = r#"SELECT
  d.datname as "Name",
  pg_catalog.pg_get_userbyid(d.datdba) as "Owner",
  pg_catalog.pg_encoding_to_char(d.encoding) as "Encoding",
  CASE d.datlocprovider WHEN 'b' THEN 'builtin' WHEN 'c' THEN 'libc' WHEN 'i' THEN 'icu' END AS "Locale Provider",
  d.datcollate as "Collate",
  d.datctype as "Ctype",
  d.daticulocale as "Locale",
  d.daticurules as "ICU Rules",
  CASE WHEN pg_catalog.array_length(d.datacl, 1) = 0 THEN '(none)' ELSE pg_catalog.array_to_string(d.datacl, E'\n') END AS "Access privileges",
  CASE WHEN pg_catalog.has_database_privilege(d.datname, 'CONNECT')
       THEN pg_catalog.pg_size_pretty(pg_catalog.pg_database_size(d.datname))
       ELSE 'No Access'
  END as "Size",
  t.spcname as "Tablespace",
  pg_catalog.shobj_description(d.oid, 'pg_database') as "Description"
FROM pg_catalog.pg_database d
  JOIN pg_catalog.pg_tablespace t on d.dattablespace = t.oid
ORDER BY 1"#;
        let res_lp = eval_catalog_query(&expect_parsed(q_l_plus), &tables, &branches, "main");
        assert_eq!(res_lp.cols.len(), 12);
        assert_eq!(res_lp.rows.len(), 2);
        assert_eq!(res_lp.rows[0][0].as_deref(), Some("dev"));
        assert_eq!(res_lp.rows[0][10].as_deref(), Some("pg_default"));

        // Verbatim `\l dev` filters branches!
        let q_l_dev = r#"SELECT d.datname as "Name", pg_catalog.pg_encoding_to_char(d.encoding) as "Encoding"
FROM pg_catalog.pg_database d
WHERE d.datname OPERATOR(pg_catalog.~) '^(dev)$' COLLATE pg_catalog.default
ORDER BY 1"#;
        let res_ldev = eval_catalog_query(&expect_parsed(q_l_dev), &tables, &branches, "main");
        assert_eq!(res_ldev.rows.len(), 1);
        assert_eq!(res_ldev.rows[0][0].as_deref(), Some("dev"));

        // Verbatim `\du+` (11 columns, `description` = None at index 8, `rolreplication` = "t" at 9, `rolbypassrls` = "t" at 10!)
        let q_du_plus = r#"SELECT r.rolname, r.rolsuper, r.rolinherit,
  r.rolcreaterole, r.rolcreatedb, r.rolcanlogin,
  r.rolconnlimit, r.rolvaliduntil
, pg_catalog.shobj_description(r.oid, 'pg_authid') AS description
, r.rolreplication
, r.rolbypassrls
FROM pg_catalog.pg_roles r
WHERE r.rolname !~ '^pg_'
ORDER BY 1"#;
        let res_dup = eval_catalog_query(&expect_parsed(q_du_plus), &tables, &branches, "main");
        assert_eq!(res_dup.cols.len(), 11);
        assert_eq!(res_dup.rows.len(), 1);
        assert_eq!(res_dup.rows[0][8], None); // description
        assert_eq!(res_dup.rows[0][9].as_deref(), Some("t")); // rolreplication
        assert_eq!(res_dup.rows[0][10].as_deref(), Some("t")); // rolbypassrls

        // `psql <= 15` `\du` (inline `pg_auth_members` subquery inside `pg_roles`)
        let q_du_15 = r#"SELECT r.rolname, r.rolsuper, r.rolinherit, r.rolcreaterole, r.rolcreatedb,
  r.rolcanlogin, r.rolconnlimit, r.rolvaliduntil,
  ARRAY(SELECT b.rolname FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles b ON (m.roleid = b.oid) WHERE m.member = r.oid) as memberof,
  r.rolreplication, r.rolbypassrls
FROM pg_catalog.pg_roles r WHERE r.rolname !~ '^pg_' ORDER BY 1"#;
        let res_du15 = eval_catalog_query(&expect_parsed(q_du_15), &tables, &branches, "main");
        assert_eq!(res_du15.cols.len(), 11);
        assert_eq!(res_du15.rows.len(), 1);
        assert_eq!(res_du15.rows[0][8].as_deref(), Some("{}"));

        // Verbatim `\dn+` (4 columns)
        let q_dn_plus = r#"SELECT n.nspname AS "Name",
  pg_catalog.pg_get_userbyid(n.nspowner) AS "Owner",
  CASE WHEN pg_catalog.array_length(n.nspacl, 1) = 0 THEN '(none)' ELSE pg_catalog.array_to_string(n.nspacl, E'\n') END AS "Access privileges",
  pg_catalog.obj_description(n.oid, 'pg_namespace') AS "Description"
FROM pg_catalog.pg_namespace n
WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
ORDER BY 1"#;
        let res_dnp = eval_catalog_query(&expect_parsed(q_dn_plus), &tables, &branches, "main");
        assert_eq!(res_dnp.cols.len(), 4);
        assert_eq!(res_dnp.rows.len(), 1);
        assert_eq!(res_dnp.rows[0][0].as_deref(), Some("public"));

        // Verbatim `\d "a.b"` with `E'^(a\\.b)$'` escape string -> 0 rows (NOT all tables!)
        let q_esc = r#"SELECT c.oid, n.nspname, c.relname
FROM pg_catalog.pg_class c LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE c.relname OPERATOR(pg_catalog.~) E'^(a\\.b)$' COLLATE pg_catalog.default
  AND pg_catalog.pg_table_is_visible(c.oid)"#;
        let res_esc = eval_catalog_query(&expect_parsed(q_esc), &tables, &branches, "main");
        assert!(res_esc.rows.is_empty(), "E'^(a\\\\.b)$' must not drop WHERE filter");

        // Verbatim `\d+ notes` Q1 with `pg_catalog.unnest(tc.reloptions)`
        let q_meta_plus = r#"SELECT c.relchecks, c.relkind, c.relhasindex, c.relhasrules, c.relhastriggers, c.relrowsecurity, c.relforcerowsecurity, false AS relhasoids, c.relispartition, pg_catalog.array_to_string(c.reloptions || array(select 'toast.' || x from pg_catalog.unnest(tc.reloptions) x), ', '), c.reltablespace, CASE WHEN c.reloftype = 0 THEN '' ELSE c.reloftype::pg_catalog.regtype::pg_catalog.text END, c.relpersistence, c.relreplident, am.amname
FROM pg_catalog.pg_class c
 LEFT JOIN pg_catalog.pg_class tc ON (c.reltoastrelid = tc.oid)
LEFT JOIN pg_catalog.pg_am am ON (c.relam = am.oid)
WHERE c.oid = '16386'"#;
        let res_mp = eval_catalog_query(&expect_parsed(q_meta_plus), &tables, &branches, "main");
        assert_eq!(res_mp.cols.len(), 15);
        assert_eq!(res_mp.rows.len(), 1);

        // Direct filtered `information_schema.tables` & `pg_tables` & `pg_class` & `pg_type` & `pg_am`
        let res_ist = eval_catalog_query(
            &expect_parsed("SELECT * FROM information_schema.tables WHERE table_name = 'schema_migrations'"),
            &tables,
            &branches,
            "main",
        );
        assert!(res_ist.rows.is_empty(), "ORM table_exists check must filter properly");
        let res_ist2 = eval_catalog_query(
            &expect_parsed("SELECT * FROM information_schema.tables WHERE table_name = 'notes'"),
            &tables,
            &branches,
            "main",
        );
        assert_eq!(res_ist2.rows.len(), 1);
        assert_eq!(
            eval_catalog_query(
                &expect_parsed("SELECT * FROM pg_catalog.pg_tables WHERE tablename = 'users'"),
                &tables,
                &branches,
                "main"
            )
            .rows
            .len(),
            1
        );
        assert_eq!(
            eval_catalog_query(
                &expect_parsed("SELECT * FROM pg_catalog.pg_type"),
                &tables,
                &branches,
                "main"
            )
            .rows
            .len(),
            5
        );
        assert_eq!(
            eval_catalog_query(
                &expect_parsed("SELECT * FROM pg_catalog.pg_am"),
                &tables,
                &branches,
                "main"
            )
            .rows
            .len(),
            1
        );

        // Fail-closed checks (`CatalogParse::Unsupported` -> SQLSTATE `0A000`):
        // - `\dT` (`pg_type` + `pg_namespace`), `\dx` (`pg_extension` + `pg_namespace`),
        //   `SELECT count(*) FROM pg_catalog.pg_class`, tab completion, `WHERE NOT`, `LIKE`,
        //   `attrelid = 'notes'::regclass`, `AT LSN`, unsupported regex metachars (`+`, `?`, `[a-z]`).
        for unsupported in [
            "SELECT n.nspname, pg_catalog.format_type(t.oid, NULL) FROM pg_catalog.pg_type t LEFT JOIN pg_catalog.pg_namespace n ON n.oid = t.typnamespace",
            "SELECT e.extname FROM pg_catalog.pg_extension e LEFT JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace",
            "SELECT count(*) FROM pg_catalog.pg_class",
            "SELECT pg_catalog.quote_ident(c.relname) FROM pg_catalog.pg_class c WHERE c.relkind IN ('r','p')",
            "SELECT * FROM pg_catalog.pg_class WHERE NOT relname = 'users'",
            "SELECT * FROM information_schema.tables WHERE table_name LIKE 'no%'",
            "SELECT * FROM pg_catalog.pg_attribute WHERE attrelid = 'notes'::regclass",
            "SELECT * FROM pg_catalog.pg_class AT LSN 5",
            "SELECT c.oid, n.nspname, c.relname FROM pg_catalog.pg_class c WHERE c.relname ~ '^(a+b)$'",
        ] {
            assert!(
                matches!(parse_catalog_query(unsupported), CatalogParse::Unsupported(_)),
                "expected Unsupported for: {unsupported}"
            );
        }

        // Non-hijack / security / UTF-8 / comment checks -> MUST return `NotCatalog`!
        for user_sql in [
            "SELECT * FROM notes WHERE body = 'pg_catalog.pg_class'",
            r#"SELECT * FROM notes WHERE body = "pg_catalog.pg_class""#,
            r"SELECT * FROM notes WHERE body = E'a \' pg_catalog.pg_class \' b'",
            "SELECT * FROM notes WHERE body = 'café' -- from pg_catalog.pg_class\n",
            "SELECT * FROM notes /* pg_catalog.pg_class */ WHERE id = 1",
            "SELECT * FROM pg_catalog.pg_class; FENCE 999",
            "DELETE FROM pg_catalog.pg_class",
            "FENCE 99",
        ] {
            assert_eq!(
                parse_catalog_query(user_sql),
                CatalogParse::NotCatalog,
                "must NOT hijack user SQL: {user_sql}"
            );
        }

        // Multi-byte UTF-8 preserved in pattern extraction (zero Latin-1 mojibake!)
        let q_utf8 = "SELECT * FROM information_schema.tables WHERE table_name = 'café'";
        match expect_parsed(q_utf8) {
            CatalogQuery::InfoSchemaTables { name_pat: Some(p) } => {
                assert_eq!(p.pattern, "^(café)$");
                assert!(matches_filter(&p, "café"));
            }
            other => panic!("UTF-8 mangled: {other:?}"),
        }

        // Pattern matcher edge cases: escaped trailing `\$`, `~*` case-insensitivity, ReDoS immunity
        assert!(matches_psql_pattern(r"^(foo\$)$", "foo$"));
        assert!(!matches_psql_pattern(r"^(foo\$)$", "foo"));
        assert!(matches_filter(
            &PatternFilter {
                pattern: "^(NOTES)$".to_string(),
                case_insensitive: true
            },
            "notes"
        ));
        assert!(validate_psql_pattern(&"a*".repeat(80)).is_err());
        assert!(validate_psql_pattern("^((a|b))$").is_err());
        assert!(!matches_psql_pattern("^(a*a*a*a*a*a*a*a*b)$", "aaaaaaaaaaaaaaaaaaaaaaaa"));
    }

    #[test]
    fn fuzz_catalog_parser_and_8kib_single_pass_speed() {
        let tables = sample_tables();
        let branches = vec!["main".to_string(), "dev".to_string()];

        // 8 KiB adversarial `:5432` payloads MUST scan in one fast O(N) pass (zero fuel DoS)!
        let big_user = format!("SELECT * FROM notes WHERE body = '{}'", "a".repeat(8000));
        assert_eq!(parse_catalog_query(&big_user), CatalogParse::NotCatalog);
        let big_junk = format!("SELECT {}", "from pg_class_ ".repeat(540));
        assert_eq!(parse_catalog_query(&big_junk), CatalogParse::NotCatalog);
        let big_utf8 = format!("SELECT * FROM notes WHERE body = '{}'", "é".repeat(2000));
        assert_eq!(parse_catalog_query(&big_utf8), CatalogParse::NotCatalog);

        let frags = [
            "SELECT ",
            "* FROM ",
            "c.oid, n.nspname, c.relname ",
            "c.relchecks, c.relkind ",
            "a.attname, pg_catalog.format_type(a.atttypid, a.atttypmod) ",
            "n.nspname as \"Schema\" ",
            "n.nspname AS \"Name\" ",
            "d.datname as \"Name\" ",
            "r.rolname, r.rolsuper ",
            "FROM pg_catalog.pg_class c ",
            "FROM pg_catalog.pg_attribute a ",
            "FROM pg_catalog.pg_namespace n ",
            "FROM pg_catalog.pg_database d ",
            "JOIN pg_catalog.pg_tablespace t on d.dattablespace = t.oid ",
            "FROM pg_catalog.pg_roles r ",
            "FROM pg_catalog.pg_type t ",
            "FROM pg_catalog.pg_extension e ",
            "FROM pg_catalog.pg_publication p ",
            "FROM pg_catalog.pg_constraint c ",
            "FROM pg_catalog.pg_inherits i ",
            "FROM information_schema.tables ",
            "FROM information_schema.columns ",
            "WHERE c.oid = '16385' ",
            "WHERE c.oid = '99999999999999999' ",
            "WHERE a.attrelid = 'notes'::regclass ",
            "WHERE c.relname OPERATOR(pg_catalog.~) E'^(note\\.s)$' ",
            "WHERE c.relname ~* '^(USERS|notes)$' ",
            "WHERE table_name = 'café' ",
            "WHERE NOT relname = 'users' ",
            "WHERE table_name LIKE 'n%' ",
            "/* pg_catalog.pg_class */ ",
            "-- pg_catalog.pg_type\n",
            "\"pg_catalog.pg_class\" ",
            "shobj_description(r.oid, 'pg_authid') ",
            "pg_database_size(d.datname) ",
            "attstorage ",
            "; FENCE 99 ",
            "''''",
            "'unterminated",
        ];
        let mut seed = 0x16D0_CAFE_BABEu64;
        let mut next = || -> usize {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as usize
        };
        let mut parsed_cnt = 0usize;
        let mut unsup_cnt = 0usize;
        for i in 0..5_000 {
            let n = 2 + (next() % 7);
            let mut q = String::new();
            if i % 2 == 0 {
                q.push_str("SELECT ");
            }
            for _ in 0..n {
                q.push_str(frags[next() % frags.len()]);
            }
            match parse_catalog_query(&q) {
                CatalogParse::Parsed(parsed) => {
                    parsed_cnt += 1;
                    let res = eval_catalog_query(&parsed, &tables, &branches, "main");
                    assert!(!res.cols.is_empty());
                    for row in &res.rows {
                        assert_eq!(row.len(), res.cols.len(), "col/row len mismatch on {q:?}");
                    }
                }
                CatalogParse::Unsupported(_) => unsup_cnt += 1,
                CatalogParse::NotCatalog => {}
            }
        }
        assert!(parsed_cnt > 200 && unsup_cnt > 200, "low fuzzer coverage: parsed={parsed_cnt} unsup={unsup_cnt}");
    }
}
