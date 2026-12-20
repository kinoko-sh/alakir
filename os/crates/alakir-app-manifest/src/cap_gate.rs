//! Single sealed capability authorization chokepoint (`CapGate`) for all user compute objects
//! (`Worker`, `Do`, `Workflow`).
//!
//! Security architecture:
//! - `AuthorizedCap<'a>` is an affine (non-`Clone`) proof token with a **private** inner payload:
//!   the ONLY way to construct one is via `CapGate::authorize(&caller, raw_cmd)`.
//! - Every backend dispatcher in `alakir-wasm-worker` consumes **only `AuthorizedCap<'a>`**,
//!   making capability-check bypasses a compile-time error.
//! - Strictly **fail-closed**: empty capability lists, empty sub-fields (`ops == 0`, `methods == []`,
//!   `paths == []`, `prefixes == []`, `keys == []`, `branches == []`, `columns == Some([])`,
//!   `event_types == Some([])`, zero limits), unknown tags/op bits, multi-statement SQL smuggling,
//!   multi-table/subquery SQL, SQL column allowlist violations, table/verb spoofing, wildcard-host
//!   secret injection, and missing principal bindings (`$self`/`$auth.sub`) ALWAYS return
//!   `Err(CapReject::*)`.

use alloc::string::String;
use alloc::vec::Vec;

use alakir_os_abi::{
    CAP_CAS_READ, CAP_CAS_WRITE, CAP_DB_RO, CAP_DB_RW, CAP_DO_CALL, CAP_DO_CAST,
    CAP_STREAM_PRODUCE, CAS_OP_ALL_MASK, CAS_OP_DELETE, CAS_OP_READ, DB_OP_ALL_MASK, DB_OP_BRANCH,
    DB_OP_DDL, DB_OP_DELETE, DB_OP_INSERT, DB_OP_SELECT, DB_OP_TIME_TRAVEL, DB_OP_UPDATE,
    DO_MODE_ALL_MASK, DO_MODE_CAST, DO_MODE_RO, DO_MODE_RW, DO_REQ_FLAG_CREATE,
    EGRESS_METHOD_ALL_MASK, EGRESS_METHOD_DELETE, EGRESS_METHOD_GET, EGRESS_METHOD_HEAD,
    EGRESS_METHOD_PATCH, EGRESS_METHOD_POST, EGRESS_METHOD_PUT, LEASE_OP_ACQUIRE,
    LEASE_OP_ALL_MASK, OS_DEFAULT_CAS_MAX_OBJECT_BYTES, OS_DEFAULT_DB_MAX_ROWS,
    OS_DEFAULT_DO_MAX_PAYLOAD_BYTES, OS_DEFAULT_EGRESS_MAX_BYTES, OS_DEFAULT_LEASE_MAX_TTL_MS,
    OS_DEFAULT_STREAM_MAX_EVENT_BYTES, SECRET_OP_READ, STREAM_OP_PRODUCE, TAG_CMD_CALL_DO,
    TAG_CMD_CAS_OP, TAG_CMD_CAST_DO, TAG_CMD_LEASE_OP, TAG_CMD_QUERY_DB, TAG_CMD_READ_SECRET,
    TAG_CMD_STREAM_APPEND, TAG_CMD_USER_EGRESS, branch_pattern_matches, cas_key_matches,
    do_key_matches, egress_host_matches, egress_path_matches, is_valid_app_name, is_valid_cas_key,
    is_valid_egress_request_path, is_valid_event_type, is_valid_hostname,
    is_valid_inject_header_name, is_valid_lease_key, is_valid_method_name, is_valid_secret_name,
    is_valid_sql_ident, lease_key_matches,
};

use crate::{
    ObjectCaps, ObjectCapsV1, ObjectCapsV2, ObjectKind, PrincipalBind, SecretHeaderInjection,
};

/// Verified caller identity & execution context supplied by the runtime (`alakir-wasm-worker`).
#[derive(Clone, Copy, Debug)]
pub struct CallerContext<'a> {
    pub app_name: &'a str,
    pub object_name: &'a str,
    pub object_kind: ObjectKind,
    pub caps: &'a ObjectCaps,
    /// Active DO/Workflow instance key (used to bind `$self` rules; MUST be `None` for stateless Workers).
    pub instance_key: Option<&'a str>,
    /// Cryptographically verified caller subject (used to bind `$auth.sub` rules; `None` if unauthenticated).
    pub auth_sub: Option<&'a str>,
    /// Number of DO calls already authorized in the current request for the target DO object
    /// (checked against `rule.max_calls_per_req`).
    pub do_calls_used: u16,
}

/// Unvalidated user-capability command emitted by a Wasm actor's `alakir_step`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawUserCap<'a> {
    pub tag: u8,
    pub io_id: u64,
    pub op: u8,
    pub target: &'a [u8],
    pub payload: &'a [u8],
}

/// Reason `CapGate::authorize` rejected a command (all variants map fail-closed to `CMD_ERR_CAP_DENIED`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapReject {
    UnknownTag,
    InvalidOp,
    MalformedRequest,
    Denied,
    LimitExceeded,
}

/// Sealed affine proof token produced ONLY by `CapGate::authorize`.
///
/// Intentionally NOT `Clone` and has private inner fields so any crate outside `cap_gate` cannot
/// forge or duplicate an `AuthorizedCap`, making capability-check bypasses a compile-time error.
#[derive(Debug, PartialEq, Eq)]
pub struct AuthorizedCap<'a> {
    io_id: u64,
    kind: AuthorizedCapKind<'a>,
}

impl<'a> AuthorizedCap<'a> {
    #[inline]
    pub const fn io_id(&self) -> u64 {
        self.io_id
    }

    #[inline]
    pub const fn kind(&self) -> &AuthorizedCapKind<'a> {
        &self.kind
    }
}

/// Enforced row-level principal scope attached to an authorized DB query.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnforcedRowScope<'a> {
    pub column: &'a str,
    pub principal: &'a str,
}

/// Validated, app-scoped, capability-authorized command ready for backend dispatch.
#[derive(Debug, PartialEq, Eq)]
pub enum AuthorizedCapKind<'a> {
    QueryDb {
        app: &'a str,
        db: &'a str,
        branch: &'a str,
        table: Option<&'a str>,
        op: u8,
        sql: &'a [u8],
        allowed_columns: Option<&'a [String]>,
        max_rows: u32,
        row_scope: Option<EnforcedRowScope<'a>>,
    },
    CallDo {
        app: &'a str,
        target_object: &'a str,
        method: &'a str,
        key: &'a str,
        mode: u8,
        allow_create: bool,
        payload: &'a [u8],
    },
    UserEgress {
        app: &'a str,
        host: &'a str,
        method: u8,
        path: &'a str,
        body: &'a [u8],
        inject_secret: Option<&'a SecretHeaderInjection>,
        max_resp_bytes: u32,
    },
    ReadSecret {
        app: &'a str,
        secret: &'a str,
    },
    CasOp {
        app: &'a str,
        op: u8,
        key: &'a str,
        immutable: bool,
        max_object_bytes: u32,
        payload: &'a [u8],
    },
    StreamAppend {
        app: &'a str,
        stream: &'a str,
        event_type: Option<&'a str>,
        payload: &'a [u8],
    },
    LeaseOp {
        app: &'a str,
        op: u8,
        key: &'a str,
        ttl_ms: u32,
    },
}

/// Single worker/DO/workflow capability authorization chokepoint.
pub struct CapGate;

impl CapGate {
    /// Validate, scope, and authorize `cmd` for `caller`. Fail-closed on every error path.
    pub fn authorize<'a>(
        caller: &CallerContext<'a>,
        cmd: RawUserCap<'a>,
    ) -> Result<AuthorizedCap<'a>, CapReject> {
        if !is_valid_app_name(caller.app_name.as_bytes())
            || !is_valid_app_name(caller.object_name.as_bytes())
        {
            return Err(CapReject::Denied);
        }
        // Fail closed if a stateless Worker ever carries an `instance_key` (prevents `$self` spoofing).
        if caller.object_kind == ObjectKind::Worker && caller.instance_key.is_some() {
            return Err(CapReject::Denied);
        }
        let kind = match caller.caps {
            ObjectCaps::V1(v1) => authorize_v1(caller, v1, cmd)?,
            ObjectCaps::V2(v2) => authorize_v2(caller, v2, cmd)?,
        };
        Ok(AuthorizedCap {
            io_id: cmd.io_id,
            kind,
        })
    }
}

/// Extract the target DO object name from a v1 (`<do_obj>`) or v2 (`<do_obj>/<method>@<key>`)
/// `TAG_CMD_CALL_DO`/`TAG_CMD_CAST_DO` target slice so runtimes can track per-target fanout counts.
pub fn extract_do_target_obj(raw: &[u8]) -> Option<&str> {
    let s = core::str::from_utf8(raw).ok()?;
    let head = match s.split_once('/') {
        Some((obj, _)) => obj,
        None => s,
    };
    is_valid_app_name(head.as_bytes()).then_some(head)
}

fn authorize_v1<'a>(
    caller: &CallerContext<'a>,
    caps: &'a ObjectCapsV1,
    cmd: RawUserCap<'a>,
) -> Result<AuthorizedCapKind<'a>, CapReject> {
    match cmd.tag {
        TAG_CMD_CALL_DO => {
            if cmd.op != CAP_DO_CALL {
                return Err(CapReject::InvalidOp);
            }
            let target = core::str::from_utf8(cmd.target).map_err(|_| CapReject::MalformedRequest)?;
            if !is_valid_app_name(target.as_bytes()) {
                return Err(CapReject::MalformedRequest);
            }
            if !caps
                .dos
                .iter()
                .any(|d| d.target == target && (d.ops & CAP_DO_CALL) != 0)
            {
                return Err(CapReject::Denied);
            }
            Ok(AuthorizedCapKind::CallDo {
                app: caller.app_name,
                target_object: target,
                method: "default",
                key: "default",
                mode: DO_MODE_RW,
                allow_create: true,
                payload: cmd.payload,
            })
        }
        TAG_CMD_CAST_DO => {
            if cmd.op != CAP_DO_CAST {
                return Err(CapReject::InvalidOp);
            }
            let target = core::str::from_utf8(cmd.target).map_err(|_| CapReject::MalformedRequest)?;
            if !is_valid_app_name(target.as_bytes()) {
                return Err(CapReject::MalformedRequest);
            }
            if !caps
                .dos
                .iter()
                .any(|d| d.target == target && (d.ops & CAP_DO_CAST) != 0)
            {
                return Err(CapReject::Denied);
            }
            Ok(AuthorizedCapKind::CallDo {
                app: caller.app_name,
                target_object: target,
                method: "default",
                key: "default",
                mode: DO_MODE_CAST,
                allow_create: true,
                payload: cmd.payload,
            })
        }
        TAG_CMD_QUERY_DB => {
            let valid_op = cmd.op == CAP_DB_RO || cmd.op == (CAP_DB_RO | CAP_DB_RW);
            if !valid_op {
                return Err(CapReject::InvalidOp);
            }
            let db = core::str::from_utf8(cmd.target).map_err(|_| CapReject::MalformedRequest)?;
            if !is_valid_app_name(db.as_bytes()) {
                return Err(CapReject::MalformedRequest);
            }
            if !caps
                .dbs
                .iter()
                .any(|d| d.target == db && (d.ops & cmd.op) == cmd.op)
            {
                return Err(CapReject::Denied);
            }
            // Inspect SQL on v1 too: blocks multi-statement smuggling, comments, `pg_*` functions,
            // and write/DDL statements submitted under `CAP_DB_RO`.
            let insp = inspect_sql(cmd.payload, true)?;
            if cmd.op == CAP_DB_RO && (insp.required_op & !DB_OP_SELECT) != 0 {
                return Err(CapReject::Denied);
            }
            if cmd.op == (CAP_DB_RO | CAP_DB_RW)
                && (insp.required_op
                    & !(DB_OP_SELECT | DB_OP_INSERT | DB_OP_UPDATE | DB_OP_DELETE | DB_OP_DDL))
                    != 0
            {
                return Err(CapReject::Denied);
            }
            Ok(AuthorizedCapKind::QueryDb {
                app: caller.app_name,
                db,
                branch: "main",
                table: insp.table,
                op: insp.required_op,
                sql: cmd.payload,
                allowed_columns: None,
                max_rows: OS_DEFAULT_DB_MAX_ROWS,
                row_scope: None,
            })
        }
        TAG_CMD_STREAM_APPEND => {
            if cmd.op != CAP_STREAM_PRODUCE {
                return Err(CapReject::InvalidOp);
            }
            let stream = core::str::from_utf8(cmd.target).map_err(|_| CapReject::MalformedRequest)?;
            if !is_valid_app_name(stream.as_bytes()) {
                return Err(CapReject::MalformedRequest);
            }
            if !caps
                .streams
                .iter()
                .any(|s| s.target == stream && (s.ops & CAP_STREAM_PRODUCE) != 0)
            {
                return Err(CapReject::Denied);
            }
            Ok(AuthorizedCapKind::StreamAppend {
                app: caller.app_name,
                stream,
                event_type: None,
                payload: cmd.payload,
            })
        }
        TAG_CMD_CAS_OP => {
            let valid_mask = CAP_CAS_READ | CAP_CAS_WRITE;
            if cmd.op.count_ones() != 1 || (cmd.op & !valid_mask) != 0 {
                return Err(CapReject::InvalidOp);
            }
            if cmd.op == CAP_CAS_READ && !cmd.payload.is_empty() {
                return Err(CapReject::MalformedRequest);
            }
            if (caps.cas_ops & cmd.op) != cmd.op {
                return Err(CapReject::Denied);
            }
            let key = core::str::from_utf8(cmd.target).map_err(|_| CapReject::MalformedRequest)?;
            if !is_valid_cas_key(key.as_bytes()) {
                return Err(CapReject::MalformedRequest);
            }
            Ok(AuthorizedCapKind::CasOp {
                app: caller.app_name,
                op: cmd.op,
                key,
                immutable: false,
                max_object_bytes: OS_DEFAULT_CAS_MAX_OBJECT_BYTES,
                payload: cmd.payload,
            })
        }
        TAG_CMD_LEASE_OP => {
            if cmd.op.count_ones() != 1 || (cmd.op & !LEASE_OP_ALL_MASK) != 0 {
                return Err(CapReject::InvalidOp);
            }
            if !is_valid_lease_key(cmd.target) {
                return Err(CapReject::MalformedRequest);
            }
            if !caps
                .leases
                .iter()
                .any(|pat| lease_key_matches(pat.as_bytes(), cmd.target))
            {
                return Err(CapReject::Denied);
            }
            let key = core::str::from_utf8(cmd.target).map_err(|_| CapReject::MalformedRequest)?;
            Ok(AuthorizedCapKind::LeaseOp {
                app: caller.app_name,
                op: cmd.op,
                key,
                ttl_ms: OS_DEFAULT_LEASE_MAX_TTL_MS,
            })
        }
        TAG_CMD_USER_EGRESS => {
            if cmd.op.count_ones() != 1 || (cmd.op & !EGRESS_METHOD_ALL_MASK) != 0 {
                return Err(CapReject::InvalidOp);
            }
            if !is_valid_hostname(cmd.target) {
                return Err(CapReject::MalformedRequest);
            }
            if !caps
                .egress
                .iter()
                .any(|pat| egress_host_matches(pat.as_bytes(), cmd.target))
            {
                return Err(CapReject::Denied);
            }
            let host = core::str::from_utf8(cmd.target).map_err(|_| CapReject::MalformedRequest)?;
            // Legacy v1 payload `"GET /v1"` (verb MUST match `cmd.op`) or `"/v1\0<body>"`.
            let (path, body) = parse_v1_egress_payload(cmd.op, cmd.payload)?;
            if matches!(cmd.op, EGRESS_METHOD_GET | EGRESS_METHOD_HEAD) && !body.is_empty() {
                return Err(CapReject::MalformedRequest);
            }
            Ok(AuthorizedCapKind::UserEgress {
                app: caller.app_name,
                host,
                method: cmd.op,
                path,
                body,
                inject_secret: None,
                max_resp_bytes: OS_DEFAULT_EGRESS_MAX_BYTES,
            })
        }
        TAG_CMD_READ_SECRET => {
            if cmd.op != SECRET_OP_READ {
                return Err(CapReject::InvalidOp);
            }
            if !cmd.payload.is_empty() {
                return Err(CapReject::MalformedRequest);
            }
            if !is_valid_secret_name(cmd.target) {
                return Err(CapReject::MalformedRequest);
            }
            let secret = core::str::from_utf8(cmd.target).map_err(|_| CapReject::MalformedRequest)?;
            if !caps.secrets.iter().any(|s| s == secret) {
                return Err(CapReject::Denied);
            }
            Ok(AuthorizedCapKind::ReadSecret {
                app: caller.app_name,
                secret,
            })
        }
        _ => Err(CapReject::UnknownTag),
    }
}

fn parse_v1_egress_payload(method_op: u8, payload: &[u8]) -> Result<(&str, &[u8]), CapReject> {
    let expected_verb = egress_method_str(method_op).ok_or(CapReject::InvalidOp)?;
    if let Some(nul) = payload.iter().position(|&b| b == 0) {
        let path = core::str::from_utf8(&payload[..nul]).map_err(|_| CapReject::MalformedRequest)?;
        if !is_valid_egress_request_path(path.as_bytes()) {
            return Err(CapReject::MalformedRequest);
        }
        return Ok((path, &payload[nul + 1..]));
    }
    let text = core::str::from_utf8(payload).map_err(|_| CapReject::MalformedRequest)?;
    if let Some((verb, rest)) = text.split_once(' ') {
        if verb != expected_verb {
            return Err(CapReject::Denied);
        }
        let path = rest.trim();
        if is_valid_egress_request_path(path.as_bytes()) {
            return Ok((path, b""));
        }
        return Err(CapReject::MalformedRequest);
    }
    if is_valid_egress_request_path(text.as_bytes()) {
        return Ok((text, b""));
    }
    Err(CapReject::MalformedRequest)
}

fn authorize_v2<'a>(
    caller: &CallerContext<'a>,
    caps: &'a ObjectCapsV2,
    cmd: RawUserCap<'a>,
) -> Result<AuthorizedCapKind<'a>, CapReject> {
    match cmd.tag {
        TAG_CMD_QUERY_DB => authorize_v2_db(caller, caps, cmd),
        TAG_CMD_CALL_DO | TAG_CMD_CAST_DO => authorize_v2_do(caller, caps, cmd),
        TAG_CMD_USER_EGRESS => authorize_v2_egress(caller, caps, cmd),
        TAG_CMD_READ_SECRET => authorize_v2_secret(caller, caps, cmd),
        TAG_CMD_CAS_OP => authorize_v2_cas(caller, caps, cmd),
        TAG_CMD_STREAM_APPEND => authorize_v2_stream(caller, caps, cmd),
        TAG_CMD_LEASE_OP => authorize_v2_lease(caller, caps, cmd),
        _ => Err(CapReject::UnknownTag),
    }
}

/// Parse `<db>/<branch...>/<table>` (supporting hierarchical branches like `pr/42`) or
/// `<db>/<table>` (default branch `"main"`).
fn parse_db_target(raw: &[u8]) -> Result<(&str, &str, &str), CapReject> {
    let s = core::str::from_utf8(raw).map_err(|_| CapReject::MalformedRequest)?;
    let (db, rem) = s.split_once('/').ok_or(CapReject::MalformedRequest)?;
    let (branch, table) = match rem.rsplit_once('/') {
        Some((br, tbl)) => (br, tbl),
        None => ("main", rem),
    };
    if !is_valid_app_name(db.as_bytes())
        || !is_valid_lease_key(branch.as_bytes())
        || branch.len() > 32
        || !is_valid_sql_ident(table.as_bytes())
    {
        return Err(CapReject::MalformedRequest);
    }
    Ok((db, branch, table))
}

struct ParsedDbMeta<'a> {
    cols: Option<Vec<&'a str>>,
    max_rows: Option<u32>,
    sql: &'a [u8],
}

/// Parse optional `cols=c1,c2;rows=100\0<sql>` structured header or plain `<sql>`.
/// Rejects empty headers, empty `;` parts, and duplicate `cols=`/`rows=` keys.
fn parse_db_payload(payload: &[u8]) -> Result<ParsedDbMeta<'_>, CapReject> {
    let Some(nul) = payload.iter().position(|&b| b == 0) else {
        return Ok(ParsedDbMeta {
            cols: None,
            max_rows: None,
            sql: payload,
        });
    };
    let hdr = core::str::from_utf8(&payload[..nul]).map_err(|_| CapReject::MalformedRequest)?;
    if hdr.is_empty() {
        return Err(CapReject::MalformedRequest);
    }
    let sql = &payload[nul + 1..];
    let mut cols: Option<Vec<&str>> = None;
    let mut max_rows: Option<u32> = None;
    for part in hdr.split(';') {
        if part.is_empty() {
            return Err(CapReject::MalformedRequest);
        }
        let (k, v) = part.split_once('=').ok_or(CapReject::MalformedRequest)?;
        match k {
            "cols" => {
                if cols.is_some() {
                    return Err(CapReject::MalformedRequest);
                }
                if v.is_empty() {
                    cols = Some(Vec::new());
                } else {
                    let mut list = Vec::new();
                    for c in v.split(',') {
                        if !is_valid_sql_ident(c.as_bytes()) {
                            return Err(CapReject::MalformedRequest);
                        }
                        list.push(c);
                    }
                    cols = Some(list);
                }
            }
            "rows" => {
                if max_rows.is_some() {
                    return Err(CapReject::MalformedRequest);
                }
                let n = v.parse::<u32>().map_err(|_| CapReject::MalformedRequest)?;
                if n == 0 {
                    return Err(CapReject::MalformedRequest);
                }
                max_rows = Some(n);
            }
            _ => return Err(CapReject::MalformedRequest),
        }
    }
    Ok(ParsedDbMeta {
        cols,
        max_rows,
        sql,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SqlTok<'a> {
    Word(&'a str),
    Number(&'a str),
    StrLit,
    Param,
    LParen,
    RParen,
    Comma,
    Dot,
    Star,
    Op,
}

struct SqlInspection<'a> {
    required_op: u8,
    table: Option<&'a str>,
    target_branch: Option<&'a str>,
    uses_wildcard_or_unscoped_cols: bool,
    referenced_columns: Vec<&'a str>,
}

/// Strict single-pass quote-aware SQL lexer.
///
/// Fails closed on:
/// - Non-UTF-8 or control bytes (including embedded NUL `0x00`)
/// - Comments (`--`, `/*`, `*/`)
/// - Embedded `;` outside single-quoted literals (multi-statement smuggling)
/// - Escape/typed string prefixes (`E'...'`, `e'...'`, `U&'...'`, `B'...'`, `X'...'`, `N'...'`)
/// - Backslash `\` anywhere (inside OR outside single quotes)
/// - Dollar-quoting (`$$`, `$tag$`, `$1$`)
/// - Double-quoted identifiers (`"..."`) or backticks (`` `...` ``)
fn tokenize_sql(s: &str) -> Result<Vec<SqlTok<'_>>, CapReject> {
    let bytes = s.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            b' ' | b'\t' | b'\n' | b'\r' => {
                i += 1;
            }
            0x00..=0x08 | 0x0B | 0x0C | 0x0E..=0x1F | 0x7F => {
                return Err(CapReject::MalformedRequest);
            }
            b';' => return Err(CapReject::Denied),
            b'\'' => {
                // Block `E'...'`, `e'...'`, `U&'...'`, `B'...'`, `X'...'`, `N'...'` escape/typed literals.
                if i > 0
                    && (bytes[i - 1].is_ascii_alphanumeric()
                        || bytes[i - 1] == b'_'
                        || bytes[i - 1] == b'&')
                {
                    return Err(CapReject::MalformedRequest);
                }
                i += 1;
                let mut closed = false;
                while i < bytes.len() {
                    let sb = bytes[i];
                    if sb == b'\\' || matches!(sb, 0x00..=0x08 | 0x0B | 0x0C | 0x0E..=0x1F | 0x7F) {
                        return Err(CapReject::MalformedRequest);
                    }
                    if sb == b'\'' {
                        if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                            i += 2;
                            continue;
                        }
                        i += 1;
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if !closed {
                    return Err(CapReject::MalformedRequest);
                }
                toks.push(SqlTok::StrLit);
            }
            b'"' | b'`' | b'\\' => return Err(CapReject::MalformedRequest),
            b'$' => {
                // Allow only bare positional bind params `$1`..`$99`; reject ALL dollar-quoting (`$$`, `$tag$`, `$1$`).
                let start = i + 1;
                let mut j = start;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                if j == start
                    || j - start > 3
                    || (j < bytes.len()
                        && (bytes[j] == b'$'
                            || bytes[j].is_ascii_alphabetic()
                            || bytes[j] == b'_'))
                {
                    return Err(CapReject::MalformedRequest);
                }
                i = j;
                toks.push(SqlTok::Param);
            }
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'-' => {
                return Err(CapReject::MalformedRequest);
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                return Err(CapReject::MalformedRequest);
            }
            b'*' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                return Err(CapReject::MalformedRequest);
            }
            b'(' => {
                toks.push(SqlTok::LParen);
                i += 1;
            }
            b')' => {
                toks.push(SqlTok::RParen);
                i += 1;
            }
            b',' => {
                toks.push(SqlTok::Comma);
                i += 1;
            }
            b'.' => {
                toks.push(SqlTok::Dot);
                i += 1;
            }
            b'*' => {
                toks.push(SqlTok::Star);
                i += 1;
            }
            b'=' | b'+' | b'-' | b'/' | b'%' => {
                toks.push(SqlTok::Op);
                i += 1;
            }
            b'!' | b'<' | b'>' => {
                if i + 1 < bytes.len() && matches!(bytes[i + 1], b'=' | b'>') {
                    i += 2;
                } else if b == b'!' {
                    return Err(CapReject::MalformedRequest);
                } else {
                    i += 1;
                }
                toks.push(SqlTok::Op);
            }
            b'0'..=b'9' => {
                let start = i;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                if i < bytes.len()
                    && bytes[i] == b'.'
                    && i + 1 < bytes.len()
                    && bytes[i + 1].is_ascii_digit()
                {
                    i += 1;
                    while i < bytes.len() && bytes[i].is_ascii_digit() {
                        i += 1;
                    }
                }
                if i < bytes.len() && (bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
                    return Err(CapReject::MalformedRequest);
                }
                toks.push(SqlTok::Number(&s[start..i]));
            }
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                toks.push(SqlTok::Word(&s[start..i]));
            }
            _ => return Err(CapReject::MalformedRequest),
        }
    }
    Ok(toks)
}

fn is_valid_sql_word_ident(w: &str) -> bool {
    let b = w.as_bytes();
    if b.is_empty() || b.len() > 63 || !b[0].is_ascii_alphabetic() {
        return false;
    }
    if b.len() >= 3 && b[..3].eq_ignore_ascii_case(b"pg_") {
        return false;
    }
    b[1..]
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// Parse `<tbl>` or `public.<tbl>` (rejects `FROM(tbl)`, other schemas, `pg_*`, `_sys`).
fn parse_table_ref<'a>(toks: &[SqlTok<'a>], pos: usize) -> Result<(&'a str, usize), CapReject> {
    let Some(SqlTok::Word(first)) = toks.get(pos).copied() else {
        return Err(CapReject::MalformedRequest);
    };
    if matches!(toks.get(pos + 1), Some(SqlTok::Dot)) {
        if !first.eq_ignore_ascii_case("public") {
            return Err(CapReject::Denied);
        }
        let Some(SqlTok::Word(tbl)) = toks.get(pos + 2).copied() else {
            return Err(CapReject::MalformedRequest);
        };
        if !is_valid_sql_word_ident(tbl) {
            return Err(CapReject::Denied);
        }
        Ok((tbl, pos + 3))
    } else {
        if !is_valid_sql_word_ident(first) {
            return Err(CapReject::Denied);
        }
        Ok((first, pos + 1))
    }
}

fn is_forbidden_sql_keyword(w: &str) -> bool {
    w.eq_ignore_ascii_case("WITH")
        || w.eq_ignore_ascii_case("JOIN")
        || w.eq_ignore_ascii_case("UNION")
        || w.eq_ignore_ascii_case("INTERSECT")
        || w.eq_ignore_ascii_case("EXCEPT")
        || w.eq_ignore_ascii_case("USING")
        || w.eq_ignore_ascii_case("ONLY")
        || w.eq_ignore_ascii_case("LATERAL")
        || w.eq_ignore_ascii_case("NATURAL")
        || w.eq_ignore_ascii_case("CROSS")
        || w.eq_ignore_ascii_case("INNER")
        || w.eq_ignore_ascii_case("LEFT")
        || w.eq_ignore_ascii_case("RIGHT")
        || w.eq_ignore_ascii_case("FULL")
        || w.eq_ignore_ascii_case("OUTER")
        || w.eq_ignore_ascii_case("MERGE")
        || w.eq_ignore_ascii_case("COPY")
        || w.eq_ignore_ascii_case("EXPLAIN")
        || w.eq_ignore_ascii_case("PREPARE")
        || w.eq_ignore_ascii_case("EXECUTE")
        || w.eq_ignore_ascii_case("CALL")
        || w.eq_ignore_ascii_case("GRANT")
        || w.eq_ignore_ascii_case("REVOKE")
        || w.eq_ignore_ascii_case("RESET")
        || w.eq_ignore_ascii_case("SHOW")
        || w.eq_ignore_ascii_case("FENCE")
        || w.eq_ignore_ascii_case("FLUSH")
        || w.eq_ignore_ascii_case("EVICT")
        || w.eq_ignore_ascii_case("VACUUM")
        || w.eq_ignore_ascii_case("ANALYZE")
        || w.eq_ignore_ascii_case("TRUNCATE")
        || w.eq_ignore_ascii_case("BEGIN")
        || w.eq_ignore_ascii_case("COMMIT")
        || w.eq_ignore_ascii_case("ROLLBACK")
        || w.eq_ignore_ascii_case("RETURNING")
}

fn is_sql_literal_keyword(w: &str) -> bool {
    w.eq_ignore_ascii_case("NULL")
        || w.eq_ignore_ascii_case("TRUE")
        || w.eq_ignore_ascii_case("FALSE")
        || w.eq_ignore_ascii_case("CURRENT_TIMESTAMP")
}

fn is_sql_type_keyword(w: &str) -> bool {
    w.eq_ignore_ascii_case("INT")
        || w.eq_ignore_ascii_case("INTEGER")
        || w.eq_ignore_ascii_case("BIGINT")
        || w.eq_ignore_ascii_case("TEXT")
        || w.eq_ignore_ascii_case("BOOLEAN")
        || w.eq_ignore_ascii_case("REAL")
        || w.eq_ignore_ascii_case("DOUBLE")
        || w.eq_ignore_ascii_case("PRECISION")
        || w.eq_ignore_ascii_case("NUMERIC")
        || w.eq_ignore_ascii_case("TIMESTAMP")
        || w.eq_ignore_ascii_case("VARCHAR")
        || w.eq_ignore_ascii_case("BLOB")
}

fn is_sql_expr_keyword(w: &str) -> bool {
    is_sql_literal_keyword(w)
        || w.eq_ignore_ascii_case("AND")
        || w.eq_ignore_ascii_case("OR")
        || w.eq_ignore_ascii_case("NOT")
        || w.eq_ignore_ascii_case("IS")
        || w.eq_ignore_ascii_case("IN")
        || w.eq_ignore_ascii_case("LIKE")
        || w.eq_ignore_ascii_case("ILIKE")
        || w.eq_ignore_ascii_case("BETWEEN")
        || w.eq_ignore_ascii_case("CASE")
        || w.eq_ignore_ascii_case("WHEN")
        || w.eq_ignore_ascii_case("THEN")
        || w.eq_ignore_ascii_case("ELSE")
        || w.eq_ignore_ascii_case("END")
        || w.eq_ignore_ascii_case("AS")
        || w.eq_ignore_ascii_case("ASC")
        || w.eq_ignore_ascii_case("DESC")
        || w.eq_ignore_ascii_case("NULLS")
        || w.eq_ignore_ascii_case("FIRST")
        || w.eq_ignore_ascii_case("LAST")
        || w.eq_ignore_ascii_case("DISTINCT")
        || w.eq_ignore_ascii_case("ALL")
        || w.eq_ignore_ascii_case("BY")
        || w.eq_ignore_ascii_case("ORDER")
        || w.eq_ignore_ascii_case("GROUP")
        || w.eq_ignore_ascii_case("HAVING")
        || w.eq_ignore_ascii_case("LIMIT")
        || w.eq_ignore_ascii_case("OFFSET")
        || w.eq_ignore_ascii_case("WHERE")
        || w.eq_ignore_ascii_case("SET")
        || w.eq_ignore_ascii_case("VALUES")
        || w.eq_ignore_ascii_case("DEFAULT")
        || w.eq_ignore_ascii_case("ON")
        || w.eq_ignore_ascii_case("CONFLICT")
        || w.eq_ignore_ascii_case("DO")
        || w.eq_ignore_ascii_case("NOTHING")
        || w.eq_ignore_ascii_case("UPDATE")
        || w.eq_ignore_ascii_case("EXCLUDED")
        || w.eq_ignore_ascii_case("AT")
        || w.eq_ignore_ascii_case("LSN")
        || w.eq_ignore_ascii_case("CAST")
}

fn is_safe_sql_function(w: &str) -> bool {
    w.eq_ignore_ascii_case("COUNT")
        || w.eq_ignore_ascii_case("SUM")
        || w.eq_ignore_ascii_case("AVG")
        || w.eq_ignore_ascii_case("MIN")
        || w.eq_ignore_ascii_case("MAX")
        || w.eq_ignore_ascii_case("COALESCE")
        || w.eq_ignore_ascii_case("NULLIF")
        || w.eq_ignore_ascii_case("LOWER")
        || w.eq_ignore_ascii_case("UPPER")
        || w.eq_ignore_ascii_case("LENGTH")
        || w.eq_ignore_ascii_case("ABS")
        || w.eq_ignore_ascii_case("ROUND")
        || w.eq_ignore_ascii_case("TRIM")
        || w.eq_ignore_ascii_case("SUBSTR")
        || w.eq_ignore_ascii_case("SUBSTRING")
}

/// Extract every column identifier referenced in a SQL expression slice (`SELECT` list, `WHERE`,
/// `SET`, `ORDER BY`, `GROUP BY`, `HAVING`, `VALUES`, `ON CONFLICT`), rejecting cross-table
/// qualifiers (`other.col`), arbitrary/privileged functions (`pg_read_file(...)`), and flagging
/// any `*` wildcard.
fn extract_expr_columns<'a>(
    toks: &[SqlTok<'a>],
    table_name: &str,
    cols_out: &mut Vec<&'a str>,
    uses_wildcard: &mut bool,
    allow_as_alias: bool,
) -> Result<(), CapReject> {
    let mut i = 0usize;
    let mut paren_depth: usize = 0;
    let mut cast_depths: Vec<usize> = Vec::new();
    while i < toks.len() {
        match toks[i] {
            SqlTok::LParen => {
                paren_depth = paren_depth.saturating_add(1);
                i += 1;
            }
            SqlTok::RParen => {
                if cast_depths.last().copied() == Some(paren_depth) {
                    cast_depths.pop();
                }
                paren_depth = paren_depth.saturating_sub(1);
                i += 1;
            }
            SqlTok::Star => {
                *uses_wildcard = true;
                i += 1;
            }
            SqlTok::Word(w) => {
                // Handle `CAST(<expr> AS <type>)`: skip SQL type keywords ONLY inside `CAST(...)`.
                if !cast_depths.is_empty() && w.eq_ignore_ascii_case("AS") {
                    match toks.get(i + 1) {
                        Some(SqlTok::Word(ty)) if is_sql_type_keyword(ty) => {
                            i += 2;
                            if ty.eq_ignore_ascii_case("DOUBLE")
                                && matches!(toks.get(i), Some(SqlTok::Word(p)) if p.eq_ignore_ascii_case("PRECISION"))
                            {
                                i += 1;
                            }
                            continue;
                        }
                        _ => return Err(CapReject::MalformedRequest),
                    }
                }
                // Handle `AS <alias>` in SELECT projections so aliases aren't treated as table columns.
                if allow_as_alias && paren_depth == 0 && w.eq_ignore_ascii_case("AS") {
                    if !matches!(toks.get(i + 1), Some(SqlTok::Word(_))) {
                        return Err(CapReject::MalformedRequest);
                    }
                    i += 2;
                    continue;
                }
                // Qualified column: `<table>.<col>` or `EXCLUDED.<col>` or `<table>.*`
                if matches!(toks.get(i + 1), Some(SqlTok::Dot)) {
                    if !w.eq_ignore_ascii_case(table_name) && !w.eq_ignore_ascii_case("EXCLUDED") {
                        return Err(CapReject::Denied);
                    }
                    match toks.get(i + 2) {
                        Some(SqlTok::Word(col)) => {
                            if !is_valid_sql_word_ident(col) {
                                return Err(CapReject::Denied);
                            }
                            cols_out.push(col);
                            i += 3;
                            continue;
                        }
                        Some(SqlTok::Star) => {
                            *uses_wildcard = true;
                            i += 3;
                            continue;
                        }
                        _ => return Err(CapReject::MalformedRequest),
                    }
                }
                // Function call: `<fn>(`
                if matches!(toks.get(i + 1), Some(SqlTok::LParen)) {
                    if w.eq_ignore_ascii_case("CAST") {
                        cast_depths.push(paren_depth.saturating_add(1));
                        i += 1;
                        continue;
                    }
                    if is_sql_expr_keyword(w) || is_safe_sql_function(w) {
                        i += 1;
                        continue;
                    }
                    return Err(CapReject::Denied);
                }
                // Detect unambiguous column positions where even keyword-named columns
                // (e.g., `text`, `timestamp`, `default`, `first`, `last`, `limit`, `offset`)
                // MUST be recorded and checked against `DbCapRule.columns`:
                // 1. LHS of a comparison/assignment (`SET default = 1`, `WHERE text = 'x'`)
                // 2. Standalone SELECT projection item (`SELECT id, default, limit FROM t`)
                // 3. Immediately after `ORDER BY` / `GROUP BY` (`ORDER BY default DESC`)
                let lhs_of_op = matches!(toks.get(i + 1), Some(SqlTok::Op));
                let standalone_select_col = allow_as_alias
                    && paren_depth == 0
                    && !is_sql_literal_keyword(w)
                    && !(w.eq_ignore_ascii_case("END")
                        && i > 0
                        && !matches!(toks[i - 1], SqlTok::Comma))
                    && (i == 0
                        || matches!(toks[i - 1], SqlTok::Comma)
                        || (i == 1
                            && matches!(
                                toks[0],
                                SqlTok::Word(p)
                                    if p.eq_ignore_ascii_case("DISTINCT")
                                        || p.eq_ignore_ascii_case("ALL")
                            )))
                    && matches!(
                        toks.get(i + 1),
                        None | Some(SqlTok::Comma)
                            | Some(SqlTok::Word("AS"))
                            | Some(SqlTok::Word("as"))
                            | Some(SqlTok::Word("As"))
                            | Some(SqlTok::Word("aS"))
                    );
                let after_by = i >= 1
                    && matches!(toks[i - 1], SqlTok::Word(p) if p.eq_ignore_ascii_case("BY"))
                    && !is_sql_literal_keyword(w);
                if lhs_of_op || standalone_select_col || after_by || !is_sql_expr_keyword(w) {
                    if !is_valid_sql_word_ident(w) {
                        return Err(CapReject::Denied);
                    }
                    cols_out.push(w);
                }
                i += 1;
            }
            SqlTok::Dot => {
                // Unexpected stray dot outside `<table>.<col>`.
                return Err(CapReject::MalformedRequest);
            }
            _ => {
                i += 1;
            }
        }
    }
    Ok(())
}

/// Strictly inspect single-statement SQL to verify verb, single table, time-travel (`AT LSN`),
/// target branch (`BRANCH <new_branch> [AT LSN <n>]`), and every referenced column.
fn inspect_sql(sql_bytes: &[u8], allow_v1_select_1: bool) -> Result<SqlInspection<'_>, CapReject> {
    let raw = core::str::from_utf8(sql_bytes).map_err(|_| CapReject::MalformedRequest)?;
    // Reject control bytes anywhere in the raw payload (including embedded NULs).
    if raw
        .bytes()
        .any(|b| matches!(b, 0x00..=0x08 | 0x0B | 0x0C | 0x0E..=0x1F | 0x7F))
    {
        return Err(CapReject::MalformedRequest);
    }
    let mut s = raw.trim();
    if let Some(stripped) = s.strip_suffix(';') {
        s = stripped.trim();
    }
    if s.is_empty() {
        return Err(CapReject::MalformedRequest);
    }

    // Special-case `BRANCH <new_branch> [AT LSN <num>]` because branch names may contain `-` or `/`.
    if s.len() >= 6
        && s.as_bytes()[..6].eq_ignore_ascii_case(b"BRANCH")
        && (s.len() == 6 || s.as_bytes()[6].is_ascii_whitespace())
    {
        // Reject any `;`, quotes, comments, or backslashes before splitting.
        if s.contains(';')
            || s.contains('\'')
            || s.contains('"')
            || s.contains('\\')
            || s.contains("--")
            || s.contains("/*")
            || s.contains('$')
        {
            return Err(CapReject::Denied);
        }
        let parts: Vec<&str> = s.split_whitespace().collect();
        let (target_branch, required_op) = match parts.as_slice() {
            [_, br] => (*br, DB_OP_BRANCH),
            [_, br, at, lsn, num]
                if at.eq_ignore_ascii_case("AT")
                    && lsn.eq_ignore_ascii_case("LSN")
                    && !num.is_empty()
                    && num.bytes().all(|b| b.is_ascii_digit()) =>
            {
                (*br, DB_OP_BRANCH | DB_OP_TIME_TRAVEL)
            }
            _ => return Err(CapReject::MalformedRequest),
        };
        if !is_valid_lease_key(target_branch.as_bytes()) || target_branch.len() > 32 {
            return Err(CapReject::MalformedRequest);
        }
        return Ok(SqlInspection {
            required_op,
            table: None,
            target_branch: Some(target_branch),
            uses_wildcard_or_unscoped_cols: true,
            referenced_columns: Vec::new(),
        });
    }

    let toks = tokenize_sql(s)?;
    let Some(SqlTok::Word(verb)) = toks.first().copied() else {
        return Err(CapReject::MalformedRequest);
    };

    // Global multi-table, subquery, and privileged-keyword gate (all tokens are outside quotes).
    let mut from_count = 0usize;
    let mut into_count = 0usize;
    for (idx, tok) in toks.iter().enumerate() {
        if let SqlTok::Word(w) = *tok {
            if is_forbidden_sql_keyword(w) {
                return Err(CapReject::Denied);
            }
            if idx > 0 && w.eq_ignore_ascii_case("SELECT") {
                return Err(CapReject::Denied);
            }
            if w.eq_ignore_ascii_case("FROM") {
                from_count += 1;
            }
            if w.eq_ignore_ascii_case("INTO") {
                into_count += 1;
            }
            if w.eq_ignore_ascii_case("SET") && idx == 0 {
                return Err(CapReject::Denied);
            }
        }
    }

    let mut referenced_columns = Vec::new();
    let mut uses_wildcard = false;

    if verb.eq_ignore_ascii_case("SELECT") {
        if into_count > 0 {
            return Err(CapReject::Denied);
        }
        // Legacy V1 healthcheck literal `SELECT 1` (never passes V2 since V2 requires `table: Some`).
        if allow_v1_select_1
            && toks.len() == 2
            && matches!(toks[1], SqlTok::Number("1"))
        {
            return Ok(SqlInspection {
                required_op: DB_OP_SELECT,
                table: None,
                target_branch: None,
                uses_wildcard_or_unscoped_cols: true,
                referenced_columns,
            });
        }
        if from_count != 1 {
            return Err(CapReject::Denied);
        }
        let from_idx = toks
            .iter()
            .position(|t| matches!(t, SqlTok::Word(w) if w.eq_ignore_ascii_case("FROM")))
            .ok_or(CapReject::Denied)?;
        if from_idx <= 1 {
            return Err(CapReject::MalformedRequest);
        }
        let (tbl, mut pos) = parse_table_ref(&toks, from_idx + 1)?;
        let mut required_op = DB_OP_SELECT;

        // Optional `AT LSN <number>` immediately after table name.
        if matches!(toks.get(pos), Some(SqlTok::Word(w)) if w.eq_ignore_ascii_case("AT")) {
            if !matches!(toks.get(pos + 1), Some(SqlTok::Word(w)) if w.eq_ignore_ascii_case("LSN"))
                || !matches!(toks.get(pos + 2), Some(SqlTok::Number(_)))
            {
                return Err(CapReject::MalformedRequest);
            }
            required_op |= DB_OP_TIME_TRAVEL;
            pos += 3;
        }
        // After `FROM <table> [AT LSN <n>]`, ONLY a recognized clause keyword (or EOF) may follow;
        // blocks comma-joins (`FROM a, b`), table aliases, and function-table syntax (`FROM t()`).
        if let Some(next_tok) = toks.get(pos) {
            let valid_clause = matches!(
                next_tok,
                SqlTok::Word(w)
                    if w.eq_ignore_ascii_case("WHERE")
                        || w.eq_ignore_ascii_case("ORDER")
                        || w.eq_ignore_ascii_case("GROUP")
                        || w.eq_ignore_ascii_case("HAVING")
                        || w.eq_ignore_ascii_case("LIMIT")
                        || w.eq_ignore_ascii_case("OFFSET")
            );
            if !valid_clause {
                return Err(CapReject::Denied);
            }
        }
        // Catch any `AT LSN` anywhere in tail tokens too (defense-in-depth).
        for win in toks[pos..].windows(2) {
            if matches!(win[0], SqlTok::Word(a) if a.eq_ignore_ascii_case("AT"))
                && matches!(win[1], SqlTok::Word(b) if b.eq_ignore_ascii_case("LSN"))
            {
                required_op |= DB_OP_TIME_TRAVEL;
            }
        }

        extract_expr_columns(
            &toks[1..from_idx],
            tbl,
            &mut referenced_columns,
            &mut uses_wildcard,
            true,
        )?;
        extract_expr_columns(
            &toks[pos..],
            tbl,
            &mut referenced_columns,
            &mut uses_wildcard,
            false,
        )?;

        Ok(SqlInspection {
            required_op,
            table: Some(tbl),
            target_branch: None,
            uses_wildcard_or_unscoped_cols: uses_wildcard,
            referenced_columns,
        })
    } else if verb.eq_ignore_ascii_case("INSERT") {
        if from_count > 0 || into_count != 1 {
            return Err(CapReject::Denied);
        }
        if !matches!(toks.get(1), Some(SqlTok::Word(w)) if w.eq_ignore_ascii_case("INTO")) {
            return Err(CapReject::MalformedRequest);
        }
        let (tbl, mut pos) = parse_table_ref(&toks, 2)?;
        if matches!(toks.get(pos), Some(SqlTok::LParen)) {
            pos += 1;
            loop {
                match toks.get(pos) {
                    Some(SqlTok::Word(col)) => {
                        if !is_valid_sql_word_ident(col) {
                            return Err(CapReject::Denied);
                        }
                        referenced_columns.push(col);
                        pos += 1;
                        match toks.get(pos) {
                            Some(SqlTok::Comma) => pos += 1,
                            Some(SqlTok::RParen) => {
                                pos += 1;
                                break;
                            }
                            _ => return Err(CapReject::MalformedRequest),
                        }
                    }
                    _ => return Err(CapReject::MalformedRequest),
                }
            }
        } else {
            // Positional `INSERT INTO tbl VALUES (...)` cannot be verified against a column allowlist
            // without the table catalog -> mark unscoped so `columns: Some(...)` fails closed.
            uses_wildcard = true;
        }
        if !matches!(toks.get(pos), Some(SqlTok::Word(w)) if w.eq_ignore_ascii_case("VALUES")) {
            return Err(CapReject::Denied);
        }
        extract_expr_columns(
            &toks[pos + 1..],
            tbl,
            &mut referenced_columns,
            &mut uses_wildcard,
            false,
        )?;
        Ok(SqlInspection {
            required_op: DB_OP_INSERT,
            table: Some(tbl),
            target_branch: None,
            uses_wildcard_or_unscoped_cols: uses_wildcard,
            referenced_columns,
        })
    } else if verb.eq_ignore_ascii_case("UPDATE") {
        if from_count > 0 || into_count > 0 {
            return Err(CapReject::Denied);
        }
        let (tbl, pos) = parse_table_ref(&toks, 1)?;
        if !matches!(toks.get(pos), Some(SqlTok::Word(w)) if w.eq_ignore_ascii_case("SET")) {
            return Err(CapReject::MalformedRequest);
        }
        extract_expr_columns(
            &toks[pos + 1..],
            tbl,
            &mut referenced_columns,
            &mut uses_wildcard,
            false,
        )?;
        Ok(SqlInspection {
            required_op: DB_OP_UPDATE,
            table: Some(tbl),
            target_branch: None,
            uses_wildcard_or_unscoped_cols: uses_wildcard,
            referenced_columns,
        })
    } else if verb.eq_ignore_ascii_case("DELETE") {
        if from_count != 1 || into_count > 0 {
            return Err(CapReject::Denied);
        }
        if !matches!(toks.get(1), Some(SqlTok::Word(w)) if w.eq_ignore_ascii_case("FROM")) {
            return Err(CapReject::MalformedRequest);
        }
        let (tbl, pos) = parse_table_ref(&toks, 2)?;
        if pos < toks.len()
            && !matches!(toks.get(pos), Some(SqlTok::Word(w)) if w.eq_ignore_ascii_case("WHERE"))
        {
            return Err(CapReject::Denied);
        }
        extract_expr_columns(
            &toks[pos..],
            tbl,
            &mut referenced_columns,
            &mut uses_wildcard,
            false,
        )?;
        Ok(SqlInspection {
            required_op: DB_OP_DELETE,
            table: Some(tbl),
            target_branch: None,
            uses_wildcard_or_unscoped_cols: uses_wildcard,
            referenced_columns,
        })
    } else if verb.eq_ignore_ascii_case("CREATE")
        || verb.eq_ignore_ascii_case("ALTER")
        || verb.eq_ignore_ascii_case("DROP")
    {
        if from_count > 0 || into_count > 0 {
            return Err(CapReject::Denied);
        }
        if !matches!(toks.get(1), Some(SqlTok::Word(w)) if w.eq_ignore_ascii_case("TABLE")) {
            return Err(CapReject::Denied);
        }
        let mut pos = 2usize;
        if verb.eq_ignore_ascii_case("CREATE")
            && matches!(toks.get(pos), Some(SqlTok::Word(w)) if w.eq_ignore_ascii_case("IF"))
        {
            if !matches!(toks.get(pos + 1), Some(SqlTok::Word(w)) if w.eq_ignore_ascii_case("NOT"))
                || !matches!(toks.get(pos + 2), Some(SqlTok::Word(w)) if w.eq_ignore_ascii_case("EXISTS"))
            {
                return Err(CapReject::MalformedRequest);
            }
            pos += 3;
        } else if verb.eq_ignore_ascii_case("DROP")
            && matches!(toks.get(pos), Some(SqlTok::Word(w)) if w.eq_ignore_ascii_case("IF"))
        {
            if !matches!(toks.get(pos + 1), Some(SqlTok::Word(w)) if w.eq_ignore_ascii_case("EXISTS"))
            {
                return Err(CapReject::MalformedRequest);
            }
            pos += 2;
        }
        let (tbl, after_tbl) = parse_table_ref(&toks, pos)?;
        if verb.eq_ignore_ascii_case("DROP") && after_tbl != toks.len() {
            // Reject `DROP TABLE a, b` or `DROP TABLE a CASCADE`.
            return Err(CapReject::Denied);
        }
        if verb.eq_ignore_ascii_case("CREATE")
            && !matches!(toks.get(after_tbl), Some(SqlTok::LParen))
        {
            // Reject `CREATE TABLE a AS SELECT ...` or `CREATE TABLE a LIKE other`.
            return Err(CapReject::Denied);
        }
        Ok(SqlInspection {
            required_op: DB_OP_DDL,
            table: Some(tbl),
            target_branch: None,
            uses_wildcard_or_unscoped_cols: true,
            referenced_columns,
        })
    } else {
        // Privileged or unknown commands always denied!
        Err(CapReject::Denied)
    }
}

fn authorize_v2_db<'a>(
    caller: &CallerContext<'a>,
    caps: &'a ObjectCapsV2,
    cmd: RawUserCap<'a>,
) -> Result<AuthorizedCapKind<'a>, CapReject> {
    if cmd.op == 0 || (cmd.op & !DB_OP_ALL_MASK) != 0 {
        return Err(CapReject::InvalidOp);
    }
    if caps.dbs.is_empty() {
        return Err(CapReject::Denied);
    }
    let (db, branch, table) = parse_db_target(cmd.target)?;
    let meta = parse_db_payload(cmd.payload)?;
    let insp = inspect_sql(meta.sql, false)?;

    // Caller's declared `op` MUST EXACTLY equal the SQL's required op mask (blocks SELECT op +
    // DELETE SQL AND blocks over-broad `DB_OP_SELECT | DB_OP_DELETE` flags on a SELECT).
    if cmd.op != insp.required_op {
        return Err(CapReject::Denied);
    }
    // For every non-BRANCH command, SQL MUST name a single table matching `table` (never skip on None!).
    if (insp.required_op & DB_OP_BRANCH) == 0 {
        let Some(stbl) = insp.table else {
            return Err(CapReject::Denied);
        };
        if !stbl.eq_ignore_ascii_case(table) {
            return Err(CapReject::Denied);
        }
    }

    let mut limit_exceeded = false;
    for rule in &caps.dbs {
        // Fail-closed runtime guards (even if a rule was constructed without `validate_manifest`):
        if rule.ops == 0 || rule.branches.is_empty() || rule.max_rows == 0 {
            continue;
        }
        if rule.db != db || rule.table != table {
            continue;
        }
        if !rule
            .branches
            .iter()
            .any(|b| branch_pattern_matches(b.as_bytes(), branch.as_bytes()))
        {
            continue;
        }
        if let Some(target_br) = insp.target_branch
            && !rule
                .branches
                .iter()
                .any(|b| branch_pattern_matches(b.as_bytes(), target_br.as_bytes()))
        {
            continue;
        }
        if (rule.ops & cmd.op) != cmd.op {
            continue;
        }
        // Column allowlist enforcement (verified against ACTUAL parsed SQL columns, NOT just `cols=`):
        // - `None` => all columns on `table` allowed.
        // - `Some([])` => ZERO columns allowed (fail closed!).
        // - `Some(allowed)` => rejects `*` / column-less INSERT / DDL / BRANCH, requires every
        //   referenced SQL column to be in `allowed` (and, if `cols=` header is supplied, requires
        //   it to be non-empty, subset of `allowed`, and cover every referenced SQL column).
        if let Some(allowed_cols) = &rule.columns {
            if allowed_cols.is_empty()
                || insp.uses_wildcard_or_unscoped_cols
                || insp.referenced_columns.is_empty()
            {
                continue;
            }
            if !insp
                .referenced_columns
                .iter()
                .all(|sc| allowed_cols.iter().any(|ac| ac.eq_ignore_ascii_case(sc)))
            {
                continue;
            }
            if let Some(req_cols) = &meta.cols
                && (req_cols.is_empty()
                    || !req_cols
                        .iter()
                        .all(|rc| allowed_cols.iter().any(|ac| ac == rc))
                    || !insp
                        .referenced_columns
                        .iter()
                        .all(|sc| req_cols.iter().any(|rc| rc.eq_ignore_ascii_case(sc))))
            {
                continue;
            }
        }
        // Row-scope principal binding (`$self` or `$auth.sub`) — fails closed if principal absent!
        let enforced_scope = match &rule.row_scope {
            None => None,
            Some(rs) => {
                if !is_valid_sql_ident(rs.column.as_bytes()) {
                    continue;
                }
                let principal = match rs.bind {
                    PrincipalBind::SelfKey => caller.instance_key,
                    PrincipalBind::AuthSub => caller.auth_sub,
                };
                let Some(p) = principal.filter(|s| !s.is_empty() && is_valid_lease_key(s.as_bytes()))
                else {
                    continue;
                };
                Some(EnforcedRowScope {
                    column: rs.column.as_str(),
                    principal: p,
                })
            }
        };
        let effective_max_rows = match meta.max_rows {
            Some(req_rows) if req_rows > rule.max_rows => {
                limit_exceeded = true;
                continue;
            }
            Some(req_rows) => req_rows,
            None => rule.max_rows,
        };
        return Ok(AuthorizedCapKind::QueryDb {
            app: caller.app_name,
            db,
            branch,
            table: Some(table),
            op: cmd.op,
            sql: meta.sql,
            allowed_columns: rule.columns.as_deref(),
            max_rows: effective_max_rows,
            row_scope: enforced_scope,
        });
    }

    if limit_exceeded {
        Err(CapReject::LimitExceeded)
    } else {
        Err(CapReject::Denied)
    }
}

/// Parse `<do_obj>/<method>@<key>`.
fn parse_do_target(raw: &[u8]) -> Result<(&str, &str, &str), CapReject> {
    let s = core::str::from_utf8(raw).map_err(|_| CapReject::MalformedRequest)?;
    let (lhs, key) = s.split_once('@').ok_or(CapReject::MalformedRequest)?;
    let (target_obj, method) = lhs.split_once('/').ok_or(CapReject::MalformedRequest)?;
    if !is_valid_app_name(target_obj.as_bytes())
        || !is_valid_method_name(method.as_bytes())
        || !is_valid_lease_key(key.as_bytes())
    {
        return Err(CapReject::MalformedRequest);
    }
    Ok((target_obj, method, key))
}

fn authorize_v2_do<'a>(
    caller: &CallerContext<'a>,
    caps: &'a ObjectCapsV2,
    cmd: RawUserCap<'a>,
) -> Result<AuthorizedCapKind<'a>, CapReject> {
    let allowed_op_bits = DO_MODE_ALL_MASK | DO_REQ_FLAG_CREATE;
    if cmd.op == 0 || (cmd.op & !allowed_op_bits) != 0 {
        return Err(CapReject::InvalidOp);
    }
    let mode = cmd.op & DO_MODE_ALL_MASK;
    let wants_create = (cmd.op & DO_REQ_FLAG_CREATE) != 0;
    // Enforce exact tag <-> mode consistency and forbid `create` on read-only calls:
    // - `TAG_CMD_CALL_DO` requires single mode `DO_MODE_RO` or `DO_MODE_RW`.
    // - `TAG_CMD_CAST_DO` requires mode `DO_MODE_CAST`.
    let mode_ok = match cmd.tag {
        TAG_CMD_CALL_DO => (mode == DO_MODE_RO && !wants_create) || mode == DO_MODE_RW,
        TAG_CMD_CAST_DO => mode == DO_MODE_CAST,
        _ => false,
    };
    if !mode_ok {
        return Err(CapReject::InvalidOp);
    }
    if caps.dos.is_empty() {
        return Err(CapReject::Denied);
    }

    let (target_obj, method, key) = parse_do_target(cmd.target)?;
    let self_bytes = caller.instance_key.map(str::as_bytes);
    let auth_bytes = caller.auth_sub.map(str::as_bytes);

    let mut limit_exceeded = false;
    for rule in &caps.dos {
        // Fail-closed runtime guards: empty methods / zero mode / zero limits => denied!
        if rule.mode == 0
            || rule.methods.is_empty()
            || rule.key_pat.is_empty()
            || rule.max_payload_bytes == 0
            || rule.max_calls_per_req == 0
        {
            continue;
        }
        if rule.target != target_obj {
            continue;
        }
        if (rule.mode & mode) != mode {
            continue;
        }
        if !rule.methods.iter().any(|m| m == method) {
            continue;
        }
        if !do_key_matches(rule.key_pat.as_bytes(), key.as_bytes(), self_bytes, auth_bytes) {
            continue;
        }
        if wants_create && (!rule.allow_create || rule.mode == DO_MODE_RO) {
            continue;
        }
        if cmd.payload.len() > rule.max_payload_bytes as usize
            || caller.do_calls_used >= rule.max_calls_per_req
        {
            limit_exceeded = true;
            continue;
        }
        return Ok(AuthorizedCapKind::CallDo {
            app: caller.app_name,
            target_object: target_obj,
            method,
            key,
            mode,
            allow_create: wants_create,
            payload: cmd.payload,
        });
    }

    if limit_exceeded {
        Err(CapReject::LimitExceeded)
    } else {
        Err(CapReject::Denied)
    }
}

fn authorize_v2_egress<'a>(
    caller: &CallerContext<'a>,
    caps: &'a ObjectCapsV2,
    cmd: RawUserCap<'a>,
) -> Result<AuthorizedCapKind<'a>, CapReject> {
    // Must be a single valid HTTP method bit.
    if cmd.op.count_ones() != 1 || (cmd.op & !EGRESS_METHOD_ALL_MASK) != 0 {
        return Err(CapReject::InvalidOp);
    }
    if !is_valid_hostname(cmd.target) {
        return Err(CapReject::MalformedRequest);
    }
    if caps.egress.is_empty() {
        return Err(CapReject::Denied);
    }
    let host = core::str::from_utf8(cmd.target).map_err(|_| CapReject::MalformedRequest)?;
    let (path, body) = match cmd.payload.iter().position(|&b| b == 0) {
        Some(nul) => (
            core::str::from_utf8(&cmd.payload[..nul]).map_err(|_| CapReject::MalformedRequest)?,
            &cmd.payload[nul + 1..],
        ),
        None => (
            core::str::from_utf8(cmd.payload).map_err(|_| CapReject::MalformedRequest)?,
            b"".as_slice(),
        ),
    };
    if !is_valid_egress_request_path(path.as_bytes()) {
        return Err(CapReject::MalformedRequest);
    }
    // RFC 9110 §9.3.1–9.3.2: GET and HEAD outbound egress MUST NOT carry a request body.
    if matches!(cmd.op, EGRESS_METHOD_GET | EGRESS_METHOD_HEAD) && !body.is_empty() {
        return Err(CapReject::MalformedRequest);
    }

    let mut limit_exceeded = false;
    // Two-pass precedence: evaluate exact-host rules before wildcard (`*.`) rules so a canonical
    // wildcard entry (`b'*'` sorts before `b'a'`) never shadows an exact-host `inject_secret` rule!
    for exact_pass in [true, false] {
        for rule in &caps.egress {
            let is_exact = !rule.host.starts_with("*.");
            if is_exact != exact_pass {
                continue;
            }
            // Fail-closed runtime guards: zero methods / empty paths / zero byte caps => denied!
            if rule.methods == 0
                || rule.paths.is_empty()
                || rule.max_req_bytes == 0
                || rule.max_resp_bytes == 0
            {
                continue;
            }
            // Never inject a secret into a wildcard host pattern or invalid header/secret name!
            if let Some(inj) = &rule.inject_secret
                && (rule.host.starts_with("*.")
                    || !is_valid_hostname(rule.host.as_bytes())
                    || !is_valid_inject_header_name(inj.header.as_bytes())
                    || !is_valid_secret_name(inj.secret.as_bytes()))
            {
                continue;
            }
            if !egress_host_matches(rule.host.as_bytes(), host.as_bytes()) {
                continue;
            }
            if (rule.methods & cmd.op) == 0 {
                continue;
            }
            if !rule
                .paths
                .iter()
                .any(|p| egress_path_matches(p.as_bytes(), path.as_bytes()))
            {
                continue;
            }
            if body.len() > rule.max_req_bytes as usize {
                limit_exceeded = true;
                continue;
            }
            return Ok(AuthorizedCapKind::UserEgress {
                app: caller.app_name,
                host,
                method: cmd.op,
                path,
                body,
                inject_secret: rule.inject_secret.as_ref(),
                max_resp_bytes: rule.max_resp_bytes,
            });
        }
    }

    if limit_exceeded {
        Err(CapReject::LimitExceeded)
    } else {
        Err(CapReject::Denied)
    }
}

fn authorize_v2_secret<'a>(
    caller: &CallerContext<'a>,
    caps: &'a ObjectCapsV2,
    cmd: RawUserCap<'a>,
) -> Result<AuthorizedCapKind<'a>, CapReject> {
    if cmd.op != SECRET_OP_READ {
        return Err(CapReject::InvalidOp);
    }
    if !cmd.payload.is_empty() {
        return Err(CapReject::MalformedRequest);
    }
    if !is_valid_secret_name(cmd.target) {
        return Err(CapReject::MalformedRequest);
    }
    if caps.secrets.is_empty() {
        return Err(CapReject::Denied);
    }
    let secret = core::str::from_utf8(cmd.target).map_err(|_| CapReject::MalformedRequest)?;
    if !caps.secrets.iter().any(|s| s == secret) {
        return Err(CapReject::Denied);
    }
    Ok(AuthorizedCapKind::ReadSecret {
        app: caller.app_name,
        secret,
    })
}

fn authorize_v2_cas<'a>(
    caller: &CallerContext<'a>,
    caps: &'a ObjectCapsV2,
    cmd: RawUserCap<'a>,
) -> Result<AuthorizedCapKind<'a>, CapReject> {
    if cmd.op.count_ones() != 1 || (cmd.op & !CAS_OP_ALL_MASK) != 0 {
        return Err(CapReject::InvalidOp);
    }
    if matches!(cmd.op, CAS_OP_READ | CAS_OP_DELETE) && !cmd.payload.is_empty() {
        return Err(CapReject::MalformedRequest);
    }
    if !is_valid_cas_key(cmd.target) {
        return Err(CapReject::MalformedRequest);
    }
    if caps.cas.is_empty() {
        return Err(CapReject::Denied);
    }
    let key = core::str::from_utf8(cmd.target).map_err(|_| CapReject::MalformedRequest)?;
    let self_bytes = caller.instance_key.map(str::as_bytes);
    let mut limit_exceeded = false;
    for rule in &caps.cas {
        if rule.ops == 0 || rule.prefixes.is_empty() || rule.max_object_bytes == 0 {
            continue;
        }
        if (rule.ops & cmd.op) != cmd.op {
            continue;
        }
        if rule.immutable && cmd.op == CAS_OP_DELETE {
            continue;
        }
        if !rule
            .prefixes
            .iter()
            .any(|p| cas_key_matches(p.as_bytes(), key.as_bytes(), self_bytes))
        {
            continue;
        }
        if cmd.payload.len() > rule.max_object_bytes as usize {
            limit_exceeded = true;
            continue;
        }
        return Ok(AuthorizedCapKind::CasOp {
            app: caller.app_name,
            op: cmd.op,
            key,
            immutable: rule.immutable,
            max_object_bytes: rule.max_object_bytes,
            payload: cmd.payload,
        });
    }
    if limit_exceeded {
        Err(CapReject::LimitExceeded)
    } else {
        Err(CapReject::Denied)
    }
}

fn authorize_v2_stream<'a>(
    caller: &CallerContext<'a>,
    caps: &'a ObjectCapsV2,
    cmd: RawUserCap<'a>,
) -> Result<AuthorizedCapKind<'a>, CapReject> {
    if cmd.op != STREAM_OP_PRODUCE {
        return Err(CapReject::InvalidOp);
    }
    if caps.streams.is_empty() {
        return Err(CapReject::Denied);
    }
    let raw = core::str::from_utf8(cmd.target).map_err(|_| CapReject::MalformedRequest)?;
    let (stream, event_type) = match raw.split_once('/') {
        Some((s, ev)) => {
            if !is_valid_app_name(s.as_bytes()) || !is_valid_event_type(ev.as_bytes()) {
                return Err(CapReject::MalformedRequest);
            }
            (s, Some(ev))
        }
        None => {
            if !is_valid_app_name(raw.as_bytes()) {
                return Err(CapReject::MalformedRequest);
            }
            (raw, None)
        }
    };

    let mut limit_exceeded = false;
    for rule in &caps.streams {
        if rule.ops == 0 || rule.max_event_bytes == 0 {
            continue;
        }
        if rule.stream != stream || (rule.ops & STREAM_OP_PRODUCE) == 0 {
            continue;
        }
        if let Some(allowed_evs) = &rule.event_types {
            // `Some([])` => ZERO event types allowed (fail closed!).
            if allowed_evs.is_empty() {
                continue;
            }
            let Some(ev) = event_type else {
                continue;
            };
            if !allowed_evs.iter().any(|a| a == ev) {
                continue;
            }
        }
        if cmd.payload.len() > rule.max_event_bytes as usize {
            limit_exceeded = true;
            continue;
        }
        return Ok(AuthorizedCapKind::StreamAppend {
            app: caller.app_name,
            stream,
            event_type,
            payload: cmd.payload,
        });
    }
    if limit_exceeded {
        Err(CapReject::LimitExceeded)
    } else {
        Err(CapReject::Denied)
    }
}

fn authorize_v2_lease<'a>(
    caller: &CallerContext<'a>,
    caps: &'a ObjectCapsV2,
    cmd: RawUserCap<'a>,
) -> Result<AuthorizedCapKind<'a>, CapReject> {
    if cmd.op.count_ones() != 1 || (cmd.op & !LEASE_OP_ALL_MASK) != 0 {
        return Err(CapReject::InvalidOp);
    }
    if !is_valid_lease_key(cmd.target) {
        return Err(CapReject::MalformedRequest);
    }
    if caps.leases.is_empty() {
        return Err(CapReject::Denied);
    }
    let key = core::str::from_utf8(cmd.target).map_err(|_| CapReject::MalformedRequest)?;
    let ttl_ms = if cmd.op == LEASE_OP_ACQUIRE {
        if cmd.payload.len() != 4 {
            return Err(CapReject::MalformedRequest);
        }
        let v = u32::from_le_bytes(cmd.payload.try_into().map_err(|_| CapReject::MalformedRequest)?);
        if v == 0 {
            return Err(CapReject::MalformedRequest);
        }
        v
    } else {
        if !cmd.payload.is_empty() {
            return Err(CapReject::MalformedRequest);
        }
        0
    };
    let self_bytes = caller.instance_key.map(str::as_bytes);
    let auth_bytes = caller.auth_sub.map(str::as_bytes);

    let mut limit_exceeded = false;
    for rule in &caps.leases {
        if rule.ops == 0 || rule.keys.is_empty() || rule.max_ttl_ms == 0 {
            continue;
        }
        if (rule.ops & cmd.op) != cmd.op {
            continue;
        }
        if !rule
            .keys
            .iter()
            .any(|pat| do_key_matches(pat.as_bytes(), key.as_bytes(), self_bytes, auth_bytes))
        {
            continue;
        }
        if cmd.op == LEASE_OP_ACQUIRE && ttl_ms > rule.max_ttl_ms {
            limit_exceeded = true;
            continue;
        }
        return Ok(AuthorizedCapKind::LeaseOp {
            app: caller.app_name,
            op: cmd.op,
            key,
            ttl_ms,
        });
    }
    if limit_exceeded {
        Err(CapReject::LimitExceeded)
    } else {
        Err(CapReject::Denied)
    }
}

/// Map an `EGRESS_METHOD_*` single bit to its uppercase HTTP method name.
pub const fn egress_method_str(bit: u8) -> Option<&'static str> {
    match bit {
        EGRESS_METHOD_GET => Some("GET"),
        EGRESS_METHOD_POST => Some("POST"),
        EGRESS_METHOD_PUT => Some("PUT"),
        EGRESS_METHOD_DELETE => Some("DELETE"),
        EGRESS_METHOD_PATCH => Some("PATCH"),
        EGRESS_METHOD_HEAD => Some("HEAD"),
        _ => None,
    }
}

/// Default byte caps exported for convenience in tests and builders.
pub const _DEFAULT_CAP_SIZES: (u32, u32, u32) = (
    OS_DEFAULT_DO_MAX_PAYLOAD_BYTES,
    OS_DEFAULT_CAS_MAX_OBJECT_BYTES,
    OS_DEFAULT_STREAM_MAX_EVENT_BYTES,
);
