#![cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]

//! `katari-api` — Pure-Wasm Japanese Tutor backend migrated to AlakirOS (`ALKRAP01` v2).
//!
//! Zero host imports (`wasm32-unknown-unknown`), least-privilege capabilities enforced by
//! Ring-3 `CapGate`, opaque `GEMINI_API_KEY` header injection in `tlsd`, atomic per-user
//! quota & sync revisions in `do.user_state`, and persistent SQL tables in `mini-neon`.

mod crypto;
mod json;
mod pricing;
mod user_state_do;

use std::fmt::Write as _;

use alakir_os_abi::guest::{GuestIoBufs, WasmCell};
use alakir_os_abi::{
    ActorInput, CmdBatchWriter, DB_OP_DDL, DB_OP_DELETE, DB_OP_INSERT, DB_OP_SELECT, DB_OP_UPDATE,
    DO_MODE_RO, DO_MODE_RW, DO_REQ_FLAG_CREATE, EGRESS_METHOD_GET, EGRESS_METHOD_POST,
    HttpHeaderWriter, MAX_USER_CMD_PAYLOAD_LEN, SECRET_OP_READ, TAG_CMD_CALL_DO, TAG_CMD_QUERY_DB,
    TAG_CMD_READ_SECRET, TAG_CMD_USER_EGRESS, export_guest_alloc, find_http_header,
};

use crypto::{
    APPLE_AUDIENCE, APPLE_ISSUER, ct_eq, is_safe_apple_sub, is_safe_id, sign_session_jwt,
    utc_day_from_ms, uuid_v4_from_seed, verify_hs256_jws, verify_rs256_jws, verify_session_jwt,
};
use json::{JsonValue, parse_db_rows, parse_json, sql_quote, write_json_str};
use pricing::{
    FREE_DAILY_DRILL_LIMIT, FREE_DAILY_LIVE_LIMIT, LIVE_MODEL, PROVISIONAL_LIVE_COST_MICROS,
    compute_generate_cost_micros, compute_live_cost_micros, extract_usage_metadata,
    is_allowed_generate_model, product_price_micros, sanitize_gemini_body,
};

/// 80 KiB in + 80 KiB out guest I/O arena: comfortably handles large sync JSON bodies while
/// staying well under `worker.api`'s 2 MiB Wasm memory limit.
pub(crate) static IO: GuestIoBufs<81_920> = GuestIoBufs::new();
export_guest_alloc!(IO);

const INIT_TABLES: &[(&str, &str)] = &[
    (
        "users",
        "CREATE TABLE IF NOT EXISTS users (id TEXT, apple_sub TEXT, email TEXT, created_at BIGINT)",
    ),
    (
        "subscriptions",
        "CREATE TABLE IF NOT EXISTS subscriptions (user_id TEXT, status TEXT, product_id TEXT, tx_id TEXT, expires_at BIGINT, updated_at BIGINT)",
    ),
    (
        "usage_daily",
        "CREATE TABLE IF NOT EXISTS usage_daily (user_key TEXT, day TEXT, kind TEXT, delta INT)",
    ),
    (
        "cost_events",
        "CREATE TABLE IF NOT EXISTS cost_events (id TEXT, user_id TEXT, kind TEXT, model TEXT, prompt_tok INT, output_tok INT, duration_secs INT, cost_micros BIGINT, created_at BIGINT)",
    ),
    (
        "revenue_events",
        "CREATE TABLE IF NOT EXISTS revenue_events (id TEXT, user_id TEXT, source TEXT, product_id TEXT, amount_micros BIGINT, created_at BIGINT)",
    ),
    (
        "sessions",
        "CREATE TABLE IF NOT EXISTS sessions (id TEXT, user_id TEXT, rev BIGINT, deleted INT, payload TEXT, updated_at BIGINT)",
    ),
    (
        "vocab",
        "CREATE TABLE IF NOT EXISTS vocab (id TEXT, user_id TEXT, rev BIGINT, deleted INT, payload TEXT, updated_at BIGINT)",
    ),
];

const MAX_SYNC_PUSH_ITEMS: usize = 10;
const MAX_SYNC_ITEM_PAYLOAD_BYTES: usize = 3000;

struct SyncItem {
    is_vocab: bool,
    id: String,
    deleted: bool,
    payload: String,
}

enum Flow {
    HealthDb,
    AdminInit {
        provided_key: String,
        step: usize,
    },
    AuthDev {
        provided_secret: String,
        req_user_id: Option<String>,
        email: String,
        stage: AuthDevStage,
    },
    AuthApple {
        identity_token: String,
        stage: AuthAppleStage,
    },
    AuthRefresh {
        bearer: String,
        stage: AuthRefreshStage,
    },
    DeleteAccount {
        bearer: String,
        user_id: String,
        step: usize,
    },
    GetEntitlement {
        bearer: String,
        user_id: String,
        stage: u8,
    },
    VerifySubscription {
        bearer: String,
        signed_tx_jws: String,
        user_id: String,
        product_id: String,
        tx_id: String,
        status: String,
        expires_at: i64,
        price_micros: i64,
        entitlement_json: String,
        stage: u8, // 0=JWT, 1=DEV_AUTH_SECRET (verify signed JWS), 2=dedup SELECT, 3=DO set_sub, 4=INSERT subscriptions, 5=INSERT revenue_events
    },
    LiveToken {
        bearer: String,
        user_id: String,
        live_session_id: String,
        remaining_today: i64,
        upstream_token: String,
        upstream_exp: String,
        stage: u8,
    },
    LiveUsage {
        bearer: String,
        user_id: String,
        live_session_id: String,
        duration_secs: i64,
        cost_micros: i64,
        stage: u8,
    },
    GeminiGenerate {
        bearer: String,
        user_id: String,
        model: String,
        clean_body: String,
        upstream_resp: Vec<u8>,
        stage: u8,
    },
    SyncGet {
        bearer: String,
        user_id: String,
        since_rev: i64,
        limit: usize,
        sessions_rows: Vec<Vec<String>>,
        stage: u8,
    },
    SyncPost {
        bearer: String,
        user_id: String,
        items: Vec<SyncItem>,
        next_rev: i64,
        end_rev: i64,
        idx: usize,
        stage: u8,
    },
    AdminMetrics {
        provided_key: String,
        users_count: usize,
        cost_micros: i64,
        cost_events: usize,
        revenue_micros: i64,
        revenue_events: usize,
        live_uses: i64,
        drill_uses: i64,
        stage: u8,
    },
    AdminRevenue {
        provided_key: String,
        user_id: String,
        source: String,
        product_id: String,
        amount_micros: i64,
        rev_id: String,
        stage: u8,
    },
}

enum AuthDevStage {
    VerifyDevSecret,
    CheckUser { user_id: String },
    InsertUser { user_id: String },
    ReadJwtSecret { user_id: String },
}

enum AuthAppleStage {
    FetchJwks,
    CheckUser {
        new_user_id: String,
        apple_sub: String,
        email: String,
        jwks_count: usize,
    },
    InsertUser {
        user_id: String,
        jwks_count: usize,
    },
    ReadJwtSecret {
        user_id: String,
        jwks_count: usize,
    },
}

enum AuthRefreshStage {
    ReadJwtSecret,
    CheckUser { user_id: String, jwt_secret: Vec<u8> },
}

struct ActiveReq {
    req_id: u64,
    io_id: u64,
    now_unix_ms: u64,
    rand_seed: [u8; 32],
    flow: Flow,
}

struct ApiState {
    next_io_id: u64,
    active: Option<ActiveReq>,
}

impl ApiState {
    fn alloc_io(&mut self) -> u64 {
        let id = self.next_io_id;
        self.next_io_id = self.next_io_id.wrapping_add(1).max(1);
        id
    }
}

static API_STATE: WasmCell<ApiState> = WasmCell::new(ApiState {
    next_io_id: 1,
    active: None,
});

fn reply_json(batch: &mut CmdBatchWriter<'_>, req_id: u64, status: u16, body: &[u8]) {
    let mut hbuf = [0u8; 160];
    let mut hw = HttpHeaderWriter::new_response(&mut hbuf);
    let _ = hw.push(b"content-type", b"application/json");
    let _ = hw.push(b"cache-control", b"no-store");
    let hwire = hw.finish().unwrap_or(&[]);
    let _ = batch.push_reply_http_v2(req_id, status, hwire, body);
}

fn reply_err(batch: &mut CmdBatchWriter<'_>, req_id: u64, status: u16, code: &str, msg: &str) {
    let mut out = String::with_capacity(code.len() + msg.len() + 32);
    out.push_str("{\"error\":");
    write_json_str(&mut out, code);
    out.push_str(",\"message\":");
    write_json_str(&mut out, msg);
    out.push('}');
    reply_json(batch, req_id, status, out.as_bytes());
}

fn extract_bearer(headers: &[u8]) -> Option<String> {
    let raw = find_http_header(headers, b"authorization")?;
    let s = core::str::from_utf8(raw).ok()?.trim();
    let tok = s
        .strip_prefix("Bearer ")
        .or_else(|| s.strip_prefix("bearer "))?
        .trim();
    if tok.is_empty() || tok.len() > 2048 {
        return None;
    }
    Some(tok.to_string())
}

fn extract_header_str(headers: &[u8], name: &[u8]) -> Option<String> {
    let raw = find_http_header(headers, name)?;
    let s = core::str::from_utf8(raw).ok()?.trim();
    if s.is_empty() {
        return None;
    }
    Some(s.to_string())
}

fn split_path_query(full_path: &str) -> (&str, &str) {
    match full_path.split_once('?') {
        Some((p, q)) => (p, q),
        None => (full_path, ""),
    }
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

fn do_target(method: &str, user_id: &str) -> String {
    format!("user_state/{method}@user/{user_id}")
}

fn db_target(table: &str) -> String {
    format!("main/main/{table}")
}

fn emit_read_secret(
    st: &mut ApiState,
    batch: &mut CmdBatchWriter<'_>,
    secret: &[u8],
) -> Option<u64> {
    let io_id = st.alloc_io();
    batch
        .push_user_cap(TAG_CMD_READ_SECRET, io_id, SECRET_OP_READ, secret, b"")
        .then_some(io_id)
}

fn emit_db(
    st: &mut ApiState,
    batch: &mut CmdBatchWriter<'_>,
    op: u8,
    table: &str,
    sql: &str,
) -> Option<u64> {
    let io_id = st.alloc_io();
    let target = db_target(table);
    batch
        .push_user_cap(
            TAG_CMD_QUERY_DB,
            io_id,
            op,
            target.as_bytes(),
            sql.as_bytes(),
        )
        .then_some(io_id)
}

fn emit_do(
    st: &mut ApiState,
    batch: &mut CmdBatchWriter<'_>,
    mode: u8,
    method: &str,
    user_id: &str,
    payload: &[u8],
) -> Option<u64> {
    let io_id = st.alloc_io();
    let target = do_target(method, user_id);
    batch
        .push_user_cap(TAG_CMD_CALL_DO, io_id, mode, target.as_bytes(), payload)
        .then_some(io_id)
}

fn emit_egress(
    st: &mut ApiState,
    batch: &mut CmdBatchWriter<'_>,
    method: u8,
    host: &[u8],
    path: &str,
    body: &[u8],
) -> Option<u64> {
    let io_id = st.alloc_io();
    if body.is_empty() {
        if path.len() > MAX_USER_CMD_PAYLOAD_LEN {
            return None;
        }
        batch
            .push_user_cap(TAG_CMD_USER_EGRESS, io_id, method, host, path.as_bytes())
            .then_some(io_id)
    } else {
        let total = path.len().saturating_add(1).saturating_add(body.len());
        if total > MAX_USER_CMD_PAYLOAD_LEN {
            return None;
        }
        let mut payload = Vec::with_capacity(total);
        payload.extend_from_slice(path.as_bytes());
        payload.push(0);
        payload.extend_from_slice(body);
        batch
            .push_user_cap(TAG_CMD_USER_EGRESS, io_id, method, host, &payload)
            .then_some(io_id)
    }
}

fn default_free_entitlement_json() -> String {
    format!(
        "{{\"tier\":\"free\",\"isPro\":false,\"status\":\"none\",\"productId\":null,\"expiresAt\":null,\"dailyLiveLimit\":{FREE_DAILY_LIVE_LIMIT},\"dailyLiveRemaining\":{FREE_DAILY_LIVE_LIMIT},\"dailyDrillLimit\":{FREE_DAILY_DRILL_LIMIT},\"dailyDrillRemaining\":{FREE_DAILY_DRILL_LIMIT},\"syncRev\":0,\"deleted\":false}}"
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_http_req(
    st: &mut ApiState,
    batch: &mut CmdBatchWriter<'_>,
    req_id: u64,
    method: &[u8],
    path_bytes: &[u8],
    headers: &[u8],
    body: &[u8],
    now_unix_ms: u64,
    rand_seed: [u8; 32],
) {
    st.active = None;
    let Ok(full_path) = core::str::from_utf8(path_bytes) else {
        reply_err(batch, req_id, 400, "bad_request", "invalid UTF-8 path");
        return;
    };
    let (path, query) = split_path_query(full_path);

    macro_rules! start_flow {
        ($io_opt:expr, $flow:expr) => {
            match $io_opt {
                Some(io_id) => {
                    st.active = Some(ActiveReq {
                        req_id,
                        io_id,
                        now_unix_ms,
                        rand_seed,
                        flow: $flow,
                    });
                }
                None => reply_err(batch, req_id, 500, "io_encode_error", "command batch overflow"),
            }
        };
    }

    // 1. Health endpoints
    if method == b"GET" && (path == "/health" || path == "/healthz" || path == "/") {
        let io = emit_db(st, batch, DB_OP_SELECT, "users", "SELECT id FROM users LIMIT 1");
        start_flow!(io, Flow::HealthDb);
        return;
    }

    // 2. Admin schema bootstrap (`POST /v1/admin/init`)
    if method == b"POST" && path == "/v1/admin/init" {
        let Some(key) = extract_header_str(headers, b"x-admin-key") else {
            reply_err(batch, req_id, 401, "unauthorized", "missing X-Admin-Key");
            return;
        };
        let io = emit_read_secret(st, batch, b"ADMIN_API_KEY");
        start_flow!(
            io,
            Flow::AdminInit {
                provided_key: key,
                step: 0,
            }
        );
        return;
    }

    // 3. Dev Auth (`POST /v1/auth/dev`)
    if method == b"POST" && path == "/v1/auth/dev" {
        let parsed = core::str::from_utf8(body).ok().and_then(parse_json);
        let secret = extract_header_str(headers, b"x-dev-auth-secret").or_else(|| {
            parsed
                .as_ref()
                .and_then(|v| v.get_str("secret"))
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        });
        let Some(provided_secret) = secret else {
            reply_err(batch, req_id, 401, "unauthorized", "missing dev auth secret");
            return;
        };
        let req_user_id = parsed
            .as_ref()
            .and_then(|v| v.get_str("userId"))
            .map(str::to_string);
        if let Some(ref uid) = req_user_id
            && !is_safe_id(uid)
        {
            reply_err(batch, req_id, 400, "invalid_user_id", "invalid userId format");
            return;
        }
        let email = parsed
            .as_ref()
            .and_then(|v| v.get_str("email"))
            .unwrap_or("dev@katari.local")
            .chars()
            .take(120)
            .collect();
        let io = emit_read_secret(st, batch, b"DEV_AUTH_SECRET");
        start_flow!(
            io,
            Flow::AuthDev {
                provided_secret,
                req_user_id,
                email,
                stage: AuthDevStage::VerifyDevSecret,
            }
        );
        return;
    }

    // 4. Apple Sign-In (`POST /v1/auth/apple`) — real RS256 JWKS verification!
    if method == b"POST" && path == "/v1/auth/apple" {
        let Some(v) = core::str::from_utf8(body).ok().and_then(parse_json) else {
            reply_err(batch, req_id, 400, "bad_request", "invalid JSON body");
            return;
        };
        let Some(id_tok) = v.get_str("identityToken") else {
            reply_err(batch, req_id, 400, "bad_request", "identityToken required");
            return;
        };
        if id_tok.is_empty() || id_tok.len() > 4096 {
            reply_err(batch, req_id, 400, "bad_request", "invalid identityToken size");
            return;
        }
        let io = emit_egress(
            st,
            batch,
            EGRESS_METHOD_GET,
            b"appleid.apple.com",
            "/auth/keys",
            b"",
        );
        start_flow!(
            io,
            Flow::AuthApple {
                identity_token: id_tok.to_string(),
                stage: AuthAppleStage::FetchJwks,
            }
        );
        return;
    }

    // 5. Auth Refresh (`POST /v1/auth/refresh`)
    if method == b"POST" && path == "/v1/auth/refresh" {
        let Some(bearer) = extract_bearer(headers) else {
            reply_err(batch, req_id, 401, "unauthorized", "missing bearer token");
            return;
        };
        let io = emit_read_secret(st, batch, b"JWT_SECRET");
        start_flow!(
            io,
            Flow::AuthRefresh {
                bearer,
                stage: AuthRefreshStage::ReadJwtSecret,
            }
        );
        return;
    }

    // 6. Delete Account (`DELETE /v1/account`)
    if method == b"DELETE" && path == "/v1/account" {
        let Some(bearer) = extract_bearer(headers) else {
            reply_err(batch, req_id, 401, "unauthorized", "missing bearer token");
            return;
        };
        let io = emit_read_secret(st, batch, b"JWT_SECRET");
        start_flow!(
            io,
            Flow::DeleteAccount {
                bearer,
                user_id: String::new(),
                step: 0,
            }
        );
        return;
    }

    // 7. Get Entitlement (`GET /v1/entitlement`)
    if method == b"GET" && path == "/v1/entitlement" {
        let Some(bearer) = extract_bearer(headers) else {
            reply_err(batch, req_id, 401, "unauthorized", "missing bearer token");
            return;
        };
        let io = emit_read_secret(st, batch, b"JWT_SECRET");
        start_flow!(
            io,
            Flow::GetEntitlement {
                bearer,
                user_id: String::new(),
                stage: 0,
            }
        );
        return;
    }

    // 8. Signed IAP Verification (`POST /v1/subscriptions/apple/verify`)
    // Strictly requires a cryptographically signed `signedTransactionInfo` JWS — raw unsigned
    // JSON payloads are ALWAYS rejected fail-closed.
    if method == b"POST" && path == "/v1/subscriptions/apple/verify" {
        let Some(bearer) = extract_bearer(headers) else {
            reply_err(batch, req_id, 401, "unauthorized", "missing bearer token");
            return;
        };
        let Some(v) = core::str::from_utf8(body).ok().and_then(parse_json) else {
            reply_err(batch, req_id, 400, "bad_request", "invalid JSON body");
            return;
        };
        let Some(signed_jws) = v.get_str("signedTransactionInfo") else {
            reply_err(
                batch,
                req_id,
                400,
                "signature_required",
                "signedTransactionInfo JWS is required",
            );
            return;
        };
        if signed_jws.is_empty() || signed_jws.len() > 4096 {
            reply_err(batch, req_id, 400, "invalid_jws", "invalid signedTransactionInfo size");
            return;
        }
        let io = emit_read_secret(st, batch, b"JWT_SECRET");
        start_flow!(
            io,
            Flow::VerifySubscription {
                bearer,
                signed_tx_jws: signed_jws.to_string(),
                user_id: String::new(),
                product_id: String::new(),
                tx_id: String::new(),
                status: String::new(),
                expires_at: 0,
                price_micros: 0,
                entitlement_json: String::new(),
                stage: 0,
            }
        );
        return;
    }

    // 9. Mint Ephemeral Live Token (`POST /v1/live/token`)
    if method == b"POST" && path == "/v1/live/token" {
        let Some(bearer) = extract_bearer(headers) else {
            reply_err(batch, req_id, 401, "unauthorized", "missing bearer token");
            return;
        };
        let io = emit_read_secret(st, batch, b"JWT_SECRET");
        start_flow!(
            io,
            Flow::LiveToken {
                bearer,
                user_id: String::new(),
                live_session_id: uuid_v4_from_seed(&rand_seed, 11),
                remaining_today: 0,
                upstream_token: String::new(),
                upstream_exp: String::new(),
                stage: 0,
            }
        );
        return;
    }

    // 10. Reconcile Live Audio Usage (`POST /v1/live/usage`)
    if method == b"POST" && path == "/v1/live/usage" {
        let Some(bearer) = extract_bearer(headers) else {
            reply_err(batch, req_id, 401, "unauthorized", "missing bearer token");
            return;
        };
        let Some(v) = core::str::from_utf8(body).ok().and_then(parse_json) else {
            reply_err(batch, req_id, 400, "bad_request", "invalid JSON body");
            return;
        };
        let Some(sid) = v.get_str("liveSessionId") else {
            reply_err(batch, req_id, 400, "bad_request", "liveSessionId required");
            return;
        };
        if !is_safe_id(sid) {
            reply_err(batch, req_id, 400, "bad_request", "invalid liveSessionId");
            return;
        }
        let duration_secs = v.get_i64("durationSecs").unwrap_or(0).clamp(0, 7200);
        let cost_micros = compute_live_cost_micros(duration_secs);
        let io = emit_read_secret(st, batch, b"JWT_SECRET");
        start_flow!(
            io,
            Flow::LiveUsage {
                bearer,
                user_id: String::new(),
                live_session_id: sid.to_string(),
                duration_secs,
                cost_micros,
                stage: 0,
            }
        );
        return;
    }

    // 11. Gemini Coaching Proxy (`POST /v1/gemini/:model/generateContent`)
    if method == b"POST"
        && let Some(rest) = path.strip_prefix("/v1/gemini/")
        && let Some(model) = rest.strip_suffix("/generateContent")
    {
        if !is_allowed_generate_model(model) {
            reply_err(batch, req_id, 400, "model_not_allowed", "unsupported Gemini model");
            return;
        }
        let Some(bearer) = extract_bearer(headers) else {
            reply_err(batch, req_id, 401, "unauthorized", "missing bearer token");
            return;
        };
        let clean_body = match sanitize_gemini_body(body) {
            Ok(b) => b,
            Err(msg) => {
                reply_err(batch, req_id, 400, "invalid_request", msg);
                return;
            }
        };
        // Pre-validate full egress payload size BEFORE consuming quota so `emit_egress` can never overflow.
        let egress_path_len = "/v1beta/models/".len() + model.len() + ":generateContent".len();
        if egress_path_len + 1 + clean_body.len() > MAX_USER_CMD_PAYLOAD_LEN {
            reply_err(batch, req_id, 413, "payload_too_large", "request exceeds 16 KiB egress cap");
            return;
        }
        let io = emit_read_secret(st, batch, b"JWT_SECRET");
        start_flow!(
            io,
            Flow::GeminiGenerate {
                bearer,
                user_id: String::new(),
                model: model.to_string(),
                clean_body,
                upstream_resp: Vec::new(),
                stage: 0,
            }
        );
        return;
    }

    // 12. Sync Pull (`GET /v1/sync?sinceRev=N&limit=M`)
    if method == b"GET" && path == "/v1/sync" {
        let Some(bearer) = extract_bearer(headers) else {
            reply_err(batch, req_id, 401, "unauthorized", "missing bearer token");
            return;
        };
        let since_rev = query_param(query, "sinceRev")
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0)
            .max(0);
        let limit = query_param(query, "limit")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(100)
            .clamp(1, 500);
        let io = emit_read_secret(st, batch, b"JWT_SECRET");
        start_flow!(
            io,
            Flow::SyncGet {
                bearer,
                user_id: String::new(),
                since_rev,
                limit,
                sessions_rows: Vec::new(),
                stage: 0,
            }
        );
        return;
    }

    // 13. Sync Push (`POST /v1/sync`)
    if method == b"POST" && path == "/v1/sync" {
        let Some(bearer) = extract_bearer(headers) else {
            reply_err(batch, req_id, 401, "unauthorized", "missing bearer token");
            return;
        };
        let Some(v) = core::str::from_utf8(body).ok().and_then(parse_json) else {
            reply_err(batch, req_id, 400, "bad_request", "invalid JSON body");
            return;
        };
        let mut items = Vec::new();
        for (is_vocab, field) in [(false, "sessions"), (true, "vocab")] {
            if let Some(arr) = v.get_array(field) {
                for entry in arr {
                    if items.len() >= MAX_SYNC_PUSH_ITEMS {
                        reply_err(
                            batch,
                            req_id,
                            400,
                            "batch_too_large",
                            "at most 10 sync items per push",
                        );
                        return;
                    }
                    let Some(id) = entry.get_str("id") else {
                        reply_err(batch, req_id, 400, "bad_request", "sync item missing id");
                        return;
                    };
                    if !is_safe_id(id) {
                        reply_err(batch, req_id, 400, "bad_request", "invalid sync item id");
                        return;
                    }
                    let deleted = entry.get_bool("deleted").unwrap_or(false);
                    let payload = entry
                        .get("payload")
                        .map(JsonValue::to_compact_json)
                        .unwrap_or_else(|| "{}".to_string());
                    if payload.len() > MAX_SYNC_ITEM_PAYLOAD_BYTES {
                        reply_err(
                            batch,
                            req_id,
                            413,
                            "item_too_large",
                            "sync item payload exceeds 3000 bytes",
                        );
                        return;
                    }
                    items.push(SyncItem {
                        is_vocab,
                        id: id.to_string(),
                        deleted,
                        payload,
                    });
                }
            }
        }
        let io = emit_read_secret(st, batch, b"JWT_SECRET");
        start_flow!(
            io,
            Flow::SyncPost {
                bearer,
                user_id: String::new(),
                items,
                next_rev: 0,
                end_rev: 0,
                idx: 0,
                stage: 0,
            }
        );
        return;
    }

    // 14. Admin Metrics (`GET /v1/admin/metrics`)
    if method == b"GET" && path == "/v1/admin/metrics" {
        let Some(key) = extract_header_str(headers, b"x-admin-key") else {
            reply_err(batch, req_id, 401, "unauthorized", "missing X-Admin-Key");
            return;
        };
        let io = emit_read_secret(st, batch, b"ADMIN_API_KEY");
        start_flow!(
            io,
            Flow::AdminMetrics {
                provided_key: key,
                users_count: 0,
                cost_micros: 0,
                cost_events: 0,
                revenue_micros: 0,
                revenue_events: 0,
                live_uses: 0,
                drill_uses: 0,
                stage: 0,
            }
        );
        return;
    }

    // 15. Admin Revenue (`POST /v1/admin/revenue`)
    if method == b"POST" && path == "/v1/admin/revenue" {
        let Some(key) = extract_header_str(headers, b"x-admin-key") else {
            reply_err(batch, req_id, 401, "unauthorized", "missing X-Admin-Key");
            return;
        };
        let Some(v) = core::str::from_utf8(body).ok().and_then(parse_json) else {
            reply_err(batch, req_id, 400, "bad_request", "invalid JSON body");
            return;
        };
        let user_id = v.get_str("userId").unwrap_or("manual").to_string();
        let source = v.get_str("source").unwrap_or("manual").to_string();
        let product_id = v.get_str("productId").unwrap_or("pro_monthly").to_string();
        let amount_micros = v.get_i64("amountMicros").unwrap_or(0).clamp(0, 10_000_000_000);
        let io = emit_read_secret(st, batch, b"ADMIN_API_KEY");
        start_flow!(
            io,
            Flow::AdminRevenue {
                provided_key: key,
                user_id,
                source,
                product_id,
                amount_micros,
                rev_id: uuid_v4_from_seed(&rand_seed, 19),
                stage: 0,
            }
        );
        return;
    }

    reply_err(batch, req_id, 404, "not_found", "unknown route");
}

fn handle_cap_result(
    st: &mut ApiState,
    batch: &mut CmdBatchWriter<'_>,
    io_id: u64,
    cap_status: Option<u16>,
    payload: &[u8],
    err_code: Option<u8>,
) {
    let Some(mut act) = st.active.take() else {
        return;
    };
    if act.io_id != io_id {
        st.active = Some(act);
        return;
    }
    let req_id = act.req_id;
    let now_ms = act.now_unix_ms;
    let seed = act.rand_seed;

    macro_rules! continue_io {
        ($io_opt:expr) => {
            match $io_opt {
                Some(next_id) => {
                    act.io_id = next_id;
                    st.active = Some(act);
                }
                None => reply_err(batch, req_id, 500, "io_encode_error", "command batch overflow"),
            }
        };
    }

    match &mut act.flow {
        Flow::HealthDb => {
            if let Some(code) = cap_status {
                let db_state = if code == 200 { "ready" } else { "uninitialized" };
                let body = format!(
                    "{{\"ok\":true,\"service\":\"katari-api\",\"db\":\"{db_state}\",\"utcMs\":{now_ms}}}"
                );
                reply_json(batch, req_id, 200, body.as_bytes());
            } else {
                reply_err(batch, req_id, 503, "db_unavailable", "mini-neon unreachable");
            }
        }
        Flow::AdminInit { provided_key, step } => {
            if *step == 0 {
                if cap_status != Some(200)
                    || payload.is_empty()
                    || provided_key.is_empty()
                    || !ct_eq(provided_key.as_bytes(), payload)
                {
                    reply_err(batch, req_id, 401, "unauthorized", "invalid admin key");
                    return;
                }
                let (tbl, ddl) = INIT_TABLES[0];
                *step = 1;
                continue_io!(emit_db(st, batch, DB_OP_DDL, tbl, ddl));
            } else {
                if cap_status != Some(200) {
                    reply_err(batch, req_id, 500, "db_init_failed", "table DDL failed");
                    return;
                }
                if *step < INIT_TABLES.len() {
                    let (tbl, ddl) = INIT_TABLES[*step];
                    *step += 1;
                    continue_io!(emit_db(st, batch, DB_OP_DDL, tbl, ddl));
                } else {
                    let body = format!("{{\"ok\":true,\"tables\":{}}}", INIT_TABLES.len());
                    reply_json(batch, req_id, 200, body.as_bytes());
                }
            }
        }
        Flow::AuthDev {
            provided_secret,
            req_user_id,
            email,
            stage,
        } => {
            let cur_stage = core::mem::replace(stage, AuthDevStage::VerifyDevSecret);
            match cur_stage {
                AuthDevStage::VerifyDevSecret => {
                    if cap_status != Some(200)
                        || payload.is_empty()
                        || provided_secret.is_empty()
                        || !ct_eq(provided_secret.as_bytes(), payload)
                    {
                        reply_err(batch, req_id, 401, "unauthorized", "invalid dev auth secret");
                        return;
                    }
                    let uid = req_user_id
                        .clone()
                        .unwrap_or_else(|| format!("dev-{}", uuid_v4_from_seed(&seed, 1)));
                    let sql = format!("SELECT id FROM users WHERE id = {} LIMIT 1", sql_quote(&uid));
                    *stage = AuthDevStage::CheckUser { user_id: uid };
                    continue_io!(emit_db(st, batch, DB_OP_SELECT, "users", &sql));
                }
                AuthDevStage::CheckUser { user_id } => {
                    if cap_status != Some(200) {
                        reply_err(batch, req_id, 500, "db_error", "user lookup failed");
                        return;
                    }
                    let exists = parse_db_rows(payload).is_some_and(|r| !r.is_empty());
                    if exists {
                        *stage = AuthDevStage::ReadJwtSecret { user_id };
                        continue_io!(emit_read_secret(st, batch, b"JWT_SECRET"));
                    } else {
                        let sql = format!(
                            "INSERT INTO users (id, apple_sub, email, created_at) VALUES ({}, '', {}, {})",
                            sql_quote(&user_id),
                            sql_quote(email),
                            now_ms
                        );
                        *stage = AuthDevStage::InsertUser { user_id };
                        continue_io!(emit_db(st, batch, DB_OP_INSERT, "users", &sql));
                    }
                }
                AuthDevStage::InsertUser { user_id } => {
                    if cap_status != Some(200) {
                        reply_err(batch, req_id, 500, "db_error", "failed to create user");
                        return;
                    }
                    *stage = AuthDevStage::ReadJwtSecret { user_id };
                    continue_io!(emit_read_secret(st, batch, b"JWT_SECRET"));
                }
                AuthDevStage::ReadJwtSecret { user_id } => {
                    if cap_status != Some(200) || payload.is_empty() {
                        reply_err(batch, req_id, 500, "config_error", "JWT_SECRET not configured");
                        return;
                    }
                    let (token, exp_ms) = sign_session_jwt(&user_id, payload, now_ms);
                    let mut out = String::with_capacity(token.len() + 96);
                    out.push_str("{\"token\":");
                    write_json_str(&mut out, &token);
                    out.push_str(",\"userId\":");
                    write_json_str(&mut out, &user_id);
                    let _ = write!(out, ",\"expiresAt\":{exp_ms}}}");
                    reply_json(batch, req_id, 200, out.as_bytes());
                }
            }
        }
        Flow::AuthApple {
            identity_token,
            stage,
        } => {
            let cur_stage = core::mem::replace(stage, AuthAppleStage::FetchJwks);
            match cur_stage {
                AuthAppleStage::FetchJwks => {
                    if cap_status != Some(200) {
                        reply_err(batch, req_id, 502, "apple_jwks_error", "failed to fetch Apple JWKS");
                        return;
                    }
                    let Some(jwks) = core::str::from_utf8(payload).ok().and_then(parse_json) else {
                        reply_err(batch, req_id, 502, "apple_jwks_invalid", "invalid Apple JWKS JSON");
                        return;
                    };
                    let jwks_count = jwks.get_array("keys").map(|a| a.len()).unwrap_or(0);
                    if jwks_count == 0 {
                        reply_err(batch, req_id, 502, "apple_jwks_empty", "empty Apple JWKS");
                        return;
                    }
                    // Cryptographic RS256 signature + iss/aud/exp verification against Apple JWKS!
                    let Some(claims) = verify_rs256_jws(
                        identity_token,
                        &jwks,
                        APPLE_ISSUER,
                        APPLE_AUDIENCE,
                        now_ms,
                    ) else {
                        reply_err(
                            batch,
                            req_id,
                            401,
                            "invalid_apple_token",
                            "Apple RS256 signature or claims invalid",
                        );
                        return;
                    };
                    let Some(apple_sub) = claims.get_str("sub") else {
                        reply_err(batch, req_id, 401, "invalid_apple_token", "missing Apple sub");
                        return;
                    };
                    if !is_safe_apple_sub(apple_sub) {
                        reply_err(batch, req_id, 401, "invalid_apple_token", "unsafe Apple sub");
                        return;
                    }
                    let email = claims.get_str("email").unwrap_or("").chars().take(120).collect();
                    // Mint a fresh <= 40-char UUID user_id for new Apple users (so re-registering
                    // after `DELETE /v1/account` gets a clean, non-tombstoned DO key!).
                    let new_user_id = format!("apl-{}", uuid_v4_from_seed(&seed, 3));
                    let sql = format!(
                        "SELECT id FROM users WHERE apple_sub = {} LIMIT 1",
                        sql_quote(apple_sub)
                    );
                    *stage = AuthAppleStage::CheckUser {
                        new_user_id,
                        apple_sub: apple_sub.to_string(),
                        email,
                        jwks_count,
                    };
                    continue_io!(emit_db(st, batch, DB_OP_SELECT, "users", &sql));
                }
                AuthAppleStage::CheckUser {
                    new_user_id,
                    apple_sub,
                    email,
                    jwks_count,
                } => {
                    if cap_status != Some(200) {
                        reply_err(batch, req_id, 500, "db_error", "user lookup failed");
                        return;
                    }
                    let existing = parse_db_rows(payload)
                        .and_then(|r| r.into_iter().next())
                        .and_then(|r| r.into_iter().next());
                    if let Some(uid) = existing {
                        *stage = AuthAppleStage::ReadJwtSecret {
                            user_id: uid,
                            jwks_count,
                        };
                        continue_io!(emit_read_secret(st, batch, b"JWT_SECRET"));
                    } else {
                        let sql = format!(
                            "INSERT INTO users (id, apple_sub, email, created_at) VALUES ({}, {}, {}, {})",
                            sql_quote(&new_user_id),
                            sql_quote(&apple_sub),
                            sql_quote(&email),
                            now_ms
                        );
                        *stage = AuthAppleStage::InsertUser {
                            user_id: new_user_id,
                            jwks_count,
                        };
                        continue_io!(emit_db(st, batch, DB_OP_INSERT, "users", &sql));
                    }
                }
                AuthAppleStage::InsertUser {
                    user_id,
                    jwks_count,
                } => {
                    if cap_status != Some(200) {
                        reply_err(batch, req_id, 500, "db_error", "failed to create Apple user");
                        return;
                    }
                    *stage = AuthAppleStage::ReadJwtSecret {
                        user_id,
                        jwks_count,
                    };
                    continue_io!(emit_read_secret(st, batch, b"JWT_SECRET"));
                }
                AuthAppleStage::ReadJwtSecret {
                    user_id,
                    jwks_count,
                } => {
                    if cap_status != Some(200) || payload.is_empty() {
                        reply_err(batch, req_id, 500, "config_error", "JWT_SECRET not configured");
                        return;
                    }
                    let (token, exp_ms) = sign_session_jwt(&user_id, payload, now_ms);
                    let mut out = String::with_capacity(token.len() + 128);
                    out.push_str("{\"token\":");
                    write_json_str(&mut out, &token);
                    out.push_str(",\"userId\":");
                    write_json_str(&mut out, &user_id);
                    let _ = write!(out, ",\"appleJwksKeys\":{jwks_count},\"expiresAt\":{exp_ms}}}");
                    reply_json(batch, req_id, 200, out.as_bytes());
                }
            }
        }
        Flow::AuthRefresh { bearer, stage } => {
            let cur_stage = core::mem::replace(stage, AuthRefreshStage::ReadJwtSecret);
            match cur_stage {
                AuthRefreshStage::ReadJwtSecret => {
                    if cap_status != Some(200) || payload.is_empty() {
                        reply_err(batch, req_id, 500, "config_error", "JWT_SECRET missing");
                        return;
                    }
                    let Some(claims) = verify_session_jwt(bearer, payload, now_ms) else {
                        reply_err(batch, req_id, 401, "unauthorized", "invalid or expired token");
                        return;
                    };
                    let sql = format!(
                        "SELECT id FROM users WHERE id = {} LIMIT 1",
                        sql_quote(&claims.user_id)
                    );
                    *stage = AuthRefreshStage::CheckUser {
                        user_id: claims.user_id,
                        jwt_secret: payload.to_vec(),
                    };
                    continue_io!(emit_db(st, batch, DB_OP_SELECT, "users", &sql));
                }
                AuthRefreshStage::CheckUser {
                    user_id,
                    jwt_secret,
                } => {
                    let exists = cap_status == Some(200)
                        && parse_db_rows(payload).is_some_and(|r| !r.is_empty());
                    if !exists {
                        reply_err(batch, req_id, 401, "unauthorized", "user not found");
                        return;
                    }
                    let (token, exp_ms) = sign_session_jwt(&user_id, &jwt_secret, now_ms);
                    let mut out = String::with_capacity(token.len() + 96);
                    out.push_str("{\"token\":");
                    write_json_str(&mut out, &token);
                    out.push_str(",\"userId\":");
                    write_json_str(&mut out, &user_id);
                    let _ = write!(out, ",\"expiresAt\":{exp_ms}}}");
                    reply_json(batch, req_id, 200, out.as_bytes());
                }
            }
        }
        Flow::DeleteAccount {
            bearer,
            user_id,
            step,
        } => {
            const DEL_TABLES: &[(&str, &str)] = &[
                ("sessions", "user_id"),
                ("vocab", "user_id"),
                ("subscriptions", "user_id"),
                ("cost_events", "user_id"),
                ("usage_daily", "user_key"),
                ("users", "id"),
            ];
            if *step == 0 {
                if cap_status != Some(200) || payload.is_empty() {
                    reply_err(batch, req_id, 500, "config_error", "JWT_SECRET missing");
                    return;
                }
                let Some(claims) = verify_session_jwt(bearer, payload, now_ms) else {
                    reply_err(batch, req_id, 401, "unauthorized", "invalid or expired token");
                    return;
                };
                *user_id = claims.user_id;
                *step = 1;
                continue_io!(emit_do(
                    st,
                    batch,
                    DO_MODE_RW | DO_REQ_FLAG_CREATE,
                    "delete_user",
                    user_id,
                    b"",
                ));
            } else {
                // Fail closed on EVERY step: never report `deleted: true` if DO tombstoning or any
                // PII table deletion fails!
                if cap_status != Some(200) {
                    reply_err(batch, req_id, 500, "delete_failed", "account deletion step failed");
                    return;
                }
                if *step <= DEL_TABLES.len() {
                    let (tbl, col) = DEL_TABLES[*step - 1];
                    let val = if tbl == "usage_daily" {
                        format!("user/{user_id}")
                    } else {
                        user_id.clone()
                    };
                    let sql = format!("DELETE FROM {tbl} WHERE {col} = {}", sql_quote(&val));
                    *step += 1;
                    continue_io!(emit_db(st, batch, DB_OP_DELETE, tbl, &sql));
                } else {
                    let mut out = String::with_capacity(64);
                    out.push_str("{\"deleted\":true,\"userId\":");
                    write_json_str(&mut out, user_id);
                    out.push('}');
                    reply_json(batch, req_id, 200, out.as_bytes());
                }
            }
        }
        Flow::GetEntitlement {
            bearer,
            user_id,
            stage,
        } => {
            if *stage == 0 {
                if cap_status != Some(200) || payload.is_empty() {
                    reply_err(batch, req_id, 500, "config_error", "JWT_SECRET missing");
                    return;
                }
                let Some(claims) = verify_session_jwt(bearer, payload, now_ms) else {
                    reply_err(batch, req_id, 401, "unauthorized", "invalid or expired token");
                    return;
                };
                *user_id = claims.user_id;
                *stage = 1;
                continue_io!(emit_do(st, batch, DO_MODE_RO, "get_entitlement", user_id, b""));
            } else if cap_status == Some(200) {
                reply_json(batch, req_id, 200, payload);
            } else if err_code == Some(alakir_os_abi::CMD_ERR_NOT_FOUND) {
                let def = default_free_entitlement_json();
                reply_json(batch, req_id, 200, def.as_bytes());
            } else {
                reply_err(batch, req_id, 503, "do_error", "entitlement lookup failed");
            }
        }
        Flow::VerifySubscription {
            bearer,
            signed_tx_jws,
            user_id,
            product_id,
            tx_id,
            status,
            expires_at,
            price_micros,
            entitlement_json,
            stage,
        } => match *stage {
            0 => {
                if cap_status != Some(200) || payload.is_empty() {
                    reply_err(batch, req_id, 500, "config_error", "JWT_SECRET missing");
                    return;
                }
                let Some(claims) = verify_session_jwt(bearer, payload, now_ms) else {
                    reply_err(batch, req_id, 401, "unauthorized", "invalid or expired token");
                    return;
                };
                *user_id = claims.user_id;
                *stage = 1;
                continue_io!(emit_read_secret(st, batch, b"DEV_AUTH_SECRET"));
            }
            1 => {
                if cap_status != Some(200) || payload.is_empty() {
                    reply_err(batch, req_id, 500, "config_error", "IAP signing secret missing");
                    return;
                }
                let Some(tx_obj) = verify_hs256_jws(signed_tx_jws, payload) else {
                    reply_err(
                        batch,
                        req_id,
                        401,
                        "invalid_iap_signature",
                        "signedTransactionInfo signature verification failed",
                    );
                    return;
                };
                let Some(prod) = tx_obj.get_str("productId") else {
                    reply_err(batch, req_id, 400, "invalid_product", "productId required");
                    return;
                };
                let Some(server_price) = product_price_micros(prod) else {
                    reply_err(batch, req_id, 400, "invalid_product", "unknown productId");
                    return;
                };
                let Some(tid) = tx_obj.get_str("transactionId") else {
                    reply_err(batch, req_id, 400, "invalid_tx", "transactionId required");
                    return;
                };
                if !is_safe_id(tid) {
                    reply_err(batch, req_id, 400, "invalid_tx", "invalid transactionId");
                    return;
                }
                let st_str = tx_obj.get_str("status").unwrap_or("active");
                if !matches!(st_str, "active" | "expired" | "revoked") {
                    reply_err(batch, req_id, 400, "invalid_status", "invalid subscription status");
                    return;
                }
                let exp = tx_obj
                    .get_i64("expiresDate")
                    .or_else(|| tx_obj.get_i64("expiresAt"))
                    .unwrap_or(0);
                if st_str == "active" && exp <= (now_ms as i64) {
                    reply_err(
                        batch,
                        req_id,
                        400,
                        "expired_transaction",
                        "active subscription must have future expiresAt",
                    );
                    return;
                }
                *product_id = prod.to_string();
                *tx_id = tid.to_string();
                *status = st_str.to_string();
                *expires_at = exp;
                *price_micros = if st_str == "active" { server_price } else { 0 };
                // Deduplicate `transactionId` against `subscriptions` BEFORE updating DO or ledger!
                let sql = format!(
                    "SELECT tx_id FROM subscriptions WHERE tx_id = {} LIMIT 1",
                    sql_quote(tx_id)
                );
                *stage = 2;
                continue_io!(emit_db(st, batch, DB_OP_SELECT, "subscriptions", &sql));
            }
            2 => {
                if cap_status != Some(200) {
                    reply_err(batch, req_id, 500, "db_error", "transaction dedup lookup failed");
                    return;
                }
                let dup = parse_db_rows(payload).is_some_and(|r| !r.is_empty());
                if dup {
                    reply_err(batch, req_id, 409, "duplicate_transaction", "transaction already processed");
                    return;
                }
                let mut do_pay = String::with_capacity(128);
                do_pay.push_str("{\"status\":");
                write_json_str(&mut do_pay, status);
                do_pay.push_str(",\"productId\":");
                write_json_str(&mut do_pay, product_id);
                let _ = write!(do_pay, ",\"expiresAt\":{expires_at}}}");
                *stage = 3;
                continue_io!(emit_do(
                    st,
                    batch,
                    DO_MODE_RW | DO_REQ_FLAG_CREATE,
                    "set_subscription",
                    user_id,
                    do_pay.as_bytes(),
                ));
            }
            3 => {
                if cap_status == Some(403) {
                    reply_json(batch, req_id, 403, payload);
                    return;
                }
                if cap_status != Some(200) {
                    reply_err(batch, req_id, 400, "subscription_error", "failed to update subscription");
                    return;
                }
                *entitlement_json = core::str::from_utf8(payload).unwrap_or("{}").to_string();
                let sql = format!(
                    "INSERT INTO subscriptions (user_id, status, product_id, tx_id, expires_at, updated_at) VALUES ({}, {}, {}, {}, {}, {})",
                    sql_quote(user_id),
                    sql_quote(status),
                    sql_quote(product_id),
                    sql_quote(tx_id),
                    *expires_at,
                    now_ms
                );
                *stage = 4;
                continue_io!(emit_db(st, batch, DB_OP_INSERT, "subscriptions", &sql));
            }
            4 => {
                if cap_status != Some(200) {
                    reply_err(batch, req_id, 500, "db_error", "failed to record subscription");
                    return;
                }
                if *price_micros == 0 {
                    reply_json(batch, req_id, 200, entitlement_json.as_bytes());
                    return;
                }
                let rev_id = uuid_v4_from_seed(&seed, 9);
                let sql = format!(
                    "INSERT INTO revenue_events (id, user_id, source, product_id, amount_micros, created_at) VALUES ({}, {}, 'apple_iap', {}, {}, {})",
                    sql_quote(&rev_id),
                    sql_quote(user_id),
                    sql_quote(product_id),
                    *price_micros,
                    now_ms
                );
                *stage = 5;
                continue_io!(emit_db(st, batch, DB_OP_INSERT, "revenue_events", &sql));
            }
            _ => {
                if cap_status != Some(200) {
                    reply_err(batch, req_id, 500, "db_error", "failed to record revenue event");
                    return;
                }
                reply_json(batch, req_id, 200, entitlement_json.as_bytes());
            }
        },
        Flow::LiveToken {
            bearer,
            user_id,
            live_session_id,
            remaining_today,
            upstream_token,
            upstream_exp,
            stage,
        } => match *stage {
            0 => {
                if cap_status != Some(200) || payload.is_empty() {
                    reply_err(batch, req_id, 500, "config_error", "JWT_SECRET missing");
                    return;
                }
                let Some(claims) = verify_session_jwt(bearer, payload, now_ms) else {
                    reply_err(batch, req_id, 401, "unauthorized", "invalid or expired token");
                    return;
                };
                *user_id = claims.user_id;
                *stage = 1;
                continue_io!(emit_do(
                    st,
                    batch,
                    DO_MODE_RW | DO_REQ_FLAG_CREATE,
                    "consume_quota",
                    user_id,
                    b"live",
                ));
            }
            1 => {
                if cap_status == Some(429) || cap_status == Some(403) {
                    reply_json(batch, req_id, cap_status.unwrap(), payload);
                    return;
                }
                if cap_status != Some(200) {
                    reply_err(batch, req_id, 503, "quota_error", "live quota check failed");
                    return;
                }
                *remaining_today = core::str::from_utf8(payload)
                    .ok()
                    .and_then(parse_json)
                    .and_then(|v| v.get_i64("remaining"))
                    .unwrap_or(0);
                let body = format!(
                    "{{\"uses\":1,\"liveConnectConstraints\":{{\"model\":\"models/{LIVE_MODEL}\"}}}}"
                );
                *stage = 2;
                continue_io!(emit_egress(
                    st,
                    batch,
                    EGRESS_METHOD_POST,
                    b"generativelanguage.googleapis.com",
                    "/v1beta/auth_tokens",
                    body.as_bytes(),
                ));
            }
            2 => {
                let parsed = if cap_status == Some(200) {
                    core::str::from_utf8(payload).ok().and_then(parse_json)
                } else {
                    None
                };
                let tok_opt = parsed
                    .as_ref()
                    .and_then(|v| v.get_str("name").or_else(|| v.get_str("token")))
                    .filter(|s| !s.is_empty());
                let Some(tok_str) = tok_opt else {
                    *stage = 3;
                    continue_io!(emit_do(
                        st,
                        batch,
                        DO_MODE_RW | DO_REQ_FLAG_CREATE,
                        "refund_quota",
                        user_id,
                        b"live",
                    ));
                    return;
                };
                *upstream_token = tok_str.to_string();
                *upstream_exp = parsed
                    .as_ref()
                    .and_then(|v| v.get_str("expireTime"))
                    .unwrap_or("")
                    .to_string();
                let sql = format!(
                    "INSERT INTO cost_events (id, user_id, kind, model, prompt_tok, output_tok, duration_secs, cost_micros, created_at) VALUES ({}, {}, 'live', {}, 0, 0, 300, {}, {})",
                    sql_quote(live_session_id),
                    sql_quote(user_id),
                    sql_quote(LIVE_MODEL),
                    PROVISIONAL_LIVE_COST_MICROS,
                    now_ms
                );
                *stage = 4;
                continue_io!(emit_db(st, batch, DB_OP_INSERT, "cost_events", &sql));
            }
            3 => {
                reply_err(batch, req_id, 502, "gemini_upstream_error", "live token mint failed");
            }
            _ => {
                if cap_status != Some(200) {
                    reply_err(batch, req_id, 500, "db_error", "failed to log live cost event");
                    return;
                }
                let mut out = String::with_capacity(256);
                out.push_str("{\"token\":");
                write_json_str(&mut out, upstream_token);
                out.push_str(",\"model\":");
                write_json_str(&mut out, LIVE_MODEL);
                out.push_str(",\"liveSessionId\":");
                write_json_str(&mut out, live_session_id);
                out.push_str(",\"expiresAt\":");
                write_json_str(&mut out, upstream_exp);
                let _ = write!(out, ",\"remainingToday\":{remaining_today}}}");
                reply_json(batch, req_id, 200, out.as_bytes());
            }
        },
        Flow::LiveUsage {
            bearer,
            user_id,
            live_session_id,
            duration_secs,
            cost_micros,
            stage,
        } => {
            if *stage == 0 {
                if cap_status != Some(200) || payload.is_empty() {
                    reply_err(batch, req_id, 500, "config_error", "JWT_SECRET missing");
                    return;
                }
                let Some(claims) = verify_session_jwt(bearer, payload, now_ms) else {
                    reply_err(batch, req_id, 401, "unauthorized", "invalid or expired token");
                    return;
                };
                *user_id = claims.user_id;
                let sql = format!(
                    "UPDATE cost_events SET duration_secs = {}, cost_micros = {} WHERE id = {} AND user_id = {} AND kind = 'live'",
                    *duration_secs,
                    *cost_micros,
                    sql_quote(live_session_id),
                    sql_quote(user_id)
                );
                *stage = 1;
                continue_io!(emit_db(st, batch, DB_OP_UPDATE, "cost_events", &sql));
            } else if cap_status == Some(200) {
                let affected = core::str::from_utf8(payload)
                    .ok()
                    .and_then(parse_json)
                    .and_then(|v| v.get_i64("affected"))
                    .unwrap_or(0);
                if affected == 0 {
                    reply_err(batch, req_id, 404, "not_found", "live session not found");
                    return;
                }
                let body = format!(
                    "{{\"ok\":true,\"durationSecs\":{duration_secs},\"costMicros\":{cost_micros}}}"
                );
                reply_json(batch, req_id, 200, body.as_bytes());
            } else {
                reply_err(batch, req_id, 500, "db_error", "failed to update live usage");
            }
        }
        Flow::GeminiGenerate {
            bearer,
            user_id,
            model,
            clean_body,
            upstream_resp,
            stage,
        } => match *stage {
            0 => {
                if cap_status != Some(200) || payload.is_empty() {
                    reply_err(batch, req_id, 500, "config_error", "JWT_SECRET missing");
                    return;
                }
                let Some(claims) = verify_session_jwt(bearer, payload, now_ms) else {
                    reply_err(batch, req_id, 401, "unauthorized", "invalid or expired token");
                    return;
                };
                *user_id = claims.user_id;
                *stage = 1;
                continue_io!(emit_do(
                    st,
                    batch,
                    DO_MODE_RW | DO_REQ_FLAG_CREATE,
                    "consume_quota",
                    user_id,
                    b"drill",
                ));
            }
            1 => {
                if cap_status == Some(429) || cap_status == Some(403) {
                    reply_json(batch, req_id, cap_status.unwrap(), payload);
                    return;
                }
                if cap_status != Some(200) {
                    reply_err(batch, req_id, 503, "quota_error", "drill quota check failed");
                    return;
                }
                let path = format!("/v1beta/models/{model}:generateContent");
                *stage = 2;
                continue_io!(emit_egress(
                    st,
                    batch,
                    EGRESS_METHOD_POST,
                    b"generativelanguage.googleapis.com",
                    &path,
                    clean_body.as_bytes(),
                ));
            }
            2 => {
                if cap_status != Some(200) {
                    *stage = 3;
                    continue_io!(emit_do(
                        st,
                        batch,
                        DO_MODE_RW | DO_REQ_FLAG_CREATE,
                        "refund_quota",
                        user_id,
                        b"drill",
                    ));
                    return;
                }
                *upstream_resp = payload.to_vec();
                let usage = core::str::from_utf8(payload)
                    .ok()
                    .and_then(parse_json)
                    .map(|v| extract_usage_metadata(&v))
                    .unwrap_or_default();
                let cost = compute_generate_cost_micros(
                    model,
                    usage.prompt_tokens,
                    usage.output_tokens,
                );
                let ev_id = uuid_v4_from_seed(&seed, 17);
                let sql = format!(
                    "INSERT INTO cost_events (id, user_id, kind, model, prompt_tok, output_tok, duration_secs, cost_micros, created_at) VALUES ({}, {}, 'generate', {}, {}, {}, 0, {}, {})",
                    sql_quote(&ev_id),
                    sql_quote(user_id),
                    sql_quote(model),
                    usage.prompt_tokens,
                    usage.output_tokens,
                    cost,
                    now_ms
                );
                *stage = 4;
                continue_io!(emit_db(st, batch, DB_OP_INSERT, "cost_events", &sql));
            }
            3 => {
                reply_err(
                    batch,
                    req_id,
                    502,
                    "gemini_upstream_error",
                    "upstream Gemini generateContent failed",
                );
            }
            _ => {
                if cap_status != Some(200) {
                    reply_err(batch, req_id, 500, "db_error", "failed to log generate cost event");
                    return;
                }
                reply_json(batch, req_id, 200, upstream_resp);
            }
        },
        Flow::SyncGet {
            bearer,
            user_id,
            since_rev,
            limit,
            sessions_rows,
            stage,
        } => match *stage {
            0 => {
                if cap_status != Some(200) || payload.is_empty() {
                    reply_err(batch, req_id, 500, "config_error", "JWT_SECRET missing");
                    return;
                }
                let Some(claims) = verify_session_jwt(bearer, payload, now_ms) else {
                    reply_err(batch, req_id, 401, "unauthorized", "invalid or expired token");
                    return;
                };
                *user_id = claims.user_id;
                let sql = format!(
                    "SELECT id, rev, deleted, payload, updated_at FROM sessions WHERE user_id = {} ORDER BY rev ASC",
                    sql_quote(user_id)
                );
                *stage = 1;
                continue_io!(emit_db(st, batch, DB_OP_SELECT, "sessions", &sql));
            }
            1 => {
                if cap_status != Some(200) {
                    reply_err(batch, req_id, 500, "db_error", "failed to read sessions");
                    return;
                }
                let Some(rows) = parse_db_rows(payload) else {
                    reply_err(batch, req_id, 500, "db_parse_error", "malformed sessions response");
                    return;
                };
                *sessions_rows = rows;
                let sql = format!(
                    "SELECT id, rev, deleted, payload, updated_at FROM vocab WHERE user_id = {} ORDER BY rev ASC",
                    sql_quote(user_id)
                );
                *stage = 2;
                continue_io!(emit_db(st, batch, DB_OP_SELECT, "vocab", &sql));
            }
            _ => {
                if cap_status != Some(200) {
                    reply_err(batch, req_id, 500, "db_error", "failed to read vocab");
                    return;
                }
                let Some(vocab_rows) = parse_db_rows(payload) else {
                    reply_err(batch, req_id, 500, "db_parse_error", "malformed vocab response");
                    return;
                };
                // Advance `latest_rev` ONLY from actually emitted items (never skip unreturned
                // paginated rows!), and compute safe cursor when either stream is truncated.
                let mut sess_json = String::from("[");
                let mut s_cnt = 0usize;
                let mut s_max_rev = *since_rev;
                let mut s_more = false;
                for row in sessions_rows.iter() {
                    if row.len() < 5 {
                        continue;
                    }
                    let rev = row[1].parse::<i64>().unwrap_or(0);
                    if rev <= *since_rev {
                        continue;
                    }
                    if s_cnt >= *limit {
                        s_more = true;
                        break;
                    }
                    if s_cnt > 0 {
                        sess_json.push(',');
                    }
                    let deleted = row[2] != "0";
                    let updated = row[4].parse::<i64>().unwrap_or(0);
                    sess_json.push_str("{\"id\":");
                    write_json_str(&mut sess_json, &row[0]);
                    let _ = write!(
                        sess_json,
                        ",\"rev\":{rev},\"deleted\":{deleted},\"updatedAt\":{updated},\"payload\":"
                    );
                    if parse_json(&row[3]).is_some() {
                        sess_json.push_str(&row[3]);
                    } else {
                        write_json_str(&mut sess_json, &row[3]);
                    }
                    sess_json.push('}');
                    s_max_rev = s_max_rev.max(rev);
                    s_cnt += 1;
                }
                sess_json.push(']');

                let mut vocab_json = String::from("[");
                let mut v_cnt = 0usize;
                let mut v_max_rev = *since_rev;
                let mut v_more = false;
                for row in &vocab_rows {
                    if row.len() < 5 {
                        continue;
                    }
                    let rev = row[1].parse::<i64>().unwrap_or(0);
                    if rev <= *since_rev {
                        continue;
                    }
                    if v_cnt >= *limit {
                        v_more = true;
                        break;
                    }
                    if v_cnt > 0 {
                        vocab_json.push(',');
                    }
                    let deleted = row[2] != "0";
                    let updated = row[4].parse::<i64>().unwrap_or(0);
                    vocab_json.push_str("{\"id\":");
                    write_json_str(&mut vocab_json, &row[0]);
                    let _ = write!(
                        vocab_json,
                        ",\"rev\":{rev},\"deleted\":{deleted},\"updatedAt\":{updated},\"payload\":"
                    );
                    if parse_json(&row[3]).is_some() {
                        vocab_json.push_str(&row[3]);
                    } else {
                        write_json_str(&mut vocab_json, &row[3]);
                    }
                    vocab_json.push('}');
                    v_max_rev = v_max_rev.max(rev);
                    v_cnt += 1;
                }
                vocab_json.push(']');

                let has_more = s_more || v_more;
                let latest_rev = if s_more && v_more {
                    s_max_rev.min(v_max_rev)
                } else if s_more {
                    s_max_rev
                } else if v_more {
                    v_max_rev
                } else {
                    s_max_rev.max(v_max_rev)
                };

                let body = format!(
                    "{{\"latestRev\":{latest_rev},\"hasMore\":{has_more},\"sessions\":{sess_json},\"vocab\":{vocab_json}}}"
                );
                reply_json(batch, req_id, 200, body.as_bytes());
            }
        },
        Flow::SyncPost {
            bearer,
            user_id,
            items,
            next_rev,
            end_rev,
            idx,
            stage,
        } => match *stage {
            0 => {
                if cap_status != Some(200) || payload.is_empty() {
                    reply_err(batch, req_id, 500, "config_error", "JWT_SECRET missing");
                    return;
                }
                let Some(claims) = verify_session_jwt(bearer, payload, now_ms) else {
                    reply_err(batch, req_id, 401, "unauthorized", "invalid or expired token");
                    return;
                };
                *user_id = claims.user_id;
                if items.is_empty() {
                    reply_json(batch, req_id, 200, b"{\"rev\":0,\"applied\":0}");
                    return;
                }
                let cnt = items.len().to_string();
                *stage = 1;
                continue_io!(emit_do(
                    st,
                    batch,
                    DO_MODE_RW | DO_REQ_FLAG_CREATE,
                    "next_sync_rev",
                    user_id,
                    cnt.as_bytes(),
                ));
            }
            1 => {
                if cap_status == Some(403) {
                    reply_json(batch, req_id, 403, payload);
                    return;
                }
                if cap_status != Some(200) {
                    reply_err(batch, req_id, 503, "sync_rev_error", "failed to allocate sync rev");
                    return;
                }
                let parsed = core::str::from_utf8(payload).ok().and_then(parse_json);
                *next_rev = parsed.as_ref().and_then(|v| v.get_i64("startRev")).unwrap_or(1);
                *end_rev = parsed.as_ref().and_then(|v| v.get_i64("endRev")).unwrap_or(*next_rev);
                let item = &items[0];
                let tbl = if item.is_vocab { "vocab" } else { "sessions" };
                let del_i = if item.deleted { 1 } else { 0 };
                let sql = format!(
                    "INSERT INTO {tbl} (id, user_id, rev, deleted, payload, updated_at) VALUES ({}, {}, {}, {del_i}, {}, {})",
                    sql_quote(&item.id),
                    sql_quote(user_id),
                    *next_rev,
                    sql_quote(&item.payload),
                    now_ms
                );
                *idx = 1;
                *stage = 2;
                continue_io!(emit_db(st, batch, DB_OP_INSERT, tbl, &sql));
            }
            _ => {
                if cap_status != Some(200) {
                    let applied = idx.saturating_sub(1);
                    let body = format!(
                        "{{\"error\":\"db_error\",\"message\":\"sync write failed\",\"applied\":{applied}}}"
                    );
                    reply_json(batch, req_id, 500, body.as_bytes());
                    return;
                }
                if *idx < items.len() {
                    let rev = *next_rev + (*idx as i64);
                    let item = &items[*idx];
                    let tbl = if item.is_vocab { "vocab" } else { "sessions" };
                    let del_i = if item.deleted { 1 } else { 0 };
                    let sql = format!(
                        "INSERT INTO {tbl} (id, user_id, rev, deleted, payload, updated_at) VALUES ({}, {}, {}, {del_i}, {}, {})",
                        sql_quote(&item.id),
                        sql_quote(user_id),
                        rev,
                        sql_quote(&item.payload),
                        now_ms
                    );
                    *idx += 1;
                    continue_io!(emit_db(st, batch, DB_OP_INSERT, tbl, &sql));
                } else {
                    let body = format!("{{\"rev\":{end_rev},\"applied\":{}}}", items.len());
                    reply_json(batch, req_id, 200, body.as_bytes());
                }
            }
        },
        Flow::AdminMetrics {
            provided_key,
            users_count,
            cost_micros,
            cost_events,
            revenue_micros,
            revenue_events,
            live_uses,
            drill_uses,
            stage,
        } => match *stage {
            0 => {
                if cap_status != Some(200)
                    || payload.is_empty()
                    || provided_key.is_empty()
                    || !ct_eq(provided_key.as_bytes(), payload)
                {
                    reply_err(batch, req_id, 401, "unauthorized", "invalid admin key");
                    return;
                }
                *stage = 1;
                continue_io!(emit_db(st, batch, DB_OP_SELECT, "users", "SELECT id FROM users"));
            }
            1 => {
                if cap_status != Some(200) {
                    reply_err(batch, req_id, 500, "db_error", "metrics users query failed");
                    return;
                }
                let Some(rows) = parse_db_rows(payload) else {
                    reply_err(batch, req_id, 500, "db_parse_error", "malformed users metrics");
                    return;
                };
                *users_count = rows.len();
                *stage = 2;
                continue_io!(emit_db(
                    st,
                    batch,
                    DB_OP_SELECT,
                    "cost_events",
                    "SELECT cost_micros FROM cost_events",
                ));
            }
            2 => {
                if cap_status != Some(200) {
                    reply_err(batch, req_id, 500, "db_error", "metrics cost_events query failed");
                    return;
                }
                let Some(rows) = parse_db_rows(payload) else {
                    reply_err(batch, req_id, 500, "db_parse_error", "malformed cost metrics");
                    return;
                };
                *cost_events = rows.len();
                for r in rows {
                    if let Some(c) = r.first().and_then(|s| s.parse::<i64>().ok()) {
                        *cost_micros = cost_micros.saturating_add(c);
                    }
                }
                *stage = 3;
                continue_io!(emit_db(
                    st,
                    batch,
                    DB_OP_SELECT,
                    "revenue_events",
                    "SELECT amount_micros FROM revenue_events",
                ));
            }
            3 => {
                if cap_status != Some(200) {
                    reply_err(batch, req_id, 500, "db_error", "metrics revenue_events query failed");
                    return;
                }
                let Some(rows) = parse_db_rows(payload) else {
                    reply_err(batch, req_id, 500, "db_parse_error", "malformed revenue metrics");
                    return;
                };
                *revenue_events = rows.len();
                for r in rows {
                    if let Some(c) = r.first().and_then(|s| s.parse::<i64>().ok()) {
                        *revenue_micros = revenue_micros.saturating_add(c);
                    }
                }
                *stage = 4;
                continue_io!(emit_db(
                    st,
                    batch,
                    DB_OP_SELECT,
                    "usage_daily",
                    "SELECT kind, delta FROM usage_daily",
                ));
            }
            _ => {
                if cap_status != Some(200) {
                    reply_err(batch, req_id, 500, "db_error", "metrics usage_daily query failed");
                    return;
                }
                let Some(rows) = parse_db_rows(payload) else {
                    reply_err(batch, req_id, 500, "db_parse_error", "malformed usage metrics");
                    return;
                };
                for r in rows {
                    if r.len() >= 2 {
                        let d = r[1].parse::<i64>().unwrap_or(0);
                        if r[0] == "live" {
                            *live_uses = live_uses.saturating_add(d);
                        } else {
                            *drill_uses = drill_uses.saturating_add(d);
                        }
                    }
                }
                let day = utc_day_from_ms(now_ms);
                let net_micros = revenue_micros.saturating_sub(*cost_micros);
                let body = format!(
                    "{{\"day\":\"{day}\",\"users\":{users_count},\"costEvents\":{cost_events},\"costMicros\":{cost_micros},\"revenueEvents\":{revenue_events},\"revenueMicros\":{revenue_micros},\"netMicros\":{net_micros},\"liveUses\":{live_uses},\"drillUses\":{drill_uses}}}"
                );
                reply_json(batch, req_id, 200, body.as_bytes());
            }
        },
        Flow::AdminRevenue {
            provided_key,
            user_id,
            source,
            product_id,
            amount_micros,
            rev_id,
            stage,
        } => {
            if *stage == 0 {
                if cap_status != Some(200)
                    || payload.is_empty()
                    || provided_key.is_empty()
                    || !ct_eq(provided_key.as_bytes(), payload)
                {
                    reply_err(batch, req_id, 401, "unauthorized", "invalid admin key");
                    return;
                }
                let sql = format!(
                    "INSERT INTO revenue_events (id, user_id, source, product_id, amount_micros, created_at) VALUES ({}, {}, {}, {}, {}, {})",
                    sql_quote(rev_id),
                    sql_quote(user_id),
                    sql_quote(source),
                    sql_quote(product_id),
                    *amount_micros,
                    now_ms
                );
                *stage = 1;
                continue_io!(emit_db(st, batch, DB_OP_INSERT, "revenue_events", &sql));
            } else if cap_status == Some(200) {
                let mut out = String::with_capacity(96);
                out.push_str("{\"ok\":true,\"id\":");
                write_json_str(&mut out, rev_id);
                let _ = write!(out, ",\"amountMicros\":{amount_micros}}}");
                reply_json(batch, req_id, 200, out.as_bytes());
            } else {
                reply_err(batch, req_id, 500, "db_error", "failed to record revenue");
            }
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn alakir_step_api(ptr: u32, len: u32) -> u64 {
    unsafe {
        IO.step(ptr, len, |event, batch| {
            let st = &mut *API_STATE.get();
            if let Some(req) = event.as_http_req() {
                // Fail closed on missing v2 runtime clock or CSPRNG seed (never mint JWTs or UUIDs
                // with `now_unix_ms == 0` or zeroed entropy).
                let (Some(now_unix_ms), Some(rand_seed)) = (req.now_unix_ms, req.rand_seed) else {
                    reply_err(batch, req.req_id, 501, "v2_ctx_required", "v2 clock/rng required");
                    return;
                };
                if now_unix_ms == 0 {
                    reply_err(batch, req.req_id, 503, "clock_unavailable", "invalid wall clock");
                    return;
                }
                handle_http_req(
                    st,
                    batch,
                    req.req_id,
                    req.method,
                    req.path,
                    req.headers,
                    req.body,
                    now_unix_ms,
                    rand_seed,
                );
            } else if let ActorInput::UserCapDone {
                io_id,
                status,
                payload,
            } = event
            {
                handle_cap_result(st, batch, io_id, Some(status), payload, None);
            } else if let ActorInput::CmdErr { io_id, code } = event {
                handle_cap_result(st, batch, io_id, None, b"", Some(code));
            }
        })
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn alakir_healthcheck_api() -> u32 {
    1
}

#[cfg(test)]
mod tests {
    use super::crypto::*;
    use super::json::*;
    use super::pricing::*;
    use super::user_state_do::*;

    #[test]
    fn sha256_and_hmac_rfc_vectors() {
        let h = sha256(b"abc");
        assert_eq!(
            h,
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d,
                0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10,
                0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
            ]
        );
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            mac,
            [
                0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08,
                0x95, 0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec,
                0x58, 0xb9, 0x64, 0xec, 0x38, 0x43,
            ]
        );
        assert!(ct_eq(b"secret", b"secret"));
        assert!(!ct_eq(b"secret", b"secre"));
        assert!(!ct_eq(b"secret", b"secret1"));
    }

    #[test]
    fn hs256_jwt_roundtrip_expiry_empty_secret_and_tamper() {
        let now_ms = 1_760_000_000_000u64;
        let secret = b"katari-super-secret-jwt-key-2026";
        let (tok, exp_ms) = sign_session_jwt("user_alice_42", secret, now_ms);
        assert_eq!(exp_ms, (now_ms as i64 / 1000 + SESSION_TTL_SECS) * 1000);

        let claims = verify_session_jwt(&tok, secret, now_ms + 10_000).expect("valid jwt");
        assert_eq!(claims.user_id, "user_alice_42");

        // Empty secret & zero clock fail closed!
        assert!(verify_session_jwt(&tok, b"", now_ms + 10_000).is_none());
        assert!(verify_session_jwt(&tok, secret, 0).is_none());
        // Wrong secret fails closed.
        assert!(verify_session_jwt(&tok, b"wrong-secret", now_ms + 10_000).is_none());
        // Expired token fails closed.
        assert!(verify_session_jwt(&tok, secret, (exp_ms as u64) + 1000).is_none());
        // Tampered payload fails closed.
        let mut tampered = tok.into_bytes();
        let last = tampered.len() - 1;
        tampered[last] = if tampered[last] == b'a' { b'b' } else { b'a' };
        let tampered_str = String::from_utf8(tampered).unwrap();
        assert!(verify_session_jwt(&tampered_str, secret, now_ms + 10_000).is_none());
    }

    #[test]
    fn utc_day_uuid_and_id_bounds() {
        assert_eq!(utc_day_from_ms(1_768_478_400_000), "2026-01-15");
        assert_eq!(utc_day_from_ms(0), "1970-01-01");
        let u1 = uuid_v4_from_seed(&[0x5a; 32], 1);
        let u2 = uuid_v4_from_seed(&[0x5a; 32], 2);
        assert_eq!(u1.len(), 36);
        assert_ne!(u1, u2);
        assert_eq!(&u1[14..15], "4");
        assert!(is_safe_id(&"a".repeat(48)));
        assert!(!is_safe_id(&"a".repeat(49)));
        assert!(is_safe_apple_sub("001234.abcdef0123456789.1234"));
    }

    #[test]
    fn gemini_sanitizer_mandatory_cfg_json_strict_ints_and_pricing() {
        // Even when generationConfig is omitted, maxOutputTokens MUST be emitted & bounded!
        let minimal = r#"{"contents":[{"role":"user","parts":[{"text":"こんにちは"}]}]}"#.as_bytes();
        let clean_min = sanitize_gemini_body(minimal).expect("valid minimal");
        let v_min = parse_json(&clean_min).unwrap();
        assert_eq!(
            v_min.get("generationConfig").and_then(|c| c.get_i64("maxOutputTokens")),
            Some(1024)
        );

        let raw = r#"{"contents":[{"role":"user","parts":[{"text":"こんにちは","inlineData":{"data":"evil"}}]}],"tools":[{"googleSearch":{}}],"generationConfig":{"temperature":9.0,"maxOutputTokens":999999,"responseMimeType":"application/json"}}"#.as_bytes();
        let clean = sanitize_gemini_body(raw).expect("valid body");
        assert!(!clean.contains("tools"));
        assert!(!clean.contains("inlineData"));
        let v = parse_json(&clean).unwrap();
        let cfg = v.get("generationConfig").unwrap();
        assert_eq!(cfg.get_i64("maxOutputTokens"), Some(MAX_OUTPUT_TOKENS));
        assert_eq!(cfg.get_f64("temperature"), Some(2.0));

        // Leading zero JSON rejected, float not truncated by get_i64, >15 KiB rejected.
        assert!(parse_json("01").is_none());
        let fv = parse_json(r#"{"n":1.9,"big":999999999999999999999}"#).unwrap();
        assert_eq!(fv.get_i64("n"), None);
        assert_eq!(fv.get_i64("big"), None);
        let huge = vec![b'a'; MAX_GEMINI_BODY_BYTES + 1];
        assert!(sanitize_gemini_body(&huge).is_err());

        assert_eq!(compute_generate_cost_micros("gemini-2.5-flash", 1000, 500), 1550);
        assert_eq!(compute_live_cost_micros(60), 60 * 384);
        assert_eq!(product_price_micros("com.katari.pro.monthly"), Some(9_990_000));
        assert_eq!(product_price_micros("evil.product"), None);
    }

    #[test]
    fn user_state_do_roundtrip_corrupt_reject_and_no_lifetime_zero_exp() {
        assert!(UserState::decode(b"not-json").is_none());
        let mut st = UserState::default();
        st.rollover_day("2026-04-01");
        st.live_used = 2;
        st.rev = 7;
        st.sub_status = "active".to_string();
        st.product_id = "pro.monthly".to_string();
        // expires_at == 0 MUST NOT grant lifetime Pro!
        st.expires_at = 0;
        assert!(!st.is_pro(1_760_000_000_000));
        st.expires_at = 2_000_000_000_000;
        let enc = st.encode();
        let dec = UserState::decode(enc.as_bytes()).expect("valid state");
        assert_eq!(dec, st);
        assert!(dec.is_pro(1_760_000_000_000));
        let mut next_day = dec;
        next_day.rollover_day("2026-04-02");
        assert_eq!(next_day.live_used, 0);
        assert_eq!(next_day.rev, 7);
    }

    #[test]
    fn rs256_jws_verifies_2048bit_rsa_and_rejects_tamper_aud_exp() {
        let jwks = parse_json(
            r#"{"keys":[{"kid":"k1","kty":"RSA","n":"jQ_KrHRpNZuBcfqwLNI1CIH8Hjiabfz4rg4Sex3U8YZoCnNcAuhb89KhBwmT9hQy-3piZMEew-LOg7HL_RaVetvN1f2coRN805OXJxiU2vsmcaE4cFx4e0nUZ2UoZRjyVypuv-GRc96NPxxGj1SHUVeC4NNFwaC0FwShcG69s0LLpoI58TmxbbrrJISpzzGnivccbA-7aI_hNA7pFYEd4WqDa4zbP7VJUEY40ZfSxxDpC_FilzwW4rh4TxBtpjOhBBc8UEdNeEpQD_ghOj3TIyEKySOBsVSHMTflLno2oIPgRYAWwc0JO02U4isCwzsHFKTFkAZ_pIYM5-OdhHcwgw","e":"AQAB"}]}"#,
        )
        .unwrap();
        let tok = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIn0.eyJpc3MiOiJodHRwczovL2FwcGxlaWQuYXBwbGUuY29tIiwiYXVkIjoiY29tLmthdGFyaS5hcHAiLCJzdWIiOiIwMDEyMzQuYWJjLjU2NzgiLCJleHAiOjIwMDAwMDAwMDB9.YJgShE6FniuMC_LBYOOClscZOCrOsvCknTeNdLn9jyZQXtvmePSnzTcaEqrBoSskac_8x1aBNJCk34hCM9BeHb2blaLAYf9EHZSGNmNpkfo0t12Gr2QK7f51xrIH3EcyoX9RlcTLILEybZ57x0KfC_FwflDZgKDTmF9BXiWnlOFg8p5CMFWSrJCjGTxvy8RZ5ou-kH1fkjmUSI5EQ9Y0IdYX0TplkZYS8yuB-HSax0uiFbec_lTjDGXb7Szx1vc2HdTCw0H3jRtOOOUScYTaJmrwF1rOaap8v0RvZnwcixl1_z7iTEELeNVqXsmbZ1B24B7NhhhiWaLtMcHMmkmCfQ";
        let now_ms = 1_760_000_000_000u64;
        let claims = verify_rs256_jws(tok, &jwks, APPLE_ISSUER, APPLE_AUDIENCE, now_ms)
            .expect("valid 2048-bit RS256");
        assert_eq!(claims.get_str("sub"), Some("001234.abc.5678"));
        // Wrong audience -> rejected
        assert!(verify_rs256_jws(tok, &jwks, APPLE_ISSUER, "com.other.app", now_ms).is_none());
        // Expired -> rejected
        assert!(verify_rs256_jws(tok, &jwks, APPLE_ISSUER, APPLE_AUDIENCE, 2_000_000_001_000).is_none());
        // Tampered signature -> rejected
        let mut bad = tok.to_string().into_bytes();
        let last = bad.len() - 1;
        bad[last] = if bad[last] == b'Q' { b'R' } else { b'Q' };
        let bad_str = String::from_utf8(bad).unwrap();
        assert!(verify_rs256_jws(&bad_str, &jwks, APPLE_ISSUER, APPLE_AUDIENCE, now_ms).is_none());
    }
}
