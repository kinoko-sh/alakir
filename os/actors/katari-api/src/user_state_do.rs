//! `do.user_state` Durable Object (`export = "user_state"`, key pattern `user/<userId>`).
//!
//! Owns strongly-consistent per-user state persisted in Mini-Neon `_do` (atomic across SMP
//! workers via `DoKeyLock`):
//! - Monotonic cross-device sync revision (`sync_rev`)
//! - UTC-day-scoped `live` and `drill` quota counters with automatic midnight rollover
//! - Active Pro subscription state & expiry
//! - Row-scoped (`user_key = $self`) audit inserts into `usage_daily` on quota consumption

use std::fmt::Write as _;

use alakir_os_abi::{ActorInput, DB_OP_INSERT, TAG_CMD_QUERY_DB};
use alakir_os_abi::guest::WasmCell;

use crate::crypto::utc_day_from_ms;
use crate::json::{parse_json, sql_quote, write_json_str};
use crate::pricing::{
    FREE_DAILY_DRILL_LIMIT, FREE_DAILY_LIVE_LIMIT, PRO_DAILY_DRILL_LIMIT, PRO_DAILY_LIVE_LIMIT,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserState {
    pub rev: i64,
    pub day: String,
    pub live_used: i64,
    pub drill_used: i64,
    pub sub_status: String,
    pub product_id: String,
    pub expires_at: i64,
    pub deleted: bool,
}

impl Default for UserState {
    fn default() -> Self {
        Self {
            rev: 0,
            day: String::new(),
            live_used: 0,
            drill_used: 0,
            sub_status: "none".to_string(),
            product_id: String::new(),
            expires_at: 0,
            deleted: false,
        }
    }
}

impl UserState {
    /// Decode persisted DO state strictly: empty bytes => fresh default; non-empty corrupt bytes
    /// => `None` (fail closed instead of silently clearing `deleted`, `rev`, or daily quotas).
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.is_empty() {
            return Some(Self::default());
        }
        let s = core::str::from_utf8(raw).ok()?;
        let v = parse_json(s)?;
        Some(Self {
            rev: v.get_i64("rev").unwrap_or(0).max(0),
            day: v.get_str("day").unwrap_or("").to_string(),
            live_used: v.get_i64("live").unwrap_or(0).max(0),
            drill_used: v.get_i64("drill").unwrap_or(0).max(0),
            sub_status: v.get_str("sub").unwrap_or("none").to_string(),
            product_id: v.get_str("prod").unwrap_or("").to_string(),
            expires_at: v.get_i64("exp").unwrap_or(0).max(0),
            deleted: v.get_bool("del").unwrap_or(false),
        })
    }

    pub fn encode(&self) -> String {
        let mut out = String::with_capacity(160);
        let _ = write!(out, "{{\"rev\":{},\"day\":", self.rev);
        write_json_str(&mut out, &self.day);
        let _ = write!(
            out,
            ",\"live\":{},\"drill\":{},\"sub\":",
            self.live_used, self.drill_used
        );
        write_json_str(&mut out, &self.sub_status);
        out.push_str(",\"prod\":");
        write_json_str(&mut out, &self.product_id);
        let _ = write!(out, ",\"exp\":{},\"del\":{}}}", self.expires_at, self.deleted);
        out
    }

    pub fn rollover_day(&mut self, today: &str) {
        if self.day != today {
            self.day = today.to_string();
            self.live_used = 0;
            self.drill_used = 0;
        }
    }

    pub fn is_pro(&self, now_unix_ms: u64) -> bool {
        if self.deleted || self.sub_status != "active" {
            return false;
        }
        // Strictly require a future expiry timestamp (never treat `expires_at == 0` as lifetime Pro).
        self.expires_at > (now_unix_ms as i64)
    }

    pub fn entitlement_json(&self, now_unix_ms: u64, today: &str) -> String {
        let is_pro = self.is_pro(now_unix_ms);
        let tier = if is_pro { "pro" } else { "free" };
        let status = if is_pro {
            "active"
        } else if self.sub_status == "active" && self.expires_at > 0 {
            "expired"
        } else {
            self.sub_status.as_str()
        };
        let live_limit = if is_pro {
            PRO_DAILY_LIVE_LIMIT
        } else {
            FREE_DAILY_LIVE_LIMIT
        };
        let drill_limit = if is_pro {
            PRO_DAILY_DRILL_LIMIT
        } else {
            FREE_DAILY_DRILL_LIMIT
        };
        let (live_used, drill_used) = if self.day == today {
            (self.live_used, self.drill_used)
        } else {
            (0, 0)
        };
        let live_rem = (live_limit - live_used).max(0);
        let drill_rem = (drill_limit - drill_used).max(0);

        let mut out = String::with_capacity(220);
        out.push_str("{\"tier\":");
        write_json_str(&mut out, tier);
        let _ = write!(out, ",\"isPro\":{is_pro},\"status\":");
        write_json_str(&mut out, status);
        out.push_str(",\"productId\":");
        if self.product_id.is_empty() {
            out.push_str("null");
        } else {
            write_json_str(&mut out, &self.product_id);
        }
        out.push_str(",\"expiresAt\":");
        if self.expires_at == 0 {
            out.push_str("null");
        } else {
            let _ = write!(out, "{}", self.expires_at);
        }
        let _ = write!(
            out,
            ",\"dailyLiveLimit\":{live_limit},\"dailyLiveRemaining\":{live_rem},\"dailyDrillLimit\":{drill_limit},\"dailyDrillRemaining\":{drill_rem},\"syncRev\":{},\"deleted\":{}}}",
            self.rev, self.deleted
        );
        out
    }
}

struct DoPending {
    call_id: u64,
    io_id: u64,
    new_state: String,
    reply_body: String,
}

struct DoRuntime {
    next_io_id: u64,
    pending: Option<DoPending>,
}

static DO_RT: WasmCell<DoRuntime> = WasmCell::new(DoRuntime {
    next_io_id: 1,
    pending: None,
});

#[unsafe(no_mangle)]
pub extern "C" fn alakir_step_user_state(ptr: u32, len: u32) -> u64 {
    unsafe {
        crate::IO.step(ptr, len, |event, batch| {
            let rt = &mut *DO_RT.get();
            match event {
                ActorInput::DoCall {
                    call_id,
                    now_unix_ms,
                    key,
                    method,
                    state,
                    payload,
                    ..
                } => {
                    rt.pending = None;
                    let today = utc_day_from_ms(now_unix_ms);
                    let Some(mut st) = UserState::decode(state) else {
                        let _ = batch.push_reply_do(
                            call_id,
                            500,
                            false,
                            b"",
                            b"{\"error\":\"corrupt_do_state\"}",
                        );
                        return;
                    };

                    if method == b"get_entitlement" {
                        let body = st.entitlement_json(now_unix_ms, &today);
                        let _ = batch.push_reply_do(call_id, 200, false, b"", body.as_bytes());
                    } else if method == b"peek_state" {
                        let body = st.encode();
                        let _ = batch.push_reply_do(call_id, 200, false, b"", body.as_bytes());
                    } else if method == b"consume_quota" {
                        if st.deleted {
                            let _ = batch.push_reply_do(
                                call_id,
                                403,
                                false,
                                b"",
                                b"{\"error\":\"account_deleted\"}",
                            );
                            return;
                        }
                        st.rollover_day(&today);
                        let kind = core::str::from_utf8(payload).unwrap_or("drill").trim();
                        let is_pro = st.is_pro(now_unix_ms);
                        let (used, limit, norm_kind) = if kind == "live" {
                            (
                                &mut st.live_used,
                                if is_pro {
                                    PRO_DAILY_LIVE_LIMIT
                                } else {
                                    FREE_DAILY_LIVE_LIMIT
                                },
                                "live",
                            )
                        } else {
                            (
                                &mut st.drill_used,
                                if is_pro {
                                    PRO_DAILY_DRILL_LIMIT
                                } else {
                                    FREE_DAILY_DRILL_LIMIT
                                },
                                "drill",
                            )
                        };
                        if *used >= limit {
                            let mut body = String::with_capacity(96);
                            let _ = write!(
                                body,
                                "{{\"allowed\":false,\"remaining\":0,\"limit\":{limit}}}"
                            );
                            let _ = batch.push_reply_do(call_id, 429, false, b"", body.as_bytes());
                            return;
                        }
                        *used += 1;
                        let remaining = (limit - *used).max(0);
                        let new_state = st.encode();
                        let mut reply_body = String::with_capacity(96);
                        let _ = write!(
                            reply_body,
                            "{{\"allowed\":true,\"remaining\":{remaining},\"limit\":{limit},\"isPro\":{is_pro}}}"
                        );
                        // Mirror quota usage event to `usage_daily` under `$self` row_scope!
                        let key_str = core::str::from_utf8(key).unwrap_or("");
                        let sql = format!(
                            "INSERT INTO usage_daily (user_key, day, kind, delta) VALUES ({}, {}, {}, 1)",
                            sql_quote(key_str),
                            sql_quote(&today),
                            sql_quote(norm_kind),
                        );
                        let io_id = rt.next_io_id;
                        rt.next_io_id = rt.next_io_id.wrapping_add(1).max(1);
                        rt.pending = Some(DoPending {
                            call_id,
                            io_id,
                            new_state,
                            reply_body,
                        });
                        let _ = batch.push_user_cap(
                            TAG_CMD_QUERY_DB,
                            io_id,
                            DB_OP_INSERT,
                            b"main/main/usage_daily",
                            sql.as_bytes(),
                        );
                    } else if method == b"refund_quota" {
                        if st.deleted {
                            let _ = batch.push_reply_do(
                                call_id,
                                403,
                                false,
                                b"",
                                b"{\"error\":\"account_deleted\"}",
                            );
                            return;
                        }
                        st.rollover_day(&today);
                        let kind = core::str::from_utf8(payload).unwrap_or("drill").trim();
                        let (norm_kind, refunded) = if kind == "live" {
                            let had = st.live_used > 0;
                            st.live_used = st.live_used.saturating_sub(1);
                            ("live", had)
                        } else {
                            let had = st.drill_used > 0;
                            st.drill_used = st.drill_used.saturating_sub(1);
                            ("drill", had)
                        };
                        let new_state = st.encode();
                        if refunded {
                            let key_str = core::str::from_utf8(key).unwrap_or("");
                            let sql = format!(
                                "INSERT INTO usage_daily (user_key, day, kind, delta) VALUES ({}, {}, {}, -1)",
                                sql_quote(key_str),
                                sql_quote(&today),
                                sql_quote(norm_kind),
                            );
                            let io_id = rt.next_io_id;
                            rt.next_io_id = rt.next_io_id.wrapping_add(1).max(1);
                            rt.pending = Some(DoPending {
                                call_id,
                                io_id,
                                new_state,
                                reply_body: "{\"refunded\":true}".to_string(),
                            });
                            let _ = batch.push_user_cap(
                                TAG_CMD_QUERY_DB,
                                io_id,
                                DB_OP_INSERT,
                                b"main/main/usage_daily",
                                sql.as_bytes(),
                            );
                        } else {
                            let _ = batch.push_reply_do(
                                call_id,
                                200,
                                true,
                                new_state.as_bytes(),
                                b"{\"refunded\":false}",
                            );
                        }
                    } else if method == b"next_sync_rev" {
                        if st.deleted {
                            let _ = batch.push_reply_do(
                                call_id,
                                403,
                                false,
                                b"",
                                b"{\"error\":\"account_deleted\"}",
                            );
                            return;
                        }
                        let count = core::str::from_utf8(payload)
                            .ok()
                            .and_then(|s| s.trim().parse::<i64>().ok())
                            .unwrap_or(1)
                            .clamp(1, 64);
                        let start_rev = st.rev.saturating_add(1);
                        let end_rev = st.rev.saturating_add(count);
                        st.rev = end_rev;
                        let new_state = st.encode();
                        let body = format!(
                            "{{\"startRev\":{start_rev},\"endRev\":{end_rev},\"rev\":{end_rev}}}"
                        );
                        let _ = batch.push_reply_do(
                            call_id,
                            200,
                            true,
                            new_state.as_bytes(),
                            body.as_bytes(),
                        );
                    } else if method == b"set_subscription" {
                        if st.deleted {
                            let _ = batch.push_reply_do(
                                call_id,
                                403,
                                false,
                                b"",
                                b"{\"error\":\"account_deleted\"}",
                            );
                            return;
                        }
                        let Ok(s) = core::str::from_utf8(payload) else {
                            let _ = batch.push_reply_do(
                                call_id,
                                400,
                                false,
                                b"",
                                b"{\"error\":\"invalid_utf8\"}",
                            );
                            return;
                        };
                        let Some(v) = parse_json(s) else {
                            let _ = batch.push_reply_do(
                                call_id,
                                400,
                                false,
                                b"",
                                b"{\"error\":\"invalid_json\"}",
                            );
                            return;
                        };
                        let status = v.get_str("status").unwrap_or("active");
                        if !matches!(status, "active" | "expired" | "revoked" | "none") {
                            let _ = batch.push_reply_do(
                                call_id,
                                400,
                                false,
                                b"",
                                b"{\"error\":\"invalid_status\"}",
                            );
                            return;
                        }
                        st.sub_status = status.to_string();
                        if let Some(prod) = v.get_str("productId") {
                            st.product_id = prod.chars().take(64).collect();
                        }
                        st.expires_at = v.get_i64("expiresAt").unwrap_or(0).max(0);
                        let new_state = st.encode();
                        let reply = st.entitlement_json(now_unix_ms, &today);
                        let _ = batch.push_reply_do(
                            call_id,
                            200,
                            true,
                            new_state.as_bytes(),
                            reply.as_bytes(),
                        );
                    } else if method == b"delete_user" {
                        st.deleted = true;
                        st.sub_status = "revoked".to_string();
                        st.expires_at = 0;
                        let new_state = st.encode();
                        let _ = batch.push_reply_do(
                            call_id,
                            200,
                            true,
                            new_state.as_bytes(),
                            b"{\"deleted\":true}",
                        );
                    } else {
                        let _ = batch.push_reply_do(
                            call_id,
                            404,
                            false,
                            b"",
                            b"{\"error\":\"unknown_method\"}",
                        );
                    }
                }
                ActorInput::UserCapDone { io_id, .. } => {
                    if let Some(p) = rt.pending.take()
                        && p.io_id == io_id
                    {
                        // Persist updated DO quota state even if `usage_daily` table wasn't initialized yet.
                        let _ = batch.push_reply_do(
                            p.call_id,
                            200,
                            true,
                            p.new_state.as_bytes(),
                            p.reply_body.as_bytes(),
                        );
                    }
                }
                ActorInput::CmdErr { io_id, .. } => {
                    if let Some(p) = rt.pending.take()
                        && p.io_id == io_id
                    {
                        let _ = batch.push_reply_do(
                            p.call_id,
                            200,
                            true,
                            p.new_state.as_bytes(),
                            p.reply_body.as_bytes(),
                        );
                    }
                }
                _ => {}
            }
        })
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn alakir_healthcheck_user_state() -> u32 {
    1
}
