//! System Mini-Neon `_auth` database store for mutable identity state.
//!
//! All queries use strictly parameterized `NeonCompute::execute_sql_with_params` calls
//! (zero string interpolation) and reject NUL bytes.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use alakir_core::auth::{AUTH_DB_NAME, canonicalize_email};
use alakir_core::types::{BranchName, DbName};
use alakir_sdk::SqlParam;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use super::{now_secs, random_token_b64url, sanitize_sql_text, sha256_hex};
use crate::crypto::ct_eq;
use crate::neon_compute::NeonCompute;

const REFRESH_GRACE_SECS: u64 = 10;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthUserRecord {
    pub realm: String,
    pub id: String,
    pub email: String,
    pub roles: Vec<String>,
    pub disabled: bool,
    pub created_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthPasskeyRecord {
    pub realm: String,
    pub cred_id: String,
    pub user_id: String,
    pub alg: i64,
    pub pubkey_b64: String,
    pub sign_count: u64,
    pub label: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthIdentityRecord {
    pub realm: String,
    pub provider: String,
    pub sub: String,
    pub user_id: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthSessionRecord {
    pub realm: String,
    pub id: String,
    pub user_id: String,
    pub token_hash: String,
    pub prev_token_hash: String,
    pub rotated_at: u64,
    pub method: String,
    pub expires_at: u64,
    pub revoked_at: u64,
    pub created_at: u64,
    pub revocation_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthInviteRecord {
    pub id: String,
    pub realm: String,
    pub email: String,
    pub roles: Vec<String>,
    pub expires_at: u64,
    pub created_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshOutcome {
    /// Normal rotation: caller receives a new refresh cookie (`session_id.new_secret`) and live user.
    Rotated {
        user: AuthUserRecord,
        method: String,
        new_refresh_cookie: String,
        session_ttl_remaining: u64,
    },
    /// Concurrent tab hit the previous refresh token inside the 10s grace window.
    GraceReuse {
        user: AuthUserRecord,
        method: String,
    },
    /// Invalid, expired, revoked, disabled user, or post-grace reuse (session family revoked).
    Rejected,
}

/// Backing store for `_auth` over Alakir's in-process Mini-Neon compute engine.
pub struct AuthStore {
    compute: Arc<NeonCompute>,
    db: DbName,
    branch: BranchName,
    migrated: AtomicBool,
    migrate_lock: Mutex<()>,
}

impl AuthStore {
    pub fn new(compute: Arc<NeonCompute>) -> Self {
        Self {
            compute,
            db: DbName(AUTH_DB_NAME.to_string()),
            branch: BranchName::main(),
            migrated: AtomicBool::new(false),
            migrate_lock: Mutex::new(()),
        }
    }

    /// Idempotently create the 5 `_auth` tables if not yet present.
    pub async fn ensure_schema(&self) -> Result<(), String> {
        if self.migrated.load(Ordering::Acquire) {
            return Ok(());
        }
        let _guard = self.migrate_lock.lock().await;
        if self.migrated.load(Ordering::Acquire) {
            return Ok(());
        }
        let ddl = [
            "CREATE TABLE IF NOT EXISTS auth_users (
                realm TEXT NOT NULL,
                id TEXT NOT NULL,
                email TEXT NOT NULL,
                roles TEXT NOT NULL,
                disabled BIGINT NOT NULL DEFAULT 0,
                created_at BIGINT NOT NULL,
                PRIMARY KEY (realm, id),
                UNIQUE (realm, email)
            )",
            "CREATE TABLE IF NOT EXISTS auth_passkeys (
                realm TEXT NOT NULL,
                cred_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                alg BIGINT NOT NULL,
                pubkey_b64 TEXT NOT NULL,
                sign_count BIGINT NOT NULL,
                label TEXT NOT NULL,
                created_at BIGINT NOT NULL,
                PRIMARY KEY (realm, cred_id)
            )",
            "CREATE TABLE IF NOT EXISTS auth_identities (
                realm TEXT NOT NULL,
                provider TEXT NOT NULL,
                sub TEXT NOT NULL,
                user_id TEXT NOT NULL,
                created_at BIGINT NOT NULL,
                PRIMARY KEY (realm, provider, sub)
            )",
            "CREATE TABLE IF NOT EXISTS auth_sessions (
                realm TEXT NOT NULL,
                id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                prev_token_hash TEXT NOT NULL,
                rotated_at BIGINT NOT NULL,
                method TEXT NOT NULL,
                expires_at BIGINT NOT NULL,
                revoked_at BIGINT NOT NULL,
                created_at BIGINT NOT NULL,
                revocation_epoch BIGINT NOT NULL DEFAULT 1,
                PRIMARY KEY (realm, id)
            )",
            "ALTER TABLE auth_sessions ADD COLUMN IF NOT EXISTS revocation_epoch BIGINT NOT NULL DEFAULT 1",
            "CREATE TABLE IF NOT EXISTS auth_invites (
                id TEXT NOT NULL PRIMARY KEY,
                realm TEXT NOT NULL,
                email TEXT NOT NULL,
                roles TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                expires_at BIGINT NOT NULL,
                created_at BIGINT NOT NULL
            )",
        ];
        for stmt in ddl {
            self.compute
                .execute_sql(&self.db, &self.branch, stmt)
                .await?;
        }
        self.migrated.store(true, Ordering::Release);
        Ok(())
    }

    async fn query(
        &self,
        sql: &str,
        params: &[SqlParam],
    ) -> Result<alakir_api::QueryResult, String> {
        self.ensure_schema().await?;
        self.compute
            .execute_sql_with_params(&self.db, &self.branch, sql, params)
            .await
    }

    // ── Users ────────────────────────────────────────────────────────────────

    pub async fn create_user(
        &self,
        realm: &str,
        email: &str,
        roles: &[String],
    ) -> Result<AuthUserRecord, String> {
        let realm = sanitize_sql_text(realm, 64)?;
        let email = canonicalize_email(email).ok_or_else(|| "invalid email address".to_string())?;
        let id = format!(
            "usr_{}",
            random_token_b64url(12).map_err(|e| e.to_string())?
        );
        let roles_csv = encode_roles(roles)?;
        let now = now_secs();
        self.query(
            "INSERT INTO auth_users (realm, id, email, roles, disabled, created_at) \
             VALUES ($1, $2, $3, $4, 0, $5)",
            &[
                SqlParam::Text(realm.to_string()),
                SqlParam::Text(id.clone()),
                SqlParam::Text(email.clone()),
                SqlParam::Text(roles_csv),
                SqlParam::Int(now as i64),
            ],
        )
        .await?;
        Ok(AuthUserRecord {
            realm: realm.to_string(),
            id,
            email,
            roles: roles.to_vec(),
            disabled: false,
            created_at: now,
        })
    }

    pub async fn get_user_by_id(
        &self,
        realm: &str,
        user_id: &str,
    ) -> Result<Option<AuthUserRecord>, String> {
        let realm = sanitize_sql_text(realm, 64)?;
        let user_id = sanitize_sql_text(user_id, 128)?;
        let res = self
            .query(
                "SELECT realm, id, email, roles, disabled, created_at \
                 FROM auth_users WHERE realm = $1 AND id = $2",
                &[
                    SqlParam::Text(realm.to_string()),
                    SqlParam::Text(user_id.to_string()),
                ],
            )
            .await?;
        Ok(res.rows.first().and_then(|r| parse_user_row(r)))
    }

    pub async fn get_user_by_email(
        &self,
        realm: &str,
        email: &str,
    ) -> Result<Option<AuthUserRecord>, String> {
        let realm = sanitize_sql_text(realm, 64)?;
        let Some(email) = canonicalize_email(email) else {
            return Ok(None);
        };
        let res = self
            .query(
                "SELECT realm, id, email, roles, disabled, created_at \
                 FROM auth_users WHERE realm = $1 AND email = $2",
                &[SqlParam::Text(realm.to_string()), SqlParam::Text(email)],
            )
            .await?;
        Ok(res.rows.first().and_then(|r| parse_user_row(r)))
    }

    pub async fn list_users(&self, realm: &str) -> Result<Vec<AuthUserRecord>, String> {
        let realm = sanitize_sql_text(realm, 64)?;
        let res = self
            .query(
                "SELECT realm, id, email, roles, disabled, created_at \
                 FROM auth_users WHERE realm = $1 ORDER BY created_at DESC",
                &[SqlParam::Text(realm.to_string())],
            )
            .await?;
        Ok(res.rows.iter().filter_map(|r| parse_user_row(r)).collect())
    }

    pub async fn update_user(
        &self,
        realm: &str,
        user_id: &str,
        disabled: Option<bool>,
        roles: Option<&[String]>,
    ) -> Result<Option<AuthUserRecord>, String> {
        let Some(mut user) = self.get_user_by_id(realm, user_id).await? else {
            return Ok(None);
        };
        if let Some(d) = disabled {
            user.disabled = d;
        }
        if let Some(r) = roles {
            user.roles = r.to_vec();
        }
        let roles_csv = encode_roles(&user.roles)?;
        self.query(
            "UPDATE auth_users SET roles = $1, disabled = $2 WHERE realm = $3 AND id = $4",
            &[
                SqlParam::Text(roles_csv),
                SqlParam::Int(if user.disabled { 1 } else { 0 }),
                SqlParam::Text(user.realm.clone()),
                SqlParam::Text(user.id.clone()),
            ],
        )
        .await?;
        if user.disabled {
            // Immediately revoke active refresh sessions when disabling a user.
            let _ = self.revoke_user_sessions(&user.realm, &user.id).await;
        }
        Ok(Some(user))
    }

    // ── Sessions & Refresh Rotation ──────────────────────────────────────────

    /// Create a new refresh session bound to `revocation_epoch` and return
    /// `(session_id, cookie_value = "<id>.<secret>")`.
    pub async fn create_session(
        &self,
        realm: &str,
        user_id: &str,
        method: &str,
        ttl_secs: u64,
        revocation_epoch: u64,
    ) -> Result<(String, String), String> {
        let realm = sanitize_sql_text(realm, 64)?;
        let user_id = sanitize_sql_text(user_id, 128)?;
        let method = sanitize_sql_text(method, 64)?;
        let id = format!(
            "ses_{}",
            random_token_b64url(12).map_err(|e| e.to_string())?
        );
        let secret = random_token_b64url(32).map_err(|e| e.to_string())?;
        let token_hash = sha256_hex(secret.as_bytes());
        let now = now_secs();
        let expires_at = now.saturating_add(ttl_secs);
        self.query(
            "INSERT INTO auth_sessions \
             (realm, id, user_id, token_hash, prev_token_hash, rotated_at, method, expires_at, revoked_at, created_at, revocation_epoch) \
             VALUES ($1, $2, $3, $4, '', 0, $5, $6, 0, $7, $8)",
            &[
                SqlParam::Text(realm.to_string()),
                SqlParam::Text(id.clone()),
                SqlParam::Text(user_id.to_string()),
                SqlParam::Text(token_hash),
                SqlParam::Text(method.to_string()),
                SqlParam::Int(expires_at as i64),
                SqlParam::Int(now as i64),
                SqlParam::Int(revocation_epoch.max(1) as i64),
            ],
        )
        .await?;
        Ok((id.clone(), format!("{id}.{secret}")))
    }

    async fn get_session(
        &self,
        realm: &str,
        sid: &str,
    ) -> Result<Option<AuthSessionRecord>, String> {
        let res = self
            .query(
                "SELECT realm, id, user_id, token_hash, prev_token_hash, rotated_at, method, expires_at, revoked_at, created_at, revocation_epoch \
                 FROM auth_sessions WHERE realm = $1 AND id = $2",
                &[
                    SqlParam::Text(realm.to_string()),
                    SqlParam::Text(sid.to_string()),
                ],
            )
            .await?;
        Ok(res.rows.first().and_then(|r| parse_session_row(r)))
    }

    /// Atomically verify and rotate a refresh cookie (`<session_id>.<secret>`) with a 10s grace
    /// window for concurrent browser tabs, post-grace reuse revocation, `min_epoch` enforcement,
    /// and live `auth_users` reload.
    pub async fn rotate_session(
        &self,
        realm: &str,
        cookie_val: &str,
        min_epoch: u64,
        now: u64,
    ) -> Result<RefreshOutcome, String> {
        let realm = sanitize_sql_text(realm, 64)?;
        let Some((sid, secret)) = cookie_val.split_once('.') else {
            return Ok(RefreshOutcome::Rejected);
        };
        if sid.is_empty() || secret.len() < 16 || sid.len() > 128 || secret.len() > 256 {
            return Ok(RefreshOutcome::Rejected);
        }
        let sid = sanitize_sql_text(sid, 128)?;
        let Some(sess) = self.get_session(realm, sid).await? else {
            return Ok(RefreshOutcome::Rejected);
        };
        if sess.revoked_at > 0 || sess.expires_at <= now {
            return Ok(RefreshOutcome::Rejected);
        }
        if sess.revocation_epoch < min_epoch {
            let _ = self.revoke_session(realm, &sess.id, now).await;
            return Ok(RefreshOutcome::Rejected);
        }
        let presented_hash = sha256_hex(secret.as_bytes());
        let matches_current = ct_eq(&presented_hash, &sess.token_hash);
        let matches_prev =
            !sess.prev_token_hash.is_empty() && ct_eq(&presented_hash, &sess.prev_token_hash);

        if !matches_current && !matches_prev {
            return Ok(RefreshOutcome::Rejected);
        }
        if matches_prev {
            if now <= sess.rotated_at.saturating_add(REFRESH_GRACE_SECS) {
                let Some(user) = self.get_user_by_id(realm, &sess.user_id).await? else {
                    return Ok(RefreshOutcome::Rejected);
                };
                if user.disabled {
                    let _ = self.revoke_session(realm, &sess.id, now).await;
                    return Ok(RefreshOutcome::Rejected);
                }
                return Ok(RefreshOutcome::GraceReuse {
                    user,
                    method: sess.method,
                });
            }
            // Post-grace reuse of an already-rotated refresh token -> compromise suspected!
            let _ = self.revoke_session(realm, &sess.id, now).await;
            return Ok(RefreshOutcome::Rejected);
        }

        // Current refresh token matched: reload live user record (disabled/roles).
        let Some(user) = self.get_user_by_id(realm, &sess.user_id).await? else {
            let _ = self.revoke_session(realm, &sess.id, now).await;
            return Ok(RefreshOutcome::Rejected);
        };
        if user.disabled {
            let _ = self.revoke_session(realm, &sess.id, now).await;
            return Ok(RefreshOutcome::Rejected);
        }

        let new_secret = random_token_b64url(32).map_err(|e| e.to_string())?;
        let new_hash = sha256_hex(new_secret.as_bytes());
        // Atomic CAS update: only one concurrent caller can rotate `token_hash` from `$1` to `$2`.
        let cas = self
            .query(
                "UPDATE auth_sessions SET prev_token_hash = $1, token_hash = $2, rotated_at = $3 \
                 WHERE realm = $4 AND id = $5 AND token_hash = $1 AND revoked_at = 0 AND revocation_epoch >= $6 \
                 RETURNING id",
                &[
                    SqlParam::Text(sess.token_hash.clone()),
                    SqlParam::Text(new_hash),
                    SqlParam::Int(now as i64),
                    SqlParam::Text(realm.to_string()),
                    SqlParam::Text(sess.id.clone()),
                    SqlParam::Int(min_epoch as i64),
                ],
            )
            .await?;
        if !cas.rows.is_empty() {
            return Ok(RefreshOutcome::Rotated {
                user,
                method: sess.method,
                new_refresh_cookie: format!("{}.{new_secret}", sess.id),
                session_ttl_remaining: sess.expires_at.saturating_sub(now),
            });
        }

        // CAS lost to a concurrent rotation or revocation: re-read and classify accurately.
        let Some(latest) = self.get_session(realm, sid).await? else {
            return Ok(RefreshOutcome::Rejected);
        };
        if latest.revoked_at > 0 || latest.expires_at <= now || latest.revocation_epoch < min_epoch
        {
            return Ok(RefreshOutcome::Rejected);
        }
        if !latest.prev_token_hash.is_empty() && ct_eq(&presented_hash, &latest.prev_token_hash) {
            if now <= latest.rotated_at.saturating_add(REFRESH_GRACE_SECS) {
                return Ok(RefreshOutcome::GraceReuse {
                    user,
                    method: latest.method,
                });
            }
            let _ = self.revoke_session(realm, &latest.id, now).await;
        }
        Ok(RefreshOutcome::Rejected)
    }

    /// Revoke a session ONLY when the presented refresh cookie `<sid>.<secret>` matches the
    /// stored `token_hash` or `prev_token_hash` (prevents DoS logout by knowing only `sid`).
    pub async fn revoke_session_with_cookie(
        &self,
        realm: &str,
        cookie_val: &str,
        now: u64,
    ) -> Result<bool, String> {
        let realm = sanitize_sql_text(realm, 64)?;
        let Some((sid, secret)) = cookie_val.split_once('.') else {
            return Ok(false);
        };
        if sid.is_empty() || secret.len() < 16 || sid.len() > 128 || secret.len() > 256 {
            return Ok(false);
        }
        let sid = sanitize_sql_text(sid, 128)?;
        let presented_hash = sha256_hex(secret.as_bytes());
        let res = self
            .query(
                "UPDATE auth_sessions SET revoked_at = $1 \
                 WHERE realm = $2 AND id = $3 AND revoked_at = 0 \
                 AND (token_hash = $4 OR prev_token_hash = $4) \
                 RETURNING id",
                &[
                    SqlParam::Int(now as i64),
                    SqlParam::Text(realm.to_string()),
                    SqlParam::Text(sid.to_string()),
                    SqlParam::Text(presented_hash),
                ],
            )
            .await?;
        Ok(!res.rows.is_empty())
    }

    pub async fn revoke_session(
        &self,
        realm: &str,
        session_id: &str,
        now: u64,
    ) -> Result<(), String> {
        let realm = sanitize_sql_text(realm, 64)?;
        let session_id = sanitize_sql_text(session_id, 128)?;
        self.query(
            "UPDATE auth_sessions SET revoked_at = $1 WHERE realm = $2 AND id = $3",
            &[
                SqlParam::Int(now as i64),
                SqlParam::Text(realm.to_string()),
                SqlParam::Text(session_id.to_string()),
            ],
        )
        .await?;
        Ok(())
    }

    pub async fn revoke_user_sessions(&self, realm: &str, user_id: &str) -> Result<(), String> {
        let realm = sanitize_sql_text(realm, 64)?;
        let user_id = sanitize_sql_text(user_id, 128)?;
        let now = now_secs();
        self.query(
            "UPDATE auth_sessions SET revoked_at = $1 WHERE realm = $2 AND user_id = $3 AND revoked_at = 0",
            &[
                SqlParam::Int(now as i64),
                SqlParam::Text(realm.to_string()),
                SqlParam::Text(user_id.to_string()),
            ],
        )
        .await?;
        Ok(())
    }

    pub async fn revoke_realm_sessions(&self, realm: &str) -> Result<(), String> {
        let realm = sanitize_sql_text(realm, 64)?;
        let now = now_secs();
        self.query(
            "UPDATE auth_sessions SET revoked_at = $1 WHERE realm = $2 AND revoked_at = 0",
            &[SqlParam::Int(now as i64), SqlParam::Text(realm.to_string())],
        )
        .await?;
        Ok(())
    }

    // ── One-Time Admin Invites ───────────────────────────────────────────────

    /// Mint an admin-created one-time invite and return `(record, raw_token = "<id>.<secret>")`.
    pub async fn create_invite(
        &self,
        realm: &str,
        email: &str,
        roles: &[String],
        ttl_secs: u64,
    ) -> Result<(AuthInviteRecord, String), String> {
        let realm = sanitize_sql_text(realm, 64)?;
        let email = canonicalize_email(email).ok_or_else(|| "invalid email address".to_string())?;
        let roles_csv = encode_roles(roles)?;
        let id = format!(
            "inv_{}",
            random_token_b64url(12).map_err(|e| e.to_string())?
        );
        let secret = random_token_b64url(32).map_err(|e| e.to_string())?;
        let token_hash = sha256_hex(secret.as_bytes());
        let now = now_secs();
        let expires_at = now.saturating_add(ttl_secs.clamp(60, 30 * 86_400));
        self.query(
            "INSERT INTO auth_invites (id, realm, email, roles, token_hash, expires_at, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
            &[
                SqlParam::Text(id.clone()),
                SqlParam::Text(realm.to_string()),
                SqlParam::Text(email.clone()),
                SqlParam::Text(roles_csv),
                SqlParam::Text(token_hash),
                SqlParam::Int(expires_at as i64),
                SqlParam::Int(now as i64),
            ],
        )
        .await?;
        Ok((
            AuthInviteRecord {
                id: id.clone(),
                realm: realm.to_string(),
                email,
                roles: roles.to_vec(),
                expires_at,
                created_at: now,
            },
            format!("{id}.{secret}"),
        ))
    }

    /// Read-only invite lookup (safe for `GET /__alakir_auth/invite?token=...` prefetchers).
    pub async fn peek_invite(
        &self,
        realm: &str,
        raw_token: &str,
        now: u64,
    ) -> Result<Option<AuthInviteRecord>, String> {
        let realm = sanitize_sql_text(realm, 64)?;
        let Some((id, secret)) = raw_token.split_once('.') else {
            return Ok(None);
        };
        if id.is_empty() || secret.len() < 16 || id.len() > 128 || secret.len() > 256 {
            return Ok(None);
        }
        let id = sanitize_sql_text(id, 128)?;
        let res = self
            .query(
                "SELECT id, realm, email, roles, token_hash, expires_at, created_at \
                 FROM auth_invites WHERE id = $1 AND realm = $2",
                &[
                    SqlParam::Text(id.to_string()),
                    SqlParam::Text(realm.to_string()),
                ],
            )
            .await?;
        let Some(row) = res.rows.first() else {
            return Ok(None);
        };
        let Some(stored_hash) = row.get(4).and_then(|v| v.as_deref()) else {
            return Ok(None);
        };
        let presented_hash = sha256_hex(secret.as_bytes());
        if !ct_eq(&presented_hash, stored_hash) {
            return Ok(None);
        }
        let Some(inv) = parse_invite_row(row) else {
            return Ok(None);
        };
        if inv.expires_at <= now {
            return Ok(None);
        }
        Ok(Some(inv))
    }

    /// Atomically consume a one-time invite via `DELETE ... RETURNING` (strictly single-use).
    pub async fn consume_invite(
        &self,
        realm: &str,
        raw_token: &str,
        now: u64,
    ) -> Result<Option<AuthInviteRecord>, String> {
        let realm = sanitize_sql_text(realm, 64)?;
        let Some((id, secret)) = raw_token.split_once('.') else {
            return Ok(None);
        };
        if id.is_empty() || secret.len() < 16 || id.len() > 128 || secret.len() > 256 {
            return Ok(None);
        }
        let id = sanitize_sql_text(id, 128)?;
        let presented_hash = sha256_hex(secret.as_bytes());
        let res = self
            .query(
                "DELETE FROM auth_invites \
                 WHERE id = $1 AND realm = $2 AND token_hash = $3 AND expires_at > $4 \
                 RETURNING id, realm, email, roles, token_hash, expires_at, created_at",
                &[
                    SqlParam::Text(id.to_string()),
                    SqlParam::Text(realm.to_string()),
                    SqlParam::Text(presented_hash),
                    SqlParam::Int(now as i64),
                ],
            )
            .await?;
        Ok(res.rows.first().and_then(|r| parse_invite_row(r)))
    }

    // ── Passkeys & OIDC Identities (used by Slices 3 & 4) ────────────────────

    pub async fn insert_passkey(&self, rec: &AuthPasskeyRecord) -> Result<(), String> {
        let realm = sanitize_sql_text(&rec.realm, 64)?;
        let cred_id = sanitize_sql_text(&rec.cred_id, 512)?;
        let user_id = sanitize_sql_text(&rec.user_id, 128)?;
        let pubkey_b64 = sanitize_sql_text(&rec.pubkey_b64, 512)?;
        let label = sanitize_sql_text(&rec.label, 128)?;
        self.query(
            "INSERT INTO auth_passkeys (realm, cred_id, user_id, alg, pubkey_b64, sign_count, label, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            &[
                SqlParam::Text(realm.to_string()),
                SqlParam::Text(cred_id.to_string()),
                SqlParam::Text(user_id.to_string()),
                SqlParam::Int(rec.alg),
                SqlParam::Text(pubkey_b64.to_string()),
                SqlParam::Int(rec.sign_count as i64),
                SqlParam::Text(label.to_string()),
                SqlParam::Int(rec.created_at as i64),
            ],
        )
        .await?;
        Ok(())
    }

    pub async fn get_passkey(
        &self,
        realm: &str,
        cred_id: &str,
    ) -> Result<Option<AuthPasskeyRecord>, String> {
        let realm = sanitize_sql_text(realm, 64)?;
        let cred_id = sanitize_sql_text(cred_id, 512)?;
        let res = self
            .query(
                "SELECT realm, cred_id, user_id, alg, pubkey_b64, sign_count, label, created_at \
                 FROM auth_passkeys WHERE realm = $1 AND cred_id = $2",
                &[
                    SqlParam::Text(realm.to_string()),
                    SqlParam::Text(cred_id.to_string()),
                ],
            )
            .await?;
        Ok(res.rows.first().and_then(|r| parse_passkey_row(r)))
    }

    /// Atomically advance a passkey's `sign_count` (strictly monotonic when `new_sign_count > 0`).
    /// Returns `Ok(true)` if updated, `Ok(false)` if a concurrent assertion already reached or
    /// surpassed `new_sign_count`.
    pub async fn update_passkey_sign_count(
        &self,
        realm: &str,
        cred_id: &str,
        new_sign_count: u64,
    ) -> Result<bool, String> {
        let realm = sanitize_sql_text(realm, 64)?;
        let cred_id = sanitize_sql_text(cred_id, 512)?;
        let res = self
            .query(
                "UPDATE auth_passkeys SET sign_count = $1 \
                 WHERE realm = $2 AND cred_id = $3 AND sign_count < $1 \
                 RETURNING cred_id",
                &[
                    SqlParam::Int(new_sign_count as i64),
                    SqlParam::Text(realm.to_string()),
                    SqlParam::Text(cred_id.to_string()),
                ],
            )
            .await?;
        Ok(!res.rows.is_empty())
    }

    pub async fn get_identity(
        &self,
        realm: &str,
        provider: &str,
        sub: &str,
    ) -> Result<Option<AuthIdentityRecord>, String> {
        let realm = sanitize_sql_text(realm, 64)?;
        let provider = sanitize_sql_text(provider, 64)?;
        let sub = sanitize_sql_text(sub, 256)?;
        let res = self
            .query(
                "SELECT realm, provider, sub, user_id, created_at \
                 FROM auth_identities WHERE realm = $1 AND provider = $2 AND sub = $3",
                &[
                    SqlParam::Text(realm.to_string()),
                    SqlParam::Text(provider.to_string()),
                    SqlParam::Text(sub.to_string()),
                ],
            )
            .await?;
        Ok(res.rows.first().and_then(|r| parse_identity_row(r)))
    }

    pub async fn insert_identity(
        &self,
        realm: &str,
        provider: &str,
        sub: &str,
        user_id: &str,
    ) -> Result<AuthIdentityRecord, String> {
        let realm = sanitize_sql_text(realm, 64)?;
        let provider = sanitize_sql_text(provider, 64)?;
        let sub = sanitize_sql_text(sub, 256)?;
        let user_id = sanitize_sql_text(user_id, 128)?;
        let now = now_secs();
        self.query(
            "INSERT INTO auth_identities (realm, provider, sub, user_id, created_at) \
             VALUES ($1, $2, $3, $4, $5)",
            &[
                SqlParam::Text(realm.to_string()),
                SqlParam::Text(provider.to_string()),
                SqlParam::Text(sub.to_string()),
                SqlParam::Text(user_id.to_string()),
                SqlParam::Int(now as i64),
            ],
        )
        .await?;
        Ok(AuthIdentityRecord {
            realm: realm.to_string(),
            provider: provider.to_string(),
            sub: sub.to_string(),
            user_id: user_id.to_string(),
            created_at: now,
        })
    }
}

fn encode_roles(roles: &[String]) -> Result<String, String> {
    let mut clean = Vec::with_capacity(roles.len());
    for r in roles {
        let trimmed = r.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.len() > 64
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':'))
        {
            return Err(format!("invalid role name '{trimmed}'"));
        }
        clean.push(trimmed);
    }
    Ok(clean.join(","))
}

fn decode_roles(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn parse_user_row(row: &[Option<String>]) -> Option<AuthUserRecord> {
    Some(AuthUserRecord {
        realm: row.first()?.clone()?,
        id: row.get(1)?.clone()?,
        email: row.get(2)?.clone()?,
        roles: decode_roles(row.get(3)?.as_deref().unwrap_or("")),
        disabled: row
            .get(4)?
            .as_deref()
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0)
            != 0,
        created_at: row.get(5)?.as_deref()?.parse::<u64>().ok()?,
    })
}

fn parse_session_row(row: &[Option<String>]) -> Option<AuthSessionRecord> {
    Some(AuthSessionRecord {
        realm: row.first()?.clone()?,
        id: row.get(1)?.clone()?,
        user_id: row.get(2)?.clone()?,
        token_hash: row.get(3)?.clone()?,
        prev_token_hash: row.get(4)?.clone().unwrap_or_default(),
        rotated_at: row.get(5)?.as_deref()?.parse::<u64>().ok()?,
        method: row.get(6)?.clone()?,
        expires_at: row.get(7)?.as_deref()?.parse::<u64>().ok()?,
        revoked_at: row.get(8)?.as_deref()?.parse::<u64>().ok()?,
        created_at: row.get(9)?.as_deref()?.parse::<u64>().ok()?,
        revocation_epoch: row
            .get(10)
            .and_then(|v| v.as_deref())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(1),
    })
}

fn parse_invite_row(row: &[Option<String>]) -> Option<AuthInviteRecord> {
    Some(AuthInviteRecord {
        id: row.first()?.clone()?,
        realm: row.get(1)?.clone()?,
        email: row.get(2)?.clone()?,
        roles: decode_roles(row.get(3)?.as_deref().unwrap_or("")),
        expires_at: row.get(5)?.as_deref()?.parse::<u64>().ok()?,
        created_at: row.get(6)?.as_deref()?.parse::<u64>().ok()?,
    })
}

fn parse_passkey_row(row: &[Option<String>]) -> Option<AuthPasskeyRecord> {
    Some(AuthPasskeyRecord {
        realm: row.first()?.clone()?,
        cred_id: row.get(1)?.clone()?,
        user_id: row.get(2)?.clone()?,
        alg: row.get(3)?.as_deref()?.parse::<i64>().ok()?,
        pubkey_b64: row.get(4)?.clone()?,
        sign_count: row.get(5)?.as_deref()?.parse::<u64>().ok()?,
        label: row.get(6)?.clone().unwrap_or_default(),
        created_at: row.get(7)?.as_deref()?.parse::<u64>().ok()?,
    })
}

fn parse_identity_row(row: &[Option<String>]) -> Option<AuthIdentityRecord> {
    Some(AuthIdentityRecord {
        realm: row.first()?.clone()?,
        provider: row.get(1)?.clone()?,
        sub: row.get(2)?.clone()?,
        user_id: row.get(3)?.clone()?,
        created_at: row.get(4)?.as_deref()?.parse::<u64>().ok()?,
    })
}
