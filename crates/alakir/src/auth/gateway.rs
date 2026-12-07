//! First-party `/__alakir_auth/*` HTTP gateway invoked directly from Edge Ingress.
//!
//! Enforces:
//! - 64 KiB max request body cap (never 16 MiB worker cap)
//! - Per-(IP, realm) token-bucket rate limiting
//! - `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`
//! - Strict `Origin` + `Sec-Fetch-Site: same-origin` CSRF verification on all `POST` endpoints
//! - Read-only `GET /__alakir_auth/invite` (never consumes invite on link prefetchers)
//! - Zero logging of tokens, cookies, query strings, or emails to `_telemetry`

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use alakir_core::auth::{
    AccessClaims, AuthRealmSpec, COOKIE_ACCESS_TOKEN, COOKIE_REFRESH_TOKEN, COOKIE_TX, TokenCheck,
    validate_next_path,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::header::{
    ACCEPT, CACHE_CONTROL, CONTENT_TYPE, COOKIE, LOCATION, ORIGIN, REFERRER_POLICY, SET_COOKIE,
};
use hyper::{Method, Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use super::store::{AuthStore, AuthUserRecord, RefreshOutcome};
use super::{build_host_cookie, clear_host_cookie, now_secs};
use crate::crypto::SecretKey;
use crate::ingress::router::IngressSnapshot;

type AuthBody = BoxBody<Bytes, hyper::Error>;

pub const MAX_AUTH_BODY_BYTES: usize = 64 * 1024;
const RATE_LIMIT_BURST: f64 = 30.0;
const RATE_LIMIT_REFILL_PER_SEC: f64 = 1.0;

#[derive(Debug, Clone)]
struct RateBucket {
    tokens: f64,
    last: Instant,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct InviteTxPayload {
    pub token: String,
    pub exp: u64,
}

/// First-party Edge Auth HTTP handler mounted at `/__alakir_auth/*`.
pub struct AuthGateway {
    pub store: Arc<AuthStore>,
    pub secret_key: Arc<SecretKey>,
    snapshot_rx: watch::Receiver<Arc<IngressSnapshot>>,
    rate_buckets: Mutex<HashMap<(IpAddr, String), RateBucket>>,
}

impl AuthGateway {
    pub fn new(
        store: Arc<AuthStore>,
        secret_key: Arc<SecretKey>,
        snapshot_rx: watch::Receiver<Arc<IngressSnapshot>>,
    ) -> Self {
        Self {
            store,
            secret_key,
            snapshot_rx,
            rate_buckets: Mutex::new(HashMap::new()),
        }
    }

    fn check_rate_limit(&self, ip: IpAddr, realm: &str) -> bool {
        let Ok(mut map) = self.rate_buckets.lock() else {
            return true;
        };
        if map.len() > 8192 {
            let cutoff = Instant::now() - std::time::Duration::from_secs(300);
            map.retain(|_, b| b.last >= cutoff);
        }
        let now = Instant::now();
        let entry = map
            .entry((ip, realm.to_string()))
            .or_insert_with(|| RateBucket {
                tokens: RATE_LIMIT_BURST,
                last: now,
            });
        let elapsed = now.duration_since(entry.last).as_secs_f64();
        entry.tokens = (entry.tokens + elapsed * RATE_LIMIT_REFILL_PER_SEC).min(RATE_LIMIT_BURST);
        entry.last = now;
        if entry.tokens >= 1.0 {
            entry.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Mint a short-lived signed access token cookie for `user` in `realm`.
    pub fn mint_access_cookie(
        &self,
        realm: &AuthRealmSpec,
        user: &AuthUserRecord,
        method: &str,
    ) -> Result<String, String> {
        let now = now_secs();
        let ttl = realm.effective_access_ttl_secs();
        let signer = self
            .secret_key
            .derive_auth_token_key(&realm.name.0, realm.key_version);
        let claims = AccessClaims {
            typ: AccessClaims::TYP.to_string(),
            kid: signer.kid().to_string(),
            realm: realm.name.0.clone(),
            sub: user.id.clone(),
            email: user.email.clone(),
            roles: user.roles.clone(),
            method: method.to_string(),
            epoch: realm.revocation_epoch,
            iat: now,
            exp: now.saturating_add(ttl),
        };
        let jwt = signer
            .sign_access_token(&claims)
            .map_err(|e| format!("failed to sign access token: {e}"))?;
        Ok(build_host_cookie(COOKIE_ACCESS_TOKEN, &jwt, ttl))
    }

    /// Create a persistent refresh session in `_auth` and return `(access_cookie, refresh_cookie)`.
    pub async fn issue_session_cookies(
        &self,
        realm: &AuthRealmSpec,
        user: &AuthUserRecord,
        method: &str,
    ) -> Result<(String, String), String> {
        let access_cookie = self.mint_access_cookie(realm, user, method)?;
        let (_sid, raw_rt) = self
            .store
            .create_session(&realm.name.0, &user.id, method, realm.session_ttl_secs)
            .await?;
        let refresh_cookie = build_host_cookie(COOKIE_REFRESH_TOKEN, &raw_rt, realm.session_ttl_secs);
        Ok((access_cookie, refresh_cookie))
    }

    /// Main entry point called by `ingress/proxy.rs` for `/__alakir_auth/*`.
    pub async fn handle_request(
        &self,
        req: Request<Incoming>,
        remote_ip: IpAddr,
        host: &str,
        is_https: bool,
    ) -> Response<AuthBody> {
        let snap = self.snapshot_rx.borrow().clone();
        let Some(realm) = snap.realm_for_host(host).cloned() else {
            return auth_json(StatusCode::NOT_FOUND, r#"{"error":"auth realm not configured"}"#);
        };
        if !self.check_rate_limit(remote_ip, &realm.name.0) {
            return auth_json(
                StatusCode::TOO_MANY_REQUESTS,
                r#"{"error":"rate limit exceeded"}"#,
            );
        }

        let path = req.uri().path().to_string();
        let sub_path = path
            .strip_prefix("/__alakir_auth")
            .unwrap_or("")
            .to_string();
        let method = req.method().clone();

        // Enforce strict same-origin CSRF checks on every state-changing POST endpoint.
        if method == Method::POST && !verify_same_origin(req.headers(), host, is_https) {
            return auth_json(StatusCode::FORBIDDEN, r#"{"error":"cross-origin auth request rejected"}"#);
        }

        match (method, sub_path.as_str()) {
            (Method::GET, "/me") => self.handle_me(&req, &realm),
            (Method::GET, "/refresh") => self.handle_refresh_get(&req, &realm).await,
            (Method::POST, "/refresh") => self.handle_refresh_post(&req, &realm).await,
            (Method::POST, "/logout") => self.handle_logout(&req, &realm).await,
            (Method::GET, "/invite") => self.handle_invite_get(&req, &realm, host).await,
            (Method::POST, "/invite/accept") => {
                self.handle_invite_accept(req, &realm, host).await
            }
            _ => auth_json(StatusCode::NOT_FOUND, r#"{"error":"unknown auth endpoint"}"#),
        }
    }

    fn handle_me(&self, req: &Request<Incoming>, realm: &AuthRealmSpec) -> Response<AuthBody> {
        let Some(tok) = extract_cookie(req.headers(), COOKIE_ACCESS_TOKEN) else {
            return auth_json(StatusCode::UNAUTHORIZED, r#"{"error":"unauthenticated"}"#);
        };
        let signer = self
            .secret_key
            .derive_auth_token_key(&realm.name.0, realm.key_version);
        match signer.verify_access_token(&tok, &realm.name.0, now_secs()) {
            TokenCheck::Valid(c) if c.epoch >= realm.revocation_epoch => {
                let body = serde_json::json!({
                    "realm": c.realm,
                    "user": c.sub,
                    "email": c.email,
                    "roles": c.roles,
                    "method": c.method,
                });
                auth_json_value(StatusCode::OK, &body)
            }
            _ => auth_json(StatusCode::UNAUTHORIZED, r#"{"error":"unauthenticated"}"#),
        }
    }

    async fn handle_refresh_get(
        &self,
        req: &Request<Incoming>,
        realm: &AuthRealmSpec,
    ) -> Response<AuthBody> {
        let query = crate::do_backend::parse_query_string(req.uri().query().unwrap_or(""));
        let next = query
            .get("next")
            .and_then(|n| validate_next_path(n))
            .unwrap_or("/");
        let Some(rt) = extract_cookie(req.headers(), COOKIE_REFRESH_TOKEN) else {
            return auth_redirect(
                StatusCode::FOUND,
                &format!("/__alakir_auth/login?next={}", url_encode(next)),
                &[clear_host_cookie(COOKIE_ACCESS_TOKEN)],
            );
        };
        match self.store.rotate_session(&realm.name.0, &rt, now_secs()).await {
            Ok(RefreshOutcome::Rotated {
                user,
                method,
                new_refresh_cookie,
                session_ttl_remaining,
            }) => match self.mint_access_cookie(realm, &user, &method) {
                Ok(at_cookie) => {
                    let rt_cookie =
                        build_host_cookie(COOKIE_REFRESH_TOKEN, &new_refresh_cookie, session_ttl_remaining);
                    auth_redirect(StatusCode::FOUND, next, &[at_cookie, rt_cookie])
                }
                Err(_) => auth_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    r#"{"error":"token signing failed"}"#,
                ),
            },
            Ok(RefreshOutcome::GraceReuse { user, method }) => {
                match self.mint_access_cookie(realm, &user, &method) {
                    Ok(at_cookie) => auth_redirect(StatusCode::FOUND, next, &[at_cookie]),
                    Err(_) => auth_json(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        r#"{"error":"token signing failed"}"#,
                    ),
                }
            }
            Ok(RefreshOutcome::Rejected) => auth_redirect(
                StatusCode::FOUND,
                &format!("/__alakir_auth/login?next={}", url_encode(next)),
                &[
                    clear_host_cookie(COOKIE_ACCESS_TOKEN),
                    clear_host_cookie(COOKIE_REFRESH_TOKEN),
                ],
            ),
            Err(_) => auth_json(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"auth store unavailable"}"#,
            ),
        }
    }

    async fn handle_refresh_post(
        &self,
        req: &Request<Incoming>,
        realm: &AuthRealmSpec,
    ) -> Response<AuthBody> {
        let Some(rt) = extract_cookie(req.headers(), COOKIE_REFRESH_TOKEN) else {
            return auth_json(StatusCode::UNAUTHORIZED, r#"{"error":"missing refresh session"}"#);
        };
        match self.store.rotate_session(&realm.name.0, &rt, now_secs()).await {
            Ok(RefreshOutcome::Rotated {
                user,
                method,
                new_refresh_cookie,
                session_ttl_remaining,
            }) => match self.mint_access_cookie(realm, &user, &method) {
                Ok(at_cookie) => {
                    let rt_cookie =
                        build_host_cookie(COOKIE_REFRESH_TOKEN, &new_refresh_cookie, session_ttl_remaining);
                    let mut resp = auth_json(StatusCode::OK, r#"{"ok":true}"#);
                    append_cookies(&mut resp, &[at_cookie, rt_cookie]);
                    resp
                }
                Err(_) => auth_json(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    r#"{"error":"token signing failed"}"#,
                ),
            },
            Ok(RefreshOutcome::GraceReuse { user, method }) => {
                match self.mint_access_cookie(realm, &user, &method) {
                    Ok(at_cookie) => {
                        let mut resp = auth_json(StatusCode::OK, r#"{"ok":true}"#);
                        append_cookies(&mut resp, &[at_cookie]);
                        resp
                    }
                    Err(_) => auth_json(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        r#"{"error":"token signing failed"}"#,
                    ),
                }
            }
            Ok(RefreshOutcome::Rejected) => {
                let mut resp =
                    auth_json(StatusCode::UNAUTHORIZED, r#"{"error":"session expired or revoked"}"#);
                append_cookies(
                    &mut resp,
                    &[
                        clear_host_cookie(COOKIE_ACCESS_TOKEN),
                        clear_host_cookie(COOKIE_REFRESH_TOKEN),
                    ],
                );
                resp
            }
            Err(_) => auth_json(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"auth store unavailable"}"#,
            ),
        }
    }

    async fn handle_logout(
        &self,
        req: &Request<Incoming>,
        realm: &AuthRealmSpec,
    ) -> Response<AuthBody> {
        if let Some(rt) = extract_cookie(req.headers(), COOKIE_REFRESH_TOKEN)
            && let Some((sid, _)) = rt.split_once('.')
        {
            let _ = self.store.revoke_session(&realm.name.0, sid, now_secs()).await;
        }
        let mut resp = auth_json(StatusCode::OK, r#"{"ok":true}"#);
        append_cookies(
            &mut resp,
            &[
                clear_host_cookie(COOKIE_ACCESS_TOKEN),
                clear_host_cookie(COOKIE_REFRESH_TOKEN),
                clear_host_cookie(COOKIE_TX),
            ],
        );
        resp
    }

    /// Read-only invite landing endpoint.
    /// - If `?token=...` is present, validates the invite without consuming it, seals the token
    ///   into `__Host-alakir_tx`, and returns `303 See Other` to clean `/__alakir_auth/invite`
    ///   (removing the secret token from browser history and Referer headers).
    /// - Without `?token=`, reads `__Host-alakir_tx` and returns invite metadata.
    async fn handle_invite_get(
        &self,
        req: &Request<Incoming>,
        realm: &AuthRealmSpec,
        host: &str,
    ) -> Response<AuthBody> {
        let query = crate::do_backend::parse_query_string(req.uri().query().unwrap_or(""));
        let now = now_secs();
        let tx_aad = format!("{}|{}|invite", realm.name.0, host);
        let tx_key = self.secret_key.derive_auth_tx_key(&realm.name.0);

        if let Some(raw_token) = query.get("token") {
            match self.store.peek_invite(&realm.name.0, raw_token, now).await {
                Ok(Some(inv)) => {
                    let payload = InviteTxPayload {
                        token: raw_token.clone(),
                        exp: inv.expires_at,
                    };
                    let Ok(bytes) = serde_json::to_vec(&payload) else {
                        return auth_json(StatusCode::INTERNAL_SERVER_ERROR, r#"{"error":"encode"}"#);
                    };
                    let Ok(sealed) = tx_key.seal(tx_aad.as_bytes(), &bytes) else {
                        return auth_json(StatusCode::INTERNAL_SERVER_ERROR, r#"{"error":"seal"}"#);
                    };
                    let tx_ttl = inv.expires_at.saturating_sub(now).min(1800);
                    let cookie = build_host_cookie(COOKIE_TX, &sealed, tx_ttl);
                    return auth_redirect(StatusCode::SEE_OTHER, "/__alakir_auth/invite", &[cookie]);
                }
                Ok(None) => {
                    return auth_json(
                        StatusCode::NOT_FOUND,
                        r#"{"error":"invite invalid or expired"}"#,
                    );
                }
                Err(_) => {
                    return auth_json(
                        StatusCode::SERVICE_UNAVAILABLE,
                        r#"{"error":"auth store unavailable"}"#,
                    );
                }
            }
        }

        let Some(sealed) = extract_cookie(req.headers(), COOKIE_TX) else {
            return auth_json(StatusCode::NOT_FOUND, r#"{"error":"no active invite"}"#);
        };
        let Ok(plain) = tx_key.open(tx_aad.as_bytes(), &sealed) else {
            return auth_json(StatusCode::NOT_FOUND, r#"{"error":"invalid invite session"}"#);
        };
        let Ok(payload) = serde_json::from_slice::<InviteTxPayload>(&plain) else {
            return auth_json(StatusCode::NOT_FOUND, r#"{"error":"invalid invite session"}"#);
        };
        match self.store.peek_invite(&realm.name.0, &payload.token, now).await {
            Ok(Some(inv)) => {
                let wants_html = req
                    .headers()
                    .get(ACCEPT)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|a| a.contains("text/html"));
                if wants_html {
                    auth_html(
                        StatusCode::OK,
                        format!(
                            "<!doctype html><html><head><meta charset=utf-8><title>Accept Invite</title></head>\
                             <body><h1>Accept Invite ({})</h1><p>Email: {}</p></body></html>",
                            escape_html(&realm.name.0),
                            escape_html(&inv.email),
                        ),
                    )
                } else {
                    auth_json_value(
                        StatusCode::OK,
                        &serde_json::json!({
                            "realm": inv.realm,
                            "email": inv.email,
                            "roles": inv.roles,
                            "expires_at": inv.expires_at,
                            "passkeys": realm.passkeys,
                            "oidc": realm.oidc.iter().map(|p| serde_json::json!({
                                "id": p.id,
                                "display_name": p.display_name.as_deref().unwrap_or(&p.id),
                            })).collect::<Vec<_>>(),
                        }),
                    )
                }
            }
            Ok(None) => auth_json(
                StatusCode::NOT_FOUND,
                r#"{"error":"invite invalid or expired"}"#,
            ),
            Err(_) => auth_json(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"auth store unavailable"}"#,
            ),
        }
    }

    /// Consume the sealed invite token via atomic `DELETE ... RETURNING` and create the user + session.
    /// (Slices 3 & 4 attach a Passkey or OIDC identity before/during invite consumption.)
    async fn handle_invite_accept(
        &self,
        req: Request<Incoming>,
        realm: &AuthRealmSpec,
        host: &str,
    ) -> Response<AuthBody> {
        let tx_aad = format!("{}|{}|invite", realm.name.0, host);
        let tx_key = self.secret_key.derive_auth_tx_key(&realm.name.0);
        let Some(sealed) = extract_cookie(req.headers(), COOKIE_TX) else {
            return auth_json(StatusCode::BAD_REQUEST, r#"{"error":"missing invite cookie"}"#);
        };
        let Ok(plain) = tx_key.open(tx_aad.as_bytes(), &sealed) else {
            return auth_json(StatusCode::BAD_REQUEST, r#"{"error":"invalid invite cookie"}"#);
        };
        let Ok(payload) = serde_json::from_slice::<InviteTxPayload>(&plain) else {
            return auth_json(StatusCode::BAD_REQUEST, r#"{"error":"invalid invite cookie"}"#);
        };
        // Bound & drain request body even if unused to prevent h1 keep-alive desync.
        if Limited::new(req.into_body(), MAX_AUTH_BODY_BYTES)
            .collect()
            .await
            .is_err()
        {
            return auth_json(
                StatusCode::PAYLOAD_TOO_LARGE,
                r#"{"error":"request body too large"}"#,
            );
        }
        let now = now_secs();
        let invite = match self
            .store
            .consume_invite(&realm.name.0, &payload.token, now)
            .await
        {
            Ok(Some(inv)) => inv,
            Ok(None) => {
                return auth_json(
                    StatusCode::GONE,
                    r#"{"error":"invite already used or expired"}"#,
                );
            }
            Err(_) => {
                return auth_json(
                    StatusCode::SERVICE_UNAVAILABLE,
                    r#"{"error":"auth store unavailable"}"#,
                );
            }
        };
        let user = match self.store.get_user_by_email(&realm.name.0, &invite.email).await {
            Ok(Some(existing)) => existing,
            Ok(None) => match self
                .store
                .create_user(&realm.name.0, &invite.email, &invite.roles)
                .await
            {
                Ok(u) => u,
                Err(_) => {
                    return auth_json(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        r#"{"error":"failed to create user"}"#,
                    );
                }
            },
            Err(_) => {
                return auth_json(
                    StatusCode::SERVICE_UNAVAILABLE,
                    r#"{"error":"auth store unavailable"}"#,
                );
            }
        };
        if user.disabled {
            return auth_json(StatusCode::FORBIDDEN, r#"{"error":"account disabled"}"#);
        }
        match self.issue_session_cookies(realm, &user, "invite").await {
            Ok((at_cookie, rt_cookie)) => {
                let mut resp = auth_json_value(
                    StatusCode::OK,
                    &serde_json::json!({
                        "user": user.id,
                        "email": user.email,
                        "roles": user.roles,
                    }),
                );
                append_cookies(
                    &mut resp,
                    &[at_cookie, rt_cookie, clear_host_cookie(COOKIE_TX)],
                );
                resp
            }
            Err(_) => auth_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                r#"{"error":"failed to issue session"}"#,
            ),
        }
    }
}

pub(crate) fn extract_cookie(headers: &hyper::HeaderMap, target: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for raw in headers.get_all(COOKIE).iter().filter_map(|v| v.to_str().ok()) {
        for pair in raw.split(';') {
            if let Some((k, v)) = pair.trim().split_once('=')
                && k.trim() == target
            {
                if found.is_some() {
                    return None; // reject duplicate auth cookies
                }
                found = Some(v.trim().to_string());
            }
        }
    }
    found.filter(|s| !s.is_empty())
}

pub(crate) fn verify_same_origin(headers: &hyper::HeaderMap, host: &str, is_https: bool) -> bool {
    let scheme = if is_https { "https" } else { "http" };
    let expected = format!("{scheme}://{host}");
    let Some(origin) = headers.get(ORIGIN).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    if !origin.eq_ignore_ascii_case(&expected) {
        return false;
    }
    if let Some(sfs) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && !sfs.eq_ignore_ascii_case("same-origin")
    {
        return false;
    }
    true
}

pub(crate) fn append_cookies(resp: &mut Response<AuthBody>, cookies: &[String]) {
    for c in cookies {
        if let Ok(hv) = hyper::header::HeaderValue::from_str(c) {
            resp.headers_mut().append(SET_COOKIE, hv);
        }
    }
}

pub(crate) fn auth_json(status: StatusCode, body: &'static str) -> Response<AuthBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header(CACHE_CONTROL, "no-store")
        .header(REFERRER_POLICY, "no-referrer")
        .header("x-content-type-options", "nosniff")
        .header("x-frame-options", "DENY")
        .body(
            Full::new(Bytes::from_static(body.as_bytes()))
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap()
}

pub(crate) fn auth_json_value(status: StatusCode, val: &serde_json::Value) -> Response<AuthBody> {
    let bytes = serde_json::to_vec(val).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .header(CACHE_CONTROL, "no-store")
        .header(REFERRER_POLICY, "no-referrer")
        .header("x-content-type-options", "nosniff")
        .header("x-frame-options", "DENY")
        .body(
            Full::new(Bytes::from(bytes))
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap()
}

pub(crate) fn auth_html(status: StatusCode, html: String) -> Response<AuthBody> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(CACHE_CONTROL, "no-store")
        .header(REFERRER_POLICY, "no-referrer")
        .header("x-content-type-options", "nosniff")
        .header("x-frame-options", "DENY")
        .header(
            "content-security-policy",
            "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'",
        )
        .body(
            Full::new(Bytes::from(html))
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap()
}

pub(crate) fn auth_redirect(
    status: StatusCode,
    location: &str,
    cookies: &[String],
) -> Response<AuthBody> {
    let mut resp = Response::builder()
        .status(status)
        .header(CACHE_CONTROL, "no-store")
        .header(REFERRER_POLICY, "no-referrer")
        .header("x-content-type-options", "nosniff")
        .header("x-frame-options", "DENY")
        .body(
            Full::new(Bytes::new())
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap();
    if let Ok(hv) = hyper::header::HeaderValue::from_str(location) {
        resp.headers_mut().insert(LOCATION, hv);
    }
    append_cookies(&mut resp, cookies);
    resp
}

pub(crate) fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub(crate) fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
