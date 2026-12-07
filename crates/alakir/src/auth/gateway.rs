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
    AccessClaims, AuthRealmSpec, COOKIE_ACCESS_TOKEN, COOKIE_REFRESH_TOKEN, COOKIE_TX,
    SignupPolicy, TokenCheck, canonicalize_email, email_matches_domains, rp_id_matches_host,
    validate_next_path,
};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::header::{
    ACCEPT, CACHE_CONTROL, CONTENT_TYPE, COOKIE, LOCATION, ORIGIN, REFERRER_POLICY, SET_COOKIE,
};
use hyper::{Method, Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use super::oidc::{self, OidcClient};
use super::store::{AuthPasskeyRecord, AuthStore, AuthUserRecord, RefreshOutcome};
use super::ui;
use super::webauthn::{self, COSE_ALG_EDDSA, COSE_ALG_ES256};
use super::{build_host_cookie, clear_host_cookie, now_secs, random_token_b64url};
use crate::crypto::{SecretKey, ct_eq};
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

#[derive(Debug, Clone, Serialize, Deserialize)]
enum PasskeyRegMode {
    ExistingUser {
        user_id: String,
    },
    Invite {
        token: String,
        email: String,
        roles: Vec<String>,
    },
    OpenSignup {
        email: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PasskeyRegTx {
    challenge: String,
    mode: PasskeyRegMode,
    label: String,
    exp: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PasskeyLoginTx {
    challenge: String,
    exp: u64,
}

#[derive(Debug, Default, Deserialize)]
struct PasskeyRegStartReq {
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PasskeyRegFinishReq {
    client_data_json: String,
    attestation_object: String,
}

#[derive(Debug, Deserialize)]
struct PasskeyLoginFinishReq {
    credential_id: String,
    client_data_json: String,
    authenticator_data: String,
    signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OidcTxPayload {
    provider: String,
    state: String,
    nonce: String,
    code_verifier: String,
    next: String,
    invite_token: Option<String>,
    link_user_id: Option<String>,
    exp: u64,
}

/// First-party Edge Auth HTTP handler mounted at `/__alakir_auth/*`.
pub struct AuthGateway {
    pub store: Arc<AuthStore>,
    pub secret_key: Arc<SecretKey>,
    snapshot_rx: watch::Receiver<Arc<IngressSnapshot>>,
    oidc: Arc<OidcClient>,
    rate_buckets: Mutex<HashMap<(IpAddr, String), RateBucket>>,
}

impl AuthGateway {
    pub fn new(
        store: Arc<AuthStore>,
        secret_key: Arc<SecretKey>,
        snapshot_rx: watch::Receiver<Arc<IngressSnapshot>>,
    ) -> Self {
        Self::with_oidc_client(store, secret_key, snapshot_rx, Arc::new(OidcClient::new()))
    }

    pub fn with_oidc_client(
        store: Arc<AuthStore>,
        secret_key: Arc<SecretKey>,
        snapshot_rx: watch::Receiver<Arc<IngressSnapshot>>,
        oidc: Arc<OidcClient>,
    ) -> Self {
        Self {
            store,
            secret_key,
            snapshot_rx,
            oidc,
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
        let refresh_cookie =
            build_host_cookie(COOKIE_REFRESH_TOKEN, &raw_rt, realm.session_ttl_secs);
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
            return auth_json(
                StatusCode::NOT_FOUND,
                r#"{"error":"auth realm not configured"}"#,
            );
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
            return auth_json(
                StatusCode::FORBIDDEN,
                r#"{"error":"cross-origin auth request rejected"}"#,
            );
        }

        match (method, sub_path.as_str()) {
            (Method::GET, "/login") => self.handle_login_page(&req, &realm),
            (Method::GET, "/assets/auth.js") => auth_js_response(),
            (Method::GET, "/me") => self.handle_me(&req, &realm),
            (Method::GET, "/refresh") => self.handle_refresh_get(&req, &realm).await,
            (Method::POST, "/refresh") => self.handle_refresh_post(&req, &realm).await,
            (Method::POST, "/logout") => self.handle_logout(&req, &realm).await,
            (Method::GET, "/invite") => self.handle_invite_get(&req, &realm, host).await,
            (Method::POST, "/invite/accept") => self.handle_invite_accept(req, &realm, host).await,
            (Method::POST, "/passkey/register/start") => {
                self.handle_passkey_register_start(req, &realm, host).await
            }
            (Method::POST, "/passkey/register/finish") => {
                self.handle_passkey_register_finish(req, &realm, host, is_https)
                    .await
            }
            (Method::POST, "/passkey/login/start") => {
                self.handle_passkey_login_start(req, &realm, host).await
            }
            (Method::POST, "/passkey/login/finish") => {
                self.handle_passkey_login_finish(req, &realm, host, is_https)
                    .await
            }
            (Method::GET, p) if p.starts_with("/oidc/") => {
                let rest = &p["/oidc/".len()..];
                if let Some((provider_id, action)) = rest.split_once('/') {
                    match action {
                        "start" => {
                            self.handle_oidc_start(&req, &realm, provider_id, host, is_https)
                                .await
                        }
                        "callback" => {
                            self.handle_oidc_callback(
                                &req,
                                &snap,
                                &realm,
                                provider_id,
                                host,
                                is_https,
                            )
                            .await
                        }
                        _ => auth_json(
                            StatusCode::NOT_FOUND,
                            r#"{"error":"unknown oidc endpoint"}"#,
                        ),
                    }
                } else {
                    auth_json(
                        StatusCode::NOT_FOUND,
                        r#"{"error":"unknown oidc endpoint"}"#,
                    )
                }
            }
            _ => auth_json(
                StatusCode::NOT_FOUND,
                r#"{"error":"unknown auth endpoint"}"#,
            ),
        }
    }

    fn handle_login_page(
        &self,
        req: &Request<Incoming>,
        realm: &AuthRealmSpec,
    ) -> Response<AuthBody> {
        let query = crate::do_backend::parse_query_string(req.uri().query().unwrap_or(""));
        let next = query
            .get("next")
            .and_then(|n| validate_next_path(n))
            .unwrap_or("/");
        auth_html(StatusCode::OK, ui::render_login_page(realm, next))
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
        match self
            .store
            .rotate_session(&realm.name.0, &rt, now_secs())
            .await
        {
            Ok(RefreshOutcome::Rotated {
                user,
                method,
                new_refresh_cookie,
                session_ttl_remaining,
            }) => match self.mint_access_cookie(realm, &user, &method) {
                Ok(at_cookie) => {
                    let rt_cookie = build_host_cookie(
                        COOKIE_REFRESH_TOKEN,
                        &new_refresh_cookie,
                        session_ttl_remaining,
                    );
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
            return auth_json(
                StatusCode::UNAUTHORIZED,
                r#"{"error":"missing refresh session"}"#,
            );
        };
        match self
            .store
            .rotate_session(&realm.name.0, &rt, now_secs())
            .await
        {
            Ok(RefreshOutcome::Rotated {
                user,
                method,
                new_refresh_cookie,
                session_ttl_remaining,
            }) => match self.mint_access_cookie(realm, &user, &method) {
                Ok(at_cookie) => {
                    let rt_cookie = build_host_cookie(
                        COOKIE_REFRESH_TOKEN,
                        &new_refresh_cookie,
                        session_ttl_remaining,
                    );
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
                let mut resp = auth_json(
                    StatusCode::UNAUTHORIZED,
                    r#"{"error":"session expired or revoked"}"#,
                );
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
            let _ = self
                .store
                .revoke_session(&realm.name.0, sid, now_secs())
                .await;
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
                        return auth_json(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            r#"{"error":"encode"}"#,
                        );
                    };
                    let Ok(sealed) = tx_key.seal(tx_aad.as_bytes(), &bytes) else {
                        return auth_json(StatusCode::INTERNAL_SERVER_ERROR, r#"{"error":"seal"}"#);
                    };
                    let tx_ttl = inv.expires_at.saturating_sub(now).min(1800);
                    let cookie = build_host_cookie(COOKIE_TX, &sealed, tx_ttl);
                    return auth_redirect(
                        StatusCode::SEE_OTHER,
                        "/__alakir_auth/invite",
                        &[cookie],
                    );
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
            return auth_json(
                StatusCode::NOT_FOUND,
                r#"{"error":"invalid invite session"}"#,
            );
        };
        let Ok(payload) = serde_json::from_slice::<InviteTxPayload>(&plain) else {
            return auth_json(
                StatusCode::NOT_FOUND,
                r#"{"error":"invalid invite session"}"#,
            );
        };
        match self
            .store
            .peek_invite(&realm.name.0, &payload.token, now)
            .await
        {
            Ok(Some(inv)) => {
                let wants_html = req
                    .headers()
                    .get(ACCEPT)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|a| a.contains("text/html"));
                if wants_html {
                    auth_html(StatusCode::OK, ui::render_invite_page(realm, &inv.email))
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
            return auth_json(
                StatusCode::BAD_REQUEST,
                r#"{"error":"missing invite cookie"}"#,
            );
        };
        let Ok(plain) = tx_key.open(tx_aad.as_bytes(), &sealed) else {
            return auth_json(
                StatusCode::BAD_REQUEST,
                r#"{"error":"invalid invite cookie"}"#,
            );
        };
        let Ok(payload) = serde_json::from_slice::<InviteTxPayload>(&plain) else {
            return auth_json(
                StatusCode::BAD_REQUEST,
                r#"{"error":"invalid invite cookie"}"#,
            );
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
        let user = match self
            .store
            .get_user_by_email(&realm.name.0, &invite.email)
            .await
        {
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

    fn effective_rp_id<'a>(&self, realm: &'a AuthRealmSpec, host: &'a str) -> &'a str {
        if let Some(rp) = realm.rp_id.as_deref()
            && rp_id_matches_host(rp, host)
        {
            rp
        } else {
            host
        }
    }

    async fn handle_passkey_register_start(
        &self,
        req: Request<Incoming>,
        realm: &AuthRealmSpec,
        host: &str,
    ) -> Response<AuthBody> {
        if !realm.passkeys {
            return auth_json(
                StatusCode::FORBIDDEN,
                r#"{"error":"passkeys are disabled on this realm"}"#,
            );
        }
        let now = now_secs();
        let headers = req.headers().clone();
        let body_bytes = match Limited::new(req.into_body(), MAX_AUTH_BODY_BYTES)
            .collect()
            .await
        {
            Ok(c) => c.to_bytes(),
            Err(_) => {
                return auth_json(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    r#"{"error":"request body too large"}"#,
                );
            }
        };
        let req_body: PasskeyRegStartReq = if body_bytes.is_empty() {
            PasskeyRegStartReq::default()
        } else {
            match serde_json::from_slice(&body_bytes) {
                Ok(b) => b,
                Err(_) => return auth_json(StatusCode::BAD_REQUEST, r#"{"error":"invalid JSON"}"#),
            }
        };
        let label = req_body
            .label
            .unwrap_or_else(|| "Passkey".to_string())
            .chars()
            .take(64)
            .collect::<String>();

        let tx_key = self.secret_key.derive_auth_tx_key(&realm.name.0);
        // Determine who is authorized to register a passkey:
        // 1) Already authenticated user adding a passkey
        // 2) Active sealed invite cookie (read-only peek; consumed on /finish)
        // 3) SignupPolicy::Open with an unclaimed email
        let (mode, display_email, user_handle_id) = if let Some(at) =
            extract_cookie(&headers, COOKIE_ACCESS_TOKEN)
            && let TokenCheck::Valid(c) = self
                .secret_key
                .derive_auth_token_key(&realm.name.0, realm.key_version)
                .verify_access_token(&at, &realm.name.0, now)
            && c.epoch >= realm.revocation_epoch
        {
            (
                PasskeyRegMode::ExistingUser {
                    user_id: c.sub.clone(),
                },
                c.email,
                c.sub,
            )
        } else if let Some(invite_token) = extract_cookie(&headers, COOKIE_TX).and_then(|sealed| {
            if let Ok(plain) = tx_key.open(
                format!("{}|{}|invite", realm.name.0, host).as_bytes(),
                &sealed,
            ) && let Ok(inv_tx) = serde_json::from_slice::<InviteTxPayload>(&plain)
            {
                return Some(inv_tx.token);
            }
            if let Ok(plain) = tx_key.open(
                format!("{}|{}|passkey_reg", realm.name.0, host).as_bytes(),
                &sealed,
            ) && let Ok(prev_tx) = serde_json::from_slice::<PasskeyRegTx>(&plain)
                && let PasskeyRegMode::Invite { token, .. } = prev_tx.mode
            {
                return Some(token);
            }
            None
        }) && let Ok(Some(inv)) = self
            .store
            .peek_invite(&realm.name.0, &invite_token, now)
            .await
        {
            let handle = format!("inv_{}", inv.id);
            (
                PasskeyRegMode::Invite {
                    token: invite_token,
                    email: inv.email.clone(),
                    roles: inv.roles,
                },
                inv.email,
                handle,
            )
        } else if matches!(realm.signup, SignupPolicy::Open) {
            let Some(email) = req_body.email.as_deref().and_then(canonicalize_email) else {
                return auth_json(
                    StatusCode::BAD_REQUEST,
                    r#"{"error":"valid email required for registration"}"#,
                );
            };
            match self.store.get_user_by_email(&realm.name.0, &email).await {
                Ok(Some(_)) => {
                    return auth_json(
                        StatusCode::CONFLICT,
                        r#"{"error":"account already exists; sign in instead"}"#,
                    );
                }
                Ok(None) => {}
                Err(_) => {
                    return auth_json(
                        StatusCode::SERVICE_UNAVAILABLE,
                        r#"{"error":"auth store unavailable"}"#,
                    );
                }
            }
            let handle = format!("reg_{email}");
            (
                PasskeyRegMode::OpenSignup {
                    email: email.clone(),
                },
                email,
                handle,
            )
        } else {
            return auth_json(
                StatusCode::FORBIDDEN,
                r#"{"error":"invitation or active session required to register passkey"}"#,
            );
        };

        let Ok(challenge) = random_token_b64url(32) else {
            return auth_json(StatusCode::INTERNAL_SERVER_ERROR, r#"{"error":"rng"}"#);
        };
        let tx = PasskeyRegTx {
            challenge: challenge.clone(),
            mode,
            label,
            exp: now.saturating_add(300),
        };
        let Ok(tx_bytes) = serde_json::to_vec(&tx) else {
            return auth_json(StatusCode::INTERNAL_SERVER_ERROR, r#"{"error":"encode"}"#);
        };
        let aad = format!("{}|{}|passkey_reg", realm.name.0, host);
        let Ok(sealed_tx) = tx_key.seal(aad.as_bytes(), &tx_bytes) else {
            return auth_json(StatusCode::INTERNAL_SERVER_ERROR, r#"{"error":"seal"}"#);
        };
        let rp_id = self.effective_rp_id(realm, host);
        let uv = if realm.effective_require_uv() {
            "required"
        } else {
            "preferred"
        };
        let options = serde_json::json!({
            "challenge": challenge,
            "rp": { "id": rp_id, "name": realm.name.0 },
            "user": {
                "id": URL_SAFE_NO_PAD.encode(user_handle_id.as_bytes()),
                "name": display_email,
                "displayName": display_email,
            },
            "pubKeyCredParams": [
                { "type": "public-key", "alg": COSE_ALG_ES256 },
                { "type": "public-key", "alg": COSE_ALG_EDDSA },
            ],
            "timeout": 300000,
            "attestation": "none",
            "authenticatorSelection": {
                "residentKey": "required",
                "requireResidentKey": true,
                "userVerification": uv,
            },
        });
        let mut resp = auth_json_value(StatusCode::OK, &options);
        append_cookies(&mut resp, &[build_host_cookie(COOKIE_TX, &sealed_tx, 300)]);
        resp
    }

    async fn handle_passkey_register_finish(
        &self,
        req: Request<Incoming>,
        realm: &AuthRealmSpec,
        host: &str,
        is_https: bool,
    ) -> Response<AuthBody> {
        if !realm.passkeys {
            return auth_json(
                StatusCode::FORBIDDEN,
                r#"{"error":"passkeys are disabled on this realm"}"#,
            );
        }
        let now = now_secs();
        let headers = req.headers().clone();
        let tx_key = self.secret_key.derive_auth_tx_key(&realm.name.0);
        let aad = format!("{}|{}|passkey_reg", realm.name.0, host);
        let Some(sealed) = extract_cookie(&headers, COOKIE_TX) else {
            return auth_json(
                StatusCode::BAD_REQUEST,
                r#"{"error":"missing passkey registration challenge"}"#,
            );
        };
        let Ok(plain) = tx_key.open(aad.as_bytes(), &sealed) else {
            return auth_json(
                StatusCode::BAD_REQUEST,
                r#"{"error":"invalid passkey registration challenge"}"#,
            );
        };
        let Ok(tx) = serde_json::from_slice::<PasskeyRegTx>(&plain) else {
            return auth_json(
                StatusCode::BAD_REQUEST,
                r#"{"error":"corrupt passkey registration challenge"}"#,
            );
        };
        if tx.exp <= now {
            return auth_json(
                StatusCode::BAD_REQUEST,
                r#"{"error":"passkey registration challenge expired"}"#,
            );
        }
        let body_bytes = match Limited::new(req.into_body(), MAX_AUTH_BODY_BYTES)
            .collect()
            .await
        {
            Ok(c) => c.to_bytes(),
            Err(_) => {
                return auth_json(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    r#"{"error":"request body too large"}"#,
                );
            }
        };
        let body: PasskeyRegFinishReq = match serde_json::from_slice(&body_bytes) {
            Ok(b) => b,
            Err(_) => return auth_json(StatusCode::BAD_REQUEST, r#"{"error":"invalid JSON"}"#),
        };
        let (Ok(cdj), Ok(att)) = (
            URL_SAFE_NO_PAD.decode(&body.client_data_json),
            URL_SAFE_NO_PAD.decode(&body.attestation_object),
        ) else {
            return auth_json(
                StatusCode::BAD_REQUEST,
                r#"{"error":"invalid base64url encoding"}"#,
            );
        };
        let expected_origin = format!("{}://{host}", if is_https { "https" } else { "http" });
        let rp_id = self.effective_rp_id(realm, host);
        let verified = match webauthn::verify_registration(
            &cdj,
            &att,
            &tx.challenge,
            &expected_origin,
            rp_id,
            realm.effective_require_uv(),
        ) {
            Ok(v) => v,
            Err(_) => {
                return auth_json(
                    StatusCode::BAD_REQUEST,
                    r#"{"error":"passkey registration verification failed"}"#,
                );
            }
        };

        let (user, issue_new_session) = match tx.mode {
            PasskeyRegMode::ExistingUser { user_id } => {
                match self.store.get_user_by_id(&realm.name.0, &user_id).await {
                    Ok(Some(u)) if !u.disabled => (u, false),
                    Ok(_) => {
                        return auth_json(
                            StatusCode::FORBIDDEN,
                            r#"{"error":"account unavailable"}"#,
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
            PasskeyRegMode::Invite { token, .. } => {
                let invite = match self.store.consume_invite(&realm.name.0, &token, now).await {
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
                let u = match self
                    .store
                    .get_user_by_email(&realm.name.0, &invite.email)
                    .await
                {
                    Ok(Some(existing)) => existing,
                    Ok(None) => match self
                        .store
                        .create_user(&realm.name.0, &invite.email, &invite.roles)
                        .await
                    {
                        Ok(created) => created,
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
                if u.disabled {
                    return auth_json(StatusCode::FORBIDDEN, r#"{"error":"account disabled"}"#);
                }
                (u, true)
            }
            PasskeyRegMode::OpenSignup { email } => {
                if !matches!(realm.signup, SignupPolicy::Open) {
                    return auth_json(StatusCode::FORBIDDEN, r#"{"error":"signup closed"}"#);
                }
                match self.store.create_user(&realm.name.0, &email, &[]).await {
                    Ok(u) => (u, true),
                    Err(_) => {
                        return auth_json(
                            StatusCode::CONFLICT,
                            r#"{"error":"account already exists"}"#,
                        );
                    }
                }
            }
        };

        let pk_rec = AuthPasskeyRecord {
            realm: realm.name.0.clone(),
            cred_id: verified.cred_id_b64url,
            user_id: user.id.clone(),
            alg: verified.alg,
            pubkey_b64: verified.pubkey_b64url,
            sign_count: verified.sign_count,
            label: tx.label,
            created_at: now,
        };
        if self.store.insert_passkey(&pk_rec).await.is_err() {
            return auth_json(
                StatusCode::CONFLICT,
                r#"{"error":"passkey already registered"}"#,
            );
        }

        let mut cookies = vec![clear_host_cookie(COOKIE_TX)];
        if issue_new_session {
            match self.issue_session_cookies(realm, &user, "passkey").await {
                Ok((at, rt)) => {
                    cookies.push(at);
                    cookies.push(rt);
                }
                Err(_) => {
                    return auth_json(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        r#"{"error":"failed to issue session"}"#,
                    );
                }
            }
        }
        let mut resp = auth_json_value(
            StatusCode::OK,
            &serde_json::json!({
                "ok": true,
                "user": user.id,
                "email": user.email,
                "roles": user.roles,
            }),
        );
        append_cookies(&mut resp, &cookies);
        resp
    }

    async fn handle_passkey_login_start(
        &self,
        req: Request<Incoming>,
        realm: &AuthRealmSpec,
        host: &str,
    ) -> Response<AuthBody> {
        if !realm.passkeys {
            return auth_json(
                StatusCode::FORBIDDEN,
                r#"{"error":"passkeys are disabled on this realm"}"#,
            );
        }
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
        let Ok(challenge) = random_token_b64url(32) else {
            return auth_json(StatusCode::INTERNAL_SERVER_ERROR, r#"{"error":"rng"}"#);
        };
        let tx = PasskeyLoginTx {
            challenge: challenge.clone(),
            exp: now.saturating_add(300),
        };
        let Ok(tx_bytes) = serde_json::to_vec(&tx) else {
            return auth_json(StatusCode::INTERNAL_SERVER_ERROR, r#"{"error":"encode"}"#);
        };
        let tx_key = self.secret_key.derive_auth_tx_key(&realm.name.0);
        let aad = format!("{}|{}|passkey_login", realm.name.0, host);
        let Ok(sealed) = tx_key.seal(aad.as_bytes(), &tx_bytes) else {
            return auth_json(StatusCode::INTERNAL_SERVER_ERROR, r#"{"error":"seal"}"#);
        };
        let rp_id = self.effective_rp_id(realm, host);
        let uv = if realm.effective_require_uv() {
            "required"
        } else {
            "preferred"
        };
        let opts = serde_json::json!({
            "challenge": challenge,
            "rpId": rp_id,
            "timeout": 300000,
            "userVerification": uv,
        });
        let mut resp = auth_json_value(StatusCode::OK, &opts);
        append_cookies(&mut resp, &[build_host_cookie(COOKIE_TX, &sealed, 300)]);
        resp
    }

    async fn handle_passkey_login_finish(
        &self,
        req: Request<Incoming>,
        realm: &AuthRealmSpec,
        host: &str,
        is_https: bool,
    ) -> Response<AuthBody> {
        if !realm.passkeys {
            return auth_json(
                StatusCode::FORBIDDEN,
                r#"{"error":"passkeys are disabled on this realm"}"#,
            );
        }
        let now = now_secs();
        let headers = req.headers().clone();
        let tx_key = self.secret_key.derive_auth_tx_key(&realm.name.0);
        let aad = format!("{}|{}|passkey_login", realm.name.0, host);
        let Some(sealed) = extract_cookie(&headers, COOKIE_TX) else {
            return auth_json(
                StatusCode::BAD_REQUEST,
                r#"{"error":"missing passkey login challenge"}"#,
            );
        };
        let Ok(plain) = tx_key.open(aad.as_bytes(), &sealed) else {
            return auth_json(
                StatusCode::BAD_REQUEST,
                r#"{"error":"invalid passkey login challenge"}"#,
            );
        };
        let Ok(tx) = serde_json::from_slice::<PasskeyLoginTx>(&plain) else {
            return auth_json(
                StatusCode::BAD_REQUEST,
                r#"{"error":"corrupt passkey login challenge"}"#,
            );
        };
        if tx.exp <= now {
            return auth_json(
                StatusCode::BAD_REQUEST,
                r#"{"error":"passkey login challenge expired"}"#,
            );
        }
        let body_bytes = match Limited::new(req.into_body(), MAX_AUTH_BODY_BYTES)
            .collect()
            .await
        {
            Ok(c) => c.to_bytes(),
            Err(_) => {
                return auth_json(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    r#"{"error":"request body too large"}"#,
                );
            }
        };
        let body: PasskeyLoginFinishReq = match serde_json::from_slice(&body_bytes) {
            Ok(b) => b,
            Err(_) => return auth_json(StatusCode::BAD_REQUEST, r#"{"error":"invalid JSON"}"#),
        };
        let (Ok(cdj), Ok(auth_data), Ok(sig)) = (
            URL_SAFE_NO_PAD.decode(&body.client_data_json),
            URL_SAFE_NO_PAD.decode(&body.authenticator_data),
            URL_SAFE_NO_PAD.decode(&body.signature),
        ) else {
            return auth_json(
                StatusCode::BAD_REQUEST,
                r#"{"error":"invalid base64url encoding"}"#,
            );
        };

        let passkey = match self
            .store
            .get_passkey(&realm.name.0, &body.credential_id)
            .await
        {
            Ok(Some(pk)) => pk,
            Ok(None) => {
                return auth_json(
                    StatusCode::UNAUTHORIZED,
                    r#"{"error":"unknown passkey credential"}"#,
                );
            }
            Err(_) => {
                return auth_json(
                    StatusCode::SERVICE_UNAVAILABLE,
                    r#"{"error":"auth store unavailable"}"#,
                );
            }
        };
        let user = match self
            .store
            .get_user_by_id(&realm.name.0, &passkey.user_id)
            .await
        {
            Ok(Some(u)) if !u.disabled => u,
            Ok(_) => {
                return auth_json(
                    StatusCode::UNAUTHORIZED,
                    r#"{"error":"account disabled or missing"}"#,
                );
            }
            Err(_) => {
                return auth_json(
                    StatusCode::SERVICE_UNAVAILABLE,
                    r#"{"error":"auth store unavailable"}"#,
                );
            }
        };

        let expected_origin = format!("{}://{host}", if is_https { "https" } else { "http" });
        let rp_id = self.effective_rp_id(realm, host);
        let new_sign_count = match webauthn::verify_assertion(
            &cdj,
            &auth_data,
            &sig,
            passkey.alg,
            &passkey.pubkey_b64,
            passkey.sign_count,
            &tx.challenge,
            &expected_origin,
            rp_id,
            realm.effective_require_uv(),
        ) {
            Ok(sc) => sc,
            Err(_) => {
                return auth_json(
                    StatusCode::UNAUTHORIZED,
                    r#"{"error":"passkey assertion failed"}"#,
                );
            }
        };
        if new_sign_count != passkey.sign_count {
            let _ = self
                .store
                .update_passkey_sign_count(&realm.name.0, &passkey.cred_id, new_sign_count)
                .await;
        }
        match self.issue_session_cookies(realm, &user, "passkey").await {
            Ok((at, rt)) => {
                let mut resp = auth_json_value(
                    StatusCode::OK,
                    &serde_json::json!({
                        "ok": true,
                        "user": user.id,
                        "email": user.email,
                        "roles": user.roles,
                    }),
                );
                append_cookies(&mut resp, &[at, rt, clear_host_cookie(COOKIE_TX)]);
                resp
            }
            Err(_) => auth_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                r#"{"error":"failed to issue session"}"#,
            ),
        }
    }

    async fn handle_oidc_start(
        &self,
        req: &Request<Incoming>,
        realm: &AuthRealmSpec,
        provider_id: &str,
        host: &str,
        is_https: bool,
    ) -> Response<AuthBody> {
        let Some(provider) = realm.oidc.iter().find(|p| p.id == provider_id) else {
            return auth_json(
                StatusCode::NOT_FOUND,
                r#"{"error":"unknown OIDC provider"}"#,
            );
        };
        let disc = match self
            .oidc
            .discover(&realm.name.0, &provider.id, &provider.issuer)
            .await
        {
            Ok(d) => d,
            Err(_) => {
                return auth_json(
                    StatusCode::BAD_GATEWAY,
                    r#"{"error":"OIDC discovery failed"}"#,
                );
            }
        };

        let now = now_secs();
        let query = crate::do_backend::parse_query_string(req.uri().query().unwrap_or(""));
        let next = query
            .get("next")
            .and_then(|n| validate_next_path(n))
            .unwrap_or("/")
            .to_string();
        let tx_key = self.secret_key.derive_auth_tx_key(&realm.name.0);

        let invite_token = if query.get("mode").map(String::as_str) == Some("invite")
            && let Some(sealed) = extract_cookie(req.headers(), COOKIE_TX)
            && let Ok(plain) = tx_key.open(
                format!("{}|{}|invite", realm.name.0, host).as_bytes(),
                &sealed,
            )
            && let Ok(inv) = serde_json::from_slice::<InviteTxPayload>(&plain)
            && inv.exp > now
        {
            Some(inv.token)
        } else {
            None
        };

        // If user is already signed in and explicitly requests `?mode=link`, bind link_user_id.
        let link_user_id = if query.get("mode").map(String::as_str) == Some("link")
            && let Some(at) = extract_cookie(req.headers(), COOKIE_ACCESS_TOKEN)
            && let TokenCheck::Valid(c) = self
                .secret_key
                .derive_auth_token_key(&realm.name.0, realm.key_version)
                .verify_access_token(&at, &realm.name.0, now)
            && c.epoch >= realm.revocation_epoch
        {
            Some(c.sub)
        } else {
            None
        };

        let (Ok(state), Ok(nonce), Ok(code_verifier)) = (
            random_token_b64url(24),
            random_token_b64url(24),
            random_token_b64url(32),
        ) else {
            return auth_json(StatusCode::INTERNAL_SERVER_ERROR, r#"{"error":"rng"}"#);
        };
        let code_challenge = oidc::pkce_s256_challenge(&code_verifier);

        let tx = OidcTxPayload {
            provider: provider.id.clone(),
            state: state.clone(),
            nonce: nonce.clone(),
            code_verifier,
            next,
            invite_token,
            link_user_id,
            exp: now.saturating_add(300),
        };
        let Ok(tx_bytes) = serde_json::to_vec(&tx) else {
            return auth_json(StatusCode::INTERNAL_SERVER_ERROR, r#"{"error":"encode"}"#);
        };
        let aad = format!("{}|{}|oidc", realm.name.0, host);
        let Ok(sealed_tx) = tx_key.seal(aad.as_bytes(), &tx_bytes) else {
            return auth_json(StatusCode::INTERNAL_SERVER_ERROR, r#"{"error":"seal"}"#);
        };

        let scheme = if is_https { "https" } else { "http" };
        let redirect_uri = format!(
            "{scheme}://{host}/__alakir_auth/oidc/{}/callback",
            url_encode(&provider.id)
        );
        let sep = if disc.authorization_endpoint.contains('?') {
            '&'
        } else {
            '?'
        };
        let auth_url = format!(
            "{}{sep}response_type=code&client_id={}&redirect_uri={}&scope=openid%20email%20profile&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
            disc.authorization_endpoint,
            url_encode(&provider.client_id),
            url_encode(&redirect_uri),
            url_encode(&state),
            url_encode(&nonce),
            url_encode(&code_challenge),
        );
        auth_redirect(
            StatusCode::FOUND,
            &auth_url,
            &[build_host_cookie(COOKIE_TX, &sealed_tx, 300)],
        )
    }

    async fn handle_oidc_callback(
        &self,
        req: &Request<Incoming>,
        snap: &IngressSnapshot,
        realm: &AuthRealmSpec,
        provider_id: &str,
        host: &str,
        is_https: bool,
    ) -> Response<AuthBody> {
        let Some(provider) = realm.oidc.iter().find(|p| p.id == provider_id) else {
            return auth_json(
                StatusCode::NOT_FOUND,
                r#"{"error":"unknown OIDC provider"}"#,
            );
        };
        let now = now_secs();
        let tx_key = self.secret_key.derive_auth_tx_key(&realm.name.0);
        let aad = format!("{}|{}|oidc", realm.name.0, host);
        let Some(sealed) = extract_cookie(req.headers(), COOKIE_TX) else {
            return auth_json(
                StatusCode::BAD_REQUEST,
                r#"{"error":"missing OIDC transaction cookie"}"#,
            );
        };
        let Ok(plain) = tx_key.open(aad.as_bytes(), &sealed) else {
            return auth_json(
                StatusCode::BAD_REQUEST,
                r#"{"error":"invalid OIDC transaction cookie"}"#,
            );
        };
        let Ok(tx) = serde_json::from_slice::<OidcTxPayload>(&plain) else {
            return auth_json(
                StatusCode::BAD_REQUEST,
                r#"{"error":"corrupt OIDC transaction cookie"}"#,
            );
        };
        if tx.exp <= now || tx.provider != provider.id {
            return auth_json(
                StatusCode::BAD_REQUEST,
                r#"{"error":"OIDC transaction expired or mismatched"}"#,
            );
        }

        let query = crate::do_backend::parse_query_string(req.uri().query().unwrap_or(""));
        let (Some(code), Some(state)) = (query.get("code"), query.get("state")) else {
            return auth_json(
                StatusCode::BAD_REQUEST,
                r#"{"error":"OIDC callback missing code or state"}"#,
            );
        };
        if !ct_eq(state, &tx.state) {
            return auth_json(
                StatusCode::BAD_REQUEST,
                r#"{"error":"OIDC state mismatch"}"#,
            );
        }

        // Resolve client secret strictly from realm-scoped encrypted secret entry.
        let Some(secret_entry) = snap.oidc_client_secret(&realm.name, &provider.client_secret)
        else {
            return auth_json(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"OIDC client secret unavailable"}"#,
            );
        };
        let Ok(secret_bytes) = self.secret_key.decrypt(
            provider.client_secret.0.as_bytes(),
            &secret_entry.ciphertext,
        ) else {
            return auth_json(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"OIDC client secret decrypt failed"}"#,
            );
        };
        let Ok(client_secret) = String::from_utf8(secret_bytes) else {
            return auth_json(
                StatusCode::SERVICE_UNAVAILABLE,
                r#"{"error":"OIDC client secret is not UTF-8"}"#,
            );
        };

        let disc = match self
            .oidc
            .discover(&realm.name.0, &provider.id, &provider.issuer)
            .await
        {
            Ok(d) => d,
            Err(_) => {
                return auth_json(
                    StatusCode::BAD_GATEWAY,
                    r#"{"error":"OIDC discovery failed"}"#,
                );
            }
        };
        let scheme = if is_https { "https" } else { "http" };
        let redirect_uri = format!(
            "{scheme}://{host}/__alakir_auth/oidc/{}/callback",
            url_encode(&provider.id)
        );
        let id_token = match self
            .oidc
            .exchange_code(
                &disc.token_endpoint,
                &provider.client_id,
                client_secret.trim(),
                code,
                &tx.code_verifier,
                &redirect_uri,
            )
            .await
        {
            Ok(t) => t,
            Err(_) => {
                return auth_json(
                    StatusCode::BAD_GATEWAY,
                    r#"{"error":"OIDC code exchange failed"}"#,
                );
            }
        };
        let verified = match self
            .oidc
            .verify_id_token_with_jwks(
                &realm.name.0,
                &provider.id,
                &disc.jwks_uri,
                &id_token,
                &provider.issuer,
                &provider.client_id,
                &tx.nonce,
                now,
            )
            .await
        {
            Ok(v) => v,
            Err(_) => {
                return auth_json(
                    StatusCode::UNAUTHORIZED,
                    r#"{"error":"OIDC ID token verification failed"}"#,
                );
            }
        };

        // Strict identity resolution — NEVER auto-link `(provider, sub)` to an existing user
        // solely by email on an unauthenticated login (prevents cross-provider / pre-ATO).
        let user = match self
            .store
            .get_identity(&realm.name.0, &provider.id, &verified.sub)
            .await
        {
            Ok(Some(ident)) => match self
                .store
                .get_user_by_id(&realm.name.0, &ident.user_id)
                .await
            {
                Ok(Some(u)) if !u.disabled => u,
                Ok(_) => {
                    return auth_json(StatusCode::FORBIDDEN, r#"{"error":"account disabled"}"#);
                }
                Err(_) => {
                    return auth_json(
                        StatusCode::SERVICE_UNAVAILABLE,
                        r#"{"error":"auth store unavailable"}"#,
                    );
                }
            },
            Ok(None) => {
                if let Some(link_uid) = &tx.link_user_id {
                    let u = match self.store.get_user_by_id(&realm.name.0, link_uid).await {
                        Ok(Some(u)) if !u.disabled => u,
                        Ok(_) => {
                            return auth_json(
                                StatusCode::FORBIDDEN,
                                r#"{"error":"account unavailable"}"#,
                            );
                        }
                        Err(_) => {
                            return auth_json(
                                StatusCode::SERVICE_UNAVAILABLE,
                                r#"{"error":"auth store unavailable"}"#,
                            );
                        }
                    };
                    let _ = self
                        .store
                        .insert_identity(&realm.name.0, &provider.id, &verified.sub, &u.id)
                        .await;
                    u
                } else if let Some(inv_tok) = &tx.invite_token {
                    let Some(email) = verified
                        .email
                        .as_deref()
                        .filter(|_| verified.email_verified)
                        .and_then(canonicalize_email)
                    else {
                        return auth_json(
                            StatusCode::FORBIDDEN,
                            r#"{"error":"verified email required to accept invite"}"#,
                        );
                    };
                    let Some(peeked) = self
                        .store
                        .peek_invite(&realm.name.0, inv_tok, now)
                        .await
                        .ok()
                        .flatten()
                    else {
                        return auth_json(
                            StatusCode::GONE,
                            r#"{"error":"invite invalid or expired"}"#,
                        );
                    };
                    if peeked.email != email {
                        return auth_json(
                            StatusCode::FORBIDDEN,
                            r#"{"error":"OIDC email does not match invite"}"#,
                        );
                    }
                    let Some(inv) = self
                        .store
                        .consume_invite(&realm.name.0, inv_tok, now)
                        .await
                        .ok()
                        .flatten()
                    else {
                        return auth_json(
                            StatusCode::GONE,
                            r#"{"error":"invite already consumed"}"#,
                        );
                    };
                    let u = match self
                        .store
                        .get_user_by_email(&realm.name.0, &inv.email)
                        .await
                    {
                        Ok(Some(existing)) => existing,
                        Ok(None) => match self
                            .store
                            .create_user(&realm.name.0, &inv.email, &inv.roles)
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
                    if u.disabled {
                        return auth_json(StatusCode::FORBIDDEN, r#"{"error":"account disabled"}"#);
                    }
                    let _ = self
                        .store
                        .insert_identity(&realm.name.0, &provider.id, &verified.sub, &u.id)
                        .await;
                    u
                } else {
                    let Some(email) = verified
                        .email
                        .as_deref()
                        .filter(|_| verified.email_verified)
                        .and_then(canonicalize_email)
                    else {
                        return auth_json(
                            StatusCode::FORBIDDEN,
                            r#"{"error":"verified email required for signup"}"#,
                        );
                    };
                    let allowed = match &realm.signup {
                        SignupPolicy::Open => true,
                        SignupPolicy::Domains { domains } => email_matches_domains(&email, domains),
                        SignupPolicy::InviteOnly => false,
                    };
                    if !allowed {
                        return auth_json(
                            StatusCode::FORBIDDEN,
                            r#"{"error":"signup not permitted for this email"}"#,
                        );
                    }
                    // Prevent unauthenticated email auto-linking ATO!
                    match self.store.get_user_by_email(&realm.name.0, &email).await {
                        Ok(Some(_)) => {
                            return auth_json(
                                StatusCode::CONFLICT,
                                r#"{"error":"account with this email already exists; sign in with an existing method to link"}"#,
                            );
                        }
                        Ok(None) => {}
                        Err(_) => {
                            return auth_json(
                                StatusCode::SERVICE_UNAVAILABLE,
                                r#"{"error":"auth store unavailable"}"#,
                            );
                        }
                    }
                    let u = match self.store.create_user(&realm.name.0, &email, &[]).await {
                        Ok(u) => u,
                        Err(_) => {
                            return auth_json(
                                StatusCode::CONFLICT,
                                r#"{"error":"account creation conflict"}"#,
                            );
                        }
                    };
                    let _ = self
                        .store
                        .insert_identity(&realm.name.0, &provider.id, &verified.sub, &u.id)
                        .await;
                    u
                }
            }
            Err(_) => {
                return auth_json(
                    StatusCode::SERVICE_UNAVAILABLE,
                    r#"{"error":"auth store unavailable"}"#,
                );
            }
        };

        let method = format!("oidc:{}", provider.id);
        match self.issue_session_cookies(realm, &user, &method).await {
            Ok((at, rt)) => {
                let safe_next = validate_next_path(&tx.next).unwrap_or("/");
                auth_redirect(
                    StatusCode::FOUND,
                    safe_next,
                    &[at, rt, clear_host_cookie(COOKIE_TX)],
                )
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
    for raw in headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
    {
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

pub(crate) fn auth_js_response() -> Response<AuthBody> {
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/javascript; charset=utf-8")
        .header(CACHE_CONTROL, "public, max-age=300")
        .header("x-content-type-options", "nosniff")
        .body(
            Full::new(Bytes::from_static(ui::AUTH_JS.as_bytes()))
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
            "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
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
