//! Hardened Upstream OIDC client (Discovery, PKCE S256, JWKS RS256/ES256/EdDSA verification).
//!
//! Security properties:
//! - Requires `https://` for `issuer`, `authorization_endpoint`, `token_endpoint`, `jwks_uri`
//! - Disables HTTP redirects completely
//! - Pinned-IP DNS connector: resolves DNS once, fails CLOSED on DNS error, rejects all
//!   private/loopback/link-local/IMDS/CGNAT/ULA/unspecified IPs, and dials the validated
//!   `SocketAddr` directly with TLS SNI set to the original hostname (zero DNS-rebinding TOCTOU)
//! - Single-flight discovery/JWKS caching with 60s minimum cooldown on unknown-`kid` refetches,
//!   5s timeout, 256 KiB response body cap, and dedicated concurrency semaphore (16 permits)
//! - Strict ID token checks: `RS256` (>= 2048-bit RSA), `ES256` (`FIXED` r||s), `EdDSA`,
//!   matching JWK `kty`/`crv`/`use`, `iss`, `aud` (+ `azp` if multi-aud), `exp`, `iat <= now+60`,
//!   and constant-time `nonce`

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::header::{ACCEPT, CONTENT_TYPE, HOST};
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use ring::digest::{SHA256, digest};
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents,
    UnparsedPublicKey,
};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Semaphore};
use tokio_rustls::TlsConnector;

use crate::crypto::ct_eq;

const OIDC_HTTP_TIMEOUT: Duration = Duration::from_secs(5);
const OIDC_MAX_BODY_BYTES: usize = 256 * 1024;
const OIDC_DISCOVERY_TTL: Duration = Duration::from_secs(3600);
const OIDC_JWKS_TTL: Duration = Duration::from_secs(3600);
const OIDC_UNKNOWN_KID_COOLDOWN: Duration = Duration::from_secs(60);
const OIDC_MAX_CONCURRENT_FETCHES: usize = 16;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OidcDiscovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct JwkSet {
    pub keys: Vec<Jwk>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(rename = "use", default)]
    pub key_use: Option<String>,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default)]
    pub crv: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIdToken {
    pub sub: String,
    pub email: Option<String>,
    pub email_verified: bool,
}

#[derive(Debug, Deserialize)]
struct JwsHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawIdTokenClaims {
    iss: String,
    sub: String,
    aud: serde_json::Value,
    #[serde(default)]
    azp: Option<String>,
    exp: u64,
    #[serde(default)]
    nbf: Option<u64>,
    #[serde(default)]
    iat: Option<u64>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
struct TokenEndpointResponse {
    id_token: String,
}

#[derive(Clone)]
struct CachedEntry<T> {
    value: T,
    fetched_at: Instant,
}

/// Hardened OIDC client with pinned-IP HTTPS, single-flight caching, and unknown-`kid` cooldown.
pub struct OidcClient {
    semaphore: Arc<Semaphore>,
    discovery_cache: Mutex<HashMap<String, CachedEntry<OidcDiscovery>>>,
    jwks_cache: Mutex<HashMap<String, CachedEntry<JwkSet>>>,
    fetch_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    tls_config: Arc<rustls::ClientConfig>,
    /// Test-only escape hatch allowing plaintext `http://127.0.0.1:<port>` mock OIDC servers.
    /// Always `false` in production `OidcClient::new()`.
    allow_insecure_loopback: bool,
}

impl Default for OidcClient {
    fn default() -> Self {
        Self::new()
    }
}

impl OidcClient {
    pub fn new() -> Self {
        Self::build(false)
    }

    /// Construct an OIDC client that permits local `http://127.0.0.1` mock servers (tests only).
    pub fn new_insecure_for_local_tests() -> Self {
        Self::build(true)
    }

    fn build(allow_insecure_loopback: bool) -> Self {
        let tls_config = crate::pg_archive::system_tls_client_config().unwrap_or_else(|_| {
            crate::tls::ensure_crypto_provider();
            Arc::new(
                rustls::ClientConfig::builder()
                    .with_root_certificates(rustls::RootCertStore::empty())
                    .with_no_client_auth(),
            )
        });
        Self {
            semaphore: Arc::new(Semaphore::new(OIDC_MAX_CONCURRENT_FETCHES)),
            discovery_cache: Mutex::new(HashMap::new()),
            jwks_cache: Mutex::new(HashMap::new()),
            fetch_locks: Mutex::new(HashMap::new()),
            tls_config,
            allow_insecure_loopback,
        }
    }

    async fn lock_for(&self, key: &str) -> Arc<Mutex<()>> {
        let mut map = self.fetch_locks.lock().await;
        map.entry(key.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    pub async fn discover(
        &self,
        realm: &str,
        provider_id: &str,
        issuer: &str,
    ) -> Result<OidcDiscovery, String> {
        let cache_key = format!("disc:{realm}:{provider_id}:{issuer}");
        if let Some(hit) = self.discovery_cache.lock().await.get(&cache_key)
            && hit.fetched_at.elapsed() < OIDC_DISCOVERY_TTL
        {
            return Ok(hit.value.clone());
        }
        let sf_lock = self.lock_for(&cache_key).await;
        let _guard = sf_lock.lock().await;
        if let Some(hit) = self.discovery_cache.lock().await.get(&cache_key)
            && hit.fetched_at.elapsed() < OIDC_DISCOVERY_TTL
        {
            return Ok(hit.value.clone());
        }

        let well_known = format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        );
        let body = self
            .fetch_bytes(Method::GET, &well_known, None, None)
            .await?;
        let disc: OidcDiscovery = serde_json::from_slice(&body)
            .map_err(|_| "malformed OIDC discovery document".to_string())?;
        // Validate every discovered URL uses https:// (unless local test mode).
        for endpoint in [
            &disc.authorization_endpoint,
            &disc.token_endpoint,
            &disc.jwks_uri,
        ] {
            parse_oidc_url(endpoint, self.allow_insecure_loopback)?;
        }
        if disc.issuer.trim_end_matches('/') != issuer.trim_end_matches('/') {
            return Err("OIDC discovery issuer mismatch".into());
        }
        self.discovery_cache.lock().await.insert(
            cache_key,
            CachedEntry {
                value: disc.clone(),
                fetched_at: Instant::now(),
            },
        );
        Ok(disc)
    }

    pub async fn fetch_jwks(
        &self,
        realm: &str,
        provider_id: &str,
        jwks_uri: &str,
        force_refresh: bool,
    ) -> Result<JwkSet, String> {
        let cache_key = format!("jwks:{realm}:{provider_id}:{jwks_uri}");
        {
            let cache = self.jwks_cache.lock().await;
            if let Some(hit) = cache.get(&cache_key) {
                let elapsed = hit.fetched_at.elapsed();
                if (!force_refresh && elapsed < OIDC_JWKS_TTL)
                    || (force_refresh && elapsed < OIDC_UNKNOWN_KID_COOLDOWN)
                {
                    return Ok(hit.value.clone());
                }
            }
        }
        let sf_lock = self.lock_for(&cache_key).await;
        let _guard = sf_lock.lock().await;
        {
            let cache = self.jwks_cache.lock().await;
            if let Some(hit) = cache.get(&cache_key) {
                let elapsed = hit.fetched_at.elapsed();
                if (!force_refresh && elapsed < OIDC_JWKS_TTL)
                    || (force_refresh && elapsed < OIDC_UNKNOWN_KID_COOLDOWN)
                {
                    return Ok(hit.value.clone());
                }
            }
        }

        let body = self.fetch_bytes(Method::GET, jwks_uri, None, None).await?;
        let jwks: JwkSet = serde_json::from_slice(&body)
            .map_err(|_| "malformed OIDC JWKS document".to_string())?;
        self.jwks_cache.lock().await.insert(
            cache_key,
            CachedEntry {
                value: jwks.clone(),
                fetched_at: Instant::now(),
            },
        );
        Ok(jwks)
    }

    /// Exchange authorization `code` + PKCE `code_verifier` at `token_endpoint` for an `id_token`.
    pub async fn exchange_code(
        &self,
        token_endpoint: &str,
        client_id: &str,
        client_secret: &str,
        code: &str,
        code_verifier: &str,
        redirect_uri: &str,
    ) -> Result<String, String> {
        let form = format!(
            "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&client_secret={}&code_verifier={}",
            url_form_encode(code),
            url_form_encode(redirect_uri),
            url_form_encode(client_id),
            url_form_encode(client_secret),
            url_form_encode(code_verifier),
        );
        let body = self
            .fetch_bytes(
                Method::POST,
                token_endpoint,
                Some("application/x-www-form-urlencoded"),
                Some(form.into_bytes()),
            )
            .await?;
        let tok: TokenEndpointResponse = serde_json::from_slice(&body)
            .map_err(|_| "malformed OIDC token response".to_string())?;
        if tok.id_token.is_empty() {
            return Err("OIDC token response missing id_token".into());
        }
        Ok(tok.id_token)
    }

    /// Verify an OIDC ID token against cached JWKS (refetching once on unknown `kid` if outside cooldown).
    #[allow(clippy::too_many_arguments)]
    pub async fn verify_id_token_with_jwks(
        &self,
        realm: &str,
        provider_id: &str,
        jwks_uri: &str,
        id_token: &str,
        expected_issuer: &str,
        expected_client_id: &str,
        expected_nonce: &str,
        now_secs: u64,
    ) -> Result<VerifiedIdToken, String> {
        let jwks = self.fetch_jwks(realm, provider_id, jwks_uri, false).await?;
        match verify_id_token(
            id_token,
            &jwks,
            expected_issuer,
            expected_client_id,
            expected_nonce,
            now_secs,
        ) {
            Ok(v) => Ok(v),
            Err(e) if e.contains("no matching JWK") => {
                let refreshed = self.fetch_jwks(realm, provider_id, jwks_uri, true).await?;
                verify_id_token(
                    id_token,
                    &refreshed,
                    expected_issuer,
                    expected_client_id,
                    expected_nonce,
                    now_secs,
                )
            }
            Err(e) => Err(e),
        }
    }

    async fn fetch_bytes(
        &self,
        method: Method,
        raw_url: &str,
        content_type: Option<&str>,
        body: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, String> {
        let parsed = parse_oidc_url(raw_url, self.allow_insecure_loopback)?;
        let _permit = tokio::time::timeout(OIDC_HTTP_TIMEOUT, self.semaphore.acquire())
            .await
            .map_err(|_| "OIDC concurrency limit timed out".to_string())?
            .map_err(|_| "OIDC semaphore closed".to_string())?;

        // Resolve DNS once, fail CLOSED on error, validate EVERY IP before connecting!
        let addrs: Vec<SocketAddr> = tokio::time::timeout(
            OIDC_HTTP_TIMEOUT,
            tokio::net::lookup_host((parsed.host.as_str(), parsed.port)),
        )
        .await
        .map_err(|_| "OIDC DNS lookup timed out".to_string())?
        .map_err(|_| "OIDC DNS lookup failed".to_string())?
        .collect();
        if addrs.is_empty() {
            return Err("OIDC DNS returned no addresses".into());
        }
        let mut chosen = None;
        for addr in addrs {
            if !self.allow_insecure_loopback && is_forbidden_ip(addr.ip()) {
                return Err(format!(
                    "OIDC SSRF blocked forbidden IP {} for host {}",
                    addr.ip(),
                    parsed.host
                ));
            }
            if chosen.is_none() {
                chosen = Some(addr);
            }
        }
        let pinned_addr = chosen.ok_or_else(|| "no valid OIDC target IP".to_string())?;

        let fut = async {
            let tcp = TcpStream::connect(pinned_addr)
                .await
                .map_err(|_| "OIDC TCP connect failed".to_string())?;
            let host_header = if (parsed.is_https && parsed.port == 443)
                || (!parsed.is_https && parsed.port == 80)
            {
                parsed.host.clone()
            } else {
                format!("{}:{}", parsed.host, parsed.port)
            };
            let mut req_b = Request::builder()
                .method(method)
                .uri(&parsed.path_and_query)
                .header(HOST, host_header)
                .header(ACCEPT, "application/json");
            if let Some(ct) = content_type {
                req_b = req_b.header(CONTENT_TYPE, ct);
            }
            let req = req_b
                .body(Full::new(Bytes::from(body.unwrap_or_default())))
                .map_err(|_| "failed to build OIDC request".to_string())?;

            let resp = if parsed.is_https {
                let server_name = ServerName::try_from(parsed.host.clone())
                    .map_err(|_| "invalid TLS SNI hostname".to_string())?;
                let tls = TlsConnector::from(self.tls_config.clone())
                    .connect(server_name, tcp)
                    .await
                    .map_err(|_| "OIDC TLS handshake failed".to_string())?;
                let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
                    .await
                    .map_err(|_| "OIDC HTTP/1 handshake failed".to_string())?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                sender
                    .send_request(req)
                    .await
                    .map_err(|_| "OIDC HTTP request failed".to_string())?
            } else {
                let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                    .await
                    .map_err(|_| "OIDC HTTP/1 handshake failed".to_string())?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                sender
                    .send_request(req)
                    .await
                    .map_err(|_| "OIDC HTTP request failed".to_string())?
            };

            let status = resp.status();
            // Never follow redirects (3xx) on OIDC endpoints!
            if !status.is_success() {
                return Err(format!("OIDC endpoint returned HTTP {}", status.as_u16()));
            }
            let collected = Limited::new(resp.into_body(), OIDC_MAX_BODY_BYTES)
                .collect()
                .await
                .map_err(|_| "OIDC response exceeded 256 KiB cap".to_string())?;
            Ok(collected.to_bytes().to_vec())
        };

        tokio::time::timeout(OIDC_HTTP_TIMEOUT, fut)
            .await
            .map_err(|_| "OIDC HTTP request timed out".to_string())?
    }
}

/// Pure PKCE `S256` code challenge (`base64url(SHA-256(code_verifier))`).
pub fn pkce_s256_challenge(code_verifier: &str) -> String {
    let d = digest(&SHA256, code_verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(d.as_ref())
}

/// Pure OIDC ID token verification against a [`JwkSet`].
pub fn verify_id_token(
    id_token: &str,
    jwks: &JwkSet,
    expected_issuer: &str,
    expected_client_id: &str,
    expected_nonce: &str,
    now_secs: u64,
) -> Result<VerifiedIdToken, String> {
    if id_token.len() > 16 * 1024 {
        return Err("ID token too large".into());
    }
    let mut parts = id_token.split('.');
    let (Some(h_b64), Some(p_b64), Some(s_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("malformed JWT structure".into());
    };
    let h_bytes = URL_SAFE_NO_PAD
        .decode(h_b64)
        .map_err(|_| "invalid JWT header base64url".to_string())?;
    let header: JwsHeader =
        serde_json::from_slice(&h_bytes).map_err(|_| "invalid JWT header JSON".to_string())?;
    if !matches!(header.alg.as_str(), "RS256" | "ES256" | "EdDSA") {
        return Err(format!("unsupported OIDC JWT alg '{}'", header.alg));
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(s_b64)
        .map_err(|_| "invalid JWT signature base64url".to_string())?;
    let signing_input = format!("{h_b64}.{p_b64}");

    let candidates: Vec<&Jwk> = jwks
        .keys
        .iter()
        .filter(|k| {
            let kid_ok = match (&header.kid, &k.kid) {
                (Some(h_kid), Some(k_kid)) => h_kid == k_kid,
                (Some(_), None) => false,
                (None, _) => true,
            };
            let use_ok = k.key_use.as_deref().is_none_or(|u| u == "sig");
            let alg_ok = k.alg.as_deref().is_none_or(|a| a == header.alg);
            kid_ok && use_ok && alg_ok
        })
        .collect();
    if candidates.is_empty() {
        return Err("no matching JWK found for ID token".into());
    }

    let mut verified_sig = false;
    for jwk in candidates {
        if verify_jws_with_jwk(&header.alg, jwk, signing_input.as_bytes(), &sig_bytes).is_ok() {
            verified_sig = true;
            break;
        }
    }
    if !verified_sig {
        return Err("ID token signature verification failed".into());
    }

    let p_bytes = URL_SAFE_NO_PAD
        .decode(p_b64)
        .map_err(|_| "invalid JWT payload base64url".to_string())?;
    let claims: RawIdTokenClaims =
        serde_json::from_slice(&p_bytes).map_err(|_| "invalid JWT payload JSON".to_string())?;

    if claims.iss.trim_end_matches('/') != expected_issuer.trim_end_matches('/') {
        return Err("ID token issuer mismatch".into());
    }
    if claims.sub.trim().is_empty() || claims.sub.len() > 256 {
        return Err("ID token missing valid sub".into());
    }
    // Validate `aud` (string or array) + OIDC Core §3.1.3.7 `azp` check.
    match &claims.aud {
        serde_json::Value::String(s) => {
            if s != expected_client_id {
                return Err("ID token aud mismatch".into());
            }
        }
        serde_json::Value::Array(arr) => {
            let auds: Vec<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
            if !auds.contains(&expected_client_id) {
                return Err("ID token aud array missing client_id".into());
            }
            if auds.len() > 1 && claims.azp.as_deref() != Some(expected_client_id) {
                return Err("ID token multi-aud requires matching azp".into());
            }
        }
        _ => return Err("ID token invalid aud claim".into()),
    }
    if let Some(azp) = claims.azp.as_deref()
        && azp != expected_client_id
    {
        return Err("ID token azp mismatch".into());
    }
    if claims.exp <= now_secs {
        return Err("ID token expired".into());
    }
    if let Some(nbf) = claims.nbf
        && nbf > now_secs.saturating_add(60)
    {
        return Err("ID token not yet valid (nbf)".into());
    }
    if let Some(iat) = claims.iat
        && iat > now_secs.saturating_add(60)
    {
        return Err("ID token iat too far in the future".into());
    }
    let Some(nonce) = claims.nonce.as_deref() else {
        return Err("ID token missing nonce".into());
    };
    if !ct_eq(nonce, expected_nonce) {
        return Err("ID token nonce mismatch".into());
    }

    // Strict boolean `email_verified === true` (never coerce string `"true"`).
    let email_verified = matches!(claims.email_verified, Some(serde_json::Value::Bool(true)));
    Ok(VerifiedIdToken {
        sub: claims.sub,
        email: claims.email,
        email_verified,
    })
}

fn verify_jws_with_jwk(alg: &str, jwk: &Jwk, msg: &[u8], sig: &[u8]) -> Result<(), String> {
    match alg {
        "RS256" => {
            if jwk.kty != "RSA" {
                return Err("RS256 requires RSA JWK".into());
            }
            let n = URL_SAFE_NO_PAD
                .decode(jwk.n.as_deref().ok_or("missing RSA n")?)
                .map_err(|_| "invalid RSA n")?;
            let e = URL_SAFE_NO_PAD
                .decode(jwk.e.as_deref().ok_or("missing RSA e")?)
                .map_err(|_| "invalid RSA e")?;
            // Enforce >= 2048-bit RSA modulus.
            if n.len() < 256 {
                return Err("RSA key smaller than 2048 bits".into());
            }
            RsaPublicKeyComponents { n, e }
                .verify(&RSA_PKCS1_2048_8192_SHA256, msg, sig)
                .map_err(|_| "RS256 verify failed".into())
        }
        "ES256" => {
            if jwk.kty != "EC" || jwk.crv.as_deref() != Some("P-256") {
                return Err("ES256 requires EC P-256 JWK".into());
            }
            let x = URL_SAFE_NO_PAD
                .decode(jwk.x.as_deref().ok_or("missing EC x")?)
                .map_err(|_| "invalid EC x")?;
            let y = URL_SAFE_NO_PAD
                .decode(jwk.y.as_deref().ok_or("missing EC y")?)
                .map_err(|_| "invalid EC y")?;
            if x.len() != 32 || y.len() != 32 {
                return Err("EC P-256 coordinates must be 32 bytes".into());
            }
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(&x);
            sec1.extend_from_slice(&y);
            // OIDC JWS ES256 uses fixed 64-byte `r || s`, NOT ASN.1 DER!
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &sec1)
                .verify(msg, sig)
                .map_err(|_| "ES256 verify failed".into())
        }
        "EdDSA" => {
            if jwk.kty != "OKP" || jwk.crv.as_deref() != Some("Ed25519") {
                return Err("EdDSA requires OKP Ed25519 JWK".into());
            }
            let x = URL_SAFE_NO_PAD
                .decode(jwk.x.as_deref().ok_or("missing OKP x")?)
                .map_err(|_| "invalid OKP x")?;
            if x.len() != 32 {
                return Err("Ed25519 pubkey must be 32 bytes".into());
            }
            UnparsedPublicKey::new(&ED25519, &x)
                .verify(msg, sig)
                .map_err(|_| "EdDSA verify failed".into())
        }
        _ => Err("unsupported alg".into()),
    }
}

struct ParsedOidcUrl {
    is_https: bool,
    host: String,
    port: u16,
    path_and_query: String,
}

fn parse_oidc_url(raw: &str, allow_insecure_loopback: bool) -> Result<ParsedOidcUrl, String> {
    let (is_https, rest, default_port) = if let Some(r) = raw.strip_prefix("https://") {
        (true, r, 443u16)
    } else if allow_insecure_loopback && let Some(r) = raw.strip_prefix("http://") {
        (false, r, 80u16)
    } else {
        return Err("OIDC URL must use https://".into());
    };
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("OIDC URL invalid authority".into());
    }
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (h, tail) = after_bracket
            .split_once(']')
            .ok_or_else(|| "invalid IPv6 authority".to_string())?;
        let p = if let Some(ps) = tail.strip_prefix(':') {
            ps.parse::<u16>().map_err(|_| "invalid port")?
        } else if tail.is_empty() {
            default_port
        } else {
            return Err("invalid authority".into());
        };
        (h.to_ascii_lowercase(), p)
    } else if let Some((h, ps)) = authority.split_once(':') {
        let p = ps.parse::<u16>().map_err(|_| "invalid port")?;
        (h.to_ascii_lowercase(), p)
    } else {
        (authority.to_ascii_lowercase(), default_port)
    };
    if host.is_empty() || host.ends_with(".alakir") || host == "alakir.internal" {
        return Err("OIDC URL targets forbidden internal host".into());
    }
    if !is_https && host != "127.0.0.1" && host != "localhost" {
        return Err("insecure HTTP only permitted for loopback in tests".into());
    }
    Ok(ParsedOidcUrl {
        is_https,
        host,
        port,
        path_and_query,
    })
}

/// Fail-closed SSRF IP filter blocking loopback, RFC1918, IMDS/link-local, CGNAT, ULA,
/// multicast, unspecified, and IPv4-mapped IPv6 equivalents.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_forbidden_v4(mapped);
            }
            is_forbidden_v6(v6)
        }
    }
}

fn is_forbidden_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
        || o[0] == 0
        // CGNAT / Tailscale `100.64.0.0/10`
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        // Benchmark `198.18.0.0/15`
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // Reserved `240.0.0.0/4`
        || o[0] >= 240
}

fn is_forbidden_v6(v6: Ipv6Addr) -> bool {
    let s = v6.segments();
    let seg0 = s[0];
    let seg1 = s[1];
    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        // ULA `fc00::/7`
        || (seg0 & 0xfe00) == 0xfc00
        // Link-local `fe80::/10`
        || (seg0 & 0xffc0) == 0xfe80
        // Deprecated site-local `fec0::/10`
        || (seg0 & 0xffc0) == 0xfec0
        // IPv4-compatible `::/96`
        || (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0)
        // NAT64 well-known `64:ff9b::/96` & local-use `64:ff9b:1::/48`
        || (seg0 == 0x0064 && seg1 == 0xff9b && ((s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0) || s[2] == 0x0001))
        // Discard-only `100::/64`
        || (seg0 == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
        // Teredo `2001::/32`
        || (seg0 == 0x2001 && seg1 == 0x0000)
        // Benchmarking `2001:2::/48`
        || (seg0 == 0x2001 && seg1 == 0x0002 && s[2] == 0x0000)
        // Documentation `2001:db8::/32`
        || (seg0 == 0x2001 && seg1 == 0x0db8)
        // 6to4 `2002::/16`
        || seg0 == 0x2002
}

fn url_form_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair};

    #[test]
    fn forbidden_ip_blocks_private_loopback_imds_cgnat_ula() {
        for bad in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.5",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.100.1.1",
            "0.0.0.0",
            "::1",
            "::",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "fec0::1",
            "::ffff:169.254.169.254",
            "::127.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::10.0.0.1",
            "2002:7f00:1::1",
            "2001:0:4136:e378::1",
            "100::1",
            "2001:2::1",
            "2001:db8::1",
        ] {
            let ip: IpAddr = bad.parse().unwrap();
            assert!(is_forbidden_ip(ip), "expected forbidden IP {bad}");
        }
        assert!(!is_forbidden_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_forbidden_ip("142.250.190.46".parse().unwrap()));
        assert!(!is_forbidden_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn es256_and_eddsa_id_token_verification_and_claim_hardening() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let pub_bytes = kp.public_key().as_ref();
        let jwks = JwkSet {
            keys: vec![Jwk {
                kty: "EC".into(),
                kid: Some("k1".into()),
                key_use: Some("sig".into()),
                alg: Some("ES256".into()),
                crv: Some("P-256".into()),
                x: Some(URL_SAFE_NO_PAD.encode(&pub_bytes[1..33])),
                y: Some(URL_SAFE_NO_PAD.encode(&pub_bytes[33..65])),
                n: None,
                e: None,
            }],
        };

        let make_jwt = |header: serde_json::Value, payload: serde_json::Value| {
            let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
            let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap());
            let input = format!("{h}.{p}");
            let sig = kp.sign(&rng, input.as_bytes()).unwrap();
            format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
        };

        let valid_jwt = make_jwt(
            serde_json::json!({ "alg": "ES256", "kid": "k1" }),
            serde_json::json!({
                "iss": "https://idp.example.com",
                "sub": "sub-123",
                "aud": "client-1",
                "exp": 2000,
                "iat": 1000,
                "nonce": "nonce-abc",
                "email": "user@example.com",
                "email_verified": true
            }),
        );
        let v = verify_id_token(
            &valid_jwt,
            &jwks,
            "https://idp.example.com",
            "client-1",
            "nonce-abc",
            1500,
        )
        .unwrap();
        assert_eq!(v.sub, "sub-123");
        assert!(v.email_verified);

        // `email_verified: "true"` (string) MUST NOT coerce to true!
        let str_verified = make_jwt(
            serde_json::json!({ "alg": "ES256", "kid": "k1" }),
            serde_json::json!({
                "iss": "https://idp.example.com",
                "sub": "sub-123",
                "aud": "client-1",
                "exp": 2000,
                "iat": 1000,
                "nonce": "nonce-abc",
                "email": "user@example.com",
                "email_verified": "true"
            }),
        );
        let v2 = verify_id_token(
            &str_verified,
            &jwks,
            "https://idp.example.com",
            "client-1",
            "nonce-abc",
            1500,
        )
        .unwrap();
        assert!(!v2.email_verified);

        // Multi-aud without matching `azp` MUST fail!
        let bad_azp = make_jwt(
            serde_json::json!({ "alg": "ES256", "kid": "k1" }),
            serde_json::json!({
                "iss": "https://idp.example.com",
                "sub": "sub-123",
                "aud": ["client-1", "other"],
                "exp": 2000,
                "iat": 1000,
                "nonce": "nonce-abc"
            }),
        );
        assert!(
            verify_id_token(
                &bad_azp,
                &jwks,
                "https://idp.example.com",
                "client-1",
                "nonce-abc",
                1500
            )
            .is_err()
        );

        // `alg: none` rejected!
        let alg_none = make_jwt(
            serde_json::json!({ "alg": "none", "kid": "k1" }),
            serde_json::json!({
                "iss": "https://idp.example.com",
                "sub": "sub-123",
                "aud": "client-1",
                "exp": 2000,
                "nonce": "nonce-abc"
            }),
        );
        assert!(
            verify_id_token(
                &alg_none,
                &jwks,
                "https://idp.example.com",
                "client-1",
                "nonce-abc",
                1500
            )
            .is_err()
        );

        // EdDSA JWK verification succeeds!
        let ed_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let ed_kp = Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref()).unwrap();
        let ed_jwks = JwkSet {
            keys: vec![Jwk {
                kty: "OKP".into(),
                kid: Some("ed1".into()),
                key_use: Some("sig".into()),
                alg: Some("EdDSA".into()),
                crv: Some("Ed25519".into()),
                x: Some(URL_SAFE_NO_PAD.encode(ed_kp.public_key().as_ref())),
                y: None,
                n: None,
                e: None,
            }],
        };
        let h = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","kid":"ed1"}"#);
        let p = URL_SAFE_NO_PAD.encode(
            br#"{"iss":"https://ed.example.com","sub":"u9","aud":"cid","exp":2000,"nonce":"n1","email":"e@x.com","email_verified":true}"#,
        );
        let inp = format!("{h}.{p}");
        let sig = ed_kp.sign(inp.as_bytes());
        let ed_jwt = format!("{inp}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()));
        let ev = verify_id_token(
            &ed_jwt,
            &ed_jwks,
            "https://ed.example.com",
            "cid",
            "n1",
            1500,
        )
        .unwrap();
        assert_eq!(ev.sub, "u9");

        // Single-aud with mismatched `azp` rejected, and future `nbf` (>60s) rejected.
        let single_bad_azp = make_jwt(
            serde_json::json!({ "alg": "ES256", "kid": "k1" }),
            serde_json::json!({
                "iss": "https://idp.example.com",
                "sub": "sub-123",
                "aud": "client-1",
                "azp": "other-client",
                "exp": 2000,
                "nonce": "nonce-abc"
            }),
        );
        assert!(
            verify_id_token(
                &single_bad_azp,
                &jwks,
                "https://idp.example.com",
                "client-1",
                "nonce-abc",
                1500
            )
            .is_err()
        );
        let future_nbf = make_jwt(
            serde_json::json!({ "alg": "ES256", "kid": "k1" }),
            serde_json::json!({
                "iss": "https://idp.example.com",
                "sub": "sub-123",
                "aud": "client-1",
                "nbf": 1700,
                "exp": 2000,
                "nonce": "nonce-abc"
            }),
        );
        assert!(
            verify_id_token(
                &future_nbf,
                &jwks,
                "https://idp.example.com",
                "client-1",
                "nonce-abc",
                1500
            )
            .is_err()
        );
    }
}
