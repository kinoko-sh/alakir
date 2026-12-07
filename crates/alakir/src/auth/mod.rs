//! Identity & Zero-Trust Edge Auth runtime (`_auth` Mini-Neon store + first-party
//! `/__alakir_auth/*` gateway).

pub mod gateway;
pub mod oidc;
pub mod store;
pub mod ui;
pub mod webauthn;

use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{SHA256, digest};

pub use gateway::AuthGateway;
pub use store::{
    AuthIdentityRecord, AuthInviteRecord, AuthPasskeyRecord, AuthSessionRecord, AuthStore,
    AuthUserRecord,
};

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn random_bytes(len: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    getrandom::getrandom(&mut buf).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(buf)
}

pub fn random_token_b64url(num_bytes: usize) -> io::Result<String> {
    Ok(URL_SAFE_NO_PAD.encode(random_bytes(num_bytes)?))
}

pub fn sha256_hex(data: &[u8]) -> String {
    let d = digest(&SHA256, data);
    let mut out = String::with_capacity(64);
    for b in d.as_ref() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Format an RFC 6265bis host-locked cookie (`__Host-*`: `Path=/; HttpOnly; SameSite=Lax; Secure`).
pub fn build_host_cookie(name: &str, value: &str, max_age_secs: u64) -> String {
    format!("{name}={value}; Path=/; Max-Age={max_age_secs}; HttpOnly; SameSite=Lax; Secure")
}

/// Format a `Set-Cookie` header that clears a host-locked cookie immediately.
pub fn clear_host_cookie(name: &str) -> String {
    format!("{name}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax; Secure")
}

/// Reject NUL bytes in any user-supplied text bound into `_auth` SQL queries.
pub fn sanitize_sql_text(input: &str, max_len: usize) -> Result<&str, String> {
    if input.len() > max_len {
        return Err(format!("input exceeds max length ({max_len})"));
    }
    if input.bytes().any(|b| b == 0) {
        return Err("input contains NUL byte".into());
    }
    Ok(input)
}
