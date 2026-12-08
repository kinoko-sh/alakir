//! Pure, deterministic Identity & Zero-Trust Edge Auth types, policy validation,
//! path canonicalization, and route authorization logic.
//!
//! Zero I/O, zero clocks, zero external dependencies.

use std::fmt;

use crate::state::ClusterState;
use crate::types::{NodeStatus, SecretName};

/// Built-in cluster operator realm protecting `/ui` and cluster admin surfaces.
pub const CLUSTER_REALM: &str = "_cluster";

/// Reserved system Mini-Neon database storing mutable auth state (users, passkeys,
/// OIDC identities, sessions, invites). Never accessible to user workloads or `pgwire`.
pub const AUTH_DB_NAME: &str = "_auth";

/// First-party path prefix intercepted by Edge Ingress on any auth-enabled host.
pub const AUTH_PATH_PREFIX: &str = "/__alakir_auth";

/// Node label advertised by binaries that enforce `RouteAuth`, strip `x-alakir-auth-*`,
/// and understand auth Raft commands (used for fail-closed mixed-version rolling upgrades).
pub const AUTH_FEATURE_LABEL: &str = "_feature_auth_v1";

/// Host-locked short-lived access token cookie (`Path=/; Secure; HttpOnly; SameSite=Lax`).
pub const COOKIE_ACCESS_TOKEN: &str = "__Host-alakir_at";

/// Host-locked long-lived refresh token cookie (`Path=/; Secure; HttpOnly; SameSite=Lax`).
/// Stripped from upstream `Cookie` headers by Edge Ingress before forwarding.
pub const COOKIE_REFRESH_TOKEN: &str = "__Host-alakir_rt";

/// Host-locked encrypted transaction cookie binding ephemeral WebAuthn/OIDC challenges
/// to the initiating browser (prevents Login CSRF and eliminates unauthenticated DB writes).
pub const COOKIE_TX: &str = "__Host-alakir_tx";

pub const HEADER_AUTH_REALM: &str = "x-alakir-auth-realm";
pub const HEADER_AUTH_USER: &str = "x-alakir-auth-user";
pub const HEADER_AUTH_EMAIL: &str = "x-alakir-auth-email";
pub const HEADER_AUTH_ROLES: &str = "x-alakir-auth-roles";
pub const HEADER_AUTH_METHOD: &str = "x-alakir-auth-method";

/// Default short-lived access token TTL for `_cluster` (5 minutes).
pub const DEFAULT_CLUSTER_ACCESS_TTL_SECS: u64 = 300;
/// Default short-lived access token TTL for app realms (15 minutes).
pub const DEFAULT_APP_ACCESS_TTL_SECS: u64 = 900;
/// Default refresh session TTL (14 days).
pub const DEFAULT_SESSION_TTL_SECS: u64 = 14 * 86_400;
/// Maximum allowed `next=` redirect path length.
pub const MAX_NEXT_PATH_LEN: usize = 2048;

/// Validated auth realm identifier (`_cluster` or lowercase slug `a-z0-9-`, 1..=48 chars).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(transparent))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct RealmName(pub String);

impl RealmName {
    pub fn cluster() -> Self {
        Self(CLUSTER_REALM.to_string())
    }

    pub fn is_cluster(&self) -> bool {
        self.0 == CLUSTER_REALM
    }

    pub fn is_valid(&self) -> bool {
        if self.0 == CLUSTER_REALM {
            return true;
        }
        let b = self.0.as_bytes();
        !b.is_empty()
            && b.len() <= 48
            && b[0].is_ascii_lowercase()
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
            && !self.0.ends_with('-')
    }
}

impl fmt::Display for RealmName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Who may create a new user account in a realm.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(tag = "kind", rename_all = "snake_case"))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum SignupPolicy {
    /// Only users with an explicit admin-minted one-time invite token may enroll.
    #[default]
    InviteOnly,
    /// Verified emails matching one of these exact lowercase domains may sign up.
    Domains { domains: Vec<String> },
    /// Any verified email / passkey registration may sign up.
    Open,
}

/// Declarative upstream OIDC provider attached to a realm.
///
/// The client secret is referenced strictly by [`SecretName`] (never stored inline)
/// and must reside under `auth/<realm>/*` to prevent cross-realm secret exfiltration.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct OidcProviderSpec {
    /// Short lowercase identifier used in callback URLs (`/__alakir_auth/oidc/<id>/callback`).
    pub id: String,
    /// HTTPS OIDC issuer URL (e.g. `https://accounts.google.com`).
    pub issuer: String,
    pub client_id: String,
    /// Name of the encrypted secret in `ClusterState.secrets` (`auth/<realm>/<name>`).
    pub client_secret: SecretName,
    #[cfg_attr(feature = "serde", serde(default))]
    pub display_name: Option<String>,
}

impl OidcProviderSpec {
    pub fn is_valid_id(id: &str) -> bool {
        let b = id.as_bytes();
        !b.is_empty()
            && b.len() <= 32
            && b[0].is_ascii_lowercase()
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_')
    }
}

#[cfg(feature = "serde")]
fn default_true() -> bool {
    true
}

#[cfg(feature = "serde")]
fn default_one_u32() -> u32 {
    1
}

#[cfg(feature = "serde")]
fn default_session_ttl() -> u64 {
    DEFAULT_SESSION_TTL_SECS
}

/// Declarative, replicated auth realm policy stored in `ClusterState.auth_realms`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct AuthRealmSpec {
    pub name: RealmName,
    #[cfg_attr(feature = "serde", serde(default))]
    pub signup: SignupPolicy,
    #[cfg_attr(feature = "serde", serde(default = "default_true"))]
    pub passkeys: bool,
    /// Require WebAuthn User Verification (biometric/PIN). Always enforced on `_cluster`.
    #[cfg_attr(feature = "serde", serde(default = "default_true"))]
    pub require_uv: bool,
    #[cfg_attr(feature = "serde", serde(default))]
    pub oidc: Vec<OidcProviderSpec>,
    /// Optional WebAuthn Relying Party ID override (must equal or be a suffix of the request host).
    #[cfg_attr(feature = "serde", serde(default))]
    pub rp_id: Option<String>,
    /// Short-lived access token TTL in seconds (`0` uses realm default: 300s `_cluster`, 900s app).
    #[cfg_attr(feature = "serde", serde(default))]
    pub access_ttl_secs: u64,
    /// Long-lived refresh session TTL in seconds.
    #[cfg_attr(feature = "serde", serde(default = "default_session_ttl"))]
    pub session_ttl_secs: u64,
    /// Monotonic global revocation epoch; bumping immediately invalidates all issued access tokens.
    #[cfg_attr(feature = "serde", serde(default))]
    pub revocation_epoch: u64,
    /// HKDF key derivation version (`kid = "<realm>-v<key_version>"`).
    #[cfg_attr(feature = "serde", serde(default = "default_one_u32"))]
    pub key_version: u32,
    /// For `_cluster` only: when true, Edge Ingress gates `/`, `/ui`, `/ui/*` on `control_host`.
    #[cfg_attr(feature = "serde", serde(default))]
    pub enforce_ui: bool,
    /// Optional owning application name for app-scoped realms deployed via `alakir deploy`.
    #[cfg_attr(feature = "serde", serde(default))]
    pub app: Option<String>,
}

impl AuthRealmSpec {
    pub fn default_cluster() -> Self {
        Self {
            name: RealmName::cluster(),
            signup: SignupPolicy::InviteOnly,
            passkeys: true,
            require_uv: true,
            oidc: Vec::new(),
            rp_id: None,
            access_ttl_secs: DEFAULT_CLUSTER_ACCESS_TTL_SECS,
            session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
            revocation_epoch: 1,
            key_version: 1,
            enforce_ui: false,
            app: None,
        }
    }

    pub fn effective_access_ttl_secs(&self) -> u64 {
        if self.access_ttl_secs > 0 {
            self.access_ttl_secs.clamp(60, 3600)
        } else if self.name.is_cluster() {
            DEFAULT_CLUSTER_ACCESS_TTL_SECS
        } else {
            DEFAULT_APP_ACCESS_TTL_SECS
        }
    }

    pub fn effective_require_uv(&self) -> bool {
        self.name.is_cluster() || self.require_uv
    }
}

/// Enforcement mode for a route protected by Edge Auth.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub enum AuthMode {
    /// Reject or redirect unauthenticated requests.
    #[default]
    Required,
    /// Forward unauthenticated requests with no `x-alakir-auth-*` headers; inject headers if authenticated.
    Optional,
}

/// Auth policy attached to a Service `Route` or `WorkerRoute`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "ts", derive(specta::Type))]
pub struct RouteAuth {
    pub realm: RealmName,
    #[cfg_attr(feature = "serde", serde(default))]
    pub mode: AuthMode,
    /// If non-empty, authenticated user must hold at least one of these roles.
    #[cfg_attr(feature = "serde", serde(default))]
    pub roles: Vec<String>,
}

/// Verified claims embedded inside the short-lived `__Host-alakir_at` token.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AccessClaims {
    pub typ: String,
    pub kid: String,
    pub realm: String,
    pub sub: String,
    pub email: String,
    #[cfg_attr(feature = "serde", serde(default))]
    pub roles: Vec<String>,
    pub method: String,
    pub epoch: u64,
    pub iat: u64,
    pub exp: u64,
}

impl AccessClaims {
    pub const TYP: &'static str = "alakir-at+jwt";

    pub fn has_any_role(&self, required: &[String]) -> bool {
        if required.is_empty() {
            return true;
        }
        required
            .iter()
            .any(|req| self.roles.iter().any(|r| r == req))
    }
}

/// Result of inspecting the client's access token cookie on an edge request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenCheck {
    Missing,
    Expired,
    Invalid,
    Valid(AccessClaims),
}

/// Pure edge authorization decision returned by [`evaluate_route_auth`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteAuthDecision {
    /// Allow the request, optionally injecting verified `x-alakir-auth-*` headers.
    Allow(Option<AccessClaims>),
    /// Access token expired while a refresh cookie is present on a browser GET/HEAD navigation.
    RedirectRefresh,
    /// Missing/invalid credentials on a `Required` browser GET/HEAD navigation.
    RedirectLogin,
    /// Missing/invalid/expired credentials on an API or non-navigation request (`401`).
    Unauthorized,
    /// Authenticated user lacks one of the required route roles (`403`).
    Forbidden,
}

/// Pure route authorization decision function.
pub fn evaluate_route_auth(
    policy: &RouteAuth,
    realm: &AuthRealmSpec,
    token: TokenCheck,
    has_refresh_cookie: bool,
    is_browser_nav: bool,
) -> RouteAuthDecision {
    match token {
        TokenCheck::Valid(claims) => {
            if claims.realm != policy.realm.0 || claims.epoch < realm.revocation_epoch {
                return match policy.mode {
                    AuthMode::Optional => RouteAuthDecision::Allow(None),
                    AuthMode::Required => {
                        if is_browser_nav {
                            RouteAuthDecision::RedirectLogin
                        } else {
                            RouteAuthDecision::Unauthorized
                        }
                    }
                };
            }
            if !claims.has_any_role(&policy.roles) {
                return RouteAuthDecision::Forbidden;
            }
            RouteAuthDecision::Allow(Some(claims))
        }
        TokenCheck::Expired => {
            if is_browser_nav && has_refresh_cookie {
                RouteAuthDecision::RedirectRefresh
            } else {
                match policy.mode {
                    AuthMode::Optional => RouteAuthDecision::Allow(None),
                    AuthMode::Required => {
                        if is_browser_nav {
                            RouteAuthDecision::RedirectLogin
                        } else {
                            RouteAuthDecision::Unauthorized
                        }
                    }
                }
            }
        }
        TokenCheck::Missing | TokenCheck::Invalid => match policy.mode {
            AuthMode::Optional => RouteAuthDecision::Allow(None),
            AuthMode::Required => {
                if is_browser_nav {
                    RouteAuthDecision::RedirectLogin
                } else {
                    RouteAuthDecision::Unauthorized
                }
            }
        },
    }
}

/// Returns `true` for reserved internal system databases (e.g. `_auth`).
/// Unconditionally hidden from user workloads (`ALAKIR_SOCK`, `Cmd::QueryDb`, sandboxes, `pgwire`).
pub fn is_system_database(name: &str) -> bool {
    name.starts_with('_')
}

/// Returns `true` for reserved internal system secrets that user workloads may never read.
/// Covers `_auth` database credentials and ALL `auth/*` OIDC client secrets across every realm.
pub fn is_system_secret(name: &str) -> bool {
    name.starts_with("db/_auth/")
        || name == "pg-_auth-url"
        || name.starts_with("auth/")
        || name.starts_with("system/")
}

/// Returns `true` for reserved internal system leases (e.g. `_auth` database compute fencing)
/// that user workloads may never acquire, renew, or release.
pub fn is_system_lease(name: &str) -> bool {
    name.starts_with("pg/_auth/")
}

/// Returns `true` if `secret` is properly scoped to `realm` (`auth/<realm>/<key>`).
/// Prevents an app realm from referencing arbitrary cluster secrets (e.g. `db/prod/password`)
/// as an OIDC `client_secret` exfiltration oracle.
pub fn realm_secret_allowed(realm: &RealmName, secret: &SecretName) -> bool {
    let prefix = format!("auth/{}/", realm.0);
    secret.0.starts_with(&prefix)
        && secret.0.len() > prefix.len()
        && secret.0.len() <= 128
        && !secret.0.contains("..")
        && secret.0[prefix.len()..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/'))
}

/// Returns `true` for any `x-alakir-auth-*` header name (including underscore variants like
/// `X_Alakir_Auth_User` that WSGI/Rack/PHP/CGI fold to hyphens).
pub fn is_auth_header_name(name: &str) -> bool {
    let norm: String = name
        .bytes()
        .map(|b| {
            if b == b'_' {
                '-'
            } else {
                (b as char).to_ascii_lowercase()
            }
        })
        .collect();
    norm.starts_with("x-alakir-auth-")
}

/// Strict ingress request path validation executed BEFORE auth evaluation and route matching.
///
/// Rejects path-normalization bypasses:
/// - must begin with `/`
/// - raw `\`, `\0`, control bytes (`<= 0x1f`, `0x7f`), or `;` (matrix params)
/// - empty segments (`//`)
/// - dot segments (`.`, `..`)
/// - malformed percent-encoding or percent-encoded `.`, `/`, `\`, `;`, control chars, or
///   RFC 3986 unreserved ASCII (`A-Za-z0-9-_~`) so `/%61dmin`, `/.%2e/admin`, `/%2e./admin`
///   can never evade prefix-based auth rules.
pub fn validate_ingress_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes[0] != b'/' {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b <= 0x1f || b == 0x7f || b == b'\\' || b == b';' {
            return false;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            return false;
        }
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return false;
            }
            let Some(hi) = hex_nibble(bytes[i + 1]) else {
                return false;
            };
            let Some(lo) = hex_nibble(bytes[i + 2]) else {
                return false;
            };
            let decoded = (hi << 4) | lo;
            if decoded <= 0x1f
                || decoded == 0x7f
                || matches!(decoded, b'.' | b'/' | b'\\' | b';')
                || decoded.is_ascii_alphanumeric()
                || matches!(decoded, b'-' | b'_' | b'~')
            {
                return false;
            }
            i += 3;
            continue;
        }
        i += 1;
    }
    for seg in path.split('/') {
        if seg == "." || seg == ".." {
            return false;
        }
    }
    true
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Validate a relative post-login/post-refresh `next` redirect target.
/// Prevents open redirects (`//evil.com`, `/\evil.com`), header injection, and redirect loops.
pub fn validate_next_path(next: &str) -> Option<&str> {
    if next.is_empty()
        || next.len() > MAX_NEXT_PATH_LEN
        || !next.starts_with('/')
        || next.starts_with("//")
        || next.contains('\\')
        || next.bytes().any(|b| b <= 0x1f || b == 0x7f)
        || next == AUTH_PATH_PREFIX
        || next.starts_with("/__alakir_auth/")
        || next.starts_with("/__alakir_auth?")
    {
        return None;
    }
    Some(next)
}

/// Returns `true` if a non-root route `path_prefix` overlaps the reserved `/__alakir_auth` prefix.
/// Root routes (`"/"`) are allowed because Edge Ingress intercepts `/__alakir_auth/*` first.
pub fn route_overlaps_auth_prefix(path_prefix: &str) -> bool {
    let trimmed = path_prefix.trim_end_matches('/');
    if trimmed.is_empty() {
        return false;
    }
    trimmed == AUTH_PATH_PREFIX || trimmed.starts_with("/__alakir_auth/")
}

/// Canonicalize an email address (`trim` + ASCII lowercase) and validate basic syntax.
pub fn canonicalize_email(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 254 || trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return None;
    }
    let (local, domain) = trimmed.split_once('@')?;
    if local.is_empty()
        || domain.is_empty()
        || domain.contains('@')
        || !domain.contains('.')
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.contains("..")
    {
        return None;
    }
    Some(format!(
        "{}@{}",
        local.to_ascii_lowercase(),
        domain.to_ascii_lowercase()
    ))
}

/// Returns `true` if `canonical_email` belongs to one of the exact lowercase domains in `domains`.
pub fn email_matches_domains(email: &str, domains: &[String]) -> bool {
    let Some(canon) = canonicalize_email(email) else {
        return false;
    };
    let Some((_, domain)) = canon.split_once('@') else {
        return false;
    };
    domains
        .iter()
        .any(|d| d.trim().to_ascii_lowercase() == domain)
}

/// Returns `true` when there is at least one active (`Ready` or `Draining`) node in the cluster
/// and EVERY active node advertises [`AUTH_FEATURE_LABEL`].
/// Enforces fail-closed mixed-version `N-1 <-> N` rolling upgrades: `RouteAuth` and
/// `UpsertAuthRealm` cannot be activated while any `N-1` edge node (including a draining node
/// still serving connections) would ignore auth policy.
pub fn cluster_supports_auth_v1(state: &ClusterState) -> bool {
    let mut has_active = false;
    for n in state.nodes.values() {
        if matches!(n.status, NodeStatus::Ready | NodeStatus::Draining) {
            has_active = true;
            if !n
                .labels
                .get(AUTH_FEATURE_LABEL)
                .is_some_and(|v| v == "true")
            {
                return false;
            }
        }
    }
    has_active
}

/// Validate an [`AuthRealmSpec`] fail-closed before proposing or applying it.
pub fn validate_auth_realm_spec(spec: &AuthRealmSpec, is_app_deploy: bool) -> Result<(), String> {
    if !spec.name.is_valid() {
        return Err(format!("invalid auth realm name '{}'", spec.name.0));
    }
    if is_app_deploy && spec.name.is_cluster() {
        return Err("app deployments cannot create or modify reserved '_cluster' realm".into());
    }
    if spec.name.is_cluster() && matches!(spec.signup, SignupPolicy::Open) {
        return Err("'_cluster' realm cannot use SignupPolicy::Open".into());
    }
    if spec.enforce_ui && !spec.name.is_cluster() {
        return Err("enforce_ui is only valid on '_cluster' realm".into());
    }
    if spec.key_version == 0 {
        return Err("auth realm key_version must be >= 1".into());
    }
    if spec.session_ttl_secs < 300 || spec.session_ttl_secs > 90 * 86_400 {
        return Err("auth realm session_ttl_secs must be between 300 and 7776000".into());
    }
    if let Some(rp_id) = &spec.rp_id {
        let valid_rp = rp_id == "localhost"
            || (!rp_id.is_empty()
                && rp_id.len() <= 253
                && rp_id.contains('.')
                && !rp_id.starts_with('.')
                && !rp_id.ends_with('.')
                && !rp_id.contains("..")
                && rp_id.split('.').all(|lbl| {
                    !lbl.is_empty()
                        && lbl.len() <= 63
                        && !lbl.starts_with('-')
                        && !lbl.ends_with('-')
                        && lbl
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                }));
        if !valid_rp {
            return Err(format!("invalid WebAuthn rp_id '{rp_id}'"));
        }
    }
    if let SignupPolicy::Domains { domains } = &spec.signup {
        if domains.is_empty() {
            return Err("SignupPolicy::Domains requires at least one domain".into());
        }
        for d in domains {
            let trimmed = d.trim();
            if trimmed.is_empty()
                || trimmed.contains('@')
                || !trimmed.contains('.')
                || trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7f)
            {
                return Err(format!("invalid signup allowlist domain '{d}'"));
            }
        }
    }
    let mut seen_ids = std::collections::BTreeSet::new();
    for p in &spec.oidc {
        if !OidcProviderSpec::is_valid_id(&p.id) {
            return Err(format!("invalid OIDC provider id '{}'", p.id));
        }
        if !seen_ids.insert(p.id.clone()) {
            return Err(format!("duplicate OIDC provider id '{}'", p.id));
        }
        if !p.issuer.starts_with("https://") || p.issuer.len() <= "https://".len() {
            return Err(format!("OIDC provider '{}' issuer must use https://", p.id));
        }
        if p.client_id.trim().is_empty() {
            return Err(format!("OIDC provider '{}' client_id is empty", p.id));
        }
        if !realm_secret_allowed(&spec.name, &p.client_secret) {
            return Err(format!(
                "OIDC provider '{}' client_secret '{}' must be scoped under 'auth/{}/'",
                p.id, p.client_secret.0, spec.name.0
            ));
        }
    }
    Ok(())
}

/// Check if an incoming `rp_id` is equal to or a valid registrable suffix of `host`.
pub fn rp_id_matches_host(rp_id: &str, host: &str) -> bool {
    let rp = rp_id.to_ascii_lowercase();
    let h = host.to_ascii_lowercase();
    if rp == h {
        return true;
    }
    h.strip_suffix(&rp)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn realm_name_validation() {
        assert!(RealmName::cluster().is_valid());
        assert!(RealmName("katarineko".into()).is_valid());
        assert!(RealmName("app-prod-1".into()).is_valid());
        assert!(!RealmName("".into()).is_valid());
        assert!(!RealmName("_other".into()).is_valid());
        assert!(!RealmName("Upper".into()).is_valid());
        assert!(!RealmName("bad-".into()).is_valid());
        assert!(!RealmName("a/b".into()).is_valid());
    }

    #[test]
    fn ingress_path_validation_blocks_normalization_bypasses() {
        assert!(validate_ingress_path("/"));
        assert!(validate_ingress_path("/ui"));
        assert!(validate_ingress_path("/api/v1/items/123"));
        assert!(validate_ingress_path("/__alakir_auth/login"));
        assert!(validate_ingress_path("/words/%E6%97%A5%E6%9C%AC%E8%AA%9E"));
        assert!(validate_ingress_path("/hello%20world"));

        for bad in [
            "",
            "relative",
            "//admin",
            "/public//admin",
            "/./admin",
            "/admin/.",
            "/../admin",
            "/public/../admin",
            "/public/.%2e/admin",
            "/public/%2e./admin",
            "/public/%2E%2E/admin",
            "/public%2fadmin",
            "/public%5cadmin",
            "/\\admin",
            "/%61dmin",
            "/%75i",
            "/admin;jsessionid=1",
            "/admin%3bfoo",
            "/bad%2",
            "/bad%ZZ",
            "/null\0byte",
            "/null%00byte",
        ] {
            assert!(!validate_ingress_path(bad), "expected reject for {bad:?}");
        }
    }

    #[test]
    fn next_path_validation_blocks_open_redirects_and_loops() {
        assert_eq!(validate_next_path("/"), Some("/"));
        assert_eq!(validate_next_path("/ui?tab=nodes"), Some("/ui?tab=nodes"));
        for bad in [
            "",
            "https://evil.com",
            "//evil.com",
            "/\\evil.com",
            "/foo\r\nSet-Cookie: a=b",
            "/__alakir_auth",
            "/__alakir_auth/logout",
            "/__alakir_auth?x=1",
        ] {
            assert_eq!(validate_next_path(bad), None, "expected reject for {bad:?}");
        }
    }

    #[test]
    fn system_db_and_secret_guards() {
        assert!(is_system_database("_auth"));
        assert!(is_system_database("_internal"));
        assert!(!is_system_database("app"));
        assert!(is_system_secret("db/_auth/password"));
        assert!(is_system_secret("db/_auth/url"));
        assert!(is_system_secret("pg-_auth-url"));
        assert!(is_system_secret("auth/_cluster/google"));
        assert!(is_system_secret("auth/katarineko/google"));
        assert!(!is_system_secret("app/api-key"));
        assert!(is_system_lease("pg/_auth/main"));
        assert!(!is_system_lease("pg/app/main"));
        assert!(realm_secret_allowed(
            &RealmName("katarineko".into()),
            &SecretName("auth/katarineko/google".into())
        ));
        assert!(!realm_secret_allowed(
            &RealmName("katarineko".into()),
            &SecretName("db/prod/password".into())
        ));
        assert!(!realm_secret_allowed(
            &RealmName("katarineko".into()),
            &SecretName("auth/_cluster/google".into())
        ));
    }

    #[test]
    fn auth_header_normalization_catches_underscores() {
        assert!(is_auth_header_name("x-alakir-auth-user"));
        assert!(is_auth_header_name("X-Alakir-Auth-Roles"));
        assert!(is_auth_header_name("X_Alakir_Auth_User"));
        assert!(is_auth_header_name("x_alakir_auth_realm"));
        assert!(!is_auth_header_name("x-alakir-trace-id"));
    }

    #[test]
    fn evaluate_route_auth_matrix() {
        let mut realm = AuthRealmSpec::default_cluster();
        realm.revocation_epoch = 2;
        let required_admin = RouteAuth {
            realm: RealmName::cluster(),
            mode: AuthMode::Required,
            roles: vec!["admin".into()],
        };
        let optional = RouteAuth {
            realm: RealmName::cluster(),
            mode: AuthMode::Optional,
            roles: vec![],
        };
        let claims = AccessClaims {
            typ: AccessClaims::TYP.into(),
            kid: "_cluster-v1".into(),
            realm: "_cluster".into(),
            sub: "u1".into(),
            email: "a@b.com".into(),
            roles: vec!["admin".into()],
            method: "passkey".into(),
            epoch: 2,
            iat: 100,
            exp: 400,
        };

        assert_eq!(
            evaluate_route_auth(
                &required_admin,
                &realm,
                TokenCheck::Valid(claims.clone()),
                false,
                true
            ),
            RouteAuthDecision::Allow(Some(claims.clone()))
        );
        // Stale epoch rejected
        let mut stale = claims.clone();
        stale.epoch = 1;
        assert_eq!(
            evaluate_route_auth(
                &required_admin,
                &realm,
                TokenCheck::Valid(stale),
                false,
                true
            ),
            RouteAuthDecision::RedirectLogin
        );
        // Wrong role -> 403
        let mut member = claims.clone();
        member.roles = vec!["member".into()];
        assert_eq!(
            evaluate_route_auth(
                &required_admin,
                &realm,
                TokenCheck::Valid(member),
                false,
                true
            ),
            RouteAuthDecision::Forbidden
        );
        // Expired with refresh cookie on browser nav -> RedirectRefresh
        assert_eq!(
            evaluate_route_auth(&required_admin, &realm, TokenCheck::Expired, true, true),
            RouteAuthDecision::RedirectRefresh
        );
        assert_eq!(
            evaluate_route_auth(&optional, &realm, TokenCheck::Expired, true, true),
            RouteAuthDecision::RedirectRefresh
        );
        // Expired on API call -> 401 on Required, Allow(None) on Optional
        assert_eq!(
            evaluate_route_auth(&required_admin, &realm, TokenCheck::Expired, true, false),
            RouteAuthDecision::Unauthorized
        );
        assert_eq!(
            evaluate_route_auth(&optional, &realm, TokenCheck::Missing, false, false),
            RouteAuthDecision::Allow(None)
        );
    }

    #[test]
    fn realm_spec_validation_blocks_secret_oracle_and_cluster_hijack() {
        let mut spec = AuthRealmSpec::default_cluster();
        assert!(validate_auth_realm_spec(&spec, false).is_ok());
        assert!(validate_auth_realm_spec(&spec, true).is_err());

        spec.name = RealmName("katarineko".into());
        spec.oidc.push(OidcProviderSpec {
            id: "google".into(),
            issuer: "https://accounts.google.com".into(),
            client_id: "cid".into(),
            client_secret: SecretName("db/prod/password".into()),
            display_name: None,
        });
        assert!(validate_auth_realm_spec(&spec, true).is_err());
        spec.oidc[0].client_secret = SecretName("auth/katarineko/google".into());
        assert!(validate_auth_realm_spec(&spec, true).is_ok());
    }
}
