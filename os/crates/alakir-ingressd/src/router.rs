//! Heapless fixed-capacity public HTTP/HTTPS router and ACME HTTP-01 challenge table.
//!
//! Security properties:
//! - Zero dynamic allocation (`#![no_std]`, zero `alloc`).
//! - Strict `SNI == Host` verification (lowercased, port-stripped): mismatch returns `421 Misdirected Request`.
//! - Segment-boundary longest-prefix route matching (`/v1` matches `/v1`, `/v1/...`, `/v1?...`, NEVER `/v10`).
//! - Cross-app `(host, path_prefix)` collision rejection (defense-in-depth alongside `tlsd`).
//! - `:80` `308 Permanent Redirect` ONLY for registered hosts (unrouted hosts return `404`, never open-redirect).

use alakir_os_abi::{
    FmtBuf, MAX_ACME_KEY_AUTH_LEN, MAX_ACME_TOKEN_LEN, extract_http_host_from_raw,
    is_valid_acme_key_auth, is_valid_acme_token, is_valid_app_name, is_valid_hostname,
    is_valid_route_path_prefix, normalize_dns_host, write_http_response_head,
};

pub const MAX_ROUTES: usize = 64;
pub const MAX_ROUTES_PER_APP: usize = 16;
pub const MAX_ACME_CHALLENGES: usize = 8;
pub const MAX_ROUTE_HOST_LEN: usize = 253;
pub const MAX_ROUTE_PATH_LEN: usize = 128;
pub const MAX_APP_NAME_LEN: usize = 32;

#[derive(Clone, Copy)]
pub struct RouteEntry {
    pub active: bool,
    pub app: [u8; MAX_APP_NAME_LEN],
    pub app_len: u8,
    pub object: [u8; MAX_APP_NAME_LEN],
    pub object_len: u8,
    pub host: [u8; MAX_ROUTE_HOST_LEN],
    pub host_len: u8,
    pub path_prefix: [u8; MAX_ROUTE_PATH_LEN],
    pub path_prefix_len: u8,
}

impl RouteEntry {
    pub const fn empty() -> Self {
        Self {
            active: false,
            app: [0; MAX_APP_NAME_LEN],
            app_len: 0,
            object: [0; MAX_APP_NAME_LEN],
            object_len: 0,
            host: [0; MAX_ROUTE_HOST_LEN],
            host_len: 0,
            path_prefix: [0; MAX_ROUTE_PATH_LEN],
            path_prefix_len: 0,
        }
    }

    #[inline]
    pub fn app(&self) -> &[u8] {
        &self.app[..usize::from(self.app_len)]
    }

    #[inline]
    pub fn object(&self) -> &[u8] {
        &self.object[..usize::from(self.object_len)]
    }

    #[inline]
    pub fn host(&self) -> &[u8] {
        &self.host[..usize::from(self.host_len)]
    }

    #[inline]
    pub fn path_prefix(&self) -> &[u8] {
        &self.path_prefix[..usize::from(self.path_prefix_len)]
    }

    fn from_parts(app: &[u8], object: &[u8], host: &[u8], path_prefix: &[u8]) -> Option<Self> {
        if !is_valid_app_name(app)
            || !is_valid_app_name(object)
            || !is_valid_hostname(host)
            || !is_valid_route_path_prefix(path_prefix)
        {
            return None;
        }
        let mut e = Self::empty();
        e.active = true;
        e.app[..app.len()].copy_from_slice(app);
        e.app_len = app.len() as u8;
        e.object[..object.len()].copy_from_slice(object);
        e.object_len = object.len() as u8;
        e.host[..host.len()].copy_from_slice(host);
        e.host_len = host.len() as u8;
        e.path_prefix[..path_prefix.len()].copy_from_slice(path_prefix);
        e.path_prefix_len = path_prefix.len() as u8;
        Some(e)
    }
}

/// Reject ambiguous/traversal public request targets whose pre-`?` path contains `\`, `//`,
/// or `.`/`..` segments (prevents prefix-routing differentials against guest normalization).
pub fn is_safe_public_req_path(req_path: &[u8]) -> bool {
    if req_path.is_empty() || req_path[0] != b'/' {
        return false;
    }
    let path_only = match req_path.iter().position(|&b| b == b'?') {
        Some(q) => &req_path[..q],
        None => req_path,
    };
    if path_only.contains(&b'\\') || path_only.windows(2).any(|w| w == b"//") {
        return false;
    }
    !path_only[1..]
        .split(|&b| b == b'/')
        .any(|seg| seg == b"." || seg == b"..")
}

/// Segment-boundary-safe prefix check:
/// - `"/"` matches any absolute path starting with `'/'`
/// - `"/v1"` matches `"/v1"`, `"/v1/"`, `"/v1/users"`, `"/v1?a=1"`, and NEVER `"/v10"`!
pub fn path_matches_prefix(req_path: &[u8], prefix: &[u8]) -> bool {
    if req_path.is_empty() || req_path[0] != b'/' || prefix.is_empty() || prefix[0] != b'/' {
        return false;
    }
    let path_only = match req_path.iter().position(|&b| b == b'?') {
        Some(q) => &req_path[..q],
        None => req_path,
    };
    if prefix == b"/" {
        return true;
    }
    if !path_only.starts_with(prefix) {
        return false;
    }
    path_only.len() == prefix.len() || path_only[prefix.len()] == b'/'
}

struct StagedSync {
    active: bool,
    app: [u8; MAX_APP_NAME_LEN],
    app_len: u8,
    expected: u8,
    received: u8,
    entries: [RouteEntry; MAX_ROUTES_PER_APP],
}

impl StagedSync {
    const fn empty() -> Self {
        Self {
            active: false,
            app: [0; MAX_APP_NAME_LEN],
            app_len: 0,
            expected: 0,
            received: 0,
            entries: [RouteEntry::empty(); MAX_ROUTES_PER_APP],
        }
    }

    fn app(&self) -> &[u8] {
        &self.app[..usize::from(self.app_len)]
    }
}

pub struct RouteTable {
    entries: [RouteEntry; MAX_ROUTES],
    staged: StagedSync,
}

impl Default for RouteTable {
    fn default() -> Self {
        Self::new()
    }
}

impl RouteTable {
    pub const fn new() -> Self {
        Self {
            entries: [RouteEntry::empty(); MAX_ROUTES],
            staged: StagedSync::empty(),
        }
    }

    pub fn active_count(&self) -> usize {
        self.entries.iter().filter(|e| e.active).count()
    }

    /// Start an atomic per-app route replacement (`INGRESS_CTL_APP_SYNC_BEGIN`).
    /// When `expected == 0`, immediately clears all routes belonging to `app`.
    pub fn begin_app_sync(&mut self, app: &[u8], expected: u8) -> bool {
        if !is_valid_app_name(app) || usize::from(expected) > MAX_ROUTES_PER_APP {
            self.staged.active = false;
            return false;
        }
        if expected == 0 {
            self.staged.active = false;
            for e in &mut self.entries {
                if e.active && e.app() == app {
                    e.active = false;
                }
            }
            return true;
        }
        self.staged.active = true;
        self.staged.app[..app.len()].copy_from_slice(app);
        self.staged.app_len = app.len() as u8;
        self.staged.expected = expected;
        self.staged.received = 0;
        true
    }

    /// Append one route (`INGRESS_CTL_APP_SYNC_ROUTE`) to the staged app sync.
    /// When the `expected`-th route arrives, commits atomically (rejecting cross-app collisions
    /// or table overflow without mutating live routes!).
    pub fn push_app_route(
        &mut self,
        app: &[u8],
        object: &[u8],
        host: &[u8],
        path_prefix: &[u8],
    ) -> bool {
        if !self.staged.active || self.staged.app() != app {
            return false;
        }
        let idx = usize::from(self.staged.received);
        if idx >= usize::from(self.staged.expected) || idx >= MAX_ROUTES_PER_APP {
            self.staged.active = false;
            return false;
        }
        let Some(entry) = RouteEntry::from_parts(app, object, host, path_prefix) else {
            self.staged.active = false;
            return false;
        };
        // Reject duplicate (host, path_prefix) within the same staged app.
        for prev in &self.staged.entries[..idx] {
            if prev.host() == entry.host() && prev.path_prefix() == entry.path_prefix() {
                self.staged.active = false;
                return false;
            }
        }
        self.staged.entries[idx] = entry;
        self.staged.received += 1;

        if self.staged.received == self.staged.expected {
            return self.commit_staged();
        }
        true
    }

    fn commit_staged(&mut self) -> bool {
        let count = usize::from(self.staged.expected);
        let app = &self.staged.app[..usize::from(self.staged.app_len)];
        let mut other_active = 0usize;
        for live in &self.entries {
            if !live.active || live.app() == app {
                continue;
            }
            other_active += 1;
            // Defense-in-depth cross-app route exclusivity check.
            for cand in &self.staged.entries[..count] {
                if live.host() == cand.host() && live.path_prefix() == cand.path_prefix() {
                    self.staged.active = false;
                    return false;
                }
            }
        }
        if other_active + count > MAX_ROUTES {
            self.staged.active = false;
            return false;
        }
        // Atomic swap: clear old entries for `app`, then insert staged entries into free slots.
        for live in &mut self.entries {
            if live.active && live.app() == app {
                live.active = false;
            }
        }
        let mut inserted = 0usize;
        for live in &mut self.entries {
            if inserted >= count {
                break;
            }
            if !live.active {
                *live = self.staged.entries[inserted];
                inserted += 1;
            }
        }
        self.staged.active = false;
        inserted == count
    }

    /// Longest-prefix match for normalized lowercase DNS `host_lower` and HTTP request target `req_path`.
    pub fn match_route(&self, host_lower: &[u8], req_path: &[u8]) -> Option<&RouteEntry> {
        let mut best: Option<&RouteEntry> = None;
        for e in &self.entries {
            if !e.active || e.host() != host_lower {
                continue;
            }
            if path_matches_prefix(req_path, e.path_prefix()) {
                match best {
                    None => best = Some(e),
                    Some(prev) if e.path_prefix_len > prev.path_prefix_len => best = Some(e),
                    _ => {}
                }
            }
        }
        best
    }

    /// Returns `true` iff any live route serves `host_lower` (used by `:80` redirector to block open redirects).
    pub fn has_host(&self, host_lower: &[u8]) -> bool {
        self.entries
            .iter()
            .any(|e| e.active && e.host() == host_lower)
    }

    /// Rewrite public `req_path` (`"/v1/health?x=1"`) into internal worker route
    /// `"/w/<app>/<object><req_path>"` inside `dst`.
    pub fn rewrite_worker_path(entry: &RouteEntry, req_path: &[u8], dst: &mut [u8]) -> Option<usize> {
        if !entry.active || req_path.is_empty() || req_path[0] != b'/' {
            return None;
        }
        let app = entry.app();
        let obj = entry.object();
        let total = 3usize
            .checked_add(app.len())?
            .checked_add(1)?
            .checked_add(obj.len())?
            .checked_add(req_path.len())?;
        if total > dst.len() {
            return None;
        }
        let mut pos = 0usize;
        dst[pos..pos + 3].copy_from_slice(b"/w/");
        pos += 3;
        dst[pos..pos + app.len()].copy_from_slice(app);
        pos += app.len();
        dst[pos] = b'/';
        pos += 1;
        dst[pos..pos + obj.len()].copy_from_slice(obj);
        pos += obj.len();
        dst[pos..pos + req_path.len()].copy_from_slice(req_path);
        pos += req_path.len();
        Some(pos)
    }
}

#[derive(Clone, Copy)]
struct AcmeEntry {
    active: bool,
    token: [u8; MAX_ACME_TOKEN_LEN],
    token_len: u8,
    key_auth: [u8; MAX_ACME_KEY_AUTH_LEN],
    key_auth_len: u16,
}

impl AcmeEntry {
    const fn empty() -> Self {
        Self {
            active: false,
            token: [0; MAX_ACME_TOKEN_LEN],
            token_len: 0,
            key_auth: [0; MAX_ACME_KEY_AUTH_LEN],
            key_auth_len: 0,
        }
    }

    fn token(&self) -> &[u8] {
        &self.token[..usize::from(self.token_len)]
    }

    fn key_auth(&self) -> &[u8] {
        &self.key_auth[..usize::from(self.key_auth_len)]
    }
}

pub struct AcmeTable {
    entries: [AcmeEntry; MAX_ACME_CHALLENGES],
    next_evict: usize,
}

impl Default for AcmeTable {
    fn default() -> Self {
        Self::new()
    }
}

impl AcmeTable {
    pub const fn new() -> Self {
        Self {
            entries: [AcmeEntry::empty(); MAX_ACME_CHALLENGES],
            next_evict: 0,
        }
    }

    pub fn set(&mut self, token: &[u8], key_auth: &[u8]) -> bool {
        if !is_valid_acme_token(token) || !is_valid_acme_key_auth(key_auth) {
            return false;
        }
        // Update existing token in place if present.
        for e in &mut self.entries {
            if e.active && e.token() == token {
                e.key_auth[..key_auth.len()].copy_from_slice(key_auth);
                e.key_auth_len = key_auth.len() as u16;
                return true;
            }
        }
        // Find first free slot, or evict round-robin.
        let slot = self
            .entries
            .iter()
            .position(|e| !e.active)
            .unwrap_or_else(|| {
                let s = self.next_evict % MAX_ACME_CHALLENGES;
                self.next_evict = self.next_evict.wrapping_add(1);
                s
            });
        let e = &mut self.entries[slot];
        e.active = true;
        e.token[..token.len()].copy_from_slice(token);
        e.token_len = token.len() as u8;
        e.key_auth[..key_auth.len()].copy_from_slice(key_auth);
        e.key_auth_len = key_auth.len() as u16;
        true
    }

    pub fn remove(&mut self, token: &[u8]) -> bool {
        for e in &mut self.entries {
            if e.active && e.token() == token {
                e.active = false;
                return true;
            }
        }
        false
    }

    pub fn lookup(&self, token: &[u8]) -> Option<&[u8]> {
        for e in &self.entries {
            if e.active && e.token() == token {
                return Some(e.key_auth());
            }
        }
        None
    }
}

/// Strictly verify `TLS SNI == HTTP Host` (lowercased, port-stripped, unique `Host` header).
/// Returns `Ok(host_len)` writing normalized host into `norm_out`, or `Err(400)` / `Err(421)`.
pub fn verify_sni_matches_host(
    sni_lower: &[u8],
    raw_head: &[u8],
    norm_out: &mut [u8; MAX_ROUTE_HOST_LEN],
) -> Result<usize, u16> {
    if sni_lower.is_empty() || sni_lower.len() > MAX_ROUTE_HOST_LEN {
        return Err(421);
    }
    let Some(raw_host) = extract_http_host_from_raw(raw_head) else {
        return Err(400);
    };
    let Some(hlen) = normalize_dns_host(raw_host, norm_out) else {
        return Err(400);
    };
    if &norm_out[..hlen] != sni_lower {
        return Err(421);
    }
    Ok(hlen)
}

/// Build an HTTP/1.1 response for a public `:80` request:
/// 1. `GET`/`HEAD` `/.well-known/acme-challenge/<token>` -> `200 text/plain` (if registered) else `404`
/// 2. Any other request whose normalized `Host` matches a registered route -> `308 Permanent Redirect`
///    to `https://<host><path>`
/// 3. Missing/invalid `Host` -> `400`; unregistered `Host` -> `404` (never open redirect!)
pub fn format_public_http80_response(
    routes: &RouteTable,
    acme: &AcmeTable,
    method: &[u8],
    path: &[u8],
    raw_head: &[u8],
    out: &mut FmtBuf<2048>,
) {
    out.clear();
    let is_head = method == b"HEAD";

    // 1. ACME HTTP-01 challenge path (`/.well-known/acme-challenge/<token>`).
    if let Some(tok) = path.strip_prefix(b"/.well-known/acme-challenge/") {
        if method != b"GET" && method != b"HEAD" {
            let _ = out.push_bytes(
                b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 19\r\nConnection: close\r\n\r\nmethod not allowed\n",
            );
            return;
        }
        if is_valid_acme_token(tok)
            && let Some(key_auth) = acme.lookup(tok)
        {
            let _ = write_http_response_head(out, 200, key_auth.len());
            if !is_head {
                let _ = out.push_bytes(key_auth);
            }
            return;
        }
        let msg = b"not found\n";
        let _ = write_http_response_head(out, 404, msg.len());
        if !is_head {
            let _ = out.push_bytes(msg);
        }
        return;
    }

    // 2. Validate unique `Host` and require host to be registered in `RouteTable`.
    let Some(raw_host) = extract_http_host_from_raw(raw_head) else {
        let msg = b"bad request\n";
        let _ = write_http_response_head(out, 400, msg.len());
        if !is_head {
            let _ = out.push_bytes(msg);
        }
        return;
    };
    let mut norm = [0u8; MAX_ROUTE_HOST_LEN];
    let Some(hlen) = normalize_dns_host(raw_host, &mut norm) else {
        let msg = b"bad request\n";
        let _ = write_http_response_head(out, 400, msg.len());
        if !is_head {
            let _ = out.push_bytes(msg);
        }
        return;
    };
    let host = &norm[..hlen];
    if !routes.has_host(host) {
        let msg = b"not found\n";
        let _ = write_http_response_head(out, 404, msg.len());
        if !is_head {
            let _ = out.push_bytes(msg);
        }
        return;
    }

    // Reject path containing CRLF / control bytes or exceeding redirect header budget.
    if path.is_empty()
        || path[0] != b'/'
        || path.len() > 1024
        || !path.iter().all(|&b| (0x21..=0x7E).contains(&b))
    {
        let msg = b"bad request\n";
        let _ = write_http_response_head(out, 400, msg.len());
        if !is_head {
            let _ = out.push_bytes(msg);
        }
        return;
    }

    // 3. Emit `308 Permanent Redirect` to `https://<host><path>`.
    let _ = out.push_bytes(b"HTTP/1.1 308 Permanent Redirect\r\nLocation: https://");
    let _ = out.push_bytes(host);
    let _ = out.push_bytes(path);
    let _ = out.push_bytes(b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn longest_prefix_and_segment_boundary_routing() {
        let mut tbl = RouteTable::new();
        assert!(tbl.begin_app_sync(b"katari", 3));
        assert!(tbl.push_app_route(b"katari", b"web", b"api.katari.app", b"/"));
        assert!(tbl.push_app_route(b"katari", b"api", b"api.katari.app", b"/v1"));
        assert!(tbl.push_app_route(b"katari", b"admin", b"api.katari.app", b"/v1/admin"));
        assert_eq!(tbl.active_count(), 3);

        // Longest prefix wins!
        let r_root = tbl.match_route(b"api.katari.app", b"/").unwrap();
        assert_eq!(r_root.object(), b"web");
        let r_v1 = tbl.match_route(b"api.katari.app", b"/v1/health?ok=1").unwrap();
        assert_eq!(r_v1.object(), b"api");
        let r_v1_exact = tbl.match_route(b"api.katari.app", b"/v1").unwrap();
        assert_eq!(r_v1_exact.object(), b"api");
        let r_admin = tbl.match_route(b"api.katari.app", b"/v1/admin/metrics").unwrap();
        assert_eq!(r_admin.object(), b"admin");

        // Segment-boundary safety: `/v10` MUST NOT match `/v1`, falls back to `/` (`web`)!
        let r_v10 = tbl.match_route(b"api.katari.app", b"/v10/users").unwrap();
        assert_eq!(r_v10.object(), b"web");

        // Unknown host -> None!
        assert!(tbl.match_route(b"evil.example", b"/v1/health").is_none());

        // Rewrite path.
        let mut buf = [0u8; 256];
        let n = RouteTable::rewrite_worker_path(r_v1, b"/v1/health?ok=1", &mut buf).unwrap();
        assert_eq!(&buf[..n], b"/w/katari/api/v1/health?ok=1");
    }

    #[test]
    fn cross_app_route_collision_rejected_atomically() {
        let mut tbl = RouteTable::new();
        assert!(tbl.begin_app_sync(b"katari", 1));
        assert!(tbl.push_app_route(b"katari", b"api", b"api.katari.app", b"/v1"));
        assert_eq!(tbl.active_count(), 1);

        // Second app trying to hijack `(api.katari.app, /v1)` is rejected without touching katari!
        assert!(tbl.begin_app_sync(b"evil", 1));
        assert!(!tbl.push_app_route(b"evil", b"hijack", b"api.katari.app", b"/v1"));
        assert_eq!(tbl.active_count(), 1);
        assert_eq!(
            tbl.match_route(b"api.katari.app", b"/v1/health").unwrap().app(),
            b"katari"
        );

        // Same app redeploying can atomically update its own routes!
        assert!(tbl.begin_app_sync(b"katari", 1));
        assert!(tbl.push_app_route(b"katari", b"api2", b"api.katari.app", b"/v2"));
        assert!(tbl.match_route(b"api.katari.app", b"/v1").is_none());
        assert_eq!(
            tbl.match_route(b"api.katari.app", b"/v2/sync").unwrap().object(),
            b"api2"
        );

        // Clearing routes (`expected = 0`) removes app routes cleanly.
        assert!(tbl.begin_app_sync(b"katari", 0));
        assert_eq!(tbl.active_count(), 0);
    }

    #[test]
    fn sni_host_anti_domain_fronting_and_http80_redirect_acme() {
        let mut norm = [0u8; MAX_ROUTE_HOST_LEN];
        let ok_req = b"GET /v1/health HTTP/1.1\r\nHost: API.KATARI.APP:443\r\n\r\n";
        let n = verify_sni_matches_host(b"api.katari.app", ok_req, &mut norm).unwrap();
        assert_eq!(&norm[..n], b"api.katari.app");

        // Domain fronting (`SNI != Host`) -> 421 Misdirected Request!
        let fronted = b"GET /v1/health HTTP/1.1\r\nHost: other.app\r\n\r\n";
        assert_eq!(verify_sni_matches_host(b"api.katari.app", fronted, &mut norm), Err(421));

        // Missing or duplicate Host -> 400 Bad Request!
        let no_host = b"GET /v1/health HTTP/1.1\r\nUser-Agent: x\r\n\r\n";
        assert_eq!(verify_sni_matches_host(b"api.katari.app", no_host, &mut norm), Err(400));

        // `:80` ACME HTTP-01 vs `308` redirect vs `404` anti-open-redirect.
        let mut routes = RouteTable::new();
        assert!(routes.begin_app_sync(b"katari", 1));
        assert!(routes.push_app_route(b"katari", b"api", b"api.katari.app", b"/v1"));
        let mut acme = AcmeTable::new();
        assert!(acme.set(b"tok-abc_123", b"tok-abc_123.thumbprint99"));

        let mut resp = FmtBuf::<2048>::new();
        format_public_http80_response(
            &routes,
            &acme,
            b"GET",
            b"/.well-known/acme-challenge/tok-abc_123",
            b"GET /.well-known/acme-challenge/tok-abc_123 HTTP/1.1\r\nHost: any.host\r\n\r\n",
            &mut resp,
        );
        let s = core::str::from_utf8(resp.as_bytes()).unwrap();
        assert!(s.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(s.ends_with("\r\n\r\ntok-abc_123.thumbprint99"));

        // Registered host -> 308 redirect to https://
        format_public_http80_response(
            &routes,
            &acme,
            b"GET",
            b"/v1/health?x=1",
            b"GET /v1/health?x=1 HTTP/1.1\r\nHost: API.KATARI.APP:80\r\n\r\n",
            &mut resp,
        );
        let s = core::str::from_utf8(resp.as_bytes()).unwrap();
        assert!(s.starts_with("HTTP/1.1 308 Permanent Redirect\r\nLocation: https://api.katari.app/v1/health?x=1\r\n"));

        // Unregistered host -> 404 (NEVER open redirect!)
        format_public_http80_response(
            &routes,
            &acme,
            b"GET",
            b"/phish",
            b"GET /phish HTTP/1.1\r\nHost: evil.com\r\n\r\n",
            &mut resp,
        );
        let s = core::str::from_utf8(resp.as_bytes()).unwrap();
        assert!(s.starts_with("HTTP/1.1 404 Not Found\r\n"));

        // ACME 405 includes `Allow: GET, HEAD`.
        format_public_http80_response(
            &routes,
            &acme,
            b"POST",
            b"/.well-known/acme-challenge/tok-abc_123",
            b"POST /.well-known/acme-challenge/tok-abc_123 HTTP/1.1\r\nHost: api.katari.app\r\n\r\n",
            &mut resp,
        );
        let s = core::str::from_utf8(resp.as_bytes()).unwrap();
        assert!(s.starts_with("HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\n"));

        // Unified route grammar accepts RFC 3986 path chars (`:`) & rejects reserved prefixes (`/admin`).
        assert!(routes.begin_app_sync(b"katari", 1));
        assert!(routes.push_app_route(b"katari", b"api", b"api.katari.app", b"/v1/users:search"));
        assert!(routes.begin_app_sync(b"katari", 1));
        assert!(!routes.push_app_route(b"katari", b"api", b"api.katari.app", b"/admin"));

        // Dot-segment & backslash public request targets rejected before routing.
        assert!(is_safe_public_req_path(b"/v1/users:search?q=a/../b"));
        assert!(!is_safe_public_req_path(b"/v1/../public"));
        assert!(!is_safe_public_req_path(b"/v1/./health"));
        assert!(!is_safe_public_req_path(b"/v1//health"));
        assert!(!is_safe_public_req_path(b"/v1\\health"));
    }
}
