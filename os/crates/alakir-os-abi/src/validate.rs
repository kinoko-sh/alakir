//! Strict identifier, lease pattern, hostname, egress pattern, and route path validators
//! shared across `alakir-app-manifest`, `alakir-tlsd`, `alakir-wasm-worker`, and `alakir-deploy`.

use crate::MAX_DEPLOY_APP_NAME_LEN;

/// Strict user-app / object / db / stream identifier validation:
/// length `1..=32`, first byte `[a-z0-9]` (rejecting leading `_` and `-`),
/// remaining bytes `[a-z0-9_-]`.
pub fn is_valid_app_name(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > MAX_DEPLOY_APP_NAME_LEN {
        return false;
    }
    let first = name[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    name[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

/// Strict export suffix grammar (`[a-z0-9][a-z0-9_]{0,31}`) for `alakir_step_<export>`.
pub fn is_valid_export_name(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > MAX_DEPLOY_APP_NAME_LEN {
        return false;
    }
    let first = name[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    name[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

/// Strict secret identifier grammar (`[A-Z][A-Z0-9_]{0,31}`), forbidding reserved `ALAKIR_` prefix.
pub fn is_valid_secret_name(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > MAX_DEPLOY_APP_NAME_LEN || name.starts_with(b"ALAKIR_") {
        return false;
    }
    name[0].is_ascii_uppercase()
        && name[1..]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

/// Validate a concrete lease key (`1..=64`, `[a-z0-9_-/]`, no leading/trailing `/`, no leading `_`,
/// no `//`, no `..`, no `*`).
pub fn is_valid_lease_key(key: &[u8]) -> bool {
    if key.is_empty() || key.len() > 64 {
        return false;
    }
    if key[0] == b'/' || key[0] == b'_' || key[key.len() - 1] == b'/' {
        return false;
    }
    if !key
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'/'))
    {
        return false;
    }
    !key.windows(2).any(|w| w == b"//")
}

/// Validate a `caps.leases` pattern: concrete lease key OR `<valid-prefix>/*` (rejects bare `"*"`).
pub fn is_valid_lease_pattern(pat: &[u8]) -> bool {
    if pat.is_empty() || pat.len() > 64 || pat == b"*" {
        return false;
    }
    if let Some(prefix) = pat.strip_suffix(b"/*") {
        is_valid_lease_key(prefix)
    } else {
        is_valid_lease_key(pat)
    }
}

/// Match a concrete lease key against a validated `caps.leases` pattern.
pub fn lease_key_matches(pat: &[u8], key: &[u8]) -> bool {
    if !is_valid_lease_pattern(pat) || !is_valid_lease_key(key) {
        return false;
    }
    if let Some(prefix) = pat.strip_suffix(b"/*") {
        key.len() > prefix.len() + 1 && key.starts_with(prefix) && key[prefix.len()] == b'/'
    } else {
        pat == key
    }
}

/// Strict lowercase ASCII LDH hostname validator (for routes and egress targets):
/// `1..=128` bytes, >= 2 labels, no IP literals / numeric TLD, no `localhost` / `*.local` /
/// `*.internal` / `*.alakir`, no trailing `.`, ports, schemes, or paths.
pub fn is_valid_hostname(host: &[u8]) -> bool {
    if host.is_empty() || host.len() > 128 || host[0] == b'.' || host[host.len() - 1] == b'.' {
        return false;
    }
    let mut label_count = 0usize;
    let mut last_label: &[u8] = b"";
    for label in host.split(|&b| b == b'.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let first = label[0];
        let last = label[label.len() - 1];
        if !(first.is_ascii_lowercase() || first.is_ascii_digit())
            || !(last.is_ascii_lowercase() || last.is_ascii_digit())
        {
            return false;
        }
        if !label
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return false;
        }
        label_count += 1;
        last_label = label;
    }
    if label_count < 2 || last_label.iter().all(u8::is_ascii_digit) {
        return false;
    }
    !matches!(
        last_label,
        b"local" | b"internal" | b"alakir" | b"localhost"
    )
}

/// Validate a `caps.egress` pattern: exact hostname OR `*.<valid-hostname>` (>= 2 labels after `*.`).
pub fn is_valid_egress_pattern(pat: &[u8]) -> bool {
    if pat.is_empty() || pat.len() > 128 || pat == b"*" {
        return false;
    }
    if let Some(suffix) = pat.strip_prefix(b"*.") {
        is_valid_hostname(suffix)
    } else {
        is_valid_hostname(pat)
    }
}

/// Match a concrete hostname against a validated `caps.egress` pattern.
pub fn egress_host_matches(pat: &[u8], host: &[u8]) -> bool {
    if !is_valid_egress_pattern(pat) || !is_valid_hostname(host) {
        return false;
    }
    if let Some(suffix) = pat.strip_prefix(b"*.") {
        host.len() > suffix.len() + 1
            && host.ends_with(suffix)
            && host[host.len() - suffix.len() - 1] == b'.'
    } else {
        pat == host
    }
}

/// Validate a `RouteSpec::path_prefix` (`1..=128`, starts with `/`, printable ASCII without
/// `.`/`..` segments, `//`, `\`, `%`, `?`, `#`, `;`, no trailing `/` except `"/"`, and outside
/// reserved system prefixes).
pub fn is_valid_route_path_prefix(path: &[u8]) -> bool {
    if path.is_empty() || path.len() > 128 || path[0] != b'/' {
        return false;
    }
    if path.len() > 1 && path[path.len() - 1] == b'/' {
        return false;
    }
    if !path
        .iter()
        .all(|&b| (0x21..=0x7E).contains(&b) && !matches!(b, b'\\' | b'%' | b'?' | b'#' | b';'))
    {
        return false;
    }
    if path.windows(2).any(|w| w == b"//" || w == b"..")
        || path.split(|&b| b == b'/').any(|seg| seg == b"." || seg == b"..")
    {
        return false;
    }
    for reserved in [
        b"/raft".as_slice(),
        b"/admin".as_slice(),
        b"/w".as_slice(),
        b"/pg".as_slice(),
        b"/_internal".as_slice(),
        b"/__alakir".as_slice(),
    ] {
        if path == reserved || (path.starts_with(reserved) && path[reserved.len()] == b'/') {
            return false;
        }
    }
    true
}

/// Strict SQL table / column / branch / DO method identifier (`1..=63`, `[a-z][a-z0-9_]*`).
/// Rejects leading `_` so user apps cannot address reserved `_sys` / `_auth` / `pg_*` tables.
pub fn is_valid_sql_ident(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > 63 || !name[0].is_ascii_lowercase() {
        return false;
    }
    if name.starts_with(b"pg_") {
        return false;
    }
    name[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

/// Strict DO RPC method identifier (`1..=63`, `[a-z][a-z0-9_]*`).
pub fn is_valid_method_name(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > 63 || !name[0].is_ascii_lowercase() {
        return false;
    }
    name[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

/// Strict branch pattern (`exact` valid app/branch name OR `<valid-prefix>/*`, rejects bare `*`).
pub fn is_valid_branch_pattern(pat: &[u8]) -> bool {
    if pat.is_empty() || pat.len() > 32 || pat == b"*" {
        return false;
    }
    if let Some(prefix) = pat.strip_suffix(b"/*") {
        is_valid_app_name(prefix)
    } else {
        is_valid_app_name(pat)
    }
}

/// Match a concrete branch name against a validated branch pattern.
pub fn branch_pattern_matches(pat: &[u8], branch: &[u8]) -> bool {
    if !is_valid_branch_pattern(pat) || !is_valid_lease_key(branch) || branch.len() > 32 {
        return false;
    }
    if let Some(prefix) = pat.strip_suffix(b"/*") {
        branch.len() > prefix.len() + 1 && branch.starts_with(prefix) && branch[prefix.len()] == b'/'
    } else {
        pat == branch
    }
}

/// Validate a DO / lease key pattern supporting `$self`, `$auth.sub`, exact key, or `<prefix>/*`.
/// Always rejects empty strings and bare `"*"`.
pub fn is_valid_do_key_pattern(pat: &[u8]) -> bool {
    if pat == b"$self" || pat == b"$auth.sub" {
        return true;
    }
    is_valid_lease_pattern(pat)
}

/// Match a concrete DO/lease key against a validated `is_valid_do_key_pattern` rule using caller
/// principal bindings (`caller_self` for `$self`, `caller_auth_sub` for `$auth.sub`).
pub fn do_key_matches(
    pat: &[u8],
    key: &[u8],
    caller_self: Option<&[u8]>,
    caller_auth_sub: Option<&[u8]>,
) -> bool {
    if !is_valid_do_key_pattern(pat) || !is_valid_lease_key(key) {
        return false;
    }
    if pat == b"$self" {
        return caller_self.is_some_and(|s| !s.is_empty() && s == key);
    }
    if pat == b"$auth.sub" {
        return caller_auth_sub.is_some_and(|s| !s.is_empty() && s == key);
    }
    lease_key_matches(pat, key)
}

/// Validate a concrete outbound HTTP egress path (`1..=256`, starts with `/`, printable ASCII
/// without `\`, `%`, `#`, `;`, `.`/`..` segments, `//`; query string after `?` allowed only if
/// printable ASCII without `#`/`\`/`control`).
pub fn is_valid_egress_request_path(path: &[u8]) -> bool {
    if path.is_empty() || path.len() > 256 || path[0] != b'/' {
        return false;
    }
    let (base, query_opt) = match path.iter().position(|&b| b == b'?') {
        Some(q) => (&path[..q], Some(&path[q + 1..])),
        None => (path, None),
    };
    if base.is_empty()
        || !base
            .iter()
            .all(|&b| (0x21..=0x7E).contains(&b) && !matches!(b, b'\\' | b'%' | b'#' | b'*' | b';'))
        || base.windows(2).any(|w| w == b"//" || w == b"..")
        || base.split(|&b| b == b'/').any(|seg| seg == b"." || seg == b"..")
    {
        return false;
    }
    if let Some(q) = query_opt
        && !q
            .iter()
            .all(|&b| (0x21..=0x7E).contains(&b) && !matches!(b, b'\\' | b'#'))
    {
        return false;
    }
    true
}

/// Validate an `EgressCapRule` path pattern: exact path (`/auth/keys`) or prefix ending with
/// `/*` (`/v1beta/models/*` or `/*`). Rejects empty, missing `/`, `?`, `#`, `%`, `\`, `;`,
/// `.`/`..` segments, `//`.
pub fn is_valid_egress_path_pattern(pat: &[u8]) -> bool {
    if pat.is_empty() || pat.len() > 128 || pat[0] != b'/' {
        return false;
    }
    if pat == b"/*" {
        return true;
    }
    let check_slice = if let Some(prefix) = pat.strip_suffix(b"/*") {
        if prefix.is_empty() || prefix[prefix.len() - 1] == b'/' {
            return false;
        }
        prefix
    } else {
        pat
    };
    if !check_slice
        .iter()
        .all(|&b| (0x21..=0x7E).contains(&b) && !matches!(b, b'\\' | b'%' | b'?' | b'#' | b'*' | b';'))
    {
        return false;
    }
    !check_slice.windows(2).any(|w| w == b"//" || w == b"..")
        && !check_slice
            .split(|&b| b == b'/')
            .any(|seg| seg == b"." || seg == b"..")
}

/// Match a concrete outbound HTTP request path against a validated `EgressCapRule` path pattern.
pub fn egress_path_matches(pat: &[u8], req_path: &[u8]) -> bool {
    if !is_valid_egress_path_pattern(pat) || !is_valid_egress_request_path(req_path) {
        return false;
    }
    let base = match req_path.iter().position(|&b| b == b'?') {
        Some(q) => &req_path[..q],
        None => req_path,
    };
    if pat == b"/*" {
        return true;
    }
    if let Some(prefix) = pat.strip_suffix(b"/*") {
        base.len() > prefix.len() + 1 && base.starts_with(prefix) && base[prefix.len()] == b'/'
    } else {
        base == pat
    }
}

/// Validate an HTTP header name eligible for `egress.inject_secret` (`1..=64`, lowercase `[a-z0-9-]`),
/// explicitly rejecting hop-by-hop, framing, routing, and ambient credential headers.
pub fn is_valid_inject_header_name(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > 64 || !name[0].is_ascii_lowercase() {
        return false;
    }
    if !name
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
    {
        return false;
    }
    if name.starts_with(b"x-alakir-")
        || name.starts_with(b"x-forwarded-")
        || name.starts_with(b"x-amz-")
    {
        return false;
    }
    !matches!(
        name,
        b"host"
            | b"content-length"
            | b"content-type"
            | b"user-agent"
            | b"transfer-encoding"
            | b"connection"
            | b"proxy-connection"
            | b"upgrade"
            | b"keep-alive"
            | b"te"
            | b"trailer"
            | b"expect"
            | b"proxy-authorization"
            | b"cookie"
            | b"forwarded"
            | b"x-real-ip"
    )
}

/// Validate a concrete CAS object key (`1..=128`, `[a-z0-9_./-]`, no leading/trailing `/`,
/// no leading `_` or `.`, no `.`/`..` segments, no `//`, no `*`).
pub fn is_valid_cas_key(key: &[u8]) -> bool {
    if key.is_empty() || key.len() > 128 {
        return false;
    }
    if matches!(key[0], b'/' | b'_' | b'.') || key[key.len() - 1] == b'/' {
        return false;
    }
    if !key.iter().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'/' | b'.')
    }) {
        return false;
    }
    !key.windows(2).any(|w| w == b"//" || w == b"..")
        && !key.split(|&b| b == b'/').any(|seg| seg == b"." || seg == b"..")
}

/// Validate a `CasCapRule` prefix pattern: exact key, `<prefix>/*`, or `<prefix>/$self/*`
/// (rejects bare `"*"`).
pub fn is_valid_cas_prefix_pattern(pat: &[u8]) -> bool {
    if pat.is_empty() || pat.len() > 128 || pat == b"*" {
        return false;
    }
    if let Some(prefix) = pat.strip_suffix(b"/$self/*") {
        return is_valid_cas_key(prefix);
    }
    if let Some(prefix) = pat.strip_suffix(b"/*") {
        return is_valid_cas_key(prefix);
    }
    is_valid_cas_key(pat)
}

/// Match a concrete CAS key against a validated `CasCapRule` prefix pattern (with `$self` binding).
pub fn cas_key_matches(pat: &[u8], key: &[u8], caller_self: Option<&[u8]>) -> bool {
    if !is_valid_cas_prefix_pattern(pat) || !is_valid_cas_key(key) {
        return false;
    }
    if let Some(prefix) = pat.strip_suffix(b"/$self/*") {
        // Require single-segment `caller_self` (no `/`) so hierarchical DO keys like
        // `"team"` and `"team/sub"` can never collide under `<prefix>/$self/*`.
        let Some(self_id) =
            caller_self.filter(|s| !s.is_empty() && !s.contains(&b'/') && is_valid_lease_key(s))
        else {
            return false;
        };
        let Some(rest) = key.strip_prefix(prefix).and_then(|r| r.strip_prefix(b"/")) else {
            return false;
        };
        let Some(after_self) = rest.strip_prefix(self_id).and_then(|r| r.strip_prefix(b"/")) else {
            return false;
        };
        return !after_self.is_empty();
    }
    if let Some(prefix) = pat.strip_suffix(b"/*") {
        key.len() > prefix.len() + 1 && key.starts_with(prefix) && key[prefix.len()] == b'/'
    } else {
        pat == key
    }
}

/// Validate a stream event type identifier (`1..=64`, `[a-z0-9][a-z0-9._-]*`, no `..`).
pub fn is_valid_event_type(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > 64 {
        return false;
    }
    let first = name[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    if !name[1..].iter().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
    }) {
        return false;
    }
    !name.windows(2).any(|w| w == b"..")
}
