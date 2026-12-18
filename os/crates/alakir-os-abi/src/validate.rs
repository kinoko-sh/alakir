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
/// `..`/`//`/`\`/`%`/`?`/`#`, no trailing `/` except `"/"`, and outside reserved system prefixes).
pub fn is_valid_route_path_prefix(path: &[u8]) -> bool {
    if path.is_empty() || path.len() > 128 || path[0] != b'/' {
        return false;
    }
    if path.len() > 1 && path[path.len() - 1] == b'/' {
        return false;
    }
    if !path
        .iter()
        .all(|&b| (0x21..=0x7E).contains(&b) && !matches!(b, b'\\' | b'%' | b'?' | b'#'))
    {
        return false;
    }
    if path.windows(2).any(|w| w == b"//" || w == b"..") {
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
