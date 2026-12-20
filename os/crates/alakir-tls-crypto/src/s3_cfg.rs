//! Fail-closed Cloud S3 / Hetzner Object Storage (HOS) endpoint configuration, path rewriting,
//! and AWS Signature Version 4 HTTP/1.1 request builder.
//!
//! Supports two modes:
//! 1. **Cloud S3 / HOS mode** (`use_webpki = true`, key=value lines):
//!    - `endpoint=fsn1.your-objectstorage.com` (DNS hostname, resolved live via `netd` DNS-A)
//!    - `bucket=my-alakir-bucket` (path-style: `/<bucket><logical_path>`)
//!    - `region=fsn1` (used directly in SigV4 credential scope)
//!    - `access_key=...`, `secret_key=...` (wrapped in `Zeroizing<String>`, never logged)
//!    - optional `port=443` (non-443 allowed only when `allow_nonstandard_port = true`)
//!    - optional `ip=<ipv4>` (validated non-SSRF IPv4)
//! 2. **Legacy internal test-mock mode** (`use_webpki = false`, single line `ip:port`):
//!    - Keeps `s3.alakir.internal`, internal Cluster CA, `us-east-1`, and raw `/alakir-os/...`
//!      paths 100% compatible with existing QEMU E2E suites.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use zeroize::Zeroizing;

use crate::sigv4::{SigV4Params, format_amz_datetime, sign_request};

pub const LEGACY_S3_HOST_SNI: &str = "s3.alakir.internal";
const LEGACY_S3_REGION: &str = "us-east-1";
const LEGACY_S3_ACCESS_KEY: &str = "AKIAALAKIRTEST000001";
const LEGACY_S3_SECRET_KEY: &str = "alakir-dev-s3-secret-key-0000000000000000";

const MAX_S3_CONFIG_BODY_BYTES: usize = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum S3CfgError {
    TooLarge,
    InvalidUtf8,
    Malformed,
    UnknownKey,
    DuplicateKey,
    MissingField,
    InvalidEndpoint,
    InvalidPort,
    InvalidIp,
    InvalidBucket,
    InvalidRegion,
    InvalidCredentials,
}

#[derive(Clone)]
pub struct S3EndpointConfig {
    pub host: String,
    pub port: u16,
    pub static_ip: Option<[u8; 4]>,
    pub bucket: String,
    pub region: String,
    pub access_key: Zeroizing<String>,
    pub secret_key: Zeroizing<String>,
    pub use_webpki: bool,
}

impl core::fmt::Debug for S3EndpointConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("S3EndpointConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("static_ip", &self.static_ip)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("access_key", &"<redacted>")
            .field("secret_key", &"<redacted>")
            .field("use_webpki", &self.use_webpki)
            .finish()
    }
}

impl S3EndpointConfig {
    /// HTTP `Host` header and SigV4 canonical `host` value.
    /// Omits `:443` (standard HTTPS default) and omits port in legacy internal-CA mock mode.
    pub fn host_header(&self) -> String {
        if self.port == 443 || !self.use_webpki {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Rewrite a logical AlakirOS S3 path (`/alakir-os/...`) into the wire HTTP request target:
    /// - Legacy mock (`bucket == ""`): `/alakir-os/...` unchanged.
    /// - Cloud S3 / HOS path-style: `/<bucket>/alakir-os/...`.
    ///
    /// Strictly enforces `/alakir-os/` prefix and RFC 3986 unreserved + `/` bytes (`[A-Za-z0-9._~/-]`),
    /// rejecting percent-encoded traversal (`%2e%2e`), query/subresource injection (`?acl`),
    /// fragments (`#`), `//`, and `.`/`..` segments so `wire_path == SigV4 CanonicalURI`.
    pub fn wire_path(&self, logical_path: &str) -> Option<String> {
        if !logical_path.starts_with("/alakir-os/")
            || logical_path.len() > 512
            || !logical_path.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~')
            })
        {
            return None;
        }
        if logical_path.contains("//") {
            return None;
        }
        for seg in logical_path.split('/') {
            if seg == ".." || seg == "." {
                return None;
            }
        }
        if self.bucket.is_empty() {
            Some(logical_path.to_string())
        } else {
            Some(format!("/{}{}", self.bucket, logical_path))
        }
    }

    /// Format an AWS Signature Version 4 signed HTTP/1.1 request HEAD ONLY (zero body copy).
    pub fn build_signed_http_head(
        &self,
        method: &str,
        logical_path: &str,
        body: &[u8],
        unix_secs: u64,
    ) -> Option<Zeroizing<Vec<u8>>> {
        if !matches!(method, "GET" | "PUT" | "DELETE" | "HEAD") {
            return None;
        }
        if matches!(method, "GET" | "HEAD") && !body.is_empty() {
            return None;
        }
        let wire_path = self.wire_path(logical_path)?;
        let host_hdr = self.host_header();
        let (date_stamp, amz_date) = format_amz_datetime(unix_secs);
        let sig = sign_request(&SigV4Params {
            method,
            canonical_uri: &wire_path,
            canonical_query: "",
            host: &host_hdr,
            region: &self.region,
            service: "s3",
            access_key: self.access_key.as_str(),
            secret_key: self.secret_key.as_str(),
            date_stamp: &date_stamp,
            amz_date: &amz_date,
            payload: body,
        });
        let head = if method == "PUT" || !body.is_empty() {
            format!(
                "{method} {wire_path} HTTP/1.1\r\n\
                 Host: {host_hdr}\r\n\
                 x-amz-date: {}\r\n\
                 x-amz-content-sha256: {}\r\n\
                 Authorization: {}\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n",
                sig.amz_date,
                sig.payload_sha256,
                sig.authorization,
                body.len()
            )
            .into_bytes()
        } else {
            format!(
                "{method} {wire_path} HTTP/1.1\r\n\
                 Host: {host_hdr}\r\n\
                 x-amz-date: {}\r\n\
                 x-amz-content-sha256: {}\r\n\
                 Authorization: {}\r\n\
                 Connection: close\r\n\r\n",
                sig.amz_date, sig.payload_sha256, sig.authorization
            )
            .into_bytes()
        };
        Some(Zeroizing::new(head))
    }

    /// Format a complete AWS SigV4 signed HTTP/1.1 S3 request (head + body).
    pub fn build_signed_http_request(
        &self,
        method: &str,
        logical_path: &str,
        body: &[u8],
        unix_secs: u64,
    ) -> Option<Zeroizing<Vec<u8>>> {
        let head = self.build_signed_http_head(method, logical_path, body, unix_secs)?;
        let total = head.len().checked_add(body.len())?;
        let mut out = Zeroizing::new(Vec::new());
        out.try_reserve_exact(total).ok()?;
        out.extend_from_slice(&head);
        out.extend_from_slice(body);
        Some(out)
    }

    /// Safe non-secret status summary for `GET /admin/egress/s3` (NEVER includes credentials).
    pub fn safe_summary(&self) -> String {
        let bucket_disp = if self.bucket.is_empty() {
            "-"
        } else {
            self.bucket.as_str()
        };
        let tls_mode = if self.use_webpki {
            "webpki"
        } else {
            "internal-ca"
        };
        let addr_mode = if self.static_ip.is_some() {
            "static-ip"
        } else {
            "dns"
        };
        format!(
            "endpoint={}:{} bucket={} region={} tls={} mode={}\n",
            self.host, self.port, bucket_disp, self.region, tls_mode, addr_mode
        )
    }
}

fn parse_u8_strict(s: &str) -> Option<u8> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 3 || (b.len() > 1 && b[0] == b'0') {
        return None;
    }
    let mut val = 0u16;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        val = val * 10 + (c - b'0') as u16;
    }
    (val <= 255).then_some(val as u8)
}

fn parse_u16_strict(s: &str) -> Option<u16> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 5 || (b.len() > 1 && b[0] == b'0') {
        return None;
    }
    let mut val = 0u32;
    for &c in b {
        if !c.is_ascii_digit() {
            return None;
        }
        val = val * 10 + (c - b'0') as u32;
    }
    (val >= 1 && val <= u16::MAX as u32).then_some(val as u16)
}

fn parse_ipv4_strict(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut it = s.split('.');
    for slot in &mut out {
        *slot = parse_u8_strict(it.next()?)?;
    }
    if it.next().is_some() {
        return None;
    }
    Some(out)
}

fn parse_ipv4_port_strict(s: &str) -> Option<([u8; 4], u16)> {
    let (ip_s, port_s) = s.split_once(':')?;
    Some((parse_ipv4_strict(ip_s)?, parse_u16_strict(port_s)?))
}

fn normalize_cloud_hostname(raw: &str) -> Option<String> {
    // Parity with `alakir_os_abi::is_valid_hostname` (netd DNS query cap = 128 B).
    if raw.is_empty() || raw.len() > 128 || !raw.contains('.') {
        return None;
    }
    let lower = raw.to_ascii_lowercase();
    if parse_ipv4_strict(&lower).is_some() {
        return None;
    }
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".alakir")
    {
        return None;
    }
    let mut last_label = "";
    for label in lower.split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 || b[0] == b'-' || b[b.len() - 1] == b'-' {
            return None;
        }
        if !b
            .iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        {
            return None;
        }
        last_label = label;
    }
    // RFC 3696 §2: reject all-numeric TLDs (also blocks octal/short IPv4 forms like `127.1`).
    if last_label.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(lower)
}

fn is_valid_s3_bucket(s: &str) -> bool {
    let b = s.as_bytes();
    if !(3..=63).contains(&b.len()) {
        return false;
    }
    if !(b[0].is_ascii_lowercase() || b[0].is_ascii_digit()) {
        return false;
    }
    let last = b[b.len() - 1];
    if !(last.is_ascii_lowercase() || last.is_ascii_digit()) {
        return false;
    }
    b.iter()
        .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

fn is_valid_s3_region(s: &str) -> bool {
    let b = s.as_bytes();
    if !(1..=32).contains(&b.len()) {
        return false;
    }
    if !(b[0].is_ascii_lowercase() || b[0].is_ascii_digit()) {
        return false;
    }
    let last = b[b.len() - 1];
    if !(last.is_ascii_lowercase() || last.is_ascii_digit()) {
        return false;
    }
    b.iter()
        .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

fn is_valid_credential(s: &str, min_len: usize, max_len: usize) -> bool {
    let b = s.as_bytes();
    (min_len..=max_len).contains(&b.len()) && b.iter().all(|&c| (0x21..=0x7E).contains(&c))
}

/// Parse `POST /admin/egress/s3` body in either legacy `ip:port` format or cloud S3 `key=value`
/// lines format.
///
/// `ip_allowed` enforces SSRF policy (`is_allowed_egress_ipv4`) on any static IPv4;
/// `allow_nonstandard_port` is `true` only under `test-hooks` (production cloud S3 requires `:443`).
pub fn parse_s3_config_body(
    body: &[u8],
    allow_nonstandard_port: bool,
    ip_allowed: impl Fn([u8; 4]) -> bool,
) -> Result<S3EndpointConfig, S3CfgError> {
    if body.len() > MAX_S3_CONFIG_BODY_BYTES {
        return Err(S3CfgError::TooLarge);
    }
    let text = core::str::from_utf8(body).map_err(|_| S3CfgError::InvalidUtf8)?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(S3CfgError::Malformed);
    }

    // Mode 1: Legacy single-line `ip:port` (no '=' -> internal Cluster CA mock).
    // Strictly gated to `allow_nonstandard_port` (`test-hooks` builds only) so production builds
    // can never activate hardcoded dev keys, internal CA, or arbitrary TCP ports.
    if !trimmed.contains('=') && !trimmed.contains('\n') && !trimmed.contains('\r') {
        if !allow_nonstandard_port {
            return Err(S3CfgError::Malformed);
        }
        let (ip, port) = parse_ipv4_port_strict(trimmed).ok_or(S3CfgError::Malformed)?;
        if !ip_allowed(ip) {
            return Err(S3CfgError::InvalidIp);
        }
        return Ok(S3EndpointConfig {
            host: LEGACY_S3_HOST_SNI.to_string(),
            port,
            static_ip: Some(ip),
            bucket: String::new(),
            region: LEGACY_S3_REGION.to_string(),
            access_key: Zeroizing::new(LEGACY_S3_ACCESS_KEY.to_string()),
            secret_key: Zeroizing::new(LEGACY_S3_SECRET_KEY.to_string()),
            use_webpki: false,
        });
    }

    // Mode 2: Cloud S3 / Hetzner Object Storage key=value lines.
    let mut host: Option<String> = None;
    let mut port: Option<u16> = None;
    let mut static_ip: Option<[u8; 4]> = None;
    let mut bucket: Option<String> = None;
    let mut region: Option<String> = None;
    let mut access_key: Option<Zeroizing<String>> = None;
    let mut secret_key: Option<Zeroizing<String>> = None;

    for raw_line in text.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(S3CfgError::Malformed);
        };
        let k = k.trim();
        let v = v.trim();
        match k {
            "endpoint" => {
                if host.is_some() {
                    return Err(S3CfgError::DuplicateKey);
                }
                let norm = normalize_cloud_hostname(v).ok_or(S3CfgError::InvalidEndpoint)?;
                host = Some(norm);
            }
            "port" => {
                if port.is_some() {
                    return Err(S3CfgError::DuplicateKey);
                }
                let p = parse_u16_strict(v).ok_or(S3CfgError::InvalidPort)?;
                if p != 443 && !allow_nonstandard_port {
                    return Err(S3CfgError::InvalidPort);
                }
                port = Some(p);
            }
            "ip" => {
                if static_ip.is_some() {
                    return Err(S3CfgError::DuplicateKey);
                }
                let ip = parse_ipv4_strict(v).ok_or(S3CfgError::InvalidIp)?;
                if !ip_allowed(ip) {
                    return Err(S3CfgError::InvalidIp);
                }
                static_ip = Some(ip);
            }
            "bucket" => {
                if bucket.is_some() {
                    return Err(S3CfgError::DuplicateKey);
                }
                if !is_valid_s3_bucket(v) {
                    return Err(S3CfgError::InvalidBucket);
                }
                bucket = Some(v.to_string());
            }
            "region" => {
                if region.is_some() {
                    return Err(S3CfgError::DuplicateKey);
                }
                if !is_valid_s3_region(v) {
                    return Err(S3CfgError::InvalidRegion);
                }
                region = Some(v.to_string());
            }
            "access_key" => {
                if access_key.is_some() {
                    return Err(S3CfgError::DuplicateKey);
                }
                if !is_valid_credential(v, 4, 128) || v.bytes().any(|b| b == b'/' || b == b',') {
                    return Err(S3CfgError::InvalidCredentials);
                }
                access_key = Some(Zeroizing::new(v.to_string()));
            }
            "secret_key" => {
                if secret_key.is_some() {
                    return Err(S3CfgError::DuplicateKey);
                }
                if !is_valid_credential(v, 8, 256) {
                    return Err(S3CfgError::InvalidCredentials);
                }
                secret_key = Some(Zeroizing::new(v.to_string()));
            }
            _ => return Err(S3CfgError::UnknownKey),
        }
    }

    Ok(S3EndpointConfig {
        host: host.ok_or(S3CfgError::MissingField)?,
        port: port.unwrap_or(443),
        static_ip,
        bucket: bucket.ok_or(S3CfgError::MissingField)?,
        region: region.ok_or(S3CfgError::MissingField)?,
        access_key: access_key.ok_or(S3CfgError::MissingField)?,
        secret_key: secret_key.ok_or(S3CfgError::MissingField)?,
        use_webpki: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allow_public_only(ip: [u8; 4]) -> bool {
        let [a, b, _, _] = ip;
        a != 0
            && a != 10
            && a != 127
            && a < 224
            && !(a == 169 && b == 254)
            && !(a == 172 && (16..=31).contains(&b))
            && !(a == 192 && b == 168)
    }

    #[test]
    fn hos_cloud_s3_config_parse_rewrite_and_sigv4() {
        let cfg = parse_s3_config_body(
            b"endpoint=FSN1.your-objectstorage.com\nbucket=alakir-prod-1\nregion=fsn1\naccess_key=HOSKEY12345\nsecret_key=super=secret+key/with=base64==\n",
            false,
            allow_public_only,
        )
        .expect("valid HOS config");

        assert_eq!(cfg.host, "fsn1.your-objectstorage.com");
        assert_eq!(cfg.port, 443);
        assert_eq!(cfg.static_ip, None);
        assert_eq!(cfg.bucket, "alakir-prod-1");
        assert_eq!(cfg.region, "fsn1");
        assert!(cfg.use_webpki);
        assert_eq!(cfg.host_header(), "fsn1.your-objectstorage.com");
        assert_eq!(
            cfg.wire_path("/alakir-os/neon/l0-001.layer").as_deref(),
            Some("/alakir-prod-1/alakir-os/neon/l0-001.layer")
        );
        assert_eq!(cfg.wire_path("/alakir-os/../escape"), None);
        assert_eq!(cfg.wire_path("/alakir-os//double"), None);
        assert_eq!(cfg.wire_path("/alakir-os/%2e%2e/escape"), None);
        assert_eq!(cfg.wire_path("/alakir-os/obj?acl"), None);
        assert_eq!(cfg.wire_path("/alakir-os/obj#frag"), None);
        assert_eq!(cfg.wire_path("/other-prefix/obj"), None);

        // Safe summary & Debug MUST never contain access_key or secret_key!
        let summary = cfg.safe_summary();
        assert_eq!(
            summary,
            "endpoint=fsn1.your-objectstorage.com:443 bucket=alakir-prod-1 region=fsn1 tls=webpki mode=dns\n"
        );
        assert!(!summary.contains("HOSKEY"));
        assert!(!summary.contains("super=secret"));
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("HOSKEY"));
        assert!(!dbg.contains("super=secret"));
        assert!(dbg.contains("<redacted>"));

        // Signed PUT includes Content-Length; GET omits Content-Length and rejects non-empty body!
        let head = cfg
            .build_signed_http_head("PUT", "/alakir-os/neon/layer-1", b"hello", 1_767_225_600)
            .expect("sign");
        let head_str = core::str::from_utf8(&head).unwrap();
        assert!(head_str.starts_with("PUT /alakir-prod-1/alakir-os/neon/layer-1 HTTP/1.1\r\n"));
        assert!(head_str.contains("Host: fsn1.your-objectstorage.com\r\n"));
        assert!(head_str.contains("Content-Length: 5\r\n"));
        assert!(head_str.contains("Credential=HOSKEY12345/20260101/fsn1/s3/aws4_request"));

        let get_head = cfg
            .build_signed_http_head("GET", "/alakir-os/neon/layer-1", b"", 1_767_225_600)
            .expect("sign get");
        let get_str = core::str::from_utf8(&get_head).unwrap();
        assert!(get_str.starts_with("GET /alakir-prod-1/alakir-os/neon/layer-1 HTTP/1.1\r\n"));
        assert!(!get_str.contains("Content-Length:"));
        assert!(
            cfg.build_signed_http_head("GET", "/alakir-os/neon/layer-1", b"bad", 1_767_225_600)
                .is_none()
        );
    }

    #[test]
    fn legacy_ip_port_and_fail_closed_rejections() {
        // Legacy QEMU mock format works ONLY under `allow_nonstandard_port = true` (`test-hooks`).
        let leg = parse_s3_config_body(b"10.0.2.2:54321", true, |_| true).unwrap();
        assert_eq!(leg.host, LEGACY_S3_HOST_SNI);
        assert_eq!(leg.port, 54321);
        assert_eq!(leg.static_ip, Some([10, 0, 2, 2]));
        assert!(!leg.use_webpki);
        assert_eq!(leg.host_header(), "s3.alakir.internal");
        assert_eq!(
            leg.wire_path("/alakir-os/apps/demo/1-aa.bundle").as_deref(),
            Some("/alakir-os/apps/demo/1-aa.bundle")
        );

        // Production (`allow_nonstandard_port = false`) rejects legacy ip:port even on public IPs!
        assert_eq!(
            parse_s3_config_body(b"10.0.2.2:54321", false, allow_public_only).err(),
            Some(S3CfgError::Malformed)
        );
        assert_eq!(
            parse_s3_config_body(b"1.1.1.1:443", false, allow_public_only).err(),
            Some(S3CfgError::Malformed)
        );
        // Rejects `.alakir`, all-digit TLDs (`127.1`, `s3.123`), >128B hostnames, and `/` or `,` in access_key!
        assert_eq!(
            parse_s3_config_body(
                b"endpoint=s3.alakir\nbucket=alakir-prod\nregion=fsn1\naccess_key=AKIA1234\nsecret_key=secret123456\n",
                false,
                allow_public_only
            )
            .err(),
            Some(S3CfgError::InvalidEndpoint)
        );
        assert_eq!(
            parse_s3_config_body(
                b"endpoint=127.1\nbucket=alakir-prod\nregion=fsn1\naccess_key=AKIA1234\nsecret_key=secret123456\n",
                false,
                allow_public_only
            )
            .err(),
            Some(S3CfgError::InvalidEndpoint)
        );
        let long_host = format!(
            "endpoint={}.example.com\nbucket=alakir-prod\nregion=fsn1\naccess_key=AKIA1234\nsecret_key=secret123456\n",
            "a".repeat(60) + "." + &"b".repeat(60)
        );
        assert_eq!(
            parse_s3_config_body(long_host.as_bytes(), false, allow_public_only).err(),
            Some(S3CfgError::InvalidEndpoint)
        );
        assert_eq!(
            parse_s3_config_body(
                b"endpoint=fsn1.your-objectstorage.com\nbucket=alakir-prod\nregion=fsn1\naccess_key=AKIA/1234\nsecret_key=secret123456\n",
                false,
                allow_public_only
            )
            .err(),
            Some(S3CfgError::InvalidCredentials)
        );
        assert_eq!(
            parse_s3_config_body(
                b"endpoint=fsn1.your-objectstorage.com\nport=8443\nbucket=alakir-prod\nregion=fsn1\naccess_key=AKIA1234\nsecret_key=secret123456\n",
                false,
                allow_public_only
            )
            .err(),
            Some(S3CfgError::InvalidPort)
        );
        assert_eq!(
            parse_s3_config_body(
                b"endpoint=s3.alakir.internal\nbucket=alakir-prod\nregion=fsn1\naccess_key=AKIA1234\nsecret_key=secret123456\n",
                false,
                allow_public_only
            )
            .err(),
            Some(S3CfgError::InvalidEndpoint)
        );
        assert_eq!(
            parse_s3_config_body(
                b"endpoint=1.2.3.4\nbucket=alakir-prod\nregion=fsn1\naccess_key=AKIA1234\nsecret_key=secret123456\n",
                false,
                allow_public_only
            )
            .err(),
            Some(S3CfgError::InvalidEndpoint)
        );
        assert_eq!(
            parse_s3_config_body(
                b"endpoint=fsn1.your-objectstorage.com\nip=169.254.169.254\nbucket=alakir-prod\nregion=fsn1\naccess_key=AKIA1234\nsecret_key=secret123456\n",
                false,
                allow_public_only
            )
            .err(),
            Some(S3CfgError::InvalidIp)
        );
        assert_eq!(
            parse_s3_config_body(
                b"endpoint=fsn1.your-objectstorage.com\nbucket=Bad_Bucket\nregion=fsn1\naccess_key=AKIA1234\nsecret_key=secret123456\n",
                false,
                allow_public_only
            )
            .err(),
            Some(S3CfgError::InvalidBucket)
        );
        assert_eq!(
            parse_s3_config_body(
                b"endpoint=fsn1.your-objectstorage.com\nbucket=alakir-prod\nregion=fsn1\naccess_key=AKIA1234\nsecret_key=secret123456\nextra=bad\n",
                false,
                allow_public_only
            )
            .err(),
            Some(S3CfgError::UnknownKey)
        );
    }
}
