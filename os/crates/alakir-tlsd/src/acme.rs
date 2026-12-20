//! DNS `A`-record cache (with SSRF validation), strict HTTP/1.1 + bounded RFC 9112 chunked
//! response parser (shared by `ClientUserEgress` and `ClientAcme`), depth- & string-aware JSON
//! scanner, and RFC 8555 ACME HTTP-01 automatic certificate issuance state machine for `alakir-tlsd`.
//!
//! Security properties:
//! - Every DNS result IPv4 MUST pass `is_allowed_egress_ipv4` BEFORE entering `DnsCache` or
//!   opening any TCP connection (anti-DNS-rebinding / anti-SSRF).
//! - ACME directory/order/challenge/finalize/certificate URLs MUST be `https://`, strictly RFC 3986
//!   (zero `"`, `\`, `<`, `>`, `{`, `}`, CTL, space), and pinned to the exact `(host, port)` origin
//!   of `directory_url` (preventing cross-origin JWS/SSRF pivoting).
//! - Nonces are single-use (`.take()` on send) with RFC 8555 §6.5 `badNonce` automatic retry.
//! - Temporary ACME HTTP-01 tokens are installed into `alakir-ingressd` ONLY for the duration of
//!   the issuance job and are ALWAYS deleted (with deferred retry on queue saturation).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use alakir_os_abi::{
    find_http_header_end, is_valid_acme_key_auth, is_valid_acme_token, is_valid_hostname,
};
use alakir_tls_crypto::{AcmeP256Key, base64url_encode};
use zeroize::{Zeroize, Zeroizing};

use crate::caps::{ALLOW_QEMU_SLIRP_GATEWAY, is_allowed_egress_ipv4};
use crate::session::{MAX_ACME_RESP_BYTES, MAX_EGRESS_HDR_BYTES};

pub(crate) const DEFAULT_ACME_DIRECTORY_URL: &str =
    "https://acme-v02.api.letsencrypt.org/directory";
pub(crate) const MAX_DNS_CACHE_ENTRIES: usize = 32;
pub(crate) const MAX_PENDING_DNS_WAITS: usize = 4;
/// Total coalesced waiters allowed across up to `MAX_PENDING_DNS_WAITS` distinct in-flight DNS queries.
pub(crate) const MAX_PENDING_DNS_WAITERS: usize = 8;
pub(crate) const DNS_WAIT_TIMEOUT_MS: u64 = 3_000;
pub(crate) const ACME_JOB_TIMEOUT_MS: u64 = 45_000;
const ACME_MAX_POLLS: u8 = 24;
const ACME_MAX_BAD_NONCE_RETRIES: u8 = 3;
const MAX_CHUNKED_CHUNKS: usize = 2048;

// ---------- Bounded DNS Cache (SSRF-filtered) ----------

#[derive(Default)]
pub(crate) struct DnsCache {
    entries: BTreeMap<String, ([u8; 4], u64)>,
}

impl DnsCache {
    pub(crate) fn get(&mut self, host: &str, now_ms: u64) -> Option<[u8; 4]> {
        let key = host.to_ascii_lowercase();
        if let Some(&(ip, exp)) = self.entries.get(&key) {
            if now_ms < exp {
                return Some(ip);
            }
            self.entries.remove(&key);
        }
        None
    }

    pub(crate) fn insert(&mut self, host: &str, ip: [u8; 4], ttl_secs: u32, now_ms: u64) {
        if !is_allowed_egress_ipv4(ip, ALLOW_QEMU_SLIRP_GATEWAY) {
            return;
        }
        let key = host.to_ascii_lowercase();
        let exp = now_ms.saturating_add(u64::from(ttl_secs.clamp(10, 3600)) * 1000);
        if !self.entries.contains_key(&key) && self.entries.len() >= MAX_DNS_CACHE_ENTRIES {
            let victim = self
                .entries
                .iter()
                .min_by_key(|(_, (_, e))| *e)
                .map(|(k, _)| k.clone());
            if let Some(v) = victim {
                self.entries.remove(&v);
            }
        }
        self.entries.insert(key, (ip, exp));
    }

    pub(crate) fn remove(&mut self, host: &str) {
        let key = host.to_ascii_lowercase();
        self.entries.remove(&key);
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }

    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Validate a manually-configured upstream DNS server IPv4 + port.
/// Rejects unspecified (`0/8`), loopback (`127/8`), multicast/broadcast (`>= 224`), and link-local
/// except AWS VPC DNS (`169.254.169.253:53`). In production builds (`!ALLOW_QEMU_SLIRP_GATEWAY`),
/// restricts to standard DNS port `53` to prevent arbitrary internal UDP emission via `/admin/dns`.
pub(crate) fn is_valid_dns_server_ipv4(ip: [u8; 4], port: u16) -> bool {
    if port == 0 || (!ALLOW_QEMU_SLIRP_GATEWAY && port != 53) {
        return false;
    }
    let [a, b, _, _] = ip;
    if a == 0 || a == 127 || a >= 224 {
        return false;
    }
    if a == 169 && b == 254 && ip != [169, 254, 169, 253] {
        return false;
    }
    true
}

pub(crate) enum PendingDnsKind {
    UserEgress {
        worker_idx: usize,
        cap_req_id: u64,
        max_resp_bytes: usize,
        timeout_ms: u32,
        is_head: bool,
        http_head: Zeroizing<Vec<u8>>,
        body: Vec<u8>,
    },
    Acme {
        job_gen: u64,
        port: u16,
        is_head: bool,
        http_req: Vec<u8>,
    },
    S3Egress {
        s3_gen: u64,
        host_io_id: u64,
        port: u16,
        use_webpki: bool,
        http_req: Zeroizing<Vec<u8>>,
    },
    S3Bundle {
        s3_gen: u64,
        cid: u64,
        op: crate::session::S3BundleOp,
        port: u16,
        use_webpki: bool,
        http_head: Zeroizing<Vec<u8>>,
        body_stream: Option<Vec<u8>>,
    },
}

pub(crate) struct PendingDnsWait {
    pub(crate) query_id: u64,
    pub(crate) dns_epoch: u64,
    pub(crate) host: String,
    pub(crate) started_ms: u64,
    pub(crate) kind: PendingDnsKind,
}

impl PendingDnsWait {
    pub(crate) fn zeroize_secrets(&mut self) {
        match &mut self.kind {
            PendingDnsKind::UserEgress {
                http_head, body, ..
            } => {
                http_head.zeroize();
                body.zeroize();
            }
            PendingDnsKind::S3Egress { http_req, .. } => {
                http_req.zeroize();
            }
            PendingDnsKind::S3Bundle { http_head, .. } => {
                http_head.zeroize();
            }
            PendingDnsKind::Acme { .. } => {}
        }
    }
}

// ---------- Strict RFC 3986 HTTPS URL & HTTP/1.1 + Bounded Chunked Response Parser ----------

/// Parse `https://<host>[:<port>]<path>` strictly per RFC 3986.
/// Rejects non-HTTPS, invalid hostnames, fragments, control/whitespace bytes, and JSON-injectable
/// delimiters (`"`, `\`, `<`, `>`, `{`, `}`, `|`, `^`, `` ` ``).
pub(crate) fn parse_https_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("https://")?;
    if rest.is_empty()
        || rest.len() > 512
        || rest.bytes().any(|b| {
            !(0x21..=0x7E).contains(&b)
                || matches!(
                    b,
                    b'"' | b'\\' | b'<' | b'>' | b'{' | b'}' | b'|' | b'^' | b'`' | b'#'
                )
        })
    {
        return None;
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.contains('@') || authority.is_empty() {
        return None;
    }
    let (host_raw, port) = match authority.rsplit_once(':') {
        Some((h, p_str)) => {
            if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let p: u16 = p_str.parse().ok()?;
            if p == 0 {
                return None;
            }
            (h, p)
        }
        None => (authority, 443u16),
    };
    let host_lower = host_raw.to_ascii_lowercase();
    if !is_valid_hostname(host_lower.as_bytes()) {
        return None;
    }
    Some((host_lower, port, String::from(path)))
}

pub(crate) struct AcmeHttpResponse {
    pub(crate) status: u16,
    pub(crate) replay_nonce: Option<String>,
    pub(crate) location: Option<String>,
    pub(crate) retry_after_secs: Option<u64>,
    pub(crate) body: Vec<u8>,
}

fn is_valid_acme_nonce(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn trim_ascii_ows(mut b: &[u8]) -> &[u8] {
    while let Some(&first) = b.first() {
        if first == b' ' || first == b'\t' {
            b = &b[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = b.last() {
        if last == b' ' || last == b'\t' {
            b = &b[..b.len() - 1];
        } else {
            break;
        }
    }
    b
}

fn parse_strict_digits_usize(b: &[u8]) -> Option<usize> {
    if b.is_empty() || b.len() > 10 || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut acc = 0usize;
    for &c in b {
        acc = acc.checked_mul(10)?.checked_add(usize::from(c - b'0'))?;
    }
    Some(acc)
}

/// Strictly decode an RFC 9112 `Transfer-Encoding: chunked` body (up to `MAX_CHUNKED_CHUNKS` and
/// `max_body` bytes). Rejects smuggling/trailing bytes after the terminating CRLF.
fn try_decode_chunked_body(raw: &[u8], max_body: usize) -> Result<Option<Vec<u8>>, ()> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    for _ in 0..MAX_CHUNKED_CHUNKS {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let size_line = &raw[pos..pos + rel_crlf];
        if size_line.contains(&b'\r') || size_line.contains(&b'\n') {
            return Err(());
        }
        let hex_part = match size_line.iter().position(|&b| b == b';') {
            Some(semi) => &size_line[..semi],
            None => size_line,
        };
        let hex_trim = trim_ascii_ows(hex_part);
        if hex_trim.is_empty() || hex_trim.len() > 8 {
            return Err(());
        }
        let mut chunk_len = 0usize;
        for &b in hex_trim {
            let d = match b {
                b'0'..=b'9' => (b - b'0') as usize,
                b'a'..=b'f' => (b - b'a' + 10) as usize,
                b'A'..=b'F' => (b - b'A' + 10) as usize,
                _ => return Err(()),
            };
            chunk_len = chunk_len
                .checked_mul(16)
                .and_then(|v| v.checked_add(d))
                .ok_or(())?;
        }
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            let rem = &raw[pos..];
            if rem.len() < 2 {
                return Ok(None);
            }
            if rem.starts_with(b"\r\n") {
                if rem.len() > 2 {
                    return Err(()); // Reject trailing smuggled bytes after chunk terminator!
                }
                return Ok(Some(out));
            }
            // Trailers present: must end in `\r\n\r\n` with zero trailing bytes.
            if let Some(te) = rem.windows(4).position(|w| w == b"\r\n\r\n") {
                if te + 4 != rem.len() {
                    return Err(());
                }
                return Ok(Some(out));
            }
            if rem.len() > 1024 {
                return Err(());
            }
            return Ok(None);
        }
        if out.len().saturating_add(chunk_len) > max_body {
            return Err(());
        }
        let end = pos.checked_add(chunk_len).ok_or(())?;
        if end + 2 > raw.len() {
            return Ok(None);
        }
        if &raw[end..end + 2] != b"\r\n" {
            return Err(());
        }
        if out.try_reserve(chunk_len).is_err() {
            return Err(());
        }
        out.extend_from_slice(&raw[pos..end]);
        pos = end + 2;
    }
    Err(())
}

/// Strictly parse an HTTP/1.1 response (shared by `ClientUserEgress` and `ClientAcme`):
/// - Enforces `<= MAX_EGRESS_HDR_BYTES` (8 KiB) header cap and strict `\r\n` line framing
/// - Skips valid `100`/`102`/`103` interim responses (rejecting `101` and framing headers in `1xx`)
/// - Enforces strict `1*DIGIT` `Content-Length`, rejects `Content-Length` + `Transfer-Encoding`
///   smuggling, duplicate framing/`Replay-Nonce`/`Location` headers, and trailing bytes
/// - Supports bounded RFC 9112 `Transfer-Encoding: chunked` (`<= max_body`, `<= 2048` chunks)
pub(crate) fn try_parse_http_response_strict(
    mut buf: &[u8],
    eof: bool,
    is_head: bool,
    max_body: usize,
) -> Result<Option<AcmeHttpResponse>, ()> {
    // Skip at most 4 valid 1xx interim responses (100/102/103 only; reject 101!).
    for _ in 0..4 {
        let Some(hdr_end) = find_http_header_end(buf) else {
            return if buf.len() > MAX_EGRESS_HDR_BYTES || eof {
                Err(())
            } else {
                Ok(None)
            };
        };
        if hdr_end > MAX_EGRESS_HDR_BYTES {
            return Err(());
        }
        let head = &buf[..hdr_end - 4];
        let first_end = head
            .windows(2)
            .position(|w| w == b"\r\n")
            .unwrap_or(head.len());
        let status_line = &head[..first_end];
        if status_line.contains(&b'\r')
            || status_line.contains(&b'\n')
            || status_line.len() < 12
            || !status_line.starts_with(b"HTTP/1.")
            || !(status_line[7] == b'0' || status_line[7] == b'1')
            || status_line[8] != b' '
        {
            return Err(());
        }
        let (d0, d1, d2) = (status_line[9], status_line[10], status_line[11]);
        if !d0.is_ascii_digit() || !d1.is_ascii_digit() || !d2.is_ascii_digit() {
            return Err(());
        }
        let status = u16::from(d0 - b'0') * 100 + u16::from(d1 - b'0') * 10 + u16::from(d2 - b'0');
        if status == 101 || !(100..=599).contains(&status) {
            return Err(());
        }
        if (100..=199).contains(&status) {
            // Validate 1xx headers contain no framing headers or control bytes.
            let mut line_pos = if first_end < head.len() {
                first_end + 2
            } else {
                head.len()
            };
            while line_pos < head.len() {
                let rel = head[line_pos..]
                    .windows(2)
                    .position(|w| w == b"\r\n")
                    .unwrap_or(head.len() - line_pos);
                let line = &head[line_pos..line_pos + rel];
                if line.contains(&b'\r') || line.contains(&b'\n') {
                    return Err(());
                }
                let colon = line.iter().position(|&b| b == b':').ok_or(())?;
                let name = &line[..colon];
                if name.eq_ignore_ascii_case(b"content-length")
                    || name.eq_ignore_ascii_case(b"transfer-encoding")
                {
                    return Err(());
                }
                line_pos += rel + 2;
            }
            buf = &buf[hdr_end..];
            continue;
        }

        let mut content_len: Option<usize> = None;
        let mut chunked = false;
        let mut replay_nonce: Option<String> = None;
        let mut location: Option<String> = None;
        let mut retry_after_secs: Option<u64> = None;

        let mut line_pos = if first_end < head.len() {
            first_end + 2
        } else {
            head.len()
        };
        while line_pos < head.len() {
            let rel = head[line_pos..]
                .windows(2)
                .position(|w| w == b"\r\n")
                .unwrap_or(head.len() - line_pos);
            let line = &head[line_pos..line_pos + rel];
            line_pos = line_pos.saturating_add(rel).saturating_add(2);
            if line.is_empty() || line.contains(&b'\r') || line.contains(&b'\n') {
                return Err(());
            }
            if line.iter().any(|&b| b < 0x20 && b != b'\t' || b == 0x7F) {
                return Err(());
            }
            let colon = line.iter().position(|&b| b == b':').ok_or(())?;
            let name = &line[..colon];
            let val = trim_ascii_ows(&line[colon + 1..]);
            if name.eq_ignore_ascii_case(b"content-length") {
                let cl = parse_strict_digits_usize(val).ok_or(())?;
                if content_len.is_some() {
                    return Err(());
                }
                if !is_head && cl > max_body {
                    return Err(());
                }
                content_len = Some(cl);
            } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
                if chunked {
                    return Err(());
                }
                let s = core::str::from_utf8(val).map_err(|_| ())?;
                if s.eq_ignore_ascii_case("chunked") {
                    chunked = true;
                } else {
                    return Err(());
                }
            } else if name.eq_ignore_ascii_case(b"replay-nonce") {
                if replay_nonce.is_some() {
                    return Err(());
                }
                let s = core::str::from_utf8(val).map_err(|_| ())?;
                if !is_valid_acme_nonce(s) {
                    return Err(());
                }
                replay_nonce = Some(String::from(s));
            } else if name.eq_ignore_ascii_case(b"location") {
                if location.is_some() {
                    return Err(());
                }
                let s = core::str::from_utf8(val).map_err(|_| ())?;
                if parse_https_url(s).is_some() {
                    location = Some(String::from(s));
                }
            } else if name.eq_ignore_ascii_case(b"retry-after")
                && let Some(secs) = parse_strict_digits_usize(val)
            {
                retry_after_secs = Some((secs as u64).clamp(1, 10));
            }
        }

        if chunked && content_len.is_some() {
            return Err(()); // RFC 9112 §6.3 request/response smuggling guard!
        }

        let body_raw = &buf[hdr_end..];
        if is_head || matches!(status, 204 | 304) {
            if !body_raw.is_empty() {
                return Err(());
            }
            return Ok(Some(AcmeHttpResponse {
                status,
                replay_nonce,
                location,
                retry_after_secs,
                body: Vec::new(),
            }));
        }

        if chunked {
            return match try_decode_chunked_body(body_raw, max_body)? {
                Some(body) => Ok(Some(AcmeHttpResponse {
                    status,
                    replay_nonce,
                    location,
                    retry_after_secs,
                    body,
                })),
                None => {
                    if eof {
                        Err(())
                    } else {
                        Ok(None)
                    }
                }
            };
        }

        if let Some(cl) = content_len {
            if body_raw.len() < cl {
                return if eof { Err(()) } else { Ok(None) };
            }
            if body_raw.len() > cl {
                return Err(()); // Reject trailing smuggled bytes!
            }
            let mut body = Vec::new();
            body.try_reserve_exact(cl).map_err(|_| ())?;
            body.extend_from_slice(&body_raw[..cl]);
            return Ok(Some(AcmeHttpResponse {
                status,
                replay_nonce,
                location,
                retry_after_secs,
                body,
            }));
        }

        if eof {
            if body_raw.len() > max_body {
                return Err(());
            }
            let mut body = Vec::new();
            body.try_reserve_exact(body_raw.len()).map_err(|_| ())?;
            body.extend_from_slice(body_raw);
            return Ok(Some(AcmeHttpResponse {
                status,
                replay_nonce,
                location,
                retry_after_secs,
                body,
            }));
        }
        return Ok(None);
    }
    Err(())
}

pub(crate) fn try_parse_acme_http_response(
    buf: &[u8],
    eof: bool,
    is_head: bool,
) -> Result<Option<AcmeHttpResponse>, ()> {
    try_parse_http_response_strict(buf, eof, is_head, MAX_ACME_RESP_BYTES)
}

// ---------- Structural Depth- & String-Aware JSON Scanner (handles `\uXXXX`, UTF-8, nested `{}`) ----------

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn parse_hex4(b: &[u8]) -> Option<u16> {
    if b.len() < 4 {
        return None;
    }
    let mut v = 0u16;
    for &c in &b[..4] {
        let d = match c {
            b'0'..=b'9' => (c - b'0') as u16,
            b'a'..=b'f' => (c - b'a' + 10) as u16,
            b'A'..=b'F' => (c - b'A' + 10) as u16,
            _ => return None,
        };
        v = (v << 4) | d;
    }
    Some(v)
}

/// Decode a JSON string literal starting at `start_quote` (preserving valid UTF-8 and decoding
/// `\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`, and `\uXXXX` including Go's `\u0026`).
fn parse_json_string(s: &str, start_quote: usize) -> Option<(String, usize)> {
    let b = s.as_bytes();
    if *b.get(start_quote)? != b'"' {
        return None;
    }
    let mut out = String::new();
    let mut i = start_quote + 1;
    while i < b.len() {
        let byte = b[i];
        if byte == b'"' {
            return Some((out, i + 1));
        }
        if byte == b'\\' {
            i += 1;
            let esc = *b.get(i)?;
            match esc {
                b'"' | b'\\' | b'/' => {
                    out.push(esc as char);
                    i += 1;
                }
                b'b' => {
                    out.push('\u{0008}');
                    i += 1;
                }
                b'f' => {
                    out.push('\u{000C}');
                    i += 1;
                }
                b'n' => {
                    out.push('\n');
                    i += 1;
                }
                b'r' => {
                    out.push('\r');
                    i += 1;
                }
                b't' => {
                    out.push('\t');
                    i += 1;
                }
                b'u' => {
                    let cp = parse_hex4(b.get(i + 1..i + 5)?)?;
                    i += 5;
                    if (0xD800..=0xDBFF).contains(&cp) {
                        // UTF-16 surrogate pair
                        if b.get(i..i + 2) != Some(b"\\u") {
                            return None;
                        }
                        let lo = parse_hex4(b.get(i + 2..i + 6)?)?;
                        if !(0xDC00..=0xDFFF).contains(&lo) {
                            return None;
                        }
                        i += 6;
                        let combined =
                            0x10000 + (((u32::from(cp) - 0xD800) << 10) | (u32::from(lo) - 0xDC00));
                        out.push(char::from_u32(combined)?);
                    } else {
                        out.push(char::from_u32(u32::from(cp))?);
                    }
                }
                _ => return None,
            }
        } else if byte < 0x20 {
            return None;
        } else {
            // Preserve valid multi-byte UTF-8 char slices!
            let ch = s[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    None
}

/// Skip one complete JSON value starting at `start` (respecting string literals and nested `{}`/`[]`).
fn skip_json_value(s: &str, start: usize, max_depth: usize) -> Option<usize> {
    let b = s.as_bytes();
    let mut i = skip_ws(b, start);
    let first = *b.get(i)?;
    match first {
        b'"' => parse_json_string(s, i).map(|(_, next)| next),
        b'{' | b'[' => {
            if max_depth == 0 {
                return None;
            }
            let mut depth = 0usize;
            while i < b.len() {
                match b[i] {
                    b'"' => {
                        let (_, next) = parse_json_string(s, i)?;
                        i = next;
                        continue;
                    }
                    b'{' | b'[' => {
                        depth += 1;
                        if depth > max_depth {
                            return None;
                        }
                    }
                    b'}' | b']' => {
                        depth = depth.checked_sub(1)?;
                        if depth == 0 {
                            return Some(i + 1);
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            None
        }
        _ => {
            while i < b.len() && !matches!(b[i], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
            {
                i += 1;
            }
            Some(i)
        }
    }
}

/// Find the raw slice of a **top-level** (depth-1) field `key` inside a JSON object `{ ... }`.
fn json_find_top_field<'a>(obj: &'a str, target_key: &str) -> Option<&'a str> {
    let b = obj.as_bytes();
    let mut i = skip_ws(b, 0);
    if *b.get(i)? != b'{' {
        return None;
    }
    i = skip_ws(b, i + 1);
    while i < b.len() {
        if b[i] == b'}' {
            return None;
        }
        let (k, after_k) = parse_json_string(obj, i)?;
        let colon = skip_ws(b, after_k);
        if *b.get(colon)? != b':' {
            return None;
        }
        let val_start = skip_ws(b, colon + 1);
        let val_end = skip_json_value(obj, val_start, 16)?;
        if k == target_key {
            return Some(&obj[val_start..val_end]);
        }
        let next = skip_ws(b, val_end);
        match b.get(next) {
            Some(b',') => i = skip_ws(b, next + 1),
            Some(b'}') => return None,
            _ => return None,
        }
    }
    None
}

fn json_extract_string(obj: &str, key: &str) -> Option<String> {
    let raw = json_find_top_field(obj, key)?;
    parse_json_string(raw, 0).map(|(v, _)| v)
}

fn json_extract_first_array_string(obj: &str, key: &str) -> Option<String> {
    let raw = json_find_top_field(obj, key)?;
    let b = raw.as_bytes();
    if *b.first()? != b'[' {
        return None;
    }
    let first = skip_ws(b, 1);
    parse_json_string(raw, first).map(|(v, _)| v)
}

fn json_extract_http01_challenge(authz_obj: &str) -> Option<(String, String)> {
    let arr = json_find_top_field(authz_obj, "challenges")?;
    let b = arr.as_bytes();
    if *b.first()? != b'[' {
        return None;
    }
    let mut i = skip_ws(b, 1);
    for _ in 0..16 {
        if *b.get(i)? == b']' {
            return None;
        }
        let elem_end = skip_json_value(arr, i, 16)?;
        let elem = &arr[i..elem_end];
        if json_extract_string(elem, "type").as_deref() == Some("http-01") {
            let url = json_extract_string(elem, "url")?;
            let tok = json_extract_string(elem, "token")?;
            return Some((url, tok));
        }
        let next = skip_ws(b, elem_end);
        match b.get(next) {
            Some(b',') => i = skip_ws(b, next + 1),
            Some(b']') => return None,
            _ => return None,
        }
    }
    None
}

fn sanitize_acme_label(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes().take(32) {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_') {
            out.push(b as char);
        }
    }
    if out.is_empty() {
        out.push_str("unknown");
    }
    out
}

// ---------- RFC 8555 ACME HTTP-01 Job State Machine ----------

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AcmePhase {
    FetchDirectory,
    FetchNonce,
    NewAccount,
    NewOrder,
    FetchAuthz,
    TriggerChallenge,
    PollOrder,
    FinalizeOrder,
    PollCert,
    DownloadCert,
}

pub(crate) struct AcmeHttpReqSpec {
    pub(crate) url: String,
    pub(crate) is_head: bool,
    pub(crate) raw_http: Vec<u8>,
}

pub(crate) enum AcmeStepOutcome {
    Continue,
    InstallChallenge { token: String, key_auth: String },
    InstallCert { host: String, cert_chain_pem: Vec<u8> },
    Failed(String),
}

pub(crate) struct AcmeJob {
    pub(crate) job_gen: u64,
    pub(crate) host: String,
    pub(crate) directory_url: String,
    pub(crate) origin_host: String,
    pub(crate) origin_port: u16,
    pub(crate) acct_key: AcmeP256Key,
    pub(crate) leaf_key: AcmeP256Key,
    pub(crate) kid: Option<String>,
    pub(crate) nonce: Option<String>,
    pub(crate) resume_after_nonce: AcmePhase,
    pub(crate) bad_nonce_retries: u8,
    pub(crate) new_nonce_url: String,
    pub(crate) new_account_url: String,
    pub(crate) new_order_url: String,
    pub(crate) order_url: String,
    pub(crate) finalize_url: String,
    pub(crate) authz_url: String,
    pub(crate) chall_url: String,
    pub(crate) chall_token: Option<String>,
    pub(crate) cert_url: String,
    pub(crate) phase: AcmePhase,
    pub(crate) active_cid: Option<u64>,
    pub(crate) awaiting_dns: bool,
    pub(crate) wait_until_ms: u64,
    pub(crate) poll_count: u8,
    pub(crate) started_ms: u64,
    pub(crate) token_installed: bool,
}

impl AcmeJob {
    pub(crate) fn new(
        job_gen: u64,
        host: String,
        directory_url: String,
        cached_acct: Option<(AcmeP256Key, Option<String>)>,
        now_ms: u64,
    ) -> Result<Self, &'static str> {
        let (origin_host, origin_port, _) =
            parse_https_url(&directory_url).ok_or("invalid acme directory url")?;
        if !ALLOW_QEMU_SLIRP_GATEWAY && origin_port != 443 {
            return Err("acme directory must use port 443");
        }
        let (acct_key, kid) = match cached_acct {
            Some((k, existing_kid)) => (k, existing_kid),
            None => (AcmeP256Key::generate()?, None),
        };
        let leaf_key = AcmeP256Key::generate()?;
        Ok(Self {
            job_gen,
            host,
            directory_url,
            origin_host,
            origin_port,
            acct_key,
            leaf_key,
            kid,
            nonce: None,
            resume_after_nonce: AcmePhase::NewAccount,
            bad_nonce_retries: 0,
            new_nonce_url: String::new(),
            new_account_url: String::new(),
            new_order_url: String::new(),
            order_url: String::new(),
            finalize_url: String::new(),
            authz_url: String::new(),
            chall_url: String::new(),
            chall_token: None,
            cert_url: String::new(),
            phase: AcmePhase::FetchDirectory,
            active_cid: None,
            awaiting_dns: false,
            wait_until_ms: now_ms,
            poll_count: 0,
            started_ms: now_ms,
            token_installed: false,
        })
    }

    fn is_same_origin_url(&self, url: &str) -> bool {
        parse_https_url(url)
            .is_some_and(|(h, p, _)| h == self.origin_host && p == self.origin_port)
    }

    /// Build the next RFC 8555 HTTP request, consuming `self.nonce` (single-use per RFC 8555 §6.5).
    /// If a JWS POST needs a nonce and `self.nonce` is empty, automatically switches to `FetchNonce`
    /// and remembers the current phase to resume!
    pub(crate) fn build_next_request(&mut self) -> Result<AcmeHttpReqSpec, &'static str> {
        let needs_nonce = !matches!(self.phase, AcmePhase::FetchDirectory | AcmePhase::FetchNonce);
        if needs_nonce && self.nonce.is_none() {
            if self.new_nonce_url.is_empty() {
                return Err("missing newNonce url");
            }
            self.resume_after_nonce = self.phase;
            self.phase = AcmePhase::FetchNonce;
        }
        let (method, url, body_opt, is_head, accept_pem) = match self.phase {
            AcmePhase::FetchDirectory => ("GET", self.directory_url.as_str(), None, false, false),
            AcmePhase::FetchNonce => ("HEAD", self.new_nonce_url.as_str(), None, true, false),
            AcmePhase::NewAccount => {
                let nonce = self.nonce.take().ok_or("missing nonce")?;
                let jws = self.acct_key.sign_jws_es256(
                    &self.new_account_url,
                    &nonce,
                    None,
                    b"{\"termsOfServiceAgreed\":true}",
                )?;
                ("POST", self.new_account_url.as_str(), Some(jws), false, false)
            }
            AcmePhase::NewOrder => {
                let nonce = self.nonce.take().ok_or("missing nonce")?;
                let kid = self.kid.as_deref().ok_or("missing kid")?;
                let payload = format!(
                    "{{\"identifiers\":[{{\"type\":\"dns\",\"value\":\"{}\"}}]}}",
                    self.host
                );
                let jws = self.acct_key.sign_jws_es256(
                    &self.new_order_url,
                    &nonce,
                    Some(kid),
                    payload.as_bytes(),
                )?;
                ("POST", self.new_order_url.as_str(), Some(jws), false, false)
            }
            AcmePhase::FetchAuthz => {
                let nonce = self.nonce.take().ok_or("missing nonce")?;
                let kid = self.kid.as_deref().ok_or("missing kid")?;
                let jws = self
                    .acct_key
                    .sign_jws_es256(&self.authz_url, &nonce, Some(kid), b"")?;
                ("POST", self.authz_url.as_str(), Some(jws), false, false)
            }
            AcmePhase::TriggerChallenge => {
                let nonce = self.nonce.take().ok_or("missing nonce")?;
                let kid = self.kid.as_deref().ok_or("missing kid")?;
                let jws = self
                    .acct_key
                    .sign_jws_es256(&self.chall_url, &nonce, Some(kid), b"{}")?;
                ("POST", self.chall_url.as_str(), Some(jws), false, false)
            }
            AcmePhase::PollOrder | AcmePhase::PollCert => {
                let nonce = self.nonce.take().ok_or("missing nonce")?;
                let kid = self.kid.as_deref().ok_or("missing kid")?;
                let jws = self
                    .acct_key
                    .sign_jws_es256(&self.order_url, &nonce, Some(kid), b"")?;
                ("POST", self.order_url.as_str(), Some(jws), false, false)
            }
            AcmePhase::FinalizeOrder => {
                let nonce = self.nonce.take().ok_or("missing nonce")?;
                let kid = self.kid.as_deref().ok_or("missing kid")?;
                let csr_der = self.leaf_key.build_csr_der(&self.host)?;
                let csr_b64 = base64url_encode(&csr_der);
                let payload = format!("{{\"csr\":\"{csr_b64}\"}}");
                let jws = self.acct_key.sign_jws_es256(
                    &self.finalize_url,
                    &nonce,
                    Some(kid),
                    payload.as_bytes(),
                )?;
                ("POST", self.finalize_url.as_str(), Some(jws), false, false)
            }
            AcmePhase::DownloadCert => {
                let nonce = self.nonce.take().ok_or("missing nonce")?;
                let kid = self.kid.as_deref().ok_or("missing kid")?;
                let jws = self
                    .acct_key
                    .sign_jws_es256(&self.cert_url, &nonce, Some(kid), b"")?;
                ("POST", self.cert_url.as_str(), Some(jws), false, true)
            }
        };

        let (host, port, path) = parse_https_url(url).ok_or("invalid acme url")?;
        let host_hdr = if port == 443 {
            host
        } else {
            format!("{host}:{port}")
        };
        let accept_hdr = if accept_pem {
            "Accept: application/pem-certificate-chain\r\n"
        } else {
            ""
        };
        let raw_http = if let Some(body) = body_opt {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: alakir-os/0.1\r\n{accept_hdr}Content-Type: application/jose+json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()
        } else {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: alakir-os/0.1\r\nConnection: close\r\n\r\n"
            )
            .into_bytes()
        };
        Ok(AcmeHttpReqSpec {
            url: String::from(url),
            is_head,
            raw_http,
        })
    }

    fn next_poll_delay_ms(&self, retry_after_secs: Option<u64>) -> u64 {
        if let Some(secs) = retry_after_secs {
            return secs.clamp(1, 10) * 1000;
        }
        // Capped exponential backoff: 250ms, 500ms, 1000ms, 2000ms...
        let shift = self.poll_count.min(3);
        (250u64 << shift).min(2000)
    }

    pub(crate) fn on_response(&mut self, resp: AcmeHttpResponse, now_ms: u64) -> AcmeStepOutcome {
        if let Some(n) = resp.replay_nonce {
            self.nonce = Some(n);
        }
        // RFC 8555 §6.5: retry `400 urn:ietf:params:acme:error:badNonce` up to 3 times!
        if resp.status == 400
            && !matches!(self.phase, AcmePhase::FetchDirectory | AcmePhase::FetchNonce)
            && self.bad_nonce_retries < ACME_MAX_BAD_NONCE_RETRIES
            && let Ok(s) = core::str::from_utf8(&resp.body)
            && json_extract_string(s, "type").as_deref()
                == Some("urn:ietf:params:acme:error:badNonce")
        {
            self.bad_nonce_retries += 1;
            if self.nonce.is_none() {
                self.resume_after_nonce = self.phase;
                self.phase = AcmePhase::FetchNonce;
            }
            return AcmeStepOutcome::Continue;
        }

        match self.phase {
            AcmePhase::FetchDirectory => {
                if resp.status != 200 {
                    return AcmeStepOutcome::Failed(format!("directory status {}", resp.status));
                }
                let Ok(s) = core::str::from_utf8(&resp.body) else {
                    return AcmeStepOutcome::Failed(String::from("non-utf8 directory"));
                };
                let (Some(nn), Some(na), Some(no)) = (
                    json_extract_string(s, "newNonce"),
                    json_extract_string(s, "newAccount"),
                    json_extract_string(s, "newOrder"),
                ) else {
                    return AcmeStepOutcome::Failed(String::from("incomplete acme directory"));
                };
                if !self.is_same_origin_url(&nn)
                    || !self.is_same_origin_url(&na)
                    || !self.is_same_origin_url(&no)
                {
                    return AcmeStepOutcome::Failed(String::from("cross-origin directory url"));
                }
                self.new_nonce_url = nn;
                self.new_account_url = na;
                self.new_order_url = no;
                self.resume_after_nonce = if self.kid.is_some() {
                    AcmePhase::NewOrder
                } else {
                    AcmePhase::NewAccount
                };
                self.phase = AcmePhase::FetchNonce;
                AcmeStepOutcome::Continue
            }
            AcmePhase::FetchNonce => {
                if !matches!(resp.status, 200 | 204) || self.nonce.is_none() {
                    return AcmeStepOutcome::Failed(format!("newNonce failed ({})", resp.status));
                }
                self.phase = self.resume_after_nonce;
                AcmeStepOutcome::Continue
            }
            AcmePhase::NewAccount => {
                if !matches!(resp.status, 200 | 201) {
                    return AcmeStepOutcome::Failed(format!("newAccount failed ({})", resp.status));
                }
                let Some(loc) = resp.location else {
                    return AcmeStepOutcome::Failed(String::from("newAccount missing Location"));
                };
                if !self.is_same_origin_url(&loc) {
                    return AcmeStepOutcome::Failed(String::from("cross-origin account url"));
                }
                self.kid = Some(loc);
                self.phase = AcmePhase::NewOrder;
                AcmeStepOutcome::Continue
            }
            AcmePhase::NewOrder => {
                if !matches!(resp.status, 200 | 201) {
                    return AcmeStepOutcome::Failed(format!("newOrder failed ({})", resp.status));
                }
                let Ok(s) = core::str::from_utf8(&resp.body) else {
                    return AcmeStepOutcome::Failed(String::from("non-utf8 order"));
                };
                let Some(order_url) = resp.location else {
                    return AcmeStepOutcome::Failed(String::from("newOrder missing Location"));
                };
                let Some(finalize) = json_extract_string(s, "finalize") else {
                    return AcmeStepOutcome::Failed(String::from("order missing finalize"));
                };
                if !self.is_same_origin_url(&order_url) || !self.is_same_origin_url(&finalize) {
                    return AcmeStepOutcome::Failed(String::from("cross-origin order url"));
                }
                self.order_url = order_url;
                self.finalize_url = finalize;
                if json_extract_string(s, "status").as_deref() == Some("ready") {
                    self.phase = AcmePhase::FinalizeOrder;
                    return AcmeStepOutcome::Continue;
                }
                let Some(authz) = json_extract_first_array_string(s, "authorizations") else {
                    return AcmeStepOutcome::Failed(String::from("order missing authorization"));
                };
                if !self.is_same_origin_url(&authz) {
                    return AcmeStepOutcome::Failed(String::from("cross-origin authz url"));
                }
                self.authz_url = authz;
                self.phase = AcmePhase::FetchAuthz;
                AcmeStepOutcome::Continue
            }
            AcmePhase::FetchAuthz => {
                if resp.status != 200 {
                    return AcmeStepOutcome::Failed(format!("authz failed ({})", resp.status));
                }
                let Ok(s) = core::str::from_utf8(&resp.body) else {
                    return AcmeStepOutcome::Failed(String::from("non-utf8 authz"));
                };
                if json_extract_string(s, "status").as_deref() == Some("valid") {
                    self.phase = AcmePhase::FinalizeOrder;
                    return AcmeStepOutcome::Continue;
                }
                let Some((chall_url, token)) = json_extract_http01_challenge(s) else {
                    return AcmeStepOutcome::Failed(String::from("no http-01 challenge"));
                };
                if !self.is_same_origin_url(&chall_url)
                    || !is_valid_acme_token(token.as_bytes())
                {
                    return AcmeStepOutcome::Failed(String::from("invalid http-01 challenge"));
                }
                let key_auth = format!("{token}.{}", self.acct_key.jwk_thumbprint_b64url());
                if !is_valid_acme_key_auth(key_auth.as_bytes()) {
                    return AcmeStepOutcome::Failed(String::from("invalid key auth"));
                }
                self.chall_url = chall_url;
                self.chall_token = Some(token.clone());
                self.phase = AcmePhase::TriggerChallenge;
                AcmeStepOutcome::InstallChallenge { token, key_auth }
            }
            AcmePhase::TriggerChallenge => {
                if !matches!(resp.status, 200 | 202) {
                    return AcmeStepOutcome::Failed(format!("challenge failed ({})", resp.status));
                }
                self.phase = AcmePhase::PollOrder;
                self.poll_count = 0;
                self.wait_until_ms =
                    now_ms.saturating_add(self.next_poll_delay_ms(resp.retry_after_secs));
                AcmeStepOutcome::Continue
            }
            AcmePhase::PollOrder => {
                if resp.status != 200 {
                    return AcmeStepOutcome::Failed(format!("poll order failed ({})", resp.status));
                }
                let Ok(s) = core::str::from_utf8(&resp.body) else {
                    return AcmeStepOutcome::Failed(String::from("non-utf8 poll order"));
                };
                match json_extract_string(s, "status").as_deref() {
                    Some("ready") => {
                        self.phase = AcmePhase::FinalizeOrder;
                        AcmeStepOutcome::Continue
                    }
                    Some("valid") => {
                        if let Some(c) = json_extract_string(s, "certificate")
                            && self.is_same_origin_url(&c)
                        {
                            self.cert_url = c;
                            self.phase = AcmePhase::DownloadCert;
                            AcmeStepOutcome::Continue
                        } else {
                            AcmeStepOutcome::Failed(String::from("valid order missing cert url"))
                        }
                    }
                    Some("pending" | "processing") => {
                        self.poll_count += 1;
                        if self.poll_count >= ACME_MAX_POLLS {
                            return AcmeStepOutcome::Failed(String::from("order poll timeout"));
                        }
                        self.wait_until_ms =
                            now_ms.saturating_add(self.next_poll_delay_ms(resp.retry_after_secs));
                        AcmeStepOutcome::Continue
                    }
                    other => AcmeStepOutcome::Failed(format!(
                        "order invalid ({})",
                        sanitize_acme_label(other.unwrap_or("unknown"))
                    )),
                }
            }
            AcmePhase::FinalizeOrder => {
                if !matches!(resp.status, 200 | 202) {
                    return AcmeStepOutcome::Failed(format!("finalize failed ({})", resp.status));
                }
                let Ok(s) = core::str::from_utf8(&resp.body) else {
                    return AcmeStepOutcome::Failed(String::from("non-utf8 finalize"));
                };
                if json_extract_string(s, "status").as_deref() == Some("valid")
                    && let Some(c) = json_extract_string(s, "certificate")
                    && self.is_same_origin_url(&c)
                {
                    self.cert_url = c;
                    self.phase = AcmePhase::DownloadCert;
                    return AcmeStepOutcome::Continue;
                }
                self.phase = AcmePhase::PollCert;
                self.poll_count = 0;
                self.wait_until_ms =
                    now_ms.saturating_add(self.next_poll_delay_ms(resp.retry_after_secs));
                AcmeStepOutcome::Continue
            }
            AcmePhase::PollCert => {
                if resp.status != 200 {
                    return AcmeStepOutcome::Failed(format!("poll cert failed ({})", resp.status));
                }
                let Ok(s) = core::str::from_utf8(&resp.body) else {
                    return AcmeStepOutcome::Failed(String::from("non-utf8 poll cert"));
                };
                match json_extract_string(s, "status").as_deref() {
                    Some("valid") => {
                        if let Some(c) = json_extract_string(s, "certificate")
                            && self.is_same_origin_url(&c)
                        {
                            self.cert_url = c;
                            self.phase = AcmePhase::DownloadCert;
                            AcmeStepOutcome::Continue
                        } else {
                            AcmeStepOutcome::Failed(String::from("valid order missing cert url"))
                        }
                    }
                    Some("processing" | "ready") => {
                        self.poll_count += 1;
                        if self.poll_count >= ACME_MAX_POLLS {
                            return AcmeStepOutcome::Failed(String::from("cert poll timeout"));
                        }
                        self.wait_until_ms =
                            now_ms.saturating_add(self.next_poll_delay_ms(resp.retry_after_secs));
                        AcmeStepOutcome::Continue
                    }
                    other => AcmeStepOutcome::Failed(format!(
                        "cert invalid ({})",
                        sanitize_acme_label(other.unwrap_or("unknown"))
                    )),
                }
            }
            AcmePhase::DownloadCert => {
                if resp.status != 200 {
                    return AcmeStepOutcome::Failed(format!(
                        "download cert failed ({})",
                        resp.status
                    ));
                }
                AcmeStepOutcome::InstallCert {
                    host: self.host.clone(),
                    cert_chain_pem: resp.body,
                }
            }
        }
    }
}
