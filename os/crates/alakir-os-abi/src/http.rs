//! Shared strict RFC 9112 HTTP/1.x request/response parsers, status validation,
//! response header formatting, and fixed-capacity stack `FmtBuf`.

use core::fmt::{self, Write};

use crate::{
    MAX_EGRESS_BODY_LEN, MAX_HTTP_BODY_LEN, MAX_HTTP_HEADER_BYTES, MAX_HTTP_HEADER_NAME_LEN,
    MAX_HTTP_HEADER_VAL_LEN, MAX_HTTP_HEADERS, MAX_HTTP_REQ_BODY_LEN, MAX_HTTP_RESP_BODY_LEN_V2,
};

/// Locate `\r\n\r\n` terminating an HTTP/1.x header block.
pub fn find_http_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_valid_http_path_byte(b: u8) -> bool {
    (0x21..=0x7E).contains(&b)
}

fn trim_http_ows(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

pub fn parse_http_content_length(val: &[u8]) -> Option<usize> {
    if val.is_empty() || !val.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let mut acc = 0usize;
    for &b in val {
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as usize)?;
    }
    Some(acc)
}

/// Canonical HTTP/1.1 reason phrase shared by `netd` (`:8080`) and `tlsd` (`:8443`).
pub const fn http_reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Content Too Large",
        421 => "Misdirected Request",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        507 => "Insufficient Storage",
        _ => "Status",
    }
}

/// Validate a guest/daemon HTTP reply `(status, body_len)` against RFC 9110 & `MAX_HTTP_BODY_LEN`.
#[inline]
pub const fn is_valid_http_reply(status: u16, body_len: usize) -> bool {
    status >= 200
        && status <= 599
        && body_len <= MAX_HTTP_BODY_LEN
        && !((status == 204 || status == 304) && body_len > 0)
}

/// Validate a guest HTTP v2 reply `(status, headers_wire, body_len)` against RFC 9110 &
/// `MAX_HTTP_RESP_BODY_LEN_V2` (256 KiB), rejecting CRLF/framing/hop-by-hop/host headers.
#[inline]
pub fn is_valid_http_reply_v2(status: u16, headers_wire: &[u8], body_len: usize) -> bool {
    (200..=599).contains(&status)
        && body_len <= MAX_HTTP_RESP_BODY_LEN_V2
        && !((status == 204 || status == 304) && body_len > 0)
        && validate_http_headers_wire(headers_wire, true)
}

/// Returns `true` if `val` contains only RFC 9110 §5.5 field-vchar / SP / HTAB bytes
/// (zero CR, LF, NUL, or control characters — prevents header/response splitting).
#[inline]
pub fn is_valid_http_header_value(val: &[u8]) -> bool {
    val.len() <= MAX_HTTP_HEADER_VAL_LEN
        && val
            .iter()
            .all(|&b| (0x20..=0x7E).contains(&b) || b == b'\t')
}

/// Returns `true` if `val` is a canonical outbound response header value (RFC 9110 §5.5,
/// with zero leading or trailing OWS so serialized `name: value\r\n` stays unambiguous).
#[inline]
pub fn is_valid_http_resp_header_value(val: &[u8]) -> bool {
    is_valid_http_header_value(val)
        && !matches!(val.first(), Some(b' ' | b'\t'))
        && !matches!(val.last(), Some(b' ' | b'\t'))
}

/// Returns `true` if `val` matches RFC 9110 §7.2 `Host = uri-host [ ":" port ]`
/// (rejecting spaces, `@`, `/`, `\`, `?`, `#`, `"`, empty host, or invalid ports).
pub fn is_valid_http_host_value(val: &[u8]) -> bool {
    if val.is_empty() || val.len() > 255 {
        return false;
    }
    let (host, port_opt) = if val[0] == b'[' {
        let Some(close) = val.iter().position(|&b| b == b']') else {
            return false;
        };
        let inner = &val[1..close];
        if inner.is_empty()
            || !inner
                .iter()
                .all(|&b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return false;
        }
        let rest = &val[close + 1..];
        if rest.is_empty() {
            return true;
        }
        let Some(p) = rest.strip_prefix(b":") else {
            return false;
        };
        return is_valid_port_digits(p);
    } else if let Some(colon) = val.iter().position(|&b| b == b':') {
        (&val[..colon], Some(&val[colon + 1..]))
    } else {
        (val, None)
    };
    if host.is_empty()
        || !host
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    {
        return false;
    }
    if let Some(port) = port_opt {
        return is_valid_port_digits(port);
    }
    true
}

fn is_valid_port_digits(port: &[u8]) -> bool {
    if port.is_empty() || port.len() > 5 || !port.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut acc = 0u32;
    for &b in port {
        acc = acc * 10 + u32::from(b - b'0');
    }
    (1..=65535).contains(&acc)
}

/// Returns `true` if `name` is a strict lowercase ASCII RFC 9110 token (`1..=64`).
#[inline]
pub fn is_valid_lowercase_header_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= MAX_HTTP_HEADER_NAME_LEN
        && name
            .iter()
            .all(|&b| is_http_token_byte(b) && !b.is_ascii_uppercase())
}

/// Returns `true` if `name_lower` matches reserved internal `x-alakir` or `x-alakir-*`,
/// folding `_` to `-` to prevent CGI/proxy underscore header smuggling (`X_Alakir_*`).
#[inline]
fn is_alakir_internal_header(name_lower: &[u8]) -> bool {
    const PREFIX: &[u8; 8] = b"x-alakir";
    if name_lower.len() < PREFIX.len() {
        return false;
    }
    for i in 0..PREFIX.len() {
        let b = if name_lower[i] == b'_' {
            b'-'
        } else {
            name_lower[i]
        };
        if b != PREFIX[i] {
            return false;
        }
    }
    name_lower.len() == PREFIX.len() || matches!(name_lower[PREFIX.len()], b'-' | b'_')
}

/// Inbound request headers safe to forward from `netd` to user Wasm workers.
/// Strips hop-by-hop framing headers and spoofable internal `x-alakir*` / `x_alakir*` headers.
#[inline]
pub fn is_allowed_req_header_name(name_lower: &[u8]) -> bool {
    if !is_valid_lowercase_header_name(name_lower) || is_alakir_internal_header(name_lower) {
        return false;
    }
    !matches!(
        name_lower,
        b"connection"
            | b"keep-alive"
            | b"proxy-connection"
            | b"proxy-authenticate"
            | b"proxy-authorization"
            | b"transfer-encoding"
            | b"upgrade"
            | b"te"
            | b"trailer"
            | b"trailers"
    )
}

/// Outbound response headers a user Wasm worker is permitted to emit in `ReplyHttpV2`.
/// Forbids framing, hop-by-hop, `host`, and internal `x-alakir*` / `x_alakir*` headers (fail-closed!).
#[inline]
pub fn is_allowed_resp_header_name(name_lower: &[u8]) -> bool {
    if !is_valid_lowercase_header_name(name_lower) || is_alakir_internal_header(name_lower) {
        return false;
    }
    !matches!(
        name_lower,
        b"content-length"
            | b"transfer-encoding"
            | b"connection"
            | b"keep-alive"
            | b"proxy-connection"
            | b"proxy-authenticate"
            | b"proxy-authorization"
            | b"upgrade"
            | b"te"
            | b"trailer"
            | b"trailers"
            | b"host"
    )
}

/// Validate a canonical binary header block (`[count:u16 | (nlen:u16 | vlen:u16 | name | val)*]`).
/// Enforces exact byte length, canonical empty encoding (`&[]`, never `count == 0`),
/// `count <= MAX_HTTP_HEADERS`, `raw.len() <= MAX_HTTP_HEADER_BYTES`, lowercase token names,
/// zero CRLF/control bytes, singleton `content-type`/`location` on responses, and allowlists.
pub fn validate_http_headers_wire(raw: &[u8], is_response: bool) -> bool {
    if raw.is_empty() {
        return true;
    }
    if raw.len() < 2 || raw.len() > MAX_HTTP_HEADER_BYTES {
        return false;
    }
    let count = u16::from_le_bytes([raw[0], raw[1]]) as usize;
    if count == 0 || count > MAX_HTTP_HEADERS {
        return false;
    }
    let mut pos = 2usize;
    let mut seen_content_type = false;
    let mut seen_location = false;
    for _ in 0..count {
        let Some(hdr_end) = pos.checked_add(4) else {
            return false;
        };
        if hdr_end > raw.len() {
            return false;
        }
        let nlen = u16::from_le_bytes([raw[pos], raw[pos + 1]]) as usize;
        let vlen = u16::from_le_bytes([raw[pos + 2], raw[pos + 3]]) as usize;
        pos = hdr_end;
        let Some(n_end) = pos.checked_add(nlen) else {
            return false;
        };
        let Some(v_end) = n_end.checked_add(vlen) else {
            return false;
        };
        if v_end > raw.len() {
            return false;
        }
        let name = &raw[pos..n_end];
        let val = &raw[n_end..v_end];
        if is_response {
            if !is_allowed_resp_header_name(name) || !is_valid_http_resp_header_value(val) {
                return false;
            }
            if name == b"content-type" {
                if seen_content_type {
                    return false;
                }
                seen_content_type = true;
            } else if name == b"location" {
                if seen_location {
                    return false;
                }
                seen_location = true;
            }
        } else if !is_allowed_req_header_name(name) || !is_valid_http_header_value(val) {
            return false;
        }
        pos = v_end;
    }
    pos == raw.len()
}

/// Zero-`alloc` iterator over a framed binary HTTP header block (`(lowercase_name, value)`).
/// Validates framing eagerly in [`HttpHeaderIter::new`] so iteration never silently truncates.
pub struct HttpHeaderIter<'a> {
    raw: &'a [u8],
    pos: usize,
    remaining: u16,
}

impl<'a> HttpHeaderIter<'a> {
    pub fn new(raw: &'a [u8]) -> Option<Self> {
        if raw.is_empty() {
            return Some(Self {
                raw,
                pos: 0,
                remaining: 0,
            });
        }
        if raw.len() < 2 || raw.len() > MAX_HTTP_HEADER_BYTES {
            return None;
        }
        let count = u16::from_le_bytes([raw[0], raw[1]]);
        if count == 0 || (count as usize) > MAX_HTTP_HEADERS {
            return None;
        }
        let mut scan = 2usize;
        for _ in 0..count {
            let hdr_end = scan.checked_add(4)?;
            if hdr_end > raw.len() {
                return None;
            }
            let nlen = u16::from_le_bytes([raw[scan], raw[scan + 1]]) as usize;
            let vlen = u16::from_le_bytes([raw[scan + 2], raw[scan + 3]]) as usize;
            scan = hdr_end.checked_add(nlen)?.checked_add(vlen)?;
            if scan > raw.len() {
                return None;
            }
        }
        if scan != raw.len() {
            return None;
        }
        Some(Self {
            raw,
            pos: 2,
            remaining: count,
        })
    }
}

impl<'a> Iterator for HttpHeaderIter<'a> {
    type Item = (&'a [u8], &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let hdr_end = self.pos.checked_add(4)?;
        if hdr_end > self.raw.len() {
            self.remaining = 0;
            return None;
        }
        let nlen = u16::from_le_bytes([self.raw[self.pos], self.raw[self.pos + 1]]) as usize;
        let vlen = u16::from_le_bytes([self.raw[self.pos + 2], self.raw[self.pos + 3]]) as usize;
        let n_end = hdr_end.checked_add(nlen)?;
        let v_end = n_end.checked_add(vlen)?;
        if v_end > self.raw.len() {
            self.remaining = 0;
            return None;
        }
        let name = &self.raw[hdr_end..n_end];
        let val = &self.raw[n_end..v_end];
        self.pos = v_end;
        self.remaining -= 1;
        Some((name, val))
    }
}

/// Lookup the first header value matching `name_lower` inside a binary HTTP header block.
pub fn find_http_header<'a>(headers_wire: &'a [u8], name_lower: &[u8]) -> Option<&'a [u8]> {
    let iter = HttpHeaderIter::new(headers_wire)?;
    for (k, v) in iter {
        if k == name_lower {
            return Some(v);
        }
    }
    None
}

/// Zero-`alloc` builder for guest response headers (`ReplyHttpV2`) or request headers.
pub struct HttpHeaderWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
    count: u16,
    is_response: bool,
    seen_content_type: bool,
    seen_location: bool,
    overflowed: bool,
}

impl<'a> HttpHeaderWriter<'a> {
    pub fn new_response(buf: &'a mut [u8]) -> Self {
        Self::new_inner(buf, true)
    }

    pub fn new_request(buf: &'a mut [u8]) -> Self {
        Self::new_inner(buf, false)
    }

    fn new_inner(buf: &'a mut [u8], is_response: bool) -> Self {
        let cap = buf.len().min(MAX_HTTP_HEADER_BYTES);
        let overflowed = cap < 2;
        if !overflowed {
            buf[0] = 0;
            buf[1] = 0;
        }
        Self {
            buf: &mut buf[..cap],
            pos: 2,
            count: 0,
            is_response,
            seen_content_type: false,
            seen_location: false,
            overflowed,
        }
    }

    /// Push one `(name, value)` pair, lowercasing `name` in-place. Returns `false` if invalid or full.
    #[must_use]
    pub fn push(&mut self, name: &[u8], val: &[u8]) -> bool {
        let val_ok = if self.is_response {
            is_valid_http_resp_header_value(val)
        } else {
            is_valid_http_header_value(val)
        };
        if self.overflowed
            || (self.count as usize) >= MAX_HTTP_HEADERS
            || name.is_empty()
            || name.len() > MAX_HTTP_HEADER_NAME_LEN
            || !val_ok
        {
            return false;
        }
        let mut lower = [0u8; MAX_HTTP_HEADER_NAME_LEN];
        for (i, &b) in name.iter().enumerate() {
            lower[i] = b.to_ascii_lowercase();
        }
        let name_lower = &lower[..name.len()];
        let allowed = if self.is_response {
            is_allowed_resp_header_name(name_lower)
        } else {
            is_allowed_req_header_name(name_lower)
        };
        if !allowed {
            return false;
        }
        if self.is_response
            && ((name_lower == b"content-type" && self.seen_content_type)
                || (name_lower == b"location" && self.seen_location))
        {
            return false;
        }
        let Some(need) = 4usize
            .checked_add(name_lower.len())
            .and_then(|n| n.checked_add(val.len()))
        else {
            return false;
        };
        let Some(end) = self.pos.checked_add(need) else {
            return false;
        };
        if end > self.buf.len() {
            return false;
        }
        let nlen = name_lower.len() as u16;
        let vlen = val.len() as u16;
        self.buf[self.pos..self.pos + 2].copy_from_slice(&nlen.to_le_bytes());
        self.buf[self.pos + 2..self.pos + 4].copy_from_slice(&vlen.to_le_bytes());
        let n_start = self.pos + 4;
        let v_start = n_start + name_lower.len();
        self.buf[n_start..v_start].copy_from_slice(name_lower);
        self.buf[v_start..end].copy_from_slice(val);
        self.pos = end;
        self.count += 1;
        if self.is_response {
            if name_lower == b"content-type" {
                self.seen_content_type = true;
            } else if name_lower == b"location" {
                self.seen_location = true;
            }
        }
        true
    }

    pub fn finish(self) -> Option<&'a [u8]> {
        if self.overflowed {
            return None;
        }
        if self.count == 0 {
            return Some(&[]);
        }
        self.buf[0..2].copy_from_slice(&self.count.to_le_bytes());
        Some(&self.buf[..self.pos])
    }
}

/// Serialize allowed headers from an already-validated HTTP/1.x request head (`raw_head` ending
/// with `\r\n\r\n`) into canonical binary header wire bytes inside `dst`.
/// Skips hop-by-hop headers (including RFC 9110 §7.6.1 `Connection:`-nominated header names,
/// except `host`) and internal `x-alakir*` / `x_alakir*` headers; fails closed if `dst` overflows
/// or header count exceeds `MAX_HTTP_HEADERS`.
pub fn encode_http_headers_from_raw(raw_head: &[u8], dst: &mut [u8]) -> Option<usize> {
    encode_http_headers_from_raw_ex(raw_head, dst, None)
}

/// Like [`encode_http_headers_from_raw`], but when `forwarded_proto` is `Some(proto)` (e.g.
/// `b"https"` in `alakir-ingressd`), strips any untrusted client-supplied `x-forwarded-proto` /
/// `x_forwarded_proto` headers and appends the authoritative `x-forwarded-proto: <proto>` header.
pub fn encode_http_headers_from_raw_ex(
    raw_head: &[u8],
    dst: &mut [u8],
    forwarded_proto: Option<&[u8]>,
) -> Option<usize> {
    const MAX_CONN_TOKENS: usize = 16;
    let crlf = raw_head.windows(2).position(|w| w == b"\r\n")?;
    let header_block = &raw_head[crlf + 2..];

    // Pass 1: collect any `Connection:`-nominated hop-by-hop header names (RFC 9110 §7.6.1).
    let mut conn_tokens = [[0u8; MAX_HTTP_HEADER_NAME_LEN]; MAX_CONN_TOKENS];
    let mut conn_lens = [0usize; MAX_CONN_TOKENS];
    let mut conn_count = 0usize;
    let mut scan = header_block;
    let mut saw_end = false;
    while let Some(pos) = scan.windows(2).position(|w| w == b"\r\n") {
        let line = &scan[..pos];
        scan = &scan[pos + 2..];
        if line.is_empty() {
            if !scan.is_empty() {
                return None;
            }
            saw_end = true;
            break;
        }
        let colon = line.iter().position(|&b| b == b':')?;
        let name = &line[..colon];
        if name.eq_ignore_ascii_case(b"connection") {
            let val = &line[colon + 1..];
            for tok in val.split(|&b| b == b',') {
                let t = trim_http_ows(tok);
                if t.is_empty() {
                    continue;
                }
                if t.len() > MAX_HTTP_HEADER_NAME_LEN
                    || !t.iter().all(|&b| is_http_token_byte(b))
                {
                    return None;
                }
                if t.eq_ignore_ascii_case(b"close")
                    || t.eq_ignore_ascii_case(b"keep-alive")
                    || t.eq_ignore_ascii_case(b"host")
                {
                    continue;
                }
                if conn_count >= MAX_CONN_TOKENS {
                    return None;
                }
                for (i, &b) in t.iter().enumerate() {
                    conn_tokens[conn_count][i] = b.to_ascii_lowercase();
                }
                conn_lens[conn_count] = t.len();
                conn_count += 1;
            }
        }
    }
    if !saw_end {
        return None;
    }

    // Pass 2: encode allowed headers into canonical binary wire format.
    let mut rest = header_block;
    let mut writer = HttpHeaderWriter::new_request(dst);
    while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
        let line = &rest[..pos];
        rest = &rest[pos + 2..];
        if line.is_empty() {
            if let Some(proto) = forwarded_proto
                && !writer.push(b"x-forwarded-proto", proto)
            {
                return None;
            }
            return Some(writer.finish()?.len());
        }
        let colon = line.iter().position(|&b| b == b':')?;
        let name = &line[..colon];
        let val = trim_http_ows(&line[colon + 1..]);
        if name.is_empty() || name.len() > MAX_HTTP_HEADER_NAME_LEN {
            return None;
        }
        let mut lower = [0u8; MAX_HTTP_HEADER_NAME_LEN];
        for (i, &b) in name.iter().enumerate() {
            lower[i] = b.to_ascii_lowercase();
        }
        let name_lower = &lower[..name.len()];
        let is_conn_nominated = (0..conn_count)
            .any(|i| &conn_tokens[i][..conn_lens[i]] == name_lower);
        let strip_proxy_hdr = forwarded_proto.is_some() && is_untrusted_proxy_header(name_lower);
        if is_conn_nominated || strip_proxy_hdr || !is_allowed_req_header_name(name_lower) {
            continue;
        }
        if !writer.push(name_lower, val) {
            return None;
        }
    }
    None
}

/// Returns `true` if `name_lower` is an untrusted client-supplied proxy header that must be
/// stripped on public ingress before injecting authoritative `x-forwarded-proto`
/// (`forwarded`, `x-real-ip`, and any `x-forwarded-*`, folding `_` -> `-` to block underscore smuggling).
#[inline]
fn is_untrusted_proxy_header(name_lower: &[u8]) -> bool {
    if name_lower == b"forwarded" {
        return true;
    }
    let mut folded = [0u8; MAX_HTTP_HEADER_NAME_LEN];
    if name_lower.len() > folded.len() {
        return true;
    }
    for (i, &b) in name_lower.iter().enumerate() {
        folded[i] = if b == b'_' { b'-' } else { b };
    }
    let f = &folded[..name_lower.len()];
    f == b"x-real-ip" || f == b"x-forwarded" || f.starts_with(b"x-forwarded-")
}

/// Extract the unique `Host` header value from a validated HTTP/1.x request head (`raw_head`
/// ending with `\r\n\r\n`). Returns `None` if `Host` is missing or duplicated (fail-closed!).
pub fn extract_http_host_from_raw(raw_head: &[u8]) -> Option<&[u8]> {
    let crlf = raw_head.windows(2).position(|w| w == b"\r\n")?;
    let mut rest = &raw_head[crlf + 2..];
    let mut found: Option<&[u8]> = None;
    while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
        let line = &rest[..pos];
        rest = &rest[pos + 2..];
        if line.is_empty() {
            return found;
        }
        let colon = line.iter().position(|&b| b == b':')?;
        let name = &line[..colon];
        if name.eq_ignore_ascii_case(b"host") {
            if found.is_some() {
                return None;
            }
            let val = trim_http_ows(&line[colon + 1..]);
            if !is_valid_http_host_value(val) {
                return None;
            }
            found = Some(val);
        }
    }
    None
}

/// Normalize an HTTP `Host` header value (`host[:port]`) to a strict lowercase ASCII DNS
/// hostname (port stripped, 1..=253 bytes, valid RFC 1035/1123 labels, no leading/trailing dot,
/// no IP literals, no userinfo/path chars). Used for `SNI == Host` verification and route lookup.
pub fn normalize_dns_host(raw_host: &[u8], out: &mut [u8; 253]) -> Option<usize> {
    if raw_host.is_empty() || raw_host[0] == b'[' {
        return None;
    }
    let host = if let Some(colon) = raw_host.iter().position(|&b| b == b':') {
        if !is_valid_port_digits(&raw_host[colon + 1..]) {
            return None;
        }
        &raw_host[..colon]
    } else {
        raw_host
    };
    if host.is_empty() || host.len() > 253 || host.starts_with(b".") || host.ends_with(b".") {
        return None;
    }
    let mut label_len = 0usize;
    let mut prev = b'.';
    let mut all_numeric_or_dot = true;
    for (i, &b) in host.iter().enumerate() {
        let lb = b.to_ascii_lowercase();
        if lb == b'.' {
            if label_len == 0 || prev == b'-' {
                return None;
            }
            label_len = 0;
        } else if lb.is_ascii_lowercase() || lb.is_ascii_digit() || lb == b'-' {
            if label_len == 0 && lb == b'-' {
                return None;
            }
            label_len += 1;
            if label_len > 63 {
                return None;
            }
            if !lb.is_ascii_digit() {
                all_numeric_or_dot = false;
            }
        } else {
            return None;
        }
        prev = lb;
        out[i] = lb;
    }
    if label_len == 0 || prev == b'-' || all_numeric_or_dot {
        return None;
    }
    Some(host.len())
}

/// Format an HTTP/1.1 response head (`status` + validated guest `headers_wire` + authoritative
/// `Content-Length` & `Connection: close`) into `dst`, returning bytes written.
pub fn write_http_response_head_v2(
    dst: &mut [u8],
    status: u16,
    headers_wire: &[u8],
    body_len: usize,
) -> Option<usize> {
    if !is_valid_http_reply_v2(status, headers_wire, body_len) {
        return None;
    }
    let mut pos = 0usize;
    let push = |buf: &mut [u8], p: &mut usize, s: &[u8]| -> Option<()> {
        let end = p.checked_add(s.len())?;
        if end > buf.len() {
            return None;
        }
        buf[*p..end].copy_from_slice(s);
        *p = end;
        Some(())
    };
    let mut line_buf = FmtBuf::<128>::new();
    write!(line_buf, "HTTP/1.1 {} {}\r\n", status, http_reason_phrase(status)).ok()?;
    push(dst, &mut pos, line_buf.as_bytes())?;

    let mut has_content_type = false;
    for (k, v) in HttpHeaderIter::new(headers_wire)? {
        if k == b"content-type" {
            has_content_type = true;
        }
        push(dst, &mut pos, k)?;
        push(dst, &mut pos, b": ")?;
        push(dst, &mut pos, v)?;
        push(dst, &mut pos, b"\r\n")?;
    }

    if status == 204 || status == 304 {
        push(dst, &mut pos, b"Connection: close\r\n\r\n")?;
    } else {
        if !has_content_type {
            push(dst, &mut pos, b"Content-Type: text/plain\r\n")?;
        }
        line_buf.clear();
        write!(line_buf, "Content-Length: {}\r\nConnection: close\r\n\r\n", body_len).ok()?;
        push(dst, &mut pos, line_buf.as_bytes())?;
    }
    Some(pos)
}

/// Format an HTTP/1.1 response header (`Connection: close`) into `dst`.
pub fn write_http_response_head<const N: usize>(
    dst: &mut FmtBuf<N>,
    status: u16,
    body_len: usize,
) -> bool {
    if status == 204 || status == 304 {
        write!(
            dst,
            "HTTP/1.1 {} {}\r\nConnection: close\r\n\r\n",
            status,
            http_reason_phrase(status)
        )
        .is_ok()
    } else {
        write!(
            dst,
            "HTTP/1.1 {} {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            status,
            http_reason_phrase(status),
            body_len
        )
        .is_ok()
    }
}

/// Strictly validate RFC 9112 §5.1 headers and parse request line (`\r\n` delimiters, exact
/// `HTTP/1.0` or `HTTP/1.1`, mandatory single valid `Host` on HTTP/1.1, no `Transfer-Encoding`, no
/// duplicate `Content-Length`, body allowed on `POST`/`PUT`/`PATCH`/`DELETE` up to `MAX_HTTP_REQ_BODY_LEN`).
pub fn parse_http_request_head(head: &[u8]) -> Result<(&[u8], &[u8], usize), u16> {
    parse_http_request_head_with_max_body(head, MAX_HTTP_REQ_BODY_LEN)
}

/// Same strict RFC 9112 §5.1 request head parser as [`parse_http_request_head`], with a caller-specified
/// maximum `Content-Length` (e.g. `MAX_DEPLOY_BUNDLE_BYTES` for mTLS `:8443 POST /admin/deploy/<app>`).
pub fn parse_http_request_head_with_max_body(
    head: &[u8],
    max_body: usize,
) -> Result<(&[u8], &[u8], usize), u16> {
    let crlf = head.windows(2).position(|w| w == b"\r\n").ok_or(400u16)?;
    let first_line = &head[..crlf];
    let headers_raw = &head[crlf + 2..];

    let mut parts = first_line.split(|&b| b == b' ');
    let method = parts.next().ok_or(400u16)?;
    let path = parts.next().ok_or(400u16)?;
    let version = parts.next().ok_or(400u16)?;
    if parts.next().is_some()
        || method.is_empty()
        || path.is_empty()
        || !method.iter().all(|&b| is_http_token_byte(b))
        || path[0] != b'/'
        || !path.iter().all(|&b| is_valid_http_path_byte(b))
        || (version != b"HTTP/1.1" && version != b"HTTP/1.0")
    {
        return Err(400);
    }

    let is_http11 = version == b"HTTP/1.1";
    let allow_body = matches!(method, b"POST" | b"PUT" | b"PATCH" | b"DELETE");
    let mut content_len: Option<usize> = None;
    let mut seen_host = false;
    let mut rest = headers_raw;
    while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
        let line = &rest[..pos];
        rest = &rest[pos + 2..];
        if line.is_empty() {
            if !rest.is_empty() || (is_http11 && !seen_host) {
                return Err(400);
            }
            return Ok((method, path, content_len.unwrap_or(0)));
        }
        if line.iter().any(|&b| b == b'\r' || b == b'\n') {
            return Err(400);
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            return Err(400);
        };
        let name = &line[..colon];
        if name.is_empty() || !name.iter().all(|&b| is_http_token_byte(b)) {
            return Err(400);
        }
        let val = trim_http_ows(&line[colon + 1..]);
        if !is_valid_http_header_value(val) {
            return Err(400);
        }
        if name.eq_ignore_ascii_case(b"host") {
            if seen_host || !is_valid_http_host_value(val) {
                return Err(400);
            }
            seen_host = true;
        }
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            return Err(400);
        }
        if name.eq_ignore_ascii_case(b"content-length") {
            if content_len.is_some() {
                return Err(400);
            }
            let n = parse_http_content_length(val).ok_or(400u16)?;
            if n > 0 && !allow_body {
                return Err(400);
            }
            if n > max_body {
                return Err(413);
            }
            content_len = Some(n);
        }
    }
    Err(400)
}

/// Fixed-capacity stack-allocated `fmt::Write` buffer shared by EL0 services and Wasm actors.
pub struct FmtBuf<const N: usize> {
    buf: [u8; N],
    len: usize,
}

impl<const N: usize> Default for FmtBuf<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> FmtBuf<N> {
    pub const fn new() -> Self {
        Self {
            buf: [0; N],
            len: 0,
        }
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    /// Append `bytes`, returning `false` without mutating if capacity would be exceeded.
    pub fn push_bytes(&mut self, bytes: &[u8]) -> bool {
        let Some(end) = self.len.checked_add(bytes.len()) else {
            return false;
        };
        if end > N {
            return false;
        }
        self.buf[self.len..end].copy_from_slice(bytes);
        self.len = end;
        true
    }
}

impl<const N: usize> fmt::Write for FmtBuf<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.push_bytes(s.as_bytes()) {
            Ok(())
        } else {
            Err(fmt::Error)
        }
    }
}

/// Result of strictly parsing an outbound HTTP/1.x response (e.g. S3 egress in `tlsd`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpRespParse<'a> {
    Incomplete,
    Complete { status: u16, body: &'a [u8] },
    Invalid,
}

/// Strictly parse an HTTP/1.x response from outbound S3 egress (`max_body = MAX_EGRESS_BODY_LEN`):
/// - Skips `1xx` interim responses (e.g. `100 Continue`, bounded to 4 blocks).
/// - Requires HTTP/1.0 or HTTP/1.1 and a 3-digit final status in `200..=599`.
/// - Rejects `Transfer-Encoding` (chunked framing is unsupported -> fail closed).
/// - Rejects duplicate/invalid `Content-Length` or `Content-Length > max_body`.
/// - Rejects EOF-truncated bodies (`body.len() < Content-Length`) instead of returning 200.
pub fn parse_http_response(buf: &[u8], eof: bool) -> HttpRespParse<'_> {
    parse_http_response_with_max_body(buf, eof, MAX_EGRESS_BODY_LEN)
}

/// Result of inspecting an outbound HTTP/1.x response head before buffering a large body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpRespHeadParse {
    Incomplete,
    Head {
        status: u16,
        hdr_end: usize,
        content_len: Option<usize>,
    },
    Invalid,
}

/// Inspect the final (non-1xx) HTTP/1.x response head to extract `(status, hdr_end, content_len)`
/// before the entire body has arrived.
pub fn parse_http_response_head_info(buf: &[u8], max_body: usize) -> HttpRespHeadParse {
    parse_http_response_head_info_ex(buf, false, max_body)
}

/// Parse the HTTP/1.x response header block(s) (skipping up to 4 interim `1xx` responses)
/// and return `(status, total_hdr_end, content_len)`.
/// When `is_head == true`, RFC 9110 §9.3.2 allows any syntactically valid `Content-Length`
/// regardless of `max_body` because no response body is transmitted on the wire.
fn parse_http_response_head_info_ex(
    buf: &[u8],
    is_head: bool,
    max_body: usize,
) -> HttpRespHeadParse {
    let mut offset = 0usize;
    for _ in 0..4 {
        let cur = &buf[offset..];
        let Some(hdr_end) = find_http_header_end(cur) else {
            return if buf.len() > MAX_HTTP_HEADER_BYTES {
                HttpRespHeadParse::Invalid
            } else {
                HttpRespHeadParse::Incomplete
            };
        };
        let total_end = match offset.checked_add(hdr_end) {
            Some(e) if e <= MAX_HTTP_HEADER_BYTES => e,
            _ => return HttpRespHeadParse::Invalid,
        };
        let head = &cur[..hdr_end];
        let Some(crlf) = head.windows(2).position(|w| w == b"\r\n") else {
            return HttpRespHeadParse::Invalid;
        };
        let status_line = &head[..crlf];
        if status_line.contains(&b'\r') || status_line.contains(&b'\n') {
            return HttpRespHeadParse::Invalid;
        }
        let mut parts = status_line.split(|&b| b == b' ');
        let Some(ver) = parts.next() else {
            return HttpRespHeadParse::Invalid;
        };
        if ver != b"HTTP/1.1" && ver != b"HTTP/1.0" {
            return HttpRespHeadParse::Invalid;
        }
        let Some(code_bytes) = parts.next() else {
            return HttpRespHeadParse::Invalid;
        };
        if code_bytes.len() != 3 || !code_bytes.iter().all(u8::is_ascii_digit) {
            return HttpRespHeadParse::Invalid;
        }
        let Ok(code_str) = core::str::from_utf8(code_bytes) else {
            return HttpRespHeadParse::Invalid;
        };
        let Ok(status) = code_str.parse::<u16>() else {
            return HttpRespHeadParse::Invalid;
        };

        let is_interim = (100..200).contains(&status);
        if status == 101 || (!is_interim && !(200..=599).contains(&status)) {
            return HttpRespHeadParse::Invalid;
        }

        let mut content_len: Option<usize> = None;
        let mut rest = &head[crlf + 2..];
        while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
            let line = &rest[..pos];
            rest = &rest[pos + 2..];
            if line.is_empty() {
                break;
            }
            if line[0] == b' ' || line[0] == b'\t' || line.contains(&b'\r') || line.contains(&b'\n') {
                return HttpRespHeadParse::Invalid;
            }
            let Some(colon) = line.iter().position(|&b| b == b':') else {
                return HttpRespHeadParse::Invalid;
            };
            let name = &line[..colon];
            if name.is_empty() || !name.iter().all(|&b| is_http_token_byte(b)) {
                return HttpRespHeadParse::Invalid;
            }
            let val = trim_http_ows(&line[colon + 1..]);
            if !is_valid_http_header_value(val) {
                return HttpRespHeadParse::Invalid;
            }
            if name.eq_ignore_ascii_case(b"transfer-encoding") {
                return HttpRespHeadParse::Invalid;
            }
            if name.eq_ignore_ascii_case(b"content-length") {
                if is_interim || content_len.is_some() {
                    return HttpRespHeadParse::Invalid;
                }
                let Some(n) = parse_http_content_length(val) else {
                    return HttpRespHeadParse::Invalid;
                };
                if (!is_head && n > max_body) || ((status == 204 || status == 304) && n != 0) {
                    return HttpRespHeadParse::Invalid;
                }
                content_len = Some(n);
            }
        }
        if is_interim {
            offset = total_end;
            continue;
        }
        return HttpRespHeadParse::Head {
            status,
            hdr_end: total_end,
            content_len,
        };
    }
    HttpRespHeadParse::Invalid
}

/// Strictly parse an HTTP/1.x response with a caller-specified maximum body size
/// (e.g. `MAX_APP_BUNDLE_BYTES` for `tlsd` S3 CAS bundle cold-reboot downloads).
pub fn parse_http_response_with_max_body(
    buf: &[u8],
    eof: bool,
    max_body: usize,
) -> HttpRespParse<'_> {
    parse_http_response_with_max_body_ex(buf, eof, false, max_body)
}

/// Strictly parse an HTTP/1.x response with optional RFC 9110 §9.3.2 `HEAD` semantics
/// (`is_head = true`: accepts any valid `Content-Length`, requires empty wire body).
pub fn parse_http_response_with_max_body_ex(
    buf: &[u8],
    eof: bool,
    is_head: bool,
    max_body: usize,
) -> HttpRespParse<'_> {
    let (status, total_hdr_end, content_len) =
        match parse_http_response_head_info_ex(buf, is_head, max_body) {
            HttpRespHeadParse::Head {
                status,
                hdr_end,
                content_len,
            } => (status, hdr_end, content_len),
            HttpRespHeadParse::Incomplete => {
                return if eof && !buf.is_empty() {
                    HttpRespParse::Invalid
                } else {
                    HttpRespParse::Incomplete
                };
            }
            HttpRespHeadParse::Invalid => return HttpRespParse::Invalid,
        };
    let body_slice = &buf[total_hdr_end..];
    if is_head || status == 204 || status == 304 {
        return if body_slice.is_empty() {
            HttpRespParse::Complete { status, body: &[] }
        } else {
            HttpRespParse::Invalid
        };
    }
    if let Some(cl) = content_len {
        if body_slice.len() < cl {
            return if eof {
                HttpRespParse::Invalid
            } else {
                HttpRespParse::Incomplete
            };
        }
        if body_slice.len() > cl {
            return HttpRespParse::Invalid;
        }
        return HttpRespParse::Complete {
            status,
            body: body_slice,
        };
    }
    if eof {
        if body_slice.len() > max_body {
            return HttpRespParse::Invalid;
        }
        return HttpRespParse::Complete {
            status,
            body: body_slice,
        };
    }
    HttpRespParse::Incomplete
}
