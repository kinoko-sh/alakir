//! Shared strict RFC 9112 HTTP/1.x request/response parsers, status validation,
//! response header formatting, and fixed-capacity stack `FmtBuf`.

use core::fmt::{self, Write};

use crate::{MAX_EGRESS_BODY_LEN, MAX_HTTP_BODY_LEN, MAX_HTTP_REQ_BODY_LEN};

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
        204 => "No Content",
        304 => "Not Modified",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Content Too Large",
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
/// `HTTP/1.0` or `HTTP/1.1`, mandatory single `Host` on HTTP/1.1, no `Transfer-Encoding`, no
/// duplicate `Content-Length`, body allowed only on `POST`/`PUT` up to `MAX_HTTP_REQ_BODY_LEN`).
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
    let allow_body = method == b"POST" || method == b"PUT";
    let mut content_len: Option<usize> = None;
    let mut seen_host = false;
    let mut rest = headers_raw;
    while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
        let line = &rest[..pos];
        rest = &rest[pos + 2..];
        if line.is_empty() {
            if is_http11 && !seen_host {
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
        if name.eq_ignore_ascii_case(b"host") {
            if seen_host || val.is_empty() {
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

/// Strictly parse an HTTP/1.x response from outbound S3 egress:
/// - Skips `1xx` interim responses (e.g. `100 Continue`, bounded to 4 blocks).
/// - Requires HTTP/1.0 or HTTP/1.1 and a 3-digit final status in `200..=599`.
/// - Rejects `Transfer-Encoding` (chunked framing is unsupported -> fail closed).
/// - Rejects duplicate/invalid `Content-Length` or `Content-Length > MAX_EGRESS_BODY_LEN`.
/// - Rejects EOF-truncated bodies (`body.len() < Content-Length`) instead of returning 200.
pub fn parse_http_response(mut buf: &[u8], eof: bool) -> HttpRespParse<'_> {
    for _ in 0..4 {
        let Some(hdr_end) = find_http_header_end(buf) else {
            return if eof && !buf.is_empty() {
                HttpRespParse::Invalid
            } else {
                HttpRespParse::Incomplete
            };
        };
        let head = &buf[..hdr_end];
        let Some(crlf) = head.windows(2).position(|w| w == b"\r\n") else {
            return HttpRespParse::Invalid;
        };
        let status_line = &head[..crlf];
        if status_line.contains(&b'\r') || status_line.contains(&b'\n') {
            return HttpRespParse::Invalid;
        }
        let mut parts = status_line.split(|&b| b == b' ');
        let Some(ver) = parts.next() else {
            return HttpRespParse::Invalid;
        };
        if ver != b"HTTP/1.1" && ver != b"HTTP/1.0" {
            return HttpRespParse::Invalid;
        }
        let Some(code_bytes) = parts.next() else {
            return HttpRespParse::Invalid;
        };
        if code_bytes.len() != 3 || !code_bytes.iter().all(u8::is_ascii_digit) {
            return HttpRespParse::Invalid;
        }
        let Ok(code_str) = core::str::from_utf8(code_bytes) else {
            return HttpRespParse::Invalid;
        };
        let Ok(status) = code_str.parse::<u16>() else {
            return HttpRespParse::Invalid;
        };

        // Skip 1xx interim informational responses (RFC 9110 §15.2, e.g. `100 Continue`).
        if (100..200).contains(&status) {
            buf = &buf[hdr_end..];
            continue;
        }
        if !(200..=599).contains(&status) {
            return HttpRespParse::Invalid;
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
                return HttpRespParse::Invalid;
            }
            let Some(colon) = line.iter().position(|&b| b == b':') else {
                return HttpRespParse::Invalid;
            };
            let name = &line[..colon];
            if name.is_empty() || !name.iter().all(|&b| is_http_token_byte(b)) {
                return HttpRespParse::Invalid;
            }
            let val = trim_http_ows(&line[colon + 1..]);
            if name.eq_ignore_ascii_case(b"transfer-encoding") {
                return HttpRespParse::Invalid;
            }
            if name.eq_ignore_ascii_case(b"content-length") {
                if content_len.is_some() {
                    return HttpRespParse::Invalid;
                }
                let Some(n) = parse_http_content_length(val) else {
                    return HttpRespParse::Invalid;
                };
                if n > MAX_EGRESS_BODY_LEN {
                    return HttpRespParse::Invalid;
                }
                content_len = Some(n);
            }
        }

        let body_slice = &buf[hdr_end..];
        if status == 204 || status == 304 {
            return HttpRespParse::Complete { status, body: &[] };
        }
        if let Some(cl) = content_len {
            if body_slice.len() < cl {
                return if eof {
                    HttpRespParse::Invalid
                } else {
                    HttpRespParse::Incomplete
                };
            }
            return HttpRespParse::Complete {
                status,
                body: &body_slice[..cl],
            };
        }
        if eof {
            if body_slice.len() > MAX_EGRESS_BODY_LEN {
                return HttpRespParse::Invalid;
            }
            return HttpRespParse::Complete {
                status,
                body: body_slice,
            };
        }
        return HttpRespParse::Incomplete;
    }
    HttpRespParse::Invalid
}
