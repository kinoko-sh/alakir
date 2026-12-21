use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::digest::{SHA256, digest};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::{TcpStream, UnixStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::ClientConfig;
use tokio_rustls::rustls::pki_types::ServerName;

pub const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Smaller body limit for unauthenticated endpoints (`POST /v1/join`, GitHub webhooks).
pub const MAX_UNAUTH_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Larger body limit dedicated to Nix binary cache NAR uploads (`PUT /nix-cache/nar/...`).
pub const MAX_NIX_NAR_BODY_BYTES: usize = 512 * 1024 * 1024;
/// Larger body limit for internal Mini-Neon WAL forwarding (`POST /v1/databases/.../wal`),
/// matching `peer::MAX_FRAME_BYTES` so large DML/DDL batches never trip the generic 16 MiB cap.
pub const MAX_WAL_HTTP_BODY_BYTES: usize = 128 * 1024 * 1024;
/// Maximum HTTP client response body size accepted by `http_request*`.
pub const MAX_HTTP_RESPONSE_BYTES: usize = 128 * 1024 * 1024;

const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_TOTAL_HEADER_BYTES: usize = 64 * 1024;
const MAX_HEADER_COUNT: usize = 128;
const BODY_READ_CHUNK_BYTES: usize = 64 * 1024;

/// Constant-time secret equality comparison that does not leak either content or length.
pub fn ct_eq(a: &str, b: &str) -> bool {
    let da = digest(&SHA256, a.as_bytes());
    let db = digest(&SHA256, b.as_bytes());
    let mut diff = 0u8;
    for (&x, &y) in da.as_ref().iter().zip(db.as_ref().iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Constant-time optional token check: returns `true` iff `provided == Some(expected)`.
pub fn ct_token_matches(provided: Option<&str>, expected: &str) -> bool {
    match provided {
        Some(tok) => ct_eq(tok, expected),
        None => false,
    }
}

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub auth_token: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
    /// Whether the underlying TCP peer address is loopback (`127.0.0.1` / `::1`).
    /// Used to restrict trusted reverse-proxy identity headers (such as `Tailscale-User-Login`)
    /// strictly to local `tailscaled` Serve connections.
    pub peer_is_loopback: bool,
}

/// Parsed HTTP request line and headers before reading the request body.
/// Allows servers to check authentication before allocating or reading body bytes.
#[derive(Debug, Clone)]
pub struct HttpRequestHead {
    pub method: String,
    pub path: String,
    pub auth_token: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub content_length: Option<usize>,
    pub chunked: bool,
    pub expect_continue: bool,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    /// Optional explicit `Content-Length` override for `HEAD` responses (body remains empty).
    pub head_content_length: Option<u64>,
    /// Optional additional HTTP response headers (e.g. proxied sandbox preview responses).
    pub extra_headers: Vec<(String, String)>,
    /// Optional `Cache-Control` header value (e.g. `immutable` for hashed UI assets).
    pub cache_control: Option<&'static str>,
}

impl HttpResponse {
    pub fn json<T: serde::Serialize>(status: u16, value: &T) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            content_type: "application/json",
            body,
            head_content_length: None,
            extra_headers: Vec::new(),
            cache_control: None,
        }
    }

    pub fn html(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            content_type: "text/html; charset=utf-8",
            body: body.into(),
            head_content_length: None,
            extra_headers: Vec::new(),
            cache_control: None,
        }
    }

    pub fn text(status: u16, content_type: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            content_type,
            body: body.into(),
            head_content_length: None,
            extra_headers: Vec::new(),
            cache_control: None,
        }
    }

    pub fn bytes(status: u16, content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type,
            body,
            head_content_length: None,
            extra_headers: Vec::new(),
            cache_control: None,
        }
    }

    pub fn head(status: u16, content_type: &'static str, content_length: u64) -> Self {
        Self {
            status,
            content_type,
            body: Vec::new(),
            head_content_length: Some(content_length),
            extra_headers: Vec::new(),
            cache_control: None,
        }
    }

    pub fn with_cache_control(mut self, value: &'static str) -> Self {
        self.cache_control = Some(value);
        self
    }

    pub fn error(status: u16, msg: impl Into<String>) -> Self {
        Self::json(status, &serde_json::json!({ "error": msg.into() }))
    }
}

#[derive(Default)]
struct ParsedHeaders {
    content_length: Option<usize>,
    auth_token: Option<String>,
    chunked: bool,
    expect_continue: bool,
    headers: BTreeMap<String, String>,
}

/// Read a single `\n`-terminated UTF-8 line capped at `max_bytes` to prevent unbounded
/// memory allocation from malicious peers sending lines without newlines.
async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<Option<String>> {
    let mut raw = Vec::new();
    let mut limited = reader.take((max_bytes + 1) as u64);
    let n = limited.read_until(b'\n', &mut raw).await?;
    if n == 0 {
        return Ok(None);
    }
    if raw.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("HTTP header line exceeds limit {max_bytes}"),
        ));
    }
    String::from_utf8(raw)
        .map(Some)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in HTTP header"))
}

async fn read_headers<R: AsyncBufRead + Unpin>(reader: &mut R) -> io::Result<ParsedHeaders> {
    let mut hdrs = ParsedHeaders::default();
    let mut total_bytes = 0usize;
    let mut header_count = 0usize;
    loop {
        let Some(line) = read_bounded_line(reader, MAX_HEADER_LINE_BYTES).await? else {
            break;
        };
        if line == "\r\n" || line == "\n" {
            break;
        }
        total_bytes = total_bytes.saturating_add(line.len());
        if total_bytes > MAX_TOTAL_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("HTTP headers exceed total limit {MAX_TOTAL_HEADER_BYTES}"),
            ));
        }
        header_count += 1;
        if header_count > MAX_HEADER_COUNT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("HTTP header count exceeds limit {MAX_HEADER_COUNT}"),
            ));
        }
        if let Some((k, v)) = line.split_once(':') {
            let k_lower = k.trim().to_ascii_lowercase();
            let v_trim = v.trim();
            if k_lower != "authorization" {
                hdrs.headers.insert(k_lower.clone(), v_trim.to_string());
            }
            if k_lower == "content-length" {
                let len: usize = v_trim.parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid content-length")
                })?;
                if let Some(prev) = hdrs.content_length
                    && prev != len
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "conflicting content-length headers",
                    ));
                }
                hdrs.content_length = Some(len);
            } else if k_lower == "transfer-encoding"
                && v_trim.to_ascii_lowercase().contains("chunked")
            {
                hdrs.chunked = true;
            } else if k_lower == "expect" && v_trim.to_ascii_lowercase().contains("100-continue") {
                hdrs.expect_continue = true;
            } else if k_lower == "authorization" {
                let trimmed = v_trim;
                if let Some(tok) = trimmed.strip_prefix("Bearer ") {
                    hdrs.auth_token = Some(tok.trim().to_string());
                } else if let Some(b64) = trimmed.strip_prefix("Basic ")
                    && let Ok(decoded) = STANDARD.decode(b64.trim())
                    && let Ok(creds) = String::from_utf8(decoded)
                    && let Some((_, password)) = creds.split_once(':')
                {
                    // Native Nix `netrc-file` auth (`machine <host> login alakir password <token>`).
                    hdrs.auth_token = Some(password.to_string());
                }
            }
        }
    }
    if hdrs.chunked && hdrs.content_length.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ambiguous request: both transfer-encoding and content-length set",
        ));
    }
    Ok(hdrs)
}

/// Incrementally read `exact_len` bytes into `out` without upfront `vec![0u8; exact_len]`
/// allocation (so a peer declaring a huge `Content-Length` without sending bytes cannot
/// trigger an immediate OOM).
async fn read_incremental_exact<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    exact_len: usize,
    out: &mut Vec<u8>,
) -> io::Result<()> {
    let mut remaining = exact_len;
    let mut scratch = vec![0u8; remaining.min(BODY_READ_CHUNK_BYTES)];
    while remaining > 0 {
        let want = remaining.min(scratch.len());
        let n = reader.read(&mut scratch[..want]).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF while reading HTTP body",
            ));
        }
        out.extend_from_slice(&scratch[..n]);
        remaining -= n;
    }
    Ok(())
}

/// Incrementally read until EOF while enforcing `max_bytes`.
async fn read_bounded_to_end<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut scratch = vec![0u8; BODY_READ_CHUNK_BYTES.min(max_bytes).max(1)];
    loop {
        let n = reader.read(&mut scratch).await?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("HTTP body exceeds limit {max_bytes}"),
            ));
        }
        out.extend_from_slice(&scratch[..n]);
    }
    Ok(out)
}

async fn read_chunked_body<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let Some(size_line) = read_bounded_line(reader, MAX_HEADER_LINE_BYTES).await? else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF in chunked body",
            ));
        };
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        if chunk_len == 0 {
            // Drain trailing CRLF / trailer headers until empty line (bounded).
            let mut trailer_count = 0usize;
            loop {
                let Some(trailer) = read_bounded_line(reader, MAX_HEADER_LINE_BYTES).await? else {
                    break;
                };
                if trailer == "\r\n" || trailer == "\n" {
                    break;
                }
                trailer_count += 1;
                if trailer_count > MAX_HEADER_COUNT {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "too many HTTP chunked trailers",
                    ));
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("chunked body exceeds limit {max_bytes}"),
            ));
        }
        read_incremental_exact(reader, chunk_len, &mut out).await?;
        let _ = read_bounded_line(reader, 16).await?;
    }
    Ok(out)
}

/// Read only the HTTP request line and headers (bounded) without allocating or reading any body.
pub async fn read_http_request_head<S: AsyncRead + Unpin>(
    reader: &mut BufReader<S>,
) -> io::Result<HttpRequestHead> {
    let Some(request_line) = read_bounded_line(reader, MAX_HEADER_LINE_BYTES).await? else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty request",
        ));
    };
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing method"))?
        .to_string();
    let path = parts
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing path"))?
        .to_string();

    let hdrs = read_headers(reader).await?;
    Ok(HttpRequestHead {
        method,
        path,
        auth_token: hdrs.auth_token,
        headers: hdrs.headers,
        content_length: hdrs.content_length,
        chunked: hdrs.chunked,
        expect_continue: hdrs.expect_continue,
    })
}

/// Finish reading the HTTP body for a previously parsed `HttpRequestHead` using `max_body`.
pub async fn read_http_request_body<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<S>,
    head: HttpRequestHead,
    max_body: usize,
) -> io::Result<HttpRequest> {
    if head.expect_continue {
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await?;
        reader.get_mut().flush().await?;
    }

    let body = if head.chunked {
        read_chunked_body(reader, max_body).await?
    } else {
        let content_length = head.content_length.unwrap_or(0);
        if content_length > max_body {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("request body {content_length} exceeds limit {max_body}"),
            ));
        }
        let mut buf = Vec::new();
        if content_length > 0 {
            read_incremental_exact(reader, content_length, &mut buf).await?;
        }
        buf
    };

    Ok(HttpRequest {
        method: head.method,
        path: head.path,
        auth_token: head.auth_token,
        headers: head.headers,
        body,
        peer_is_loopback: false,
    })
}

pub async fn read_http_request(stream: &mut TcpStream) -> io::Result<HttpRequest> {
    read_http_request_stream(stream).await
}

pub async fn read_http_request_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> io::Result<HttpRequest> {
    let mut reader = BufReader::new(stream);
    let head = read_http_request_head(&mut reader).await?;
    let max_body = if head.path.starts_with("/nix-cache/nar/") {
        MAX_NIX_NAR_BODY_BYTES
    } else if head.path.starts_with("/v1/databases/") && head.path.ends_with("/wal") {
        MAX_WAL_HTTP_BODY_BYTES
    } else {
        MAX_HTTP_BODY_BYTES
    };
    read_http_request_body(&mut reader, head, max_body).await
}
pub async fn write_http_response(stream: &mut TcpStream, resp: &HttpResponse) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    write_http_response_stream(stream, resp).await
}

pub async fn write_http_response_stream<S: AsyncWrite + Unpin>(
    stream: &mut S,
    resp: &HttpResponse,
) -> io::Result<()> {
    let reason = match resp.status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        410 => "Gone",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let content_len = resp.head_content_length.unwrap_or(resp.body.len() as u64);
    let security_headers = if resp.content_type.starts_with("text/html") {
        "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'\r\n"
    } else {
        "X-Content-Type-Options: nosniff\r\n"
    };
    let mut extra = String::new();
    let mut has_custom_ct = false;
    for (k, v) in &resp.extra_headers {
        if k.contains(['\r', '\n']) || v.contains(['\r', '\n']) {
            continue;
        }
        if k.eq_ignore_ascii_case("content-type") {
            has_custom_ct = true;
        }
        extra.push_str(k);
        extra.push_str(": ");
        extra.push_str(v);
        extra.push_str("\r\n");
    }
    let ct_line = if has_custom_ct {
        String::new()
    } else {
        format!("Content-Type: {}\r\n", resp.content_type)
    };
    let cache_header = resp
        .cache_control
        .map(|v| format!("Cache-Control: {v}\r\n"))
        .unwrap_or_default();
    let header = format!(
        "HTTP/1.1 {} {}\r\n{}Content-Length: {}\r\n{}{}{}Connection: close\r\n\r\n",
        resp.status, reason, ct_line, content_len, security_headers, cache_header, extra
    );
    let mut buf = Vec::with_capacity(header.len() + resp.body.len());
    buf.extend_from_slice(header.as_bytes());
    if resp.head_content_length.is_none() {
        buf.extend_from_slice(&resp.body);
    }
    stream.write_all(&buf).await?;
    stream.flush().await
}

fn validate_no_ctl(field: &str, value: &str) -> io::Result<()> {
    if value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == b'\0')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid control character in HTTP {field}"),
        ));
    }
    Ok(())
}

fn validate_request_target(method: &str, path: &str) -> io::Result<()> {
    if method.is_empty()
        || !method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid HTTP method: {method:?}"),
        ));
    }
    if path.is_empty()
        || !path.starts_with('/')
        || path
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\r' || b == b'\n')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid HTTP request path: {path:?}"),
        ));
    }
    Ok(())
}

fn http1_tls_client_config() -> io::Result<Arc<ClientConfig>> {
    let base = crate::pg_archive::system_tls_client_config()?;
    let mut cfg = (*base).clone();
    // Explicitly negotiate HTTP/1.1 over ALPN so raw HTTP/1.1 framing is always valid.
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Send a single HTTP/1.1 request over a local Unix domain socket (used for `ALAKIR_SOCK`).
pub async fn http_request_unix(
    sock_path: &Path,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> io::Result<HttpResponse> {
    validate_request_target(method, path)?;
    let stream = tokio::time::timeout(Duration::from_secs(10), UnixStream::connect(sock_path))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "unix socket connect timed out"))??;
    tokio::time::timeout(
        Duration::from_secs(60),
        http_roundtrip_stream(stream, "localhost", method, path, body, None, &[]),
    )
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "unix socket HTTP request timed out",
        )
    })?
}

pub async fn http_request(
    addr: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> io::Result<HttpResponse> {
    http_request_with_auth(addr, method, path, body, None).await
}

pub async fn http_request_with_auth(
    addr: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    bearer_token: Option<&str>,
) -> io::Result<HttpResponse> {
    http_request_with_headers(addr, method, path, body, bearer_token, &[]).await
}

/// Parse an API endpoint address (`host:port`, `http://host[:port]`, or `https://host[:port]`)
/// into `(use_tls, connect_host, connect_port, host_header)`.
pub(crate) fn parse_http_endpoint(addr: &str) -> io::Result<(bool, String, u16, String)> {
    let trimmed = addr.trim().trim_end_matches('/');
    validate_no_ctl("endpoint", trimmed)?;
    let (use_tls, rest) = if trimmed.len() >= 8 && trimmed[..8].eq_ignore_ascii_case("https://") {
        (true, &trimmed[8..])
    } else if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("http://") {
        (false, &trimmed[7..])
    } else {
        (false, trimmed)
    };
    // Strip any trailing path if caller passed e.g. `https://example.com/v1`.
    let authority = rest.split('/').next().unwrap_or(rest);
    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| b <= 0x20 || b == b'@' || b == b'?' || b == b'#')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid HTTP endpoint authority: {addr:?}"),
        ));
    }
    let default_port = if use_tls { 443 } else { 80 };
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_bracket.split_once(']') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("malformed IPv6 endpoint: {addr:?}"),
            ));
        };
        if ipv6.is_empty() || ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid IPv6 address in endpoint: {addr:?}"),
            ));
        }
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid port in endpoint: {addr:?}"),
                )
            })?
        } else if tail.is_empty() {
            default_port
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("malformed IPv6 endpoint: {addr:?}"),
            ));
        };
        (ipv6.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        // Reject unbracketed IPv6 (contains additional `:`) or empty host (`:7400`).
        if h.is_empty() || h.contains(':') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid host in endpoint (bracket IPv6 literals): {addr:?}"),
            ));
        }
        let port = p.parse::<u16>().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid port in endpoint: {addr:?}"),
            )
        })?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("empty host in endpoint: {addr:?}"),
        ));
    }
    Ok((use_tls, host, port, authority.to_string()))
}

/// Percent-encode a URL path segment or query value (RFC 3986 unreserved characters pass through).
pub fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

async fn http_roundtrip_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    host_header: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    bearer_token: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> io::Result<HttpResponse> {
    validate_request_target(method, path)?;
    validate_no_ctl("host", host_header)?;
    if let Some(t) = bearer_token {
        validate_no_ctl("authorization token", t)?;
    }
    for (k, v) in extra_headers {
        validate_no_ctl("header name", k)?;
        validate_no_ctl("header value", v)?;
    }

    let payload = body.unwrap_or(&[]);
    let auth_line = bearer_token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let mut extra_lines = String::new();
    for (k, v) in extra_headers {
        extra_lines.push_str(&format!("{k}: {v}\r\n"));
    }
    let header = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\n{auth_line}{extra_lines}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    let mut buf = Vec::with_capacity(header.len() + payload.len());
    buf.extend_from_slice(header.as_bytes());
    buf.extend_from_slice(payload);
    stream.write_all(&buf).await?;
    stream.flush().await?;

    let mut reader = BufReader::new(stream);
    // Loop past any 1xx informational responses (e.g. 100 Continue, 103 Early Hints).
    let (status, hdrs) = loop {
        let Some(status_line) = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES).await? else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "empty HTTP response",
            ));
        };
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("bad http status: {}", status_line.trim()),
                )
            })?;
        let hdrs = read_headers(&mut reader).await?;
        if !(100..200).contains(&status) {
            break (status, hdrs);
        }
    };

    let mut resp_body = Vec::new();
    if !method.eq_ignore_ascii_case("HEAD") && status != 204 && status != 304 {
        if hdrs.chunked {
            resp_body = read_chunked_body(&mut reader, MAX_HTTP_RESPONSE_BYTES).await?;
        } else {
            match hdrs.content_length {
                Some(len) => {
                    if len > MAX_HTTP_RESPONSE_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "HTTP response Content-Length {len} exceeds limit {MAX_HTTP_RESPONSE_BYTES}"
                            ),
                        ));
                    }
                    if len > 0 {
                        read_incremental_exact(&mut reader, len, &mut resp_body).await?;
                    }
                }
                None => {
                    resp_body = read_bounded_to_end(&mut reader, MAX_HTTP_RESPONSE_BYTES).await?;
                }
            }
        }
    }

    Ok(HttpResponse {
        status,
        content_type: "application/json",
        body: resp_body,
        head_content_length: if method.eq_ignore_ascii_case("HEAD") {
            hdrs.content_length.map(|n| n as u64)
        } else {
            None
        },
        extra_headers: hdrs.headers.into_iter().collect(),
        cache_control: None,
    })
}

async fn connect_http_stream(addr: &str) -> io::Result<(Box<dyn AsyncReadWriteUnpin>, String)> {
    let (use_tls, host, port, host_header) = parse_http_endpoint(addr)?;
    let connect_target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let stream = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&connect_target))
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("connect {connect_target} timed out"),
            )
        })??;
    let _ = stream.set_nodelay(true);

    if use_tls {
        let tls_cfg = http1_tls_client_config()?;
        let server_name = ServerName::try_from(host.clone()).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid TLS server name {host:?}: {e}"),
            )
        })?;
        let tls_stream = tokio::time::timeout(
            Duration::from_secs(10),
            TlsConnector::from(tls_cfg).connect(server_name, stream),
        )
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("TLS handshake {connect_target} timed out"),
            )
        })??;
        Ok((Box::new(tls_stream), host_header))
    } else {
        Ok((Box::new(stream), host_header))
    }
}

pub trait AsyncReadWriteUnpin: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWriteUnpin for T {}

/// Open a TLS-capable HTTP/1.1 Server-Sent Events (SSE) stream and return a buffered reader
/// positioned right after the HTTP response headers (verifying a 2xx status).
pub async fn open_http_sse_stream(
    addr: &str,
    path: &str,
    bearer_token: Option<&str>,
) -> io::Result<BufReader<Box<dyn AsyncReadWriteUnpin>>> {
    validate_request_target("GET", path)?;
    if let Some(t) = bearer_token {
        validate_no_ctl("authorization token", t)?;
    }
    let (mut stream, host_header) = connect_http_stream(addr).await?;
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nAccept: text/event-stream\r\nConnection: close\r\n"
    );
    if let Some(tok) = bearer_token {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    tokio::time::timeout(Duration::from_secs(15), async {
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SSE request write timed out"))??;

    let mut reader = BufReader::new(stream);
    let status = tokio::time::timeout(Duration::from_secs(15), async {
        let Some(status_line) = read_bounded_line(&mut reader, MAX_HEADER_LINE_BYTES).await? else {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "empty SSE response",
            ));
        };
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("bad SSE status line: {}", status_line.trim()),
                )
            })?;
        let _ = read_headers(&mut reader).await?;
        Ok(status)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SSE response headers timed out"))??;

    if !(200..300).contains(&status) {
        return Err(io::Error::other(format!(
            "SSE endpoint returned HTTP {status}"
        )));
    }
    Ok(reader)
}

pub async fn http_request_with_headers(
    addr: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    bearer_token: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> io::Result<HttpResponse> {
    let (stream, host_header) = connect_http_stream(addr).await?;
    let io_timeout = if path.starts_with("/nix-cache/")
        || (path.starts_with("/v1/databases/") && path.ends_with("/wal"))
        || body.is_some_and(|b| b.len() > 1024 * 1024)
    {
        Duration::from_secs(180)
    } else {
        Duration::from_secs(60)
    };
    tokio::time::timeout(
        io_timeout,
        http_roundtrip_stream(
            stream,
            &host_header,
            method,
            path,
            body,
            bearer_token,
            extra_headers,
        ),
    )
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("HTTP request to {addr}{path} timed out"),
        )
    })?
}

#[cfg(test)]
mod tests {
    use super::{ct_eq, parse_http_endpoint, validate_request_target};

    #[test]
    fn test_ct_eq() {
        assert!(ct_eq("secret-token-123", "secret-token-123"));
        assert!(!ct_eq("secret-token-123", "secret-token-124"));
        assert!(!ct_eq("short", "much-longer-secret"));
        assert!(ct_eq("", ""));
    }

    #[test]
    fn test_parse_http_endpoint_variants() {
        assert_eq!(
            parse_http_endpoint("127.0.0.1:7400").unwrap(),
            (false, "127.0.0.1".into(), 7400, "127.0.0.1:7400".into())
        );
        assert_eq!(
            parse_http_endpoint("http://10.20.1.5:7400/").unwrap(),
            (false, "10.20.1.5".into(), 7400, "10.20.1.5:7400".into())
        );
        assert_eq!(
            parse_http_endpoint("https://alakir.dziban.net").unwrap(),
            (
                true,
                "alakir.dziban.net".into(),
                443,
                "alakir.dziban.net".into()
            )
        );
        assert_eq!(
            parse_http_endpoint("HTTPS://alakir.dziban.net:8443/").unwrap(),
            (
                true,
                "alakir.dziban.net".into(),
                8443,
                "alakir.dziban.net:8443".into()
            )
        );
        assert_eq!(
            parse_http_endpoint("https://[::1]:8443").unwrap(),
            (true, "::1".into(), 8443, "[::1]:8443".into())
        );

        // Malformed / injection variants must be rejected.
        for bad in [
            "",
            "::1",
            "https://:443",
            "https://user@example.com",
            "https://example.com?foo=bar",
            "https://example.com#frag",
            "https://example.com\r\nX-Injected: 1",
            "http://[::1",
        ] {
            assert!(
                parse_http_endpoint(bad).is_err(),
                "expected error for {bad:?}"
            );
        }
    }

    #[test]
    fn test_validate_request_target_rejects_crlf_and_spaces() {
        assert!(validate_request_target("GET", "/v1/state").is_ok());
        assert!(validate_request_target("GET", "/v1/logs?q=foo%20bar").is_ok());
        assert!(validate_request_target("GET", "/v1/logs?q=foo bar").is_err());
        assert!(validate_request_target("GET", "/v1/state\r\nX-Evil: 1").is_err());
        assert!(validate_request_target("GET /evil", "/").is_err());
        assert!(validate_request_target("POST", "relative").is_err());
    }

    #[tokio::test]
    async fn test_http_head_rejects_cl_te_duplicate_cl_and_oversized_line() {
        use tokio::io::{AsyncWriteExt, BufReader};

        // Both Transfer-Encoding and Content-Length -> rejected.
        let (mut c, mut s) = tokio::io::duplex(4096);
        c.write_all(
            b"POST /v1/state HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n",
        )
        .await
        .unwrap();
        drop(c);
        let mut r = BufReader::new(&mut s);
        assert!(super::read_http_request_head(&mut r).await.is_err());

        // Conflicting duplicate Content-Length -> rejected.
        let (mut c, mut s) = tokio::io::duplex(4096);
        c.write_all(b"POST /v1/state HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\n")
            .await
            .unwrap();
        drop(c);
        let mut r = BufReader::new(&mut s);
        assert!(super::read_http_request_head(&mut r).await.is_err());

        // Oversized header line (> 8 KiB) -> rejected.
        let (mut c, mut s) = tokio::io::duplex(32 * 1024);
        let huge = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(9000));
        c.write_all(huge.as_bytes()).await.unwrap();
        drop(c);
        let mut r = BufReader::new(&mut s);
        assert!(super::read_http_request_head(&mut r).await.is_err());
    }

    #[tokio::test]
    async fn test_html_response_includes_security_headers() {
        use tokio::io::AsyncReadExt;
        let (mut c, mut s) = tokio::io::duplex(4096);
        let resp = super::HttpResponse::html(200, b"<h1>hi</h1>".to_vec());
        super::write_http_response_stream(&mut s, &resp)
            .await
            .unwrap();
        drop(s);
        let mut out = String::new();
        c.read_to_string(&mut out).await.unwrap();
        assert!(out.contains("X-Frame-Options: DENY"));
        assert!(out.contains("X-Content-Type-Options: nosniff"));
        assert!(out.contains("Content-Security-Policy:"));
        assert!(out.contains("script-src 'self';"));
        assert!(!out.contains("script-src 'self' 'unsafe-inline'"));
    }
}
