use std::collections::BTreeMap;
use std::io;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::{TcpStream, UnixStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;

pub const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Larger body limit dedicated to Nix binary cache NAR uploads (`PUT /nix-cache/nar/...`).
pub const MAX_NIX_NAR_BODY_BYTES: usize = 512 * 1024 * 1024;
/// Larger body limit for internal Mini-Neon WAL forwarding (`POST /v1/databases/.../wal`),
/// matching `peer::MAX_FRAME_BYTES` so large DML/DDL batches never trip the generic 16 MiB cap.
pub const MAX_WAL_HTTP_BODY_BYTES: usize = 128 * 1024 * 1024;
/// Cap for unauthenticated endpoints (`/v1/join`, `/v1/ci/webhooks/github`).
pub const MAX_UNAUTH_BODY_BYTES: usize = 1024 * 1024;
const MAX_HTTP_LINE_BYTES: usize = 8 * 1024;
const MAX_HTTP_HEADER_COUNT: usize = 100;
const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;

/// Parsed HTTP request head (read before body allocation so auth can run pre-body).
#[derive(Debug, Clone)]
pub struct HttpHead {
    pub method: String,
    pub path: String,
    pub auth_token: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub(crate) content_length: Option<usize>,
    pub(crate) chunked: bool,
    pub(crate) expect_continue: bool,
}

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub auth_token: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
    /// Optional explicit `Content-Length` override for `HEAD` responses (body remains empty).
    pub head_content_length: Option<u64>,
}

impl HttpResponse {
    pub fn json<T: serde::Serialize>(status: u16, value: &T) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            content_type: "application/json",
            body,
            head_content_length: None,
        }
    }

    pub fn html(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            content_type: "text/html; charset=utf-8",
            body: body.into(),
            head_content_length: None,
        }
    }

    pub fn text(status: u16, content_type: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            content_type,
            body: body.into(),
            head_content_length: None,
        }
    }

    pub fn bytes(status: u16, content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type,
            body,
            head_content_length: None,
        }
    }

    pub fn head(status: u16, content_type: &'static str, content_length: u64) -> Self {
        Self {
            status,
            content_type,
            body: Vec::new(),
            head_content_length: Some(content_length),
        }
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

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> io::Result<String> {
    let mut buf = Vec::new();
    let mut limited = reader.take((max_len + 1) as u64);
    let n = limited.read_until(b'\n', &mut buf).await?;
    if n > max_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("HTTP line exceeds {max_len} bytes"),
        ));
    }
    String::from_utf8(buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 HTTP header line"))
}

async fn read_headers<R: AsyncBufRead + Unpin>(reader: &mut R) -> io::Result<ParsedHeaders> {
    let mut hdrs = ParsedHeaders::default();
    let mut count = 0usize;
    let mut total_bytes = 0usize;
    loop {
        let line = read_bounded_line(reader, MAX_HTTP_LINE_BYTES).await?;
        if line.is_empty() || line == "\r\n" || line == "\n" {
            break;
        }
        count += 1;
        total_bytes = total_bytes.saturating_add(line.len());
        if count > MAX_HTTP_HEADER_COUNT || total_bytes > MAX_HTTP_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many or too large HTTP headers",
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
                        "conflicting duplicate content-length headers",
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

async fn read_chunked_body<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let size_line = read_bounded_line(reader, MAX_HTTP_LINE_BYTES).await?;
        if size_line.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF in chunked body",
            ));
        }
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        if chunk_len == 0 {
            // Drain trailing CRLF / trailer headers until empty line.
            for _ in 0..MAX_HTTP_HEADER_COUNT {
                let trailer = read_bounded_line(reader, MAX_HTTP_LINE_BYTES).await?;
                if trailer.is_empty() || trailer == "\r\n" || trailer == "\n" {
                    break;
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("chunked request body exceeds limit {max_bytes}"),
            ));
        }
        let mut taken = reader.take(chunk_len as u64);
        let n = taken.read_to_end(&mut out).await?;
        if n != chunk_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected EOF inside chunk",
            ));
        }
        let _ = read_bounded_line(reader, MAX_HTTP_LINE_BYTES).await?;
    }
    Ok(out)
}

/// Read only the bounded HTTP request line and headers without allocating/reading any body.
pub async fn read_http_head_stream<S: AsyncRead + Unpin>(
    reader: &mut BufReader<&mut S>,
) -> io::Result<HttpHead> {
    let request_line = read_bounded_line(reader, MAX_HTTP_LINE_BYTES).await?;
    if request_line.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty request",
        ));
    }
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
    Ok(HttpHead {
        method,
        path,
        auth_token: hdrs.auth_token,
        headers: hdrs.headers,
        content_length: hdrs.content_length,
        chunked: hdrs.chunked,
        expect_continue: hdrs.expect_continue,
    })
}

/// Read the HTTP body corresponding to an already-parsed [`HttpHead`], growing the buffer
/// incrementally as bytes arrive (never pre-allocating `content_length` up front).
pub async fn read_http_body_stream<S: AsyncRead + AsyncWrite + Unpin>(
    reader: &mut BufReader<&mut S>,
    head: HttpHead,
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
        let mut buf = Vec::with_capacity(content_length.min(64 * 1024));
        if content_length > 0 {
            let mut taken = reader.take(content_length as u64);
            let n = taken.read_to_end(&mut buf).await?;
            if n != content_length {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF reading request body",
                ));
            }
        }
        buf
    };

    Ok(HttpRequest {
        method: head.method,
        path: head.path,
        auth_token: head.auth_token,
        headers: head.headers,
        body,
    })
}

pub fn max_body_for_path(path: &str) -> usize {
    if path.starts_with("/nix-cache/nar/") {
        MAX_NIX_NAR_BODY_BYTES
    } else if path.starts_with("/v1/databases/") && path.ends_with("/wal") {
        MAX_WAL_HTTP_BODY_BYTES
    } else {
        MAX_HTTP_BODY_BYTES
    }
}

pub async fn read_http_request(stream: &mut TcpStream) -> io::Result<HttpRequest> {
    read_http_request_stream(stream).await
}

pub async fn read_http_request_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> io::Result<HttpRequest> {
    let mut reader = BufReader::new(stream);
    let head = read_http_head_stream(&mut reader).await?;
    let max_body = max_body_for_path(&head.path);
    read_http_body_stream(&mut reader, head, max_body).await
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
        503 => "Service Unavailable",
        _ => "Error",
    };
    let content_len = resp.head_content_length.unwrap_or(resp.body.len() as u64);
    let security_headers = if resp.content_type.starts_with("text/html") {
        "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'\r\n"
    } else {
        "X-Content-Type-Options: nosniff\r\n"
    };
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n",
        resp.status, reason, resp.content_type, content_len, security_headers
    );
    let mut buf = Vec::with_capacity(header.len() + resp.body.len());
    buf.extend_from_slice(header.as_bytes());
    if resp.head_content_length.is_none() {
        buf.extend_from_slice(&resp.body);
    }
    stream.write_all(&buf).await?;
    stream.flush().await
}

/// Send a single HTTP/1.1 request over a local Unix domain socket (used for `ALAKIR_SOCK`).
pub async fn http_request_unix(
    sock_path: &Path,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> io::Result<HttpResponse> {
    let mut stream = UnixStream::connect(sock_path).await?;
    let payload = body.unwrap_or(&[]);
    let header = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(header.as_bytes()).await?;
    if !payload.is_empty() {
        stream.write_all(payload).await?;
    }
    stream.flush().await?;

    let mut reader = BufReader::new(&mut stream);
    let mut status_line = String::new();
    let n = reader.read_line(&mut status_line).await?;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "empty response from unix socket",
        ));
    }
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid status line"))?;
    let hdrs = read_headers(&mut reader).await?;
    let mut resp_body = Vec::new();
    if !method.eq_ignore_ascii_case("HEAD") {
        if let Some(len) = hdrs.content_length {
            resp_body.resize(len, 0);
            if len > 0 {
                reader.read_exact(&mut resp_body).await?;
            }
        } else {
            reader.read_to_end(&mut resp_body).await?;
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
    })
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
    let (use_tls, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        (false, trimmed)
    };
    // Strip any trailing path if caller passed e.g. `https://example.com/v1`.
    let authority = rest.split('/').next().unwrap_or(rest);
    if authority.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("empty HTTP endpoint address: {addr:?}"),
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

fn reject_crlf(s: &str, field: &str) -> io::Result<()> {
    if s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("forbidden control character in HTTP {field}"),
        ));
    }
    Ok(())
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
    reject_crlf(method, "method")?;
    reject_crlf(path, "path")?;
    reject_crlf(host_header, "host")?;
    if let Some(t) = bearer_token {
        reject_crlf(t, "authorization")?;
    }
    for (k, v) in extra_headers {
        reject_crlf(k, "header name")?;
        reject_crlf(v, "header value")?;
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
    let status_line = read_bounded_line(&mut reader, MAX_HTTP_LINE_BYTES).await?;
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
    let mut resp_body = Vec::new();
    if !method.eq_ignore_ascii_case("HEAD") {
        if hdrs.chunked {
            resp_body = read_chunked_body(&mut reader, MAX_NIX_NAR_BODY_BYTES).await?;
        } else {
            match hdrs.content_length {
                Some(len) => {
                    if len > MAX_NIX_NAR_BODY_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("response body {len} exceeds limit"),
                        ));
                    }
                    if len > 0 {
                        let mut taken = reader.take(len as u64);
                        let n = taken.read_to_end(&mut resp_body).await?;
                        if n != len {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated HTTP response body",
                            ));
                        }
                    }
                }
                None => {
                    let mut taken = reader.take((MAX_NIX_NAR_BODY_BYTES + 1) as u64);
                    taken.read_to_end(&mut resp_body).await?;
                    if resp_body.len() > MAX_NIX_NAR_BODY_BYTES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "response body exceeds limit",
                        ));
                    }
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
    })
}

pub async fn http_request_with_headers(
    addr: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    bearer_token: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> io::Result<HttpResponse> {
    let (use_tls, host, port, host_header) = parse_http_endpoint(addr)?;
    let connect_target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let stream = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        TcpStream::connect(&connect_target),
    )
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("connect {connect_target} timed out"),
        )
    })??;
    let _ = stream.set_nodelay(true);

    if use_tls {
        let tls_cfg = crate::pg_archive::system_tls_client_config()?;
        let server_name = ServerName::try_from(host.clone()).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid TLS server name {host:?}: {e}"),
            )
        })?;
        let tls_stream = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            TlsConnector::from(tls_cfg).connect(server_name, stream),
        )
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("TLS handshake {connect_target} timed out"),
            )
        })??;
        http_roundtrip_stream(
            tls_stream,
            &host_header,
            method,
            path,
            body,
            bearer_token,
            extra_headers,
        )
        .await
    } else {
        http_roundtrip_stream(
            stream,
            &host_header,
            method,
            path,
            body,
            bearer_token,
            extra_headers,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::parse_http_endpoint;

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
            parse_http_endpoint("https://alakir.dziban.net:8443/").unwrap(),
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
        assert!(super::read_http_head_stream(&mut r).await.is_err());

        // Conflicting duplicate Content-Length -> rejected.
        let (mut c, mut s) = tokio::io::duplex(4096);
        c.write_all(b"POST /v1/state HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\n")
            .await
            .unwrap();
        drop(c);
        let mut r = BufReader::new(&mut s);
        assert!(super::read_http_head_stream(&mut r).await.is_err());

        // Oversized header line (> 8 KiB) -> rejected.
        let (mut c, mut s) = tokio::io::duplex(32 * 1024);
        let huge = format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(9000));
        c.write_all(huge.as_bytes()).await.unwrap();
        drop(c);
        let mut r = BufReader::new(&mut s);
        assert!(super::read_http_head_stream(&mut r).await.is_err());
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
    }
}
