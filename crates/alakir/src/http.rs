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

async fn read_headers<R: AsyncBufRead + Unpin>(reader: &mut R) -> io::Result<ParsedHeaders> {
    let mut hdrs = ParsedHeaders::default();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k_lower = k.trim().to_ascii_lowercase();
            let v_trim = v.trim();
            if hdrs.headers.len() < 128 && k_lower != "authorization" {
                hdrs.headers.insert(k_lower.clone(), v_trim.to_string());
            }
            if k_lower == "content-length" {
                let len: usize = v_trim.parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid content-length")
                })?;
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
    Ok(hdrs)
}

async fn read_chunked_body<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader.read_line(&mut size_line).await?;
        if n == 0 {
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
            loop {
                let mut trailer = String::new();
                let tn = reader.read_line(&mut trailer).await?;
                if tn == 0 || trailer == "\r\n" || trailer == "\n" {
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
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader.read_exact(&mut out[start..]).await?;
        let mut crlf = String::new();
        let _ = reader.read_line(&mut crlf).await?;
    }
    Ok(out)
}

pub async fn read_http_request(stream: &mut TcpStream) -> io::Result<HttpRequest> {
    read_http_request_stream(stream).await
}

pub async fn read_http_request_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> io::Result<HttpRequest> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line).await?;
    if n == 0 {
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

    let hdrs = read_headers(&mut reader).await?;
    let max_body = if path.starts_with("/nix-cache/nar/") {
        MAX_NIX_NAR_BODY_BYTES
    } else if path.starts_with("/v1/databases/") && path.ends_with("/wal") {
        MAX_WAL_HTTP_BODY_BYTES
    } else {
        MAX_HTTP_BODY_BYTES
    };
    if hdrs.expect_continue {
        reader
            .get_mut()
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await?;
        reader.get_mut().flush().await?;
    }

    let body = if hdrs.chunked {
        read_chunked_body(&mut reader, max_body).await?
    } else {
        let content_length = hdrs.content_length.unwrap_or(0);
        if content_length > max_body {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("request body {content_length} exceeds limit {max_body}"),
            ));
        }
        let mut buf = vec![0u8; content_length];
        if content_length > 0 {
            reader.read_exact(&mut buf).await?;
        }
        buf
    };

    Ok(HttpRequest {
        method,
        path,
        auth_token: hdrs.auth_token,
        headers: hdrs.headers,
        body,
    })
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
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp.status, reason, resp.content_type, content_len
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

async fn http_roundtrip_stream<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    host_header: &str,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    bearer_token: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> io::Result<HttpResponse> {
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
    let mut status_line = String::new();
    reader.read_line(&mut status_line).await?;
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
                    resp_body.resize(len, 0);
                    if len > 0 {
                        reader.read_exact(&mut resp_body).await?;
                    }
                }
                None => {
                    reader.read_to_end(&mut resp_body).await?;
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
}
