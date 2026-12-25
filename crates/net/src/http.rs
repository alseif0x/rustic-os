// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` HTTP/1.1 client request encoder, response parser, URL parser,
//! and `ADR-0002` egress-policy redirect validator.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::NetError;
use crate::inflate::{inflate_gzip, inflate_raw, inflate_zlib};
use crate::policy::{EgressPolicy, Protocol, normalize_host, parse_ipv4_literal};

/// Maximum accepted HTTP response header block size (64 KiB).
pub const MAX_HTTP_HEADER_BYTES: usize = 65_536;
/// Maximum accepted HTTP response body size (16 MiB).
pub const MAX_HTTP_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum length of a single chunk-size + extension line (1 KiB).
const MAX_CHUNK_LINE_BYTES: usize = 1024;
/// Maximum number of chunked trailer header lines accepted.
const MAX_TRAILER_LINES: usize = 64;

/// Supported HTTP/1.1 client methods.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
}

impl HttpMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}

/// Outbound HTTP/1.1 client request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: HttpMethod,
    pub host: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    /// Constructs a simple HTTP/1.1 `GET` request.
    pub fn get(host: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            method: HttpMethod::Get,
            host: host.into(),
            path: path.into(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    /// Constructs an HTTP/1.1 `POST` request with `Content-Type` and body bytes.
    pub fn post(
        host: impl Into<String>,
        path: impl Into<String>,
        content_type: impl Into<String>,
        body: Vec<u8>,
    ) -> Self {
        Self {
            method: HttpMethod::Post,
            host: host.into(),
            path: path.into(),
            headers: alloc::vec![("Content-Type".to_string(), content_type.into())],
            body,
        }
    }
}

/// Decoded HTTP/1.1 response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Looks up the first header matching `name` (ASCII case-insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Yields every header value matching `name` (ASCII case-insensitive), e.g. `Set-Cookie`.
    pub fn headers_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Returns `true` for standard HTTP 3xx redirect status codes.
    pub const fn is_redirect(&self) -> bool {
        matches!(self.status, 301 | 302 | 303 | 307 | 308)
    }
}

/// Parsed HTTP or HTTPS destination URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedUrl {
    pub protocol: Protocol,
    pub host: String,
    pub ip: Option<[u8; 4]>,
    pub port: u16,
    pub path: String,
}

/// Encodes `req` into canonical HTTP/1.1 wire bytes (`Connection: close` by default).
pub fn encode_http_request(req: &HttpRequest) -> Vec<u8> {
    let path = if req.path.is_empty() {
        "/"
    } else {
        req.path.as_str()
    };
    let mut out = Vec::with_capacity(128 + req.body.len());
    let start_line = format!(
        "{} {} HTTP/1.1\r\n",
        req.method.as_str(),
        sanitize_line(path)
    );
    out.extend_from_slice(start_line.as_bytes());

    let has_host = req
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("host"));
    if !has_host {
        let host_hdr = if req.host.contains(':') && !req.host.starts_with('[') {
            format!("[{}]", sanitize_line(&req.host))
        } else {
            sanitize_line(&req.host)
        };
        let line = format!("Host: {host_hdr}\r\n");
        out.extend_from_slice(line.as_bytes());
    }

    let has_conn = req
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("connection"));
    if !has_conn {
        out.extend_from_slice(b"Connection: close\r\n");
    }

    let has_ua = req
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("user-agent"));
    if !has_ua {
        out.extend_from_slice(b"User-Agent: RusticBrowser/0.1 (RusticOS; x86_64)\r\n");
    }

    let has_accept = req
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("accept"));
    if !has_accept {
        out.extend_from_slice(b"Accept: text/html,application/xhtml+xml,image/*,*/*;q=0.8\r\n");
    }

    let has_accept_enc = req
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"));
    if !has_accept_enc {
        out.extend_from_slice(b"Accept-Encoding: gzip, deflate\r\n");
    }

    let has_len = req
        .headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
    if !has_len && (req.method == HttpMethod::Post || !req.body.is_empty()) {
        let line = format!("Content-Length: {}\r\n", req.body.len());
        out.extend_from_slice(line.as_bytes());
    }

    for (k, v) in &req.headers {
        let line = format!("{}: {}\r\n", sanitize_line(k), sanitize_line(v));
        out.extend_from_slice(line.as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&req.body);
    out
}

/// Parses an HTTP/1.1 response buffer.
///
/// - For `Content-Length` responses: returns `Ok(None)` until all declared bytes arrive.
/// - For `Transfer-Encoding: chunked` responses: returns `Ok(None)` until the terminating
///   `0\r\n` chunk and final CRLF arrive.
/// - For close-delimited responses (no `Content-Length`, no `Transfer-Encoding`): treats
///   `raw` as EOF-delimited and returns the remaining bytes as the response body.
///
/// Streaming callers that have not observed EOF yet may call [`parse_http_response_streaming`].
pub fn parse_http_response(raw: &[u8]) -> Result<Option<HttpResponse>, NetError> {
    parse_http_response_streaming(raw, true)
}

/// Parses an HTTP/1.1 response buffer with an explicit `eof` flag for close-delimited bodies.
pub fn parse_http_response_streaming(
    raw: &[u8],
    eof: bool,
) -> Result<Option<HttpResponse>, NetError> {
    Ok(parse_http_response_streaming_framed(raw, eof)?.map(|(resp, _, _)| resp))
}

/// Parses an HTTP/1.1 response buffer, returning `(response, bytes_consumed, keep_alive_eligible)`
/// so persistent HTTP/1.1 keep-alive connection pools know exact message boundaries and whether
/// the peer permitted connection reuse (`Connection: close` or close-delimited bodies disable reuse).
pub fn parse_http_response_streaming_framed(
    raw: &[u8],
    eof: bool,
) -> Result<Option<(HttpResponse, usize, bool)>, NetError> {
    let Some(header_split) = find_crlf_crlf(raw) else {
        if raw.len() > MAX_HTTP_HEADER_BYTES {
            return Err(NetError::HttpFormat);
        }
        return Ok(None);
    };
    if header_split > MAX_HTTP_HEADER_BYTES {
        return Err(NetError::HttpFormat);
    }

    let head_bytes = &raw[..header_split];
    let head_str = core::str::from_utf8(head_bytes).map_err(|_| NetError::HttpFormat)?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or(NetError::HttpFormat)?;
    let status = parse_status_line(status_line)?;

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut content_encoding: Option<&str> = None;
    let mut conn_close = false;

    for line in lines {
        if line.is_empty() {
            return Err(NetError::HttpFormat);
        }
        let Some((name_raw, val_raw)) = line.split_once(':') else {
            return Err(NetError::HttpFormat);
        };
        let name = name_raw.trim_matches(|c| c == ' ' || c == '\t');
        if name.is_empty() || !name.bytes().all(is_http_token_byte) {
            return Err(NetError::HttpFormat);
        }
        let val = val_raw.trim_matches(|c| c == ' ' || c == '\t');
        if val.bytes().any(|b| b < 0x20 && b != b'\t' || b == 0x7f) {
            return Err(NetError::HttpFormat);
        }

        if name.eq_ignore_ascii_case("content-length") {
            let parsed = parse_decimal_usize(val)?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(NetError::HttpFormat);
            }
            if parsed > MAX_HTTP_BODY_BYTES {
                return Err(NetError::HttpFormat);
            }
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && val
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
        {
            is_chunked = true;
        } else if name.eq_ignore_ascii_case("content-encoding") {
            content_encoding = Some(val);
        } else if name.eq_ignore_ascii_case("connection")
            && val
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
        {
            conn_close = true;
        }

        headers.push((name.to_string(), val.to_string()));
    }

    let body_start = header_split + 4;
    let body_raw = &raw[body_start..];

    // Responses that cannot carry a message body per RFC 9112.
    if (100..200).contains(&status) || status == 204 || status == 304 {
        return Ok(Some((
            HttpResponse {
                status,
                headers,
                body: Vec::new(),
            },
            body_start,
            !conn_close,
        )));
    }

    let (wire_body, body_consumed, framed) = if is_chunked {
        let Some((body, used)) = decode_chunked_body_with_len(body_raw)? else {
            return Ok(None);
        };
        (body, used, true)
    } else if let Some(expected) = content_length {
        if body_raw.len() < expected {
            return Ok(None);
        }
        (body_raw[..expected].to_vec(), expected, true)
    } else {
        if !eof {
            return Ok(None);
        }
        if body_raw.len() > MAX_HTTP_BODY_BYTES {
            return Err(NetError::HttpFormat);
        }
        (body_raw.to_vec(), body_raw.len(), false)
    };

    let body = decode_content_encoding(&wire_body, content_encoding)?;
    Ok(Some((
        HttpResponse {
            status,
            headers,
            body,
        },
        body_start + body_consumed,
        framed && !conn_close,
    )))
}

fn decode_content_encoding(raw: &[u8], encoding: Option<&str>) -> Result<Vec<u8>, NetError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let Some(enc_raw) = encoding else {
        return Ok(raw.to_vec());
    };
    let mut buf = raw.to_vec();
    // Per RFC 9110 §8.4, multiple comma-separated content codings are applied in order
    // and must be decoded in reverse order.
    let codings: Vec<&str> = enc_raw
        .split(',')
        .map(str::trim)
        .filter(|tok| !tok.is_empty())
        .collect();
    for enc in codings.into_iter().rev() {
        if enc.eq_ignore_ascii_case("identity") {
            continue;
        } else if enc.eq_ignore_ascii_case("gzip") || enc.eq_ignore_ascii_case("x-gzip") {
            buf = inflate_gzip(&buf, MAX_HTTP_BODY_BYTES).map_err(|_| NetError::HttpFormat)?;
        } else if enc.eq_ignore_ascii_case("deflate") {
            // Real HTTP servers emit either RFC 1950 zlib or raw RFC 1951 DEFLATE for `deflate`.
            buf = inflate_zlib(&buf, MAX_HTTP_BODY_BYTES)
                .or_else(|_| inflate_raw(&buf, MAX_HTTP_BODY_BYTES))
                .map_err(|_| NetError::HttpFormat)?;
        } else {
            return Err(NetError::HttpFormat);
        }
    }
    Ok(buf)
}

/// Parses an `http://` or `https://` URL into protocol, host, optional IPv4 literal, port, and path.
pub fn parse_url(url: &str) -> Result<ParsedUrl, NetError> {
    if url.is_empty() || url.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(NetError::HttpFormat);
    }
    let (protocol, default_port, rest) = if let Some(r) = strip_scheme_ci(url, "https://") {
        (Protocol::Https, 443u16, r)
    } else if let Some(r) = strip_scheme_ci(url, "http://") {
        (Protocol::Tcp, 80u16, r)
    } else {
        return Err(NetError::HttpFormat);
    };

    // Strip any fragment (#...) before splitting authority and path.
    let before_frag = rest.split('#').next().unwrap_or(rest);
    let (authority, path) = match before_frag.find(['/', '?']) {
        Some(idx) if before_frag.as_bytes()[idx] == b'/' => {
            (&before_frag[..idx], before_frag[idx..].to_string())
        }
        Some(idx) => {
            let mut p = String::from("/");
            p.push_str(&before_frag[idx..]);
            (&before_frag[..idx], p)
        }
        None => (before_frag, String::from("/")),
    };

    if authority.is_empty() || authority.contains('@') {
        return Err(NetError::HttpFormat);
    }

    let (host_str, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let (v6_inner, tail) = after_open.split_once(']').ok_or(NetError::HttpFormat)?;
        if crate::ipv6::parse_ipv6_literal(v6_inner).is_none() {
            return Err(NetError::HttpFormat);
        }
        let p = if tail.is_empty() {
            default_port
        } else if let Some(port_str) = tail.strip_prefix(':') {
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(NetError::HttpFormat);
            }
            let parsed = port_str.parse::<u16>().map_err(|_| NetError::HttpFormat)?;
            if parsed == 0 {
                return Err(NetError::HttpFormat);
            }
            parsed
        } else {
            return Err(NetError::HttpFormat);
        };
        return Ok(ParsedUrl {
            protocol,
            host: v6_inner.to_ascii_lowercase(),
            ip: None,
            port: p,
            path,
        });
    } else {
        match authority.rsplit_once(':') {
            Some((h, port_str)) => {
                if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(NetError::HttpFormat);
                }
                let p = port_str.parse::<u16>().map_err(|_| NetError::HttpFormat)?;
                if p == 0 {
                    return Err(NetError::HttpFormat);
                }
                (h, p)
            }
            None => (authority, default_port),
        }
    };

    let norm = normalize_host(host_str).ok_or(NetError::HttpFormat)?;
    let ip = parse_ipv4_literal(norm);
    Ok(ParsedUrl {
        protocol,
        host: norm.to_string(),
        ip,
        port,
        path,
    })
}

/// Validates an HTTP 3xx `Location` redirect target against `policy`.
///
/// Rejects any malformed, protocol-relative, non-HTTP(S), or unapproved destination
/// with [`NetError::RedirectBlocked`].
pub fn validate_redirect(policy: &EgressPolicy, location: &str) -> Result<ParsedUrl, NetError> {
    let parsed = parse_url(location).map_err(|_| NetError::RedirectBlocked)?;
    policy
        .check(Some(&parsed.host), parsed.ip, parsed.protocol, parsed.port)
        .map_err(|_| NetError::RedirectBlocked)?;
    Ok(parsed)
}

/// Resolves either a relative (`/...`) or absolute (`https://...`) `Location` redirect
/// relative to `(current_host, current_port)` and strictly validates it against `policy`.
pub fn resolve_redirect(
    policy: &EgressPolicy,
    current_host: &str,
    current_port: u16,
    location: &str,
) -> Result<ParsedUrl, NetError> {
    resolve_redirect_from(policy, current_host, current_port, "/", location)
}

/// Resolves an absolute (`https://...`), root-relative (`/...`), query-relative (`?...`),
/// or path-relative (`next.html`, `./a.html`, `../b.html`) `Location` redirect relative to
/// `(current_host, current_port, current_path)` and strictly validates it against `policy`.
pub fn resolve_redirect_from(
    policy: &EgressPolicy,
    current_host: &str,
    current_port: u16,
    current_path: &str,
    location: &str,
) -> Result<ParsedUrl, NetError> {
    resolve_redirect_with_ip(
        policy,
        current_host,
        None,
        current_port,
        current_path,
        location,
    )
}

/// Resolves a `Location` redirect relative to `(current_host, current_ip, current_port, current_path)`
/// and validates it against `policy`, preserving `current_ip` ONLY for same-host redirects so
/// host+IP pinned [`EgressPolicy`] rules validate accurately without weakening cross-host checks.
pub fn resolve_redirect_with_ip(
    policy: &EgressPolicy,
    current_host: &str,
    current_ip: Option<[u8; 4]>,
    current_port: u16,
    current_path: &str,
    location: &str,
) -> Result<ParsedUrl, NetError> {
    let loc = location.trim();
    if loc.is_empty() || loc.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(NetError::RedirectBlocked);
    }
    if loc.starts_with("//") {
        return Err(NetError::RedirectBlocked);
    }
    let norm = normalize_host(current_host).ok_or(NetError::RedirectBlocked)?;
    if loc.contains("://") || has_scheme_prefix(loc) {
        let mut parsed = parse_url(loc).map_err(|_| NetError::RedirectBlocked)?;
        let effective_ip = if parsed.ip.is_none() && parsed.host == norm {
            current_ip
        } else {
            parsed.ip
        };
        policy
            .check(
                Some(&parsed.host),
                effective_ip,
                parsed.protocol,
                parsed.port,
            )
            .map_err(|_| NetError::RedirectBlocked)?;
        parsed.ip = effective_ip;
        return Ok(parsed);
    }

    let ip = parse_ipv4_literal(norm).or(current_ip);
    policy
        .check(Some(norm), ip, Protocol::Https, current_port)
        .map_err(|_| NetError::RedirectBlocked)?;

    let loc_no_frag = loc.split('#').next().unwrap_or(loc);
    let resolved_path = if loc_no_frag.starts_with('/') {
        normalize_url_path(loc_no_frag)
    } else if loc_no_frag.starts_with('?') {
        let base_no_query = current_path.split('?').next().unwrap_or("/");
        let base = if base_no_query.is_empty() {
            "/"
        } else {
            base_no_query
        };
        format!("{base}{loc_no_frag}")
    } else {
        let base_no_query = current_path.split('?').next().unwrap_or("/");
        let dir = match base_no_query.rfind('/') {
            Some(idx) => &base_no_query[..=idx],
            None => "/",
        };
        let (rel_path, rel_query) = match loc_no_frag.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (loc_no_frag, None),
        };
        let mut combined = normalize_url_path(&format!("{dir}{rel_path}"));
        if let Some(q) = rel_query {
            combined.push('?');
            combined.push_str(q);
        }
        combined
    };

    Ok(ParsedUrl {
        protocol: Protocol::Https,
        host: norm.to_string(),
        ip,
        port: current_port,
        path: resolved_path,
    })
}

/// Extracts and sanitizes a single safe basename from an HTTP `Content-Disposition`
/// attachment header (e.g., `attachment; filename="report.txt"`).
///
/// Returns `None` if the header is not an `attachment` disposition or contains no safe filename.
pub fn extract_content_disposition_filename(header_val: &str) -> Option<String> {
    let mut parts = header_val.split(';');
    let disp = parts.next()?.trim();
    if !disp.eq_ignore_ascii_case("attachment") {
        return None;
    }
    for param in parts {
        let Some((k, v)) = param.split_once('=') else {
            continue;
        };
        if !k.trim().eq_ignore_ascii_case("filename") {
            continue;
        }
        let raw = v.trim().trim_matches('"').trim();
        let leaf = raw.rsplit(['/', '\\']).next().unwrap_or("");
        if leaf.is_empty() || leaf == "." || leaf == ".." {
            return None;
        }
        let clean: String = leaf
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            .take(64)
            .collect();
        let trimmed = clean.trim_start_matches('.');
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    None
}

fn has_scheme_prefix(s: &str) -> bool {
    let Some(colon) = s.find(':') else {
        return false;
    };
    if colon == 0 {
        return true;
    }
    let prefix = &s[..colon];
    if prefix.contains(['/', '?', '#']) {
        return false;
    }
    prefix
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn normalize_url_path(path: &str) -> String {
    let (p, query) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (path, None),
    };
    let trailing_slash = p.ends_with('/') && p.len() > 1;
    let mut stack: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            other => stack.push(other),
        }
    }
    let mut out = String::from("/");
    out.push_str(&stack.join("/"));
    if trailing_slash && !out.ends_with('/') {
        out.push('/');
    }
    if let Some(q) = query {
        out.push('?');
        out.push_str(q);
    }
    out
}

fn strip_scheme_ci<'a>(url: &'a str, scheme: &str) -> Option<&'a str> {
    if url.len() < scheme.len() {
        return None;
    }
    let (head, tail) = url.split_at(scheme.len());
    head.eq_ignore_ascii_case(scheme).then_some(tail)
}

fn sanitize_line(s: &str) -> String {
    s.chars().filter(|&c| c != '\r' && c != '\n').collect()
}

fn find_crlf_crlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|w| w == b"\r\n\r\n")
}

fn find_crlf(bytes: &[u8]) -> Option<usize> {
    bytes.windows(2).position(|w| w == b"\r\n")
}

fn parse_status_line(line: &str) -> Result<u16, NetError> {
    let rest = line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| line.strip_prefix("HTTP/1.0 "))
        .ok_or(NetError::HttpFormat)?;
    if rest.len() < 3 {
        return Err(NetError::HttpFormat);
    }
    let code_str = &rest[..3];
    if !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NetError::HttpFormat);
    }
    if rest.len() > 3 && rest.as_bytes()[3] != b' ' {
        return Err(NetError::HttpFormat);
    }
    let code = code_str.parse::<u16>().map_err(|_| NetError::HttpFormat)?;
    if !(100..=599).contains(&code) {
        return Err(NetError::HttpFormat);
    }
    Ok(code)
}

fn parse_decimal_usize(s: &str) -> Result<usize, NetError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(NetError::HttpFormat);
    }
    s.parse::<usize>().map_err(|_| NetError::HttpFormat)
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

fn decode_chunked_body_with_len(raw: &[u8]) -> Result<Option<(Vec<u8>, usize)>, NetError> {
    let mut pos = 0usize;
    let mut out = Vec::new();

    loop {
        let Some(rel_crlf) = find_crlf(&raw[pos..]) else {
            if raw.len().saturating_sub(pos) > MAX_CHUNK_LINE_BYTES {
                return Err(NetError::HttpFormat);
            }
            return Ok(None);
        };
        if rel_crlf > MAX_CHUNK_LINE_BYTES {
            return Err(NetError::HttpFormat);
        }
        let size_line =
            core::str::from_utf8(&raw[pos..pos + rel_crlf]).map_err(|_| NetError::HttpFormat)?;
        let (size_part, ext_part) = match size_line.split_once(';') {
            Some((s, e)) => (s, Some(e)),
            None => (size_line, None),
        };
        if let Some(ext) = ext_part
            && ext.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err(NetError::HttpFormat);
        }
        let size_hex = size_part.trim_matches(|c| c == ' ' || c == '\t');
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(NetError::HttpFormat);
        }
        let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| NetError::HttpFormat)?;
        pos += rel_crlf + 2;

        if chunk_len == 0 {
            // Consume optional trailer headers ending with an empty CRLF line.
            let mut trailer_lines = 0usize;
            loop {
                let Some(trailer_crlf) = find_crlf(&raw[pos..]) else {
                    if raw.len().saturating_sub(pos) > MAX_CHUNK_LINE_BYTES {
                        return Err(NetError::HttpFormat);
                    }
                    return Ok(None);
                };
                if trailer_crlf > MAX_CHUNK_LINE_BYTES {
                    return Err(NetError::HttpFormat);
                }
                pos += trailer_crlf + 2;
                if trailer_crlf == 0 {
                    return Ok(Some((out, pos)));
                }
                trailer_lines += 1;
                if trailer_lines > MAX_TRAILER_LINES {
                    return Err(NetError::HttpFormat);
                }
            }
        }

        if out.len().saturating_add(chunk_len) > MAX_HTTP_BODY_BYTES {
            return Err(NetError::HttpFormat);
        }
        let chunk_end = pos.checked_add(chunk_len).ok_or(NetError::HttpFormat)?;
        let after_crlf = chunk_end.checked_add(2).ok_or(NetError::HttpFormat)?;
        if after_crlf > raw.len() {
            return Ok(None);
        }
        if &raw[chunk_end..after_crlf] != b"\r\n" {
            return Err(NetError::HttpFormat);
        }
        out.extend_from_slice(&raw[pos..chunk_end]);
        pos = after_crlf;
    }
}
