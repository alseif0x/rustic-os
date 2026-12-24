// SPDX-License-Identifier: Apache-2.0
//! HTTP/HTTPS URL parser, relative URL resolver, and form percent-encoder.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::WebError;

/// Maximum accepted hostname length per RFC 1035.
const MAX_HOST_LEN: usize = 253;

/// Parsed `http://` or `https://` URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

impl ParsedUrl {
    /// Returns the default TCP port for this URL's scheme.
    pub fn default_port(&self) -> u16 {
        if self.scheme == "https" { 443 } else { 80 }
    }

    /// Returns the host without RFC 3986 IPv6 brackets (e.g. `fec0::2` for `[fec0::2]`).
    pub fn host_unbracketed(&self) -> &str {
        self.host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(self.host.as_str())
    }

    /// Returns `true` when this URL targets a bracketed RFC 3986 IPv6 literal.
    pub fn is_ipv6_literal(&self) -> bool {
        self.host.starts_with('[') && self.host.ends_with(']')
    }

    /// Formats the canonical `scheme://host[:port]` origin string.
    pub fn origin(&self) -> String {
        if self.port == self.default_port() {
            format!("{}://{}", self.scheme, self.host)
        } else {
            format!("{}://{}:{}", self.scheme, self.host, self.port)
        }
    }
}

/// Parses an `http://` or `https://` URL, applying default ports (`80` / `443`)
/// and validating non-empty host and safe ASCII characters.
pub fn parse_url(input: &str) -> Result<ParsedUrl, WebError> {
    if input.is_empty() {
        return Err(WebError::InvalidUrl("empty URL"));
    }
    if input.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(WebError::InvalidUrl("unsafe or non-ASCII character in URL"));
    }

    let (scheme, default_port, rest) = if let Some(r) = strip_prefix_ci(input, "https://") {
        ("https", 443u16, r)
    } else if let Some(r) = strip_prefix_ci(input, "http://") {
        ("http", 80u16, r)
    } else {
        return Err(WebError::InvalidUrl("unsupported scheme"));
    };

    let before_fragment = rest.split('#').next().unwrap_or(rest);
    let (authority, path_and_query) = match before_fragment.find(['/', '?']) {
        Some(idx) if before_fragment.as_bytes()[idx] == b'/' => {
            (&before_fragment[..idx], before_fragment[idx..].to_string())
        }
        Some(idx) => {
            let mut pq = String::from("/");
            pq.push_str(&before_fragment[idx..]);
            (&before_fragment[..idx], pq)
        }
        None => (before_fragment, String::from("/")),
    };

    if authority.is_empty() {
        return Err(WebError::InvalidUrl("empty host"));
    }
    if authority.contains('@') {
        return Err(WebError::InvalidUrl("userinfo not permitted"));
    }

    let (raw_host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((v6_inner, rest)) = after_open.split_once(']') else {
            return Err(WebError::InvalidUrl("unclosed IPv6 bracket"));
        };
        let parsed_port = if rest.is_empty() {
            default_port
        } else if let Some(port_str) = rest.strip_prefix(':') {
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return Err(WebError::InvalidUrl("invalid port"));
            }
            let p = port_str
                .parse::<u16>()
                .map_err(|_| WebError::InvalidUrl("port out of range"))?;
            if p == 0 {
                return Err(WebError::InvalidUrl("port must be non-zero"));
            }
            p
        } else {
            return Err(WebError::InvalidUrl("invalid authority after IPv6 literal"));
        };
        let norm_v6 = validate_ipv6_host(v6_inner)?;
        return Ok(ParsedUrl {
            scheme: scheme.to_string(),
            host: format!("[{norm_v6}]"),
            port: parsed_port,
            path_and_query,
        });
    } else {
        match authority.rsplit_once(':') {
            Some((h, port_str)) => {
                if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(WebError::InvalidUrl("invalid port"));
                }
                let parsed_port = port_str
                    .parse::<u16>()
                    .map_err(|_| WebError::InvalidUrl("port out of range"))?;
                if parsed_port == 0 {
                    return Err(WebError::InvalidUrl("port must be non-zero"));
                }
                (h, parsed_port)
            }
            None => (authority, default_port),
        }
    };

    let host = validate_host(raw_host)?;

    Ok(ParsedUrl {
        scheme: scheme.to_string(),
        host,
        port,
        path_and_query,
    })
}

/// Resolves `href` relative to `base`, supporting absolute URLs, scheme-relative
/// URLs, root-relative paths, query-only references, and relative paths.
pub fn resolve_url(base: &str, href: &str) -> String {
    let href = href.trim();
    if href.is_empty() {
        return base.split('#').next().unwrap_or(base).to_string();
    }
    if strip_prefix_ci(href, "https://").is_some() || strip_prefix_ci(href, "http://").is_some() {
        return href.to_string();
    }

    let Ok(parsed_base) = parse_url(base) else {
        return href.to_string();
    };

    if let Some(after_slashes) = href.strip_prefix("//") {
        return format!("{}://{after_slashes}", parsed_base.scheme);
    }

    let origin = parsed_base.origin();
    let base_path = parsed_base.path_and_query.split('?').next().unwrap_or("/");

    if href.starts_with('#') {
        return format!("{origin}{}{href}", parsed_base.path_and_query);
    }

    if href.starts_with('?') {
        return format!("{origin}{base_path}{href}");
    }

    let (raw_path, suffix) = split_path_and_suffix(href);
    let combined = if raw_path.starts_with('/') {
        raw_path.to_string()
    } else {
        let dir = match base_path.rfind('/') {
            Some(pos) => &base_path[..=pos],
            None => "/",
        };
        format!("{dir}{raw_path}")
    };

    let normalized = normalize_dot_segments(&combined);
    format!("{origin}{normalized}{suffix}")
}

/// Encodes UTF-8 text as `application/x-www-form-urlencoded` bytes.
pub fn percent_encode_form(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        match b {
            b' ' => out.push('+'),
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => {
                out.push(b as char);
            }
            _ => {
                out.push('%');
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0f) as usize] as char);
            }
        }
    }
    out
}

fn strip_prefix_ci<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() < prefix.len() {
        return None;
    }
    let (head, tail) = input.split_at(prefix.len());
    head.eq_ignore_ascii_case(prefix).then_some(tail)
}

fn validate_ipv6_host(raw: &str) -> Result<String, WebError> {
    if raw.len() < 2 || raw.len() > 39 || !raw.contains(':') {
        return Err(WebError::InvalidUrl("invalid IPv6 literal"));
    }
    if !raw.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
        return Err(WebError::InvalidUrl("invalid IPv6 character"));
    }
    Ok(raw.to_ascii_lowercase())
}

fn validate_host(raw: &str) -> Result<String, WebError> {
    if raw.is_empty() || raw.len() > MAX_HOST_LEN {
        return Err(WebError::InvalidUrl("invalid host length"));
    }
    if raw.starts_with('.') || raw.ends_with('.') || raw.contains("..") {
        return Err(WebError::InvalidUrl("invalid host label"));
    }
    for label in raw.split('.') {
        if label.is_empty() || label.starts_with('-') || label.ends_with('-') {
            return Err(WebError::InvalidUrl("invalid host label"));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(WebError::InvalidUrl("invalid host character"));
        }
    }
    Ok(raw.to_ascii_lowercase())
}

fn split_path_and_suffix(href: &str) -> (&str, &str) {
    match href.find(['?', '#']) {
        Some(idx) => (&href[..idx], &href[idx..]),
        None => (href, ""),
    }
}

fn normalize_dot_segments(path: &str) -> String {
    let trailing_slash = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    let mut segments: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    if segments.is_empty() {
        return String::from("/");
    }
    let mut out = String::new();
    for seg in &segments {
        out.push('/');
        out.push_str(seg);
    }
    if trailing_slash {
        out.push('/');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_resolves_bracketed_ipv6_urls() {
        let u = parse_url("https://[FEC0::2]:8443/v6/index.html?ok=1").unwrap();
        assert_eq!(u.scheme, "https");
        assert_eq!(u.host, "[fec0::2]");
        assert_eq!(u.host_unbracketed(), "fec0::2");
        assert!(u.is_ipv6_literal());
        assert_eq!(u.port, 8443);
        assert_eq!(u.path_and_query, "/v6/index.html?ok=1");
        assert_eq!(u.origin(), "https://[fec0::2]:8443");
        assert_eq!(
            resolve_url("https://[fec0::2]:8443/v6/index.html", "/theme.css"),
            "https://[fec0::2]:8443/theme.css"
        );
        assert_eq!(
            parse_url("https://[fec0::2]").unwrap(),
            ParsedUrl {
                scheme: String::from("https"),
                host: String::from("[fec0::2]"),
                port: 443,
                path_and_query: String::from("/"),
            }
        );
        assert!(parse_url("https://[fec0::2/bad").is_err());
    }
}
