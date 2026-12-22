// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` bounded RFC 6265 cookie jar with strict origin/path scoping.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::policy::normalize_host;

/// Maximum cookies retained in a single [`CookieJar`].
pub const MAX_COOKIES: usize = 64;
/// Maximum byte length of a single cookie name or value.
pub const MAX_COOKIE_FIELD_BYTES: usize = 512;

/// One stored HTTP cookie bound to an explicit host/domain and path scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub host_only: bool,
    pub path: String,
    pub secure: bool,
    pub http_only: bool,
    pub expires_unix: Option<i64>,
}

/// Bounded origin-scoped cookie jar preventing cross-domain leakage.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CookieJar {
    cookies: Vec<Cookie>,
}

impl CookieJar {
    /// Creates an empty cookie jar.
    pub const fn new() -> Self {
        Self {
            cookies: Vec::new(),
        }
    }

    /// Removes all stored cookies.
    pub fn clear(&mut self) {
        self.cookies.clear();
    }

    /// Returns the number of stored cookies.
    pub fn len(&self) -> usize {
        self.cookies.len()
    }

    /// Returns `true` when the jar has no cookies.
    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }

    /// Parses one `Set-Cookie` header received from `(request_host, request_path)` at
    /// `now_unix_secs` and stores/updates or deletes the matching cookie.
    pub fn store_set_cookie(
        &mut self,
        request_host: &str,
        request_path: &str,
        header_value: &str,
        now_unix_secs: i64,
    ) -> bool {
        let Some(norm_req_host) = normalize_host(request_host) else {
            return false;
        };
        let mut parts = header_value.split(';');
        let Some(name_val) = parts.next() else {
            return false;
        };
        let Some((raw_name, raw_val)) = name_val.split_once('=') else {
            return false;
        };
        let name = raw_name.trim();
        let value = raw_val.trim();
        if name.is_empty()
            || name.len() > MAX_COOKIE_FIELD_BYTES
            || value.len() > MAX_COOKIE_FIELD_BYTES
            || name.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b';')
            || value
                .bytes()
                .any(|b| !(0x20..0x7f).contains(&b) || b == b';')
        {
            return false;
        }

        let mut domain = norm_req_host.to_string();
        let mut host_only = true;
        let mut path = default_cookie_path(request_path);
        let mut secure = false;
        let mut http_only = false;
        let mut expires_unix: Option<i64> = None;
        let mut delete_now = false;

        for attr in parts {
            let attr = attr.trim();
            if attr.is_empty() {
                continue;
            }
            if let Some((k, v)) = attr.split_once('=') {
                let k = k.trim();
                let v = v.trim();
                if k.eq_ignore_ascii_case("path") && v.starts_with('/') {
                    path = v.to_string();
                } else if k.eq_ignore_ascii_case("domain") {
                    let stripped = v.trim_start_matches('.');
                    let Some(norm_dom) = normalize_host(stripped) else {
                        return false;
                    };
                    if !domain_matches(norm_req_host, norm_dom) {
                        // RFC 6265 Section 5.3 step 6: reject cross-domain Set-Cookie.
                        return false;
                    }
                    domain = norm_dom.to_string();
                    host_only = false;
                } else if k.eq_ignore_ascii_case("max-age")
                    && let Ok(secs) = v.parse::<i64>()
                {
                    if secs <= 0 {
                        delete_now = true;
                    } else {
                        expires_unix = Some(now_unix_secs.saturating_add(secs));
                    }
                }
            } else if attr.eq_ignore_ascii_case("secure") {
                secure = true;
            } else if attr.eq_ignore_ascii_case("httponly") {
                http_only = true;
            }
        }

        self.cookies.retain(|c| {
            !(c.name == name && c.domain == domain && c.path == path && c.host_only == host_only)
        });
        if delete_now {
            return true;
        }
        if self.cookies.len() >= MAX_COOKIES {
            let _ = self.cookies.remove(0);
        }
        self.cookies.push(Cookie {
            name: name.to_string(),
            value: value.to_string(),
            domain,
            host_only,
            path,
            secure,
            http_only,
            expires_unix,
        });
        true
    }

    /// Builds a `Cookie` request header value for `(host, path, is_https)` at `now_unix_secs`.
    pub fn cookie_header_for(
        &mut self,
        host: &str,
        path: &str,
        is_https: bool,
        now_unix_secs: i64,
    ) -> Option<String> {
        let norm_host = normalize_host(host)?;
        // Evict expired cookies lazily.
        self.cookies
            .retain(|c| c.expires_unix.is_none_or(|exp| now_unix_secs < exp));

        let req_path = path.split('?').next().unwrap_or("/");
        let mut out = String::new();
        for c in &self.cookies {
            if c.secure && !is_https {
                continue;
            }
            let host_ok = if c.host_only {
                norm_host == c.domain
            } else {
                domain_matches(norm_host, &c.domain)
            };
            if !host_ok || !path_matches(req_path, &c.path) {
                continue;
            }
            if !out.is_empty() {
                out.push_str("; ");
            }
            out.push_str(&c.name);
            out.push('=');
            out.push_str(&c.value);
        }
        if out.is_empty() { None } else { Some(out) }
    }
}

fn default_cookie_path(request_path: &str) -> String {
    let clean = request_path.split('?').next().unwrap_or("/");
    if !clean.starts_with('/') {
        return String::from("/");
    }
    match clean.rfind('/') {
        Some(0) | None => String::from("/"),
        Some(idx) => clean[..idx].to_string(),
    }
}

fn domain_matches(host: &str, domain: &str) -> bool {
    if host == domain {
        return true;
    }
    host.len() > domain.len()
        && host.ends_with(domain)
        && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
}

fn path_matches(req_path: &str, cookie_path: &str) -> bool {
    if req_path == cookie_path {
        return true;
    }
    if req_path.starts_with(cookie_path) {
        if cookie_path.ends_with('/') {
            return true;
        }
        return req_path.as_bytes().get(cookie_path.len()) == Some(&b'/');
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_cookies_by_domain_path_secure_and_max_age() {
        let mut jar = CookieJar::new();
        assert!(jar.store_set_cookie(
            "app.rustic.test",
            "/v1/login",
            "sid=abc123; Path=/v1; Secure; HttpOnly; Max-Age=60",
            1_000,
        ));
        // Cross-domain Set-Cookie must be rejected.
        assert!(!jar.store_set_cookie("app.rustic.test", "/", "evil=1; Domain=other.test", 1_000,));

        assert_eq!(
            jar.cookie_header_for("app.rustic.test", "/v1/profile", true, 1_010)
                .as_deref(),
            Some("sid=abc123")
        );
        // Never leak Secure cookie over plaintext HTTP or to another host/path.
        assert_eq!(
            jar.cookie_header_for("app.rustic.test", "/v1/profile", false, 1_010),
            None
        );
        assert_eq!(
            jar.cookie_header_for("other.rustic.test", "/v1/profile", true, 1_010),
            None
        );
        assert_eq!(
            jar.cookie_header_for("app.rustic.test", "/v2/profile", true, 1_010),
            None
        );
        // Expiry evicts cookie cleanly.
        assert_eq!(
            jar.cookie_header_for("app.rustic.test", "/v1/profile", true, 1_061),
            None
        );
    }
}
