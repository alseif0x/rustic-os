// SPDX-License-Identifier: Apache-2.0
//! `ADR-0002` default-deny capability-scoped network egress policy.
//!
//! No outbound UDP, TCP, HTTPS, or HTTP redirect destination is allowed unless
//! an explicit [`EgressRule`] matches the destination host/IP, protocol, and port.

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::NetError;

/// Transport / application protocol governed by an [`EgressRule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    Udp,
    Tcp,
    Https,
}

/// One explicit allowlist rule for outbound network egress.
///
/// At least one of `host`, `ip`, or `ipv6` must be `Some(...)` and `port` must be
/// non-zero; degenerate rules without a concrete target never match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressRule {
    pub host: Option<String>,
    pub ip: Option<[u8; 4]>,
    pub ipv6: Option<[u8; 16]>,
    pub protocol: Protocol,
    pub port: u16,
}

impl EgressRule {
    /// Creates an allowlist rule scoped to a DNS hostname, protocol, and port.
    pub fn host(host: impl Into<String>, protocol: Protocol, port: u16) -> Self {
        Self {
            host: Some(host.into()),
            ip: None,
            ipv6: None,
            protocol,
            port,
        }
    }

    /// Creates an allowlist rule scoped to an IPv4 address, protocol, and port.
    pub const fn ip(ip: [u8; 4], protocol: Protocol, port: u16) -> Self {
        Self {
            host: None,
            ip: Some(ip),
            ipv6: None,
            protocol,
            port,
        }
    }

    /// Creates an allowlist rule scoped to an IPv6 address, protocol, and port.
    pub const fn ipv6(ipv6: [u8; 16], protocol: Protocol, port: u16) -> Self {
        Self {
            host: None,
            ip: None,
            ipv6: Some(ipv6),
            protocol,
            port,
        }
    }

    /// Creates an allowlist rule pinning both hostname and IPv4 address.
    pub fn host_and_ip(
        host: impl Into<String>,
        ip: [u8; 4],
        protocol: Protocol,
        port: u16,
    ) -> Self {
        Self {
            host: Some(host.into()),
            ip: Some(ip),
            ipv6: None,
            protocol,
            port,
        }
    }

    /// Creates an allowlist rule pinning both hostname and IPv6 address.
    pub fn host_and_ipv6(
        host: impl Into<String>,
        ipv6: [u8; 16],
        protocol: Protocol,
        port: u16,
    ) -> Self {
        Self {
            host: Some(host.into()),
            ip: None,
            ipv6: Some(ipv6),
            protocol,
            port,
        }
    }

    fn matches(
        &self,
        host: Option<&str>,
        ip: Option<[u8; 4]>,
        ipv6: Option<[u8; 16]>,
        protocol: Protocol,
        port: u16,
    ) -> bool {
        if self.port == 0 || self.port != port || self.protocol != protocol {
            return false;
        }
        if self.host.is_none() && self.ip.is_none() && self.ipv6.is_none() {
            return false;
        }
        if let Some(rule_host) = self.host.as_deref() {
            if rule_host == "*" {
                if host.is_none() && ip.is_none() && ipv6.is_none() {
                    return false;
                }
            } else {
                let Some(req_host) = host else {
                    return false;
                };
                let (Some(norm_rule), Some(norm_req)) =
                    (normalize_host(rule_host), normalize_host(req_host))
                else {
                    return false;
                };
                if !norm_rule.eq_ignore_ascii_case(norm_req) {
                    return false;
                }
            }
        }
        if let Some(rule_ip) = self.ip
            && ip != Some(rule_ip)
        {
            return false;
        }
        if let Some(rule_ipv6) = self.ipv6
            && ipv6 != Some(rule_ipv6)
        {
            return false;
        }
        true
    }
}

/// Strictly default-deny network egress policy (`ADR-0002`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EgressPolicy {
    rules: Vec<EgressRule>,
}

impl EgressPolicy {
    /// Creates an empty default-deny policy that rejects every egress attempt.
    pub const fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// Adds one explicit destination rule to this policy.
    pub fn allow(&mut self, rule: EgressRule) {
        self.rules.push(rule);
    }

    /// Removes all rules, reverting immediately to total denial.
    pub fn clear(&mut self) {
        self.rules.clear();
    }

    /// Returns the currently installed allowlist rules.
    pub fn rules(&self) -> &[EgressRule] {
        &self.rules
    }

    /// Returns `true` when no egress rules are installed.
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Checks whether `(host, ip, protocol, port)` is permitted by an explicit rule.
    ///
    /// Returns `Err(NetError::EgressDenied)` unless at least one valid rule matches.
    pub fn check(
        &self,
        host: Option<&str>,
        ip: Option<[u8; 4]>,
        protocol: Protocol,
        port: u16,
    ) -> Result<(), NetError> {
        if port == 0 || (host.is_none() && ip.is_none()) {
            return Err(NetError::EgressDenied);
        }
        if self
            .rules
            .iter()
            .any(|rule| rule.matches(host, ip, None, protocol, port))
        {
            Ok(())
        } else {
            Err(NetError::EgressDenied)
        }
    }

    /// Checks whether an IPv6 destination `(host, ipv6, protocol, port)` is permitted.
    pub fn check_v6(
        &self,
        host: Option<&str>,
        ipv6: Option<[u8; 16]>,
        protocol: Protocol,
        port: u16,
    ) -> Result<(), NetError> {
        if port == 0 || (host.is_none() && ipv6.is_none()) {
            return Err(NetError::EgressDenied);
        }
        if self
            .rules
            .iter()
            .any(|rule| rule.matches(host, None, ipv6, protocol, port))
        {
            Ok(())
        } else {
            Err(NetError::EgressDenied)
        }
    }
}

/// Normalizes a hostname by trimming at most one trailing DNS root dot and
/// rejecting empty names, control characters, or whitespace.
pub(crate) fn normalize_host(host: &str) -> Option<&str> {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f || b == b'/' || b == b':' || b == b'@' || b == b'?')
    {
        return None;
    }
    Some(trimmed)
}

/// Parses a strict canonical dotted-quad IPv4 literal (no leading zeros, no signs).
pub(crate) fn parse_ipv4_literal(s: &str) -> Option<[u8; 4]> {
    let mut parts = s.split('.');
    let mut out = [0u8; 4];
    for slot in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 {
            return None;
        }
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *slot = part.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}
