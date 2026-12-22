// SPDX-License-Identifier: Apache-2.0
//! Unified error types for `rustic-net`.

use core::fmt;

/// Errors returned by `rustic-net` framing, DNS, TCP/UDP stack, HTTP/1.1, and egress policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetError {
    /// Malformed input, invalid checksum, or illegal parameter.
    Invalid,
    /// Destination denied by `ADR-0002` default-deny [`crate::policy::EgressPolicy`].
    EgressDenied,
    /// DNS server reported `NXDOMAIN` (RCODE = 3) or no A record existed.
    DnsNxDomain,
    /// DNS server reported `SERVFAIL` (RCODE = 2).
    DnsServFail,
    /// Malformed DNS query name or corrupt/looping DNS response packet.
    DnsFormat,
    /// ARP resolution timed out for the next-hop address.
    ArpTimeout,
    /// TCP connection was reset by peer (`RST`).
    TcpReset,
    /// TCP connection is closed or no longer writable.
    TcpClosed,
    /// Network operation timed out.
    Timeout,
    /// Caller buffer was too small for the encoded or received data.
    BufferTooSmall,
    /// Malformed HTTP/1.1 status line, header, chunk framing, or URL.
    HttpFormat,
    /// HTTP 3xx redirect targeted a destination not allowed by [`crate::policy::EgressPolicy`].
    RedirectBlocked,
    /// No route exists to the requested IPv4 destination.
    NoRoute,
    /// Internal bounded queue or connection table is full.
    Full,
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Invalid => "invalid network packet or parameter",
            Self::EgressDenied => "egress destination denied by policy",
            Self::DnsNxDomain => "DNS name does not exist",
            Self::DnsServFail => "DNS server failure",
            Self::DnsFormat => "malformed DNS packet or hostname",
            Self::ArpTimeout => "ARP resolution timed out",
            Self::TcpReset => "TCP connection reset by peer",
            Self::TcpClosed => "TCP connection closed",
            Self::Timeout => "network operation timed out",
            Self::BufferTooSmall => "buffer too small",
            Self::HttpFormat => "malformed HTTP message or URL",
            Self::RedirectBlocked => "HTTP redirect blocked by egress policy",
            Self::NoRoute => "no route to host",
            Self::Full => "network queue or table full",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for NetError {}
