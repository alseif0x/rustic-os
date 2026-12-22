// SPDX-License-Identifier: Apache-2.0
//! Networking address primitives (`core::net`) and capability-scoped HTTP response
//! types aligned with RusticOS `ADR-0002` `net-srv` egress isolation.
#![forbid(unsafe_code)]

use alloc::string::String;
use alloc::vec::Vec;
pub use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

/// Decoded HTTP response returned through a capability-scoped `net-srv` / `RBus` client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Capability-scoped network lookup / HTTPS client interface (zero raw sockets).
pub trait ScopedNetClient {
    type Error;

    fn resolve_a(&mut self, host: &str, dns_port: u16) -> Result<Ipv4Addr, Self::Error>;
    fn https_get(
        &mut self,
        host: &str,
        port: u16,
        path: &str,
        ip: Option<Ipv4Addr>,
    ) -> Result<HttpResponse, Self::Error>;
    fn https_post(
        &mut self,
        host: &str,
        port: u16,
        path: &str,
        content_type: &str,
        body: &[u8],
        ip: Option<Ipv4Addr>,
    ) -> Result<HttpResponse, Self::Error>;
}

/// Parses a dotted-quad IPv4 address string without external crates.
pub fn parse_ipv4(text: &str) -> Option<Ipv4Addr> {
    let mut octets = [0u8; 4];
    let mut count = 0usize;
    for part in text.split('.') {
        if count >= 4 {
            return None;
        }
        octets[count] = part.parse::<u8>().ok()?;
        count += 1;
    }
    (count == 4).then(|| Ipv4Addr::from(octets))
}

/// Formats an [`Ipv4Addr`] into a canonical dotted-quad string.
pub fn format_ipv4(ip: Ipv4Addr) -> String {
    let [a, b, c, d] = ip.octets();
    alloc::format!("{a}.{b}.{c}.{d}")
}
