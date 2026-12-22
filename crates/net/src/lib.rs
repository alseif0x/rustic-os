// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` network stack, HTTP/1.1 client codec, RFC 1035 DNS A-record
//! client, and `ADR-0002` default-deny capability-scoped egress policy for RusticOS.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod cookie;
pub mod dhcp;
pub mod dns;
pub mod error;
pub mod frame;
pub mod http;
pub mod inflate;
pub mod policy;
pub mod stack;

pub use crate::cookie::{Cookie, CookieJar, MAX_COOKIE_FIELD_BYTES, MAX_COOKIES};

pub use crate::dhcp::{
    DHCP_ACK, DHCP_CLIENT_PORT, DHCP_DISCOVER, DHCP_MAGIC_COOKIE, DHCP_NAK, DHCP_OFFER,
    DHCP_REQUEST, DHCP_SERVER_PORT, DhcpLease, build_dhcp_discover, build_dhcp_request,
    parse_dhcp_reply,
};
pub use crate::dns::{DNS_PORT, build_a_query, parse_a_response};
pub use crate::error::NetError;
pub use crate::frame::{
    ARP_LEN, ARP_OP_REPLY, ARP_OP_REQUEST, ArpPacket, BROADCAST_MAC, ETH_HEADER_LEN, ETH_TYPE_ARP,
    ETH_TYPE_IPV4, EthernetHeader, IP_PROTO_TCP, IP_PROTO_UDP, IPV4_MIN_HEADER_LEN, Ipv4Header,
    TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN, TCP_MIN_HEADER_LEN,
    TcpHeader, UDP_HEADER_LEN, UdpHeader, encode_arp_reply, encode_arp_request, encode_ethernet,
    encode_ipv4, encode_tcp, encode_udp, internet_checksum, parse_arp, parse_ethernet, parse_ipv4,
    parse_tcp, parse_udp, transport_checksum,
};
pub use crate::http::{
    HttpMethod, HttpRequest, HttpResponse, ParsedUrl, encode_http_request, parse_http_response,
    parse_http_response_streaming, parse_url, resolve_redirect, validate_redirect,
};
pub use crate::inflate::{
    InflateError, adler32, crc32_ieee, inflate_gzip, inflate_raw, inflate_zlib,
};
pub use crate::policy::{EgressPolicy, EgressRule, Protocol};
pub use crate::stack::{NetConfig, NetStack, TcpConnId, TcpState};
