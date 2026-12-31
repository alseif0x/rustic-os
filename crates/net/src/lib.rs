// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` network stack, HTTP/1.1 client codec, RFC 1035 DNS A-record
//! client, and `ADR-0002` default-deny capability-scoped egress policy for RusticOS.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod cookie;
pub mod deflate;
pub mod dhcp;
pub mod dns;
pub mod error;
pub mod frame;
pub mod h2;
pub mod hpack;
mod hpack_huffman;
pub mod http;
mod icmp;
pub mod inflate;
pub mod ipv6;
pub mod ntp;
pub mod policy;
pub mod sse;
pub mod stack;
pub mod tar;
pub mod tcp_server;
pub mod ws;

pub use crate::cookie::{Cookie, CookieJar, MAX_COOKIE_FIELD_BYTES, MAX_COOKIES};

pub use crate::deflate::{deflate_gzip, deflate_raw};
pub use crate::dhcp::{
    DHCP_ACK, DHCP_CLIENT_PORT, DHCP_DISCOVER, DHCP_MAGIC_COOKIE, DHCP_NAK, DHCP_OFFER,
    DHCP_REQUEST, DHCP_SERVER_PORT, DhcpLease, FLAG_BROADCAST, FLAG_UNICAST, build_dhcp_discover,
    build_dhcp_discover_ex, build_dhcp_renew_request, build_dhcp_request, build_dhcp_request_ex,
    dhcp_flags_for_attempt, parse_dhcp_reply, parse_dhcp_reply_with_src,
};
pub use crate::dns::{
    DNS_PORT, build_a_query, build_aaaa_query, parse_a_response, parse_a_response_with_ttl,
    parse_aaaa_response,
};
pub use crate::error::NetError;
pub use crate::frame::{
    ARP_LEN, ARP_OP_REPLY, ARP_OP_REQUEST, ArpPacket, BROADCAST_MAC, ETH_HEADER_LEN, ETH_TYPE_ARP,
    ETH_TYPE_IPV4, EthernetHeader, ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, ICMP_HEADER_LEN,
    IP_PROTO_ICMP, IP_PROTO_TCP, IP_PROTO_UDP, IPV4_MIN_HEADER_LEN, Icmpv4Echo, Ipv4Header,
    TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_RST, TCP_FLAG_SYN, TCP_IPV4_MSS,
    TCP_IPV6_MSS, TCP_LOCAL_WSCALE, TCP_MIN_HEADER_LEN, TcpHeader, TcpSynOptions, UDP_HEADER_LEN,
    UdpHeader, encode_arp_reply, encode_arp_request, encode_ethernet, encode_icmpv4_echo_reply,
    encode_icmpv4_echo_request, encode_ipv4, encode_syn_tcp_options, encode_tcp,
    encode_tcp_with_options, encode_udp, internet_checksum, parse_arp, parse_ethernet,
    parse_icmpv4_echo, parse_ipv4, parse_tcp, parse_tcp_syn_options, parse_udp, transport_checksum,
};
pub use crate::h2::{
    FLAG_ACK, FLAG_END_HEADERS, FLAG_END_STREAM, FLAG_PADDED, FLAG_PRIORITY, FRAME_CONTINUATION,
    FRAME_DATA, FRAME_GOAWAY, FRAME_HEADERS, FRAME_PING, FRAME_PRIORITY, FRAME_PUSH_PROMISE,
    FRAME_RST_STREAM, FRAME_SETTINGS, FRAME_WINDOW_UPDATE, H2_CLIENT_PREFACE, H2Client, H2Frame,
    H2StreamChunk, SETTINGS_ENABLE_PUSH, SETTINGS_HEADER_TABLE_SIZE, SETTINGS_INITIAL_WINDOW_SIZE,
    SETTINGS_MAX_CONCURRENT_STREAMS, SETTINGS_MAX_FRAME_SIZE, encode_frame,
};
pub use crate::hpack::{DEFAULT_HPACK_TABLE_SIZE, HpackDecoder, HpackEncoder};
pub use crate::http::{
    HttpMethod, HttpRequest, HttpResponse, ParsedUrl, encode_http_request,
    extract_content_disposition_filename, parse_http_response, parse_http_response_streaming,
    parse_http_response_streaming_framed, parse_url, resolve_redirect, resolve_redirect_from,
    resolve_redirect_with_ip, validate_redirect,
};
pub use crate::icmp::Icmpv4EchoReply;
pub use crate::inflate::{
    InflateError, adler32, crc32_ieee, inflate_gzip, inflate_raw, inflate_zlib,
};
pub use crate::ipv6::{
    ETH_TYPE_IPV6, ICMPV6_ECHO_REPLY, ICMPV6_ECHO_REQUEST, ICMPV6_NEIGHBOR_ADVERT,
    ICMPV6_NEIGHBOR_SOLICIT, ICMPV6_ROUTER_ADVERT, ICMPV6_ROUTER_SOLICIT, IP_PROTO_ICMPV6,
    IPV6_ALL_NODES_MULTICAST, IPV6_ALL_ROUTERS_MULTICAST, IPV6_DEFAULT_HOP_LIMIT, IPV6_HEADER_LEN,
    IPV6_UNSPECIFIED, Icmpv6Echo, Ipv6Header, NDP_FLAG_OVERRIDE, NDP_FLAG_ROUTER,
    NDP_FLAG_SOLICITED, NDP_HOP_LIMIT, NDP_OPT_PREFIX_INFO, NDP_OPT_SRC_LINK_ADDR,
    NDP_OPT_TGT_LINK_ADDR, NDP_PREFIX_FLAG_AUTONOMOUS, NDP_PREFIX_FLAG_ON_LINK, NdpNeighborAdvert,
    NdpNeighborSolicit, NdpRouterAdvert, encode_icmpv6_echo_reply, encode_icmpv6_echo_request,
    encode_ipv6, encode_ndp_neighbor_advert, encode_ndp_neighbor_solicit,
    encode_ndp_router_solicit, encode_tcp_v6, encode_udp_v6, format_ipv6, ipv6_transport_checksum,
    is_ipv6_multicast, is_ipv6_multicast_mac, link_local_from_mac, multicast_mac_for_ipv6,
    parse_icmpv6_echo, parse_ipv6, parse_ipv6_literal, parse_ndp_neighbor_advert,
    parse_ndp_neighbor_solicit, parse_ndp_router_advert, parse_tcp_v6, parse_udp_v6,
    slaac_address_from_prefix, solicited_node_multicast_ip,
};
pub use crate::ntp::{
    NTP_PACKET_LEN, NTP_PORT, NTP_UNIX_EPOCH_DELTA, NtpResponse, NtpTimestamp, build_sntp_request,
    parse_sntp_response,
};
pub use crate::policy::{EgressPolicy, EgressRule, Protocol};
pub use crate::sse::{ChunkedBodyDecoder, SseDecoder, SseEvent};
pub use crate::stack::{NetConfig, NetStack, TcpConnId, TcpState};
pub use crate::tar::{
    TarEntry, TarError, decode_tar, decode_tar_gz, encode_tar, encode_tar_gz, sanitize_tar_path,
};
pub use crate::ws::{
    MAX_WS_PAYLOAD, WS_GUID, WsError, WsFrame, WsOpcode, base64_encode, build_upgrade_request,
    compute_accept_key, decode_frame, encode_client_frame, sha1_digest, verify_upgrade_response,
};
