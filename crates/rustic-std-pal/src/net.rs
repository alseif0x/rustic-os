// SPDX-License-Identifier: Apache-2.0
//! `std::sys::pal::rustic::net` non-blocking socket & `WAIT_SET` readiness bindings.

pub use rustic_std::net::{
    HttpResponse, IpAddr, Ipv4Addr, Ipv6Addr, ScopedNetClient, Shutdown, SocketAddr, SocketAddrV4,
    SocketAddrV6, TcpStream, TcpTransport, UdpSocket,
};
pub use rustic_std::poll::{Event, Events, Interest, MAX_POLL_HANDLES, Poll, Source, Token};
