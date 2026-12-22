// SPDX-License-Identifier: Apache-2.0
//! Networking address primitives (`core::net`), capability-scoped HTTP client,
//! and non-blocking `TcpStream`/`UdpSocket` adapters (`mio`/Servo Gate G1)
//! layered over RusticOS `ADR-0002` `net-srv` isolation.
#![forbid(unsafe_code)]

use alloc::string::String;
use alloc::vec::Vec;
pub use core::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use crate::{
    io::{self, Read, Write},
    poll::Source,
};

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

/// Shutdown direction for [`TcpStream::shutdown`], mirroring `std::net::Shutdown`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shutdown {
    Read,
    Write,
    Both,
}

/// Capability-scoped transport backing a non-blocking [`TcpStream`] (bridged to Ring-3
/// `net-srv` / `RBus` on guest targets without exposing raw kernel sockets).
pub trait TcpTransport {
    fn local_addr(&self) -> SocketAddr;
    fn peer_addr(&self) -> SocketAddr;
    fn wait_handle(&self) -> Option<u64> {
        None
    }
    fn readiness(&self) -> (bool, bool);
    fn try_read(&mut self, buf: &mut [u8]) -> io::Result<usize>;
    fn try_write(&mut self, buf: &[u8]) -> io::Result<usize>;
    fn shutdown(&mut self, how: Shutdown) -> io::Result<()>;
}

/// Non-blocking capable TCP stream mirroring `std::net::TcpStream` + `mio::net::TcpStream`.
pub struct TcpStream<T: TcpTransport> {
    transport: T,
    nonblocking: bool,
}

impl<T: TcpTransport> TcpStream<T> {
    /// Wraps a capability-scoped [`TcpTransport`].
    pub const fn from_transport(transport: T) -> Self {
        Self {
            transport,
            nonblocking: false,
        }
    }

    /// Toggles non-blocking mode (`WouldBlock` instead of yielding when empty/full).
    pub fn set_nonblocking(&mut self, nonblocking: bool) -> io::Result<()> {
        self.nonblocking = nonblocking;
        Ok(())
    }

    /// Returns `true` when non-blocking mode is active.
    pub const fn is_nonblocking(&self) -> bool {
        self.nonblocking
    }

    /// Returns the local socket address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.transport.local_addr())
    }

    /// Returns the remote peer socket address.
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.transport.peer_addr())
    }

    /// Shuts down the read, write, or both halves of this stream.
    pub fn shutdown(&mut self, how: Shutdown) -> io::Result<()> {
        self.transport.shutdown(how)
    }

    /// Borrows the underlying transport.
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    /// Mutably borrows the underlying transport.
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }
}

impl<T: TcpTransport> Read for TcpStream<T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            match self.transport.try_read(buf) {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock && !self.nonblocking => {
                    crate::thread::yield_now();
                }
                other => return other,
            }
        }
    }
}

impl<T: TcpTransport> Write for TcpStream<T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            match self.transport.try_write(buf) {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock && !self.nonblocking => {
                    crate::thread::yield_now();
                }
                other => return other,
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<T: TcpTransport> Source for TcpStream<T> {
    fn wait_handle(&self) -> Option<u64> {
        self.transport.wait_handle()
    }

    fn readiness(&self) -> (bool, bool) {
        self.transport.readiness()
    }
}

/// Capability-scoped transport backing a non-blocking [`UdpSocket`].
pub trait UdpTransport {
    fn local_addr(&self) -> SocketAddr;
    fn wait_handle(&self) -> Option<u64> {
        None
    }
    fn readiness(&self) -> (bool, bool);
    fn try_send_to(&mut self, buf: &[u8], target: SocketAddr) -> io::Result<usize>;
    fn try_recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)>;
}

/// Non-blocking capable UDP socket mirroring `std::net::UdpSocket` + `mio::net::UdpSocket`.
pub struct UdpSocket<T: UdpTransport> {
    transport: T,
    nonblocking: bool,
}

impl<T: UdpTransport> UdpSocket<T> {
    /// Wraps a capability-scoped [`UdpTransport`].
    pub const fn from_transport(transport: T) -> Self {
        Self {
            transport,
            nonblocking: false,
        }
    }

    /// Toggles non-blocking mode (`WouldBlock` when no datagram is queued).
    pub fn set_nonblocking(&mut self, nonblocking: bool) -> io::Result<()> {
        self.nonblocking = nonblocking;
        Ok(())
    }

    /// Returns `true` when non-blocking mode is active.
    pub const fn is_nonblocking(&self) -> bool {
        self.nonblocking
    }

    /// Returns the local bound socket address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.transport.local_addr())
    }

    /// Sends one datagram to `target` (enforced by `net-srv` default-deny egress on guest).
    pub fn send_to(&mut self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
        loop {
            match self.transport.try_send_to(buf, target) {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock && !self.nonblocking => {
                    crate::thread::yield_now();
                }
                other => return other,
            }
        }
    }

    /// Receives one queued datagram and its sender [`SocketAddr`].
    pub fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        loop {
            match self.transport.try_recv_from(buf) {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock && !self.nonblocking => {
                    crate::thread::yield_now();
                }
                other => return other,
            }
        }
    }

    /// Borrows the underlying transport.
    pub const fn transport(&self) -> &T {
        &self.transport
    }

    /// Mutably borrows the underlying transport.
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }
}

impl<T: UdpTransport> Source for UdpSocket<T> {
    fn wait_handle(&self) -> Option<u64> {
        self.transport.wait_handle()
    }

    fn readiness(&self) -> (bool, bool) {
        self.transport.readiness()
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poll::{Events, Interest, Poll, Token};
    use alloc::collections::VecDeque;

    struct MockTcp {
        local: SocketAddr,
        peer: SocketAddr,
        rx: VecDeque<u8>,
        tx: Vec<u8>,
        closed_rx: bool,
        closed_tx: bool,
    }

    impl TcpTransport for MockTcp {
        fn local_addr(&self) -> SocketAddr {
            self.local
        }
        fn peer_addr(&self) -> SocketAddr {
            self.peer
        }
        fn readiness(&self) -> (bool, bool) {
            (!self.rx.is_empty() || self.closed_rx, !self.closed_tx)
        }
        fn try_read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.rx.is_empty() {
                if self.closed_rx {
                    return Ok(0);
                }
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "no tcp bytes"));
            }
            let n = buf.len().min(self.rx.len());
            for slot in &mut buf[..n] {
                *slot = self.rx.pop_front().unwrap();
            }
            Ok(n)
        }
        fn try_write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.closed_tx {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "tx closed"));
            }
            self.tx.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn shutdown(&mut self, how: Shutdown) -> io::Result<()> {
            match how {
                Shutdown::Read => self.closed_rx = true,
                Shutdown::Write => self.closed_tx = true,
                Shutdown::Both => {
                    self.closed_rx = true;
                    self.closed_tx = true;
                }
            }
            Ok(())
        }
    }

    struct MockUdp {
        local: SocketAddr,
        rx: VecDeque<(Vec<u8>, SocketAddr)>,
        tx: Vec<(Vec<u8>, SocketAddr)>,
    }

    impl UdpTransport for MockUdp {
        fn local_addr(&self) -> SocketAddr {
            self.local
        }
        fn readiness(&self) -> (bool, bool) {
            (!self.rx.is_empty(), true)
        }
        fn try_send_to(&mut self, buf: &[u8], target: SocketAddr) -> io::Result<usize> {
            self.tx.push((buf.to_vec(), target));
            Ok(buf.len())
        }
        fn try_recv_from(&mut self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
            let Some((pkt, from)) = self.rx.pop_front() else {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "no udp packet"));
            };
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, from))
        }
    }

    #[test]
    fn nonblocking_tcp_udp_and_poll_multiplexing() {
        let local_tcp = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 2, 15), 50000));
        let peer_tcp = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 2, 2), 443));
        let mut tcp = TcpStream::from_transport(MockTcp {
            local: local_tcp,
            peer: peer_tcp,
            rx: VecDeque::new(),
            tx: Vec::new(),
            closed_rx: false,
            closed_tx: false,
        });
        tcp.set_nonblocking(true).unwrap();

        let local_udp = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 2, 15), 50001));
        let peer_udp = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 0, 2, 2), 53));
        let mut udp = UdpSocket::from_transport(MockUdp {
            local: local_udp,
            rx: VecDeque::new(),
            tx: Vec::new(),
        });
        udp.set_nonblocking(true).unwrap();

        let mut poll = Poll::new();
        poll.register(Token(1), Interest::READABLE).unwrap();
        poll.register(Token(2), Interest::READABLE | Interest::WRITABLE)
            .unwrap();
        let mut events = Events::with_capacity(8);

        // Initially TCP is not readable, UDP is writable only.
        let mut scratch = [0u8; 32];
        assert_eq!(
            tcp.read(&mut scratch).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            udp.recv_from(&mut scratch).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        let count = poll
            .poll(
                &mut events,
                &[(Token(1), &tcp), (Token(2), &udp)],
                Some(crate::time::Duration::ZERO),
            )
            .unwrap();
        assert_eq!(count, 1);
        let ev0 = events.iter().next().unwrap();
        assert_eq!(ev0.token(), Token(2));
        assert!(!ev0.is_readable() && ev0.is_writable());

        // Push inbound TCP + UDP data -> both become readable on next poll.
        tcp.transport_mut().rx.extend(b"hello-servo");
        udp.transport_mut()
            .rx
            .push_back((b"dns-ok".to_vec(), peer_udp));

        let count2 = poll
            .poll(
                &mut events,
                &[(Token(1), &tcp), (Token(2), &udp)],
                Some(crate::time::Duration::ZERO),
            )
            .unwrap();
        assert_eq!(count2, 2);

        let n = tcp.read(&mut scratch).unwrap();
        assert_eq!(&scratch[..n], b"hello-servo");
        assert_eq!(tcp.write(b"GET /").unwrap(), 5);
        assert_eq!(tcp.transport().tx, b"GET /");

        let (un, from) = udp.recv_from(&mut scratch).unwrap();
        assert_eq!((&scratch[..un], from), (b"dns-ok".as_slice(), peer_udp));
        assert_eq!(udp.send_to(b"q", peer_udp).unwrap(), 1);

        tcp.shutdown(Shutdown::Both).unwrap();
        assert_eq!(tcp.read(&mut scratch).unwrap(), 0);
        poll.deregister(Token(1)).unwrap();
        poll.deregister(Token(2)).unwrap();
        assert!(poll.is_empty());
    }
}
