// SPDX-License-Identifier: Apache-2.0
//! Bounded persistent TCP/TLS connection pool (supporting TLS 1.3 ALPN `h2`
//! multiplexed HTTP/2 sessions and HTTP/1.1 `keep-alive` sessions), RFC 8484
//! DoH resolver configuration, and M58 protocol telemetry counters for `apps/net-srv`.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_crypto::Tls13Client;
use rustic_net::{H2Client, NetStack, TcpConnId, TcpState};

/// Maximum simultaneous idle persistent TLS 1.3 connections kept in the pool.
pub const MAX_POOLED_CONNS: usize = 8;
/// Idle timeout for pooled TCP/TLS connections (30 seconds at 100 Hz ticks).
pub const POOL_IDLE_TIMEOUT_TICKS: u64 = 3000;

/// IPv4 or IPv6 destination address for a pooled connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolTarget {
    V4([u8; 4]),
    V6([u8; 16]),
}

/// Unique origin + address key identifying a reusable TLS 1.3 transport.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoolKey {
    pub host: String,
    pub target: PoolTarget,
    pub port: u16,
}

impl PoolKey {
    pub fn v4(host: &str, ip: [u8; 4], port: u16) -> Self {
        Self {
            host: host.to_ascii_lowercase(),
            target: PoolTarget::V4(ip),
            port,
        }
    }

    pub fn v6(host: &str, ip6: [u8; 16], port: u16) -> Self {
        Self {
            host: host.to_ascii_lowercase(),
            target: PoolTarget::V6(ip6),
            port,
        }
    }
}

/// Application protocol negotiated on a pooled TLS 1.3 connection.
pub enum PooledProto {
    Http11,
    Http2(Box<H2Client>),
}

/// Live established TCP + TLS 1.3 connection parked for reuse.
pub struct PooledConn {
    pub key: PoolKey,
    pub conn: TcpConnId,
    pub tls: Tls13Client,
    pub proto: PooledProto,
    pub rx_leftover: Vec<u8>,
    pub last_used_tick: u64,
    pub reuses: u64,
}

impl PooledConn {
    pub fn is_h2(&self) -> bool {
        matches!(self.proto, PooledProto::Http2(_))
    }

    fn is_healthy(&self, now_tick: u64, stack: &NetStack) -> bool {
        if now_tick.saturating_sub(self.last_used_tick) >= POOL_IDLE_TIMEOUT_TICKS {
            return false;
        }
        if self.tls.is_closed() || !self.tls.is_established() {
            return false;
        }
        if stack.tcp_is_reset(self.conn) || stack.tcp_state(self.conn) != TcpState::Established {
            return false;
        }
        match &self.proto {
            PooledProto::Http11 => true,
            PooledProto::Http2(h2) => h2.is_usable(),
        }
    }
}

/// Bounded LRU-evicting TCP/TLS 1.3 connection pool.
pub struct ConnPool {
    slots: Vec<PooledConn>,
}

impl Default for ConnPool {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnPool {
    pub const fn new() -> Self {
        Self { slots: Vec::new() }
    }

    pub fn active_len(&self) -> usize {
        self.slots.len()
    }

    /// Removes and cleanly closes any expired, closed, reset, or GOAWAY pooled connections.
    pub fn prune(&mut self, now_tick: u64, stack: &mut NetStack) {
        let mut idx = 0;
        while idx < self.slots.len() {
            if !self.slots[idx].is_healthy(now_tick, stack) {
                let dead = self.slots.swap_remove(idx);
                teardown_conn(dead, now_tick, stack);
            } else {
                idx += 1;
            }
        }
    }

    /// Takes a live healthy pooled connection matching `key`, if available.
    pub fn take(
        &mut self,
        key: &PoolKey,
        now_tick: u64,
        stack: &mut NetStack,
    ) -> Option<PooledConn> {
        self.prune(now_tick, stack);
        if let Some(pos) = self.slots.iter().position(|slot| &slot.key == key) {
            Some(self.slots.swap_remove(pos))
        } else {
            None
        }
    }

    /// Returns a healthy established connection to the pool, evicting the oldest entry if full.
    pub fn put(&mut self, mut slot: PooledConn, now_tick: u64, stack: &mut NetStack) {
        self.prune(now_tick, stack);
        slot.last_used_tick = now_tick;
        if !slot.is_healthy(now_tick, stack) {
            teardown_conn(slot, now_tick, stack);
            return;
        }
        if self.slots.len() >= MAX_POOLED_CONNS
            && let Some((oldest_idx, _)) = self
                .slots
                .iter()
                .enumerate()
                .min_by_key(|(_, s)| s.last_used_tick)
        {
            let evicted = self.slots.swap_remove(oldest_idx);
            teardown_conn(evicted, now_tick, stack);
        }
        self.slots.push(slot);
    }

    /// Gracefully closes and removes all pooled connections (e.g., on egress clear or shutdown).
    pub fn clear(&mut self, now_tick: u64, stack: &mut NetStack) {
        for slot in self.slots.drain(..) {
            teardown_conn(slot, now_tick, stack);
        }
    }
}

pub fn teardown_conn(mut slot: PooledConn, now_tick: u64, stack: &mut NetStack) {
    if let PooledProto::Http2(ref mut h2) = slot.proto
        && h2.is_usable()
    {
        h2.send_goaway();
        let out = h2.take_outgoing();
        if !out.is_empty() {
            let _ = slot.tls.write_app_data(&out);
        }
    }
    slot.tls.send_close_notify();
    let close_bytes = slot.tls.take_outgoing();
    if !close_bytes.is_empty() {
        let _ = stack.tcp_send(slot.conn, &close_bytes, now_tick);
    }
    let _ = stack.tcp_close(slot.conn, now_tick);
    stack.tcp_remove(slot.conn);
}

/// Optional RFC 8484 DNS-over-HTTPS (DoH) resolver endpoint governed by `EgressPolicy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DohConfig {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub ip: Option<[u8; 4]>,
}

/// Live M58 HTTP/2, connection pool, and DoH counters tracked by `NetService`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetStats {
    pub h2_requests: u64,
    pub h1_requests: u64,
    pub pool_hits: u64,
    pub pool_misses: u64,
    pub doh_queries: u64,
}

/// Completed HTTPS response along with transport metadata (HTTP/2 vs HTTP/1.1, pool reuse).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpsOutcome {
    pub response: rustic_net::HttpResponse,
    pub is_h2: bool,
    pub reused: bool,
}
