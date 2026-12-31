// SPDX-License-Identifier: Apache-2.0
//! Non-blocking RFC 2131/2132 DHCPv4 + IPv6 SLAAC state machine for `net-srv`
//! (Contract B: `OP_DHCP_START = 28`, `OP_DHCP_POLL = 29`).
//!
//! Eliminates blocking multi-second DHCP loops from `net-srv`'s main IPC loop,
//! using unicast-first BOOTP flags (`0x0000` -> `0x0000` -> `0x8000` alternating),
//! progressive backoff (`0.4s, 0.8s, 1.5s, 2.5s, 4.0s, 4.0s`), immediate `DHCPNAK`
//! restart with fresh `xid`, gateway DNS fallback when Option 6 is omitted, and
//! background T1/T2 lease renewal.

use rustic_net::{
    DHCP_ACK, DHCP_CLIENT_PORT, DHCP_NAK, DHCP_OFFER, DHCP_SERVER_PORT, DhcpLease, NetConfig,
    build_dhcp_discover_ex, build_dhcp_renew_request, build_dhcp_request_ex,
    parse_dhcp_reply_with_src,
};

use crate::drivers::{ClockSource, NicTransport, RngTransport};
use crate::service::{NetService, POLL_STEP_TICKS};
use crate::wire::{
    DHCP_POLL_FLAG_ACQUIRED, DHCP_STATE_BOUND, DHCP_STATE_DISCOVERING, DHCP_STATE_FAILED,
    DHCP_STATE_IDLE, DHCP_STATE_REQUESTING, DHCP_STATE_SLAAC, Reply, STATUS_IO, STATUS_OK,
    STATUS_TIMEOUT, pack_dhcp_meta,
};

const TICKS_PER_SEC: u64 = 100;
const TICK_MS: u64 = 10;
const MAX_NAK_RESTARTS: u8 = 3;
const SLAAC_TIMEOUT_TICKS: u64 = 35;
const SLAAC_RETRY_TICKS: u64 = 15;
const RENEW_RETRY_TICKS: u64 = 100;
const MAX_RX_DRAIN_ON_START: usize = 64;

/// Progressive retry schedule in 10 ms ticks (`0.4s, 0.8s, 1.5s, 2.5s, 4.0s, 4.0s`).
pub const DHCP_BACKOFF_TICKS: &[u64] = &[40, 80, 150, 250, 400, 400];
/// Fast startup probe schedule for wired QEMU / initial boot (`0.2s, 0.2s`).
pub const DHCP_STARTUP_BACKOFF_TICKS: &[u64] = &[20, 20];

/// Non-blocking DHCPv4 + SLAAC state machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DhcpStateMachine {
    Idle,
    Discovering {
        xid: u32,
        attempt: u8,
        next_send_tick: u64,
        nak_restarts: u8,
    },
    Requesting {
        xid: u32,
        offer: DhcpLease,
        attempt: u8,
        next_send_tick: u64,
        nak_restarts: u8,
    },
    Slaac {
        lease: DhcpLease,
        t1_tick: u64,
        t2_tick: u64,
        expiry_tick: u64,
        next_rs_tick: u64,
        deadline_tick: u64,
    },
    Bound {
        lease: DhcpLease,
        t1_tick: u64,
        t2_tick: u64,
        expiry_tick: u64,
        renew_xid: Option<u32>,
        renew_attempt: u8,
        next_renew_tick: u64,
    },
    Failed {
        err_status: u64,
    },
}

/// Controller wrapping [`DhcpStateMachine`] with job metadata and fallback rules.
#[derive(Clone, Debug)]
pub struct DhcpAsyncController {
    pub state: DhcpStateMachine,
    pub job_id: u64,
    pub started_tick: u64,
    pub finished_tick: Option<u64>,
    pub backoff_ticks: &'static [u64],
    pub fallback_on_fail: Option<NetConfig>,
    pub skip_slaac: bool,
}

impl Default for DhcpAsyncController {
    fn default() -> Self {
        Self::new()
    }
}

impl DhcpAsyncController {
    pub const fn new() -> Self {
        Self {
            state: DhcpStateMachine::Idle,
            job_id: 0,
            started_tick: 0,
            finished_tick: None,
            backoff_ticks: DHCP_BACKOFF_TICKS,
            fallback_on_fail: None,
            skip_slaac: false,
        }
    }

    /// Returns `true` while an active DHCP handshake, SLAAC probe, or T1/T2 renewal needs 20 ms polling.
    pub const fn is_active(&self) -> bool {
        matches!(
            self.state,
            DhcpStateMachine::Discovering { .. }
                | DhcpStateMachine::Requesting { .. }
                | DhcpStateMachine::Slaac { .. }
                | DhcpStateMachine::Bound {
                    renew_xid: Some(_),
                    ..
                }
        )
    }

    /// Cancels any active DHCP/SLAAC state (e.g. when switching to static IPv4).
    pub fn reset_to_idle(&mut self) {
        self.state = DhcpStateMachine::Idle;
        self.finished_tick = None;
        self.fallback_on_fail = None;
    }

    pub const fn state_code(&self) -> u8 {
        match self.state {
            DhcpStateMachine::Idle => DHCP_STATE_IDLE,
            DhcpStateMachine::Discovering { .. } => DHCP_STATE_DISCOVERING,
            DhcpStateMachine::Requesting { .. } => DHCP_STATE_REQUESTING,
            DhcpStateMachine::Slaac { .. } => DHCP_STATE_SLAAC,
            DhcpStateMachine::Bound { .. } => DHCP_STATE_BOUND,
            DhcpStateMachine::Failed { .. } => DHCP_STATE_FAILED,
        }
    }

    pub const fn attempt_num(&self) -> u8 {
        match self.state {
            DhcpStateMachine::Discovering { attempt, .. }
            | DhcpStateMachine::Requesting { attempt, .. } => attempt,
            DhcpStateMachine::Bound { renew_attempt, .. } => renew_attempt,
            _ => 0,
        }
    }

    pub const fn err_status(&self) -> u64 {
        match self.state {
            DhcpStateMachine::Failed { err_status } => err_status,
            _ => STATUS_OK,
        }
    }

    pub fn elapsed_ms(&self, now_tick: u64) -> u64 {
        if self.job_id == 0 {
            return 0;
        }
        let end = self.finished_tick.unwrap_or(now_tick);
        end.saturating_sub(self.started_tick)
            .saturating_mul(TICK_MS)
    }
}

fn compute_lease_timers(now: u64, lease_secs: u32) -> (u64, u64, u64) {
    let clamped_secs = u64::from(lease_secs.max(10));
    let total_ticks = clamped_secs.saturating_mul(TICKS_PER_SEC);
    let t1 = now.saturating_add(total_ticks / 2);
    let t2 = now.saturating_add((total_ticks.saturating_mul(7)) / 8);
    let expiry = now.saturating_add(total_ticks);
    (t1, t2, expiry)
}

impl<N: NicTransport, R: RngTransport, C: ClockSource> NetService<N, R, C> {
    /// Returns `true` while non-blocking DHCP or SLAAC is actively running so the
    /// Ring-3 event loop uses a short `wait_ticks = 2` (20 ms) poll cadence.
    pub const fn has_dhcp_activity(&self) -> bool {
        self.dhcp.is_active()
    }

    fn alloc_dhcp_xid(&mut self, avoid: u32) -> Result<u32, u64> {
        let mut xid_bytes = [0u8; 4];
        self.rng.fill(&mut xid_bytes).map_err(|_| STATUS_IO)?;
        let mut xid = u32::from_be_bytes(xid_bytes).max(1);
        if xid == avoid {
            xid = xid.wrapping_add(1).max(1);
        }
        Ok(xid)
    }

    fn drain_stale_rx_nonblocking(&mut self) {
        for _ in 0..MAX_RX_DRAIN_ON_START {
            match self.nic.recv_frame(&mut self.rx_scratch, 0) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        self.stack.clear_udp_rx();
    }

    fn apply_dhcp_lease(&mut self, lease: DhcpLease) {
        let mac = self.nic.mac();
        self.stack.reconfigure(NetConfig {
            mac,
            ip: lease.ip,
            netmask: lease.netmask,
            gateway: lease.gateway,
        });
        // Fall back to the leased gateway when Option 6 (DNS) is omitted or 0.0.0.0
        // so we never keep a stale QEMU `10.0.2.3` resolver on real home routers.
        self.dns_server = lease
            .dns_server
            .filter(|&ip| ip != [0, 0, 0, 0])
            .unwrap_or(lease.gateway);
        self.dhcp_acquired = true;
    }

    fn finish_dhcp_failed(&mut self, now: u64, err_status: u64) {
        self.dhcp_acquired = false;
        if let Some(fallback) = self.dhcp.fallback_on_fail.take() {
            self.stack.reconfigure(fallback);
        } else if !crate::service::uses_qemu_slirp_fallback(self.nic.mac(), self.nic.chip_code()) {
            self.dns_server = [0, 0, 0, 0];
        }
        self.dhcp.state = DhcpStateMachine::Failed { err_status };
        self.dhcp.finished_tick = Some(now);
    }

    fn elapsed_secs_since_start(&self, now: u64) -> u16 {
        u16::try_from(now.saturating_sub(self.dhcp.started_tick) / TICKS_PER_SEC)
            .unwrap_or(u16::MAX)
    }

    fn send_dhcp_broadcast_pkt(&mut self, src_ip: [u8; 4], pkt: &[u8]) -> Result<(), u64> {
        self.stack
            .send_udp_broadcast(src_ip, DHCP_CLIENT_PORT, DHCP_SERVER_PORT, pkt)
            .map_err(|_| STATUS_IO)?;
        self.flush_tx()
    }

    /// Starts a non-blocking DHCPv4 handshake (`OP_DHCP_START`), draining stale RX/UDP
    /// queues, resetting IPv4 to `0.0.0.0` (`dhcp_acquired = false`), sending the first
    /// unicast-first `DHCPDISCOVER`, and returning in `< 1 ms`.
    pub fn start_dhcp_async(
        &mut self,
        flags: u64,
        backoff_ticks: &'static [u64],
        fallback_on_fail: Option<NetConfig>,
    ) -> Reply {
        self.dns_cache.clear();
        self.dns_aaaa_cache.clear();
        let now = self.clock.now_ticks();
        self.pool.clear(now, &mut self.stack);
        self.drain_stale_rx_nonblocking();

        let mac = self.nic.mac();
        self.dhcp_acquired = false;
        self.stack.reconfigure(NetConfig {
            mac,
            ip: [0, 0, 0, 0],
            netmask: [0, 0, 0, 0],
            gateway: [0, 0, 0, 0],
        });

        self.dhcp.job_id = self.dhcp.job_id.wrapping_add(1).max(1);
        self.dhcp.started_tick = now;
        self.dhcp.finished_tick = None;
        self.dhcp.backoff_ticks = backoff_ticks;
        self.dhcp.fallback_on_fail = fallback_on_fail;
        self.dhcp.skip_slaac = (flags & 1) != 0;

        let xid = match self.alloc_dhcp_xid(0) {
            Ok(id) => id,
            Err(status) => {
                self.finish_dhcp_failed(now, status);
                return Reply::dhcp_started(self.dhcp.job_id, DHCP_STATE_FAILED);
            }
        };

        let pkt = build_dhcp_discover_ex(xid, mac, 0, 0);
        if let Err(status) = self.send_dhcp_broadcast_pkt([0, 0, 0, 0], &pkt) {
            self.finish_dhcp_failed(now, status);
            return Reply::dhcp_started(self.dhcp.job_id, DHCP_STATE_FAILED);
        }

        let first_wait = backoff_ticks.first().copied().unwrap_or(40);
        self.dhcp.state = DhcpStateMachine::Discovering {
            xid,
            attempt: 1,
            next_send_tick: now.saturating_add(first_wait),
            nak_restarts: 0,
        };
        Reply::dhcp_started(self.dhcp.job_id, DHCP_STATE_DISCOVERING)
    }

    /// Starts non-blocking startup DHCP discovery, preserving QEMU static fallback only on
    /// QEMU / non-Wi-Fi-domain NICs and leaving bare-metal Wi-Fi Driver Domains at `0.0.0.0`.
    pub fn start_startup_dhcp(&mut self) {
        let fallback =
            if crate::service::uses_qemu_slirp_fallback(self.nic.mac(), self.nic.chip_code()) {
                Some(self.stack.config())
            } else {
                self.dns_server = [0, 0, 0, 0];
                None
            };
        let _ = self.start_dhcp_async(0, DHCP_STARTUP_BACKOFF_TICKS, fallback);
    }

    /// Steps the non-blocking DHCPv4 + SLAAC state machine once without blocking.
    pub fn tick_dhcp(&mut self) {
        let now = self.clock.now_ticks();
        let mac = self.nic.mac();

        if self.dhcp.is_active() {
            let _ = self.pump(0);
        }

        match self.dhcp.state.clone() {
            DhcpStateMachine::Idle | DhcpStateMachine::Failed { .. } => {}
            DhcpStateMachine::Discovering {
                xid,
                attempt,
                next_send_tick,
                nak_restarts,
            } => {
                while let Some((src_ip, _src_port, body)) = self.stack.recv_udp(DHCP_CLIENT_PORT) {
                    if let Ok((DHCP_OFFER, offer)) =
                        parse_dhcp_reply_with_src(&body, xid, mac, src_ip)
                    {
                        let secs = self.elapsed_secs_since_start(now);
                        let req_pkt =
                            build_dhcp_request_ex(xid, mac, offer.ip, offer.server_id, 0, secs);
                        if let Err(st) = self.send_dhcp_broadcast_pkt([0, 0, 0, 0], &req_pkt) {
                            self.finish_dhcp_failed(now, st);
                            return;
                        }
                        let wait = self.dhcp.backoff_ticks.first().copied().unwrap_or(40);
                        self.dhcp.state = DhcpStateMachine::Requesting {
                            xid,
                            offer,
                            attempt: 1,
                            next_send_tick: now.saturating_add(wait),
                            nak_restarts,
                        };
                        return;
                    }
                }
                if now >= next_send_tick {
                    let idx = usize::from(attempt);
                    if let Some(&wait) = self.dhcp.backoff_ticks.get(idx) {
                        let secs = self.elapsed_secs_since_start(now);
                        let pkt = build_dhcp_discover_ex(xid, mac, attempt, secs);
                        if let Err(st) = self.send_dhcp_broadcast_pkt([0, 0, 0, 0], &pkt) {
                            self.finish_dhcp_failed(now, st);
                            return;
                        }
                        self.dhcp.state = DhcpStateMachine::Discovering {
                            xid,
                            attempt: attempt.saturating_add(1),
                            next_send_tick: now.saturating_add(wait),
                            nak_restarts,
                        };
                    } else {
                        self.finish_dhcp_failed(now, STATUS_TIMEOUT);
                    }
                }
            }
            DhcpStateMachine::Requesting {
                xid,
                offer,
                attempt,
                next_send_tick,
                nak_restarts,
            } => {
                while let Some((src_ip, _src_port, body)) = self.stack.recv_udp(DHCP_CLIENT_PORT) {
                    let Ok((kind, reply_lease)) =
                        parse_dhcp_reply_with_src(&body, xid, mac, src_ip)
                    else {
                        continue;
                    };
                    if kind == DHCP_ACK {
                        self.apply_dhcp_lease(reply_lease);
                        self.dhcp.fallback_on_fail = None;
                        let (t1, t2, expiry) = compute_lease_timers(now, reply_lease.lease_secs);
                        if self.dhcp.skip_slaac || self.stack.ipv6_global().is_some() {
                            self.dhcp.finished_tick = Some(now);
                            self.dhcp.state = DhcpStateMachine::Bound {
                                lease: reply_lease,
                                t1_tick: t1,
                                t2_tick: t2,
                                expiry_tick: expiry,
                                renew_xid: None,
                                renew_attempt: 0,
                                next_renew_tick: t1,
                            };
                        } else {
                            let _ = self.stack.send_router_solicit();
                            let _ = self.flush_tx();
                            self.dhcp.state = DhcpStateMachine::Slaac {
                                lease: reply_lease,
                                t1_tick: t1,
                                t2_tick: t2,
                                expiry_tick: expiry,
                                next_rs_tick: now.saturating_add(SLAAC_RETRY_TICKS),
                                deadline_tick: now.saturating_add(SLAAC_TIMEOUT_TICKS),
                            };
                        }
                        return;
                    }
                    if kind == DHCP_NAK {
                        if nak_restarts >= MAX_NAK_RESTARTS {
                            self.finish_dhcp_failed(now, STATUS_IO);
                            return;
                        }
                        let new_xid = match self.alloc_dhcp_xid(xid) {
                            Ok(id) => id,
                            Err(st) => {
                                self.finish_dhcp_failed(now, st);
                                return;
                            }
                        };
                        self.stack.clear_udp_rx();
                        let secs = self.elapsed_secs_since_start(now);
                        let pkt = build_dhcp_discover_ex(new_xid, mac, 0, secs);
                        if let Err(st) = self.send_dhcp_broadcast_pkt([0, 0, 0, 0], &pkt) {
                            self.finish_dhcp_failed(now, st);
                            return;
                        }
                        let wait = self.dhcp.backoff_ticks.first().copied().unwrap_or(40);
                        self.dhcp.state = DhcpStateMachine::Discovering {
                            xid: new_xid,
                            attempt: 1,
                            next_send_tick: now.saturating_add(wait),
                            nak_restarts: nak_restarts.saturating_add(1),
                        };
                        return;
                    }
                }
                if now >= next_send_tick {
                    let idx = usize::from(attempt);
                    if let Some(&wait) = self.dhcp.backoff_ticks.get(idx) {
                        let secs = self.elapsed_secs_since_start(now);
                        let pkt = build_dhcp_request_ex(
                            xid,
                            mac,
                            offer.ip,
                            offer.server_id,
                            attempt,
                            secs,
                        );
                        if let Err(st) = self.send_dhcp_broadcast_pkt([0, 0, 0, 0], &pkt) {
                            self.finish_dhcp_failed(now, st);
                            return;
                        }
                        self.dhcp.state = DhcpStateMachine::Requesting {
                            xid,
                            offer,
                            attempt: attempt.saturating_add(1),
                            next_send_tick: now.saturating_add(wait),
                            nak_restarts,
                        };
                    } else {
                        self.finish_dhcp_failed(now, STATUS_TIMEOUT);
                    }
                }
            }
            DhcpStateMachine::Slaac {
                lease,
                t1_tick,
                t2_tick,
                expiry_tick,
                next_rs_tick,
                deadline_tick,
            } => {
                if self.stack.ipv6_global().is_some() || now >= deadline_tick {
                    self.dhcp.finished_tick = Some(now);
                    self.dhcp.state = DhcpStateMachine::Bound {
                        lease,
                        t1_tick,
                        t2_tick,
                        expiry_tick,
                        renew_xid: None,
                        renew_attempt: 0,
                        next_renew_tick: t1_tick,
                    };
                } else if now >= next_rs_tick {
                    let _ = self.stack.send_router_solicit();
                    let _ = self.flush_tx();
                    self.dhcp.state = DhcpStateMachine::Slaac {
                        lease,
                        t1_tick,
                        t2_tick,
                        expiry_tick,
                        next_rs_tick: now.saturating_add(SLAAC_RETRY_TICKS),
                        deadline_tick,
                    };
                }
            }
            DhcpStateMachine::Bound {
                lease,
                t1_tick,
                t2_tick,
                expiry_tick,
                renew_xid,
                renew_attempt,
                next_renew_tick,
            } => {
                if let Some(rxid) = renew_xid {
                    while let Some((src_ip, _src_port, body)) =
                        self.stack.recv_udp(DHCP_CLIENT_PORT)
                    {
                        let Ok((kind, updated)) =
                            parse_dhcp_reply_with_src(&body, rxid, mac, src_ip)
                        else {
                            continue;
                        };
                        if kind == DHCP_ACK {
                            self.apply_dhcp_lease(updated);
                            let (nt1, nt2, nexp) = compute_lease_timers(now, updated.lease_secs);
                            self.dhcp.state = DhcpStateMachine::Bound {
                                lease: updated,
                                t1_tick: nt1,
                                t2_tick: nt2,
                                expiry_tick: nexp,
                                renew_xid: None,
                                renew_attempt: 0,
                                next_renew_tick: nt1,
                            };
                            return;
                        }
                        if kind == DHCP_NAK {
                            let _ = self.start_dhcp_async(0, DHCP_BACKOFF_TICKS, None);
                            return;
                        }
                    }
                }
                if now >= expiry_tick {
                    let _ = self.start_dhcp_async(0, DHCP_BACKOFF_TICKS, None);
                    return;
                }
                if now >= t1_tick && now >= next_renew_tick {
                    let rxid = match renew_xid {
                        Some(id) => id,
                        None => match self.alloc_dhcp_xid(0) {
                            Ok(id) => id,
                            Err(_) => return,
                        },
                    };
                    let pkt = build_dhcp_renew_request(rxid, mac, lease.ip, renew_attempt, 0);
                    let use_unicast = now < t2_tick && lease.server_id != [0, 0, 0, 0];
                    let retry_ticks = if use_unicast {
                        // Sync `stack.last_tick` to `now` before `send_udp` queues any ARP probe
                        // so `poll_pending_arp(now)` never treats the new entry as expired.
                        let _ = self.flush_tx();
                        match self.stack.send_udp(
                            lease.server_id,
                            DHCP_CLIENT_PORT,
                            DHCP_SERVER_PORT,
                            &pkt,
                        ) {
                            Ok(()) => {
                                let _ = self.flush_tx();
                                RENEW_RETRY_TICKS
                            }
                            Err(rustic_net::NetError::ArpTimeout) => {
                                let _ = self.flush_tx();
                                if renew_attempt >= 1 {
                                    let _ = self.send_dhcp_broadcast_pkt(lease.ip, &pkt);
                                    RENEW_RETRY_TICKS
                                } else {
                                    20
                                }
                            }
                            Err(_) => {
                                let _ = self.send_dhcp_broadcast_pkt(lease.ip, &pkt);
                                RENEW_RETRY_TICKS
                            }
                        }
                    } else {
                        let _ = self.send_dhcp_broadcast_pkt(lease.ip, &pkt);
                        RENEW_RETRY_TICKS
                    };
                    self.dhcp.state = DhcpStateMachine::Bound {
                        lease,
                        t1_tick,
                        t2_tick,
                        expiry_tick,
                        renew_xid: Some(rxid),
                        renew_attempt: renew_attempt.saturating_add(1),
                        next_renew_tick: now.saturating_add(retry_ticks),
                    };
                }
            }
        }
    }

    /// Advances DHCP/SLAAC by one non-blocking tick and builds Contract B `OP_DHCP_POLL` reply.
    pub fn poll_dhcp_async(&mut self) -> Reply {
        self.tick_dhcp();
        let now = self.clock.now_ticks();
        let cfg = self.stack.config();
        let flags = if self.dhcp_acquired {
            DHCP_POLL_FLAG_ACQUIRED
        } else {
            0
        };
        let meta = pack_dhcp_meta(
            self.dhcp.state_code(),
            self.dhcp.attempt_num(),
            flags,
            self.dhcp.elapsed_ms(now),
        );
        Reply::dhcp_poll(
            meta,
            cfg.ip,
            cfg.netmask,
            cfg.gateway,
            self.dns_server,
            self.dhcp.job_id,
            self.dhcp.err_status(),
        )
    }

    /// Runs a bounded startup DHCPv4 handshake (preserving QEMU static fallback only on
    /// QEMU / non-Wi-Fi-domain NICs).
    pub fn acquire_dhcp_lease(&mut self) -> Option<DhcpLease> {
        let fallback =
            if crate::service::uses_qemu_slirp_fallback(self.nic.mac(), self.nic.chip_code()) {
                Some(self.stack.config())
            } else {
                self.dns_server = [0, 0, 0, 0];
                None
            };
        let _ = self.start_dhcp_async(1, DHCP_STARTUP_BACKOFF_TICKS, fallback);
        let deadline = self.clock.now_ticks().saturating_add(100);
        loop {
            let _ = self.pump(POLL_STEP_TICKS);
            self.tick_dhcp();
            match &self.dhcp.state {
                DhcpStateMachine::Bound { lease, .. } | DhcpStateMachine::Slaac { lease, .. } => {
                    return Some(*lease);
                }
                DhcpStateMachine::Failed { .. } | DhcpStateMachine::Idle => return None,
                _ => {
                    if self.clock.now_ticks() >= deadline {
                        let now = self.clock.now_ticks();
                        self.finish_dhcp_failed(now, STATUS_TIMEOUT);
                        return None;
                    }
                }
            }
        }
    }

    /// Legacy synchronous `OP_DHCP_RENEW`: runs the full RFC 2131 exchange and returns
    /// an honest failure status (`STATUS_TIMEOUT` / `STATUS_IO`) with `dhcp_acquired = false`
    /// if no DHCP server responds (never faking `STATUS_OK`).
    pub fn handle_dhcp_renew_sync(&mut self) -> Reply {
        let _ = self.start_dhcp_async(0, DHCP_BACKOFF_TICKS, None);
        let deadline = self.clock.now_ticks().saturating_add(1_380);
        loop {
            let _ = self.pump(POLL_STEP_TICKS);
            self.tick_dhcp();
            match self.dhcp.state {
                DhcpStateMachine::Bound { .. } => return self.build_info_reply(),
                DhcpStateMachine::Failed { err_status } => return Reply::error(err_status),
                DhcpStateMachine::Idle => return Reply::error(STATUS_IO),
                _ => {
                    if self.clock.now_ticks() >= deadline {
                        let now = self.clock.now_ticks();
                        self.finish_dhcp_failed(now, STATUS_TIMEOUT);
                        return Reply::error(STATUS_TIMEOUT);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Request, STATUS_OK, unpack_ipv4};
    use alloc::{collections::VecDeque, vec, vec::Vec};
    use rustic_net::{
        ARP_OP_REQUEST, ETH_TYPE_ARP, ETH_TYPE_IPV4, IP_PROTO_UDP, encode_arp_reply,
        encode_ethernet, encode_ipv4, encode_udp, parse_arp, parse_ethernet, parse_ipv4, parse_udp,
    };

    const TEST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    const ROUTER_MAC: [u8; 6] = [0xdc, 0x08, 0xda, 0xc9, 0x83, 0x30];

    struct ManualClock(u64);
    impl ClockSource for ManualClock {
        fn now_ticks(&mut self) -> u64 {
            self.0
        }
    }

    struct SeqRng(u32);
    impl RngTransport for SeqRng {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), u64> {
            self.0 = self.0.wrapping_add(0x0102_0305);
            let bytes = self.0.to_be_bytes();
            for (i, b) in out.iter_mut().enumerate() {
                *b = bytes[i % 4];
            }
            Ok(())
        }
        fn shutdown(&mut self) {}
    }

    struct ScriptedDhcpNic {
        rx_queue: VecDeque<Vec<u8>>,
        respond_mode: u8, // 0=silent, 1=normal(no opt6), 2=nak_first_then_ack
        nak_sent: bool,
        seen_xids: Vec<u32>,
        seen_flags: Vec<u16>,
        lease_secs: u32,
        renew_acks: u32,
    }

    impl ScriptedDhcpNic {
        fn new(respond_mode: u8) -> Self {
            Self {
                rx_queue: VecDeque::new(),
                respond_mode,
                nak_sent: false,
                seen_xids: Vec::new(),
                seen_flags: Vec::new(),
                lease_secs: 60,
                renew_acks: 0,
            }
        }
    }

    impl NicTransport for ScriptedDhcpNic {
        fn mac(&self) -> [u8; 6] {
            TEST_MAC
        }

        fn send_frame(&mut self, frame: &[u8]) -> Result<(), u64> {
            let Ok((eth, payload)) = parse_ethernet(frame) else {
                return Ok(());
            };
            if eth.ethertype == ETH_TYPE_ARP {
                if let Ok(arp) = parse_arp(payload)
                    && arp.operation == ARP_OP_REQUEST
                    && arp.target_ip == [192, 168, 1, 1]
                {
                    let rep = encode_arp_reply(
                        ROUTER_MAC,
                        [192, 168, 1, 1],
                        arp.sender_mac,
                        arp.sender_ip,
                    );
                    self.rx_queue.push_back(encode_ethernet(
                        arp.sender_mac,
                        ROUTER_MAC,
                        ETH_TYPE_ARP,
                        &rep,
                    ));
                }
                return Ok(());
            }
            if eth.ethertype != ETH_TYPE_IPV4 {
                return Ok(());
            }
            let Ok((ip, ip_payload)) = parse_ipv4(payload) else {
                return Ok(());
            };
            if ip.protocol != IP_PROTO_UDP {
                return Ok(());
            }
            let Ok((udp, body)) = parse_udp(ip.src_ip, ip.dst_ip, ip_payload) else {
                return Ok(());
            };
            if udp.dst_port != DHCP_SERVER_PORT || body.len() < 244 {
                return Ok(());
            }
            let xid = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
            let flags = u16::from_be_bytes([body[10], body[11]]);
            self.seen_xids.push(xid);
            self.seen_flags.push(flags);

            if self.respond_mode == 0 {
                return Ok(());
            }

            let req_type = body[242];
            let ciaddr = [body[12], body[13], body[14], body[15]];
            let reply_type = match req_type {
                1 => DHCP_OFFER,
                3 => {
                    if self.respond_mode == 2 && !self.nak_sent {
                        self.nak_sent = true;
                        DHCP_NAK
                    } else {
                        if ciaddr != [0, 0, 0, 0] {
                            self.renew_acks += 1;
                        }
                        DHCP_ACK
                    }
                }
                _ => return Ok(()),
            };

            let mut dhcp = vec![0u8; 240];
            dhcp[0] = 2;
            dhcp[1] = 1;
            dhcp[2] = 6;
            dhcp[4..8].copy_from_slice(&xid.to_be_bytes());
            dhcp[16..20].copy_from_slice(&[192, 168, 1, 88]);
            dhcp[28..34].copy_from_slice(&TEST_MAC);
            dhcp[236..240].copy_from_slice(&[99, 130, 83, 99]);
            dhcp.extend_from_slice(&[53, 1, reply_type]);
            if reply_type != DHCP_NAK {
                dhcp.extend_from_slice(&[1, 4, 255, 255, 255, 0]);
                dhcp.extend_from_slice(&[3, 4, 192, 168, 1, 1]);
                // Deliberately omit Option 6 (DNS) to test gateway fallback!
                dhcp.extend_from_slice(&[51, 4]);
                dhcp.extend_from_slice(&self.lease_secs.to_be_bytes());
            }
            dhcp.push(255);

            // Use a non-67 source port to prove relay compatibility + IPv4 src_ip server_id fallback!
            let dst_ip = if flags == 0x8000 {
                [255, 255, 255, 255]
            } else {
                [192, 168, 1, 88]
            };
            let udp_out =
                encode_udp([192, 168, 1, 1], dst_ip, 1067, DHCP_CLIENT_PORT, &dhcp).unwrap();
            let ip_out =
                encode_ipv4([192, 168, 1, 1], dst_ip, IP_PROTO_UDP, 1, 64, &udp_out).unwrap();
            self.rx_queue.push_back(encode_ethernet(
                TEST_MAC,
                ROUTER_MAC,
                ETH_TYPE_IPV4,
                &ip_out,
            ));
            Ok(())
        }

        fn recv_frame(&mut self, out: &mut [u8], _timeout_ticks: u64) -> Result<usize, u64> {
            let Some(frame) = self.rx_queue.pop_front() else {
                return Ok(0);
            };
            let n = frame.len().min(out.len());
            out[..n].copy_from_slice(&frame[..n]);
            Ok(n)
        }

        fn shutdown(&mut self) {}
    }

    #[test]
    fn async_dhcp_nak_restart_gateway_dns_fallback_and_t1_renewal() {
        let mut svc = NetService::new(ScriptedDhcpNic::new(2), SeqRng(1), ManualClock(100));

        // 1. OP_DHCP_START returns immediately in Discovering state with IP 0.0.0.0.
        let started = svc.dispatch(Request::DhcpStart { flags: 0 }, None);
        assert_eq!(started.status, STATUS_OK);
        assert_eq!(started.w1, 1); // job_id
        assert_eq!(started.w2, u64::from(DHCP_STATE_DISCOVERING));
        assert_eq!(svc.net_config().ip, [0, 0, 0, 0]);
        assert!(!svc.dhcp_acquired());

        // 2. Poll 1: receives OFFER -> transitions to Requesting & sends REQUEST.
        let p1 = svc.dispatch(Request::DhcpPoll, None);
        assert_eq!((p1.w1 & 0xFF) as u8, DHCP_STATE_REQUESTING);

        // 3. Poll 2: receives DHCPNAK -> restarts Discovering with a FRESH xid!
        let p2 = svc.dispatch(Request::DhcpPoll, None);
        assert_eq!((p2.w1 & 0xFF) as u8, DHCP_STATE_DISCOVERING);
        let xids = &svc.nic_mut_for_test().seen_xids;
        assert!(xids.len() >= 3);
        assert_ne!(xids[0], *xids.last().unwrap());

        // 4. Poll 3 & 4: fresh DISCOVER -> OFFER -> REQUEST -> ACK -> Slaac (IPv4 already bound!).
        let _ = svc.dispatch(Request::DhcpPoll, None);
        let p4 = svc.dispatch(Request::DhcpPoll, None);
        assert_eq!((p4.w1 & 0xFF) as u8, DHCP_STATE_SLAAC);
        assert_eq!(((p4.w1 >> 16) & 0xFF) as u8 & DHCP_POLL_FLAG_ACQUIRED, 1);
        assert_eq!(unpack_ipv4(p4.w2), Some([192, 168, 1, 88]));
        assert_eq!(unpack_ipv4(p4.w4), Some([192, 168, 1, 1]));
        // Option 6 omitted -> DNS fell back to gateway 192.168.1.1!
        assert_eq!(unpack_ipv4(p4.w5), Some([192, 168, 1, 1]));

        // 5. Advance 35 ticks past SLAAC window -> transitions cleanly to Bound!
        svc.clock.0 += 40;
        let p5 = svc.dispatch(Request::DhcpPoll, None);
        assert_eq!((p5.w1 & 0xFF) as u8, DHCP_STATE_BOUND);
        assert_eq!(p5.w7, STATUS_OK);

        // 6. Advance past T1 (30s = 3000 ticks for 60s lease) -> background T1 renewal runs!
        //    First tick probes ARP for router 192.168.1.1; 20 ticks later unicast DHCPREQUEST fires.
        svc.clock.0 += 3_100;
        svc.tick_dhcp();
        svc.clock.0 += 20;
        svc.tick_dhcp();
        // Deliver the T1 ACK on next tick:
        svc.tick_dhcp();
        assert!(svc.nic_mut_for_test().renew_acks >= 1);
        assert!(svc.dhcp_acquired());
    }

    #[test]
    fn async_dhcp_backoff_and_honest_failure_and_pure_ipv6_info() {
        let mut svc = NetService::new(ScriptedDhcpNic::new(0), SeqRng(9), ManualClock(0));

        // Pure read-only OP_IPV6_INFO must emit ZERO frames and return immediately.
        let v6 = svc.dispatch(Request::Ipv6Info, None);
        assert_eq!(v6.status, STATUS_OK);
        assert!(svc.nic_mut_for_test().seen_xids.is_empty());

        let _ = svc.dispatch(Request::DhcpStart { flags: 0 }, None);
        // Step through the exact backoff schedule: 0.4s, 0.8s, 1.5s, 2.5s, 4.0s, 4.0s.
        let mut elapsed = 0u64;
        for &step in DHCP_BACKOFF_TICKS {
            elapsed += step;
            svc.clock.0 = elapsed;
            let _ = svc.dispatch(Request::DhcpPoll, None);
        }
        let final_poll = svc.dispatch(Request::DhcpPoll, None);
        assert_eq!((final_poll.w1 & 0xFF) as u8, DHCP_STATE_FAILED);
        assert_eq!(((final_poll.w1 >> 16) & 0xFF) as u8, 0);
        assert_eq!(final_poll.w7, STATUS_TIMEOUT);
        assert!(!svc.dhcp_acquired());
        // Verify unicast-first cadence: [0x0000, 0x0000, 0x8000, 0x0000, 0x8000, 0x0000].
        assert_eq!(
            svc.nic_mut_for_test().seen_flags,
            vec![0x0000, 0x0000, 0x8000, 0x0000, 0x8000, 0x0000]
        );

        // Legacy OP_DHCP_RENEW on silent NIC must return honest STATUS_TIMEOUT, never STATUS_OK!
        struct AdvancingClock(u64);
        impl ClockSource for AdvancingClock {
            fn now_ticks(&mut self) -> u64 {
                self.0 += 10;
                self.0
            }
        }
        let mut sync_svc = NetService::new(ScriptedDhcpNic::new(0), SeqRng(3), AdvancingClock(0));
        let renew_rep = sync_svc.dispatch(Request::DhcpRenew, None);
        assert_eq!(renew_rep.status, STATUS_TIMEOUT);
        assert!(!sync_svc.dhcp_acquired());
    }
}
