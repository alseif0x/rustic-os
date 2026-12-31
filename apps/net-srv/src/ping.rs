// SPDX-License-Identifier: Apache-2.0
//! ICMPv4 (`ping`) and ICMPv6 (`ping6`) echo request/reply handlers for [`NetService`].

use crate::drivers::{ClockSource, NicTransport, RngTransport};
use crate::service::{NetService, POLL_STEP_TICKS};
use crate::wire::STATUS_TIMEOUT;

const PING4_TIMEOUT_TICKS: u64 = 200;
const PING4_RETRY_TICKS: u64 = 40;
const PING6_TIMEOUT_TICKS: u64 = 200;
const PING6_RETRY_TICKS: u64 = 40;

impl<N: NicTransport, R: RngTransport, C: ClockSource> NetService<N, R, C> {
    pub(crate) fn ping_v4(&mut self, dst_ip: [u8; 4]) -> Result<(u64, u64, u8), u64> {
        let mut entropy = [0u8; 2];
        self.rng.fill(&mut entropy)?;
        let id = u16::from_le_bytes(entropy).max(1);
        let payload = b"rustic-ping4-echo-payload-32byte";
        let start = self.clock.now_ticks();
        let deadline = start.saturating_add(PING4_TIMEOUT_TICKS);
        let mut next_send = start;
        let mut seq = 1u16;

        loop {
            let now = self.clock.now_ticks();
            if now >= next_send {
                self.flush_tx()?;
                let _ = self.stack.send_icmpv4_echo(dst_ip, id, seq, payload);
                self.flush_tx()?;
                seq = seq.wrapping_add(1).max(1);
                next_send = now.saturating_add(PING4_RETRY_TICKS);
            }
            self.pump(POLL_STEP_TICKS)?;
            while let Some(rep) = self.stack.recv_icmpv4_echo_reply() {
                if rep.src_ip == dst_ip && rep.identifier == id {
                    let rtt = self.clock.now_ticks().saturating_sub(start);
                    return Ok((rtt, rep.payload.len() as u64, rep.ttl));
                }
            }
            if self.clock.now_ticks() >= deadline {
                return Err(STATUS_TIMEOUT);
            }
        }
    }

    pub(crate) fn ping_v6(&mut self, dst_ip: [u8; 16]) -> Result<(u64, u64), u64> {
        let mut entropy = [0u8; 2];
        self.rng.fill(&mut entropy)?;
        let id = u16::from_le_bytes(entropy).max(1);
        let payload = b"rustic-ping6";
        let start = self.clock.now_ticks();
        let deadline = start.saturating_add(PING6_TIMEOUT_TICKS);
        let mut next_send = start;
        let mut seq = 1u16;

        loop {
            let now = self.clock.now_ticks();
            if now >= next_send {
                self.flush_tx()?;
                let _ = self.stack.send_icmpv6_echo(dst_ip, id, seq, payload);
                self.flush_tx()?;
                seq = seq.wrapping_add(1).max(1);
                next_send = now.saturating_add(PING6_RETRY_TICKS);
            }
            self.pump(POLL_STEP_TICKS)?;
            while let Some((src_ip, rep_id, _rep_seq, data)) = self.stack.recv_icmpv6_echo_reply() {
                if src_ip == dst_ip && rep_id == id {
                    let rtt = self.clock.now_ticks().saturating_sub(start);
                    return Ok((rtt, data.len() as u64));
                }
            }
            if self.clock.now_ticks() >= deadline {
                return Err(STATUS_TIMEOUT);
            }
        }
    }
}
