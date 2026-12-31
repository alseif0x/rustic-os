// SPDX-License-Identifier: Apache-2.0
//! Non-suicidal bounded outbound IPC reply queue for `driver-vm-srv` (`#![forbid(unsafe_code)]`).
//!
//! Kernel IPC channels hold 2 slots per direction. When `rbus-broker`, `net-srv`,
//! `vfs-srv`, or `compositor` briefly stalls and returns `WouldBlock`, closing the
//! server endpoint permanently severs Wi-Fi/BT/Net/Storage/Audio/Input. This queue
//! retains replies for up to [`REPLY_TTL_TICKS`] (1 s), retries them non-blockingly
//! every event-loop tick, drops only expired stale replies without closing the
//! endpoint, and closes the endpoint exclusively on [`ReplySendError::Closed`].

use alloc::collections::VecDeque;

/// Retry budget (100 ticks @ 100 Hz = 1 s) before dropping an undeliverable stale reply.
pub const REPLY_TTL_TICKS: u64 = 100;
/// Maximum queued replies retained per endpoint while peer is backpressured.
pub const MAX_QUEUED_REPLIES: usize = 4;

/// Transport outcome from a single non-blocking `Endpoint::send` attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplySendError {
    WouldBlock,
    Closed,
    Other,
}

/// High-level delivery result for callers to decide whether to close the endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyDelivery {
    Delivered,
    Queued,
    PeerClosed,
}

/// Bounded FIFO outbound reply queue with per-reply expiry TTL.
#[derive(Default)]
pub struct OutboundReplyQueue {
    pending: VecDeque<(u64, [u64; 8], u64)>,
}

impl OutboundReplyQueue {
    pub const fn new() -> Self {
        Self {
            pending: VecDeque::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub fn len(&self) -> usize {
        self.pending.len()
    }

    pub fn clear(&mut self) {
        self.pending.clear();
    }

    /// Returns `Some(1)` when queued replies need a 1-tick retry wakeup.
    pub fn pending_remaining_ticks(&self) -> Option<u64> {
        (!self.pending.is_empty()).then_some(1)
    }

    /// Attempts to flush queued replies in FIFO order.
    ///
    /// Expired stale replies (`now_tick >= deadline`) that still hit `WouldBlock`
    /// are dropped individually without closing the endpoint. Only
    /// [`ReplySendError::Closed`] reports [`ReplyDelivery::PeerClosed`].
    pub fn flush(
        &mut self,
        now_tick: u64,
        mut try_send: impl FnMut(u64, [u64; 8]) -> Result<(), ReplySendError>,
    ) -> ReplyDelivery {
        while let Some(&(corr, words, deadline)) = self.pending.front() {
            match try_send(corr, words) {
                Ok(()) => {
                    let _ = self.pending.pop_front();
                }
                Err(ReplySendError::Closed) => {
                    self.pending.clear();
                    return ReplyDelivery::PeerClosed;
                }
                Err(ReplySendError::WouldBlock) => {
                    if now_tick >= deadline {
                        let _ = self.pending.pop_front();
                        continue;
                    }
                    return ReplyDelivery::Queued;
                }
                Err(ReplySendError::Other) => {
                    let _ = self.pending.pop_front();
                }
            }
        }
        ReplyDelivery::Delivered
    }

    /// Sends `(corr, words)` immediately if the queue is clear, otherwise queues it
    /// for bounded retry without ever closing the endpoint on `WouldBlock`.
    pub fn send_or_queue(
        &mut self,
        corr: u64,
        words: [u64; 8],
        now_tick: u64,
        mut try_send: impl FnMut(u64, [u64; 8]) -> Result<(), ReplySendError>,
    ) -> ReplyDelivery {
        match self.flush(now_tick, &mut try_send) {
            ReplyDelivery::PeerClosed => return ReplyDelivery::PeerClosed,
            ReplyDelivery::Delivered => match try_send(corr, words) {
                Ok(()) | Err(ReplySendError::Other) => return ReplyDelivery::Delivered,
                Err(ReplySendError::Closed) => return ReplyDelivery::PeerClosed,
                Err(ReplySendError::WouldBlock) => {}
            },
            ReplyDelivery::Queued => {}
        }

        while self.pending.len() >= MAX_QUEUED_REPLIES {
            let _ = self.pending.pop_front();
        }
        self.pending
            .push_back((corr, words, now_tick.saturating_add(REPLY_TTL_TICKS)));
        ReplyDelivery::Queued
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn try_send_endpoint(
    endpoint: &rustic_sdk::ipc::Endpoint,
    corr: u64,
    words: [u64; 8],
) -> Result<(), ReplySendError> {
    use rustic_sdk::{
        Error,
        abi::{ipc as ipc_abi, runtime as rt_abi},
        ipc::Message,
    };

    let encoded = rt_abi::encode(words);
    let msg = Message::new(corr, &encoded).map_err(|_| ReplySendError::Other)?;
    match endpoint.send(&msg) {
        Ok(()) => Ok(()),
        Err(Error::Ipc(ipc_abi::Error::WouldBlock)) => Err(ReplySendError::WouldBlock),
        Err(Error::Ipc(ipc_abi::Error::Closed)) => Err(ReplySendError::Closed),
        Err(_) => Err(ReplySendError::Other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn transient_would_block_retries_and_delivers_without_closing() {
        let mut q = OutboundReplyQueue::new();
        let mut sent = Vec::new();

        let d1 = q.send_or_queue(10, [1; 8], 50, |_, _| Err(ReplySendError::WouldBlock));
        assert_eq!(d1, ReplyDelivery::Queued);
        assert_eq!(q.len(), 1);
        assert_eq!(q.pending_remaining_ticks(), Some(1));

        // Still blocked 50 ticks later (within 100-tick TTL): stays queued, NOT closed.
        let d2 = q.flush(100, |_, _| Err(ReplySendError::WouldBlock));
        assert_eq!(d2, ReplyDelivery::Queued);
        assert_eq!(q.len(), 1);

        // Peer drains at tick 120: queued reply is delivered cleanly.
        let d3 = q.flush(120, |corr, words| {
            sent.push((corr, words));
            Ok(())
        });
        assert_eq!(d3, ReplyDelivery::Delivered);
        assert!(q.is_empty());
        assert_eq!(sent, alloc::vec![(10, [1; 8])]);
    }

    #[test]
    fn prolonged_would_block_drops_only_stale_reply_and_keeps_endpoint_alive() {
        let mut q = OutboundReplyQueue::new();
        assert_eq!(
            q.send_or_queue(1, [1; 8], 10, |_, _| Err(ReplySendError::WouldBlock)),
            ReplyDelivery::Queued
        );
        // Past 10 + 100 = 110 ticks: stale reply expires and is dropped cleanly.
        let res = q.flush(110, |_, _| Err(ReplySendError::WouldBlock));
        assert_eq!(res, ReplyDelivery::Delivered);
        assert!(q.is_empty());

        // Endpoint stays alive: subsequent reply succeeds immediately.
        let mut delivered = None;
        let ok = q.send_or_queue(2, [2; 8], 111, |corr, words| {
            delivered = Some((corr, words));
            Ok(())
        });
        assert_eq!(ok, ReplyDelivery::Delivered);
        assert_eq!(delivered, Some((2, [2; 8])));
    }

    #[test]
    fn peer_closed_is_reported_immediately_and_clears_queue() {
        let mut q = OutboundReplyQueue::new();
        assert_eq!(
            q.send_or_queue(5, [5; 8], 0, |_, _| Err(ReplySendError::WouldBlock)),
            ReplyDelivery::Queued
        );
        assert_eq!(
            q.flush(1, |_, _| Err(ReplySendError::Closed)),
            ReplyDelivery::PeerClosed
        );
        assert!(q.is_empty());
    }
}
