// SPDX-License-Identifier: Apache-2.0
//! Non-blocking readiness poller (`mio`-style `Poll`, `Token`, `Interest`, `Events`)
//! layered over RusticOS `WAIT_SET` (`syscall 19`) for Servo Readiness Gate G1.
#![forbid(unsafe_code)]

use alloc::vec::Vec;
use core::ops::BitOr;

use crate::{io, time::Duration};

/// Maximum kernel wait handles submitted to one `WAIT_SET` call.
pub const MAX_POLL_HANDLES: usize = rustic_sdk::abi::runtime::MAX_WAIT_HANDLES;

/// Caller-chosen opaque identifier associating a readiness [`Event`] with a registered source.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Token(pub usize);

/// Bitmask of readiness interests requested when registering a [`Source`] with [`Poll`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Interest(u8);

impl Interest {
    /// Interest in readable readiness (incoming bytes, datagrams, IPC messages, or EOF).
    pub const READABLE: Self = Self(1 << 0);
    /// Interest in writable readiness (available transmit buffer capacity).
    pub const WRITABLE: Self = Self(1 << 1);

    /// Returns `true` if readable readiness is included.
    pub const fn is_readable(self) -> bool {
        self.0 & Self::READABLE.0 != 0
    }

    /// Returns `true` if writable readiness is included.
    pub const fn is_writable(self) -> bool {
        self.0 & Self::WRITABLE.0 != 0
    }

    /// Combines two interest sets.
    pub const fn add(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl BitOr for Interest {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.add(rhs)
    }
}

/// One readiness notification emitted by [`Poll::poll`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    token: Token,
    readable: bool,
    writable: bool,
}

impl Event {
    /// Returns the caller-assigned registration [`Token`].
    pub const fn token(&self) -> Token {
        self.token
    }

    /// Returns `true` when the source reported readable readiness.
    pub const fn is_readable(&self) -> bool {
        self.readable
    }

    /// Returns `true` when the source reported writable readiness.
    pub const fn is_writable(&self) -> bool {
        self.writable
    }
}

/// Reusable container of [`Event`]s populated by [`Poll::poll`].
#[derive(Clone, Debug, Default)]
pub struct Events {
    items: Vec<Event>,
    capacity: usize,
}

impl Events {
    /// Allocates an empty event buffer with bounded `capacity`.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            items: Vec::with_capacity(capacity),
            capacity,
        }
    }

    /// Removes all events from a previous poll cycle.
    pub fn clear(&mut self) {
        self.items.clear();
    }

    /// Returns the number of events captured in the latest poll cycle.
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Returns `true` if no events were captured.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Iterates over captured [`Event`]s.
    pub fn iter(&self) -> core::slice::Iter<'_, Event> {
        self.items.iter()
    }

    fn push(&mut self, event: Event) {
        if self.items.len() < self.capacity {
            self.items.push(event);
        }
    }
}

/// Trait implemented by non-blocking sockets, IPC endpoints, or event sources monitored by [`Poll`].
pub trait Source {
    /// Optional kernel waitable handle token (IPC endpoint or IRQ handle) for `WAIT_SET` sleep.
    fn wait_handle(&self) -> Option<u64> {
        None
    }

    /// Non-blocking instantaneous readiness query returning `(readable, writable)`.
    fn readiness(&self) -> (bool, bool);
}

struct Registration {
    token: Token,
    interest: Interest,
}

/// Non-blocking readiness multiplexer (`mio::Poll`-compatible semantics) backed by
/// RusticOS kernel `WAIT_SET` on guest targets.
#[derive(Default)]
pub struct Poll {
    registrations: Vec<Registration>,
}

impl Poll {
    /// Creates an empty [`Poll`] registry.
    pub const fn new() -> Self {
        Self {
            registrations: Vec::new(),
        }
    }

    /// Registers `token` with `interest`. Returns `AlreadyExists` if `token` is already registered.
    pub fn register(&mut self, token: Token, interest: Interest) -> io::Result<()> {
        if self.registrations.iter().any(|r| r.token == token) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "poll token already registered",
            ));
        }
        self.registrations.push(Registration { token, interest });
        Ok(())
    }

    /// Updates the [`Interest`] mask of an existing registered `token`.
    pub fn reregister(&mut self, token: Token, interest: Interest) -> io::Result<()> {
        let Some(reg) = self.registrations.iter_mut().find(|r| r.token == token) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "poll token not registered",
            ));
        };
        reg.interest = interest;
        Ok(())
    }

    /// Removes `token` from this [`Poll`] registry.
    pub fn deregister(&mut self, token: Token) -> io::Result<()> {
        let Some(pos) = self.registrations.iter().position(|r| r.token == token) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "poll token not registered",
            ));
        };
        self.registrations.swap_remove(pos);
        Ok(())
    }

    /// Returns the number of registered tokens.
    pub fn len(&self) -> usize {
        self.registrations.len()
    }

    /// Returns `true` when zero tokens are registered.
    pub fn is_empty(&self) -> bool {
        self.registrations.is_empty()
    }

    /// Polls `sources` (each paired with its [`Token`]) for readiness matching registered
    /// [`Interest`]s, blocking via kernel `WAIT_SET` on guest targets up to `timeout` when
    /// no source is immediately ready.
    pub fn poll(
        &self,
        events: &mut Events,
        sources: &[(Token, &dyn Source)],
        timeout: Option<Duration>,
    ) -> io::Result<usize> {
        events.clear();
        self.collect_ready(events, sources);
        if !events.is_empty() || timeout == Some(Duration::ZERO) {
            return Ok(events.len());
        }

        #[cfg(all(target_arch = "x86_64", target_os = "none"))]
        {
            let mut handles = [0u64; MAX_POLL_HANDLES];
            let mut count = 0usize;
            for (token, src) in sources {
                if self.registrations.iter().any(|r| r.token == *token)
                    && let Some(h) = src.wait_handle()
                    && h != 0
                    && !handles[..count].contains(&h)
                    && count < MAX_POLL_HANDLES
                {
                    handles[count] = h;
                    count += 1;
                }
            }
            if count > 0 {
                // Convert Duration to kernel 100 Hz tick budget (10 ms/tick, minimum 1 tick).
                let ticks = match timeout {
                    None => 0, // wait indefinitely in kernel WAIT_SET
                    Some(dur) => (dur.as_millis() as u64).div_ceil(10).max(1),
                };
                let _ = rustic_sdk::runtime::wait_set(&handles[..count], ticks);
                self.collect_ready(events, sources);
            }
        }

        Ok(events.len())
    }

    fn collect_ready(&self, events: &mut Events, sources: &[(Token, &dyn Source)]) {
        for reg in &self.registrations {
            let Some((_, src)) = sources.iter().find(|(t, _)| *t == reg.token) else {
                continue;
            };
            let (can_read, can_write) = src.readiness();
            let readable = reg.interest.is_readable() && can_read;
            let writable = reg.interest.is_writable() && can_write;
            if readable || writable {
                events.push(Event {
                    token: reg.token,
                    readable,
                    writable,
                });
            }
        }
    }
}
