// SPDX-License-Identifier: Apache-2.0
use super::{
    Error, Message,
    channel::Channel,
    handles::{Endpoint, Table},
};
use alloc::vec::Vec;
use rustic_abi::ipc::{ALL, READ, WRITE};

struct ChannelSlot {
    channel: Channel,
    owners: [Option<u64>; 2],
}

pub struct Broker {
    channels: Vec<Option<ChannelSlot>>,
    handles: Table,
    next_channel: u64,
    next_generation: u64,
}
impl Default for Broker {
    fn default() -> Self {
        Self::new()
    }
}
impl Broker {
    pub const fn new() -> Self {
        Self {
            channels: Vec::new(),
            handles: Table::new(0, ALL, rustic_abi::ipc::TRANSFER),
            next_channel: 1,
            next_generation: 1,
        }
    }
    fn slot(&self, endpoint: Endpoint) -> usize {
        self.channels
            .iter()
            .position(|c| c.as_ref().is_some_and(|c| c.channel.id == endpoint.channel))
            .expect("live handle owns channel")
    }
    pub fn connect(&mut self, a: u64, b: u64) -> Result<(u64, u64), Error> {
        let existing = self.channels.iter().position(Option::is_none);
        if existing.is_none() && self.channels.len() >= super::CHANNELS {
            return Err(Error::Quota);
        }
        let next = self.next_channel.checked_add(1).ok_or(Error::Quota)?;
        let initial_gen = self.next_generation;
        let next_gen = self.next_generation.checked_add(1).ok_or(Error::Quota)?;
        let endpoint = Endpoint {
            channel: self.next_channel,
            side: 0,
            generation: initial_gen,
        };
        let first = self.handles.grant(a, endpoint, ALL)?;
        let second = match self.handles.grant(
            b,
            Endpoint {
                side: 1,
                ..endpoint
            },
            ALL,
        ) {
            Ok(id) => id,
            Err(error) => {
                self.handles.remove(a, first)?;
                return Err(error.into());
            }
        };
        let channel = Some(ChannelSlot {
            channel: Channel::new(self.next_channel, initial_gen),
            owners: [Some(a), Some(b)],
        });
        match existing {
            Some(slot) => self.channels[slot] = channel,
            None => self.channels.push(channel),
        }
        self.next_channel = next;
        self.next_generation = next_gen;
        Ok((first, second))
    }
    pub fn check(&self, owner: u64, handle: u64, right: u8) -> Result<(), Error> {
        self.handles
            .resolve(owner, handle, right)
            .map(|_| ())
            .map_err(Into::into)
    }
    /// Return the peer endpoint's current owner PID if `owner` holds `handle`
    /// with `WRITE` right and the peer endpoint is still open.
    pub fn peer_of(&self, owner: u64, handle: u64) -> Option<u64> {
        let endpoint = self.handles.resolve(owner, handle, WRITE).ok()?;
        let slot = self.slot(endpoint);
        self.channels[slot].as_ref()?.owners[1 - endpoint.side]
    }
    pub fn send(&mut self, owner: u64, handle: u64, bytes: &[u8]) -> Result<(), Error> {
        let endpoint = self.handles.resolve(owner, handle, WRITE)?;
        let message = Message::decode(bytes, owner)?;
        let slot = self.slot(endpoint);
        self.channels[slot]
            .as_mut()
            .unwrap()
            .channel
            .send(endpoint.side, message)
    }
    /// Return the current monotonic generation stamped on `(owner, handle)`,
    /// or `None` if the handle is invalid or not owned by `owner`.
    pub fn endpoint_generation(&self, owner: u64, handle: u64) -> Option<u64> {
        let endpoint = self.handles.resolve(owner, handle, 0).ok()?;
        let slot = self.slot(endpoint);
        let channel_gen = self.channels[slot]
            .as_ref()?
            .channel
            .generation(endpoint.side);
        debug_assert_eq!(endpoint.generation, channel_gen);
        Some(channel_gen)
    }
    /// Send `bytes` only if `(owner, handle)` still matches `expected_gen`.
    ///
    /// Rejects stale generations with `Error::Denied` so late messages from
    /// prior service instances cannot enter the peer queue after a rebind.
    pub fn send_with_generation(
        &mut self,
        owner: u64,
        handle: u64,
        expected_gen: u64,
        bytes: &[u8],
    ) -> Result<(), Error> {
        let endpoint = self.handles.resolve(owner, handle, WRITE)?;
        let slot = self.slot(endpoint);
        let current_gen = self.channels[slot]
            .as_ref()
            .unwrap()
            .channel
            .generation(endpoint.side);
        if endpoint.generation != expected_gen || current_gen != expected_gen {
            return Err(Error::Denied);
        }
        let message = Message::decode(bytes, owner)?;
        self.channels[slot]
            .as_mut()
            .unwrap()
            .channel
            .send(endpoint.side, message)
    }
    /// Allocate a new monotonic generation for `(owner, handle)`, update both
    /// the handle entry and channel side generation, and drain stale queued
    /// messages waiting for this side.
    pub fn rebind_generation(&mut self, owner: u64, handle: u64) -> Result<u64, Error> {
        let _ = self.handles.resolve(owner, handle, 0)?;
        let new_gen = self.next_generation;
        let next_gen = self.next_generation.checked_add(1).ok_or(Error::Quota)?;
        let endpoint = self.handles.set_generation(owner, handle, new_gen)?;
        let slot = self.slot(endpoint);
        self.channels[slot]
            .as_mut()
            .unwrap()
            .channel
            .rebind_side(endpoint.side, new_gen);
        self.next_generation = next_gen;
        Ok(new_gen)
    }
    pub fn peek(&self, owner: u64, handle: u64) -> Result<Message, Error> {
        let endpoint = self.handles.resolve(owner, handle, READ)?;
        self.channels[self.slot(endpoint)]
            .as_ref()
            .unwrap()
            .channel
            .peek(endpoint.side)
            .copied()
    }
    /// Caller commits only after successful copyout; no user runs between peek/pop.
    pub fn consume(&mut self, owner: u64, handle: u64) -> Result<(), Error> {
        let endpoint = self.handles.resolve(owner, handle, READ)?;
        let slot = self.slot(endpoint);
        self.channels[slot]
            .as_ref()
            .unwrap()
            .channel
            .peek(endpoint.side)?;
        self.channels[slot]
            .as_mut()
            .unwrap()
            .channel
            .pop(endpoint.side);
        Ok(())
    }
    pub fn close(&mut self, owner: u64, handle: u64) -> Result<(), Error> {
        let endpoint = self.handles.remove(owner, handle)?;
        let slot = self.slot(endpoint);
        let entry = self.channels[slot].as_mut().unwrap();
        entry.owners[endpoint.side] = None;
        if entry.channel.close(endpoint.side) {
            self.channels[slot] = None;
        }
        Ok(())
    }
    pub fn close_owner(&mut self, owner: u64) {
        while let Some(handle) = self.handles.first(owner) {
            self.close(owner, handle).expect("owned live handle");
        }
    }
    /// Explicit move for the trusted launcher; rights may only decrease.
    pub fn transfer(
        &mut self,
        owner: u64,
        handle: u64,
        target: u64,
        rights: u8,
    ) -> Result<u64, Error> {
        let moved = self.handles.transfer(owner, handle, target, rights)?;
        let endpoint = self
            .handles
            .resolve(target, moved, 0)
            .expect("transferred handle resolves for new owner");
        let slot = self.slot(endpoint);
        self.channels[slot].as_mut().unwrap().owners[endpoint.side] = Some(target);
        Ok(moved)
    }
    pub fn counts(&self) -> (usize, usize) {
        (self.channels.iter().flatten().count(), self.handles.count())
    }

    pub fn max_owner_handles(&self) -> usize {
        self.handles.max_owner_count()
    }
}
