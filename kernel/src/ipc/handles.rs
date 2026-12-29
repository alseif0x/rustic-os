// SPDX-License-Identifier: Apache-2.0
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Endpoint {
    pub(super) channel: u64,
    pub(super) side: usize,
    pub(super) generation: u64,
}

pub(super) struct Table {
    inner:
        crate::handles::Table<Endpoint, { super::ENDPOINT_HANDLES }, { super::HANDLES_PER_OWNER }>,
    rebound_generations: Vec<(u64, u64)>,
}

impl Table {
    pub(super) const fn new(domain: u8, allowed: u8, transfer_right: u8) -> Self {
        Self {
            inner: crate::handles::Table::new(domain, allowed, transfer_right),
            rebound_generations: Vec::new(),
        }
    }

    pub(super) fn grant(
        &mut self,
        owner: u64,
        object: Endpoint,
        rights: u8,
    ) -> Result<u64, crate::handles::Error> {
        self.inner.grant(owner, object, rights)
    }

    pub(super) fn resolve(
        &self,
        owner: u64,
        id: u64,
        right: u8,
    ) -> Result<Endpoint, crate::handles::Error> {
        let mut endpoint = self.inner.resolve(owner, id, right)?;
        if let Some(&(_, generation)) = self
            .rebound_generations
            .iter()
            .find(|&&(handle, _)| handle == id)
        {
            endpoint.generation = generation;
        }
        Ok(endpoint)
    }

    pub(super) fn set_generation(
        &mut self,
        owner: u64,
        id: u64,
        new_gen: u64,
    ) -> Result<Endpoint, crate::handles::Error> {
        let mut endpoint = self.inner.resolve(owner, id, 0)?;
        if let Some(entry) = self
            .rebound_generations
            .iter_mut()
            .find(|(handle, _)| *handle == id)
        {
            entry.1 = new_gen;
        } else {
            self.rebound_generations.push((id, new_gen));
        }
        endpoint.generation = new_gen;
        Ok(endpoint)
    }

    pub(super) fn remove(
        &mut self,
        owner: u64,
        id: u64,
    ) -> Result<Endpoint, crate::handles::Error> {
        let mut endpoint = self.inner.remove(owner, id)?;
        if let Some(pos) = self
            .rebound_generations
            .iter()
            .position(|&(handle, _)| handle == id)
        {
            endpoint.generation = self.rebound_generations.swap_remove(pos).1;
        }
        Ok(endpoint)
    }

    pub(super) fn transfer(
        &mut self,
        owner: u64,
        id: u64,
        target: u64,
        rights: u8,
    ) -> Result<u64, crate::handles::Error> {
        let moved = self.inner.transfer(owner, id, target, rights)?;
        if let Some(entry) = self
            .rebound_generations
            .iter_mut()
            .find(|(handle, _)| *handle == id)
        {
            entry.0 = moved;
        }
        Ok(moved)
    }

    pub(super) fn first(&self, owner: u64) -> Option<u64> {
        self.inner.first(owner)
    }

    pub(super) fn count(&self) -> usize {
        self.inner.count()
    }

    pub(super) fn max_owner_count(&self) -> usize {
        self.inner.max_owner_count()
    }
}
