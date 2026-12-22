// SPDX-License-Identifier: Apache-2.0
use super::Error;
use alloc::vec::Vec;
#[derive(Clone, Copy)]
struct Entry<T: Copy> {
    id: u64,
    owner: u64,
    object: T,
    rights: u8,
}
pub(crate) struct Table<T: Copy, const CAPACITY: usize, const PER_OWNER: usize> {
    entries: Vec<Option<Entry<T>>>,
    next: u64,
    domain: u64,
    allowed: u8,
    transfer_right: u8,
}

impl<T: Copy, const CAPACITY: usize, const PER_OWNER: usize> Table<T, CAPACITY, PER_OWNER> {
    pub(crate) const fn new(domain: u8, allowed: u8, transfer_right: u8) -> Self {
        Self {
            entries: Vec::new(),
            next: 1,
            domain: (domain as u64) << 56,
            allowed,
            transfer_right,
        }
    }
    fn room(&self, owner: u64) -> bool {
        self.entries
            .iter()
            .flatten()
            .filter(|e| e.owner == owner)
            .count()
            < PER_OWNER
    }
    fn index(&self, owner: u64, id: u64) -> Result<usize, Error> {
        self.entries
            .iter()
            .position(|e| e.is_some_and(|e| e.id == id && e.owner == owner))
            .ok_or(Error::Handle)
    }
    pub(crate) fn grant(&mut self, owner: u64, object: T, rights: u8) -> Result<u64, Error> {
        if rights == 0 || rights & !self.allowed != 0 {
            return Err(Error::Denied);
        }
        if !self.room(owner) {
            return Err(Error::Quota);
        }
        let existing = self.entries.iter().position(Option::is_none);
        if existing.is_none() && self.entries.len() >= CAPACITY {
            return Err(Error::Quota);
        }
        let next = self
            .next
            .checked_add(1)
            .filter(|next| *next < (1 << 56))
            .ok_or(Error::Quota)?;
        let id = self.domain | self.next;
        self.next = next;
        let entry = Some(Entry {
            id,
            owner,
            object,
            rights,
        });
        match existing {
            Some(slot) => self.entries[slot] = entry,
            None => self.entries.push(entry),
        }
        Ok(id)
    }
    pub(crate) fn resolve(&self, owner: u64, id: u64, right: u8) -> Result<T, Error> {
        let entry = self.entries[self.index(owner, id)?].unwrap();
        if entry.rights & right != right {
            return Err(Error::Denied);
        }
        Ok(entry.object)
    }
    pub(crate) fn remove(&mut self, owner: u64, id: u64) -> Result<T, Error> {
        let slot = self.index(owner, id)?;
        Ok(self.entries[slot].take().unwrap().object)
    }
    pub(crate) fn remove_by_object(&mut self, owner: u64, object: T) -> bool
    where
        T: PartialEq,
    {
        if let Some(slot) = self
            .entries
            .iter()
            .position(|e| e.is_some_and(|e| e.owner == owner && e.object == object))
        {
            self.entries[slot] = None;
            true
        } else {
            false
        }
    }
    pub(crate) fn transfer(
        &mut self,
        owner: u64,
        id: u64,
        target: u64,
        rights: u8,
    ) -> Result<u64, Error> {
        let slot = self.index(owner, id)?;
        let old = self.entries[slot].unwrap();
        if self.transfer_right == 0
            || old.rights & self.transfer_right == 0
            || rights == 0
            || rights & !old.rights != 0
        {
            return Err(Error::Denied);
        }
        if target != owner && !self.room(target) {
            return Err(Error::Quota);
        }
        let next = self
            .next
            .checked_add(1)
            .filter(|next| *next < (1 << 56))
            .ok_or(Error::Quota)?;
        self.entries[slot] = Some(Entry {
            id: self.domain | self.next,
            owner: target,
            rights,
            ..old
        });
        self.next = next;
        Ok(self.domain | (next - 1))
    }
    pub(crate) fn first(&self, owner: u64) -> Option<u64> {
        self.entries
            .iter()
            .flatten()
            .find(|e| e.owner == owner)
            .map(|e| e.id)
    }
    pub(crate) fn count(&self) -> usize {
        self.entries.iter().flatten().count()
    }

    pub(crate) fn max_owner_count(&self) -> usize {
        self.entries
            .iter()
            .flatten()
            .map(|entry| {
                self.entries
                    .iter()
                    .flatten()
                    .filter(|other| other.owner == entry.owner)
                    .count()
            })
            .max()
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::Table;

    #[test]
    fn enforces_total_and_per_owner_quotas() {
        let mut table = Table::<u8, 64, 24>::new(0, 1, 0);
        for _ in 0..24 {
            table.grant(1, 0, 1).unwrap();
        }
        assert_eq!(table.grant(1, 0, 1), Err(crate::handles::Error::Quota));
        for owner in 2..=3 {
            for _ in 0..20 {
                table.grant(owner, 0, 1).unwrap();
            }
        }
        assert_eq!(table.count(), 64);
        assert_eq!(table.max_owner_count(), 24);
        assert_eq!(table.grant(4, 0, 1), Err(crate::handles::Error::Quota));
    }

    #[test]
    fn reuses_freed_slots_before_growing_and_respects_large_capacity() {
        let mut table = Table::<u16, 1024, 128>::new(2, 3, 2);
        let first = table.grant(1, 7, 3).unwrap();
        assert_eq!(table.entries.len(), 1);
        assert_eq!(table.remove(1, first), Ok(7));
        let second = table.grant(1, 9, 3).unwrap();
        assert_ne!(first, second);
        assert_eq!(table.entries.len(), 1);
        assert_eq!(table.resolve(1, second, 1), Ok(9));
        table.remove(1, second).unwrap();
        for owner in 1..=8u64 {
            for item in 0..128u16 {
                table.grant(owner, item, 1).unwrap();
            }
            assert_eq!(table.grant(owner, 0, 1), Err(crate::handles::Error::Quota));
        }
        assert_eq!(table.count(), 1024);
        assert_eq!(table.entries.len(), 1024);
        assert_eq!(table.grant(9, 0, 1), Err(crate::handles::Error::Quota));
    }
}
