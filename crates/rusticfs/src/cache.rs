// SPDX-License-Identifier: Apache-2.0
//! Bounded write-back LRU 4 KiB block cache wrapping any [`BlockDevice`].
//!
//! Preserves `RusticFS` Copy-on-Write durability barriers by flushing every dirty
//! cached block to the underlying device in deterministic ascending block order
//! before calling `inner.flush()`.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cell::{Ref, RefCell};

use crate::block::{BLOCK_SIZE, BlockDevice};
use crate::error::Error;

/// Default bounded LRU cache capacity in 4 KiB blocks (256 blocks = 1 MiB).
pub const DEFAULT_CACHE_CAPACITY: usize = 256;

/// Live telemetry counters tracked by [`CachedBlockDevice`].
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub write_hits: u64,
    pub evictions: u64,
    pub flushes: u64,
    pub discards: u64,
}

struct CacheEntry {
    data: Box<[u8; BLOCK_SIZE]>,
    dirty: bool,
    last_used: u64,
}

struct LruState {
    capacity: usize,
    clock: u64,
    entries: BTreeMap<u64, CacheEntry>,
    stats: CacheStats,
}

impl LruState {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            clock: 0,
            entries: BTreeMap::new(),
            stats: CacheStats::default(),
        }
    }

    fn next_stamp(&mut self) -> u64 {
        self.clock = self.clock.wrapping_add(1);
        self.clock
    }

    fn lru_victim_key(&self) -> Option<u64> {
        self.entries
            .iter()
            .min_by_key(|&(&blk, entry)| (entry.last_used, blk))
            .map(|(&blk, _)| blk)
    }
}

/// Bounded LRU write-back 4 KiB block cache over any [`BlockDevice`].
pub struct CachedBlockDevice<D: BlockDevice> {
    inner: RefCell<D>,
    state: RefCell<LruState>,
}

impl<D: BlockDevice> CachedBlockDevice<D> {
    /// Wraps `dev` with the default bounded LRU cache (`256` blocks = `1 MiB`).
    pub fn new(dev: D) -> Self {
        Self::with_capacity(dev, DEFAULT_CACHE_CAPACITY)
    }

    /// Wraps `dev` with a bounded LRU cache of at most `capacity` 4 KiB blocks.
    ///
    /// A `capacity` of `0` operates as a transparent pass-through device.
    pub fn with_capacity(dev: D, capacity: usize) -> Self {
        Self {
            inner: RefCell::new(dev),
            state: RefCell::new(LruState::new(capacity)),
        }
    }

    /// Returns a snapshot of cache hit/miss/eviction/flush/discard counters.
    pub fn stats(&self) -> CacheStats {
        self.state.borrow().stats
    }

    /// Returns the configured maximum cached block capacity.
    pub fn capacity(&self) -> usize {
        self.state.borrow().capacity
    }

    /// Returns the number of blocks currently resident in the cache.
    pub fn cached_blocks(&self) -> usize {
        self.state.borrow().entries.len()
    }

    /// Returns the number of dirty (unflushed) blocks currently resident in the cache.
    pub fn dirty_blocks(&self) -> usize {
        self.state
            .borrow()
            .entries
            .values()
            .filter(|e| e.dirty)
            .count()
    }

    /// Borrows the underlying block device immutably.
    pub fn inner(&self) -> Ref<'_, D> {
        self.inner.borrow()
    }

    /// Borrows the underlying block device mutably.
    pub fn inner_mut(&mut self) -> &mut D {
        self.inner.get_mut()
    }

    /// Consumes the cache wrapper and returns the underlying block device.
    ///
    /// Call [`BlockDevice::flush`] first if dirty blocks must be persisted prior to unwrapping.
    pub fn into_inner(self) -> D {
        self.inner.into_inner()
    }

    fn evict_one_if_full(&self, state: &mut LruState) -> Result<(), Error> {
        if state.capacity == 0 || state.entries.len() < state.capacity {
            return Ok(());
        }
        let Some(victim_blk) = state.lru_victim_key() else {
            return Ok(());
        };
        let Some(victim) = state.entries.remove(&victim_blk) else {
            return Ok(());
        };
        if victim.dirty
            && let Err(err) = self
                .inner
                .borrow_mut()
                .write_block(victim_blk, &victim.data)
        {
            // Restore dirty entry so an eviction I/O error never silently drops writes.
            state.entries.insert(victim_blk, victim);
            return Err(err);
        }
        state.stats.evictions = state.stats.evictions.saturating_add(1);
        Ok(())
    }
}

impl<D: BlockDevice> BlockDevice for CachedBlockDevice<D> {
    fn block_count(&self) -> u64 {
        self.inner.borrow().block_count()
    }

    fn read_block(&self, block: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), Error> {
        let mut state = self.state.borrow_mut();
        if state.entries.contains_key(&block) {
            let stamp = state.next_stamp();
            if let Some(entry) = state.entries.get_mut(&block) {
                entry.last_used = stamp;
                out.copy_from_slice(&entry.data[..]);
            }
            state.stats.hits = state.stats.hits.saturating_add(1);
            return Ok(());
        }

        state.stats.misses = state.stats.misses.saturating_add(1);
        self.inner.borrow().read_block(block, out)?;

        if state.capacity > 0 {
            self.evict_one_if_full(&mut state)?;
            let stamp = state.next_stamp();
            state.entries.insert(
                block,
                CacheEntry {
                    data: Box::new(*out),
                    dirty: false,
                    last_used: stamp,
                },
            );
        }
        Ok(())
    }

    fn write_block(&mut self, block: u64, data: &[u8; BLOCK_SIZE]) -> Result<(), Error> {
        let total_blocks = self.inner.get_mut().block_count();
        if block >= total_blocks {
            return Err(Error::Io);
        }

        let capacity = self.state.get_mut().capacity;
        if capacity == 0 {
            return self.inner.get_mut().write_block(block, data);
        }

        if self.state.get_mut().entries.contains_key(&block) {
            let state = self.state.get_mut();
            let stamp = state.next_stamp();
            if let Some(entry) = state.entries.get_mut(&block) {
                entry.data.copy_from_slice(data);
                entry.dirty = true;
                entry.last_used = stamp;
            }
            state.stats.write_hits = state.stats.write_hits.saturating_add(1);
            return Ok(());
        }

        let evicted = {
            let state = self.state.get_mut();
            if state.entries.len() >= state.capacity {
                state
                    .lru_victim_key()
                    .and_then(|k| state.entries.remove(&k).map(|v| (k, v)))
            } else {
                None
            }
        };
        if let Some((victim_blk, victim)) = evicted {
            if victim.dirty
                && let Err(err) = self.inner.get_mut().write_block(victim_blk, &victim.data)
            {
                self.state.get_mut().entries.insert(victim_blk, victim);
                return Err(err);
            }
            let state = self.state.get_mut();
            state.stats.evictions = state.stats.evictions.saturating_add(1);
        }

        let state = self.state.get_mut();
        let stamp = state.next_stamp();
        state.entries.insert(
            block,
            CacheEntry {
                data: Box::new(*data),
                dirty: true,
                last_used: stamp,
            },
        );
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        let inner = self.inner.get_mut();
        let state = self.state.get_mut();

        // Flush all dirty blocks in deterministic ascending physical block order
        // before issuing the hardware flush barrier.
        for (&blk, entry) in state.entries.iter_mut() {
            if entry.dirty {
                inner.write_block(blk, &entry.data)?;
                entry.dirty = false;
            }
        }
        inner.flush()?;
        state.stats.flushes = state.stats.flushes.saturating_add(1);
        Ok(())
    }

    fn discard(&mut self, start_block: u64, block_count: u64) -> Result<(), Error> {
        if block_count == 0 {
            return Ok(());
        }
        let end_block = start_block
            .checked_add(block_count)
            .ok_or(Error::InvalidArg)?;

        {
            let state = self.state.get_mut();
            let to_remove: Vec<u64> = state
                .entries
                .range(start_block..end_block)
                .map(|(&blk, _)| blk)
                .collect();
            for blk in to_remove {
                state.entries.remove(&blk);
            }
        }

        self.inner.get_mut().discard(start_block, block_count)?;
        let state = self.state.get_mut();
        state.stats.discards = state.stats.discards.saturating_add(1);
        Ok(())
    }
}
