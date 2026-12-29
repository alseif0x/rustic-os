// SPDX-License-Identifier: Apache-2.0
use super::PAGE_SIZE;
use crate::boot::validate_map;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    InvalidMap,
    InvalidStorage,
    AddressLimit,
    InvalidRange,
    NotManaged,
    NotAllocated,
    InUse,
    Exhausted,
}

/// Bitmaps belong to one owner. This records physical numbers, not Rust allocations.
pub struct FrameAllocator<'a> {
    managed: &'a mut [u64],
    allocated: &'a mut [u64],
    free: usize,
    total: usize,
    cursor: usize,
}

impl<'a> FrameAllocator<'a> {
    /// Locate the first page-aligned usable range `>= min_base` of at least
    /// `needed_bytes` that is disjoint from `[exclude_base, exclude_base + exclude_len)`.
    ///
    /// Only whole 4 KiB pages contained inside a usable memory-map entry are considered.
    pub fn find_usable_region(
        entries: impl Iterator<Item = (u64, u64, bool)>,
        min_base: u64,
        needed_bytes: u64,
        exclude_base: u64,
        exclude_len: u64,
    ) -> Option<u64> {
        if needed_bytes == 0 || !needed_bytes.is_multiple_of(PAGE_SIZE) {
            return None;
        }
        let excl_start = exclude_base & !(PAGE_SIZE - 1);
        let excl_end = if exclude_len == 0 {
            excl_start
        } else {
            exclude_base
                .checked_add(exclude_len)?
                .checked_next_multiple_of(PAGE_SIZE)?
        };
        let floor = min_base.checked_next_multiple_of(PAGE_SIZE)?;

        for (base, length, usable) in entries {
            if !usable || length == 0 {
                continue;
            }
            let Some(raw_end) = base.checked_add(length) else {
                continue;
            };
            let Some(region_start) = base.max(floor).checked_next_multiple_of(PAGE_SIZE) else {
                continue;
            };
            let region_end = raw_end & !(PAGE_SIZE - 1);
            if region_start >= region_end {
                continue;
            }
            if excl_start == excl_end || region_end <= excl_start || region_start >= excl_end {
                if region_end - region_start >= needed_bytes {
                    return Some(region_start);
                }
                continue;
            }
            // Entry overlaps the excluded interval: try the disjoint prefix, then suffix.
            if excl_start > region_start && excl_start - region_start >= needed_bytes {
                return Some(region_start);
            }
            if region_end > excl_end && region_end - excl_end >= needed_bytes {
                return Some(excl_end);
            }
        }
        None
    }

    pub fn new(managed: &'a mut [u64], allocated: &'a mut [u64]) -> Result<Self, FrameError> {
        if managed.is_empty() || managed.len() != allocated.len() {
            return Err(FrameError::InvalidStorage);
        }
        managed.fill(0);
        allocated.fill(0);
        Ok(Self {
            managed,
            allocated,
            free: 0,
            total: 0,
            cursor: 0,
        })
    }

    /// Import only whole usable pages. The iterator is repeatable for full validation
    /// before mutation; bootloader-reclaimable/unknown types must be non-usable.
    pub fn import(
        &mut self,
        entries: impl Iterator<Item = (u64, u64, bool)> + Clone,
    ) -> Result<(), FrameError> {
        if self.total != 0 {
            return Err(FrameError::InUse);
        }
        validate_map(entries.clone()).map_err(|_| FrameError::InvalidMap)?;
        let limit = (self.managed.len() as u64)
            .checked_mul(64 * PAGE_SIZE)
            .ok_or(FrameError::AddressLimit)?;
        for (start, length, usable) in entries.clone() {
            if usable && start.checked_add(length).is_none_or(|end| end > limit) {
                return Err(FrameError::AddressLimit);
            }
        }
        for (start, length, usable) in entries {
            if !usable {
                continue;
            }
            let first = start.div_ceil(PAGE_SIZE);
            let end = (start + length) / PAGE_SIZE;
            if first >= end {
                continue;
            }
            let first_word = (first / 64) as usize;
            let last_word = ((end - 1) / 64) as usize;
            if first_word == last_word {
                let count = (end - first) as u32;
                let mask = if count == 64 {
                    u64::MAX
                } else {
                    ((1u64 << count) - 1) << (first % 64)
                };
                self.managed[first_word] |= mask;
                self.free += count as usize;
                self.total += count as usize;
            } else {
                let lead_off = (first % 64) as u32;
                let lead_mask = u64::MAX << lead_off;
                let lead_bits = (64 - lead_off) as usize;
                self.managed[first_word] |= lead_mask;
                self.free += lead_bits;
                self.total += lead_bits;

                for word in &mut self.managed[(first_word + 1)..last_word] {
                    *word |= u64::MAX;
                }
                let mid_bits = (last_word - first_word - 1) * 64;
                self.free += mid_bits;
                self.total += mid_bits;

                let trail_bits = ((end - 1) % 64 + 1) as u32;
                let trail_mask = if trail_bits == 64 {
                    u64::MAX
                } else {
                    (1u64 << trail_bits) - 1
                };
                self.managed[last_word] |= trail_mask;
                self.free += trail_bits as usize;
                self.total += trail_bits as usize;
            }
        }
        Ok(())
    }

    /// Outward rounding reserves every page touched by the byte range. Atomic on error.
    pub fn reserve(&mut self, start: u64, length: u64) -> Result<(), FrameError> {
        let end = start
            .checked_add(length)
            .filter(|_| length != 0)
            .ok_or(FrameError::InvalidRange)?;
        let first = start / PAGE_SIZE;
        let last = end.div_ceil(PAGE_SIZE).min(self.managed.len() as u64 * 64);
        for frame in first..last {
            if self.allocated[frame as usize / 64] & (1 << (frame % 64)) != 0 {
                return Err(FrameError::InUse);
            }
        }
        for frame in first..last {
            let word = &mut self.managed[frame as usize / 64];
            let mask = 1 << (frame % 64);
            if *word & mask != 0 {
                *word &= !mask;
                self.free -= 1;
                self.total -= 1;
            }
        }
        Ok(())
    }

    pub fn allocate(&mut self) -> Result<u64, FrameError> {
        if self.free == 0 {
            return Err(FrameError::Exhausted);
        }
        for offset in 0..self.managed.len() {
            let index = (self.cursor + offset) % self.managed.len();
            let available = self.managed[index] & !self.allocated[index];
            if available != 0 {
                let bit = available.trailing_zeros();
                self.allocated[index] |= 1 << bit;
                self.cursor = index;
                self.free -= 1;
                return Ok((index as u64 * 64 + u64::from(bit)) * PAGE_SIZE);
            }
        }
        Err(FrameError::Exhausted)
    }

    pub fn release(&mut self, address: u64) -> Result<(), FrameError> {
        let (index, mask) = self.locate(address)?;
        if self.managed[index] & mask == 0 {
            return Err(FrameError::NotManaged);
        }
        if self.allocated[index] & mask == 0 {
            return Err(FrameError::NotAllocated);
        }
        self.allocated[index] &= !mask;
        self.free += 1;
        self.cursor = index;
        Ok(())
    }

    /// Bounded contiguous DMA allocation. Search and validation precede mutation.
    pub fn allocate_contiguous(&mut self, count: usize) -> Result<u64, FrameError> {
        self.allocate_contiguous_bounded(count, 4)
    }

    /// Allocate one contiguous run up to a caller-supplied, explicit bound.
    /// Search and validation precede mutation, so exhaustion is atomic.
    pub fn allocate_contiguous_bounded(
        &mut self,
        count: usize,
        maximum: usize,
    ) -> Result<u64, FrameError> {
        if count == 0 || count > maximum || maximum > 128 {
            return Err(FrameError::InvalidRange);
        }
        let mut run = 0usize;
        let words = self.managed.len();
        for word_idx in 0..words {
            let available = self.managed[word_idx] & !self.allocated[word_idx];
            if available == 0 {
                run = 0;
                continue;
            }
            if available == u64::MAX && run + 64 < count {
                run += 64;
                continue;
            }
            let base_frame = word_idx * 64;
            for bit in 0..64 {
                if available & (1u64 << bit) != 0 {
                    run += 1;
                    if run == count {
                        let frame = base_frame + bit;
                        let first = frame + 1 - count;
                        for owned in first..=frame {
                            self.allocated[owned / 64] |= 1 << (owned % 64);
                        }
                        self.free -= count;
                        return Ok(first as u64 * PAGE_SIZE);
                    }
                } else {
                    run = 0;
                }
            }
        }
        Err(FrameError::Exhausted)
    }

    fn locate(&self, address: u64) -> Result<(usize, u64), FrameError> {
        if !address.is_multiple_of(PAGE_SIZE) {
            return Err(FrameError::InvalidRange);
        }
        let frame = address / PAGE_SIZE;
        if frame >= self.managed.len() as u64 * 64 {
            return Err(FrameError::AddressLimit);
        }
        Ok((frame as usize / 64, 1 << (frame % 64)))
    }

    pub fn is_allocated(&self, address: u64) -> bool {
        self.locate(address)
            .is_ok_and(|(index, mask)| self.allocated[index] & mask != 0)
    }

    pub fn free_count(&self) -> usize {
        self.free
    }
    pub fn total_count(&self) -> usize {
        self.total
    }

    /// Bounded emergency frame reserve (`min(4096, total / 16)`, capped at 16 MiB)
    /// held back for input, supervisor, filesystem metadata, and recovery paths.
    pub fn emergency_reserve_frames(&self) -> usize {
        (self.total / 16).min(rustic_abi::runtime::EMERGENCY_RESERVE_MAX_FRAMES as usize)
    }

    /// Classifies current physical memory pressure relative to [`Self::emergency_reserve_frames`]:
    /// `0=Normal`, `1=Elevated` (`free <= 4x reserve`), `2=Critical` (`free <= 2x reserve`),
    /// `3=Emergency` (`free <= reserve`).
    pub fn pressure_level(&self) -> u64 {
        let reserve = self.emergency_reserve_frames();
        if self.free <= reserve {
            rustic_abi::runtime::PRESSURE_EMERGENCY
        } else if self.free <= reserve.saturating_mul(2) {
            rustic_abi::runtime::PRESSURE_CRITICAL
        } else if self.free <= reserve.saturating_mul(4) {
            rustic_abi::runtime::PRESSURE_ELEVATED
        } else {
            rustic_abi::runtime::PRESSURE_NORMAL
        }
    }

    /// Allocates one frame, refusing non-emergency callers with [`FrameError::Exhausted`]
    /// once `free <= emergency_reserve_frames()`. Callers marked `emergency_privileged`
    /// may consume reserve frames for input, supervisor, filesystem metadata, or recovery.
    pub fn allocate_for_class(&mut self, emergency_privileged: bool) -> Result<u64, FrameError> {
        if !emergency_privileged && self.free <= self.emergency_reserve_frames() {
            return Err(FrameError::Exhausted);
        }
        self.allocate()
    }

    /// Returns `true` when free physical frames strictly exceed the emergency reserve,
    /// indicating the emergency reserve is intact / replenished.
    pub fn reserve_replenished(&self) -> bool {
        self.free > self.emergency_reserve_frames()
    }

    /// Exclusive physical bound covered by the two bitmaps. The owner sizes its
    /// storage from this value, so callers must not assume any fixed machine size.
    pub fn address_limit(&self) -> u64 {
        self.managed.len() as u64 * 64 * PAGE_SIZE
    }
}
