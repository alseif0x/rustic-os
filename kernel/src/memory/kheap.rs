// SPDX-License-Identifier: Apache-2.0
//! Pure coalescing multi-region free-range allocator for the kernel heap.
//!
//! Tracks owned address regions and sorted, non-overlapping free runs using
//! integer ranges only, so it requires no `unsafe` code and never borrows live
//! payload bytes. Coalescing stays strictly within each registered region so
//! no single allocation can ever span across two distinct backing objects.

/// Minimum block alignment and size quantum, in bytes.
pub const MIN_ALIGN: usize = 16;

/// Distinct allocator refusals; invalid calls never mutate allocator state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Zero size, non-power-of-two alignment, or size overflowing `isize::MAX`.
    InvalidLayout,
    /// Zero base/length, overflowing range, or too small after alignment trim.
    InvalidRegion,
    /// Candidate region overlaps an already-registered region.
    Overlap,
    /// No region descriptor slot remains.
    RegionsFull,
    /// No free run can satisfy the requested size and alignment.
    Exhausted,
    /// Free-list metadata table has no slot for an additional disjoint run.
    MetadataFull,
    /// Address does not belong to any registered region or is misaligned.
    Unowned,
    /// Range overlaps an already-free run (double free or corrupt range).
    DoubleFree,
}

/// Consistent snapshot of kernel heap accounting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Number of registered backing regions.
    pub regions: usize,
    /// Total aligned bytes across all registered regions.
    pub capacity: usize,
    /// Bytes committed to live allocations (rounded to `MIN_ALIGN`).
    pub used: usize,
    /// `capacity - used`, spread over `free_runs` disjoint runs.
    pub free: usize,
    /// Largest single free run, in bytes.
    pub largest_free: usize,
    /// Highest `used` ever observed.
    pub peak_used: usize,
    /// Number of live allocations.
    pub allocations: usize,
    /// Current number of disjoint free runs tracked in the free list.
    pub free_runs: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Range {
    start: usize,
    len: usize,
}

impl Range {
    const EMPTY: Self = Self { start: 0, len: 0 };

    const fn end(self) -> usize {
        self.start + self.len
    }
}

/// Bounded multi-region coalescing free-range allocator.
pub struct KHeap<const RANGES: usize, const REGIONS: usize> {
    regions: [Range; REGIONS],
    region_len: usize,
    free: [Range; RANGES],
    free_len: usize,
    capacity: usize,
    used: usize,
    peak_used: usize,
    allocations: usize,
}

impl<const RANGES: usize, const REGIONS: usize> Default for KHeap<RANGES, REGIONS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const RANGES: usize, const REGIONS: usize> KHeap<RANGES, REGIONS> {
    pub const fn new() -> Self {
        Self {
            regions: [Range::EMPTY; REGIONS],
            region_len: 0,
            free: [Range::EMPTY; RANGES],
            free_len: 0,
            capacity: 0,
            used: 0,
            peak_used: 0,
            allocations: 0,
        }
    }

    /// True if at least `count` additional disjoint regions can be registered
    /// without hitting `RegionsFull` or `MetadataFull`.
    pub fn can_add_regions(&self, count: usize) -> bool {
        count <= REGIONS - self.region_len && count <= RANGES - self.free_len
    }

    /// Registers one owned backing address range `[base, base + len)` after
    /// trimming inward to `MIN_ALIGN`. Returns the usable aligned byte length.
    ///
    /// Atomic on error: overlap or metadata exhaustion changes nothing.
    pub fn add_region(&mut self, base: usize, len: usize) -> Result<usize, Error> {
        if base == 0 || len == 0 {
            return Err(Error::InvalidRegion);
        }
        let raw_end = base.checked_add(len).ok_or(Error::InvalidRegion)?;
        let start = base
            .checked_next_multiple_of(MIN_ALIGN)
            .ok_or(Error::InvalidRegion)?;
        let end = raw_end & !(MIN_ALIGN - 1);
        if end <= start {
            return Err(Error::InvalidRegion);
        }
        let usable = end - start;
        if self.regions[..self.region_len]
            .iter()
            .any(|region| region.start < end && start < region.end())
        {
            return Err(Error::Overlap);
        }
        if self.region_len == REGIONS {
            return Err(Error::RegionsFull);
        }
        if self.free_len == RANGES {
            return Err(Error::MetadataFull);
        }
        let region_pos = self.regions[..self.region_len].partition_point(|r| r.start < start);
        self.regions
            .copy_within(region_pos..self.region_len, region_pos + 1);
        self.regions[region_pos] = Range { start, len: usable };
        self.region_len += 1;

        let free_pos = self.free[..self.free_len].partition_point(|r| r.start < start);
        self.free.copy_within(free_pos..self.free_len, free_pos + 1);
        self.free[free_pos] = Range { start, len: usable };
        self.free_len += 1;
        self.capacity += usable;
        Ok(usable)
    }

    /// Allocates an aligned address for `size` bytes (rounded up to `MIN_ALIGN`).
    pub fn allocate(&mut self, size: usize, align: usize) -> Result<usize, Error> {
        let (effective_size, effective_align) = normalize_layout(size, align)?;
        let mut saw_metadata_full = false;
        for index in 0..self.free_len {
            let run = self.free[index];
            let Some(aligned) = run.start.checked_next_multiple_of(effective_align) else {
                continue;
            };
            let Some(alloc_end) = aligned.checked_add(effective_size) else {
                continue;
            };
            if alloc_end > run.end() {
                continue;
            }
            let prefix = aligned - run.start;
            let suffix = run.end() - alloc_end;
            if prefix > 0 && suffix > 0 && self.free_len == RANGES {
                saw_metadata_full = true;
                continue;
            }
            match (prefix, suffix) {
                (0, 0) => {
                    self.free.copy_within(index + 1..self.free_len, index);
                    self.free_len -= 1;
                }
                (p, 0) => {
                    self.free[index] = Range {
                        start: run.start,
                        len: p,
                    };
                }
                (0, s) => {
                    self.free[index] = Range {
                        start: alloc_end,
                        len: s,
                    };
                }
                (p, s) => {
                    self.free.copy_within(index + 1..self.free_len, index + 2);
                    self.free[index] = Range {
                        start: run.start,
                        len: p,
                    };
                    self.free[index + 1] = Range {
                        start: alloc_end,
                        len: s,
                    };
                    self.free_len += 1;
                }
            }
            self.used += effective_size;
            self.allocations += 1;
            if self.used > self.peak_used {
                self.peak_used = self.used;
            }
            return Ok(aligned);
        }
        Err(if saw_metadata_full {
            Error::MetadataFull
        } else {
            Error::Exhausted
        })
    }

    /// Releases a previously allocated range and coalesces with adjacent free
    /// runs belonging to the same backing region.
    pub fn deallocate(&mut self, addr: usize, size: usize, align: usize) -> Result<(), Error> {
        let (effective_size, effective_align) = normalize_layout(size, align)?;
        if addr == 0 || !addr.is_multiple_of(effective_align) {
            return Err(Error::Unowned);
        }
        let end = addr.checked_add(effective_size).ok_or(Error::Unowned)?;
        let region = self.regions[..self.region_len]
            .iter()
            .copied()
            .find(|region| region.start <= addr && end <= region.end())
            .ok_or(Error::Unowned)?;
        let pos = self.free[..self.free_len].partition_point(|r| r.start < addr);
        if (pos > 0 && self.free[pos - 1].end() > addr)
            || (pos < self.free_len && self.free[pos].start < end)
        {
            return Err(Error::DoubleFree);
        }
        if self.used < effective_size || self.allocations == 0 {
            return Err(Error::DoubleFree);
        }
        let prev_adjacent = pos > 0 && self.free[pos - 1].end() == addr;
        let merge_prev = prev_adjacent && self.free[pos - 1].start >= region.start;
        let next_adjacent = pos < self.free_len && self.free[pos].start == end;
        let merge_next = next_adjacent && self.free[pos].end() <= region.end();
        match (merge_prev, merge_next) {
            (true, true) => {
                self.free[pos - 1].len += effective_size + self.free[pos].len;
                self.free.copy_within(pos + 1..self.free_len, pos);
                self.free_len -= 1;
            }
            (true, false) => {
                self.free[pos - 1].len += effective_size;
            }
            (false, true) => {
                self.free[pos].start = addr;
                self.free[pos].len += effective_size;
            }
            (false, false) => {
                if self.free_len == RANGES {
                    return Err(Error::MetadataFull);
                }
                self.free.copy_within(pos..self.free_len, pos + 1);
                self.free[pos] = Range {
                    start: addr,
                    len: effective_size,
                };
                self.free_len += 1;
            }
        }
        self.used -= effective_size;
        self.allocations -= 1;
        Ok(())
    }

    pub fn stats(&self) -> Stats {
        let largest_free = self.free[..self.free_len]
            .iter()
            .map(|run| run.len)
            .max()
            .unwrap_or(0);
        Stats {
            regions: self.region_len,
            capacity: self.capacity,
            used: self.used,
            free: self.capacity - self.used,
            largest_free,
            peak_used: self.peak_used,
            allocations: self.allocations,
            free_runs: self.free_len,
        }
    }
}

fn normalize_layout(size: usize, align: usize) -> Result<(usize, usize), Error> {
    if size == 0 || !align.is_power_of_two() || size > isize::MAX as usize {
        return Err(Error::InvalidLayout);
    }
    let effective_size = size
        .checked_next_multiple_of(MIN_ALIGN)
        .filter(|rounded| *rounded <= isize::MAX as usize)
        .ok_or(Error::InvalidLayout)?;
    Ok((effective_size, align.max(MIN_ALIGN)))
}
