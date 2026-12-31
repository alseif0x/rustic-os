// SPDX-License-Identifier: Apache-2.0
//! Bounded first-fit block allocator over one contiguous byte region.
//!
//! The free list lives inside the region: each block carries its own total size,
//! the total size of the block before it and its state, so blocks tile the
//! region and both neighbours are reachable without a side table. Allocation
//! walks that tiling and takes the first run that fits the requested size and
//! alignment; releasing coalesces with the previous and the next block.
//!
//! Header layout, three machine words at the start of every block:
//!
//! | Word | Meaning |
//! | --- | --- |
//! | 0 | Total bytes of this block, header included |
//! | 1 | Total bytes of the preceding block, `0` for the first block |
//! | 2 | Generation and state, `generation * 2 + state` |
//!
//! The third word is the state marker the region leaves to the allocator. Its
//! low bit is free or used; the remaining bits hold the generation of the
//! allocation that occupies the block, taken from a counter that never repeats
//! a value in one region. A free block carries generation `0`. Because
//! a [`Block`] handle records the generation it was issued with, a stale copy
//! is refused even after its address has been handed out again.
//!
//! This module is pure policy and portable: every raw access goes through the
//! bounds-checked [`super::region::Region`], so host tests drive exactly the
//! code the guest heap runs. It is not a `GlobalAlloc` and never grows itself;
//! growing and shrinking the region is the owner's decision.
use super::region::{ALIGN, HEADER, Header, Region};
use core::ptr::NonNull;

const FREE: usize = 0;
const USED: usize = 1;
/// Low bit of the third header word; the generation occupies the rest.
const STATE: usize = 1;
const USED_MAGIC: usize = 0x5255_5354_4943_5553_u64 as usize;
const FREE_MAGIC: usize = 0x5255_5354_4943_4652_u64 as usize;
const MAGIC_MIX: usize = 0x9E37_79B9_7F4A_7C15_u64 as usize;

fn expected_magic(offset: usize, block_state: usize) -> usize {
    let base = if block_state == USED {
        USED_MAGIC
    } else {
        FREE_MAGIC
    };
    base ^ offset.wrapping_mul(MAGIC_MIX)
}

fn has_valid_magic(offset: usize, header: &Header) -> bool {
    header.magic == expected_magic(offset, state(header))
}

/// Free or used marker of a block.
fn state(header: &Header) -> usize {
    header.state & STATE
}

/// Generation of the allocation that occupies a block, `0` while it is free.
fn generation(header: &Header) -> usize {
    header.state >> 1
}

/// Packs a generation and a state marker into the third header word.
fn tag(generation: usize, state: usize) -> usize {
    (generation << 1) | state
}

/// Distinct refusals; nothing is rounded away or silently ignored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocError {
    /// Zero size, an alignment that is not a power of two, or above `MAX_ALIGN`.
    Request,
    /// No free byte remains in the region.
    Empty,
    /// Free bytes remain, but no single run satisfies size plus alignment.
    Exhausted,
    /// The address is outside the region, is not the start of a live block, or
    /// belongs to a released allocation whose address has been reused since.
    Unowned,
    /// The address belongs to a block that is already free.
    DoubleFree,
    /// The byte range cannot carry the bookkeeping this operation needs.
    Region,
}

/// A live allocation: where it starts, how many bytes the caller asked for and
/// which generation of that address the handle refers to.
///
/// The handle carries no authority of its own: it is validated against the
/// owning allocator on every use, and the generation makes that check exact, so
/// a foreign copy, or a copy of a handle whose address has since been handed
/// out again, is refused as [`AllocError::Unowned`] instead of trusted. Copying
/// a handle is therefore harmless; releasing the allocation invalidates every
/// copy at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Block {
    ptr: NonNull<u8>,
    size: usize,
    generation: usize,
}

impl Block {
    pub fn address(&self) -> usize {
        self.ptr.addr().get()
    }

    pub fn size(&self) -> usize {
        self.size
    }
}

/// One consistent snapshot of the region's accounting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Bytes the region spans, bookkeeping included.
    pub capacity: usize,
    /// Bytes committed to live allocations, their headers and their padding.
    pub used: usize,
    /// `capacity - used`, spread over one or more free runs.
    pub free: usize,
    /// Largest single free run; a request above it cannot be satisfied.
    pub largest_free: usize,
    /// Highest `used` ever observed in this region.
    pub peak_used: usize,
    /// Number of live allocations.
    pub blocks: usize,
}

pub struct Allocator<'a> {
    region: Region<'a>,
    used: usize,
    live: usize,
    peak: usize,
    /// Generation the next allocation receives; never `0` and never reissued.
    generation: usize,
    /// Offset of the trailing block in the region (`None` when capacity is `0`),
    /// kept exact in O(1) so `truncation_target`, `extend`, and `truncate` avoid
    /// linear walks from offset 0.
    tail_offset: Option<usize>,
}

impl<'a> Allocator<'a> {
    /// Largest alignment a single allocation may request.
    pub const MAX_ALIGN: usize = 4096;
    /// Bookkeeping bytes charged to every block in addition to its payload.
    pub const OVERHEAD: usize = HEADER;
    /// Default trailing free-space hysteresis (256 KiB) for `GlobalHeap` unmap
    /// throttling so small transient frees do not thrash kernel unmap syscalls.
    pub const DEFAULT_UNMAP_HYSTERESIS_BYTES: usize = 256 * 1024;

    /// Takes exclusive ownership of a caller-provided buffer.
    pub fn new(bytes: &'a mut [u8]) -> Result<Self, AllocError> {
        Self::initialise(Region::new(bytes).ok_or(AllocError::Region)?)
    }

    /// # Safety
    /// `base` must address `len` writable, initialized bytes that the caller
    /// owns exclusively and keeps mapped for at least `'a`, and that no other
    /// allocator manages. The guest heap satisfies this with mapped pages.
    pub unsafe fn from_raw(base: NonNull<u8>, len: usize) -> Result<Self, AllocError> {
        // SAFETY: forwarded unchanged from this function's own contract.
        let region = unsafe { Region::from_raw(base, len) }.ok_or(AllocError::Region)?;
        Self::initialise(region)
    }

    fn initialise(mut region: Region<'a>) -> Result<Self, AllocError> {
        let len = region.len();
        if len < HEADER
            || !region.set_header(
                0,
                Header {
                    size: len,
                    prev: 0,
                    state: tag(0, FREE),
                    magic: expected_magic(0, FREE),
                },
            )
        {
            return Err(AllocError::Region);
        }
        Ok(Self {
            region,
            used: 0,
            live: 0,
            peak: 0,
            generation: 1,
            tail_offset: Some(0),
        })
    }

    /// First address of the region; every block lies inside it.
    pub fn address(&self) -> usize {
        self.region.address()
    }

    /// Bytes the region currently spans, bookkeeping included.
    pub fn capacity(&self) -> usize {
        self.region.len()
    }

    /// Bytes committed to live allocations, their headers and their padding.
    pub fn used_bytes(&self) -> usize {
        self.used
    }

    /// Bytes not committed to any live allocation. `used + free == capacity`.
    pub fn free_bytes(&self) -> usize {
        self.region.len() - self.used
    }

    /// Highest `used_bytes` ever observed, for bounded reporting.
    pub fn peak_used_bytes(&self) -> usize {
        self.peak
    }

    /// Number of live allocations.
    pub fn blocks(&self) -> usize {
        self.live
    }

    /// Largest single free run, bookkeeping included; `0` when nothing is free.
    pub fn largest_free(&self) -> usize {
        let mut offset = 0;
        let mut largest = 0;
        while let Some((next, header)) = self.step(offset) {
            if state(&header) == FREE && header.size > largest {
                largest = header.size;
            }
            offset = next;
        }
        largest
    }

    pub fn stats(&self) -> Stats {
        Stats {
            capacity: self.capacity(),
            used: self.used,
            free: self.free_bytes(),
            largest_free: self.largest_free(),
            peak_used: self.peak,
            blocks: self.live,
        }
    }

    pub fn alloc(&mut self, size: usize, align: usize) -> Result<Block, AllocError> {
        if size == 0 || !align.is_power_of_two() || align > Self::MAX_ALIGN {
            return Err(AllocError::Request);
        }
        let need = size
            .checked_next_multiple_of(ALIGN)
            .ok_or(AllocError::Request)?;
        let base = self.region.address();
        let mut offset = 0;
        let found = loop {
            let Some((next, header)) = self.step(offset) else {
                break None;
            };
            if state(&header) == FREE
                && let Some(gap) = leading_gap(base + offset, align)
                && gap + HEADER + need <= header.size
            {
                break Some((offset, header, gap));
            }
            offset = next;
        };
        let (offset, header, gap) = found.ok_or(if self.free_bytes() == 0 {
            AllocError::Empty
        } else {
            AllocError::Exhausted
        })?;
        let end = offset + header.size;
        let mut start = offset;
        let mut block = header.size;
        let mut prev = header.prev;
        if gap > 0 {
            // Alignment padding becomes an ordinary free block of its own, so
            // every used block still starts exactly HEADER before its payload.
            self.write(
                offset,
                Header {
                    size: gap,
                    prev,
                    state: tag(0, FREE),
                    magic: 0,
                },
            )?;
            start = offset + gap;
            block = header.size - gap;
            prev = gap;
        }
        let want = HEADER + need;
        let mut last = block;
        let mut split_tail = None;
        if block >= want + HEADER {
            self.write(
                start + want,
                Header {
                    size: block - want,
                    prev: want,
                    state: tag(0, FREE),
                    magic: 0,
                },
            )?;
            split_tail = Some(start + want);
            last = block - want;
            block = want;
        }
        let generation = self.generation;
        self.write(
            start,
            Header {
                size: block,
                prev,
                state: tag(generation, USED),
                magic: 0,
            },
        )?;
        self.relink(end, last)?;
        if end == self.region.len() {
            self.tail_offset = Some(split_tail.unwrap_or(start));
        }
        self.used += block;
        self.live += 1;
        // Wrapping needs 2^63 allocations in one region before a generation is
        // reissued; no bounded guest reaches that, and the mask keeps the
        // packed word from ever overflowing into a different block's state.
        self.generation = generation.wrapping_add(1) & (usize::MAX >> 1);
        if self.generation == 0 {
            self.generation = 1;
        }
        if self.used > self.peak {
            self.peak = self.used;
        }
        let ptr = self
            .region
            .pointer(start + HEADER)
            .ok_or(AllocError::Region)?;
        Ok(Block {
            ptr,
            size,
            generation,
        })
    }

    pub fn free(&mut self, block: Block) -> Result<(), AllocError> {
        let offset = self.start_of(&block)?;
        self.free_at(offset)
    }

    /// Allocates a raw payload pointer for `GlobalAlloc` integration.
    pub fn alloc_raw(&mut self, size: usize, align: usize) -> Result<NonNull<u8>, AllocError> {
        self.alloc(size, align).map(|block| block.ptr)
    }

    /// Releases a live block previously obtained from [`Allocator::alloc_raw`].
    pub fn free_raw(&mut self, ptr: NonNull<u8>, size: usize) -> Result<(), AllocError> {
        if size == 0 {
            return Err(AllocError::Request);
        }
        let offset = self.start_of_raw(ptr.addr().get(), size)?;
        self.free_at(offset)
    }

    fn free_at(&mut self, offset: usize) -> Result<(), AllocError> {
        let mut header = self.read(offset)?;
        // Clearing the whole word also drops the generation, so every copy of
        // the handle stops matching this block from here on.
        header.state = tag(0, FREE);
        self.write(offset, header)?;
        self.used -= header.size;
        self.live -= 1;
        self.coalesce(offset)
    }

    pub fn bytes(&self, block: &Block) -> Result<&[u8], AllocError> {
        let offset = self.start_of(block)?;
        self.region
            .bytes(offset + HEADER, block.size)
            .ok_or(AllocError::Region)
    }

    pub fn bytes_mut(&mut self, block: &Block) -> Result<&mut [u8], AllocError> {
        let offset = self.start_of(block)?;
        self.region
            .bytes_mut(offset + HEADER, block.size)
            .ok_or(AllocError::Region)
    }

    /// Appends `extra` owned bytes directly after the region.
    ///
    /// When the region already ends in a free block that block is enlarged in
    /// place and not one byte of the new range is written, so a caller can
    /// still observe those pages exactly as the kernel granted them.
    ///
    /// # Safety
    /// The `extra` bytes immediately after `address() + capacity()` must be
    /// owned exclusively by this allocator's owner, writable, initialized and
    /// kept mapped for as long as the allocator exists.
    pub unsafe fn extend(&mut self, extra: usize) -> Result<(), AllocError> {
        if extra < HEADER || !extra.is_multiple_of(ALIGN) {
            return Err(AllocError::Region);
        }
        let len = self.region.len();
        let grown = len.checked_add(extra).ok_or(AllocError::Region)?;
        // Growing the region cannot be undone, so the whole bookkeeping change
        // is decided and validated against the grown length first; only then is
        // a byte of the new range accounted for, and the write cannot refuse.
        let (offset, header) = match self.last() {
            Some((offset, mut header)) if state(&header) == FREE => {
                header.size = header.size.checked_add(extra).ok_or(AllocError::Region)?;
                (offset, header)
            }
            Some((_, header)) => (
                len,
                Header {
                    size: extra,
                    prev: header.size,
                    state: tag(0, FREE),
                    magic: 0,
                },
            ),
            None => (
                len,
                Header {
                    size: extra,
                    prev: 0,
                    state: tag(0, FREE),
                    magic: 0,
                },
            ),
        };
        if !offset.is_multiple_of(ALIGN) || offset.checked_add(HEADER).is_none_or(|end| end > grown)
        {
            return Err(AllocError::Region);
        }
        // SAFETY: forwarded unchanged from this function's own contract.
        unsafe { self.region.grow(extra) };
        self.write(offset, header)?;
        self.tail_offset = Some(offset);
        Ok(())
    }

    /// Largest multiple of `granularity` the region may shrink to without
    /// touching a live block; `capacity()` when nothing can be released.
    pub fn truncation_target(&self, granularity: usize) -> usize {
        let len = self.region.len();
        if !granularity.is_power_of_two() {
            return len;
        }
        let Some((offset, header)) = self.last() else {
            return len;
        };
        if state(&header) != FREE {
            return len;
        }
        // Either the trailing free block disappears entirely, or what is left
        // of it must still be able to carry a header of its own.
        let target = if offset.is_multiple_of(granularity) {
            offset
        } else {
            match (offset + HEADER).checked_next_multiple_of(granularity) {
                Some(target) => target,
                None => return len,
            }
        };
        if target >= len { len } else { target }
    }

    /// Computes a truncation target like [`Allocator::truncation_target`], but keeps
    /// trailing free space mapped until at least `min_reclaim_bytes` can be released.
    ///
    /// When the entire region is empty (`target == 0`), hysteresis is bypassed so
    /// dropping every live allocation still returns mapped pages to zero.
    pub fn truncation_target_with_hysteresis(
        &self,
        granularity: usize,
        min_reclaim_bytes: usize,
    ) -> usize {
        let len = self.region.len();
        let target = self.truncation_target(granularity);
        if target == len || target == 0 {
            return target;
        }
        if len - target < min_reclaim_bytes {
            len
        } else {
            target
        }
    }

    /// Gives up the bytes after `len`. Only a trailing free run may be dropped,
    /// and `len` must keep the region's alignment invariant; a target from
    /// [`Allocator::truncation_target`] satisfies both and is always accepted.
    pub fn truncate(&mut self, len: usize) -> Result<(), AllocError> {
        if !len.is_multiple_of(ALIGN) {
            return Err(AllocError::Region);
        }
        let current = self.region.len();
        if len == current {
            return Ok(());
        }
        let (offset, mut header) = self.last().ok_or(AllocError::Region)?;
        if len > current || state(&header) != FREE || len < offset {
            return Err(AllocError::Region);
        }
        let remainder = len - offset;
        let new_tail = if remainder != 0 {
            if remainder < HEADER {
                return Err(AllocError::Region);
            }
            header.size = remainder;
            self.write(offset, header)?;
            Some(offset)
        } else if len == 0 {
            None
        } else {
            let prev_off = offset.checked_sub(header.prev).ok_or(AllocError::Region)?;
            Some(prev_off)
        };
        if !self.region.shrink(len) {
            return Err(AllocError::Region);
        }
        self.tail_offset = new_tail;
        Ok(())
    }

    /// O(1) header, magic, bounds, and neighbor back-pointer validation for a live block.
    fn validate_used_header_o1(
        &self,
        target: usize,
        size: usize,
        expected_gen: Option<usize>,
    ) -> Option<usize> {
        let offset = target.checked_sub(HEADER)?;
        if !offset.is_multiple_of(ALIGN) {
            return None;
        }
        let header = self.region.header(offset)?;
        if state(&header) != USED || !has_valid_magic(offset, &header) {
            return None;
        }
        let block_gen = generation(&header);
        if block_gen == 0 || expected_gen.is_some_and(|want| want != block_gen) {
            return None;
        }
        if header.size < HEADER || !header.size.is_multiple_of(ALIGN) {
            return None;
        }
        let next = offset.checked_add(header.size)?;
        if next > self.region.len() || size > header.size - HEADER {
            return None;
        }
        if offset == 0 {
            if header.prev != 0 {
                return None;
            }
        } else {
            if header.prev < HEADER || !header.prev.is_multiple_of(ALIGN) || header.prev > offset {
                return None;
            }
            let prev_off = offset - header.prev;
            let prev_hdr = self.region.header(prev_off)?;
            if prev_hdr.size != header.prev || !has_valid_magic(prev_off, &prev_hdr) {
                return None;
            }
        }
        if next < self.region.len() {
            let next_hdr = self.region.header(next)?;
            if next_hdr.prev != header.size || !has_valid_magic(next, &next_hdr) {
                return None;
            }
        } else if self.tail_offset != Some(offset) {
            return None;
        }
        Some(offset)
    }

    /// Offset of the block that owns `block`, rejecting every other address.
    fn start_of(&self, block: &Block) -> Result<usize, AllocError> {
        let base = self.region.address();
        let address = block.address();
        if address < base || address - base >= self.region.len() {
            return Err(AllocError::Unowned);
        }
        let target = address - base;
        if let Some(offset) =
            self.validate_used_header_o1(target, block.size, Some(block.generation))
        {
            return Ok(offset);
        }
        let mut offset = 0;
        while let Some((next, header)) = self.step(offset) {
            if target < next {
                if state(&header) == FREE {
                    return Err(AllocError::DoubleFree);
                }
                // The generation settles which allocation the handle refers to:
                // a copy left over from an earlier one at this exact address
                // and size no longer matches the block living there now.
                if target == offset + HEADER
                    && block.size <= header.size - HEADER
                    && block.generation == generation(&header)
                {
                    return Ok(offset);
                }
                return Err(AllocError::Unowned);
            }
            offset = next;
        }
        Err(AllocError::Unowned)
    }

    /// Offset of the live block starting at payload `address` for `free_raw`.
    ///
    /// Valid live blocks resolve in O(1) via header magic + bidirectional neighbor
    /// back-pointer verification; only invalid, double-freed, or corrupted pointers
    /// fall back to the linear walk to distinguish `DoubleFree` from `Unowned`.
    fn start_of_raw(&self, address: usize, size: usize) -> Result<usize, AllocError> {
        let base = self.region.address();
        if address < base || address - base >= self.region.len() {
            return Err(AllocError::Unowned);
        }
        let target = address - base;
        if let Some(offset) = self.validate_used_header_o1(target, size, None) {
            return Ok(offset);
        }
        let mut offset = 0;
        while let Some((next, header)) = self.step(offset) {
            if target < next {
                if state(&header) == FREE {
                    return Err(AllocError::DoubleFree);
                }
                if target == offset + HEADER && size <= header.size - HEADER {
                    return Ok(offset);
                }
                return Err(AllocError::Unowned);
            }
            offset = next;
        }
        Err(AllocError::Unowned)
    }

    /// Merges a just-freed block with a free next and a free previous neighbour.
    fn coalesce(&mut self, offset: usize) -> Result<(), AllocError> {
        let mut header = self.read(offset)?;
        let next = offset + header.size;
        if next + HEADER <= self.region.len() {
            let following = self.read(next)?;
            if state(&following) == FREE {
                header.size += following.size;
                self.write(offset, header)?;
            }
        }
        let mut start = offset;
        if header.prev != 0 {
            let previous = offset - header.prev;
            let mut merged = self.read(previous)?;
            if state(&merged) == FREE {
                merged.size += header.size;
                self.write(previous, merged)?;
                start = previous;
                header = merged;
            }
        }
        if start + header.size == self.region.len() {
            self.tail_offset = Some(start);
        }
        self.relink(start + header.size, header.size)
    }

    /// Records `size` as the predecessor of the block that starts at `offset`.
    fn relink(&mut self, offset: usize, size: usize) -> Result<(), AllocError> {
        if offset + HEADER > self.region.len() {
            return Ok(());
        }
        let mut header = self.read(offset)?;
        header.prev = size;
        self.write(offset, header)
    }

    /// Header at `offset` and the offset of the block after it, or `None` at
    /// the end of the region. A malformed size or corrupted magic stops the walk.
    fn step(&self, offset: usize) -> Option<(usize, Header)> {
        if offset + HEADER > self.region.len() {
            return None;
        }
        let header = self.region.header(offset)?;
        if !has_valid_magic(offset, &header)
            || header.size < HEADER
            || !header.size.is_multiple_of(ALIGN)
            || offset + header.size > self.region.len()
        {
            return None;
        }
        Some((offset + header.size, header))
    }

    fn last(&self) -> Option<(usize, Header)> {
        let offset = self.tail_offset?;
        let header = self.region.header(offset)?;
        if !has_valid_magic(offset, &header)
            || header.size < HEADER
            || offset + header.size != self.region.len()
        {
            return None;
        }
        Some((offset, header))
    }

    fn read(&self, offset: usize) -> Result<Header, AllocError> {
        self.region.header(offset).ok_or(AllocError::Region)
    }

    fn write(&mut self, offset: usize, mut header: Header) -> Result<(), AllocError> {
        header.magic = expected_magic(offset, state(&header));
        if self.region.set_header(offset, header) {
            Ok(())
        } else {
            Err(AllocError::Region)
        }
    }
}

/// Bytes that must precede a block at `block` so its payload reaches `align`.
///
/// A non-zero gap becomes a standalone free block, so it is pushed forward
/// until it can carry a header of its own.
fn leading_gap(block: usize, align: usize) -> Option<usize> {
    let payload = block.checked_add(HEADER)?.checked_next_multiple_of(align)?;
    let mut gap = payload - HEADER - block;
    while gap != 0 && gap < HEADER {
        gap = gap.checked_add(align)?;
    }
    Some(gap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{vec, vec::Vec};

    #[test]
    fn o1_free_raw_validates_magic_neighbors_and_fails_safe_on_corruption() {
        let mut buf = vec![0u8; 64 * 1024];
        let mut alloc = Allocator::new(&mut buf).unwrap();
        let mut ptrs = Vec::new();
        for i in 0..128 {
            let align = 1usize << (i % 6);
            ptrs.push(alloc.alloc_raw(64 + (i % 32), align).unwrap());
        }
        let base = alloc.address();
        // Every live block resolves directly through the O(1) header/neighbor check.
        for (i, &ptr) in ptrs.iter().enumerate() {
            let target = ptr.addr().get() - base;
            assert!(
                alloc
                    .validate_used_header_o1(target, 64 + (i % 32), None)
                    .is_some(),
                "expected O(1) validation hit for block {i}"
            );
            // Interior and oversized pointers must miss O(1) validation and fail as Unowned.
            let interior = NonNull::new(ptr.as_ptr().wrapping_add(8)).unwrap();
            assert_eq!(alloc.free_raw(interior, 8), Err(AllocError::Unowned));
            assert_eq!(alloc.free_raw(ptr, 4096), Err(AllocError::Unowned));
        }

        // Free every other block in reverse, then the rest, confirming full coalescing.
        for (i, &ptr) in ptrs.iter().enumerate().rev().step_by(2) {
            alloc.free_raw(ptr, 64 + (i % 32)).unwrap();
            assert_eq!(
                alloc.free_raw(ptr, 64 + (i % 32)),
                Err(AllocError::DoubleFree)
            );
        }
        for (i, &ptr) in ptrs.iter().enumerate().step_by(2) {
            alloc.free_raw(ptr, 64 + (i % 32)).unwrap();
        }
        assert_eq!(alloc.blocks(), 0);
        assert_eq!(alloc.used_bytes(), 0);
        assert_eq!(alloc.free_bytes(), alloc.capacity());

        // Corrupted header magic must be rejected safely instead of corrupting heap accounting.
        let victim = alloc.alloc_raw(128, 16).unwrap();
        let victim_off = victim.addr().get() - alloc.address() - HEADER;
        let mut corrupt = alloc.region.header(victim_off).unwrap();
        corrupt.magic ^= 0xDEAD;
        assert!(alloc.region.set_header(victim_off, corrupt));
        assert_eq!(alloc.free_raw(victim, 128), Err(AllocError::Unowned));
        assert_eq!(alloc.blocks(), 1);
    }

    #[test]
    fn unmap_hysteresis_holds_small_trailing_frees_and_reclaims_large_or_empty_heaps() {
        const PAGE: usize = 4096;
        let mut backing = vec![0u8; 512 * 1024 + PAGE];
        let mut alloc = Allocator::new(&mut backing).unwrap();
        let cap = alloc.capacity();
        assert!(cap >= 512 * 1024);

        // Keep one small live block at the start of the region so the heap stays non-empty.
        let anchor = alloc.alloc_raw(64, 8).unwrap();

        // Allocate a 128 KiB trailing buffer (< 256 KiB hysteresis) and keep a live tail block
        // past it, then free just the 128 KiB buffer -> reclaimable < 256 KiB => no unmap!
        let medium = alloc.alloc_raw(128 * 1024, 16).unwrap();
        let tail_pin = alloc.alloc_raw(64, 8).unwrap();
        // Truncate right after tail_pin so trailing space starts small.
        let initial_target = alloc.truncation_target(PAGE);
        alloc.truncate(initial_target).unwrap();
        let cap_pinned = alloc.capacity();
        alloc.free_raw(tail_pin, 64).unwrap();
        alloc.free_raw(medium, 128 * 1024).unwrap();
        let exact_target = alloc.truncation_target(PAGE);
        assert!(cap_pinned - exact_target >= 128 * 1024);
        assert!(cap_pinned - exact_target < Allocator::DEFAULT_UNMAP_HYSTERESIS_BYTES);
        assert_eq!(
            alloc
                .truncation_target_with_hysteresis(PAGE, Allocator::DEFAULT_UNMAP_HYSTERESIS_BYTES),
            cap_pinned,
            "trailing free space below 256 KiB must stay mapped to prevent unmap thrashing"
        );

        // Now test a genuinely large (>= 256 KiB) freed buffer on a fresh 512 KiB region.
        let mut backing2 = vec![0u8; 512 * 1024 + PAGE];
        let mut alloc2 = Allocator::new(&mut backing2).unwrap();
        let anchor2 = alloc2.alloc_raw(64, 8).unwrap();
        let large = alloc2.alloc_raw(300 * 1024, 16).unwrap();
        alloc2.free_raw(large, 300 * 1024).unwrap();
        let target2 = alloc2.truncation_target(PAGE);
        assert!(alloc2.capacity() - target2 >= Allocator::DEFAULT_UNMAP_HYSTERESIS_BYTES);
        assert_eq!(
            alloc2
                .truncation_target_with_hysteresis(PAGE, Allocator::DEFAULT_UNMAP_HYSTERESIS_BYTES),
            target2,
            "trailing free space >= 256 KiB must be returned to the kernel"
        );

        // Dropping the last live allocation (`target == 0`) always reclaims the whole heap.
        alloc.free_raw(anchor, 64).unwrap();
        assert_eq!(
            alloc
                .truncation_target_with_hysteresis(PAGE, Allocator::DEFAULT_UNMAP_HYSTERESIS_BYTES),
            0
        );
        alloc2.free_raw(anchor2, 64).unwrap();
        assert_eq!(
            alloc2
                .truncation_target_with_hysteresis(PAGE, Allocator::DEFAULT_UNMAP_HYSTERESIS_BYTES),
            0
        );
    }
}
