// SPDX-License-Identifier: Apache-2.0
//! xHCI 1.2 §4.20 scratchpad sizing: decodes `Max Scratchpad Buffers` and plans the
//! bounded DMA allocations that back it.

use crate::protocol::PAGE_BYTES;

/// Largest scratchpad request honoured (the array itself then still fits one page).
pub const MAX_SCRATCHPAD_PAGES: usize = 256;
/// Pages per backing allocation; pages need not be contiguous with one another.
pub const SCRATCH_CHUNK_PAGES: usize = 16;

const _: () = assert!(MAX_SCRATCHPAD_PAGES * 8 <= PAGE_BYTES);

/// Decodes `HCSPARAMS2` `Max Scratchpad Bufs` (Hi = bits 25:21, Lo = bits 31:27).
pub const fn scratchpad_count(hcsparams2: u32) -> usize {
    let lo = (hcsparams2 >> 27) & 0x1f;
    let hi = (hcsparams2 >> 21) & 0x1f;
    ((hi << 5) | lo) as usize
}

/// Yields the page count of each backing allocation needed for `count` pages.
pub fn scratchpad_chunks(count: usize) -> impl Iterator<Item = usize> {
    (0..count.div_ceil(SCRATCH_CHUNK_PAGES))
        .map(move |i| (count - i * SCRATCH_CHUNK_PAGES).min(SCRATCH_CHUNK_PAGES))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_split_count_field() {
        assert_eq!(scratchpad_count(0), 0);
        // Hi = 1, Lo = 2 -> 34 buffers, the common Intel PCH request.
        assert_eq!(scratchpad_count((2 << 27) | (1 << 21)), 34);
        assert_eq!(scratchpad_count(u32::MAX), 1023);
    }

    #[test]
    fn chunks_cover_exactly_the_requested_pages() {
        for count in [0, 1, 16, 17, 34, MAX_SCRATCHPAD_PAGES] {
            assert_eq!(scratchpad_chunks(count).sum::<usize>(), count);
            assert!(scratchpad_chunks(count).all(|c| (1..=SCRATCH_CHUNK_PAGES).contains(&c)));
        }
    }
}
