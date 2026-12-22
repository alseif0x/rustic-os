// SPDX-License-Identifier: Apache-2.0
//! Lock-free SPSC shared-memory ring buffer layout and pure index math.
//!
//! A ring occupies `N >= 2` contiguous 4 KiB VMO pages:
//! - Page 0 (`0..4096`): header with cache-line-separated 64-bit fields:
//!   - `HEAD_OFFSET` (0): monotonic byte count written by the producer.
//!   - `TAIL_OFFSET` (64): monotonic byte count consumed by the consumer.
//!   - `CAPACITY_OFFSET` (128): payload size in bytes, `(N - 1) * 4096`.
//!   - `MAGIC_OFFSET` (192): [`MAGIC`] ("RUSTRING"), published last with Release.
//! - Pages `1..N`: circular payload buffer of `capacity` bytes.

use crate::vmo::MAX_PAGES;

/// ASCII `"RUSTRING"` magic identifying an initialized SPSC ring header.
pub const MAGIC: u64 = 0x5255_5354_5249_4e47;
/// Size of one VMO page in bytes.
pub const PAGE_SIZE: usize = 4096;
/// Minimum VMO pages for a ring: 1 header page + at least 1 payload page.
pub const MIN_PAGES: u64 = 2;
/// Byte size of the page-0 header region.
pub const HEADER_SIZE: usize = PAGE_SIZE;

/// Byte offset of the producer's monotonic write counter (`u64`) in page 0.
pub const HEAD_OFFSET: usize = 0;
/// Byte offset of the consumer's monotonic read counter (`u64`) in page 0.
pub const TAIL_OFFSET: usize = 64;
/// Byte offset of the payload capacity (`u64`) in page 0.
pub const CAPACITY_OFFSET: usize = 128;
/// Byte offset of the initialization magic (`u64`) in page 0.
pub const MAGIC_OFFSET: usize = 192;

/// Validates total mapped ring bytes (`N * 4096`, `N >= 2`) and returns payload
/// capacity `(N - 1) * 4096`.
pub const fn payload_capacity(total_bytes: usize) -> Option<usize> {
    if total_bytes < HEADER_SIZE * 2 || !total_bytes.is_multiple_of(PAGE_SIZE) {
        return None;
    }
    let pages = (total_bytes / PAGE_SIZE) as u64;
    if pages > MAX_PAGES {
        return None;
    }
    Some(total_bytes - HEADER_SIZE)
}

/// Validates a VMO page count (`2..=MAX_PAGES`) and returns payload capacity.
pub const fn pages_capacity(pages: u64) -> Option<usize> {
    if pages < MIN_PAGES || pages > MAX_PAGES {
        return None;
    }
    let payload_pages = (pages - 1) as usize;
    payload_pages.checked_mul(PAGE_SIZE)
}

/// Readable byte count currently stored in the ring.
///
/// Returns `0` if `capacity == 0` or if counters are inconsistent (`head < tail`
/// or `head - tail > capacity`), preventing underflow or out-of-bounds access
/// against a buggy or untrusted peer.
pub const fn available_read(head: u64, tail: u64, capacity: usize) -> usize {
    if capacity == 0 {
        return 0;
    }
    match head.checked_sub(tail) {
        Some(used) if used <= capacity as u64 => used as usize,
        _ => 0,
    }
}

/// Free byte count available for writing into the ring.
///
/// Returns `0` if `capacity == 0` or if counters are inconsistent (`head < tail`
/// or `head - tail > capacity`).
pub const fn available_write(head: u64, tail: u64, capacity: usize) -> usize {
    if capacity == 0 {
        return 0;
    }
    match head.checked_sub(tail) {
        Some(used) if used <= capacity as u64 => capacity - used as usize,
        _ => 0,
    }
}

/// Splits a contiguous logical transfer of `len` bytes starting at monotonic
/// `cursor` into up to two non-overlapping `(offset, length)` slices inside
/// `0..capacity`.
///
/// `len` is clamped to `capacity`. When the transfer does not wrap past the end
/// of the payload buffer, the second slice has length `0`.
pub const fn ring_slices(
    cursor: u64,
    len: usize,
    capacity: usize,
) -> ((usize, usize), (usize, usize)) {
    if capacity == 0 || len == 0 {
        return ((0, 0), (0, 0));
    }
    let clamped = if len < capacity { len } else { capacity };
    let start = (cursor % capacity as u64) as usize;
    let tail_room = capacity - start;
    let first = if clamped < tail_room {
        clamped
    } else {
        tail_room
    };
    let second = clamped - first;
    ((start, first), (0, second))
}
