// SPDX-License-Identifier: Apache-2.0
//! CPU data-cache write-back for structures read by non-snooping hardware walkers.

use core::arch::asm;

/// Architectural minimum `CLFLUSH` line size on every x86_64 implementation.
const CACHE_LINE_BYTES: u64 = 64;

/// Writes back and evicts every cache line overlapping `[va, va + len)`, then fences
/// so the data is globally visible before any later MMIO doorbell or invalidation.
///
/// `va..va + len` must be a mapped kernel range; `len == 0` is a no-op.
pub(super) fn flush_range(va: u64, len: u64) {
    if len == 0 {
        return;
    }
    let end = va.saturating_add(len);
    let mut line = va & !(CACHE_LINE_BYTES - 1);
    while line < end {
        // SAFETY: `CLFLUSH` (baseline on x86_64) only writes back/evicts a line and
        // never alters memory contents; callers pass mapped kernel HHDM addresses.
        unsafe { asm!("clflush [{}]", in(reg) line, options(nostack, preserves_flags)) };
        match line.checked_add(CACHE_LINE_BYTES) {
            Some(next) => line = next,
            None => break,
        }
    }
    // SAFETY: `MFENCE` only orders prior stores and flushes ahead of later accesses.
    unsafe { asm!("mfence", options(nostack, preserves_flags)) };
}
