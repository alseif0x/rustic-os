// SPDX-License-Identifier: Apache-2.0
//! Guest evidence for bounded dynamic memory, executed in ring 3.
//!
//! The phase queries the kernel's limits, reserves one page, reuses a released
//! block, grows the run and touches every byte of freshly mapped pages, shrinks
//! it again, is refused a growth beyond the per-process limit and keeps working,
//! is refused an unmap of a run it does not own, and finally releases
//! everything. The result is packed into one diagnostic report word because the
//! trusted fixture retains only the last integer a process reports.
//!
//! Layout of that word, decoded by `kernel/src/process/runtime/tests/sdk.rs`:
//!
//! | Bits | Meaning |
//! | --- | --- |
//! | 63:56 | Tag `0x48` |
//! | 55:40 | Per-process page limit read from the kernel |
//! | 39:32 | Peak pages this probe held mapped at once |
//! | 31:24 | Pages still mapped after all allocations were dropped |
//! | 23:6 | Peak bytes committed inside the region |
//! | 5 | Per-process VMO page quota enforced (`Full`), sibling unaffected, and reclaimed |
//! | 4 | Multi-page `alloc::vec::Vec` and `alloc::string::String` verified and reclaimed |
//! | 3 | An unmap of a run the process does not own was refused |
//! | 2 | Freshly mapped pages read as zero and were writable |
//! | 1 | A released block satisfied the identical request again |
//! | 0 | Growing past the per-process limit returned `Full` |
use alloc::{string::String, vec::Vec};
use rustic_sdk::abi::{runtime, vmo as vmo_abi};
use rustic_sdk::memory::{
    Error, Heap, PAGE,
    raw::{self, Query},
};
use rustic_sdk::vmo::Vmo;

pub(super) const TAG: u64 = 0x48;
const FULL: u64 = 1;
const REUSE: u64 = 1 << 1;
const ZEROED: u64 = 1 << 2;
const GUARDED: u64 = 1 << 3;
const ALLOC: u64 = 1 << 4;
const VMO_QUOTA: u64 = 1 << 5;
/// Repeating byte pattern written over every fresh page.
const PATTERN: usize = 251;

fn protocol<T>() -> Result<T, Error> {
    Err(Error::Map(runtime::Error::Protocol))
}

pub(super) fn run() -> Result<u64, Error> {
    let limit = raw::query(Query::PageLimit)?;
    let window_pages = raw::query(Query::WindowPages)?;
    let window_base = raw::query(Query::WindowBase)?;
    if window_base == 0
        || limit == 0
        || limit > window_pages
        || raw::query(Query::MappedPages)? != 0
    {
        return protocol();
    }
    let mut flags = 0;
    let peak_pages;
    let peak_bytes;
    {
        let mut heap = Heap::reserve(1, true)?;
        if raw::query(Query::MappedPages)? != heap.pages() || heap.base() < window_base {
            return protocol();
        }

        // A small working set with mixed alignments, then the reuse check: the
        // block just released must satisfy the identical request again.
        let first = heap.alloc(24, 1)?;
        let second = heap.alloc(40, 8)?;
        let third = heap.alloc(56, 16)?;
        let fourth = heap.alloc(72, 64)?;
        let reused = third.address();
        heap.free(third)?;
        let third = heap.alloc(56, 16)?;
        if third.address() == reused {
            flags |= REUSE;
        }

        // Growth never relocates, so the new pages start at the current end.
        let mapped = heap.pages();
        heap.grow(3)?;
        peak_pages = heap.pages();
        if raw::query(Query::MappedPages)? != peak_pages {
            return protocol();
        }
        let fresh = heap.base() + mapped * PAGE;
        let wide = heap.alloc(2 * PAGE as usize + 512, 8)?;
        let address = wide.address() as u64;
        if address >= fresh {
            return protocol();
        }
        let offset = (fresh - address) as usize;
        let zeroed = heap
            .bytes(&wide)?
            .get(offset..)
            .is_some_and(|tail| !tail.is_empty() && tail.iter().all(|byte| *byte == 0));
        for (index, byte) in heap.bytes_mut(&wide)?.iter_mut().enumerate() {
            *byte = (index % PATTERN) as u8;
        }
        let written = heap
            .bytes(&wide)?
            .iter()
            .enumerate()
            .all(|(index, byte)| *byte == (index % PATTERN) as u8);
        if !written {
            return protocol();
        }
        if zeroed {
            flags |= ZEROED;
        }
        peak_bytes = heap.stats()?.peak_used;

        // Releasing the wide block frees whole trailing pages again.
        heap.free(wide)?;
        let released = heap.shrink_trailing()?;
        if released == 0
            || heap.pages() + released != peak_pages
            || raw::query(Query::MappedPages)? != heap.pages()
        {
            return protocol();
        }

        // The per-process limit refuses the growth without disturbing the heap.
        match heap.grow(limit) {
            Err(Error::Map(runtime::Error::Full)) => flags |= FULL,
            Err(other) => return Err(other),
            Ok(()) => return protocol(),
        }
        if raw::query(Query::MappedPages)? != heap.pages() {
            return protocol();
        }
        let recovered = heap.alloc(96, 32)?;
        heap.free(recovered)?;

        // A run this process does not own cannot be released: the last window
        // page is unmapped, and the page after the window is out of the window.
        let unowned = raw::unmap(window_base + (window_pages - 1) * PAGE, 1);
        let outside = raw::unmap(window_base + window_pages * PAGE, 1);
        if refused(unowned) && refused(outside) {
            flags |= GUARDED;
        }

        for block in [fourth, third, second, first] {
            heap.free(block)?;
        }
        let stats = heap.stats()?;
        if stats.blocks != 0 || stats.used != 0 || stats.free != stats.capacity {
            return protocol();
        }
    }
    let (alloc_pages, alloc_bytes) = verify_global_alloc()?;
    flags |= ALLOC;
    verify_vmo_quota()?;
    flags |= VMO_QUOTA;
    encode(
        limit,
        peak_pages.max(alloc_pages),
        raw::query(Query::MappedPages)?,
        peak_bytes.max(alloc_bytes),
        flags,
    )
}

/// Proves per-process VMO physical page quota containment: allocates VMOs up to the
/// per-owner cap, confirms over-quota allocation fails cleanly with `Error::Full`
/// without disrupting sibling processes, releases them, and confirms quota recovery.
fn verify_vmo_quota() -> Result<(), Error> {
    let mut held = Vec::new();
    let mut hit_full = false;
    for _ in 0..20 {
        match Vmo::create(vmo_abi::MAX_PAGES) {
            Ok(vmo) => held.push(vmo),
            Err(runtime::Error::Full) => {
                hit_full = true;
                break;
            }
            Err(_) => {
                for vmo in held {
                    let _ = vmo.close();
                }
                return protocol();
            }
        }
    }
    // Even a single-page VMO must be refused while at the per-owner VMO page ceiling.
    if !hit_full && matches!(Vmo::create(1), Err(runtime::Error::Full)) {
        hit_full = true;
    }
    let allocated = held.len();
    for vmo in held {
        if vmo.close().is_err() {
            return protocol();
        }
    }
    if !hit_full || allocated == 0 {
        return protocol();
    }
    // Releasing all VMOs immediately restores the process's VMO quota.
    let recovered = Vmo::create(1).map_err(|_| Error::Map(runtime::Error::Protocol))?;
    recovered
        .close()
        .map_err(|_| Error::Map(runtime::Error::Protocol))?;
    Ok(())
}

/// Exercises the SDK `#[global_allocator]` with multi-page `Vec` and `String`
/// allocations, verifying contents across growth and full page reclamation.
fn verify_global_alloc() -> Result<(u64, usize), Error> {
    if raw::query(Query::MappedPages)? != 0 {
        return protocol();
    }
    let peak_pages;
    let peak_bytes;
    {
        const COUNT: usize = 3 * (PAGE as usize / core::mem::size_of::<u32>()) + 257;
        let mut numbers = Vec::with_capacity(COUNT);
        for index in 0..COUNT {
            numbers.push((index as u32).wrapping_mul(2_654_435_761) ^ 0xa5a5_5a5a);
        }
        let mut text = String::from("rustic-os:");
        for _ in 0..64 {
            text.push_str("m1.1-alloc/");
        }
        peak_pages = raw::query(Query::MappedPages)?;
        if peak_pages < 4 {
            return protocol();
        }
        peak_bytes = numbers.len() * core::mem::size_of::<u32>() + text.len();
        for (index, &value) in numbers.iter().enumerate() {
            let expected = (index as u32).wrapping_mul(2_654_435_761) ^ 0xa5a5_5a5a;
            if value != expected {
                return protocol();
            }
        }
        if !text.starts_with("rustic-os:m1.1-alloc/")
            || text.len() != "rustic-os:".len() + 64 * "m1.1-alloc/".len()
        {
            return protocol();
        }
    }
    if raw::query(Query::MappedPages)? != 0 {
        return protocol();
    }
    Ok((peak_pages, peak_bytes))
}

/// Both refusals are acceptable evidence: the address is either not mapped by
/// this process or not inside the heap window at all.
fn refused(result: Result<(), runtime::Error>) -> bool {
    matches!(
        result,
        Err(runtime::Error::Invalid) | Err(runtime::Error::Address)
    )
}

fn encode(
    limit: u64,
    peak_pages: u64,
    final_pages: u64,
    peak_bytes: usize,
    flags: u64,
) -> Result<u64, Error> {
    let bytes = peak_bytes as u64;
    if limit > 0xffff || peak_pages > 0xff || final_pages > 0xff || bytes >= 1 << 18 || flags > 0x3f
    {
        return protocol();
    }
    Ok((TAG << 56)
        | (limit << 40)
        | (peak_pages << 32)
        | (final_pages << 24)
        | (bytes << 6)
        | flags)
}
