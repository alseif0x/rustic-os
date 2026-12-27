// SPDX-License-Identifier: Apache-2.0
//! Per-process heap window bookkeeping: which pages of the window a process owns.
//!
//! Pure page accounting. It creates no mapping, touches no frame and holds no
//! pointer; the architecture layer maps exactly the runs reserved here. The
//! window sits between the image at `0x40_0000` and the stack guard, so a heap
//! page never collides with a loaded segment or with the user stack.
//!
//! These values are kernel policy, not ABI. A guest obtains them through the
//! `QUERY` call of `rustic_abi::memory` instead of assuming them.
use crate::memory::PAGE_SIZE;
use alloc::vec::Vec;

/// First address of the per-process heap window.
pub const WINDOW_BASE: u64 = 0x1000_0000;
/// Size of the window in pages (192 MiB, `0x1000_0000..0x1C00_0000`, safely below
/// `vmo::WINDOW_BASE = 0x2000_0000`); it bounds the addresses a process may ask for.
pub const WINDOW_PAGES: u64 = 49_152;
/// Baseline pages one process may hold mapped at once on `<= 1 GiB` systems (32 MiB);
/// below `WINDOW_PAGES` on purpose, so an address can be refused for lack of a run while
/// budget remains, while preserving small-VM OOM containment tests.
pub const PROCESS_PAGES: u64 = 8_192;
/// Ceiling on proportionally scaled per-process heap pages on `> 1 GiB` systems (128 MiB),
/// accommodating HiDPI (`2880x1800` / `3840x2160`) compositor surfaces and large Ring-3 loaders.
pub const MAX_SCALED_PROCESS_PAGES: u64 = 32_768;
/// RAM threshold below which legacy small-VM heap limits remain active (1 GiB).
const PROPORTIONAL_HEAP_RAM_THRESHOLD: u64 = 1 << 30;
/// First address after the window.
pub const WINDOW_END: u64 = WINDOW_BASE + WINDOW_PAGES * PAGE_SIZE;

const _: () = assert!(PROCESS_PAGES < WINDOW_PAGES);
const _: () = assert!(MAX_SCALED_PROCESS_PAGES < WINDOW_PAGES);
const _: () = assert!(WINDOW_END <= crate::memory::vmo::WINDOW_BASE);

/// Computes the per-process dynamic heap page limit for a machine with
/// `usable_bytes` of usable physical RAM.
///
/// Systems with `<= 1 GiB` keep [`PROCESS_PAGES`] (32 MiB) so small-VM OOM
/// containment tests remain unchanged. Larger systems scale proportionally
/// (`total_pages / 32`, clamped to `[PROCESS_PAGES, MAX_SCALED_PROCESS_PAGES]`):
/// `2 GiB -> 64 MiB` (`16_384` pages) and `4 GiB+ -> 128 MiB` (`32_768` pages),
/// staying strictly within `MemoryQuotas::max_proc_memory_pages / 2`.
pub const fn process_pages_for_ram(usable_bytes: u64) -> u64 {
    if usable_bytes <= PROPORTIONAL_HEAP_RAM_THRESHOLD {
        return PROCESS_PAGES;
    }
    let total_pages = usable_bytes / PAGE_SIZE;
    let scaled = total_pages / 32;
    if scaled < PROCESS_PAGES {
        PROCESS_PAGES
    } else if scaled > MAX_SCALED_PROCESS_PAGES {
        MAX_SCALED_PROCESS_PAGES
    } else {
        scaled
    }
}

/// Failure classification of the window itself; the syscall layer maps each
/// variant onto the shared `rustic_abi::runtime::Error` encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Zero pages, or more pages than one process may ever hold.
    Size,
    /// Misaligned address, a range leaving the window, or an explicit range
    /// that is not completely free; also a request with no run that fits.
    Address,
    /// A release that does not name a completely owned range.
    Invalid,
    /// The per-process budget would be exceeded.
    Full,
}

/// Bitmap of the window pages owned by one process, grown lazily on reserve.
#[derive(Debug, Default)]
pub struct Region {
    pages: Vec<u64>,
    used: u64,
    aslr_hint: u64,
}

/// Page index of `address` inside the window, rejecting shape errors first.
fn index_of(address: u64, pages: u64) -> Result<u64, Error> {
    if !address.is_multiple_of(PAGE_SIZE) || address < WINDOW_BASE {
        return Err(Error::Address);
    }
    let index = (address - WINDOW_BASE) / PAGE_SIZE;
    if index
        .checked_add(pages)
        .is_none_or(|end| end > WINDOW_PAGES)
    {
        return Err(Error::Address);
    }
    Ok(index)
}

impl Region {
    pub const fn new() -> Self {
        Self {
            pages: Vec::new(),
            used: 0,
            aslr_hint: 0,
        }
    }

    /// Creates a heap region whose unhinted allocations start at randomized page offset
    /// `offset_pages % (WINDOW_PAGES / 4)` inside [`WINDOW_BASE`]..[`WINDOW_END`] (wrapping
    /// back to page `0` when needed so full [`PROCESS_PAGES`] capacity always remains usable).
    pub const fn new_with_aslr_offset(offset_pages: u64) -> Self {
        Self {
            pages: Vec::new(),
            used: 0,
            aslr_hint: offset_pages % (WINDOW_PAGES / 4),
        }
    }

    /// Virtual address of this process's ASLR-randomized initial heap allocation cursor.
    pub const fn aslr_base(&self) -> u64 {
        WINDOW_BASE + self.aslr_hint * PAGE_SIZE
    }

    /// Pages currently reserved by this process.
    pub fn used(&self) -> u64 {
        self.used
    }

    /// True only for a page-aligned range fully inside the window and fully owned.
    pub fn owns(&self, address: u64, pages: u64) -> bool {
        pages != 0
            && index_of(address, pages)
                .is_ok_and(|index| (index..index + pages).all(|page| self.taken(page)))
    }

    /// Reserve `pages` contiguous pages under the default [`PROCESS_PAGES`] limit,
    /// either at `address` or at the lowest free run. Nothing changes when refused.
    ///
    /// Order of classification: size, address shape, budget, availability.
    pub fn reserve(&mut self, address: Option<u64>, pages: u64) -> Result<u64, Error> {
        self.reserve_with_limit(address, pages, PROCESS_PAGES)
    }

    /// Reserve `pages` contiguous pages under an explicit per-process `page_limit`
    /// (capped at [`WINDOW_PAGES`]), either at `address` or at the lowest free run.
    /// Nothing changes when the request is refused.
    ///
    /// Order of classification: size, address shape, budget, availability.
    pub fn reserve_with_limit(
        &mut self,
        address: Option<u64>,
        pages: u64,
        page_limit: u64,
    ) -> Result<u64, Error> {
        let effective_limit = page_limit.min(WINDOW_PAGES);
        if pages == 0 || pages > effective_limit {
            return Err(Error::Size);
        }
        let requested = match address {
            Some(address) => Some(index_of(address, pages)?),
            None => None,
        };
        if self
            .used
            .checked_add(pages)
            .is_none_or(|next| next > effective_limit)
        {
            return Err(Error::Full);
        }
        let index = match requested {
            Some(index) if !self.free(index, pages) => return Err(Error::Address),
            Some(index) => index,
            // Fragmentation without an explicit address is an address failure:
            // the budget still allows the pages, no run holds them together.
            None => self.lowest_fit(pages).ok_or(Error::Address)?,
        };
        for page in index..index + pages {
            self.mark(page, true);
        }
        self.used += pages;
        Ok(WINDOW_BASE + index * PAGE_SIZE)
    }

    /// Release exactly one owned range. A partial or repeated release changes
    /// nothing and is reported as `Invalid`.
    pub fn release(&mut self, address: u64, pages: u64) -> Result<(), Error> {
        if pages == 0 {
            return Err(Error::Size);
        }
        let index = index_of(address, pages)?;
        if !self.owns(address, pages) {
            return Err(Error::Invalid);
        }
        for page in index..index + pages {
            self.mark(page, false);
        }
        self.used -= pages;
        Ok(())
    }

    fn taken(&self, index: u64) -> bool {
        self.pages
            .get((index / 64) as usize)
            .is_some_and(|word| word & (1 << (index % 64)) != 0)
    }

    fn mark(&mut self, index: u64, owned: bool) {
        let word_index = (index / 64) as usize;
        let bit = 1 << (index % 64);
        if owned {
            if self.pages.len() <= word_index {
                self.pages.resize(word_index + 1, 0);
            }
            self.pages[word_index] |= bit;
        } else if let Some(word) = self.pages.get_mut(word_index) {
            *word &= !bit;
        }
    }

    fn free(&self, index: u64, pages: u64) -> bool {
        (index..index + pages).all(|page| !self.taken(page))
    }

    fn lowest_fit(&self, pages: u64) -> Option<u64> {
        if self.aslr_hint != 0 {
            if let Some(found) = self.lowest_fit_in(self.aslr_hint, WINDOW_PAGES, pages) {
                return Some(found);
            }
            return self.lowest_fit_in(0, self.aslr_hint, pages);
        }
        self.lowest_fit_in(0, WINDOW_PAGES, pages)
    }

    fn lowest_fit_in(&self, start_bound: u64, end_bound: u64, pages: u64) -> Option<u64> {
        let mut run = 0u64;
        let mut start = start_bound;
        let mut index = start_bound;
        while index < end_bound {
            if index.is_multiple_of(64) && index + 64 <= end_bound {
                let word = self.pages.get((index / 64) as usize).copied().unwrap_or(0);
                if word == 0 {
                    if run == 0 {
                        start = index;
                    }
                    run += 64;
                    if run >= pages {
                        return Some(start);
                    }
                    index += 64;
                    continue;
                }
                if word == u64::MAX {
                    run = 0;
                    index += 64;
                    continue;
                }
            }
            if !self.taken(index) {
                if run == 0 {
                    start = index;
                }
                run += 1;
                if run == pages {
                    return Some(start);
                }
            } else {
                run = 0;
            }
            index += 1;
        }
        None
    }
}
