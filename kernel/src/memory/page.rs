// SPDX-License-Identifier: Apache-2.0
use alloc::vec::Vec;

pub const PAGE_SIZE: u64 = 4096;

/// Inserts `(base, pages)` into a sorted, maximally coalesced list of page-aligned
/// `(base_va, page_count)` runs, merging overlapping or adjacent runs in place.
///
/// Prevents demand-paged read-only `.text`/`.rodata` tables from accumulating
/// thousands of single-page `(page_va, 1)` tuples over process lifetimes.
pub fn insert_coalesced_page_range(ranges: &mut Vec<(u64, u64)>, base: u64, pages: u64) {
    if pages == 0 {
        return;
    }
    let Some(bytes) = pages.checked_mul(PAGE_SIZE) else {
        return;
    };
    let Some(end) = base.checked_add(bytes) else {
        return;
    };

    let pos = ranges.partition_point(|&(b, _)| b < base);
    let idx = if pos > 0 {
        let (lb, lp) = ranges[pos - 1];
        let lend = lb.saturating_add(lp.saturating_mul(PAGE_SIZE));
        if base <= lend {
            let new_end = lend.max(end);
            ranges[pos - 1].1 = (new_end - lb) / PAGE_SIZE;
            pos - 1
        } else {
            ranges.insert(pos, (base, pages));
            pos
        }
    } else {
        ranges.insert(0, (base, pages));
        0
    };

    while idx + 1 < ranges.len() {
        let cur_base = ranges[idx].0;
        let cur_end = cur_base.saturating_add(ranges[idx].1.saturating_mul(PAGE_SIZE));
        let (nb, np) = ranges[idx + 1];
        if nb <= cur_end {
            let next_end = nb.saturating_add(np.saturating_mul(PAGE_SIZE));
            let merged_end = cur_end.max(next_end);
            ranges[idx].1 = (merged_end - cur_base) / PAGE_SIZE;
            ranges.remove(idx + 1);
        } else {
            break;
        }
    }
}

/// Returns `true` if `page_va` falls inside any `(base, pages)` run in `ranges`.
pub fn page_ranges_contain(ranges: &[(u64, u64)], page_va: u64) -> bool {
    ranges.iter().any(|&(base, pages)| {
        page_va >= base && page_va < base.saturating_add(pages.saturating_mul(PAGE_SIZE))
    })
}

pub const fn canonical(address: u64) -> bool {
    address <= 0x0000_7fff_ffff_ffff || address >= 0xffff_8000_0000_0000
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtualPage(u64);

impl VirtualPage {
    /// Runtime allocations are restricted to the non-null lower canonical half.
    pub const fn new(address: u64) -> Option<Self> {
        if address >= PAGE_SIZE && address < (1 << 47) && address.is_multiple_of(PAGE_SIZE) {
            Some(Self(address))
        } else {
            None
        }
    }

    pub const fn address(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PagePermissions {
    pub writable: bool,
    pub executable: bool,
    pub user: bool,
}

impl PagePermissions {
    pub const READ_ONLY: Self = Self {
        writable: false,
        executable: false,
        user: false,
    };
    pub const READ_WRITE: Self = Self {
        writable: true,
        executable: false,
        user: false,
    };
    pub const CODE: Self = Self {
        writable: false,
        executable: true,
        user: false,
    };

    pub const fn valid(self) -> bool {
        !(self.writable && self.executable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalesces_forward_reverse_bridged_and_duplicate_shared_ro_ranges() {
        let mut ranges = Vec::new();
        // 100 sequential forward demand-paged faults coalesce into a single run.
        for i in 0..100u64 {
            insert_coalesced_page_range(&mut ranges, 0x0040_0000 + i * PAGE_SIZE, 1);
        }
        assert_eq!(ranges, alloc::vec![(0x0040_0000, 100)]);
        assert!(page_ranges_contain(&ranges, 0x0040_0000));
        assert!(page_ranges_contain(&ranges, 0x0040_0000 + 99 * PAGE_SIZE));
        assert!(!page_ranges_contain(&ranges, 0x0040_0000 + 100 * PAGE_SIZE));

        // Reverse faults into a disjoint higher segment coalesce into 1 entry.
        let mut rev = Vec::new();
        for i in (0..8u64).rev() {
            insert_coalesced_page_range(&mut rev, 0x0080_0000 + i * PAGE_SIZE, 1);
        }
        assert_eq!(rev, alloc::vec![(0x0080_0000, 8)]);

        // Disjoint runs bridged by a middle fault merge left + right cleanly.
        let mut bridged = Vec::new();
        insert_coalesced_page_range(&mut bridged, 0x10_0000, 2);
        insert_coalesced_page_range(&mut bridged, 0x10_3000, 2);
        assert_eq!(bridged, alloc::vec![(0x10_0000, 2), (0x10_3000, 2)]);
        assert!(!page_ranges_contain(&bridged, 0x10_2000));

        insert_coalesced_page_range(&mut bridged, 0x10_2000, 1);
        assert_eq!(bridged, alloc::vec![(0x10_0000, 5)]);
        assert!(page_ranges_contain(&bridged, 0x10_2000));

        // Duplicate / overlapping insertions stay idempotent.
        insert_coalesced_page_range(&mut bridged, 0x10_1000, 3);
        insert_coalesced_page_range(&mut bridged, 0x10_0000, 0);
        assert_eq!(bridged, alloc::vec![(0x10_0000, 5)]);
    }
}
