// SPDX-License-Identifier: Apache-2.0
//! Pure fail-closed planner for ACPI reserved DMA regions (`DMAR` RMRR and `IVRS` IVMD).
//!
//! Validates firmware-mandated identity-mapped DMA apertures before hardware IOMMU
//! translation is enabled. No valid reserved region is ever silently dropped or truncated;
//! exceeding capacity, size, or address-width limits returns an explicit error so the
//! architecture IOMMU layer fails closed with translation disabled.

use crate::memory::PAGE_SIZE;

use super::{
    DMAR_SCOPE_PCI_ENDPOINT, DMAR_SCOPE_PCI_SUB_HIERARCHY, DeviceScope, IvmdEntry, RmrrEntry,
};

/// Maximum ACPI `DMAR` RMRR regions tracked for pre-enable and per-driver mapping.
pub const MAX_RMRR_ENTRIES: usize = 64;
/// Maximum PCI device scopes stored inline per bounded RMRR entry.
pub const MAX_RMRR_SCOPES: usize = 16;
/// Maximum 4 KiB pages per RMRR region (`512 MiB`, covering Intel iGPU stolen memory).
pub const MAX_RMRR_PAGES: u64 = 131_072;

/// Maximum ACPI `IVRS` unity/RW IVMD regions tracked for pre-enable and per-driver mapping.
pub const MAX_IVMD_ENTRIES: usize = 64;
/// Maximum 4 KiB pages per IVMD region (`512 MiB`, covering AMD iGPU/firmware apertures).
pub const MAX_IVMD_PAGES: u64 = 131_072;

const EMPTY_SCOPE: DeviceScope = DeviceScope {
    scope_type: 0,
    enum_id: 0,
    start_bus: 0,
    device: 0,
    function: 0,
};

/// Failure reasons returned when planning firmware-mandated reserved DMA regions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReservedDmaError {
    /// Firmware declared more reserved DMA regions than the static planner capacity.
    TooManyEntries,
    /// A reserved DMA region has an inverted, zero-page, or overflowing address range.
    InvalidRange,
    /// A reserved DMA region exceeds the maximum permitted page count (`512 MiB`).
    RegionTooLarge,
    /// A reserved DMA region extends beyond the hardware IOMMU's supported IOVA width.
    ExceedsAddressWidth,
}

/// Validated, fixed-size Intel VT-d `DMAR` RMRR region ready for SLPT identity mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RmrrRegion {
    pub segment: u16,
    pub base_page: u64,
    pub pages: u64,
    pub scopes: [DeviceScope; MAX_RMRR_SCOPES],
    pub scope_count: usize,
    pub truncated_scopes: bool,
}

impl RmrrRegion {
    pub const EMPTY: Self = Self {
        segment: 0,
        base_page: 0,
        pages: 0,
        scopes: [EMPTY_SCOPE; MAX_RMRR_SCOPES],
        scope_count: 0,
        truncated_scopes: false,
    };

    /// Returns `true` if this RMRR applies to PCIe `(bus, device, function)`.
    ///
    /// Empty scope lists or overflowed scope lists (`truncated_scopes`) conservatively
    /// apply to all devices as a safe superset.
    pub fn applies_to(&self, bus: u8, device: u8, function: u8) -> bool {
        if self.pages == 0 {
            return false;
        }
        if self.scope_count == 0 || self.truncated_scopes {
            return true;
        }
        self.scopes[..self.scope_count].iter().any(|s| {
            matches!(
                s.scope_type,
                DMAR_SCOPE_PCI_ENDPOINT | DMAR_SCOPE_PCI_SUB_HIERARCHY
            ) && s.start_bus == bus
                && s.device == device
                && s.function == function
        })
    }
}

/// Validated, fixed-size AMD-Vi `IVRS` IVMD region ready for I/O page-table identity mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IvmdRegion {
    pub entry: IvmdEntry,
    pub base_page: u64,
    pub pages: u64,
    pub read: bool,
    pub write: bool,
}

impl IvmdRegion {
    pub const EMPTY: Self = Self {
        entry: IvmdEntry {
            block_type: 0,
            flags: 0,
            device_id: 0,
            auxiliary_data: 0,
            start_address: 0,
            memory_length: 0,
        },
        base_page: 0,
        pages: 0,
        read: false,
        write: false,
    };
}

/// Bounded tracker of contiguous newly-mapped 4 KiB I/O page runs for exact rollback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MappedRunLog<const N: usize> {
    runs: [(u64, u64); N],
    len: usize,
    total_pages: u64,
    overflowed: bool,
}

impl<const N: usize> MappedRunLog<N> {
    pub const EMPTY: Self = Self {
        runs: [(0, 0); N],
        len: 0,
        total_pages: 0,
        overflowed: false,
    };

    /// Records a newly mapped 4 KiB page at `addr`, coalescing contiguous pages into runs.
    pub fn record_page(&mut self, addr: u64) {
        self.total_pages = self.total_pages.saturating_add(1);
        if self.len > 0 {
            let last = &mut self.runs[self.len - 1];
            if last
                .1
                .checked_mul(PAGE_SIZE)
                .and_then(|bytes| last.0.checked_add(bytes))
                == Some(addr)
            {
                last.1 += 1;
                return;
            }
        }
        if self.len < N {
            self.runs[self.len] = (addr, 1);
            self.len += 1;
        } else {
            self.overflowed = true;
        }
    }

    /// Returns the recorded `(base_page, pages)` runs in mapping order.
    pub fn runs(&self) -> &[(u64, u64)] {
        &self.runs[..self.len]
    }

    /// Returns the total count of newly mapped pages recorded (even if runs overflowed).
    pub const fn total_pages(&self) -> u64 {
        self.total_pages
    }

    /// Returns `true` if more than `N` disjoint runs were observed.
    pub const fn overflowed(&self) -> bool {
        self.overflowed
    }
}

/// Plans all Intel VT-d `DMAR` RMRR entries for hardware IOVA width `max_iova`.
///
/// Fails closed if any entry is malformed, exceeds [`MAX_RMRR_PAGES`], extends beyond
/// `max_iova`, or if `entries.len() > MAX_RMRR_ENTRIES`. Entries with more than
/// [`MAX_RMRR_SCOPES`] scopes set `truncated_scopes = true` so `applies_to` conservatively
/// matches all devices rather than silently dropping a scope.
pub fn plan_rmrr_regions(
    entries: &[RmrrEntry],
    max_iova: u64,
) -> Result<([RmrrRegion; MAX_RMRR_ENTRIES], usize), ReservedDmaError> {
    if entries.len() > MAX_RMRR_ENTRIES {
        return Err(ReservedDmaError::TooManyEntries);
    }

    let mut regions = [RmrrRegion::EMPTY; MAX_RMRR_ENTRIES];
    let mut count = 0usize;

    for entry in entries {
        let (base_page, pages) = entry.page_range().ok_or(ReservedDmaError::InvalidRange)?;
        if pages == 0 {
            return Err(ReservedDmaError::InvalidRange);
        }
        if pages > MAX_RMRR_PAGES {
            return Err(ReservedDmaError::RegionTooLarge);
        }
        let end = pages
            .checked_mul(PAGE_SIZE)
            .and_then(|bytes| base_page.checked_add(bytes))
            .ok_or(ReservedDmaError::InvalidRange)?;
        if end > max_iova {
            return Err(ReservedDmaError::ExceedsAddressWidth);
        }

        let mut scopes = [EMPTY_SCOPE; MAX_RMRR_SCOPES];
        let scope_count = entry.scopes.len().min(MAX_RMRR_SCOPES);
        scopes[..scope_count].copy_from_slice(&entry.scopes[..scope_count]);
        regions[count] = RmrrRegion {
            segment: entry.segment,
            base_page,
            pages,
            scopes,
            scope_count,
            truncated_scopes: entry.scopes.len() > MAX_RMRR_SCOPES,
        };
        count += 1;
    }

    Ok((regions, count))
}

/// Plans all AMD-Vi `IVRS` IVMD entries requiring I/O page-table unity mapping for `max_iova`.
///
/// Per the AMD-Vi specification, zero-length entries, non-unity `ExclusionRange`-only
/// entries, and permissionless non-unity entries are not I/O page-table unity mappings and
/// are skipped. Every unity or read/write entry is strictly validated and never silently
/// dropped.
pub fn plan_ivmd_regions(
    entries: &[IvmdEntry],
    max_iova: u64,
) -> Result<([IvmdRegion; MAX_IVMD_ENTRIES], usize), ReservedDmaError> {
    let mut regions = [IvmdRegion::EMPTY; MAX_IVMD_ENTRIES];
    let mut count = 0usize;

    for &entry in entries {
        if entry.memory_length == 0
            || (entry.is_exclusion_range() && !entry.is_unity())
            || (!entry.is_unity() && !entry.allow_read() && !entry.allow_write())
        {
            continue;
        }
        if count >= MAX_IVMD_ENTRIES {
            return Err(ReservedDmaError::TooManyEntries);
        }
        let (base_page, pages) = entry.page_range().ok_or(ReservedDmaError::InvalidRange)?;
        if pages == 0 {
            return Err(ReservedDmaError::InvalidRange);
        }
        if pages > MAX_IVMD_PAGES {
            return Err(ReservedDmaError::RegionTooLarge);
        }
        let end = pages
            .checked_mul(PAGE_SIZE)
            .and_then(|bytes| base_page.checked_add(bytes))
            .ok_or(ReservedDmaError::InvalidRange)?;
        if end > max_iova {
            return Err(ReservedDmaError::ExceedsAddressWidth);
        }

        let (read, write) = if entry.allow_read() || entry.allow_write() {
            (entry.allow_read(), entry.allow_write())
        } else {
            (true, true)
        };
        regions[count] = IvmdRegion {
            entry,
            base_page,
            pages,
            read,
            write,
        };
        count += 1;
    }

    Ok((regions, count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acpi::{
        IVMD_FLAG_EXCLUSION_RANGE, IVMD_FLAG_IR, IVMD_FLAG_IW, IVMD_FLAG_UNITY, IVRS_TYPE_IVMD_ALL,
        IVRS_TYPE_IVMD_RANGE, IVRS_TYPE_IVMD_SINGLE,
    };
    use alloc::vec;
    use alloc::vec::Vec;

    const MAX_IOVA_39BIT: u64 = 1u64 << 39;
    const MAX_IOVA_48BIT: u64 = 1u64 << 48;
    const MIB: u64 = 1024 * 1024;

    fn make_rmrr(base: u64, size_bytes: u64, scopes: Vec<DeviceScope>) -> RmrrEntry {
        RmrrEntry {
            segment: 0,
            base_addr: base,
            limit_addr: base + size_bytes - 1,
            scopes,
        }
    }

    fn make_ivmd(block_type: u8, flags: u8, start: u64, length: u64) -> IvmdEntry {
        IvmdEntry {
            block_type,
            flags,
            device_id: 0x0010,
            auxiliary_data: 0x0020,
            start_address: start,
            memory_length: length,
        }
    }

    #[test]
    fn plans_large_igpu_rmrr_and_ivmd_regions_above_16_mib_up_to_512_mib() {
        let rmrr_entries = [
            make_rmrr(0x4000_0000, 64 * MIB, Vec::new()),
            make_rmrr(0x8000_0000, 256 * MIB, Vec::new()),
            make_rmrr(0x1_0000_0000, 512 * MIB, Vec::new()),
        ];
        let (rmrrs, rmrr_count) = plan_rmrr_regions(&rmrr_entries, MAX_IOVA_39BIT).unwrap();
        assert_eq!(rmrr_count, 3);
        assert_eq!(rmrrs[0].base_page, 0x4000_0000);
        assert_eq!(rmrrs[0].pages, (64 * MIB) / PAGE_SIZE);
        assert_eq!(rmrrs[1].base_page, 0x8000_0000);
        assert_eq!(rmrrs[1].pages, (256 * MIB) / PAGE_SIZE);
        assert_eq!(rmrrs[2].base_page, 0x1_0000_0000);
        assert_eq!(rmrrs[2].pages, MAX_RMRR_PAGES);

        let ivmd_entries = [
            make_ivmd(IVRS_TYPE_IVMD_ALL, IVMD_FLAG_UNITY, 0x4000_0000, 64 * MIB),
            make_ivmd(
                IVRS_TYPE_IVMD_SINGLE,
                IVMD_FLAG_UNITY | IVMD_FLAG_IR | IVMD_FLAG_IW,
                0x8000_0000,
                256 * MIB,
            ),
            make_ivmd(
                IVRS_TYPE_IVMD_RANGE,
                IVMD_FLAG_UNITY | IVMD_FLAG_IR,
                0x1_0000_0000,
                512 * MIB,
            ),
        ];
        let (ivmds, ivmd_count) = plan_ivmd_regions(&ivmd_entries, MAX_IOVA_48BIT).unwrap();
        assert_eq!(ivmd_count, 3);
        assert_eq!(ivmds[0].pages, (64 * MIB) / PAGE_SIZE);
        assert_eq!((ivmds[0].read, ivmds[0].write), (true, true));
        assert_eq!(ivmds[1].pages, (256 * MIB) / PAGE_SIZE);
        assert_eq!((ivmds[1].read, ivmds[1].write), (true, true));
        assert_eq!(ivmds[2].pages, MAX_IVMD_PAGES);
        assert_eq!((ivmds[2].read, ivmds[2].write), (true, false));
    }

    #[test]
    fn rejects_more_than_64_rmrr_or_ivmd_entries() {
        let rmrr_exact: Vec<RmrrEntry> = (0..MAX_RMRR_ENTRIES)
            .map(|i| make_rmrr(0x10_0000 + (i as u64) * PAGE_SIZE, PAGE_SIZE, Vec::new()))
            .collect();
        let (_, count) = plan_rmrr_regions(&rmrr_exact, MAX_IOVA_39BIT).unwrap();
        assert_eq!(count, MAX_RMRR_ENTRIES);

        let mut rmrr_over = rmrr_exact;
        rmrr_over.push(make_rmrr(0x50_0000, PAGE_SIZE, Vec::new()));
        assert_eq!(
            plan_rmrr_regions(&rmrr_over, MAX_IOVA_39BIT),
            Err(ReservedDmaError::TooManyEntries)
        );

        let ivmd_exact: Vec<IvmdEntry> = (0..MAX_IVMD_ENTRIES)
            .map(|i| {
                make_ivmd(
                    IVRS_TYPE_IVMD_ALL,
                    IVMD_FLAG_UNITY,
                    0x10_0000 + (i as u64) * PAGE_SIZE,
                    PAGE_SIZE,
                )
            })
            .collect();
        let (_, count) = plan_ivmd_regions(&ivmd_exact, MAX_IOVA_48BIT).unwrap();
        assert_eq!(count, MAX_IVMD_ENTRIES);

        let mut ivmd_over = ivmd_exact;
        ivmd_over.push(make_ivmd(
            IVRS_TYPE_IVMD_ALL,
            IVMD_FLAG_UNITY,
            0x50_0000,
            PAGE_SIZE,
        ));
        assert_eq!(
            plan_ivmd_regions(&ivmd_over, MAX_IOVA_48BIT),
            Err(ReservedDmaError::TooManyEntries)
        );
    }

    #[test]
    fn rejects_oversized_out_of_width_and_invalid_rmrr_ranges() {
        // Above 512 MiB cap (even when preceded by a valid region).
        let oversized = [
            make_rmrr(0x10_0000, PAGE_SIZE, Vec::new()),
            make_rmrr(0x4000_0000, 512 * MIB + PAGE_SIZE, Vec::new()),
        ];
        assert_eq!(
            plan_rmrr_regions(&oversized, MAX_IOVA_48BIT),
            Err(ReservedDmaError::RegionTooLarge)
        );

        // Exact max_iova boundary succeeds; 1 page past fails closed.
        let at_limit = [make_rmrr(MAX_IOVA_39BIT - PAGE_SIZE, PAGE_SIZE, Vec::new())];
        assert_eq!(plan_rmrr_regions(&at_limit, MAX_IOVA_39BIT).unwrap().1, 1);

        let past_limit = [make_rmrr(
            MAX_IOVA_39BIT - PAGE_SIZE,
            2 * PAGE_SIZE,
            Vec::new(),
        )];
        assert_eq!(
            plan_rmrr_regions(&past_limit, MAX_IOVA_39BIT),
            Err(ReservedDmaError::ExceedsAddressWidth)
        );

        // Inverted range.
        let inverted = [RmrrEntry {
            segment: 0,
            base_addr: 0x3000,
            limit_addr: 0x2000,
            scopes: Vec::new(),
        }];
        assert_eq!(
            plan_rmrr_regions(&inverted, MAX_IOVA_39BIT),
            Err(ReservedDmaError::InvalidRange)
        );

        // Overflowing limit near u64::MAX.
        let overflowing = [RmrrEntry {
            segment: 0,
            base_addr: u64::MAX - 0x100,
            limit_addr: u64::MAX,
            scopes: Vec::new(),
        }];
        assert_eq!(
            plan_rmrr_regions(&overflowing, MAX_IOVA_48BIT),
            Err(ReservedDmaError::InvalidRange)
        );
    }

    #[test]
    fn skips_non_unity_exclusion_ivmd_but_never_ignores_unity_or_rw_errors() {
        // Non-unity ExclusionRange, zero-length, and permissionless entries are safely skipped
        // and do not consume capacity alongside 64 valid unity entries.
        let mut entries = vec![
            make_ivmd(
                IVRS_TYPE_IVMD_ALL,
                IVMD_FLAG_EXCLUSION_RANGE,
                0x2000_0000,
                1024 * MIB,
            ),
            make_ivmd(
                IVRS_TYPE_IVMD_ALL,
                IVMD_FLAG_EXCLUSION_RANGE | IVMD_FLAG_IR | IVMD_FLAG_IW,
                u64::MAX - 0x10,
                0x100,
            ),
            make_ivmd(IVRS_TYPE_IVMD_ALL, IVMD_FLAG_UNITY, 0x3000_0000, 0),
            make_ivmd(IVRS_TYPE_IVMD_ALL, 0, 0x4000_0000, PAGE_SIZE),
        ];
        entries.push(make_ivmd(
            IVRS_TYPE_IVMD_SINGLE,
            IVMD_FLAG_IW,
            0x10_0000,
            PAGE_SIZE,
        ));
        entries.push(make_ivmd(
            IVRS_TYPE_IVMD_ALL,
            IVMD_FLAG_UNITY | IVMD_FLAG_EXCLUSION_RANGE,
            0x20_0000,
            PAGE_SIZE,
        ));

        let (planned, count) = plan_ivmd_regions(&entries, MAX_IOVA_48BIT).unwrap();
        assert_eq!(count, 2);
        assert_eq!(planned[0].base_page, 0x10_0000);
        assert_eq!((planned[0].read, planned[0].write), (false, true));
        assert_eq!(planned[1].base_page, 0x20_0000);
        assert_eq!((planned[1].read, planned[1].write), (true, true));

        // Unity/RW > 512 MiB must error.
        let too_large = [make_ivmd(
            IVRS_TYPE_IVMD_ALL,
            IVMD_FLAG_UNITY,
            0x4000_0000,
            512 * MIB + PAGE_SIZE,
        )];
        assert_eq!(
            plan_ivmd_regions(&too_large, MAX_IOVA_48BIT),
            Err(ReservedDmaError::RegionTooLarge)
        );

        // Unity/RW past max_iova must error; exact upper boundary succeeds.
        let at_limit = [make_ivmd(
            IVRS_TYPE_IVMD_ALL,
            IVMD_FLAG_IR,
            MAX_IOVA_48BIT - PAGE_SIZE,
            PAGE_SIZE,
        )];
        assert_eq!(plan_ivmd_regions(&at_limit, MAX_IOVA_48BIT).unwrap().1, 1);

        let past_limit = [make_ivmd(
            IVRS_TYPE_IVMD_ALL,
            IVMD_FLAG_IR,
            MAX_IOVA_48BIT - PAGE_SIZE,
            2 * PAGE_SIZE,
        )];
        assert_eq!(
            plan_ivmd_regions(&past_limit, MAX_IOVA_48BIT),
            Err(ReservedDmaError::ExceedsAddressWidth)
        );

        // Unity/RW arithmetic overflow must error.
        let overflow_add = [make_ivmd(
            IVRS_TYPE_IVMD_ALL,
            IVMD_FLAG_UNITY,
            u64::MAX - 0x80,
            0x100,
        )];
        assert_eq!(
            plan_ivmd_regions(&overflow_add, MAX_IOVA_48BIT),
            Err(ReservedDmaError::InvalidRange)
        );

        let overflow_round = [make_ivmd(
            IVRS_TYPE_IVMD_ALL,
            IVMD_FLAG_IW,
            u64::MAX - 0xFFF,
            0xFFF,
        )];
        assert_eq!(
            plan_ivmd_regions(&overflow_round, MAX_IOVA_48BIT),
            Err(ReservedDmaError::InvalidRange)
        );
    }

    #[test]
    fn matches_rmrr_device_scopes_and_broadcasts_conservatively_above_16_scopes() {
        assert!(!RmrrRegion::EMPTY.applies_to(0, 0, 0));

        // Exact 16 scopes stay precise (no conservative broadcast).
        let exact_scopes: Vec<DeviceScope> = (0..MAX_RMRR_SCOPES)
            .map(|i| DeviceScope {
                scope_type: if i % 2 == 0 {
                    DMAR_SCOPE_PCI_ENDPOINT
                } else {
                    DMAR_SCOPE_PCI_SUB_HIERARCHY
                },
                enum_id: 0,
                start_bus: 0,
                device: i as u8,
                function: 0,
            })
            .collect();
        let entry_exact = make_rmrr(0x10_0000, PAGE_SIZE, exact_scopes.clone());
        let (planned, count) = plan_rmrr_regions(&[entry_exact], MAX_IOVA_39BIT).unwrap();
        assert_eq!(count, 1);
        assert_eq!(planned[0].scope_count, MAX_RMRR_SCOPES);
        assert!(!planned[0].truncated_scopes);
        assert!(planned[0].applies_to(0, 0, 0));
        assert!(planned[0].applies_to(0, 15, 0));
        assert!(!planned[0].applies_to(0, 16, 0));
        assert!(!planned[0].applies_to(1, 0, 0));

        // 17 scopes (> MAX_RMRR_SCOPES) trigger conservative broadcast to all devices.
        let mut overflow_scopes = exact_scopes;
        overflow_scopes.push(DeviceScope {
            scope_type: DMAR_SCOPE_PCI_ENDPOINT,
            enum_id: 0,
            start_bus: 0,
            device: 16,
            function: 0,
        });
        let entry_over = make_rmrr(0x20_0000, PAGE_SIZE, overflow_scopes);
        let (planned, count) = plan_rmrr_regions(&[entry_over], MAX_IOVA_39BIT).unwrap();
        assert_eq!(count, 1);
        assert_eq!(planned[0].scope_count, MAX_RMRR_SCOPES);
        assert!(planned[0].truncated_scopes);
        assert!(planned[0].applies_to(0, 16, 0));
        assert!(planned[0].applies_to(7, 31, 7));

        // Empty scopes broadcast to all devices without truncation flag.
        let entry_global = make_rmrr(0x30_0000, PAGE_SIZE, Vec::new());
        let (planned, _) = plan_rmrr_regions(&[entry_global], MAX_IOVA_39BIT).unwrap();
        assert_eq!(planned[0].scope_count, 0);
        assert!(!planned[0].truncated_scopes);
        assert!(planned[0].applies_to(3, 5, 2));
    }

    #[test]
    fn tracks_newly_mapped_runs_for_exact_partial_overlap_rollback() {
        let mut log = MappedRunLog::<3>::EMPTY;
        // Coalesce a contiguous 3-page run, skip a pre-existing hole at 0x13000, then add 2 more.
        log.record_page(0x1_0000);
        log.record_page(0x1_1000);
        log.record_page(0x1_2000);
        log.record_page(0x1_4000);
        log.record_page(0x1_5000);
        // Out-of-order lower address forms a third disjoint run.
        log.record_page(0x0_8000);
        assert!(!log.overflowed());
        assert_eq!(log.total_pages(), 6);
        assert_eq!(log.runs(), &[(0x1_0000, 3), (0x1_4000, 2), (0x0_8000, 1)]);

        // Fourth disjoint run marks overflow without panicking or corrupting recorded runs,
        // while still keeping `total_pages()` exact for residual page tracking.
        log.record_page(0x2_0000);
        assert!(log.overflowed());
        assert_eq!(log.total_pages(), 7);
        assert_eq!(log.runs(), &[(0x1_0000, 3), (0x1_4000, 2), (0x0_8000, 1)]);
    }
}
