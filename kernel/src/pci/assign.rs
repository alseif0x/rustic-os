// SPDX-License-Identifier: Apache-2.0
//! Placement policy for memory BARs that firmware left unassigned.
//!
//! Laptop firmware commonly leaves the Intel LPSS (I2C/UART/SPI) BARs at zero for the OS to
//! place. Without an AML interpreter the host bridge windows are unknown, so new BARs only go
//! *between* ranges firmware already routed to bus 0, which are inside such a window.

use crate::memory::PAGE_SIZE;

const FOUR_GIB: u64 = 1 << 32;
/// Chipset-fixed ranges (P2SB, IOAPIC, HPET, LAPIC, SPI flash) live from here up to 4 GiB.
const CHIPSET_FIXED_BASE: u64 = 0xfc00_0000;

/// Half-open physical address range `[start, end)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhysRange {
    pub start: u64,
    pub end: u64,
}

impl PhysRange {
    /// Builds `[start, start + len)`, or `None` if empty or overflowing.
    pub const fn from_len(start: u64, len: u64) -> Option<Self> {
        match start.checked_add(len) {
            Some(end) if len != 0 => Some(Self { start, end }),
            _ => None,
        }
    }

    const fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }
}

/// Finds a naturally aligned free address for a memory BAR of `size` bytes.
///
/// `routed` holds ranges firmware decodes on bus 0 and `reserved` any other range to avoid.
/// Prefers the highest gap above 4 GiB when `is_64bit`, then the highest gap below the
/// chipset-fixed area. Returns `None` rather than guess outside the routed span.
pub fn place_bar(
    size: u64,
    is_64bit: bool,
    routed: &[PhysRange],
    reserved: &[PhysRange],
) -> Option<u64> {
    if !size.is_power_of_two() {
        return None;
    }
    let high = is_64bit
        .then(|| place_in_window(size, FOUR_GIB, u64::MAX, routed, reserved))
        .flatten();
    high.or_else(|| place_in_window(size, PAGE_SIZE, CHIPSET_FIXED_BASE, routed, reserved))
}

fn place_in_window(
    size: u64,
    floor: u64,
    ceiling: u64,
    routed: &[PhysRange],
    reserved: &[PhysRange],
) -> Option<u64> {
    let inside = |r: &&PhysRange| r.start >= floor && r.end <= ceiling;
    let span_start = routed.iter().filter(inside).map(|r| r.start).min()?;
    let mut top = routed.iter().filter(inside).map(|r| r.end).max()?;
    // Page alignment keeps every BAR mappable without exposing a neighbour.
    let align = size.max(PAGE_SIZE);
    loop {
        let start = top.checked_sub(align)? & !(align - 1);
        if start < span_start {
            return None;
        }
        let candidate = PhysRange::from_len(start, align)?;
        // Each miss lowers `top` to a blocking range's start, so the search terminates.
        match routed
            .iter()
            .chain(reserved)
            .filter(|r| r.overlaps(candidate))
            .map(|r| r.start)
            .min()
        {
            Some(blocker) => top = blocker.min(start.checked_add(align - 1)?),
            None => return Some(start),
        }
    }
}
