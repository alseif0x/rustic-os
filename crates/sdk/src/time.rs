// SPDX-License-Identifier: Apache-2.0
//! Safe wrappers for high-resolution monotonic and UTC wall-clock time syscalls (`44..=45`),
//! plus portable UTC ISO-8601 calendar formatting.
#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
pub use rustic_abi::time::{self as abi, Error, NANOS_PER_MILLI, NANOS_PER_SEC};

const SECS_PER_DAY: u64 = 86_400;

/// Decoded UTC calendar fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UtcTimestamp {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

/// Converts seconds since Unix epoch (`1970-01-01T00:00:00Z`) to UTC calendar components.
pub const fn unix_secs_to_utc(unix_secs: u64) -> UtcTimestamp {
    let days = (unix_secs / SECS_PER_DAY) as i64;
    let rem = unix_secs % SECS_PER_DAY;
    let hour = (rem / 3600) as u8;
    let minute = ((rem % 3600) / 60) as u8;
    let second = (rem % 60) as u8;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u8;
    let year = (y + if month <= 2 { 1 } else { 0 }) as u16;

    UtcTimestamp {
        year,
        month,
        day,
        hour,
        minute,
        second,
    }
}

/// Formats a Unix epoch timestamp (seconds) as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_utc_iso8601(unix_secs: u64) -> String {
    let dt = unix_secs_to_utc(unix_secs);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
    )
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::abi;
    use crate::runtime;

    /// Returns monotonic nanoseconds since kernel boot (TSC-backed when available).
    pub fn monotonic_ns() -> u64 {
        runtime::time_monotonic_ns()
    }

    /// Returns UTC wall-clock nanoseconds since `1970-01-01T00:00:00Z` (`0` if RTC absent).
    pub fn wall_ns() -> u64 {
        runtime::time_wall_ns()
    }

    /// Returns UTC wall-clock seconds since `1970-01-01T00:00:00Z` (`0` if RTC absent).
    pub fn wall_secs() -> u64 {
        wall_ns() / abi::NANOS_PER_SEC
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::{monotonic_ns, wall_ns, wall_secs};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_iso8601_utc_timestamps() {
        assert_eq!(format_utc_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc_iso8601(1_709_210_096), "2024-02-29T12:34:56Z");
        assert_eq!(format_utc_iso8601(1_797_897_600), "2026-12-22T00:00:00Z");
    }
}
