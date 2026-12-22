// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` CMOS/RTC calendar decoding and overflow-safe TSC nanosecond math.

/// Raw bytes read from standard PC/AT CMOS RTC registers (`0x00..=0x32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtcRaw {
    pub seconds: u8,
    pub minutes: u8,
    pub hours: u8,
    pub day: u8,
    pub month: u8,
    pub year: u8,
    /// Optional CMOS century register (`0x32`); `0` when absent or unsupported.
    pub century: u8,
    /// CMOS Status Register B (`0x0B`): bit 1 = 24-hour mode, bit 2 = binary mode.
    pub status_b: u8,
}

/// Decoded UTC calendar timestamp.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UtcDateTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

const STATUS_B_24H: u8 = 1 << 1;
const STATUS_B_BINARY: u8 = 1 << 2;
const HOUR_PM_BIT: u8 = 0x80;
const SECS_PER_DAY: u64 = 86_400;

/// Decodes one packed BCD byte (`0x00..=0x99`) into `0..=99`, rejecting invalid nibbles.
pub const fn decode_bcd(byte: u8) -> Option<u8> {
    let hi = byte >> 4;
    let lo = byte & 0x0f;
    if hi > 9 || lo > 9 {
        return None;
    }
    Some(hi * 10 + lo)
}

const fn decode_field(raw: u8, binary: bool) -> Option<u8> {
    if binary { Some(raw) } else { decode_bcd(raw) }
}

/// Returns true iff `year` is a Gregorian leap year.
pub const fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

/// Returns the number of calendar days in `(year, month)` for `month in 1..=12`.
pub const fn days_in_month(year: u16, month: u8) -> Option<u8> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

/// Decodes raw CMOS RTC registers into a validated [`UtcDateTime`].
pub const fn decode_rtc_registers(raw: RtcRaw) -> Option<UtcDateTime> {
    let binary = (raw.status_b & STATUS_B_BINARY) != 0;
    let mode_24h = (raw.status_b & STATUS_B_24H) != 0;

    let Some(second) = decode_field(raw.seconds, binary) else {
        return None;
    };
    let Some(minute) = decode_field(raw.minutes, binary) else {
        return None;
    };
    let is_pm = (raw.hours & HOUR_PM_BIT) != 0;
    let Some(raw_hour) = decode_field(raw.hours & !HOUR_PM_BIT, binary) else {
        return None;
    };
    let hour = if mode_24h {
        raw_hour
    } else {
        if raw_hour == 0 || raw_hour > 12 {
            return None;
        }
        match (raw_hour, is_pm) {
            (12, false) => 0,
            (12, true) => 12,
            (h, false) => h,
            (h, true) => h + 12,
        }
    };

    let Some(day) = decode_field(raw.day, binary) else {
        return None;
    };
    let Some(month) = decode_field(raw.month, binary) else {
        return None;
    };
    let Some(year_2digit) = decode_field(raw.year, binary) else {
        return None;
    };
    if year_2digit > 99 {
        return None;
    }

    let century = if raw.century != 0 {
        match decode_field(raw.century, binary) {
            Some(c) if matches!(c, 19..=21) => c as u16,
            _ => 20,
        }
    } else if year_2digit >= 70 {
        19
    } else {
        20
    };
    let year = century * 100 + (year_2digit as u16);

    if second > 59 || minute > 59 || hour > 23 {
        return None;
    }
    let Some(max_day) = days_in_month(year, month) else {
        return None;
    };
    if day == 0 || day > max_day {
        return None;
    }

    Some(UtcDateTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
    })
}

/// Converts a validated Gregorian UTC timestamp (`year >= 1970`) into seconds since
/// the Unix epoch (`1970-01-01T00:00:00Z`) using Howard Hinnant's civil-from-days formula.
pub const fn datetime_to_unix_secs(dt: UtcDateTime) -> Option<u64> {
    if dt.year < 1970 || dt.hour > 23 || dt.minute > 59 || dt.second > 59 {
        return None;
    }
    let Some(max_day) = days_in_month(dt.year, dt.month) else {
        return None;
    };
    if dt.day == 0 || dt.day > max_day {
        return None;
    }

    let y = (dt.year as i64) - if dt.month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = dt.month as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + (dt.day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return None;
    }
    Some(
        (days as u64) * SECS_PER_DAY
            + (dt.hour as u64) * 3600
            + (dt.minute as u64) * 60
            + (dt.second as u64),
    )
}

/// Converts seconds since the Unix epoch (`1970-01-01T00:00:00Z`) back into [`UtcDateTime`].
pub const fn unix_secs_to_datetime(unix_secs: u64) -> UtcDateTime {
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

    UtcDateTime {
        year,
        month,
        day,
        hour,
        minute,
        second,
    }
}

/// Converts a raw TSC cycle delta into nanoseconds using overflow-safe 128-bit math.
pub const fn tsc_delta_to_ns(delta_tsc: u64, tsc_hz: u64) -> u64 {
    if tsc_hz == 0 {
        return 0;
    }
    let nanos = (delta_tsc as u128).saturating_mul(1_000_000_000u128) / (tsc_hz as u128);
    if nanos > u64::MAX as u128 {
        u64::MAX
    } else {
        nanos as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bcd_and_binary_rtc_modes_decode_accurately() {
        let bcd_24h = RtcRaw {
            seconds: 0x45,
            minutes: 0x30,
            hours: 0x22,
            day: 0x22,
            month: 0x12,
            year: 0x26,
            century: 0x20,
            status_b: STATUS_B_24H,
        };
        let dt = decode_rtc_registers(bcd_24h).expect("valid BCD 24h");
        assert_eq!(
            dt,
            UtcDateTime {
                year: 2026,
                month: 12,
                day: 22,
                hour: 22,
                minute: 30,
                second: 45,
            }
        );

        let bin_12h_pm = RtcRaw {
            seconds: 5,
            minutes: 10,
            hours: 0x80 | 3, // 3 PM -> 15:00
            day: 29,
            month: 2,
            year: 24,
            century: 20,
            status_b: STATUS_B_BINARY,
        };
        assert_eq!(
            decode_rtc_registers(bin_12h_pm),
            Some(UtcDateTime {
                year: 2024,
                month: 2,
                day: 29,
                hour: 15,
                minute: 10,
                second: 5,
            })
        );

        // 12 AM -> 00, 12 PM -> 12
        let midnight = RtcRaw {
            hours: 0x12,
            status_b: 0,
            ..bcd_24h
        };
        assert_eq!(decode_rtc_registers(midnight).unwrap().hour, 0);
        let noon = RtcRaw {
            hours: 0x80 | 0x12,
            status_b: 0,
            ..bcd_24h
        };
        assert_eq!(decode_rtc_registers(noon).unwrap().hour, 12);
    }

    #[test]
    fn rejects_invalid_bcd_and_non_leap_feb_29() {
        let bad_bcd = RtcRaw {
            seconds: 0x5a,
            minutes: 0,
            hours: 0,
            day: 1,
            month: 1,
            year: 0x26,
            century: 0x20,
            status_b: STATUS_B_24H,
        };
        assert_eq!(decode_rtc_registers(bad_bcd), None);

        let non_leap = RtcRaw {
            seconds: 0,
            minutes: 0,
            hours: 0,
            day: 29,
            month: 2,
            year: 26,
            century: 20,
            status_b: STATUS_B_BINARY | STATUS_B_24H,
        };
        assert_eq!(decode_rtc_registers(non_leap), None);
        assert!(is_leap_year(2000));
        assert!(is_leap_year(2024));
        assert!(!is_leap_year(2100));
    }

    #[test]
    fn unix_epoch_and_roundtrip_dates_match_known_reference_vectors() {
        let epoch = UtcDateTime {
            year: 1970,
            month: 1,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
        };
        assert_eq!(datetime_to_unix_secs(epoch), Some(0));
        assert_eq!(unix_secs_to_datetime(0), epoch);

        // 2024-02-29T12:34:56Z = 1709210096
        let leap_day = UtcDateTime {
            year: 2024,
            month: 2,
            day: 29,
            hour: 12,
            minute: 34,
            second: 56,
        };
        assert_eq!(datetime_to_unix_secs(leap_day), Some(1_709_210_096));
        assert_eq!(unix_secs_to_datetime(1_709_210_096), leap_day);

        // 2026-12-22T00:00:00Z = 1797897600
        let dec_2026 = UtcDateTime {
            year: 2026,
            month: 12,
            day: 22,
            hour: 0,
            minute: 0,
            second: 0,
        };
        assert_eq!(datetime_to_unix_secs(dec_2026), Some(1_797_897_600));
        assert_eq!(unix_secs_to_datetime(1_797_897_600), dec_2026);
    }

    #[test]
    fn tsc_delta_to_ns_handles_large_cycles_without_overflow() {
        assert_eq!(tsc_delta_to_ns(3_000_000_000, 3_000_000_000), 1_000_000_000);
        assert_eq!(tsc_delta_to_ns(1_500_000, 3_000_000_000), 500_000);
        assert_eq!(tsc_delta_to_ns(1_000, 0), 0);
        // 100 days at 3 GHz fits cleanly without u64 intermediate overflow.
        let hundred_days_cycles = 100u64 * 86_400 * 3_000_000_000;
        assert_eq!(
            tsc_delta_to_ns(hundred_days_cycles, 3_000_000_000),
            100u64 * 86_400 * 1_000_000_000
        );
    }
}
