// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` POSIX calendar & wall-clock routines (`time`, `clock`, `difftime`,
//! `gmtime`, `gmtime_r`, `localtime`, `localtime_r`, `mktime`, `strftime`, `gettimeofday`).

use alloc::format;

use crate::{c_char, c_int, c_long, size_t};

/// C11/POSIX `struct tm` layout matching `<time.h>` (including BSD/GNU `tm_gmtoff`/`tm_zone`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tm {
    pub tm_sec: c_int,
    pub tm_min: c_int,
    pub tm_hour: c_int,
    pub tm_mday: c_int,
    pub tm_mon: c_int,
    pub tm_year: c_int,
    pub tm_wday: c_int,
    pub tm_yday: c_int,
    pub tm_isdst: c_int,
    pub tm_gmtoff: c_long,
    pub tm_zone: *const c_char,
}

impl Default for Tm {
    fn default() -> Self {
        Self {
            tm_sec: 0,
            tm_min: 0,
            tm_hour: 0,
            tm_mday: 0,
            tm_mon: 0,
            tm_year: 0,
            tm_wday: 0,
            tm_yday: 0,
            tm_isdst: 0,
            tm_gmtoff: 0,
            tm_zone: core::ptr::null(),
        }
    }
}

static UTC_ZONE: [c_char; 4] = [b'U' as c_char, b'T' as c_char, b'C' as c_char, 0];

/// POSIX `struct timeval` layout matching `<sys/time.h>`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timeval {
    pub tv_sec: c_long,
    pub tv_usec: c_long,
}

/// Converts Unix timestamp (seconds since 1970-01-01T00:00:00Z) to UTC [`Tm`].
pub fn unix_to_tm(secs: i64) -> Tm {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = (rem / 3600) as c_int;
    let min = ((rem % 3600) / 60) as c_int;
    let sec = (rem % 60) as c_int;
    let wday = ((days + 4).rem_euclid(7)) as c_int; // 1970-01-01 was Thursday (4)

    // Howard Hinnant civil-from-days algorithm (exact proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as c_int;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as c_int;
    if m <= 2 {
        y += 1;
    }

    let jan1_days = civil_to_days(y, 1, 1);
    let yday = (days - jan1_days) as c_int;

    Tm {
        tm_sec: sec,
        tm_min: min,
        tm_hour: hour,
        tm_mday: d,
        tm_mon: m - 1,
        tm_year: (y - 1900) as c_int,
        tm_wday: wday,
        tm_yday: yday,
        tm_isdst: 0,
        tm_gmtoff: 0,
        tm_zone: UTC_ZONE.as_ptr(),
    }
}

/// Converts a broken-down UTC [`Tm`] into a Unix timestamp (seconds) and normalizes fields.
pub fn tm_to_unix(tm: &mut Tm) -> i64 {
    let mut year = i64::from(tm.tm_year) + 1900;
    let mut mon = i64::from(tm.tm_mon);
    year += mon.div_euclid(12);
    mon = mon.rem_euclid(12) + 1;
    let days = civil_to_days(year, mon, 1) + i64::from(tm.tm_mday) - 1;
    let total = days * 86_400
        + i64::from(tm.tm_hour) * 3600
        + i64::from(tm.tm_min) * 60
        + i64::from(tm.tm_sec);
    *tm = unix_to_tm(total);
    total
}

fn civil_to_days(mut y: i64, m: i64, d: i64) -> i64 {
    if m <= 2 {
        y -= 1;
    }
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Formats `tm` according to C11 `strftime` directives into `out`.
pub fn format_strftime(fmt: &str, tm: &Tm) -> alloc::string::String {
    const WDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mut out = alloc::string::String::new();
    let bytes = fmt.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'%' {
            out.push(bytes[i] as char);
            i += 1;
            continue;
        }
        i += 1;
        if i >= bytes.len() {
            break;
        }
        let year = tm.tm_year + 1900;
        let mon = (tm.tm_mon + 1).clamp(1, 12);
        let mday = tm.tm_mday.clamp(1, 31);
        let wday = (tm.tm_wday as usize).min(6);
        match bytes[i] {
            b'%' => out.push('%'),
            b'Y' => out.push_str(&format!("{year:04}")),
            b'y' => out.push_str(&format!("{:02}", year.rem_euclid(100))),
            b'm' => out.push_str(&format!("{mon:02}")),
            b'd' => out.push_str(&format!("{mday:02}")),
            b'e' => out.push_str(&format!("{mday:2}")),
            b'H' => out.push_str(&format!("{:02}", tm.tm_hour.clamp(0, 23))),
            b'I' => {
                let h = tm.tm_hour.rem_euclid(12);
                out.push_str(&format!("{:02}", if h == 0 { 12 } else { h }));
            }
            b'M' => out.push_str(&format!("{:02}", tm.tm_min.clamp(0, 59))),
            b'S' => out.push_str(&format!("{:02}", tm.tm_sec.clamp(0, 60))),
            b'F' => out.push_str(&format!("{year:04}-{mon:02}-{mday:02}")),
            b'T' | b'X' => out.push_str(&format!(
                "{:02}:{:02}:{:02}",
                tm.tm_hour.clamp(0, 23),
                tm.tm_min.clamp(0, 59),
                tm.tm_sec.clamp(0, 60)
            )),
            b'x' => out.push_str(&format!("{mon:02}/{mday:02}/{:02}", year.rem_euclid(100))),
            b'c' => out.push_str(&format!(
                "{} {} {:2} {:02}:{:02}:{:02} {year:04}",
                WDAYS[wday],
                MONTHS[(mon - 1) as usize],
                mday,
                tm.tm_hour.clamp(0, 23),
                tm.tm_min.clamp(0, 59),
                tm.tm_sec.clamp(0, 60)
            )),
            b'a' | b'A' => out.push_str(WDAYS[wday]),
            b'b' | b'B' | b'h' => out.push_str(MONTHS[(mon - 1) as usize]),
            b'j' => out.push_str(&format!("{:03}", tm.tm_yday + 1)),
            b'w' => out.push_str(&format!("{wday}")),
            b'u' => out.push_str(&format!("{}", if wday == 0 { 7 } else { wday })),
            b'p' => out.push_str(if tm.tm_hour < 12 { "AM" } else { "PM" }),
            b'Z' => out.push_str("UTC"),
            b'n' => out.push('\n'),
            b't' => out.push('\t'),
            other => {
                out.push('%');
                out.push(other as char);
            }
        }
        i += 1;
    }
    out
}

/// C-compatible `strftime` writer into `dst[..max]`.
///
/// # Safety
/// `dst` must be writable for `max` bytes, `fmt` must be NUL-terminated, `tm` valid.
pub unsafe fn rustic_strftime(
    dst: *mut c_char,
    max: size_t,
    fmt: *const c_char,
    tm: *const Tm,
) -> size_t {
    if dst.is_null() || max == 0 || fmt.is_null() || tm.is_null() {
        return 0;
    }
    // SAFETY: Caller guarantees `fmt` is NUL-terminated.
    let fmt_len = unsafe { crate::string::rustic_strnlen(fmt, 256) };
    // SAFETY: `fmt` is readable for `fmt_len` bytes.
    let fmt_bytes = unsafe { core::slice::from_raw_parts(fmt.cast::<u8>(), fmt_len) };
    let Ok(fmt_str) = core::str::from_utf8(fmt_bytes) else {
        return 0;
    };
    // SAFETY: Caller guarantees `tm` points to a valid `Tm`.
    let formatted = format_strftime(fmt_str, unsafe { &*tm });
    let bytes = formatted.as_bytes();
    if bytes.len() + 1 > max {
        return 0;
    }
    // SAFETY: Caller guarantees `dst` is writable for `max` bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst.cast::<u8>(), bytes.len());
        *dst.add(bytes.len()) = 0;
    }
    bytes.len()
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod c_exports {
    use core::cell::UnsafeCell;

    use super::*;
    use crate::time_rand::{CLOCK_MONOTONIC, CLOCK_REALTIME, rustic_clock_gettime, timespec};

    struct StaticTm(UnsafeCell<Tm>);
    // SAFETY: Single-threaded Ring-3 C runtime static buffer matching standard `gmtime` contract.
    unsafe impl Sync for StaticTm {}
    static STATIC_TM: StaticTm = StaticTm(UnsafeCell::new(Tm {
        tm_sec: 0,
        tm_min: 0,
        tm_hour: 0,
        tm_mday: 1,
        tm_mon: 0,
        tm_year: 70,
        tm_wday: 4,
        tm_yday: 0,
        tm_isdst: 0,
        tm_gmtoff: 0,
        tm_zone: UTC_ZONE.as_ptr(),
    }));

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn time(tloc: *mut c_long) -> c_long {
        let mut ts = timespec::default();
        // SAFETY: `ts` is valid writable stack storage.
        let _ = unsafe { rustic_clock_gettime(CLOCK_REALTIME, &mut ts) };
        if !tloc.is_null() {
            // SAFETY: Caller guarantees `tloc` is writable when non-null.
            unsafe { *tloc = ts.tv_sec };
        }
        ts.tv_sec
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn clock() -> c_long {
        let mut ts = timespec::default();
        // SAFETY: `ts` is valid writable stack storage.
        let _ = unsafe { rustic_clock_gettime(CLOCK_MONOTONIC, &mut ts) };
        // CLOCKS_PER_SEC = 1_000_000 (POSIX standard microseconds).
        ts.tv_sec.saturating_mul(1_000_000) + ts.tv_nsec / 1_000
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn gmtime_r(timep: *const c_long, result: *mut Tm) -> *mut Tm {
        if timep.is_null() || result.is_null() {
            return core::ptr::null_mut();
        }
        // SAFETY: Caller guarantees both pointers are valid.
        let secs = unsafe { *timep };
        let tm = unix_to_tm(secs);
        // SAFETY: Caller guarantees `result` is writable.
        unsafe { result.write(tm) };
        result
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn localtime_r(timep: *const c_long, result: *mut Tm) -> *mut Tm {
        // SAFETY: Delegates directly to UTC `gmtime_r`.
        unsafe { gmtime_r(timep, result) }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn gmtime(timep: *const c_long) -> *mut Tm {
        // SAFETY: Writes into static `Tm` buffer matching C11 `gmtime` semantics.
        unsafe { gmtime_r(timep, STATIC_TM.0.get()) }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn localtime(timep: *const c_long) -> *mut Tm {
        // SAFETY: Delegates to `gmtime`.
        unsafe { gmtime(timep) }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mktime(tm: *mut Tm) -> c_long {
        if tm.is_null() {
            return -1;
        }
        // SAFETY: Caller guarantees `tm` is valid writable `Tm`.
        tm_to_unix(unsafe { &mut *tm })
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strftime(
        s: *mut c_char,
        max: size_t,
        fmt: *const c_char,
        tm: *const Tm,
    ) -> size_t {
        // SAFETY: Caller upholds C11 `strftime` pointer invariants.
        unsafe { rustic_strftime(s, max, fmt, tm) }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn gettimeofday(tv: *mut Timeval, _tz: *mut crate::c_void) -> c_int {
        if tv.is_null() {
            return 0;
        }
        let mut ts = timespec::default();
        // SAFETY: `ts` is stack storage.
        let _ = unsafe { rustic_clock_gettime(CLOCK_REALTIME, &mut ts) };
        // SAFETY: Caller guarantees `tv` is writable.
        unsafe {
            tv.write(Timeval {
                tv_sec: ts.tv_sec,
                tv_usec: ts.tv_nsec / 1_000,
            });
        }
        0
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn usleep(usec: u32) -> c_int {
        let ticks = u64::from((usec / 10_000).max(1));
        crate::ui::guest_sleep_ticks(ticks);
        0
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn sleep(secs: u32) -> u32 {
        if secs > 0 {
            crate::ui::guest_sleep_ticks(u64::from(secs).saturating_mul(100));
        }
        0
    }
}
