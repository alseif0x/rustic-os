// SPDX-License-Identifier: Apache-2.0
//! Freestanding C11 `<stdlib.h>`, `<string.h>`, `<ctype.h>`, `<locale.h>`, and `<signal.h>`
//! algorithms for RusticOS Ring-3 C11 runtimes (`strtod`, `strtol`/`strtoll`, `qsort`,
//! `bsearch`, `getenv`, string search/copy, character classification).

use core::ptr;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::{
    EACCES, EAGAIN, EBADF, EBUSY, EEXIST, EFAULT, EINVAL, EMFILE, ENOENT, ENOMEM, ENOSPC, ENOSYS,
    EPERM, ETIMEDOUT, c_char, c_int, c_void, set_errno, size_t,
};

/// POSIX `ERANGE` overflow/underflow errno (`34`).
pub const ERANGE: c_int = 34;

/// C11 `struct lconv` subset used by Lua 5.4 (`localeconv()->decimal_point`).
#[repr(C)]
pub struct Lconv {
    pub decimal_point: *const c_char,
    pub thousands_sep: *const c_char,
}

// SAFETY: Static read-only pointers to NUL-terminated string literals.
unsafe impl Sync for Lconv {}

static C_DECIMAL_POINT: [c_char; 2] = [b'.' as c_char, 0];
static C_EMPTY_STR: [c_char; 1] = [0];
static C_LOCALE_NAME: [c_char; 2] = [b'C' as c_char, 0];
static C_LCONV: Lconv = Lconv {
    decimal_point: C_DECIMAL_POINT.as_ptr(),
    thousands_sep: C_EMPTY_STR.as_ptr(),
};

static RAND_STATE: AtomicU64 = AtomicU64::new(1);

fn is_space_byte(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn digit_value(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some(u32::from(b - b'0')),
        b'a'..=b'z' => Some(u32::from(b - b'a') + 10),
        b'A'..=b'Z' => Some(u32::from(b - b'A') + 10),
        _ => None,
    }
}

/// Parses a signed 64-bit integer per C11 `strtoll` / `strtol` semantics.
///
/// # Safety
/// `nptr` must point to a NUL-terminated string; `endptr` must be null or writable.
pub unsafe fn rustic_strtoll(nptr: *const c_char, endptr: *mut *mut c_char, base: c_int) -> i64 {
    if nptr.is_null() {
        return 0;
    }
    if base != 0 && !(2..=36).contains(&base) {
        set_errno(EINVAL);
        return 0;
    }
    let mut p = nptr;
    // SAFETY: Caller guarantees NUL-terminated C string.
    while unsafe { is_space_byte(*p as u8) } {
        // SAFETY: Advancing before NUL.
        p = unsafe { p.add(1) };
    }
    let mut neg = false;
    // SAFETY: Reading current byte before NUL.
    let sign = unsafe { *p as u8 };
    if sign == b'-' {
        neg = true;
        // SAFETY: Advancing past sign.
        p = unsafe { p.add(1) };
    } else if sign == b'+' {
        // SAFETY: Advancing past sign.
        p = unsafe { p.add(1) };
    }

    let mut eff_base = base as u32;
    // SAFETY: Reading prefix bytes before NUL.
    let b0 = unsafe { *p as u8 };
    let b1 = if b0 != 0 {
        // SAFETY: `b0 != 0` so `p + 1` is at or before NUL.
        unsafe { *p.add(1) as u8 }
    } else {
        0
    };
    if (eff_base == 0 || eff_base == 16) && b0 == b'0' && (b1 == b'x' || b1 == b'X') {
        // Only consume `0x` if followed by a hex digit.
        // SAFETY: `b1 != 0` so `p + 2` is readable.
        let b2 = unsafe { *p.add(2) as u8 };
        if digit_value(b2).is_some_and(|d| d < 16) {
            eff_base = 16;
            // SAFETY: Consuming `0x`.
            p = unsafe { p.add(2) };
        } else if eff_base == 0 {
            eff_base = 8;
        }
    } else if eff_base == 0 {
        eff_base = if b0 == b'0' { 8 } else { 10 };
    }

    let mut acc: u64 = 0;
    let mut any = false;
    let mut overflow = false;
    let limit = if neg {
        (i64::MAX as u64) + 1
    } else {
        i64::MAX as u64
    };
    loop {
        // SAFETY: Reading next digit before NUL.
        let ch = unsafe { *p as u8 };
        let Some(d) = digit_value(ch).filter(|&d| d < eff_base) else {
            break;
        };
        any = true;
        match acc
            .checked_mul(u64::from(eff_base))
            .and_then(|v| v.checked_add(u64::from(d)))
        {
            Some(next) if next <= limit => acc = next,
            _ => {
                overflow = true;
                acc = limit;
            }
        }
        // SAFETY: Advancing past consumed digit.
        p = unsafe { p.add(1) };
    }

    if !endptr.is_null() {
        let end = if any { p } else { nptr };
        // SAFETY: Caller guarantees `endptr` is writable.
        unsafe { *endptr = end.cast_mut() };
    }
    if overflow {
        set_errno(ERANGE);
        return if neg { i64::MIN } else { i64::MAX };
    }
    if neg {
        acc.wrapping_neg() as i64
    } else {
        acc as i64
    }
}

/// Parses an unsigned 64-bit integer per C11 `strtoull` / `strtoul` semantics.
///
/// # Safety
/// `nptr` must point to a NUL-terminated string; `endptr` must be null or writable.
pub unsafe fn rustic_strtoull(nptr: *const c_char, endptr: *mut *mut c_char, base: c_int) -> u64 {
    if nptr.is_null() {
        return 0;
    }
    if base != 0 && !(2..=36).contains(&base) {
        set_errno(EINVAL);
        return 0;
    }
    let mut p = nptr;
    // SAFETY: Caller guarantees NUL-terminated C string.
    while unsafe { is_space_byte(*p as u8) } {
        // SAFETY: Advancing before NUL.
        p = unsafe { p.add(1) };
    }
    let mut neg = false;
    // SAFETY: Reading sign byte.
    let sign = unsafe { *p as u8 };
    if sign == b'-' {
        neg = true;
        // SAFETY: Advancing past sign.
        p = unsafe { p.add(1) };
    } else if sign == b'+' {
        // SAFETY: Advancing past sign.
        p = unsafe { p.add(1) };
    }

    let mut eff_base = base as u32;
    // SAFETY: Reading prefix bytes.
    let b0 = unsafe { *p as u8 };
    let b1 = if b0 != 0 {
        // SAFETY: `b0 != 0`.
        unsafe { *p.add(1) as u8 }
    } else {
        0
    };
    if (eff_base == 0 || eff_base == 16) && b0 == b'0' && (b1 == b'x' || b1 == b'X') {
        // SAFETY: `b1 != 0`.
        let b2 = unsafe { *p.add(2) as u8 };
        if digit_value(b2).is_some_and(|d| d < 16) {
            eff_base = 16;
            // SAFETY: Advancing past `0x`.
            p = unsafe { p.add(2) };
        } else if eff_base == 0 {
            eff_base = 8;
        }
    } else if eff_base == 0 {
        eff_base = if b0 == b'0' { 8 } else { 10 };
    }

    let mut acc: u64 = 0;
    let mut any = false;
    let mut overflow = false;
    loop {
        // SAFETY: Reading digit byte.
        let ch = unsafe { *p as u8 };
        let Some(d) = digit_value(ch).filter(|&d| d < eff_base) else {
            break;
        };
        any = true;
        match acc
            .checked_mul(u64::from(eff_base))
            .and_then(|v| v.checked_add(u64::from(d)))
        {
            Some(next) => acc = next,
            None => {
                overflow = true;
                acc = u64::MAX;
            }
        }
        // SAFETY: Advancing past digit.
        p = unsafe { p.add(1) };
    }

    if !endptr.is_null() {
        let end = if any { p } else { nptr };
        // SAFETY: Caller guarantees `endptr` is writable.
        unsafe { *endptr = end.cast_mut() };
    }
    if overflow {
        set_errno(ERANGE);
        return u64::MAX;
    }
    if neg { acc.wrapping_neg() } else { acc }
}

/// Parses a C11 `double` supporting decimal, scientific (`e`/`E`), hex floats (`0x...p...`
/// required by Lua 5.4), `inf`/`infinity`, and `nan`.
///
/// # Safety
/// `nptr` must point to a NUL-terminated string; `endptr` must be null or writable.
pub unsafe fn rustic_strtod(nptr: *const c_char, endptr: *mut *mut c_char) -> f64 {
    if nptr.is_null() {
        return 0.0;
    }
    let mut p = nptr;
    // SAFETY: Caller guarantees NUL-terminated C string.
    while unsafe { is_space_byte(*p as u8) } {
        // SAFETY: Advancing before NUL.
        p = unsafe { p.add(1) };
    }
    let mut neg = false;
    // SAFETY: Reading sign byte.
    let sign = unsafe { *p as u8 };
    if sign == b'-' {
        neg = true;
        // SAFETY: Advancing past sign.
        p = unsafe { p.add(1) };
    } else if sign == b'+' {
        // SAFETY: Advancing past sign.
        p = unsafe { p.add(1) };
    }

    // Check `inf` / `infinity` / `nan`.
    // SAFETY: Helper inspects NUL-terminated bytes safely.
    if let Some(after) = unsafe { match_ci_prefix(p, b"infinity") } {
        if !endptr.is_null() {
            // SAFETY: Caller guarantees `endptr` is writable.
            unsafe { *endptr = after.cast_mut() };
        }
        return if neg {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        };
    }
    // SAFETY: Helper inspects NUL-terminated bytes safely.
    if let Some(after) = unsafe { match_ci_prefix(p, b"inf") } {
        if !endptr.is_null() {
            // SAFETY: Caller guarantees `endptr` is writable.
            unsafe { *endptr = after.cast_mut() };
        }
        return if neg {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        };
    }
    // SAFETY: Helper inspects NUL-terminated bytes safely.
    if let Some(after) = unsafe { match_ci_prefix(p, b"nan") } {
        if !endptr.is_null() {
            // SAFETY: Caller guarantees `endptr` is writable.
            unsafe { *endptr = after.cast_mut() };
        }
        return f64::NAN;
    }

    // Check hexadecimal floating-point literal (`0x...p...`).
    // SAFETY: Reading prefix bytes.
    let b0 = unsafe { *p as u8 };
    let b1 = if b0 != 0 {
        // SAFETY: `b0 != 0`.
        unsafe { *p.add(1) as u8 }
    } else {
        0
    };
    if b0 == b'0' && (b1 == b'x' || b1 == b'X') {
        // SAFETY: Passing valid pointer after `0x`.
        let (val, consumed, end) = unsafe { parse_hex_float(p.add(2)) };
        if consumed {
            if !endptr.is_null() {
                // SAFETY: Caller guarantees `endptr` is writable.
                unsafe { *endptr = end.cast_mut() };
            }
            return if neg { -val } else { val };
        }
    }

    // Decimal floating-point parsing.
    let mut val = 0.0_f64;
    let mut digits = false;
    loop {
        // SAFETY: Reading next character before NUL.
        let ch = unsafe { *p as u8 };
        if ch.is_ascii_digit() {
            digits = true;
            val = val * 10.0 + f64::from(ch - b'0');
            // SAFETY: Advancing past digit.
            p = unsafe { p.add(1) };
        } else {
            break;
        }
    }
    // SAFETY: Checking decimal point.
    if unsafe { *p as u8 } == b'.' {
        // SAFETY: Advancing past `.`.
        p = unsafe { p.add(1) };
        let mut frac_scale = 0.1_f64;
        loop {
            // SAFETY: Reading fraction digit.
            let ch = unsafe { *p as u8 };
            if ch.is_ascii_digit() {
                digits = true;
                val += f64::from(ch - b'0') * frac_scale;
                frac_scale *= 0.1;
                // SAFETY: Advancing past digit.
                p = unsafe { p.add(1) };
            } else {
                break;
            }
        }
    }

    if !digits {
        if !endptr.is_null() {
            // SAFETY: Caller guarantees `endptr` is writable.
            unsafe { *endptr = nptr.cast_mut() };
        }
        return 0.0;
    }

    // Optional exponent (`e`/`E`).
    // SAFETY: Checking exponent marker.
    let e_ch = unsafe { *p as u8 };
    if e_ch == b'e' || e_ch == b'E' {
        // SAFETY: Peeking past `e`.
        let mut ep = unsafe { p.add(1) };
        let mut exp_neg = false;
        // SAFETY: Reading exponent sign.
        let es = unsafe { *ep as u8 };
        if es == b'-' {
            exp_neg = true;
            // SAFETY: Advancing past sign.
            ep = unsafe { ep.add(1) };
        } else if es == b'+' {
            // SAFETY: Advancing past sign.
            ep = unsafe { ep.add(1) };
        }
        let mut exp_digits = false;
        let mut exp_val: i32 = 0;
        loop {
            // SAFETY: Reading exponent digit.
            let d = unsafe { *ep as u8 };
            if d.is_ascii_digit() {
                exp_digits = true;
                exp_val = exp_val
                    .saturating_mul(10)
                    .saturating_add(i32::from(d - b'0'));
                if exp_val > 1024 {
                    exp_val = 1024;
                }
                // SAFETY: Advancing past digit.
                ep = unsafe { ep.add(1) };
            } else {
                break;
            }
        }
        if exp_digits {
            p = ep;
            let signed_exp = if exp_neg { -exp_val } else { exp_val };
            val = scale_pow10(val, signed_exp);
        }
    }

    if !endptr.is_null() {
        // SAFETY: Caller guarantees `endptr` is writable.
        unsafe { *endptr = p.cast_mut() };
    }
    if val.is_infinite() {
        set_errno(ERANGE);
    }
    if neg { -val } else { val }
}

unsafe fn match_ci_prefix(mut p: *const c_char, pat: &[u8]) -> Option<*const c_char> {
    for &want in pat {
        // SAFETY: Reading NUL-terminated string.
        let ch = (unsafe { *p as u8 }).to_ascii_lowercase();
        if ch != want {
            return None;
        }
        // SAFETY: Advancing past matched byte.
        p = unsafe { p.add(1) };
    }
    Some(p)
}

unsafe fn parse_hex_float(mut p: *const c_char) -> (f64, bool, *const c_char) {
    let mut val = 0.0_f64;
    let mut any = false;
    loop {
        // SAFETY: Reading hex digit.
        let ch = unsafe { *p as u8 };
        if let Some(d) = digit_value(ch).filter(|&d| d < 16) {
            any = true;
            val = val * 16.0 + f64::from(d);
            // SAFETY: Advancing past digit.
            p = unsafe { p.add(1) };
        } else {
            break;
        }
    }
    // SAFETY: Checking hex decimal point.
    if unsafe { *p as u8 } == b'.' {
        // SAFETY: Advancing past `.`.
        p = unsafe { p.add(1) };
        let mut scale = 1.0 / 16.0;
        loop {
            // SAFETY: Reading fraction hex digit.
            let ch = unsafe { *p as u8 };
            if let Some(d) = digit_value(ch).filter(|&d| d < 16) {
                any = true;
                val += f64::from(d) * scale;
                scale /= 16.0;
                // SAFETY: Advancing past digit.
                p = unsafe { p.add(1) };
            } else {
                break;
            }
        }
    }
    if !any {
        return (0.0, false, p);
    }
    // SAFETY: Checking binary exponent (`p`/`P`).
    let pch = unsafe { *p as u8 };
    if pch == b'p' || pch == b'P' {
        // SAFETY: Peeking past `p`.
        let mut ep = unsafe { p.add(1) };
        let mut exp_neg = false;
        // SAFETY: Reading exponent sign.
        let es = unsafe { *ep as u8 };
        if es == b'-' {
            exp_neg = true;
            // SAFETY: Advancing past sign.
            ep = unsafe { ep.add(1) };
        } else if es == b'+' {
            // SAFETY: Advancing past sign.
            ep = unsafe { ep.add(1) };
        }
        let mut exp_digits = false;
        let mut exp_val = 0i32;
        loop {
            // SAFETY: Reading decimal exponent digit.
            let d = unsafe { *ep as u8 };
            if d.is_ascii_digit() {
                exp_digits = true;
                exp_val = exp_val
                    .saturating_mul(10)
                    .saturating_add(i32::from(d - b'0'));
                if exp_val > 2048 {
                    exp_val = 2048;
                }
                // SAFETY: Advancing past digit.
                ep = unsafe { ep.add(1) };
            } else {
                break;
            }
        }
        if exp_digits {
            p = ep;
            val = crate::math::ldexp(val, if exp_neg { -exp_val } else { exp_val });
        }
    }
    (val, true, p)
}

fn scale_pow10(mut val: f64, exp: i32) -> f64 {
    if val == 0.0 || exp == 0 {
        return val;
    }
    let neg = exp < 0;
    let mut e = exp.unsigned_abs();
    let mut factor = 10.0_f64;
    while e > 0 {
        if (e & 1) != 0 {
            if neg {
                val /= factor;
            } else {
                val *= factor;
            }
        }
        factor *= factor;
        e >>= 1;
        if val == 0.0 || val.is_infinite() {
            break;
        }
    }
    val
}

/// In-place iterative `O(n log n)` heapsort implementing C11 `qsort` with zero recursion.
///
/// # Safety
/// `base` must point to `nmemb` contiguous elements of `size` bytes; `compar` must be valid.
pub unsafe fn rustic_qsort(
    base: *mut c_void,
    nmemb: size_t,
    size: size_t,
    compar: extern "C" fn(*const c_void, *const c_void) -> c_int,
) {
    if base.is_null() || nmemb <= 1 || size == 0 {
        return;
    }
    let bytes = base.cast::<u8>();
    let swap_elems = |a: usize, b: usize| {
        if a == b {
            return;
        }
        // SAFETY: `a` and `b` are distinct in-bounds indices `< nmemb`.
        unsafe {
            let pa = bytes.add(a * size);
            let pb = bytes.add(b * size);
            for k in 0..size {
                ptr::swap(pa.add(k), pb.add(k));
            }
        }
    };
    let sift_down = |mut root: usize, end: usize| {
        while root * 2 + 1 < end {
            let mut child = root * 2 + 1;
            if child + 1 < end {
                // SAFETY: Both children are in bounds `< end <= nmemb`.
                let cmp = unsafe {
                    compar(
                        bytes.add(child * size).cast(),
                        bytes.add((child + 1) * size).cast(),
                    )
                };
                if cmp < 0 {
                    child += 1;
                }
            }
            // SAFETY: Both `root` and `child` are in bounds.
            let cmp = unsafe {
                compar(
                    bytes.add(root * size).cast(),
                    bytes.add(child * size).cast(),
                )
            };
            if cmp < 0 {
                swap_elems(root, child);
                root = child;
            } else {
                break;
            }
        }
    };

    for start in (0..nmemb / 2).rev() {
        sift_down(start, nmemb);
    }
    for end in (1..nmemb).rev() {
        swap_elems(0, end);
        sift_down(0, end);
    }
}

/// Binary search implementing C11 `bsearch`.
///
/// # Safety
/// `base` must point to `nmemb` sorted elements of `size` bytes; `key` and `compar` must be valid.
pub unsafe fn rustic_bsearch(
    key: *const c_void,
    base: *const c_void,
    nmemb: size_t,
    size: size_t,
    compar: extern "C" fn(*const c_void, *const c_void) -> c_int,
) -> *mut c_void {
    if key.is_null() || base.is_null() || nmemb == 0 || size == 0 {
        return ptr::null_mut();
    }
    let bytes = base.cast::<u8>();
    let mut lo = 0usize;
    let mut hi = nmemb;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        // SAFETY: `mid < nmemb`.
        let elem = unsafe { bytes.add(mid * size) }.cast::<c_void>();
        let cmp = compar(key, elem);
        if cmp < 0 {
            hi = mid;
        } else if cmp > 0 {
            lo = mid + 1;
        } else {
            return elem.cast_mut();
        }
    }
    ptr::null_mut()
}

pub fn rustic_strerror_bytes(errnum: c_int) -> &'static [u8] {
    match errnum {
        0 => b"Success\0",
        EPERM => b"Operation not permitted\0",
        ENOENT => b"No such file or directory\0",
        EBADF => b"Bad file descriptor\0",
        EAGAIN => b"Resource temporarily unavailable\0",
        ENOMEM => b"Cannot allocate memory\0",
        EACCES => b"Permission denied\0",
        EFAULT => b"Bad address\0",
        EBUSY => b"Device or resource busy\0",
        EEXIST => b"File exists\0",
        EINVAL => b"Invalid argument\0",
        EMFILE => b"Too many open files\0",
        ENOSPC => b"No space left on device\0",
        ERANGE => b"Numerical result out of range\0",
        ENOSYS => b"Function not implemented\0",
        ETIMEDOUT => b"Connection timed out\0",
        _ => b"Unknown error\0",
    }
}

pub fn rustic_srand(seed: u32) {
    RAND_STATE.store(u64::from(seed), Ordering::Relaxed);
}

pub fn rustic_rand() -> c_int {
    let prev = RAND_STATE.load(Ordering::Relaxed);
    let next = prev.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
    RAND_STATE.store(next, Ordering::Relaxed);
    ((next >> 33) & 0x7fff_ffff) as c_int
}

pub fn rustic_localeconv() -> *const Lconv {
    &C_LCONV
}

pub fn rustic_c_locale_name() -> *const c_char {
    C_LOCALE_NAME.as_ptr()
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod c_exports {
    use super::*;
    use crate::c_long;
    use crate::string::{rustic_memcpy, rustic_strlen, rustic_strncmp};

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strtol(
        nptr: *const c_char,
        endptr: *mut *mut c_char,
        base: c_int,
    ) -> c_long {
        // SAFETY: Caller upholds C11 `strtol` invariants.
        unsafe { rustic_strtoll(nptr, endptr, base) }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strtoll(
        nptr: *const c_char,
        endptr: *mut *mut c_char,
        base: c_int,
    ) -> i64 {
        // SAFETY: Caller upholds C11 `strtoll` invariants.
        unsafe { rustic_strtoll(nptr, endptr, base) }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strtoul(
        nptr: *const c_char,
        endptr: *mut *mut c_char,
        base: c_int,
    ) -> u64 {
        // SAFETY: Caller upholds C11 `strtoul` invariants.
        unsafe { rustic_strtoull(nptr, endptr, base) }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strtoull(
        nptr: *const c_char,
        endptr: *mut *mut c_char,
        base: c_int,
    ) -> u64 {
        // SAFETY: Caller upholds C11 `strtoull` invariants.
        unsafe { rustic_strtoull(nptr, endptr, base) }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn __rustic_fp_strtod(
        nptr: *const c_char,
        endptr: *mut *mut c_char,
    ) -> u64 {
        // SAFETY: Caller upholds C11 `strtod` invariants.
        unsafe { rustic_strtod(nptr, endptr).to_bits() }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn __rustic_fp_strtof(
        nptr: *const c_char,
        endptr: *mut *mut c_char,
    ) -> u32 {
        // SAFETY: Caller upholds C11 `strtof` invariants.
        unsafe { (rustic_strtod(nptr, endptr) as f32).to_bits() }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn atoi(nptr: *const c_char) -> c_int {
        // SAFETY: Caller guarantees NUL-terminated string.
        unsafe { rustic_strtoll(nptr, ptr::null_mut(), 10) as c_int }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn atol(nptr: *const c_char) -> c_long {
        // SAFETY: Caller guarantees NUL-terminated string.
        unsafe { rustic_strtoll(nptr, ptr::null_mut(), 10) }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn atoll(nptr: *const c_char) -> i64 {
        // SAFETY: Caller guarantees NUL-terminated string.
        unsafe { rustic_strtoll(nptr, ptr::null_mut(), 10) }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn qsort(
        base: *mut c_void,
        nmemb: size_t,
        size: size_t,
        compar: extern "C" fn(*const c_void, *const c_void) -> c_int,
    ) {
        // SAFETY: Caller upholds C11 `qsort` invariants.
        unsafe { rustic_qsort(base, nmemb, size, compar) };
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn bsearch(
        key: *const c_void,
        base: *const c_void,
        nmemb: size_t,
        size: size_t,
        compar: extern "C" fn(*const c_void, *const c_void) -> c_int,
    ) -> *mut c_void {
        // SAFETY: Caller upholds C11 `bsearch` invariants.
        unsafe { rustic_bsearch(key, base, nmemb, size, compar) }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn abs(x: c_int) -> c_int {
        x.wrapping_abs()
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn labs(x: c_long) -> c_long {
        x.wrapping_abs()
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn llabs(x: i64) -> i64 {
        x.wrapping_abs()
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn rand() -> c_int {
        rustic_rand()
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn srand(seed: u32) {
        rustic_srand(seed);
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn strerror(errnum: c_int) -> *const c_char {
        rustic_strerror_bytes(errnum).as_ptr().cast()
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn localeconv() -> *const Lconv {
        rustic_localeconv()
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn setlocale(_category: c_int, _locale: *const c_char) -> *const c_char {
        rustic_c_locale_name()
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn signal(_sig: c_int, handler: *const c_void) -> *const c_void {
        handler
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn atexit(_func: extern "C" fn()) -> c_int {
        0
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn system(_cmd: *const c_char) -> c_int {
        // Fail closed: no ambient subshell spawning from C11 sandboxed binaries.
        if _cmd.is_null() { 0 } else { -1 }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn exit(code: c_int) -> ! {
        crate::ui::flush_all_guest_posix();
        rustic_sdk::process::exit(code as u64)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn _exit(code: c_int) -> ! {
        rustic_sdk::process::exit(code as u64)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn abort() -> ! {
        crate::ui::flush_all_guest_posix();
        rustic_sdk::process::exit(134)
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strchr(s: *const c_char, c: c_int) -> *mut c_char {
        if s.is_null() {
            return ptr::null_mut();
        }
        let target = c as u8;
        let mut p = s;
        loop {
            // SAFETY: Caller guarantees NUL-terminated string.
            let b = unsafe { *p as u8 };
            if b == target {
                return p.cast_mut();
            }
            if b == 0 {
                return ptr::null_mut();
            }
            // SAFETY: Advancing before NUL.
            p = unsafe { p.add(1) };
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strrchr(s: *const c_char, c: c_int) -> *mut c_char {
        if s.is_null() {
            return ptr::null_mut();
        }
        let target = c as u8;
        let mut p = s;
        let mut last = ptr::null_mut();
        loop {
            // SAFETY: Caller guarantees NUL-terminated string.
            let b = unsafe { *p as u8 };
            if b == target {
                last = p.cast_mut();
            }
            if b == 0 {
                return last;
            }
            // SAFETY: Advancing before NUL.
            p = unsafe { p.add(1) };
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strstr(haystack: *const c_char, needle: *const c_char) -> *mut c_char {
        if haystack.is_null() || needle.is_null() {
            return ptr::null_mut();
        }
        // SAFETY: Caller guarantees NUL-terminated strings.
        let nlen = unsafe { rustic_strlen(needle) };
        if nlen == 0 {
            return haystack.cast_mut();
        }
        let mut p = haystack;
        // SAFETY: Checking NUL-terminated `haystack`.
        while unsafe { *p } != 0 {
            // SAFETY: Bounded compare of `nlen` bytes.
            if unsafe { rustic_strncmp(p, needle, nlen) } == 0 {
                return p.cast_mut();
            }
            // SAFETY: Advancing before NUL.
            p = unsafe { p.add(1) };
        }
        ptr::null_mut()
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strpbrk(s: *const c_char, accept: *const c_char) -> *mut c_char {
        if s.is_null() || accept.is_null() {
            return ptr::null_mut();
        }
        let mut p = s;
        // SAFETY: Iterating NUL-terminated `s`.
        while unsafe { *p } != 0 {
            // SAFETY: Checking membership in NUL-terminated `accept`.
            if !unsafe { strchr(accept, c_int::from(*p as u8)) }.is_null() {
                return p.cast_mut();
            }
            // SAFETY: Advancing before NUL.
            p = unsafe { p.add(1) };
        }
        ptr::null_mut()
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strspn(s: *const c_char, accept: *const c_char) -> size_t {
        if s.is_null() || accept.is_null() {
            return 0;
        }
        let mut n = 0usize;
        // SAFETY: Iterating NUL-terminated `s`.
        while unsafe { *s.add(n) } != 0 {
            // SAFETY: Checking membership in `accept`.
            if unsafe { strchr(accept, c_int::from(*s.add(n) as u8)) }.is_null() {
                break;
            }
            n += 1;
        }
        n
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strcspn(s: *const c_char, reject: *const c_char) -> size_t {
        if s.is_null() || reject.is_null() {
            return 0;
        }
        let mut n = 0usize;
        // SAFETY: Iterating NUL-terminated `s`.
        while unsafe { *s.add(n) } != 0 {
            // SAFETY: Checking membership in `reject`.
            if !unsafe { strchr(reject, c_int::from(*s.add(n) as u8)) }.is_null() {
                break;
            }
            n += 1;
        }
        n
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strcpy(dst: *mut c_char, src: *const c_char) -> *mut c_char {
        // SAFETY: Caller guarantees valid `src` and sufficient `dst`.
        let len = unsafe { rustic_strlen(src) };
        // SAFETY: Copying including NUL terminator.
        unsafe { rustic_memcpy(dst.cast(), src.cast(), len + 1) };
        dst
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strncpy(
        dst: *mut c_char,
        src: *const c_char,
        n: size_t,
    ) -> *mut c_char {
        let mut i = 0usize;
        while i < n {
            // SAFETY: Reading `src` up to NUL or `n`.
            let b = unsafe { *src.add(i) };
            // SAFETY: Writing within `dst[..n]`.
            unsafe { *dst.add(i) = b };
            i += 1;
            if b == 0 {
                break;
            }
        }
        while i < n {
            // SAFETY: Zero-padding remaining bytes within `dst[..n]`.
            unsafe { *dst.add(i) = 0 };
            i += 1;
        }
        dst
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strcat(dst: *mut c_char, src: *const c_char) -> *mut c_char {
        // SAFETY: Caller guarantees NUL-terminated `dst` and `src`.
        let dlen = unsafe { rustic_strlen(dst) };
        // SAFETY: Appending `src` at end of `dst`.
        unsafe { strcpy(dst.add(dlen), src) };
        dst
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strncat(
        dst: *mut c_char,
        src: *const c_char,
        n: size_t,
    ) -> *mut c_char {
        // SAFETY: Caller guarantees valid NUL-terminated `dst` with capacity.
        let dlen = unsafe { rustic_strlen(dst) };
        let mut i = 0usize;
        while i < n {
            // SAFETY: Reading `src`.
            let b = unsafe { *src.add(i) };
            if b == 0 {
                break;
            }
            // SAFETY: Writing appended byte.
            unsafe { *dst.add(dlen + i) = b };
            i += 1;
        }
        // SAFETY: Writing NUL terminator.
        unsafe { *dst.add(dlen + i) = 0 };
        dst
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strdup(s: *const c_char) -> *mut c_char {
        if s.is_null() {
            return ptr::null_mut();
        }
        // SAFETY: Caller guarantees NUL-terminated `s`.
        let len = unsafe { rustic_strlen(s) };
        let mem = crate::alloc_shim::rustic_malloc(len + 1).cast::<c_char>();
        if !mem.is_null() {
            // SAFETY: Newly allocated `len + 1` bytes.
            unsafe { rustic_memcpy(mem.cast(), s.cast(), len + 1) };
        }
        mem
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn memchr(s: *const c_void, c: c_int, n: size_t) -> *mut c_void {
        if s.is_null() {
            return ptr::null_mut();
        }
        let target = c as u8;
        let bytes = s.cast::<u8>();
        for i in 0..n {
            // SAFETY: Caller guarantees `s[..n]` is readable.
            if unsafe { *bytes.add(i) } == target {
                // SAFETY: `i < n`.
                return unsafe { bytes.add(i) }.cast_mut().cast();
            }
        }
        ptr::null_mut()
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strcoll(a: *const c_char, b: *const c_char) -> c_int {
        // SAFETY: C locale collation == bytewise `strcmp`.
        unsafe { crate::string::rustic_strcmp(a, b) }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strcasecmp(a: *const c_char, b: *const c_char) -> c_int {
        let mut i = 0usize;
        loop {
            // SAFETY: Caller guarantees NUL-terminated strings.
            let ca = (unsafe { *a.add(i) as u8 }).to_ascii_lowercase();
            // SAFETY: Caller guarantees NUL-terminated strings.
            let cb = (unsafe { *b.add(i) as u8 }).to_ascii_lowercase();
            if ca != cb || ca == 0 {
                return c_int::from(ca) - c_int::from(cb);
            }
            i += 1;
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn strncasecmp(a: *const c_char, b: *const c_char, n: size_t) -> c_int {
        for i in 0..n {
            // SAFETY: Caller guarantees readable up to `n` or NUL.
            let ca = (unsafe { *a.add(i) as u8 }).to_ascii_lowercase();
            // SAFETY: Caller guarantees readable up to `n` or NUL.
            let cb = (unsafe { *b.add(i) as u8 }).to_ascii_lowercase();
            if ca != cb || ca == 0 {
                return c_int::from(ca) - c_int::from(cb);
            }
        }
        0
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn isalpha(c: c_int) -> c_int {
        c_int::from((0..=255).contains(&c) && (c as u8).is_ascii_alphabetic())
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn isdigit(c: c_int) -> c_int {
        c_int::from((0..=255).contains(&c) && (c as u8).is_ascii_digit())
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn isalnum(c: c_int) -> c_int {
        c_int::from((0..=255).contains(&c) && (c as u8).is_ascii_alphanumeric())
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn isspace(c: c_int) -> c_int {
        c_int::from((0..=255).contains(&c) && is_space_byte(c as u8))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn isxdigit(c: c_int) -> c_int {
        c_int::from((0..=255).contains(&c) && (c as u8).is_ascii_hexdigit())
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn isupper(c: c_int) -> c_int {
        c_int::from((0..=255).contains(&c) && (c as u8).is_ascii_uppercase())
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn islower(c: c_int) -> c_int {
        c_int::from((0..=255).contains(&c) && (c as u8).is_ascii_lowercase())
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn isprint(c: c_int) -> c_int {
        c_int::from((0x20..=0x7e).contains(&c))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn isgraph(c: c_int) -> c_int {
        c_int::from((0x21..=0x7e).contains(&c))
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn ispunct(c: c_int) -> c_int {
        c_int::from((0..=255).contains(&c) && (c as u8).is_ascii_punctuation())
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn iscntrl(c: c_int) -> c_int {
        c_int::from((0..=255).contains(&c) && (c as u8).is_ascii_control())
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn tolower(c: c_int) -> c_int {
        if (0..=255).contains(&c) {
            c_int::from((c as u8).to_ascii_lowercase())
        } else {
            c
        }
    }
    #[unsafe(no_mangle)]
    pub extern "C" fn toupper(c: c_int) -> c_int {
        if (0..=255).contains(&c) {
            c_int::from((c as u8).to_ascii_uppercase())
        } else {
            c
        }
    }
}
