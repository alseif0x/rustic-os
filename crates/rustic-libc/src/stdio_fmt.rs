// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` floating-point formatter (`%f`, `%e`, `%g`, `%a`), environment
//! variable table, and Ring-3 C11 `stdio`/`unistd`/`sys/stat` ABI exports.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::math::{fabs, floor, frexp_split, log10};
use crate::{c_char, c_int, size_t};

/// Formatter flag bits shared with `crates/rustic-libc/c_src/variadic.c`.
pub const FMT_ALT: u32 = 1 << 0; // '#'
pub const FMT_PLUS: u32 = 1 << 1; // '+'
pub const FMT_SPACE: u32 = 1 << 2; // ' '

/// Formats IEEE-754 `double` `val` according to C11 `printf` specifiers
/// (`f`, `F`, `e`, `E`, `g`, `G`, `a`, `A`) into a Rust `String`.
pub fn format_double(val: f64, spec: u8, prec_in: c_int, flags: u32) -> String {
    let upper = matches!(spec, b'F' | b'E' | b'G' | b'A');
    let neg = val.is_sign_negative();
    let sign_prefix = if neg && !val.is_nan() {
        "-"
    } else if !val.is_nan() && (flags & FMT_PLUS) != 0 {
        "+"
    } else if !val.is_nan() && (flags & FMT_SPACE) != 0 {
        " "
    } else {
        ""
    };

    if val.is_nan() {
        return String::from(if upper { "NAN" } else { "nan" });
    }
    if val.is_infinite() {
        return format!("{sign_prefix}{}", if upper { "INF" } else { "inf" });
    }

    let abs_val = fabs(val);
    let alt = (flags & FMT_ALT) != 0;

    match spec {
        b'a' | b'A' => format_hex_float(sign_prefix, abs_val, prec_in, upper, alt),
        b'e' | b'E' => {
            let prec = if prec_in < 0 {
                6
            } else {
                prec_in.min(17) as usize
            };
            format_scientific(sign_prefix, abs_val, prec, upper, alt, false)
        }
        b'f' | b'F' => {
            let prec = if prec_in < 0 {
                6
            } else {
                prec_in.min(18) as usize
            };
            format_fixed(sign_prefix, abs_val, prec, alt, false)
        }
        _ => {
            // `%g` / `%G`: shortest representation with `prec` significant digits (default 6).
            let sig = if prec_in < 0 {
                6usize
            } else if prec_in == 0 {
                1usize
            } else {
                prec_in.min(17) as usize
            };
            let exp10 = if abs_val == 0.0 {
                0
            } else {
                floor(log10(abs_val)) as i32
            };
            if exp10 < -4 || exp10 >= sig as i32 {
                format_scientific(
                    sign_prefix,
                    abs_val,
                    sig.saturating_sub(1),
                    upper,
                    alt,
                    !alt,
                )
            } else {
                let frac_digits = (sig as i32 - 1 - exp10).max(0) as usize;
                format_fixed(sign_prefix, abs_val, frac_digits, alt, !alt)
            }
        }
    }
}

fn format_fixed(
    sign: &str,
    abs_val: f64,
    prec: usize,
    alt: bool,
    trim_trailing_zeros: bool,
) -> String {
    if abs_val > 1e18 {
        return format_scientific(sign, abs_val, prec.min(15), false, alt, trim_trailing_zeros);
    }
    let scale = pow10_f64(prec);
    let rounded = crate::math::round(abs_val * scale) / scale;
    let int_part = crate::math::trunc(rounded) as u64;
    let frac_val = (rounded - (int_part as f64)).max(0.0);

    let mut out = format!("{sign}{int_part}");
    if prec > 0 {
        let mut frac_scaled = crate::math::round(frac_val * scale) as u64;
        let max_frac = pow10_u64(prec);
        if frac_scaled >= max_frac {
            // Carry into integer part.
            out = format!("{sign}{}", int_part.saturating_add(1));
            frac_scaled = 0;
        }
        let mut frac_str = format!("{frac_scaled:0prec$}");
        if trim_trailing_zeros {
            while frac_str.ends_with('0') {
                frac_str.pop();
            }
        }
        if !frac_str.is_empty() {
            out.push('.');
            out.push_str(&frac_str);
        } else if alt {
            out.push('.');
        }
    } else if alt {
        out.push('.');
    }
    out
}

fn format_scientific(
    sign: &str,
    abs_val: f64,
    prec: usize,
    upper: bool,
    alt: bool,
    trim_trailing_zeros: bool,
) -> String {
    let (mut mant, mut exp10) = if abs_val == 0.0 {
        (0.0, 0i32)
    } else {
        let mut e = floor(log10(abs_val)) as i32;
        let mut m = abs_val / pow10_signed(e);
        while m >= 10.0 {
            m /= 10.0;
            e += 1;
        }
        while m > 0.0 && m < 1.0 {
            m *= 10.0;
            e -= 1;
        }
        (m, e)
    };

    let scale = pow10_f64(prec);
    let mut scaled = crate::math::round(mant * scale) as u64;
    let limit = 10u64.saturating_mul(pow10_u64(prec));
    if scaled >= limit && limit > 0 {
        scaled /= 10;
        exp10 += 1;
        mant = (scaled as f64) / scale;
        let _ = mant;
    }

    let unit = scaled / pow10_u64(prec);
    let frac = scaled % pow10_u64(prec);
    let mut out = format!("{sign}{unit}");
    if prec > 0 {
        let mut frac_str = format!("{frac:0prec$}");
        if trim_trailing_zeros {
            while frac_str.ends_with('0') {
                frac_str.pop();
            }
        }
        if !frac_str.is_empty() {
            out.push('.');
            out.push_str(&frac_str);
        } else if alt {
            out.push('.');
        }
    } else if alt {
        out.push('.');
    }
    let ech = if upper { 'E' } else { 'e' };
    if exp10 < 0 {
        out.push_str(&format!("{ech}-{:02}", exp10.unsigned_abs()));
    } else {
        out.push_str(&format!("{ech}+{:02}", exp10));
    }
    out
}

fn format_hex_float(sign: &str, abs_val: f64, prec_in: c_int, upper: bool, alt: bool) -> String {
    let prefix = if upper { "0X" } else { "0x" };
    let pch = if upper { 'P' } else { 'p' };
    if abs_val == 0.0 {
        if prec_in > 0 {
            let zeros = "0".repeat(prec_in.min(13) as usize);
            return format!("{sign}{prefix}0.{zeros}{pch}+0");
        }
        return if alt {
            format!("{sign}{prefix}0.{pch}+0")
        } else {
            format!("{sign}{prefix}0{pch}+0")
        };
    }
    let (m, e) = frexp_split(abs_val);
    // Normalize to `1.xxxx * 2^(e - 1)`.
    let exp2 = e - 1;
    let norm = m * 2.0; // in [1.0, 2.0)
    let frac_bits = (norm.to_bits()) & ((1u64 << 52) - 1);
    let hex_digits = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut frac = String::new();
    for shift in (0..13).rev() {
        let nib = ((frac_bits >> (shift * 4)) & 0xf) as usize;
        frac.push(hex_digits[nib] as char);
    }
    if prec_in >= 0 {
        let p = prec_in.min(13) as usize;
        frac.truncate(p);
    } else {
        while frac.ends_with('0') {
            frac.pop();
        }
    }
    let mut out = format!("{sign}{prefix}1");
    if !frac.is_empty() {
        out.push('.');
        out.push_str(&frac);
    } else if alt {
        out.push('.');
    }
    if exp2 < 0 {
        out.push_str(&format!("{pch}{exp2}"));
    } else {
        out.push_str(&format!("{pch}+{exp2}"));
    }
    out
}

fn pow10_f64(n: usize) -> f64 {
    let mut r = 1.0_f64;
    for _ in 0..n {
        r *= 10.0;
    }
    r
}

fn pow10_u64(n: usize) -> u64 {
    let mut r = 1u64;
    for _ in 0..n.min(18) {
        r = r.saturating_mul(10);
    }
    r
}

fn pow10_signed(exp: i32) -> f64 {
    let mut r = 1.0_f64;
    let mut factor = 10.0_f64;
    let mut e = exp.unsigned_abs();
    while e > 0 {
        if (e & 1) != 0 {
            if exp < 0 {
                r /= factor;
            } else {
                r *= factor;
            }
        }
        factor *= factor;
        e >>= 1;
    }
    r
}

/// Parses an argument line (respecting `"..."` and `'...'` quotes) into tokens.
pub fn parse_cmdline_tokens(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut escape = false;
    for ch in raw.chars() {
        if escape {
            cur.push(ch);
            in_token = true;
            escape = false;
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escape = true;
            in_token = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            in_token = true;
            continue;
        }
        if ch.is_ascii_whitespace() {
            if in_token {
                out.push(core::mem::take(&mut cur));
                in_token = false;
            }
        } else {
            cur.push(ch);
            in_token = true;
        }
    }
    if in_token {
        out.push(cur);
    }
    out
}

/// Formats `val` into caller-supplied C buffer `out[..cap]` and returns total needed length.
///
/// # Safety
/// `out` must be null or writable for `cap` bytes.
pub unsafe fn rustic_format_double_c(
    val: f64,
    spec: u8,
    prec: c_int,
    flags: u32,
    out: *mut c_char,
    cap: size_t,
) -> c_int {
    let formatted = format_double(val, spec, prec, flags);
    let bytes = formatted.as_bytes();
    if !out.is_null() && cap > 0 {
        let copy_len = bytes.len().min(cap - 1);
        // SAFETY: Caller guarantees `out` is writable for `cap` bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), out.cast::<u8>(), copy_len);
            *out.add(copy_len) = 0;
        }
    }
    bytes.len() as c_int
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod c_exports {
    use core::ptr;

    use super::*;
    use crate::posix::RusticStat;
    use crate::string::{rustic_strlen, rustic_strnlen};
    use crate::{EACCES, EBADF, EFAULT, EINVAL, c_long, c_void, off_t, set_errno, ssize_t, ui};

    static ENV_PWD: [c_char; 6] = [
        b'/' as c_char,
        b'w' as c_char,
        b'o' as c_char,
        b'r' as c_char,
        b'k' as c_char,
        0,
    ];
    static ENV_HOME: [c_char; 11] = [
        b'/' as c_char,
        b'h' as c_char,
        b'o' as c_char,
        b'm' as c_char,
        b'e' as c_char,
        b'/' as c_char,
        b'u' as c_char,
        b's' as c_char,
        b'e' as c_char,
        b'r' as c_char,
        0,
    ];
    static ENV_TMP: [c_char; 5] = [
        b'/' as c_char,
        b't' as c_char,
        b'm' as c_char,
        b'p' as c_char,
        0,
    ];
    static ENV_PATH: [c_char; 11] = [
        b'/' as c_char,
        b'b' as c_char,
        b'i' as c_char,
        b'n' as c_char,
        b':' as c_char,
        b'/' as c_char,
        b'a' as c_char,
        b'p' as c_char,
        b'p' as c_char,
        b's' as c_char,
        0,
    ];
    static ENV_TERM: [c_char; 15] = [
        b'x' as c_char,
        b't' as c_char,
        b'e' as c_char,
        b'r' as c_char,
        b'm' as c_char,
        b'-' as c_char,
        b'2' as c_char,
        b'5' as c_char,
        b'6' as c_char,
        b'c' as c_char,
        b'o' as c_char,
        b'l' as c_char,
        b'o' as c_char,
        b'r' as c_char,
        0,
    ];

    unsafe fn c_str<'a>(p: *const c_char, max: usize) -> Option<&'a str> {
        if p.is_null() {
            return None;
        }
        // SAFETY: Caller guarantees NUL-terminated string.
        let len = unsafe { rustic_strnlen(p, max) };
        // SAFETY: Readable for `len` bytes.
        let bytes = unsafe { core::slice::from_raw_parts(p.cast::<u8>(), len) };
        core::str::from_utf8(bytes).ok()
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn __rustic_fp_format_double(
        val_bits: u64,
        spec: c_int,
        prec: c_int,
        flags: u32,
        out: *mut c_char,
        cap: size_t,
    ) -> c_int {
        // SAFETY: Caller upholds buffer contract.
        unsafe {
            rustic_format_double_c(f64::from_bits(val_bits), spec as u8, prec, flags, out, cap)
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn rustic_open_impl(path: *const c_char, flags: c_int) -> c_int {
        // SAFETY: Caller guarantees NUL-terminated path.
        let Some(p) = (unsafe { c_str(path, 256) }) else {
            return ui::record_err(EFAULT);
        };
        ui::with_guest_posix(|bus, st| st.open(bus, p, flags)).unwrap_or(-1)
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn getenv(name: *const c_char) -> *const c_char {
        // SAFETY: Caller guarantees NUL-terminated env var name.
        let Some(key) = (unsafe { c_str(name, 128) }) else {
            return ptr::null();
        };
        match key {
            "PWD" => ENV_PWD.as_ptr(),
            "HOME" => ENV_HOME.as_ptr(),
            "TMPDIR" | "TEMP" | "TMP" => ENV_TMP.as_ptr(),
            "PATH" => ENV_PATH.as_ptr(),
            "TERM" => ENV_TERM.as_ptr(),
            _ => ptr::null(),
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn getcwd(buf: *mut c_char, size: size_t) -> *mut c_char {
        if buf.is_null() || size == 0 {
            set_errno(EINVAL);
            return ptr::null_mut();
        }
        let cwd = ui::with_guest_posix(|_bus, st| Ok(String::from(st.cwd())))
            .unwrap_or_else(|_| String::from("/work"));
        let bytes = cwd.as_bytes();
        if bytes.len() + 1 > size {
            set_errno(crate::stdlib_extra::ERANGE);
            return ptr::null_mut();
        }
        // SAFETY: Caller guarantees `buf` is writable for `size` bytes.
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), buf.cast::<u8>(), bytes.len());
            *buf.add(bytes.len()) = 0;
        }
        buf
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn chdir(path: *const c_char) -> c_int {
        // SAFETY: Caller guarantees NUL-terminated path.
        let Some(p) = (unsafe { c_str(path, 256) }) else {
            return ui::record_err(EFAULT);
        };
        match ui::with_guest_posix(|_bus, st| st.chdir(p)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn stat(path: *const c_char, out: *mut RusticStat) -> c_int {
        if out.is_null() {
            return ui::record_err(EFAULT);
        }
        // SAFETY: Caller guarantees NUL-terminated path.
        let Some(p) = (unsafe { c_str(path, 256) }) else {
            return ui::record_err(EFAULT);
        };
        match ui::with_guest_posix(|bus, st| st.stat(bus, p)) {
            Ok(st_val) => {
                // SAFETY: Caller guarantees `out` is writable.
                unsafe { out.write(st_val) };
                0
            }
            Err(_) => -1,
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn lstat(path: *const c_char, out: *mut RusticStat) -> c_int {
        // SAFETY: No symlinks on RusticFS; delegates to `stat`.
        unsafe { stat(path, out) }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn fstat(fd: c_int, out: *mut RusticStat) -> c_int {
        if out.is_null() {
            return ui::record_err(EFAULT);
        }
        match ui::with_guest_posix(|_bus, st| st.fstat(fd)) {
            Ok(st_val) => {
                // SAFETY: Caller guarantees `out` is writable.
                unsafe { out.write(st_val) };
                0
            }
            Err(_) => -1,
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn access(path: *const c_char, _mode: c_int) -> c_int {
        let mut st = RusticStat::default();
        // SAFETY: `st` is stack storage.
        unsafe { stat(path, &mut st) }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn unlink(path: *const c_char) -> c_int {
        // SAFETY: Caller guarantees NUL-terminated path.
        let Some(p) = (unsafe { c_str(path, 256) }) else {
            return ui::record_err(EFAULT);
        };
        match ui::with_guest_posix(|bus, st| st.unlink(bus, p)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn remove(path: *const c_char) -> c_int {
        // SAFETY: Caller guarantees NUL-terminated path.
        let rc = unsafe { unlink(path) };
        if rc == 0 {
            return 0;
        }
        // SAFETY: Fallback to `rmdir` for directories per C11 `remove`.
        unsafe { rmdir(path) }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn rmdir(path: *const c_char) -> c_int {
        // SAFETY: Caller guarantees NUL-terminated path.
        let Some(p) = (unsafe { c_str(path, 256) }) else {
            return ui::record_err(EFAULT);
        };
        match ui::with_guest_posix(|bus, st| st.rmdir(bus, p)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn mkdir(path: *const c_char, _mode: u32) -> c_int {
        // SAFETY: Caller guarantees NUL-terminated path.
        let Some(p) = (unsafe { c_str(path, 256) }) else {
            return ui::record_err(EFAULT);
        };
        match ui::with_guest_posix(|bus, st| st.mkdir(bus, p)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn rename(old: *const c_char, new: *const c_char) -> c_int {
        // SAFETY: Caller guarantees NUL-terminated paths.
        let (Some(o), Some(n)) = (unsafe { c_str(old, 256) }, unsafe { c_str(new, 256) }) else {
            return ui::record_err(EFAULT);
        };
        match ui::with_guest_posix(|bus, st| st.rename(bus, o, n)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn ftruncate(fd: c_int, length: off_t) -> c_int {
        match ui::with_guest_posix(|_bus, st| st.ftruncate(fd, length)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn fsync(fd: c_int) -> c_int {
        if fd <= 2 {
            return 0;
        }
        match ui::with_guest_posix(|bus, st| st.flush(bus, fd)) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn fdatasync(fd: c_int) -> c_int {
        fsync(fd)
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn pread(
        fd: c_int,
        buf: *mut c_void,
        count: size_t,
        offset: off_t,
    ) -> ssize_t {
        if buf.is_null() && count != 0 {
            set_errno(EFAULT);
            return -1;
        }
        let out = if count == 0 {
            &mut []
        } else {
            // SAFETY: Caller guarantees `buf` writable for `count` bytes.
            unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), count) }
        };
        match ui::with_guest_posix(|_bus, st| st.pread(fd, out, offset)) {
            Ok(n) => n as ssize_t,
            Err(_) => -1,
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn pwrite(
        fd: c_int,
        buf: *const c_void,
        count: size_t,
        offset: off_t,
    ) -> ssize_t {
        if buf.is_null() && count != 0 {
            set_errno(EFAULT);
            return -1;
        }
        let src = if count == 0 {
            &[]
        } else {
            // SAFETY: Caller guarantees `buf` readable for `count` bytes.
            unsafe { core::slice::from_raw_parts(buf.cast::<u8>(), count) }
        };
        match ui::with_guest_posix(|_bus, st| st.pwrite(fd, src, offset)) {
            Ok(n) => n as ssize_t,
            Err(_) => -1,
        }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn getpid() -> c_int {
        42
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn getuid() -> u32 {
        1000
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn geteuid() -> u32 {
        1000
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn isatty(fd: c_int) -> c_int {
        c_int::from((0..=2).contains(&fd))
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn fputc(c: c_int, stream: *mut c_void) -> c_int {
        let byte = c as u8;
        // SAFETY: Stack byte readable for 1 byte.
        let n = unsafe { crate::c_abi::fwrite((&raw const byte).cast(), 1, 1, stream) };
        if n == 1 { c_int::from(byte) } else { -1 }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn putc(c: c_int, stream: *mut c_void) -> c_int {
        fputc(c, stream)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn putchar(c: c_int) -> c_int {
        let byte = c as u8;
        match rustic_sdk::runtime::console_write(&[byte]) {
            Ok(()) => c_int::from(byte),
            Err(_) => -1,
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn fputs(s: *const c_char, stream: *mut c_void) -> c_int {
        if s.is_null() {
            return -1;
        }
        // SAFETY: Caller guarantees NUL-terminated string.
        let len = unsafe { rustic_strlen(s) };
        if len == 0 {
            return 0;
        }
        // SAFETY: `s` is readable for `len` bytes.
        let n = unsafe { crate::c_abi::fwrite(s.cast(), 1, len, stream) };
        if n == len { 0 } else { -1 }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn puts(s: *const c_char) -> c_int {
        if s.is_null() {
            return -1;
        }
        // SAFETY: Caller guarantees NUL-terminated string.
        let len = unsafe { rustic_strlen(s) };
        // SAFETY: Readable for `len` bytes.
        let slice = unsafe { core::slice::from_raw_parts(s.cast::<u8>(), len) };
        if (!slice.is_empty() && rustic_sdk::runtime::console_write(slice).is_err())
            || rustic_sdk::runtime::console_write(b"\n").is_err()
        {
            return -1;
        }
        0
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn fgetc(stream: *mut c_void) -> c_int {
        let mut byte = 0u8;
        // SAFETY: Stack byte writable for 1 byte.
        let n = unsafe { crate::c_abi::fread((&raw mut byte).cast(), 1, 1, stream) };
        if n == 1 { c_int::from(byte) } else { -1 }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn getc(stream: *mut c_void) -> c_int {
        fgetc(stream)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn getchar() -> c_int {
        -1
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn ungetc(c: c_int, stream: *mut c_void) -> c_int {
        if c < 0 {
            return -1;
        }
        let Some(slot) = crate::c_abi::slot_from_stream(stream) else {
            return -1;
        };
        match ui::with_guest_posix(|_bus, st| st.ungetc(slot, c as u8)) {
            Ok(()) => c & 0xff,
            Err(_) => -1,
        }
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn fgets(
        s: *mut c_char,
        size: c_int,
        stream: *mut c_void,
    ) -> *mut c_char {
        if s.is_null() || size <= 0 {
            return ptr::null_mut();
        }
        let max = (size - 1) as usize;
        let mut count = 0usize;
        while count < max {
            let ch = fgetc(stream);
            if ch < 0 {
                break;
            }
            // SAFETY: `count < max < size`.
            unsafe { *s.add(count) = ch as c_char };
            count += 1;
            if ch == c_int::from(b'\n') {
                break;
            }
        }
        if count == 0 {
            return ptr::null_mut();
        }
        // SAFETY: `count < size`.
        unsafe { *s.add(count) = 0 };
        s
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn ferror(stream: *mut c_void) -> c_int {
        if crate::c_abi::stdio_fd_from_stream(stream).is_some() {
            return 0;
        }
        let Some(slot) = crate::c_abi::slot_from_stream(stream) else {
            return 1;
        };
        ui::with_guest_posix(|_bus, st| Ok(st.ferror(slot))).unwrap_or(0)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn clearerr(stream: *mut c_void) {
        if let Some(slot) = crate::c_abi::slot_from_stream(stream) {
            let _ = ui::with_guest_posix(|_bus, st| {
                st.clearerr(slot);
                Ok(())
            });
        }
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn rewind(stream: *mut c_void) {
        let _ = crate::c_abi::fseek(stream, 0, crate::SEEK_SET);
        clearerr(stream);
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn setvbuf(
        _stream: *mut c_void,
        _buf: *mut c_char,
        _mode: c_int,
        _size: size_t,
    ) -> c_int {
        0
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn fseeko(stream: *mut c_void, offset: off_t, whence: c_int) -> c_int {
        crate::c_abi::fseek(stream, offset as c_long, whence)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn ftello(stream: *mut c_void) -> off_t {
        crate::c_abi::ftell(stream) as off_t
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn fileno(stream: *mut c_void) -> c_int {
        if let Some(fd) = crate::c_abi::stdio_fd_from_stream(stream) {
            return fd;
        }
        let Some(slot) = crate::c_abi::slot_from_stream(stream) else {
            set_errno(EBADF);
            return -1;
        };
        ui::with_guest_posix(|_bus, st| st.fileno(slot)).unwrap_or(-1)
    }

    #[unsafe(no_mangle)]
    pub extern "C" fn tmpfile() -> *mut c_void {
        set_errno(EACCES);
        ptr::null_mut()
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn tmpnam(s: *mut c_char) -> *mut c_char {
        static TMP_SEQ: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);
        static mut TMP_BUF: [c_char; 64] = [0; 64];
        let id = TMP_SEQ.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        let name = format!("/work/.tmp_{id}");
        let dst = if s.is_null() {
            (&raw mut TMP_BUF).cast::<c_char>()
        } else {
            s
        };
        let bytes = name.as_bytes();
        // SAFETY: `L_tmpnam == 64` and `name.len() < 32`.
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), dst.cast::<u8>(), bytes.len());
            *dst.add(bytes.len()) = 0;
        }
        dst
    }

    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn freopen(
        path: *const c_char,
        mode: *const c_char,
        stream: *mut c_void,
    ) -> *mut c_void {
        if !stream.is_null() && crate::c_abi::stdio_fd_from_stream(stream).is_none() {
            let _ = crate::c_abi::fclose(stream);
        }
        // SAFETY: Caller guarantees valid NUL-terminated `path` and `mode`.
        unsafe { crate::c_abi::fopen(path, mode) }
    }
}
