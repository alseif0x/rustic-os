// SPDX-License-Identifier: Apache-2.0
//! Freestanding C memory and NUL-terminated string helpers (`strlen`, `memcmp`, `memcpy`, `memmove`, `memset`).

use core::ptr;

use crate::{c_char, c_int, c_void, size_t};

/// Computes the byte length of a NUL-terminated C string.
///
/// # Safety
/// `s` must point to a valid NUL-terminated byte sequence.
pub unsafe fn rustic_strlen(s: *const c_char) -> size_t {
    if s.is_null() {
        return 0;
    }
    let mut len = 0usize;
    loop {
        // SAFETY: Caller guarantees `s` is NUL-terminated within one allocated object.
        let b = unsafe { *s.add(len) };
        if b == 0 {
            return len;
        }
        len += 1;
    }
}

/// Computes the length of a NUL-terminated C string bounded by `maxlen`.
///
/// # Safety
/// `s` must be valid to read up to `maxlen` bytes or until the first NUL byte.
pub unsafe fn rustic_strnlen(s: *const c_char, maxlen: size_t) -> size_t {
    if s.is_null() {
        return 0;
    }
    let mut len = 0usize;
    while len < maxlen {
        // SAFETY: Caller guarantees `s[..maxlen]` is readable up to the terminating NUL.
        let b = unsafe { *s.add(len) };
        if b == 0 {
            break;
        }
        len += 1;
    }
    len
}

/// Compares `n` unsigned bytes at `a` and `b`.
///
/// # Safety
/// `a` and `b` must be valid for `n` readable bytes.
pub unsafe fn rustic_memcmp(a: *const c_void, b: *const c_void, n: size_t) -> c_int {
    let pa = a.cast::<u8>();
    let pb = b.cast::<u8>();
    for i in 0..n {
        // SAFETY: Caller guarantees `pa[..n]` and `pb[..n]` are valid readable memory.
        let (ba, bb) = unsafe { (*pa.add(i), *pb.add(i)) };
        if ba != bb {
            return c_int::from(ba) - c_int::from(bb);
        }
    }
    0
}

/// Copies `n` non-overlapping bytes from `src` to `dst`.
///
/// # Safety
/// `src` and `dst` must be valid for `n` bytes and must not overlap.
pub unsafe fn rustic_memcpy(dst: *mut c_void, src: *const c_void, n: size_t) -> *mut c_void {
    if n > 0 {
        // SAFETY: Caller upholds C11 `memcpy` non-overlapping validity invariants.
        unsafe { ptr::copy_nonoverlapping(src.cast::<u8>(), dst.cast::<u8>(), n) };
    }
    dst
}

/// Copies `n` potentially overlapping bytes from `src` to `dst`.
///
/// # Safety
/// `src` and `dst` must be valid for `n` bytes.
pub unsafe fn rustic_memmove(dst: *mut c_void, src: *const c_void, n: size_t) -> *mut c_void {
    if n > 0 {
        // SAFETY: Caller upholds C11 `memmove` validity invariants.
        unsafe { ptr::copy(src.cast::<u8>(), dst.cast::<u8>(), n) };
    }
    dst
}

/// Fills `n` bytes at `dst` with `c as u8`.
///
/// # Safety
/// `dst` must be valid for `n` writable bytes.
pub unsafe fn rustic_memset(dst: *mut c_void, c: c_int, n: size_t) -> *mut c_void {
    if n > 0 {
        // SAFETY: Caller upholds C11 `memset` writable validity invariants.
        unsafe { ptr::write_bytes(dst.cast::<u8>(), c as u8, n) };
    }
    dst
}

/// Lexicographically compares two NUL-terminated C strings.
///
/// # Safety
/// Both `a` and `b` must point to valid NUL-terminated C strings.
pub unsafe fn rustic_strcmp(a: *const c_char, b: *const c_char) -> c_int {
    let mut i = 0usize;
    loop {
        // SAFETY: Caller guarantees `a` is a valid NUL-terminated string.
        let ca = unsafe { *a.add(i) } as u8;
        // SAFETY: Caller guarantees `b` is a valid NUL-terminated string.
        let cb = unsafe { *b.add(i) } as u8;
        if ca != cb || ca == 0 {
            return c_int::from(ca) - c_int::from(cb);
        }
        i += 1;
    }
}

/// Lexicographically compares at most `n` bytes of two NUL-terminated C strings.
///
/// # Safety
/// Both `a` and `b` must be readable for up to `n` bytes or until NUL.
pub unsafe fn rustic_strncmp(a: *const c_char, b: *const c_char, n: size_t) -> c_int {
    for i in 0..n {
        // SAFETY: Caller guarantees `a` is readable up to `n` bytes or NUL.
        let ca = unsafe { *a.add(i) } as u8;
        // SAFETY: Caller guarantees `b` is readable up to `n` bytes or NUL.
        let cb = unsafe { *b.add(i) } as u8;
        if ca != cb || ca == 0 {
            return c_int::from(ca) - c_int::from(cb);
        }
    }
    0
}
