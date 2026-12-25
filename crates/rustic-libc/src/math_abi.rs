// SPDX-License-Identifier: Apache-2.0
//! IEEE-754 bit-encoded (`u64`/`u32`) `<math.h>` bridge symbols for freestanding
//! `x86_64-unknown-none` (soft-float ABI) consumed by `c_src/fp_abi.c` (SysV SSE2
//! hard-float ABI). All computation delegates to `#![forbid(unsafe_code)]` [`crate::math`].

#![cfg(all(target_arch = "x86_64", target_os = "none"))]

use crate::{c_int, math};

#[inline]
fn f64_u(x: f64) -> u64 {
    x.to_bits()
}
#[inline]
fn u_f64(b: u64) -> f64 {
    f64::from_bits(b)
}
#[inline]
fn f32_u(x: f32) -> u32 {
    x.to_bits()
}
#[inline]
fn u_f32(b: u32) -> f32 {
    f32::from_bits(b)
}

#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_fabs(x: u64) -> u64 {
    f64_u(math::fabs(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_fabsf(x: u32) -> u32 {
    f32_u(math::fabsf(u_f32(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_copysign(x: u64, y: u64) -> u64 {
    f64_u(math::copysign(u_f64(x), u_f64(y)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_copysignf(x: u32, y: u32) -> u32 {
    f32_u(math::copysignf(u_f32(x), u_f32(y)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_floor(x: u64) -> u64 {
    f64_u(math::floor(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_floorf(x: u32) -> u32 {
    f32_u(math::floorf(u_f32(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_ceil(x: u64) -> u64 {
    f64_u(math::ceil(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_ceilf(x: u32) -> u32 {
    f32_u(math::ceilf(u_f32(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_trunc(x: u64) -> u64 {
    f64_u(math::trunc(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_truncf(x: u32) -> u32 {
    f32_u(math::truncf(u_f32(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_round(x: u64) -> u64 {
    f64_u(math::round(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_roundf(x: u32) -> u32 {
    f32_u(math::roundf(u_f32(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_rint(x: u64) -> u64 {
    f64_u(math::rint(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_sqrt(x: u64) -> u64 {
    f64_u(math::sqrt(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_sqrtf(x: u32) -> u32 {
    f32_u(math::sqrtf(u_f32(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_fmod(x: u64, y: u64) -> u64 {
    f64_u(math::fmod(u_f64(x), u_f64(y)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_fmodf(x: u32, y: u32) -> u32 {
    f32_u(math::fmodf(u_f32(x), u_f32(y)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_ldexp(x: u64, e: c_int) -> u64 {
    f64_u(math::ldexp(u_f64(x), e))
}

/// IEEE-754 `frexp` bit bridge.
///
/// # Safety
/// If `exp` is non-null, it must be writable for one `c_int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __rustic_fp_frexp(x: u64, exp: *mut c_int) -> u64 {
    let (m, e) = math::frexp_split(u_f64(x));
    if !exp.is_null() {
        // SAFETY: Caller guarantees `exp` is valid for writes.
        unsafe { *exp = e };
    }
    f64_u(m)
}

/// IEEE-754 `modf` bit bridge.
///
/// # Safety
/// If `iptr` is non-null, it must be writable for one `u64`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __rustic_fp_modf(x: u64, iptr: *mut u64) -> u64 {
    let (frac, int_part) = math::modf_split(u_f64(x));
    if !iptr.is_null() {
        // SAFETY: Caller guarantees `iptr` is valid for writes.
        unsafe { *iptr = f64_u(int_part) };
    }
    f64_u(frac)
}

#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_exp(x: u64) -> u64 {
    f64_u(math::exp(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_exp2(x: u64) -> u64 {
    f64_u(math::exp2(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_log(x: u64) -> u64 {
    f64_u(math::log(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_log2(x: u64) -> u64 {
    f64_u(math::log2(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_log10(x: u64) -> u64 {
    f64_u(math::log10(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_log1p(x: u64) -> u64 {
    f64_u(math::log1p(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_expm1(x: u64) -> u64 {
    f64_u(math::expm1(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_pow(x: u64, y: u64) -> u64 {
    f64_u(math::pow(u_f64(x), u_f64(y)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_cbrt(x: u64) -> u64 {
    f64_u(math::cbrt(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_sin(x: u64) -> u64 {
    f64_u(math::sin(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_cos(x: u64) -> u64 {
    f64_u(math::cos(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_tan(x: u64) -> u64 {
    f64_u(math::tan(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_asin(x: u64) -> u64 {
    f64_u(math::asin(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_acos(x: u64) -> u64 {
    f64_u(math::acos(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_atan(x: u64) -> u64 {
    f64_u(math::atan(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_atan2(y: u64, x: u64) -> u64 {
    f64_u(math::atan2(u_f64(y), u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_sinh(x: u64) -> u64 {
    f64_u(math::sinh(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_cosh(x: u64) -> u64 {
    f64_u(math::cosh(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_tanh(x: u64) -> u64 {
    f64_u(math::tanh(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_asinh(x: u64) -> u64 {
    f64_u(math::asinh(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_acosh(x: u64) -> u64 {
    f64_u(math::acosh(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_atanh(x: u64) -> u64 {
    f64_u(math::atanh(u_f64(x)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_hypot(x: u64, y: u64) -> u64 {
    f64_u(math::hypot(u_f64(x), u_f64(y)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_fmax(x: u64, y: u64) -> u64 {
    f64_u(math::fmax(u_f64(x), u_f64(y)))
}
#[unsafe(no_mangle)]
pub extern "C" fn __rustic_fp_fmin(x: u64, y: u64) -> u64 {
    f64_u(math::fmin(u_f64(x), u_f64(y)))
}
