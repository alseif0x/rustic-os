// SPDX-License-Identifier: Apache-2.0
//! `#![no_std]` runtime-dispatched (AVX2 / SSE2 / scalar) 32-bit ARGB pixel blitting and
//! compositing kernels for RusticOS.
//!
//! All `unsafe` CPUID/XGETBV and `core::arch::asm!` pixel routines live strictly inside this
//! crate so `rustic-ui` and `rustic-compositor` retain `#![forbid(unsafe_code)]`, while preserving
//! 100% soft-float ABI compatibility on `x86_64-unknown-none` and baseline `-cpu qemu64` support.

#![no_std]

mod cpuid;
mod scalar;
#[cfg(target_arch = "x86_64")]
mod x86_64_avx2;
#[cfg(target_arch = "x86_64")]
mod x86_64_sse2;

pub use cpuid::{LEVEL_AVX2, LEVEL_SCALAR, LEVEL_SSE2, active_simd_level};

/// Fills every `u32` element in `dst` with `val`.
#[inline]
pub fn fill_u32(dst: &mut [u32], val: u32) {
    #[cfg(target_arch = "x86_64")]
    {
        match active_simd_level() {
            LEVEL_AVX2 => {
                // SAFETY: `active_simd_level()` verified CPUID + OSXSAVE + XCR0 + AVX2.
                unsafe { x86_64_avx2::fill_u32(dst, val) };
                return;
            }
            LEVEL_SSE2 => {
                // SAFETY: `active_simd_level()` verified CPUID SSE2 support.
                unsafe { x86_64_sse2::fill_u32(dst, val) };
                return;
            }
            _ => {}
        }
    }
    scalar::fill_u32(dst, val);
}

/// Copies `min(dst.len(), src.len())` `u32` pixels from `src` into `dst`.
#[inline]
pub fn copy_u32(dst: &mut [u32], src: &[u32]) {
    #[cfg(target_arch = "x86_64")]
    {
        match active_simd_level() {
            LEVEL_AVX2 => {
                // SAFETY: `active_simd_level()` verified CPUID + OSXSAVE + XCR0 + AVX2.
                unsafe { x86_64_avx2::copy_u32(dst, src) };
                return;
            }
            LEVEL_SSE2 => {
                // SAFETY: `active_simd_level()` verified CPUID SSE2 support.
                unsafe { x86_64_sse2::copy_u32(dst, src) };
                return;
            }
            _ => {}
        }
    }
    scalar::copy_u32(dst, src);
}

/// Composites `src` (`0xAARRGGBB`) over opaque `dst` (`0xFFRRGGBB`) row-wise.
///
/// Fast-skips all-transparent spans (`a == 0`), direct-stores all-opaque spans (`a == 255`),
/// and SIMD-blends translucent spans bit-exact with `scalar`.
#[inline]
pub fn blend_argb_over_opaque_row(dst: &mut [u32], src: &[u32]) {
    #[cfg(target_arch = "x86_64")]
    {
        match active_simd_level() {
            LEVEL_AVX2 => {
                // SAFETY: `active_simd_level()` verified CPUID + OSXSAVE + XCR0 + AVX2.
                unsafe { x86_64_avx2::blend_argb_over_opaque_row(dst, src) };
                return;
            }
            LEVEL_SSE2 => {
                // SAFETY: `active_simd_level()` verified CPUID SSE2 support.
                unsafe { x86_64_sse2::blend_argb_over_opaque_row(dst, src) };
                return;
            }
            _ => {}
        }
    }
    scalar::blend_argb_over_opaque_row(dst, src);
}

/// Blends an 8-bit `alphas` mask tinted by `rgb_packed` (`0x00RRGGBB`) over opaque `dst`.
#[inline]
pub fn blend_shadow_alpha_row(dst: &mut [u32], alphas: &[u8], rgb_packed: u32) {
    #[cfg(target_arch = "x86_64")]
    {
        match active_simd_level() {
            LEVEL_AVX2 => {
                // SAFETY: `active_simd_level()` verified CPUID + OSXSAVE + XCR0 + AVX2.
                unsafe { x86_64_avx2::blend_shadow_alpha_row(dst, alphas, rgb_packed) };
                return;
            }
            LEVEL_SSE2 => {
                // SAFETY: `active_simd_level()` verified CPUID SSE2 support.
                unsafe { x86_64_sse2::blend_shadow_alpha_row(dst, alphas, rgb_packed) };
                return;
            }
            _ => {}
        }
    }
    scalar::blend_shadow_alpha_row(dst, alphas, rgb_packed);
}

/// Blends solid `color_argb` (`0xAARRGGBB`) modulated by per-pixel coverage `cov` (`0..=255`)
/// over opaque `dst`.
#[inline]
pub fn blend_solid_cov_row(dst: &mut [u32], cov: &[u8], color_argb: u32) {
    #[cfg(target_arch = "x86_64")]
    {
        match active_simd_level() {
            LEVEL_AVX2 => {
                // SAFETY: `active_simd_level()` verified CPUID + OSXSAVE + XCR0 + AVX2.
                unsafe { x86_64_avx2::blend_solid_cov_row(dst, cov, color_argb) };
                return;
            }
            LEVEL_SSE2 => {
                // SAFETY: `active_simd_level()` verified CPUID SSE2 support.
                unsafe { x86_64_sse2::blend_solid_cov_row(dst, cov, color_argb) };
                return;
            }
            _ => {}
        }
    }
    scalar::blend_solid_cov_row(dst, cov, color_argb);
}

/// Blends a single solid `color_argb` (`0xAARRGGBB`) over opaque `dst`.
#[inline]
pub fn blend_solid_row(dst: &mut [u32], color_argb: u32) {
    #[cfg(target_arch = "x86_64")]
    {
        match active_simd_level() {
            LEVEL_AVX2 => {
                // SAFETY: `active_simd_level()` verified CPUID + OSXSAVE + XCR0 + AVX2.
                unsafe { x86_64_avx2::blend_solid_row(dst, color_argb) };
                return;
            }
            LEVEL_SSE2 => {
                // SAFETY: `active_simd_level()` verified CPUID SSE2 support.
                unsafe { x86_64_sse2::blend_solid_row(dst, color_argb) };
                return;
            }
            _ => {}
        }
    }
    scalar::blend_solid_row(dst, color_argb);
}

/// Returns `Some((first_diff, last_diff_exclusive))` for the differing pixel range between `a` and `b`,
/// or `None` when the overlapping prefix is bit-identical.
#[inline]
pub fn diff_u32_span(a: &[u32], b: &[u32]) -> Option<(usize, usize)> {
    #[cfg(target_arch = "x86_64")]
    {
        match active_simd_level() {
            LEVEL_AVX2 => {
                // SAFETY: `active_simd_level()` verified CPUID + OSXSAVE + XCR0 + AVX2.
                return unsafe { x86_64_avx2::diff_u32_span(a, b) };
            }
            LEVEL_SSE2 => {
                // SAFETY: `active_simd_level()` verified CPUID SSE2 support.
                return unsafe { x86_64_sse2::diff_u32_span(a, b) };
            }
            _ => {}
        }
    }
    scalar::diff_u32_span(a, b)
}

#[cfg(test)]
mod tests {
    extern crate alloc;
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    fn make_dst(len: usize, seed: u32) -> Vec<u32> {
        (0..len)
            .map(|i| {
                let v = (i as u32).wrapping_mul(0x0103_0711).wrapping_add(seed);
                0xFF00_0000 | (v & 0x00FF_FFFF)
            })
            .collect()
    }

    #[test]
    fn active_level_is_valid_and_cached() {
        let lvl = active_simd_level();
        assert!(lvl <= LEVEL_AVX2);
        assert_eq!(active_simd_level(), lvl);
        #[cfg(target_arch = "x86_64")]
        assert!(lvl >= LEVEL_SSE2);
    }

    #[test]
    fn fill_and_copy_parity_across_lengths_0_to_67() {
        let level = active_simd_level();
        for len in 0..=67usize {
            let val = 0xFF12_3456u32 ^ (len as u32 * 0x0101_0101);
            let mut expected = vec![0xDEAD_BEEFu32; len];
            scalar::fill_u32(&mut expected, val);

            let mut via_dispatch = vec![0xDEAD_BEEFu32; len];
            fill_u32(&mut via_dispatch, val);
            assert_eq!(via_dispatch, expected, "dispatch fill len={len}");

            #[cfg(target_arch = "x86_64")]
            {
                let mut via_sse2 = vec![0xDEAD_BEEFu32; len];
                // SAFETY: x86_64 hosts always support SSE2.
                unsafe { x86_64_sse2::fill_u32(&mut via_sse2, val) };
                assert_eq!(via_sse2, expected, "sse2 fill len={len}");
                if level == LEVEL_AVX2 {
                    let mut via_avx2 = vec![0xDEAD_BEEFu32; len];
                    // SAFETY: `active_simd_level() == LEVEL_AVX2` verified AVX2 support.
                    unsafe { x86_64_avx2::fill_u32(&mut via_avx2, val) };
                    assert_eq!(via_avx2, expected, "avx2 fill len={len}");
                }
            }

            let src = make_dst(len, 0x1357_2468);
            let mut exp_copy = vec![0xCAFE_BABEu32; len];
            scalar::copy_u32(&mut exp_copy, &src);

            let mut got_copy = vec![0xCAFE_BABEu32; len];
            copy_u32(&mut got_copy, &src);
            assert_eq!(got_copy, exp_copy, "dispatch copy len={len}");

            #[cfg(target_arch = "x86_64")]
            {
                let mut sse_copy = vec![0xCAFE_BABEu32; len];
                // SAFETY: x86_64 hosts always support SSE2.
                unsafe { x86_64_sse2::copy_u32(&mut sse_copy, &src) };
                assert_eq!(sse_copy, exp_copy, "sse2 copy len={len}");
                if level == LEVEL_AVX2 {
                    let mut avx_copy = vec![0xCAFE_BABEu32; len];
                    // SAFETY: `active_simd_level() == LEVEL_AVX2` verified AVX2 support.
                    unsafe { x86_64_avx2::copy_u32(&mut avx_copy, &src) };
                    assert_eq!(avx_copy, exp_copy, "avx2 copy len={len}");
                }
            }
        }
    }

    #[test]
    fn blend_argb_over_opaque_bit_exact_all_alphas_and_lengths() {
        let level = active_simd_level();
        // Exhaustive alpha 0..=255 sweep across lengths 0..=67 and all-zero / all-255 / mixed patterns.
        for alpha in 0u32..=255 {
            let len = 35usize;
            let dst_base = make_dst(len, alpha.wrapping_mul(0x11_2233));
            let src: Vec<u32> = (0..len)
                .map(|i| {
                    let a = match i % 5 {
                        0 => alpha,
                        1 => 0,
                        2 => 255,
                        3 => 255 - alpha,
                        _ => (alpha + i as u32) & 0xFF,
                    };
                    (a << 24)
                        | (((i as u32 * 37 + alpha) & 0xFF) << 16)
                        | (((i as u32 * 73 + 19) & 0xFF) << 8)
                        | ((i as u32 * 131 + alpha * 3) & 0xFF)
                })
                .collect();

            let mut exp = dst_base.clone();
            scalar::blend_argb_over_opaque_row(&mut exp, &src);

            #[cfg(target_arch = "x86_64")]
            {
                let mut sse = dst_base.clone();
                // SAFETY: x86_64 hosts always support SSE2.
                unsafe { x86_64_sse2::blend_argb_over_opaque_row(&mut sse, &src) };
                assert_eq!(sse, exp, "sse2 argb mismatch at alpha={alpha}");

                if level == LEVEL_AVX2 {
                    let mut avx = dst_base.clone();
                    // SAFETY: `active_simd_level() == LEVEL_AVX2` verified AVX2 support.
                    unsafe { x86_64_avx2::blend_argb_over_opaque_row(&mut avx, &src) };
                    assert_eq!(avx, exp, "avx2 argb mismatch at alpha={alpha}");
                }
            }
        }

        // Lengths 0..=67 with pure-zero, pure-255, and mixed spans (exercises fast-skip & direct-store).
        for len in 0..=67usize {
            let dst_base = make_dst(len, len as u32 * 997);
            for mode in 0..3 {
                let src: Vec<u32> = (0..len)
                    .map(|i| {
                        let a = match mode {
                            0 => 0u32,
                            1 => 255u32,
                            _ => match (i / 8) % 3 {
                                0 => 0,
                                1 => 255,
                                _ => ((i * 29 + 1) & 0xFF) as u32,
                            },
                        };
                        (a << 24) | ((i as u32 * 0x05_0913) & 0x00FF_FFFF)
                    })
                    .collect();
                let mut exp = dst_base.clone();
                scalar::blend_argb_over_opaque_row(&mut exp, &src);

                let mut disp = dst_base.clone();
                blend_argb_over_opaque_row(&mut disp, &src);
                assert_eq!(disp, exp, "dispatch argb len={len} mode={mode}");

                #[cfg(target_arch = "x86_64")]
                {
                    let mut sse = dst_base.clone();
                    // SAFETY: x86_64 hosts always support SSE2.
                    unsafe { x86_64_sse2::blend_argb_over_opaque_row(&mut sse, &src) };
                    assert_eq!(sse, exp, "sse2 argb len={len} mode={mode}");
                    if level == LEVEL_AVX2 {
                        let mut avx = dst_base.clone();
                        // SAFETY: `active_simd_level() == LEVEL_AVX2` verified AVX2 support.
                        unsafe { x86_64_avx2::blend_argb_over_opaque_row(&mut avx, &src) };
                        assert_eq!(avx, exp, "avx2 argb len={len} mode={mode}");
                    }
                }
            }
        }
    }

    #[test]
    fn shadow_cov_and_solid_blend_bit_exact_all_alphas_and_lengths() {
        let level = active_simd_level();
        for len in 0..=67usize {
            let dst_base = make_dst(len, len as u32 * 131);
            let alphas: Vec<u8> = (0..len)
                .map(|i| {
                    if (i / 8) % 4 == 0 {
                        0
                    } else {
                        ((i * 17 + len * 3) & 0xFF) as u8
                    }
                })
                .collect();

            // Shadow alpha mask (black and tinted RGB).
            for rgb in [0x0000_0000u32, 0x001E_3A5F, 0x00FF_C107] {
                let mut exp = dst_base.clone();
                scalar::blend_shadow_alpha_row(&mut exp, &alphas, rgb);

                let mut disp = dst_base.clone();
                blend_shadow_alpha_row(&mut disp, &alphas, rgb);
                assert_eq!(disp, exp, "dispatch shadow len={len} rgb={rgb:#x}");

                #[cfg(target_arch = "x86_64")]
                {
                    let mut sse = dst_base.clone();
                    // SAFETY: x86_64 hosts always support SSE2.
                    unsafe { x86_64_sse2::blend_shadow_alpha_row(&mut sse, &alphas, rgb) };
                    assert_eq!(sse, exp, "sse2 shadow len={len}");
                    if level == LEVEL_AVX2 {
                        let mut avx = dst_base.clone();
                        // SAFETY: `active_simd_level() == LEVEL_AVX2` verified AVX2 support.
                        unsafe { x86_64_avx2::blend_shadow_alpha_row(&mut avx, &alphas, rgb) };
                        assert_eq!(avx, exp, "avx2 shadow len={len}");
                    }
                }
            }

            // Solid coverage blend across representative alphas (0, 1, 128, 200, 254, 255).
            for a in [0u32, 1, 64, 128, 200, 254, 255] {
                let color = (a << 24) | 0x004F_9DE8;
                let mut exp_cov = dst_base.clone();
                scalar::blend_solid_cov_row(&mut exp_cov, &alphas, color);

                let mut disp_cov = dst_base.clone();
                blend_solid_cov_row(&mut disp_cov, &alphas, color);
                assert_eq!(disp_cov, exp_cov, "dispatch cov len={len} a={a}");

                let mut exp_solid = dst_base.clone();
                scalar::blend_solid_row(&mut exp_solid, color);

                let mut disp_solid = dst_base.clone();
                blend_solid_row(&mut disp_solid, color);
                assert_eq!(disp_solid, exp_solid, "dispatch solid len={len} a={a}");

                #[cfg(target_arch = "x86_64")]
                {
                    let mut sse_cov = dst_base.clone();
                    let mut sse_solid = dst_base.clone();
                    // SAFETY: x86_64 hosts always support SSE2.
                    unsafe {
                        x86_64_sse2::blend_solid_cov_row(&mut sse_cov, &alphas, color);
                        x86_64_sse2::blend_solid_row(&mut sse_solid, color);
                    }
                    assert_eq!(sse_cov, exp_cov, "sse2 cov len={len} a={a}");
                    assert_eq!(sse_solid, exp_solid, "sse2 solid len={len} a={a}");
                    if level == LEVEL_AVX2 {
                        let mut avx_cov = dst_base.clone();
                        let mut avx_solid = dst_base.clone();
                        // SAFETY: `active_simd_level() == LEVEL_AVX2` verified AVX2 support.
                        unsafe {
                            x86_64_avx2::blend_solid_cov_row(&mut avx_cov, &alphas, color);
                            x86_64_avx2::blend_solid_row(&mut avx_solid, color);
                        }
                        assert_eq!(avx_cov, exp_cov, "avx2 cov len={len} a={a}");
                        assert_eq!(avx_solid, exp_solid, "avx2 solid len={len} a={a}");
                    }
                }
            }
        }
    }

    #[test]
    fn diff_u32_span_parity_across_lengths_0_to_67() {
        let level = active_simd_level();
        for len in 0..=67usize {
            let a = make_dst(len, 0x2222);
            let mut b = a.clone();
            assert_eq!(diff_u32_span(&a, &b), None);
            if len > 0 {
                let first = len / 3;
                let last = (len * 2) / 3;
                b[first] ^= 1;
                b[last] ^= 0x0010_0000;
                let exp = scalar::diff_u32_span(&a, &b);
                assert_eq!(exp, Some((first, last + 1)));
                assert_eq!(diff_u32_span(&a, &b), exp);
                #[cfg(target_arch = "x86_64")]
                {
                    // SAFETY: x86_64 hosts always support SSE2.
                    assert_eq!(unsafe { x86_64_sse2::diff_u32_span(&a, &b) }, exp);
                    if level == LEVEL_AVX2 {
                        // SAFETY: `active_simd_level() == LEVEL_AVX2` verified AVX2 support.
                        assert_eq!(unsafe { x86_64_avx2::diff_u32_span(&a, &b) }, exp);
                    }
                }
            }
        }
    }
}
