// SPDX-License-Identifier: Apache-2.0
//! Portable `#![forbid(unsafe_code)]` scalar reference pixel kernels.
//!
//! Used directly on non-x86_64 targets, for short SIMD tails, and as the bit-exact oracle
//! in unit tests verifying SSE2 and AVX2 parity.

#![forbid(unsafe_code)]

/// Exact division-free rounded division by 255 for `0 <= x <= 65_025`.
#[inline]
pub(crate) const fn div255_round(x: u32) -> u32 {
    let y = x + 128;
    (y + (y >> 8)) >> 8
}

/// Blends one `src` (`0xAARRGGBB`) pixel over `dst` (`0xAARRGGBB`), bit-exact with the
/// SSE2 and AVX2 kernels.
///
/// For opaque `dst` (`dst >> 24 == 0xFF`), matches `rustic_ui::color::blend_argb_over_opaque`
/// bit-for-bit across all inputs, while preserving `dst` untouched when `src_a == 0` and
/// copying `src` directly when `src_a == 255`.
#[inline]
pub(crate) const fn blend_pixel_scalar(dst: u32, src: u32) -> u32 {
    let sa = src >> 24;
    if sa == 0 {
        return dst;
    }
    if sa == 255 {
        return src;
    }
    let inv = 255 - sa;
    let sb = src & 0xFF;
    let sg = (src >> 8) & 0xFF;
    let sr = (src >> 16) & 0xFF;

    let db = dst & 0xFF;
    let dg = (dst >> 8) & 0xFF;
    let dr = (dst >> 16) & 0xFF;
    let da = (dst >> 24) & 0xFF;

    let ob = div255_round(sb * sa + db * inv);
    let og = div255_round(sg * sa + dg * inv);
    let or = div255_round(sr * sa + dr * inv);
    let oa = div255_round(255 * sa + da * inv);
    (oa << 24) | (or << 16) | (og << 8) | ob
}

/// Fills `dst` with `val`.
#[inline]
pub fn fill_u32(dst: &mut [u32], val: u32) {
    dst.fill(val);
}

/// Copies `min(dst.len(), src.len())` `u32` pixels from `src` to `dst`.
#[inline]
pub fn copy_u32(dst: &mut [u32], src: &[u32]) {
    let n = dst.len().min(src.len());
    dst[..n].copy_from_slice(&src[..n]);
}

/// Blends `src` over `dst` row-wise.
#[inline]
pub fn blend_argb_over_opaque_row(dst: &mut [u32], src: &[u32]) {
    let n = dst.len().min(src.len());
    for (d, &s) in dst[..n].iter_mut().zip(&src[..n]) {
        *d = blend_pixel_scalar(*d, s);
    }
}

/// Blends an 8-bit alpha mask with constant `rgb_packed` (`0x00RRGGBB`) over `dst`.
#[inline]
pub fn blend_shadow_alpha_row(dst: &mut [u32], alphas: &[u8], rgb_packed: u32) {
    let n = dst.len().min(alphas.len());
    let rgb = rgb_packed & 0x00FF_FFFF;
    for (d, &a) in dst[..n].iter_mut().zip(&alphas[..n]) {
        if a == 0 {
            continue;
        }
        if a == 255 {
            *d = 0xFF00_0000 | rgb;
        } else {
            *d = blend_pixel_scalar(*d, (u32::from(a) << 24) | rgb);
        }
    }
}

/// Blends solid `color_argb` modulated by per-pixel coverage `cov` (`0..=255`) over `dst`.
#[inline]
pub fn blend_solid_cov_row(dst: &mut [u32], cov: &[u8], color_argb: u32) {
    let sa = color_argb >> 24;
    if sa == 0 {
        return;
    }
    let rgb = color_argb & 0x00FF_FFFF;
    if sa == 255 {
        blend_shadow_alpha_row(dst, cov, rgb);
        return;
    }
    let n = dst.len().min(cov.len());
    for (d, &c) in dst[..n].iter_mut().zip(&cov[..n]) {
        if c == 0 {
            continue;
        }
        let eff_a = div255_round(sa * u32::from(c));
        if eff_a > 0 {
            *d = blend_pixel_scalar(*d, (eff_a << 24) | rgb);
        }
    }
}

/// Blends a single solid `color_argb` over every pixel in `dst`.
#[inline]
pub fn blend_solid_row(dst: &mut [u32], color_argb: u32) {
    let sa = color_argb >> 24;
    if sa == 0 {
        return;
    }
    if sa == 255 {
        dst.fill(color_argb);
        return;
    }
    for d in dst.iter_mut() {
        *d = blend_pixel_scalar(*d, color_argb);
    }
}

/// Returns `Some((first_diff, last_diff_exclusive))` for the differing sub-range between `a` and `b`,
/// or `None` when the overlapping prefix is identical.
#[inline]
pub fn diff_u32_span(a: &[u32], b: &[u32]) -> Option<(usize, usize)> {
    let n = a.len().min(b.len());
    let a = &a[..n];
    let b = &b[..n];
    let mut first = 0usize;
    while first + 4 <= n {
        if a[first] != b[first]
            || a[first + 1] != b[first + 1]
            || a[first + 2] != b[first + 2]
            || a[first + 3] != b[first + 3]
        {
            break;
        }
        first += 4;
    }
    while first < n && a[first] == b[first] {
        first += 1;
    }
    if first == n {
        return None;
    }
    let mut last = n;
    while last >= first + 4 {
        if a[last - 1] != b[last - 1]
            || a[last - 2] != b[last - 2]
            || a[last - 3] != b[last - 3]
            || a[last - 4] != b[last - 4]
        {
            break;
        }
        last -= 4;
    }
    while last > first && a[last - 1] == b[last - 1] {
        last -= 1;
    }
    Some((first, last))
}
