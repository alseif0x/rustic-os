// SPDX-License-Identifier: Apache-2.0
//! Zero-float `#![no_std]` gamma-correct sRGB (gamma 2.2) lookup tables and linear-light
//! glyph alpha blending with subtle dark-on-light stem darkening.

use crate::color::Color;

/// 12-bit linear-light lookup table (`0..=4095`) for 8-bit sRGB channels (`gamma = 2.2`),
/// computed exactly at compile time using pure integer arithmetic (`512` bytes `.rodata`).
pub static SRGB_TO_LINEAR: [u16; 256] = build_srgb_to_linear();

/// 8-bit sRGB encoding lookup table (`0..=255`) from 12-bit linear light (`gamma = 1 / 2.2`),
/// computed exactly at compile time using pure integer arithmetic (`4,096` bytes `.rodata`).
pub static LINEAR_TO_SRGB: [u8; 4096] = build_linear_to_srgb();

const fn pow_u128(base: u128, exp: u32) -> u128 {
    let mut acc = 1u128;
    let mut k = 0u32;
    while k < exp {
        acc *= base;
        k += 1;
    }
    acc
}

const fn mul_u128_wide(a: u128, b: u128) -> (u128, u128) {
    let mask = 0xFFFF_FFFF_FFFF_FFFFu128;
    let (a_lo, a_hi) = (a & mask, a >> 64);
    let (b_lo, b_hi) = (b & mask, b >> 64);
    let ll = a_lo * b_lo;
    let lh = a_lo * b_hi;
    let hl = a_hi * b_lo;
    let hh = a_hi * b_hi;
    let mid = (ll >> 64) + (lh & mask) + (hl & mask);
    let lo = (ll & mask) | (mid << 64);
    let hi = hh + (lh >> 64) + (hl >> 64) + (mid >> 64);
    (hi, lo)
}

/// Exact overflow-free 256-bit comparison `a * b <= c * d`.
const fn mul_u128_le(a: u128, b: u128, c: u128, d: u128) -> bool {
    let (ahi, alo) = mul_u128_wide(a, b);
    let (chi, clo) = mul_u128_wide(c, d);
    ahi < chi || (ahi == chi && alo <= clo)
}

/// Builds `round(4095 * (i / 255)^(11/5))` for `i in 0..=255` with exact 0-ULP integer math.
const fn build_srgb_to_linear() -> [u16; 256] {
    let p255_11 = pow_u128(255, 11);
    let p8190_5 = pow_u128(8190, 5);
    let mut lut = [0u16; 256];
    let mut i = 1usize;
    while i < 256 {
        let i_11 = pow_u128(i as u128, 11);
        let mut lo = 0u16;
        let mut hi = 4095u16;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let lhs_a = pow_u128(2 * (mid as u128) + 1, 5);
            if mul_u128_le(lhs_a, p255_11, p8190_5, i_11) {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        lut[i] = lo;
        i += 1;
    }
    lut
}

/// Builds `round(255 * (j / 4095)^(5/11))` for `j in 0..=4095` with exact 0-ULP integer math.
const fn build_linear_to_srgb() -> [u8; 4096] {
    let p4095_5 = pow_u128(4095, 5);
    let p510_11 = pow_u128(510, 11);
    let mut lut = [0u8; 4096];
    let mut s = 0u16;
    let mut s_pow = 1u128; // (2 * 0 + 1)^11
    let mut j = 1usize;
    while j < 4096 {
        let j_5 = pow_u128(j as u128, 5);
        while s < 255 && mul_u128_le(s_pow, p4095_5, p510_11, j_5) {
            s += 1;
            s_pow = pow_u128(2 * (s as u128) + 1, 11);
        }
        lut[j] = s as u8;
        j += 1;
    }
    lut
}

/// Exact division-free `diff / 4095` for `0 <= diff <= 256 * 4095` (`1_048_320`).
#[inline]
const fn div4095_exact(diff: u32) -> u32 {
    (diff + 1 + (diff >> 12)) >> 12
}

/// Exact division-free `v / 255` for `0 <= v <= 4095 * 255 + 127` (`1_044_352`).
#[inline]
const fn div255_linear_exact(v: u32) -> u32 {
    // ceil(2^32 / 255) = 16_843_010 (`0x0101_0102`); exact for all v <= 1_044_352.
    ((v as u64 * 0x0101_0102) >> 32) as u32
}

/// Blends glyph foreground `fg` over opaque background `bg` with coverage `alpha` (`0..=255`)
/// in 12-bit linear light (`gamma = 2.2`), always returning an opaque (`0xFF`) [`Color`].
///
/// Fast-paths `alpha == 0` -> `bg` and `alpha == 255` -> opaque `fg`. When drawing dark text
/// onto a lighter background (`fg_lum < bg_lum`), applies subtle contrast-proportional stem
/// darkening so thin light-mode stems stay crisp and weight-matched with dark mode.
#[inline]
pub fn blend_glyph_linear_srgb(bg: Color, fg: Color, alpha: u8) -> Color {
    if alpha == 0 {
        return bg;
    }
    if alpha == 255 {
        return Color::rgb(fg.r, fg.g, fg.b);
    }

    let bg_r = u32::from(SRGB_TO_LINEAR[bg.r as usize]);
    let bg_g = u32::from(SRGB_TO_LINEAR[bg.g as usize]);
    let bg_b = u32::from(SRGB_TO_LINEAR[bg.b as usize]);

    let fg_r = u32::from(SRGB_TO_LINEAR[fg.r as usize]);
    let fg_g = u32::from(SRGB_TO_LINEAR[fg.g as usize]);
    let fg_b = u32::from(SRGB_TO_LINEAR[fg.b as usize]);

    // BT.709 linear luminance (weights sum to 256): apply subtle monotonic stem darkening
    // only for dark-on-light glyphs, tapering smoothly to zero at alpha 0, 255, and low contrast.
    let bg_lum = 54 * bg_r + 183 * bg_g + 19 * bg_b;
    let fg_lum = 54 * fg_r + 183 * fg_g + 19 * fg_b;

    let mut eff_a = u32::from(alpha);
    if fg_lum < bg_lum {
        let contrast = div4095_exact(bg_lum - fg_lum); // 0..=256
        let boost = (contrast * 96) >> 8; // 0..=96
        let delta = (boost * eff_a * (255 - eff_a)) >> 16;
        eff_a = (eff_a + delta).min(255);
    }

    let inv_a = 255 - eff_a;
    let out_r = div255_linear_exact(fg_r * eff_a + bg_r * inv_a + 127).min(4095) as usize;
    let out_g = div255_linear_exact(fg_g * eff_a + bg_g * inv_a + 127).min(4095) as usize;
    let out_b = div255_linear_exact(fg_b * eff_a + bg_b * inv_a + 127).min(4095) as usize;

    Color::rgb(
        LINEAR_TO_SRGB[out_r],
        LINEAR_TO_SRGB[out_g],
        LINEAR_TO_SRGB[out_b],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blend_glyph_linear_srgb_ref(bg: Color, fg: Color, alpha: u8) -> Color {
        if alpha == 0 {
            return bg;
        }
        if alpha == 255 {
            return Color::rgb(fg.r, fg.g, fg.b);
        }
        let bg_r = u32::from(SRGB_TO_LINEAR[bg.r as usize]);
        let bg_g = u32::from(SRGB_TO_LINEAR[bg.g as usize]);
        let bg_b = u32::from(SRGB_TO_LINEAR[bg.b as usize]);
        let fg_r = u32::from(SRGB_TO_LINEAR[fg.r as usize]);
        let fg_g = u32::from(SRGB_TO_LINEAR[fg.g as usize]);
        let fg_b = u32::from(SRGB_TO_LINEAR[fg.b as usize]);
        let bg_lum = 54 * bg_r + 183 * bg_g + 19 * bg_b;
        let fg_lum = 54 * fg_r + 183 * fg_g + 19 * fg_b;
        let mut eff_a = u32::from(alpha);
        if fg_lum < bg_lum {
            let contrast = (bg_lum - fg_lum) / 4095;
            let boost = (contrast * 96) >> 8;
            let delta = (boost * eff_a * (255 - eff_a)) >> 16;
            eff_a = (eff_a + delta).min(255);
        }
        let inv_a = 255 - eff_a;
        let out_r = ((fg_r * eff_a + bg_r * inv_a + 127) / 255).min(4095) as usize;
        let out_g = ((fg_g * eff_a + bg_g * inv_a + 127) / 255).min(4095) as usize;
        let out_b = ((fg_b * eff_a + bg_b * inv_a + 127) / 255).min(4095) as usize;
        Color::rgb(
            LINEAR_TO_SRGB[out_r],
            LINEAR_TO_SRGB[out_g],
            LINEAR_TO_SRGB[out_b],
        )
    }

    #[test]
    fn fixed_point_div4095_and_div255_are_bit_exact_across_full_domain() {
        for diff in 0..=(256 * 4095) {
            assert_eq!(div4095_exact(diff), diff / 4095, "diff={diff}");
        }
        for v in 0..=(4095 * 255 + 127) {
            assert_eq!(div255_linear_exact(v), v / 255, "v={v}");
        }
        // Check end-to-end blend_glyph_linear_srgb across representative grayscale & color sweeps.
        for bg_v in (0..=255u8).step_by(5) {
            for fg_v in (0..=255u8).step_by(5) {
                let bg = Color::rgb(bg_v, bg_v.wrapping_mul(3), bg_v.wrapping_add(17));
                let fg = Color::rgb(fg_v, fg_v.wrapping_mul(5), fg_v.wrapping_add(41));
                for a in 0..=255u8 {
                    assert_eq!(
                        blend_glyph_linear_srgb(bg, fg, a),
                        blend_glyph_linear_srgb_ref(bg, fg, a),
                        "bg={bg:?} fg={fg:?} a={a}"
                    );
                }
            }
        }
    }
}
