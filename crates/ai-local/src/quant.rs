// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` fixed-point Q8 (`i8`/`i32`) quantized linear algebra primitives.
//!
//! Zero floating-point instructions are used anywhere in this module so inference
//! runs identically across host tests and `x86_64-unknown-none` Ring-3 targets.

/// Default right-shift applied when requantizing `i32` hidden accumulators to `i8`.
pub const Q8_ACT_SHIFT: u32 = 7;

/// Integer `exp(-x)` lookup table scaled by `1024`, indexed by `x = idx / 8.0` for `idx in 0..=64`.
///
/// Exact values: `round(1024.0 * exp(-idx / 8.0))`.
const EXP_NEG_LUT: [u32; 65] = [
    1024, 904, 798, 704, 621, 548, 484, 427, // 0..8   (x = 0.000 .. 0.875)
    377, 333, 293, 259, 229, 202, 178, 157, // 8..16  (x = 1.000 .. 1.875)
    139, 122, 108, 95, 84, 74, 65, 58, // 16..24 (x = 2.000 .. 2.875)
    51, 45, 40, 35, 31, 27, 24, 21, // 24..32 (x = 3.000 .. 3.875)
    19, 17, 15, 13, 11, 10, 9, 8, // 32..40 (x = 4.000 .. 4.875)
    7, 6, 5, 5, 4, 4, 3, 3, // 40..48 (x = 5.000 .. 5.875)
    3, 2, 2, 2, 2, 1, 1, 1, // 48..56 (x = 6.000 .. 6.875)
    1, 1, 1, 1, 1, 1, 1, 1, // 56..64 (x = 7.000 .. 7.875)
    0, // 64     (x >= 8.0)
];

/// Overflow-safe signed 8-bit dot product accumulated in `i32`.
pub fn dot_i8(a: &[i8], b: &[i8]) -> i32 {
    let n = a.len().min(b.len());
    let mut acc: i32 = 0;
    let mut i = 0;
    while i < n {
        let prod = i32::from(a[i]) * i32::from(b[i]);
        acc = acc.saturating_add(prod);
        i += 1;
    }
    acc
}

/// Executes a row-major quantized Q8 matrix-vector multiply-accumulate:
/// `out[r] = bias[r] + dot(weights[r * in_dim .. (r + 1) * in_dim], input[..in_dim])`.
///
/// Returns the exact multiply-accumulate (MAC) operation count executed.
pub fn matvec_q8(
    weights: &[i8],
    bias: &[i32],
    input: &[i8],
    out: &mut [i32],
    in_dim: usize,
    out_dim: usize,
) -> usize {
    let rows = out_dim.min(out.len()).min(bias.len());
    let cols = in_dim.min(input.len());
    let mut macs = 0usize;
    let mut r = 0;
    while r < rows {
        let row_start = r.saturating_mul(in_dim);
        let row_end = row_start.saturating_add(cols);
        if row_end <= weights.len() {
            let dot = dot_i8(&weights[row_start..row_end], &input[..cols]);
            out[r] = bias[r].saturating_add(dot);
            macs = macs.saturating_add(cols);
        } else {
            out[r] = bias[r];
        }
        r += 1;
    }
    macs
}

/// Applies ReLU (`max(0, x)`) and fixed-point arithmetic right shift to requantize
/// `i32` layer accumulators back into signed `i8` activations (`0..=127`).
pub fn relu_requantize_i8(acc: &[i32], out: &mut [i8], shift: u32) {
    let clamped_shift = shift.min(30);
    let n = acc.len().min(out.len());
    let mut i = 0;
    while i < n {
        let v = acc[i];
        if v <= 0 {
            out[i] = 0;
        } else {
            let scaled = v >> clamped_shift;
            out[i] = scaled.min(i32::from(i8::MAX)) as i8;
        }
        i += 1;
    }
}

/// Deterministic zero-float integer softmax over `logits` with positive integer `temp_step`.
///
/// Returns `(best_index, confidence_pct)` where `confidence_pct` is in `0..=100`,
/// and writes per-class rounded percentage scores into `probs_out` (up to its length).
pub fn integer_softmax_pct(logits: &[i32], temp_step: i64, probs_out: &mut [u8]) -> (usize, u8) {
    if logits.is_empty() {
        return (0, 0);
    }
    let step = temp_step.max(1);
    let mut best_idx = 0usize;
    let mut max_logit = logits[0];
    let mut i = 1;
    while i < logits.len() {
        if logits[i] > max_logit {
            max_logit = logits[i];
            best_idx = i;
        }
        i += 1;
    }

    let mut weights = [0u64; 16];
    let count = logits.len().min(weights.len());
    let mut sum: u64 = 0;
    let mut j = 0;
    while j < count {
        let diff = (i64::from(max_logit) - i64::from(logits[j])).max(0);
        let lut_idx = (diff / step).min(64) as usize;
        let w = u64::from(EXP_NEG_LUT[lut_idx]);
        weights[j] = w;
        sum = sum.saturating_add(w);
        j += 1;
    }

    if sum == 0 {
        return (best_idx, 0);
    }

    let out_len = count.min(probs_out.len());
    let mut k = 0;
    while k < out_len {
        let pct = ((weights[k].saturating_mul(100) + sum / 2) / sum).min(100) as u8;
        probs_out[k] = pct;
        k += 1;
    }
    let best_pct = ((weights[best_idx].saturating_mul(100) + sum / 2) / sum).min(100) as u8;
    (best_idx, best_pct)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dot_product_is_exact_and_overflow_safe() {
        assert_eq!(dot_i8(&[2, -3, 4], &[5, 6, -7]), 10 - 18 - 28);
        assert_eq!(dot_i8(&[127, 127], &[127, 127]), 2 * 127 * 127);
        assert_eq!(dot_i8(&[-128, -128], &[-128, -128]), 2 * 128 * 128);
        assert_eq!(dot_i8(&[], &[]), 0);
    }

    #[test]
    fn matvec_q8_computes_exact_outputs_and_mac_count() {
        let w: [i8; 6] = [1, 2, 3, -1, 4, -2];
        let b: [i32; 2] = [10, -5];
        let x: [i8; 3] = [3, -2, 5];
        let mut out = [0i32; 2];
        let macs = matvec_q8(&w, &b, &x, &mut out, 3, 2);
        assert_eq!(macs, 6);
        assert_eq!(out[0], 10 + (3 - 4 + 15));
        assert_eq!(out[1], -5 + (-3 - 8 - 10));
    }

    #[test]
    fn relu_requantize_clamps_negatives_and_saturates_to_i8_max() {
        let acc = [-5000, -1, 0, 128, 640, 100_000, i32::MAX, i32::MIN];
        let mut out = [0i8; 8];
        relu_requantize_i8(&acc, &mut out, Q8_ACT_SHIFT);
        assert_eq!(out, [0, 0, 0, 1, 5, 127, 127, 0]);
    }

    #[test]
    fn integer_softmax_produces_valid_ordered_confidence() {
        let mut probs = [0u8; 4];
        let (idx, pct) = integer_softmax_pct(&[100, 5000, 100, 100], 256, &mut probs);
        assert_eq!(idx, 1);
        assert!((75..=100).contains(&pct), "unexpected pct={pct}");
        assert_eq!(probs[1], pct);
        assert!(probs[1] > probs[0] && probs[0] == probs[2]);

        let (strong_idx, strong_pct) = integer_softmax_pct(&[100, 8000, 100, 100], 256, &mut probs);
        assert_eq!(strong_idx, 1);
        assert!(strong_pct >= 90, "unexpected strong_pct={strong_pct}");

        // Extreme logits must never overflow or divide by zero.
        let (ext_idx, ext_pct) =
            integer_softmax_pct(&[i32::MIN, i32::MAX, 0, i32::MIN], 256, &mut probs);
        assert_eq!(ext_idx, 1);
        assert_eq!(ext_pct, 100);
    }
}
