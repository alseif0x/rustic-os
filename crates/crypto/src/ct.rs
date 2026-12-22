// SPDX-License-Identifier: Apache-2.0
//! Constant-time byte comparison helpers used across cryptographic primitives.

/// Returns `true` if `a` and `b` have equal length and identical contents,
/// comparing every byte without short-circuiting on mismatches.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Returns `true` if every byte in `bytes` is zero, scanning all bytes.
pub(crate) fn ct_is_zero(bytes: &[u8]) -> bool {
    let mut acc = 0u8;
    for &b in bytes {
        acc |= b;
    }
    acc == 0
}
