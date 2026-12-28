// SPDX-License-Identifier: Apache-2.0
//! LSB-first HID report bit-field extraction.

/// Extracts an unsigned bit field (`1..=32` bits) at `bit_offset` (LSB-first) from `report`.
pub fn extract_unsigned(report: &[u8], bit_offset: usize, bit_size: u8) -> u32 {
    if bit_size == 0 || bit_size > 32 {
        return 0;
    }
    let mut val = 0u32;
    for b in 0..usize::from(bit_size) {
        let abs_bit = bit_offset + b;
        let byte_idx = abs_bit / 8;
        if byte_idx >= report.len() {
            break;
        }
        let bit = (report[byte_idx] >> (abs_bit % 8)) & 1;
        val |= u32::from(bit) << b;
    }
    val
}

/// Extracts a two's-complement signed bit field (`1..=32` bits) at `bit_offset`.
pub fn extract_signed(report: &[u8], bit_offset: usize, bit_size: u8) -> i32 {
    let raw = extract_unsigned(report, bit_offset, bit_size);
    if bit_size == 0 || bit_size >= 32 {
        return raw as i32;
    }
    let sign_bit = 1u32 << (bit_size - 1);
    if (raw & sign_bit) != 0 {
        let mask = !((1u32 << bit_size) - 1);
        (raw | mask) as i32
    } else {
        raw as i32
    }
}
