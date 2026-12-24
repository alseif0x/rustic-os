// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` RFC 1951 `DEFLATE` and RFC 1952 `gzip`
//! compressor paired with [`crate::inflate`].

use alloc::vec;
use alloc::vec::Vec;

use crate::inflate::crc32_ieee;

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];

const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];

const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// Compresses `data` into a raw RFC 1951 DEFLATE stream using fixed-Huffman LZ77
/// with automatic stored-block fallback for incompressible payloads.
pub fn deflate_raw(data: &[u8]) -> Vec<u8> {
    let fixed = deflate_fixed_lz77(data);
    let stored_limit = data.len() + ((data.len() / 65_535) + 1) * 5;
    if fixed.len() <= stored_limit {
        fixed
    } else {
        deflate_stored(data)
    }
}

/// Compresses `data` into a standard RFC 1952 `gzip` container (`ID1=0x1f`, `ID2=0x8b`,
/// `CM=8`, CRC-32 IEEE trailer, and `ISIZE` mod 2^32).
pub fn deflate_gzip(data: &[u8]) -> Vec<u8> {
    let body = deflate_raw(data);
    let mut out = Vec::with_capacity(10 + body.len() + 8);
    out.extend_from_slice(&[
        0x1F, 0x8B, // gzip magic
        0x08, // CM = DEFLATE
        0x00, // FLG = none
        0x00, 0x00, 0x00, 0x00, // MTIME = 0 (deterministic)
        0x00, // XFL
        0x03, // OS = Unix
    ]);
    out.extend_from_slice(&body);
    out.extend_from_slice(&crc32_ieee(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

fn deflate_stored(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 16);
    if data.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]);
        return out;
    }
    let mut pos = 0usize;
    while pos < data.len() {
        let chunk_len = (data.len() - pos).min(65_535);
        let is_final = pos + chunk_len == data.len();
        out.push(u8::from(is_final));
        let len16 = chunk_len as u16;
        out.extend_from_slice(&len16.to_le_bytes());
        out.extend_from_slice(&(!len16).to_le_bytes());
        out.extend_from_slice(&data[pos..pos + chunk_len]);
        pos += chunk_len;
    }
    out
}

struct BitWriter {
    out: Vec<u8>,
    bit_buf: u32,
    bit_count: u8,
}

impl BitWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            out: Vec::with_capacity(cap),
            bit_buf: 0,
            bit_count: 0,
        }
    }

    #[inline]
    fn write_bits(&mut self, value: u32, count: u8) {
        self.bit_buf |= value << self.bit_count;
        self.bit_count += count;
        while self.bit_count >= 8 {
            self.out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
        }
    }

    #[inline]
    fn write_huffman_msb(&mut self, code: u16, bits: u8) {
        let mut rev = 0u32;
        for i in 0..bits {
            if (code >> (bits - 1 - i)) & 1 != 0 {
                rev |= 1u32 << i;
            }
        }
        self.write_bits(rev, bits);
    }

    #[inline]
    fn write_lit_len(&mut self, sym: u16) {
        if sym <= 143 {
            self.write_huffman_msb(0x0030 + sym, 8);
        } else if sym <= 255 {
            self.write_huffman_msb(0x0190 + (sym - 144), 9);
        } else if sym <= 279 {
            self.write_huffman_msb(sym - 256, 7);
        } else {
            self.write_huffman_msb(0x00C0 + (sym - 280), 8);
        }
    }

    #[inline]
    fn write_match(&mut self, length: usize, distance: usize) {
        let len_u16 = length as u16;
        let mut l_idx = 0usize;
        while l_idx + 1 < LEN_BASE.len() && LEN_BASE[l_idx + 1] <= len_u16 {
            l_idx += 1;
        }
        self.write_lit_len(257 + l_idx as u16);
        let l_extra = LEN_EXTRA[l_idx];
        if l_extra > 0 {
            self.write_bits(u32::from(len_u16 - LEN_BASE[l_idx]), l_extra);
        }

        let dist_u16 = distance as u16;
        let mut d_idx = 0usize;
        while d_idx + 1 < DIST_BASE.len() && DIST_BASE[d_idx + 1] <= dist_u16 {
            d_idx += 1;
        }
        self.write_huffman_msb(d_idx as u16, 5);
        let d_extra = DIST_EXTRA[d_idx];
        if d_extra > 0 {
            self.write_bits(u32::from(dist_u16 - DIST_BASE[d_idx]), d_extra);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bit_count > 0 {
            self.out.push((self.bit_buf & 0xFF) as u8);
        }
        self.out
    }
}

#[inline]
fn hash3(b0: u8, b1: u8, b2: u8) -> usize {
    let v = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
    (v.wrapping_mul(2_654_435_761u32) >> 20) as usize
}

fn deflate_fixed_lz77(data: &[u8]) -> Vec<u8> {
    const HASH_SIZE: usize = 4096;
    const MAX_DIST: usize = 32_768;
    const MAX_LEN: usize = 258;

    let mut bw = BitWriter::with_capacity((data.len() / 2).max(32));
    bw.write_bits(0b011, 3); // BFINAL=1, BTYPE=01

    let mut head = vec![-1i32; HASH_SIZE];
    let n = data.len();
    let mut pos = 0usize;

    while pos < n {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;

        if pos + 3 <= n {
            if pos >= 1 && data[pos - 1] == data[pos] {
                let mut l = 0usize;
                let max_l = MAX_LEN.min(n - pos);
                let byte = data[pos];
                while l < max_l && data[pos + l] == byte {
                    l += 1;
                }
                if l >= 3 {
                    best_len = l;
                    best_dist = 1;
                }
            }

            let h = hash3(data[pos], data[pos + 1], data[pos + 2]);
            let prev = head[h];
            head[h] = pos as i32;

            if best_len < MAX_LEN && prev >= 0 {
                let cand = prev as usize;
                let dist = pos - cand;
                if (1..=MAX_DIST).contains(&dist) {
                    let max_l = MAX_LEN.min(n - pos);
                    let mut l = 0usize;
                    while l < max_l && data[cand + l] == data[pos + l] {
                        l += 1;
                    }
                    if l >= 3 && l > best_len {
                        best_len = l;
                        best_dist = dist;
                    }
                }
            }
        }

        if best_len >= 3 {
            bw.write_match(best_len, best_dist);
            let next_pos = pos + best_len;
            if best_dist == 1 && best_len > 8 {
                let tail_start = next_pos.saturating_sub(3);
                for k in tail_start..next_pos {
                    if k + 3 <= n {
                        head[hash3(data[k], data[k + 1], data[k + 2])] = k as i32;
                    }
                }
            } else {
                for k in (pos + 1)..next_pos {
                    if k + 3 <= n {
                        head[hash3(data[k], data[k + 1], data[k + 2])] = k as i32;
                    }
                }
            }
            pos = next_pos;
        } else {
            bw.write_lit_len(u16::from(data[pos]));
            pos += 1;
        }
    }

    bw.write_lit_len(256);
    bw.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inflate::{InflateError, inflate_gzip, inflate_raw};

    #[test]
    fn deflate_raw_and_gzip_roundtrip_text_empty_and_binary() {
        let empty = deflate_gzip(&[]);
        assert_eq!(inflate_gzip(&empty, 1024), Ok(Vec::new()));

        let text = b"RusticOS M44 pure no_std gzip compression test! ".repeat(64);
        let raw = deflate_raw(&text);
        assert!(raw.len() < text.len() / 5);
        assert_eq!(inflate_raw(&raw, 64 * 1024), Ok(text.clone()));

        let gz = deflate_gzip(&text);
        assert!(gz.starts_with(&[0x1F, 0x8B, 0x08]));
        assert_eq!(inflate_gzip(&gz, 64 * 1024), Ok(text));

        // Corrupt CRC must be rejected.
        let mut bad = gz.clone();
        let last = bad.len() - 5;
        bad[last] ^= 0xFF;
        assert_eq!(
            inflate_gzip(&bad, 64 * 1024),
            Err(InflateError::ChecksumMismatch)
        );
    }
}
