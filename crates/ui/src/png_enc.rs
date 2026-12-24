// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` ISO/IEC 15948 PNG encoder with
//! RFC 1950 `zlib` framing and RFC 1951 fixed-Huffman LZ77 compression.

use alloc::vec;
use alloc::vec::Vec;

use crate::surface::Surface;

const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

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

/// Encodes an 8-bit RGB24 pixel buffer (`rgb.len() == width * height * 3`) into a valid PNG image.
pub fn encode_rgb_png(width: u32, height: u32, rgb: &[u8]) -> Option<Vec<u8>> {
    if width == 0 || height == 0 {
        return None;
    }
    let row_bytes = (width as usize).checked_mul(3)?;
    let expected = row_bytes.checked_mul(height as usize)?;
    if rgb.len() != expected {
        return None;
    }

    // Apply PNG Sub filter (filter type 1) to maximize zero runs across flat UI spans.
    let stride = row_bytes + 1;
    let mut filtered = Vec::with_capacity(stride.checked_mul(height as usize)?);
    for y in 0..height as usize {
        let row = &rgb[y * row_bytes..(y + 1) * row_bytes];
        filtered.push(1u8); // Filter type 1: Sub
        for x in 0..row_bytes {
            let left = if x >= 3 { row[x - 3] } else { 0 };
            filtered.push(row[x].wrapping_sub(left));
        }
    }

    let zlib = encode_zlib(&filtered);
    let mut out = Vec::with_capacity(64 + zlib.len());
    out.extend_from_slice(&PNG_SIGNATURE);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 2; // color type: Truecolor RGB
    ihdr[10] = 0; // compression: DEFLATE
    ihdr[11] = 0; // filter: adaptive
    ihdr[12] = 0; // interlace: none
    write_png_chunk(&mut out, b"IHDR", &ihdr);
    write_png_chunk(&mut out, b"IDAT", &zlib);
    write_png_chunk(&mut out, b"IEND", &[]);
    Some(out)
}

/// Encodes a [`Surface`] into a standard RGB24 PNG image, returning `(width, height, png_bytes)`.
///
/// When `max_bytes` is `Some(cap)` and the full-resolution compressed PNG exceeds `cap`
/// (for instance, noisy non-repeating pixels exceeding a fixed IPC buffer), the encoder
/// downsamples cleanly by 2x (and 4x if still needed) so a valid PNG always fits within `cap`.
pub fn encode_surface_png(
    surface: &Surface,
    max_bytes: Option<usize>,
) -> Option<(u32, u32, Vec<u8>)> {
    let w = surface.width();
    let h = surface.height();
    if w == 0 || h == 0 {
        return None;
    }
    for shift in [0u32, 1u32, 2u32] {
        let step = 1u32 << shift;
        let out_w = (w / step).max(1);
        let out_h = (h / step).max(1);
        let mut rgb = Vec::with_capacity((out_w as usize) * (out_h as usize) * 3);
        let pixels = surface.pixels();
        for dy in 0..out_h {
            let sy = (dy * step).min(h - 1) as usize;
            let row_base = sy * (w as usize);
            for dx in 0..out_w {
                let sx = (dx * step).min(w - 1) as usize;
                let px = pixels[row_base + sx];
                rgb.push(((px >> 16) & 0xFF) as u8);
                rgb.push(((px >> 8) & 0xFF) as u8);
                rgb.push((px & 0xFF) as u8);
            }
        }
        let png = encode_rgb_png(out_w, out_h, &rgb)?;
        if max_bytes.is_none_or(|cap| png.len() <= cap) {
            return Some((out_w, out_h, png));
        }
    }
    None
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let crc_start = out.len();
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_ieee(&out[crc_start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn encode_zlib(data: &[u8]) -> Vec<u8> {
    let deflated = deflate_fixed_or_stored(data);
    let mut out = Vec::with_capacity(2 + deflated.len() + 4);
    out.push(0x78); // CMF: DEFLATE, 32 KiB window
    out.push(0x01); // FLG: FCHECK satisfies (0x78*256 + 0x01) % 31 == 0
    out.extend_from_slice(&deflated);
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

fn deflate_fixed_or_stored(data: &[u8]) -> Vec<u8> {
    let fixed = deflate_fixed_lz77(data);
    // Stored fallback guarantees we never expand incompressible data beyond 5B/64KiB overhead.
    let stored_overhead = data.len() + ((data.len() / 65_535) + 1) * 5;
    if fixed.len() <= stored_overhead {
        fixed
    } else {
        deflate_stored(data)
    }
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
        let nlen16 = !len16;
        out.extend_from_slice(&len16.to_le_bytes());
        out.extend_from_slice(&nlen16.to_le_bytes());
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

    let mut bw = BitWriter::with_capacity((data.len() / 4).max(64));
    // BFINAL = 1, BTYPE = 01 (fixed Huffman) -> 3 bits: 0b011 = 3.
    bw.write_bits(0b011, 3);

    let mut head = vec![-1i32; HASH_SIZE];
    let n = data.len();
    let mut pos = 0usize;

    while pos < n {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;

        if pos + 3 <= n {
            // Fast RLE check at distance 1 (dominates Sub-filtered PNG scanlines).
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

    bw.write_lit_len(256); // End of block
    bw.finish()
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in data {
        s1 = (s1 + u32::from(b)) % MOD;
        s2 = (s2 + s1) % MOD;
    }
    (s2 << 16) | s1
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::color::Color;
    use crate::surface::Rect;

    #[test]
    fn encodes_valid_png_chunks_and_compresses_desktop_surface() {
        let mut surface = Surface::new(640, 400, Color::DESKTOP_BG);
        surface.fill_rect(Rect::new(40, 30, 260, 180), Color::WINDOW_BG);
        surface.fill_rect(Rect::new(40, 30, 260, 24), Color::TITLE_ACTIVE);
        surface.fill_rect(Rect::new(0, 376, 640, 24), Color::STATUS_BG);

        let (w, h, png) = encode_surface_png(&surface, Some(128 * 1024)).expect("encode png");
        assert_eq!((w, h), (640, 400));
        assert!(png.starts_with(&PNG_SIGNATURE));
        assert_eq!(&png[12..16], b"IHDR");
        assert!(png.ends_with(b"IEND\xAE\x42\x60\x82"));
        // 640*400*3 = 768 KiB raw RGB; LZ77+Sub should compress dramatically under 16 KiB.
        assert!(
            png.len() < 16 * 1024,
            "expected high desktop PNG compression, got {} bytes",
            png.len()
        );
    }

    #[test]
    fn downscales_when_max_bytes_is_tight() {
        let mut surface = Surface::new(160, 100, Color::DESKTOP_BG);
        // Fill with pseudo-random noisy pixels to stress size cap.
        let mut x = 0x1234_5678u32;
        for y in 0..100i32 {
            for px in 0..160i32 {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                surface.set_pixel(px, y, Color::rgb(x as u8, (x >> 8) as u8, (x >> 16) as u8));
            }
        }
        let full = encode_surface_png(&surface, None).expect("full");
        let capped = encode_surface_png(&surface, Some(full.2.len() / 2)).expect("capped");
        assert!(capped.2.len() <= full.2.len() / 2);
        assert!(capped.0 < 160);
    }
}
