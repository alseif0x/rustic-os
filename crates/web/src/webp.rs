// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` + `#![forbid(unsafe_code)]` RFC 9649 WebP (`VP8L` lossless
//! RGBA and `VP8X` extended container) image decoder for `rustic-web`.
//!
//! Implements the complete WebP Lossless (`VP8L`) bitstream specification:
//! canonical prefix-code (Huffman) trees (simple 1/2-symbol and normal
//! code-length-encoded), meta-prefix entropy images, hash color cache, LZ77
//! backward references with 2D spatial distance mapping, and all 4 lossless
//! transforms (`Predictor`, `Color`, `SubtractGreen`, and `ColorIndexing`).

use alloc::vec;
use alloc::vec::Vec;

use crate::error::WebError;
use crate::image::{DecodedImage, MAX_IMAGE_DIM};

const VP8L_SIGNATURE: u8 = 0x2f;
const NUM_LITERAL_CODES: usize = 256;
const NUM_LENGTH_CODES: usize = 24;
const NUM_DISTANCE_CODES: usize = 40;
const CODE_LENGTH_CODES: usize = 19;
const MAX_CODE_LEN: usize = 15;
const MAX_TRANSFORMS: usize = 4;

/// RFC 9649 Section 4.2.2 code-length-code permutation order.
const CODE_LENGTH_ORDER: [usize; CODE_LENGTH_CODES] = [
    17, 18, 0, 1, 2, 3, 4, 5, 16, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
];

/// RFC 9649 Section 4.2.2 120-entry 2D spatial distance lookup table `(dx, dy)`.
const DISTANCE_MAP: [(i8, i8); 120] = [
    (0, 1),
    (1, 0),
    (1, 1),
    (-1, 1),
    (0, 2),
    (2, 0),
    (1, 2),
    (-1, 2),
    (2, 1),
    (-2, 1),
    (2, 2),
    (-2, 2),
    (0, 3),
    (3, 0),
    (1, 3),
    (-1, 3),
    (3, 1),
    (-3, 1),
    (2, 3),
    (-2, 3),
    (3, 2),
    (-3, 2),
    (0, 4),
    (4, 0),
    (1, 4),
    (-1, 4),
    (4, 1),
    (-4, 1),
    (3, 3),
    (-3, 3),
    (2, 4),
    (-2, 4),
    (4, 2),
    (-4, 2),
    (0, 5),
    (3, 4),
    (-3, 4),
    (4, 3),
    (-4, 3),
    (5, 0),
    (1, 5),
    (-1, 5),
    (5, 1),
    (-5, 1),
    (2, 5),
    (-2, 5),
    (5, 2),
    (-5, 2),
    (4, 4),
    (-4, 4),
    (3, 5),
    (-3, 5),
    (5, 3),
    (-5, 3),
    (0, 6),
    (6, 0),
    (1, 6),
    (-1, 6),
    (6, 1),
    (-6, 1),
    (2, 6),
    (-2, 6),
    (6, 2),
    (-6, 2),
    (4, 5),
    (-4, 5),
    (5, 4),
    (-5, 4),
    (3, 6),
    (-3, 6),
    (6, 3),
    (-6, 3),
    (0, 7),
    (7, 0),
    (1, 7),
    (-1, 7),
    (5, 5),
    (-5, 5),
    (7, 1),
    (-7, 1),
    (4, 6),
    (-4, 6),
    (6, 4),
    (-6, 4),
    (2, 7),
    (-2, 7),
    (7, 2),
    (-7, 2),
    (3, 7),
    (-3, 7),
    (7, 3),
    (-7, 3),
    (5, 6),
    (-5, 6),
    (6, 5),
    (-6, 5),
    (8, 0),
    (4, 7),
    (-4, 7),
    (7, 4),
    (-7, 4),
    (8, 1),
    (8, 2),
    (6, 6),
    (-6, 6),
    (8, 3),
    (5, 7),
    (-5, 7),
    (7, 5),
    (-7, 5),
    (8, 4),
    (6, 7),
    (-6, 7),
    (7, 6),
    (-7, 6),
    (8, 5),
    (7, 7),
    (-7, 7),
    (8, 6),
    (8, 7),
];

/// Returns `true` if `bytes` begins with an RFC 9649 RIFF WEBP container signature.
pub fn is_webp(bytes: &[u8]) -> bool {
    bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP"
}

/// Decodes a RIFF WEBP (`VP8L` lossless or `VP8X` containing `VP8L`) image into ARGB8888.
pub fn decode_webp(bytes: &[u8]) -> Result<DecodedImage, WebError> {
    if !is_webp(bytes) {
        return Err(WebError::InvalidImage("not a WebP RIFF container"));
    }
    let riff_size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    let end = riff_size.saturating_add(8).min(bytes.len());
    let mut pos = 12usize;
    let mut vp8l_chunk: Option<&[u8]> = None;

    while pos.saturating_add(8) <= end {
        let fourcc = &bytes[pos..pos + 4];
        let clen = u32::from_le_bytes([
            bytes[pos + 4],
            bytes[pos + 5],
            bytes[pos + 6],
            bytes[pos + 7],
        ]) as usize;
        pos += 8;
        let cend = pos
            .checked_add(clen)
            .ok_or(WebError::InvalidImage("WebP chunk overflow"))?;
        if cend > bytes.len() {
            return Err(WebError::InvalidImage("truncated WebP chunk"));
        }
        let payload = &bytes[pos..cend];
        if fourcc == b"VP8L" {
            vp8l_chunk = Some(payload);
            break;
        }
        // RIFF chunks are padded to even byte boundaries.
        pos = cend + (clen & 1);
    }

    let vp8l = vp8l_chunk.ok_or(WebError::InvalidImage(
        "WebP container missing VP8L lossless bitstream",
    ))?;
    decode_vp8l(vp8l)
}

/// Little-endian LSB-first bitstream reader matching RFC 9649 Section 4.
struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bits_in_buf: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        let mut r = Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bits_in_buf: 0,
        };
        r.fill();
        r
    }

    #[inline]
    fn fill(&mut self) {
        while self.bits_in_buf <= 56 && self.byte_pos < self.data.len() {
            self.bit_buf |= u64::from(self.data[self.byte_pos]) << self.bits_in_buf;
            self.byte_pos += 1;
            self.bits_in_buf += 8;
        }
    }

    #[inline]
    fn read_bits(&mut self, n: u32) -> Result<u32, WebError> {
        if n == 0 {
            return Ok(0);
        }
        if self.bits_in_buf < n {
            self.fill();
            if self.bits_in_buf < n {
                return Err(WebError::InvalidImage("unexpected EOF in VP8L bitstream"));
            }
        }
        let mask = (1u64 << n) - 1;
        let val = (self.bit_buf & mask) as u32;
        self.bit_buf >>= n;
        self.bits_in_buf -= n;
        Ok(val)
    }

    #[inline]
    fn peek_bits(&mut self, n: u32) -> u32 {
        if self.bits_in_buf < n {
            self.fill();
        }
        let mask = (1u64 << n) - 1;
        (self.bit_buf & mask) as u32
    }

    #[inline]
    fn consume(&mut self, n: u32) -> Result<(), WebError> {
        if self.bits_in_buf < n {
            self.fill();
            if self.bits_in_buf < n {
                return Err(WebError::InvalidImage("unexpected EOF in VP8L bitstream"));
            }
        }
        self.bit_buf >>= n;
        self.bits_in_buf -= n;
        Ok(())
    }
}

/// Canonical prefix-code lookup table for VP8L symbols (max code length 15 bits).
#[derive(Clone, Debug)]
enum PrefixCode {
    Single(u16),
    Table {
        /// `(code_reversed, bit_len, symbol)` grouped via 8-bit primary table + fallback list.
        fast: Vec<(u16, u8)>, // 256 entries for <=8-bit codes: (sym, len) where len=0 means slow path
        slow: Vec<(u16, u8, u16)>, // (lsb_first_code, bit_len, sym) for 9..=15-bit codes
    },
}

impl PrefixCode {
    fn from_code_lengths(lengths: &[u8]) -> Result<Self, WebError> {
        let mut counts = [0u32; MAX_CODE_LEN + 1];
        let mut nonzero = 0usize;
        let mut single_sym = 0u16;
        for (sym, &len) in lengths.iter().enumerate() {
            if usize::from(len) > MAX_CODE_LEN {
                return Err(WebError::InvalidImage("VP8L Huffman code length > 15"));
            }
            if len > 0 {
                counts[usize::from(len)] += 1;
                nonzero += 1;
                single_sym = sym as u16;
            }
        }
        if nonzero == 0 {
            return Ok(Self::Single(0));
        }
        if nonzero == 1 {
            return Ok(Self::Single(single_sym));
        }

        let mut next_code = [0u32; MAX_CODE_LEN + 1];
        let mut code = 0u32;
        for bits in 1..=MAX_CODE_LEN {
            code = (code + counts[bits - 1]) << 1;
            next_code[bits] = code;
        }
        // RFC 9649 completeness check: code + counts[15] must equal 1 << 15 for full tree.
        if code + counts[MAX_CODE_LEN] > (1u32 << MAX_CODE_LEN) {
            return Err(WebError::InvalidImage("over-subscribed VP8L Huffman tree"));
        }

        let mut fast = vec![(0u16, 0u8); 256];
        let mut slow = Vec::new();
        for (sym, &len) in lengths.iter().enumerate() {
            if len == 0 {
                continue;
            }
            let c = next_code[usize::from(len)];
            next_code[usize::from(len)] += 1;
            let rev = reverse_bits(c as u16, len);
            if len <= 8 {
                let step = 1usize << len;
                let mut idx = usize::from(rev);
                while idx < 256 {
                    fast[idx] = (sym as u16, len);
                    idx += step;
                }
            } else {
                slow.push((rev, len, sym as u16));
            }
        }
        Ok(Self::Table { fast, slow })
    }

    #[inline]
    fn decode(&self, r: &mut BitReader<'_>) -> Result<u16, WebError> {
        match self {
            Self::Single(sym) => Ok(*sym),
            Self::Table { fast, slow } => {
                let peek8 = r.peek_bits(8) as usize;
                let (sym, len) = fast[peek8];
                if len > 0 {
                    r.consume(u32::from(len))?;
                    return Ok(sym);
                }
                let peek15 = r.peek_bits(15) as u16;
                for &(code, blen, s) in slow {
                    let mask = (1u16 << blen) - 1;
                    if (peek15 & mask) == code {
                        r.consume(u32::from(blen))?;
                        return Ok(s);
                    }
                }
                Err(WebError::InvalidImage("invalid VP8L Huffman code"))
            }
        }
    }
}

#[inline]
fn reverse_bits(mut v: u16, len: u8) -> u16 {
    let mut out = 0u16;
    for _ in 0..len {
        out = (out << 1) | (v & 1);
        v >>= 1;
    }
    out
}

/// One group of 5 VP8L prefix-code trees (green+len+cache, red, blue, alpha, distance).
#[derive(Clone, Debug)]
struct PrefixGroup {
    green: PrefixCode,
    red: PrefixCode,
    blue: PrefixCode,
    alpha: PrefixCode,
    dist: PrefixCode,
}

#[derive(Clone, Debug)]
enum Transform {
    Predictor { bits: u32, data: Vec<u32> },
    Color { bits: u32, data: Vec<u32> },
    SubtractGreen,
    ColorIndexing { width_bits: u32, palette: Vec<u32> },
}

#[inline]
fn subsample_size(dim: u32, bits: u32) -> u32 {
    let mask = (1u32 << bits) - 1;
    (dim + mask) >> bits
}

fn decode_vp8l(data: &[u8]) -> Result<DecodedImage, WebError> {
    if data.len() < 5 || data[0] != VP8L_SIGNATURE {
        return Err(WebError::InvalidImage("invalid VP8L signature"));
    }
    let mut r = BitReader::new(&data[1..]);
    let width = r.read_bits(14)? + 1;
    let height = r.read_bits(14)? + 1;
    let _alpha_is_used = r.read_bits(1)?;
    let version = r.read_bits(3)?;
    if version != 0 {
        return Err(WebError::InvalidImage("unsupported VP8L version"));
    }
    if width == 0 || height == 0 || width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
        return Err(WebError::ImageTooLarge);
    }

    let mut cur_width = width;
    let mut transforms: Vec<Transform> = Vec::new();
    let mut seen_mask = 0u8;

    while r.read_bits(1)? == 1 {
        if transforms.len() >= MAX_TRANSFORMS {
            return Err(WebError::InvalidImage("too many VP8L transforms"));
        }
        let ttype = r.read_bits(2)?;
        let bit = 1u8 << ttype;
        if (seen_mask & bit) != 0 {
            return Err(WebError::InvalidImage("duplicate VP8L transform"));
        }
        seen_mask |= bit;

        match ttype {
            0 => {
                // Predictor transform
                let size_bits = r.read_bits(3)? + 2;
                let bw = subsample_size(cur_width, size_bits);
                let bh = subsample_size(height, size_bits);
                let tdata = decode_image_data(&mut r, bw, bh, false)?;
                transforms.push(Transform::Predictor {
                    bits: size_bits,
                    data: tdata,
                });
            }
            1 => {
                // Color transform
                let size_bits = r.read_bits(3)? + 2;
                let bw = subsample_size(cur_width, size_bits);
                let bh = subsample_size(height, size_bits);
                let tdata = decode_image_data(&mut r, bw, bh, false)?;
                transforms.push(Transform::Color {
                    bits: size_bits,
                    data: tdata,
                });
            }
            2 => {
                transforms.push(Transform::SubtractGreen);
            }
            3 => {
                // Color Indexing (palette) transform
                let palette_size = (r.read_bits(8)? + 1) as usize;
                let raw_pal = decode_image_data(&mut r, palette_size as u32, 1, false)?;
                let mut palette = Vec::with_capacity(palette_size);
                let mut prev = 0u32;
                for &delta in &raw_pal {
                    prev = add_argb_bytes(prev, delta);
                    palette.push(prev);
                }
                let width_bits = if palette_size <= 2 {
                    3
                } else if palette_size <= 4 {
                    2
                } else if palette_size <= 16 {
                    1
                } else {
                    0
                };
                cur_width = subsample_size(cur_width, width_bits);
                transforms.push(Transform::ColorIndexing {
                    width_bits,
                    palette,
                });
            }
            _ => unreachable!(),
        }
    }

    let mut pixels = decode_image_data(&mut r, cur_width, height, true)?;

    // Apply inverse transforms in reverse order per RFC 9649 Section 3.
    let mut w = cur_width;
    for tf in transforms.into_iter().rev() {
        match tf {
            Transform::SubtractGreen => inverse_subtract_green(&mut pixels),
            Transform::Color { bits, data } => {
                inverse_color_transform(&mut pixels, w, height, bits, &data)
            }
            Transform::Predictor { bits, data } => {
                inverse_predictor_transform(&mut pixels, w, height, bits, &data);
            }
            Transform::ColorIndexing {
                width_bits,
                palette,
            } => {
                pixels = inverse_color_indexing(&pixels, w, width, height, width_bits, &palette);
                w = width;
            }
        }
    }

    Ok(DecodedImage {
        width,
        height,
        pixels_argb: pixels,
    })
}

fn read_prefix_code(r: &mut BitReader<'_>, alphabet_size: usize) -> Result<PrefixCode, WebError> {
    let is_simple = r.read_bits(1)?;
    if is_simple == 1 {
        let num_symbols = r.read_bits(1)? + 1;
        let is_first_8bits = r.read_bits(1)?;
        let sym0 = r.read_bits(if is_first_8bits == 1 { 8 } else { 1 })? as usize;
        if sym0 >= alphabet_size {
            return Err(WebError::InvalidImage("VP8L simple symbol out of range"));
        }
        if num_symbols == 1 {
            return Ok(PrefixCode::Single(sym0 as u16));
        }
        let sym1 = r.read_bits(8)? as usize;
        if sym1 >= alphabet_size {
            return Err(WebError::InvalidImage("VP8L simple symbol 2 out of range"));
        }
        let mut lengths = vec![0u8; alphabet_size];
        lengths[sym0] = 1;
        lengths[sym1] = 1;
        return PrefixCode::from_code_lengths(&lengths);
    }

    let num_code_lengths = (r.read_bits(4)? + 4) as usize;
    if num_code_lengths > CODE_LENGTH_CODES {
        return Err(WebError::InvalidImage("invalid VP8L code length count"));
    }
    let mut cl_lengths = [0u8; CODE_LENGTH_CODES];
    for &sym in CODE_LENGTH_ORDER.iter().take(num_code_lengths) {
        cl_lengths[sym] = r.read_bits(3)? as u8;
    }
    let cl_code = PrefixCode::from_code_lengths(&cl_lengths)?;

    let max_symbol = if r.read_bits(1)? == 1 {
        let len_nbits = 2 + 2 * r.read_bits(3)?;
        let ms = (2 + r.read_bits(len_nbits)?) as usize;
        if ms > alphabet_size {
            return Err(WebError::InvalidImage("VP8L max_symbol exceeds alphabet"));
        }
        ms
    } else {
        alphabet_size
    };

    let mut lengths = vec![0u8; alphabet_size];
    let mut prev_len = 8u8;
    let mut sym = 0usize;
    let mut remaining = max_symbol;
    while sym < alphabet_size && remaining > 0 {
        remaining -= 1;
        let code = cl_code.decode(r)?;
        match code {
            0..=15 => {
                lengths[sym] = code as u8;
                sym += 1;
                if code != 0 {
                    prev_len = code as u8;
                }
            }
            16 => {
                let repeat = (r.read_bits(2)? + 3) as usize;
                if sym + repeat > alphabet_size {
                    return Err(WebError::InvalidImage("VP8L RLE16 overflow"));
                }
                for slot in &mut lengths[sym..sym + repeat] {
                    *slot = prev_len;
                }
                sym += repeat;
            }
            17 => {
                let repeat = (r.read_bits(3)? + 3) as usize;
                if sym + repeat > alphabet_size {
                    return Err(WebError::InvalidImage("VP8L RLE17 overflow"));
                }
                sym += repeat;
            }
            18 => {
                let repeat = (r.read_bits(7)? + 11) as usize;
                if sym + repeat > alphabet_size {
                    return Err(WebError::InvalidImage("VP8L RLE18 overflow"));
                }
                sym += repeat;
            }
            _ => return Err(WebError::InvalidImage("invalid VP8L code-length symbol")),
        }
    }
    PrefixCode::from_code_lengths(&lengths)
}

fn read_prefix_group(
    r: &mut BitReader<'_>,
    color_cache_size: usize,
) -> Result<PrefixGroup, WebError> {
    let green = read_prefix_code(r, NUM_LITERAL_CODES + NUM_LENGTH_CODES + color_cache_size)?;
    let red = read_prefix_code(r, NUM_LITERAL_CODES)?;
    let blue = read_prefix_code(r, NUM_LITERAL_CODES)?;
    let alpha = read_prefix_code(r, NUM_LITERAL_CODES)?;
    let dist = read_prefix_code(r, NUM_DISTANCE_CODES)?;
    Ok(PrefixGroup {
        green,
        red,
        blue,
        alpha,
        dist,
    })
}

#[inline]
fn decode_lz77_prefix(r: &mut BitReader<'_>, prefix_code: usize) -> Result<usize, WebError> {
    if prefix_code < 4 {
        return Ok(prefix_code + 1);
    }
    let extra_bits = ((prefix_code - 2) >> 1) as u32;
    if extra_bits > 24 {
        return Err(WebError::InvalidImage("VP8L LZ77 prefix overflow"));
    }
    let offset = (2 + (prefix_code & 1)) << extra_bits;
    let extra = r.read_bits(extra_bits)? as usize;
    Ok(offset + extra + 1)
}

fn decode_image_data(
    r: &mut BitReader<'_>,
    width: u32,
    height: u32,
    allow_meta: bool,
) -> Result<Vec<u32>, WebError> {
    let color_cache_bits = if r.read_bits(1)? == 1 {
        let b = r.read_bits(4)?;
        if !(1..=11).contains(&b) {
            return Err(WebError::InvalidImage("invalid VP8L color cache bits"));
        }
        b
    } else {
        0
    };
    let color_cache_size = if color_cache_bits > 0 {
        1usize << color_cache_bits
    } else {
        0
    };
    let mut color_cache = vec![0u32; color_cache_size];

    let mut meta_bits = 0u32;
    let mut meta_w = 0u32;
    let mut meta_image: Vec<u32> = Vec::new();
    let mut num_groups = 1usize;

    if allow_meta && r.read_bits(1)? == 1 {
        meta_bits = r.read_bits(3)? + 2;
        meta_w = subsample_size(width, meta_bits);
        let meta_h = subsample_size(height, meta_bits);
        meta_image = decode_image_data(r, meta_w, meta_h, false)?;
        let mut max_g = 0usize;
        for &px in &meta_image {
            let g = ((px >> 8) & 0xffff) as usize;
            if g > max_g {
                max_g = g;
            }
        }
        num_groups = max_g + 1;
        if num_groups > 4096 {
            return Err(WebError::InvalidImage("too many VP8L prefix groups"));
        }
    }

    let mut groups = Vec::with_capacity(num_groups);
    for _ in 0..num_groups {
        groups.push(read_prefix_group(r, color_cache_size)?);
    }

    let total = (width as usize)
        .checked_mul(height as usize)
        .ok_or(WebError::ImageTooLarge)?;
    let mut out = vec![0u32; total];
    let w = width as usize;
    let mut idx = 0usize;

    while idx < total {
        let group = if meta_image.is_empty() {
            &groups[0]
        } else {
            let x = (idx % w) as u32;
            let y = (idx / w) as u32;
            let midx = ((y >> meta_bits) * meta_w + (x >> meta_bits)) as usize;
            let g = ((meta_image[midx] >> 8) & 0xffff) as usize;
            &groups[g]
        };

        let sym = usize::from(group.green.decode(r)?);
        if sym < NUM_LITERAL_CODES {
            let red = u32::from(group.red.decode(r)?);
            let blue = u32::from(group.blue.decode(r)?);
            let alpha = u32::from(group.alpha.decode(r)?);
            let argb = (alpha << 24) | (red << 16) | ((sym as u32) << 8) | blue;
            out[idx] = argb;
            if color_cache_bits > 0 {
                let hash = (argb.wrapping_mul(0x1e35_a7bd)) >> (32 - color_cache_bits);
                color_cache[hash as usize] = argb;
            }
            idx += 1;
        } else if sym < NUM_LITERAL_CODES + NUM_LENGTH_CODES {
            let len = decode_lz77_prefix(r, sym - NUM_LITERAL_CODES)?;
            let dist_sym = usize::from(group.dist.decode(r)?);
            let dist_code = decode_lz77_prefix(r, dist_sym)?;
            let dist = if dist_code <= 120 {
                let (dx, dy) = DISTANCE_MAP[dist_code - 1];
                (i64::from(dy) * (w as i64) + i64::from(dx)).max(1) as usize
            } else {
                dist_code - 120
            };
            if dist == 0 || dist > idx || idx + len > total {
                return Err(WebError::InvalidImage(
                    "VP8L LZ77 back-reference out of bounds",
                ));
            }
            for _ in 0..len {
                let px = out[idx - dist];
                out[idx] = px;
                if color_cache_bits > 0 {
                    let hash = (px.wrapping_mul(0x1e35_a7bd)) >> (32 - color_cache_bits);
                    color_cache[hash as usize] = px;
                }
                idx += 1;
            }
        } else {
            let cidx = sym - (NUM_LITERAL_CODES + NUM_LENGTH_CODES);
            if cidx >= color_cache.len() {
                return Err(WebError::InvalidImage(
                    "VP8L color cache index out of range",
                ));
            }
            let argb = color_cache[cidx];
            out[idx] = argb;
            idx += 1;
        }
    }

    Ok(out)
}

#[inline]
fn add_argb_bytes(a: u32, b: u32) -> u32 {
    let aa = ((a >> 24).wrapping_add(b >> 24)) & 0xff;
    let rr = (((a >> 16) & 0xff).wrapping_add((b >> 16) & 0xff)) & 0xff;
    let gg = (((a >> 8) & 0xff).wrapping_add((b >> 8) & 0xff)) & 0xff;
    let bb = ((a & 0xff).wrapping_add(b & 0xff)) & 0xff;
    (aa << 24) | (rr << 16) | (gg << 8) | bb
}

fn inverse_subtract_green(pixels: &mut [u32]) {
    for px in pixels.iter_mut() {
        let a = *px & 0xff00_0000;
        let g = (*px >> 8) & 0xff;
        let r = (((*px >> 16) & 0xff).wrapping_add(g)) & 0xff;
        let b = ((*px & 0xff).wrapping_add(g)) & 0xff;
        *px = a | (r << 16) | (g << 8) | b;
    }
}

#[inline]
fn color_transform_delta(t: i8, c: i8) -> i32 {
    (i32::from(t) * i32::from(c)) >> 5
}

fn inverse_color_transform(pixels: &mut [u32], width: u32, height: u32, bits: u32, data: &[u32]) {
    let bw = subsample_size(width, bits) as usize;
    let w = width as usize;
    for y in 0..(height as usize) {
        let row_t = (y >> bits) * bw;
        for x in 0..w {
            let c = data[row_t + (x >> bits)];
            let green_to_red = (c & 0xff) as i8;
            let green_to_blue = ((c >> 8) & 0xff) as i8;
            let red_to_blue = ((c >> 16) & 0xff) as i8;

            let px = pixels[y * w + x];
            let a = px & 0xff00_0000;
            let mut r = ((px >> 16) & 0xff) as i32;
            let g = ((px >> 8) & 0xff) as i32;
            let mut b = (px & 0xff) as i32;

            r = (r + color_transform_delta(green_to_red, g as i8)) & 0xff;
            b = (b + color_transform_delta(green_to_blue, g as i8)) & 0xff;
            b = (b + color_transform_delta(red_to_blue, r as i8)) & 0xff;
            pixels[y * w + x] = a | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32);
        }
    }
}

#[inline]
fn avg2(a: u32, b: u32) -> u32 {
    let mut out = 0u32;
    for shift in [0, 8, 16, 24] {
        let ca = (a >> shift) & 0xff;
        let cb = (b >> shift) & 0xff;
        out |= ((ca + cb) >> 1) << shift;
    }
    out
}

#[inline]
fn clamp_add_sub_full(a: u32, b: u32, c: u32) -> u32 {
    let mut out = 0u32;
    for shift in [0, 8, 16, 24] {
        let ca = ((a >> shift) & 0xff) as i32;
        let cb = ((b >> shift) & 0xff) as i32;
        let cc = ((c >> shift) & 0xff) as i32;
        let v = (ca + cb - cc).clamp(0, 255) as u32;
        out |= v << shift;
    }
    out
}

#[inline]
fn clamp_add_sub_half(a: u32, b: u32) -> u32 {
    let mut out = 0u32;
    for shift in [0, 8, 16, 24] {
        let ca = ((a >> shift) & 0xff) as i32;
        let cb = ((b >> shift) & 0xff) as i32;
        let v = (ca + (ca - cb) / 2).clamp(0, 255) as u32;
        out |= v << shift;
    }
    out
}

#[inline]
fn select_pred(l: u32, t: u32, tl: u32) -> u32 {
    let mut pl = 0i32;
    let mut pt = 0i32;
    for shift in [0, 8, 16, 24] {
        let cl = ((l >> shift) & 0xff) as i32;
        let ct = ((t >> shift) & 0xff) as i32;
        let ctl = ((tl >> shift) & 0xff) as i32;
        let p = cl + ct - ctl;
        pl += (p - cl).abs();
        pt += (p - ct).abs();
    }
    if pl < pt { l } else { t }
}

fn inverse_predictor_transform(
    pixels: &mut [u32],
    width: u32,
    height: u32,
    bits: u32,
    data: &[u32],
) {
    let w = width as usize;
    let h = height as usize;
    if w == 0 || h == 0 {
        return;
    }
    // Pixel (0, 0) predicts opaque black (0xFF000000).
    pixels[0] = add_argb_bytes(pixels[0], 0xff00_0000);
    // Top row (y = 0, x > 0) predicts left pixel.
    for x in 1..w {
        pixels[x] = add_argb_bytes(pixels[x], pixels[x - 1]);
    }
    let bw = subsample_size(width, bits) as usize;
    for y in 1..h {
        let row = y * w;
        // Left column (x = 0) predicts top pixel.
        pixels[row] = add_argb_bytes(pixels[row], pixels[row - w]);
        let row_t = (y >> bits) * bw;
        for x in 1..w {
            let mode = (data[row_t + (x >> bits)] >> 8) & 0xff;
            let l = pixels[row + x - 1];
            let t = pixels[row - w + x];
            let tl = pixels[row - w + x - 1];
            let tr = if x + 1 < w {
                pixels[row - w + x + 1]
            } else {
                pixels[row]
            };
            let pred = match mode {
                0 => 0xff00_0000,
                1 => l,
                2 => t,
                3 => tr,
                4 => tl,
                5 => avg2(avg2(l, tr), t),
                6 => avg2(l, tl),
                7 => avg2(l, t),
                8 => avg2(tl, t),
                9 => avg2(t, tr),
                10 => avg2(avg2(l, tl), avg2(t, tr)),
                11 => select_pred(l, t, tl),
                12 => clamp_add_sub_full(l, t, tl),
                13 => clamp_add_sub_half(avg2(l, t), tl),
                _ => 0xff00_0000,
            };
            pixels[row + x] = add_argb_bytes(pixels[row + x], pred);
        }
    }
}

fn inverse_color_indexing(
    packed: &[u32],
    packed_w: u32,
    full_w: u32,
    height: u32,
    width_bits: u32,
    palette: &[u32],
) -> Vec<u32> {
    let pw = packed_w as usize;
    let fw = full_w as usize;
    let h = height as usize;
    let mut out = vec![0u32; fw * h];
    let bits_per_pixel = 8u32 >> width_bits;
    let mask = (1u32 << bits_per_pixel) - 1;
    let per_packed = 1usize << width_bits;

    for y in 0..h {
        let src_row = y * pw;
        let dst_row = y * fw;
        for x in 0..fw {
            let green = (packed[src_row + (x >> width_bits)] >> 8) & 0xff;
            let sub = x & (per_packed - 1);
            let idx = ((green >> (sub as u32 * bits_per_pixel)) & mask) as usize;
            out[dst_row + x] = palette.get(idx).copied().unwrap_or(0);
        }
    }
    out
}
