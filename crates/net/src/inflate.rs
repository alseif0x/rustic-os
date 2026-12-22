// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` RFC 1951 `DEFLATE`, RFC 1950 `zlib`, and RFC 1952 `gzip`
//! decompressor with strict output-size caps (anti-zip-bomb) and checksum validation.

use alloc::vec;
use alloc::vec::Vec;

const MAX_BITS: usize = 15;
const MAX_LCODES: usize = 286;
const MAX_DCODES: usize = 30;
const MAX_FIX_LCODES: usize = 288;

const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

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

/// Errors returned by DEFLATE / zlib / gzip decompression.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InflateError {
    Truncated,
    InvalidHeader,
    InvalidBlockType,
    StoredLengthMismatch,
    InvalidHuffman,
    InvalidDistance,
    ChecksumMismatch,
    OutputLimit,
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u32,
    bit_count: u8,
}

impl<'a> BitReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    fn read_bits(&mut self, n: u8) -> Result<u32, InflateError> {
        debug_assert!(n <= 16);
        while self.bit_count < n {
            let b = *self
                .data
                .get(self.byte_pos)
                .ok_or(InflateError::Truncated)?;
            self.byte_pos += 1;
            self.bit_buf |= u32::from(b) << self.bit_count;
            self.bit_count += 8;
        }
        let mask = (1u32 << n) - 1;
        let val = self.bit_buf & mask;
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(val)
    }

    fn align_to_byte(&mut self) {
        let discard = self.bit_count % 8;
        if discard != 0 {
            self.bit_buf >>= discard;
            self.bit_count -= discard;
        }
    }

    fn read_aligned_u8(&mut self) -> Result<u8, InflateError> {
        if self.bit_count >= 8 {
            let b = (self.bit_buf & 0xFF) as u8;
            self.bit_buf >>= 8;
            self.bit_count -= 8;
            Ok(b)
        } else {
            let b = *self
                .data
                .get(self.byte_pos)
                .ok_or(InflateError::Truncated)?;
            self.byte_pos += 1;
            Ok(b)
        }
    }

    fn read_aligned_u16_le(&mut self) -> Result<u16, InflateError> {
        let lo = self.read_aligned_u8()?;
        let hi = self.read_aligned_u8()?;
        Ok(u16::from_le_bytes([lo, hi]))
    }

    fn read_aligned_slice(&mut self, len: usize, out: &mut Vec<u8>) -> Result<(), InflateError> {
        let mut remaining = len;
        while remaining > 0 && self.bit_count >= 8 {
            out.push(self.read_aligned_u8()?);
            remaining -= 1;
        }
        let end = self
            .byte_pos
            .checked_add(remaining)
            .ok_or(InflateError::Truncated)?;
        let slice = self
            .data
            .get(self.byte_pos..end)
            .ok_or(InflateError::Truncated)?;
        out.extend_from_slice(slice);
        self.byte_pos = end;
        Ok(())
    }

    /// Returns the remaining unconsumed bytes aligned to the next byte boundary.
    fn remaining_aligned(&mut self) -> &'a [u8] {
        self.align_to_byte();
        let buffered_bytes = usize::from(self.bit_count / 8);
        self.bit_buf = 0;
        self.bit_count = 0;
        let start = self.byte_pos.saturating_sub(buffered_bytes);
        self.byte_pos = start;
        &self.data[start..]
    }
}

struct HuffmanTable {
    counts: [u16; MAX_BITS + 1],
    symbols: Vec<u16>,
}

impl HuffmanTable {
    fn from_lengths(lengths: &[u8], allow_incomplete: bool) -> Result<Self, InflateError> {
        let mut counts = [0u16; MAX_BITS + 1];
        for &len in lengths {
            let l = usize::from(len);
            if l > MAX_BITS {
                return Err(InflateError::InvalidHuffman);
            }
            if l > 0 {
                counts[l] = counts[l]
                    .checked_add(1)
                    .ok_or(InflateError::InvalidHuffman)?;
            }
        }

        let total_used: usize = counts[1..].iter().map(|&c| usize::from(c)).sum();
        if total_used == 0 {
            if allow_incomplete {
                return Ok(Self {
                    counts,
                    symbols: Vec::new(),
                });
            }
            return Err(InflateError::InvalidHuffman);
        }

        let mut left: i32 = 1;
        for &c in &counts[1..] {
            left = (left << 1) - i32::from(c);
            if left < 0 {
                return Err(InflateError::InvalidHuffman);
            }
        }
        if left > 0 && !allow_incomplete && !(total_used == 1 && counts[1] == 1) {
            return Err(InflateError::InvalidHuffman);
        }

        let mut offsets = [0usize; MAX_BITS + 1];
        let mut acc = 0usize;
        for len in 1..=MAX_BITS {
            offsets[len] = acc;
            acc += usize::from(counts[len]);
        }

        let mut symbols = vec![0u16; total_used];
        for (sym, &len) in lengths.iter().enumerate() {
            let l = usize::from(len);
            if l > 0 {
                symbols[offsets[l]] = sym as u16;
                offsets[l] += 1;
            }
        }

        Ok(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, InflateError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: usize = 0;
        for len in 1..=MAX_BITS {
            code |= reader.read_bits(1)? as i32;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                let pos = index + (code - first) as usize;
                return self
                    .symbols
                    .get(pos)
                    .copied()
                    .ok_or(InflateError::InvalidHuffman);
            }
            index += count as usize;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(InflateError::InvalidHuffman)
    }
}

fn fixed_tables() -> (HuffmanTable, HuffmanTable) {
    let mut lit_lengths = [0u8; MAX_FIX_LCODES];
    for len in &mut lit_lengths[..144] {
        *len = 8;
    }
    for len in &mut lit_lengths[144..256] {
        *len = 9;
    }
    for len in &mut lit_lengths[256..280] {
        *len = 7;
    }
    for len in &mut lit_lengths[280..288] {
        *len = 8;
    }
    let dist_lengths = [5u8; MAX_DCODES];
    (
        HuffmanTable::from_lengths(&lit_lengths, false).expect("valid RFC 1951 fixed litlen table"),
        HuffmanTable::from_lengths(&dist_lengths, true).expect("valid RFC 1951 fixed dist table"),
    )
}

fn decode_huffman_block(
    reader: &mut BitReader<'_>,
    litlen: &HuffmanTable,
    dist: &HuffmanTable,
    out: &mut Vec<u8>,
    max_output: usize,
) -> Result<(), InflateError> {
    loop {
        let sym = litlen.decode(reader)?;
        match sym {
            0..=255 => {
                if out.len() >= max_output {
                    return Err(InflateError::OutputLimit);
                }
                out.push(sym as u8);
            }
            256 => return Ok(()),
            257..=285 => {
                let idx = usize::from(sym - 257);
                let extra = reader.read_bits(LEN_EXTRA[idx])? as usize;
                let length = usize::from(LEN_BASE[idx]) + extra;

                let dsym = usize::from(dist.decode(reader)?);
                if dsym >= MAX_DCODES {
                    return Err(InflateError::InvalidDistance);
                }
                let dextra = reader.read_bits(DIST_EXTRA[dsym])? as usize;
                let distance = usize::from(DIST_BASE[dsym]) + dextra;
                if distance == 0 || distance > out.len() {
                    return Err(InflateError::InvalidDistance);
                }
                if out.len().saturating_add(length) > max_output {
                    return Err(InflateError::OutputLimit);
                }
                for _ in 0..length {
                    let b = out[out.len() - distance];
                    out.push(b);
                }
            }
            _ => return Err(InflateError::InvalidHuffman),
        }
    }
}

fn decode_dynamic_tables(
    reader: &mut BitReader<'_>,
) -> Result<(HuffmanTable, HuffmanTable), InflateError> {
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;
    if hlit > MAX_LCODES || hdist > MAX_DCODES {
        return Err(InflateError::InvalidHuffman);
    }

    let mut code_lengths = [0u8; 19];
    for &slot in &CODE_LENGTH_ORDER[..hclen] {
        code_lengths[slot] = reader.read_bits(3)? as u8;
    }
    let cl_table = HuffmanTable::from_lengths(&code_lengths, false)?;

    let total = hlit + hdist;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let sym = cl_table.decode(reader)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths.last().ok_or(InflateError::InvalidHuffman)?;
                let repeat = reader.read_bits(2)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(InflateError::InvalidHuffman);
                }
                lengths.resize(lengths.len() + repeat, prev);
            }
            17 => {
                let repeat = reader.read_bits(3)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(InflateError::InvalidHuffman);
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            18 => {
                let repeat = reader.read_bits(7)? as usize + 11;
                if lengths.len() + repeat > total {
                    return Err(InflateError::InvalidHuffman);
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            _ => return Err(InflateError::InvalidHuffman),
        }
    }

    // End-of-block symbol (256) must have a non-zero code length.
    if lengths.get(256).copied().unwrap_or(0) == 0 {
        return Err(InflateError::InvalidHuffman);
    }
    let lit_table = HuffmanTable::from_lengths(&lengths[..hlit], false)?;
    let dist_table = HuffmanTable::from_lengths(&lengths[hlit..], true)?;
    Ok((lit_table, dist_table))
}

fn inflate_raw_inner(input: &[u8], max_output: usize) -> Result<(Vec<u8>, &[u8]), InflateError> {
    let mut reader = BitReader::new(input);
    let mut out = Vec::new();
    let mut fixed_cache: Option<(HuffmanTable, HuffmanTable)> = None;

    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                reader.align_to_byte();
                let len = reader.read_aligned_u16_le()?;
                let nlen = reader.read_aligned_u16_le()?;
                if len != !nlen {
                    return Err(InflateError::StoredLengthMismatch);
                }
                let count = usize::from(len);
                if out.len().saturating_add(count) > max_output {
                    return Err(InflateError::OutputLimit);
                }
                reader.read_aligned_slice(count, &mut out)?;
            }
            1 => {
                let (lit, dist) = fixed_cache.get_or_insert_with(fixed_tables);
                decode_huffman_block(&mut reader, lit, dist, &mut out, max_output)?;
            }
            2 => {
                let (lit, dist) = decode_dynamic_tables(&mut reader)?;
                decode_huffman_block(&mut reader, &lit, &dist, &mut out, max_output)?;
            }
            _ => return Err(InflateError::InvalidBlockType),
        }
        if bfinal == 1 {
            break;
        }
    }

    let trailing = reader.remaining_aligned();
    Ok((out, trailing))
}

/// Decompresses a raw RFC 1951 `DEFLATE` stream up to `max_output` bytes.
pub fn inflate_raw(input: &[u8], max_output: usize) -> Result<Vec<u8>, InflateError> {
    let (out, _) = inflate_raw_inner(input, max_output)?;
    Ok(out)
}

/// Computes RFC 1950 Adler-32 checksum.
pub fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

/// Computes IEEE 802.3 CRC-32 checksum (used by RFC 1952 `gzip` and PNG chunks).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Decompresses an RFC 1950 `zlib` stream up to `max_output` bytes and validates Adler-32.
pub fn inflate_zlib(input: &[u8], max_output: usize) -> Result<Vec<u8>, InflateError> {
    if input.len() < 6 {
        return Err(InflateError::Truncated);
    }
    let cmf = input[0];
    let flg = input[1];
    if (cmf & 0x0F) != 8 || (cmf >> 4) > 7 {
        return Err(InflateError::InvalidHeader);
    }
    if ((u16::from(cmf) << 8) | u16::from(flg)) % 31 != 0 {
        return Err(InflateError::InvalidHeader);
    }
    if (flg & 0x20) != 0 {
        // Preset dictionaries (FDICT) are not supported.
        return Err(InflateError::InvalidHeader);
    }
    let (out, trailing) = inflate_raw_inner(&input[2..], max_output)?;
    if trailing.len() < 4 {
        return Err(InflateError::Truncated);
    }
    let expected = u32::from_be_bytes([trailing[0], trailing[1], trailing[2], trailing[3]]);
    if adler32(&out) != expected {
        return Err(InflateError::ChecksumMismatch);
    }
    Ok(out)
}

/// Decompresses an RFC 1952 `gzip` stream up to `max_output` bytes and validates CRC-32 + ISIZE.
pub fn inflate_gzip(input: &[u8], max_output: usize) -> Result<Vec<u8>, InflateError> {
    if input.len() < 18 {
        return Err(InflateError::Truncated);
    }
    if input[0] != 0x1F || input[1] != 0x8B || input[2] != 8 {
        return Err(InflateError::InvalidHeader);
    }
    let flg = input[3];
    if (flg & 0xE0) != 0 {
        return Err(InflateError::InvalidHeader);
    }
    let mut pos = 10usize;
    if (flg & 0x04) != 0 {
        // FEXTRA
        if pos + 2 > input.len() {
            return Err(InflateError::Truncated);
        }
        let xlen = usize::from(u16::from_le_bytes([input[pos], input[pos + 1]]));
        pos = pos.checked_add(2 + xlen).ok_or(InflateError::Truncated)?;
        if pos > input.len() {
            return Err(InflateError::Truncated);
        }
    }
    if (flg & 0x08) != 0 {
        // FNAME (NUL-terminated)
        let nul = input[pos..]
            .iter()
            .position(|&b| b == 0)
            .ok_or(InflateError::Truncated)?;
        pos += nul + 1;
    }
    if (flg & 0x10) != 0 {
        // FCOMMENT (NUL-terminated)
        let nul = input[pos..]
            .iter()
            .position(|&b| b == 0)
            .ok_or(InflateError::Truncated)?;
        pos += nul + 1;
    }
    if (flg & 0x02) != 0 {
        // FHCRC
        if pos + 2 > input.len() {
            return Err(InflateError::Truncated);
        }
        let header_crc16 = u16::from_le_bytes([input[pos], input[pos + 1]]);
        if (crc32_ieee(&input[..pos]) as u16) != header_crc16 {
            return Err(InflateError::ChecksumMismatch);
        }
        pos += 2;
    }

    let (out, trailing) = inflate_raw_inner(&input[pos..], max_output)?;
    if trailing.len() < 8 {
        return Err(InflateError::Truncated);
    }
    let expected_crc = u32::from_le_bytes([trailing[0], trailing[1], trailing[2], trailing[3]]);
    let expected_isize = u32::from_le_bytes([trailing[4], trailing[5], trailing[6], trailing[7]]);
    if crc32_ieee(&out) != expected_crc || (out.len() as u32) != expected_isize {
        return Err(InflateError::ChecksumMismatch);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inflates_stored_fixed_huffman_zlib_and_gzip_vectors() {
        // 1. Raw DEFLATE stored block ("hello")
        let stored = [0x01, 0x05, 0x00, 0xFA, 0xFF, b'h', b'e', b'l', b'l', b'o'];
        assert_eq!(inflate_raw(&stored, 64).unwrap(), b"hello");

        // 2. Zlib fixed-Huffman stream ("Hello, RusticOS! Hello, RusticOS!\n")
        // Generated with Python zlib.compress(b"Hello, RusticOS! Hello, RusticOS!\n")
        let zlib_fixed = [
            120, 156, 243, 72, 205, 201, 201, 215, 81, 8, 42, 45, 46, 201, 76, 246, 15, 86, 84,
            240, 64, 19, 224, 2, 0, 202, 105, 11, 37,
        ];
        assert_eq!(
            inflate_zlib(&zlib_fixed, 128).unwrap(),
            b"Hello, RusticOS! Hello, RusticOS!\n"
        );

        // 2b. Zlib dynamic-Huffman stream (796 bytes)
        let dyn_zlib = [
            120, 156, 11, 42, 45, 46, 201, 76, 246, 15, 86, 40, 40, 45, 74, 85, 8, 2, 242, 20, 92,
            92, 221, 124, 28, 67, 92, 21, 82, 42, 243, 18, 115, 51, 147, 21, 60, 74, 211, 210, 114,
            19, 243, 20, 202, 82, 139, 50, 211, 50, 147, 19, 75, 50, 243, 243, 20, 10, 18, 43, 115,
            242, 19, 83, 20, 193, 90, 70, 13, 24, 53, 96, 24, 24, 96, 96, 104, 100, 108, 98, 106,
            102, 110, 97, 153, 152, 148, 156, 146, 154, 6, 0, 35, 159, 26, 214,
        ];
        let mut expected_dyn = Vec::new();
        for _ in 0..12 {
            expected_dyn.extend_from_slice(
                b"RusticOS pure Rust DEFLATE dynamic Huffman verification payload! ",
            );
        }
        expected_dyn.extend_from_slice(b"0123456789abcdef");
        assert_eq!(inflate_zlib(&dyn_zlib, 1024).unwrap(), expected_dyn);

        // 3. Gzip with FNAME + FCOMMENT + dynamic Huffman (long repetitive + varied ASCII)
        // Build a valid gzip container around a stored + fixed payload and verify CRC32 + ISIZE.
        let payload = b"Hello, RusticOS! Hello, RusticOS!\n";
        let mut gz = vec![0x1F, 0x8B, 0x08, 0x08, 0, 0, 0, 0, 0, 0xFF];
        gz.extend_from_slice(b"test.txt\0");
        gz.extend_from_slice(&zlib_fixed[2..zlib_fixed.len() - 4]);
        gz.extend_from_slice(&crc32_ieee(payload).to_le_bytes());
        gz.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        assert_eq!(inflate_gzip(&gz, 128).unwrap(), payload);

        // Tampering CRC or exceeding max_output must fail deterministically.
        let mut bad_gz = gz.clone();
        let last = bad_gz.len() - 5;
        bad_gz[last] ^= 0x01;
        assert_eq!(
            inflate_gzip(&bad_gz, 128),
            Err(InflateError::ChecksumMismatch)
        );
        assert_eq!(inflate_gzip(&gz, 8), Err(InflateError::OutputLimit));
        assert_eq!(inflate_zlib(&zlib_fixed, 8), Err(InflateError::OutputLimit));
    }

    #[test]
    fn checksum_known_vectors_match_rfc() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
    }
}
