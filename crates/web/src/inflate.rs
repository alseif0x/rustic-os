// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` RFC 1951 `DEFLATE` + RFC 1950 `zlib` decompressor and IEEE CRC-32
//! for bounded PNG decoding inside `rustic-web`.

use alloc::vec;
use alloc::vec::Vec;

use crate::error::WebError;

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

    fn read_bits(&mut self, n: u8) -> Result<u32, WebError> {
        while self.bit_count < n {
            let b = *self
                .data
                .get(self.byte_pos)
                .ok_or(WebError::InvalidImage("truncated deflate stream"))?;
            self.byte_pos += 1;
            self.bit_buf |= u32::from(b) << self.bit_count;
            self.bit_count += 8;
        }
        let val = self.bit_buf & ((1u32 << n) - 1);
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

    fn read_aligned_u8(&mut self) -> Result<u8, WebError> {
        if self.bit_count >= 8 {
            let b = (self.bit_buf & 0xFF) as u8;
            self.bit_buf >>= 8;
            self.bit_count -= 8;
            Ok(b)
        } else {
            let b = *self
                .data
                .get(self.byte_pos)
                .ok_or(WebError::InvalidImage("truncated deflate block"))?;
            self.byte_pos += 1;
            Ok(b)
        }
    }

    fn read_aligned_u16_le(&mut self) -> Result<u16, WebError> {
        Ok(u16::from_le_bytes([
            self.read_aligned_u8()?,
            self.read_aligned_u8()?,
        ]))
    }

    fn read_aligned_slice(&mut self, len: usize, out: &mut Vec<u8>) -> Result<(), WebError> {
        let mut remaining = len;
        while remaining > 0 && self.bit_count >= 8 {
            out.push(self.read_aligned_u8()?);
            remaining -= 1;
        }
        let end = self
            .byte_pos
            .checked_add(remaining)
            .ok_or(WebError::InvalidImage("deflate stored overflow"))?;
        let slice = self
            .data
            .get(self.byte_pos..end)
            .ok_or(WebError::InvalidImage("truncated deflate stored block"))?;
        out.extend_from_slice(slice);
        self.byte_pos = end;
        Ok(())
    }

    fn remaining_aligned(&mut self) -> &'a [u8] {
        self.align_to_byte();
        let buffered = usize::from(self.bit_count / 8);
        self.bit_buf = 0;
        self.bit_count = 0;
        let start = self.byte_pos.saturating_sub(buffered);
        self.byte_pos = start;
        &self.data[start..]
    }
}

struct HuffmanTable {
    counts: [u16; MAX_BITS + 1],
    symbols: Vec<u16>,
}

impl HuffmanTable {
    fn from_lengths(lengths: &[u8], allow_incomplete: bool) -> Result<Self, WebError> {
        let mut counts = [0u16; MAX_BITS + 1];
        for &len in lengths {
            let l = usize::from(len);
            if l > MAX_BITS {
                return Err(WebError::InvalidImage("invalid Huffman code length"));
            }
            if l > 0 {
                counts[l] = counts[l]
                    .checked_add(1)
                    .ok_or(WebError::InvalidImage("Huffman table overflow"))?;
            }
        }
        let total: usize = counts[1..].iter().map(|&c| usize::from(c)).sum();
        if total == 0 {
            return if allow_incomplete {
                Ok(Self {
                    counts,
                    symbols: Vec::new(),
                })
            } else {
                Err(WebError::InvalidImage("empty Huffman table"))
            };
        }
        let mut left: i32 = 1;
        for &c in &counts[1..] {
            left = (left << 1) - i32::from(c);
            if left < 0 {
                return Err(WebError::InvalidImage("oversubscribed Huffman table"));
            }
        }
        if left > 0 && !allow_incomplete && !(total == 1 && counts[1] == 1) {
            return Err(WebError::InvalidImage("incomplete Huffman table"));
        }
        let mut offsets = [0usize; MAX_BITS + 1];
        let mut acc = 0usize;
        for len in 1..=MAX_BITS {
            offsets[len] = acc;
            acc += usize::from(counts[len]);
        }
        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            let l = usize::from(len);
            if l > 0 {
                symbols[offsets[l]] = sym as u16;
                offsets[l] += 1;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, WebError> {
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
                    .ok_or(WebError::InvalidImage("invalid Huffman code"));
            }
            index += count as usize;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(WebError::InvalidImage("invalid Huffman code"))
    }
}

fn fixed_tables() -> (HuffmanTable, HuffmanTable) {
    let mut lit = [0u8; MAX_FIX_LCODES];
    for l in &mut lit[..144] {
        *l = 8;
    }
    for l in &mut lit[144..256] {
        *l = 9;
    }
    for l in &mut lit[256..280] {
        *l = 7;
    }
    for l in &mut lit[280..288] {
        *l = 8;
    }
    let dist = [5u8; MAX_DCODES];
    (
        HuffmanTable::from_lengths(&lit, false).expect("valid fixed litlen"),
        HuffmanTable::from_lengths(&dist, true).expect("valid fixed dist"),
    )
}

fn decode_huffman_block(
    reader: &mut BitReader<'_>,
    litlen: &HuffmanTable,
    dist: &HuffmanTable,
    out: &mut Vec<u8>,
    max_output: usize,
) -> Result<(), WebError> {
    loop {
        let sym = litlen.decode(reader)?;
        match sym {
            0..=255 => {
                if out.len() >= max_output {
                    return Err(WebError::ImageTooLarge);
                }
                out.push(sym as u8);
            }
            256 => return Ok(()),
            257..=285 => {
                let idx = usize::from(sym - 257);
                let length =
                    usize::from(LEN_BASE[idx]) + reader.read_bits(LEN_EXTRA[idx])? as usize;
                let dsym = usize::from(dist.decode(reader)?);
                if dsym >= MAX_DCODES {
                    return Err(WebError::InvalidImage("invalid deflate distance symbol"));
                }
                let distance =
                    usize::from(DIST_BASE[dsym]) + reader.read_bits(DIST_EXTRA[dsym])? as usize;
                if distance == 0 || distance > out.len() {
                    return Err(WebError::InvalidImage("invalid deflate distance"));
                }
                if out.len().saturating_add(length) > max_output {
                    return Err(WebError::ImageTooLarge);
                }
                for _ in 0..length {
                    let b = out[out.len() - distance];
                    out.push(b);
                }
            }
            _ => {
                return Err(WebError::InvalidImage(
                    "invalid deflate literal/length symbol",
                ));
            }
        }
    }
}

fn decode_dynamic_tables(
    reader: &mut BitReader<'_>,
) -> Result<(HuffmanTable, HuffmanTable), WebError> {
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;
    if hlit > MAX_LCODES || hdist > MAX_DCODES {
        return Err(WebError::InvalidImage("invalid dynamic Huffman counts"));
    }
    let mut cl = [0u8; 19];
    for &slot in &CODE_LENGTH_ORDER[..hclen] {
        cl[slot] = reader.read_bits(3)? as u8;
    }
    let cl_table = HuffmanTable::from_lengths(&cl, false)?;
    let total = hlit + hdist;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let sym = cl_table.decode(reader)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths
                    .last()
                    .ok_or(WebError::InvalidImage("invalid deflate repeat"))?;
                let rep = reader.read_bits(2)? as usize + 3;
                if lengths.len() + rep > total {
                    return Err(WebError::InvalidImage("deflate repeat overflow"));
                }
                lengths.resize(lengths.len() + rep, prev);
            }
            17 => {
                let rep = reader.read_bits(3)? as usize + 3;
                if lengths.len() + rep > total {
                    return Err(WebError::InvalidImage("deflate zero-repeat overflow"));
                }
                lengths.resize(lengths.len() + rep, 0);
            }
            18 => {
                let rep = reader.read_bits(7)? as usize + 11;
                if lengths.len() + rep > total {
                    return Err(WebError::InvalidImage("deflate long-zero-repeat overflow"));
                }
                lengths.resize(lengths.len() + rep, 0);
            }
            _ => return Err(WebError::InvalidImage("invalid deflate code-length symbol")),
        }
    }
    if lengths.get(256).copied().unwrap_or(0) == 0 {
        return Err(WebError::InvalidImage("missing deflate EOB symbol"));
    }
    Ok((
        HuffmanTable::from_lengths(&lengths[..hlit], false)?,
        HuffmanTable::from_lengths(&lengths[hlit..], true)?,
    ))
}

pub(crate) fn crc32_ieee(data: &[u8]) -> u32 {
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

pub(crate) fn adler32(data: &[u8]) -> u32 {
    const MOD_ADLER: u32 = 65_521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD_ADLER;
        b = (b + a) % MOD_ADLER;
    }
    (b << 16) | a
}

pub(crate) fn inflate_zlib(input: &[u8], max_output: usize) -> Result<Vec<u8>, WebError> {
    if input.len() < 6 {
        return Err(WebError::InvalidImage("truncated zlib stream"));
    }
    let cmf = input[0];
    let flg = input[1];
    if (cmf & 0x0F) != 8
        || (cmf >> 4) > 7
        || ((u16::from(cmf) << 8) | u16::from(flg)) % 31 != 0
        || (flg & 0x20) != 0
    {
        return Err(WebError::InvalidImage("invalid zlib header"));
    }
    let mut reader = BitReader::new(&input[2..]);
    let mut out = Vec::new();
    let mut fixed: Option<(HuffmanTable, HuffmanTable)> = None;

    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                reader.align_to_byte();
                let len = reader.read_aligned_u16_le()?;
                let nlen = reader.read_aligned_u16_le()?;
                if len != !nlen {
                    return Err(WebError::InvalidImage("deflate stored length mismatch"));
                }
                let count = usize::from(len);
                if out.len().saturating_add(count) > max_output {
                    return Err(WebError::ImageTooLarge);
                }
                reader.read_aligned_slice(count, &mut out)?;
            }
            1 => {
                let (lit, dist) = fixed.get_or_insert_with(fixed_tables);
                decode_huffman_block(&mut reader, lit, dist, &mut out, max_output)?;
            }
            2 => {
                let (lit, dist) = decode_dynamic_tables(&mut reader)?;
                decode_huffman_block(&mut reader, &lit, &dist, &mut out, max_output)?;
            }
            _ => return Err(WebError::InvalidImage("invalid deflate block type")),
        }
        if bfinal == 1 {
            break;
        }
    }

    let trailing = reader.remaining_aligned();
    if trailing.len() < 4 {
        return Err(WebError::InvalidImage("truncated zlib adler32"));
    }
    let expected = u32::from_be_bytes([trailing[0], trailing[1], trailing[2], trailing[3]]);
    if adler32(&out) != expected {
        return Err(WebError::InvalidImage("zlib adler32 checksum mismatch"));
    }
    Ok(out)
}
