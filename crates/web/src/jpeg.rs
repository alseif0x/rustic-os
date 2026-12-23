// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` bounded ITU-T T.81 Baseline DCT (`SOF0`) and Progressive
//! DCT (`SOF2`) JPEG decoder supporting 8-bit Grayscale and 3-component YCbCr
//! (`4:4:4`, `4:2:2`, `4:2:0`, `4:4:0`).

use alloc::vec;
use alloc::vec::Vec;

use crate::error::WebError;
use crate::image::{DecodedImage, MAX_IMAGE_DIM};

const ZIGZAG: [usize; 64] = [
    0, 1, 8, 16, 9, 2, 3, 10, 17, 24, 32, 25, 18, 11, 4, 5, 12, 19, 26, 33, 40, 48, 41, 34, 27, 20,
    13, 6, 7, 14, 21, 28, 35, 42, 49, 56, 57, 50, 43, 36, 29, 22, 15, 23, 30, 37, 44, 51, 58, 59,
    52, 45, 38, 31, 39, 46, 53, 60, 61, 54, 47, 55, 62, 63,
];

/// Fixed-point scaled 1D 8-point IDCT basis: `C[k][n] = round(scale * alpha(k) * cos((2n+1)*k*pi/16))`
/// with `scale = 2048` (`alpha(0) = 1/sqrt(8)`, `alpha(k>0) = 1/2`), so `IDCT_1D` exact sum divides by `2048`.
const IDCT_COS: [[i32; 8]; 8] = [
    [724, 724, 724, 724, 724, 724, 724, 724],
    [1004, 851, 569, 200, -200, -569, -851, -1004],
    [946, 392, -392, -946, -946, -392, 392, 946],
    [851, -200, -1004, -569, 569, 1004, 200, -851],
    [724, -724, -724, 724, 724, -724, -724, 724],
    [569, -1004, 200, 851, -851, -200, 1004, -569],
    [392, -946, 946, -392, -392, 946, -946, 392],
    [200, -569, 851, -1004, 1004, -851, 569, -200],
];

/// Hard cap on total progressive SOS scans to bound malicious streams.
const MAX_PROGRESSIVE_SCANS: usize = 64;

#[derive(Clone, Default)]
struct JpegHuffman {
    counts: [u8; 17],
    symbols: Vec<u8>,
}

impl JpegHuffman {
    fn from_dht(counts: [u8; 16], symbols: Vec<u8>) -> Result<Self, WebError> {
        let mut c = [0u8; 17];
        let mut total = 0usize;
        let mut left: i32 = 1;
        for i in 0..16 {
            c[i + 1] = counts[i];
            total += usize::from(counts[i]);
            left = (left << 1) - i32::from(counts[i]);
            if left < 0 {
                return Err(WebError::InvalidImage("oversubscribed JPEG Huffman table"));
            }
        }
        if total != symbols.len() {
            return Err(WebError::InvalidImage("JPEG DHT symbol count mismatch"));
        }
        Ok(Self { counts: c, symbols })
    }

    fn decode(&self, reader: &mut JpegBitReader<'_>) -> Result<u8, WebError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: usize = 0;
        for len in 1..=16 {
            code = (code << 1) | i32::from(reader.read_bit()?);
            let count = i32::from(self.counts[len]);
            if code - count < first {
                let pos = index + (code - first) as usize;
                return self
                    .symbols
                    .get(pos)
                    .copied()
                    .ok_or(WebError::InvalidImage("invalid JPEG Huffman symbol"));
            }
            index += count as usize;
            first = (first + count) << 1;
        }
        Err(WebError::InvalidImage("invalid JPEG Huffman code"))
    }
}

struct JpegBitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u32,
    bit_count: u8,
    hit_marker: bool,
}

impl<'a> JpegBitReader<'a> {
    const fn new(data: &'a [u8], pos: usize) -> Self {
        Self {
            data,
            pos,
            bit_buf: 0,
            bit_count: 0,
            hit_marker: false,
        }
    }

    fn fill_byte(&mut self) -> Result<(), WebError> {
        if self.hit_marker {
            self.bit_buf <<= 8;
            self.bit_count += 8;
            return Ok(());
        }
        let b = *self
            .data
            .get(self.pos)
            .ok_or(WebError::InvalidImage("truncated JPEG entropy stream"))?;
        self.pos += 1;
        let actual = if b == 0xFF {
            let next = *self
                .data
                .get(self.pos)
                .ok_or(WebError::InvalidImage("truncated JPEG marker escape"))?;
            if next == 0x00 {
                self.pos += 1;
                0xFF
            } else {
                // Hit a marker (e.g. EOI/RST/next SOS): rewind before 0xFF and pad 0 bits.
                self.pos -= 1;
                self.hit_marker = true;
                0x00
            }
        } else {
            b
        };
        self.bit_buf = (self.bit_buf << 8) | u32::from(actual);
        self.bit_count += 8;
        Ok(())
    }

    fn read_bit(&mut self) -> Result<u8, WebError> {
        if self.bit_count == 0 {
            self.fill_byte()?;
        }
        self.bit_count -= 1;
        Ok(((self.bit_buf >> self.bit_count) & 1) as u8)
    }

    fn read_bits(&mut self, n: u8) -> Result<u32, WebError> {
        if n == 0 {
            return Ok(0);
        }
        let mut out = 0u32;
        for _ in 0..n {
            out = (out << 1) | u32::from(self.read_bit()?);
        }
        Ok(out)
    }

    fn consume_restart_marker(&mut self) -> Result<(), WebError> {
        self.bit_buf = 0;
        self.bit_count = 0;
        self.hit_marker = false;
        while self.pos < self.data.len() && self.data[self.pos] == 0xFF {
            self.pos += 1;
        }
        if self.pos >= self.data.len() {
            return Err(WebError::InvalidImage("truncated JPEG restart marker"));
        }
        let marker = self.data[self.pos];
        if !(0xD0..=0xD7).contains(&marker) {
            return Err(WebError::InvalidImage("expected JPEG RSTm marker"));
        }
        self.pos += 1;
        Ok(())
    }

    /// Advances to the byte offset of the next non-stuffed JPEG marker (`0xFF <!=0x00>`).
    fn finish_scan_offset(mut self) -> usize {
        if self.hit_marker {
            return self.pos;
        }
        while self.pos < self.data.len() {
            if self.data[self.pos] == 0xFF {
                let mut peek = self.pos + 1;
                while peek < self.data.len() && self.data[peek] == 0xFF {
                    peek += 1;
                }
                if peek >= self.data.len() {
                    return self.pos;
                }
                if self.data[peek] == 0x00 {
                    self.pos = peek + 1;
                    continue;
                }
                return self.pos;
            }
            self.pos += 1;
        }
        self.pos
    }
}

#[derive(Clone, Copy)]
struct Component {
    id: u8,
    h_samp: u8,
    v_samp: u8,
    q_table: u8,
    dc_table: u8,
    ac_table: u8,
}

pub(crate) fn is_jpeg(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xD8
}

pub(crate) fn decode_jpeg(bytes: &[u8]) -> Result<DecodedImage, WebError> {
    if !is_jpeg(bytes) {
        return Err(WebError::InvalidImage("invalid JPEG SOI"));
    }

    let mut pos = 2usize;
    let mut qtables: [Option<[u16; 64]>; 4] = [None; 4];
    let mut dc_tables: [Option<JpegHuffman>; 4] = [None, None, None, None];
    let mut ac_tables: [Option<JpegHuffman>; 4] = [None, None, None, None];
    let mut width = 0u32;
    let mut height = 0u32;
    let mut components: Vec<Component> = Vec::new();
    let mut restart_interval = 0u16;
    let mut saw_sof = false;
    let mut is_progressive = false;
    let mut prog_coeffs: Vec<Vec<[i16; 64]>> = Vec::new();
    let mut prog_scans = 0usize;

    while pos < bytes.len() {
        while pos < bytes.len() && bytes[pos] != 0xFF {
            pos += 1;
        }
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }
        let marker = bytes[pos];
        pos += 1;

        match marker {
            0xD9 => {
                // EOI
                if is_progressive && prog_scans > 0 {
                    return finalize_progressive(
                        width,
                        height,
                        &components,
                        &qtables,
                        &prog_coeffs,
                    );
                }
                break;
            }
            0x01 | 0xD0..=0xD7 => continue,
            0xDB => {
                // DQT
                let seg = read_segment(bytes, &mut pos)?;
                let mut i = 0usize;
                while i < seg.len() {
                    let info = seg[i];
                    i += 1;
                    let precision = info >> 4;
                    let id = usize::from(info & 0x0F);
                    if id >= 4 || precision > 1 {
                        return Err(WebError::InvalidImage("invalid JPEG DQT header"));
                    }
                    let mut table = [0u16; 64];
                    if precision == 0 {
                        if i + 64 > seg.len() {
                            return Err(WebError::InvalidImage("truncated JPEG DQT"));
                        }
                        for k in 0..64 {
                            table[k] = u16::from(seg[i + k]);
                        }
                        i += 64;
                    } else {
                        if i + 128 > seg.len() {
                            return Err(WebError::InvalidImage("truncated JPEG 16-bit DQT"));
                        }
                        for k in 0..64 {
                            table[k] = u16::from_be_bytes([seg[i + 2 * k], seg[i + 2 * k + 1]]);
                        }
                        i += 128;
                    }
                    qtables[id] = Some(table);
                }
            }
            0xC4 => {
                // DHT
                let seg = read_segment(bytes, &mut pos)?;
                let mut i = 0usize;
                while i < seg.len() {
                    let info = seg[i];
                    i += 1;
                    let class = info >> 4;
                    let id = usize::from(info & 0x0F);
                    if class > 1 || id >= 4 || i + 16 > seg.len() {
                        return Err(WebError::InvalidImage("invalid JPEG DHT header"));
                    }
                    let mut counts = [0u8; 16];
                    counts.copy_from_slice(&seg[i..i + 16]);
                    i += 16;
                    let total: usize = counts.iter().map(|&c| usize::from(c)).sum();
                    if i + total > seg.len() {
                        return Err(WebError::InvalidImage("truncated JPEG DHT symbols"));
                    }
                    let table = JpegHuffman::from_dht(counts, seg[i..i + total].to_vec())?;
                    i += total;
                    if class == 0 {
                        dc_tables[id] = Some(table);
                    } else {
                        ac_tables[id] = Some(table);
                    }
                }
            }
            0xDD => {
                // DRI
                let seg = read_segment(bytes, &mut pos)?;
                if seg.len() != 2 {
                    return Err(WebError::InvalidImage("invalid JPEG DRI"));
                }
                restart_interval = u16::from_be_bytes([seg[0], seg[1]]);
            }
            0xC0 | 0xC2 => {
                // SOF0 Baseline DCT or SOF2 Progressive DCT
                let seg = read_segment(bytes, &mut pos)?;
                if seg.len() < 6 {
                    return Err(WebError::InvalidImage("truncated JPEG SOF"));
                }
                let precision = seg[0];
                height = u32::from(u16::from_be_bytes([seg[1], seg[2]]));
                width = u32::from(u16::from_be_bytes([seg[3], seg[4]]));
                let num_comp = usize::from(seg[5]);
                if precision != 8 || width == 0 || height == 0 {
                    return Err(WebError::InvalidImage("unsupported JPEG SOF geometry"));
                }
                if width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
                    return Err(WebError::ImageTooLarge);
                }
                if (num_comp != 1 && num_comp != 3) || seg.len() != 6 + num_comp * 3 {
                    return Err(WebError::InvalidImage("unsupported JPEG component count"));
                }
                components.clear();
                for c in 0..num_comp {
                    let base = 6 + c * 3;
                    let id = seg[base];
                    let samp = seg[base + 1];
                    let h_samp = samp >> 4;
                    let v_samp = samp & 0x0F;
                    let q_table = seg[base + 2];
                    if !(1..=2).contains(&h_samp) || !(1..=2).contains(&v_samp) || q_table >= 4 {
                        return Err(WebError::InvalidImage("unsupported JPEG sampling factor"));
                    }
                    components.push(Component {
                        id,
                        h_samp,
                        v_samp,
                        q_table,
                        dc_table: 0,
                        ac_table: 0,
                    });
                }
                is_progressive = marker == 0xC2;
                saw_sof = true;
                if is_progressive {
                    let max_h = components.iter().map(|c| c.h_samp).max().unwrap_or(1) as usize;
                    let max_v = components.iter().map(|c| c.v_samp).max().unwrap_or(1) as usize;
                    let mcus_x = (width as usize).div_ceil(max_h * 8);
                    let mcus_y = (height as usize).div_ceil(max_v * 8);
                    prog_coeffs.clear();
                    for comp in &components {
                        let bx = mcus_x * usize::from(comp.h_samp);
                        let by = mcus_y * usize::from(comp.v_samp);
                        prog_coeffs.push(vec![[0i16; 64]; bx * by]);
                    }
                }
            }
            0xDA => {
                // SOS
                if !saw_sof {
                    return Err(WebError::InvalidImage("JPEG SOS before SOF"));
                }
                let seg = read_segment(bytes, &mut pos)?;
                if seg.is_empty() {
                    return Err(WebError::InvalidImage("truncated JPEG SOS"));
                }
                let ns = usize::from(seg[0]);
                if ns == 0 || ns > components.len() || seg.len() != 1 + ns * 2 + 3 {
                    return Err(WebError::InvalidImage("unsupported JPEG SOS layout"));
                }
                let mut scan_comps = Vec::with_capacity(ns);
                for s in 0..ns {
                    let comp_id = seg[1 + s * 2];
                    let td_ta = seg[2 + s * 2];
                    let dc = td_ta >> 4;
                    let ac = td_ta & 0x0F;
                    if dc >= 4 || ac >= 4 {
                        return Err(WebError::InvalidImage("invalid JPEG SOS table selector"));
                    }
                    let ci = components
                        .iter()
                        .position(|c| c.id == comp_id)
                        .ok_or(WebError::InvalidImage("unknown JPEG SOS component"))?;
                    components[ci].dc_table = dc;
                    components[ci].ac_table = ac;
                    scan_comps.push(ci);
                }

                if !is_progressive {
                    if ns != components.len() {
                        return Err(WebError::InvalidImage("unsupported baseline JPEG SOS"));
                    }
                    return decode_baseline_scan(
                        bytes,
                        pos,
                        width,
                        height,
                        &components,
                        &qtables,
                        &dc_tables,
                        &ac_tables,
                        restart_interval,
                    );
                }

                if prog_scans >= MAX_PROGRESSIVE_SCANS {
                    return Err(WebError::InvalidImage("too many progressive JPEG scans"));
                }
                let ss = usize::from(seg[1 + ns * 2]);
                let se = usize::from(seg[2 + ns * 2]);
                let ahal = seg[3 + ns * 2];
                let ah = ahal >> 4;
                let al = ahal & 0x0F;
                if ss > se || se >= 64 || al >= 14 || (ah != 0 && ah != al + 1) {
                    return Err(WebError::InvalidImage(
                        "invalid progressive JPEG spectral/approx parameters",
                    ));
                }
                if ss == 0 && se != 0 {
                    return Err(WebError::InvalidImage(
                        "progressive JPEG mixes DC and AC in one scan",
                    ));
                }
                if ss > 0 && ns != 1 {
                    return Err(WebError::InvalidImage(
                        "progressive JPEG AC scan must contain one component",
                    ));
                }
                pos = decode_progressive_scan(
                    bytes,
                    pos,
                    width,
                    height,
                    &components,
                    &scan_comps,
                    ss,
                    se,
                    ah,
                    al,
                    &dc_tables,
                    &ac_tables,
                    restart_interval,
                    &mut prog_coeffs,
                )?;
                prog_scans += 1;
            }
            _ => {
                // Skip APPn / COM / ancillary segments.
                let _ = read_segment(bytes, &mut pos)?;
            }
        }
    }

    if is_progressive && prog_scans > 0 {
        return finalize_progressive(width, height, &components, &qtables, &prog_coeffs);
    }

    Err(WebError::InvalidImage("incomplete JPEG image"))
}

#[allow(clippy::too_many_arguments)]
fn decode_progressive_scan(
    bytes: &[u8],
    scan_start: usize,
    width: u32,
    height: u32,
    components: &[Component],
    scan_comps: &[usize],
    ss: usize,
    se: usize,
    ah: u8,
    al: u8,
    dc_tables: &[Option<JpegHuffman>; 4],
    ac_tables: &[Option<JpegHuffman>; 4],
    restart_interval: u16,
    prog_coeffs: &mut [Vec<[i16; 64]>],
) -> Result<usize, WebError> {
    let max_h = components.iter().map(|c| c.h_samp).max().unwrap_or(1) as usize;
    let max_v = components.iter().map(|c| c.v_samp).max().unwrap_or(1) as usize;
    let mcus_x = (width as usize).div_ceil(max_h * 8);
    let mcus_y = (height as usize).div_ceil(max_v * 8);

    let mut reader = JpegBitReader::new(bytes, scan_start);
    let mut dc_pred = [0i32; 3];
    let mut eob_run = 0u32;
    let mut mcu_index = 0usize;

    if scan_comps.len() > 1 {
        // Interleaved DC scan across multiple components.
        for my in 0..mcus_y {
            for mx in 0..mcus_x {
                if restart_interval != 0
                    && mcu_index > 0
                    && mcu_index.is_multiple_of(usize::from(restart_interval))
                {
                    reader.consume_restart_marker()?;
                    dc_pred = [0; 3];
                }
                mcu_index += 1;

                for &ci in scan_comps {
                    let comp = &components[ci];
                    let hs = usize::from(comp.h_samp);
                    let vs = usize::from(comp.v_samp);
                    let stride_blocks = mcus_x * hs;
                    let dc_huff = if ah == 0 {
                        Some(
                            dc_tables[usize::from(comp.dc_table)]
                                .as_ref()
                                .ok_or(WebError::InvalidImage("missing JPEG DC Huffman table"))?,
                        )
                    } else {
                        None
                    };
                    for bv in 0..vs {
                        for bh in 0..hs {
                            let blk_idx = (my * vs + bv) * stride_blocks + (mx * hs + bh);
                            let block = &mut prog_coeffs[ci][blk_idx];
                            decode_progressive_dc(
                                &mut reader,
                                block,
                                dc_huff,
                                &mut dc_pred[ci],
                                ah,
                                al,
                            )?;
                        }
                    }
                }
            }
        }
    } else {
        // Non-interleaved DC or AC scan for one component.
        let ci = scan_comps[0];
        let comp = &components[ci];
        let hs = usize::from(comp.h_samp);
        let vs = usize::from(comp.v_samp);
        let stride_blocks = mcus_x * hs;
        let vis_blocks_x = ((width as usize) * hs)
            .div_ceil(max_h)
            .div_ceil(8)
            .min(stride_blocks);
        let vis_blocks_y = ((height as usize) * vs)
            .div_ceil(max_v)
            .div_ceil(8)
            .min(mcus_y * vs);

        let dc_huff = if ss == 0 && ah == 0 {
            Some(
                dc_tables[usize::from(comp.dc_table)]
                    .as_ref()
                    .ok_or(WebError::InvalidImage("missing JPEG DC Huffman table"))?,
            )
        } else {
            None
        };
        let ac_huff = if ss > 0 {
            Some(
                ac_tables[usize::from(comp.ac_table)]
                    .as_ref()
                    .ok_or(WebError::InvalidImage("missing JPEG AC Huffman table"))?,
            )
        } else {
            None
        };

        for by in 0..vis_blocks_y {
            for bx in 0..vis_blocks_x {
                if restart_interval != 0
                    && mcu_index > 0
                    && mcu_index.is_multiple_of(usize::from(restart_interval))
                {
                    reader.consume_restart_marker()?;
                    dc_pred = [0; 3];
                    eob_run = 0;
                }
                mcu_index += 1;

                let block = &mut prog_coeffs[ci][by * stride_blocks + bx];
                if ss == 0 {
                    decode_progressive_dc(&mut reader, block, dc_huff, &mut dc_pred[ci], ah, al)?;
                } else {
                    let huff =
                        ac_huff.ok_or(WebError::InvalidImage("missing JPEG AC Huffman table"))?;
                    if ah == 0 {
                        decode_progressive_ac_first(
                            &mut reader,
                            block,
                            huff,
                            ss,
                            se,
                            al,
                            &mut eob_run,
                        )?;
                    } else {
                        decode_progressive_ac_refine(
                            &mut reader,
                            block,
                            huff,
                            ss,
                            se,
                            al,
                            &mut eob_run,
                        )?;
                    }
                }
            }
        }
    }

    Ok(reader.finish_scan_offset())
}

fn decode_progressive_dc(
    reader: &mut JpegBitReader<'_>,
    block: &mut [i16; 64],
    dc_huff: Option<&JpegHuffman>,
    dc_pred: &mut i32,
    ah: u8,
    al: u8,
) -> Result<(), WebError> {
    if ah == 0 {
        let huff = dc_huff.ok_or(WebError::InvalidImage("missing JPEG DC Huffman table"))?;
        let dc_cat = huff.decode(reader)?;
        if dc_cat > 11 {
            return Err(WebError::InvalidImage("invalid JPEG DC category"));
        }
        let dc_diff = extend_sign(reader.read_bits(dc_cat)?, dc_cat);
        *dc_pred = dc_pred.wrapping_add(dc_diff);
        block[0] = dc_pred.wrapping_shl(u32::from(al)) as i16;
    } else if reader.read_bit()? != 0 {
        block[0] |= 1i16 << al;
    }
    Ok(())
}

fn decode_progressive_ac_first(
    reader: &mut JpegBitReader<'_>,
    block: &mut [i16; 64],
    ac_huff: &JpegHuffman,
    ss: usize,
    se: usize,
    al: u8,
    eob_run: &mut u32,
) -> Result<(), WebError> {
    if *eob_run > 0 {
        *eob_run -= 1;
        return Ok(());
    }
    let mut k = ss;
    while k <= se {
        let rs = ac_huff.decode(reader)?;
        let run = usize::from(rs >> 4);
        let size = rs & 0x0F;
        if size == 0 {
            if run == 15 {
                k += 16;
            } else {
                let extra = reader.read_bits(run as u8)?;
                *eob_run = ((1u32 << run) + extra).saturating_sub(1);
                break;
            }
        } else {
            if size > 10 {
                return Err(WebError::InvalidImage("invalid JPEG AC category"));
            }
            k += run;
            if k > se {
                return Err(WebError::InvalidImage("JPEG progressive AC out of band"));
            }
            let val = extend_sign(reader.read_bits(size)?, size);
            block[k] = val.wrapping_shl(u32::from(al)) as i16;
            k += 1;
        }
    }
    Ok(())
}

fn refine_coeff(
    reader: &mut JpegBitReader<'_>,
    coeff: &mut i16,
    p1: i16,
    m1: i16,
) -> Result<(), WebError> {
    if *coeff != 0 && reader.read_bit()? != 0 {
        if *coeff > 0 {
            *coeff = coeff.saturating_add(p1);
        } else {
            *coeff = coeff.saturating_add(m1);
        }
    }
    Ok(())
}

fn decode_progressive_ac_refine(
    reader: &mut JpegBitReader<'_>,
    block: &mut [i16; 64],
    ac_huff: &JpegHuffman,
    ss: usize,
    se: usize,
    al: u8,
    eob_run: &mut u32,
) -> Result<(), WebError> {
    let p1 = 1i16 << al;
    let m1 = (-1i16) << al;

    if *eob_run > 0 {
        for coeff in &mut block[ss..=se] {
            refine_coeff(reader, coeff, p1, m1)?;
        }
        *eob_run -= 1;
        return Ok(());
    }

    let mut k = ss;
    while k <= se {
        let rs = ac_huff.decode(reader)?;
        let mut run = usize::from(rs >> 4);
        let size = rs & 0x0F;
        if size == 0 {
            if run == 15 {
                let mut skipped = 0usize;
                while k <= se {
                    if block[k] != 0 {
                        refine_coeff(reader, &mut block[k], p1, m1)?;
                    } else {
                        skipped += 1;
                        if skipped == 16 {
                            k += 1;
                            break;
                        }
                    }
                    k += 1;
                }
            } else {
                let extra = reader.read_bits(run as u8)?;
                *eob_run = (1u32 << run) + extra;
                while k <= se {
                    refine_coeff(reader, &mut block[k], p1, m1)?;
                    k += 1;
                }
                *eob_run = eob_run.saturating_sub(1);
                break;
            }
        } else if size == 1 {
            let new_val = if reader.read_bit()? != 0 { p1 } else { m1 };
            while k <= se {
                if block[k] != 0 {
                    refine_coeff(reader, &mut block[k], p1, m1)?;
                } else if run == 0 {
                    block[k] = new_val;
                    k += 1;
                    break;
                } else {
                    run -= 1;
                }
                k += 1;
            }
        } else {
            return Err(WebError::InvalidImage(
                "invalid JPEG progressive AC refine category",
            ));
        }
    }
    Ok(())
}

fn finalize_progressive(
    width: u32,
    height: u32,
    components: &[Component],
    qtables: &[Option<[u16; 64]>; 4],
    prog_coeffs: &[Vec<[i16; 64]>],
) -> Result<DecodedImage, WebError> {
    let max_h = components.iter().map(|c| c.h_samp).max().unwrap_or(1) as usize;
    let max_v = components.iter().map(|c| c.v_samp).max().unwrap_or(1) as usize;
    let mcu_w = max_h * 8;
    let mcu_h = max_v * 8;
    let mcus_x = (width as usize).div_ceil(mcu_w);
    let mcus_y = (height as usize).div_ceil(mcu_h);

    let pixel_count = (width as usize)
        .checked_mul(height as usize)
        .ok_or(WebError::ImageTooLarge)?;
    let mut pixels_argb = vec![0xFF00_0000u32; pixel_count];
    let mut comp_buf = [[128u8; 256]; 3];

    for my in 0..mcus_y {
        for mx in 0..mcus_x {
            for (ci, comp) in components.iter().enumerate() {
                let qt = qtables[usize::from(comp.q_table)]
                    .as_ref()
                    .ok_or(WebError::InvalidImage("missing JPEG quantization table"))?;
                let hs = usize::from(comp.h_samp);
                let vs = usize::from(comp.v_samp);
                let stride = hs * 8;
                let stride_blocks = mcus_x * hs;
                for bv in 0..vs {
                    for bh in 0..hs {
                        let zz = &prog_coeffs[ci][(my * vs + bv) * stride_blocks + (mx * hs + bh)];
                        let mut deq = [0i32; 64];
                        for k in 0..64 {
                            deq[ZIGZAG[k]] = i32::from(zz[k]).wrapping_mul(i32::from(qt[k]));
                        }
                        let spatial = idct_8x8(&deq);
                        for row in 0..8 {
                            let dst_row = (bv * 8 + row) * stride + bh * 8;
                            comp_buf[ci][dst_row..dst_row + 8]
                                .copy_from_slice(&spatial[row * 8..row * 8 + 8]);
                        }
                    }
                }
            }

            write_mcu_pixels(
                width,
                height,
                mx,
                my,
                mcu_w,
                mcu_h,
                max_h,
                max_v,
                components,
                &comp_buf,
                &mut pixels_argb,
            );
        }
    }

    Ok(DecodedImage {
        width,
        height,
        pixels_argb,
    })
}

#[allow(clippy::too_many_arguments)]
fn write_mcu_pixels(
    width: u32,
    height: u32,
    mx: usize,
    my: usize,
    mcu_w: usize,
    mcu_h: usize,
    max_h: usize,
    max_v: usize,
    components: &[Component],
    comp_buf: &[[u8; 256]; 3],
    pixels_argb: &mut [u32],
) {
    for py in 0..mcu_h {
        let y = my * mcu_h + py;
        if y >= height as usize {
            break;
        }
        for px in 0..mcu_w {
            let x = mx * mcu_w + px;
            if x >= width as usize {
                break;
            }
            let argb = if components.len() == 1 {
                let stride = usize::from(components[0].h_samp) * 8;
                let sy = py * usize::from(components[0].v_samp) / max_v;
                let sx = px * usize::from(components[0].h_samp) / max_h;
                let luma = comp_buf[0][sy * stride + sx];
                pack_argb(255, luma, luma, luma)
            } else {
                let sample = |ci: usize| -> i32 {
                    let c = &components[ci];
                    let stride = usize::from(c.h_samp) * 8;
                    let sy = py * usize::from(c.v_samp) / max_v;
                    let sx = px * usize::from(c.h_samp) / max_h;
                    i32::from(comp_buf[ci][sy * stride + sx])
                };
                let yv = sample(0);
                let cb = sample(1) - 128;
                let cr = sample(2) - 128;
                let r = clamp_u8(yv + ((359 * cr + 128) >> 8));
                let g = clamp_u8(yv - ((88 * cb + 183 * cr + 128) >> 8));
                let b = clamp_u8(yv + ((454 * cb + 128) >> 8));
                pack_argb(255, r, g, b)
            };
            pixels_argb[y * width as usize + x] = argb;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_baseline_scan(
    bytes: &[u8],
    scan_start: usize,
    width: u32,
    height: u32,
    components: &[Component],
    qtables: &[Option<[u16; 64]>; 4],
    dc_tables: &[Option<JpegHuffman>; 4],
    ac_tables: &[Option<JpegHuffman>; 4],
    restart_interval: u16,
) -> Result<DecodedImage, WebError> {
    let max_h = components.iter().map(|c| c.h_samp).max().unwrap_or(1) as usize;
    let max_v = components.iter().map(|c| c.v_samp).max().unwrap_or(1) as usize;
    let mcu_w = max_h * 8;
    let mcu_h = max_v * 8;
    let mcus_x = (width as usize).div_ceil(mcu_w);
    let mcus_y = (height as usize).div_ceil(mcu_h);

    let pixel_count = (width as usize)
        .checked_mul(height as usize)
        .ok_or(WebError::ImageTooLarge)?;
    let mut pixels_argb = vec![0xFF00_0000u32; pixel_count];

    let mut reader = JpegBitReader::new(bytes, scan_start);
    let mut dc_pred = [0i32; 3];
    let mut mcu_index = 0usize;

    // Reusable per-MCU component sample buffers (at most 16x16 per component).
    let mut comp_buf = [[128u8; 256]; 3];

    for my in 0..mcus_y {
        for mx in 0..mcus_x {
            if restart_interval != 0
                && mcu_index > 0
                && mcu_index.is_multiple_of(usize::from(restart_interval))
            {
                reader.consume_restart_marker()?;
                dc_pred = [0; 3];
            }
            mcu_index += 1;

            for (ci, comp) in components.iter().enumerate() {
                let qt = qtables[usize::from(comp.q_table)]
                    .as_ref()
                    .ok_or(WebError::InvalidImage("missing JPEG quantization table"))?;
                let dc_huff = dc_tables[usize::from(comp.dc_table)]
                    .as_ref()
                    .ok_or(WebError::InvalidImage("missing JPEG DC Huffman table"))?;
                let ac_huff = ac_tables[usize::from(comp.ac_table)]
                    .as_ref()
                    .ok_or(WebError::InvalidImage("missing JPEG AC Huffman table"))?;

                let hs = usize::from(comp.h_samp);
                let vs = usize::from(comp.v_samp);
                let stride = hs * 8;
                for bv in 0..vs {
                    for bh in 0..hs {
                        let block =
                            decode_8x8_block(&mut reader, qt, dc_huff, ac_huff, &mut dc_pred[ci])?;
                        let spatial = idct_8x8(&block);
                        for row in 0..8 {
                            let dst_row = (bv * 8 + row) * stride + bh * 8;
                            comp_buf[ci][dst_row..dst_row + 8]
                                .copy_from_slice(&spatial[row * 8..row * 8 + 8]);
                        }
                    }
                }
            }

            write_mcu_pixels(
                width,
                height,
                mx,
                my,
                mcu_w,
                mcu_h,
                max_h,
                max_v,
                components,
                &comp_buf,
                &mut pixels_argb,
            );
        }
    }

    Ok(DecodedImage {
        width,
        height,
        pixels_argb,
    })
}

fn decode_8x8_block(
    reader: &mut JpegBitReader<'_>,
    qtable: &[u16; 64],
    dc_huff: &JpegHuffman,
    ac_huff: &JpegHuffman,
    dc_pred: &mut i32,
) -> Result<[i32; 64], WebError> {
    let mut coeffs = [0i32; 64];

    // DC coefficient
    let dc_cat = dc_huff.decode(reader)?;
    if dc_cat > 11 {
        return Err(WebError::InvalidImage("invalid JPEG DC category"));
    }
    let dc_diff = extend_sign(reader.read_bits(dc_cat)?, dc_cat);
    *dc_pred = dc_pred.wrapping_add(dc_diff);
    coeffs[0] = dc_pred.wrapping_mul(i32::from(qtable[0]));

    // AC coefficients 1..=63
    let mut k = 1usize;
    while k < 64 {
        let rs = ac_huff.decode(reader)?;
        if rs == 0x00 {
            break; // EOB
        }
        let run = usize::from(rs >> 4);
        let size = rs & 0x0F;
        if size == 0 {
            if run == 15 {
                k += 16; // ZRL (16 zeros)
                continue;
            }
            break;
        }
        if size > 10 {
            return Err(WebError::InvalidImage("invalid JPEG AC category"));
        }
        k += run;
        if k >= 64 {
            return Err(WebError::InvalidImage(
                "JPEG AC run exceeds 64 coefficients",
            ));
        }
        let val = extend_sign(reader.read_bits(size)?, size);
        coeffs[ZIGZAG[k]] = val.wrapping_mul(i32::from(qtable[k]));
        k += 1;
    }

    Ok(coeffs)
}

fn extend_sign(val: u32, bits: u8) -> i32 {
    if bits == 0 {
        return 0;
    }
    let half = 1u32 << (bits - 1);
    if val < half {
        (val as i32) - ((1i32 << bits) - 1)
    } else {
        val as i32
    }
}

fn idct_8x8(coeffs: &[i32; 64]) -> [u8; 64] {
    let mut tmp = [0i32; 64];
    // Horizontal 1D IDCT per row
    for row in 0..8 {
        let base = row * 8;
        for x in 0..8 {
            let mut sum = 0i32;
            for u in 0..8 {
                sum += coeffs[base + u] * IDCT_COS[u][x];
            }
            tmp[base + x] = (sum + 1024) >> 11;
        }
    }
    // Vertical 1D IDCT per column + level shift (+128)
    let mut out = [0u8; 64];
    for x in 0..8 {
        for y in 0..8 {
            let mut sum = 0i32;
            for v in 0..8 {
                sum += tmp[v * 8 + x] * IDCT_COS[v][y];
            }
            let val = ((sum + 1024) >> 11) + 128;
            out[y * 8 + x] = clamp_u8(val);
        }
    }
    out
}

fn read_segment<'a>(bytes: &'a [u8], pos: &mut usize) -> Result<&'a [u8], WebError> {
    let len_bytes = bytes
        .get(*pos..*pos + 2)
        .ok_or(WebError::InvalidImage("truncated JPEG segment length"))?;
    let len = usize::from(u16::from_be_bytes([len_bytes[0], len_bytes[1]]));
    if len < 2 {
        return Err(WebError::InvalidImage("invalid JPEG segment length"));
    }
    let start = *pos + 2;
    let end = start + (len - 2);
    if end > bytes.len() {
        return Err(WebError::InvalidImage("truncated JPEG segment body"));
    }
    *pos = end;
    Ok(&bytes[start..end])
}

fn clamp_u8(v: i32) -> u8 {
    v.clamp(0, 255) as u8
}

const fn pack_argb(a: u8, r: u8, g: u8, b: u8) -> u32 {
    ((a as u32) << 24) | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Synthesizes a minimal valid 8x8 grayscale Progressive DCT (`SOF2`) JPEG
    /// with 3 scans: DC first (`Ah=0, Al=1`), DC refine (`Ah=1, Al=0`), and AC first (`Ss=1..=63`).
    fn build_progressive_8x8_gray_jpeg() -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8]; // SOI
        // DQT table 0: all 1s
        out.extend_from_slice(&[0xFF, 0xDB, 0x00, 67, 0x00]);
        out.extend_from_slice(&[1u8; 64]);
        // SOF2 (Progressive DCT): 8-bit, 8x8, 1 component (id=1, 1x1, qt=0)
        out.extend_from_slice(&[0xFF, 0xC2, 0x00, 11, 8, 0, 8, 0, 8, 1, 1, 0x11, 0]);
        // DHT DC table 0: 1-bit code '0' -> symbol 6 (DC cat 6, 6 extra bits), 1-bit code '1' -> symbol 0
        let mut dc_counts = [0u8; 16];
        dc_counts[0] = 2; // two 1-bit codes: '0' -> sym 6, '1' -> sym 0
        out.extend_from_slice(&[0xFF, 0xC4, 0x00, 21, 0x00]);
        out.extend_from_slice(&dc_counts);
        out.extend_from_slice(&[6, 0]);
        // DHT AC table 0: 1-bit code '0' -> 0x00 (EOB), 1-bit code '1' -> 0x01 (run 0, cat 1)
        let mut ac_counts = [0u8; 16];
        ac_counts[0] = 2;
        out.extend_from_slice(&[0xFF, 0xC4, 0x00, 21, 0x10]);
        out.extend_from_slice(&ac_counts);
        out.extend_from_slice(&[0x00, 0x01]);

        // Scan 1: DC first (Ss=0, Se=0, Ah=0, Al=1).
        // Encode cat=6 (code '0'), value 0b101000 = +40 -> shifted << 1 = +80.
        // Bits: 0 101000 0 (padded) = 0x50.
        out.extend_from_slice(&[0xFF, 0xDA, 0x00, 8, 1, 1, 0x00, 0, 0, 0x01]);
        out.push(0x50);

        // Scan 2: DC refine (Ss=0, Se=0, Ah=1, Al=0).
        // Single bit '1' sets bit 0 -> DC becomes +81 (luma ~ 128 + 81/8 = 138).
        out.extend_from_slice(&[0xFF, 0xDA, 0x00, 8, 1, 1, 0x00, 0, 0, 0x10]);
        out.push(0x80);

        // Scan 3: AC first (Ss=1, Se=63, Ah=0, Al=0).
        // Emit EOB ('0') -> all AC coefficients remain 0.
        out.extend_from_slice(&[0xFF, 0xDA, 0x00, 8, 1, 1, 0x00, 1, 63, 0x00]);
        out.push(0x00);

        out.extend_from_slice(&[0xFF, 0xD9]); // EOI
        out
    }

    #[test]
    fn decodes_progressive_sof2_multi_scan_jpeg() {
        let jpeg = build_progressive_8x8_gray_jpeg();
        let img = decode_jpeg(&jpeg).expect("progressive SOF2 JPEG must decode");
        assert_eq!(img.width, 8);
        assert_eq!(img.height, 8);
        assert_eq!(img.pixels_argb.len(), 64);
        // DC=+81 -> spatial delta = round(81 * 724 / 2048 * 724 / 2048) ~= +10 -> 128 + 10 = 138.
        let r = ((img.pixels_argb[0] >> 16) & 0xFF) as i32;
        assert!((135..=142).contains(&r), "unexpected progressive luma: {r}");
        assert_eq!(img.pixels_argb[0], img.pixels_argb[63]);
    }
}
