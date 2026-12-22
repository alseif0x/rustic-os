// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` bounded PNG (ISO/IEC 15948) decoder supporting 8-bit Grayscale,
//! RGB, Indexed (`PLTE` + `tRNS`), Grayscale+Alpha, and RGBA with all 5 scanline filters.

use alloc::vec;
use alloc::vec::Vec;

use crate::error::WebError;
use crate::image::{DecodedImage, MAX_IMAGE_DIM};
use crate::inflate::{crc32_ieee, inflate_zlib};

const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
const MAX_IDAT_BYTES: usize = 4 * 1024 * 1024;

pub(crate) fn is_png(bytes: &[u8]) -> bool {
    bytes.starts_with(&PNG_SIGNATURE)
}

pub(crate) fn decode_png(bytes: &[u8]) -> Result<DecodedImage, WebError> {
    if !is_png(bytes) {
        return Err(WebError::InvalidImage("invalid PNG signature"));
    }

    let mut pos = 8usize;
    let mut width = 0u32;
    let mut height = 0u32;
    let mut color_type = 0u8;
    let mut saw_ihdr = false;
    let mut saw_iend = false;
    let mut palette: Vec<[u8; 3]> = Vec::new();
    let mut trns: Vec<u8> = Vec::new();
    let mut idat = Vec::new();

    while pos < bytes.len() {
        let len = read_be_u32(bytes, pos)? as usize;
        let chunk_type = bytes
            .get(pos + 4..pos + 8)
            .ok_or(WebError::InvalidImage("truncated PNG chunk header"))?;
        let data_start = pos + 8;
        let data_end = data_start
            .checked_add(len)
            .ok_or(WebError::InvalidImage("PNG chunk length overflow"))?;
        let crc_end = data_end
            .checked_add(4)
            .ok_or(WebError::InvalidImage("PNG chunk crc overflow"))?;
        if crc_end > bytes.len() {
            return Err(WebError::InvalidImage("truncated PNG chunk body"));
        }

        let expected_crc = read_be_u32(bytes, data_end)?;
        let actual_crc = crc32_ieee(&bytes[pos + 4..data_end]);
        if actual_crc != expected_crc {
            return Err(WebError::InvalidImage("PNG chunk CRC mismatch"));
        }
        let data = &bytes[data_start..data_end];
        pos = crc_end;

        match chunk_type {
            b"IHDR" => {
                if saw_ihdr || data.len() != 13 {
                    return Err(WebError::InvalidImage("invalid PNG IHDR"));
                }
                width = read_be_u32(data, 0)?;
                height = read_be_u32(data, 4)?;
                let bit_depth = data[8];
                color_type = data[9];
                let compression = data[10];
                let filter = data[11];
                let interlace = data[12];
                if width == 0 || height == 0 {
                    return Err(WebError::InvalidImage("zero PNG dimension"));
                }
                if width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
                    return Err(WebError::ImageTooLarge);
                }
                if bit_depth != 8
                    || !matches!(color_type, 0 | 2 | 3 | 4 | 6)
                    || compression != 0
                    || filter != 0
                    || interlace != 0
                {
                    return Err(WebError::InvalidImage("unsupported PNG IHDR format"));
                }
                saw_ihdr = true;
            }
            b"PLTE" => {
                if !saw_ihdr || data.is_empty() || !data.len().is_multiple_of(3) || data.len() > 768
                {
                    return Err(WebError::InvalidImage("invalid PNG PLTE"));
                }
                palette.clear();
                let (triples, _) = data.as_chunks::<3>();
                palette.extend_from_slice(triples);
            }
            b"tRNS" => {
                if !saw_ihdr || data.len() > 256 {
                    return Err(WebError::InvalidImage("invalid PNG tRNS"));
                }
                trns = data.to_vec();
            }
            b"IDAT" => {
                if !saw_ihdr {
                    return Err(WebError::InvalidImage("PNG IDAT before IHDR"));
                }
                if idat.len().saturating_add(data.len()) > MAX_IDAT_BYTES {
                    return Err(WebError::ImageTooLarge);
                }
                idat.extend_from_slice(data);
            }
            b"IEND" => {
                if !saw_ihdr || !data.is_empty() {
                    return Err(WebError::InvalidImage("invalid PNG IEND"));
                }
                saw_iend = true;
                break;
            }
            _ => {
                if !saw_ihdr {
                    return Err(WebError::InvalidImage("PNG chunk before IHDR"));
                }
                // Reject unknown critical chunks (uppercase first byte) per PNG spec.
                if (chunk_type[0] & 0x20) == 0 {
                    return Err(WebError::InvalidImage("unsupported critical PNG chunk"));
                }
            }
        }
    }

    if !saw_ihdr || !saw_iend || idat.is_empty() {
        return Err(WebError::InvalidImage("incomplete PNG stream"));
    }
    if color_type == 3 && palette.is_empty() {
        return Err(WebError::InvalidImage("indexed PNG missing PLTE"));
    }

    let bpp: usize = match color_type {
        0 | 3 => 1,
        4 => 2,
        2 => 3,
        6 => 4,
        _ => unreachable!(),
    };
    let row_bytes = (width as usize)
        .checked_mul(bpp)
        .ok_or(WebError::ImageTooLarge)?;
    let expected_raw = (row_bytes + 1)
        .checked_mul(height as usize)
        .ok_or(WebError::ImageTooLarge)?;

    let raw = inflate_zlib(&idat, expected_raw)?;
    if raw.len() != expected_raw {
        return Err(WebError::InvalidImage("PNG inflated byte count mismatch"));
    }

    let mut prev_row = vec![0u8; row_bytes];
    let mut curr_row = vec![0u8; row_bytes];
    let pixel_count = (width as usize)
        .checked_mul(height as usize)
        .ok_or(WebError::ImageTooLarge)?;
    let mut pixels_argb = Vec::with_capacity(pixel_count);

    for y in 0..height as usize {
        let src_offset = y * (row_bytes + 1);
        let filter_type = raw[src_offset];
        let src = &raw[src_offset + 1..src_offset + 1 + row_bytes];

        for i in 0..row_bytes {
            let x = src[i];
            let a = if i >= bpp { curr_row[i - bpp] } else { 0 };
            let b = prev_row[i];
            let c = if i >= bpp { prev_row[i - bpp] } else { 0 };
            curr_row[i] = match filter_type {
                0 => x,
                1 => x.wrapping_add(a),
                2 => x.wrapping_add(b),
                3 => x.wrapping_add(((u16::from(a) + u16::from(b)) / 2) as u8),
                4 => x.wrapping_add(paeth_predictor(a, b, c)),
                _ => return Err(WebError::InvalidImage("unsupported PNG scanline filter")),
            };
        }

        match color_type {
            0 => {
                for &g in &curr_row {
                    pixels_argb.push(pack_argb(255, g, g, g));
                }
            }
            2 => {
                let (triples, _) = curr_row.as_chunks::<3>();
                for &[r, g, b] in triples {
                    pixels_argb.push(pack_argb(255, r, g, b));
                }
            }
            3 => {
                for &idx in &curr_row {
                    let [r, g, b] = *palette
                        .get(usize::from(idx))
                        .ok_or(WebError::InvalidImage("PNG palette index out of range"))?;
                    let a = trns.get(usize::from(idx)).copied().unwrap_or(255);
                    pixels_argb.push(pack_argb(a, r, g, b));
                }
            }
            4 => {
                let (pairs, _) = curr_row.as_chunks::<2>();
                for &[g, a] in pairs {
                    pixels_argb.push(pack_argb(a, g, g, g));
                }
            }
            6 => {
                let (quads, _) = curr_row.as_chunks::<4>();
                for &[r, g, b, a] in quads {
                    pixels_argb.push(pack_argb(a, r, g, b));
                }
            }
            _ => unreachable!(),
        }
        core::mem::swap(&mut prev_row, &mut curr_row);
    }

    Ok(DecodedImage {
        width,
        height,
        pixels_argb,
    })
}

fn paeth_predictor(a: u8, b: u8, c: u8) -> u8 {
    let a = i32::from(a);
    let b = i32::from(b);
    let c = i32::from(c);
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

fn read_be_u32(bytes: &[u8], offset: usize) -> Result<u32, WebError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or(WebError::InvalidImage("truncated PNG integer"))?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

const fn pack_argb(a: u8, r: u8, g: u8, b: u8) -> u32 {
    ((a as u32) << 24) | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
}
