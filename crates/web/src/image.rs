// SPDX-License-Identifier: Apache-2.0
//! Bounded pure-Rust image decoder supporting PPM (P6/P3) and uncompressed 24/32-bit BMP.

use alloc::vec::Vec;

use crate::error::WebError;

/// Maximum permitted image width or height in pixels (`512x512`).
pub const MAX_IMAGE_DIM: u32 = 512;

/// Decoded image stored as row-major `0xAARRGGBB` pixels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedImage {
    pub width: u32,
    pub height: u32,
    pub pixels_argb: Vec<u32>,
}

/// Decodes PPM (`P6` binary / `P3` ASCII) or uncompressed 24-bit/32-bit Windows BMP images.
pub fn decode_image(bytes: &[u8]) -> Result<DecodedImage, WebError> {
    if bytes.starts_with(b"BM") {
        decode_bmp(bytes)
    } else if bytes.starts_with(b"P6") {
        decode_ppm(bytes, true)
    } else if bytes.starts_with(b"P3") {
        decode_ppm(bytes, false)
    } else {
        Err(WebError::InvalidImage("unsupported image format"))
    }
}

fn decode_ppm(bytes: &[u8], binary: bool) -> Result<DecodedImage, WebError> {
    let mut pos = 2usize;
    if pos >= bytes.len() || (!bytes[pos].is_ascii_whitespace() && bytes[pos] != b'#') {
        return Err(WebError::InvalidImage("invalid PPM magic delimiter"));
    }

    let width = read_ppm_u32(bytes, &mut pos)?;
    let height = read_ppm_u32(bytes, &mut pos)?;
    let maxval = read_ppm_u32(bytes, &mut pos)?;

    if width == 0 || height == 0 {
        return Err(WebError::InvalidImage("zero PPM dimension"));
    }
    if width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
        return Err(WebError::ImageTooLarge);
    }
    if maxval == 0 || maxval > 255 {
        return Err(WebError::InvalidImage("unsupported PPM maxval"));
    }

    let pixel_count = (width as usize)
        .checked_mul(height as usize)
        .ok_or(WebError::ImageTooLarge)?;

    let mut pixels_argb = Vec::with_capacity(pixel_count);

    if binary {
        // Per Netpbm P6 specification, a single whitespace byte separates maxval from raw RGB.
        if pos >= bytes.len() || !bytes[pos].is_ascii_whitespace() {
            return Err(WebError::InvalidImage("missing P6 header terminator"));
        }
        pos += 1;

        let needed = pixel_count.checked_mul(3).ok_or(WebError::ImageTooLarge)?;
        let end = pos
            .checked_add(needed)
            .ok_or(WebError::InvalidImage("truncated P6 pixel data"))?;
        if end > bytes.len() {
            return Err(WebError::InvalidImage("truncated P6 pixel data"));
        }

        let (triples, _) = bytes[pos..end].as_chunks::<3>();
        for &[r_raw, g_raw, b_raw] in triples {
            if u32::from(r_raw) > maxval || u32::from(g_raw) > maxval || u32::from(b_raw) > maxval {
                return Err(WebError::InvalidImage("PPM channel exceeds maxval"));
            }
            let r = scale_channel(u32::from(r_raw), maxval);
            let g = scale_channel(u32::from(g_raw), maxval);
            let b = scale_channel(u32::from(b_raw), maxval);
            pixels_argb.push(pack_argb(255, r, g, b));
        }
    } else {
        for _ in 0..pixel_count {
            let r_raw = read_ppm_u32(bytes, &mut pos)?;
            let g_raw = read_ppm_u32(bytes, &mut pos)?;
            let b_raw = read_ppm_u32(bytes, &mut pos)?;
            if r_raw > maxval || g_raw > maxval || b_raw > maxval {
                return Err(WebError::InvalidImage("PPM channel exceeds maxval"));
            }
            let r = scale_channel(r_raw, maxval);
            let g = scale_channel(g_raw, maxval);
            let b = scale_channel(b_raw, maxval);
            pixels_argb.push(pack_argb(255, r, g, b));
        }
    }

    Ok(DecodedImage {
        width,
        height,
        pixels_argb,
    })
}

fn read_ppm_u32(bytes: &[u8], pos: &mut usize) -> Result<u32, WebError> {
    let len = bytes.len();
    loop {
        while *pos < len && bytes[*pos].is_ascii_whitespace() {
            *pos += 1;
        }
        if *pos < len && bytes[*pos] == b'#' {
            while *pos < len && bytes[*pos] != b'\n' {
                *pos += 1;
            }
            continue;
        }
        break;
    }

    let start = *pos;
    while *pos < len && bytes[*pos].is_ascii_digit() {
        *pos += 1;
    }
    if *pos == start {
        return Err(WebError::InvalidImage(
            "unexpected EOF or non-numeric PPM token",
        ));
    }
    let token = core::str::from_utf8(&bytes[start..*pos])
        .map_err(|_| WebError::InvalidImage("invalid PPM UTF-8 token"))?;
    token
        .parse::<u32>()
        .map_err(|_| WebError::InvalidImage("PPM integer overflow"))
}

fn decode_bmp(bytes: &[u8]) -> Result<DecodedImage, WebError> {
    if bytes.len() < 54 {
        return Err(WebError::InvalidImage("truncated BMP header"));
    }

    let pixel_offset = read_le_u32(bytes, 10)? as usize;
    let dib_size = read_le_u32(bytes, 14)?;
    if dib_size < 40 {
        return Err(WebError::InvalidImage("unsupported BMP DIB header size"));
    }
    let header_end = 14usize
        .checked_add(dib_size as usize)
        .ok_or(WebError::InvalidImage("BMP header size overflow"))?;
    if header_end > bytes.len() || pixel_offset < header_end || pixel_offset > bytes.len() {
        return Err(WebError::InvalidImage("invalid BMP pixel offset"));
    }

    let raw_width = read_le_i32(bytes, 18)?;
    let raw_height = read_le_i32(bytes, 22)?;
    if raw_width <= 0 || raw_height == 0 || raw_height == i32::MIN {
        return Err(WebError::InvalidImage("invalid BMP dimensions"));
    }

    let width = raw_width as u32;
    let height = raw_height.unsigned_abs();
    let top_down = raw_height < 0;
    if width > MAX_IMAGE_DIM || height > MAX_IMAGE_DIM {
        return Err(WebError::ImageTooLarge);
    }

    let planes = read_le_u16(bytes, 26)?;
    let bpp = read_le_u16(bytes, 28)?;
    let compression = read_le_u32(bytes, 30)?;
    if planes != 1 {
        return Err(WebError::InvalidImage("invalid BMP planes count"));
    }
    if compression != 0 {
        return Err(WebError::InvalidImage("compressed BMP not supported"));
    }
    if bpp != 24 && bpp != 32 {
        return Err(WebError::InvalidImage("unsupported BMP bit depth"));
    }

    let bytes_per_pixel = usize::from(bpp / 8);
    let raw_row = (width as usize)
        .checked_mul(bytes_per_pixel)
        .ok_or(WebError::ImageTooLarge)?;
    let row_stride = raw_row.checked_add(3).ok_or(WebError::ImageTooLarge)? & !3;
    let total_pixel_bytes = row_stride
        .checked_mul(height as usize)
        .ok_or(WebError::ImageTooLarge)?;
    let pixel_end = pixel_offset
        .checked_add(total_pixel_bytes)
        .ok_or(WebError::InvalidImage("BMP pixel range overflow"))?;
    if pixel_end > bytes.len() {
        return Err(WebError::InvalidImage("truncated BMP pixel array"));
    }

    let pixel_count = (width as usize)
        .checked_mul(height as usize)
        .ok_or(WebError::ImageTooLarge)?;
    let mut pixels_argb = Vec::with_capacity(pixel_count);
    let mut any_nonzero_alpha = false;

    for dst_y in 0..height as usize {
        let src_y = if top_down {
            dst_y
        } else {
            height as usize - 1 - dst_y
        };
        let row_start = pixel_offset + src_y * row_stride;
        let row_slice = &bytes[row_start..row_start + raw_row];

        if bpp == 24 {
            let (triples, _) = row_slice.as_chunks::<3>();
            for &[b, g, r] in triples {
                pixels_argb.push(pack_argb(255, r, g, b));
            }
        } else {
            let (quads, _) = row_slice.as_chunks::<4>();
            for &[b, g, r, a] in quads {
                if a != 0 {
                    any_nonzero_alpha = true;
                }
                pixels_argb.push(pack_argb(a, r, g, b));
            }
        }
    }

    // Legacy 32-bit BI_RGB BMPs leave the reserved 4th byte at 0 for opaque pixels.
    if bpp == 32 && !any_nonzero_alpha {
        for px in &mut pixels_argb {
            *px |= 0xFF00_0000;
        }
    }

    Ok(DecodedImage {
        width,
        height,
        pixels_argb,
    })
}

fn read_le_u16(bytes: &[u8], offset: usize) -> Result<u16, WebError> {
    let slice = bytes
        .get(offset..offset + 2)
        .ok_or(WebError::InvalidImage("truncated BMP header"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_le_u32(bytes: &[u8], offset: usize) -> Result<u32, WebError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or(WebError::InvalidImage("truncated BMP header"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_le_i32(bytes: &[u8], offset: usize) -> Result<i32, WebError> {
    let slice = bytes
        .get(offset..offset + 4)
        .ok_or(WebError::InvalidImage("truncated BMP header"))?;
    Ok(i32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn scale_channel(val: u32, maxval: u32) -> u8 {
    if maxval == 255 {
        val as u8
    } else {
        ((val * 255 + maxval / 2) / maxval).min(255) as u8
    }
}

const fn pack_argb(a: u8, r: u8, g: u8, b: u8) -> u32 {
    ((a as u32) << 24) | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
}
