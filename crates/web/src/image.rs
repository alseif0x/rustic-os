// SPDX-License-Identifier: Apache-2.0
//! Bounded pure-Rust image decoder supporting PPM (P6/P3) and uncompressed 24/32-bit BMP.

use alloc::vec::Vec;

use crate::error::WebError;
use crate::jpeg::{decode_jpeg, is_jpeg};
use crate::png::{decode_png, is_png};
use crate::webp::{decode_webp, is_webp};

/// Maximum permitted image width or height in pixels (`1920x1920`, supporting FullHD screenshots).
pub const MAX_IMAGE_DIM: u32 = 1920;

/// Decoded image stored as row-major `0xAARRGGBB` pixels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedImage {
    pub width: u32,
    pub height: u32,
    pub pixels_argb: Vec<u32>,
}

/// Decodes PNG, Baseline DCT JPEG (`SOF0`), WebP (`VP8L`/`VP8X`), PPM (`P6` binary / `P3` ASCII),
/// or uncompressed 24-bit/32-bit Windows BMP images.
pub fn decode_image(bytes: &[u8]) -> Result<DecodedImage, WebError> {
    if is_png(bytes) {
        decode_png(bytes)
    } else if is_jpeg(bytes) {
        decode_jpeg(bytes)
    } else if is_webp(bytes) {
        decode_webp(bytes)
    } else if bytes.starts_with(b"BM") {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn rgb(argb: u32) -> (u8, u8, u8) {
        (
            ((argb >> 16) & 0xFF) as u8,
            ((argb >> 8) & 0xFF) as u8,
            (argb & 0xFF) as u8,
        )
    }

    #[test]
    fn decodes_real_png_and_rejects_crc_tampering() {
        // Real 8x8 PNG: left 4 cols (220,40,60), right 4 cols (30,180,90).
        let png: [u8; 82] = [
            137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 8, 0, 0, 0, 8,
            8, 2, 0, 0, 0, 75, 109, 41, 220, 0, 0, 0, 25, 73, 68, 65, 84, 120, 156, 99, 188, 163,
            97, 195, 0, 3, 78, 61, 114, 112, 54, 19, 3, 14, 48, 56, 37, 0, 170, 211, 2, 60, 117,
            40, 214, 9, 0, 0, 0, 0, 73, 69, 78, 68, 174, 66, 96, 130,
        ];
        let img = decode_image(&png).expect("decode real PNG");
        assert_eq!((img.width, img.height), (8, 8));
        for y in 0..8 {
            for x in 0..8 {
                let px = img.pixels_argb[y * 8 + x];
                if x < 4 {
                    assert_eq!(px, pack_argb(255, 220, 40, 60));
                } else {
                    assert_eq!(px, pack_argb(255, 30, 180, 90));
                }
            }
        }

        // Flip 1 bit in IDAT payload -> CRC mismatch must be rejected.
        let mut tampered = png;
        tampered[45] ^= 0x01;
        assert!(decode_image(&tampered).is_err());
    }

    #[test]
    fn decodes_real_baseline_jpeg_444_and_420() {
        // Real 8x8 baseline JPEG (4:4:4): left half (220,40,60), right half (30,180,90).
        let jpg_444: &[u8] = &[
            255, 216, 255, 224, 0, 16, 74, 70, 73, 70, 0, 1, 1, 0, 0, 1, 0, 1, 0, 0, 255, 219, 0,
            67, 0, 2, 1, 1, 1, 1, 1, 2, 1, 1, 1, 2, 2, 2, 2, 2, 4, 3, 2, 2, 2, 2, 5, 4, 4, 3, 4, 6,
            5, 6, 6, 6, 5, 6, 6, 6, 7, 9, 8, 6, 7, 9, 7, 6, 6, 8, 11, 8, 9, 10, 10, 10, 10, 10, 6,
            8, 11, 12, 11, 10, 12, 9, 10, 10, 10, 255, 219, 0, 67, 1, 2, 2, 2, 2, 2, 2, 5, 3, 3, 5,
            10, 7, 6, 7, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10,
            10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10,
            10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 255, 192, 0, 17, 8, 0, 8, 0, 8, 3, 1, 17, 0, 2,
            17, 1, 3, 17, 1, 255, 196, 0, 31, 0, 0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0,
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 255, 196, 0, 181, 16, 0, 2, 1, 3, 3, 2, 4, 3, 5, 5,
            4, 4, 0, 0, 1, 125, 1, 2, 3, 0, 4, 17, 5, 18, 33, 49, 65, 6, 19, 81, 97, 7, 34, 113,
            20, 50, 129, 145, 161, 8, 35, 66, 177, 193, 21, 82, 209, 240, 36, 51, 98, 114, 130, 9,
            10, 22, 23, 24, 25, 26, 37, 38, 39, 40, 41, 42, 52, 53, 54, 55, 56, 57, 58, 67, 68, 69,
            70, 71, 72, 73, 74, 83, 84, 85, 86, 87, 88, 89, 90, 99, 100, 101, 102, 103, 104, 105,
            106, 115, 116, 117, 118, 119, 120, 121, 122, 131, 132, 133, 134, 135, 136, 137, 138,
            146, 147, 148, 149, 150, 151, 152, 153, 154, 162, 163, 164, 165, 166, 167, 168, 169,
            170, 178, 179, 180, 181, 182, 183, 184, 185, 186, 194, 195, 196, 197, 198, 199, 200,
            201, 202, 210, 211, 212, 213, 214, 215, 216, 217, 218, 225, 226, 227, 228, 229, 230,
            231, 232, 233, 234, 241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 255, 196, 0, 31,
            1, 0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
            11, 255, 196, 0, 181, 17, 0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 119, 0, 1, 2, 3,
            17, 4, 5, 33, 49, 6, 18, 65, 81, 7, 97, 113, 19, 34, 50, 129, 8, 20, 66, 145, 161, 177,
            193, 9, 35, 51, 82, 240, 21, 98, 114, 209, 10, 22, 36, 52, 225, 37, 241, 23, 24, 25,
            26, 38, 39, 40, 41, 42, 53, 54, 55, 56, 57, 58, 67, 68, 69, 70, 71, 72, 73, 74, 83, 84,
            85, 86, 87, 88, 89, 90, 99, 100, 101, 102, 103, 104, 105, 106, 115, 116, 117, 118, 119,
            120, 121, 122, 130, 131, 132, 133, 134, 135, 136, 137, 138, 146, 147, 148, 149, 150,
            151, 152, 153, 154, 162, 163, 164, 165, 166, 167, 168, 169, 170, 178, 179, 180, 181,
            182, 183, 184, 185, 186, 194, 195, 196, 197, 198, 199, 200, 201, 202, 210, 211, 212,
            213, 214, 215, 216, 217, 218, 226, 227, 228, 229, 230, 231, 232, 233, 234, 242, 243,
            244, 245, 246, 247, 248, 249, 250, 255, 218, 0, 12, 3, 1, 0, 2, 17, 3, 17, 0, 63, 0,
            243, 159, 130, 223, 243, 19, 255, 0, 182, 63, 251, 82, 191, 47, 62, 163, 246, 141, 255,
            0, 205, 47, 255, 0, 115, 191, 251, 168, 127, 255, 217,
        ];
        let img = decode_image(jpg_444).expect("decode real 4:4:4 JPEG");
        assert_eq!((img.width, img.height), (8, 8));
        // Left pixel (0,4) should be strongly reddish (~220,40,60); right pixel (7,4) strongly greenish (~30,180,90).
        let (lr, lg, lb) = rgb(img.pixels_argb[4 * 8]);
        assert!(lr > 190 && lg < 70 && lb < 90, "left=({lr},{lg},{lb})");
        let (rr, rg, rb) = rgb(img.pixels_argb[4 * 8 + 7]);
        assert!(rr < 60 && rg > 150 && rb > 60, "right=({rr},{rg},{rb})");

        // Real 8x8 baseline JPEG (4:2:0 subsampled).
        let jpg_420: &[u8] = &[
            255, 216, 255, 224, 0, 16, 74, 70, 73, 70, 0, 1, 1, 0, 0, 1, 0, 1, 0, 0, 255, 219, 0,
            67, 0, 2, 1, 1, 1, 1, 1, 2, 1, 1, 1, 2, 2, 2, 2, 2, 4, 3, 2, 2, 2, 2, 5, 4, 4, 3, 4, 6,
            5, 6, 6, 6, 5, 6, 6, 6, 7, 9, 8, 6, 7, 9, 7, 6, 6, 8, 11, 8, 9, 10, 10, 10, 10, 10, 6,
            8, 11, 12, 11, 10, 12, 9, 10, 10, 10, 255, 219, 0, 67, 1, 2, 2, 2, 2, 2, 2, 5, 3, 3, 5,
            10, 7, 6, 7, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10,
            10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 10,
            10, 10, 10, 10, 10, 10, 10, 10, 10, 10, 255, 192, 0, 17, 8, 0, 8, 0, 8, 3, 1, 34, 0, 2,
            17, 1, 3, 17, 1, 255, 196, 0, 31, 0, 0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0,
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 255, 196, 0, 181, 16, 0, 2, 1, 3, 3, 2, 4, 3, 5, 5,
            4, 4, 0, 0, 1, 125, 1, 2, 3, 0, 4, 17, 5, 18, 33, 49, 65, 6, 19, 81, 97, 7, 34, 113,
            20, 50, 129, 145, 161, 8, 35, 66, 177, 193, 21, 82, 209, 240, 36, 51, 98, 114, 130, 9,
            10, 22, 23, 24, 25, 26, 37, 38, 39, 40, 41, 42, 52, 53, 54, 55, 56, 57, 58, 67, 68, 69,
            70, 71, 72, 73, 74, 83, 84, 85, 86, 87, 88, 89, 90, 99, 100, 101, 102, 103, 104, 105,
            106, 115, 116, 117, 118, 119, 120, 121, 122, 131, 132, 133, 134, 135, 136, 137, 138,
            146, 147, 148, 149, 150, 151, 152, 153, 154, 162, 163, 164, 165, 166, 167, 168, 169,
            170, 178, 179, 180, 181, 182, 183, 184, 185, 186, 194, 195, 196, 197, 198, 199, 200,
            201, 202, 210, 211, 212, 213, 214, 215, 216, 217, 218, 225, 226, 227, 228, 229, 230,
            231, 232, 233, 234, 241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 255, 196, 0, 31,
            1, 0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
            11, 255, 196, 0, 181, 17, 0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 119, 0, 1, 2, 3,
            17, 4, 5, 33, 49, 6, 18, 65, 81, 7, 97, 113, 19, 34, 50, 129, 8, 20, 66, 145, 161, 177,
            193, 9, 35, 51, 82, 240, 21, 98, 114, 209, 10, 22, 36, 52, 225, 37, 241, 23, 24, 25,
            26, 38, 39, 40, 41, 42, 53, 54, 55, 56, 57, 58, 67, 68, 69, 70, 71, 72, 73, 74, 83, 84,
            85, 86, 87, 88, 89, 90, 99, 100, 101, 102, 103, 104, 105, 106, 115, 116, 117, 118, 119,
            120, 121, 122, 130, 131, 132, 133, 134, 135, 136, 137, 138, 146, 147, 148, 149, 150,
            151, 152, 153, 154, 162, 163, 164, 165, 166, 167, 168, 169, 170, 178, 179, 180, 181,
            182, 183, 184, 185, 186, 194, 195, 196, 197, 198, 199, 200, 201, 202, 210, 211, 212,
            213, 214, 215, 216, 217, 218, 226, 227, 228, 229, 230, 231, 232, 233, 234, 242, 243,
            244, 245, 246, 247, 248, 249, 250, 255, 218, 0, 12, 3, 1, 0, 2, 17, 3, 17, 0, 63, 0,
            243, 159, 130, 223, 243, 19, 255, 0, 182, 63, 251, 82, 138, 40, 175, 203, 207, 194,
            254, 153, 31, 242, 146, 25, 231, 253, 203, 127, 234, 30, 28, 255, 217,
        ];
        let img2 = decode_image(jpg_420).expect("decode real 4:2:0 JPEG");
        assert_eq!((img2.width, img2.height), (8, 8));
        let (lr2, lg2, lb2) = rgb(img2.pixels_argb[4 * 8]);
        assert!(
            lr2 > 180 && lg2 < 80 && lb2 < 100,
            "left420=({lr2},{lg2},{lb2})"
        );
        let (rr2, rg2, rb2) = rgb(img2.pixels_argb[4 * 8 + 7]);
        assert!(
            rr2 < 70 && rg2 > 140 && rb2 > 50,
            "right420=({rr2},{rg2},{rb2})"
        );

        // Truncated JPEG rejected cleanly.
        assert!(decode_image(&jpg_444[..40]).is_err());
    }
}
