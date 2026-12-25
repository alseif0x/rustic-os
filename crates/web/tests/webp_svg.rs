// SPDX-License-Identifier: Apache-2.0
//! Pixel-exact RFC 9649 WebP (`VP8L` + `VP8X`) decoding tests against real `libwebp`
//! lossless bitstreams covering palette packing, Predictor/Color/SubtractGreen transforms,
//! LZ77 backward references, color cache, alpha transparency, and corruption rejection.

#![forbid(unsafe_code)]

use rustic_web::{WebError, decode_image, decode_webp, is_webp, parse_html, rasterize_svg_node};

const WEBP_PAL2: &[u8] = &[
    82, 73, 70, 70, 36, 0, 0, 0, 87, 69, 66, 80, 86, 80, 56, 76, 24, 0, 0, 0, 47, 3, 192, 0, 16,
    53, 16, 100, 219, 220, 95, 250, 26, 221, 254, 79, 224, 1, 255, 99, 189, 148, 72, 9,
];

const WEBP_GRAD: &[u8] = &[
    82, 73, 70, 70, 52, 0, 0, 0, 87, 69, 66, 80, 86, 80, 56, 76, 39, 0, 0, 0, 47, 15, 192, 2, 16,
    185, 140, 232, 127, 236, 34, 162, 255, 97, 80, 208, 182, 13, 83, 16, 229, 79, 247, 109, 0, 170,
    129, 104, 194, 212, 78, 192, 144, 74, 222, 161, 210, 222, 1, 0,
];

const WEBP_COMPLEX: &[u8] = &[
    82, 73, 70, 70, 34, 4, 0, 0, 87, 69, 66, 80, 86, 80, 56, 76, 21, 4, 0, 0, 47, 31, 192, 3, 16,
    205, 85, 32, 162, 255, 49, 24, 252, 80, 220, 182, 109, 164, 180, 29, 164, 251, 207, 117, 14,
    96, 244, 101, 24, 253, 15, 0, 10, 128, 2, 49, 65, 12, 19, 204, 20, 159, 45, 8, 40, 226, 89, 4,
    5, 105, 27, 48, 157, 127, 219, 87, 66, 68, 76, 0, 200, 162, 151, 89, 70, 146, 0, 174, 122, 152,
    241, 103, 187, 235, 222, 192, 109, 108, 219, 74, 213, 199, 163, 116, 250, 208, 23, 225, 238,
    118, 30, 174, 41, 100, 242, 117, 24, 197, 182, 157, 198, 67, 86, 93, 49, 202, 168, 134, 72,
    137, 132, 74, 200, 84, 0, 131, 128, 42, 193, 37, 133, 4, 252, 121, 2, 196, 130, 201, 172, 242,
    63, 179, 82, 27, 128, 12, 131, 244, 76, 206, 104, 141, 44, 108, 219, 206, 70, 178, 109, 175,
    109, 239, 30, 217, 60, 182, 85, 28, 173, 109, 219, 54, 134, 107, 239, 142, 103, 178, 249, 251,
    183, 163, 160, 8, 54, 185, 84, 255, 215, 142, 173, 75, 174, 3, 64, 138, 221, 156, 214, 148,
    210, 98, 168, 172, 213, 86, 169, 172, 211, 251, 128, 208, 23, 224, 7, 152, 170, 224, 211, 134,
    153, 153, 205, 184, 26, 141, 174, 10, 172, 86, 19, 172, 232, 228, 154, 93, 165, 26, 133, 193,
    48, 90, 153, 109, 69, 220, 201, 15, 97, 133, 48, 101, 8, 251, 243, 7, 128, 41, 170, 145, 150,
    232, 54, 74, 162, 25, 25, 21, 9, 73, 169, 33, 21, 232, 111, 85, 32, 71, 107, 128, 209, 3, 206,
    111, 40, 84, 69, 60, 152, 176, 158, 27, 80, 22, 145, 104, 198, 176, 136, 27, 201, 41, 0, 74,
    71, 21, 210, 114, 130, 134, 249, 38, 171, 176, 107, 82, 254, 127, 169, 174, 5, 211, 116, 59,
    204, 60, 227, 117, 85, 112, 191, 99, 44, 59, 65, 105, 145, 37, 223, 248, 185, 7, 76, 152, 103,
    7, 197, 199, 241, 74, 221, 147, 114, 243, 145, 23, 5, 64, 175, 88, 70, 77, 102, 226, 24, 185,
    21, 2, 113, 41, 32, 12, 176, 111, 41, 112, 47, 214, 5, 24, 171, 97, 210, 183, 119, 97, 76, 36,
    195, 113, 52, 176, 15, 90, 228, 50, 53, 115, 60, 106, 56, 139, 250, 9, 0, 230, 227, 149, 180,
    146, 207, 125, 79, 29, 149, 84, 222, 109, 191, 30, 50, 199, 174, 164, 105, 102, 136, 204, 184,
    74, 172, 105, 113, 87, 232, 197, 53, 219, 222, 137, 116, 104, 228, 201, 38, 167, 223, 94, 96,
    208, 195, 162, 62, 65, 109, 220, 120, 120, 115, 243, 49, 221, 26, 128, 84, 81, 165, 180, 2, 36,
    163, 88, 77, 122, 235, 3, 36, 4, 47, 112, 90, 106, 31, 8, 98, 124, 147, 66, 91, 14, 224, 155,
    62, 133, 246, 82, 184, 143, 60, 23, 152, 111, 197, 92, 234, 229, 225, 70, 211, 154, 69, 94, 1,
    208, 59, 134, 22, 186, 75, 233, 74, 156, 117, 126, 108, 86, 182, 252, 223, 210, 10, 127, 25,
    54, 125, 19, 50, 113, 156, 127, 26, 50, 125, 109, 172, 38, 65, 129, 137, 150, 55, 192, 197,
    243, 26, 124, 49, 75, 60, 254, 160, 12, 249, 217, 242, 44, 175, 72, 215, 150, 148, 143, 192,
    80, 175, 120, 13, 221, 186, 8, 139, 100, 115, 193, 171, 165, 118, 7, 40, 241, 93, 154, 107,
    171, 129, 250, 134, 210, 25, 246, 89, 240, 226, 55, 246, 154, 23, 69, 59, 141, 229, 69, 38,
    162, 213, 67, 147, 4, 128, 235, 163, 121, 208, 94, 225, 208, 219, 186, 169, 201, 207, 179, 46,
    59, 99, 139, 92, 41, 208, 210, 208, 163, 158, 174, 102, 190, 105, 4, 28, 186, 79, 149, 163,
    202, 196, 243, 37, 39, 235, 29, 209, 116, 160, 102, 241, 200, 192, 62, 157, 66, 27, 67, 78, 58,
    46, 7, 173, 205, 119, 159, 221, 224, 174, 170, 201, 242, 28, 40, 91, 174, 145, 64, 122, 12, 29,
    223, 100, 0, 211, 233, 79, 221, 236, 25, 119, 86, 189, 251, 40, 68, 16, 210, 81, 98, 23, 118,
    76, 254, 232, 242, 42, 53, 31, 163, 118, 17, 16, 0, 187, 227, 10, 161, 130, 74, 204, 146, 177,
    121, 101, 107, 59, 154, 151, 178, 90, 56, 13, 219, 159, 101, 226, 66, 115, 234, 190, 250, 131,
    192, 220, 232, 29, 207, 236, 238, 55, 170, 11, 225, 28, 243, 247, 228, 84, 127, 153, 227, 141,
    187, 115, 164, 23, 5, 64, 31, 163, 165, 80, 233, 77, 215, 226, 170, 172, 210, 186, 171, 134,
    235, 61, 242, 37, 22, 104, 13, 246, 130, 183, 6, 171, 130, 48, 246, 113, 92, 149, 62, 17, 172,
    95, 177, 20, 161, 182, 153, 49, 79, 229, 46, 147, 138, 47, 213, 92, 253, 97, 175, 11, 0, 246,
    240, 94, 225, 72, 217, 243, 63, 75, 148, 43, 252, 115, 18, 111, 205, 81, 239, 6, 3, 243, 181,
    60, 227, 22, 38, 127, 184, 168, 60, 207, 77, 75, 232, 227, 205, 127, 121, 111, 230, 186, 119,
    127, 82, 208, 56, 23, 246, 110, 45, 207, 27, 186, 250, 195, 225, 251, 214, 0, 168, 10, 33, 165,
    229, 152, 174, 75, 147, 59, 246, 116, 95, 149, 114, 163, 212, 21, 84, 29, 211, 62, 16, 234,
    166, 207, 84, 193, 214, 47, 227, 231, 171, 222, 237, 112, 219, 212, 96, 197, 119, 204, 24, 121,
    47, 232, 234, 86, 252, 158, 136, 171, 44, 173, 148, 250, 238, 223, 194, 147, 25, 100, 89, 2,
    238, 27, 151, 33, 190, 100, 245, 52, 148, 125, 19, 178, 153, 11, 221, 225, 162, 170, 166, 154,
    185, 119, 31, 97, 196, 223, 88, 221, 60, 94, 133, 189, 75, 53, 62, 156, 245, 8, 127, 140, 244,
    64, 182, 214, 74, 176, 75, 168, 10, 43, 125, 115, 245, 243, 117, 135, 152, 98, 179, 38, 112,
    40, 156, 174, 41, 172, 130, 80, 253, 120, 119, 21, 74, 24, 59, 182, 88, 128, 180, 134, 166,
    247, 169, 210, 181, 76, 165, 151, 18, 87, 199, 218, 29, 2, 0,
];

fn argb(a: u32, r: u32, g: u32, b: u32) -> u32 {
    (a << 24) | (r << 16) | (g << 8) | b
}

#[test]
fn decodes_real_libwebp_vp8l_palette_gradient_complex_and_vp8x_pixel_for_pixel() {
    assert!(is_webp(WEBP_PAL2));

    // 1. 4x4 2-color palette RGBA
    let pal = decode_image(WEBP_PAL2).expect("decode WEBP_PAL2");
    assert_eq!((pal.width, pal.height), (4, 4));
    for y in 0..4usize {
        for x in 0..4usize {
            let expected = if (x + y).is_multiple_of(2) {
                argb(255, 255, 0, 0)
            } else {
                argb(128, 0, 255, 128)
            };
            assert_eq!(
                pal.pixels_argb[y * 4 + x],
                expected,
                "pal mismatch at ({x},{y})"
            );
        }
    }

    // 2. 16x12 smooth RGBA gradient (Predictor + SubtractGreen + Color transforms)
    let grad = decode_image(WEBP_GRAD).expect("decode WEBP_GRAD");
    assert_eq!((grad.width, grad.height), (16, 12));
    for y in 0..12u32 {
        for x in 0..16u32 {
            let expected = argb(
                if y < 6 { 255 } else { 180 },
                x * 16,
                y * 20,
                ((x + y) * 9) & 255,
            );
            assert_eq!(
                grad.pixels_argb[(y * 16 + x) as usize],
                expected,
                "grad mismatch at ({x},{y})"
            );
        }
    }

    // 3. 32x16 complex RGBA texture (LZ77 + 2D distance + Color Cache)
    let cx = decode_image(WEBP_COMPLEX).expect("decode WEBP_COMPLEX");
    assert_eq!((cx.width, cx.height), (32, 16));
    for y in 0..16u32 {
        for x in 0..32u32 {
            let r = ((x * 37 + y * 13) ^ (x * y)) & 255;
            let g = ((x * 11 + y * 53) + 17) & 255;
            let b = (((x * 29) ^ (y * 41)) + 99) & 255;
            let a = if !x.is_multiple_of(5) { 255 } else { 200 };
            assert_eq!(
                cx.pixels_argb[(y * 32 + x) as usize],
                argb(a, r, g, b),
                "complex mismatch at ({x},{y})"
            );
        }
    }

    // 4. VP8X extended container wrapping VP8L chunk
    let vp8l_chunk = &WEBP_PAL2[12..];
    let mut vp8x = Vec::new();
    vp8x.extend_from_slice(b"RIFF");
    let riff_len = (4 + 8 + 10 + vp8l_chunk.len()) as u32;
    vp8x.extend_from_slice(&riff_len.to_le_bytes());
    vp8x.extend_from_slice(b"WEBP");
    vp8x.extend_from_slice(b"VP8X");
    vp8x.extend_from_slice(&10u32.to_le_bytes());
    vp8x.extend_from_slice(&[0x10, 0, 0, 0, 3, 0, 0, 3, 0, 0]);
    vp8x.extend_from_slice(vp8l_chunk);
    let ext = decode_webp(&vp8x).expect("decode VP8X+VP8L");
    assert_eq!(ext, pal);

    // 5. Truncated / corrupt WebP rejected cleanly
    assert!(matches!(
        decode_webp(&WEBP_PAL2[..20]),
        Err(WebError::InvalidImage(_))
    ));
    assert!(matches!(
        decode_webp(b"NOT_A_WEBP_FILE"),
        Err(WebError::InvalidImage(_))
    ));
}

#[test]
fn expanded_inline_svg_renders_gradient_rounded_rect_ellipse_bezier_and_group_transform() {
    let html = r##"
    <svg width="80" height="40" viewBox="0 0 80 40">
      <defs>
        <linearGradient id="bg" x1="0%" y1="0%" x2="100%" y2="0%">
          <stop offset="0%" stop-color="#1e40af"/>
          <stop offset="100%" stop-color="#06b6d4"/>
        </linearGradient>
      </defs>
      <rect x="0" y="0" width="80" height="40" rx="8" fill="url(#bg)"/>
      <g transform="translate(10, 5)" opacity="0.9">
        <ellipse cx="20" cy="15" rx="14" ry="8" fill="#f59e0b"/>
        <path d="M 5 25 C 20 5 40 5 55 25 Q 30 34 5 25 Z" fill="#ffffff" fill-opacity="0.7"/>
      </g>
    </svg>
    "##;
    let dom = parse_html(html);
    let svg_id = dom.find_by_tag("svg")[0];
    let img = rasterize_svg_node(&dom, svg_id).expect("svg rasterize");
    assert_eq!((img.width, img.height), (80, 40));
    // Corner pixel (0,0) clipped outside rx=8 rounded corner -> transparent (alpha=0)
    assert_eq!(
        img.pixels_argb[0] >> 24,
        0,
        "rounded corner must be transparent"
    );
    // Left gradient edge (x=2, y=20) should be deep blue (#1e40af); right edge (x=77, y=20) cyan (#06b6d4)
    let left_px = img.pixels_argb[20 * 80 + 2];
    let right_px = img.pixels_argb[20 * 80 + 77];
    assert_ne!(
        left_px, right_px,
        "linearGradient must interpolate across width"
    );
    assert!(
        (right_px & 0xff) > 180 && ((right_px >> 8) & 0xff) > 150,
        "right cyan={right_px:#x}"
    );
    // Inside transformed ellipse + Bézier overlap around (30, 20) -> warm bright pixels blended
    let mid_px = img.pixels_argb[20 * 80 + 30];
    assert!(
        ((mid_px >> 16) & 0xff) > 180,
        "ellipse/bezier pixel={mid_px:#x}"
    );
}
