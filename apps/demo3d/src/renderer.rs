// SPDX-License-Identifier: Apache-2.0
//! Pure integer/fixed-point 3D cube software rasterizer and 4x4 MSAA HUD surface encoder.
//!
//! Renders a perspective-projected, backface-culled, Lambertian-lit, Z-sorted shaded +
//! wireframe 3D cube onto a `360x240` ARGB offscreen framebuffer, then downsamples
//! with 4x4 supersampling into a compact `90x72` ARGB transport buffer (with crisp
//! bottom button controls) sized cleanly under `RBusClient`'s 32 KiB call-input limit.

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

/// Full offscreen 3D software rasterization width in pixels.
pub const RENDER_W: u32 = 360;
/// Full offscreen 3D software rasterization height in pixels.
pub const RENDER_H: u32 = 240;

/// Compact zero-copy `ui.present_surface` transport width (`90 * 4 = 360` client px).
pub const PRESENT_W: u32 = 90;
/// Compact zero-copy `ui.present_surface` transport height (`72 * 4 = 288` client px).
pub const PRESENT_H: u32 = 72;
/// Top viewport height in transport surface (`60 * 4 = 240` px = exact 4x4 downsample of `360x240`).
pub const PRESENT_CUBE_H: u32 = 60;

/// Fixed-point Q12 unity (`1.0 == 4096`).
const Q12: i32 = 4096;

/// Quarter-wave `sin(deg) * 4096` lookup table for `deg = 0..=90`.
const SIN_LUT_Q12: [i16; 91] = [
    0, 71, 143, 214, 286, 357, 428, 499, 570, 641, 711, 782, 852, 921, 991, 1060, 1129, 1198, 1266,
    1334, 1401, 1468, 1534, 1600, 1666, 1731, 1796, 1860, 1923, 1986, 2048, 2110, 2171, 2231, 2290,
    2349, 2408, 2465, 2522, 2578, 2633, 2687, 2741, 2793, 2845, 2896, 2946, 2996, 3044, 3091, 3138,
    3183, 3228, 3271, 3314, 3355, 3396, 3435, 3474, 3511, 3547, 3582, 3616, 3649, 3681, 3712, 3741,
    3770, 3797, 3823, 3849, 3873, 3896, 3917, 3938, 3957, 3975, 3992, 4008, 4023, 4036, 4048, 4059,
    4069, 4077, 4084, 4090, 4094, 4095, 4096, 4096,
];

/// Fixed-point sine (`Q12`: `[-4096, 4096]`) for any integer degree angle.
pub fn sin_q12(deg: i32) -> i32 {
    let a = deg.rem_euclid(360) as usize;
    if a <= 90 {
        i32::from(SIN_LUT_Q12[a])
    } else if a <= 180 {
        i32::from(SIN_LUT_Q12[180 - a])
    } else if a <= 270 {
        -i32::from(SIN_LUT_Q12[a - 180])
    } else {
        -i32::from(SIN_LUT_Q12[360 - a])
    }
}

/// Fixed-point cosine (`Q12`: `[-4096, 4096]`) for any integer degree angle.
pub fn cos_q12(deg: i32) -> i32 {
    sin_q12(deg + 90)
}

#[derive(Clone, Copy)]
struct Vec3 {
    x: i32,
    y: i32,
    z: i32,
}

#[derive(Clone, Copy)]
struct FaceDef {
    verts: [usize; 4],
    normal: Vec3,
    color: (u8, u8, u8),
}

/// Summary statistics from one rendered 3D cube frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameStats {
    pub visible_faces: usize,
    pub shaded_pixels: usize,
    pub distinct_face_colors: usize,
}

/// Cube vertices in Q12 coordinates (`[-1, +1]^3`).
const CUBE_VERTS: [Vec3; 8] = [
    Vec3 {
        x: -Q12,
        y: -Q12,
        z: -Q12,
    }, // 0
    Vec3 {
        x: Q12,
        y: -Q12,
        z: -Q12,
    }, // 1
    Vec3 {
        x: Q12,
        y: Q12,
        z: -Q12,
    }, // 2
    Vec3 {
        x: -Q12,
        y: Q12,
        z: -Q12,
    }, // 3
    Vec3 {
        x: -Q12,
        y: -Q12,
        z: Q12,
    }, // 4
    Vec3 {
        x: Q12,
        y: -Q12,
        z: Q12,
    }, // 5
    Vec3 {
        x: Q12,
        y: Q12,
        z: Q12,
    }, // 6
    Vec3 {
        x: -Q12,
        y: Q12,
        z: Q12,
    }, // 7
];

/// Six cube faces (outward-facing CCW winding in right-handed space where +Y is up).
const CUBE_FACES: [FaceDef; 6] = [
    // Front (+Z): vibrant sky cyan
    FaceDef {
        verts: [4, 5, 6, 7],
        normal: Vec3 { x: 0, y: 0, z: Q12 },
        color: (56, 189, 248),
    },
    // Back (-Z): warm coral
    FaceDef {
        verts: [1, 0, 3, 2],
        normal: Vec3 {
            x: 0,
            y: 0,
            z: -Q12,
        },
        color: (248, 113, 113),
    },
    // Right (+X): emerald green
    FaceDef {
        verts: [5, 1, 2, 6],
        normal: Vec3 { x: Q12, y: 0, z: 0 },
        color: (52, 211, 153),
    },
    // Left (-X): amber gold
    FaceDef {
        verts: [0, 4, 7, 3],
        normal: Vec3 {
            x: -Q12,
            y: 0,
            z: 0,
        },
        color: (251, 191, 36),
    },
    // Top (+Y): bright lavender
    FaceDef {
        verts: [7, 6, 2, 3],
        normal: Vec3 { x: 0, y: Q12, z: 0 },
        color: (167, 139, 250),
    },
    // Bottom (-Y): deep cobalt
    FaceDef {
        verts: [0, 1, 5, 4],
        normal: Vec3 {
            x: 0,
            y: -Q12,
            z: 0,
        },
        color: (96, 165, 250),
    },
];

fn rotate_xyz(v: Vec3, yaw_deg: i32, pitch_deg: i32, roll_deg: i32) -> Vec3 {
    // 1. Rotate around Y (yaw).
    let sy = sin_q12(yaw_deg);
    let cy = cos_q12(yaw_deg);
    let x1 = (v.x * cy + v.z * sy) / Q12;
    let y1 = v.y;
    let z1 = (-v.x * sy + v.z * cy) / Q12;

    // 2. Rotate around X (pitch).
    let sx = sin_q12(pitch_deg);
    let cx = cos_q12(pitch_deg);
    let x2 = x1;
    let y2 = (y1 * cx - z1 * sx) / Q12;
    let z2 = (y1 * sx + z1 * cx) / Q12;

    // 3. Rotate around Z (subtle roll).
    let sz = sin_q12(roll_deg);
    let cz = cos_q12(roll_deg);
    Vec3 {
        x: (x2 * cz - y2 * sz) / Q12,
        y: (x2 * sz + y2 * cz) / Q12,
        z: z2,
    }
}

/// Renders the deep-space gradient background for pixel `(x, y)` in a `(w, h)` viewport.
pub fn background_argb(x: u32, y: u32, _w: u32, h: u32) -> u32 {
    let h_max = h.saturating_sub(1).max(1);
    let r = 9 + (y * 12) / h_max;
    let g = 14 + (y * 18) / h_max;
    let b = 28 + (y * 34) / h_max;
    // Subtle dark-space coordinate grid accents in the lower half.
    if y > (h * 2) / 3 && (y.is_multiple_of(18) || x.is_multiple_of(24)) {
        return pack_argb(255, (r + 8) as u8, (g + 12) as u8, (b + 20) as u8);
    }
    pack_argb(255, r as u8, g as u8, b as u8)
}

const fn pack_argb(a: u8, r: u8, g: u8, b: u8) -> u32 {
    ((a as u32) << 24) | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
}

/// Renders a perspective-projected, backface-culled, Lambertian-lit, Z-sorted shaded +
/// crisp wireframe 3D cube onto a `(width x height)` ARGB offscreen framebuffer.
pub fn render_cube_frame(width: u32, height: u32, angle_deg: i32) -> (Vec<u32>, FrameStats) {
    let w = width.max(16) as usize;
    let h = height.max(16) as usize;
    let mut fb = vec![0u32; w * h];
    for y in 0..h {
        for x in 0..w {
            fb[y * w + x] = background_argb(x as u32, y as u32, w as u32, h as u32);
        }
    }

    let pitch_deg = 24;
    let roll_deg = 8;

    let mut rot_verts = [Vec3 { x: 0, y: 0, z: 0 }; 8];
    let mut screen = [(0i32, 0i32); 8];
    let cam_dist = Q12 * 4; // camera sits at z = +4.0 looking toward -Z
    let focal = ((w.min(h) as i32) * 14) / 10;
    let cx = (w as i32) / 2;
    let cy = (h as i32) / 2;

    for i in 0..8 {
        let rv = rotate_xyz(CUBE_VERTS[i], angle_deg, pitch_deg, roll_deg);
        rot_verts[i] = rv;
        let depth = (cam_dist - rv.z).max(Q12 / 2);
        let sx = cx + (rv.x * focal) / depth;
        let sy = cy - (rv.y * focal) / depth;
        screen[i] = (sx, sy);
    }

    // Normalized-ish directional light vector in Q12 (top-right-front).
    let light = Vec3 {
        x: 2048,
        y: 2600,
        z: 2450,
    };

    struct DrawFace {
        pts: [(i32, i32); 4],
        avg_z: i32,
        fill_argb: u32,
        edge_argb: u32,
    }

    let mut visible: Vec<DrawFace> = Vec::with_capacity(6);
    for face in &CUBE_FACES {
        let p0 = screen[face.verts[0]];
        let p1 = screen[face.verts[1]];
        let p2 = screen[face.verts[2]];
        let p3 = screen[face.verts[3]];

        // Screen-space 2D cross product (Y grows down, so CCW front face has negative cross).
        let cross = (p1.0 - p0.0) * (p2.1 - p0.1) - (p1.1 - p0.1) * (p2.0 - p0.0);
        if cross >= 0 {
            continue;
        }

        let rn = rotate_xyz(face.normal, angle_deg, pitch_deg, roll_deg);
        let ndotl = ((rn.x * light.x + rn.y * light.y + rn.z * light.z) / Q12).max(0);
        // Ambient 0.30 + Lambertian diffuse 0.70 in Q12.
        let intensity = (1228 + (ndotl * 2868) / Q12).clamp(1100, Q12);
        let r = ((i32::from(face.color.0) * intensity) / Q12).min(255) as u8;
        let g = ((i32::from(face.color.1) * intensity) / Q12).min(255) as u8;
        let b = ((i32::from(face.color.2) * intensity) / Q12).min(255) as u8;
        let fill_argb = pack_argb(255, r, g, b);
        let edge_argb = pack_argb(
            255,
            r.saturating_add(55),
            g.saturating_add(55),
            b.saturating_add(55),
        );

        let avg_z = (rot_verts[face.verts[0]].z
            + rot_verts[face.verts[1]].z
            + rot_verts[face.verts[2]].z
            + rot_verts[face.verts[3]].z)
            / 4;

        visible.push(DrawFace {
            pts: [p0, p1, p2, p3],
            avg_z,
            fill_argb,
            edge_argb,
        });
    }

    // Painter's algorithm Z-sort: farthest (most negative Z) first, nearest (+Z) last.
    visible.sort_by_key(|f| f.avg_z);

    let mut distinct_colors: Vec<u32> = Vec::new();
    let mut shaded_pixels = 0usize;
    for face in &visible {
        if !distinct_colors.contains(&face.fill_argb) {
            distinct_colors.push(face.fill_argb);
        }
        shaded_pixels += fill_triangle(
            &mut fb,
            w,
            h,
            face.pts[0],
            face.pts[1],
            face.pts[2],
            face.fill_argb,
        );
        shaded_pixels += fill_triangle(
            &mut fb,
            w,
            h,
            face.pts[0],
            face.pts[2],
            face.pts[3],
            face.fill_argb,
        );

        // Crisp bright wireframe edges around the quad.
        draw_line(&mut fb, w, h, face.pts[0], face.pts[1], face.edge_argb);
        draw_line(&mut fb, w, h, face.pts[1], face.pts[2], face.edge_argb);
        draw_line(&mut fb, w, h, face.pts[2], face.pts[3], face.edge_argb);
        draw_line(&mut fb, w, h, face.pts[3], face.pts[0], face.edge_argb);
    }

    let stats = FrameStats {
        visible_faces: visible.len(),
        shaded_pixels,
        distinct_face_colors: distinct_colors.len(),
    };
    (fb, stats)
}

fn edge_fn(a: (i32, i32), b: (i32, i32), p: (i32, i32)) -> i32 {
    (p.0 - a.0) * (b.1 - a.1) - (p.1 - a.1) * (b.0 - a.0)
}

/// Exact integer scanline triangle rasterizer (clockwise/CCW agnostic via area sign).
fn fill_triangle(
    fb: &mut [u32],
    w: usize,
    h: usize,
    v0: (i32, i32),
    v1: (i32, i32),
    v2: (i32, i32),
    color: u32,
) -> usize {
    let area = edge_fn(v0, v1, v2);
    if area == 0 {
        return 0;
    }
    let (a, b, c) = if area > 0 { (v0, v1, v2) } else { (v0, v2, v1) };
    let min_x = a.0.min(b.0).min(c.0).max(0);
    let max_x = a.0.max(b.0).max(c.0).min(w as i32 - 1);
    let min_y = a.1.min(b.1).min(c.1).max(0);
    let max_y = a.1.max(b.1).max(c.1).min(h as i32 - 1);

    let mut count = 0usize;
    for y in min_y..=max_y {
        let row = (y as usize) * w;
        for x in min_x..=max_x {
            let p = (x, y);
            if edge_fn(a, b, p) >= 0 && edge_fn(b, c, p) >= 0 && edge_fn(c, a, p) >= 0 {
                fb[row + (x as usize)] = color;
                count += 1;
            }
        }
    }
    count
}

/// Bresenham crisp line rasterizer with safe bounds clipping.
fn draw_line(fb: &mut [u32], w: usize, h: usize, p0: (i32, i32), p1: (i32, i32), color: u32) {
    let (mut x0, mut y0) = p0;
    let (x1, y1) = p1;
    let dx = (x1 - x0).abs();
    let sx = if x0 < x1 { 1 } else { -1 };
    let dy = -(y1 - y0).abs();
    let sy = if y0 < y1 { 1 } else { -1 };
    let mut err = dx + dy;
    loop {
        if x0 >= 0 && y0 >= 0 && (x0 as usize) < w && (y0 as usize) < h {
            fb[(y0 as usize) * w + (x0 as usize)] = color;
        }
        if x0 == x1 && y0 == y1 {
            break;
        }
        let e2 = err * 2;
        if e2 >= dy {
            err += dy;
            x0 += sx;
        }
        if e2 <= dx {
            err += dx;
            y0 += sy;
        }
    }
}

/// Builds the `90x72` (`25,920`-byte) ARGB little-endian transport surface for `ui.present_surface`:
/// - Top `90x60`: 4x4 box-filtered MSAA downsample of the `360x240` shaded 3D cube
/// - Top banner (`y=1..6`): compact pipeline & angle telemetry (`SW-3D 32D` or `VIRGL 32D`)
/// - Bottom bar (`y=60..72`): crisp `[ROTATE]`, `[RESET]`, `[CLOSE]` button strip matching
///   the window's `SemanticTree` interactive button rectangles!
pub fn build_present_surface(
    cube_360x240: &[u32],
    angle_deg: i32,
    virgl: bool,
    focused_btn: u64,
) -> Vec<u8> {
    let pw = PRESENT_W as usize;
    let ph = PRESENT_H as usize;
    let mut surface = vec![pack_argb(255, 16, 22, 34); pw * ph];

    // 4x4 supersampled downsample from 360x240 -> 90x60.
    let sw = RENDER_W as usize;
    let sh = RENDER_H as usize;
    if cube_360x240.len() >= sw * sh {
        for dy in 0..(PRESENT_CUBE_H as usize) {
            for dx in 0..pw {
                let mut r_sum = 0u32;
                let mut g_sum = 0u32;
                let mut b_sum = 0u32;
                for ky in 0..4 {
                    let row = (dy * 4 + ky) * sw + dx * 4;
                    for kx in 0..4 {
                        let px = cube_360x240[row + kx];
                        r_sum += (px >> 16) & 0xFF;
                        g_sum += (px >> 8) & 0xFF;
                        b_sum += px & 0xFF;
                    }
                }
                surface[dy * pw + dx] = pack_argb(
                    255,
                    (r_sum / 16) as u8,
                    (g_sum / 16) as u8,
                    (b_sum / 16) as u8,
                );
            }
        }
    }

    // Subtle dark HUD strip at top of 3D viewport (`y = 0..8`).
    fill_rect_u32(
        &mut surface,
        pw,
        ph,
        0,
        0,
        pw,
        8,
        pack_argb(255, 11, 17, 30),
    );
    let badge = if virgl {
        format!("VIRGL {}D", angle_deg.rem_euclid(360))
    } else {
        format!("SW3D {}D", angle_deg.rem_euclid(360))
    };
    draw_text_3x5(
        &mut surface,
        pw,
        ph,
        2,
        1,
        &badge,
        pack_argb(255, 186, 230, 253),
    );

    // Bottom interactive button bar (`y = 60..72`).
    fill_rect_u32(
        &mut surface,
        pw,
        ph,
        0,
        PRESENT_CUBE_H as usize,
        pw,
        ph - PRESENT_CUBE_H as usize,
        pack_argb(255, 22, 30, 46),
    );
    fill_rect_u32(
        &mut surface,
        pw,
        ph,
        0,
        PRESENT_CUBE_H as usize,
        pw,
        1,
        pack_argb(255, 51, 65, 85),
    );

    draw_hud_button(
        &mut surface,
        pw,
        ph,
        2,
        62,
        27,
        9,
        "ROTATE",
        focused_btn == 2,
        pack_argb(255, 37, 99, 235),
    );
    draw_hud_button(
        &mut surface,
        pw,
        ph,
        32,
        62,
        26,
        9,
        "RESET",
        focused_btn == 3,
        pack_argb(255, 51, 65, 85),
    );
    draw_hud_button(
        &mut surface,
        pw,
        ph,
        61,
        62,
        27,
        9,
        "CLOSE",
        focused_btn == 4,
        pack_argb(255, 185, 28, 28),
    );

    let mut raw = Vec::with_capacity(pw * ph * 4);
    for px in surface {
        raw.extend_from_slice(&px.to_le_bytes());
    }
    raw
}

#[allow(clippy::too_many_arguments)]
fn draw_hud_button(
    fb: &mut [u32],
    w: usize,
    h: usize,
    x: usize,
    y: usize,
    bw: usize,
    bh: usize,
    label: &str,
    focused: bool,
    fill: u32,
) {
    fill_rect_u32(fb, w, h, x, y, bw, bh, fill);
    let border = if focused {
        pack_argb(255, 250, 204, 21)
    } else {
        pack_argb(255, 148, 163, 184)
    };
    fill_rect_u32(fb, w, h, x, y, bw, 1, border);
    fill_rect_u32(fb, w, h, x, y + bh - 1, bw, 1, border);
    fill_rect_u32(fb, w, h, x, y, 1, bh, border);
    fill_rect_u32(fb, w, h, x + bw - 1, y, 1, bh, border);

    let text_w = label.len() * 4;
    let tx = x + bw.saturating_sub(text_w) / 2;
    let ty = y + bh.saturating_sub(5) / 2;
    draw_text_3x5(fb, w, h, tx, ty, label, pack_argb(255, 248, 250, 252));
}

#[allow(clippy::too_many_arguments)]
fn fill_rect_u32(
    fb: &mut [u32],
    w: usize,
    h: usize,
    x: usize,
    y: usize,
    rw: usize,
    rh: usize,
    color: u32,
) {
    let x1 = x.saturating_add(rw).min(w);
    let y1 = y.saturating_add(rh).min(h);
    for py in y..y1 {
        let row = py * w;
        for px in x..x1 {
            fb[row + px] = color;
        }
    }
}

fn draw_text_3x5(fb: &mut [u32], w: usize, h: usize, x: usize, y: usize, text: &str, color: u32) {
    let mut cx = x;
    for b in text.bytes() {
        let glyph = glyph_3x5(b.to_ascii_uppercase());
        for (ry, &bits) in glyph.iter().enumerate() {
            let py = y + ry;
            if py >= h {
                break;
            }
            for rx in 0..3 {
                if (bits & (1 << (2 - rx))) != 0 && cx + rx < w {
                    fb[py * w + cx + rx] = color;
                }
            }
        }
        cx += 4;
    }
}

/// Compact crisp 3x5 bitmap font for the HUD telemetry strip and buttons.
const fn glyph_3x5(ch: u8) -> [u8; 5] {
    match ch {
        b'A' => [0b010, 0b101, 0b111, 0b101, 0b101],
        b'B' => [0b110, 0b101, 0b110, 0b101, 0b110],
        b'C' => [0b011, 0b100, 0b100, 0b100, 0b011],
        b'D' => [0b110, 0b101, 0b101, 0b101, 0b110],
        b'E' => [0b111, 0b100, 0b110, 0b100, 0b111],
        b'G' => [0b011, 0b100, 0b101, 0b101, 0b011],
        b'I' => [0b111, 0b010, 0b010, 0b010, 0b111],
        b'L' => [0b100, 0b100, 0b100, 0b100, 0b111],
        b'O' => [0b010, 0b101, 0b101, 0b101, 0b010],
        b'R' => [0b110, 0b101, 0b110, 0b101, 0b101],
        b'S' => [0b011, 0b100, 0b010, 0b001, 0b110],
        b'T' => [0b111, 0b010, 0b010, 0b010, 0b010],
        b'V' => [0b101, 0b101, 0b101, 0b101, 0b010],
        b'W' => [0b101, 0b101, 0b111, 0b111, 0b101],
        b'-' => [0b000, 0b000, 0b111, 0b000, 0b000],
        b'0' => [0b111, 0b101, 0b101, 0b101, 0b111],
        b'1' => [0b010, 0b110, 0b010, 0b010, 0b111],
        b'2' => [0b111, 0b001, 0b111, 0b100, 0b111],
        b'3' => [0b111, 0b001, 0b111, 0b001, 0b111],
        b'4' => [0b101, 0b101, 0b111, 0b001, 0b001],
        b'5' => [0b111, 0b100, 0b111, 0b001, 0b111],
        b'6' => [0b111, 0b100, 0b111, 0b101, 0b111],
        b'7' => [0b111, 0b001, 0b001, 0b010, 0b010],
        b'8' => [0b111, 0b101, 0b111, 0b101, 0b111],
        b'9' => [0b111, 0b101, 0b111, 0b001, 0b111],
        _ => [0; 5],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_360x240_shaded_lit_cube_with_distinct_faces() {
        let (fb, stats) = render_cube_frame(RENDER_W, RENDER_H, 32);
        assert_eq!(fb.len(), (RENDER_W * RENDER_H) as usize);
        assert!(stats.visible_faces >= 2 && stats.visible_faces <= 3);
        assert!(
            stats.shaded_pixels > 2_000,
            "expected large shaded cube area"
        );
        assert!(
            stats.distinct_face_colors >= 2,
            "expected distinct Lambertian-lit face colors"
        );

        let mut non_bg = 0usize;
        for y in 0..RENDER_H {
            for x in 0..RENDER_W {
                if fb[(y * RENDER_W + x) as usize] != background_argb(x, y, RENDER_W, RENDER_H) {
                    non_bg += 1;
                }
            }
        }
        assert!(non_bg > 2_000);

        let (fb2, _) = render_cube_frame(RENDER_W, RENDER_H, 50);
        assert_ne!(fb, fb2, "rotating +18 deg must update projected pixels");

        let raw = build_present_surface(&fb, 32, false, 2);
        assert_eq!(raw.len(), (PRESENT_W * PRESENT_H * 4) as usize);
        assert!(
            raw.len() <= 28_672,
            "must fit inside RBusClient 32 KiB call-input VMO"
        );
    }
}
