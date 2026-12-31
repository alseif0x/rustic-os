// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` analytic SDF vector icon engine,
//! bounded LRU [`IconAtlas`], and anti-aliased HiDPI directional pointer cursors (`M90`).

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::color::{Color, blend_argb};
use crate::surface::{Rect, Surface};

/// Default LRU icon atlas capacity (cached `(IconId, size_px)` bitmaps).
pub const DEFAULT_ICON_ATLAS_CAPACITY: usize = 256;
/// Minimum supported rasterized icon dimension in pixels.
pub const MIN_ICON_SIZE_PX: u32 = 12;
/// Maximum supported rasterized icon dimension in pixels (supports 48dp@2× HiDPI).
pub const MAX_ICON_SIZE_PX: u32 = 96;

const GRID: i64 = 240; // Normalized 24.0×24.0 icon grid in tenths.
const Q8: i64 = 256; // 8-bit subpixel fixed-point scale (1 px = 256).
const INF_SD: i64 = 1 << 24;

macro_rules! define_icons {
    ($first:ident = $val:expr, $($rest:ident),* $(,)?) => {
        /// System, app, window-chrome, tray, navigation, and file vector icon catalog.
        #[repr(u16)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum IconId {
            $first = $val,
            $($rest,)*
        }

        impl IconId {
            /// Complete ordered list of all built-in vector icons.
            pub const ALL: &'static [Self] = &[Self::$first, $(Self::$rest,)*];

            /// Converts a raw `u16` wire discriminant into an [`IconId`].
            pub const fn from_u16(id: u16) -> Option<Self> {
                if id >= $val && ((id - $val) as usize) < Self::ALL.len() {
                    Some(Self::ALL[(id - $val) as usize])
                } else {
                    None
                }
            }
        }
    };
}

define_icons! {
    HexLogo = 1, Overview, Search, Terminal, Browser, Files, Editor, Store, Copilot,
    Shield, ShieldCheck, Settings, SysMon, HwDiag, Inspector, Viewer, Installer, Login,
    Close, Minimize, Maximize, Restore, SnapGrid, Back, Forward, Refresh, Plus, Minus,
    Check, ChevronLeft, ChevronRight, ChevronDown, Wifi, Ethernet, Bluetooth, Volume,
    VolumeMute, Battery, Power, Lock, Reboot, Usb, Sun, Moon, Sliders, MoreDots, Bell,
    Bolt, Snapshot, Folder, File, Code, Package, Ssh, Tiling, Clipboard, Pin, Keyboard,
    Calendar, Wifi0, Wifi1, Wifi2, Wifi3, Wifi4, LockOpen, Eye, EyeOff, ChevronUp,
    CheckCircle, Spinner, Warning, Info, Trash, Copy, Edit, BrightnessLow, BrightnessHigh,
    Battery0, Battery25, Battery50, Battery75, Battery100, BatteryCharging, VolumeLow,
    VolumeMed, VolumeHigh, Star, StarFilled, Download, Bookmark,
}

/// Anti-aliased vector pointer cursor shapes for desktop and resize interactions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CursorShape {
    #[default]
    Arrow,
    ResizeEW,
    ResizeNS,
    ResizeNWSE,
    ResizeNESW,
    Move,
    Hand,
    Text,
}

/// Compact SDF vector primitive in normalized `0..=240` coordinates.
#[derive(Clone, Copy)]
enum Shape {
    /// Round-capped segment `(x0, y0, x1, y1, stroke_w)`.
    L(u8, u8, u8, u8, u8),
    /// Filled circle `(cx, cy, radius)`.
    C(u8, u8, u8),
    /// Stroked ring `(cx, cy, radius, stroke_w)`.
    O(u8, u8, u8, u8),
    /// Round-capped circular arc `(cx, cy, radius, a0_deg, a1_deg, stroke_w)`.
    A(u8, u8, u8, i16, i16, u8),
    /// Filled rounded box `(x, y, w, h, radius)`.
    R(u8, u8, u8, u8, u8),
    /// Stroked rounded box `(x, y, w, h, radius, stroke_w)`.
    Rs(u8, u8, u8, u8, u8, u8),
    /// Filled closed polygon from flat `[x0, y0, x1, y1, ...]` coordinates.
    P(&'static [u8]),
    /// Stroked closed polygon from flat `[x0, y0, ...]` coordinates + `stroke_w`.
    Ps(&'static [u8], u8),
    /// Stroked open polyline from flat `[x0, y0, ...]` coordinates + `stroke_w`.
    Pl(&'static [u8], u8),
    /// Disjoint round-capped segments from flat `[x0, y0, x1, y1, ...]` + `stroke_w`.
    Segs(&'static [u8], u8),
    /// Equal-radius filled circles from flat `[cx0, cy0, ...]` + `radius`.
    Dots(&'static [u8], u8),
    /// CSG subtracted circle `(cx, cy, radius)`.
    Sc(u8, u8, u8),
}

/// Quarter-wave `sin(deg)` lookup table in `Q12` (`0°..=90°` in `5°` steps).
const SIN_Q12: [i64; 19] = [
    0, 357, 711, 1060, 1401, 1731, 2048, 2349, 2633, 2896, 3138, 3355, 3547, 3712, 3849, 3956,
    4034, 4080, 4096,
];

#[inline]
fn sin_q12(deg: i32) -> i64 {
    let a = deg.rem_euclid(360);
    let (quad, rem) = (a / 90, a % 90);
    let (ang, sign) = match quad {
        0 => (rem, 1),
        1 => (90 - rem, 1),
        2 => (rem, -1),
        _ => (90 - rem, -1),
    };
    let idx = (ang / 5) as usize;
    let frac = (ang % 5) as i64;
    let v = if idx >= 18 {
        SIN_Q12[18]
    } else {
        SIN_Q12[idx] + ((SIN_Q12[idx + 1] - SIN_Q12[idx]) * frac) / 5
    };
    v * sign
}

#[inline]
fn isqrt_u64(n: u64) -> i64 {
    if n <= 1 {
        return n as i64;
    }
    let mut x = 1u64 << (64 - n.leading_zeros()).div_ceil(2);
    loop {
        let next = (x + n / x) >> 1;
        if next >= x {
            return x as i64;
        }
        x = next;
    }
}

#[inline]
fn hypot_i64(dx: i64, dy: i64) -> i64 {
    isqrt_u64((dx * dx + dy * dy) as u64)
}

#[inline]
fn sc(v: u8, size_q8: i64) -> i64 {
    (i64::from(v) * size_q8 + GRID / 2) / GRID
}

#[inline]
fn sd_segment(px: i64, py: i64, ax: i64, ay: i64, bx: i64, by: i64) -> i64 {
    let (dx, dy) = (bx - ax, by - ay);
    let len_sq = dx * dx + dy * dy;
    if len_sq == 0 {
        return hypot_i64(px - ax, py - ay);
    }
    let proj = ((px - ax) * dx + (py - ay) * dy).clamp(0, len_sq);
    let t_q16 = (proj << 16) / len_sq;
    hypot_i64(
        px - (ax + ((dx * t_q16) >> 16)),
        py - (ay + ((dy * t_q16) >> 16)),
    )
}

#[inline]
fn sd_rrect(px: i64, py: i64, x: i64, y: i64, w: i64, h: i64, r: i64) -> i64 {
    let (hx, hy) = (w / 2, h / 2);
    let rad = r.min(hx).min(hy);
    let qx = (px - (x + hx)).abs() - (hx - rad);
    let qy = (py - (y + hy)).abs() - (hy - rad);
    hypot_i64(qx.max(0), qy.max(0)) + qx.max(qy).min(0) - rad
}

#[inline]
fn sd_arc(vx: i64, vy: i64, r: i64, a0: i16, a1: i16, hw: i64) -> i64 {
    let mid = (i32::from(a0) + i32::from(a1)) / 2;
    let half = ((i32::from(a1) - i32::from(a0)).abs() / 2).clamp(1, 179);
    let (cm, sm) = (sin_q12(mid + 90), sin_q12(mid));
    let lx = (vx * cm + vy * sm) >> 12;
    let ly = ((-vx * sm + vy * cm) >> 12).abs();
    let (ch, sh) = (sin_q12(half + 90), sin_q12(half));
    let dist = if ch * ly <= sh * lx {
        (hypot_i64(vx, vy) - r).abs()
    } else {
        hypot_i64(lx - ((r * ch) >> 12), ly - ((r * sh) >> 12))
    };
    dist - hw
}

fn sd_poly(px: i64, py: i64, xy: &[u8], size_q8: i64, filled: bool, closed: bool, hw: i64) -> i64 {
    let n = xy.len() / 2;
    if n < 2 {
        return INF_SD;
    }
    let segs = if closed { n } else { n - 1 };
    let mut min_d = INF_SD;
    let mut inside = false;
    for i in 0..segs {
        let j = (i + 1) % n;
        let (ax, ay) = (sc(xy[i * 2], size_q8), sc(xy[i * 2 + 1], size_q8));
        let (bx, by) = (sc(xy[j * 2], size_q8), sc(xy[j * 2 + 1], size_q8));
        min_d = min_d.min(sd_segment(px, py, ax, ay, bx, by));
        if filled && ((ay > py) != (by > py)) {
            let dy = by - ay;
            let (lhs, rhs) = ((px - ax) * dy, (bx - ax) * (py - ay));
            if (dy > 0 && lhs < rhs) || (dy < 0 && lhs > rhs) {
                inside = !inside;
            }
        }
    }
    if filled {
        if inside { -min_d } else { min_d }
    } else {
        min_d - hw
    }
}

fn eval_shapes_sd(px: i64, py: i64, shapes: &[Shape], size_q8: i64) -> i64 {
    let s = |v: u8| sc(v, size_q8);
    let hw = |w: u8| (sc(w, size_q8) / 2).max(112);
    let mut sd = INF_SD;
    for &sh in shapes {
        match sh {
            Shape::L(x0, y0, x1, y1, w) => {
                sd = sd.min(sd_segment(px, py, s(x0), s(y0), s(x1), s(y1)) - hw(w));
            }
            Shape::C(cx, cy, r) => sd = sd.min(hypot_i64(px - s(cx), py - s(cy)) - s(r)),
            Shape::O(cx, cy, r, w) => {
                sd = sd.min((hypot_i64(px - s(cx), py - s(cy)) - s(r)).abs() - hw(w));
            }
            Shape::A(cx, cy, r, a0, a1, w) => {
                sd = sd.min(sd_arc(px - s(cx), py - s(cy), s(r), a0, a1, hw(w)));
            }
            Shape::R(x, y, w, h, r) => {
                sd = sd.min(sd_rrect(px, py, s(x), s(y), s(w), s(h), s(r)));
            }
            Shape::Rs(x, y, w, h, r, sw) => {
                sd = sd.min(sd_rrect(px, py, s(x), s(y), s(w), s(h), s(r)).abs() - hw(sw));
            }
            Shape::P(xy) => sd = sd.min(sd_poly(px, py, xy, size_q8, true, true, 0)),
            Shape::Ps(xy, sw) => sd = sd.min(sd_poly(px, py, xy, size_q8, false, true, hw(sw))),
            Shape::Pl(xy, sw) => sd = sd.min(sd_poly(px, py, xy, size_q8, false, false, hw(sw))),
            Shape::Segs(coords, sw) => {
                let h = hw(sw);
                for &[x0, y0, x1, y1] in coords.as_chunks::<4>().0 {
                    sd = sd.min(sd_segment(px, py, s(x0), s(y0), s(x1), s(y1)) - h);
                }
            }
            Shape::Dots(coords, r) => {
                let rad = s(r);
                for &[cx, cy] in coords.as_chunks::<2>().0 {
                    sd = sd.min(hypot_i64(px - s(cx), py - s(cy)) - rad);
                }
            }
            Shape::Sc(cx, cy, r) => {
                sd = sd.max(-(hypot_i64(px - s(cx), py - s(cy)) - s(r)));
            }
        }
    }
    sd
}

#[inline]
fn sd_to_alpha(sd_q8: i64) -> u8 {
    let cov = 128 - sd_q8;
    if cov <= 0 {
        0
    } else if cov >= 256 {
        255
    } else {
        ((cov * 255 + 128) >> 8) as u8
    }
}

// Flat [x0, y0, x1, y1, ...] coordinate tables for reusable icon polygons.
const HEX_OUTER: &[u8] = &[120, 26, 201, 73, 201, 167, 120, 214, 39, 167, 39, 73];
const HEX_INNER: &[u8] = &[120, 74, 160, 97, 160, 143, 120, 166, 80, 143, 80, 97];
const SHIELD_XY: &[u8] = &[120, 26, 198, 56, 190, 136, 120, 212, 50, 136, 42, 56];
const FOLDER_XY: &[u8] = &[26, 52, 96, 52, 116, 76, 214, 76, 214, 194, 26, 194];
const FILE_XY: &[u8] = &[50, 28, 144, 28, 192, 76, 192, 212, 50, 212];
const SPARK_XY: &[u8] = &[
    108, 28, 126, 94, 192, 112, 126, 130, 108, 196, 90, 130, 24, 112, 90, 94,
];
const SPEAKER_XY: &[u8] = &[32, 92, 74, 92, 124, 52, 124, 188, 74, 148, 32, 148];
const BOLT_XY: &[u8] = &[138, 24, 52, 132, 114, 132, 98, 216, 188, 106, 126, 106];
const PENCIL_XY: &[u8] = &[44, 196, 56, 148, 156, 48, 192, 84, 92, 184];
const USB_TIP_XY: &[u8] = &[120, 28, 142, 62, 98, 62];
const STAR_XY: &[u8] = &[
    120, 34, 142, 94, 206, 96, 155, 135, 173, 197, 120, 161, 67, 197, 85, 135, 34, 96, 98, 94,
];
const WARN_TRI_XY: &[u8] = &[120, 30, 212, 196, 28, 196];
const BOOKMARK_XY: &[u8] = &[58, 32, 182, 32, 182, 208, 120, 164, 58, 208];
const BAT_BOLT_XY: &[u8] = &[114, 84, 82, 122, 106, 122, 98, 156, 132, 118, 108, 118];

fn icon_shapes(icon: IconId) -> &'static [Shape] {
    use Shape::*;
    match icon {
        IconId::HexLogo => &[Ps(HEX_OUTER, 18), P(HEX_INNER)],
        IconId::Overview => &[
            Rs(30, 30, 78, 78, 18, 17),
            Rs(132, 30, 78, 78, 18, 17),
            Rs(30, 132, 78, 78, 18, 17),
            Rs(132, 132, 78, 78, 18, 17),
        ],
        IconId::Search => &[O(102, 102, 58, 19), L(146, 146, 206, 206, 21)],
        IconId::Terminal => &[
            Rs(24, 38, 192, 164, 24, 17),
            Pl(&[62, 92, 96, 120, 62, 148], 18),
            L(114, 148, 172, 148, 18),
        ],
        IconId::Browser => &[
            O(120, 120, 88, 17),
            L(34, 120, 206, 120, 15),
            L(120, 34, 120, 206, 15),
            A(70, 120, 76, -58, 58, 14),
            A(170, 120, 76, 122, 238, 14),
        ],
        IconId::Files => &[
            Ps(FOLDER_XY, 17),
            L(34, 108, 206, 108, 15),
            L(72, 150, 168, 150, 15),
        ],
        IconId::Editor => &[
            Ps(PENCIL_XY, 17),
            L(136, 68, 172, 104, 16),
            L(36, 208, 204, 208, 16),
        ],
        IconId::Store => &[
            Rs(40, 76, 160, 134, 22, 17),
            A(120, 76, 38, 180, 360, 17),
            C(92, 114, 10),
            C(148, 114, 10),
        ],
        IconId::Copilot => &[P(SPARK_XY), C(188, 56, 16), C(184, 178, 11)],
        IconId::Shield => &[Ps(SHIELD_XY, 18)],
        IconId::ShieldCheck => &[Ps(SHIELD_XY, 18), Pl(&[84, 122, 110, 148, 160, 92], 18)],
        IconId::Settings => &[
            O(120, 120, 52, 18),
            C(120, 120, 20),
            Segs(
                &[
                    120, 28, 120, 56, 120, 184, 120, 212, 28, 120, 56, 120, 184, 120, 212, 120, 55,
                    55, 76, 76, 164, 164, 185, 185, 185, 55, 164, 76, 76, 164, 55, 185,
                ],
                20,
            ),
        ],
        IconId::SysMon => &[
            Rs(24, 36, 192, 168, 22, 16),
            Pl(
                &[
                    42, 130, 74, 130, 96, 76, 124, 164, 148, 104, 166, 130, 198, 130,
                ],
                16,
            ),
        ],
        IconId::HwDiag => &[
            Rs(62, 62, 116, 116, 18, 17),
            R(92, 92, 56, 56, 8),
            Segs(
                &[
                    94, 28, 94, 58, 146, 28, 146, 58, 94, 182, 94, 212, 146, 182, 146, 212, 28, 94,
                    58, 94, 28, 146, 58, 146, 182, 94, 212, 94, 182, 146, 212, 146,
                ],
                16,
            ),
        ],
        IconId::Inspector => &[
            O(120, 120, 32, 17),
            Dots(&[120, 42, 46, 178, 194, 178], 18),
            Segs(
                &[120, 58, 120, 88, 60, 166, 94, 138, 180, 166, 146, 138],
                15,
            ),
        ],
        IconId::Viewer => &[
            Rs(26, 40, 188, 160, 20, 17),
            C(80, 88, 16),
            Pl(&[46, 174, 100, 118, 134, 152, 160, 106, 196, 174], 16),
        ],
        IconId::Installer => &[
            Pl(&[40, 154, 40, 196, 200, 196, 200, 154], 18),
            L(120, 34, 120, 148, 19),
            Pl(&[76, 104, 120, 150, 164, 104], 19),
        ],
        IconId::Login => &[O(120, 78, 36, 18), A(120, 210, 74, 200, 340, 19)],
        IconId::Close => &[L(54, 54, 186, 186, 21), L(186, 54, 54, 186, 21)],
        IconId::Minimize => &[L(48, 168, 192, 168, 21)],
        IconId::Maximize => &[Rs(46, 46, 148, 148, 22, 19)],
        IconId::Restore => &[
            Rs(40, 76, 122, 122, 18, 17),
            L(78, 42, 182, 42, 17),
            L(198, 58, 198, 162, 17),
            A(182, 58, 16, 270, 360, 17),
        ],
        IconId::SnapGrid => &[
            Rs(30, 38, 180, 164, 20, 17),
            L(120, 42, 120, 198, 16),
            L(120, 120, 206, 120, 16),
        ],
        IconId::Back => &[
            L(194, 120, 48, 120, 19),
            Pl(&[104, 66, 48, 120, 104, 174], 19),
        ],
        IconId::Forward => &[
            L(46, 120, 192, 120, 19),
            Pl(&[136, 66, 192, 120, 136, 174], 19),
        ],
        IconId::Refresh => &[
            A(120, 120, 72, 35, 325, 19),
            Pl(&[182, 40, 184, 82, 144, 82], 18),
        ],
        IconId::Plus => &[L(120, 46, 120, 194, 20), L(46, 120, 194, 120, 20)],
        IconId::Minus => &[L(46, 120, 194, 120, 20)],
        IconId::Check => &[Pl(&[46, 126, 98, 178, 196, 66], 21)],
        IconId::ChevronLeft => &[Pl(&[152, 48, 82, 120, 152, 192], 20)],
        IconId::ChevronRight => &[Pl(&[88, 48, 158, 120, 88, 192], 20)],
        IconId::ChevronDown => &[Pl(&[48, 88, 120, 158, 192, 88], 20)],
        IconId::Wifi => &[
            C(120, 186, 16),
            A(120, 186, 52, 224, 316, 18),
            A(120, 186, 92, 224, 316, 18),
            A(120, 186, 132, 224, 316, 18),
        ],
        IconId::Ethernet => &[
            Rs(32, 42, 176, 132, 18, 17),
            R(92, 170, 56, 32, 8),
            Segs(&[78, 48, 78, 92, 120, 48, 120, 92, 162, 48, 162, 92], 15),
        ],
        IconId::Bluetooth => &[Pl(
            &[64, 78, 174, 160, 114, 208, 114, 32, 174, 80, 64, 162],
            17,
        )],
        IconId::Volume => &[
            P(SPEAKER_XY),
            A(140, 120, 34, -45, 45, 17),
            A(140, 120, 66, -50, 50, 17),
        ],
        IconId::VolumeMute => &[
            P(SPEAKER_XY),
            L(154, 94, 206, 146, 18),
            L(206, 94, 154, 146, 18),
        ],
        IconId::Battery => &[
            Rs(22, 68, 168, 104, 18, 17),
            R(196, 96, 20, 48, 6),
            R(46, 92, 92, 56, 8),
        ],
        IconId::Power => &[A(120, 126, 72, -50, 230, 19), L(120, 32, 120, 116, 19)],
        IconId::Lock => &[
            Rs(48, 108, 144, 102, 20, 18),
            A(120, 108, 44, 180, 360, 18),
            C(120, 158, 14),
        ],
        IconId::Reboot => &[
            A(120, 120, 72, 18, 154, 18),
            A(120, 120, 72, 198, 334, 18),
            Pl(&[188, 64, 186, 102, 150, 96], 17),
            Pl(&[52, 176, 54, 138, 90, 144], 17),
        ],
        IconId::Usb => &[
            L(120, 202, 120, 46, 18),
            P(USB_TIP_XY),
            C(120, 198, 18),
            Pl(&[120, 156, 64, 124, 64, 98], 15),
            C(64, 94, 15),
            Pl(&[120, 132, 176, 106, 176, 82], 15),
            R(163, 66, 26, 26, 4),
        ],
        IconId::Sun => &[
            O(120, 120, 40, 18),
            Segs(
                &[
                    120, 26, 120, 52, 120, 188, 120, 214, 26, 120, 52, 120, 188, 120, 214, 120, 54,
                    54, 72, 72, 168, 168, 186, 186, 186, 54, 168, 72, 72, 168, 54, 186,
                ],
                18,
            ),
        ],
        IconId::Moon => &[C(124, 122, 74), Sc(164, 84, 62)],
        IconId::Sliders => &[
            Segs(&[34, 64, 206, 64, 34, 120, 206, 120, 34, 176, 206, 176], 16),
            Dots(&[88, 64, 158, 120, 104, 176], 20),
        ],
        IconId::MoreDots => &[Dots(&[54, 120, 120, 120, 186, 120], 19)],
        IconId::Bell => &[
            A(120, 96, 56, 180, 360, 18),
            Segs(&[64, 96, 52, 168, 176, 96, 188, 168, 38, 168, 202, 168], 18),
            A(120, 174, 22, 0, 180, 18),
        ],
        IconId::Bolt => &[P(BOLT_XY)],
        IconId::Snapshot => &[
            Rs(26, 68, 188, 130, 22, 17),
            Pl(&[80, 68, 96, 42, 144, 42, 160, 68], 17),
            O(120, 134, 36, 17),
        ],
        IconId::Folder => &[Ps(FOLDER_XY, 18)],
        IconId::File => &[Ps(FILE_XY, 17), Pl(&[144, 30, 144, 78, 190, 78], 16)],
        IconId::Code => &[
            Pl(&[78, 72, 34, 120, 78, 168], 18),
            Pl(&[162, 72, 206, 120, 162, 168], 18),
            L(136, 56, 104, 184, 18),
        ],
        IconId::Package => &[
            Ps(HEX_OUTER, 17),
            Segs(
                &[120, 120, 120, 210, 120, 120, 42, 75, 120, 120, 198, 75],
                16,
            ),
        ],
        IconId::Ssh => &[
            O(74, 120, 36, 18),
            Segs(
                &[110, 120, 206, 120, 166, 120, 166, 154, 198, 120, 198, 148],
                18,
            ),
        ],
        IconId::Tiling => &[
            Rs(28, 36, 82, 168, 16, 17),
            Rs(130, 36, 82, 74, 16, 17),
            Rs(130, 130, 82, 74, 16, 17),
        ],
        IconId::Clipboard => &[
            Rs(46, 50, 148, 162, 20, 17),
            R(84, 28, 72, 34, 10),
            Segs(&[82, 112, 158, 112, 82, 156, 140, 156], 16),
        ],
        IconId::Pin => &[
            Pl(&[82, 120, 94, 42, 146, 42, 158, 120], 17),
            Segs(
                &[82, 42, 158, 42, 60, 124, 180, 124, 120, 124, 120, 208],
                18,
            ),
        ],
        IconId::Keyboard => &[
            Rs(22, 56, 196, 128, 22, 17),
            Dots(&[66, 98, 102, 98, 138, 98, 174, 98], 10),
            L(74, 148, 166, 148, 17),
        ],
        IconId::Calendar => &[
            Rs(32, 48, 176, 162, 20, 17),
            Segs(&[80, 28, 80, 62, 160, 28, 160, 62, 36, 96, 204, 96], 17),
            Dots(&[84, 134, 120, 134, 156, 134, 84, 172, 120, 172], 11),
        ],
        IconId::Wifi0 => &[
            C(120, 190, 15),
            A(120, 190, 84, 224, 256, 16),
            A(120, 190, 84, 284, 316, 16),
            L(46, 46, 194, 194, 18),
        ],
        IconId::Wifi1 => &[C(120, 190, 18), A(120, 190, 48, 226, 314, 16)],
        IconId::Wifi2 => &[
            C(120, 190, 16),
            A(120, 190, 48, 226, 314, 16),
            A(120, 190, 84, 226, 314, 16),
        ],
        IconId::Wifi3 => &[
            C(120, 190, 16),
            A(120, 190, 48, 226, 314, 16),
            A(120, 190, 84, 226, 314, 16),
            A(120, 190, 120, 226, 314, 16),
        ],
        IconId::Wifi4 => &[
            C(120, 196, 15),
            A(120, 196, 44, 226, 314, 15),
            A(120, 196, 76, 226, 314, 15),
            A(120, 196, 108, 226, 314, 15),
            A(120, 196, 140, 226, 314, 15),
        ],
        IconId::LockOpen => &[
            Rs(48, 108, 144, 102, 20, 18),
            A(120, 82, 44, 180, 320, 18),
            L(76, 82, 76, 108, 18),
            C(120, 158, 14),
        ],
        IconId::Eye => &[
            A(120, 198, 120, 220, 320, 18),
            A(120, 42, 120, 40, 140, 18),
            O(120, 120, 26, 17),
        ],
        IconId::EyeOff => &[
            A(120, 198, 120, 220, 320, 18),
            A(120, 42, 120, 40, 140, 18),
            O(120, 120, 26, 17),
            L(42, 42, 198, 198, 19),
        ],
        IconId::ChevronUp => &[Pl(&[48, 152, 120, 82, 192, 152], 20)],
        IconId::CheckCircle => &[O(120, 120, 86, 17), Pl(&[78, 124, 108, 154, 166, 92], 18)],
        IconId::Spinner => &[A(120, 120, 74, 270, 480, 20), C(54, 146, 11)],
        IconId::Warning => &[
            Ps(WARN_TRI_XY, 18),
            L(120, 92, 120, 142, 18),
            C(120, 170, 11),
        ],
        IconId::Info => &[
            O(120, 120, 86, 17),
            C(120, 78, 12),
            L(120, 110, 120, 168, 19),
        ],
        IconId::Trash => &[
            L(38, 62, 202, 62, 18),
            Pl(&[92, 62, 92, 36, 148, 36, 148, 62], 17),
            Pl(&[58, 62, 68, 202, 172, 202, 182, 62], 17),
            Segs(&[100, 96, 102, 172, 140, 96, 138, 172], 14),
        ],
        IconId::Copy => &[
            Rs(82, 78, 116, 134, 16, 17),
            Pl(&[158, 78, 158, 34, 42, 34, 42, 166, 82, 166], 17),
        ],
        IconId::Edit => &[
            Ps(PENCIL_XY, 18),
            L(136, 68, 172, 104, 17),
            L(56, 148, 92, 184, 15),
        ],
        IconId::BrightnessLow => &[
            O(120, 120, 32, 18),
            Dots(&[120, 42, 120, 198, 42, 120, 198, 120], 11),
        ],
        IconId::BrightnessHigh => &[
            C(120, 120, 38),
            Segs(
                &[
                    120, 26, 120, 52, 120, 188, 120, 214, 26, 120, 52, 120, 188, 120, 214, 120, 54,
                    54, 72, 72, 168, 168, 186, 186, 186, 54, 168, 72, 72, 168, 54, 186,
                ],
                18,
            ),
        ],
        IconId::Battery0 => &[Rs(22, 68, 168, 104, 18, 17), R(196, 96, 20, 48, 6)],
        IconId::Battery25 => &[
            Rs(22, 68, 168, 104, 18, 17),
            R(196, 96, 20, 48, 6),
            R(46, 92, 32, 56, 8),
        ],
        IconId::Battery50 => &[
            Rs(22, 68, 168, 104, 18, 17),
            R(196, 96, 20, 48, 6),
            R(46, 92, 64, 56, 8),
        ],
        IconId::Battery75 => &[
            Rs(22, 68, 168, 104, 18, 17),
            R(196, 96, 20, 48, 6),
            R(46, 92, 100, 56, 8),
        ],
        IconId::Battery100 => &[
            Rs(22, 68, 168, 104, 18, 17),
            R(196, 96, 20, 48, 6),
            R(46, 92, 124, 56, 8),
        ],
        IconId::BatteryCharging => &[
            Rs(22, 68, 168, 104, 18, 17),
            R(196, 96, 20, 48, 6),
            P(BAT_BOLT_XY),
        ],
        IconId::VolumeLow => &[P(SPEAKER_XY), A(142, 120, 32, -40, 40, 17)],
        IconId::VolumeMed => &[
            P(SPEAKER_XY),
            A(142, 120, 32, -42, 42, 16),
            A(142, 120, 60, -48, 48, 16),
        ],
        IconId::VolumeHigh => &[
            P(SPEAKER_XY),
            A(140, 120, 28, -40, 40, 15),
            A(140, 120, 54, -46, 46, 15),
            A(140, 120, 80, -52, 52, 15),
        ],
        IconId::Star => &[Ps(STAR_XY, 17)],
        IconId::StarFilled => &[P(STAR_XY)],
        IconId::Download => &[
            L(120, 32, 120, 158, 19),
            Pl(&[72, 114, 120, 162, 168, 114], 19),
            L(42, 202, 198, 202, 19),
        ],
        IconId::Bookmark => &[Ps(BOOKMARK_XY, 18)],
    }
}

/// Rasterizes `icon` at `size_px` (clamped to `12..=96`) into a `size * size`
/// anti-aliased alpha-coverage bitmap (`0..=255`).
pub fn rasterize_icon(icon: IconId, size_px: u32) -> (u32, Vec<u8>) {
    let sz = size_px.clamp(MIN_ICON_SIZE_PX, MAX_ICON_SIZE_PX);
    let size_q8 = i64::from(sz) * Q8;
    let shapes = icon_shapes(icon);
    let mut alpha = vec![0u8; (sz * sz) as usize];
    for py in 0..sz {
        let cy = i64::from(py) * Q8 + 128;
        let row = (py * sz) as usize;
        for px in 0..sz {
            let cx = i64::from(px) * Q8 + 128;
            alpha[row + px as usize] = sd_to_alpha(eval_shapes_sd(cx, cy, shapes, size_q8));
        }
    }
    (sz, alpha)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct IconKey {
    icon: IconId,
    size_px: u16,
}

#[derive(Clone, Debug)]
struct IconEntry {
    key: IconKey,
    last_used: u64,
    alpha: Vec<u8>,
}

/// Bounded LRU cache of pre-rasterized SDF vector icons (`capacity = 256` default).
#[derive(Clone, Debug)]
pub struct IconAtlas {
    capacity: usize,
    tick: u64,
    hits: u64,
    misses: u64,
    evictions: u64,
    entries: Vec<IconEntry>,
    index: BTreeMap<IconKey, usize>,
}

impl Default for IconAtlas {
    fn default() -> Self {
        Self::new()
    }
}

impl IconAtlas {
    /// Creates an empty icon atlas with [`DEFAULT_ICON_ATLAS_CAPACITY`] (`256`).
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_ICON_ATLAS_CAPACITY)
    }

    /// Creates an empty icon atlas with custom LRU `capacity` (clamped to `>= 1`).
    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            tick: 0,
            hits: 0,
            misses: 0,
            evictions: 0,
            entries: Vec::with_capacity(cap.min(64)),
            index: BTreeMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub const fn capacity(&self) -> usize {
        self.capacity
    }
    pub const fn hits(&self) -> u64 {
        self.hits
    }
    pub const fn misses(&self) -> u64 {
        self.misses
    }
    pub const fn evictions(&self) -> u64 {
        self.evictions
    }

    /// Clears all cached icon bitmaps while keeping telemetry counters.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.index.clear();
    }

    /// Fetches a cached `(size_px, alpha)` icon bitmap or rasterizes and inserts it.
    pub fn get_or_rasterize(&mut self, icon: IconId, size_px: u32) -> (u32, &[u8]) {
        let sz = size_px.clamp(MIN_ICON_SIZE_PX, MAX_ICON_SIZE_PX);
        let key = IconKey {
            icon,
            size_px: sz as u16,
        };
        if let Some(&slot) = self.index.get(&key) {
            self.tick = self.tick.saturating_add(1);
            self.hits = self.hits.saturating_add(1);
            self.entries[slot].last_used = self.tick;
            return (sz, &self.entries[slot].alpha);
        }

        self.misses = self.misses.saturating_add(1);
        let (_, alpha) = rasterize_icon(icon, sz);
        self.tick = self.tick.saturating_add(1);
        let now = self.tick;

        let slot = if self.entries.len() < self.capacity {
            let idx = self.entries.len();
            self.entries.push(IconEntry {
                key,
                last_used: now,
                alpha,
            });
            self.index.insert(key, idx);
            idx
        } else {
            let mut victim = 0usize;
            let mut oldest = u64::MAX;
            for (idx, entry) in self.entries.iter().enumerate() {
                if entry.last_used < oldest {
                    oldest = entry.last_used;
                    victim = idx;
                }
            }
            let old_key = self.entries[victim].key;
            self.index.remove(&old_key);
            self.entries[victim] = IconEntry {
                key,
                last_used: now,
                alpha,
            };
            self.index.insert(key, victim);
            self.evictions = self.evictions.saturating_add(1);
            victim
        };
        (sz, &self.entries[slot].alpha)
    }

    /// Draws `icon` at `(x, y)` tinted with `color`, clipped strictly to `clip` and `surface`.
    #[allow(clippy::too_many_arguments)]
    pub fn draw_icon(
        &mut self,
        surface: &mut Surface,
        icon: IconId,
        x: i32,
        y: i32,
        size_px: u32,
        color: Color,
        clip: Rect,
    ) {
        if color.a == 0 || clip.is_empty() {
            return;
        }
        let sz = size_px.clamp(MIN_ICON_SIZE_PX, MAX_ICON_SIZE_PX);
        let Some(vis) = Rect::new(x, y, sz, sz)
            .intersect(surface.bounds())
            .and_then(|r| r.intersect(clip))
        else {
            return;
        };
        let (raster_sz, alpha) = self.get_or_rasterize(icon, sz);
        let stride = raster_sz as usize;
        for py in vis.y..vis.bottom() {
            let row_off = (py - y) as usize * stride;
            for px in vis.x..vis.right() {
                let cov = alpha[row_off + (px - x) as usize];
                if cov == 0 {
                    continue;
                }
                let a = ((u16::from(color.a) * u16::from(cov) + 127) / 255) as u8;
                if a > 0 {
                    surface.set_pixel(px, py, Color::rgba(color.r, color.g, color.b, a));
                }
            }
        }
    }
}

// --- Anti-aliased HiDPI directional vector cursors ---

const CUR_ARROW_XY: &[u8] = &[
    28, 22, 28, 174, 66, 140, 96, 198, 122, 184, 94, 128, 148, 126,
];
const CUR_EW_XY: &[u8] = &[
    22, 120, 74, 76, 74, 102, 166, 102, 166, 76, 218, 120, 166, 164, 166, 138, 74, 138, 74, 164,
];
const CUR_NS_XY: &[u8] = &[
    120, 22, 164, 74, 138, 74, 138, 166, 164, 166, 120, 218, 76, 166, 102, 166, 102, 74, 76, 74,
];
const CUR_NWSE_XY: &[u8] = &[
    36, 36, 104, 40, 84, 60, 180, 156, 200, 136, 204, 204, 136, 200, 156, 180, 60, 84, 40, 104,
];
const CUR_NESW_XY: &[u8] = &[
    204, 36, 200, 104, 180, 84, 84, 180, 104, 200, 36, 204, 40, 136, 60, 156, 156, 60, 136, 40,
];
const CUR_MOVE_XY: &[u8] = &[
    120, 22, 154, 62, 134, 62, 134, 106, 178, 106, 178, 86, 218, 120, 178, 154, 178, 134, 134, 134,
    134, 178, 154, 178, 120, 218, 86, 178, 106, 178, 106, 134, 62, 134, 62, 154, 22, 120, 62, 86,
    62, 106, 106, 106, 106, 62, 86, 62,
];

fn cursor_shapes(shape: CursorShape) -> &'static [Shape] {
    use Shape::*;
    match shape {
        CursorShape::Arrow => &[P(CUR_ARROW_XY)],
        CursorShape::ResizeEW => &[P(CUR_EW_XY)],
        CursorShape::ResizeNS => &[P(CUR_NS_XY)],
        CursorShape::ResizeNWSE => &[P(CUR_NWSE_XY)],
        CursorShape::ResizeNESW => &[P(CUR_NESW_XY)],
        CursorShape::Move => &[P(CUR_MOVE_XY)],
        CursorShape::Hand => &[
            R(80, 26, 28, 96, 14),
            R(108, 76, 24, 52, 10),
            R(132, 84, 24, 48, 10),
            R(156, 94, 22, 46, 10),
            L(54, 118, 82, 152, 24),
            R(76, 104, 100, 94, 30),
        ],
        CursorShape::Text => &[
            L(120, 38, 120, 202, 22),
            L(76, 36, 164, 36, 20),
            L(76, 204, 164, 204, 20),
        ],
    }
}

/// Computes the exact bounding rectangle touched by [`draw_cursor_aa`] for `(x, y, shape, scale_pct)`.
pub fn cursor_bounds(x: i32, y: i32, shape: CursorShape, scale_pct: u32) -> Rect {
    let box_px = (24 * scale_pct.clamp(75, 400) + 50) / 100;
    let (hx, hy) = match shape {
        CursorShape::Arrow => (28u32, 22u32),
        CursorShape::Hand => (94, 30),
        _ => (120, 120),
    };
    let off_x = ((hx * box_px + 120) / 240) as i32;
    let off_y = ((hy * box_px + 120) / 240) as i32;
    Rect::new(
        x.saturating_sub(off_x),
        y.saturating_sub(off_y),
        box_px,
        box_px,
    )
}

/// Pre-baked anti-aliased cursor sprite caching the 3-layer SDF evaluation (`shadow`, `outline`,
/// `fill`) for a `(CursorShape, scale_pct)` pair so pointer motion avoids per-pixel SDF math.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CursorSprite {
    shape: CursorShape,
    scale_pct: u32,
    size: u32,
    /// Packed `((fill_a as u32) << 16) | ((out_a as u32) << 8) | (sh_a as u32)` per pixel.
    layers: Vec<u32>,
}

impl CursorSprite {
    /// Bakes a cursor sprite for `(shape, scale_pct)` matching [`draw_cursor_aa`] bit-for-bit.
    pub fn bake(shape: CursorShape, scale_pct: u32) -> Self {
        let clamped_scale = scale_pct.clamp(75, 400);
        let box_px = (24 * clamped_scale + 50) / 100;
        let scale = i64::from(clamped_scale);
        let size_q8 = i64::from(box_px) * Q8;
        let shapes = cursor_shapes(shape);

        let outline_q8 = (280 * scale / 100).clamp(256, 512);
        let (sh_dx, sh_dy) = ((256 * scale) / 100, (420 * scale) / 100);
        let sh_spread = (520 * scale) / 100;

        let mut layers = Vec::with_capacity((box_px as usize).saturating_mul(box_px as usize));
        for py in 0..box_px {
            let ly = i64::from(py) * Q8 + 128;
            for px in 0..box_px {
                let lx = i64::from(px) * Q8 + 128;
                let sd = eval_shapes_sd(lx, ly, shapes, size_q8);
                let sd_sh = eval_shapes_sd(lx - sh_dx, ly - sh_dy, shapes, size_q8) - outline_q8;

                let sh_a = if sd_sh < sh_spread {
                    let sh_cov = (sh_spread - sd_sh).clamp(0, sh_spread * 2);
                    ((sh_cov * 84) / (sh_spread * 2)).min(84) as u8
                } else {
                    0
                };
                let out_a = sd_to_alpha(sd - outline_q8);
                let fill_a = sd_to_alpha(sd);
                layers.push((u32::from(fill_a) << 16) | (u32::from(out_a) << 8) | u32::from(sh_a));
            }
        }
        Self {
            shape,
            scale_pct: clamped_scale,
            size: box_px,
            layers,
        }
    }

    /// Returns `true` when this baked sprite matches `(shape, scale_pct)`.
    pub const fn matches(&self, shape: CursorShape, scale_pct: u32) -> bool {
        let clamped = if scale_pct < 75 {
            75
        } else if scale_pct > 400 {
            400
        } else {
            scale_pct
        };
        self.shape as u8 == shape as u8 && self.scale_pct == clamped
    }

    /// Blits the pre-baked cursor sprite onto `surface` anchored at hotspot `(x, y)`.
    pub fn blit_onto(&self, surface: &mut Surface, x: i32, y: i32) {
        let bounds = cursor_bounds(x, y, self.shape, self.scale_pct);
        let Some(vis) = bounds.intersect(surface.bounds()) else {
            return;
        };
        let src_stride = self.size as usize;
        let dst_stride = surface.width() as usize;
        let dst_pixels = surface.pixels_mut();
        let src_x0 = (vis.x - bounds.x) as usize;
        let src_y0 = (vis.y - bounds.y) as usize;
        let vis_w = vis.w as usize;
        let dst_x0 = vis.x as usize;

        for row in 0..(vis.h as usize) {
            let src_row = &self.layers[(src_y0 + row) * src_stride + src_x0..][..vis_w];
            let dst_row = &mut dst_pixels[(vis.y as usize + row) * dst_stride + dst_x0..][..vis_w];
            for (dst_px, &packed) in dst_row.iter_mut().zip(src_row.iter()) {
                if packed == 0 {
                    continue;
                }
                let mut cur = *dst_px;
                let sh_a = packed & 0xFF;
                if sh_a > 0 {
                    cur = blend_argb(sh_a << 24, cur);
                }
                let out_a = (packed >> 8) & 0xFF;
                if out_a > 0 {
                    cur = blend_argb((out_a << 24) | 0x000B_1018, cur);
                }
                let fill_a = (packed >> 16) & 0xFF;
                if fill_a > 0 {
                    cur = blend_argb((fill_a << 24) | 0x00FF_FFFF, cur);
                }
                *dst_px = cur;
            }
        }
    }
}

/// Draws a crisp anti-aliased vector pointer cursor with a dark 1px outline and soft drop shadow,
/// scaling cleanly across HiDPI factors (`100% / 125% / 150% / 175% / 200%`).
/// Every painted pixel lies strictly within [`cursor_bounds`].
pub fn draw_cursor_aa(surface: &mut Surface, x: i32, y: i32, shape: CursorShape, scale_pct: u32) {
    CursorSprite::bake(shape, scale_pct).blit_onto(surface, x, y);
}
