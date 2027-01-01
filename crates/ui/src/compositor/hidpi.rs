// SPDX-License-Identifier: Apache-2.0
//! True native 2x HiDPI display scaling, coordinate conversion, and 2x2 screenshot
//! downsampling helpers for [`Desktop`].

#![forbid(unsafe_code)]

use crate::color::Color;
use crate::semantic::SemanticTree;
use crate::surface::{Rect, Surface};

use super::Desktop;

/// Clamps a raw physical display scale factor to the supported `1..=2` range.
pub const fn clamp_display_scale(display_scale: u8) -> u8 {
    if display_scale <= 1 { 1 } else { 2 }
}

/// Scales a signed logical coordinate by `display_scale` into physical pixels.
pub const fn scale_i32(v: i32, display_scale: u8) -> i32 {
    v.saturating_mul(clamp_display_scale(display_scale) as i32)
}

/// Scales an unsigned logical extent by `display_scale` into physical pixels.
pub const fn scale_u32(v: u32, display_scale: u8) -> u32 {
    v.saturating_mul(clamp_display_scale(display_scale) as u32)
}

/// Scales a `u16` logical dimension (e.g. radius, font px, icon size) into physical pixels.
pub const fn scale_u16(v: u16, display_scale: u8) -> u16 {
    v.saturating_mul(clamp_display_scale(display_scale) as u16)
}

/// Scales a `u8` logical stroke thickness into physical pixels.
pub const fn scale_u8(v: u8, display_scale: u8) -> u8 {
    v.saturating_mul(clamp_display_scale(display_scale))
}

/// Converts a signed physical coordinate back to logical dp via integer division.
pub const fn unscale_i32(v: i32, display_scale: u8) -> i32 {
    let s = clamp_display_scale(display_scale) as i32;
    v.div_euclid(s)
}

/// Converts an unsigned physical extent back to logical dp via integer division.
pub const fn unscale_u32(v: u32, display_scale: u8) -> u32 {
    v / (clamp_display_scale(display_scale) as u32)
}

/// Scales a logical rectangle `(x, y, w, h)` into physical pixels.
pub const fn scale_rect(r: Rect, display_scale: u8) -> Rect {
    Rect::new(
        scale_i32(r.x, display_scale),
        scale_i32(r.y, display_scale),
        scale_u32(r.w, display_scale),
        scale_u32(r.h, display_scale),
    )
}

/// Converts a physical rectangle `(x, y, w, h)` back to logical dp.
pub const fn unscale_rect(r: Rect, display_scale: u8) -> Rect {
    Rect::new(
        unscale_i32(r.x, display_scale),
        unscale_i32(r.y, display_scale),
        unscale_u32(r.w, display_scale),
        unscale_u32(r.h, display_scale),
    )
}

/// Scales every semantic node's local bounding rectangle in-place by `display_scale`.
pub fn scale_semantic_tree(tree: &mut SemanticTree, display_scale: u8) {
    let s = clamp_display_scale(display_scale);
    if s <= 1 {
        return;
    }
    for node in &mut tree.nodes {
        node.bounds = scale_rect(node.bounds, s);
    }
}

/// Returns a clone of `tree` with all semantic node bounds converted back to logical dp.
pub fn unscale_semantic_tree(tree: &SemanticTree, display_scale: u8) -> SemanticTree {
    let s = clamp_display_scale(display_scale);
    let mut out = tree.clone();
    if s <= 1 {
        return out;
    }
    for node in &mut out.nodes {
        node.bounds = unscale_rect(node.bounds, s);
    }
    out
}

/// Box-filter downsamples a physical `2x` HiDPI [`Surface`] by `2x2` into its logical resolution
/// so PNG screenshots fit comfortably within bounded IPC/VMO buffers with crisp anti-aliasing.
pub fn downsample_surface_2x(surface: &Surface) -> Surface {
    let src_w = surface.width();
    let src_h = surface.height();
    let dst_w = (src_w / 2).max(1);
    let dst_h = (src_h / 2).max(1);
    let mut out = Surface::new(dst_w, dst_h, Color::BLACK);
    if src_w < 2 || src_h < 2 {
        if let Some(px) = surface.pixels().first().copied() {
            out.pixels_mut().fill(px);
        }
        return out;
    }
    let stride = src_w as usize;
    let src = surface.pixels();
    let dst = out.pixels_mut();
    for dy in 0..(dst_h as usize) {
        let row0 = (dy * 2) * stride;
        let row1 = row0 + stride;
        let dst_row = dy * (dst_w as usize);
        for dx in 0..(dst_w as usize) {
            let x0 = dx * 2;
            let p00 = src[row0 + x0];
            let p10 = src[row0 + x0 + 1];
            let p01 = src[row1 + x0];
            let p11 = src[row1 + x0 + 1];
            let a = (((p00 >> 24) & 0xFF)
                + ((p10 >> 24) & 0xFF)
                + ((p01 >> 24) & 0xFF)
                + ((p11 >> 24) & 0xFF)
                + 2)
                >> 2;
            let r = (((p00 >> 16) & 0xFF)
                + ((p10 >> 16) & 0xFF)
                + ((p01 >> 16) & 0xFF)
                + ((p11 >> 16) & 0xFF)
                + 2)
                >> 2;
            let g = (((p00 >> 8) & 0xFF)
                + ((p10 >> 8) & 0xFF)
                + ((p01 >> 8) & 0xFF)
                + ((p11 >> 8) & 0xFF)
                + 2)
                >> 2;
            let b = ((p00 & 0xFF) + (p10 & 0xFF) + (p01 & 0xFF) + (p11 & 0xFF) + 2) >> 2;
            dst[dst_row + dx] = (a << 24) | (r << 16) | (g << 8) | b;
        }
    }
    out
}

impl Desktop {
    /// Returns the active native physical display scale factor (`1` or `2`).
    pub const fn display_scale(&self) -> u8 {
        self.display_scale
    }

    /// Returns the native physical framebuffer width in pixels.
    pub const fn physical_width(&self) -> u32 {
        self.surface.width()
    }

    /// Returns the native physical framebuffer height in pixels.
    pub const fn physical_height(&self) -> u32 {
        self.surface.height()
    }

    /// Returns the logical desktop width in density-independent pixels (`physical_width / display_scale`).
    pub const fn logical_width(&self) -> u32 {
        unscale_u32(self.surface.width(), self.display_scale)
    }

    /// Returns the logical desktop height in density-independent pixels (`physical_height / display_scale`).
    pub const fn logical_height(&self) -> u32 {
        unscale_u32(self.surface.height(), self.display_scale)
    }

    /// Returns the effective shell chrome scaling percentage (`display_scale * scale_pct`).
    pub const fn chrome_scale_pct(&self) -> u32 {
        (self.display_scale as u32).saturating_mul(self.scale_pct as u32)
    }

    /// Returns the minimum outer window width in physical pixels for the active display scale.
    pub(super) const fn min_window_width_px(&self) -> u32 {
        scale_u32(super::MIN_WINDOW_WIDTH, self.display_scale)
    }

    /// Returns the minimum outer window height in physical pixels for the active display scale.
    pub(super) const fn min_window_height_px(&self) -> u32 {
        scale_u32(super::MIN_WINDOW_HEIGHT, self.display_scale)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::semantic::{Role, SemanticNode};

    #[test]
    fn hidpi_desktop_dimensions_and_coordinate_roundtrip() {
        let d1 = Desktop::new(1280, 800);
        assert_eq!(
            (
                d1.display_scale(),
                d1.physical_width(),
                d1.physical_height(),
                d1.logical_width(),
                d1.logical_height(),
                d1.chrome_scale_pct(),
            ),
            (1, 1280, 800, 1280, 800, 100)
        );

        let d2 = Desktop::new_hidpi(2560, 1600, 2);
        assert_eq!(
            (
                d2.display_scale(),
                d2.physical_width(),
                d2.physical_height(),
                d2.logical_width(),
                d2.logical_height(),
                d2.chrome_scale_pct(),
                d2.ui_font_px(),
            ),
            (2, 2560, 1600, 1280, 800, 200, 26)
        );
        // Clamp out-of-range display_scale cleanly to 1..=2.
        assert_eq!(Desktop::new_hidpi(1280, 800, 0).display_scale(), 1);
        assert_eq!(Desktop::new_hidpi(2560, 1600, 9).display_scale(), 2);

        let logical = Rect::new(40, 32, 600, 420);
        let phys = scale_rect(logical, 2);
        assert_eq!(phys, Rect::new(80, 64, 1200, 840));
        assert_eq!(unscale_rect(phys, 2), logical);

        let mut tree = SemanticTree::for_window("Demo", Rect::new(0, 0, 600, 400));
        tree.add_node(
            0,
            SemanticNode::new(1, Role::Button, "OK", Rect::new(16, 20, 96, 32)),
        );
        scale_semantic_tree(&mut tree, 2);
        assert_eq!(tree.get(1).unwrap().bounds, Rect::new(32, 40, 192, 64));
        let back = unscale_semantic_tree(&tree, 2);
        assert_eq!(back.get(1).unwrap().bounds, Rect::new(16, 20, 96, 32));
    }

    #[test]
    fn downsample_2x_averages_quads_cleanly() {
        let mut src = Surface::new(4, 4, Color::BLACK);
        src.set_pixel(0, 0, Color::rgb(0xFF, 0x00, 0x00));
        src.set_pixel(1, 0, Color::rgb(0xFF, 0x00, 0x00));
        src.set_pixel(0, 1, Color::rgb(0x00, 0x00, 0xFF));
        src.set_pixel(1, 1, Color::rgb(0x00, 0x00, 0xFF));
        let dst = downsample_surface_2x(&src);
        assert_eq!((dst.width(), dst.height()), (2, 2));
        assert_eq!(dst.get_pixel(0, 0), Some(Color::rgb(0x80, 0x00, 0x80)));
        assert_eq!(dst.get_pixel(1, 1), Some(Color::BLACK));
    }
}
