// SPDX-License-Identifier: Apache-2.0
//! RGBA color primitives, desktop UI palette, and linear framebuffer pixel packing.

/// 32-bit straight-alpha RGBA color value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Color {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Color {
    /// Opaque pure black (`#000000`).
    pub const BLACK: Self = Self::rgb(0x00, 0x00, 0x00);
    /// Opaque pure white (`#FFFFFF`).
    pub const WHITE: Self = Self::rgb(0xFF, 0xFF, 0xFF);
    /// Fully transparent black.
    pub const TRANSPARENT: Self = Self::rgba(0x00, 0x00, 0x00, 0x00);
    /// Default desktop backdrop color.
    pub const DESKTOP_BG: Self = Self::rgb(0x18, 0x24, 0x33);
    /// Default interior fill for native windows.
    pub const WINDOW_BG: Self = Self::rgb(0x1E, 0x28, 0x36);
    /// Title bar fill for the active window.
    pub const TITLE_ACTIVE: Self = Self::rgb(0x25, 0x56, 0x8A);
    /// Title bar fill for inactive windows.
    pub const TITLE_INACTIVE: Self = Self::rgb(0x3A, 0x45, 0x54);
    /// Border stroke for the active window.
    pub const BORDER_ACTIVE: Self = Self::rgb(0x4F, 0x9D, 0xE8);
    /// Border stroke for inactive windows.
    pub const BORDER_INACTIVE: Self = Self::rgb(0x52, 0x5F, 0x6E);
    /// High-contrast focus ring outline color.
    pub const FOCUS_RING: Self = Self::rgb(0xFF, 0xC1, 0x07);
    /// Status bar background color.
    pub const STATUS_BG: Self = Self::rgb(0x10, 0x17, 0x21);
    /// Primary foreground text color.
    pub const TEXT_PRIMARY: Self = Self::rgb(0xF0, 0xF4, 0xF8);
    /// Secondary / muted foreground text color.
    pub const TEXT_MUTED: Self = Self::rgb(0xA6, 0xB4, 0xC4);
    /// Default button control fill color.
    pub const BUTTON_BG: Self = Self::rgb(0x2F, 0x6B, 0xA8);
    /// Default text input control fill color.
    pub const INPUT_BG: Self = Self::rgb(0x12, 0x1A, 0x24);

    /// Constructs an opaque color (`a = 255`).
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    /// Constructs a color with explicit alpha channel.
    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    /// Packs this color as `0xAARRGGBB`.
    pub const fn to_argb_u32(self) -> u32 {
        ((self.a as u32) << 24) | ((self.r as u32) << 16) | ((self.g as u32) << 8) | (self.b as u32)
    }

    /// Unpacks a `0xAARRGGBB` word into a [`Color`].
    pub const fn from_argb_u32(argb: u32) -> Self {
        Self {
            a: ((argb >> 24) & 0xFF) as u8,
            r: ((argb >> 16) & 0xFF) as u8,
            g: ((argb >> 8) & 0xFF) as u8,
            b: (argb & 0xFF) as u8,
        }
    }

    /// Composites `self` (source) over `dst` (destination) using straight-alpha Porter-Duff
    /// source-over blending.
    pub const fn blend_over(self, dst: Self) -> Self {
        if self.a == 255 {
            return self;
        }
        if self.a == 0 {
            return dst;
        }
        let sa = self.a as u32;
        let inv_sa = 255 - sa;
        if dst.a == 255 {
            let r = (self.r as u32 * sa + dst.r as u32 * inv_sa + 127) / 255;
            let g = (self.g as u32 * sa + dst.g as u32 * inv_sa + 127) / 255;
            let b = (self.b as u32 * sa + dst.b as u32 * inv_sa + 127) / 255;
            return Self::rgb(r as u8, g as u8, b as u8);
        }
        let da = dst.a as u32;
        let out_a_255 = sa * 255 + da * inv_sa;
        let half = out_a_255 / 2;
        let r = (self.r as u32 * sa * 255 + dst.r as u32 * da * inv_sa + half) / out_a_255;
        let g = (self.g as u32 * sa * 255 + dst.g as u32 * da * inv_sa + half) / out_a_255;
        let b = (self.b as u32 * sa * 255 + dst.b as u32 * da * inv_sa + half) / out_a_255;
        let a = (out_a_255 + 127) / 255;
        Self::rgba(r as u8, g as u8, b as u8, a as u8)
    }
}

/// Linear framebuffer pixel encoding format (UEFI GOP / `virtio-gpu` compatible).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PixelFormat {
    pub bytes_per_pixel: u8,
    pub red_shift: u8,
    pub green_shift: u8,
    pub blue_shift: u8,
}

impl PixelFormat {
    /// 32-bit little-endian `B, G, R, X` layout (`0x00RRGGBB` in a `u32`).
    pub const BGRX32: Self = Self {
        bytes_per_pixel: 4,
        red_shift: 16,
        green_shift: 8,
        blue_shift: 0,
    };

    /// 32-bit little-endian `R, G, B, X` layout (`0x00BBGGRR` in a `u32`).
    pub const RGBX32: Self = Self {
        bytes_per_pixel: 4,
        red_shift: 0,
        green_shift: 8,
        blue_shift: 16,
    };

    /// Packs `c` into a little-endian 32-bit word according to channel bit shifts.
    pub const fn pack_u32(self, c: Color) -> u32 {
        let r = if self.red_shift < 32 {
            (c.r as u32) << self.red_shift
        } else {
            0
        };
        let g = if self.green_shift < 32 {
            (c.g as u32) << self.green_shift
        } else {
            0
        };
        let b = if self.blue_shift < 32 {
            (c.b as u32) << self.blue_shift
        } else {
            0
        };
        r | g | b
    }

    /// Encodes `c` into the leading `self.bytes_per_pixel` bytes of `dst`.
    ///
    /// Does nothing if `bytes_per_pixel == 0` or `dst` is shorter than one pixel.
    pub fn write_pixel(self, dst: &mut [u8], c: Color) {
        let bpp = self.bytes_per_pixel as usize;
        if bpp == 0 || dst.len() < bpp {
            return;
        }
        let packed = self.pack_u32(c).to_le_bytes();
        let copy_len = bpp.min(4);
        dst[..copy_len].copy_from_slice(&packed[..copy_len]);
        if bpp > 4 {
            dst[4..bpp].fill(0);
        }
    }
}
