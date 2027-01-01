// SPDX-License-Identifier: Apache-2.0
//! M90 v5 scene draw-command rasterizer and reusable `ShadowCache` / `IconAtlas` /
//! weighted `TypographyEngine` state owned by [`super::CompositorService`].

use alloc::vec::Vec;

use rustic_ui::draw::{fill_rounded_rect_clipped, stroke_rounded_rect};
use rustic_ui::glyph_atlas::{FontFamily, FontWeight, TypographyEngine};
use rustic_ui::gradient::{GradientDir, LinearGradient, fill_linear_gradient};
use rustic_ui::icons::{IconAtlas, IconId};
use rustic_ui::shadow::{ShadowCache, ShadowElevation};
use rustic_ui::{Color, Rect, Surface};

use crate::wire::{
    FONT_FAMILY_MONO, FONT_WEIGHT_BOLD, FONT_WEIGHT_MEDIUM, FONT_WEIGHT_SEMIBOLD,
    GRADIENT_DIR_DIAGONAL, GRADIENT_DIR_HORIZONTAL, SHADOW_ELEV_ACTIVE_WINDOW,
    SHADOW_ELEV_FLOATING, SHADOW_ELEV_WINDOW, SceneCmd,
};

const MAX_SHADOW_CACHES: usize = 16;
const MAX_CACHED_SHADOW_RADIUS: u32 = 128;

/// Reusable v5 scene rasterization caches owned by [`super::CompositorService`].
pub(super) struct SceneV5State {
    shadow_caches: Vec<ShadowCache>,
    icon_atlas: IconAtlas,
    typography: Option<TypographyEngine>,
}

impl SceneV5State {
    /// Creates empty v5 scene caches with zero upfront rasterization cost.
    pub(super) fn new() -> Self {
        Self {
            shadow_caches: Vec::new(),
            icon_atlas: IconAtlas::new(),
            typography: None,
        }
    }

    /// Lazily initializes and borrows the weighted [`TypographyEngine`] cache.
    pub(super) fn typography_mut(&mut self) -> &mut TypographyEngine {
        self.typography.get_or_insert_with(TypographyEngine::new)
    }

    /// Rasterizes one M90 v5 [`SceneCmd`] onto `surface` clipped to `clip` at `1×` display scale,
    /// returning `replaced_chars` count.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn rasterize_cmd(
        &mut self,
        surface: &mut Surface,
        cmd: SceneCmd,
        clip: Rect,
    ) -> u64 {
        self.rasterize_cmd_scaled(surface, cmd, clip, 1)
    }

    /// Rasterizes one M90 v5 [`SceneCmd`] onto `surface` clipped to `clip` at `display_scale`,
    /// returning `replaced_chars` count.
    pub(super) fn rasterize_cmd_scaled(
        &mut self,
        surface: &mut Surface,
        cmd: SceneCmd,
        clip: Rect,
        display_scale: u8,
    ) -> u64 {
        match cmd {
            SceneCmd::RoundedRect {
                x,
                y,
                w,
                h,
                radius,
                color,
            } => {
                fill_rounded_rect_clipped(
                    surface,
                    Rect::new(x, y, w, h),
                    u32::from(radius),
                    Color::from_argb_u32(color),
                    clip,
                );
                0
            }
            SceneCmd::RoundedBorder {
                x,
                y,
                w,
                h,
                radius,
                thickness,
                color,
            } => {
                stroke_rounded_rect(
                    surface,
                    Rect::new(x, y, w, h),
                    u32::from(radius),
                    u32::from(thickness),
                    Color::from_argb_u32(color),
                    clip,
                );
                0
            }
            SceneCmd::Gradient {
                x,
                y,
                w,
                h,
                radius,
                dir,
                c0,
                c1,
            } => {
                let grad = LinearGradient::two_stop(
                    decode_gradient_dir(dir),
                    Color::from_argb_u32(c0),
                    Color::from_argb_u32(c1),
                );
                fill_linear_gradient(
                    surface,
                    Rect::new(x, y, w, h),
                    &grad,
                    u32::from(radius),
                    clip,
                );
                0
            }
            SceneCmd::Shadow {
                x,
                y,
                w,
                h,
                radius,
                elevation,
            } => {
                let rect = Rect::new(x, y, w, h);
                if !rect.is_empty() && surface.bounds().intersect(clip).is_some() {
                    let cache = self.shadow_cache_for(
                        u32::from(radius),
                        decode_shadow_elevation(elevation),
                        display_scale,
                    );
                    cache.draw(surface, rect, clip);
                }
                0
            }
            SceneCmd::Icon {
                x,
                y,
                size,
                icon_id,
                color,
            } => {
                if let Some(id) = IconId::from_u16(icon_id) {
                    self.icon_atlas.draw_icon(
                        surface,
                        id,
                        x,
                        y,
                        u32::from(size),
                        Color::from_argb_u32(color),
                        clip,
                    );
                }
                0
            }
            SceneCmd::TextPx {
                x,
                y,
                px_size,
                weight,
                family,
                color,
                text,
            } => {
                let px = u32::from(px_size).clamp(8, 144);
                let engine = self.typography.get_or_insert_with(TypographyEngine::new);
                let stats = engine.draw_text_weighted(
                    surface,
                    decode_font_family(family),
                    decode_font_weight(weight),
                    px,
                    x,
                    y,
                    &text,
                    Color::from_argb_u32(color),
                    Some(clip),
                );
                u64::from(stats.replaced_count)
            }
            _ => 0,
        }
    }

    fn shadow_cache_for(
        &mut self,
        radius: u32,
        elevation: ShadowElevation,
        display_scale: u8,
    ) -> &ShadowCache {
        let clamped_r = radius.min(MAX_CACHED_SHADOW_RADIUS);
        let scale = display_scale.clamp(1, 4);
        if let Some(pos) = self.shadow_caches.iter().position(|c| {
            c.corner_radius() == clamped_r
                && c.elevation() == elevation
                && c.display_scale() == scale
        }) {
            return &self.shadow_caches[pos];
        }
        if self.shadow_caches.len() >= MAX_SHADOW_CACHES {
            self.shadow_caches.remove(0);
        }
        self.shadow_caches
            .push(ShadowCache::new_scaled(clamped_r, elevation, scale));
        self.shadow_caches.last().expect("shadow cache non-empty")
    }
}

const fn decode_gradient_dir(dir: u8) -> GradientDir {
    match dir {
        GRADIENT_DIR_HORIZONTAL => GradientDir::Horizontal,
        GRADIENT_DIR_DIAGONAL => GradientDir::Diagonal,
        _ => GradientDir::Vertical,
    }
}

const fn decode_shadow_elevation(elevation: u8) -> ShadowElevation {
    match elevation {
        SHADOW_ELEV_WINDOW => ShadowElevation::Window,
        SHADOW_ELEV_ACTIVE_WINDOW => ShadowElevation::ActiveWindow,
        SHADOW_ELEV_FLOATING => ShadowElevation::Floating,
        _ => ShadowElevation::Card,
    }
}

pub(super) const fn decode_font_weight(weight: u8) -> FontWeight {
    match weight {
        FONT_WEIGHT_MEDIUM => FontWeight::Medium,
        FONT_WEIGHT_BOLD => FontWeight::Bold,
        FONT_WEIGHT_SEMIBOLD => FontWeight::SemiBold,
        _ => FontWeight::Regular,
    }
}

pub(super) const fn decode_font_family(family: u8) -> FontFamily {
    match family {
        FONT_FAMILY_MONO => FontFamily::Mono,
        _ => FontFamily::Sans,
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;
    use rustic_ui::shadow::draw_drop_shadow;
    use rustic_ui::{Color, Rect, Surface};

    use super::*;
    use crate::wire::{
        FONT_FAMILY_SANS, FONT_WEIGHT_REGULAR, GRADIENT_DIR_HORIZONTAL, SHADOW_ELEV_CARD,
    };

    #[test]
    fn rasterizes_all_six_v5_commands_with_cache_reuse() {
        let mut st = SceneV5State::new();
        let bg = Color::rgb(0xF0, 0xF0, 0xF4);

        let mut s = Surface::new(64, 64, bg);
        let clip = s.bounds();
        st.rasterize_cmd(
            &mut s,
            SceneCmd::RoundedRect {
                x: 8,
                y: 8,
                w: 40,
                h: 32,
                radius: 10,
                color: 0xFF22_66CC,
            },
            clip,
        );
        assert_eq!(
            (s.get_pixel(28, 24), s.get_pixel(8, 8)),
            (Some(Color::rgb(0x22, 0x66, 0xCC)), Some(bg))
        );

        let mut s = Surface::new(64, 64, bg);
        let clip = s.bounds();
        st.rasterize_cmd(
            &mut s,
            SceneCmd::RoundedBorder {
                x: 8,
                y: 8,
                w: 40,
                h: 32,
                radius: 8,
                thickness: 2,
                color: 0xFFCC_3344,
            },
            clip,
        );
        assert_eq!(
            (s.get_pixel(28, 8), s.get_pixel(28, 24)),
            (Some(Color::rgb(0xCC, 0x33, 0x44)), Some(bg))
        );

        let mut s = Surface::new(64, 32, bg);
        let clip = s.bounds();
        st.rasterize_cmd(
            &mut s,
            SceneCmd::Gradient {
                x: 4,
                y: 4,
                w: 56,
                h: 24,
                radius: 4,
                dir: GRADIENT_DIR_HORIZONTAL,
                c0: 0xFF10_2030,
                c1: 0xFFEA_8040,
            },
            clip,
        );
        assert!(s.get_pixel(57, 16).unwrap().r > s.get_pixel(6, 16).unwrap().r + 120);

        let (mut s, mut s_ref) = (Surface::new(96, 96, bg), Surface::new(96, 96, bg));
        let sh = SceneCmd::Shadow {
            x: 24,
            y: 24,
            w: 48,
            h: 36,
            radius: 8,
            elevation: SHADOW_ELEV_CARD,
        };
        let s_bounds = s.bounds();
        st.rasterize_cmd(&mut s, sh.clone(), s_bounds);
        let ref_bounds = s_ref.bounds();
        draw_drop_shadow(
            &mut s_ref,
            Rect::new(24, 24, 48, 36),
            8,
            ShadowElevation::Card,
            ref_bounds,
        );
        assert_eq!(s.pixels(), s_ref.pixels());
        st.rasterize_cmd(&mut s, sh, s_bounds);
        assert_eq!(st.shadow_caches.len(), 1);

        let mut s = Surface::new(48, 48, bg);
        let clip = s.bounds();
        let ic = SceneCmd::Icon {
            x: 8,
            y: 8,
            size: 24,
            icon_id: IconId::HexLogo as u16,
            color: 0xFF00_99EE,
        };
        st.rasterize_cmd(&mut s, ic.clone(), clip);
        st.rasterize_cmd(&mut s, ic, clip);
        assert!(s.pixels().iter().any(|&p| p != bg.to_argb_u32()));
        assert_eq!((st.icon_atlas.misses(), st.icon_atlas.hits()), (1, 1));

        let text_cmd = |weight| SceneCmd::TextPx {
            x: 8,
            y: 8,
            px_size: 20,
            weight,
            family: FONT_FAMILY_SANS,
            color: 0xFF10_1820,
            text: String::from("RusticOS"),
        };
        let (mut s0, mut s1) = (Surface::new(160, 48, bg), Surface::new(160, 48, bg));
        let (c0, c1) = (s0.bounds(), s1.bounds());
        let r0 = st.rasterize_cmd(&mut s0, text_cmd(FONT_WEIGHT_REGULAR), c0);
        let r1 = st.rasterize_cmd(&mut s1, text_cmd(FONT_WEIGHT_BOLD), c1);
        let ink = |u: &Surface| {
            u.pixels()
                .iter()
                .filter(|&&p| p != bg.to_argb_u32())
                .count()
        };
        assert_eq!((r0, r1), (0, 0));
        assert!(ink(&s0) > 0 && ink(&s1) >= ink(&s0));
    }
}
