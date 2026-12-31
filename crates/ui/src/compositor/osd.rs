// SPDX-License-Identifier: Apache-2.0
//! Desktop v6 floating hardware OSD pill (volume & brightness) with strict dirty-rect
//! invalidation and 1,500 ms auto-dismiss (`#![no_std]`, `#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use alloc::format;

use crate::draw::fill_rounded_rect_clipped;
use crate::glyph_atlas::{FontFamily, FontWeight};
use crate::icons::IconId;
use crate::shadow::ShadowElevation;
use crate::surface::Rect;

use super::Desktop;
use super::render::{draw_frosted_card_clipped, draw_vcentered_clipped};
use super::shell_theme::dp;

/// Auto-dismiss lifetime (`1,500 ms`) for the floating hardware volume/brightness OSD pill.
pub const OSD_LIFETIME_MS: u64 = 1_500;

/// Active floating hardware On-Screen Display (OSD) indicator payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OsdKind {
    Volume { pct: u8, muted: bool },
    Brightness { pct: u8 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct OsdState {
    pub(super) kind: OsdKind,
    pub(super) deadline_ms: Option<u64>,
    pub(super) remaining_ms: u64,
}

impl Desktop {
    /// Returns the currently displayed hardware OSD payload, if visible.
    pub const fn active_osd(&self) -> Option<OsdKind> {
        match self.osd {
            Some(st) => Some(st.kind),
            None => None,
        }
    }

    /// Returns the compositor's tracked display brightness percentage (`15..=100`).
    pub const fn brightness_pct(&self) -> u8 {
        self.brightness_pct
    }

    /// Updates the compositor's tracked display brightness percentage (`15..=100`).
    pub fn set_brightness_pct(&mut self, pct: u8) {
        self.brightness_pct = pct.clamp(15, 100);
    }

    /// Displays or updates the bottom-center floating hardware OSD pill and schedules a
    /// strict dirty-rect repaint (never calling [`Self::mark_full_dirty`]).
    pub fn show_osd(&mut self, kind: OsdKind) {
        let old_bounds = self.osd_shadow_bounds();
        let deadline_ms =
            (self.clock_ms > 0).then(|| self.clock_ms.saturating_add(OSD_LIFETIME_MS));
        self.osd = Some(OsdState {
            kind,
            deadline_ms,
            remaining_ms: OSD_LIFETIME_MS,
        });
        if let Some(b) = old_bounds {
            self.mark_clamped_dirty(b);
        }
        if let Some(b) = self.osd_shadow_bounds() {
            self.mark_clamped_dirty(b);
        }
    }

    /// Returns the bounding rectangle of the floating bottom-center OSD pill when visible.
    pub fn osd_rect(&self) -> Option<Rect> {
        self.osd?;
        let s = self.chrome_scale_pct();
        let work = self.work_area();
        let w = dp(224, s).min(work.w.saturating_sub(dp(24, s)).max(120));
        let h = dp(44, s);
        let x = work.x + (work.w.saturating_sub(w) / 2) as i32;
        let bottom_anchor = self.dock_rect().map_or(work.bottom(), |d| d.y);
        let y = bottom_anchor
            .saturating_sub(h as i32 + dp(20, s) as i32)
            .max(work.y + dp(8, s) as i32);
        Some(Rect::new(x, y, w, h))
    }

    pub(super) fn osd_shadow_bounds(&self) -> Option<Rect> {
        let r = self.osd_rect()?;
        ShadowElevation::Floating
            .expand_bounds_scaled(r, self.display_scale)
            .intersect(self.surface.bounds())
    }

    /// Advances wall-clock OSD expiration; returns `true` when the OSD dismissed.
    pub(super) fn tick_osd_clock(&mut self, now_ms: u64) -> bool {
        let Some(mut st) = self.osd else {
            return false;
        };
        if now_ms == 0 {
            return false;
        }
        if st.deadline_ms.is_none() {
            st.deadline_ms = Some(now_ms.saturating_add(OSD_LIFETIME_MS));
            self.osd = Some(st);
            return false;
        }
        if st.deadline_ms.is_some_and(|exp| now_ms >= exp) {
            let old_bounds = self.osd_shadow_bounds();
            self.osd = None;
            if let Some(b) = old_bounds {
                self.mark_clamped_dirty(b);
            }
            return true;
        }
        false
    }

    /// Advances tick-driven OSD expiration when `clock_ms == 0`; returns `true` on dismiss.
    pub(super) fn tick_osd_dt(&mut self, dt_ms: u32) -> bool {
        if self.clock_ms > 0 {
            return false;
        }
        let Some(mut st) = self.osd else {
            return false;
        };
        st.remaining_ms = st.remaining_ms.saturating_sub(u64::from(dt_ms.max(1)));
        if st.remaining_ms == 0 {
            let old_bounds = self.osd_shadow_bounds();
            self.osd = None;
            if let Some(b) = old_bounds {
                self.mark_clamped_dirty(b);
            }
            return true;
        }
        self.osd = Some(st);
        false
    }

    pub(super) fn render_osd(&mut self) {
        let clip = self.surface.bounds();
        self.render_osd_clipped(clip);
    }

    pub(super) fn render_osd_clipped(&mut self, clip: Rect) {
        let Some(st) = self.osd else {
            return;
        };
        let Some(rect) = self.osd_rect() else {
            return;
        };
        let Some(clip) = clip.intersect(self.surface.bounds()) else {
            return;
        };
        if ShadowElevation::Floating
            .expand_bounds_scaled(rect, self.display_scale)
            .intersect(clip)
            .is_none()
        {
            return;
        }

        let s = self.chrome_scale_pct();
        let pal = self.shell_palette();
        let pill_r = (rect.h / 2).min(dp(22, s));
        draw_frosted_card_clipped(self, rect, pill_r, ShadowElevation::Floating, clip);
        if rect.intersect(clip).is_none() {
            return;
        }

        let (icon, pct, muted) = match st.kind {
            OsdKind::Volume { pct, muted } => {
                let ic = if muted || pct == 0 {
                    IconId::VolumeMute
                } else if pct <= 33 {
                    IconId::VolumeLow
                } else if pct <= 66 {
                    IconId::VolumeMed
                } else {
                    IconId::VolumeHigh
                };
                (ic, pct.min(100), muted || pct == 0)
            }
            OsdKind::Brightness { pct } => {
                let ic = if pct <= 50 {
                    IconId::BrightnessLow
                } else {
                    IconId::BrightnessHigh
                };
                (ic, pct.min(100), false)
            }
        };

        let pad_x = dp(14, s);
        let icon_sz = dp(18, s).clamp(8, rect.h.saturating_sub(8));
        let ix = rect.x + pad_x as i32;
        let iy = rect.y + (rect.h.saturating_sub(icon_sz) / 2) as i32;
        let icon_fg = if muted {
            pal.text_muted
        } else {
            pal.text_primary
        };
        self.icon_atlas
            .draw_icon(&mut self.surface, icon, ix, iy, icon_sz, icon_fg, clip);

        let label = format!("{pct}%");
        let font_px = dp(12, s);
        let (lw, _) = self
            .typography
            .measure_text(FontFamily::Sans, font_px, &label);
        let pct_slot_w = dp(36, s).max(lw);
        let pct_x = rect.right() - pad_x as i32 - lw as i32;
        draw_vcentered_clipped(
            self,
            rect,
            pct_x,
            FontWeight::Medium,
            font_px,
            pal.text_primary,
            &label,
            clip,
        );

        let gap = dp(10, s);
        let bar_x = ix + (icon_sz + gap) as i32;
        let bar_right = rect.right() - (pad_x + pct_slot_w + gap) as i32;
        if bar_right > bar_x + 8 {
            let bar_w = (bar_right - bar_x) as u32;
            let bar_h = dp(4, s).max(3);
            let bar_y = rect.y + (rect.h.saturating_sub(bar_h) / 2) as i32;
            let bar_r = bar_h / 2;
            let track = Rect::new(bar_x, bar_y, bar_w, bar_h);
            fill_rounded_rect_clipped(&mut self.surface, track, bar_r, pal.capsule_bg, clip);
            let fill_w = (bar_w.saturating_mul(u32::from(pct)) + 50) / 100;
            if fill_w > 0 {
                let fill_color = if muted { pal.text_muted } else { pal.accent };
                fill_rounded_rect_clipped(
                    &mut self.surface,
                    Rect::new(bar_x, bar_y, fill_w.min(bar_w), bar_h),
                    bar_r,
                    fill_color,
                    clip,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compositor::DesktopOutcome;
    use crate::input::{
        InputEvent, KEY_BRIGHTNESSDOWN, KEY_BRIGHTNESSUP, KEY_MUTE, KEY_VOLUMEDOWN, KEY_VOLUMEUP,
    };

    #[test]
    fn hardware_fn_keys_emit_launch_show_osd_with_dirty_rect_only_and_auto_dismiss() {
        let mut desktop = Desktop::new(1280, 800);
        desktop.sync_clock_ms(1_000);
        let _ = desktop.render();
        let (full_before, _) = desktop.render_stats();
        assert_eq!(desktop.active_osd(), None);

        // Brightness Down -> emits LaunchRequested("brightness_down"), shows Brightness OSD, partial dirty only!
        let out = desktop.handle_input(InputEvent::Key {
            code: KEY_BRIGHTNESSDOWN,
            pressed: true,
        });
        assert!(out.contains(&DesktopOutcome::LaunchRequested(
            alloc::string::String::from("brightness_down")
        )));
        assert_eq!(desktop.brightness_pct(), 90);
        assert_eq!(desktop.active_osd(), Some(OsdKind::Brightness { pct: 90 }));
        let osd_r = desktop.osd_rect().expect("OSD pill rect visible");
        assert!(osd_r.w >= 160 && osd_r.h >= 36);
        let (_, dirty) = desktop.render();
        assert!(!dirty.is_empty());
        assert!(
            dirty.iter().all(|r| r.w < 1280 || r.h < 800),
            "OSD show must use dirty-rect invalidation, never full-screen damage"
        );
        let (full_after, _) = desktop.render_stats();
        assert_eq!(full_after, full_before + 1);

        // Volume Up / Down / Mute update OSD and emit exact supervisor commands.
        let up = desktop.handle_input(InputEvent::Key {
            code: KEY_VOLUMEUP,
            pressed: true,
        });
        assert!(up.contains(&DesktopOutcome::LaunchRequested(
            alloc::string::String::from("vol_up")
        )));
        assert_eq!(
            desktop.active_osd(),
            Some(OsdKind::Volume {
                pct: 85,
                muted: false
            })
        );
        let dn = desktop.handle_input(InputEvent::Key {
            code: KEY_VOLUMEDOWN,
            pressed: true,
        });
        assert!(dn.contains(&DesktopOutcome::LaunchRequested(
            alloc::string::String::from("vol_down")
        )));
        assert_eq!(
            desktop.active_osd(),
            Some(OsdKind::Volume {
                pct: 80,
                muted: false
            })
        );
        let mt = desktop.handle_input(InputEvent::Key {
            code: KEY_MUTE,
            pressed: true,
        });
        assert!(mt.contains(&DesktopOutcome::LaunchRequested(
            alloc::string::String::from("vol_mute")
        )));
        assert_eq!(
            desktop.active_osd(),
            Some(OsdKind::Volume {
                pct: 0,
                muted: true
            })
        );

        let bup = desktop.handle_input(InputEvent::Key {
            code: KEY_BRIGHTNESSUP,
            pressed: true,
        });
        assert!(bup.contains(&DesktopOutcome::LaunchRequested(
            alloc::string::String::from("brightness_up")
        )));
        assert_eq!(desktop.brightness_pct(), 100);
        let _ = desktop.render();

        // Still visible at +1499ms, auto-dismisses at +1500ms with dirty-rect only.
        assert!(!desktop.sync_clock_ms(2_499));
        assert!(desktop.active_osd().is_some());
        assert!(desktop.sync_clock_ms(2_500));
        assert_eq!(desktop.active_osd(), None);
        let (_, dismiss_dirty) = desktop.render();
        assert!(!dismiss_dirty.is_empty());
        assert!(
            dismiss_dirty.iter().all(|r| r.w < 1280 || r.h < 800),
            "OSD auto-dismiss must use dirty-rect invalidation, never full-screen damage"
        );
    }
}
