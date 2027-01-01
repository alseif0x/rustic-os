// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v6 Quick Settings shared helpers (`356dp` width constant, volume bar/drag
//! helpers, keyboard navigation hook) and Floating Clipboard History (`Super+V`, up to 8 entries).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::color::Color;
use crate::draw::{fill_circle, fill_rounded_rect_clipped};
use crate::glyph_atlas::{FontFamily, FontWeight};
use crate::icons::IconId;
use crate::input::KeyKind;
use crate::shadow::ShadowElevation;
use crate::surface::Rect;

use super::control_center_v6::volume_icon_for_pct;
use super::render::{draw_frosted_card, draw_vcentered};
use super::shell_bar_draw::draw_centered_icon;
use super::shell_theme::{ShellPalette, dp};
use super::{Desktop, DesktopOutcome, MAX_CLIPBOARD_HISTORY, ShellOverlayKind};

pub const CONTROL_CENTER_WIDTH_DP: u32 = 356;
pub const CLIPBOARD_POPUP_WIDTH_DP: u32 = 320;
pub use crate::a11y_boot::CONTROL_CENTER_FOCUS_IDS;

impl Desktop {
    pub(super) fn draw_volume_bar_row(&mut self, mute_r: Rect, slider_r: Rect, pal: &ShellPalette) {
        let s = self.chrome_scale_pct();
        let clip = self.surface.bounds();
        let (px, py) = (self.pointer.x, self.pointer.y);
        let muted = self.volume_pct == 0;
        let m_hov = mute_r.contains_point(px, py);
        let m_bg = if muted {
            pal.danger
        } else if m_hov {
            pal.capsule_hover
        } else {
            pal.capsule_bg
        };
        fill_rounded_rect_clipped(&mut self.surface, mute_r, dp(8, s), m_bg, clip);
        draw_centered_icon(
            self,
            mute_r,
            volume_icon_for_pct(self.volume_pct),
            dp(15, s),
            if muted {
                Color::WHITE
            } else {
                pal.text_primary
            },
        );

        let track_h = dp(4, s).max(3);
        let track_y = slider_r.y + (slider_r.h.saturating_sub(track_h) / 2) as i32;
        let track = Rect::new(slider_r.x, track_y, slider_r.w, track_h);
        let tr = (track_h / 2).max(1);
        fill_rounded_rect_clipped(&mut self.surface, track, tr, pal.capsule_bg, clip);

        let fill_w = (track.w.saturating_mul(u32::from(self.volume_pct.min(100)))) / 100;
        if fill_w > 0 {
            fill_rounded_rect_clipped(
                &mut self.surface,
                Rect::new(track.x, track.y, fill_w, track.h),
                tr,
                pal.accent,
                clip,
            );
        }
        let knob_r = dp(8, s).max(5);
        let knob_x = (track.x + fill_w as i32).clamp(
            track.x + knob_r as i32,
            track.right().saturating_sub(knob_r as i32).max(track.x),
        );
        let knob_y = track.y + (track.h / 2) as i32;
        let rim_w = dp(1, s);
        if pal.is_light() {
            fill_circle(
                &mut self.surface,
                knob_x,
                knob_y + dp(1, s) as i32,
                knob_r.saturating_add(rim_w),
                Color::rgba(0, 0, 0, 44),
                clip,
            );
        }
        let rim_col = Color::rgba(0, 0, 0, 96);
        fill_circle(
            &mut self.surface,
            knob_x,
            knob_y,
            knob_r.saturating_add(rim_w),
            rim_col,
            clip,
        );
        fill_circle(
            &mut self.surface,
            knob_x,
            knob_y,
            knob_r,
            Color::WHITE,
            clip,
        );
    }

    pub(super) fn apply_volume_slider_x(
        &mut self,
        slider_r: Rect,
        px: i32,
        outcomes: &mut Vec<DesktopOutcome>,
    ) {
        let w = slider_r.w.max(1) as i32;
        let rel = (px - slider_r.x).clamp(0, w);
        let pct = (((rel * 100) + (w / 2)) / w).clamp(0, 100) as u8;
        self.volume_pct = pct;
        if pct > 0 {
            self.last_unmuted_volume = pct;
        }
        self.mark_full_dirty();
        outcomes.push(DesktopOutcome::LaunchRequested(format!("vol_set:{pct}")));
    }

    pub(super) fn toggle_volume_mute(&mut self, outcomes: &mut Vec<DesktopOutcome>) {
        if self.volume_pct == 0 {
            self.volume_pct = self.last_unmuted_volume.max(50);
        } else {
            self.last_unmuted_volume = self.volume_pct;
            self.volume_pct = 0;
        }
        self.mark_full_dirty();
        outcomes.push(DesktopOutcome::LaunchRequested(String::from("vol_mute")));
    }

    pub(crate) fn step_volume_keyboard(&mut self, delta: i16, outcomes: &mut Vec<DesktopOutcome>) {
        let next = (i16::from(self.volume_pct) + delta).clamp(0, 100) as u8;
        self.volume_pct = next;
        if next > 0 {
            self.last_unmuted_volume = next;
        }
        self.mark_full_dirty();
        outcomes.push(DesktopOutcome::LaunchRequested(format!("vol_set:{next}")));
    }

    pub(crate) fn step_brightness_keyboard(
        &mut self,
        delta: i16,
        outcomes: &mut Vec<DesktopOutcome>,
    ) {
        let next = (i16::from(self.brightness_pct()) + delta).clamp(15, 100) as u8;
        self.set_brightness_pct(next);
        self.mark_full_dirty();
        outcomes.push(DesktopOutcome::LaunchRequested(format!(
            "brightness_set:{next}"
        )));
    }

    /// Returns the currently keyboard-focused Control Center control identifier, if any.
    pub fn control_center_focused_item(&self) -> Option<&'static str> {
        (self.m92.active_overlay == ShellOverlayKind::ControlCenter)
            .then(|| {
                self.m92
                    .overlay_focus_idx
                    .and_then(|i| CONTROL_CENTER_FOCUS_IDS.get(i).copied())
            })
            .flatten()
    }

    pub(super) fn handle_control_center_key(
        &mut self,
        kind: KeyKind,
        outcomes: &mut Vec<DesktopOutcome>,
    ) -> bool {
        crate::a11y_boot::step_overlay_key(self, kind, false, &CONTROL_CENTER_FOCUS_IDS, outcomes)
    }

    // -------------------------------------------------------------------------
    // Floating Clipboard History (`Super+V`)
    // -------------------------------------------------------------------------

    /// Returns the outer bounding rectangle of the Floating Clipboard History popover when open.
    pub fn clipboard_popup_rect(&self) -> Option<Rect> {
        if self.m92.active_overlay != ShellOverlayKind::ClipboardHistory {
            return None;
        }
        let s = self.chrome_scale_pct();
        let work = self.work_area();
        let w = dp(CLIPBOARD_POPUP_WIDTH_DP, s).min(work.w.saturating_sub(dp(16, s)).max(160));
        let pad = dp(12, s);
        let hdr_h = dp(24, s);
        let row_h = dp(34, s);
        let gap = dp(6, s);
        let count = self.m92.clipboard_history.len().min(MAX_CLIPBOARD_HISTORY);
        let body_h = if count == 0 {
            dp(48, s)
        } else {
            (count as u32) * row_h + (count as u32 - 1) * gap
        };
        let h = (pad * 2 + hdr_h + dp(8, s) + body_h).min(work.h.saturating_sub(dp(16, s)));
        let x = work.x + (work.w.saturating_sub(w) / 2) as i32;
        let y = work.y + dp(48, s).min(work.h.saturating_sub(h) / 2) as i32;
        Some(Rect::new(x, y, w, h))
    }

    /// Returns the clickable rectangle of clipboard history entry `idx` (`0..8`) when open.
    pub fn clipboard_entry_rect(&self, idx: usize) -> Option<Rect> {
        if idx >= self.m92.clipboard_history.len().min(MAX_CLIPBOARD_HISTORY) {
            return None;
        }
        let card = self.clipboard_popup_rect()?;
        let s = self.chrome_scale_pct();
        let pad = dp(12, s);
        let hdr_h = dp(24, s);
        let row_h = dp(34, s);
        let gap = dp(6, s);
        let ry = card.y + (pad + hdr_h + dp(8, s)) as i32 + (idx as i32) * (row_h + gap) as i32;
        if ry + row_h as i32 > card.bottom() {
            return None;
        }
        Some(Rect::new(
            card.x + pad as i32,
            ry,
            card.w.saturating_sub(pad * 2),
            row_h,
        ))
    }

    pub(super) fn render_clipboard_history(&mut self) {
        let Some(card) = self.clipboard_popup_rect() else {
            return;
        };
        let s = self.chrome_scale_pct();
        let pal = self.shell_palette();
        let clip = self.surface.bounds();
        let (px, py) = (self.pointer.x, self.pointer.y);

        draw_frosted_card(self, card, dp(16, s), ShadowElevation::Floating);
        let pad = dp(12, s);
        let hdr = Rect::new(
            card.x + pad as i32,
            card.y + pad as i32,
            card.w.saturating_sub(pad * 2),
            dp(24, s),
        );
        draw_centered_icon(
            self,
            Rect::new(hdr.x, hdr.y, dp(16, s), hdr.h),
            IconId::Clipboard,
            dp(15, s),
            pal.accent,
        );
        draw_vcentered(
            self,
            hdr,
            hdr.x + dp(22, s) as i32,
            FontWeight::Bold,
            dp(13, s),
            pal.text_primary,
            "Clipboard History",
        );
        let count = self.m92.clipboard_history.len().min(MAX_CLIPBOARD_HISTORY);
        let badge = format!("{count}/{MAX_CLIPBOARD_HISTORY}");
        let (bw, _) = self.typography.measure_text_weighted(
            FontFamily::Sans,
            FontWeight::Medium,
            dp(11, s),
            &badge,
        );
        draw_vcentered(
            self,
            hdr,
            hdr.right() - bw as i32,
            FontWeight::Medium,
            dp(11, s),
            pal.text_muted,
            &badge,
        );

        if count == 0 {
            let empty = Rect::new(
                hdr.x,
                hdr.bottom() + dp(8, s) as i32,
                hdr.w,
                card.bottom()
                    .saturating_sub(hdr.bottom() + dp(16, s) as i32)
                    .max(16) as u32,
            );
            draw_vcentered(
                self,
                empty,
                empty.x + dp(6, s) as i32,
                FontWeight::Regular,
                dp(12, s),
                pal.text_muted,
                "Clipboard is empty — copy text to save here",
            );
            return;
        }

        let entries: Vec<String> = self
            .m92
            .clipboard_history
            .iter()
            .take(MAX_CLIPBOARD_HISTORY)
            .cloned()
            .collect();
        let r = dp(8, s);
        for (idx, text) in entries.into_iter().enumerate() {
            let Some(rr) = self.clipboard_entry_rect(idx) else {
                break;
            };
            let hov = rr.contains_point(px, py);
            let bg = if hov {
                pal.capsule_hover
            } else {
                pal.capsule_bg
            };
            fill_rounded_rect_clipped(&mut self.surface, rr, r, bg, clip);
            let num_r = Rect::new(
                rr.x + dp(6, s) as i32,
                rr.y + (rr.h.saturating_sub(dp(18, s)) / 2) as i32,
                dp(18, s),
                dp(18, s),
            );
            fill_rounded_rect_clipped(
                &mut self.surface,
                num_r,
                dp(5, s),
                if idx == 0 {
                    pal.accent
                } else {
                    pal.capsule_hover
                },
                clip,
            );
            let num_s = format!("{}", idx + 1);
            let (nw, _) = self.typography.measure_text_weighted(
                FontFamily::Sans,
                FontWeight::Bold,
                dp(10, s),
                &num_s,
            );
            draw_vcentered(
                self,
                num_r,
                num_r.x + (num_r.w.saturating_sub(nw) / 2) as i32,
                FontWeight::Bold,
                dp(10, s),
                if idx == 0 {
                    Color::WHITE
                } else {
                    pal.text_secondary
                },
                &num_s,
            );
            let preview: String = text
                .chars()
                .map(|c| {
                    if matches!(c, '\r' | '\n' | '\t') {
                        ' '
                    } else {
                        c
                    }
                })
                .take(48)
                .collect();
            let tc = Rect::new(
                num_r.right() + dp(8, s) as i32,
                rr.y,
                rr.right()
                    .saturating_sub(num_r.right() + dp(14, s) as i32)
                    .max(0) as u32,
                rr.h,
            );
            draw_vcentered(
                self,
                tc,
                tc.x,
                if hov {
                    FontWeight::Medium
                } else {
                    FontWeight::Regular
                },
                dp(12, s),
                pal.text_primary,
                &preview,
            );
        }
    }

    pub(super) fn handle_clipboard_click(&mut self, px: i32, py: i32) -> bool {
        let Some(card) = self.clipboard_popup_rect() else {
            return false;
        };
        if !card.contains_point(px, py) {
            self.set_shell_overlay(ShellOverlayKind::None);
            return true;
        }
        let count = self.m92.clipboard_history.len().min(MAX_CLIPBOARD_HISTORY);
        for idx in 0..count {
            if self
                .clipboard_entry_rect(idx)
                .is_some_and(|r| r.contains_point(px, py))
            {
                let picked = self.m92.clipboard_history[idx].clone();
                self.set_clipboard(&picked);
                self.set_shell_overlay(ShellOverlayKind::None);
                return true;
            }
        }
        true
    }
}
