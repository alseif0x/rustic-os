// SPDX-License-Identifier: Apache-2.0
//! Zero-neon Desktop v6 declarative widgets (`SplitHeaderBar`, `PreferencesGroup`, `ActionRow`,
//! `SwitchRow`, `SliderRow`, `ComboRow`, `SegmentedControl`, `Toast`, `ModalDialog`, `ContextMenu`).
//!
//! Pure `#![no_std]` `#![forbid(unsafe_code)]`, compatible with both legacy `Value::List` and
//! compact `scene_bin` fast-path [`SceneBuilder`] instances.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::layout::{HStack, UiRect};
use super::scene::{
    BadgeTone, ButtonStyle, FAMILY_SANS, SHADOW_FLOATING, SceneBuilder, TEXT_ALIGN_CENTER,
    TEXT_ALIGN_LEFT, TEXT_ALIGN_RIGHT, WEIGHT_MEDIUM, WEIGHT_REGULAR, WEIGHT_SEMIBOLD,
    center_text_y,
};
use super::text_metrics::text_width;
use super::themes::{
    ACTION_ROW_H, BUTTON_H, CONTROLS_RESERVE_W, RADIUS_LG, RADIUS_MD, RADIUS_PILL, RADIUS_SM,
    RADIUS_XL, SPACE_LG, SPACE_MD, SPACE_SM, TYPE_BODY, TYPE_CAPTION, TYPE_HEADING, TYPE_SMALL,
    TYPE_TITLE2,
};
use super::tokens::{ThemePalette, icon};

fn draw_sans(
    sb: &mut SceneBuilder,
    box_xyw: (u64, u64, u64),
    style: (u16, u64, u8, u32),
    text: &str,
) {
    let mw = box_xyw.2.min(u64::from(u16::MAX)) as u16;
    if mw > 0 && !text.is_empty() {
        sb.text_v6(
            box_xyw.0,
            box_xyw.1,
            mw,
            style.0,
            style.1,
            FAMILY_SANS,
            style.2,
            true,
            style.3,
            text,
        );
    }
}

/// Icon button descriptor inside a [`SplitHeaderBar`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderButton<'a> {
    pub id: u64,
    pub name: &'a str,
    pub label: &'a str,
    pub icon_id: u16,
    pub active: bool,
}

/// Unified `46dp` CSD split headerbar supporting an optional sidebar header pane, leading/trailing
/// icon buttons, title/subtitle, and automatic safe margins for compositor Forge Capsules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SplitHeaderBar<'a> {
    pub rect: UiRect,
    pub sidebar_w: Option<u64>,
    pub sidebar_title: Option<&'a str>,
    pub title: &'a str,
    pub subtitle: Option<&'a str>,
    pub controls_on_left: bool,
    pub controls_reserve_w: u64,
    pub leading: &'a [HeaderButton<'a>],
    pub trailing: &'a [HeaderButton<'a>],
}

impl<'a> SplitHeaderBar<'a> {
    /// Creates a standard headerbar with safe Forge Capsule margin on the right.
    pub const fn new(rect: UiRect, title: &'a str) -> Self {
        Self {
            rect,
            sidebar_w: None,
            sidebar_title: None,
            title,
            subtitle: None,
            controls_on_left: false,
            controls_reserve_w: CONTROLS_RESERVE_W,
            leading: &[],
            trailing: &[],
        }
    }

    /// Renders the unified headerbar and returns `(Option<sidebar_safe_rect>, main_safe_rect)`.
    pub fn render(&self, sb: &mut SceneBuilder, pal: &ThemePalette) -> (Option<UiRect>, UiRect) {
        let (side_rect, main_rect) = match self.sidebar_w {
            Some(sw) if sw > 0 && sw < self.rect.w => {
                let (s, m) = self.rect.split_left(sw);
                (Some(s), m)
            }
            _ => (None, self.rect),
        };

        if let Some(sr) = side_rect {
            sb.fill_rect(sr.x, sr.y, sr.w, sr.h, pal.bg_sidebar);
            sb.fill_rect(
                sr.right().saturating_sub(1),
                sr.y,
                1,
                sr.h,
                pal.border_subtle,
            );
        }
        sb.fill_rect(
            main_rect.x,
            main_rect.y,
            main_rect.w,
            main_rect.h,
            pal.bg_window,
        );
        sb.fill_rect(
            self.rect.x,
            self.rect.bottom().saturating_sub(1),
            self.rect.w,
            1,
            pal.border_subtle,
        );

        let (side_safe, main_safe) = if self.controls_on_left {
            if let Some(sr) = side_rect {
                let (_, s_safe) = sr.split_left(self.controls_reserve_w);
                let spill = self.controls_reserve_w.saturating_sub(sr.w);
                let (_, m_safe) = main_rect.split_left(spill);
                (Some(s_safe), m_safe)
            } else {
                let (_, m_safe) = main_rect.split_left(self.controls_reserve_w);
                (None, m_safe)
            }
        } else {
            let (m_safe, _) = main_rect.split_right(self.controls_reserve_w);
            (side_rect, m_safe)
        };

        if let (Some(sr), Some(stitle)) = (side_safe, self.sidebar_title) {
            let ty = center_text_y(sr.y, sr.h, TYPE_HEADING);
            draw_sans(
                sb,
                (sr.x + SPACE_MD, ty, sr.w.saturating_sub(SPACE_MD * 2)),
                (
                    TYPE_HEADING,
                    WEIGHT_SEMIBOLD,
                    TEXT_ALIGN_LEFT,
                    pal.text_primary,
                ),
                stitle,
            );
        }

        let inner = main_safe.inset_xy(SPACE_MD, 0);
        let btn_sz = 30u64.min(inner.h.saturating_sub(8));
        let mut hs = HStack::new(inner, SPACE_SM);
        for btn in self.leading {
            let slot = hs.take(btn_sz);
            let by = slot.y + slot.h.saturating_sub(btn_sz) / 2;
            draw_header_icon_btn(sb, btn, UiRect::new(slot.x, by, btn_sz, btn_sz), pal);
        }
        for btn in self.trailing.iter().rev() {
            let slot = hs.take_right(btn_sz);
            let by = slot.y + slot.h.saturating_sub(btn_sz) / 2;
            draw_header_icon_btn(sb, btn, UiRect::new(slot.x, by, btn_sz, btn_sz), pal);
        }

        let tslot = hs.remaining();
        if tslot.w > 12 {
            let hstyle = (
                TYPE_HEADING,
                WEIGHT_SEMIBOLD,
                TEXT_ALIGN_LEFT,
                pal.text_primary,
            );
            if let Some(sub) = self.subtitle {
                let ty = tslot.y + tslot.h.saturating_sub(30) / 2;
                draw_sans(sb, (tslot.x, ty, tslot.w), hstyle, self.title);
                draw_sans(
                    sb,
                    (tslot.x, ty + 17, tslot.w),
                    (
                        TYPE_CAPTION,
                        WEIGHT_REGULAR,
                        TEXT_ALIGN_LEFT,
                        pal.text_secondary,
                    ),
                    sub,
                );
            } else {
                let ty = center_text_y(tslot.y, tslot.h, TYPE_HEADING);
                draw_sans(sb, (tslot.x, ty, tslot.w), hstyle, self.title);
            }
        }
        (side_safe, main_safe)
    }
}

fn draw_header_icon_btn(
    sb: &mut SceneBuilder,
    btn: &HeaderButton<'_>,
    r: UiRect,
    pal: &ThemePalette,
) {
    let (bg, fg) = if btn.active {
        (pal.accent_soft, pal.accent)
    } else {
        (pal.bg_elevated, pal.text_primary)
    };
    sb.rounded_rect(r.x, r.y, r.w, r.h, RADIUS_SM, bg);
    sb.rounded_border(r.x, r.y, r.w, r.h, RADIUS_SM, 1, pal.border_subtle);
    sb.icon(
        r.x + r.w.saturating_sub(16) / 2,
        r.y + r.h.saturating_sub(16) / 2,
        16,
        btn.icon_id,
        fg,
    );
    sb.push_node(
        btn.id,
        "button",
        btn.name,
        btn.label,
        "",
        false,
        r.as_tuple(),
        &["click"],
    );
}

/// Libadwaita-inspired grouped settings card (`12dp` radius `bg_surface`, `1px` `border_subtle`
/// hairline rim, internal `1px` dividers between rows — zero neon borders).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreferencesGroup<'a> {
    pub title: Option<&'a str>,
    pub description: Option<&'a str>,
    pub row_count: usize,
    pub row_h: u64,
}

impl<'a> PreferencesGroup<'a> {
    pub const fn new(title: Option<&'a str>, row_count: usize) -> Self {
        Self {
            title,
            description: None,
            row_count,
            row_h: ACTION_ROW_H,
        }
    }

    pub const fn header_height(&self) -> u64 {
        match (self.title, self.description) {
            (None, None) => 0,
            (Some(_), None) => 24,
            (None, Some(_)) => 22,
            (Some(_), Some(_)) => 42,
        }
    }

    pub const fn total_height(&self) -> u64 {
        self.header_height()
            .saturating_add((self.row_count as u64).saturating_mul(self.row_h))
    }

    /// Renders the group header, rounded card container, and internal dividers, returning
    /// the [`UiRect`] for each row slot (`0..self.row_count`).
    pub fn render(&self, sb: &mut SceneBuilder, bounds: UiRect, pal: &ThemePalette) -> Vec<UiRect> {
        let mut cur_y = bounds.y;
        let max_w = bounds.w.saturating_sub(4);
        if let Some(title) = self.title {
            draw_sans(
                sb,
                (bounds.x + 4, cur_y, max_w),
                (
                    TYPE_HEADING,
                    WEIGHT_SEMIBOLD,
                    TEXT_ALIGN_LEFT,
                    pal.text_primary,
                ),
                title,
            );
            cur_y = cur_y.saturating_add(20);
        }
        if let Some(desc) = self.description {
            draw_sans(
                sb,
                (bounds.x + 4, cur_y, max_w),
                (
                    TYPE_SMALL,
                    WEIGHT_REGULAR,
                    TEXT_ALIGN_LEFT,
                    pal.text_secondary,
                ),
                desc,
            );
        }
        cur_y = bounds.y.saturating_add(self.header_height());

        let card_h = (self.row_count as u64).saturating_mul(self.row_h);
        if card_h > 0 && bounds.w > 0 {
            sb.rounded_rect(bounds.x, cur_y, bounds.w, card_h, RADIUS_LG, pal.bg_surface);
            sb.rounded_border(
                bounds.x,
                cur_y,
                bounds.w,
                card_h,
                RADIUS_LG,
                1,
                pal.border_subtle,
            );
        }

        let mut rows = Vec::with_capacity(self.row_count);
        for i in 0..self.row_count {
            let ry = cur_y.saturating_add((i as u64).saturating_mul(self.row_h));
            if i > 0 && bounds.w > SPACE_LG * 2 {
                sb.fill_rect(
                    bounds.x + SPACE_LG,
                    ry,
                    bounds.w.saturating_sub(SPACE_LG * 2),
                    1,
                    pal.border_subtle,
                );
            }
            rows.push(UiRect::new(bounds.x, ry, bounds.w, self.row_h));
        }
        rows
    }
}

/// Interactive `48dp` preferences action row with optional leading icon, title, subtitle,
/// trailing value badge, and chevron.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActionRow<'a> {
    pub id: u64,
    pub name: &'a str,
    pub icon_id: Option<u16>,
    pub title: &'a str,
    pub subtitle: Option<&'a str>,
    pub value: Option<&'a str>,
    pub show_chevron: bool,
    pub active: bool,
    pub disabled: bool,
}

impl<'a> ActionRow<'a> {
    pub fn render(&self, sb: &mut SceneBuilder, rect: UiRect, pal: &ThemePalette) {
        if self.active && !self.disabled {
            let hi = rect.inset_xy(4, 3);
            sb.rounded_rect(hi.x, hi.y, hi.w, hi.h, RADIUS_MD, pal.bg_hover);
        }
        let mut right_used = SPACE_LG;
        if self.show_chevron {
            sb.icon(
                rect.right().saturating_sub(right_used + 14),
                rect.y + rect.h.saturating_sub(14) / 2,
                14,
                icon::CHEVRON_RIGHT,
                pal.text_muted,
            );
            right_used = right_used.saturating_add(14 + SPACE_SM);
        }
        if let Some(val) = self.value {
            let pill_w = text_width(val, TYPE_SMALL, WEIGHT_MEDIUM).saturating_add(16);
            let pill_h = 24u64.min(rect.h.saturating_sub(8));
            let px = rect.right().saturating_sub(right_used + pill_w);
            let py = rect.y + rect.h.saturating_sub(pill_h) / 2;
            sb.rounded_rect(px, py, pill_w, pill_h, RADIUS_SM, pal.bg_elevated);
            let fg = if self.disabled {
                pal.text_muted
            } else {
                pal.text_secondary
            };
            sb.text_px(
                px + 8,
                center_text_y(py, pill_h, TYPE_SMALL),
                TYPE_SMALL,
                WEIGHT_MEDIUM,
                FAMILY_SANS,
                fg,
                val,
            );
            right_used = right_used.saturating_add(pill_w + SPACE_SM);
        }
        draw_row_leading_and_labels(
            sb,
            rect,
            self.icon_id,
            self.title,
            self.subtitle,
            right_used,
            self.disabled,
            pal,
        );
        let acts: &[&str] = if self.disabled {
            &["disabled"]
        } else {
            &["click"]
        };
        sb.push_node(
            self.id,
            "button",
            self.name,
            self.title,
            self.value.unwrap_or(""),
            false,
            rect.as_tuple(),
            acts,
        );
    }
}

/// Draws a standalone libadwaita-style `44×24dp` pill switch using `rounded_rect` + `circle` knob.
pub fn draw_switch(
    sb: &mut SceneBuilder,
    x: u64,
    y: u64,
    checked: bool,
    disabled: bool,
    pal: &ThemePalette,
) {
    const SW_W: u64 = 44;
    const SW_H: u64 = 24;
    let track = if disabled {
        pal.bg_row_alt
    } else if checked {
        pal.accent
    } else {
        pal.bg_elevated
    };
    sb.rounded_rect(x, y, SW_W, SW_H, 12, track);
    if !checked || disabled {
        sb.rounded_border(x, y, SW_W, SW_H, 12, 1, pal.border_subtle);
    }
    let knob_cx = if checked { x + SW_W - 12 } else { x + 12 };
    let knob_color = if disabled {
        pal.text_muted
    } else {
        0xFFFF_FFFF
    };
    sb.circle(knob_cx, y + SW_H / 2, 9, knob_color);
    if !pal.dark && !disabled && !checked {
        sb.circle_stroke(knob_cx, y + SW_H / 2, 9, 1, 0x4800_0000);
    }
}

/// `48dp` preferences row with a real `44×24dp` pill toggle switch (`rounded_rect` + `circle`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwitchRow<'a> {
    pub id: u64,
    pub name: &'a str,
    pub icon_id: Option<u16>,
    pub title: &'a str,
    pub subtitle: Option<&'a str>,
    pub checked: bool,
    pub disabled: bool,
}

impl<'a> SwitchRow<'a> {
    pub fn render(&self, sb: &mut SceneBuilder, rect: UiRect, pal: &ThemePalette) {
        let sx = rect.right().saturating_sub(SPACE_LG + 44);
        let sy = rect.y + rect.h.saturating_sub(24) / 2;
        draw_switch(sb, sx, sy, self.checked, self.disabled, pal);
        draw_row_leading_and_labels(
            sb,
            rect,
            self.icon_id,
            self.title,
            self.subtitle,
            SPACE_LG + 44 + SPACE_MD,
            self.disabled,
            pal,
        );
        let acts: &[&str] = if self.disabled {
            &["disabled"]
        } else {
            &["click"]
        };
        let val = if self.checked { "on" } else { "off" };
        sb.push_node(
            self.id,
            "button",
            self.name,
            self.title,
            val,
            false,
            rect.as_tuple(),
            acts,
        );
    }
}

/// `48dp` slider row with leading icon, label, value text, `4dp` rounded track, accent active
/// fill, crisp white `16dp` circle thumb, and clickable/draggable track semantic node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SliderRow<'a> {
    pub id: u64,
    pub name: &'a str,
    pub icon_id: Option<u16>,
    pub label: &'a str,
    pub value_text: Option<&'a str>,
    pub value: u64,
    pub min: u64,
    pub max: u64,
    pub disabled: bool,
}

impl<'a> SliderRow<'a> {
    /// Maps a click/drag X coordinate along `track` to a value in `[min, max]`.
    pub fn value_from_click_x(track: UiRect, click_x: u64, min: u64, max: u64) -> u64 {
        if max <= min || track.w == 0 {
            return min;
        }
        let rel = click_x.saturating_sub(track.x).min(track.w);
        let span = max - min;
        min.saturating_add((span.saturating_mul(rel) + track.w / 2) / track.w)
    }

    /// Renders the slider row and returns the interactive track [`UiRect`].
    pub fn render(&self, sb: &mut SceneBuilder, rect: UiRect, pal: &ThemePalette) -> UiRect {
        let mut left_x = rect.x.saturating_add(SPACE_LG);
        if let Some(ic) = self.icon_id {
            let col = if self.disabled {
                pal.text_muted
            } else {
                pal.text_secondary
            };
            sb.icon(left_x, rect.y + rect.h.saturating_sub(18) / 2, 18, ic, col);
            left_x = left_x.saturating_add(18 + SPACE_MD);
        }

        let label_w = (rect.w / 3).clamp(72, 160);
        let lcol = if self.disabled {
            pal.text_muted
        } else {
            pal.text_primary
        };
        draw_sans(
            sb,
            (left_x, center_text_y(rect.y, rect.h, TYPE_BODY), label_w),
            (TYPE_BODY, WEIGHT_MEDIUM, TEXT_ALIGN_LEFT, lcol),
            self.label,
        );

        let val_buf = self
            .value_text
            .map(String::from)
            .unwrap_or_else(|| format!("{}", self.value));
        let val_w = 44u64;
        let val_x = rect.right().saturating_sub(SPACE_LG + val_w);
        draw_sans(
            sb,
            (val_x, center_text_y(rect.y, rect.h, TYPE_SMALL), val_w),
            (
                TYPE_SMALL,
                WEIGHT_REGULAR,
                TEXT_ALIGN_RIGHT,
                pal.text_secondary,
            ),
            &val_buf,
        );

        let track_x = left_x.saturating_add(label_w).saturating_add(SPACE_MD);
        let track_w = val_x.saturating_sub(SPACE_MD).saturating_sub(track_x);
        let track = UiRect::new(track_x, rect.center_y().saturating_sub(2), track_w, 4);
        if track_w > 0 {
            sb.rounded_rect(track.x, track.y, track.w, 4, 2, pal.bg_elevated);
            let span = self.max.saturating_sub(self.min);
            let clamped = self.value.clamp(self.min, self.max.max(self.min));
            let fill_w = track
                .w
                .saturating_mul(clamped - self.min)
                .checked_div(span)
                .unwrap_or(0);
            if fill_w > 0 {
                let col = if self.disabled {
                    pal.text_muted
                } else {
                    pal.accent
                };
                sb.rounded_rect(track.x, track.y, fill_w.max(4).min(track.w), 4, 2, col);
            }
            let thumb_cx = track.x.saturating_add(fill_w).clamp(
                track.x.saturating_add(8).min(track.right()),
                track.right().saturating_sub(8).max(track.x),
            );
            let thumb_col = if self.disabled {
                pal.bg_row_alt
            } else {
                0xFFFF_FFFF
            };
            if !pal.dark && !self.disabled {
                sb.circle(thumb_cx, rect.center_y().saturating_add(1), 8, 0x2800_0000);
            }
            sb.circle(thumb_cx, rect.center_y(), 8, thumb_col);
            let thumb_stroke = if !pal.dark && !self.disabled {
                0x6000_0000
            } else {
                pal.border_strong
            };
            sb.circle_stroke(thumb_cx, rect.center_y(), 8, 1, thumb_stroke);
        }

        let hit = UiRect::new(track.x, rect.y + 8, track.w, rect.h.saturating_sub(16));
        let acts: &[&str] = if self.disabled {
            &["disabled"]
        } else {
            &["click", "drag", "set_value"]
        };
        sb.push_node(
            self.id,
            "slider",
            self.name,
            self.label,
            &val_buf,
            false,
            hit.as_tuple(),
            acts,
        );
        track
    }
}

/// `48dp` combo/dropdown row displaying a label and a trailing selection pill with chevron.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComboRow<'a> {
    pub id: u64,
    pub name: &'a str,
    pub icon_id: Option<u16>,
    pub label: &'a str,
    pub subtitle: Option<&'a str>,
    pub current_value: &'a str,
    pub disabled: bool,
}

impl<'a> ComboRow<'a> {
    pub fn render(&self, sb: &mut SceneBuilder, rect: UiRect, pal: &ThemePalette) {
        let pill_w = text_width(self.current_value, TYPE_SMALL, WEIGHT_MEDIUM)
            .saturating_add(34)
            .clamp(68, rect.w / 2);
        let pill_h = 28u64.min(rect.h.saturating_sub(10));
        let px = rect.right().saturating_sub(SPACE_LG + pill_w);
        let py = rect.y + rect.h.saturating_sub(pill_h) / 2;
        sb.rounded_rect(px, py, pill_w, pill_h, RADIUS_SM, pal.bg_elevated);
        sb.rounded_border(px, py, pill_w, pill_h, RADIUS_SM, 1, pal.border_subtle);
        let fg = if self.disabled {
            pal.text_muted
        } else {
            pal.text_primary
        };
        draw_sans(
            sb,
            (
                px + 10,
                center_text_y(py, pill_h, TYPE_SMALL),
                pill_w.saturating_sub(28),
            ),
            (TYPE_SMALL, WEIGHT_MEDIUM, TEXT_ALIGN_LEFT, fg),
            self.current_value,
        );
        sb.icon(
            px + pill_w.saturating_sub(20),
            py + pill_h.saturating_sub(12) / 2,
            12,
            icon::CHEVRON_DOWN,
            pal.text_secondary,
        );
        draw_row_leading_and_labels(
            sb,
            rect,
            self.icon_id,
            self.label,
            self.subtitle,
            SPACE_LG + pill_w + SPACE_MD,
            self.disabled,
            pal,
        );
        let acts: &[&str] = if self.disabled {
            &["disabled"]
        } else {
            &["click"]
        };
        sb.push_node(
            self.id,
            "button",
            self.name,
            self.label,
            self.current_value,
            false,
            rect.as_tuple(),
            acts,
        );
    }
}

/// Option descriptor inside a [`SegmentedControl`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentOption<'a> {
    pub id: u64,
    pub name: &'a str,
    pub label: &'a str,
    pub icon_id: Option<u16>,
}

/// Pill/rounded tray with an elevated active segment (zero neon borders).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentedControl<'a> {
    pub options: &'a [SegmentOption<'a>],
    pub active_idx: usize,
}

impl<'a> SegmentedControl<'a> {
    pub fn render(&self, sb: &mut SceneBuilder, rect: UiRect, pal: &ThemePalette) {
        if self.options.is_empty() || rect.is_empty() {
            return;
        }
        sb.rounded_rect(rect.x, rect.y, rect.w, rect.h, RADIUS_MD, pal.bg_input);
        sb.rounded_border(
            rect.x,
            rect.y,
            rect.w,
            rect.h,
            RADIUS_MD,
            1,
            pal.border_subtle,
        );
        let slots = HStack::new(rect.inset_uniform(3), 2).split_equal(self.options.len());
        let active_bg = if pal.dark {
            pal.bg_elevated
        } else {
            pal.bg_surface
        };

        for (idx, (opt, slot)) in self.options.iter().zip(slots.iter()).enumerate() {
            let active = idx == self.active_idx;
            if active {
                sb.rounded_rect(slot.x, slot.y, slot.w, slot.h, RADIUS_SM, active_bg);
                sb.rounded_border(
                    slot.x,
                    slot.y,
                    slot.w,
                    slot.h,
                    RADIUS_SM,
                    1,
                    pal.border_subtle,
                );
            }
            let (fg, weight) = if active {
                (pal.text_primary, WEIGHT_SEMIBOLD)
            } else {
                (pal.text_secondary, WEIGHT_REGULAR)
            };
            let ty = center_text_y(slot.y, slot.h, TYPE_SMALL);
            if let Some(ic) = opt.icon_id {
                let total = 20 + text_width(opt.label, TYPE_SMALL, weight);
                let start_x = slot.x + slot.w.saturating_sub(total) / 2;
                sb.icon(start_x, slot.y + slot.h.saturating_sub(14) / 2, 14, ic, fg);
                let tx = start_x + 20;
                draw_sans(
                    sb,
                    (tx, ty, slot.right().saturating_sub(tx)),
                    (TYPE_SMALL, weight, TEXT_ALIGN_LEFT, fg),
                    opt.label,
                );
            } else {
                draw_sans(
                    sb,
                    (slot.x + 4, ty, slot.w.saturating_sub(8)),
                    (TYPE_SMALL, weight, TEXT_ALIGN_CENTER, fg),
                    opt.label,
                );
            }
            let val = if active { "selected" } else { "" };
            sb.push_node(
                opt.id,
                "button",
                opt.name,
                opt.label,
                val,
                false,
                slot.as_tuple(),
                &["click"],
            );
        }
    }
}

/// Floating bottom-center status pill with tone-colored icon and crisp message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Toast<'a> {
    pub icon_id: Option<u16>,
    pub message: &'a str,
    pub tone: BadgeTone,
}

impl<'a> Toast<'a> {
    /// Renders the floating toast centered near the bottom of `container` and returns its rect.
    pub fn render(&self, sb: &mut SceneBuilder, container: UiRect, pal: &ThemePalette) -> UiRect {
        let icon_extra = if self.icon_id.is_some() { 24u64 } else { 0 };
        let max_pill_w = container.w.saturating_sub(32).max(80);
        let pill_w = text_width(self.message, TYPE_SMALL, WEIGHT_MEDIUM)
            .saturating_add(icon_extra + 32)
            .min(max_pill_w);
        let rect = UiRect::new(
            container.x + container.w.saturating_sub(pill_w) / 2,
            container.bottom().saturating_sub(56),
            pill_w,
            36,
        );
        sb.shadow(rect.x, rect.y, rect.w, rect.h, RADIUS_PILL, SHADOW_FLOATING);
        sb.rounded_rect(rect.x, rect.y, rect.w, rect.h, RADIUS_PILL, pal.bg_elevated);
        sb.rounded_border(
            rect.x,
            rect.y,
            rect.w,
            rect.h,
            RADIUS_PILL,
            1,
            pal.border_strong,
        );

        let mut tx = rect.x + 16;
        if let Some(ic) = self.icon_id {
            let col = match self.tone {
                BadgeTone::Accent => pal.accent,
                BadgeTone::Success => pal.success,
                BadgeTone::Warning => pal.warning,
                BadgeTone::Danger => pal.danger,
                BadgeTone::Info => pal.info,
                BadgeTone::Neutral => pal.text_secondary,
            };
            sb.icon(tx, rect.y + 10, 16, ic, col);
            tx = tx.saturating_add(24);
        }
        draw_sans(
            sb,
            (
                tx,
                center_text_y(rect.y, rect.h, TYPE_SMALL),
                rect.right().saturating_sub(tx + 14),
            ),
            (TYPE_SMALL, WEIGHT_MEDIUM, TEXT_ALIGN_LEFT, pal.text_primary),
            self.message,
        );
        rect
    }
}

/// Centered modal confirmation dialog with dimmed backdrop, `360–420dp` elevated card,
/// floating shadow, title, body text, and Cancel/Confirm buttons.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModalDialog<'a> {
    pub title: &'a str,
    pub body: &'a str,
    pub cancel_id: u64,
    pub cancel_label: &'a str,
    pub confirm_id: u64,
    pub confirm_label: &'a str,
    pub destructive: bool,
    pub width: u64,
}

impl<'a> ModalDialog<'a> {
    pub const fn new(title: &'a str, body: &'a str, cancel_id: u64, confirm_id: u64) -> Self {
        Self {
            title,
            body,
            cancel_id,
            cancel_label: "Cancel",
            confirm_id,
            confirm_label: "Confirm",
            destructive: false,
            width: 390,
        }
    }

    /// Renders the backdrop scrim + centered modal card and returns the card [`UiRect`].
    pub fn render(&self, sb: &mut SceneBuilder, viewport: UiRect, pal: &ThemePalette) -> UiRect {
        sb.fill_rect(viewport.x, viewport.y, viewport.w, viewport.h, 0x7800_0000);
        let card_w = self
            .width
            .clamp(360, 420)
            .min(viewport.w.saturating_sub(32).max(240));
        let lines: Vec<&str> = self.body.lines().take(5).collect();
        let body_h = (lines.len() as u64).saturating_mul(18).max(20);
        let card_h = (82 + body_h + BUTTON_H + 20).min(viewport.h.saturating_sub(32));
        let card = UiRect::new(
            viewport.x + viewport.w.saturating_sub(card_w) / 2,
            viewport.y + viewport.h.saturating_sub(card_h) / 2,
            card_w,
            card_h,
        );

        sb.shadow(card.x, card.y, card.w, card.h, RADIUS_XL, SHADOW_FLOATING);
        sb.rounded_rect(card.x, card.y, card.w, card.h, RADIUS_XL, pal.bg_elevated);
        sb.rounded_border(
            card.x,
            card.y,
            card.w,
            card.h,
            RADIUS_XL,
            1,
            pal.border_strong,
        );

        let pad = 22u64;
        let inner_w = card.w.saturating_sub(pad * 2);
        draw_sans(
            sb,
            (card.x + pad, card.y + 20, inner_w),
            (
                TYPE_TITLE2,
                WEIGHT_SEMIBOLD,
                TEXT_ALIGN_LEFT,
                pal.text_primary,
            ),
            self.title,
        );
        for (idx, line) in lines.iter().enumerate() {
            draw_sans(
                sb,
                (card.x + pad, card.y + 52 + (idx as u64) * 18, inner_w),
                (
                    TYPE_BODY,
                    WEIGHT_REGULAR,
                    TEXT_ALIGN_LEFT,
                    pal.text_secondary,
                ),
                line,
            );
        }

        let btn_y = card.bottom().saturating_sub(BUTTON_H + 18);
        let btn_w = 104u64.min(card.w.saturating_sub(pad * 2 + SPACE_SM) / 2);
        let confirm_x = card.right().saturating_sub(pad + btn_w);
        let cancel_x = confirm_x.saturating_sub(btn_w + SPACE_SM);
        sb.button(
            self.cancel_id,
            "dialog_cancel",
            self.cancel_label,
            ButtonStyle::Secondary,
            cancel_x,
            btn_y,
            btn_w,
            BUTTON_H,
            pal,
        );
        let cstyle = if self.destructive {
            ButtonStyle::Danger
        } else {
            ButtonStyle::Primary
        };
        sb.button(
            self.confirm_id,
            "dialog_confirm",
            self.confirm_label,
            cstyle,
            confirm_x,
            btn_y,
            btn_w,
            BUTTON_H,
            pal,
        );
        card
    }
}

/// Entry inside a floating [`ContextMenu`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContextMenuItem<'a> {
    Action {
        id: u64,
        name: &'a str,
        icon_id: Option<u16>,
        label: &'a str,
        shortcut: Option<&'a str>,
        destructive: bool,
        disabled: bool,
    },
    Separator,
}

/// Floating elevated context menu (`bg_elevated`, `SHADOW_FLOATING`, `28dp` icon+label+shortcut
/// rows, hairline separators, and destructive danger row styling).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContextMenu<'a> {
    pub items: &'a [ContextMenuItem<'a>],
    pub min_width: u64,
}

impl<'a> ContextMenu<'a> {
    pub const ROW_H: u64 = 28;
    pub const SEP_H: u64 = 9;
    pub const PAD_Y: u64 = 6;

    pub const fn new(items: &'a [ContextMenuItem<'a>]) -> Self {
        Self {
            items,
            min_width: 184,
        }
    }

    /// Computes `(width, height)` required to display all menu entries cleanly.
    pub fn measure(&self) -> (u64, u64) {
        let mut w = self.min_width;
        let mut h = Self::PAD_Y * 2;
        for item in self.items {
            match item {
                ContextMenuItem::Action {
                    label, shortcut, ..
                } => {
                    h = h.saturating_add(Self::ROW_H);
                    let lw = text_width(label, TYPE_SMALL, WEIGHT_REGULAR);
                    let sw =
                        shortcut.map_or(0, |s| text_width(s, TYPE_CAPTION, WEIGHT_REGULAR) + 18);
                    w = w.max(50 + lw + sw);
                }
                ContextMenuItem::Separator => h = h.saturating_add(Self::SEP_H),
            }
        }
        (w, h)
    }

    /// Renders the floating context menu anchored at `(anchor_x, anchor_y)`, clamped within
    /// `viewport`, and returns the resulting menu [`UiRect`].
    pub fn render(
        &self,
        sb: &mut SceneBuilder,
        anchor_x: u64,
        anchor_y: u64,
        viewport: UiRect,
        pal: &ThemePalette,
    ) -> UiRect {
        let (raw_w, raw_h) = self.measure();
        let w = raw_w.min(viewport.w.saturating_sub(8));
        let h = raw_h.min(viewport.h.saturating_sub(8));
        let max_x = viewport.right().saturating_sub(w + 4).max(viewport.x + 4);
        let max_y = viewport.bottom().saturating_sub(h + 4).max(viewport.y + 4);
        let rect = UiRect::new(
            anchor_x.clamp(viewport.x + 4, max_x),
            anchor_y.clamp(viewport.y + 4, max_y),
            w,
            h,
        );

        sb.shadow(rect.x, rect.y, rect.w, rect.h, RADIUS_MD, SHADOW_FLOATING);
        sb.rounded_rect(rect.x, rect.y, rect.w, rect.h, RADIUS_MD, pal.bg_elevated);
        sb.rounded_border(
            rect.x,
            rect.y,
            rect.w,
            rect.h,
            RADIUS_MD,
            1,
            pal.border_strong,
        );

        let mut cy = rect.y + Self::PAD_Y;
        for item in self.items {
            match *item {
                ContextMenuItem::Separator => {
                    if cy + Self::SEP_H > rect.bottom() {
                        break;
                    }
                    sb.fill_rect(
                        rect.x + SPACE_SM,
                        cy + Self::SEP_H / 2,
                        rect.w.saturating_sub(SPACE_SM * 2),
                        1,
                        pal.border_subtle,
                    );
                    cy = cy.saturating_add(Self::SEP_H);
                }
                ContextMenuItem::Action {
                    id,
                    name,
                    icon_id,
                    label,
                    shortcut,
                    destructive,
                    disabled,
                } => {
                    if cy + Self::ROW_H > rect.bottom() {
                        break;
                    }
                    let fg = if disabled {
                        pal.text_muted
                    } else if destructive {
                        pal.danger
                    } else {
                        pal.text_primary
                    };
                    if let Some(ic) = icon_id {
                        sb.icon(rect.x + 10, cy + (Self::ROW_H - 14) / 2, 14, ic, fg);
                    }
                    let sc_w = shortcut.map_or(0, |sc| {
                        let sw = text_width(sc, TYPE_CAPTION, WEIGHT_REGULAR);
                        sb.text_px(
                            rect.right().saturating_sub(sw + 12),
                            center_text_y(cy, Self::ROW_H, TYPE_CAPTION),
                            TYPE_CAPTION,
                            WEIGHT_REGULAR,
                            FAMILY_SANS,
                            pal.text_muted,
                            sc,
                        );
                        sw + 16
                    });
                    let wt = if destructive {
                        WEIGHT_MEDIUM
                    } else {
                        WEIGHT_REGULAR
                    };
                    draw_sans(
                        sb,
                        (
                            rect.x + 32,
                            center_text_y(cy, Self::ROW_H, TYPE_SMALL),
                            rect.right().saturating_sub(rect.x + 32 + sc_w + 10),
                        ),
                        (TYPE_SMALL, wt, TEXT_ALIGN_LEFT, fg),
                        label,
                    );
                    let acts: &[&str] = if disabled { &["disabled"] } else { &["click"] };
                    sb.push_node(
                        id,
                        "button",
                        name,
                        label,
                        "",
                        false,
                        (rect.x + 4, cy, rect.w.saturating_sub(8), Self::ROW_H),
                        acts,
                    );
                    cy = cy.saturating_add(Self::ROW_H);
                }
            }
        }
        rect
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_row_leading_and_labels(
    sb: &mut SceneBuilder,
    rect: UiRect,
    icon_id: Option<u16>,
    title: &str,
    subtitle: Option<&str>,
    right_reserve: u64,
    disabled: bool,
    pal: &ThemePalette,
) {
    let mut left_x = rect.x.saturating_add(SPACE_LG);
    if let Some(ic) = icon_id {
        let col = if disabled {
            pal.text_muted
        } else {
            pal.text_secondary
        };
        sb.icon(left_x, rect.y + rect.h.saturating_sub(18) / 2, 18, ic, col);
        left_x = left_x.saturating_add(18 + SPACE_MD);
    }
    let avail_w = rect
        .right()
        .saturating_sub(left_x.saturating_add(right_reserve));
    if avail_w < 8 {
        return;
    }
    let tcol = if disabled {
        pal.text_muted
    } else {
        pal.text_primary
    };
    let tstyle = (TYPE_BODY, WEIGHT_MEDIUM, TEXT_ALIGN_LEFT, tcol);
    if let Some(sub) = subtitle {
        let ty = rect.y + rect.h.saturating_sub(30) / 2;
        draw_sans(sb, (left_x, ty, avail_w), tstyle, title);
        draw_sans(
            sb,
            (left_x, ty + 17, avail_w),
            (
                TYPE_CAPTION,
                WEIGHT_REGULAR,
                TEXT_ALIGN_LEFT,
                pal.text_secondary,
            ),
            sub,
        );
    } else {
        draw_sans(
            sb,
            (left_x, center_text_y(rect.y, rect.h, TYPE_BODY), avail_w),
            tstyle,
            title,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rbus::Value;

    #[test]
    fn header_preferences_switch_slider_combo_and_segmented_emit_calm_v6_primitives() {
        let pal = ThemePalette::dark();
        let mut sb = SceneBuilder::new();
        let lead = [HeaderButton {
            id: 1,
            name: "back",
            label: "Back",
            icon_id: icon::BACK,
            active: false,
        }];
        let trail = [HeaderButton {
            id: 2,
            name: "refresh",
            label: "Refresh",
            icon_id: icon::REFRESH,
            active: true,
        }];
        let hdr = SplitHeaderBar {
            rect: UiRect::new(0, 0, 800, 46),
            sidebar_w: Some(216),
            sidebar_title: Some("Settings"),
            title: "Wi-Fi & Network",
            subtitle: Some("Connected to Studio-5G"),
            controls_on_left: false,
            controls_reserve_w: CONTROLS_RESERVE_W,
            leading: &lead,
            trailing: &trail,
        };
        let (side_safe, main_safe) = hdr.render(&mut sb, &pal);
        assert_eq!(side_safe, Some(UiRect::new(0, 0, 216, 46)));
        assert_eq!(main_safe.right(), 800 - CONTROLS_RESERVE_W);

        let group = PreferencesGroup {
            title: Some("Connectivity"),
            description: Some("Manage radios and audio"),
            row_count: 4,
            row_h: ACTION_ROW_H,
        };
        let rows = group.render(
            &mut sb,
            UiRect::new(240, 62, 520, group.total_height()),
            &pal,
        );
        assert_eq!(rows.len(), 4);

        ActionRow {
            id: 10,
            name: "row_wifi",
            icon_id: Some(icon::WIFI_4),
            title: "Wi-Fi",
            subtitle: Some("Studio-5G"),
            value: Some("Connected"),
            show_chevron: true,
            active: false,
            disabled: false,
        }
        .render(&mut sb, rows[0], &pal);

        SwitchRow {
            id: 11,
            name: "row_bt",
            icon_id: Some(icon::BLUETOOTH),
            title: "Bluetooth",
            subtitle: Some("Discoverable"),
            checked: true,
            disabled: false,
        }
        .render(&mut sb, rows[1], &pal);

        let track = SliderRow {
            id: 12,
            name: "row_vol",
            icon_id: Some(icon::VOLUME_HIGH),
            label: "Output Volume",
            value_text: Some("75%"),
            value: 75,
            min: 0,
            max: 100,
            disabled: false,
        }
        .render(&mut sb, rows[2], &pal);
        assert_eq!(SliderRow::value_from_click_x(track, track.x, 0, 100), 0);
        assert_eq!(
            SliderRow::value_from_click_x(track, track.right(), 0, 100),
            100
        );

        ComboRow {
            id: 13,
            name: "row_tz",
            icon_id: Some(icon::CALENDAR),
            label: "Timezone",
            subtitle: None,
            current_value: "UTC",
            disabled: false,
        }
        .render(&mut sb, rows[3], &pal);

        let seg_opts = [
            SegmentOption {
                id: 20,
                name: "prof_saver",
                label: "Power Saver",
                icon_id: None,
            },
            SegmentOption {
                id: 21,
                name: "prof_bal",
                label: "Balanced",
                icon_id: Some(icon::BOLT),
            },
            SegmentOption {
                id: 22,
                name: "prof_perf",
                label: "Performance",
                icon_id: None,
            },
        ];
        SegmentedControl {
            options: &seg_opts,
            active_idx: 1,
        }
        .render(&mut sb, UiRect::new(240, 320, 360, 34), &pal);

        let (nodes, cmds) = sb.finish("Widgets", 800, 600);
        assert_eq!(nodes.len(), 10);
        let circles = cmds
            .iter()
            .filter(|c| c.get("kind").and_then(Value::as_str) == Some("circle"))
            .count();
        assert_eq!(circles, 2);
        for c in &cmds {
            if let Some(txt) = c.get("text").and_then(Value::as_str) {
                assert!(!txt.contains("[x]"));
            }
        }
    }

    #[test]
    fn toast_modal_dialog_and_context_menu_render_floating_overlays_clamped_in_viewport() {
        let pal = ThemePalette::light();
        let vp = UiRect::new(0, 0, 800, 600);
        let mut sb = SceneBuilder::new_binary();

        let toast_r = Toast {
            icon_id: Some(icon::CHECK_CIRCLE),
            message: "Saved settings",
            tone: BadgeTone::Success,
        }
        .render(&mut sb, vp, &pal);
        assert!(toast_r.bottom() < vp.bottom());

        let modal_r = ModalDialog {
            destructive: true,
            confirm_label: "Delete",
            ..ModalDialog::new("Delete snapshot?", "This action cannot be undone.", 30, 31)
        }
        .render(&mut sb, vp, &pal);
        assert!((360..=420).contains(&modal_r.w));

        let items = [
            ContextMenuItem::Action {
                id: 40,
                name: "ctx_open",
                icon_id: Some(icon::FOLDER),
                label: "Open",
                shortcut: Some("Enter"),
                destructive: false,
                disabled: false,
            },
            ContextMenuItem::Separator,
            ContextMenuItem::Action {
                id: 41,
                name: "ctx_del",
                icon_id: Some(icon::TRASH),
                label: "Delete",
                shortcut: Some("Del"),
                destructive: true,
                disabled: false,
            },
        ];
        let menu_r = ContextMenu::new(&items).render(&mut sb, 790, 590, vp, &pal);
        assert!(menu_r.right() <= vp.right() && menu_r.bottom() <= vp.bottom());

        let (nodes, bin) = sb.finish_binary("Overlays", 800, 600);
        assert_eq!(nodes.len(), 5);
        assert!(u32::from_le_bytes(bin[0..4].try_into().unwrap()) > 10);
    }
}
