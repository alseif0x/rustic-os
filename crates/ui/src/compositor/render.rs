// SPDX-License-Identifier: Apache-2.0
//! Software 2D rendering for windows, taskbar, tray popups, Alt+Tab overlay, and semantic nodes.

use alloc::format;
use alloc::string::String;

use crate::color::Color;
use crate::font::{GLYPH_HEIGHT, TextStats};
use crate::glyph_atlas::{DEFAULT_UI_FONT_PX, FontFamily, TypographyEngine};
use crate::semantic::{Role, SemanticNode};
use crate::surface::{Rect, Surface};

use super::*;

#[allow(clippy::too_many_arguments)]
fn draw_ui_text_px(
    surface: &mut Surface,
    typography: &mut TypographyEngine,
    px: u32,
    x: i32,
    y: i32,
    color: Color,
    text: &str,
    clip: Option<Rect>,
) -> TextStats {
    typography.draw_text(surface, FontFamily::Sans, px, x, y, color, text, clip)
}

fn measure_ui_text_px(typography: &TypographyEngine, px: u32, text: &str) -> (u32, u32) {
    typography.measure_text(FontFamily::Sans, px, text)
}

fn fit_ui_font_px(
    typography: &TypographyEngine,
    desired_px: u32,
    text: &str,
    max_w: u32,
    max_h: u32,
) -> (u32, u32, u32) {
    let mut px = desired_px;
    let (mut w, mut h) = measure_ui_text_px(typography, px, text);
    if px > DEFAULT_UI_FONT_PX && (w.saturating_add(4) > max_w || h > max_h) {
        px = DEFAULT_UI_FONT_PX;
        (w, h) = measure_ui_text_px(typography, px, text);
    }
    (px, w, h)
}

fn draw_ui_text(
    surface: &mut Surface,
    typography: &mut TypographyEngine,
    x: i32,
    y: i32,
    color: Color,
    text: &str,
    clip: Option<Rect>,
) -> TextStats {
    draw_ui_text_px(
        surface,
        typography,
        DEFAULT_UI_FONT_PX,
        x,
        y,
        color,
        text,
        clip,
    )
}

fn measure_ui_text(typography: &TypographyEngine, text: &str) -> (u32, u32) {
    measure_ui_text_px(typography, DEFAULT_UI_FONT_PX, text)
}

impl Desktop {
    pub(super) fn render_snap_preview(&mut self) {
        let Some(snap) = self.snap_preview else {
            return;
        };
        let target = self.snap_bounds(snap);
        let fill = Color::rgba(0x38, 0xBD, 0xF8, 56);
        let border = Color::rgb(0x38, 0xBD, 0xF8);
        self.surface.fill_rect(target, fill);
        self.surface.draw_rect_outline(target, 2, border);
        let label = snap.label();
        let (lw, lh) = measure_ui_text(&self.typography, label);
        let pill_w = lw.saturating_add(24).min(target.w.saturating_sub(8));
        let pill_h = lh.saturating_add(12);
        let pill = Rect::new(
            target.x + (target.w.saturating_sub(pill_w) / 2) as i32,
            target.y + (target.h.saturating_sub(pill_h) / 2) as i32,
            pill_w,
            pill_h,
        );
        self.surface
            .fill_rect(pill, Color::rgba(0x0F, 0x17, 0x2A, 220));
        self.surface.draw_rect_outline(pill, 1, border);
        let _ = draw_ui_text(
            &mut self.surface,
            &mut self.typography,
            pill.x + 12,
            pill.y + 6,
            Color::WHITE,
            label,
            Some(pill),
        );
    }

    pub(super) fn render_file_drag_ghost(&mut self) {
        let Some(DragMode::FileDrop {
            source_win,
            path,
            active: true,
            ..
        }) = self.drag.clone()
        else {
            return;
        };
        let (px, py) = (self.pointer.x, self.pointer.y);
        let accent = Color::rgb(0x38, 0xBD, 0xF8);
        if let Some(target_bounds) = self
            .windows
            .iter()
            .rev()
            .find(|w| {
                w.visible
                    && w.workspace == self.active_workspace
                    && w.id != source_win
                    && w.bounds.contains_point(px, py)
            })
            .map(|w| w.bounds)
        {
            self.surface.draw_rect_outline(target_bounds, 3, accent);
        }
        let fname = path.rsplit('/').next().unwrap_or(&path);
        let label = format!("Drop: {fname}");
        let (lw, _) = measure_ui_text(&self.typography, &label);
        let badge_w = (lw + 18).clamp(80, 260);
        let badge_h = 24u32;
        let max_x = self.surface.width().saturating_sub(badge_w + 4) as i32;
        let max_y =
            self.surface
                .height()
                .saturating_sub(WindowChrome::STATUS_BAR_HEIGHT + badge_h + 4) as i32;
        let bx = (px + 14).clamp(4, max_x.max(4));
        let by = (py + 12).clamp(4, max_y.max(4));
        let rect = Rect::new(bx, by, badge_w, badge_h);
        self.surface
            .fill_rect(rect, Color::rgba(0x0F, 0x17, 0x2A, 232));
        self.surface
            .fill_rect(Rect::new(bx, by, 4, badge_h), accent);
        self.surface.draw_rect_outline(rect, 1, accent);
        let _ = draw_ui_text(
            &mut self.surface,
            &mut self.typography,
            bx + 10,
            by + 4,
            Color::WHITE,
            &label,
            Some(rect),
        );
    }

    pub(super) fn render_alt_tab_switcher(&mut self) {
        let Some(sw) = self.alt_tab.as_ref() else {
            return;
        };
        if sw.order.is_empty() {
            return;
        }
        let visible_n = sw.order.len().min(8);
        let hud_w = 468u32.min(self.surface.width().saturating_sub(32));
        let row_h = 38u32;
        let hud_h = 38 + (visible_n as u32) * row_h + 10;
        let hx = (self.surface.width().saturating_sub(hud_w) / 2) as i32;
        let hy = (self
            .surface
            .height()
            .saturating_sub(WindowChrome::STATUS_BAR_HEIGHT)
            .saturating_sub(hud_h)
            / 2) as i32;
        let rect = Rect::new(hx, hy, hud_w, hud_h);
        let bg = self.theme.toast_bg();
        let fg = self.theme.toast_fg();
        let accent = Color::rgb(0x38, 0xBD, 0xF8);

        self.surface.fill_rect(rect, bg);
        self.surface
            .draw_rect_outline(rect, 2, Color::BORDER_ACTIVE);
        self.surface.fill_rect(
            Rect::new(hx + 2, hy + 2, hud_w.saturating_sub(4), 26),
            Color::TITLE_ACTIVE,
        );
        let _ = draw_ui_text(
            &mut self.surface,
            &mut self.typography,
            hx + 12,
            hy + 6,
            Color::WHITE,
            "Switch Window (Alt+Tab)",
            Some(rect),
        );

        let selected_id = sw.order.get(sw.index).copied();
        let order_copy: Vec<WindowId> = sw.order.iter().take(visible_n).copied().collect();
        for (idx, wid) in order_copy.into_iter().enumerate() {
            let Some(win_pos) = self.windows.iter().position(|w| w.id == wid) else {
                continue;
            };
            let title = self.windows[win_pos].title.clone();
            let ws = self.windows[win_pos].workspace;
            let bounds = self.windows[win_pos].bounds;
            let ry = hy + 34 + (idx as i32) * (row_h as i32);
            let row_rect = Rect::new(hx + 8, ry, hud_w.saturating_sub(16), row_h - 4);
            let is_sel = Some(wid) == selected_id;
            let row_bg = if is_sel {
                Color::BUTTON_BG
            } else {
                Color::TITLE_INACTIVE
            };
            self.surface.fill_rect(row_rect, row_bg);
            if is_sel {
                self.surface
                    .fill_rect(Rect::new(row_rect.x, row_rect.y, 4, row_rect.h), accent);
            }
            self.surface
                .draw_rect_outline(row_rect, 1, Color::BORDER_INACTIVE);

            // Live miniature client thumbnail preview (44x26) sampled from the window surface.
            let thumb = Rect::new(row_rect.x + 8, row_rect.y + 4, 44, 26);
            self.surface.fill_rect(thumb, Color::WINDOW_BG);
            if let Some(ref client_surf) = self.windows[win_pos].client_surface {
                let sw_px = client_surf.width().max(1);
                let sh_px = client_surf.height().max(1);
                for ty in 0..thumb.h {
                    let sy = (ty * sh_px) / thumb.h;
                    for tx in 0..thumb.w {
                        let sx = (tx * sw_px) / thumb.w;
                        if let Some(c) = client_surf.get_pixel(sx as i32, sy as i32) {
                            self.surface
                                .set_pixel(thumb.x + tx as i32, thumb.y + ty as i32, c);
                        }
                    }
                }
            }
            self.surface.draw_rect_outline(
                thumb,
                1,
                if is_sel { accent } else { Color::BORDER_ACTIVE },
            );

            // Workspace badge pill (`W1`..`W4`)
            let ws_badge = Rect::new(thumb.right() + 8, row_rect.y + 8, 26, 18);
            self.surface.fill_rect(
                ws_badge,
                if ws == self.active_workspace {
                    Color::rgb(0x25, 0x63, 0xEB)
                } else {
                    Color::rgb(0x33, 0x41, 0x55)
                },
            );
            let ws_lbl = format!("W{}", ws + 1);
            let _ = draw_ui_text(
                &mut self.surface,
                &mut self.typography,
                ws_badge.x + 4,
                ws_badge.y + 1,
                Color::WHITE,
                &ws_lbl,
                Some(ws_badge),
            );

            let label = format!("{}  ({}x{})", title, bounds.w, bounds.h);
            let text_x = ws_badge.right() + 8;
            let text_clip = Rect::new(
                text_x,
                row_rect.y,
                (row_rect.right() - text_x).saturating_sub(6).max(0) as u32,
                row_rect.h,
            );
            let _ = draw_ui_text(
                &mut self.surface,
                &mut self.typography,
                text_x,
                row_rect.y + 9,
                if is_sel { Color::WHITE } else { fg },
                &label,
                Some(text_clip),
            );
        }
    }

    pub(super) fn render_context_menu(&mut self) {
        let Some(menu) = self.context_menu else {
            return;
        };
        let bg = self.theme.toast_bg();
        let fg = self.theme.toast_fg();
        let accent = Color::rgb(0x38, 0xBD, 0xF8);
        self.surface.fill_rect(menu.rect, bg);
        self.surface
            .draw_rect_outline(menu.rect, 1, Color::BORDER_ACTIVE);
        for (idx, item) in DESKTOP_CONTEXT_ITEMS.iter().enumerate() {
            let ir = menu.item_rect(idx);
            let hovered = ir.contains_point(self.pointer.x, self.pointer.y);
            if hovered {
                self.surface.fill_rect(ir, Color::BUTTON_BG);
            }
            self.surface
                .fill_rect(Rect::new(ir.x + 3, ir.y + 7, 4, 12), accent);
            let _ = draw_ui_text(
                &mut self.surface,
                &mut self.typography,
                ir.x + 12,
                ir.y + 5,
                if hovered { Color::WHITE } else { fg },
                item.label,
                Some(ir),
            );
        }
    }

    pub(super) fn render_notifications(&mut self) {
        if self.notifications.is_empty() {
            return;
        }
        let card_w: u32 = 348.min(self.surface.width().saturating_sub(24));
        let card_h: u32 = 52;
        if card_w < 80 {
            return;
        }
        let x = (self.surface.width() - card_w - 12) as i32;
        let bg = self.theme.toast_bg();
        let fg = self.theme.toast_fg();
        let accent = Color::rgb(0x38, 0xBD, 0xF8);
        let border = Color::BORDER_ACTIVE;
        for (idx, notif) in self.notifications.iter().enumerate() {
            let y = 12 + (idx as i32) * (card_h as i32 + 8);
            let rect = Rect::new(x, y, card_w, card_h);
            let text_clip = Rect::new(x + 12, y, card_w.saturating_sub(22), card_h);
            self.surface.fill_rect(rect, bg);
            self.surface.fill_rect(Rect::new(x, y, 4, card_h), accent);
            self.surface.draw_rect_outline(rect, 1, border);
            let _ = draw_ui_text(
                &mut self.surface,
                &mut self.typography,
                x + 12,
                y + 8,
                accent,
                &notif.title,
                Some(text_clip),
            );
            let _ = draw_ui_text(
                &mut self.surface,
                &mut self.typography,
                x + 12,
                y + 28,
                fg,
                &notif.body,
                Some(text_clip),
            );
        }
    }

    pub(super) fn render_status_bar(&mut self) {
        let bar = self.status_bar_rect();
        if bar.is_empty() {
            return;
        }
        let status_bg = self.a11y.status_bg(self.theme);
        let ui_px = self.ui_font_px();
        self.surface.fill_rect(bar, status_bg);
        self.surface.fill_rect(
            Rect::new(
                bar.x,
                bar.y,
                bar.w,
                if self.a11y.high_contrast { 2 } else { 1 },
            ),
            self.a11y.status_top_border(),
        );

        // Render clickable launcher buttons on the left of the status bar with distinct vector accent bars.
        for btn in LAUNCHER_BUTTONS {
            let Some(btn_rect) = self.launcher_button_rect(btn.id) else {
                continue;
            };
            let accent = match btn.id {
                "terminal" => Color::rgb(0x22, 0xC5, 0x5E),
                "browser" => Color::rgb(0x38, 0xBD, 0xF8),
                "files" => Color::rgb(0xF5, 0x9E, 0x0B),
                "notes" => Color::rgb(0xA8, 0x55, 0xF7),
                "guard" => Color::rgb(0xEF, 0x44, 0x44),
                "ai" => Color::rgb(0x06, 0xB6, 0xD4),
                "store" => Color::rgb(0x14, 0xB8, 0xA6),
                _ => Color::rgb(0x63, 0x66, 0xF1),
            };
            self.surface.fill_rect(btn_rect, Color::BUTTON_BG);
            self.surface.fill_rect(
                Rect::new(
                    btn_rect.x + 3,
                    btn_rect.bottom().saturating_sub(3),
                    btn_rect.w.saturating_sub(6),
                    2,
                ),
                accent,
            );
            self.surface
                .draw_rect_outline(btn_rect, 1, Color::BORDER_ACTIVE);
            // Soften outer corner pixels for a distinct rounded-pill look.
            self.surface.set_pixel(btn_rect.x, btn_rect.y, status_bg);
            self.surface
                .set_pixel(btn_rect.right() - 1, btn_rect.y, status_bg);
            self.surface
                .set_pixel(btn_rect.x, btn_rect.bottom() - 1, status_bg);
            self.surface
                .set_pixel(btn_rect.right() - 1, btn_rect.bottom() - 1, status_bg);
            let (btn_px, label_w, label_h) =
                fit_ui_font_px(&self.typography, ui_px, btn.label, btn_rect.w, btn_rect.h);
            let tx = btn_rect
                .x
                .saturating_add_unsigned(btn_rect.w.saturating_sub(label_w) / 2);
            let ty = btn_rect
                .y
                .saturating_add_unsigned(btn_rect.h.saturating_sub(label_h) / 2);
            let _ = draw_ui_text_px(
                &mut self.surface,
                &mut self.typography,
                btn_px,
                tx,
                ty,
                Color::WHITE,
                btn.label,
                Some(btn_rect),
            );
        }

        // Subtle divider separating launcher buttons from open window switcher pills.
        let sep_x = bar.x.saturating_add(TASKBAR_PILL_START_X - 4);
        if sep_x < bar.right() && bar.h >= 8 {
            self.surface.fill_rect(
                Rect::new(sep_x, bar.y.saturating_add(4), 1, bar.h.saturating_sub(8)),
                Color::BORDER_INACTIVE,
            );
        }

        let mut last_pill_right = bar.x.saturating_add(TASKBAR_PILL_START_X);
        let pills = self.taskbar_pills();
        for (win_id, pill_rect) in pills {
            let Some(win) = self.windows.iter().find(|w| w.id == win_id) else {
                continue;
            };
            last_pill_right = pill_rect.right();
            let (fill, border, fg) = if win.active {
                (
                    Color::TITLE_ACTIVE,
                    Color::BORDER_ACTIVE,
                    Color::TEXT_PRIMARY,
                )
            } else {
                (
                    Color::TITLE_INACTIVE,
                    Color::BORDER_INACTIVE,
                    Color::TEXT_MUTED,
                )
            };
            self.surface.fill_rect(pill_rect, fill);
            self.surface.draw_rect_outline(pill_rect, 1, border);
            let clip = Rect::new(
                pill_rect.x.saturating_add(4),
                pill_rect.y,
                pill_rect.w.saturating_sub(8),
                pill_rect.h,
            );
            if !clip.is_empty() {
                let pill_text_y = pill_rect
                    .y
                    .saturating_add_unsigned(pill_rect.h.saturating_sub(GLYPH_HEIGHT) / 2);
                let _ = draw_ui_text(
                    &mut self.surface,
                    &mut self.typography,
                    pill_rect.x.saturating_add(6),
                    pill_text_y,
                    fg,
                    &win.title,
                    Some(clip),
                );
            }
        }

        let mut tray_left = bar.right();
        for btn in SYSTEM_TRAY_BUTTONS {
            let Some(btn_rect) = self.tray_button_rect(btn.id) else {
                continue;
            };
            tray_left = tray_left.min(btn_rect.x);
            self.surface.fill_rect(btn_rect, btn.bg);
            self.surface
                .draw_rect_outline(btn_rect, 1, Color::BORDER_ACTIVE);
            let (btn_px, label_w, label_h) =
                fit_ui_font_px(&self.typography, ui_px, btn.label, btn_rect.w, btn_rect.h);
            let tx = btn_rect
                .x
                .saturating_add_unsigned(btn_rect.w.saturating_sub(label_w) / 2);
            let ty = btn_rect
                .y
                .saturating_add_unsigned(btn_rect.h.saturating_sub(label_h) / 2);
            let _ = draw_ui_text_px(
                &mut self.surface,
                &mut self.typography,
                btn_px,
                tx,
                ty,
                Color::WHITE,
                btn.label,
                Some(btn_rect),
            );
        }

        let status_label = if !self.status_text.is_empty() {
            self.status_text.as_str()
        } else if self.windows.is_empty() {
            "RusticOS | Ready"
        } else {
            "RusticOS"
        };
        let (prefix_label, clock_token) = split_status_clock(status_label);
        let mut status_right_bound = tray_left;
        if let Some(clock_rect) = self.clock_rect()
            && clock_rect.x >= last_pill_right.saturating_add(8)
        {
            let clock_bg = if self.tray_popup == Some(TrayPopup::Calendar) {
                Color::TITLE_ACTIVE
            } else {
                Color::rgb(0x27, 0x35, 0x4A)
            };
            self.surface.fill_rect(clock_rect, clock_bg);
            self.surface
                .draw_rect_outline(clock_rect, 1, Color::BORDER_ACTIVE);
            let clk_str = clock_token.unwrap_or("--:--");
            let (cw, _) = measure_ui_text(&self.typography, clk_str);
            let cx = clock_rect
                .x
                .saturating_add_unsigned(clock_rect.w.saturating_sub(cw) / 2);
            let cy = clock_rect
                .y
                .saturating_add_unsigned(clock_rect.h.saturating_sub(GLYPH_HEIGHT) / 2);
            let _ = draw_ui_text(
                &mut self.surface,
                &mut self.typography,
                cx,
                cy,
                Color::WHITE,
                clk_str,
                Some(clock_rect),
            );
            status_right_bound = clock_rect.x;
        }
        // Render clickable Virtual Desktop switcher pills `[1][2][3][4]` directly left of clock.
        for ws in 0..WORKSPACE_COUNT {
            let Some(ws_rect) = self.workspace_button_rect(ws) else {
                continue;
            };
            if ws == 0 {
                status_right_bound = ws_rect.x;
            }
            let is_cur = ws == self.active_workspace;
            let has_windows = self.windows.iter().any(|w| w.workspace == ws);
            let ws_bg = if is_cur {
                Color::rgb(0x25, 0x63, 0xEB)
            } else if has_windows {
                Color::rgb(0x27, 0x35, 0x4A)
            } else {
                Color::TITLE_INACTIVE
            };
            let ws_border = if is_cur {
                Color::rgb(0x38, 0xBD, 0xF8)
            } else {
                Color::BORDER_INACTIVE
            };
            self.surface.fill_rect(ws_rect, ws_bg);
            self.surface.draw_rect_outline(ws_rect, 1, ws_border);
            if !is_cur && has_windows {
                self.surface.fill_rect(
                    Rect::new(ws_rect.right() - 4, ws_rect.y + 2, 2, 2),
                    Color::rgb(0x38, 0xBD, 0xF8),
                );
            }
            let lbl = format!("{}", ws + 1);
            let (lw, _) = measure_ui_text(&self.typography, &lbl);
            let lx = ws_rect
                .x
                .saturating_add_unsigned(ws_rect.w.saturating_sub(lw) / 2);
            let ly = ws_rect
                .y
                .saturating_add_unsigned(ws_rect.h.saturating_sub(GLYPH_HEIGHT) / 2);
            let _ = draw_ui_text(
                &mut self.surface,
                &mut self.typography,
                lx,
                ly,
                if is_cur || has_windows {
                    Color::WHITE
                } else {
                    Color::TEXT_MUTED
                },
                &lbl,
                Some(ws_rect),
            );
        }
        // Render live ACPI Power/Battery + Thermal pill to the left of the workspace strip.
        if let Some(power) = self.power_status
            && let Some(pwr_rect) = self.power_pill_rect()
            && pwr_rect.x >= last_pill_right.saturating_add(4)
        {
            status_right_bound = pwr_rect.x;
            self.surface
                .fill_rect(pwr_rect, Color::rgb(0x1E, 0x29, 0x3B));
            let fill_color = if power.ac_online || power.battery_pct >= 50 {
                Color::rgb(0x22, 0xC5, 0x5E)
            } else if power.battery_pct >= 20 {
                Color::rgb(0xF5, 0x9E, 0x0B)
            } else {
                Color::rgb(0xEF, 0x44, 0x44)
            };
            self.surface
                .draw_rect_outline(pwr_rect, 1, Color::BORDER_ACTIVE);

            // Vector mini battery body (16x10) + positive cap (2x4) vertically centered.
            let bx = pwr_rect.x + 5;
            let by = pwr_rect.y + ((pwr_rect.h.saturating_sub(10)) / 2) as i32;
            let body = Rect::new(bx, by, 16, 10);
            self.surface.fill_rect(body, Color::rgb(0x0F, 0x17, 0x2A));
            self.surface
                .draw_rect_outline(body, 1, Color::rgb(0xCB, 0xD5, 0xE1));
            self.surface.fill_rect(
                Rect::new(bx + 16, by + 3, 2, 4),
                Color::rgb(0xCB, 0xD5, 0xE1),
            );
            let inner_w = ((u32::from(power.battery_pct.min(100)) * 12) + 50) / 100;
            if inner_w > 0 {
                self.surface
                    .fill_rect(Rect::new(bx + 2, by + 2, inner_w.min(12), 6), fill_color);
            }
            if power.ac_online {
                // Crisp cyan AC-online charging indicator dot inside battery body.
                self.surface.fill_rect(
                    Rect::new(bx + 7, by + 4, 2, 2),
                    Color::rgb(0x38, 0xBD, 0xF8),
                );
            }

            let temp_c = power.temp_deci_c / 10;
            let pwr_label = if power.battery_present {
                format!("{}% {}C", power.battery_pct.min(100), temp_c)
            } else {
                format!("AC {}C", temp_c)
            };
            let ty = pwr_rect
                .y
                .saturating_add_unsigned(pwr_rect.h.saturating_sub(GLYPH_HEIGHT) / 2);
            let text_clip = Rect::new(
                bx + 21,
                pwr_rect.y,
                pwr_rect.w.saturating_sub(28),
                pwr_rect.h,
            );
            let _ = draw_ui_text(
                &mut self.surface,
                &mut self.typography,
                bx + 22,
                ty,
                Color::WHITE,
                &pwr_label,
                Some(text_clip),
            );
        }

        let (status_px, status_w, status_h) =
            fit_ui_font_px(&self.typography, ui_px, prefix_label, bar.w / 3, bar.h);
        let status_x = status_right_bound.saturating_sub(status_w as i32 + 10);
        if !prefix_label.is_empty() && status_x >= last_pill_right.saturating_add(8) {
            let text_y = bar
                .y
                .saturating_add_unsigned(bar.h.saturating_sub(status_h) / 2);
            let status_fg = if self.a11y.high_contrast {
                Color::WHITE
            } else {
                self.theme.status_fg()
            };
            let _ = draw_ui_text_px(
                &mut self.surface,
                &mut self.typography,
                status_px,
                status_x,
                text_y,
                status_fg,
                prefix_label,
                Some(bar),
            );
        }
    }

    pub(super) fn render_tray_popup(&mut self) {
        let Some(popup) = self.tray_popup else {
            return;
        };
        match popup {
            TrayPopup::Volume => self.render_volume_popup(),
            TrayPopup::Calendar => self.render_calendar_popup(),
        }
    }

    fn render_volume_popup(&mut self) {
        let Some(rect) = self.volume_popup_rect() else {
            return;
        };
        let bg = self.theme.toast_bg();
        let fg = self.theme.toast_fg();
        self.surface.fill_rect(rect, bg);
        self.surface
            .draw_rect_outline(rect, 2, Color::BORDER_ACTIVE);
        self.surface.fill_rect(
            Rect::new(rect.x + 2, rect.y + 2, rect.w.saturating_sub(4), 26),
            Color::TITLE_ACTIVE,
        );
        let _ = draw_ui_text(
            &mut self.surface,
            &mut self.typography,
            rect.x + 10,
            rect.y + 7,
            Color::WHITE,
            "Audio Volume",
            Some(rect),
        );
        let pct_str = if self.volume_pct == 0 {
            String::from("MUTED")
        } else {
            format!("{}%", self.volume_pct)
        };
        let (pw, _) = measure_ui_text(&self.typography, &pct_str);
        let _ = draw_ui_text(
            &mut self.surface,
            &mut self.typography,
            rect.right() - pw as i32 - 10,
            rect.y + 7,
            if self.volume_pct == 0 {
                Color::rgb(0xFB, 0x71, 0x85)
            } else {
                Color::rgb(0x4A, 0xDE, 0x80)
            },
            &pct_str,
            Some(rect),
        );

        let track = Rect::new(rect.x + 12, rect.y + 40, rect.w.saturating_sub(24), 18);
        self.surface.fill_rect(track, Color::rgb(0x0F, 0x17, 0x2A));
        self.surface
            .draw_rect_outline(track, 1, Color::BORDER_INACTIVE);
        let fill_w = ((track.w.saturating_sub(2)) * u32::from(self.volume_pct)) / 100;
        if fill_w > 0 {
            let fill_color = if self.volume_pct >= 70 {
                Color::rgb(0x22, 0xC5, 0x5E)
            } else {
                Color::rgb(0x38, 0xBD, 0xF8)
            };
            self.surface.fill_rect(
                Rect::new(track.x + 1, track.y + 1, fill_w, track.h - 2),
                fill_color,
            );
        }

        let mute_lbl = if self.volume_pct == 0 {
            "Unmute"
        } else {
            "Mute"
        };
        for (id, label, base_bg) in [
            ("vol_down", "-10", Color::BUTTON_BG),
            (
                "vol_mute",
                mute_lbl,
                if self.volume_pct == 0 {
                    Color::rgb(0xB8, 0x3B, 0x4A)
                } else {
                    Color::rgb(0x33, 0x41, 0x55)
                },
            ),
            ("vol_up", "+10", Color::rgb(0x25, 0x63, 0xEB)),
        ] {
            if let Some(br) = self.volume_popup_button_rect(id) {
                let hovered = br.contains_point(self.pointer.x, self.pointer.y);
                let fill = if hovered {
                    Color::TITLE_ACTIVE
                } else {
                    base_bg
                };
                self.surface.fill_rect(br, fill);
                self.surface.draw_rect_outline(br, 1, Color::BORDER_ACTIVE);
                let (lw, _) = measure_ui_text(&self.typography, label);
                let tx = br.x + ((br.w.saturating_sub(lw)) / 2) as i32;
                let ty = br.y + ((br.h.saturating_sub(GLYPH_HEIGHT)) / 2) as i32;
                let _ = draw_ui_text(
                    &mut self.surface,
                    &mut self.typography,
                    tx,
                    ty,
                    Color::WHITE,
                    label,
                    Some(br),
                );
            }
        }
        let _ = fg;
    }

    fn render_calendar_popup(&mut self) {
        let Some(rect) = self.calendar_popup_rect() else {
            return;
        };
        let bg = self.theme.toast_bg();
        let fg = self.theme.toast_fg();
        self.surface.fill_rect(rect, bg);
        self.surface
            .draw_rect_outline(rect, 2, Color::BORDER_ACTIVE);
        self.surface.fill_rect(
            Rect::new(rect.x + 2, rect.y + 2, rect.w.saturating_sub(4), 28),
            Color::TITLE_ACTIVE,
        );
        let header = format!("{} {}", month_name(self.cal_month), self.cal_year);
        let (hw, _) = measure_ui_text(&self.typography, &header);
        let _ = draw_ui_text(
            &mut self.surface,
            &mut self.typography,
            rect.x + ((rect.w.saturating_sub(hw)) / 2) as i32,
            rect.y + 8,
            Color::WHITE,
            &header,
            Some(rect),
        );

        let col_w = 30i32;
        let grid_x = rect.x + 13;
        let dow_y = rect.y + 36;
        for (idx, lbl) in ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"]
            .iter()
            .enumerate()
        {
            let color = if idx >= 5 {
                Color::rgb(0xFB, 0x92, 0x3C)
            } else {
                Color::rgb(0x38, 0xBD, 0xF8)
            };
            let _ = draw_ui_text(
                &mut self.surface,
                &mut self.typography,
                grid_x + (idx as i32) * col_w + 5,
                dow_y,
                color,
                lbl,
                Some(rect),
            );
        }
        self.surface.fill_rect(
            Rect::new(rect.x + 8, rect.y + 54, rect.w.saturating_sub(16), 1),
            Color::BORDER_INACTIVE,
        );

        let first_dow = weekday_mon0(self.cal_year, self.cal_month, 1) as i32;
        let total_days = days_in_month(self.cal_year, self.cal_month);
        let grid_y = rect.y + 58;
        let row_h = 22i32;
        for d in 1..=total_days {
            let slot = first_dow + i32::from(d - 1);
            let row = slot / 7;
            let col = slot % 7;
            let cell = Rect::new(grid_x + col * col_w, grid_y + row * row_h, 26, 19);
            let is_today = d == self.cal_day;
            if is_today {
                self.surface.fill_rect(cell, Color::rgb(0x25, 0x63, 0xEB));
                self.surface
                    .draw_rect_outline(cell, 1, Color::rgb(0x38, 0xBD, 0xF8));
            }
            let day_str = format!("{d:2}");
            let _ = draw_ui_text(
                &mut self.surface,
                &mut self.typography,
                cell.x + 5,
                cell.y + 2,
                if is_today { Color::WHITE } else { fg },
                &day_str,
                Some(cell),
            );
        }

        let footer_y = rect.bottom() - 24;
        self.surface.fill_rect(
            Rect::new(rect.x + 8, footer_y - 4, rect.w.saturating_sub(16), 1),
            Color::BORDER_INACTIVE,
        );
        let (_, clock_token) = split_status_clock(&self.status_text);
        let clk = clock_token.unwrap_or("--:--");
        let footer = format!(
            "{:04}-{:02}-{:02} | {}",
            self.cal_year, self.cal_month, self.cal_day, clk
        );
        let (fw, _) = measure_ui_text(&self.typography, &footer);
        let _ = draw_ui_text(
            &mut self.surface,
            &mut self.typography,
            rect.x + ((rect.w.saturating_sub(fw)) / 2) as i32,
            footer_y,
            Color::rgb(0x94, 0xA3, 0xB8),
            &footer,
            Some(rect),
        );
    }

    fn draw_overlay_label(&mut self, rect: Rect, pad_x: i32, fg: Color, label: &str) {
        let (_, th) = measure_ui_text(&self.typography, label);
        let ty = rect.y + (rect.h.saturating_sub(th) / 2) as i32;
        let _ = draw_ui_text(
            &mut self.surface,
            &mut self.typography,
            rect.x + pad_x,
            ty,
            fg,
            label,
            Some(rect),
        );
    }

    pub(super) fn render_a11y_pill(&mut self) {
        if !self.a11y.high_contrast && !self.a11y.screen_reader && self.scale_pct <= 100 {
            return;
        }
        let mut label = String::from("A11Y:");
        if self.a11y.high_contrast {
            label.push_str(" HC");
        }
        if self.a11y.screen_reader {
            label.push_str(" SR");
        }
        match self.scale_pct {
            150 => label.push_str(" 1.5x"),
            200 => label.push_str(" 2x"),
            _ => {}
        }
        let pill_w = measure_ui_text(&self.typography, &label)
            .0
            .saturating_add(20);
        let uh = self
            .surface
            .height()
            .saturating_sub(WindowChrome::STATUS_BAR_HEIGHT);
        let y = if self.notifications.is_empty() {
            8i32
        } else {
            12 + (self.notifications.len() as i32) * 60
        };
        if pill_w + 24 > self.surface.width() || (y as u32) + A11Y_PILL_H + 4 > uh {
            return;
        }
        let x = (self.surface.width() - pill_w - 12) as i32;
        let rect = Rect::new(x, y, pill_w, A11Y_PILL_H);
        self.surface.fill_rect(rect, HC_DESKTOP_BG);
        self.surface.draw_rect_outline(rect, 2, HC_STATUS_BORDER);
        self.draw_overlay_label(rect, 10, HC_STATUS_BORDER, &label);
    }

    pub(super) fn render_magnifier_lens(&mut self) {
        let Some(lens) = (self.a11y.magnifier_pct > 100)
            .then(|| self.magnifier_lens_rect())
            .flatten()
        else {
            return;
        };
        let (cx, cy) = self.magnifier_focus_center();
        let (vp_w, vp_h) = (lens.w - 4, lens.h - 4 - MAG_HEADER_H);
        let (mx, my) = (
            self.surface.width().saturating_sub(1) as i32,
            self.surface.height().saturating_sub(1) as i32,
        );
        let (mag, hw, hh) = (
            i32::from(self.a11y.magnifier_pct),
            (vp_w / 2) as i32,
            (vp_h / 2) as i32,
        );
        let mut sampled = Vec::with_capacity((vp_w * vp_h) as usize);
        for dy in 0..(vp_h as i32) {
            let sy = (cy + ((dy - hh) * 100) / mag).clamp(0, my);
            for dx in 0..(vp_w as i32) {
                let sx = (cx + ((dx - hw) * 100) / mag).clamp(0, mx);
                let px = self.surface.get_pixel(sx, sy).unwrap_or(HC_DESKTOP_BG);
                sampled.push(px.to_argb_u32());
            }
        }
        let vy = lens.y + 2 + MAG_HEADER_H as i32;
        self.surface
            .blit_argb_slice(lens.x + 2, vy, vp_w, vp_h, &sampled, Some(lens));
        let hdr = Rect::new(lens.x + 2, lens.y + 2, lens.w - 4, MAG_HEADER_H);
        self.surface.fill_rect(hdr, HC_DESKTOP_BG);
        let p = self.a11y.magnifier_pct;
        let lbl = format!("MAG {}.{}x", p / 100, (p % 100) / 10);
        self.draw_overlay_label(hdr, 6, HC_MAG_BORDER, &lbl);
        self.surface.draw_rect_outline(lens, 2, HC_MAG_BORDER);
    }

    fn magnifier_focus_center(&self) -> (i32, i32) {
        if let Some(win) = self.active_window_id().and_then(|id| self.window(id))
            && let Some(node) = win.tree.focused_node().and_then(|id| win.tree.get(id))
            && !node.bounds.is_empty()
        {
            let c = win.client_rect();
            let b = node.bounds;
            return (c.x + b.x + (b.w / 2) as i32, c.y + b.y + (b.h / 2) as i32);
        }
        (self.pointer.x, self.pointer.y)
    }
}

pub(super) fn split_status_clock(status: &str) -> (&str, Option<&str>) {
    if let Some((prefix, tail)) = status.rsplit_once(" | ")
        && tail.len() == 5
        && tail.as_bytes()[2] == b':'
    {
        return (prefix, Some(tail));
    }
    (status, None)
}

const fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

pub(super) const fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 30,
    }
}

const fn month_name(month: u8) -> &'static str {
    match month {
        1 => "January",
        2 => "February",
        3 => "March",
        4 => "April",
        5 => "May",
        6 => "June",
        7 => "July",
        8 => "August",
        9 => "September",
        10 => "October",
        11 => "November",
        12 => "December",
        _ => "Month",
    }
}

/// Tomohiko Sakamoto's algorithm returning weekday as `0 = Monday .. 6 = Sunday`.
const fn weekday_mon0(year: u16, month: u8, day: u8) -> u8 {
    const T: [u16; 12] = [0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4];
    let m = if month < 1 || month > 12 {
        1
    } else {
        month as usize
    };
    let y = if m < 3 { year.saturating_sub(1) } else { year };
    let sun0 = (y + y / 4 - y / 100 + y / 400 + T[m - 1] + day as u16) % 7;
    ((sun0 + 6) % 7) as u8
}

#[allow(clippy::too_many_arguments)]
pub(super) fn render_window_into(
    target: &mut Surface,
    typography: &mut TypographyEngine,
    win: &Window,
    offset_x: i32,
    offset_y: i32,
    a11y: A11yConfig,
    scale_pct: u16,
) {
    let win_rect = Rect::new(
        win.bounds.x.saturating_add(offset_x),
        win.bounds.y.saturating_add(offset_y),
        win.bounds.w,
        win.bounds.h,
    );
    let font_px = ui_font_px_for_scale(scale_pct);
    let border_color = a11y.window_border_color(win.active);
    let title_color = a11y.window_title_bg(win.active);
    let title_fg = a11y.window_title_fg();

    target.fill_rect(
        win_rect,
        if a11y.high_contrast {
            HC_DESKTOP_BG
        } else {
            Color::WINDOW_BG
        },
    );
    target.draw_rect_outline(win_rect, WindowChrome::BORDER_WIDTH, border_color);

    let title_rect = WindowChrome::title_bar_rect(win_rect);
    if !title_rect.is_empty() {
        target.fill_rect(title_rect, title_color);
        let close_rect = WindowChrome::close_button_rect(win_rect);
        let max_rect = WindowChrome::maximize_button_rect(win_rect);
        let min_rect = WindowChrome::minimize_button_rect(win_rect);
        let right_bound = if !min_rect.is_empty() {
            min_rect.x
        } else if !max_rect.is_empty() {
            max_rect.x
        } else if !close_rect.is_empty() {
            close_rect.x
        } else {
            title_rect.right()
        };
        let title_clip_w = if right_bound > title_rect.x {
            (right_bound - title_rect.x) as u32
        } else {
            0
        };
        let title_clip = Rect::new(title_rect.x, title_rect.y, title_clip_w, title_rect.h);
        let (_, title_h) = measure_ui_text_px(typography, font_px, &win.title);
        let text_y = title_rect
            .y
            .saturating_add_unsigned(title_rect.h.saturating_sub(title_h) / 2);
        if !title_clip.is_empty() {
            let _ = draw_ui_text_px(
                target,
                typography,
                font_px,
                title_rect.x.saturating_add(6),
                text_y,
                title_fg,
                &win.title,
                Some(title_clip),
            );
        }
        let chrome_btn_bg = Color::rgb(64, 78, 96);
        if !min_rect.is_empty() {
            target.fill_rect(min_rect, chrome_btn_bg);
            let (gw, _) = measure_ui_text(typography, "_");
            let gx = min_rect
                .x
                .saturating_add_unsigned(min_rect.w.saturating_sub(gw) / 2);
            let gy = min_rect
                .y
                .saturating_add_unsigned(min_rect.h.saturating_sub(GLYPH_HEIGHT) / 2);
            let _ = draw_ui_text(
                target,
                typography,
                gx,
                gy,
                Color::WHITE,
                "_",
                Some(min_rect),
            );
        }
        if !max_rect.is_empty() {
            target.fill_rect(max_rect, chrome_btn_bg);
            let sym = if win.restore_bounds.is_some() {
                "-"
            } else {
                "+"
            };
            let (gw, _) = measure_ui_text(typography, sym);
            let gx = max_rect
                .x
                .saturating_add_unsigned(max_rect.w.saturating_sub(gw) / 2);
            let gy = max_rect
                .y
                .saturating_add_unsigned(max_rect.h.saturating_sub(GLYPH_HEIGHT) / 2);
            let _ = draw_ui_text(
                target,
                typography,
                gx,
                gy,
                Color::WHITE,
                sym,
                Some(max_rect),
            );
        }
        if !close_rect.is_empty() {
            let close_bg = if win.active {
                WindowChrome::CLOSE_BUTTON_ACTIVE
            } else {
                WindowChrome::CLOSE_BUTTON_INACTIVE
            };
            target.fill_rect(close_rect, close_bg);
            let (gw, _) = measure_ui_text(typography, "X");
            let gx = close_rect
                .x
                .saturating_add_unsigned(close_rect.w.saturating_sub(gw) / 2);
            let gy = close_rect
                .y
                .saturating_add_unsigned(close_rect.h.saturating_sub(GLYPH_HEIGHT) / 2);
            let _ = draw_ui_text(
                target,
                typography,
                gx,
                gy,
                Color::WHITE,
                "X",
                Some(close_rect),
            );
        }
    }

    let client_rect = WindowChrome::client_rect(win_rect);
    if client_rect.is_empty() {
        return;
    }

    if let Some(ref client_surface) = win.client_surface {
        target.blit(
            client_rect.x,
            client_rect.y,
            client_surface,
            Some(client_rect),
        );
        // Overlay visible focus ring for the focused semantic node, if any.
        if let Some(focused_id) = win.tree.focused_node()
            && let Some(node) = win.tree.get(focused_id)
            && !node.bounds.is_empty()
        {
            let abs_rect = Rect::new(
                client_rect.x.saturating_add(node.bounds.x),
                client_rect.y.saturating_add(node.bounds.y),
                node.bounds.w,
                node.bounds.h,
            );
            if let Some(vis) = abs_rect.intersect(client_rect) {
                draw_focus_ring(target, vis, a11y, scale_pct);
            }
        }
    } else {
        // Native semantic-first widget rendering directly from the window's SemanticTree.
        for id in win.tree.ordered_ids() {
            let Some(node) = win.tree.get(id) else {
                continue;
            };
            render_semantic_node(target, typography, node, client_rect, a11y, scale_pct);
        }
    }

    if a11y.high_contrast && win.active {
        target.draw_rect_outline(win_rect, 3, HC_BORDER_ACTIVE);
    }
    draw_resize_grip(target, win_rect, border_color);
}

fn draw_resize_grip(target: &mut Surface, win_rect: Rect, color: Color) {
    let grip = WindowChrome::resize_handle_rect(win_rect);
    if grip.w < 12 || grip.h < 12 {
        return;
    }
    let rx = win_rect.right().saturating_sub(3);
    let ry = win_rect.bottom().saturating_sub(3);
    for span in [9i32, 6, 3] {
        for i in 0..span {
            let px = rx.saturating_sub(span - 1).saturating_add(i);
            let py = ry.saturating_sub(i);
            if grip.contains_point(px, py) {
                target.set_pixel(px, py, color);
            }
        }
    }
}

fn render_semantic_node(
    target: &mut Surface,
    typography: &mut TypographyEngine,
    node: &SemanticNode,
    client_rect: Rect,
    a11y: A11yConfig,
    scale_pct: u16,
) {
    if node.bounds.is_empty() {
        return;
    }
    let font_px = ui_font_px_for_scale(scale_pct);
    let abs_rect = Rect::new(
        client_rect.x.saturating_add(node.bounds.x),
        client_rect.y.saturating_add(node.bounds.y),
        node.bounds.w,
        node.bounds.h,
    );
    let Some(vis) = abs_rect.intersect(client_rect) else {
        return;
    };

    match node.role {
        Role::Button => {
            target.fill_rect(vis, node.bg_color.unwrap_or(Color::BUTTON_BG));
            target.draw_rect_outline(vis, 1, a11y.window_border_color(true));
            let label = if !node.text.is_empty() {
                node.text.as_str()
            } else {
                node.name.as_str()
            };
            let (_, lh) = measure_ui_text_px(typography, font_px, label);
            let ty = abs_rect
                .y
                .saturating_add_unsigned(abs_rect.h.saturating_sub(lh) / 2);
            let _ = draw_ui_text_px(
                target,
                typography,
                font_px,
                abs_rect.x.saturating_add(6),
                ty,
                if a11y.high_contrast {
                    Color::WHITE
                } else {
                    node.fg_color
                },
                label,
                Some(vis),
            );
        }
        Role::TextInput => {
            target.fill_rect(vis, node.bg_color.unwrap_or(Color::INPUT_BG));
            target.draw_rect_outline(vis, 1, Color::BORDER_INACTIVE);
            let (display_text, fg) = if !node.value.is_empty() {
                (node.value.as_str(), node.fg_color)
            } else if !node.text.is_empty() {
                (node.text.as_str(), node.fg_color)
            } else {
                (node.name.as_str(), Color::TEXT_MUTED)
            };
            let (_, lh) = measure_ui_text_px(typography, font_px, display_text);
            let ty = abs_rect
                .y
                .saturating_add_unsigned(abs_rect.h.saturating_sub(lh) / 2);
            let _ = draw_ui_text_px(
                target,
                typography,
                font_px,
                abs_rect.x.saturating_add(4),
                ty,
                if a11y.high_contrast { Color::WHITE } else { fg },
                display_text,
                Some(vis),
            );
        }
        Role::StatusBar => {
            target.fill_rect(vis, node.bg_color.unwrap_or(Color::STATUS_BG));
            let label = if !node.text.is_empty() {
                node.text.as_str()
            } else {
                node.name.as_str()
            };
            let (_, lh) = measure_ui_text_px(typography, font_px, label);
            let ty = abs_rect
                .y
                .saturating_add_unsigned(abs_rect.h.saturating_sub(lh) / 2);
            let _ = draw_ui_text_px(
                target,
                typography,
                font_px,
                abs_rect.x.saturating_add(4),
                ty,
                node.fg_color,
                label,
                Some(vis),
            );
        }
        Role::Link => {
            if let Some(bg) = node.bg_color {
                target.fill_rect(vis, bg);
            }
            let label = if !node.text.is_empty() {
                node.text.as_str()
            } else {
                node.name.as_str()
            };
            let tx = abs_rect.x.saturating_add(2);
            let ty = abs_rect.y.saturating_add(2);
            let stats = draw_ui_text_px(
                target,
                typography,
                font_px,
                tx,
                ty,
                node.fg_color,
                label,
                Some(vis),
            );
            if stats.width > 0 {
                let underline = Rect::new(
                    tx,
                    ty.saturating_add_unsigned(stats.height.max(GLYPH_HEIGHT).saturating_sub(2)),
                    stats.width,
                    1,
                );
                if let Some(ul_vis) = underline.intersect(vis) {
                    target.fill_rect(ul_vis, node.fg_color);
                }
            }
        }
        Role::Heading | Role::Paragraph | Role::ListItem | Role::Label => {
            if let Some(bg) = node.bg_color {
                target.fill_rect(vis, bg);
            }
            let label = if !node.text.is_empty() {
                node.text.as_str()
            } else {
                node.name.as_str()
            };
            let _ = draw_ui_text_px(
                target,
                typography,
                font_px,
                abs_rect.x.saturating_add(2),
                abs_rect.y.saturating_add(2),
                if a11y.high_contrast {
                    Color::WHITE
                } else {
                    node.fg_color
                },
                label,
                Some(vis),
            );
        }
        Role::Window | Role::Document | Role::List | Role::Container | Role::Image | Role::Form => {
            if let Some(bg) = node.bg_color {
                target.fill_rect(vis, bg);
            }
            if !node.text.is_empty() {
                let _ = draw_ui_text_px(
                    target,
                    typography,
                    font_px,
                    abs_rect.x.saturating_add(2),
                    abs_rect.y.saturating_add(2),
                    node.fg_color,
                    &node.text,
                    Some(vis),
                );
            }
        }
    }

    if node.focused {
        draw_focus_ring(target, vis, a11y, scale_pct);
    }
}
