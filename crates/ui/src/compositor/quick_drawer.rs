// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 SteamOS-inspired right-edge slide-in Quick Access Drawer (`340dp`, 4 vertical
//! tabs: Performance, AI/CoW, Notifications, Focus) and Corner Mini Performance HUD (`M92`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::anim::lerp_q16;
use crate::color::Color;
use crate::draw::{fill_circle, fill_rounded_rect_clipped, stroke_rounded_rect};
use crate::glyph_atlas::{FontFamily, FontWeight};
use crate::icons::IconId;
use crate::input::KeyKind;
use crate::shadow::ShadowElevation;
use crate::surface::Rect;

use super::render::{draw_frosted_card, draw_text_w, draw_vcentered};
use super::shell_bar_draw::{draw_centered_icon, draw_glass_surface};
use super::shell_theme::{ShellPalette, dp};
use super::{Desktop, DesktopOutcome, DragMode, PowerProfile, QuickDrawerTab, ShellOverlayKind};

/// Typed focus profile modes alongside the Quick Drawer Do Not Disturb toggle (`M127`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FocusProfileMode {
    #[default]
    Available = 0,
    Focus = 1,
    Meeting = 2,
    Rest = 3,
    Overnight = 4,
}

impl FocusProfileMode {
    /// Critical warnings, `ADR-0007` Trusted Prompts, and a11y signals bypass unconditionally.
    pub const fn should_bypass_focus(self, is_critical_or_trusted_or_a11y: bool) -> bool {
        is_critical_or_trusted_or_a11y || matches!(self, Self::Available)
    }
}

pub const QUICK_DRAWER_WIDTH_DP: u32 = 340;
const RAIL_WIDTH_DP: u32 = 48;

const DRAWER_TABS: [(QuickDrawerTab, IconId, &str); 4] = [
    (QuickDrawerTab::Performance, IconId::Bolt, "Performance"),
    #[cfg(feature = "ai-ui")]
    (QuickDrawerTab::AiCow, IconId::Snapshot, "AI & CoW"),
    #[cfg(not(feature = "ai-ui"))]
    (QuickDrawerTab::AiCow, IconId::Snapshot, "CoW & Guard"),
    (QuickDrawerTab::Notifications, IconId::Bell, "Notifications"),
    (QuickDrawerTab::Focus, IconId::Sliders, "Focus & Audio"),
];

struct DrawerGeometry {
    panel: Rect,
    rail: Rect,
    body: Rect,
    tabs: [Rect; 4],
    header: Rect,
}

impl Desktop {
    fn drawer_is_rendered(&self) -> bool {
        self.m92.active_overlay == ShellOverlayKind::QuickAccessDrawer
            || self.m92.drawer_slide_q16() > 0
    }

    fn compute_drawer_geometry(&self) -> Option<DrawerGeometry> {
        if !self.drawer_is_rendered() || self.width() == 0 || self.height() == 0 {
            return None;
        }
        let s = self.chrome_scale_pct();
        let work = self.work_area();
        let drawer_w = dp(QUICK_DRAWER_WIDTH_DP, s)
            .min(self.width().saturating_sub(dp(12, s)).max(dp(160, s)));
        let margin_y = dp(6, s);
        let drawer_h = work.h.saturating_sub(margin_y * 2).max(dp(160, s));
        let start_x = self.width() as i32;
        let end_x = (self.width() as i32).saturating_sub(drawer_w as i32);
        let x = lerp_q16(start_x, end_x, self.m92.drawer_slide_q16());
        let y = work.y + margin_y as i32;
        let panel = Rect::new(x, y, drawer_w, drawer_h);

        let rail_w = dp(RAIL_WIDTH_DP, s).min(drawer_w / 4);
        let rail = Rect::new(panel.x, panel.y, rail_w, panel.h);
        let pad = dp(12, s);
        let body = Rect::new(
            rail.right() + pad as i32,
            panel.y + pad as i32,
            panel.w.saturating_sub(rail_w + pad * 2),
            panel.h.saturating_sub(pad * 2),
        );

        let btn_sz = dp(34, s).min(rail_w.saturating_sub(dp(8, s)).max(16));
        let btn_x = rail.x + (rail.w.saturating_sub(btn_sz) / 2) as i32;
        let tab_gap = dp(10, s);
        let mut tabs = [Rect::default(); 4];
        for (i, slot) in tabs.iter_mut().enumerate() {
            let ty = rail.y + dp(14, s) as i32 + (i as i32) * (btn_sz + tab_gap) as i32;
            *slot = Rect::new(btn_x, ty, btn_sz, btn_sz);
        }
        let header = Rect::new(body.x, body.y, body.w, dp(24, s));

        Some(DrawerGeometry {
            panel,
            rail,
            body,
            tabs,
            header,
        })
    }

    /// Returns the animated outer rectangle of the Quick Access Drawer while open or sliding.
    pub fn quick_drawer_rect(&self) -> Option<Rect> {
        self.compute_drawer_geometry().map(|g| g.panel)
    }

    /// Returns the clickable icon tab rectangle on the Quick Access Drawer's left rail.
    pub fn quick_drawer_tab_rect(&self, tab: QuickDrawerTab) -> Option<Rect> {
        let g = self.compute_drawer_geometry()?;
        Some(g.tabs[tab as usize])
    }

    /// Returns the clickable rectangle of an interactive control inside the active Quick Access
    /// Drawer tab:
    /// - `Performance`: `"power_powersave"`, `"power_balanced"`, `"power_performance"`, `"perf_hud"`
    /// - `AiCow`: `"cow_snapshot"`, `"approvals"`, `"copilot"`
    /// - `Notifications`: `"clear_all"`
    /// - `Focus`: `"dnd"`, `"focus_ring"`, `"reduced_motion"`, `"vol_mute"`, `"vol_slider"`
    pub fn quick_drawer_item_rect(&self, id: &str) -> Option<Rect> {
        let g = self.compute_drawer_geometry()?;
        let s = self.chrome_scale_pct();
        let gap = dp(10, s);
        let top_y = g.header.bottom() + dp(12, s) as i32;
        let bx = g.body.x;
        let bw = g.body.w;

        match self.m92.drawer_tab {
            QuickDrawerTab::Performance => {
                // CPU bar (40dp) + gap + RAM bar (40dp) + gap + Profile lbl (18dp) + seg (32dp) + gap + HUD row (38dp)
                let bar_block = dp(40, s);
                let seg_y = top_y + ((bar_block + gap) * 2 + dp(20, s)) as i32;
                let seg_h = dp(32, s);
                let sgap = dp(4, s);
                let sw = bw.saturating_sub(sgap * 2) / 3;
                let sw3 = bw.saturating_sub(sgap * 2).saturating_sub(sw * 2);
                let hud_y = seg_y + (seg_h + gap + dp(4, s)) as i32;
                match id {
                    "power_powersave" => Some(Rect::new(bx, seg_y, sw, seg_h)),
                    "power_balanced" => Some(Rect::new(bx + (sw + sgap) as i32, seg_y, sw, seg_h)),
                    "power_performance" => {
                        Some(Rect::new(bx + ((sw + sgap) * 2) as i32, seg_y, sw3, seg_h))
                    }
                    "perf_hud" => Some(Rect::new(bx, hud_y, bw, dp(38, s))),
                    _ => None,
                }
            }
            QuickDrawerTab::AiCow => {
                let status_h = dp(46, s);
                let btn_h = dp(36, s);
                let snap_y = top_y + (status_h + gap) as i32;
                let appr_y = snap_y + (btn_h + gap) as i32;
                #[cfg(feature = "ai-ui")]
                let copilot_y = appr_y + (dp(44, s) + gap) as i32;
                match id {
                    "cow_snapshot" => Some(Rect::new(bx, snap_y, bw, btn_h)),
                    "approvals" => Some(Rect::new(bx, appr_y, bw, dp(44, s))),
                    #[cfg(feature = "ai-ui")]
                    "copilot" => Some(Rect::new(bx, copilot_y, bw, btn_h)),
                    _ => None,
                }
            }
            QuickDrawerTab::Notifications => match id {
                "clear_all" => {
                    let cw = dp(76, s).min(bw / 2);
                    Some(Rect::new(
                        g.header.right() - cw as i32,
                        g.header.y,
                        cw,
                        g.header.h,
                    ))
                }
                _ => None,
            },
            QuickDrawerTab::Focus => {
                let row_h = dp(38, s);
                let dnd_y = top_y;
                let ring_y = dnd_y + (row_h + gap) as i32;
                let rm_y = ring_y + (row_h + gap) as i32;
                let audio_lbl_y = rm_y + (row_h + gap + dp(4, s)) as i32;
                let vol_y = audio_lbl_y + dp(20, s) as i32;
                let vol_h = dp(32, s);
                let mute_w = dp(32, s);
                let vgap = dp(8, s);
                match id {
                    "dnd" => Some(Rect::new(bx, dnd_y, bw, row_h)),
                    "focus_ring" => Some(Rect::new(bx, ring_y, bw, row_h)),
                    "reduced_motion" => Some(Rect::new(bx, rm_y, bw, row_h)),
                    "vol_mute" => Some(Rect::new(bx, vol_y, mute_w, vol_h)),
                    "vol_slider" => Some(Rect::new(
                        bx + (mute_w + vgap) as i32,
                        vol_y,
                        bw.saturating_sub(mute_w + vgap).max(16),
                        vol_h,
                    )),
                    _ => None,
                }
            }
        }
    }

    /// Returns the bounding rectangle of the corner Mini Performance HUD pill when enabled.
    pub fn mini_perf_hud_rect(&self) -> Option<Rect> {
        if !self.m92.perf_hud_enabled || self.width() == 0 || self.height() == 0 {
            return None;
        }
        let s = self.chrome_scale_pct();
        let work = self.work_area();
        let text = self.format_mini_perf_text();
        let fpx = dp(11, s);
        let (tw, _) =
            self.typography
                .measure_text_weighted(FontFamily::Sans, FontWeight::Medium, fpx, &text);
        let pw = (tw + dp(28, s)).min(work.w.saturating_sub(dp(16, s)));
        let ph = dp(26, s);
        let margin = dp(10, s);
        // Shift left of the sliding Quick Access Drawer so the HUD never collides with it.
        let right_edge = self
            .quick_drawer_rect()
            .map_or(self.width() as i32, |d| d.x)
            .min(self.width() as i32);
        let x = (right_edge - pw as i32 - margin as i32).max(work.x + dp(6, s) as i32);
        let y = work.y + dp(8, s) as i32;
        Some(Rect::new(x, y, pw, ph))
    }

    fn format_mini_perf_text(&self) -> String {
        let t = self.m92.telemetry;
        format!(
            "CPU {:>2}%  RAM {:>2}%  {:>2} FPS",
            t.cpu_pct.min(100),
            t.ram_pct.min(100),
            t.fps
        )
    }

    pub(super) fn render_mini_perf_hud(&mut self) {
        let Some(rect) = self.mini_perf_hud_rect() else {
            return;
        };
        let s = self.chrome_scale_pct();
        let pal = self.shell_palette();
        let clip = self.surface.bounds();
        draw_frosted_card(self, rect, dp(10, s), ShadowElevation::Card);
        let dot_r = dp(3, s).max(2);
        let dot_c = if self.m92.telemetry.cpu_pct >= 85 {
            pal.danger
        } else if self.m92.telemetry.cpu_pct >= 60 {
            pal.warn
        } else {
            pal.telemetry_cyan
        };
        fill_circle(
            &mut self.surface,
            rect.x + dp(10, s) as i32,
            rect.y + (rect.h / 2) as i32,
            dot_r,
            dot_c,
            clip,
        );
        let text = self.format_mini_perf_text();
        draw_vcentered(
            self,
            rect,
            rect.x + dp(18, s) as i32,
            FontWeight::Medium,
            dp(11, s),
            pal.text_primary,
            &text,
        );
    }

    pub(super) fn render_quick_drawer(&mut self) {
        let Some(g) = self.compute_drawer_geometry() else {
            return;
        };
        let s = self.chrome_scale_pct();
        let pal = self.shell_palette();
        let clip = self.surface.bounds();
        let r = dp(16, s);
        draw_glass_surface(
            self,
            g.panel,
            [r, 0, 0, r],
            Some(ShadowElevation::Floating),
            &pal,
        );
        // Subtle separator between left icon rail and main pane.
        self.surface.fill_rect(
            Rect::new(
                g.rail.right(),
                g.panel.y + dp(10, s) as i32,
                dp(1, s),
                g.panel.h.saturating_sub(dp(20, s)),
            ),
            pal.glass_border,
        );

        let (px, py) = (self.pointer.x, self.pointer.y);
        for (idx, &(tab, icon, _)) in DRAWER_TABS.iter().enumerate() {
            let tr = g.tabs[idx];
            let active = self.m92.drawer_tab == tab;
            let hov = tr.contains_point(px, py);
            if active || hov {
                let bg = if active {
                    pal.accent_subtle
                } else {
                    pal.capsule_hover
                };
                fill_rounded_rect_clipped(&mut self.surface, tr, dp(8, s), bg, clip);
            }
            if active {
                fill_rounded_rect_clipped(
                    &mut self.surface,
                    Rect::new(
                        g.rail.x + 2,
                        tr.y + dp(6, s) as i32,
                        dp(3, s),
                        tr.h.saturating_sub(dp(12, s)),
                    ),
                    2,
                    pal.accent,
                    clip,
                );
            }
            let fg = if active {
                pal.accent
            } else if hov {
                pal.text_primary
            } else {
                pal.text_secondary
            };
            draw_centered_icon(self, tr, icon, dp(16, s), fg);
            if tab == QuickDrawerTab::Notifications && !self.m92.notification_inbox.is_empty() {
                fill_circle(
                    &mut self.surface,
                    tr.right() - dp(6, s) as i32,
                    tr.y + dp(6, s) as i32,
                    dp(3, s).max(2),
                    pal.accent,
                    clip,
                );
            }
        }

        let title = DRAWER_TABS[self.m92.drawer_tab as usize].2;
        draw_vcentered(
            self,
            g.header,
            g.header.x,
            FontWeight::Bold,
            dp(14, s),
            pal.text_primary,
            title,
        );

        match self.m92.drawer_tab {
            QuickDrawerTab::Performance => self.render_drawer_performance(&g, &pal),
            QuickDrawerTab::AiCow => self.render_drawer_ai_cow(&g, &pal),
            QuickDrawerTab::Notifications => self.render_drawer_notifications(&g, &pal),
            QuickDrawerTab::Focus => self.render_drawer_focus(&g, &pal),
        }
        if (self.focus_visible || self.a11y.high_contrast)
            && let Some(r) = self
                .quick_drawer_focused_item()
                .and_then(|id| self.quick_drawer_focus_rect(id))
        {
            let clip = self.surface.bounds();
            let ring_scale = self.chrome_scale_pct().min(u32::from(u16::MAX)) as u16;
            super::a11y::draw_focus_ring(
                &mut self.surface,
                r,
                clip,
                pal.accent,
                self.a11y,
                ring_scale,
            );
        }
    }

    fn render_drawer_performance(&mut self, g: &DrawerGeometry, pal: &ShellPalette) {
        let s = self.chrome_scale_pct();
        let clip = self.surface.bounds();
        let gap = dp(10, s);
        let top_y = g.header.bottom() + dp(12, s) as i32;
        let bar_h = dp(40, s);
        let t = self.m92.telemetry;

        self.draw_telemetry_meter(
            Rect::new(g.body.x, top_y, g.body.w, bar_h),
            "CPU Usage",
            t.cpu_pct,
            if t.cpu_pct >= 85 {
                pal.danger
            } else if t.cpu_pct >= 60 {
                pal.warn
            } else {
                pal.telemetry_cyan
            },
            pal,
        );
        self.draw_telemetry_meter(
            Rect::new(g.body.x, top_y + (bar_h + gap) as i32, g.body.w, bar_h),
            "Memory (RAM)",
            t.ram_pct,
            if t.ram_pct >= 85 {
                pal.danger
            } else {
                pal.accent
            },
            pal,
        );

        let prof_lbl_y = top_y + ((bar_block_stride(bar_h, gap)) * 2) as i32;
        draw_vcentered(
            self,
            Rect::new(g.body.x, prof_lbl_y, g.body.w, dp(18, s)),
            g.body.x,
            FontWeight::Medium,
            dp(11, s),
            pal.text_secondary,
            "Power Profile",
        );

        let (px, py) = (self.pointer.x, self.pointer.y);
        for (id, prof, lbl) in [
            ("power_powersave", PowerProfile::Powersave, "Powersave"),
            ("power_balanced", PowerProfile::Balanced, "Balanced"),
            (
                "power_performance",
                PowerProfile::Performance,
                "Performance",
            ),
        ] {
            if let Some(r) = self.quick_drawer_item_rect(id) {
                let active = t.power_profile == prof;
                let hov = r.contains_point(px, py);
                let bg = if active {
                    pal.accent
                } else if hov {
                    pal.capsule_hover
                } else {
                    pal.capsule_bg
                };
                fill_rounded_rect_clipped(&mut self.surface, r, dp(8, s), bg, clip);
                if !active {
                    stroke_rounded_rect(&mut self.surface, r, dp(8, s), 1, pal.glass_border, clip);
                }
                let fpx = dp(10, s);
                let (lw, _) = self.typography.measure_text(FontFamily::Sans, fpx, lbl);
                draw_vcentered(
                    self,
                    r,
                    r.x + (r.w.saturating_sub(lw) / 2) as i32,
                    if active {
                        FontWeight::Bold
                    } else {
                        FontWeight::Medium
                    },
                    fpx,
                    if active {
                        Color::WHITE
                    } else {
                        pal.text_primary
                    },
                    lbl,
                );
            }
        }

        if let Some(hud_r) = self.quick_drawer_item_rect("perf_hud") {
            self.draw_drawer_toggle_row(
                hud_r,
                "Mini Performance HUD",
                self.m92.perf_hud_enabled,
                pal,
            );
        }
    }

    fn render_drawer_ai_cow(&mut self, g: &DrawerGeometry, pal: &ShellPalette) {
        let s = self.chrome_scale_pct();
        let clip = self.surface.bounds();
        let top_y = g.header.bottom() + dp(12, s) as i32;
        let status_r = Rect::new(g.body.x, top_y, g.body.w, dp(46, s));
        fill_rounded_rect_clipped(&mut self.surface, status_r, dp(10, s), pal.capsule_bg, clip);
        stroke_rounded_rect(
            &mut self.surface,
            status_r,
            dp(10, s),
            1,
            pal.glass_border,
            clip,
        );
        let healthy = self.m92.telemetry.cow_healthy;
        draw_centered_icon(
            self,
            Rect::new(
                status_r.x + dp(8, s) as i32,
                status_r.y,
                dp(24, s),
                status_r.h,
            ),
            IconId::Snapshot,
            dp(16, s),
            if healthy { pal.success } else { pal.danger },
        );
        draw_text_w(
            &mut self.surface,
            &mut self.typography,
            FontWeight::Bold,
            dp(12, s),
            status_r.x + dp(38, s) as i32,
            status_r.y + dp(8, s) as i32,
            pal.text_primary,
            "CoW Branch Status",
            Some(status_r),
        );
        draw_text_w(
            &mut self.surface,
            &mut self.typography,
            FontWeight::Medium,
            dp(11, s),
            status_r.x + dp(38, s) as i32,
            status_r.y + dp(25, s) as i32,
            if healthy { pal.success } else { pal.danger },
            if healthy { "Healthy" } else { "Degraded" },
            Some(status_r),
        );

        let (px, py) = (self.pointer.x, self.pointer.y);
        if let Some(snap_r) = self.quick_drawer_item_rect("cow_snapshot") {
            let hov = snap_r.contains_point(px, py);
            fill_rounded_rect_clipped(
                &mut self.surface,
                snap_r,
                dp(9, s),
                if hov { pal.accent_hover } else { pal.accent },
                clip,
            );
            draw_centered_icon(
                self,
                Rect::new(snap_r.x + dp(10, s) as i32, snap_r.y, dp(18, s), snap_r.h),
                IconId::Snapshot,
                dp(15, s),
                Color::WHITE,
            );
            draw_vcentered(
                self,
                snap_r,
                snap_r.x + dp(34, s) as i32,
                FontWeight::Bold,
                dp(12, s),
                Color::WHITE,
                "CoW Snapshot Now",
            );
        }

        if let Some(appr_r) = self.quick_drawer_item_rect("approvals") {
            let hov = appr_r.contains_point(px, py);
            let bg = if hov {
                pal.accent_subtle
            } else {
                pal.capsule_bg
            };
            fill_rounded_rect_clipped(&mut self.surface, appr_r, dp(10, s), bg, clip);
            stroke_rounded_rect(
                &mut self.surface,
                appr_r,
                dp(10, s),
                1,
                if hov { pal.accent } else { pal.glass_border },
                clip,
            );
            draw_centered_icon(
                self,
                Rect::new(appr_r.x + dp(10, s) as i32, appr_r.y, dp(20, s), appr_r.h),
                IconId::ShieldCheck,
                dp(16, s),
                pal.accent,
            );
            draw_vcentered(
                self,
                appr_r,
                appr_r.x + dp(36, s) as i32,
                FontWeight::Medium,
                dp(12, s),
                pal.text_primary,
                "Pending Approvals",
            );
            let pending = self.m92.telemetry.pending_approvals;
            let badge = format!("{pending}");
            let bw = dp(26, s);
            let bh = dp(20, s);
            let br = Rect::new(
                appr_r.right() - (bw + dp(10, s)) as i32,
                appr_r.y + (appr_r.h.saturating_sub(bh) / 2) as i32,
                bw,
                bh,
            );
            fill_rounded_rect_clipped(
                &mut self.surface,
                br,
                dp(10, s),
                if pending > 0 {
                    pal.warn
                } else {
                    pal.capsule_hover
                },
                clip,
            );
            let (tw, _) = self
                .typography
                .measure_text(FontFamily::Sans, dp(11, s), &badge);
            draw_vcentered(
                self,
                br,
                br.x + (br.w.saturating_sub(tw) / 2) as i32,
                FontWeight::Bold,
                dp(11, s),
                if pending > 0 {
                    Color::BLACK
                } else {
                    pal.text_secondary
                },
                &badge,
            );
        }

        #[cfg(feature = "ai-ui")]
        if let Some(cop_r) = self.quick_drawer_item_rect("copilot") {
            let hov = cop_r.contains_point(px, py);
            let bg = if hov {
                pal.accent_subtle
            } else {
                pal.capsule_bg
            };
            fill_rounded_rect_clipped(&mut self.surface, cop_r, dp(9, s), bg, clip);
            stroke_rounded_rect(
                &mut self.surface,
                cop_r,
                dp(9, s),
                1,
                if hov { pal.accent } else { pal.glass_border },
                clip,
            );
            draw_centered_icon(
                self,
                Rect::new(cop_r.x + dp(10, s) as i32, cop_r.y, dp(20, s), cop_r.h),
                IconId::Copilot,
                dp(16, s),
                pal.telemetry_cyan,
            );
            draw_vcentered(
                self,
                cop_r,
                cop_r.x + dp(36, s) as i32,
                FontWeight::Medium,
                dp(12, s),
                pal.text_primary,
                "Open AI Copilot",
            );
        }
    }

    fn render_drawer_notifications(&mut self, g: &DrawerGeometry, pal: &ShellPalette) {
        let s = self.chrome_scale_pct();
        let clip = self.surface.bounds();
        let (px, py) = (self.pointer.x, self.pointer.y);

        if let Some(clr_r) = self.quick_drawer_item_rect("clear_all") {
            let hov = clr_r.contains_point(px, py);
            fill_rounded_rect_clipped(
                &mut self.surface,
                clr_r,
                dp(6, s),
                if hov {
                    pal.accent_subtle
                } else {
                    pal.capsule_bg
                },
                clip,
            );
            let fpx = dp(11, s);
            let (lw, _) = self
                .typography
                .measure_text(FontFamily::Sans, fpx, "Clear All");
            draw_vcentered(
                self,
                clr_r,
                clr_r.x + (clr_r.w.saturating_sub(lw) / 2) as i32,
                FontWeight::Medium,
                fpx,
                if hov { pal.accent } else { pal.text_secondary },
                "Clear All",
            );
        }

        let top_y = g.header.bottom() + dp(12, s) as i32;
        if self.m92.notification_inbox.is_empty() {
            let empty_r = Rect::new(g.body.x, top_y + dp(24, s) as i32, g.body.w, dp(64, s));
            draw_centered_icon(
                self,
                Rect::new(empty_r.x, empty_r.y, empty_r.w, dp(28, s)),
                IconId::Bell,
                dp(22, s),
                pal.text_muted,
            );
            let msg = "No notifications";
            let (mw, _) = self
                .typography
                .measure_text(FontFamily::Sans, dp(12, s), msg);
            draw_text_w(
                &mut self.surface,
                &mut self.typography,
                FontWeight::Regular,
                dp(12, s),
                empty_r.x + (empty_r.w.saturating_sub(mw) / 2) as i32,
                empty_r.y + dp(34, s) as i32,
                pal.text_muted,
                msg,
                Some(empty_r),
            );
            return;
        }

        let notes: Vec<(String, String)> = self
            .m92
            .notification_inbox
            .iter()
            .map(|n| (n.title.clone(), n.body.clone()))
            .collect();
        let card_h = dp(50, s);
        let gap = dp(8, s);
        let mut cy = top_y;
        for (title, body) in notes {
            if cy + card_h as i32 > g.body.bottom() {
                break;
            }
            let cr = Rect::new(g.body.x, cy, g.body.w, card_h);
            fill_rounded_rect_clipped(&mut self.surface, cr, dp(9, s), pal.capsule_bg, clip);
            stroke_rounded_rect(&mut self.surface, cr, dp(9, s), 1, pal.glass_border, clip);
            fill_rounded_rect_clipped(
                &mut self.surface,
                Rect::new(cr.x + 3, cr.y + 8, dp(3, s), cr.h.saturating_sub(16)),
                2,
                pal.accent,
                clip,
            );
            let tc = Rect::new(
                cr.x + dp(12, s) as i32,
                cr.y,
                cr.w.saturating_sub(dp(18, s)),
                cr.h,
            );
            draw_text_w(
                &mut self.surface,
                &mut self.typography,
                FontWeight::Bold,
                dp(12, s),
                tc.x,
                cr.y + dp(7, s) as i32,
                pal.text_primary,
                &title,
                Some(tc),
            );
            draw_text_w(
                &mut self.surface,
                &mut self.typography,
                FontWeight::Regular,
                dp(11, s),
                tc.x,
                cr.y + dp(26, s) as i32,
                pal.text_secondary,
                &body,
                Some(tc),
            );
            cy += (card_h + gap) as i32;
        }
    }

    fn render_drawer_focus(&mut self, g: &DrawerGeometry, pal: &ShellPalette) {
        let s = self.chrome_scale_pct();
        if let Some(r) = self.quick_drawer_item_rect("dnd") {
            self.draw_drawer_toggle_row(r, "Do Not Disturb", self.m92.do_not_disturb, pal);
        }
        if let Some(r) = self.quick_drawer_item_rect("focus_ring") {
            self.draw_drawer_toggle_row(r, "Focus Ring", self.a11y.focus_ring, pal);
        }
        if let Some(r) = self.quick_drawer_item_rect("reduced_motion") {
            self.draw_drawer_toggle_row(r, "Reduced Motion", self.m92.reduced_motion, pal);
        }
        if let (Some(mute_r), Some(slider_r)) = (
            self.quick_drawer_item_rect("vol_mute"),
            self.quick_drawer_item_rect("vol_slider"),
        ) {
            let lbl_r = Rect::new(g.body.x, mute_r.y - dp(20, s) as i32, g.body.w, dp(18, s));
            draw_vcentered(
                self,
                lbl_r,
                lbl_r.x,
                FontWeight::Medium,
                dp(11, s),
                pal.text_secondary,
                "Quick Audio",
            );
            let pct_s = if self.volume_pct == 0 {
                String::from("Muted")
            } else {
                format!("{}%", self.volume_pct)
            };
            let (pw, _) = self
                .typography
                .measure_text(FontFamily::Sans, dp(11, s), &pct_s);
            draw_vcentered(
                self,
                lbl_r,
                lbl_r.right() - pw as i32,
                FontWeight::Bold,
                dp(11, s),
                if self.volume_pct == 0 {
                    pal.danger
                } else {
                    pal.text_primary
                },
                &pct_s,
            );
            self.draw_volume_bar_row(mute_r, slider_r, pal);
        }
    }

    fn draw_telemetry_meter(
        &mut self,
        rect: Rect,
        label: &str,
        pct: u8,
        fill_c: Color,
        pal: &ShellPalette,
    ) {
        let s = self.chrome_scale_pct();
        let clip = self.surface.bounds();
        let clamped = pct.min(100);
        let lbl_r = Rect::new(rect.x, rect.y, rect.w, dp(18, s));
        draw_vcentered(
            self,
            lbl_r,
            lbl_r.x,
            FontWeight::Medium,
            dp(11, s),
            pal.text_secondary,
            label,
        );
        let pct_s = format!("{clamped}%");
        let (pw, _) = self.typography.measure_text_weighted(
            FontFamily::Sans,
            FontWeight::Bold,
            dp(11, s),
            &pct_s,
        );
        draw_vcentered(
            self,
            lbl_r,
            lbl_r.right() - pw as i32,
            FontWeight::Bold,
            dp(11, s),
            pal.text_primary,
            &pct_s,
        );
        let bar_h = dp(10, s).max(4);
        let track = Rect::new(rect.x, rect.y + dp(24, s) as i32, rect.w, bar_h);
        let r = bar_h / 2;
        fill_rounded_rect_clipped(&mut self.surface, track, r, pal.capsule_bg, clip);
        stroke_rounded_rect(&mut self.surface, track, r, 1, pal.glass_border, clip);
        let fw = (track.w.saturating_mul(u32::from(clamped))) / 100;
        if fw > 0 {
            fill_rounded_rect_clipped(
                &mut self.surface,
                Rect::new(track.x, track.y, fw, track.h),
                r,
                fill_c,
                clip,
            );
        }
    }

    fn draw_drawer_toggle_row(&mut self, rect: Rect, label: &str, on: bool, pal: &ShellPalette) {
        let s = self.chrome_scale_pct();
        let clip = self.surface.bounds();
        let hov = rect.contains_point(self.pointer.x, self.pointer.y);
        let bg = if hov {
            pal.capsule_hover
        } else {
            pal.capsule_bg
        };
        fill_rounded_rect_clipped(&mut self.surface, rect, dp(9, s), bg, clip);
        stroke_rounded_rect(
            &mut self.surface,
            rect,
            dp(9, s),
            dp(1, s),
            pal.glass_border,
            clip,
        );
        draw_vcentered(
            self,
            rect,
            rect.x + dp(10, s) as i32,
            FontWeight::Medium,
            dp(12, s),
            pal.text_primary,
            label,
        );
        let sw_w = dp(36, s);
        let sw_h = dp(20, s);
        let sw = Rect::new(
            rect.right() - (sw_w + dp(10, s)) as i32,
            rect.y + (rect.h.saturating_sub(sw_h) / 2) as i32,
            sw_w,
            sw_h,
        );
        let sw_r = sw_h / 2;
        fill_rounded_rect_clipped(
            &mut self.surface,
            sw,
            sw_r,
            if on { pal.accent } else { pal.border_inactive },
            clip,
        );
        let kr = sw_h.saturating_sub(6) / 2;
        let kx = if on {
            sw.right() - (kr + 3) as i32
        } else {
            sw.x + (kr + 3) as i32
        };
        fill_circle(
            &mut self.surface,
            kx,
            sw.y + (sw.h / 2) as i32,
            kr.max(2),
            Color::WHITE,
            clip,
        );
    }

    pub(crate) fn handle_quick_drawer_click(
        &mut self,
        px: i32,
        py: i32,
        outcomes: &mut Vec<DesktopOutcome>,
    ) -> bool {
        if self.m92.active_overlay != ShellOverlayKind::QuickAccessDrawer {
            return false;
        }
        let Some(g) = self.compute_drawer_geometry() else {
            return false;
        };
        if !g.panel.contains_point(px, py) {
            self.set_shell_overlay(ShellOverlayKind::None);
            return true;
        }
        for (idx, &(tab, _, _)) in DRAWER_TABS.iter().enumerate() {
            if g.tabs[idx].contains_point(px, py) {
                self.set_drawer_tab(tab);
                return true;
            }
        }
        match self.m92.drawer_tab {
            QuickDrawerTab::Performance => {
                for (id, prof) in [
                    ("power_powersave", PowerProfile::Powersave),
                    ("power_balanced", PowerProfile::Balanced),
                    ("power_performance", PowerProfile::Performance),
                ] {
                    if self
                        .quick_drawer_item_rect(id)
                        .is_some_and(|r| r.contains_point(px, py))
                    {
                        self.m92.telemetry.power_profile = prof;
                        self.mark_full_dirty();
                        outcomes.push(DesktopOutcome::LaunchRequested(format!(
                            "power_mode:{}",
                            prof.as_str()
                        )));
                        return true;
                    }
                }
                if self
                    .quick_drawer_item_rect("perf_hud")
                    .is_some_and(|r| r.contains_point(px, py))
                {
                    self.set_perf_hud_enabled(!self.m92.perf_hud_enabled);
                }
            }
            QuickDrawerTab::AiCow => {
                if self
                    .quick_drawer_item_rect("cow_snapshot")
                    .is_some_and(|r| r.contains_point(px, py))
                {
                    outcomes.push(DesktopOutcome::LaunchRequested(String::from(
                        "cow_snapshot",
                    )));
                } else if self
                    .quick_drawer_item_rect("approvals")
                    .is_some_and(|r| r.contains_point(px, py))
                {
                    outcomes.push(DesktopOutcome::LaunchRequested(String::from("guard")));
                } else {
                    #[cfg(feature = "ai-ui")]
                    if self
                        .quick_drawer_item_rect("copilot")
                        .is_some_and(|r| r.contains_point(px, py))
                    {
                        outcomes.push(DesktopOutcome::LaunchRequested(String::from("ai")));
                    }
                }
            }
            QuickDrawerTab::Notifications => {
                if self
                    .quick_drawer_item_rect("clear_all")
                    .is_some_and(|r| r.contains_point(px, py))
                {
                    self.clear_notification_inbox();
                }
            }
            QuickDrawerTab::Focus => {
                if self
                    .quick_drawer_item_rect("dnd")
                    .is_some_and(|r| r.contains_point(px, py))
                {
                    self.set_do_not_disturb(!self.m92.do_not_disturb);
                } else if self
                    .quick_drawer_item_rect("focus_ring")
                    .is_some_and(|r| r.contains_point(px, py))
                {
                    self.a11y.focus_ring = !self.a11y.focus_ring;
                    self.mark_full_dirty();
                } else if self
                    .quick_drawer_item_rect("reduced_motion")
                    .is_some_and(|r| r.contains_point(px, py))
                {
                    self.set_reduced_motion(!self.m92.reduced_motion);
                } else if self
                    .quick_drawer_item_rect("vol_mute")
                    .is_some_and(|r| r.contains_point(px, py))
                {
                    self.toggle_volume_mute(outcomes);
                } else if let Some(sr) = self.quick_drawer_item_rect("vol_slider")
                    && sr.contains_point(px, py)
                {
                    self.drag = Some(DragMode::VolumeSlider { is_drawer: true });
                    self.apply_volume_slider_x(sr, px, outcomes);
                }
            }
        }
        true
    }

    /// Returns the ordered keyboard focus IDs for the active Quick Access Drawer tab (`#284`).
    pub const fn quick_drawer_focus_ids(&self) -> &'static [&'static str] {
        crate::a11y_boot::quick_drawer_focus_ids_for_tab(self.m92.drawer_tab)
    }

    /// Returns the currently keyboard-focused Quick Access Drawer item identifier, if any.
    pub fn quick_drawer_focused_item(&self) -> Option<&'static str> {
        (self.m92.active_overlay == ShellOverlayKind::QuickAccessDrawer)
            .then(|| {
                self.m92
                    .overlay_focus_idx
                    .and_then(|i| self.quick_drawer_focus_ids().get(i).copied())
            })
            .flatten()
    }

    pub(crate) fn quick_drawer_focus_rect(&self, id: &str) -> Option<Rect> {
        match id {
            "tab_performance" => self.quick_drawer_tab_rect(QuickDrawerTab::Performance),
            "tab_ai_cow" => self.quick_drawer_tab_rect(QuickDrawerTab::AiCow),
            "tab_notifications" => self.quick_drawer_tab_rect(QuickDrawerTab::Notifications),
            "tab_focus" => self.quick_drawer_tab_rect(QuickDrawerTab::Focus),
            _ => self.quick_drawer_item_rect(id),
        }
    }

    pub(super) fn handle_quick_drawer_key(
        &mut self,
        kind: KeyKind,
        out: &mut Vec<DesktopOutcome>,
    ) -> bool {
        let items = self.quick_drawer_focus_ids();
        crate::a11y_boot::step_overlay_key(self, kind, true, items, out)
    }

    /// Applies a typed [`FocusProfileMode`] alongside the Quick Drawer Do Not Disturb toggle.
    pub fn set_focus_profile_mode(&mut self, mode: FocusProfileMode) {
        self.set_do_not_disturb(!matches!(mode, FocusProfileMode::Available));
    }

    /// Returns `true` unconditionally for critical warnings, `ADR-0007` Trusted System Prompts,
    /// and accessibility signals; routine notices bypass only when Do Not Disturb is off.
    pub const fn should_bypass_focus(&self, is_critical_or_trusted_or_a11y: bool) -> bool {
        is_critical_or_trusted_or_a11y || !self.m92.do_not_disturb
    }

    /// Wipes private notification previews from toasts and the Quick Drawer inbox on lock.
    pub fn clear_private_previews_on_lock(&mut self) {
        let had = !self.notifications.is_empty() || !self.m92.notification_inbox.is_empty();
        for mut n in self
            .notifications
            .drain(..)
            .chain(self.m92.notification_inbox.drain(..))
        {
            crate::universal_clipboard::wipe_string_buffer(&mut n.title);
            crate::universal_clipboard::wipe_string_buffer(&mut n.body);
        }
        if self.m92.active_overlay == ShellOverlayKind::QuickAccessDrawer {
            self.set_shell_overlay(ShellOverlayKind::None);
        }
        if had {
            self.mark_full_dirty();
        }
    }
}

const fn bar_block_stride(bar_h: u32, gap: u32) -> u32 {
    bar_h + gap
}
