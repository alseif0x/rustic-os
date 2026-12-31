// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 frosted glass Control Center popover (`320dp`) and Floating Clipboard History
//! (`Super+V`, up to 8 entries) (`M92`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::color::Color;
use crate::draw::{fill_circle, fill_rounded_rect_clipped, stroke_rounded_rect};
use crate::glyph_atlas::{FontFamily, FontWeight};
use crate::icons::IconId;
use crate::input::{KeyKind, Keymap};
use crate::shadow::ShadowElevation;
use crate::surface::Rect;

use super::render::{draw_frosted_card, draw_text_w, draw_vcentered};
use super::shell_bar_draw::draw_centered_icon;
use super::shell_theme::{ShellLayoutMode, ShellPalette, dp};
use super::{
    Desktop, DesktopOutcome, DragMode, MAX_CLIPBOARD_HISTORY, ShellOverlayKind, ThemeMode,
};

pub const CONTROL_CENTER_WIDTH_DP: u32 = 320;
pub const CLIPBOARD_POPUP_WIDTH_DP: u32 = 320;
pub use crate::a11y_boot::CONTROL_CENTER_FOCUS_IDS;

struct ControlCenterLayout {
    card: Rect,
    header: Rect,
    network: Rect,
    bluetooth: Rect,
    ssh: Rect,
    theme: Rect,
    vol_header: Rect,
    vol_mute: Rect,
    vol_slider: Rect,
    keymap: Rect,
    eject_usb: Rect,
    lock: Rect,
    reboot: Rect,
    power: Rect,
}

impl Desktop {
    fn compute_control_center_layout(&self) -> Option<ControlCenterLayout> {
        if self.m92.active_overlay != ShellOverlayKind::ControlCenter {
            return None;
        }
        let s = u32::from(self.scale_pct);
        let pad = dp(12, s);
        let gap = dp(8, s);
        let hdr_h = dp(22, s);
        let tile_h = dp(44, s);
        let vol_hdr_h = dp(18, s);
        let vol_row_h = dp(28, s);
        let util_h = dp(34, s);
        let foot_h = dp(34, s);

        let total_h = pad * 2
            + hdr_h
            + gap
            + tile_h * 2
            + gap
            + gap
            + vol_hdr_h
            + dp(4, s)
            + vol_row_h
            + gap
            + util_h
            + gap
            + dp(1, s)
            + gap
            + foot_h;
        let w = dp(CONTROL_CENTER_WIDTH_DP, s).min(self.width().saturating_sub(dp(16, s)).max(160));
        let h = total_h.min(self.height().saturating_sub(dp(16, s)).max(120));
        let margin = dp(10, s);
        let x = self.width().saturating_sub(w + margin) as i32;
        let y = if self.shell_config.layout_mode == ShellLayoutMode::FloatingDock {
            let anchor_b = self
                .top_bar_rect()
                .map_or(self.work_area().y, |r| r.bottom());
            anchor_b
                .saturating_add(dp(6, s) as i32)
                .min(self.height().saturating_sub(h + 4) as i32)
                .max(4)
        } else {
            let anchor_y = self.dock_rect().map_or(self.height() as i32, |r| r.y);
            anchor_y.saturating_sub(h as i32 + dp(6, s) as i32).max(4)
        };
        let card = Rect::new(x, y, w, h);
        let ix = card.x + pad as i32;
        let iw = card.w.saturating_sub(pad * 2);
        let mut cy = card.y + pad as i32;

        let header = Rect::new(ix, cy, iw, hdr_h);
        cy += (hdr_h + gap) as i32;

        let tw = iw.saturating_sub(gap) / 2;
        let tw_r = iw.saturating_sub(gap).saturating_sub(tw);
        let network = Rect::new(ix, cy, tw, tile_h);
        let bluetooth = Rect::new(ix + (tw + gap) as i32, cy, tw_r, tile_h);
        cy += (tile_h + gap) as i32;

        let ssh = Rect::new(ix, cy, tw, tile_h);
        let theme = Rect::new(ix + (tw + gap) as i32, cy, tw_r, tile_h);
        cy += (tile_h + gap) as i32;

        let vol_header = Rect::new(ix, cy, iw, vol_hdr_h);
        cy += (vol_hdr_h + dp(4, s)) as i32;

        let mute_w = dp(32, s);
        let vol_mute = Rect::new(ix, cy, mute_w, vol_row_h);
        let vol_slider = Rect::new(
            ix + (mute_w + gap) as i32,
            cy,
            iw.saturating_sub(mute_w + gap).max(16),
            vol_row_h,
        );
        cy += (vol_row_h + gap) as i32;

        let keymap = Rect::new(ix, cy, tw, util_h);
        let eject_usb = Rect::new(ix + (tw + gap) as i32, cy, tw_r, util_h);
        cy += (util_h + gap + dp(1, s) + gap) as i32;

        let fgap = dp(6, s);
        let fw = iw.saturating_sub(fgap * 2) / 3;
        let fw3 = iw.saturating_sub(fgap * 2).saturating_sub(fw * 2);
        let lock = Rect::new(ix, cy, fw, foot_h);
        let reboot = Rect::new(ix + (fw + fgap) as i32, cy, fw, foot_h);
        let power = Rect::new(ix + ((fw + fgap) * 2) as i32, cy, fw3, foot_h);

        Some(ControlCenterLayout {
            card,
            header,
            network,
            bluetooth,
            ssh,
            theme,
            vol_header,
            vol_mute,
            vol_slider,
            keymap,
            eject_usb,
            lock,
            reboot,
            power,
        })
    }

    /// Returns the outer bounding rectangle of the frosted Control Center popover when open.
    pub fn control_center_rect(&self) -> Option<Rect> {
        self.compute_control_center_layout().map(|l| l.card)
    }

    /// Returns the interactive rectangle for a Control Center item:
    /// `"network"`, `"bluetooth"`, `"ssh"`, `"theme"`, `"vol_mute"`, `"vol_slider"`,
    /// `"keymap"`, `"eject_usb"`, `"lock"`, `"reboot"`, or `"power"`.
    pub fn control_center_item_rect(&self, id: &str) -> Option<Rect> {
        let l = self.compute_control_center_layout()?;
        match id {
            "network" => Some(l.network),
            "bluetooth" => Some(l.bluetooth),
            "ssh" => Some(l.ssh),
            "theme" => Some(l.theme),
            "vol_mute" => Some(l.vol_mute),
            "vol_slider" => Some(l.vol_slider),
            "keymap" => Some(l.keymap),
            "eject_usb" => Some(l.eject_usb),
            "lock" => Some(l.lock),
            "reboot" => Some(l.reboot),
            "power" => Some(l.power),
            _ => None,
        }
    }

    pub(super) fn render_control_center(&mut self) {
        let Some(l) = self.compute_control_center_layout() else {
            return;
        };
        let s = u32::from(self.scale_pct);
        let pal = self.shell_palette();
        let clip = self.surface.bounds();
        let (px, py) = (self.pointer.x, self.pointer.y);

        draw_frosted_card(self, l.card, dp(16, s), ShadowElevation::Floating);
        draw_centered_icon(
            self,
            Rect::new(l.header.x, l.header.y, dp(16, s), l.header.h),
            IconId::Sliders,
            dp(15, s),
            pal.accent,
        );
        draw_vcentered(
            self,
            l.header,
            l.header.x + dp(22, s) as i32,
            FontWeight::Bold,
            dp(13, s),
            pal.text_primary,
            "Control Center",
        );

        let t = self.m92.telemetry;
        self.draw_cc_toggle(
            l.network,
            IconId::Wifi,
            "Network",
            if t.net_online { "Online" } else { "Offline" },
            t.net_online,
            l.network.contains_point(px, py),
            &pal,
        );
        self.draw_cc_toggle(
            l.bluetooth,
            IconId::Bluetooth,
            "Bluetooth",
            if t.bt_enabled { "On" } else { "Off" },
            t.bt_enabled,
            l.bluetooth.contains_point(px, py),
            &pal,
        );
        self.draw_cc_toggle(
            l.ssh,
            IconId::Ssh,
            "SSH",
            if t.ssh_active { "Active" } else { "Off" },
            t.ssh_active,
            l.ssh.contains_point(px, py),
            &pal,
        );
        let is_dark = self.theme == ThemeMode::Dark;
        self.draw_cc_toggle(
            l.theme,
            if is_dark { IconId::Moon } else { IconId::Sun },
            "Theme",
            if is_dark { "Dark" } else { "Light" },
            is_dark,
            l.theme.contains_point(px, py),
            &pal,
        );

        // Interactive Volume bar + Mute button.
        draw_vcentered(
            self,
            l.vol_header,
            l.vol_header.x,
            FontWeight::Medium,
            dp(11, s),
            pal.text_secondary,
            "Volume",
        );
        let vol_lbl = if self.volume_pct == 0 {
            String::from("Muted")
        } else {
            format!("{}%", self.volume_pct)
        };
        let (vw, _) = self
            .typography
            .measure_text(FontFamily::Sans, dp(11, s), &vol_lbl);
        draw_vcentered(
            self,
            l.vol_header,
            l.vol_header.right() - vw as i32,
            FontWeight::Bold,
            dp(11, s),
            if self.volume_pct == 0 {
                pal.danger
            } else {
                pal.text_primary
            },
            &vol_lbl,
        );
        self.draw_volume_bar_row(l.vol_mute, l.vol_slider, &pal);

        // Keymap + USB Eject row.
        let km_lbl = match self.keymap {
            Keymap::Us => "Keymap: US",
            Keymap::Es => "Keymap: ES",
        };
        self.draw_cc_action_pill(
            l.keymap,
            IconId::Keyboard,
            km_lbl,
            false,
            l.keymap.contains_point(px, py),
            &pal,
        );
        self.draw_cc_action_pill(
            l.eject_usb,
            IconId::Usb,
            "Eject USB",
            false,
            l.eject_usb.contains_point(px, py),
            &pal,
        );

        // Divider above footer.
        let div_y = l.lock.y - dp(9, s) as i32;
        self.surface.fill_rect(
            Rect::new(l.header.x, div_y, l.header.w, 1),
            pal.glass_border,
        );

        // Footer: [Lock] [Reboot] [Power Off]
        self.draw_cc_action_pill(
            l.lock,
            IconId::Lock,
            "Lock",
            false,
            l.lock.contains_point(px, py),
            &pal,
        );
        self.draw_cc_action_pill(
            l.reboot,
            IconId::Reboot,
            "Reboot",
            false,
            l.reboot.contains_point(px, py),
            &pal,
        );
        self.draw_cc_action_pill(
            l.power,
            IconId::Power,
            "Power Off",
            true,
            l.power.contains_point(px, py),
            &pal,
        );
        if (self.focus_visible || self.a11y.high_contrast)
            && let Some(r) = self
                .control_center_focused_item()
                .and_then(|id| self.control_center_item_rect(id))
        {
            super::a11y::draw_focus_ring(
                &mut self.surface,
                r,
                clip,
                pal.accent,
                self.a11y,
                self.scale_pct,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_cc_toggle(
        &mut self,
        rect: Rect,
        icon: IconId,
        title: &str,
        sub: &str,
        active: bool,
        hovered: bool,
        pal: &ShellPalette,
    ) {
        let s = u32::from(self.scale_pct);
        let clip = self.surface.bounds();
        let r = dp(10, s);
        let bg = if active {
            if hovered {
                pal.accent_hover
            } else {
                pal.accent
            }
        } else if hovered {
            pal.capsule_hover
        } else {
            pal.capsule_bg
        };
        fill_rounded_rect_clipped(&mut self.surface, rect, r, bg, clip);
        if !active {
            stroke_rounded_rect(&mut self.surface, rect, r, 1, pal.glass_border, clip);
        }
        let fg_main = if active {
            Color::WHITE
        } else {
            pal.text_primary
        };
        let fg_sub = if active {
            Color::WHITE.with_alpha(215)
        } else {
            pal.text_muted
        };
        let icon_box = Rect::new(rect.x + dp(8, s) as i32, rect.y, dp(22, s), rect.h);
        draw_centered_icon(self, icon_box, icon, dp(16, s), fg_main);

        let tx = icon_box.right() + dp(6, s) as i32;
        let tw = rect.right().saturating_sub(tx + dp(6, s) as i32).max(0) as u32;
        let tc = Rect::new(tx, rect.y, tw, rect.h);
        draw_text_w(
            &mut self.surface,
            &mut self.typography,
            FontWeight::Bold,
            dp(12, s),
            tx,
            rect.y + dp(7, s) as i32,
            fg_main,
            title,
            Some(tc),
        );
        draw_text_w(
            &mut self.surface,
            &mut self.typography,
            FontWeight::Regular,
            dp(10, s),
            tx,
            rect.y + dp(23, s) as i32,
            fg_sub,
            sub,
            Some(tc),
        );
    }

    pub(super) fn draw_volume_bar_row(&mut self, mute_r: Rect, slider_r: Rect, pal: &ShellPalette) {
        let s = u32::from(self.scale_pct);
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
            if muted {
                IconId::VolumeMute
            } else {
                IconId::Volume
            },
            dp(15, s),
            if muted {
                Color::WHITE
            } else {
                pal.text_primary
            },
        );

        let track_h = dp(8, s).max(4);
        let track_y = slider_r.y + (slider_r.h.saturating_sub(track_h) / 2) as i32;
        let track = Rect::new(slider_r.x, track_y, slider_r.w, track_h);
        let tr = track_h / 2;
        fill_rounded_rect_clipped(&mut self.surface, track, tr, pal.capsule_bg, clip);
        stroke_rounded_rect(&mut self.surface, track, tr, 1, pal.glass_border, clip);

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
        let knob_r = dp(6, s).max(3);
        let knob_x = (track.x + fill_w as i32).clamp(
            track.x + knob_r as i32,
            track.right().saturating_sub(knob_r as i32).max(track.x),
        );
        let knob_y = track.y + (track.h / 2) as i32;
        fill_circle(
            &mut self.surface,
            knob_x,
            knob_y,
            knob_r,
            Color::WHITE,
            clip,
        );
        fill_circle(
            &mut self.surface,
            knob_x,
            knob_y,
            knob_r.saturating_sub(2).max(1),
            pal.accent,
            clip,
        );
    }

    fn draw_cc_action_pill(
        &mut self,
        rect: Rect,
        icon: IconId,
        label: &str,
        danger: bool,
        hovered: bool,
        pal: &ShellPalette,
    ) {
        let s = u32::from(self.scale_pct);
        let clip = self.surface.bounds();
        let r = dp(8, s);
        let bg = if danger && hovered {
            pal.capsule_close_hover
        } else if danger {
            pal.danger.with_alpha(46)
        } else if hovered {
            pal.accent_subtle
        } else {
            pal.capsule_bg
        };
        fill_rounded_rect_clipped(&mut self.surface, rect, r, bg, clip);
        stroke_rounded_rect(
            &mut self.surface,
            rect,
            r,
            1,
            if hovered {
                if danger { pal.danger } else { pal.accent }
            } else {
                pal.glass_border
            },
            clip,
        );
        let fg = if danger && hovered {
            Color::WHITE
        } else if danger {
            pal.danger
        } else {
            pal.text_primary
        };
        let icon_sz = dp(13, s);
        let fpx = dp(11, s);
        let (lw, _) = self.typography.measure_text(FontFamily::Sans, fpx, label);
        let gap = dp(4, s);
        let total_w = icon_sz + gap + lw;
        let sx = rect.x + (rect.w.saturating_sub(total_w) / 2) as i32;
        draw_centered_icon(
            self,
            Rect::new(sx, rect.y, icon_sz, rect.h),
            icon,
            icon_sz,
            fg,
        );
        draw_vcentered(
            self,
            rect,
            sx + (icon_sz + gap) as i32,
            FontWeight::Medium,
            fpx,
            fg,
            label,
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

    pub(crate) fn handle_control_center_click(
        &mut self,
        px: i32,
        py: i32,
        outcomes: &mut Vec<DesktopOutcome>,
    ) -> bool {
        let Some(l) = self.compute_control_center_layout() else {
            return false;
        };
        if !l.card.contains_point(px, py) {
            self.set_shell_overlay(ShellOverlayKind::None);
            return true;
        }
        if l.network.contains_point(px, py) {
            self.m92.telemetry.net_online = !self.m92.telemetry.net_online;
            self.mark_full_dirty();
            outcomes.push(DesktopOutcome::LaunchRequested(String::from("toggle_net")));
        } else if l.bluetooth.contains_point(px, py) {
            self.m92.telemetry.bt_enabled = !self.m92.telemetry.bt_enabled;
            self.mark_full_dirty();
            outcomes.push(DesktopOutcome::LaunchRequested(String::from("toggle_bt")));
        } else if l.ssh.contains_point(px, py) {
            self.m92.telemetry.ssh_active = !self.m92.telemetry.ssh_active;
            self.mark_full_dirty();
            outcomes.push(DesktopOutcome::LaunchRequested(String::from("toggle_ssh")));
        } else if l.theme.contains_point(px, py) {
            let next = match self.theme {
                ThemeMode::Dark => ThemeMode::Light,
                ThemeMode::Light => ThemeMode::Dark,
            };
            self.set_theme(next);
            outcomes.push(DesktopOutcome::LaunchRequested(String::from(
                "toggle_theme",
            )));
        } else if l.vol_mute.contains_point(px, py) {
            self.toggle_volume_mute(outcomes);
        } else if l.vol_slider.contains_point(px, py) {
            self.drag = Some(DragMode::VolumeSlider { is_drawer: false });
            self.apply_volume_slider_x(l.vol_slider, px, outcomes);
        } else if l.keymap.contains_point(px, py) {
            let next = match self.keymap {
                Keymap::Us => Keymap::Es,
                Keymap::Es => Keymap::Us,
            };
            self.set_keymap(next);
            self.mark_full_dirty();
            outcomes.push(DesktopOutcome::LaunchRequested(String::from("keymap")));
        } else if l.eject_usb.contains_point(px, py) {
            outcomes.push(DesktopOutcome::LaunchRequested(String::from("eject_usb")));
        } else if l.lock.contains_point(px, py) {
            self.set_shell_overlay(ShellOverlayKind::None);
            outcomes.push(DesktopOutcome::LaunchRequested(String::from("lock")));
        } else if l.reboot.contains_point(px, py) {
            self.set_shell_overlay(ShellOverlayKind::None);
            outcomes.push(DesktopOutcome::LaunchRequested(String::from("reboot")));
        } else if l.power.contains_point(px, py) {
            self.set_shell_overlay(ShellOverlayKind::None);
            outcomes.push(DesktopOutcome::LaunchRequested(String::from("power")));
        }
        true
    }

    // -------------------------------------------------------------------------
    // Floating Clipboard History (`Super+V`)
    // -------------------------------------------------------------------------

    /// Returns the outer bounding rectangle of the Floating Clipboard History popover when open.
    pub fn clipboard_popup_rect(&self) -> Option<Rect> {
        if self.m92.active_overlay != ShellOverlayKind::ClipboardHistory {
            return None;
        }
        let s = u32::from(self.scale_pct);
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
        let s = u32::from(self.scale_pct);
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
        let s = u32::from(self.scale_pct);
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
        let (bw, _) = self
            .typography
            .measure_text(FontFamily::Sans, dp(11, s), &badge);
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
                pal.accent_subtle
            } else {
                pal.capsule_bg
            };
            fill_rounded_rect_clipped(&mut self.surface, rr, r, bg, clip);
            if hov {
                stroke_rounded_rect(&mut self.surface, rr, r, 1, pal.accent, clip);
            }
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
            let (nw, _) = self
                .typography
                .measure_text(FontFamily::Sans, dp(10, s), &num_s);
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
