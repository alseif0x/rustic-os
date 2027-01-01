// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v6 GNOME 50-style Quick Settings popover (`356dp`, `radius=20dp`, zero neon
//! borders, calm tonal surfaces matching active [`ThemePack`]).

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::color::Color;
use crate::draw::{fill_circle, fill_rounded_rect_clipped, stroke_rounded_rect};
use crate::glyph_atlas::{FontFamily, FontWeight};
use crate::icons::IconId;
use crate::input::Keymap;
use crate::shadow::ShadowElevation;
use crate::surface::Rect;

use super::control_center::CONTROL_CENTER_WIDTH_DP;
use super::render::{draw_frosted_card, draw_text_w, draw_vcentered};
use super::shell_bar_draw::draw_centered_icon;
use super::shell_theme::{ShellLayoutMode, ShellPalette, ThemePack, dp};
use super::{Desktop, DesktopOutcome, DragMode, PowerProfile, ShellOverlayKind, ThemeMode};

pub(super) struct ControlCenterLayout {
    pub(super) card: Rect,
    pub(super) header: Rect,
    pub(super) brightness_icon: Rect,
    pub(super) brightness_slider: Rect,
    pub(super) brightness_pct: Rect,
    pub(super) vol_mute: Rect,
    pub(super) vol_slider: Rect,
    pub(super) vol_pct: Rect,
    pub(super) wifi: Rect,
    pub(super) bluetooth: Rect,
    pub(super) power_profile: Rect,
    pub(super) theme: Rect,
    pub(super) dnd: Rect,
    pub(super) screenshot: Rect,
    pub(super) ssh: Rect,
    pub(super) keymap: Rect,
    pub(super) eject_usb: Rect,
    pub(super) settings: Rect,
    pub(super) lock: Rect,
    pub(super) reboot: Rect,
    pub(super) power: Rect,
}

const fn theme_pack_label(pack: ThemePack) -> &'static str {
    match pack {
        ThemePack::Obsidian => "Obsidian",
        ThemePack::Alabaster => "Alabaster",
        ThemePack::TokyoNight => "Tokyo Night",
        ThemePack::CatppuccinMocha => "Catppuccin",
        ThemePack::Nord => "Nord",
    }
}

const fn power_profile_label(profile: PowerProfile) -> &'static str {
    match profile {
        PowerProfile::Powersave => "Powersave",
        PowerProfile::Balanced => "Balanced",
        PowerProfile::Performance => "Performance",
    }
}

const fn next_power_profile(profile: PowerProfile) -> PowerProfile {
    match profile {
        PowerProfile::Powersave => PowerProfile::Balanced,
        PowerProfile::Balanced => PowerProfile::Performance,
        PowerProfile::Performance => PowerProfile::Powersave,
    }
}

pub(super) const fn volume_icon_for_pct(pct: u8) -> IconId {
    if pct == 0 {
        IconId::VolumeMute
    } else if pct <= 33 {
        IconId::VolumeLow
    } else if pct <= 66 {
        IconId::VolumeMed
    } else {
        IconId::VolumeHigh
    }
}

impl Desktop {
    pub(super) fn compute_control_center_layout(&self) -> Option<ControlCenterLayout> {
        self.compute_control_center_layout_offset(0)
    }

    pub(super) fn compute_control_center_layout_offset(
        &self,
        dy: i32,
    ) -> Option<ControlCenterLayout> {
        if self.m92.active_overlay != ShellOverlayKind::ControlCenter {
            return None;
        }
        let s = self.chrome_scale_pct();
        let pad = dp(14, s);
        let gap = dp(8, s);
        let hdr_h = dp(24, s);
        let slider_h = dp(30, s);
        let slider_gap = dp(6, s);
        let tile_h = dp(46, s);
        let util_h = dp(32, s);
        let foot_h = dp(34, s);

        let total_h = pad * 2
            + hdr_h
            + gap
            + slider_h * 2
            + slider_gap
            + dp(10, s)
            + tile_h * 3
            + gap * 2
            + gap
            + util_h
            + gap
            + dp(1, s)
            + gap
            + foot_h;

        let w = dp(CONTROL_CENTER_WIDTH_DP, s).min(self.width().saturating_sub(dp(16, s)).max(160));
        let h = total_h.min(self.height().saturating_sub(dp(16, s)).max(160));
        let margin = dp(10, s);
        let x = self.width().saturating_sub(w + margin) as i32;
        let base_y = if self.shell_config.layout_mode == ShellLayoutMode::FloatingDock {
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

        let y = base_y.saturating_add(dy).max(0);
        let card = Rect::new(x, y, w, h);
        let ix = card.x + pad as i32;
        let iw = card.w.saturating_sub(pad * 2);
        let mut cy = card.y + pad as i32;

        let header = Rect::new(ix, cy, iw, hdr_h);
        cy += (hdr_h + gap) as i32;

        let icon_w = dp(30, s);
        let pct_w = dp(38, s);
        let s_gap = dp(8, s);
        let sl_x = ix + (icon_w + s_gap) as i32;
        let sl_w = iw.saturating_sub(icon_w + pct_w + s_gap * 2).max(24);
        let pct_x = sl_x + (sl_w + s_gap) as i32;

        let brightness_icon = Rect::new(ix, cy, icon_w, slider_h);
        let brightness_slider = Rect::new(sl_x, cy, sl_w, slider_h);
        let brightness_pct = Rect::new(pct_x, cy, pct_w, slider_h);
        cy += (slider_h + slider_gap) as i32;

        let vol_mute = Rect::new(ix, cy, icon_w, slider_h);
        let vol_slider = Rect::new(sl_x, cy, sl_w, slider_h);
        let vol_pct = Rect::new(pct_x, cy, pct_w, slider_h);
        cy += (slider_h + dp(10, s)) as i32;

        let tw = iw.saturating_sub(gap) / 2;
        let tw_r = iw.saturating_sub(gap).saturating_sub(tw);
        let col2_x = ix + (tw + gap) as i32;

        let wifi = Rect::new(ix, cy, tw, tile_h);
        let bluetooth = Rect::new(col2_x, cy, tw_r, tile_h);
        cy += (tile_h + gap) as i32;

        let power_profile = Rect::new(ix, cy, tw, tile_h);
        let theme = Rect::new(col2_x, cy, tw_r, tile_h);
        cy += (tile_h + gap) as i32;

        let dnd = Rect::new(ix, cy, tw, tile_h);
        let screenshot = Rect::new(col2_x, cy, tw_r, tile_h);
        cy += (tile_h + gap) as i32;

        let ugap = dp(6, s);
        let uw = iw.saturating_sub(ugap * 2) / 3;
        let uw3 = iw.saturating_sub(ugap * 2).saturating_sub(uw * 2);
        let ssh = Rect::new(ix, cy, uw, util_h);
        let keymap = Rect::new(ix + (uw + ugap) as i32, cy, uw, util_h);
        let eject_usb = Rect::new(ix + ((uw + ugap) * 2) as i32, cy, uw3, util_h);
        cy += (util_h + gap + dp(1, s) + gap) as i32;

        let fgap = dp(6, s);
        let avail_f = iw.saturating_sub(fgap * 3);
        let sw = (avail_f * 29) / 100;
        let lw = (avail_f * 22) / 100;
        let rw = (avail_f * 24) / 100;
        let pw = avail_f.saturating_sub(sw + lw + rw);
        let settings = Rect::new(ix, cy, sw, foot_h);
        let lock = Rect::new(settings.right() + fgap as i32, cy, lw, foot_h);
        let reboot = Rect::new(lock.right() + fgap as i32, cy, rw, foot_h);
        let power = Rect::new(reboot.right() + fgap as i32, cy, pw, foot_h);

        Some(ControlCenterLayout {
            card,
            header,
            brightness_icon,
            brightness_slider,
            brightness_pct,
            vol_mute,
            vol_slider,
            vol_pct,
            wifi,
            bluetooth,
            power_profile,
            theme,
            dnd,
            screenshot,
            ssh,
            keymap,
            eject_usb,
            settings,
            lock,
            reboot,
            power,
        })
    }

    /// Returns the outer bounding rectangle of the Quick Settings popover when open.
    pub fn control_center_rect(&self) -> Option<Rect> {
        self.compute_control_center_layout().map(|l| l.card)
    }

    pub(super) fn control_center_visual_rect(&self) -> Option<Rect> {
        let dy = self.popover_spring_dy(super::PopoverSpringKind::QuickSettings);
        self.compute_control_center_layout_offset(dy)
            .map(|l| l.card)
    }

    pub(super) fn control_center_visual_shadow_bounds(&self) -> Option<Rect> {
        let card = self.control_center_visual_rect()?;
        ShadowElevation::Floating
            .expand_bounds_scaled(card, self.display_scale)
            .intersect(self.surface.bounds())
    }

    /// Returns the interactive rectangle for a Quick Settings control:
    /// `"network"`/`"wifi"`, `"bluetooth"`, `"power_profile"`, `"theme"`, `"dnd"`,
    /// `"screenshot"`, `"brightness_icon"`, `"brightness_slider"`, `"vol_mute"`,
    /// `"vol_slider"`, `"ssh"`, `"keymap"`, `"eject_usb"`, `"settings"`, `"lock"`,
    /// `"reboot"`, or `"power"`.
    pub fn control_center_item_rect(&self, id: &str) -> Option<Rect> {
        let l = self.compute_control_center_layout()?;
        Self::control_center_layout_item(&l, id)
    }

    fn control_center_layout_item(l: &ControlCenterLayout, id: &str) -> Option<Rect> {
        match id {
            "network" | "wifi" => Some(l.wifi),
            "bluetooth" => Some(l.bluetooth),
            "power_profile" => Some(l.power_profile),
            "theme" => Some(l.theme),
            "dnd" => Some(l.dnd),
            "screenshot" => Some(l.screenshot),
            "brightness_icon" => Some(l.brightness_icon),
            "brightness_slider" => Some(l.brightness_slider),
            "vol_mute" => Some(l.vol_mute),
            "vol_slider" => Some(l.vol_slider),
            "ssh" => Some(l.ssh),
            "keymap" => Some(l.keymap),
            "eject_usb" => Some(l.eject_usb),
            "settings" => Some(l.settings),
            "lock" => Some(l.lock),
            "reboot" => Some(l.reboot),
            "power" => Some(l.power),
            _ => None,
        }
    }

    pub(super) fn render_control_center(&mut self) {
        let dy = self.popover_spring_dy(super::PopoverSpringKind::QuickSettings);
        let Some(l) = self.compute_control_center_layout_offset(dy) else {
            return;
        };
        let s = self.chrome_scale_pct();
        let pal = self.shell_palette();
        let clip = self.surface.bounds();
        let (px, py) = (self.pointer.x, self.pointer.y);

        draw_frosted_card(self, l.card, dp(20, s), ShadowElevation::Floating);

        // Header: icon + Quick Settings + optional battery badge.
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
            "Quick Settings",
        );
        if let Some(pwr) = self.power_status {
            let bat_lbl = if pwr.battery_present {
                format!("{}%", pwr.battery_pct)
            } else if pwr.ac_online {
                String::from("AC")
            } else {
                String::new()
            };
            if !bat_lbl.is_empty() {
                let fpx = dp(11, s);
                let (bw, _) = self.typography.measure_text_weighted(
                    FontFamily::Sans,
                    FontWeight::Medium,
                    fpx,
                    &bat_lbl,
                );
                let pill_w = bw + dp(28, s);
                let pill = Rect::new(
                    l.header.right() - pill_w as i32,
                    l.header.y,
                    pill_w,
                    l.header.h,
                );
                fill_rounded_rect_clipped(
                    &mut self.surface,
                    pill,
                    pill.h / 2,
                    pal.capsule_bg,
                    clip,
                );
                let bat_ico = if pwr.ac_online {
                    IconId::BatteryCharging
                } else if pwr.battery_pct >= 90 {
                    IconId::Battery100
                } else if pwr.battery_pct >= 65 {
                    IconId::Battery75
                } else if pwr.battery_pct >= 40 {
                    IconId::Battery50
                } else if pwr.battery_pct >= 15 {
                    IconId::Battery25
                } else {
                    IconId::Battery0
                };
                draw_centered_icon(
                    self,
                    Rect::new(pill.x + dp(6, s) as i32, pill.y, dp(14, s), pill.h),
                    bat_ico,
                    dp(13, s),
                    pal.text_secondary,
                );
                draw_vcentered(
                    self,
                    pill,
                    pill.x + dp(22, s) as i32,
                    FontWeight::Medium,
                    fpx,
                    pal.text_primary,
                    &bat_lbl,
                );
            }
        }

        // OLED Brightness slider row (4dp rounded track + accent fill + crisp white 16dp thumb).
        let br_pct = self.brightness_pct.clamp(15, 100);
        let br_ico = if br_pct <= 50 {
            IconId::BrightnessLow
        } else {
            IconId::BrightnessHigh
        };
        let br_lbl = format!("{br_pct}%");
        self.draw_v6_slider_row(
            l.brightness_icon,
            l.brightness_slider,
            l.brightness_pct,
            br_ico,
            br_pct,
            15,
            100,
            false,
            &br_lbl,
            &pal,
        );

        // Volume slider row (clickable mute icon + 4dp rounded track + 16dp white thumb).
        let muted = self.volume_pct == 0;
        let vol_lbl = if muted {
            String::from("Mute")
        } else {
            format!("{}%", self.volume_pct)
        };
        self.draw_v6_slider_row(
            l.vol_mute,
            l.vol_slider,
            l.vol_pct,
            volume_icon_for_pct(self.volume_pct),
            self.volume_pct,
            0,
            100,
            muted,
            &vol_lbl,
            &pal,
        );

        // Clean 2x3 Pill Toggles (accent pill when active, calm neutral when off, ZERO neon borders).
        let t = self.m92.telemetry;
        let wifi_sub = if !t.net_online {
            String::from("Off")
        } else if !self.m92.wifi_ssid.is_empty() {
            self.m92.wifi_ssid.clone()
        } else if t.wifi_connected {
            String::from("Connected")
        } else {
            String::from("Online")
        };
        let wifi_ico = if !t.net_online {
            IconId::Wifi0
        } else if t.wifi_connected {
            if t.wifi_rssi >= -55 && t.wifi_rssi < 0 {
                IconId::Wifi4
            } else if t.wifi_rssi >= -67 && t.wifi_rssi < 0 {
                IconId::Wifi3
            } else if t.wifi_rssi >= -77 && t.wifi_rssi < 0 {
                IconId::Wifi2
            } else {
                IconId::Wifi
            }
        } else {
            IconId::Wifi
        };
        self.draw_qs_pill_toggle(
            l.wifi,
            wifi_ico,
            "Wi-Fi",
            &wifi_sub,
            t.net_online,
            l.wifi.contains_point(px, py),
            &pal,
        );
        self.draw_qs_pill_toggle(
            l.bluetooth,
            IconId::Bluetooth,
            "Bluetooth",
            if t.bt_enabled { "On" } else { "Off" },
            t.bt_enabled,
            l.bluetooth.contains_point(px, py),
            &pal,
        );
        self.draw_qs_pill_toggle(
            l.power_profile,
            IconId::Bolt,
            "Power",
            power_profile_label(t.power_profile),
            t.power_profile == PowerProfile::Performance,
            l.power_profile.contains_point(px, py),
            &pal,
        );
        let is_dark = self.theme == ThemeMode::Dark;
        let pack_sub = theme_pack_label(self.shell_config.theme_pack);
        self.draw_qs_pill_toggle(
            l.theme,
            if is_dark { IconId::Moon } else { IconId::Sun },
            "Theme",
            pack_sub,
            false,
            l.theme.contains_point(px, py),
            &pal,
        );
        let dnd_on = self.do_not_disturb();
        self.draw_qs_pill_toggle(
            l.dnd,
            IconId::Bell,
            "Do Not Disturb",
            if dnd_on { "On" } else { "Off" },
            dnd_on,
            l.dnd.contains_point(px, py),
            &pal,
        );
        self.draw_qs_pill_toggle(
            l.screenshot,
            IconId::Snapshot,
            "Screenshot",
            "Capture",
            false,
            l.screenshot.contains_point(px, py),
            &pal,
        );

        // Compact utility row: [SSH] [Keymap] [Eject USB]
        self.draw_qs_utility_pill(
            l.ssh,
            IconId::Ssh,
            if t.ssh_active { "SSH: On" } else { "SSH" },
            t.ssh_active,
            false,
            l.ssh.contains_point(px, py),
            &pal,
        );
        let km_lbl = match self.keymap {
            Keymap::Us => "US",
            Keymap::Es => "ES",
        };
        self.draw_qs_utility_pill(
            l.keymap,
            IconId::Keyboard,
            km_lbl,
            false,
            false,
            l.keymap.contains_point(px, py),
            &pal,
        );
        self.draw_qs_utility_pill(
            l.eject_usb,
            IconId::Usb,
            "Eject USB",
            false,
            false,
            l.eject_usb.contains_point(px, py),
            &pal,
        );

        // Subtle hairline divider above footer (scaled for HiDPI).
        let div_y = l.lock.y - dp(9, s) as i32;
        self.surface.fill_rect(
            Rect::new(l.header.x, div_y, l.header.w, dp(1, s)),
            pal.glass_border,
        );

        // Clean Footer: [Settings] [Lock] [Reboot] [Power]
        self.draw_qs_utility_pill(
            l.settings,
            IconId::Settings,
            "Settings",
            false,
            false,
            l.settings.contains_point(px, py),
            &pal,
        );
        self.draw_qs_utility_pill(
            l.lock,
            IconId::Lock,
            "Lock",
            false,
            false,
            l.lock.contains_point(px, py),
            &pal,
        );
        self.draw_qs_utility_pill(
            l.reboot,
            IconId::Reboot,
            "Reboot",
            false,
            false,
            l.reboot.contains_point(px, py),
            &pal,
        );
        self.draw_qs_utility_pill(
            l.power,
            IconId::Power,
            "Power",
            false,
            true,
            l.power.contains_point(px, py),
            &pal,
        );

        if (self.focus_visible || self.a11y.high_contrast)
            && let Some(r) = self
                .control_center_focused_item()
                .and_then(|id| Self::control_center_layout_item(&l, id))
        {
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

    #[allow(clippy::too_many_arguments)]
    fn draw_v6_slider_row(
        &mut self,
        icon_r: Rect,
        slider_r: Rect,
        pct_r: Rect,
        icon: IconId,
        val: u8,
        min_val: u8,
        max_val: u8,
        is_danger_icon: bool,
        pct_label: &str,
        pal: &ShellPalette,
    ) {
        let s = self.chrome_scale_pct();
        let clip = self.surface.bounds();
        let (px, py) = (self.pointer.x, self.pointer.y);
        let i_hov = icon_r.contains_point(px, py);
        let i_bg = if is_danger_icon {
            pal.danger
        } else if i_hov {
            pal.capsule_hover
        } else {
            pal.capsule_bg
        };
        let ir = (icon_r.h / 2).min(dp(14, s));
        fill_rounded_rect_clipped(&mut self.surface, icon_r, ir, i_bg, clip);
        draw_centered_icon(
            self,
            icon_r,
            icon,
            dp(15, s),
            if is_danger_icon {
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

        let span = u32::from(max_val.saturating_sub(min_val)).max(1);
        let clamped = u32::from(val.clamp(min_val, max_val).saturating_sub(min_val));
        let fill_w = (track.w.saturating_mul(clamped) + span / 2) / span;
        if fill_w > 0 {
            let fill_col = if is_danger_icon {
                pal.text_muted
            } else {
                pal.accent
            };
            fill_rounded_rect_clipped(
                &mut self.surface,
                Rect::new(track.x, track.y, fill_w.min(track.w), track.h),
                tr,
                fill_col,
                clip,
            );
        }

        // Crisp white 16dp thumb (radius = 8dp) with subtle contrast rim.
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

        let fpx = dp(11, s);
        let (lw, _) = self.typography.measure_text_weighted(
            FontFamily::Sans,
            FontWeight::Medium,
            fpx,
            pct_label,
        );
        draw_vcentered(
            self,
            pct_r,
            pct_r.right() - lw as i32,
            FontWeight::Medium,
            fpx,
            if is_danger_icon {
                pal.danger
            } else {
                pal.text_secondary
            },
            pct_label,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_qs_pill_toggle(
        &mut self,
        rect: Rect,
        icon: IconId,
        title: &str,
        sub: &str,
        active: bool,
        hovered: bool,
        pal: &ShellPalette,
    ) {
        let s = self.chrome_scale_pct();
        let clip = self.surface.bounds();
        let r = dp(14, s);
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
        if self.a11y.high_contrast && !active {
            stroke_rounded_rect(&mut self.surface, rect, r, dp(1, s), pal.glass_border, clip);
        }
        let fg_main = if active {
            Color::WHITE
        } else {
            pal.text_primary
        };
        let fg_sub = if active {
            Color::WHITE.with_alpha(228)
        } else if pal.is_light() {
            pal.text_secondary
        } else {
            pal.text_muted
        };
        let icon_box = Rect::new(rect.x + dp(10, s) as i32, rect.y, dp(20, s), rect.h);
        draw_centered_icon(self, icon_box, icon, dp(16, s), fg_main);

        let tx = icon_box.right() + dp(8, s) as i32;
        let tw = rect.right().saturating_sub(tx + dp(8, s) as i32).max(0) as u32;
        let tc = Rect::new(tx, rect.y, tw, rect.h);
        draw_text_w(
            &mut self.surface,
            &mut self.typography,
            FontWeight::Bold,
            dp(12, s),
            tx,
            rect.y + dp(8, s) as i32,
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
            rect.y + dp(25, s) as i32,
            fg_sub,
            sub,
            Some(tc),
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_qs_utility_pill(
        &mut self,
        rect: Rect,
        icon: IconId,
        label: &str,
        active: bool,
        danger: bool,
        hovered: bool,
        pal: &ShellPalette,
    ) {
        let s = self.chrome_scale_pct();
        let clip = self.surface.bounds();
        let r = dp(10, s);
        let bg = if danger && hovered {
            pal.capsule_close_hover
        } else if danger {
            if pal.is_light() {
                pal.danger.with_alpha(38)
            } else {
                pal.danger.with_alpha(72)
            }
        } else if active {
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
        if danger && !hovered {
            let rim_c = if pal.is_light() {
                pal.danger.with_alpha(110)
            } else {
                pal.danger.with_alpha(150)
            };
            stroke_rounded_rect(&mut self.surface, rect, r, dp(1, s), rim_c, clip);
        } else if self.a11y.high_contrast {
            stroke_rounded_rect(&mut self.surface, rect, r, dp(1, s), pal.glass_border, clip);
        }
        let fg = if (danger && hovered) || active {
            Color::WHITE
        } else if danger {
            if pal.is_light() {
                Color::rgb(0x9E, 0x13, 0x1F)
            } else {
                pal.danger.lighten(38)
            }
        } else {
            pal.text_primary
        };
        let icon_sz = dp(13, s);
        let fpx = dp(11, s);
        let (lw, _) =
            self.typography
                .measure_text_weighted(FontFamily::Sans, FontWeight::Medium, fpx, label);
        let gap = dp(4, s);
        let total_w = icon_sz + gap + lw;
        if total_w + dp(6, s) <= rect.w {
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
        } else {
            draw_centered_icon(self, rect, icon, dp(15, s), fg);
        }
    }

    pub(super) fn apply_brightness_slider_x(
        &mut self,
        slider_r: Rect,
        px: i32,
        outcomes: &mut Vec<DesktopOutcome>,
    ) {
        let w = slider_r.w.max(1) as i32;
        let rel = (px - slider_r.x).clamp(0, w);
        let pct = (15 + (((rel * 85) + (w / 2)) / w)).clamp(15, 100) as u8;
        self.set_brightness_pct(pct);
        self.mark_full_dirty();
        outcomes.push(DesktopOutcome::LaunchRequested(format!(
            "brightness_set:{pct}"
        )));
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
        if l.brightness_icon.contains_point(px, py) {
            let next = if self.brightness_pct() > 55 { 50 } else { 100 };
            self.set_brightness_pct(next);
            self.mark_full_dirty();
            outcomes.push(DesktopOutcome::LaunchRequested(format!(
                "brightness_set:{next}"
            )));
        } else if l.brightness_slider.contains_point(px, py) {
            self.m92.brightness_dragging = true;
            self.apply_brightness_slider_x(l.brightness_slider, px, outcomes);
        } else if l.vol_mute.contains_point(px, py) {
            self.toggle_volume_mute(outcomes);
        } else if l.vol_slider.contains_point(px, py) {
            self.drag = Some(DragMode::VolumeSlider { is_drawer: false });
            self.apply_volume_slider_x(l.vol_slider, px, outcomes);
        } else if l.wifi.contains_point(px, py) {
            self.m92.telemetry.net_online = !self.m92.telemetry.net_online;
            self.mark_full_dirty();
            outcomes.push(DesktopOutcome::LaunchRequested(String::from("toggle_net")));
        } else if l.bluetooth.contains_point(px, py) {
            self.m92.telemetry.bt_enabled = !self.m92.telemetry.bt_enabled;
            self.set_shell_overlay(ShellOverlayKind::None);
            outcomes.push(DesktopOutcome::LaunchRequested(String::from("toggle_bt")));
        } else if l.power_profile.contains_point(px, py) {
            let next = next_power_profile(self.m92.telemetry.power_profile);
            self.m92.telemetry.power_profile = next;
            self.mark_full_dirty();
            outcomes.push(DesktopOutcome::LaunchRequested(format!(
                "power_mode:{}",
                next.as_str()
            )));
        } else if l.theme.contains_point(px, py) {
            let next = match self.theme {
                ThemeMode::Dark => ThemeMode::Light,
                ThemeMode::Light => ThemeMode::Dark,
            };
            self.set_theme(next);
            outcomes.push(DesktopOutcome::LaunchRequested(String::from(
                "toggle_theme",
            )));
        } else if l.dnd.contains_point(px, py) {
            let next = !self.do_not_disturb();
            self.set_do_not_disturb(next);
        } else if l.screenshot.contains_point(px, py) {
            self.set_shell_overlay(ShellOverlayKind::None);
            outcomes.push(DesktopOutcome::LaunchRequested(String::from("screenshot")));
        } else if l.ssh.contains_point(px, py) {
            self.m92.telemetry.ssh_active = !self.m92.telemetry.ssh_active;
            self.mark_full_dirty();
            outcomes.push(DesktopOutcome::LaunchRequested(String::from("toggle_ssh")));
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
        } else if l.settings.contains_point(px, py) {
            self.set_shell_overlay(ShellOverlayKind::None);
            outcomes.push(DesktopOutcome::LaunchRequested(String::from("settings")));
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
}
