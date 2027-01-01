// SPDX-License-Identifier: Apache-2.0
//! M84 HiDPI scaling, multi-monitor descriptors, WCAG AAA high-contrast palette,
//! magnifier lens helper, and semantic screen-reader announcements for [`Desktop`].

use alloc::{format, string::String, vec, vec::Vec};

use crate::a11y_boot::{ColorFilter, is_private_semantic_node, sanitize_screen_reader_fields};
use crate::color::Color;
use crate::glyph_atlas::DEFAULT_UI_FONT_PX;
use crate::semantic::{NodeId, WindowId};
use crate::surface::{Rect, Surface};

use super::{Desktop, ThemeMode, UiError};

/// Maximum entries retained in the bounded screen-reader announcement ring buffer.
pub const MAX_SCREEN_READER_LOG: usize = 64;

/// Zero-bright-flash dark startup surface color used when light-sensitive mode is active (`#284`).
pub const DARK_BOOT_SAFE_BG: Color = Color::rgb(0x0A, 0x0C, 0x10);

/// WCAG AAA high-contrast palette constants.
pub const HC_DESKTOP_BG: Color = Color::rgb(0x00, 0x00, 0x00);
pub const HC_STATUS_BG: Color = Color::rgb(0x08, 0x08, 0x08);
pub const HC_STATUS_BORDER: Color = Color::rgb(0xFF, 0xFF, 0x00);
pub const HC_BORDER_ACTIVE: Color = Color::rgb(0x00, 0xFF, 0xFF);
pub const HC_BORDER_INACTIVE: Color = Color::rgb(0xFF, 0xFF, 0x00);
pub const HC_TITLE_ACTIVE: Color = Color::rgb(0x00, 0x1F, 0x3F);
pub const HC_TITLE_INACTIVE: Color = Color::rgb(0x14, 0x14, 0x14);
pub const HC_FOCUS_OUTER: Color = Color::rgb(0xFF, 0xFF, 0x00);
pub const HC_FOCUS_INNER: Color = Color::BLACK;
pub const HC_MAG_BORDER: Color = Color::rgb(0x00, 0xFF, 0xFF);

pub(super) const MAG_LENS_W: u32 = 180;
pub(super) const MAG_LENS_H: u32 = 110;
pub(super) const MAG_HEADER_H: u32 = 18;
pub(super) const A11Y_PILL_H: u32 = 24;

const fn pick(c: bool, a: Color, b: Color) -> Color {
    if c { a } else { b }
}

/// Accessibility visual and screen-reader configuration owned by [`Desktop`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct A11yConfig {
    pub high_contrast: bool,
    pub magnifier_pct: u16,
    pub screen_reader: bool,
    pub focus_ring: bool,
    pub light_sensitive_mode: bool,
    pub color_filter: ColorFilter,
}

impl Default for A11yConfig {
    fn default() -> Self {
        Self {
            high_contrast: false,
            magnifier_pct: 100,
            screen_reader: false,
            focus_ring: true,
            light_sensitive_mode: false,
            color_filter: ColorFilter::None,
        }
    }
}

impl A11yConfig {
    pub fn clamp_magnifier(pct: u16) -> u16 {
        pct.clamp(100, 300)
    }
    /// Returns the early dark-startup safe backdrop color for OS-handoff and recovery surfaces.
    pub const fn dark_boot_safe_bg(self) -> Color {
        pick(self.high_contrast, HC_DESKTOP_BG, DARK_BOOT_SAFE_BG)
    }
    pub const fn desktop_bg(self, theme: ThemeMode) -> Color {
        if self.high_contrast {
            HC_DESKTOP_BG
        } else if self.light_sensitive_mode {
            DARK_BOOT_SAFE_BG
        } else {
            theme.desktop_bg()
        }
    }
    pub const fn status_bg(self, theme: ThemeMode) -> Color {
        pick(self.high_contrast, HC_STATUS_BG, theme.status_bg())
    }
    pub const fn status_top_border(self) -> Color {
        pick(self.high_contrast, HC_STATUS_BORDER, Color::BORDER_INACTIVE)
    }
    pub const fn window_border_color(self, active: bool) -> Color {
        let hc = pick(active, HC_BORDER_ACTIVE, HC_BORDER_INACTIVE);
        let std = pick(active, Color::BORDER_ACTIVE, Color::BORDER_INACTIVE);
        pick(self.high_contrast, hc, std)
    }
    pub const fn window_title_bg(self, active: bool) -> Color {
        let hc = pick(active, HC_TITLE_ACTIVE, HC_TITLE_INACTIVE);
        let std = pick(active, Color::TITLE_ACTIVE, Color::TITLE_INACTIVE);
        pick(self.high_contrast, hc, std)
    }
    pub const fn window_title_fg(self) -> Color {
        pick(self.high_contrast, Color::WHITE, Color::TEXT_PRIMARY)
    }
}

/// Validates a HiDPI scaling percentage (`100`, `125`, `150`, or `200`).
pub const fn normalize_scale_pct(scale_pct: u16) -> Option<u16> {
    match scale_pct {
        100 | 125 | 150 | 200 => Some(scale_pct),
        _ => None,
    }
}

/// Returns the TrueType UI chrome font pixel size for a HiDPI scale percentage
/// (`13px` at `100%`, `19px` at `150%`, `26px` at `200%`).
pub const fn ui_font_px_for_scale(scale_pct: u16) -> u32 {
    let scale = if scale_pct < 100 {
        100u32
    } else if scale_pct > 200 {
        200u32
    } else {
        scale_pct as u32
    };
    (DEFAULT_UI_FONT_PX * scale) / 100
}

/// Focus ring corner radius (dp), matching the UI kit control radius.
const FOCUS_RING_RADIUS: u32 = 6;

/// Draws a focused semantic node ring in `accent`, clipped to `clip`, obeying [`A11yConfig`]
/// and HiDPI `scale_pct`. High contrast keeps its fixed double ring.
pub(super) fn draw_focus_ring(
    target: &mut Surface,
    rect: Rect,
    clip: Rect,
    accent: Color,
    a11y: A11yConfig,
    scale_pct: u16,
) {
    let Some(vis_clip) = clip.intersect(target.bounds()) else {
        return;
    };
    if !a11y.focus_ring || rect.is_empty() || rect.intersect(vis_clip).is_none() {
        return;
    }
    if a11y.high_contrast {
        draw_rect_outline_clipped(target, rect, 3, HC_FOCUS_OUTER, vis_clip);
        if rect.w > 8 && rect.h > 8 {
            let inner = Rect::new(rect.x + 3, rect.y + 3, rect.w - 6, rect.h - 6);
            draw_rect_outline_clipped(target, inner, 1, HC_FOCUS_INNER, vis_clip);
        }
    } else {
        let t = if scale_pct == 200 {
            4
        } else if scale_pct == 150 {
            3
        } else {
            2
        };
        let radius = super::shell_theme::dp(FOCUS_RING_RADIUS, u32::from(scale_pct));
        crate::draw::stroke_rounded_rect(target, rect, radius, t, accent, vis_clip);
    }
}

fn draw_rect_outline_clipped(
    target: &mut Surface,
    rect: Rect,
    thickness: u32,
    color: Color,
    clip: Rect,
) {
    if rect.is_empty() || thickness == 0 {
        return;
    }
    let t = thickness.min(rect.w).min(rect.h);
    let edges = [
        Rect::new(rect.x, rect.y, rect.w, t),
        Rect::new(rect.x, rect.bottom().saturating_sub(t as i32), rect.w, t),
        Rect::new(rect.x, rect.y, t, rect.h),
        Rect::new(rect.right().saturating_sub(t as i32), rect.y, t, rect.h),
    ];
    for edge in edges {
        if let Some(vis) = edge.intersect(clip) {
            target.fill_rect(vis, color);
        }
    }
}

/// Physical or virtual display scanout descriptor managed by [`Desktop`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MonitorDesc {
    pub id: u32,
    pub name: String,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub scale_pct: u16,
    pub primary: bool,
    pub active: bool,
}

/// One recorded semantic screen-reader focus announcement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScreenReaderEntry {
    pub seq: u64,
    pub window_id: WindowId,
    pub node_id: NodeId,
    pub role: String,
    pub name: String,
    pub text: String,
    pub value: String,
    pub announcement: String,
}

/// Formats a concise human-readable screen-reader announcement string.
pub fn format_announcement(role: &str, name: &str, text: &str, value: &str) -> String {
    let label = if !name.is_empty() {
        name
    } else if !text.is_empty() {
        text
    } else {
        "(unnamed)"
    };
    if !value.is_empty() {
        format!("{role}: {label} = {value}")
    } else if !text.is_empty() && text != label {
        format!("{role}: {label} ({text})")
    } else {
        format!("{role}: {label}")
    }
}

impl Desktop {
    pub(super) fn default_monitors(width: u32, height: u32, scale_pct: u16) -> Vec<MonitorDesc> {
        vec![MonitorDesc {
            id: 0,
            name: "Primary-0".into(),
            x: 0,
            y: 0,
            width,
            height,
            scale_pct,
            primary: true,
            active: true,
        }]
    }

    pub(super) fn sync_primary_monitor(&mut self, width: u32, height: u32) {
        let eff_scale = self.chrome_scale_pct().min(u32::from(u16::MAX)) as u16;
        if let Some(m) = self.monitors.iter_mut().find(|m| m.id == 0) {
            (m.width, m.height, m.scale_pct) = (width, height, eff_scale);
        }
        if let Some(sec) = self.monitors.iter_mut().find(|m| m.id == 1) {
            sec.x = width as i32;
        }
    }

    pub const fn a11y_config(&self) -> A11yConfig {
        self.a11y
    }
    pub const fn scale_pct(&self) -> u16 {
        self.scale_pct
    }
    pub const fn ui_font_px(&self) -> u32 {
        ui_font_px_for_scale(self.chrome_scale_pct() as u16)
    }
    pub fn monitors(&self) -> &[MonitorDesc] {
        &self.monitors
    }
    pub fn screen_reader_log(&self) -> &[ScreenReaderEntry] {
        &self.sr_log
    }

    pub fn set_a11y_config(&mut self, mut cfg: A11yConfig) {
        cfg.magnifier_pct = A11yConfig::clamp_magnifier(cfg.magnifier_pct);
        self.a11y = cfg;
        self.mark_full_dirty();
    }

    /// Toggles persistent light-sensitive dark mode, pinning the active theme to dark when enabled.
    pub fn set_light_sensitive_mode(&mut self, enabled: bool) {
        self.a11y.light_sensitive_mode = enabled;
        if enabled {
            self.set_theme(ThemeMode::Dark);
        }
        self.mark_full_dirty();
    }

    /// Sets the active software color-vision filter stored on [`A11yConfig`].
    pub fn set_color_filter(&mut self, filter: ColorFilter) {
        self.a11y.color_filter = filter;
        self.mark_full_dirty();
    }

    pub fn set_scale_pct(&mut self, scale_pct: u16) -> Result<u16, UiError> {
        let valid = normalize_scale_pct(scale_pct).ok_or(UiError::InvalidGeometry)?;
        self.scale_pct = valid;
        let eff_scale = self.chrome_scale_pct().min(u32::from(u16::MAX)) as u16;
        if let Some(m) = self.monitors.iter_mut().find(|m| m.id == 0) {
            m.scale_pct = eff_scale;
        }
        self.mark_full_dirty();
        Ok(valid)
    }

    pub fn set_secondary_monitor(
        &mut self,
        enabled: bool,
        width: u32,
        height: u32,
        scale_pct: u16,
    ) -> Result<(), UiError> {
        if !enabled {
            self.monitors.retain(|m| m.id != 1);
            return Ok(());
        }
        let eff_w = if width == 0 { self.width() } else { width };
        let eff_h = if height == 0 { self.height() } else { height };
        let eff_scale = if scale_pct == 0 {
            100
        } else {
            normalize_scale_pct(scale_pct).ok_or(UiError::InvalidGeometry)?
        };
        if !(320..=3840).contains(&eff_w) || !(240..=2160).contains(&eff_h) {
            return Err(UiError::InvalidGeometry);
        }
        let sec = MonitorDesc {
            id: 1,
            name: "Virtual-1".into(),
            x: self.width() as i32,
            y: 0,
            width: eff_w,
            height: eff_h,
            scale_pct: eff_scale,
            primary: false,
            active: true,
        };
        if let Some(slot) = self.monitors.iter_mut().find(|m| m.id == 1) {
            *slot = sec;
        } else {
            self.monitors.push(sec);
        }
        Ok(())
    }

    pub fn focus_prev(&mut self, window_id: WindowId) -> Result<Option<NodeId>, UiError> {
        let win = self
            .windows
            .iter_mut()
            .find(|w| w.id == window_id)
            .ok_or(UiError::WindowNotFound)?;
        let (focused, bounds) = (win.tree.focus_prev(), win.bounds);
        if let Some(fid) = focused {
            self.sync_caret_to_end(window_id, fid);
            self.mark_clamped_dirty(bounds);
        }
        Ok(focused)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn push_screen_reader_entry(
        &mut self,
        window_id: WindowId,
        node_id: NodeId,
        role: &str,
        name: &str,
        text: &str,
        value: &str,
        is_private: bool,
    ) -> ScreenReaderEntry {
        let (safe_name, safe_text, safe_value, _) =
            sanitize_screen_reader_fields(role, name, text, value, is_private);
        let announcement = format_announcement(role, &safe_name, &safe_text, &safe_value);
        let seq = self.next_sr_seq;
        self.next_sr_seq = seq.saturating_add(1);
        let entry = ScreenReaderEntry {
            seq,
            window_id,
            node_id,
            role: String::from(role),
            name: safe_name,
            text: safe_text,
            value: safe_value,
            announcement,
        };
        if self.sr_log.len() >= MAX_SCREEN_READER_LOG {
            self.sr_log.remove(0);
        }
        self.sr_log.push(entry.clone());
        entry
    }

    pub(super) fn record_screen_reader_focus(
        &mut self,
        window_id: WindowId,
        node_id: NodeId,
    ) -> Option<ScreenReaderEntry> {
        let node = self.window(window_id)?.tree.get(node_id)?;
        let role = node.role.as_str();
        let private = is_private_semantic_node(node);
        let (name, text, value) = (node.name.clone(), node.text.clone(), node.value.clone());
        Some(self.push_screen_reader_entry(window_id, node_id, role, &name, &text, &value, private))
    }

    pub fn focus_cycle(
        &mut self,
        window_id: WindowId,
        reverse: bool,
    ) -> Result<Option<ScreenReaderEntry>, UiError> {
        self.activate_window(window_id)?;
        self.focus_visible = true;
        let focused = if reverse {
            self.focus_prev(window_id)?
        } else {
            self.focus_next(window_id)?
        };
        if self.a11y.magnifier_pct > 100 {
            self.mark_magnifier_dirty();
        }
        Ok(focused.and_then(|nid| self.record_screen_reader_focus(window_id, nid)))
    }

    pub fn magnifier_lens_rect(&self) -> Option<Rect> {
        let work = self.work_area();
        if work.w < MAG_LENS_W + 16 || work.h < MAG_LENS_H + 16 {
            return None;
        }
        let x = work.right() - MAG_LENS_W as i32 - 8;
        let y = work.bottom() - MAG_LENS_H as i32 - 8;
        Some(Rect::new(x, y, MAG_LENS_W, MAG_LENS_H))
    }

    pub(super) fn mark_magnifier_dirty(&mut self) {
        if let Some(rect) = self.magnifier_lens_rect() {
            self.mark_clamped_dirty(rect);
        }
    }

    pub(crate) const fn overlay_focus_idx(&self) -> Option<usize> {
        self.m92.overlay_focus_idx
    }

    pub(crate) fn set_overlay_focus_idx(&mut self, idx: Option<usize>, focus_visible: bool) {
        self.m92.overlay_focus_idx = idx;
        if focus_visible {
            self.focus_visible = true;
        }
        self.mark_full_dirty();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::{InputEvent, KEY_LEFTSHIFT};
    use crate::semantic::{Role, SemanticNode, SemanticTree};

    #[test]
    fn scale_monitors_hc_magnifier_focus_cycle_and_sr_log() {
        let mut d = Desktop::new(800, 600);
        assert_eq!((d.scale_pct(), d.monitors().len()), (100, 1));
        assert_eq!(d.monitors()[0].name, "Primary-0");
        assert_eq!((d.set_scale_pct(125), d.ui_font_px()), (Ok(125), 16));
        assert_eq!((d.set_scale_pct(150), d.ui_font_px()), (Ok(150), 19));
        assert_eq!((d.set_scale_pct(200), d.ui_font_px()), (Ok(200), 26));
        assert_eq!(d.set_scale_pct(133), Err(UiError::InvalidGeometry));

        d.set_secondary_monitor(true, 1024, 768, 150).unwrap();
        assert_eq!((d.monitors().len(), d.monitors()[1].x), (2, 800));
        assert_eq!(d.monitors()[1].name, "Virtual-1");
        assert!(d.resize_desktop(1024, 768));
        assert_eq!((d.monitors()[0].width, d.monitors()[1].x), (1024, 1024));
        d.set_secondary_monitor(false, 0, 0, 100).unwrap();
        assert_eq!(d.monitors().len(), 1);

        let wid = d
            .open_window(1, "Demo".into(), Rect::new(40, 100, 360, 260))
            .unwrap();
        let mut tree = SemanticTree::for_window("Demo", Rect::new(0, 0, 358, 225));
        let mut btn = SemanticNode::new(1, Role::Button, "Apply", Rect::new(12, 12, 96, 28));
        btn.text = "Apply".into();
        tree.add_node(0, btn);
        let mut inp = SemanticNode::new(2, Role::TextInput, "Filter", Rect::new(12, 52, 160, 26));
        inp.value = "notes".into();
        tree.add_node(0, inp);
        d.set_window_tree(wid, tree).unwrap();

        let a1 = d.focus_cycle(wid, false).unwrap().unwrap();
        let a2 = d.focus_cycle(wid, false).unwrap().unwrap();
        assert_eq!(
            (a1.announcement.as_str(), a2.announcement.as_str()),
            ("button: Apply", "text_input: Filter = notes")
        );
        assert_eq!(d.focus_cycle(wid, true).unwrap().unwrap().node_id, 1);

        let cfg = A11yConfig {
            high_contrast: true,
            magnifier_pct: 200,
            screen_reader: true,
            focus_ring: true,
            ..A11yConfig::default()
        };
        d.set_a11y_config(cfg);
        let top_bar = d.top_bar_rect().expect("top bar visible");
        let c = crate::compositor::chrome::v5_client_rect(
            d.window(wid).unwrap().bounds,
            d.window(wid).unwrap().flags,
            u32::from(d.scale_pct()),
        );
        let lens = d.magnifier_lens_rect().unwrap();
        let (s, _) = d.render();
        let px = |x, y| s.get_pixel(x, y);
        assert_eq!(px(2, 2), Some(HC_DESKTOP_BG));
        assert_eq!(
            px(top_bar.x + top_bar.w as i32 / 2, top_bar.y),
            Some(HC_STATUS_BORDER)
        );
        assert_eq!(
            (px(40, 100), px(42, 102)),
            (Some(HC_BORDER_ACTIVE), Some(HC_BORDER_ACTIVE))
        );
        assert_eq!(px(180, 120), Some(HC_TITLE_ACTIVE));
        assert_eq!(px(c.x + 12, c.y + 12), Some(HC_FOCUS_OUTER));
        assert_eq!(px(c.x + 15, c.y + 15), Some(HC_FOCUS_INNER));
        assert_eq!(px(lens.x, lens.y), Some(HC_MAG_BORDER));

        let key = |code| InputEvent::Key {
            code,
            pressed: true,
        };
        d.handle_input(key(15));
        assert_eq!(d.screen_reader_log().last().unwrap().node_id, 2);
        d.handle_input(key(KEY_LEFTSHIFT));
        d.handle_input(key(15));
        assert_eq!(d.screen_reader_log().last().unwrap().node_id, 1);
        for _ in 0..70 {
            let _ = d.focus_cycle(wid, false).unwrap();
        }
        assert_eq!(d.screen_reader_log().len(), MAX_SCREEN_READER_LOG);

        let raw: Vec<u8> = (0..16).flat_map(|_| 0xFF11_2233u32.to_le_bytes()).collect();
        assert_eq!(d.present_surface_zero_copy(wid, &raw, 4, 4, 4, 2), Ok(16));
        let cs = d.window(wid).unwrap().client_surface.as_ref().unwrap();
        assert_eq!(cs.get_pixel(7, 7), Some(Color::rgb(0x11, 0x22, 0x33)));
    }
}
