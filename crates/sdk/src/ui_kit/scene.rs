// SPDX-License-Identifier: Apache-2.0
//! Compact Aurora Forge v5 RBus scene builder (`nodes` + v5 `cmds`) for native GUI apps.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::rbus::Value;

use super::text_metrics::text_width;
use super::tokens::ThemePalette;

/// Semantic button emphasis styles in Aurora Forge v5.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonStyle {
    Primary,
    Secondary,
    Ghost,
    ActivePill,
    Success,
    Warning,
    Danger,
}

/// Optional interaction state overrides for [`SceneBuilder::button_with_opts`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ButtonOpts {
    pub focused: bool,
    pub disabled: bool,
}

/// Semantic pill/badge tones in Aurora Forge v5.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadgeTone {
    Accent,
    Success,
    Warning,
    Danger,
    Info,
    Neutral,
}

/// Gradient direction constants matching `apps/rbus-broker/src/engine/ui_ops.rs`.
pub const GRADIENT_VERTICAL: u64 = 0;
pub const GRADIENT_HORIZONTAL: u64 = 1;
pub const GRADIENT_DIAGONAL: u64 = 2;

/// Drop shadow elevation constants matching `apps/rbus-broker/src/engine/ui_ops.rs`.
pub const SHADOW_CARD: u64 = 0;
pub const SHADOW_WINDOW: u64 = 1;
pub const SHADOW_ACTIVE: u64 = 2;
pub const SHADOW_FLOATING: u64 = 3;

/// Font weight constants matching `apps/rbus-broker/src/engine/ui_ops.rs`.
pub const WEIGHT_REGULAR: u64 = 0;
pub const WEIGHT_MEDIUM: u64 = 1;
pub const WEIGHT_BOLD: u64 = 2;

/// Font family constants matching `apps/rbus-broker/src/engine/ui_ops.rs`.
pub const FAMILY_SANS: u64 = 0;
pub const FAMILY_MONO: u64 = 1;

/// Builder accumulating semantic accessibility nodes and Aurora Forge v5 draw commands.
#[derive(Clone, Debug, Default)]
pub struct SceneBuilder {
    pub nodes: Vec<Value>,
    pub cmds: Vec<Value>,
    root_children: Vec<Value>,
}

impl SceneBuilder {
    pub fn new() -> Self {
        Self {
            nodes: Vec::with_capacity(32),
            cmds: Vec::with_capacity(96),
            root_children: Vec::with_capacity(32),
        }
    }

    /// Finalizes the scene by inserting root document node `id=0` at index 0 and returning
    /// `(nodes, cmds)` ready for `ui.set_scene`.
    pub fn finish(mut self, title: &str, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
        let root = Self::make_node(
            0,
            "document",
            title,
            "",
            "",
            false,
            (0, 0, w, h),
            Vec::new(),
            self.root_children,
        );
        self.nodes.insert(0, root);
        (self.nodes, self.cmds)
    }

    /// Appends a raw semantic node and registers its `id` as a child of the root document.
    #[allow(clippy::too_many_arguments)]
    pub fn push_node(
        &mut self,
        id: u64,
        role: &str,
        name: &str,
        text: &str,
        value: &str,
        focused: bool,
        bounds: (u64, u64, u64, u64),
        actions: &[&str],
    ) {
        self.root_children.push(Value::U64(id));
        let act_vals = actions
            .iter()
            .map(|a| Value::Str(String::from(*a)))
            .collect();
        self.nodes.push(Self::make_node(
            id,
            role,
            name,
            text,
            value,
            focused,
            bounds,
            act_vals,
            Vec::new(),
        ));
    }

    #[allow(clippy::too_many_arguments)]
    fn make_node(
        id: u64,
        role: &str,
        name: &str,
        text: &str,
        value: &str,
        focused: bool,
        bounds: (u64, u64, u64, u64),
        actions: Vec<Value>,
        children: Vec<Value>,
    ) -> Value {
        Value::Map(vec![
            (String::from("id"), Value::U64(id)),
            (String::from("role"), Value::Str(String::from(role))),
            (String::from("name"), Value::Str(String::from(name))),
            (String::from("text"), Value::Str(String::from(text))),
            (String::from("value"), Value::Str(String::from(value))),
            (String::from("href"), Value::Str(String::new())),
            (String::from("focused"), Value::Bool(focused)),
            (String::from("x"), Value::U64(bounds.0)),
            (String::from("y"), Value::U64(bounds.1)),
            (String::from("w"), Value::U64(bounds.2)),
            (String::from("h"), Value::U64(bounds.3)),
            (String::from("actions"), Value::List(actions)),
            (String::from("children"), Value::List(children)),
        ])
    }

    /// Low-level `fill_rect` command.
    pub fn fill_rect(&mut self, x: u64, y: u64, w: u64, h: u64, color: u32) {
        if w == 0 || h == 0 {
            return;
        }
        self.cmds.push(Value::Map(vec![
            (String::from("kind"), Value::Str(String::from("fill_rect"))),
            (String::from("x"), Value::U64(x)),
            (String::from("y"), Value::U64(y)),
            (String::from("w"), Value::U64(w)),
            (String::from("h"), Value::U64(h)),
            (String::from("color"), Value::U64(u64::from(color))),
        ]));
    }

    /// Low-level v5 `rounded_rect` command.
    pub fn rounded_rect(&mut self, x: u64, y: u64, w: u64, h: u64, radius: u16, color: u32) {
        if w == 0 || h == 0 {
            return;
        }
        self.cmds.push(Value::Map(vec![
            (
                String::from("kind"),
                Value::Str(String::from("rounded_rect")),
            ),
            (String::from("x"), Value::U64(x)),
            (String::from("y"), Value::U64(y)),
            (String::from("w"), Value::U64(w)),
            (String::from("h"), Value::U64(h)),
            (String::from("radius"), Value::U64(u64::from(radius))),
            (String::from("color"), Value::U64(u64::from(color))),
        ]));
    }

    /// Low-level v5 `rounded_border` command.
    #[allow(clippy::too_many_arguments)]
    pub fn rounded_border(
        &mut self,
        x: u64,
        y: u64,
        w: u64,
        h: u64,
        radius: u16,
        thickness: u8,
        color: u32,
    ) {
        if w == 0 || h == 0 || thickness == 0 {
            return;
        }
        self.cmds.push(Value::Map(vec![
            (
                String::from("kind"),
                Value::Str(String::from("rounded_border")),
            ),
            (String::from("x"), Value::U64(x)),
            (String::from("y"), Value::U64(y)),
            (String::from("w"), Value::U64(w)),
            (String::from("h"), Value::U64(h)),
            (String::from("radius"), Value::U64(u64::from(radius))),
            (String::from("thickness"), Value::U64(u64::from(thickness))),
            (String::from("color"), Value::U64(u64::from(color))),
        ]));
    }

    /// Low-level v5 `gradient` command.
    #[allow(clippy::too_many_arguments)]
    pub fn gradient(
        &mut self,
        x: u64,
        y: u64,
        w: u64,
        h: u64,
        radius: u16,
        dir: u64,
        c0: u32,
        c1: u32,
    ) {
        if w == 0 || h == 0 {
            return;
        }
        self.cmds.push(Value::Map(vec![
            (String::from("kind"), Value::Str(String::from("gradient"))),
            (String::from("x"), Value::U64(x)),
            (String::from("y"), Value::U64(y)),
            (String::from("w"), Value::U64(w)),
            (String::from("h"), Value::U64(h)),
            (String::from("radius"), Value::U64(u64::from(radius))),
            (String::from("dir"), Value::U64(dir.min(2))),
            (String::from("c0"), Value::U64(u64::from(c0))),
            (String::from("c1"), Value::U64(u64::from(c1))),
        ]));
    }

    /// Low-level v5 `shadow` command.
    pub fn shadow(&mut self, x: u64, y: u64, w: u64, h: u64, radius: u16, elevation: u64) {
        if w == 0 || h == 0 {
            return;
        }
        self.cmds.push(Value::Map(vec![
            (String::from("kind"), Value::Str(String::from("shadow"))),
            (String::from("x"), Value::U64(x)),
            (String::from("y"), Value::U64(y)),
            (String::from("w"), Value::U64(w)),
            (String::from("h"), Value::U64(h)),
            (String::from("radius"), Value::U64(u64::from(radius))),
            (String::from("elevation"), Value::U64(elevation.min(3))),
        ]));
    }

    /// Low-level v5 `icon` command (`icon_id` from [`super::tokens::icon`]).
    pub fn icon(&mut self, x: u64, y: u64, size: u16, icon_id: u16, color: u32) {
        if size == 0 || icon_id == 0 {
            return;
        }
        self.cmds.push(Value::Map(vec![
            (String::from("kind"), Value::Str(String::from("icon"))),
            (String::from("x"), Value::U64(x)),
            (String::from("y"), Value::U64(y)),
            (String::from("size"), Value::U64(u64::from(size))),
            (String::from("icon_id"), Value::U64(u64::from(icon_id))),
            (String::from("color"), Value::U64(u64::from(color))),
        ]));
    }

    /// Low-level v5 `text_px` command with explicit size, weight, and family.
    #[allow(clippy::too_many_arguments)]
    pub fn text_px(
        &mut self,
        x: u64,
        y: u64,
        px_size: u16,
        weight: u64,
        family: u64,
        color: u32,
        text: &str,
    ) {
        if text.is_empty() {
            return;
        }
        self.cmds.push(Value::Map(vec![
            (String::from("kind"), Value::Str(String::from("text_px"))),
            (String::from("x"), Value::U64(x)),
            (String::from("y"), Value::U64(y)),
            (String::from("px_size"), Value::U64(u64::from(px_size))),
            (String::from("weight"), Value::U64(weight.min(2))),
            (String::from("family"), Value::U64(family.min(1))),
            (String::from("color"), Value::U64(u64::from(color))),
            (String::from("text"), Value::Str(String::from(text))),
        ]));
    }

    /// Legacy crisp `text` command (13px regular sans).
    pub fn text(&mut self, x: u64, y: u64, color: u32, text: &str) {
        self.text_px(x, y, 13, WEIGHT_REGULAR, FAMILY_SANS, color, text);
    }

    /// Legacy crisp `text_mono` command (13px regular mono).
    pub fn text_mono(&mut self, x: u64, y: u64, color: u32, text: &str) {
        self.text_px(x, y, 13, WEIGHT_REGULAR, FAMILY_MONO, color, text);
    }

    /// Draws the clean Aurora Forge window background canvas.
    pub fn window_bg(&mut self, pal: &ThemePalette, w: u64, h: u64) {
        self.fill_rect(0, 0, w, h, pal.bg_window);
    }

    /// Draws a translucent-feel Aurora Forge left sidebar with a 1px right divider.
    pub fn sidebar(&mut self, pal: &ThemePalette, w: u64, h: u64) {
        self.fill_rect(0, 0, w, h, pal.bg_sidebar);
        if w > 0 {
            self.fill_rect(w.saturating_sub(1), 0, 1, h, pal.border_subtle);
        }
    }

    /// Draws an interactive sidebar navigation row with icon, active accent pill, and semantic button node.
    #[allow(clippy::too_many_arguments)]
    pub fn sidebar_item(
        &mut self,
        id: u64,
        name: &str,
        icon_id: u16,
        label: &str,
        active: bool,
        x: u64,
        y: u64,
        w: u64,
        h: u64,
        pal: &ThemePalette,
    ) {
        if active {
            self.rounded_rect(x, y, w, h, 6, pal.bg_hover);
            self.rounded_rect(x, y + h / 4, 3, h / 2, 1, pal.accent);
        }
        let fg = if active {
            if pal.dark {
                pal.text_primary
            } else {
                pal.accent
            }
        } else {
            pal.text_secondary
        };
        let icon_sz: u16 = 16;
        let iy = y + h.saturating_sub(u64::from(icon_sz)) / 2;
        self.icon(x + 10, iy, icon_sz, icon_id, fg);
        let ty = center_text_y(y, h, 13);
        let weight = if active {
            WEIGHT_MEDIUM
        } else {
            WEIGHT_REGULAR
        };
        self.text_px(x + 34, ty, 13, weight, FAMILY_SANS, fg, label);
        self.push_node(
            id,
            "button",
            name,
            label,
            "",
            false,
            (x, y, w, h),
            &["click"],
        );
    }

    /// Draws an elevated Aurora Forge surface card with `radius` corners and a 1px subtle border.
    pub fn card(&mut self, pal: &ThemePalette, x: u64, y: u64, w: u64, h: u64, radius: u16) {
        self.rounded_rect(x, y, w, h, radius, pal.bg_surface);
        self.rounded_border(x, y, w, h, radius, 1, pal.border_subtle);
    }

    /// Draws a horizontal 1px hairline divider.
    pub fn divider(&mut self, pal: &ThemePalette, x: u64, y: u64, w: u64) {
        self.fill_rect(x, y, w, 1, pal.border_subtle);
    }

    /// Draws an interactive rounded Aurora Forge button and registers its semantic `"button"` node
    /// with `focused: false` by default (visual emphasis never hijacks keyboard focus).
    #[allow(clippy::too_many_arguments)]
    pub fn button(
        &mut self,
        id: u64,
        name: &str,
        label: &str,
        style: ButtonStyle,
        x: u64,
        y: u64,
        w: u64,
        h: u64,
        pal: &ThemePalette,
    ) {
        self.button_with_opts(
            id,
            name,
            label,
            style,
            x,
            y,
            w,
            h,
            pal,
            ButtonOpts::default(),
        );
    }

    /// Draws a disabled rounded button with muted visuals and semantic `actions: ["disabled"]`.
    #[allow(clippy::too_many_arguments)]
    pub fn button_disabled(
        &mut self,
        id: u64,
        name: &str,
        label: &str,
        style: ButtonStyle,
        x: u64,
        y: u64,
        w: u64,
        h: u64,
        pal: &ThemePalette,
    ) {
        self.button_with_opts(
            id,
            name,
            label,
            style,
            x,
            y,
            w,
            h,
            pal,
            ButtonOpts {
                focused: false,
                disabled: true,
            },
        );
    }

    /// Draws a rounded Aurora Forge button with explicit focus/disabled options.
    #[allow(clippy::too_many_arguments)]
    pub fn button_with_opts(
        &mut self,
        id: u64,
        name: &str,
        label: &str,
        style: ButtonStyle,
        x: u64,
        y: u64,
        w: u64,
        h: u64,
        pal: &ThemePalette,
        opts: ButtonOpts,
    ) {
        let (bg, mut border, fg, weight) = if opts.disabled {
            (
                pal.bg_row_alt,
                pal.border_subtle,
                pal.text_muted,
                WEIGHT_REGULAR,
            )
        } else {
            match style {
                ButtonStyle::Primary => (pal.accent, pal.accent, pal.text_on_accent, WEIGHT_MEDIUM),
                ButtonStyle::Secondary => (
                    pal.bg_elevated,
                    pal.border_subtle,
                    pal.text_primary,
                    WEIGHT_MEDIUM,
                ),
                ButtonStyle::Ghost => (
                    pal.bg_row_alt,
                    pal.border_subtle,
                    pal.text_secondary,
                    WEIGHT_MEDIUM,
                ),
                ButtonStyle::ActivePill => (
                    pal.accent_soft,
                    pal.border_subtle,
                    pal.text_primary,
                    WEIGHT_BOLD,
                ),
                ButtonStyle::Success => (
                    pal.success_soft,
                    pal.border_subtle,
                    pal.success,
                    WEIGHT_MEDIUM,
                ),
                ButtonStyle::Warning => (
                    pal.warning_soft,
                    pal.border_subtle,
                    pal.warning,
                    WEIGHT_MEDIUM,
                ),
                ButtonStyle::Danger => (
                    pal.danger_soft,
                    pal.border_subtle,
                    pal.danger,
                    WEIGHT_MEDIUM,
                ),
            }
        };
        let focused = !opts.disabled && opts.focused;
        let border_thick = if focused {
            border = pal.accent;
            2
        } else {
            1
        };
        let radius = if style == ButtonStyle::ActivePill {
            (h / 2).min(10) as u16
        } else if h <= 24 {
            4
        } else {
            6
        };
        self.rounded_rect(x, y, w, h, radius, bg);
        self.rounded_border(x, y, w, h, radius, border_thick, border);
        let px: u16 = if h <= 24 { 12 } else { 13 };
        let approx_w = text_width(label, px, weight);
        let tx = x + w.saturating_sub(approx_w) / 2;
        let ty = center_text_y(y, h, px);
        self.text_px(tx.max(x + 6), ty, px, weight, FAMILY_SANS, fg, label);
        let actions: &[&str] = if opts.disabled {
            &["disabled"]
        } else {
            &["click"]
        };
        self.push_node(
            id,
            "button",
            name,
            label,
            "",
            focused,
            (x, y, w, h),
            actions,
        );
    }

    /// Draws an icon-only rounded button and registers its semantic `"button"` node.
    #[allow(clippy::too_many_arguments)]
    pub fn icon_button(
        &mut self,
        id: u64,
        name: &str,
        label: &str,
        icon_id: u16,
        active: bool,
        x: u64,
        y: u64,
        w: u64,
        h: u64,
        pal: &ThemePalette,
    ) {
        let (bg, border, fg) = if active {
            (pal.accent_soft, pal.border_subtle, pal.accent)
        } else {
            (pal.bg_elevated, pal.border_subtle, pal.text_primary)
        };
        self.rounded_rect(x, y, w, h, 6, bg);
        self.rounded_border(x, y, w, h, 6, 1, border);
        let sz = (h.min(w).saturating_sub(10)).clamp(12, 20) as u16;
        let ix = x + w.saturating_sub(u64::from(sz)) / 2;
        let iy = y + h.saturating_sub(u64::from(sz)) / 2;
        self.icon(ix, iy, sz, icon_id, fg);
        self.push_node(
            id,
            "button",
            name,
            label,
            "",
            false,
            (x, y, w, h),
            &["click"],
        );
    }

    /// Draws a rounded text input field with accent focus ring and registers its semantic `"input"` node.
    #[allow(clippy::too_many_arguments)]
    pub fn input_field(
        &mut self,
        id: u64,
        name: &str,
        value: &str,
        placeholder: &str,
        focused: bool,
        masked: bool,
        x: u64,
        y: u64,
        w: u64,
        h: u64,
        pal: &ThemePalette,
    ) {
        self.rounded_rect(x, y, w, h, 6, pal.bg_input);
        let (border, thick) = if focused {
            (pal.accent, 2)
        } else {
            (pal.border_subtle, 1)
        };
        self.rounded_border(x, y, w, h, 6, thick, border);
        let display: String = if value.is_empty() {
            String::from(placeholder)
        } else if masked {
            let mut s = String::new();
            for _ in value.chars() {
                s.push('*');
            }
            if focused {
                s.push('|');
            }
            s
        } else if focused {
            let mut s = String::from(value);
            s.push('|');
            s
        } else {
            String::from(value)
        };
        let fg = if value.is_empty() {
            pal.text_muted
        } else {
            pal.text_primary
        };
        let ty = center_text_y(y, h, 13);
        self.text_px(x + 12, ty, 13, WEIGHT_REGULAR, FAMILY_SANS, fg, &display);
        self.push_node(
            id,
            "text_input",
            name,
            &display,
            value,
            focused,
            (x, y, w, h),
            &["focus", "click", "set_value", "submit"],
        );
    }

    /// Draws a soft semantic status pill badge (non-interactive).
    #[allow(clippy::too_many_arguments)]
    pub fn badge(
        &mut self,
        label: &str,
        tone: BadgeTone,
        x: u64,
        y: u64,
        w: u64,
        h: u64,
        pal: &ThemePalette,
    ) {
        let (bg, fg) = match tone {
            BadgeTone::Accent => (pal.accent_soft, pal.accent),
            BadgeTone::Success => (pal.success_soft, pal.success),
            BadgeTone::Warning => (pal.warning_soft, pal.warning),
            BadgeTone::Danger => (pal.danger_soft, pal.danger),
            BadgeTone::Info => (pal.info_soft, pal.info),
            BadgeTone::Neutral => (pal.bg_row_alt, pal.text_muted),
        };
        let r = (h / 2).min(12) as u16;
        self.rounded_rect(x, y, w, h, r, bg);
        let approx_w = text_width(label, 11, WEIGHT_MEDIUM);
        let tx = x + w.saturating_sub(approx_w) / 2;
        let ty = center_text_y(y, h, 11);
        self.text_px(tx.max(x + 6), ty, 11, WEIGHT_MEDIUM, FAMILY_SANS, fg, label);
    }

    /// Draws a rounded progress bar (`pct` clamped to `0..=100`).
    pub fn progress_bar(&mut self, pct: u8, x: u64, y: u64, w: u64, h: u64, pal: &ThemePalette) {
        let r = (h / 2).min(8) as u16;
        self.rounded_rect(x, y, w, h, r, pal.bg_elevated);
        let clamped = u64::from(pct.min(100));
        let fill_w = (w.saturating_mul(clamped)) / 100;
        if fill_w > 0 {
            self.rounded_rect(x, y, fill_w.max(h.min(w)), h, r, pal.accent);
        }
    }
}

/// Computes the vertical top `y` to center `px_size` text inside a box `[y, y + h)`.
pub const fn center_text_y(y: u64, h: u64, px_size: u16) -> u64 {
    let px = px_size as u64;
    if h <= px { y } else { y + (h - px) / 2 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui_kit::tokens::{AccentKind, ThemePack, icon, parse_shell_config};

    #[test]
    fn dark_and_light_palettes_contrast_and_accent_sync() {
        use crate::ui_kit::tokens::{app_badge_color, app_badge_tint};

        let dark = ThemePalette::dark();
        let light = ThemePalette::light();
        assert!(dark.dark && !light.dark);
        assert_ne!(dark.bg_window, light.bg_window);
        assert_ne!(dark.text_primary, light.text_primary);
        assert_eq!(dark.accent, 0xFF35_84E4);
        assert_eq!(dark.bg_window, 0xFF1E_1E22);
        assert_eq!(dark.bg_surface, 0xFF2C_2C32);
        assert_eq!(dark.bg_elevated, 0xFF35_353C);
        assert_eq!(dark.bg_sidebar, 0xFF26_262B);
        assert_eq!(dark.bg_input, 0xFF18_181B);
        assert_eq!(dark.border_subtle, 0xFF38_3840);
        assert_eq!(dark.border_strong, 0xFF4C_4C57);
        assert_eq!(dark.text_primary, 0xFFF4_F4F6);
        assert_eq!(light.bg_window, 0xFFFA_FAFB);
        assert_eq!(light.bg_surface, 0xFFFF_FFFF);
        assert_eq!(light.bg_sidebar, 0xFFEB_EBED);
        assert_eq!(light.border_subtle, 0xFFD9_DCE2);
        assert_eq!(light.border_strong, 0xFFC5_C9D1);
        assert_eq!(light.accent, 0xFF2B_66BF);

        // All 5 curated ThemePacks expose distinct window canvases and lossless string names.
        let tokyo = ThemePalette::for_pack(ThemePack::TokyoNight, AccentKind::Azure);
        let cat = ThemePalette::for_pack(ThemePack::CatppuccinMocha, AccentKind::Amethyst);
        let nord = ThemePalette::for_pack(ThemePack::Nord, AccentKind::Copper);
        assert_eq!(tokyo.bg_window, 0xFF1A_1B26);
        assert_eq!(cat.bg_window, 0xFF1E_1E2E);
        assert_eq!(nord.bg_window, 0xFF2E_3440);
        for pack in ThemePack::ALL {
            assert_eq!(ThemePack::from_name(pack.as_str()), Some(pack));
            assert_eq!(ThemePack::from_u8(pack as u8), Some(pack));
        }

        // Extended v6 icon constants `60..=90`.
        assert_eq!(icon::WIFI_0, 60);
        assert_eq!(icon::WIFI_4, 64);
        assert_eq!(icon::LOCK_OPEN, 65);
        assert_eq!(icon::BATTERY_0, 78);
        assert_eq!(icon::BATTERY_CHARGING, 83);
        assert_eq!(icon::VOLUME_HIGH, 86);
        assert_eq!(icon::BOOKMARK, 90);

        assert_eq!(app_badge_color(icon::TERMINAL, dark.accent), 0xFF10_B981);
        assert_eq!(app_badge_color(icon::BROWSER, dark.accent), 0xFF38_BDF8);
        assert_eq!(app_badge_color(icon::FILES, dark.accent), 0xFF3B_82F6);
        assert_eq!(app_badge_color(icon::EDITOR, dark.accent), 0xFFF5_9E0B);
        assert_eq!(app_badge_color(icon::STORE, dark.accent), 0xFF63_66F1);
        assert_eq!(app_badge_color(icon::COPILOT, dark.accent), 0xFFA8_55F7);
        assert_eq!(
            app_badge_color(icon::SHIELD_CHECK, dark.accent),
            0xFF22_C55E
        );
        assert_eq!(app_badge_color(icon::SETTINGS, dark.accent), 0xFF94_A3B8);
        assert_eq!(app_badge_color(icon::SYSMON, dark.accent), 0xFF06_B6D4);
        assert_eq!(app_badge_color(icon::HWDIAG, dark.accent), 0xFFF9_7316);
        assert_eq!(app_badge_color(icon::INSPECTOR, dark.accent), 0xFF14_B8A6);
        assert_eq!(app_badge_color(icon::HEX_LOGO, dark.accent), dark.accent);
        assert_eq!(app_badge_tint(0xFF10_B981, true), 0x3810_B981);
        assert_eq!(app_badge_tint(0xFF10_B981, false), 0x2610_B981);

        let payload = Value::Map(vec![
            (String::from("theme"), Value::Str(String::from("light"))),
            (String::from("accent"), Value::Str(String::from("emerald"))),
            (
                String::from("layout_mode"),
                Value::Str(String::from("taskbar")),
            ),
            (
                String::from("controls_side"),
                Value::Str(String::from("left")),
            ),
        ]);
        let snap = parse_shell_config(&payload);
        assert!(!snap.dark);
        assert_eq!(snap.theme_pack, ThemePack::Alabaster);
        assert_eq!(snap.accent, AccentKind::Emerald);
        assert_eq!(snap.layout_mode, "taskbar");
        assert_eq!(snap.controls_side, "left");
        assert_eq!(snap.palette().accent, 0xFF1F_8A56);

        let pack_payload = Value::Map(vec![
            (
                String::from("theme_pack"),
                Value::Str(String::from("tokyo-night")),
            ),
            (String::from("accent"), Value::Str(String::from("copper"))),
        ]);
        let pack_snap = parse_shell_config(&pack_payload);
        assert!(pack_snap.dark);
        assert_eq!(pack_snap.theme_pack, ThemePack::TokyoNight);
        assert_eq!(pack_snap.palette().bg_window, 0xFF1A_1B26);
        assert_eq!(pack_snap.palette().accent, 0xFFE9_5420);
    }

    #[test]
    fn scene_builder_emits_valid_v5_commands_and_semantic_nodes() {
        let pal = ThemePalette::dark();
        let mut sb = SceneBuilder::new();
        sb.window_bg(&pal, 800, 600);
        sb.sidebar(&pal, 180, 600);
        sb.sidebar_item(
            10,
            "nav_app",
            icon::SETTINGS,
            "Appearance",
            true,
            12,
            16,
            156,
            34,
            &pal,
        );
        sb.card(&pal, 196, 16, 588, 220, 12);
        sb.button(
            11,
            "apply",
            "Apply",
            ButtonStyle::Primary,
            212,
            180,
            100,
            32,
            &pal,
        );
        sb.input_field(
            12,
            "search",
            "hello",
            "Search...",
            true,
            false,
            212,
            120,
            260,
            34,
            &pal,
        );
        sb.badge("Active", BadgeTone::Success, 340, 186, 72, 22, &pal);
        sb.progress_bar(64, 212, 80, 260, 8, &pal);
        let (nodes, cmds) = sb.finish("Test App", 800, 600);

        assert_eq!(nodes.len(), 4); // root + 3 interactive widgets
        assert_eq!(
            nodes[0].get("role").and_then(Value::as_str),
            Some("document")
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("kind").and_then(Value::as_str) == Some("rounded_rect"))
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("kind").and_then(Value::as_str) == Some("icon"))
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("kind").and_then(Value::as_str) == Some("text_px"))
        );
    }

    #[test]
    fn button_never_hijacks_focus_even_for_primary_style() {
        let pal = ThemePalette::dark();
        let mut sb = SceneBuilder::new();
        for (idx, style) in [
            ButtonStyle::Primary,
            ButtonStyle::Secondary,
            ButtonStyle::Ghost,
            ButtonStyle::ActivePill,
            ButtonStyle::Success,
            ButtonStyle::Warning,
            ButtonStyle::Danger,
        ]
        .into_iter()
        .enumerate()
        {
            sb.button(
                10 + idx as u64,
                "btn",
                "Action",
                style,
                10,
                10 + (idx as u64) * 32,
                100,
                28,
                &pal,
            );
        }
        let (nodes, _) = sb.finish("Buttons", 400, 300);
        for node in nodes.iter().skip(1) {
            assert_eq!(
                node.get("focused").and_then(Value::as_bool),
                Some(false),
                "SceneBuilder::button() must never default focused=true"
            );
        }
    }

    #[test]
    fn button_disabled_and_visual_grammar_distinguish_buttons_cards_and_badges() {
        for pal in [ThemePalette::dark(), ThemePalette::light()] {
            let mut card_sb = SceneBuilder::new();
            card_sb.card(&pal, 0, 0, 200, 100, 8);
            let card_bg = card_sb.cmds[0].get("color").and_then(Value::as_u64);
            let card_border = card_sb.cmds[1].get("color").and_then(Value::as_u64);

            let mut sec_sb = SceneBuilder::new();
            sec_sb.button(1, "sec", "Sec", ButtonStyle::Secondary, 0, 0, 90, 28, &pal);
            assert_eq!(
                sec_sb.cmds[0].get("color").and_then(Value::as_u64),
                Some(u64::from(pal.bg_elevated))
            );
            assert_eq!(
                sec_sb.cmds[1].get("color").and_then(Value::as_u64),
                Some(u64::from(pal.border_subtle))
            );

            let mut ghost_sb = SceneBuilder::new();
            ghost_sb.button(2, "ghost", "Ghost", ButtonStyle::Ghost, 0, 0, 90, 28, &pal);
            let ghost_bg = ghost_sb.cmds[0].get("color").and_then(Value::as_u64);
            let ghost_border = ghost_sb.cmds[1].get("color").and_then(Value::as_u64);
            assert_eq!(ghost_bg, Some(u64::from(pal.bg_row_alt)));
            assert_eq!(ghost_border, Some(u64::from(pal.border_subtle)));
            assert_ne!((ghost_bg, ghost_border), (card_bg, card_border));

            // Calm zero-neon ActivePill & semantic buttons use border_subtle hairline unless focused.
            for style in [
                ButtonStyle::ActivePill,
                ButtonStyle::Success,
                ButtonStyle::Warning,
                ButtonStyle::Danger,
            ] {
                let mut sb = SceneBuilder::new();
                sb.button(3, "btn", "Active", style, 0, 0, 90, 28, &pal);
                assert_eq!(
                    sb.cmds[1].get("kind").and_then(Value::as_str),
                    Some("rounded_border")
                );
                assert_eq!(
                    sb.cmds[1].get("color").and_then(Value::as_u64),
                    Some(u64::from(pal.border_subtle))
                );
                assert_eq!(sb.cmds[1].get("thickness").and_then(Value::as_u64), Some(1));
            }

            // Explicit keyboard focus promotes border to 2px accent ring.
            let mut focus_sb = SceneBuilder::new();
            focus_sb.button_with_opts(
                30,
                "focused_btn",
                "Focus",
                ButtonStyle::Secondary,
                0,
                0,
                90,
                28,
                &pal,
                ButtonOpts {
                    focused: true,
                    disabled: false,
                },
            );
            assert_eq!(
                focus_sb.cmds[1].get("color").and_then(Value::as_u64),
                Some(u64::from(pal.accent))
            );
            assert_eq!(
                focus_sb.cmds[1].get("thickness").and_then(Value::as_u64),
                Some(2)
            );

            let mut badge_sb = SceneBuilder::new();
            badge_sb.badge("ReadOnly", BadgeTone::Neutral, 0, 0, 80, 20, &pal);
            assert!(
                !badge_sb
                    .cmds
                    .iter()
                    .any(|c| c.get("kind").and_then(Value::as_str) == Some("rounded_border")),
                "read-only badge must remain borderless to contrast with clickable pills"
            );

            let mut dis_sb = SceneBuilder::new();
            dis_sb.button_disabled(
                4,
                "dis",
                "Disabled",
                ButtonStyle::Primary,
                0,
                0,
                90,
                28,
                &pal,
            );
            let (dis_nodes, dis_cmds) = dis_sb.finish("Dis", 200, 100);
            let dis_node = &dis_nodes[1];
            assert_eq!(
                dis_node.get("focused").and_then(Value::as_bool),
                Some(false)
            );
            let acts: Vec<&str> = match dis_node.get("actions") {
                Some(Value::List(v)) => v.iter().filter_map(Value::as_str).collect(),
                _ => Vec::new(),
            };
            assert_eq!(acts, vec!["disabled"]);
            assert_eq!(
                dis_cmds[2].get("color").and_then(Value::as_u64),
                Some(u64::from(pal.text_muted))
            );
        }
    }
}
