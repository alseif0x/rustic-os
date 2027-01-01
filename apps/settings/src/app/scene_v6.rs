// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v6 shared Settings shell (`SplitView(216)`, `SplitHeaderBar`,
//! `ScrollState` + `push_clip`/`pop_clip` + `draw_scrollbar`, `Clamp(640)`, `TextFieldState`
//! rendering helper, and RSSI/volume icon helpers).

#![forbid(unsafe_code)]

use alloc::{string::String, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{
        ButtonStyle, CONTROLS_RESERVE_W, Clamp, FAMILY_SANS, RADIUS_MD, SceneBuilder, ScrollState,
        SplitHeaderBar, SplitView, TEXT_ALIGN_LEFT, TextFieldState, ThemePalette, UiRect,
        WEIGHT_MEDIUM, WEIGHT_REGULAR, WEIGHT_SEMIBOLD, center_text_y, icon, text_width,
    },
};

use super::scene::{active_palette, fit_line};
use super::{
    NODE_BTN_CLOSE, NODE_BTN_SWITCH_USER, NODE_HEADING, NODE_STATUS, NODE_TAB_APPEARANCE,
    NODE_TAB_BLUETOOTH, NODE_TAB_COMPAT, NODE_TAB_GENERAL, NODE_TAB_HARDWARE, NODE_TAB_NETWORK,
    NODE_TAB_UPDATES, NODE_TAB_USERS, NODE_TAB_WIFI, SettingsState, SettingsTab,
};

/// Canonical v6 navigation sidebar width on wide (`>= 760dp`) windows (`SplitView(216)`).
pub const SIDEBAR_WIDE_W: u64 = 216;
/// Compact responsive sidebar width on narrow (`< 760dp`) windows so 560/600dp tests fit cleanly.
pub const SIDEBAR_COMPACT_W: u64 = 118;
/// Unified top CSD headerbar height for v6 Settings tabs (matches `CSD_HEADER_HEIGHT_DP`).
pub const SETTINGS_HEADER_H: u64 = 46;
/// Calm bottom status & close bar height.
pub const SETTINGS_FOOTER_H: u64 = 38;

/// Computed v6 responsive geometry for the Settings window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SettingsV6Layout {
    pub(super) cw: u64,
    pub(super) ch: u64,
    pub(super) sidebar: UiRect,
    pub(super) header: UiRect,
    pub(super) viewport: UiRect,
    pub(super) content: UiRect,
    pub(super) footer: UiRect,
}

impl SettingsV6Layout {
    pub(super) fn from_client(client_w: u64, client_h: u64) -> Self {
        let cw = client_w.max(460);
        let ch = client_h.max(460);
        let full = UiRect::from_size(cw, ch);
        let (wide_side, wide_main) = SplitView::new(SIDEBAR_WIDE_W, 760).layout(full);
        let (sidebar, main_pane) = match wide_side {
            Some(s) => (s, wide_main),
            None => full.split_left(SIDEBAR_COMPACT_W),
        };
        let (header, below_hdr) = main_pane.split_top(SETTINGS_HEADER_H);
        let (viewport, footer) = below_hdr.split_bottom(SETTINGS_FOOTER_H);
        let pad_x = if viewport.w >= 520 { 16 } else { 10 };
        let content = Clamp::with_margin(640, pad_x).apply(viewport);
        Self {
            cw,
            ch,
            sidebar,
            header,
            viewport,
            content,
            footer,
        }
    }
}

/// Renders the shared Desktop v6 sidebar + header chrome for all 9 Settings tabs.
///
/// When `compact_header` is `true`, uses the 30dp header band expected by legacy-positioned
/// Hardware & Compat tabs (`y >= 32`); otherwise draws a full `SplitHeaderBar`.
pub(super) fn begin_v6_shell(
    state: &SettingsState,
    client_w: u64,
    client_h: u64,
    section_title: &str,
    compact_header: bool,
) -> (SceneBuilder, ThemePalette, SettingsV6Layout) {
    let pal = active_palette(state);
    let lay = SettingsV6Layout::from_client(client_w, client_h);
    let mut sb = SceneBuilder::new();

    // Window background & calm tonal sidebar (zero neon borders).
    sb.fill_rect(0, 0, lay.cw, lay.ch, pal.bg_window);
    sb.fill_rect(0, 0, lay.sidebar.w, lay.ch, pal.bg_sidebar);
    sb.fill_rect(
        lay.sidebar.right().saturating_sub(1),
        0,
        1,
        lay.ch,
        pal.border_subtle,
    );

    let wide = lay.sidebar.w >= 170;
    if compact_header {
        // Brand title in sidebar top band.
        sb.icon(12, 10, 16, icon::SETTINGS, pal.accent);
        sb.text_v6(
            34,
            10,
            lay.sidebar.w.saturating_sub(42) as u16,
            14,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            pal.text_primary,
            if wide { "Settings" } else { "Config" },
        );
        sb.fill_rect(
            12,
            34,
            lay.sidebar.w.saturating_sub(24),
            1,
            pal.border_subtle,
        );
        sb.text_v6(
            lay.content.x,
            8,
            lay.content.w as u16,
            15,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            pal.text_primary,
            section_title,
        );
        sb.push_node(
            NODE_HEADING,
            "heading",
            "Title",
            "RusticOS Settings",
            "",
            false,
            (lay.content.x, 6, lay.content.w, 22),
            &[],
        );
    } else {
        // Unified v6 CSD SplitHeaderBar spanning sidebar + content header.
        let controls_on_left = state.shell_theme.controls_side.eq_ignore_ascii_case("left");
        let mut hdr =
            SplitHeaderBar::new(UiRect::new(0, 0, lay.cw, SETTINGS_HEADER_H), section_title);
        hdr.sidebar_w = Some(lay.sidebar.w);
        hdr.sidebar_title = Some(if wide { "Settings" } else { "Config" });
        hdr.controls_on_left = controls_on_left;
        hdr.controls_reserve_w = CONTROLS_RESERVE_W;
        hdr.render(&mut sb, &pal);
        let head_x = lay.header.x + 12;
        let head_w = if controls_on_left {
            lay.header.w.saturating_sub(24)
        } else {
            lay.header.w.saturating_sub(CONTROLS_RESERVE_W + 24)
        };
        sb.push_node(
            NODE_HEADING,
            "heading",
            "Title",
            "RusticOS Settings",
            "",
            false,
            (head_x, 8, head_w, SETTINGS_HEADER_H.saturating_sub(14)),
            &[],
        );
    }

    // 9 Navigation tabs (compact vertical pitch guarantees zero overlap even at client_h=460).
    let item_x = 8u64;
    let item_w = lay.sidebar.w.saturating_sub(16);
    let nav_top = if compact_header {
        42u64
    } else {
        SETTINGS_HEADER_H + 8
    };
    let sw_y = lay.ch.saturating_sub(38);
    let nav_avail = sw_y.saturating_sub(nav_top + 10);
    let step = (nav_avail / 9).clamp(32, 38);
    let row_h = step.saturating_sub(4).clamp(28, 34);

    let nav_items: [(u64, &str, u16, &str, SettingsTab); 9] = [
        (
            NODE_TAB_APPEARANCE,
            "TabAppearance",
            icon::SLIDERS,
            if wide { "Appearance" } else { "Look" },
            SettingsTab::Appearance,
        ),
        (
            NODE_TAB_GENERAL,
            "TabGeneral",
            icon::SETTINGS,
            "General",
            SettingsTab::General,
        ),
        (
            NODE_TAB_USERS,
            "TabUsers",
            icon::LOGIN,
            "Users",
            SettingsTab::Users,
        ),
        (
            NODE_TAB_NETWORK,
            "TabNetwork",
            icon::ETHERNET,
            "Network",
            SettingsTab::Network,
        ),
        (
            NODE_TAB_WIFI,
            "TabWifi",
            icon::WIFI,
            "Wi-Fi",
            SettingsTab::Wifi,
        ),
        (
            NODE_TAB_BLUETOOTH,
            "TabBluetooth",
            icon::BLUETOOTH,
            if wide { "Bluetooth" } else { "BT" },
            SettingsTab::Bluetooth,
        ),
        (
            NODE_TAB_HARDWARE,
            "TabHardware",
            icon::HWDIAG,
            if wide { "Hardware" } else { "HW" },
            SettingsTab::Hardware,
        ),
        (
            NODE_TAB_COMPAT,
            "TabCompat",
            icon::SHIELD_CHECK,
            if wide { "Compatibility" } else { "Apps" },
            SettingsTab::Compat,
        ),
        (
            NODE_TAB_UPDATES,
            "TabUpdates",
            icon::DOWNLOAD,
            "Updates",
            SettingsTab::Updates,
        ),
    ];

    for (idx, (id, name, ico, label, tab)) in nav_items.into_iter().enumerate() {
        let ny = nav_top + (idx as u64) * step;
        draw_nav_row(
            &mut sb,
            &pal,
            id,
            name,
            ico,
            label,
            state.active_tab == tab,
            UiRect::new(item_x, ny, item_w, row_h),
        );
    }

    // Bottom sidebar Switch User row.
    sb.fill_rect(
        10,
        sw_y.saturating_sub(7),
        lay.sidebar.w.saturating_sub(20),
        1,
        pal.border_subtle,
    );
    draw_nav_row(
        &mut sb,
        &pal,
        NODE_BTN_SWITCH_USER,
        "SwitchUser",
        icon::LOCK,
        if wide { "Switch User" } else { "Switch" },
        false,
        UiRect::new(item_x, sw_y, item_w, 30),
    );

    (sb, pal, lay)
}

#[allow(clippy::too_many_arguments)]
fn draw_nav_row(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    id: u64,
    name: &str,
    ico: u16,
    label: &str,
    active: bool,
    rect: UiRect,
) {
    if active {
        sb.rounded_rect(rect.x, rect.y, rect.w, rect.h, RADIUS_MD, pal.accent_soft);
    }
    let icon_col = if active {
        pal.accent
    } else {
        pal.text_secondary
    };
    let text_col = if active {
        pal.text_primary
    } else {
        pal.text_secondary
    };
    let weight = if active {
        WEIGHT_SEMIBOLD
    } else {
        WEIGHT_REGULAR
    };
    sb.icon(
        rect.x + 10,
        rect.y + rect.h.saturating_sub(15) / 2,
        15,
        ico,
        icon_col,
    );
    let tx = rect.x + 32;
    let tw = rect.right().saturating_sub(tx + 8);
    sb.text_v6(
        tx,
        center_text_y(rect.y, rect.h, 12),
        tw as u16,
        12,
        weight,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        text_col,
        label,
    );
    sb.push_node(
        id,
        "button",
        name,
        label,
        if active { "selected" } else { "" },
        false,
        rect.as_tuple(),
        &["click"],
    );
}

/// Renders the calm footer bar (status label + Close button) and finalizes the scene.
pub(super) fn finish_v6_shell(
    mut sb: SceneBuilder,
    pal: &ThemePalette,
    lay: &SettingsV6Layout,
    state: &SettingsState,
) -> (Vec<Value>, Vec<Value>) {
    sb.fill_rect(
        lay.footer.x,
        lay.footer.y,
        lay.footer.w,
        1,
        pal.border_subtle,
    );
    let close_w = 80u64;
    let close_h = 26u64;
    let close_x = lay.cw.saturating_sub(close_w + 14);
    let close_y = lay.footer.y + lay.footer.h.saturating_sub(close_h) / 2;
    let status_x = lay.content.x;
    let status_w = close_x.saturating_sub(status_x + 10);
    let status_fit = fit_line(&state.status_line, status_w);
    sb.text_v6(
        status_x,
        center_text_y(lay.footer.y, lay.footer.h, 11),
        status_w as u16,
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_muted,
        &status_fit,
    );
    sb.push_node(
        NODE_STATUS,
        "label",
        "Status",
        &state.status_line,
        "",
        false,
        (status_x, lay.footer.y + 8, status_w, 20),
        &[],
    );
    draw_pill_btn(
        &mut sb,
        pal,
        NODE_BTN_CLOSE,
        "Close",
        "Close",
        None,
        ButtonStyle::Secondary,
        UiRect::new(close_x, close_y, close_w, close_h),
    );
    sb.finish("Settings", lay.cw, lay.ch)
}

/// Maps a virtual Y position (`0`-based inside scroll content) to screen Y inside `viewport`,
/// returning `Some(screen_y)` for EVERY item whose `[virt_y, virt_y + item_h)` intersects the
/// visible viewport (as long as its top coordinate fits in non-negative `u64` scene space) so
/// partially scrolled cards render cleanly inside `push_clip(viewport)` / `pop_clip()`.
pub(super) fn scrolled_item_y(
    virt_y: u64,
    item_h: u64,
    scroll_offset_y: u64,
    viewport: UiRect,
) -> Option<u64> {
    let virt_bottom = virt_y.saturating_add(item_h);
    let view_bottom = scroll_offset_y.saturating_add(viewport.h);
    if virt_bottom <= scroll_offset_y || virt_y >= view_bottom {
        return None;
    }
    let signed_y = (viewport.y as i64) + (virt_y as i64) - (scroll_offset_y as i64);
    if signed_y < 0 {
        return None;
    }
    Some(signed_y as u64)
}

/// Clips all semantic nodes pushed after `start_idx` strictly to the vertical scroll `viewport`
/// `[vp.y, vp.bottom())`, pruning fully clipped slivers so partially visible cards never overlap
/// header/footer nodes or overflow window bounds.
pub(super) fn clip_viewport_nodes(sb: &mut SceneBuilder, vp: UiRect, start_idx: usize) {
    let vp_top = vp.y;
    let vp_bot = vp.bottom();
    let mut i = start_idx;
    while i < sb.nodes.len() {
        let rect_opt = sb.nodes[i].as_map().and_then(|_| {
            let y = sb.nodes[i].get("y").and_then(Value::as_u64)?;
            let h = sb.nodes[i].get("h").and_then(Value::as_u64)?;
            Some((y, h))
        });
        let Some((ny, nh)) = rect_opt else {
            i += 1;
            continue;
        };
        let cy0 = ny.max(vp_top);
        let cy1 = ny.saturating_add(nh).min(vp_bot);
        if cy1 <= cy0.saturating_add(3) {
            sb.nodes.remove(i);
            continue;
        }
        if let Value::Map(entries) = &mut sb.nodes[i] {
            for (k, v) in entries.iter_mut() {
                if k == "y" {
                    *v = Value::U64(cy0);
                } else if k == "h" {
                    *v = Value::U64(cy1 - cy0);
                }
            }
        }
        i += 1;
    }
}

/// Builds a clamped [`ScrollState`] snapshot for the active viewport & virtual content height.
pub(super) fn clamped_scroll(saved: ScrollState, content_h: u64, viewport: UiRect) -> ScrollState {
    let mut s = saved;
    s.set_metrics(viewport.w, content_h, viewport.w, viewport.h);
    s
}

/// Renders a v6 [`TextFieldState`] into `sb` while preserving:
/// 1. Real plaintext `"value"` in the semantic node (even for masked password inputs, required by
///    `tests_wifi_ux.rs`), and
/// 2. `"focus_request"` action when `request_focus == true`.
#[allow(clippy::too_many_arguments)]
pub(super) fn draw_text_field_v6(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    base: &TextFieldState,
    raw_value: &str,
    placeholder: &str,
    node_id: u64,
    name: &str,
    focused: bool,
    is_password: bool,
    reveal_password: bool,
    request_focus: bool,
    rect: UiRect,
) {
    let mut tf = base.clone();
    if tf.text != raw_value {
        tf.set_text(raw_value);
    }
    if !placeholder.is_empty() {
        tf.placeholder = String::from(placeholder);
    }
    tf.focused = focused;
    tf.password = is_password;
    tf.reveal_password = reveal_password;
    tf.render(sb, node_id, name, rect, pal, false);

    // Patch the just-pushed semantic node so password `value` stays intact and `focus_request`
    // is propagated cleanly to compositor focus handoff.
    if let Some(Value::Map(entries)) = sb.nodes.last_mut() {
        if is_password {
            for (k, v) in entries.iter_mut() {
                if k == "value" {
                    *v = Value::Str(String::from(raw_value));
                    break;
                }
            }
        }
        if request_focus {
            for (k, v) in entries.iter_mut() {
                if k == "actions"
                    && let Value::List(list) = v
                    && !list.iter().any(|a| a.as_str() == Some("focus_request"))
                {
                    list.push(Value::Str(String::from("focus_request")));
                    break;
                }
            }
        }
    }
}

/// Renders a subtle v6 tonal button with optional leading vector icon (zero neon borders).
#[allow(clippy::too_many_arguments)]
pub(super) fn draw_pill_btn(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    id: u64,
    name: &str,
    label: &str,
    ico: Option<u16>,
    style: ButtonStyle,
    rect: UiRect,
) {
    let (bg, fg, border) = match style {
        ButtonStyle::Primary | ButtonStyle::ActivePill => (pal.accent, pal.text_on_accent, None),
        ButtonStyle::Success => (pal.success_soft, pal.success, None),
        ButtonStyle::Warning => (pal.warning_soft, pal.warning, None),
        ButtonStyle::Danger => (pal.danger_soft, pal.danger, None),
        ButtonStyle::Ghost => (pal.bg_row_alt, pal.text_muted, None),
        ButtonStyle::Secondary => (pal.bg_elevated, pal.text_primary, None),
    };
    sb.rounded_rect(rect.x, rect.y, rect.w, rect.h, RADIUS_MD, bg);
    if let Some(bc) = border {
        sb.rounded_border(rect.x, rect.y, rect.w, rect.h, RADIUS_MD, 1, bc);
    }
    if let Some(icon_id) = ico {
        let icon_sz = 14u64;
        let gap = 5u64;
        let max_text_w = rect.w.saturating_sub(icon_sz + gap + 12);
        let label_w = text_width(label, 11, WEIGHT_MEDIUM).min(max_text_w);
        let group_w = icon_sz + gap + label_w;
        let ix = rect
            .x
            .saturating_add(rect.w.saturating_sub(group_w) / 2)
            .max(rect.x + 6);
        let iy = rect.y + rect.h.saturating_sub(icon_sz) / 2;
        sb.icon(ix, iy, icon_sz as u16, icon_id, fg);
        let tx = ix + icon_sz + gap;
        let tw = rect.right().saturating_sub(tx + 4);
        sb.text_v6(
            tx,
            center_text_y(rect.y, rect.h, 11),
            tw as u16,
            11,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            fg,
            label,
        );
    } else {
        sb.text_v6(
            rect.x + 6,
            center_text_y(rect.y, rect.h, 11),
            rect.w.saturating_sub(12) as u16,
            11,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            rustic_sdk::ui_kit::TEXT_ALIGN_CENTER,
            true,
            fg,
            label,
        );
    }
    sb.push_node(
        id,
        "button",
        name,
        label,
        "",
        false,
        rect.as_tuple(),
        &["click"],
    );
}

/// Maps a Wi-Fi RSSI string (e.g. `"-52"`) to the exact v6 `icon::WIFI_1..4` glyph.
pub(super) fn wifi_icon_for_rssi(rssi_dbm: &str) -> u16 {
    let val = rssi_dbm
        .trim()
        .trim_end_matches("dBm")
        .trim()
        .parse::<i32>()
        .unwrap_or(-85);
    if val >= -55 {
        icon::WIFI_4
    } else if val >= -67 {
        icon::WIFI_3
    } else if val >= -77 {
        icon::WIFI_2
    } else {
        icon::WIFI_1
    }
}

/// Maps volume percentage & mute state to the exact v6 volume icon (`VOLUME_MUTE..VOLUME_HIGH`).
pub(super) fn volume_icon_for_level(volume: u64, muted: bool) -> u16 {
    if muted || volume == 0 {
        icon::VOLUME_MUTE
    } else if volume <= 33 {
        icon::VOLUME_LOW
    } else if volume <= 66 {
        icon::VOLUME_MED
    } else {
        icon::VOLUME_HIGH
    }
}
