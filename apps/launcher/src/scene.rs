// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 Spotlight command palette renderer for `/bin/launcher.elf`.

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{
        BadgeTone, ButtonStyle, FAMILY_SANS, SHADOW_FLOATING, SceneBuilder, WEIGHT_BOLD,
        WEIGHT_MEDIUM, WEIGHT_REGULAR, center_text_y, icon,
    },
};

use crate::app::{
    LauncherState, NODE_BTN_CLOSE, NODE_BTN_LAUNCH, NODE_HEADING, NODE_QUERY, NODE_RESULT_BASE,
    NODE_STATUS, ResultTarget, SearchResult,
};

fn fit_line(text: &str, max_px: u64, px_size: u16) -> String {
    let char_w = ((u64::from(px_size) * 58) / 100).max(6);
    let max_chars = (max_px / char_w) as usize;
    if max_chars <= 3 || text.chars().count() <= max_chars {
        return String::from(text);
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

fn result_icon(item: &SearchResult) -> u16 {
    match &item.target {
        ResultTarget::App(id) => match id.as_str() {
            "terminal" => icon::TERMINAL,
            "browser" | "browser-fallback" => icon::BROWSER,
            "files" => icon::FILES,
            "editor" => icon::EDITOR,
            "sysmon" => icon::SYSMON,
            "settings" => icon::SETTINGS,
            "store" => icon::STORE,
            "ai" => icon::COPILOT,
            "guard" => icon::SHIELD_CHECK,
            "hwdiag" => icon::HWDIAG,
            "inspector" => icon::INSPECTOR,
            "install-gui" => icon::INSTALLER,
            "demo3d" => icon::BOLT,
            _ => icon::HEX_LOGO,
        },
        ResultTarget::LinuxApp(id) | ResultTarget::WindowsApp(id) => {
            if id.contains("term") || id.contains("putty") {
                icon::TERMINAL
            } else if id.contains("code") || id.contains("ide") {
                icon::CODE
            } else if id.contains("browser") || id.contains("chrom") {
                icon::BROWSER
            } else if id.contains("edit") || id.contains("vim") || id.contains("notepad") {
                icon::EDITOR
            } else {
                icon::PACKAGE
            }
        }
        ResultTarget::OpenUrl(_) => icon::BROWSER,
        ResultTarget::File(path) => {
            if item.badge == "PKG" {
                icon::PACKAGE
            } else if path.ends_with(".rs")
                || path.ends_with(".c")
                || path.ends_with(".py")
                || path.ends_with(".html")
                || path.ends_with(".js")
            {
                icon::CODE
            } else {
                icon::FILE
            }
        }
    }
}

fn result_shortcut_or_badge(item: &SearchResult) -> (&'static str, BadgeTone) {
    match &item.target {
        ResultTarget::App(id) => match id.as_str() {
            "terminal" => ("Ctrl+Alt+T", BadgeTone::Neutral),
            "browser" => ("Super+B", BadgeTone::Neutral),
            "browser-fallback" => ("LITE", BadgeTone::Neutral),
            "files" => ("Super+E", BadgeTone::Neutral),
            "settings" => ("Super+I", BadgeTone::Neutral),
            "store" => ("Super+S", BadgeTone::Neutral),
            "ai" => ("Super+A", BadgeTone::Accent),
            _ => ("APP", BadgeTone::Accent),
        },
        ResultTarget::LinuxApp(_) => ("[Linux]", BadgeTone::Info),
        ResultTarget::WindowsApp(_) => ("[Win]", BadgeTone::Warning),
        ResultTarget::OpenUrl(_) => ("URL", BadgeTone::Accent),
        ResultTarget::File(_) => match item.badge {
            "PKG" => ("PKG", BadgeTone::Success),
            "IDX" => ("IDX", BadgeTone::Info),
            _ => ("FILE", BadgeTone::Neutral),
        },
    }
}

pub fn build_scene(state: &LauncherState, win_w: u64, win_h: u64) -> (Vec<Value>, Vec<Value>) {
    // Frameless overlay exposes full `(win_w, win_h)` client coordinates.
    let cw = win_w.max(440);
    let ch = win_h.max(300);
    let pal = state.shell_theme.palette();

    let mut sb = SceneBuilder::new();

    // Floating rounded Spotlight surface with drop shadow & accent focus border.
    sb.shadow(0, 0, cw, ch, 16, SHADOW_FLOATING);
    sb.rounded_rect(0, 0, cw, ch, 16, pal.bg_surface);
    sb.rounded_border(0, 0, cw, ch, 16, 2, pal.accent);

    // Compact top eyebrow header (no duplicate window titlebar).
    sb.icon(16, 12, 16, icon::HEX_LOGO, pal.accent);
    sb.text_px(
        38,
        13,
        13,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        "Spotlight",
    );
    let hint = "Super+Space · Ctrl+K";
    let hint_w = (hint.len() as u64) * 7;
    sb.text_px(
        cw.saturating_sub(hint_w + 18),
        14,
        11,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        pal.text_muted,
        hint,
    );
    sb.push_node(
        NODE_HEADING,
        "heading",
        "SpotlightHeading",
        "Spotlight — Apps, Packages & Files",
        "",
        false,
        (16, 10, cw.saturating_sub(32), 20),
        &[],
    );

    // Rounded search bar with `icon::SEARCH` + Open + Esc pills.
    let bar_y = 36u64;
    let bar_h = 38u64;
    let close_w = 54u64;
    let launch_w = 68u64;
    let close_x = cw.saturating_sub(close_w + 16);
    let launch_x = close_x.saturating_sub(launch_w + 8);
    let query_x = 16u64;
    let query_w = launch_x.saturating_sub(query_x + 8).max(180);

    sb.rounded_rect(query_x, bar_y, query_w, bar_h, 10, pal.bg_input);
    sb.rounded_border(query_x, bar_y, query_w, bar_h, 10, 2, pal.accent);
    sb.icon(query_x + 12, bar_y + 11, 16, icon::SEARCH, pal.accent);

    let (display_q, q_col) = if state.query.is_empty() {
        (
            fit_line(
                "Search apps, installed packages, or files...",
                query_w.saturating_sub(44),
                14,
            ),
            pal.text_muted,
        )
    } else {
        let mut with_caret = state.query.clone();
        with_caret.push('|');
        (
            fit_line(&with_caret, query_w.saturating_sub(44), 14),
            pal.text_primary,
        )
    };
    sb.text_px(
        query_x + 36,
        center_text_y(bar_y, bar_h, 14),
        14,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        q_col,
        &display_q,
    );
    sb.push_node(
        NODE_QUERY,
        "text_input",
        "SpotlightQuery",
        "",
        &state.query,
        true,
        (query_x, bar_y, query_w, bar_h),
        &["focus", "click", "set_value", "submit"],
    );

    sb.button(
        NODE_BTN_LAUNCH,
        "LaunchTop",
        "Open",
        ButtonStyle::Primary,
        launch_x,
        bar_y,
        launch_w,
        bar_h,
        &pal,
    );
    sb.button(
        NODE_BTN_CLOSE,
        "CloseSpotlight",
        "Esc",
        ButtonStyle::Ghost,
        close_x,
        bar_y,
        close_w,
        bar_h,
        &pal,
    );

    sb.divider(&pal, 16, 82, cw.saturating_sub(32));

    // Rounded result rows with per-app vector icons and right shortcut badges.
    let status_h = 30u64;
    let status_y = ch.saturating_sub(status_h);
    let row_y0 = 90u64;
    let row_h = 34u64;
    let row_stride = 36u64;
    let row_x = 16u64;
    let row_w = cw.saturating_sub(32);
    let max_rows = (status_y.saturating_sub(row_y0 + 6) / row_stride) as usize;

    for (idx, item) in state.results.iter().take(max_rows).enumerate() {
        let ry = row_y0 + (idx as u64) * row_stride;
        let is_sel = idx == state.selected;
        if is_sel {
            sb.rounded_rect(row_x, ry, row_w, row_h, 10, pal.accent_soft);
            sb.rounded_border(row_x, ry, row_w, row_h, 10, 1, pal.accent);
        } else if idx % 2 == 1 {
            sb.rounded_rect(row_x, ry, row_w, row_h, 10, pal.bg_row_alt);
        }

        let ico = result_icon(item);
        let icon_fg = if is_sel {
            pal.accent
        } else {
            pal.text_secondary
        };
        sb.icon(row_x + 10, ry + 8, 18, ico, icon_fg);

        let (right_lbl, right_tone) = result_shortcut_or_badge(item);
        let badge_w = ((right_lbl.len() as u64) * 8 + 18).clamp(46, 100);
        let badge_x = row_x + row_w.saturating_sub(badge_w + 8);
        sb.badge(right_lbl, right_tone, badge_x, ry + 7, badge_w, 20, &pal);

        let text_max = badge_x.saturating_sub(row_x + 44);
        let label_line = format!("{}  ·  {}", item.label, item.detail);
        let shown = fit_line(&label_line, text_max, 13);
        sb.text_px(
            row_x + 36,
            center_text_y(ry, row_h, 13),
            13,
            if is_sel { WEIGHT_BOLD } else { WEIGHT_MEDIUM },
            FAMILY_SANS,
            if is_sel {
                pal.text_primary
            } else {
                pal.text_secondary
            },
            &shown,
        );

        let nid = NODE_RESULT_BASE + idx as u64;
        sb.push_node(
            nid,
            "button",
            &format!("Result:{}:{}", item.badge, item.label),
            &label_line,
            "",
            is_sel,
            (row_x, ry, row_w, row_h),
            &["focus", "click"],
        );
    }

    // Compact footer status bar.
    sb.divider(&pal, 16, status_y, cw.saturating_sub(32));
    let status_fit = fit_line(&state.status_line, cw.saturating_sub(32), 11);
    sb.text_px(
        16,
        center_text_y(status_y, status_h, 11),
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_muted,
        &status_fit,
    );
    sb.push_node(
        NODE_STATUS,
        "status_bar",
        "SpotlightStatus",
        &state.status_line,
        "",
        false,
        (16, status_y, cw.saturating_sub(32), status_h),
        &[],
    );

    sb.finish("Spotlight", cw, ch)
}
