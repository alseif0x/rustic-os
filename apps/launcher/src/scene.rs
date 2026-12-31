// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 Spotlight command palette renderer for `/bin/launcher.elf`.

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{
        BadgeTone, ButtonStyle, FAMILY_SANS, SHADOW_FLOATING, SceneBuilder, ThemePalette,
        WEIGHT_BOLD, WEIGHT_MEDIUM, WEIGHT_REGULAR, app_badge_color, app_badge_tint, center_text_y,
        icon, text_width,
    },
};

use crate::app::{
    AppCategory, GRID_COLS, GRID_PAGE_SIZE, GRID_ROWS, LauncherState, NODE_BTN_CLOSE,
    NODE_BTN_LAUNCH, NODE_CAT_BASE, NODE_HEADING, NODE_PAGE_NEXT, NODE_PAGE_PREV, NODE_QUERY,
    NODE_RESULT_BASE, NODE_STATUS, ResultTarget, SearchResult,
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
        ResultTarget::LinuxApp(id)
        | ResultTarget::WindowsApp(id)
        | ResultTarget::MacOsApp(id)
        | ResultTarget::AndroidApp(id)
        | ResultTarget::IosApp(id) => {
            if id.contains("term") || id.contains("putty") {
                icon::TERMINAL
            } else if id.contains("code") || id.contains("ide") {
                icon::CODE
            } else if id.contains("browser") || id.contains("chrom") || id.contains("fennec") {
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
        ResultTarget::MacOsApp(_) => ("[MAC]", BadgeTone::Accent),
        ResultTarget::AndroidApp(_) => ("[AND]", BadgeTone::Success),
        ResultTarget::IosApp(_) => ("[iOS]", BadgeTone::Accent),
        ResultTarget::OpenUrl(_) => ("URL", BadgeTone::Accent),
        ResultTarget::File(_) => match item.badge {
            "PKG" => ("PKG", BadgeTone::Success),
            "IDX" => ("IDX", BadgeTone::Info),
            _ => ("FILE", BadgeTone::Neutral),
        },
    }
}

fn emit_launchpad_grid(
    sb: &mut SceneBuilder,
    state: &LauncherState,
    cw: u64,
    status_y: u64,
    pal: &ThemePalette,
) {
    // Refined category filter pills row (`All · System · Tools · External`).
    let cat_y = 80u64;
    let cat_h = 24u64;
    let mut cx = 16u64;
    for (idx, cat) in AppCategory::ALL.iter().enumerate() {
        let lbl = cat.label();
        let active = state.category == *cat;
        let weight = if active { WEIGHT_BOLD } else { WEIGHT_MEDIUM };
        let lbl_w = text_width(lbl, 12, weight);
        let pill_w = (lbl_w + 24).clamp(48, 96);
        let bg = if active { pal.accent } else { pal.bg_elevated };
        let border = if active {
            pal.accent
        } else {
            pal.border_subtle
        };
        let fg = if active {
            pal.text_on_accent
        } else {
            pal.text_secondary
        };
        sb.rounded_rect(cx, cat_y, pill_w, cat_h, 12, bg);
        sb.rounded_border(cx, cat_y, pill_w, cat_h, 12, 1, border);
        let tx = cx + pill_w.saturating_sub(lbl_w) / 2;
        sb.text_px(
            tx.max(cx + 6),
            center_text_y(cat_y, cat_h, 12),
            12,
            weight,
            FAMILY_SANS,
            fg,
            lbl,
        );
        sb.push_node(
            NODE_CAT_BASE + idx as u64,
            "button",
            &format!("Category:{lbl}"),
            lbl,
            "",
            false,
            (cx, cat_y, pill_w, cat_h),
            &["click"],
        );
        cx += pill_w + 8;
    }

    let count_lbl = format!("{} apps", state.results.len());
    let count_w = text_width(&count_lbl, 11, WEIGHT_MEDIUM);
    let count_x = cw.saturating_sub(count_w + 18);
    if count_x >= cx + 6 {
        sb.text_px(
            count_x,
            center_text_y(cat_y, cat_h, 11),
            11,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_muted,
            &count_lbl,
        );
    }

    sb.divider(pal, 16, 110, cw.saturating_sub(32));

    let grid_x = 16u64;
    let grid_y = 118u64;
    let grid_w = cw.saturating_sub(32);
    let avail_h = status_y.saturating_sub(grid_y + 8);
    let col_gap = if cw >= 540 { 12u64 } else { 8u64 };
    let row_gap = if avail_h >= 196 { 10u64 } else { 6u64 };
    let tile_w = grid_w.saturating_sub(col_gap * (GRID_COLS as u64 - 1)) / GRID_COLS as u64;
    let tile_h = (avail_h.saturating_sub(row_gap * (GRID_ROWS as u64 - 1)) / GRID_ROWS as u64)
        .clamp(40, 106);

    let page_start = state.page * GRID_PAGE_SIZE;
    let page_items = if page_start < state.results.len() {
        let end = (page_start + GRID_PAGE_SIZE).min(state.results.len());
        &state.results[page_start..end]
    } else {
        &[]
    };

    if page_items.is_empty() {
        let empty = fit_line(
            "No external apps installed yet. Open App Store or search files above.",
            grid_w.saturating_sub(24),
            13,
        );
        sb.text_px(
            grid_x + 12,
            grid_y + 24,
            13,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_muted,
            &empty,
        );
        return;
    }

    let badge_sz: u64 = if tile_h >= 84 {
        40
    } else if tile_h >= 66 {
        32
    } else {
        22
    };
    let badge_r = (badge_sz / 3).clamp(6, 13) as u16;
    let icon_sz: u16 = if badge_sz >= 40 {
        20
    } else if badge_sz >= 32 {
        16
    } else {
        12
    };

    for (slot, item) in page_items.iter().enumerate() {
        let abs_idx = page_start + slot;
        let col = (slot % GRID_COLS) as u64;
        let row = (slot / GRID_COLS) as u64;
        let tx = grid_x + col * (tile_w + col_gap);
        let ty = grid_y + row * (tile_h + row_gap);
        if ty + tile_h > status_y.saturating_sub(2) {
            break;
        }
        let is_sel = abs_idx == state.selected;

        sb.rounded_rect(
            tx,
            ty,
            tile_w,
            tile_h,
            12,
            if is_sel {
                pal.accent_soft
            } else {
                pal.bg_elevated
            },
        );
        sb.rounded_border(
            tx,
            ty,
            tile_w,
            tile_h,
            12,
            if is_sel { 2 } else { 1 },
            if is_sel {
                pal.accent
            } else {
                pal.border_subtle
            },
        );

        // Cohesive rounded squircle app badge matching the Floating Dock palette.
        let ico = result_icon(item);
        let badge_col = app_badge_color(ico, pal.accent);
        let badge_bg = if is_sel {
            badge_col
        } else {
            app_badge_tint(badge_col, pal.dark)
        };
        let icon_fg = if is_sel {
            pal.text_on_accent
        } else {
            badge_col
        };
        let badge_x = tx + tile_w.saturating_sub(badge_sz) / 2;
        let badge_y = ty
            + if tile_h >= 84 {
                11
            } else if tile_h >= 66 {
                7
            } else {
                3
            };
        sb.rounded_rect(badge_x, badge_y, badge_sz, badge_sz, badge_r, badge_bg);
        let icon_x = badge_x + badge_sz.saturating_sub(u64::from(icon_sz)) / 2;
        let icon_y = badge_y + badge_sz.saturating_sub(u64::from(icon_sz)) / 2;
        sb.icon(icon_x, icon_y, icon_sz, ico, icon_fg);

        let title_px: u16 = if tile_h >= 66 { 12 } else { 11 };
        let title = fit_line(&item.label, tile_w.saturating_sub(14), title_px);
        let title_w = text_width(&title, title_px, WEIGHT_BOLD);
        let title_x = tx + tile_w.saturating_sub(title_w) / 2;
        let title_y = (badge_y + badge_sz + if tile_h >= 84 { 7 } else { 4 })
            .min(ty + tile_h.saturating_sub(u64::from(title_px) + 2));
        sb.text_px(
            title_x.max(tx + 6),
            title_y,
            title_px,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_primary,
            &title,
        );

        if tile_h >= 68 {
            let sub_raw = if item.badge != "APP" {
                item.badge
            } else {
                item.detail.as_str()
            };
            let sub = fit_line(sub_raw, tile_w.saturating_sub(14), 10);
            let sub_w = text_width(&sub, 10, WEIGHT_REGULAR);
            let sub_x = tx + tile_w.saturating_sub(sub_w) / 2;
            let sub_y = (title_y + 16).min(ty + tile_h.saturating_sub(13));
            if sub_y >= title_y + 13 {
                sb.text_px(
                    sub_x.max(tx + 6),
                    sub_y,
                    10,
                    WEIGHT_REGULAR,
                    FAMILY_SANS,
                    pal.text_muted,
                    &sub,
                );
            }
        }

        sb.push_node(
            NODE_RESULT_BASE + slot as u64,
            "button",
            &format!("Result:{}:{}", item.badge, item.label),
            &format!("{} · {}", item.label, item.detail),
            "",
            false,
            (tx, ty, tile_w, tile_h),
            &["focus", "click"],
        );
    }
}

fn emit_spotlight_list(
    sb: &mut SceneBuilder,
    state: &LauncherState,
    cw: u64,
    status_y: u64,
    pal: &ThemePalette,
) {
    sb.divider(pal, 16, 82, cw.saturating_sub(32));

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
        let badge_col = app_badge_color(ico, pal.accent);
        let badge_bg = if is_sel {
            badge_col
        } else {
            app_badge_tint(badge_col, pal.dark)
        };
        let icon_fg = if is_sel {
            pal.text_on_accent
        } else {
            badge_col
        };
        sb.rounded_rect(row_x + 8, ry + 5, 24, 24, 7, badge_bg);
        sb.icon(row_x + 13, ry + 10, 14, ico, icon_fg);

        let (right_lbl, right_tone) = result_shortcut_or_badge(item);
        let badge_w = ((right_lbl.len() as u64) * 8 + 18).clamp(46, 100);
        let badge_x = row_x + row_w.saturating_sub(badge_w + 8);
        sb.badge(right_lbl, right_tone, badge_x, ry + 7, badge_w, 20, pal);

        let text_max = badge_x.saturating_sub(row_x + 48);
        let label_line = format!("{}  ·  {}", item.label, item.detail);
        let shown = fit_line(&label_line, text_max, 13);
        sb.text_px(
            row_x + 40,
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
            false,
            (row_x, ry, row_w, row_h),
            &["focus", "click"],
        );
    }
}

pub fn build_scene(state: &LauncherState, win_w: u64, win_h: u64) -> (Vec<Value>, Vec<Value>) {
    // Frameless overlay exposes full `(win_w, win_h)` client coordinates.
    let cw = win_w.max(440);
    let ch = win_h.max(300);
    let pal = state.shell_theme.palette();
    let grid_mode = state.is_grid_mode();

    let mut sb = SceneBuilder::new();

    // Floating rounded Spotlight / Launchpad surface with drop shadow & subtle Obsidian border.
    sb.shadow(0, 0, cw, ch, 16, SHADOW_FLOATING);
    sb.rounded_rect(0, 0, cw, ch, 16, pal.bg_surface);
    sb.rounded_border(0, 0, cw, ch, 16, 1, pal.border_strong);

    // Compact top eyebrow header (no duplicate window titlebar).
    let (hdr_icon, hdr_title, hint) = if grid_mode {
        (
            icon::SNAP_GRID,
            "Applications",
            "Super+Space · Type to search",
        )
    } else {
        (icon::HEX_LOGO, "Spotlight", "Super+Space · Ctrl+K")
    };
    sb.icon(16, 12, 16, hdr_icon, pal.accent);
    sb.text_px(
        38,
        13,
        13,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        hdr_title,
    );
    let hint_w = text_width(hint, 11, WEIGHT_MEDIUM);
    let hint_x = cw.saturating_sub(hint_w + 18);
    if hint_x >= 140 {
        sb.text_px(
            hint_x,
            14,
            11,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_muted,
            hint,
        );
    }
    sb.push_node(
        NODE_HEADING,
        "heading",
        "SpotlightHeading",
        "Applications & Spotlight",
        "",
        false,
        (16, 10, cw.saturating_sub(32), 20),
        &[],
    );

    // Rounded search bar with `icon::SEARCH` + Open + Esc pills.
    let bar_y = 36u64;
    let bar_h = 36u64;
    let close_w = 54u64;
    let launch_w = 68u64;
    let close_x = cw.saturating_sub(close_w + 16);
    let launch_x = close_x.saturating_sub(launch_w + 8);
    let query_x = 16u64;
    let query_w = launch_x.saturating_sub(query_x + 8).max(180);

    sb.rounded_rect(query_x, bar_y, query_w, bar_h, 10, pal.bg_input);
    let (q_border, q_thick) = if state.query_focused {
        (pal.accent, 2)
    } else {
        (pal.border_subtle, 1)
    };
    sb.rounded_border(query_x, bar_y, query_w, bar_h, 10, q_thick, q_border);
    sb.icon(query_x + 12, bar_y + 10, 16, icon::SEARCH, pal.accent);

    let (display_q, q_col) = if state.query.is_empty() {
        (
            fit_line(
                "Search apps, installed packages, files, or URL...",
                query_w.saturating_sub(44),
                13,
            ),
            pal.text_muted,
        )
    } else {
        let mut with_caret = state.query.clone();
        if state.query_focused {
            with_caret.push('|');
        }
        (
            fit_line(&with_caret, query_w.saturating_sub(44), 13),
            pal.text_primary,
        )
    };
    sb.text_px(
        query_x + 36,
        center_text_y(bar_y, bar_h, 13),
        13,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        q_col,
        &display_q,
    );
    let q_actions: &[&str] = if state.refocus_query {
        &["focus", "click", "set_value", "submit", "focus_request"]
    } else {
        &["focus", "click", "set_value", "submit"]
    };
    sb.push_node(
        NODE_QUERY,
        "text_input",
        "SpotlightQuery",
        "",
        &state.query,
        state.query_focused,
        (query_x, bar_y, query_w, bar_h),
        q_actions,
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

    let status_h = 32u64;
    let status_y = ch.saturating_sub(status_h);
    if grid_mode {
        emit_launchpad_grid(&mut sb, state, cw, status_y, &pal);
    } else {
        emit_spotlight_list(&mut sb, state, cw, status_y, &pal);
    }

    // Compact footer status bar + optional pagination pills in grid mode.
    sb.divider(&pal, 16, status_y, cw.saturating_sub(32));
    let total_pages = state.total_pages();
    let pager_reserve = if grid_mode && total_pages > 1 {
        166u64
    } else {
        0u64
    };
    let status_fit = fit_line(
        &state.status_line,
        cw.saturating_sub(32 + pager_reserve),
        11,
    );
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
        (
            16,
            status_y,
            cw.saturating_sub(32 + pager_reserve),
            status_h,
        ),
        &[],
    );

    if grid_mode && total_pages > 1 {
        let btn_w = 52u64;
        let btn_h = 22u64;
        let btn_y = status_y + 5;
        let next_x = cw.saturating_sub(16 + btn_w);
        let page_lbl = format!("{}/{}", state.page + 1, total_pages);
        let page_x = next_x.saturating_sub(42);
        let prev_x = page_x.saturating_sub(btn_w + 6);

        let prev_bg = if state.page > 0 {
            pal.bg_elevated
        } else {
            pal.bg_surface
        };
        sb.rounded_rect(prev_x, btn_y, btn_w, btn_h, 6, prev_bg);
        sb.rounded_border(prev_x, btn_y, btn_w, btn_h, 6, 1, pal.border_subtle);
        sb.text_px(
            prev_x + 8,
            center_text_y(btn_y, btn_h, 11),
            11,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            if state.page > 0 {
                pal.text_primary
            } else {
                pal.text_muted
            },
            "< Prev",
        );
        sb.push_node(
            NODE_PAGE_PREV,
            "button",
            "PagePrev",
            "Previous page",
            "",
            false,
            (prev_x, btn_y, btn_w, btn_h),
            &["focus", "click"],
        );

        sb.text_px(
            page_x + 8,
            center_text_y(btn_y, btn_h, 11),
            11,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_secondary,
            &page_lbl,
        );

        let has_next = state.page + 1 < total_pages;
        let next_bg = if has_next {
            pal.bg_elevated
        } else {
            pal.bg_surface
        };
        sb.rounded_rect(next_x, btn_y, btn_w, btn_h, 6, next_bg);
        sb.rounded_border(next_x, btn_y, btn_w, btn_h, 6, 1, pal.border_subtle);
        sb.text_px(
            next_x + 8,
            center_text_y(btn_y, btn_h, 11),
            11,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            if has_next {
                pal.text_primary
            } else {
                pal.text_muted
            },
            "Next >",
        );
        sb.push_node(
            NODE_PAGE_NEXT,
            "button",
            "PageNext",
            "Next page",
            "",
            false,
            (next_x, btn_y, btn_w, btn_h),
            &["focus", "click"],
        );
    }

    sb.finish("Spotlight", cw, ch)
}

#[cfg(test)]
mod tests {
    use alloc::{collections::VecDeque, string::String, vec, vec::Vec};
    use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

    use crate::app::{LauncherBus, LauncherConfig, NODE_QUERY, execute, parse_guest_apps_tsv};

    struct MockMacLauncherBus {
        events: VecDeque<(&'static str, u64, &'static str)>,
        apps_tsv: String,
        launched: Vec<(String, String)>,
        last_nodes: Vec<Value>,
        last_cmds: Vec<Value>,
    }

    impl MockMacLauncherBus {
        fn new(tsv: &str, events: impl Into<VecDeque<(&'static str, u64, &'static str)>>) -> Self {
            Self {
                events: events.into(),
                apps_tsv: String::from(tsv),
                launched: Vec::new(),
                last_nodes: Vec::new(),
                last_cmds: Vec::new(),
            }
        }
    }

    impl LauncherBus for MockMacLauncherBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let ok = |payload: Value| {
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload,
                    audit_seq: 1,
                })
            };
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "shell_config") => Err(RBusError::NotFound),
                ("ui", "open") => ok(Value::Map(vec![(
                    String::from("window_id"),
                    Value::U64(11),
                )])),
                ("ui", "set_scene") => {
                    if let Some(Value::List(nodes)) = req.arg("nodes") {
                        self.last_nodes = nodes.clone();
                    }
                    if let Some(Value::List(cmds)) = req.arg("cmds") {
                        assert!(cmds.len() < 160, "launcher cmds bloated: {}", cmds.len());
                        self.last_cmds = cmds.clone();
                    }
                    ok(Value::Map(Vec::new()))
                }
                ("ui", "poll_event") => {
                    if let Some((action, node_id, arg)) = self.events.pop_front() {
                        ok(Value::Map(vec![
                            (String::from("has_event"), Value::Bool(true)),
                            (String::from("action"), Value::Str(String::from(action))),
                            (String::from("node_id"), Value::U64(node_id)),
                            (String::from("arg"), Value::Str(String::from(arg))),
                        ]))
                    } else {
                        ok(Value::Map(vec![(
                            String::from("has_event"),
                            Value::Bool(false),
                        )]))
                    }
                }
                ("apps", "list") => {
                    let count = self
                        .apps_tsv
                        .lines()
                        .filter(|l| !l.trim().is_empty())
                        .count() as u64;
                    ok(Value::Map(vec![
                        (String::from("count"), Value::U64(count)),
                        (String::from("apps"), Value::Str(self.apps_tsv.clone())),
                        (String::from("procs"), Value::Str(String::new())),
                    ]))
                }
                ("apps", "launch") => {
                    let app_id = req.arg("app_id").and_then(Value::as_str).unwrap_or("");
                    let domain = req.arg("domain").and_then(Value::as_str).unwrap_or("linux");
                    self.launched
                        .push((String::from(app_id), String::from(domain)));
                    ok(Value::Map(vec![
                        (String::from("ok"), Value::Bool(true)),
                        (String::from("queued"), Value::Bool(true)),
                        (String::from("request_id"), Value::U64(1)),
                        (String::from("app_id"), Value::Str(String::from(app_id))),
                        (String::from("domain"), Value::Str(String::from(domain))),
                    ]))
                }
                _ => ok(Value::Map(Vec::new())),
            }
        }
        fn sleep_briefly(&mut self) {}
    }

    #[test]
    fn spotlight_discovers_macos_apps_by_name_and_keywords_and_launches() {
        let tsv = "gimp\tGIMP\t/usr/bin/gimp\tlinux\tgimp\tGraphics\n\
                   notepadpp\tNotepad++\tnotepad++.exe\twindows\tnotepadpp\tEditor\n\
                   demotool\tDemo Tool\t/var/apps/mac/demotool/Applications/DemoTool.app\tmacos\tdemotool\tUtility\n\
                   machcli\tMach CLI\t/var/apps/mac/machcli/bin/machcli\tmacos\tmachcli\t\n\
                   demotool\tDuplicate Demo\t/dup\tmacos\tdup\tUtility\n\
                   other\tOther OS\t/bin/other\tplan9\tother\tUtility\n";

        let parsed = parse_guest_apps_tsv(tsv);
        assert_eq!(parsed.len(), 4);
        assert!(
            parsed
                .iter()
                .any(|a| a.id == "demotool" && a.domain == "macos")
        );
        assert!(
            parsed
                .iter()
                .any(|a| a.id == "machcli" && a.domain == "macos")
        );

        // Match by name -> renders [MAC] badge pill + Result:MAC:Demo Tool and launches domain="macos".
        let mut by_name = MockMacLauncherBus::new(
            tsv,
            [
                ("set_value", NODE_QUERY, "demotool"),
                ("submit", NODE_QUERY, "demotool"),
            ],
        );
        execute(&mut by_name, &LauncherConfig::default()).unwrap();
        assert_eq!(
            by_name.launched,
            vec![(String::from("demotool"), String::from("macos"))]
        );
        assert!(by_name.last_cmds.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t == "[MAC]")
        }));
        assert!(
            by_name
                .last_nodes
                .iter()
                .any(|n| { n.get("name").and_then(Value::as_str) == Some("Result:MAC:Demo Tool") })
        );

        // Empty categories formats detail as "macOS App (<id>)".
        let mut by_empty_cat = MockMacLauncherBus::new(
            tsv,
            [
                ("set_value", NODE_QUERY, "machcli"),
                ("submit", NODE_QUERY, "machcli"),
            ],
        );
        execute(&mut by_empty_cat, &LauncherConfig::default()).unwrap();
        assert_eq!(
            by_empty_cat.launched,
            vec![(String::from("machcli"), String::from("macos"))]
        );
        assert!(by_empty_cat.last_nodes.iter().any(|n| {
            n.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("macOS App (machcli)"))
        }));

        // Match by domain keywords: "darling", "macos", "darwin", and "mac".
        for kw in ["darling", "macos", "darwin", "mac"] {
            let mut kw_bus = MockMacLauncherBus::new(
                tsv,
                [("set_value", NODE_QUERY, kw), ("submit", NODE_QUERY, kw)],
            );
            execute(&mut kw_bus, &LauncherConfig::default()).unwrap();
            assert_eq!(
                kw_bus.launched.len(),
                1,
                "keyword `{kw}` should match a macOS app"
            );
            assert_eq!(kw_bus.launched[0].1, "macos");
        }
    }

    #[test]
    fn spotlight_discovers_android_apps_by_name_and_keywords_and_launches() {
        let tsv = "gimp\tGIMP\t/usr/bin/gimp\tlinux\tgimp\tGraphics\n\
                   notepadpp\tNotepad++\tnotepad++.exe\twindows\tnotepadpp\tEditor\n\
                   demotool\tDemo Tool\t/var/apps/mac/demotool/Applications/DemoTool.app\tmacos\tdemotool\tUtility\n\
                   org.fdroid.fdroid\tF-Droid\t/usr/bin/waydroid\tandroid\tfdroid\tStore\n\
                   org.mozilla.fennec_fdroid\tFennec Browser\t/usr/bin/waydroid\tandroid\tfen\t\n\
                   org.fdroid.fdroid\tDuplicate F-Droid\t/dup\tandroid\tdup\tStore\n\
                   other\tOther OS\t/bin/other\tplan9\tother\tUtility\n";

        let parsed = parse_guest_apps_tsv(tsv);
        assert_eq!(parsed.len(), 5);
        assert!(
            parsed
                .iter()
                .any(|a| a.id == "org.fdroid.fdroid" && a.domain == "android")
        );
        assert!(
            parsed
                .iter()
                .any(|a| a.id == "org.mozilla.fennec_fdroid" && a.domain == "android")
        );

        // Match by name -> renders [AND] badge pill + Result:AND:F-Droid and launches domain="android".
        let mut by_name = MockMacLauncherBus::new(
            tsv,
            [
                ("set_value", NODE_QUERY, "F-Droid"),
                ("submit", NODE_QUERY, "F-Droid"),
            ],
        );
        execute(&mut by_name, &LauncherConfig::default()).unwrap();
        assert_eq!(
            by_name.launched,
            vec![(String::from("org.fdroid.fdroid"), String::from("android"))]
        );
        assert!(by_name.last_cmds.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t == "[AND]")
        }));
        assert!(
            by_name
                .last_nodes
                .iter()
                .any(|n| n.get("name").and_then(Value::as_str) == Some("Result:AND:F-Droid"))
        );

        // Empty categories formats detail as "Android App (<id>)".
        let mut by_empty_cat = MockMacLauncherBus::new(
            tsv,
            [
                ("set_value", NODE_QUERY, "fennec"),
                ("submit", NODE_QUERY, "fennec"),
            ],
        );
        execute(&mut by_empty_cat, &LauncherConfig::default()).unwrap();
        assert_eq!(
            by_empty_cat.launched,
            vec![(
                String::from("org.mozilla.fennec_fdroid"),
                String::from("android"),
            )]
        );
        assert!(by_empty_cat.last_nodes.iter().any(|n| {
            n.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("Android App (org.mozilla.fennec_fdroid)"))
        }));

        // Match by domain keywords: "android", "waydroid", "apk", and "xapk".
        for kw in ["android", "waydroid", "apk", "xapk"] {
            let mut kw_bus = MockMacLauncherBus::new(
                tsv,
                [("set_value", NODE_QUERY, kw), ("submit", NODE_QUERY, kw)],
            );
            execute(&mut kw_bus, &LauncherConfig::default()).unwrap();
            assert_eq!(
                kw_bus.launched.len(),
                1,
                "keyword `{kw}` should match an Android app"
            );
            assert_eq!(kw_bus.launched[0].1, "android");
        }
    }

    #[test]
    fn spotlight_discovers_ios_apps_by_name_and_keywords_and_launches() {
        let tsv = "gimp\tGIMP\t/usr/bin/gimp\tlinux\tgimp\tGraphics\n\
                   notepadpp\tNotepad++\tnotepad++.exe\twindows\tnotepadpp\tEditor\n\
                   demotool\tDemo Tool\t/var/apps/mac/demotool/Applications/DemoTool.app\tmacos\tdemotool\tUtility\n\
                   org.fdroid.fdroid\tF-Droid\t/usr/bin/waydroid\tandroid\tfdroid\tStore\n\
                   monkeyball\tSuper Monkey Ball\t/usr/bin/touchhle\tios\tmonkeyball\tGame\n\
                   com.example.sim\tSim Lab\t/usr/bin/darling\tios\tsimlab\t\n\
                   monkeyball\tDuplicate Monkey Ball\t/dup\tios\tdup\tGame\n\
                   other\tOther OS\t/bin/other\tplan9\tother\tUtility\n";

        let parsed = parse_guest_apps_tsv(tsv);
        assert_eq!(parsed.len(), 6);
        assert!(
            parsed
                .iter()
                .any(|a| a.id == "monkeyball" && a.domain == "ios")
        );
        assert!(
            parsed
                .iter()
                .any(|a| a.id == "com.example.sim" && a.domain == "ios")
        );

        // Match by name -> renders [iOS] badge pill + Result:IOS:Super Monkey Ball and launches domain="ios".
        let mut by_name = MockMacLauncherBus::new(
            tsv,
            [
                ("set_value", NODE_QUERY, "Monkey Ball"),
                ("submit", NODE_QUERY, "Monkey Ball"),
            ],
        );
        execute(&mut by_name, &LauncherConfig::default()).unwrap();
        assert_eq!(
            by_name.launched,
            vec![(String::from("monkeyball"), String::from("ios"))]
        );
        assert!(by_name.last_cmds.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t == "[iOS]")
        }));
        assert!(by_name.last_nodes.iter().any(|n| {
            n.get("name").and_then(Value::as_str) == Some("Result:IOS:Super Monkey Ball")
        }));

        // Empty categories formats detail as "iOS App (<id>)".
        let mut by_empty_cat = MockMacLauncherBus::new(
            tsv,
            [
                ("set_value", NODE_QUERY, "Sim Lab"),
                ("submit", NODE_QUERY, "Sim Lab"),
            ],
        );
        execute(&mut by_empty_cat, &LauncherConfig::default()).unwrap();
        assert_eq!(
            by_empty_cat.launched,
            vec![(String::from("com.example.sim"), String::from("ios"))]
        );
        assert!(by_empty_cat.last_nodes.iter().any(|n| {
            n.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("iOS App (com.example.sim)"))
        }));

        // Match by domain keywords: "ios", "ipa", and "touchhle".
        for kw in ["ios", "ipa", "touchhle"] {
            let mut kw_bus = MockMacLauncherBus::new(
                tsv,
                [("set_value", NODE_QUERY, kw), ("submit", NODE_QUERY, kw)],
            );
            execute(&mut kw_bus, &LauncherConfig::default()).unwrap();
            assert_eq!(
                kw_bus.launched.len(),
                1,
                "keyword `{kw}` should match an iOS app"
            );
            assert_eq!(kw_bus.launched[0].1, "ios");
        }
    }

    #[test]
    fn launchpad_grid_squircle_badges_and_bounds_clean_across_sizes_and_themes() {
        use super::build_scene;
        use crate::app::{AppCategory, LauncherState};
        use crate::query::rebuild_results;
        use rustic_sdk::ui_kit::{AccentKind, ShellThemeSnapshot, app_badge_color, icon};

        let mut bus = MockMacLauncherBus::new("", []);
        let mut state = LauncherState {
            theme: String::from("dark"),
            shell_theme: ShellThemeSnapshot::default(),
            query: String::new(),
            query_focused: true,
            refocus_query: false,
            category: AppCategory::All,
            page: 0,
            firefox_available: false,
            scope: String::from("/work"),
            user_home: String::from("/home/rustic"),
            installed_apps: Vec::new(),
            linux_apps: Vec::new(),
            cached_files: Vec::new(),
            results: Vec::new(),
            selected: 0,
            status_line: String::from(
                "Browse all apps or type to search · Enter: Launch · Esc: Close",
            ),
        };
        rebuild_results(&mut bus, &mut state);
        assert!(state.results.len() >= 12);

        for dark in [true, false] {
            state.shell_theme = ShellThemeSnapshot {
                dark,
                accent: AccentKind::Azure,
                ..ShellThemeSnapshot::default()
            };
            for &(w, h) in &[(700u64, 480u64), (440, 300), (640, 440), (960, 640)] {
                let (nodes, cmds) = build_scene(&state, w, h);
                assert!(
                    cmds.len() < 160,
                    "grid scene ({w}x{h}, dark={dark}) emitted {} cmds >= 160",
                    cmds.len()
                );
                let cw = nodes[0].get("w").and_then(Value::as_u64).unwrap();
                let ch = nodes[0].get("h").and_then(Value::as_u64).unwrap();
                let rects: Vec<(u64, u64, u64, u64, u64)> = nodes
                    .iter()
                    .skip(1)
                    .map(|n| {
                        (
                            n.get("id").and_then(Value::as_u64).unwrap(),
                            n.get("x").and_then(Value::as_u64).unwrap(),
                            n.get("y").and_then(Value::as_u64).unwrap(),
                            n.get("w").and_then(Value::as_u64).unwrap(),
                            n.get("h").and_then(Value::as_u64).unwrap(),
                        )
                    })
                    .collect();
                for &(id, x, y, nw, nh) in &rects {
                    assert!(
                        x + nw <= cw && y + nh <= ch,
                        "launcher node {id} ({x},{y},{nw},{nh}) overflows ({cw}x{ch})"
                    );
                }
                for i in 0..rects.len() {
                    for j in (i + 1)..rects.len() {
                        let (ia, ax, ay, aw, ah) = rects[i];
                        let (ib, bx, by, bw, bh) = rects[j];
                        assert!(
                            !(ax < bx + bw && bx < ax + aw && ay < by + bh && by < ay + ah),
                            "launcher nodes {ia} and {ib} overlap at {w}x{h}"
                        );
                    }
                }
                // Verify cohesive per-app badge colors are rendered on grid squircle tiles.
                let term_col = u64::from(app_badge_color(icon::TERMINAL, 0xFF3B_7AD6));
                let files_col = u64::from(app_badge_color(icon::FILES, 0xFF3B_7AD6));
                assert!(
                    cmds.iter()
                        .any(|c| c.get("color").and_then(Value::as_u64) == Some(term_col)),
                    "expected Terminal Emerald squircle badge color at {w}x{h}"
                );
                assert!(
                    cmds.iter()
                        .any(|c| c.get("color").and_then(Value::as_u64) == Some(files_col)),
                    "expected Files Azure squircle badge color at {w}x{h}"
                );
            }
        }
    }
}
