// SPDX-License-Identifier: Apache-2.0
//! Desktop v6 Walker / Spotlight command palette renderer for `/bin/launcher.elf`.
//!
//! Calm tonal frosted surfaces matching the active [`ThemePack`], zero neon borders,
//! `48dp` `TextFieldState` search entry, borderless `4×3` app grid, and clipped scrollable
//! `44dp` vertical result rows with subtle left accent indicator.

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{
        BadgeTone, FAMILY_SANS, Grid, RADIUS_LG, RADIUS_MD, RADIUS_XL, SHADOW_FLOATING,
        SceneBuilder, ScrollState, TEXT_ALIGN_CENTER, TEXT_ALIGN_LEFT, TEXT_ALIGN_RIGHT, TYPE_BODY,
        TYPE_CAPTION, TYPE_SMALL, TextFieldState, ThemePalette, UiRect, WEIGHT_MEDIUM,
        WEIGHT_REGULAR, WEIGHT_SEMIBOLD, app_badge_color, app_badge_tint, center_text_y, icon,
        text_width,
    },
};

use crate::{
    app::{
        AppCategory, GRID_COLS, GRID_PAGE_SIZE, GRID_ROWS, LauncherState, NODE_BTN_CLOSE,
        NODE_BTN_LAUNCH, NODE_CAT_BASE, NODE_HEADING, NODE_PAGE_NEXT, NODE_PAGE_PREV, NODE_QUERY,
        NODE_RESULT_BASE, NODE_STATUS, ResultTarget, SearchResult,
    },
    commands::SystemCommand,
};

pub(crate) const LIST_ROW_H: u64 = 44;
pub(crate) const LIST_ROW_GAP: u64 = 4;
pub(crate) const LIST_ROW_STRIDE: u64 = LIST_ROW_H + LIST_ROW_GAP;
pub(crate) const MIN_MODAL_H: u64 = 166;
const STATUS_BAR_H: u64 = 32;

const fn search_bar_height(ch: u64, grid_mode: bool) -> u64 {
    if grid_mode && ch <= 320 { 40 } else { 48 }
}

/// Computes the shrink-to-fit modal height for the active launcher mode and result count,
/// keeping 1-2 result searches tight without empty glass space while capping at `max_h`.
pub(crate) fn desired_modal_height(state: &LauncherState, max_h: u64) -> u64 {
    let cap = max_h.max(MIN_MODAL_H);
    if state.is_grid_mode() {
        return cap;
    }
    let chrome_h = 14 + 48 + 12 + 4 + STATUS_BAR_H;
    let content_h = if state.results.is_empty() {
        56
    } else {
        (state.results.len() as u64)
            .saturating_mul(LIST_ROW_STRIDE)
            .saturating_sub(LIST_ROW_GAP)
            .saturating_add(8)
    };
    chrome_h.saturating_add(content_h).clamp(MIN_MODAL_H, cap)
}

/// Computes the scrollable vertical list viewport for `(cw, ch)`.
pub(crate) fn list_viewport_rect(cw: u64, ch: u64) -> UiRect {
    let bar_y = 14u64;
    let bar_h = search_bar_height(ch, false);
    let list_y = bar_y + bar_h + 12;
    let status_y = ch.saturating_sub(STATUS_BAR_H);
    let list_h = status_y.saturating_sub(list_y + 4);
    UiRect::new(16, list_y, cw.saturating_sub(32), list_h)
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
        ResultTarget::CalcCopy(_) => icon::BOLT,
        ResultTarget::Command(cmd) => match cmd {
            SystemCommand::Lock => icon::LOCK,
            SystemCommand::Reboot => icon::REBOOT,
            SystemCommand::PowerOff => icon::POWER,
            SystemCommand::SetTheme(pack) => {
                if pack.is_dark() {
                    icon::MOON
                } else {
                    icon::SUN
                }
            }
            SystemCommand::SetBrightness(pct) => {
                if *pct < 50 {
                    icon::BRIGHTNESS_LOW
                } else {
                    icon::BRIGHTNESS_HIGH
                }
            }
            SystemCommand::OpenWifi => icon::WIFI_4,
            SystemCommand::OpenBluetooth => icon::BLUETOOTH,
            SystemCommand::OpenUpdates => icon::DOWNLOAD,
            SystemCommand::Screenshot => icon::CLIPBOARD,
        },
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

fn result_badge(item: &SearchResult) -> Option<(&'static str, BadgeTone)> {
    match &item.target {
        ResultTarget::App(id) => match id.as_str() {
            "browser-fallback" => Some(("LITE", BadgeTone::Neutral)),
            _ => None,
        },
        ResultTarget::LinuxApp(_) => Some(("[Linux]", BadgeTone::Info)),
        ResultTarget::WindowsApp(_) => Some(("[Win]", BadgeTone::Warning)),
        ResultTarget::MacOsApp(_) => Some(("[MAC]", BadgeTone::Accent)),
        ResultTarget::AndroidApp(_) => Some(("[AND]", BadgeTone::Success)),
        ResultTarget::IosApp(_) => Some(("[iOS]", BadgeTone::Accent)),
        ResultTarget::OpenUrl(_) => Some(("URL", BadgeTone::Accent)),
        ResultTarget::CalcCopy(_) => Some(("CALC", BadgeTone::Accent)),
        ResultTarget::Command(_) => Some(("CMD", BadgeTone::Info)),
        ResultTarget::File(_) => match item.badge {
            "PKG" => Some(("PKG", BadgeTone::Success)),
            "IDX" => Some(("IDX", BadgeTone::Info)),
            _ => Some(("FILE", BadgeTone::Neutral)),
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_v6_text(
    sb: &mut SceneBuilder,
    x: u64,
    y: u64,
    max_w: u64,
    px: u16,
    weight: u64,
    align: u8,
    color: u32,
    text: &str,
) {
    let mw = max_w.min(u64::from(u16::MAX)) as u16;
    if mw > 0 && !text.is_empty() {
        sb.text_v6(x, y, mw, px, weight, FAMILY_SANS, align, true, color, text);
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_compact_pill_button(
    sb: &mut SceneBuilder,
    id: u64,
    name: &str,
    label: &str,
    rect: UiRect,
    bg: u32,
    fg: u32,
    weight: u64,
) {
    sb.rounded_rect(rect.x, rect.y, rect.w, rect.h, RADIUS_MD, bg);
    draw_v6_text(
        sb,
        rect.x + 4,
        center_text_y(rect.y, rect.h, TYPE_SMALL),
        rect.w.saturating_sub(8),
        TYPE_SMALL,
        weight,
        TEXT_ALIGN_CENTER,
        fg,
        label,
    );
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

fn append_action_to_last_node(sb: &mut SceneBuilder, action: &str) {
    if let Some(Value::Map(entries)) = sb.nodes.last_mut() {
        for (k, v) in entries.iter_mut() {
            if k == "actions"
                && let Value::List(acts) = v
            {
                if !acts.iter().any(|a| a.as_str() == Some(action)) {
                    acts.push(Value::Str(String::from(action)));
                }
                break;
            }
        }
    }
}

fn emit_launchpad_grid(
    sb: &mut SceneBuilder,
    state: &LauncherState,
    cw: u64,
    cat_y: u64,
    status_y: u64,
    pal: &ThemePalette,
) {
    // Calm borderless category pill bar (`All · System · Tools · External`).
    let cat_h = 24u64;
    let mut cx = 16u64;
    for (idx, cat) in AppCategory::ALL.iter().enumerate() {
        let lbl = cat.label();
        let active = state.category == *cat;
        let weight = if active {
            WEIGHT_SEMIBOLD
        } else {
            WEIGHT_MEDIUM
        };
        let lbl_w = text_width(lbl, TYPE_SMALL, weight);
        let pill_w = (lbl_w + 22).clamp(44, 92);
        if active {
            sb.rounded_rect(cx, cat_y, pill_w, cat_h, 12, pal.accent_soft);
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
        draw_v6_text(
            sb,
            cx + 4,
            center_text_y(cat_y, cat_h, TYPE_SMALL),
            pill_w.saturating_sub(8),
            TYPE_SMALL,
            weight,
            TEXT_ALIGN_CENTER,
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
        cx += pill_w + 6;
    }

    let count_lbl = format!("{} apps", state.results.len());
    let count_w = text_width(&count_lbl, TYPE_CAPTION, WEIGHT_MEDIUM);
    let count_x = cw.saturating_sub(count_w + 18);
    if count_x >= cx + 6 {
        draw_v6_text(
            sb,
            count_x,
            center_text_y(cat_y, cat_h, TYPE_CAPTION),
            count_w + 4,
            TYPE_CAPTION,
            WEIGHT_MEDIUM,
            TEXT_ALIGN_RIGHT,
            pal.text_muted,
            &count_lbl,
        );
    }

    let div_y = cat_y + cat_h + 6;
    sb.divider(pal, 16, div_y, cw.saturating_sub(32));

    let grid_y = div_y + 6;
    let avail_h = status_y.saturating_sub(grid_y + 6);
    let col_gap = if cw >= 540 { 10u64 } else { 6u64 };
    let row_gap = if avail_h >= 196 { 8u64 } else { 4u64 };
    let tile_h = (avail_h.saturating_sub(row_gap * (GRID_ROWS as u64 - 1)) / GRID_ROWS as u64)
        .clamp(38, 108);
    let grid_bounds = UiRect::new(16, grid_y, cw.saturating_sub(32), avail_h);
    let grid = Grid::new(grid_bounds, GRID_COLS, col_gap, row_gap, tile_h);

    let page_start = state.page * GRID_PAGE_SIZE;
    let page_items = if page_start < state.results.len() {
        let end = (page_start + GRID_PAGE_SIZE).min(state.results.len());
        &state.results[page_start..end]
    } else {
        &[]
    };

    if page_items.is_empty() {
        draw_v6_text(
            sb,
            grid_bounds.x + 12,
            grid_bounds.y + 24,
            grid_bounds.w.saturating_sub(24),
            TYPE_BODY,
            WEIGHT_REGULAR,
            TEXT_ALIGN_LEFT,
            pal.text_muted,
            "No external apps installed yet. Open App Store or search files above.",
        );
        return;
    }

    let badge_sz: u64 = if tile_h >= 84 {
        42
    } else if tile_h >= 64 {
        32
    } else {
        24
    };
    let badge_r = (badge_sz / 3).clamp(6, 13) as u16;
    let icon_sz: u16 = if badge_sz >= 42 {
        20
    } else if badge_sz >= 32 {
        16
    } else {
        12
    };

    for (slot, item) in page_items.iter().enumerate() {
        let abs_idx = page_start + slot;
        let cell = grid.cell(slot);
        if cell.bottom() > status_y.saturating_sub(2) {
            break;
        }
        let is_sel = abs_idx == state.selected;

        // Borderless tile: ZERO wireframe borders! Calm tonal fill on selected tile only.
        if is_sel {
            sb.rounded_rect(cell.x, cell.y, cell.w, cell.h, RADIUS_LG, pal.bg_hover);
        }

        // Cohesive rounded squircle SDF app badge matching the Floating Dock palette.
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
        let badge_x = cell.x + cell.w.saturating_sub(badge_sz) / 2;
        let badge_y = cell.y
            + if tile_h >= 84 {
                12
            } else if tile_h >= 64 {
                7
            } else {
                4
            };
        sb.rounded_rect(badge_x, badge_y, badge_sz, badge_sz, badge_r, badge_bg);
        let icon_x = badge_x + badge_sz.saturating_sub(u64::from(icon_sz)) / 2;
        let icon_y = badge_y + badge_sz.saturating_sub(u64::from(icon_sz)) / 2;
        sb.icon(icon_x, icon_y, icon_sz, ico, icon_fg);

        let title_px: u16 = if tile_h >= 64 {
            TYPE_SMALL
        } else {
            TYPE_CAPTION
        };
        let title_w = cell.w.saturating_sub(10);
        let title_y = (badge_y + badge_sz + if tile_h >= 84 { 7 } else { 4 })
            .min(cell.bottom().saturating_sub(u64::from(title_px) + 2));
        draw_v6_text(
            sb,
            cell.x + 5,
            title_y,
            title_w,
            title_px,
            if is_sel {
                WEIGHT_SEMIBOLD
            } else {
                WEIGHT_MEDIUM
            },
            TEXT_ALIGN_CENTER,
            pal.text_primary,
            &item.label,
        );

        if tile_h >= 74 {
            let sub_raw = if item.badge != "APP" {
                item.badge
            } else {
                item.detail.as_str()
            };
            let sub_y = (title_y + 16).min(cell.bottom().saturating_sub(13));
            if sub_y >= title_y + 13 {
                draw_v6_text(
                    sb,
                    cell.x + 5,
                    sub_y,
                    title_w,
                    10,
                    WEIGHT_REGULAR,
                    TEXT_ALIGN_CENTER,
                    pal.text_muted,
                    sub_raw,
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
            cell.as_tuple(),
            &["focus", "click"],
        );
    }
}

fn emit_spotlight_list(
    sb: &mut SceneBuilder,
    state: &LauncherState,
    scroll: &mut ScrollState,
    cw: u64,
    ch: u64,
    pal: &ThemePalette,
) {
    let vp = list_viewport_rect(cw, ch);
    sb.divider(pal, 16, vp.y.saturating_sub(6), cw.saturating_sub(32));

    let content_h = if state.results.is_empty() {
        0
    } else {
        (state.results.len() as u64)
            .saturating_mul(LIST_ROW_STRIDE)
            .saturating_sub(LIST_ROW_GAP)
    };
    scroll.set_metrics(vp.w, content_h, vp.w, vp.h);

    if state.results.is_empty() {
        draw_v6_text(
            sb,
            vp.x + 12,
            vp.y + 18,
            vp.w.saturating_sub(24),
            TYPE_BODY,
            WEIGHT_REGULAR,
            TEXT_ALIGN_LEFT,
            pal.text_muted,
            "No matches found. Try an app name, file, = 2^10, theme nord, or lock.",
        );
        return;
    }

    let vis = scroll.visible_range(LIST_ROW_STRIDE, state.results.len());
    let row_w = if scroll.can_scroll_y() {
        vp.w.saturating_sub(10)
    } else {
        vp.w
    };

    sb.push_clip(vp.x, vp.y, vp.w, vp.h, RADIUS_MD);

    for idx in vis {
        let item = &state.results[idx];
        let content_y = (idx as u64).saturating_mul(LIST_ROW_STRIDE);
        let ry =
            vp.y.saturating_add(content_y)
                .saturating_sub(scroll.offset_y);
        let row_rect = UiRect::new(vp.x, ry, row_w, LIST_ROW_H);
        let Some(clipped_node) = row_rect.intersect(vp) else {
            continue;
        };

        let is_sel = idx == state.selected;
        let is_calc = matches!(item.target, ResultTarget::CalcCopy(_));

        // Active row: calm tonal fill + thin 3dp left accent indicator (zero neon borders!).
        if is_sel {
            let fill = if is_calc {
                pal.accent_soft
            } else {
                pal.bg_hover
            };
            sb.rounded_rect(row_rect.x, ry, row_w, LIST_ROW_H, 10, fill);
            sb.rounded_rect(row_rect.x + 2, ry + 8, 3, LIST_ROW_H - 16, 2, pal.accent);
        } else if is_calc {
            sb.rounded_rect(row_rect.x, ry, row_w, LIST_ROW_H, 10, pal.bg_surface);
        }

        // Leading 30x30 squircle SDF icon badge.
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
        sb.rounded_rect(row_rect.x + 12, ry + 7, 30, 30, 8, badge_bg);
        sb.icon(row_rect.x + 19, ry + 14, 16, ico, icon_fg);

        // Right side: optional subtle Enter/Copy hint on selected row + optional domain/type badge.
        let mut right_cursor = row_rect.right().saturating_sub(10);
        if is_sel {
            let hint_lbl = if is_calc { "Copy" } else { "Enter" };
            let hint_w = text_width(hint_lbl, TYPE_CAPTION, WEIGHT_MEDIUM) + 4;
            let hint_x = right_cursor.saturating_sub(hint_w);
            draw_v6_text(
                sb,
                hint_x,
                center_text_y(ry, LIST_ROW_H, TYPE_CAPTION),
                hint_w,
                TYPE_CAPTION,
                WEIGHT_MEDIUM,
                TEXT_ALIGN_RIGHT,
                pal.text_muted,
                hint_lbl,
            );
            right_cursor = hint_x.saturating_sub(8);
        }

        if let Some((badge_lbl, badge_tone)) = result_badge(item) {
            let bw = (text_width(badge_lbl, TYPE_CAPTION, WEIGHT_MEDIUM) + 16).clamp(44, 72);
            if right_cursor > row_rect.x + 120 + bw {
                let bx = right_cursor.saturating_sub(bw);
                sb.badge(badge_lbl, badge_tone, bx, ry + 12, bw, 20, pal);
                right_cursor = bx.saturating_sub(8);
            }
        }

        // Bold/SemiBold primary title + muted subtitle.
        let text_x = row_rect.x + 52;
        let text_max = right_cursor.saturating_sub(text_x);
        draw_v6_text(
            sb,
            text_x,
            ry + 6,
            text_max,
            TYPE_BODY,
            if is_sel || is_calc {
                WEIGHT_SEMIBOLD
            } else {
                WEIGHT_MEDIUM
            },
            TEXT_ALIGN_LEFT,
            pal.text_primary,
            &item.label,
        );
        draw_v6_text(
            sb,
            text_x,
            ry + 24,
            text_max,
            TYPE_CAPTION,
            WEIGHT_REGULAR,
            TEXT_ALIGN_LEFT,
            pal.text_muted,
            &item.detail,
        );

        let nid = NODE_RESULT_BASE + idx as u64;
        sb.push_node(
            nid,
            "button",
            &format!("Result:{}:{}", item.badge, item.label),
            &format!("{} · {}", item.label, item.detail),
            "",
            false,
            clipped_node.as_tuple(),
            &["focus", "click"],
        );
    }

    sb.pop_clip();
    scroll.draw_scrollbar(sb, vp, pal);
}

fn emit_footer(
    sb: &mut SceneBuilder,
    state: &LauncherState,
    cw: u64,
    status_y: u64,
    grid_mode: bool,
    pal: &ThemePalette,
) {
    sb.divider(pal, 16, status_y, cw.saturating_sub(32));
    let total_pages = state.total_pages();
    let pager_reserve = if grid_mode && total_pages > 1 {
        162u64
    } else {
        0u64
    };
    let status_w = cw.saturating_sub(32 + pager_reserve);
    draw_v6_text(
        sb,
        16,
        center_text_y(status_y, STATUS_BAR_H, TYPE_CAPTION),
        status_w,
        TYPE_CAPTION,
        WEIGHT_REGULAR,
        TEXT_ALIGN_LEFT,
        pal.text_muted,
        &state.status_line,
    );
    sb.push_node(
        NODE_STATUS,
        "status_bar",
        "SpotlightStatus",
        &state.status_line,
        "",
        false,
        (16, status_y + 1, status_w, STATUS_BAR_H.saturating_sub(2)),
        &[],
    );

    if grid_mode && total_pages > 1 {
        let btn_w = 50u64;
        let btn_h = 22u64;
        let btn_y = status_y + 5;
        let next_x = cw.saturating_sub(16 + btn_w);
        let page_lbl = format!("{}/{}", state.page + 1, total_pages);
        let page_x = next_x.saturating_sub(38);
        let prev_x = page_x.saturating_sub(btn_w + 6);

        let prev_fg = if state.page > 0 {
            pal.text_primary
        } else {
            pal.text_muted
        };
        sb.rounded_rect(prev_x, btn_y, btn_w, btn_h, 6, pal.bg_elevated);
        draw_v6_text(
            sb,
            prev_x + 2,
            center_text_y(btn_y, btn_h, TYPE_CAPTION),
            btn_w.saturating_sub(4),
            TYPE_CAPTION,
            WEIGHT_MEDIUM,
            TEXT_ALIGN_CENTER,
            prev_fg,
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

        draw_v6_text(
            sb,
            page_x,
            center_text_y(btn_y, btn_h, TYPE_CAPTION),
            36,
            TYPE_CAPTION,
            WEIGHT_SEMIBOLD,
            TEXT_ALIGN_CENTER,
            pal.text_secondary,
            &page_lbl,
        );

        let has_next = state.page + 1 < total_pages;
        let next_fg = if has_next {
            pal.text_primary
        } else {
            pal.text_muted
        };
        sb.rounded_rect(next_x, btn_y, btn_w, btn_h, 6, pal.bg_elevated);
        draw_v6_text(
            sb,
            next_x + 2,
            center_text_y(btn_y, btn_h, TYPE_CAPTION),
            btn_w.saturating_sub(4),
            TYPE_CAPTION,
            WEIGHT_MEDIUM,
            TEXT_ALIGN_CENTER,
            next_fg,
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
}

fn render_launcher_scene(
    state: &LauncherState,
    query_field: &mut TextFieldState,
    list_scroll: &mut ScrollState,
    win_w: u64,
    win_h: u64,
) -> (Vec<Value>, Vec<Value>) {
    let cw = win_w.max(440);
    let ch = win_h.max(MIN_MODAL_H);
    let pal = state.shell_theme.palette();
    let grid_mode = state.is_grid_mode();

    let mut sb = SceneBuilder::new();

    // Calm Walker/Spotlight palette: radius=16dp, bg_window/bg_surface tonal surface, subtle 1px border_subtle, ShadowFloating.
    sb.shadow(0, 0, cw, ch, RADIUS_XL, SHADOW_FLOATING);
    sb.rounded_rect(0, 0, cw, ch, RADIUS_XL, pal.bg_window);
    sb.rounded_border(0, 0, cw, ch, RADIUS_XL, 1, pal.border_subtle);

    // Lightweight zero-chrome accessible heading landmark in top margin (non-overlapping).
    sb.push_node(
        NODE_HEADING,
        "heading",
        "SpotlightHeading",
        "Applications & Spotlight",
        "",
        false,
        (16, 2, cw.saturating_sub(32), 8),
        &[],
    );

    // Prominent 48dp SearchEntry bar backed by TextFieldState + compact Open/Esc pills.
    let bar_y = 14u64;
    let bar_h = search_bar_height(ch, grid_mode);
    let close_w = 46u64;
    let launch_w = 58u64;
    let btn_h = 34u64.min(bar_h);
    let btn_y = bar_y + bar_h.saturating_sub(btn_h) / 2;
    let close_x = cw.saturating_sub(close_w + 16);
    let launch_x = close_x.saturating_sub(launch_w + 6);
    let query_x = 16u64;
    let query_w = launch_x.saturating_sub(query_x + 8).max(180);

    query_field.render(
        &mut sb,
        NODE_QUERY,
        "SpotlightQuery",
        UiRect::new(query_x, bar_y, query_w, bar_h),
        &pal,
        true,
    );
    append_action_to_last_node(&mut sb, "tab_capture");
    if state.refocus_query {
        append_action_to_last_node(&mut sb, "focus_request");
    }

    draw_compact_pill_button(
        &mut sb,
        NODE_BTN_LAUNCH,
        "LaunchTop",
        "Open",
        UiRect::new(launch_x, btn_y, launch_w, btn_h),
        pal.accent,
        pal.text_on_accent,
        WEIGHT_SEMIBOLD,
    );
    draw_compact_pill_button(
        &mut sb,
        NODE_BTN_CLOSE,
        "CloseSpotlight",
        "Esc",
        UiRect::new(close_x, btn_y, close_w, btn_h),
        pal.bg_elevated,
        pal.text_secondary,
        WEIGHT_MEDIUM,
    );

    let status_y = ch.saturating_sub(STATUS_BAR_H);
    if grid_mode {
        emit_launchpad_grid(&mut sb, state, cw, bar_y + bar_h + 8, status_y, &pal);
    } else {
        emit_spotlight_list(&mut sb, state, list_scroll, cw, ch, &pal);
    }

    emit_footer(&mut sb, state, cw, status_y, grid_mode, &pal);
    sb.finish("Spotlight", cw, ch)
}

/// Renders the Spotlight scene while persisting `query_field` and `list_scroll` layout metrics.
pub fn build_scene_mut(
    state: &mut LauncherState,
    win_w: u64,
    win_h: u64,
) -> (Vec<Value>, Vec<Value>) {
    if state.query_field.text != state.query {
        state.query_field.set_text(&state.query);
    }
    state.query_field.focused = state.query_focused;
    let mut field = state.query_field.clone();
    let mut scroll = state.list_scroll;
    let out = render_launcher_scene(state, &mut field, &mut scroll, win_w, win_h);
    state.query_field = field;
    state.list_scroll = scroll;
    out
}

/// Immutable scene builder preserved for backwards compatibility with unit tests and preview harnesses.
pub fn build_scene(state: &LauncherState, win_w: u64, win_h: u64) -> (Vec<Value>, Vec<Value>) {
    let mut field = state.query_field.clone();
    if field.text != state.query {
        field.set_text(&state.query);
    }
    field.focused = state.query_focused;
    let mut scroll = state.list_scroll;
    render_launcher_scene(state, &mut field, &mut scroll, win_w, win_h)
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
            category: AppCategory::All,
            ..LauncherState::default()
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
