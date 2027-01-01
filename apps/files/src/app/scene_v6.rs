// SPDX-License-Identifier: Apache-2.0
//! Desktop v6 calm tonal semantic scene builder and 2D draw-command encoder for RusticOS Files.

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_sdk::rbus::Value;
use rustic_sdk::ui_kit::{
    BadgeTone, ButtonStyle, CONTROLS_RESERVE_W, FAMILY_SANS, HStack, HeaderButton, RADIUS_MD,
    RADIUS_SM, SceneBuilder, ScrollState, TEXT_ALIGN_LEFT, TEXT_ALIGN_RIGHT, TYPE_BODY,
    TYPE_CAPTION, TYPE_HEADING, TYPE_SMALL, ThemePalette, UiRect, WEIGHT_MEDIUM, WEIGHT_REGULAR,
    WEIGHT_SEMIBOLD, center_text_y, icon, text_width,
};

use super::crud::{
    NODE_CRUMB_BASE, NODE_NEW_FILE, NODE_NEW_FOLDER, NODE_PLACE_DOCS, NODE_PLACE_DOWNLOADS,
    NODE_SEARCH_INPUT, NODE_SEARCH_TOGGLE, NODE_SORT_CYCLE, NODE_USB_EJECT, SortOrder, V6_ROW_H,
    breadcrumb_segments, format_file_size, sort_short_label,
};
use super::paths::{compat_file_badge, file_badge_color, file_icon_id, is_macos_app_bundle};
use super::scene::{
    COL_HEADER_H, compat_badge_tone, compat_badge_width, emit_collapsed_preview_nodes,
    render_v6_bottom_bar, render_v6_context_menu, render_v6_modal, render_v6_preview_pane,
    set_last_node_href,
};
use super::*;

pub(super) fn encode_v6_scene(state: &FilesState) -> (Vec<Value>, Vec<Value>) {
    let pal = state.theme.palette();
    let cw = u64::from(state.client_w);
    let ch = u64::from(state.client_h);
    let sidebar_w = u64::from(state.sidebar_width());
    let tb_h = u64::from(TOOLBAR_HEIGHT);
    let bottom_h = state.bottom_chrome_h();

    let mut sb = SceneBuilder::new();
    // Must remain cmds[0] with `pal.bg_window` for theme-sync tests.
    sb.window_bg(&pal, cw, ch);

    let main_x = sidebar_w;
    let main_w = cw.saturating_sub(sidebar_w).max(120);
    let content_y = tb_h;
    let content_h = ch.saturating_sub(tb_h + bottom_h).max(V6_ROW_H);

    // 1. Clean 184dp Places Sidebar (`bg_sidebar`, 1px right divider, zero neon borders).
    render_places_sidebar(state, &mut sb, &pal, sidebar_w, ch, tb_h);

    // 2. Unified 44dp SplitHeaderBar with Up, clickable breadcrumbs / inline search, Sort, +, Refresh.
    render_v6_header_bar(state, &mut sb, &pal, sidebar_w, cw, tb_h);

    // 3. Responsive main content split: File List (100% width below PREVIEW_MIN_CLIENT_W) + Preview.
    let list_w = state.file_list_viewport_w().min(main_w);
    let list_rect = UiRect::new(main_x, content_y, list_w, content_h);
    let show_preview = state.shows_preview_pane() && main_w > list_w + 80;
    let show_inline_open = !show_preview && state.preview_path.is_some();

    render_v6_file_list(state, &mut sb, &pal, list_rect, show_inline_open);

    if show_preview {
        let preview_x = main_x.saturating_add(list_w);
        let preview_w = cw.saturating_sub(preview_x);
        let preview_rect = UiRect::new(preview_x, content_y, preview_w, content_h);
        render_v6_preview_pane(state, &mut sb, &pal, preview_rect);
    } else {
        emit_collapsed_preview_nodes(state, &mut sb);
    }

    // 4. Unobtrusive 28dp bottom status bar + expandable CoW snapshots strip.
    let bottom_rect = UiRect::new(main_x, ch.saturating_sub(bottom_h), main_w, bottom_h);
    render_v6_bottom_bar(state, &mut sb, &pal, bottom_rect);

    // 5. Floating v6 ContextMenu overlay (`bg_elevated` + `SHADOW_FLOATING`, zero neon borders).
    if let Some(menu) = state.context_menu {
        render_v6_context_menu(state, &mut sb, &pal, menu, UiRect::from_size(cw, ch));
    }

    // 6. Floating v6 ModalDialog overlay (New Folder / New File / Rename / Delete confirmation).
    if let Some(modal) = &state.active_modal {
        let req_focus = state.pending_focus_request == Some(super::crud::NODE_MODAL_INPUT);
        render_v6_modal(modal, req_focus, &mut sb, &pal, UiRect::from_size(cw, ch));
    }

    sb.finish(&state.title, cw, ch)
}

fn render_places_sidebar(
    state: &FilesState,
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    sidebar_w: u64,
    ch: u64,
    tb_h: u64,
) {
    if sidebar_w == 0 {
        for (id, name, label) in [
            (NODE_HOME, "home", "Home"),
            (NODE_PLACE_WORK, "place_work", "/work"),
            (NODE_USB, "usb", "USB"),
            (NODE_PLACE_SNAPS, "place_snapshots", "Snapshots"),
        ] {
            sb.push_node(
                id,
                "button",
                name,
                label,
                "",
                false,
                (0, 0, 1, 1),
                &["click"],
            );
        }
        return;
    }

    sb.fill_rect(0, 0, sidebar_w, ch, pal.bg_sidebar);
    sb.fill_rect(sidebar_w.saturating_sub(1), 0, 1, ch, pal.border_subtle);
    sb.fill_rect(0, tb_h.saturating_sub(1), sidebar_w, 1, pal.border_subtle);

    // Sidebar header title aligned with the 46dp CSD SplitHeaderBar (reserves left controls if needed).
    let controls_on_left = state.theme.controls_side.eq_ignore_ascii_case("left");
    let title_pad_left = if controls_on_left {
        CONTROLS_RESERVE_W.min(sidebar_w.saturating_sub(36))
    } else {
        0
    };
    if title_pad_left == 0 {
        sb.icon(14, center_text_y(0, tb_h, 16), 16, icon::FILES, pal.accent);
        sb.text_v6(
            36,
            center_text_y(0, tb_h, TYPE_HEADING),
            sidebar_w.saturating_sub(44).min(u64::from(u16::MAX)) as u16,
            TYPE_HEADING,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            pal.text_primary,
            "Files",
        );
    } else if sidebar_w > title_pad_left + 32 {
        sb.text_v6(
            title_pad_left + 6,
            center_text_y(0, tb_h, TYPE_HEADING),
            sidebar_w
                .saturating_sub(title_pad_left + 12)
                .min(u64::from(u16::MAX)) as u16,
            TYPE_HEADING,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            pal.text_primary,
            "Files",
        );
    }

    let item_x = 8u64;
    let item_w = sidebar_w.saturating_sub(17);
    let row_h = 30u64;
    let mut cy = tb_h + 10;

    if cy + 16 <= ch {
        sb.text_px(
            14,
            cy,
            TYPE_CAPTION,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            pal.text_muted,
            "PLACES",
        );
        cy += 20;
    }

    let home_active = state.cwd == "/" || state.cwd == "/home" || state.cwd.starts_with("/home/");
    let work_active = state.cwd == "/work" || state.cwd.starts_with("/work/");
    let docs_active = state.cwd.ends_with("/Documents") || state.cwd.ends_with("/documents");
    let dl_active = state.cwd.ends_with("/Downloads") || state.cwd.ends_with("/downloads");
    let usb_active = state.cwd.starts_with("/mnt/usb");

    if cy + row_h <= ch {
        sb.sidebar_item(
            NODE_HOME,
            "home",
            icon::FOLDER,
            "Home",
            home_active && !docs_active && !dl_active,
            item_x,
            cy,
            item_w,
            row_h,
            pal,
        );
        cy += row_h + 3;
    }
    if cy + row_h <= ch {
        sb.sidebar_item(
            NODE_PLACE_WORK,
            "place_work",
            icon::FOLDER,
            "Work",
            work_active,
            item_x,
            cy,
            item_w,
            row_h,
            pal,
        );
        cy += row_h + 3;
    }
    if ch >= 330 && cy + row_h <= ch {
        sb.sidebar_item(
            NODE_PLACE_DOCS,
            "place_documents",
            icon::FILE,
            "Documents",
            docs_active,
            item_x,
            cy,
            item_w,
            row_h,
            pal,
        );
        cy += row_h + 3;
    }
    if ch >= 366 && cy + row_h <= ch {
        sb.sidebar_item(
            NODE_PLACE_DOWNLOADS,
            "place_downloads",
            icon::DOWNLOAD,
            "Downloads",
            dl_active,
            item_x,
            cy,
            item_w,
            row_h,
            pal,
        );
        cy += row_h + 3;
    }
    if cy + row_h <= ch {
        let show_eject = state.usb_mounted && item_w >= 110;
        let usb_w = if show_eject {
            item_w.saturating_sub(28)
        } else {
            item_w
        };
        let usb_lbl = if usb_w >= 112 { "USB Drive" } else { "USB" };
        sb.sidebar_item(
            NODE_USB,
            "usb",
            icon::USB,
            usb_lbl,
            usb_active,
            item_x,
            cy,
            usb_w,
            row_h,
            pal,
        );
        if show_eject {
            sb.icon_button(
                NODE_USB_EJECT,
                "usb_eject",
                "Safe Eject USB",
                icon::CHEVRON_UP,
                false,
                item_x + usb_w + 4,
                cy + 3,
                24,
                24,
                pal,
            );
        }
        cy += row_h + 6;
    }

    if cy + 12 + row_h <= ch {
        sb.divider(pal, 14, cy, sidebar_w.saturating_sub(29));
        cy += 10;
        if cy + 18 + row_h <= ch {
            sb.text_px(
                14,
                cy,
                TYPE_CAPTION,
                WEIGHT_SEMIBOLD,
                FAMILY_SANS,
                pal.text_muted,
                "RUSTICFS",
            );
            cy += 18;
        }
        let snap_label = if sidebar_w >= 160 {
            "CoW Snapshots"
        } else {
            "Snapshots"
        };
        sb.sidebar_item(
            NODE_PLACE_SNAPS,
            "place_snapshots",
            icon::SNAPSHOT,
            snap_label,
            state.snaps_expanded,
            item_x,
            cy,
            item_w,
            row_h,
            pal,
        );
        cy += row_h + 6;
        if cy + 20 <= ch {
            let count_lbl = format!("{} snaps", state.snapshots.len());
            sb.badge(
                &count_lbl,
                if state.snapshots.is_empty() {
                    BadgeTone::Neutral
                } else {
                    BadgeTone::Success
                },
                14,
                cy,
                72,
                20,
                pal,
            );
        }
    } else {
        // Ensure semantic node remains discoverable even on very short windows.
        sb.push_node(
            NODE_PLACE_SNAPS,
            "button",
            "place_snapshots",
            "Snapshots",
            "",
            false,
            (0, 0, 1, 1),
            &["click"],
        );
    }
}

fn render_v6_header_bar(
    state: &FilesState,
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    sidebar_w: u64,
    cw: u64,
    tb_h: u64,
) {
    let main_w = cw.saturating_sub(sidebar_w);
    sb.fill_rect(sidebar_w, 0, main_w, tb_h, pal.bg_window);
    sb.fill_rect(
        sidebar_w,
        tb_h.saturating_sub(1),
        main_w,
        1,
        pal.border_subtle,
    );

    let controls_on_left = state.theme.controls_side.eq_ignore_ascii_case("left");
    let right_reserve = if controls_on_left {
        0
    } else {
        CONTROLS_RESERVE_W.min(main_w.saturating_sub(140))
    };
    let bar = UiRect::new(sidebar_w, 0, main_w.saturating_sub(right_reserve), tb_h).inset_xy(10, 0);
    let btn_sz = 28u64;
    let btn_y = (tb_h.saturating_sub(btn_sz)) / 2;
    let mut hs = HStack::new(bar, 5);

    // Leading: Back / Up navigation button (`NODE_UP`).
    let up_slot = hs.take(btn_sz);
    draw_v6_header_icon(
        sb,
        &HeaderButton {
            id: NODE_UP,
            name: "up",
            label: "Up",
            icon_id: icon::BACK,
            active: false,
        },
        UiRect::new(up_slot.x, btn_y, btn_sz, btn_sz),
        pal,
    );

    // Trailing: Refresh, New Folder (`+`), New File, Sort pill, Search toggle.
    let refresh_slot = hs.take_right(btn_sz);
    draw_v6_header_icon(
        sb,
        &HeaderButton {
            id: NODE_REFRESH,
            name: "refresh",
            label: "Refresh",
            icon_id: icon::REFRESH,
            active: false,
        },
        UiRect::new(refresh_slot.x, btn_y, btn_sz, btn_sz),
        pal,
    );

    let new_dir_slot = hs.take_right(btn_sz);
    draw_v6_header_icon(
        sb,
        &HeaderButton {
            id: NODE_NEW_FOLDER,
            name: "new_folder",
            label: "New Folder",
            icon_id: icon::PLUS,
            active: false,
        },
        UiRect::new(new_dir_slot.x, btn_y, btn_sz, btn_sz),
        pal,
    );

    let new_file_slot = hs.take_right(btn_sz);
    draw_v6_header_icon(
        sb,
        &HeaderButton {
            id: NODE_NEW_FILE,
            name: "new_file",
            label: "New File",
            icon_id: icon::FILE,
            active: false,
        },
        UiRect::new(new_file_slot.x, btn_y, btn_sz, btn_sz),
        pal,
    );

    let sort_lbl = sort_short_label(state.sort_field);
    let sort_w = if bar.w >= 390 { 64u64 } else { btn_sz };
    let sort_slot = hs.take_right(sort_w);
    draw_sort_button(
        sb,
        UiRect::new(sort_slot.x, btn_y, sort_slot.w, btn_sz),
        sort_lbl,
        state.sort_order,
        pal,
    );

    let search_slot = hs.take_right(btn_sz);
    draw_v6_header_icon(
        sb,
        &HeaderButton {
            id: NODE_SEARCH_TOGGLE,
            name: "search_toggle",
            label: "Search",
            icon_id: icon::SEARCH,
            active: state.search_active,
        },
        UiRect::new(search_slot.x, btn_y, btn_sz, btn_sz),
        pal,
    );

    // Center remaining slot: Clickable Breadcrumb Path Bar OR Inline Search `TextFieldState`.
    let center = hs.remaining();
    let path_rect = UiRect::new(center.x, btn_y, center.w.max(32), btn_sz);
    let path_text = format!("Path: {}", state.cwd);

    // Always emit `NODE_PATH` (`role: "heading"`, `name: "path"`) for #366 parity & tests.
    sb.push_node(
        NODE_PATH,
        "heading",
        "path",
        &path_text,
        "",
        false,
        path_rect.as_tuple(),
        &[],
    );

    if state.search_active {
        let mut field = state.search_field.clone();
        field.render(sb, NODE_SEARCH_INPUT, "search_input", path_rect, pal, true);
        if state.pending_focus_request == Some(NODE_SEARCH_INPUT) {
            super::scene::append_focus_request_to_last_node(sb);
        }
    } else {
        render_breadcrumb_bar(sb, &state.cwd, path_rect, pal);
    }
}

fn draw_v6_header_icon(
    sb: &mut SceneBuilder,
    btn: &HeaderButton<'_>,
    r: UiRect,
    pal: &ThemePalette,
) {
    let (bg, fg) = if btn.active {
        (pal.accent_soft, pal.accent)
    } else {
        (pal.bg_elevated, pal.text_primary)
    };
    sb.rounded_rect(r.x, r.y, r.w, r.h, RADIUS_SM, bg);
    sb.rounded_border(r.x, r.y, r.w, r.h, RADIUS_SM, 1, pal.border_subtle);
    sb.icon(
        r.x + r.w.saturating_sub(14) / 2,
        r.y + r.h.saturating_sub(14) / 2,
        14,
        btn.icon_id,
        fg,
    );
    sb.push_node(
        btn.id,
        "button",
        btn.name,
        btn.label,
        "",
        false,
        r.as_tuple(),
        &["click"],
    );
}

fn draw_sort_button(
    sb: &mut SceneBuilder,
    r: UiRect,
    label: &str,
    order: SortOrder,
    pal: &ThemePalette,
) {
    let arrow_icon = if order == SortOrder::Asc {
        icon::CHEVRON_UP
    } else {
        icon::CHEVRON_DOWN
    };
    let dir_txt = if order == SortOrder::Asc {
        "asc"
    } else {
        "desc"
    };
    let sem_text = format!("Sort: {label} ({dir_txt})");
    sb.rounded_rect(r.x, r.y, r.w, r.h, RADIUS_SM, pal.bg_elevated);
    sb.rounded_border(r.x, r.y, r.w, r.h, RADIUS_SM, 1, pal.border_subtle);
    if r.w >= 54 {
        sb.text_px(
            r.x + 8,
            center_text_y(r.y, r.h, TYPE_SMALL),
            TYPE_SMALL,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_primary,
            label,
        );
        sb.icon(
            r.right().saturating_sub(18),
            r.y + r.h.saturating_sub(12) / 2,
            12,
            arrow_icon,
            pal.text_secondary,
        );
    } else {
        sb.icon(
            r.x + r.w.saturating_sub(14) / 2,
            r.y + r.h.saturating_sub(14) / 2,
            14,
            arrow_icon,
            pal.text_primary,
        );
    }
    sb.push_node(
        NODE_SORT_CYCLE,
        "button",
        "sort_cycle",
        &sem_text,
        "",
        false,
        r.as_tuple(),
        &["click"],
    );
}

fn render_breadcrumb_bar(sb: &mut SceneBuilder, cwd: &str, rect: UiRect, pal: &ThemePalette) {
    sb.rounded_rect(rect.x, rect.y, rect.w, rect.h, RADIUS_MD, pal.bg_input);
    sb.rounded_border(
        rect.x,
        rect.y,
        rect.w,
        rect.h,
        RADIUS_MD,
        1,
        pal.border_subtle,
    );

    let segs = breadcrumb_segments(cwd);
    let inner_left = rect.x + 8;
    let inner_right = rect.right().saturating_sub(6);
    if inner_right <= inner_left + 12 {
        return;
    }

    sb.push_clip(
        inner_left,
        rect.y + 1,
        inner_right - inner_left,
        rect.h.saturating_sub(2),
        0,
    );

    // Choose how many trailing segments fit cleanly inside `rect`.
    let mut cx = inner_left;
    let total_segs = segs.len();
    let max_render = total_segs.min(20);
    let start_idx = if max_render > 4 && (inner_right - inner_left) < 260 {
        max_render.saturating_sub(3)
    } else {
        0
    };

    for (seg_idx, (label, full_path)) in segs.iter().enumerate().take(max_render).skip(start_idx) {
        if seg_idx > start_idx {
            if cx + 14 > inner_right {
                break;
            }
            sb.icon(
                cx,
                rect.y + rect.h.saturating_sub(10) / 2,
                10,
                icon::CHEVRON_RIGHT,
                pal.text_muted,
            );
            cx += 13;
        }
        let is_last = seg_idx + 1 == total_segs;
        let weight = if is_last {
            WEIGHT_SEMIBOLD
        } else {
            WEIGHT_REGULAR
        };
        let fg = if is_last {
            pal.text_primary
        } else {
            pal.text_secondary
        };
        let avail = inner_right.saturating_sub(cx);
        if avail < 12 {
            break;
        }
        let desired_w = text_width(label, TYPE_SMALL, weight).saturating_add(10);
        let seg_w = desired_w.min(avail).max(16).min(avail);
        if is_last && seg_w >= 20 {
            sb.rounded_rect(
                cx,
                rect.y + 4,
                seg_w,
                rect.h.saturating_sub(8),
                4,
                pal.bg_elevated,
            );
        }
        sb.text_v6(
            cx + 5,
            center_text_y(rect.y, rect.h, TYPE_SMALL),
            seg_w.saturating_sub(8).min(u64::from(u16::MAX)) as u16,
            TYPE_SMALL,
            weight,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            fg,
            label,
        );
        let cname = format!("crumb_{seg_idx}");
        sb.push_node(
            NODE_CRUMB_BASE + seg_idx as u64,
            "button",
            &cname,
            full_path,
            "",
            false,
            (cx, rect.y + 2, seg_w, rect.h.saturating_sub(4)),
            &["click"],
        );
        cx = cx.saturating_add(seg_w + 2);
    }

    sb.pop_clip();
}

fn render_v6_file_list(
    state: &FilesState,
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    rect: UiRect,
    show_inline_open: bool,
) {
    // Column header strip (`26dp`).
    let hdr_y = rect.y;
    sb.fill_rect(rect.x, hdr_y, rect.w, COL_HEADER_H, pal.bg_window);
    sb.divider(pal, rect.x, hdr_y + COL_HEADER_H - 1, rect.w);

    sb.text_px(
        rect.x + 14,
        center_text_y(hdr_y, COL_HEADER_H, TYPE_CAPTION),
        TYPE_CAPTION,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        pal.text_muted,
        "NAME",
    );

    if show_inline_open {
        let open_w = 54u64;
        let open_x = rect.right().saturating_sub(open_w + 10);
        sb.button(
            NODE_OPEN_FILE,
            "open_file",
            "Open",
            ButtonStyle::Primary,
            open_x,
            hdr_y + 3,
            open_w,
            20,
            pal,
        );
        if rect.w >= 260 {
            sb.text_v6(
                open_x.saturating_sub(74),
                center_text_y(hdr_y, COL_HEADER_H, TYPE_CAPTION),
                66,
                TYPE_CAPTION,
                WEIGHT_SEMIBOLD,
                FAMILY_SANS,
                TEXT_ALIGN_RIGHT,
                false,
                pal.text_muted,
                "SIZE",
            );
        }
    } else if rect.w >= 180 {
        sb.text_v6(
            rect.right().saturating_sub(86),
            center_text_y(hdr_y, COL_HEADER_H, TYPE_CAPTION),
            72,
            TYPE_CAPTION,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            TEXT_ALIGN_RIGHT,
            false,
            pal.text_muted,
            "SIZE",
        );
    }

    let vp = UiRect::new(
        rect.x,
        hdr_y + COL_HEADER_H,
        rect.w,
        rect.h.saturating_sub(COL_HEADER_H),
    );
    if vp.is_empty() {
        return;
    }

    let filtered = state.filtered_entry_indices();
    let mut scroll = ScrollState {
        offset_y: state.list_scroll.offset_y,
        offset_x: 0,
        content_h: (filtered.len() as u64).saturating_mul(V6_ROW_H),
        content_w: vp.w,
        viewport_h: vp.h,
        viewport_w: vp.w,
    };
    scroll.clamp();

    sb.push_clip(vp.x, vp.y, vp.w, vp.h, 0);

    if filtered.is_empty() {
        let msg = if state.search_active && !state.search_field.text.trim().is_empty() {
            "No files match filter"
        } else {
            "(empty directory)"
        };
        sb.text_v6(
            vp.x + 16,
            vp.y + 18,
            vp.w.saturating_sub(32).min(u64::from(u16::MAX)) as u16,
            TYPE_BODY,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            pal.text_muted,
            msg,
        );
    } else {
        let row_x = vp.x + 8;
        let row_w = vp.w.saturating_sub(16).max(40);
        let size_col_w = if row_w >= 210 { 68u64 } else { 0u64 };
        let vis_range = scroll.visible_range(V6_ROW_H, filtered.len());

        for vis_idx in vis_range {
            let orig_idx = filtered[vis_idx];
            let entry = &state.entries[orig_idx];
            let abs_y = (vis_idx as u64).saturating_mul(V6_ROW_H);
            let rel_y = abs_y as i64 - scroll.offset_y as i64;
            if rel_y + (V6_ROW_H as i64) <= 0 || rel_y >= vp.h as i64 {
                continue;
            }
            let draw_y = if rel_y >= 0 {
                vp.y.saturating_add(rel_y as u64)
            } else {
                vp.y
            };
            let hit_top = draw_y.max(vp.y);
            let hit_bot =
                vp.y.saturating_add((rel_y + V6_ROW_H as i64).max(0) as u64)
                    .min(vp.bottom());
            if hit_bot <= hit_top {
                continue;
            }
            let hit_h = hit_bot - hit_top;

            let is_plain_dir = entry.is_dir && !is_macos_app_bundle(&entry.name);
            let compat = if is_plain_dir {
                None
            } else {
                compat_file_badge(&entry.name)
            };
            let semantic_label = if is_plain_dir {
                format!("[DIR] {}", entry.name)
            } else if entry.is_dir {
                if let Some((badge, _)) = compat {
                    format!("{badge} {}", entry.name)
                } else {
                    format!("[DIR] {}", entry.name)
                }
            } else if let Some((badge, _)) = compat {
                format!("{badge} {} ({} B)", entry.name, entry.size)
            } else {
                format!("{} ({} B)", entry.name, entry.size)
            };

            let full_path = join_path(&state.cwd, &entry.name);
            let selected = state.selected_idx == Some(orig_idx)
                || state.preview_path.as_deref() == Some(full_path.as_str());

            // Calm tonal selection highlight (ZERO neon borders!).
            if selected {
                sb.rounded_rect(
                    row_x,
                    hit_top + 2,
                    row_w,
                    hit_h.saturating_sub(4).max(12),
                    RADIUS_MD,
                    pal.accent_soft,
                );
            } else if vis_idx % 2 == 1 {
                sb.rounded_rect(
                    row_x,
                    hit_top + 1,
                    row_w,
                    hit_h.saturating_sub(2).max(12),
                    RADIUS_SM,
                    subtle_zebra_color(pal),
                );
            }

            let icon_color = icon_tint(entry, pal);
            let icon_y = hit_top + hit_h.saturating_sub(16) / 2;
            sb.icon(row_x + 10, icon_y, 16, file_icon_id(entry), icon_color);

            let mut right_reserved = 10u64;
            if size_col_w > 0 {
                let size_str = if is_plain_dir {
                    String::from("Dir")
                } else {
                    format_file_size(entry.size)
                };
                sb.text_v6(
                    row_x + row_w.saturating_sub(size_col_w + right_reserved),
                    center_text_y(hit_top, hit_h, TYPE_SMALL),
                    size_col_w.min(u64::from(u16::MAX)) as u16,
                    TYPE_SMALL,
                    WEIGHT_REGULAR,
                    FAMILY_SANS,
                    TEXT_ALIGN_RIGHT,
                    false,
                    pal.text_muted,
                    &size_str,
                );
                right_reserved = right_reserved.saturating_add(size_col_w + 8);
            }

            if let Some((badge, _)) = compat {
                let bw = compat_badge_width(badge);
                if row_w > 48 + right_reserved + bw + 8 {
                    let bx = row_x + row_w.saturating_sub(right_reserved + bw);
                    let by = hit_top + hit_h.saturating_sub(18) / 2;
                    sb.badge(badge, compat_badge_tone(badge), bx, by, bw, 18, pal);
                    right_reserved = right_reserved.saturating_add(bw + 8);
                }
            }

            let name_x = row_x + 34;
            let name_w = row_w.saturating_sub(34 + right_reserved).max(24);
            let weight = if entry.is_dir || selected {
                WEIGHT_MEDIUM
            } else {
                WEIGHT_REGULAR
            };
            sb.text_v6(
                name_x,
                center_text_y(hit_top, hit_h, TYPE_BODY),
                name_w.min(u64::from(u16::MAX)) as u16,
                TYPE_BODY,
                weight,
                FAMILY_SANS,
                TEXT_ALIGN_LEFT,
                true,
                pal.text_primary,
                &entry.name,
            );

            let actions: &[&str] = if entry.is_dir {
                &["focus", "click"]
            } else {
                &["focus", "click", "drag_file"]
            };
            sb.push_node(
                NODE_ENTRY_BASE + orig_idx as u64,
                "button",
                &entry.name,
                &semantic_label,
                "",
                false,
                (row_x, hit_top, row_w, hit_h),
                actions,
            );
            if !entry.is_dir {
                set_last_node_href(sb, full_path);
            }
        }
    }

    sb.pop_clip();
    scroll.draw_scrollbar(sb, vp, pal);
}

fn subtle_zebra_color(pal: &ThemePalette) -> u32 {
    if !pal.dark {
        return pal.bg_row_alt;
    }
    // Keep dark-mode zebra tint ultra-subtle (+5 RGB from bg_window) so odd rows never read as selected.
    let base = pal.bg_window;
    let r = (((base >> 16) & 0xFF) + 5).min(255);
    let g = (((base >> 8) & 0xFF) + 5).min(255);
    let b = ((base & 0xFF) + 6).min(255);
    0xFF00_0000 | (r << 16) | (g << 8) | b
}

fn icon_tint(entry: &DirRow, pal: &ThemePalette) -> u32 {
    if entry.is_dir && !is_macos_app_bundle(&entry.name) {
        pal.accent
    } else if pal.dark {
        file_badge_color(entry)
    } else {
        match file_icon_id(entry) {
            icon::CODE => pal.info,
            icon::PACKAGE => pal.warning,
            icon::VIEWER => pal.accent,
            _ => pal.text_secondary,
        }
    }
}
