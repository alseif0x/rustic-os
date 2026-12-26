// SPDX-License-Identifier: Apache-2.0
//! Browser chrome and DOM semantic scene / 2D draw-command encoder.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::Value;
use rustic_sdk::ui_kit::{
    FAMILY_SANS, ThemePalette, WEIGHT_BOLD, WEIGHT_MEDIUM, WEIGHT_REGULAR, center_text_y, icon,
};
use rustic_ui::{Color, Surface, draw_text};
use rustic_web::{DrawCmd, WebPage, WebSemanticNode};

use super::*;

pub fn normalize_role(role: &str) -> &'static str {
    match role {
        "window" => "window",
        "document" => "document",
        "heading" => "heading",
        "paragraph" | "text" => "paragraph",
        "link" => "link",
        "list" => "list",
        "list_item" | "listitem" => "list_item",
        "container" | "region" => "container",
        "image" => "image",
        "button" | "checkbox" | "radio" => "button",
        "form" => "form",
        "label" => "label",
        "text_input" | "textinput" | "textbox" => "text_input",
        "status_bar" | "statusbar" => "status_bar",
        _ => "container",
    }
}

/// Verifies local Unicode bitmap font coverage for every character in `text`,
/// returning the count of unexpected replacement glyphs.
pub fn verify_local_text_glyphs(text: &str) -> u32 {
    if text.is_empty() {
        return 0;
    }
    let mut probe = Surface::new(8, 16, Color::WHITE);
    draw_text(&mut probe, 0, 0, Color::BLACK, text, None).replaced_count
}

/// Converts a [`WebPage`]'s semantic tree and painter's-order display list into
/// the `ui.set_scene` `(nodes, cmds)` `RBus` values, including the top tab bar and toolbar.
pub fn encode_page_scene(page: &WebPage, client_w: u32, client_h: u32) -> (Vec<Value>, Vec<Value>) {
    let title = page_window_title(page);
    let tab_titles = [title];
    encode_browser_scene(
        page,
        &tab_titles,
        0,
        0,
        page.base_url(),
        false,
        client_w,
        client_h,
        0,
    )
}

/// Converts a [`WebPage`] plus editable toolbar URL state into `ui.set_scene` `(nodes, cmds)`.
pub fn encode_page_scene_with_toolbar(
    page: &WebPage,
    url_input: &str,
    url_focused: bool,
    client_w: u32,
    client_h: u32,
    scroll_y: i32,
) -> (Vec<Value>, Vec<Value>) {
    let title = page_window_title(page);
    let tab_titles = [title];
    encode_browser_scene(
        page,
        &tab_titles,
        0,
        0,
        url_input,
        url_focused,
        client_w,
        client_h,
        scroll_y,
    )
}

/// Computes case-insensitive match bounding boxes `(x, y, w, h)` in page coordinates
/// across all `DrawText` and `DrawTextScaled` commands in `page`.
pub(super) fn find_text_matches(page: &WebPage, query: &str) -> Vec<(i32, i32, u32, u32)> {
    let needle = query.trim().to_lowercase();
    if needle.is_empty() {
        return Vec::new();
    }
    let needle_chars = needle.chars().count().max(1) as u32;
    let mut matches = Vec::new();
    for cmd in &page.layout().display_list {
        let (tx, ty, scale, text) = match cmd {
            DrawCmd::DrawText { x, y, text, .. } | DrawCmd::DrawTextMono { x, y, text, .. } => {
                (*x, *y, 1u32, text.as_str())
            }
            DrawCmd::DrawTextScaled {
                x, y, scale, text, ..
            } => (*x, *y, u32::from((*scale).clamp(1, 3)), text.as_str()),
            _ => continue,
        };
        let hay = text.to_lowercase();
        let mut search_from = 0usize;
        while let Some(pos) = hay[search_from..].find(&needle) {
            let byte_idx = search_from + pos;
            let char_col = hay[..byte_idx].chars().count() as u32;
            let mx = tx.saturating_add((char_col.saturating_mul(8).saturating_mul(scale)) as i32);
            let mw = needle_chars.saturating_mul(8).saturating_mul(scale);
            let mh = 16u32.saturating_mul(scale);
            matches.push((mx, ty, mw, mh));
            if matches.len() >= 128 {
                return matches;
            }
            search_from = byte_idx + needle.len().max(1);
        }
    }
    matches
}

/// Converts active tab page, multi-tab strip, bookmarks count, and toolbar into `ui.set_scene`.
#[allow(clippy::too_many_arguments)]
pub fn encode_browser_scene(
    page: &WebPage,
    tab_titles: &[String],
    active_tab: usize,
    bookmark_count: usize,
    url_input: &str,
    url_focused: bool,
    client_w: u32,
    client_h: u32,
    scroll_y: i32,
) -> (Vec<Value>, Vec<Value>) {
    let pal = ThemePalette::dark();
    encode_browser_scene_v6(
        page,
        tab_titles,
        active_tab,
        bookmark_count,
        url_input,
        url_focused,
        false,
        false,
        "",
        0,
        client_w,
        client_h,
        scroll_y,
        &pal,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn encode_browser_scene_v6(
    page: &WebPage,
    tab_titles: &[String],
    active_tab: usize,
    bookmark_count: usize,
    url_input: &str,
    url_focused: bool,
    find_open: bool,
    find_focused: bool,
    find_query: &str,
    find_index: usize,
    client_w: u32,
    client_h: u32,
    scroll_y: i32,
    pal: &ThemePalette,
) -> (Vec<Value>, Vec<Value>) {
    let top_chrome = CHROME_HEIGHT + if find_open { FIND_BAR_HEIGHT } else { 0 };
    let sem_nodes = page.semantic_nodes();
    let mut child_ids = Vec::with_capacity(sem_nodes.len() + tab_titles.len() + 14);
    for idx in 0..tab_titles.len() {
        child_ids.push(Value::U64(NODE_TAB_BASE + idx as u64));
    }
    child_ids.push(Value::U64(NODE_NEW_TAB));
    child_ids.push(Value::U64(NODE_CLOSE_TAB));
    child_ids.push(Value::U64(NODE_BOOKMARK));
    child_ids.push(Value::U64(NODE_DOWNLOAD));
    child_ids.push(Value::U64(NODE_LIBRARY));
    child_ids.push(Value::U64(NODE_FIND_TOGGLE));
    child_ids.push(Value::U64(NODE_BACK));
    child_ids.push(Value::U64(NODE_FORWARD));
    child_ids.push(Value::U64(NODE_RELOAD));
    child_ids.push(Value::U64(NODE_URL));
    child_ids.push(Value::U64(NODE_GO));
    if find_open {
        child_ids.push(Value::U64(NODE_FIND_INPUT));
        child_ids.push(Value::U64(NODE_FIND_NEXT));
        child_ids.push(Value::U64(NODE_FIND_CLOSE));
    }
    for n in sem_nodes {
        child_ids.push(Value::U64(n.node_id as u64));
    }

    let tb_y = u64::from(TAB_BAR_HEIGHT);
    let url_w = client_w.saturating_sub(148).max(60);
    let go_x = client_w.saturating_sub(44) as i32;
    let go_x_u64 = coord_to_u64(go_x);

    let title = page_window_title(page);
    let mut nodes = Vec::with_capacity(sem_nodes.len() + tab_titles.len() + 15);
    nodes.push(Value::Map(vec![
        (String::from("id"), Value::U64(0)),
        (String::from("role"), Value::Str(String::from("document"))),
        (String::from("name"), Value::Str(title)),
        (String::from("text"), Value::Str(String::new())),
        (String::from("value"), Value::Str(String::new())),
        (
            String::from("href"),
            Value::Str(String::from(page.base_url())),
        ),
        (String::from("focused"), Value::Bool(false)),
        (String::from("x"), Value::U64(0)),
        (String::from("y"), Value::U64(0)),
        (String::from("w"), Value::U64(u64::from(client_w))),
        (String::from("h"), Value::U64(u64::from(client_h))),
        (String::from("actions"), Value::List(Vec::new())),
        (String::from("children"), Value::List(child_ids)),
    ]));

    // Tab strip semantic nodes (`y = 3..25`).
    let has_other_focus = url_focused || find_focused || page.focused_node().is_some();
    let ctrl_reserve = 194u32;
    let avail_tab_w = client_w.saturating_sub(ctrl_reserve).max(48);
    let pill_w = (avail_tab_w / (tab_titles.len().max(1) as u32)).clamp(48, 152);
    let mut tab_x = 6u64;
    for (idx, ttitle) in tab_titles.iter().enumerate() {
        let label =
            sanitize_and_truncate(ttitle, ((pill_w.saturating_sub(14)) / 7).max(3) as usize);
        let name = format!("tab_{}", idx + 1);
        nodes.push(toolbar_node(
            NODE_TAB_BASE + idx as u64,
            "button",
            &name,
            &label,
            "",
            idx == active_tab && !has_other_focus,
            (tab_x, 3, u64::from(pill_w), 22),
            &["focus", "click"],
        ));
        tab_x += u64::from(pill_w) + 4;
    }
    let new_tab_x = tab_x.min(u64::from(client_w.saturating_sub(186)));
    let close_tab_x = new_tab_x + 26;
    let bookmark_x = close_tab_x + 26;
    let download_x = bookmark_x + 36;
    let library_x = download_x + 32;
    let find_btn_x = library_x + 36;
    let bm_label = if bookmark_count > 0 {
        format!("*{bookmark_count}")
    } else {
        String::from("*")
    };
    nodes.push(toolbar_node(
        NODE_NEW_TAB,
        "button",
        "new_tab",
        "+",
        "",
        false,
        (new_tab_x, 3, 22, 22),
        &["focus", "click"],
    ));
    nodes.push(toolbar_node(
        NODE_CLOSE_TAB,
        "button",
        "close_tab",
        "x",
        "",
        false,
        (close_tab_x, 3, 22, 22),
        &["focus", "click"],
    ));
    nodes.push(toolbar_node(
        NODE_BOOKMARK,
        "button",
        "bookmark",
        &bm_label,
        "",
        false,
        (bookmark_x, 3, 32, 22),
        &["focus", "click"],
    ));
    nodes.push(toolbar_node(
        NODE_DOWNLOAD,
        "button",
        "download",
        "DL",
        "",
        false,
        (download_x, 3, 28, 22),
        &["focus", "click"],
    ));
    nodes.push(toolbar_node(
        NODE_LIBRARY,
        "button",
        "library",
        "Lib",
        "",
        false,
        (library_x, 3, 32, 22),
        &["focus", "click"],
    ));
    nodes.push(toolbar_node(
        NODE_FIND_TOGGLE,
        "button",
        "find",
        "F",
        "",
        false,
        (find_btn_x, 3, 24, 22),
        &["focus", "click"],
    ));

    // Navigation toolbar semantic nodes (`y = tb_y + 5`, `h = 26`).
    let nav_y = tb_y + 5;
    let nav_h = 26u64;
    nodes.push(toolbar_node(
        NODE_BACK,
        "button",
        "back",
        "<",
        "",
        false,
        (4, nav_y, 28, nav_h),
        &["focus", "click"],
    ));
    nodes.push(toolbar_node(
        NODE_FORWARD,
        "button",
        "forward",
        ">",
        "",
        false,
        (36, nav_y, 28, nav_h),
        &["focus", "click"],
    ));
    nodes.push(toolbar_node(
        NODE_RELOAD,
        "button",
        "reload",
        "R",
        "",
        false,
        (68, nav_y, 28, nav_h),
        &["focus", "click"],
    ));
    nodes.push(toolbar_node(
        NODE_URL,
        "text_input",
        "url",
        "",
        url_input,
        url_focused,
        (100, nav_y, u64::from(url_w), nav_h),
        &["focus", "click", "set_value", "submit"],
    ));
    nodes.push(toolbar_node(
        NODE_GO,
        "button",
        "go",
        "Go",
        "",
        false,
        (go_x_u64, nav_y, 40, nav_h),
        &["focus", "click"],
    ));

    let matches = if find_open {
        find_text_matches(page, find_query)
    } else {
        Vec::new()
    };
    let active_match = if matches.is_empty() {
        0
    } else {
        find_index % matches.len()
    };

    let count_lbl = if matches.is_empty() {
        String::from("0/0")
    } else {
        format!("{}/{}", active_match + 1, matches.len())
    };

    if find_open {
        let fb_y = u64::from(CHROME_HEIGHT);
        let find_w = client_w.saturating_sub(196).max(80);
        let next_x = 52u64 + u64::from(find_w) + 60;
        let close_x = next_x + 48;
        nodes.push(toolbar_node(
            NODE_FIND_INPUT,
            "text_input",
            "find_query",
            &count_lbl,
            find_query,
            find_focused,
            (52, fb_y + 3, u64::from(find_w), 22),
            &["focus", "click", "set_value", "submit"],
        ));
        nodes.push(toolbar_node(
            NODE_FIND_NEXT,
            "button",
            "find_next",
            "Next",
            "",
            false,
            (next_x, fb_y + 3, 44, 22),
            &["focus", "click"],
        ));
        nodes.push(toolbar_node(
            NODE_FIND_CLOSE,
            "button",
            "find_close",
            "X",
            "",
            false,
            (close_x, fb_y + 3, 24, 22),
            &["focus", "click"],
        ));
    }

    let y_offset = (top_chrome as i32).saturating_sub(scroll_y);
    for node in sem_nodes {
        if let Some(encoded) =
            encode_semantic_node(node, y_offset, top_chrome, !url_focused && !find_focused)
        {
            nodes.push(encoded);
        }
    }

    let page_h = client_h.saturating_sub(top_chrome).max(32);
    let mut cmds = Vec::with_capacity(
        page.layout().display_list.len() + matches.len() + tab_titles.len() * 3 + 40,
    );
    cmds.push(cmd_rect(
        "fill_rect",
        0,
        u64::from(top_chrome),
        u64::from(client_w),
        u64::from(page_h),
        pal.bg_window,
    ));
    let visible_img_count = page
        .layout()
        .display_list
        .iter()
        .filter(|cmd| {
            matches!(
                cmd,
                DrawCmd::DrawImage { y, h, .. }
                    if y.saturating_add(y_offset).saturating_add(*h as i32) > top_chrome as i32
            )
        })
        .count();
    let per_image_budget = if visible_img_count <= 1 {
        MAX_INLINE_IMAGE_BYTES
    } else {
        (18_432 / visible_img_count).max(2_048)
    };
    // Paint page background/box commands first, inject Find highlights right before text commands!
    let mut emitted_highlights = false;
    for cmd in &page.layout().display_list {
        if !emitted_highlights
            && !matches.is_empty()
            && matches!(
                cmd,
                DrawCmd::DrawText { .. }
                    | DrawCmd::DrawTextScaled { .. }
                    | DrawCmd::DrawTextMono { .. }
            )
        {
            emitted_highlights = true;
            for (idx, &(mx, my, mw, mh)) in matches.iter().enumerate() {
                let y0 = my.saturating_add(y_offset);
                let y1 = y0.saturating_add(mh as i32);
                if y1 <= top_chrome as i32 {
                    continue;
                }
                let cy0 = y0.max(top_chrome as i32);
                let ch = y1.saturating_sub(cy0).max(0) as u64;
                let hl_color = if idx == active_match {
                    0xFFFB_923C
                } else {
                    0xFFFE_F08A
                };
                cmds.push(cmd_rect(
                    "fill_rect",
                    coord_to_u64(mx),
                    coord_to_u64(cy0),
                    u64::from(mw),
                    ch,
                    hl_color,
                ));
            }
        }
        if let Some(encoded) = encode_draw_cmd(page, cmd, y_offset, top_chrome, per_image_budget) {
            cmds.push(encoded);
        }
    }

    // Subtle rounded viewport frame around the rendered web canvas.
    if client_w > 12 && page_h > 12 {
        cmds.push(cmd_rounded_border(
            1,
            u64::from(top_chrome) + 1,
            u64::from(client_w.saturating_sub(2)),
            u64::from(page_h.saturating_sub(2)),
            8,
            1,
            pal.border_subtle,
        ));
    }

    // Crisp right-edge visual scrollbar track & thumb whenever page exceeds viewport height.
    let content_h = page.layout().content_height;
    if content_h > page_h && client_w > 16 {
        let track_x = u64::from(client_w.saturating_sub(8));
        let track_y = u64::from(top_chrome);
        let track_h = u64::from(page_h);
        cmds.push(cmd_rect(
            "fill_rect",
            track_x,
            track_y,
            8,
            track_h,
            pal.bg_elevated,
        ));
        let max_scroll = content_h.saturating_sub(page_h).max(1);
        let thumb_h = ((track_h * u64::from(page_h)) / u64::from(content_h))
            .max(20)
            .min(track_h);
        let scroll_clamped = (scroll_y.max(0) as u32).min(max_scroll);
        let thumb_y = track_y
            + ((track_h.saturating_sub(thumb_h)) * u64::from(scroll_clamped))
                / u64::from(max_scroll);
        cmds.push(cmd_rect(
            "fill_rect",
            track_x + 1,
            thumb_y,
            6,
            thumb_h,
            0xFF64_748B,
        ));
    }

    // Paint the Aurora Forge v5 adaptive multi-tab strip (`y = 0..TAB_BAR_HEIGHT`).
    cmds.push(cmd_rect(
        "fill_rect",
        0,
        0,
        u64::from(client_w),
        tb_y,
        pal.bg_sidebar,
    ));
    let mut draw_tx = 6u64;
    for (idx, ttitle) in tab_titles.iter().enumerate() {
        let is_active = idx == active_tab;
        let bg = if is_active {
            pal.bg_surface
        } else {
            pal.bg_elevated
        };
        let border = if is_active {
            pal.accent
        } else {
            pal.border_subtle
        };
        let fg = if is_active {
            pal.text_primary
        } else {
            pal.text_secondary
        };
        let label =
            sanitize_and_truncate(ttitle, ((pill_w.saturating_sub(14)) / 7).max(3) as usize);
        cmds.push(cmd_rounded_rect(draw_tx, 3, u64::from(pill_w), 22, 8, bg));
        cmds.push(cmd_rounded_border(
            draw_tx,
            3,
            u64::from(pill_w),
            22,
            8,
            1,
            border,
        ));
        if !label.is_empty() {
            cmds.push(cmd_text_px(
                draw_tx + 8,
                center_text_y(3, 22, 12),
                12,
                if is_active {
                    WEIGHT_BOLD
                } else {
                    WEIGHT_MEDIUM
                },
                FAMILY_SANS,
                fg,
                &label,
            ));
        }
        draw_tx += u64::from(pill_w) + 4;
    }

    // Tab strip right-side vector & pill controls: [+], [x], [*], [DL], [Lib], [Search].
    push_chrome_icon_btn(&mut cmds, new_tab_x, 3, 22, 22, icon::PLUS, false, pal);
    push_chrome_icon_btn(&mut cmds, close_tab_x, 3, 22, 22, icon::CLOSE, false, pal);
    let (bm_bg, bm_bd, bm_fg) = if bookmark_count > 0 {
        (pal.warning_soft, pal.warning, pal.warning)
    } else {
        (pal.bg_elevated, pal.border_subtle, pal.text_secondary)
    };
    push_chrome_pill_btn(
        &mut cmds, bookmark_x, 3, 32, 22, bm_bg, bm_bd, bm_fg, &bm_label,
    );
    push_chrome_pill_btn(
        &mut cmds,
        download_x,
        3,
        28,
        22,
        pal.success_soft,
        pal.success,
        pal.success,
        "DL",
    );
    push_chrome_pill_btn(
        &mut cmds,
        library_x,
        3,
        32,
        22,
        pal.info_soft,
        pal.info,
        pal.info,
        "Lib",
    );
    push_chrome_icon_btn(
        &mut cmds,
        find_btn_x,
        3,
        24,
        22,
        icon::SEARCH,
        find_open,
        pal,
    );

    // Paint the Aurora Forge v5 adaptive navigation toolbar (`y = TAB_BAR_HEIGHT..CHROME_HEIGHT`).
    cmds.push(cmd_rect(
        "fill_rect",
        0,
        tb_y,
        u64::from(client_w),
        u64::from(TOOLBAR_HEIGHT),
        pal.bg_surface,
    ));
    cmds.push(cmd_rect(
        "fill_rect",
        0,
        u64::from(CHROME_HEIGHT.saturating_sub(1)),
        u64::from(client_w),
        1,
        pal.border_subtle,
    ));
    // Crisp vector navigation buttons: Back, Forward, Reload.
    push_chrome_icon_btn(&mut cmds, 4, nav_y, 28, nav_h, icon::BACK, false, pal);
    push_chrome_icon_btn(&mut cmds, 36, nav_y, 28, nav_h, icon::FORWARD, false, pal);
    push_chrome_icon_btn(&mut cmds, 68, nav_y, 28, nav_h, icon::REFRESH, false, pal);

    // Rounded URL omnibox with security lock/shield icon and accent focus ring.
    cmds.push(cmd_rounded_rect(
        100,
        nav_y,
        u64::from(url_w),
        nav_h,
        10,
        pal.bg_input,
    ));
    cmds.push(cmd_rounded_border(
        100,
        nav_y,
        u64::from(url_w),
        nav_h,
        10,
        if url_focused { 2 } else { 1 },
        if url_focused {
            pal.accent
        } else {
            pal.border_subtle
        },
    ));
    let is_https = url_input.trim().starts_with("https://");
    let (sec_icon, sec_color) = if is_https {
        (icon::LOCK, pal.success)
    } else {
        (icon::SHIELD, pal.accent)
    };
    cmds.push(cmd_icon(108, nav_y + 6, 14, sec_icon, sec_color));
    let max_url_chars = (url_w.saturating_sub(32) / 7).max(4) as usize;
    let url_draw = sanitize_and_truncate(url_input, max_url_chars);
    if !url_draw.is_empty() {
        cmds.push(cmd_text_px(
            126,
            center_text_y(nav_y, nav_h, 12),
            12,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_primary,
            &url_draw,
        ));
    }

    // Copper/accent primary [Go] pill button.
    push_chrome_pill_btn(
        &mut cmds,
        go_x_u64,
        nav_y,
        40,
        nav_h,
        pal.accent,
        pal.accent,
        pal.text_on_accent,
        "Go",
    );

    // Optional 28px interactive Find Bar (`y = CHROME_HEIGHT..CHROME_HEIGHT + FIND_BAR_HEIGHT`).
    if find_open {
        let fb_y = u64::from(CHROME_HEIGHT);
        let find_w = client_w.saturating_sub(196).max(80);
        let count_x = 52u64 + u64::from(find_w) + 8;
        let next_x = 52u64 + u64::from(find_w) + 60;
        let close_x = next_x + 48;
        cmds.push(cmd_rect(
            "fill_rect",
            0,
            fb_y,
            u64::from(client_w),
            u64::from(FIND_BAR_HEIGHT),
            pal.bg_elevated,
        ));
        cmds.push(cmd_rect(
            "fill_rect",
            0,
            fb_y + u64::from(FIND_BAR_HEIGHT - 1),
            u64::from(client_w),
            1,
            pal.border_subtle,
        ));
        cmds.push(cmd_text_px(
            8,
            center_text_y(fb_y, u64::from(FIND_BAR_HEIGHT), 12),
            12,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_secondary,
            "Find:",
        ));
        cmds.push(cmd_rounded_rect(
            52,
            fb_y + 3,
            u64::from(find_w),
            22,
            6,
            pal.bg_input,
        ));
        cmds.push(cmd_rounded_border(
            52,
            fb_y + 3,
            u64::from(find_w),
            22,
            6,
            if find_focused { 2 } else { 1 },
            if find_focused {
                pal.accent
            } else {
                pal.border_subtle
            },
        ));
        let max_q = (find_w.saturating_sub(12) / 7).max(4) as usize;
        let q_draw = sanitize_and_truncate(find_query, max_q);
        if !q_draw.is_empty() {
            cmds.push(cmd_text_px(
                58,
                center_text_y(fb_y + 3, 22, 12),
                12,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_primary,
                &q_draw,
            ));
        }
        cmds.push(cmd_text(count_x, fb_y + 6, pal.text_secondary, &count_lbl));
        push_chrome_pill_btn(
            &mut cmds,
            next_x,
            fb_y + 3,
            44,
            22,
            pal.bg_surface,
            pal.border_subtle,
            pal.text_primary,
            "Next",
        );
        push_chrome_pill_btn(
            &mut cmds,
            close_x,
            fb_y + 3,
            24,
            22,
            pal.danger_soft,
            pal.danger,
            pal.danger,
            "X",
        );
    }

    (nodes, cmds)
}

#[allow(clippy::too_many_arguments)]
fn toolbar_node(
    id: u64,
    role: &str,
    name: &str,
    text: &str,
    value: &str,
    focused: bool,
    bounds: (u64, u64, u64, u64),
    actions: &[&str],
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
        (
            String::from("actions"),
            Value::List(
                actions
                    .iter()
                    .map(|&a| Value::Str(String::from(a)))
                    .collect(),
            ),
        ),
        (String::from("children"), Value::List(Vec::new())),
    ])
}

fn cmd_rect(kind: &str, x: u64, y: u64, w: u64, h: u64, color: u32) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from(kind))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("w"), Value::U64(w)),
        (String::from("h"), Value::U64(h)),
        (String::from("color"), Value::U64(u64::from(color))),
    ])
}

fn cmd_text(x: u64, y: u64, color: u32, text: &str) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("text"))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("color"), Value::U64(u64::from(color))),
        (String::from("text"), Value::Str(String::from(text))),
    ])
}

fn cmd_rounded_rect(x: u64, y: u64, w: u64, h: u64, radius: u16, color: u32) -> Value {
    Value::Map(vec![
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
    ])
}

#[allow(clippy::too_many_arguments)]
fn cmd_rounded_border(
    x: u64,
    y: u64,
    w: u64,
    h: u64,
    radius: u16,
    thickness: u8,
    color: u32,
) -> Value {
    Value::Map(vec![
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
    ])
}

fn cmd_icon(x: u64, y: u64, size: u16, icon_id: u16, color: u32) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("icon"))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("size"), Value::U64(u64::from(size))),
        (String::from("icon_id"), Value::U64(u64::from(icon_id))),
        (String::from("color"), Value::U64(u64::from(color))),
    ])
}

#[allow(clippy::too_many_arguments)]
fn cmd_text_px(
    x: u64,
    y: u64,
    px_size: u16,
    weight: u64,
    family: u64,
    color: u32,
    text: &str,
) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("text_px"))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("px_size"), Value::U64(u64::from(px_size))),
        (String::from("weight"), Value::U64(weight.min(2))),
        (String::from("family"), Value::U64(family.min(1))),
        (String::from("color"), Value::U64(u64::from(color))),
        (String::from("text"), Value::Str(String::from(text))),
    ])
}

#[allow(clippy::too_many_arguments)]
fn push_chrome_icon_btn(
    cmds: &mut Vec<Value>,
    x: u64,
    y: u64,
    w: u64,
    h: u64,
    icon_id: u16,
    active: bool,
    pal: &ThemePalette,
) {
    let (bg, border, fg) = if active {
        (pal.accent_soft, pal.accent, pal.accent)
    } else {
        (pal.bg_elevated, pal.border_subtle, pal.text_primary)
    };
    cmds.push(cmd_rounded_rect(x, y, w, h, 7, bg));
    cmds.push(cmd_rounded_border(x, y, w, h, 7, 1, border));
    let sz = (h.min(w).saturating_sub(8)).clamp(12, 16) as u16;
    let ix = x + w.saturating_sub(u64::from(sz)) / 2;
    let iy = y + h.saturating_sub(u64::from(sz)) / 2;
    cmds.push(cmd_icon(ix, iy, sz, icon_id, fg));
}

#[allow(clippy::too_many_arguments)]
fn push_chrome_pill_btn(
    cmds: &mut Vec<Value>,
    x: u64,
    y: u64,
    w: u64,
    h: u64,
    bg: u32,
    border: u32,
    fg: u32,
    label: &str,
) {
    cmds.push(cmd_rounded_rect(x, y, w, h, 7, bg));
    cmds.push(cmd_rounded_border(x, y, w, h, 7, 1, border));
    let approx_w = (label.chars().count() as u64).saturating_mul(7);
    let tx = (x + w.saturating_sub(approx_w) / 2).max(x + 4);
    cmds.push(cmd_text_px(
        tx,
        center_text_y(y, h, 11),
        11,
        WEIGHT_BOLD,
        FAMILY_SANS,
        fg,
        label,
    ));
}

fn sanitize_and_truncate(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for ch in text.chars().take(max_chars) {
        if !ch.is_control() {
            out.push(ch);
        }
    }
    out
}

fn encode_semantic_node(
    node: &WebSemanticNode,
    y_offset: i32,
    top_chrome: u32,
    allow_focus: bool,
) -> Option<Value> {
    let raw_y = node.y.saturating_add(y_offset);
    let raw_bot = raw_y.saturating_add(node.h as i32);
    let chrome_i32 = top_chrome as i32;
    if raw_bot <= chrome_i32 {
        return None;
    }
    let clipped_y = raw_y.max(chrome_i32);
    let clipped_h = raw_bot.saturating_sub(clipped_y).max(0) as u64;
    let actions = node.actions.iter().map(|a| Value::Str(a.clone())).collect();
    Some(Value::Map(vec![
        (String::from("id"), Value::U64(node.node_id as u64)),
        (
            String::from("role"),
            Value::Str(String::from(normalize_role(&node.role))),
        ),
        (String::from("name"), Value::Str(node.name.clone())),
        (String::from("text"), Value::Str(node.text.clone())),
        (String::from("value"), Value::Str(node.value.clone())),
        (String::from("href"), Value::Str(node.href.clone())),
        (
            String::from("focused"),
            Value::Bool(allow_focus && node.focused),
        ),
        (String::from("x"), Value::U64(coord_to_u64(node.x))),
        (String::from("y"), Value::U64(coord_to_u64(clipped_y))),
        (String::from("w"), Value::U64(u64::from(node.w))),
        (String::from("h"), Value::U64(clipped_h)),
        (String::from("actions"), Value::List(actions)),
        (String::from("children"), Value::List(Vec::new())),
    ]))
}

fn encode_draw_cmd(
    page: &WebPage,
    cmd: &DrawCmd,
    y_offset: i32,
    top_chrome: u32,
    image_budget: usize,
) -> Option<Value> {
    let chrome_i32 = top_chrome as i32;
    match cmd {
        DrawCmd::FillRect { x, y, w, h, color } => {
            let y0 = y.saturating_add(y_offset);
            let y1 = y0.saturating_add(*h as i32);
            if y1 <= chrome_i32 {
                return None;
            }
            let cy0 = y0.max(chrome_i32);
            let ch = y1.saturating_sub(cy0).max(0) as u64;
            Some(Value::Map(vec![
                (String::from("kind"), Value::Str(String::from("fill_rect"))),
                (String::from("x"), Value::U64(coord_to_u64(*x))),
                (String::from("y"), Value::U64(coord_to_u64(cy0))),
                (String::from("w"), Value::U64(u64::from(*w))),
                (String::from("h"), Value::U64(ch)),
                (
                    String::from("color"),
                    Value::U64(u64::from(color.to_argb_u32())),
                ),
            ]))
        }
        DrawCmd::DrawBorder { x, y, w, h, color } => {
            let y0 = y.saturating_add(y_offset);
            let y1 = y0.saturating_add(*h as i32);
            if y1 <= chrome_i32 {
                return None;
            }
            let cy0 = y0.max(chrome_i32);
            let ch = y1.saturating_sub(cy0).max(0) as u64;
            Some(Value::Map(vec![
                (String::from("kind"), Value::Str(String::from("border"))),
                (String::from("x"), Value::U64(coord_to_u64(*x))),
                (String::from("y"), Value::U64(coord_to_u64(cy0))),
                (String::from("w"), Value::U64(u64::from(*w))),
                (String::from("h"), Value::U64(ch)),
                (
                    String::from("color"),
                    Value::U64(u64::from(color.to_argb_u32())),
                ),
            ]))
        }
        DrawCmd::DrawText { x, y, color, text } => {
            let y0 = y.saturating_add(y_offset);
            if y0.saturating_add(16) <= chrome_i32 {
                return None;
            }
            Some(Value::Map(vec![
                (String::from("kind"), Value::Str(String::from("text"))),
                (String::from("x"), Value::U64(coord_to_u64(*x))),
                (String::from("y"), Value::U64(coord_to_u64(y0))),
                (
                    String::from("color"),
                    Value::U64(u64::from(color.to_argb_u32())),
                ),
                (String::from("text"), Value::Str(text.clone())),
            ]))
        }
        DrawCmd::DrawTextMono { x, y, color, text } => {
            let y0 = y.saturating_add(y_offset);
            if y0.saturating_add(16) <= chrome_i32 {
                return None;
            }
            Some(Value::Map(vec![
                (String::from("kind"), Value::Str(String::from("text_mono"))),
                (String::from("x"), Value::U64(coord_to_u64(*x))),
                (String::from("y"), Value::U64(coord_to_u64(y0))),
                (
                    String::from("color"),
                    Value::U64(u64::from(color.to_argb_u32())),
                ),
                (String::from("text"), Value::Str(text.clone())),
            ]))
        }
        DrawCmd::DrawTextScaled {
            x,
            y,
            color,
            scale,
            text,
        } => {
            let eff_scale = (*scale).clamp(1, 3);
            let y0 = y.saturating_add(y_offset);
            if y0.saturating_add(16 * i32::from(eff_scale)) <= chrome_i32 {
                return None;
            }
            Some(Value::Map(vec![
                (
                    String::from("kind"),
                    Value::Str(String::from("text_scaled")),
                ),
                (String::from("x"), Value::U64(coord_to_u64(*x))),
                (String::from("y"), Value::U64(coord_to_u64(y0))),
                (
                    String::from("color"),
                    Value::U64(u64::from(color.to_argb_u32())),
                ),
                (String::from("scale"), Value::U64(u64::from(eff_scale))),
                (String::from("text"), Value::Str(text.clone())),
            ]))
        }
        DrawCmd::DrawImage { x, y, src, .. } => {
            let img = page.image(src)?;
            // Enforce strict compositor `MAX_IMAGE_BYTES = 65_536` and `RBusClient` inline budget
            // so `<canvas>` and raster images NEVER hit `UI_STATUS_BOUNDS`.
            let safe_budget = image_budget.min(65_536);
            let (out_w, out_h, argb) = fit_image_to_budget(img, safe_budget)?;
            let y0 = y.saturating_add(y_offset);
            let y1 = y0.saturating_add(out_h as i32);
            if y1 <= chrome_i32 {
                return None;
            }
            let (cy0, ch, cropped_argb) = if y0 < chrome_i32 {
                let skip_rows = (chrome_i32 - y0) as usize;
                let rem_rows = (out_h as usize).saturating_sub(skip_rows);
                if rem_rows == 0 {
                    return None;
                }
                let byte_off = skip_rows.saturating_mul(out_w as usize).saturating_mul(4);
                (chrome_i32, rem_rows as u64, argb[byte_off..].to_vec())
            } else {
                (y0, u64::from(out_h), argb)
            };
            Some(Value::Map(vec![
                (String::from("kind"), Value::Str(String::from("image"))),
                (String::from("x"), Value::U64(coord_to_u64(*x))),
                (String::from("y"), Value::U64(coord_to_u64(cy0))),
                (String::from("w"), Value::U64(u64::from(out_w))),
                (String::from("h"), Value::U64(ch)),
                (String::from("argb"), Value::Bytes(cropped_argb)),
            ]))
        }
    }
}

/// Scales large decoded images proportionally to fit strictly inside `MAX_INLINE_IMAGE_BYTES`
/// so real-world Progressive JPEG, PNG, WebP, and SVG assets render smoothly instead of being dropped.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn fit_image_to_inline_budget(
    img: &rustic_web::DecodedImage,
) -> Option<(u32, u32, Vec<u8>)> {
    fit_image_to_budget(img, MAX_INLINE_IMAGE_BYTES)
}

pub(super) fn fit_image_to_budget(
    img: &rustic_web::DecodedImage,
    budget_bytes: usize,
) -> Option<(u32, u32, Vec<u8>)> {
    if img.width == 0 || img.height == 0 || img.pixels_argb.is_empty() {
        return None;
    }
    let max_pixels = (budget_bytes / 4).max(1);
    let total = (img.width as usize).checked_mul(img.height as usize)?;
    if total <= max_pixels {
        let mut argb = Vec::with_capacity(total * 4);
        for &px in &img.pixels_argb {
            argb.extend_from_slice(&px.to_le_bytes());
        }
        return Some((img.width, img.height, argb));
    }

    // Integer shrink preserving aspect ratio until `dst_w * dst_h <= max_pixels`.
    let mut dst_w = img.width;
    let mut dst_h = img.height;
    while (dst_w as usize).saturating_mul(dst_h as usize) > max_pixels && (dst_w > 1 || dst_h > 1) {
        dst_w = ((u64::from(dst_w) * 9) / 10).max(1) as u32;
        dst_h = ((u64::from(dst_h) * 9) / 10).max(1) as u32;
    }
    let mut argb = Vec::with_capacity((dst_w as usize) * (dst_h as usize) * 4);
    let sw = img.width as usize;
    let sh = img.height as usize;
    for dy in 0..dst_h as usize {
        let sy = (dy * sh / dst_h as usize).min(sh - 1);
        for dx in 0..dst_w as usize {
            let sx = (dx * sw / dst_w as usize).min(sw - 1);
            let px = img.pixels_argb[sy * sw + sx];
            argb.extend_from_slice(&px.to_le_bytes());
        }
    }
    Some((dst_w, dst_h, argb))
}

const fn coord_to_u64(v: i32) -> u64 {
    if v < 0 { 0 } else { v as u64 }
}

pub(super) fn page_window_title(page: &WebPage) -> String {
    let title = page.title();
    if title.is_empty() {
        String::from("RusticBrowser")
    } else {
        title
    }
}
