// SPDX-License-Identifier: Apache-2.0
//! Browser viewport display-list encoder, zoom scaling, `ScrollState` floating overlay scrollbar,
//! inline image budgeting, and semantic accessibility tree projection.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::Value;
use rustic_sdk::ui_kit::{
    FAMILY_MONO, FAMILY_SANS, SceneBuilder, ScrollState, ShellThemeSnapshot, TextFieldState,
    ThemePalette, UiRect, WEIGHT_BOLD, WEIGHT_REGULAR,
};
use rustic_ui::{Color, Surface, draw_text};
use rustic_web::{DrawCmd, WebPage, WebSemanticNode};

use super::v6_actions::{BrowserToast, DEFAULT_ZOOM_PCT};
use super::v6_chrome::{
    BrowserChromeView, ChromeLayout, TOAST_BAR_HEIGHT, draw_chrome_v6, push_chrome_child_ids,
    push_chrome_nodes,
};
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
    let title = page_document_title(page);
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
    let title = page_document_title(page);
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
    encode_browser_scene_with_theme(
        page,
        tab_titles,
        active_tab,
        bookmark_count,
        url_input,
        url_focused,
        client_w,
        client_h,
        scroll_y,
        &ShellThemeSnapshot::default(),
    )
}

/// Converts active tab page, multi-tab strip, bookmarks count, and toolbar into `ui.set_scene`
/// using an explicit [`ShellThemeSnapshot`] (`ThemePack` + `AccentKind`).
#[allow(clippy::too_many_arguments)]
pub fn encode_browser_scene_with_theme(
    page: &WebPage,
    tab_titles: &[String],
    active_tab: usize,
    bookmark_count: usize,
    url_input: &str,
    url_focused: bool,
    client_w: u32,
    client_h: u32,
    scroll_y: i32,
    theme: &ShellThemeSnapshot,
) -> (Vec<Value>, Vec<Value>) {
    let pal = theme.palette();
    let mut url_field = TextFieldState::with_text(url_input, "Search or enter HTTPS address...");
    url_field.focused = url_focused;
    let find_field = TextFieldState::new("Find in page...");
    encode_browser_scene_v6(
        page,
        tab_titles,
        active_tab,
        bookmark_count,
        bookmark_count > 0,
        false,
        false,
        &url_field,
        false,
        &find_field,
        0,
        DEFAULT_ZOOM_PCT,
        0,
        None,
        client_w,
        client_h,
        scroll_y,
        &pal,
    )
}

/// Scales an unsigned layout dimension by `zoom_pct` (75..=150).
pub(super) fn scale_u32(v: u32, zoom_pct: u16) -> u32 {
    if zoom_pct == DEFAULT_ZOOM_PCT {
        return v;
    }
    ((u64::from(v) * u64::from(zoom_pct)) / 100) as u32
}

/// Scales a signed layout coordinate by `zoom_pct` (75..=150).
pub(super) fn scale_i32(v: i32, zoom_pct: u16) -> i32 {
    if zoom_pct == DEFAULT_ZOOM_PCT {
        return v;
    }
    ((i64::from(v) * i64::from(zoom_pct)) / 100) as i32
}

/// Computes case-insensitive match bounding boxes `(x, y, w, h)` in page coordinates
/// across all `DrawText`, `DrawTextMono`, and `DrawTextScaled` commands in `page`.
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

#[allow(clippy::too_many_arguments)]
pub(super) fn encode_browser_scene_v6(
    page: &WebPage,
    tab_titles: &[String],
    active_tab: usize,
    bookmark_count: usize,
    is_bookmarked: bool,
    can_go_back: bool,
    can_go_forward: bool,
    url_field: &TextFieldState,
    find_open: bool,
    find_field: &TextFieldState,
    find_index: usize,
    zoom_pct: u16,
    downloads_count: usize,
    toast: Option<&BrowserToast>,
    client_w: u32,
    client_h: u32,
    scroll_y: i32,
    pal: &ThemePalette,
) -> (Vec<Value>, Vec<Value>) {
    let top_chrome = CHROME_HEIGHT + if find_open { FIND_BAR_HEIGHT } else { 0 };
    let bottom_chrome = if toast.is_some() { TOAST_BAR_HEIGHT } else { 0 };
    let page_h = client_h.saturating_sub(top_chrome + bottom_chrome).max(32);
    let viewport = UiRect::new(
        0,
        u64::from(top_chrome),
        u64::from(client_w),
        u64::from(page_h),
    );

    let matches = if find_open {
        find_text_matches(page, &find_field.text)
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

    let base_url = page.base_url();
    let is_library_page = matches!(base_url, "about:home" | "about:bookmarks" | "about:history");
    let view = BrowserChromeView {
        tab_titles,
        active_tab,
        bookmark_count,
        is_bookmarked,
        can_go_back,
        can_go_forward,
        url_field,
        find_open,
        find_field,
        find_count_label: &count_lbl,
        zoom_pct,
        downloads_count,
        is_library_page,
        toast,
        client_w,
        client_h,
        has_page_focus: page.focused_node().is_some(),
        pal,
    };
    let layout = ChromeLayout::compute(client_w, tab_titles.len());

    let sem_nodes = page.semantic_nodes();
    let mut child_ids = Vec::with_capacity(sem_nodes.len() + tab_titles.len() * 2 + 20);
    push_chrome_child_ids(&view, &layout, &mut child_ids);
    for n in sem_nodes {
        child_ids.push(Value::U64(n.node_id as u64));
    }

    let title = page_document_title(page);
    let mut nodes = Vec::with_capacity(sem_nodes.len() + tab_titles.len() + 21);
    nodes.push(Value::Map(vec![
        (String::from("id"), Value::U64(0)),
        (String::from("role"), Value::Str(String::from("document"))),
        (String::from("name"), Value::Str(title)),
        (String::from("text"), Value::Str(String::new())),
        (String::from("value"), Value::Str(String::new())),
        (String::from("href"), Value::Str(String::from(base_url))),
        (String::from("focused"), Value::Bool(false)),
        (String::from("x"), Value::U64(0)),
        (String::from("y"), Value::U64(0)),
        (String::from("w"), Value::U64(u64::from(client_w))),
        (String::from("h"), Value::U64(u64::from(client_h))),
        (String::from("actions"), Value::List(Vec::new())),
        (String::from("children"), Value::List(child_ids)),
    ]));

    push_chrome_nodes(&view, &layout, &mut nodes);

    let y_offset = (top_chrome as i32).saturating_sub(scroll_y);
    let allow_page_focus = !url_field.focused && !find_field.focused;
    for node in sem_nodes {
        if let Some(encoded) =
            encode_semantic_node(node, y_offset, top_chrome, zoom_pct, allow_page_focus)
        {
            nodes.push(encoded);
        }
    }

    let mut sb = SceneBuilder::new();
    // 1. Theme-aware viewport canvas + strict `push_clip`/`pop_clip` content boundary.
    sb.fill_rect(
        viewport.x,
        viewport.y,
        viewport.w,
        viewport.h,
        pal.bg_window,
    );
    sb.push_clip(viewport.x, viewport.y, viewport.w, viewport.h, 0);

    let visible_img_count = page
        .layout()
        .display_list
        .iter()
        .filter(|cmd| {
            matches!(
                cmd,
                DrawCmd::DrawImage { y, h, .. }
                    if scale_i32(*y, zoom_pct)
                        .saturating_add(y_offset)
                        .saturating_add(scale_u32(*h, zoom_pct) as i32)
                        > top_chrome as i32
            )
        })
        .count();
    let per_image_budget = if visible_img_count <= 1 {
        MAX_INLINE_IMAGE_BYTES
    } else {
        (18_432 / visible_img_count).max(2_048)
    };

    // Paint page background/box commands first, inject Find highlights right before text commands.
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
                let smx = scale_i32(mx, zoom_pct);
                let smy = scale_i32(my, zoom_pct);
                let smw = scale_u32(mw, zoom_pct).max(4);
                let smh = scale_u32(mh, zoom_pct).max(8);
                let y0 = smy.saturating_add(y_offset);
                let y1 = y0.saturating_add(smh as i32);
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
                sb.fill_rect(
                    coord_to_u64(smx),
                    coord_to_u64(cy0),
                    u64::from(smw),
                    ch,
                    hl_color,
                );
            }
        }
        if let Some(encoded) =
            encode_draw_cmd(page, cmd, y_offset, top_chrome, zoom_pct, per_image_budget)
        {
            sb.cmds.push(encoded);
        }
    }
    sb.pop_clip();

    // 2. Crisp 4dp floating overlay scrollbar via `ui_kit::ScrollState::draw_scrollbar`.
    let scaled_content_h = scale_u32(page.layout().content_height, zoom_pct);
    let mut scroll_state = ScrollState::new(u64::from(client_w), u64::from(page_h));
    scroll_state.set_metrics(
        u64::from(client_w),
        u64::from(scaled_content_h),
        u64::from(client_w),
        u64::from(page_h),
    );
    scroll_state.offset_y = (scroll_y.max(0) as u64).min(scroll_state.max_offset_y());
    scroll_state.draw_scrollbar(&mut sb, viewport, pal);
    if let Some(thumb) = scroll_state.vertical_thumb_rect(viewport)
        && thumb.h > 2
    {
        // Subtle 2dp Slate-500 inner core inside the 4dp floating pill (preserves M37 thumb_y check).
        sb.fill_rect(
            thumb.x + 1,
            thumb.y + 1,
            2,
            thumb.h.saturating_sub(2),
            0xFF64_748B,
        );
    }

    // 3. Paint calm Desktop v6 chrome (tab strip, toolbar, find bar, download/status toast).
    draw_chrome_v6(&view, &layout, &mut sb);

    (nodes, sb.cmds)
}

fn encode_semantic_node(
    node: &WebSemanticNode,
    y_offset: i32,
    top_chrome: u32,
    zoom_pct: u16,
    allow_focus: bool,
) -> Option<Value> {
    let sx = scale_i32(node.x, zoom_pct);
    let sy = scale_i32(node.y, zoom_pct);
    let sw = scale_u32(node.w, zoom_pct).max(u32::from(node.w > 0));
    let sh = scale_u32(node.h, zoom_pct).max(u32::from(node.h > 0));
    let raw_y = sy.saturating_add(y_offset);
    let raw_bot = raw_y.saturating_add(sh as i32);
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
        (String::from("x"), Value::U64(coord_to_u64(sx))),
        (String::from("y"), Value::U64(coord_to_u64(clipped_y))),
        (String::from("w"), Value::U64(u64::from(sw))),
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
    zoom_pct: u16,
    image_budget: usize,
) -> Option<Value> {
    let chrome_i32 = top_chrome as i32;
    match cmd {
        DrawCmd::FillRect { x, y, w, h, color } => {
            let sx = scale_i32(*x, zoom_pct);
            let sy = scale_i32(*y, zoom_pct);
            let sw = scale_u32(*w, zoom_pct).max(u32::from(*w > 0));
            let sh = scale_u32(*h, zoom_pct).max(u32::from(*h > 0));
            let y0 = sy.saturating_add(y_offset);
            let y1 = y0.saturating_add(sh as i32);
            if y1 <= chrome_i32 {
                return None;
            }
            let cy0 = y0.max(chrome_i32);
            let ch = y1.saturating_sub(cy0).max(0) as u64;
            Some(Value::Map(vec![
                (String::from("kind"), Value::Str(String::from("fill_rect"))),
                (String::from("x"), Value::U64(coord_to_u64(sx))),
                (String::from("y"), Value::U64(coord_to_u64(cy0))),
                (String::from("w"), Value::U64(u64::from(sw))),
                (String::from("h"), Value::U64(ch)),
                (
                    String::from("color"),
                    Value::U64(u64::from(color.to_argb_u32())),
                ),
            ]))
        }
        DrawCmd::DrawBorder { x, y, w, h, color } => {
            let sx = scale_i32(*x, zoom_pct);
            let sy = scale_i32(*y, zoom_pct);
            let sw = scale_u32(*w, zoom_pct).max(u32::from(*w > 0));
            let sh = scale_u32(*h, zoom_pct).max(u32::from(*h > 0));
            let y0 = sy.saturating_add(y_offset);
            let y1 = y0.saturating_add(sh as i32);
            if y1 <= chrome_i32 {
                return None;
            }
            let cy0 = y0.max(chrome_i32);
            let ch = y1.saturating_sub(cy0).max(0) as u64;
            Some(Value::Map(vec![
                (String::from("kind"), Value::Str(String::from("border"))),
                (String::from("x"), Value::U64(coord_to_u64(sx))),
                (String::from("y"), Value::U64(coord_to_u64(cy0))),
                (String::from("w"), Value::U64(u64::from(sw))),
                (String::from("h"), Value::U64(ch)),
                (
                    String::from("color"),
                    Value::U64(u64::from(color.to_argb_u32())),
                ),
            ]))
        }
        DrawCmd::DrawText { x, y, color, text } => {
            let sx = scale_i32(*x, zoom_pct);
            let y0 = scale_i32(*y, zoom_pct).saturating_add(y_offset);
            let line_h = scale_u32(16, zoom_pct).max(10) as i32;
            if y0.saturating_add(line_h) <= chrome_i32 {
                return None;
            }
            if zoom_pct == DEFAULT_ZOOM_PCT {
                Some(Value::Map(vec![
                    (String::from("kind"), Value::Str(String::from("text"))),
                    (String::from("x"), Value::U64(coord_to_u64(sx))),
                    (String::from("y"), Value::U64(coord_to_u64(y0))),
                    (
                        String::from("color"),
                        Value::U64(u64::from(color.to_argb_u32())),
                    ),
                    (String::from("text"), Value::Str(text.clone())),
                ]))
            } else {
                let px = ((13u32 * u32::from(zoom_pct)) / 100).clamp(9, 24);
                Some(Value::Map(vec![
                    (String::from("kind"), Value::Str(String::from("text_px"))),
                    (String::from("x"), Value::U64(coord_to_u64(sx))),
                    (String::from("y"), Value::U64(coord_to_u64(y0))),
                    (String::from("px_size"), Value::U64(u64::from(px))),
                    (String::from("weight"), Value::U64(WEIGHT_REGULAR)),
                    (String::from("family"), Value::U64(FAMILY_SANS)),
                    (
                        String::from("color"),
                        Value::U64(u64::from(color.to_argb_u32())),
                    ),
                    (String::from("text"), Value::Str(text.clone())),
                ]))
            }
        }
        DrawCmd::DrawTextMono { x, y, color, text } => {
            let sx = scale_i32(*x, zoom_pct);
            let y0 = scale_i32(*y, zoom_pct).saturating_add(y_offset);
            let line_h = scale_u32(16, zoom_pct).max(10) as i32;
            if y0.saturating_add(line_h) <= chrome_i32 {
                return None;
            }
            if zoom_pct == DEFAULT_ZOOM_PCT {
                Some(Value::Map(vec![
                    (String::from("kind"), Value::Str(String::from("text_mono"))),
                    (String::from("x"), Value::U64(coord_to_u64(sx))),
                    (String::from("y"), Value::U64(coord_to_u64(y0))),
                    (
                        String::from("color"),
                        Value::U64(u64::from(color.to_argb_u32())),
                    ),
                    (String::from("text"), Value::Str(text.clone())),
                ]))
            } else {
                let px = ((13u32 * u32::from(zoom_pct)) / 100).clamp(9, 24);
                Some(Value::Map(vec![
                    (String::from("kind"), Value::Str(String::from("text_px"))),
                    (String::from("x"), Value::U64(coord_to_u64(sx))),
                    (String::from("y"), Value::U64(coord_to_u64(y0))),
                    (String::from("px_size"), Value::U64(u64::from(px))),
                    (String::from("weight"), Value::U64(WEIGHT_REGULAR)),
                    (String::from("family"), Value::U64(FAMILY_MONO)),
                    (
                        String::from("color"),
                        Value::U64(u64::from(color.to_argb_u32())),
                    ),
                    (String::from("text"), Value::Str(text.clone())),
                ]))
            }
        }
        DrawCmd::DrawTextScaled {
            x,
            y,
            color,
            scale,
            text,
        } => {
            let eff_scale = (*scale).clamp(1, 3);
            let sx = scale_i32(*x, zoom_pct);
            let y0 = scale_i32(*y, zoom_pct).saturating_add(y_offset);
            let line_h = scale_u32(16 * u32::from(eff_scale), zoom_pct).max(12) as i32;
            if y0.saturating_add(line_h) <= chrome_i32 {
                return None;
            }
            if zoom_pct == DEFAULT_ZOOM_PCT {
                Some(Value::Map(vec![
                    (
                        String::from("kind"),
                        Value::Str(String::from("text_scaled")),
                    ),
                    (String::from("x"), Value::U64(coord_to_u64(sx))),
                    (String::from("y"), Value::U64(coord_to_u64(y0))),
                    (
                        String::from("color"),
                        Value::U64(u64::from(color.to_argb_u32())),
                    ),
                    (String::from("scale"), Value::U64(u64::from(eff_scale))),
                    (String::from("text"), Value::Str(text.clone())),
                ]))
            } else {
                let px = ((14u32 * u32::from(eff_scale) * u32::from(zoom_pct)) / 100).clamp(11, 48);
                Some(Value::Map(vec![
                    (String::from("kind"), Value::Str(String::from("text_px"))),
                    (String::from("x"), Value::U64(coord_to_u64(sx))),
                    (String::from("y"), Value::U64(coord_to_u64(y0))),
                    (String::from("px_size"), Value::U64(u64::from(px))),
                    (String::from("weight"), Value::U64(WEIGHT_BOLD)),
                    (String::from("family"), Value::U64(FAMILY_SANS)),
                    (
                        String::from("color"),
                        Value::U64(u64::from(color.to_argb_u32())),
                    ),
                    (String::from("text"), Value::Str(text.clone())),
                ]))
            }
        }
        DrawCmd::DrawImage { x, y, src, .. } => {
            let img = page.image(src)?;
            // Enforce strict compositor `MAX_IMAGE_BYTES = 65_536` and `RBusClient` inline budget
            // so `<canvas>` and raster images NEVER hit `UI_STATUS_BOUNDS`.
            let safe_budget = image_budget.min(65_536);
            let (out_w, out_h, argb) = fit_image_to_budget(img, safe_budget)?;
            let sx = scale_i32(*x, zoom_pct);
            let y0 = scale_i32(*y, zoom_pct).saturating_add(y_offset);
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
                (String::from("x"), Value::U64(coord_to_u64(sx))),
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

/// Raw HTML `<title>` used for the semantic document root (`node=0`) and tab strip labels.
pub(super) fn page_document_title(page: &WebPage) -> String {
    let title = page.title();
    let trimmed = title.trim();
    if trimmed.is_empty() {
        String::from("RusticBrowser")
    } else {
        String::from(trimmed)
    }
}

/// Compositor window title always suffixed with `" — RusticBrowser"` so Floating Dock
/// pinned-icon tracking (`pinned_index_for_window`) stays matched across navigations.
pub(super) fn page_window_title(page: &WebPage) -> String {
    let title = page.title();
    let trimmed = title.trim();
    if trimmed.is_empty() {
        String::from("RusticBrowser")
    } else if trimmed.ends_with("RusticBrowser") || trimmed.ends_with("RusticBrowser Library") {
        String::from(trimmed)
    } else {
        format!("{trimmed} — RusticBrowser")
    }
}
