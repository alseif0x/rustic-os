// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v6 calm tonal semantic tree and `ThemePack`-synced syntax-highlighted
//! multi-line IDE renderer for `/bin/editor-gui.elf`.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, Value};
use rustic_sdk::ui_kit::{
    BadgeTone, ButtonStyle, FAMILY_MONO, FAMILY_SANS, RADIUS_MD, RADIUS_SM, SceneBuilder,
    ScrollState, TEXT_ALIGN_LEFT, TYPE_BODY, TYPE_CAPTION, TYPE_SMALL, TextFieldState,
    ThemePalette, UiRect, WEIGHT_MEDIUM, WEIGHT_REGULAR, WEIGHT_SEMIBOLD, center_text_y,
    encode_cmds_to_binary, icon, set_scene_binary_request, text_width,
};

use crate::app::{
    CANVAS_X, CHAR_W, CODE_X, CanvasMetrics, EditorState, MAX_TABS, NODE_BTN_FIND,
    NODE_BTN_FIND_CLOSE, NODE_BTN_FIND_NEXT, NODE_BTN_NEW_TAB, NODE_BTN_OPEN_CANCEL,
    NODE_BTN_OPEN_GO, NODE_BTN_PAGE_DOWN, NODE_BTN_PAGE_UP, NODE_BTN_REDO, NODE_BTN_RELOAD,
    NODE_BTN_SAVE, NODE_BTN_SNAP, NODE_BTN_UNDO, NODE_CANVAS, NODE_FIND_INPUT, NODE_HEADING,
    NODE_IDE_META, NODE_LINE_ROW_BASE, NODE_OPEN_INPUT, NODE_STATUS, NODE_TAB_BASE,
    NODE_TAB_CLOSE_BASE, ROW_H, STATUS_BAR_H, find_ascii_ci,
};
use crate::buffer::{Pos, char_to_byte};
use crate::highlight::{TokenKind, token_color_for_pack, tokenize_line};

/// Command ceiling before `pop_clip` + scrollbar + 28dp status bar for binary `scene_bin` frames
/// (`MAX_CMDS = 2048` in compositor wire v6), eliminating legacy 142-cmd truncation on `2560x1600`.
pub const CMD_BUDGET_BEFORE_FOOTER: usize = 1900;

#[allow(clippy::too_many_arguments)]
fn draw_text(
    sb: &mut SceneBuilder,
    x: u64,
    y: u64,
    max_w: u64,
    px: u16,
    weight: u64,
    family: u64,
    color: u32,
    text: &str,
) {
    let mw = max_w.min(u64::from(u16::MAX)) as u16;
    if mw > 0 && !text.is_empty() {
        sb.text_v6(
            x,
            y,
            mw,
            px,
            weight,
            family,
            TEXT_ALIGN_LEFT,
            true,
            color,
            text,
        );
    }
}

fn set_last_node_children(sb: &mut SceneBuilder, children: &[u64]) {
    if let Some(Value::Map(fields)) = sb.nodes.last_mut() {
        for (k, v) in fields.iter_mut() {
            if k == "children" {
                *v = Value::List(children.iter().map(|&c| Value::U64(c)).collect());
                return;
            }
        }
    }
}

fn set_last_node_value(sb: &mut SceneBuilder, val: String) {
    if let Some(Value::Map(fields)) = sb.nodes.last_mut() {
        for (k, v) in fields.iter_mut() {
            if k == "value" {
                *v = Value::Str(val);
                return;
            }
        }
    }
}

fn append_focus_request_to_last_node(sb: &mut SceneBuilder) {
    if let Some(Value::Map(fields)) = sb.nodes.last_mut() {
        for (k, v) in fields.iter_mut() {
            if k == "actions"
                && let Value::List(list) = v
                && !list.iter().any(|a| a.as_str() == Some("focus_request"))
            {
                list.push(Value::Str(String::from("focus_request")));
                return;
            }
        }
    }
}

fn push_line_paragraph_node(
    sb: &mut SceneBuilder,
    id: u64,
    line_num: usize,
    text: &str,
    bounds: (u64, u64, u64, u64),
) {
    sb.nodes.push(Value::Map(vec![
        (String::from("id"), Value::U64(id)),
        (String::from("role"), Value::Str(String::from("paragraph"))),
        (String::from("name"), Value::Str(format!("Line_{line_num}"))),
        (String::from("text"), Value::Str(String::from(text))),
        (String::from("value"), Value::Str(String::new())),
        (String::from("href"), Value::Str(String::new())),
        (String::from("focused"), Value::Bool(false)),
        (String::from("x"), Value::U64(bounds.0)),
        (String::from("y"), Value::U64(bounds.1)),
        (String::from("w"), Value::U64(bounds.2)),
        (String::from("h"), Value::U64(bounds.3)),
        (String::from("actions"), Value::List(Vec::new())),
        (String::from("children"), Value::List(Vec::new())),
    ]));
}

fn render_toolbar(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &EditorState,
    cw: u64,
    compact_nav_in_tabs: bool,
) {
    let tab = state.tab();
    sb.fill_rect(0, 0, cw, 40, pal.bg_window);
    sb.divider(pal, 0, 39, cw);

    // Editor app icon on the left.
    sb.icon(10, 11, 17, icon::EDITOR, pal.accent);

    let compact = cw < 560;
    let gap = if compact { 4u64 } else { 6u64 };
    let mut x = 34u64;

    let save_w = if compact { 44 } else { 52 };
    sb.button(
        NODE_BTN_SAVE,
        "SaveFile",
        "Save",
        ButtonStyle::Primary,
        x,
        7,
        save_w,
        26,
        pal,
    );
    x += save_w + gap;

    let undo_w = if compact { 40 } else { 48 };
    sb.button(
        NODE_BTN_UNDO,
        "UndoEdit",
        "Undo",
        if tab.buf.can_undo() {
            ButtonStyle::Secondary
        } else {
            ButtonStyle::Ghost
        },
        x,
        7,
        undo_w,
        26,
        pal,
    );
    x += undo_w + gap;

    let redo_w = if compact { 40 } else { 48 };
    sb.button(
        NODE_BTN_REDO,
        "RedoEdit",
        "Redo",
        if tab.buf.can_redo() {
            ButtonStyle::Secondary
        } else {
            ButtonStyle::Ghost
        },
        x,
        7,
        redo_w,
        26,
        pal,
    );
    x += redo_w + gap;

    let reload_w = if compact { 46 } else { 56 };
    let reload_lbl = if compact { "Load" } else { "Reload" };
    sb.button(
        NODE_BTN_RELOAD,
        "ReloadFile",
        reload_lbl,
        ButtonStyle::Secondary,
        x,
        7,
        reload_w,
        26,
        pal,
    );
    x += reload_w + gap;

    let find_w = if compact { 40 } else { 48 };
    sb.button(
        NODE_BTN_FIND,
        "FindInFile",
        "Find",
        if state.find_open {
            ButtonStyle::ActivePill
        } else {
            ButtonStyle::Secondary
        },
        x,
        7,
        find_w,
        26,
        pal,
    );
    x += find_w + 10;

    let nav_reserve = if compact_nav_in_tabs { 8u64 } else { 86u64 };
    let title_str = if tab.buf.dirty {
        format!("{} *", tab.path)
    } else {
        tab.path.clone()
    };
    let avail_title_w = cw.saturating_sub(x + nav_reserve);

    if avail_title_w >= 80 {
        let show_badge = avail_title_w >= 164;
        let badge_w = if show_badge { 66u64 } else { 0u64 };
        let path_w = avail_title_w.saturating_sub(badge_w + if show_badge { 8 } else { 0 });
        sb.push_node(
            NODE_HEADING,
            "heading",
            "EditorTitle",
            &title_str,
            "",
            false,
            (x, 10, path_w, 20),
            &[],
        );
        draw_text(
            sb,
            x,
            center_text_y(0, 40, TYPE_BODY),
            path_w,
            TYPE_BODY,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_primary,
            &tab.path,
        );
        if show_badge {
            let (lbl, tone) = if tab.buf.dirty {
                ("Modified", BadgeTone::Warning)
            } else {
                ("Saved", BadgeTone::Success)
            };
            let bx = x + path_w + 6;
            sb.badge(lbl, tone, bx, 10, badge_w, 20, pal);
        }
    } else {
        sb.push_node(
            NODE_HEADING,
            "heading",
            "EditorTitle",
            &title_str,
            "",
            false,
            (x.min(cw.saturating_sub(1)), 10, 1, 20),
            &[],
        );
    }

    if !compact_nav_in_tabs {
        sb.button(
            NODE_BTN_PAGE_UP,
            "PageUp",
            "Up",
            ButtonStyle::Secondary,
            cw.saturating_sub(80),
            7,
            34,
            26,
            pal,
        );
        sb.button(
            NODE_BTN_PAGE_DOWN,
            "PageDown",
            "Dn",
            ButtonStyle::Secondary,
            cw.saturating_sub(42),
            7,
            34,
            26,
            pal,
        );
    }
}

fn render_tab_strip(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &EditorState,
    cw: u64,
    compact_nav_in_tabs: bool,
) {
    let tab_y = 40u64;
    sb.fill_rect(0, tab_y, cw, 28, pal.bg_sidebar);
    sb.divider(pal, 0, tab_y + 27, cw);

    let nav_reserve = if compact_nav_in_tabs { 68u64 } else { 8u64 };
    let new_btn_w = if cw >= 520 { 64u64 } else { 28u64 };
    let new_btn_lbl = if cw >= 520 { "+ Open" } else { "+" };
    let max_tabs_right = cw.saturating_sub(nav_reserve + new_btn_w + 10);

    let mut cur_x = 8u64;
    let can_close = state.tabs.len() > 1;
    let max_tab_w =
        (max_tabs_right.saturating_sub(8) / (state.tabs.len().max(1) as u64)).clamp(76, 184);

    for (idx, t) in state.tabs.iter().take(MAX_TABS).enumerate() {
        let is_active = idx == state.active_tab;
        let file_name = t.file_name();
        let tab_label = if t.buf.dirty {
            format!("{file_name}*")
        } else {
            String::from(file_name)
        };
        let close_w = if can_close { 18u64 } else { 0u64 };
        let dot_extra = if t.buf.dirty { 12u64 } else { 0u64 };
        let weight = if is_active {
            WEIGHT_SEMIBOLD
        } else {
            WEIGHT_REGULAR
        };
        let wanted = text_width(file_name, TYPE_SMALL, weight)
            .saturating_add(20 + dot_extra)
            .clamp(68, max_tab_w.saturating_sub(close_w));
        let body_w = wanted.min(max_tabs_right.saturating_sub(cur_x + close_w));
        if body_w < 36 {
            break;
        }
        let total_w = body_w + close_w;
        // Calm tonal active/inactive tabs (ZERO neon borders!).
        let bg = if is_active {
            pal.bg_surface
        } else {
            pal.bg_window
        };
        let fg = if is_active {
            pal.text_primary
        } else {
            pal.text_secondary
        };

        let tid = NODE_TAB_BASE + idx as u64;
        sb.rounded_rect(cur_x, tab_y + 3, total_w, 22, RADIUS_SM, bg);
        if is_active {
            sb.rounded_border(
                cur_x,
                tab_y + 3,
                total_w,
                22,
                RADIUS_SM,
                1,
                pal.border_subtle,
            );
        }
        let mut label_x = cur_x + 8;
        if t.buf.dirty {
            sb.circle(cur_x + 11, tab_y + 14, 3, pal.warning);
            label_x += 10;
        }
        let label_w = (cur_x + body_w).saturating_sub(label_x + 4);
        draw_text(
            sb,
            label_x,
            center_text_y(tab_y + 3, 22, TYPE_SMALL),
            label_w,
            TYPE_SMALL,
            weight,
            FAMILY_SANS,
            fg,
            file_name,
        );
        sb.push_node(
            tid,
            "button",
            &format!("Tab_{idx}"),
            &tab_label,
            &t.path,
            false,
            (cur_x, tab_y + 3, body_w, 22),
            &["focus", "click"],
        );
        set_last_node_value(sb, t.path.clone());

        if can_close {
            let cid = NODE_TAB_CLOSE_BASE + idx as u64;
            let cx = cur_x + body_w;
            sb.icon(cx + 3, tab_y + 9, 10, icon::CLOSE, pal.text_muted);
            sb.push_node(
                cid,
                "button",
                &format!("CloseTab_{idx}"),
                "x",
                "",
                false,
                (cx, tab_y + 4, close_w.saturating_sub(2), 20),
                &["focus", "click"],
            );
        }
        cur_x += total_w + 5;
    }

    let new_x = cur_x.min(cw.saturating_sub(nav_reserve + new_btn_w));
    sb.button(
        NODE_BTN_NEW_TAB,
        "NewTab",
        new_btn_lbl,
        if state.open_bar_open {
            ButtonStyle::ActivePill
        } else {
            ButtonStyle::Secondary
        },
        new_x,
        tab_y + 3,
        new_btn_w,
        22,
        pal,
    );

    if compact_nav_in_tabs {
        sb.button(
            NODE_BTN_PAGE_UP,
            "PageUp",
            "Up",
            ButtonStyle::Secondary,
            cw.saturating_sub(64),
            tab_y + 3,
            28,
            22,
            pal,
        );
        sb.button(
            NODE_BTN_PAGE_DOWN,
            "PageDown",
            "Dn",
            ButtonStyle::Secondary,
            cw.saturating_sub(32),
            tab_y + 3,
            28,
            22,
            pal,
        );
    }
}

fn render_subbar(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &EditorState,
    open_tf: &mut TextFieldState,
    find_tf: &mut TextFieldState,
    cw: u64,
) {
    let sub_y = 68u64;
    if state.open_bar_open {
        sb.fill_rect(0, sub_y, cw, 30, pal.bg_surface);
        sb.divider(pal, 0, sub_y + 29, cw);
        draw_text(
            sb,
            10,
            center_text_y(sub_y, 30, TYPE_SMALL),
            42,
            TYPE_SMALL,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_secondary,
            "Open:",
        );
        let open_w = cw.saturating_sub(150).max(110);
        let go_x = 56 + open_w + 6;
        let cancel_x = go_x + 54;
        if open_tf.text != state.open_path_buf {
            open_tf.set_text(&state.open_path_buf);
        }
        open_tf.focused = state.window_focused && state.open_bar_focused;
        open_tf.render(
            sb,
            NODE_OPEN_INPUT,
            "OpenTabInput",
            UiRect::new(56, sub_y + 3, open_w, 24),
            pal,
            false,
        );
        if state.pending_focus_request == Some(NODE_OPEN_INPUT) {
            append_focus_request_to_last_node(sb);
        }
        sb.button(
            NODE_BTN_OPEN_GO,
            "OpenTabGo",
            "Open",
            ButtonStyle::Primary,
            go_x,
            sub_y + 3,
            48,
            24,
            pal,
        );
        sb.button(
            NODE_BTN_OPEN_CANCEL,
            "OpenTabCancel",
            "X",
            ButtonStyle::Danger,
            cancel_x,
            sub_y + 3,
            26,
            24,
            pal,
        );
    } else if state.find_open {
        sb.fill_rect(0, sub_y, cw, 30, pal.bg_surface);
        sb.divider(pal, 0, sub_y + 29, cw);
        draw_text(
            sb,
            10,
            center_text_y(sub_y, 30, TYPE_SMALL),
            42,
            TYPE_SMALL,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_secondary,
            "Find:",
        );
        let show_badge = cw >= 400;
        let badge_w = if show_badge { 46u64 } else { 0u64 };
        let find_w = cw
            .saturating_sub(150 + badge_w + if show_badge { 6 } else { 0 })
            .max(96);
        let count_lbl = if state.find_matches.is_empty() {
            String::from("0/0")
        } else {
            format!(
                "{}/{}",
                state.find_match_idx.min(state.find_matches.len() - 1) + 1,
                state.find_matches.len()
            )
        };
        if find_tf.text != state.find_query {
            find_tf.set_text(&state.find_query);
        }
        find_tf.focused = state.window_focused && state.find_focused;
        find_tf.render(
            sb,
            NODE_FIND_INPUT,
            "EditorFindInput",
            UiRect::new(54, sub_y + 3, find_w, 24),
            pal,
            true,
        );
        if state.pending_focus_request == Some(NODE_FIND_INPUT) {
            append_focus_request_to_last_node(sb);
        }
        let mut bx = 54 + find_w + 6;
        if show_badge {
            let tone = if state.find_matches.is_empty() {
                BadgeTone::Neutral
            } else {
                BadgeTone::Info
            };
            sb.badge(&count_lbl, tone, bx, sub_y + 5, badge_w, 20, pal);
            bx += badge_w + 6;
        }
        sb.button(
            NODE_BTN_FIND_NEXT,
            "FindNext",
            "Next",
            ButtonStyle::Primary,
            bx,
            sub_y + 3,
            48,
            24,
            pal,
        );
        sb.button(
            NODE_BTN_FIND_CLOSE,
            "FindClose",
            "X",
            ButtonStyle::Danger,
            bx + 54,
            sub_y + 3,
            26,
            24,
            pal,
        );
    }
}

pub fn build_scene(state: &EditorState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let mut open_tf = state.open_field.clone();
    let mut find_tf = state.find_field.clone();
    build_scene_with_fields(state, &mut open_tf, &mut find_tf, w, h)
}

pub fn build_scene_mut(state: &mut EditorState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let mut open_tf = core::mem::take(&mut state.open_field);
    let mut find_tf = core::mem::take(&mut state.find_field);
    let out = build_scene_with_fields(state, &mut open_tf, &mut find_tf, w, h);
    state.open_field = open_tf;
    state.find_field = find_tf;
    out
}

/// Encodes the editor scene into a compact wire-v6 `ui.set_scene` binary `scene_bin` request,
/// supporting up to `MAX_CMDS = 2048` draw commands without truncating `2560x1600` syntax/caret.
pub fn build_scene_binary_request(
    window_id: u64,
    state: &mut EditorState,
    w: u64,
    h: u64,
) -> CallRequest {
    let (nodes, cmds) = build_scene_mut(state, w, h);
    let bin = encode_cmds_to_binary(&cmds);
    set_scene_binary_request(window_id, nodes, bin)
}

fn build_scene_with_fields(
    state: &EditorState,
    open_tf: &mut TextFieldState,
    find_tf: &mut TextFieldState,
    w: u64,
    h: u64,
) -> (Vec<Value>, Vec<Value>) {
    let m = CanvasMetrics::compute(w, h, state.subbar_open());
    let cw = m.cw;
    let ch = m.ch;
    let eff_theme = state.effective_shell_theme();
    let pal = eff_theme.palette();
    let pack = eff_theme.theme_pack;
    let term_pal = pack.terminal_palette();
    let tab = state.tab();
    let lang = tab.language();
    let compact_nav_in_tabs = cw < 480;

    let mut sb = SceneBuilder::new();
    // Must remain cmds[0] with `pal.bg_window` for theme-sync tests.
    sb.window_bg(&pal, cw, ch);

    render_toolbar(&mut sb, &pal, state, cw, compact_nav_in_tabs);
    render_tab_strip(&mut sb, &pal, state, cw, compact_nav_in_tabs);
    render_subbar(&mut sb, &pal, state, open_tf, find_tf, cw);

    // Code viewport container + gutter synchronized with `ThemePack::terminal_palette()`.
    let canvas_focused = state.canvas_focused();
    let paper_bg = term_pal.bg;
    let row_active_bg = if pal.dark {
        pal.bg_surface
    } else {
        pal.bg_row_alt
    };
    let selection_bg = term_pal.selection_bg;
    let match_row_tint = pal.warning_soft;

    sb.rounded_rect(CANVAS_X, m.doc_y, m.doc_w, m.doc_h, RADIUS_MD, paper_bg);
    // Clean line-number gutter strip on left of code viewport.
    let gutter_w = (CODE_X - 6).saturating_sub(CANVAS_X + 1);
    sb.rounded_rect(
        CANVAS_X + 1,
        m.doc_y + 1,
        gutter_w,
        m.doc_h.saturating_sub(2),
        RADIUS_SM,
        pal.bg_sidebar,
    );
    sb.fill_rect(
        CODE_X - 6,
        m.doc_y + 1,
        1,
        m.doc_h.saturating_sub(2),
        pal.border_subtle,
    );
    sb.rounded_border(
        CANVAS_X,
        m.doc_y,
        m.doc_w,
        m.doc_h,
        RADIUS_MD,
        1,
        pal.border_subtle,
    );

    let has_scrollbar = tab.buf.lines.len() > m.visible_rows;
    let text_area_w = if has_scrollbar {
        m.doc_w.saturating_sub(14)
    } else {
        m.doc_w.saturating_sub(4)
    };
    let sel_range = tab.buf.selection_range();
    let bracket_pair = tab.buf.find_matching_bracket();
    let active_match_line = state.find_matches.get(state.find_match_idx).copied();
    let end = (tab.scroll_top + m.visible_rows).min(tab.buf.lines.len());
    let total_vis = end.saturating_sub(tab.scroll_top);

    let canvas_clip = UiRect::new(
        CANVAS_X + 1,
        m.doc_y + 1,
        m.doc_w.saturating_sub(2),
        m.doc_h.saturating_sub(2),
    );
    sb.push_clip(
        canvas_clip.x,
        canvas_clip.y,
        canvas_clip.w,
        canvas_clip.h,
        0,
    );

    let mut line_node_ids = Vec::with_capacity(total_vis);
    for (slot, line_idx) in (tab.scroll_top..end).enumerate() {
        let ry = m.doc_y + 4 + (slot as u64) * ROW_H;
        let is_cur_line = line_idx == tab.buf.cursor.line;
        let is_match = state.find_open && state.find_matches.contains(&line_idx);
        let line_text = &tab.buf.lines[line_idx];
        let line_chars = line_text.chars().count();

        // Always emit semantic paragraph node for every visible line.
        let row_id = NODE_LINE_ROW_BASE + slot as u64;
        line_node_ids.push(row_id);
        push_line_paragraph_node(
            &mut sb,
            row_id,
            line_idx + 1,
            line_text,
            (CODE_X, ry, text_area_w.saturating_sub(CODE_X), ROW_H),
        );

        let rows_left = total_vis.saturating_sub(slot + 1);
        let reserve_for_remaining = rows_left.saturating_mul(2);

        // Active line or search match row backdrop.
        if sb.cmds.len() + 2 <= CMD_BUDGET_BEFORE_FOOTER {
            if is_cur_line {
                sb.fill_rect(
                    CODE_X - 5,
                    ry,
                    text_area_w.saturating_sub(CODE_X - CANVAS_X - 5),
                    ROW_H,
                    row_active_bg,
                );
            } else if is_match
                && sb.cmds.len() + reserve_for_remaining + 3 <= CMD_BUDGET_BEFORE_FOOTER
            {
                sb.fill_rect(
                    CODE_X - 5,
                    ry,
                    text_area_w.saturating_sub(CODE_X - CANVAS_X - 5),
                    ROW_H,
                    match_row_tint,
                );
            }
        }

        // Multi-line selection highlight rectangle on this row.
        if let Some((s_pos, e_pos)) = sel_range
            && line_idx >= s_pos.line
            && line_idx <= e_pos.line
            && sb.cmds.len() + 2 <= CMD_BUDGET_BEFORE_FOOTER
        {
            let col0 = if line_idx == s_pos.line { s_pos.col } else { 0 };
            let col1 = if line_idx == e_pos.line {
                e_pos.col
            } else {
                line_chars + 1
            };
            let vis0 = col0.max(tab.scroll_x);
            let vis1 = col1.min(tab.scroll_x + m.visible_cols);
            if vis1 > vis0 {
                let sx = CODE_X + ((vis0 - tab.scroll_x) as u64) * CHAR_W;
                let sw = ((vis1 - vis0) as u64) * CHAR_W;
                sb.fill_rect(sx, ry + 1, sw, ROW_H - 2, selection_bg);
            }
        }

        // Calm tonal matching bracket pill (`()`, `[]`, `{}`, zero neon border).
        if let Some((b0, b1)) = bracket_pair {
            for bp in [b0, b1] {
                if bp.line == line_idx
                    && bp.col >= tab.scroll_x
                    && bp.col < tab.scroll_x + m.visible_cols
                    && sb.cmds.len() + 2 <= CMD_BUDGET_BEFORE_FOOTER
                {
                    let bx = CODE_X + ((bp.col - tab.scroll_x) as u64) * CHAR_W;
                    sb.rounded_rect(bx, ry + 1, CHAR_W, ROW_H - 2, 2, pal.accent_soft);
                }
            }
        }

        // Gutter line number.
        if sb.cmds.len() + 2 <= CMD_BUDGET_BEFORE_FOOTER {
            let gutter_col = if is_cur_line {
                pal.accent
            } else {
                pal.text_muted
            };
            sb.text_px(
                14,
                ry + 3,
                12,
                if is_cur_line {
                    WEIGHT_SEMIBOLD
                } else {
                    WEIGHT_REGULAR
                },
                FAMILY_MONO,
                gutter_col,
                &format!("{:>3}", line_idx + 1),
            );
        }

        // Horizontally sliced syntax-highlighted code tokens (`ThemePack::terminal_palette`).
        let start_byte = char_to_byte(line_text, tab.scroll_x);
        let end_byte = char_to_byte(line_text, tab.scroll_x + m.visible_cols);
        let visible_slice = &line_text[start_byte..end_byte];
        if !visible_slice.is_empty() && sb.cmds.len() < CMD_BUDGET_BEFORE_FOOTER {
            let spans = tokenize_line(lang, visible_slice);
            let can_emit_spans = spans.len() > 1
                && sb.cmds.len() + spans.len() + reserve_for_remaining <= CMD_BUDGET_BEFORE_FOOTER;
            if spans.is_empty() || !can_emit_spans {
                let single_col = if spans.len() == 1 {
                    token_color_for_pack(spans[0].kind, pack)
                } else {
                    token_color_for_pack(TokenKind::Plain, pack)
                };
                sb.text_mono(CODE_X, ry + 2, single_col, visible_slice);
            } else {
                let mut col_chars = 0u64;
                for span in spans {
                    let slice = &visible_slice[span.start..span.end];
                    let col_px = CODE_X + col_chars * CHAR_W;
                    let color = token_color_for_pack(span.kind, pack);
                    sb.text_mono(col_px, ry + 2, color, slice);
                    col_chars += slice.chars().count() as u64;
                }
            }
        }

        // Find query highlight overlay.
        if state.find_open
            && !state.find_query.is_empty()
            && sb.cmds.len() + 3 <= CMD_BUDGET_BEFORE_FOOTER
            && let Some(byte_off) = find_ascii_ci(visible_slice, &state.find_query)
        {
            let match_end = (byte_off + state.find_query.len()).min(visible_slice.len());
            let matched = &visible_slice[byte_off..match_end];
            let col = visible_slice[..byte_off].chars().count() as u64;
            let q_chars = matched.chars().count().max(1) as u64;
            let hl_color = if active_match_line == Some(line_idx) {
                pal.accent
            } else {
                pal.warning
            };
            sb.rounded_rect(
                CODE_X + col * CHAR_W,
                ry + 2,
                q_chars * CHAR_W,
                16,
                3,
                hl_color,
            );
            sb.text_mono(CODE_X + col * CHAR_W, ry + 2, term_pal.bg, matched);
        }

        // Crisp 2px cursor caret bar synced to `term_pal.cursor`.
        if canvas_focused
            && is_cur_line
            && tab.buf.cursor.col >= tab.scroll_x
            && tab.buf.cursor.col <= tab.scroll_x + m.visible_cols
            && sb.cmds.len() < CMD_BUDGET_BEFORE_FOOTER
        {
            let caret_x = CODE_X + ((tab.buf.cursor.col - tab.scroll_x) as u64) * CHAR_W;
            sb.fill_rect(caret_x, ry + 1, 2, ROW_H - 2, term_pal.cursor);
        }
    }

    sb.pop_clip();

    // Interactive CodeCanvas semantic document node (owns line paragraph children).
    let bracket_hint = match bracket_pair {
        Some((Pos { line: l0, col: c0 }, Pos { line: l1, col: c1 })) => {
            format!("match:{l0}:{c0}-{l1}:{c1}")
        }
        None => String::new(),
    };
    let selected = tab.buf.selected_text();
    sb.push_node(
        NODE_CANVAS,
        "document",
        "CodeCanvas",
        &bracket_hint,
        &selected,
        canvas_focused,
        (CANVAS_X, m.doc_y, m.doc_w, m.doc_h),
        &["focus", "click", "drag", "key"],
    );
    set_last_node_children(&mut sb, &line_node_ids);
    if state.pending_focus_request == Some(NODE_CANVAS) {
        append_focus_request_to_last_node(&mut sb);
    }

    // Calm 4dp floating overlay vertical scrollbar via `ScrollState`.
    if has_scrollbar && m.doc_h > 24 {
        let mut scroll_state = ScrollState {
            offset_y: (tab.scroll_top as u64).saturating_mul(ROW_H),
            offset_x: 0,
            content_h: (tab.buf.lines.len() as u64).saturating_mul(ROW_H),
            content_w: canvas_clip.w,
            viewport_h: (m.visible_rows as u64).saturating_mul(ROW_H),
            viewport_w: canvas_clip.w,
        };
        scroll_state.clamp();
        scroll_state.draw_scrollbar(&mut sb, canvas_clip, &pal);
    }

    // Clean 28dp Bottom Status Bar: Status text | CoW Snapshot button | Language badge | Ln/Col.
    render_status_bar(&mut sb, &pal, state, cw, ch, lang.display_name());

    sb.finish("RusticOS Editor", cw, ch)
}

fn render_status_bar(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &EditorState,
    cw: u64,
    ch: u64,
    lang_name: &str,
) {
    let bar_y = ch.saturating_sub(STATUS_BAR_H);
    sb.fill_rect(0, bar_y, cw, STATUS_BAR_H, pal.bg_surface);
    sb.divider(pal, 0, bar_y, cw);

    let status_y = center_text_y(bar_y, STATUS_BAR_H, TYPE_CAPTION);
    let ide_meta = state.ide_meta_line();

    let meta_w = (ide_meta.chars().count() as u64)
        .saturating_mul(7)
        .saturating_add(16)
        .min(cw / 2);
    let meta_x = cw.saturating_sub(meta_w + 8);

    let show_lang_pill = cw >= 420;
    let lang_pill_w = if show_lang_pill {
        text_width(lang_name, TYPE_CAPTION, WEIGHT_MEDIUM)
            .saturating_add(16)
            .clamp(48, 86)
    } else {
        0
    };
    let pill_x = meta_x.saturating_sub(lang_pill_w + if show_lang_pill { 8 } else { 0 });

    let snap_w = if cw >= 480 { 66u64 } else { 46u64 };
    let snap_x = pill_x.saturating_sub(snap_w + 8);
    let status_w = snap_x.saturating_sub(18).max(40);

    sb.push_node(
        NODE_STATUS,
        "label",
        "EditorStatus",
        &state.status_line,
        "",
        false,
        (10, bar_y + 4, status_w, 20),
        &[],
    );
    draw_text(
        sb,
        10,
        status_y,
        status_w,
        TYPE_CAPTION,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        if state.status_is_error {
            pal.danger
        } else {
            pal.text_secondary
        },
        &state.status_line,
    );

    // Compact CoW Snapshot button inside the 28dp status bar.
    sb.button(
        NODE_BTN_SNAP,
        "SnapFile",
        if cw >= 480 { "Snapshot" } else { "Snap" },
        ButtonStyle::Secondary,
        snap_x,
        bar_y + 4,
        snap_w,
        20,
        pal,
    );

    if show_lang_pill {
        sb.badge(
            lang_name,
            BadgeTone::Accent,
            pill_x,
            bar_y + 5,
            lang_pill_w,
            18,
            pal,
        );
    }

    sb.push_node(
        NODE_IDE_META,
        "label",
        "EditorIdeMeta",
        &ide_meta,
        "",
        false,
        (meta_x, bar_y + 4, meta_w, 20),
        &[],
    );
    draw_text(
        sb,
        meta_x + 4,
        status_y,
        meta_w.saturating_sub(4),
        TYPE_CAPTION,
        WEIGHT_MEDIUM,
        FAMILY_MONO,
        pal.accent,
        &ide_meta,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::buffer::TextBuffer;
    use rustic_sdk::ui_kit::{AccentKind, ShellThemeSnapshot, ThemePack};

    #[test]
    fn editor_v6_syncs_all_five_theme_packs_clips_canvas_and_draws_modified_dot() {
        let mut state = EditorState::new(String::from("/work/main.rs"));
        state.tab_mut().buf = TextBuffer::from_text("fn main() {\n    let x = 42;\n}\n");
        state.tab_mut().buf.dirty = true;
        state.find_open = true;
        state.find_focused = true;
        state.find_query = String::from("main");

        for pack in ThemePack::ALL {
            state.set_shell_theme(ShellThemeSnapshot {
                dark: pack.is_dark(),
                theme_pack: pack,
                accent: AccentKind::Azure,
                ..ShellThemeSnapshot::default()
            });
            let expected_pal = state.effective_shell_theme().palette();
            let expected_term = pack.terminal_palette();
            let (nodes, cmds) = build_scene(&state, 680, 480);

            assert_eq!(
                cmds[0].get("color").and_then(Value::as_u64),
                Some(u64::from(expected_pal.bg_window)),
                "Editor bg_window must match ThemePack::{pack:?}"
            );
            assert!(
                cmds.iter().any(|c| {
                    c.get("kind").and_then(Value::as_str) == Some("rounded_rect")
                        && c.get("color").and_then(Value::as_u64)
                            == Some(u64::from(expected_term.bg))
                }),
                "Code canvas background must sync with ThemePack::{pack:?}.terminal_palette().bg"
            );
            assert!(
                cmds.iter()
                    .any(|c| c.get("kind").and_then(Value::as_str) == Some("circle")),
                "Modified tab must draw a circle indicator dot"
            );
            assert!(
                cmds.iter()
                    .any(|c| c.get("kind").and_then(Value::as_str) == Some("push_clip"))
                    && cmds
                        .iter()
                        .any(|c| c.get("kind").and_then(Value::as_str) == Some("pop_clip")),
                "Code canvas must be wrapped in push_clip/pop_clip"
            );
            assert!(
                cmds.iter()
                    .any(|c| c.get("kind").and_then(Value::as_str) == Some("text_v6")),
                "Editor chrome must emit text_v6 commands"
            );
            let find_in = nodes
                .iter()
                .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_FIND_INPUT))
                .expect("find input");
            let acts = find_in.get("actions").and_then(Value::as_list).unwrap();
            assert!(
                acts.iter().any(|a| a.as_str() == Some("self_caret")),
                "Find input must declare self_caret via TextFieldState"
            );
            assert!(
                cmds.len() <= 2048,
                "Editor cmds exceeded binary MAX_CMDS (2048): {}",
                cmds.len()
            );
        }
    }
}
