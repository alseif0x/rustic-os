// SPDX-License-Identifier: Apache-2.0
//! Semantic tree and syntax-highlighted in-canvas multi-line IDE v3 renderer (`M52`)
//! for `/bin/editor-gui.elf`.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::Value;

use crate::app::{
    CANVAS_X, CHAR_W, CODE_X, CanvasMetrics, EditorState, MAX_TABS, NODE_BTN_FIND,
    NODE_BTN_FIND_CLOSE, NODE_BTN_FIND_NEXT, NODE_BTN_NEW_TAB, NODE_BTN_OPEN_CANCEL,
    NODE_BTN_OPEN_GO, NODE_BTN_PAGE_DOWN, NODE_BTN_PAGE_UP, NODE_BTN_REDO, NODE_BTN_RELOAD,
    NODE_BTN_SAVE, NODE_BTN_SNAP, NODE_BTN_UNDO, NODE_CANVAS, NODE_FIND_INPUT, NODE_HEADING,
    NODE_IDE_META, NODE_LINE_ROW_BASE, NODE_OPEN_INPUT, NODE_STATUS, NODE_TAB_BASE,
    NODE_TAB_CLOSE_BASE, NODE_WINDOW, ROW_H, STATUS_BAR_H, find_ascii_ci,
};
use crate::buffer::{Pos, char_to_byte};
use crate::highlight::{token_color, tokenize_line};

struct Palette {
    bg: u64,
    toolbar: u64,
    tab_bar: u64,
    tab_active: u64,
    tab_inactive: u64,
    paper: u64,
    row_active: u64,
    selection: u64,
    bracket_bg: u64,
    bracket_border: u64,
    caret: u64,
    border: u64,
    accent: u64,
    active: u64,
    danger: u64,
    disabled: u64,
    input: u64,
    text: u64,
    muted: u64,
    gutter: u64,
    gutter_active: u64,
    btn_text: u64,
    is_light: bool,
}

fn palette_for(theme: &str) -> Palette {
    if theme == "light" {
        Palette {
            bg: 0xFFF2_F5FA,
            toolbar: 0xFFE6_EDF7,
            tab_bar: 0xFFD9_E3F0,
            tab_active: 0xFFFF_FFFF,
            tab_inactive: 0xFFCB_D8E8,
            paper: 0xFFFF_FFFF,
            row_active: 0xFFE8_F1FD,
            selection: 0xFFBF_DBFE,
            bracket_bg: 0xFFBA_E6FD,
            bracket_border: 0xFF02_84C7,
            caret: 0xFF02_84C7,
            border: 0xFFB8_C7DC,
            accent: 0xFF2B_6CB0,
            active: 0xFF1F_8A5B,
            danger: 0xFFC5_3030,
            disabled: 0xFF94_A3B8,
            input: 0xFFFF_FFFF,
            text: 0xFF14_2030,
            muted: 0xFF4A_607A,
            gutter: 0xFF64_748B,
            gutter_active: 0xFF1E_293B,
            btn_text: 0xFFFF_FFFF,
            is_light: true,
        }
    } else {
        Palette {
            bg: 0xFF0E_1622,
            toolbar: 0xFF16_2232,
            tab_bar: 0xFF10_1A27,
            tab_active: 0xFF1D_3554,
            tab_inactive: 0xFF14_2131,
            paper: 0xFF0F_1726,
            row_active: 0xFF17_2840,
            selection: 0xFF25_63EB,
            bracket_bg: 0xFF0E_4A66,
            bracket_border: 0xFF38_BDF8,
            caret: 0xFF38_BDF8,
            border: 0xFF2E_4663,
            accent: 0xFF2D_74C4,
            active: 0xFF24_8256,
            danger: 0xFFB8_3B4A,
            disabled: 0xFF33_4155,
            input: 0xFF0A_1018,
            text: 0xFFEA_F2FB,
            muted: 0xFF8F_A8C4,
            gutter: 0xFF64_809E,
            gutter_active: 0xFF38_BDF8,
            btn_text: 0xFFFF_FFFF,
            is_light: false,
        }
    }
}

fn fit_line(text: &str, max_px: u64) -> String {
    let max_chars = (max_px / CHAR_W) as usize;
    if max_chars <= 3 || text.chars().count() <= max_chars {
        return String::from(text);
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

#[allow(clippy::too_many_arguments)]
fn node(
    id: u64,
    role: &str,
    name: &str,
    text: &str,
    value: &str,
    focused: bool,
    bounds: (u64, u64, u64, u64),
    actions: &[&str],
    children: &[u64],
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
        (
            String::from("children"),
            Value::List(children.iter().map(|&c| Value::U64(c)).collect()),
        ),
    ])
}

fn cmd_rect(kind: &str, x: u64, y: u64, w: u64, h: u64, color: u64) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from(kind))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("w"), Value::U64(w)),
        (String::from("h"), Value::U64(h)),
        (String::from("color"), Value::U64(color)),
    ])
}

fn cmd_text(x: u64, y: u64, color: u64, text: &str) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("text"))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("color"), Value::U64(color)),
        (String::from("text"), Value::Str(String::from(text))),
    ])
}

fn cmd_mono_text(x: u64, y: u64, color: u64, text: &str) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("text_mono"))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("color"), Value::U64(color)),
        (String::from("text"), Value::Str(String::from(text))),
    ])
}

#[allow(clippy::too_many_arguments)]
fn push_btn(
    nodes: &mut Vec<Value>,
    children: &mut Vec<u64>,
    cmds: &mut Vec<Value>,
    id: u64,
    name: &str,
    label: &str,
    bounds: (u64, u64, u64, u64),
    bg: u64,
    border: u64,
    fg: u64,
) {
    children.push(id);
    nodes.push(node(
        id,
        "button",
        name,
        label,
        "",
        false,
        bounds,
        &["focus", "click"],
        &[],
    ));
    cmds.push(cmd_rect(
        "fill_rect",
        bounds.0,
        bounds.1,
        bounds.2,
        bounds.3,
        bg,
    ));
    cmds.push(cmd_rect(
        "border", bounds.0, bounds.1, bounds.2, bounds.3, border,
    ));
    cmds.push(cmd_text(bounds.0 + 8, bounds.1 + 5, fg, label));
}

pub fn build_scene(state: &EditorState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let m = CanvasMetrics::compute(w, h, state.subbar_open());
    let cw = m.cw;
    let ch = m.ch;
    let pal = palette_for(&state.theme);
    let tab = state.tab();
    let lang = tab.language();

    let mut nodes = Vec::new();
    let mut children = Vec::new();
    let mut cmds = vec![cmd_rect("fill_rect", 0, 0, cw, ch, pal.bg)];

    // Top toolbar (`y = 0..38`)
    cmds.push(cmd_rect("fill_rect", 0, 0, cw, 38, pal.toolbar));
    cmds.push(cmd_rect("fill_rect", 0, 37, cw, 1, pal.border));

    push_btn(
        &mut nodes,
        &mut children,
        &mut cmds,
        NODE_BTN_SAVE,
        "SaveFile",
        "Save",
        (8, 6, 54, 26),
        pal.active,
        pal.border,
        pal.btn_text,
    );
    push_btn(
        &mut nodes,
        &mut children,
        &mut cmds,
        NODE_BTN_UNDO,
        "UndoEdit",
        "Undo",
        (68, 6, 54, 26),
        if tab.buf.can_undo() {
            pal.accent
        } else {
            pal.disabled
        },
        pal.border,
        pal.btn_text,
    );
    push_btn(
        &mut nodes,
        &mut children,
        &mut cmds,
        NODE_BTN_REDO,
        "RedoEdit",
        "Redo",
        (128, 6, 54, 26),
        if tab.buf.can_redo() {
            pal.accent
        } else {
            pal.disabled
        },
        pal.border,
        pal.btn_text,
    );
    push_btn(
        &mut nodes,
        &mut children,
        &mut cmds,
        NODE_BTN_SNAP,
        "SnapFile",
        "Snap",
        (188, 6, 52, 26),
        pal.accent,
        pal.border,
        pal.btn_text,
    );
    push_btn(
        &mut nodes,
        &mut children,
        &mut cmds,
        NODE_BTN_RELOAD,
        "ReloadFile",
        "Reload",
        (246, 6, 62, 26),
        pal.accent,
        pal.border,
        pal.btn_text,
    );
    push_btn(
        &mut nodes,
        &mut children,
        &mut cmds,
        NODE_BTN_FIND,
        "FindInFile",
        "Find",
        (314, 6, 52, 26),
        if state.find_open {
            pal.active
        } else {
            pal.accent
        },
        pal.border,
        pal.btn_text,
    );

    let title_str = if tab.buf.dirty {
        format!("{} *", tab.path)
    } else {
        tab.path.clone()
    };
    let title_x = 374u64;
    let title_w = cw.saturating_sub(title_x + 90).max(60);
    children.push(NODE_HEADING);
    nodes.push(node(
        NODE_HEADING,
        "heading",
        "EditorTitle",
        &title_str,
        "",
        false,
        (title_x, 10, title_w, 18),
        &[],
        &[],
    ));
    cmds.push(cmd_text(
        title_x,
        11,
        pal.text,
        &fit_line(&title_str, title_w),
    ));

    push_btn(
        &mut nodes,
        &mut children,
        &mut cmds,
        NODE_BTN_PAGE_UP,
        "PageUp",
        "Up",
        (cw.saturating_sub(82), 6, 36, 26),
        pal.accent,
        pal.border,
        pal.btn_text,
    );
    push_btn(
        &mut nodes,
        &mut children,
        &mut cmds,
        NODE_BTN_PAGE_DOWN,
        "PageDown",
        "Dn",
        (cw.saturating_sub(42), 6, 36, 26),
        pal.accent,
        pal.border,
        pal.btn_text,
    );

    // Multi-file Tab Strip (`y = 38..66`)
    let tab_y = 38u64;
    cmds.push(cmd_rect("fill_rect", 0, tab_y, cw, 28, pal.tab_bar));
    cmds.push(cmd_rect("fill_rect", 0, tab_y + 27, cw, 1, pal.border));
    let mut cur_x = 8u64;
    let can_close = state.tabs.len() > 1;
    let max_tab_w = ((cw.saturating_sub(56)) / (state.tabs.len().max(1) as u64)).clamp(90, 176);
    for (idx, t) in state.tabs.iter().take(MAX_TABS).enumerate() {
        let is_active = idx == state.active_tab;
        let tab_label = if t.buf.dirty {
            format!("{}*", t.file_name())
        } else {
            String::from(t.file_name())
        };
        let close_w = if can_close { 18u64 } else { 0u64 };
        let body_w = (((tab_label.chars().count() as u64) * 8 + 18)
            .clamp(72, max_tab_w.saturating_sub(close_w)))
        .min(cw.saturating_sub(cur_x + close_w + 36));
        if body_w < 36 {
            break;
        }
        let bg = if is_active {
            pal.tab_active
        } else {
            pal.tab_inactive
        };
        let fg = if is_active { pal.text } else { pal.muted };
        let tid = NODE_TAB_BASE + idx as u64;
        children.push(tid);
        nodes.push(node(
            tid,
            "button",
            &format!("Tab_{idx}"),
            &tab_label,
            &t.path,
            false,
            (cur_x, tab_y + 3, body_w, 22),
            &["focus", "click"],
            &[],
        ));
        cmds.push(cmd_rect(
            "fill_rect",
            cur_x,
            tab_y + 3,
            body_w + close_w,
            22,
            bg,
        ));
        cmds.push(cmd_rect(
            "border",
            cur_x,
            tab_y + 3,
            body_w + close_w,
            22,
            if is_active { pal.accent } else { pal.border },
        ));
        cmds.push(cmd_text(
            cur_x + 6,
            tab_y + 6,
            fg,
            &fit_line(&tab_label, body_w.saturating_sub(8)),
        ));
        if can_close {
            let cid = NODE_TAB_CLOSE_BASE + idx as u64;
            let cx = cur_x + body_w;
            children.push(cid);
            nodes.push(node(
                cid,
                "button",
                &format!("CloseTab_{idx}"),
                "x",
                "",
                false,
                (cx, tab_y + 4, close_w.saturating_sub(2), 20),
                &["focus", "click"],
                &[],
            ));
            cmds.push(cmd_text(cx + 5, tab_y + 6, pal.danger, "x"));
        }
        cur_x += body_w + close_w + 4;
    }
    push_btn(
        &mut nodes,
        &mut children,
        &mut cmds,
        NODE_BTN_NEW_TAB,
        "NewTab",
        "+",
        (cur_x.min(cw.saturating_sub(32)), tab_y + 3, 26, 22),
        if state.open_bar_open {
            pal.active
        } else {
            pal.accent
        },
        pal.border,
        pal.btn_text,
    );

    // Optional Open-Tab Bar or Find Bar (`y = 66..96`)
    if state.open_bar_open {
        let ob_y = 66u64;
        cmds.push(cmd_rect("fill_rect", 0, ob_y, cw, 30, pal.toolbar));
        cmds.push(cmd_rect("fill_rect", 0, ob_y + 29, cw, 1, pal.border));
        cmds.push(cmd_text(10, ob_y + 7, pal.text, "Open:"));
        let open_w = cw.saturating_sub(156).max(160);
        let go_x = 58 + open_w + 6;
        let cancel_x = go_x + 56;
        children.push(NODE_OPEN_INPUT);
        nodes.push(node(
            NODE_OPEN_INPUT,
            "text_input",
            "OpenTabInput",
            "",
            &state.open_path_buf,
            state.open_bar_focused,
            (58, ob_y + 3, open_w, 24),
            &["focus", "click", "set_value", "submit"],
            &[],
        ));
        cmds.push(cmd_rect("fill_rect", 58, ob_y + 3, open_w, 24, pal.input));
        cmds.push(cmd_rect(
            "border",
            58,
            ob_y + 3,
            open_w,
            24,
            if state.open_bar_focused {
                pal.active
            } else {
                pal.border
            },
        ));
        cmds.push(cmd_text(
            64,
            ob_y + 7,
            pal.text,
            &fit_line(&state.open_path_buf, open_w.saturating_sub(12)),
        ));
        push_btn(
            &mut nodes,
            &mut children,
            &mut cmds,
            NODE_BTN_OPEN_GO,
            "OpenTabGo",
            "Open",
            (go_x, ob_y + 3, 50, 24),
            pal.active,
            pal.border,
            pal.btn_text,
        );
        push_btn(
            &mut nodes,
            &mut children,
            &mut cmds,
            NODE_BTN_OPEN_CANCEL,
            "OpenTabCancel",
            "X",
            (cancel_x, ob_y + 3, 28, 24),
            pal.danger,
            pal.border,
            pal.btn_text,
        );
    } else if state.find_open {
        let fb_y = 66u64;
        cmds.push(cmd_rect("fill_rect", 0, fb_y, cw, 30, pal.toolbar));
        cmds.push(cmd_rect("fill_rect", 0, fb_y + 29, cw, 1, pal.border));
        cmds.push(cmd_text(10, fb_y + 7, pal.text, "Find:"));
        let find_w = cw.saturating_sub(212).max(120);
        let count_x = 58 + find_w + 8;
        let next_x = count_x + 52;
        let close_x = next_x + 56;
        let count_lbl = if state.find_matches.is_empty() {
            String::from("0/0")
        } else {
            format!(
                "{}/{}",
                state.find_match_idx.min(state.find_matches.len() - 1) + 1,
                state.find_matches.len()
            )
        };
        children.push(NODE_FIND_INPUT);
        nodes.push(node(
            NODE_FIND_INPUT,
            "text_input",
            "EditorFindInput",
            &count_lbl,
            &state.find_query,
            state.find_focused,
            (58, fb_y + 3, find_w, 24),
            &["focus", "click", "set_value", "submit"],
            &[],
        ));
        cmds.push(cmd_rect("fill_rect", 58, fb_y + 3, find_w, 24, pal.input));
        cmds.push(cmd_rect(
            "border",
            58,
            fb_y + 3,
            find_w,
            24,
            if state.find_focused {
                0xFFF5_9E0B
            } else {
                pal.border
            },
        ));
        cmds.push(cmd_text(
            64,
            fb_y + 7,
            pal.text,
            &fit_line(&state.find_query, find_w.saturating_sub(12)),
        ));
        cmds.push(cmd_text(count_x, fb_y + 7, pal.muted, &count_lbl));
        push_btn(
            &mut nodes,
            &mut children,
            &mut cmds,
            NODE_BTN_FIND_NEXT,
            "FindNext",
            "Next",
            (next_x, fb_y + 3, 50, 24),
            pal.accent,
            pal.border,
            pal.btn_text,
        );
        push_btn(
            &mut nodes,
            &mut children,
            &mut cmds,
            NODE_BTN_FIND_CLOSE,
            "FindClose",
            "X",
            (close_x, fb_y + 3, 28, 24),
            pal.danger,
            pal.border,
            pal.btn_text,
        );
    }

    // Full-Height Direct In-Canvas Code Editor
    let canvas_focused = state.canvas_focused();
    cmds.push(cmd_rect(
        "fill_rect",
        CANVAS_X,
        m.doc_y,
        m.doc_w,
        m.doc_h,
        pal.paper,
    ));
    cmds.push(cmd_rect(
        "fill_rect",
        CODE_X - 6,
        m.doc_y + 1,
        1,
        m.doc_h.saturating_sub(2),
        pal.border,
    ));
    cmds.push(cmd_rect(
        "border",
        CANVAS_X,
        m.doc_y,
        m.doc_w,
        m.doc_h,
        if canvas_focused {
            pal.accent
        } else {
            pal.border
        },
    ));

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

    let mut line_node_ids = Vec::new();
    for (slot, line_idx) in (tab.scroll_top..end).enumerate() {
        let ry = m.doc_y + 4 + (slot as u64) * ROW_H;
        let is_cur_line = line_idx == tab.buf.cursor.line;
        let is_match = state.find_open && state.find_matches.contains(&line_idx);
        if is_cur_line {
            cmds.push(cmd_rect(
                "fill_rect",
                CANVAS_X + 2,
                ry,
                text_area_w,
                ROW_H,
                pal.row_active,
            ));
        } else if is_match {
            let tint = if pal.is_light {
                0xFFFE_F9C3
            } else {
                0xFF3B_2B12
            };
            cmds.push(cmd_rect(
                "fill_rect",
                CANVAS_X + 2,
                ry,
                text_area_w,
                ROW_H,
                tint,
            ));
        }

        let line_text = &tab.buf.lines[line_idx];
        let line_chars = line_text.chars().count();

        // Multi-line selection highlight rectangle on this row
        if let Some((s_pos, e_pos)) = sel_range
            && line_idx >= s_pos.line
            && line_idx <= e_pos.line
        {
            let col0 = if line_idx == s_pos.line { s_pos.col } else { 0 };
            let col1 = if line_idx == e_pos.line {
                e_pos.col
            } else {
                line_chars + 1 // highlight newline indicator on interior lines
            };
            let vis0 = col0.max(tab.scroll_x);
            let vis1 = col1.min(tab.scroll_x + m.visible_cols);
            if vis1 > vis0 {
                let sx = CODE_X + ((vis0 - tab.scroll_x) as u64) * CHAR_W;
                let sw = ((vis1 - vis0) as u64) * CHAR_W;
                cmds.push(cmd_rect(
                    "fill_rect",
                    sx,
                    ry + 1,
                    sw,
                    ROW_H - 2,
                    pal.selection,
                ));
            }
        }

        // Matching bracket highlight boxes (`()`, `[]`, `{}`)
        if let Some((b0, b1)) = bracket_pair {
            for bp in [b0, b1] {
                if bp.line == line_idx
                    && bp.col >= tab.scroll_x
                    && bp.col < tab.scroll_x + m.visible_cols
                {
                    let bx = CODE_X + ((bp.col - tab.scroll_x) as u64) * CHAR_W;
                    cmds.push(cmd_rect(
                        "fill_rect",
                        bx,
                        ry + 1,
                        CHAR_W,
                        ROW_H - 2,
                        pal.bracket_bg,
                    ));
                    cmds.push(cmd_rect(
                        "border",
                        bx,
                        ry + 1,
                        CHAR_W,
                        ROW_H - 2,
                        pal.bracket_border,
                    ));
                }
            }
        }

        // Gutter line number
        cmds.push(cmd_mono_text(
            12,
            ry + 2,
            if is_cur_line {
                pal.gutter_active
            } else {
                pal.gutter
            },
            &format!("{:03}", line_idx + 1),
        ));

        // Horizontally sliced syntax-highlighted code tokens (strict 8px mono alignment)
        let start_byte = char_to_byte(line_text, tab.scroll_x);
        let end_byte = char_to_byte(line_text, tab.scroll_x + m.visible_cols);
        let visible_slice = &line_text[start_byte..end_byte];
        if !visible_slice.is_empty() {
            let spans = tokenize_line(lang, visible_slice);
            if spans.is_empty() {
                cmds.push(cmd_mono_text(CODE_X, ry + 2, pal.text, visible_slice));
            } else {
                let mut col_chars = 0u64;
                for span in spans {
                    let slice = &visible_slice[span.start..span.end];
                    let col_px = CODE_X + col_chars * CHAR_W;
                    let color = token_color(span.kind, pal.is_light);
                    cmds.push(cmd_mono_text(col_px, ry + 2, color, slice));
                    col_chars += slice.chars().count() as u64;
                }
            }
        }

        // Find query highlight overlay
        if state.find_open
            && !state.find_query.is_empty()
            && let Some(byte_off) = find_ascii_ci(visible_slice, &state.find_query)
        {
            let match_end = (byte_off + state.find_query.len()).min(visible_slice.len());
            let matched = &visible_slice[byte_off..match_end];
            let col = visible_slice[..byte_off].chars().count() as u64;
            let q_chars = matched.chars().count().max(1) as u64;
            let hl_color = if active_match_line == Some(line_idx) {
                0xFFFB_923C
            } else {
                0xFFFE_F08A
            };
            cmds.push(cmd_rect(
                "fill_rect",
                CODE_X + col * CHAR_W,
                ry + 2,
                q_chars * CHAR_W,
                16,
                hl_color,
            ));
            cmds.push(cmd_mono_text(
                CODE_X + col * CHAR_W,
                ry + 2,
                0xFF0F_172A,
                matched,
            ));
        }

        // Crisp 2px in-canvas caret bar on active cursor position
        if canvas_focused
            && is_cur_line
            && tab.buf.cursor.col >= tab.scroll_x
            && tab.buf.cursor.col <= tab.scroll_x + m.visible_cols
        {
            let caret_x = CODE_X + ((tab.buf.cursor.col - tab.scroll_x) as u64) * CHAR_W;
            cmds.push(cmd_rect(
                "fill_rect",
                caret_x,
                ry + 1,
                2,
                ROW_H - 2,
                pal.caret,
            ));
        }

        // Non-focusable semantic paragraph for screen-reader & `ui tree` inspection
        let row_id = NODE_LINE_ROW_BASE + slot as u64;
        line_node_ids.push(row_id);
        nodes.push(node(
            row_id,
            "paragraph",
            &format!("Line_{}", line_idx + 1),
            line_text,
            "",
            false,
            (CODE_X, ry, text_area_w.saturating_sub(CODE_X), ROW_H),
            &[],
            &[],
        ));
    }

    // Interactive CodeCanvas document node (owns focus, click coordinates, drag selection, and key input)
    children.push(NODE_CANVAS);
    let bracket_hint = match bracket_pair {
        Some((Pos { line: l0, col: c0 }, Pos { line: l1, col: c1 })) => {
            format!("match:{l0}:{c0}-{l1}:{c1}")
        }
        None => String::new(),
    };
    nodes.push(node(
        NODE_CANVAS,
        "document",
        "CodeCanvas",
        &bracket_hint,
        &tab.buf.selected_text(),
        canvas_focused,
        (CANVAS_X, m.doc_y, m.doc_w, m.doc_h),
        &["focus", "click", "drag", "key"],
        &line_node_ids,
    ));

    // Vertical scrollbar when file exceeds visible viewport
    if has_scrollbar && m.doc_h > 24 {
        let track_x = CANVAS_X + m.doc_w.saturating_sub(10);
        let track_y = m.doc_y + 2;
        let track_h = m.doc_h.saturating_sub(4);
        cmds.push(cmd_rect(
            "fill_rect",
            track_x,
            track_y,
            8,
            track_h,
            pal.toolbar,
        ));
        let max_scroll = tab.buf.lines.len().saturating_sub(m.visible_rows).max(1) as u64;
        let thumb_h = ((track_h * (m.visible_rows as u64)) / (tab.buf.lines.len() as u64))
            .max(20)
            .min(track_h);
        let top_clamped = (tab.scroll_top as u64).min(max_scroll);
        let thumb_y = track_y + ((track_h.saturating_sub(thumb_h)) * top_clamped) / max_scroll;
        cmds.push(cmd_rect(
            "fill_rect",
            track_x + 1,
            thumb_y,
            6,
            thumb_h,
            pal.accent,
        ));
    }

    // Bottom IDE Status Bar
    let bar_y = ch.saturating_sub(STATUS_BAR_H);
    cmds.push(cmd_rect(
        "fill_rect",
        0,
        bar_y,
        cw,
        STATUS_BAR_H,
        pal.toolbar,
    ));
    cmds.push(cmd_rect("fill_rect", 0, bar_y, cw, 1, pal.border));

    let status_y = bar_y + 6;
    let ide_meta = state.ide_meta_line();
    let meta_w = ((ide_meta.chars().count() as u64) * CHAR_W + 12).min(cw / 2);
    let meta_x = cw.saturating_sub(meta_w + 8);
    let status_w = meta_x.saturating_sub(18).max(120);

    children.push(NODE_STATUS);
    nodes.push(node(
        NODE_STATUS,
        "label",
        "EditorStatus",
        &state.status_line,
        "",
        false,
        (10, status_y, status_w, 18),
        &[],
        &[],
    ));
    cmds.push(cmd_text(
        10,
        status_y,
        if state.status_is_error {
            pal.danger
        } else {
            pal.muted
        },
        &fit_line(&state.status_line, status_w),
    ));

    children.push(NODE_IDE_META);
    nodes.push(node(
        NODE_IDE_META,
        "label",
        "EditorIdeMeta",
        &ide_meta,
        "",
        false,
        (meta_x, status_y, meta_w, 18),
        &[],
        &[],
    ));
    cmds.push(cmd_text(meta_x + 4, status_y, pal.accent, &ide_meta));

    let mut all_nodes = Vec::with_capacity(nodes.len() + 1);
    all_nodes.push(node(
        NODE_WINDOW,
        "window",
        "RusticOS Editor",
        "",
        "",
        false,
        (0, 0, cw, ch),
        &[],
        &children,
    ));
    all_nodes.extend(nodes);
    (all_nodes, cmds)
}
