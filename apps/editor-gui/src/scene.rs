// SPDX-License-Identifier: Apache-2.0
//! Semantic tree and 2D draw-command renderer for `/bin/editor-gui.elf`.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::Value;

use crate::app::{
    EditorState, MAX_VISIBLE_LINES, NODE_BTN_ADD_LINE, NODE_BTN_APPLY, NODE_BTN_DEL_LINE,
    NODE_BTN_FIND, NODE_BTN_FIND_CLOSE, NODE_BTN_FIND_NEXT, NODE_BTN_PAGE_DOWN, NODE_BTN_PAGE_UP,
    NODE_BTN_RELOAD, NODE_BTN_SAVE, NODE_BTN_SNAP, NODE_FIND_INPUT, NODE_HEADING, NODE_LINE_INPUT,
    NODE_LINE_ROW_BASE, NODE_STATUS, NODE_WINDOW, find_ascii_ci,
};

struct Palette {
    bg: u64,
    toolbar: u64,
    paper: u64,
    row_active: u64,
    border: u64,
    accent: u64,
    active: u64,
    danger: u64,
    input: u64,
    text: u64,
    muted: u64,
    gutter: u64,
    btn_text: u64,
}

fn palette_for(theme: &str) -> Palette {
    if theme == "light" {
        Palette {
            bg: 0xFFF2_F5FA,
            toolbar: 0xFFE6_EDF7,
            paper: 0xFFFF_FFFF,
            row_active: 0xFFDF_ECFC,
            border: 0xFFB8_C7DC,
            accent: 0xFF2B_6CB0,
            active: 0xFF1F_8A5B,
            danger: 0xFFC5_3030,
            input: 0xFFFF_FFFF,
            text: 0xFF14_2030,
            muted: 0xFF4A_607A,
            gutter: 0xFF5A_708A,
            btn_text: 0xFFFF_FFFF,
        }
    } else {
        Palette {
            bg: 0xFF0E_1622,
            toolbar: 0xFF16_2232,
            paper: 0xFF11_1B29,
            row_active: 0xFF1D_3554,
            border: 0xFF2E_4663,
            accent: 0xFF2D_74C4,
            active: 0xFF24_8256,
            danger: 0xFFB8_3B4A,
            input: 0xFF0A_1018,
            text: 0xFFEA_F2FB,
            muted: 0xFF8F_A8C4,
            gutter: 0xFF64_809E,
            btn_text: 0xFFFF_FFFF,
        }
    }
}

fn fit_line(text: &str, max_px: u64) -> String {
    let max_chars = (max_px / 8) as usize;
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
    cmds.push(cmd_text(bounds.0 + 8, bounds.1 + 6, fg, label));
}

pub fn build_scene(state: &EditorState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let cw = w.saturating_sub(4).max(580);
    let ch = h.saturating_sub(28).max(380);
    let pal = palette_for(&state.theme);

    let mut nodes = Vec::new();
    let mut children = Vec::new();
    let mut cmds = vec![cmd_rect("fill_rect", 0, 0, cw, ch, pal.bg)];

    // Top toolbar
    cmds.push(cmd_rect("fill_rect", 0, 0, cw, 38, pal.toolbar));
    cmds.push(cmd_rect("fill_rect", 0, 37, cw, 1, pal.border));

    push_btn(
        &mut nodes,
        &mut children,
        &mut cmds,
        NODE_BTN_SAVE,
        "SaveFile",
        "Save",
        (8, 6, 56, 26),
        pal.active,
        pal.border,
        pal.btn_text,
    );
    push_btn(
        &mut nodes,
        &mut children,
        &mut cmds,
        NODE_BTN_ADD_LINE,
        "AddLine",
        "+ Line",
        (70, 6, 66, 26),
        pal.accent,
        pal.border,
        pal.btn_text,
    );
    push_btn(
        &mut nodes,
        &mut children,
        &mut cmds,
        NODE_BTN_DEL_LINE,
        "DelLine",
        "- Line",
        (142, 6, 66, 26),
        pal.danger,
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
        (214, 6, 54, 26),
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
        (274, 6, 64, 26),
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
        (344, 6, 48, 26),
        if state.find_open {
            0xFFD9_7706
        } else {
            pal.accent
        },
        pal.border,
        pal.btn_text,
    );

    let dirty_mark = if state.dirty { " *" } else { "" };
    let path_hdr = format!("{}{}", state.path, dirty_mark);
    let hdr_x = 398u64;
    let hdr_w = cw.saturating_sub(hdr_x + 92).max(64);
    children.push(NODE_HEADING);
    nodes.push(node(
        NODE_HEADING,
        "heading",
        "EditorPath",
        &path_hdr,
        "",
        false,
        (hdr_x, 10, hdr_w, 20),
        &[],
        &[],
    ));
    cmds.push(cmd_text(hdr_x, 11, pal.text, &fit_line(&path_hdr, hdr_w)));

    push_btn(
        &mut nodes,
        &mut children,
        &mut cmds,
        NODE_BTN_PAGE_UP,
        "ScrollUp",
        "Up",
        (cw.saturating_sub(84), 6, 36, 26),
        pal.accent,
        pal.border,
        pal.btn_text,
    );
    push_btn(
        &mut nodes,
        &mut children,
        &mut cmds,
        NODE_BTN_PAGE_DOWN,
        "ScrollDown",
        "Dn",
        (cw.saturating_sub(44), 6, 36, 26),
        pal.accent,
        pal.border,
        pal.btn_text,
    );

    // Optional interactive Ctrl+F Find Bar (`y = 38..68`)
    let mut doc_y = 46u64;
    if state.find_open {
        let fb_y = 38u64;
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
        doc_y = 74;
    }

    // Document canvas
    let footer_h = 74u64;
    let doc_h = ch.saturating_sub(doc_y + footer_h + 8).max(140);
    let doc_w = cw.saturating_sub(16);
    cmds.push(cmd_rect("fill_rect", 8, doc_y, doc_w, doc_h, pal.paper));
    cmds.push(cmd_rect("border", 8, doc_y, doc_w, doc_h, pal.border));

    let visible_slots = ((doc_h.saturating_sub(8)) / 22).min(MAX_VISIBLE_LINES as u64) as usize;
    let has_scrollbar = state.lines.len() > visible_slots;
    let text_area_w = if has_scrollbar {
        doc_w.saturating_sub(14)
    } else {
        doc_w.saturating_sub(4)
    };
    let active_match_line = state.find_matches.get(state.find_match_idx).copied();
    let end = (state.scroll_top + visible_slots).min(state.lines.len());
    for (slot, line_idx) in (state.scroll_top..end).enumerate() {
        let ry = doc_y + 4 + (slot as u64) * 22;
        let selected = line_idx == state.active_line;
        let is_match = state.find_open && state.find_matches.contains(&line_idx);
        if selected {
            cmds.push(cmd_rect(
                "fill_rect",
                10,
                ry,
                text_area_w,
                20,
                pal.row_active,
            ));
        } else if is_match {
            let tint = if state.theme == "light" {
                0xFFFE_F9C3
            } else {
                0xFF3B_2B12
            };
            cmds.push(cmd_rect("fill_rect", 10, ry, text_area_w, 20, tint));
        }
        let row_id = NODE_LINE_ROW_BASE + slot as u64;
        let line_text = &state.lines[line_idx];
        children.push(row_id);
        nodes.push(node(
            row_id,
            "button",
            &format!("Line_{}", line_idx + 1),
            line_text,
            "",
            false,
            (10, ry, text_area_w, 20),
            &["focus", "click"],
            &[],
        ));
        cmds.push(cmd_text(
            14,
            ry + 2,
            pal.gutter,
            &format!("{:02} |", line_idx + 1),
        ));
        let drawn_line = fit_line(line_text, text_area_w.saturating_sub(48));
        cmds.push(cmd_text(52, ry + 2, pal.text, &drawn_line));
        if state.find_open
            && !state.find_query.is_empty()
            && let Some(byte_off) = find_ascii_ci(&drawn_line, &state.find_query)
        {
            let match_end = (byte_off + state.find_query.len()).min(drawn_line.len());
            let matched = &drawn_line[byte_off..match_end];
            let col = drawn_line[..byte_off].chars().count() as u64;
            let q_chars = matched.chars().count().max(1) as u64;
            let hl_color = if active_match_line == Some(line_idx) {
                0xFFFB_923C
            } else {
                0xFFFE_F08A
            };
            cmds.push(cmd_rect(
                "fill_rect",
                52 + col * 8,
                ry + 2,
                q_chars * 8,
                16,
                hl_color,
            ));
            cmds.push(cmd_text(52 + col * 8, ry + 2, 0xFF0F_172A, matched));
        }
    }

    // Crisp right-edge visual scrollbar inside the document canvas when content exceeds viewport.
    if has_scrollbar && doc_h > 24 {
        let track_x = 8 + doc_w.saturating_sub(10);
        let track_y = doc_y + 2;
        let track_h = doc_h.saturating_sub(4);
        cmds.push(cmd_rect(
            "fill_rect",
            track_x,
            track_y,
            8,
            track_h,
            pal.toolbar,
        ));
        let max_scroll = state.lines.len().saturating_sub(visible_slots).max(1) as u64;
        let thumb_h = ((track_h * (visible_slots as u64)) / (state.lines.len() as u64))
            .max(20)
            .min(track_h);
        let top_clamped = (state.scroll_top as u64).min(max_scroll);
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

    // Bottom active-line editor input bar + Apply + status
    let edit_y = ch.saturating_sub(footer_h);
    cmds.push(cmd_rect("fill_rect", 0, edit_y, cw, footer_h, pal.toolbar));
    cmds.push(cmd_rect("fill_rect", 0, edit_y, cw, 1, pal.border));

    let line_lbl = format!("L{:02}:", state.active_line + 1);
    cmds.push(cmd_text(10, edit_y + 15, pal.text, &line_lbl));

    let input_x = 52u64;
    let input_w = cw.saturating_sub(input_x + 92).max(200);
    children.push(NODE_LINE_INPUT);
    nodes.push(node(
        NODE_LINE_INPUT,
        "text_input",
        "LineEditorInput",
        "",
        &state.edit_buf,
        !state.find_focused,
        (input_x, edit_y + 8, input_w, 28),
        &["focus", "click", "set_value", "submit"],
        &[],
    ));
    cmds.push(cmd_rect(
        "fill_rect",
        input_x,
        edit_y + 8,
        input_w,
        28,
        pal.input,
    ));
    cmds.push(cmd_rect(
        "border",
        input_x,
        edit_y + 8,
        input_w,
        28,
        pal.accent,
    ));
    cmds.push(cmd_text(
        input_x + 8,
        edit_y + 15,
        pal.text,
        &fit_line(&state.edit_buf, input_w.saturating_sub(16)),
    ));

    push_btn(
        &mut nodes,
        &mut children,
        &mut cmds,
        NODE_BTN_APPLY,
        "ApplyLine",
        "Apply",
        (cw.saturating_sub(78), edit_y + 8, 68, 28),
        pal.accent,
        pal.border,
        pal.btn_text,
    );

    let status_y = edit_y + 46;
    children.push(NODE_STATUS);
    nodes.push(node(
        NODE_STATUS,
        "label",
        "EditorStatus",
        &state.status_line,
        "",
        false,
        (10, status_y, cw.saturating_sub(20), 18),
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
        &fit_line(&state.status_line, cw.saturating_sub(20)),
    ));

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
