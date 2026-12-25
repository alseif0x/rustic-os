// SPDX-License-Identifier: Apache-2.0
//! Semantic tree and syntax-highlighted IDE 2D draw-command renderer for `/bin/editor-gui.elf`.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::Value;

use crate::app::{
    EditorState, MAX_TABS, MAX_VISIBLE_LINES, NODE_BTN_ADD_LINE, NODE_BTN_APPLY, NODE_BTN_DEL_LINE,
    NODE_BTN_FIND, NODE_BTN_FIND_CLOSE, NODE_BTN_FIND_NEXT, NODE_BTN_NEW_TAB, NODE_BTN_OPEN_CANCEL,
    NODE_BTN_OPEN_GO, NODE_BTN_PAGE_DOWN, NODE_BTN_PAGE_UP, NODE_BTN_RELOAD, NODE_BTN_SAVE,
    NODE_BTN_SNAP, NODE_FIND_INPUT, NODE_HEADING, NODE_IDE_META, NODE_LINE_INPUT,
    NODE_LINE_ROW_BASE, NODE_OPEN_INPUT, NODE_STATUS, NODE_TAB_BASE, NODE_TAB_CLOSE_BASE,
    NODE_WINDOW, find_ascii_ci,
};
use crate::highlight::{token_color, tokenize_line};

struct Palette {
    bg: u64,
    toolbar: u64,
    tab_bar: u64,
    tab_active: u64,
    tab_inactive: u64,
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
            is_light: true,
        }
    } else {
        Palette {
            bg: 0xFF0E_1622,
            toolbar: 0xFF16_2232,
            tab_bar: 0xFF10_1A27,
            tab_active: 0xFF1D_3554,
            tab_inactive: 0xFF14_2131,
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
            is_light: false,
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
    cmds.push(cmd_text(bounds.0 + 8, bounds.1 + 6, fg, label));
}

pub fn build_scene(state: &EditorState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let cw = w.saturating_sub(4).max(580);
    let ch = h.saturating_sub(28).max(380);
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

    let dirty_mark = if tab.dirty { " *" } else { "" };
    let path_hdr = format!("{}{}", tab.path, dirty_mark);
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

    // Multi-file IDE Tab Bar (`y = 38..66`)
    let tab_y = 38u64;
    cmds.push(cmd_rect("fill_rect", 0, tab_y, cw, 28, pal.tab_bar));
    cmds.push(cmd_rect("fill_rect", 0, tab_y + 27, cw, 1, pal.border));
    let can_close = state.tabs.len() > 1;
    let avail_tabs_w = cw.saturating_sub(44);
    let each_tab_w = (avail_tabs_w / (state.tabs.len().clamp(1, MAX_TABS) as u64)).clamp(92, 168);
    let mut cur_x = 6u64;
    for (idx, t) in state.tabs.iter().take(MAX_TABS).enumerate() {
        let is_active = idx == state.active_tab;
        let bg = if is_active {
            pal.tab_active
        } else {
            pal.tab_inactive
        };
        let fg = if is_active { pal.text } else { pal.muted };
        let close_w = if can_close { 20u64 } else { 0u64 };
        let body_w = each_tab_w.saturating_sub(close_w + 4);
        let tab_label = if t.dirty {
            format!("{}*", t.file_name())
        } else {
            String::from(t.file_name())
        };
        let tid = NODE_TAB_BASE + idx as u64;
        children.push(tid);
        nodes.push(node(
            tid,
            "button",
            &format!("Tab_{idx}"),
            &tab_label,
            &t.path,
            is_active,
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

    // Optional Open-Tab Bar (`y = 66..96`) or Find Bar (`y = 66..96`)
    let mut doc_y = 70u64;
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
        doc_y = 100;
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
        doc_y = 100;
    }

    // Document canvas with syntax-highlighted lines
    let footer_h = 74u64;
    let doc_h = ch.saturating_sub(doc_y + footer_h + 6).max(120);
    let doc_w = cw.saturating_sub(16);
    cmds.push(cmd_rect("fill_rect", 8, doc_y, doc_w, doc_h, pal.paper));
    cmds.push(cmd_rect("border", 8, doc_y, doc_w, doc_h, pal.border));

    let visible_slots = ((doc_h.saturating_sub(8)) / 22).min(MAX_VISIBLE_LINES as u64) as usize;
    let has_scrollbar = tab.lines.len() > visible_slots;
    let text_area_w = if has_scrollbar {
        doc_w.saturating_sub(14)
    } else {
        doc_w.saturating_sub(4)
    };
    let active_match_line = state.find_matches.get(state.find_match_idx).copied();
    let end = (tab.scroll_top + visible_slots).min(tab.lines.len());
    for (slot, line_idx) in (tab.scroll_top..end).enumerate() {
        let ry = doc_y + 4 + (slot as u64) * 22;
        let selected = line_idx == tab.active_line;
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
            let tint = if pal.is_light {
                0xFFFE_F9C3
            } else {
                0xFF3B_2B12
            };
            cmds.push(cmd_rect("fill_rect", 10, ry, text_area_w, 20, tint));
        }
        let row_id = NODE_LINE_ROW_BASE + slot as u64;
        let line_text = &tab.lines[line_idx];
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
        cmds.push(cmd_mono_text(
            14,
            ry + 2,
            pal.gutter,
            &format!("{:02} |", line_idx + 1),
        ));
        let drawn_line = fit_line(line_text, text_area_w.saturating_sub(48));
        // Emit per-token syntax-highlighted draw commands!
        let spans = tokenize_line(lang, &drawn_line);
        if spans.is_empty() {
            cmds.push(cmd_mono_text(52, ry + 2, pal.text, &drawn_line));
        } else {
            let mut col_chars = 0u64;
            for span in spans {
                let slice = &drawn_line[span.start..span.end];
                let col_px = 52 + col_chars * 8;
                let color = token_color(span.kind, pal.is_light);
                cmds.push(cmd_mono_text(col_px, ry + 2, color, slice));
                col_chars += slice.chars().count() as u64;
            }
        }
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
            cmds.push(cmd_mono_text(52 + col * 8, ry + 2, 0xFF0F_172A, matched));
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
        let max_scroll = tab.lines.len().saturating_sub(visible_slots).max(1) as u64;
        let thumb_h = ((track_h * (visible_slots as u64)) / (tab.lines.len() as u64))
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

    // Bottom active-line editor input bar + Apply + IDE Status Bar
    let edit_y = ch.saturating_sub(footer_h);
    cmds.push(cmd_rect("fill_rect", 0, edit_y, cw, footer_h, pal.toolbar));
    cmds.push(cmd_rect("fill_rect", 0, edit_y, cw, 1, pal.border));

    let line_lbl = format!("L{:02}:", tab.active_line + 1);
    cmds.push(cmd_text(10, edit_y + 15, pal.text, &line_lbl));

    let input_x = 52u64;
    let input_w = cw.saturating_sub(input_x + 92).max(200);
    let line_focused = !state.find_focused && !state.open_bar_focused;
    children.push(NODE_LINE_INPUT);
    nodes.push(node(
        NODE_LINE_INPUT,
        "text_input",
        "LineEditorInput",
        "",
        &tab.edit_buf,
        line_focused,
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
        if line_focused { pal.accent } else { pal.border },
    ));
    cmds.push(cmd_text(
        input_x + 8,
        edit_y + 15,
        pal.text,
        &fit_line(&tab.edit_buf, input_w.saturating_sub(16)),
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
    let ide_meta = state.ide_meta_line();
    let meta_w = ((ide_meta.chars().count() as u64) * 8 + 12).min(cw / 2);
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
