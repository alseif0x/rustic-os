// SPDX-License-Identifier: Apache-2.0
//! Semantic tree and coalesced ANSI/VT100 256-color/TrueColor display-list encoder for
//! `/bin/desktop-term.elf`.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::Value;

use crate::vt100::{Cell, DEFAULT_BG, Vt100Screen};

use super::{
    BG_COLOR, CHAR_WIDTH, CURSOR_COLOR, DIVIDER_COLOR, HEADER_BANNER, HEADER_BG_COLOR,
    HEADER_HEIGHT, HEADER_TEXT_COLOR, INPUT_TEXT_COLOR, LINE_HEIGHT, OUTPUT_TEXT_COLOR,
    OUTPUT_TOP_Y, PROMPT_NODE_ID, PROMPT_PREFIX, PROMPT_TEXT_COLOR, TermState,
};

/// Upper bound on total draw commands emitted in a single `ui.set_scene` packet so colorful
/// 256-color/TrueColor frames stay comfortably inside `RBusClient`'s 32 KiB wire budget.
const MAX_SCENE_CMDS: usize = 260;

fn semantic_node(
    id: u64,
    role: &str,
    name: &str,
    text: &str,
    focused: bool,
    bounds: (u64, u64, u64, u64),
    children: Vec<Value>,
) -> Value {
    Value::Map(vec![
        (String::from("id"), Value::U64(id)),
        (String::from("role"), Value::Str(String::from(role))),
        (String::from("name"), Value::Str(String::from(name))),
        (String::from("text"), Value::Str(String::from(text))),
        (String::from("value"), Value::Str(String::new())),
        (String::from("href"), Value::Str(String::new())),
        (String::from("focused"), Value::Bool(focused)),
        (String::from("x"), Value::U64(bounds.0)),
        (String::from("y"), Value::U64(bounds.1)),
        (String::from("w"), Value::U64(bounds.2)),
        (String::from("h"), Value::U64(bounds.3)),
        (String::from("actions"), Value::List(Vec::new())),
        (String::from("children"), Value::List(children)),
    ])
}

fn cmd_fill_rect(x: u64, y: u64, w: u64, h: u64, color: u32) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("fill_rect"))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("w"), Value::U64(w)),
        (String::from("h"), Value::U64(h)),
        (String::from("color"), Value::U64(u64::from(color))),
    ])
}

fn cmd_text(x: u64, y: u64, color: u32, text: &str) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("text_mono"))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("color"), Value::U64(u64::from(color))),
        (String::from("text"), Value::Str(String::from(text))),
    ])
}

/// Emits coalesced colored spans (`fill_rect` for non-default backgrounds, `text` for runs of
/// consecutive cells sharing `(fg, bg, underline)`, plus underline bars) for one terminal row.
fn emit_row_spans(cells: &[Cell], y: u64, cmds: &mut Vec<Value>) {
    let mut col = 0usize;
    while col < cells.len() && cmds.len() + 3 < MAX_SCENE_CMDS {
        let (fg, bg) = cells[col].resolved_colors();
        let underline = cells[col].underline;

        // Skip runs of plain spaces with the default background color.
        if cells[col].ch == ' ' && bg == DEFAULT_BG && !underline {
            col += 1;
            continue;
        }

        let start = col;
        let mut run = String::new();
        while col < cells.len() {
            let (cfg, cbg) = cells[col].resolved_colors();
            if cfg != fg || cbg != bg || cells[col].underline != underline {
                break;
            }
            if cells[col].ch == ' ' && bg == DEFAULT_BG && !underline {
                // Keep single interior spaces inside a text span, stop on multi-space gap.
                let next_is_space = cells
                    .get(col + 1)
                    .is_none_or(|n| n.ch == ' ' && n.resolved_colors().1 == DEFAULT_BG);
                if next_is_space {
                    break;
                }
            }
            run.push(cells[col].ch);
            col += 1;
        }

        let span_cols = (col - start) as u64;
        if span_cols == 0 {
            continue;
        }
        let x = 8 + (start as u64) * u64::from(CHAR_WIDTH);
        let w = span_cols * u64::from(CHAR_WIDTH);
        if bg != DEFAULT_BG {
            cmds.push(cmd_fill_rect(x, y, w, u64::from(LINE_HEIGHT), bg));
        }
        if !run.trim().is_empty() {
            cmds.push(cmd_text(x, y, fg, &run));
        }
        if underline {
            cmds.push(cmd_fill_rect(x, y + u64::from(LINE_HEIGHT) - 2, w, 1, fg));
        }
    }
}

/// Renders one ANSI-styled shell line by feeding it into a 1-row [`Vt100Screen`].
fn emit_styled_line(styled: &str, max_cols: usize, y: u64, cmds: &mut Vec<Value>) {
    if !styled.contains('\x1b') {
        let color = if styled.starts_with(PROMPT_PREFIX) {
            PROMPT_TEXT_COLOR
        } else {
            OUTPUT_TEXT_COLOR
        };
        if !styled.is_empty() && cmds.len() < MAX_SCENE_CMDS {
            cmds.push(cmd_text(8, y, color, styled));
        }
        return;
    }
    let mut row_vt = Vt100Screen::new(max_cols.max(16), 4);
    row_vt.feed_str(styled);
    if let Some(cells) = row_vt.active_grid().first() {
        emit_row_spans(cells, y, cmds);
    }
}

pub(super) fn encode_scene(state: &TermState) -> (Vec<Value>, Vec<Value>) {
    if state.active_pty.is_some() {
        return encode_pty_vt_scene(state);
    }
    encode_shell_scene(state)
}

fn encode_pty_vt_scene(state: &TermState) -> (Vec<Value>, Vec<Value>) {
    let inner_w = u64::from(state.client_w.saturating_sub(16).max(CHAR_WIDTH));
    let rows = state.vt.rows();
    let cols = state.vt.cols();

    let mut child_ids = Vec::with_capacity(rows + 1);
    child_ids.push(Value::U64(1));
    for r in 0..rows {
        child_ids.push(Value::U64(2 + r as u64));
    }

    let mut nodes = Vec::with_capacity(rows + 2);
    nodes.push(semantic_node(
        0,
        "document",
        &state.title,
        "",
        false,
        (0, 0, u64::from(state.client_w), u64::from(state.client_h)),
        child_ids,
    ));

    let pty_label = match &state.active_pty {
        Some(p) => format!(
            "PTY #{} | {} | {}x{}{}",
            p.pty_id,
            p.program,
            cols,
            rows,
            if state.vt.alt_screen_active() {
                " [ALT]"
            } else {
                ""
            }
        ),
        None => state.title.clone(),
    };
    nodes.push(semantic_node(
        1,
        "heading",
        "banner",
        &pty_label,
        false,
        (8, 6, inner_w, u64::from(LINE_HEIGHT)),
        Vec::new(),
    ));

    let mut cmds = Vec::with_capacity(64);
    cmds.push(cmd_fill_rect(
        0,
        0,
        u64::from(state.client_w),
        u64::from(state.client_h),
        BG_COLOR,
    ));
    cmds.push(cmd_fill_rect(
        0,
        0,
        u64::from(state.client_w),
        u64::from(HEADER_HEIGHT),
        HEADER_BG_COLOR,
    ));
    cmds.push(cmd_fill_rect(
        0,
        u64::from(HEADER_HEIGHT),
        u64::from(state.client_w),
        1,
        DIVIDER_COLOR,
    ));
    cmds.push(cmd_text(8, 6, HEADER_TEXT_COLOR, &pty_label));

    let grid = state.vt.active_grid();
    for (r, cells) in grid.iter().enumerate() {
        let y = u64::from(OUTPUT_TOP_Y) + (r as u64) * u64::from(LINE_HEIGHT);
        let text = state.vt.row_text(r);
        let name = format!("line_{r}");
        let line_w = ((text.chars().count() as u64) * u64::from(CHAR_WIDTH))
            .clamp(u64::from(CHAR_WIDTH), inner_w);
        nodes.push(semantic_node(
            2 + r as u64,
            "paragraph",
            &name,
            &text,
            false,
            (8, y, line_w, u64::from(LINE_HEIGHT)),
            Vec::new(),
        ));
        emit_row_spans(cells, y, &mut cmds);
    }

    if state.vt.cursor_visible() && cmds.len() + 2 <= MAX_SCENE_CMDS {
        let (cr, cc) = state.vt.cursor();
        let cx = 8 + (cc as u64) * u64::from(CHAR_WIDTH);
        let cy = u64::from(OUTPUT_TOP_Y) + (cr as u64) * u64::from(LINE_HEIGHT);
        cmds.push(cmd_fill_rect(
            cx,
            cy,
            u64::from(CHAR_WIDTH),
            u64::from(LINE_HEIGHT),
            CURSOR_COLOR,
        ));
        let under = state.vt.cell(cr, cc).ch;
        if under != ' ' {
            let mut s = String::new();
            s.push(under);
            cmds.push(cmd_text(cx, cy, BG_COLOR, &s));
        }
    }

    (nodes, cmds)
}

fn encode_shell_scene(state: &TermState) -> (Vec<Value>, Vec<Value>) {
    let visible = state.visible_lines();
    let visible_ansi = state.visible_ansi_lines();
    let inner_w = u64::from(state.client_w.saturating_sub(16).max(CHAR_WIDTH));
    let max_cols = ((state.client_w.saturating_sub(16)) / CHAR_WIDTH).max(16) as usize;

    let mut child_ids = Vec::with_capacity(visible.len() + 2);
    child_ids.push(Value::U64(1));
    for idx in 0..visible.len() {
        child_ids.push(Value::U64(2 + idx as u64));
    }
    child_ids.push(Value::U64(PROMPT_NODE_ID));

    let mut nodes = Vec::with_capacity(visible.len() + 3);
    nodes.push(semantic_node(
        0,
        "document",
        &state.title,
        "",
        false,
        (0, 0, u64::from(state.client_w), u64::from(state.client_h)),
        child_ids,
    ));
    nodes.push(semantic_node(
        1,
        "heading",
        "banner",
        &state.title,
        false,
        (8, 6, inner_w, u64::from(LINE_HEIGHT)),
        Vec::new(),
    ));

    let mut cmds = Vec::with_capacity(visible.len() + 12);
    cmds.push(cmd_fill_rect(
        0,
        0,
        u64::from(state.client_w),
        u64::from(state.client_h),
        BG_COLOR,
    ));
    cmds.push(cmd_fill_rect(
        0,
        0,
        u64::from(state.client_w),
        u64::from(HEADER_HEIGHT),
        HEADER_BG_COLOR,
    ));
    cmds.push(cmd_fill_rect(
        0,
        u64::from(HEADER_HEIGHT),
        u64::from(state.client_w),
        1,
        DIVIDER_COLOR,
    ));
    let banner = format!("{HEADER_BANNER} [{}x{}]", state.vt.cols(), state.vt.rows());
    let max_hdr = max_cols.saturating_sub(1);
    let hdr_fit: String = banner.chars().take(max_hdr).collect();
    cmds.push(cmd_text(8, 6, HEADER_TEXT_COLOR, &hdr_fit));

    for (idx, line) in visible.iter().enumerate() {
        let y = u64::from(OUTPUT_TOP_Y) + (idx as u64) * u64::from(LINE_HEIGHT);
        let line_w = ((line.chars().count() as u64) * u64::from(CHAR_WIDTH))
            .clamp(u64::from(CHAR_WIDTH), inner_w);
        let name = format!("line_{idx}");
        nodes.push(semantic_node(
            2 + idx as u64,
            "paragraph",
            &name,
            line,
            false,
            (8, y, line_w, u64::from(LINE_HEIGHT)),
            Vec::new(),
        ));
        let styled = visible_ansi.get(idx).map(String::as_str).unwrap_or(line);
        emit_styled_line(styled, max_cols, y, &mut cmds);
    }

    let prompt_y = u64::from(OUTPUT_TOP_Y) + (visible.len() as u64) * u64::from(LINE_HEIGHT);
    let prompt_text = format!("{PROMPT_PREFIX}{}", state.input_buf);
    let prompt_w = ((prompt_text.chars().count() as u64) * u64::from(CHAR_WIDTH))
        .clamp(u64::from(CHAR_WIDTH), inner_w);
    nodes.push(semantic_node(
        PROMPT_NODE_ID,
        "paragraph",
        "prompt",
        &prompt_text,
        true,
        (8, prompt_y, prompt_w, u64::from(LINE_HEIGHT)),
        Vec::new(),
    ));

    cmds.push(cmd_text(8, prompt_y, PROMPT_TEXT_COLOR, PROMPT_PREFIX));
    let input_x = 8 + (PROMPT_PREFIX.len() as u64) * u64::from(CHAR_WIDTH);
    if !state.input_buf.is_empty() {
        cmds.push(cmd_text(
            input_x,
            prompt_y,
            INPUT_TEXT_COLOR,
            &state.input_buf,
        ));
    }
    let cursor_x = input_x + (state.input_buf.chars().count() as u64) * u64::from(CHAR_WIDTH);
    cmds.push(cmd_text(cursor_x, prompt_y, CURSOR_COLOR, "_"));

    // Right-edge visual scrollbar whenever scrollback exceeds visible rows.
    let cap = state.max_visible_lines();
    if state.output_lines.len() > cap && state.client_w > 24 && state.client_h > HEADER_HEIGHT + 24
    {
        let track_x = u64::from(state.client_w.saturating_sub(9));
        let track_y = u64::from(HEADER_HEIGHT + 3);
        let track_h = u64::from(state.client_h.saturating_sub(HEADER_HEIGHT + 6));
        cmds.push(cmd_fill_rect(track_x, track_y, 7, track_h, HEADER_BG_COLOR));
        let max_off = state.output_lines.len().saturating_sub(cap).max(1) as u64;
        let off = (state.scroll_offset.min(max_off as usize)) as u64;
        let thumb_h = ((track_h * (cap as u64)) / (state.output_lines.len() as u64))
            .max(18)
            .min(track_h);
        let pos_from_top = max_off.saturating_sub(off);
        let thumb_y = track_y + ((track_h.saturating_sub(thumb_h)) * pos_from_top) / max_off;
        cmds.push(cmd_fill_rect(
            track_x + 1,
            thumb_y,
            5,
            thumb_h,
            DIVIDER_COLOR,
        ));
    }

    (nodes, cmds)
}
