// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 semantic tree and coalesced ANSI/VT100 256-color/TrueColor display-list
//! encoder for `/bin/desktop-term.elf`.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::{
    rbus::Value,
    ui_kit::{FAMILY_SANS, ThemePalette, WEIGHT_BOLD, center_text_y, icon},
};

use crate::vt100::{Cell, DEFAULT_BG, DEFAULT_FG, Vt100Screen};

use super::{
    CHAR_WIDTH, LINE_HEIGHT, PROMPT_NODE_ID, PROMPT_PREFIX, PTY_STRIP_HEIGHT, PTY_TOP_Y,
    SHELL_TOP_Y, TermState, selection,
};

/// Upper bound on total draw commands emitted in a single `ui.set_scene` packet so colorful
/// 256-color/TrueColor frames stay comfortably inside `RBusClient`'s 32 KiB wire budget.
const MAX_SCENE_CMDS: usize = 260;

struct TermColors {
    canvas_bg: u32,
    output_fg: u32,
    input_fg: u32,
    prompt_fg: u32,
    cursor_fg: u32,
    track_bg: u32,
    thumb_bg: u32,
    pal: ThemePalette,
}

impl TermColors {
    fn from_state(state: &TermState) -> Self {
        let pal = state.shell_theme.palette();
        if pal.dark {
            Self {
                canvas_bg: super::BG_COLOR,
                output_fg: super::OUTPUT_TEXT_COLOR,
                input_fg: super::INPUT_TEXT_COLOR,
                prompt_fg: pal.accent,
                cursor_fg: pal.accent,
                track_bg: pal.bg_surface,
                thumb_bg: pal.border_strong,
                pal,
            }
        } else {
            Self {
                canvas_bg: 0xFFF8_FAFC, // Alabaster Mist canvas
                output_fg: 0xFF0F_172A, // Slate-900
                input_fg: 0xFF0F_172A,
                prompt_fg: pal.accent,
                cursor_fg: pal.accent,
                track_bg: pal.bg_elevated,
                thumb_bg: pal.border_strong,
                pal,
            }
        }
    }
}

fn semantic_document_node(
    title: &str,
    bounds: (u64, u64, u64, u64),
    children: Vec<Value>,
) -> Value {
    Value::Map(vec![
        (String::from("id"), Value::U64(0)),
        (String::from("role"), Value::Str(String::from("document"))),
        (String::from("name"), Value::Str(String::from(title))),
        (String::from("text"), Value::Str(String::new())),
        (String::from("value"), Value::Str(String::new())),
        (String::from("href"), Value::Str(String::new())),
        (String::from("focused"), Value::Bool(false)),
        (String::from("x"), Value::U64(bounds.0)),
        (String::from("y"), Value::U64(bounds.1)),
        (String::from("w"), Value::U64(bounds.2)),
        (String::from("h"), Value::U64(bounds.3)),
        (
            String::from("actions"),
            Value::List(vec![
                Value::Str(String::from("focus")),
                Value::Str(String::from("click")),
                Value::Str(String::from("drag")),
            ]),
        ),
        (String::from("children"), Value::List(children)),
    ])
}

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
        (String::from("weight"), Value::U64(weight)),
        (String::from("family"), Value::U64(family)),
        (String::from("color"), Value::U64(u64::from(color))),
        (String::from("text"), Value::Str(String::from(text))),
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

/// Emits coalesced colored spans (`fill_rect` for non-default backgrounds, `text_mono` for runs of
/// consecutive cells sharing `(fg, bg, underline)`, plus underline bars) for one terminal row.
fn emit_row_spans(cells: &[Cell], y: u64, tc: &TermColors, cmds: &mut Vec<Value>) {
    let mut col = 0usize;
    while col < cells.len() && cmds.len() + 3 < MAX_SCENE_CMDS {
        let (fg, bg) = cells[col].resolved_colors();
        let underline = cells[col].underline;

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
        let resolved_fg = if fg == DEFAULT_FG { tc.output_fg } else { fg };
        if bg != DEFAULT_BG {
            cmds.push(cmd_fill_rect(x, y, w, u64::from(LINE_HEIGHT), bg));
        }
        if !run.trim().is_empty() {
            cmds.push(cmd_text(x, y, resolved_fg, &run));
        }
        if underline {
            cmds.push(cmd_fill_rect(
                x,
                y + u64::from(LINE_HEIGHT) - 2,
                w,
                1,
                resolved_fg,
            ));
        }
    }
}

/// Renders one ANSI-styled shell line by feeding it into a 1-row [`Vt100Screen`].
fn emit_styled_line(styled: &str, max_cols: usize, y: u64, tc: &TermColors, cmds: &mut Vec<Value>) {
    if !styled.contains('\x1b') {
        if let Some(rest) = styled.strip_prefix(PROMPT_PREFIX) {
            if cmds.len() + 2 <= MAX_SCENE_CMDS {
                let prefix_len = PROMPT_PREFIX.chars().count();
                let prefix_fit: String = PROMPT_PREFIX.chars().take(max_cols).collect();
                cmds.push(cmd_text(8, y, tc.prompt_fg, &prefix_fit));
                let rest_cap = max_cols.saturating_sub(prefix_len);
                if !rest.is_empty() && rest_cap > 0 {
                    let rest_fit: String = rest.chars().take(rest_cap).collect();
                    let rx = 8 + (prefix_len as u64) * u64::from(CHAR_WIDTH);
                    cmds.push(cmd_text(rx, y, tc.input_fg, &rest_fit));
                }
            }
        } else if !styled.is_empty() && cmds.len() < MAX_SCENE_CMDS {
            let fit: String = styled.chars().take(max_cols).collect();
            cmds.push(cmd_text(8, y, tc.output_fg, &fit));
        }
        return;
    }
    let mut row_vt = Vt100Screen::new(max_cols.max(16), 4);
    row_vt.feed_str(styled);
    if let Some(cells) = row_vt.active_grid().first() {
        emit_row_spans(cells, y, tc, cmds);
    }
}

pub(super) fn encode_scene(state: &TermState) -> (Vec<Value>, Vec<Value>) {
    if state.active_pty.is_some() {
        return encode_pty_vt_scene(state);
    }
    encode_shell_scene(state)
}

fn encode_pty_vt_scene(state: &TermState) -> (Vec<Value>, Vec<Value>) {
    let tc = TermColors::from_state(state);
    let inner_w = u64::from(state.client_w.saturating_sub(16).max(CHAR_WIDTH));
    let rows = state.vt.rows();
    let cols = state.vt.cols();

    let mut child_ids = Vec::with_capacity(rows + 1);
    child_ids.push(Value::U64(1));
    for r in 0..rows {
        child_ids.push(Value::U64(2 + r as u64));
    }

    let mut nodes = Vec::with_capacity(rows + 6);
    nodes.push(Value::Null); // placeholder for root document node 0 once menu children are known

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
        (
            6,
            4,
            u64::from(state.client_w.saturating_sub(12)),
            u64::from(PTY_STRIP_HEIGHT),
        ),
        Vec::new(),
    ));

    let mut cmds = Vec::with_capacity(64);
    cmds.push(cmd_fill_rect(
        0,
        0,
        u64::from(state.client_w),
        u64::from(state.client_h),
        tc.canvas_bg,
    ));

    // Sleek slim 22px rounded accent PTY status strip.
    let strip_w = u64::from(state.client_w.saturating_sub(12).max(40));
    let strip_h = u64::from(PTY_STRIP_HEIGHT);
    cmds.push(cmd_rounded_rect(
        6,
        4,
        strip_w,
        strip_h,
        7,
        tc.pal.accent_soft,
    ));
    cmds.push(cmd_rounded_border(
        6,
        4,
        strip_w,
        strip_h,
        7,
        1,
        tc.pal.accent,
    ));
    cmds.push(cmd_icon(14, 9, 12, icon::TERMINAL, tc.pal.accent));
    cmds.push(cmd_text_px(
        32,
        center_text_y(4, strip_h, 11),
        11,
        WEIGHT_BOLD,
        FAMILY_SANS,
        tc.pal.text_primary,
        &pty_label,
    ));

    let grid = state.vt.active_grid();
    for (r, cells) in grid.iter().enumerate() {
        let y = u64::from(PTY_TOP_Y) + (r as u64) * u64::from(LINE_HEIGHT);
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
        selection::emit_row_selection_bg(
            state.selection,
            r,
            text.chars().count(),
            y,
            &tc.pal,
            &mut cmds,
        );
        emit_row_spans(cells, y, &tc, &mut cmds);
    }

    if state.vt.cursor_visible() && cmds.len() + 2 <= MAX_SCENE_CMDS {
        let (cr, cc) = state.vt.cursor();
        let cx = 8 + (cc as u64) * u64::from(CHAR_WIDTH);
        let cy = u64::from(PTY_TOP_Y) + (cr as u64) * u64::from(LINE_HEIGHT);
        cmds.push(cmd_fill_rect(
            cx,
            cy,
            u64::from(CHAR_WIDTH),
            u64::from(LINE_HEIGHT),
            tc.cursor_fg,
        ));
        let under = state.vt.cell(cr, cc).ch;
        if under != ' ' {
            let mut s = String::new();
            s.push(under);
            cmds.push(cmd_text(cx, cy, tc.canvas_bg, &s));
        }
    }

    if let Some(menu) = state.context_menu {
        selection::emit_context_menu_overlay(menu, &tc.pal, &mut nodes, &mut child_ids, &mut cmds);
    }
    nodes[0] = semantic_document_node(
        &state.title,
        (0, 0, u64::from(state.client_w), u64::from(state.client_h)),
        child_ids,
    );

    (nodes, cmds)
}

fn encode_shell_scene(state: &TermState) -> (Vec<Value>, Vec<Value>) {
    let tc = TermColors::from_state(state);
    let visible = state.visible_lines();
    let visible_ansi = state.visible_ansi_lines();
    let inner_w = u64::from(state.client_w.saturating_sub(20).max(CHAR_WIDTH));
    let max_cols = state.max_cols();

    let mut child_ids = Vec::with_capacity(visible.len() + 2);
    child_ids.push(Value::U64(1));
    for idx in 0..visible.len() {
        child_ids.push(Value::U64(2 + idx as u64));
    }
    child_ids.push(Value::U64(PROMPT_NODE_ID));

    let mut nodes = Vec::with_capacity(visible.len() + 7);
    nodes.push(Value::Null); // placeholder for root document node 0 once menu children are known
    // Preserve semantic node id=1 name="banner" for accessibility/test contracts while keeping
    // the visual canvas completely clean (zero bulky internal titlebar/divider chrome).
    nodes.push(semantic_node(
        1,
        "heading",
        "banner",
        &state.title,
        false,
        (8, 0, inner_w, u64::from(SHELL_TOP_Y)),
        Vec::new(),
    ));

    let mut cmds = Vec::with_capacity(visible.len() + 8);
    cmds.push(cmd_fill_rect(
        0,
        0,
        u64::from(state.client_w),
        u64::from(state.client_h),
        tc.canvas_bg,
    ));

    for (idx, line) in visible.iter().enumerate() {
        let y = u64::from(SHELL_TOP_Y) + (idx as u64) * u64::from(LINE_HEIGHT);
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
        selection::emit_row_selection_bg(
            state.selection,
            idx,
            line.chars().count(),
            y,
            &tc.pal,
            &mut cmds,
        );
        let styled = visible_ansi.get(idx).map(String::as_str).unwrap_or(line);
        emit_styled_line(styled, max_cols, y, &tc, &mut cmds);
    }

    let prompt_y = u64::from(SHELL_TOP_Y) + (visible.len() as u64) * u64::from(LINE_HEIGHT);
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

    selection::emit_row_selection_bg(
        state.selection,
        visible.len(),
        prompt_text.chars().count(),
        prompt_y,
        &tc.pal,
        &mut cmds,
    );
    let prefix_cols = PROMPT_PREFIX.chars().count();
    let prefix_fit: String = PROMPT_PREFIX.chars().take(max_cols).collect();
    cmds.push(cmd_text(8, prompt_y, tc.prompt_fg, &prefix_fit));
    let input_x = 8 + (prefix_cols as u64) * u64::from(CHAR_WIDTH);
    let avail_input_cols = max_cols.saturating_sub(prefix_cols + 1).max(1);
    let input_chars: Vec<char> = state.input_buf.chars().collect();
    let cursor_col = state.cursor_pos.min(input_chars.len());
    let scroll_x = cursor_col.saturating_sub(avail_input_cols);
    let end_x = (scroll_x + avail_input_cols).min(input_chars.len());
    if scroll_x < end_x {
        let visible_input: String = input_chars[scroll_x..end_x].iter().collect();
        cmds.push(cmd_text(input_x, prompt_y, tc.input_fg, &visible_input));
    }
    let cursor_vis_col = cursor_col.saturating_sub(scroll_x).min(avail_input_cols) as u64;
    let cursor_x = input_x + cursor_vis_col * u64::from(CHAR_WIDTH);
    if cursor_x + u64::from(CHAR_WIDTH) <= u64::from(state.client_w) {
        cmds.push(cmd_text(cursor_x, prompt_y, tc.cursor_fg, "_"));
    }

    // Sleek rounded right-edge scrollbar whenever scrollback exceeds visible rows.
    let cap = state.max_visible_lines();
    if state.output_lines.len() > cap && state.client_w > 24 && state.client_h > SHELL_TOP_Y + 24 {
        let track_x = u64::from(state.client_w.saturating_sub(9));
        let track_y = u64::from(SHELL_TOP_Y);
        let track_h = u64::from(state.client_h.saturating_sub(SHELL_TOP_Y * 2));
        cmds.push(cmd_rounded_rect(
            track_x,
            track_y,
            6,
            track_h,
            3,
            tc.track_bg,
        ));
        let max_off = state.output_lines.len().saturating_sub(cap).max(1) as u64;
        let off = (state.scroll_offset.min(max_off as usize)) as u64;
        let thumb_h = ((track_h * (cap as u64)) / (state.output_lines.len() as u64))
            .max(18)
            .min(track_h);
        let pos_from_top = max_off.saturating_sub(off);
        let thumb_y = track_y + ((track_h.saturating_sub(thumb_h)) * pos_from_top) / max_off;
        cmds.push(cmd_rounded_rect(
            track_x + 1,
            thumb_y,
            4,
            thumb_h,
            2,
            tc.thumb_bg,
        ));
    }

    if let Some(menu) = state.context_menu {
        selection::emit_context_menu_overlay(menu, &tc.pal, &mut nodes, &mut child_ids, &mut cmds);
    }
    nodes[0] = semantic_document_node(
        &state.title,
        (0, 0, u64::from(state.client_w), u64::from(state.client_h)),
        child_ids,
    );

    (nodes, cmds)
}
