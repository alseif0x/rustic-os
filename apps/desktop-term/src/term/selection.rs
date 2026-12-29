// SPDX-License-Identifier: Apache-2.0
//! Mouse text selection and right-click Copy/Paste context menu for `/bin/desktop-term.elf`.

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::{
    rbus::Value,
    ui_kit::{FAMILY_SANS, ThemePalette, WEIGHT_MEDIUM, center_text_y},
};

use super::{
    CHAR_WIDTH, LINE_HEIGHT, PROMPT_PREFIX, PTY_TOP_Y, SHELL_TOP_Y, TermBus, TermState,
    pty_write_master, ui_request,
};

/// Semantic node IDs for the terminal right-click context menu buttons.
pub const CTX_MENU_COPY: u64 = 900;
pub const CTX_MENU_PASTE: u64 = 901;
pub const CTX_MENU_SELECT_ALL: u64 = 902;
pub const CTX_MENU_CLEAR: u64 = 903;

const CTX_MENU_W: u64 = 172;
const CTX_MENU_ITEM_H: u64 = 28;
const CTX_MENU_PAD: u64 = 6;
const CTX_MENU_ITEMS: [(&str, u64); 4] = [
    ("Copiar (Ctrl+C)", CTX_MENU_COPY),
    ("Pegar (Ctrl+V)", CTX_MENU_PASTE),
    ("Seleccionar todo", CTX_MENU_SELECT_ALL),
    ("Limpiar consola", CTX_MENU_CLEAR),
];

/// Active character-grid text selection in visible terminal rows/columns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TermSelection {
    pub anchor: (usize, usize),
    pub focus: (usize, usize),
}

impl TermSelection {
    /// Returns ordered `((start_row, start_col), (end_row, end_col))` endpoints.
    pub fn normalized(&self) -> ((usize, usize), (usize, usize)) {
        if self.anchor <= self.focus {
            (self.anchor, self.focus)
        } else {
            (self.focus, self.anchor)
        }
    }

    /// Returns `true` when at least one character cell is selected.
    pub fn is_non_empty(&self) -> bool {
        self.anchor != self.focus
    }

    /// Returns the highlighted half-open column range `(start_col, end_col)` on visible `row`.
    pub fn row_col_range(&self, row: usize, row_cols: usize) -> Option<(usize, usize)> {
        if !self.is_non_empty() {
            return None;
        }
        let ((r0, c0), (r1, c1)) = self.normalized();
        if row < r0 || row > r1 {
            return None;
        }
        let max_c = row_cols.max(1);
        let start = if row == r0 { c0.min(max_c) } else { 0 };
        let end = if row == r1 { c1.min(max_c) } else { max_c };
        (end > start).then_some((start, end))
    }
}

/// Floating right-click context menu positioned inside the terminal client surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TermContextMenu {
    pub x: u64,
    pub y: u64,
    pub w: u64,
    pub h: u64,
}

impl TermContextMenu {
    pub fn at(cx: i32, cy: i32, client_w: u32, client_h: u32) -> Self {
        let w = CTX_MENU_W.min(u64::from(client_w.saturating_sub(8)).max(120));
        let h = CTX_MENU_PAD * 2 + (CTX_MENU_ITEMS.len() as u64) * CTX_MENU_ITEM_H;
        let max_x = u64::from(client_w).saturating_sub(w + 4);
        let max_y = u64::from(client_h).saturating_sub(h + 4);
        let x = (cx.max(4) as u64).min(max_x);
        let y = (cy.max(4) as u64).min(max_y);
        Self { x, y, w, h }
    }
}

pub(super) fn parse_xy_arg(arg: &str) -> Option<(i32, i32, bool)> {
    let mut parts = arg.split(',');
    let cx = parts.next()?.trim().parse::<i32>().ok()?;
    let cy = parts.next()?.trim().parse::<i32>().ok()?;
    let shift = parts
        .next()
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("shift"));
    Some((cx, cy, shift))
}

fn visible_grid_rows(state: &TermState) -> Vec<String> {
    if state.has_active_pty() {
        let rows = state.vt.rows();
        (0..rows).map(|r| state.vt.row_text(r)).collect()
    } else {
        let mut rows: Vec<String> = state.visible_lines().to_vec();
        rows.push(format!("{PROMPT_PREFIX}{}", state.input_buf));
        rows
    }
}

fn top_y_for(state: &TermState) -> u32 {
    if state.has_active_pty() {
        PTY_TOP_Y
    } else {
        SHELL_TOP_Y
    }
}

pub(super) fn pixel_to_cell(state: &TermState, cx: i32, cy: i32) -> (usize, usize) {
    let rows = visible_grid_rows(state);
    let max_row = rows.len().saturating_sub(1);
    let top = top_y_for(state) as i32;
    let rel_y = cy.saturating_sub(top).max(0) as u32;
    let row = ((rel_y / LINE_HEIGHT) as usize).min(max_row);
    let rel_x = cx.saturating_sub(8).max(0) as u32;
    let col = ((rel_x + CHAR_WIDTH / 2) / CHAR_WIDTH) as usize;
    let row_len = rows.get(row).map_or(0, |s| s.chars().count());
    (row, col.min(row_len))
}

/// Extracts the currently selected text from visible shell output/prompt or active VT100 PTY.
pub fn extract_selected_text(state: &TermState) -> String {
    let Some(sel) = state.selection else {
        return String::new();
    };
    if !sel.is_non_empty() {
        return String::new();
    }
    let rows = visible_grid_rows(state);
    let ((r0, c0), (r1, c1)) = sel.normalized();
    let mut out = String::new();
    for (r, line) in rows
        .iter()
        .enumerate()
        .skip(r0)
        .take(r1.saturating_sub(r0) + 1)
    {
        if r > r0 {
            out.push('\n');
        }
        let chars: Vec<char> = line.chars().collect();
        let start = if r == r0 { c0.min(chars.len()) } else { 0 };
        let end = if r == r1 {
            c1.min(chars.len())
        } else {
            chars.len()
        };
        if start < end {
            let slice: String = chars[start..end].iter().collect();
            if r1 > r0 {
                out.push_str(slice.trim_end());
            } else {
                out.push_str(&slice);
            }
        }
    }
    out
}

pub(super) fn select_all(state: &mut TermState) {
    let rows = visible_grid_rows(state);
    if rows.is_empty() {
        state.selection = None;
        return;
    }
    let last_row = rows.len() - 1;
    let last_col = rows[last_row].chars().count();
    state.selection = Some(TermSelection {
        anchor: (0, 0),
        focus: (last_row, last_col),
    });
}

fn copy_to_clipboard(state: &TermState, bus: &mut impl TermBus) {
    let text = state.copy_text();
    if !text.is_empty() {
        let _ = bus.call(&ui_request(
            "clipboard_set",
            vec![(String::from("text"), Value::Str(text))],
        ));
    }
}

fn paste_from_clipboard(state: &mut TermState, bus: &mut impl TermBus) -> bool {
    let Ok(resp) = bus.call(&ui_request("clipboard_get", Vec::new())) else {
        return false;
    };
    if resp.status.is_err() {
        return false;
    }
    let Some(text) = resp.payload.get("text").and_then(Value::as_str) else {
        return false;
    };
    if text.is_empty() {
        return false;
    }
    if let Some(pty) = state.active_pty.clone() {
        let _ = pty_write_master(bus, pty.pty_id, text.as_bytes());
        true
    } else {
        state.paste_text(text)
    }
}

/// Handles left-click events on either context menu buttons or the terminal canvas.
pub(super) fn handle_click(
    state: &mut TermState,
    node_id: u64,
    arg: &str,
    bus: &mut impl TermBus,
) -> bool {
    match node_id {
        CTX_MENU_COPY => {
            copy_to_clipboard(state, bus);
            state.context_menu = None;
            state.selection = None;
            return true;
        }
        CTX_MENU_PASTE => {
            state.context_menu = None;
            state.selection = None;
            let _ = paste_from_clipboard(state, bus);
            return true;
        }
        CTX_MENU_SELECT_ALL => {
            state.context_menu = None;
            select_all(state);
            return true;
        }
        CTX_MENU_CLEAR => {
            state.context_menu = None;
            state.selection = None;
            if !state.has_active_pty() {
                state.output_lines.clear();
                state.raw_ansi_lines.clear();
                state.vt.clear_all();
                state.scroll_offset = 0;
            }
            return true;
        }
        _ => {}
    }

    let had_overlay = state.context_menu.take().is_some();
    let had_sel = state.selection.is_some_and(|s| s.is_non_empty());
    if let Some((cx, cy, shift)) = parse_xy_arg(arg) {
        let cell = pixel_to_cell(state, cx, cy);
        if shift && let Some(prev) = state.selection {
            state.selection = Some(TermSelection {
                anchor: prev.anchor,
                focus: cell,
            });
            return true;
        }
        state.selection = Some(TermSelection {
            anchor: cell,
            focus: cell,
        });
        return had_overlay || had_sel;
    }
    state.selection = None;
    had_overlay || had_sel
}

/// Handles mouse drag events extending the active terminal text selection.
pub(super) fn handle_drag(state: &mut TermState, arg: &str) -> bool {
    let Some((cx, cy, _)) = parse_xy_arg(arg) else {
        return false;
    };
    state.context_menu = None;
    let cell = pixel_to_cell(state, cx, cy);
    let anchor = state.selection.map_or(cell, |s| s.anchor);
    let next = TermSelection {
        anchor,
        focus: cell,
    };
    if state.selection == Some(next) {
        return false;
    }
    state.selection = Some(next);
    true
}

/// Handles right-click inside the terminal window, opening the Copy/Paste context menu.
pub(super) fn handle_context_menu(state: &mut TermState, arg: &str) -> bool {
    let (cx, cy) = parse_xy_arg(arg).map_or((24, 24), |(x, y, _)| (x, y));
    state.context_menu = Some(TermContextMenu::at(cx, cy, state.client_w, state.client_h));
    true
}

/// Handles `Ctrl+C` (`clipboard_copy`): copies active mouse selection if non-empty,
/// forwards `0x03` (`SIGINT`) to an active PTY child, or falls back to `state.copy_text()`.
pub(super) fn handle_clipboard_copy<B: TermBus>(state: &mut TermState, bus: &mut B) -> bool {
    let selected = extract_selected_text(state);
    if !selected.is_empty() {
        let _ = bus.call(&ui_request(
            "clipboard_set",
            vec![(String::from("text"), Value::Str(selected))],
        ));
        state.selection = None;
        return true;
    }
    if let Some(pty) = state.active_pty.clone() {
        let _ = pty_write_master(bus, pty.pty_id, &[0x03]);
        return false;
    }
    let text = state.copy_text();
    if !text.is_empty() {
        let _ = bus.call(&ui_request(
            "clipboard_set",
            vec![(String::from("text"), Value::Str(text))],
        ));
    }
    false
}

/// Appends selection highlight rectangles behind text for one visible row.
pub(super) fn emit_row_selection_bg(
    selection: Option<TermSelection>,
    row: usize,
    row_cols: usize,
    y: u64,
    pal: &ThemePalette,
    cmds: &mut Vec<Value>,
) {
    let Some((c0, c1)) = selection.and_then(|s| s.row_col_range(row, row_cols)) else {
        return;
    };
    let x = 8 + (c0 as u64) * u64::from(CHAR_WIDTH);
    let w = ((c1 - c0) as u64) * u64::from(CHAR_WIDTH);
    let highlight = if pal.dark {
        0xFF28_4A7A
    } else {
        pal.accent_soft
    };
    cmds.push(Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("fill_rect"))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("w"), Value::U64(w)),
        (String::from("h"), Value::U64(u64::from(LINE_HEIGHT))),
        (String::from("color"), Value::U64(u64::from(highlight))),
    ]));
}

/// Appends the floating right-click Copy/Paste context menu and its clickable semantic buttons.
pub(super) fn emit_context_menu_overlay(
    menu: TermContextMenu,
    pal: &ThemePalette,
    nodes: &mut Vec<Value>,
    child_ids: &mut Vec<Value>,
    cmds: &mut Vec<Value>,
) {
    let bg = if pal.dark {
        pal.bg_elevated
    } else {
        pal.bg_surface
    };
    cmds.push(Value::Map(vec![
        (
            String::from("kind"),
            Value::Str(String::from("rounded_rect")),
        ),
        (String::from("x"), Value::U64(menu.x)),
        (String::from("y"), Value::U64(menu.y)),
        (String::from("w"), Value::U64(menu.w)),
        (String::from("h"), Value::U64(menu.h)),
        (String::from("radius"), Value::U64(10)),
        (String::from("color"), Value::U64(u64::from(bg))),
    ]));
    cmds.push(Value::Map(vec![
        (
            String::from("kind"),
            Value::Str(String::from("rounded_border")),
        ),
        (String::from("x"), Value::U64(menu.x)),
        (String::from("y"), Value::U64(menu.y)),
        (String::from("w"), Value::U64(menu.w)),
        (String::from("h"), Value::U64(menu.h)),
        (String::from("radius"), Value::U64(10)),
        (String::from("thickness"), Value::U64(1)),
        (
            String::from("color"),
            Value::U64(u64::from(pal.border_strong)),
        ),
    ]));

    for (idx, &(label, nid)) in CTX_MENU_ITEMS.iter().enumerate() {
        let iy = menu.y + CTX_MENU_PAD + (idx as u64) * CTX_MENU_ITEM_H;
        if idx > 0 {
            cmds.push(Value::Map(vec![
                (String::from("kind"), Value::Str(String::from("fill_rect"))),
                (String::from("x"), Value::U64(menu.x + 8)),
                (String::from("y"), Value::U64(iy)),
                (String::from("w"), Value::U64(menu.w.saturating_sub(16))),
                (String::from("h"), Value::U64(1)),
                (
                    String::from("color"),
                    Value::U64(u64::from(pal.border_subtle)),
                ),
            ]));
        }
        cmds.push(Value::Map(vec![
            (String::from("kind"), Value::Str(String::from("text_px"))),
            (String::from("x"), Value::U64(menu.x + 12)),
            (
                String::from("y"),
                Value::U64(center_text_y(iy, CTX_MENU_ITEM_H, 12)),
            ),
            (String::from("px_size"), Value::U64(12)),
            (String::from("weight"), Value::U64(WEIGHT_MEDIUM)),
            (String::from("family"), Value::U64(FAMILY_SANS)),
            (
                String::from("color"),
                Value::U64(u64::from(pal.text_primary)),
            ),
            (String::from("text"), Value::Str(String::from(label))),
        ]));
        child_ids.push(Value::U64(nid));
        nodes.push(Value::Map(vec![
            (String::from("id"), Value::U64(nid)),
            (String::from("role"), Value::Str(String::from("button"))),
            (String::from("name"), Value::Str(String::from(label))),
            (String::from("text"), Value::Str(String::from(label))),
            (String::from("value"), Value::Str(String::new())),
            (String::from("href"), Value::Str(String::new())),
            (String::from("focused"), Value::Bool(false)),
            (String::from("x"), Value::U64(menu.x + 4)),
            (String::from("y"), Value::U64(iy)),
            (String::from("w"), Value::U64(menu.w.saturating_sub(8))),
            (String::from("h"), Value::U64(CTX_MENU_ITEM_H)),
            (
                String::from("actions"),
                Value::List(vec![
                    Value::Str(String::from("focus")),
                    Value::Str(String::from("click")),
                ]),
            ),
            (String::from("children"), Value::List(Vec::new())),
        ]));
    }
}
