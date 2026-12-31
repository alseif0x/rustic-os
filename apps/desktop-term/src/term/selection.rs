// SPDX-License-Identifier: Apache-2.0
//! Mouse text selection (click, drag, double-click word, triple-click line) and calm
//! Desktop v6 Copy/Paste context menu for `/bin/desktop-term.elf`.

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::{
    rbus::Value,
    ui_kit::{
        ContextMenu, ContextMenuItem, SceneBuilder, TerminalPalette, ThemePalette, UiRect, icon,
    },
};

use super::scene::{CANVAS_PAD_X, CANVAS_TOP_Y, PTY_CANVAS_TOP_Y, VISUAL_ROW_H};
use super::{CHAR_WIDTH, PROMPT_PREFIX, TermBus, TermState, pty_write_master, ui_request};

/// Semantic node IDs for the terminal right-click context menu buttons.
pub const CTX_MENU_COPY: u64 = 900;
pub const CTX_MENU_PASTE: u64 = 901;
pub const CTX_MENU_SELECT_ALL: u64 = 902;
pub const CTX_MENU_CLEAR: u64 = 903;

const CTX_MENU_W: u64 = 188;
const CTX_MENU_H: u64 = 132;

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
        let cw = u64::from(client_w);
        let ch = u64::from(client_h);
        let w = CTX_MENU_W.min(cw.saturating_sub(8).max(48));
        let h = CTX_MENU_H.min(ch.saturating_sub(8).max(48));
        let max_x = cw.saturating_sub(w + 4);
        let max_y = ch.saturating_sub(h + 4);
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
        let mut rows: Vec<String> = super::scene::visible_shell_slice(state).to_vec();
        let prompt = match &state.reverse_search {
            Some(rs) => rs.format_prompt(),
            None => format!("{PROMPT_PREFIX}{}", state.input_buf),
        };
        rows.push(prompt);
        rows
    }
}

fn top_y_for(state: &TermState) -> u64 {
    if state.has_active_pty() {
        PTY_CANVAS_TOP_Y
    } else {
        CANVAS_TOP_Y
    }
}

pub(super) fn pixel_to_cell(state: &TermState, cx: i32, cy: i32) -> (usize, usize) {
    let rows = visible_grid_rows(state);
    let max_row = rows.len().saturating_sub(1);
    let top = top_y_for(state) as i32;
    let rel_y = cy.saturating_sub(top).max(0) as u64;
    let row = ((rel_y / VISUAL_ROW_H) as usize).min(max_row);
    let rel_x = cx.saturating_sub(CANVAS_PAD_X as i32).max(0) as u64;
    let cw = u64::from(CHAR_WIDTH);
    let col = ((rel_x + cw / 2) / cw) as usize;
    let row_len = rows.get(row).map_or(0, |s| s.chars().count());
    (row, col.min(row_len))
}

fn is_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || matches!(ch, '_' | '-' | '.' | '/' | '~' | ':')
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

/// Fetches text from `ui.clipboard_get` and pastes it into the active prompt or PTY.
pub(super) fn paste_from_clipboard(state: &mut TermState, bus: &mut impl TermBus) -> bool {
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
                state.clear_scrollback();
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

/// Handles double-click on the terminal canvas by selecting the full word/token under `(cx, cy)`.
pub(super) fn handle_double_click(state: &mut TermState, arg: &str) -> bool {
    let Some((cx, cy, _)) = parse_xy_arg(arg) else {
        return false;
    };
    state.context_menu = None;
    let rows = visible_grid_rows(state);
    let (row, raw_col) = pixel_to_cell(state, cx, cy);
    let Some(line) = rows.get(row) else {
        return false;
    };
    let chars: Vec<char> = line.chars().collect();
    if chars.is_empty() {
        return false;
    }
    let idx = raw_col.min(chars.len().saturating_sub(1));
    let target_word = is_word_char(chars[idx]);
    let mut start = idx;
    while start > 0 && is_word_char(chars[start - 1]) == target_word {
        start -= 1;
    }
    let mut end = idx + 1;
    while end < chars.len() && is_word_char(chars[end]) == target_word {
        end += 1;
    }
    state.selection = Some(TermSelection {
        anchor: (row, start),
        focus: (row, end),
    });
    true
}

/// Handles triple-click on the terminal canvas by selecting the entire clicked row.
pub(super) fn handle_triple_click(state: &mut TermState, arg: &str) -> bool {
    let Some((cx, cy, _)) = parse_xy_arg(arg) else {
        return false;
    };
    state.context_menu = None;
    let rows = visible_grid_rows(state);
    let (row, _) = pixel_to_cell(state, cx, cy);
    let Some(line) = rows.get(row) else {
        return false;
    };
    let len = line.chars().count();
    if len == 0 {
        return false;
    }
    state.selection = Some(TermSelection {
        anchor: (row, 0),
        focus: (row, len),
    });
    true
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
    let (cx, cy) = parse_xy_arg(arg).map_or((24, 48), |(x, y, _)| (x, y));
    state.context_menu = Some(TermContextMenu::at(cx, cy, state.client_w, state.client_h));
    true
}

/// Handles `Ctrl+C` / `Ctrl+Shift+C` (`clipboard_copy`): copies active mouse selection if
/// non-empty, forwards `0x03` (`SIGINT`) to an active PTY child on plain `Ctrl+C`, or falls
/// back to `state.copy_text()`.
pub(super) fn handle_clipboard_copy<B: TermBus>(
    state: &mut TermState,
    bus: &mut B,
    force_copy: bool,
) -> bool {
    let selected = extract_selected_text(state);
    if !selected.is_empty() {
        let _ = bus.call(&ui_request(
            "clipboard_set",
            vec![(String::from("text"), Value::Str(selected))],
        ));
        state.selection = None;
        return true;
    }
    if !force_copy && let Some(pty) = state.active_pty.clone() {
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

/// Appends selection highlight rectangles behind text for one visible row using the active
/// `TerminalPalette::selection_bg`.
pub(super) fn emit_row_selection_bg(
    selection: Option<TermSelection>,
    row: usize,
    row_cols: usize,
    y: u64,
    tp: &TerminalPalette,
    sb: &mut SceneBuilder,
) {
    let Some((c0, c1)) = selection.and_then(|s| s.row_col_range(row, row_cols)) else {
        return;
    };
    let x = CANVAS_PAD_X + (c0 as u64) * u64::from(CHAR_WIDTH);
    let w = ((c1 - c0) as u64) * u64::from(CHAR_WIDTH);
    sb.rounded_rect(x, y, w, VISUAL_ROW_H, 2, tp.selection_bg);
}

/// Appends the calm v6 floating right-click Copy/Paste context menu (`bg_elevated`,
/// `SHADOW_FLOATING`, icons + shortcuts, zero neon chrome).
pub(super) fn emit_context_menu_overlay(
    menu: TermContextMenu,
    pal: &ThemePalette,
    viewport: UiRect,
    nodes: &mut Vec<Value>,
    child_ids: &mut Vec<Value>,
    cmds: &mut Vec<Value>,
) {
    let mut sb = SceneBuilder::new();
    let items = [
        ContextMenuItem::Action {
            id: CTX_MENU_COPY,
            name: "Copy",
            icon_id: Some(icon::COPY),
            label: "Copy",
            shortcut: Some("Ctrl+Shift+C"),
            destructive: false,
            disabled: false,
        },
        ContextMenuItem::Action {
            id: CTX_MENU_PASTE,
            name: "Paste",
            icon_id: Some(icon::CLIPBOARD),
            label: "Paste",
            shortcut: Some("Ctrl+Shift+V"),
            destructive: false,
            disabled: false,
        },
        ContextMenuItem::Action {
            id: CTX_MENU_SELECT_ALL,
            name: "Select All",
            icon_id: Some(icon::EDIT),
            label: "Select All",
            shortcut: None,
            destructive: false,
            disabled: false,
        },
        ContextMenuItem::Separator,
        ContextMenuItem::Action {
            id: CTX_MENU_CLEAR,
            name: "Clear Console",
            icon_id: Some(icon::TRASH),
            label: "Clear Console",
            shortcut: Some("Ctrl+L"),
            destructive: false,
            disabled: false,
        },
    ];
    ContextMenu::new(&items).render(&mut sb, menu.x, menu.y, viewport, pal);
    for n in sb.nodes {
        if let Some(id) = n.get("id").and_then(Value::as_u64) {
            child_ids.push(Value::U64(id));
        }
        nodes.push(n);
    }
    cmds.extend(sb.cmds);
}
