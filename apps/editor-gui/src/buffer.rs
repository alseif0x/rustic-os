// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` multi-line UTF-8 text buffer engine
//! with caret navigation, multi-line selection, smart auto-indent, bounded Undo/Redo
//! history, and matching-bracket scanning (`M52` Editor v3).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

/// Maximum Undo/Redo history snapshots retained per open file tab.
pub const MAX_UNDO_HISTORY: usize = 64;
/// Maximum lines scanned forward/backward when finding a matching bracket pair.
const MAX_BRACKET_SCAN_LINES: usize = 400;
/// Maximum characters inserted per paste/edit safety cap.
const MAX_BUFFER_BYTES: usize = 256 * 1024;

/// 0-indexed `(line, col)` document position where `col` is a UTF-8 character offset.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pos {
    pub line: usize,
    pub col: usize,
}

impl Pos {
    pub const fn new(line: usize, col: usize) -> Self {
        Self { line, col }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BufferSnapshot {
    lines: Vec<String>,
    cursor: Pos,
    anchor: Option<Pos>,
}

/// Complete multi-line UTF-8 editing buffer with selection, Undo/Redo, and bracket matching.
#[derive(Clone, Debug)]
pub struct TextBuffer {
    pub lines: Vec<String>,
    pub cursor: Pos,
    pub anchor: Option<Pos>,
    pub preferred_col: Option<usize>,
    pub dirty: bool,
    undo_stack: Vec<BufferSnapshot>,
    redo_stack: Vec<BufferSnapshot>,
}

impl Default for TextBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl TextBuffer {
    /// Creates an empty single-line buffer at `(0, 0)`.
    pub fn new() -> Self {
        Self {
            lines: vec![String::new()],
            cursor: Pos::new(0, 0),
            anchor: None,
            preferred_col: None,
            dirty: false,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
        }
    }

    /// Loads UTF-8 text into a clean buffer, resetting Undo/Redo history and placing caret at `(0, 0)`.
    pub fn from_text(text: &str) -> Self {
        let mut lines: Vec<String> = text
            .split('\n')
            .map(|l| String::from(l.strip_suffix('\r').unwrap_or(l)))
            .collect();
        // Drop trailing empty line caused by standard POSIX final newline when non-empty.
        if lines.len() > 1 && lines.last().is_some_and(String::is_empty) {
            lines.pop();
        }
        if lines.is_empty() {
            lines.push(String::new());
        }
        Self {
            lines,
            cursor: Pos::new(0, 0),
            anchor: None,
            preferred_col: None,
            dirty: false,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
        }
    }

    /// Serializes the buffer with `\n` line separators and a trailing newline.
    pub fn serialize(&self) -> String {
        let mut out = self.lines.join("\n");
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out
    }

    /// Returns total UTF-8 byte count across all lines.
    pub fn total_bytes(&self) -> usize {
        self.lines.iter().map(|l| l.len() + 1).sum()
    }

    /// Returns the character length of `line_idx` (or `0` if out of bounds).
    pub fn line_char_len(&self, line_idx: usize) -> usize {
        self.lines.get(line_idx).map_or(0, |s| s.chars().count())
    }

    /// Clamps `pos` to valid `(line, col)` bounds.
    pub fn clamp_pos(&self, pos: Pos) -> Pos {
        let max_line = self.lines.len().saturating_sub(1);
        let line = pos.line.min(max_line);
        let col = pos.col.min(self.line_char_len(line));
        Pos::new(line, col)
    }

    /// Returns `true` when there is a non-empty active text selection.
    pub fn has_selection(&self) -> bool {
        self.selection_range().is_some()
    }

    /// Returns the ordered `(start, end)` selection range if `anchor != cursor`.
    pub fn selection_range(&self) -> Option<(Pos, Pos)> {
        let a = self.clamp_pos(self.anchor?);
        let c = self.clamp_pos(self.cursor);
        if a == c {
            None
        } else if a < c {
            Some((a, c))
        } else {
            Some((c, a))
        }
    }

    /// Extracts the currently selected multi-line text (or empty string if no selection).
    pub fn selected_text(&self) -> String {
        let Some((start, end)) = self.selection_range() else {
            return String::new();
        };
        if start.line == end.line {
            let line = &self.lines[start.line];
            let b0 = char_to_byte(line, start.col);
            let b1 = char_to_byte(line, end.col);
            return String::from(&line[b0..b1]);
        }
        let mut out = String::new();
        let first = &self.lines[start.line];
        out.push_str(&first[char_to_byte(first, start.col)..]);
        for line_idx in (start.line + 1)..end.line {
            out.push('\n');
            out.push_str(&self.lines[line_idx]);
        }
        out.push('\n');
        let last = &self.lines[end.line];
        out.push_str(&last[..char_to_byte(last, end.col)]);
        out
    }

    /// Returns character count of the active selection (`0` if none).
    pub fn selection_char_count(&self) -> usize {
        if self.selection_range().is_none() {
            return 0;
        }
        self.selected_text().chars().count()
    }

    /// Clears the selection anchor without moving the caret.
    pub fn clear_selection(&mut self) {
        self.anchor = None;
    }

    /// Selects the entire document (`Ctrl+A`).
    pub fn select_all(&mut self) {
        self.ensure_non_empty();
        let last_line = self.lines.len() - 1;
        let last_col = self.line_char_len(last_line);
        self.anchor = Some(Pos::new(0, 0));
        self.cursor = Pos::new(last_line, last_col);
        self.preferred_col = None;
    }

    /// Places caret at `pos` (clamped), optionally extending the selection anchor.
    pub fn set_cursor(&mut self, pos: Pos, extend_selection: bool) {
        self.ensure_non_empty();
        if extend_selection {
            if self.anchor.is_none() {
                self.anchor = Some(self.cursor);
            }
        } else {
            self.anchor = None;
        }
        self.cursor = self.clamp_pos(pos);
        self.preferred_col = None;
        if self.anchor == Some(self.cursor) {
            self.anchor = None;
        }
    }

    pub fn move_left(&mut self, extend: bool) {
        self.ensure_non_empty();
        if !extend && let Some((start, _)) = self.selection_range() {
            self.cursor = start;
            self.anchor = None;
            self.preferred_col = None;
            return;
        }
        self.prepare_move(extend);
        if self.cursor.col > 0 {
            self.cursor.col -= 1;
        } else if self.cursor.line > 0 {
            self.cursor.line -= 1;
            self.cursor.col = self.line_char_len(self.cursor.line);
        }
        self.preferred_col = None;
        self.normalize_empty_anchor();
    }

    pub fn move_right(&mut self, extend: bool) {
        self.ensure_non_empty();
        if !extend && let Some((_, end)) = self.selection_range() {
            self.cursor = end;
            self.anchor = None;
            self.preferred_col = None;
            return;
        }
        self.prepare_move(extend);
        let len = self.line_char_len(self.cursor.line);
        if self.cursor.col < len {
            self.cursor.col += 1;
        } else if self.cursor.line + 1 < self.lines.len() {
            self.cursor.line += 1;
            self.cursor.col = 0;
        }
        self.preferred_col = None;
        self.normalize_empty_anchor();
    }

    pub fn move_up(&mut self, extend: bool) {
        self.ensure_non_empty();
        self.prepare_move(extend);
        let target_col = self.preferred_col.unwrap_or(self.cursor.col);
        self.preferred_col = Some(target_col);
        if self.cursor.line > 0 {
            self.cursor.line -= 1;
            self.cursor.col = target_col.min(self.line_char_len(self.cursor.line));
        } else {
            self.cursor.col = 0;
        }
        self.normalize_empty_anchor();
    }

    pub fn move_down(&mut self, extend: bool) {
        self.ensure_non_empty();
        self.prepare_move(extend);
        let target_col = self.preferred_col.unwrap_or(self.cursor.col);
        self.preferred_col = Some(target_col);
        if self.cursor.line + 1 < self.lines.len() {
            self.cursor.line += 1;
            self.cursor.col = target_col.min(self.line_char_len(self.cursor.line));
        } else {
            self.cursor.col = self.line_char_len(self.cursor.line);
        }
        self.normalize_empty_anchor();
    }

    pub fn move_home(&mut self, extend: bool) {
        self.ensure_non_empty();
        self.prepare_move(extend);
        // Smart Home: toggle between first non-whitespace column and column 0.
        let line = &self.lines[self.cursor.line];
        let first_non_ws = line
            .chars()
            .position(|c| c != ' ' && c != '\t')
            .unwrap_or(0);
        self.cursor.col = if self.cursor.col != first_non_ws && first_non_ws > 0 {
            first_non_ws
        } else {
            0
        };
        self.preferred_col = None;
        self.normalize_empty_anchor();
    }

    pub fn move_end(&mut self, extend: bool) {
        self.ensure_non_empty();
        self.prepare_move(extend);
        self.cursor.col = self.line_char_len(self.cursor.line);
        self.preferred_col = None;
        self.normalize_empty_anchor();
    }

    pub fn move_page_up(&mut self, rows: usize, extend: bool) {
        self.ensure_non_empty();
        self.prepare_move(extend);
        let target_col = self.preferred_col.unwrap_or(self.cursor.col);
        self.preferred_col = Some(target_col);
        self.cursor.line = self.cursor.line.saturating_sub(rows.max(1));
        self.cursor.col = target_col.min(self.line_char_len(self.cursor.line));
        self.normalize_empty_anchor();
    }

    pub fn move_page_down(&mut self, rows: usize, extend: bool) {
        self.ensure_non_empty();
        self.prepare_move(extend);
        let target_col = self.preferred_col.unwrap_or(self.cursor.col);
        self.preferred_col = Some(target_col);
        let max_line = self.lines.len().saturating_sub(1);
        self.cursor.line = (self.cursor.line + rows.max(1)).min(max_line);
        self.cursor.col = target_col.min(self.line_char_len(self.cursor.line));
        self.normalize_empty_anchor();
    }

    /// Inserts a single Unicode scalar at the caret (replacing any active selection).
    pub fn insert_char(&mut self, ch: char) {
        if ch.is_control() || self.total_bytes() + ch.len_utf8() > MAX_BUFFER_BYTES {
            return;
        }
        self.push_undo();
        self.delete_selection_inner();
        let line = &mut self.lines[self.cursor.line];
        let byte_idx = char_to_byte(line, self.cursor.col);
        line.insert(byte_idx, ch);
        self.cursor.col += 1;
        self.preferred_col = None;
        self.dirty = true;
    }

    /// Inserts 4 spaces at the caret (replacing any active selection).
    pub fn insert_tab(&mut self) {
        self.insert_str("    ");
    }

    /// Splits the active line at the caret with IDE auto-indentation (preserving leading
    /// whitespace and adding +4 spaces when opening a block with `{`, `(`, `[`, or `:`).
    pub fn insert_newline_auto_indent(&mut self) {
        if self.total_bytes() + 32 > MAX_BUFFER_BYTES {
            return;
        }
        self.push_undo();
        self.delete_selection_inner();
        let cur_line = &self.lines[self.cursor.line];
        let byte_idx = char_to_byte(cur_line, self.cursor.col);
        let left = String::from(&cur_line[..byte_idx]);
        let right = String::from(&cur_line[byte_idx..]);

        let mut indent: String = left
            .chars()
            .take_while(|&c| c == ' ' || c == '\t')
            .collect();
        let trimmed_left = left.trim_end();
        if let Some(last_ch) = trimmed_left.chars().last()
            && matches!(last_ch, '{' | '(' | '[' | ':')
            && indent.len() < 48
        {
            indent.push_str("    ");
        }
        let indent_cols = indent.chars().count();
        let mut new_line = indent;
        new_line.push_str(right.trim_start_matches(' '));

        self.lines[self.cursor.line] = left;
        self.cursor.line += 1;
        self.lines.insert(self.cursor.line, new_line);
        self.cursor.col = indent_cols;
        self.preferred_col = None;
        self.dirty = true;
    }

    /// Inserts arbitrary single- or multi-line UTF-8 text (e.g. `Ctrl+V` clipboard paste).
    pub fn insert_str(&mut self, raw: &str) {
        if raw.is_empty() {
            return;
        }
        let cleaned: String = raw
            .chars()
            .filter(|&c| c == '\n' || c == '\t' || !c.is_control())
            .take(MAX_BUFFER_BYTES.saturating_sub(self.total_bytes()))
            .collect();
        if cleaned.is_empty() {
            return;
        }
        self.push_undo();
        self.delete_selection_inner();

        let normalized = cleaned.replace('\t', "    ");
        let parts: Vec<&str> = normalized.split('\n').collect();
        let cur = &self.lines[self.cursor.line];
        let byte_idx = char_to_byte(cur, self.cursor.col);
        let prefix = String::from(&cur[..byte_idx]);
        let suffix = String::from(&cur[byte_idx..]);

        if parts.len() == 1 {
            let mut merged = prefix;
            merged.push_str(parts[0]);
            merged.push_str(&suffix);
            self.lines[self.cursor.line] = merged;
            self.cursor.col += parts[0].chars().count();
        } else {
            let mut first = prefix;
            first.push_str(parts[0]);
            self.lines[self.cursor.line] = first;
            for (i, mid) in parts[1..parts.len() - 1].iter().enumerate() {
                self.lines
                    .insert(self.cursor.line + 1 + i, String::from(*mid));
            }
            let last_part = parts[parts.len() - 1];
            let mut last_line = String::from(last_part);
            last_line.push_str(&suffix);
            let target_line = self.cursor.line + parts.len() - 1;
            self.lines.insert(target_line, last_line);
            self.cursor = Pos::new(target_line, last_part.chars().count());
        }
        self.preferred_col = None;
        self.dirty = true;
    }

    /// Deletes the active selection, or the character before the caret (joining lines at `col == 0`).
    pub fn backspace(&mut self) {
        self.ensure_non_empty();
        if self.has_selection() {
            self.push_undo();
            self.delete_selection_inner();
            self.dirty = true;
            return;
        }
        if self.cursor.col == 0 && self.cursor.line == 0 {
            return;
        }
        self.push_undo();
        if self.cursor.col > 0 {
            let line = &mut self.lines[self.cursor.line];
            let b0 = char_to_byte(line, self.cursor.col - 1);
            let b1 = char_to_byte(line, self.cursor.col);
            line.replace_range(b0..b1, "");
            self.cursor.col -= 1;
        } else {
            let tail = self.lines.remove(self.cursor.line);
            self.cursor.line -= 1;
            let join_col = self.line_char_len(self.cursor.line);
            self.lines[self.cursor.line].push_str(&tail);
            self.cursor.col = join_col;
        }
        self.preferred_col = None;
        self.dirty = true;
    }

    /// Deletes the active selection, or the character at the caret (joining next line at EOL).
    pub fn delete_forward(&mut self) {
        self.ensure_non_empty();
        if self.has_selection() {
            self.push_undo();
            self.delete_selection_inner();
            self.dirty = true;
            return;
        }
        let len = self.line_char_len(self.cursor.line);
        if self.cursor.col >= len && self.cursor.line + 1 >= self.lines.len() {
            return;
        }
        self.push_undo();
        if self.cursor.col < len {
            let line = &mut self.lines[self.cursor.line];
            let b0 = char_to_byte(line, self.cursor.col);
            let b1 = char_to_byte(line, self.cursor.col + 1);
            line.replace_range(b0..b1, "");
        } else {
            let next_line = self.lines.remove(self.cursor.line + 1);
            self.lines[self.cursor.line].push_str(&next_line);
        }
        self.preferred_col = None;
        self.dirty = true;
    }

    /// Copies the active selection, or the full active line if no selection is active.
    pub fn copy_or_line(&self) -> String {
        if self.has_selection() {
            self.selected_text()
        } else {
            self.lines
                .get(self.cursor.line)
                .cloned()
                .unwrap_or_default()
        }
    }

    /// Cuts the active selection, or clears/removes the full active line if no selection is active.
    pub fn cut_or_line(&mut self) -> String {
        self.ensure_non_empty();
        if self.has_selection() {
            let text = self.selected_text();
            self.push_undo();
            self.delete_selection_inner();
            self.dirty = true;
            return text;
        }
        let text = self.lines[self.cursor.line].clone();
        self.push_undo();
        if self.lines.len() > 1 {
            self.lines.remove(self.cursor.line);
            if self.cursor.line >= self.lines.len() {
                self.cursor.line = self.lines.len() - 1;
            }
            self.cursor.col = self.cursor.col.min(self.line_char_len(self.cursor.line));
        } else {
            self.lines[0].clear();
            self.cursor.col = 0;
        }
        self.preferred_col = None;
        self.dirty = true;
        text
    }

    /// Replaces the full content of `line_idx` (for programmatic semantic compatibility).
    pub fn replace_line(&mut self, line_idx: usize, text: String) {
        self.ensure_non_empty();
        let idx = line_idx.min(self.lines.len() - 1);
        if self.lines[idx] == text {
            return;
        }
        self.push_undo();
        self.lines[idx] = text;
        self.cursor = Pos::new(idx, self.line_char_len(idx));
        self.anchor = None;
        self.dirty = true;
    }

    /// Reverts the most recent edit snapshot (`Ctrl+Z`).
    pub fn undo(&mut self) -> bool {
        let Some(prev) = self.undo_stack.pop() else {
            return false;
        };
        let current = self.snapshot();
        if self.redo_stack.len() >= MAX_UNDO_HISTORY {
            self.redo_stack.remove(0);
        }
        self.redo_stack.push(current);
        self.restore(prev);
        self.dirty = true;
        true
    }

    /// Re-applies the most recently undone edit snapshot (`Ctrl+Y`).
    pub fn redo(&mut self) -> bool {
        let Some(next) = self.redo_stack.pop() else {
            return false;
        };
        let current = self.snapshot();
        if self.undo_stack.len() >= MAX_UNDO_HISTORY {
            self.undo_stack.remove(0);
        }
        self.undo_stack.push(current);
        self.restore(next);
        self.dirty = true;
        true
    }

    pub fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo_stack.is_empty()
    }

    /// Finds matching `(open_or_here, counterpart)` bracket positions for `()`, `[]`, or `{}`
    /// at the caret or immediately before the caret.
    pub fn find_matching_bracket(&self) -> Option<(Pos, Pos)> {
        let cur = self.clamp_pos(self.cursor);
        let candidates = [
            Some(cur),
            cur.col.checked_sub(1).map(|c| Pos::new(cur.line, c)),
        ];
        for cand in candidates.into_iter().flatten() {
            let Some(ch) = self.char_at(cand) else {
                continue;
            };
            if let Some((target, forward)) = bracket_partner(ch)
                && let Some(other) = self.scan_bracket(cand, ch, target, forward)
            {
                return Some((cand, other));
            }
        }
        None
    }

    /// Adjusts `(scroll_top, scroll_x)` so the caret stays visible in a `visible_rows x visible_cols` viewport.
    pub fn ensure_cursor_visible(
        &self,
        scroll_top: &mut usize,
        scroll_x: &mut usize,
        visible_rows: usize,
        visible_cols: usize,
    ) {
        let rows = visible_rows.max(1);
        let cols = visible_cols.max(8);
        if self.cursor.line < *scroll_top {
            *scroll_top = self.cursor.line;
        } else if self.cursor.line >= *scroll_top + rows {
            *scroll_top = self.cursor.line + 1 - rows;
        }
        if self.cursor.col < *scroll_x {
            *scroll_x = self.cursor.col;
        } else if self.cursor.col >= *scroll_x + cols {
            *scroll_x = self.cursor.col + 1 - cols;
        }
    }

    fn char_at(&self, pos: Pos) -> Option<char> {
        self.lines.get(pos.line)?.chars().nth(pos.col)
    }

    fn scan_bracket(&self, origin: Pos, open: char, close: char, forward: bool) -> Option<Pos> {
        let mut depth: usize = 0;
        if forward {
            let max_line = (origin.line + MAX_BRACKET_SCAN_LINES).min(self.lines.len());
            for (line_idx, line) in self
                .lines
                .iter()
                .enumerate()
                .take(max_line)
                .skip(origin.line)
            {
                let start_col = if line_idx == origin.line {
                    origin.col + 1
                } else {
                    0
                };
                for (col, ch) in line.chars().enumerate().skip(start_col) {
                    if ch == open {
                        depth += 1;
                    } else if ch == close {
                        if depth == 0 {
                            return Some(Pos::new(line_idx, col));
                        }
                        depth -= 1;
                    }
                }
            }
        } else {
            let min_line = origin.line.saturating_sub(MAX_BRACKET_SCAN_LINES);
            for line_idx in (min_line..=origin.line).rev() {
                let chars: Vec<char> = self.lines[line_idx].chars().collect();
                let end_col = if line_idx == origin.line {
                    origin.col
                } else {
                    chars.len()
                };
                for col in (0..end_col).rev() {
                    let ch = chars[col];
                    if ch == open {
                        depth += 1;
                    } else if ch == close {
                        if depth == 0 {
                            return Some(Pos::new(line_idx, col));
                        }
                        depth -= 1;
                    }
                }
            }
        }
        None
    }

    fn ensure_non_empty(&mut self) {
        if self.lines.is_empty() {
            self.lines.push(String::new());
        }
        self.cursor = self.clamp_pos(self.cursor);
    }

    fn prepare_move(&mut self, extend: bool) {
        if extend {
            if self.anchor.is_none() {
                self.anchor = Some(self.cursor);
            }
        } else {
            self.anchor = None;
        }
    }

    fn normalize_empty_anchor(&mut self) {
        if self.anchor == Some(self.cursor) {
            self.anchor = None;
        }
    }

    fn snapshot(&self) -> BufferSnapshot {
        BufferSnapshot {
            lines: self.lines.clone(),
            cursor: self.cursor,
            anchor: self.anchor,
        }
    }

    fn restore(&mut self, snap: BufferSnapshot) {
        self.lines = snap.lines;
        self.cursor = snap.cursor;
        self.anchor = snap.anchor;
        self.preferred_col = None;
        self.ensure_non_empty();
    }

    fn push_undo(&mut self) {
        let snap = self.snapshot();
        if self.undo_stack.len() >= MAX_UNDO_HISTORY {
            self.undo_stack.remove(0);
        }
        self.undo_stack.push(snap);
        self.redo_stack.clear();
    }

    fn delete_selection_inner(&mut self) {
        let Some((start, end)) = self.selection_range() else {
            self.anchor = None;
            return;
        };
        if start.line == end.line {
            let line = &mut self.lines[start.line];
            let b0 = char_to_byte(line, start.col);
            let b1 = char_to_byte(line, end.col);
            line.replace_range(b0..b1, "");
        } else {
            let prefix = {
                let first = &self.lines[start.line];
                String::from(&first[..char_to_byte(first, start.col)])
            };
            let suffix = {
                let last = &self.lines[end.line];
                String::from(&last[char_to_byte(last, end.col)..])
            };
            let mut merged = prefix;
            merged.push_str(&suffix);
            self.lines[start.line] = merged;
            self.lines.drain((start.line + 1)..=end.line);
        }
        self.cursor = start;
        self.anchor = None;
        self.preferred_col = None;
        self.ensure_non_empty();
    }
}

/// Converts a UTF-8 character index `col` in `s` into its exact byte offset (`<= s.len()`).
pub fn char_to_byte(s: &str, col: usize) -> usize {
    s.char_indices()
        .nth(col)
        .map_or(s.len(), |(byte_idx, _)| byte_idx)
}

const fn bracket_partner(ch: char) -> Option<(char, bool)> {
    match ch {
        '(' => Some((')', true)),
        '[' => Some((']', true)),
        '{' => Some(('}', true)),
        ')' => Some(('(', false)),
        ']' => Some(('[', false)),
        '}' => Some(('{', false)),
        _ => None,
    }
}
