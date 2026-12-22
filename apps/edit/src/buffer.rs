// SPDX-License-Identifier: Apache-2.0
//! Pure multi-line UTF-8 text buffer with cursor tracking and dirty state.

use alloc::{string::String, vec, vec::Vec};

/// In-memory multi-line text buffer supporting cursor movement and editing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextBuffer {
    lines: Vec<String>,
    row: usize,
    col: usize,
    dirty: bool,
}

impl Default for TextBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl TextBuffer {
    /// Creates an empty single-line clean buffer.
    pub fn new() -> Self {
        Self {
            lines: vec![String::new()],
            row: 0,
            col: 0,
            dirty: false,
        }
    }

    /// Loads UTF-8 text (normalizing `\r\n` to `\n`) into a clean buffer with cursor at `(0, 0)`.
    pub fn from_text(text: &str) -> Self {
        let mut lines = Vec::new();
        for raw_line in text.split('\n') {
            let clean = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            lines.push(String::from(clean));
        }
        if lines.is_empty() {
            lines.push(String::new());
        }
        Self {
            lines,
            row: 0,
            col: 0,
            dirty: false,
        }
    }

    /// Serializes all lines joined by `\n`.
    pub fn to_text(&self) -> String {
        let total: usize = self
            .lines
            .iter()
            .map(String::len)
            .sum::<usize>()
            .saturating_add(self.lines.len().saturating_sub(1));
        let mut out = String::with_capacity(total);
        for (idx, line) in self.lines.iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            out.push_str(line);
        }
        out
    }

    /// Returns the buffer lines slice.
    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    /// Returns the number of lines in the buffer (always >= 1).
    pub fn line_count(&self) -> usize {
        self.lines.len()
    }

    /// Returns the current `(row, col)` cursor position in character coordinates.
    pub fn cursor(&self) -> (usize, usize) {
        (self.row, self.col)
    }

    /// Returns `true` if the buffer has unsaved modifications.
    pub fn dirty(&self) -> bool {
        self.dirty
    }

    /// Marks the buffer as cleanly saved.
    pub fn mark_clean(&mut self) {
        self.dirty = false;
    }

    /// Inserts one character at the cursor and advances `col`.
    pub fn insert_char(&mut self, ch: char) {
        if ch == '\n' || ch == '\r' {
            self.newline();
            return;
        }
        let line = &mut self.lines[self.row];
        let byte_idx = char_to_byte_index(line, self.col);
        line.insert(byte_idx, ch);
        self.col += 1;
        self.dirty = true;
    }

    /// Splits the current line at the cursor and moves to the start of the new line.
    pub fn newline(&mut self) {
        let byte_idx = char_to_byte_index(&self.lines[self.row], self.col);
        let tail = self.lines[self.row].split_off(byte_idx);
        self.row += 1;
        self.col = 0;
        self.lines.insert(self.row, tail);
        self.dirty = true;
    }

    /// Deletes the character before the cursor, or joins with the previous line when at column 0.
    pub fn backspace(&mut self) -> bool {
        if self.col > 0 {
            let line = &mut self.lines[self.row];
            let byte_idx = char_to_byte_index(line, self.col - 1);
            line.remove(byte_idx);
            self.col -= 1;
            self.dirty = true;
            true
        } else if self.row > 0 {
            let current = self.lines.remove(self.row);
            self.row -= 1;
            self.col = self.lines[self.row].chars().count();
            self.lines[self.row].push_str(&current);
            self.dirty = true;
            true
        } else {
            false
        }
    }

    /// Deletes the character under the cursor, or joins with the next line at end-of-line.
    pub fn delete(&mut self) -> bool {
        let len = self.lines[self.row].chars().count();
        if self.col < len {
            let line = &mut self.lines[self.row];
            let byte_idx = char_to_byte_index(line, self.col);
            line.remove(byte_idx);
            self.dirty = true;
            true
        } else if self.row + 1 < self.lines.len() {
            let next = self.lines.remove(self.row + 1);
            self.lines[self.row].push_str(&next);
            self.dirty = true;
            true
        } else {
            false
        }
    }

    /// Moves the cursor up one line, clamping `col` to the target line length.
    pub fn move_up(&mut self) {
        if self.row > 0 {
            self.row -= 1;
            self.col = self.col.min(self.lines[self.row].chars().count());
        }
    }

    /// Moves the cursor down one line, clamping `col` to the target line length.
    pub fn move_down(&mut self) {
        if self.row + 1 < self.lines.len() {
            self.row += 1;
            self.col = self.col.min(self.lines[self.row].chars().count());
        }
    }

    /// Moves the cursor left by one character, wrapping to the end of the previous line.
    pub fn move_left(&mut self) {
        if self.col > 0 {
            self.col -= 1;
        } else if self.row > 0 {
            self.row -= 1;
            self.col = self.lines[self.row].chars().count();
        }
    }

    /// Moves the cursor right by one character, wrapping to the start of the next line.
    pub fn move_right(&mut self) {
        let len = self.lines[self.row].chars().count();
        if self.col < len {
            self.col += 1;
        } else if self.row + 1 < self.lines.len() {
            self.row += 1;
            self.col = 0;
        }
    }

    /// Moves the cursor to column 0 of the current line.
    pub fn move_home(&mut self) {
        self.col = 0;
    }

    /// Moves the cursor to the end of the current line.
    pub fn move_end(&mut self) {
        self.col = self.lines[self.row].chars().count();
    }
}

fn char_to_byte_index(line: &str, char_col: usize) -> usize {
    line.char_indices()
        .nth(char_col)
        .map_or(line.len(), |(idx, _)| idx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_text_and_tracks_dirty_state() {
        let empty = TextBuffer::new();
        assert_eq!(empty.line_count(), 1);
        assert_eq!(empty.to_text(), "");
        assert!(!empty.dirty());

        let loaded = TextBuffer::from_text("alpha\r\nbeta\n");
        assert_eq!(loaded.line_count(), 3);
        assert_eq!(loaded.to_text(), "alpha\nbeta\n");
        assert!(!loaded.dirty());
        assert_eq!(loaded.cursor(), (0, 0));
    }

    #[test]
    fn supports_insert_newline_backspace_delete_and_cursor_motion() {
        let mut buf = TextBuffer::new();
        for ch in "Hello world".chars() {
            buf.insert_char(ch);
        }
        assert!(buf.dirty());
        assert_eq!(buf.cursor(), (0, 11));
        assert_eq!(buf.to_text(), "Hello world");

        // Split line in the middle ("Hello" / " world").
        for _ in 0..6 {
            buf.move_left();
        }
        assert_eq!(buf.cursor(), (0, 5));
        buf.newline();
        assert_eq!(buf.cursor(), (1, 0));
        assert_eq!(buf.line_count(), 2);
        assert_eq!(buf.to_text(), "Hello\n world");

        // Delete leading space on line 2, then backspace to rejoin lines.
        assert!(buf.delete());
        assert_eq!(buf.to_text(), "Hello\nworld");
        assert!(buf.backspace());
        assert_eq!(buf.cursor(), (0, 5));
        assert_eq!(buf.to_text(), "Helloworld");

        // Move up/down clamping and UTF-8 character safety.
        buf.mark_clean();
        assert!(!buf.dirty());
        let mut utf8 = TextBuffer::from_text("café\nhi");
        utf8.move_end();
        assert_eq!(utf8.cursor(), (0, 4));
        utf8.move_down();
        assert_eq!(utf8.cursor(), (1, 2));
        utf8.move_up();
        assert_eq!(utf8.cursor(), (0, 2));
        utf8.insert_char('X');
        assert_eq!(utf8.lines()[0], "caXfé");
        assert!(utf8.dirty());
    }
}
