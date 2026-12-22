// SPDX-License-Identifier: Apache-2.0
//! Pure ANSI TUI renderer and incremental terminal key decoder for RusticEdit.

use alloc::string::String;
use core::fmt::Write;

use crate::buffer::TextBuffer;

/// Default terminal viewport height (rows) including the status bar.
pub const DEFAULT_ROWS: usize = 24;
/// Default terminal viewport width (columns).
pub const DEFAULT_COLS: usize = 80;

/// High-level editor key events decoded from raw serial bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyEvent {
    Char(char),
    Enter,
    Backspace,
    Delete,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    Save,
    Quit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EscState {
    Normal,
    Esc,
    Csi { param: u16, has_param: bool },
    Ss3,
}

/// Byte-by-byte terminal input decoder supporting ASCII, control keys, and ANSI arrows.
pub struct KeyDecoder {
    esc: EscState,
    prev_cr: bool,
}

impl Default for KeyDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyDecoder {
    pub const fn new() -> Self {
        Self {
            esc: EscState::Normal,
            prev_cr: false,
        }
    }

    /// Consumes one raw byte and returns a [`KeyEvent`] when a keystroke completes.
    pub fn feed(&mut self, byte: u8) -> Option<KeyEvent> {
        if self.esc != EscState::Normal {
            self.prev_cr = false;
            return self.feed_escape(byte);
        }

        if byte == b'\n' && self.prev_cr {
            self.prev_cr = false;
            return None;
        }
        self.prev_cr = byte == b'\r';

        match byte {
            0x1b => {
                self.esc = EscState::Esc;
                None
            }
            0x13 => Some(KeyEvent::Save),
            0x11 => Some(KeyEvent::Quit),
            b'\r' | b'\n' => Some(KeyEvent::Enter),
            0x08 | 0x7f => Some(KeyEvent::Backspace),
            0x20..=0x7e => Some(KeyEvent::Char(byte as char)),
            _ => None,
        }
    }

    fn feed_escape(&mut self, byte: u8) -> Option<KeyEvent> {
        match self.esc {
            EscState::Normal => None,
            EscState::Esc => match byte {
                b'[' => {
                    self.esc = EscState::Csi {
                        param: 0,
                        has_param: false,
                    };
                    None
                }
                b'O' => {
                    self.esc = EscState::Ss3;
                    None
                }
                _ => {
                    self.esc = EscState::Normal;
                    None
                }
            },
            EscState::Ss3 => {
                self.esc = EscState::Normal;
                match byte {
                    b'A' => Some(KeyEvent::Up),
                    b'B' => Some(KeyEvent::Down),
                    b'C' => Some(KeyEvent::Right),
                    b'D' => Some(KeyEvent::Left),
                    b'H' => Some(KeyEvent::Home),
                    b'F' => Some(KeyEvent::End),
                    _ => None,
                }
            }
            EscState::Csi { param, has_param } => match byte {
                b'0'..=b'9' => {
                    let digit = u16::from(byte - b'0');
                    self.esc = EscState::Csi {
                        param: param.saturating_mul(10).saturating_add(digit),
                        has_param: true,
                    };
                    None
                }
                b';' => None,
                0x40..=0x7e => {
                    self.esc = EscState::Normal;
                    match byte {
                        b'A' => Some(KeyEvent::Up),
                        b'B' => Some(KeyEvent::Down),
                        b'C' => Some(KeyEvent::Right),
                        b'D' => Some(KeyEvent::Left),
                        b'H' => Some(KeyEvent::Home),
                        b'F' => Some(KeyEvent::End),
                        b'~' if has_param => match param {
                            1 | 7 => Some(KeyEvent::Home),
                            3 => Some(KeyEvent::Delete),
                            4 | 8 => Some(KeyEvent::End),
                            _ => None,
                        },
                        _ => None,
                    }
                }
                _ => {
                    self.esc = EscState::Normal;
                    None
                }
            },
        }
    }
}

/// Applies one editing/navigation [`KeyEvent`] to `buffer`. Returns `false` for `Save`/`Quit`.
pub fn apply_edit_key(buffer: &mut TextBuffer, event: KeyEvent) -> bool {
    match event {
        KeyEvent::Char(ch) => {
            buffer.insert_char(ch);
            true
        }
        KeyEvent::Enter => {
            buffer.newline();
            true
        }
        KeyEvent::Backspace => {
            buffer.backspace();
            true
        }
        KeyEvent::Delete => {
            buffer.delete();
            true
        }
        KeyEvent::Up => {
            buffer.move_up();
            true
        }
        KeyEvent::Down => {
            buffer.move_down();
            true
        }
        KeyEvent::Left => {
            buffer.move_left();
            true
        }
        KeyEvent::Right => {
            buffer.move_right();
            true
        }
        KeyEvent::Home => {
            buffer.move_home();
            true
        }
        KeyEvent::End => {
            buffer.move_end();
            true
        }
        KeyEvent::Save | KeyEvent::Quit => false,
    }
}

/// Renders the complete ANSI screen (status bar + text viewport + cursor placement).
pub fn render(
    buffer: &TextBuffer,
    path: &str,
    status_note: Option<&str>,
    rows: usize,
    cols: usize,
) -> String {
    let rows = rows.max(2);
    let cols = cols.max(16);
    let body_rows = rows - 1;
    let (cur_row, cur_col) = buffer.cursor();
    let scroll_row = if cur_row >= body_rows {
        cur_row + 1 - body_rows
    } else {
        0
    };

    let mut out = String::with_capacity(512);
    // Clear screen and move cursor to top-left.
    out.push_str("\x1b[2J\x1b[H");

    // Top status bar: always visible immediately on screen and in serial captures.
    let dirty_mark = if buffer.dirty() { "*" } else { "" };
    let _ = write!(
        out,
        "\x1b[7mRusticEdit | {path}{dirty_mark} | {}L | ^S Save ^Q Quit",
        buffer.line_count()
    );
    if let Some(note) = status_note {
        let _ = write!(out, " | {note}");
    }
    out.push_str("\x1b[0m\x1b[K\r\n");

    let lines = buffer.lines();
    for screen_row in 0..body_rows {
        let doc_row = scroll_row + screen_row;
        if let Some(line) = lines.get(doc_row) {
            for ch in line.chars().take(cols) {
                out.push(ch);
            }
        } else {
            out.push('~');
        }
        out.push_str("\x1b[K");
        if screen_row + 1 < body_rows {
            out.push_str("\r\n");
        }
    }

    // Row 1 is the status bar; text starts on row 2 (1-indexed ANSI coordinates).
    let cursor_screen_row = 2 + cur_row.saturating_sub(scroll_row);
    let cursor_screen_col = 1 + cur_col.min(cols.saturating_sub(1));
    let _ = write!(out, "\x1b[{cursor_screen_row};{cursor_screen_col}H");
    out
}

/// Returns the ANSI teardown sequence emitted right before RusticEdit exits.
pub const fn exit_sequence() -> &'static str {
    "\x1b[0m\x1b[2J\x1b[H"
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{vec, vec::Vec};

    #[test]
    fn decodes_ascii_controls_arrows_and_crlf() {
        let mut dec = KeyDecoder::new();
        let raw = b"Hi\r\n\x7f\x08\x1b[A\x1b[B\x1b[C\x1b[D\x1b[3~\x13\x11";
        let events: Vec<KeyEvent> = raw.iter().filter_map(|&b| dec.feed(b)).collect();
        assert_eq!(
            events,
            vec![
                KeyEvent::Char('H'),
                KeyEvent::Char('i'),
                KeyEvent::Enter,
                KeyEvent::Backspace,
                KeyEvent::Backspace,
                KeyEvent::Up,
                KeyEvent::Down,
                KeyEvent::Right,
                KeyEvent::Left,
                KeyEvent::Delete,
                KeyEvent::Save,
                KeyEvent::Quit,
            ]
        );
    }

    #[test]
    fn renders_banner_status_body_and_cursor_coordinates() {
        let mut buf = TextBuffer::from_text("line one\nline two");
        buf.move_down();
        buf.move_right();
        buf.move_right();

        let frame = render(&buf, "/work/edited.txt", Some("[saved 17 bytes]"), 6, 80);
        assert!(frame.starts_with("\x1b[2J\x1b[H"));
        assert!(frame.contains("RusticEdit | /work/edited.txt | 2L | ^S Save ^Q Quit"));
        assert!(frame.contains("[saved 17 bytes]"));
        assert!(frame.contains("line one"));
        assert!(frame.contains("line two"));
        // Row 1 = status bar, row 2 = line 0, row 3 = line 1; col 1 + 2 = 3.
        assert!(frame.ends_with("\x1b[3;3H"));
    }
}
