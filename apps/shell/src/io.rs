// SPDX-License-Identifier: Apache-2.0
//! Dynamic serial line editor with cursor motion, escape decoding, and ring-buffer history.

use alloc::{collections::VecDeque, string::String, vec::Vec};
use core::fmt::Write;

/// Maximum editable line length in bytes.
pub const MAX_LINE: usize = 512;
/// Maximum retained command history entries.
pub const MAX_HISTORY: usize = 64;
/// Maximum login/password prompt line length in bytes.
pub const MAX_PROMPT_LINE: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromptEvent {
    Ignore,
    Echo(u8),
    Backspace,
    Submit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineEvent {
    Ignore,
    Echo(u8),
    Backspace,
    Redraw,
    Submit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EscState {
    Normal,
    Esc,
    Csi { param: u16, has_param: bool },
    Ss3,
}

/// Interactive ASCII line editor with cursor movement, Delete/Home/End, and command history.
pub struct LineEditor {
    buf: Vec<u8>,
    cursor: usize,
    prev_cr: bool,
    esc: EscState,
    history: VecDeque<String>,
    history_index: Option<usize>,
    draft: Vec<u8>,
}

impl Default for LineEditor {
    fn default() -> Self {
        Self::new()
    }
}

impl LineEditor {
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            cursor: 0,
            prev_cr: false,
            esc: EscState::Normal,
            history: VecDeque::new(),
            history_index: None,
            draft: Vec::new(),
        }
    }

    /// Feeds one raw byte from the serial console and returns the rendering/submit event.
    pub fn feed(&mut self, byte: u8) -> LineEvent {
        if self.esc != EscState::Normal {
            self.prev_cr = false;
            return self.feed_escape(byte);
        }

        if byte == b'\n' && self.prev_cr {
            self.prev_cr = false;
            return LineEvent::Ignore;
        }
        self.prev_cr = byte == b'\r';

        match byte {
            0x1b => {
                self.esc = EscState::Esc;
                LineEvent::Ignore
            }
            b'\r' | b'\n' => {
                self.record_current_in_history();
                self.history_index = None;
                self.draft.clear();
                LineEvent::Submit
            }
            0x08 | 0x7f => self.backspace(),
            0x01 => self.move_home(),
            0x05 => self.move_end(),
            0x04 => self.delete(),
            0x20..=0x7e | 0x80..=0xbf | 0xc2..=0xf4 => self.insert_byte(byte),
            _ => LineEvent::Ignore,
        }
    }

    fn feed_escape(&mut self, byte: u8) -> LineEvent {
        match self.esc {
            EscState::Normal => LineEvent::Ignore,
            EscState::Esc => match byte {
                b'[' => {
                    self.esc = EscState::Csi {
                        param: 0,
                        has_param: false,
                    };
                    LineEvent::Ignore
                }
                b'O' => {
                    self.esc = EscState::Ss3;
                    LineEvent::Ignore
                }
                _ => {
                    self.esc = EscState::Normal;
                    LineEvent::Ignore
                }
            },
            EscState::Ss3 => {
                self.esc = EscState::Normal;
                match byte {
                    b'H' => self.move_home(),
                    b'F' => self.move_end(),
                    b'A' => self.history_prev(),
                    b'B' => self.history_next(),
                    b'C' => self.move_right(),
                    b'D' => self.move_left(),
                    _ => LineEvent::Ignore,
                }
            }
            EscState::Csi { param, has_param } => match byte {
                b'0'..=b'9' => {
                    let digit = u16::from(byte - b'0');
                    self.esc = EscState::Csi {
                        param: param.saturating_mul(10).saturating_add(digit),
                        has_param: true,
                    };
                    LineEvent::Ignore
                }
                b';' => LineEvent::Ignore,
                0x40..=0x7e => {
                    self.esc = EscState::Normal;
                    match byte {
                        b'A' => self.history_prev(),
                        b'B' => self.history_next(),
                        b'C' => self.move_right(),
                        b'D' => self.move_left(),
                        b'H' => self.move_home(),
                        b'F' => self.move_end(),
                        b'~' if has_param => match param {
                            1 | 7 => self.move_home(),
                            3 => self.delete(),
                            4 | 8 => self.move_end(),
                            _ => LineEvent::Ignore,
                        },
                        _ => LineEvent::Ignore,
                    }
                }
                _ => {
                    self.esc = EscState::Normal;
                    LineEvent::Ignore
                }
            },
        }
    }

    fn insert_byte(&mut self, byte: u8) -> LineEvent {
        if self.buf.len() >= MAX_LINE {
            return LineEvent::Ignore;
        }
        self.history_index = None;
        if self.cursor == self.buf.len() {
            self.buf.push(byte);
            self.cursor += 1;
            LineEvent::Echo(byte)
        } else {
            self.buf.insert(self.cursor, byte);
            self.cursor += 1;
            LineEvent::Redraw
        }
    }

    fn backspace(&mut self) -> LineEvent {
        if self.cursor == 0 {
            return LineEvent::Ignore;
        }
        self.history_index = None;
        let old_end = self.cursor;
        let mut start = self.cursor - 1;
        while start > 0 && is_utf8_cont(self.buf[start]) {
            start -= 1;
        }
        let single_ascii_at_end =
            old_end == self.buf.len() && old_end - start == 1 && self.buf[start] < 0x80;
        self.buf.drain(start..old_end);
        self.cursor = start;
        if single_ascii_at_end {
            LineEvent::Backspace
        } else {
            LineEvent::Redraw
        }
    }

    fn delete(&mut self) -> LineEvent {
        if self.cursor >= self.buf.len() {
            return LineEvent::Ignore;
        }
        self.history_index = None;
        let mut end = self.cursor + 1;
        while end < self.buf.len() && is_utf8_cont(self.buf[end]) {
            end += 1;
        }
        self.buf.drain(self.cursor..end);
        LineEvent::Redraw
    }

    fn move_left(&mut self) -> LineEvent {
        if self.cursor == 0 {
            return LineEvent::Ignore;
        }
        self.cursor -= 1;
        while self.cursor > 0 && is_utf8_cont(self.buf[self.cursor]) {
            self.cursor -= 1;
        }
        LineEvent::Redraw
    }

    fn move_right(&mut self) -> LineEvent {
        if self.cursor >= self.buf.len() {
            return LineEvent::Ignore;
        }
        self.cursor += 1;
        while self.cursor < self.buf.len() && is_utf8_cont(self.buf[self.cursor]) {
            self.cursor += 1;
        }
        LineEvent::Redraw
    }

    fn move_home(&mut self) -> LineEvent {
        if self.cursor == 0 {
            return LineEvent::Ignore;
        }
        self.cursor = 0;
        LineEvent::Redraw
    }

    fn move_end(&mut self) -> LineEvent {
        if self.cursor == self.buf.len() {
            return LineEvent::Ignore;
        }
        self.cursor = self.buf.len();
        LineEvent::Redraw
    }

    fn history_prev(&mut self) -> LineEvent {
        if self.history.is_empty() {
            return LineEvent::Ignore;
        }
        let next_idx = match self.history_index {
            None => {
                self.draft.clear();
                self.draft.extend_from_slice(&self.buf);
                self.history.len() - 1
            }
            Some(0) => return LineEvent::Ignore,
            Some(idx) => idx - 1,
        };
        self.history_index = Some(next_idx);
        load_into(
            &mut self.buf,
            &mut self.cursor,
            self.history[next_idx].as_bytes(),
        );
        LineEvent::Redraw
    }

    fn history_next(&mut self) -> LineEvent {
        let Some(idx) = self.history_index else {
            return LineEvent::Ignore;
        };
        if idx + 1 < self.history.len() {
            let next_idx = idx + 1;
            self.history_index = Some(next_idx);
            load_into(
                &mut self.buf,
                &mut self.cursor,
                self.history[next_idx].as_bytes(),
            );
        } else {
            self.history_index = None;
            let draft = core::mem::take(&mut self.draft);
            load_into(&mut self.buf, &mut self.cursor, &draft);
        }
        LineEvent::Redraw
    }

    fn record_current_in_history(&mut self) {
        let entry = String::from(self.as_str().trim());
        if entry.is_empty() || should_omit_from_history(&entry) {
            return;
        }
        if self.history.len() == MAX_HISTORY {
            self.history.pop_front();
        }
        self.history.push_back(entry);
    }

    /// Synchronizes CRLF trailing-LF suppression after a separate prompt reader completes.
    pub fn set_prev_cr(&mut self, prev_cr: bool) {
        self.prev_cr = prev_cr;
    }

    /// Returns the current buffer contents as a UTF-8 slice.
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf).unwrap_or("")
    }

    /// Returns the current byte/character cursor position within the line.
    pub fn cursor(&self) -> usize {
        self.cursor
    }

    /// Clears the active editing buffer while retaining command history.
    pub fn clear(&mut self) {
        self.buf.clear();
        self.cursor = 0;
        self.history_index = None;
        self.draft.clear();
        self.esc = EscState::Normal;
    }

    /// Lists retained commands from oldest to newest.
    pub fn history(&self) -> Vec<&str> {
        self.history.iter().map(String::as_str).collect()
    }
}

const fn is_utf8_cont(byte: u8) -> bool {
    (byte & 0xc0) == 0x80
}

fn should_omit_from_history(entry: &str) -> bool {
    entry
        .strip_prefix("install-os")
        .is_some_and(|rest| rest.starts_with(char::is_whitespace))
}

/// Minimal no-history serial prompt reader for interactive login username (`echo=true`)
/// and silent password entry (`echo=false`).
pub struct PromptLineReader {
    buf: Vec<u8>,
    echo: bool,
    prev_cr: bool,
    esc: EscState,
}

impl PromptLineReader {
    pub fn new(echo: bool, prev_cr: bool) -> Self {
        Self {
            buf: Vec::new(),
            echo,
            prev_cr,
            esc: EscState::Normal,
        }
    }

    pub fn feed(&mut self, byte: u8) -> PromptEvent {
        if self.esc != EscState::Normal {
            self.prev_cr = false;
            self.consume_escape(byte);
            return PromptEvent::Ignore;
        }
        if byte == b'\n' && self.prev_cr {
            self.prev_cr = false;
            return PromptEvent::Ignore;
        }
        self.prev_cr = byte == b'\r';

        match byte {
            0x1b => {
                self.esc = EscState::Esc;
                PromptEvent::Ignore
            }
            b'\r' | b'\n' => PromptEvent::Submit,
            0x08 | 0x7f => self.backspace(),
            0x20..=0x7e | 0x80..=0xbf | 0xc2..=0xf4 => {
                if self.buf.len() >= MAX_PROMPT_LINE {
                    return PromptEvent::Ignore;
                }
                self.buf.push(byte);
                if self.echo {
                    PromptEvent::Echo(byte)
                } else {
                    PromptEvent::Ignore
                }
            }
            _ => PromptEvent::Ignore,
        }
    }

    fn consume_escape(&mut self, byte: u8) {
        match self.esc {
            EscState::Normal => {}
            EscState::Esc => match byte {
                b'[' => {
                    self.esc = EscState::Csi {
                        param: 0,
                        has_param: false,
                    };
                }
                b'O' => {
                    self.esc = EscState::Ss3;
                }
                _ => {
                    self.esc = EscState::Normal;
                }
            },
            EscState::Ss3 => {
                self.esc = EscState::Normal;
            }
            EscState::Csi { .. } => match byte {
                b'0'..=b'9' | b';' => {}
                _ => {
                    self.esc = EscState::Normal;
                }
            },
        }
    }

    fn backspace(&mut self) -> PromptEvent {
        if self.buf.is_empty() {
            return PromptEvent::Ignore;
        }
        let mut start = self.buf.len() - 1;
        while start > 0 && is_utf8_cont(self.buf[start]) {
            start -= 1;
        }
        self.buf.truncate(start);
        if self.echo {
            PromptEvent::Backspace
        } else {
            PromptEvent::Ignore
        }
    }

    pub const fn prev_cr(&self) -> bool {
        self.prev_cr
    }

    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf).unwrap_or("")
    }

    pub fn into_string(self) -> String {
        String::from_utf8(self.buf)
            .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned())
    }
}

fn load_into(buf: &mut Vec<u8>, cursor: &mut usize, bytes: &[u8]) {
    buf.clear();
    let mut take = bytes.len().min(MAX_LINE);
    while take > 0 && take < bytes.len() && is_utf8_cont(bytes[take]) {
        take -= 1;
    }
    buf.extend_from_slice(&bytes[..take]);
    *cursor = buf.len();
}

/// Formats an ANSI line redraw sequence placing the cursor at `editor.cursor()`.
pub fn format_redraw(prompt: &str, line: &str, cursor: usize) -> String {
    let mut seq = String::with_capacity(prompt.len() + line.len() + 16);
    seq.push('\r');
    seq.push_str(prompt);
    seq.push_str(line);
    seq.push_str("\x1b[K");
    let tail = line.get(cursor..).map_or(0, |s| s.chars().count());
    if tail > 0 {
        let _ = write!(seq, "\x1b[{tail}D");
    }
    seq
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use core::fmt;
    use rustic_sdk::runtime;

    pub struct SerialConsole {
        rx: [u8; 64],
        rx_pos: usize,
        rx_len: usize,
    }

    impl Default for SerialConsole {
        fn default() -> Self {
            Self::new()
        }
    }

    impl SerialConsole {
        pub const fn new() -> Self {
            Self {
                rx: [0; 64],
                rx_pos: 0,
                rx_len: 0,
            }
        }

        pub fn write_bytes(&mut self, bytes: &[u8]) {
            let _ = runtime::console_write(bytes);
        }

        pub fn read_byte(&mut self) -> Option<u8> {
            loop {
                if self.rx_pos < self.rx_len {
                    let byte = self.rx[self.rx_pos];
                    self.rx_pos += 1;
                    return Some(byte);
                }
                match runtime::console_read(&mut self.rx) {
                    Ok(count) if count > 0 => {
                        self.rx_pos = 0;
                        self.rx_len = count;
                    }
                    Ok(_) | Err(runtime::Error::WouldBlock) => {
                        runtime::console_wait().ok()?;
                    }
                    Err(_) => return None,
                }
            }
        }
    }

    impl fmt::Write for SerialConsole {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            for line in text.split_inclusive('\n') {
                if let Some(stripped) = line.strip_suffix('\n') {
                    if !stripped.is_empty() {
                        runtime::console_write(stripped.as_bytes()).map_err(|_| fmt::Error)?;
                    }
                    runtime::console_write(b"\r\n").map_err(|_| fmt::Error)?;
                } else if !line.is_empty() {
                    runtime::console_write(line.as_bytes()).map_err(|_| fmt::Error)?;
                }
            }
            Ok(())
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::SerialConsole;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, vec};

    fn feed_bytes(editor: &mut LineEditor, bytes: &[u8]) -> Vec<LineEvent> {
        bytes.iter().map(|&b| editor.feed(b)).collect()
    }

    #[test]
    fn edits_backspace_and_handles_crlf_without_double_submit() {
        let mut editor = LineEditor::new();
        assert_eq!(editor.feed(0x7f), LineEvent::Ignore);
        assert_eq!(editor.feed(b'p'), LineEvent::Echo(b'p'));
        assert_eq!(editor.feed(b'x'), LineEvent::Echo(b'x'));
        assert_eq!(editor.feed(0x08), LineEvent::Backspace);
        assert_eq!(editor.feed(b's'), LineEvent::Echo(b's'));
        assert_eq!(editor.feed(b'\r'), LineEvent::Submit);
        assert_eq!(editor.as_str(), "ps");
        assert_eq!(editor.history(), vec!["ps"]);
        editor.clear();
        assert_eq!(editor.feed(b'\n'), LineEvent::Ignore);
        assert_eq!(editor.as_str(), "");
    }

    #[test]
    fn cursor_motion_middle_insert_delete_home_and_end() {
        let mut editor = LineEditor::new();
        feed_bytes(&mut editor, b"helo");
        assert_eq!(editor.as_str(), "helo");
        assert_eq!(editor.cursor(), 4);

        // Move left twice (between 'e' and 'l') and insert 'l'.
        assert_eq!(
            feed_bytes(&mut editor, b"\x1b[D\x1b[D"),
            vec![
                LineEvent::Ignore,
                LineEvent::Ignore,
                LineEvent::Redraw,
                LineEvent::Ignore,
                LineEvent::Ignore,
                LineEvent::Redraw
            ]
        );
        assert_eq!(editor.cursor(), 2);
        assert_eq!(editor.feed(b'l'), LineEvent::Redraw);
        assert_eq!(editor.as_str(), "hello");
        assert_eq!(editor.cursor(), 3);

        // Move right, then backspace removes the second 'l'.
        feed_bytes(&mut editor, b"\x1b[C");
        assert_eq!(editor.cursor(), 4);
        assert_eq!(editor.feed(0x7f), LineEvent::Redraw);
        assert_eq!(editor.as_str(), "helo");
        assert_eq!(editor.cursor(), 3);

        // Home, then Delete removes 'h'.
        feed_bytes(&mut editor, b"\x1b[H");
        assert_eq!(editor.cursor(), 0);
        assert_eq!(
            feed_bytes(&mut editor, b"\x1b[3~"),
            vec![
                LineEvent::Ignore,
                LineEvent::Ignore,
                LineEvent::Ignore,
                LineEvent::Redraw
            ]
        );
        assert_eq!(editor.as_str(), "elo");
        assert_eq!(editor.cursor(), 0);

        // End moves cursor back to end; appending echoes directly.
        feed_bytes(&mut editor, b"\x1b[F");
        assert_eq!(editor.cursor(), 3);
        assert_eq!(editor.feed(b'!'), LineEvent::Echo(b'!'));
        assert_eq!(editor.as_str(), "elo!");

        // Redraw helper includes cursor-back escape when cursor is before end.
        assert_eq!(
            format_redraw("rustic> ", "hello", 2),
            "\rrustic> hello\x1b[K\x1b[3D"
        );
    }

    #[test]
    fn ring_buffer_history_navigation_and_draft_preservation() {
        let mut editor = LineEditor::new();
        for cmd in ["help", "echo one", "ps"] {
            feed_bytes(&mut editor, cmd.as_bytes());
            assert_eq!(editor.feed(b'\n'), LineEvent::Submit);
            editor.clear();
        }
        assert_eq!(editor.history(), vec!["help", "echo one", "ps"]);

        // Start typing a draft, then walk up/down through history.
        feed_bytes(&mut editor, b"mk");
        feed_bytes(&mut editor, b"\x1b[A");
        assert_eq!(editor.as_str(), "ps");
        feed_bytes(&mut editor, b"\x1b[A");
        assert_eq!(editor.as_str(), "echo one");
        feed_bytes(&mut editor, b"\x1b[A");
        assert_eq!(editor.as_str(), "help");
        // Additional Up at oldest entry is ignored.
        assert_eq!(editor.feed(0x1b), LineEvent::Ignore);
        assert_eq!(editor.feed(b'['), LineEvent::Ignore);
        assert_eq!(editor.feed(b'A'), LineEvent::Ignore);
        assert_eq!(editor.as_str(), "help");

        // Walk back down and recover draft.
        feed_bytes(&mut editor, b"\x1b[B");
        assert_eq!(editor.as_str(), "echo one");
        feed_bytes(&mut editor, b"\x1b[B");
        assert_eq!(editor.as_str(), "ps");
        feed_bytes(&mut editor, b"\x1b[B");
        assert_eq!(editor.as_str(), "mk");
        assert_eq!(editor.cursor(), 2);
    }

    #[test]
    fn history_evicts_oldest_entries_beyond_capacity() {
        let mut editor = LineEditor::new();
        for i in 0..(MAX_HISTORY + 5) {
            let cmd = format!("cmd-{i}");
            feed_bytes(&mut editor, cmd.as_bytes());
            assert_eq!(editor.feed(b'\n'), LineEvent::Submit);
            editor.clear();
        }
        let hist = editor.history();
        assert_eq!(hist.len(), MAX_HISTORY);
        assert_eq!(hist[0], "cmd-5");
        assert_eq!(hist[MAX_HISTORY - 1], format!("cmd-{}", MAX_HISTORY + 4));
    }

    #[test]
    fn bounds_line_length_and_ignores_control_bytes() {
        let mut editor = LineEditor::new();
        assert_eq!(editor.feed(0x03), LineEvent::Ignore);
        for _ in 0..MAX_LINE {
            assert_eq!(editor.feed(b'a'), LineEvent::Echo(b'a'));
        }
        assert_eq!(editor.feed(b'b'), LineEvent::Ignore);
        assert_eq!(editor.as_str().len(), MAX_LINE);
    }

    #[test]
    fn preserves_utf8_multibyte_input_and_backspace() {
        let mut editor = LineEditor::new();
        let cmd = "ui action 1 5 set_value \"hola España\"";
        feed_bytes(&mut editor, cmd.as_bytes());
        assert_eq!(editor.as_str(), cmd);
        assert_eq!(editor.feed(b'\n'), LineEvent::Submit);
        assert_eq!(editor.history(), vec![cmd]);
        editor.clear();

        feed_bytes(&mut editor, "ñ!".as_bytes());
        assert_eq!(editor.as_str(), "ñ!");
        assert_eq!(editor.feed(0x7f), LineEvent::Backspace);
        assert_eq!(editor.as_str(), "ñ");
        assert_eq!(editor.feed(0x7f), LineEvent::Redraw);
        assert_eq!(editor.as_str(), "");
    }

    #[test]
    fn skips_install_os_password_lines_from_history() {
        let mut editor = LineEditor::new();
        for cmd in [
            "help",
            "install-os SecretPass2026!",
            "  install-os   AnotherSecret!  ",
            "install-other foo",
            "echo install-os",
            "ps",
        ] {
            feed_bytes(&mut editor, cmd.as_bytes());
            assert_eq!(editor.feed(b'\n'), LineEvent::Submit);
            editor.clear();
        }
        assert_eq!(
            editor.history(),
            vec!["help", "install-other foo", "echo install-os", "ps"]
        );
    }

    #[test]
    fn prompt_line_reader_echoes_username_and_suppresses_password_echo() {
        let mut user_reader = PromptLineReader::new(true, false);
        assert_eq!(user_reader.feed(b'j'), PromptEvent::Echo(b'j'));
        assert_eq!(user_reader.feed(b'x'), PromptEvent::Echo(b'x'));
        assert_eq!(user_reader.feed(0x7f), PromptEvent::Backspace);
        assert_eq!(user_reader.feed(b'o'), PromptEvent::Echo(b'o'));
        assert_eq!(user_reader.feed(b'e'), PromptEvent::Echo(b'e'));
        assert_eq!(user_reader.feed(b'\r'), PromptEvent::Submit);
        assert!(user_reader.prev_cr());
        let prev_cr = user_reader.prev_cr();
        assert_eq!(user_reader.into_string(), "joe");

        // Password reader swallows trailing LF from CRLF, suppresses ALL echo & backspace output,
        // ignores ANSI escape sequences, and preserves exact characters.
        let mut pass_reader = PromptLineReader::new(false, prev_cr);
        assert_eq!(pass_reader.feed(b'\n'), PromptEvent::Ignore);
        for &b in b"s3cX\x08r\x1b[Aet!" {
            assert_eq!(pass_reader.feed(b), PromptEvent::Ignore);
        }
        assert_eq!(pass_reader.feed(b'\r'), PromptEvent::Submit);
        let next_prev_cr = pass_reader.prev_cr();
        assert_eq!(pass_reader.into_string(), "s3cret!");

        // Passing `prev_cr` to `LineEditor` suppresses the trailing LF after login.
        let mut editor = LineEditor::new();
        editor.set_prev_cr(next_prev_cr);
        assert_eq!(editor.feed(b'\n'), LineEvent::Ignore);
        assert_eq!(editor.feed(b'p'), LineEvent::Echo(b'p'));
    }
}
