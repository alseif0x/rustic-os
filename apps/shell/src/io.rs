// SPDX-License-Identifier: Apache-2.0
//! Bounded serial line editor (pure) and guest console transport.

pub const MAX_LINE: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineEvent {
    Ignore,
    Echo(u8),
    Backspace,
    Submit,
}

/// Fixed-capacity ASCII line buffer with backspace and CRLF normalization.
pub struct LineEditor {
    buf: [u8; MAX_LINE],
    len: usize,
    prev_cr: bool,
}

impl Default for LineEditor {
    fn default() -> Self {
        Self::new()
    }
}

impl LineEditor {
    pub const fn new() -> Self {
        Self {
            buf: [0; MAX_LINE],
            len: 0,
            prev_cr: false,
        }
    }

    pub fn feed(&mut self, byte: u8) -> LineEvent {
        if byte == b'\n' && self.prev_cr {
            self.prev_cr = false;
            return LineEvent::Ignore;
        }
        self.prev_cr = byte == b'\r';
        match byte {
            b'\r' | b'\n' => LineEvent::Submit,
            0x08 | 0x7f => {
                if self.len > 0 {
                    self.len -= 1;
                    LineEvent::Backspace
                } else {
                    LineEvent::Ignore
                }
            }
            0x20..=0x7e => {
                if self.len < MAX_LINE {
                    self.buf[self.len] = byte;
                    self.len += 1;
                    LineEvent::Echo(byte)
                } else {
                    LineEvent::Ignore
                }
            }
            _ => LineEvent::Ignore,
        }
    }

    pub fn as_str(&self) -> &str {
        // Every accepted byte is verified printable ASCII (0x20..=0x7e).
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }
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
        editor.clear();
        assert_eq!(editor.feed(b'\n'), LineEvent::Ignore);
        assert_eq!(editor.as_str(), "");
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
}
