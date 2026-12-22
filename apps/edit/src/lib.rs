// SPDX-License-Identifier: Apache-2.0
//! Standalone disk-resident ANSI TUI text editor (`RusticEdit`, `/bin/edit.elf`).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod buffer;
pub mod ui;

use alloc::{format, string::String};

/// Decodes the UTF-8 target file path carried inside the bootstrap argument VMO.
pub fn decode_path_arg(vmo_bytes: &[u8], arg_len: u64) -> Option<String> {
    let len = usize::try_from(arg_len).ok()?;
    if len == 0 || len > vmo_bytes.len() {
        return None;
    }
    let raw = core::str::from_utf8(&vmo_bytes[..len]).ok()?.trim();
    if raw.is_empty() || raw.bytes().any(|b| b <= 0x1f || b == 0x7f) {
        return None;
    }
    Some(String::from(raw))
}

/// Formats the status bar confirmation message after a successful save.
pub fn save_status_message(byte_count: usize) -> String {
    format!("[saved {byte_count} bytes]")
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use alloc::{format, string::String};
    use rustic_sdk::{
        runtime,
        vfs::{VfsClient, VfsError},
        vmo::Vmo,
    };

    use crate::{
        buffer::TextBuffer,
        decode_path_arg, save_status_message,
        ui::{self, KeyDecoder, KeyEvent},
    };

    fn render_screen(buffer: &TextBuffer, path: &str, status_note: Option<&str>) {
        let frame = ui::render(
            buffer,
            path,
            status_note,
            ui::DEFAULT_ROWS,
            ui::DEFAULT_COLS,
        );
        let _ = runtime::console_write(frame.as_bytes());
    }

    /// Guest entry point invoked with `(vfs_ep, arg_vmo_handle, arg_len)`.
    pub fn run(vfs_ep: u64, arg_vmo_handle: u64, arg_len: u64) -> u64 {
        if vfs_ep == 0 || arg_vmo_handle == 0 || arg_len == 0 {
            let _ = runtime::console_write(b"edit: missing VFS or path argument\r\n");
            return 1;
        }

        let path = {
            let vmo = Vmo::from_handle(arg_vmo_handle);
            let Ok(mapping) = vmo.map(false) else {
                let _ = vmo.close();
                let _ = runtime::console_write(b"edit: failed to map argument VMO\r\n");
                return 2;
            };
            let decoded = decode_path_arg(mapping.as_slice(), arg_len);
            let _ = mapping.unmap();
            let _ = vmo.close();
            match decoded {
                Some(p) => p,
                None => {
                    let _ = runtime::console_write(b"edit: invalid target path\r\n");
                    return 3;
                }
            }
        };

        let Ok(mut vfs) = VfsClient::connect(vfs_ep) else {
            let _ = runtime::console_write(b"edit: failed to connect to VFS\r\n");
            return 4;
        };

        let mut buffer = match vfs.read_to_vec(&path) {
            Ok(bytes) => match core::str::from_utf8(&bytes) {
                Ok(text) => TextBuffer::from_text(text),
                Err(_) => {
                    let _ = runtime::console_write(b"edit: file is not valid UTF-8\r\n");
                    drop(vfs);
                    return 5;
                }
            },
            Err(VfsError::NotFound) => TextBuffer::new(),
            Err(err) => {
                let msg = format!("edit: open {path}: {err}\r\n");
                let _ = runtime::console_write(msg.as_bytes());
                drop(vfs);
                return 6;
            }
        };

        let mut decoder = KeyDecoder::new();
        let mut status_note: Option<String> = None;
        let mut rx = [0u8; 64];

        render_screen(&buffer, &path, status_note.as_deref());

        loop {
            let count = match runtime::console_read(&mut rx) {
                Ok(n) if n > 0 => n,
                Ok(_) | Err(runtime::Error::WouldBlock) => {
                    if runtime::console_wait().is_err() {
                        break;
                    }
                    continue;
                }
                Err(_) => break,
            };

            let mut quit = false;
            let mut needs_redraw = false;

            for &byte in &rx[..count] {
                let Some(event) = decoder.feed(byte) else {
                    continue;
                };
                match event {
                    KeyEvent::Quit => {
                        quit = true;
                        break;
                    }
                    KeyEvent::Save => {
                        let text = buffer.to_text();
                        let raw = text.as_bytes();
                        match vfs.write_all(&path, raw, false) {
                            Ok(()) => {
                                buffer.mark_clean();
                                status_note = Some(save_status_message(raw.len()));
                            }
                            Err(err) => {
                                status_note = Some(format!("[save error: {err}]"));
                            }
                        }
                        render_screen(&buffer, &path, status_note.as_deref());
                        needs_redraw = false;
                    }
                    other => {
                        if ui::apply_edit_key(&mut buffer, other) {
                            status_note = None;
                            needs_redraw = true;
                        }
                    }
                }
            }

            if quit {
                break;
            }
            if needs_redraw {
                render_screen(&buffer, &path, status_note.as_deref());
            }
        }

        let _ = runtime::console_write(ui::exit_sequence().as_bytes());
        drop(vfs);
        0
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::run;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_valid_path_arg_and_rejects_malformed_inputs() {
        let mut page = [0u8; 64];
        let p = b"/work/edited.txt";
        page[..p.len()].copy_from_slice(p);

        assert_eq!(
            decode_path_arg(&page, p.len() as u64).as_deref(),
            Some("/work/edited.txt")
        );
        assert_eq!(decode_path_arg(&page, 0), None);
        assert_eq!(decode_path_arg(&page, 65), None);
        assert_eq!(decode_path_arg(b"/work/\x00bad", 10), None);
        assert_eq!(decode_path_arg(&[0xff, 0xfe], 2), None);
        assert_eq!(save_status_message(30), "[saved 30 bytes]");
    }
}
