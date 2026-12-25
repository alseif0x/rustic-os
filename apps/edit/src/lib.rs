// SPDX-License-Identifier: Apache-2.0
//! Standalone disk-resident ANSI TUI text editor (`RusticEdit`, `/bin/edit.elf`).
//!
//! Runs in two clean Ring-3 modes:
//! 1. **Serial console mode** (invoked from interactive serial shell): `(vfs_ep, arg_vmo, arg_len)`
//!    reading/writing over `VfsClient` and `console_read`/`console_write`.
//! 2. **Ring-3 PTY mode** (invoked inside `/bin/desktop-term.elf` via `pty.spawn`):
//!    `(rbus_ep, arg_vmo, arg_len)` with `pty=<id> cols=<c> rows=<r> path=<target>`, speaking raw
//!    ANSI/VT100 over `pty.{read,write,close}` and persisting files strictly via scoped `RBus` `vfs.*`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod buffer;
pub mod ui;

use alloc::{format, string::String};

/// Parsed Ring-3 PTY launch configuration (`pty=<id> cols=<c> rows=<r> path=<target>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PtyLaunchArgs {
    pub pty_id: u64,
    pub cols: usize,
    pub rows: usize,
    pub path: String,
}

/// Decodes the UTF-8 target file path or PTY argument line from the bootstrap argument VMO.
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

/// Parses `pty=<id> cols=<c> rows=<r> path=<target>` when launched inside a Ring-3 PTY.
pub fn parse_pty_args(raw: &str) -> Option<PtyLaunchArgs> {
    if !raw.starts_with("pty=") {
        return None;
    }
    let mut pty_id = 0u64;
    let mut cols = ui::DEFAULT_COLS;
    let mut rows = ui::DEFAULT_ROWS;
    let mut path = String::new();
    for tok in raw.split_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            match k {
                "pty" => pty_id = v.parse::<u64>().ok()?,
                "cols" => cols = v.parse::<usize>().ok()?.clamp(16, 240),
                "rows" => rows = v.parse::<usize>().ok()?.clamp(4, 120),
                "path" if v.starts_with('/') && !v.contains("..") => {
                    path = String::from(v);
                }
                _ => {}
            }
        }
    }
    if pty_id == 0 || path.is_empty() {
        return None;
    }
    Some(PtyLaunchArgs {
        pty_id,
        cols,
        rows,
        path,
    })
}

/// Formats the status bar confirmation message after a successful save.
pub fn save_status_message(byte_count: usize) -> String {
    format!("[saved {byte_count} bytes]")
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use alloc::{format, string::String, vec, vec::Vec};
    use rustic_sdk::{
        rbus::{CallRequest, RBusClient, RBusError, Value},
        runtime,
        vfs::{VfsClient, VfsError},
        vmo::Vmo,
    };

    use crate::{
        PtyLaunchArgs,
        buffer::TextBuffer,
        decode_path_arg, parse_pty_args, save_status_message,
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

    fn rbus_req(
        service: &str,
        action: &str,
        resource: &str,
        args: Vec<(String, Value)>,
    ) -> CallRequest {
        CallRequest {
            service: String::from(service),
            action: String::from(action),
            resource: String::from(resource),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        }
    }

    fn pty_write(client: &mut RBusClient, pty_id: u64, bytes: &[u8]) {
        const CHUNK: usize = 8192;
        let mut off = 0usize;
        while off < bytes.len() {
            let end = (off + CHUNK).min(bytes.len());
            let _ = client.call(&rbus_req(
                "pty",
                "write",
                "service:pty",
                vec![
                    (String::from("pty_id"), Value::U64(pty_id)),
                    (String::from("role"), Value::Str(String::from("slave"))),
                    (String::from("data"), Value::Bytes(bytes[off..end].to_vec())),
                ],
            ));
            off = end;
        }
    }

    fn pty_render(
        client: &mut RBusClient,
        pty_id: u64,
        buffer: &TextBuffer,
        path: &str,
        status_note: Option<&str>,
        rows: usize,
        cols: usize,
    ) {
        let frame = ui::render(buffer, path, status_note, rows, cols);
        pty_write(client, pty_id, frame.as_bytes());
    }

    fn run_pty_mode(rbus_ep: u64, cfg: PtyLaunchArgs) -> u64 {
        let Ok(mut client) = RBusClient::connect(rbus_ep) else {
            return 4;
        };

        // Load initial file content strictly through scoped RBus vfs.read.
        let mut buffer = match client.call(&rbus_req(
            "vfs",
            "read",
            &cfg.path,
            vec![(String::from("path"), Value::Str(cfg.path.clone()))],
        )) {
            Ok(resp) if resp.status.is_ok() => match resp.payload.get("content") {
                Some(Value::Str(s)) => TextBuffer::from_text(s),
                Some(Value::Bytes(b)) => match core::str::from_utf8(b) {
                    Ok(s) => TextBuffer::from_text(s),
                    Err(_) => {
                        pty_write(
                            &mut client,
                            cfg.pty_id,
                            b"edit: file is not valid UTF-8\r\n",
                        );
                        let _ = client.call(&rbus_req(
                            "pty",
                            "close",
                            "service:pty",
                            vec![
                                (String::from("pty_id"), Value::U64(cfg.pty_id)),
                                (String::from("exit_code"), Value::U64(5)),
                            ],
                        ));
                        return 5;
                    }
                },
                _ => TextBuffer::new(),
            },
            Ok(resp) if resp.status == Err(RBusError::NotFound) => TextBuffer::new(),
            _ => TextBuffer::new(),
        };

        let mut rows = cfg.rows;
        let mut cols = cfg.cols;
        let mut last_resize_seq = 0u64;
        let mut decoder = KeyDecoder::new();
        let mut status_note: Option<String> = None;

        // Switch terminal into alternate screen buffer and render initial full-screen editor frame.
        pty_write(&mut client, cfg.pty_id, b"\x1b[?1049h\x1b[?25h");
        pty_render(
            &mut client,
            cfg.pty_id,
            &buffer,
            &cfg.path,
            status_note.as_deref(),
            rows,
            cols,
        );

        let wait_ep = client.endpoint_token();
        while let Ok(resp) = client.call(&rbus_req(
            "pty",
            "read",
            "service:pty",
            vec![
                (String::from("pty_id"), Value::U64(cfg.pty_id)),
                (String::from("role"), Value::Str(String::from("slave"))),
                (String::from("max_bytes"), Value::U64(256)),
            ],
        )) {
            if resp.status.is_err() {
                break;
            }
            if resp.payload.get("closed").and_then(Value::as_bool) == Some(true) {
                break;
            }
            let cur_cols = resp
                .payload
                .get("cols")
                .and_then(Value::as_u64)
                .unwrap_or(cols as u64)
                .clamp(16, 240) as usize;
            let cur_rows = resp
                .payload
                .get("rows")
                .and_then(Value::as_u64)
                .unwrap_or(rows as u64)
                .clamp(4, 120) as usize;
            let resize_seq = resp
                .payload
                .get("resize_seq")
                .and_then(Value::as_u64)
                .unwrap_or(last_resize_seq);

            let mut needs_redraw = false;
            if last_resize_seq != 0
                && (resize_seq != last_resize_seq || cur_cols != cols || cur_rows != rows)
            {
                cols = cur_cols;
                rows = cur_rows;
                needs_redraw = true;
            }
            last_resize_seq = resize_seq;

            let data: &[u8] = match resp.payload.get("data") {
                Some(Value::Bytes(b)) => b.as_slice(),
                _ => &[],
            };

            let mut quit = false;
            for &byte in data {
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
                        let len = text.len();
                        let save_resp = client.call(&rbus_req(
                            "vfs",
                            "write",
                            &cfg.path,
                            vec![
                                (String::from("path"), Value::Str(cfg.path.clone())),
                                (String::from("content"), Value::Str(text)),
                                (String::from("append"), Value::Bool(false)),
                            ],
                        ));
                        match save_resp {
                            Ok(r) if r.status.is_ok() => {
                                buffer.mark_clean();
                                status_note = Some(save_status_message(len));
                            }
                            Ok(r) => {
                                let code = r.status.err().map_or("io", |e| e.as_str());
                                status_note = Some(format!("[save error: {code}]"));
                            }
                            Err(e) => {
                                status_note = Some(format!("[save error: {e}]"));
                            }
                        }
                        pty_render(
                            &mut client,
                            cfg.pty_id,
                            &buffer,
                            &cfg.path,
                            status_note.as_deref(),
                            rows,
                            cols,
                        );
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
                pty_render(
                    &mut client,
                    cfg.pty_id,
                    &buffer,
                    &cfg.path,
                    status_note.as_deref(),
                    rows,
                    cols,
                );
            } else if data.is_empty() && wait_ep != 0 {
                let _ = runtime::wait_set(&[wait_ep], 2);
            }
        }

        // Restore primary screen buffer cleanly and notify PTY master of clean exit.
        pty_write(&mut client, cfg.pty_id, b"\x1b[0m\x1b[?1049l");
        let _ = client.call(&rbus_req(
            "pty",
            "close",
            "service:pty",
            vec![
                (String::from("pty_id"), Value::U64(cfg.pty_id)),
                (String::from("exit_code"), Value::U64(0)),
            ],
        ));
        drop(client);
        0
    }

    /// Guest entry point invoked with `(vfs_or_rbus_ep, arg_vmo_handle, arg_len)`.
    pub fn run(vfs_ep: u64, arg_vmo_handle: u64, arg_len: u64) -> u64 {
        if vfs_ep == 0 || arg_vmo_handle == 0 || arg_len == 0 {
            let _ = runtime::console_write(b"edit: missing VFS or path argument\r\n");
            return 1;
        }

        let raw_arg = {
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

        if let Some(pty_cfg) = parse_pty_args(&raw_arg) {
            return run_pty_mode(vfs_ep, pty_cfg);
        }

        let path = raw_arg;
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

    #[test]
    fn parses_pty_launch_args_and_rejects_traversal() {
        let cfg = parse_pty_args("pty=3 cols=92 rows=28 path=/home/user/notes.txt").unwrap();
        assert_eq!(cfg.pty_id, 3);
        assert_eq!(cfg.cols, 92);
        assert_eq!(cfg.rows, 28);
        assert_eq!(cfg.path, "/home/user/notes.txt");
        assert_eq!(parse_pty_args("/work/plain.txt"), None);
        assert_eq!(parse_pty_args("pty=1 path=/work/../etc/shadow"), None);
        assert_eq!(parse_pty_args("pty=0 path=/work/a.txt"), None);
    }
}
