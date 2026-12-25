// SPDX-License-Identifier: Apache-2.0
//! Capability-sandboxed WASI `wasi_snapshot_preview1` host bridge mapped onto `RBus`.
//!
//! Zero ambient authority: every `path_open`, `fd_read`, and `fd_write` is
//! canonicalized strictly inside `preopen_dir` (rejecting `..`, leading `/`, and
//! NUL escapes with `ERRNO_ACCES`) and forwarded to [`WasiHost`], which enforces
//! kernel-authenticated `ADR-0002` grants on `RBus`.

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};

use crate::vm::{HostDispatcher, Trap, Val};

/// WASI `errno` values (`wasi_snapshot_preview1`).
pub const ERRNO_SUCCESS: u16 = 0;
pub const ERRNO_ACCES: u16 = 2;
pub const ERRNO_BADF: u16 = 8;
pub const ERRNO_FAULT: u16 = 21;
pub const ERRNO_EINVAL: u16 = 28;
pub const ERRNO_IO: u16 = 29;
pub const ERRNO_NOENT: u16 = 44;
pub const ERRNO_NOSYS: u16 = 52;
pub const ERRNO_PERM: u16 = 63;

/// WASI `oflags` bitmask (`path_open`).
pub const OFLAGS_CREAT: u32 = 1 << 0;
pub const OFLAGS_TRUNC: u32 = 1 << 3;

/// WASI `rights` bitmask (subset used to classify write intent).
pub const RIGHT_FD_READ: u64 = 1 << 1;
pub const RIGHT_FD_WRITE: u64 = 1 << 6;

/// Preopened capability root directory file descriptor.
pub const PREOPEN_FD: u32 = 3;
/// Maximum simultaneously open regular file descriptors per sandbox.
pub const MAX_OPEN_FDS: usize = 32;
/// Maximum buffered regular file size inside one WASI sandbox (256 KiB).
pub const MAX_FILE_BYTES: usize = 256 * 1024;
/// Maximum captured stdout/stderr bytes per sandbox run (64 KiB).
pub const MAX_STDIO_BYTES: usize = 64 * 1024;

/// Maximum graphical RGBA surface bytes accepted per `rustic_ui_v1::ui_present_rgba` call.
pub const MAX_UI_SURFACE_BYTES: usize = 256 * 1024;
/// Maximum `ui_open` window title UTF-8 bytes.
pub const MAX_UI_TITLE_BYTES: usize = 128;

/// Abstract capability host backing a WASI sandbox (implemented over `RBusClient`
/// in Ring-3 `/bin/wasm-run.elf` and mocked in host tests).
pub trait WasiHost {
    fn read_file(&mut self, abs_path: &str) -> Result<Vec<u8>, u16>;
    fn write_file(&mut self, abs_path: &str, data: &[u8]) -> Result<(), u16>;
    fn clock_monotonic_ns(&mut self) -> u64;
    fn clock_realtime_ns(&mut self) -> u64;
    fn fill_random(&mut self, dst: &mut [u8]) -> Result<(), u16>;

    /// Optional metadata lookup returning `(byte_size, is_directory)` for `path_filestat_get`.
    fn stat_file(&mut self, abs_path: &str) -> Result<(u64, bool), u16> {
        self.read_file(abs_path).map(|b| (b.len() as u64, false))
    }

    /// Optional directory creation for `path_create_directory` (requires `allow_write`).
    fn mkdir(&mut self, _abs_path: &str) -> Result<(), u16> {
        Err(ERRNO_NOSYS)
    }

    /// Optional regular file deletion for `path_unlink_file` (requires `allow_write`).
    fn unlink(&mut self, _abs_path: &str) -> Result<(), u16> {
        Err(ERRNO_NOSYS)
    }

    /// Optional `rustic_audio_v1` PCM tone synthesis (`service:audio` grant required).
    fn audio_tone(&mut self, _freq_hz: u32, _duration_ms: u32) -> Result<(), u16> {
        Err(ERRNO_NOSYS)
    }

    /// Optional `rustic_audio_v1` 48 kHz 16-bit stereo `S16_LE` streaming PCM write onto mixer
    /// channel `channel` (`0..=3`, `service:audio` grant required). Returns frames written.
    fn audio_pcm_write(
        &mut self,
        _channel: u32,
        _pcm_s16le_48k_stereo: &[u8],
        _flush: bool,
    ) -> Result<u32, u16> {
        Err(ERRNO_NOSYS)
    }

    /// Optional `rustic_ui_v1` graphical window open (`service:ui` grant required).
    fn ui_open(&mut self, _title: &str, _width: u32, _height: u32) -> Result<u32, u16> {
        Err(ERRNO_NOSYS)
    }

    /// Optional `rustic_ui_v1` interactive semantic button registration (`slot` in `1..=4`).
    #[allow(clippy::too_many_arguments)]
    fn ui_set_button(
        &mut self,
        _window_id: u32,
        _slot: u32,
        _x: u32,
        _y: u32,
        _w: u32,
        _h: u32,
        _label: &str,
    ) -> Result<(), u16> {
        Err(ERRNO_NOSYS)
    }

    /// Optional `rustic_ui_v1` RGBA8888 pixel surface presentation (`[R, G, B, A]` per pixel).
    fn ui_present_rgba(
        &mut self,
        _window_id: u32,
        _width: u32,
        _height: u32,
        _rgba: &[u8],
    ) -> Result<(), u16> {
        Err(ERRNO_NOSYS)
    }

    /// Optional `rustic_ui_v1` non-blocking UI event poll.
    /// Returns `(kind, code, x, y)` where `kind`: `0` = none, `1` = click/action, `2` = closed.
    fn ui_poll_event(&mut self, _window_id: u32) -> Result<(u32, u32, u32, u32), u16> {
        Err(ERRNO_NOSYS)
    }

    /// Optional `rustic_ui_v1` cooperative sleep/yield between frames.
    fn ui_sleep_ms(&mut self, _ms: u32) -> Result<(), u16> {
        Ok(())
    }

    /// Optional `rustic_ui_v1` window close.
    fn ui_close(&mut self, _window_id: u32) -> Result<(), u16> {
        Err(ERRNO_NOSYS)
    }
}

struct OpenFile {
    abs_path: String,
    data: Vec<u8>,
    cursor: usize,
    writable: bool,
    dirty: bool,
}

/// Stateful WASI `wasi_snapshot_preview1` environment attached to a WASM [`Instance`](crate::vm::Instance).
pub struct WasiContext<H: WasiHost> {
    host: H,
    args: Vec<String>,
    preopen_dir: String,
    allow_write: bool,
    open_files: BTreeMap<u32, OpenFile>,
    next_fd: u32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

impl<H: WasiHost> WasiContext<H> {
    pub fn new(host: H, args: Vec<String>, preopen_dir: String, allow_write: bool) -> Self {
        let normalized_root = normalize_root(&preopen_dir);
        Self {
            host,
            args,
            preopen_dir: normalized_root,
            allow_write,
            open_files: BTreeMap::new(),
            next_fd: PREOPEN_FD + 1,
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
    }

    pub fn stdout(&self) -> &[u8] {
        &self.stdout
    }

    pub fn stderr(&self) -> &[u8] {
        &self.stderr
    }

    pub fn into_host(self) -> H {
        self.host
    }

    fn write_u16(memory: &mut [u8], ptr: u32, val: u16) -> Result<(), u16> {
        let p = ptr as usize;
        let end = p.checked_add(2).ok_or(ERRNO_FAULT)?;
        let dst = memory.get_mut(p..end).ok_or(ERRNO_FAULT)?;
        dst.copy_from_slice(&val.to_le_bytes());
        Ok(())
    }

    fn write_u32(memory: &mut [u8], ptr: u32, val: u32) -> Result<(), u16> {
        let p = ptr as usize;
        let end = p.checked_add(4).ok_or(ERRNO_FAULT)?;
        let dst = memory.get_mut(p..end).ok_or(ERRNO_FAULT)?;
        dst.copy_from_slice(&val.to_le_bytes());
        Ok(())
    }

    fn write_u64(memory: &mut [u8], ptr: u32, val: u64) -> Result<(), u16> {
        let p = ptr as usize;
        let end = p.checked_add(8).ok_or(ERRNO_FAULT)?;
        let dst = memory.get_mut(p..end).ok_or(ERRNO_FAULT)?;
        dst.copy_from_slice(&val.to_le_bytes());
        Ok(())
    }

    fn read_u32(memory: &[u8], ptr: u32) -> Result<u32, u16> {
        let p = ptr as usize;
        let end = p.checked_add(4).ok_or(ERRNO_FAULT)?;
        let src = memory.get(p..end).ok_or(ERRNO_FAULT)?;
        Ok(u32::from_le_bytes([src[0], src[1], src[2], src[3]]))
    }

    fn handle_args_sizes_get(&self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let argc_ptr = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let argv_buf_size_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let buf_bytes: usize = self.args.iter().map(|s| s.len() + 1).sum();
        if Self::write_u32(memory, argc_ptr, self.args.len() as u32).is_err()
            || Self::write_u32(memory, argv_buf_size_ptr, buf_bytes as u32).is_err()
        {
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    fn handle_args_get(&self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let mut argv_ptr = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let mut buf_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        for arg in &self.args {
            if Self::write_u32(memory, argv_ptr, buf_ptr).is_err() {
                return Ok(ERRNO_FAULT);
            }
            argv_ptr = argv_ptr.wrapping_add(4);
            let bytes = arg.as_bytes();
            let start = buf_ptr as usize;
            let Some(end) = start.checked_add(bytes.len() + 1) else {
                return Ok(ERRNO_FAULT);
            };
            let Some(dst) = memory.get_mut(start..end) else {
                return Ok(ERRNO_FAULT);
            };
            dst[..bytes.len()].copy_from_slice(bytes);
            dst[bytes.len()] = 0;
            buf_ptr = buf_ptr.wrapping_add((bytes.len() + 1) as u32);
        }
        Ok(ERRNO_SUCCESS)
    }

    fn handle_environ_sizes_get(&self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let count_ptr = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let size_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        if Self::write_u32(memory, count_ptr, 0).is_err()
            || Self::write_u32(memory, size_ptr, 0).is_err()
        {
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    fn handle_fd_prestat_get(&self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let buf_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        if fd != PREOPEN_FD {
            return Ok(ERRNO_BADF);
        }
        // prestat: u8 tag (0 = dir), 3 bytes pad, u32 pr_name_len.
        if Self::write_u32(memory, buf_ptr, 0).is_err()
            || Self::write_u32(
                memory,
                buf_ptr.wrapping_add(4),
                self.preopen_dir.len() as u32,
            )
            .is_err()
        {
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    fn handle_fd_prestat_dir_name(&self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let path_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let path_len = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        if fd != PREOPEN_FD {
            return Ok(ERRNO_BADF);
        }
        let name = self.preopen_dir.as_bytes();
        let copy_len = path_len.min(name.len());
        let start = path_ptr as usize;
        let Some(end) = start.checked_add(copy_len) else {
            return Ok(ERRNO_FAULT);
        };
        let Some(dst) = memory.get_mut(start..end) else {
            return Ok(ERRNO_FAULT);
        };
        dst.copy_from_slice(&name[..copy_len]);
        Ok(ERRNO_SUCCESS)
    }

    fn handle_fd_fdstat_get(&self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let buf_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let (filetype, rights): (u8, u64) = match fd {
            0..=2 => (2, RIGHT_FD_READ | RIGHT_FD_WRITE), // character device
            PREOPEN_FD => (
                3, // directory
                if self.allow_write {
                    RIGHT_FD_READ | RIGHT_FD_WRITE | (1 << 13)
                } else {
                    RIGHT_FD_READ | (1 << 13)
                },
            ),
            other => match self.open_files.get(&other) {
                Some(f) => (
                    4, // regular file
                    if f.writable {
                        RIGHT_FD_READ | RIGHT_FD_WRITE
                    } else {
                        RIGHT_FD_READ
                    },
                ),
                None => return Ok(ERRNO_BADF),
            },
        };
        // 24-byte fdstat struct: u8 filetype, u8 pad, u16 flags, u32 pad, u64 base, u64 inheriting.
        let start = buf_ptr as usize;
        let Some(end) = start.checked_add(24) else {
            return Ok(ERRNO_FAULT);
        };
        if end > memory.len() {
            return Ok(ERRNO_FAULT);
        }
        memory[start..end].fill(0);
        memory[start] = filetype;
        let _ = Self::write_u16(memory, buf_ptr.wrapping_add(2), 0);
        let _ = Self::write_u64(memory, buf_ptr.wrapping_add(8), rights);
        let _ = Self::write_u64(memory, buf_ptr.wrapping_add(16), rights);
        Ok(ERRNO_SUCCESS)
    }

    fn handle_path_open(&mut self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        if args.len() < 9 {
            return Err(Trap::TypeMismatch);
        }
        let dirfd = args[0].as_i32()? as u32;
        let path_ptr = args[2].as_i32()? as u32 as usize;
        let path_len = args[3].as_i32()? as u32 as usize;
        let oflags = args[4].as_i32()? as u32;
        let rights_base = args[5].as_i64()? as u64;
        let opened_fd_ptr = args[8].as_i32()? as u32;

        if dirfd != PREOPEN_FD {
            return Ok(ERRNO_BADF);
        }
        if self.open_files.len() >= MAX_OPEN_FDS {
            return Ok(ERRNO_IO);
        }
        let Some(path_end) = path_ptr.checked_add(path_len) else {
            return Ok(ERRNO_FAULT);
        };
        let Some(path_raw) = memory.get(path_ptr..path_end) else {
            return Ok(ERRNO_FAULT);
        };
        let Ok(rel_path) = core::str::from_utf8(path_raw) else {
            return Ok(ERRNO_EINVAL);
        };
        let abs_path = match resolve_wasi_path(&self.preopen_dir, rel_path) {
            Ok(p) => p,
            Err(errno) => return Ok(errno),
        };

        let want_write =
            (rights_base & RIGHT_FD_WRITE) != 0 || (oflags & (OFLAGS_CREAT | OFLAGS_TRUNC)) != 0;
        if want_write && !self.allow_write {
            return Ok(ERRNO_ACCES);
        }

        let (data, dirty) = if (oflags & OFLAGS_TRUNC) != 0 {
            (Vec::new(), true)
        } else {
            match self.host.read_file(&abs_path) {
                Ok(bytes) => (bytes, false),
                Err(ERRNO_NOENT) if (oflags & OFLAGS_CREAT) != 0 => (Vec::new(), true),
                Err(errno) => return Ok(errno),
            }
        };

        // If `OFLAGS_CREAT | OFLAGS_TRUNC` created a brand new empty file, verify write
        // authority eagerly through `WasiHost` so capability denials surface at `path_open`.
        if dirty && let Err(errno) = self.host.write_file(&abs_path, &data) {
            return Ok(errno);
        }

        let fd = self.next_fd;
        self.next_fd = self.next_fd.saturating_add(1);
        self.open_files.insert(
            fd,
            OpenFile {
                abs_path,
                data,
                cursor: 0,
                writable: want_write,
                dirty: false,
            },
        );
        if Self::write_u32(memory, opened_fd_ptr, fd).is_err() {
            self.open_files.remove(&fd);
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    fn handle_fd_write(&mut self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let iovs_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let iovs_len = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let nwritten_ptr = args.get(3).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;

        let mut chunk = Vec::new();
        for i in 0..iovs_len.min(64) {
            let entry = iovs_ptr.wrapping_add(i.wrapping_mul(8));
            let Ok(buf_ptr) = Self::read_u32(memory, entry) else {
                return Ok(ERRNO_FAULT);
            };
            let Ok(buf_len) = Self::read_u32(memory, entry.wrapping_add(4)) else {
                return Ok(ERRNO_FAULT);
            };
            let start = buf_ptr as usize;
            let Some(end) = start.checked_add(buf_len as usize) else {
                return Ok(ERRNO_FAULT);
            };
            let Some(slice) = memory.get(start..end) else {
                return Ok(ERRNO_FAULT);
            };
            if chunk.len().saturating_add(slice.len()) > MAX_FILE_BYTES {
                return Ok(ERRNO_IO);
            }
            chunk.extend_from_slice(slice);
        }

        let written = chunk.len() as u32;
        match fd {
            1 => {
                let avail = MAX_STDIO_BYTES.saturating_sub(self.stdout.len());
                self.stdout
                    .extend_from_slice(&chunk[..chunk.len().min(avail)]);
            }
            2 => {
                let avail = MAX_STDIO_BYTES.saturating_sub(self.stderr.len());
                self.stderr
                    .extend_from_slice(&chunk[..chunk.len().min(avail)]);
            }
            other => {
                let Some(file) = self.open_files.get_mut(&other) else {
                    return Ok(ERRNO_BADF);
                };
                if !file.writable {
                    return Ok(ERRNO_ACCES);
                }
                let end = file.cursor.saturating_add(chunk.len());
                if end > MAX_FILE_BYTES {
                    return Ok(ERRNO_IO);
                }
                if end > file.data.len() {
                    file.data.resize(end, 0);
                }
                file.data[file.cursor..end].copy_from_slice(&chunk);
                file.cursor = end;
                file.dirty = true;
                if let Err(errno) = self.host.write_file(&file.abs_path, &file.data) {
                    return Ok(errno);
                }
                file.dirty = false;
            }
        }

        if Self::write_u32(memory, nwritten_ptr, written).is_err() {
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    fn handle_fd_read(&mut self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let iovs_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let iovs_len = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let nread_ptr = args.get(3).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;

        let Some(file) = self.open_files.get_mut(&fd) else {
            return Ok(ERRNO_BADF);
        };
        let mut total = 0u32;
        for i in 0..iovs_len.min(64) {
            let entry = iovs_ptr.wrapping_add(i.wrapping_mul(8));
            let Ok(buf_ptr) = Self::read_u32(memory, entry) else {
                return Ok(ERRNO_FAULT);
            };
            let Ok(buf_len) = Self::read_u32(memory, entry.wrapping_add(4)) else {
                return Ok(ERRNO_FAULT);
            };
            let avail = file.data.len().saturating_sub(file.cursor);
            let take = avail.min(buf_len as usize);
            if take > 0 {
                let start = buf_ptr as usize;
                let Some(end) = start.checked_add(take) else {
                    return Ok(ERRNO_FAULT);
                };
                let Some(dst) = memory.get_mut(start..end) else {
                    return Ok(ERRNO_FAULT);
                };
                dst.copy_from_slice(&file.data[file.cursor..file.cursor + take]);
                file.cursor += take;
                total = total.saturating_add(take as u32);
            }
        }
        if Self::write_u32(memory, nread_ptr, total).is_err() {
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    fn handle_fd_seek(&mut self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let offset = args.get(1).ok_or(Trap::TypeMismatch)?.as_i64()?;
        let whence = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let out_ptr = args.get(3).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;

        let Some(file) = self.open_files.get_mut(&fd) else {
            return Ok(ERRNO_BADF);
        };
        let base: i64 = match whence {
            0 => 0,
            1 => file.cursor as i64,
            2 => file.data.len() as i64,
            _ => return Ok(ERRNO_EINVAL),
        };
        let next = base.saturating_add(offset);
        if next < 0 {
            return Ok(ERRNO_EINVAL);
        }
        file.cursor = (next as usize).min(MAX_FILE_BYTES);
        if Self::write_u64(memory, out_ptr, file.cursor as u64).is_err() {
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    fn handle_fd_close(&mut self, args: &[Val]) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        if fd <= PREOPEN_FD {
            return Ok(ERRNO_SUCCESS);
        }
        let Some(file) = self.open_files.remove(&fd) else {
            return Ok(ERRNO_BADF);
        };
        if file.dirty
            && let Err(errno) = self.host.write_file(&file.abs_path, &file.data)
        {
            return Ok(errno);
        }
        Ok(ERRNO_SUCCESS)
    }

    fn handle_clock_time_get(&mut self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let clock_id = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let out_ptr = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let ns = match clock_id {
            0 => self.host.clock_realtime_ns(),
            1 => self.host.clock_monotonic_ns(),
            _ => return Ok(ERRNO_EINVAL),
        };
        if Self::write_u64(memory, out_ptr, ns).is_err() {
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    fn handle_random_get(&mut self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let buf_ptr = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let buf_len = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let Some(end) = buf_ptr.checked_add(buf_len) else {
            return Ok(ERRNO_FAULT);
        };
        let Some(dst) = memory.get_mut(buf_ptr..end) else {
            return Ok(ERRNO_FAULT);
        };
        match self.host.fill_random(dst) {
            Ok(()) => Ok(ERRNO_SUCCESS),
            Err(errno) => Ok(errno),
        }
    }

    fn handle_ui_open(&mut self, args: &[Val], memory: &[u8]) -> Result<i32, Trap> {
        let title_ptr = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let title_len = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let width = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let height = args.get(3).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        if title_len == 0
            || title_len > MAX_UI_TITLE_BYTES
            || width == 0
            || height == 0
            || width > 640
            || height > 480
        {
            return Ok(-i32::from(ERRNO_EINVAL));
        }
        let Some(end) = title_ptr.checked_add(title_len) else {
            return Ok(-i32::from(ERRNO_FAULT));
        };
        let Some(raw) = memory.get(title_ptr..end) else {
            return Ok(-i32::from(ERRNO_FAULT));
        };
        let Ok(title) = core::str::from_utf8(raw) else {
            return Ok(-i32::from(ERRNO_EINVAL));
        };
        match self.host.ui_open(title, width, height) {
            Ok(win_id) if win_id > 0 && win_id <= i32::MAX as u32 => Ok(win_id as i32),
            Ok(_) => Ok(-i32::from(ERRNO_IO)),
            Err(errno) => Ok(-i32::from(errno)),
        }
    }

    fn handle_ui_present_rgba(&mut self, args: &[Val], memory: &[u8]) -> Result<i32, Trap> {
        let win_id = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let width = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let height = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let buf_ptr = args.get(3).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let buf_len = args.get(4).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let Some(expected) = (width as usize)
            .checked_mul(height as usize)
            .and_then(|px| px.checked_mul(4))
        else {
            return Ok(i32::from(ERRNO_EINVAL));
        };
        if win_id == 0
            || width == 0
            || height == 0
            || width > 640
            || height > 480
            || buf_len != expected
            || buf_len > MAX_UI_SURFACE_BYTES
        {
            return Ok(i32::from(ERRNO_EINVAL));
        }
        let Some(end) = buf_ptr.checked_add(buf_len) else {
            return Ok(i32::from(ERRNO_FAULT));
        };
        let Some(rgba) = memory.get(buf_ptr..end) else {
            return Ok(i32::from(ERRNO_FAULT));
        };
        match self.host.ui_present_rgba(win_id, width, height, rgba) {
            Ok(()) => Ok(i32::from(ERRNO_SUCCESS)),
            Err(errno) => Ok(i32::from(errno)),
        }
    }

    fn handle_ui_poll_event(&mut self, args: &[Val], memory: &mut [u8]) -> Result<i32, Trap> {
        let win_id = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let out_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        if win_id == 0 {
            return Ok(-i32::from(ERRNO_EINVAL));
        }
        match self.host.ui_poll_event(win_id) {
            Ok((kind, code, x, y)) => {
                if out_ptr != 0
                    && (Self::write_u32(memory, out_ptr, kind).is_err()
                        || Self::write_u32(memory, out_ptr.wrapping_add(4), code).is_err()
                        || Self::write_u32(memory, out_ptr.wrapping_add(8), x).is_err()
                        || Self::write_u32(memory, out_ptr.wrapping_add(12), y).is_err())
                {
                    return Ok(-i32::from(ERRNO_FAULT));
                }
                Ok(kind as i32)
            }
            Err(errno) => Ok(-i32::from(errno)),
        }
    }

    fn handle_ui_sleep_ms(&mut self, args: &[Val]) -> Result<i32, Trap> {
        let ms = (args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32).clamp(1, 500);
        match self.host.ui_sleep_ms(ms) {
            Ok(()) => Ok(i32::from(ERRNO_SUCCESS)),
            Err(errno) => Ok(i32::from(errno)),
        }
    }

    fn write_filestat(memory: &mut [u8], ptr: u32, filetype: u8, size: u64) -> Result<(), u16> {
        let start = ptr as usize;
        let end = start.checked_add(64).ok_or(ERRNO_FAULT)?;
        if end > memory.len() {
            return Err(ERRNO_FAULT);
        }
        memory[start..end].fill(0);
        memory[start + 16] = filetype;
        Self::write_u64(memory, ptr.wrapping_add(24), 1)?; // nlink = 1
        Self::write_u64(memory, ptr.wrapping_add(32), size)?;
        Ok(())
    }

    fn handle_clock_res_get(&self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let clock_id = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let out_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        if clock_id > 1 {
            return Ok(ERRNO_EINVAL);
        }
        // RusticOS PIT/LAPIC tick resolution: 1 ms (1_000_000 ns).
        if Self::write_u64(memory, out_ptr, 1_000_000).is_err() {
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    fn handle_fd_filestat_get(&self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let out_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let (filetype, size) = match fd {
            0..=2 => (2u8, 0u64),
            PREOPEN_FD => (3u8, 0u64),
            other => match self.open_files.get(&other) {
                Some(f) => (4u8, f.data.len() as u64),
                None => return Ok(ERRNO_BADF),
            },
        };
        if Self::write_filestat(memory, out_ptr, filetype, size).is_err() {
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    fn handle_path_filestat_get(&mut self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        if args.len() < 5 {
            return Err(Trap::TypeMismatch);
        }
        let dirfd = args[0].as_i32()? as u32;
        let path_ptr = args[2].as_i32()? as u32 as usize;
        let path_len = args[3].as_i32()? as u32 as usize;
        let out_ptr = args[4].as_i32()? as u32;
        if dirfd != PREOPEN_FD {
            return Ok(ERRNO_BADF);
        }
        let Some(path_end) = path_ptr.checked_add(path_len) else {
            return Ok(ERRNO_FAULT);
        };
        let Some(raw) = memory.get(path_ptr..path_end) else {
            return Ok(ERRNO_FAULT);
        };
        let Ok(rel) = core::str::from_utf8(raw) else {
            return Ok(ERRNO_EINVAL);
        };
        let abs_path = match resolve_wasi_path(&self.preopen_dir, rel) {
            Ok(p) => p,
            Err(errno) => return Ok(errno),
        };
        let (size, is_dir) = match self.host.stat_file(&abs_path) {
            Ok(pair) => pair,
            Err(errno) => return Ok(errno),
        };
        let filetype = if is_dir { 3u8 } else { 4u8 };
        if Self::write_filestat(memory, out_ptr, filetype, size).is_err() {
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    fn handle_path_create_directory(&mut self, args: &[Val], memory: &[u8]) -> Result<u16, Trap> {
        let dirfd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let path_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let path_len = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        if dirfd != PREOPEN_FD {
            return Ok(ERRNO_BADF);
        }
        if !self.allow_write {
            return Ok(ERRNO_ACCES);
        }
        let Some(end) = path_ptr.checked_add(path_len) else {
            return Ok(ERRNO_FAULT);
        };
        let Some(raw) = memory.get(path_ptr..end) else {
            return Ok(ERRNO_FAULT);
        };
        let Ok(rel) = core::str::from_utf8(raw) else {
            return Ok(ERRNO_EINVAL);
        };
        let abs_path = match resolve_wasi_path(&self.preopen_dir, rel) {
            Ok(p) => p,
            Err(errno) => return Ok(errno),
        };
        match self.host.mkdir(&abs_path) {
            Ok(()) => Ok(ERRNO_SUCCESS),
            Err(errno) => Ok(errno),
        }
    }

    fn handle_path_unlink_file(&mut self, args: &[Val], memory: &[u8]) -> Result<u16, Trap> {
        let dirfd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let path_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let path_len = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        if dirfd != PREOPEN_FD {
            return Ok(ERRNO_BADF);
        }
        if !self.allow_write {
            return Ok(ERRNO_ACCES);
        }
        let Some(end) = path_ptr.checked_add(path_len) else {
            return Ok(ERRNO_FAULT);
        };
        let Some(raw) = memory.get(path_ptr..end) else {
            return Ok(ERRNO_FAULT);
        };
        let Ok(rel) = core::str::from_utf8(raw) else {
            return Ok(ERRNO_EINVAL);
        };
        let abs_path = match resolve_wasi_path(&self.preopen_dir, rel) {
            Ok(p) => p,
            Err(errno) => return Ok(errno),
        };
        match self.host.unlink(&abs_path) {
            Ok(()) => Ok(ERRNO_SUCCESS),
            Err(errno) => Ok(errno),
        }
    }

    fn handle_fd_tell(&self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let out_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let Some(file) = self.open_files.get(&fd) else {
            return Ok(ERRNO_BADF);
        };
        if Self::write_u64(memory, out_ptr, file.cursor as u64).is_err() {
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    fn handle_fd_sync(&mut self, args: &[Val]) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        if fd <= PREOPEN_FD {
            return Ok(ERRNO_SUCCESS);
        }
        let Some(file) = self.open_files.get_mut(&fd) else {
            return Ok(ERRNO_BADF);
        };
        if file.dirty {
            if let Err(errno) = self.host.write_file(&file.abs_path, &file.data) {
                return Ok(errno);
            }
            file.dirty = false;
        }
        Ok(ERRNO_SUCCESS)
    }

    fn handle_poll_oneoff(&mut self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let in_ptr = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let out_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let nsubs = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let nevents_ptr = args.get(3).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        if nsubs == 0 || nsubs > 16 {
            return Ok(ERRNO_EINVAL);
        }
        let Some(in_end) = in_ptr.checked_add(nsubs * 48) else {
            return Ok(ERRNO_FAULT);
        };
        let Some(out_end) = out_ptr.checked_add(nsubs * 32) else {
            return Ok(ERRNO_FAULT);
        };
        if in_end > memory.len() || out_end > memory.len() {
            return Ok(ERRNO_FAULT);
        }
        let mut sleep_ms = 0u32;
        let mut produced = 0u32;
        for idx in 0..nsubs {
            let sub_off = in_ptr + idx * 48;
            let userdata = u64::from_le_bytes(memory[sub_off..sub_off + 8].try_into().unwrap());
            let tag = memory[sub_off + 8];
            if tag == 0 {
                // Clock subscription: timeout at +24 (u64 ns).
                let timeout_ns =
                    u64::from_le_bytes(memory[sub_off + 24..sub_off + 32].try_into().unwrap());
                let ms = ((timeout_ns / 1_000_000) as u32).clamp(1, 500);
                sleep_ms = sleep_ms.max(ms);
            }
            let ev_off = out_ptr + (produced as usize) * 32;
            memory[ev_off..ev_off + 32].fill(0);
            memory[ev_off..ev_off + 8].copy_from_slice(&userdata.to_le_bytes());
            memory[ev_off + 10] = tag;
            produced += 1;
        }
        if sleep_ms > 0 {
            let _ = self.host.ui_sleep_ms(sleep_ms);
        }
        if Self::write_u32(memory, nevents_ptr, produced).is_err() {
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    fn handle_audio_tone(&mut self, args: &[Val]) -> Result<i32, Trap> {
        let freq_hz = (args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32).clamp(60, 8000);
        let duration_ms = (args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32).clamp(10, 2000);
        match self.host.audio_tone(freq_hz, duration_ms) {
            Ok(()) => Ok(i32::from(ERRNO_SUCCESS)),
            Err(errno) => Ok(i32::from(errno)),
        }
    }

    fn handle_audio_pcm_write(&mut self, args: &[Val], memory: &[u8]) -> Result<i32, Trap> {
        let ptr = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let len = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        self.dispatch_pcm_write(0, ptr, len, true, memory)
    }

    fn handle_audio_pcm_write_ch(&mut self, args: &[Val], memory: &[u8]) -> Result<i32, Trap> {
        let channel = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let len = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let flush = args.get(3).ok_or(Trap::TypeMismatch)?.as_i32()? != 0;
        self.dispatch_pcm_write(channel, ptr, len, flush, memory)
    }

    fn dispatch_pcm_write(
        &mut self,
        channel: u32,
        ptr: usize,
        len: usize,
        flush: bool,
        memory: &[u8],
    ) -> Result<i32, Trap> {
        if channel >= 4 || len == 0 || len > 65_536 || !len.is_multiple_of(4) {
            return Ok(i32::from(ERRNO_EINVAL));
        }
        let Some(end) = ptr.checked_add(len) else {
            return Ok(i32::from(ERRNO_FAULT));
        };
        let Some(pcm) = memory.get(ptr..end) else {
            return Ok(i32::from(ERRNO_FAULT));
        };
        match self.host.audio_pcm_write(channel, pcm, flush) {
            Ok(_) => Ok(i32::from(ERRNO_SUCCESS)),
            Err(errno) => Ok(i32::from(errno)),
        }
    }

    fn handle_ui_set_button(&mut self, args: &[Val], memory: &[u8]) -> Result<i32, Trap> {
        if args.len() < 8 {
            return Err(Trap::TypeMismatch);
        }
        let win_id = args[0].as_i32()? as u32;
        let slot = args[1].as_i32()? as u32;
        let x = args[2].as_i32()? as u32;
        let y = args[3].as_i32()? as u32;
        let w = args[4].as_i32()? as u32;
        let h = args[5].as_i32()? as u32;
        let label_ptr = args[6].as_i32()? as u32 as usize;
        let label_len = args[7].as_i32()? as u32 as usize;
        if win_id == 0 || !(1..=4).contains(&slot) || label_len == 0 || label_len > 48 {
            return Ok(i32::from(ERRNO_EINVAL));
        }
        let Some(end) = label_ptr.checked_add(label_len) else {
            return Ok(i32::from(ERRNO_FAULT));
        };
        let Some(raw) = memory.get(label_ptr..end) else {
            return Ok(i32::from(ERRNO_FAULT));
        };
        let Ok(label) = core::str::from_utf8(raw) else {
            return Ok(i32::from(ERRNO_EINVAL));
        };
        match self.host.ui_set_button(win_id, slot, x, y, w, h, label) {
            Ok(()) => Ok(i32::from(ERRNO_SUCCESS)),
            Err(errno) => Ok(i32::from(errno)),
        }
    }

    fn handle_ui_close(&mut self, args: &[Val]) -> Result<i32, Trap> {
        let win_id = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        if win_id == 0 {
            return Ok(i32::from(ERRNO_EINVAL));
        }
        match self.host.ui_close(win_id) {
            Ok(()) => Ok(i32::from(ERRNO_SUCCESS)),
            Err(errno) => Ok(i32::from(errno)),
        }
    }
}

impl<H: WasiHost> HostDispatcher for WasiContext<H> {
    fn call_import(
        &mut self,
        module: &str,
        name: &str,
        args: &[Val],
        memory: &mut [u8],
    ) -> Result<Option<Val>, Trap> {
        if module == "rustic_audio_v1" {
            let ret = match name {
                "audio_tone" => self.handle_audio_tone(args)?,
                "audio_pcm_write" => self.handle_audio_pcm_write(args, memory)?,
                "audio_pcm_write_ch" => self.handle_audio_pcm_write_ch(args, memory)?,
                _ => return Err(Trap::UnknownImport),
            };
            return Ok(Some(Val::I32(ret)));
        }
        if module == "rustic_ui_v1" {
            let ret = match name {
                "ui_open" => self.handle_ui_open(args, memory)?,
                "ui_present_rgba" => self.handle_ui_present_rgba(args, memory)?,
                "ui_poll_event" => self.handle_ui_poll_event(args, memory)?,
                "ui_sleep_ms" => self.handle_ui_sleep_ms(args)?,
                "ui_close" => self.handle_ui_close(args)?,
                "ui_set_button" => self.handle_ui_set_button(args, memory)?,
                "audio_tone" => self.handle_audio_tone(args)?,
                "audio_pcm_write" => self.handle_audio_pcm_write(args, memory)?,
                "audio_pcm_write_ch" => self.handle_audio_pcm_write_ch(args, memory)?,
                _ => return Err(Trap::UnknownImport),
            };
            return Ok(Some(Val::I32(ret)));
        }
        if module != "wasi_snapshot_preview1" && module != "wasi_unstable" {
            return Err(Trap::UnknownImport);
        }
        if name == "proc_exit" {
            let code = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
            return Err(Trap::Exit(code));
        }
        let errno = match name {
            "args_sizes_get" => self.handle_args_sizes_get(args, memory)?,
            "args_get" => self.handle_args_get(args, memory)?,
            "environ_sizes_get" => self.handle_environ_sizes_get(args, memory)?,
            "environ_get" => ERRNO_SUCCESS,
            "fd_prestat_get" => self.handle_fd_prestat_get(args, memory)?,
            "fd_prestat_dir_name" => self.handle_fd_prestat_dir_name(args, memory)?,
            "fd_fdstat_get" => self.handle_fd_fdstat_get(args, memory)?,
            "fd_filestat_get" => self.handle_fd_filestat_get(args, memory)?,
            "path_filestat_get" => self.handle_path_filestat_get(args, memory)?,
            "path_create_directory" => self.handle_path_create_directory(args, memory)?,
            "path_unlink_file" => self.handle_path_unlink_file(args, memory)?,
            "path_open" => self.handle_path_open(args, memory)?,
            "fd_write" => self.handle_fd_write(args, memory)?,
            "fd_read" => self.handle_fd_read(args, memory)?,
            "fd_seek" => self.handle_fd_seek(args, memory)?,
            "fd_tell" => self.handle_fd_tell(args, memory)?,
            "fd_sync" | "fd_datasync" => self.handle_fd_sync(args)?,
            "fd_close" => self.handle_fd_close(args)?,
            "clock_res_get" => self.handle_clock_res_get(args, memory)?,
            "clock_time_get" => self.handle_clock_time_get(args, memory)?,
            "random_get" => self.handle_random_get(args, memory)?,
            "poll_oneoff" => self.handle_poll_oneoff(args, memory)?,
            "sched_yield" => ERRNO_SUCCESS,
            _ => ERRNO_NOSYS,
        };
        Ok(Some(Val::I32(i32::from(errno))))
    }
}

fn normalize_root(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        String::from("/")
    } else if trimmed.starts_with('/') {
        String::from(trimmed)
    } else {
        format!("/{trimmed}")
    }
}

/// Strictly canonicalizes a relative WASI path inside `preopen_dir`.
///
/// Rejects NUL bytes, absolute leading `/`, and any `..` traversal component with `ERRNO_ACCES`.
pub fn resolve_wasi_path(preopen_dir: &str, rel_path: &str) -> Result<String, u16> {
    if rel_path.is_empty()
        || rel_path.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
        || rel_path.starts_with('/')
        || rel_path.contains('\\')
    {
        return Err(ERRNO_ACCES);
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in rel_path.split('/') {
        match seg {
            "" | "." => continue,
            ".." => return Err(ERRNO_ACCES),
            normal => parts.push(normal),
        }
    }
    if parts.is_empty() {
        return Err(ERRNO_EINVAL);
    }
    let root = normalize_root(preopen_dir);
    let mut out = if root == "/" { String::new() } else { root };
    for p in parts {
        out.push('/');
        out.push_str(p);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{collections::BTreeMap, vec};

    struct ExtendedMockHost {
        files: BTreeMap<String, Vec<u8>>,
        dirs: Vec<String>,
        tones: Vec<(u32, u32)>,
        buttons: Vec<(u32, u32, String)>,
        slept_ms: Vec<u32>,
    }

    impl ExtendedMockHost {
        fn new() -> Self {
            Self {
                files: BTreeMap::new(),
                dirs: Vec::new(),
                tones: Vec::new(),
                buttons: Vec::new(),
                slept_ms: Vec::new(),
            }
        }
    }

    impl WasiHost for ExtendedMockHost {
        fn read_file(&mut self, abs_path: &str) -> Result<Vec<u8>, u16> {
            self.files.get(abs_path).cloned().ok_or(ERRNO_NOENT)
        }
        fn write_file(&mut self, abs_path: &str, data: &[u8]) -> Result<(), u16> {
            self.files.insert(String::from(abs_path), data.to_vec());
            Ok(())
        }
        fn stat_file(&mut self, abs_path: &str) -> Result<(u64, bool), u16> {
            if let Some(bytes) = self.files.get(abs_path) {
                Ok((bytes.len() as u64, false))
            } else if self.dirs.iter().any(|d| d == abs_path) {
                Ok((0, true))
            } else {
                Err(ERRNO_NOENT)
            }
        }
        fn mkdir(&mut self, abs_path: &str) -> Result<(), u16> {
            if !self.dirs.iter().any(|d| d == abs_path) {
                self.dirs.push(String::from(abs_path));
            }
            Ok(())
        }
        fn unlink(&mut self, abs_path: &str) -> Result<(), u16> {
            self.files.remove(abs_path).map(|_| ()).ok_or(ERRNO_NOENT)
        }
        fn clock_monotonic_ns(&mut self) -> u64 {
            10_000_000
        }
        fn clock_realtime_ns(&mut self) -> u64 {
            1_780_000_000_000_000_000
        }
        fn fill_random(&mut self, dst: &mut [u8]) -> Result<(), u16> {
            dst.fill(0x5A);
            Ok(())
        }
        fn ui_sleep_ms(&mut self, ms: u32) -> Result<(), u16> {
            self.slept_ms.push(ms);
            Ok(())
        }
        fn audio_tone(&mut self, freq_hz: u32, duration_ms: u32) -> Result<(), u16> {
            self.tones.push((freq_hz, duration_ms));
            Ok(())
        }
        fn audio_pcm_write(
            &mut self,
            channel: u32,
            pcm_s16le_48k_stereo: &[u8],
            flush: bool,
        ) -> Result<u32, u16> {
            self.tones.push((
                channel,
                (pcm_s16le_48k_stereo.len() as u32) | u32::from(flush),
            ));
            Ok((pcm_s16le_48k_stereo.len() / 4) as u32)
        }
        fn ui_set_button(
            &mut self,
            win_id: u32,
            slot: u32,
            _x: u32,
            _y: u32,
            _w: u32,
            _h: u32,
            label: &str,
        ) -> Result<(), u16> {
            self.buttons.push((win_id, slot, String::from(label)));
            Ok(())
        }
    }

    #[test]
    fn extended_wasi_preview1_syscalls_and_audio_ui_extensions_enforce_capabilities() {
        let mut host = ExtendedMockHost::new();
        host.files
            .insert(String::from("/work/hello.txt"), b"rustic-m46".to_vec());
        let mut ctx = WasiContext::new(host, Vec::new(), String::from("/work"), true);
        let mut mem = vec![0u8; 4096];

        // 1. clock_res_get returns 1ms (1_000_000 ns)
        let rc = ctx
            .call_import(
                "wasi_snapshot_preview1",
                "clock_res_get",
                &[Val::I32(1), Val::I32(64)],
                &mut mem,
            )
            .unwrap();
        assert_eq!(rc, Some(Val::I32(0)));
        assert_eq!(
            u64::from_le_bytes(mem[64..72].try_into().unwrap()),
            1_000_000
        );

        // 2. path_create_directory + path_filestat_get (both file & dir) + traversal denial
        mem[128..135].copy_from_slice(b"sub/dir");
        let rc = ctx
            .call_import(
                "wasi_snapshot_preview1",
                "path_create_directory",
                &[Val::I32(3), Val::I32(128), Val::I32(7)],
                &mut mem,
            )
            .unwrap();
        assert_eq!(rc, Some(Val::I32(0)));

        mem[160..169].copy_from_slice(b"hello.txt");
        let rc = ctx
            .call_import(
                "wasi_snapshot_preview1",
                "path_filestat_get",
                &[
                    Val::I32(3),
                    Val::I32(0),
                    Val::I32(160),
                    Val::I32(9),
                    Val::I32(256),
                ],
                &mut mem,
            )
            .unwrap();
        assert_eq!(rc, Some(Val::I32(0)));
        assert_eq!(mem[256 + 16], 4); // regular file
        assert_eq!(
            u64::from_le_bytes(mem[256 + 32..256 + 40].try_into().unwrap()),
            10
        );

        mem[180..192].copy_from_slice(b"../etc/hosts");
        let rc = ctx
            .call_import(
                "wasi_snapshot_preview1",
                "path_unlink_file",
                &[Val::I32(3), Val::I32(180), Val::I32(12)],
                &mut mem,
            )
            .unwrap();
        assert_eq!(rc, Some(Val::I32(i32::from(ERRNO_ACCES))));

        // 3. path_open + fd_filestat_get + fd_read + fd_tell + fd_sync + fd_close + path_unlink_file
        let rc = ctx
            .call_import(
                "wasi_snapshot_preview1",
                "path_open",
                &[
                    Val::I32(3),
                    Val::I32(0),
                    Val::I32(160),
                    Val::I32(9),
                    Val::I32(0),
                    Val::I64(RIGHT_FD_READ as i64),
                    Val::I64(RIGHT_FD_READ as i64),
                    Val::I32(0),
                    Val::I32(320),
                ],
                &mut mem,
            )
            .unwrap();
        assert_eq!(rc, Some(Val::I32(0)));
        let fd = i32::from_le_bytes(mem[320..324].try_into().unwrap());
        assert!(fd >= 4);

        let rc = ctx
            .call_import(
                "wasi_snapshot_preview1",
                "fd_filestat_get",
                &[Val::I32(fd), Val::I32(384)],
                &mut mem,
            )
            .unwrap();
        assert_eq!(rc, Some(Val::I32(0)));
        assert_eq!(
            u64::from_le_bytes(mem[384 + 32..384 + 40].try_into().unwrap()),
            10
        );

        // Read 6 bytes -> fd_tell must report offset 6
        mem[512..516].copy_from_slice(&600u32.to_le_bytes());
        mem[516..520].copy_from_slice(&6u32.to_le_bytes());
        let rc = ctx
            .call_import(
                "wasi_snapshot_preview1",
                "fd_read",
                &[Val::I32(fd), Val::I32(512), Val::I32(1), Val::I32(524)],
                &mut mem,
            )
            .unwrap();
        assert_eq!(rc, Some(Val::I32(0)));
        assert_eq!(&mem[600..606], b"rustic");

        let rc = ctx
            .call_import(
                "wasi_snapshot_preview1",
                "fd_tell",
                &[Val::I32(fd), Val::I32(540)],
                &mut mem,
            )
            .unwrap();
        assert_eq!(rc, Some(Val::I32(0)));
        assert_eq!(u64::from_le_bytes(mem[540..548].try_into().unwrap()), 6);

        let rc = ctx
            .call_import(
                "wasi_snapshot_preview1",
                "fd_sync",
                &[Val::I32(fd)],
                &mut mem,
            )
            .unwrap();
        assert_eq!(rc, Some(Val::I32(0)));
        let _ = ctx
            .call_import(
                "wasi_snapshot_preview1",
                "fd_close",
                &[Val::I32(fd)],
                &mut mem,
            )
            .unwrap();

        let rc = ctx
            .call_import(
                "wasi_snapshot_preview1",
                "path_unlink_file",
                &[Val::I32(3), Val::I32(160), Val::I32(9)],
                &mut mem,
            )
            .unwrap();
        assert_eq!(rc, Some(Val::I32(0)));

        // 4. poll_oneoff clock subscription (15ms sleep) -> 1 ready event
        mem[700..708].copy_from_slice(&0xCAFEu64.to_le_bytes()); // userdata
        mem[708] = 0; // clock event
        mem[716..720].copy_from_slice(&1u32.to_le_bytes()); // CLOCKID_MONOTONIC
        mem[724..732].copy_from_slice(&15_000_000u64.to_le_bytes()); // 15ms timeout
        let rc = ctx
            .call_import(
                "wasi_snapshot_preview1",
                "poll_oneoff",
                &[Val::I32(700), Val::I32(800), Val::I32(1), Val::I32(864)],
                &mut mem,
            )
            .unwrap();
        assert_eq!(rc, Some(Val::I32(0)));
        assert_eq!(u32::from_le_bytes(mem[864..868].try_into().unwrap()), 1);
        assert_eq!(
            u64::from_le_bytes(mem[800..808].try_into().unwrap()),
            0xCAFE
        );

        // 5. rustic_audio_v1::audio_tone, audio_pcm_write & rustic_ui_v1::ui_set_button
        let rc = ctx
            .call_import(
                "rustic_audio_v1",
                "audio_tone",
                &[Val::I32(440), Val::I32(120)],
                &mut mem,
            )
            .unwrap();
        assert_eq!(rc, Some(Val::I32(0)));
        mem[920..936].copy_from_slice(&[
            0x00, 0x20, 0x00, 0xE0, 0x00, 0x20, 0x00, 0xE0, 0x00, 0x10, 0x00, 0xF0, 0x00, 0x10,
            0x00, 0xF0,
        ]);
        let rc = ctx
            .call_import(
                "rustic_audio_v1",
                "audio_pcm_write",
                &[Val::I32(920), Val::I32(16)],
                &mut mem,
            )
            .unwrap();
        assert_eq!(rc, Some(Val::I32(0)));
        let rc = ctx
            .call_import(
                "rustic_audio_v1",
                "audio_pcm_write_ch",
                &[Val::I32(2), Val::I32(920), Val::I32(16), Val::I32(0)],
                &mut mem,
            )
            .unwrap();
        assert_eq!(rc, Some(Val::I32(0)));
        let bad = ctx
            .call_import(
                "rustic_audio_v1",
                "audio_pcm_write",
                &[Val::I32(920), Val::I32(3)],
                &mut mem,
            )
            .unwrap();
        assert_eq!(bad, Some(Val::I32(i32::from(ERRNO_EINVAL))));
        mem[900..905].copy_from_slice(b"PadC4");
        let rc = ctx
            .call_import(
                "rustic_ui_v1",
                "ui_set_button",
                &[
                    Val::I32(7),
                    Val::I32(1),
                    Val::I32(4),
                    Val::I32(16),
                    Val::I32(20),
                    Val::I32(34),
                    Val::I32(900),
                    Val::I32(5),
                ],
                &mut mem,
            )
            .unwrap();
        assert_eq!(rc, Some(Val::I32(0)));

        let host = ctx.into_host();
        assert!(host.dirs.contains(&String::from("/work/sub/dir")));
        assert!(!host.files.contains_key("/work/hello.txt"));
        assert_eq!(host.slept_ms, vec![15]);
        assert_eq!(host.tones, vec![(440, 120), (0, 17), (2, 16)]);
        assert_eq!(host.buttons, vec![(7, 1, String::from("PadC4"))]);
    }
}
