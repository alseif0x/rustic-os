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

/// Abstract capability host backing a WASI sandbox (implemented over `RBusClient`
/// in Ring-3 `/bin/wasm-run.elf` and mocked in host tests).
pub trait WasiHost {
    fn read_file(&mut self, abs_path: &str) -> Result<Vec<u8>, u16>;
    fn write_file(&mut self, abs_path: &str, data: &[u8]) -> Result<(), u16>;
    fn clock_monotonic_ns(&mut self) -> u64;
    fn clock_realtime_ns(&mut self) -> u64;
    fn fill_random(&mut self, dst: &mut [u8]) -> Result<(), u16>;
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
}

impl<H: WasiHost> HostDispatcher for WasiContext<H> {
    fn call_import(
        &mut self,
        module: &str,
        name: &str,
        args: &[Val],
        memory: &mut [u8],
    ) -> Result<Option<Val>, Trap> {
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
            "path_open" => self.handle_path_open(args, memory)?,
            "fd_write" => self.handle_fd_write(args, memory)?,
            "fd_read" => self.handle_fd_read(args, memory)?,
            "fd_seek" => self.handle_fd_seek(args, memory)?,
            "fd_close" => self.handle_fd_close(args)?,
            "clock_time_get" => self.handle_clock_time_get(args, memory)?,
            "random_get" => self.handle_random_get(args, memory)?,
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
