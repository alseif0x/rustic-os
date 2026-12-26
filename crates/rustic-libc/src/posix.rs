// SPDX-License-Identifier: Apache-2.0
//! Freestanding `#![no_std]` POSIX `stdio`/`unistd`/`fcntl`/`dirent` and Audio runtime
//! backed strictly by scoped Ring-3 `RBus` capabilities (`vfs.*` and `audio.tone`).
//!
//! Zero kernel modifications, zero ambient filesystem authority, and `#![forbid(unsafe_code)]`.
#![forbid(unsafe_code)]

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{CallRequest, RBusError, Value};

use crate::fd::{O_CREAT, O_RDONLY, O_RDWR, O_TRUNC, O_WRONLY, SEEK_CUR, SEEK_END, SEEK_SET};
use crate::ui::UiRBus;
use crate::{EACCES, EBADF, EINVAL, EMFILE, ENOENT, EPERM, c_int, off_t, ssize_t};

/// POSIX `O_APPEND` open flag (Linux x86_64 octal `02000` / `0x400`).
pub const O_APPEND: c_int = 0o2000;
/// First POSIX descriptor allocated for `RBus`-backed files (`0/1/2` reserved for stdio).
pub const POSIX_FD_BASE: c_int = 3;
/// Maximum simultaneously open POSIX file descriptors in [`PosixState`].
pub const MAX_POSIX_FDS: usize = 32;
/// Maximum simultaneously open directory streams in [`PosixState`].
pub const MAX_POSIX_DIRS: usize = 8;
/// Maximum in-memory buffer size for a single buffered POSIX file (1 MiB).
pub const MAX_POSIX_FILE_BYTES: usize = 1024 * 1024;
/// Maximum filename bytes stored in `rustic_dirent::d_name` (excluding NUL).
pub const DIRENT_NAME_MAX: usize = 127;

/// Directory entry type matching POSIX `DT_UNKNOWN` / `DT_DIR` / `DT_REG`.
pub const DT_UNKNOWN: u8 = 0;
pub const DT_DIR: u8 = 4;
pub const DT_REG: u8 = 8;

/// C-ABI-compatible directory entry returned by `readdir`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RusticDirent {
    pub d_ino: u64,
    pub d_type: u8,
    pub d_name: [u8; DIRENT_NAME_MAX + 1],
}

impl Default for RusticDirent {
    fn default() -> Self {
        Self {
            d_ino: 0,
            d_type: DT_UNKNOWN,
            d_name: [0u8; DIRENT_NAME_MAX + 1],
        }
    }
}

/// C-ABI-compatible `struct stat` subset returned by `stat` / `lstat` / `fstat`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RusticStat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_mode: u32,
    pub st_nlink: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub st_size: i64,
    pub st_blksize: i64,
    pub st_blocks: i64,
    pub st_atime: i64,
    pub st_mtime: i64,
    pub st_ctime: i64,
}

pub const S_IFMT: u32 = 0o170000;
pub const S_IFDIR: u32 = 0o040000;
pub const S_IFREG: u32 = 0o100000;

/// C-ABI-compatible `FILE` stream handle referencing an active slot in [`PosixState`].
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RusticFile {
    pub fd: c_int,
    pub eof: u8,
    pub error: u8,
    pub has_ungot: u8,
    pub ungot: u8,
}

#[derive(Clone, Debug)]
struct OpenFile {
    path: String,
    readable: bool,
    writable: bool,
    append: bool,
    dirty: bool,
    pos: usize,
    data: Vec<u8>,
}

#[derive(Clone, Debug)]
struct OpenDir {
    entries: Vec<RusticDirent>,
    index: usize,
    current: RusticDirent,
}

/// Process-local POSIX file/stream/directory table layered strictly over [`UiRBus`].
#[derive(Default)]
pub struct PosixState {
    files: [Option<OpenFile>; MAX_POSIX_FDS],
    streams: [Option<RusticFile>; MAX_POSIX_FDS],
    dirs: [Option<OpenDir>; MAX_POSIX_DIRS],
    cwd: Option<String>,
}

fn map_rbus_err(err: RBusError) -> c_int {
    match err {
        RBusError::Denied
        | RBusError::Revoked
        | RBusError::Expired
        | RBusError::ConfirmationRequired => EACCES,
        RBusError::NotFound => ENOENT,
        RBusError::Invalid => EINVAL,
        _ => EPERM,
    }
}

/// Maximum bytes per `RBus` `audio.pcm_write` chunk (`16 KiB` = `4,096` stereo 48 kHz frames).
pub const MAX_PCM_WRITE_CHUNK: usize = 16_384;

/// Streams 48 kHz 16-bit stereo `S16_LE` PCM bytes to mixer channel `channel` (`0..=3`)
/// via `RBus` `audio.pcm_write`, automatically chunking buffers larger than `16 KiB`.
///
/// Returns total stereo frames queued/written.
pub fn audio_pcm_write(
    bus: &mut impl UiRBus,
    channel: u32,
    pcm: &[u8],
    flush: bool,
) -> Result<usize, c_int> {
    if channel >= 4 || pcm.is_empty() || !pcm.len().is_multiple_of(4) {
        return Err(EINVAL);
    }
    let mut offset = 0usize;
    let mut total_frames = 0usize;
    while offset < pcm.len() {
        let end = (offset + MAX_PCM_WRITE_CHUNK).min(pcm.len());
        let is_last = end == pcm.len();
        let chunk = &pcm[offset..end];
        let req = CallRequest {
            service: String::from("audio"),
            action: String::from("pcm_write"),
            resource: String::from("service:audio"),
            args: vec![
                (String::from("channel"), Value::U64(u64::from(channel))),
                (String::from("pcm"), Value::Bytes(chunk.to_vec())),
                (String::from("flush"), Value::Bool(flush && is_last)),
                (String::from("label"), Value::Str(String::from("c-pcm"))),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = bus.call(&req).map_err(map_rbus_err)?;
        if let Err(err) = resp.status {
            return Err(map_rbus_err(err));
        }
        total_frames = total_frames.saturating_add(chunk.len() / 4);
        offset = end;
    }
    Ok(total_frames)
}

/// Plays a synthesized PCM audio tone (`60..=8000 Hz`, `10..=2000 ms`) via `RBus` `audio.tone`.
pub fn audio_tone(bus: &mut impl UiRBus, freq_hz: u32, duration_ms: u32) -> Result<(), c_int> {
    let freq = u64::from(freq_hz.clamp(60, 8000));
    let dur = u64::from(duration_ms.clamp(10, 2000));
    let req = CallRequest {
        service: String::from("audio"),
        action: String::from("tone"),
        resource: String::from("service:audio"),
        args: vec![
            (String::from("freq_hz"), Value::U64(freq)),
            (String::from("duration_ms"), Value::U64(dur)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = bus.call(&req).map_err(map_rbus_err)?;
    if let Err(err) = resp.status {
        return Err(map_rbus_err(err));
    }
    Ok(())
}

fn rbus_vfs_read(bus: &mut impl UiRBus, path: &str) -> Result<Vec<u8>, c_int> {
    let req = CallRequest {
        service: String::from("vfs"),
        action: String::from("read"),
        resource: String::from(path),
        args: vec![(String::from("path"), Value::Str(String::from(path)))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = bus.call(&req).map_err(map_rbus_err)?;
    if let Err(err) = resp.status {
        return Err(map_rbus_err(err));
    }
    match resp.payload.get("content") {
        Some(Value::Str(s)) => Ok(s.as_bytes().to_vec()),
        Some(Value::Bytes(b)) => Ok(b.clone()),
        _ => Ok(Vec::new()),
    }
}

fn rbus_vfs_write(bus: &mut impl UiRBus, path: &str, data: &[u8]) -> Result<(), c_int> {
    const WRITE_CHUNK: usize = 24_576;
    if data.len() <= WRITE_CHUNK {
        let content = match core::str::from_utf8(data) {
            Ok(s) => Value::Str(String::from(s)),
            Err(_) => Value::Bytes(data.to_vec()),
        };
        let req = CallRequest {
            service: String::from("vfs"),
            action: String::from("write"),
            resource: String::from(path),
            args: vec![
                (String::from("path"), Value::Str(String::from(path))),
                (String::from("content"), content),
                (String::from("append"), Value::Bool(false)),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = bus.call(&req).map_err(map_rbus_err)?;
        if let Err(err) = resp.status {
            return Err(map_rbus_err(err));
        }
        return Ok(());
    }
    let mut offset = 0usize;
    while offset < data.len() {
        let end = (offset + WRITE_CHUNK).min(data.len());
        let req = CallRequest {
            service: String::from("vfs"),
            action: String::from("write"),
            resource: String::from(path),
            args: vec![
                (String::from("path"), Value::Str(String::from(path))),
                (
                    String::from("content"),
                    Value::Bytes(data[offset..end].to_vec()),
                ),
                (String::from("append"), Value::Bool(offset > 0)),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = bus.call(&req).map_err(map_rbus_err)?;
        if let Err(err) = resp.status {
            return Err(map_rbus_err(err));
        }
        offset = end;
    }
    Ok(())
}

fn rbus_vfs_stat(bus: &mut impl UiRBus, path: &str) -> Result<RusticStat, c_int> {
    let req = CallRequest {
        service: String::from("vfs"),
        action: String::from("stat"),
        resource: String::from(path),
        args: vec![(String::from("path"), Value::Str(String::from(path)))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = bus.call(&req).map_err(map_rbus_err)?;
    if let Err(err) = resp.status {
        return Err(map_rbus_err(err));
    }
    let ino = resp.payload.get("ino").and_then(Value::as_u64).unwrap_or(1);
    let size = resp
        .payload
        .get("size")
        .and_then(Value::as_u64)
        .unwrap_or(0) as i64;
    let is_dir = resp.payload.get("kind").and_then(Value::as_str) == Some("dir");
    let mode = if is_dir {
        S_IFDIR | 0o755
    } else {
        S_IFREG | 0o644
    };
    Ok(RusticStat {
        st_dev: 1,
        st_ino: ino,
        st_mode: mode,
        st_nlink: 1,
        st_uid: 1000,
        st_gid: 1000,
        st_size: size,
        st_blksize: 4096,
        st_blocks: (size + 511) / 512,
        st_atime: 0,
        st_mtime: 0,
        st_ctime: 0,
    })
}

fn rbus_vfs_simple(bus: &mut impl UiRBus, action: &str, path: &str) -> Result<(), c_int> {
    let req = CallRequest {
        service: String::from("vfs"),
        action: String::from(action),
        resource: String::from(path),
        args: vec![(String::from("path"), Value::Str(String::from(path)))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = bus.call(&req).map_err(map_rbus_err)?;
    if let Err(err) = resp.status {
        return Err(map_rbus_err(err));
    }
    Ok(())
}

fn rbus_vfs_rename(bus: &mut impl UiRBus, old: &str, new: &str) -> Result<(), c_int> {
    let req = CallRequest {
        service: String::from("vfs"),
        action: String::from("rename"),
        resource: String::from(old),
        args: vec![
            (String::from("path"), Value::Str(String::from(old))),
            (String::from("dest"), Value::Str(String::from(new))),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = bus.call(&req).map_err(map_rbus_err)?;
    if let Err(err) = resp.status {
        return Err(map_rbus_err(err));
    }
    Ok(())
}

fn rbus_vfs_list(bus: &mut impl UiRBus, path: &str) -> Result<Vec<RusticDirent>, c_int> {
    let req = CallRequest {
        service: String::from("vfs"),
        action: String::from("list"),
        resource: String::from(path),
        args: vec![(String::from("path"), Value::Str(String::from(path)))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = bus.call(&req).map_err(map_rbus_err)?;
    if let Err(err) = resp.status {
        return Err(map_rbus_err(err));
    }
    let mut out = Vec::new();
    if let Some(Value::List(items)) = resp.payload.get("entries") {
        for item in items {
            let name = item.get("name").and_then(Value::as_str).unwrap_or("");
            if name.is_empty() {
                continue;
            }
            let ino = item.get("ino").and_then(Value::as_u64).unwrap_or(0);
            let kind = item.get("kind").and_then(Value::as_str).unwrap_or("");
            let d_type = match kind {
                "dir" | "directory" => DT_DIR,
                "file" => DT_REG,
                _ => DT_UNKNOWN,
            };
            let mut dirent = RusticDirent {
                d_ino: ino,
                d_type,
                d_name: [0u8; DIRENT_NAME_MAX + 1],
            };
            let copy_len = name.len().min(DIRENT_NAME_MAX);
            dirent.d_name[..copy_len].copy_from_slice(&name.as_bytes()[..copy_len]);
            out.push(dirent);
        }
    }
    Ok(out)
}

/// Parses a standard C11 `fopen` mode string (`r`, `w`, `a`, optional `b` and `+`) into POSIX flags.
pub fn parse_fopen_mode(mode: &str) -> Result<c_int, c_int> {
    let bytes = mode.as_bytes();
    let Some(&first) = bytes.first() else {
        return Err(EINVAL);
    };
    let mut plus = false;
    for &b in &bytes[1..] {
        match b {
            b'b' => {}
            b'+' => plus = true,
            _ => return Err(EINVAL),
        }
    }
    match (first, plus) {
        (b'r', false) => Ok(O_RDONLY),
        (b'r', true) => Ok(O_RDWR),
        (b'w', false) => Ok(O_WRONLY | O_CREAT | O_TRUNC),
        (b'w', true) => Ok(O_RDWR | O_CREAT | O_TRUNC),
        (b'a', false) => Ok(O_WRONLY | O_CREAT | O_APPEND),
        (b'a', true) => Ok(O_RDWR | O_CREAT | O_APPEND),
        _ => Err(EINVAL),
    }
}

impl PosixState {
    pub const fn new() -> Self {
        Self {
            files: [const { None }; MAX_POSIX_FDS],
            streams: [const { None }; MAX_POSIX_FDS],
            dirs: [const { None }; MAX_POSIX_DIRS],
            cwd: None,
        }
    }

    pub fn cwd(&self) -> &str {
        self.cwd.as_deref().unwrap_or("/work")
    }

    pub fn chdir(&mut self, path: &str) -> Result<(), c_int> {
        let abs = self.resolve_path(path)?;
        self.cwd = Some(abs);
        Ok(())
    }

    pub fn resolve_path(&self, raw: &str) -> Result<String, c_int> {
        if raw.is_empty() {
            return Err(EINVAL);
        }
        let combined = if raw.starts_with('/') {
            String::from(raw)
        } else {
            let base = self.cwd();
            if base == "/" {
                alloc::format!("/{raw}")
            } else {
                alloc::format!("{base}/{raw}")
            }
        };
        let mut parts: Vec<&str> = Vec::new();
        for seg in combined.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                other => parts.push(other),
            }
        }
        if parts.is_empty() {
            Ok(String::from("/"))
        } else {
            let mut out = String::new();
            for p in parts {
                out.push('/');
                out.push_str(p);
            }
            Ok(out)
        }
    }

    /// Opens a path (absolute or relative to `cwd`) under scoped `RBus` VFS capabilities.
    pub fn open(
        &mut self,
        bus: &mut impl UiRBus,
        path: &str,
        flags: c_int,
    ) -> Result<c_int, c_int> {
        let abs_path = self.resolve_path(path)?;
        let Some(slot) = self.files.iter().position(Option::is_none) else {
            return Err(EMFILE);
        };
        let (readable, writable) = match flags & 0x3 {
            O_RDONLY => (true, false),
            O_WRONLY => (false, true),
            O_RDWR => (true, true),
            _ => return Err(EINVAL),
        };
        let create = (flags & O_CREAT) != 0;
        let trunc = (flags & O_TRUNC) != 0;
        let append = (flags & O_APPEND) != 0;

        let (data, dirty) = if writable && trunc {
            (Vec::new(), true)
        } else {
            match rbus_vfs_read(bus, &abs_path) {
                Ok(existing) => (existing, false),
                Err(ENOENT) if writable && create => (Vec::new(), true),
                Err(err) => return Err(err),
            }
        };
        let pos = if append { data.len() } else { 0 };
        self.files[slot] = Some(OpenFile {
            path: abs_path,
            readable,
            writable,
            append,
            dirty,
            pos,
            data,
        });
        Ok(POSIX_FD_BASE + slot as c_int)
    }

    pub fn stat(&self, bus: &mut impl UiRBus, path: &str) -> Result<RusticStat, c_int> {
        let abs = self.resolve_path(path)?;
        // If currently open and dirty, reflect live in-memory file size.
        for f in self.files.iter().flatten() {
            if f.path == abs {
                let sz = f.data.len() as i64;
                return Ok(RusticStat {
                    st_dev: 1,
                    st_ino: 2,
                    st_mode: S_IFREG | 0o644,
                    st_nlink: 1,
                    st_uid: 1000,
                    st_gid: 1000,
                    st_size: sz,
                    st_blksize: 4096,
                    st_blocks: (sz + 511) / 512,
                    ..RusticStat::default()
                });
            }
        }
        rbus_vfs_stat(bus, &abs)
    }

    pub fn fstat(&self, fd: c_int) -> Result<RusticStat, c_int> {
        if (0..=2).contains(&fd) {
            return Ok(RusticStat {
                st_dev: 1,
                st_ino: fd as u64 + 1,
                st_mode: 0o020000 | 0o666,
                st_nlink: 1,
                st_blksize: 4096,
                ..RusticStat::default()
            });
        }
        let idx = fd_slot(fd).ok_or(EBADF)?;
        let file = self.files[idx].as_ref().ok_or(EBADF)?;
        let sz = file.data.len() as i64;
        Ok(RusticStat {
            st_dev: 1,
            st_ino: (idx as u64) + 10,
            st_mode: S_IFREG | 0o644,
            st_nlink: 1,
            st_uid: 1000,
            st_gid: 1000,
            st_size: sz,
            st_blksize: 4096,
            st_blocks: (sz + 511) / 512,
            ..RusticStat::default()
        })
    }

    pub fn unlink(&mut self, bus: &mut impl UiRBus, path: &str) -> Result<(), c_int> {
        let abs = self.resolve_path(path)?;
        rbus_vfs_simple(bus, "unlink", &abs)
    }

    pub fn rmdir(&mut self, bus: &mut impl UiRBus, path: &str) -> Result<(), c_int> {
        let abs = self.resolve_path(path)?;
        rbus_vfs_simple(bus, "rmdir", &abs)
    }

    pub fn mkdir(&mut self, bus: &mut impl UiRBus, path: &str) -> Result<(), c_int> {
        let abs = self.resolve_path(path)?;
        rbus_vfs_simple(bus, "mkdir", &abs)
    }

    pub fn rename(&mut self, bus: &mut impl UiRBus, old: &str, new: &str) -> Result<(), c_int> {
        let old_abs = self.resolve_path(old)?;
        let new_abs = self.resolve_path(new)?;
        rbus_vfs_rename(bus, &old_abs, &new_abs)?;
        for f in self.files.iter_mut().flatten() {
            if f.path == old_abs {
                f.path = new_abs.clone();
            }
        }
        Ok(())
    }

    pub fn ftruncate(&mut self, fd: c_int, length: off_t) -> Result<(), c_int> {
        if length < 0 || (length as usize) > MAX_POSIX_FILE_BYTES {
            return Err(EINVAL);
        }
        let file = self.file_mut(fd)?;
        if !file.writable {
            return Err(EBADF);
        }
        let new_len = length as usize;
        file.data.resize(new_len, 0);
        if file.pos > new_len {
            file.pos = new_len;
        }
        file.dirty = true;
        Ok(())
    }

    /// Reads up to `dst.len()` bytes from open descriptor `fd` at byte `offset`
    /// without altering the descriptor's read/write cursor.
    pub fn read_at(&self, fd: c_int, offset: u64, dst: &mut [u8]) -> Result<usize, c_int> {
        let idx = fd_slot(fd).ok_or(EBADF)?;
        let file = self.files[idx].as_ref().ok_or(EBADF)?;
        if !file.readable {
            return Err(EACCES);
        }
        let Ok(off) = usize::try_from(offset) else {
            return Ok(0);
        };
        if off >= file.data.len() || dst.is_empty() {
            return Ok(0);
        }
        let n = (file.data.len() - off).min(dst.len());
        dst[..n].copy_from_slice(&file.data[off..off + n]);
        Ok(n)
    }

    pub fn pread(&mut self, fd: c_int, out: &mut [u8], offset: off_t) -> Result<usize, c_int> {
        if offset < 0 {
            return Err(EINVAL);
        }
        let file = self.file_mut(fd)?;
        if !file.readable {
            return Err(EBADF);
        }
        let off = offset as usize;
        if off >= file.data.len() || out.is_empty() {
            return Ok(0);
        }
        let n = (file.data.len() - off).min(out.len());
        out[..n].copy_from_slice(&file.data[off..off + n]);
        Ok(n)
    }

    pub fn pwrite(&mut self, fd: c_int, src: &[u8], offset: off_t) -> Result<usize, c_int> {
        if offset < 0 {
            return Err(EINVAL);
        }
        let file = self.file_mut(fd)?;
        if !file.writable {
            return Err(EBADF);
        }
        let off = offset as usize;
        let end = off.checked_add(src.len()).ok_or(EINVAL)?;
        if end > MAX_POSIX_FILE_BYTES {
            return Err(EINVAL);
        }
        if end > file.data.len() {
            file.data.resize(end, 0);
        }
        file.data[off..end].copy_from_slice(src);
        file.dirty = true;
        Ok(src.len())
    }

    pub fn flush_all(&mut self, bus: &mut impl UiRBus) {
        for slot in &mut self.files {
            if let Some(file) = slot.as_mut()
                && file.writable
                && file.dirty
                && rbus_vfs_write(bus, &file.path, &file.data).is_ok()
            {
                file.dirty = false;
            }
        }
    }

    /// Reads up to `out.len()` bytes from open descriptor `fd`.
    pub fn read(&mut self, fd: c_int, out: &mut [u8]) -> Result<usize, c_int> {
        let file = self.file_mut(fd)?;
        if !file.readable {
            return Err(EBADF);
        }
        if file.pos >= file.data.len() || out.is_empty() {
            return Ok(0);
        }
        let avail = file.data.len() - file.pos;
        let n = avail.min(out.len());
        out[..n].copy_from_slice(&file.data[file.pos..file.pos + n]);
        file.pos += n;
        Ok(n)
    }

    /// Writes `src` bytes into open descriptor `fd` (flushed to `RBus` on `flush`/`close`).
    pub fn write(&mut self, fd: c_int, src: &[u8]) -> Result<usize, c_int> {
        let file = self.file_mut(fd)?;
        if !file.writable {
            return Err(EBADF);
        }
        if file.append {
            file.pos = file.data.len();
        }
        let end = file.pos.checked_add(src.len()).ok_or(EINVAL)?;
        if end > MAX_POSIX_FILE_BYTES {
            return Err(EINVAL);
        }
        if end > file.data.len() {
            file.data.resize(end, 0);
        }
        file.data[file.pos..end].copy_from_slice(src);
        file.pos = end;
        file.dirty = true;
        Ok(src.len())
    }

    /// Repositions the read/write cursor of open descriptor `fd`.
    pub fn lseek(&mut self, fd: c_int, offset: off_t, whence: c_int) -> Result<off_t, c_int> {
        let file = self.file_mut(fd)?;
        let base: i64 = match whence {
            SEEK_SET => 0,
            SEEK_CUR => file.pos as i64,
            SEEK_END => file.data.len() as i64,
            _ => return Err(EINVAL),
        };
        let next = base.checked_add(offset).ok_or(EINVAL)?;
        if next < 0 || (next as usize) > MAX_POSIX_FILE_BYTES {
            return Err(EINVAL);
        }
        file.pos = next as usize;
        Ok(next)
    }

    /// Persists any pending buffered writes for `fd` via `RBus` `vfs.write`.
    pub fn flush(&mut self, bus: &mut impl UiRBus, fd: c_int) -> Result<(), c_int> {
        let file = self.file_mut(fd)?;
        if file.writable && file.dirty {
            rbus_vfs_write(bus, &file.path, &file.data)?;
            file.dirty = false;
        }
        Ok(())
    }

    /// Flushes pending writes and releases open descriptor `fd`.
    pub fn close(&mut self, bus: &mut impl UiRBus, fd: c_int) -> Result<(), c_int> {
        let idx = fd_slot(fd).ok_or(EBADF)?;
        let Some(file) = self.files[idx].take() else {
            return Err(EBADF);
        };
        if file.writable && file.dirty {
            rbus_vfs_write(bus, &file.path, &file.data)?;
        }
        Ok(())
    }

    /// Opens a buffered `FILE` stream handle and returns its slot index (`0..MAX_POSIX_FDS`).
    pub fn fopen(&mut self, bus: &mut impl UiRBus, path: &str, mode: &str) -> Result<usize, c_int> {
        let flags = parse_fopen_mode(mode)?;
        let Some(stream_slot) = self.streams.iter().position(Option::is_none) else {
            return Err(EMFILE);
        };
        let fd = self.open(bus, path, flags)?;
        self.streams[stream_slot] = Some(RusticFile {
            fd,
            eof: 0,
            error: 0,
            has_ungot: 0,
            ungot: 0,
        });
        Ok(stream_slot)
    }

    /// Reads `nmemb` elements of `size` bytes from stream `slot`, returning elements read.
    pub fn fread(&mut self, slot: usize, size: usize, nmemb: usize, out: &mut [u8]) -> usize {
        if size == 0 || nmemb == 0 {
            return 0;
        }
        let Some(total) = size.checked_mul(nmemb) else {
            return 0;
        };
        if out.len() < total {
            return 0;
        }
        let (fd, ungot_byte) = match self.streams.get_mut(slot).and_then(Option::as_mut) {
            Some(st) => {
                let u = if st.has_ungot != 0 {
                    st.has_ungot = 0;
                    Some(st.ungot)
                } else {
                    None
                };
                (st.fd, u)
            }
            None => return 0,
        };
        let mut filled = 0usize;
        if let Some(b) = ungot_byte {
            out[0] = b;
            filled = 1;
        }
        if filled < total {
            match self.read(fd, &mut out[filled..total]) {
                Ok(n) => {
                    filled += n;
                    if filled < total
                        && let Some(st) = self.streams[slot].as_mut()
                    {
                        st.eof = 1;
                    }
                }
                Err(_) => {
                    if let Some(st) = self.streams[slot].as_mut() {
                        st.error = 1;
                    }
                    return filled / size;
                }
            }
        }
        filled / size
    }

    /// Writes `nmemb` elements of `size` bytes to stream `slot`, returning elements written.
    pub fn fwrite(&mut self, slot: usize, size: usize, nmemb: usize, src: &[u8]) -> usize {
        if size == 0 || nmemb == 0 {
            return 0;
        }
        let Some(total) = size.checked_mul(nmemb) else {
            return 0;
        };
        if src.len() < total {
            return 0;
        }
        let Some(fd) = self
            .streams
            .get(slot)
            .and_then(|s| s.as_ref())
            .map(|s| s.fd)
        else {
            return 0;
        };
        match self.write(fd, &src[..total]) {
            Ok(n) => n / size,
            Err(_) => {
                if let Some(st) = self.streams[slot].as_mut() {
                    st.error = 1;
                }
                0
            }
        }
    }

    /// Repositions stream `slot` and clears its EOF flag on success.
    pub fn fseek(&mut self, slot: usize, offset: off_t, whence: c_int) -> Result<(), c_int> {
        let Some(fd) = self
            .streams
            .get(slot)
            .and_then(|s| s.as_ref())
            .map(|s| s.fd)
        else {
            return Err(EBADF);
        };
        self.lseek(fd, offset, whence)?;
        if let Some(st) = self.streams[slot].as_mut() {
            st.eof = 0;
            st.has_ungot = 0;
        }
        Ok(())
    }

    pub fn ungetc(&mut self, slot: usize, ch: u8) -> Result<(), c_int> {
        let st = self
            .streams
            .get_mut(slot)
            .and_then(Option::as_mut)
            .ok_or(EBADF)?;
        st.ungot = ch;
        st.has_ungot = 1;
        st.eof = 0;
        Ok(())
    }

    pub fn ferror(&self, slot: usize) -> c_int {
        self.streams
            .get(slot)
            .and_then(|s| s.as_ref())
            .map_or(0, |s| c_int::from(s.error))
    }

    pub fn clearerr(&mut self, slot: usize) {
        if let Some(st) = self.streams.get_mut(slot).and_then(Option::as_mut) {
            st.eof = 0;
            st.error = 0;
        }
    }

    pub fn fileno(&self, slot: usize) -> Result<c_int, c_int> {
        self.streams
            .get(slot)
            .and_then(|s| s.as_ref())
            .map(|s| s.fd)
            .ok_or(EBADF)
    }

    /// Returns the current byte offset of stream `slot`.
    pub fn ftell(&mut self, slot: usize) -> Result<off_t, c_int> {
        let Some(fd) = self
            .streams
            .get(slot)
            .and_then(|s| s.as_ref())
            .map(|s| s.fd)
        else {
            return Err(EBADF);
        };
        self.lseek(fd, 0, SEEK_CUR)
    }

    /// Returns non-zero if stream `slot` has reached EOF.
    pub fn feof(&self, slot: usize) -> c_int {
        self.streams
            .get(slot)
            .and_then(|s| s.as_ref())
            .map_or(0, |s| c_int::from(s.eof))
    }

    /// Flushes stream `slot` via `RBus` `vfs.write`.
    pub fn fflush(&mut self, bus: &mut impl UiRBus, slot: usize) -> Result<(), c_int> {
        let Some(fd) = self
            .streams
            .get(slot)
            .and_then(|s| s.as_ref())
            .map(|s| s.fd)
        else {
            return Err(EBADF);
        };
        self.flush(bus, fd)
    }

    /// Flushes and closes stream `slot`.
    pub fn fclose(&mut self, bus: &mut impl UiRBus, slot: usize) -> Result<(), c_int> {
        let Some(stream) = self.streams.get_mut(slot).and_then(Option::take) else {
            return Err(EBADF);
        };
        self.close(bus, stream.fd)
    }

    /// Opens a directory stream backed by `RBus` `vfs.list` and returns its slot index.
    pub fn opendir(&mut self, bus: &mut impl UiRBus, path: &str) -> Result<usize, c_int> {
        let abs = self.resolve_path(path)?;
        let Some(slot) = self.dirs.iter().position(Option::is_none) else {
            return Err(EMFILE);
        };
        let entries = rbus_vfs_list(bus, &abs)?;
        self.dirs[slot] = Some(OpenDir {
            entries,
            index: 0,
            current: RusticDirent::default(),
        });
        Ok(slot)
    }

    /// Advances directory stream `slot` and returns a reference to its current [`RusticDirent`].
    pub fn readdir(&mut self, slot: usize) -> Option<&RusticDirent> {
        let dir = self.dirs.get_mut(slot)?.as_mut()?;
        if dir.index >= dir.entries.len() {
            return None;
        }
        dir.current = dir.entries[dir.index];
        dir.index += 1;
        Some(&dir.current)
    }

    /// Closes directory stream `slot`.
    pub fn closedir(&mut self, slot: usize) -> Result<(), c_int> {
        if self.dirs.get_mut(slot).and_then(Option::take).is_some() {
            Ok(())
        } else {
            Err(EBADF)
        }
    }

    /// Helper for `write(1|2, ...)` validation vs regular descriptor writes.
    pub fn write_fd_or_console<F>(
        &mut self,
        fd: c_int,
        src: &[u8],
        console_write: F,
    ) -> Result<ssize_t, c_int>
    where
        F: FnOnce(&[u8]) -> Result<(), c_int>,
    {
        if fd == 1 || fd == 2 {
            if !src.is_empty() {
                console_write(src)?;
            }
            return Ok(src.len() as ssize_t);
        }
        self.write(fd, src).map(|n| n as ssize_t)
    }

    fn file_mut(&mut self, fd: c_int) -> Result<&mut OpenFile, c_int> {
        let idx = fd_slot(fd).ok_or(EBADF)?;
        self.files[idx].as_mut().ok_or(EBADF)
    }
}

fn fd_slot(fd: c_int) -> Option<usize> {
    if fd < POSIX_FD_BASE {
        return None;
    }
    let idx = (fd - POSIX_FD_BASE) as usize;
    (idx < MAX_POSIX_FDS).then_some(idx)
}

#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
static HOST_POSIX: rustic_std::sync::Mutex<PosixState> =
    rustic_std::sync::Mutex::new(PosixState::new());

/// Runs `f` against the process-wide host [`PosixState`] used by file-backed `mmap`.
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub fn with_host_posix<T>(f: impl FnOnce(&mut PosixState) -> T) -> T {
    let mut state = HOST_POSIX.lock();
    f(&mut state)
}

/// Reads up to `dst.len()` bytes from an open POSIX descriptor at byte `offset`
/// without advancing the descriptor cursor (used by file-backed `MAP_PRIVATE` `mmap`).
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn read_fd_at(fd: c_int, offset: u64, dst: &mut [u8]) -> Result<usize, c_int> {
    let _ = fd_slot(fd).ok_or(EBADF)?;
    crate::ui::with_guest_posix(|_bus, st| st.read_at(fd, offset, dst))
}

/// Reads up to `dst.len()` bytes from an open POSIX descriptor at byte `offset`
/// without advancing the descriptor cursor (host test backing for file-backed `mmap`).
#[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
pub fn read_fd_at(fd: c_int, offset: u64, dst: &mut [u8]) -> Result<usize, c_int> {
    let state = HOST_POSIX.lock();
    state.read_at(fd, offset, dst)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use rustic_rbus::CallResponse;

    struct MockPosixBus {
        files: BTreeMap<String, Vec<u8>>,
        denied_prefixes: Vec<String>,
        tones: Vec<(u64, u64)>,
        pcm_writes: Vec<(u64, usize, bool)>,
        deny_audio: bool,
    }

    impl MockPosixBus {
        fn new() -> Self {
            Self {
                files: BTreeMap::new(),
                denied_prefixes: vec![String::from("/etc")],
                tones: Vec::new(),
                pcm_writes: Vec::new(),
                deny_audio: false,
            }
        }

        fn is_denied(&self, path: &str) -> bool {
            self.denied_prefixes.iter().any(|p| path.starts_with(p))
        }
    }

    fn ok_resp(payload: Value) -> CallResponse {
        CallResponse {
            status: Ok(()),
            new_version: None,
            payload,
            audit_seq: 0,
        }
    }

    fn err_resp(err: RBusError) -> CallResponse {
        CallResponse {
            status: Err(err),
            new_version: None,
            payload: Value::Null,
            audit_seq: 0,
        }
    }

    impl UiRBus for MockPosixBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            match (req.service.as_str(), req.action.as_str()) {
                ("vfs", "read") => {
                    let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                    if self.is_denied(path) {
                        return Ok(err_resp(RBusError::Denied));
                    }
                    match self.files.get(path) {
                        Some(data) => Ok(ok_resp(Value::Map(vec![(
                            String::from("content"),
                            Value::Bytes(data.clone()),
                        )]))),
                        None => Ok(err_resp(RBusError::NotFound)),
                    }
                }
                ("vfs", "write") => {
                    let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                    if self.is_denied(path) {
                        return Ok(err_resp(RBusError::Denied));
                    }
                    let data = match req.arg("content") {
                        Some(Value::Str(s)) => s.as_bytes().to_vec(),
                        Some(Value::Bytes(b)) => b.clone(),
                        _ => Vec::new(),
                    };
                    self.files.insert(String::from(path), data);
                    Ok(ok_resp(Value::Null))
                }
                ("vfs", "list") => {
                    let dir = req.arg("path").and_then(Value::as_str).unwrap_or("");
                    if self.is_denied(dir) {
                        return Ok(err_resp(RBusError::Denied));
                    }
                    let prefix = if dir.ends_with('/') {
                        String::from(dir)
                    } else {
                        alloc::format!("{dir}/")
                    };
                    let mut entries = Vec::new();
                    for (idx, (path, data)) in self.files.iter().enumerate() {
                        if let Some(rest) = path.strip_prefix(&prefix)
                            && !rest.contains('/')
                        {
                            entries.push(Value::Map(vec![
                                (String::from("name"), Value::Str(String::from(rest))),
                                (String::from("ino"), Value::U64(100 + idx as u64)),
                                (String::from("kind"), Value::Str(String::from("file"))),
                                (String::from("size"), Value::U64(data.len() as u64)),
                            ]));
                        }
                    }
                    Ok(ok_resp(Value::Map(vec![(
                        String::from("entries"),
                        Value::List(entries),
                    )])))
                }
                ("audio", "tone") => {
                    if self.deny_audio {
                        return Ok(err_resp(RBusError::Denied));
                    }
                    let f = req.arg("freq_hz").and_then(Value::as_u64).unwrap_or(0);
                    let d = req.arg("duration_ms").and_then(Value::as_u64).unwrap_or(0);
                    self.tones.push((f, d));
                    Ok(ok_resp(Value::Null))
                }
                ("audio", "pcm_write") => {
                    if self.deny_audio {
                        return Ok(err_resp(RBusError::Denied));
                    }
                    let ch = req.arg("channel").and_then(Value::as_u64).unwrap_or(0);
                    let len = match req.arg("pcm") {
                        Some(Value::Bytes(b)) => b.len(),
                        _ => 0,
                    };
                    let flush = req.arg("flush").and_then(Value::as_bool).unwrap_or(true);
                    self.pcm_writes.push((ch, len, flush));
                    Ok(ok_resp(Value::Null))
                }
                _ => Ok(err_resp(RBusError::NotFound)),
            }
        }

        fn sleep_ticks(&mut self, _ticks: u64) {}
    }

    #[test]
    fn posix_open_read_write_lseek_append_and_close_roundtrip() {
        let mut bus = MockPosixBus::new();
        let mut st = PosixState::new();

        // Missing file without O_CREAT returns ENOENT.
        assert_eq!(
            st.open(&mut bus, "/home/user/hi.txt", O_RDONLY),
            Err(ENOENT)
        );

        // Create, write, seek, overwrite part, close -> persisted via RBus.
        let fd = st
            .open(&mut bus, "/home/user/hi.txt", O_RDWR | O_CREAT | O_TRUNC)
            .unwrap();
        assert_eq!(st.write(fd, b"hello rustic").unwrap(), 12);
        assert_eq!(st.lseek(fd, 6, SEEK_SET).unwrap(), 6);
        assert_eq!(st.write(fd, b"C11!!").unwrap(), 5);
        assert_eq!(st.lseek(fd, 0, SEEK_END).unwrap(), 12);
        st.close(&mut bus, fd).unwrap();
        assert_eq!(bus.files.get("/home/user/hi.txt").unwrap(), b"hello C11!!c");

        // Reopen with O_APPEND and append line.
        let fd2 = st
            .open(&mut bus, "/home/user/hi.txt", O_WRONLY | O_APPEND)
            .unwrap();
        assert_eq!(st.write(fd2, b"\nend").unwrap(), 4);
        st.close(&mut bus, fd2).unwrap();
        assert_eq!(
            bus.files.get("/home/user/hi.txt").unwrap(),
            b"hello C11!!c\nend"
        );

        // Scope violation returns EACCES on flush/close or open.
        assert_eq!(st.open(&mut bus, "/etc/shadow", O_RDONLY), Err(EACCES));
        let denied_fd = st
            .open(&mut bus, "/etc/pwn", O_WRONLY | O_CREAT | O_TRUNC)
            .unwrap();
        assert_eq!(st.write(denied_fd, b"no").unwrap(), 2);
        assert_eq!(st.close(&mut bus, denied_fd), Err(EACCES));
    }

    #[test]
    fn stdio_fopen_fwrite_fread_fseek_ftell_and_dirent_audio_work() {
        let mut bus = MockPosixBus::new();
        let mut st = PosixState::new();

        let w = st.fopen(&mut bus, "/home/user/score.txt", "wb").unwrap();
        assert_eq!(st.fwrite(w, 1, 14, b"BEST=42 RUN=3\n"), 14);
        assert_eq!(st.ftell(w).unwrap(), 14);
        st.fclose(&mut bus, w).unwrap();

        let r = st.fopen(&mut bus, "/home/user/score.txt", "r").unwrap();
        let mut buf = [0u8; 32];
        let got = st.fread(r, 1, 32, &mut buf);
        assert_eq!(got, 14);
        assert_eq!(&buf[..got], b"BEST=42 RUN=3\n");
        assert_eq!(st.feof(r), 1);
        st.fseek(r, 5, SEEK_SET).unwrap();
        assert_eq!(st.feof(r), 0);
        let mut two = [0u8; 2];
        assert_eq!(st.fread(r, 1, 2, &mut two), 2);
        assert_eq!(&two, b"42");
        st.fclose(&mut bus, r).unwrap();

        // Directory enumeration via RBus vfs.list.
        let dir = st.opendir(&mut bus, "/home/user").unwrap();
        let ent = st.readdir(dir).expect("score.txt entry");
        let name_len = ent.d_name.iter().position(|&b| b == 0).unwrap();
        assert_eq!(&ent.d_name[..name_len], b"score.txt");
        assert_eq!(ent.d_type, DT_REG);
        assert!(st.readdir(dir).is_none());
        st.closedir(dir).unwrap();
        assert_eq!(st.closedir(dir), Err(EBADF));

        // Audio tone clamps safely and surfaces Denied as EACCES.
        audio_tone(&mut bus, 880, 35).unwrap();
        audio_tone(&mut bus, 10, 5000).unwrap();
        assert_eq!(bus.tones, vec![(880, 35), (60, 2000)]);

        // Multi-chunk streaming PCM write + channel staging + validation + EACCES.
        assert_eq!(
            audio_pcm_write(&mut bus, 4, &[0, 0, 0, 0], true),
            Err(EINVAL)
        );
        assert_eq!(audio_pcm_write(&mut bus, 0, &[1, 2, 3], true), Err(EINVAL));
        let big = vec![0x10u8; MAX_PCM_WRITE_CHUNK + 16];
        let frames = audio_pcm_write(&mut bus, 1, &big, true).unwrap();
        assert_eq!(frames, (MAX_PCM_WRITE_CHUNK + 16) / 4);
        assert_eq!(
            bus.pcm_writes,
            vec![(1, MAX_PCM_WRITE_CHUNK, false), (1, 16, true)]
        );

        bus.deny_audio = true;
        assert_eq!(audio_tone(&mut bus, 440, 30), Err(EACCES));
        assert_eq!(
            audio_pcm_write(&mut bus, 0, &[0, 0, 0, 0], true),
            Err(EACCES)
        );
    }
}
