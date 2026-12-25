// SPDX-License-Identifier: Apache-2.0
//! Capability-sandboxed WASI `wasi_snapshot_preview1` filesystem handlers.

use alloc::{string::String, vec::Vec};

use crate::vm::{Trap, Val};

use super::{
    ERRNO_ACCES, ERRNO_BADF, ERRNO_EINVAL, ERRNO_EXIST, ERRNO_FAULT, ERRNO_FBIG, ERRNO_IO,
    ERRNO_ISDIR, ERRNO_NOENT, ERRNO_NOTDIR, ERRNO_SUCCESS, FDFLAGS_APPEND,
    FILETYPE_CHARACTER_DEVICE, FILETYPE_DIRECTORY, FILETYPE_REGULAR_FILE, MAX_FILE_BYTES,
    MAX_OPEN_FDS, MAX_STDIO_BYTES, OFLAGS_CREAT, OFLAGS_DIRECTORY, OFLAGS_EXCL, OFLAGS_TRUNC,
    OpenEntry, OpenFile, PREOPEN_FD, RIGHT_FD_WRITE, RIGHTS_DIR_RO, RIGHTS_DIR_RW, RIGHTS_FILE_RO,
    RIGHTS_FILE_RW, WasiContext, WasiHost, resolve_wasi_path_in_dir,
};

impl<H: WasiHost> WasiContext<H> {
    pub(super) fn dir_base_for_fd(&self, dirfd: u32) -> Option<&str> {
        if dirfd == PREOPEN_FD {
            return Some(&self.preopen_dir);
        }
        match self.open_entries.get(&dirfd) {
            Some(OpenEntry::Dir { abs_path }) => Some(abs_path.as_str()),
            _ => None,
        }
    }

    fn read_path_str(memory: &[u8], path_ptr: usize, path_len: usize) -> Result<&str, u16> {
        let end = path_ptr.checked_add(path_len).ok_or(ERRNO_FAULT)?;
        let raw = memory.get(path_ptr..end).ok_or(ERRNO_FAULT)?;
        core::str::from_utf8(raw).map_err(|_| ERRNO_EINVAL)
    }

    pub(super) fn handle_fd_prestat_get(
        &self,
        args: &[Val],
        memory: &mut [u8],
    ) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let buf_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        if fd != PREOPEN_FD {
            return Ok(ERRNO_BADF);
        }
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

    pub(super) fn handle_fd_prestat_dir_name(
        &self,
        args: &[Val],
        memory: &mut [u8],
    ) -> Result<u16, Trap> {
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

    pub(super) fn handle_fd_fdstat_get(
        &self,
        args: &[Val],
        memory: &mut [u8],
    ) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let buf_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let (filetype, fdflags, base_rights, inh_rights): (u8, u16, u64, u64) = match fd {
            0..=2 => (FILETYPE_CHARACTER_DEVICE, 0, RIGHTS_FILE_RW, 0),
            PREOPEN_FD => {
                let dir_r = if self.allow_write {
                    RIGHTS_DIR_RW
                } else {
                    RIGHTS_DIR_RO
                };
                let inh_r = if self.allow_write {
                    RIGHTS_DIR_RW | RIGHTS_FILE_RW
                } else {
                    RIGHTS_DIR_RO | RIGHTS_FILE_RO
                };
                (FILETYPE_DIRECTORY, 0, dir_r, inh_r)
            }
            other => match self.open_entries.get(&other) {
                Some(OpenEntry::Dir { .. }) => {
                    let dir_r = if self.allow_write {
                        RIGHTS_DIR_RW
                    } else {
                        RIGHTS_DIR_RO
                    };
                    let inh_r = if self.allow_write {
                        RIGHTS_DIR_RW | RIGHTS_FILE_RW
                    } else {
                        RIGHTS_DIR_RO | RIGHTS_FILE_RO
                    };
                    (FILETYPE_DIRECTORY, 0, dir_r, inh_r)
                }
                Some(OpenEntry::File(f)) => (
                    FILETYPE_REGULAR_FILE,
                    if f.append { FDFLAGS_APPEND } else { 0 },
                    if f.writable {
                        RIGHTS_FILE_RW
                    } else {
                        RIGHTS_FILE_RO
                    },
                    0,
                ),
                None => return Ok(ERRNO_BADF),
            },
        };
        let start = buf_ptr as usize;
        let Some(end) = start.checked_add(24) else {
            return Ok(ERRNO_FAULT);
        };
        if end > memory.len() {
            return Ok(ERRNO_FAULT);
        }
        memory[start..end].fill(0);
        memory[start] = filetype;
        let _ = Self::write_u16(memory, buf_ptr.wrapping_add(2), fdflags);
        let _ = Self::write_u64(memory, buf_ptr.wrapping_add(8), base_rights);
        let _ = Self::write_u64(memory, buf_ptr.wrapping_add(16), inh_rights);
        Ok(ERRNO_SUCCESS)
    }

    pub(super) fn handle_fd_fdstat_set_flags(&mut self, args: &[Val]) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let flags = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u16;
        if fd <= PREOPEN_FD {
            return Ok(ERRNO_SUCCESS);
        }
        match self.open_entries.get_mut(&fd) {
            Some(OpenEntry::File(f)) => {
                f.append = (flags & FDFLAGS_APPEND) != 0;
                Ok(ERRNO_SUCCESS)
            }
            Some(OpenEntry::Dir { .. }) => Ok(ERRNO_SUCCESS),
            None => Ok(ERRNO_BADF),
        }
    }

    pub(super) fn handle_fd_fdstat_set_rights(&self, args: &[Val]) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        if fd <= PREOPEN_FD || self.open_entries.contains_key(&fd) {
            Ok(ERRNO_SUCCESS)
        } else {
            Ok(ERRNO_BADF)
        }
    }

    pub(super) fn handle_path_open(
        &mut self,
        args: &[Val],
        memory: &mut [u8],
    ) -> Result<u16, Trap> {
        if args.len() < 9 {
            return Err(Trap::TypeMismatch);
        }
        let dirfd = args[0].as_i32()? as u32;
        let path_ptr = args[2].as_i32()? as u32 as usize;
        let path_len = args[3].as_i32()? as u32 as usize;
        let oflags = args[4].as_i32()? as u32;
        let rights_base = args[5].as_i64()? as u64;
        let fdflags = args[7].as_i32()? as u16;
        let opened_fd_ptr = args[8].as_i32()? as u32;

        let Some(base_dir) = self.dir_base_for_fd(dirfd).map(String::from) else {
            return Ok(ERRNO_BADF);
        };
        if self.open_entries.len() >= MAX_OPEN_FDS {
            return Ok(ERRNO_IO);
        }
        let rel_path = match Self::read_path_str(memory, path_ptr, path_len) {
            Ok(p) => p,
            Err(errno) => return Ok(errno),
        };
        let abs_path = match resolve_wasi_path_in_dir(&self.preopen_dir, &base_dir, rel_path, true)
        {
            Ok(p) => p,
            Err(errno) => return Ok(errno),
        };

        let want_dir = (oflags & OFLAGS_DIRECTORY) != 0;
        let want_creat = (oflags & OFLAGS_CREAT) != 0;
        let want_excl = (oflags & OFLAGS_EXCL) != 0;
        let want_trunc = (oflags & OFLAGS_TRUNC) != 0;
        let want_write = (rights_base & RIGHT_FD_WRITE) != 0 || want_creat || want_trunc;

        // Directory open check (explicit `OFLAGS_DIRECTORY`, root `.`, or stat says directory).
        let is_root = abs_path == self.preopen_dir;
        if want_dir {
            let is_dir = if is_root {
                true
            } else {
                match self.host.stat_file(&abs_path) {
                    Ok((_, d)) => d,
                    Err(errno) => return Ok(errno),
                }
            };
            if !is_dir {
                return Ok(ERRNO_NOTDIR);
            }
            let fd = self.alloc_fd();
            self.open_entries.insert(fd, OpenEntry::Dir { abs_path });
            if Self::write_u32(memory, opened_fd_ptr, fd).is_err() {
                self.open_entries.remove(&fd);
                return Ok(ERRNO_FAULT);
            }
            return Ok(ERRNO_SUCCESS);
        }

        if is_root {
            if want_write {
                return Ok(ERRNO_ISDIR);
            }
            let fd = self.alloc_fd();
            self.open_entries.insert(fd, OpenEntry::Dir { abs_path });
            if Self::write_u32(memory, opened_fd_ptr, fd).is_err() {
                self.open_entries.remove(&fd);
                return Ok(ERRNO_FAULT);
            }
            return Ok(ERRNO_SUCCESS);
        }

        if !want_creat && !want_trunc && matches!(self.host.stat_file(&abs_path), Ok((_, true))) {
            if want_write {
                return Ok(ERRNO_ISDIR);
            }
            let fd = self.alloc_fd();
            self.open_entries.insert(fd, OpenEntry::Dir { abs_path });
            if Self::write_u32(memory, opened_fd_ptr, fd).is_err() {
                self.open_entries.remove(&fd);
                return Ok(ERRNO_FAULT);
            }
            return Ok(ERRNO_SUCCESS);
        }

        if want_write && !self.allow_write {
            return Ok(ERRNO_ACCES);
        }

        if want_creat && want_excl && self.host.stat_file(&abs_path).is_ok() {
            return Ok(ERRNO_EXIST);
        }

        let (data, dirty) = if want_trunc {
            (Vec::new(), true)
        } else {
            match self.host.read_file(&abs_path) {
                Ok(bytes) => (bytes, false),
                Err(ERRNO_NOENT) if want_creat => (Vec::new(), true),
                Err(errno) => return Ok(errno),
            }
        };

        if dirty && let Err(errno) = self.host.write_file(&abs_path, &data) {
            return Ok(errno);
        }

        let fd = self.alloc_fd();
        self.open_entries.insert(
            fd,
            OpenEntry::File(OpenFile {
                abs_path,
                data,
                cursor: 0,
                writable: want_write,
                append: (fdflags & FDFLAGS_APPEND) != 0,
                dirty: false,
            }),
        );
        if Self::write_u32(memory, opened_fd_ptr, fd).is_err() {
            self.open_entries.remove(&fd);
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    pub(super) fn handle_fd_write(&mut self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let iovs_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let iovs_len = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let nwritten_ptr = args.get(3).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;

        let chunk = match self.gather_iovs(memory, iovs_ptr, iovs_len) {
            Ok(c) => c,
            Err(errno) => return Ok(errno),
        };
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
                let Some(entry) = self.open_entries.get_mut(&other) else {
                    return Ok(ERRNO_BADF);
                };
                let OpenEntry::File(file) = entry else {
                    return Ok(ERRNO_ISDIR);
                };
                if !file.writable {
                    return Ok(ERRNO_ACCES);
                }
                if file.append {
                    file.cursor = file.data.len();
                }
                let end = file.cursor.saturating_add(chunk.len());
                if end > MAX_FILE_BYTES {
                    return Ok(ERRNO_FBIG);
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

    pub(super) fn handle_fd_pwrite(
        &mut self,
        args: &[Val],
        memory: &mut [u8],
    ) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let iovs_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let iovs_len = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let offset = args.get(3).ok_or(Trap::TypeMismatch)?.as_i64()? as u64;
        let nwritten_ptr = args.get(4).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;

        let chunk = match self.gather_iovs(memory, iovs_ptr, iovs_len) {
            Ok(c) => c,
            Err(errno) => return Ok(errno),
        };
        let Some(entry) = self.open_entries.get_mut(&fd) else {
            return Ok(ERRNO_BADF);
        };
        let OpenEntry::File(file) = entry else {
            return Ok(ERRNO_ISDIR);
        };
        if !file.writable {
            return Ok(ERRNO_ACCES);
        }
        let Ok(off) = usize::try_from(offset) else {
            return Ok(ERRNO_FBIG);
        };
        let Some(end) = off.checked_add(chunk.len()) else {
            return Ok(ERRNO_FBIG);
        };
        if end > MAX_FILE_BYTES {
            return Ok(ERRNO_FBIG);
        }
        if end > file.data.len() {
            file.data.resize(end, 0);
        }
        file.data[off..end].copy_from_slice(&chunk);
        file.dirty = true;
        if let Err(errno) = self.host.write_file(&file.abs_path, &file.data) {
            return Ok(errno);
        }
        file.dirty = false;
        if Self::write_u32(memory, nwritten_ptr, chunk.len() as u32).is_err() {
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    pub(super) fn handle_fd_read(&mut self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let iovs_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let iovs_len = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let nread_ptr = args.get(3).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;

        if fd == 0 {
            if Self::write_u32(memory, nread_ptr, 0).is_err() {
                return Ok(ERRNO_FAULT);
            }
            return Ok(ERRNO_SUCCESS);
        }
        let Some(entry) = self.open_entries.get_mut(&fd) else {
            return Ok(ERRNO_BADF);
        };
        let OpenEntry::File(file) = entry else {
            return Ok(ERRNO_ISDIR);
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

    pub(super) fn handle_fd_pread(&mut self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let iovs_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let iovs_len = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let offset = args.get(3).ok_or(Trap::TypeMismatch)?.as_i64()? as u64;
        let nread_ptr = args.get(4).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;

        let Some(entry) = self.open_entries.get(&fd) else {
            return Ok(ERRNO_BADF);
        };
        let OpenEntry::File(file) = entry else {
            return Ok(ERRNO_ISDIR);
        };
        let mut cur = usize::try_from(offset).unwrap_or(file.data.len());
        let mut total = 0u32;
        for i in 0..iovs_len.min(64) {
            let entry = iovs_ptr.wrapping_add(i.wrapping_mul(8));
            let Ok(buf_ptr) = Self::read_u32(memory, entry) else {
                return Ok(ERRNO_FAULT);
            };
            let Ok(buf_len) = Self::read_u32(memory, entry.wrapping_add(4)) else {
                return Ok(ERRNO_FAULT);
            };
            let avail = file.data.len().saturating_sub(cur);
            let take = avail.min(buf_len as usize);
            if take > 0 {
                let start = buf_ptr as usize;
                let Some(end) = start.checked_add(take) else {
                    return Ok(ERRNO_FAULT);
                };
                let Some(dst) = memory.get_mut(start..end) else {
                    return Ok(ERRNO_FAULT);
                };
                dst.copy_from_slice(&file.data[cur..cur + take]);
                cur += take;
                total = total.saturating_add(take as u32);
            }
        }
        if Self::write_u32(memory, nread_ptr, total).is_err() {
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    pub(super) fn handle_fd_seek(&mut self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let offset = args.get(1).ok_or(Trap::TypeMismatch)?.as_i64()?;
        let whence = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let out_ptr = args.get(3).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;

        let Some(entry) = self.open_entries.get_mut(&fd) else {
            return Ok(ERRNO_BADF);
        };
        let OpenEntry::File(file) = entry else {
            return Ok(ERRNO_ISDIR);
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

    pub(super) fn handle_fd_tell(&self, args: &[Val], memory: &mut [u8]) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let out_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let Some(OpenEntry::File(file)) = self.open_entries.get(&fd) else {
            return Ok(ERRNO_BADF);
        };
        if Self::write_u64(memory, out_ptr, file.cursor as u64).is_err() {
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    pub(super) fn handle_fd_sync(&mut self, args: &[Val]) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        if fd <= PREOPEN_FD {
            return Ok(ERRNO_SUCCESS);
        }
        let Some(entry) = self.open_entries.get_mut(&fd) else {
            return Ok(ERRNO_BADF);
        };
        if let OpenEntry::File(file) = entry
            && file.dirty
        {
            if let Err(errno) = self.host.write_file(&file.abs_path, &file.data) {
                return Ok(errno);
            }
            file.dirty = false;
        }
        Ok(ERRNO_SUCCESS)
    }

    pub(super) fn handle_fd_close(&mut self, args: &[Val]) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        if fd <= PREOPEN_FD {
            return Ok(ERRNO_SUCCESS);
        }
        let Some(entry) = self.open_entries.remove(&fd) else {
            return Ok(ERRNO_BADF);
        };
        if let OpenEntry::File(file) = entry
            && file.dirty
            && let Err(errno) = self.host.write_file(&file.abs_path, &file.data)
        {
            return Ok(errno);
        }
        Ok(ERRNO_SUCCESS)
    }

    pub(super) fn handle_fd_advise(&self, args: &[Val]) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let _offset = args.get(1).ok_or(Trap::TypeMismatch)?.as_i64()?;
        let _len = args.get(2).ok_or(Trap::TypeMismatch)?.as_i64()?;
        let advice = args.get(3).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        if fd > PREOPEN_FD && !self.open_entries.contains_key(&fd) {
            return Ok(ERRNO_BADF);
        }
        if advice > 5 {
            return Ok(ERRNO_EINVAL);
        }
        Ok(ERRNO_SUCCESS)
    }

    pub(super) fn handle_fd_allocate(&mut self, args: &[Val]) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let offset = args.get(1).ok_or(Trap::TypeMismatch)?.as_i64()? as u64;
        let len = args.get(2).ok_or(Trap::TypeMismatch)?.as_i64()? as u64;
        let Some(entry) = self.open_entries.get_mut(&fd) else {
            return Ok(ERRNO_BADF);
        };
        let OpenEntry::File(file) = entry else {
            return Ok(ERRNO_ISDIR);
        };
        if !file.writable {
            return Ok(ERRNO_ACCES);
        }
        let Some(end_u64) = offset.checked_add(len) else {
            return Ok(ERRNO_FBIG);
        };
        let Ok(end) = usize::try_from(end_u64) else {
            return Ok(ERRNO_FBIG);
        };
        if end > MAX_FILE_BYTES {
            return Ok(ERRNO_FBIG);
        }
        if end > file.data.len() {
            file.data.resize(end, 0);
            if let Err(errno) = self.host.write_file(&file.abs_path, &file.data) {
                return Ok(errno);
            }
            file.dirty = false;
        }
        Ok(ERRNO_SUCCESS)
    }

    pub(super) fn handle_fd_filestat_set_size(&mut self, args: &[Val]) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let new_size = args.get(1).ok_or(Trap::TypeMismatch)?.as_i64()? as u64;
        let Some(entry) = self.open_entries.get_mut(&fd) else {
            return Ok(ERRNO_BADF);
        };
        let OpenEntry::File(file) = entry else {
            return Ok(ERRNO_ISDIR);
        };
        if !file.writable {
            return Ok(ERRNO_ACCES);
        }
        let Ok(sz) = usize::try_from(new_size) else {
            return Ok(ERRNO_FBIG);
        };
        if sz > MAX_FILE_BYTES {
            return Ok(ERRNO_FBIG);
        }
        file.data.resize(sz, 0);
        if file.cursor > sz {
            file.cursor = sz;
        }
        if let Err(errno) = self.host.write_file(&file.abs_path, &file.data) {
            return Ok(errno);
        }
        file.dirty = false;
        Ok(ERRNO_SUCCESS)
    }

    pub(super) fn handle_fd_filestat_get(
        &self,
        args: &[Val],
        memory: &mut [u8],
    ) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let out_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let (filetype, size) = match fd {
            0..=2 => (FILETYPE_CHARACTER_DEVICE, 0u64),
            PREOPEN_FD => (FILETYPE_DIRECTORY, 0u64),
            other => match self.open_entries.get(&other) {
                Some(OpenEntry::Dir { .. }) => (FILETYPE_DIRECTORY, 0u64),
                Some(OpenEntry::File(f)) => (FILETYPE_REGULAR_FILE, f.data.len() as u64),
                None => return Ok(ERRNO_BADF),
            },
        };
        if Self::write_filestat(memory, out_ptr, filetype, size).is_err() {
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    pub(super) fn handle_fd_readdir(
        &mut self,
        args: &[Val],
        memory: &mut [u8],
    ) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let buf_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let buf_len = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let cookie = args.get(3).ok_or(Trap::TypeMismatch)?.as_i64()? as u64;
        let bufused_ptr = args.get(4).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;

        let Some(dir_path) = self.dir_base_for_fd(fd).map(String::from) else {
            return Ok(if self.open_entries.contains_key(&fd) {
                ERRNO_NOTDIR
            } else {
                ERRNO_BADF
            });
        };
        let Some(buf_end) = buf_ptr.checked_add(buf_len) else {
            return Ok(ERRNO_FAULT);
        };
        if buf_end > memory.len() {
            return Ok(ERRNO_FAULT);
        }

        let mut entries = match self.host.list_dir(&dir_path) {
            Ok(list) => list,
            Err(errno) => return Ok(errno),
        };
        entries.sort_by(|a, b| a.name.cmp(&b.name));

        let mut used = 0usize;
        let start_idx = usize::try_from(cookie).unwrap_or(entries.len());
        for (offset, entry) in entries.iter().enumerate().skip(start_idx) {
            if used >= buf_len {
                break;
            }
            let d_next = (offset as u64).saturating_add(1);
            let name_bytes = entry.name.as_bytes();
            let mut hdr = [0u8; 24];
            hdr[0..8].copy_from_slice(&d_next.to_le_bytes());
            hdr[8..16].copy_from_slice(&entry.ino.to_le_bytes());
            hdr[16..20].copy_from_slice(&(name_bytes.len() as u32).to_le_bytes());
            hdr[20] = if entry.is_dir {
                FILETYPE_DIRECTORY
            } else {
                FILETYPE_REGULAR_FILE
            };

            let avail = buf_len - used;
            if avail < 24 {
                memory[buf_ptr + used..buf_ptr + used + avail].copy_from_slice(&hdr[..avail]);
                used += avail;
                break;
            }
            memory[buf_ptr + used..buf_ptr + used + 24].copy_from_slice(&hdr);
            used += 24;

            let name_avail = buf_len - used;
            let take = name_avail.min(name_bytes.len());
            memory[buf_ptr + used..buf_ptr + used + take].copy_from_slice(&name_bytes[..take]);
            used += take;
            if take < name_bytes.len() {
                break;
            }
        }

        if Self::write_u32(memory, bufused_ptr, used as u32).is_err() {
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    pub(super) fn handle_fd_renumber(&mut self, args: &[Val]) -> Result<u16, Trap> {
        let from = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let to = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        if from <= PREOPEN_FD || to <= PREOPEN_FD {
            return Ok(ERRNO_BADF);
        }
        let Some(entry) = self.open_entries.remove(&from) else {
            return Ok(ERRNO_BADF);
        };
        self.open_entries.insert(to, entry);
        Ok(ERRNO_SUCCESS)
    }

    pub(super) fn handle_path_filestat_get(
        &mut self,
        args: &[Val],
        memory: &mut [u8],
    ) -> Result<u16, Trap> {
        if args.len() < 5 {
            return Err(Trap::TypeMismatch);
        }
        let dirfd = args[0].as_i32()? as u32;
        let path_ptr = args[2].as_i32()? as u32 as usize;
        let path_len = args[3].as_i32()? as u32 as usize;
        let out_ptr = args[4].as_i32()? as u32;
        let Some(base_dir) = self.dir_base_for_fd(dirfd).map(String::from) else {
            return Ok(ERRNO_BADF);
        };
        let rel = match Self::read_path_str(memory, path_ptr, path_len) {
            Ok(p) => p,
            Err(errno) => return Ok(errno),
        };
        let abs_path = match resolve_wasi_path_in_dir(&self.preopen_dir, &base_dir, rel, true) {
            Ok(p) => p,
            Err(errno) => return Ok(errno),
        };
        let (size, is_dir) = if abs_path == self.preopen_dir {
            (0, true)
        } else {
            match self.host.stat_file(&abs_path) {
                Ok(pair) => pair,
                Err(errno) => return Ok(errno),
            }
        };
        let filetype = if is_dir {
            FILETYPE_DIRECTORY
        } else {
            FILETYPE_REGULAR_FILE
        };
        if Self::write_filestat(memory, out_ptr, filetype, size).is_err() {
            return Ok(ERRNO_FAULT);
        }
        Ok(ERRNO_SUCCESS)
    }

    pub(super) fn handle_path_create_directory(
        &mut self,
        args: &[Val],
        memory: &[u8],
    ) -> Result<u16, Trap> {
        let dirfd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let path_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let path_len = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let Some(base_dir) = self.dir_base_for_fd(dirfd).map(String::from) else {
            return Ok(ERRNO_BADF);
        };
        if !self.allow_write {
            return Ok(ERRNO_ACCES);
        }
        let rel = match Self::read_path_str(memory, path_ptr, path_len) {
            Ok(p) => p,
            Err(errno) => return Ok(errno),
        };
        let abs_path = match resolve_wasi_path_in_dir(&self.preopen_dir, &base_dir, rel, false) {
            Ok(p) => p,
            Err(errno) => return Ok(errno),
        };
        match self.host.mkdir(&abs_path) {
            Ok(()) => Ok(ERRNO_SUCCESS),
            Err(errno) => Ok(errno),
        }
    }

    pub(super) fn handle_path_unlink_file(
        &mut self,
        args: &[Val],
        memory: &[u8],
    ) -> Result<u16, Trap> {
        let dirfd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let path_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let path_len = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let Some(base_dir) = self.dir_base_for_fd(dirfd).map(String::from) else {
            return Ok(ERRNO_BADF);
        };
        if !self.allow_write {
            return Ok(ERRNO_ACCES);
        }
        let rel = match Self::read_path_str(memory, path_ptr, path_len) {
            Ok(p) => p,
            Err(errno) => return Ok(errno),
        };
        let abs_path = match resolve_wasi_path_in_dir(&self.preopen_dir, &base_dir, rel, false) {
            Ok(p) => p,
            Err(errno) => return Ok(errno),
        };
        match self.host.unlink(&abs_path) {
            Ok(()) => Ok(ERRNO_SUCCESS),
            Err(errno) => Ok(errno),
        }
    }

    pub(super) fn handle_path_remove_directory(
        &mut self,
        args: &[Val],
        memory: &[u8],
    ) -> Result<u16, Trap> {
        let dirfd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        let path_ptr = args.get(1).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let path_len = args.get(2).ok_or(Trap::TypeMismatch)?.as_i32()? as u32 as usize;
        let Some(base_dir) = self.dir_base_for_fd(dirfd).map(String::from) else {
            return Ok(ERRNO_BADF);
        };
        if !self.allow_write {
            return Ok(ERRNO_ACCES);
        }
        let rel = match Self::read_path_str(memory, path_ptr, path_len) {
            Ok(p) => p,
            Err(errno) => return Ok(errno),
        };
        let abs_path = match resolve_wasi_path_in_dir(&self.preopen_dir, &base_dir, rel, false) {
            Ok(p) => p,
            Err(errno) => return Ok(errno),
        };
        if abs_path == self.preopen_dir {
            return Ok(ERRNO_ACCES);
        }
        match self.host.rmdir(&abs_path) {
            Ok(()) => Ok(ERRNO_SUCCESS),
            Err(errno) => Ok(errno),
        }
    }

    pub(super) fn handle_path_rename(&mut self, args: &[Val], memory: &[u8]) -> Result<u16, Trap> {
        if args.len() < 6 {
            return Err(Trap::TypeMismatch);
        }
        let old_fd = args[0].as_i32()? as u32;
        let old_ptr = args[1].as_i32()? as u32 as usize;
        let old_len = args[2].as_i32()? as u32 as usize;
        let new_fd = args[3].as_i32()? as u32;
        let new_ptr = args[4].as_i32()? as u32 as usize;
        let new_len = args[5].as_i32()? as u32 as usize;

        let Some(old_base) = self.dir_base_for_fd(old_fd).map(String::from) else {
            return Ok(ERRNO_BADF);
        };
        let Some(new_base) = self.dir_base_for_fd(new_fd).map(String::from) else {
            return Ok(ERRNO_BADF);
        };
        if !self.allow_write {
            return Ok(ERRNO_ACCES);
        }
        let old_rel = match Self::read_path_str(memory, old_ptr, old_len) {
            Ok(p) => p,
            Err(errno) => return Ok(errno),
        };
        let new_rel = match Self::read_path_str(memory, new_ptr, new_len) {
            Ok(p) => p,
            Err(errno) => return Ok(errno),
        };
        let old_abs = match resolve_wasi_path_in_dir(&self.preopen_dir, &old_base, old_rel, false) {
            Ok(p) => p,
            Err(errno) => return Ok(errno),
        };
        let new_abs = match resolve_wasi_path_in_dir(&self.preopen_dir, &new_base, new_rel, false) {
            Ok(p) => p,
            Err(errno) => return Ok(errno),
        };
        if old_abs == self.preopen_dir || new_abs == self.preopen_dir {
            return Ok(ERRNO_ACCES);
        }
        match self.host.rename(&old_abs, &new_abs) {
            Ok(()) => {
                for entry in self.open_entries.values_mut() {
                    if let OpenEntry::File(f) = entry
                        && f.abs_path == old_abs
                    {
                        f.abs_path = new_abs.clone();
                    }
                }
                Ok(ERRNO_SUCCESS)
            }
            Err(errno) => Ok(errno),
        }
    }

    pub(super) fn handle_fd_filestat_set_times(&self, args: &[Val]) -> Result<u16, Trap> {
        let fd = args.first().ok_or(Trap::TypeMismatch)?.as_i32()? as u32;
        if fd <= PREOPEN_FD || self.open_entries.contains_key(&fd) {
            Ok(ERRNO_SUCCESS)
        } else {
            Ok(ERRNO_BADF)
        }
    }

    pub(super) fn handle_path_filestat_set_times(
        &self,
        args: &[Val],
        memory: &[u8],
    ) -> Result<u16, Trap> {
        if args.len() < 7 {
            return Err(Trap::TypeMismatch);
        }
        let dirfd = args[0].as_i32()? as u32;
        let path_ptr = args[2].as_i32()? as u32 as usize;
        let path_len = args[3].as_i32()? as u32 as usize;
        let Some(base_dir) = self.dir_base_for_fd(dirfd).map(String::from) else {
            return Ok(ERRNO_BADF);
        };
        if !self.allow_write {
            return Ok(ERRNO_ACCES);
        }
        let rel = match Self::read_path_str(memory, path_ptr, path_len) {
            Ok(p) => p,
            Err(errno) => return Ok(errno),
        };
        if let Err(errno) = resolve_wasi_path_in_dir(&self.preopen_dir, &base_dir, rel, true) {
            return Ok(errno);
        }
        Ok(ERRNO_SUCCESS)
    }

    fn gather_iovs(&self, memory: &[u8], iovs_ptr: u32, iovs_len: u32) -> Result<Vec<u8>, u16> {
        let mut chunk = Vec::new();
        for i in 0..iovs_len.min(64) {
            let entry = iovs_ptr.wrapping_add(i.wrapping_mul(8));
            let buf_ptr = Self::read_u32(memory, entry)?;
            let buf_len = Self::read_u32(memory, entry.wrapping_add(4))?;
            let start = buf_ptr as usize;
            let end = start.checked_add(buf_len as usize).ok_or(ERRNO_FAULT)?;
            let slice = memory.get(start..end).ok_or(ERRNO_FAULT)?;
            if chunk.len().saturating_add(slice.len()) > MAX_FILE_BYTES {
                return Err(ERRNO_FBIG);
            }
            chunk.extend_from_slice(slice);
        }
        Ok(chunk)
    }
}
