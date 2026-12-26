// SPDX-License-Identifier: Apache-2.0
//! Confined filesystem and file-descriptor syscall handlers for [`LinuxSandbox`].
#![forbid(unsafe_code)]

use alloc::{string::String, vec, vec::Vec};

use super::{
    FdEntry, LinuxMem, LinuxSandbox, LinuxVfs, MAX_FDS, MAX_PATH_BYTES, MAX_RW_CHUNK, PAGE_SIZE,
    VfsDirEntry, VfsError, VfsStat,
};
use crate::linux_abi::*;

impl<V: LinuxVfs> LinuxSandbox<V> {
    pub(super) fn read_cstr(&self, mem: &impl LinuxMem, ptr: u64) -> Result<String, i64> {
        if ptr < PAGE_SIZE {
            return Err(-EFAULT);
        }
        let mut buf = Vec::new();
        for i in 0..=MAX_PATH_BYTES {
            let mut b = [0u8; 1];
            let addr = ptr.checked_add(i as u64).ok_or(-EFAULT)?;
            if !mem.read(addr, &mut b) {
                return Err(-EFAULT);
            }
            if b[0] == 0 {
                return String::from_utf8(buf).map_err(|_| -EINVAL);
            }
            buf.push(b[0]);
        }
        Err(-ENAMETOOLONG)
    }

    pub(super) fn dir_base(&self, dirfd: i32) -> Result<String, i64> {
        if dirfd == AT_FDCWD {
            return Ok(self.cwd.clone());
        }
        let idx = usize::try_from(dirfd).map_err(|_| -EBADF)?;
        match self.fds.get(idx).and_then(Option::as_ref) {
            Some(FdEntry::Dir { path, .. }) => Ok(path.clone()),
            Some(_) => Err(-ENOTDIR),
            None => Err(-EBADF),
        }
    }

    pub(super) fn alloc_fd(&self, min_fd: usize) -> Option<usize> {
        (min_fd.max(3)..MAX_FDS).find(|&i| self.fds[i].is_none())
    }

    pub(super) fn flush_all_dirty(&mut self) {
        for slot in self.fds.iter_mut().flatten() {
            if let FdEntry::File {
                path, data, dirty, ..
            } = slot
                && *dirty
            {
                let _ = self.vfs.write_file(path, data);
                *dirty = false;
            }
        }
    }

    pub(super) fn sys_openat(
        &mut self,
        dirfd: i32,
        path_ptr: u64,
        flags: u64,
        mem: &impl LinuxMem,
    ) -> i64 {
        let raw = match self.read_cstr(mem, path_ptr) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let base = if raw.starts_with('/') {
            self.cwd.clone()
        } else {
            match self.dir_base(dirfd) {
                Ok(b) => b,
                Err(e) => return e,
            }
        };
        let norm = match self.resolve_confined(&base, &raw) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let Some(fd) = self.alloc_fd(3) else {
            return -EMFILE;
        };
        let acc = flags & O_ACCMODE;
        let wants_write = acc == O_WRONLY || acc == O_RDWR;
        match self.vfs.stat_file(&norm) {
            Ok(st) if st.is_dir => {
                if wants_write {
                    return -EISDIR;
                }
                let mut entries = match self.vfs.list_dir(&norm) {
                    Ok(e) => e,
                    Err(err) => return err.to_errno(),
                };
                if !entries.iter().any(|e| e.name == ".") {
                    entries.insert(
                        0,
                        VfsDirEntry {
                            name: String::from("."),
                            ino: st.ino,
                            is_dir: true,
                            size: 0,
                        },
                    );
                }
                self.fds[fd] = Some(FdEntry::Dir {
                    path: norm,
                    entries,
                    cursor: 0,
                    ino: st.ino,
                });
                fd as i64
            }
            Ok(st) => {
                if (flags & O_DIRECTORY) != 0 {
                    return -ENOTDIR;
                }
                if (flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL) {
                    return -EEXIST;
                }
                let data = if wants_write && (flags & O_TRUNC) != 0 {
                    if let Err(err) = self.vfs.write_file(&norm, &[]) {
                        return err.to_errno();
                    }
                    Vec::new()
                } else {
                    match self.vfs.read_file(&norm) {
                        Ok(d) => d,
                        Err(err) => return err.to_errno(),
                    }
                };
                let cursor = if (flags & O_APPEND) != 0 {
                    data.len()
                } else {
                    0
                };
                self.fds[fd] = Some(FdEntry::File {
                    path: norm,
                    data,
                    cursor,
                    flags,
                    dirty: false,
                    ino: st.ino,
                });
                fd as i64
            }
            Err(VfsError::NotFound) if (flags & O_CREAT) != 0 => {
                if let Err(err) = self.vfs.write_file(&norm, &[]) {
                    return err.to_errno();
                }
                let ino = self
                    .vfs
                    .stat_file(&norm)
                    .map(|s| s.ino)
                    .unwrap_or(fd as u64 + 10);
                self.fds[fd] = Some(FdEntry::File {
                    path: norm,
                    data: Vec::new(),
                    cursor: 0,
                    flags,
                    dirty: false,
                    ino,
                });
                fd as i64
            }
            Err(err) => err.to_errno(),
        }
    }

    pub(super) fn sys_read(
        &mut self,
        fd: u64,
        buf: u64,
        count: u64,
        mem: &mut impl LinuxMem,
    ) -> i64 {
        let Ok(idx) = usize::try_from(fd) else {
            return -EBADF;
        };
        let n = usize::try_from(count)
            .unwrap_or(MAX_RW_CHUNK)
            .min(MAX_RW_CHUNK);
        if n == 0 {
            return if self.fds.get(idx).and_then(Option::as_ref).is_some() {
                0
            } else {
                -EBADF
            };
        }
        match self.fds.get_mut(idx).and_then(Option::as_mut) {
            Some(FdEntry::Stdin) => 0,
            Some(FdEntry::Stdout | FdEntry::Stderr) | None => -EBADF,
            Some(FdEntry::Dir { .. }) => -EISDIR,
            Some(FdEntry::File {
                data,
                cursor,
                flags,
                ..
            }) => {
                if (*flags & O_ACCMODE) == O_WRONLY {
                    return -EBADF;
                }
                let avail = data.len().saturating_sub(*cursor).min(n);
                if avail > 0 && !mem.write(buf, &data[*cursor..*cursor + avail]) {
                    return -EFAULT;
                }
                *cursor += avail;
                avail as i64
            }
        }
    }

    pub(super) fn sys_write(
        &mut self,
        fd: u64,
        buf: u64,
        count: u64,
        mem: &mut impl LinuxMem,
    ) -> i64 {
        let Ok(idx) = usize::try_from(fd) else {
            return -EBADF;
        };
        let n = usize::try_from(count)
            .unwrap_or(MAX_RW_CHUNK)
            .min(MAX_RW_CHUNK);
        if n == 0 {
            return if self.fds.get(idx).and_then(Option::as_ref).is_some() {
                0
            } else {
                -EBADF
            };
        }
        let mut chunk = vec![0u8; n];
        if !mem.read(buf, &mut chunk) {
            return -EFAULT;
        }
        match self.fds.get_mut(idx).and_then(Option::as_mut) {
            Some(FdEntry::Stdout | FdEntry::Stderr) => {
                if mem.console_write(&chunk) {
                    n as i64
                } else {
                    -EIO
                }
            }
            Some(FdEntry::File {
                path,
                data,
                cursor,
                flags,
                dirty,
                ..
            }) => {
                let acc = *flags & O_ACCMODE;
                if acc != O_WRONLY && acc != O_RDWR {
                    return -EBADF;
                }
                if (*flags & O_APPEND) != 0 {
                    *cursor = data.len();
                }
                let end = cursor.saturating_add(n);
                if end > data.len() {
                    data.resize(end, 0);
                }
                data[*cursor..end].copy_from_slice(&chunk);
                *cursor = end;
                *dirty = true;
                if let Err(err) = self.vfs.write_file(path, data) {
                    return err.to_errno();
                }
                *dirty = false;
                n as i64
            }
            _ => -EBADF,
        }
    }

    pub(super) fn sys_writev(
        &mut self,
        fd: u64,
        iov_ptr: u64,
        iovcnt: u64,
        mem: &mut impl LinuxMem,
    ) -> i64 {
        if iovcnt > 1024 {
            return -EINVAL;
        }
        let mut total = 0i64;
        for i in 0..iovcnt {
            let mut raw = [0u8; 16];
            let Some(addr) = iov_ptr.checked_add(i * 16) else {
                return -EFAULT;
            };
            if !mem.read(addr, &mut raw) {
                return -EFAULT;
            }
            let base = u64::from_le_bytes(raw[0..8].try_into().unwrap());
            let len = u64::from_le_bytes(raw[8..16].try_into().unwrap());
            if len == 0 {
                continue;
            }
            let r = self.sys_write(fd, base, len, mem);
            if r < 0 {
                return if total > 0 { total } else { r };
            }
            total += r;
        }
        total
    }

    pub(super) fn sys_close(&mut self, fd: u64) -> i64 {
        let Ok(idx) = usize::try_from(fd) else {
            return -EBADF;
        };
        if idx >= MAX_FDS {
            return -EBADF;
        }
        let Some(entry) = self.fds[idx].take() else {
            return -EBADF;
        };
        if let FdEntry::File {
            path,
            data,
            dirty: true,
            ..
        } = entry
            && let Err(err) = self.vfs.write_file(&path, &data)
        {
            return err.to_errno();
        }
        0
    }

    pub(super) fn sys_lseek(&mut self, fd: u64, offset: i64, whence: u64) -> i64 {
        let Ok(idx) = usize::try_from(fd) else {
            return -EBADF;
        };
        match self.fds.get_mut(idx).and_then(Option::as_mut) {
            Some(FdEntry::Stdin | FdEntry::Stdout | FdEntry::Stderr) => -ESPIPE,
            Some(FdEntry::File { data, cursor, .. }) => {
                let base = match whence {
                    SEEK_SET => 0i64,
                    SEEK_CUR => *cursor as i64,
                    SEEK_END => data.len() as i64,
                    _ => return -EINVAL,
                };
                let Some(next) = base.checked_add(offset) else {
                    return -EINVAL;
                };
                if next < 0 {
                    return -EINVAL;
                }
                *cursor = next as usize;
                next
            }
            Some(FdEntry::Dir { cursor, .. }) => {
                if whence == SEEK_SET && offset == 0 {
                    *cursor = 0;
                    0
                } else {
                    -EINVAL
                }
            }
            None => -EBADF,
        }
    }

    fn stat_to_linux(st: VfsStat) -> LinuxStat {
        let mode = if st.mode != 0 {
            st.mode
        } else if st.is_dir {
            S_IFDIR | 0o755
        } else {
            S_IFREG | 0o644
        };
        LinuxStat {
            st_dev: 1,
            st_ino: st.ino,
            st_nlink: if st.is_dir { 2 } else { 1 },
            st_mode: mode,
            st_uid: 1000,
            st_gid: 1000,
            st_rdev: 0,
            st_size: st.size as i64,
            st_blksize: 4096,
            st_blocks: st.size.div_ceil(512) as i64,
        }
    }

    pub(super) fn sys_fstat(&self, fd: u64, statbuf: u64, mem: &mut impl LinuxMem) -> i64 {
        let Ok(idx) = usize::try_from(fd) else {
            return -EBADF;
        };
        let st = match self.fds.get(idx).and_then(Option::as_ref) {
            Some(FdEntry::Stdin | FdEntry::Stdout | FdEntry::Stderr) => LinuxStat {
                st_dev: 1,
                st_ino: fd + 1,
                st_nlink: 1,
                st_mode: S_IFCHR | 0o666,
                st_uid: 1000,
                st_gid: 1000,
                st_rdev: 0x0501,
                st_size: 0,
                st_blksize: 4096,
                st_blocks: 0,
            },
            Some(FdEntry::File { data, ino, .. }) => Self::stat_to_linux(VfsStat {
                ino: *ino,
                size: data.len() as u64,
                is_dir: false,
                mode: S_IFREG | 0o644,
            }),
            Some(FdEntry::Dir { ino, .. }) => Self::stat_to_linux(VfsStat {
                ino: *ino,
                size: 4096,
                is_dir: true,
                mode: S_IFDIR | 0o755,
            }),
            None => return -EBADF,
        };
        if mem.write(statbuf, &st.to_bytes()) {
            0
        } else {
            -EFAULT
        }
    }

    pub(super) fn sys_newfstatat(
        &mut self,
        dirfd: u64,
        path_ptr: u64,
        statbuf: u64,
        flags: u64,
        mem: &mut impl LinuxMem,
    ) -> i64 {
        let raw = match self.read_cstr(mem, path_ptr) {
            Ok(s) => s,
            Err(e) => return e,
        };
        if raw.is_empty() && (flags & AT_EMPTY_PATH) != 0 {
            return self.sys_fstat(dirfd, statbuf, mem);
        }
        let base = if raw.starts_with('/') {
            self.cwd.clone()
        } else {
            match self.dir_base(dirfd as i32) {
                Ok(b) => b,
                Err(e) => return e,
            }
        };
        let norm = match self.resolve_confined(&base, &raw) {
            Ok(p) => p,
            Err(e) => return e,
        };
        let st = match self.vfs.stat_file(&norm) {
            Ok(s) => Self::stat_to_linux(s),
            Err(err) => return err.to_errno(),
        };
        if mem.write(statbuf, &st.to_bytes()) {
            0
        } else {
            -EFAULT
        }
    }

    pub(super) fn sys_getdents64(
        &mut self,
        fd: u64,
        dirp: u64,
        count: u64,
        mem: &mut impl LinuxMem,
    ) -> i64 {
        let Ok(idx) = usize::try_from(fd) else {
            return -EBADF;
        };
        let limit = usize::try_from(count)
            .unwrap_or(MAX_RW_CHUNK)
            .min(MAX_RW_CHUNK);
        let Some(FdEntry::Dir {
            entries, cursor, ..
        }) = self.fds.get_mut(idx).and_then(Option::as_mut)
        else {
            return -ENOTDIR;
        };
        let mut out = Vec::new();
        while *cursor < entries.len() {
            let e = &entries[*cursor];
            let dt = if e.is_dir { DT_DIR } else { DT_REG };
            if !encode_dirent64(&mut out, limit, e.ino, (*cursor + 1) as i64, dt, &e.name) {
                if out.is_empty() {
                    return -EINVAL;
                }
                break;
            }
            *cursor += 1;
        }
        if !out.is_empty() && !mem.write(dirp, &out) {
            return -EFAULT;
        }
        out.len() as i64
    }

    pub(super) fn sys_access(&mut self, path_ptr: u64, mem: &impl LinuxMem) -> i64 {
        let raw = match self.read_cstr(mem, path_ptr) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let norm = match self.resolve_confined(&self.cwd, &raw) {
            Ok(p) => p,
            Err(e) => return e,
        };
        match self.vfs.stat_file(&norm) {
            Ok(_) => 0,
            Err(err) => err.to_errno(),
        }
    }

    pub(super) fn sys_fcntl(&mut self, fd: u64, cmd: u64, arg: u64) -> i64 {
        let Ok(idx) = usize::try_from(fd) else {
            return -EBADF;
        };
        let Some(entry) = self.fds.get(idx).and_then(Option::as_ref).cloned() else {
            return -EBADF;
        };
        match cmd {
            F_GETFD => match entry {
                FdEntry::File { flags, .. } if (flags & O_CLOEXEC) != 0 => 1,
                _ => 0,
            },
            F_SETFD | F_SETFL => 0,
            F_GETFL => match entry {
                FdEntry::File { flags, .. } => flags as i64,
                FdEntry::Dir { .. } => O_RDONLY as i64,
                _ => O_RDWR as i64,
            },
            F_DUPFD | F_DUPFD_CLOEXEC => {
                let Some(new_fd) = self.alloc_fd(arg as usize) else {
                    return -EMFILE;
                };
                self.fds[new_fd] = Some(entry);
                new_fd as i64
            }
            _ => -EINVAL,
        }
    }

    pub(super) fn sys_getcwd(&self, buf: u64, size: u64, mem: &mut impl LinuxMem) -> i64 {
        let need = self.cwd.len() + 1;
        if (size as usize) < need {
            return -ERANGE;
        }
        let mut bytes = Vec::with_capacity(need);
        bytes.extend_from_slice(self.cwd.as_bytes());
        bytes.push(0);
        if mem.write(buf, &bytes) {
            need as i64
        } else {
            -EFAULT
        }
    }

    pub(super) fn sys_chdir(&mut self, path_ptr: u64, mem: &impl LinuxMem) -> i64 {
        let raw = match self.read_cstr(mem, path_ptr) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let norm = match self.resolve_confined(&self.cwd, &raw) {
            Ok(p) => p,
            Err(e) => return e,
        };
        match self.vfs.stat_file(&norm) {
            Ok(st) if st.is_dir => {
                self.cwd = norm;
                0
            }
            Ok(_) => -ENOTDIR,
            Err(err) => err.to_errno(),
        }
    }

    pub(super) fn sys_mkdir(&mut self, path_ptr: u64, mem: &impl LinuxMem) -> i64 {
        let raw = match self.read_cstr(mem, path_ptr) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let norm = match self.resolve_confined(&self.cwd, &raw) {
            Ok(p) => p,
            Err(e) => return e,
        };
        match self.vfs.mkdir(&norm) {
            Ok(()) => 0,
            Err(err) => err.to_errno(),
        }
    }

    pub(super) fn sys_unlink(&mut self, path_ptr: u64, mem: &impl LinuxMem) -> i64 {
        let raw = match self.read_cstr(mem, path_ptr) {
            Ok(s) => s,
            Err(e) => return e,
        };
        let norm = match self.resolve_confined(&self.cwd, &raw) {
            Ok(p) => p,
            Err(e) => return e,
        };
        match self.vfs.delete_file(&norm) {
            Ok(()) => 0,
            Err(err) => err.to_errno(),
        }
    }
}
