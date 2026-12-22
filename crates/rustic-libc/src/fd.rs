// SPDX-License-Identifier: Apache-2.0
//! Capability-scoped POSIX file descriptor table (`open`/`read`/`write`/`lseek`/`close`)
//! layered over `rustic_std::fs::FsTransport` with zero ambient filesystem authority.
#![forbid(unsafe_code)]

use rustic_sdk::vfs::{Fd, OpenFlags, SeekFrom as VfsSeekFrom};
use rustic_std::{
    fs::{FsTransport, map_vfs_error},
    io::ErrorKind,
};

use crate::{
    EACCES, EBADF, EEXIST, EINVAL, EMFILE, ENOENT, ENOSPC, c_int, off_t, set_errno, ssize_t,
};

/// First file descriptor allocated by [`FdTable`] (`0/1/2` reserved for stdin/stdout/stderr).
pub const FD_BASE: c_int = 3;
/// Maximum simultaneously open descriptors per [`FdTable`].
pub const MAX_FDS: usize = 32;

pub const O_RDONLY: c_int = 0;
pub const O_WRONLY: c_int = 1;
pub const O_RDWR: c_int = 2;
pub const O_CREAT: c_int = 0o100;
pub const O_TRUNC: c_int = 0o1000;

pub const SEEK_SET: c_int = 0;
pub const SEEK_CUR: c_int = 1;
pub const SEEK_END: c_int = 2;

/// Scoped Ring-3 POSIX file descriptor table owning an explicit [`FsTransport`] capability.
pub struct FdTable<T: FsTransport> {
    transport: T,
    slots: [Option<Fd>; MAX_FDS],
}

impl<T: FsTransport> FdTable<T> {
    /// Creates an empty descriptor table bound to the explicit capability `transport`.
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            slots: [None; MAX_FDS],
        }
    }

    /// Borrows the underlying [`FsTransport`].
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Opens `path` under the table's scoped [`FsTransport`] with POSIX `flags`.
    pub fn open(&mut self, path: &str, flags: c_int) -> c_int {
        let Some(slot) = self.slots.iter().position(Option::is_none) else {
            set_errno(EMFILE);
            return -1;
        };
        let mut vfs_flags = match flags & 0x3 {
            O_RDONLY => OpenFlags::READ,
            O_WRONLY => OpenFlags::WRITE,
            O_RDWR => OpenFlags::READ | OpenFlags::WRITE,
            _ => {
                set_errno(EINVAL);
                return -1;
            }
        };
        if (flags & O_CREAT) != 0 {
            vfs_flags |= OpenFlags::CREATE;
        }
        if (flags & O_TRUNC) != 0 {
            vfs_flags |= OpenFlags::TRUNCATE;
        }

        match self.transport.open(path, vfs_flags) {
            Ok(fd) => {
                self.slots[slot] = Some(fd);
                FD_BASE + slot as c_int
            }
            Err(err) => {
                set_errno(map_io_errno(map_vfs_error(err).kind()));
                -1
            }
        }
    }

    /// Reads up to `buf.len()` bytes from open descriptor `fd`.
    pub fn read(&mut self, fd: c_int, buf: &mut [u8]) -> ssize_t {
        let Some(vfs_fd) = self.get(fd) else {
            set_errno(EBADF);
            return -1;
        };
        match self.transport.read(vfs_fd, buf) {
            Ok(n) => n as ssize_t,
            Err(err) => {
                set_errno(map_io_errno(map_vfs_error(err).kind()));
                -1
            }
        }
    }

    /// Writes up to `buf.len()` bytes to open descriptor `fd`.
    pub fn write(&mut self, fd: c_int, buf: &[u8]) -> ssize_t {
        let Some(vfs_fd) = self.get(fd) else {
            set_errno(EBADF);
            return -1;
        };
        match self.transport.write(vfs_fd, buf) {
            Ok(n) => n as ssize_t,
            Err(err) => {
                set_errno(map_io_errno(map_vfs_error(err).kind()));
                -1
            }
        }
    }

    /// Repositions the offset of open descriptor `fd`.
    pub fn lseek(&mut self, fd: c_int, offset: off_t, whence: c_int) -> off_t {
        let Some(vfs_fd) = self.get(fd) else {
            set_errno(EBADF);
            return -1;
        };
        let pos = match whence {
            SEEK_SET if offset >= 0 => VfsSeekFrom::Start(offset as u64),
            SEEK_CUR => VfsSeekFrom::Current(offset),
            SEEK_END => VfsSeekFrom::End(offset),
            _ => {
                set_errno(EINVAL);
                return -1;
            }
        };
        match self.transport.seek(vfs_fd, pos) {
            Ok(next) => next as off_t,
            Err(err) => {
                set_errno(map_io_errno(map_vfs_error(err).kind()));
                -1
            }
        }
    }

    /// Closes open descriptor `fd`.
    pub fn close(&mut self, fd: c_int) -> c_int {
        let Some(idx) = fd_index(fd) else {
            set_errno(EBADF);
            return -1;
        };
        let Some(vfs_fd) = self.slots[idx].take() else {
            set_errno(EBADF);
            return -1;
        };
        if let Err(err) = self.transport.close(vfs_fd) {
            set_errno(map_io_errno(map_vfs_error(err).kind()));
            return -1;
        }
        0
    }

    /// Returns the number of currently open descriptors.
    pub fn open_count(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    fn get(&self, fd: c_int) -> Option<Fd> {
        let idx = fd_index(fd)?;
        *self.slots.get(idx)?
    }
}

impl<T: FsTransport> Drop for FdTable<T> {
    fn drop(&mut self) {
        for slot in &mut self.slots {
            if let Some(vfs_fd) = slot.take() {
                let _ = self.transport.close(vfs_fd);
            }
        }
    }
}

fn fd_index(fd: c_int) -> Option<usize> {
    if fd < FD_BASE {
        return None;
    }
    let idx = (fd - FD_BASE) as usize;
    (idx < MAX_FDS).then_some(idx)
}

const fn map_io_errno(kind: ErrorKind) -> c_int {
    match kind {
        ErrorKind::NotFound => ENOENT,
        ErrorKind::PermissionDenied => EACCES,
        ErrorKind::AlreadyExists => EEXIST,
        ErrorKind::StorageFull => ENOSPC,
        _ => EINVAL,
    }
}
