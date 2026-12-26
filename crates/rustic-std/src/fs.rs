// SPDX-License-Identifier: Apache-2.0
//! Capability-scoped `std::fs`-compatible filesystem API layered over RusticOS
//! [`rustic_sdk::vfs`] (never ambient root access, preserving `ADR-0002`).
#![forbid(unsafe_code)]

use crate::io::{self, Error, ErrorKind, Read, Seek, SeekFrom, Write};
use alloc::{string::String, vec::Vec};
pub use rustic_sdk::vfs::{DirEntry, Fd, FileKind, OpenFlags, Stat, VfsError};

/// Maps a [`VfsError`] into a `rustic_std::io::Error`.
pub const fn map_vfs_error(err: VfsError) -> Error {
    match err {
        VfsError::NotFound | VfsError::SnapshotNotFound => {
            Error::new(ErrorKind::NotFound, "not found")
        }
        VfsError::Denied | VfsError::ReadOnly => {
            Error::new(ErrorKind::PermissionDenied, "permission denied")
        }
        VfsError::AlreadyExists | VfsError::SnapshotExists => {
            Error::new(ErrorKind::AlreadyExists, "already exists")
        }
        VfsError::NoSpace | VfsError::QuotaExceeded => {
            Error::new(ErrorKind::StorageFull, "no space")
        }
        VfsError::Unsupported => Error::new(ErrorKind::Unsupported, "unsupported"),
        VfsError::Busy => Error::new(ErrorKind::WouldBlock, "busy"),
        VfsError::InvalidPath
        | VfsError::InvalidName
        | VfsError::InvalidArg
        | VfsError::NotDirectory
        | VfsError::IsDirectory
        | VfsError::NotEmpty
        | VfsError::CrossMount
        | VfsError::BadHandle
        | VfsError::Loop => Error::new(ErrorKind::InvalidInput, "invalid path or argument"),
        VfsError::Io | VfsError::Corrupt | VfsError::Checksum => {
            Error::new(ErrorKind::Other, "i/o error")
        }
    }
}

/// Abstract capability-scoped VFS transport implemented by `rustic_sdk::vfs::VfsClient`
/// on Ring-3 guests and by in-memory VFS harnesses in Tier-1 host tests.
pub trait FsTransport {
    fn open(&mut self, path: &str, flags: OpenFlags) -> Result<Fd, VfsError>;
    fn read(&mut self, fd: Fd, out: &mut [u8]) -> Result<usize, VfsError>;
    fn write(&mut self, fd: Fd, data: &[u8]) -> Result<usize, VfsError>;
    fn seek(&mut self, fd: Fd, from: rustic_sdk::vfs::SeekFrom) -> Result<u64, VfsError>;
    fn fsync(&mut self, fd: Fd) -> Result<(), VfsError>;
    fn close(&mut self, fd: Fd) -> Result<(), VfsError>;
    fn stat(&mut self, path: &str) -> Result<Stat, VfsError>;
    fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>, VfsError>;
    fn mkdir(&mut self, path: &str) -> Result<(), VfsError>;
    fn unlink(&mut self, path: &str) -> Result<(), VfsError>;
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
impl FsTransport for rustic_sdk::vfs::VfsClient {
    fn open(&mut self, path: &str, flags: OpenFlags) -> Result<Fd, VfsError> {
        rustic_sdk::vfs::VfsClient::open(self, path, flags)
    }
    fn read(&mut self, fd: Fd, out: &mut [u8]) -> Result<usize, VfsError> {
        rustic_sdk::vfs::VfsClient::read(self, fd, out)
    }
    fn write(&mut self, fd: Fd, data: &[u8]) -> Result<usize, VfsError> {
        rustic_sdk::vfs::VfsClient::write(self, fd, data)
    }
    fn seek(&mut self, fd: Fd, from: rustic_sdk::vfs::SeekFrom) -> Result<u64, VfsError> {
        rustic_sdk::vfs::VfsClient::seek(self, fd, from)
    }
    fn fsync(&mut self, fd: Fd) -> Result<(), VfsError> {
        rustic_sdk::vfs::VfsClient::fsync(self, fd)
    }
    fn close(&mut self, fd: Fd) -> Result<(), VfsError> {
        rustic_sdk::vfs::VfsClient::close(self, fd)
    }
    fn stat(&mut self, path: &str) -> Result<Stat, VfsError> {
        rustic_sdk::vfs::VfsClient::stat(self, path)
    }
    fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
        rustic_sdk::vfs::VfsClient::readdir(self, path)
    }
    fn mkdir(&mut self, path: &str) -> Result<(), VfsError> {
        rustic_sdk::vfs::VfsClient::mkdir(self, path).map(|_| ())
    }
    fn unlink(&mut self, path: &str) -> Result<(), VfsError> {
        rustic_sdk::vfs::VfsClient::unlink(self, path)
    }
}

/// File metadata wrapper matching `std::fs::Metadata`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Metadata(Stat);

impl Metadata {
    pub const fn len(&self) -> u64 {
        self.0.size
    }
    pub const fn is_empty(&self) -> bool {
        self.0.size == 0
    }
    pub const fn is_file(&self) -> bool {
        matches!(self.0.kind, FileKind::File)
    }
    pub const fn is_dir(&self) -> bool {
        matches!(self.0.kind, FileKind::Directory)
    }
}

/// Builder configuring how a [`File`] is opened (mirrors `std::fs::OpenOptions`).
#[derive(Clone, Copy, Debug, Default)]
pub struct OpenOptions {
    read: bool,
    write: bool,
    create: bool,
    truncate: bool,
    append: bool,
}

impl OpenOptions {
    pub const fn new() -> Self {
        Self {
            read: false,
            write: false,
            create: false,
            truncate: false,
            append: false,
        }
    }
    pub fn read(&mut self, read: bool) -> &mut Self {
        self.read = read;
        self
    }
    pub fn write(&mut self, write: bool) -> &mut Self {
        self.write = write;
        self
    }
    pub fn create(&mut self, create: bool) -> &mut Self {
        self.create = create;
        self
    }
    pub fn truncate(&mut self, truncate: bool) -> &mut Self {
        self.truncate = truncate;
        self
    }
    pub fn append(&mut self, append: bool) -> &mut Self {
        self.append = append;
        self
    }

    /// Opens `path` through the explicitly granted `transport` capability.
    pub fn open<'a, T: FsTransport>(
        &self,
        transport: &'a mut T,
        path: &str,
    ) -> io::Result<File<'a, T>> {
        let mut bits = OpenFlags::default();
        if self.read {
            bits |= OpenFlags::READ;
        }
        if self.write {
            bits |= OpenFlags::WRITE;
        }
        if self.create {
            bits |= OpenFlags::CREATE;
        }
        if self.truncate {
            bits |= OpenFlags::TRUNCATE;
        }
        if self.append {
            bits |= OpenFlags::APPEND;
        }
        let fd = transport.open(path, bits).map_err(map_vfs_error)?;
        Ok(File { transport, fd })
    }
}

/// Open file handle implementing [`Read`], [`Write`], and [`Seek`] with RAII close.
pub struct File<'a, T: FsTransport> {
    transport: &'a mut T,
    fd: Fd,
}

impl<'a, T: FsTransport> File<'a, T> {
    pub fn open(transport: &'a mut T, path: &str) -> io::Result<Self> {
        OpenOptions::new().read(true).open(transport, path)
    }

    pub fn create(transport: &'a mut T, path: &str) -> io::Result<Self> {
        OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(transport, path)
    }

    pub fn sync_all(&mut self) -> io::Result<()> {
        self.transport.fsync(self.fd).map_err(map_vfs_error)
    }
}

impl<T: FsTransport> Read for File<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.transport.read(self.fd, buf).map_err(map_vfs_error)
    }
}

impl<T: FsTransport> Write for File<'_, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.transport.write(self.fd, buf).map_err(map_vfs_error)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.transport.fsync(self.fd).map_err(map_vfs_error)
    }
}

impl<T: FsTransport> Seek for File<'_, T> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let vfs_pos = match pos {
            SeekFrom::Start(n) => rustic_sdk::vfs::SeekFrom::Start(n),
            SeekFrom::Current(d) => rustic_sdk::vfs::SeekFrom::Current(d),
            SeekFrom::End(d) => rustic_sdk::vfs::SeekFrom::End(d),
        };
        self.transport.seek(self.fd, vfs_pos).map_err(map_vfs_error)
    }
}

impl<T: FsTransport> Drop for File<'_, T> {
    fn drop(&mut self) {
        let _ = self.transport.close(self.fd);
    }
}

/// Reads an entire file into a byte vector through `transport`.
pub fn read<T: FsTransport>(transport: &mut T, path: &str) -> io::Result<Vec<u8>> {
    let mut file = File::open(transport, path)?;
    let mut out = Vec::new();
    file.read_to_end(&mut out)?;
    Ok(out)
}

/// Reads an entire UTF-8 file into a `String` through `transport`.
pub fn read_to_string<T: FsTransport>(transport: &mut T, path: &str) -> io::Result<String> {
    let mut file = File::open(transport, path)?;
    let mut out = String::new();
    file.read_to_string(&mut out)?;
    Ok(out)
}

/// Creates or truncates `path` and writes all bytes of `contents`.
pub fn write<T: FsTransport>(transport: &mut T, path: &str, contents: &[u8]) -> io::Result<()> {
    let mut file = File::create(transport, path)?;
    file.write_all(contents)?;
    file.sync_all()
}

pub fn metadata<T: FsTransport>(transport: &mut T, path: &str) -> io::Result<Metadata> {
    transport.stat(path).map(Metadata).map_err(map_vfs_error)
}

pub fn read_dir<T: FsTransport>(transport: &mut T, path: &str) -> io::Result<Vec<DirEntry>> {
    transport.readdir(path).map_err(map_vfs_error)
}

pub fn create_dir<T: FsTransport>(transport: &mut T, path: &str) -> io::Result<()> {
    transport.mkdir(path).map_err(map_vfs_error)
}

pub fn remove_file<T: FsTransport>(transport: &mut T, path: &str) -> io::Result<()> {
    transport.unlink(path).map_err(map_vfs_error)
}
