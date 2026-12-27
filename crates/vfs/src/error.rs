// SPDX-License-Identifier: Apache-2.0
//! Unified VFS error types and backend error mappings.

use core::fmt;

/// Unified error returned across all `rustic-vfs` mounts, backends, and capability checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum VfsError {
    /// Underlying storage device I/O error.
    Io = 1,
    /// On-disk metadata is corrupt or structurally inconsistent.
    Corrupt = 2,
    /// End-to-end integrity checksum mismatch.
    Checksum = 3,
    /// Target path, file, or mount point does not exist.
    NotFound = 4,
    /// Target path, file, directory, or mount point already exists.
    AlreadyExists = 5,
    /// Expected a directory but encountered a regular file.
    NotDirectory = 6,
    /// Expected a regular file but encountered a directory.
    IsDirectory = 7,
    /// Directory is not empty.
    NotEmpty = 8,
    /// Underlying volume has no remaining free blocks or clusters.
    NoSpace = 9,
    /// Filename component violates filesystem rules.
    InvalidName = 10,
    /// Path syntax is invalid (missing leading `/`, NUL/control characters, etc.).
    InvalidPath = 11,
    /// Invalid argument (e.g., negative seek, overflow, cyclic rename).
    InvalidArg = 12,
    /// Volume or handle is read-only.
    ReadOnly = 13,
    /// Backend does not support the requested operation (e.g., snapshots on FAT32/tmpfs).
    Unsupported = 14,
    /// Capability root or live session rights denied the operation.
    Denied = 15,
    /// Open file descriptor is invalid or does not belong to the client.
    BadHandle = 16,
    /// In-memory or service byte quota exceeded.
    QuotaExceeded = 17,
    /// Operation (e.g., `rename`) cannot span two different mounts.
    CrossMount = 18,
    /// Snapshot name already exists.
    SnapshotExists = 19,
    /// Snapshot name was not found.
    SnapshotNotFound = 20,
    /// Mount point or resource is currently busy (e.g., open handles on unmount).
    Busy = 21,
    /// Too many levels of symbolic links encountered while resolving a path.
    Loop = 22,
}

impl VfsError {
    /// Returns the stable non-zero wire status code for this error.
    pub const fn code(self) -> u32 {
        self as u32
    }

    /// Decodes a wire status code back into a `VfsError`.
    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::Io),
            2 => Some(Self::Corrupt),
            3 => Some(Self::Checksum),
            4 => Some(Self::NotFound),
            5 => Some(Self::AlreadyExists),
            6 => Some(Self::NotDirectory),
            7 => Some(Self::IsDirectory),
            8 => Some(Self::NotEmpty),
            9 => Some(Self::NoSpace),
            10 => Some(Self::InvalidName),
            11 => Some(Self::InvalidPath),
            12 => Some(Self::InvalidArg),
            13 => Some(Self::ReadOnly),
            14 => Some(Self::Unsupported),
            15 => Some(Self::Denied),
            16 => Some(Self::BadHandle),
            17 => Some(Self::QuotaExceeded),
            18 => Some(Self::CrossMount),
            19 => Some(Self::SnapshotExists),
            20 => Some(Self::SnapshotNotFound),
            21 => Some(Self::Busy),
            22 => Some(Self::Loop),
            _ => None,
        }
    }
}

impl fmt::Display for VfsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Io => "i/o error",
            Self::Corrupt => "corrupt filesystem",
            Self::Checksum => "checksum mismatch",
            Self::NotFound => "not found",
            Self::AlreadyExists => "already exists",
            Self::NotDirectory => "not a directory",
            Self::IsDirectory => "is a directory",
            Self::NotEmpty => "directory not empty",
            Self::NoSpace => "no space left on device",
            Self::InvalidName => "invalid filename",
            Self::InvalidPath => "invalid path",
            Self::InvalidArg => "invalid argument",
            Self::ReadOnly => "read-only filesystem",
            Self::Unsupported => "unsupported operation",
            Self::Denied => "permission denied",
            Self::BadHandle => "bad file handle",
            Self::QuotaExceeded => "quota exceeded",
            Self::CrossMount => "cross-mount operation not permitted",
            Self::SnapshotExists => "snapshot already exists",
            Self::SnapshotNotFound => "snapshot not found",
            Self::Busy => "resource busy",
            Self::Loop => "too many levels of symbolic links",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for VfsError {}

impl From<rustic_rusticfs::Error> for VfsError {
    fn from(err: rustic_rusticfs::Error) -> Self {
        match err {
            rustic_rusticfs::Error::Io => Self::Io,
            rustic_rusticfs::Error::Corrupt => Self::Corrupt,
            rustic_rusticfs::Error::Checksum => Self::Checksum,
            rustic_rusticfs::Error::NotFound => Self::NotFound,
            rustic_rusticfs::Error::AlreadyExists => Self::AlreadyExists,
            rustic_rusticfs::Error::NotDirectory => Self::NotDirectory,
            rustic_rusticfs::Error::IsDirectory => Self::IsDirectory,
            rustic_rusticfs::Error::NotEmpty => Self::NotEmpty,
            rustic_rusticfs::Error::NoSpace => Self::NoSpace,
            rustic_rusticfs::Error::InvalidName => Self::InvalidName,
            rustic_rusticfs::Error::InvalidArg => Self::InvalidArg,
            rustic_rusticfs::Error::ReadOnly => Self::ReadOnly,
            rustic_rusticfs::Error::SnapshotExists => Self::SnapshotExists,
            rustic_rusticfs::Error::SnapshotNotFound => Self::SnapshotNotFound,
            rustic_rusticfs::Error::Unsupported => Self::Unsupported,
            rustic_rusticfs::Error::Loop => Self::Loop,
            rustic_rusticfs::Error::OutsideBranch => Self::Denied,
            rustic_rusticfs::Error::QuotaExceeded | rustic_rusticfs::Error::TooManyChanges => {
                Self::QuotaExceeded
            }
        }
    }
}

impl From<rustic_fat32::Error> for VfsError {
    fn from(err: rustic_fat32::Error) -> Self {
        match err {
            rustic_fat32::Error::Io => Self::Io,
            rustic_fat32::Error::Corrupt => Self::Corrupt,
            rustic_fat32::Error::Unsupported => Self::Unsupported,
            rustic_fat32::Error::NotFound => Self::NotFound,
            rustic_fat32::Error::AlreadyExists => Self::AlreadyExists,
            rustic_fat32::Error::NotDirectory => Self::NotDirectory,
            rustic_fat32::Error::IsDirectory => Self::IsDirectory,
            rustic_fat32::Error::NotEmpty => Self::NotEmpty,
            rustic_fat32::Error::NoSpace => Self::NoSpace,
            rustic_fat32::Error::InvalidName => Self::InvalidName,
            rustic_fat32::Error::InvalidPath => Self::InvalidPath,
            rustic_fat32::Error::InvalidArg | rustic_fat32::Error::OutOfBounds => Self::InvalidArg,
        }
    }
}
