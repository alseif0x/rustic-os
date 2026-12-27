// SPDX-License-Identifier: Apache-2.0
//! Error types returned by `RusticFS` operations.

use core::fmt;

/// Unified error type for `RusticFS` block I/O, integrity, namespace, and snapshot operations.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Error {
    /// Underlying block device read, write, or flush failure.
    Io,
    /// On-disk structural metadata is invalid or inconsistent.
    Corrupt,
    /// CRC32C checksum mismatch on a superblock, metadata node, snapshot table, or data extent.
    Checksum,
    /// Target path or entry does not exist.
    NotFound,
    /// Target path or entry already exists.
    AlreadyExists,
    /// Expected a directory component or target, found a regular file.
    NotDirectory,
    /// Expected a regular file target, found a directory.
    IsDirectory,
    /// Attempted to remove or overwrite a non-empty directory.
    NotEmpty,
    /// No free blocks remain or refcount limit reached.
    NoSpace,
    /// Path or component name violates naming rules.
    InvalidName,
    /// Caller supplied an invalid argument (e.g., out-of-range block count or invalid rename).
    InvalidArg,
    /// Attempted to mutate a read-only filesystem or immutable snapshot.
    ReadOnly,
    /// Snapshot name already exists.
    SnapshotExists,
    /// Named snapshot does not exist.
    SnapshotNotFound,
    /// Operation is not supported.
    Unsupported,
    /// Too many levels of symbolic links encountered while resolving a path.
    Loop,
    /// The path leads out of the only folder a branch exposes.
    OutsideBranch,
    /// A branch would take more of the volume than it is allowed to.
    QuotaExceeded,
    /// The difference between two trees is too large to list or merge.
    TooManyChanges,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Io => "block device I/O error",
            Self::Corrupt => "corrupt filesystem metadata",
            Self::Checksum => "CRC32C checksum mismatch",
            Self::NotFound => "entry not found",
            Self::AlreadyExists => "entry already exists",
            Self::NotDirectory => "not a directory",
            Self::IsDirectory => "is a directory",
            Self::NotEmpty => "directory not empty",
            Self::NoSpace => "no space left on filesystem",
            Self::InvalidName => "invalid path or entry name",
            Self::InvalidArg => "invalid argument",
            Self::ReadOnly => "filesystem is read-only",
            Self::SnapshotExists => "snapshot already exists",
            Self::SnapshotNotFound => "snapshot not found",
            Self::Unsupported => "unsupported operation",
            Self::Loop => "too many levels of symbolic links",
            Self::OutsideBranch => "path leaves the folder of the branch",
            Self::QuotaExceeded => "branch space limit reached",
            Self::TooManyChanges => "too many changes to compare",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for Error {}
