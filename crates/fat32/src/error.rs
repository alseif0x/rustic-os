// SPDX-License-Identifier: Apache-2.0
//! Error types for the `rustic-fat32` filesystem engine.

use core::fmt;

/// Errors returned by `rustic-fat32` block and filesystem operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Underlying block or sector device I/O error.
    Io,
    /// On-disk FAT32 metadata is corrupt or inconsistent.
    Corrupt,
    /// Operation or volume layout is unsupported.
    Unsupported,
    /// Target file or directory does not exist.
    NotFound,
    /// Target file or directory already exists.
    AlreadyExists,
    /// Expected a directory but found a regular file.
    NotDirectory,
    /// Expected a regular file but found a directory.
    IsDirectory,
    /// Directory is not empty and cannot be removed.
    NotEmpty,
    /// No free clusters remain on the volume.
    NoSpace,
    /// Filename violates FAT32/VFAT naming rules.
    InvalidName,
    /// Path syntax is invalid.
    InvalidPath,
    /// Invalid argument (e.g., offset/size overflow or cyclic rename).
    InvalidArg,
    /// Sector or block index is outside device bounds.
    OutOfBounds,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Io => "i/o error",
            Self::Corrupt => "corrupt fat32 volume",
            Self::Unsupported => "unsupported fat32 feature",
            Self::NotFound => "not found",
            Self::AlreadyExists => "already exists",
            Self::NotDirectory => "not a directory",
            Self::IsDirectory => "is a directory",
            Self::NotEmpty => "directory not empty",
            Self::NoSpace => "no space left on device",
            Self::InvalidName => "invalid filename",
            Self::InvalidPath => "invalid path",
            Self::InvalidArg => "invalid argument",
            Self::OutOfBounds => "sector out of bounds",
        };
        f.write_str(msg)
    }
}

impl core::error::Error for Error {}
