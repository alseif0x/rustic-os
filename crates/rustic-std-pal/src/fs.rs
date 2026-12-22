// SPDX-License-Identifier: Apache-2.0
//! `std::sys::pal::rustic::fs` capability-scoped filesystem bindings.

pub use rustic_std::fs::{
    DirEntry, Fd, File, FileKind, FsTransport, Metadata, OpenFlags, OpenOptions, Stat, VfsError,
    map_vfs_error,
};
