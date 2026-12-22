// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` Virtual Filesystem (VFS) layer for RusticOS.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod backend;
pub mod cap;
pub mod error;
pub mod mount;
pub mod path;
pub mod tmpfs;
pub mod vault;
pub mod wire;

pub use backend::{Fat32Backend, RusticBlockToFat4k, RusticFsBackend, VfsBackend};
pub use cap::{CapabilityRoot, VfsRights};
pub use error::VfsError;
pub use mount::{ClientId, Fd, OpenFlags, SeekFrom, Vfs};
pub use path::{is_within_prefix, normalize_path, split_parent_name};
pub use rustic_rusticfs::{DiffEntry, DiffKind, DirEntry, FileKind, FsStats, SnapshotInfo, Stat};
pub use tmpfs::TmpFs;
pub use vault::{
    EncryptedVaultBackend, MAX_VAULT_PASSPHRASE_BYTES, VAULT_IMAGE_PATH, VAULT_MOUNT_PATH,
    VAULT_PHYS_BLOCKS,
};
pub use wire::{
    FS_STATS_ENCODED_LEN, RequestPayload, STAT_ENCODED_LEN, VFS_FRAME_BYTES, VFS_WIRE_VERSION,
    VfsOp, VfsReply, VfsRequest, VmoSlice32, WireError, decode_diff_entries, decode_dir_entries,
    decode_fs_stats, decode_snapshot_list, decode_stat, encode_diff_entries, encode_dir_entries,
    encode_fs_stats, encode_snapshot_list, encode_stat,
};
