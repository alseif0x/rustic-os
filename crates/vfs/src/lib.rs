// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` Virtual Filesystem (VFS) layer for RusticOS.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod backend;
pub mod branch;
pub mod cap;
pub mod error;
pub mod mount;
pub mod path;
pub mod resolve;
pub mod tmpfs;
pub mod vault;
pub mod wire;
pub mod wire_branch;
mod wire_codec;

pub use backend::{Fat32Backend, RusticBlockToFat4k, RusticFsBackend, VfsBackend};
pub use cap::{CapabilityRoot, VfsRights};
pub use error::VfsError;
pub use mount::{ClientId, Fd, OpenFlags, SeekFrom, Vfs};
pub use path::{is_within_prefix, normalize_path, split_parent_name};
pub use resolve::{MISSIONS_PREFIX, MISSIONS_ROOT_INO};
pub use rustic_rusticfs::{
    BranchId, BranchInfo, BranchLimits, BranchState, BranchUsage, Change, ChangeKind, Conflict,
    ConflictReason, DiffEntry, DiffKind, DirEntry, FileKind, FsStats, MergeOutcome, SnapshotInfo,
    Stat, TreePath, TreeRef, Version,
};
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
pub use wire_branch::{
    BranchStatus, MERGE_OUTCOME_APPLIED, MERGE_OUTCOME_CONFLICTS, MERGE_OUTCOME_HEAD_MOVED,
    decode_branch_changes, decode_branch_info, decode_branch_list, decode_branch_status,
    decode_merge_outcome, encode_branch_changes, encode_branch_info, encode_branch_list,
    encode_branch_status, encode_merge_outcome, merge_outcome_tag,
};
