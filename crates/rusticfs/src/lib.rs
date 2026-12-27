// SPDX-License-Identifier: Apache-2.0
//! `RusticFS`: original Apache-2.0 crash-safe Copy-on-Write filesystem for RusticOS.
//!
//! Features 4 KiB blocks, Castagnoli CRC32C checksums over all metadata and data extents,
//! flush-ordered dual-superblock atomic commits, deferred block freeing, CoW checksummed
//! B+Tree indexing for inodes/directories/extents, and O(1) snapshots with rollback and diff.
//!
//! A folder can also be branched: the branch is written like any other tree without affecting
//! the live one, and is later merged in a single commit, with conflict detection, or dropped.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod block;
pub mod branch;
pub mod btree;
pub mod cache;
pub mod changes;
pub mod checksum;
pub mod crypto_dev;
pub mod error;
pub mod format;
pub mod fs;
mod fsck;
pub mod gpt;
pub mod links;
pub mod merge;
pub mod refcount;
pub mod snapshot;
pub mod tree;
pub mod tree_diff;

pub use crate::block::{BLOCK_SIZE, BlockDevice, MemoryBlockDevice};
pub use crate::branch::{
    BranchId, BranchInfo, BranchLimits, BranchState, BranchUsage, MAX_BRANCHES,
};
pub use crate::btree::FileKind;
pub use crate::cache::{CacheStats, CachedBlockDevice, DEFAULT_CACHE_CAPACITY};
pub use crate::changes::{Change, ChangeKind, MAX_CHANGE_RECORDS, Version};
pub use crate::checksum::crc32c;
pub use crate::crypto_dev::{
    BLOCKS_PER_GROUP, DEFAULT_PASSPHRASE_ROUNDS, ENC_MAGIC, ENC_VERSION, EncryptedBlockDevice,
    PHYSICAL_GROUP_STRIDE, derive_passphrase_key, derive_vault_salt,
};
pub use crate::error::Error;
pub use crate::format::MIN_BLOCKS;
pub use crate::fs::{DirEntry, FsStats, RusticFs, Stat};
pub use crate::fsck::FsckReport;
pub use crate::links::MAX_SYMLINK_DEPTH;
pub use crate::merge::{Conflict, ConflictReason, MergeOutcome};
pub use crate::snapshot::{DiffEntry, DiffKind, SnapshotInfo};
pub use crate::tree::{TreePath, TreeRef};
