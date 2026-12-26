// SPDX-License-Identifier: Apache-2.0
//! `RusticFS`: original Apache-2.0 crash-safe Copy-on-Write filesystem for RusticOS.
//!
//! Features 4 KiB blocks, Castagnoli CRC32C checksums over all metadata and data extents,
//! flush-ordered dual-superblock atomic commits, deferred block freeing, CoW checksummed
//! B+Tree indexing for inodes/directories/extents, and O(1) snapshots with rollback and diff.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod block;
pub mod btree;
pub mod cache;
pub mod checksum;
pub mod crypto_dev;
pub mod error;
pub mod format;
pub mod fs;
pub mod gpt;
pub mod links;
pub mod refcount;
pub mod snapshot;

pub use crate::block::{BLOCK_SIZE, BlockDevice, MemoryBlockDevice};
pub use crate::btree::FileKind;
pub use crate::cache::{CacheStats, CachedBlockDevice, DEFAULT_CACHE_CAPACITY};
pub use crate::checksum::crc32c;
pub use crate::crypto_dev::{
    BLOCKS_PER_GROUP, DEFAULT_PASSPHRASE_ROUNDS, ENC_MAGIC, ENC_VERSION, EncryptedBlockDevice,
    PHYSICAL_GROUP_STRIDE, derive_passphrase_key, derive_vault_salt,
};
pub use crate::error::Error;
pub use crate::format::MIN_BLOCKS;
pub use crate::fs::{DirEntry, FsStats, FsckReport, RusticFs, Stat};
pub use crate::links::MAX_SYMLINK_DEPTH;
pub use crate::snapshot::{DiffEntry, DiffKind, SnapshotInfo};
