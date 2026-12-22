// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` FAT32 + VFAT LFN filesystem engine for RusticOS.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod block;
pub mod bpb;
pub mod dir;
pub mod error;
pub mod fat;
pub mod fs;

pub use block::{
    BLOCK_4K_SIZE, Block4kDevice, Block4kToSector, MemorySectorDevice, SECTOR_SIZE,
    SECTORS_PER_4K_BLOCK, SectorDevice,
};
pub use bpb::{Bpb, FsInfo, format_fat32};
pub use error::Error;
pub use fs::{DirEntry, Fat32, FileKind, FsStats, Stat};
