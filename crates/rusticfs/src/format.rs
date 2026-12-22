// SPDX-License-Identifier: Apache-2.0
//! On-disk dual-superblock layout, encoding, validation, and atomic slot selection.

use crate::block::{BLOCK_SIZE, BlockDevice};
use crate::checksum::crc32c;
use crate::error::Error;

/// On-disk magic header identifying a `RusticFS` superblock.
pub const SUPER_MAGIC: [u8; 8] = *b"RUSTICFS";

/// On-disk format version supported by this implementation.
pub const FORMAT_VERSION: u32 = 1;

/// Minimum volume size in 4 KiB blocks (64 KiB).
pub const MIN_BLOCKS: u64 = 16;

/// First physical block available for CoW data/metadata (blocks 0 and 1 hold dual superblocks).
pub const FIRST_DATA_BLOCK: u64 = 2;

/// Root directory inode number.
pub const ROOT_INO: u64 = 1;

const CRC_OFFSET: usize = BLOCK_SIZE - 4;

/// Decoded `RusticFS` superblock written alternately to physical blocks `0` and `1`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Superblock {
    pub generation: u64,
    pub total_blocks: u64,
    pub root_tree_block: u64,
    pub refcount_root_block: u64,
    pub snap_table_block: u64,
    pub next_inode: u64,
    pub next_snap_id: u64,
    pub used_blocks: u64,
    pub flags: u64,
    pub refcount_height: u32,
}

impl Superblock {
    /// Serializes the superblock into a 4 KiB block with a trailing CRC32C over bytes `0..4092`.
    pub fn encode(&self) -> [u8; BLOCK_SIZE] {
        let mut buf = [0u8; BLOCK_SIZE];
        buf[0..8].copy_from_slice(&SUPER_MAGIC);
        buf[8..12].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        buf[12..16].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
        buf[16..24].copy_from_slice(&self.generation.to_le_bytes());
        buf[24..32].copy_from_slice(&self.total_blocks.to_le_bytes());
        buf[32..40].copy_from_slice(&self.root_tree_block.to_le_bytes());
        buf[40..48].copy_from_slice(&self.refcount_root_block.to_le_bytes());
        buf[48..56].copy_from_slice(&self.snap_table_block.to_le_bytes());
        buf[56..64].copy_from_slice(&self.next_inode.to_le_bytes());
        buf[64..72].copy_from_slice(&self.next_snap_id.to_le_bytes());
        buf[72..80].copy_from_slice(&self.used_blocks.to_le_bytes());
        buf[80..88].copy_from_slice(&self.flags.to_le_bytes());
        buf[88..92].copy_from_slice(&self.refcount_height.to_le_bytes());

        let checksum = crc32c(&buf[..CRC_OFFSET]);
        buf[CRC_OFFSET..BLOCK_SIZE].copy_from_slice(&checksum.to_le_bytes());
        buf
    }

    /// Validates and decodes a 4 KiB superblock against the underlying device size.
    pub fn decode(buf: &[u8; BLOCK_SIZE], device_blocks: u64) -> Result<Self, Error> {
        if buf.iter().all(|&b| b == 0) {
            return Err(Error::Corrupt);
        }

        let stored_crc = read_u32_le(buf, CRC_OFFSET);
        let actual_crc = crc32c(&buf[..CRC_OFFSET]);
        if stored_crc != actual_crc {
            return Err(Error::Checksum);
        }

        if buf[0..8] != SUPER_MAGIC {
            return Err(Error::Corrupt);
        }
        let version = read_u32_le(buf, 8);
        if version != FORMAT_VERSION {
            return Err(Error::Corrupt);
        }
        let block_size = read_u32_le(buf, 12);
        if block_size as usize != BLOCK_SIZE {
            return Err(Error::Corrupt);
        }

        let generation = read_u64_le(buf, 16);
        let total_blocks = read_u64_le(buf, 24);
        let root_tree_block = read_u64_le(buf, 32);
        let refcount_root_block = read_u64_le(buf, 40);
        let snap_table_block = read_u64_le(buf, 48);
        let next_inode = read_u64_le(buf, 56);
        let next_snap_id = read_u64_le(buf, 64);
        let used_blocks = read_u64_le(buf, 72);
        let flags = read_u64_le(buf, 80);
        let refcount_height = read_u32_le(buf, 88);

        if generation == 0
            || total_blocks < MIN_BLOCKS
            || total_blocks > device_blocks
            || !is_valid_block_ptr(root_tree_block, total_blocks)
            || !is_valid_block_ptr(refcount_root_block, total_blocks)
            || !is_valid_block_ptr(snap_table_block, total_blocks)
            || next_inode <= ROOT_INO
            || next_snap_id == 0
            || used_blocks < FIRST_DATA_BLOCK
            || used_blocks > total_blocks
            || refcount_height == 0
            || refcount_height > 6
        {
            return Err(Error::Corrupt);
        }

        Ok(Self {
            generation,
            total_blocks,
            root_tree_block,
            refcount_root_block,
            snap_table_block,
            next_inode,
            next_snap_id,
            used_blocks,
            flags,
            refcount_height,
        })
    }

    /// Physical superblock slot (`0` or `1`) selected for this generation.
    #[inline]
    pub const fn slot(&self) -> u8 {
        (self.generation & 1) as u8
    }
}

/// Checks whether `block` falls inside the allocatable range `2..total_blocks`.
#[inline]
pub const fn is_valid_block_ptr(block: u64, total_blocks: u64) -> bool {
    block >= FIRST_DATA_BLOCK && block < total_blocks
}

/// Reads both dual superblocks (`0` and `1`) and returns the valid one with the highest generation.
pub fn load_best_superblock<D: BlockDevice>(dev: &D) -> Result<(Superblock, u8), Error> {
    let device_blocks = dev.block_count();
    if device_blocks < MIN_BLOCKS {
        return Err(Error::Corrupt);
    }

    let mut buf0 = [0u8; BLOCK_SIZE];
    let mut buf1 = [0u8; BLOCK_SIZE];
    let res0 = dev
        .read_block(0, &mut buf0)
        .and_then(|()| Superblock::decode(&buf0, device_blocks));
    let res1 = dev
        .read_block(1, &mut buf1)
        .and_then(|()| Superblock::decode(&buf1, device_blocks));

    match (res0, res1) {
        (Ok(sb0), Ok(sb1)) => {
            if sb1.generation >= sb0.generation {
                Ok((sb1, 1))
            } else {
                Ok((sb0, 0))
            }
        }
        (Ok(sb0), Err(_)) => Ok((sb0, 0)),
        (Err(_), Ok(sb1)) => Ok((sb1, 1)),
        (Err(e0), Err(e1)) => {
            if e0 == Error::Checksum || e1 == Error::Checksum {
                Err(Error::Checksum)
            } else if e0 == Error::Io || e1 == Error::Io {
                Err(Error::Io)
            } else {
                Err(Error::Corrupt)
            }
        }
    }
}

/// Writes `sb` to superblock slot `slot` (`0` or `1`).
pub fn write_superblock_slot<D: BlockDevice>(
    dev: &mut D,
    slot: u8,
    sb: &Superblock,
) -> Result<(), Error> {
    let encoded = sb.encode();
    dev.write_block(u64::from(slot), &encoded)
}

#[inline]
pub(crate) fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
pub(crate) fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
pub(crate) fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[inline]
pub(crate) fn read_u64_be(buf: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}
