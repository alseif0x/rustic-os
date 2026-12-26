// SPDX-License-Identifier: Apache-2.0
//! 4 KiB block device abstraction and in-memory device implementation.

use alloc::vec;
use alloc::vec::Vec;

use crate::error::Error;

/// Fixed filesystem block size in bytes (4 KiB).
pub const BLOCK_SIZE: usize = 4096;

/// Trait implemented by 4 KiB block storage backends for `RusticFS`.
pub trait BlockDevice {
    /// Total number of addressable 4 KiB blocks on the device.
    fn block_count(&self) -> u64;

    /// Reads physical block `block` into `out`.
    fn read_block(&self, block: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), Error>;

    /// Writes `data` to physical block `block`.
    fn write_block(&mut self, block: u64, data: &[u8; BLOCK_SIZE]) -> Result<(), Error>;

    /// Persists all previously written blocks before subsequent writes are ordered after them.
    fn flush(&mut self) -> Result<(), Error>;

    /// Advises the storage backend that `block_count` contiguous 4 KiB blocks starting at
    /// `start_block` are unallocated and may be discarded (TRIM / Deallocate).
    fn discard(&mut self, _start_block: u64, _block_count: u64) -> Result<(), Error> {
        Ok(())
    }
}

/// Pure in-memory 4 KiB block device suitable for `no_std` environments, VFS tests, and corruption injection.
#[derive(Clone, Debug)]
pub struct MemoryBlockDevice {
    blocks: Vec<[u8; BLOCK_SIZE]>,
    discarded_blocks: u64,
    discard_calls: u64,
}

impl MemoryBlockDevice {
    /// Creates a zero-initialized in-memory device with `blocks` 4 KiB blocks.
    pub fn new(blocks: usize) -> Self {
        Self {
            blocks: vec![[0u8; BLOCK_SIZE]; blocks],
            discarded_blocks: 0,
            discard_calls: 0,
        }
    }

    /// Returns total 4 KiB blocks discarded via [`BlockDevice::discard`].
    pub const fn discarded_blocks(&self) -> u64 {
        self.discarded_blocks
    }

    /// Returns total [`BlockDevice::discard`] calls with non-zero block count.
    pub const fn discard_calls(&self) -> u64 {
        self.discard_calls
    }

    /// Returns the number of 4 KiB blocks in this device.
    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    /// Returns `true` if the device contains zero blocks.
    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// Returns an immutable view of raw bytes at `block`, or `None` if out of range.
    pub fn block_bytes(&self, block: u64) -> Option<&[u8; BLOCK_SIZE]> {
        let idx = usize::try_from(block).ok()?;
        self.blocks.get(idx)
    }

    /// Returns a mutable view of raw bytes at `block` (e.g., for corruption testing), or `None` if out of range.
    pub fn block_bytes_mut(&mut self, block: u64) -> Option<&mut [u8; BLOCK_SIZE]> {
        let idx = usize::try_from(block).ok()?;
        self.blocks.get_mut(idx)
    }

    /// Serializes every 4 KiB block contiguously into a byte vector.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.blocks.len().saturating_mul(BLOCK_SIZE));
        for blk in &self.blocks {
            out.extend_from_slice(blk);
        }
        out
    }

    /// Reconstructs an in-memory block device from a contiguous multiple of [`BLOCK_SIZE`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.is_empty() || !bytes.len().is_multiple_of(BLOCK_SIZE) {
            return Err(Error::InvalidArg);
        }
        let (chunks, remainder) = bytes.as_chunks::<BLOCK_SIZE>();
        if !remainder.is_empty() {
            return Err(Error::InvalidArg);
        }
        let blocks = chunks.to_vec();
        Ok(Self {
            blocks,
            discarded_blocks: 0,
            discard_calls: 0,
        })
    }
}

impl BlockDevice for MemoryBlockDevice {
    fn block_count(&self) -> u64 {
        self.blocks.len() as u64
    }

    fn read_block(&self, block: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), Error> {
        let idx = usize::try_from(block).map_err(|_| Error::Io)?;
        let src = self.blocks.get(idx).ok_or(Error::Io)?;
        out.copy_from_slice(src);
        Ok(())
    }

    fn write_block(&mut self, block: u64, data: &[u8; BLOCK_SIZE]) -> Result<(), Error> {
        let idx = usize::try_from(block).map_err(|_| Error::Io)?;
        let dst = self.blocks.get_mut(idx).ok_or(Error::Io)?;
        dst.copy_from_slice(data);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }

    fn discard(&mut self, start_block: u64, block_count: u64) -> Result<(), Error> {
        if block_count == 0 {
            return Ok(());
        }
        let end_block = start_block.checked_add(block_count).ok_or(Error::Io)?;
        if end_block > self.block_count() {
            return Err(Error::Io);
        }
        let start = usize::try_from(start_block).map_err(|_| Error::Io)?;
        let end = usize::try_from(end_block).map_err(|_| Error::Io)?;
        for blk in &mut self.blocks[start..end] {
            blk.fill(0);
        }
        self.discarded_blocks = self.discarded_blocks.saturating_add(block_count);
        self.discard_calls = self.discard_calls.saturating_add(1);
        Ok(())
    }
}
