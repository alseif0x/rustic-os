// SPDX-License-Identifier: Apache-2.0
//! Sector device abstraction, in-memory device, and 4 KiB-to-512 B block adapter.

use alloc::vec;
use alloc::vec::Vec;

use crate::error::Error;

/// Standard FAT32 logical sector size in bytes.
pub const SECTOR_SIZE: usize = 512;
/// 4 KiB block size used by RusticOS block devices.
pub const BLOCK_4K_SIZE: usize = 4096;
/// Number of 512-byte sectors per 4 KiB block.
pub const SECTORS_PER_4K_BLOCK: u64 = (BLOCK_4K_SIZE / SECTOR_SIZE) as u64;

/// Synchronous 512-byte sector device contract for `Fat32`.
pub trait SectorDevice {
    /// Total number of addressable 512-byte sectors.
    fn sector_count(&self) -> u64;
    /// Reads one 512-byte sector into `out`.
    fn read_sector(&self, sector: u64, out: &mut [u8; SECTOR_SIZE]) -> Result<(), Error>;
    /// Writes one 512-byte sector from `data`.
    fn write_sector(&mut self, sector: u64, data: &[u8; SECTOR_SIZE]) -> Result<(), Error>;
    /// Reads one or more contiguous 512-byte sectors into `out` (`out.len()` must be a multiple of 512).
    fn read_sectors(&self, start_sector: u64, out: &mut [u8]) -> Result<(), Error> {
        let (chunks, rem) = out.as_chunks_mut::<SECTOR_SIZE>();
        if !rem.is_empty() {
            return Err(Error::InvalidArg);
        }
        for (i, chunk) in chunks.iter_mut().enumerate() {
            let sec = start_sector
                .checked_add(i as u64)
                .ok_or(Error::OutOfBounds)?;
            self.read_sector(sec, chunk)?;
        }
        Ok(())
    }
    /// Writes one or more contiguous 512-byte sectors from `data` (`data.len()` must be a multiple of 512).
    fn write_sectors(&mut self, start_sector: u64, data: &[u8]) -> Result<(), Error> {
        let (chunks, rem) = data.as_chunks::<SECTOR_SIZE>();
        if !rem.is_empty() {
            return Err(Error::InvalidArg);
        }
        for (i, chunk) in chunks.iter().enumerate() {
            let sec = start_sector
                .checked_add(i as u64)
                .ok_or(Error::OutOfBounds)?;
            self.write_sector(sec, chunk)?;
        }
        Ok(())
    }
    /// Flushes all buffered writes to durable storage.
    fn flush(&mut self) -> Result<(), Error>;
}

/// Pure in-memory 512-byte sector device for testing and ramdisks.
#[derive(Clone, Debug)]
pub struct MemorySectorDevice {
    sectors: Vec<[u8; SECTOR_SIZE]>,
}

impl MemorySectorDevice {
    /// Allocates a zero-initialized device with `sector_count` 512-byte sectors.
    pub fn new(sector_count: usize) -> Self {
        Self {
            sectors: vec![[0u8; SECTOR_SIZE]; sector_count],
        }
    }

    /// Constructs a device from a flat byte buffer whose length is a multiple of 512.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if !bytes.len().is_multiple_of(SECTOR_SIZE) {
            return Err(Error::InvalidArg);
        }
        let count = bytes.len() / SECTOR_SIZE;
        let mut sectors = Vec::with_capacity(count);
        for chunk in bytes.as_chunks::<SECTOR_SIZE>().0 {
            sectors.push(*chunk);
        }
        Ok(Self { sectors })
    }

    /// Exports the device contents as a flat byte vector.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.sectors.len() * SECTOR_SIZE);
        for sector in &self.sectors {
            out.extend_from_slice(sector);
        }
        out
    }

    /// Returns a shared reference to a raw sector for inspection/tests.
    pub fn sector_bytes(&self, sector: u64) -> Option<&[u8; SECTOR_SIZE]> {
        usize::try_from(sector)
            .ok()
            .and_then(|idx| self.sectors.get(idx))
    }

    /// Returns a mutable reference to a raw sector for corruption testing.
    pub fn sector_bytes_mut(&mut self, sector: u64) -> Option<&mut [u8; SECTOR_SIZE]> {
        usize::try_from(sector)
            .ok()
            .and_then(|idx| self.sectors.get_mut(idx))
    }
}

impl SectorDevice for MemorySectorDevice {
    fn sector_count(&self) -> u64 {
        self.sectors.len() as u64
    }

    fn read_sector(&self, sector: u64, out: &mut [u8; SECTOR_SIZE]) -> Result<(), Error> {
        let idx = usize::try_from(sector).map_err(|_| Error::OutOfBounds)?;
        let src = self.sectors.get(idx).ok_or(Error::OutOfBounds)?;
        out.copy_from_slice(src);
        Ok(())
    }

    fn write_sector(&mut self, sector: u64, data: &[u8; SECTOR_SIZE]) -> Result<(), Error> {
        let idx = usize::try_from(sector).map_err(|_| Error::OutOfBounds)?;
        let dst = self.sectors.get_mut(idx).ok_or(Error::OutOfBounds)?;
        dst.copy_from_slice(data);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

/// Generic 4 KiB block device interface adapted by [`Block4kToSector`].
pub trait Block4kDevice {
    /// Total number of 4 KiB blocks.
    fn block_count(&self) -> u64;
    /// Reads one 4 KiB block into `out`.
    fn read_block(&self, block: u64, out: &mut [u8; BLOCK_4K_SIZE]) -> Result<(), Error>;
    /// Writes one 4 KiB block from `data`.
    fn write_block(&mut self, block: u64, data: &[u8; BLOCK_4K_SIZE]) -> Result<(), Error>;
    /// Flushes pending writes to storage.
    fn flush(&mut self) -> Result<(), Error>;
}

/// Adapts a 4 KiB [`Block4kDevice`] into a 512-byte [`SectorDevice`] via read-modify-write.
#[derive(Clone, Debug)]
pub struct Block4kToSector<D> {
    inner: D,
}

impl<D> Block4kToSector<D> {
    /// Wraps a 4 KiB block device as a 512-byte sector device.
    pub const fn new(inner: D) -> Self {
        Self { inner }
    }

    /// Borrows the underlying 4 KiB block device.
    pub const fn inner(&self) -> &D {
        &self.inner
    }

    /// Mutably borrows the underlying 4 KiB block device.
    pub const fn inner_mut(&mut self) -> &mut D {
        &mut self.inner
    }

    /// Consumes the adapter and returns the underlying 4 KiB block device.
    pub fn into_inner(self) -> D {
        self.inner
    }
}

impl<D: Block4kDevice> SectorDevice for Block4kToSector<D> {
    fn sector_count(&self) -> u64 {
        self.inner
            .block_count()
            .saturating_mul(SECTORS_PER_4K_BLOCK)
    }

    fn read_sector(&self, sector: u64, out: &mut [u8; SECTOR_SIZE]) -> Result<(), Error> {
        if sector >= self.sector_count() {
            return Err(Error::OutOfBounds);
        }
        let block_idx = sector / SECTORS_PER_4K_BLOCK;
        let sub_sector = (sector % SECTORS_PER_4K_BLOCK) as usize;
        let mut block = [0u8; BLOCK_4K_SIZE];
        self.inner.read_block(block_idx, &mut block)?;
        let offset = sub_sector * SECTOR_SIZE;
        out.copy_from_slice(&block[offset..offset + SECTOR_SIZE]);
        Ok(())
    }

    fn write_sector(&mut self, sector: u64, data: &[u8; SECTOR_SIZE]) -> Result<(), Error> {
        if sector >= self.sector_count() {
            return Err(Error::OutOfBounds);
        }
        let block_idx = sector / SECTORS_PER_4K_BLOCK;
        let sub_sector = (sector % SECTORS_PER_4K_BLOCK) as usize;
        let mut block = [0u8; BLOCK_4K_SIZE];
        self.inner.read_block(block_idx, &mut block)?;
        let offset = sub_sector * SECTOR_SIZE;
        block[offset..offset + SECTOR_SIZE].copy_from_slice(data);
        self.inner.write_block(block_idx, &block)
    }

    fn flush(&mut self) -> Result<(), Error> {
        self.inner.flush()
    }
}
