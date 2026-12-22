// SPDX-License-Identifier: Apache-2.0
//! Host file-backed 4 KiB [`BlockDevice`] implementation for `rustic-mkfs`.

use std::cell::RefCell;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use rustic_rusticfs::{BLOCK_SIZE, BlockDevice, Error, MIN_BLOCKS};

use crate::error::MkfsError;

const BYTES_PER_MIB: u64 = 1024 * 1024;

/// 4 KiB-aligned host file block device implementing `rustic_rusticfs::BlockDevice`.
#[derive(Debug)]
pub struct FileBlockDevice {
    file: RefCell<File>,
    blocks: u64,
}

impl FileBlockDevice {
    /// Creates or truncates `path` to `size_mib` MiB and opens it for read/write block I/O.
    pub fn create(path: &Path, size_mib: u64) -> Result<Self, MkfsError> {
        if size_mib == 0 {
            return Err(MkfsError::Usage(String::from("--size-mib must be >= 1")));
        }
        let total_bytes = size_mib
            .checked_mul(BYTES_PER_MIB)
            .ok_or_else(|| MkfsError::Message(String::from("image size overflow")))?;
        let blocks = total_bytes / (BLOCK_SIZE as u64);
        if blocks < MIN_BLOCKS {
            return Err(MkfsError::Message(format!(
                "image must have at least {MIN_BLOCKS} 4 KiB blocks"
            )));
        }

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;
        file.set_len(total_bytes)?;
        file.sync_all()?;
        Ok(Self {
            file: RefCell::new(file),
            blocks,
        })
    }

    /// Opens an existing 4 KiB-aligned disk image file.
    pub fn open(path: &Path, writable: bool) -> Result<Self, MkfsError> {
        let file = OpenOptions::new().read(true).write(writable).open(path)?;
        let len = file.metadata()?.len();
        if len == 0 || !len.is_multiple_of(BLOCK_SIZE as u64) {
            return Err(MkfsError::Message(format!(
                "image size ({len} bytes) is not a non-zero multiple of {BLOCK_SIZE}"
            )));
        }
        let blocks = len / (BLOCK_SIZE as u64);
        Ok(Self {
            file: RefCell::new(file),
            blocks,
        })
    }
}

impl BlockDevice for FileBlockDevice {
    fn block_count(&self) -> u64 {
        self.blocks
    }

    fn read_block(&self, block: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), Error> {
        if block >= self.blocks {
            return Err(Error::Io);
        }
        let offset = block.checked_mul(BLOCK_SIZE as u64).ok_or(Error::Io)?;
        let mut file = self.file.borrow_mut();
        file.seek(SeekFrom::Start(offset)).map_err(|_| Error::Io)?;
        file.read_exact(out).map_err(|_| Error::Io)
    }

    fn write_block(&mut self, block: u64, data: &[u8; BLOCK_SIZE]) -> Result<(), Error> {
        if block >= self.blocks {
            return Err(Error::Io);
        }
        let offset = block.checked_mul(BLOCK_SIZE as u64).ok_or(Error::Io)?;
        let file = self.file.get_mut();
        file.seek(SeekFrom::Start(offset)).map_err(|_| Error::Io)?;
        file.write_all(data).map_err(|_| Error::Io)
    }

    fn flush(&mut self) -> Result<(), Error> {
        self.file.get_mut().sync_all().map_err(|_| Error::Io)
    }
}
