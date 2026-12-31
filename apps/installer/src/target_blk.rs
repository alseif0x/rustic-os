// SPDX-License-Identifier: Apache-2.0
//! Write-back 4 KiB block cache and partition views over a target Ring-3 block driver.
//!
//! Coalesces 512-byte FAT32 sector updates into 4 KiB DMA transfers and caches
//! hot FAT/metadata blocks in a bounded 256-slot (1 MiB) write-back table.

use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use rustic_fat32::{Error as FatError, SECTOR_SIZE as FAT_SECTOR_SIZE, SectorDevice};
use rustic_rusticfs::{BLOCK_SIZE, BlockDevice, Error as RfsError};

pub const SECTOR_BYTES: usize = 512;
pub const SECTORS_PER_BLOCK: u64 = (BLOCK_SIZE / SECTOR_BYTES) as u64;
/// 256 × 4 KiB = 1 MiB direct-mapped write-back cache (holds both 64 MiB FAT32 tables).
const CACHE_SLOTS: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetError {
    Io,
    Range,
    ReadOnly,
}

/// Low-level 512-byte multi-sector (up to 8 sectors = 4 KiB) block transport.
pub trait RawBlockTarget {
    fn total_sectors(&self) -> u64;
    fn read_sectors(&self, sector: u64, count: u64, out: &mut [u8]) -> Result<(), TargetError>;
    fn write_sectors(&mut self, sector: u64, count: u64, data: &[u8]) -> Result<(), TargetError>;
    fn flush_device(&mut self) -> Result<(), TargetError>;
}

struct CacheEntry {
    block_idx: u64,
    valid: bool,
    dirty: bool,
    data: [u8; BLOCK_SIZE],
}

impl CacheEntry {
    const fn empty() -> Self {
        Self {
            block_idx: 0,
            valid: false,
            dirty: false,
            data: [0u8; BLOCK_SIZE],
        }
    }
}

struct CacheState<T: RawBlockTarget> {
    raw: T,
    slots: Vec<CacheEntry>,
    defer_device_flush: bool,
}

impl<T: RawBlockTarget> CacheState<T> {
    fn new(raw: T) -> Self {
        let mut slots = Vec::with_capacity(CACHE_SLOTS);
        for _ in 0..CACHE_SLOTS {
            slots.push(CacheEntry::empty());
        }
        Self {
            raw,
            slots,
            defer_device_flush: false,
        }
    }

    fn total_blocks(&self) -> u64 {
        self.raw.total_sectors() / SECTORS_PER_BLOCK
    }

    fn flush_slot(&mut self, slot_idx: usize) -> Result<(), TargetError> {
        if !self.slots[slot_idx].valid || !self.slots[slot_idx].dirty {
            return Ok(());
        }
        let sector = self.slots[slot_idx].block_idx * SECTORS_PER_BLOCK;
        self.raw
            .write_sectors(sector, SECTORS_PER_BLOCK, &self.slots[slot_idx].data)?;
        self.slots[slot_idx].dirty = false;
        Ok(())
    }

    fn load_block_slot(&mut self, block_idx: u64) -> Result<usize, TargetError> {
        if block_idx >= self.total_blocks() {
            return Err(TargetError::Range);
        }
        let slot_idx = (block_idx as usize) % CACHE_SLOTS;
        if self.slots[slot_idx].valid && self.slots[slot_idx].block_idx == block_idx {
            return Ok(slot_idx);
        }
        self.flush_slot(slot_idx)?;
        let sector = block_idx * SECTORS_PER_BLOCK;
        self.raw
            .read_sectors(sector, SECTORS_PER_BLOCK, &mut self.slots[slot_idx].data)?;
        self.slots[slot_idx].block_idx = block_idx;
        self.slots[slot_idx].valid = true;
        self.slots[slot_idx].dirty = false;
        Ok(slot_idx)
    }

    fn read_sector(&mut self, lba: u64, out: &mut [u8; SECTOR_BYTES]) -> Result<(), TargetError> {
        if lba >= self.raw.total_sectors() {
            return Err(TargetError::Range);
        }
        let block_idx = lba / SECTORS_PER_BLOCK;
        if block_idx < self.total_blocks() {
            let slot_idx = self.load_block_slot(block_idx)?;
            let off = ((lba % SECTORS_PER_BLOCK) as usize) * SECTOR_BYTES;
            out.copy_from_slice(&self.slots[slot_idx].data[off..off + SECTOR_BYTES]);
            return Ok(());
        }
        self.raw.read_sectors(lba, 1, out)
    }

    fn write_sector(&mut self, lba: u64, data: &[u8; SECTOR_BYTES]) -> Result<(), TargetError> {
        if lba >= self.raw.total_sectors() {
            return Err(TargetError::Range);
        }
        let block_idx = lba / SECTORS_PER_BLOCK;
        if block_idx < self.total_blocks() {
            let slot_idx = self.load_block_slot(block_idx)?;
            let off = ((lba % SECTORS_PER_BLOCK) as usize) * SECTOR_BYTES;
            self.slots[slot_idx].data[off..off + SECTOR_BYTES].copy_from_slice(data);
            self.slots[slot_idx].dirty = true;
            return Ok(());
        }
        self.raw.write_sectors(lba, 1, data)
    }

    fn read_block(
        &mut self,
        block_idx: u64,
        out: &mut [u8; BLOCK_SIZE],
    ) -> Result<(), TargetError> {
        let slot_idx = self.load_block_slot(block_idx)?;
        out.copy_from_slice(&self.slots[slot_idx].data);
        Ok(())
    }

    fn write_block(&mut self, block_idx: u64, data: &[u8; BLOCK_SIZE]) -> Result<(), TargetError> {
        if block_idx >= self.total_blocks() {
            return Err(TargetError::Range);
        }
        let slot_idx = (block_idx as usize) % CACHE_SLOTS;
        if !self.slots[slot_idx].valid || self.slots[slot_idx].block_idx != block_idx {
            self.flush_slot(slot_idx)?;
        }
        self.slots[slot_idx].block_idx = block_idx;
        self.slots[slot_idx].valid = true;
        self.slots[slot_idx].dirty = true;
        self.slots[slot_idx].data.copy_from_slice(data);
        Ok(())
    }

    fn flush_all(&mut self, invalidate: bool) -> Result<(), TargetError> {
        for idx in 0..CACHE_SLOTS {
            self.flush_slot(idx)?;
            if invalidate {
                self.slots[idx].valid = false;
            }
        }
        self.raw.flush_device()
    }
}

/// Write-back cached whole-disk wrapper usable with both `Fat32` and `RusticFs` partition views.
pub struct CachedTargetDisk<T: RawBlockTarget> {
    inner: RefCell<CacheState<T>>,
}

impl<T: RawBlockTarget> CachedTargetDisk<T> {
    pub fn new(raw: T) -> Self {
        Self {
            inner: RefCell::new(CacheState::new(raw)),
        }
    }

    pub fn total_sectors(&self) -> u64 {
        self.inner.borrow().raw.total_sectors()
    }

    pub fn read_sector(&self, lba: u64, out: &mut [u8; SECTOR_BYTES]) -> Result<(), TargetError> {
        self.inner.borrow_mut().read_sector(lba, out)
    }

    pub fn write_sector(&mut self, lba: u64, data: &[u8; SECTOR_BYTES]) -> Result<(), TargetError> {
        self.inner.borrow_mut().write_sector(lba, data)
    }

    pub fn flush_all(&mut self) -> Result<(), TargetError> {
        self.inner.borrow_mut().flush_all(false)
    }

    /// Defers intermediate partition-level `flush()` barriers during bulk fresh-partition
    /// population (keeping all reads/writes coherent through the write-back cache) until
    /// an explicit [`Self::flush_all`] or [`Self::flush_and_invalidate`] commits to hardware.
    pub fn set_defer_device_flush(&mut self, defer: bool) {
        self.inner.borrow_mut().defer_device_flush = defer;
    }

    /// Consumes the cache wrapper and returns the underlying raw target device (for tests).
    pub fn into_raw(self) -> T {
        self.inner.into_inner().raw
    }

    /// Flushes all dirty blocks to hardware and invalidates RAM cache entries so
    /// subsequent verification reads come directly from the physical/virtual disk.
    pub fn flush_and_invalidate(&mut self) -> Result<(), TargetError> {
        self.inner.borrow_mut().flush_all(true)
    }

    pub fn sector_partition(
        &self,
        start_lba: u64,
        sector_count: u64,
    ) -> Result<PartitionSectorView<'_, T>, TargetError> {
        let end = start_lba
            .checked_add(sector_count)
            .ok_or(TargetError::Range)?;
        if end > self.total_sectors() || sector_count == 0 {
            return Err(TargetError::Range);
        }
        Ok(PartitionSectorView {
            disk: self,
            start_lba,
            sector_count,
        })
    }

    pub fn block_partition(
        &self,
        start_lba: u64,
        block_count: u64,
    ) -> Result<PartitionBlockView<'_, T>, TargetError> {
        if !start_lba.is_multiple_of(SECTORS_PER_BLOCK) || block_count == 0 {
            return Err(TargetError::Range);
        }
        let sector_count = block_count
            .checked_mul(SECTORS_PER_BLOCK)
            .ok_or(TargetError::Range)?;
        let end = start_lba
            .checked_add(sector_count)
            .ok_or(TargetError::Range)?;
        if end > self.total_sectors() {
            return Err(TargetError::Range);
        }
        Ok(PartitionBlockView {
            disk: self,
            start_block: start_lba / SECTORS_PER_BLOCK,
            block_count,
        })
    }
}

/// 512-byte [`SectorDevice`] view bounded strictly to one GPT partition (for `Fat32`).
pub struct PartitionSectorView<'a, T: RawBlockTarget> {
    disk: &'a CachedTargetDisk<T>,
    start_lba: u64,
    sector_count: u64,
}

impl<T: RawBlockTarget> SectorDevice for PartitionSectorView<'_, T> {
    fn sector_count(&self) -> u64 {
        self.sector_count
    }

    fn read_sector(&self, sector: u64, out: &mut [u8; FAT_SECTOR_SIZE]) -> Result<(), FatError> {
        if sector >= self.sector_count {
            return Err(FatError::Io);
        }
        let lba = self.start_lba.checked_add(sector).ok_or(FatError::Io)?;
        self.disk
            .inner
            .borrow_mut()
            .read_sector(lba, out)
            .map_err(|_| FatError::Io)
    }

    fn write_sector(&mut self, sector: u64, data: &[u8; FAT_SECTOR_SIZE]) -> Result<(), FatError> {
        if sector >= self.sector_count {
            return Err(FatError::Io);
        }
        let lba = self.start_lba.checked_add(sector).ok_or(FatError::Io)?;
        self.disk
            .inner
            .borrow_mut()
            .write_sector(lba, data)
            .map_err(|_| FatError::Io)
    }

    fn flush(&mut self) -> Result<(), FatError> {
        let mut state = self.disk.inner.borrow_mut();
        if state.defer_device_flush {
            return Ok(());
        }
        state.flush_all(false).map_err(|_| FatError::Io)
    }
}

/// 4 KiB [`BlockDevice`] view bounded strictly to one 4 KiB-aligned GPT partition (for `RusticFs`).
pub struct PartitionBlockView<'a, T: RawBlockTarget> {
    disk: &'a CachedTargetDisk<T>,
    start_block: u64,
    block_count: u64,
}

impl<T: RawBlockTarget> BlockDevice for PartitionBlockView<'_, T> {
    fn block_count(&self) -> u64 {
        self.block_count
    }

    fn read_block(&self, block: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), RfsError> {
        if block >= self.block_count {
            return Err(RfsError::Io);
        }
        let abs = self.start_block.checked_add(block).ok_or(RfsError::Io)?;
        self.disk
            .inner
            .borrow_mut()
            .read_block(abs, out)
            .map_err(|_| RfsError::Io)
    }

    fn write_block(&mut self, block: u64, data: &[u8; BLOCK_SIZE]) -> Result<(), RfsError> {
        if block >= self.block_count {
            return Err(RfsError::Io);
        }
        let abs = self.start_block.checked_add(block).ok_or(RfsError::Io)?;
        self.disk
            .inner
            .borrow_mut()
            .write_block(abs, data)
            .map_err(|_| RfsError::Io)
    }

    fn flush(&mut self) -> Result<(), RfsError> {
        let mut state = self.disk.inner.borrow_mut();
        if state.defer_device_flush {
            return Ok(());
        }
        state.flush_all(false).map_err(|_| RfsError::Io)
    }
}

/// In-memory raw target disk for host unit/integration tests.
pub struct MemoryTargetDisk {
    pub bytes: Vec<u8>,
    pub flushes: u64,
}

impl MemoryTargetDisk {
    pub fn new(total_sectors: u64) -> Self {
        Self {
            bytes: vec![0u8; (total_sectors as usize) * SECTOR_BYTES],
            flushes: 0,
        }
    }
}

impl RawBlockTarget for MemoryTargetDisk {
    fn total_sectors(&self) -> u64 {
        (self.bytes.len() / SECTOR_BYTES) as u64
    }

    fn read_sectors(&self, sector: u64, count: u64, out: &mut [u8]) -> Result<(), TargetError> {
        if count == 0 || count > SECTORS_PER_BLOCK {
            return Err(TargetError::Range);
        }
        let start = usize::try_from(sector)
            .ok()
            .and_then(|s| s.checked_mul(SECTOR_BYTES))
            .ok_or(TargetError::Range)?;
        let len = usize::try_from(count)
            .ok()
            .and_then(|c| c.checked_mul(SECTOR_BYTES))
            .ok_or(TargetError::Range)?;
        let end = start.checked_add(len).ok_or(TargetError::Range)?;
        if end > self.bytes.len() || out.len() < len {
            return Err(TargetError::Range);
        }
        out[..len].copy_from_slice(&self.bytes[start..end]);
        Ok(())
    }

    fn write_sectors(&mut self, sector: u64, count: u64, data: &[u8]) -> Result<(), TargetError> {
        if count == 0 || count > SECTORS_PER_BLOCK {
            return Err(TargetError::Range);
        }
        let start = usize::try_from(sector)
            .ok()
            .and_then(|s| s.checked_mul(SECTOR_BYTES))
            .ok_or(TargetError::Range)?;
        let len = usize::try_from(count)
            .ok()
            .and_then(|c| c.checked_mul(SECTOR_BYTES))
            .ok_or(TargetError::Range)?;
        let end = start.checked_add(len).ok_or(TargetError::Range)?;
        if end > self.bytes.len() || data.len() < len {
            return Err(TargetError::Range);
        }
        self.bytes[start..end].copy_from_slice(&data[..len]);
        Ok(())
    }

    fn flush_device(&mut self) -> Result<(), TargetError> {
        self.flushes += 1;
        Ok(())
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use core::cell::Cell;
    use rustic_sdk::{
        abi::{ipc as ipc_abi, runtime as rt_abi},
        ipc::{Endpoint, Message},
        runtime as sdk_runtime,
        vmo::{RIGHT_MAP, RIGHT_READ, RIGHT_WRITE, Vmo, VmoMapping},
    };

    const OP_GEOMETRY: u64 = 1;
    const OP_READ: u64 = 2;
    const OP_WRITE: u64 = 3;
    const OP_FLUSH: u64 = 4;
    const OP_EXIT: u64 = 6;
    const OP_ATTACH_VMO: u64 = 7;
    const STATUS_OK: u64 = 0;

    /// IPC + 4 KiB VMO target disk client speaking to `virtio-blk-drv`, `nvme-drv`, or `ahci-drv`.
    pub struct IpcTargetDisk {
        endpoint: Option<Endpoint>,
        blk_pid: u64,
        vmo: Option<Vmo>,
        mapping: Option<VmoMapping>,
        total_sectors: u64,
        next_corr: Cell<u64>,
        shutdown_peer_on_drop: bool,
    }

    impl IpcTargetDisk {
        pub fn connect(blk_channel: u64, blk_pid: u64) -> Result<Self, TargetError> {
            if blk_channel == 0 {
                return Err(TargetError::Io);
            }
            let endpoint = Endpoint::from_bootstrap(blk_channel);
            let Ok(vmo) = Vmo::create(1) else {
                let _ = endpoint.close();
                return Err(TargetError::Io);
            };
            let Ok(mapping) = vmo.map(true) else {
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(TargetError::Io);
            };
            if mapping.len() < BLOCK_SIZE {
                let _ = mapping.unmap();
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(TargetError::Io);
            }
            let Ok(peer_handle) = vmo.share(&endpoint, RIGHT_READ | RIGHT_WRITE | RIGHT_MAP) else {
                let _ = mapping.unmap();
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(TargetError::Io);
            };

            let mut client = Self {
                endpoint: Some(endpoint),
                blk_pid,
                vmo: Some(vmo),
                mapping: Some(mapping),
                total_sectors: 0,
                next_corr: Cell::new(1),
                shutdown_peer_on_drop: false,
            };

            let attach = client.rpc([OP_ATTACH_VMO, peer_handle, 0, 0, 0, 0, 0, 0])?;
            if attach[0] != STATUS_OK {
                return Err(TargetError::Io);
            }
            client.shutdown_peer_on_drop = true;

            let geom = client.rpc([OP_GEOMETRY, 0, 0, 0, 0, 0, 0, 0])?;
            if geom[0] != STATUS_OK || geom[1] == 0 || geom[3] < SECTORS_PER_BLOCK || geom[4] != 512
            {
                return Err(TargetError::Io);
            }
            if geom[2] != 0 {
                return Err(TargetError::ReadOnly);
            }
            client.total_sectors = geom[1];
            Ok(client)
        }

        fn rpc(&self, words: [u64; 8]) -> Result<[u64; 8], TargetError> {
            let endpoint = self.endpoint.as_ref().ok_or(TargetError::Io)?;
            let corr = self.next_corr.get();
            self.next_corr.set(corr.wrapping_add(1).max(1));
            let msg = Message::new(corr, &rt_abi::encode(words)).map_err(|_| TargetError::Io)?;

            loop {
                match endpoint.send(&msg) {
                    Ok(()) => break,
                    Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                        sdk_runtime::wait_set(&[endpoint.token()], 5)
                            .map_err(|_| TargetError::Io)?;
                    }
                    Err(_) => return Err(TargetError::Io),
                }
            }
            loop {
                match endpoint.receive() {
                    Ok(reply) => {
                        if self.blk_pid != 0 && reply.sender() != self.blk_pid {
                            return Err(TargetError::Io);
                        }
                        if reply.correlation() != corr {
                            return Err(TargetError::Io);
                        }
                        return rt_abi::decode(reply.payload()).map_err(|_| TargetError::Io);
                    }
                    Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                        sdk_runtime::wait_set(&[endpoint.token()], 100)
                            .map_err(|_| TargetError::Io)?;
                    }
                    Err(_) => return Err(TargetError::Io),
                }
            }
        }
    }

    impl RawBlockTarget for IpcTargetDisk {
        fn total_sectors(&self) -> u64 {
            self.total_sectors
        }

        fn read_sectors(&self, sector: u64, count: u64, out: &mut [u8]) -> Result<(), TargetError> {
            let byte_len = (count as usize) * SECTOR_BYTES;
            if count == 0 || count > SECTORS_PER_BLOCK || out.len() < byte_len {
                return Err(TargetError::Range);
            }
            let reply = self.rpc([OP_READ, sector, count, 0, 0, 0, 0, 0])?;
            if reply[0] != STATUS_OK {
                return Err(TargetError::Io);
            }
            let mapping = self.mapping.as_ref().ok_or(TargetError::Io)?;
            out[..byte_len].copy_from_slice(&mapping.as_slice()[..byte_len]);
            Ok(())
        }

        fn write_sectors(
            &mut self,
            sector: u64,
            count: u64,
            data: &[u8],
        ) -> Result<(), TargetError> {
            let byte_len = (count as usize) * SECTOR_BYTES;
            if count == 0 || count > SECTORS_PER_BLOCK || data.len() < byte_len {
                return Err(TargetError::Range);
            }
            let mapping = self.mapping.as_mut().ok_or(TargetError::Io)?;
            let dst = mapping.as_mut_slice().ok_or(TargetError::Io)?;
            dst[..byte_len].copy_from_slice(&data[..byte_len]);
            let reply = self.rpc([OP_WRITE, sector, count, 0, 0, 0, 0, 0])?;
            if reply[0] != STATUS_OK {
                return Err(TargetError::Io);
            }
            Ok(())
        }

        fn flush_device(&mut self) -> Result<(), TargetError> {
            let reply = self.rpc([OP_FLUSH, 0, 0, 0, 0, 0, 0, 0])?;
            if reply[0] != STATUS_OK {
                return Err(TargetError::Io);
            }
            Ok(())
        }
    }

    impl Drop for IpcTargetDisk {
        fn drop(&mut self) {
            if self.shutdown_peer_on_drop {
                let _ = self.rpc([OP_EXIT, 0, 0, 0, 0, 0, 0, 0]);
                self.shutdown_peer_on_drop = false;
            }
            if let Some(mapping) = self.mapping.take() {
                let _ = mapping.unmap();
            }
            if let Some(vmo) = self.vmo.take() {
                let _ = vmo.close();
            }
            if let Some(endpoint) = self.endpoint.take() {
                let _ = endpoint.close();
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::IpcTargetDisk;
