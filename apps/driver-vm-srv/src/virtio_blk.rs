// SPDX-License-Identifier: Apache-2.0
//! OASIS VirtIO 1.2 MMIO Block Device (`DeviceID = 2`, single split virtqueue Queue 0)
//! at `0xD000_2000` (IOAPIC GSI 7) with pluggable [`BlkBacking`] (`M98`).

use alloc::{vec, vec::Vec};

use crate::{
    guest_mem::GuestMem,
    virtio_mmio::{
        VIRTIO_MMIO_MAGIC, VIRTIO_MMIO_VERSION, VIRTIO_VENDOR_RUSTIC, VIRTQ_DESC_F_NEXT,
        VIRTQ_DESC_F_WRITE, VIRTQ_MAX_SIZE, VirtQueueState,
    },
};

/// VirtIO-MMIO v2 base GPA for `virtio-blk` (slot 2, directly after `virtio-console`).
pub const VIRTIO_MMIO_BLK_BASE: u64 = 0xD000_2000;
/// VirtIO device ID for block devices (`OASIS VirtIO 1.2 §5.2`).
pub const VIRTIO_DEV_BLK: u32 = 2;
/// I/O APIC GSI wired to `virtio-blk` (`0xD000_2000`), matching `DEFAULT_CMDLINE`.
pub const VIRTIO_BLK_GSI: u8 = 7;
/// Fixed logical block / sector size in bytes.
pub const VIRTIO_BLK_SECTOR_BYTES: usize = 512;

/// VirtIO 1.2 block feature bits (low 32-bit feature word).
pub const VIRTIO_BLK_F_SIZE_MAX: u32 = 1 << 1;
pub const VIRTIO_BLK_F_SEG_MAX: u32 = 1 << 2;
pub const VIRTIO_BLK_F_RO: u32 = 1 << 5;
pub const VIRTIO_BLK_F_BLK_SIZE: u32 = 1 << 6;
pub const VIRTIO_BLK_F_FLUSH: u32 = 1 << 9;
pub const VIRTIO_BLK_F_DISCARD: u32 = 1 << 13;

/// VirtIO 1.2 block request types (`virtio_blk_outhdr.type`).
pub const VIRTIO_BLK_T_IN: u32 = 0;
pub const VIRTIO_BLK_T_OUT: u32 = 1;
pub const VIRTIO_BLK_T_FLUSH: u32 = 4;
pub const VIRTIO_BLK_T_DISCARD: u32 = 11;

/// VirtIO 1.2 block completion status bytes.
pub const VIRTIO_BLK_S_OK: u8 = 0;
pub const VIRTIO_BLK_S_IOERR: u8 = 1;
pub const VIRTIO_BLK_S_UNSUPP: u8 = 2;

const VIRTIO_STATUS_DRIVER_OK: u32 = 0x04;
const VIRTIO_BLK_HDR_LEN: usize = 16;
const VIRTIO_BLK_DISCARD_SEG_LEN: usize = 16;
const MAX_REQ_BYTES: usize = 64 * 1024;
const BLK_CONFIG_LEN: usize = 48;

/// Pluggable block storage backend powering [`VirtioMmioBlk`].
pub trait BlkBacking {
    /// Total disk capacity in 512-byte sectors.
    fn total_sectors(&self) -> u64;

    /// Returns `true` when the backing medium is read-only (`VIRTIO_BLK_F_RO`).
    fn read_only(&self) -> bool {
        false
    }

    /// Reads `out.len() / 512` sectors starting at `sector` into `out`.
    fn read_sectors(&self, sector: u64, out: &mut [u8]) -> Result<(), u8>;

    /// Writes `data.len() / 512` sectors starting at `sector` from `data`.
    fn write_sectors(&mut self, sector: u64, data: &[u8]) -> Result<(), u8>;

    /// Flushes volatile write caches.
    fn flush(&mut self) -> Result<(), u8> {
        Ok(())
    }

    /// Discards `num_sectors` sectors starting at `sector`.
    fn discard(&mut self, _sector: u64, _num_sectors: u32) -> Result<(), u8> {
        Err(VIRTIO_BLK_S_UNSUPP)
    }
}

/// Deterministic in-memory [`BlkBacking`] for host unit tests and future `M101` guest rootfs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemBlkBacking {
    data: Vec<u8>,
    read_only: bool,
    flush_count: u64,
    discard_sectors: u64,
}

impl MemBlkBacking {
    /// Creates an empty 0-sector backing (default standby slot).
    pub const fn empty() -> Self {
        Self {
            data: Vec::new(),
            read_only: false,
            flush_count: 0,
            discard_sectors: 0,
        }
    }

    /// Creates a zero-initialized writable backing with `sectors` 512-byte sectors.
    pub fn new(sectors: usize) -> Self {
        Self {
            data: vec![0u8; sectors.saturating_mul(VIRTIO_BLK_SECTOR_BYTES)],
            read_only: false,
            flush_count: 0,
            discard_sectors: 0,
        }
    }

    /// Creates a backing from raw bytes (truncated to a whole multiple of 512 bytes).
    pub fn from_bytes(mut data: Vec<u8>, read_only: bool) -> Self {
        let aligned = data.len() - (data.len() % VIRTIO_BLK_SECTOR_BYTES);
        data.truncate(aligned);
        Self {
            data,
            read_only,
            flush_count: 0,
            discard_sectors: 0,
        }
    }

    pub fn set_read_only(&mut self, read_only: bool) {
        self.read_only = read_only;
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    pub const fn flush_count(&self) -> u64 {
        self.flush_count
    }

    pub const fn discard_sectors(&self) -> u64 {
        self.discard_sectors
    }

    fn byte_range(&self, sector: u64, byte_len: usize) -> Result<(usize, usize), u8> {
        if byte_len == 0 || !byte_len.is_multiple_of(VIRTIO_BLK_SECTOR_BYTES) {
            return Err(VIRTIO_BLK_S_IOERR);
        }
        let sectors = (byte_len / VIRTIO_BLK_SECTOR_BYTES) as u64;
        let end_sector = sector.checked_add(sectors).ok_or(VIRTIO_BLK_S_IOERR)?;
        if end_sector > self.total_sectors() {
            return Err(VIRTIO_BLK_S_IOERR);
        }
        let start = usize::try_from(
            sector
                .checked_mul(VIRTIO_BLK_SECTOR_BYTES as u64)
                .ok_or(VIRTIO_BLK_S_IOERR)?,
        )
        .map_err(|_| VIRTIO_BLK_S_IOERR)?;
        let end = start.checked_add(byte_len).ok_or(VIRTIO_BLK_S_IOERR)?;
        if end > self.data.len() {
            return Err(VIRTIO_BLK_S_IOERR);
        }
        Ok((start, end))
    }
}

impl BlkBacking for MemBlkBacking {
    fn total_sectors(&self) -> u64 {
        (self.data.len() / VIRTIO_BLK_SECTOR_BYTES) as u64
    }

    fn read_only(&self) -> bool {
        self.read_only
    }

    fn read_sectors(&self, sector: u64, out: &mut [u8]) -> Result<(), u8> {
        let (start, end) = self.byte_range(sector, out.len())?;
        out.copy_from_slice(&self.data[start..end]);
        Ok(())
    }

    fn write_sectors(&mut self, sector: u64, data: &[u8]) -> Result<(), u8> {
        if self.read_only {
            return Err(VIRTIO_BLK_S_IOERR);
        }
        let (start, end) = self.byte_range(sector, data.len())?;
        self.data[start..end].copy_from_slice(data);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), u8> {
        self.flush_count = self.flush_count.saturating_add(1);
        Ok(())
    }

    fn discard(&mut self, sector: u64, num_sectors: u32) -> Result<(), u8> {
        if self.read_only {
            return Err(VIRTIO_BLK_S_IOERR);
        }
        let byte_len = usize::try_from(num_sectors)
            .ok()
            .and_then(|n| n.checked_mul(VIRTIO_BLK_SECTOR_BYTES))
            .ok_or(VIRTIO_BLK_S_IOERR)?;
        let (start, end) = self.byte_range(sector, byte_len)?;
        self.data[start..end].fill(0);
        self.discard_sectors = self.discard_sectors.saturating_add(u64::from(num_sectors));
        Ok(())
    }
}

/// Summary counters exposed by [`VirtioMmioBlk::stats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioBlkStats {
    pub reads: u64,
    pub writes: u64,
    pub flushes: u64,
    pub discards: u64,
    pub io_errors: u64,
    pub driver_ok: bool,
    pub total_sectors: u64,
    pub read_only: bool,
}

/// OASIS VirtIO 1.2 MMIO Block Device (`DeviceID = 2`, Queue 0).
#[derive(Clone, Debug)]
pub struct VirtioMmioBlk<B: BlkBacking = MemBlkBacking> {
    queue: VirtQueueState,
    status: u32,
    interrupt_status: u32,
    feat_sel: [u32; 2],
    drv_feat: [u32; 2],
    queue_sel: u32,
    backing: B,
    reads: u64,
    writes: u64,
    flushes: u64,
    discards: u64,
    io_errors: u64,
}

impl Default for VirtioMmioBlk<MemBlkBacking> {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtioMmioBlk<MemBlkBacking> {
    /// Creates a standby 0-sector VirtIO-MMIO block device.
    pub fn new() -> Self {
        Self::with_backing(MemBlkBacking::empty())
    }
}

impl<B: BlkBacking> VirtioMmioBlk<B> {
    /// Creates a VirtIO-MMIO block device backed by `backing`.
    pub fn with_backing(backing: B) -> Self {
        Self {
            queue: VirtQueueState::default(),
            status: 0,
            interrupt_status: 0,
            feat_sel: [0; 2],
            drv_feat: [0; 2],
            queue_sel: 0,
            backing,
            reads: 0,
            writes: 0,
            flushes: 0,
            discards: 0,
            io_errors: 0,
        }
    }

    pub const fn backing(&self) -> &B {
        &self.backing
    }

    pub fn backing_mut(&mut self) -> &mut B {
        &mut self.backing
    }

    pub const fn interrupt_pending(&self) -> bool {
        self.interrupt_status != 0
    }

    pub fn stats(&self) -> VirtioBlkStats {
        VirtioBlkStats {
            reads: self.reads,
            writes: self.writes,
            flushes: self.flushes,
            discards: self.discards,
            io_errors: self.io_errors,
            driver_ok: (self.status & VIRTIO_STATUS_DRIVER_OK) != 0,
            total_sectors: self.backing.total_sectors(),
            read_only: self.backing.read_only(),
        }
    }

    fn device_features_lo(&self) -> u32 {
        let mut f = VIRTIO_BLK_F_SIZE_MAX
            | VIRTIO_BLK_F_SEG_MAX
            | VIRTIO_BLK_F_BLK_SIZE
            | VIRTIO_BLK_F_FLUSH
            | VIRTIO_BLK_F_DISCARD;
        if self.backing.read_only() {
            f |= VIRTIO_BLK_F_RO;
        }
        f
    }

    fn config_bytes(&self) -> [u8; BLK_CONFIG_LEN] {
        let mut cfg = [0u8; BLK_CONFIG_LEN];
        cfg[0..8].copy_from_slice(&self.backing.total_sectors().to_le_bytes());
        cfg[8..12].copy_from_slice(&(4096u32).to_le_bytes()); // size_max
        cfg[12..16].copy_from_slice(&(16u32).to_le_bytes()); // seg_max
        cfg[20..24].copy_from_slice(&(VIRTIO_BLK_SECTOR_BYTES as u32).to_le_bytes()); // blk_size
        cfg[32] = 1; // writeback
        cfg[34..36].copy_from_slice(&(1u16).to_le_bytes()); // num_queues
        cfg[36..40].copy_from_slice(&(65535u32).to_le_bytes()); // max_discard_sectors
        cfg[40..44].copy_from_slice(&(1u32).to_le_bytes()); // max_discard_seg
        cfg[44..48].copy_from_slice(&(1u32).to_le_bytes()); // discard_sector_alignment
        cfg
    }

    fn reset_transport(&mut self) {
        self.queue = VirtQueueState::default();
        self.status = 0;
        self.interrupt_status = 0;
        self.feat_sel = [0; 2];
        self.drv_feat = [0; 2];
        self.queue_sel = 0;
    }

    pub fn mmio_read(&self, offset: u64, size: u8) -> u32 {
        match offset {
            0x000 => VIRTIO_MMIO_MAGIC,
            0x004 => VIRTIO_MMIO_VERSION,
            0x008 => VIRTIO_DEV_BLK,
            0x00C => VIRTIO_VENDOR_RUSTIC,
            0x010 => match self.feat_sel[0] {
                0 => self.device_features_lo(),
                1 => 1, // VIRTIO_F_VERSION_1 (bit 32)
                _ => 0,
            },
            0x034 => u32::from(self.queue_sel == 0) * u32::from(VIRTQ_MAX_SIZE),
            0x044 => u32::from(self.queue_sel == 0 && self.queue.ready),
            0x060 => self.interrupt_status,
            0x070 => self.status,
            0x0FC => 0,
            0x100..=0x1FF => {
                let cfg = self.config_bytes();
                let s = (offset - 0x100) as usize;
                let n = usize::from(size.clamp(1, 4));
                let g = |i| {
                    if i < n {
                        cfg.get(s + i).copied().unwrap_or(0)
                    } else {
                        0
                    }
                };
                u32::from_le_bytes([g(0), g(1), g(2), g(3)])
            }
            _ => 0,
        }
    }

    pub fn mmio_write(&mut self, offset: u64, _size: u8, val: u32, mem: &mut dyn GuestMem) {
        match offset {
            0x014 => self.feat_sel[0] = val,
            0x020 if (self.feat_sel[1] as usize) < 2 => {
                self.drv_feat[self.feat_sel[1] as usize] = val;
            }
            0x024 => self.feat_sel[1] = val,
            0x030 => self.queue_sel = val,
            0x050 if val == 0 => self.process_queue(mem),
            0x064 => self.interrupt_status &= !val,
            0x070 if val == 0 => self.reset_transport(),
            0x070 => self.status = val,
            0x038 | 0x044 | 0x080 | 0x084 | 0x090 | 0x094 | 0x0A0 | 0x0A4
                if self.queue_sel == 0 =>
            {
                match offset {
                    0x038 => self.queue.num = (val as u16).min(VIRTQ_MAX_SIZE),
                    0x044 => self.queue.ready = (val & 1) != 0,
                    _ => {
                        let f: &mut u64 = match (offset - 0x080) >> 4 {
                            0 => &mut self.queue.desc_gpa,
                            1 => &mut self.queue.driver_gpa,
                            _ => &mut self.queue.device_gpa,
                        };
                        let sh = ((offset & 4) * 8) as u32;
                        *f = (*f & !(0xFFFF_FFFFu64 << sh)) | (u64::from(val) << sh);
                    }
                }
            }
            _ => {}
        }
    }

    fn process_queue(&mut self, mem: &mut dyn GuestMem) {
        while let Some(head) = self.queue.pop_avail(mem) {
            let used_len = self.execute_chain(mem, head);
            let _ = self.queue.push_used(mem, head, used_len);
            self.interrupt_status |= 1;
        }
    }

    fn execute_chain(&mut self, mem: &mut dyn GuestMem, head: u16) -> u32 {
        let mut readable = Vec::new();
        let mut writable = Vec::new();
        let mut total_ro = 0usize;
        let mut total_wo = 0usize;
        let mut idx = head;

        for _ in 0..self.queue.num {
            let Some((addr, len, flags, next)) = self.queue.read_desc(mem, idx) else {
                self.io_errors = self.io_errors.saturating_add(1);
                return 0;
            };
            if len > 0 {
                let len_usize = len as usize;
                if (flags & VIRTQ_DESC_F_WRITE) != 0 {
                    writable.push((addr, len_usize));
                    total_wo = total_wo.saturating_add(len_usize);
                } else {
                    readable.push((addr, len_usize));
                    total_ro = total_ro.saturating_add(len_usize);
                }
            }
            if (flags & VIRTQ_DESC_F_NEXT) == 0 {
                break;
            }
            idx = next;
        }

        // Every valid virtio-blk request has at least 1 writable byte at the tail for status.
        let Some(status_gpa) = last_writable_byte_gpa(&writable) else {
            self.io_errors = self.io_errors.saturating_add(1);
            return 0;
        };

        if total_ro < VIRTIO_BLK_HDR_LEN {
            let _ = mem.write_u8(status_gpa, VIRTIO_BLK_S_IOERR);
            self.io_errors = self.io_errors.saturating_add(1);
            return 1;
        }

        let mut hdr = [0u8; VIRTIO_BLK_HDR_LEN];
        if !read_scatter(mem, &readable, 0, &mut hdr) {
            let _ = mem.write_u8(status_gpa, VIRTIO_BLK_S_IOERR);
            self.io_errors = self.io_errors.saturating_add(1);
            return 1;
        }

        let req_type = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let sector = u64::from_le_bytes([
            hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
        ]);

        let (status, written_data) = match req_type {
            VIRTIO_BLK_T_IN => {
                let data_len = total_wo - 1;
                if data_len == 0
                    || data_len > MAX_REQ_BYTES
                    || !data_len.is_multiple_of(VIRTIO_BLK_SECTOR_BYTES)
                {
                    (VIRTIO_BLK_S_IOERR, 0usize)
                } else {
                    let mut buf = vec![0u8; data_len];
                    match self.backing.read_sectors(sector, &mut buf) {
                        Ok(()) => {
                            if write_scatter(mem, &writable, &buf) {
                                self.reads = self.reads.saturating_add(1);
                                (VIRTIO_BLK_S_OK, data_len)
                            } else {
                                (VIRTIO_BLK_S_IOERR, 0)
                            }
                        }
                        Err(code) => (code, 0),
                    }
                }
            }
            VIRTIO_BLK_T_OUT => {
                let data_len = total_ro - VIRTIO_BLK_HDR_LEN;
                if data_len == 0
                    || data_len > MAX_REQ_BYTES
                    || !data_len.is_multiple_of(VIRTIO_BLK_SECTOR_BYTES)
                {
                    (VIRTIO_BLK_S_IOERR, 0)
                } else {
                    let mut buf = vec![0u8; data_len];
                    if !read_scatter(mem, &readable, VIRTIO_BLK_HDR_LEN, &mut buf) {
                        (VIRTIO_BLK_S_IOERR, 0)
                    } else {
                        match self.backing.write_sectors(sector, &buf) {
                            Ok(()) => {
                                self.writes = self.writes.saturating_add(1);
                                (VIRTIO_BLK_S_OK, 0)
                            }
                            Err(code) => (code, 0),
                        }
                    }
                }
            }
            VIRTIO_BLK_T_FLUSH => match self.backing.flush() {
                Ok(()) => {
                    self.flushes = self.flushes.saturating_add(1);
                    (VIRTIO_BLK_S_OK, 0)
                }
                Err(code) => (code, 0),
            },
            VIRTIO_BLK_T_DISCARD => {
                let seg_bytes = total_ro - VIRTIO_BLK_HDR_LEN;
                if !(VIRTIO_BLK_DISCARD_SEG_LEN..=MAX_REQ_BYTES).contains(&seg_bytes)
                    || !seg_bytes.is_multiple_of(VIRTIO_BLK_DISCARD_SEG_LEN)
                {
                    (VIRTIO_BLK_S_IOERR, 0)
                } else {
                    let mut raw = vec![0u8; seg_bytes];
                    if !read_scatter(mem, &readable, VIRTIO_BLK_HDR_LEN, &mut raw) {
                        (VIRTIO_BLK_S_IOERR, 0)
                    } else {
                        let mut st = VIRTIO_BLK_S_OK;
                        for chunk in raw.as_chunks::<VIRTIO_BLK_DISCARD_SEG_LEN>().0 {
                            let seg_sec = u64::from_le_bytes([
                                chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5],
                                chunk[6], chunk[7],
                            ]);
                            let seg_cnt =
                                u32::from_le_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]);
                            let seg_flags =
                                u32::from_le_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]);
                            if seg_flags != 0 {
                                st = VIRTIO_BLK_S_UNSUPP;
                                break;
                            }
                            if let Err(code) = self.backing.discard(seg_sec, seg_cnt) {
                                st = code;
                                break;
                            }
                        }
                        if st == VIRTIO_BLK_S_OK {
                            self.discards = self.discards.saturating_add(1);
                        }
                        (st, 0)
                    }
                }
            }
            _ => (VIRTIO_BLK_S_UNSUPP, 0),
        };

        if status != VIRTIO_BLK_S_OK {
            self.io_errors = self.io_errors.saturating_add(1);
        }
        let _ = mem.write_u8(status_gpa, status);
        u32::try_from(written_data.saturating_add(1)).unwrap_or(1)
    }
}

fn last_writable_byte_gpa(writable: &[(u64, usize)]) -> Option<u64> {
    let &(addr, len) = writable.last()?;
    if len == 0 {
        return None;
    }
    addr.checked_add((len - 1) as u64)
}

fn read_scatter(mem: &dyn GuestMem, segs: &[(u64, usize)], skip: usize, out: &mut [u8]) -> bool {
    let mut to_skip = skip;
    let mut written = 0usize;
    for &(addr, len) in segs {
        if written == out.len() {
            break;
        }
        if to_skip >= len {
            to_skip -= len;
            continue;
        }
        let Some(src_addr) = addr.checked_add(to_skip as u64) else {
            return false;
        };
        let avail = len - to_skip;
        to_skip = 0;
        let take = avail.min(out.len() - written);
        if !mem.read_bytes(src_addr, &mut out[written..written + take]) {
            return false;
        }
        written += take;
    }
    written == out.len()
}

fn write_scatter(mem: &mut dyn GuestMem, segs: &[(u64, usize)], data: &[u8]) -> bool {
    let mut offset = 0usize;
    for &(addr, len) in segs {
        if offset == data.len() {
            break;
        }
        let take = len.min(data.len() - offset);
        if !mem.write_bytes(addr, &data[offset..offset + take]) {
            return false;
        }
        offset += take;
    }
    offset == data.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_mem::SliceGuestMem;

    const DESC_GPA: u64 = 0x4000;
    const AVAIL_GPA: u64 = 0x5000;
    const USED_GPA: u64 = 0x6000;
    const HDR_GPA: u64 = 0x7000;
    const STATUS_GPA: u64 = 0x7100;
    const DATA_GPA: u64 = 0x8000;

    fn setup_blk_queue<B: BlkBacking>(blk: &mut VirtioMmioBlk<B>, mem: &mut dyn GuestMem) {
        for (off, val) in [
            (0x70, 0u32), // reset
            (0x70, 1),    // ACK
            (0x70, 3),    // DRIVER
            (0x14, 0),    // DeviceFeaturesSel=0
            (0x24, 0),    // DriverFeaturesSel=0
            (0x20, VIRTIO_BLK_F_FLUSH | VIRTIO_BLK_F_DISCARD),
            (0x24, 1),    // DriverFeaturesSel=1
            (0x20, 1),    // VIRTIO_F_VERSION_1
            (0x70, 0x0B), // FEATURES_OK
            (0x30, 0),    // QueueSel=0
            (0x38, 16),   // QueueNum=16
            (0x80, DESC_GPA as u32),
            (0x84, 0),
            (0x90, AVAIL_GPA as u32),
            (0x94, 0),
            (0xA0, USED_GPA as u32),
            (0xA4, 0),
            (0x44, 1),    // QueueReady=1
            (0x70, 0x0F), // DRIVER_OK
        ] {
            blk.mmio_write(off, 4, val, mem);
        }
    }

    fn write_desc(mem: &mut dyn GuestMem, idx: u16, addr: u64, len: u32, flags: u16, next: u16) {
        let g = DESC_GPA + u64::from(idx) * 16;
        assert!(mem.write_u64(g, addr));
        assert!(mem.write_u32(g + 8, len));
        assert!(mem.write_u16(g + 12, flags));
        assert!(mem.write_u16(g + 14, next));
    }

    fn write_req_hdr(mem: &mut dyn GuestMem, req_type: u32, sector: u64) {
        let mut h = [0u8; 16];
        h[0..4].copy_from_slice(&req_type.to_le_bytes());
        h[8..16].copy_from_slice(&sector.to_le_bytes());
        assert!(mem.write_bytes(HDR_GPA, &h));
        assert!(mem.write_u8(STATUS_GPA, 0xFF));
    }

    fn submit_head<B: BlkBacking>(
        blk: &mut VirtioMmioBlk<B>,
        mem: &mut dyn GuestMem,
        avail_seq: &mut u16,
        head: u16,
    ) -> (u8, u32) {
        let ring_off = AVAIL_GPA + 4 + u64::from(*avail_seq % 16) * 2;
        assert!(mem.write_u16(ring_off, head));
        *avail_seq = avail_seq.wrapping_add(1);
        assert!(mem.write_u16(AVAIL_GPA + 2, *avail_seq));
        blk.mmio_write(0x50, 4, 0, mem);
        assert!(blk.interrupt_pending());
        blk.mmio_write(0x64, 4, 1, mem);
        assert!(!blk.interrupt_pending());

        let used_idx = mem.read_u16(USED_GPA + 2).unwrap();
        assert_eq!(used_idx, *avail_seq);
        let used_slot = u64::from((used_idx.wrapping_sub(1)) % 16);
        let used_len = mem.read_u32(USED_GPA + 4 + used_slot * 8 + 4).unwrap();
        let status = mem.read_u8(STATUS_GPA).unwrap();
        (status, used_len)
    }

    #[test]
    fn virtio_blk_mmio_registers_read_write_flush_discard_and_scatter_gather() {
        let mut ram = vec![0u8; 0x2_0000];
        let mut mem = SliceGuestMem::new(&mut ram);
        let mut blk = VirtioMmioBlk::with_backing(MemBlkBacking::new(32));

        // Probe MMIO discovery registers & config space.
        assert_eq!(blk.mmio_read(0x000, 4), VIRTIO_MMIO_MAGIC);
        assert_eq!(blk.mmio_read(0x004, 4), VIRTIO_MMIO_VERSION);
        assert_eq!(blk.mmio_read(0x008, 4), VIRTIO_DEV_BLK);
        assert_eq!(blk.mmio_read(0x00C, 4), VIRTIO_VENDOR_RUSTIC);
        assert_eq!(blk.mmio_read(0x100, 4), 32); // capacity lo
        assert_eq!(blk.mmio_read(0x104, 4), 0); // capacity hi
        assert_eq!(blk.mmio_read(0x114, 4), 512); // blk_size
        assert_eq!(blk.mmio_read(0x122, 2), 1); // num_queues
        blk.mmio_write(0x014, 4, 0, &mut mem);
        let feat_lo = blk.mmio_read(0x010, 4);
        assert_ne!(feat_lo & VIRTIO_BLK_F_FLUSH, 0);
        assert_ne!(feat_lo & VIRTIO_BLK_F_DISCARD, 0);
        assert_eq!(feat_lo & VIRTIO_BLK_F_RO, 0);
        blk.mmio_write(0x014, 4, 1, &mut mem);
        assert_eq!(blk.mmio_read(0x010, 4), 1); // VIRTIO_F_VERSION_1

        setup_blk_queue(&mut blk, &mut mem);
        assert!(blk.stats().driver_ok);
        let mut seq = 0u16;

        // 1. Write 2 sectors (1024B) at LBA 6 via VIRTIO_BLK_T_OUT.
        let mut pattern = [0u8; 1024];
        for (i, b) in pattern.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(13).wrapping_add(0x42);
        }
        assert!(mem.write_bytes(DATA_GPA, &pattern));
        write_req_hdr(&mut mem, VIRTIO_BLK_T_OUT, 6);
        write_desc(&mut mem, 0, HDR_GPA, 16, VIRTQ_DESC_F_NEXT, 1);
        write_desc(&mut mem, 1, DATA_GPA, 1024, VIRTQ_DESC_F_NEXT, 2);
        write_desc(&mut mem, 2, STATUS_GPA, 1, VIRTQ_DESC_F_WRITE, 0);
        assert_eq!(
            submit_head(&mut blk, &mut mem, &mut seq, 0),
            (VIRTIO_BLK_S_OK, 1)
        );
        assert_eq!(blk.stats().writes, 1);

        // 2. Flush via VIRTIO_BLK_T_FLUSH.
        write_req_hdr(&mut mem, VIRTIO_BLK_T_FLUSH, 0);
        write_desc(&mut mem, 0, HDR_GPA, 16, VIRTQ_DESC_F_NEXT, 1);
        write_desc(&mut mem, 1, STATUS_GPA, 1, VIRTQ_DESC_F_WRITE, 0);
        assert_eq!(
            submit_head(&mut blk, &mut mem, &mut seq, 0),
            (VIRTIO_BLK_S_OK, 1)
        );
        assert_eq!(blk.backing().flush_count(), 1);

        // 3. Scatter-gather Read (two 512B writable buffers + status) via VIRTIO_BLK_T_IN.
        let rx_a = DATA_GPA + 0x1000;
        let rx_b = DATA_GPA + 0x2000;
        write_req_hdr(&mut mem, VIRTIO_BLK_T_IN, 6);
        write_desc(&mut mem, 0, HDR_GPA, 16, VIRTQ_DESC_F_NEXT, 1);
        write_desc(
            &mut mem,
            1,
            rx_a,
            512,
            VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT,
            2,
        );
        write_desc(
            &mut mem,
            2,
            rx_b,
            512,
            VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT,
            3,
        );
        write_desc(&mut mem, 3, STATUS_GPA, 1, VIRTQ_DESC_F_WRITE, 0);
        assert_eq!(
            submit_head(&mut blk, &mut mem, &mut seq, 0),
            (VIRTIO_BLK_S_OK, 1025)
        );
        let mut got_a = [0u8; 512];
        let mut got_b = [0u8; 512];
        assert!(mem.read_bytes(rx_a, &mut got_a));
        assert!(mem.read_bytes(rx_b, &mut got_b));
        assert_eq!(&got_a[..], &pattern[..512]);
        assert_eq!(&got_b[..], &pattern[512..1024]);

        // 4. Discard 2 sectors at LBA 6 via VIRTIO_BLK_T_DISCARD -> sectors read back zeroed.
        let mut seg = [0u8; 16];
        seg[0..8].copy_from_slice(&6u64.to_le_bytes());
        seg[8..12].copy_from_slice(&2u32.to_le_bytes());
        assert!(mem.write_bytes(DATA_GPA, &seg));
        write_req_hdr(&mut mem, VIRTIO_BLK_T_DISCARD, 0);
        write_desc(&mut mem, 0, HDR_GPA, 16, VIRTQ_DESC_F_NEXT, 1);
        write_desc(&mut mem, 1, DATA_GPA, 16, VIRTQ_DESC_F_NEXT, 2);
        write_desc(&mut mem, 2, STATUS_GPA, 1, VIRTQ_DESC_F_WRITE, 0);
        assert_eq!(
            submit_head(&mut blk, &mut mem, &mut seq, 0),
            (VIRTIO_BLK_S_OK, 1)
        );
        assert_eq!(blk.backing().discard_sectors(), 2);
        assert!(
            blk.backing().as_slice()[6 * 512..8 * 512]
                .iter()
                .all(|&b| b == 0)
        );

        // 5. Device reset preserves backing capacity and data.
        blk.mmio_write(0x70, 4, 0, &mut mem);
        assert!(!blk.stats().driver_ok);
        assert_eq!(blk.backing().total_sectors(), 32);
    }

    #[test]
    fn virtio_blk_enforces_read_only_oob_alignment_and_unsupported_opcodes() {
        let mut ram = vec![0u8; 0x2_0000];
        let mut mem = SliceGuestMem::new(&mut ram);
        let backing = MemBlkBacking::from_bytes(vec![0x5Au8; 8 * 512], true);
        let mut blk = VirtioMmioBlk::with_backing(backing);

        blk.mmio_write(0x014, 4, 0, &mut mem);
        assert_ne!(blk.mmio_read(0x010, 4) & VIRTIO_BLK_F_RO, 0);
        setup_blk_queue(&mut blk, &mut mem);
        let mut seq = 0u16;

        // Read on RO disk succeeds.
        write_req_hdr(&mut mem, VIRTIO_BLK_T_IN, 0);
        write_desc(&mut mem, 0, HDR_GPA, 16, VIRTQ_DESC_F_NEXT, 1);
        write_desc(
            &mut mem,
            1,
            DATA_GPA,
            512,
            VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT,
            2,
        );
        write_desc(&mut mem, 2, STATUS_GPA, 1, VIRTQ_DESC_F_WRITE, 0);
        assert_eq!(
            submit_head(&mut blk, &mut mem, &mut seq, 0),
            (VIRTIO_BLK_S_OK, 513)
        );
        let mut got = [0u8; 512];
        assert!(mem.read_bytes(DATA_GPA, &mut got));
        assert!(got.iter().all(|&b| b == 0x5A));

        // Write on RO disk returns IOERR and does NOT mutate backing!
        assert!(mem.write_bytes(DATA_GPA, &[0xFFu8; 512]));
        write_req_hdr(&mut mem, VIRTIO_BLK_T_OUT, 0);
        write_desc(&mut mem, 0, HDR_GPA, 16, VIRTQ_DESC_F_NEXT, 1);
        write_desc(&mut mem, 1, DATA_GPA, 512, VIRTQ_DESC_F_NEXT, 2);
        write_desc(&mut mem, 2, STATUS_GPA, 1, VIRTQ_DESC_F_WRITE, 0);
        assert_eq!(
            submit_head(&mut blk, &mut mem, &mut seq, 0),
            (VIRTIO_BLK_S_IOERR, 1)
        );
        assert!(blk.backing().as_slice().iter().all(|&b| b == 0x5A));

        // Discard on RO disk returns IOERR.
        let mut seg = [0u8; 16];
        seg[8..12].copy_from_slice(&1u32.to_le_bytes());
        assert!(mem.write_bytes(DATA_GPA, &seg));
        write_req_hdr(&mut mem, VIRTIO_BLK_T_DISCARD, 0);
        write_desc(&mut mem, 0, HDR_GPA, 16, VIRTQ_DESC_F_NEXT, 1);
        write_desc(&mut mem, 1, DATA_GPA, 16, VIRTQ_DESC_F_NEXT, 2);
        write_desc(&mut mem, 2, STATUS_GPA, 1, VIRTQ_DESC_F_WRITE, 0);
        assert_eq!(
            submit_head(&mut blk, &mut mem, &mut seq, 0),
            (VIRTIO_BLK_S_IOERR, 1)
        );

        // Out-of-bounds read (sector 7, len 1024 > 8 sectors) returns IOERR.
        write_req_hdr(&mut mem, VIRTIO_BLK_T_IN, 7);
        write_desc(&mut mem, 0, HDR_GPA, 16, VIRTQ_DESC_F_NEXT, 1);
        write_desc(
            &mut mem,
            1,
            DATA_GPA,
            1024,
            VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT,
            2,
        );
        write_desc(&mut mem, 2, STATUS_GPA, 1, VIRTQ_DESC_F_WRITE, 0);
        assert_eq!(
            submit_head(&mut blk, &mut mem, &mut seq, 0),
            (VIRTIO_BLK_S_IOERR, 1)
        );

        // Non-512-byte aligned read returns IOERR.
        write_req_hdr(&mut mem, VIRTIO_BLK_T_IN, 0);
        write_desc(&mut mem, 0, HDR_GPA, 16, VIRTQ_DESC_F_NEXT, 1);
        write_desc(
            &mut mem,
            1,
            DATA_GPA,
            300,
            VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT,
            2,
        );
        write_desc(&mut mem, 2, STATUS_GPA, 1, VIRTQ_DESC_F_WRITE, 0);
        assert_eq!(
            submit_head(&mut blk, &mut mem, &mut seq, 0),
            (VIRTIO_BLK_S_IOERR, 1)
        );

        // Unknown request opcode returns UNSUPP.
        write_req_hdr(&mut mem, 99, 0);
        write_desc(&mut mem, 0, HDR_GPA, 16, VIRTQ_DESC_F_NEXT, 1);
        write_desc(&mut mem, 1, STATUS_GPA, 1, VIRTQ_DESC_F_WRITE, 0);
        assert_eq!(
            submit_head(&mut blk, &mut mem, &mut seq, 0),
            (VIRTIO_BLK_S_UNSUPP, 1)
        );
        assert_eq!(blk.stats().io_errors, 5);
    }
}
