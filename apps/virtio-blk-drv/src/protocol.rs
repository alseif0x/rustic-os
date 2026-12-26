// SPDX-License-Identifier: Apache-2.0
//! Pure modern VirtIO 1.0 `virtio-blk` constants, split-virtqueue layout math,
//! feature negotiation, and 64-byte IPC wire codec.

use rustic_sdk::abi::runtime;

/// PCI Vendor ID for VirtIO devices.
pub const VIRTIO_VENDOR_ID: u16 = 0x1af4;
/// Modern (non-transitional) VirtIO 1.0 PCI Device ID for `virtio-blk` (`0x1040 + 2`).
pub const VIRTIO_BLK_MODERN_DEVICE_ID: u16 = 0x1042;
/// Maximum PCI match index scanned while searching for the writable modern disk.
pub const MAX_PCI_SCAN_INDEX: u64 = 8;

/// VirtIO 1.0 status register bits (`COMMON_DEVICE_STATUS`).
pub const STATUS_RESET: u8 = 0;
pub const STATUS_ACKNOWLEDGE: u8 = 1;
pub const STATUS_DRIVER: u8 = 2;
pub const STATUS_DRIVER_OK: u8 = 4;
pub const STATUS_FEATURES_OK: u8 = 8;
pub const STATUS_FAILED: u8 = 128;

/// VirtIO 1.0 feature bits.
pub const VIRTIO_BLK_F_RO: u64 = 1 << 5;
pub const VIRTIO_BLK_F_FLUSH: u64 = 1 << 9;
pub const VIRTIO_BLK_F_DISCARD: u64 = 1 << 13;
pub const VIRTIO_F_VERSION_1: u64 = 1 << 32;

/// VirtIO 1.0 PCI Common Configuration register offsets (`VIRTIO_PCI_CAP_COMMON_CFG`).
pub const COMMON_DEVICE_FEATURE_SELECT: usize = 0x00;
pub const COMMON_DEVICE_FEATURE: usize = 0x04;
pub const COMMON_DRIVER_FEATURE_SELECT: usize = 0x08;
pub const COMMON_DRIVER_FEATURE: usize = 0x0c;
pub const COMMON_MSIX_CONFIG: usize = 0x10;
pub const COMMON_NUM_QUEUES: usize = 0x12;
pub const COMMON_DEVICE_STATUS: usize = 0x14;
pub const COMMON_CONFIG_GENERATION: usize = 0x15;
pub const COMMON_QUEUE_SELECT: usize = 0x16;
pub const COMMON_QUEUE_SIZE: usize = 0x18;
pub const COMMON_QUEUE_MSIX_VECTOR: usize = 0x1a;
pub const COMMON_QUEUE_ENABLE: usize = 0x1c;
pub const COMMON_QUEUE_NOTIFY_OFF: usize = 0x1e;
pub const COMMON_QUEUE_DESC_LO: usize = 0x20;
pub const COMMON_QUEUE_DESC_HI: usize = 0x24;
pub const COMMON_QUEUE_DRIVER_LO: usize = 0x28;
pub const COMMON_QUEUE_DRIVER_HI: usize = 0x2c;
pub const COMMON_QUEUE_DEVICE_LO: usize = 0x30;
pub const COMMON_QUEUE_DEVICE_HI: usize = 0x34;
pub const COMMON_CFG_MIN_LEN: u32 = 0x38;

/// VirtIO 1.0 Block Device Configuration register offsets (`VIRTIO_PCI_CAP_DEVICE_CFG`).
pub const BLK_CFG_CAPACITY_LO: usize = 0x00;
pub const BLK_CFG_CAPACITY_HI: usize = 0x04;
pub const BLK_CFG_MIN_LEN: u32 = 0x08;

/// VirtIO Block request header opcodes.
pub const VIRTIO_BLK_T_IN: u32 = 0;
pub const VIRTIO_BLK_T_OUT: u32 = 1;
pub const VIRTIO_BLK_T_FLUSH: u32 = 4;
pub const VIRTIO_BLK_T_DISCARD: u32 = 11;

/// VirtIO Block completion status codes.
pub const VIRTIO_BLK_S_OK: u8 = 0;
pub const VIRTIO_BLK_S_IOERR: u8 = 1;
pub const VIRTIO_BLK_S_UNSUPP: u8 = 2;
pub const VIRTIO_BLK_S_SENTINEL: u8 = 0xff;

/// Split-virtqueue descriptor & available ring flags.
pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;
pub const VRING_AVAIL_F_NO_INTERRUPT: u16 = 1;

/// Fixed 512-byte sector geometry and multi-sector request budget (up to 4 KiB).
pub const SECTOR_BYTES: usize = 512;
pub const MAX_SECTORS_PER_IO: u64 = 8;

/// 4-page (16 KiB) contiguous DMA layout for split virtqueue + request buffers.
pub const QUEUE_SIZE: u16 = 16;
pub const DMA_PAGES: u64 = 4;
pub const DMA_BYTES: usize = 4 * 4096;
/// Page 0: descriptor table (`16 * 16 = 256` bytes, 16-byte aligned).
pub const DESC_OFFSET: usize = 0;
/// Page 0: available ring (`4 + 16 * 2 + 2 = 38` bytes, 2-byte aligned).
pub const AVAIL_OFFSET: usize = 256;
/// Page 0: used ring (`4 + 16 * 8 + 2 = 134` bytes, 4-byte aligned).
pub const USED_OFFSET: usize = 1024;
/// Page 1: 16-byte `virtio_blk_req` header at +0.
pub const REQ_HEADER_OFFSET: usize = 4096;
/// Page 1: 1-byte device completion status at +64.
pub const REQ_STATUS_OFFSET: usize = 4096 + 64;
/// Pages 2..4: 8 KiB contiguous multi-sector DMA data buffer.
pub const DATA_BUFFER_OFFSET: usize = 8192;
pub const DATA_BUFFER_BYTES: usize = 8192;

/// IPC wire opcodes (64-byte `[u64; 8]` little-endian messages).
pub const OP_GEOMETRY: u64 = 1;
pub const OP_READ: u64 = 2;
pub const OP_WRITE: u64 = 3;
pub const OP_FLUSH: u64 = 4;
pub const OP_CRASH_TEST: u64 = 5;
pub const OP_EXIT: u64 = 6;
pub const OP_ATTACH_VMO: u64 = 7;
pub const OP_DISCARD: u64 = 8;

/// IPC reply status codes (word 0 of reply payload).
pub const STATUS_OK: u64 = 0;
pub const STATUS_INVALID: u64 = 1;
pub const STATUS_RANGE: u64 = 2;
pub const STATUS_IO: u64 = 3;
pub const STATUS_UNSUPPORTED: u64 = 4;
pub const STATUS_NO_VMO: u64 = 5;
pub const STATUS_TIMEOUT: u64 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolError {
    Size,
    Invalid,
    Overflow,
    Bounds,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeatureError {
    ReadOnly,
    MissingVersion1,
    MissingFlush,
}

/// One split-virtqueue descriptor entry (`struct virtq_desc`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Descriptor {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

/// Decoded IPC client request to `virtio-blk-drv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    Geometry,
    Read {
        sector: u64,
        count: u64,
        vmo_offset: u64,
    },
    Write {
        sector: u64,
        count: u64,
        vmo_offset: u64,
    },
    Flush,
    CrashTest,
    Exit,
    AttachVmo {
        handle: u64,
    },
    Discard {
        sector: u64,
        count: u64,
    },
}

impl Request {
    pub fn encode(self) -> [u8; 64] {
        let words = match self {
            Self::Geometry => [OP_GEOMETRY, 0, 0, 0, 0, 0, 0, 0],
            Self::Read {
                sector,
                count,
                vmo_offset,
            } => [OP_READ, sector, count, vmo_offset, 0, 0, 0, 0],
            Self::Write {
                sector,
                count,
                vmo_offset,
            } => [OP_WRITE, sector, count, vmo_offset, 0, 0, 0, 0],
            Self::Flush => [OP_FLUSH, 0, 0, 0, 0, 0, 0, 0],
            Self::CrashTest => [OP_CRASH_TEST, 0, 0, 0, 0, 0, 0, 0],
            Self::Exit => [OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
            Self::AttachVmo { handle } => [OP_ATTACH_VMO, handle, 0, 0, 0, 0, 0, 0],
            Self::Discard { sector, count } => [OP_DISCARD, sector, count, 0, 0, 0, 0, 0],
        };
        runtime::encode(words)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let words = runtime::decode(bytes).map_err(|_| ProtocolError::Size)?;
        let (request, trailing_start) = match words[0] {
            OP_GEOMETRY => (Self::Geometry, 1),
            OP_READ => (
                Self::Read {
                    sector: words[1],
                    count: words[2],
                    vmo_offset: words[3],
                },
                4,
            ),
            OP_WRITE => (
                Self::Write {
                    sector: words[1],
                    count: words[2],
                    vmo_offset: words[3],
                },
                4,
            ),
            OP_FLUSH => (Self::Flush, 1),
            OP_CRASH_TEST => (Self::CrashTest, 1),
            OP_EXIT => (Self::Exit, 1),
            OP_ATTACH_VMO if words[1] != 0 => (Self::AttachVmo { handle: words[1] }, 2),
            OP_DISCARD => (
                Self::Discard {
                    sector: words[1],
                    count: words[2],
                },
                3,
            ),
            _ => return Err(ProtocolError::Invalid),
        };
        if words[trailing_start..].iter().any(|&w| w != 0) {
            return Err(ProtocolError::Invalid);
        }
        Ok(request)
    }
}

/// Decoded IPC reply from `virtio-blk-drv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    pub status: u64,
    pub w1: u64,
    pub w2: u64,
    pub w3: u64,
    pub w4: u64,
}

impl Reply {
    pub const fn ok() -> Self {
        Self::ok_value(0)
    }

    pub const fn ok_value(w1: u64) -> Self {
        Self {
            status: STATUS_OK,
            w1,
            w2: 0,
            w3: 0,
            w4: 0,
        }
    }

    pub const fn error(status: u64) -> Self {
        Self {
            status,
            w1: 0,
            w2: 0,
            w3: 0,
            w4: 0,
        }
    }

    pub const fn geometry(sectors: u64, read_only: bool) -> Self {
        Self {
            status: STATUS_OK,
            w1: sectors,
            w2: read_only as u64,
            w3: MAX_SECTORS_PER_IO,
            w4: SECTOR_BYTES as u64,
        }
    }

    pub fn encode(self) -> [u8; 64] {
        runtime::encode([self.status, self.w1, self.w2, self.w3, self.w4, 0, 0, 0])
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let words = runtime::decode(bytes).map_err(|_| ProtocolError::Size)?;
        if words[5..].iter().any(|&w| w != 0) {
            return Err(ProtocolError::Invalid);
        }
        Ok(Self {
            status: words[0],
            w1: words[1],
            w2: words[2],
            w3: words[3],
            w4: words[4],
        })
    }
}

/// Validates modern VirtIO 1.0 `virtio-blk` feature pages and returns the
/// `(driver_feature_page0, driver_feature_page1)` pair to acknowledge.
pub const fn negotiate_features(
    device_lo: u32,
    device_hi: u32,
) -> Result<(u32, u32), FeatureError> {
    let features = (device_lo as u64) | ((device_hi as u64) << 32);
    if features & VIRTIO_BLK_F_RO != 0 {
        return Err(FeatureError::ReadOnly);
    }
    if features & VIRTIO_F_VERSION_1 == 0 {
        return Err(FeatureError::MissingVersion1);
    }
    if features & VIRTIO_BLK_F_FLUSH == 0 {
        return Err(FeatureError::MissingFlush);
    }
    let mut drv_lo = VIRTIO_BLK_F_FLUSH as u32;
    if features & VIRTIO_BLK_F_DISCARD != 0 {
        drv_lo |= VIRTIO_BLK_F_DISCARD as u32;
    }
    Ok((drv_lo, (VIRTIO_F_VERSION_1 >> 32) as u32))
}

/// Computes the byte offset of descriptor `index` inside page 0 of the DMA buffer.
pub const fn desc_offset(index: u16) -> Option<usize> {
    if index >= QUEUE_SIZE {
        return None;
    }
    Some(DESC_OFFSET + (index as usize) * 16)
}

/// Computes the byte offset of `avail.ring[ring_idx % QUEUE_SIZE]` inside the DMA buffer.
pub const fn avail_ring_offset(ring_idx: u16) -> usize {
    AVAIL_OFFSET + 4 + ((ring_idx % QUEUE_SIZE) as usize) * 2
}

/// Computes the byte offset of `used.ring[ring_idx % QUEUE_SIZE]` inside the DMA buffer.
pub const fn used_ring_offset(ring_idx: u16) -> usize {
    USED_OFFSET + 4 + ((ring_idx % QUEUE_SIZE) as usize) * 8
}

/// Builds the 3-descriptor VirtIO 1.0 read or write chain rooted at descriptor 0.
pub fn build_rw_chain(
    dma_phys: u64,
    byte_len: u32,
    write_to_device: bool,
) -> Result<[Descriptor; 3], ProtocolError> {
    if byte_len == 0
        || (byte_len as usize) > DATA_BUFFER_BYTES
        || !(byte_len as usize).is_multiple_of(SECTOR_BYTES)
    {
        return Err(ProtocolError::Bounds);
    }
    let header_phys = dma_phys
        .checked_add(REQ_HEADER_OFFSET as u64)
        .ok_or(ProtocolError::Overflow)?;
    let data_phys = dma_phys
        .checked_add(DATA_BUFFER_OFFSET as u64)
        .ok_or(ProtocolError::Overflow)?;
    let status_phys = dma_phys
        .checked_add(REQ_STATUS_OFFSET as u64)
        .ok_or(ProtocolError::Overflow)?;
    if data_phys.checked_add(u64::from(byte_len)).is_none() {
        return Err(ProtocolError::Overflow);
    }
    let data_flags = if write_to_device {
        VRING_DESC_F_NEXT
    } else {
        VRING_DESC_F_NEXT | VRING_DESC_F_WRITE
    };
    Ok([
        Descriptor {
            addr: header_phys,
            len: 16,
            flags: VRING_DESC_F_NEXT,
            next: 1,
        },
        Descriptor {
            addr: data_phys,
            len: byte_len,
            flags: data_flags,
            next: 2,
        },
        Descriptor {
            addr: status_phys,
            len: 1,
            flags: VRING_DESC_F_WRITE,
            next: 0,
        },
    ])
}

/// Builds the 2-descriptor VirtIO 1.0 `VIRTIO_BLK_T_FLUSH` chain rooted at descriptor 0.
pub fn build_flush_chain(dma_phys: u64) -> Result<[Descriptor; 2], ProtocolError> {
    let header_phys = dma_phys
        .checked_add(REQ_HEADER_OFFSET as u64)
        .ok_or(ProtocolError::Overflow)?;
    let status_phys = dma_phys
        .checked_add(REQ_STATUS_OFFSET as u64)
        .ok_or(ProtocolError::Overflow)?;
    Ok([
        Descriptor {
            addr: header_phys,
            len: 16,
            flags: VRING_DESC_F_NEXT,
            next: 1,
        },
        Descriptor {
            addr: status_phys,
            len: 1,
            flags: VRING_DESC_F_WRITE,
            next: 0,
        },
    ])
}

/// Encodes one 16-byte VirtIO `virtio_blk_discard_write_zeroes` segment (`sector`, `num_sectors`, `flags = 0`).
pub const fn encode_discard_segment(sector: u64, num_sectors: u32) -> [u8; 16] {
    let sec_b = sector.to_le_bytes();
    let cnt_b = num_sectors.to_le_bytes();
    [
        sec_b[0], sec_b[1], sec_b[2], sec_b[3], sec_b[4], sec_b[5], sec_b[6], sec_b[7], cnt_b[0],
        cnt_b[1], cnt_b[2], cnt_b[3], 0, 0, 0, 0,
    ]
}

/// Builds the 3-descriptor VirtIO 1.1 `VIRTIO_BLK_T_DISCARD` chain (16-byte header -> 16-byte segment -> 1-byte status).
pub fn build_discard_chain(dma_phys: u64) -> Result<[Descriptor; 3], ProtocolError> {
    let header_phys = dma_phys
        .checked_add(REQ_HEADER_OFFSET as u64)
        .ok_or(ProtocolError::Overflow)?;
    let data_phys = dma_phys
        .checked_add(DATA_BUFFER_OFFSET as u64)
        .ok_or(ProtocolError::Overflow)?;
    let status_phys = dma_phys
        .checked_add(REQ_STATUS_OFFSET as u64)
        .ok_or(ProtocolError::Overflow)?;
    Ok([
        Descriptor {
            addr: header_phys,
            len: 16,
            flags: VRING_DESC_F_NEXT,
            next: 1,
        },
        Descriptor {
            addr: data_phys,
            len: 16,
            flags: VRING_DESC_F_NEXT,
            next: 2,
        },
        Descriptor {
            addr: status_phys,
            len: 1,
            flags: VRING_DESC_F_WRITE,
            next: 0,
        },
    ])
}

/// Validates sector discard bounds (`count > 0`, `sector + count <= total_sectors`).
pub const fn validate_discard_bounds(
    total_sectors: u64,
    sector: u64,
    count: u64,
) -> Result<(), u64> {
    if count == 0 {
        return Err(STATUS_RANGE);
    }
    match sector.checked_add(count) {
        Some(end) if end <= total_sectors => Ok(()),
        _ => Err(STATUS_RANGE),
    }
}

/// Validates and computes the BAR byte offset of queue 0's modern `NOTIFY_CFG` doorbell.
pub fn notify_doorbell_offset(
    cap_offset: u32,
    cap_length: u32,
    multiplier: u32,
    queue_notify_off: u16,
    bar_len: usize,
) -> Result<usize, ProtocolError> {
    let rel = u64::from(queue_notify_off)
        .checked_mul(u64::from(multiplier))
        .ok_or(ProtocolError::Overflow)?;
    let rel_end = rel.checked_add(2).ok_or(ProtocolError::Overflow)?;
    if rel_end > u64::from(cap_length) {
        return Err(ProtocolError::Bounds);
    }
    let bar_offset = u64::from(cap_offset)
        .checked_add(rel)
        .ok_or(ProtocolError::Overflow)?;
    let bar_end = bar_offset.checked_add(2).ok_or(ProtocolError::Overflow)?;
    let bar_offset_usize = usize::try_from(bar_offset).map_err(|_| ProtocolError::Overflow)?;
    let bar_end_usize = usize::try_from(bar_end).map_err(|_| ProtocolError::Overflow)?;
    if bar_end_usize > bar_len || !bar_offset_usize.is_multiple_of(2) {
        return Err(ProtocolError::Bounds);
    }
    Ok(bar_offset_usize)
}

/// Validates multi-sector request bounds (`1..=MAX_SECTORS_PER_IO`) against both
/// disk capacity and the mapped shared VMO length. Returns `(vmo_offset, byte_len)`.
pub fn validate_io_bounds(
    total_sectors: u64,
    sector: u64,
    count: u64,
    vmo_offset: u64,
    vmo_bytes: usize,
) -> Result<(usize, usize), u64> {
    if count == 0 || count > MAX_SECTORS_PER_IO {
        return Err(STATUS_RANGE);
    }
    let end_sector = sector.checked_add(count).ok_or(STATUS_RANGE)?;
    if end_sector > total_sectors {
        return Err(STATUS_RANGE);
    }
    let byte_len = usize::try_from(count)
        .ok()
        .and_then(|c| c.checked_mul(SECTOR_BYTES))
        .ok_or(STATUS_RANGE)?;
    if byte_len > DATA_BUFFER_BYTES {
        return Err(STATUS_RANGE);
    }
    let offset = usize::try_from(vmo_offset).map_err(|_| STATUS_RANGE)?;
    let vmo_end = offset.checked_add(byte_len).ok_or(STATUS_RANGE)?;
    if vmo_end > vmo_bytes {
        return Err(STATUS_RANGE);
    }
    Ok((offset, byte_len))
}

/// Validates one synchronous VirtIO used-ring completion entry and status byte.
pub const fn check_completion(
    expected_used: u16,
    observed_used: u16,
    used_id: u32,
    status: u8,
) -> Result<(), u64> {
    if observed_used != expected_used || used_id != 0 {
        return Err(STATUS_IO);
    }
    match status {
        VIRTIO_BLK_S_OK => Ok(()),
        VIRTIO_BLK_S_UNSUPP => Err(STATUS_UNSUPPORTED),
        _ => Err(STATUS_IO),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_request_and_reply_round_trip() {
        let requests = [
            Request::Geometry,
            Request::Read {
                sector: 8,
                count: 8,
                vmo_offset: 4096,
            },
            Request::Write {
                sector: 16,
                count: 8,
                vmo_offset: 0,
            },
            Request::Flush,
            Request::CrashTest,
            Request::Exit,
            Request::AttachVmo {
                handle: 0x0200_0001,
            },
            Request::Discard {
                sector: 32,
                count: 64,
            },
        ];
        for req in requests {
            let wire = req.encode();
            assert_eq!(Request::decode(&wire), Ok(req));
        }

        let geom = Reply::geometry(131_072, false);
        assert_eq!(Reply::decode(&geom.encode()), Ok(geom));
        assert_eq!(geom.status, STATUS_OK);
        assert_eq!(geom.w1, 131_072);
        assert_eq!(geom.w2, 0);
        assert_eq!(geom.w3, MAX_SECTORS_PER_IO);
        assert_eq!(geom.w4, SECTOR_BYTES as u64);

        let err = Reply::error(STATUS_RANGE);
        assert_eq!(Reply::decode(&err.encode()), Ok(err));
    }

    #[test]
    fn wire_rejects_bad_length_opcode_and_nonzero_padding() {
        assert_eq!(Request::decode(&[0; 63]), Err(ProtocolError::Size));
        assert_eq!(Request::decode(&[0; 64]), Err(ProtocolError::Invalid));
        let mut padded = Request::Flush.encode();
        padded[16] = 1;
        assert_eq!(Request::decode(&padded), Err(ProtocolError::Invalid));
        let attach_zero = runtime::encode([OP_ATTACH_VMO, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(Request::decode(&attach_zero), Err(ProtocolError::Invalid));

        let mut bad_reply = Reply::ok().encode();
        bad_reply[48] = 9;
        assert_eq!(Reply::decode(&bad_reply), Err(ProtocolError::Invalid));
    }

    #[test]
    fn feature_negotiation_requires_writable_modern_flush() {
        assert_eq!(
            negotiate_features(VIRTIO_BLK_F_FLUSH as u32, 1),
            Ok((VIRTIO_BLK_F_FLUSH as u32, 1))
        );
        assert_eq!(
            negotiate_features((VIRTIO_BLK_F_FLUSH | VIRTIO_BLK_F_DISCARD) as u32, 1),
            Ok(((VIRTIO_BLK_F_FLUSH | VIRTIO_BLK_F_DISCARD) as u32, 1))
        );
        assert_eq!(
            negotiate_features((VIRTIO_BLK_F_FLUSH | VIRTIO_BLK_F_RO) as u32, 1),
            Err(FeatureError::ReadOnly)
        );
        assert_eq!(
            negotiate_features(VIRTIO_BLK_F_FLUSH as u32, 0),
            Err(FeatureError::MissingVersion1)
        );
        assert_eq!(negotiate_features(0, 1), Err(FeatureError::MissingFlush));
    }

    #[test]
    fn split_virtqueue_layout_is_aligned_and_disjoint() {
        assert!(DESC_OFFSET.is_multiple_of(16));
        assert!(AVAIL_OFFSET.is_multiple_of(2));
        assert!(USED_OFFSET.is_multiple_of(4));
        const {
            assert!(DESC_OFFSET + (QUEUE_SIZE as usize) * 16 <= AVAIL_OFFSET);
            assert!(AVAIL_OFFSET + 4 + (QUEUE_SIZE as usize) * 2 + 2 <= USED_OFFSET);
            assert!(USED_OFFSET + 4 + (QUEUE_SIZE as usize) * 8 + 2 <= REQ_HEADER_OFFSET);
            assert!(REQ_HEADER_OFFSET + 16 <= REQ_STATUS_OFFSET);
            assert!(REQ_STATUS_OFFSET < DATA_BUFFER_OFFSET);
        }
        assert_eq!(DATA_BUFFER_OFFSET + DATA_BUFFER_BYTES, DMA_BYTES);
        assert_eq!(desc_offset(0), Some(0));
        assert_eq!(desc_offset(15), Some(240));
        assert_eq!(desc_offset(16), None);
        assert_eq!(avail_ring_offset(0), 260);
        assert_eq!(avail_ring_offset(16), 260);
        assert_eq!(used_ring_offset(0), 1028);
        assert_eq!(used_ring_offset(17), 1036);
    }

    #[test]
    fn descriptor_chains_and_doorbell_math() {
        let dma_phys = 0x0020_0000u64;
        let read_chain = build_rw_chain(dma_phys, 4096, false).unwrap();
        assert_eq!(read_chain[0].addr, dma_phys + REQ_HEADER_OFFSET as u64);
        assert_eq!(read_chain[0].flags, VRING_DESC_F_NEXT);
        assert_eq!(read_chain[1].addr, dma_phys + DATA_BUFFER_OFFSET as u64);
        assert_eq!(read_chain[1].len, 4096);
        assert_eq!(read_chain[1].flags, VRING_DESC_F_NEXT | VRING_DESC_F_WRITE);
        assert_eq!(read_chain[2].addr, dma_phys + REQ_STATUS_OFFSET as u64);
        assert_eq!(read_chain[2].len, 1);
        assert_eq!(read_chain[2].flags, VRING_DESC_F_WRITE);

        let write_chain = build_rw_chain(dma_phys, 4096, true).unwrap();
        assert_eq!(write_chain[1].flags, VRING_DESC_F_NEXT);

        assert_eq!(
            build_rw_chain(dma_phys, 0, false),
            Err(ProtocolError::Bounds)
        );
        assert_eq!(
            build_rw_chain(dma_phys, 513, false),
            Err(ProtocolError::Bounds)
        );
        assert_eq!(
            build_rw_chain(dma_phys, (DATA_BUFFER_BYTES + 512) as u32, false),
            Err(ProtocolError::Bounds)
        );

        let flush_chain = build_flush_chain(dma_phys).unwrap();
        assert_eq!(flush_chain[0].next, 1);
        assert_eq!(flush_chain[1].addr, dma_phys + REQ_STATUS_OFFSET as u64);
        assert_eq!(flush_chain[1].flags, VRING_DESC_F_WRITE);

        let discard_chain = build_discard_chain(dma_phys).unwrap();
        assert_eq!(discard_chain[0].len, 16);
        assert_eq!(discard_chain[1].addr, dma_phys + DATA_BUFFER_OFFSET as u64);
        assert_eq!(discard_chain[1].len, 16);
        assert_eq!(discard_chain[1].flags, VRING_DESC_F_NEXT);
        assert_eq!(discard_chain[2].addr, dma_phys + REQ_STATUS_OFFSET as u64);
        assert_eq!(discard_chain[2].flags, VRING_DESC_F_WRITE);

        let seg = encode_discard_segment(128, 32);
        assert_eq!(&seg[0..8], &128u64.to_le_bytes());
        assert_eq!(&seg[8..12], &32u32.to_le_bytes());
        assert_eq!(&seg[12..16], &0u32.to_le_bytes());
        assert_eq!(validate_discard_bounds(1024, 64, 32), Ok(()));
        assert_eq!(validate_discard_bounds(1024, 64, 0), Err(STATUS_RANGE));
        assert_eq!(validate_discard_bounds(1024, 1000, 32), Err(STATUS_RANGE));

        assert_eq!(
            notify_doorbell_offset(0x3000, 0x1000, 4, 0, 0x4000),
            Ok(0x3000)
        );
        assert_eq!(
            notify_doorbell_offset(0x3000, 0x1000, 4, 2, 0x4000),
            Ok(0x3008)
        );
        assert_eq!(
            notify_doorbell_offset(0x3000, 4, 4, 1, 0x4000),
            Err(ProtocolError::Bounds)
        );
        assert_eq!(
            notify_doorbell_offset(0x3001, 0x1000, 4, 0, 0x4000),
            Err(ProtocolError::Bounds)
        );
    }

    #[test]
    fn io_bounds_and_completion_validation() {
        assert_eq!(
            validate_io_bounds(131_072, 8, 8, 4096, 16384),
            Ok((4096, 4096))
        );
        assert_eq!(
            validate_io_bounds(131_072, 8, 0, 0, 16384),
            Err(STATUS_RANGE)
        );
        assert_eq!(
            validate_io_bounds(131_072, 8, 9, 0, 16384),
            Err(STATUS_RANGE)
        );
        assert_eq!(
            validate_io_bounds(131_072, 131_070, 3, 0, 16384),
            Err(STATUS_RANGE)
        );
        assert_eq!(
            validate_io_bounds(131_072, 0, 8, 12289, 16384),
            Err(STATUS_RANGE)
        );

        assert_eq!(check_completion(1, 1, 0, VIRTIO_BLK_S_OK), Ok(()));
        assert_eq!(
            check_completion(1, 1, 0, VIRTIO_BLK_S_UNSUPP),
            Err(STATUS_UNSUPPORTED)
        );
        assert_eq!(
            check_completion(1, 1, 0, VIRTIO_BLK_S_IOERR),
            Err(STATUS_IO)
        );
        assert_eq!(check_completion(1, 2, 0, VIRTIO_BLK_S_OK), Err(STATUS_IO));
        assert_eq!(check_completion(1, 1, 1, VIRTIO_BLK_S_OK), Err(STATUS_IO));
    }
}
