// SPDX-License-Identifier: Apache-2.0
//! Pure modern VirtIO 1.0 `virtio-rng` (`0x1af4:0x1044`) constants, 4-page
//! split-virtqueue DMA layout math, feature negotiation, and 64-byte IPC wire codec.

use rustic_sdk::abi::runtime;

/// PCI Vendor ID for VirtIO devices.
pub const VIRTIO_VENDOR_ID: u16 = 0x1af4;
/// Modern (non-transitional) VirtIO 1.0 PCI Device ID for `virtio-rng` (`0x1040 + 4`).
pub const VIRTIO_RNG_MODERN_DEVICE_ID: u16 = 0x1044;
/// Maximum PCI match index scanned while probing for `virtio-rng`.
pub const MAX_PCI_SCAN_INDEX: u64 = 8;

/// VirtIO 1.0 status register bits (`COMMON_DEVICE_STATUS`).
pub const STATUS_RESET: u8 = 0;
pub const STATUS_ACKNOWLEDGE: u8 = 1;
pub const STATUS_DRIVER: u8 = 2;
pub const STATUS_DRIVER_OK: u8 = 4;
pub const STATUS_FEATURES_OK: u8 = 8;
pub const STATUS_FAILED: u8 = 128;

/// VirtIO 1.0 mandatory modern feature bit.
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

/// Split-virtqueue descriptor & available ring flags.
pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;
pub const VRING_AVAIL_F_NO_INTERRUPT: u16 = 1;

/// VirtIO RNG single virtqueue index (`requestq`).
pub const QUEUE_REQUEST: u16 = 0;

/// Contiguous 4-page (16 KiB) DMA layout: page 0 = split virtqueue, page 1 = 4 KiB entropy buffer.
pub const PAGE_BYTES: usize = 4096;
/// QEMU `virtio-rng-pci` exposes an 8-entry `requestq` (`virtio_add_queue(vdev, 8, ...)`).
pub const QUEUE_SIZE: u16 = 8;
pub const DMA_PAGES: u64 = 4;
pub const DMA_BYTES: usize = (DMA_PAGES as usize) * PAGE_BYTES;

/// Page 0: split-virtqueue rings for Queue 0 (`requestq`).
pub const REQUEST_QUEUE_LAYOUT: QueueLayout = QueueLayout::at_page(0, QUEUE_SIZE);

/// Page 1: 4 KiB entropy receive buffer filled by device DMA.
pub const ENTROPY_BUF_OFFSET: usize = PAGE_BYTES;
pub const MAX_ENTROPY_BYTES: usize = PAGE_BYTES;

/// IPC wire opcodes (64-byte `[u64; 8]` little-endian messages).
pub const OP_ATTACH_VMO: u64 = 1;
pub const OP_INFO: u64 = 2;
pub const OP_FILL: u64 = 3;
pub const OP_EXIT: u64 = 4;

/// IPC reply status codes (word 0 of reply payload).
pub const STATUS_OK: u64 = 0;
pub const STATUS_INVALID: u64 = 1;
pub const STATUS_BOUNDS: u64 = 2;
pub const STATUS_IO: u64 = 3;
pub const STATUS_NO_VMO: u64 = 4;
pub const STATUS_TIMEOUT: u64 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolError {
    Size,
    Invalid,
    Overflow,
    Bounds,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeatureError {
    MissingVersion1,
}

/// Snapshot of VirtIO RNG device capabilities and service counter for `OP_INFO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RngInfo {
    pub max_bytes_per_call: u64,
    pub total_bytes_served: u64,
}

/// One split-virtqueue descriptor entry (`struct virtq_desc`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Descriptor {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

/// Byte layout of one split virtqueue inside a contiguous DMA buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueLayout {
    pub desc_offset: usize,
    pub avail_offset: usize,
    pub used_offset: usize,
    pub size: u16,
}

impl QueueLayout {
    /// Places descriptor table (+0), available ring (+256), and used ring (+1024)
    /// inside DMA page `page_index`.
    pub const fn at_page(page_index: usize, size: u16) -> Self {
        let base = page_index * PAGE_BYTES;
        Self {
            desc_offset: base,
            avail_offset: base + 256,
            used_offset: base + 1024,
            size,
        }
    }

    pub const fn desc_offset(self, index: u16) -> Option<usize> {
        if index >= self.size {
            return None;
        }
        Some(self.desc_offset + (index as usize) * 16)
    }

    pub const fn avail_flags_offset(self) -> usize {
        self.avail_offset
    }

    pub const fn avail_idx_offset(self) -> usize {
        self.avail_offset + 2
    }

    pub const fn avail_ring_offset(self, ring_idx: u16) -> usize {
        self.avail_offset + 4 + ((ring_idx % self.size) as usize) * 2
    }

    pub const fn used_idx_offset(self) -> usize {
        self.used_offset + 2
    }

    pub const fn used_ring_offset(self, ring_idx: u16) -> usize {
        self.used_offset + 4 + ((ring_idx % self.size) as usize) * 8
    }

    pub const fn used_len_offset(self, ring_idx: u16) -> usize {
        self.used_ring_offset(ring_idx) + 4
    }
}

/// Validates modern VirtIO 1.0 `virtio-rng` feature pages and returns `(drv_lo, drv_hi)`.
pub const fn negotiate_features(
    _device_lo: u32,
    device_hi: u32,
) -> Result<(u32, u32), FeatureError> {
    let version1_hi = (VIRTIO_F_VERSION_1 >> 32) as u32;
    if device_hi & version1_hi == 0 {
        return Err(FeatureError::MissingVersion1);
    }
    Ok((0, version1_hi))
}

/// Builds the device-writable entropy receive descriptor for `byte_len` (`1..=MAX_ENTROPY_BYTES`).
pub fn build_entropy_descriptor(
    dma_phys: u64,
    byte_len: usize,
) -> Result<Descriptor, ProtocolError> {
    if byte_len == 0 || byte_len > MAX_ENTROPY_BYTES {
        return Err(ProtocolError::Bounds);
    }
    let addr = dma_phys
        .checked_add(ENTROPY_BUF_OFFSET as u64)
        .ok_or(ProtocolError::Overflow)?;
    if addr.checked_add(byte_len as u64).is_none() {
        return Err(ProtocolError::Overflow);
    }
    Ok(Descriptor {
        addr,
        len: byte_len as u32,
        flags: VRING_DESC_F_WRITE,
        next: 0,
    })
}

/// Validates and computes the BAR byte offset of Queue 0's modern `NOTIFY_CFG` doorbell.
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

/// Decoded 64-byte IPC client request to `virtio-rng-drv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// Attaches a shared VMO (`bytes == 0` uses the full mapped VMO length).
    AttachVmo { handle: u64, bytes: u64 },
    /// Queries `[STATUS_OK, max_bytes_per_call, total_bytes_served, 0..]`.
    Info,
    /// Fills `[vmo_offset .. vmo_offset + len]` (`len` in `1..=4096`) with VirtIO RNG entropy.
    Fill { vmo_offset: u64, len: u64 },
    /// Resets the device, releases PCIe claim, cleans up VMO, and exits `0`.
    Exit,
}

impl Request {
    pub fn encode(self) -> [u8; 64] {
        let words = match self {
            Self::AttachVmo { handle, bytes } => [OP_ATTACH_VMO, handle, bytes, 0, 0, 0, 0, 0],
            Self::Info => [OP_INFO, 0, 0, 0, 0, 0, 0, 0],
            Self::Fill { vmo_offset, len } => [OP_FILL, vmo_offset, len, 0, 0, 0, 0, 0],
            Self::Exit => [OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
        };
        runtime::encode(words)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let words = runtime::decode(bytes).map_err(|_| ProtocolError::Size)?;
        let (request, trailing_start) = match words[0] {
            OP_ATTACH_VMO if words[1] != 0 => (
                Self::AttachVmo {
                    handle: words[1],
                    bytes: words[2],
                },
                3,
            ),
            OP_INFO => (Self::Info, 1),
            OP_FILL => (
                Self::Fill {
                    vmo_offset: words[1],
                    len: words[2],
                },
                3,
            ),
            OP_EXIT => (Self::Exit, 1),
            _ => return Err(ProtocolError::Invalid),
        };
        if words[trailing_start..].iter().any(|&w| w != 0) {
            return Err(ProtocolError::Invalid);
        }
        Ok(request)
    }
}

/// Decoded 64-byte IPC reply from `virtio-rng-drv`.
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
        Self {
            status: STATUS_OK,
            w1: 0,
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

    pub const fn attached(mapped_bytes: u64) -> Self {
        Self {
            status: STATUS_OK,
            w1: mapped_bytes,
            w2: 0,
            w3: 0,
            w4: 0,
        }
    }

    pub const fn info(max_bytes_per_call: u64, total_bytes_served: u64) -> Self {
        Self {
            status: STATUS_OK,
            w1: max_bytes_per_call,
            w2: total_bytes_served,
            w3: 0,
            w4: 0,
        }
    }

    pub const fn filled(bytes_filled: u64) -> Self {
        Self {
            status: STATUS_OK,
            w1: bytes_filled,
            w2: 0,
            w3: 0,
            w4: 0,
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

/// Validates `[vmo_offset .. vmo_offset + len]` against `1..=MAX_ENTROPY_BYTES` and `vmo_bytes`.
pub fn validate_fill_range(
    vmo_offset: u64,
    len: u64,
    vmo_bytes: usize,
) -> Result<(usize, usize), u64> {
    let start = usize::try_from(vmo_offset).map_err(|_| STATUS_BOUNDS)?;
    let count = usize::try_from(len).map_err(|_| STATUS_BOUNDS)?;
    if count == 0 || count > MAX_ENTROPY_BYTES {
        return Err(STATUS_BOUNDS);
    }
    let end = start.checked_add(count).ok_or(STATUS_BOUNDS)?;
    if end > vmo_bytes {
        return Err(STATUS_BOUNDS);
    }
    Ok((start, count))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_codec_round_trip_and_rejection() {
        let requests = [
            Request::AttachVmo {
                handle: 0x0200_0001,
                bytes: 0,
            },
            Request::AttachVmo {
                handle: 0x0200_0002,
                bytes: 4096,
            },
            Request::Info,
            Request::Fill {
                vmo_offset: 64,
                len: 32,
            },
            Request::Exit,
        ];
        for req in requests {
            assert_eq!(Request::decode(&req.encode()), Ok(req));
        }

        let info = Reply::info(MAX_ENTROPY_BYTES as u64, 128);
        assert_eq!(Reply::decode(&info.encode()), Ok(info));
        assert_eq!(info.status, STATUS_OK);
        assert_eq!(info.w1, 4096);
        assert_eq!(info.w2, 128);

        let filled = Reply::filled(64);
        assert_eq!(Reply::decode(&filled.encode()), Ok(filled));
        assert_eq!(filled.w1, 64);

        let err = Reply::error(STATUS_TIMEOUT);
        assert_eq!(Reply::decode(&err.encode()), Ok(err));

        // Reject bad length, unknown op, zero handle, and non-zero trailing words.
        assert_eq!(Request::decode(&[0u8; 63]), Err(ProtocolError::Size));
        assert_eq!(Request::decode(&[0u8; 64]), Err(ProtocolError::Invalid));
        let zero_handle = runtime::encode([OP_ATTACH_VMO, 0, 4096, 0, 0, 0, 0, 0]);
        assert_eq!(Request::decode(&zero_handle), Err(ProtocolError::Invalid));
        let mut padded_req = Request::Info.encode();
        padded_req[8] = 1;
        assert_eq!(Request::decode(&padded_req), Err(ProtocolError::Invalid));
        let mut padded_reply = Reply::ok().encode();
        padded_reply[48] = 7;
        assert_eq!(Reply::decode(&padded_reply), Err(ProtocolError::Invalid));
    }

    #[test]
    fn dma_layout_feature_negotiation_and_bounds() {
        assert_eq!(negotiate_features(0, 1), Ok((0, 1)));
        assert_eq!(negotiate_features(0xffff_ffff, 1), Ok((0, 1)));
        assert_eq!(negotiate_features(0, 0), Err(FeatureError::MissingVersion1));

        let q = REQUEST_QUEUE_LAYOUT;
        assert!(q.desc_offset.is_multiple_of(16));
        assert!(q.avail_offset.is_multiple_of(2));
        assert!(q.used_offset.is_multiple_of(4));
        const {
            assert!(
                REQUEST_QUEUE_LAYOUT.desc_offset + (QUEUE_SIZE as usize) * 16
                    <= REQUEST_QUEUE_LAYOUT.avail_offset
            );
            assert!(
                REQUEST_QUEUE_LAYOUT.avail_offset + 4 + (QUEUE_SIZE as usize) * 2 + 2
                    <= REQUEST_QUEUE_LAYOUT.used_offset
            );
            assert!(
                REQUEST_QUEUE_LAYOUT.used_offset + 4 + (QUEUE_SIZE as usize) * 8 + 2
                    <= ENTROPY_BUF_OFFSET
            );
            assert!(ENTROPY_BUF_OFFSET + MAX_ENTROPY_BYTES <= DMA_BYTES);
        }
        assert_eq!(q.desc_offset(0), Some(0));
        assert_eq!(q.desc_offset(QUEUE_SIZE), None);

        let desc = build_entropy_descriptor(0x0040_0000, 64).unwrap();
        assert_eq!(desc.addr, 0x0040_0000 + ENTROPY_BUF_OFFSET as u64);
        assert_eq!(desc.len, 64);
        assert_eq!(desc.flags, VRING_DESC_F_WRITE);
        assert_eq!(
            build_entropy_descriptor(0x0040_0000, 0),
            Err(ProtocolError::Bounds)
        );
        assert_eq!(
            build_entropy_descriptor(0x0040_0000, MAX_ENTROPY_BYTES + 1),
            Err(ProtocolError::Bounds)
        );
        assert_eq!(
            build_entropy_descriptor(u64::MAX - 8, 32),
            Err(ProtocolError::Overflow)
        );

        assert_eq!(
            notify_doorbell_offset(0x3000, 0x1000, 4, 0, 0x4000),
            Ok(0x3000)
        );
        assert_eq!(
            notify_doorbell_offset(0x3001, 0x1000, 4, 0, 0x4000),
            Err(ProtocolError::Bounds)
        );

        assert_eq!(validate_fill_range(0, 32, 4096), Ok((0, 32)));
        assert_eq!(validate_fill_range(0, 4096, 4096), Ok((0, 4096)));
        assert_eq!(validate_fill_range(0, 0, 4096), Err(STATUS_BOUNDS));
        assert_eq!(validate_fill_range(0, 4097, 8192), Err(STATUS_BOUNDS));
        assert_eq!(validate_fill_range(4080, 32, 4096), Err(STATUS_BOUNDS));
    }
}
