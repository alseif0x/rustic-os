// SPDX-License-Identifier: Apache-2.0
//! Pure modern VirtIO 1.0 `virtio-net` (`0x1af4:0x1041`) constants, 16-page
//! split-virtqueue DMA layout math, feature negotiation, MAC packing, and 64-byte
//! IPC wire codec.

use rustic_sdk::abi::runtime;

/// PCI Vendor ID for VirtIO devices.
pub const VIRTIO_VENDOR_ID: u16 = 0x1af4;
/// Modern (non-transitional) VirtIO 1.0 PCI Device ID for `virtio-net` (`0x1040 + 1`).
pub const VIRTIO_NET_MODERN_DEVICE_ID: u16 = 0x1041;
/// Maximum PCI match index scanned while probing for `virtio-net`.
pub const MAX_PCI_SCAN_INDEX: u64 = 8;

/// VirtIO 1.0 status register bits (`COMMON_DEVICE_STATUS`).
pub const STATUS_RESET: u8 = 0;
pub const STATUS_ACKNOWLEDGE: u8 = 1;
pub const STATUS_DRIVER: u8 = 2;
pub const STATUS_DRIVER_OK: u8 = 4;
pub const STATUS_FEATURES_OK: u8 = 8;
pub const STATUS_FAILED: u8 = 128;

/// VirtIO 1.0 `virtio-net` feature bits.
pub const VIRTIO_NET_F_MAC: u64 = 1 << 5;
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

/// VirtIO 1.0 Network Device Configuration register offsets (`VIRTIO_PCI_CAP_DEVICE_CFG`).
pub const NET_CFG_MAC_OFFSET: usize = 0x00;
pub const NET_CFG_MIN_LEN: u32 = 0x06;

/// Split-virtqueue descriptor & available ring flags.
pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;
pub const VRING_AVAIL_F_NO_INTERRUPT: u16 = 1;

/// VirtIO 1.0 `virtio-net` queue indices (Section 5.1.2).
pub const QUEUE_RX: u16 = 0;
pub const QUEUE_TX: u16 = 1;

/// Modern VirtIO 1.0 `struct virtio_net_hdr` byte length (`num_buffers` always present).
pub const VIRTIO_NET_HDR_LEN: usize = 12;
/// Standard Ethernet II MTU and raw frame bounds (excluding 4-byte FCS).
pub const ETH_MTU: u64 = 1500;
pub const MIN_ETH_FRAME_BYTES: usize = 14;
pub const MAX_ETH_FRAME_BYTES: usize = 1514;
/// Maximum queued received Ethernet frames inside the driver.
pub const MAX_RX_FRAMES: usize = 64;

/// Contiguous 16-page (64 KiB) DMA layout:
/// - Page 0: Queue 0 (RX) split virtqueue
/// - Page 1: Queue 1 (TX) split virtqueue
/// - Page 2: 4 KiB TX staging buffer (12-byte `virtio_net_hdr` + frame up to 1514B)
/// - Pages 8..16: 16 pre-posted 2048B RX slots (`16 * 2048 = 32_768` bytes)
pub const PAGE_BYTES: usize = 4096;
pub const QUEUE_SIZE: u16 = 16;
pub const DMA_PAGES: u64 = 16;
pub const DMA_BYTES: usize = (DMA_PAGES as usize) * PAGE_BYTES;

pub const RX_QUEUE_LAYOUT: QueueLayout = QueueLayout::at_page(0, QUEUE_SIZE);
pub const TX_QUEUE_LAYOUT: QueueLayout = QueueLayout::at_page(1, QUEUE_SIZE);

pub const TX_BUF_OFFSET: usize = 2 * PAGE_BYTES;
pub const TX_BUF_BYTES: usize = PAGE_BYTES;

pub const RX_BUF_OFFSET: usize = 8 * PAGE_BYTES;
pub const RX_SLOT_COUNT: usize = QUEUE_SIZE as usize;
pub const RX_SLOT_BYTES: usize = 2048;

/// IPC wire opcodes (64-byte `[u64; 8]` little-endian messages).
pub const OP_ATTACH_VMO: u64 = 1;
pub const OP_INFO: u64 = 2;
pub const OP_SEND_FRAME: u64 = 3;
pub const OP_RECV_FRAME: u64 = 4;
pub const OP_EXIT: u64 = 5;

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
    MissingMac,
}

/// Snapshot of Ethernet NIC metadata returned by `OP_INFO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetInfo {
    pub mac: [u8; 6],
    pub mtu: u64,
}

/// Packs a 6-byte Ethernet MAC address into a little-endian `u64` (`mac[0]` in bits `0..8`).
pub const fn pack_mac(mac: [u8; 6]) -> u64 {
    u64::from_le_bytes([mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], 0, 0])
}

/// Unpacks a 6-byte Ethernet MAC address from the canonical `u64` wire representation.
pub const fn unpack_mac(packed: u64) -> [u8; 6] {
    let bytes = packed.to_le_bytes();
    [bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]]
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

/// Computes the byte offset of pre-posted RX slot `slot` (`0..16`) inside the DMA buffer.
pub const fn rx_slot_offset(slot: u16) -> Option<usize> {
    if (slot as usize) >= RX_SLOT_COUNT {
        return None;
    }
    Some(RX_BUF_OFFSET + (slot as usize) * RX_SLOT_BYTES)
}

/// Builds a device-writable RX descriptor for `slot` (`2048` bytes, holding 12B hdr + frame).
pub fn build_rx_descriptor(dma_phys: u64, slot: u16) -> Result<Descriptor, ProtocolError> {
    let off = rx_slot_offset(slot).ok_or(ProtocolError::Bounds)?;
    let addr = dma_phys
        .checked_add(off as u64)
        .ok_or(ProtocolError::Overflow)?;
    if addr.checked_add(RX_SLOT_BYTES as u64).is_none() {
        return Err(ProtocolError::Overflow);
    }
    Ok(Descriptor {
        addr,
        len: RX_SLOT_BYTES as u32,
        flags: VRING_DESC_F_WRITE,
        next: 0,
    })
}

/// Builds a device-readable TX descriptor covering the 12-byte `virtio_net_hdr` + `frame_len`.
pub fn build_tx_descriptor(dma_phys: u64, frame_len: usize) -> Result<Descriptor, ProtocolError> {
    if !(MIN_ETH_FRAME_BYTES..=MAX_ETH_FRAME_BYTES).contains(&frame_len) {
        return Err(ProtocolError::Bounds);
    }
    let total_len = VIRTIO_NET_HDR_LEN + frame_len;
    if total_len > TX_BUF_BYTES {
        return Err(ProtocolError::Bounds);
    }
    let addr = dma_phys
        .checked_add(TX_BUF_OFFSET as u64)
        .ok_or(ProtocolError::Overflow)?;
    if addr.checked_add(total_len as u64).is_none() {
        return Err(ProtocolError::Overflow);
    }
    Ok(Descriptor {
        addr,
        len: total_len as u32,
        flags: 0,
        next: 0,
    })
}

/// Validates modern VirtIO 1.0 `virtio-net` feature pages (`VIRTIO_F_VERSION_1 | VIRTIO_NET_F_MAC`).
pub const fn negotiate_features(
    device_lo: u32,
    device_hi: u32,
) -> Result<(u32, u32), FeatureError> {
    let features = (device_lo as u64) | ((device_hi as u64) << 32);
    if features & VIRTIO_F_VERSION_1 == 0 {
        return Err(FeatureError::MissingVersion1);
    }
    if features & VIRTIO_NET_F_MAC == 0 {
        return Err(FeatureError::MissingMac);
    }
    Ok((VIRTIO_NET_F_MAC as u32, (VIRTIO_F_VERSION_1 >> 32) as u32))
}

/// Validates and computes the BAR byte offset of one queue's modern `NOTIFY_CFG` doorbell.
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

/// Decoded 64-byte IPC client request to `virtio-net-drv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// Attaches a shared VMO (`bytes == 0` uses the full mapped VMO length).
    AttachVmo { handle: u64, bytes: u64 },
    /// Queries `[STATUS_OK, mac_packed_u64, mtu (1500), 0..]`.
    Info,
    /// Transmits an Ethernet II frame (`len` in `14..=1514`) from the attached VMO.
    SendFrame { vmo_offset: u64, len: u64 },
    /// Receives one Ethernet II frame into `[vmo_offset .. vmo_offset + max_len]`,
    /// waiting up to `timeout_ticks` (`0` frame_len returned on timeout).
    RecvFrame {
        vmo_offset: u64,
        max_len: u64,
        timeout_ticks: u64,
    },
    /// Resets the device, releases PCIe claim, cleans up VMO, and exits `0`.
    Exit,
}

impl Request {
    pub fn encode(self) -> [u8; 64] {
        let words = match self {
            Self::AttachVmo { handle, bytes } => [OP_ATTACH_VMO, handle, bytes, 0, 0, 0, 0, 0],
            Self::Info => [OP_INFO, 0, 0, 0, 0, 0, 0, 0],
            Self::SendFrame { vmo_offset, len } => [OP_SEND_FRAME, vmo_offset, len, 0, 0, 0, 0, 0],
            Self::RecvFrame {
                vmo_offset,
                max_len,
                timeout_ticks,
            } => [
                OP_RECV_FRAME,
                vmo_offset,
                max_len,
                timeout_ticks,
                0,
                0,
                0,
                0,
            ],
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
            OP_SEND_FRAME => (
                Self::SendFrame {
                    vmo_offset: words[1],
                    len: words[2],
                },
                3,
            ),
            OP_RECV_FRAME => (
                Self::RecvFrame {
                    vmo_offset: words[1],
                    max_len: words[2],
                    timeout_ticks: words[3],
                },
                4,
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

/// Decoded 64-byte IPC reply from `virtio-net-drv`.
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

    pub const fn info(mac: [u8; 6], mtu: u64) -> Self {
        Self {
            status: STATUS_OK,
            w1: pack_mac(mac),
            w2: mtu,
            w3: 0,
            w4: 0,
        }
    }

    pub const fn sent(frame_len: u64) -> Self {
        Self {
            status: STATUS_OK,
            w1: frame_len,
            w2: 0,
            w3: 0,
            w4: 0,
        }
    }

    pub const fn received(frame_len: u64) -> Self {
        Self {
            status: STATUS_OK,
            w1: frame_len,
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

/// Validates an outbound Ethernet frame VMO slice (`len` in `14..=1514` and within `vmo_bytes`).
pub fn validate_send_range(
    vmo_offset: u64,
    len: u64,
    vmo_bytes: usize,
) -> Result<(usize, usize), u64> {
    let start = usize::try_from(vmo_offset).map_err(|_| STATUS_BOUNDS)?;
    let count = usize::try_from(len).map_err(|_| STATUS_BOUNDS)?;
    if !(MIN_ETH_FRAME_BYTES..=MAX_ETH_FRAME_BYTES).contains(&count) {
        return Err(STATUS_BOUNDS);
    }
    let end = start.checked_add(count).ok_or(STATUS_BOUNDS)?;
    if end > vmo_bytes {
        return Err(STATUS_BOUNDS);
    }
    Ok((start, count))
}

/// Validates an inbound receive VMO range `[vmo_offset .. vmo_offset + max_len]`.
pub fn validate_recv_range(
    vmo_offset: u64,
    max_len: u64,
    vmo_bytes: usize,
) -> Result<(usize, usize), u64> {
    let start = usize::try_from(vmo_offset).map_err(|_| STATUS_BOUNDS)?;
    let count = usize::try_from(max_len).map_err(|_| STATUS_BOUNDS)?;
    if count == 0 {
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
    fn wire_codec_mac_packing_and_rejection() {
        let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        let packed = pack_mac(mac);
        assert_eq!(unpack_mac(packed), mac);
        assert_eq!(packed >> 48, 0);

        let requests = [
            Request::AttachVmo {
                handle: 0x0200_0001,
                bytes: 0,
            },
            Request::AttachVmo {
                handle: 0x0200_0002,
                bytes: 16_384,
            },
            Request::Info,
            Request::SendFrame {
                vmo_offset: 0,
                len: 60,
            },
            Request::RecvFrame {
                vmo_offset: 2048,
                max_len: 1514,
                timeout_ticks: 50,
            },
            Request::Exit,
        ];
        for req in requests {
            assert_eq!(Request::decode(&req.encode()), Ok(req));
        }

        let info = Reply::info(mac, ETH_MTU);
        assert_eq!(Reply::decode(&info.encode()), Ok(info));
        assert_eq!(info.status, STATUS_OK);
        assert_eq!(unpack_mac(info.w1), mac);
        assert_eq!(info.w2, 1500);

        let sent = Reply::sent(64);
        assert_eq!(Reply::decode(&sent.encode()), Ok(sent));
        assert_eq!(sent.w1, 64);

        let recvd = Reply::received(0);
        assert_eq!(Reply::decode(&recvd.encode()), Ok(recvd));
        assert_eq!(recvd.w1, 0);

        // Reject bad lengths, unknown op, zero handle, and non-zero trailing words.
        assert_eq!(Request::decode(&[0u8; 63]), Err(ProtocolError::Size));
        assert_eq!(Request::decode(&[0u8; 64]), Err(ProtocolError::Invalid));
        let zero_handle = runtime::encode([OP_ATTACH_VMO, 0, 4096, 0, 0, 0, 0, 0]);
        assert_eq!(Request::decode(&zero_handle), Err(ProtocolError::Invalid));
        let mut padded_req = Request::Exit.encode();
        padded_req[16] = 1;
        assert_eq!(Request::decode(&padded_req), Err(ProtocolError::Invalid));
        let mut padded_reply = Reply::ok().encode();
        padded_reply[48] = 9;
        assert_eq!(Reply::decode(&padded_reply), Err(ProtocolError::Invalid));
    }

    #[test]
    fn dma_layout_feature_negotiation_and_bounds() {
        assert_eq!(
            negotiate_features(VIRTIO_NET_F_MAC as u32 | 0x0001_8000, 1),
            Ok((VIRTIO_NET_F_MAC as u32, 1))
        );
        assert_eq!(
            negotiate_features(VIRTIO_NET_F_MAC as u32, 0),
            Err(FeatureError::MissingVersion1)
        );
        assert_eq!(negotiate_features(0, 1), Err(FeatureError::MissingMac));

        for (page, q) in [RX_QUEUE_LAYOUT, TX_QUEUE_LAYOUT].iter().enumerate() {
            assert_eq!(q.desc_offset, page * PAGE_BYTES);
            assert!(q.desc_offset.is_multiple_of(16));
            assert!(q.avail_offset.is_multiple_of(2));
            assert!(q.used_offset.is_multiple_of(4));
            assert!(q.desc_offset + (q.size as usize) * 16 <= q.avail_offset);
            assert!(q.avail_offset + 4 + (q.size as usize) * 2 + 2 <= q.used_offset);
            assert!(q.used_offset + 4 + (q.size as usize) * 8 + 2 <= (page + 1) * PAGE_BYTES);
        }
        const {
            assert!(TX_BUF_OFFSET + TX_BUF_BYTES <= RX_BUF_OFFSET);
            assert!(RX_BUF_OFFSET + RX_SLOT_COUNT * RX_SLOT_BYTES == DMA_BYTES);
            assert!(VIRTIO_NET_HDR_LEN + MAX_ETH_FRAME_BYTES <= RX_SLOT_BYTES);
            assert!(VIRTIO_NET_HDR_LEN + MAX_ETH_FRAME_BYTES <= TX_BUF_BYTES);
        }
        for slot in 0..QUEUE_SIZE {
            let off = rx_slot_offset(slot).unwrap();
            assert!(off.is_multiple_of(8));
            assert!(off + RX_SLOT_BYTES <= DMA_BYTES);
        }
        assert_eq!(rx_slot_offset(QUEUE_SIZE), None);

        let rx0 = build_rx_descriptor(0x0040_0000, 0).unwrap();
        assert_eq!(rx0.addr, 0x0040_0000 + RX_BUF_OFFSET as u64);
        assert_eq!(rx0.len, RX_SLOT_BYTES as u32);
        assert_eq!(rx0.flags, VRING_DESC_F_WRITE);

        let tx = build_tx_descriptor(0x0040_0000, 60).unwrap();
        assert_eq!(tx.addr, 0x0040_0000 + TX_BUF_OFFSET as u64);
        assert_eq!(tx.len, (VIRTIO_NET_HDR_LEN + 60) as u32);
        assert_eq!(tx.flags, 0);
        assert_eq!(
            build_tx_descriptor(0x0040_0000, 13),
            Err(ProtocolError::Bounds)
        );
        assert_eq!(
            build_tx_descriptor(0x0040_0000, 1515),
            Err(ProtocolError::Bounds)
        );

        assert_eq!(
            notify_doorbell_offset(0x3000, 0x1000, 4, 1, 0x4000),
            Ok(0x3004)
        );
        assert_eq!(
            notify_doorbell_offset(0x3000, 4, 4, 1, 0x4000),
            Err(ProtocolError::Bounds)
        );

        assert_eq!(validate_send_range(0, 14, 4096), Ok((0, 14)));
        assert_eq!(validate_send_range(0, 1514, 4096), Ok((0, 1514)));
        assert_eq!(validate_send_range(0, 13, 4096), Err(STATUS_BOUNDS));
        assert_eq!(validate_send_range(0, 1515, 4096), Err(STATUS_BOUNDS));
        assert_eq!(validate_send_range(4000, 100, 4096), Err(STATUS_BOUNDS));
        assert_eq!(validate_recv_range(0, 1514, 4096), Ok((0, 1514)));
        assert_eq!(validate_recv_range(0, 0, 4096), Err(STATUS_BOUNDS));
    }
}
