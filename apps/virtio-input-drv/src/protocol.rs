// SPDX-License-Identifier: Apache-2.0
//! Pure VirtIO 1.2 §5.8 (`virtio-input`, `0x1af4:0x1052`) constants, 1-page
//! split-virtqueue DMA layout math, `VirtioInputEvent` packing, and 64-byte
//! `[u64; 8]` IPC wire codecs.

use rustic_sdk::abi::runtime;

/// PCI Vendor ID for VirtIO devices.
pub const VIRTIO_VENDOR_ID: u16 = 0x1af4;
/// Modern VirtIO 1.0+ PCI Device ID for `virtio-input` (`0x1040 + 18`).
pub const VIRTIO_INPUT_DEVICE_ID: u16 = 0x1052;
/// Maximum VirtIO input devices claimed simultaneously (e.g. keyboard + tablet + mouse).
pub const MAX_DEVICES: usize = 4;
/// Maximum PCI match index scanned while probing for VirtIO input devices.
pub const MAX_PCI_SCAN_INDEX: u64 = 8;
/// Ring buffer capacity for queued hardware input events.
pub const MAX_EVENT_QUEUE: usize = 128;
/// Maximum packed events returned in one `INPUT_OP_POLL` 64-byte IPC reply.
pub const MAX_POLL_EVENTS: usize = 6;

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

/// VirtIO 1.2 §5.8.4 `virtio_input_config` register offsets (`VIRTIO_PCI_CAP_DEVICE_CFG`).
pub const INPUT_CFG_SELECT: usize = 0x00;
pub const INPUT_CFG_SUBSEL: usize = 0x01;
pub const INPUT_CFG_SIZE: usize = 0x02;
pub const INPUT_CFG_DATA: usize = 0x08;
pub const INPUT_CFG_MIN_LEN: u32 = 16;

/// VirtIO 1.2 §5.8.4 `virtio_input_config_select` values.
pub const VIRTIO_INPUT_CFG_UNSET: u8 = 0x00;
pub const VIRTIO_INPUT_CFG_EV_BITS: u8 = 0x11;

/// Linux evdev event types queried via `VIRTIO_INPUT_CFG_EV_BITS`.
pub const EV_KEY: u8 = 1;
pub const EV_REL: u8 = 2;
pub const EV_ABS: u8 = 3;

/// Split-virtqueue descriptor & available ring flags.
pub const VRING_DESC_F_WRITE: u16 = 2;
pub const VRING_AVAIL_F_NO_INTERRUPT: u16 = 1;

/// VirtIO input `eventq` virtqueue index (Queue 0).
pub const QUEUE_EVENT: u16 = 0;

/// Single-page (4096 B) DMA layout per claimed input device:
/// - `0..256`: descriptor table (16 × 16 B)
/// - `256..294`: available ring (6 + 16 × 2 B)
/// - `1024..1158`: used ring (6 + 16 × 8 B)
/// - `2048..2176`: 16 × 8-byte `VirtioInputEvent` RX slots
pub const PAGE_BYTES: usize = 4096;
pub const QUEUE_SIZE: u16 = 16;
pub const DMA_PAGES: u64 = 1;
pub const DMA_BYTES: usize = (DMA_PAGES as usize) * PAGE_BYTES;
pub const EVENT_BUF_OFFSET: usize = 2048;
pub const EVENT_SIZE: usize = 8;

/// IPC wire opcodes (64-byte `[u64; 8]` little-endian messages).
pub const INPUT_OP_INFO: u64 = 2;
pub const INPUT_OP_POLL: u64 = 3;
pub const INPUT_OP_EXIT: u64 = 4;

/// IPC reply status codes (word 0 of reply payload).
pub const STATUS_OK: u64 = 0;
pub const STATUS_INVALID: u64 = 1;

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

/// 8-byte little-endian VirtIO input event (`struct virtio_input_event`, VirtIO 1.2 §5.8.6).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioInputEvent {
    pub ev_type: u16,
    pub code: u16,
    pub value: u32,
}

impl VirtioInputEvent {
    pub const fn new(ev_type: u16, code: u16, value: u32) -> Self {
        Self {
            ev_type,
            code,
            value,
        }
    }

    /// Packs this event into a single 64-bit IPC/DMA word matching the little-endian wire layout.
    pub const fn pack_u64(self) -> u64 {
        (self.ev_type as u64) | ((self.code as u64) << 16) | ((self.value as u64) << 32)
    }

    /// Unpacks a 64-bit little-endian wire word into a [`VirtioInputEvent`].
    pub const fn unpack_u64(raw: u64) -> Self {
        Self {
            ev_type: (raw & 0xffff) as u16,
            code: ((raw >> 16) & 0xffff) as u16,
            value: (raw >> 32) as u32,
        }
    }
}

/// One split-virtqueue descriptor entry (`struct virtq_desc`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Descriptor {
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

/// Byte layout of one split virtqueue inside a single 4096-byte DMA page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueueLayout {
    pub desc_offset: usize,
    pub avail_offset: usize,
    pub used_offset: usize,
    pub size: u16,
}

impl QueueLayout {
    /// Constructs a validated split-virtqueue layout for `size` (power of 2 in `1..=QUEUE_SIZE`).
    pub const fn for_size(size: u16) -> Option<Self> {
        if size == 0 || size > QUEUE_SIZE || !size.is_power_of_two() {
            return None;
        }
        Some(Self {
            desc_offset: 0,
            avail_offset: 256,
            used_offset: 1024,
            size,
        })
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

/// Chooses the largest power-of-two queue size in `1..=QUEUE_SIZE` supported by `max_queue`.
pub const fn select_queue_size(max_queue: u16) -> Option<u16> {
    if max_queue >= 16 {
        Some(16)
    } else if max_queue >= 8 {
        Some(8)
    } else if max_queue >= 4 {
        Some(4)
    } else if max_queue >= 2 {
        Some(2)
    } else if max_queue >= 1 {
        Some(1)
    } else {
        None
    }
}

/// Returns the DMA byte offset of RX event slot `slot` (`2048 + slot * 8`) within the 4096-byte page.
pub const fn event_slot_offset(slot: u16, queue_size: u16) -> Option<usize> {
    if queue_size == 0 || queue_size > QUEUE_SIZE || slot >= queue_size {
        return None;
    }
    Some(EVENT_BUF_OFFSET + (slot as usize) * EVENT_SIZE)
}

/// Validates modern VirtIO 1.0 `virtio-input` feature pages and returns `(drv_lo, drv_hi)`.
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

/// Builds a device-writable 8-byte `VirtioInputEvent` receive descriptor for `slot`.
pub fn build_event_descriptor(
    dma_phys: u64,
    slot: u16,
    queue_size: u16,
) -> Result<Descriptor, ProtocolError> {
    let offset = event_slot_offset(slot, queue_size).ok_or(ProtocolError::Bounds)?;
    let addr = dma_phys
        .checked_add(offset as u64)
        .ok_or(ProtocolError::Overflow)?;
    if addr.checked_add(EVENT_SIZE as u64).is_none() {
        return Err(ProtocolError::Overflow);
    }
    Ok(Descriptor {
        addr,
        len: EVENT_SIZE as u32,
        flags: VRING_DESC_F_WRITE,
        next: 0,
    })
}

/// Validates and computes the BAR byte offset of `eventq`'s modern `NOTIFY_CFG` doorbell.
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

/// Decoded 64-byte IPC client request to `virtio-input-drv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    /// Queries `[STATUS_OK, device_count, keyboard_count, pointer_count, 0, 0, 0, 0]`.
    Info,
    /// Polls devices and drains up to 6 queued [`VirtioInputEvent`]s.
    Poll,
    /// Resets all VirtIO input devices, releases claims, and exits `0`.
    Exit,
}

impl Request {
    pub fn encode(self) -> [u8; 64] {
        let op = match self {
            Self::Info => INPUT_OP_INFO,
            Self::Poll => INPUT_OP_POLL,
            Self::Exit => INPUT_OP_EXIT,
        };
        runtime::encode([op, 0, 0, 0, 0, 0, 0, 0])
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let words = runtime::decode(bytes).map_err(|_| ProtocolError::Size)?;
        let request = match words[0] {
            INPUT_OP_INFO => Self::Info,
            INPUT_OP_POLL => Self::Poll,
            INPUT_OP_EXIT => Self::Exit,
            _ => return Err(ProtocolError::Invalid),
        };
        if words[1..].iter().any(|&w| w != 0) {
            return Err(ProtocolError::Invalid);
        }
        Ok(request)
    }
}

/// Decoded 64-byte IPC reply from `virtio-input-drv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    pub words: [u64; 8],
}

impl Reply {
    pub const fn ok() -> Self {
        Self {
            words: [STATUS_OK, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    pub const fn error(status: u64) -> Self {
        Self {
            words: [status, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    pub const fn info(device_count: u64, keyboard_count: u64, pointer_count: u64) -> Self {
        Self {
            words: [
                STATUS_OK,
                device_count,
                keyboard_count,
                pointer_count,
                0,
                0,
                0,
                0,
            ],
        }
    }

    /// Encodes up to `MAX_POLL_EVENTS` (6) input events into `[0, count, ev0..ev5]`.
    pub fn events(events: &[VirtioInputEvent]) -> Self {
        let count = events.len().min(MAX_POLL_EVENTS);
        let mut words = [0u64; 8];
        words[0] = STATUS_OK;
        words[1] = count as u64;
        for (slot, ev) in words[2..2 + count].iter_mut().zip(events.iter()) {
            *slot = ev.pack_u64();
        }
        Self { words }
    }

    pub fn encode(self) -> [u8; 64] {
        runtime::encode(self.words)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let words = runtime::decode(bytes).map_err(|_| ProtocolError::Size)?;
        Ok(Self { words })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_pack_unpack_round_trip() {
        let samples = [
            VirtioInputEvent::new(0, 0, 0),
            VirtioInputEvent::new(1, 30, 1),
            VirtioInputEvent::new(1, 0x110, 1),
            VirtioInputEvent::new(3, 0, 16_384),
            VirtioInputEvent::new(2, 1, (-15i32) as u32),
            VirtioInputEvent::new(u16::MAX, u16::MAX, u32::MAX),
        ];
        for ev in samples {
            let packed = ev.pack_u64();
            assert_eq!(VirtioInputEvent::unpack_u64(packed), ev);
            let mut raw = [0u8; 8];
            raw[0..2].copy_from_slice(&ev.ev_type.to_le_bytes());
            raw[2..4].copy_from_slice(&ev.code.to_le_bytes());
            raw[4..8].copy_from_slice(&ev.value.to_le_bytes());
            assert_eq!(packed, u64::from_le_bytes(raw));
        }
    }

    #[test]
    fn queue_layout_alignment_and_single_page_bounds() {
        assert_eq!(select_queue_size(0), None);
        assert_eq!(select_queue_size(1), Some(1));
        assert_eq!(select_queue_size(3), Some(2));
        assert_eq!(select_queue_size(8), Some(8));
        assert_eq!(select_queue_size(16), Some(16));
        assert_eq!(select_queue_size(64), Some(16));

        assert_eq!(QueueLayout::for_size(0), None);
        assert_eq!(QueueLayout::for_size(3), None);
        assert_eq!(QueueLayout::for_size(32), None);

        let layout = QueueLayout::for_size(QUEUE_SIZE).unwrap();
        assert!(layout.desc_offset.is_multiple_of(16));
        assert!(layout.avail_offset.is_multiple_of(2));
        assert!(layout.used_offset.is_multiple_of(4));
        assert!(layout.desc_offset + (QUEUE_SIZE as usize) * 16 <= layout.avail_offset);
        assert!(layout.avail_offset + 4 + (QUEUE_SIZE as usize) * 2 + 2 <= layout.used_offset);
        assert!(layout.used_offset + 4 + (QUEUE_SIZE as usize) * 8 + 2 <= EVENT_BUF_OFFSET);
        assert!(EVENT_BUF_OFFSET + (QUEUE_SIZE as usize) * EVENT_SIZE <= DMA_BYTES);
        assert!(EVENT_BUF_OFFSET.is_multiple_of(8));

        assert_eq!(layout.desc_offset(0), Some(0));
        assert_eq!(layout.desc_offset(15), Some(240));
        assert_eq!(layout.desc_offset(16), None);

        assert_eq!(event_slot_offset(0, QUEUE_SIZE), Some(2048));
        assert_eq!(event_slot_offset(15, QUEUE_SIZE), Some(2168));
        assert_eq!(event_slot_offset(16, QUEUE_SIZE), None);

        let desc = build_event_descriptor(0x0040_0000, 3, QUEUE_SIZE).unwrap();
        assert_eq!(desc.addr, 0x0040_0000 + 2048 + 24);
        assert_eq!(desc.len, 8);
        assert_eq!(desc.flags, VRING_DESC_F_WRITE);
        assert_eq!(
            build_event_descriptor(0x0040_0000, 16, QUEUE_SIZE),
            Err(ProtocolError::Bounds)
        );
        assert_eq!(
            build_event_descriptor(u64::MAX - 4, 0, QUEUE_SIZE),
            Err(ProtocolError::Overflow)
        );

        assert_eq!(negotiate_features(0, 1), Ok((0, 1)));
        assert_eq!(negotiate_features(0, 0), Err(FeatureError::MissingVersion1));
        assert_eq!(
            notify_doorbell_offset(0x3000, 0x1000, 4, 0, 0x4000),
            Ok(0x3000)
        );
        assert_eq!(
            notify_doorbell_offset(0x3001, 0x1000, 4, 0, 0x4000),
            Err(ProtocolError::Bounds)
        );
    }

    #[test]
    fn ipc_request_and_reply_round_trip() {
        for req in [Request::Info, Request::Poll, Request::Exit] {
            assert_eq!(Request::decode(&req.encode()), Ok(req));
        }

        // Reject bad length, unknown op, and non-zero trailing words.
        assert_eq!(Request::decode(&[0u8; 63]), Err(ProtocolError::Size));
        assert_eq!(Request::decode(&[0u8; 64]), Err(ProtocolError::Invalid));
        let mut padded = Request::Poll.encode();
        padded[8] = 1;
        assert_eq!(Request::decode(&padded), Err(ProtocolError::Invalid));

        let info = Reply::info(2, 1, 1);
        assert_eq!(Reply::decode(&info.encode()), Ok(info));
        assert_eq!(info.words, [STATUS_OK, 2, 1, 1, 0, 0, 0, 0]);

        let batch = [
            VirtioInputEvent::new(3, 0, 1000),
            VirtioInputEvent::new(3, 1, 2000),
            VirtioInputEvent::new(0, 0, 0),
        ];
        let polled = Reply::events(&batch);
        assert_eq!(Reply::decode(&polled.encode()), Ok(polled));
        assert_eq!(polled.words[0], STATUS_OK);
        assert_eq!(polled.words[1], 3);
        assert_eq!(VirtioInputEvent::unpack_u64(polled.words[2]), batch[0]);
        assert_eq!(VirtioInputEvent::unpack_u64(polled.words[3]), batch[1]);
        assert_eq!(VirtioInputEvent::unpack_u64(polled.words[4]), batch[2]);
        assert_eq!(polled.words[5..], [0, 0, 0]);

        // Truncates cleanly to MAX_POLL_EVENTS (6) if more are supplied.
        let seven = [VirtioInputEvent::new(1, 30, 1); 7];
        let capped = Reply::events(&seven);
        assert_eq!(capped.words[1], 6);

        let err = Reply::error(STATUS_INVALID);
        assert_eq!(Reply::decode(&err.encode()), Ok(err));
        assert_eq!(Reply::decode(&[0u8; 63]), Err(ProtocolError::Size));
    }
}
