// SPDX-License-Identifier: Apache-2.0
//! Pure modern VirtIO 1.0 host<->guest stream protocol (`virtio-vsock` and
//! `virtio-serial`), 16-page split-virtqueue DMA layout math, 44-byte
//! `virtio_vsock_hdr` + credit state machine, and 64-byte IPC wire codec.
//!
//! Supported modern VirtIO 1.0 PCI MMIO transports:
//! 1. `0x1af4:0x1053` (`virtio-vsock`, Section 5.10): negotiates
//!    `VIRTIO_F_VERSION_1` (plus `VIRTIO_VSOCK_F_STREAM` if offered), reads
//!    64-bit `guest_cid` from `DEVICE_CFG`, uses Queue 0 (RX), Queue 1 (TX),
//!    and Queue 2 (EVENT) with the 44-byte `virtio_vsock_hdr` stream protocol.
//! 2. `0x1af4:0x1043` (`virtio-serial` / `virtio-console`, Section 5.3):
//!    negotiates `VIRTIO_F_VERSION_1` only (leaving `VIRTIO_CONSOLE_F_MULTIPORT`
//!    disabled) so Port 0 maps directly to Queue 0 (RX) and Queue 1 (TX) without
//!    control-queue framing. Recommended QEMU invocation for unprivileged CI:
//!    `-device virtio-serial-pci,max_ports=1,disable-legacy=on,disable-modern=off,vectors=0`
//!    `-device virtserialport,chardev=mcp0,nr=0`.

use rustic_sdk::abi::runtime;

/// PCI Vendor ID for VirtIO devices.
pub const VIRTIO_VENDOR_ID: u16 = 0x1af4;
/// Modern (non-transitional) VirtIO 1.0 PCI Device ID for `virtio-vsock` (`0x1040 + 19`).
pub const VIRTIO_VSOCK_MODERN_DEVICE_ID: u16 = 0x1053;
/// Modern (non-transitional) VirtIO 1.0 PCI Device ID for `virtio-console`/`virtio-serial` (`0x1040 + 3`).
pub const VIRTIO_CONSOLE_MODERN_DEVICE_ID: u16 = 0x1043;
/// Maximum PCI match index scanned per device ID.
pub const MAX_PCI_SCAN_INDEX: u64 = 8;

/// VirtIO 1.0 status register bits (`COMMON_DEVICE_STATUS`).
pub const STATUS_RESET: u8 = 0;
pub const STATUS_ACKNOWLEDGE: u8 = 1;
pub const STATUS_DRIVER: u8 = 2;
pub const STATUS_DRIVER_OK: u8 = 4;
pub const STATUS_FEATURES_OK: u8 = 8;
pub const STATUS_FAILED: u8 = 128;

/// VirtIO 1.0 feature bits.
pub const VIRTIO_VSOCK_F_STREAM: u64 = 1 << 0;
pub const VIRTIO_CONSOLE_F_SIZE: u64 = 1 << 0;
pub const VIRTIO_CONSOLE_F_MULTIPORT: u64 = 1 << 1;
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

/// VirtIO 1.0 Socket Device Configuration register offsets (`VIRTIO_PCI_CAP_DEVICE_CFG`).
pub const VSOCK_CFG_GUEST_CID_LO: usize = 0x00;
pub const VSOCK_CFG_GUEST_CID_HI: usize = 0x04;
pub const VSOCK_CFG_MIN_LEN: u32 = 0x08;

/// Split-virtqueue descriptor & available ring flags.
pub const VRING_DESC_F_NEXT: u16 = 1;
pub const VRING_DESC_F_WRITE: u16 = 2;
pub const VRING_AVAIL_F_NO_INTERRUPT: u16 = 1;

/// Virtqueue indices shared across `virtio-vsock` and single-port `virtio-serial`.
pub const QUEUE_RX: u16 = 0;
pub const QUEUE_TX: u16 = 1;
pub const QUEUE_EVENT: u16 = 2;

/// Contiguous 16-page (64 KiB) DMA layout for 3 split virtqueues + TX/RX buffers.
pub const PAGE_BYTES: usize = 4096;
pub const QUEUE_SIZE: u16 = 16;
pub const DMA_PAGES: u64 = 16;
pub const DMA_BYTES: usize = (DMA_PAGES as usize) * PAGE_BYTES;

/// Page 0..3: per-queue split-virtqueue rings (RX = page 0, TX = page 1, EVENT = page 2).
pub const RX_QUEUE_LAYOUT: QueueLayout = QueueLayout::at_page(0, QUEUE_SIZE);
pub const TX_QUEUE_LAYOUT: QueueLayout = QueueLayout::at_page(1, QUEUE_SIZE);
pub const EVENT_QUEUE_LAYOUT: QueueLayout = QueueLayout::at_page(2, QUEUE_SIZE);

/// Page 2 (+2048): 16 x 8-byte event receive slots for `virtio-vsock` Queue 2.
pub const EVENT_BUF_OFFSET: usize = 2 * PAGE_BYTES + 2048;
pub const EVENT_SLOT_BYTES: usize = 8;

/// Page 3: 4 KiB contiguous TX staging buffer.
pub const TX_BUF_OFFSET: usize = 3 * PAGE_BYTES;
pub const TX_BUF_BYTES: usize = PAGE_BYTES;

/// Pages 4..16: 16 pre-posted RX slot buffers of 3072 bytes each (`16 * 3072 = 49_152` bytes).
pub const RX_BUF_OFFSET: usize = 4 * PAGE_BYTES;
pub const RX_SLOT_COUNT: usize = QUEUE_SIZE as usize;
pub const RX_SLOT_BYTES: usize = 3072;

/// VirtIO 1.0 `virtio-vsock` wire header length and constants (Section 5.10.6).
pub const VSOCK_HDR_LEN: usize = 44;
pub const VIRTIO_VSOCK_TYPE_STREAM: u16 = 1;
pub const VIRTIO_VSOCK_SHUTDOWN_RCV: u32 = 1 << 0;
pub const VIRTIO_VSOCK_SHUTDOWN_SEND: u32 = 1 << 1;
pub const VIRTIO_VSOCK_EVENT_TRANSPORT_RESET: u32 = 0;

/// Well-known CID constants.
pub const VMADDR_CID_HOST: u64 = 2;
pub const MIN_GUEST_CID: u64 = 3;

/// `virtio_vsock_op` wire opcodes.
pub const VSOCK_OP_INVALID: u16 = 0;
pub const VSOCK_OP_REQUEST: u16 = 1;
pub const VSOCK_OP_RESPONSE: u16 = 2;
pub const VSOCK_OP_RST: u16 = 3;
pub const VSOCK_OP_SHUTDOWN: u16 = 4;
pub const VSOCK_OP_RW: u16 = 5;
pub const VSOCK_OP_CREDIT_UPDATE: u16 = 6;
pub const VSOCK_OP_CREDIT_REQUEST: u16 = 7;

/// Maximum payload per single TX descriptor on each transport.
pub const MAX_SERIAL_CHUNK: usize = TX_BUF_BYTES;
pub const MAX_VSOCK_PAYLOAD: usize = TX_BUF_BYTES - VSOCK_HDR_LEN;
/// Maximum internal RX queue buffer budget (also advertised as `vsock` `buf_alloc`).
pub const MAX_RX_BUFFER_BYTES: usize = 65_536;
pub const VSOCK_BUF_ALLOC: u32 = MAX_RX_BUFFER_BYTES as u32;

/// Transport identifiers returned in `OP_INFO` word 1.
pub const TRANSPORT_VSOCK: u64 = 1;
pub const TRANSPORT_SERIAL: u64 = 2;

/// IPC wire opcodes (64-byte `[u64; 8]` little-endian messages).
pub const OP_ATTACH_VMO: u64 = 1;
pub const OP_INFO: u64 = 2;
pub const OP_SEND: u64 = 3;
pub const OP_RECV: u64 = 4;
pub const OP_EXIT: u64 = 5;

/// IPC reply status codes (word 0 of reply payload).
pub const STATUS_OK: u64 = 0;
pub const STATUS_INVALID: u64 = 1;
pub const STATUS_BOUNDS: u64 = 2;
pub const STATUS_IO: u64 = 3;
pub const STATUS_NO_VMO: u64 = 4;
pub const STATUS_NOT_CONNECTED: u64 = 5;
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
    MissingVersion1,
}

/// Active underlying VirtIO 1.0 stream transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportKind {
    Vsock,
    Serial,
}

impl TransportKind {
    pub const fn as_u64(self) -> u64 {
        match self {
            Self::Vsock => TRANSPORT_VSOCK,
            Self::Serial => TRANSPORT_SERIAL,
        }
    }

    pub const fn from_u64(value: u64) -> Option<Self> {
        match value {
            TRANSPORT_VSOCK => Some(Self::Vsock),
            TRANSPORT_SERIAL => Some(Self::Serial),
            _ => None,
        }
    }

    pub const fn max_chunk(self) -> usize {
        match self {
            Self::Vsock => MAX_VSOCK_PAYLOAD,
            Self::Serial => MAX_SERIAL_CHUNK,
        }
    }
}

/// Snapshot of active stream transport properties reported by `OP_INFO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamInfo {
    pub transport: TransportKind,
    pub guest_cid: u64,
    pub max_chunk: u64,
    pub connected: bool,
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

    /// Byte offset of descriptor `index` inside the DMA buffer.
    pub const fn desc_offset(self, index: u16) -> Option<usize> {
        if index >= self.size {
            return None;
        }
        Some(self.desc_offset + (index as usize) * 16)
    }

    /// Byte offset of `avail.flags`.
    pub const fn avail_flags_offset(self) -> usize {
        self.avail_offset
    }

    /// Byte offset of `avail.idx`.
    pub const fn avail_idx_offset(self) -> usize {
        self.avail_offset + 2
    }

    /// Byte offset of `avail.ring[ring_idx % size]`.
    pub const fn avail_ring_offset(self, ring_idx: u16) -> usize {
        self.avail_offset + 4 + ((ring_idx % self.size) as usize) * 2
    }

    /// Byte offset of `used.idx`.
    pub const fn used_idx_offset(self) -> usize {
        self.used_offset + 2
    }

    /// Byte offset of `used.ring[ring_idx % size].id` (`u32`).
    pub const fn used_ring_offset(self, ring_idx: u16) -> usize {
        self.used_offset + 4 + ((ring_idx % self.size) as usize) * 8
    }

    /// Byte offset of `used.ring[ring_idx % size].len` (`u32`).
    pub const fn used_len_offset(self, ring_idx: u16) -> usize {
        self.used_ring_offset(ring_idx) + 4
    }
}

/// Computes the byte offset of pre-posted RX slot `slot` inside the DMA buffer.
pub const fn rx_slot_offset(slot: u16) -> Option<usize> {
    if (slot as usize) >= RX_SLOT_COUNT {
        return None;
    }
    Some(RX_BUF_OFFSET + (slot as usize) * RX_SLOT_BYTES)
}

/// Computes the byte offset of `virtio-vsock` event slot `slot` inside the DMA buffer.
pub const fn event_slot_offset(slot: u16) -> Option<usize> {
    if slot >= QUEUE_SIZE {
        return None;
    }
    Some(EVENT_BUF_OFFSET + (slot as usize) * EVENT_SLOT_BYTES)
}

/// Builds a writable device-inbound RX descriptor for `slot`.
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

/// Builds a writable device-inbound event descriptor for `slot`.
pub fn build_event_descriptor(dma_phys: u64, slot: u16) -> Result<Descriptor, ProtocolError> {
    let off = event_slot_offset(slot).ok_or(ProtocolError::Bounds)?;
    let addr = dma_phys
        .checked_add(off as u64)
        .ok_or(ProtocolError::Overflow)?;
    if addr.checked_add(EVENT_SLOT_BYTES as u64).is_none() {
        return Err(ProtocolError::Overflow);
    }
    Ok(Descriptor {
        addr,
        len: EVENT_SLOT_BYTES as u32,
        flags: VRING_DESC_F_WRITE,
        next: 0,
    })
}

/// Builds a readable device-outbound TX descriptor backed by the TX staging buffer.
pub fn build_tx_descriptor(dma_phys: u64, byte_len: usize) -> Result<Descriptor, ProtocolError> {
    if byte_len == 0 || byte_len > TX_BUF_BYTES {
        return Err(ProtocolError::Bounds);
    }
    let addr = dma_phys
        .checked_add(TX_BUF_OFFSET as u64)
        .ok_or(ProtocolError::Overflow)?;
    if addr.checked_add(byte_len as u64).is_none() {
        return Err(ProtocolError::Overflow);
    }
    Ok(Descriptor {
        addr,
        len: byte_len as u32,
        flags: 0,
        next: 0,
    })
}

/// Validates modern VirtIO 1.0 feature pages for `kind` and returns the
/// `(driver_feature_page0, driver_feature_page1)` pair to acknowledge.
pub const fn negotiate_features(
    kind: TransportKind,
    device_lo: u32,
    device_hi: u32,
) -> Result<(u32, u32), FeatureError> {
    let features = (device_lo as u64) | ((device_hi as u64) << 32);
    if features & VIRTIO_F_VERSION_1 == 0 {
        return Err(FeatureError::MissingVersion1);
    }
    let drv_lo = match kind {
        TransportKind::Vsock => device_lo & (VIRTIO_VSOCK_F_STREAM as u32),
        // Leave VIRTIO_CONSOLE_F_MULTIPORT unaccepted so Port 0 maps directly to
        // Queue 0 (RX) and Queue 1 (TX) without multiport control queues.
        TransportKind::Serial => 0,
    };
    Ok((drv_lo, (VIRTIO_F_VERSION_1 >> 32) as u32))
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

/// Typed `virtio_vsock_op` values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum VsockOp {
    Request = VSOCK_OP_REQUEST,
    Response = VSOCK_OP_RESPONSE,
    Rst = VSOCK_OP_RST,
    Shutdown = VSOCK_OP_SHUTDOWN,
    Rw = VSOCK_OP_RW,
    CreditUpdate = VSOCK_OP_CREDIT_UPDATE,
    CreditRequest = VSOCK_OP_CREDIT_REQUEST,
}

impl VsockOp {
    pub const fn from_raw(raw: u16) -> Option<Self> {
        match raw {
            VSOCK_OP_REQUEST => Some(Self::Request),
            VSOCK_OP_RESPONSE => Some(Self::Response),
            VSOCK_OP_RST => Some(Self::Rst),
            VSOCK_OP_SHUTDOWN => Some(Self::Shutdown),
            VSOCK_OP_RW => Some(Self::Rw),
            VSOCK_OP_CREDIT_UPDATE => Some(Self::CreditUpdate),
            VSOCK_OP_CREDIT_REQUEST => Some(Self::CreditRequest),
            _ => None,
        }
    }

    pub const fn as_raw(self) -> u16 {
        self as u16
    }
}

/// 44-byte VirtIO 1.0 `struct virtio_vsock_hdr` (little-endian).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VsockHeader {
    pub src_cid: u64,
    pub dst_cid: u64,
    pub src_port: u32,
    pub dst_port: u32,
    pub len: u32,
    pub socket_type: u16,
    pub op: u16,
    pub flags: u32,
    pub buf_alloc: u32,
    pub fwd_cnt: u32,
}

impl VsockHeader {
    /// Encodes this header into its canonical 44-byte little-endian wire representation.
    pub fn encode(self) -> [u8; VSOCK_HDR_LEN] {
        let mut out = [0u8; VSOCK_HDR_LEN];
        out[0..8].copy_from_slice(&self.src_cid.to_le_bytes());
        out[8..16].copy_from_slice(&self.dst_cid.to_le_bytes());
        out[16..20].copy_from_slice(&self.src_port.to_le_bytes());
        out[20..24].copy_from_slice(&self.dst_port.to_le_bytes());
        out[24..28].copy_from_slice(&self.len.to_le_bytes());
        out[28..30].copy_from_slice(&self.socket_type.to_le_bytes());
        out[30..32].copy_from_slice(&self.op.to_le_bytes());
        out[32..36].copy_from_slice(&self.flags.to_le_bytes());
        out[36..40].copy_from_slice(&self.buf_alloc.to_le_bytes());
        out[40..44].copy_from_slice(&self.fwd_cnt.to_le_bytes());
        out
    }

    /// Decodes a 44-byte little-endian `virtio_vsock_hdr`.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != VSOCK_HDR_LEN {
            return Err(ProtocolError::Size);
        }
        Ok(Self {
            src_cid: u64::from_le_bytes(bytes[0..8].try_into().map_err(|_| ProtocolError::Size)?),
            dst_cid: u64::from_le_bytes(bytes[8..16].try_into().map_err(|_| ProtocolError::Size)?),
            src_port: u32::from_le_bytes(
                bytes[16..20].try_into().map_err(|_| ProtocolError::Size)?,
            ),
            dst_port: u32::from_le_bytes(
                bytes[20..24].try_into().map_err(|_| ProtocolError::Size)?,
            ),
            len: u32::from_le_bytes(bytes[24..28].try_into().map_err(|_| ProtocolError::Size)?),
            socket_type: u16::from_le_bytes(
                bytes[28..30].try_into().map_err(|_| ProtocolError::Size)?,
            ),
            op: u16::from_le_bytes(bytes[30..32].try_into().map_err(|_| ProtocolError::Size)?),
            flags: u32::from_le_bytes(bytes[32..36].try_into().map_err(|_| ProtocolError::Size)?),
            buf_alloc: u32::from_le_bytes(
                bytes[36..40].try_into().map_err(|_| ProtocolError::Size)?,
            ),
            fwd_cnt: u32::from_le_bytes(bytes[40..44].try_into().map_err(|_| ProtocolError::Size)?),
        })
    }
}

/// Active peer endpoint for a connected `virtio-vsock` STREAM session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VsockPeer {
    pub peer_cid: u64,
    pub peer_port: u32,
    pub local_port: u32,
    pub peer_shutdown_send: bool,
    pub peer_shutdown_recv: bool,
}

/// Action produced by [`VsockState::on_rx`] for the driver to execute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VsockRxAction {
    /// True when the incoming packet's payload bytes should be appended to `rx_buf`.
    pub deliver_payload: bool,
    /// Optional control packet (`OP_RESPONSE`, `OP_CREDIT_UPDATE`, `OP_RST`) to transmit.
    pub reply: Option<VsockHeader>,
    /// True when connection reset/teardown requires clearing any stale RX bytes.
    pub reset_rx_buf: bool,
}

impl VsockRxAction {
    pub const fn ignore() -> Self {
        Self {
            deliver_payload: false,
            reply: None,
            reset_rx_buf: false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VsockTxError {
    NotConnected,
    PeerShutdown,
    NoCredit,
    InvalidLength,
}

/// Passive-listener VirtIO 1.0 `virtio-vsock` STREAM connection and credit state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VsockState {
    guest_cid: u64,
    listen_port: u32,
    buf_alloc: u32,
    fwd_cnt: u32,
    last_fwd_cnt_sent: u32,
    peer_buf_alloc: u32,
    peer_fwd_cnt: u32,
    tx_cnt: u32,
    conn: Option<VsockPeer>,
}

impl VsockState {
    /// Creates a new passive listener for `guest_cid`.
    ///
    /// When `listen_port != 0`, only `OP_REQUEST` packets targeting `listen_port`
    /// are accepted; when `listen_port == 0`, any non-zero `dst_port` is accepted.
    pub const fn new(guest_cid: u64, listen_port: u32, buf_alloc: u32) -> Self {
        Self {
            guest_cid,
            listen_port,
            buf_alloc,
            fwd_cnt: 0,
            last_fwd_cnt_sent: 0,
            peer_buf_alloc: 0,
            peer_fwd_cnt: 0,
            tx_cnt: 0,
            conn: None,
        }
    }

    pub const fn guest_cid(&self) -> u64 {
        self.guest_cid
    }

    pub const fn listen_port(&self) -> u32 {
        self.listen_port
    }

    pub const fn buf_alloc(&self) -> u32 {
        self.buf_alloc
    }

    pub const fn fwd_cnt(&self) -> u32 {
        self.fwd_cnt
    }

    pub const fn tx_cnt(&self) -> u32 {
        self.tx_cnt
    }

    pub const fn is_connected(&self) -> bool {
        self.conn.is_some()
    }

    pub const fn peer(&self) -> Option<VsockPeer> {
        self.conn
    }

    /// Remaining byte credit advertised by the remote peer (VirtIO 1.0 Section 5.10.6.3).
    pub const fn peer_credit(&self) -> u32 {
        if self.conn.is_none() {
            return 0;
        }
        let in_flight = self.tx_cnt.wrapping_sub(self.peer_fwd_cnt);
        self.peer_buf_alloc.saturating_sub(in_flight)
    }

    const fn credit_update_threshold(&self) -> u32 {
        let quarter = self.buf_alloc / 4;
        if quarter == 0 { 1 } else { quarter }
    }

    const fn header_for_peer(&self, peer: VsockPeer, op: u16, len: u32, flags: u32) -> VsockHeader {
        VsockHeader {
            src_cid: self.guest_cid,
            dst_cid: peer.peer_cid,
            src_port: peer.local_port,
            dst_port: peer.peer_port,
            len,
            socket_type: VIRTIO_VSOCK_TYPE_STREAM,
            op,
            flags,
            buf_alloc: self.buf_alloc,
            fwd_cnt: self.fwd_cnt,
        }
    }

    const fn reset_for_header(&self, incoming: VsockHeader) -> VsockHeader {
        VsockHeader {
            src_cid: self.guest_cid,
            dst_cid: incoming.src_cid,
            src_port: incoming.dst_port,
            dst_port: incoming.src_port,
            len: 0,
            socket_type: VIRTIO_VSOCK_TYPE_STREAM,
            op: VSOCK_OP_RST,
            flags: 0,
            buf_alloc: 0,
            fwd_cnt: 0,
        }
    }

    const fn matches_active(&self, hdr: VsockHeader) -> bool {
        match self.conn {
            Some(peer) => {
                peer.peer_cid == hdr.src_cid
                    && peer.peer_port == hdr.src_port
                    && peer.local_port == hdr.dst_port
            }
            None => false,
        }
    }

    /// Processes one received `virtio-vsock` packet header and payload byte length.
    pub fn on_rx(&mut self, hdr: VsockHeader, payload_len: usize) -> VsockRxAction {
        if hdr.dst_cid != self.guest_cid {
            return VsockRxAction::ignore();
        }
        if (hdr.len as usize) != payload_len {
            return VsockRxAction::ignore();
        }
        if hdr.socket_type != VIRTIO_VSOCK_TYPE_STREAM {
            return VsockRxAction {
                deliver_payload: false,
                reply: (hdr.op != VSOCK_OP_RST).then(|| self.reset_for_header(hdr)),
                reset_rx_buf: false,
            };
        }

        match VsockOp::from_raw(hdr.op) {
            Some(VsockOp::Request) => {
                let port_allowed = hdr.dst_port != 0
                    && (self.listen_port == 0 || hdr.dst_port == self.listen_port);
                if !port_allowed || self.conn.is_some() {
                    return VsockRxAction {
                        deliver_payload: false,
                        reply: Some(self.reset_for_header(hdr)),
                        reset_rx_buf: false,
                    };
                }
                let peer = VsockPeer {
                    peer_cid: hdr.src_cid,
                    peer_port: hdr.src_port,
                    local_port: hdr.dst_port,
                    peer_shutdown_send: false,
                    peer_shutdown_recv: false,
                };
                self.conn = Some(peer);
                self.fwd_cnt = 0;
                self.last_fwd_cnt_sent = 0;
                self.tx_cnt = 0;
                self.peer_buf_alloc = hdr.buf_alloc;
                self.peer_fwd_cnt = hdr.fwd_cnt;
                VsockRxAction {
                    deliver_payload: false,
                    reply: Some(self.header_for_peer(peer, VSOCK_OP_RESPONSE, 0, 0)),
                    reset_rx_buf: true,
                }
            }
            Some(VsockOp::Rw) => {
                if !self.matches_active(hdr) {
                    return VsockRxAction {
                        deliver_payload: false,
                        reply: Some(self.reset_for_header(hdr)),
                        reset_rx_buf: false,
                    };
                }
                if payload_len > self.buf_alloc as usize {
                    self.conn = None;
                    return VsockRxAction {
                        deliver_payload: false,
                        reply: Some(self.reset_for_header(hdr)),
                        reset_rx_buf: true,
                    };
                }
                self.peer_buf_alloc = hdr.buf_alloc;
                self.peer_fwd_cnt = hdr.fwd_cnt;
                VsockRxAction {
                    deliver_payload: payload_len > 0,
                    reply: None,
                    reset_rx_buf: false,
                }
            }
            Some(VsockOp::CreditUpdate) => {
                if !self.matches_active(hdr) {
                    return VsockRxAction::ignore();
                }
                self.peer_buf_alloc = hdr.buf_alloc;
                self.peer_fwd_cnt = hdr.fwd_cnt;
                VsockRxAction::ignore()
            }
            Some(VsockOp::CreditRequest) => {
                let Some(peer) = self.conn else {
                    return VsockRxAction {
                        deliver_payload: false,
                        reply: Some(self.reset_for_header(hdr)),
                        reset_rx_buf: false,
                    };
                };
                if !self.matches_active(hdr) {
                    return VsockRxAction {
                        deliver_payload: false,
                        reply: Some(self.reset_for_header(hdr)),
                        reset_rx_buf: false,
                    };
                }
                self.peer_buf_alloc = hdr.buf_alloc;
                self.peer_fwd_cnt = hdr.fwd_cnt;
                self.last_fwd_cnt_sent = self.fwd_cnt;
                VsockRxAction {
                    deliver_payload: false,
                    reply: Some(self.header_for_peer(peer, VSOCK_OP_CREDIT_UPDATE, 0, 0)),
                    reset_rx_buf: false,
                }
            }
            Some(VsockOp::Shutdown) => {
                if !self.matches_active(hdr) {
                    return VsockRxAction {
                        deliver_payload: false,
                        reply: Some(self.reset_for_header(hdr)),
                        reset_rx_buf: false,
                    };
                }
                if let Some(peer) = self.conn.as_mut() {
                    if hdr.flags & VIRTIO_VSOCK_SHUTDOWN_SEND != 0 {
                        peer.peer_shutdown_send = true;
                    }
                    if hdr.flags & VIRTIO_VSOCK_SHUTDOWN_RCV != 0 {
                        peer.peer_shutdown_recv = true;
                    }
                    if peer.peer_shutdown_send && peer.peer_shutdown_recv {
                        let closing = *peer;
                        self.conn = None;
                        return VsockRxAction {
                            deliver_payload: false,
                            reply: Some(self.header_for_peer(closing, VSOCK_OP_RST, 0, 0)),
                            reset_rx_buf: false,
                        };
                    }
                }
                VsockRxAction::ignore()
            }
            Some(VsockOp::Rst) => {
                if self.matches_active(hdr) {
                    self.conn = None;
                    return VsockRxAction {
                        deliver_payload: false,
                        reply: None,
                        reset_rx_buf: false,
                    };
                }
                VsockRxAction::ignore()
            }
            Some(VsockOp::Response) | None => VsockRxAction {
                deliver_payload: false,
                reply: Some(self.reset_for_header(hdr)),
                reset_rx_buf: false,
            },
        }
    }

    /// Prepares an outbound `OP_RW` header for `payload_len` bytes, advancing `tx_cnt`.
    pub fn prepare_tx(&mut self, payload_len: usize) -> Result<VsockHeader, VsockTxError> {
        let Some(peer) = self.conn else {
            return Err(VsockTxError::NotConnected);
        };
        if peer.peer_shutdown_recv {
            return Err(VsockTxError::PeerShutdown);
        }
        if payload_len == 0 || payload_len > MAX_VSOCK_PAYLOAD {
            return Err(VsockTxError::InvalidLength);
        }
        let len_u32 = u32::try_from(payload_len).map_err(|_| VsockTxError::InvalidLength)?;
        if len_u32 > self.peer_credit() {
            return Err(VsockTxError::NoCredit);
        }
        let header = self.header_for_peer(peer, VSOCK_OP_RW, len_u32, 0);
        self.tx_cnt = self.tx_cnt.wrapping_add(len_u32);
        self.last_fwd_cnt_sent = self.fwd_cnt;
        Ok(header)
    }

    /// Builds an `OP_CREDIT_REQUEST` header when waiting for peer TX window space.
    pub const fn build_credit_request(&self) -> Option<VsockHeader> {
        let Some(peer) = self.conn else {
            return None;
        };
        Some(self.header_for_peer(peer, VSOCK_OP_CREDIT_REQUEST, 0, 0))
    }

    /// Records `bytes` consumed by the local application from `rx_buf`, returning
    /// an `OP_CREDIT_UPDATE` packet once consumed bytes cross the credit threshold.
    pub fn record_rx_consumed(&mut self, bytes: usize) -> Option<VsockHeader> {
        if bytes == 0 {
            return None;
        }
        let delta = u32::try_from(bytes).unwrap_or(u32::MAX);
        self.fwd_cnt = self.fwd_cnt.wrapping_add(delta);
        let peer = self.conn?;
        if self.fwd_cnt.wrapping_sub(self.last_fwd_cnt_sent) >= self.credit_update_threshold() {
            self.last_fwd_cnt_sent = self.fwd_cnt;
            return Some(self.header_for_peer(peer, VSOCK_OP_CREDIT_UPDATE, 0, 0));
        }
        None
    }

    /// Tears down the active connection (if any) and returns an `OP_RST` header to send.
    pub fn build_reset(&mut self) -> Option<VsockHeader> {
        let peer = self.conn.take()?;
        Some(self.header_for_peer(peer, VSOCK_OP_RST, 0, 0))
    }

    /// Handles a `VIRTIO_VSOCK_EVENT_TRANSPORT_RESET` notification from Queue 2.
    pub fn on_transport_reset(&mut self) {
        self.conn = None;
        self.fwd_cnt = 0;
        self.last_fwd_cnt_sent = 0;
        self.peer_buf_alloc = 0;
        self.peer_fwd_cnt = 0;
        self.tx_cnt = 0;
    }
}

/// Decoded 64-byte IPC client request to `virtio-vsock-drv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    AttachVmo {
        handle: u64,
        bytes: u64,
    },
    Info,
    Send {
        vmo_offset: u64,
        len: u64,
    },
    Recv {
        vmo_offset: u64,
        max_len: u64,
        timeout_ticks: u64,
    },
    Exit,
}

impl Request {
    pub fn encode(self) -> [u8; 64] {
        let words = match self {
            Self::AttachVmo { handle, bytes } => [OP_ATTACH_VMO, handle, bytes, 0, 0, 0, 0, 0],
            Self::Info => [OP_INFO, 0, 0, 0, 0, 0, 0, 0],
            Self::Send { vmo_offset, len } => [OP_SEND, vmo_offset, len, 0, 0, 0, 0, 0],
            Self::Recv {
                vmo_offset,
                max_len,
                timeout_ticks,
            } => [OP_RECV, vmo_offset, max_len, timeout_ticks, 0, 0, 0, 0],
            Self::Exit => [OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
        };
        runtime::encode(words)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let words = runtime::decode(bytes).map_err(|_| ProtocolError::Size)?;
        let (request, trailing_start) = match words[0] {
            OP_ATTACH_VMO if words[1] != 0 && words[2] != 0 => (
                Self::AttachVmo {
                    handle: words[1],
                    bytes: words[2],
                },
                3,
            ),
            OP_INFO => (Self::Info, 1),
            OP_SEND => (
                Self::Send {
                    vmo_offset: words[1],
                    len: words[2],
                },
                3,
            ),
            OP_RECV => (
                Self::Recv {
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

/// Decoded 64-byte IPC reply from `virtio-vsock-drv`.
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

    pub const fn info(
        transport: TransportKind,
        guest_cid: u64,
        max_chunk: u64,
        connected: bool,
    ) -> Self {
        Self {
            status: STATUS_OK,
            w1: transport.as_u64(),
            w2: guest_cid,
            w3: max_chunk,
            w4: connected as u64,
        }
    }

    pub const fn sent(bytes_sent: u64) -> Self {
        Self {
            status: STATUS_OK,
            w1: bytes_sent,
            w2: 0,
            w3: 0,
            w4: 0,
        }
    }

    pub const fn received(bytes_read: u64) -> Self {
        Self {
            status: STATUS_OK,
            w1: bytes_read,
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

/// Validates `[vmo_offset .. vmo_offset + len]` against an attached VMO window length.
pub fn validate_vmo_range(
    vmo_offset: u64,
    len: u64,
    vmo_bytes: usize,
) -> Result<(usize, usize), u64> {
    let start = usize::try_from(vmo_offset).map_err(|_| STATUS_BOUNDS)?;
    let count = usize::try_from(len).map_err(|_| STATUS_BOUNDS)?;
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
    fn vsock_header_round_trip_and_layout() {
        let hdr = VsockHeader {
            src_cid: 0x0102_0304_0506_0708,
            dst_cid: 0x1112_1314_1516_1718,
            src_port: 0x2122_2324,
            dst_port: 0x3132_3334,
            len: 512,
            socket_type: VIRTIO_VSOCK_TYPE_STREAM,
            op: VSOCK_OP_RW,
            flags: 0x4142_4344,
            buf_alloc: 65_536,
            fwd_cnt: 4096,
        };
        let wire = hdr.encode();
        assert_eq!(wire.len(), VSOCK_HDR_LEN);
        assert_eq!(&wire[0..8], &hdr.src_cid.to_le_bytes());
        assert_eq!(&wire[8..16], &hdr.dst_cid.to_le_bytes());
        assert_eq!(&wire[16..20], &hdr.src_port.to_le_bytes());
        assert_eq!(&wire[20..24], &hdr.dst_port.to_le_bytes());
        assert_eq!(&wire[24..28], &hdr.len.to_le_bytes());
        assert_eq!(&wire[28..30], &hdr.socket_type.to_le_bytes());
        assert_eq!(&wire[30..32], &hdr.op.to_le_bytes());
        assert_eq!(&wire[32..36], &hdr.flags.to_le_bytes());
        assert_eq!(&wire[36..40], &hdr.buf_alloc.to_le_bytes());
        assert_eq!(&wire[40..44], &hdr.fwd_cnt.to_le_bytes());
        assert_eq!(VsockHeader::decode(&wire), Ok(hdr));

        assert_eq!(VsockHeader::decode(&[0u8; 43]), Err(ProtocolError::Size));
        assert_eq!(VsockHeader::decode(&[0u8; 45]), Err(ProtocolError::Size));
        assert_eq!(VsockOp::from_raw(VSOCK_OP_INVALID), None);
        assert_eq!(VsockOp::from_raw(VSOCK_OP_RW), Some(VsockOp::Rw));
        assert_eq!(VsockOp::CreditRequest.as_raw(), VSOCK_OP_CREDIT_REQUEST);
    }

    #[test]
    fn vsock_state_handshake_rw_credits_and_reset() {
        let mut state = VsockState::new(3, 5000, 1024);
        assert!(!state.is_connected());
        assert_eq!(state.peer_credit(), 0);
        assert_eq!(state.prepare_tx(16), Err(VsockTxError::NotConnected));

        // Wrong port gets OP_RST and does not connect.
        let bad_port = VsockHeader {
            src_cid: VMADDR_CID_HOST,
            dst_cid: 3,
            src_port: 40_000,
            dst_port: 9999,
            len: 0,
            socket_type: VIRTIO_VSOCK_TYPE_STREAM,
            op: VSOCK_OP_REQUEST,
            flags: 0,
            buf_alloc: 2048,
            fwd_cnt: 0,
        };
        let act = state.on_rx(bad_port, 0);
        assert!(!state.is_connected());
        assert_eq!(act.reply.unwrap().op, VSOCK_OP_RST);
        assert_eq!(act.reply.unwrap().src_port, 9999);
        assert_eq!(act.reply.unwrap().dst_port, 40_000);

        // Wrong CID is silently ignored.
        let wrong_cid = VsockHeader {
            dst_cid: 9,
            dst_port: 5000,
            ..bad_port
        };
        assert_eq!(state.on_rx(wrong_cid, 0), VsockRxAction::ignore());

        // Matching OP_REQUEST connects and emits OP_RESPONSE.
        let req = VsockHeader {
            dst_port: 5000,
            buf_alloc: 100,
            fwd_cnt: u32::MAX - 9,
            ..bad_port
        };
        let act = state.on_rx(req, 0);
        assert!(state.is_connected());
        assert!(act.reset_rx_buf);
        let resp = act.reply.unwrap();
        assert_eq!(resp.op, VSOCK_OP_RESPONSE);
        assert_eq!(resp.src_cid, 3);
        assert_eq!(resp.dst_cid, VMADDR_CID_HOST);
        assert_eq!(resp.src_port, 5000);
        assert_eq!(resp.dst_port, 40_000);
        assert_eq!(resp.buf_alloc, 1024);
        assert_eq!(resp.fwd_cnt, 0);

        // Second concurrent connection attempt is rejected with OP_RST without clobbering active peer.
        let second_req = VsockHeader {
            src_port: 40_001,
            ..req
        };
        let second_act = state.on_rx(second_req, 0);
        assert_eq!(second_act.reply.unwrap().op, VSOCK_OP_RST);
        assert_eq!(state.peer().unwrap().peer_port, 40_000);

        // Incoming OP_RW updates peer credit and marks payload deliverable.
        let rw = VsockHeader {
            src_cid: VMADDR_CID_HOST,
            dst_cid: 3,
            src_port: 40_000,
            dst_port: 5000,
            len: 300,
            socket_type: VIRTIO_VSOCK_TYPE_STREAM,
            op: VSOCK_OP_RW,
            flags: 0,
            buf_alloc: 100,
            fwd_cnt: 0,
        };
        let rw_act = state.on_rx(rw, 300);
        assert!(rw_act.deliver_payload);
        assert!(rw_act.reply.is_none());
        assert_eq!(state.peer_credit(), 100);

        // Below threshold (1024/4 = 256) does not emit credit update yet.
        assert!(state.record_rx_consumed(200).is_none());
        // Crossing threshold emits OP_CREDIT_UPDATE with cumulative fwd_cnt = 300.
        let credit_update = state.record_rx_consumed(100).unwrap();
        assert_eq!(credit_update.op, VSOCK_OP_CREDIT_UPDATE);
        assert_eq!(credit_update.fwd_cnt, 300);
        assert_eq!(credit_update.buf_alloc, 1024);

        // Outbound TX uses peer credit and enforces NoCredit when window is exhausted.
        let tx1 = state.prepare_tx(60).unwrap();
        assert_eq!(tx1.op, VSOCK_OP_RW);
        assert_eq!(tx1.len, 60);
        assert_eq!(state.peer_credit(), 40);
        assert_eq!(state.prepare_tx(41), Err(VsockTxError::NoCredit));
        let tx2 = state.prepare_tx(40).unwrap();
        assert_eq!(tx2.len, 40);
        assert_eq!(state.peer_credit(), 0);
        assert_eq!(
            state.build_credit_request().unwrap().op,
            VSOCK_OP_CREDIT_REQUEST
        );

        // Peer credit update restores TX window.
        let peer_cu = VsockHeader {
            op: VSOCK_OP_CREDIT_UPDATE,
            len: 0,
            buf_alloc: 100,
            fwd_cnt: 80,
            ..rw
        };
        assert_eq!(state.on_rx(peer_cu, 0), VsockRxAction::ignore());
        assert_eq!(state.peer_credit(), 80);

        // OP_CREDIT_REQUEST immediately produces OP_CREDIT_UPDATE.
        let peer_cr = VsockHeader {
            op: VSOCK_OP_CREDIT_REQUEST,
            len: 0,
            ..peer_cu
        };
        let cr_act = state.on_rx(peer_cr, 0);
        assert_eq!(cr_act.reply.unwrap().op, VSOCK_OP_CREDIT_UPDATE);
        assert_eq!(cr_act.reply.unwrap().fwd_cnt, 300);

        // Half-close SHUTDOWN_RCV blocks TX without closing yet; full SHUTDOWN disconnects with RST.
        let shut_rcv = VsockHeader {
            op: VSOCK_OP_SHUTDOWN,
            len: 0,
            flags: VIRTIO_VSOCK_SHUTDOWN_RCV,
            ..rw
        };
        assert_eq!(state.on_rx(shut_rcv, 0), VsockRxAction::ignore());
        assert!(state.is_connected());
        assert_eq!(state.prepare_tx(10), Err(VsockTxError::PeerShutdown));

        let shut_send = VsockHeader {
            op: VSOCK_OP_SHUTDOWN,
            len: 0,
            flags: VIRTIO_VSOCK_SHUTDOWN_SEND,
            ..rw
        };
        let shut_act = state.on_rx(shut_send, 0);
        assert!(!state.is_connected());
        assert_eq!(shut_act.reply.unwrap().op, VSOCK_OP_RST);

        // Peer can reconnect cleanly after shutdown; OP_RST never triggers an OP_RST loop.
        let reconn = state.on_rx(req, 0);
        assert!(state.is_connected());
        assert_eq!(reconn.reply.unwrap().op, VSOCK_OP_RESPONSE);
        let rst_in = VsockHeader {
            op: VSOCK_OP_RST,
            len: 0,
            ..rw
        };
        let rst_act = state.on_rx(rst_in, 0);
        assert!(!state.is_connected());
        assert!(rst_act.reply.is_none());
    }

    #[test]
    fn vsock_credit_arithmetic_wraps_modulo_u32() {
        let mut state = VsockState::new(3, 0, VSOCK_BUF_ALLOC);
        let req = VsockHeader {
            src_cid: VMADDR_CID_HOST,
            dst_cid: 3,
            src_port: 1234,
            dst_port: 7777,
            len: 0,
            socket_type: VIRTIO_VSOCK_TYPE_STREAM,
            op: VSOCK_OP_REQUEST,
            flags: 0,
            buf_alloc: 8192,
            fwd_cnt: 0,
        };
        assert_eq!(state.on_rx(req, 0).reply.unwrap().op, VSOCK_OP_RESPONSE);
        assert_eq!(state.peer().unwrap().local_port, 7777);

        // Simulate wrapping tx_cnt/peer_fwd_cnt near u32::MAX.
        state.tx_cnt = u32::MAX - 10;
        state.peer_fwd_cnt = u32::MAX - 100;
        // in_flight = 90 -> remaining credit = 8192 - 90 = 8102.
        assert_eq!(state.peer_credit(), 8102);
        let hdr = state.prepare_tx(20).unwrap();
        assert_eq!(hdr.len, 20);
        assert_eq!(state.tx_cnt(), 9);
        // in_flight = 9 - (u32::MAX - 100) = 110 -> remaining credit = 8192 - 110 = 8082.
        assert_eq!(state.peer_credit(), 8082);

        // Clean transport reset clears connection and counters.
        state.on_transport_reset();
        assert!(!state.is_connected());
        assert_eq!(state.tx_cnt(), 0);
        assert_eq!(state.fwd_cnt(), 0);
    }

    #[test]
    fn dma_layout_is_aligned_and_strictly_disjoint() {
        let queues = [RX_QUEUE_LAYOUT, TX_QUEUE_LAYOUT, EVENT_QUEUE_LAYOUT];
        for (page, q) in queues.iter().enumerate() {
            assert_eq!(q.desc_offset, page * PAGE_BYTES);
            assert!(q.desc_offset.is_multiple_of(16));
            assert!(q.avail_offset.is_multiple_of(2));
            assert!(q.used_offset.is_multiple_of(4));
            assert!(q.desc_offset + (q.size as usize) * 16 <= q.avail_offset);
            assert!(q.avail_offset + 4 + (q.size as usize) * 2 + 2 <= q.used_offset);
            assert!(q.used_offset + 4 + (q.size as usize) * 8 + 2 <= (page + 1) * PAGE_BYTES);
            assert_eq!(q.desc_offset(0), Some(q.desc_offset));
            assert_eq!(q.desc_offset(QUEUE_SIZE - 1), Some(q.desc_offset + 240));
            assert_eq!(q.desc_offset(QUEUE_SIZE), None);
            assert_eq!(q.avail_ring_offset(0), q.avail_offset + 4);
            assert_eq!(q.avail_ring_offset(QUEUE_SIZE), q.avail_offset + 4);
            assert_eq!(q.used_ring_offset(0), q.used_offset + 4);
            assert_eq!(q.used_len_offset(1), q.used_offset + 16);
        }

        // Event slots live in page 2 after EVENT_QUEUE_LAYOUT's used ring.
        const {
            assert!(
                EVENT_QUEUE_LAYOUT.used_offset + 4 + (QUEUE_SIZE as usize) * 8 + 2
                    <= EVENT_BUF_OFFSET
            );
            assert!(EVENT_BUF_OFFSET + (QUEUE_SIZE as usize) * EVENT_SLOT_BYTES <= TX_BUF_OFFSET);
            assert!(TX_BUF_OFFSET + TX_BUF_BYTES == RX_BUF_OFFSET);
            assert!(RX_BUF_OFFSET + RX_SLOT_COUNT * RX_SLOT_BYTES == DMA_BYTES);
        }
        assert!(TX_BUF_OFFSET.is_multiple_of(8));
        assert!(EVENT_BUF_OFFSET.is_multiple_of(8));
        for slot in 0..QUEUE_SIZE {
            let off = rx_slot_offset(slot).unwrap();
            assert!(off.is_multiple_of(8));
            assert!(off + RX_SLOT_BYTES <= DMA_BYTES);
            let evt = event_slot_offset(slot).unwrap();
            assert!(evt.is_multiple_of(8));
            assert!(evt + EVENT_SLOT_BYTES <= TX_BUF_OFFSET);
        }
        assert_eq!(rx_slot_offset(QUEUE_SIZE), None);
        assert_eq!(event_slot_offset(QUEUE_SIZE), None);

        let dma_phys = 0x0040_0000u64;
        let rx0 = build_rx_descriptor(dma_phys, 0).unwrap();
        assert_eq!(rx0.addr, dma_phys + RX_BUF_OFFSET as u64);
        assert_eq!(rx0.len, RX_SLOT_BYTES as u32);
        assert_eq!(rx0.flags, VRING_DESC_F_WRITE);

        let evt0 = build_event_descriptor(dma_phys, 0).unwrap();
        assert_eq!(evt0.addr, dma_phys + EVENT_BUF_OFFSET as u64);
        assert_eq!(evt0.len, EVENT_SLOT_BYTES as u32);
        assert_eq!(evt0.flags, VRING_DESC_F_WRITE);

        let tx = build_tx_descriptor(dma_phys, 256).unwrap();
        assert_eq!(tx.addr, dma_phys + TX_BUF_OFFSET as u64);
        assert_eq!(tx.len, 256);
        assert_eq!(tx.flags, 0);
        assert_eq!(build_tx_descriptor(dma_phys, 0), Err(ProtocolError::Bounds));
        assert_eq!(
            build_tx_descriptor(dma_phys, TX_BUF_BYTES + 1),
            Err(ProtocolError::Bounds)
        );
        assert_eq!(
            build_rx_descriptor(u64::MAX - 16, 0),
            Err(ProtocolError::Overflow)
        );
    }

    #[test]
    fn feature_negotiation_and_doorbell_math() {
        // Vsock requires VERSION_1 and optionally accepts VIRTIO_VSOCK_F_STREAM.
        assert_eq!(negotiate_features(TransportKind::Vsock, 0, 1), Ok((0, 1)));
        assert_eq!(
            negotiate_features(TransportKind::Vsock, VIRTIO_VSOCK_F_STREAM as u32 | 0x4, 1),
            Ok((VIRTIO_VSOCK_F_STREAM as u32, 1))
        );
        assert_eq!(
            negotiate_features(TransportKind::Vsock, VIRTIO_VSOCK_F_STREAM as u32, 0),
            Err(FeatureError::MissingVersion1)
        );

        // Serial requires VERSION_1 and intentionally clears MULTIPORT/SIZE.
        assert_eq!(
            negotiate_features(
                TransportKind::Serial,
                (VIRTIO_CONSOLE_F_SIZE | VIRTIO_CONSOLE_F_MULTIPORT) as u32,
                1,
            ),
            Ok((0, 1))
        );
        assert_eq!(
            negotiate_features(TransportKind::Serial, 0, 0),
            Err(FeatureError::MissingVersion1)
        );

        // Doorbell math supports both multiplier > 0 and multiplier == 0.
        assert_eq!(
            notify_doorbell_offset(0x3000, 0x1000, 4, 0, 0x4000),
            Ok(0x3000)
        );
        assert_eq!(
            notify_doorbell_offset(0x3000, 0x1000, 4, 1, 0x4000),
            Ok(0x3004)
        );
        assert_eq!(
            notify_doorbell_offset(0x3000, 0x1000, 0, 2, 0x4000),
            Ok(0x3000)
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
    fn ipc_wire_codec_and_vmo_bounds() {
        let requests = [
            Request::AttachVmo {
                handle: 0x0200_0001,
                bytes: 16_384,
            },
            Request::Info,
            Request::Send {
                vmo_offset: 64,
                len: 512,
            },
            Request::Recv {
                vmo_offset: 1024,
                max_len: 2048,
                timeout_ticks: 50,
            },
            Request::Exit,
        ];
        for req in requests {
            assert_eq!(Request::decode(&req.encode()), Ok(req));
        }

        let info = Reply::info(TransportKind::Vsock, 3, MAX_VSOCK_PAYLOAD as u64, true);
        assert_eq!(Reply::decode(&info.encode()), Ok(info));
        assert_eq!(info.status, STATUS_OK);
        assert_eq!(info.w1, TRANSPORT_VSOCK);
        assert_eq!(info.w2, 3);
        assert_eq!(info.w3, MAX_VSOCK_PAYLOAD as u64);
        assert_eq!(info.w4, 1);

        let attached = Reply::attached(16_384);
        assert_eq!(Reply::decode(&attached.encode()), Ok(attached));
        assert_eq!(attached.w1, 16_384);

        let sent = Reply::sent(128);
        assert_eq!(Reply::decode(&sent.encode()), Ok(sent));
        assert_eq!(sent.w1, 128);

        let recvd = Reply::received(0);
        assert_eq!(Reply::decode(&recvd.encode()), Ok(recvd));
        assert_eq!(recvd.status, STATUS_OK);
        assert_eq!(recvd.w1, 0);

        let err = Reply::error(STATUS_NOT_CONNECTED);
        assert_eq!(Reply::decode(&err.encode()), Ok(err));

        // Reject bad length, unknown op, zero handle/bytes, and non-zero padding.
        assert_eq!(Request::decode(&[0u8; 63]), Err(ProtocolError::Size));
        assert_eq!(Request::decode(&[0u8; 64]), Err(ProtocolError::Invalid));
        let zero_handle = runtime::encode([OP_ATTACH_VMO, 0, 4096, 0, 0, 0, 0, 0]);
        assert_eq!(Request::decode(&zero_handle), Err(ProtocolError::Invalid));
        let zero_bytes = runtime::encode([OP_ATTACH_VMO, 7, 0, 0, 0, 0, 0, 0]);
        assert_eq!(Request::decode(&zero_bytes), Err(ProtocolError::Invalid));
        let mut padded_req = Request::Info.encode();
        padded_req[8] = 1;
        assert_eq!(Request::decode(&padded_req), Err(ProtocolError::Invalid));
        let mut padded_reply = Reply::ok().encode();
        padded_reply[40] = 3;
        assert_eq!(Reply::decode(&padded_reply), Err(ProtocolError::Invalid));

        // VMO bounds checks.
        assert_eq!(validate_vmo_range(0, 4096, 4096), Ok((0, 4096)));
        assert_eq!(validate_vmo_range(4096, 0, 4096), Ok((4096, 0)));
        assert_eq!(validate_vmo_range(4000, 97, 4096), Err(STATUS_BOUNDS));
        assert_eq!(validate_vmo_range(u64::MAX, 1, 4096), Err(STATUS_BOUNDS));
    }
}
