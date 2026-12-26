// SPDX-License-Identifier: Apache-2.0
//! Pure Realtek `RTL8125/8125B/8126` 2.5G/5G, `RTL8168`/`RTL8169`/`RTL8136` GbE PCIe,
//! and `RTL8139` register constants, descriptor/ring codecs, MAC decoding, and 64-byte
//! Ethernet IPC wire codec (matching `e1000e-drv`).

use rustic_sdk::abi::runtime;

/// Realtek Semiconductor PCI Vendor ID.
pub const REALTEK_VENDOR_ID: u16 = 0x10ec;
/// PCI Ethernet Controller class/subclass (`02:00`).
pub const PCI_CLASS_ETHERNET: u16 = 0x0200;
/// Supported Realtek PCI Ethernet Device IDs (2.5GbE/5GbE, PCIe GbE, and RTL8139).
pub const RTL8125_DEVICE_ID: u16 = 0x8125;
pub const RTL8125_KILLER_DEVICE_ID: u16 = 0x3000;
pub const RTL8126_DEVICE_ID: u16 = 0x8126;
pub const RTL8161_DEVICE_ID: u16 = 0x8161;
pub const RTL8162_DEVICE_ID: u16 = 0x8162;
pub const RTL8168_DEVICE_ID: u16 = 0x8168;
pub const RTL8169_DEVICE_ID: u16 = 0x8169;
pub const RTL8136_DEVICE_ID: u16 = 0x8136;
pub const RTL8139_DEVICE_ID: u16 = 0x8139;
pub const SUPPORTED_DEVICE_IDS: [u16; 9] = [
    RTL8125_DEVICE_ID,
    RTL8125_KILLER_DEVICE_ID,
    RTL8126_DEVICE_ID,
    RTL8168_DEVICE_ID,
    RTL8169_DEVICE_ID,
    RTL8161_DEVICE_ID,
    RTL8162_DEVICE_ID,
    RTL8136_DEVICE_ID,
    RTL8139_DEVICE_ID,
];

/// Chip family wire codes returned in `Reply.words[3]` for `OP_INFO`.
pub const CHIP_CODE_RTL8169: u64 = 0;
pub const CHIP_CODE_RTL8139: u64 = 1;
pub const CHIP_CODE_RTL8125: u64 = 2;

pub const MAX_PCI_SCAN_INDEX: u64 = 8;
pub const MIN_MMIO_BYTES: usize = 0x100;

/// Common Realtek MAC/control MMIO register offsets.
pub const REG_IDR0: usize = 0x00;
pub const REG_IDR4: usize = 0x04;
pub const REG_MAR0: usize = 0x08;
pub const REG_MAR4: usize = 0x0c;
pub const REG_CR: usize = 0x37;
pub const REG_IMR: usize = 0x3c;
pub const REG_ISR: usize = 0x3e;
pub const REG_TCR: usize = 0x40;
pub const REG_RCR: usize = 0x44;
pub const REG_CFG9346: usize = 0x50;
pub const REG_CONFIG1: usize = 0x52;

/// `RTL8139` ring & 4-TX-descriptor register offsets.
pub const REG_8139_TSD0: usize = 0x10;
pub const REG_8139_TSAD0: usize = 0x20;
pub const REG_8139_RBSTART: usize = 0x30;
pub const REG_8139_CAPR: usize = 0x38;
pub const REG_8139_CBR: usize = 0x3a;

/// `RTL8168`/`RTL8169` and `RTL8125` 64-bit descriptor-ring register offsets.
pub const REG_8169_TNPDS_LO: usize = 0x20;
pub const REG_8169_TNPDS_HI: usize = 0x24;
pub const REG_8169_TPPOLL: usize = 0x38;
pub const REG_8125_IMR0: usize = 0x38;
pub const REG_8125_ISR0: usize = 0x3c;
pub const REG_8125_TPPOLL: usize = 0x90;
pub const REG_8169_RMS: usize = 0xda;
pub const REG_8169_CPCR: usize = 0xe0;
pub const REG_8169_RDSAR_LO: usize = 0xe4;
pub const REG_8169_RDSAR_HI: usize = 0xe8;
pub const REG_8169_MTPS: usize = 0xec;

/// `CR` command register bits.
pub const CR_BUFE: u8 = 1 << 0;
pub const CR_TE: u8 = 1 << 2;
pub const CR_RE: u8 = 1 << 3;
pub const CR_RST: u8 = 1 << 4;

/// `RTL8139` `TSD` status bits and `RCR`/`TCR` configuration.
pub const TSD_OWN: u32 = 1 << 13;
pub const TSD_TOK: u32 = 1 << 15;
pub const RCR_8139_CONFIG: u32 = 0x0000_008f; // AAP | APM | AM | AB | WRAP (8K + 16)
pub const TCR_8139_CONFIG: u32 = 0x0300_0600; // IFG=3, MXDMA=1024B
pub const RTL8139_RX_RING_BYTES: usize = 8192;
pub const RTL8139_TX_SLOTS: usize = 4;

/// `RTL8169` descriptor flag bits (DW0).
pub const R8169_DESC_OWN: u32 = 1 << 31;
pub const R8169_DESC_EOR: u32 = 1 << 30;
pub const R8169_DESC_FS: u32 = 1 << 29;
pub const R8169_DESC_LS: u32 = 1 << 28;
pub const R8169_RCR_CONFIG: u32 = 0x0000_e70f; // MXDMA unlimited, RXFTH none, AB|AM|APM|AAP
pub const R8125_RCR_CONFIG: u32 = R8169_RCR_CONFIG | (1 << 16); // Enable RTL8125 RxFetch8
pub const R8169_TCR_CONFIG: u32 = 0x0300_0700; // IFG standard, MXDMA unlimited
pub const R8169_TPPOLL_NPQ: u8 = 1 << 6;
pub const R8125_TPPOLL_NPQ: u16 = 1 << 0;

/// Standard Ethernet II MTU and raw frame bounds (excluding 4-byte FCS).
pub const ETH_MTU: u64 = 1500;
pub const MIN_ETH_FRAME_BYTES: usize = 14;
pub const MIN_WIRE_TX_BYTES: usize = 60;
pub const MAX_ETH_FRAME_BYTES: usize = 1514;

/// Contiguous 16-page (64 KiB) DMA layout shared by both modes:
/// - `RTL8139`:
///   - `0x0000..0x4000`: 8K+16+1500 linear-wrap RX ring buffer
///   - `0x4000..0x6000`: 4 × 2048B TX packet buffers
/// - `RTL8169`:
///   - `0x0000`: 16 × 16B RX descriptors (256B aligned)
///   - `0x1000`: 16 × 16B TX descriptors (256B aligned)
///   - `0x2000`: 2048B TX buffer
///   - `0x8000..0x10000`: 16 × 2048B RX packet buffers
pub const PAGE_BYTES: usize = 4096;
pub const DMA_PAGES: u64 = 16;
pub const DMA_BYTES: usize = (DMA_PAGES as usize) * PAGE_BYTES;

pub const RTL8139_RX_BUF_OFFSET: usize = 0;
pub const RTL8139_TX_BUF_BASE: usize = 4 * PAGE_BYTES;
pub const TX_SLOT_STRIDE: usize = 2048;

pub const R8169_RING_SIZE: usize = 16;
pub const R8169_DESC_BYTES: usize = 16;
pub const R8169_RX_RING_OFFSET: usize = 0;
pub const R8169_TX_RING_OFFSET: usize = PAGE_BYTES;
pub const R8169_TX_BUF_OFFSET: usize = 2 * PAGE_BYTES;
pub const R8169_RX_BUF_OFFSET: usize = 8 * PAGE_BYTES;
pub const R8169_RX_SLOT_BYTES: usize = 2048;

/// IPC wire opcodes (64-byte `[u64; 8]` little-endian messages, identical to `virtio-net-drv` & `e1000e-drv`).
pub const OP_ATTACH_VMO: u64 = 1;
pub const OP_INFO: u64 = 2;
pub const OP_SEND_FRAME: u64 = 3;
pub const OP_RECV_FRAME: u64 = 4;
pub const OP_EXIT: u64 = 5;

pub const STATUS_OK: u64 = 0;
pub const STATUS_INVALID: u64 = 1;
pub const STATUS_BOUNDS: u64 = 2;
pub const STATUS_IO: u64 = 3;
pub const STATUS_NO_VMO: u64 = 4;
pub const STATUS_TIMEOUT: u64 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChipFamily {
    Rtl8139,
    Rtl8169,
    Rtl8125,
}

impl ChipFamily {
    pub const fn from_device_id(device_id: u16) -> Option<Self> {
        match device_id {
            RTL8139_DEVICE_ID => Some(Self::Rtl8139),
            RTL8168_DEVICE_ID | RTL8169_DEVICE_ID | RTL8161_DEVICE_ID | RTL8162_DEVICE_ID
            | RTL8136_DEVICE_ID => Some(Self::Rtl8169),
            RTL8125_DEVICE_ID | RTL8125_KILLER_DEVICE_ID | RTL8126_DEVICE_ID => Some(Self::Rtl8125),
            _ => None,
        }
    }

    pub const fn wire_code(self) -> u64 {
        match self {
            Self::Rtl8169 => CHIP_CODE_RTL8169,
            Self::Rtl8139 => CHIP_CODE_RTL8139,
            Self::Rtl8125 => CHIP_CODE_RTL8125,
        }
    }

    /// Returns `(offset, value, is_16bit)` for triggering Normal Priority Queue TX poll.
    pub const fn tx_poll_target(self) -> Option<(usize, u16, bool)> {
        match self {
            Self::Rtl8139 => None,
            Self::Rtl8169 => Some((REG_8169_TPPOLL, R8169_TPPOLL_NPQ as u16, false)),
            Self::Rtl8125 => Some((REG_8125_TPPOLL, R8125_TPPOLL_NPQ, true)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtocolError {
    Size,
    Invalid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetInfo {
    pub mac: [u8; 6],
    pub mtu: u64,
    pub chip_code: u64,
}

pub const fn decode_idr_mac(idr0: u32, idr4: u32) -> [u8; 6] {
    let lo = idr0.to_le_bytes();
    let hi = (idr4 as u16).to_le_bytes();
    [lo[0], lo[1], lo[2], lo[3], hi[0], hi[1]]
}

pub const fn pack_mac(mac: [u8; 6]) -> u64 {
    u64::from_le_bytes([mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], 0, 0])
}

pub const fn unpack_mac(packed: u64) -> [u8; 6] {
    let bytes = packed.to_le_bytes();
    [bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]]
}

/// Encodes one 16-byte `RTL8169` RX descriptor (`opts1`, `opts2=0`, `addr_lo`, `addr_hi`).
pub const fn encode_r8169_rx_desc(buf_phys: u64, buf_len: u16, end_of_ring: bool) -> [u32; 4] {
    let mut opts1 = R8169_DESC_OWN | (buf_len as u32 & 0x3fff);
    if end_of_ring {
        opts1 |= R8169_DESC_EOR;
    }
    [opts1, 0, buf_phys as u32, (buf_phys >> 32) as u32]
}

/// Encodes one 16-byte `RTL8169` TX single-packet descriptor.
pub const fn encode_r8169_tx_desc(buf_phys: u64, frame_len: u16, end_of_ring: bool) -> [u32; 4] {
    let mut opts1 = R8169_DESC_OWN | R8169_DESC_FS | R8169_DESC_LS | (frame_len as u32 & 0xffff);
    if end_of_ring {
        opts1 |= R8169_DESC_EOR;
    }
    [opts1, 0, buf_phys as u32, (buf_phys >> 32) as u32]
}

/// Computes the next 4-byte aligned `RTL8139` RX ring offset and `CAPR` value after reading
/// a packet of `raw_len` bytes (including 4-byte FCS).
pub const fn advance_rtl8139_rx(cur_offset: usize, raw_len: usize) -> (usize, u16) {
    let next = (cur_offset + 4 + raw_len + 3) & !3;
    let wrapped = next % RTL8139_RX_RING_BYTES;
    let capr = (wrapped as u16).wrapping_sub(16);
    (wrapped, capr)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    AttachVmo {
        handle: u64,
        bytes: u64,
    },
    Info,
    SendFrame {
        vmo_offset: u64,
        len: u64,
    },
    RecvFrame {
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

    pub const fn attached(vmo_bytes: u64) -> Self {
        Self {
            words: [STATUS_OK, vmo_bytes, 0, 0, 0, 0, 0, 0],
        }
    }

    pub const fn info(mac: [u8; 6], mtu: u64) -> Self {
        Self::info_with_chip(mac, mtu, CHIP_CODE_RTL8169)
    }

    pub const fn info_with_chip(mac: [u8; 6], mtu: u64, chip_code: u64) -> Self {
        Self {
            words: [STATUS_OK, pack_mac(mac), mtu, chip_code, 0, 0, 0, 0],
        }
    }

    pub const fn sent(len: u64) -> Self {
        Self {
            words: [STATUS_OK, len, 0, 0, 0, 0, 0, 0],
        }
    }

    pub const fn received(len: u64) -> Self {
        Self {
            words: [STATUS_OK, len, 0, 0, 0, 0, 0, 0],
        }
    }

    pub const fn error(status: u64) -> Self {
        Self {
            words: [status, 0, 0, 0, 0, 0, 0, 0],
        }
    }

    pub fn encode(self) -> [u8; 64] {
        runtime::encode(self.words)
    }
}

pub fn validate_send_range(
    vmo_offset: u64,
    len: u64,
    vmo_len: usize,
) -> Result<(usize, usize), u64> {
    let start = usize::try_from(vmo_offset).map_err(|_| STATUS_BOUNDS)?;
    let count = usize::try_from(len).map_err(|_| STATUS_BOUNDS)?;
    if !(MIN_ETH_FRAME_BYTES..=MAX_ETH_FRAME_BYTES).contains(&count) {
        return Err(STATUS_INVALID);
    }
    let end = start.checked_add(count).ok_or(STATUS_BOUNDS)?;
    if end > vmo_len {
        return Err(STATUS_BOUNDS);
    }
    Ok((start, count))
}

pub fn validate_recv_range(
    vmo_offset: u64,
    max_len: u64,
    vmo_len: usize,
) -> Result<(usize, usize), u64> {
    let start = usize::try_from(vmo_offset).map_err(|_| STATUS_BOUNDS)?;
    let count = usize::try_from(max_len).map_err(|_| STATUS_BOUNDS)?;
    if count < MIN_ETH_FRAME_BYTES {
        return Err(STATUS_INVALID);
    }
    let end = start.checked_add(count).ok_or(STATUS_BOUNDS)?;
    if end > vmo_len {
        return Err(STATUS_BOUNDS);
    }
    Ok((start, count))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_r8169_descriptors_rtl8139_ring_advance_and_mac_codec() {
        assert_eq!(
            ChipFamily::from_device_id(RTL8168_DEVICE_ID),
            Some(ChipFamily::Rtl8169)
        );
        assert_eq!(
            ChipFamily::from_device_id(RTL8139_DEVICE_ID),
            Some(ChipFamily::Rtl8139)
        );
        assert_eq!(
            ChipFamily::from_device_id(RTL8125_DEVICE_ID),
            Some(ChipFamily::Rtl8125)
        );
        assert_eq!(
            ChipFamily::from_device_id(RTL8125_KILLER_DEVICE_ID),
            Some(ChipFamily::Rtl8125)
        );
        assert_eq!(
            ChipFamily::from_device_id(RTL8126_DEVICE_ID),
            Some(ChipFamily::Rtl8125)
        );
        assert_eq!(
            ChipFamily::Rtl8125.tx_poll_target(),
            Some((REG_8125_TPPOLL, R8125_TPPOLL_NPQ, true))
        );
        assert_eq!(
            ChipFamily::Rtl8169.tx_poll_target(),
            Some((REG_8169_TPPOLL, R8169_TPPOLL_NPQ as u16, false))
        );

        let mac = decode_idr_mac(0x4433_2211, 0x0000_6655);
        assert_eq!(mac, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        assert_eq!(unpack_mac(pack_mac(mac)), mac);

        let rxd = encode_r8169_rx_desc(0x0001_0000_8000, 2048, true);
        assert_eq!(rxd[0], R8169_DESC_OWN | R8169_DESC_EOR | 2048);
        assert_eq!(rxd[2], 0x0000_8000);
        assert_eq!(rxd[3], 0x0001);

        let txd = encode_r8169_tx_desc(0x0000_2000, 64, false);
        assert_eq!(txd[0], R8169_DESC_OWN | R8169_DESC_FS | R8169_DESC_LS | 64);

        let (next, capr) = advance_rtl8139_rx(0, 64);
        assert_eq!(next, 68);
        assert_eq!(capr, 52);

        let (wrapped, capr_w) = advance_rtl8139_rx(8180, 64);
        assert_eq!(wrapped, 56);
        assert_eq!(capr_w, 40);
    }
}
