// SPDX-License-Identifier: Apache-2.0
//! Pure Intel `e1000e` (`8086:10D3` / `8086:100E`) register constants, 16-page
//! legacy RX/TX descriptor ring DMA layout math, MAC decoding, and 64-byte
//! Ethernet IPC wire codec (identical to `virtio-net-drv`).

use rustic_sdk::abi::runtime;

/// Intel PCI Vendor ID.
pub const INTEL_VENDOR_ID: u16 = 0x8086;
/// Intel 82574L Gigabit PCIe Ethernet (`e1000e`).
pub const E1000E_82574L_DEVICE_ID: u16 = 0x10d3;
/// Intel 82540EM Gigabit Ethernet (`e1000`, secondary fallback).
pub const E1000_82540EM_DEVICE_ID: u16 = 0x100e;
/// Maximum PCI scan index when searching for Intel NICs.
pub const MAX_PCI_SCAN_INDEX: u64 = 8;
/// Minimum BAR0 MMIO size covering MAC/RAL/RAH/MTA/RX/TX rings.
pub const MIN_BAR0_BYTES: usize = 0x1_0000;

/// Intel `e1000e` BAR0 MMIO register offsets.
pub const REG_CTRL: usize = 0x0000;
pub const REG_STATUS: usize = 0x0008;
pub const REG_ICR: usize = 0x00c0;
pub const REG_IMS: usize = 0x00d0;
pub const REG_IMC: usize = 0x00d8;
pub const REG_RCTL: usize = 0x0100;
pub const REG_TCTL: usize = 0x0400;
pub const REG_TIPG: usize = 0x0410;
pub const REG_RDBAL: usize = 0x2800;
pub const REG_RDBAH: usize = 0x2804;
pub const REG_RDLEN: usize = 0x2808;
pub const REG_RDH: usize = 0x2810;
pub const REG_RDT: usize = 0x2818;
pub const REG_TDBAL: usize = 0x3800;
pub const REG_TDBAH: usize = 0x3804;
pub const REG_TDLEN: usize = 0x3808;
pub const REG_TDH: usize = 0x3810;
pub const REG_TDT: usize = 0x3818;
pub const REG_MTA_BASE: usize = 0x5200;
pub const REG_MTA_DWORDS: usize = 128;
pub const REG_RAL0: usize = 0x5400;
pub const REG_RAH0: usize = 0x5404;

/// `CTRL` register bits.
pub const CTRL_LRST: u32 = 1 << 3;
pub const CTRL_ASDE: u32 = 1 << 5;
pub const CTRL_SLU: u32 = 1 << 6;
pub const CTRL_ILOS: u32 = 1 << 7;
pub const CTRL_RST: u32 = 1 << 26;

/// `RCTL` register bits.
pub const RCTL_EN: u32 = 1 << 1;
pub const RCTL_UPE: u32 = 1 << 3;
pub const RCTL_MPE: u32 = 1 << 4;
pub const RCTL_BAM: u32 = 1 << 15;
pub const RCTL_BSIZE_2048: u32 = 0 << 16;
pub const RCTL_SECRC: u32 = 1 << 26;
pub const RCTL_CONFIG: u32 = RCTL_EN | RCTL_MPE | RCTL_BAM | RCTL_BSIZE_2048 | RCTL_SECRC;

/// `TCTL` register bits.
pub const TCTL_EN: u32 = 1 << 1;
pub const TCTL_PSP: u32 = 1 << 3;
pub const TCTL_CT_SHIFT: u32 = 4;
pub const TCTL_COLD_SHIFT: u32 = 12;
pub const TCTL_CONFIG: u32 =
    TCTL_EN | TCTL_PSP | (0x0f << TCTL_CT_SHIFT) | (0x40 << TCTL_COLD_SHIFT);

/// Standard IEEE 802.3 Inter-Packet Gap value (`IPGT=10, IPGR1=8, IPGR2=6`).
pub const TIPG_COPPER: u32 = 10 | (8 << 10) | (6 << 20);

/// `RAH0` Address Valid bit.
pub const RAH_AV: u32 = 1 << 31;

/// Legacy RX descriptor status flags (`+12`).
pub const RXD_STAT_DD: u8 = 1 << 0;
pub const RXD_STAT_EOP: u8 = 1 << 1;

/// Legacy TX descriptor command (`+11`) and status (`+12`) flags.
pub const TXD_CMD_EOP: u8 = 1 << 0;
pub const TXD_CMD_IFCS: u8 = 1 << 1;
pub const TXD_CMD_RS: u8 = 1 << 3;
pub const TXD_CMD_SEND: u8 = TXD_CMD_EOP | TXD_CMD_IFCS | TXD_CMD_RS;
pub const TXD_STAT_DD: u8 = 1 << 0;

/// Standard Ethernet II MTU and raw frame bounds (excluding 4-byte FCS).
pub const ETH_MTU: u64 = 1500;
pub const MIN_ETH_FRAME_BYTES: usize = 14;
pub const MAX_ETH_FRAME_BYTES: usize = 1514;
pub const MAX_RX_FRAMES: usize = 64;

/// Contiguous 16-page (64 KiB) DMA layout:
/// - Page 0 (`0x0000`): 16 legacy RX descriptors (`16 × 16B = 256B`, 128B aligned)
/// - Page 1 (`0x1000`): 16 legacy TX descriptors (`16 × 16B = 256B`, 128B aligned)
/// - Page 2 (`0x2000`): 4 KiB TX staging buffer (up to 1514B)
/// - Pages 8..16 (`0x8000..0x10000`): 16 × 2048B RX packet buffers
pub const PAGE_BYTES: usize = 4096;
pub const DMA_PAGES: u64 = 16;
pub const DMA_BYTES: usize = (DMA_PAGES as usize) * PAGE_BYTES;
pub const RING_SIZE: usize = 16;
pub const DESC_BYTES: usize = 16;
pub const RING_BYTES: u32 = (RING_SIZE * DESC_BYTES) as u32;

pub const RX_RING_OFFSET: usize = 0;
pub const TX_RING_OFFSET: usize = PAGE_BYTES;
pub const TX_BUF_OFFSET: usize = 2 * PAGE_BYTES;
pub const RX_BUF_OFFSET: usize = 8 * PAGE_BYTES;
pub const RX_SLOT_BYTES: usize = 2048;

/// IPC wire opcodes (64-byte `[u64; 8]` little-endian messages, identical to `virtio-net-drv`).
pub const OP_ATTACH_VMO: u64 = 1;
pub const OP_INFO: u64 = 2;
pub const OP_SEND_FRAME: u64 = 3;
pub const OP_RECV_FRAME: u64 = 4;
pub const OP_EXIT: u64 = 5;

/// IPC reply status codes (identical to `virtio-net-drv`).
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
    Bounds,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetInfo {
    pub mac: [u8; 6],
    pub mtu: u64,
}

/// Decodes the 6-byte Ethernet MAC address stored in Intel `RAL0`/`RAH0`.
pub const fn decode_ral_rah_mac(ral: u32, rah: u32) -> [u8; 6] {
    let lo = ral.to_le_bytes();
    let hi = (rah as u16).to_le_bytes();
    [lo[0], lo[1], lo[2], lo[3], hi[0], hi[1]]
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

/// Returns the DMA byte offset of RX descriptor `index` (`0..16`).
pub const fn rx_desc_offset(index: usize) -> Option<usize> {
    if index >= RING_SIZE {
        return None;
    }
    Some(RX_RING_OFFSET + index * DESC_BYTES)
}

/// Returns the DMA byte offset of TX descriptor `index` (`0..16`).
pub const fn tx_desc_offset(index: usize) -> Option<usize> {
    if index >= RING_SIZE {
        return None;
    }
    Some(TX_RING_OFFSET + index * DESC_BYTES)
}

/// Returns the DMA byte offset of RX packet buffer `index` (`0..16`).
pub const fn rx_slot_offset(index: usize) -> Option<usize> {
    if index >= RING_SIZE {
        return None;
    }
    Some(RX_BUF_OFFSET + index * RX_SLOT_BYTES)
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
    fn ral_rah_mac_dma_layout_and_wire_codec() {
        let ral = u32::from_le_bytes([0x52, 0x54, 0x00, 0x11]);
        let rah = u32::from_le_bytes([0x22, 0x33, 0x00, 0x80]);
        let mac = decode_ral_rah_mac(ral, rah);
        assert_eq!(mac, [0x52, 0x54, 0x00, 0x11, 0x22, 0x33]);
        assert_eq!(unpack_mac(pack_mac(mac)), mac);

        const {
            assert!((RING_BYTES as usize).is_multiple_of(128));
            assert!(RX_RING_OFFSET.is_multiple_of(128));
            assert!(TX_RING_OFFSET.is_multiple_of(128));
            assert!(RX_BUF_OFFSET + RING_SIZE * RX_SLOT_BYTES == DMA_BYTES);
            assert!(MAX_ETH_FRAME_BYTES <= RX_SLOT_BYTES);
        }
        assert_eq!(rx_desc_offset(15), Some(240));
        assert_eq!(rx_desc_offset(16), None);
        assert_eq!(tx_desc_offset(15), Some(PAGE_BYTES + 240));
        assert_eq!(tx_desc_offset(16), None);
        assert_eq!(rx_slot_offset(15), Some(RX_BUF_OFFSET + 15 * RX_SLOT_BYTES));
        assert_eq!(rx_slot_offset(16), None);

        for req in [
            Request::AttachVmo {
                handle: 9,
                bytes: 4096,
            },
            Request::Info,
            Request::SendFrame {
                vmo_offset: 0,
                len: 60,
            },
            Request::RecvFrame {
                vmo_offset: 2048,
                max_len: 1514,
                timeout_ticks: 20,
            },
            Request::Exit,
        ] {
            assert_eq!(Request::decode(&req.encode()), Ok(req));
        }
        let info = Reply::info(mac, ETH_MTU);
        assert_eq!(Reply::decode(&info.encode()), Ok(info));
        assert_eq!(validate_send_range(0, 60, 4096), Ok((0, 60)));
        assert_eq!(validate_send_range(0, 13, 4096), Err(STATUS_BOUNDS));
        assert_eq!(validate_recv_range(0, 1514, 4096), Ok((0, 1514)));
    }
}
