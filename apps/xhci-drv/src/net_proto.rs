// SPDX-License-Identifier: Apache-2.0
//! Pure 64-byte Network IPC wire codec for USB-Ethernet CDC-ECM in `apps/xhci-drv`.
//!
//! Speaks the exact same 5-opcode Net IPC ABI (`OP_ATTACH_VMO`, `OP_INFO`,
//! `OP_SEND_FRAME`, `OP_RECV_FRAME`, `OP_EXIT`) as `virtio-net-drv`, `e1000e-drv`,
//! and `rtl8169-drv` so `apps/net-srv` works transparently over USB-Ethernet.

use rustic_sdk::abi::runtime;

pub const NET_OP_ATTACH_VMO: u64 = 1;
pub const NET_OP_INFO: u64 = 2;
pub const NET_OP_SEND_FRAME: u64 = 3;
pub const NET_OP_RECV_FRAME: u64 = 4;
pub const NET_OP_EXIT: u64 = 5;

pub const NET_STATUS_OK: u64 = 0;
pub const NET_STATUS_INVALID: u64 = 1;
pub const NET_STATUS_BOUNDS: u64 = 2;
pub const NET_STATUS_IO: u64 = 3;
pub const NET_STATUS_NO_VMO: u64 = 4;

pub const ETH_MTU: u64 = 1500;
pub const MIN_ETH_FRAME_BYTES: usize = 14;
pub const MAX_ETH_FRAME_BYTES: usize = 1514;

/// USB-Ethernet protocol discriminants returned in `NetReply.w3` for `NET_OP_INFO`.
pub const USB_NET_PROTO_UNKNOWN: u64 = 0;
pub const USB_NET_PROTO_CDC_ECM: u64 = 1;
pub const USB_NET_PROTO_RNDIS: u64 = 2;
pub const USB_NET_PROTO_CDC_NCM: u64 = 3;
pub const USB_NET_PROTO_RTL8152: u64 = 4;
pub const USB_NET_PROTO_AX88179: u64 = 5;

/// Packs a 6-byte Ethernet MAC address into a little-endian `u64` (`mac[0]` in bits `0..8`).
pub const fn pack_mac(mac: [u8; 6]) -> u64 {
    u64::from_le_bytes([mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], 0, 0])
}

/// Decoded 64-byte Net IPC request received by `xhci-drv` on its optional `net_ep`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetRequest {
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

impl NetRequest {
    pub fn encode(self) -> [u8; 64] {
        let words = match self {
            Self::AttachVmo { handle, bytes } => [NET_OP_ATTACH_VMO, handle, bytes, 0, 0, 0, 0, 0],
            Self::Info => [NET_OP_INFO, 0, 0, 0, 0, 0, 0, 0],
            Self::SendFrame { vmo_offset, len } => {
                [NET_OP_SEND_FRAME, vmo_offset, len, 0, 0, 0, 0, 0]
            }
            Self::RecvFrame {
                vmo_offset,
                max_len,
                timeout_ticks,
            } => [
                NET_OP_RECV_FRAME,
                vmo_offset,
                max_len,
                timeout_ticks,
                0,
                0,
                0,
                0,
            ],
            Self::Exit => [NET_OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
        };
        runtime::encode(words)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, u64> {
        let words = runtime::decode(bytes).map_err(|_| NET_STATUS_INVALID)?;
        let (req, used) = match words[0] {
            NET_OP_ATTACH_VMO if words[1] != 0 => (
                Self::AttachVmo {
                    handle: words[1],
                    bytes: words[2],
                },
                3,
            ),
            NET_OP_INFO => (Self::Info, 1),
            NET_OP_SEND_FRAME => (
                Self::SendFrame {
                    vmo_offset: words[1],
                    len: words[2],
                },
                3,
            ),
            NET_OP_RECV_FRAME => (
                Self::RecvFrame {
                    vmo_offset: words[1],
                    max_len: words[2],
                    timeout_ticks: words[3],
                },
                4,
            ),
            NET_OP_EXIT => (Self::Exit, 1),
            _ => return Err(NET_STATUS_INVALID),
        };
        if words[used..].iter().any(|&w| w != 0) {
            return Err(NET_STATUS_INVALID);
        }
        Ok(req)
    }
}

/// 64-byte Net IPC reply sent by `xhci-drv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetReply {
    pub status: u64,
    pub w1: u64,
    pub w2: u64,
    pub w3: u64,
}

impl NetReply {
    pub const fn ok() -> Self {
        Self {
            status: NET_STATUS_OK,
            w1: 0,
            w2: 0,
            w3: 0,
        }
    }

    pub const fn error(status: u64) -> Self {
        Self {
            status,
            w1: 0,
            w2: 0,
            w3: 0,
        }
    }

    pub const fn info(mac: [u8; 6], mtu: u64) -> Self {
        Self::info_with_proto(mac, mtu, USB_NET_PROTO_UNKNOWN)
    }

    pub const fn info_with_proto(mac: [u8; 6], mtu: u64, proto: u64) -> Self {
        Self {
            status: NET_STATUS_OK,
            w1: pack_mac(mac),
            w2: mtu,
            w3: proto,
        }
    }

    pub const fn with_w1(w1: u64) -> Self {
        Self {
            status: NET_STATUS_OK,
            w1,
            w2: 0,
            w3: 0,
        }
    }

    pub fn encode(self) -> [u8; 64] {
        runtime::encode([self.status, self.w1, self.w2, self.w3, 0, 0, 0, 0])
    }
}

/// Validates a VMO slice `[offset .. offset + len]` within `vmo_len`.
pub fn validate_net_vmo_range(
    offset: u64,
    len: u64,
    vmo_len: usize,
) -> Result<(usize, usize), u64> {
    let start = usize::try_from(offset).map_err(|_| NET_STATUS_BOUNDS)?;
    let count = usize::try_from(len).map_err(|_| NET_STATUS_BOUNDS)?;
    let end = start.checked_add(count).ok_or(NET_STATUS_BOUNDS)?;
    if end > vmo_len {
        return Err(NET_STATUS_BOUNDS);
    }
    Ok((start, count))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn net_ipc_wire_codec_round_trips_and_validates_bounds() {
        for req in [
            NetRequest::AttachVmo {
                handle: 7,
                bytes: 4096,
            },
            NetRequest::Info,
            NetRequest::SendFrame {
                vmo_offset: 64,
                len: 60,
            },
            NetRequest::RecvFrame {
                vmo_offset: 2048,
                max_len: 1514,
                timeout_ticks: 10,
            },
            NetRequest::Exit,
        ] {
            let enc = req.encode();
            assert_eq!(NetRequest::decode(&enc), Ok(req));
        }
        assert_eq!(
            NetReply::info([0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc], ETH_MTU).w1,
            pack_mac([0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc])
        );
        assert_eq!(validate_net_vmo_range(0, 1514, 4096), Ok((0, 1514)));
        assert_eq!(
            validate_net_vmo_range(3000, 1514, 4096),
            Err(NET_STATUS_BOUNDS)
        );
    }
}
