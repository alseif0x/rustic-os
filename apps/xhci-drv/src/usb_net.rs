// SPDX-License-Identifier: Apache-2.0
//! Pure USB-Ethernet (`CDC-ECM`, `CDC-NCM`, `RNDIS`, `RTL8152/8153/8156`, `AX88179/178A`)
//! descriptor parser, MAC string decoder, and MS-RNDIS 1.0 control/data wire codecs
//! for `xhci-drv` (`#![forbid(unsafe_code)]`).

use alloc::vec::Vec;

use crate::{
    net_proto::{
        MAX_ETH_FRAME_BYTES, MIN_ETH_FRAME_BYTES, USB_NET_PROTO_AX88179, USB_NET_PROTO_CDC_ECM,
        USB_NET_PROTO_CDC_NCM, USB_NET_PROTO_RNDIS, USB_NET_PROTO_RTL8152,
    },
    usb_net_ext::{USB_SUBCLASS_NCM, is_ax88179_vid_pid, is_rtl8152_vid_pid},
};

pub const USB_DESC_CONFIGURATION: u8 = 2;
pub const USB_DESC_STRING: u8 = 3;
pub const USB_DESC_INTERFACE: u8 = 4;
pub const USB_DESC_ENDPOINT: u8 = 5;
pub const USB_DESC_CS_INTERFACE: u8 = 0x24;

pub const USB_CLASS_CDC: u8 = 0x02;
pub const USB_SUBCLASS_ACM_RNDIS: u8 = 0x02;
pub const USB_PROTO_RNDIS_VENDOR: u8 = 0xFF;
pub const USB_SUBCLASS_ECM: u8 = 0x06;
pub const USB_CLASS_CDC_DATA: u8 = 0x0A;
pub const USB_CLASS_WIRELESS: u8 = 0xE0;
pub const USB_SUBCLASS_RF: u8 = 0x01;
pub const USB_PROTO_RNDIS_WIRELESS: u8 = 0x03;
pub const USB_CLASS_MISC: u8 = 0xEF;
pub const USB_SUBCLASS_MISC_RNDIS: u8 = 0x04;
pub const USB_PROTO_RNDIS_ETHERNET: u8 = 0x01;
pub const USB_CLASS_VENDOR_SPECIFIC: u8 = 0xFF;
pub const CDC_CS_SUBTYPE_ETHERNET: u8 = 0x0F;

/// USB CDC Class-Specific Control Requests used by RNDIS control-plane messages.
pub const USB_CDC_SEND_ENCAPSULATED_COMMAND: u8 = 0x00;
pub const USB_CDC_GET_ENCAPSULATED_RESPONSE: u8 = 0x01;

/// MS-RNDIS 1.0 message types.
pub const RNDIS_MSG_PACKET: u32 = 0x0000_0001;
pub const RNDIS_MSG_INIT: u32 = 0x0000_0002;
pub const RNDIS_MSG_INIT_C: u32 = 0x8000_0002;
pub const RNDIS_MSG_HALT: u32 = 0x0000_0003;
pub const RNDIS_MSG_QUERY: u32 = 0x0000_0004;
pub const RNDIS_MSG_QUERY_C: u32 = 0x8000_0004;
pub const RNDIS_MSG_SET: u32 = 0x0000_0005;
pub const RNDIS_MSG_SET_C: u32 = 0x8000_0005;

pub const RNDIS_STATUS_SUCCESS: u32 = 0x0000_0000;
pub const RNDIS_MAJOR_VERSION: u32 = 1;
pub const RNDIS_MINOR_VERSION: u32 = 0;

/// NDIS Object Identifiers (OIDs) queried/configured during RNDIS bring-up.
pub const OID_GEN_CURRENT_PACKET_FILTER: u32 = 0x0001_010E;
pub const OID_802_3_PERMANENT_ADDRESS: u32 = 0x0101_0101;
pub const OID_802_3_CURRENT_ADDRESS: u32 = 0x0101_0102;

/// NDIS packet filter enabling Directed + Multicast + All-Multicast + Broadcast reception.
pub const RNDIS_PACKET_FILTER_DEFAULT: u32 = 0x0000_000F;

/// Fixed 44-byte `REMOTE_NDIS_PACKET_MSG` header preceding each Ethernet frame on Bulk pipes.
pub const RNDIS_PACKET_HDR_LEN: usize = 44;

/// Active USB-Ethernet wire protocol negotiated on the USB interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsbNetProtocol {
    CdcEcm,
    Rndis,
    CdcNcm,
    Rtl8152,
    Ax88179,
}

impl UsbNetProtocol {
    pub const fn wire_code(self) -> u64 {
        match self {
            Self::CdcEcm => USB_NET_PROTO_CDC_ECM,
            Self::Rndis => USB_NET_PROTO_RNDIS,
            Self::CdcNcm => USB_NET_PROTO_CDC_NCM,
            Self::Rtl8152 => USB_NET_PROTO_RTL8152,
            Self::Ax88179 => USB_NET_PROTO_AX88179,
        }
    }

    /// Returns `true` for standard class-compliant USB CDC Ethernet protocols (`CDC-ECM` / `CDC-NCM`),
    /// which are preferred over vendor-specific or RNDIS alternate configurations on multi-config dongles.
    pub const fn is_standard_cdc(self) -> bool {
        matches!(self, Self::CdcEcm | Self::CdcNcm)
    }
}

/// Discovered USB-Ethernet interface + Bulk IN/OUT endpoint configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsbNetConfig {
    pub config_value: u8,
    pub comm_iface: u8,
    pub data_iface: u8,
    pub data_alt: u8,
    pub mac_string_index: u8,
    pub bulk_in_ep: u8,
    pub bulk_in_mps: u16,
    pub bulk_out_ep: u8,
    pub bulk_out_mps: u16,
    pub is_ecm: bool,
    pub protocol: UsbNetProtocol,
}

/// Negotiated parameters returned by `RNDIS_MSG_INIT_C`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RndisInitInfo {
    pub max_packets_per_transfer: u32,
    pub max_transfer_size: u32,
    pub packet_alignment_factor: u32,
}

const fn classify_usb_net_comm(class: u8, subclass: u8, proto: u8) -> Option<UsbNetProtocol> {
    if class == USB_CLASS_CDC && subclass == USB_SUBCLASS_ECM {
        Some(UsbNetProtocol::CdcEcm)
    } else if class == USB_CLASS_CDC && subclass == USB_SUBCLASS_NCM {
        Some(UsbNetProtocol::CdcNcm)
    } else if (class == USB_CLASS_CDC
        && subclass == USB_SUBCLASS_ACM_RNDIS
        && proto == USB_PROTO_RNDIS_VENDOR)
        || (class == USB_CLASS_WIRELESS
            && subclass == USB_SUBCLASS_RF
            && proto == USB_PROTO_RNDIS_WIRELESS)
        || (class == USB_CLASS_MISC
            && subclass == USB_SUBCLASS_MISC_RNDIS
            && proto == USB_PROTO_RNDIS_ETHERNET)
    {
        Some(UsbNetProtocol::Rndis)
    } else {
        None
    }
}

/// Scans a USB Configuration Descriptor bundle for a standard CDC-ECM, CDC-NCM, or RNDIS device.
pub fn parse_usb_net_config(cfg: &[u8]) -> Option<UsbNetConfig> {
    parse_usb_net_config_with_ids(cfg, 0, 0)
}

/// Scans a USB Configuration Descriptor bundle for CDC-ECM, CDC-NCM, RNDIS, or vendor-specific
/// Realtek `RTL8152/8153/8156` and ASIX `AX88179/AX88178A` USB-Ethernet interfaces using the
/// device's `(idVendor, idProduct)` pair.
pub fn parse_usb_net_config_with_ids(cfg: &[u8], vid: u16, pid: u16) -> Option<UsbNetConfig> {
    if cfg.len() < 9 || cfg[1] != USB_DESC_CONFIGURATION {
        return None;
    }
    let config_value = cfg[5];
    let total_len = usize::from(u16::from_le_bytes([cfg[2], cfg[3]]))
        .max(9)
        .min(cfg.len());
    let mut matched_proto: Option<UsbNetProtocol> = None;
    let mut comm_iface = 0u8;
    let mut mac_string_index = 0u8;
    let mut in_data_iface = false;
    let mut data_iface = 0u8;
    let mut data_alt = 0u8;
    let mut bulk_in_ep = 0u8;
    let mut bulk_in_mps = 0u16;
    let mut bulk_out_ep = 0u8;
    let mut bulk_out_mps = 0u16;

    // Fallback tracking for vendor-specific RTL8152 / AX88179 Bulk IN/OUT interfaces.
    let vendor_proto = if is_rtl8152_vid_pid(vid, pid) {
        Some(UsbNetProtocol::Rtl8152)
    } else if is_ax88179_vid_pid(vid, pid) {
        Some(UsbNetProtocol::Ax88179)
    } else {
        None
    };
    let mut in_vendor_iface = false;
    let mut v_iface = 0u8;
    let mut v_alt = 0u8;
    let mut v_bulk_in_ep = 0u8;
    let mut v_bulk_in_mps = 0u16;
    let mut v_bulk_out_ep = 0u8;
    let mut v_bulk_out_mps = 0u16;

    let mut off = 0usize;
    while off + 2 <= total_len {
        let len = usize::from(cfg[off]);
        if len < 2 || off + len > total_len {
            break;
        }
        let dtype = cfg[off + 1];
        let desc = &cfg[off..off + len];
        match dtype {
            USB_DESC_INTERFACE if len >= 9 => {
                let iface_num = desc[2];
                let alt = desc[3];
                let class = desc[5];
                let subclass = desc[6];
                let proto = desc[7];
                in_data_iface = false;
                in_vendor_iface = false;
                if let Some(net_proto) = classify_usb_net_comm(class, subclass, proto) {
                    matched_proto = Some(net_proto);
                    comm_iface = iface_num;
                } else if class == USB_CLASS_CDC_DATA
                    || (matched_proto == Some(UsbNetProtocol::Rndis)
                        && class == USB_CLASS_VENDOR_SPECIFIC)
                {
                    in_data_iface = true;
                    // Prefer the alternate setting that actually carries Bulk endpoints.
                    if bulk_in_ep == 0 || bulk_out_ep == 0 {
                        data_iface = iface_num;
                        data_alt = alt;
                    }
                } else if vendor_proto.is_some() && class == USB_CLASS_VENDOR_SPECIFIC {
                    in_vendor_iface = true;
                    if v_bulk_in_ep == 0 || v_bulk_out_ep == 0 {
                        v_iface = iface_num;
                        v_alt = alt;
                    }
                }
            }
            USB_DESC_CS_INTERFACE if len >= 5 && matched_proto.is_some() => {
                if desc[2] == CDC_CS_SUBTYPE_ETHERNET {
                    mac_string_index = desc[3];
                }
            }
            USB_DESC_ENDPOINT if len >= 7 && (in_data_iface || in_vendor_iface) => {
                let ep_addr = desc[2];
                let attrs = desc[3] & 0x03;
                let mps = u16::from_le_bytes([desc[4], desc[5]]) & 0x07FF;
                if attrs == 0x02 {
                    if in_data_iface {
                        if ep_addr & 0x80 != 0 && bulk_in_ep == 0 {
                            bulk_in_ep = ep_addr & 0x0F;
                            bulk_in_mps = mps;
                        } else if ep_addr & 0x80 == 0 && bulk_out_ep == 0 {
                            bulk_out_ep = ep_addr & 0x0F;
                            bulk_out_mps = mps;
                        }
                    } else if in_vendor_iface {
                        if ep_addr & 0x80 != 0 && v_bulk_in_ep == 0 {
                            v_bulk_in_ep = ep_addr & 0x0F;
                            v_bulk_in_mps = mps;
                        } else if ep_addr & 0x80 == 0 && v_bulk_out_ep == 0 {
                            v_bulk_out_ep = ep_addr & 0x0F;
                            v_bulk_out_mps = mps;
                        }
                    }
                }
            }
            _ => {}
        }
        off += len;
    }

    if let Some(protocol) = matched_proto
        && bulk_in_ep != 0
        && bulk_out_ep != 0
    {
        return Some(UsbNetConfig {
            config_value,
            comm_iface,
            data_iface,
            data_alt,
            mac_string_index,
            bulk_in_ep,
            bulk_in_mps,
            bulk_out_ep,
            bulk_out_mps,
            is_ecm: protocol == UsbNetProtocol::CdcEcm,
            protocol,
        });
    }

    if let Some(protocol) = vendor_proto
        && v_bulk_in_ep != 0
        && v_bulk_out_ep != 0
    {
        return Some(UsbNetConfig {
            config_value,
            comm_iface: v_iface,
            data_iface: v_iface,
            data_alt: v_alt,
            mac_string_index: 0,
            bulk_in_ep: v_bulk_in_ep,
            bulk_in_mps: v_bulk_in_mps,
            bulk_out_ep: v_bulk_out_ep,
            bulk_out_mps: v_bulk_out_mps,
            is_ecm: false,
            protocol,
        });
    }

    None
}

/// Decodes a USB UTF-16LE String Descriptor carrying 12 hex digits (`"525400778899"`)
/// into a 6-byte Ethernet MAC address.
pub fn decode_usb_mac_string(desc: &[u8]) -> Option<[u8; 6]> {
    if desc.len() < 2 + 24 || desc[1] != USB_DESC_STRING {
        return None;
    }
    let declared = usize::from(desc[0]).min(desc.len());
    if declared < 26 {
        return None;
    }
    let mut hex_nibbles = [0u8; 12];
    for (i, nibble) in hex_nibbles.iter_mut().enumerate() {
        let lo = desc[2 + i * 2];
        let hi = desc[2 + i * 2 + 1];
        if hi != 0 {
            return None;
        }
        *nibble = match lo {
            b'0'..=b'9' => lo - b'0',
            b'a'..=b'f' => lo - b'a' + 10,
            b'A'..=b'F' => lo - b'A' + 10,
            _ => return None,
        };
    }
    let mut mac = [0u8; 6];
    for i in 0..6 {
        mac[i] = (hex_nibbles[i * 2] << 4) | hex_nibbles[i * 2 + 1];
    }
    Some(mac)
}

/// Packs `(usb_net_count: u16, mac: [u8; 6])` into one 64-bit IPC info word.
pub const fn pack_usb_net_word(count: u16, mac: [u8; 6]) -> u64 {
    ((count as u64) << 48)
        | ((mac[0] as u64) << 40)
        | ((mac[1] as u64) << 32)
        | ((mac[2] as u64) << 24)
        | ((mac[3] as u64) << 16)
        | ((mac[4] as u64) << 8)
        | (mac[5] as u64)
}

fn read_le_u32(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Encodes a 24-byte `REMOTE_NDIS_INITIALIZE_MSG` control command.
pub fn rndis_encode_init(request_id: u32, max_transfer_size: u32) -> [u8; 24] {
    let mut buf = [0u8; 24];
    buf[0..4].copy_from_slice(&RNDIS_MSG_INIT.to_le_bytes());
    buf[4..8].copy_from_slice(&24u32.to_le_bytes());
    buf[8..12].copy_from_slice(&request_id.to_le_bytes());
    buf[12..16].copy_from_slice(&RNDIS_MAJOR_VERSION.to_le_bytes());
    buf[16..20].copy_from_slice(&RNDIS_MINOR_VERSION.to_le_bytes());
    buf[20..24].copy_from_slice(&max_transfer_size.to_le_bytes());
    buf
}

/// Validates and decodes a `REMOTE_NDIS_INITIALIZE_CMPLT` response (52 bytes minimum).
pub fn rndis_decode_init_complete(buf: &[u8], expected_req_id: u32) -> Option<RndisInitInfo> {
    if buf.len() < 52 {
        return None;
    }
    let msg_type = read_le_u32(buf, 0)?;
    let msg_len = read_le_u32(buf, 4)? as usize;
    let req_id = read_le_u32(buf, 8)?;
    let status = read_le_u32(buf, 12)?;
    if msg_type != RNDIS_MSG_INIT_C
        || msg_len < 52
        || msg_len > buf.len()
        || req_id != expected_req_id
        || status != RNDIS_STATUS_SUCCESS
    {
        return None;
    }
    Some(RndisInitInfo {
        max_packets_per_transfer: read_le_u32(buf, 32)?,
        max_transfer_size: read_le_u32(buf, 36)?,
        packet_alignment_factor: read_le_u32(buf, 40)?,
    })
}

/// Encodes a 28-byte `REMOTE_NDIS_QUERY_MSG` for a zero-input NDIS OID (such as MAC address).
pub fn rndis_encode_query(request_id: u32, oid: u32) -> [u8; 28] {
    let mut buf = [0u8; 28];
    buf[0..4].copy_from_slice(&RNDIS_MSG_QUERY.to_le_bytes());
    buf[4..8].copy_from_slice(&28u32.to_le_bytes());
    buf[8..12].copy_from_slice(&request_id.to_le_bytes());
    buf[12..16].copy_from_slice(&oid.to_le_bytes());
    // InformationBufferLength = 0, InformationBufferOffset = 0, DeviceVcHandle = 0
    buf
}

/// Validates and decodes a 6-byte Ethernet MAC from `REMOTE_NDIS_QUERY_CMPLT`.
pub fn rndis_decode_query_mac(buf: &[u8], expected_req_id: u32) -> Option<[u8; 6]> {
    if buf.len() < 24 {
        return None;
    }
    let msg_type = read_le_u32(buf, 0)?;
    let msg_len = read_le_u32(buf, 4)? as usize;
    let req_id = read_le_u32(buf, 8)?;
    let status = read_le_u32(buf, 12)?;
    let info_len = read_le_u32(buf, 16)? as usize;
    let info_off = read_le_u32(buf, 20)? as usize;
    if msg_type != RNDIS_MSG_QUERY_C
        || msg_len < 24
        || msg_len > buf.len()
        || req_id != expected_req_id
        || status != RNDIS_STATUS_SUCCESS
        || info_len < 6
    {
        return None;
    }
    let start = 8usize.checked_add(info_off)?;
    let end = start.checked_add(info_len)?;
    if end > msg_len || start + 6 > buf.len() {
        return None;
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&buf[start..start + 6]);
    Some(mac)
}

/// Encodes a 32-byte `REMOTE_NDIS_SET_MSG` carrying one 32-bit little-endian OID parameter.
pub fn rndis_encode_set_u32(request_id: u32, oid: u32, value: u32) -> [u8; 32] {
    let mut buf = [0u8; 32];
    buf[0..4].copy_from_slice(&RNDIS_MSG_SET.to_le_bytes());
    buf[4..8].copy_from_slice(&32u32.to_le_bytes());
    buf[8..12].copy_from_slice(&request_id.to_le_bytes());
    buf[12..16].copy_from_slice(&oid.to_le_bytes());
    buf[16..20].copy_from_slice(&4u32.to_le_bytes()); // InformationBufferLength = 4
    buf[20..24].copy_from_slice(&20u32.to_le_bytes()); // Offset relative to byte 8 -> byte 28
    buf[28..32].copy_from_slice(&value.to_le_bytes());
    buf
}

/// Validates a `REMOTE_NDIS_SET_CMPLT` response (16 bytes minimum).
pub fn rndis_decode_set_complete(buf: &[u8], expected_req_id: u32) -> bool {
    let (Some(msg_type), Some(msg_len), Some(req_id), Some(status)) = (
        read_le_u32(buf, 0),
        read_le_u32(buf, 4),
        read_le_u32(buf, 8),
        read_le_u32(buf, 12),
    ) else {
        return false;
    };
    msg_type == RNDIS_MSG_SET_C
        && (msg_len as usize) >= 16
        && (msg_len as usize) <= buf.len()
        && req_id == expected_req_id
        && status == RNDIS_STATUS_SUCCESS
}

/// Wraps one raw Ethernet frame (`14..=1514` bytes) in a 44-byte `REMOTE_NDIS_PACKET_MSG`.
pub fn rndis_wrap_packet(eth_frame: &[u8]) -> Option<Vec<u8>> {
    if !(MIN_ETH_FRAME_BYTES..=MAX_ETH_FRAME_BYTES).contains(&eth_frame.len()) {
        return None;
    }
    let total_len = RNDIS_PACKET_HDR_LEN.checked_add(eth_frame.len())?;
    let mut out = Vec::with_capacity(total_len);
    out.resize(RNDIS_PACKET_HDR_LEN, 0);
    out[0..4].copy_from_slice(&RNDIS_MSG_PACKET.to_le_bytes());
    out[4..8].copy_from_slice(&(total_len as u32).to_le_bytes());
    // DataOffset is relative to byte 8 (`8 + 36 = 44 = RNDIS_PACKET_HDR_LEN`).
    out[8..12].copy_from_slice(&36u32.to_le_bytes());
    out[12..16].copy_from_slice(&(eth_frame.len() as u32).to_le_bytes());
    out.extend_from_slice(eth_frame);
    Some(out)
}

/// Extracts one or more coalesced Ethernet frames from a Bulk IN `REMOTE_NDIS_PACKET_MSG` buffer.
///
/// Stops safely on truncated/malformed trailers without panicking or allocating unbounded buffers.
pub fn rndis_unwrap_packets(bulk_in: &[u8], out: &mut Vec<Vec<u8>>) {
    let mut off = 0usize;
    while off + RNDIS_PACKET_HDR_LEN <= bulk_in.len() {
        let Some(msg_type) = read_le_u32(bulk_in, off) else {
            break;
        };
        let Some(raw_len) = read_le_u32(bulk_in, off + 4) else {
            break;
        };
        let msg_len = raw_len as usize;
        if msg_type != RNDIS_MSG_PACKET || msg_len < RNDIS_PACKET_HDR_LEN {
            break;
        }
        let Some(msg_end) = off.checked_add(msg_len) else {
            break;
        };
        if msg_end > bulk_in.len() {
            break;
        }
        let Some(data_off) = read_le_u32(bulk_in, off + 8).map(|v| v as usize) else {
            break;
        };
        let Some(data_len) = read_le_u32(bulk_in, off + 12).map(|v| v as usize) else {
            break;
        };
        if let Some(rel_start) = 8usize.checked_add(data_off)
            && let Some(rel_end) = rel_start.checked_add(data_len)
            && rel_start >= RNDIS_PACKET_HDR_LEN
            && rel_end <= msg_len
            && (MIN_ETH_FRAME_BYTES..=MAX_ETH_FRAME_BYTES).contains(&data_len)
        {
            out.push(bulk_in[off + rel_start..off + rel_end].to_vec());
        }
        off = msg_end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn parses_cdc_ecm_descriptors_and_utf16le_mac_string() {
        let mut cfg = Vec::new();
        // Config descriptor (9 bytes), config_value = 2, wTotalLength = 54
        cfg.extend_from_slice(&[9, USB_DESC_CONFIGURATION, 54, 0, 2, 2, 0, 0x80, 50]);
        // Comm interface 0: CDC-ECM (02:06:00)
        cfg.extend_from_slice(&[9, USB_DESC_INTERFACE, 0, 0, 1, 0x02, 0x06, 0x00, 0]);
        // Ethernet Functional Descriptor: iMACAddress = 4
        cfg.extend_from_slice(&[
            13,
            USB_DESC_CS_INTERFACE,
            CDC_CS_SUBTYPE_ETHERNET,
            4,
            0,
            0,
            0,
            0,
            0xEA,
            0x05,
            0,
            0,
            0,
        ]);
        // Data interface 1 alt 1: CDC-Data (0A:00:00) with 2 Bulk endpoints
        cfg.extend_from_slice(&[9, USB_DESC_INTERFACE, 1, 1, 2, 0x0A, 0x00, 0x00, 0]);
        cfg.extend_from_slice(&[7, USB_DESC_ENDPOINT, 0x82, 0x02, 0x00, 0x02, 0]);
        cfg.extend_from_slice(&[7, USB_DESC_ENDPOINT, 0x03, 0x02, 0x00, 0x02, 0]);

        let parsed = parse_usb_net_config(&cfg).unwrap();
        assert!(parsed.is_ecm);
        assert_eq!(parsed.protocol, UsbNetProtocol::CdcEcm);
        assert_eq!(parsed.config_value, 2);
        assert_eq!(parsed.data_iface, 1);
        assert_eq!(parsed.data_alt, 1);
        assert_eq!(parsed.mac_string_index, 4);
        assert_eq!(parsed.bulk_in_ep, 2);
        assert_eq!(parsed.bulk_out_ep, 3);

        let mut str_desc = Vec::from([26u8, USB_DESC_STRING]);
        for ch in b"525400778899" {
            str_desc.push(*ch);
            str_desc.push(0);
        }
        assert_eq!(
            decode_usb_mac_string(&str_desc),
            Some([0x52, 0x54, 0x00, 0x77, 0x88, 0x99])
        );
    }

    #[test]
    fn parses_all_three_rndis_class_triples() {
        for (class, subclass, proto) in [
            (0x02u8, 0x02u8, 0xFFu8), // QEMU usb-net / Linux g_ether
            (0xE0, 0x01, 0x03),       // Wireless / Android USB tethering
            (0xEF, 0x04, 0x01),       // Misc / modern Windows USB-C RNDIS
        ] {
            let mut cfg = Vec::new();
            cfg.extend_from_slice(&[9, USB_DESC_CONFIGURATION, 41, 0, 2, 1, 0, 0x80, 50]);
            cfg.extend_from_slice(&[9, USB_DESC_INTERFACE, 0, 0, 1, class, subclass, proto, 0]);
            cfg.extend_from_slice(&[9, USB_DESC_INTERFACE, 1, 0, 2, 0x0A, 0x00, 0x00, 0]);
            cfg.extend_from_slice(&[7, USB_DESC_ENDPOINT, 0x81, 0x02, 0x00, 0x02, 0]);
            cfg.extend_from_slice(&[7, USB_DESC_ENDPOINT, 0x02, 0x02, 0x00, 0x02, 0]);

            let parsed = parse_usb_net_config(&cfg).expect("RNDIS config parsed");
            assert!(!parsed.is_ecm);
            assert_eq!(parsed.protocol, UsbNetProtocol::Rndis);
            assert_eq!(parsed.config_value, 1);
            assert_eq!(parsed.comm_iface, 0);
            assert_eq!(parsed.data_iface, 1);
            assert_eq!(parsed.bulk_in_ep, 1);
            assert_eq!(parsed.bulk_out_ep, 2);
        }
    }

    #[test]
    fn rndis_control_and_coalesced_packet_codecs_round_trip_and_reject_malformed() {
        let init_cmd = rndis_encode_init(1, 2048);
        assert_eq!(read_le_u32(&init_cmd, 0), Some(RNDIS_MSG_INIT));
        assert_eq!(read_le_u32(&init_cmd, 4), Some(24));
        assert_eq!(read_le_u32(&init_cmd, 8), Some(1));
        assert_eq!(read_le_u32(&init_cmd, 20), Some(2048));

        let mut init_cmplt = vec![0u8; 52];
        init_cmplt[0..4].copy_from_slice(&RNDIS_MSG_INIT_C.to_le_bytes());
        init_cmplt[4..8].copy_from_slice(&52u32.to_le_bytes());
        init_cmplt[8..12].copy_from_slice(&1u32.to_le_bytes());
        init_cmplt[32..36].copy_from_slice(&4u32.to_le_bytes());
        init_cmplt[36..40].copy_from_slice(&4096u32.to_le_bytes());
        init_cmplt[40..44].copy_from_slice(&2u32.to_le_bytes());
        let info = rndis_decode_init_complete(&init_cmplt, 1).unwrap();
        assert_eq!(info.max_packets_per_transfer, 4);
        assert_eq!(info.max_transfer_size, 4096);
        assert_eq!(info.packet_alignment_factor, 2);
        assert_eq!(rndis_decode_init_complete(&init_cmplt, 99), None);

        let q = rndis_encode_query(2, OID_802_3_CURRENT_ADDRESS);
        assert_eq!(read_le_u32(&q, 12), Some(OID_802_3_CURRENT_ADDRESS));
        let mut q_cmplt = vec![0u8; 30];
        q_cmplt[0..4].copy_from_slice(&RNDIS_MSG_QUERY_C.to_le_bytes());
        q_cmplt[4..8].copy_from_slice(&30u32.to_le_bytes());
        q_cmplt[8..12].copy_from_slice(&2u32.to_le_bytes());
        q_cmplt[16..20].copy_from_slice(&6u32.to_le_bytes());
        q_cmplt[20..24].copy_from_slice(&16u32.to_le_bytes()); // 8 + 16 = 24
        q_cmplt[24..30].copy_from_slice(&[0x52, 0x54, 0x00, 0x11, 0x22, 0x33]);
        assert_eq!(
            rndis_decode_query_mac(&q_cmplt, 2),
            Some([0x52, 0x54, 0x00, 0x11, 0x22, 0x33])
        );

        let set_cmd = rndis_encode_set_u32(
            3,
            OID_GEN_CURRENT_PACKET_FILTER,
            RNDIS_PACKET_FILTER_DEFAULT,
        );
        assert_eq!(read_le_u32(&set_cmd, 28), Some(RNDIS_PACKET_FILTER_DEFAULT));
        let mut set_cmplt = vec![0u8; 16];
        set_cmplt[0..4].copy_from_slice(&RNDIS_MSG_SET_C.to_le_bytes());
        set_cmplt[4..8].copy_from_slice(&16u32.to_le_bytes());
        set_cmplt[8..12].copy_from_slice(&3u32.to_le_bytes());
        assert!(rndis_decode_set_complete(&set_cmplt, 3));
        assert!(!rndis_decode_set_complete(&set_cmplt, 4));

        // Wrap and unwrap 2 coalesced Ethernet frames + reject undersized/oversized frames.
        assert_eq!(rndis_wrap_packet(&[0u8; 13]), None);
        assert_eq!(rndis_wrap_packet(&vec![0u8; MAX_ETH_FRAME_BYTES + 1]), None);
        let f1 = vec![0xAAu8; 60];
        let f2 = vec![0xBBu8; 96];
        let mut combined = rndis_wrap_packet(&f1).unwrap();
        combined.extend_from_slice(&rndis_wrap_packet(&f2).unwrap());
        let mut decoded = Vec::new();
        rndis_unwrap_packets(&combined, &mut decoded);
        assert_eq!(decoded, vec![f1, f2]);

        // Truncated/overflowing packet is ignored safely without panicking.
        let mut corrupt = vec![0u8; 44];
        corrupt[0..4].copy_from_slice(&RNDIS_MSG_PACKET.to_le_bytes());
        corrupt[4..8].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        let mut bad_out = Vec::new();
        rndis_unwrap_packets(&corrupt, &mut bad_out);
        assert!(bad_out.is_empty());
    }

    #[test]
    fn parses_cdc_ncm_and_vendor_rtl8152_ax88179_configs() {
        // 1. Standard USB CDC-NCM (02:0D:00 + CDC-Data alt 1)
        let mut ncm_cfg = Vec::new();
        ncm_cfg.extend_from_slice(&[9, USB_DESC_CONFIGURATION, 54, 0, 2, 2, 0, 0x80, 50]);
        ncm_cfg.extend_from_slice(&[9, USB_DESC_INTERFACE, 0, 0, 1, 0x02, 0x0D, 0x00, 0]);
        ncm_cfg.extend_from_slice(&[
            13,
            USB_DESC_CS_INTERFACE,
            CDC_CS_SUBTYPE_ETHERNET,
            5,
            0,
            0,
            0,
            0,
            0xEA,
            0x05,
            0,
            0,
            0,
        ]);
        ncm_cfg.extend_from_slice(&[9, USB_DESC_INTERFACE, 1, 1, 2, 0x0A, 0x00, 0x01, 0]);
        ncm_cfg.extend_from_slice(&[7, USB_DESC_ENDPOINT, 0x81, 0x02, 0x00, 0x04, 0]); // 1024B USB3
        ncm_cfg.extend_from_slice(&[7, USB_DESC_ENDPOINT, 0x02, 0x02, 0x00, 0x04, 0]);
        let parsed_ncm = parse_usb_net_config(&ncm_cfg).expect("CDC-NCM parsed");
        assert_eq!(parsed_ncm.protocol, UsbNetProtocol::CdcNcm);
        assert!(parsed_ncm.protocol.is_standard_cdc());
        assert_eq!(parsed_ncm.protocol.wire_code(), USB_NET_PROTO_CDC_NCM);
        assert_eq!(parsed_ncm.mac_string_index, 5);
        assert_eq!(parsed_ncm.bulk_in_mps, 1024);

        // 2. Vendor-specific Realtek RTL8153 (0x0BDA:0x8153) & ASIX AX88179 (0x0B95:0x1790)
        let mut vendor_cfg = Vec::new();
        vendor_cfg.extend_from_slice(&[9, USB_DESC_CONFIGURATION, 32, 0, 1, 1, 0, 0x80, 50]);
        vendor_cfg.extend_from_slice(&[9, USB_DESC_INTERFACE, 0, 0, 2, 0xFF, 0xFF, 0x00, 0]);
        vendor_cfg.extend_from_slice(&[7, USB_DESC_ENDPOINT, 0x81, 0x02, 0x00, 0x04, 0]);
        vendor_cfg.extend_from_slice(&[7, USB_DESC_ENDPOINT, 0x02, 0x02, 0x00, 0x04, 0]);

        assert!(parse_usb_net_config(&vendor_cfg).is_none());
        let rtl = parse_usb_net_config_with_ids(&vendor_cfg, 0x0BDA, 0x8153).expect("RTL8153");
        assert_eq!(rtl.protocol, UsbNetProtocol::Rtl8152);
        assert_eq!(rtl.protocol.wire_code(), USB_NET_PROTO_RTL8152);
        assert!(!rtl.protocol.is_standard_cdc());

        let asix = parse_usb_net_config_with_ids(&vendor_cfg, 0x0B95, 0x1790).expect("AX88179");
        assert_eq!(asix.protocol, UsbNetProtocol::Ax88179);
        assert_eq!(asix.protocol.wire_code(), USB_NET_PROTO_AX88179);
    }
}
