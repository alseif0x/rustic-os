// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` codecs for universal USB-Ethernet protocols beyond CDC-ECM/RNDIS:
//! - USB `CDC-NCM` 1.0 (`02:0D`): `NTH16`/`NDP16` TX/RX & `NTH32`/`NDP32` RX coalescing
//! - Realtek `RTL8152`/`RTL8153`/`RTL8156` (`r8152`): OCP register setups & 8B TX / 24B RX framing
//! - ASIX `AX88179`/`AX88178A` (`ax88179_178a`): MAC register setups & 8B TX / trailer RX framing
//!
//! Operates strictly under `#![forbid(unsafe_code)]` with bounded loops and checked arithmetic.

use alloc::vec::Vec;

use crate::net_proto::{MAX_ETH_FRAME_BYTES, MIN_ETH_FRAME_BYTES};

// ---------------------------------------------------------------------------
// USB CDC-NCM 1.0 (`02:0D`)
// ---------------------------------------------------------------------------

pub const USB_SUBCLASS_NCM: u8 = 0x0D;
pub const USB_CDC_NCM_GET_NTB_PARAMETERS: u8 = 0x80;
pub const USB_CDC_NCM_SET_NTB_FORMAT: u8 = 0x84;
pub const USB_CDC_NCM_SET_NTB_INPUT_SIZE: u8 = 0x86;

pub const NCM_NTH16_SIGNATURE: u32 = 0x484D_434E; // "NCMH"
pub const NCM_NDP16_NOCRC_SIG: u32 = 0x304D_434E; // "NCM0"
pub const NCM_NDP16_CRC_SIG: u32 = 0x314D_434E; // "NCM1"

pub const NCM_NTH32_SIGNATURE: u32 = 0x686D_636E; // "ncmh"
pub const NCM_NDP32_NOCRC_SIG: u32 = 0x306D_636E; // "ncm0"
pub const NCM_NDP32_CRC_SIG: u32 = 0x316D_636E; // "ncm1"

pub const NCM_NTH16_LEN: usize = 12;
pub const NCM_NDP16_SINGLE_LEN: usize = 16;
pub const NCM_NTH32_LEN: usize = 32;
pub const NCM_NDP32_HDR_LEN: usize = 16;

const NCM_MAX_NDPS: usize = 16;
const NCM_MAX_DATAGRAMS: usize = 32;

/// Decoded 28-byte USB CDC-NCM `GET_NTB_PARAMETERS` structure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NtbParameters {
    pub ntb_formats_supported: u16,
    pub ntb_in_max_size: u32,
    pub ndp_in_divisor: u16,
    pub ndp_in_payload_remainder: u16,
    pub ndp_in_alignment: u16,
    pub ntb_out_max_size: u32,
    pub ndp_out_divisor: u16,
    pub ndp_out_payload_remainder: u16,
    pub ndp_out_alignment: u16,
    pub ntb_out_max_datagrams: u16,
}

fn read_le_u16(buf: &[u8], off: usize) -> Option<u16> {
    let s = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_le_u32(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Decodes a 28-byte CDC-NCM `NTB_PARAMETERS` response.
pub fn ncm_decode_ntb_parameters(buf: &[u8]) -> Option<NtbParameters> {
    if buf.len() < 28 {
        return None;
    }
    let length = read_le_u16(buf, 0)?;
    if length < 28 {
        return None;
    }
    Some(NtbParameters {
        ntb_formats_supported: read_le_u16(buf, 2)?,
        ntb_in_max_size: read_le_u32(buf, 4)?,
        ndp_in_divisor: read_le_u16(buf, 8)?,
        ndp_in_payload_remainder: read_le_u16(buf, 10)?,
        ndp_in_alignment: read_le_u16(buf, 12)?,
        ntb_out_max_size: read_le_u32(buf, 16)?,
        ndp_out_divisor: read_le_u16(buf, 20)?,
        ndp_out_payload_remainder: read_le_u16(buf, 22)?,
        ndp_out_alignment: read_le_u16(buf, 24)?,
        ntb_out_max_datagrams: read_le_u16(buf, 26)?,
    })
}

/// Wraps one Ethernet frame (`14..=1514` bytes) in a USB CDC-NCM 1.0 `NTB16` transfer block.
///
/// Layout: `NTH16` (12B) + `NDP16` (16B, 1 datagram entry + zero terminator) + Ethernet frame.
/// Datagram starts at offset 28 (4-byte aligned); max length is `28 + 1514 = 1542` bytes.
pub fn ncm_wrap_ntb16(eth_frame: &[u8], sequence: u16) -> Option<Vec<u8>> {
    if !(MIN_ETH_FRAME_BYTES..=MAX_ETH_FRAME_BYTES).contains(&eth_frame.len()) {
        return None;
    }
    let payload_off = NCM_NTH16_LEN + NCM_NDP16_SINGLE_LEN; // 28
    let total_len = payload_off.checked_add(eth_frame.len())?;
    let total_u16 = u16::try_from(total_len).ok()?;

    let mut out = Vec::with_capacity(total_len);
    // NTH16 (12 bytes)
    out.extend_from_slice(&NCM_NTH16_SIGNATURE.to_le_bytes());
    out.extend_from_slice(&(NCM_NTH16_LEN as u16).to_le_bytes());
    out.extend_from_slice(&sequence.to_le_bytes());
    out.extend_from_slice(&total_u16.to_le_bytes());
    out.extend_from_slice(&(NCM_NTH16_LEN as u16).to_le_bytes()); // wNdpIndex = 12

    // NDP16 (16 bytes: 8B header + 4B datagram entry + 4B zero terminator)
    out.extend_from_slice(&NCM_NDP16_NOCRC_SIG.to_le_bytes());
    out.extend_from_slice(&(NCM_NDP16_SINGLE_LEN as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // wNextNdpIndex = 0
    out.extend_from_slice(&(payload_off as u16).to_le_bytes());
    out.extend_from_slice(&(eth_frame.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());

    out.extend_from_slice(eth_frame);
    Some(out)
}

/// Extracts all valid Ethernet frames from a USB CDC-NCM `NTB16` or `NTB32` Bulk IN transfer.
pub fn ncm_unwrap_ntb(bulk_in: &[u8], out: &mut Vec<Vec<u8>>) {
    let Some(sig) = read_le_u32(bulk_in, 0) else {
        return;
    };
    match sig {
        NCM_NTH16_SIGNATURE => ncm_unwrap_ntb16(bulk_in, out),
        NCM_NTH32_SIGNATURE => ncm_unwrap_ntb32(bulk_in, out),
        _ => {}
    }
}

fn ncm_unwrap_ntb16(buf: &[u8], out: &mut Vec<Vec<u8>>) {
    let (Some(hdr_len), Some(block_len), Some(mut ndp_idx)) = (
        read_le_u16(buf, 4).map(usize::from),
        read_le_u16(buf, 8).map(usize::from),
        read_le_u16(buf, 10).map(usize::from),
    ) else {
        return;
    };
    if hdr_len < NCM_NTH16_LEN || block_len < NCM_NTH16_LEN || block_len > buf.len() {
        return;
    }

    let mut extracted = 0usize;
    for _ in 0..NCM_MAX_NDPS {
        if ndp_idx < hdr_len || ndp_idx + 12 > block_len {
            break;
        }
        let Some(ndp_sig) = read_le_u32(buf, ndp_idx) else {
            break;
        };
        if ndp_sig != NCM_NDP16_NOCRC_SIG && ndp_sig != NCM_NDP16_CRC_SIG {
            break;
        }
        let Some(ndp_len) = read_le_u16(buf, ndp_idx + 4).map(usize::from) else {
            break;
        };
        let Some(next_ndp) = read_le_u16(buf, ndp_idx + 6).map(usize::from) else {
            break;
        };
        let Some(ndp_end) = ndp_idx.checked_add(ndp_len) else {
            break;
        };
        if ndp_len < 12 || ndp_end > block_len {
            break;
        }

        let mut pos = ndp_idx + 8;
        while pos + 4 <= ndp_end && extracted < NCM_MAX_DATAGRAMS {
            let (Some(dg_idx), Some(dg_len)) = (
                read_le_u16(buf, pos).map(usize::from),
                read_le_u16(buf, pos + 2).map(usize::from),
            ) else {
                break;
            };
            if dg_idx == 0 && dg_len == 0 {
                break;
            }
            if dg_idx >= hdr_len
                && let Some(dg_end) = dg_idx.checked_add(dg_len)
                && dg_end <= block_len
            {
                let eth_len = if ndp_sig == NCM_NDP16_CRC_SIG && dg_len >= MIN_ETH_FRAME_BYTES + 4 {
                    dg_len - 4
                } else {
                    dg_len
                };
                if (MIN_ETH_FRAME_BYTES..=MAX_ETH_FRAME_BYTES).contains(&eth_len) {
                    out.push(buf[dg_idx..dg_idx + eth_len].to_vec());
                    extracted += 1;
                }
            }
            pos += 4;
        }

        if next_ndp == 0 || next_ndp <= ndp_idx {
            break;
        }
        ndp_idx = next_ndp;
    }
}

fn ncm_unwrap_ntb32(buf: &[u8], out: &mut Vec<Vec<u8>>) {
    if buf.len() < NCM_NTH32_LEN {
        return;
    }
    let (Some(hdr_len), Some(block_len), Some(mut ndp_idx)) = (
        read_le_u16(buf, 4).map(usize::from),
        read_le_u32(buf, 8).map(|v| v as usize),
        read_le_u32(buf, 12).map(|v| v as usize),
    ) else {
        return;
    };
    if hdr_len < NCM_NTH32_LEN || block_len < NCM_NTH32_LEN || block_len > buf.len() {
        return;
    }

    let mut extracted = 0usize;
    for _ in 0..NCM_MAX_NDPS {
        if ndp_idx < hdr_len || ndp_idx + NCM_NDP32_HDR_LEN + 8 > block_len {
            break;
        }
        let Some(ndp_sig) = read_le_u32(buf, ndp_idx) else {
            break;
        };
        if ndp_sig != NCM_NDP32_NOCRC_SIG && ndp_sig != NCM_NDP32_CRC_SIG {
            break;
        }
        let Some(ndp_len) = read_le_u16(buf, ndp_idx + 4).map(usize::from) else {
            break;
        };
        let Some(next_ndp) = read_le_u32(buf, ndp_idx + 8).map(|v| v as usize) else {
            break;
        };
        let Some(ndp_end) = ndp_idx.checked_add(ndp_len) else {
            break;
        };
        if ndp_len < NCM_NDP32_HDR_LEN + 8 || ndp_end > block_len {
            break;
        }

        let mut pos = ndp_idx + NCM_NDP32_HDR_LEN;
        while pos + 8 <= ndp_end && extracted < NCM_MAX_DATAGRAMS {
            let (Some(dg_idx), Some(dg_len)) = (
                read_le_u32(buf, pos).map(|v| v as usize),
                read_le_u32(buf, pos + 4).map(|v| v as usize),
            ) else {
                break;
            };
            if dg_idx == 0 && dg_len == 0 {
                break;
            }
            if dg_idx >= hdr_len
                && let Some(dg_end) = dg_idx.checked_add(dg_len)
                && dg_end <= block_len
            {
                let eth_len = if ndp_sig == NCM_NDP32_CRC_SIG && dg_len >= MIN_ETH_FRAME_BYTES + 4 {
                    dg_len - 4
                } else {
                    dg_len
                };
                if (MIN_ETH_FRAME_BYTES..=MAX_ETH_FRAME_BYTES).contains(&eth_len) {
                    out.push(buf[dg_idx..dg_idx + eth_len].to_vec());
                    extracted += 1;
                }
            }
            pos += 8;
        }

        if next_ndp == 0 || next_ndp <= ndp_idx {
            break;
        }
        ndp_idx = next_ndp;
    }
}

// ---------------------------------------------------------------------------
// Realtek RTL8152 / RTL8153 / RTL8156 (`r8152` USB-Ethernet)
// ---------------------------------------------------------------------------

pub const RTL8152_REQ_REGS: u8 = 0x05;
pub const RTL8152_MCU_TYPE_USB: u16 = 0x0000;
pub const RTL8152_MCU_TYPE_PLA: u16 = 0x0100;
pub const RTL8152_PLA_IDR: u16 = 0xC000;
pub const RTL8152_PLA_RCR: u16 = 0xC010;
pub const RTL8152_PLA_CR: u16 = 0xE813;

pub const RTL8152_RCR_DEFAULT: u32 = 0x0000_000F; // AAP | APM | AM | AB
pub const RTL8152_CR_RE_TE: u8 = 0x0C; // RX Enable | TX Enable

pub const RTL8152_TX_DESC_LEN: usize = 8;
pub const RTL8152_RX_DESC_LEN: usize = 24;
pub const RTL8152_TX_FS: u32 = 1 << 31;
pub const RTL8152_TX_LS: u32 = 1 << 30;
pub const RTL8152_RX_LEN_MASK: u32 = 0x7FFF;
const ETH_FCS_LEN: usize = 4;

/// Matches USB Vendor/Product IDs for Realtek RTL8152/RTL8153/RTL8156 and common OEM dongles.
pub const fn is_rtl8152_vid_pid(vid: u16, pid: u16) -> bool {
    match vid {
        0x0BDA => matches!(pid, 0x8050 | 0x8152 | 0x8153 | 0x8155 | 0x8156),
        0x045E => matches!(pid, 0x07AB | 0x07C6 | 0x0927), // Microsoft Surface Ethernet
        0x17EF => matches!(pid, 0x304F | 0x3052 | 0x3062 | 0x3069 | 0x7205 | 0x720C), // Lenovo
        0x2357 => matches!(pid, 0x0601),                   // TP-Link UE300
        0x04E8 => matches!(pid, 0xA101),                   // Samsung USB-C Ethernet
        0x413C => matches!(pid, 0x81B6 | 0xA101),          // Dell USB-C / Dock Ethernet
        0x0B05 => matches!(pid, 0x1976),                   // ASUS USB-C Ethernet
        _ => false,
    }
}

/// Builds an 8-byte USB Control IN setup packet for reading Realtek RTL8152/8153 OCP registers.
pub const fn rtl8152_ocp_read_setup(index: u16, mcu_type: u16, len: u16) -> [u8; 8] {
    let val = index.to_le_bytes();
    let idx = (mcu_type | 0x00FF).to_le_bytes();
    let l = len.to_le_bytes();
    [
        0xC0,
        RTL8152_REQ_REGS,
        val[0],
        val[1],
        idx[0],
        idx[1],
        l[0],
        l[1],
    ]
}

/// Builds an 8-byte USB Control OUT setup packet for writing Realtek RTL8152/8153 OCP registers.
pub const fn rtl8152_ocp_write_setup(index: u16, mcu_type: u16, byte_en: u8, len: u16) -> [u8; 8] {
    let val = index.to_le_bytes();
    let idx = (mcu_type | (byte_en as u16)).to_le_bytes();
    let l = len.to_le_bytes();
    [
        0x40,
        RTL8152_REQ_REGS,
        val[0],
        val[1],
        idx[0],
        idx[1],
        l[0],
        l[1],
    ]
}

/// Wraps an Ethernet frame with the 8-byte Realtek RTL8152/8153 TX descriptor.
pub fn rtl8152_wrap_tx(eth_frame: &[u8]) -> Option<Vec<u8>> {
    if !(MIN_ETH_FRAME_BYTES..=MAX_ETH_FRAME_BYTES).contains(&eth_frame.len()) {
        return None;
    }
    let opts1 = RTL8152_TX_FS | RTL8152_TX_LS | (eth_frame.len() as u32);
    let mut out = Vec::with_capacity(RTL8152_TX_DESC_LEN + eth_frame.len());
    out.extend_from_slice(&opts1.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(eth_frame);
    Some(out)
}

/// Extracts one or more 8-byte-aligned coalesced Ethernet frames from a Realtek RTL8152/8153
/// Bulk IN buffer (`24B rx_desc + payload + 4B FCS`, aligned up to 8 bytes per packet).
pub fn rtl8152_unwrap_rx(bulk_in: &[u8], out: &mut Vec<Vec<u8>>) {
    let mut off = 0usize;
    let mut extracted = 0usize;
    while off + RTL8152_RX_DESC_LEN <= bulk_in.len() && extracted < NCM_MAX_DATAGRAMS {
        let Some(opts1) = read_le_u32(bulk_in, off) else {
            break;
        };
        let pkt_len = (opts1 & RTL8152_RX_LEN_MASK) as usize;
        if pkt_len < MIN_ETH_FRAME_BYTES + ETH_FCS_LEN {
            break;
        }
        let Some(payload_start) = off.checked_add(RTL8152_RX_DESC_LEN) else {
            break;
        };
        let Some(payload_end) = payload_start.checked_add(pkt_len) else {
            break;
        };
        if payload_end > bulk_in.len() {
            break;
        }
        let eth_len = pkt_len - ETH_FCS_LEN;
        if (MIN_ETH_FRAME_BYTES..=MAX_ETH_FRAME_BYTES).contains(&eth_len) {
            out.push(bulk_in[payload_start..payload_start + eth_len].to_vec());
            extracted += 1;
        }
        // Realtek USB RX aggregation aligns each packet boundary up to 8 bytes.
        let Some(next) = payload_end.checked_add(7).map(|v| v & !7) else {
            break;
        };
        if next <= off {
            break;
        }
        off = next;
    }
}

// ---------------------------------------------------------------------------
// ASIX AX88179 / AX88178A USB 3.0 Gigabit Ethernet
// ---------------------------------------------------------------------------

pub const AX88179_ACCESS_MAC: u8 = 0x01;
pub const AX88179_MAC_RX_CTL: u16 = 0x000B;
pub const AX88179_MAC_NODE_ID: u16 = 0x0010;

/// Enable RX (`START | AB | AMALL | DROPCRCERR`) without 2-byte IP alignment padding.
pub const AX88179_RX_CTL_DEFAULT: u16 = 0x018A;

pub const AX88179_TX_HDR_LEN: usize = 8;
pub const AX88179_RXHDR_CRC_ERR: u32 = 1 << 29;
pub const AX88179_RXHDR_DROP_ERR: u32 = 1 << 31;

/// Matches USB Vendor/Product IDs for ASIX AX88179/AX88178A and common OEM USB-Ethernet dongles.
pub const fn is_ax88179_vid_pid(vid: u16, pid: u16) -> bool {
    match vid {
        0x0B95 => matches!(pid, 0x178A | 0x1790 | 0x179A), // ASIX AX88178A / AX88179 / AX88179A
        0x2001 => matches!(pid, 0x4A00),                   // D-Link DUB-1312
        0x0DF6 => matches!(pid, 0x0072),                   // Sitecom LN-032
        0x17EF => matches!(pid, 0x304B),                   // Lenovo ThinkPad USB 3.0 Ethernet
        0x04E8 => matches!(pid, 0xA100),                   // Samsung USB 3.0 Ethernet
        0x050D => matches!(pid, 0x0128),                   // Belkin B2B128
        0x04B4 => matches!(pid, 0x3610),                   // Cypress GX3 / StarTech
        _ => false,
    }
}

/// Builds an 8-byte USB Control IN setup packet to read an ASIX AX88179 MAC register.
pub const fn ax88179_mac_read_setup(reg: u16, len: u16) -> [u8; 8] {
    let val = reg.to_le_bytes();
    let idx = len.to_le_bytes();
    [
        0xC0,
        AX88179_ACCESS_MAC,
        val[0],
        val[1],
        idx[0],
        idx[1],
        idx[0],
        idx[1],
    ]
}

/// Builds an 8-byte USB Control OUT setup packet to write an ASIX AX88179 MAC register.
pub const fn ax88179_mac_write_setup(reg: u16, len: u16) -> [u8; 8] {
    let val = reg.to_le_bytes();
    let idx = len.to_le_bytes();
    [
        0x40,
        AX88179_ACCESS_MAC,
        val[0],
        val[1],
        idx[0],
        idx[1],
        idx[0],
        idx[1],
    ]
}

/// Wraps an Ethernet frame with the 8-byte ASIX AX88179 TX header (`u32 len` + `u32 0`).
pub fn ax88179_wrap_tx(eth_frame: &[u8]) -> Option<Vec<u8>> {
    if !(MIN_ETH_FRAME_BYTES..=MAX_ETH_FRAME_BYTES).contains(&eth_frame.len()) {
        return None;
    }
    let mut out = Vec::with_capacity(AX88179_TX_HDR_LEN + eth_frame.len());
    out.extend_from_slice(&(eth_frame.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(eth_frame);
    Some(out)
}

/// Decodes coalesced Ethernet frames from an ASIX AX88179 Bulk IN transfer using the trailing
/// `[u16 pkt_cnt, u16 hdr_off]` descriptor table.
pub fn ax88179_unwrap_rx(bulk_in: &[u8], ip_align_2b: bool, out: &mut Vec<Vec<u8>>) {
    if bulk_in.len() < 8 {
        return;
    }
    let trailer_off = bulk_in.len() - 4;
    let (Some(pkt_cnt), Some(hdr_off)) = (
        read_le_u16(bulk_in, trailer_off).map(usize::from),
        read_le_u16(bulk_in, trailer_off + 2).map(usize::from),
    ) else {
        return;
    };
    if pkt_cnt == 0 || pkt_cnt > NCM_MAX_DATAGRAMS || hdr_off >= trailer_off {
        return;
    }
    let Some(hdr_table_bytes) = pkt_cnt.checked_mul(4) else {
        return;
    };
    let Some(hdr_table_end) = hdr_off.checked_add(hdr_table_bytes) else {
        return;
    };
    if hdr_table_end > trailer_off {
        return;
    }

    let pad = if ip_align_2b { 2usize } else { 0usize };
    let mut pkt_off = 0usize;
    for i in 0..pkt_cnt {
        let Some(pkt_hdr) = read_le_u32(bulk_in, hdr_off + i * 4) else {
            break;
        };
        let pkt_len = ((pkt_hdr >> 16) & 0x1FFF) as usize;
        let Some(pkt_end) = pkt_off.checked_add(pkt_len) else {
            break;
        };
        if pkt_end > hdr_off {
            break;
        }
        let has_err = (pkt_hdr & (AX88179_RXHDR_CRC_ERR | AX88179_RXHDR_DROP_ERR)) != 0;
        if !has_err && pkt_len > pad {
            let eth_start = pkt_off + pad;
            let eth_len = pkt_len - pad;
            if (MIN_ETH_FRAME_BYTES..=MAX_ETH_FRAME_BYTES).contains(&eth_len) {
                out.push(bulk_in[eth_start..eth_start + eth_len].to_vec());
            }
        }
        let Some(next) = pkt_end.checked_add(7).map(|v| v & !7) else {
            break;
        };
        pkt_off = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn ncm_ntb_parameters_and_ntb16_single_round_trip() {
        let mut raw_params = [0u8; 28];
        raw_params[0..2].copy_from_slice(&28u16.to_le_bytes());
        raw_params[2..4].copy_from_slice(&0x0003u16.to_le_bytes()); // NTB16 + NTB32
        raw_params[4..8].copy_from_slice(&16384u32.to_le_bytes());
        raw_params[16..20].copy_from_slice(&16384u32.to_le_bytes());
        raw_params[26..28].copy_from_slice(&16u16.to_le_bytes());
        let p = ncm_decode_ntb_parameters(&raw_params).unwrap();
        assert_eq!(p.ntb_formats_supported, 3);
        assert_eq!(p.ntb_in_max_size, 16384);
        assert_eq!(p.ntb_out_max_datagrams, 16);

        assert_eq!(ncm_wrap_ntb16(&[0u8; 13], 1), None);
        assert_eq!(ncm_wrap_ntb16(&vec![0u8; MAX_ETH_FRAME_BYTES + 1], 1), None);

        let frame = vec![0x42u8; 64];
        let wrapped = ncm_wrap_ntb16(&frame, 7).unwrap();
        assert_eq!(wrapped.len(), 28 + 64);
        let mut out = Vec::new();
        ncm_unwrap_ntb(&wrapped, &mut out);
        assert_eq!(out, vec![frame]);
    }

    #[test]
    fn ncm_unwraps_multi_datagram_ntb16_and_chained_ntb32_and_rejects_corrupt() {
        // Build NTB16 with 2 datagrams across 2 chained NDP16s.
        let f1 = vec![0x11u8; 60];
        let f2 = vec![0x22u8; 72];
        let mut ntb16 = Vec::new();
        // NTH16 (12B): NDP1 at 12
        let total16 = (12 + 16 + 16 + f1.len() + f2.len()) as u16;
        ntb16.extend_from_slice(&NCM_NTH16_SIGNATURE.to_le_bytes());
        ntb16.extend_from_slice(&12u16.to_le_bytes());
        ntb16.extend_from_slice(&1u16.to_le_bytes());
        ntb16.extend_from_slice(&total16.to_le_bytes());
        ntb16.extend_from_slice(&12u16.to_le_bytes());
        // NDP1 (at 12, 16B): next NDP at 28, f1 at 44
        ntb16.extend_from_slice(&NCM_NDP16_NOCRC_SIG.to_le_bytes());
        ntb16.extend_from_slice(&16u16.to_le_bytes());
        ntb16.extend_from_slice(&28u16.to_le_bytes());
        ntb16.extend_from_slice(&44u16.to_le_bytes());
        ntb16.extend_from_slice(&(f1.len() as u16).to_le_bytes());
        ntb16.extend_from_slice(&[0, 0, 0, 0]);
        // NDP2 (at 28, 16B): next NDP = 0, f2 at 44 + 60 = 104
        ntb16.extend_from_slice(&NCM_NDP16_NOCRC_SIG.to_le_bytes());
        ntb16.extend_from_slice(&16u16.to_le_bytes());
        ntb16.extend_from_slice(&0u16.to_le_bytes());
        ntb16.extend_from_slice(&104u16.to_le_bytes());
        ntb16.extend_from_slice(&(f2.len() as u16).to_le_bytes());
        ntb16.extend_from_slice(&[0, 0, 0, 0]);
        ntb16.extend_from_slice(&f1);
        ntb16.extend_from_slice(&f2);

        let mut out16 = Vec::new();
        ncm_unwrap_ntb(&ntb16, &mut out16);
        assert_eq!(out16, vec![f1.clone(), f2.clone()]);

        // Build NTB32 with 1 datagram (including 4-byte CRC stripped under "ncm1").
        let mut ntb32 = Vec::new();
        let payload_off32 = 32 + 32; // NTH32 (32B) + NDP32 (32B: 16B hdr + 8B entry + 8B term)
        let dg_len_crc = f1.len() + 4;
        let total32 = (payload_off32 + dg_len_crc) as u32;
        ntb32.extend_from_slice(&NCM_NTH32_SIGNATURE.to_le_bytes());
        ntb32.extend_from_slice(&32u16.to_le_bytes());
        ntb32.extend_from_slice(&9u16.to_le_bytes());
        ntb32.extend_from_slice(&total32.to_le_bytes());
        ntb32.extend_from_slice(&32u32.to_le_bytes()); // dwNdpIndex = 32
        ntb32.resize(32, 0);
        // NDP32 (32B)
        ntb32.extend_from_slice(&NCM_NDP32_CRC_SIG.to_le_bytes());
        ntb32.extend_from_slice(&32u16.to_le_bytes());
        ntb32.extend_from_slice(&0u16.to_le_bytes());
        ntb32.extend_from_slice(&0u32.to_le_bytes()); // dwNextNdpIndex = 0
        ntb32.extend_from_slice(&0u32.to_le_bytes()); // reserved
        ntb32.extend_from_slice(&(payload_off32 as u32).to_le_bytes());
        ntb32.extend_from_slice(&(dg_len_crc as u32).to_le_bytes());
        ntb32.extend_from_slice(&[0u8; 8]); // terminator
        ntb32.extend_from_slice(&f1);
        ntb32.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]); // CRC

        let mut out32 = Vec::new();
        ncm_unwrap_ntb(&ntb32, &mut out32);
        assert_eq!(out32, vec![f1]);

        // Corrupt backward-looping NDP pointer terminates cleanly without panic or infinite loop.
        let mut corrupt = vec![0u8; 64];
        corrupt[0..4].copy_from_slice(&NCM_NTH16_SIGNATURE.to_le_bytes());
        corrupt[4..6].copy_from_slice(&12u16.to_le_bytes());
        corrupt[8..10].copy_from_slice(&64u16.to_le_bytes());
        corrupt[10..12].copy_from_slice(&12u16.to_le_bytes());
        corrupt[12..16].copy_from_slice(&NCM_NDP16_NOCRC_SIG.to_le_bytes());
        corrupt[16..18].copy_from_slice(&16u16.to_le_bytes());
        corrupt[18..20].copy_from_slice(&12u16.to_le_bytes()); // self-loop!
        let mut bad = Vec::new();
        ncm_unwrap_ntb(&corrupt, &mut bad);
        assert!(bad.is_empty());
    }

    #[test]
    fn rtl8152_tx_rx_coalescing_and_vid_pid_table() {
        assert!(is_rtl8152_vid_pid(0x0BDA, 0x8152));
        assert!(is_rtl8152_vid_pid(0x0BDA, 0x8153));
        assert!(is_rtl8152_vid_pid(0x0BDA, 0x8156));
        assert!(is_rtl8152_vid_pid(0x2357, 0x0601));
        assert!(!is_rtl8152_vid_pid(0x0B95, 0x1790));

        let mac_setup = rtl8152_ocp_read_setup(RTL8152_PLA_IDR, RTL8152_MCU_TYPE_PLA, 6);
        assert_eq!(mac_setup, [0xC0, 0x05, 0x00, 0xC0, 0xFF, 0x01, 0x06, 0x00]);

        let f1 = vec![0xA1u8; 61]; // non-8B-aligned length to test padding
        let f2 = vec![0xB2u8; 80];
        let tx = rtl8152_wrap_tx(&f1).unwrap();
        assert_eq!(tx.len(), 8 + 61);
        assert_eq!(
            u32::from_le_bytes([tx[0], tx[1], tx[2], tx[3]]),
            RTL8152_TX_FS | RTL8152_TX_LS | 61
        );

        let mut rx = Vec::new();
        for f in [&f1, &f2] {
            let mut desc = [0u8; RTL8152_RX_DESC_LEN];
            let len_with_fcs = (f.len() + 4) as u32;
            desc[0..4].copy_from_slice(&len_with_fcs.to_le_bytes());
            rx.extend_from_slice(&desc);
            rx.extend_from_slice(f);
            rx.extend_from_slice(&[0x12, 0x34, 0x56, 0x78]); // 4B FCS
            while !rx.len().is_multiple_of(8) {
                rx.push(0);
            }
        }
        let mut decoded = Vec::new();
        rtl8152_unwrap_rx(&rx, &mut decoded);
        assert_eq!(decoded, vec![f1, f2]);
    }

    #[test]
    fn ax88179_tx_rx_trailer_coalescing_drops_crc_errors_and_matches_vid_pid() {
        assert!(is_ax88179_vid_pid(0x0B95, 0x1790));
        assert!(is_ax88179_vid_pid(0x0B95, 0x178A));
        assert!(is_ax88179_vid_pid(0x2001, 0x4A00));
        assert!(!is_ax88179_vid_pid(0x0BDA, 0x8153));

        let f1 = vec![0xC1u8; 62];
        let f_bad = vec![0xEEu8; 64];
        let f2 = vec![0xD2u8; 70];
        let tx = ax88179_wrap_tx(&f1).unwrap();
        assert_eq!(tx.len(), 8 + 62);
        assert_eq!(u32::from_le_bytes([tx[0], tx[1], tx[2], tx[3]]), 62);

        let mut rx = Vec::new();
        let mut hdrs = Vec::new();
        for (frame, err_bits) in [(&f1, 0u32), (&f_bad, AX88179_RXHDR_CRC_ERR), (&f2, 0u32)] {
            rx.extend_from_slice(frame);
            while !rx.len().is_multiple_of(8) {
                rx.push(0);
            }
            hdrs.push(((frame.len() as u32) << 16) | err_bits);
        }
        let hdr_off = rx.len() as u16;
        for h in hdrs {
            rx.extend_from_slice(&h.to_le_bytes());
        }
        rx.extend_from_slice(&3u16.to_le_bytes()); // pkt_cnt = 3
        rx.extend_from_slice(&hdr_off.to_le_bytes());

        let mut decoded = Vec::new();
        ax88179_unwrap_rx(&rx, false, &mut decoded);
        assert_eq!(decoded, vec![f1, f2]);
    }
}
