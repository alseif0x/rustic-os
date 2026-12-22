// SPDX-License-Identifier: Apache-2.0
//! Pure USB Mass Storage Bulk-Only Transport (`BOT` / `BBB`, USB class `08:06:50`),
//! USB Hub descriptor parser (`09`), SCSI transparent CDB encoders/decoders, and
//! deterministic FNV-1a-64 sector digesting (`#![forbid(unsafe_code)]`).

const DESC_CONFIGURATION: u8 = 0x02;
const DESC_INTERFACE: u8 = 0x04;
const DESC_ENDPOINT: u8 = 0x05;
const DESC_HUB_20: u8 = 0x29;
const DESC_HUB_30: u8 = 0x2a;

/// USB Mass Storage Bulk-Only Transport class/subclass/protocol (`08:06:50`).
pub const CLASS_MASS_STORAGE: u8 = 0x08;
pub const SUBCLASS_SCSI: u8 = 0x06;
pub const PROTOCOL_BOT: u8 = 0x50;

/// USB Hub class (`09`).
pub const CLASS_HUB: u8 = 0x09;

/// BOT Command Block Wrapper (`CBW`) and Command Status Wrapper (`CSW`) signatures.
pub const CBW_SIGNATURE: u32 = 0x4342_5355; // "USBC"
pub const CSW_SIGNATURE: u32 = 0x5342_5355; // "USBS"
pub const CBW_LEN: usize = 31;
pub const CSW_LEN: usize = 13;

pub const CSW_STATUS_PASSED: u8 = 0x00;
pub const CSW_STATUS_FAILED: u8 = 0x01;
pub const CSW_STATUS_PHASE_ERR: u8 = 0x02;

/// SCSI transparent command opcodes.
pub const SCSI_TEST_UNIT_READY: u8 = 0x00;
pub const SCSI_REQUEST_SENSE: u8 = 0x03;
pub const SCSI_INQUIRY: u8 = 0x12;
pub const SCSI_READ_CAPACITY_10: u8 = 0x25;
pub const SCSI_READ_10: u8 = 0x28;
pub const SCSI_WRITE_10: u8 = 0x2a;

/// Discovered USB Mass Storage BOT interface and Bulk IN/OUT endpoint parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MscInterfaceConfig {
    pub config_value: u8,
    pub interface_num: u8,
    pub bulk_in_ep: u8,
    pub bulk_in_mps: u16,
    pub bulk_out_ep: u8,
    pub bulk_out_mps: u16,
}

/// Decoded USB 2.0 or 3.0 Hub descriptor summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsbHubDescriptor {
    pub num_ports: u8,
    pub characteristics: u16,
    pub power_on_2ms: u8,
    pub is_superspeed: bool,
}

/// Decoded 13-byte Bulk-Only Transport Command Status Wrapper (`CSW`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Csw {
    pub tag: u32,
    pub data_residue: u32,
    pub status: u8,
}

/// Parses a USB Configuration Descriptor hierarchy for a Mass Storage SCSI BOT (`08:06:50`)
/// interface containing both a Bulk IN and a Bulk OUT endpoint.
pub fn parse_msc_bot_config(bytes: &[u8]) -> Option<MscInterfaceConfig> {
    if bytes.len() < 9 || bytes[0] < 9 || bytes[1] != DESC_CONFIGURATION {
        return None;
    }
    let total_len = usize::from(u16::from_le_bytes([bytes[2], bytes[3]])).min(bytes.len());
    let config_value = bytes[5];

    let mut cursor = 0usize;
    let mut active_iface: Option<u8> = None;
    let mut bulk_in: Option<(u8, u16)> = None;
    let mut bulk_out: Option<(u8, u16)> = None;

    while cursor + 2 <= total_len {
        let len = usize::from(bytes[cursor]);
        let dtype = bytes[cursor + 1];
        if len < 2 || cursor + len > total_len {
            break;
        }
        let desc = &bytes[cursor..cursor + len];
        match dtype {
            DESC_INTERFACE if len >= 9 => {
                if let (Some(iface), Some((in_ep, in_mps)), Some((out_ep, out_mps))) =
                    (active_iface, bulk_in, bulk_out)
                {
                    return Some(MscInterfaceConfig {
                        config_value,
                        interface_num: iface,
                        bulk_in_ep: in_ep,
                        bulk_in_mps: in_mps,
                        bulk_out_ep: out_ep,
                        bulk_out_mps: out_mps,
                    });
                }
                bulk_in = None;
                bulk_out = None;
                let class = desc[5];
                let subclass = desc[6];
                let protocol = desc[7];
                active_iface = if class == CLASS_MASS_STORAGE
                    && subclass == SUBCLASS_SCSI
                    && protocol == PROTOCOL_BOT
                {
                    Some(desc[2])
                } else {
                    None
                };
            }
            DESC_ENDPOINT if len >= 7 && active_iface.is_some() => {
                let ep_addr = desc[2];
                let attrs = desc[3];
                let is_bulk = (attrs & 0x03) == 2;
                let ep_num = ep_addr & 0x0f;
                if is_bulk && ep_num != 0 {
                    let mps = (u16::from_le_bytes([desc[4], desc[5]]) & 0x07ff).max(8);
                    if (ep_addr & 0x80) != 0 {
                        bulk_in.get_or_insert((ep_num, mps));
                    } else {
                        bulk_out.get_or_insert((ep_num, mps));
                    }
                }
            }
            _ => {}
        }
        cursor += len;
    }

    let iface = active_iface?;
    let (in_ep, in_mps) = bulk_in?;
    let (out_ep, out_mps) = bulk_out?;
    Some(MscInterfaceConfig {
        config_value,
        interface_num: iface,
        bulk_in_ep: in_ep,
        bulk_in_mps: in_mps,
        bulk_out_ep: out_ep,
        bulk_out_mps: out_mps,
    })
}

/// Parses a standard USB 2.0 (`0x29`) or SuperSpeed (`0x2A`) Hub Descriptor.
pub fn parse_hub_descriptor(bytes: &[u8]) -> Option<UsbHubDescriptor> {
    if bytes.len() < 7 || usize::from(bytes[0]) < 7 || usize::from(bytes[0]) > bytes.len() {
        return None;
    }
    let is_superspeed = match bytes[1] {
        DESC_HUB_20 => false,
        DESC_HUB_30 => true,
        _ => return None,
    };
    let num_ports = bytes[2];
    if num_ports == 0 {
        return None;
    }
    Some(UsbHubDescriptor {
        num_ports,
        characteristics: u16::from_le_bytes([bytes[3], bytes[4]]),
        power_on_2ms: bytes[5],
        is_superspeed,
    })
}

/// Encodes a 31-byte USB BOT Command Block Wrapper (`CBW`).
pub fn encode_cbw(
    tag: u32,
    data_transfer_len: u32,
    dir_in: bool,
    lun: u8,
    cdb: &[u8],
) -> Option<[u8; CBW_LEN]> {
    if cdb.is_empty() || cdb.len() > 16 || lun > 15 {
        return None;
    }
    let mut out = [0u8; CBW_LEN];
    out[0..4].copy_from_slice(&CBW_SIGNATURE.to_le_bytes());
    out[4..8].copy_from_slice(&tag.to_le_bytes());
    out[8..12].copy_from_slice(&data_transfer_len.to_le_bytes());
    out[12] = if dir_in { 0x80 } else { 0x00 };
    out[13] = lun;
    out[14] = cdb.len() as u8;
    out[15..15 + cdb.len()].copy_from_slice(cdb);
    Some(out)
}

/// Decodes a 13-byte USB BOT Command Status Wrapper (`CSW`).
pub fn decode_csw(buf: &[u8]) -> Option<Csw> {
    if buf.len() < CSW_LEN {
        return None;
    }
    let sig = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if sig != CSW_SIGNATURE {
        return None;
    }
    Some(Csw {
        tag: u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
        data_residue: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
        status: buf[12],
    })
}

pub const fn scsi_inquiry(alloc_len: u8) -> [u8; 6] {
    [SCSI_INQUIRY, 0, 0, 0, alloc_len, 0]
}

pub const fn scsi_request_sense(alloc_len: u8) -> [u8; 6] {
    [SCSI_REQUEST_SENSE, 0, 0, 0, alloc_len, 0]
}

pub const fn scsi_read_capacity_10() -> [u8; 10] {
    [SCSI_READ_CAPACITY_10, 0, 0, 0, 0, 0, 0, 0, 0, 0]
}

pub const fn scsi_read_10(lba: u32, blocks: u16) -> [u8; 10] {
    let l = lba.to_be_bytes();
    let b = blocks.to_be_bytes();
    [SCSI_READ_10, 0, l[0], l[1], l[2], l[3], 0, b[0], b[1], 0]
}

pub const fn scsi_write_10(lba: u32, blocks: u16) -> [u8; 10] {
    let l = lba.to_be_bytes();
    let b = blocks.to_be_bytes();
    [SCSI_WRITE_10, 0, l[0], l[1], l[2], l[3], 0, b[0], b[1], 0]
}

/// Decodes an 8-byte SCSI `READ CAPACITY(10)` response into `(total_blocks, block_bytes)`.
pub fn decode_read_capacity_10(buf: &[u8]) -> Option<(u64, u32)> {
    if buf.len() < 8 {
        return None;
    }
    let last_lba = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let block_len = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if block_len == 0 {
        return None;
    }
    Some((u64::from(last_lba) + 1, block_len))
}

/// Deterministic 64-bit FNV-1a checksum over raw sector bytes for end-to-end oracle matching.
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_msc_bot_descriptor_hub_descriptor_and_scsi_bot_wrappers() {
        // Configuration (9B) + Interface MSC BOT (9B) + Bulk IN (7B) + Bulk OUT (7B) = 32B
        let cfg: [u8; 32] = [
            9, 0x02, 32, 0, 1, 1, 0, 0x80, 50, // Config
            9, 0x04, 0, 0, 2, 0x08, 0x06, 0x50, 0, // Interface: MSC SCSI BOT
            7, 0x05, 0x81, 0x02, 0x00, 0x02, 0, // EP1 IN Bulk MPS=512
            7, 0x05, 0x02, 0x02, 0x00, 0x02, 0, // EP2 OUT Bulk MPS=512
        ];
        let parsed = parse_msc_bot_config(&cfg).unwrap();
        assert_eq!(
            parsed,
            MscInterfaceConfig {
                config_value: 1,
                interface_num: 0,
                bulk_in_ep: 1,
                bulk_in_mps: 512,
                bulk_out_ep: 2,
                bulk_out_mps: 512,
            }
        );

        let hub = parse_hub_descriptor(&[9, 0x29, 4, 0x09, 0x00, 50, 100, 0, 0xff]).unwrap();
        assert_eq!(hub.num_ports, 4);
        assert!(!hub.is_superspeed);

        let cdb = scsi_read_10(0x0000_0008, 1);
        let cbw = encode_cbw(0x1234_5678, 512, true, 0, &cdb).unwrap();
        assert_eq!(&cbw[0..4], b"USBC");
        assert_eq!(cbw[12], 0x80);
        assert_eq!(cbw[14], 10);
        assert_eq!(cbw[15], SCSI_READ_10);
        assert_eq!(cbw[20], 8);
        assert_eq!(cbw[23], 1);

        let mut raw_csw = [0u8; CSW_LEN];
        raw_csw[0..4].copy_from_slice(&CSW_SIGNATURE.to_le_bytes());
        raw_csw[4..8].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        raw_csw[12] = CSW_STATUS_PASSED;
        let csw = decode_csw(&raw_csw).unwrap();
        assert_eq!(csw.tag, 0x1234_5678);
        assert_eq!(csw.status, CSW_STATUS_PASSED);

        let cap = decode_read_capacity_10(&[0, 0, 0x07, 0xff, 0, 0, 0x02, 0x00]).unwrap();
        assert_eq!(cap, (2048, 512));
    }
}
