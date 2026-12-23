// SPDX-License-Identifier: Apache-2.0
//! Pure USB-Ethernet (`CDC-ECM` `02:06` & `RNDIS`/`CDC-Data` `0A:00`) descriptor
//! parser and MAC string decoder for `xhci-drv`.

pub const USB_DESC_CONFIGURATION: u8 = 2;
pub const USB_DESC_STRING: u8 = 3;
pub const USB_DESC_INTERFACE: u8 = 4;
pub const USB_DESC_ENDPOINT: u8 = 5;
pub const USB_DESC_CS_INTERFACE: u8 = 0x24;

pub const USB_CLASS_CDC: u8 = 0x02;
pub const USB_SUBCLASS_ECM: u8 = 0x06;
pub const USB_SUBCLASS_ACM_RNDIS: u8 = 0x02;
pub const USB_CLASS_CDC_DATA: u8 = 0x0A;
pub const CDC_CS_SUBTYPE_ETHERNET: u8 = 0x0F;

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
}

/// Scans a USB Configuration Descriptor bundle for a CDC-ECM or RNDIS USB-Ethernet device.
pub fn parse_usb_net_config(cfg: &[u8]) -> Option<UsbNetConfig> {
    if cfg.len() < 9 || cfg[1] != USB_DESC_CONFIGURATION {
        return None;
    }
    let config_value = cfg[5];
    let total_len = usize::from(u16::from_le_bytes([cfg[2], cfg[3]]))
        .max(9)
        .min(cfg.len());
    let mut is_cdc_comm = false;
    let mut is_ecm = false;
    let mut comm_iface = 0u8;
    let mut mac_string_index = 0u8;
    let mut in_data_iface = false;
    let mut data_iface = 0u8;
    let mut data_alt = 0u8;
    let mut bulk_in_ep = 0u8;
    let mut bulk_in_mps = 0u16;
    let mut bulk_out_ep = 0u8;
    let mut bulk_out_mps = 0u16;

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
                in_data_iface = false;
                if class == USB_CLASS_CDC
                    && (subclass == USB_SUBCLASS_ECM || subclass == USB_SUBCLASS_ACM_RNDIS)
                {
                    is_cdc_comm = true;
                    is_ecm = subclass == USB_SUBCLASS_ECM;
                    comm_iface = iface_num;
                } else if class == USB_CLASS_CDC_DATA {
                    in_data_iface = true;
                    // Prefer the alternate setting that actually carries Bulk endpoints.
                    if bulk_in_ep == 0 || bulk_out_ep == 0 {
                        data_iface = iface_num;
                        data_alt = alt;
                    }
                }
            }
            USB_DESC_CS_INTERFACE if len >= 5 && is_cdc_comm => {
                if desc[2] == CDC_CS_SUBTYPE_ETHERNET {
                    mac_string_index = desc[3];
                }
            }
            USB_DESC_ENDPOINT if len >= 7 && in_data_iface => {
                let ep_addr = desc[2];
                let attrs = desc[3] & 0x03;
                let mps = u16::from_le_bytes([desc[4], desc[5]]) & 0x07FF;
                if attrs == 0x02 {
                    // Bulk endpoint
                    if ep_addr & 0x80 != 0 && bulk_in_ep == 0 {
                        bulk_in_ep = ep_addr & 0x0F;
                        bulk_in_mps = mps;
                    } else if ep_addr & 0x80 == 0 && bulk_out_ep == 0 {
                        bulk_out_ep = ep_addr & 0x0F;
                        bulk_out_mps = mps;
                    }
                }
            }
            _ => {}
        }
        off += len;
    }

    if is_cdc_comm && bulk_in_ep != 0 && bulk_out_ep != 0 {
        Some(UsbNetConfig {
            config_value,
            comm_iface,
            data_iface,
            data_alt,
            mac_string_index,
            bulk_in_ep,
            bulk_in_mps,
            bulk_out_ep,
            bulk_out_mps,
            is_ecm,
        })
    } else {
        None
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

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
}
