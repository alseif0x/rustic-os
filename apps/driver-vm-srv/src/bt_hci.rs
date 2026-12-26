// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Bluetooth 5.x HCI H4 command builder and event parser (`M80`).

use alloc::{format, string::String, vec::Vec};

/// HCI H4 UART transport packet indicator for Host-to-Controller Commands.
pub const HCI_PKT_COMMAND: u8 = 0x01;
/// HCI H4 UART transport packet indicator for Controller-to-Host Events.
pub const HCI_PKT_EVENT: u8 = 0x04;

/// HCI Command OpCodes (`HCI_Reset`, `HCI_Read_BD_ADDR`, LE scan config/enable).
pub const HCI_RESET: u16 = 0x0C03;
pub const HCI_READ_BD_ADDR: u16 = 0x1009;
pub const HCI_LE_SET_SCAN_PARAMS: u16 = 0x200B;
pub const HCI_LE_SET_SCAN_ENABLE: u16 = 0x200C;

/// HCI Event and LE Meta Subevent codes.
pub const EVT_COMMAND_COMPLETE: u8 = 0x0E;
pub const EVT_LE_META: u8 = 0x3E;
pub const LE_SUBEVT_ADV_REPORT: u8 = 0x02;

const AD_TYPE_SHORTENED_LOCAL_NAME: u8 = 0x08;
const AD_TYPE_COMPLETE_LOCAL_NAME: u8 = 0x09;

/// Parsed Bluetooth HCI Controller-to-Host event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HciEvent {
    CommandComplete {
        opcode: u16,
        status: u8,
        return_params: Vec<u8>,
    },
    LeAdvReport {
        addr: [u8; 6],
        rssi_dbm: i8,
        name: String,
    },
}

/// Discovered Bluetooth peripheral descriptor serialized across `RBus` `net.set_bt_domain`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtDeviceInfo {
    pub addr: String,
    pub name: String,
    pub rssi_dbm: i8,
    pub class: String,
}

/// Encodes one HCI H4 Command packet (`[0x01, opcode_lo, opcode_hi, len, params...]`).
pub fn encode_hci_command(opcode: u16, params: &[u8]) -> Vec<u8> {
    let plen = params.len().min(u8::MAX as usize);
    let mut pkt = Vec::with_capacity(4 + plen);
    pkt.push(HCI_PKT_COMMAND);
    pkt.extend_from_slice(&opcode.to_le_bytes());
    pkt.push(plen as u8);
    pkt.extend_from_slice(&params[..plen]);
    pkt
}

/// Builds an `HCI_Reset` (`0x0C03`) H4 command packet.
pub fn cmd_reset() -> Vec<u8> {
    encode_hci_command(HCI_RESET, &[])
}

/// Builds an `HCI_Read_BD_ADDR` (`0x1009`) H4 command packet.
pub fn cmd_read_bd_addr() -> Vec<u8> {
    encode_hci_command(HCI_READ_BD_ADDR, &[])
}

/// Builds an `HCI_LE_Set_Scan_Parameters` (`0x200B`) H4 command packet.
pub fn cmd_le_set_scan_params(active: bool, interval: u16, window: u16) -> Vec<u8> {
    let ([i0, i1], [w0, w1]) = (interval.to_le_bytes(), window.to_le_bytes());
    encode_hci_command(
        HCI_LE_SET_SCAN_PARAMS,
        &[u8::from(active), i0, i1, w0, w1, 0x00, 0x00],
    )
}

/// Builds an `HCI_LE_Set_Scan_Enable` (`0x200C`) H4 command packet.
pub fn cmd_le_set_scan_enable(enable: bool, filter_dups: bool) -> Vec<u8> {
    encode_hci_command(
        HCI_LE_SET_SCAN_ENABLE,
        &[u8::from(enable), u8::from(filter_dups)],
    )
}

/// Parses one H4 HCI Event packet (`0x04` indicator), reversing wire LSB-first `BD_ADDR`
/// bytes into canonical MSB-first order (`AA:BB:CC:DD:EE:FF`).
pub fn parse_hci_event(pkt: &[u8]) -> Option<HciEvent> {
    if pkt.len() < 3 || pkt[0] != HCI_PKT_EVENT || pkt.len() != 3 + usize::from(pkt[2]) {
        return None;
    }
    let params = &pkt[3..];
    match pkt[1] {
        EVT_COMMAND_COMPLETE => {
            if params.len() < 4 {
                return None;
            }
            Some(HciEvent::CommandComplete {
                opcode: u16::from_le_bytes([params[1], params[2]]),
                status: params[3],
                return_params: params[4..].to_vec(),
            })
        }
        EVT_LE_META => parse_le_meta_event(params),
        _ => None,
    }
}

fn parse_le_meta_event(params: &[u8]) -> Option<HciEvent> {
    if params.len() < 12 || params[0] != LE_SUBEVT_ADV_REPORT || params[1] == 0 {
        return None;
    }
    let mut addr = [0u8; 6];
    for (dst, &src) in addr.iter_mut().zip(params[4..10].iter().rev()) {
        *dst = src;
    }
    let data_end = 11usize.checked_add(usize::from(params[10]))?;
    if data_end >= params.len() {
        return None;
    }
    Some(HciEvent::LeAdvReport {
        addr,
        rssi_dbm: params[data_end] as i8,
        name: parse_ad_local_name(&params[11..data_end])?,
    })
}

fn parse_ad_local_name(ad_data: &[u8]) -> Option<String> {
    let (mut pos, mut best, mut complete) = (0usize, None, false);
    while pos < ad_data.len() {
        let len = usize::from(ad_data[pos]);
        if len == 0 {
            break;
        }
        let next = pos.checked_add(1)?.checked_add(len)?;
        if next > ad_data.len() {
            return None;
        }
        let ad_type = ad_data[pos + 1];
        if ad_type == AD_TYPE_COMPLETE_LOCAL_NAME
            || (ad_type == AD_TYPE_SHORTENED_LOCAL_NAME && !complete)
        {
            best = Some(String::from(
                core::str::from_utf8(&ad_data[pos + 2..next]).ok()?,
            ));
            complete |= ad_type == AD_TYPE_COMPLETE_LOCAL_NAME;
        }
        pos = next;
    }
    Some(best.unwrap_or_default())
}

/// Extracts a canonical MSB-first `BD_ADDR` from a successful `HCI_Read_BD_ADDR` event.
pub fn parse_bd_addr_from_complete(ev: &HciEvent) -> Option<[u8; 6]> {
    let HciEvent::CommandComplete {
        opcode,
        status,
        return_params,
    } = ev
    else {
        return None;
    };
    if *opcode != HCI_READ_BD_ADDR || *status != 0 || return_params.len() != 6 {
        return None;
    }
    let mut addr = [0u8; 6];
    for (dst, &src) in addr.iter_mut().zip(return_params.iter().rev()) {
        *dst = src;
    }
    Some(addr)
}

/// Formats a 6-byte `BD_ADDR` as uppercase colon-delimited hex (`AA:BB:CC:DD:EE:FF`).
pub fn format_bd_addr(addr: [u8; 6]) -> String {
    let [a, b, c, d, e, f] = addr;
    format!("{a:02X}:{b:02X}:{c:02X}:{d:02X}:{e:02X}:{f:02X}")
}

/// Encodes one [`BtDeviceInfo`] as `"addr|name|rssi_dbm|class"` for `RBus` transport.
pub fn format_bt_device_line(dev: &BtDeviceInfo) -> String {
    format!("{}|{}|{}|{}", dev.addr, dev.name, dev.rssi_dbm, dev.class)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn encodes_standard_hci_commands() {
        assert_eq!(cmd_reset(), vec![0x01, 0x03, 0x0C, 0x00]);
        assert_eq!(cmd_read_bd_addr(), vec![0x01, 0x09, 0x10, 0x00]);
        assert_eq!(
            cmd_le_set_scan_enable(true, true),
            vec![0x01, 0x0C, 0x20, 0x02, 0x01, 0x01]
        );
        assert_eq!(
            cmd_le_set_scan_params(true, 0x0010, 0x0010),
            vec![
                0x01, 0x0B, 0x20, 0x07, 0x01, 0x10, 0x00, 0x10, 0x00, 0x00, 0x00
            ]
        );
    }

    #[test]
    fn parses_command_complete_and_bd_addr() {
        let pkt = [
            HCI_PKT_EVENT,
            EVT_COMMAND_COMPLETE,
            10,
            1,
            0x09,
            0x10,
            0x00,
            0xFF,
            0xEE,
            0xDD,
            0xCC,
            0xBB,
            0xAA,
        ];
        let ev = parse_hci_event(&pkt).expect("valid CMD_COMPLETE");
        let addr = parse_bd_addr_from_complete(&ev).expect("valid BD_ADDR");
        assert_eq!(addr, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        assert_eq!(format_bd_addr(addr), "AA:BB:CC:DD:EE:FF");

        let mut fail_pkt = pkt;
        fail_pkt[6] = 0x01;
        assert_eq!(
            parse_bd_addr_from_complete(&parse_hci_event(&fail_pkt).unwrap()),
            None
        );
    }

    #[test]
    fn parses_le_adv_report_with_complete_local_name() {
        let name = b"RusticBuds";
        let mut ad = vec![0x02, 0x01, 0x06, (1 + name.len()) as u8, 0x09];
        ad.extend_from_slice(name);
        let mut pkt = vec![
            HCI_PKT_EVENT,
            EVT_LE_META,
            (12 + ad.len()) as u8,
            LE_SUBEVT_ADV_REPORT,
            1,
            0x00,
            0x01,
            0x66,
            0x55,
            0x44,
            0x33,
            0x22,
            0x11,
            ad.len() as u8,
        ];
        pkt.extend_from_slice(&ad);
        pkt.push((-52i8) as u8);

        assert_eq!(
            parse_hci_event(&pkt),
            Some(HciEvent::LeAdvReport {
                addr: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
                rssi_dbm: -52,
                name: String::from("RusticBuds"),
            })
        );
        let info = BtDeviceInfo {
            addr: format_bd_addr([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]),
            name: String::from("RusticBuds"),
            rssi_dbm: -52,
            class: String::from("Audio"),
        };
        assert_eq!(
            format_bt_device_line(&info),
            "11:22:33:44:55:66|RusticBuds|-52|Audio"
        );
    }

    #[test]
    fn rejects_malformed_hci_events() {
        let bad_cases: &[&[u8]] = &[
            &[],
            &[0x01, 0x0E, 0x04, 1, 3, 12, 0],
            &[0x04, 0x0E, 0x05, 1, 3, 12, 0],
            &[0x04, 0x0E, 0x03, 1, 3, 12],
            &[0x04, 0x99, 0x01, 0x00],
            &[0x04, 0x3E, 11, 0x02, 1, 0, 0, 1, 2, 3, 4, 5, 6, 0],
            &[
                0x04, 0x3E, 14, 0x02, 1, 0, 0, 1, 2, 3, 4, 5, 6, 2, 5, 9, 0xC0,
            ],
        ];
        for pkt in bad_cases {
            assert_eq!(parse_hci_event(pkt), None);
        }
    }
}
