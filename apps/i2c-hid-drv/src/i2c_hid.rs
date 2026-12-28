// SPDX-License-Identifier: Apache-2.0
//! Pure Microsoft HID-over-I2C v1.0 wire protocol, ACPI `PNP0C50` AML scanner,
//! and Input IPC wire codec (`#![forbid(unsafe_code)]`). Bus access lives in `device`.

use alloc::vec::Vec;
use rustic_sdk::abi::runtime;
use rustic_ui::hid_report::{HidEvdevEvent, HidFeatureReport};

/// Standard Microsoft HID-over-I2C v1.0 descriptor constants.
pub const I2C_HID_DESC_LEN: u16 = 30;
pub const I2C_HID_BCD_VERSION: u16 = 0x0100;

/// HID-over-I2C command opcodes (bits 11:8 of the 16-bit command word).
pub const I2C_HID_OPCODE_RESET: u8 = 0x01;
pub const I2C_HID_OPCODE_SET_REPORT: u8 = 0x03;
pub const I2C_HID_OPCODE_SET_POWER: u8 = 0x08;
pub const I2C_HID_POWER_ON: u8 = 0x00;
pub const I2C_HID_POWER_SLEEP: u8 = 0x01;

/// Common laptop I2C-HID touchpad 7-bit target addresses (ASUS Zenbook `ASUE140D`,
/// ELAN, Synaptics, Goodix, ALPS, FocalTech).
pub const COMMON_TOUCHPAD_ADDRS: &[u8] =
    &[0x15, 0x2C, 0x20, 0x38, 0x10, 0x16, 0x17, 0x24, 0x3A, 0x5D];
/// Common HID descriptor register addresses defined by laptop ACPI `_DSM` methods.
pub const COMMON_HID_DESC_REGS: &[u16] = &[0x0001, 0x0020, 0x0000, 0x0002];

/// Unified 64-byte Input IPC wire opcodes (matching `virtio-input-drv`, `xhci-drv`, `ps2-drv`).
pub const INPUT_OP_INFO: u64 = 2;
pub const INPUT_OP_POLL: u64 = 3;
pub const INPUT_OP_EXIT: u64 = 4;
pub const STATUS_OK: u64 = 0;
pub const STATUS_INVALID: u64 = 1;
pub const MAX_POLL_EVENTS: usize = 6;
pub const MAX_EVENT_QUEUE: usize = 128;

/// Decoded 30-byte HID-over-I2C v1.0 Descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct I2cHidDescriptor {
    pub hid_desc_length: u16,
    pub bcd_version: u16,
    pub report_desc_length: u16,
    pub report_desc_register: u16,
    pub input_register: u16,
    pub max_input_length: u16,
    pub output_register: u16,
    pub max_output_length: u16,
    pub command_register: u16,
    pub data_register: u16,
    pub vendor_id: u16,
    pub product_id: u16,
    pub version_id: u16,
}

fn le16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

impl I2cHidDescriptor {
    /// Parses and validates a 30-byte HID-over-I2C v1.0 descriptor.
    pub fn parse(raw: &[u8]) -> Option<Self> {
        if raw.len() < usize::from(I2C_HID_DESC_LEN) {
            return None;
        }
        let hid_desc_length = le16(raw, 0);
        let bcd_version = le16(raw, 2);
        let report_desc_length = le16(raw, 4);
        let max_input_length = le16(raw, 10);
        if hid_desc_length != I2C_HID_DESC_LEN
            || bcd_version != I2C_HID_BCD_VERSION
            || report_desc_length == 0
            || report_desc_length > 4096
            || !(3..=1024).contains(&max_input_length)
        {
            return None;
        }
        Some(Self {
            hid_desc_length,
            bcd_version,
            report_desc_length,
            report_desc_register: le16(raw, 6),
            input_register: le16(raw, 8),
            max_input_length,
            output_register: le16(raw, 12),
            max_output_length: le16(raw, 14),
            command_register: le16(raw, 16),
            data_register: le16(raw, 18),
            vendor_id: le16(raw, 20),
            product_id: le16(raw, 22),
            version_id: le16(raw, 24),
        })
    }
}

/// Encodes a 4-byte HID-over-I2C command write (`[cmd_reg_lo, cmd_reg_hi, low_cmd, opcode]`).
pub const fn encode_i2c_hid_command(cmd_reg: u16, opcode: u8, param: u8) -> [u8; 4] {
    let reg = cmd_reg.to_le_bytes();
    [reg[0], reg[1], param & 0x0F, opcode & 0x0F]
}

/// Report type field of `SET_REPORT` for Feature reports.
const REPORT_TYPE_FEATURE: u8 = 3;

/// Encodes a `SET_REPORT(Feature)` write: command register, command, data register, then the
/// length-prefixed report (HID-over-I2C v1.0 §7.1.3).
pub fn encode_set_feature_report(
    cmd_reg: u16,
    data_reg: u16,
    report: &HidFeatureReport,
) -> Vec<u8> {
    let id = report.report_id.unwrap_or(0);
    let mut out = Vec::with_capacity(10 + report.payload.len());
    out.extend_from_slice(&cmd_reg.to_le_bytes());
    // IDs that do not fit the 4-bit field are announced as 0xF and follow the opcode.
    out.push((REPORT_TYPE_FEATURE << 4) | id.min(0x0F));
    out.push(I2C_HID_OPCODE_SET_REPORT);
    if id >= 0x0F {
        out.push(id);
    }
    out.extend_from_slice(&data_reg.to_le_bytes());
    let length = 2 + usize::from(report.report_id.is_some()) + report.payload.len();
    out.extend_from_slice(&(length as u16).to_le_bytes());
    out.extend(report.report_id);
    out.extend_from_slice(&report.payload);
    out
}

/// Decodes one HID-over-I2C input packet `[u16 total_len, report_bytes...]`, returning the
/// inner HID report payload.
///
/// `None` means no report: the `0x0000` reset/idle sentinel, or a length the device cannot
/// legitimately send (a floating bus reads `0xFFFF`).
pub fn decode_i2c_hid_input_packet(raw: &[u8]) -> Option<&[u8]> {
    if raw.len() < 3 {
        return None;
    }
    let total_len = usize::from(le16(raw, 0));
    if total_len <= 2 || total_len > raw.len() {
        return None;
    }
    Some(&raw[2..total_len])
}

/// `EisaId("PNP0C50")` as AML encodes it in a DWord constant.
const EISA_PNP0C50: &[u8] = &[0x41, 0xD0, 0x0C, 0x50];

/// ACPI `PNP0C50` (`ACPI0C50`) I2C-HID device discovery entry parsed from AML (`I2cSerialBusV2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcpiI2cHidHint {
    pub i2c_addr: u8,
    pub speed_hz: u32,
}

/// Scans an ACPI DSDT/SSDT AML byte buffer for `PNP0C50` / `ACPI0C50` devices and extracts
/// associated `I2cSerialBusV2` (GenericSerialBus `0x8E`, type `0x01` I2C) target addresses.
///
/// Not called by the guest driver: Ring-3 has no access to the ACPI tables, so discovery
/// currently relies on [`COMMON_TOUCHPAD_ADDRS`].
pub fn scan_aml_pnp0c50_i2c_hints(aml: &[u8]) -> Vec<AcpiI2cHidHint> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 8 <= aml.len() {
        let rest = &aml[i..];
        let is_pnp0c50 = rest.starts_with(b"PNP0C50")
            || rest.starts_with(b"ACPI0C50")
            || rest.starts_with(EISA_PNP0C50);
        if is_pnp0c50 {
            // Search forward up to 256 bytes inside the same Device scope for an I2cSerialBusV2 descriptor (0x8E).
            let end = (i + 256).min(aml.len());
            let mut j = i + EISA_PNP0C50.len();
            while j + 18 <= end {
                // ACPI 6.5 §6.4.3.8.2: tag=0x8E, len_lo/hi >= 15, rev, source index, type=1 (I2C)
                if aml[j] == 0x8E && aml[j + 5] == 0x01 {
                    let res_len = usize::from(u16::from_le_bytes([aml[j + 1], aml[j + 2]]));
                    if res_len >= 15 && j + 3 + res_len <= end {
                        let speed = u32::from_le_bytes([
                            aml[j + 12],
                            aml[j + 13],
                            aml[j + 14],
                            aml[j + 15],
                        ]);
                        let addr = u16::from_le_bytes([aml[j + 16], aml[j + 17]]);
                        if (1..0x80).contains(&addr) {
                            let hint = AcpiI2cHidHint {
                                i2c_addr: addr as u8,
                                speed_hz: speed,
                            };
                            if !out.contains(&hint) && out.len() < 8 {
                                out.push(hint);
                            }
                            break;
                        }
                    }
                }
                j += 1;
            }
            i += EISA_PNP0C50.len();
        } else {
            i += 1;
        }
    }
    out
}

/// Packs one evdev event into a 64-bit IPC word matching `virtio-input-drv`.
pub const fn pack_evdev(ev: HidEvdevEvent) -> u64 {
    (ev.ev_type as u64) | ((ev.code as u64) << 16) | ((ev.value as u64) << 32)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InputRequest {
    Info,
    Poll,
    Exit,
}

impl InputRequest {
    pub fn decode(bytes: &[u8]) -> Result<Self, u64> {
        let words = runtime::decode(bytes).map_err(|_| STATUS_INVALID)?;
        let req = match words[0] {
            INPUT_OP_INFO => Self::Info,
            INPUT_OP_POLL => Self::Poll,
            INPUT_OP_EXIT => Self::Exit,
            _ => return Err(STATUS_INVALID),
        };
        if words[1..].iter().any(|&w| w != 0) {
            return Err(STATUS_INVALID);
        }
        Ok(req)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputReply {
    pub words: [u64; 8],
}

impl InputReply {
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

    pub const fn info(devices: u64, keyboards: u64, pointers: u64) -> Self {
        Self {
            words: [STATUS_OK, devices, keyboards, pointers, 0, 0, 0, 0],
        }
    }

    pub fn events(events: &[HidEvdevEvent]) -> Self {
        let count = events.len().min(MAX_POLL_EVENTS);
        let mut words = [0u64; 8];
        words[0] = STATUS_OK;
        words[1] = count as u64;
        for (slot, &ev) in words[2..2 + count].iter_mut().zip(events.iter()) {
            *slot = pack_evdev(ev);
        }
        Self { words }
    }

    pub fn encode(self) -> [u8; 64] {
        runtime::encode(self.words)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_i2c_hid_descriptor_and_scans_acpi_pnp0c50_aml() {
        let mut raw = [0u8; 30];
        raw[0..2].copy_from_slice(&30u16.to_le_bytes());
        raw[2..4].copy_from_slice(&0x0100u16.to_le_bytes());
        raw[4..6].copy_from_slice(&44u16.to_le_bytes());
        raw[6..8].copy_from_slice(&0x0002u16.to_le_bytes()); // report desc reg
        raw[8..10].copy_from_slice(&0x0003u16.to_le_bytes()); // input reg
        raw[10..12].copy_from_slice(&16u16.to_le_bytes()); // max input len
        raw[16..18].copy_from_slice(&0x0005u16.to_le_bytes()); // command reg
        raw[18..20].copy_from_slice(&0x0006u16.to_le_bytes()); // data reg
        raw[20..22].copy_from_slice(&0x04F3u16.to_le_bytes()); // ELAN VID
        raw[22..24].copy_from_slice(&0x3100u16.to_le_bytes());

        let desc = I2cHidDescriptor::parse(&raw).unwrap();
        assert_eq!(desc.vendor_id, 0x04F3);
        assert_eq!(desc.command_register, 0x0005);
        assert_eq!(
            encode_i2c_hid_command(0x0005, I2C_HID_OPCODE_SET_POWER, I2C_HID_POWER_ON),
            [0x05, 0x00, 0x00, 0x08]
        );
        assert_eq!(decode_i2c_hid_input_packet(&[0x00, 0x00, 0x01]), None);
        assert_eq!(
            decode_i2c_hid_input_packet(&[0x05, 0x00, 0xAA, 0xBB, 0xCC, 0x00]),
            Some(&[0xAA, 0xBB, 0xCC][..])
        );

        // Synthetic laptop DSDT snippet containing PNP0C50 + I2cSerialBusV2 (addr 0x15, 400kHz).
        let mut aml = Vec::new();
        aml.extend_from_slice(b"\x5B\x82\x30TPD0\x08_HID\x0DPNP0C50\x00");
        // I2cSerialBusV2: tag=0x8E, len=19, rev=1, res_idx=0, type=1 (I2C), flags=0, type_flags=0,0, rev2=1, tlen=6,0, speed=400000, addr=0x0015
        aml.extend_from_slice(&[
            0x8E, 19, 0x00, // tag + len
            0x01, 0x00, // rev + resource source index
            0x01, // type = I2C
            0x00, 0x00, 0x00, // flags + type flags
            0x01, 0x06, 0x00, // rev2 + type data len
        ]);
        aml.extend_from_slice(&400_000u32.to_le_bytes());
        aml.extend_from_slice(&0x0015u16.to_le_bytes());
        aml.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);

        let hints = scan_aml_pnp0c50_i2c_hints(&aml);
        assert_eq!(
            hints,
            alloc::vec![AcpiI2cHidHint {
                i2c_addr: 0x15,
                speed_hz: 400_000,
            }]
        );

        // The same device identified by a compressed EISA ID instead of a string.
        let string_at = aml.windows(7).position(|w| w == b"PNP0C50").unwrap();
        aml.splice(string_at..string_at + 7, *b"\x41\xD0\x0C\x50\x00\x00\x00");
        assert_eq!(scan_aml_pnp0c50_i2c_hints(&aml), hints);
    }

    #[test]
    fn encodes_set_feature_report_with_short_and_extended_ids() {
        let mut report = HidFeatureReport {
            report_id: Some(3),
            payload: alloc::vec![3],
        };
        assert_eq!(
            encode_set_feature_report(0x0005, 0x0006, &report),
            [0x05, 0x00, 0x33, 0x03, 0x06, 0x00, 0x04, 0x00, 0x03, 0x03]
        );
        report.report_id = Some(0x20);
        assert_eq!(
            encode_set_feature_report(0x0005, 0x0006, &report),
            [
                0x05, 0x00, 0x3F, 0x03, 0x20, 0x06, 0x00, 0x04, 0x00, 0x20, 0x03
            ]
        );
    }
}
