// SPDX-License-Identifier: Apache-2.0
//! Pure Microsoft HID-over-I2C v1.0 wire protocol, ACPI `PNP0C50` AML scanner,
//! and Input IPC wire codec (`#![forbid(unsafe_code)]`).

use alloc::vec::Vec;
use rustic_sdk::abi::runtime;
use rustic_ui::hid_report::{HidEvdevEvent, HidReportKind, HidReportLayout, HidReportTranslator};

use crate::dw_i2c::{DwI2cController, I2cError, I2cMmio};

/// Standard Microsoft HID-over-I2C v1.0 descriptor constants.
pub const I2C_HID_DESC_LEN: u16 = 30;
pub const I2C_HID_BCD_VERSION: u16 = 0x0100;

/// HID-over-I2C command opcodes (bits 11:8 of the 16-bit command word).
pub const I2C_HID_OPCODE_RESET: u8 = 0x01;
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

/// Decodes one HID-over-I2C input packet `[u16 total_len, report_bytes...]`, returning the
/// inner HID report payload (`None` for 0x0000 reset/idle sentinel packets).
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

/// ACPI `PNP0C50` (`ACPI0C50`) I2C-HID device discovery entry parsed from AML (`I2cSerialBusV2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcpiI2cHidHint {
    pub i2c_addr: u8,
    pub speed_hz: u32,
}

/// Scans an ACPI DSDT/SSDT AML byte buffer for `PNP0C50` / `ACPI0C50` devices and extracts
/// associated `I2cSerialBusV2` (GenericSerialBus `0x8E`, type `0x01` I2C) target addresses.
pub fn scan_aml_pnp0c50_i2c_hints(aml: &[u8]) -> Vec<AcpiI2cHidHint> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 8 <= aml.len() {
        let is_pnp0c50 = aml[i..].starts_with(b"PNP0C50") || aml[i..].starts_with(b"ACPI0C50");
        if is_pnp0c50 {
            // Search forward up to 256 bytes inside the same Device scope for an I2cSerialBusV2 descriptor (0x8E).
            let end = (i + 256).min(aml.len());
            let mut j = i + 7;
            while j + 18 <= end {
                // ACPI Large Resource GenericSerialBus: tag=0x8E, len_lo/hi >= 15, rev=1|2, type=1 (I2C)
                if aml[j] == 0x8E && aml[j + 4] == 0x01 {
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
            i += 7;
        } else {
            i += 1;
        }
    }
    out
}

/// Active I2C-HID device bound to a DesignWare I2C controller.
pub struct I2cHidDevice<M: I2cMmio> {
    ctrl: DwI2cController<M>,
    addr7: u8,
    desc: I2cHidDescriptor,
    translator: HidReportTranslator,
}

impl<M: I2cMmio> I2cHidDevice<M> {
    /// Probes an initialized DesignWare I2C controller at a specific `(addr7, hid_desc_reg)`.
    pub fn probe_at(
        ctrl: DwI2cController<M>,
        addr7: u8,
        hid_desc_reg: u16,
    ) -> Result<Self, (DwI2cController<M>, I2cError)> {
        let mut raw_desc = [0u8; 30];
        if let Err(e) = ctrl.transfer(addr7, &hid_desc_reg.to_le_bytes(), &mut raw_desc) {
            return Err((ctrl, e));
        }
        let Some(desc) = I2cHidDescriptor::parse(&raw_desc) else {
            return Err((ctrl, I2cError::NotFound));
        };

        // Power ON + RESET sequence per Microsoft HID-over-I2C v1.0 §7.2.
        let power_on = encode_i2c_hid_command(
            desc.command_register,
            I2C_HID_OPCODE_SET_POWER,
            I2C_HID_POWER_ON,
        );
        let _ = ctrl.transfer(addr7, &power_on, &mut []);
        let reset = encode_i2c_hid_command(desc.command_register, I2C_HID_OPCODE_RESET, 0);
        let _ = ctrl.transfer(addr7, &reset, &mut []);

        // Drain optional 2-byte zero sentinel after RESET.
        let mut sentinel = [0u8; 2];
        let _ = ctrl.transfer(addr7, &[], &mut sentinel);

        // Fetch binary HID Report Descriptor (up to 2048 bytes for full Microsoft Precision
        // Touchpad descriptors).
        let rep_len = usize::from(desc.report_desc_length).min(2048);
        let mut rep_desc = alloc::vec![0u8; rep_len];
        if let Err(e) = ctrl.transfer(
            addr7,
            &desc.report_desc_register.to_le_bytes(),
            &mut rep_desc,
        ) {
            return Err((ctrl, e));
        }
        let Some(layout) = HidReportLayout::parse(&rep_desc) else {
            return Err((ctrl, I2cError::NotFound));
        };

        Ok(Self {
            ctrl,
            addr7,
            desc,
            translator: HidReportTranslator::new(layout),
        })
    }

    pub fn kind(&self) -> HidReportKind {
        self.translator.kind()
    }

    pub fn descriptor(&self) -> I2cHidDescriptor {
        self.desc
    }

    /// Polls one HID input report from the device and translates it into Linux evdev events.
    pub fn poll_events(&mut self, out: &mut Vec<HidEvdevEvent>) {
        let max_len = usize::from(self.desc.max_input_length).min(128);
        let mut buf = [0u8; 128];
        if self
            .ctrl
            .transfer(self.addr7, &[], &mut buf[..max_len])
            .is_ok()
            && let Some(report) = decode_i2c_hid_input_packet(&buf[..max_len])
        {
            self.translator.process_report(report, out);
        }
    }

    pub fn sleep_device(&self) {
        let cmd = encode_i2c_hid_command(
            self.desc.command_register,
            I2C_HID_OPCODE_SET_POWER,
            I2C_HID_POWER_SLEEP,
        );
        let _ = self.ctrl.transfer(self.addr7, &cmd, &mut []);
    }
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
    use crate::dw_i2c::{
        DW_IC_COMP_TYPE_VALUE, IC_CLR_INTR, IC_CLR_TX_ABRT, IC_COMP_TYPE, IC_DATA_CMD,
        IC_DATA_CMD_READ, IC_ENABLE, IC_ENABLE_STATUS, IC_RAW_INTR_STAT, IC_STATUS, IC_STATUS_RFNE,
        IC_STATUS_TFE, IC_STATUS_TFNF, IC_TAR,
    };
    use alloc::collections::VecDeque;
    use core::cell::RefCell;
    use rustic_ui::{BTN_LEFT, EV_KEY, EV_REL, EV_SYN, REL_X, REL_Y};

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
        // I2cSerialBusV2: tag=0x8E, len=19, rev=1, res_idx=0, type=1 (I2C), flags=0, type_flags=0,0, rev2=1, tlen=6,0, speed=400000, addr=0x0015, mode=0, path="\0"
        aml.extend_from_slice(&[
            0x8E, 19, 0x00, // tag + len
            0x01, // rev
            0x01, // type = I2C
            0x00, 0x00, 0x00, // flags + type flags
            0x01, 0x06, 0x00, // rev2 + type data len
            0x00, // padding/mode align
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
    }

    #[test]
    fn i2c_hid_device_probes_and_translates_touchpad_packets_end_to_end() {
        // Simple 4-byte mouse/touchpad HID report descriptor (3 buttons + 8b rel X/Y).
        let hid_rep_desc: [u8; 36] = [
            0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00,
            0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05, 0x81, 0x03,
            0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x81,
        ];
        let mut full_rep = hid_rep_desc.to_vec();
        full_rep.extend_from_slice(&[0x25, 0x7F, 0x75, 0x08, 0x95, 0x02, 0x81, 0x06, 0xC0]);

        let mut i2c_desc = [0u8; 30];
        i2c_desc[0..2].copy_from_slice(&30u16.to_le_bytes());
        i2c_desc[2..4].copy_from_slice(&0x0100u16.to_le_bytes());
        i2c_desc[4..6].copy_from_slice(&(full_rep.len() as u16).to_le_bytes());
        i2c_desc[6..8].copy_from_slice(&0x0002u16.to_le_bytes());
        i2c_desc[8..10].copy_from_slice(&0x0003u16.to_le_bytes());
        i2c_desc[10..12].copy_from_slice(&5u16.to_le_bytes());
        i2c_desc[16..18].copy_from_slice(&0x0005u16.to_le_bytes());

        // Queue responses for: 1) 30B HID desc, 2) 2B reset sentinel, 3) report desc, 4) 5B input pkt.
        let mut rx = VecDeque::new();
        rx.extend(i2c_desc);
        rx.extend([0x00u8, 0x00]); // reset sentinel
        rx.extend(full_rep);
        rx.extend([0x05u8, 0x00, 0x01, 12, (-4i8) as u8]); // len=5, BTN_LEFT, dx=+12, dy=-4

        struct FakeMmio {
            enabled: RefCell<u32>,
            rx: RefCell<VecDeque<u8>>,
        }
        impl I2cMmio for FakeMmio {
            fn len(&self) -> usize {
                0x200
            }
            fn read32(&self, offset: usize) -> Result<u32, I2cError> {
                match offset {
                    IC_COMP_TYPE => Ok(DW_IC_COMP_TYPE_VALUE),
                    IC_ENABLE_STATUS => Ok(*self.enabled.borrow()),
                    IC_RAW_INTR_STAT | IC_CLR_INTR | IC_CLR_TX_ABRT => Ok(0),
                    IC_STATUS => {
                        let mut s = IC_STATUS_TFNF | IC_STATUS_TFE;
                        if !self.rx.borrow().is_empty() {
                            s |= IC_STATUS_RFNE;
                        }
                        Ok(s)
                    }
                    IC_DATA_CMD => Ok(u32::from(self.rx.borrow_mut().pop_front().unwrap_or(0))),
                    _ => Ok(0),
                }
            }
            fn write32(&self, offset: usize, value: u32) -> Result<(), I2cError> {
                if offset == IC_ENABLE {
                    *self.enabled.borrow_mut() = value & 1;
                } else if offset == IC_TAR
                    || (offset == IC_DATA_CMD && (value & IC_DATA_CMD_READ) == 0)
                {
                    // ignore outgoing command bytes
                }
                Ok(())
            }
        }

        let ctrl = DwI2cController::init(
            FakeMmio {
                enabled: RefCell::new(0),
                rx: RefCell::new(rx),
            },
            false,
        )
        .unwrap();
        let mut dev = I2cHidDevice::probe_at(ctrl, 0x2C, 0x0001).ok().unwrap();
        assert_eq!(dev.kind(), HidReportKind::Mouse);

        let mut events = Vec::new();
        dev.poll_events(&mut events);
        assert_eq!(
            events,
            alloc::vec![
                HidEvdevEvent::new(EV_REL, REL_X, 12),
                HidEvdevEvent::new(EV_REL, REL_Y, (-4i32) as u32),
                HidEvdevEvent::new(EV_KEY, BTN_LEFT, 1),
                HidEvdevEvent::new(EV_SYN, 0, 0),
            ]
        );
    }

    #[test]
    fn i2c_hid_probes_precision_touchpad_descriptor_over_512_bytes_and_wide_packet() {
        // Vendor-defined feature preamble exceeding 512 bytes (mirrors real ~600-1024B
        // Microsoft Precision Touchpad descriptors such as ASUS UX3402Z ASUE140D).
        let mut ptp_rep_desc = Vec::new();
        ptp_rep_desc.extend_from_slice(&[0x06, 0x00, 0xFF, 0x09, 0x01, 0xA1, 0x01]);
        for _ in 0..70 {
            ptp_rep_desc.extend_from_slice(&[
                0x09, 0x02, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x10, 0xB1, 0x02,
            ]);
        }
        ptp_rep_desc.push(0xC0); // End Vendor Collection (length > 900 bytes)
        assert!(ptp_rep_desc.len() > 512);

        // Digitizer Precision Touchpad Application Collection placed AFTER byte 512:
        // Report ID 0x01: 1b TipSwitch + 7b pad + 16b abs X (0..4095) + 16b abs Y (0..4095)
        // + 1b Button 1 + 7b pad + 64B constant trailer => 70-byte report (+2B length = 72B packet).
        ptp_rep_desc.extend_from_slice(&[
            0x05, 0x0D, // Usage Page (Digitizers)
            0x09, 0x05, // Usage (Touch Pad)
            0xA1, 0x01, // Collection (Application)
            0x85, 0x01, //   Report ID (1)
            0x09, 0x42, //   Usage (Tip Switch)
            0x15, 0x00, //   Logical Minimum (0)
            0x25, 0x01, //   Logical Maximum (1)
            0x75, 0x01, //   Report Size (1)
            0x95, 0x01, //   Report Count (1)
            0x81, 0x02, //   Input (Data,Var,Abs)
            0x75, 0x07, //   Report Size (7)
            0x95, 0x01, //   Report Count (1)
            0x81, 0x03, //   Input (Const,Var,Abs)
            0x05, 0x01, //   Usage Page (Generic Desktop)
            0x09, 0x30, //   Usage (X)
            0x09, 0x31, //   Usage (Y)
            0x15, 0x00, //   Logical Minimum (0)
            0x26, 0xFF, 0x0F, // Logical Maximum (4095)
            0x75, 0x10, //   Report Size (16)
            0x95, 0x02, //   Report Count (2)
            0x81, 0x02, //   Input (Data,Var,Abs)
            0x05, 0x09, //   Usage Page (Button)
            0x09, 0x01, //   Usage (Button 1)
            0x15, 0x00, //   Logical Minimum (0)
            0x25, 0x01, //   Logical Maximum (1)
            0x75, 0x01, //   Report Size (1)
            0x95, 0x01, //   Report Count (1)
            0x81, 0x02, //   Input (Data,Var,Abs)
            0x75, 0x07, //   Report Size (7)
            0x95, 0x01, //   Report Count (1)
            0x81, 0x03, //   Input (Const,Var,Abs)
            0x75, 0x08, //   Report Size (8)
            0x95, 0x40, //   Report Count (64)
            0x81, 0x03, //   Input (Const,Var,Abs)
            0xC0, // End Collection
        ]);

        let packet_len: u16 = 73; // 2B len + 1B report_id + 1B tip + 4B XY + 1B btn + 64B trailer
        let mut i2c_desc = [0u8; 30];
        i2c_desc[0..2].copy_from_slice(&30u16.to_le_bytes());
        i2c_desc[2..4].copy_from_slice(&0x0100u16.to_le_bytes());
        i2c_desc[4..6].copy_from_slice(&(ptp_rep_desc.len() as u16).to_le_bytes());
        i2c_desc[6..8].copy_from_slice(&0x0002u16.to_le_bytes());
        i2c_desc[8..10].copy_from_slice(&0x0003u16.to_le_bytes());
        i2c_desc[10..12].copy_from_slice(&packet_len.to_le_bytes());
        i2c_desc[16..18].copy_from_slice(&0x0005u16.to_le_bytes());
        i2c_desc[20..22].copy_from_slice(&0x04F3u16.to_le_bytes());

        // Build two 73-byte (>64B) PTP input packets: initial contact, then slide + left click.
        let mut pkt1 = [0u8; 73];
        pkt1[0..2].copy_from_slice(&packet_len.to_le_bytes());
        pkt1[2] = 0x01; // Report ID 1
        pkt1[3] = 0x01; // Tip Switch down
        pkt1[4..6].copy_from_slice(&1000u16.to_le_bytes());
        pkt1[6..8].copy_from_slice(&1000u16.to_le_bytes());
        pkt1[8] = 0x00;

        let mut pkt2 = [0u8; 73];
        pkt2[0..2].copy_from_slice(&packet_len.to_le_bytes());
        pkt2[2] = 0x01; // Report ID 1
        pkt2[3] = 0x01; // Tip Switch held
        pkt2[4..6].copy_from_slice(&1200u16.to_le_bytes());
        pkt2[6..8].copy_from_slice(&1100u16.to_le_bytes());
        pkt2[8] = 0x01; // Button 1 pressed

        let mut rx = VecDeque::new();
        rx.extend(i2c_desc);
        rx.extend([0x00u8, 0x00]); // reset sentinel
        rx.extend(ptp_rep_desc.iter().copied());
        rx.extend(pkt1);
        rx.extend(pkt2);

        struct WideFakeMmio {
            enabled: RefCell<u32>,
            rx: RefCell<VecDeque<u8>>,
        }
        impl I2cMmio for WideFakeMmio {
            fn len(&self) -> usize {
                0x200
            }
            fn read32(&self, offset: usize) -> Result<u32, I2cError> {
                match offset {
                    IC_COMP_TYPE => Ok(DW_IC_COMP_TYPE_VALUE),
                    IC_ENABLE_STATUS => Ok(*self.enabled.borrow()),
                    IC_RAW_INTR_STAT | IC_CLR_INTR | IC_CLR_TX_ABRT => Ok(0),
                    IC_STATUS => {
                        let mut s = IC_STATUS_TFNF | IC_STATUS_TFE;
                        if !self.rx.borrow().is_empty() {
                            s |= IC_STATUS_RFNE;
                        }
                        Ok(s)
                    }
                    IC_DATA_CMD => Ok(u32::from(self.rx.borrow_mut().pop_front().unwrap_or(0))),
                    _ => Ok(0),
                }
            }
            fn write32(&self, offset: usize, value: u32) -> Result<(), I2cError> {
                if offset == IC_ENABLE {
                    *self.enabled.borrow_mut() = value & 1;
                } else if offset == IC_TAR
                    || (offset == IC_DATA_CMD && (value & IC_DATA_CMD_READ) == 0)
                {
                    // ignore outgoing command bytes
                }
                Ok(())
            }
        }

        let ctrl = DwI2cController::init(
            WideFakeMmio {
                enabled: RefCell::new(0),
                rx: RefCell::new(rx),
            },
            false,
        )
        .unwrap();
        let mut dev = I2cHidDevice::probe_at(ctrl, 0x15, 0x0001).ok().unwrap();
        assert_eq!(dev.kind(), HidReportKind::Touchpad);
        assert!(dev.descriptor().report_desc_length > 512);
        assert_eq!(dev.descriptor().max_input_length, packet_len);

        let mut events = Vec::new();
        dev.poll_events(&mut events); // initial touch contact anchors abs position
        dev.poll_events(&mut events); // delta + left click from 73-byte packet
        assert!(
            events
                .iter()
                .any(|e| e.ev_type == EV_REL && e.code == REL_X)
        );
        assert!(
            events
                .iter()
                .any(|e| e.ev_type == EV_REL && e.code == REL_Y)
        );
        assert!(
            events
                .iter()
                .any(|e| e.ev_type == EV_KEY && e.code == BTN_LEFT && e.value == 1)
        );
        assert!(events.iter().any(|e| e.ev_type == EV_SYN));
    }
}
