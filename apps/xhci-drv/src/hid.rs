// SPDX-License-Identifier: Apache-2.0
//! Pure USB Configuration Descriptor parser and USB HID Boot Protocol Keyboard /
//! Mouse report translator emitting Linux evdev `VirtioInputEvent` sequences.

use alloc::vec::Vec;

use crate::protocol::VirtioInputEvent;

/// Linux evdev event types matching `crates/ui` and `virtio-input-drv`.
pub const EV_SYN: u16 = 0;
pub const EV_KEY: u16 = 1;
pub const EV_REL: u16 = 2;

pub const SYN_REPORT: u16 = 0;
pub const REL_X: u16 = 0;
pub const REL_Y: u16 = 1;
pub const REL_WHEEL: u16 = 8;

pub const BTN_LEFT: u16 = 0x110;
pub const BTN_RIGHT: u16 = 0x111;
pub const BTN_MIDDLE: u16 = 0x112;

/// USB Descriptor Type codes.
const DESC_CONFIGURATION: u8 = 0x02;
const DESC_INTERFACE: u8 = 0x04;
const DESC_ENDPOINT: u8 = 0x05;
const DESC_HID: u8 = 0x21;

/// USB HID class/subclass/protocol constants.
const CLASS_HID: u8 = 0x03;
const SUBCLASS_BOOT: u8 = 0x01;
const PROTOCOL_KEYBOARD: u8 = 0x01;
const PROTOCOL_MOUSE: u8 = 0x02;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HidKind {
    Keyboard,
    Mouse,
}

/// Discovered USB HID Boot Interface and its Interrupt IN endpoint parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidInterfaceConfig {
    pub config_value: u8,
    pub interface_num: u8,
    pub kind: HidKind,
    pub ep_num: u8,
    pub max_packet_size: u16,
    pub interval: u8,
}

/// Parses a USB Configuration Descriptor hierarchy (including nested Interface and
/// Endpoint descriptors) and returns the first Boot Keyboard or Boot Mouse Interrupt IN endpoint.
pub fn parse_hid_boot_config(bytes: &[u8]) -> Option<HidInterfaceConfig> {
    if bytes.len() < 9 || bytes[0] < 9 || bytes[1] != DESC_CONFIGURATION {
        return None;
    }
    let total_len = usize::from(u16::from_le_bytes([bytes[2], bytes[3]])).min(bytes.len());
    let config_value = bytes[5];

    let mut cursor = 0usize;
    let mut active_iface: Option<(u8, HidKind)> = None;

    while cursor + 2 <= total_len {
        let len = usize::from(bytes[cursor]);
        let dtype = bytes[cursor + 1];
        if len < 2 || cursor + len > total_len {
            break;
        }
        let desc = &bytes[cursor..cursor + len];
        match dtype {
            DESC_INTERFACE if len >= 9 => {
                let iface_num = desc[2];
                let class = desc[5];
                let subclass = desc[6];
                let protocol = desc[7];
                active_iface = if class == CLASS_HID && subclass == SUBCLASS_BOOT {
                    match protocol {
                        PROTOCOL_KEYBOARD => Some((iface_num, HidKind::Keyboard)),
                        PROTOCOL_MOUSE => Some((iface_num, HidKind::Mouse)),
                        _ => None,
                    }
                } else {
                    None
                };
            }
            DESC_ENDPOINT if len >= 7 => {
                if let Some((interface_num, kind)) = active_iface {
                    let ep_addr = desc[2];
                    let attrs = desc[3];
                    let is_in = (ep_addr & 0x80) != 0;
                    let is_interrupt = (attrs & 0x03) == 3;
                    let ep_num = ep_addr & 0x0f;
                    if is_in && is_interrupt && ep_num != 0 {
                        let mps = u16::from_le_bytes([desc[4], desc[5]]) & 0x07ff;
                        let interval = desc[6];
                        return Some(HidInterfaceConfig {
                            config_value,
                            interface_num,
                            kind,
                            ep_num,
                            max_packet_size: mps.max(8),
                            interval,
                        });
                    }
                }
            }
            _ => {}
        }
        cursor += len;
    }
    None
}

/// Discovered non-boot USB HID Report-protocol interface and Interrupt IN endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidReportInterfaceConfig {
    pub config_value: u8,
    pub interface_num: u8,
    pub report_desc_len: u16,
    pub ep_num: u8,
    pub max_packet_size: u16,
    pub interval: u8,
}

/// Parses a USB Configuration Descriptor hierarchy for any non-boot USB HID (`03:xx:xx`)
/// interface carrying a HID Class Descriptor (`0x21`) and an Interrupt IN endpoint.
pub fn parse_hid_report_config(bytes: &[u8]) -> Option<HidReportInterfaceConfig> {
    if bytes.len() < 9 || bytes[0] < 9 || bytes[1] != DESC_CONFIGURATION {
        return None;
    }
    let total_len = usize::from(u16::from_le_bytes([bytes[2], bytes[3]])).min(bytes.len());
    let config_value = bytes[5];

    let mut cursor = 0usize;
    let mut active_iface: Option<u8> = None;
    let mut report_desc_len = 0u16;

    while cursor + 2 <= total_len {
        let len = usize::from(bytes[cursor]);
        let dtype = bytes[cursor + 1];
        if len < 2 || cursor + len > total_len {
            break;
        }
        let desc = &bytes[cursor..cursor + len];
        match dtype {
            DESC_INTERFACE if len >= 9 => {
                let iface_num = desc[2];
                let class = desc[5];
                if class == CLASS_HID {
                    active_iface = Some(iface_num);
                    report_desc_len = 0;
                } else {
                    active_iface = None;
                }
            }
            DESC_HID if len >= 9 && active_iface.is_some() => {
                if desc[6] == 0x22 {
                    report_desc_len = u16::from_le_bytes([desc[7], desc[8]]);
                }
            }
            DESC_ENDPOINT if len >= 7 => {
                if let Some(interface_num) = active_iface {
                    let ep_addr = desc[2];
                    let attrs = desc[3];
                    let is_in = (ep_addr & 0x80) != 0;
                    let is_interrupt = (attrs & 0x03) == 3;
                    let ep_num = ep_addr & 0x0f;
                    if is_in && is_interrupt && ep_num != 0 && report_desc_len > 0 {
                        let mps = u16::from_le_bytes([desc[4], desc[5]]) & 0x07ff;
                        let interval = desc[6];
                        return Some(HidReportInterfaceConfig {
                            config_value,
                            interface_num,
                            report_desc_len,
                            ep_num,
                            max_packet_size: mps.clamp(8, 64),
                            interval,
                        });
                    }
                }
            }
            _ => {}
        }
        cursor += len;
    }
    None
}

/// Stateful USB HID Boot Protocol Keyboard translator (8-byte report diff -> evdev keys).
#[derive(Clone, Copy, Debug, Default)]
pub struct KeyboardState {
    prev: [u8; 8],
}

impl KeyboardState {
    pub fn process_report(&mut self, report: &[u8], out: &mut Vec<VirtioInputEvent>) {
        if report.len() < 8 {
            return;
        }
        // Ignore phantom/rollover error reports (all 6 keys == 0x01).
        if report[2..8] == [0x01; 6] {
            return;
        }
        let start_len = out.len();

        // Modifier byte bits 0..8 -> Linux evdev modifier keycodes.
        const MOD_KEYS: [u16; 8] = [29, 42, 56, 125, 97, 54, 100, 126];
        let old_mods = self.prev[0];
        let new_mods = report[0];
        for (bit, &keycode) in MOD_KEYS.iter().enumerate() {
            let was = (old_mods & (1 << bit)) != 0;
            let now = (new_mods & (1 << bit)) != 0;
            if was != now {
                out.push(VirtioInputEvent::new(EV_KEY, keycode, u32::from(now)));
            }
        }

        // Released keys (present in prev[2..8], absent in report[2..8]).
        for &old_code in &self.prev[2..8] {
            if old_code >= 4
                && !report[2..8].contains(&old_code)
                && let Some(evdev) = hid_usage_to_evdev(old_code)
            {
                out.push(VirtioInputEvent::new(EV_KEY, evdev, 0));
            }
        }

        // Pressed keys (present in report[2..8], absent in prev[2..8]).
        for &new_code in &report[2..8] {
            if new_code >= 4
                && !self.prev[2..8].contains(&new_code)
                && let Some(evdev) = hid_usage_to_evdev(new_code)
            {
                out.push(VirtioInputEvent::new(EV_KEY, evdev, 1));
            }
        }

        self.prev.copy_from_slice(&report[..8]);
        if out.len() > start_len {
            out.push(VirtioInputEvent::new(EV_SYN, SYN_REPORT, 0));
        }
    }

    /// Emits evdev key-up events (`value = 0`) for every currently held modifier and key
    /// (called on USB port detach so unplugged keyboards never leave stuck keys).
    pub fn release_all(&mut self, out: &mut Vec<VirtioInputEvent>) {
        self.process_report(&[0u8; 8], out);
    }
}

/// Stateful USB HID Boot Protocol Mouse translator (3- or 4-byte report -> evdev buttons + REL).
#[derive(Clone, Copy, Debug, Default)]
pub struct MouseState {
    prev_buttons: u8,
}

impl MouseState {
    pub fn process_report(&mut self, report: &[u8], out: &mut Vec<VirtioInputEvent>) {
        if report.len() < 3 {
            return;
        }
        let start_len = out.len();
        let buttons = report[0];
        const BTN_CODES: [u16; 3] = [BTN_LEFT, BTN_RIGHT, BTN_MIDDLE];
        for (bit, &code) in BTN_CODES.iter().enumerate() {
            let was = (self.prev_buttons & (1 << bit)) != 0;
            let now = (buttons & (1 << bit)) != 0;
            if was != now {
                out.push(VirtioInputEvent::new(EV_KEY, code, u32::from(now)));
            }
        }
        self.prev_buttons = buttons;

        let dx = report[1] as i8;
        let dy = report[2] as i8;
        if dx != 0 {
            out.push(VirtioInputEvent::new(EV_REL, REL_X, i32::from(dx) as u32));
        }
        if dy != 0 {
            out.push(VirtioInputEvent::new(EV_REL, REL_Y, i32::from(dy) as u32));
        }
        if report.len() >= 4 {
            let wheel = report[3] as i8;
            if wheel != 0 {
                out.push(VirtioInputEvent::new(
                    EV_REL,
                    REL_WHEEL,
                    i32::from(wheel) as u32,
                ));
            }
        }
        if out.len() > start_len {
            out.push(VirtioInputEvent::new(EV_SYN, SYN_REPORT, 0));
        }
    }

    /// Emits evdev button-up events (`value = 0`) for every currently held mouse button
    /// (called on USB port detach so unplugged mice never leave stuck buttons).
    pub fn release_all(&mut self, out: &mut Vec<VirtioInputEvent>) {
        self.process_report(&[0u8; 4], out);
    }
}

/// Maps USB HID Usage Page 0x07 (Keyboard/Keypad) scancodes to Linux evdev keycodes.
pub const fn hid_usage_to_evdev(usage: u8) -> Option<u16> {
    match usage {
        0x04 => Some(30),                                // A
        0x05 => Some(48),                                // B
        0x06 => Some(46),                                // C
        0x07 => Some(32),                                // D
        0x08 => Some(18),                                // E
        0x09 => Some(33),                                // F
        0x0a => Some(34),                                // G
        0x0b => Some(35),                                // H
        0x0c => Some(23),                                // I
        0x0d => Some(36),                                // J
        0x0e => Some(37),                                // K
        0x0f => Some(38),                                // L
        0x10 => Some(50),                                // M
        0x11 => Some(49),                                // N
        0x12 => Some(24),                                // O
        0x13 => Some(25),                                // P
        0x14 => Some(16),                                // Q
        0x15 => Some(19),                                // R
        0x16 => Some(31),                                // S
        0x17 => Some(20),                                // T
        0x18 => Some(22),                                // U
        0x19 => Some(47),                                // V
        0x1a => Some(17),                                // W
        0x1b => Some(45),                                // X
        0x1c => Some(21),                                // Y
        0x1d => Some(44),                                // Z
        0x1e => Some(2),                                 // 1
        0x1f => Some(3),                                 // 2
        0x20 => Some(4),                                 // 3
        0x21 => Some(5),                                 // 4
        0x22 => Some(6),                                 // 5
        0x23 => Some(7),                                 // 6
        0x24 => Some(8),                                 // 7
        0x25 => Some(9),                                 // 8
        0x26 => Some(10),                                // 9
        0x27 => Some(11),                                // 0
        0x28 => Some(28),                                // Enter
        0x29 => Some(1),                                 // Esc
        0x2a => Some(14),                                // Backspace
        0x2b => Some(15),                                // Tab
        0x2c => Some(57),                                // Space
        0x2d => Some(12),                                // -
        0x2e => Some(13),                                // =
        0x2f => Some(26),                                // [
        0x30 => Some(27),                                // ]
        0x31 | 0x32 => Some(43),                         // \ / ISO Non-US # (ç/Ç/} on ISO-ES)
        0x33 => Some(39),                                // ;
        0x34 => Some(40),                                // '
        0x35 => Some(41),                                // `
        0x36 => Some(51),                                // ,
        0x37 => Some(52),                                // .
        0x38 => Some(53),                                // /
        0x39 => Some(58),                                // CapsLock
        0x3a..=0x43 => Some(59 + (usage - 0x3a) as u16), // F1..F10
        0x44 => Some(87),                                // F11
        0x45 => Some(88),                                // F12
        0x46 => Some(99),                                // PrintScreen / SysRq
        0x49 => Some(110),                               // Insert
        0x4a => Some(102),                               // Home
        0x4b => Some(104),                               // PageUp
        0x4c => Some(111),                               // Delete
        0x4d => Some(107),                               // End
        0x4e => Some(109),                               // PageDown
        0x4f => Some(106),                               // Right
        0x50 => Some(105),                               // Left
        0x51 => Some(108),                               // Down
        0x52 => Some(103),                               // Up
        0x53 => Some(69),                                // NumLock
        0x54 => Some(98),                                // KP /
        0x55 => Some(55),                                // KP *
        0x56 => Some(74),                                // KP -
        0x57 => Some(78),                                // KP +
        0x58 => Some(96),                                // KP Enter
        0x59 => Some(79),                                // KP 1
        0x5a => Some(80),                                // KP 2
        0x5b => Some(81),                                // KP 3
        0x5c => Some(75),                                // KP 4
        0x5d => Some(76),                                // KP 5
        0x5e => Some(77),                                // KP 6
        0x5f => Some(71),                                // KP 7
        0x60 => Some(72),                                // KP 8
        0x61 => Some(73),                                // KP 9
        0x62 => Some(82),                                // KP 0
        0x63 => Some(83),                                // KP .
        0x64 => Some(86),                                // ISO 102nd (< / > / | on ISO-ES)
        0x65 => Some(127),                               // Application / Menu (KEY_COMPOSE)
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hid_boot_keyboard_and_mouse_descriptors() {
        // Standard USB Boot Keyboard Config Descriptor (Config=9B, Iface=9B, HID=9B, EP=7B = 34B)
        let kbd_desc: [u8; 34] = [
            9, 0x02, 34, 0, 1, 1, 0, 0xa0, 50, // Configuration (value=1)
            9, 0x04, 0, 0, 1, 0x03, 0x01, 0x01, 0, // Interface 0: HID Boot Keyboard
            9, 0x21, 0x11, 0x01, 0, 1, 0x22, 63, 0, // HID class descriptor
            7, 0x05, 0x81, 0x03, 8, 0, 10, // EP 1 IN Interrupt, MPS=8, interval=10
        ];
        assert_eq!(
            parse_hid_boot_config(&kbd_desc),
            Some(HidInterfaceConfig {
                config_value: 1,
                interface_num: 0,
                kind: HidKind::Keyboard,
                ep_num: 1,
                max_packet_size: 8,
                interval: 10,
            })
        );

        let mut mouse_desc = kbd_desc;
        mouse_desc[16] = PROTOCOL_MOUSE;
        mouse_desc[29] = 0x82; // EP 2 IN
        assert_eq!(
            parse_hid_boot_config(&mouse_desc).map(|c| (c.kind, c.ep_num)),
            Some((HidKind::Mouse, 2))
        );
    }

    #[test]
    fn translates_boot_keyboard_and_mouse_reports_to_evdev() {
        let mut kbd = KeyboardState::default();
        let mut out = Vec::new();
        // Press LShift (bit 1) + 'a' (HID 0x04 -> evdev 30)
        kbd.process_report(&[0x02, 0, 0x04, 0, 0, 0, 0, 0], &mut out);
        assert_eq!(
            out,
            [
                VirtioInputEvent::new(EV_KEY, 42, 1),
                VirtioInputEvent::new(EV_KEY, 30, 1),
                VirtioInputEvent::new(EV_SYN, SYN_REPORT, 0),
            ]
        );
        out.clear();
        // Release both
        kbd.process_report(&[0, 0, 0, 0, 0, 0, 0, 0], &mut out);
        assert_eq!(
            out,
            [
                VirtioInputEvent::new(EV_KEY, 42, 0),
                VirtioInputEvent::new(EV_KEY, 30, 0),
                VirtioInputEvent::new(EV_SYN, SYN_REPORT, 0),
            ]
        );

        let mut mouse = MouseState::default();
        out.clear();
        mouse.process_report(&[0x01, 5, (-3i8) as u8, 1], &mut out);
        assert_eq!(
            out,
            [
                VirtioInputEvent::new(EV_KEY, BTN_LEFT, 1),
                VirtioInputEvent::new(EV_REL, REL_X, 5),
                VirtioInputEvent::new(EV_REL, REL_Y, (-3i32) as u32),
                VirtioInputEvent::new(EV_REL, REL_WHEEL, 1),
                VirtioInputEvent::new(EV_SYN, SYN_REPORT, 0),
            ]
        );
    }

    #[test]
    fn maps_iso_es_numpad_and_releases_all_keys_on_detach() {
        // ISO-ES Non-US keys: 0x32 -> KEY_BACKSLASH (43 = ç/Ç/}), 0x64 -> KEY_102ND (86 = </>|).
        assert_eq!(hid_usage_to_evdev(0x32), Some(43));
        assert_eq!(hid_usage_to_evdev(0x64), Some(86));
        assert_eq!(hid_usage_to_evdev(0x46), Some(99));
        assert_eq!(hid_usage_to_evdev(0x65), Some(127));

        // Full Numpad block 0x53..=0x63.
        let expected_numpad: [(u8, u16); 17] = [
            (0x53, 69),
            (0x54, 98),
            (0x55, 55),
            (0x56, 74),
            (0x57, 78),
            (0x58, 96),
            (0x59, 79),
            (0x5a, 80),
            (0x5b, 81),
            (0x5c, 75),
            (0x5d, 76),
            (0x5e, 77),
            (0x5f, 71),
            (0x60, 72),
            (0x61, 73),
            (0x62, 82),
            (0x63, 83),
        ];
        for (usage, evdev) in expected_numpad {
            assert_eq!(
                hid_usage_to_evdev(usage),
                Some(evdev),
                "usage 0x{usage:02x}"
            );
        }

        // USB port detach releases all held keys, modifiers, and buttons cleanly.
        let mut kbd = KeyboardState::default();
        let mut out = Vec::new();
        kbd.process_report(&[0x03, 0, 0x32, 0x64, 0, 0, 0, 0], &mut out);
        out.clear();
        kbd.release_all(&mut out);
        assert_eq!(
            out,
            [
                VirtioInputEvent::new(EV_KEY, 29, 0),
                VirtioInputEvent::new(EV_KEY, 42, 0),
                VirtioInputEvent::new(EV_KEY, 43, 0),
                VirtioInputEvent::new(EV_KEY, 86, 0),
                VirtioInputEvent::new(EV_SYN, SYN_REPORT, 0),
            ]
        );
        out.clear();
        kbd.release_all(&mut out);
        assert!(out.is_empty(), "second release_all is a no-op");

        let mut mouse = MouseState::default();
        mouse.process_report(&[0x03, 0, 0, 0], &mut out);
        out.clear();
        mouse.release_all(&mut out);
        assert_eq!(
            out,
            [
                VirtioInputEvent::new(EV_KEY, BTN_LEFT, 0),
                VirtioInputEvent::new(EV_KEY, BTN_RIGHT, 0),
                VirtioInputEvent::new(EV_SYN, SYN_REPORT, 0),
            ]
        );
    }
}
