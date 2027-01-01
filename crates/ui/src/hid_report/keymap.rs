// SPDX-License-Identifier: Apache-2.0
//! HID keyboard and consumer-control usage to Linux evdev keycode tables.

use super::{
    KEY_MUTE, KEY_PLAYPAUSE, KEY_VOLUMEDOWN, KEY_VOLUMEUP, USAGE_CONS_MUTE, USAGE_CONS_PLAY_PAUSE,
    USAGE_CONS_VOL_DEC, USAGE_CONS_VOL_INC,
};

pub(super) const fn consumer_usage_to_evdev(usage: u16) -> Option<u16> {
    match usage {
        USAGE_CONS_MUTE => Some(KEY_MUTE),
        USAGE_CONS_VOL_DEC => Some(KEY_VOLUMEDOWN),
        USAGE_CONS_VOL_INC => Some(KEY_VOLUMEUP),
        USAGE_CONS_PLAY_PAUSE => Some(KEY_PLAYPAUSE),
        _ => None,
    }
}

pub(super) const fn hid_key_or_modifier_to_evdev(usage: u16) -> Option<u16> {
    match usage {
        0xE0 => Some(29),  // Left Ctrl
        0xE1 => Some(42),  // Left Shift
        0xE2 => Some(56),  // Left Alt
        0xE3 => Some(125), // Left Meta
        0xE4 => Some(97),  // Right Ctrl
        0xE5 => Some(54),  // Right Shift
        0xE6 => Some(100), // Right Alt
        0xE7 => Some(126), // Right Meta
        u if u <= 0xFF => hid_usage_to_evdev(u as u8),
        _ => None,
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
        0x31 => Some(43),                                // \
        0x32 => Some(43),                                // Non-US # / ~ (ISO-ES ç)
        0x33 => Some(39),                                // ; (ISO-ES ñ)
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
        0x64 => Some(86),                                // Non-US \ | (ISO-ES < >)
        0x65 => Some(127),                               // Menu / Compose
        _ => None,
    }
}
