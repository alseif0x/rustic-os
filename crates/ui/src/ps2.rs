// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` IBM PC AT / PS/2 Set-1 scancode-to-evdev decoder.
//!
//! Translates raw i8042 Set-1 make/break bytes (including `0xE0` extended sequences)
//! into standard Linux evdev key events consumed directly by [`crate::input::translate_key`]
//! (preserving full US and Spanish ISO-ES keymap, dead-key, and AltGr support on real laptops).

use crate::input::InputEvent;

/// Incremental PS/2 Set-1 scancode decoder state machine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ps2Decoder {
    extended: bool,
}

impl Ps2Decoder {
    pub const fn new() -> Self {
        Self { extended: false }
    }

    /// Feeds one raw PS/2 Set-1 byte from port `0x60` and emits an `EV_KEY` [`InputEvent`]
    /// when a complete make or break scancode is decoded.
    pub fn feed(&mut self, byte: u8) -> Option<InputEvent> {
        if byte == 0xE0 {
            self.extended = true;
            return None;
        }
        if byte == 0xE1 || byte == 0x00 || byte == 0xFF {
            self.extended = false;
            return None;
        }
        let pressed = (byte & 0x80) == 0;
        let code = byte & 0x7F;
        let evdev = if self.extended {
            self.extended = false;
            extended_set1_to_evdev(code)?
        } else {
            standard_set1_to_evdev(code)?
        };
        Some(InputEvent::Key {
            code: evdev,
            pressed,
        })
    }
}

/// Maps standard (non-`0xE0`) PS/2 Set-1 make codes (`0x01..=0x58`) directly to Linux evdev keycodes.
/// On x86 PCs, Linux evdev keycodes 1..88 were deliberately chosen to match PS/2 Set-1 make codes!
const fn standard_set1_to_evdev(code: u8) -> Option<u16> {
    match code {
        0x01..=0x58 => Some(code as u16),
        _ => None,
    }
}

/// Maps `0xE0`-prefixed PS/2 Set-1 extended make codes to Linux evdev keycodes.
const fn extended_set1_to_evdev(code: u8) -> Option<u16> {
    match code {
        0x1C => Some(96),  // KEY_KPENTER
        0x1D => Some(97),  // KEY_RIGHTCTRL
        0x20 => Some(113), // KEY_MUTE
        0x2E => Some(114), // KEY_VOLUMEDOWN
        0x30 => Some(115), // KEY_VOLUMEUP
        0x35 => Some(98),  // KEY_KPSLASH
        0x37 => Some(99),  // KEY_SYSRQ (PrintScreen)
        0x38 => Some(100), // KEY_RIGHTALT (AltGr!)
        0x47 => Some(102), // KEY_HOME
        0x48 => Some(103), // KEY_UP
        0x49 => Some(104), // KEY_PAGEUP
        0x4B => Some(105), // KEY_LEFT
        0x4D => Some(106), // KEY_RIGHT
        0x4F => Some(107), // KEY_END
        0x50 => Some(108), // KEY_DOWN
        0x51 => Some(109), // KEY_PAGEDOWN
        0x52 => Some(110), // KEY_INSERT
        0x53 => Some(111), // KEY_DELETE
        0x5B => Some(125), // KEY_LEFTMETA
        0x5C => Some(126), // KEY_RIGHTMETA
        0x5D => Some(127), // KEY_COMPOSE (Menu)
        _ => None,
    }
}

/// Decoded 3-byte (standard) or 4-byte (IntelliMouse) PS/2 auxiliary mouse packet
/// with screen-oriented deltas (`dy > 0` moves down; `dz > 0` scrolls up matching Linux `REL_WHEEL`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ps2MousePacket {
    pub dx: i32,
    pub dy: i32,
    pub dz: i32,
    pub left: bool,
    pub right: bool,
    pub middle: bool,
}

/// Incremental 3-byte standard or 4-byte Microsoft IntelliMouse PS/2 mouse packet decoder.
///
/// Validates bit 3 (`0x08`) synchronization on byte 0 so lost bytes self-resync
/// cleanly, sign-extends 9-bit X/Y deltas, negates Y into screen coordinates,
/// negates IntelliMouse signed Z-byte into Linux `REL_WHEEL` polarity (`+` up / `-` down),
/// and drops overflow packets (`0x40`/`0x80`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ps2MouseDecoder {
    phase: u8,
    intellimouse: bool,
    bytes: [u8; 4],
}

impl Ps2MouseDecoder {
    pub const fn new() -> Self {
        Self {
            phase: 0,
            intellimouse: false,
            bytes: [0; 4],
        }
    }

    /// Enables or disables 4-byte Microsoft IntelliMouse (Device ID `0x03`) scroll-wheel decoding.
    pub fn set_intellimouse(&mut self, enabled: bool) {
        self.intellimouse = enabled;
        self.phase = 0;
    }

    /// Returns whether 4-byte IntelliMouse scroll-wheel decoding is active.
    pub const fn is_intellimouse(&self) -> bool {
        self.intellimouse
    }

    /// Resets packet framing state back to byte 0.
    pub fn reset(&mut self) {
        self.phase = 0;
    }

    /// Feeds one raw auxiliary mouse byte read from i8042 port `0x60` (`AUXB = 1`).
    pub fn feed(&mut self, byte: u8) -> Option<Ps2MousePacket> {
        match self.phase {
            0 => {
                // Bit 3 of PS/2 mouse byte 0 is always 1; drop out-of-sync bytes.
                if (byte & 0x08) == 0 {
                    return None;
                }
                self.bytes[0] = byte;
                self.phase = 1;
                None
            }
            1 => {
                self.bytes[1] = byte;
                self.phase = 2;
                None
            }
            2 => {
                self.bytes[2] = byte;
                if self.intellimouse {
                    self.phase = 3;
                    return None;
                }
                self.phase = 0;
                self.decode_packet(0)
            }
            _ => {
                self.bytes[3] = byte;
                self.phase = 0;
                // IntelliMouse byte 3 is signed 8-bit where +1 = scroll down, -1 = scroll up.
                // Negate to match Linux evdev `REL_WHEEL` (+1 = scroll up, -1 = scroll down).
                let dz = -i32::from(byte as i8);
                self.decode_packet(dz)
            }
        }
    }

    fn decode_packet(&self, dz: i32) -> Option<Ps2MousePacket> {
        let flags = self.bytes[0];
        // Drop hardware overflow packets to avoid wild cursor jumps.
        if (flags & 0xC0) != 0 {
            return None;
        }
        let raw_x = if (flags & 0x10) != 0 {
            i32::from(self.bytes[1]) - 256
        } else {
            i32::from(self.bytes[1])
        };
        let raw_y = if (flags & 0x20) != 0 {
            i32::from(self.bytes[2]) - 256
        } else {
            i32::from(self.bytes[2])
        };
        Some(Ps2MousePacket {
            dx: raw_x,
            // PS/2 Y axis is positive upward; evdev/screen Y is positive downward.
            dy: -raw_y,
            dz,
            left: (flags & 0x01) != 0,
            right: (flags & 0x02) != 0,
            middle: (flags & 0x04) != 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::input::{KeyKind, Keymap, Modifiers, translate_key};

    #[test]
    fn decodes_set1_make_break_and_extended_altgr_for_spanish_es() {
        let mut dec = Ps2Decoder::new();
        // Press 'a' (0x1E), release 'a' (0x9E)
        let down = dec.feed(0x1E).unwrap();
        assert_eq!(
            down,
            InputEvent::Key {
                code: 30,
                pressed: true
            }
        );
        let up = dec.feed(0x9E).unwrap();
        assert_eq!(
            up,
            InputEvent::Key {
                code: 30,
                pressed: false
            }
        );

        // Extended Right Alt (AltGr): 0xE0 0x38 -> evdev 100
        assert_eq!(dec.feed(0xE0), None);
        assert_eq!(
            dec.feed(0x38).unwrap(),
            InputEvent::Key {
                code: 100,
                pressed: true
            }
        );

        // Press '2' (0x03) with AltGr on Spanish ISO-ES -> '@'
        let InputEvent::Key { code: two_code, .. } = dec.feed(0x03).unwrap() else {
            panic!("expected key event");
        };
        let mods = Modifiers {
            altgr: true,
            ..Modifiers::default()
        };
        let mut dead = None;
        assert_eq!(
            translate_key(Keymap::Es, two_code, mods, &mut dead),
            Some(KeyKind::Char('@'))
        );

        // Extended Up arrow (0xE0 0x48 -> 103)
        assert_eq!(dec.feed(0xE0), None);
        assert_eq!(
            dec.feed(0x48).unwrap(),
            InputEvent::Key {
                code: 103,
                pressed: true
            }
        );

        // Extended PrintScreen, Mute, VolDown, VolUp, Menu.
        for (sc, expected) in [
            (0x37u8, 99u16),
            (0x20, 113),
            (0x2E, 114),
            (0x30, 115),
            (0x5D, 127),
        ] {
            assert_eq!(dec.feed(0xE0), None);
            assert_eq!(
                dec.feed(sc),
                Some(InputEvent::Key {
                    code: expected,
                    pressed: true,
                })
            );
        }
    }

    #[test]
    fn decodes_ps2_mouse_packets_with_sign_y_invert_resync_and_overflow_drop() {
        let mut mouse = Ps2MouseDecoder::new();
        // Out-of-sync byte without bit 3 set is ignored.
        assert_eq!(mouse.feed(0x00), None);
        assert_eq!(mouse.feed(0x05), None);

        // Move right +10, up +4 (screen dy = -4), left button down: flags = 0x08 | 0x01 = 0x09.
        assert_eq!(mouse.feed(0x09), None);
        assert_eq!(mouse.feed(10), None);
        assert_eq!(
            mouse.feed(4),
            Some(Ps2MousePacket {
                dx: 10,
                dy: -4,
                dz: 0,
                left: true,
                right: false,
                middle: false,
            })
        );

        // Move left -5 (0xFB with X sign bit 0x10), down -8 (0xF8 with Y sign bit 0x20 -> screen dy = +8), right button down (0x02).
        let flags = 0x08 | 0x10 | 0x20 | 0x02;
        assert_eq!(mouse.feed(flags), None);
        assert_eq!(mouse.feed((-5i8) as u8), None);
        assert_eq!(
            mouse.feed((-8i8) as u8),
            Some(Ps2MousePacket {
                dx: -5,
                dy: 8,
                dz: 0,
                left: false,
                right: true,
                middle: false,
            })
        );

        // X/Y overflow packet is dropped cleanly.
        assert_eq!(mouse.feed(0x48), None);
        assert_eq!(mouse.feed(1), None);
        assert_eq!(mouse.feed(1), None);
    }

    #[test]
    fn decodes_4byte_intellimouse_scroll_wheel_packets() {
        let mut mouse = Ps2MouseDecoder::new();
        assert!(!mouse.is_intellimouse());
        mouse.set_intellimouse(true);
        assert!(mouse.is_intellimouse());

        // Scroll wheel down (PS/2 z = +1 -> evdev REL_WHEEL = -1) with simultaneous move dx=+3, dy=0.
        assert_eq!(mouse.feed(0x08), None);
        assert_eq!(mouse.feed(3), None);
        assert_eq!(mouse.feed(0), None);
        assert_eq!(
            mouse.feed(1),
            Some(Ps2MousePacket {
                dx: 3,
                dy: 0,
                dz: -1,
                left: false,
                right: false,
                middle: false,
            })
        );

        // Scroll wheel up (PS/2 z = -2 = 0xFE -> evdev REL_WHEEL = +2), middle button held.
        assert_eq!(mouse.feed(0x08 | 0x04), None);
        assert_eq!(mouse.feed(0), None);
        assert_eq!(mouse.feed(0), None);
        assert_eq!(
            mouse.feed((-2i8) as u8),
            Some(Ps2MousePacket {
                dx: 0,
                dy: 0,
                dz: 2,
                left: false,
                right: false,
                middle: true,
            })
        );

        // Overflow 4-byte packet is dropped cleanly without losing sync.
        assert_eq!(mouse.feed(0x88), None);
        assert_eq!(mouse.feed(0), None);
        assert_eq!(mouse.feed(0), None);
        assert_eq!(mouse.feed(1), None);
        // Next valid packet still decodes properly.
        assert_eq!(mouse.feed(0x08), None);
        assert_eq!(mouse.feed(1), None);
        assert_eq!(mouse.feed(0), None);
        assert_eq!(
            mouse.feed(0),
            Some(Ps2MousePacket {
                dx: 1,
                dy: 0,
                dz: 0,
                left: false,
                right: false,
                middle: false,
            })
        );
    }
}
