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
        0x35 => Some(98),  // KEY_KPSLASH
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
        _ => None,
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
    }
}
