// SPDX-License-Identifier: Apache-2.0
//! Linux evdev input constants, US QWERTY keycode translation, pointer cursor state,
//! and software arrow cursor rendering for `rustic-ui`.

use crate::color::Color;
use crate::surface::Surface;

/// Standard Linux evdev event types (`EV_*`).
pub const EV_SYN: u16 = 0;
pub const EV_KEY: u16 = 1;
pub const EV_REL: u16 = 2;
pub const EV_ABS: u16 = 3;

/// Standard Linux evdev relative pointer axes (`REL_*`).
pub const REL_X: u16 = 0;
pub const REL_Y: u16 = 1;
pub const REL_HWHEEL: u16 = 6;
pub const REL_WHEEL: u16 = 8;

/// Standard Linux evdev absolute tablet axes (`ABS_*`) and QEMU `virtio-tablet` upper bound.
pub const ABS_X: u16 = 0;
pub const ABS_Y: u16 = 1;
pub const ABS_MAX: u16 = 32_767;

/// Standard Linux evdev mouse buttons (`BTN_*`).
pub const BTN_LEFT: u16 = 0x110;
pub const BTN_RIGHT: u16 = 0x111;
pub const BTN_MIDDLE: u16 = 0x112;

/// Standard Linux evdev keyboard keycodes (`KEY_*`, US QWERTY).
pub const KEY_ESC: u16 = 1;
pub const KEY_1: u16 = 2;
pub const KEY_2: u16 = 3;
pub const KEY_3: u16 = 4;
pub const KEY_4: u16 = 5;
pub const KEY_5: u16 = 6;
pub const KEY_6: u16 = 7;
pub const KEY_7: u16 = 8;
pub const KEY_8: u16 = 9;
pub const KEY_9: u16 = 10;
pub const KEY_0: u16 = 11;
pub const KEY_MINUS: u16 = 12;
pub const KEY_EQUAL: u16 = 13;
pub const KEY_BACKSPACE: u16 = 14;
pub const KEY_TAB: u16 = 15;
pub const KEY_Q: u16 = 16;
pub const KEY_W: u16 = 17;
pub const KEY_E: u16 = 18;
pub const KEY_R: u16 = 19;
pub const KEY_T: u16 = 20;
pub const KEY_Y: u16 = 21;
pub const KEY_U: u16 = 22;
pub const KEY_I: u16 = 23;
pub const KEY_O: u16 = 24;
pub const KEY_P: u16 = 25;
pub const KEY_LEFTBRACE: u16 = 26;
pub const KEY_RIGHTBRACE: u16 = 27;
pub const KEY_ENTER: u16 = 28;
pub const KEY_LEFTCTRL: u16 = 29;
pub const KEY_A: u16 = 30;
pub const KEY_S: u16 = 31;
pub const KEY_D: u16 = 32;
pub const KEY_F: u16 = 33;
pub const KEY_G: u16 = 34;
pub const KEY_H: u16 = 35;
pub const KEY_J: u16 = 36;
pub const KEY_K: u16 = 37;
pub const KEY_L: u16 = 38;
pub const KEY_SEMICOLON: u16 = 39;
pub const KEY_APOSTROPHE: u16 = 40;
pub const KEY_GRAVE: u16 = 41;
pub const KEY_LEFTSHIFT: u16 = 42;
pub const KEY_BACKSLASH: u16 = 43;
pub const KEY_Z: u16 = 44;
pub const KEY_X: u16 = 45;
pub const KEY_C: u16 = 46;
pub const KEY_V: u16 = 47;
pub const KEY_B: u16 = 48;
pub const KEY_N: u16 = 49;
pub const KEY_M: u16 = 50;
pub const KEY_COMMA: u16 = 51;
pub const KEY_DOT: u16 = 52;
pub const KEY_SLASH: u16 = 53;
pub const KEY_RIGHTSHIFT: u16 = 54;
pub const KEY_KPASTERISK: u16 = 55;
pub const KEY_LEFTALT: u16 = 56;
pub const KEY_SPACE: u16 = 57;
pub const KEY_CAPSLOCK: u16 = 58;
pub const KEY_F1: u16 = 59;
pub const KEY_F2: u16 = 60;
pub const KEY_F3: u16 = 61;
pub const KEY_F4: u16 = 62;
pub const KEY_F5: u16 = 63;
pub const KEY_F6: u16 = 64;
pub const KEY_F7: u16 = 65;
pub const KEY_F8: u16 = 66;
pub const KEY_F9: u16 = 67;
pub const KEY_F10: u16 = 68;
pub const KEY_NUMLOCK: u16 = 69;
pub const KEY_KP7: u16 = 71;
pub const KEY_KP8: u16 = 72;
pub const KEY_KP9: u16 = 73;
pub const KEY_KPMINUS: u16 = 74;
pub const KEY_KP4: u16 = 75;
pub const KEY_KP5: u16 = 76;
pub const KEY_KP6: u16 = 77;
pub const KEY_KPPLUS: u16 = 78;
pub const KEY_KP1: u16 = 79;
pub const KEY_KP2: u16 = 80;
pub const KEY_KP3: u16 = 81;
pub const KEY_KP0: u16 = 82;
pub const KEY_KPDOT: u16 = 83;
pub const KEY_102ND: u16 = 86;
pub const KEY_F11: u16 = 87;
pub const KEY_F12: u16 = 88;
pub const KEY_KPENTER: u16 = 96;
pub const KEY_RIGHTCTRL: u16 = 97;
pub const KEY_KPSLASH: u16 = 98;
pub const KEY_SYSRQ: u16 = 99;
pub const KEY_RIGHTALT: u16 = 100;
pub const KEY_HOME: u16 = 102;
pub const KEY_UP: u16 = 103;
pub const KEY_PAGEUP: u16 = 104;
pub const KEY_LEFT: u16 = 105;
pub const KEY_RIGHT: u16 = 106;
pub const KEY_END: u16 = 107;
pub const KEY_DOWN: u16 = 108;
pub const KEY_PAGEDOWN: u16 = 109;
pub const KEY_DELETE: u16 = 111;
pub const KEY_MUTE: u16 = 113;
pub const KEY_VOLUMEDOWN: u16 = 114;
pub const KEY_VOLUMEUP: u16 = 115;
pub const KEY_LEFTMETA: u16 = 125;
pub const KEY_RIGHTMETA: u16 = 126;
pub const KEY_COMPOSE: u16 = 127;
pub const KEY_BRIGHTNESSDOWN: u16 = 224;
pub const KEY_BRIGHTNESSUP: u16 = 225;

/// Software pointer arrow sprite width in pixels.
pub const CURSOR_W: u32 = 12;
/// Software pointer arrow sprite height in pixels.
pub const CURSOR_H: u32 = 16;

/// Mouse button identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
}

/// Supported keyboard layout identifiers (`US` ANSI QWERTY and `ES` Spanish ISO-ES).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Keymap {
    #[default]
    Us,
    Es,
}

impl Keymap {
    /// Parses `"us"` or `"es"` (case-insensitive ASCII) into a [`Keymap`].
    pub fn parse(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("us") {
            Some(Self::Us)
        } else if name.eq_ignore_ascii_case("es") {
            Some(Self::Es)
        } else {
            None
        }
    }

    /// Returns the canonical lowercase keymap identifier (`"us"` or `"es"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Us => "us",
            Self::Es => "es",
        }
    }
}

/// Pending dead-key accent for international layouts (Spanish ISO-ES).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeadKey {
    Acute,
    Grave,
    Diaeresis,
    Circumflex,
}

impl DeadKey {
    /// Returns the standalone spacing accent character for this dead key.
    pub const fn spacing_char(self) -> char {
        match self {
            Self::Acute => '´',
            Self::Grave => '`',
            Self::Diaeresis => '¨',
            Self::Circumflex => '^',
        }
    }

    /// Combines this pending accent with a base vowel (or returns `None` if uncombinable).
    pub const fn combine(self, base: char) -> Option<char> {
        match (self, base) {
            (Self::Acute, 'a') => Some('á'),
            (Self::Acute, 'e') => Some('é'),
            (Self::Acute, 'i') => Some('í'),
            (Self::Acute, 'o') => Some('ó'),
            (Self::Acute, 'u') => Some('ú'),
            (Self::Acute, 'A') => Some('Á'),
            (Self::Acute, 'E') => Some('É'),
            (Self::Acute, 'I') => Some('Í'),
            (Self::Acute, 'O') => Some('Ó'),
            (Self::Acute, 'U') => Some('Ú'),
            (Self::Acute, ' ') => Some('´'),
            (Self::Grave, 'a') => Some('à'),
            (Self::Grave, 'e') => Some('è'),
            (Self::Grave, 'i') => Some('ì'),
            (Self::Grave, 'o') => Some('ò'),
            (Self::Grave, 'u') => Some('ù'),
            (Self::Grave, 'A') => Some('À'),
            (Self::Grave, 'E') => Some('È'),
            (Self::Grave, 'I') => Some('Ì'),
            (Self::Grave, 'O') => Some('Ò'),
            (Self::Grave, 'U') => Some('Ù'),
            (Self::Grave, ' ') => Some('`'),
            (Self::Diaeresis, 'u') => Some('ü'),
            (Self::Diaeresis, 'U') => Some('Ü'),
            (Self::Diaeresis, 'e') => Some('ë'),
            (Self::Diaeresis, 'E') => Some('Ë'),
            (Self::Diaeresis, 'i') => Some('ï'),
            (Self::Diaeresis, 'I') => Some('Ï'),
            (Self::Diaeresis, ' ') => Some('¨'),
            (Self::Circumflex, 'a') => Some('â'),
            (Self::Circumflex, 'e') => Some('ê'),
            (Self::Circumflex, 'i') => Some('î'),
            (Self::Circumflex, 'o') => Some('ô'),
            (Self::Circumflex, 'u') => Some('û'),
            (Self::Circumflex, 'A') => Some('Â'),
            (Self::Circumflex, 'E') => Some('Ê'),
            (Self::Circumflex, 'I') => Some('Î'),
            (Self::Circumflex, 'O') => Some('Ô'),
            (Self::Circumflex, 'U') => Some('Û'),
            (Self::Circumflex, ' ') => Some('^'),
            _ => None,
        }
    }
}

/// Active keyboard modifier state tracked by [`crate::Desktop`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Modifiers {
    pub shift: bool,
    pub ctrl: bool,
    pub alt: bool,
    pub altgr: bool,
    pub meta: bool,
    pub caps_lock: bool,
}

/// Decoded logical key action produced by [`evdev_key_to_kind`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyKind {
    Char(char),
    Enter,
    Backspace,
    Delete,
    Tab,
    Escape,
    Home,
    End,
    Up,
    Down,
    Left,
    Right,
    PageUp,
    PageDown,
    PrintScreen,
    VolumeMute,
    VolumeDown,
    VolumeUp,
    BrightnessDown,
    BrightnessUp,
    F1,
    F2,
    F3,
    F4,
    F5,
    F6,
    F7,
    F8,
    F9,
    F10,
    F11,
    F12,
}

/// Origin provenance of an input or UI semantic action event.
///
/// Hardware events originate from physical input devices (`virtio-input-drv`, PS/2, QMP);
/// synthetic events originate from programmatic IPC (`ui.action` or synthetic injection).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum InputOrigin {
    #[default]
    Hardware = 0,
    Synthetic = 1,
}

impl InputOrigin {
    /// Decodes a raw `u8` wire discriminant (`0 = Hardware`, `1 = Synthetic`).
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Hardware),
            1 => Some(Self::Synthetic),
            _ => None,
        }
    }

    /// Parses `"hardware"` or `"synthetic"` (ASCII case-insensitive).
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.eq_ignore_ascii_case("hardware") {
            Some(Self::Hardware)
        } else if raw.eq_ignore_ascii_case("synthetic") {
            Some(Self::Synthetic)
        } else {
            None
        }
    }

    /// Returns the canonical lowercase string label (`"hardware"` or `"synthetic"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hardware => "hardware",
            Self::Synthetic => "synthetic",
        }
    }

    /// Returns `true` strictly when this event originated from physical hardware input.
    pub const fn is_hardware(self) -> bool {
        matches!(self, Self::Hardware)
    }
}

/// Normalized pointer or keyboard event consumed by [`crate::Desktop::handle_input`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InputEvent {
    PointerMoveAbs { x_norm: u16, y_norm: u16 },
    PointerMoveRel { dx: i32, dy: i32 },
    PointerScroll { delta: i32 },
    PointerScrollH { delta: i32 },
    PointerButton { button: MouseButton, pressed: bool },
    Key { code: u16, pressed: bool },
}

/// Live software pointer state tracked by [`crate::Desktop`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PointerState {
    pub x: i32,
    pub y: i32,
    pub left_down: bool,
    pub visible: bool,
}

/// Decodes a single stateless Linux evdev `(ev_type, code, value)` triple into an [`InputEvent`].
///
/// - For `EV_KEY`: pointer buttons (`BTN_LEFT`/`BTN_RIGHT`/`BTN_MIDDLE`) treat `value == 1` as
///   pressed and `value == 0` as released; keyboard keys treat `value == 1 | 2` (press/repeat)
///   as pressed and `value == 0` as released.
/// - For `EV_REL`: `REL_X`/`REL_Y` decode directly to signed relative deltas.
/// - `EV_SYN` and single-axis `EV_ABS` return `None` because `ABS_X` and `ABS_Y` arrive as
///   separate evdev events batched across `EV_SYN` by the compositor.
pub const fn decode_evdev(ev_type: u16, code: u16, value: u32) -> Option<InputEvent> {
    match ev_type {
        EV_KEY => match code {
            BTN_LEFT => match value {
                0 => Some(InputEvent::PointerButton {
                    button: MouseButton::Left,
                    pressed: false,
                }),
                1 => Some(InputEvent::PointerButton {
                    button: MouseButton::Left,
                    pressed: true,
                }),
                _ => None,
            },
            BTN_RIGHT => match value {
                0 => Some(InputEvent::PointerButton {
                    button: MouseButton::Right,
                    pressed: false,
                }),
                1 => Some(InputEvent::PointerButton {
                    button: MouseButton::Right,
                    pressed: true,
                }),
                _ => None,
            },
            BTN_MIDDLE => match value {
                0 => Some(InputEvent::PointerButton {
                    button: MouseButton::Middle,
                    pressed: false,
                }),
                1 => Some(InputEvent::PointerButton {
                    button: MouseButton::Middle,
                    pressed: true,
                }),
                _ => None,
            },
            _ => match value {
                0 => Some(InputEvent::Key {
                    code,
                    pressed: false,
                }),
                1 | 2 => Some(InputEvent::Key {
                    code,
                    pressed: true,
                }),
                _ => None,
            },
        },
        EV_REL => match code {
            REL_X => Some(InputEvent::PointerMoveRel {
                dx: value as i32,
                dy: 0,
            }),
            REL_Y => Some(InputEvent::PointerMoveRel {
                dx: 0,
                dy: value as i32,
            }),
            REL_WHEEL => Some(InputEvent::PointerScroll {
                delta: value as i32,
            }),
            REL_HWHEEL => Some(InputEvent::PointerScrollH {
                delta: value as i32,
            }),
            _ => None,
        },
        _ => None,
    }
}

/// Translates a Linux evdev keycode and Shift state into a US QWERTY [`KeyKind`].
pub const fn evdev_key_to_kind(code: u16, shift: bool) -> Option<KeyKind> {
    match code {
        KEY_ESC => Some(KeyKind::Escape),
        KEY_BACKSPACE => Some(KeyKind::Backspace),
        KEY_DELETE => Some(KeyKind::Delete),
        KEY_TAB => Some(KeyKind::Tab),
        KEY_ENTER | KEY_KPENTER => Some(KeyKind::Enter),
        KEY_HOME => Some(KeyKind::Home),
        KEY_END => Some(KeyKind::End),
        KEY_UP => Some(KeyKind::Up),
        KEY_PAGEUP => Some(KeyKind::PageUp),
        KEY_DOWN => Some(KeyKind::Down),
        KEY_PAGEDOWN => Some(KeyKind::PageDown),
        KEY_LEFT => Some(KeyKind::Left),
        KEY_RIGHT => Some(KeyKind::Right),
        KEY_SYSRQ => Some(KeyKind::PrintScreen),
        KEY_MUTE => Some(KeyKind::VolumeMute),
        KEY_VOLUMEDOWN => Some(KeyKind::VolumeDown),
        KEY_VOLUMEUP => Some(KeyKind::VolumeUp),
        KEY_BRIGHTNESSDOWN => Some(KeyKind::BrightnessDown),
        KEY_BRIGHTNESSUP => Some(KeyKind::BrightnessUp),
        KEY_F1 => Some(KeyKind::F1),
        KEY_F2 => Some(KeyKind::F2),
        KEY_F3 => Some(KeyKind::F3),
        KEY_F4 => Some(KeyKind::F4),
        KEY_F5 => Some(KeyKind::F5),
        KEY_F6 => Some(KeyKind::F6),
        KEY_F7 => Some(KeyKind::F7),
        KEY_F8 => Some(KeyKind::F8),
        KEY_F9 => Some(KeyKind::F9),
        KEY_F10 => Some(KeyKind::F10),
        KEY_F11 => Some(KeyKind::F11),
        KEY_F12 => Some(KeyKind::F12),
        KEY_SPACE => Some(KeyKind::Char(' ')),
        KEY_1 => Some(KeyKind::Char(if shift { '!' } else { '1' })),
        KEY_2 => Some(KeyKind::Char(if shift { '@' } else { '2' })),
        KEY_3 => Some(KeyKind::Char(if shift { '#' } else { '3' })),
        KEY_4 => Some(KeyKind::Char(if shift { '$' } else { '4' })),
        KEY_5 => Some(KeyKind::Char(if shift { '%' } else { '5' })),
        KEY_6 => Some(KeyKind::Char(if shift { '^' } else { '6' })),
        KEY_7 => Some(KeyKind::Char(if shift { '&' } else { '7' })),
        KEY_8 => Some(KeyKind::Char(if shift { '*' } else { '8' })),
        KEY_9 => Some(KeyKind::Char(if shift { '(' } else { '9' })),
        KEY_0 => Some(KeyKind::Char(if shift { ')' } else { '0' })),
        KEY_MINUS => Some(KeyKind::Char(if shift { '_' } else { '-' })),
        KEY_EQUAL => Some(KeyKind::Char(if shift { '+' } else { '=' })),
        KEY_LEFTBRACE => Some(KeyKind::Char(if shift { '{' } else { '[' })),
        KEY_RIGHTBRACE => Some(KeyKind::Char(if shift { '}' } else { ']' })),
        KEY_SEMICOLON => Some(KeyKind::Char(if shift { ':' } else { ';' })),
        KEY_APOSTROPHE => Some(KeyKind::Char(if shift { '"' } else { '\'' })),
        KEY_GRAVE => Some(KeyKind::Char(if shift { '~' } else { '`' })),
        KEY_BACKSLASH => Some(KeyKind::Char(if shift { '|' } else { '\\' })),
        KEY_COMMA => Some(KeyKind::Char(if shift { '<' } else { ',' })),
        KEY_DOT => Some(KeyKind::Char(if shift { '>' } else { '.' })),
        KEY_SLASH => Some(KeyKind::Char(if shift { '?' } else { '/' })),
        KEY_102ND => Some(KeyKind::Char(if shift { '>' } else { '<' })),
        KEY_KP0 => Some(KeyKind::Char('0')),
        KEY_KP1 => Some(KeyKind::Char('1')),
        KEY_KP2 => Some(KeyKind::Char('2')),
        KEY_KP3 => Some(KeyKind::Char('3')),
        KEY_KP4 => Some(KeyKind::Char('4')),
        KEY_KP5 => Some(KeyKind::Char('5')),
        KEY_KP6 => Some(KeyKind::Char('6')),
        KEY_KP7 => Some(KeyKind::Char('7')),
        KEY_KP8 => Some(KeyKind::Char('8')),
        KEY_KP9 => Some(KeyKind::Char('9')),
        KEY_KPDOT => Some(KeyKind::Char('.')),
        KEY_KPPLUS => Some(KeyKind::Char('+')),
        KEY_KPMINUS => Some(KeyKind::Char('-')),
        KEY_KPASTERISK => Some(KeyKind::Char('*')),
        KEY_KPSLASH => Some(KeyKind::Char('/')),
        KEY_Q => Some(KeyKind::Char(if shift { 'Q' } else { 'q' })),
        KEY_W => Some(KeyKind::Char(if shift { 'W' } else { 'w' })),
        KEY_E => Some(KeyKind::Char(if shift { 'E' } else { 'e' })),
        KEY_R => Some(KeyKind::Char(if shift { 'R' } else { 'r' })),
        KEY_T => Some(KeyKind::Char(if shift { 'T' } else { 't' })),
        KEY_Y => Some(KeyKind::Char(if shift { 'Y' } else { 'y' })),
        KEY_U => Some(KeyKind::Char(if shift { 'U' } else { 'u' })),
        KEY_I => Some(KeyKind::Char(if shift { 'I' } else { 'i' })),
        KEY_O => Some(KeyKind::Char(if shift { 'O' } else { 'o' })),
        KEY_P => Some(KeyKind::Char(if shift { 'P' } else { 'p' })),
        KEY_A => Some(KeyKind::Char(if shift { 'A' } else { 'a' })),
        KEY_S => Some(KeyKind::Char(if shift { 'S' } else { 's' })),
        KEY_D => Some(KeyKind::Char(if shift { 'D' } else { 'd' })),
        KEY_F => Some(KeyKind::Char(if shift { 'F' } else { 'f' })),
        KEY_G => Some(KeyKind::Char(if shift { 'G' } else { 'g' })),
        KEY_H => Some(KeyKind::Char(if shift { 'H' } else { 'h' })),
        KEY_J => Some(KeyKind::Char(if shift { 'J' } else { 'j' })),
        KEY_K => Some(KeyKind::Char(if shift { 'K' } else { 'k' })),
        KEY_L => Some(KeyKind::Char(if shift { 'L' } else { 'l' })),
        KEY_Z => Some(KeyKind::Char(if shift { 'Z' } else { 'z' })),
        KEY_X => Some(KeyKind::Char(if shift { 'X' } else { 'x' })),
        KEY_C => Some(KeyKind::Char(if shift { 'C' } else { 'c' })),
        KEY_V => Some(KeyKind::Char(if shift { 'V' } else { 'v' })),
        KEY_B => Some(KeyKind::Char(if shift { 'B' } else { 'b' })),
        KEY_N => Some(KeyKind::Char(if shift { 'N' } else { 'n' })),
        KEY_M => Some(KeyKind::Char(if shift { 'M' } else { 'm' })),
        _ => None,
    }
}

/// Translates a Linux evdev keycode under `keymap`, [`Modifiers`], and stateful [`DeadKey`],
/// returning up to two [`KeyKind`] outputs so a pending dead key followed by a non-combinable
/// character emits both `(Some(Char(accent)), Some(Char(ch)))`, and `Backspace` cancels a pending
/// dead key (`(None, None)`) without deleting the preceding character.
///
/// Supports full Spanish ISO-ES (`ñ`/`Ñ`, `¡`/`¿`, `ç`/`Ç`, dead-key acute/grave/diaeresis/
/// circumflex accents, and `AltGr` or `Ctrl+Alt` fallback symbols `@#|~€\[]{}`) and Numpad keys.
pub fn translate_key_seq(
    keymap: Keymap,
    code: u16,
    mods: Modifiers,
    dead: &mut Option<DeadKey>,
) -> (Option<KeyKind>, Option<KeyKind>) {
    let alpha_upper = mods.shift ^ mods.caps_lock;
    if keymap == Keymap::Us {
        *dead = None;
        let kind = evdev_key_to_kind(code, mods.shift);
        let mapped = match kind {
            Some(KeyKind::Char(c)) if c.is_ascii_alphabetic() => {
                Some(KeyKind::Char(if alpha_upper {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                }))
            }
            other => other,
        };
        return (mapped, None);
    }

    // Backspace cancels any pending dead key without deleting the prior character.
    if code == KEY_BACKSPACE && dead.take().is_some() {
        return (None, None);
    }

    // Spanish ISO-ES AltGr layer (`KEY_RIGHTALT`, or `Ctrl+Alt` fallback).
    if mods.altgr || (mods.ctrl && mods.alt && !mods.meta) {
        let ch = match code {
            KEY_GRAVE => Some('\\'),
            KEY_1 => Some('|'),
            KEY_2 => Some('@'),
            KEY_3 => Some('#'),
            KEY_4 => Some('~'),
            KEY_5 => Some('€'),
            KEY_6 => Some('¬'),
            KEY_E => Some('€'),
            KEY_LEFTBRACE => Some('['),
            KEY_RIGHTBRACE => Some(']'),
            KEY_APOSTROPHE => Some('{'),
            KEY_BACKSLASH => Some('}'),
            KEY_102ND => Some('|'),
            _ => None,
        };
        if let Some(c) = ch {
            if let Some(pending) = dead.take() {
                return (
                    Some(KeyKind::Char(pending.spacing_char())),
                    Some(KeyKind::Char(c)),
                );
            }
            return (Some(KeyKind::Char(c)), None);
        }
    }

    // Spanish ISO-ES dead keys (`KEY_APOSTROPHE` -> ´ / ¨, `KEY_LEFTBRACE` -> ` / ^).
    // Pressing the same dead key twice emits the standalone spacing accent character.
    if code == KEY_APOSTROPHE || code == KEY_LEFTBRACE {
        let next = if code == KEY_APOSTROPHE {
            if mods.shift {
                DeadKey::Diaeresis
            } else {
                DeadKey::Acute
            }
        } else if mods.shift {
            DeadKey::Circumflex
        } else {
            DeadKey::Grave
        };
        if *dead == Some(next) {
            *dead = None;
            return (Some(KeyKind::Char(next.spacing_char())), None);
        }
        let prev = dead.replace(next);
        return (prev.map(|p| KeyKind::Char(p.spacing_char())), None);
    }

    let mapped = match code {
        KEY_GRAVE => Some(KeyKind::Char(if mods.shift { 'ª' } else { 'º' })),
        KEY_1 => Some(KeyKind::Char(if mods.shift { '!' } else { '1' })),
        KEY_2 => Some(KeyKind::Char(if mods.shift { '"' } else { '2' })),
        KEY_3 => Some(KeyKind::Char(if mods.shift { '·' } else { '3' })),
        KEY_4 => Some(KeyKind::Char(if mods.shift { '$' } else { '4' })),
        KEY_5 => Some(KeyKind::Char(if mods.shift { '%' } else { '5' })),
        KEY_6 => Some(KeyKind::Char(if mods.shift { '&' } else { '6' })),
        KEY_7 => Some(KeyKind::Char(if mods.shift { '/' } else { '7' })),
        KEY_8 => Some(KeyKind::Char(if mods.shift { '(' } else { '8' })),
        KEY_9 => Some(KeyKind::Char(if mods.shift { ')' } else { '9' })),
        KEY_0 => Some(KeyKind::Char(if mods.shift { '=' } else { '0' })),
        KEY_MINUS => Some(KeyKind::Char(if mods.shift { '?' } else { '\'' })),
        KEY_EQUAL => Some(KeyKind::Char(if mods.shift { '¿' } else { '¡' })),
        KEY_RIGHTBRACE => Some(KeyKind::Char(if mods.shift { '*' } else { '+' })),
        KEY_SEMICOLON => Some(KeyKind::Char(if alpha_upper { 'Ñ' } else { 'ñ' })),
        KEY_BACKSLASH => Some(KeyKind::Char(if alpha_upper { 'Ç' } else { 'ç' })),
        KEY_102ND => Some(KeyKind::Char(if mods.shift { '>' } else { '<' })),
        KEY_COMMA => Some(KeyKind::Char(if mods.shift { ';' } else { ',' })),
        KEY_DOT => Some(KeyKind::Char(if mods.shift { ':' } else { '.' })),
        KEY_SLASH => Some(KeyKind::Char(if mods.shift { '_' } else { '-' })),
        _ => match evdev_key_to_kind(code, mods.shift) {
            Some(KeyKind::Char(c)) if c.is_ascii_alphabetic() => {
                Some(KeyKind::Char(if alpha_upper {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                }))
            }
            other => other,
        },
    };

    if let Some(KeyKind::Char(ch)) = mapped
        && let Some(pending) = dead.take()
    {
        if let Some(combined) = pending.combine(ch) {
            return (Some(KeyKind::Char(combined)), None);
        }
        return (
            Some(KeyKind::Char(pending.spacing_char())),
            Some(KeyKind::Char(ch)),
        );
    }
    if mapped.is_some() {
        *dead = None;
    }
    (mapped, None)
}

/// Returns `true` when `code` produces a Spanish ISO-ES third-level (`AltGr` / `Ctrl+Alt`)
/// character in [`translate_key_seq`].
pub const fn is_es_altgr_code(code: u16) -> bool {
    matches!(
        code,
        KEY_GRAVE
            | KEY_1
            | KEY_2
            | KEY_3
            | KEY_4
            | KEY_5
            | KEY_6
            | KEY_E
            | KEY_LEFTBRACE
            | KEY_RIGHTBRACE
            | KEY_APOSTROPHE
            | KEY_BACKSLASH
            | KEY_102ND
    )
}

/// Translates a Linux evdev keycode under `keymap`, [`Modifiers`], and stateful [`DeadKey`].
///
/// Single-output wrapper around [`translate_key_seq`].
pub fn translate_key(
    keymap: Keymap,
    code: u16,
    mods: Modifiers,
    dead: &mut Option<DeadKey>,
) -> Option<KeyKind> {
    translate_key_seq(keymap, code, mods, dead).0
}

/// 12×16 arrow pointer sprite (`0` = transparent, `1` = black outline, `2` = white fill).
const CURSOR_BITMAP: [[u8; 12]; 16] = [
    [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 2, 2, 1, 0, 0, 0, 0, 0, 0, 0],
    [1, 2, 2, 2, 2, 1, 0, 0, 0, 0, 0, 0],
    [1, 2, 2, 2, 2, 2, 1, 0, 0, 0, 0, 0],
    [1, 2, 2, 2, 2, 2, 2, 1, 0, 0, 0, 0],
    [1, 2, 2, 2, 2, 2, 2, 2, 1, 0, 0, 0],
    [1, 2, 2, 2, 2, 2, 2, 2, 2, 1, 0, 0],
    [1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 0],
    [1, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1],
    [1, 2, 2, 1, 2, 2, 1, 0, 0, 0, 0, 0],
    [1, 2, 1, 0, 1, 2, 2, 1, 0, 0, 0, 0],
    [1, 1, 0, 0, 0, 1, 2, 2, 1, 0, 0, 0],
    [0, 0, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0],
];

/// Draws a sharp 12×16 arrow pointer (black outline + white fill) with hotspot at `(x, y)`.
pub fn draw_cursor(surface: &mut Surface, x: i32, y: i32) {
    for (row_idx, row) in CURSOR_BITMAP.iter().enumerate() {
        let py = y.saturating_add(row_idx as i32);
        for (col_idx, &pixel) in row.iter().enumerate() {
            let color = match pixel {
                1 => Color::BLACK,
                2 => Color::WHITE,
                _ => continue,
            };
            surface.set_pixel(x.saturating_add(col_idx as i32), py, color);
        }
    }
}
