// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` USB HID 1.11 / I2C-HID Report Descriptor parser and stateful
//! bit-level report translator emitting Linux evdev events (`#![forbid(unsafe_code)]`).
//!
//! Shared between `apps/xhci-drv` (USB non-boot keyboards, high-DPI mice, media keys,
//! digitizers) and `apps/i2c-hid-drv` (Intel LPSS / AMD DesignWare I2C-HID touchpads).
//!
//! - `descriptor`: Report Descriptor items to bounded Input/Feature fields.
//! - `translator`: one Input Report to evdev events, independent of the transport.
//! - `touchpad`: multi-finger contact tracking and pointer/scroll/tap gestures.

mod bits;
mod descriptor;
mod keymap;
#[cfg(test)]
mod tests;
mod touchpad;
#[cfg(test)]
mod touchpad_tests;
mod translator;

pub use bits::{extract_signed, extract_unsigned};
pub use descriptor::{HidApplication, HidFeatureReport, HidField, HidReportKind, HidReportLayout};
pub use keymap::hid_usage_to_evdev;
pub use translator::HidReportTranslator;

pub const SYN_REPORT: u16 = 0;
pub const BTN_SIDE: u16 = 0x113;
pub const BTN_EXTRA: u16 = 0x114;
pub const KEY_MUTE: u16 = 113;
pub const KEY_VOLUMEDOWN: u16 = 114;
pub const KEY_VOLUMEUP: u16 = 115;
pub const KEY_PLAYPAUSE: u16 = 164;

/// Standard HID Usage Pages.
pub const USAGE_PAGE_GENERIC_DESKTOP: u16 = 0x0001;
pub const USAGE_PAGE_KEYBOARD: u16 = 0x0007;
pub const USAGE_PAGE_BUTTON: u16 = 0x0009;
pub const USAGE_PAGE_CONSUMER: u16 = 0x000C;
pub const USAGE_PAGE_DIGITIZER: u16 = 0x000D;

/// Generic Desktop usages.
pub const USAGE_GD_POINTER: u16 = 0x01;
pub const USAGE_GD_MOUSE: u16 = 0x02;
pub const USAGE_GD_KEYBOARD: u16 = 0x06;
pub const USAGE_GD_KEYPAD: u16 = 0x07;
pub const USAGE_GD_X: u16 = 0x30;
pub const USAGE_GD_Y: u16 = 0x31;
pub const USAGE_GD_WHEEL: u16 = 0x38;

/// Digitizer usages.
pub const USAGE_DIG_TOUCH_SCREEN: u16 = 0x04;
pub const USAGE_DIG_TOUCH_PAD: u16 = 0x05;
pub const USAGE_DIG_FINGER: u16 = 0x22;
pub const USAGE_DIG_TIP_SWITCH: u16 = 0x42;
pub const USAGE_DIG_CONFIDENCE: u16 = 0x47;
pub const USAGE_DIG_CONTACT_ID: u16 = 0x51;
pub const USAGE_DIG_INPUT_MODE: u16 = 0x52;
pub const USAGE_DIG_CONTACT_COUNT: u16 = 0x54;
pub const USAGE_DIG_SURFACE_SWITCH: u16 = 0x57;
pub const USAGE_DIG_BUTTON_SWITCH: u16 = 0x58;

/// Consumer Control usages.
pub const USAGE_CONS_PLAY_PAUSE: u16 = 0x00CD;
pub const USAGE_CONS_MUTE: u16 = 0x00E2;
pub const USAGE_CONS_VOL_INC: u16 = 0x00E9;
pub const USAGE_CONS_VOL_DEC: u16 = 0x00EA;

/// Raw 8-byte evdev triple emitted by [`HidReportTranslator`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidEvdevEvent {
    pub ev_type: u16,
    pub code: u16,
    pub value: u32,
}

impl HidEvdevEvent {
    pub const fn new(ev_type: u16, code: u16, value: u32) -> Self {
        Self {
            ev_type,
            code,
            value,
        }
    }
}
