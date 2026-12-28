// SPDX-License-Identifier: Apache-2.0
//! Behavior of the descriptor parser and translator for non-touch devices and for the
//! simplest single-contact touchpad. Multi-finger behavior lives in `touchpad_tests`.
use super::*;
use crate::input::{BTN_LEFT, EV_KEY, EV_REL, EV_SYN, REL_WHEEL, REL_X, REL_Y};
use alloc::vec::Vec;

#[test]
fn parses_16bit_gaming_mouse_with_report_id_and_emits_evdev() {
    // Report ID 1: 5 buttons + 3 pad bits + 16-bit signed X/Y + 8-bit signed wheel
    let desc: &[u8] = &[
        0x05, 0x01, // Usage Page (Generic Desktop)
        0x09, 0x02, // Usage (Mouse)
        0xA1, 0x01, // Collection (Application)
        0x85, 0x01, //   Report ID (1)
        0x05, 0x09, //   Usage Page (Button)
        0x19, 0x01, //   Usage Min (1)
        0x29, 0x05, //   Usage Max (5)
        0x15, 0x00, //   Logical Min (0)
        0x25, 0x01, //   Logical Max (1)
        0x95, 0x05, //   Report Count (5)
        0x75, 0x01, //   Report Size (1)
        0x81, 0x02, //   Input (Data, Var, Abs)
        0x95, 0x01, //   Report Count (1)
        0x75, 0x03, //   Report Size (3)
        0x81, 0x03, //   Input (Const)
        0x05, 0x01, //   Usage Page (Generic Desktop)
        0x09, 0x30, //   Usage (X)
        0x09, 0x31, //   Usage (Y)
        0x16, 0x01, 0x80, // Logical Min (-32767)
        0x26, 0xFF, 0x7F, // Logical Max (32767)
        0x75, 0x10, //   Report Size (16)
        0x95, 0x02, //   Report Count (2)
        0x81, 0x06, //   Input (Data, Var, Rel)
        0x09, 0x38, //   Usage (Wheel)
        0x15, 0x81, //   Logical Min (-127)
        0x25, 0x7F, //   Logical Max (127)
        0x75, 0x08, //   Report Size (8)
        0x95, 0x01, //   Report Count (1)
        0x81, 0x06, //   Input (Data, Var, Rel)
        0xC0, // End Collection
    ];
    let layout = HidReportLayout::parse(desc).unwrap();
    assert_eq!(layout.kind, HidReportKind::Mouse);
    assert!(layout.uses_report_ids);
    assert_eq!(layout.max_report_bytes, 7);

    let mut tr = HidReportTranslator::new(layout);
    let mut out = Vec::new();
    // Report ID=1, buttons=0x09 (Left + Side), dx=+300 (0x012C), dy=-20 (0xFFEC), wheel=+2
    let dx = 300i16.to_le_bytes();
    let dy = (-20i16).to_le_bytes();
    tr.process_report(&[1, 0x09, dx[0], dx[1], dy[0], dy[1], 2], &mut out);
    assert_eq!(
        out,
        [
            HidEvdevEvent::new(EV_REL, REL_X, 300),
            HidEvdevEvent::new(EV_REL, REL_Y, (-20i32) as u32),
            HidEvdevEvent::new(EV_REL, REL_WHEEL, 2),
            HidEvdevEvent::new(EV_KEY, BTN_LEFT, 1),
            HidEvdevEvent::new(EV_KEY, BTN_SIDE, 1),
            HidEvdevEvent::new(EV_SYN, SYN_REPORT, 0),
        ]
    );
}

#[test]
fn parses_i2c_precision_touchpad_and_consumer_media_keys() {
    // Precision Touchpad: Tip Switch (1b) + 7b pad + 16b Abs X (0..1280) + 16b Abs Y (0..800) + Button 1
    let tp_desc: &[u8] = &[
        0x05, 0x0D, // Usage Page (Digitizer)
        0x09, 0x05, // Usage (Touch Pad)
        0xA1, 0x01, // Collection (Application)
        0x09, 0x42, //   Usage (Tip Switch)
        0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02, // 1b Tip
        0x75, 0x07, 0x95, 0x01, 0x81, 0x03, // 7b Pad
        0x05, 0x01, //   Usage Page (Generic Desktop)
        0x09, 0x30, //   Usage (X)
        0x15, 0x00, 0x26, 0x00, 0x05, // Logical Max 1280
        0x75, 0x10, 0x95, 0x01, 0x81, 0x02, // 16b Abs X
        0x09, 0x31, //   Usage (Y)
        0x15, 0x00, 0x26, 0x20, 0x03, // Logical Max 800
        0x75, 0x10, 0x95, 0x01, 0x81, 0x02, // 16b Abs Y
        0x05, 0x09, 0x19, 0x01, 0x29, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02, // Left btn
        0x75, 0x07, 0x95, 0x01, 0x81, 0x03, // Pad
        0xC0,
    ];
    let layout = HidReportLayout::parse(tp_desc).unwrap();
    assert_eq!(layout.kind, HidReportKind::Touchpad);
    let mut tr = HidReportTranslator::new(layout);
    let mut out = Vec::new();
    // Touch down at (100, 100): establishes anchor without jump.
    tr.process_report(&[1, 100, 0, 100, 0, 0], &mut out);
    assert!(out.is_empty());
    // Slide by 1/64 of the width and 1/80 of the height, clicking in the same report.
    tr.process_report(&[1, 120, 0, 110, 0, 1], &mut out);
    assert_eq!(
        out,
        [
            HidEvdevEvent::new(EV_REL, REL_X, 19),
            HidEvdevEvent::new(EV_REL, REL_Y, 9),
            HidEvdevEvent::new(EV_KEY, BTN_LEFT, 1),
            HidEvdevEvent::new(EV_SYN, SYN_REPORT, 0),
        ]
    );

    // Consumer Control array (Volume Up 0x00E9)
    let cons_desc: &[u8] = &[
        0x05, 0x0C, 0x09, 0x01, 0xA1, 0x01, 0x15, 0x00, 0x26, 0xFF, 0x03, 0x19, 0x00, 0x2A, 0xFF,
        0x03, 0x75, 0x10, 0x95, 0x01, 0x81, 0x00, 0xC0,
    ];
    let cons_layout = HidReportLayout::parse(cons_desc).unwrap();
    assert_eq!(cons_layout.kind, HidReportKind::Consumer);
    let mut ctr = HidReportTranslator::new(cons_layout);
    out.clear();
    ctr.process_report(&USAGE_CONS_VOL_INC.to_le_bytes(), &mut out);
    assert_eq!(
        out,
        [
            HidEvdevEvent::new(EV_KEY, KEY_VOLUMEUP, 1),
            HidEvdevEvent::new(EV_SYN, SYN_REPORT, 0),
        ]
    );
}

#[test]
fn rejects_empty_or_truncated_descriptors_safely() {
    assert!(HidReportLayout::parse(&[]).is_none());
    assert!(HidReportLayout::parse(&[0xFE, 0xFF]).is_none());
    assert!(HidReportLayout::parse(&[0x05]).is_none());
}

#[test]
fn nkro_bitmap_wider_than_64_keys_keeps_later_fields_aligned() {
    // 8 modifiers, then a 120-key bitmap, then a consumer-style trailing button byte.
    let desc: &[u8] = &[
        0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00, 0x25,
        0x01, 0x75, 0x01, 0x95, 0x08, 0x81, 0x02, 0x19, 0x00, 0x29, 0x77, 0x95, 0x78, 0x81, 0x02,
        0x05, 0x09, 0x19, 0x01, 0x29, 0x01, 0x95, 0x01, 0x81, 0x02, 0x95, 0x07, 0x81, 0x03, 0xC0,
    ];
    let layout = HidReportLayout::parse(desc).unwrap();
    assert_eq!(layout.kind, HidReportKind::Keyboard);
    assert_eq!(layout.max_report_bytes, 17);
    let mut tr = HidReportTranslator::new(layout);
    let mut out = Vec::new();
    let mut report = [0u8; 17];
    report[1 + 0x52 / 8] = 1 << (0x52 % 8); // Up arrow, beyond the 64th key
    report[16] = 1;
    tr.process_report(&report, &mut out);
    assert_eq!(
        out,
        [
            HidEvdevEvent::new(EV_KEY, BTN_LEFT, 1),
            HidEvdevEvent::new(EV_KEY, 103, 1),
            HidEvdevEvent::new(EV_SYN, SYN_REPORT, 0),
        ]
    );
    out.clear();
    tr.release_all(&mut out);
    assert_eq!(
        out,
        [
            HidEvdevEvent::new(EV_KEY, BTN_LEFT, 0),
            HidEvdevEvent::new(EV_KEY, 103, 0),
            HidEvdevEvent::new(EV_SYN, SYN_REPORT, 0),
        ]
    );
}
