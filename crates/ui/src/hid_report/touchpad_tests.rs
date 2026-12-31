// SPDX-License-Identifier: Apache-2.0
//! Precision Touchpad behavior against a descriptor shaped like real laptop pads: a legacy
//! mouse collection first, vendor blobs, five `Finger` slots and the mode switches.
use super::*;
use crate::input::{BTN_LEFT, BTN_RIGHT, EV_KEY, EV_REL, REL_HWHEEL, REL_WHEEL, REL_X, REL_Y};
use alloc::{vec, vec::Vec};

const TOUCH_REPORT: u8 = 4;
/// Logical units per pixel at 1x gain on the 3200-unit wide test pad.
const UNITS_PER_PX: i32 = 4;

fn ptp_descriptor(fingers: usize) -> Vec<u8> {
    let mut d = vec![
        // Vendor input blob that must not exhaust the field table.
        0x06,
        0x00,
        0xFF,
        0x09,
        0x01,
        0xA1,
        0x01,
        0x85,
        0x5C,
        0x09,
        0xC5,
        0x15,
        0x00,
        0x26,
        0xFF,
        0x00,
        0x75,
        0x08,
        0x96,
        0x2C,
        0x01,
        0x81,
        0x02,
        0xC0,
        // Legacy mouse, report 1: 2 buttons, 6 pad bits, relative X/Y.
        0x05,
        0x01,
        0x09,
        0x02,
        0xA1,
        0x01,
        0x85,
        0x01,
        0x09,
        0x01,
        0xA1,
        0x00,
        0x05,
        0x09,
        0x19,
        0x01,
        0x29,
        0x02,
        0x25,
        0x01,
        0x75,
        0x01,
        0x95,
        0x02,
        0x81,
        0x02,
        0x95,
        0x06,
        0x81,
        0x03,
        0x05,
        0x01,
        0x09,
        0x30,
        0x09,
        0x31,
        0x15,
        0x81,
        0x25,
        0x7F,
        0x75,
        0x08,
        0x95,
        0x02,
        0x81,
        0x06,
        0xC0,
        0xC0,
        // Touch Pad application, report 4.
        0x05,
        0x0D,
        0x09,
        0x05,
        0xA1,
        0x01,
        0x85,
        TOUCH_REPORT,
    ];
    for _ in 0..fingers {
        d.extend_from_slice(&[
            0x05, 0x0D, 0x09, 0x22, 0xA1, 0x02, // Finger, logical collection
            0x15, 0x00, 0x25, 0x01, 0x09, 0x47, 0x09, 0x42, 0x75, 0x01, 0x95, 0x02, 0x81,
            0x02, // Confidence, Tip Switch
            0x95, 0x02, 0x81, 0x03, // 2 pad bits
            0x09, 0x51, 0x25, 0x0F, 0x75, 0x04, 0x95, 0x01, 0x81, 0x02, // Contact ID
            0x05, 0x01, 0x75, 0x10, 0x09, 0x30, 0x26, 0x80, 0x0C, 0x81, 0x02, // X 0..3200
            0x09, 0x31, 0x26, 0xD0, 0x07, 0x81, 0x02, // Y 0..2000
            0xC0,
        ]);
    }
    d.extend_from_slice(&[
        0x05, 0x0D, 0x09, 0x56, 0x26, 0xFF, 0xFF, 0x75, 0x10, 0x95, 0x01, 0x81,
        0x02, // Scan Time with a 16-bit 65535 maximum
        0x09, 0x54, 0x25, 0x05, 0x75, 0x08, 0x81, 0x02, // Contact Count
        0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x25, 0x01, 0x75, 0x01, 0x95, 0x03, 0x81, 0x02, 0x95,
        0x05, 0x81, 0x03, // Clickpad, external left, external right
        0x05, 0x0D, 0x85, 0x02, 0x09, 0x55, 0x75, 0x08, 0x95, 0x01, 0xB1, 0x02, // Count Max
        0x06, 0x00, 0xFF, 0x85, 0x06, 0x09, 0xC5, 0x96, 0x00, 0x01, 0xB1, 0x02, // PTPHQA blob
        0xC0, // End Touch Pad
        0x05, 0x0D, 0x09, 0x0E, 0xA1, 0x01, 0x85, 0x03, 0x09, 0x22, 0xA1, 0x00, 0x09, 0x52, 0x25,
        0x0A, 0x75, 0x08, 0x95, 0x01, 0xB1, 0x02, 0xC0, // Input Mode
        0x09, 0x22, 0xA1, 0x00, 0x85, 0x05, 0x09, 0x57, 0x09, 0x58, 0x25, 0x01, 0x75, 0x01, 0x95,
        0x02, 0xB1, 0x02, 0x95, 0x06, 0xB1, 0x03, 0xC0, 0xC0, // Surface and Button switches
    ]);
    d
}

#[derive(Clone, Copy)]
struct Finger {
    id: u8,
    x: i32,
    y: i32,
    tip: bool,
    confident: bool,
}

fn at(id: u8, x: i32, y: i32) -> Finger {
    Finger {
        id,
        x,
        y,
        tip: true,
        confident: true,
    }
}

fn lifted(finger: Finger) -> Finger {
    Finger {
        tip: false,
        ..finger
    }
}

struct Pad {
    translator: HidReportTranslator,
    slots: usize,
    now_ms: u64,
}

impl Pad {
    fn new(slots: usize) -> Self {
        let layout = HidReportLayout::parse(&ptp_descriptor(slots)).unwrap();
        Self {
            translator: HidReportTranslator::new(layout),
            slots,
            now_ms: 1000,
        }
    }

    fn send(&mut self, fingers: &[Finger], count: u8, buttons: u8) -> Vec<HidEvdevEvent> {
        self.now_ms += 8;
        let mut report = vec![TOUCH_REPORT];
        for slot in 0..self.slots {
            // Unused slots stay all-zero, exactly what overwrote finger 1 before.
            let Some(f) = fingers.get(slot) else {
                report.extend_from_slice(&[0; 5]);
                continue;
            };
            report.push(u8::from(f.confident) | u8::from(f.tip) << 1 | f.id << 4);
            report.extend_from_slice(&(f.x as u16).to_le_bytes());
            report.extend_from_slice(&(f.y as u16).to_le_bytes());
        }
        report.extend_from_slice(&[0, 0, count, buttons]);
        let mut out = Vec::new();
        self.translator
            .process_report_at(&report, self.now_ms, &mut out);
        out
    }

    fn frame(&mut self, fingers: &[Finger]) -> Vec<HidEvdevEvent> {
        self.send(fingers, fingers.len() as u8, 0)
    }
}

fn rel(events: &[HidEvdevEvent], code: u16) -> i32 {
    events
        .iter()
        .filter(|e| e.ev_type == EV_REL && e.code == code)
        .map(|e| e.value as i32)
        .sum()
}

fn keys(events: &[HidEvdevEvent]) -> Vec<(u16, u32)> {
    events
        .iter()
        .filter(|e| e.ev_type == EV_KEY)
        .map(|e| (e.code, e.value))
        .collect()
}

#[test]
fn parses_five_finger_descriptor_behind_mouse_and_vendor_collections() {
    let layout = HidReportLayout::parse(&ptp_descriptor(5)).unwrap();
    assert_eq!(layout.kind, HidReportKind::Touchpad);
    assert!(layout.is_precision_touchpad());
    let tips: Vec<_> = layout
        .fields
        .iter()
        .filter(|f| f.usage_page == USAGE_PAGE_DIGITIZER && f.usage_min == USAGE_DIG_TIP_SWITCH)
        .map(|f| (f.contact, f.bit_offset))
        .collect();
    assert_eq!(
        tips,
        [
            (Some(0), 1),
            (Some(1), 41),
            (Some(2), 81),
            (Some(3), 121),
            (Some(4), 161)
        ]
    );
    let scan_time = layout.fields.iter().find(|f| f.usage_min == 0x56).unwrap();
    assert_eq!(scan_time.logical_max, 65_535);
    assert_eq!(
        layout.precision_mode_reports(),
        [
            HidFeatureReport {
                report_id: Some(3),
                payload: vec![3],
            },
            HidFeatureReport {
                report_id: Some(5),
                payload: vec![0b11],
            },
        ]
    );
}

#[test]
fn touchscreens_and_mice_are_not_precision_touchpads() {
    let mut screen = ptp_descriptor(1);
    let app = screen
        .windows(6)
        .position(|w| w == [0x05, 0x0D, 0x09, 0x05, 0xA1, 0x01])
        .unwrap();
    screen[app + 3] = USAGE_DIG_TOUCH_SCREEN as u8;
    let layout = HidReportLayout::parse(&screen).unwrap();
    assert!(!layout.is_precision_touchpad());
}

#[test]
fn one_finger_moves_the_pointer_although_other_slots_are_empty() {
    let mut pad = Pad::new(5);
    assert!(pad.frame(&[at(0, 1000, 1000)]).is_empty());
    let mut total = (0, 0);
    for step in 1..=20 {
        let out = pad.frame(&[at(0, 1000 + step * 8, 1000 - step * 4)]);
        total.0 += rel(&out, REL_X);
        total.1 += rel(&out, REL_Y);
    }
    // Up to one pixel per axis is still held as a sub-pixel remainder.
    assert!((160 / UNITS_PER_PX - total.0).abs() <= 1, "{total:?}");
    assert!((-80 / UNITS_PER_PX - total.1).abs() <= 1, "{total:?}");
}

#[test]
fn slow_movement_is_not_rounded_away_and_fast_movement_accelerates() {
    let mut pad = Pad::new(5);
    pad.frame(&[at(0, 1000, 1000)]);
    let mut slow = 0;
    for step in 1..=400 {
        slow += rel(&pad.frame(&[at(0, 1000 + step, 1000)]), REL_X);
    }
    assert!((99..=100).contains(&slow), "slow travel was {slow}");

    let mut pad = Pad::new(5);
    pad.frame(&[at(0, 1000, 1000)]);
    let mut fast = 0;
    for step in 1..=4 {
        fast += rel(&pad.frame(&[at(0, 1000 + step * 100, 1000)]), REL_X);
    }
    assert!((240..=250).contains(&fast), "fast travel was {fast}");
}

#[test]
fn landing_and_lifting_fingers_never_jump_the_pointer() {
    let mut pad = Pad::new(5);
    let (a, b) = (at(0, 500, 500), at(1, 2500, 1500));
    let mut out = pad.frame(&[a]);
    out.extend(pad.frame(&[a, b]));
    out.extend(pad.frame(&[lifted(a), b]));
    // The surviving finger moves into slot 0 and is still recognized by its contact ID.
    out.extend(pad.frame(&[b]));
    out.extend(pad.frame(&[b]));
    assert_eq!((rel(&out, REL_X), rel(&out, REL_Y)), (0, 0));
    let moved = pad.frame(&[at(1, 2540, 1500)]);
    assert!(rel(&moved, REL_X) > 0);
}

#[test]
fn lost_lift_followed_by_a_distant_touch_does_not_jump() {
    let mut pad = Pad::new(5);
    pad.frame(&[at(0, 300, 300)]);
    pad.frame(&[at(0, 400, 300)]);
    pad.now_ms += 500;
    assert!(pad.frame(&[at(0, 2900, 1700)]).is_empty());
}

#[test]
fn tap_clicks_left_and_two_finger_tap_clicks_right() {
    let mut pad = Pad::new(5);
    let (a, b) = (at(0, 500, 500), at(1, 900, 500));
    assert!(pad.frame(&[a]).is_empty());
    let out = pad.frame(&[lifted(a)]);
    assert_eq!(
        out,
        [
            HidEvdevEvent::new(EV_KEY, BTN_LEFT, 1),
            HidEvdevEvent::new(0, SYN_REPORT, 0),
            HidEvdevEvent::new(EV_KEY, BTN_LEFT, 0),
            HidEvdevEvent::new(0, SYN_REPORT, 0),
        ]
    );
    // Fingers rarely land or lift in the same frame.
    pad.frame(&[a]);
    pad.frame(&[a, b]);
    assert!(pad.frame(&[a, lifted(b)]).is_empty());
    assert_eq!(
        keys(&pad.frame(&[lifted(a)])),
        [(BTN_RIGHT, 1), (BTN_RIGHT, 0)]
    );
}

#[test]
fn holding_or_dragging_a_finger_is_not_a_tap() {
    let mut pad = Pad::new(5);
    pad.frame(&[at(0, 500, 500)]);
    pad.now_ms += 400;
    assert!(pad.frame(&[lifted(at(0, 500, 500))]).is_empty());

    pad.frame(&[at(0, 500, 500)]);
    pad.frame(&[at(0, 700, 500)]);
    assert!(keys(&pad.frame(&[lifted(at(0, 700, 500))])).is_empty());
}

#[test]
fn two_fingers_scroll_naturally_without_moving_or_clicking() {
    let mut pad = Pad::new(5);
    let mut out = pad.frame(&[at(0, 500, 500), at(1, 900, 500)]);
    for step in 1..=10 {
        let y = 500 + step * 25;
        out.extend(pad.frame(&[at(0, 500, y), at(1, 900, y)]));
    }
    // 250 units down at 100 units per detent.
    assert_eq!(rel(&out, REL_WHEEL), 2);
    out.extend(pad.frame(&[lifted(at(0, 500, 750)), lifted(at(1, 900, 750))]));
    assert_eq!((rel(&out, REL_X), rel(&out, REL_Y)), (0, 0));
    assert!(keys(&out).is_empty());

    let mut up = pad.frame(&[at(0, 500, 900), at(1, 900, 900)]);
    up.extend(pad.frame(&[at(0, 500, 790), at(1, 900, 790)]));
    assert_eq!(rel(&up, REL_WHEEL), -1);
}

#[test]
fn two_fingers_horizontal_swipe_emits_rel_hwheel_without_pointer_motion() {
    let mut pad = Pad::new(5);
    let mut out = pad.frame(&[at(0, 500, 800), at(1, 900, 800)]);
    for step in 1..=10 {
        let dx = step * 30;
        out.extend(pad.frame(&[at(0, 500 + dx, 800), at(1, 900 + dx, 800)]));
    }
    assert!(rel(&out, REL_HWHEEL) > 0, "expected positive REL_HWHEEL");
    assert_eq!(rel(&out, REL_WHEEL), 0);
    assert_eq!((rel(&out, REL_X), rel(&out, REL_Y)), (0, 0));
    out.extend(pad.frame(&[lifted(at(0, 800, 800)), lifted(at(1, 1200, 800))]));
    assert!(keys(&out).is_empty());

    let mut left = pad.frame(&[at(0, 1000, 800), at(1, 1400, 800)]);
    left.extend(pad.frame(&[at(0, 800, 800), at(1, 1200, 800)]));
    assert!(rel(&left, REL_HWHEEL) < 0, "expected negative REL_HWHEEL");
}

#[test]
fn clickpad_press_drags_with_the_moving_finger_and_releases_once() {
    let mut pad = Pad::new(5);
    let thumb = at(0, 1600, 1900);
    pad.frame(&[thumb]);
    assert_eq!(keys(&pad.send(&[thumb], 1, 1)), [(BTN_LEFT, 1)]);
    pad.send(&[thumb, at(1, 1000, 500)], 2, 1);
    let mut drag = 0;
    for step in 1..=5 {
        let out = pad.send(&[thumb, at(1, 1000 + step * 40, 500)], 2, 1);
        assert!(keys(&out).is_empty());
        assert_eq!(rel(&out, REL_WHEEL), 0);
        drag += rel(&out, REL_X);
    }
    assert!(drag >= 200 / UNITS_PER_PX, "drag moved {drag}");
    assert_eq!(keys(&pad.send(&[thumb], 1, 0)), [(BTN_LEFT, 0)]);
    // Letting go right after a physical click is not an extra tap.
    assert!(pad.frame(&[lifted(thumb)]).is_empty());
}

#[test]
fn external_buttons_map_to_left_and_right() {
    let mut pad = Pad::new(5);
    assert_eq!(keys(&pad.send(&[], 0, 0b010)), [(BTN_LEFT, 1)]);
    assert_eq!(
        keys(&pad.send(&[], 0, 0b100)),
        [(BTN_LEFT, 0), (BTN_RIGHT, 1)]
    );
}

#[test]
fn palms_neither_move_nor_click_and_do_not_block_a_finger() {
    let mut pad = Pad::new(5);
    let palm = |x| Finger {
        confident: false,
        ..at(3, x, 1800)
    };
    let mut out = pad.frame(&[palm(200)]);
    out.extend(pad.frame(&[palm(600)]));
    // Regaining confidence does not turn a palm back into a finger.
    out.extend(pad.frame(&[at(3, 900, 1800)]));
    assert!(out.is_empty());
    pad.frame(&[palm(900), at(4, 1000, 1000)]);
    let moved = pad.frame(&[palm(900), at(4, 1100, 1000)]);
    assert!(rel(&moved, REL_X) > 0);
    assert!(
        pad.frame(&[lifted(palm(900)), lifted(at(4, 1100, 1000))])
            .is_empty()
    );

    // A touch reclassified as a palm must not end as a tap.
    pad.frame(&[at(5, 700, 700)]);
    pad.frame(&[Finger {
        confident: false,
        ..at(5, 700, 700)
    }]);
    assert!(pad.frame(&[lifted(at(5, 700, 700))]).is_empty());
}

#[test]
fn hybrid_mode_frames_split_over_reports_are_joined() {
    let mut pad = Pad::new(1);
    let mut out = Vec::new();
    for step in 0..=8 {
        let y = 500 + step * 25;
        out.extend(pad.send(&[at(0, 500, y)], 2, 0));
        out.extend(pad.send(&[at(1, 900, y)], 0, 0));
    }
    assert_eq!(rel(&out, REL_WHEEL), 2);
    assert_eq!((rel(&out, REL_X), rel(&out, REL_Y)), (0, 0));
}

#[test]
fn stale_slots_beyond_the_contact_count_are_ignored() {
    let mut pad = Pad::new(5);
    let ghost = at(1, 2000, 1500);
    pad.send(&[at(0, 1000, 1000), ghost], 1, 0);
    let out = pad.send(&[at(0, 1100, 1000), ghost], 1, 0);
    assert!(rel(&out, REL_X) > 0);
    assert_eq!(rel(&out, REL_WHEEL), 0);
}

#[test]
fn legacy_mouse_reports_still_work_when_native_mode_is_unavailable() {
    let mut pad = Pad::new(5);
    let mut out = Vec::new();
    pad.translator
        .process_report(&[1, 0b10, 7, (-3i8) as u8], &mut out);
    assert_eq!((rel(&out, REL_X), rel(&out, REL_Y)), (7, -3));
    assert_eq!(keys(&out), [(BTN_RIGHT, 1)]);
}

#[test]
fn truncated_reports_and_release_all_leave_no_stuck_state() {
    let mut pad = Pad::new(5);
    pad.send(&[at(0, 1000, 1000)], 1, 1);
    assert!(pad.translator.is_engaged());
    let mut out = Vec::new();
    pad.translator
        .process_report_at(&[TOUCH_REPORT, 3], pad.now_ms + 8, &mut out);
    pad.translator.release_all(&mut out);
    assert_eq!(keys(&out), [(BTN_LEFT, 0)]);
    assert!(!pad.translator.is_engaged());
    out.clear();
    pad.translator.release_all(&mut out);
    assert!(out.is_empty());
}
