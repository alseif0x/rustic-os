// SPDX-License-Identifier: Apache-2.0
//! Multi-finger contact tracking and pointer, scroll and tap gestures for touch digitizers.
//!
//! Each finger is followed by its Contact ID, so landing or lifting one finger never moves
//! the pointer by the distance between two fingers. Distances are normalized to the pad
//! width ([`WIDTH`]) and are therefore independent of the pad's logical resolution.

use alloc::vec::Vec;

use super::{HidEvdevEvent, SYN_REPORT};
use crate::input::{
    BTN_LEFT, BTN_RIGHT, EV_KEY, EV_REL, EV_SYN, REL_HWHEEL, REL_WHEEL, REL_X, REL_Y,
};

pub(super) const MAX_CONTACTS: usize = 10;

/// Normalized pad width. Heights assume the usual 16:10 laptop pad.
const WIDTH: i32 = 1 << 20;
const HEIGHT: i32 = WIDTH * 10 / 16;

/// Travel that is withheld as sensor jitter after a finger or the button changes.
const MOTION_SLOP: i32 = WIDTH / 200;
/// Travel after which a touch is no longer a tap.
const TAP_SLOP: i32 = WIDTH / 50;
const TAP_MAX_MS: u64 = 250;
/// Finger travel per wheel detent.
const SCROLL_STEP: i32 = HEIGHT / 20;

/// Pointer travel for one slow swipe across the full pad width.
const PIXELS_PER_WIDTH: i32 = 800;
/// Per-frame speeds (pixels before acceleration) between which gain ramps from 1x to 2.5x.
const ACCEL_START_PX: i32 = 4;
const ACCEL_END_PX: i32 = 24;
const GAIN_ONE: i32 = 256;
const GAIN_MAX: i32 = 640;

/// A contact that reappears this far away after this long is a new touch whose lift was lost.
const STALE_CONTACT_MS: u64 = 100;
const STALE_CONTACT_JUMP: i32 = WIDTH / 20;

/// Position on one absolute axis together with its logical range.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Axis {
    pub value: i32,
    pub min: i32,
    pub max: i32,
}

impl Axis {
    /// Scales the travel from `from` so that the axis's full range spans `full`.
    fn travel(self, from: i32, full: i32) -> i32 {
        let span = (i64::from(self.max) - i64::from(self.min)).max(1);
        let delta = i64::from(self.value) - i64::from(from);
        let scaled = delta * i64::from(full) / span;
        scaled.clamp(-i64::from(full), i64::from(full)) as i32
    }
}

/// One finger slot decoded from a single report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ContactSample {
    pub slot: u8,
    pub id: u32,
    pub tip: bool,
    pub confident: bool,
    pub x: Option<Axis>,
    pub y: Option<Axis>,
}

impl ContactSample {
    /// Usages the device does not declare default to "finger down, not a palm".
    const fn new(slot: u8) -> Self {
        Self {
            slot,
            id: slot as u32,
            tip: true,
            confident: true,
            x: None,
            y: None,
        }
    }
}

/// Touch content of one Input report.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct TouchReport {
    pub contacts: Vec<ContactSample>,
    /// Contacts in the whole frame; `Some(0)` continues a frame split over several reports.
    pub contact_count: Option<u32>,
}

impl TouchReport {
    /// Returns the sample for `slot`, adding it on first use (`None` past the limit).
    pub(super) fn slot(&mut self, slot: u8) -> Option<&mut ContactSample> {
        let index = match self.contacts.iter().position(|c| c.slot == slot) {
            Some(index) => index,
            None if self.contacts.len() < MAX_CONTACTS => {
                self.contacts.push(ContactSample::new(slot));
                self.contacts.len() - 1
            }
            None => return None,
        };
        self.contacts.get_mut(index)
    }
}

#[derive(Clone, Copy, Debug)]
struct Contact {
    id: u32,
    x: Axis,
    y: Axis,
    origin_x: i32,
    origin_y: i32,
    palm: bool,
    /// Travel since the previous frame.
    dx: i32,
    dy: i32,
}

impl Contact {
    fn travelled(&self) -> i32 {
        let dx = self.x.travel(self.origin_x, WIDTH);
        let dy = self.y.travel(self.origin_y, HEIGHT);
        dx.abs().max(dy.abs())
    }

    fn speed(&self) -> i32 {
        self.dx.abs().max(self.dy.abs())
    }
}

/// State of one touch, from the first finger down to the last finger up.
#[derive(Clone, Copy, Debug)]
struct Gesture {
    start_ms: u64,
    max_fingers: usize,
    can_tap: bool,
}

#[derive(Clone, Debug, Default)]
pub(super) struct TouchTracker {
    contacts: Vec<Contact>,
    /// Frame being assembled from one or more reports, and its announced size.
    frame: Vec<ContactSample>,
    frame_expected: usize,
    gesture: Option<Gesture>,
    button_down: bool,
    last_frame_ms: u64,
    /// `true` once travel exceeded [`MOTION_SLOP`]; until then it accumulates in `held`.
    moving: bool,
    held: (i32, i32),
    /// Sub-pixel remainders, so slow movement is never rounded away.
    remainder: (i64, i64),
    scroll: i32,
    scroll_h: i32,
}

impl TouchTracker {
    pub(super) fn is_touched(&self) -> bool {
        !self.contacts.is_empty()
    }

    /// Forgets every finger, for example after the transport lost the device.
    pub(super) fn reset(&mut self) {
        *self = Self::default();
    }

    /// Consumes one report, completing a frame once every announced contact has arrived.
    pub(super) fn report(
        &mut self,
        report: &TouchReport,
        button_down: bool,
        now_ms: u64,
        out: &mut Vec<HidEvdevEvent>,
    ) {
        match report.contact_count {
            // Without a count every report is a complete frame.
            None => {
                self.frame.clear();
                self.frame_expected = report.contacts.len();
            }
            Some(0) if self.frame.len() < self.frame_expected => {}
            // A new count also discards a frame whose remaining reports were lost.
            Some(count) => {
                self.frame.clear();
                self.frame_expected =
                    usize::try_from(count).map_or(MAX_CONTACTS, |n| n.min(MAX_CONTACTS));
            }
        }
        // Slots beyond the announced count hold stale data and must be ignored.
        let missing = self.frame_expected.saturating_sub(self.frame.len());
        self.frame.extend(report.contacts.iter().take(missing));
        if self.frame.len() < self.frame_expected && !report.contacts.is_empty() {
            return;
        }
        self.frame_expected = 0;
        self.complete_frame(button_down, now_ms, out);
        self.frame.clear();
    }

    fn complete_frame(&mut self, button_down: bool, now_ms: u64, out: &mut Vec<HidEvdevEvent>) {
        let elapsed = now_ms.saturating_sub(self.last_frame_ms);
        self.last_frame_ms = now_ms;
        let changed = self.update_contacts(elapsed);
        let fingers = self.contacts.iter().filter(|c| !c.palm).count();
        self.update_gesture(fingers, button_down, now_ms, out);

        if changed {
            self.rearm();
        } else if button_down || fingers == 1 {
            self.move_pointer(out);
        } else if fingers == 2 {
            self.scroll(out);
        }
        // A press or release rolls the fingertip, which must not nudge the click target.
        if button_down != self.button_down {
            self.button_down = button_down;
            self.rearm();
        }
    }

    /// Matches the frame to tracked contacts; returns `true` if the usable finger set changed.
    fn update_contacts(&mut self, elapsed_ms: u64) -> bool {
        let mut next: Vec<Contact> = Vec::with_capacity(self.frame.len());
        let mut changed = false;
        let mut became_palm = false;
        for sample in self.frame.iter().filter(|s| s.tip) {
            let (Some(x), Some(y)) = (sample.x, sample.y) else {
                continue;
            };
            if next.iter().any(|c| c.id == sample.id) {
                continue;
            }
            let mut contact = Contact {
                id: sample.id,
                x,
                y,
                origin_x: x.value,
                origin_y: y.value,
                palm: !sample.confident,
                dx: 0,
                dy: 0,
            };
            if let Some(old) = self.contacts.iter().find(|c| c.id == sample.id) {
                contact.dx = x.travel(old.x.value, WIDTH);
                contact.dy = y.travel(old.y.value, HEIGHT);
                if elapsed_ms > STALE_CONTACT_MS && contact.speed() > STALE_CONTACT_JUMP {
                    contact.dx = 0;
                    contact.dy = 0;
                    changed = true;
                } else {
                    contact.origin_x = old.origin_x;
                    contact.origin_y = old.origin_y;
                }
                // Once a contact is a palm it stays one until it lifts.
                contact.palm |= old.palm;
                became_palm |= contact.palm != old.palm;
            } else {
                changed |= !contact.palm;
            }
            next.push(contact);
        }
        let lifted = |old: &Contact| !old.palm && !next.iter().any(|c| c.id == old.id);
        changed |= became_palm || self.contacts.iter().any(lifted);
        // A finger that turned out to be a palm was not a tap.
        if became_palm && let Some(gesture) = &mut self.gesture {
            gesture.can_tap = false;
        }
        self.contacts = next;
        changed
    }

    fn update_gesture(
        &mut self,
        fingers: usize,
        button_down: bool,
        now_ms: u64,
        out: &mut Vec<HidEvdevEvent>,
    ) {
        if fingers == 0 {
            if let Some(gesture) = self.gesture.take()
                && gesture.can_tap
                && !button_down
                && now_ms.saturating_sub(gesture.start_ms) <= TAP_MAX_MS
            {
                let button = match gesture.max_fingers {
                    1 => BTN_LEFT,
                    2 => BTN_RIGHT,
                    _ => return,
                };
                out.push(HidEvdevEvent::new(EV_KEY, button, 1));
                out.push(HidEvdevEvent::new(EV_SYN, SYN_REPORT, 0));
                out.push(HidEvdevEvent::new(EV_KEY, button, 0));
            }
            return;
        }
        let travelled = self
            .contacts
            .iter()
            .any(|c| !c.palm && c.travelled() > TAP_SLOP);
        let gesture = self.gesture.get_or_insert(Gesture {
            start_ms: now_ms,
            max_fingers: 0,
            can_tap: true,
        });
        gesture.max_fingers = gesture.max_fingers.max(fingers);
        gesture.can_tap &= !travelled && !button_down;
    }

    fn rearm(&mut self) {
        self.moving = false;
        self.held = (0, 0);
        self.remainder = (0, 0);
        self.scroll = 0;
        self.scroll_h = 0;
    }

    fn move_pointer(&mut self, out: &mut Vec<HidEvdevEvent>) {
        // With one finger holding the clickpad down, the moving finger drags.
        let fingers = self.contacts.iter().filter(|c| !c.palm);
        let Some(finger) = fingers.max_by_key(|c| c.speed()) else {
            return;
        };
        let gain = pointer_gain(finger.speed());
        let (mut dx, mut dy) = (finger.dx, finger.dy);
        if !self.moving {
            self.held.0 += dx;
            self.held.1 += dy;
            if self.held.0.abs().max(self.held.1.abs()) <= MOTION_SLOP {
                return;
            }
            self.moving = true;
            (dx, dy) = self.held;
        }
        let px = pixels(dx, gain, &mut self.remainder.0);
        let py = pixels(dy, gain, &mut self.remainder.1);
        for (code, value) in [(REL_X, px), (REL_Y, py)] {
            if value != 0 {
                out.push(HidEvdevEvent::new(EV_REL, code, value as u32));
            }
        }
    }

    /// Natural scrolling: content follows the fingers, so moving them down scrolls up
    /// (`REL_WHEEL > 0`) and moving them right scrolls left (`REL_HWHEEL < 0`) / left scrolls right.
    fn scroll(&mut self, out: &mut Vec<HidEvdevEvent>) {
        let mut sum_dx = 0i32;
        let mut sum_dy = 0i32;
        for c in self.contacts.iter().filter(|c| !c.palm) {
            sum_dx = sum_dx.saturating_add(c.dx);
            sum_dy = sum_dy.saturating_add(c.dy);
        }
        let avg_dx = sum_dx / 2;
        let avg_dy = sum_dy / 2;
        self.scroll = self.scroll.saturating_add(avg_dy);
        self.scroll_h = self.scroll_h.saturating_add(avg_dx);
        let detents_v = self.scroll / SCROLL_STEP;
        if detents_v != 0 {
            self.scroll -= detents_v * SCROLL_STEP;
            out.push(HidEvdevEvent::new(EV_REL, REL_WHEEL, detents_v as u32));
        }
        let detents_h = self.scroll_h / SCROLL_STEP;
        if detents_h != 0 {
            self.scroll_h -= detents_h * SCROLL_STEP;
            out.push(HidEvdevEvent::new(EV_REL, REL_HWHEEL, detents_h as u32));
        }
    }
}

/// Gain in 1/256 steps for a normalized per-frame speed.
fn pointer_gain(speed: i32) -> i32 {
    let px = (i64::from(speed) * i64::from(PIXELS_PER_WIDTH) / i64::from(WIDTH)) as i32;
    let ramp = px.clamp(ACCEL_START_PX, ACCEL_END_PX) - ACCEL_START_PX;
    GAIN_ONE + ramp * (GAIN_MAX - GAIN_ONE) / (ACCEL_END_PX - ACCEL_START_PX)
}

fn pixels(travel: i32, gain: i32, remainder: &mut i64) -> i32 {
    let one = i64::from(WIDTH) * i64::from(GAIN_ONE);
    let total = i64::from(travel) * i64::from(PIXELS_PER_WIDTH) * i64::from(gain) + *remainder;
    *remainder = total % one;
    (total / one) as i32
}
