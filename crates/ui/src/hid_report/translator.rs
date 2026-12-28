// SPDX-License-Identifier: Apache-2.0
//! Stateful Input Report to evdev translation for every supported device class.

use alloc::vec::Vec;

use super::{
    BTN_EXTRA, BTN_SIDE, HidApplication, HidEvdevEvent, HidField, HidReportKind, HidReportLayout,
    SYN_REPORT, USAGE_DIG_CONFIDENCE, USAGE_DIG_CONTACT_COUNT, USAGE_DIG_CONTACT_ID,
    USAGE_DIG_TIP_SWITCH, USAGE_GD_WHEEL, USAGE_GD_X, USAGE_GD_Y, USAGE_PAGE_BUTTON,
    USAGE_PAGE_CONSUMER, USAGE_PAGE_DIGITIZER, USAGE_PAGE_GENERIC_DESKTOP, USAGE_PAGE_KEYBOARD,
    extract_signed, extract_unsigned, hid_usage_to_evdev,
    keymap::{consumer_usage_to_evdev, hid_key_or_modifier_to_evdev},
    touchpad::{Axis, TouchReport, TouchTracker},
};
use crate::input::{
    BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, EV_KEY, EV_REL, EV_SYN, REL_WHEEL, REL_X, REL_Y,
};

const MAX_ACTIVE_KEYS: usize = 16;
const BTN_MAP: [u16; 5] = [BTN_LEFT, BTN_RIGHT, BTN_MIDDLE, BTN_SIDE, BTN_EXTRA];
/// Report interval assumed when the transport supplies no timestamps (about 125 Hz).
const NOMINAL_REPORT_MS: u64 = 8;

/// Stateful HID Report-protocol translator emitting evdev key, button, scroll, and pointer events.
#[derive(Clone, Debug)]
pub struct HidReportTranslator {
    layout: HidReportLayout,
    prev_buttons: u8,
    prev_keys: [u16; MAX_ACTIVE_KEYS],
    prev_keys_len: usize,
    touch_active: bool,
    prev_abs_x: i32,
    prev_abs_y: i32,
    touch: TouchTracker,
    now_ms: u64,
}

impl HidReportTranslator {
    pub fn new(layout: HidReportLayout) -> Self {
        Self {
            layout,
            prev_buttons: 0,
            prev_keys: [0; MAX_ACTIVE_KEYS],
            prev_keys_len: 0,
            touch_active: false,
            prev_abs_x: 0,
            prev_abs_y: 0,
            touch: TouchTracker::default(),
            now_ms: 0,
        }
    }

    pub fn kind(&self) -> HidReportKind {
        self.layout.kind
    }

    pub fn layout(&self) -> &HidReportLayout {
        &self.layout
    }

    pub fn max_report_bytes(&self) -> usize {
        self.layout.max_report_bytes
    }

    /// Returns `true` while a finger rests on the pad or a button is held.
    pub fn is_engaged(&self) -> bool {
        self.touch.is_touched() || self.prev_buttons != 0
    }

    /// Releases every held button and key and forgets all fingers, so losing the device
    /// cannot leave input stuck.
    pub fn release_all(&mut self, out: &mut Vec<HidEvdevEvent>) {
        let start_len = out.len();
        self.touch.reset();
        self.touch_active = false;
        self.emit_buttons(0, out);
        self.emit_keys(&[], out);
        if out.len() > start_len {
            out.push(HidEvdevEvent::new(EV_SYN, SYN_REPORT, 0));
        }
    }

    /// Decodes one incoming HID Input Report into zero or more Linux evdev events, assuming
    /// a nominal report rate for tap timing.
    pub fn process_report(&mut self, report: &[u8], out: &mut Vec<HidEvdevEvent>) {
        self.process_report_at(report, self.now_ms.saturating_add(NOMINAL_REPORT_MS), out);
    }

    /// Decodes one Input Report received at monotonic `now_ms`.
    pub fn process_report_at(&mut self, report: &[u8], now_ms: u64, out: &mut Vec<HidEvdevEvent>) {
        self.now_ms = now_ms;
        if report.is_empty() {
            return;
        }
        let (incoming_id, payload) = if self.layout.uses_report_ids {
            (Some(report[0]), &report[1..])
        } else {
            (None, report)
        };

        let start_len = out.len();
        let mut pressed = 0u8;
        let mut reported = 0u8;
        let mut has_buttons = false;
        let mut cur_keys = [0u16; MAX_ACTIVE_KEYS];
        let mut cur_keys_len = 0usize;
        let mut has_keys = false;

        let mut tip_down: Option<bool> = None;
        let mut abs_x: Option<(i32, i32, i32)> = None;
        let mut abs_y: Option<(i32, i32, i32)> = None;

        let mut touch: Option<TouchReport> = None;

        for field in &self.layout.fields {
            if field.report_id != incoming_id {
                continue;
            }
            if field.application != HidApplication::Other
                && decode_touch_field(field, payload, &mut touch)
            {
                continue;
            }
            match field.usage_page {
                USAGE_PAGE_BUTTON => {
                    has_buttons = true;
                    for idx in 0..usize::from(field.count) {
                        let mut usage = field.usage_min.saturating_add(idx as u16);
                        // On touchpads button 1 is the clickpad and buttons 2 and 3 are the
                        // separate left and right buttons.
                        if field.application == HidApplication::Touchpad && usage > 1 {
                            usage -= 1;
                        }
                        if (1..=5).contains(&usage) {
                            let bit = extract_unsigned(
                                payload,
                                usize::from(field.bit_offset) + idx * usize::from(field.bit_size),
                                field.bit_size,
                            ) != 0;
                            let mask = 1u8 << (usage - 1);
                            if bit {
                                pressed |= mask;
                            }
                            reported |= mask;
                        }
                    }
                }
                USAGE_PAGE_DIGITIZER => {
                    if field.usage_min <= USAGE_DIG_TIP_SWITCH
                        && USAGE_DIG_TIP_SWITCH <= field.usage_max
                    {
                        let idx = usize::from(USAGE_DIG_TIP_SWITCH - field.usage_min);
                        if idx < usize::from(field.count) {
                            let val = extract_unsigned(
                                payload,
                                usize::from(field.bit_offset) + idx * usize::from(field.bit_size),
                                field.bit_size,
                            );
                            tip_down = Some(val != 0);
                        }
                    }
                }
                USAGE_PAGE_GENERIC_DESKTOP => {
                    let is_signed = field.logical_min < 0;
                    for idx in 0..usize::from(field.count) {
                        let usage = field.usage_min.saturating_add(idx as u16);
                        let bit_off =
                            usize::from(field.bit_offset) + idx * usize::from(field.bit_size);
                        let val = if is_signed {
                            extract_signed(payload, bit_off, field.bit_size)
                        } else {
                            extract_unsigned(payload, bit_off, field.bit_size) as i32
                        };
                        match usage {
                            USAGE_GD_X => {
                                if field.is_relative {
                                    if val != 0 {
                                        out.push(HidEvdevEvent::new(EV_REL, REL_X, val as u32));
                                    }
                                } else {
                                    abs_x = Some((val, field.logical_min, field.logical_max));
                                }
                            }
                            USAGE_GD_Y => {
                                if field.is_relative {
                                    if val != 0 {
                                        out.push(HidEvdevEvent::new(EV_REL, REL_Y, val as u32));
                                    }
                                } else {
                                    abs_y = Some((val, field.logical_min, field.logical_max));
                                }
                            }
                            USAGE_GD_WHEEL if val != 0 => {
                                out.push(HidEvdevEvent::new(EV_REL, REL_WHEEL, val as u32));
                            }
                            _ => {}
                        }
                    }
                }
                USAGE_PAGE_KEYBOARD => {
                    has_keys = true;
                    if field.is_array {
                        for idx in 0..usize::from(field.count) {
                            let code = extract_unsigned(
                                payload,
                                usize::from(field.bit_offset) + idx * usize::from(field.bit_size),
                                field.bit_size,
                            );
                            if (4..=255).contains(&code)
                                && let Some(evdev) = hid_usage_to_evdev(code as u8)
                                && cur_keys_len < MAX_ACTIVE_KEYS
                                && !cur_keys[..cur_keys_len].contains(&evdev)
                            {
                                cur_keys[cur_keys_len] = evdev;
                                cur_keys_len += 1;
                            }
                        }
                    } else {
                        for idx in 0..usize::from(field.count) {
                            let is_down = extract_unsigned(
                                payload,
                                usize::from(field.bit_offset) + idx * usize::from(field.bit_size),
                                field.bit_size,
                            ) != 0;
                            if is_down {
                                let usage = field.usage_min.saturating_add(idx as u16);
                                if let Some(evdev) = hid_key_or_modifier_to_evdev(usage)
                                    && cur_keys_len < MAX_ACTIVE_KEYS
                                    && !cur_keys[..cur_keys_len].contains(&evdev)
                                {
                                    cur_keys[cur_keys_len] = evdev;
                                    cur_keys_len += 1;
                                }
                            }
                        }
                    }
                }
                USAGE_PAGE_CONSUMER => {
                    has_keys = true;
                    for idx in 0..usize::from(field.count) {
                        let val = extract_unsigned(
                            payload,
                            usize::from(field.bit_offset) + idx * usize::from(field.bit_size),
                            field.bit_size,
                        );
                        let usage = if field.is_array {
                            val as u16
                        } else if val != 0 {
                            field.usage_min.saturating_add(idx as u16)
                        } else {
                            0
                        };
                        if let Some(evdev) = consumer_usage_to_evdev(usage)
                            && cur_keys_len < MAX_ACTIVE_KEYS
                            && !cur_keys[..cur_keys_len].contains(&evdev)
                        {
                            cur_keys[cur_keys_len] = evdev;
                            cur_keys_len += 1;
                        }
                    }
                }
                _ => {}
            }
        }

        // Convert absolute touchpad/digitizer contact movement into smooth relative deltas.
        if let (Some((x, x_min, x_max)), Some((y, y_min, y_max))) = (abs_x, abs_y) {
            let active = tip_down.unwrap_or(true);
            if active {
                if self.touch_active {
                    let x_span = (x_max - x_min).max(1);
                    let y_span = (y_max - y_min).max(1);
                    // Scale physical touchpad range (~1000..4000 units) cleanly to cursor pixels.
                    let dx = ((x - self.prev_abs_x) * 640) / x_span;
                    let dy = ((y - self.prev_abs_y) * 400) / y_span;
                    if dx != 0 {
                        out.push(HidEvdevEvent::new(EV_REL, REL_X, dx as u32));
                    }
                    if dy != 0 {
                        out.push(HidEvdevEvent::new(EV_REL, REL_Y, dy as u32));
                    }
                }
                self.touch_active = true;
                self.prev_abs_x = x;
                self.prev_abs_y = y;
            } else {
                self.touch_active = false;
            }
        }

        // Fingers first: a click must land where the pointer already is.
        let buttons = (self.prev_buttons & !reported) | pressed;
        if let Some(touch) = touch {
            self.touch.report(&touch, buttons != 0, now_ms, out);
        }
        if has_buttons {
            self.emit_buttons(buttons, out);
        }
        if has_keys {
            self.emit_keys(&cur_keys[..cur_keys_len], out);
        }
        if out.len() > start_len {
            out.push(HidEvdevEvent::new(EV_SYN, SYN_REPORT, 0));
        }
    }

    fn emit_buttons(&mut self, buttons: u8, out: &mut Vec<HidEvdevEvent>) {
        for (bit, &code) in BTN_MAP.iter().enumerate() {
            let was = (self.prev_buttons & (1 << bit)) != 0;
            let now = (buttons & (1 << bit)) != 0;
            if was != now {
                out.push(HidEvdevEvent::new(EV_KEY, code, u32::from(now)));
            }
        }
        self.prev_buttons = buttons;
    }

    fn emit_keys(&mut self, keys: &[u16], out: &mut Vec<HidEvdevEvent>) {
        for &old_k in &self.prev_keys[..self.prev_keys_len] {
            if !keys.contains(&old_k) {
                out.push(HidEvdevEvent::new(EV_KEY, old_k, 0));
            }
        }
        for &new_k in keys {
            if !self.prev_keys[..self.prev_keys_len].contains(&new_k) {
                out.push(HidEvdevEvent::new(EV_KEY, new_k, 1));
            }
        }
        self.prev_keys[..keys.len()].copy_from_slice(keys);
        self.prev_keys_len = keys.len();
    }
}

/// Stores one digitizer field into its finger slot. Returns `false` for fields such as
/// buttons that touch devices share with every other class.
fn decode_touch_field(field: &HidField, payload: &[u8], touch: &mut Option<TouchReport>) -> bool {
    if field.is_relative
        || !matches!(
            field.usage_page,
            USAGE_PAGE_DIGITIZER | USAGE_PAGE_GENERIC_DESKTOP
        )
    {
        return false;
    }
    let slot = field.contact.unwrap_or(0);
    for idx in 0..field.count {
        let usage = field.usage_min.saturating_add(u16::from(idx));
        if usage > field.usage_max {
            break;
        }
        let offset = usize::from(field.bit_offset) + usize::from(idx) * usize::from(field.bit_size);
        let raw = extract_unsigned(payload, offset, field.bit_size);
        match (field.usage_page, usage) {
            (USAGE_PAGE_DIGITIZER, USAGE_DIG_CONTACT_COUNT) => {
                touch.get_or_insert_default().contact_count = Some(raw);
                continue;
            }
            (USAGE_PAGE_GENERIC_DESKTOP, USAGE_GD_X | USAGE_GD_Y)
            | (
                USAGE_PAGE_DIGITIZER,
                USAGE_DIG_TIP_SWITCH | USAGE_DIG_CONFIDENCE | USAGE_DIG_CONTACT_ID,
            ) => {}
            _ => continue,
        }
        let Some(sample) = touch.get_or_insert_default().slot(slot) else {
            continue;
        };
        let axis = Axis {
            value: if field.logical_min < 0 {
                extract_signed(payload, offset, field.bit_size)
            } else {
                raw as i32
            },
            min: field.logical_min,
            max: field.logical_max,
        };
        match usage {
            USAGE_DIG_TIP_SWITCH => sample.tip = raw != 0,
            USAGE_DIG_CONFIDENCE => sample.confident = raw != 0,
            USAGE_DIG_CONTACT_ID => sample.id = raw,
            USAGE_GD_X => sample.x = Some(axis),
            _ => sample.y = Some(axis),
        }
    }
    true
}
