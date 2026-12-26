// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` USB HID 1.11 / I2C-HID Report Descriptor parser and stateful
//! bit-level report translator emitting Linux evdev events (`#![forbid(unsafe_code)]`).
//!
//! Shared between `apps/xhci-drv` (USB non-boot keyboards, high-DPI mice, media keys,
//! digitizers) and `apps/i2c-hid-drv` (Intel LPSS / AMD DesignWare I2C-HID touchpads).

use alloc::vec::Vec;

use crate::input::{
    BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, EV_KEY, EV_REL, EV_SYN, REL_WHEEL, REL_X, REL_Y,
};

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
pub const USAGE_DIG_TOUCH_PAD: u16 = 0x05;
pub const USAGE_DIG_TIP_SWITCH: u16 = 0x42;

/// Consumer Control usages.
pub const USAGE_CONS_PLAY_PAUSE: u16 = 0x00CD;
pub const USAGE_CONS_MUTE: u16 = 0x00E2;
pub const USAGE_CONS_VOL_INC: u16 = 0x00E9;
pub const USAGE_CONS_VOL_DEC: u16 = 0x00EA;

const MAX_FIELDS: usize = 64;
const MAX_STACK_DEPTH: usize = 8;
const MAX_LOCAL_USAGES: usize = 32;
const MAX_ACTIVE_KEYS: usize = 16;

/// Coarse device classification inferred from the top-level HID Application Collection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HidReportKind {
    Keyboard,
    Mouse,
    Touchpad,
    Consumer,
    Generic,
}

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

/// One parsed Input item field inside a HID report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidField {
    pub report_id: Option<u8>,
    pub bit_offset: u16,
    pub bit_size: u8,
    pub count: u8,
    pub usage_page: u16,
    pub usage_min: u16,
    pub usage_max: u16,
    pub logical_min: i32,
    pub logical_max: i32,
    pub is_relative: bool,
    pub is_array: bool,
    pub is_constant: bool,
}

/// Parsed HID 1.11 Input Report layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HidReportLayout {
    pub kind: HidReportKind,
    pub uses_report_ids: bool,
    pub max_report_bytes: usize,
    pub fields: Vec<HidField>,
}

#[derive(Clone, Copy, Default)]
struct GlobalState {
    usage_page: u16,
    logical_min: i32,
    logical_max: i32,
    report_size: u8,
    report_count: u8,
    report_id: Option<u8>,
}

#[derive(Default)]
struct LocalState {
    usages: Vec<u16>,
    usage_min: Option<u16>,
    usage_max: Option<u16>,
}

impl LocalState {
    fn clear(&mut self) {
        self.usages.clear();
        self.usage_min = None;
        self.usage_max = None;
    }
}

fn read_unsigned_item(data: &[u8]) -> u32 {
    match data.len() {
        0 => 0,
        1 => u32::from(data[0]),
        2 => u32::from(u16::from_le_bytes([data[0], data[1]])),
        4 => u32::from_le_bytes([data[0], data[1], data[2], data[3]]),
        _ => 0,
    }
}

fn read_signed_item(data: &[u8]) -> i32 {
    match data.len() {
        0 => 0,
        1 => i32::from(data[0] as i8),
        2 => i32::from(i16::from_le_bytes([data[0], data[1]])),
        4 => i32::from_le_bytes([data[0], data[1], data[2], data[3]]),
        _ => 0,
    }
}

impl HidReportLayout {
    /// Parses a USB HID 1.11 / I2C-HID binary Report Descriptor into bounded Input fields.
    pub fn parse(desc: &[u8]) -> Option<Self> {
        if desc.is_empty() || desc.len() > 4096 {
            return None;
        }
        let mut global = GlobalState::default();
        let mut stack = [GlobalState::default(); MAX_STACK_DEPTH];
        let mut stack_sp = 0usize;
        let mut local = LocalState::default();
        let mut fields = Vec::new();
        let mut kind = HidReportKind::Generic;
        let mut uses_report_ids = false;

        // Per-report-ID cumulative bit offset tracker (0 == no report ID).
        let mut bit_offsets = [(0u8, 0u16); 16];
        let mut offset_count = 0usize;

        let mut i = 0usize;
        while i < desc.len() {
            let prefix = desc[i];
            if prefix == 0xFE {
                // Long item: [0xFE, bDataSize, bLongItemTag, data...]
                if i + 2 >= desc.len() {
                    break;
                }
                let data_len = usize::from(desc[i + 1]);
                let Some(next) = i.checked_add(3).and_then(|v| v.checked_add(data_len)) else {
                    break;
                };
                if next > desc.len() {
                    break;
                }
                i = next;
                continue;
            }
            let size_code = prefix & 0x03;
            let data_len = if size_code == 3 {
                4usize
            } else {
                usize::from(size_code)
            };
            let item_type = (prefix >> 2) & 0x03;
            let tag = (prefix >> 4) & 0x0F;
            let Some(data_end) = i.checked_add(1).and_then(|v| v.checked_add(data_len)) else {
                break;
            };
            if data_end > desc.len() {
                break;
            }
            let data = &desc[i + 1..data_end];
            i = data_end;

            match item_type {
                // Main item
                0 => {
                    match tag {
                        // Collection (0x0A)
                        0x0A => {
                            let coll_type = read_unsigned_item(data);
                            if coll_type == 0x01 && kind == HidReportKind::Generic {
                                let app_usage = local
                                    .usages
                                    .first()
                                    .copied()
                                    .or(local.usage_min)
                                    .unwrap_or(0);
                                kind = match (global.usage_page, app_usage) {
                                    (
                                        USAGE_PAGE_GENERIC_DESKTOP,
                                        USAGE_GD_KEYBOARD | USAGE_GD_KEYPAD,
                                    ) => HidReportKind::Keyboard,
                                    (
                                        USAGE_PAGE_GENERIC_DESKTOP,
                                        USAGE_GD_MOUSE | USAGE_GD_POINTER,
                                    ) => HidReportKind::Mouse,
                                    (USAGE_PAGE_DIGITIZER, USAGE_DIG_TOUCH_PAD)
                                    | (USAGE_PAGE_DIGITIZER, 0x04) => HidReportKind::Touchpad,
                                    (USAGE_PAGE_CONSUMER, _) => HidReportKind::Consumer,
                                    _ => HidReportKind::Generic,
                                };
                            }
                        }
                        // Input (0x08)
                        0x08 => {
                            let flags = read_unsigned_item(data);
                            let is_constant = (flags & 0x01) != 0;
                            let is_variable = (flags & 0x02) != 0;
                            let is_relative = (flags & 0x04) != 0;
                            let rid_key = global.report_id.unwrap_or(0);
                            let slot_pos = if let Some(pos) = bit_offsets[..offset_count]
                                .iter()
                                .position(|(k, _)| *k == rid_key)
                            {
                                pos
                            } else if offset_count < bit_offsets.len() {
                                let pos = offset_count;
                                bit_offsets[pos] = (rid_key, 0);
                                offset_count += 1;
                                pos
                            } else {
                                local.clear();
                                continue;
                            };

                            let bit_size = global.report_size;
                            let count = global.report_count;
                            let total_bits = u16::from(bit_size).saturating_mul(u16::from(count));
                            let start_bit = bit_offsets[slot_pos].1;
                            bit_offsets[slot_pos].1 = start_bit.saturating_add(total_bits);

                            if !is_constant
                                && bit_size > 0
                                && count > 0
                                && fields.len() < MAX_FIELDS
                            {
                                if is_variable
                                    && !local.usages.is_empty()
                                    && local.usage_min.is_none()
                                {
                                    // Emit one field per distinct usage in local.usages (clamped to count).
                                    let mut cur_bit = start_bit;
                                    for idx in 0..usize::from(count) {
                                        if fields.len() >= MAX_FIELDS {
                                            break;
                                        }
                                        let usage = local
                                            .usages
                                            .get(idx)
                                            .or_else(|| local.usages.last())
                                            .copied()
                                            .unwrap_or(0);
                                        fields.push(HidField {
                                            report_id: global.report_id,
                                            bit_offset: cur_bit,
                                            bit_size,
                                            count: 1,
                                            usage_page: global.usage_page,
                                            usage_min: usage,
                                            usage_max: usage,
                                            logical_min: global.logical_min,
                                            logical_max: global.logical_max,
                                            is_relative,
                                            is_array: false,
                                            is_constant: false,
                                        });
                                        cur_bit = cur_bit.saturating_add(u16::from(bit_size));
                                    }
                                } else {
                                    let umin = local
                                        .usage_min
                                        .or_else(|| local.usages.first().copied())
                                        .unwrap_or(0);
                                    let umax = local
                                        .usage_max
                                        .or_else(|| local.usages.last().copied())
                                        .unwrap_or(umin);
                                    fields.push(HidField {
                                        report_id: global.report_id,
                                        bit_offset: start_bit,
                                        bit_size,
                                        count,
                                        usage_page: global.usage_page,
                                        usage_min: umin,
                                        usage_max: umax,
                                        logical_min: global.logical_min,
                                        logical_max: global.logical_max,
                                        is_relative,
                                        is_array: !is_variable,
                                        is_constant: false,
                                    });
                                }
                            }
                        }
                        _ => {}
                    }
                    local.clear();
                }
                // Global item
                1 => match tag {
                    0x00 => global.usage_page = read_unsigned_item(data) as u16,
                    0x01 => global.logical_min = read_signed_item(data),
                    0x02 => global.logical_max = read_signed_item(data),
                    0x07 => global.report_size = read_unsigned_item(data).min(32) as u8,
                    0x08 => {
                        let id = read_unsigned_item(data) as u8;
                        if id != 0 {
                            global.report_id = Some(id);
                            uses_report_ids = true;
                        }
                    }
                    0x09 => global.report_count = read_unsigned_item(data).min(64) as u8,
                    0x0A if stack_sp < MAX_STACK_DEPTH => {
                        stack[stack_sp] = global;
                        stack_sp += 1;
                    }
                    0x0B if stack_sp > 0 => {
                        stack_sp -= 1;
                        global = stack[stack_sp];
                    }
                    _ => {}
                },
                // Local item
                2 => match tag {
                    0x00 => {
                        if local.usages.len() < MAX_LOCAL_USAGES {
                            local
                                .usages
                                .push((read_unsigned_item(data) & 0xFFFF) as u16);
                        }
                    }
                    0x01 => local.usage_min = Some((read_unsigned_item(data) & 0xFFFF) as u16),
                    0x02 => local.usage_max = Some((read_unsigned_item(data) & 0xFFFF) as u16),
                    _ => {}
                },
                _ => {}
            }
        }

        if fields.is_empty() {
            return None;
        }
        let max_bits = bit_offsets[..offset_count]
            .iter()
            .map(|(_, bits)| usize::from(*bits))
            .max()
            .unwrap_or(0);
        let max_report_bytes = max_bits.div_ceil(8) + usize::from(uses_report_ids);
        Some(Self {
            kind,
            uses_report_ids,
            max_report_bytes: max_report_bytes.clamp(1, 64),
            fields,
        })
    }
}

/// Extracts an unsigned bit field (`1..=32` bits) at `bit_offset` (LSB-first) from `report`.
pub fn extract_unsigned(report: &[u8], bit_offset: usize, bit_size: u8) -> u32 {
    if bit_size == 0 || bit_size > 32 {
        return 0;
    }
    let mut val = 0u32;
    for b in 0..usize::from(bit_size) {
        let abs_bit = bit_offset + b;
        let byte_idx = abs_bit / 8;
        if byte_idx >= report.len() {
            break;
        }
        let bit = (report[byte_idx] >> (abs_bit % 8)) & 1;
        val |= u32::from(bit) << b;
    }
    val
}

/// Extracts a two's-complement signed bit field (`1..=32` bits) at `bit_offset`.
pub fn extract_signed(report: &[u8], bit_offset: usize, bit_size: u8) -> i32 {
    let raw = extract_unsigned(report, bit_offset, bit_size);
    if bit_size == 0 || bit_size >= 32 {
        return raw as i32;
    }
    let sign_bit = 1u32 << (bit_size - 1);
    if (raw & sign_bit) != 0 {
        let mask = !((1u32 << bit_size) - 1);
        (raw | mask) as i32
    } else {
        raw as i32
    }
}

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
        }
    }

    pub fn kind(&self) -> HidReportKind {
        self.layout.kind
    }

    pub fn max_report_bytes(&self) -> usize {
        self.layout.max_report_bytes
    }

    /// Decodes one incoming HID Input Report into zero or more Linux evdev events.
    pub fn process_report(&mut self, report: &[u8], out: &mut Vec<HidEvdevEvent>) {
        if report.is_empty() {
            return;
        }
        let (incoming_id, payload) = if self.layout.uses_report_ids {
            (Some(report[0]), &report[1..])
        } else {
            (None, report)
        };

        let start_len = out.len();
        let mut buttons = self.prev_buttons;
        let mut has_buttons = false;
        let mut cur_keys = [0u16; MAX_ACTIVE_KEYS];
        let mut cur_keys_len = 0usize;
        let mut has_keys = false;

        let mut tip_down: Option<bool> = None;
        let mut abs_x: Option<(i32, i32, i32)> = None;
        let mut abs_y: Option<(i32, i32, i32)> = None;

        for field in &self.layout.fields {
            if field.report_id != incoming_id {
                continue;
            }
            match field.usage_page {
                USAGE_PAGE_BUTTON => {
                    has_buttons = true;
                    for idx in 0..usize::from(field.count) {
                        let usage = field.usage_min.saturating_add(idx as u16);
                        if (1..=5).contains(&usage) {
                            let bit = extract_unsigned(
                                payload,
                                usize::from(field.bit_offset) + idx * usize::from(field.bit_size),
                                field.bit_size,
                            ) != 0;
                            let mask = 1u8 << (usage - 1);
                            if bit {
                                buttons |= mask;
                            } else {
                                buttons &= !mask;
                            }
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
                            let pressed = extract_unsigned(
                                payload,
                                usize::from(field.bit_offset) + idx * usize::from(field.bit_size),
                                field.bit_size,
                            ) != 0;
                            if pressed {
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

        if has_buttons {
            const BTN_MAP: [u16; 5] = [BTN_LEFT, BTN_RIGHT, BTN_MIDDLE, BTN_SIDE, BTN_EXTRA];
            for (bit, &code) in BTN_MAP.iter().enumerate() {
                let was = (self.prev_buttons & (1 << bit)) != 0;
                let now = (buttons & (1 << bit)) != 0;
                if was != now {
                    out.push(HidEvdevEvent::new(EV_KEY, code, u32::from(now)));
                }
            }
            self.prev_buttons = buttons;
        }

        if has_keys {
            for &old_k in &self.prev_keys[..self.prev_keys_len] {
                if !cur_keys[..cur_keys_len].contains(&old_k) {
                    out.push(HidEvdevEvent::new(EV_KEY, old_k, 0));
                }
            }
            for &new_k in &cur_keys[..cur_keys_len] {
                if !self.prev_keys[..self.prev_keys_len].contains(&new_k) {
                    out.push(HidEvdevEvent::new(EV_KEY, new_k, 1));
                }
            }
            self.prev_keys[..cur_keys_len].copy_from_slice(&cur_keys[..cur_keys_len]);
            self.prev_keys_len = cur_keys_len;
        }

        if out.len() > start_len {
            out.push(HidEvdevEvent::new(EV_SYN, SYN_REPORT, 0));
        }
    }
}

const fn consumer_usage_to_evdev(usage: u16) -> Option<u16> {
    match usage {
        USAGE_CONS_MUTE => Some(KEY_MUTE),
        USAGE_CONS_VOL_DEC => Some(KEY_VOLUMEDOWN),
        USAGE_CONS_VOL_INC => Some(KEY_VOLUMEUP),
        USAGE_CONS_PLAY_PAUSE => Some(KEY_PLAYPAUSE),
        _ => None,
    }
}

const fn hid_key_or_modifier_to_evdev(usage: u16) -> Option<u16> {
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
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            0x05, 0x09, 0x19, 0x01, 0x29, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81,
            0x02, // Left btn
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
        // Slide to (120, 110) + click button: dx = +10, dy = +5, BTN_LEFT=1
        tr.process_report(&[1, 120, 0, 110, 0, 1], &mut out);
        assert_eq!(
            out,
            [
                HidEvdevEvent::new(EV_REL, REL_X, 10),
                HidEvdevEvent::new(EV_REL, REL_Y, 5),
                HidEvdevEvent::new(EV_KEY, BTN_LEFT, 1),
                HidEvdevEvent::new(EV_SYN, SYN_REPORT, 0),
            ]
        );

        // Consumer Control array (Volume Up 0x00E9)
        let cons_desc: &[u8] = &[
            0x05, 0x0C, 0x09, 0x01, 0xA1, 0x01, 0x15, 0x00, 0x26, 0xFF, 0x03, 0x19, 0x00, 0x2A,
            0xFF, 0x03, 0x75, 0x10, 0x95, 0x01, 0x81, 0x00, 0xC0,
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
}
