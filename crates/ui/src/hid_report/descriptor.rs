// SPDX-License-Identifier: Apache-2.0
//! HID 1.11 Report Descriptor parser producing bounded Input and Feature fields.

use alloc::vec::Vec;

use super::{
    USAGE_DIG_BUTTON_SWITCH, USAGE_DIG_FINGER, USAGE_DIG_INPUT_MODE, USAGE_DIG_SURFACE_SWITCH,
    USAGE_DIG_TIP_SWITCH, USAGE_DIG_TOUCH_PAD, USAGE_DIG_TOUCH_SCREEN, USAGE_GD_KEYBOARD,
    USAGE_GD_KEYPAD, USAGE_GD_MOUSE, USAGE_GD_POINTER, USAGE_GD_X, USAGE_GD_Y, USAGE_PAGE_BUTTON,
    USAGE_PAGE_CONSUMER, USAGE_PAGE_DIGITIZER, USAGE_PAGE_GENERIC_DESKTOP, USAGE_PAGE_KEYBOARD,
};

/// Bounds chosen for real Precision Touchpad descriptors: five fingers of up to eight
/// usages each, plus mouse, stylus, keyboard and vendor collections.
const MAX_FIELDS: usize = 256;
const MAX_FEATURES: usize = 16;
const MAX_REPORT_IDS: usize = 32;
const MAX_STACK_DEPTH: usize = 8;
const MAX_COLLECTION_DEPTH: usize = 32;
const MAX_LOCAL_USAGES: usize = 32;
const MAX_REPORT_COUNT: u32 = 4096;
/// Largest Feature report this layer is willing to synthesize.
const MAX_FEATURE_BYTES: usize = 64;

/// `Input Mode` value selecting native Precision Touchpad reports.
const INPUT_MODE_TOUCHPAD: u32 = 3;

/// Coarse device classification inferred from the top-level HID Application Collection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HidReportKind {
    Keyboard,
    Mouse,
    Touchpad,
    Consumer,
    Generic,
}

/// Touch semantics of the Application Collection that owns a field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HidApplication {
    Touchpad,
    Touchscreen,
    #[default]
    Other,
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
    pub application: HidApplication,
    /// Zero-based `Finger` collection index inside a touch application.
    pub contact: Option<u8>,
}

/// One digitizer configuration switch carried by a Feature report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FeatureSwitch {
    report_id: Option<u8>,
    bit_offset: usize,
    bit_size: u8,
    usage: u16,
}

/// Feature report payload (without its report ID byte) ready for `SET_REPORT`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HidFeatureReport {
    pub report_id: Option<u8>,
    pub payload: Vec<u8>,
}

/// Parsed HID 1.11 report layout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HidReportLayout {
    pub kind: HidReportKind,
    pub uses_report_ids: bool,
    pub max_report_bytes: usize,
    pub fields: Vec<HidField>,
    switches: Vec<FeatureSwitch>,
    feature_bits: ReportBits,
}

/// Cumulative bit length per report ID (`0` stands for "no report ID").
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ReportBits(Vec<(u8, usize)>);

impl ReportBits {
    /// Reserves `bits` in `report_id` and returns their start offset.
    fn advance(&mut self, report_id: Option<u8>, bits: usize) -> Option<usize> {
        let key = report_id.unwrap_or(0);
        if let Some((_, used)) = self.0.iter_mut().find(|(id, _)| *id == key) {
            let start = *used;
            *used = used.saturating_add(bits);
            return Some(start);
        }
        if self.0.len() >= MAX_REPORT_IDS {
            return None;
        }
        self.0.push((key, bits));
        Some(0)
    }

    fn bytes(&self, report_id: Option<u8>) -> usize {
        let key = report_id.unwrap_or(0);
        self.0
            .iter()
            .find(|(id, _)| *id == key)
            .map_or(0, |(_, bits)| bits.div_ceil(8))
    }

    fn max_bytes(&self) -> usize {
        let bits = self.0.iter().map(|(_, bits)| *bits).max().unwrap_or(0);
        bits.div_ceil(8)
    }
}

#[derive(Clone, Copy, Default)]
struct GlobalState {
    usage_page: u16,
    logical_min: i32,
    logical_max_signed: i32,
    logical_max_unsigned: u32,
    report_size: u8,
    report_count: u16,
    report_id: Option<u8>,
}

impl GlobalState {
    /// Firmware commonly encodes 255 or 65535 in one or two bytes, which reads as `-1`.
    /// A maximum below a non-negative minimum can only mean the unsigned value.
    fn logical_max(&self) -> i32 {
        if self.logical_min >= 0 && self.logical_max_signed < self.logical_min {
            i32::try_from(self.logical_max_unsigned).unwrap_or(i32::MAX)
        } else {
            self.logical_max_signed
        }
    }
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

    fn collection_usage(&self) -> u16 {
        self.usages.first().copied().or(self.usage_min).unwrap_or(0)
    }

    /// Usage of the `index`-th variable: the last explicit usage repeats (HID 1.11 §6.2.2.8).
    fn explicit_usage(&self, index: usize) -> u16 {
        self.usages
            .get(index)
            .or_else(|| self.usages.last())
            .copied()
            .unwrap_or(0)
    }
}

/// Collection scope inherited by the fields declared inside it.
#[derive(Clone, Copy, Default)]
struct Scope {
    application: HidApplication,
    contact: Option<u8>,
}

fn read_unsigned_item(data: &[u8]) -> u32 {
    match *data {
        [a] => u32::from(a),
        [a, b] => u32::from(u16::from_le_bytes([a, b])),
        [a, b, c, d] => u32::from_le_bytes([a, b, c, d]),
        _ => 0,
    }
}

fn read_signed_item(data: &[u8]) -> i32 {
    match *data {
        [a] => i32::from(a as i8),
        [a, b] => i32::from(i16::from_le_bytes([a, b])),
        [a, b, c, d] => i32::from_le_bytes([a, b, c, d]),
        _ => 0,
    }
}

const fn is_translated_page(page: u16) -> bool {
    matches!(
        page,
        USAGE_PAGE_GENERIC_DESKTOP
            | USAGE_PAGE_KEYBOARD
            | USAGE_PAGE_BUTTON
            | USAGE_PAGE_CONSUMER
            | USAGE_PAGE_DIGITIZER
    )
}

/// Splits a descriptor into `(type, tag, data)` short items, skipping long items and
/// stopping at the first truncated one.
struct Items<'a>(&'a [u8]);

impl<'a> Iterator for Items<'a> {
    type Item = (u8, u8, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let (&prefix, rest) = self.0.split_first()?;
            if prefix == 0xFE {
                // Long item: [0xFE, bDataSize, bLongItemTag, data...]
                let len = usize::from(*rest.first()?);
                self.0 = rest.get(2 + len..)?;
                continue;
            }
            let len = match prefix & 0x03 {
                3 => 4,
                n => usize::from(n),
            };
            let data = rest.get(..len)?;
            self.0 = &rest[len..];
            return Some(((prefix >> 2) & 0x03, prefix >> 4, data));
        }
    }
}

#[derive(Default)]
struct Parser {
    global: GlobalState,
    saved: Vec<GlobalState>,
    local: LocalState,
    scope: Scope,
    collections: Vec<Scope>,
    next_contact: u8,
    kind: Option<HidReportKind>,
    uses_report_ids: bool,
    has_input: bool,
    fields: Vec<HidField>,
    input_bits: ReportBits,
    switches: Vec<FeatureSwitch>,
    feature_bits: ReportBits,
}

impl Parser {
    fn open_collection(&mut self, collection_type: u32) -> Option<()> {
        if self.collections.len() >= MAX_COLLECTION_DEPTH {
            return None;
        }
        self.collections.push(self.scope);
        let usage = self.local.collection_usage();
        let page = self.global.usage_page;
        if collection_type == 0x01 {
            self.scope = Scope {
                application: match (page, usage) {
                    (USAGE_PAGE_DIGITIZER, USAGE_DIG_TOUCH_PAD) => HidApplication::Touchpad,
                    (USAGE_PAGE_DIGITIZER, USAGE_DIG_TOUCH_SCREEN) => HidApplication::Touchscreen,
                    _ => HidApplication::Other,
                },
                contact: None,
            };
            self.next_contact = 0;
            self.classify(page, usage);
        } else if page == USAGE_PAGE_DIGITIZER
            && usage == USAGE_DIG_FINGER
            && self.scope.application != HidApplication::Other
        {
            self.scope.contact = Some(self.next_contact);
            self.next_contact = self.next_contact.saturating_add(1);
        }
        Some(())
    }

    /// The first recognized application names the device, except that a touchpad outranks
    /// the legacy mouse collection Precision Touchpads usually declare before it.
    fn classify(&mut self, page: u16, usage: u16) {
        let kind = match (page, usage) {
            (USAGE_PAGE_GENERIC_DESKTOP, USAGE_GD_KEYBOARD | USAGE_GD_KEYPAD) => {
                HidReportKind::Keyboard
            }
            (USAGE_PAGE_GENERIC_DESKTOP, USAGE_GD_MOUSE | USAGE_GD_POINTER) => HidReportKind::Mouse,
            (USAGE_PAGE_DIGITIZER, USAGE_DIG_TOUCH_PAD | USAGE_DIG_TOUCH_SCREEN) => {
                HidReportKind::Touchpad
            }
            (USAGE_PAGE_CONSUMER, _) => HidReportKind::Consumer,
            _ => return,
        };
        let touchpad = page == USAGE_PAGE_DIGITIZER && usage == USAGE_DIG_TOUCH_PAD;
        if self.kind.is_none() || (touchpad && self.kind == Some(HidReportKind::Mouse)) {
            self.kind = Some(kind);
        }
    }

    fn input(&mut self, flags: u32) {
        let g = self.global;
        let bits = usize::from(g.report_size) * usize::from(g.report_count);
        let Some(start) = self.input_bits.advance(g.report_id, bits) else {
            return;
        };
        if flags & 0x01 != 0 || bits == 0 {
            return;
        }
        self.has_input = true;
        // Vendor blobs would otherwise exhaust the field table before the finger slots.
        if !is_translated_page(g.usage_page) {
            return;
        }
        let is_variable = flags & 0x02 != 0;
        let mut field = HidField {
            report_id: g.report_id,
            bit_offset: 0,
            bit_size: g.report_size,
            count: 1,
            usage_page: g.usage_page,
            usage_min: 0,
            usage_max: 0,
            logical_min: g.logical_min,
            logical_max: g.logical_max(),
            is_relative: flags & 0x04 != 0,
            is_array: !is_variable,
            is_constant: false,
            application: self.scope.application,
            contact: self.scope.contact,
        };
        if is_variable && !self.local.usages.is_empty() && self.local.usage_min.is_none() {
            for index in 0..usize::from(g.report_count) {
                field.usage_min = self.local.explicit_usage(index);
                field.usage_max = field.usage_min;
                if !self.push_field(field, start + index * usize::from(g.report_size)) {
                    break;
                }
            }
        } else {
            let first = self.local.usages.first().copied();
            let last = self.local.usages.last().copied();
            field.usage_min = self.local.usage_min.or(first).unwrap_or(0);
            field.usage_max = self.local.usage_max.or(last).unwrap_or(field.usage_min);
            field.count = u8::try_from(g.report_count).unwrap_or(u8::MAX);
            self.push_field(field, start);
        }
    }

    fn push_field(&mut self, mut field: HidField, bit_offset: usize) -> bool {
        let Ok(offset) = u16::try_from(bit_offset) else {
            return false;
        };
        if self.fields.len() >= MAX_FIELDS {
            return false;
        }
        field.bit_offset = offset;
        self.fields.push(field);
        true
    }

    fn feature(&mut self, flags: u32) {
        let g = self.global;
        let size = usize::from(g.report_size);
        let bits = size * usize::from(g.report_count);
        let Some(start) = self.feature_bits.advance(g.report_id, bits) else {
            return;
        };
        if flags & 0x01 != 0 || g.usage_page != USAGE_PAGE_DIGITIZER || size == 0 {
            return;
        }
        let count = usize::from(g.report_count).min(self.local.usages.len());
        for index in 0..count {
            let usage = self.local.usages[index];
            if matches!(
                usage,
                USAGE_DIG_INPUT_MODE | USAGE_DIG_SURFACE_SWITCH | USAGE_DIG_BUTTON_SWITCH
            ) && self.switches.len() < MAX_FEATURES
            {
                self.switches.push(FeatureSwitch {
                    report_id: g.report_id,
                    bit_offset: start + index * size,
                    bit_size: g.report_size,
                    usage,
                });
            }
        }
    }

    fn main_item(&mut self, tag: u8, data: &[u8]) -> Option<()> {
        let flags = read_unsigned_item(data);
        match tag {
            0x08 => self.input(flags),
            0x0A => self.open_collection(flags)?,
            0x0B => self.feature(flags),
            0x0C => self.scope = self.collections.pop().unwrap_or_default(),
            _ => {}
        }
        self.local.clear();
        Some(())
    }

    fn global_item(&mut self, tag: u8, data: &[u8]) {
        let value = read_unsigned_item(data);
        match tag {
            0x00 => self.global.usage_page = value as u16,
            0x01 => self.global.logical_min = read_signed_item(data),
            0x02 => {
                self.global.logical_max_signed = read_signed_item(data);
                self.global.logical_max_unsigned = value;
            }
            0x07 => self.global.report_size = value.min(32) as u8,
            0x08 if value as u8 != 0 => {
                self.global.report_id = Some(value as u8);
                self.uses_report_ids = true;
            }
            0x09 => self.global.report_count = value.min(MAX_REPORT_COUNT) as u16,
            0x0A if self.saved.len() < MAX_STACK_DEPTH => self.saved.push(self.global),
            0x0B => self.global = self.saved.pop().unwrap_or(self.global),
            _ => {}
        }
    }

    fn local_item(&mut self, tag: u8, data: &[u8]) {
        let usage = read_unsigned_item(data) as u16;
        match tag {
            0x00 if self.local.usages.len() < MAX_LOCAL_USAGES => self.local.usages.push(usage),
            0x01 => self.local.usage_min = Some(usage),
            0x02 => self.local.usage_max = Some(usage),
            _ => {}
        }
    }
}

impl HidReportLayout {
    /// Parses a USB HID 1.11 / I2C-HID binary Report Descriptor into bounded fields.
    pub fn parse(desc: &[u8]) -> Option<Self> {
        if desc.is_empty() || desc.len() > 4096 {
            return None;
        }
        let mut parser = Parser::default();
        for (item_type, tag, data) in Items(desc) {
            match item_type {
                0 => parser.main_item(tag, data)?,
                1 => parser.global_item(tag, data),
                2 => parser.local_item(tag, data),
                _ => {}
            }
        }
        if !parser.has_input {
            return None;
        }
        let max_report_bytes = parser.input_bits.max_bytes() + usize::from(parser.uses_report_ids);
        Some(Self {
            kind: parser.kind.unwrap_or(HidReportKind::Generic),
            uses_report_ids: parser.uses_report_ids,
            max_report_bytes: max_report_bytes.clamp(1, 64),
            fields: parser.fields,
            switches: parser.switches,
            feature_bits: parser.feature_bits,
        })
    }

    /// Returns `true` if a touchpad application reports absolute finger positions, so the
    /// device is usable once it leaves its legacy mouse mode.
    pub fn is_precision_touchpad(&self) -> bool {
        let reports = |page, usage| {
            self.fields.iter().any(|f| {
                f.application == HidApplication::Touchpad
                    && !f.is_relative
                    && f.usage_page == page
                    && (f.usage_min..=f.usage_max).contains(&usage)
            })
        };
        reports(USAGE_PAGE_GENERIC_DESKTOP, USAGE_GD_X)
            && reports(USAGE_PAGE_GENERIC_DESKTOP, USAGE_GD_Y)
            && reports(USAGE_PAGE_DIGITIZER, USAGE_DIG_TIP_SWITCH)
    }

    /// Feature reports that switch a Precision Touchpad from mouse emulation to native
    /// multi-finger reports with its surface and button enabled.
    ///
    /// Empty when the device declares no `Input Mode` switch.
    pub fn precision_mode_reports(&self) -> Vec<HidFeatureReport> {
        let mut reports: Vec<HidFeatureReport> = Vec::new();
        if !self
            .switches
            .iter()
            .any(|s| s.usage == USAGE_DIG_INPUT_MODE)
        {
            return reports;
        }
        for switch in &self.switches {
            let bytes = self.feature_bits.bytes(switch.report_id);
            if bytes > MAX_FEATURE_BYTES {
                continue;
            }
            let index = reports
                .iter()
                .position(|r| r.report_id == switch.report_id)
                .unwrap_or_else(|| {
                    reports.push(HidFeatureReport {
                        report_id: switch.report_id,
                        payload: alloc::vec![0; bytes],
                    });
                    reports.len() - 1
                });
            let value = if switch.usage == USAGE_DIG_INPUT_MODE {
                INPUT_MODE_TOUCHPAD
            } else {
                1
            };
            for bit in 0..usize::from(switch.bit_size) {
                if (value >> bit) & 1 != 0 {
                    let at = switch.bit_offset + bit;
                    reports[index].payload[at / 8] |= 1 << (at % 8);
                }
            }
        }
        reports
    }
}
