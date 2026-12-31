// SPDX-License-Identifier: Apache-2.0
//! Host model of a DesignWare controller wired to HID-over-I2C devices with simulated time.
//!
//! It models what broke on real laptops: devices that refuse their address while waking or
//! resetting, buses that hang, and pads that only send mouse reports until told otherwise.

use alloc::{collections::VecDeque, rc::Rc, vec, vec::Vec};
use core::cell::RefCell;

use crate::dw_i2c::*;

pub(crate) const COMMAND_REG: u16 = 0x0005;
pub(crate) const DATA_REG: u16 = 0x0006;
const REPORT_DESC_REG: u16 = 0x0002;
const FIFO_DEPTH: usize = 16;

/// Mouse report 1, one-slot touchpad report 4 (count, button), Input Mode feature 3.
pub(crate) const TOUCHPAD_DESC: &[u8] = &[
    0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x85, 0x01, 0x05, 0x09, 0x19, 0x01, 0x29, 0x02, 0x15, 0x00,
    0x25, 0x01, 0x75, 0x01, 0x95, 0x02, 0x81, 0x02, 0x95, 0x06, 0x81, 0x03, 0x05, 0x01, 0x09, 0x30,
    0x09, 0x31, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x02, 0x81, 0x06, 0xC0, // mouse
    0x05, 0x0D, 0x09, 0x05, 0xA1, 0x01, 0x85, 0x04, 0x09, 0x22, 0xA1, 0x02, 0x15, 0x00, 0x25, 0x01,
    0x09, 0x47, 0x09, 0x42, 0x75, 0x01, 0x95, 0x02, 0x81, 0x02, 0x95, 0x02, 0x81, 0x03, 0x09, 0x51,
    0x25, 0x0F, 0x75, 0x04, 0x95, 0x01, 0x81, 0x02, 0x05, 0x01, 0x75, 0x10, 0x09, 0x30, 0x26, 0x80,
    0x0C, 0x81, 0x02, 0x09, 0x31, 0x26, 0xD0, 0x07, 0x81, 0x02, 0xC0, 0x05, 0x0D, 0x09, 0x54, 0x25,
    0x05, 0x75, 0x08, 0x81, 0x02, 0x05, 0x09, 0x09, 0x01, 0x25, 0x01, 0x75, 0x01, 0x81, 0x02, 0x95,
    0x07, 0x81, 0x03, 0xC0, // touchpad
    0x05, 0x0D, 0x09, 0x0E, 0xA1, 0x01, 0x85, 0x03, 0x09, 0x52, 0x25, 0x0A, 0x75, 0x08, 0x95, 0x01,
    0xB1, 0x02, 0xC0, // configuration
];

/// The same report layout declared as a Touch Screen application.
pub(crate) fn touchscreen_desc() -> Vec<u8> {
    let mut desc = TOUCHPAD_DESC.to_vec();
    let app = desc
        .windows(4)
        .position(|w| w == [0x05, 0x0D, 0x09, 0x05])
        .unwrap();
    desc[app + 3] = 0x04;
    desc
}

/// One-finger touch packet, length prefix included.
pub(crate) fn touch_packet(x: u16, y: u16, down: bool, button: bool) -> Vec<u8> {
    let [xl, xh] = x.to_le_bytes();
    let [yl, yh] = y.to_le_bytes();
    let flags = 1 | u8::from(down) << 1;
    vec![10, 0, 4, flags, xl, xh, yl, yh, 1, u8::from(button)]
}

pub(crate) struct FakeDevice {
    pub addr: u8,
    pub desc_register: u16,
    pub report_desc: Vec<u8>,
    pub max_input: u16,
    /// Address NACKs before the device wakes for the first time.
    pub sleepy_nacks: u32,
    /// When `true`, input reads NACK until `SET_POWER(ON)` wakes the device (models idle sleep).
    pub asleep_until_power_on: bool,
    /// How long the device refuses its address after `RESET`.
    pub reset_nack_us: u64,
    pub refuse_set_report: bool,
    /// Packets delivered by input register reads.
    pub input: VecDeque<Vec<u8>>,
    /// Every write longer than a register address, in order.
    pub commands: Vec<Vec<u8>>,
    pub busy_until_us: u64,
}

impl FakeDevice {
    pub(crate) fn new(addr: u8, report_desc: &[u8]) -> Self {
        Self {
            addr,
            desc_register: 0x0001,
            report_desc: report_desc.to_vec(),
            max_input: 10,
            sleepy_nacks: 0,
            asleep_until_power_on: false,
            reset_nack_us: 0,
            refuse_set_report: false,
            input: VecDeque::new(),
            commands: Vec::new(),
            busy_until_us: 0,
        }
    }

    fn hid_descriptor(&self) -> Vec<u8> {
        let words = [
            30,
            0x0100,
            self.report_desc.len() as u16,
            REPORT_DESC_REG,
            0x0003,
            self.max_input,
            0,
            0,
            COMMAND_REG,
            DATA_REG,
            0x04F3,
            0x31B9,
            1,
            0,
            0,
        ];
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    fn respond(&mut self, written: &[u8]) -> Vec<u8> {
        if written.is_empty() {
            return self.input.pop_front().unwrap_or_default();
        }
        match u16::from_le_bytes([written[0], written[1]]) {
            r if r == self.desc_register => self.hid_descriptor(),
            REPORT_DESC_REG => self.report_desc.clone(),
            _ => vec![0xEE; 64],
        }
    }

    fn command(&mut self, written: &[u8], now_us: u64) {
        self.commands.push(written.to_vec());
        if written.len() == 4 && written[3] == 0x08 && written[2] == 0x00 {
            self.asleep_until_power_on = false;
        }
        if written.len() == 4 && written[3] == 0x01 {
            self.busy_until_us = now_us + self.reset_nack_us;
        }
    }

    pub(crate) fn opcodes(&self) -> Vec<u8> {
        self.commands.iter().map(|c| c[3]).collect()
    }
}

#[derive(Default)]
struct State {
    enabled: u32,
    target: u8,
    written: Vec<u8>,
    pending: Option<VecDeque<u8>>,
    rx: VecDeque<u8>,
    abort_source: u32,
    aborted: bool,
    transfers: u32,
    resets: u32,
}

/// Cloning shares the bus, so tests can keep a handle after the driver takes ownership.
#[derive(Clone)]
pub(crate) struct FakeBus {
    pub devices: Rc<RefCell<Vec<FakeDevice>>>,
    pub hung: Rc<RefCell<bool>>,
    state: Rc<RefCell<State>>,
    clock: Rc<RefCell<u64>>,
}

impl FakeBus {
    pub(crate) fn new(devices: Vec<FakeDevice>) -> Self {
        Self::with_clock(devices, Rc::default())
    }

    /// Buses of one machine share their clock.
    pub(crate) fn with_clock(devices: Vec<FakeDevice>, clock: Rc<RefCell<u64>>) -> Self {
        Self {
            devices: Rc::new(RefCell::new(devices)),
            hung: Rc::default(),
            state: Rc::default(),
            clock,
        }
    }

    pub(crate) fn controller(&self) -> DwI2cController<Self> {
        DwI2cController::init(self.clone(), true).unwrap()
    }

    pub(crate) fn advance(&self, us: u64) {
        *self.clock.borrow_mut() += us;
    }

    pub(crate) fn transfers(&self) -> u32 {
        self.state.borrow().transfers
    }

    pub(crate) fn resets(&self) -> u32 {
        self.state.borrow().resets
    }

    fn data_command(&self, state: &mut State, value: u32) {
        if state.aborted || *self.hung.borrow() {
            return;
        }
        let now = *self.clock.borrow();
        let mut devices = self.devices.borrow_mut();
        let device = devices.iter_mut().find(|d| d.addr == state.target);
        let is_pure_read = (value & IC_DATA_CMD_READ != 0) && state.written.is_empty();
        let asleep = |d: &FakeDevice| {
            d.sleepy_nacks > 0 || now < d.busy_until_us || (is_pure_read && d.asleep_until_power_on)
        };
        let Some(device) = device.filter(|d| !asleep(d)) else {
            if let Some(d) = devices.iter_mut().find(|d| d.addr == state.target) {
                d.sleepy_nacks = d.sleepy_nacks.saturating_sub(1);
            }
            state.aborted = true;
            state.abort_source = ABRT_7B_ADDR_NOACK;
            return;
        };
        if value & IC_DATA_CMD_READ == 0 {
            state.written.push(value as u8);
            let is_set_report = state.written.len() == 4 && value as u8 == 0x03;
            if is_set_report && device.refuse_set_report {
                state.aborted = true;
                state.abort_source = 1 << 3; // TXDATA_NOACK
                return;
            }
        } else {
            let written = &state.written;
            let source = state
                .pending
                .get_or_insert_with(|| device.respond(written).into());
            let byte = source.pop_front().unwrap_or(0);
            state.rx.push_back(byte);
            assert!(state.rx.len() <= FIFO_DEPTH, "RX FIFO overrun");
        }
        if value & IC_DATA_CMD_STOP != 0 && state.pending.is_none() {
            device.command(&state.written, now);
        }
    }
}

impl I2cMmio for FakeBus {
    fn len(&self) -> usize {
        0x1000
    }

    fn read32(&self, offset: usize) -> Result<u32, I2cError> {
        let mut state = self.state.borrow_mut();
        Ok(match offset {
            IC_COMP_TYPE => DW_IC_COMP_TYPE_VALUE,
            IC_COMP_PARAM_1 => ((FIFO_DEPTH - 1) << 16 | (FIFO_DEPTH - 1) << 8) as u32,
            IC_ENABLE | IC_ENABLE_STATUS => state.enabled,
            IC_RAW_INTR_STAT if state.aborted => IC_INTR_TX_ABRT,
            IC_TX_ABRT_SOURCE => state.abort_source,
            IC_CLR_TX_ABRT => {
                state.aborted = false;
                0
            }
            IC_STATUS if *self.hung.borrow() => IC_STATUS_ACTIVITY | IC_STATUS_TFNF,
            IC_STATUS if state.rx.is_empty() => IC_STATUS_TFNF | IC_STATUS_TFE,
            IC_STATUS => IC_STATUS_TFNF | IC_STATUS_TFE | IC_STATUS_RFNE,
            IC_DATA_CMD => u32::from(state.rx.pop_front().expect("RX FIFO underrun")),
            _ => 0,
        })
    }

    fn write32(&self, offset: usize, value: u32) -> Result<(), I2cError> {
        let mut state = self.state.borrow_mut();
        match offset {
            IC_ENABLE => {
                state.enabled = value & 1;
                state.written.clear();
                state.pending = None;
                state.rx.clear();
                state.aborted = false;
                state.transfers += value & 1;
            }
            LPSS_PRIV_RESETS if (value & LPSS_RESETS_FUNC) != 0 => {
                state.resets += 1;
            }
            IC_TAR => state.target = value as u8,
            IC_DATA_CMD => {
                // 400 kHz wire time per byte.
                *self.clock.borrow_mut() += 23;
                self.data_command(&mut state, value);
            }
            _ => {}
        }
        Ok(())
    }

    fn now_us(&self) -> u64 {
        *self.clock.borrow_mut() += 1;
        *self.clock.borrow()
    }

    fn delay_us(&self, us: u64) {
        self.advance(us);
    }
}
