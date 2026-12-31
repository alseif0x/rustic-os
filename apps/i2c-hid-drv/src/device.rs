// SPDX-License-Identifier: Apache-2.0
//! HID-over-I2C device lifecycle: identification, power-on, reset, Precision Touchpad mode
//! and input polling (`#![forbid(unsafe_code)]`).
//!
//! The device's interrupt line is a GPIO this driver cannot use, so completion that would
//! normally be interrupt-driven is polled with bounded retries.

use alloc::{vec, vec::Vec};
use rustic_ui::hid_report::{HidEvdevEvent, HidReportKind, HidReportLayout, HidReportTranslator};

use crate::{
    dw_i2c::{DwI2cController, I2cError, I2cMmio},
    i2c_hid::{
        I2C_HID_DESC_LEN, I2C_HID_OPCODE_RESET, I2C_HID_OPCODE_SET_POWER, I2C_HID_POWER_ON,
        I2C_HID_POWER_SLEEP, I2cHidDescriptor, decode_i2c_hid_input_packet, encode_i2c_hid_command,
        encode_set_feature_report,
    },
};

/// A sleeping device may need up to ~400 us after the first START before it acknowledges.
const WAKE_ATTEMPTS: usize = 3;
const WAKE_DELAY_US: u64 = 500;

/// Settle time Linux and Windows leave between `SET_POWER(ON)` and `RESET`.
const POWER_ON_DELAY_US: u64 = 60_000;
/// Before this, `0x0000` cannot be told apart from "reset has not started yet".
const RESET_MIN_US: u64 = 40_000;
/// The specification allows 5 s, but laptop pads finish within tens of milliseconds and the
/// client is waiting. A device still busy afterwards is caught by the descriptor retries.
const RESET_MAX_US: u64 = 300_000;
const RETRY_DELAY_US: u64 = 10_000;
const COMMAND_ATTEMPTS: usize = 3;
const DESCRIPTOR_ATTEMPTS: usize = 5;

/// Reports read per poll. Devices buffer only a few, and each read occupies the bus.
const MAX_REPORTS_PER_POLL: usize = 4;
/// Largest input packet read, far above any touchpad report.
const MAX_INPUT_BYTES: usize = 512;
/// Fastest useful polling: touchpads report every 7 to 8 ms.
const POLL_INTERVAL_US: u64 = 5_000;
/// Bus faults back off up to this pause so a dead device cannot starve IPC.
const MAX_FAULT_BACKOFF_US: u64 = 1_000_000;
/// Consecutive `TxAbort` / bus errors before triggering full controller + HID recovery
/// (e.g. ASUS `ASUE140D` touchpad entering idle sleep).
const RECOVERY_ERROR_THRESHOLD: u32 = 5;
/// Initial cooldown between recovery sequences (500 ms), doubling exponentially up to 8 s.
const RECOVERY_BASE_COOLDOWN_US: u64 = 500_000;
const RECOVERY_MAX_COOLDOWN_US: u64 = 8_000_000;

/// Reads the 30-byte HID descriptor. `Ok(None)` means the device answered, but not with a
/// HID descriptor at this register.
pub(crate) fn read_descriptor<M: I2cMmio>(
    ctrl: &DwI2cController<M>,
    addr7: u8,
    register: u16,
) -> Result<Option<I2cHidDescriptor>, I2cError> {
    let mut raw = [0u8; I2C_HID_DESC_LEN as usize];
    let mut attempt = 1;
    loop {
        match ctrl.transfer(addr7, &register.to_le_bytes(), &mut raw) {
            Ok(()) => return Ok(I2cHidDescriptor::parse(&raw)),
            Err(e) if e.is_address_nack() && attempt < WAKE_ATTEMPTS => {
                attempt += 1;
                ctrl.delay_us(WAKE_DELAY_US);
            }
            Err(e) => return Err(e),
        }
    }
}

/// A started device that is not yet bound to its controller.
pub struct ProbedDevice {
    addr7: u8,
    desc: I2cHidDescriptor,
    layout: HidReportLayout,
    native_mode: bool,
}

impl ProbedDevice {
    /// Powers on, resets and configures the device described by `desc`.
    pub fn start<M: I2cMmio>(
        ctrl: &DwI2cController<M>,
        addr7: u8,
        desc: I2cHidDescriptor,
    ) -> Result<Self, I2cError> {
        let power_on = encode_i2c_hid_command(
            desc.command_register,
            I2C_HID_OPCODE_SET_POWER,
            I2C_HID_POWER_ON,
        );
        // Some devices refuse either command and work regardless, so only a device that
        // never delivers its report descriptor counts as failed.
        let _ = write_with_retry(ctrl, addr7, &power_on);
        ctrl.delay_us(POWER_ON_DELAY_US);
        let reset = encode_i2c_hid_command(desc.command_register, I2C_HID_OPCODE_RESET, 0);
        if write_with_retry(ctrl, addr7, &reset).is_ok() {
            wait_for_reset(ctrl, addr7);
        }

        let layout = read_layout(ctrl, addr7, &desc)?;
        // Without native mode the device keeps sending mouse reports, which also work.
        let native_mode = layout.is_precision_touchpad()
            && enable_native_mode(ctrl, addr7, &desc, &layout).is_ok_and(|enabled| enabled);
        Ok(Self {
            addr7,
            desc,
            layout,
            native_mode,
        })
    }

    pub fn is_precision_touchpad(&self) -> bool {
        self.layout.is_precision_touchpad()
    }

    /// Puts a device that will not be used back to sleep.
    pub fn sleep<M: I2cMmio>(&self, ctrl: &DwI2cController<M>) {
        send_sleep(ctrl, self.addr7, &self.desc);
    }
}

fn send_sleep<M: I2cMmio>(ctrl: &DwI2cController<M>, addr7: u8, desc: &I2cHidDescriptor) {
    let sleep = encode_i2c_hid_command(
        desc.command_register,
        I2C_HID_OPCODE_SET_POWER,
        I2C_HID_POWER_SLEEP,
    );
    let _ = ctrl.transfer(addr7, &sleep, &mut []);
}

fn write_with_retry<M: I2cMmio>(
    ctrl: &DwI2cController<M>,
    addr7: u8,
    bytes: &[u8],
) -> Result<(), I2cError> {
    let mut attempt = 1;
    loop {
        match ctrl.transfer(addr7, bytes, &mut []) {
            Err(I2cError::TxAbort(_)) if attempt < COMMAND_ATTEMPTS => {
                attempt += 1;
                ctrl.delay_us(RETRY_DELAY_US);
            }
            result => return result,
        }
    }
}

/// Waits until the device answers with the `0x0000` reset sentinel. A resetting device may
/// refuse its address or still deliver an older report.
fn wait_for_reset<M: I2cMmio>(ctrl: &DwI2cController<M>, addr7: u8) {
    let deadline = ctrl.now_us().saturating_add(RESET_MAX_US);
    ctrl.delay_us(RESET_MIN_US);
    while ctrl.now_us() < deadline {
        let mut length = [0u8; 2];
        if ctrl.transfer(addr7, &[], &mut length).is_ok() && length == [0, 0] {
            return;
        }
        ctrl.delay_us(RETRY_DELAY_US);
    }
}

fn read_layout<M: I2cMmio>(
    ctrl: &DwI2cController<M>,
    addr7: u8,
    desc: &I2cHidDescriptor,
) -> Result<HidReportLayout, I2cError> {
    let mut raw = vec![0u8; usize::from(desc.report_desc_length)];
    let mut error = I2cError::NotFound;
    for attempt in 0..DESCRIPTOR_ATTEMPTS {
        if attempt > 0 {
            ctrl.delay_us(RETRY_DELAY_US);
        }
        match ctrl.transfer(addr7, &desc.report_desc_register.to_le_bytes(), &mut raw) {
            Ok(()) => match HidReportLayout::parse(&raw) {
                Some(layout) => return Ok(layout),
                None => error = I2cError::NotFound,
            },
            Err(e) => error = e,
        }
    }
    Err(error)
}

/// Returns `Ok(false)` when the device declares no mode switch.
fn enable_native_mode<M: I2cMmio>(
    ctrl: &DwI2cController<M>,
    addr7: u8,
    desc: &I2cHidDescriptor,
    layout: &HidReportLayout,
) -> Result<bool, I2cError> {
    let reports = layout.precision_mode_reports();
    for report in &reports {
        let write = encode_set_feature_report(desc.command_register, desc.data_register, report);
        write_with_retry(ctrl, addr7, &write)?;
    }
    Ok(!reports.is_empty())
}

/// Active I2C-HID device bound to a DesignWare I2C controller.
pub struct I2cHidDevice<M: I2cMmio> {
    ctrl: DwI2cController<M>,
    addr7: u8,
    desc: I2cHidDescriptor,
    translator: HidReportTranslator,
    precision_mode_writes: Vec<Vec<u8>>,
    native_mode: bool,
    next_poll_us: u64,
    faults: u32,
    consecutive_errors: u32,
    recovery_attempts: u32,
    next_recovery_us: u64,
}

impl<M: I2cMmio> I2cHidDevice<M> {
    pub fn new(ctrl: DwI2cController<M>, probed: ProbedDevice) -> Self {
        let precision_mode_writes = if probed.layout.is_precision_touchpad() {
            probed
                .layout
                .precision_mode_reports()
                .iter()
                .map(|report| {
                    encode_set_feature_report(
                        probed.desc.command_register,
                        probed.desc.data_register,
                        report,
                    )
                })
                .collect()
        } else {
            Vec::new()
        };
        Self {
            ctrl,
            addr7: probed.addr7,
            desc: probed.desc,
            translator: HidReportTranslator::new(probed.layout),
            precision_mode_writes,
            native_mode: probed.native_mode,
            next_poll_us: 0,
            faults: 0,
            consecutive_errors: 0,
            recovery_attempts: 0,
            next_recovery_us: 0,
        }
    }

    pub fn kind(&self) -> HidReportKind {
        self.translator.kind()
    }

    pub fn descriptor(&self) -> I2cHidDescriptor {
        self.desc
    }

    /// Returns `true` if the device accepted Precision Touchpad mode.
    pub fn native_mode(&self) -> bool {
        self.native_mode
    }

    /// Returns `true` while a finger or button is down.
    pub fn is_engaged(&self) -> bool {
        self.translator.is_engaged()
    }

    /// Reads the reports the device has buffered, at most once per poll interval, and
    /// translates them into Linux evdev events.
    pub fn poll_events(&mut self, out: &mut Vec<HidEvdevEvent>) {
        let now_us = self.ctrl.now_us();
        if now_us < self.next_poll_us {
            return;
        }
        self.next_poll_us = now_us.saturating_add(POLL_INTERVAL_US);

        let len = usize::from(self.desc.max_input_length).min(MAX_INPUT_BYTES);
        let mut packet = vec![0u8; len];
        let mut previous = Vec::new();
        for _ in 0..MAX_REPORTS_PER_POLL {
            match self.ctrl.transfer(self.addr7, &[], &mut packet) {
                Ok(()) => self.faults = 0,
                Err(err) => {
                    self.handle_transfer_error(err, out);
                    return;
                }
            }
            let Some(report) = decode_i2c_hid_input_packet(&packet) else {
                if packet.len() >= 2 && packet[0] == 0 && packet[1] == 0 {
                    self.consecutive_errors = 0;
                }
                return;
            };
            self.consecutive_errors = 0;
            self.recovery_attempts = 0;
            self.next_recovery_us = 0;
            // Some devices repeat their last report instead of signalling "empty".
            if self.native_mode && previous == report {
                return;
            }
            let now_ms = self.ctrl.now_us() / 1000;
            self.translator.process_report_at(report, now_ms, out);
            previous.clear();
            previous.extend_from_slice(report);
        }
    }

    fn handle_transfer_error(&mut self, err: I2cError, out: &mut Vec<HidEvdevEvent>) {
        self.consecutive_errors = self.consecutive_errors.saturating_add(1);
        let is_tx_abort = matches!(err, I2cError::TxAbort(_));
        if self.consecutive_errors >= RECOVERY_ERROR_THRESHOLD
            && self.ctrl.now_us() >= self.next_recovery_us
        {
            self.recover_device(out);
            if !is_tx_abort {
                self.back_off(out);
            }
            return;
        }
        if !is_tx_abort {
            self.back_off(out);
        }
    }

    /// Recovers a sleeping or wedged I2C-HID device (such as ASUS `ASUE140D`) by
    /// resetting the DesignWare I2C controller, sending `SET_POWER(ON)` + `RESET`,
    /// and re-enabling Precision Touchpad native mode under exponential cooldown.
    fn recover_device(&mut self, out: &mut Vec<HidEvdevEvent>) {
        self.translator.release_all(out);
        self.consecutive_errors = 0;

        if self.ctrl.reset().is_ok() {
            let power_on = encode_i2c_hid_command(
                self.desc.command_register,
                I2C_HID_OPCODE_SET_POWER,
                I2C_HID_POWER_ON,
            );
            let power_res = write_with_retry(&self.ctrl, self.addr7, &power_on);
            if !matches!(power_res, Err(I2cError::Timeout | I2cError::Unreachable)) {
                self.ctrl.delay_us(POWER_ON_DELAY_US);
                let reset =
                    encode_i2c_hid_command(self.desc.command_register, I2C_HID_OPCODE_RESET, 0);
                if write_with_retry(&self.ctrl, self.addr7, &reset).is_ok() {
                    wait_for_reset(&self.ctrl, self.addr7);
                }
                if !self.precision_mode_writes.is_empty() {
                    let mut enabled = true;
                    for write in &self.precision_mode_writes {
                        if write_with_retry(&self.ctrl, self.addr7, write).is_err() {
                            enabled = false;
                            break;
                        }
                    }
                    self.native_mode = enabled;
                }
            }
        }

        let cooldown = (RECOVERY_BASE_COOLDOWN_US << self.recovery_attempts.min(4))
            .min(RECOVERY_MAX_COOLDOWN_US);
        self.recovery_attempts = self.recovery_attempts.saturating_add(1);
        self.next_recovery_us = self.ctrl.now_us().saturating_add(cooldown);
        self.next_poll_us = self.ctrl.now_us().saturating_add(POLL_INTERVAL_US);
    }

    fn back_off(&mut self, out: &mut Vec<HidEvdevEvent>) {
        self.translator.release_all(out);
        let pause = (POLL_INTERVAL_US << self.faults.min(10)).min(MAX_FAULT_BACKOFF_US);
        self.faults = self.faults.saturating_add(1);
        self.next_poll_us = self.ctrl.now_us().saturating_add(pause);
    }

    pub fn sleep_device(&self) {
        send_sleep(&self.ctrl, self.addr7, &self.desc);
    }
}

#[cfg(test)]
mod tests;
