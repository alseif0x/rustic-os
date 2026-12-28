// SPDX-License-Identifier: Apache-2.0
//! Bounded search for the touchpad across every I2C controller (`#![forbid(unsafe_code)]`).
//!
//! Laptops expose several LPSS I2C functions, and an ELAN touchscreen can sit on an earlier
//! one than the touchpad. The search therefore keeps going until it finds a touchpad and
//! uses any other HID device only when there is none.

use alloc::vec::Vec;

use crate::{
    device::{I2cHidDevice, ProbedDevice, read_descriptor},
    dw_i2c::{DwI2cController, I2cError, I2cMmio},
    i2c_hid::{COMMON_HID_DESC_REGS, COMMON_TOUCHPAD_ADDRS},
};

/// Total search time. The supervisor's request is waiting while this runs.
pub const DISCOVERY_BUDGET_US: u64 = 1_500_000;
/// A controller whose bus hangs this often has no usable device behind it.
const MAX_BUS_FAULTS: u32 = 2;

/// Why no device was found, from least to most progress.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiscoveryError {
    /// Every address on every bus was refused.
    NoAnswer,
    /// Transfers never completed: the bus lines are held or not routed to the controller.
    BusHung,
    /// A device answered, but without a HID descriptor or without finishing start-up.
    Rejected,
}

struct Bus<M: I2cMmio> {
    index: usize,
    ctrl: DwI2cController<M>,
    faults: u32,
}

/// Finds the best device and returns it with the index of its controller in `controllers`.
pub fn discover<M: I2cMmio>(
    controllers: Vec<DwI2cController<M>>,
) -> Result<(usize, I2cHidDevice<M>), DiscoveryError> {
    let mut buses: Vec<Bus<M>> = controllers
        .into_iter()
        .enumerate()
        .map(|(index, ctrl)| Bus {
            index,
            ctrl,
            faults: 0,
        })
        .collect();
    let Some(first) = buses.first() else {
        return Err(DiscoveryError::NoAnswer);
    };
    let deadline = first.ctrl.now_us().saturating_add(DISCOVERY_BUDGET_US);
    let mut fallback: Option<(usize, ProbedDevice)> = None;
    let mut error = DiscoveryError::NoAnswer;

    // Address by address over all buses, so the likeliest address is tried everywhere first.
    'search: for &addr7 in COMMON_TOUCHPAD_ADDRS {
        for (position, bus) in buses.iter_mut().enumerate() {
            if bus.faults >= MAX_BUS_FAULTS {
                continue;
            }
            if bus.ctrl.now_us() >= deadline {
                break 'search;
            }
            match probe_address(&bus.ctrl, addr7) {
                Ok(probed) if probed.is_precision_touchpad() => {
                    if let Some((other, unused)) = fallback.take() {
                        unused.sleep(&buses[other].ctrl);
                    }
                    let bus = buses.swap_remove(position);
                    return Ok((bus.index, I2cHidDevice::new(bus.ctrl, probed)));
                }
                Ok(probed) if fallback.is_none() => fallback = Some((position, probed)),
                Ok(probed) => probed.sleep(&bus.ctrl),
                Err(e) if e.is_address_nack() => {}
                Err(I2cError::Timeout | I2cError::Hardware) => {
                    bus.faults += 1;
                    error = error.max(DiscoveryError::BusHung);
                }
                Err(_) => error = DiscoveryError::Rejected,
            }
        }
    }
    let (position, probed) = fallback.ok_or(error)?;
    let bus = buses.swap_remove(position);
    Ok((bus.index, I2cHidDevice::new(bus.ctrl, probed)))
}

/// Identifies and starts the device at `addr7`. An unanswered address costs a single
/// register attempt.
fn probe_address<M: I2cMmio>(
    ctrl: &DwI2cController<M>,
    addr7: u8,
) -> Result<ProbedDevice, I2cError> {
    let mut error = I2cError::NotFound;
    for &register in COMMON_HID_DESC_REGS {
        match read_descriptor(ctrl, addr7, register) {
            Ok(Some(desc)) => return ProbedDevice::start(ctrl, addr7, desc),
            Ok(None) => error = I2cError::NotFound,
            // Data refused after the address was accepted: wrong register, right device.
            Err(e @ I2cError::TxAbort(_)) if !e.is_address_nack() => error = e,
            Err(e) => return Err(e),
        }
    }
    Err(error)
}

#[cfg(test)]
mod tests;
