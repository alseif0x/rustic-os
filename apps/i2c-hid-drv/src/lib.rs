// SPDX-License-Identifier: Apache-2.0
//! Isolated Ring-3 Intel LPSS / AMD DesignWare I2C + HID-over-I2C (`PNP0C50`)
//! laptop touchpad and touchscreen driver (`#![forbid(unsafe_code)]`).
//!
//! Exposes the unified 64-byte Input IPC ABI (`INPUT_OP_INFO`/`INPUT_OP_POLL`/
//! `INPUT_OP_EXIT`) consumed directly by `apps/compositor`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod device;
pub mod discovery;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub mod driver;
pub mod dw_i2c;
pub mod event_queue;
#[cfg(test)]
mod fake_bus;
pub mod i2c_hid;

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use driver::run;
