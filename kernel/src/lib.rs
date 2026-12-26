// SPDX-License-Identifier: Apache-2.0
//! Freestanding kernel mechanisms, independent of firmware and host tooling.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod acpi;
pub mod block;
pub mod boot;
mod handles;
pub mod hw;
pub mod ipc;
pub mod klog;
pub mod memory;
pub mod pci;
pub mod process;
pub mod sync;
pub mod time;
pub mod vm;
