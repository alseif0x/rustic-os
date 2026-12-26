// SPDX-License-Identifier: Apache-2.0
//! Ring-3 Intel VT-x / VT-d Driver Domain Micro-VM bridge (`M72`).
//!
//! Runs under `#![no_std]` + `#![forbid(unsafe_code)]`, confining proprietary Wi-Fi /
//! Bluetooth PCIe controllers inside a hardware-virtualized VT-x + EPT + VT-d Driver
//! Domain VM (`driver-domain.rpkg`) and bridging control telemetry onto `RBus` `net.wifi_*`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod bt_hci;
pub mod dataplane;
pub mod devices;
pub mod linux_boot;
pub mod protocol;
pub mod virtio_mmio;
pub mod vmm;
