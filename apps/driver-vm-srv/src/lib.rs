// SPDX-License-Identifier: Apache-2.0
//! Ring-3 Intel VT-x / VT-d Driver Domain Micro-VM bridge (`M72`/`M95`).
//!
//! Runs under `#![no_std]` + `#![forbid(unsafe_code)]`, confining proprietary Wi-Fi /
//! Bluetooth PCIe controllers inside a hardware-virtualized VT-x + EPT + VT-d Driver
//! Domain VM (`driver-domain.rpkg`) and bridging control telemetry onto `RBus` `net.wifi_*`.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod acpi_tables;
pub mod apic;
pub mod app_ctrl;
pub mod app_ctrl_mobile;
pub mod blk_ipc;
pub mod bt_hci;
pub mod dataplane;
pub mod dd_ctrl;
pub mod devices;
pub mod guest_mem;
pub mod input_ipc;
pub mod ipc_reply;
pub mod linux_boot;
pub mod mmio_decode;
pub mod net_ipc;
pub mod pci_bus;
pub mod persistent;
pub mod protocol;
pub mod rpc_async;
pub mod rpc_ipc;
pub mod runtime;
pub mod snd_ipc;
pub mod virtio_blk;
pub mod virtio_fs;
pub mod virtio_input;
pub mod virtio_mmio;
pub mod virtio_snd;
pub mod virtio_vsock;
pub mod vmm;
pub mod vmm_passthrough;
