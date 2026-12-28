// SPDX-License-Identifier: Apache-2.0
//! Pure PCI / PCIe configuration space, BAR, and capability decoders.
//!
//! Operates purely on decoded register values and reader closures with zero
//! `unsafe` code; ECAM MMIO and legacy port I/O live in `arch::x86_64::pcie`.

mod assign;
mod caps;
mod config;

pub use assign::{PhysRange, place_bar};
pub use caps::{
    CAP_ID_MSI, CAP_ID_MSIX, CAP_ID_POWER_MANAGEMENT, CAP_ID_VENDOR, MAX_CAPABILITIES, MsiCap,
    MsixCap, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG, VIRTIO_PCI_CAP_ISR_CFG,
    VIRTIO_PCI_CAP_NOTIFY_CFG, VIRTIO_PCI_CAP_PCI_CFG, VIRTIO_VENDOR_ID, VirtioPciCap,
    find_capability, walk_capabilities,
};
pub use config::{
    Bar, BarKind, Bdf, PciDevice, decode_bar32, decode_bar64, ecam_bus_address, ecam_offset,
};
