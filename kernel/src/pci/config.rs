// SPDX-License-Identifier: Apache-2.0
//! Pure PCI device descriptors, BAR sizing decoders, and ECAM addressing math.

use super::{MsiCap, MsixCap, VirtioPciCap};
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Bdf {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BarKind {
    Memory32,
    Memory64,
    Io,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bar {
    pub index: u8,
    pub kind: BarKind,
    pub address: u64,
    pub size: u64,
    pub prefetchable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PciDevice {
    pub bdf: Bdf,
    pub vendor_id: u16,
    pub device_id: u16,
    pub subsys_vendor_id: u16,
    pub subsys_device_id: u16,
    pub class: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub revision: u8,
    pub header_type: u8,
    pub interrupt_line: u8,
    pub interrupt_pin: u8,
    pub bars: [Option<Bar>; 6],
    pub virtio_caps: Vec<VirtioPciCap>,
    pub msix: Option<MsixCap>,
    pub msi: Option<MsiCap>,
}

/// Decodes a 32-bit Memory or I/O BAR from its original register value and the
/// value read back after writing `0xffff_ffff`.
pub fn decode_bar32(index: u8, raw: u32, size_mask: u32) -> Option<Bar> {
    if index >= 6 {
        return None;
    }
    if raw & 1 != 0 {
        let masked = size_mask & 0xffff_fffc;
        if masked == 0 {
            return None;
        }
        let size = if masked & 0xffff_0000 == 0 {
            u64::from((!(masked as u16)).wrapping_add(1))
        } else {
            u64::from((!masked).wrapping_add(1))
        };
        if !size.is_power_of_two() {
            return None;
        }
        return Some(Bar {
            index,
            kind: BarKind::Io,
            address: u64::from(raw & 0xffff_fffc),
            size,
            prefetchable: false,
        });
    }
    let mem_type = (raw >> 1) & 0b11;
    if mem_type != 0b00 {
        return None;
    }
    let masked = size_mask & 0xffff_fff0;
    if masked == 0 {
        return None;
    }
    let size = u64::from((!masked).wrapping_add(1));
    if !size.is_power_of_two() {
        return None;
    }
    Some(Bar {
        index,
        kind: BarKind::Memory32,
        address: u64::from(raw & 0xffff_fff0),
        size,
        prefetchable: raw & (1 << 3) != 0,
    })
}

/// Decodes a 64-bit Memory BAR occupying slots `index` and `index + 1`.
pub fn decode_bar64(
    index: u8,
    raw_low: u32,
    raw_high: u32,
    mask_low: u32,
    mask_high: u32,
) -> Option<Bar> {
    if index >= 5 || raw_low & 1 != 0 || ((raw_low >> 1) & 0b11) != 0b10 {
        return None;
    }
    let masked = (u64::from(mask_high) << 32) | u64::from(mask_low & 0xffff_fff0);
    if masked == 0 {
        return None;
    }
    let size = (!masked).wrapping_add(1);
    if !size.is_power_of_two() {
        return None;
    }
    let address = (u64::from(raw_high) << 32) | u64::from(raw_low & 0xffff_fff0);
    Some(Bar {
        index,
        kind: BarKind::Memory64,
        address,
        size,
        prefetchable: raw_low & (1 << 3) != 0,
    })
}

/// Computes the physical base address of a 1 MiB ECAM window for `bus`.
/// Per PCI Firmware Spec 3.0+, MCFG `base_address` corresponds to bus 0.
pub const fn ecam_bus_address(base_address: u64, bus: u8) -> Option<u64> {
    base_address.checked_add((bus as u64) << 20)
}

/// Computes the byte offset within a single bus's 1 MiB ECAM window.
pub const fn ecam_offset(device: u8, function: u8, register: u16) -> Option<u64> {
    if device >= 32 || function >= 8 || register >= 4096 {
        return None;
    }
    Some(((device as u64) << 15) | ((function as u64) << 12) | (register as u64))
}
