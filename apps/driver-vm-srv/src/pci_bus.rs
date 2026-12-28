// SPDX-License-Identifier: Apache-2.0
//! Multi-device Virtual PCIe Bus (`00:00.0` Host Bridge + up to 6 passthrough endpoints
//! on `00:02.0..00:07.0`) with 32/64-bit BAR sizing, PM/MSI/PCIe capabilities, live MSI
//! vector capture, and unified Type-1 PIO + PCIe ECAM MMIO config space (`M95`).

use alloc::vec::Vec;

pub use crate::acpi_tables::PCI_ECAM_BASE;

/// 1 MiB PCIe ECAM window covering Segment 0, Bus 0 (`32 devices * 8 functions * 4 KiB`).
pub const PCI_ECAM_SIZE: u64 = 0x0010_0000;
/// First virtual PCIe device slot allocated to passthrough devices (`00:02.0`).
pub const FIRST_PASSTHROUGH_SLOT: u8 = 2;
/// Last virtual PCIe device slot allocated to passthrough devices (`00:07.0`).
pub const LAST_PASSTHROUGH_SLOT: u8 = 7;
/// Maximum passthrough devices on the virtual PCIe root bus (`slots 2..=7`).
pub const MAX_PASSTHROUGH_SLOTS: usize = 6;

/// PCI Capability Linked List offsets advertised by every [`VirtualPciDevice`].
pub const CAP_PTR_PM: u8 = 0x40;
pub const CAP_PTR_MSI: u8 = 0x50;
pub const CAP_PTR_PCIE: u8 = 0x70;

const PCI_STATUS_CAP_LIST: u16 = 1 << 4;
const MSI_CTRL_ENABLE: u16 = 1 << 0;
const MSI_CTRL_64BIT: u16 = 1 << 7;

/// Descriptor for one 32-bit or 64-bit Memory BAR on a [`VirtualPciDevice`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtualPciBar {
    pub base_gpa: u64,
    pub size: u64,
    pub is_64bit: bool,
    pub prefetchable: bool,
}

/// Live MSI configuration change recorded when the guest enables, disables, or re-targets
/// a passthrough device's 64-bit MSI capability (`0x50..0x60`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsiConfigUpdate {
    pub slot: u8,
    pub enabled: bool,
    pub vector: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BarState {
    base: u64,
    mask: u64,
    prefetchable: bool,
    sizing_lo: bool,
    sizing_hi: bool,
}

impl BarState {
    fn new(base_gpa: u64, size: u64, is_64bit: bool, prefetchable: bool) -> Self {
        let max_size = if is_64bit { 1u64 << 40 } else { 1u64 << 30 };
        let pow2 = size.clamp(4096, max_size).next_power_of_two();
        let mask = !(pow2 - 1);
        let base = if is_64bit {
            base_gpa & mask
        } else {
            u64::from((base_gpa as u32) & (mask as u32) & !0xF)
        };
        Self {
            base,
            mask,
            prefetchable,
            sizing_lo: false,
            sizing_hi: false,
        }
    }

    const fn flags(&self, is_64bit: bool) -> u32 {
        (if is_64bit { 0x4 } else { 0x0 }) | (if self.prefetchable { 0x8 } else { 0x0 })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum BarSlot {
    #[default]
    Empty,
    Mem32(BarState),
    Mem64Lo(BarState),
    Mem64Hi(u8),
}

/// Virtual PCIe Endpoint exposed on Bus 0 slot `00:02.0..00:07.0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VirtualPciDevice {
    pub slot: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub subsys_vendor_id: u16,
    pub subsys_device_id: u16,
    pub class: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub revision: u8,
    pub irq_line: u8,
    pub irq_pin: u8,
    command: u16,
    bars: [BarSlot; 6],
    pm_csr: u16,
    msi_ctrl: u16,
    msi_addr_lo: u32,
    msi_addr_hi: u32,
    msi_data: u16,
    pcie_dev_ctrl: u16,
}

impl VirtualPciDevice {
    /// Creates a new virtual PCIe endpoint on `slot` (`2..=7`) with standard capabilities
    /// (`PM @ 0x40`, `64-bit MSI @ 0x50`, `PCIe Endpoint @ 0x70`).
    pub fn new(slot: u8, vendor_id: u16, device_id: u16) -> Self {
        Self {
            slot,
            vendor_id,
            device_id,
            subsys_vendor_id: vendor_id,
            subsys_device_id: device_id,
            class: 0x02,
            subclass: 0x80,
            prog_if: 0,
            revision: 0,
            irq_line: 11,
            irq_pin: 1,
            command: 0x0006, // Memory Space | Bus Master
            bars: [BarSlot::Empty; 6],
            pm_csr: 0x0008, // D0, No_Soft_Reset
            msi_ctrl: MSI_CTRL_64BIT,
            msi_addr_lo: 0,
            msi_addr_hi: 0,
            msi_data: 0,
            pcie_dev_ctrl: 0,
        }
    }

    pub const fn with_subsys(mut self, subsys_vendor_id: u16, subsys_device_id: u16) -> Self {
        self.subsys_vendor_id = subsys_vendor_id;
        self.subsys_device_id = subsys_device_id;
        self
    }

    pub const fn with_class(mut self, class: u8, subclass: u8, prog_if: u8, revision: u8) -> Self {
        self.class = class;
        self.subclass = subclass;
        self.prog_if = prog_if;
        self.revision = revision;
        self
    }

    pub const fn with_irq(mut self, irq_line: u8, irq_pin: u8) -> Self {
        self.irq_line = irq_line;
        self.irq_pin = irq_pin;
        self
    }

    /// Configures BAR slot `index` (`0..6`; `0..5` for 64-bit BARs).
    pub fn set_bar(&mut self, index: usize, bar: VirtualPciBar) -> bool {
        if index >= 6 || bar.size == 0 {
            return false;
        }
        if matches!(self.bars[index], BarSlot::Mem64Hi(_)) {
            return false;
        }
        if bar.is_64bit {
            if index + 1 >= 6 || !matches!(self.bars[index + 1], BarSlot::Empty) {
                return false;
            }
            let st = BarState::new(bar.base_gpa, bar.size, true, bar.prefetchable);
            self.bars[index] = BarSlot::Mem64Lo(st);
            self.bars[index + 1] = BarSlot::Mem64Hi(index as u8);
        } else {
            let st = BarState::new(bar.base_gpa, bar.size, false, bar.prefetchable);
            self.bars[index] = BarSlot::Mem32(st);
        }
        true
    }

    /// Returns the current programmed 64-bit base GPA of BAR `index`, if present.
    pub fn bar_base(&self, index: usize) -> Option<u64> {
        match self.bars.get(index)? {
            BarSlot::Mem32(st) | BarSlot::Mem64Lo(st) => Some(st.base),
            BarSlot::Empty | BarSlot::Mem64Hi(_) => None,
        }
    }

    /// Returns whether MSI is currently enabled (`MsgCtrl bit 0 == 1`).
    pub const fn msi_enabled(&self) -> bool {
        (self.msi_ctrl & MSI_CTRL_ENABLE) != 0
    }

    /// Returns the current 64-bit MSI address (`MsgAddrHi:MsgAddrLo`).
    pub const fn msi_address(&self) -> u64 {
        (self.msi_addr_hi as u64) << 32 | (self.msi_addr_lo as u64)
    }

    /// Returns the low 8-bit MSI interrupt vector (`MsgData & 0xFF`).
    pub const fn msi_vector(&self) -> u8 {
        (self.msi_data & 0xFF) as u8
    }

    fn read_bar(&self, idx: usize, backing: bool) -> u32 {
        match self.bars[idx] {
            BarSlot::Empty => 0,
            BarSlot::Mem32(st) => {
                let raw = if !backing && st.sizing_lo {
                    st.mask as u32
                } else {
                    st.base as u32
                };
                (raw & !0xF) | st.flags(false)
            }
            BarSlot::Mem64Lo(st) => {
                let raw = if !backing && st.sizing_lo {
                    st.mask as u32
                } else {
                    st.base as u32
                };
                (raw & !0xF) | st.flags(true)
            }
            BarSlot::Mem64Hi(owner) => match self.bars[usize::from(owner)] {
                BarSlot::Mem64Lo(st) => {
                    if !backing && st.sizing_hi {
                        (st.mask >> 32) as u32
                    } else {
                        (st.base >> 32) as u32
                    }
                }
                _ => 0,
            },
        }
    }

    fn write_bar(&mut self, idx: usize, val: u32) {
        match self.bars[idx] {
            BarSlot::Empty => {}
            BarSlot::Mem32(ref mut st) => {
                if (val & !0xF) == 0xFFFF_FFF0 {
                    st.sizing_lo = true;
                } else {
                    st.sizing_lo = false;
                    st.base = u64::from(val & (st.mask as u32) & !0xF);
                }
            }
            BarSlot::Mem64Lo(ref mut st) => {
                if (val & !0xF) == 0xFFFF_FFF0 {
                    st.sizing_lo = true;
                } else {
                    st.sizing_lo = false;
                    let lo = u64::from(val & (st.mask as u32) & !0xF);
                    st.base = (st.base & 0xFFFF_FFFF_0000_0000) | lo;
                }
            }
            BarSlot::Mem64Hi(owner) => {
                if let BarSlot::Mem64Lo(ref mut st) = self.bars[usize::from(owner)] {
                    if val == 0xFFFF_FFFF {
                        st.sizing_hi = true;
                    } else {
                        st.sizing_hi = false;
                        let hi = u64::from(val & ((st.mask >> 32) as u32));
                        st.base = (st.base & 0x0000_0000_FFFF_FFFF) | (hi << 32);
                    }
                }
            }
        }
    }

    fn read32(&self, reg: u16, backing: bool) -> u32 {
        match reg {
            0x000 => (u32::from(self.device_id) << 16) | u32::from(self.vendor_id),
            0x004 => (u32::from(PCI_STATUS_CAP_LIST) << 16) | u32::from(self.command),
            0x008 => {
                (u32::from(self.class) << 24)
                    | (u32::from(self.subclass) << 16)
                    | (u32::from(self.prog_if) << 8)
                    | u32::from(self.revision)
            }
            0x00C => 0x0000_0000, // Header Type 0x00 (single-function endpoint)
            0x010..=0x024 => self.read_bar(((reg - 0x010) >> 2) as usize, backing),
            0x02C => (u32::from(self.subsys_device_id) << 16) | u32::from(self.subsys_vendor_id),
            0x034 => u32::from(CAP_PTR_PM),
            0x03C => (u32::from(self.irq_pin) << 8) | u32::from(self.irq_line),
            // 0x40: Power Management Capability (ID=0x01, Next=0x50, Version=3)
            0x040 => (0x0003u32 << 16) | (u32::from(CAP_PTR_MSI) << 8) | 0x01,
            0x044 => u32::from(self.pm_csr),
            // 0x50: 64-bit MSI Capability (ID=0x05, Next=0x70)
            0x050 => (u32::from(self.msi_ctrl) << 16) | (u32::from(CAP_PTR_PCIE) << 8) | 0x05,
            0x054 => self.msi_addr_lo,
            0x058 => self.msi_addr_hi,
            0x05C => u32::from(self.msi_data),
            // 0x70: PCIe Express Capability (ID=0x10, Next=0x00, v2 Endpoint)
            0x070 => (0x0002u32 << 16) | 0x0010,
            0x074 => 0x0000_0000,
            0x078 => u32::from(self.pcie_dev_ctrl),
            0x07C => 0x0000_0011, // Link Capabilities: Gen1 x1
            0x080 => 0x0011_0000, // Link Status: Gen1 x1
            // Extended PCIe config space (0x100..=0xFFC): clean null terminator
            _ => 0x0000_0000,
        }
    }

    fn write32(&mut self, reg: u16, val: u32, byte_off: u16, size: u8) -> Option<MsiConfigUpdate> {
        match reg {
            0x004 => self.command = (val & 0xFFFF) as u16,
            0x010..=0x024 => self.write_bar(((reg - 0x010) >> 2) as usize, val),
            0x03C => self.irq_line = (val & 0xFF) as u8,
            0x044 => self.pm_csr = ((val & 0x0003) as u16) | 0x0008,
            0x050 => {
                if byte_off + u16::from(size) > 2 {
                    let was_enabled = self.msi_enabled();
                    let next_ctrl = (((val >> 16) as u16) & 0x0071) | MSI_CTRL_64BIT;
                    self.msi_ctrl = next_ctrl;
                    let now_enabled = self.msi_enabled();
                    if now_enabled || was_enabled {
                        return Some(MsiConfigUpdate {
                            slot: self.slot,
                            enabled: now_enabled,
                            vector: self.msi_vector(),
                        });
                    }
                }
            }
            0x054 => self.msi_addr_lo = val & !0x3,
            0x058 => self.msi_addr_hi = val,
            0x05C => {
                let next_data = (val & 0xFFFF) as u16;
                let changed = next_data != self.msi_data;
                self.msi_data = next_data;
                if changed && self.msi_enabled() {
                    return Some(MsiConfigUpdate {
                        slot: self.slot,
                        enabled: true,
                        vector: self.msi_vector(),
                    });
                }
            }
            0x078 => self.pcie_dev_ctrl = (val & 0xFFFF) as u16,
            _ => {}
        }
        None
    }
}

/// Multi-device virtual PCIe Root Bus serving both legacy Type-1 (`0xCF8`/`0xCFC`)
/// and PCIe ECAM (`0xB000_0000..0xB010_0000`) configuration accesses.
#[derive(Clone, Debug, Default)]
pub struct VirtualPciBus {
    slots: [Option<VirtualPciDevice>; MAX_PASSTHROUGH_SLOTS],
    msi_updates: Vec<MsiConfigUpdate>,
}

impl VirtualPciBus {
    /// Creates an empty root bus with `00:00.0` Intel 440FX Host Bridge (`8086:1237`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts `dev` into its assigned slot (`2..=7`). Returns `false` if the slot is
    /// out of range or already occupied.
    pub fn add_device(&mut self, dev: VirtualPciDevice) -> bool {
        let Some(idx) = slot_index(dev.slot) else {
            return false;
        };
        if self.slots[idx].is_some() {
            return false;
        }
        self.slots[idx] = Some(dev);
        true
    }

    /// Returns a reference to the device installed at `slot` (`2..=7`), if any.
    pub fn device(&self, slot: u8) -> Option<&VirtualPciDevice> {
        self.slots.get(slot_index(slot)?)?.as_ref()
    }

    /// Drains all pending MSI enable/disable/retarget updates recorded since the last poll.
    pub fn take_msi_updates(&mut self) -> Vec<MsiConfigUpdate> {
        core::mem::take(&mut self.msi_updates)
    }

    /// Reads 1, 2, or 4 bytes from PCI configuration space `(bus, dev, func, offset)`.
    pub fn cfg_read(&self, bus: u8, dev: u8, func: u8, offset: u16, size: u8) -> u32 {
        let reg = offset & 0xFFC;
        let byte_off = offset & 3;
        let dword = self.read32_internal(bus, dev, func, reg, false);
        let shifted = dword >> (u32::from(byte_off) * 8);
        match size {
            1 => shifted & 0xFF,
            2 => shifted & 0xFFFF,
            _ => shifted,
        }
    }

    /// Writes 1, 2, or 4 bytes to PCI configuration space `(bus, dev, func, offset)`.
    pub fn cfg_write(&mut self, bus: u8, dev: u8, func: u8, offset: u16, size: u8, val: u32) {
        if bus != 0 || func != 0 {
            return;
        }
        let Some(idx) = slot_index(dev) else {
            return;
        };
        let Some(device) = self.slots[idx].as_mut() else {
            return;
        };
        let reg = offset & 0xFFC;
        let byte_off = offset & 3;
        let sz = size.clamp(1, 4);
        let shift = u32::from(byte_off) * 8;
        let mask: u32 = match sz {
            1 => 0xFF,
            2 => 0xFFFF,
            _ => 0xFFFF_FFFF,
        };
        let field_mask = mask.wrapping_shl(shift);
        let old = device.read32(reg, true);
        let next = (old & !field_mask) | ((val & mask).wrapping_shl(shift));
        if let Some(upd) = device.write32(reg, next, byte_off, sz) {
            self.msi_updates.push(upd);
        }
    }

    /// Services a PCIe ECAM MMIO read in `0xB000_0000..0xB010_0000`.
    pub fn ecam_read(&self, gpa: u64, size: u8) -> Option<u32> {
        let (bus, dev, func, offset) = decode_ecam_gpa(gpa)?;
        Some(self.cfg_read(bus, dev, func, offset, size))
    }

    /// Services a PCIe ECAM MMIO write in `0xB000_0000..0xB010_0000`.
    pub fn ecam_write(&mut self, gpa: u64, size: u8, val: u32) -> bool {
        let Some((bus, dev, func, offset)) = decode_ecam_gpa(gpa) else {
            return false;
        };
        self.cfg_write(bus, dev, func, offset, size, val);
        true
    }

    fn read32_internal(&self, bus: u8, dev: u8, func: u8, reg: u16, backing: bool) -> u32 {
        if bus != 0 || func != 0 {
            return 0xFFFF_FFFF;
        }
        if dev == 0 {
            return host_bridge_read32(reg);
        }
        let Some(idx) = slot_index(dev) else {
            return 0xFFFF_FFFF;
        };
        match &self.slots[idx] {
            Some(device) => device.read32(reg, backing),
            None => 0xFFFF_FFFF,
        }
    }
}

const fn slot_index(slot: u8) -> Option<usize> {
    if slot >= FIRST_PASSTHROUGH_SLOT && slot <= LAST_PASSTHROUGH_SLOT {
        Some((slot - FIRST_PASSTHROUGH_SLOT) as usize)
    } else {
        None
    }
}

const fn decode_ecam_gpa(gpa: u64) -> Option<(u8, u8, u8, u16)> {
    let Some(rel) = gpa.checked_sub(PCI_ECAM_BASE) else {
        return None;
    };
    if rel >= PCI_ECAM_SIZE {
        return None;
    }
    let bus = ((rel >> 20) & 0xFF) as u8;
    let dev = ((rel >> 15) & 0x1F) as u8;
    let func = ((rel >> 12) & 0x07) as u8;
    let offset = (rel & 0xFFF) as u16;
    Some((bus, dev, func, offset))
}

const fn host_bridge_read32(reg: u16) -> u32 {
    match reg {
        0x000 => (0x1237u32 << 16) | 0x8086,
        0x004 => 0x0000_0006,
        0x008 => 0x0600_0000,
        0x00C => 0x0000_0000,
        0x02C => (0x1237u32 << 16) | 0x8086,
        _ => 0x0000_0000,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ecam_addr(bus: u8, dev: u8, func: u8, offset: u16) -> u64 {
        PCI_ECAM_BASE
            + (u64::from(bus) << 20)
            + (u64::from(dev) << 15)
            + (u64::from(func) << 12)
            + u64::from(offset)
    }

    #[test]
    fn multi_slot_enumeration_64bit_bar_sizing_and_ecam_type1_parity() {
        let mut bus = VirtualPciBus::new();

        // Slot 2: Intel AX211 Wi-Fi with 64-bit prefetchable BAR0 (64 KiB) + 32-bit BAR2 (16 KiB)
        let mut wifi = VirtualPciDevice::new(2, 0x8086, 0x51F0)
            .with_subsys(0x8086, 0x0094)
            .with_class(0x02, 0x80, 0x00, 0x01)
            .with_irq(11, 1);
        assert!(wifi.set_bar(
            0,
            VirtualPciBar {
                base_gpa: 0x0000_0002_FE00_0000,
                size: 64 * 1024,
                is_64bit: true,
                prefetchable: true,
            }
        ));
        // Slot 1 is occupied by BAR0's high 32 bits -> rejected!
        assert!(!wifi.set_bar(
            1,
            VirtualPciBar {
                base_gpa: 0xFE10_0000,
                size: 4096,
                is_64bit: false,
                prefetchable: false,
            }
        ));
        assert!(wifi.set_bar(
            2,
            VirtualPciBar {
                base_gpa: 0xFE20_0000,
                size: 16 * 1024,
                is_64bit: false,
                prefetchable: false,
            }
        ));
        assert!(bus.add_device(wifi));

        // Slot 7: Second passthrough device (USB Bluetooth / companion controller)
        let mut bt = VirtualPciDevice::new(7, 0x8086, 0x51ED)
            .with_class(0x0C, 0x03, 0x30, 0x01)
            .with_irq(10, 2);
        assert!(bt.set_bar(
            0,
            VirtualPciBar {
                base_gpa: 0xFE30_0000,
                size: 64 * 1024,
                is_64bit: false,
                prefetchable: false,
            }
        ));
        assert!(bus.add_device(bt));

        // Out-of-range slot 1 or 8 rejected, duplicate slot 2 rejected.
        assert!(!bus.add_device(VirtualPciDevice::new(1, 0x1234, 0x5678)));
        assert!(!bus.add_device(VirtualPciDevice::new(8, 0x1234, 0x5678)));
        assert!(!bus.add_device(VirtualPciDevice::new(2, 0x1234, 0x5678)));

        // Verify Type-1 vs ECAM parity for Host Bridge, Slot 2, Slot 7, and empty Slot 3.
        for (dev, off) in [
            (0u8, 0x00u16),
            (0, 0x08),
            (2, 0x00),
            (2, 0x04),
            (2, 0x08),
            (2, 0x10),
            (2, 0x14),
            (2, 0x18),
            (2, 0x2C),
            (2, 0x34),
            (3, 0x00),
            (7, 0x00),
            (7, 0x08),
        ] {
            assert_eq!(
                bus.cfg_read(0, dev, 0, off, 4),
                bus.ecam_read(ecam_addr(0, dev, 0, off), 4).unwrap()
            );
        }

        // Check real class/subsys fields on Slot 2.
        assert_eq!(bus.cfg_read(0, 2, 0, 0x08, 4), 0x0280_0001);
        assert_eq!(bus.cfg_read(0, 2, 0, 0x2C, 4), 0x0094_8086);

        // 64-bit prefetchable BAR0 initial value has type=0b10 (0x4) | prefetchable (0x8) = 0xC.
        assert_eq!(bus.cfg_read(0, 2, 0, 0x10, 4), 0xFE00_000C);
        assert_eq!(bus.cfg_read(0, 2, 0, 0x14, 4), 0x0000_0002);

        // 64-bit BAR0 sizing probe via ECAM.
        assert!(bus.ecam_write(ecam_addr(0, 2, 0, 0x10), 4, 0xFFFF_FFFF));
        assert!(bus.ecam_write(ecam_addr(0, 2, 0, 0x14), 4, 0xFFFF_FFFF));
        assert_eq!(
            bus.ecam_read(ecam_addr(0, 2, 0, 0x10), 4),
            Some(0xFFFF_000C)
        );
        assert_eq!(
            bus.ecam_read(ecam_addr(0, 2, 0, 0x14), 4),
            Some(0xFFFF_FFFF)
        );

        // Restore 64-bit BAR0 GPA at 0x0000_0003_FE00_0000 via Type-1.
        bus.cfg_write(0, 2, 0, 0x10, 4, 0xFE00_0000);
        bus.cfg_write(0, 2, 0, 0x14, 4, 0x0000_0003);
        assert_eq!(
            bus.device(2).unwrap().bar_base(0),
            Some(0x0000_0003_FE00_0000)
        );
        assert_eq!(
            bus.ecam_read(ecam_addr(0, 2, 0, 0x10), 4),
            Some(0xFE00_000C)
        );
        assert_eq!(
            bus.ecam_read(ecam_addr(0, 2, 0, 0x14), 4),
            Some(0x0000_0003)
        );
    }

    #[test]
    fn pci_capability_list_walk_and_live_msi_enable_capture() {
        let mut bus = VirtualPciBus::new();
        assert!(bus.add_device(VirtualPciDevice::new(2, 0x8086, 0x2725)));

        // Status bit 4 (Capabilities List) is set; CapPtr = 0x40.
        let status = bus.cfg_read(0, 2, 0, 0x06, 2);
        assert_ne!(status & u32::from(PCI_STATUS_CAP_LIST), 0);

        // Walk linked list: 0x40 (PM 0x01) -> 0x50 (MSI 0x05) -> 0x70 (PCIe 0x10) -> 0x00.
        let mut ptr = bus.cfg_read(0, 2, 0, 0x34, 1) as u16;
        let mut caps = Vec::new();
        while ptr != 0 {
            let id = bus.cfg_read(0, 2, 0, ptr, 1) as u8;
            let next = bus.cfg_read(0, 2, 0, ptr + 1, 1) as u16;
            caps.push((ptr as u8, id));
            ptr = next;
        }
        assert_eq!(caps, [(0x40, 0x01), (0x50, 0x05), (0x70, 0x10)]);

        // MSI capability advertises 64-bit address capable (bit 7 = 1).
        let msi_ctrl = bus.cfg_read(0, 2, 0, 0x52, 2);
        assert_eq!(msi_ctrl, 0x0080);

        // Program 64-bit MSI address + data vector 0x41, then enable via 16-bit ECAM write.
        assert!(bus.ecam_write(ecam_addr(0, 2, 0, 0x54), 4, 0xFEE0_0000));
        assert!(bus.ecam_write(ecam_addr(0, 2, 0, 0x58), 4, 0x0000_0000));
        assert!(bus.ecam_write(ecam_addr(0, 2, 0, 0x5C), 2, 0x4041));
        assert!(bus.take_msi_updates().is_empty());

        assert!(bus.ecam_write(ecam_addr(0, 2, 0, 0x52), 2, 0x0081));
        assert_eq!(
            bus.take_msi_updates(),
            [MsiConfigUpdate {
                slot: 2,
                enabled: true,
                vector: 0x41,
            }]
        );
        assert_eq!(bus.device(2).unwrap().msi_address(), 0xFEE0_0000);

        // Retargeting vector while enabled emits another live update.
        bus.cfg_write(0, 2, 0, 0x5C, 2, 0x4052);
        assert_eq!(
            bus.take_msi_updates(),
            [MsiConfigUpdate {
                slot: 2,
                enabled: true,
                vector: 0x52,
            }]
        );

        // Disabling MSI emits enabled=false update.
        bus.cfg_write(0, 2, 0, 0x52, 2, 0x0080);
        assert_eq!(
            bus.take_msi_updates(),
            [MsiConfigUpdate {
                slot: 2,
                enabled: false,
                vector: 0x52,
            }]
        );
    }
}
