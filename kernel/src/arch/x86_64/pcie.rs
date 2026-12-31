// SPDX-License-Identifier: Apache-2.0
//! PCIe ECAM (via ACPI `MCFG`) and legacy `0xCF8`/`0xCFC` bus enumeration.
//!
//! Maps ECAM bus windows lazily (1 MiB / 256 pages per actually-discovered bus)
//! into the uncached kernel MMIO window and falls back cleanly to legacy PCI
//! configuration ports if `MCFG` is absent. BAR sizing only runs on non-bridge
//! Type-0 endpoints under `IF=0` while temporarily masking I/O and memory decode.

use super::{apic, interrupts::Mask, io, memory::Memory};
use alloc::vec::Vec;
use rustic_kernel::{
    acpi::McfgEntry,
    memory::PAGE_SIZE,
    pci::{
        Bar, BarKind, Bdf, CAP_ID_POWER_MANAGEMENT, PciDevice, PhysRange, VIRTIO_VENDOR_ID,
        decode_bar32, decode_bar64, ecam_bus_address, ecam_offset, find_capability, place_bar,
        walk_capabilities,
    },
};

const ECAM_BUS_PAGES: u64 = 256;
const CONFIG_ADDRESS_PORT: u16 = 0x0cf8;
const CONFIG_DATA_PORT: u16 = 0x0cfc;
const PCI_CMD_MEMORY_SPACE: u16 = 1 << 1;
const PCI_CMD_BUS_MASTER: u16 = 1 << 2;
const PCI_CMD_INTX_DISABLE: u16 = 1 << 10;
const CAP_ID_PCIE: u8 = 0x10;
const PCIE_DEVCAP_FLR: u32 = 1 << 28;
const PCIE_DEVCTL_INITIATE_FLR: u16 = 1 << 15;
const PCIE_DEVSTA_TRANS_PENDING: u16 = 1 << 5;
const FLR_TIMEOUT_MS: u64 = 100;
const FLR_RECOVERY_MS: u64 = 100;
const FLR_CRS_POLL_MS: u64 = 1_000;
const FLR_FALLBACK_SPINS: usize = 5_000_000;
const PMCSR_STATE_MASK: u16 = 0b11;
/// Write-1-to-clear: must be written as zero to leave a pending wake event alone.
const PMCSR_PME_STATUS: u16 = 1 << 15;
const D3_RECOVERY_MS: u64 = 10;
const PCI_CLASS_BRIDGE: u8 = 0x06;
const PCI_SUBCLASS_HOST_BRIDGE: u8 = 0x00;

enum BusAccess {
    Ecam { bus_va: u64 },
    Legacy { bus: u8 },
}

fn legacy_address(bus: u8, device: u8, function: u8, offset: u16) -> u32 {
    0x8000_0000
        | (u32::from(bus) << 16)
        | (u32::from(device & 0x1f) << 11)
        | (u32::from(function & 0x07) << 8)
        | u32::from(offset & 0xfc)
}

impl BusAccess {
    fn read_u32(&self, device: u8, function: u8, offset: u16) -> u32 {
        if !offset.is_multiple_of(4) {
            return u32::MAX;
        }
        match *self {
            Self::Ecam { bus_va } => {
                let Some(rel) = ecam_offset(device, function, offset) else {
                    return u32::MAX;
                };
                let ptr = (bus_va + rel) as *const u32;
                // SAFETY: `bus_va` is a 1 MiB uncached kernel MMIO mapping of this
                // bus's ECAM space and `rel` is 4-byte aligned within `[0, 1 MiB)`.
                // Volatile scalar load avoids creating Rust references to MMIO.
                unsafe { ptr.read_volatile() }
            }
            Self::Legacy { bus } => {
                if offset >= 256 || device >= 32 || function >= 8 {
                    return u32::MAX;
                }
                let _mask = Mask::acquire();
                let addr = legacy_address(bus, device, function, offset);
                // SAFETY: Ring 0 with IF=0 (`Mask` held); single-CPU boot enumeration
                // owns PCI configuration ports `0xCF8`/`0xCFC` exclusively.
                unsafe {
                    io::write_u32(CONFIG_ADDRESS_PORT, addr);
                    io::read_u32(CONFIG_DATA_PORT)
                }
            }
        }
    }

    fn write_u32(&self, device: u8, function: u8, offset: u16, value: u32) {
        if !offset.is_multiple_of(4) {
            return;
        }
        match *self {
            Self::Ecam { bus_va } => {
                let Some(rel) = ecam_offset(device, function, offset) else {
                    return;
                };
                let ptr = (bus_va + rel) as *mut u32;
                // SAFETY: `bus_va` is a 1 MiB uncached writable ECAM mapping and `rel`
                // is 4-byte aligned within `[0, 1 MiB)`. Caller owns BAR probing under IF=0.
                unsafe { ptr.write_volatile(value) }
            }
            Self::Legacy { bus } => {
                if offset >= 256 || device >= 32 || function >= 8 {
                    return;
                }
                let _mask = Mask::acquire();
                let addr = legacy_address(bus, device, function, offset);
                // SAFETY: Ring 0 with IF=0 (`Mask` held); exclusive PCI config port owner.
                unsafe {
                    io::write_u32(CONFIG_ADDRESS_PORT, addr);
                    io::write_u32(CONFIG_DATA_PORT, value);
                }
            }
        }
    }

    fn read_u16(&self, device: u8, function: u8, offset: u16) -> u16 {
        if !offset.is_multiple_of(2) {
            return u16::MAX;
        }
        match *self {
            Self::Ecam { bus_va } => {
                let Some(rel) = ecam_offset(device, function, offset) else {
                    return u16::MAX;
                };
                let ptr = (bus_va + rel) as *const u16;
                // SAFETY: `bus_va` is a 1 MiB uncached ECAM mapping and `rel` is 2-byte
                // aligned within `[0, 1 MiB)`. Volatile scalar load creates no references.
                unsafe { ptr.read_volatile() }
            }
            Self::Legacy { .. } => {
                let dword = self.read_u32(device, function, offset & !3);
                ((dword >> ((offset & 2) * 8)) & 0xffff) as u16
            }
        }
    }

    fn write_u16(&self, device: u8, function: u8, offset: u16, value: u16) {
        if !offset.is_multiple_of(2) {
            return;
        }
        match *self {
            Self::Ecam { bus_va } => {
                let Some(rel) = ecam_offset(device, function, offset) else {
                    return;
                };
                let ptr = (bus_va + rel) as *mut u16;
                // SAFETY: `bus_va` is a 1 MiB uncached writable ECAM mapping and `rel`
                // is 2-byte aligned within `[0, 1 MiB)`. 16-bit write avoids touching
                // adjacent write-1-to-clear PCI status bits.
                unsafe { ptr.write_volatile(value) }
            }
            Self::Legacy { bus } => {
                if offset >= 256 || device >= 32 || function >= 8 {
                    return;
                }
                let _mask = Mask::acquire();
                let addr = legacy_address(bus, device, function, offset & !3);
                let port = CONFIG_DATA_PORT + (offset & 2);
                // SAFETY: Ring 0 with IF=0 (`Mask` held); 16-bit write to `0xCFC + (offset & 2)`
                // preserves adjacent write-1-to-clear status bits.
                unsafe {
                    io::write_u32(CONFIG_ADDRESS_PORT, addr);
                    io::write_u16(port, value);
                }
            }
        }
    }
}

/// Enumerates PCIe/PCI devices using ACPI `MCFG` ECAM segments when available,
/// falling back to legacy `0xCF8`/`0xCFC` configuration access if `mcfg` is empty.
pub(crate) fn enumerate(memory: &mut Memory, mcfg: &[McfgEntry]) -> Vec<PciDevice> {
    let mut devices = Vec::new();
    if mcfg.is_empty() {
        scan_legacy(0, 255, &mut devices);
        return devices;
    }
    for &entry in mcfg {
        scan_ecam_segment(memory, entry, &mut devices);
    }
    // A single segment keeps every `Bdf` unambiguous for the legacy-port accesses below.
    if mcfg.iter().all(|entry| entry.segment_group == 0) {
        assign_unset_bars(mcfg, memory.address_limit_bytes(), &mut devices);
    }
    devices
}

/// Places memory BARs of bus-0 functions that firmware left at zero.
///
/// Only touches functions whose memory decode is off, so nothing responds at the new address
/// until the owning driver calls `PCI_ENABLE`.
fn assign_unset_bars(mcfg: &[McfgEntry], ram_limit_bytes: u64, devices: &mut [PciDevice]) {
    const FOUR_GIB: u64 = 1 << 32;
    let is_unset = |bar: &Bar| bar.kind != BarKind::Io && bar.address == 0 && bar.size != 0;
    if !devices
        .iter()
        .any(|d| d.bdf.bus == 0 && d.bars.iter().flatten().any(is_unset))
    {
        return;
    }
    let root = BusAccess::Legacy { bus: 0 };
    let mut routed = Vec::new();
    let mut reserved: Vec<PhysRange> = mcfg
        .iter()
        .filter_map(|entry| {
            let start = ecam_bus_address(entry.base_address, entry.start_bus)?;
            let buses = u64::from(entry.end_bus.saturating_sub(entry.start_bus)) + 1;
            PhysRange::from_len(start, buses << 20)
        })
        .collect();
    // Exclude managed RAM ranges from BAR placement (below 4 GiB when all RAM fits under
    // 4 GiB, or `[4 GiB, ram_limit)` on > 4 GiB machines so high RAM is never overlapped).
    if ram_limit_bytes > FOUR_GIB {
        reserved.extend(PhysRange::from_len(FOUR_GIB, ram_limit_bytes - FOUR_GIB));
    } else if ram_limit_bytes > 0 {
        reserved.extend(PhysRange::from_len(0, ram_limit_bytes));
    }
    for dev in devices.iter() {
        let ranges = dev
            .bars
            .iter()
            .flatten()
            .filter(|bar| bar.kind != BarKind::Io && bar.address != 0)
            .filter_map(|bar| PhysRange::from_len(bar.address, bar.size));
        if dev.bdf.bus == 0 {
            routed.extend(ranges);
            if dev.header_type & 0x7f == 1 {
                routed.extend(bridge_windows(&root, dev.bdf).into_iter().flatten());
            }
        } else {
            reserved.extend(ranges);
        }
    }

    for dev in devices.iter_mut().filter(|d| d.bdf.bus == 0) {
        let Bdf {
            device, function, ..
        } = dev.bdf;
        if root.read_u16(device, function, 0x04) & PCI_CMD_MEMORY_SPACE != 0 {
            continue;
        }
        for bar in dev.bars.iter_mut().flatten().filter(|bar| is_unset(bar)) {
            let is_64bit = bar.kind == BarKind::Memory64;
            let Some(address) = place_bar(bar.size, is_64bit, &routed, &reserved) else {
                continue;
            };
            let offset = 0x10 + u16::from(bar.index) * 4;
            root.write_u32(device, function, offset, address as u32);
            if is_64bit {
                root.write_u32(device, function, offset + 4, (address >> 32) as u32);
            }
            // Trust only what the function latched.
            let low = u64::from(root.read_u32(device, function, offset) & 0xffff_fff0);
            let high = if is_64bit {
                u64::from(root.read_u32(device, function, offset + 4)) << 32
            } else {
                0
            };
            if high | low == address {
                bar.address = address;
                routed.extend(PhysRange::from_len(address, bar.size.max(PAGE_SIZE)));
            } else {
                // Restore zero so a rejected BAR never leaves half-written bits latched.
                root.write_u32(device, function, offset, 0);
                if is_64bit {
                    root.write_u32(device, function, offset + 4, 0);
                }
            }
        }
    }
}

/// Decodes the memory and prefetchable windows a PCI-to-PCI bridge forwards.
fn bridge_windows(access: &BusAccess, bdf: Bdf) -> [Option<PhysRange>; 2] {
    let read = |offset| access.read_u32(bdf.device, bdf.function, offset);
    let window = |raw: u32, base_high: u32, limit_high: u32| {
        let base = (u64::from(base_high) << 32) | u64::from((raw & 0xfff0) << 16);
        let limit = (u64::from(limit_high) << 32) | u64::from(raw & 0xfff0_0000) | 0xf_ffff;
        (base != 0 && base < limit).then_some(PhysRange {
            start: base,
            end: limit + 1,
        })
    };
    let prefetch = read(0x24);
    let (base_high, limit_high) = if prefetch & 0xf == 1 {
        (read(0x28), read(0x2c))
    } else {
        (0, 0)
    };
    [
        window(read(0x20), 0, 0),
        window(prefetch, base_high, limit_high),
    ]
}

/// Brings a function out of D1/D2/D3hot, preserving its BARs and Command register.
///
/// Firmware may leave idle functions asleep, where MMIO reads as all-ones. Busy-waits the
/// 10 ms the PCI PM specification requires, at most once per sleeping function.
pub(crate) fn power_up(bdf: Bdf) {
    if bdf.device >= 32 || bdf.function >= 8 {
        return;
    }
    let access = BusAccess::Legacy { bus: bdf.bus };
    let (device, function) = (bdf.device, bdf.function);
    let read = |offset| access.read_u32(device, function, offset);
    let status = (read(0x04) >> 16) as u16;
    let Some(cap) = find_capability(
        read,
        status,
        (read(0x34) & 0xff) as u8,
        CAP_ID_POWER_MANAGEMENT,
    ) else {
        return;
    };
    let pmcsr_offset = u16::from(cap) + 4;
    let pmcsr = access.read_u16(device, function, pmcsr_offset);
    if pmcsr == u16::MAX || pmcsr & PMCSR_STATE_MASK == 0 {
        return;
    }
    let command = access.read_u16(device, function, 0x04);
    let bars: [u32; 6] = core::array::from_fn(|i| read(0x10 + i as u16 * 4));
    access.write_u16(
        device,
        function,
        pmcsr_offset,
        pmcsr & !(PMCSR_STATE_MASK | PMCSR_PME_STATUS),
    );
    let tsc_khz = apic::tsc_khz();
    if tsc_khz != 0 {
        let start = apic::read_tsc();
        let wait = tsc_khz.saturating_mul(D3_RECOVERY_MS);
        while apic::read_tsc().wrapping_sub(start) < wait {
            core::hint::spin_loop();
        }
    } else {
        for _ in 0..500_000 {
            core::hint::spin_loop();
        }
    }
    for (i, bar) in bars.into_iter().enumerate() {
        access.write_u32(device, function, 0x10 + i as u16 * 4, bar);
    }
    access.write_u16(device, function, 0x04, command);
}

/// Performs a PCIe Function Level Reset (FLR) per PCIe Base Spec §6.6.2 on `bdf`.
///
/// Returns `true` if the function advertises PCIe FLR capability (`CAP_ID_PCIE = 0x10`,
/// `Device Capabilities` bit 28) and the reset + 100 ms recovery sequence ran (restoring
/// BARs, CacheLine/Latency, Interrupt Line, and Command with Bus Master cleared), or
/// `false` if the function does not advertise PCIe FLR support.
pub(crate) fn function_level_reset(memory: &mut Memory, mcfg: &[McfgEntry], bdf: Bdf) -> bool {
    if bdf.device >= 32 || bdf.function >= 8 {
        return false;
    }
    // Wake sleeping D3hot devices to D0 before saving BARs and initiating FLR.
    power_up(bdf);
    let Some(cap_off) = find_capability_for_bdf(memory, mcfg, bdf, CAP_ID_PCIE) else {
        return false;
    };
    let cap = u16::from(cap_off);
    if cap < 0x40 || !cap_off.is_multiple_of(4) || cap + 0x0c > 256 {
        return false;
    }

    let dev_cap = read_config_u32(memory, mcfg, bdf, cap + 0x04);
    if dev_cap == u32::MAX || (dev_cap & PCIE_DEVCAP_FLR) == 0 {
        return false;
    }

    // Save BARs 0x10..=0x24, Command 0x04, CacheLine/Latency 0x0C, Interrupt Line 0x3C.
    let saved_cmd = read_config_u16(memory, mcfg, bdf, 0x04);
    let saved_cache_lat = read_config_u16(memory, mcfg, bdf, 0x0c);
    let saved_intr = read_config_u16(memory, mcfg, bdf, 0x3c);
    let saved_bars: [u32; 6] =
        core::array::from_fn(|i| read_config_u32(memory, mcfg, bdf, 0x10 + (i as u16) * 4));

    // Disable Bus Master DMA before polling Transactions Pending (Device Status bit 5).
    set_command_bits(memory, mcfg, bdf, 0, PCI_CMD_BUS_MASTER);

    let dev_sta_off = cap + 0x0a;
    let tsc_khz = apic::tsc_khz();
    if tsc_khz != 0 {
        let start = apic::read_tsc();
        let wait = tsc_khz.saturating_mul(FLR_TIMEOUT_MS);
        while apic::read_tsc().wrapping_sub(start) < wait {
            let sta = read_config_u16(memory, mcfg, bdf, dev_sta_off);
            if sta == u16::MAX || (sta & PCIE_DEVSTA_TRANS_PENDING) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
    } else {
        for _ in 0..FLR_FALLBACK_SPINS {
            let sta = read_config_u16(memory, mcfg, bdf, dev_sta_off);
            if sta == u16::MAX || (sta & PCIE_DEVSTA_TRANS_PENDING) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
    }

    // Assert Initiate Function Level Reset (Device Control bit 15) and wait at least 100 ms,
    // then poll Vendor ID != 0xFFFF (CRS recovery, up to 1 s) before restoring BARs so slow
    // PCH CNVi endpoints do not silently drop BAR restore writes.
    set_config_u16_bits(memory, mcfg, bdf, cap + 0x08, PCIE_DEVCTL_INITIATE_FLR, 0);
    if tsc_khz != 0 {
        let start = apic::read_tsc();
        let wait = tsc_khz.saturating_mul(FLR_RECOVERY_MS);
        while apic::read_tsc().wrapping_sub(start) < wait {
            core::hint::spin_loop();
        }
        let crs_start = apic::read_tsc();
        let crs_wait = tsc_khz.saturating_mul(FLR_CRS_POLL_MS);
        while apic::read_tsc().wrapping_sub(crs_start) < crs_wait {
            let vid = read_config_u16(memory, mcfg, bdf, 0x00);
            if vid != u16::MAX && vid != 0x0001 {
                break;
            }
            core::hint::spin_loop();
        }
    } else {
        for _ in 0..FLR_FALLBACK_SPINS {
            core::hint::spin_loop();
        }
        for _ in 0..FLR_FALLBACK_SPINS {
            let vid = read_config_u16(memory, mcfg, bdf, 0x00);
            if vid != u16::MAX && vid != 0x0001 {
                break;
            }
            core::hint::spin_loop();
        }
    }

    // Restore BARs while decode is off, then CacheLine/Latency, Interrupt Line, and
    // Command (keeping Bus Master cleared until re-enabled by driver/guest).
    for (i, bar) in saved_bars.into_iter().enumerate() {
        write_config_u32(memory, mcfg, bdf, 0x10 + (i as u16) * 4, bar);
    }
    write_config_u16(memory, mcfg, bdf, 0x0c, saved_cache_lat);
    write_config_u16(memory, mcfg, bdf, 0x3c, saved_intr);
    write_config_u16(memory, mcfg, bdf, 0x04, saved_cmd & !PCI_CMD_BUS_MASTER);
    true
}

fn find_capability_for_bdf(
    memory: &mut Memory,
    mcfg: &[McfgEntry],
    bdf: Bdf,
    cap_id: u8,
) -> Option<u8> {
    if let Some(func_phys) = ecam_func_phys(mcfg, bdf) {
        let mut found = None;
        if memory
            .with_mmio_page(func_phys, |func_va| {
                let _mask = Mask::acquire();
                let read = |offset: u16| {
                    if !offset.is_multiple_of(4) || offset >= 256 {
                        return u32::MAX;
                    }
                    let ptr = (func_va + u64::from(offset)) as *const u32;
                    // SAFETY: `func_va` is a 4 KiB uncached ECAM mapping for this function
                    // and `offset` is 4-byte aligned inside `[0, 256)`. Volatile load creates no refs.
                    unsafe { ptr.read_volatile() }
                };
                let status = (read(0x04) >> 16) as u16;
                let cap_ptr = (read(0x34) & 0xff) as u8;
                found = find_capability(read, status, cap_ptr, cap_id);
            })
            .is_ok()
        {
            return found;
        }
    }
    let access = BusAccess::Legacy { bus: bdf.bus };
    let read = |offset: u16| access.read_u32(bdf.device, bdf.function, offset);
    let status = (read(0x04) >> 16) as u16;
    let cap_ptr = (read(0x34) & 0xff) as u8;
    find_capability(read, status, cap_ptr, cap_id)
}

/// Performs an atomic 16-bit read-modify-write on a PCIe function's Command
/// register (offset `0x04`): `cmd = (cmd | set_bits) & !clear_bits`.
pub(crate) fn set_command_bits(
    memory: &mut Memory,
    mcfg: &[McfgEntry],
    bdf: Bdf,
    set_bits: u16,
    clear_bits: u16,
) {
    set_config_u16_bits(memory, mcfg, bdf, 0x04, set_bits, clear_bits);
}

fn ecam_func_phys(mcfg: &[McfgEntry], bdf: Bdf) -> Option<u64> {
    mcfg.iter()
        .find(|entry| {
            entry.segment_group == 0 && (entry.start_bus..=entry.end_bus).contains(&bdf.bus)
        })
        .and_then(|entry| {
            let bus_phys = ecam_bus_address(entry.base_address, bdf.bus)?;
            let func_off = ecam_offset(bdf.device, bdf.function, 0)?;
            bus_phys.checked_add(func_off)
        })
        .filter(|phys| phys.is_multiple_of(PAGE_SIZE))
}

fn read_config_u16(memory: &mut Memory, mcfg: &[McfgEntry], bdf: Bdf, offset: u16) -> u16 {
    if bdf.device >= 32 || bdf.function >= 8 || !offset.is_multiple_of(2) || offset >= 4096 {
        return u16::MAX;
    }
    if let Some(func_phys) = ecam_func_phys(mcfg, bdf) {
        let mut value = u16::MAX;
        if memory
            .with_mmio_page(func_phys, |func_va| {
                let _mask = Mask::acquire();
                let ptr = (func_va + u64::from(offset)) as *const u16;
                // SAFETY: `func_va` is a 4 KiB uncached ECAM mapping of this function and
                // `offset` is 2-byte aligned within `[0, 4096)`. Volatile load creates no refs.
                value = unsafe { ptr.read_volatile() };
            })
            .is_ok()
        {
            return value;
        }
    }
    if offset >= 256 {
        return u16::MAX;
    }
    BusAccess::Legacy { bus: bdf.bus }.read_u16(bdf.device, bdf.function, offset)
}

fn read_config_u32(memory: &mut Memory, mcfg: &[McfgEntry], bdf: Bdf, offset: u16) -> u32 {
    if bdf.device >= 32 || bdf.function >= 8 || !offset.is_multiple_of(4) || offset >= 4096 {
        return u32::MAX;
    }
    if let Some(func_phys) = ecam_func_phys(mcfg, bdf) {
        let mut value = u32::MAX;
        if memory
            .with_mmio_page(func_phys, |func_va| {
                let _mask = Mask::acquire();
                let ptr = (func_va + u64::from(offset)) as *const u32;
                // SAFETY: `func_va` is a 4 KiB uncached ECAM mapping of this function and
                // `offset` is 4-byte aligned within `[0, 4096)`. Volatile load creates no refs.
                value = unsafe { ptr.read_volatile() };
            })
            .is_ok()
        {
            return value;
        }
    }
    if offset >= 256 {
        return u32::MAX;
    }
    BusAccess::Legacy { bus: bdf.bus }.read_u32(bdf.device, bdf.function, offset)
}

fn write_config_u16(memory: &mut Memory, mcfg: &[McfgEntry], bdf: Bdf, offset: u16, value: u16) {
    if bdf.device >= 32 || bdf.function >= 8 || !offset.is_multiple_of(2) || offset >= 4096 {
        return;
    }
    if let Some(func_phys) = ecam_func_phys(mcfg, bdf)
        && memory
            .with_mmio_page(func_phys, |func_va| {
                let _mask = Mask::acquire();
                let ptr = (func_va + u64::from(offset)) as *mut u16;
                // SAFETY: `func_va` is a 4 KiB uncached writable ECAM mapping of this function
                // and `offset` is 2-byte aligned within `[0, 4096)`. Volatile store under IF=0.
                unsafe { ptr.write_volatile(value) };
            })
            .is_ok()
    {
        return;
    }
    if offset >= 256 {
        return;
    }
    BusAccess::Legacy { bus: bdf.bus }.write_u16(bdf.device, bdf.function, offset, value);
}

fn write_config_u32(memory: &mut Memory, mcfg: &[McfgEntry], bdf: Bdf, offset: u16, value: u32) {
    if bdf.device >= 32 || bdf.function >= 8 || !offset.is_multiple_of(4) || offset >= 4096 {
        return;
    }
    if let Some(func_phys) = ecam_func_phys(mcfg, bdf)
        && memory
            .with_mmio_page(func_phys, |func_va| {
                let _mask = Mask::acquire();
                let ptr = (func_va + u64::from(offset)) as *mut u32;
                // SAFETY: `func_va` is a 4 KiB uncached writable ECAM mapping of this function
                // and `offset` is 4-byte aligned within `[0, 4096)`. Volatile store under IF=0.
                unsafe { ptr.write_volatile(value) };
            })
            .is_ok()
    {
        return;
    }
    if offset >= 256 {
        return;
    }
    BusAccess::Legacy { bus: bdf.bus }.write_u32(bdf.device, bdf.function, offset, value);
}

/// Performs an atomic 16-bit read-modify-write on aligned PCIe config `offset`:
/// `val = (val | set_bits) & !clear_bits`, reclaiming transient ECAM mappings so
/// net frame usage is zero.
pub(crate) fn set_config_u16_bits(
    memory: &mut Memory,
    mcfg: &[McfgEntry],
    bdf: Bdf,
    offset: u16,
    set_bits: u16,
    clear_bits: u16,
) {
    if bdf.device >= 32 || bdf.function >= 8 || !offset.is_multiple_of(2) || offset >= 4096 {
        return;
    }
    if let Some(func_phys) = ecam_func_phys(mcfg, bdf)
        && memory
            .with_mmio_page(func_phys, |func_va| {
                let _mask = Mask::acquire();
                let ptr = (func_va + u64::from(offset)) as *mut u16;
                // SAFETY: `func_va` is a 4 KiB uncached writable ECAM mapping of this
                // function's configuration space and `offset` is 2-byte aligned inside
                // `[0, 4096)`. Volatile 16-bit read-modify-write under IF=0 creates no
                // Rust references and preserves adjacent registers.
                unsafe {
                    let current = ptr.read_volatile();
                    let updated = (current | set_bits) & !clear_bits;
                    ptr.write_volatile(updated);
                }
            })
            .is_ok()
    {
        return;
    }

    if offset >= 256 {
        return;
    }
    let _mask = Mask::acquire();
    let access = BusAccess::Legacy { bus: bdf.bus };
    let current = access.read_u16(bdf.device, bdf.function, offset);
    let updated = (current | set_bits) & !clear_bits;
    access.write_u16(bdf.device, bdf.function, offset, updated);
}

const MSI_CTRL_ENABLE: u16 = 1 << 0;
const MSI_CTRL_MME_MASK: u16 = 0b111 << 4;
const MSI_CTRL_PVM: u16 = 1 << 8;
const MSIX_CTRL_ENABLE: u16 = 1 << 15;
const MSIX_CTRL_FUNCTION_MASK: u16 = 1 << 14;
const X86_LAPIC_MSI_ADDR_BASE: u32 = 0xfee0_0000;

/// Programs one PCIe MSI-X table entry at physical address `entry_phys` to target
/// `dest_apic_id` with IDT `vector`, unmasks the vector, and enables MSI-X in PCIe
/// configuration space (with zero net frame delta via `Memory::with_mmio_page`).
pub(crate) fn program_msix_entry(
    memory: &mut Memory,
    mcfg: &[McfgEntry],
    bdf: Bdf,
    msix_cap_offset: u8,
    entry_phys: u64,
    dest_apic_id: u32,
    vector: u8,
) -> Result<(), ()> {
    if !entry_phys.is_multiple_of(16) || msix_cap_offset < 0x40 {
        return Err(());
    }
    let page_phys = entry_phys & !(PAGE_SIZE - 1);
    let page_off = entry_phys & (PAGE_SIZE - 1);
    if page_off + 16 > PAGE_SIZE {
        return Err(());
    }
    let msg_addr_lo = X86_LAPIC_MSI_ADDR_BASE | ((dest_apic_id & 0xff) << 12);
    let msg_addr_hi = 0u32;
    let msg_data = u32::from(vector);

    // Ensure Memory Space decode is enabled so the MSI-X table BAR is accessible.
    set_command_bits(memory, mcfg, bdf, 0x0002, 0);

    memory
        .with_mmio_page(page_phys, |page_va| {
            let _mask = Mask::acquire();
            let base = (page_va + page_off) as *mut u32;
            // SAFETY: `page_va` is a 4 KiB uncached writable MMIO mapping covering the
            // validated 16-byte-aligned PCIe MSI-X table entry. Mask first, program
            // address/data, then unmask with volatile 32-bit writes under IF=0.
            unsafe {
                base.add(3).write_volatile(1); // mask vector during update
                base.add(0).write_volatile(msg_addr_lo);
                base.add(1).write_volatile(msg_addr_hi);
                base.add(2).write_volatile(msg_data);
                base.add(3).write_volatile(0); // unmask vector
            }
        })
        .map_err(|_| ())?;

    set_config_u16_bits(
        memory,
        mcfg,
        bdf,
        u16::from(msix_cap_offset) + 2,
        MSIX_CTRL_ENABLE,
        MSIX_CTRL_FUNCTION_MASK,
    );
    Ok(())
}

/// Disables MSI-X interrupt delivery on `bdf` in PCIe configuration space.
pub(crate) fn disable_msix(memory: &mut Memory, mcfg: &[McfgEntry], bdf: Bdf, msix_cap_offset: u8) {
    if msix_cap_offset < 0x40 {
        return;
    }
    set_config_u16_bits(
        memory,
        mcfg,
        bdf,
        u16::from(msix_cap_offset) + 2,
        0,
        MSIX_CTRL_ENABLE,
    );
}

/// Programs a PCIe function's MSI capability (`CAP_ID_MSI = 0x05`) to target `dest_apic_id`
/// with IDT `vector`, allocates a single vector (`MME = 0`), disables legacy `INTx#`, and
/// enables MSI in PCIe configuration space (with zero net frame delta).
pub(crate) fn program_msi(
    memory: &mut Memory,
    mcfg: &[McfgEntry],
    bdf: Bdf,
    cap_offset: u8,
    is_64bit: bool,
    dest_apic_id: u32,
    vector: u8,
) -> Result<(), ()> {
    let min_len = if is_64bit { 14u16 } else { 10u16 };
    let base = u16::from(cap_offset);
    if bdf.device >= 32
        || bdf.function >= 8
        || cap_offset < 0x40
        || !cap_offset.is_multiple_of(4)
        || base + min_len > 256
    {
        return Err(());
    }
    let msg_addr_lo = X86_LAPIC_MSI_ADDR_BASE | ((dest_apic_id & 0xff) << 12);
    let msg_data = u16::from(vector);

    // Mask MSI while updating address/data so the function cannot fire with torn state.
    set_config_u16_bits(memory, mcfg, bdf, base + 2, 0, MSI_CTRL_ENABLE);
    // Keep legacy INTx# disabled via Command bit 10 while using MSI.
    set_command_bits(memory, mcfg, bdf, PCI_CMD_INTX_DISABLE, 0);

    write_config_u32(memory, mcfg, bdf, base + 4, msg_addr_lo);
    if is_64bit {
        write_config_u32(memory, mcfg, bdf, base + 8, 0);
        write_config_u16(memory, mcfg, bdf, base + 12, msg_data);
    } else {
        write_config_u16(memory, mcfg, bdf, base + 8, msg_data);
    }

    // If Per-Vector Masking (PVM, bit 8) is implemented, unmask vector 0 cleanly.
    let ctrl = read_config_u16(memory, mcfg, bdf, base + 2);
    if ctrl != u16::MAX && (ctrl & MSI_CTRL_PVM) != 0 {
        let mask_off = if is_64bit { base + 16 } else { base + 12 };
        if mask_off + 4 <= 256 {
            let cur_mask = read_config_u32(memory, mcfg, bdf, mask_off);
            write_config_u32(memory, mcfg, bdf, mask_off, cur_mask & !1);
        }
    }

    // Enable MSI (bit 0) and clear Multiple Message Enable bits [6:4] (1 vector).
    set_config_u16_bits(
        memory,
        mcfg,
        bdf,
        base + 2,
        MSI_CTRL_ENABLE,
        MSI_CTRL_MME_MASK,
    );
    Ok(())
}

/// Disables PCI MSI interrupt delivery on `bdf` in PCIe configuration space.
pub(crate) fn disable_msi(memory: &mut Memory, mcfg: &[McfgEntry], bdf: Bdf, msi_cap_offset: u8) {
    if msi_cap_offset < 0x40
        || !msi_cap_offset.is_multiple_of(4)
        || u16::from(msi_cap_offset) + 4 > 256
    {
        return;
    }
    set_config_u16_bits(
        memory,
        mcfg,
        bdf,
        u16::from(msi_cap_offset) + 2,
        0,
        MSI_CTRL_ENABLE,
    );
}

fn scan_ecam_segment(memory: &mut Memory, entry: McfgEntry, devices: &mut Vec<PciDevice>) {
    let mut queue = BusQueue::new(entry.start_bus, entry.end_bus);
    while let Some(bus) = queue.pop() {
        let access = match ecam_bus_address(entry.base_address, bus)
            .filter(|phys| phys.is_multiple_of(PAGE_SIZE))
            .and_then(|phys| memory.map_mmio(phys, ECAM_BUS_PAGES).ok())
        {
            Some(bus_va) => BusAccess::Ecam { bus_va },
            None if entry.segment_group == 0 => BusAccess::Legacy { bus },
            None => continue,
        };
        scan_bus(&access, bus, &mut queue, devices);
    }
}

fn scan_legacy(start_bus: u8, end_bus: u8, devices: &mut Vec<PciDevice>) {
    let mut queue = BusQueue::new(start_bus, end_bus);
    while let Some(bus) = queue.pop() {
        let access = BusAccess::Legacy { bus };
        scan_bus(&access, bus, &mut queue, devices);
    }
}

struct BusQueue {
    start_bus: u8,
    end_bus: u8,
    seen: [bool; 256],
    order: [u8; 256],
    head: usize,
    tail: usize,
}

impl BusQueue {
    fn new(start_bus: u8, end_bus: u8) -> Self {
        let mut queue = Self {
            start_bus,
            end_bus,
            seen: [false; 256],
            order: [0; 256],
            head: 0,
            tail: 0,
        };
        queue.push(start_bus);
        queue
    }

    fn push(&mut self, bus: u8) {
        if !(self.start_bus..=self.end_bus).contains(&bus) {
            return;
        }
        let slot = usize::from(bus);
        if !self.seen[slot] && self.tail < self.order.len() {
            self.seen[slot] = true;
            self.order[self.tail] = bus;
            self.tail += 1;
        }
    }

    fn pop(&mut self) -> Option<u8> {
        if self.head < self.tail {
            let bus = self.order[self.head];
            self.head += 1;
            Some(bus)
        } else {
            None
        }
    }
}

fn scan_bus(access: &BusAccess, bus: u8, queue: &mut BusQueue, devices: &mut Vec<PciDevice>) {
    for device in 0..32u8 {
        let id0 = access.read_u32(device, 0, 0x00);
        let vendor0 = (id0 & 0xffff) as u16;
        if vendor0 == 0xffff || vendor0 == 0x0000 {
            continue;
        }
        let header0 = ((access.read_u32(device, 0, 0x0c) >> 16) & 0xff) as u8;
        let max_functions = if header0 & 0x80 != 0 { 8 } else { 1 };
        for function in 0..max_functions {
            if let Some((pci_dev, secondary_bus)) = probe_function(access, bus, device, function) {
                if let Some(next_bus) = secondary_bus {
                    queue.push(next_bus);
                }
                if bus == 0
                    && device == 0
                    && function > 0
                    && pci_dev.class == PCI_CLASS_BRIDGE
                    && pci_dev.subclass == PCI_SUBCLASS_HOST_BRIDGE
                {
                    queue.push(function);
                }
                devices.push(pci_dev);
            }
        }
    }
}

fn probe_function(
    access: &BusAccess,
    bus: u8,
    device: u8,
    function: u8,
) -> Option<(PciDevice, Option<u8>)> {
    let id = access.read_u32(device, function, 0x00);
    let vendor_id = (id & 0xffff) as u16;
    if vendor_id == 0xffff || vendor_id == 0x0000 {
        return None;
    }
    let device_id = (id >> 16) as u16;
    let status = (access.read_u32(device, function, 0x04) >> 16) as u16;
    let class_rev = access.read_u32(device, function, 0x08);
    let revision = (class_rev & 0xff) as u8;
    let prog_if = ((class_rev >> 8) & 0xff) as u8;
    let subclass = ((class_rev >> 16) & 0xff) as u8;
    let class = ((class_rev >> 24) & 0xff) as u8;
    let header_type = ((access.read_u32(device, function, 0x0c) >> 16) & 0xff) as u8;
    let layout = header_type & 0x7f;
    let (subsys_vendor_id, subsys_device_id) = if layout == 0 {
        let subsys = access.read_u32(device, function, 0x2c);
        ((subsys & 0xffff) as u16, (subsys >> 16) as u16)
    } else {
        (0, 0)
    };
    let cap_ptr = (access.read_u32(device, function, 0x34) & 0xff) as u8;
    let intr = access.read_u32(device, function, 0x3c);
    let interrupt_line = (intr & 0xff) as u8;
    let interrupt_pin = ((intr >> 8) & 0xff) as u8;

    let bars = if layout == 0 && class != PCI_CLASS_BRIDGE {
        probe_bars(access, device, function)
    } else {
        [None; 6]
    };

    let (mut virtio_caps, msix, msi) = if layout == 0 || layout == 1 {
        walk_capabilities(
            |offset| access.read_u32(device, function, offset),
            status,
            cap_ptr,
        )
    } else {
        (Vec::new(), None, None)
    };
    if vendor_id != VIRTIO_VENDOR_ID {
        virtio_caps.clear();
    }

    let secondary_bus = if layout == 1 {
        let buses = access.read_u32(device, function, 0x18);
        let secondary = ((buses >> 8) & 0xff) as u8;
        (secondary != 0 && secondary != bus).then_some(secondary)
    } else {
        None
    };

    Some((
        PciDevice {
            bdf: Bdf {
                bus,
                device,
                function,
            },
            vendor_id,
            device_id,
            subsys_vendor_id,
            subsys_device_id,
            class,
            subclass,
            prog_if,
            revision,
            header_type,
            interrupt_line,
            interrupt_pin,
            bars,
            virtio_caps,
            msix,
            msi,
        },
        secondary_bus,
    ))
}

fn probe_bars(access: &BusAccess, device: u8, function: u8) -> [Option<Bar>; 6] {
    let mut bars = [None; 6];
    let _mask = Mask::acquire();
    let orig_cmd = access.read_u16(device, function, 0x04);
    access.write_u16(device, function, 0x04, orig_cmd & !0x0003);

    let mut index = 0usize;
    while index < 6 {
        let offset = 0x10 + (index as u16) * 4;
        let orig_low = access.read_u32(device, function, offset);
        access.write_u32(device, function, offset, u32::MAX);
        let mask_low = access.read_u32(device, function, offset);
        access.write_u32(device, function, offset, orig_low);

        let is_mem64 = orig_low & 1 == 0 && ((orig_low >> 1) & 0b11) == 0b10;
        if is_mem64 && index + 1 < 6 {
            let high_offset = offset + 4;
            let orig_high = access.read_u32(device, function, high_offset);
            access.write_u32(device, function, high_offset, u32::MAX);
            let mask_high = access.read_u32(device, function, high_offset);
            access.write_u32(device, function, high_offset, orig_high);
            bars[index] = decode_bar64(index as u8, orig_low, orig_high, mask_low, mask_high);
            index += 2;
        } else {
            bars[index] = decode_bar32(index as u8, orig_low, mask_low);
            index += 1;
        }
    }

    access.write_u16(device, function, 0x04, orig_cmd);
    bars
}
