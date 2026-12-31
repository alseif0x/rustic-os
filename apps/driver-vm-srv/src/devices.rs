// SPDX-License-Identifier: Apache-2.0
//! Legacy PC platform device emulation (`16550A` UART, PIC/PIT/CMOS/i8042/PCI-cfg),
//! CPUID hypervisor leaf, x2APIC/TSC-Deadline MSR bank, and integrated APIC/IOAPIC/PCIe bus
//! for Ring-3 Driver Domain VMs (`M79`/`M95`).

use alloc::{string::String, vec, vec::Vec};
use rustic_sdk::vm::VmVcpuState;

use crate::{
    apic::{IoApic, LocalApic},
    pci_bus::{VirtualPciBar, VirtualPciBus, VirtualPciDevice},
};

/// Base I/O port for COM1 (`16550A` UART).
pub const UART_COM1_BASE: u16 = 0x3F8;
/// Line Status Register (`THRE | TEMT = 0x60`).
pub const UART_LSR_EMPTY: u8 = 0x60;
/// Maximum retained rolling tail of captured serial TX bytes per VM session (`16 KiB`).
pub const MAX_SERIAL_LOG_BYTES: usize = 16 * 1024;
const SERIAL_TRIM_CHUNK: usize = 4096;

/// Hypervisor CPUID base leaf advertising `"RusticOSVMM\0"`.
pub const CPUID_LEAF_HYPERVISOR: u32 = 0x4000_0000;
/// 12-byte hypervisor signature reported in `EBX:ECX:EDX` on [`CPUID_LEAF_HYPERVISOR`].
pub const HYPERVISOR_SIGNATURE: &[u8; 12] = b"RusticOSVMM\0";

const MSR_IA32_APIC_BASE: u32 = 0x0000_001B;
const MSR_IA32_MTRRCAP: u32 = 0x0000_00FE;
const MSR_IA32_MISC_ENABLE: u32 = 0x0000_01A0;
const MSR_IA32_PAT: u32 = 0x0000_0277;
const MSR_IA32_MTRR_DEF_TYPE: u32 = 0x0000_02FF;
const MSR_IA32_EFER: u32 = 0xC000_0080;
const MAX_STORED_MSRS: usize = 48;

// CPUID leaf 1 feature bits:
// Hypervisor Present (31) | TSC-Deadline (24) | x2APIC (21) | SSE4.2 (20) | SSE4.1 (19) |
// CMPXCHG16B (13) | SSE3 (0).
const CPUID_1_ECX: u32 =
    (1 << 31) | (1 << 24) | (1 << 21) | (1 << 20) | (1 << 19) | (1 << 13) | (1 << 0);
// Safe host-probed CPUID.1:ECX pass-through bits delivered via `vcpu.guest_phys_addr`:
// RDRAND (30) | AES-NI (25) | PCLMULQDQ (1).
const CPUID_1_ECX_PASSTHROUGH_MASK: u32 = (1 << 30) | (1 << 25) | (1 << 1);
// FPU (0), TSC (4), MSR (5), PAE (6), CX8 (8), APIC (9), SEP (11), MTRR (12), PGE (13),
// CMOV (15), PAT (16), CLFSH (19), MMX (23), FXSR (24), SSE (25), SSE2 (26).
const CPUID_1_EDX: u32 = (1 << 0)
    | (1 << 4)
    | (1 << 5)
    | (1 << 6)
    | (1 << 8)
    | (1 << 9)
    | (1 << 11)
    | (1 << 12)
    | (1 << 13)
    | (1 << 15)
    | (1 << 16)
    | (1 << 19)
    | (1 << 23)
    | (1 << 24)
    | (1 << 25)
    | (1 << 26);
// Extended leaf 0x8000_0001 EDX: SYSCALL (11) | NX (20) | PDPE1GB (26) | LM (29).
const CPUID_EXT1_EDX: u32 = (1 << 11) | (1 << 20) | (1 << 26) | (1 << 29);
// Extended leaf 0x8000_0007 EDX: Invariant TSC (8).
const CPUID_EXT7_EDX: u32 = 1 << 8;
const DEFAULT_GUEST_TSC_KHZ: u32 = 2_000_000;
const GUEST_CRYSTAL_HZ: u32 = 25_000_000;

/// Passthrough PCIe Wi-Fi device descriptor exposed on virtual bus `00:02.0`
/// via both Type-1 PCI config space (`0xCF8`/`0xCFC`) and ECAM (`0xB000_0000`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtualPciWifi {
    pub vendor_id: u16,
    pub device_id: u16,
    pub bar0_gpa: u32,
    pub bar0_size: u32,
    pub irq_line: u8,
}

/// Pure-Rust Ring-3 PC platform chipset, UART, APIC/IOAPIC, virtual PCIe bus, CPUID, and MSR bank.
#[derive(Clone, Debug)]
pub struct PlatformDevices {
    /// Captured `16550A` COM1 TX bytes written by the guest (rolling tail up to 16 KiB).
    pub serial_out: Vec<u8>,
    /// Monotonic total COM1 TX byte counter across the VM lifetime.
    pub serial_total_bytes: u64,
    /// Emulated Local APIC (`0xFEE0_0000` MMIO + x2APIC/TSC-Deadline MSRs).
    pub lapic: LocalApic,
    /// Emulated 24-entry I/O APIC (`0xFEC0_0000` MMIO).
    pub ioapic: IoApic,
    /// Multi-device virtual PCIe bus (Type-1 PIO + ECAM MMIO).
    pub pci_bus: VirtualPciBus,
    uart_ier: u8,
    uart_lcr: u8,
    uart_mcr: u8,
    uart_scr: u8,
    uart_dll: u8,
    uart_dlm: u8,
    pic_imr: [u8; 2],
    pit_gate: u8,
    cmos_index: u8,
    pci_cfg_addr: u32,
    msrs: Vec<(u32, u64)>,
}

impl Default for PlatformDevices {
    fn default() -> Self {
        Self::new()
    }
}

impl PlatformDevices {
    /// Creates a reset PC platform device bank ready for Linux `bzImage` boot
    /// with a virtual Host Bridge (`00:00.0`) and no passthrough devices.
    pub fn new() -> Self {
        Self::with_pci_bus(VirtualPciBus::new())
    }

    /// Creates a reset PC platform device bank backed by an explicitly configured [`VirtualPciBus`].
    pub fn with_pci_bus(pci_bus: VirtualPciBus) -> Self {
        Self {
            serial_out: Vec::new(),
            serial_total_bytes: 0,
            lapic: LocalApic::new(),
            ioapic: IoApic::new(),
            pci_bus,
            uart_ier: 0,
            uart_lcr: 0x03, // 8N1
            uart_mcr: 0,
            uart_scr: 0,
            uart_dll: 0x01,
            uart_dlm: 0,
            pic_imr: [0xFF, 0xFF],
            pit_gate: 0,
            cmos_index: 0,
            pci_cfg_addr: 0,
            msrs: vec![
                (MSR_IA32_APIC_BASE, 0xFEE0_0900),
                (MSR_IA32_MTRRCAP, 0x0000_0508),
                (MSR_IA32_MISC_ENABLE, 0x1),
                (MSR_IA32_PAT, 0x0007_0406_0007_0406),
                (MSR_IA32_MTRR_DEF_TYPE, 0x0C06),
            ],
        }
    }

    /// Thin backwards-compatible convenience wrapper exposing an optional passthrough
    /// PCIe Wi-Fi controller on `00:02.0` via [`VirtualPciBus`].
    pub fn with_wifi_pci(wifi: Option<VirtualPciWifi>) -> Self {
        let mut pci_bus = VirtualPciBus::new();
        if let Some(w) = wifi {
            let mut dev = VirtualPciDevice::new(2, w.vendor_id, w.device_id)
                .with_subsys(w.vendor_id, w.device_id)
                .with_class(0x02, 0x80, 0x00, 0x00)
                .with_irq(w.irq_line, 1);
            let _ = dev.set_bar(
                0,
                VirtualPciBar {
                    base_gpa: u64::from(w.bar0_gpa),
                    size: u64::from(w.bar0_size.max(4096)),
                    is_64bit: false,
                    prefetchable: false,
                },
            );
            let _ = pci_bus.add_device(dev);
        }
        Self::with_pci_bus(pci_bus)
    }

    /// Asserts an I/O APIC GSI line (`0..24`), delivering its vector to [`Self::lapic`] if unmasked.
    pub fn raise_gsi(&mut self, gsi: u8) -> bool {
        self.ioapic.raise_gsi(gsi, &mut self.lapic)
    }

    /// Returns captured COM1 serial output decoded as lossy UTF-8.
    pub fn serial_text(&self) -> String {
        String::from_utf8_lossy(&self.serial_out).into_owned()
    }

    /// Services a single `EXIT_IO` PIO read/write and advances `vcpu.rip`.
    pub fn handle_io(&mut self, vcpu: &mut VmVcpuState) {
        let port = vcpu.io_port;
        let size = vcpu.io_size.max(1);
        if vcpu.io_is_in != 0 {
            let val = self.pio_read(port, size);
            vcpu.io_data = val;
            match size {
                1 => vcpu.rax = (vcpu.rax & !0xFF) | u64::from(val & 0xFF),
                2 => vcpu.rax = (vcpu.rax & !0xFFFF) | u64::from(val & 0xFFFF),
                _ => vcpu.rax = u64::from(val),
            }
        } else {
            self.pio_write(port, size, vcpu.io_data);
        }
        advance_rip(vcpu, 1);
    }

    /// Services a single `EXIT_CPUID` exit, advertising `"RusticOSVMM\0"` on leaf `0x4000_0000`,
    /// hardware APIC/x2APIC/TSC-Deadline on leaf `0x1`, and calibrated TSC frequency on `0x15`/`0x16`.
    pub fn handle_cpuid(&mut self, vcpu: &mut VmVcpuState) {
        let host_tsc_khz = if vcpu.guest_phys_addr != 0 {
            u32::try_from(vcpu.guest_phys_addr)
                .unwrap_or(DEFAULT_GUEST_TSC_KHZ)
                .max(100_000)
        } else {
            DEFAULT_GUEST_TSC_KHZ
        };
        let (eax, ebx, ecx, edx) = match vcpu.rax as u32 {
            0x0000_0000 => (
                0x0000_0016,
                u32::from_le_bytes(*b"Genu"),
                u32::from_le_bytes(*b"ntel"),
                u32::from_le_bytes(*b"ineI"),
            ),
            0x0000_0001 => {
                let host_pass = (vcpu.guest_phys_addr as u32) & CPUID_1_ECX_PASSTHROUGH_MASK;
                (
                    0x0000_06F1,
                    0x0001_0800,
                    CPUID_1_ECX | host_pass,
                    CPUID_1_EDX,
                )
            }
            0x0000_0015 => {
                // Keep `crystal_khz * ebx` strictly below `u32::MAX` (25_000 * 100_000 = 2.5e9 at
                // 10 GHz) so Linux `arch/x86/kernel/tsc.c::native_calibrate_tsc()` never overflows
                // 32-bit arithmetic (`(25_000 * ebx) / 250 == host_tsc_khz` to 0.1 MHz precision).
                let ebx = (host_tsc_khz / 100).max(1_000);
                (250, ebx, GUEST_CRYSTAL_HZ, 0)
            }
            0x0000_0016 => {
                let mhz = (host_tsc_khz / 1_000).max(1_000);
                (mhz, mhz, 100, 0)
            }
            CPUID_LEAF_HYPERVISOR => (
                CPUID_LEAF_HYPERVISOR + 1,
                u32::from_le_bytes(*b"Rust"),
                u32::from_le_bytes(*b"icOS"),
                u32::from_le_bytes(*b"VMM\0"),
            ),
            0x8000_0000 => (0x8000_0008, 0, 0, 0),
            0x8000_0001 => (0, 0, 1, CPUID_EXT1_EDX),
            0x8000_0007 => (0, 0, 0, CPUID_EXT7_EDX),
            0x8000_0008 => (0x0000_3027, 0, 0, 0),
            _ => (0, 0, 0, 0),
        };
        vcpu.rax = u64::from(eax);
        vcpu.rbx = u64::from(ebx);
        vcpu.rcx = u64::from(ecx);
        vcpu.rdx = u64::from(edx);
        advance_rip(vcpu, 2);
    }

    /// Services a single `EXIT_MSR_READ` (`is_write == false`) or `EXIT_MSR_WRITE` (`is_write == true`),
    /// routing x2APIC MSRs (`0x800..=0x83F`) and `IA32_TSC_DEADLINE` (`0x6E0`) to [`Self::lapic`].
    pub fn handle_msr(&mut self, vcpu: &mut VmVcpuState, is_write: bool) {
        let msr = vcpu.rcx as u32;
        if is_write {
            let raw_val = (vcpu.rdx << 32) | (vcpu.rax & 0xFFFF_FFFF);
            // Ring-0 VT-x translates guest hardware-TSC `IA32_TSC_DEADLINE` (`0x6E0`) into
            // host monotonic nanoseconds via `guest_phys_addr` without clobbering `RAX`/`RDX`.
            let val = if msr == 0x0000_06E0 && raw_val != 0 && vcpu.guest_phys_addr != 0 {
                vcpu.guest_phys_addr
            } else {
                raw_val
            };
            if msr == MSR_IA32_EFER {
                vcpu.efer = val;
            } else if self.lapic.msr_write(msr, val) {
                // Serviced by LocalApic (x2APIC or IA32_TSC_DEADLINE).
            } else if let Some(slot) = self.msrs.iter_mut().find(|(k, _)| *k == msr) {
                slot.1 = val;
            } else if self.msrs.len() < MAX_STORED_MSRS {
                self.msrs.push((msr, val));
            }
        } else {
            let val = if msr == MSR_IA32_EFER {
                vcpu.efer
            } else if let Some(apic_val) = self.lapic.msr_read(msr) {
                apic_val
            } else {
                self.msrs
                    .iter()
                    .find_map(|&(k, v)| (k == msr).then_some(v))
                    .unwrap_or(0)
            };
            vcpu.rax = val & 0xFFFF_FFFF;
            vcpu.rdx = val >> 32;
        }
        advance_rip(vcpu, 2);
    }

    fn pio_read(&mut self, port: u16, size: u8) -> u32 {
        let dlab = (self.uart_lcr & 0x80) != 0;
        match port {
            0x3F8 => u32::from(if dlab { self.uart_dll } else { 0 }),
            0x3F9 => u32::from(if dlab { self.uart_dlm } else { self.uart_ier }),
            0x3FA => 0x01,
            0x3FB => u32::from(self.uart_lcr),
            0x3FC => u32::from(self.uart_mcr),
            0x3FD => u32::from(UART_LSR_EMPTY),
            0x3FE => 0xB0,
            0x3FF => u32::from(self.uart_scr),
            0x020 | 0x0A0 | 0x040..=0x043 | 0x060 | 0x064 | 0x4D0 | 0x4D1 | 0x600..=0x60B => 0,
            0x021 => u32::from(self.pic_imr[0]),
            0x0A1 => u32::from(self.pic_imr[1]),
            0x061 => {
                self.pit_gate ^= 0x20;
                u32::from(self.pit_gate)
            }
            0x071 => match self.cmos_index & 0x7F {
                0x0A => 0x26,
                0x0B => 0x02,
                0x0D => 0x80,
                _ => 0,
            },
            0x092 => 0x02,
            0xCF8 => self.pci_cfg_addr,
            0xCFC..=0xCFF => self.pci_data_read(port - 0xCFC, size),
            _ => match size {
                1 => 0xFF,
                2 => 0xFFFF,
                _ => 0xFFFF_FFFF,
            },
        }
    }

    fn pio_write(&mut self, port: u16, size: u8, val: u32) {
        let byte = (val & 0xFF) as u8;
        let dlab = (self.uart_lcr & 0x80) != 0;
        match port {
            0x3F8 if dlab => self.uart_dll = byte,
            0x3F8 => {
                if self.serial_out.len() >= MAX_SERIAL_LOG_BYTES {
                    self.serial_out.drain(..SERIAL_TRIM_CHUNK);
                }
                self.serial_out.push(byte);
                self.serial_total_bytes = self.serial_total_bytes.saturating_add(1);
            }
            0x3F9 if dlab => self.uart_dlm = byte,
            0x3F9 => self.uart_ier = byte,
            0x3FB => self.uart_lcr = byte,
            0x3FC => self.uart_mcr = byte,
            0x3FF => self.uart_scr = byte,
            0x021 => self.pic_imr[0] = byte,
            0x0A1 => self.pic_imr[1] = byte,
            0x061 => self.pit_gate = (self.pit_gate & 0x20) | (byte & 0x0F),
            0x070 => self.cmos_index = byte,
            0xCF8 => self.pci_cfg_addr = val,
            0xCFC..=0xCFF => self.pci_data_write(port - 0xCFC, size, val),
            _ => {}
        }
    }

    fn decode_pci_addr(&self) -> Option<(u8, u8, u8, u8)> {
        if (self.pci_cfg_addr & 0x8000_0000) == 0 {
            return None;
        }
        let bus = ((self.pci_cfg_addr >> 16) & 0xFF) as u8;
        let dev = ((self.pci_cfg_addr >> 11) & 0x1F) as u8;
        let func = ((self.pci_cfg_addr >> 8) & 0x07) as u8;
        let reg = (self.pci_cfg_addr & 0xFC) as u8;
        Some((bus, dev, func, reg))
    }

    fn pci_data_read(&self, byte_off: u16, size: u8) -> u32 {
        let Some((bus, dev, func, reg)) = self.decode_pci_addr() else {
            return match size {
                1 => 0xFF,
                2 => 0xFFFF,
                _ => 0xFFFF_FFFF,
            };
        };
        let offset = u16::from(reg) + (byte_off & 3);
        self.pci_bus.cfg_read(bus, dev, func, offset, size)
    }

    fn pci_data_write(&mut self, byte_off: u16, size: u8, val: u32) {
        let Some((bus, dev, func, reg)) = self.decode_pci_addr() else {
            return;
        };
        let offset = u16::from(reg) + (byte_off & 3);
        self.pci_bus.cfg_write(bus, dev, func, offset, size, val);
    }
}

fn advance_rip(vcpu: &mut VmVcpuState, fallback: u64) {
    let ilen = if vcpu.exit_instr_len != 0 {
        u64::from(vcpu.exit_instr_len)
    } else {
        fallback
    };
    vcpu.rip = vcpu.rip.wrapping_add(ilen);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apic::{IA32_TSC_DEADLINE_MSR, LAPIC_VERSION_VALUE};

    #[test]
    fn uart_tx_captures_serial_and_lsr_reports_ready() {
        let mut dev = PlatformDevices::new();
        let mut vcpu = VmVcpuState::new_protected_mode(0x10_0000, 0x0F_F000);

        vcpu.io_port = 0x3FD;
        vcpu.io_size = 1;
        vcpu.io_is_in = 1;
        vcpu.exit_instr_len = 1;
        vcpu.rax = 0xDEAD_BEEF_0000_0000;
        dev.handle_io(&mut vcpu);
        assert_eq!(vcpu.rax, 0xDEAD_BEEF_0000_0060);
        assert_eq!(vcpu.rip, 0x10_0001);

        for &b in b"OK" {
            vcpu.io_port = 0x3F8;
            vcpu.io_is_in = 0;
            vcpu.io_data = u32::from(b);
            dev.handle_io(&mut vcpu);
        }
        assert_eq!(dev.serial_out, b"OK");
        assert_eq!(dev.serial_text(), "OK");

        vcpu.io_port = 0xCFC;
        vcpu.io_size = 4;
        vcpu.io_is_in = 1;
        dev.handle_io(&mut vcpu);
        assert_eq!(vcpu.rax, 0xFFFF_FFFF);
    }

    #[test]
    fn cpuid_advertises_rustic_hypervisor_signature() {
        let mut dev = PlatformDevices::new();
        let mut vcpu = VmVcpuState::new_protected_mode(0x10_0000, 0x0F_F000);
        vcpu.rax = u64::from(CPUID_LEAF_HYPERVISOR);
        vcpu.exit_instr_len = 2;
        dev.handle_cpuid(&mut vcpu);

        let mut sig = [0u8; 12];
        sig[0..4].copy_from_slice(&(vcpu.rbx as u32).to_le_bytes());
        sig[4..8].copy_from_slice(&(vcpu.rcx as u32).to_le_bytes());
        sig[8..12].copy_from_slice(&(vcpu.rdx as u32).to_le_bytes());
        assert_eq!(&sig, b"RusticOSVMM\0");
        assert_eq!(vcpu.rip, 0x10_0002);

        vcpu.rax = 1;
        vcpu.guest_phys_addr = 0;
        dev.handle_cpuid(&mut vcpu);
        assert_ne!(vcpu.rcx & (1 << 31), 0);
        assert_ne!(vcpu.rcx & (1 << 21), 0); // x2APIC
        assert_ne!(vcpu.rcx & (1 << 24), 0); // TSC-Deadline
        assert_eq!(vcpu.rcx & (1 << 30), 0); // RDRAND absent when host didn't expose it
        assert_ne!(vcpu.rdx & (1 << 9), 0); // Local APIC

        // Safe host CPUID.1:ECX pass-through propagates RDRAND/AES-NI/PCLMULQDQ and masks others.
        vcpu.rax = 1;
        vcpu.guest_phys_addr = u64::from(u32::MAX);
        dev.handle_cpuid(&mut vcpu);
        assert_ne!(vcpu.rcx & (1 << 30), 0); // RDRAND
        assert_ne!(vcpu.rcx & (1 << 25), 0); // AES-NI
        assert_ne!(vcpu.rcx & (1 << 1), 0); // PCLMULQDQ
        assert_eq!(vcpu.rcx & (1 << 5), 0); // VMX bit stays masked out

        // Leaf 0x15 exposes exact host TSC frequency calibrated via crystal clock without
        // overflowing Linux's 32-bit `crystal_khz * ebx / eax` calculation.
        for host_khz in [2_100_000u64, 2_496_000, 3_200_000, 3_600_000, 5_500_000] {
            vcpu.rax = 0x15;
            vcpu.guest_phys_addr = host_khz;
            dev.handle_cpuid(&mut vcpu);
            let eax = vcpu.rax as u32;
            let ebx = vcpu.rbx as u32;
            let ecx = vcpu.rcx as u32;
            let crystal_khz = ecx / 1_000;
            let prod = crystal_khz
                .checked_mul(ebx)
                .expect("CPUID.15H crystal_khz * ebx must not overflow u32");
            assert_eq!(u64::from(prod / eax), (host_khz / 100) * 100);
        }

        // Leaf 0x8000_0007 advertises Invariant TSC.
        vcpu.rax = 0x8000_0007;
        dev.handle_cpuid(&mut vcpu);
        assert_ne!(vcpu.rdx & (1 << 8), 0);
    }

    #[test]
    fn msr_read_write_round_trips_architectural_x2apic_and_custom_registers() {
        let mut dev = PlatformDevices::new();
        let mut vcpu = VmVcpuState::new_protected_mode(0x10_0000, 0x0F_F000);

        vcpu.rcx = u64::from(MSR_IA32_APIC_BASE);
        dev.handle_msr(&mut vcpu, false);
        assert_eq!((vcpu.rdx << 32) | vcpu.rax, 0xFEE0_0900);

        // x2APIC VERSION MSR (0x803) reads from integrated LocalApic.
        vcpu.rcx = 0x803;
        dev.handle_msr(&mut vcpu, false);
        assert_eq!((vcpu.rdx << 32) | vcpu.rax, u64::from(LAPIC_VERSION_VALUE));

        // Program TSC-Deadline via x2APIC LVT_TIMER (0x832) + IA32_TSC_DEADLINE (0x6E0).
        vcpu.rcx = 0x832;
        vcpu.rax = (2 << 17) | 0xEC;
        vcpu.rdx = 0;
        dev.handle_msr(&mut vcpu, true);

        vcpu.rcx = u64::from(IA32_TSC_DEADLINE_MSR);
        vcpu.rax = 0x1234_5678;
        vcpu.rdx = 0x0000_0001;
        vcpu.guest_phys_addr = 0;
        dev.handle_msr(&mut vcpu, true);
        assert_eq!((vcpu.rdx << 32) | vcpu.rax, 0x0000_0001_1234_5678);
        vcpu.rax = 0;
        vcpu.rdx = 0;
        dev.handle_msr(&mut vcpu, false);
        assert_eq!((vcpu.rdx << 32) | vcpu.rax, 0x0000_0001_1234_5678);

        // Ring-0 translated monotonic-ns deadline in guest_phys_addr must NOT clobber RAX/RDX.
        vcpu.rcx = u64::from(IA32_TSC_DEADLINE_MSR);
        vcpu.rax = 0xAABB_CCDD;
        vcpu.rdx = 0x0000_0055;
        vcpu.guest_phys_addr = 987_654_321;
        dev.handle_msr(&mut vcpu, true);
        assert_eq!(vcpu.rax, 0xAABB_CCDD);
        assert_eq!(vcpu.rdx, 0x0000_0055);
        vcpu.rax = 0;
        vcpu.rdx = 0;
        dev.handle_msr(&mut vcpu, false);
        assert_eq!((vcpu.rdx << 32) | vcpu.rax, 987_654_321);

        vcpu.rcx = 0xC000_0082; // IA32_LSTAR
        vcpu.rax = 0x8100_1234;
        vcpu.rdx = 0xFFFF_FFFF;
        dev.handle_msr(&mut vcpu, true);
        vcpu.rax = 0;
        vcpu.rdx = 0;
        dev.handle_msr(&mut vcpu, false);
        assert_eq!((vcpu.rdx << 32) | vcpu.rax, 0xFFFF_FFFF_8100_1234);

        vcpu.rcx = u64::from(MSR_IA32_EFER);
        vcpu.rax = 0x0501;
        vcpu.rdx = 0;
        dev.handle_msr(&mut vcpu, true);
        assert_eq!(vcpu.efer, 0x0501);
        dev.handle_msr(&mut vcpu, false);
        assert_eq!(vcpu.rax, 0x0501);
    }

    fn pci_addr(bus: u8, dev: u8, func: u8, reg: u8) -> u32 {
        0x8000_0000
            | (u32::from(bus) << 16)
            | (u32::from(dev & 0x1F) << 11)
            | (u32::from(func & 0x07) << 8)
            | u32::from(reg & 0xFC)
    }

    fn pio_out(dev: &mut PlatformDevices, vcpu: &mut VmVcpuState, port: u16, size: u8, val: u32) {
        vcpu.io_port = port;
        vcpu.io_size = size;
        vcpu.io_is_in = 0;
        vcpu.io_data = val;
        vcpu.exit_instr_len = 1;
        dev.handle_io(vcpu);
    }

    fn pio_in(dev: &mut PlatformDevices, vcpu: &mut VmVcpuState, port: u16, size: u8) -> u32 {
        vcpu.io_port = port;
        vcpu.io_size = size;
        vcpu.io_is_in = 1;
        vcpu.exit_instr_len = 1;
        vcpu.rax = 0xDEAD_BEEF_CAFE_BABE;
        dev.handle_io(vcpu);
        match size {
            1 => (vcpu.rax & 0xFF) as u32,
            2 => (vcpu.rax & 0xFFFF) as u32,
            _ => vcpu.rax as u32,
        }
    }

    #[test]
    fn pci_type1_exposes_host_bridge_and_hides_unpopulated_slots() {
        let mut dev = PlatformDevices::new();
        let mut vcpu = VmVcpuState::new_protected_mode(0x10_0000, 0x0F_F000);

        // Slot 00:00.0 Host Bridge (Intel 8086:1237, class 0x06000000, header type 0x00).
        pio_out(&mut dev, &mut vcpu, 0xCF8, 4, pci_addr(0, 0, 0, 0x00));
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFC, 4), 0x1237_8086);
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFC, 2), 0x8086);
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFE, 2), 0x1237);

        pio_out(&mut dev, &mut vcpu, 0xCF8, 4, pci_addr(0, 0, 0, 0x08));
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFC, 4), 0x0600_0000);
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFF, 1), 0x06);

        pio_out(&mut dev, &mut vcpu, 0xCF8, 4, pci_addr(0, 0, 0, 0x0C));
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFE, 1), 0x00);

        // Unpopulated slots (00:01.0, 00:02.0 when wifi=None, 00:00.1, 01:00.0) read all-ones.
        for (bus, slot, func) in [(0, 1, 0), (0, 2, 0), (0, 0, 1), (1, 0, 0)] {
            pio_out(&mut dev, &mut vcpu, 0xCF8, 4, pci_addr(bus, slot, func, 0));
            assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFC, 4), 0xFFFF_FFFF);
            assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFC, 2), 0xFFFF);
            assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFD, 1), 0xFF);
        }
    }

    #[test]
    fn pci_type1_emulates_passthrough_intel_ax211_and_bar0_sizing_probe() {
        let ax211 = VirtualPciWifi {
            vendor_id: 0x8086,
            device_id: 0x51F0,
            bar0_gpa: 0xFE00_0000,
            bar0_size: 16 * 1024,
            irq_line: 11,
        };
        let mut dev = PlatformDevices::with_wifi_pci(Some(ax211));
        let mut vcpu = VmVcpuState::new_protected_mode(0x10_0000, 0x0F_F000);

        // Vendor / Device ID via 4-byte, 2-byte, and 1-byte reads.
        pio_out(&mut dev, &mut vcpu, 0xCF8, 4, pci_addr(0, 2, 0, 0x00));
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFC, 4), 0x51F0_8086);
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFC, 2), 0x8086);
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFE, 2), 0x51F0);
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFE, 1), 0xF0);
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFF, 1), 0x51);

        // Class 0x0280_0000 (Network / Wireless), Header Type 0x00, Subsystem IDs.
        pio_out(&mut dev, &mut vcpu, 0xCF8, 4, pci_addr(0, 2, 0, 0x08));
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFC, 4), 0x0280_0000);
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFE, 1), 0x80);
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFF, 1), 0x02);

        pio_out(&mut dev, &mut vcpu, 0xCF8, 4, pci_addr(0, 2, 0, 0x0C));
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFE, 1), 0x00);

        pio_out(&mut dev, &mut vcpu, 0xCF8, 4, pci_addr(0, 2, 0, 0x2C));
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFC, 4), 0x51F0_8086);

        // Interrupt pin (INTA# = 1) and IRQ line (11), plus 1-byte write to IRQ line.
        pio_out(&mut dev, &mut vcpu, 0xCF8, 4, pci_addr(0, 2, 0, 0x3C));
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFC, 4), 0x0000_010B);
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFC, 1), 11);
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFD, 1), 1);
        pio_out(&mut dev, &mut vcpu, 0xCFC, 1, 9);
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFC, 4), 0x0000_0109);

        // Command register RW via 2-byte and 1-byte accesses (Status bit 4 = Cap List set).
        pio_out(&mut dev, &mut vcpu, 0xCF8, 4, pci_addr(0, 2, 0, 0x04));
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFC, 2), 0x0006);
        pio_out(&mut dev, &mut vcpu, 0xCFC, 2, 0x0407);
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFC, 4), 0x0010_0407);
        pio_out(&mut dev, &mut vcpu, 0xCFC, 1, 0x06);
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFC, 2), 0x0406);

        // CapPtr 0x34 points to PM capability at 0x40.
        pio_out(&mut dev, &mut vcpu, 0xCF8, 4, pci_addr(0, 2, 0, 0x34));
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFC, 1), 0x40);

        // BAR0 initial GPA -> 0xFFFF_FFFF sizing probe -> 16 KiB size mask -> restore GPA.
        pio_out(&mut dev, &mut vcpu, 0xCF8, 4, pci_addr(0, 2, 0, 0x10));
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFC, 4), 0xFE00_0000);
        pio_out(&mut dev, &mut vcpu, 0xCFC, 4, 0xFFFF_FFFF);
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFC, 4), 0xFFFF_C000);
        pio_out(&mut dev, &mut vcpu, 0xCFC, 4, 0xFE00_0000);
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFC, 4), 0xFE00_0000);

        // Unpopulated function 00:02.1 still returns 0xFFFF_FFFF.
        pio_out(&mut dev, &mut vcpu, 0xCF8, 4, pci_addr(0, 2, 1, 0x00));
        assert_eq!(pio_in(&mut dev, &mut vcpu, 0xCFC, 4), 0xFFFF_FFFF);
    }
}
