// SPDX-License-Identifier: Apache-2.0
//! Legacy PC platform device emulation (`16550A` UART, PIC/PIT/CMOS/i8042/PCI-cfg),
//! CPUID hypervisor leaf, and MSR bank for Ring-3 Driver Domain VMs (`M79`).

use alloc::{string::String, vec, vec::Vec};
use rustic_sdk::vm::VmVcpuState;

/// Base I/O port for COM1 (`16550A` UART).
pub const UART_COM1_BASE: u16 = 0x3F8;
/// Line Status Register (`THRE | TEMT = 0x60`).
pub const UART_LSR_EMPTY: u8 = 0x60;
/// Maximum captured serial TX bytes per VM session.
pub const MAX_SERIAL_LOG_BYTES: usize = 4096;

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

// CPUID leaf 1 feature bits: Hypervisor Present (31) | SSE3 (0) | SSE4.1 (19) | SSE4.2 (20).
const CPUID_1_ECX: u32 = (1 << 31) | (1 << 0) | (1 << 19) | (1 << 20);
// FPU, TSC, MSR, PAE, CX8, APIC, SEP, PGE, CMOV, CLFSH, MMX, FXSR, SSE, SSE2.
const CPUID_1_EDX: u32 = 0x0788_A971;
// Extended leaf 0x8000_0001 EDX: SYSCALL (11) | NX (20) | PDPE1GB (26) | LM (29).
const CPUID_EXT1_EDX: u32 = (1 << 11) | (1 << 20) | (1 << 26) | (1 << 29);

/// Pure-Rust Ring-3 legacy PC platform chipset, UART, CPUID, and MSR emulator.
#[derive(Clone, Debug)]
pub struct PlatformDevices {
    /// Captured `16550A` COM1 TX bytes written by the guest.
    pub serial_out: Vec<u8>,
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
    /// Creates a reset PC platform device bank ready for Linux `bzImage` boot.
    pub fn new() -> Self {
        Self {
            serial_out: Vec::new(),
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
            self.pio_write(port, vcpu.io_data);
        }
        advance_rip(vcpu, 1);
    }

    /// Services a single `EXIT_CPUID` exit, advertising `"RusticOSVMM\0"` on leaf `0x4000_0000`.
    pub fn handle_cpuid(&mut self, vcpu: &mut VmVcpuState) {
        let (eax, ebx, ecx, edx) = match vcpu.rax as u32 {
            0x0000_0000 => (
                0x0000_000D,
                u32::from_le_bytes(*b"Genu"),
                u32::from_le_bytes(*b"ntel"),
                u32::from_le_bytes(*b"ineI"),
            ),
            0x0000_0001 => (0x0000_06F1, 0x0001_0800, CPUID_1_ECX, CPUID_1_EDX),
            CPUID_LEAF_HYPERVISOR => (
                CPUID_LEAF_HYPERVISOR + 1,
                u32::from_le_bytes(*b"Rust"),
                u32::from_le_bytes(*b"icOS"),
                u32::from_le_bytes(*b"VMM\0"),
            ),
            0x8000_0000 => (0x8000_0008, 0, 0, 0),
            0x8000_0001 => (0, 0, 1, CPUID_EXT1_EDX),
            0x8000_0008 => (0x0000_3027, 0, 0, 0),
            _ => (0, 0, 0, 0),
        };
        vcpu.rax = u64::from(eax);
        vcpu.rbx = u64::from(ebx);
        vcpu.rcx = u64::from(ecx);
        vcpu.rdx = u64::from(edx);
        advance_rip(vcpu, 2);
    }

    /// Services a single `EXIT_MSR_READ` (`is_write == false`) or `EXIT_MSR_WRITE` (`is_write == true`).
    pub fn handle_msr(&mut self, vcpu: &mut VmVcpuState, is_write: bool) {
        let msr = vcpu.rcx as u32;
        if is_write {
            let val = (vcpu.rdx << 32) | (vcpu.rax & 0xFFFF_FFFF);
            if msr == MSR_IA32_EFER {
                vcpu.efer = val;
            } else if let Some(slot) = self.msrs.iter_mut().find(|(k, _)| *k == msr) {
                slot.1 = val;
            } else if self.msrs.len() < MAX_STORED_MSRS {
                self.msrs.push((msr, val));
            }
        } else {
            let val = if msr == MSR_IA32_EFER {
                vcpu.efer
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
            0x020 | 0x0A0 | 0x040..=0x043 | 0x060 | 0x064 => 0,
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
            _ => match size {
                1 => 0xFF,
                2 => 0xFFFF,
                _ => 0xFFFF_FFFF,
            },
        }
    }

    fn pio_write(&mut self, port: u16, val: u32) {
        let byte = (val & 0xFF) as u8;
        let dlab = (self.uart_lcr & 0x80) != 0;
        match port {
            0x3F8 if dlab => self.uart_dll = byte,
            0x3F8 if self.serial_out.len() < MAX_SERIAL_LOG_BYTES => self.serial_out.push(byte),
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
            _ => {}
        }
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
        dev.handle_cpuid(&mut vcpu);
        assert_ne!(vcpu.rcx & (1 << 31), 0);
    }

    #[test]
    fn msr_read_write_round_trips_architectural_and_custom_registers() {
        let mut dev = PlatformDevices::new();
        let mut vcpu = VmVcpuState::new_protected_mode(0x10_0000, 0x0F_F000);

        vcpu.rcx = u64::from(MSR_IA32_APIC_BASE);
        dev.handle_msr(&mut vcpu, false);
        assert_eq!((vcpu.rdx << 32) | vcpu.rax, 0xFEE0_0900);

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
}
