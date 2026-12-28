// SPDX-License-Identifier: Apache-2.0
//! Full x86/x86-64 paged EPT-violation MMIO instruction decoder and unified platform
//! MMIO router (`VirtIO-MMIO`, `Local APIC`, `I/O APIC`, and `PCIe ECAM`) (`M95`).

use rustic_sdk::vm::VmVcpuState;

use crate::{
    apic::{IOAPIC_BASE, IOAPIC_SIZE, LAPIC_BASE, LAPIC_SIZE},
    devices::PlatformDevices,
    guest_mem::{GuestMem, fetch_guest_insn},
    pci_bus::{PCI_ECAM_BASE, PCI_ECAM_SIZE},
    virtio_mmio::{
        VIRTIO_BLK_GSI, VIRTIO_CONSOLE_GSI, VIRTIO_FS_GSI, VIRTIO_INPUT_GSI, VIRTIO_MMIO_NET_BASE,
        VIRTIO_MMIO_SLOT_SIZE, VIRTIO_NET_GSI, VIRTIO_SND_GSI, VIRTIO_VSOCK_GSI, VirtioMmioBus,
    },
};

/// Errors encountered while decoding an x86/x86-64 EPT-violation MMIO instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmioError {
    InstructionFetchOutOfBounds,
    UnsupportedOpcode(u8),
    TruncatedInstruction,
    UnsupportedAddressing,
}

trait MmioRouter {
    fn contains(&self, gpa: u64) -> bool;
    fn read32(&mut self, gpa: u64, size: u8) -> Option<u32>;
    fn write32(&mut self, gpa: u64, size: u8, val: u32, mem: &mut dyn GuestMem) -> bool;

    fn read(&mut self, gpa: u64, size: u8) -> u64 {
        if size == 8 {
            let lo = self.read32(gpa, 4).unwrap_or(0);
            let hi = gpa
                .checked_add(4)
                .and_then(|g| self.read32(g, 4))
                .unwrap_or(0);
            (u64::from(hi) << 32) | u64::from(lo)
        } else {
            u64::from(self.read32(gpa, size).unwrap_or(0))
        }
    }

    fn write(&mut self, gpa: u64, size: u8, val: u64, mem: &mut dyn GuestMem) -> bool {
        if size == 8 {
            let ok_lo = self.write32(gpa, 4, val as u32, mem);
            let ok_hi = gpa
                .checked_add(4)
                .is_some_and(|g| self.write32(g, 4, (val >> 32) as u32, mem));
            ok_lo && ok_hi
        } else {
            self.write32(gpa, size, val as u32, mem)
        }
    }
}

struct PlatformMmioRouter<'a> {
    bus: &'a mut VirtioMmioBus,
    devices: &'a mut PlatformDevices,
}

impl MmioRouter for PlatformMmioRouter<'_> {
    fn contains(&self, gpa: u64) -> bool {
        self.bus.contains_gpa(gpa)
            || (LAPIC_BASE..LAPIC_BASE + LAPIC_SIZE).contains(&gpa)
            || (IOAPIC_BASE..IOAPIC_BASE + IOAPIC_SIZE).contains(&gpa)
            || (PCI_ECAM_BASE..PCI_ECAM_BASE + PCI_ECAM_SIZE).contains(&gpa)
    }

    fn read32(&mut self, gpa: u64, size: u8) -> Option<u32> {
        if self.bus.contains_gpa(gpa) {
            return self.bus.mmio_read(gpa, size);
        }
        if let Some(off) = gpa.checked_sub(LAPIC_BASE).filter(|&o| o < LAPIC_SIZE) {
            return Some(self.devices.lapic.mmio_read(off));
        }
        if let Some(off) = gpa.checked_sub(IOAPIC_BASE).filter(|&o| o < IOAPIC_SIZE) {
            return Some(self.devices.ioapic.mmio_read(off));
        }
        if (PCI_ECAM_BASE..PCI_ECAM_BASE + PCI_ECAM_SIZE).contains(&gpa) {
            return self.devices.pci_bus.ecam_read(gpa, size);
        }
        None
    }

    fn write32(&mut self, gpa: u64, size: u8, val: u32, mem: &mut dyn GuestMem) -> bool {
        if self.bus.contains_gpa(gpa) {
            let ok = self.bus.mmio_write(gpa, size, val, mem);
            if ok {
                let slot = (gpa - VIRTIO_MMIO_NET_BASE) / VIRTIO_MMIO_SLOT_SIZE;
                if slot == 0 && self.bus.net_irq_pending() {
                    let _ = self.devices.raise_gsi(VIRTIO_NET_GSI);
                } else if slot == 1 && self.bus.console_irq_pending() {
                    let _ = self.devices.raise_gsi(VIRTIO_CONSOLE_GSI);
                } else if slot == 2 && self.bus.blk_irq_pending() {
                    let _ = self.devices.raise_gsi(VIRTIO_BLK_GSI);
                } else if slot == 3 && self.bus.snd_irq_pending() {
                    let _ = self.devices.raise_gsi(VIRTIO_SND_GSI);
                } else if slot == 4 && self.bus.input_irq_pending() {
                    let _ = self.devices.raise_gsi(VIRTIO_INPUT_GSI);
                } else if slot == 5 && self.bus.fs_irq_pending() {
                    let _ = self.devices.raise_gsi(VIRTIO_FS_GSI);
                } else if slot == 6 && self.bus.vsock_irq_pending() {
                    let _ = self.devices.raise_gsi(VIRTIO_VSOCK_GSI);
                }
            }
            return ok;
        }
        if let Some(off) = gpa.checked_sub(LAPIC_BASE).filter(|&o| o < LAPIC_SIZE) {
            self.devices.lapic.mmio_write(off, val);
            return true;
        }
        if let Some(off) = gpa.checked_sub(IOAPIC_BASE).filter(|&o| o < IOAPIC_SIZE) {
            self.devices.ioapic.mmio_write(off, val);
            return true;
        }
        if (PCI_ECAM_BASE..PCI_ECAM_BASE + PCI_ECAM_SIZE).contains(&gpa) {
            return self.devices.pci_bus.ecam_write(gpa, size, val);
        }
        false
    }
}

struct VirtioOnlyRouter<'a>(&'a mut VirtioMmioBus);

impl MmioRouter for VirtioOnlyRouter<'_> {
    fn contains(&self, gpa: u64) -> bool {
        self.0.contains_gpa(gpa)
    }

    fn read32(&mut self, gpa: u64, size: u8) -> Option<u32> {
        self.0.mmio_read(gpa, size)
    }

    fn write32(&mut self, gpa: u64, size: u8, val: u32, mem: &mut dyn GuestMem) -> bool {
        self.0.mmio_write(gpa, size, val, mem)
    }
}

/// Decodes and emulates an x86/x86-64 `EXIT_EPT_VIOLATION` across all platform MMIO regions:
/// - `0xD000_0000..0xD000_7000` -> [`VirtioMmioBus`] (asserting IOAPIC GSI 5..=11 on IRQ)
/// - `0xFEE0_0000..0xFEE0_1000` -> [`crate::apic::LocalApic`]
/// - `0xFEC0_0000..0xFEC0_1000` -> [`crate::apic::IoApic`]
/// - `0xB000_0000..0xB010_0000` -> [`crate::pci_bus::VirtualPciBus`] ECAM
pub fn handle_platform_mmio_exit(
    mem: &mut dyn GuestMem,
    vcpu: &mut VmVcpuState,
    bus: &mut VirtioMmioBus,
    devices: &mut PlatformDevices,
) -> Result<bool, MmioError> {
    let mut router = PlatformMmioRouter { bus, devices };
    decode_and_dispatch(mem, vcpu, &mut router)
}

/// Decodes and emulates an x86/x86-64 `EXIT_EPT_VIOLATION` strictly for the VirtIO-MMIO window.
pub fn handle_virtio_mmio_exit(
    mem: &mut dyn GuestMem,
    vcpu: &mut VmVcpuState,
    bus: &mut VirtioMmioBus,
) -> Result<bool, MmioError> {
    let mut router = VirtioOnlyRouter(bus);
    decode_and_dispatch(mem, vcpu, &mut router)
}

fn decode_and_dispatch(
    mem: &mut dyn GuestMem,
    vcpu: &mut VmVcpuState,
    router: &mut dyn MmioRouter,
) -> Result<bool, MmioError> {
    let gpa = vcpu.guest_phys_addr;
    if !router.contains(gpa) {
        return Ok(false);
    }

    let mut buf = [0u8; 15];
    let avail =
        fetch_guest_insn(mem, vcpu, &mut buf).ok_or(MmioError::InstructionFetchOutOfBounds)?;
    let s = &buf[..avail];

    let is_64 = (vcpu.efer & (1 << 10)) != 0 && (vcpu.cs_ar & (1 << 13)) != 0;
    let cs_32 = (vcpu.cs_ar & (1 << 14)) != 0;

    let (mut pos, mut op16, mut addr_ov, mut rex) = (0usize, false, false, None);
    while let Some(&byte) = s.get(pos) {
        match byte {
            0x66 => op16 = true,
            0x67 => addr_ov = true,
            0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 | 0xF0 | 0xF2 | 0xF3 => {}
            0x40..=0x4F if is_64 => {
                rex = Some(byte);
                pos += 1;
                break;
            }
            _ => break,
        }
        pos += 1;
    }

    let op = *s.get(pos).ok_or(MmioError::TruncatedInstruction)?;
    pos += 1;

    let rex_w = rex.is_some_and(|r| (r & 0x08) != 0);
    let rex_r = rex.is_some_and(|r| (r & 0x04) != 0);
    let op_sz: u8 = if rex_w {
        8
    } else if is_64 || cs_32 {
        if op16 { 2 } else { 4 }
    } else if op16 {
        4
    } else {
        2
    };
    let addr16 = !is_64 && ((!cs_32) ^ addr_ov);

    let len = match op {
        0x88..=0x8B => {
            let (reg, next) = parse_modrm(s, pos, rex_r, addr16)?;
            let w = if (op & 1) == 0 { 1 } else { op_sz };
            let is_read = (op & 2) != 0;
            rw_reg_mmio(router, mem, vcpu, (gpa, reg, w), (rex.is_some(), is_read));
            next
        }
        0xC6 | 0xC7 => {
            let (sub, ea) = parse_modrm(s, pos, false, addr16)?;
            if (sub & 7) != 0 {
                return Err(MmioError::UnsupportedOpcode(op));
            }
            let imm_len = if op == 0xC6 {
                1usize
            } else if op_sz == 2 {
                2
            } else {
                4
            };
            let imm_bytes = s
                .get(ea..ea + imm_len)
                .ok_or(MmioError::TruncatedInstruction)?;
            let mut raw = [0u8; 4];
            raw[..imm_len].copy_from_slice(imm_bytes);
            let write_sz = if op == 0xC6 { 1 } else { op_sz };
            let val: u64 = if write_sz == 8 {
                i64::from(i32::from_le_bytes(raw)) as u64
            } else {
                u64::from(u32::from_le_bytes(raw))
            };
            let _ = router.write(gpa, write_sz, val, mem);
            ea + imm_len
        }
        0xA0..=0xA3 => {
            let moffs = if is_64 {
                if addr_ov { 4 } else { 8 }
            } else if addr16 {
                2
            } else {
                4
            };
            if pos + moffs > avail {
                return Err(MmioError::TruncatedInstruction);
            }
            let w = if (op & 1) == 0 { 1 } else { op_sz };
            let is_read = op == 0xA0 || op == 0xA1;
            rw_reg_mmio(router, mem, vcpu, (gpa, 0, w), (rex.is_some(), is_read));
            pos + moffs
        }
        0x0F => {
            let op2 = *s.get(pos).ok_or(MmioError::TruncatedInstruction)?;
            pos += 1;
            match op2 {
                0xB6 | 0xB7 | 0xBE | 0xBF => {
                    let (reg, next) = parse_modrm(s, pos, rex_r, addr16)?;
                    let src_sz = if op2 == 0xB6 || op2 == 0xBE { 1u8 } else { 2u8 };
                    let sign_ext = op2 == 0xBE || op2 == 0xBF;
                    let raw = router.read(gpa, src_sz);
                    let ext: u64 = match (src_sz, sign_ext) {
                        (1, false) => raw & 0xFF,
                        (2, false) => raw & 0xFFFF,
                        (1, true) => i64::from(raw as u8 as i8) as u64,
                        (2, true) => i64::from(raw as u16 as i16) as u64,
                        _ => 0,
                    };
                    write_gpr_sized(vcpu, reg, op_sz, ext);
                    next
                }
                _ => return Err(MmioError::UnsupportedOpcode(op2)),
            }
        }
        _ => return Err(MmioError::UnsupportedOpcode(op)),
    };

    vcpu.rip = vcpu.rip.wrapping_add(len as u64);
    Ok(true)
}

fn write_gpr_sized(vcpu: &mut VmVcpuState, reg: u8, op_sz: u8, val: u64) {
    let dst = gpr_mut(vcpu, reg);
    match op_sz {
        2 => *dst = (*dst & !0xFFFF) | (val & 0xFFFF),
        4 => *dst = u64::from(val as u32), // 32-bit write zero-extends to 64 bits
        _ => *dst = val,
    }
}

fn rw_reg_mmio(
    router: &mut dyn MmioRouter,
    mem: &mut dyn GuestMem,
    vcpu: &mut VmVcpuState,
    (gpa, reg, sz): (u64, u8, u8),
    (has_rex, is_read): (bool, bool),
) {
    let hi8 = sz == 1 && !has_rex && (4..=7).contains(&reg);
    let (r, sh) = if hi8 { (reg - 4, 8u32) } else { (reg, 0u32) };
    let mask: u64 = match sz {
        1 => 0xFF,
        2 => 0xFFFF,
        4 => 0xFFFF_FFFF,
        _ => u64::MAX,
    };
    if is_read {
        let v = router.read(gpa, sz) & mask;
        let d = gpr_mut(vcpu, r);
        match sz {
            1 | 2 => *d = (*d & !(mask << sh)) | (v << sh),
            4 => *d = u64::from(v as u32),
            _ => *d = v,
        }
    } else {
        let val = (*gpr_mut(vcpu, r) >> sh) & mask;
        let _ = router.write(gpa, sz, val, mem);
    }
}

/// Parses an x86/x86-64 ModRM + optional SIB + displacement memory operand.
///
/// Note: per Intel SDM Vol 2A Table 2-2/2-5, `REX.B` and `REX.X` extend the base/index
/// register numbers without changing the structural presence of SIB (`rm == 4`),
/// RIP-relative/disp32 (`md == 0 && rm == 5`), or SIB disp32 (`md == 0 && sib_base == 5`).
fn parse_modrm(b: &[u8], pos: usize, rex_r: bool, addr16: bool) -> Result<(u8, usize), MmioError> {
    if addr16 {
        return Err(MmioError::UnsupportedAddressing);
    }
    let m = *b.get(pos).ok_or(MmioError::TruncatedInstruction)?;
    let (md, reg, rm) = (m >> 6, ((m >> 3) & 7) | (u8::from(rex_r) << 3), m & 7);
    if md == 3 {
        return Err(MmioError::UnsupportedAddressing);
    }
    let mut cur = pos + 1;
    if rm == 4 {
        let sib = *b.get(cur).ok_or(MmioError::TruncatedInstruction)?;
        cur += 1 + usize::from(md == 0 && (sib & 7) == 5) * 4;
    } else if md == 0 && rm == 5 {
        cur += 4;
    }
    cur += [0, 1, 4][usize::from(md)];
    (cur <= b.len())
        .then_some((reg, cur))
        .ok_or(MmioError::TruncatedInstruction)
}

fn gpr_mut(v: &mut VmVcpuState, reg: u8) -> &mut u64 {
    [
        &mut v.rax, &mut v.rcx, &mut v.rdx, &mut v.rbx, &mut v.rsp, &mut v.rbp, &mut v.rsi,
        &mut v.rdi, &mut v.r8, &mut v.r9, &mut v.r10, &mut v.r11, &mut v.r12, &mut v.r13,
        &mut v.r14, &mut v.r15,
    ][usize::from(reg & 0xF)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        apic::{IOAPIC_VERSION_VALUE, LAPIC_VERSION_VALUE},
        guest_mem::SliceGuestMem,
        pci_bus::{VirtualPciBar, VirtualPciBus, VirtualPciDevice},
        virtio_mmio::{
            DEFAULT_VIRTIO_MAC, VIRTIO_MMIO_BLK_BASE, VIRTIO_MMIO_CONSOLE_BASE,
            VIRTIO_MMIO_INPUT_BASE, VIRTIO_MMIO_MAGIC, VIRTIO_MMIO_SND_BASE,
        },
    };
    use alloc::vec;

    fn setup_64bit_high_half_page_tables(mem: &mut dyn GuestMem) -> u64 {
        let pml4 = 0x1000u64;
        let pdpt = 0x2000u64;
        let pd = 0x3000u64;
        let pt = 0x4000u64;
        // Map 0xffffffff81000000 -> GPA 0x8000 (4 KiB)
        assert!(mem.write_u64(pml4 + 511 * 8, pdpt | 0x3));
        assert!(mem.write_u64(pdpt + 510 * 8, pd | 0x3));
        assert!(mem.write_u64(pd + 8 * 8, pt | 0x3));
        assert!(mem.write_u64(pt, 0x8000 | 0x3));
        pml4
    }

    #[test]
    fn paged_64bit_mmio_decodes_mov_rex_movzx_movsx_mov_imm_and_routes_all_regions() {
        let mut ram = vec![0u8; 0x2_0000];
        let mut mem = SliceGuestMem::new(&mut ram);
        let cr3 = setup_64bit_high_half_page_tables(&mut mem);

        let mut pci = VirtualPciBus::new();
        let mut wifi = VirtualPciDevice::new(2, 0x8086, 0x51F0);
        assert!(wifi.set_bar(
            0,
            VirtualPciBar {
                base_gpa: 0xFE00_0000,
                size: 16 * 1024,
                is_64bit: false,
                prefetchable: false,
            }
        ));
        assert!(pci.add_device(wifi));

        let mut devices = PlatformDevices::with_pci_bus(pci);
        let mut bus = VirtioMmioBus::new();
        let mut vcpu = VmVcpuState::new_long_mode(0xFFFF_FFFF_8100_0000, 0x7000, cr3);

        // Emit a sequence of 64-bit kernel instructions at GPA 0x8000 (GVA 0xffffffff81000000):
        // 1) `49 8B 00`       : mov rax, [r8]             (64-bit REX.W+B read of VirtIO magic|ver)
        // 2) `44 8B 4F 30`    : mov r9d, [rdi+0x30]       (32-bit REX.R read of LAPIC VERSION)
        // 3) `C7 07 01 00 00 00`: mov dword ptr [rdi], 1  (MOV imm32 to IOAPIC IOREGSEL = 1)
        // 4) `8B 57 10`       : mov edx, [rdi+0x10]       (32-bit read of IOAPIC IOWIN -> VER)
        // 5) `4C 0F B6 16`    : movzx r10, byte ptr [rsi] (64-bit REX.W+R MOVZX from ECAM vendor lo)
        // 6) `4C 0F B7 1E`    : movzx r11, word ptr [rsi] (64-bit REX.W+R MOVZX from ECAM vendor16)
        // 7) `48 0F BE 1E`    : movsx rbx, byte ptr [rsi] (64-bit REX.W MOVSX of 0x86 -> -122)
        // 8) `0F BF 0E`       : movsx ecx, word ptr [rsi] (32-bit MOVSX of 0x8086 -> 0xFFFF_8086)
        // 9) `66 C7 46 52 81 00`: mov word ptr [rsi+0x52], 0x0081 (ECAM MSI enable write!)
        let code: &[u8] = &[
            0x49, 0x8B, 0x00, // 0..3
            0x44, 0x8B, 0x4F, 0x30, // 3..7
            0xC7, 0x07, 0x01, 0x00, 0x00, 0x00, // 7..13
            0x8B, 0x57, 0x10, // 13..16
            0x4C, 0x0F, 0xB6, 0x16, // 16..20
            0x4C, 0x0F, 0xB7, 0x1E, // 20..24
            0x48, 0x0F, 0xBE, 0x1E, // 24..28
            0x0F, 0xBF, 0x0E, // 28..31
            0x66, 0xC7, 0x46, 0x52, 0x81, 0x00, // 31..37
        ];
        assert!(mem.write_bytes(0x8000, code));

        // 1) 64-bit MOV from VirtIO-MMIO Net offset 0x00 (lo=magic, hi=version=2)
        vcpu.guest_phys_addr = VIRTIO_MMIO_NET_BASE;
        assert_eq!(
            handle_platform_mmio_exit(&mut mem, &mut vcpu, &mut bus, &mut devices),
            Ok(true)
        );
        assert_eq!(vcpu.rax, (2u64 << 32) | u64::from(VIRTIO_MMIO_MAGIC));

        // 2) 32-bit REX.R MOV from LAPIC VERSION (0xFEE0_0030)
        vcpu.r9 = u64::MAX;
        vcpu.guest_phys_addr = LAPIC_BASE + 0x30;
        assert_eq!(
            handle_platform_mmio_exit(&mut mem, &mut vcpu, &mut bus, &mut devices),
            Ok(true)
        );
        assert_eq!(vcpu.r9, u64::from(LAPIC_VERSION_VALUE));

        // 3) MOV imm32 to IOAPIC IOREGSEL (0xFEC0_0000) = 1
        vcpu.guest_phys_addr = IOAPIC_BASE;
        assert_eq!(
            handle_platform_mmio_exit(&mut mem, &mut vcpu, &mut bus, &mut devices),
            Ok(true)
        );

        // 4) MOV from IOAPIC IOWIN (0xFEC0_0010) -> IOAPICVER
        vcpu.guest_phys_addr = IOAPIC_BASE + 0x10;
        assert_eq!(
            handle_platform_mmio_exit(&mut mem, &mut vcpu, &mut bus, &mut devices),
            Ok(true)
        );
        assert_eq!(vcpu.rdx, u64::from(IOAPIC_VERSION_VALUE));

        // 5) MOVZX r10, byte [ECAM 00:02.0 + 0x00] -> 0x86 (low byte of 0x8086)
        let ecam_slot2 = PCI_ECAM_BASE + (2u64 << 15);
        vcpu.r10 = u64::MAX;
        vcpu.guest_phys_addr = ecam_slot2;
        assert_eq!(
            handle_platform_mmio_exit(&mut mem, &mut vcpu, &mut bus, &mut devices),
            Ok(true)
        );
        assert_eq!(vcpu.r10, 0x86);

        // 6) MOVZX r11, word [ECAM 00:02.0 + 0x00] -> 0x8086
        vcpu.r11 = u64::MAX;
        vcpu.guest_phys_addr = ecam_slot2;
        assert_eq!(
            handle_platform_mmio_exit(&mut mem, &mut vcpu, &mut bus, &mut devices),
            Ok(true)
        );
        assert_eq!(vcpu.r11, 0x8086);

        // 7) MOVSX rbx, byte [0x86] -> 0xFFFF_FFFF_FFFF_FF86
        vcpu.guest_phys_addr = ecam_slot2;
        assert_eq!(
            handle_platform_mmio_exit(&mut mem, &mut vcpu, &mut bus, &mut devices),
            Ok(true)
        );
        assert_eq!(vcpu.rbx, 0xFFFF_FFFF_FFFF_FF86);

        // 8) MOVSX ecx, word [0x8086] -> 0x0000_0000_FFFF_8086 (32-bit zero-extended)
        vcpu.rcx = u64::MAX;
        vcpu.guest_phys_addr = ecam_slot2;
        assert_eq!(
            handle_platform_mmio_exit(&mut mem, &mut vcpu, &mut bus, &mut devices),
            Ok(true)
        );
        assert_eq!(vcpu.rcx, 0x0000_0000_FFFF_8086);

        // 9) MOV word [ECAM 00:02.0 + 0x52], 0x0081 -> enables MSI on slot 2!
        vcpu.guest_phys_addr = ecam_slot2 + 0x52;
        assert_eq!(
            handle_platform_mmio_exit(&mut mem, &mut vcpu, &mut bus, &mut devices),
            Ok(true)
        );
        assert_eq!(vcpu.rip, 0xFFFF_FFFF_8100_0000 + code.len() as u64);
        assert!(devices.pci_bus.device(2).unwrap().msi_enabled());
        assert_eq!(devices.pci_bus.take_msi_updates().len(), 1);

        // Unmapped GPA returns Ok(false).
        vcpu.guest_phys_addr = 0x1234_5000;
        assert_eq!(
            handle_platform_mmio_exit(&mut mem, &mut vcpu, &mut bus, &mut devices),
            Ok(false)
        );
        // Verify VirtIO MAC still intact.
        assert_eq!(bus.stats().mac, DEFAULT_VIRTIO_MAC);
    }

    #[test]
    fn virtio_mmio_write_asserts_ioapic_gsi5_and_gsi6_into_lapic() {
        let mut ram = vec![0u8; 0x3_0000];
        let mut mem = SliceGuestMem::new(&mut ram);
        let mut bus = VirtioMmioBus::new();
        let mut devices = PlatformDevices::new();

        // Program IOAPIC GSI 5 -> vector 0x35 (virtio-net) and GSI 6 -> vector 0x36 (virtio-console).
        for (gsi, vec_id) in [(VIRTIO_NET_GSI, 0x35u32), (VIRTIO_CONSOLE_GSI, 0x36u32)] {
            devices.ioapic.mmio_write(0x00, 0x10 + u32::from(gsi) * 2);
            devices.ioapic.mmio_write(0x10, vec_id);
        }

        // Configure console TX queue 1 and post 4 bytes.
        for (off, val) in [
            (0x30, 1u32),
            (0x38, 4),
            (0x80, 0x4000),
            (0x90, 0x5000),
            (0xA0, 0x6000),
            (0x44, 1),
        ] {
            assert!(bus.mmio_write(VIRTIO_MMIO_CONSOLE_BASE + off, 4, val, &mut mem));
        }
        assert!(mem.write_bytes(0x7000, b"hi!\n"));
        assert!(mem.write_u64(0x4000, 0x7000));
        assert!(mem.write_u32(0x4008, 4));
        assert!(mem.write_u16(0x5002, 1));

        // Guest executes `mov dword ptr [rdi+0x50], 1` (C7 47 50 01 00 00 00) on console slot.
        assert!(mem.write_bytes(0x1000, &[0xC7, 0x47, 0x50, 0x01, 0x00, 0x00, 0x00]));
        let mut vcpu = VmVcpuState::new_protected_mode(0x1000, 0x3000);
        vcpu.guest_phys_addr = VIRTIO_MMIO_CONSOLE_BASE + 0x50;
        assert_eq!(
            handle_platform_mmio_exit(&mut mem, &mut vcpu, &mut bus, &mut devices),
            Ok(true)
        );
        assert_eq!(bus.console.take_tx_bytes(), b"hi!\n");
        assert_eq!(devices.lapic.pop_deliverable_vector(), Some(0x36));
        devices.lapic.eoi();

        // Program IOAPIC GSI 7 -> vector 0x37 (virtio-blk) and verify QueueNotify asserts GSI 7.
        devices
            .ioapic
            .mmio_write(0x00, 0x10 + u32::from(VIRTIO_BLK_GSI) * 2);
        devices.ioapic.mmio_write(0x10, 0x37);
        for (off, val) in [
            (0x30, 0u32),
            (0x38, 4),
            (0x80, 0x8000),
            (0x90, 0x9000),
            (0xA0, 0xA000),
            (0x44, 1),
        ] {
            assert!(bus.mmio_write(VIRTIO_MMIO_BLK_BASE + off, 4, val, &mut mem));
        }
        // Flush request: 16B header (type=4 FLUSH) + 1B status.
        assert!(mem.write_u32(0xB000, crate::virtio_blk::VIRTIO_BLK_T_FLUSH));
        assert!(mem.write_u64(0x8000, 0xB000));
        assert!(mem.write_u32(0x8008, 16));
        assert!(mem.write_u16(0x800C, 1)); // NEXT
        assert!(mem.write_u16(0x800E, 1));
        assert!(mem.write_u64(0x8010, 0xB100));
        assert!(mem.write_u32(0x8018, 1));
        assert!(mem.write_u16(0x801C, 2)); // WRITE
        assert!(mem.write_u16(0x9002, 1));

        // Guest executes `mov dword ptr [rdi+0x50], 0` (C7 47 50 00 00 00 00) on blk slot.
        assert!(mem.write_bytes(0x1100, &[0xC7, 0x47, 0x50, 0x00, 0x00, 0x00, 0x00]));
        let mut vcpu_blk = VmVcpuState::new_protected_mode(0x1100, 0x3000);
        vcpu_blk.guest_phys_addr = VIRTIO_MMIO_BLK_BASE + 0x50;
        assert_eq!(
            handle_platform_mmio_exit(&mut mem, &mut vcpu_blk, &mut bus, &mut devices),
            Ok(true)
        );
        assert_eq!(mem.read_u8(0xB100), Some(0));
        assert_eq!(devices.lapic.pop_deliverable_vector(), Some(0x37));
        devices.lapic.eoi();

        // Program IOAPIC GSI 8 -> 0x38 (virtio-snd) & GSI 9 -> 0x39 (virtio-input) and verify routing.
        for (gsi, vec_id) in [(VIRTIO_SND_GSI, 0x38u32), (VIRTIO_INPUT_GSI, 0x39u32)] {
            devices.ioapic.mmio_write(0x00, 0x10 + u32::from(gsi) * 2);
            devices.ioapic.mmio_write(0x10, vec_id);
        }
        // VirtIO-Snd Queue 0 notify asserts GSI 8 -> 0x38.
        for (off, val) in [
            (0x30, 0u32),
            (0x38, 4),
            (0x80, 0xC000),
            (0x90, 0xD000),
            (0xA0, 0xE000),
            (0x44, 1),
        ] {
            assert!(bus.mmio_write(VIRTIO_MMIO_SND_BASE + off, 4, val, &mut mem));
        }
        assert!(mem.write_u32(0xF000, crate::virtio_snd::VIRTIO_SND_R_PCM_PREPARE));
        assert!(mem.write_u32(0xF004, 0));
        assert!(mem.write_u64(0xC000, 0xF000));
        assert!(mem.write_u32(0xC008, 8));
        assert!(mem.write_u16(0xC00C, 1));
        assert!(mem.write_u16(0xC00E, 1));
        assert!(mem.write_u64(0xC010, 0xF100));
        assert!(mem.write_u32(0xC018, 4));
        assert!(mem.write_u16(0xC01C, 2));
        assert!(mem.write_u16(0xD002, 1));
        assert!(mem.write_bytes(0x1200, &[0xC7, 0x47, 0x50, 0x00, 0x00, 0x00, 0x00]));
        let mut vcpu_snd = VmVcpuState::new_protected_mode(0x1200, 0x3000);
        vcpu_snd.guest_phys_addr = VIRTIO_MMIO_SND_BASE + 0x50;
        assert_eq!(
            handle_platform_mmio_exit(&mut mem, &mut vcpu_snd, &mut bus, &mut devices),
            Ok(true)
        );
        assert_eq!(devices.lapic.pop_deliverable_vector(), Some(0x38));
        devices.lapic.eoi();

        // VirtIO-Input Queue 1 (statusq) notify asserts GSI 9 -> 0x39.
        for (off, val) in [
            (0x30, 1u32),
            (0x38, 4),
            (0x80, 0x1_0000),
            (0x90, 0x1_1000),
            (0xA0, 0x1_2000),
            (0x44, 1),
        ] {
            assert!(bus.mmio_write(VIRTIO_MMIO_INPUT_BASE + off, 4, val, &mut mem));
        }
        assert!(mem.write_u64(
            0x1_3000,
            crate::dd_ctrl::DdInputEvent::new(1, 30, 1).pack_u64()
        ));
        assert!(mem.write_u64(0x1_0000, 0x1_3000));
        assert!(mem.write_u32(0x1_0008, 8));
        assert!(mem.write_u16(0x1_1002, 1));
        assert!(mem.write_bytes(0x1300, &[0xC7, 0x47, 0x50, 0x01, 0x00, 0x00, 0x00]));
        let mut vcpu_inp = VmVcpuState::new_protected_mode(0x1300, 0x3000);
        vcpu_inp.guest_phys_addr = VIRTIO_MMIO_INPUT_BASE + 0x50;
        assert_eq!(
            handle_platform_mmio_exit(&mut mem, &mut vcpu_inp, &mut bus, &mut devices),
            Ok(true)
        );
        assert_eq!(devices.lapic.pop_deliverable_vector(), Some(0x39));
        devices.lapic.eoi();
    }

    #[test]
    fn decodes_64bit_mov_write_rex_xb_sib_and_moffs8() {
        let mut ram = vec![0u8; 0x2_0000];
        let mut mem = SliceGuestMem::new(&mut ram);
        let cr3 = setup_64bit_high_half_page_tables(&mut mem);

        let mut pci = VirtualPciBus::new();
        assert!(pci.add_device(VirtualPciDevice::new(2, 0x8086, 0x51F0)));
        let mut devices = PlatformDevices::with_pci_bus(pci);
        let mut bus = VirtioMmioBus::new();
        let mut vcpu = VmVcpuState::new_long_mode(0xFFFF_FFFF_8100_0000, 0x7000, cr3);

        // 1) `4B 89 44 88 54` : mov [r8 + r9*4 + 0x54], rax (64-bit REX.W+X+B SIB write -> MSI addr lo+hi)
        // 2) `A0 00 00 00 B0 00 00 00 00` : mov al, [moffs64] (8-bit moffs read of ECAM vendor lo = 0x86)
        // 3) `A2 3C 00 00 B0 00 00 00 00` : mov [moffs64], al (8-bit moffs write to ECAM irq_line)
        let code: &[u8] = &[
            0x4B, 0x89, 0x44, 0x88, 0x54, // 0..5
            0xA0, 0x00, 0x00, 0x00, 0xB0, 0x00, 0x00, 0x00, 0x00, // 5..14
            0xA2, 0x3C, 0x00, 0x00, 0xB0, 0x00, 0x00, 0x00, 0x00, // 14..23
        ];
        assert!(mem.write_bytes(0x8000, code));

        let ecam_slot2 = PCI_ECAM_BASE + (2u64 << 15);
        vcpu.rax = 0x0000_0001_FEE0_0000;
        vcpu.guest_phys_addr = ecam_slot2 + 0x54;
        assert_eq!(
            handle_platform_mmio_exit(&mut mem, &mut vcpu, &mut bus, &mut devices),
            Ok(true)
        );
        assert_eq!(
            devices.pci_bus.device(2).unwrap().msi_address(),
            0x0000_0001_FEE0_0000
        );

        vcpu.rax = 0x1122_3344_5566_7700;
        vcpu.guest_phys_addr = ecam_slot2;
        assert_eq!(
            handle_platform_mmio_exit(&mut mem, &mut vcpu, &mut bus, &mut devices),
            Ok(true)
        );
        assert_eq!(vcpu.rax, 0x1122_3344_5566_7786);

        vcpu.rax = 0x09;
        vcpu.guest_phys_addr = ecam_slot2 + 0x3C;
        assert_eq!(
            handle_platform_mmio_exit(&mut mem, &mut vcpu, &mut bus, &mut devices),
            Ok(true)
        );
        assert_eq!(devices.pci_bus.device(2).unwrap().irq_line, 9);
        assert_eq!(vcpu.rip, 0xFFFF_FFFF_8100_0000 + code.len() as u64);
    }

    #[test]
    fn virtio_fs_and_vsock_mmio_gate_and_assert_gsi10_and_gsi11() {
        use crate::virtio_mmio::{
            DEFAULT_FS_TAG, VIRTIO_DEV_FS, VIRTIO_DEV_VSOCK, VIRTIO_MMIO_FS_BASE,
            VIRTIO_MMIO_VSOCK_BASE, VSOCK_GUEST_CID, VSOCK_HOST_CID, VSOCK_PORT_APP_CTRL,
            VirtioMmioFs, VirtioMmioVsock,
        };
        use crate::virtio_vsock::{VIRTIO_VSOCK_OP_REQUEST, VIRTIO_VSOCK_TYPE_STREAM, VsockHeader};

        let mut ram = vec![0u8; 0x3_0000];
        let mut mem = SliceGuestMem::new(&mut ram);
        let mut bus = VirtioMmioBus::new();
        let mut devices = PlatformDevices::new();

        // Driver-Domain default bus keeps slots 5 and 6 disabled (returns Ok(false)).
        assert!(mem.write_bytes(0x1000, &[0x8B, 0x47, 0x08])); // mov eax, [rdi+0x08]
        let mut v = VmVcpuState::new_protected_mode(0x1000, 0x3000);
        v.guest_phys_addr = VIRTIO_MMIO_FS_BASE + 0x08;
        assert_eq!(
            handle_platform_mmio_exit(&mut mem, &mut v, &mut bus, &mut devices),
            Ok(false)
        );
        v.guest_phys_addr = VIRTIO_MMIO_VSOCK_BASE + 0x08;
        assert_eq!(
            handle_platform_mmio_exit(&mut mem, &mut v, &mut bus, &mut devices),
            Ok(false)
        );

        // Enable App-Domain virtio-fs (slot 5, GSI 10) and virtio-vsock (slot 6, GSI 11).
        bus.enable_fs(VirtioMmioFs::new("/home/rustic", DEFAULT_FS_TAG));
        let mut vsock = VirtioMmioVsock::new();
        assert!(vsock.listen(VSOCK_PORT_APP_CTRL));
        bus.enable_vsock(vsock);

        for (gsi, vec_id) in [(VIRTIO_FS_GSI, 0x3Au32), (VIRTIO_VSOCK_GSI, 0x3Bu32)] {
            devices.ioapic.mmio_write(0x00, 0x10 + u32::from(gsi) * 2);
            devices.ioapic.mmio_write(0x10, vec_id);
        }

        // Verify DeviceID reads via EPT MMIO decoder.
        v.rip = 0x1000;
        v.guest_phys_addr = VIRTIO_MMIO_FS_BASE + 0x08;
        assert_eq!(
            handle_platform_mmio_exit(&mut mem, &mut v, &mut bus, &mut devices),
            Ok(true)
        );
        assert_eq!(v.rax, u64::from(VIRTIO_DEV_FS));

        v.rip = 0x1000;
        v.guest_phys_addr = VIRTIO_MMIO_VSOCK_BASE + 0x08;
        assert_eq!(
            handle_platform_mmio_exit(&mut mem, &mut v, &mut bus, &mut devices),
            Ok(true)
        );
        assert_eq!(v.rax, u64::from(VIRTIO_DEV_VSOCK));

        // VirtIO-FS Queue 1 (requestq) FUSE_STATFS notify asserts GSI 10 -> 0x3A.
        for (off, val) in [
            (0x30, 1u32),
            (0x38, 4),
            (0x80, 0x4000),
            (0x90, 0x5000),
            (0xA0, 0x6000),
            (0x44, 1),
        ] {
            assert!(bus.mmio_write(VIRTIO_MMIO_FS_BASE + off, 4, val, &mut mem));
        }
        assert!(mem.write_u32(0x7000, 40)); // len
        assert!(mem.write_u32(0x7004, crate::virtio_fs::FUSE_STATFS));
        assert!(mem.write_u64(0x7008, 1)); // unique
        assert!(mem.write_u64(0x7010, 1)); // root nodeid
        assert!(mem.write_u64(0x4000, 0x7000));
        assert!(mem.write_u32(0x4008, 40));
        assert!(mem.write_u16(0x400C, 1)); // NEXT
        assert!(mem.write_u16(0x400E, 1));
        assert!(mem.write_u64(0x4010, 0x7100));
        assert!(mem.write_u32(0x4018, 128));
        assert!(mem.write_u16(0x401C, 2)); // WRITE
        assert!(mem.write_u16(0x5002, 1));
        assert!(mem.write_bytes(0x1100, &[0xC7, 0x47, 0x50, 0x01, 0x00, 0x00, 0x00]));
        let mut v_fs = VmVcpuState::new_protected_mode(0x1100, 0x3000);
        v_fs.guest_phys_addr = VIRTIO_MMIO_FS_BASE + 0x50;
        assert_eq!(
            handle_platform_mmio_exit(&mut mem, &mut v_fs, &mut bus, &mut devices),
            Ok(true)
        );
        assert_eq!(devices.lapic.pop_deliverable_vector(), Some(0x3A));
        devices.lapic.eoi();

        // VirtIO-Vsock Queue 1 (txq) OP_REQUEST notify asserts GSI 11 -> 0x3B.
        for (off, val) in [
            (0x30, 1u32),
            (0x38, 4),
            (0x80, 0x8000),
            (0x90, 0x9000),
            (0xA0, 0xA000),
            (0x44, 1),
        ] {
            assert!(bus.mmio_write(VIRTIO_MMIO_VSOCK_BASE + off, 4, val, &mut mem));
        }
        let req = VsockHeader {
            src_cid: VSOCK_GUEST_CID,
            dst_cid: VSOCK_HOST_CID,
            src_port: 12_345,
            dst_port: VSOCK_PORT_APP_CTRL,
            len: 0,
            sock_type: VIRTIO_VSOCK_TYPE_STREAM,
            op: VIRTIO_VSOCK_OP_REQUEST,
            flags: 0,
            buf_alloc: 4096,
            fwd_cnt: 0,
        };
        assert!(mem.write_bytes(0xB000, &req.encode()));
        assert!(mem.write_u64(0x8000, 0xB000));
        assert!(mem.write_u32(0x8008, 44));
        assert!(mem.write_u16(0x9002, 1));
        assert!(mem.write_bytes(0x1200, &[0xC7, 0x47, 0x50, 0x01, 0x00, 0x00, 0x00]));
        let mut v_vsock = VmVcpuState::new_protected_mode(0x1200, 0x3000);
        v_vsock.guest_phys_addr = VIRTIO_MMIO_VSOCK_BASE + 0x50;
        assert_eq!(
            handle_platform_mmio_exit(&mut mem, &mut v_vsock, &mut bus, &mut devices),
            Ok(true)
        );
        assert_eq!(devices.lapic.pop_deliverable_vector(), Some(0x3B));
        devices.lapic.eoi();
        assert!(bus.vsock.as_mut().unwrap().accept_stream().is_some());
    }
}
