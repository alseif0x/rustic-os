// SPDX-License-Identifier: Apache-2.0
//! Ring-3 Intel VT-x / AMD-V hypervisor capability contract (`M71`/`M78`).
//!
//! Call numbers occupy `52..=57`, `59`, and `63`, strictly disjoint from process (`0..=3`, `60`),
//! IPC (`4..=8`), block (`9..=14`), runtime (`15..=20`), heap (`21..=23`, `58`),
//! VMO (`24..=29`), thread (`30..=35`, `46..=47`), hw (`36..=43`, `48..=51`, `61..=62`),
//! and time (`44..=45`). Errors reuse [`crate::runtime::Error`].
//!
//! | RAX | Name | RDI | RSI | RDX | Result |
//! | --- | --- | --- | --- | --- | --- |
//! | 52 | [`VM_CAPS`] | 0 | 0 | 0 | Capability bitmask (`CAP_*`) |
//! | 53 | [`VM_CREATE`] | Flags (`0`) | 0 | 0 | `vm_handle` (domain `5`) |
//! | 54 | [`VM_MAP_EPT`] | `vm_handle` | `gpa_4k \| ept_rights` | `vmo_handle` | 0 |
//! | 55 | [`VM_RUN`] | `vm_handle` | `vcpu_state_va` | `vcpu_state_len` | `exit_reason` |
//! | 56 | [`VM_DESTROY`] | `vm_handle` | 0 | 0 | 0 |
//! | 57 | [`VM_ATTACH_PCI`] | `vm_handle` | `pci_dev_handle` | 0 | 0 |
//! | 59 | [`VM_MAP_PCI_BAR`] | `vm_handle` | `gpa_4k \| bar_index` | `pci_dev_handle` | mapped_bytes |
//! | 63 | [`VM_BIND_PCI_IRQ`] | `vm_handle` | `irq_handle` | `guest_vector` (`0` = unbind, `32..=255` = bind) | 0 |

pub use crate::runtime::Error;

/// Extension version of the hypervisor capability contract.
pub const VERSION: u32 = 2;

pub const VM_CAPS: u64 = 52;
pub const VM_CREATE: u64 = 53;
pub const VM_MAP_EPT: u64 = 54;
pub const VM_RUN: u64 = 55;
pub const VM_DESTROY: u64 = 56;
pub const VM_ATTACH_PCI: u64 = 57;
pub const VM_MAP_PCI_BAR: u64 = 59;
pub const VM_BIND_PCI_IRQ: u64 = 63;

/// Handle domain tag assigned to Ring-3 VM capability handles.
pub const VM_HANDLE_DOMAIN: u8 = 5;
/// Maximum concurrent hardware VMs supported across the kernel.
pub const MAX_VMS: usize = 4;
/// Maximum host PCI MSI/MSI-X IRQ handles concurrently forwarded into one VM.
pub const MAX_VM_BOUND_IRQS: usize = 8;
/// Maximum guest physical address permitted in 4-level 48-bit EPT (256 GiB cap).
pub const MAX_GUEST_PHYS_ADDR: u64 = 0x0000_0040_0000_0000;

/// Hardware capability bits returned by [`VM_CAPS`].
pub const CAP_VMX: u64 = 1 << 0;
pub const CAP_EPT: u64 = 1 << 1;
pub const CAP_UNRESTRICTED_GUEST: u64 = 1 << 2;
pub const CAP_VPID: u64 = 1 << 3;
pub const CAP_IOMMU: u64 = 1 << 4;
pub const CAP_SVM: u64 = 1 << 5;
pub const CAP_NPT: u64 = 1 << 6;
pub const CAP_IRQ_INJECT: u64 = 1 << 7;
pub const CAP_VMRESUME: u64 = 1 << 8;
pub const CAP_PCI_IRQ_FORWARD: u64 = 1 << 9;

/// vCPU state control/status flags packed into `VmVcpuState::flags`.
pub const VCPU_FLAG_UNRESTRICTED_GUEST: u16 = 1 << 0;
pub const VCPU_FLAG_SYNC_SREGS: u16 = 1 << 1;
pub const VCPU_FLAG_RESUMED: u16 = 1 << 2;
pub const VCPU_FLAG_IRQ_WINDOW: u16 = 1 << 3;

/// Extended Page Table (EPT) memory permission bits packed into bits `0..3` of `RSI` in [`VM_MAP_EPT`].
pub const EPT_READ: u64 = 1 << 0;
pub const EPT_WRITE: u64 = 1 << 1;
pub const EPT_EXEC: u64 = 1 << 2;
pub const EPT_RWX: u64 = EPT_READ | EPT_WRITE | EPT_EXEC;

/// Intel SDM Vol 3C Appendix C basic VM-Exit reason codes surfaced to Ring-3 VMMs.
pub const EXIT_EXCEPTION_OR_NMI: u32 = 0;
pub const EXIT_EXTERNAL_INTERRUPT: u32 = 1;
pub const EXIT_TRIPLE_FAULT: u32 = 2;
pub const EXIT_INTERRUPT_WINDOW: u32 = 7;
pub const EXIT_NMI_WINDOW: u32 = 8;
pub const EXIT_CPUID: u32 = 10;
pub const EXIT_HLT: u32 = 12;
pub const EXIT_VMCALL: u32 = 18;
pub const EXIT_CR_ACCESS: u32 = 28;
pub const EXIT_IO: u32 = 30;
pub const EXIT_MSR_READ: u32 = 31;
pub const EXIT_MSR_WRITE: u32 = 32;
pub const EXIT_INVALID_GUEST_STATE: u32 = 33;
pub const EXIT_EPT_VIOLATION: u32 = 48;
pub const EXIT_EPT_MISCONFIG: u32 = 49;
pub const EXIT_PREEMPTION_TIMER: u32 = 52;
pub const EXIT_XSETBV: u32 = 55;
/// Sentinel exit reason returned when `VMLAUNCH` itself failed (`vm_instr_error` holds SDM code).
pub const EXIT_ENTRY_FAILED: u32 = 0xFFFF_FFFF;

/// Packs a 4 KiB-aligned guest physical address and non-zero EPT rights (`1..=7`) into `RSI`.
pub const fn pack_ept_gpa(gpa: u64, rights: u64) -> Option<u64> {
    if (gpa & 0xFFF) != 0 || gpa >= MAX_GUEST_PHYS_ADDR {
        return None;
    }
    if rights == 0 || (rights & !EPT_RWX) != 0 {
        return None;
    }
    Some(gpa | rights)
}

/// Unpacks `(guest_phys_addr, ept_rights)` from [`VM_MAP_EPT`]'s `RSI`, rejecting reserved bits.
pub const fn unpack_ept_gpa(word: u64) -> Option<(u64, u64)> {
    let gpa = word & !0xFFF;
    let low = word & 0xFFF;
    if (low & !EPT_RWX) != 0 || low == 0 || gpa >= MAX_GUEST_PHYS_ADDR {
        return None;
    }
    Some((gpa, low))
}

/// Packs a 4 KiB-aligned guest physical address and PCIe BAR index (`0..6`) into `RSI` for [`VM_MAP_PCI_BAR`].
pub const fn pack_pci_bar_gpa(gpa: u64, bar_index: u8) -> Option<u64> {
    if (gpa & 0xFFF) != 0 || gpa >= MAX_GUEST_PHYS_ADDR || bar_index >= 6 {
        return None;
    }
    Some(gpa | (bar_index as u64))
}

/// Unpacks `(guest_phys_addr, bar_index)` from [`VM_MAP_PCI_BAR`]'s `RSI`.
pub const fn unpack_pci_bar_gpa(word: u64) -> Option<(u64, u8)> {
    let gpa = word & !0xFFF;
    let low = word & 0xFFF;
    if low >= 6 || gpa >= MAX_GUEST_PHYS_ADDR {
        return None;
    }
    Some((gpa, low as u8))
}

/// Validates a [`VM_BIND_PCI_IRQ`] guest interrupt vector argument (`RDX`).
///
/// Returns `Some(0)` to unbind an existing IRQ forwarding rule, `Some(32..=255)` for a
/// valid external x86 interrupt vector, or `None` for reserved CPU exception vectors
/// (`1..=31`) and out-of-range values (`> 255`).
pub const fn validate_guest_irq_vector(raw: u64) -> Option<u8> {
    if raw == 0 || (raw >= 32 && raw <= 255) {
        Some(raw as u8)
    } else {
        None
    }
}

/// Fixed-layout little-endian vCPU register & VM-Exit wire state exchanged on [`VM_RUN`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct VmVcpuState {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
    pub cr0: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub efer: u64,
    pub exit_qualification: u64,
    pub guest_phys_addr: u64,
    pub exit_reason: u32,
    pub exit_instr_len: u32,
    pub vm_instr_error: u32,
    pub io_data: u32,
    pub io_port: u16,
    pub io_size: u8,
    pub io_is_in: u8,
    pub _reserved: u32,
    // M78 Hypervisor v2 descriptor, segment, Unrestricted Guest, IRQ-injection, and VMRESUME state:
    pub gdtr_base: u64,
    pub idtr_base: u64,
    pub cs_base: u64,
    pub ds_base: u64,
    pub ss_base: u64,
    pub cs_limit: u32,
    pub ds_limit: u32,
    pub cs_ar: u32,
    pub ds_ar: u32,
    pub vmresume_count: u32,
    pub gdtr_limit: u16,
    pub idtr_limit: u16,
    pub cs_selector: u16,
    pub ds_selector: u16,
    pub ss_selector: u16,
    pub flags: u16,
    pub inject_irq_vector: u8,
    pub inject_irq_pending: u8,
    pub _pad2: u16,
}

impl VmVcpuState {
    /// Exact serialized wire size (`296` bytes = 37 × 8-byte words).
    pub const ENCODED_LEN: usize = 296;

    /// Returns a clean 64-bit IA-32e initial vCPU state positioned at `(rip, rsp, cr3)`.
    pub const fn new_long_mode(rip: u64, rsp: u64, cr3: u64) -> Self {
        Self {
            rax: 0,
            rbx: 0,
            rcx: 0,
            rdx: 0,
            rsi: 0,
            rdi: 0,
            rbp: 0,
            rsp,
            r8: 0,
            r9: 0,
            r10: 0,
            r11: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rip,
            rflags: 0x2,
            // PE (bit 0) | NE (bit 5) | PG (bit 31)
            cr0: 0x8000_0021,
            cr3,
            // PAE (bit 5) | VMXE (bit 13)
            cr4: 0x0000_2020,
            // LME (bit 8) | LMA (bit 10)
            efer: 0x0000_0500,
            exit_qualification: 0,
            guest_phys_addr: 0,
            exit_reason: 0,
            exit_instr_len: 0,
            vm_instr_error: 0,
            io_data: 0,
            io_port: 0,
            io_size: 0,
            io_is_in: 0,
            _reserved: 0,
            gdtr_base: 0,
            idtr_base: 0,
            cs_base: 0,
            ds_base: 0,
            ss_base: 0,
            cs_limit: 0xFFFF_FFFF,
            ds_limit: 0xFFFF_FFFF,
            cs_ar: 0xA09B,
            ds_ar: 0xC093,
            vmresume_count: 0,
            gdtr_limit: 0x1F,
            idtr_limit: 0,
            cs_selector: 0x08,
            ds_selector: 0x10,
            ss_selector: 0x10,
            flags: 0,
            inject_irq_vector: 0,
            inject_irq_pending: 0,
            _pad2: 0,
        }
    }

    /// Returns a 16-bit Real-Mode initial vCPU state for Unrestricted Guest (`CR0.PE=0, PG=0`).
    pub const fn new_real_mode(cs: u16, ip: u16, sp: u16) -> Self {
        Self {
            rax: 0,
            rbx: 0,
            rcx: 0,
            rdx: 0,
            rsi: 0,
            rdi: 0,
            rbp: 0,
            rsp: sp as u64,
            r8: 0,
            r9: 0,
            r10: 0,
            r11: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rip: ip as u64,
            rflags: 0x2,
            // ET (bit 4) | NE (bit 5); PE=0, PG=0
            cr0: 0x0000_0030,
            cr3: 0,
            cr4: 0,
            efer: 0,
            exit_qualification: 0,
            guest_phys_addr: 0,
            exit_reason: 0,
            exit_instr_len: 0,
            vm_instr_error: 0,
            io_data: 0,
            io_port: 0,
            io_size: 0,
            io_is_in: 0,
            _reserved: 0,
            gdtr_base: 0,
            idtr_base: 0,
            cs_base: (cs as u64) << 4,
            ds_base: 0,
            ss_base: 0,
            cs_limit: 0xFFFF,
            ds_limit: 0xFFFF,
            cs_ar: 0x009B,
            ds_ar: 0x0093,
            vmresume_count: 0,
            gdtr_limit: 0xFFFF,
            idtr_limit: 0x03FF,
            cs_selector: cs,
            ds_selector: 0,
            ss_selector: 0,
            flags: VCPU_FLAG_UNRESTRICTED_GUEST | VCPU_FLAG_SYNC_SREGS,
            inject_irq_vector: 0,
            inject_irq_pending: 0,
            _pad2: 0,
        }
    }

    /// Returns a 32-bit flat Protected-Mode initial vCPU state (`CR0.PE=1, PG=0`) for Linux `bzImage`.
    pub const fn new_protected_mode(eip: u32, esp: u32) -> Self {
        Self {
            rax: 0,
            rbx: 0,
            rcx: 0,
            rdx: 0,
            rsi: 0,
            rdi: 0,
            rbp: 0,
            rsp: esp as u64,
            r8: 0,
            r9: 0,
            r10: 0,
            r11: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rip: eip as u64,
            rflags: 0x2,
            // PE (bit 0) | ET (bit 4) | NE (bit 5); PG=0
            cr0: 0x0000_0031,
            cr3: 0,
            cr4: 0,
            efer: 0,
            exit_qualification: 0,
            guest_phys_addr: 0,
            exit_reason: 0,
            exit_instr_len: 0,
            vm_instr_error: 0,
            io_data: 0,
            io_port: 0,
            io_size: 0,
            io_is_in: 0,
            _reserved: 0,
            gdtr_base: 0,
            idtr_base: 0,
            cs_base: 0,
            ds_base: 0,
            ss_base: 0,
            cs_limit: 0xFFFF_FFFF,
            ds_limit: 0xFFFF_FFFF,
            cs_ar: 0xC09B,
            ds_ar: 0xC093,
            vmresume_count: 0,
            gdtr_limit: 0x1F,
            idtr_limit: 0,
            cs_selector: 0x08,
            ds_selector: 0x10,
            ss_selector: 0x10,
            flags: VCPU_FLAG_UNRESTRICTED_GUEST | VCPU_FLAG_SYNC_SREGS,
            inject_irq_vector: 0,
            inject_irq_pending: 0,
            _pad2: 0,
        }
    }

    /// Queues a virtual external interrupt vector (`0x20..=0xFF`) for delivery on the next `VM_RUN`.
    pub fn queue_irq(&mut self, vector: u8) {
        self.inject_irq_vector = vector;
        self.inject_irq_pending = 1;
    }

    pub fn encode(self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        let u64s = [
            self.rax,
            self.rbx,
            self.rcx,
            self.rdx,
            self.rsi,
            self.rdi,
            self.rbp,
            self.rsp,
            self.r8,
            self.r9,
            self.r10,
            self.r11,
            self.r12,
            self.r13,
            self.r14,
            self.r15,
            self.rip,
            self.rflags,
            self.cr0,
            self.cr3,
            self.cr4,
            self.efer,
            self.exit_qualification,
            self.guest_phys_addr,
        ];
        for (idx, val) in u64s.iter().enumerate() {
            out[idx * 8..idx * 8 + 8].copy_from_slice(&val.to_le_bytes());
        }
        out[192..196].copy_from_slice(&self.exit_reason.to_le_bytes());
        out[196..200].copy_from_slice(&self.exit_instr_len.to_le_bytes());
        out[200..204].copy_from_slice(&self.vm_instr_error.to_le_bytes());
        out[204..208].copy_from_slice(&self.io_data.to_le_bytes());
        out[208..210].copy_from_slice(&self.io_port.to_le_bytes());
        out[210] = self.io_size;
        out[211] = self.io_is_in;
        out[212..216].copy_from_slice(&self._reserved.to_le_bytes());
        out[216..224].copy_from_slice(&self.gdtr_base.to_le_bytes());
        out[224..232].copy_from_slice(&self.idtr_base.to_le_bytes());
        out[232..240].copy_from_slice(&self.cs_base.to_le_bytes());
        out[240..248].copy_from_slice(&self.ds_base.to_le_bytes());
        out[248..256].copy_from_slice(&self.ss_base.to_le_bytes());
        out[256..260].copy_from_slice(&self.cs_limit.to_le_bytes());
        out[260..264].copy_from_slice(&self.ds_limit.to_le_bytes());
        out[264..268].copy_from_slice(&self.cs_ar.to_le_bytes());
        out[268..272].copy_from_slice(&self.ds_ar.to_le_bytes());
        out[272..276].copy_from_slice(&self.vmresume_count.to_le_bytes());
        out[276..278].copy_from_slice(&self.gdtr_limit.to_le_bytes());
        out[278..280].copy_from_slice(&self.idtr_limit.to_le_bytes());
        out[280..282].copy_from_slice(&self.cs_selector.to_le_bytes());
        out[282..284].copy_from_slice(&self.ds_selector.to_le_bytes());
        out[284..286].copy_from_slice(&self.ss_selector.to_le_bytes());
        out[286..288].copy_from_slice(&self.flags.to_le_bytes());
        out[288] = self.inject_irq_vector;
        out[289] = self.inject_irq_pending;
        out[290..292].copy_from_slice(&self._pad2.to_le_bytes());
        out[292..296].copy_from_slice(&0u32.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(Error::Size);
        }
        let rd64 =
            |off: usize| -> u64 { u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap()) };
        let rd32 =
            |off: usize| -> u32 { u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) };
        let rd16 =
            |off: usize| -> u16 { u16::from_le_bytes(bytes[off..off + 2].try_into().unwrap()) };
        if rd32(212) != 0 || rd16(290) != 0 || rd32(292) != 0 {
            return Err(Error::Protocol);
        }
        Ok(Self {
            rax: rd64(0),
            rbx: rd64(8),
            rcx: rd64(16),
            rdx: rd64(24),
            rsi: rd64(32),
            rdi: rd64(40),
            rbp: rd64(48),
            rsp: rd64(56),
            r8: rd64(64),
            r9: rd64(72),
            r10: rd64(80),
            r11: rd64(88),
            r12: rd64(96),
            r13: rd64(104),
            r14: rd64(112),
            r15: rd64(120),
            rip: rd64(128),
            rflags: rd64(136),
            cr0: rd64(144),
            cr3: rd64(152),
            cr4: rd64(160),
            efer: rd64(168),
            exit_qualification: rd64(176),
            guest_phys_addr: rd64(184),
            exit_reason: rd32(192),
            exit_instr_len: rd32(196),
            vm_instr_error: rd32(200),
            io_data: rd32(204),
            io_port: rd16(208),
            io_size: bytes[210],
            io_is_in: bytes[211],
            _reserved: 0,
            gdtr_base: rd64(216),
            idtr_base: rd64(224),
            cs_base: rd64(232),
            ds_base: rd64(240),
            ss_base: rd64(248),
            cs_limit: rd32(256),
            ds_limit: rd32(260),
            cs_ar: rd32(264),
            ds_ar: rd32(268),
            vmresume_count: rd32(272),
            gdtr_limit: rd16(276),
            idtr_limit: rd16(278),
            cs_selector: rd16(280),
            ds_selector: rd16(282),
            ss_selector: rd16(284),
            flags: rd16(286),
            inject_irq_vector: bytes[288],
            inject_irq_pending: bytes[289],
            _pad2: 0,
        })
    }
}
