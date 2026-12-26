// SPDX-License-Identifier: Apache-2.0
//! Ring-3 Intel VT-x hypervisor capability contract (`M71`).
//!
//! Call numbers occupy `52..=56`, strictly disjoint from process (`0..=3`),
//! IPC (`4..=8`), block (`9..=14`), runtime (`15..=20`), heap (`21..=23`),
//! VMO (`24..=29`), thread (`30..=35`, `46..=47`), hw (`36..=43`, `48..=51`),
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

pub use crate::runtime::Error;

/// Extension version of the hypervisor capability contract.
pub const VERSION: u32 = 1;

pub const VM_CAPS: u64 = 52;
pub const VM_CREATE: u64 = 53;
pub const VM_MAP_EPT: u64 = 54;
pub const VM_RUN: u64 = 55;
pub const VM_DESTROY: u64 = 56;
pub const VM_ATTACH_PCI: u64 = 57;

/// Handle domain tag assigned to Ring-3 VM capability handles.
pub const VM_HANDLE_DOMAIN: u8 = 5;
/// Maximum concurrent hardware VMs supported across the kernel.
pub const MAX_VMS: usize = 4;
/// Maximum guest physical address permitted in 4-level 48-bit EPT (256 GiB cap).
pub const MAX_GUEST_PHYS_ADDR: u64 = 0x0000_0040_0000_0000;

/// Hardware capability bits returned by [`VM_CAPS`].
pub const CAP_VMX: u64 = 1 << 0;
pub const CAP_EPT: u64 = 1 << 1;
pub const CAP_UNRESTRICTED_GUEST: u64 = 1 << 2;
pub const CAP_VPID: u64 = 1 << 3;
pub const CAP_IOMMU: u64 = 1 << 4;

/// Extended Page Table (EPT) memory permission bits packed into bits `0..3` of `RSI` in [`VM_MAP_EPT`].
pub const EPT_READ: u64 = 1 << 0;
pub const EPT_WRITE: u64 = 1 << 1;
pub const EPT_EXEC: u64 = 1 << 2;
pub const EPT_RWX: u64 = EPT_READ | EPT_WRITE | EPT_EXEC;

/// Intel SDM Vol 3C Appendix C basic VM-Exit reason codes surfaced to Ring-3 VMMs.
pub const EXIT_EXCEPTION_OR_NMI: u32 = 0;
pub const EXIT_EXTERNAL_INTERRUPT: u32 = 1;
pub const EXIT_TRIPLE_FAULT: u32 = 2;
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
}

impl VmVcpuState {
    /// Exact serialized wire size (`216` bytes = 27 × 8-byte words).
    pub const ENCODED_LEN: usize = 216;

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
        }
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
        let reserved = rd32(212);
        if reserved != 0 {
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
            io_port: u16::from_le_bytes([bytes[208], bytes[209]]),
            io_size: bytes[210],
            io_is_in: bytes[211],
            _reserved: 0,
        })
    }
}
