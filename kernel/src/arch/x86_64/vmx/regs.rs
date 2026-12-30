// SPDX-License-Identifier: Apache-2.0
//! Intel VT-x MSR constants, VMCS field encodings, and CPUID/MSR capability probing.

use crate::arch::msr;
use rustic_abi::vm::{
    CAP_EPT, CAP_IOMMU, CAP_IRQ_INJECT, CAP_UNRESTRICTED_GUEST, CAP_VMRESUME, CAP_VMX, CAP_VPID,
};

// Host SYSCALL compatibility-mode MSR not defined in arch::msr.
pub(super) const IA32_CSTAR: u32 = 0xC000_0083;

// Intel SDM Vol 3C VMX capability MSRs
pub(super) const IA32_FEATURE_CONTROL: u32 = 0x0000_003A;
pub(super) const IA32_VMX_BASIC: u32 = 0x0000_0480;
pub(super) const IA32_VMX_PINBASED_CTLS: u32 = 0x0000_0481;
pub(super) const IA32_VMX_PROCBASED_CTLS: u32 = 0x0000_0482;
pub(super) const IA32_VMX_EXIT_CTLS: u32 = 0x0000_0483;
pub(super) const IA32_VMX_ENTRY_CTLS: u32 = 0x0000_0484;
pub(super) const IA32_VMX_CR0_FIXED0: u32 = 0x0000_0486;
pub(super) const IA32_VMX_CR0_FIXED1: u32 = 0x0000_0487;
pub(super) const IA32_VMX_CR4_FIXED0: u32 = 0x0000_0488;
pub(super) const IA32_VMX_CR4_FIXED1: u32 = 0x0000_0489;
pub(super) const IA32_VMX_PROCBASED_CTLS2: u32 = 0x0000_048B;
pub(super) const IA32_VMX_EPT_VPID_CAP: u32 = 0x0000_048C;
pub(super) const IA32_VMX_TRUE_PINBASED_CTLS: u32 = 0x0000_048D;
pub(super) const IA32_VMX_TRUE_PROCBASED_CTLS: u32 = 0x0000_048E;
pub(super) const IA32_VMX_TRUE_EXIT_CTLS: u32 = 0x0000_048F;
pub(super) const IA32_VMX_TRUE_ENTRY_CTLS: u32 = 0x0000_0490;

// Feature Control bits
pub(super) const FEATURE_CONTROL_LOCK: u64 = 1 << 0;
pub(super) const FEATURE_CONTROL_VMXON_OUTSIDE_SMX: u64 = 1 << 2;

// Pin-Based VM-Execution Control bits
pub(super) const PIN_BASED_EXT_INTR_EXITING: u32 = 1 << 0;

// Primary Processor-Based VM-Execution Control bits
pub(super) const CPU_BASED_INTR_WINDOW_EXITING: u32 = 1 << 2;
pub(super) const CPU_BASED_HLT_EXITING: u32 = 1 << 7;
pub(super) const CPU_BASED_UNCOND_IO_EXITING: u32 = 1 << 24;
pub(super) const CPU_BASED_ACTIVATE_SECONDARY: u32 = 1 << 31;

// IA32_VMX_EPT_VPID_CAP INVEPT capability bits
pub(super) const EPT_VPID_CAP_INVEPT: u64 = 1 << 20;
pub(super) const EPT_VPID_CAP_INVEPT_SINGLE: u64 = 1 << 25;
pub(super) const EPT_VPID_CAP_INVEPT_ALL: u64 = 1 << 26;

// INVEPT invalidation types (Intel SDM Vol 3C Section 30.3)
pub(super) const INVEPT_TYPE_SINGLE_CONTEXT: u64 = 1;
pub(super) const INVEPT_TYPE_ALL_CONTEXT: u64 = 2;

// Secondary Processor-Based VM-Execution Control bits
pub(super) const SECONDARY_EXEC_ENABLE_EPT: u32 = 1 << 1;
pub(super) const SECONDARY_EXEC_RDTSCP: u32 = 1 << 3;
pub(super) const SECONDARY_EXEC_ENABLE_VPID: u32 = 1 << 5;
pub(super) const SECONDARY_EXEC_UNRESTRICTED_GUEST: u32 = 1 << 7;

// VM-Exit Control bits
pub(super) const VM_EXIT_HOST_ADDR_SPACE_SIZE: u32 = 1 << 9;
pub(super) const VM_EXIT_SAVE_IA32_EFER: u32 = 1 << 20;
pub(super) const VM_EXIT_LOAD_IA32_EFER: u32 = 1 << 21;

// VM-Entry Control bits
pub(super) const VM_ENTRY_IA32E_GUEST: u32 = 1 << 9;
pub(super) const VM_ENTRY_LOAD_IA32_EFER: u32 = 1 << 15;

// 16-bit Guest-State fields
pub(super) const GUEST_ES_SELECTOR: u64 = 0x0800;
pub(super) const GUEST_CS_SELECTOR: u64 = 0x0802;
pub(super) const GUEST_SS_SELECTOR: u64 = 0x0804;
pub(super) const GUEST_DS_SELECTOR: u64 = 0x0806;
pub(super) const GUEST_FS_SELECTOR: u64 = 0x0808;
pub(super) const GUEST_GS_SELECTOR: u64 = 0x080A;
pub(super) const GUEST_LDTR_SELECTOR: u64 = 0x080C;
pub(super) const GUEST_TR_SELECTOR: u64 = 0x080E;

// 16-bit Host-State fields
pub(super) const HOST_ES_SELECTOR: u64 = 0x0C00;
pub(super) const HOST_CS_SELECTOR: u64 = 0x0C02;
pub(super) const HOST_SS_SELECTOR: u64 = 0x0C04;
pub(super) const HOST_DS_SELECTOR: u64 = 0x0C06;
pub(super) const HOST_FS_SELECTOR: u64 = 0x0C08;
pub(super) const HOST_GS_SELECTOR: u64 = 0x0C0A;
pub(super) const HOST_TR_SELECTOR: u64 = 0x0C0C;

// 64-bit Control / Read-Only / Guest / Host fields
pub(super) const EPT_POINTER: u64 = 0x201A;
pub(super) const GUEST_PHYSICAL_ADDRESS: u64 = 0x2400;
pub(super) const VMCS_LINK_POINTER: u64 = 0x2800;
pub(super) const GUEST_IA32_EFER: u64 = 0x2806;
pub(super) const HOST_IA32_EFER: u64 = 0x2C02;

// 32-bit Control fields
pub(super) const PIN_BASED_VM_EXEC_CONTROL: u64 = 0x4000;
pub(super) const CPU_BASED_VM_EXEC_CONTROL: u64 = 0x4002;
pub(super) const EXCEPTION_BITMAP: u64 = 0x4004;
pub(super) const VM_EXIT_CONTROLS: u64 = 0x400C;
pub(super) const VM_ENTRY_CONTROLS: u64 = 0x4012;
pub(super) const VM_ENTRY_INTR_INFO_FIELD: u64 = 0x4016;
pub(super) const VM_ENTRY_EXCEPTION_ERR_CODE: u64 = 0x4018;
pub(super) const VM_ENTRY_INSTRUCTION_LEN: u64 = 0x401A;
pub(super) const SECONDARY_VM_EXEC_CONTROL: u64 = 0x401E;

// 32-bit Read-Only Exit-Info fields
pub(super) const VM_INSTRUCTION_ERROR: u64 = 0x4400;
pub(super) const VM_EXIT_REASON: u64 = 0x4402;
pub(super) const VM_EXIT_INSTRUCTION_LEN: u64 = 0x440C;

// 32-bit Guest-State limits, access rights & activity fields
pub(super) const GUEST_ES_LIMIT: u64 = 0x4800;
pub(super) const GUEST_CS_LIMIT: u64 = 0x4802;
pub(super) const GUEST_SS_LIMIT: u64 = 0x4804;
pub(super) const GUEST_DS_LIMIT: u64 = 0x4806;
pub(super) const GUEST_FS_LIMIT: u64 = 0x4808;
pub(super) const GUEST_GS_LIMIT: u64 = 0x480A;
pub(super) const GUEST_LDTR_LIMIT: u64 = 0x480C;
pub(super) const GUEST_TR_LIMIT: u64 = 0x480E;
pub(super) const GUEST_GDTR_LIMIT: u64 = 0x4810;
pub(super) const GUEST_IDTR_LIMIT: u64 = 0x4812;
pub(super) const GUEST_ES_AR_BYTES: u64 = 0x4814;
pub(super) const GUEST_CS_AR_BYTES: u64 = 0x4816;
pub(super) const GUEST_SS_AR_BYTES: u64 = 0x4818;
pub(super) const GUEST_DS_AR_BYTES: u64 = 0x481A;
pub(super) const GUEST_FS_AR_BYTES: u64 = 0x481C;
pub(super) const GUEST_GS_AR_BYTES: u64 = 0x481E;
pub(super) const GUEST_LDTR_AR_BYTES: u64 = 0x4820;
pub(super) const GUEST_TR_AR_BYTES: u64 = 0x4822;
pub(super) const GUEST_INTERRUPTIBILITY_INFO: u64 = 0x4824;
pub(super) const GUEST_ACTIVITY_STATE: u64 = 0x4826;
pub(super) const GUEST_SYSENTER_CS: u64 = 0x482A;
pub(super) const HOST_IA32_SYSENTER_CS: u64 = 0x4C00;

// Natural-Width Control / Read-Only / Guest / Host fields
pub(super) const CR0_GUEST_HOST_MASK: u64 = 0x6000;
pub(super) const CR4_GUEST_HOST_MASK: u64 = 0x6002;
pub(super) const CR0_READ_SHADOW: u64 = 0x6004;
pub(super) const CR4_READ_SHADOW: u64 = 0x6006;
pub(super) const EXIT_QUALIFICATION: u64 = 0x6400;

pub(super) const GUEST_CR0: u64 = 0x6800;
pub(super) const GUEST_CR3: u64 = 0x6802;
pub(super) const GUEST_CR4: u64 = 0x6804;
pub(super) const GUEST_ES_BASE: u64 = 0x6806;
pub(super) const GUEST_CS_BASE: u64 = 0x6808;
pub(super) const GUEST_SS_BASE: u64 = 0x680A;
pub(super) const GUEST_DS_BASE: u64 = 0x680C;
pub(super) const GUEST_FS_BASE: u64 = 0x680E;
pub(super) const GUEST_GS_BASE: u64 = 0x6810;
pub(super) const GUEST_LDTR_BASE: u64 = 0x6812;
pub(super) const GUEST_TR_BASE: u64 = 0x6814;
pub(super) const GUEST_GDTR_BASE: u64 = 0x6816;
pub(super) const GUEST_IDTR_BASE: u64 = 0x6818;
pub(super) const GUEST_DR7: u64 = 0x681A;
pub(super) const GUEST_RSP: u64 = 0x681C;
pub(super) const GUEST_RIP: u64 = 0x681E;
pub(super) const GUEST_RFLAGS: u64 = 0x6820;
pub(super) const GUEST_PENDING_DBG_EXCEPTIONS: u64 = 0x6822;
pub(super) const GUEST_SYSENTER_ESP: u64 = 0x6824;
pub(super) const GUEST_SYSENTER_EIP: u64 = 0x6826;

pub(super) const HOST_CR0: u64 = 0x6C00;
pub(super) const HOST_CR3: u64 = 0x6C02;
pub(super) const HOST_CR4: u64 = 0x6C04;
pub(super) const HOST_FS_BASE: u64 = 0x6C06;
pub(super) const HOST_GS_BASE: u64 = 0x6C08;
pub(super) const HOST_TR_BASE: u64 = 0x6C0A;
pub(super) const HOST_GDTR_BASE: u64 = 0x6C0C;
pub(super) const HOST_IDTR_BASE: u64 = 0x6C0E;
pub(super) const HOST_IA32_SYSENTER_ESP: u64 = 0x6C10;
pub(super) const HOST_IA32_SYSENTER_EIP: u64 = 0x6C12;

/// Hardware VT-x capabilities probed live via `CPUID` and `IA32_VMX_*` MSRs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct VmxCaps {
    pub(crate) vmx: bool,
    pub(crate) ept: bool,
    pub(crate) ept_wb: bool,
    pub(crate) unrestricted_guest: bool,
    pub(crate) vpid: bool,
    pub(crate) true_ctls: bool,
    pub(crate) invept_single: bool,
    pub(crate) invept_all: bool,
    pub(crate) revision_id: u32,
}

impl VmxCaps {
    pub(crate) fn to_abi_bitmask(self, iommu_enabled: bool) -> u64 {
        let mut bits = 0u64;
        if self.vmx {
            bits |= CAP_VMX;
        }
        if self.ept {
            bits |= CAP_EPT;
        }
        if self.vmx && self.ept {
            bits |= CAP_IRQ_INJECT | CAP_VMRESUME;
        }
        if self.unrestricted_guest {
            bits |= CAP_UNRESTRICTED_GUEST;
        }
        if self.vpid {
            bits |= CAP_VPID;
        }
        if iommu_enabled {
            bits |= CAP_IOMMU;
        }
        bits
    }
}

pub(super) fn cpuid_leaf1_ecx() -> u32 {
    let ecx: u32;
    // SAFETY: `cpuid` leaf 1 is universally available on x86_64; preserve `rbx` via temp register.
    unsafe {
        core::arch::asm!(
            "push rbx",
            "mov eax, 1",
            "xor ecx, ecx",
            "cpuid",
            "pop rbx",
            out("ecx") ecx,
            out("eax") _,
            out("edx") _,
            options(preserves_flags),
        );
    }
    ecx
}

fn cpuid_vmx_bit() -> bool {
    (cpuid_leaf1_ecx() & (1 << 5)) != 0
}

/// Probes live Intel VT-x + EPT CPU capabilities safely (returns all-false on non-VT-x CPUs).
pub(crate) fn probe_caps() -> VmxCaps {
    if !cpuid_vmx_bit() {
        return VmxCaps::default();
    }
    // SAFETY: CPUID.01H:ECX[5] == 1 guarantees `IA32_FEATURE_CONTROL` and `IA32_VMX_*` MSRs exist.
    unsafe {
        let feat = msr::read(IA32_FEATURE_CONTROL);
        if (feat & FEATURE_CONTROL_LOCK) != 0 && (feat & FEATURE_CONTROL_VMXON_OUTSIDE_SMX) == 0 {
            return VmxCaps::default();
        }
        let basic = msr::read(IA32_VMX_BASIC);
        let revision_id = (basic & 0x7FFF_FFFF) as u32;
        let true_ctls = ((basic >> 55) & 1) != 0;

        let proc_msr = if true_ctls {
            IA32_VMX_TRUE_PROCBASED_CTLS
        } else {
            IA32_VMX_PROCBASED_CTLS
        };
        let proc_allowed1 = (msr::read(proc_msr) >> 32) as u32;
        let has_secondary = (proc_allowed1 & CPU_BASED_ACTIVATE_SECONDARY) != 0;

        let mut ept = false;
        let mut ept_wb = false;
        let mut unrestricted_guest = false;
        let mut vpid = false;
        let mut invept_single = false;
        let mut invept_all = false;
        if has_secondary {
            let sec_allowed1 = (msr::read(IA32_VMX_PROCBASED_CTLS2) >> 32) as u32;
            if (sec_allowed1 & SECONDARY_EXEC_ENABLE_EPT) != 0 {
                let ept_cap = msr::read(IA32_VMX_EPT_VPID_CAP);
                // Bit 6 = 4-level page-walk length support.
                if (ept_cap & (1 << 6)) != 0 {
                    ept = true;
                    // Bit 14 = EPT Write-Back (WB) memory type support.
                    ept_wb = (ept_cap & (1 << 14)) != 0;
                    if (ept_cap & EPT_VPID_CAP_INVEPT) != 0 {
                        invept_single = (ept_cap & EPT_VPID_CAP_INVEPT_SINGLE) != 0;
                        invept_all = (ept_cap & EPT_VPID_CAP_INVEPT_ALL) != 0;
                    }
                }
            }
            unrestricted_guest = (sec_allowed1 & SECONDARY_EXEC_UNRESTRICTED_GUEST) != 0;
            vpid = (sec_allowed1 & SECONDARY_EXEC_ENABLE_VPID) != 0;
        }

        VmxCaps {
            vmx: true,
            ept,
            ept_wb,
            unrestricted_guest,
            vpid,
            true_ctls,
            invept_single,
            invept_all,
            revision_id,
        }
    }
}
