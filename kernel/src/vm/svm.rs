// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` AMD-V (`SVM` + 4 KiB `VMCB` + 4-level `NPT`) codec (`M78`).
//!
//! Encodes and decodes exact AMD64 Architecture Programmer's Manual Vol 2 Appendix B
//! VMCB control and state-save fields, 4-level Nested Page Table (NPT) entries,
//! Intel VMCS <-> AMD VMCB segment attributes, virtual IRQ injection descriptors,
//! IOIO exit payloads, and SVM `VMEXIT_*` -> portable `rustic_abi::vm::EXIT_*` codes.

#![forbid(unsafe_code)]

use rustic_abi::vm::{
    EPT_EXEC, EPT_WRITE, EXIT_CPUID, EXIT_CR_ACCESS, EXIT_ENTRY_FAILED, EXIT_EPT_VIOLATION,
    EXIT_EXCEPTION_OR_NMI, EXIT_EXTERNAL_INTERRUPT, EXIT_HLT, EXIT_INTERRUPT_WINDOW,
    EXIT_INVALID_GUEST_STATE, EXIT_IO, EXIT_MSR_READ, EXIT_MSR_WRITE, EXIT_TRIPLE_FAULT,
    EXIT_VMCALL, VCPU_FLAG_IRQ_WINDOW, VmVcpuState,
};

use super::EPT_ADDR_MASK;

/// Architectural size of one AMD-V Virtual Machine Control Block (`VMCB`).
pub const VMCB_SIZE: usize = 4096;

// --- VMCB Control Area (`0x000..=0x3FF`, AMD64 APM Vol 2 Table B-1) ---

pub const VMCB_INTERCEPT_CR_RW: usize = 0x000;
pub const VMCB_INTERCEPT_DR_RW: usize = 0x004;
pub const VMCB_INTERCEPT_EXCEPTIONS: usize = 0x008;
pub const VMCB_INTERCEPT_MISC1: usize = 0x00C;
pub const VMCB_INTERCEPT_MISC2: usize = 0x010;
pub const VMCB_IOPM_BASE_PA: usize = 0x040;
pub const VMCB_MSRPM_BASE_PA: usize = 0x048;
pub const VMCB_GUEST_ASID: usize = 0x058;
pub const VMCB_TLB_CONTROL: usize = 0x05C;
pub const VMCB_V_TPR_INTR: usize = 0x060;
pub const VMCB_INT_SHADOW: usize = 0x068;
pub const VMCB_EXIT_CODE: usize = 0x070;
pub const VMCB_EXIT_INFO1: usize = 0x078;
pub const VMCB_EXIT_INFO2: usize = 0x080;
pub const VMCB_EXIT_INT_INFO: usize = 0x088;
pub const VMCB_NP_ENABLE: usize = 0x090;
pub const VMCB_EVENT_INJ: usize = 0x0A8;
pub const VMCB_N_CR3: usize = 0x0B0;
pub const VMCB_CLEAN_BITS: usize = 0x0C0;
pub const VMCB_NEXT_RIP: usize = 0x0C8;

// `VMCB_INTERCEPT_MISC1` (`0x00C`) bit definitions.
pub const INTERCEPT_INTR: u32 = 1 << 0;
pub const INTERCEPT_NMI: u32 = 1 << 1;
pub const INTERCEPT_VINTR: u32 = 1 << 4;
pub const INTERCEPT_CPUID: u32 = 1 << 18;
pub const INTERCEPT_HLT: u32 = 1 << 24;
pub const INTERCEPT_IOIO_PROT: u32 = 1 << 27;
pub const INTERCEPT_MSR_PROT: u32 = 1 << 28;
pub const INTERCEPT_SHUTDOWN: u32 = 1 << 31;

// `VMCB_INTERCEPT_MISC2` (`0x010`) bit definitions.
pub const INTERCEPT_VMRUN: u32 = 1 << 0;
pub const INTERCEPT_VMMCALL: u32 = 1 << 1;

// `VMCB_TLB_CONTROL` (`0x05C`) values.
pub const TLB_CTRL_DO_NOTHING: u8 = 0;
pub const TLB_CTRL_FLUSH_ALL: u8 = 1;
pub const TLB_CTRL_FLUSH_ASID: u8 = 3;

// `VMCB_V_TPR_INTR` (`0x060`) virtual interrupt bits.
pub const V_INTR_V_IRQ: u64 = 1 << 8;
pub const V_INTR_IGN_TPR: u64 = 1 << 20;

// --- VMCB State Save Area (`0x400..=0xFFF`, AMD64 APM Vol 2 Table B-2) ---

pub const VMCB_ES: usize = 0x400;
pub const VMCB_CS: usize = 0x410;
pub const VMCB_SS: usize = 0x420;
pub const VMCB_DS: usize = 0x430;
pub const VMCB_FS: usize = 0x440;
pub const VMCB_GS: usize = 0x450;
pub const VMCB_GDTR: usize = 0x460;
pub const VMCB_LDTR: usize = 0x470;
pub const VMCB_IDTR: usize = 0x480;
pub const VMCB_TR: usize = 0x490;
pub const VMCB_CPL: usize = 0x4CB;
pub const VMCB_EFER: usize = 0x4D0;
pub const VMCB_CR4: usize = 0x548;
pub const VMCB_CR3: usize = 0x550;
pub const VMCB_CR0: usize = 0x558;
pub const VMCB_DR7: usize = 0x560;
pub const VMCB_DR6: usize = 0x568;
pub const VMCB_RFLAGS: usize = 0x570;
pub const VMCB_RIP: usize = 0x578;
pub const VMCB_RSP: usize = 0x5D8;
pub const VMCB_RAX: usize = 0x5F8;
pub const VMCB_STAR: usize = 0x600;
pub const VMCB_LSTAR: usize = 0x608;
pub const VMCB_CSTAR: usize = 0x610;
pub const VMCB_SFMASK: usize = 0x618;
pub const VMCB_KERNEL_GS_BASE: usize = 0x620;
pub const VMCB_G_PAT: usize = 0x668;

/// `EFER.SVME` (bit 12): required in both host `IA32_EFER` and guest `VMCB_EFER`.
pub const EFER_SVME: u64 = 1 << 12;
/// Architectural x86_64 reset `PAT` value (WB / WT / UC- / UC) required for valid NPT `G_PAT`.
pub const DEFAULT_G_PAT: u64 = 0x0007_0406_0007_0406;
/// Intel `CR4.VMXE` (bit 13), which is reserved/MBZ on AMD processors.
const CR4_INTEL_VMXE: u64 = 1 << 13;

// --- 4-level AMD Nested Page Table (NPT) entry flags ---

pub const NPT_PRESENT: u64 = 1 << 0;
pub const NPT_WRITABLE: u64 = 1 << 1;
pub const NPT_USER: u64 = 1 << 2;
pub const NPT_PWT: u64 = 1 << 3;
pub const NPT_PCD: u64 = 1 << 4;
pub const NPT_NO_EXECUTE: u64 = 1 << 63;

// --- AMD SVM `VMEXIT_*` codes (AMD64 APM Vol 2 Appendix C) ---

pub const VMEXIT_INTR: u64 = 0x60;
pub const VMEXIT_NMI: u64 = 0x61;
pub const VMEXIT_VINTR: u64 = 0x64;
pub const VMEXIT_CPUID: u64 = 0x72;
pub const VMEXIT_HLT: u64 = 0x78;
pub const VMEXIT_IOIO: u64 = 0x7B;
pub const VMEXIT_MSR: u64 = 0x7C;
pub const VMEXIT_SHUTDOWN: u64 = 0x7F;
pub const VMEXIT_VMMCALL: u64 = 0x81;
pub const VMEXIT_NPF: u64 = 0x400;
pub const VMEXIT_INVALID: u64 = u64::MAX;

/// Encodes a non-leaf 4-level AMD NPT table pointer entry (PML4E / PDPTE / PDE).
///
/// AMD APM Vol 2 §15.25.5 treats all nested page-table walks as user-mode accesses,
/// so `NPT_USER` MUST be set alongside `NPT_PRESENT | NPT_WRITABLE`.
pub const fn encode_npt_table_entry(child_phys: u64) -> u64 {
    (child_phys & EPT_ADDR_MASK) | NPT_PRESENT | NPT_WRITABLE | NPT_USER
}

/// Encodes a 4 KiB leaf AMD NPT PTE mapping one guest physical page to `host_phys`.
///
/// Always sets `PRESENT | USER`; sets `WRITABLE` iff `rights & EPT_WRITE != 0`;
/// sets `NO_EXECUTE` iff `rights & EPT_EXEC == 0`; sets `PCD | PWT` (`0x18`) when
/// `uncacheable` is `true` (used for PCIe MMIO BAR mappings).
pub const fn encode_npt_leaf_entry(host_phys: u64, rights: u64, uncacheable: bool) -> u64 {
    let mut entry = (host_phys & EPT_ADDR_MASK) | NPT_PRESENT | NPT_USER;
    if (rights & EPT_WRITE) != 0 {
        entry |= NPT_WRITABLE;
    }
    if (rights & EPT_EXEC) == 0 {
        entry |= NPT_NO_EXECUTE;
    }
    if uncacheable {
        entry |= NPT_PCD | NPT_PWT;
    }
    entry
}

/// Converts an Intel 32-bit VMCS segment access-rights word into the packed 12-bit
/// AMD VMCB segment attribute word (`[7:0] | ((ar >> 4) & 0x0F00)`).
///
/// Unusable segments (VMCS bit 16 set) encode as `0` (`P = 0`).
pub const fn encode_svm_attrib(vmx_ar: u32) -> u16 {
    if (vmx_ar & 0x0001_0000) != 0 {
        return 0;
    }
    ((vmx_ar & 0x00FF) | ((vmx_ar >> 4) & 0x0F00)) as u16
}

/// Expands a packed 12-bit AMD VMCB segment attribute word back into the portable
/// 32-bit Intel VMCS access-rights layout used in [`VmVcpuState`].
pub const fn decode_svm_attrib(svm_ar: u16) -> u32 {
    ((svm_ar & 0x00FF) as u32) | (((svm_ar & 0x0F00) as u32) << 4)
}

/// Encodes an external maskable interrupt injection word for `VMCB_EVENT_INJ` (`0x0A8`).
///
/// Bit 31 = Valid (`1`), bits `10:8` = Type (`0` = external `INTR`), bits `7:0` = `vector`.
pub const fn encode_svm_event_inj(vector: u8) -> u64 {
    (1u64 << 31) | (vector as u64)
}

/// Decodes AMD SVM `VMEXIT_IOIO` (`0x7B`) `EXITINFO1` into `(port, size_bytes, is_in)`.
///
/// AMD APM Vol 2 §15.10.2: bit 0 = `TYPE` (`1` = IN, `0` = OUT), bits 4/5/6 = 1/2/4-byte
/// operand size, bits `31:16` = 16-bit I/O port number.
pub const fn decode_svm_io_info(exit_info1: u64) -> (u16, u8, bool) {
    let port = ((exit_info1 >> 16) & 0xFFFF) as u16;
    let size = if (exit_info1 & (1 << 6)) != 0 {
        4
    } else if (exit_info1 & (1 << 5)) != 0 {
        2
    } else {
        1
    };
    let is_in = (exit_info1 & 1) != 0;
    (port, size, is_in)
}

/// Maps an AMD SVM `VMCB_EXIT_CODE` into the portable Ring-3 ABI `EXIT_*` constant.
pub const fn translate_svm_exit_code(code: u64) -> u32 {
    match code {
        0x00..=0x1F => EXIT_CR_ACCESS,
        0x40..=0x5F | VMEXIT_NMI => EXIT_EXCEPTION_OR_NMI,
        VMEXIT_INTR => EXIT_EXTERNAL_INTERRUPT,
        VMEXIT_VINTR => EXIT_INTERRUPT_WINDOW,
        VMEXIT_CPUID => EXIT_CPUID,
        VMEXIT_HLT => EXIT_HLT,
        VMEXIT_IOIO => EXIT_IO,
        VMEXIT_MSR => EXIT_MSR_READ,
        VMEXIT_SHUTDOWN => EXIT_TRIPLE_FAULT,
        VMEXIT_VMMCALL => EXIT_VMCALL,
        VMEXIT_NPF => EXIT_EPT_VIOLATION,
        VMEXIT_INVALID => EXIT_INVALID_GUEST_STATE,
        _ => EXIT_ENTRY_FAILED,
    }
}

#[inline]
fn rd16(vmcb: &[u8; VMCB_SIZE], off: usize) -> u16 {
    u16::from_le_bytes(vmcb[off..off + 2].try_into().unwrap())
}

#[inline]
fn rd32(vmcb: &[u8; VMCB_SIZE], off: usize) -> u32 {
    u32::from_le_bytes(vmcb[off..off + 4].try_into().unwrap())
}

/// Reads a little-endian `u64` at byte `offset` in a 4 KiB VMCB slice.
#[inline]
pub fn read_vmcb_u64(vmcb: &[u8; VMCB_SIZE], offset: usize) -> u64 {
    u64::from_le_bytes(vmcb[offset..offset + 8].try_into().unwrap())
}

#[inline]
fn wr16(vmcb: &mut [u8; VMCB_SIZE], off: usize, v: u16) {
    vmcb[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn wr32(vmcb: &mut [u8; VMCB_SIZE], off: usize, v: u32) {
    vmcb[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// Writes a little-endian `u64` at byte `offset` in a 4 KiB VMCB slice.
#[inline]
pub fn write_vmcb_u64(vmcb: &mut [u8; VMCB_SIZE], offset: usize, value: u64) {
    vmcb[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn write_seg(vmcb: &mut [u8; VMCB_SIZE], off: usize, (sel, attr, lim, base): (u16, u16, u32, u64)) {
    wr16(vmcb, off, sel);
    wr16(vmcb, off + 2, attr);
    wr32(vmcb, off + 4, lim);
    write_vmcb_u64(vmcb, off + 8, base);
}

fn read_seg(vmcb: &[u8; VMCB_SIZE], off: usize) -> (u16, u16, u32, u64) {
    (
        rd16(vmcb, off),
        rd16(vmcb, off + 2),
        rd32(vmcb, off + 4),
        read_vmcb_u64(vmcb, off + 8),
    )
}

fn or_default(val: u32, fallback: u32) -> u32 {
    if val != 0 { val } else { fallback }
}

/// Marshals [`VmVcpuState`] and NPT/ASID/TLB controls into a 4 KiB VMCB slice ready for `VMRUN`.
///
/// Enforces AMD64 APM Vol 2 §15.5.1 consistency invariants (`INTERCEPT_VMRUN`, `ASID >= 1`,
/// `EFER.SVME`, Intel `CR4.VMXE` stripped, valid `G_PAT`, and `EVENT_INJ`/`VINTR` routing).
pub fn populate_vmcb_slice(
    vmcb: &mut [u8; VMCB_SIZE],
    npt_root_phys: u64,
    asid: u32,
    flush_tlb: bool,
    state: &VmVcpuState,
) {
    let prev_shadow = read_vmcb_u64(vmcb, VMCB_INT_SHADOW) & 1;
    vmcb.fill(0);

    let mut misc1 = INTERCEPT_INTR
        | INTERCEPT_CPUID
        | INTERCEPT_HLT
        | INTERCEPT_IOIO_PROT
        | INTERCEPT_MSR_PROT
        | INTERCEPT_SHUTDOWN;
    let guest_rflags = state.rflags | 0x2;
    let (event_inj, v_tpr_intr) = if state.inject_irq_pending != 0 {
        if (guest_rflags & 0x200) != 0 && prev_shadow == 0 {
            (encode_svm_event_inj(state.inject_irq_vector), 0)
        } else {
            misc1 |= INTERCEPT_VINTR;
            let vec = u64::from(state.inject_irq_vector) << 32;
            (0, V_INTR_V_IRQ | V_INTR_IGN_TPR | vec)
        }
    } else if (state.flags & VCPU_FLAG_IRQ_WINDOW) != 0 {
        misc1 |= INTERCEPT_VINTR;
        (0, V_INTR_V_IRQ | V_INTR_IGN_TPR)
    } else {
        (0, 0)
    };

    let misc2 = INTERCEPT_VMRUN | INTERCEPT_VMMCALL;
    wr32(vmcb, VMCB_INTERCEPT_MISC1, misc1);
    wr32(vmcb, VMCB_INTERCEPT_MISC2, misc2);
    wr32(vmcb, VMCB_GUEST_ASID, asid.max(1));
    vmcb[VMCB_TLB_CONTROL] = if flush_tlb {
        TLB_CTRL_FLUSH_ALL
    } else {
        TLB_CTRL_DO_NOTHING
    };
    write_vmcb_u64(vmcb, VMCB_V_TPR_INTR, v_tpr_intr);
    write_vmcb_u64(vmcb, VMCB_INT_SHADOW, prev_shadow);
    if npt_root_phys != 0 {
        write_vmcb_u64(vmcb, VMCB_NP_ENABLE, 1);
        write_vmcb_u64(vmcb, VMCB_N_CR3, npt_root_phys & EPT_ADDR_MASK);
    }
    write_vmcb_u64(vmcb, VMCB_EVENT_INJ, event_inj);
    wr32(vmcb, VMCB_CLEAN_BITS, 0);

    let pe = (state.cr0 & 1) != 0;
    let lma = (state.efer & (1 << 10)) != 0;
    let def_lim = if pe { 0xFFFF_FFFF } else { 0xFFFF };
    let def_cs = if lma {
        0xA09B
    } else if pe {
        0xC09B
    } else {
        0x009B
    };
    let def_ds = if pe { 0xC093 } else { 0x0093 };
    let cs_ar = encode_svm_attrib(or_default(state.cs_ar, def_cs));
    let ds_ar = encode_svm_attrib(or_default(state.ds_ar, def_ds));
    let cs_lim = if state.cs_ar != 0 {
        state.cs_limit
    } else {
        or_default(state.cs_limit, def_lim)
    };
    let ds_lim = if state.ds_ar != 0 {
        state.ds_limit
    } else {
        or_default(state.ds_limit, def_lim)
    };
    let ds_seg = (state.ds_selector, ds_ar, ds_lim, state.ds_base);
    let (gdtr_l, idtr_l) = (u32::from(state.gdtr_limit), u32::from(state.idtr_limit));

    for (off, seg) in [
        (VMCB_ES, ds_seg),
        (VMCB_CS, (state.cs_selector, cs_ar, cs_lim, state.cs_base)),
        (VMCB_SS, (state.ss_selector, ds_ar, ds_lim, state.ss_base)),
        (VMCB_DS, ds_seg),
        (VMCB_FS, ds_seg),
        (VMCB_GS, ds_seg),
        (VMCB_GDTR, (0, 0, gdtr_l, state.gdtr_base)),
        (VMCB_LDTR, (0, 0x0082, 0, 0)),
        (VMCB_IDTR, (0, 0, idtr_l, state.idtr_base)),
        (VMCB_TR, (0x18, 0x008B, 0x67, 0)),
    ] {
        write_seg(vmcb, off, seg);
    }

    vmcb[VMCB_CPL] = if pe { ((ds_ar >> 5) & 0x3) as u8 } else { 0 };
    write_vmcb_u64(vmcb, VMCB_EFER, state.efer | EFER_SVME);
    write_vmcb_u64(vmcb, VMCB_CR4, state.cr4 & !CR4_INTEL_VMXE & 0xFFFF_FFFF);
    write_vmcb_u64(vmcb, VMCB_CR3, state.cr3);
    write_vmcb_u64(vmcb, VMCB_CR0, state.cr0 & 0xFFFF_FFFF);
    write_vmcb_u64(vmcb, VMCB_DR7, 0x0400);
    write_vmcb_u64(vmcb, VMCB_DR6, 0xFFFF_0FF0);
    write_vmcb_u64(vmcb, VMCB_RFLAGS, guest_rflags);
    write_vmcb_u64(vmcb, VMCB_RIP, state.rip);
    write_vmcb_u64(vmcb, VMCB_RSP, state.rsp);
    write_vmcb_u64(vmcb, VMCB_RAX, state.rax);
    write_vmcb_u64(vmcb, VMCB_G_PAT, DEFAULT_G_PAT);
}

fn compute_exit_instr_len(raw_code: u64, rip: u64, exit_info2: u64, next_rip: u64) -> u32 {
    let candidate = if raw_code == VMEXIT_IOIO && exit_info2 != 0 {
        exit_info2
    } else {
        next_rip
    };
    if candidate > rip {
        let delta = candidate - rip;
        if delta <= 15 {
            return delta as u32;
        }
    }
    match raw_code {
        VMEXIT_HLT => 1,
        VMEXIT_CPUID | VMEXIT_MSR => 2,
        VMEXIT_VMMCALL => 3,
        _ => 0,
    }
}

/// Reads post-`#VMEXIT` guest architectural registers and exit metadata from a 4 KiB
/// VMCB slice back into `state`, returning the portable `rustic_abi::vm::EXIT_*` code.
pub fn read_back_vmcb_slice(vmcb: &[u8; VMCB_SIZE], state: &mut VmVcpuState) -> u32 {
    state.rax = read_vmcb_u64(vmcb, VMCB_RAX);
    state.rip = read_vmcb_u64(vmcb, VMCB_RIP);
    state.rsp = read_vmcb_u64(vmcb, VMCB_RSP);
    state.rflags = read_vmcb_u64(vmcb, VMCB_RFLAGS);
    state.cr0 = read_vmcb_u64(vmcb, VMCB_CR0);
    state.cr3 = read_vmcb_u64(vmcb, VMCB_CR3);
    state.cr4 = read_vmcb_u64(vmcb, VMCB_CR4);
    state.efer = read_vmcb_u64(vmcb, VMCB_EFER) & !EFER_SVME;

    let cs = read_seg(vmcb, VMCB_CS);
    state.cs_selector = cs.0;
    state.cs_ar = decode_svm_attrib(cs.1);
    state.cs_limit = cs.2;
    state.cs_base = cs.3;

    let ds = read_seg(vmcb, VMCB_DS);
    state.ds_selector = ds.0;
    state.ds_ar = decode_svm_attrib(ds.1);
    state.ds_limit = ds.2;
    state.ds_base = ds.3;

    let ss = read_seg(vmcb, VMCB_SS);
    state.ss_selector = ss.0;
    state.ss_base = ss.3;

    let gdtr = read_seg(vmcb, VMCB_GDTR);
    state.gdtr_limit = gdtr.2 as u16;
    state.gdtr_base = gdtr.3;

    let idtr = read_seg(vmcb, VMCB_IDTR);
    state.idtr_limit = idtr.2 as u16;
    state.idtr_base = idtr.3;

    let raw_code = read_vmcb_u64(vmcb, VMCB_EXIT_CODE);
    let exit_info1 = read_vmcb_u64(vmcb, VMCB_EXIT_INFO1);
    let exit_info2 = read_vmcb_u64(vmcb, VMCB_EXIT_INFO2);
    let exit_int_info = read_vmcb_u64(vmcb, VMCB_EXIT_INT_INFO);
    let next_rip = read_vmcb_u64(vmcb, VMCB_NEXT_RIP);

    let exit_reason = if raw_code == VMEXIT_MSR {
        if (exit_info1 & 1) != 0 {
            EXIT_MSR_WRITE
        } else {
            EXIT_MSR_READ
        }
    } else {
        translate_svm_exit_code(raw_code)
    };

    state.exit_reason = exit_reason;
    state.exit_qualification = exit_info1;
    state.exit_instr_len = compute_exit_instr_len(raw_code, state.rip, exit_info2, next_rip);
    state.guest_phys_addr = if raw_code == VMEXIT_NPF {
        exit_info2
    } else {
        0
    };
    state.vm_instr_error = 0;

    if raw_code == VMEXIT_IOIO {
        let (port, size, is_in) = decode_svm_io_info(exit_info1);
        state.io_port = port;
        state.io_size = size;
        state.io_is_in = u8::from(is_in);
        state.io_data = if is_in { 0 } else { state.rax as u32 };
    } else {
        state.io_port = 0;
        state.io_size = 0;
        state.io_is_in = 0;
        state.io_data = 0;
    }

    let misc1 = rd32(vmcb, VMCB_INTERCEPT_MISC1);
    if state.inject_irq_pending != 0
        && (misc1 & INTERCEPT_VINTR) == 0
        && (exit_int_info & (1u64 << 31)) == 0
    {
        state.inject_irq_pending = 0;
    }

    exit_reason
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustic_abi::vm::{EPT_READ, EPT_RWX};

    #[test]
    fn vmcb_offsets_match_amd64_apm_vol2_appendix_b() {
        let eq = |a: usize, b: usize| assert_eq!(a, b);
        eq(VMCB_INTERCEPT_CR_RW, 0x000);
        eq(VMCB_INTERCEPT_DR_RW, 0x004);
        eq(VMCB_INTERCEPT_EXCEPTIONS, 0x008);
        eq(VMCB_INTERCEPT_MISC1, 0x00C);
        eq(VMCB_INTERCEPT_MISC2, 0x010);
        eq(VMCB_IOPM_BASE_PA, 0x040);
        eq(VMCB_MSRPM_BASE_PA, 0x048);
        eq(VMCB_GUEST_ASID, 0x058);
        eq(VMCB_TLB_CONTROL, 0x05C);
        eq(VMCB_V_TPR_INTR, 0x060);
        eq(VMCB_INT_SHADOW, 0x068);
        eq(VMCB_EXIT_CODE, 0x070);
        eq(VMCB_EXIT_INFO1, 0x078);
        eq(VMCB_EXIT_INFO2, 0x080);
        eq(VMCB_EXIT_INT_INFO, 0x088);
        eq(VMCB_NP_ENABLE, 0x090);
        eq(VMCB_EVENT_INJ, 0x0A8);
        eq(VMCB_N_CR3, 0x0B0);
        eq(VMCB_CLEAN_BITS, 0x0C0);
        eq(VMCB_NEXT_RIP, 0x0C8);
        assert_eq!([VMCB_ES, VMCB_CS, VMCB_SS], [0x400, 0x410, 0x420]);
        assert_eq!([VMCB_DS, VMCB_FS, VMCB_GS], [0x430, 0x440, 0x450]);
        assert_eq!([VMCB_GDTR, VMCB_LDTR, VMCB_IDTR], [0x460, 0x470, 0x480]);
        assert_eq!([VMCB_TR, VMCB_CPL, VMCB_EFER], [0x490, 0x4CB, 0x4D0]);
        assert_eq!([VMCB_CR4, VMCB_CR3, VMCB_CR0], [0x548, 0x550, 0x558]);
        assert_eq!([VMCB_DR7, VMCB_DR6, VMCB_RFLAGS], [0x560, 0x568, 0x570]);
        assert_eq!([VMCB_RIP, VMCB_RSP, VMCB_RAX], [0x578, 0x5D8, 0x5F8]);
        assert_eq!([VMCB_STAR, VMCB_LSTAR, VMCB_CSTAR], [0x600, 0x608, 0x610]);
        assert_eq!([VMCB_SFMASK, VMCB_KERNEL_GS_BASE], [0x618, 0x620]);
        eq(VMCB_G_PAT, 0x668);
    }

    #[test]
    fn npt_entries_always_set_user_and_encode_nx_and_uc_flags() {
        let base = NPT_PRESENT | NPT_WRITABLE | NPT_USER;
        assert_eq!(encode_npt_table_entry(0x12_3000), 0x12_3000 | base);
        let rwx = encode_npt_leaf_entry(0x45_6000, EPT_RWX, false);
        assert_eq!(rwx, 0x45_6000 | base);
        assert_eq!(rwx & (NPT_NO_EXECUTE | NPT_PCD | NPT_PWT), 0);
        let ro = encode_npt_leaf_entry(0x78_9000, EPT_READ, false);
        assert_eq!(ro, 0x78_9000 | NPT_PRESENT | NPT_USER | NPT_NO_EXECUTE);
        let rx = encode_npt_leaf_entry(0xAB_C000, EPT_READ | EPT_EXEC, false);
        assert_eq!(rx, 0xAB_C000 | NPT_PRESENT | NPT_USER);
        let uc = encode_npt_leaf_entry(0xFE00_0000, EPT_READ | EPT_WRITE, true);
        assert_eq!(uc, 0xFE00_0000 | base | NPT_PCD | NPT_PWT | NPT_NO_EXECUTE);
    }

    #[test]
    fn svm_segment_attrib_and_io_and_exit_code_helpers_are_exact() {
        for (vmx, svm) in [(0xA09B, 0x0A9B), (0xC093, 0x0C93), (0x009B, 0x009B)] {
            assert_eq!((encode_svm_attrib(vmx), decode_svm_attrib(svm)), (svm, vmx));
        }
        assert_eq!(encode_svm_attrib(0x0001_0000), 0);
        assert_eq!(encode_svm_event_inj(0x30), (1u64 << 31) | 0x30);
        assert_eq!(decode_svm_io_info((0x3F8 << 16) | 0x10), (0x3F8, 1, false));
        assert_eq!(decode_svm_io_info((0x064 << 16) | 0x21), (0x064, 2, true));
        assert_eq!(decode_svm_io_info((0xCF8 << 16) | 0x40), (0xCF8, 4, false));

        for (raw, exp) in [
            (VMEXIT_INTR, EXIT_EXTERNAL_INTERRUPT),
            (VMEXIT_VINTR, EXIT_INTERRUPT_WINDOW),
            (VMEXIT_CPUID, EXIT_CPUID),
            (VMEXIT_HLT, EXIT_HLT),
            (VMEXIT_IOIO, EXIT_IO),
            (VMEXIT_MSR, EXIT_MSR_READ),
            (VMEXIT_SHUTDOWN, EXIT_TRIPLE_FAULT),
            (VMEXIT_VMMCALL, EXIT_VMCALL),
            (VMEXIT_NPF, EXIT_EPT_VIOLATION),
            (VMEXIT_INVALID, EXIT_INVALID_GUEST_STATE),
        ] {
            assert_eq!(translate_svm_exit_code(raw), exp);
        }
    }

    #[test]
    fn populate_and_read_back_vmcb_long_mode_io_msr_and_npf() {
        let mut vmcb = [0u8; VMCB_SIZE];
        let mut st = VmVcpuState::new_long_mode(0x4000, 0x5FF0, 0x1000);
        st.rax = 0x42;
        (st.gdtr_base, st.gdtr_limit) = (0x2000, 0x2F);
        (st.idtr_base, st.idtr_limit) = (0x3000, 0x0FFF);

        populate_vmcb_slice(&mut vmcb, 0x0080_0000, 0, true, &st);
        let rd = |o| read_vmcb_u64(&vmcb, o);
        assert_eq!(rd32(&vmcb, VMCB_GUEST_ASID), 1);
        assert_eq!(vmcb[VMCB_TLB_CONTROL], TLB_CTRL_FLUSH_ALL);
        assert_eq!((rd(VMCB_NP_ENABLE), rd(VMCB_N_CR3)), (1, 0x0080_0000));
        assert_ne!(rd32(&vmcb, VMCB_INTERCEPT_MISC2) & INTERCEPT_VMRUN, 0);
        // EFER.SVME forced; Intel CR4.VMXE (bit 13) stripped.
        assert_eq!((rd(VMCB_EFER), rd(VMCB_CR4)), (0x1500, 0x0020));
        assert_eq!(rd(VMCB_G_PAT), DEFAULT_G_PAT);
        assert_eq!(
            (rd16(&vmcb, VMCB_CS + 2), rd16(&vmcb, VMCB_DS + 2)),
            (0x0A9B, 0x0C93)
        );

        write_vmcb_u64(&mut vmcb, VMCB_EXIT_CODE, VMEXIT_IOIO);
        write_vmcb_u64(&mut vmcb, VMCB_EXIT_INFO1, (0x03F8 << 16) | 0x10);
        write_vmcb_u64(&mut vmcb, VMCB_EXIT_INFO2, 0x4001);
        assert_eq!(read_back_vmcb_slice(&vmcb, &mut st), EXIT_IO);
        assert_eq!((st.exit_instr_len, st.io_port, st.io_size), (1, 0x03F8, 1));
        assert_eq!((st.io_is_in, st.io_data, st.efer), (0, 0x42, 0x0500));
        assert_eq!(
            (st.cs_ar, st.gdtr_base, st.idtr_limit),
            (0xA09B, 0x2000, 0x0FFF)
        );

        write_vmcb_u64(&mut vmcb, VMCB_EXIT_CODE, VMEXIT_MSR);
        write_vmcb_u64(&mut vmcb, VMCB_EXIT_INFO1, 1);
        assert_eq!(read_back_vmcb_slice(&vmcb, &mut st), EXIT_MSR_WRITE);
        assert_eq!(st.exit_instr_len, 2);

        write_vmcb_u64(&mut vmcb, VMCB_EXIT_CODE, VMEXIT_NPF);
        write_vmcb_u64(&mut vmcb, VMCB_EXIT_INFO1, 0x7);
        write_vmcb_u64(&mut vmcb, VMCB_EXIT_INFO2, 0xDEAD_0000);
        assert_eq!(read_back_vmcb_slice(&vmcb, &mut st), EXIT_EPT_VIOLATION);
        assert_eq!(
            (st.guest_phys_addr, st.exit_qualification),
            (0xDEAD_0000, 0x7)
        );
    }

    #[test]
    fn populate_and_read_back_vmcb_real_mode_and_irq_injection() {
        let mut vmcb = [0u8; VMCB_SIZE];
        let mut rm = VmVcpuState::new_real_mode(0x07C0, 0x0000, 0xFFFE);
        rm.queue_irq(0x30);

        // IF=0 arms VINTR interrupt window instead of immediate EVENT_INJ.
        populate_vmcb_slice(&mut vmcb, 0x0090_0000, 2, false, &rm);
        assert_eq!(
            (vmcb[VMCB_CPL], read_vmcb_u64(&vmcb, VMCB_EFER)),
            (0, EFER_SVME)
        );
        assert_eq!(read_seg(&vmcb, VMCB_CS), (0x07C0, 0x009B, 0xFFFF, 0x7C00));
        assert_eq!(read_vmcb_u64(&vmcb, VMCB_EVENT_INJ), 0);
        assert_ne!(rd32(&vmcb, VMCB_INTERCEPT_MISC1) & INTERCEPT_VINTR, 0);
        let expected_vintr = V_INTR_V_IRQ | V_INTR_IGN_TPR | (0x30u64 << 32);
        assert_eq!(read_vmcb_u64(&vmcb, VMCB_V_TPR_INTR), expected_vintr);

        write_vmcb_u64(&mut vmcb, VMCB_EXIT_CODE, VMEXIT_VINTR);
        assert_eq!(read_back_vmcb_slice(&vmcb, &mut rm), EXIT_INTERRUPT_WINDOW);
        assert_eq!(rm.inject_irq_pending, 1);

        // IF=1 injects vector 0x30 via VMCB_EVENT_INJ and clears pending on clean delivery.
        rm.rflags |= 0x200;
        populate_vmcb_slice(&mut vmcb, 0x0090_0000, 2, false, &rm);
        assert_eq!(
            read_vmcb_u64(&vmcb, VMCB_EVENT_INJ),
            encode_svm_event_inj(0x30)
        );
        assert_eq!(rd32(&vmcb, VMCB_INTERCEPT_MISC1) & INTERCEPT_VINTR, 0);

        write_vmcb_u64(&mut vmcb, VMCB_EXIT_CODE, VMEXIT_HLT);
        write_vmcb_u64(&mut vmcb, VMCB_EXIT_INT_INFO, 0);
        assert_eq!(read_back_vmcb_slice(&vmcb, &mut rm), EXIT_HLT);
        assert_eq!((rm.inject_irq_pending, rm.exit_instr_len), (0, 1));
    }
}
