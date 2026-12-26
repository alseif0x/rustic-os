// SPDX-License-Identifier: Apache-2.0
//! Ring-0 Intel VT-x (`VMX` + 4-level EPT) hypervisor coordinator (`M71`).
//!
//! Runs each vCPU slice cleanly inside a per-call `VMXON -> VMCLEAR -> VMPTRLD ->
//! VMWRITE -> VMLAUNCH -> VM-Exit -> VMCLEAR -> VMXOFF` bracket with `IF = 0`,
//! guaranteeing SMP migration safety and exact zero-leak frame reclamation.

pub(crate) mod ept;
pub(crate) mod regs;
mod vmenter;

use alloc::vec::Vec;
use core::fmt::Write as _;
use rustic_abi::vm::{EPT_RWX, EXIT_ENTRY_FAILED, EXIT_HLT, EXIT_IO, EXIT_VMCALL, VmVcpuState};
use rustic_kernel::{
    memory::PAGE_SIZE,
    vm::{adjust_vmx_cr, adjust_vmx_ctrl, decode_io_qualification, encode_eptp},
};

use super::{Serial, interrupts::Mask, iommu, memory::Memory, msr};
use regs::*;
use vmenter::{
    GuestGprs, launch_guest, lgdt, lidt, read_cr0, read_cr3, read_cr4, sgdt, sidt, vmclear,
    vmptrld, vmread, vmwrite, vmxoff, vmxon, write_cr0, write_cr4,
};

/// Returns the ABI capability bitmask (`CAP_VMX | CAP_EPT | ...`) for this CPU.
pub(crate) fn caps_bitmask() -> u64 {
    let caps = probe_caps();
    caps.to_abi_bitmask(iommu::status().enabled)
}

/// Returns `true` when hardware Intel VT-x + 4-level EPT are available on this CPU.
pub(crate) fn is_supported() -> bool {
    let caps = probe_caps();
    caps.vmx && caps.ept
}

/// Decodes the 64-bit TSS linear base from a 16-byte x86_64 GDT system descriptor at `selector`.
unsafe fn read_tss_base_from_gdt(gdtr_base: u64, tr_selector: u16) -> u64 {
    let off = (tr_selector & !0x7) as u64;
    let ptr = (gdtr_base + off) as *const u64;
    // SAFETY: Caller passes the live kernel GDTR base and active 64-bit TSS selector `0x30`.
    unsafe {
        let low = ptr.read_volatile();
        let high = ptr.add(1).read_volatile();
        let b0 = (low >> 16) & 0x00FF_FFFF;
        let b1 = (low >> 56) & 0xFF;
        let b2 = high & 0xFFFF_FFFF;
        b0 | (b1 << 24) | (b2 << 32)
    }
}

fn write_vmx_revision_id(hhdm: u64, frame_phys: u64, revision_id: u32) {
    debug_assert!(frame_phys.is_multiple_of(PAGE_SIZE));
    // SAFETY: `frame_phys` is a kernel-owned 4 KiB VMXON/VMCS frame mapped RW in HHDM.
    unsafe {
        ((hhdm + frame_phys) as *mut u32).write_volatile(revision_id & 0x7FFF_FFFF);
    }
}

/// Executes one hardware VT-x vCPU slice for `(vmxon_phys, vmcs_phys, ept_root_phys)`,
/// updating `state` in place with post-exit architectural registers and exit metadata.
pub(crate) fn run_vcpu(
    hhdm: u64,
    vmxon_phys: u64,
    vmcs_phys: u64,
    ept_root_phys: u64,
    state: &mut VmVcpuState,
) -> u32 {
    let caps = probe_caps();
    if !caps.vmx || !caps.ept {
        state.exit_reason = EXIT_ENTRY_FAILED;
        state.vm_instr_error = 0xFFFF;
        return EXIT_ENTRY_FAILED;
    }

    let _mask = Mask::acquire();

    // SAFETY: Running at Ring 0 with IF=0; `caps.vmx && caps.ept` verified above, and
    // `vmxon_phys`, `vmcs_phys`, and `ept_root_phys` are owned 4 KiB-aligned RAM frames.
    unsafe {
        // Ensure IA32_FEATURE_CONTROL enables VMX outside SMX.
        let feat = msr::read(IA32_FEATURE_CONTROL);
        if (feat & FEATURE_CONTROL_LOCK) == 0 {
            msr::write(
                IA32_FEATURE_CONTROL,
                feat | FEATURE_CONTROL_LOCK | FEATURE_CONTROL_VMXON_OUTSIDE_SMX,
            );
        } else if (feat & FEATURE_CONTROL_VMXON_OUTSIDE_SMX) == 0 {
            state.exit_reason = EXIT_ENTRY_FAILED;
            state.vm_instr_error = 0xFFFE;
            return EXIT_ENTRY_FAILED;
        }

        let saved_cr0 = read_cr0();
        let saved_cr4 = read_cr4();
        let saved_gdtr = sgdt();
        let saved_idtr = sidt();

        let cr0_fixed0 = msr::read(IA32_VMX_CR0_FIXED0);
        let cr0_fixed1 = msr::read(IA32_VMX_CR0_FIXED1);
        let cr4_fixed0 = msr::read(IA32_VMX_CR4_FIXED0);
        let cr4_fixed1 = msr::read(IA32_VMX_CR4_FIXED1);

        let vmx_cr0 = adjust_vmx_cr(saved_cr0, cr0_fixed0, cr0_fixed1);
        let vmx_cr4 = adjust_vmx_cr(saved_cr4 | (1 << 13), cr4_fixed0, cr4_fixed1);
        write_cr0(vmx_cr0);
        write_cr4(vmx_cr4);

        write_vmx_revision_id(hhdm, vmxon_phys, caps.revision_id);
        write_vmx_revision_id(hhdm, vmcs_phys, caps.revision_id);

        if !vmxon(vmxon_phys) {
            write_cr4(saved_cr4);
            write_cr0(saved_cr0);
            state.exit_reason = EXIT_ENTRY_FAILED;
            state.vm_instr_error = 0xFFFD;
            return EXIT_ENTRY_FAILED;
        }

        let result = if !vmclear(vmcs_phys) || !vmptrld(vmcs_phys) {
            state.exit_reason = EXIT_ENTRY_FAILED;
            state.vm_instr_error = 0xFFFC;
            EXIT_ENTRY_FAILED
        } else {
            let eptp = encode_eptp(ept_root_phys, caps.ept_wb);
            configure_vmcs(
                &caps,
                &saved_gdtr,
                &saved_idtr,
                vmx_cr0,
                vmx_cr4,
                eptp,
                state,
                cr0_fixed0,
                cr0_fixed1,
                cr4_fixed0,
                cr4_fixed1,
            );

            let mut gprs = GuestGprs {
                rax: state.rax,
                rbx: state.rbx,
                rcx: state.rcx,
                rdx: state.rdx,
                rsi: state.rsi,
                rdi: state.rdi,
                rbp: state.rbp,
                r8: state.r8,
                r9: state.r9,
                r10: state.r10,
                r11: state.r11,
                r12: state.r12,
                r13: state.r13,
                r14: state.r14,
                r15: state.r15,
            };

            if launch_guest(&mut gprs) {
                state.rax = gprs.rax;
                state.rbx = gprs.rbx;
                state.rcx = gprs.rcx;
                state.rdx = gprs.rdx;
                state.rsi = gprs.rsi;
                state.rdi = gprs.rdi;
                state.rbp = gprs.rbp;
                state.r8 = gprs.r8;
                state.r9 = gprs.r9;
                state.r10 = gprs.r10;
                state.r11 = gprs.r11;
                state.r12 = gprs.r12;
                state.r13 = gprs.r13;
                state.r14 = gprs.r14;
                state.r15 = gprs.r15;

                state.rip = vmread(GUEST_RIP);
                state.rsp = vmread(GUEST_RSP);
                state.rflags = vmread(GUEST_RFLAGS);
                state.cr0 = vmread(GUEST_CR0);
                state.cr3 = vmread(GUEST_CR3);
                state.cr4 = vmread(GUEST_CR4);
                state.efer = vmread(GUEST_IA32_EFER);

                let basic_reason = (vmread(VM_EXIT_REASON) & 0xFFFF) as u32;
                let qual = vmread(EXIT_QUALIFICATION);
                let instr_len = vmread(VM_EXIT_INSTRUCTION_LEN) as u32;
                let gpa = vmread(GUEST_PHYSICAL_ADDRESS);

                state.exit_reason = basic_reason;
                state.exit_qualification = qual;
                state.exit_instr_len = instr_len;
                state.guest_phys_addr = gpa;
                state.vm_instr_error = 0;

                if basic_reason == EXIT_IO {
                    let (port, size, is_in) = decode_io_qualification(qual);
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
                basic_reason
            } else {
                state.exit_reason = EXIT_ENTRY_FAILED;
                state.vm_instr_error = vmread(VM_INSTRUCTION_ERROR) as u32;
                EXIT_ENTRY_FAILED
            }
        };

        let _ = vmclear(vmcs_phys);
        vmxoff();
        write_cr4(saved_cr4);
        write_cr0(saved_cr0);
        // Restore exact kernel GDTR/IDTR limits overwritten by VM-Exit.
        lgdt(&saved_gdtr);
        lidt(&saved_idtr);
        result
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn configure_vmcs(
    caps: &VmxCaps,
    gdtr: &vmenter::DescriptorTableReg,
    idtr: &vmenter::DescriptorTableReg,
    host_cr0: u64,
    host_cr4: u64,
    eptp: u64,
    state: &VmVcpuState,
    cr0_fixed0: u64,
    cr0_fixed1: u64,
    cr4_fixed0: u64,
    cr4_fixed1: u64,
) {
    // SAFETY: Caller has active VMCS via `vmptrld` at Ring 0 with IF=0.
    unsafe {
        let (pin_msr, proc_msr, exit_msr, entry_msr) = if caps.true_ctls {
            (
                IA32_VMX_TRUE_PINBASED_CTLS,
                IA32_VMX_TRUE_PROCBASED_CTLS,
                IA32_VMX_TRUE_EXIT_CTLS,
                IA32_VMX_TRUE_ENTRY_CTLS,
            )
        } else {
            (
                IA32_VMX_PINBASED_CTLS,
                IA32_VMX_PROCBASED_CTLS,
                IA32_VMX_EXIT_CTLS,
                IA32_VMX_ENTRY_CTLS,
            )
        };

        let pin_ctls = adjust_vmx_ctrl(PIN_BASED_EXT_INTR_EXITING, msr::read(pin_msr));
        let proc_ctls = adjust_vmx_ctrl(
            CPU_BASED_HLT_EXITING | CPU_BASED_UNCOND_IO_EXITING | CPU_BASED_ACTIVATE_SECONDARY,
            msr::read(proc_msr),
        );
        let sec_ctls = adjust_vmx_ctrl(
            SECONDARY_EXEC_ENABLE_EPT | SECONDARY_EXEC_RDTSCP,
            msr::read(IA32_VMX_PROCBASED_CTLS2),
        );
        let exit_ctls = adjust_vmx_ctrl(
            VM_EXIT_HOST_ADDR_SPACE_SIZE | VM_EXIT_SAVE_IA32_EFER | VM_EXIT_LOAD_IA32_EFER,
            msr::read(exit_msr),
        );
        let entry_ctls = adjust_vmx_ctrl(
            VM_ENTRY_IA32E_GUEST | VM_ENTRY_LOAD_IA32_EFER,
            msr::read(entry_msr),
        );

        let _ = vmwrite(PIN_BASED_VM_EXEC_CONTROL, u64::from(pin_ctls));
        let _ = vmwrite(CPU_BASED_VM_EXEC_CONTROL, u64::from(proc_ctls));
        let _ = vmwrite(SECONDARY_VM_EXEC_CONTROL, u64::from(sec_ctls));
        let _ = vmwrite(VM_EXIT_CONTROLS, u64::from(exit_ctls));
        let _ = vmwrite(VM_ENTRY_CONTROLS, u64::from(entry_ctls));
        let _ = vmwrite(EXCEPTION_BITMAP, 0);
        let _ = vmwrite(EPT_POINTER, eptp);
        let _ = vmwrite(CR0_GUEST_HOST_MASK, 0);
        let _ = vmwrite(CR4_GUEST_HOST_MASK, 0);
        let _ = vmwrite(CR0_READ_SHADOW, 0);
        let _ = vmwrite(CR4_READ_SHADOW, 0);

        // Host-State Area (exact live RusticOS Ring-0 state)
        let host_cr3 = read_cr3();
        let tr_base = read_tss_base_from_gdt(gdtr.base, 0x30);
        let _ = vmwrite(HOST_CR0, host_cr0);
        let _ = vmwrite(HOST_CR3, host_cr3);
        let _ = vmwrite(HOST_CR4, host_cr4);
        let _ = vmwrite(HOST_CS_SELECTOR, 0x08);
        let _ = vmwrite(HOST_SS_SELECTOR, 0x10);
        let _ = vmwrite(HOST_DS_SELECTOR, 0x10);
        let _ = vmwrite(HOST_ES_SELECTOR, 0x10);
        let _ = vmwrite(HOST_FS_SELECTOR, 0x00);
        let _ = vmwrite(HOST_GS_SELECTOR, 0x00);
        let _ = vmwrite(HOST_TR_SELECTOR, 0x30);
        let _ = vmwrite(HOST_FS_BASE, msr::read(msr::IA32_FS_BASE));
        let _ = vmwrite(HOST_GS_BASE, msr::read(msr::IA32_GS_BASE));
        let _ = vmwrite(HOST_TR_BASE, tr_base);
        let _ = vmwrite(HOST_GDTR_BASE, gdtr.base);
        let _ = vmwrite(HOST_IDTR_BASE, idtr.base);
        let _ = vmwrite(HOST_IA32_SYSENTER_CS, msr::read(msr::IA32_SYSENTER_CS));
        let _ = vmwrite(HOST_IA32_SYSENTER_ESP, msr::read(msr::IA32_SYSENTER_ESP));
        let _ = vmwrite(HOST_IA32_SYSENTER_EIP, msr::read(msr::IA32_SYSENTER_EIP));
        let _ = vmwrite(HOST_IA32_EFER, msr::read(msr::IA32_EFER));

        // Guest-State Area (64-bit IA-32e mode)
        let guest_cr0 = adjust_vmx_cr(state.cr0 | 0x8000_0021, cr0_fixed0, cr0_fixed1);
        let guest_cr4 = adjust_vmx_cr(state.cr4 | 0x0000_2020, cr4_fixed0, cr4_fixed1);
        let guest_efer = state.efer | 0x0500; // LME | LMA

        let _ = vmwrite(GUEST_CR0, guest_cr0);
        let _ = vmwrite(GUEST_CR3, state.cr3);
        let _ = vmwrite(GUEST_CR4, guest_cr4);
        let _ = vmwrite(GUEST_IA32_EFER, guest_efer);
        let _ = vmwrite(GUEST_RIP, state.rip);
        let _ = vmwrite(GUEST_RSP, state.rsp);
        let _ = vmwrite(GUEST_RFLAGS, (state.rflags | 0x2) & !0x200); // IF=0 for bare guest slice
        let _ = vmwrite(GUEST_DR7, 0x400);

        // 64-bit Code Segment (`CS`): selector 0x08, L=1, D=0, G=1, P=1, S=1, Type=0xB
        let _ = vmwrite(GUEST_CS_SELECTOR, 0x08);
        let _ = vmwrite(GUEST_CS_BASE, 0);
        let _ = vmwrite(GUEST_CS_LIMIT, 0xFFFF_FFFF);
        let _ = vmwrite(GUEST_CS_AR_BYTES, 0xA09B);

        // Flat Data / Stack Segments (`SS/DS/ES/FS/GS`): P=1, S=1, Type=0x3, D/B=1, G=1
        for (sel_f, base_f, lim_f, ar_f, sel_v) in [
            (
                GUEST_SS_SELECTOR,
                GUEST_SS_BASE,
                GUEST_SS_LIMIT,
                GUEST_SS_AR_BYTES,
                0x10u64,
            ),
            (
                GUEST_DS_SELECTOR,
                GUEST_DS_BASE,
                GUEST_DS_LIMIT,
                GUEST_DS_AR_BYTES,
                0x10,
            ),
            (
                GUEST_ES_SELECTOR,
                GUEST_ES_BASE,
                GUEST_ES_LIMIT,
                GUEST_ES_AR_BYTES,
                0x10,
            ),
            (
                GUEST_FS_SELECTOR,
                GUEST_FS_BASE,
                GUEST_FS_LIMIT,
                GUEST_FS_AR_BYTES,
                0x10,
            ),
            (
                GUEST_GS_SELECTOR,
                GUEST_GS_BASE,
                GUEST_GS_LIMIT,
                GUEST_GS_AR_BYTES,
                0x10,
            ),
        ] {
            let _ = vmwrite(sel_f, sel_v);
            let _ = vmwrite(base_f, 0);
            let _ = vmwrite(lim_f, 0xFFFF_FFFF);
            let _ = vmwrite(ar_f, 0xC093);
        }

        // Busy 64-bit TSS (`TR`) & Unusable `LDTR` required by Intel SDM 26.3.1.2
        let _ = vmwrite(GUEST_TR_SELECTOR, 0x18);
        let _ = vmwrite(GUEST_TR_BASE, 0);
        let _ = vmwrite(GUEST_TR_LIMIT, 0x67);
        let _ = vmwrite(GUEST_TR_AR_BYTES, 0x008B);

        let _ = vmwrite(GUEST_LDTR_SELECTOR, 0);
        let _ = vmwrite(GUEST_LDTR_BASE, 0);
        let _ = vmwrite(GUEST_LDTR_LIMIT, 0);
        let _ = vmwrite(GUEST_LDTR_AR_BYTES, 0x10000);

        let _ = vmwrite(GUEST_GDTR_BASE, 0);
        let _ = vmwrite(GUEST_GDTR_LIMIT, 0x1F);
        let _ = vmwrite(GUEST_IDTR_BASE, 0);
        let _ = vmwrite(GUEST_IDTR_LIMIT, 0);

        let _ = vmwrite(GUEST_INTERRUPTIBILITY_INFO, 0);
        let _ = vmwrite(GUEST_ACTIVITY_STATE, 0);
        let _ = vmwrite(GUEST_PENDING_DBG_EXCEPTIONS, 0);
        let _ = vmwrite(GUEST_SYSENTER_CS, 0);
        let _ = vmwrite(GUEST_SYSENTER_ESP, 0);
        let _ = vmwrite(GUEST_SYSENTER_EIP, 0);
        let _ = vmwrite(VMCS_LINK_POINTER, u64::MAX);
    }
}

/// Self-verifies hardware Intel VT-x + 4-level EPT during `BootMode::Ok` when available.
///
/// On non-VT-x CPUs (such as TCG QEMU), logs `supported=0` with zero frame allocations.
/// On VT-x CPUs (nested KVM or real Intel bare-metal), executes a real 64-bit guest payload
/// exercising `OUT 0x3F8`, `VMCALL`, and `HLT` VM-Exits and asserts `free_before == free_after`.
pub(crate) fn verify(memory: &mut Memory) {
    let caps = probe_caps();
    if !caps.vmx || !caps.ept {
        if let Some(mut serial) = Serial::take() {
            let _ = writeln!(
                serial,
                "RUSTIC VMX supported={} ept={} verified=0",
                u8::from(caps.vmx),
                u8::from(caps.ept)
            );
            serial.flush();
        }
        return;
    }

    let free_before = memory.free_frames();
    let vmxon_phys = memory.alloc_zeroed_frame().expect("vmx verify vmxon");
    let vmcs_phys = memory.alloc_zeroed_frame().expect("vmx verify vmcs");
    let ept_root = memory.alloc_zeroed_frame().expect("vmx verify ept root");
    let mut guest_frames = Vec::new();
    for _ in 0..6 {
        guest_frames.push(memory.alloc_zeroed_frame().expect("vmx verify guest ram"));
    }

    let hhdm = memory.hhdm();
    // Guest physical layout:
    // - GPA 0x1000: PML4 -> GPA 0x2000 (PDPT) -> GPA 0x3000 (PD, 2 MiB identity page at 0x0)
    // - GPA 0x4000: 64-bit guest code payload
    // - GPA 0x5000..0x6000: guest stack
    // SAFETY: Newly allocated zeroed guest RAM frames owned exclusively by this self-test.
    unsafe {
        ((hhdm + guest_frames[1]) as *mut u64).write_volatile(0x2000 | 0x3);
        ((hhdm + guest_frames[2]) as *mut u64).write_volatile(0x3000 | 0x3);
        ((hhdm + guest_frames[3]) as *mut u64).write_volatile(0x83);

        // 64-bit guest code at GPA 0x4000:
        //   b8 42 00 00 00  mov eax, 0x42
        //   ba f8 03 00 00  mov edx, 0x3f8
        //   ee              out dx, al
        //   b8 37 13 00 00  mov eax, 0x1337
        //   0f 01 c1        vmcall
        //   f4              hlt
        let code: [u8; 19] = [
            0xB8, 0x42, 0x00, 0x00, 0x00, 0xBA, 0xF8, 0x03, 0x00, 0x00, 0xEE, 0xB8, 0x37, 0x13,
            0x00, 0x00, 0x0F, 0x01, 0xC1,
        ];
        let dst = (hhdm + guest_frames[4]) as *mut u8;
        core::ptr::copy_nonoverlapping(code.as_ptr(), dst, code.len());
        dst.add(code.len()).write_volatile(0xF4); // hlt
    }

    let mut ept_tables = Vec::new();
    ept::map_ept_pages(
        memory,
        ept_root,
        &mut ept_tables,
        0x0000,
        &guest_frames,
        EPT_RWX,
        caps.ept_wb,
    )
    .expect("vmx verify map ept");

    let mut vcpu = VmVcpuState::new_long_mode(0x4000, 0x5FF0, 0x1000);
    // Re-enter cleanly if a host external timer interrupt fires during the tiny slice.
    let run_skip_ext_intr = |vcpu: &mut VmVcpuState| -> u32 {
        for _ in 0..8 {
            let reason = run_vcpu(hhdm, vmxon_phys, vmcs_phys, ept_root, vcpu);
            if reason != rustic_abi::vm::EXIT_EXTERNAL_INTERRUPT {
                return reason;
            }
        }
        rustic_abi::vm::EXIT_EXTERNAL_INTERRUPT
    };
    let r1 = run_skip_ext_intr(&mut vcpu);
    let io_port = vcpu.io_port;
    let io_byte = vcpu.io_data & 0xFF;
    assert!(
        r1 == EXIT_IO && io_port == 0x3F8 && io_byte == 0x42,
        "VMX verify step 1 failed: exit={r1} vm_err={} port={io_port:#x} byte={io_byte:#x}",
        vcpu.vm_instr_error
    );
    vcpu.rip = vcpu.rip.wrapping_add(u64::from(vcpu.exit_instr_len));

    let r2 = run_skip_ext_intr(&mut vcpu);
    let vmcall_rax = vcpu.rax;
    assert!(
        r2 == EXIT_VMCALL && vmcall_rax == 0x1337,
        "VMX verify step 2 failed: exit={r2} vm_err={} rax={vmcall_rax:#x}",
        vcpu.vm_instr_error
    );
    vcpu.rip = vcpu.rip.wrapping_add(u64::from(vcpu.exit_instr_len));

    let r3 = run_skip_ext_intr(&mut vcpu);
    assert!(
        r3 == EXIT_HLT,
        "VMX verify step 3 failed: exit={r3} vm_err={}",
        vcpu.vm_instr_error
    );

    // Tear down every single allocated frame and assert zero leaks!
    for f in ept_tables {
        memory.free_frame(f);
    }
    for f in guest_frames {
        memory.free_frame(f);
    }
    memory.free_frame(ept_root);
    memory.free_frame(vmcs_phys);
    memory.free_frame(vmxon_phys);
    let free_after = memory.free_frames();
    assert_eq!(free_before, free_after, "VMX verify leaked physical frames");

    if let Some(mut serial) = Serial::take() {
        let _ = writeln!(
            serial,
            "RUSTIC VMX supported=1 ept=1 io_port=0x{io_port:03x} io_byte=0x{io_byte:02x} vmcall_rax=0x{vmcall_rax:x} hlt=1 reclaimed=1 free_before={free_before} free_after={free_after} verified=1"
        );
        serial.flush();
    }
}
