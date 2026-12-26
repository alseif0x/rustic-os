// SPDX-License-Identifier: Apache-2.0
//! Narrow `unsafe` Intel VT-x instruction wrappers and `VMLAUNCH`/`VMRESUME` / VM-Exit trampoline.

use core::arch::global_asm;

/// Guest general-purpose register save/restore block shared with `rustic_vmx_enter_trampoline`.
///
/// Field order and offsets (`0..=112`) are fixed ABI with the assembly block below.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct GuestGprs {
    pub(super) rax: u64, // +0
    pub(super) rbx: u64, // +8
    pub(super) rcx: u64, // +16
    pub(super) rdx: u64, // +24
    pub(super) rsi: u64, // +32
    pub(super) rdi: u64, // +40
    pub(super) rbp: u64, // +48
    pub(super) r8: u64,  // +56
    pub(super) r9: u64,  // +64
    pub(super) r10: u64, // +72
    pub(super) r11: u64, // +80
    pub(super) r12: u64, // +88
    pub(super) r13: u64, // +96
    pub(super) r14: u64, // +104
    pub(super) r15: u64, // +112
}

global_asm!(
    ".pushsection .text.rustic_vmx, \"ax\", @progbits",
    ".global rustic_vmx_enter_trampoline",
    ".type rustic_vmx_enter_trampoline, @function",
    "rustic_vmx_enter_trampoline:",
    "push rbx",
    "push rbp",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "push rdi",
    // Program HOST_RSP (0x6C14) = current rsp (pointing to saved `regs` pointer; 16-byte aligned)
    "mov rcx, 0x6C14",
    "vmwrite rcx, rsp",
    // Program HOST_RIP (0x6C16) = label 2f
    "mov rcx, 0x6C16",
    "lea rdx, [rip + 2f]",
    "vmwrite rcx, rdx",
    // Inspect `resume` (`rsi`) BEFORE loading guest GPRs (which overwrites `rsi`).
    "test rsi, rsi",
    "jnz 4f",
    // Cold VMLAUNCH path: load all 15 guest GPRs from GuestGprs (`rdi`), `rax` last
    "mov rax, rdi",
    "mov rbx, [rax + 8]",
    "mov rcx, [rax + 16]",
    "mov rdx, [rax + 24]",
    "mov rsi, [rax + 32]",
    "mov rdi, [rax + 40]",
    "mov rbp, [rax + 48]",
    "mov r8,  [rax + 56]",
    "mov r9,  [rax + 64]",
    "mov r10, [rax + 72]",
    "mov r11, [rax + 80]",
    "mov r12, [rax + 88]",
    "mov r13, [rax + 96]",
    "mov r14, [rax + 104]",
    "mov r15, [rax + 112]",
    "mov rax, [rax + 0]",
    "vmlaunch",
    // VMLAUNCH failed (CF=1 or ZF=1): return 0 so Rust reads VM_INSTRUCTION_ERROR
    "xor eax, eax",
    "jmp 3f",
    "4:",
    // Warm VMRESUME path: load all 15 guest GPRs from GuestGprs (`rdi`), `rax` last
    "mov rax, rdi",
    "mov rbx, [rax + 8]",
    "mov rcx, [rax + 16]",
    "mov rdx, [rax + 24]",
    "mov rsi, [rax + 32]",
    "mov rdi, [rax + 40]",
    "mov rbp, [rax + 48]",
    "mov r8,  [rax + 56]",
    "mov r9,  [rax + 64]",
    "mov r10, [rax + 72]",
    "mov r11, [rax + 80]",
    "mov r12, [rax + 88]",
    "mov r13, [rax + 96]",
    "mov r14, [rax + 104]",
    "mov r15, [rax + 112]",
    "mov rax, [rax + 0]",
    "vmresume",
    // VMRESUME failed (CF=1 or ZF=1): return 0 so Rust reads VM_INSTRUCTION_ERROR
    "xor eax, eax",
    "jmp 3f",
    "2:",
    // Successful VM-Exit lands here with rsp == HOST_RSP ([rsp] == `regs` pointer)
    "push rax",
    "mov rax, [rsp + 8]",
    "mov [rax + 8],   rbx",
    "mov [rax + 16],  rcx",
    "mov [rax + 24],  rdx",
    "mov [rax + 32],  rsi",
    "mov [rax + 40],  rdi",
    "mov [rax + 48],  rbp",
    "mov [rax + 56],  r8",
    "mov [rax + 64],  r9",
    "mov [rax + 72],  r10",
    "mov [rax + 80],  r11",
    "mov [rax + 88],  r12",
    "mov [rax + 96],  r13",
    "mov [rax + 104], r14",
    "mov [rax + 112], r15",
    "pop rcx",
    "mov [rax + 0],   rcx",
    "mov eax, 1",
    "3:",
    "add rsp, 8",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbp",
    "pop rbx",
    "ret",
    ".popsection",
);

unsafe extern "C" {
    fn rustic_vmx_enter_trampoline(regs: *mut GuestGprs, resume: u64) -> u64;
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub(super) struct DescriptorTableReg {
    pub(super) limit: u16,
    pub(super) base: u64,
}

pub(super) unsafe fn read_cr0() -> u64 {
    let v: u64;
    // SAFETY: Ring-0 control register read.
    unsafe {
        core::arch::asm!("mov {}, cr0", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

pub(super) unsafe fn write_cr0(v: u64) {
    // SAFETY: Caller adjusts CR0 strictly per Intel VMX fixed-bit MSRs at Ring 0.
    unsafe { core::arch::asm!("mov cr0, {}", in(reg) v, options(nomem, nostack, preserves_flags)) };
}

pub(super) unsafe fn read_cr3() -> u64 {
    let v: u64;
    // SAFETY: Ring-0 control register read.
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

pub(super) unsafe fn read_cr4() -> u64 {
    let v: u64;
    // SAFETY: Ring-0 control register read.
    unsafe {
        core::arch::asm!("mov {}, cr4", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

pub(super) unsafe fn write_cr4(v: u64) {
    // SAFETY: Caller adjusts CR4 strictly per Intel VMX fixed-bit MSRs at Ring 0.
    unsafe { core::arch::asm!("mov cr4, {}", in(reg) v, options(nomem, nostack, preserves_flags)) };
}

pub(super) unsafe fn sgdt() -> DescriptorTableReg {
    let mut reg = DescriptorTableReg { limit: 0, base: 0 };
    // SAFETY: Ring-0 GDTR read into local stack struct.
    unsafe { core::arch::asm!("sgdt [{}]", in(reg) &mut reg, options(nostack, preserves_flags)) };
    reg
}

pub(super) unsafe fn lgdt(reg: &DescriptorTableReg) {
    // SAFETY: Restores the exact kernel GDTR captured immediately before `VMXON`.
    unsafe { core::arch::asm!("lgdt [{}]", in(reg) reg, options(nostack, preserves_flags)) };
}

pub(super) unsafe fn sidt() -> DescriptorTableReg {
    let mut reg = DescriptorTableReg { limit: 0, base: 0 };
    // SAFETY: Ring-0 IDTR read into local stack struct.
    unsafe { core::arch::asm!("sidt [{}]", in(reg) &mut reg, options(nostack, preserves_flags)) };
    reg
}

pub(super) unsafe fn lidt(reg: &DescriptorTableReg) {
    // SAFETY: Restores the exact kernel IDTR captured immediately before `VMXON`.
    unsafe { core::arch::asm!("lidt [{}]", in(reg) reg, options(nostack, preserves_flags)) };
}

pub(super) unsafe fn vmxon(phys: u64) -> bool {
    let ok: u8;
    // SAFETY: Caller has set CR4.VMXE, verified IA32_FEATURE_CONTROL, and initialized
    // the 4 KiB-aligned `phys` VMXON frame with the CPU's VMCS revision identifier.
    unsafe {
        core::arch::asm!(
            "vmxon [{}]",
            "setna {}",
            in(reg) &phys,
            out(reg_byte) ok,
            options(nostack),
        );
    }
    ok == 0
}

pub(super) unsafe fn vmclear(phys: u64) -> bool {
    let ok: u8;
    // SAFETY: Caller is in VMX root operation and `phys` is an owned 4 KiB VMCS frame.
    unsafe {
        core::arch::asm!(
            "vmclear [{}]",
            "setna {}",
            in(reg) &phys,
            out(reg_byte) ok,
            options(nostack),
        );
    }
    ok == 0
}

pub(super) unsafe fn vmptrld(phys: u64) -> bool {
    let ok: u8;
    // SAFETY: Caller is in VMX root operation and `phys` is an owned cleared 4 KiB VMCS frame.
    unsafe {
        core::arch::asm!(
            "vmptrld [{}]",
            "setna {}",
            in(reg) &phys,
            out(reg_byte) ok,
            options(nostack),
        );
    }
    ok == 0
}

pub(super) unsafe fn vmwrite(field: u64, value: u64) -> bool {
    let ok: u8;
    // SAFETY: Caller has a current active VMCS loaded via `vmptrld`.
    unsafe {
        core::arch::asm!(
            "vmwrite {}, {}",
            "setna {}",
            in(reg) field,
            in(reg) value,
            out(reg_byte) ok,
            options(nomem, nostack),
        );
    }
    ok == 0
}

pub(super) unsafe fn vmread(field: u64) -> u64 {
    let value: u64;
    // SAFETY: Caller has a current active VMCS loaded via `vmptrld`.
    unsafe {
        core::arch::asm!(
            "vmread {}, {}",
            out(reg) value,
            in(reg) field,
            options(nomem, nostack),
        );
    }
    value
}

pub(super) unsafe fn invept(invept_type: u64, eptp: u64) -> bool {
    #[repr(C, align(16))]
    struct InveptDesc {
        eptp: u64,
        reserved: u64,
    }
    let desc = InveptDesc { eptp, reserved: 0 };
    let ok: u8;
    // SAFETY: Caller is in VMX root operation with IF=0 and verified INVEPT support
    // via `IA32_VMX_EPT_VPID_CAP`; `desc` is a valid 16-byte stack descriptor.
    unsafe {
        core::arch::asm!(
            "invept {ty}, [{desc}]",
            "setna {ok}",
            ty = in(reg) invept_type,
            desc = in(reg) &desc,
            ok = out(reg_byte) ok,
            options(nostack),
        );
    }
    ok == 0
}

pub(super) unsafe fn enter_guest(regs: &mut GuestGprs, resume: bool) -> bool {
    // SAFETY: Caller holds IF=0 with a fully configured VMCS and valid EPT hierarchy.
    unsafe { rustic_vmx_enter_trampoline(regs as *mut GuestGprs, u64::from(resume)) != 0 }
}
