// SPDX-License-Identifier: Apache-2.0
//! Narrow `unsafe` AMD-V (`SVM`) instruction wrappers and `VMRUN` / `#VMEXIT` trampoline (`M78`).

use core::arch::global_asm;

/// Guest general-purpose register save/restore block shared with `rustic_svm_run_trampoline`.
///
/// AMD `VMRUN` loads and saves guest `RAX`, `RSP`, `RIP`, and `RFLAGS` directly from the
/// VMCB state-save area, so this ABI block carries the remaining 14 guest GPRs (`rbx..r15`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct SvmGuestGprs {
    pub(super) rbx: u64, // +0
    pub(super) rcx: u64, // +8
    pub(super) rdx: u64, // +16
    pub(super) rsi: u64, // +24
    pub(super) rdi: u64, // +32
    pub(super) rbp: u64, // +40
    pub(super) r8: u64,  // +48
    pub(super) r9: u64,  // +56
    pub(super) r10: u64, // +64
    pub(super) r11: u64, // +72
    pub(super) r12: u64, // +80
    pub(super) r13: u64, // +88
    pub(super) r14: u64, // +96
    pub(super) r15: u64, // +104
}

const _: () = {
    assert!(core::mem::size_of::<SvmGuestGprs>() == 112);
    assert!(core::mem::offset_of!(SvmGuestGprs, rbx) == 0);
    assert!(core::mem::offset_of!(SvmGuestGprs, rbp) == 40);
    assert!(core::mem::offset_of!(SvmGuestGprs, r8) == 48);
    assert!(core::mem::offset_of!(SvmGuestGprs, r15) == 104);
};

global_asm!(
    ".pushsection .text.rustic_svm, \"ax\", @progbits",
    ".global rustic_svm_run_trampoline",
    ".type rustic_svm_run_trampoline, @function",
    "rustic_svm_run_trampoline:",
    "push rbx",
    "push rbp",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    // [rsp + 8] = regs (*mut SvmGuestGprs), [rsp + 0] = vmcb_phys
    "push rsi",
    "push rdi",
    // Load guest GPRs rbx..r15 using `rax` as base pointer to `regs`
    "mov rax, rsi",
    "mov rbx, [rax + 0]",
    "mov rcx, [rax + 8]",
    "mov rdx, [rax + 16]",
    "mov rsi, [rax + 24]",
    "mov rdi, [rax + 32]",
    "mov rbp, [rax + 40]",
    "mov r8,  [rax + 48]",
    "mov r9,  [rax + 56]",
    "mov r10, [rax + 64]",
    "mov r11, [rax + 72]",
    "mov r12, [rax + 80]",
    "mov r13, [rax + 88]",
    "mov r14, [rax + 96]",
    "mov r15, [rax + 104]",
    // `VMRUN` loads guest RAX from VMCB and requires `rax = vmcb_phys`
    "mov rax, [rsp]",
    "clgi",
    "vmload rax",
    "vmrun rax",
    // Restore `vmcb_phys` into `rax` before `vmsave` without clobbering guest GPRs
    "mov rax, [rsp]",
    "vmsave rax",
    "stgi",
    // Store returned guest GPRs rbx..r15 back into `regs` (`[rsp + 8]`)
    "mov rax, [rsp + 8]",
    "mov [rax + 0],   rbx",
    "mov [rax + 8],   rcx",
    "mov [rax + 16],  rdx",
    "mov [rax + 24],  rsi",
    "mov [rax + 32],  rdi",
    "mov [rax + 40],  rbp",
    "mov [rax + 48],  r8",
    "mov [rax + 56],  r9",
    "mov [rax + 64],  r10",
    "mov [rax + 72],  r11",
    "mov [rax + 80],  r12",
    "mov [rax + 88],  r13",
    "mov [rax + 96],  r14",
    "mov [rax + 104], r15",
    "add rsp, 16",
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
    fn rustic_svm_run_trampoline(vmcb_phys: u64, regs: *mut SvmGuestGprs);
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub(super) struct DescriptorTableReg {
    pub(super) limit: u16,
    pub(super) base: u64,
}

pub(super) unsafe fn read_cr3() -> u64 {
    let v: u64;
    // SAFETY: Ring-0 control register read.
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) v, options(nomem, nostack, preserves_flags))
    };
    v
}

pub(super) unsafe fn sgdt() -> DescriptorTableReg {
    let mut reg = DescriptorTableReg { limit: 0, base: 0 };
    // SAFETY: Ring-0 GDTR read into local stack descriptor.
    unsafe { core::arch::asm!("sgdt [{}]", in(reg) &mut reg, options(nostack, preserves_flags)) };
    reg
}

pub(super) unsafe fn lgdt(reg: &DescriptorTableReg) {
    // SAFETY: Restores the exact kernel GDTR captured immediately before `VMRUN`.
    unsafe { core::arch::asm!("lgdt [{}]", in(reg) reg, options(nostack, preserves_flags)) };
}

pub(super) unsafe fn sidt() -> DescriptorTableReg {
    let mut reg = DescriptorTableReg { limit: 0, base: 0 };
    // SAFETY: Ring-0 IDTR read into local stack descriptor.
    unsafe { core::arch::asm!("sidt [{}]", in(reg) &mut reg, options(nostack, preserves_flags)) };
    reg
}

pub(super) unsafe fn lidt(reg: &DescriptorTableReg) {
    // SAFETY: Restores the exact kernel IDTR captured immediately before `VMRUN`.
    unsafe { core::arch::asm!("lidt [{}]", in(reg) reg, options(nostack, preserves_flags)) };
}

/// Snapshots `FS/GS/TR/LDTR` and `SYSCALL`/`SYSENTER` state into a 4 KiB-aligned VMCB frame.
///
/// # Safety
/// Caller executes at Ring 0 with `IF = 0`, `EFER.SVME = 1`, and `vmcb_phys` pointing to an
/// owned 4 KiB-aligned RAM page disjoint from `MSR_VM_HSAVE_PA`.
pub(super) unsafe fn vmsave(vmcb_phys: u64) {
    // SAFETY: Caller guarantees Ring-0 privilege, `EFER.SVME = 1`, and valid `vmcb_phys`.
    unsafe {
        core::arch::asm!("vmsave rax", in("rax") vmcb_phys, options(nostack, preserves_flags));
    }
}

/// Restores `FS/GS/TR/LDTR` and `SYSCALL`/`SYSENTER` state from a 4 KiB-aligned VMCB frame.
///
/// # Safety
/// Caller executes at Ring 0 with `IF = 0`, `EFER.SVME = 1`, and `vmcb_phys` previously
/// populated by [`vmsave`] on this CPU.
pub(super) unsafe fn vmload(vmcb_phys: u64) {
    // SAFETY: Caller guarantees Ring-0 privilege, `EFER.SVME = 1`, and valid `vmcb_phys`.
    unsafe {
        core::arch::asm!("vmload rax", in("rax") vmcb_phys, options(nostack, preserves_flags));
    }
}

/// Executes one guest slice via `CLGI -> VMLOAD -> VMRUN -> VMSAVE -> STGI`.
///
/// # Safety
/// Caller holds `IF = 0`, `EFER.SVME = 1`, `MSR_VM_HSAVE_PA` configured to an owned 4 KiB
/// RAM frame, `vmcb_phys` populated with valid AMD SVM VMCB + NPT state, and will restore
/// host `FS/GS/TR/LDTR` and `SYSCALL` MSRs immediately on return.
pub(super) unsafe fn run_guest(vmcb_phys: u64, regs: &mut SvmGuestGprs) {
    // SAFETY: Caller upholds all AMD SVM `VMRUN` architectural invariants above.
    unsafe { rustic_svm_run_trampoline(vmcb_phys, regs as *mut SvmGuestGprs) };
}
