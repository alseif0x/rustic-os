// SPDX-License-Identifier: Apache-2.0
//! Model-specific register access for x86_64 ring-0 initialization.

pub(crate) const IA32_SYSENTER_CS: u32 = 0x0000_0174;
pub(crate) const IA32_SYSENTER_ESP: u32 = 0x0000_0175;
pub(crate) const IA32_SYSENTER_EIP: u32 = 0x0000_0176;

pub(crate) const IA32_PAT: u32 = 0x0000_0277;

pub(crate) const IA32_EFER: u32 = 0xc000_0080;
pub(crate) const IA32_STAR: u32 = 0xc000_0081;
pub(crate) const IA32_LSTAR: u32 = 0xc000_0082;
pub(crate) const IA32_FMASK: u32 = 0xc000_0084;
pub(crate) const IA32_FS_BASE: u32 = 0xc000_0100;
pub(crate) const IA32_GS_BASE: u32 = 0xc000_0101;
pub(crate) const IA32_KERNEL_GS_BASE: u32 = 0xc000_0102;

/// Read a 64-bit model-specific register.
///
/// # Safety
/// Caller executes at ring 0 and `msr` names a readable MSR supported on this CPU.
pub(crate) unsafe fn read(msr: u32) -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: Caller guarantees ring-0 privilege and that `msr` is readable.
    unsafe {
        core::arch::asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack, preserves_flags),
        );
    }
    u64::from(low) | (u64::from(high) << 32)
}

/// Write a 64-bit model-specific register.
///
/// # Safety
/// Caller executes at ring 0, `msr` names a writable MSR supported on this CPU,
/// and `value` upholds architectural invariants for that register.
pub(crate) unsafe fn write(msr: u32, value: u64) {
    let low = value as u32;
    let high = (value >> 32) as u32;
    // SAFETY: Caller guarantees ring-0 privilege, MSR support, and value validity.
    unsafe {
        core::arch::asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") low,
            in("edx") high,
            options(nostack, preserves_flags),
        );
    }
}
