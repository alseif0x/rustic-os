// SPDX-License-Identifier: Apache-2.0
//! Configure x86_64 SYSCALL/SYSRET MSRs and disable legacy privilege-entry paths.
use super::super::msr;

const EFER_SCE: u64 = 1 << 0;
// IA32_STAR:
// - [47:32] SYSCALL CS = 0x08 (SS = 0x10)
// - [63:48] SYSRET base = 0x18 | 3 (64-bit SS = 0x23, CS = 0x2b)
const STAR_VALUE: u64 = ((0x18u64 | 3) << 48) | (0x08u64 << 32);
// Clear TF (bit 8), IF (bit 9), DF (bit 10), NT (bit 14), and AC (bit 18) on SYSCALL entry
// so Ring-3 cannot smuggle RFLAGS.AC=1 past SMAP into Ring-0 syscall handlers.
const FMASK_VALUE: u64 = 0x4_4700;

unsafe extern "C" {
    fn rustic_syscall_entry();
}

/// Enable `SYSCALL` targeting `rustic_syscall_entry` and keep `SYSENTER` disabled.
///
/// # Safety
/// Calling CPU executes at ring 0 with IF=0, after its owned GDT and per-CPU GS
/// base are installed.
pub(crate) unsafe fn initialize() {
    let cr4: u64;
    // SAFETY: Unique bootstrap CPU at ring 0, IF=0. EFER/STAR/LSTAR/FMASK exist
    // in x86_64 long mode. Preserving LME/NXE while setting SCE enables SYSCALL
    // with owned GDT selectors and `IA32_KERNEL_GS_BASE` already configured.
    // User FSGSBASE and RDPMC (CR4.PCE) remain disabled.
    unsafe {
        let efer = msr::read(msr::IA32_EFER);
        msr::write(msr::IA32_EFER, efer | EFER_SCE);
        msr::write(msr::IA32_STAR, STAR_VALUE);
        msr::write(msr::IA32_LSTAR, rustic_syscall_entry as *const () as u64);
        msr::write(msr::IA32_FMASK, FMASK_VALUE);
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
        core::arch::asm!(
            "mov cr4, {}",
            in(reg) (cr4 & !((1 << 16) | (1 << 8))),
            options(nostack)
        );
    }
    if core::arch::x86_64::__cpuid(1).edx & (1 << 11) != 0 {
        for msr_addr in [
            msr::IA32_SYSENTER_CS,
            msr::IA32_SYSENTER_ESP,
            msr::IA32_SYSENTER_EIP,
        ] {
            // SAFETY: SEP was checked; a zero SYSENTER_CS rejects legacy SYSENTER,
            // and stack/target MSRs are cleared before any user instruction executes.
            unsafe { msr::write(msr_addr, 0) };
        }
    }
}
