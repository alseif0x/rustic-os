// SPDX-License-Identifier: Apache-2.0
//! Per-process x87/MMX/SSE state saved and restored via `FXSAVE64`/`FXRSTOR64`.
//!
//! Ring-0 kernel code remains compiled soft-float / no-SIMD; only these explicit
//! assembly primitives touch the FPU/SSE register file around user transitions.

const CR0_MP: u64 = 1 << 1;
const CR0_EM: u64 = 1 << 2;
const CR0_TS: u64 = 1 << 3;
const CR4_OSFXSR: u64 = 1 << 9;
const CR4_OSXMMEXCPT: u64 = 1 << 10;

/// Enable x87/SSE hardware execution and `FXSAVE64`/`FXRSTOR64` support.
///
/// # Safety
/// Caller executes at ring 0 on the unique bootstrap CPU with IF=0.
pub(crate) unsafe fn enable_hardware() {
    let cr0: u64;
    let cr4: u64;
    // SAFETY: Ring-0 bootstrap CPU with IF=0. x86_64 mandates x87 and SSE2/FXSR;
    // clearing CR0.EM/CR0.TS and setting CR0.MP/CR4.OSFXSR/CR4.OSXMMEXCPT enables
    // user FP/SSE and FXSAVE64/FXRSTOR64 while keeping kernel code soft-float.
    unsafe {
        core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack));
        let next_cr0 = (cr0 & !(CR0_EM | CR0_TS)) | CR0_MP;
        core::arch::asm!("mov cr0, {}", in(reg) next_cr0, options(nostack));
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
        let next_cr4 = cr4 | CR4_OSFXSR | CR4_OSXMMEXCPT;
        core::arch::asm!("mov cr4, {}", in(reg) next_cr4, options(nostack));
        core::arch::asm!("fninit", options(nostack));
    }
}

/// 512-byte `FXSAVE64`/`FXRSTOR64` image for one user process.
#[derive(Clone, Copy)]
#[repr(C, align(16))]
pub(crate) struct FpuState([u8; 512]);

const _: () = assert!(core::mem::size_of::<FpuState>() == 512);
const _: () = assert!(core::mem::align_of::<FpuState>() == 16);

impl FpuState {
    /// Clean architectural reset state: `FCW = 0x037f`, `MXCSR = 0x1f80`, rest zero.
    pub(crate) const fn initial() -> Self {
        let mut area = [0u8; 512];
        // x87 FCW (offset 0..2) = 0x037f (little-endian).
        area[0] = 0x7f;
        area[1] = 0x03;
        // SSE MXCSR (offset 24..28) = 0x1f80 (little-endian), all exceptions masked.
        area[24] = 0x80;
        area[25] = 0x1f;
        Self(area)
    }

    /// Save the live x87/MMX/SSE registers into this buffer.
    ///
    /// # Safety
    /// Caller executes at ring 0 with IF=0 after `enable_hardware()`.
    pub(crate) unsafe fn save(&mut self) {
        let ptr = self.0.as_mut_ptr();
        assert_eq!(ptr as usize & 15, 0, "FXSAVE64 requires 16-byte alignment");
        // SAFETY: `self` is exclusively borrowed, 512 bytes long, and 16-byte
        // aligned; caller guarantees ring 0, IF=0, and enabled FXSR hardware.
        unsafe {
            core::arch::asm!(
                "fxsave64 [{}]",
                in(reg) ptr,
                options(nostack, preserves_flags),
            );
        }
    }

    /// Restore the live x87/MMX/SSE registers from this buffer.
    ///
    /// # Safety
    /// Caller executes at ring 0 with IF=0 after `enable_hardware()`. The image
    /// must contain valid MXCSR bits (upheld by `initial()` and `save()`).
    pub(crate) unsafe fn restore(&self) {
        let ptr = self.0.as_ptr();
        assert_eq!(ptr as usize & 15, 0, "FXRSTOR64 requires 16-byte alignment");
        // SAFETY: `self` is a live, 16-byte aligned, 512-byte valid FXSAVE64
        // image; caller guarantees ring 0, IF=0, and enabled FXSR hardware.
        unsafe {
            core::arch::asm!(
                "fxrstor64 [{}]",
                in(reg) ptr,
                options(nostack, preserves_flags),
            );
        }
    }
}
