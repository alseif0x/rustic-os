// SPDX-License-Identifier: Apache-2.0
//! Per-process x87/MMX/SSE/AVX state saved and restored via `XSAVE64`/`XRSTOR64`
//! when supported by the CPU, with automatic fallback to `FXSAVE64`/`FXRSTOR64`.
//!
//! Ring-0 kernel code remains compiled soft-float / no-SIMD; only these explicit
//! assembly primitives touch the FPU/SSE/AVX register file around user transitions.

use core::sync::atomic::{AtomicU64, Ordering};

const CR0_MP: u64 = 1 << 1;
const CR0_EM: u64 = 1 << 2;
const CR0_TS: u64 = 1 << 3;
const CR4_OSFXSR: u64 = 1 << 9;
const CR4_OSXMMEXCPT: u64 = 1 << 10;
const CR4_OSXSAVE: u64 = 1 << 18;

const CPUID_1_ECX_XSAVE: u32 = 1 << 26;
const CPUID_1_ECX_AVX: u32 = 1 << 28;

const XCR0_X87: u64 = 1 << 0;
const XCR0_SSE: u64 = 1 << 1;
const XCR0_AVX: u64 = 1 << 2;
const XCR0_SSE_MASK: u64 = XCR0_X87 | XCR0_SSE;
const XCR0_AVX_MASK: u64 = XCR0_X87 | XCR0_SSE | XCR0_AVX;

/// Standard XSAVE area covering legacy x87/SSE (512 B) + XSAVE header (64 B) + AVX YMM_Hi128 (256 B).
const XSAVE_AREA_BYTES: usize = 832;
/// Minimum XSAVE area covering legacy x87/SSE (512 B) + XSAVE header (64 B).
const XSAVE_MIN_BYTES: usize = 576;

/// Active `XCR0` component mask when hardware `XSAVE` is enabled (`0` = `FXSAVE64` fallback).
static ACTIVE_XCR0: AtomicU64 = AtomicU64::new(0);

/// Hardware FPU/SIMD extended-state save capabilities enabled on this machine.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FpuCaps {
    pub(crate) xsave: bool,
    pub(crate) avx: bool,
}

/// Returns whether `XSAVE64`/`XRSTOR64` and `AVX` state saving are active.
pub(crate) fn caps() -> FpuCaps {
    let mask = ACTIVE_XCR0.load(Ordering::Acquire);
    FpuCaps {
        xsave: mask != 0,
        avx: (mask & XCR0_AVX) != 0,
    }
}

/// Enable x87/SSE hardware execution and, when supported by the CPU, `CR4.OSXSAVE`
/// + `XCR0` (x87+SSE, plus AVX YMM_Hi128 when save area fits in 832 bytes).
///
/// Called once on the BSP during interrupt init and once on every AP during SMP bring-up.
///
/// # Safety
/// Caller executes at ring 0 with IF=0 before any user process runs on this CPU.
pub(crate) unsafe fn enable_hardware() {
    let cr0: u64;
    let cr4: u64;
    // SAFETY: Ring-0 CPU bring-up with IF=0. x86_64 mandates x87 and SSE2/FXSR;
    // clearing CR0.EM/CR0.TS and setting CR0.MP/CR4.OSFXSR/CR4.OSXMMEXCPT enables
    // user FP/SSE and FXSAVE64/FXRSTOR64 while keeping kernel code soft-float.
    unsafe {
        core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack));
        let next_cr0 = (cr0 & !(CR0_EM | CR0_TS)) | CR0_MP;
        core::arch::asm!("mov cr0, {}", in(reg) next_cr0, options(nostack));
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
        let base_cr4 = cr4 | CR4_OSFXSR | CR4_OSXMMEXCPT;
        core::arch::asm!("mov cr4, {}", in(reg) base_cr4, options(nostack));

        let max_leaf = core::arch::x86_64::__cpuid(0).eax;
        let leaf1 = core::arch::x86_64::__cpuid(1);
        let has_xsave = max_leaf >= 0xD && (leaf1.ecx & CPUID_1_ECX_XSAVE) != 0;
        let has_avx = (leaf1.ecx & CPUID_1_ECX_AVX) != 0;

        if has_xsave {
            let leaf_d0 = core::arch::x86_64::__cpuid_count(0xD, 0);
            let xcr0_supported = u64::from(leaf_d0.eax) | (u64::from(leaf_d0.edx) << 32);
            if (xcr0_supported & XCR0_SSE_MASK) == XCR0_SSE_MASK {
                let mut target_mask = XCR0_SSE_MASK;
                if has_avx && (xcr0_supported & XCR0_AVX_MASK) == XCR0_AVX_MASK {
                    // Check component 2 (AVX YMM_Hi128) offset + size directly so CPUs
                    // with AVX-512 (whose leaf 0xD.0 ECX max-all-features size > 832)
                    // still enable XSAVE + AVX safely inside our 832-byte buffer.
                    let leaf_d2 = core::arch::x86_64::__cpuid_count(0xD, 2);
                    if leaf_d2
                        .ebx
                        .checked_add(leaf_d2.eax)
                        .is_some_and(|end| end as usize <= XSAVE_AREA_BYTES)
                    {
                        target_mask = XCR0_AVX_MASK;
                    }
                }
                core::arch::asm!("mov cr4, {}", in(reg) (base_cr4 | CR4_OSXSAVE), options(nostack));
                core::arch::asm!(
                    "xsetbv",
                    in("ecx") 0u32,
                    in("eax") target_mask as u32,
                    in("edx") (target_mask >> 32) as u32,
                    options(nomem, nostack, preserves_flags),
                );
                // Re-query leaf 0xD.0 EBX: exact XSAVE area size for currently enabled XCR0.
                let enabled_size = core::arch::x86_64::__cpuid_count(0xD, 0).ebx as usize;
                if (XSAVE_MIN_BYTES..=XSAVE_AREA_BYTES).contains(&enabled_size) {
                    ACTIVE_XCR0.store(target_mask, Ordering::Release);
                } else {
                    // Defensive fallback: restore XCR0=x87 and disable OSXSAVE if layout exceeds buffer.
                    core::arch::asm!(
                        "xsetbv",
                        in("ecx") 0u32,
                        in("eax") XCR0_X87 as u32,
                        in("edx") 0u32,
                        options(nomem, nostack, preserves_flags),
                    );
                    core::arch::asm!("mov cr4, {}", in(reg) base_cr4, options(nostack));
                    ACTIVE_XCR0.store(0, Ordering::Release);
                }
            }
        }
        core::arch::asm!("fninit", options(nostack));
    }
}

/// 832-byte, 64-byte-aligned `XSAVE64`/`XRSTOR64` (and `FXSAVE64`/`FXRSTOR64`
/// fallback) extended-state image for one user thread.
#[derive(Clone, Copy)]
#[repr(C, align(64))]
pub(crate) struct FpuState([u8; XSAVE_AREA_BYTES]);

const _: () = assert!(core::mem::size_of::<FpuState>() == 832);
const _: () = assert!(core::mem::align_of::<FpuState>() == 64);

impl FpuState {
    /// Clean architectural reset state: `FCW = 0x037f`, `MXCSR = 0x1f80`, zero
    /// XSAVE header at `512..576` (so `xrstor64` cleanly initializes x87/SSE/AVX),
    /// and zero YMM_Hi128 region at `576..832`.
    pub(crate) const fn initial() -> Self {
        let mut area = [0u8; XSAVE_AREA_BYTES];
        // x87 FCW (offset 0..2) = 0x037f (little-endian).
        area[0] = 0x7f;
        area[1] = 0x03;
        // SSE MXCSR (offset 24..28) = 0x1f80 (little-endian), all exceptions masked.
        area[24] = 0x80;
        area[25] = 0x1f;
        // XSAVE header (offset 512..576) stays all zero (standard format, XSTATE_BV = 0).
        Self(area)
    }

    /// Save the live x87/MMX/SSE(/AVX) registers into this buffer.
    ///
    /// # Safety
    /// Caller executes at ring 0 with IF=0 after `enable_hardware()`.
    pub(crate) unsafe fn save(&mut self) {
        let ptr = self.0.as_mut_ptr();
        let mask = ACTIVE_XCR0.load(Ordering::Acquire);
        if mask != 0 {
            assert_eq!(ptr as usize & 63, 0, "XSAVE64 requires 64-byte alignment");
            // SAFETY: `self` is exclusively borrowed, 832 bytes long, and 64-byte
            // aligned; `enable_hardware()` verified the active `XCR0` save area
            // fits within 832 bytes and enabled `CR4.OSXSAVE`. Ring 0 with IF=0.
            unsafe {
                core::arch::asm!(
                    "xsave64 [{}]",
                    in(reg) ptr,
                    in("eax") mask as u32,
                    in("edx") (mask >> 32) as u32,
                    options(nostack, preserves_flags),
                );
            }
        } else {
            assert_eq!(ptr as usize & 15, 0, "FXSAVE64 requires 16-byte alignment");
            // SAFETY: `self` is exclusively borrowed, >= 512 bytes long, and
            // 64-byte (hence 16-byte) aligned; caller guarantees ring 0, IF=0,
            // and enabled FXSR hardware.
            unsafe {
                core::arch::asm!(
                    "fxsave64 [{}]",
                    in(reg) ptr,
                    options(nostack, preserves_flags),
                );
            }
        }
    }

    /// Restore the live x87/MMX/SSE(/AVX) registers from this buffer.
    ///
    /// # Safety
    /// Caller executes at ring 0 with IF=0 after `enable_hardware()`. The image
    /// must contain valid MXCSR bits and a valid standard XSAVE header (upheld
    /// by `initial()` and `save()`).
    pub(crate) unsafe fn restore(&self) {
        let ptr = self.0.as_ptr();
        let mask = ACTIVE_XCR0.load(Ordering::Acquire);
        if mask != 0 {
            assert_eq!(ptr as usize & 63, 0, "XRSTOR64 requires 64-byte alignment");
            // SAFETY: `self` is a live, 64-byte aligned, 832-byte valid standard
            // XSAVE64 image with zero reserved header bytes and valid MXCSR;
            // caller guarantees ring 0, IF=0, and enabled `CR4.OSXSAVE` + `XCR0`.
            unsafe {
                core::arch::asm!(
                    "xrstor64 [{}]",
                    in(reg) ptr,
                    in("eax") mask as u32,
                    in("edx") (mask >> 32) as u32,
                    options(nostack, preserves_flags),
                );
            }
        } else {
            assert_eq!(ptr as usize & 15, 0, "FXRSTOR64 requires 16-byte alignment");
            // SAFETY: `self` is a live, 64-byte (hence 16-byte) aligned valid
            // FXSAVE64 image; caller guarantees ring 0, IF=0, and enabled FXSR.
            unsafe {
                core::arch::asm!(
                    "fxrstor64 [{}]",
                    in(reg) ptr,
                    options(nostack, preserves_flags),
                );
            }
        }
    }
}
