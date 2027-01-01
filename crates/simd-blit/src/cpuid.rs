// SPDX-License-Identifier: Apache-2.0
//! Runtime CPUID + XGETBV SIMD capability detection cached in a lock-free `AtomicU8`.

use core::sync::atomic::{AtomicU8, Ordering};

/// Internal cache values (`0 = uninit, 1 = scalar, 2 = sse2, 3 = avx2`).
const CACHE_UNINIT: u8 = 0;
const CACHE_SCALAR: u8 = 1;
const CACHE_SSE2: u8 = 2;
const CACHE_AVX2: u8 = 3;

static SIMD_LEVEL_CACHE: AtomicU8 = AtomicU8::new(CACHE_UNINIT);

/// Public SIMD dispatch tier returned by [`crate::active_simd_level`].
pub const LEVEL_SCALAR: u8 = 0;
pub const LEVEL_SSE2: u8 = 1;
pub const LEVEL_AVX2: u8 = 2;

/// Returns the cached runtime SIMD tier: `0 = scalar`, `1 = sse2`, `2 = avx2`.
#[inline]
pub fn active_simd_level() -> u8 {
    let cached = SIMD_LEVEL_CACHE.load(Ordering::Relaxed);
    if cached != CACHE_UNINIT {
        return cached - 1;
    }
    let detected = detect_simd_cache_value();
    SIMD_LEVEL_CACHE.store(detected, Ordering::Relaxed);
    detected - 1
}

#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn detect_simd_cache_value() -> u8 {
    let (max_leaf, _, _, _) = cpuid_raw(0, 0);
    if max_leaf < 1 {
        return CACHE_SCALAR;
    }
    let (_, _, ecx1, edx1) = cpuid_raw(1, 0);
    // CPUID.1:EDX[SSE2 = 26]
    if (edx1 & (1 << 26)) == 0 {
        return CACHE_SCALAR;
    }
    // CPUID.1:ECX[OSXSAVE = 27, AVX = 28]
    let osxsave_and_avx = (1u32 << 27) | (1u32 << 28);
    if (ecx1 & osxsave_and_avx) == osxsave_and_avx && max_leaf >= 7 {
        // XGETBV(0): XMM (bit 1) + YMM (bit 2) OS state enabled.
        // SAFETY: `CPUID.1:ECX[OSXSAVE=27]` was just verified above, guaranteeing `xgetbv`
        // executes without `#UD`.
        let xcr0 = unsafe { xgetbv_xcr0() };
        if (xcr0 & 0x6) == 0x6 {
            let (_, ebx7, _, _) = cpuid_raw(7, 0);
            // CPUID.7.0:EBX[AVX2 = 5]
            if (ebx7 & (1 << 5)) != 0 {
                return CACHE_AVX2;
            }
        }
    }
    CACHE_SSE2
}

#[cfg(not(target_arch = "x86_64"))]
fn detect_simd_cache_value() -> u8 {
    CACHE_SCALAR
}

#[cfg(target_arch = "x86_64")]
#[inline]
fn cpuid_raw(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let (eax, ecx, edx): (u32, u32, u32);
    let ebx_64: u64;
    // SAFETY: `cpuid` is a non-privileged architectural identification instruction on all x86_64
    // CPUs; `rbx` is saved and restored across the instruction so LLVM's reserved register stays
    // intact across PIC and soft-float targets.
    unsafe {
        core::arch::asm!(
            "mov {tmp}, rbx",
            "cpuid",
            "xchg {tmp}, rbx",
            tmp = out(reg) ebx_64,
            inout("eax") leaf => eax,
            inout("ecx") subleaf => ecx,
            out("edx") edx,
            options(nostack, nomem, preserves_flags),
        );
    }
    (eax, ebx_64 as u32, ecx, edx)
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn xgetbv_xcr0() -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: Caller verified `CPUID.1:ECX[OSXSAVE=27] == 1`, guaranteeing `xgetbv` with ECX=0
    // is a non-privileged valid instruction returning XCR0 in EDX:EAX.
    unsafe {
        core::arch::asm!(
            "xgetbv",
            in("ecx") 0u32,
            out("eax") lo,
            out("edx") hi,
            options(nostack, nomem, preserves_flags),
        );
    }
    (u64::from(hi) << 32) | u64::from(lo)
}
