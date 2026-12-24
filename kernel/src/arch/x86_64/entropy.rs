// SPDX-License-Identifier: Apache-2.0
//! Ring-0 x86_64 hardware entropy source for kernel ASLR (`RDRAND` + `RDTSC` + SplitMix64).
//!
//! Encapsulates `cpuid`, `rdrand`, and `rdtsc` inline assembly strictly in this module.
//! Falls back seamlessly to `RDTSC` + atomic SplitMix64 mixing on virtual CPUs without
//! `CPUID.(EAX=1):ECX[30]` (`RDRAND`) so every `spawn` receives distinct ASLR offsets.

use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

/// Monotonic entropy mixer state (initialized with a non-zero golden-ratio constant).
static MIX_STATE: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);

/// Returns `true` when this CPU advertises hardware `RDRAND` (`CPUID.(EAX=1):ECX[30]`).
pub(crate) fn has_rdrand() -> bool {
    let ecx: u32;
    // SAFETY: `cpuid` with leaf `1` is always valid on x86_64 Ring-0 CPUs; `rbx` is
    // preserved via save/restore because LLVM reserves `rbx` internally.
    unsafe {
        asm!(
            "push rbx",
            "mov eax, 1",
            "xor ecx, ecx",
            "cpuid",
            "pop rbx",
            out("eax") _,
            out("ecx") ecx,
            out("edx") _,
            options(nomem, preserves_flags)
        );
    }
    (ecx & (1 << 30)) != 0
}

/// Returns `2` when hardware `RDRAND` is supported and `1` when falling back to `RDTSC`+SplitMix64.
pub(crate) fn source_code() -> u64 {
    if has_rdrand() { 2 } else { 1 }
}

fn read_tsc() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: `rdtsc` is always available in Ring 0 on x86_64 and has no memory side effects.
    unsafe {
        asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    (u64::from(hi) << 32) | u64::from(lo)
}

fn try_rdrand() -> Option<u64> {
    if !has_rdrand() {
        return None;
    }
    for _ in 0..8 {
        let val: u64;
        let ok: u8;
        // SAFETY: `has_rdrand()` verified `CPUID.(EAX=1):ECX[30] == 1` before executing `rdrand`.
        unsafe {
            asm!(
                "rdrand {val}",
                "setc {ok}",
                val = out(reg) val,
                ok = out(reg_byte) ok,
                options(nomem, nostack)
            );
        }
        if ok != 0 {
            return Some(val);
        }
    }
    None
}

#[inline]
const fn splitmix64(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Generates one high-entropy 64-bit value mixing hardware `RDRAND` (when available),
/// `RDTSC`, and an atomic SplitMix64 counter for Ring-0 ASLR layout randomization.
pub(crate) fn next_u64() -> u64 {
    let hw = try_rdrand().unwrap_or(0);
    let tsc = read_tsc();
    let prev = MIX_STATE.fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
    let mixed = splitmix64(prev ^ tsc ^ hw.rotate_left(17));
    MIX_STATE.fetch_xor(mixed.rotate_right(11), Ordering::Relaxed);
    mixed
}
