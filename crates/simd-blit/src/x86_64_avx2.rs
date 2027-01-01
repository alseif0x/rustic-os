// SPDX-License-Identifier: Apache-2.0
//! AVX2 (8 pixels/step) `core::arch::asm!` pixel kernels for modern x86_64 CPUs.
//!
//! Dispatched strictly after runtime verification of `CPUID.1:ECX[OSXSAVE=27,AVX=28]`,
//! `XGETBV(0) & 0x6 == 0x6`, and `CPUID.7.0:EBX[AVX2=5]`. On targets compiled without `+avx`
//! (including `x86_64-unknown-none` soft-float and standard Linux hosts), saves/restores the
//! 128-bit XMM state and executes `vzeroupper` before returning to avoid AVX-SSE transition
//! penalties; when compiled with `+avx`, preserves full 256-bit YMM registers directly.

#![cfg(target_arch = "x86_64")]

use crate::x86_64_sse2;

#[repr(C, align(32))]
struct Avx2Consts {
    c255: [u16; 16],
    c128: [u16; 16],
    alpha_mask: [u32; 8],
    u16_a255: [u16; 16],
}

static CONSTS: Avx2Consts = Avx2Consts {
    c255: [255; 16],
    c128: [128; 16],
    alpha_mask: [0xFF00_0000; 8],
    u16_a255: [0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255, 0, 0, 0, 255],
};

/// Fills `dst` with `val` using 8x/32x AVX2 `vmovdqu` stores, delegating tail `< 8` to SSE2.
///
/// # Safety
/// Caller guarantees AVX2 + OSXSAVE + XCR0[XMM,YMM] are enabled on the executing CPU.
pub(crate) unsafe fn fill_u32(dst: &mut [u32], val: u32) {
    let n = dst.len();
    let ptr = dst.as_mut_ptr();
    let chunks32 = n / 32;
    let chunks8 = (n % 32) / 8;
    if chunks32 > 0 || chunks8 > 0 {
        let mut save = [0u8; 32];
        // SAFETY: `ptr` is valid for `chunks32 * 32 + chunks8 * 8 <= n` `u32` elements; `ymm0`
        // is saved and restored safely; caller verified AVX2 + XCR0 support.
        unsafe {
            #[cfg(not(target_feature = "avx"))]
            core::arch::asm!(
                "movdqu [{save}], xmm0",
                "vmovd xmm0, {val:e}",
                "vpbroadcastd ymm0, xmm0",
                "test {n32}, {n32}",
                "jz 3f",
                "2:",
                "vmovdqu [{dst}], ymm0",
                "vmovdqu [{dst} + 32], ymm0",
                "vmovdqu [{dst} + 64], ymm0",
                "vmovdqu [{dst} + 96], ymm0",
                "add {dst}, 128",
                "dec {n32}",
                "jnz 2b",
                "3:",
                "test {n8}, {n8}",
                "jz 5f",
                "4:",
                "vmovdqu [{dst}], ymm0",
                "add {dst}, 32",
                "dec {n8}",
                "jnz 4b",
                "5:",
                "vzeroupper",
                "movdqu xmm0, [{save}]",
                save = in(reg) save.as_mut_ptr(),
                val = in(reg) val,
                dst = inout(reg) ptr => _,
                n32 = inout(reg) chunks32 => _,
                n8 = inout(reg) chunks8 => _,
                options(nostack),
            );
            #[cfg(target_feature = "avx")]
            core::arch::asm!(
                "vmovdqu [{save}], ymm0",
                "vmovd xmm0, {val:e}",
                "vpbroadcastd ymm0, xmm0",
                "test {n32}, {n32}",
                "jz 3f",
                "2:",
                "vmovdqu [{dst}], ymm0",
                "vmovdqu [{dst} + 32], ymm0",
                "vmovdqu [{dst} + 64], ymm0",
                "vmovdqu [{dst} + 96], ymm0",
                "add {dst}, 128",
                "dec {n32}",
                "jnz 2b",
                "3:",
                "test {n8}, {n8}",
                "jz 5f",
                "4:",
                "vmovdqu [{dst}], ymm0",
                "add {dst}, 32",
                "dec {n8}",
                "jnz 4b",
                "5:",
                "vmovdqu ymm0, [{save}]",
                save = in(reg) save.as_mut_ptr(),
                val = in(reg) val,
                dst = inout(reg) ptr => _,
                n32 = inout(reg) chunks32 => _,
                n8 = inout(reg) chunks8 => _,
                options(nostack),
            );
        }
    }
    let done = (n / 8) * 8;
    if done < n {
        // SAFETY: AVX2 implies SSE2.
        unsafe { x86_64_sse2::fill_u32(&mut dst[done..], val) };
    }
}

/// Copies `min(dst.len(), src.len())` `u32` pixels using 8x/32x AVX2 `vmovdqu` bursts.
///
/// # Safety
/// Caller guarantees AVX2 + OSXSAVE + XCR0[XMM,YMM] are enabled on the executing CPU.
pub(crate) unsafe fn copy_u32(dst: &mut [u32], src: &[u32]) {
    let n = dst.len().min(src.len());
    let chunks32 = n / 32;
    let chunks8 = (n % 32) / 8;
    if chunks32 > 0 || chunks8 > 0 {
        let mut save = [0u8; 4 * 32];
        let dst_ptr = dst.as_mut_ptr();
        let src_ptr = src.as_ptr();
        // SAFETY: `src_ptr` and `dst_ptr` are valid, disjoint slices for `chunks32*32 + chunks8*8`
        // `u32` elements; `ymm0..ymm3` are saved and restored safely.
        unsafe {
            #[cfg(not(target_feature = "avx"))]
            core::arch::asm!(
                "movdqu [{save}], xmm0",
                "movdqu [{save} + 16], xmm1",
                "movdqu [{save} + 32], xmm2",
                "movdqu [{save} + 48], xmm3",
                "test {n32}, {n32}",
                "jz 3f",
                "2:",
                "vmovdqu ymm0, [{src}]",
                "vmovdqu ymm1, [{src} + 32]",
                "vmovdqu ymm2, [{src} + 64]",
                "vmovdqu ymm3, [{src} + 96]",
                "vmovdqu [{dst}], ymm0",
                "vmovdqu [{dst} + 32], ymm1",
                "vmovdqu [{dst} + 64], ymm2",
                "vmovdqu [{dst} + 96], ymm3",
                "add {src}, 128",
                "add {dst}, 128",
                "dec {n32}",
                "jnz 2b",
                "3:",
                "test {n8}, {n8}",
                "jz 5f",
                "4:",
                "vmovdqu ymm0, [{src}]",
                "vmovdqu [{dst}], ymm0",
                "add {src}, 32",
                "add {dst}, 32",
                "dec {n8}",
                "jnz 4b",
                "5:",
                "vzeroupper",
                "movdqu xmm0, [{save}]",
                "movdqu xmm1, [{save} + 16]",
                "movdqu xmm2, [{save} + 32]",
                "movdqu xmm3, [{save} + 48]",
                save = in(reg) save.as_mut_ptr(),
                src = inout(reg) src_ptr => _,
                dst = inout(reg) dst_ptr => _,
                n32 = inout(reg) chunks32 => _,
                n8 = inout(reg) chunks8 => _,
                options(nostack),
            );
            #[cfg(target_feature = "avx")]
            core::arch::asm!(
                "vmovdqu [{save}], ymm0",
                "vmovdqu [{save} + 32], ymm1",
                "vmovdqu [{save} + 64], ymm2",
                "vmovdqu [{save} + 96], ymm3",
                "test {n32}, {n32}",
                "jz 3f",
                "2:",
                "vmovdqu ymm0, [{src}]",
                "vmovdqu ymm1, [{src} + 32]",
                "vmovdqu ymm2, [{src} + 64]",
                "vmovdqu ymm3, [{src} + 96]",
                "vmovdqu [{dst}], ymm0",
                "vmovdqu [{dst} + 32], ymm1",
                "vmovdqu [{dst} + 64], ymm2",
                "vmovdqu [{dst} + 96], ymm3",
                "add {src}, 128",
                "add {dst}, 128",
                "dec {n32}",
                "jnz 2b",
                "3:",
                "test {n8}, {n8}",
                "jz 5f",
                "4:",
                "vmovdqu ymm0, [{src}]",
                "vmovdqu [{dst}], ymm0",
                "add {src}, 32",
                "add {dst}, 32",
                "dec {n8}",
                "jnz 4b",
                "5:",
                "vmovdqu ymm0, [{save}]",
                "vmovdqu ymm1, [{save} + 32]",
                "vmovdqu ymm2, [{save} + 64]",
                "vmovdqu ymm3, [{save} + 96]",
                save = in(reg) save.as_mut_ptr(),
                src = inout(reg) src_ptr => _,
                dst = inout(reg) dst_ptr => _,
                n32 = inout(reg) chunks32 => _,
                n8 = inout(reg) chunks8 => _,
                options(nostack),
            );
        }
    }
    let done = (n / 8) * 8;
    if done < n {
        // SAFETY: AVX2 implies SSE2.
        unsafe { x86_64_sse2::copy_u32(&mut dst[done..n], &src[done..n]) };
    }
}

/// Blends `src` over `dst` 8 pixels at a time using AVX2, fast-skipping all-transparent
/// 8-pixel spans and direct-storing all-opaque 8-pixel spans.
///
/// # Safety
/// Caller guarantees AVX2 + OSXSAVE + XCR0[XMM,YMM] are enabled on the executing CPU.
pub(crate) unsafe fn blend_argb_over_opaque_row(dst: &mut [u32], src: &[u32]) {
    let n = dst.len().min(src.len());
    let chunks8 = n / 8;
    if chunks8 > 0 {
        let mut save = [0u8; 11 * 32];
        let dst_ptr = dst.as_mut_ptr();
        let src_ptr = src.as_ptr();
        // SAFETY: `dst_ptr` and `src_ptr` are valid, disjoint slices for `chunks8 * 8 <= n` `u32`
        // elements; `ymm0..ymm10` are saved and restored safely; `CONSTS` is 32-byte aligned.
        unsafe {
            #[cfg(not(target_feature = "avx"))]
            core::arch::asm!(
                "movdqu [{save}], xmm0",
                "movdqu [{save} + 16], xmm1",
                "movdqu [{save} + 32], xmm2",
                "movdqu [{save} + 48], xmm3",
                "movdqu [{save} + 64], xmm4",
                "movdqu [{save} + 80], xmm5",
                "movdqu [{save} + 96], xmm6",
                "movdqu [{save} + 112], xmm7",
                "movdqu [{save} + 128], xmm8",
                "movdqu [{save} + 144], xmm9",
                "movdqu [{save} + 160], xmm10",
                "vpxor ymm6, ymm6, ymm6",
                "vmovdqa ymm7, [{consts}]",
                "vmovdqa ymm8, [{consts} + 32]",
                "vmovdqa ymm9, [{consts} + 64]",
                "vmovdqa ymm10, [{consts} + 96]",
                "2:",
                "vmovdqu ymm0, [{src}]",
                "vpand ymm4, ymm0, ymm9",
                "vpcmpeqd ymm5, ymm4, ymm6",
                "vpmovmskb {tmp:e}, ymm5",
                "cmp {tmp:e}, -1",
                "je 3f",
                "vpcmpeqd ymm4, ymm4, ymm9",
                "vpmovmskb {tmp:e}, ymm4",
                "cmp {tmp:e}, -1",
                "jne 4f",
                "vmovdqu [{dst}], ymm0",
                "jmp 3f",
                "4:",
                "vmovdqu ymm1, [{dst}]",
                "vpunpcklbw ymm2, ymm0, ymm6",
                "vpunpcklbw ymm3, ymm1, ymm6",
                "vpshuflw ymm4, ymm2, 0xFF",
                "vpshufhw ymm4, ymm4, 0xFF",
                "vpsubw ymm5, ymm7, ymm4",
                "vpor ymm2, ymm2, ymm10",
                "vpmullw ymm2, ymm2, ymm4",
                "vpmullw ymm3, ymm3, ymm5",
                "vpaddw ymm2, ymm2, ymm3",
                "vpaddw ymm2, ymm2, ymm8",
                "vpsrlw ymm3, ymm2, 8",
                "vpaddw ymm2, ymm2, ymm3",
                "vpsrlw ymm2, ymm2, 8",
                "vpunpckhbw ymm0, ymm0, ymm6",
                "vpunpckhbw ymm1, ymm1, ymm6",
                "vpshuflw ymm4, ymm0, 0xFF",
                "vpshufhw ymm4, ymm4, 0xFF",
                "vpsubw ymm5, ymm7, ymm4",
                "vpor ymm0, ymm0, ymm10",
                "vpmullw ymm0, ymm0, ymm4",
                "vpmullw ymm1, ymm1, ymm5",
                "vpaddw ymm0, ymm0, ymm1",
                "vpaddw ymm0, ymm0, ymm8",
                "vpsrlw ymm1, ymm0, 8",
                "vpaddw ymm0, ymm0, ymm1",
                "vpsrlw ymm0, ymm0, 8",
                "vpackuswb ymm2, ymm2, ymm0",
                "vmovdqu [{dst}], ymm2",
                "3:",
                "add {src}, 32",
                "add {dst}, 32",
                "dec {cnt}",
                "jnz 2b",
                "vzeroupper",
                "movdqu xmm0, [{save}]",
                "movdqu xmm1, [{save} + 16]",
                "movdqu xmm2, [{save} + 32]",
                "movdqu xmm3, [{save} + 48]",
                "movdqu xmm4, [{save} + 64]",
                "movdqu xmm5, [{save} + 80]",
                "movdqu xmm6, [{save} + 96]",
                "movdqu xmm7, [{save} + 112]",
                "movdqu xmm8, [{save} + 128]",
                "movdqu xmm9, [{save} + 144]",
                "movdqu xmm10, [{save} + 160]",
                save = in(reg) save.as_mut_ptr(),
                consts = in(reg) &CONSTS,
                src = inout(reg) src_ptr => _,
                dst = inout(reg) dst_ptr => _,
                cnt = inout(reg) chunks8 => _,
                tmp = out(reg) _,
                options(nostack),
            );
            #[cfg(target_feature = "avx")]
            core::arch::asm!(
                "vmovdqu [{save}], ymm0",
                "vmovdqu [{save} + 32], ymm1",
                "vmovdqu [{save} + 64], ymm2",
                "vmovdqu [{save} + 96], ymm3",
                "vmovdqu [{save} + 128], ymm4",
                "vmovdqu [{save} + 160], ymm5",
                "vmovdqu [{save} + 192], ymm6",
                "vmovdqu [{save} + 224], ymm7",
                "vmovdqu [{save} + 256], ymm8",
                "vmovdqu [{save} + 288], ymm9",
                "vmovdqu [{save} + 320], ymm10",
                "vpxor ymm6, ymm6, ymm6",
                "vmovdqa ymm7, [{consts}]",
                "vmovdqa ymm8, [{consts} + 32]",
                "vmovdqa ymm9, [{consts} + 64]",
                "vmovdqa ymm10, [{consts} + 96]",
                "2:",
                "vmovdqu ymm0, [{src}]",
                "vpand ymm4, ymm0, ymm9",
                "vpcmpeqd ymm5, ymm4, ymm6",
                "vpmovmskb {tmp:e}, ymm5",
                "cmp {tmp:e}, -1",
                "je 3f",
                "vpcmpeqd ymm4, ymm4, ymm9",
                "vpmovmskb {tmp:e}, ymm4",
                "cmp {tmp:e}, -1",
                "jne 4f",
                "vmovdqu [{dst}], ymm0",
                "jmp 3f",
                "4:",
                "vmovdqu ymm1, [{dst}]",
                "vpunpcklbw ymm2, ymm0, ymm6",
                "vpunpcklbw ymm3, ymm1, ymm6",
                "vpshuflw ymm4, ymm2, 0xFF",
                "vpshufhw ymm4, ymm4, 0xFF",
                "vpsubw ymm5, ymm7, ymm4",
                "vpor ymm2, ymm2, ymm10",
                "vpmullw ymm2, ymm2, ymm4",
                "vpmullw ymm3, ymm3, ymm5",
                "vpaddw ymm2, ymm2, ymm3",
                "vpaddw ymm2, ymm2, ymm8",
                "vpsrlw ymm3, ymm2, 8",
                "vpaddw ymm2, ymm2, ymm3",
                "vpsrlw ymm2, ymm2, 8",
                "vpunpckhbw ymm0, ymm0, ymm6",
                "vpunpckhbw ymm1, ymm1, ymm6",
                "vpshuflw ymm4, ymm0, 0xFF",
                "vpshufhw ymm4, ymm4, 0xFF",
                "vpsubw ymm5, ymm7, ymm4",
                "vpor ymm0, ymm0, ymm10",
                "vpmullw ymm0, ymm0, ymm4",
                "vpmullw ymm1, ymm1, ymm5",
                "vpaddw ymm0, ymm0, ymm1",
                "vpaddw ymm0, ymm0, ymm8",
                "vpsrlw ymm1, ymm0, 8",
                "vpaddw ymm0, ymm0, ymm1",
                "vpsrlw ymm0, ymm0, 8",
                "vpackuswb ymm2, ymm2, ymm0",
                "vmovdqu [{dst}], ymm2",
                "3:",
                "add {src}, 32",
                "add {dst}, 32",
                "dec {cnt}",
                "jnz 2b",
                "vmovdqu ymm0, [{save}]",
                "vmovdqu ymm1, [{save} + 32]",
                "vmovdqu ymm2, [{save} + 64]",
                "vmovdqu ymm3, [{save} + 96]",
                "vmovdqu ymm4, [{save} + 128]",
                "vmovdqu ymm5, [{save} + 160]",
                "vmovdqu ymm6, [{save} + 192]",
                "vmovdqu ymm7, [{save} + 224]",
                "vmovdqu ymm8, [{save} + 256]",
                "vmovdqu ymm9, [{save} + 288]",
                "vmovdqu ymm10, [{save} + 320]",
                save = in(reg) save.as_mut_ptr(),
                consts = in(reg) &CONSTS,
                src = inout(reg) src_ptr => _,
                dst = inout(reg) dst_ptr => _,
                cnt = inout(reg) chunks8 => _,
                tmp = out(reg) _,
                options(nostack),
            );
        }
    }
    let done = chunks8 * 8;
    if done < n {
        // SAFETY: AVX2 implies SSE2.
        unsafe { x86_64_sse2::blend_argb_over_opaque_row(&mut dst[done..n], &src[done..n]) };
    }
}

/// Blends an 8-bit alpha mask with packed RGB (`0x00RRGGBB`) over `dst` 8 pixels/step using AVX2.
///
/// # Safety
/// Caller guarantees AVX2 + OSXSAVE + XCR0[XMM,YMM] are enabled on the executing CPU.
pub(crate) unsafe fn blend_shadow_alpha_row(dst: &mut [u32], alphas: &[u8], rgb_packed: u32) {
    let n = dst.len().min(alphas.len());
    let chunks8 = n / 8;
    if chunks8 > 0 {
        let b = (rgb_packed & 0xFF) as u16;
        let g = ((rgb_packed >> 8) & 0xFF) as u16;
        let r = ((rgb_packed >> 16) & 0xFF) as u16;
        let src_u16: [u16; 16] = [b, g, r, 255, b, g, r, 255, b, g, r, 255, b, g, r, 255];
        let mut save = [0u8; 10 * 32];
        let dst_ptr = dst.as_mut_ptr();
        let alpha_ptr = alphas.as_ptr();
        // SAFETY: `dst_ptr` has `chunks8 * 8` `u32` elements and `alpha_ptr` has `chunks8 * 8`
        // bytes, disjoint; `ymm0..ymm9` are saved and restored safely.
        unsafe {
            #[cfg(not(target_feature = "avx"))]
            core::arch::asm!(
                "movdqu [{save}], xmm0",
                "movdqu [{save} + 16], xmm1",
                "movdqu [{save} + 32], xmm2",
                "movdqu [{save} + 48], xmm3",
                "movdqu [{save} + 64], xmm4",
                "movdqu [{save} + 80], xmm5",
                "movdqu [{save} + 96], xmm6",
                "movdqu [{save} + 112], xmm7",
                "movdqu [{save} + 128], xmm8",
                "movdqu [{save} + 144], xmm9",
                "vpxor ymm6, ymm6, ymm6",
                "vmovdqa ymm7, [{consts}]",
                "vmovdqa ymm8, [{consts} + 32]",
                "vmovdqu ymm9, [{src_u16}]",
                "2:",
                "mov {tmp}, qword ptr [{alphas}]",
                "test {tmp}, {tmp}",
                "jz 3f",
                "vmovd xmm4, {tmp:e}",
                "shr {tmp}, 32",
                "vmovd xmm5, {tmp:e}",
                "vinserti128 ymm4, ymm4, xmm5, 1",
                "vpunpcklbw ymm4, ymm4, ymm6",
                "vmovdqu ymm1, [{dst}]",
                "vpshuflw ymm2, ymm4, 0x50",
                "vpunpcklwd ymm2, ymm2, ymm2",
                "vpsubw ymm5, ymm7, ymm2",
                "vpunpcklbw ymm3, ymm1, ymm6",
                "vpmullw ymm2, ymm2, ymm9",
                "vpmullw ymm3, ymm3, ymm5",
                "vpaddw ymm2, ymm2, ymm3",
                "vpaddw ymm2, ymm2, ymm8",
                "vpsrlw ymm3, ymm2, 8",
                "vpaddw ymm2, ymm2, ymm3",
                "vpsrlw ymm2, ymm2, 8",
                "vpshuflw ymm0, ymm4, 0xFA",
                "vpunpcklwd ymm0, ymm0, ymm0",
                "vpsubw ymm5, ymm7, ymm0",
                "vpunpckhbw ymm1, ymm1, ymm6",
                "vpmullw ymm0, ymm0, ymm9",
                "vpmullw ymm1, ymm1, ymm5",
                "vpaddw ymm0, ymm0, ymm1",
                "vpaddw ymm0, ymm0, ymm8",
                "vpsrlw ymm1, ymm0, 8",
                "vpaddw ymm0, ymm0, ymm1",
                "vpsrlw ymm0, ymm0, 8",
                "vpackuswb ymm2, ymm2, ymm0",
                "vmovdqu [{dst}], ymm2",
                "3:",
                "add {alphas}, 8",
                "add {dst}, 32",
                "dec {cnt}",
                "jnz 2b",
                "vzeroupper",
                "movdqu xmm0, [{save}]",
                "movdqu xmm1, [{save} + 16]",
                "movdqu xmm2, [{save} + 32]",
                "movdqu xmm3, [{save} + 48]",
                "movdqu xmm4, [{save} + 64]",
                "movdqu xmm5, [{save} + 80]",
                "movdqu xmm6, [{save} + 96]",
                "movdqu xmm7, [{save} + 112]",
                "movdqu xmm8, [{save} + 128]",
                "movdqu xmm9, [{save} + 144]",
                save = in(reg) save.as_mut_ptr(),
                consts = in(reg) &CONSTS,
                src_u16 = in(reg) src_u16.as_ptr(),
                alphas = inout(reg) alpha_ptr => _,
                dst = inout(reg) dst_ptr => _,
                cnt = inout(reg) chunks8 => _,
                tmp = out(reg) _,
                options(nostack),
            );
            #[cfg(target_feature = "avx")]
            core::arch::asm!(
                "vmovdqu [{save}], ymm0",
                "vmovdqu [{save} + 32], ymm1",
                "vmovdqu [{save} + 64], ymm2",
                "vmovdqu [{save} + 96], ymm3",
                "vmovdqu [{save} + 128], ymm4",
                "vmovdqu [{save} + 160], ymm5",
                "vmovdqu [{save} + 192], ymm6",
                "vmovdqu [{save} + 224], ymm7",
                "vmovdqu [{save} + 256], ymm8",
                "vmovdqu [{save} + 288], ymm9",
                "vpxor ymm6, ymm6, ymm6",
                "vmovdqa ymm7, [{consts}]",
                "vmovdqa ymm8, [{consts} + 32]",
                "vmovdqu ymm9, [{src_u16}]",
                "2:",
                "mov {tmp}, qword ptr [{alphas}]",
                "test {tmp}, {tmp}",
                "jz 3f",
                "vmovd xmm4, {tmp:e}",
                "shr {tmp}, 32",
                "vmovd xmm5, {tmp:e}",
                "vinserti128 ymm4, ymm4, xmm5, 1",
                "vpunpcklbw ymm4, ymm4, ymm6",
                "vmovdqu ymm1, [{dst}]",
                "vpshuflw ymm2, ymm4, 0x50",
                "vpunpcklwd ymm2, ymm2, ymm2",
                "vpsubw ymm5, ymm7, ymm2",
                "vpunpcklbw ymm3, ymm1, ymm6",
                "vpmullw ymm2, ymm2, ymm9",
                "vpmullw ymm3, ymm3, ymm5",
                "vpaddw ymm2, ymm2, ymm3",
                "vpaddw ymm2, ymm2, ymm8",
                "vpsrlw ymm3, ymm2, 8",
                "vpaddw ymm2, ymm2, ymm3",
                "vpsrlw ymm2, ymm2, 8",
                "vpshuflw ymm0, ymm4, 0xFA",
                "vpunpcklwd ymm0, ymm0, ymm0",
                "vpsubw ymm5, ymm7, ymm0",
                "vpunpckhbw ymm1, ymm1, ymm6",
                "vpmullw ymm0, ymm0, ymm9",
                "vpmullw ymm1, ymm1, ymm5",
                "vpaddw ymm0, ymm0, ymm1",
                "vpaddw ymm0, ymm0, ymm8",
                "vpsrlw ymm1, ymm0, 8",
                "vpaddw ymm0, ymm0, ymm1",
                "vpsrlw ymm0, ymm0, 8",
                "vpackuswb ymm2, ymm2, ymm0",
                "vmovdqu [{dst}], ymm2",
                "3:",
                "add {alphas}, 8",
                "add {dst}, 32",
                "dec {cnt}",
                "jnz 2b",
                "vmovdqu ymm0, [{save}]",
                "vmovdqu ymm1, [{save} + 32]",
                "vmovdqu ymm2, [{save} + 64]",
                "vmovdqu ymm3, [{save} + 96]",
                "vmovdqu ymm4, [{save} + 128]",
                "vmovdqu ymm5, [{save} + 160]",
                "vmovdqu ymm6, [{save} + 192]",
                "vmovdqu ymm7, [{save} + 224]",
                "vmovdqu ymm8, [{save} + 256]",
                "vmovdqu ymm9, [{save} + 288]",
                save = in(reg) save.as_mut_ptr(),
                consts = in(reg) &CONSTS,
                src_u16 = in(reg) src_u16.as_ptr(),
                alphas = inout(reg) alpha_ptr => _,
                dst = inout(reg) dst_ptr => _,
                cnt = inout(reg) chunks8 => _,
                tmp = out(reg) _,
                options(nostack),
            );
        }
    }
    let done = chunks8 * 8;
    if done < n {
        // SAFETY: AVX2 implies SSE2.
        unsafe {
            x86_64_sse2::blend_shadow_alpha_row(&mut dst[done..n], &alphas[done..n], rgb_packed)
        };
    }
}

/// Blends solid `color_argb` modulated by per-pixel `cov` bytes over `dst` 8 pixels/step using AVX2.
///
/// # Safety
/// Caller guarantees AVX2 + OSXSAVE + XCR0[XMM,YMM] are enabled on the executing CPU.
pub(crate) unsafe fn blend_solid_cov_row(dst: &mut [u32], cov: &[u8], color_argb: u32) {
    let sa = (color_argb >> 24) as u16;
    if sa == 0 {
        return;
    }
    if sa == 255 {
        // SAFETY: Caller guarantees AVX2 is enabled.
        unsafe { blend_shadow_alpha_row(dst, cov, color_argb & 0x00FF_FFFF) };
        return;
    }
    let n = dst.len().min(cov.len());
    let chunks8 = n / 8;
    if chunks8 > 0 {
        let b = (color_argb & 0xFF) as u16;
        let g = ((color_argb >> 8) & 0xFF) as u16;
        let r = ((color_argb >> 16) & 0xFF) as u16;
        let src_u16: [u16; 16] = [b, g, r, 255, b, g, r, 255, b, g, r, 255, b, g, r, 255];
        let sa_u16: [u16; 16] = [sa; 16];
        let mut save = [0u8; 11 * 32];
        let dst_ptr = dst.as_mut_ptr();
        let cov_ptr = cov.as_ptr();
        // SAFETY: `dst_ptr` and `cov_ptr` are valid for `chunks8 * 8` elements and disjoint;
        // `ymm0..ymm10` are saved and restored safely.
        unsafe {
            #[cfg(not(target_feature = "avx"))]
            core::arch::asm!(
                "movdqu [{save}], xmm0",
                "movdqu [{save} + 16], xmm1",
                "movdqu [{save} + 32], xmm2",
                "movdqu [{save} + 48], xmm3",
                "movdqu [{save} + 64], xmm4",
                "movdqu [{save} + 80], xmm5",
                "movdqu [{save} + 96], xmm6",
                "movdqu [{save} + 112], xmm7",
                "movdqu [{save} + 128], xmm8",
                "movdqu [{save} + 144], xmm9",
                "movdqu [{save} + 160], xmm10",
                "vpxor ymm6, ymm6, ymm6",
                "vmovdqa ymm7, [{consts}]",
                "vmovdqa ymm8, [{consts} + 32]",
                "vmovdqu ymm9, [{src_u16}]",
                "vmovdqu ymm10, [{sa_u16}]",
                "2:",
                "mov {tmp}, qword ptr [{cov}]",
                "test {tmp}, {tmp}",
                "jz 3f",
                "vmovd xmm4, {tmp:e}",
                "shr {tmp}, 32",
                "vmovd xmm5, {tmp:e}",
                "vinserti128 ymm4, ymm4, xmm5, 1",
                "vpunpcklbw ymm4, ymm4, ymm6",
                "vpmullw ymm4, ymm4, ymm10",
                "vpaddw ymm4, ymm4, ymm8",
                "vpsrlw ymm5, ymm4, 8",
                "vpaddw ymm4, ymm4, ymm5",
                "vpsrlw ymm4, ymm4, 8",
                "vmovdqu ymm1, [{dst}]",
                "vpshuflw ymm2, ymm4, 0x50",
                "vpunpcklwd ymm2, ymm2, ymm2",
                "vpsubw ymm5, ymm7, ymm2",
                "vpunpcklbw ymm3, ymm1, ymm6",
                "vpmullw ymm2, ymm2, ymm9",
                "vpmullw ymm3, ymm3, ymm5",
                "vpaddw ymm2, ymm2, ymm3",
                "vpaddw ymm2, ymm2, ymm8",
                "vpsrlw ymm3, ymm2, 8",
                "vpaddw ymm2, ymm2, ymm3",
                "vpsrlw ymm2, ymm2, 8",
                "vpshuflw ymm0, ymm4, 0xFA",
                "vpunpcklwd ymm0, ymm0, ymm0",
                "vpsubw ymm5, ymm7, ymm0",
                "vpunpckhbw ymm1, ymm1, ymm6",
                "vpmullw ymm0, ymm0, ymm9",
                "vpmullw ymm1, ymm1, ymm5",
                "vpaddw ymm0, ymm0, ymm1",
                "vpaddw ymm0, ymm0, ymm8",
                "vpsrlw ymm1, ymm0, 8",
                "vpaddw ymm0, ymm0, ymm1",
                "vpsrlw ymm0, ymm0, 8",
                "vpackuswb ymm2, ymm2, ymm0",
                "vmovdqu [{dst}], ymm2",
                "3:",
                "add {cov}, 8",
                "add {dst}, 32",
                "dec {cnt}",
                "jnz 2b",
                "vzeroupper",
                "movdqu xmm0, [{save}]",
                "movdqu xmm1, [{save} + 16]",
                "movdqu xmm2, [{save} + 32]",
                "movdqu xmm3, [{save} + 48]",
                "movdqu xmm4, [{save} + 64]",
                "movdqu xmm5, [{save} + 80]",
                "movdqu xmm6, [{save} + 96]",
                "movdqu xmm7, [{save} + 112]",
                "movdqu xmm8, [{save} + 128]",
                "movdqu xmm9, [{save} + 144]",
                "movdqu xmm10, [{save} + 160]",
                save = in(reg) save.as_mut_ptr(),
                consts = in(reg) &CONSTS,
                src_u16 = in(reg) src_u16.as_ptr(),
                sa_u16 = in(reg) sa_u16.as_ptr(),
                cov = inout(reg) cov_ptr => _,
                dst = inout(reg) dst_ptr => _,
                cnt = inout(reg) chunks8 => _,
                tmp = out(reg) _,
                options(nostack),
            );
            #[cfg(target_feature = "avx")]
            core::arch::asm!(
                "vmovdqu [{save}], ymm0",
                "vmovdqu [{save} + 32], ymm1",
                "vmovdqu [{save} + 64], ymm2",
                "vmovdqu [{save} + 96], ymm3",
                "vmovdqu [{save} + 128], ymm4",
                "vmovdqu [{save} + 160], ymm5",
                "vmovdqu [{save} + 192], ymm6",
                "vmovdqu [{save} + 224], ymm7",
                "vmovdqu [{save} + 256], ymm8",
                "vmovdqu [{save} + 288], ymm9",
                "vmovdqu [{save} + 320], ymm10",
                "vpxor ymm6, ymm6, ymm6",
                "vmovdqa ymm7, [{consts}]",
                "vmovdqa ymm8, [{consts} + 32]",
                "vmovdqu ymm9, [{src_u16}]",
                "vmovdqu ymm10, [{sa_u16}]",
                "2:",
                "mov {tmp}, qword ptr [{cov}]",
                "test {tmp}, {tmp}",
                "jz 3f",
                "vmovd xmm4, {tmp:e}",
                "shr {tmp}, 32",
                "vmovd xmm5, {tmp:e}",
                "vinserti128 ymm4, ymm4, xmm5, 1",
                "vpunpcklbw ymm4, ymm4, ymm6",
                "vpmullw ymm4, ymm4, ymm10",
                "vpaddw ymm4, ymm4, ymm8",
                "vpsrlw ymm5, ymm4, 8",
                "vpaddw ymm4, ymm4, ymm5",
                "vpsrlw ymm4, ymm4, 8",
                "vmovdqu ymm1, [{dst}]",
                "vpshuflw ymm2, ymm4, 0x50",
                "vpunpcklwd ymm2, ymm2, ymm2",
                "vpsubw ymm5, ymm7, ymm2",
                "vpunpcklbw ymm3, ymm1, ymm6",
                "vpmullw ymm2, ymm2, ymm9",
                "vpmullw ymm3, ymm3, ymm5",
                "vpaddw ymm2, ymm2, ymm3",
                "vpaddw ymm2, ymm2, ymm8",
                "vpsrlw ymm3, ymm2, 8",
                "vpaddw ymm2, ymm2, ymm3",
                "vpsrlw ymm2, ymm2, 8",
                "vpshuflw ymm0, ymm4, 0xFA",
                "vpunpcklwd ymm0, ymm0, ymm0",
                "vpsubw ymm5, ymm7, ymm0",
                "vpunpckhbw ymm1, ymm1, ymm6",
                "vpmullw ymm0, ymm0, ymm9",
                "vpmullw ymm1, ymm1, ymm5",
                "vpaddw ymm0, ymm0, ymm1",
                "vpaddw ymm0, ymm0, ymm8",
                "vpsrlw ymm1, ymm0, 8",
                "vpaddw ymm0, ymm0, ymm1",
                "vpsrlw ymm0, ymm0, 8",
                "vpackuswb ymm2, ymm2, ymm0",
                "vmovdqu [{dst}], ymm2",
                "3:",
                "add {cov}, 8",
                "add {dst}, 32",
                "dec {cnt}",
                "jnz 2b",
                "vmovdqu ymm0, [{save}]",
                "vmovdqu ymm1, [{save} + 32]",
                "vmovdqu ymm2, [{save} + 64]",
                "vmovdqu ymm3, [{save} + 96]",
                "vmovdqu ymm4, [{save} + 128]",
                "vmovdqu ymm5, [{save} + 160]",
                "vmovdqu ymm6, [{save} + 192]",
                "vmovdqu ymm7, [{save} + 224]",
                "vmovdqu ymm8, [{save} + 256]",
                "vmovdqu ymm9, [{save} + 288]",
                "vmovdqu ymm10, [{save} + 320]",
                save = in(reg) save.as_mut_ptr(),
                consts = in(reg) &CONSTS,
                src_u16 = in(reg) src_u16.as_ptr(),
                sa_u16 = in(reg) sa_u16.as_ptr(),
                cov = inout(reg) cov_ptr => _,
                dst = inout(reg) dst_ptr => _,
                cnt = inout(reg) chunks8 => _,
                tmp = out(reg) _,
                options(nostack),
            );
        }
    }
    let done = chunks8 * 8;
    if done < n {
        // SAFETY: AVX2 implies SSE2.
        unsafe { x86_64_sse2::blend_solid_cov_row(&mut dst[done..n], &cov[done..n], color_argb) };
    }
}

/// Blends a single solid `color_argb` across `dst` 8 pixels/step using AVX2.
///
/// # Safety
/// Caller guarantees AVX2 + OSXSAVE + XCR0[XMM,YMM] are enabled on the executing CPU.
pub(crate) unsafe fn blend_solid_row(dst: &mut [u32], color_argb: u32) {
    let sa = (color_argb >> 24) as u16;
    if sa == 0 {
        return;
    }
    if sa == 255 {
        // SAFETY: Caller guarantees AVX2 is enabled.
        unsafe { fill_u32(dst, color_argb) };
        return;
    }
    let n = dst.len();
    let chunks8 = n / 8;
    if chunks8 > 0 {
        let inv = 255 - sa;
        let sb = (color_argb & 0xFF) as u16;
        let sg = ((color_argb >> 8) & 0xFF) as u16;
        let sr = ((color_argb >> 16) & 0xFF) as u16;
        let (b0, g0, r0, a0) = (sb * sa + 128, sg * sa + 128, sr * sa + 128, 255 * sa + 128);
        let bias: [u16; 16] = [
            b0, g0, r0, a0, b0, g0, r0, a0, b0, g0, r0, a0, b0, g0, r0, a0,
        ];
        let inv_vec: [u16; 16] = [inv; 16];
        let mut save = [0u8; 6 * 32];
        let dst_ptr = dst.as_mut_ptr();
        // SAFETY: `dst_ptr` is valid for `chunks8 * 8` `u32` elements; `ymm0..ymm5` are saved
        // and restored safely.
        unsafe {
            #[cfg(not(target_feature = "avx"))]
            core::arch::asm!(
                "movdqu [{save}], xmm0",
                "movdqu [{save} + 16], xmm1",
                "movdqu [{save} + 32], xmm2",
                "movdqu [{save} + 48], xmm3",
                "movdqu [{save} + 64], xmm4",
                "movdqu [{save} + 80], xmm5",
                "vpxor ymm3, ymm3, ymm3",
                "vmovdqu ymm4, [{inv_vec}]",
                "vmovdqu ymm5, [{bias}]",
                "2:",
                "vmovdqu ymm0, [{dst}]",
                "vpunpcklbw ymm1, ymm0, ymm3",
                "vpmullw ymm1, ymm1, ymm4",
                "vpaddw ymm1, ymm1, ymm5",
                "vpsrlw ymm2, ymm1, 8",
                "vpaddw ymm1, ymm1, ymm2",
                "vpsrlw ymm1, ymm1, 8",
                "vpunpckhbw ymm0, ymm0, ymm3",
                "vpmullw ymm0, ymm0, ymm4",
                "vpaddw ymm0, ymm0, ymm5",
                "vpsrlw ymm2, ymm0, 8",
                "vpaddw ymm0, ymm0, ymm2",
                "vpsrlw ymm0, ymm0, 8",
                "vpackuswb ymm1, ymm1, ymm0",
                "vmovdqu [{dst}], ymm1",
                "add {dst}, 32",
                "dec {cnt}",
                "jnz 2b",
                "vzeroupper",
                "movdqu xmm0, [{save}]",
                "movdqu xmm1, [{save} + 16]",
                "movdqu xmm2, [{save} + 32]",
                "movdqu xmm3, [{save} + 48]",
                "movdqu xmm4, [{save} + 64]",
                "movdqu xmm5, [{save} + 80]",
                save = in(reg) save.as_mut_ptr(),
                inv_vec = in(reg) inv_vec.as_ptr(),
                bias = in(reg) bias.as_ptr(),
                dst = inout(reg) dst_ptr => _,
                cnt = inout(reg) chunks8 => _,
                options(nostack),
            );
            #[cfg(target_feature = "avx")]
            core::arch::asm!(
                "vmovdqu [{save}], ymm0",
                "vmovdqu [{save} + 32], ymm1",
                "vmovdqu [{save} + 64], ymm2",
                "vmovdqu [{save} + 96], ymm3",
                "vmovdqu [{save} + 128], ymm4",
                "vmovdqu [{save} + 160], ymm5",
                "vpxor ymm3, ymm3, ymm3",
                "vmovdqu ymm4, [{inv_vec}]",
                "vmovdqu ymm5, [{bias}]",
                "2:",
                "vmovdqu ymm0, [{dst}]",
                "vpunpcklbw ymm1, ymm0, ymm3",
                "vpmullw ymm1, ymm1, ymm4",
                "vpaddw ymm1, ymm1, ymm5",
                "vpsrlw ymm2, ymm1, 8",
                "vpaddw ymm1, ymm1, ymm2",
                "vpsrlw ymm1, ymm1, 8",
                "vpunpckhbw ymm0, ymm0, ymm3",
                "vpmullw ymm0, ymm0, ymm4",
                "vpaddw ymm0, ymm0, ymm5",
                "vpsrlw ymm2, ymm0, 8",
                "vpaddw ymm0, ymm0, ymm2",
                "vpsrlw ymm0, ymm0, 8",
                "vpackuswb ymm1, ymm1, ymm0",
                "vmovdqu [{dst}], ymm1",
                "add {dst}, 32",
                "dec {cnt}",
                "jnz 2b",
                "vmovdqu ymm0, [{save}]",
                "vmovdqu ymm1, [{save} + 32]",
                "vmovdqu ymm2, [{save} + 64]",
                "vmovdqu ymm3, [{save} + 96]",
                "vmovdqu ymm4, [{save} + 128]",
                "vmovdqu ymm5, [{save} + 160]",
                save = in(reg) save.as_mut_ptr(),
                inv_vec = in(reg) inv_vec.as_ptr(),
                bias = in(reg) bias.as_ptr(),
                dst = inout(reg) dst_ptr => _,
                cnt = inout(reg) chunks8 => _,
                options(nostack),
            );
        }
    }
    let done = chunks8 * 8;
    if done < n {
        // SAFETY: AVX2 implies SSE2.
        unsafe { x86_64_sse2::blend_solid_row(&mut dst[done..n], color_argb) };
    }
}

/// Scans `a` and `b` using AVX2 `vpcmpeqd` + `vpmovmskb` (8 pixels/step) for the minimal differing span.
///
/// # Safety
/// Caller guarantees AVX2 + OSXSAVE + XCR0[XMM,YMM] are enabled on the executing CPU.
pub(crate) unsafe fn diff_u32_span(a: &[u32], b: &[u32]) -> Option<(usize, usize)> {
    let n = a.len().min(b.len());
    let chunks8 = n / 8;
    if chunks8 == 0 {
        // SAFETY: AVX2 implies SSE2.
        return unsafe { x86_64_sse2::diff_u32_span(&a[..n], &b[..n]) };
    }
    let mut save = [0u8; 2 * 32];
    let first_chunk: usize;
    // SAFETY: `a` and `b` have at least `chunks8 * 8` valid `u32` elements; `ymm0..ymm1` are
    // saved and restored safely.
    unsafe {
        #[cfg(not(target_feature = "avx"))]
        core::arch::asm!(
            "movdqu [{save}], xmm0",
            "movdqu [{save} + 16], xmm1",
            "xor {idx}, {idx}",
            "2:",
            "vmovdqu ymm0, [{ap} + {idx} * 4]",
            "vmovdqu ymm1, [{bp} + {idx} * 4]",
            "vpcmpeqd ymm0, ymm0, ymm1",
            "vpmovmskb {mask:e}, ymm0",
            "cmp {mask:e}, -1",
            "jne 3f",
            "add {idx}, 8",
            "dec {cnt}",
            "jnz 2b",
            "3:",
            "vzeroupper",
            "movdqu xmm0, [{save}]",
            "movdqu xmm1, [{save} + 16]",
            save = in(reg) save.as_mut_ptr(),
            ap = in(reg) a.as_ptr(),
            bp = in(reg) b.as_ptr(),
            cnt = inout(reg) chunks8 => _,
            idx = out(reg) first_chunk,
            mask = out(reg) _,
            options(nostack),
        );
        #[cfg(target_feature = "avx")]
        core::arch::asm!(
            "vmovdqu [{save}], ymm0",
            "vmovdqu [{save} + 32], ymm1",
            "xor {idx}, {idx}",
            "2:",
            "vmovdqu ymm0, [{ap} + {idx} * 4]",
            "vmovdqu ymm1, [{bp} + {idx} * 4]",
            "vpcmpeqd ymm0, ymm0, ymm1",
            "vpmovmskb {mask:e}, ymm0",
            "cmp {mask:e}, -1",
            "jne 3f",
            "add {idx}, 8",
            "dec {cnt}",
            "jnz 2b",
            "3:",
            "vmovdqu ymm0, [{save}]",
            "vmovdqu ymm1, [{save} + 32]",
            save = in(reg) save.as_mut_ptr(),
            ap = in(reg) a.as_ptr(),
            bp = in(reg) b.as_ptr(),
            cnt = inout(reg) chunks8 => _,
            idx = out(reg) first_chunk,
            mask = out(reg) _,
            options(nostack),
        );
    }
    let mut first = first_chunk;
    while first < n && a[first] == b[first] {
        first += 1;
    }
    if first == n {
        return None;
    }
    let mut last = n;
    while last > first && a[last - 1] == b[last - 1] {
        last -= 1;
    }
    Some((first, last))
}
