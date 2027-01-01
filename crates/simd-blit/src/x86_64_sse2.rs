// SPDX-License-Identifier: Apache-2.0
//! Baseline SSE2 (`x86_64`, QEMU `-cpu qemu64` compatible) `core::arch::asm!` pixel kernels.
//!
//! All XMM registers touched by an asm block are saved into a caller stack buffer on entry and
//! restored on exit so every function compiles cleanly with `-sse,-sse2,+soft-float` on
//! `x86_64-unknown-none` as well as standard System V x86_64 hosts with zero ABI assumptions.

#![cfg(target_arch = "x86_64")]

use crate::scalar;

#[repr(C, align(16))]
struct Sse2Consts {
    c255: [u16; 8],
    c128: [u16; 8],
    alpha_mask: [u32; 4],
    u16_a255: [u16; 8],
}

static CONSTS: Sse2Consts = Sse2Consts {
    c255: [255; 8],
    c128: [128; 8],
    alpha_mask: [0xFF00_0000; 4],
    u16_a255: [0, 0, 0, 255, 0, 0, 0, 255],
};

/// Fills `dst` with `val` using 4x/16x SSE2 `movdqu` stores.
///
/// # Safety
/// Caller guarantees SSE2 is available on the executing x86_64 CPU.
pub(crate) unsafe fn fill_u32(dst: &mut [u32], val: u32) {
    let mut ptr = dst.as_mut_ptr();
    let mut rem = dst.len();
    if rem >= 4 {
        let mut save = [0u8; 16];
        let chunks16 = rem / 16;
        let chunks4 = (rem % 16) / 4;
        // SAFETY: `ptr` is valid for `chunks16 * 16 + chunks4 * 4 <= dst.len()` `u32` elements;
        // `xmm0` is saved and restored in `save`; caller guarantees SSE2 is available.
        unsafe {
            core::arch::asm!(
                "movdqu [{save}], xmm0",
                "movd xmm0, {val:e}",
                "pshufd xmm0, xmm0, 0",
                "test {n16}, {n16}",
                "jz 3f",
                "2:",
                "movdqu [{dst}], xmm0",
                "movdqu [{dst} + 16], xmm0",
                "movdqu [{dst} + 32], xmm0",
                "movdqu [{dst} + 48], xmm0",
                "add {dst}, 64",
                "dec {n16}",
                "jnz 2b",
                "3:",
                "test {n4}, {n4}",
                "jz 5f",
                "4:",
                "movdqu [{dst}], xmm0",
                "add {dst}, 16",
                "dec {n4}",
                "jnz 4b",
                "5:",
                "movdqu xmm0, [{save}]",
                save = in(reg) save.as_mut_ptr(),
                val = in(reg) val,
                dst = inout(reg) ptr,
                n16 = inout(reg) chunks16 => _,
                n4 = inout(reg) chunks4 => _,
                options(nostack),
            );
        }
        rem %= 4;
    }
    if rem > 0 {
        // SAFETY: `ptr` points to the remaining `rem` elements inside `dst`.
        let tail = unsafe { core::slice::from_raw_parts_mut(ptr, rem) };
        scalar::fill_u32(tail, val);
    }
}

/// Copies `min(dst.len(), src.len())` `u32` pixels using SSE2 `movdqu` loads/stores.
///
/// # Safety
/// Caller guarantees SSE2 is available on the executing x86_64 CPU.
pub(crate) unsafe fn copy_u32(dst: &mut [u32], src: &[u32]) {
    let n = dst.len().min(src.len());
    let dst_ptr = dst.as_mut_ptr();
    let src_ptr = src.as_ptr();
    let mut rem = n;
    if rem >= 4 {
        let mut save = [0u8; 64];
        let chunks16 = rem / 16;
        let chunks4 = (rem % 16) / 4;
        // SAFETY: `src_ptr` and `dst_ptr` are valid, non-overlapping Rust slices for
        // `chunks16 * 16 + chunks4 * 4 <= n` `u32` elements; `xmm0..xmm3` are preserved in `save`.
        unsafe {
            core::arch::asm!(
                "movdqu [{save}], xmm0",
                "movdqu [{save} + 16], xmm1",
                "movdqu [{save} + 32], xmm2",
                "movdqu [{save} + 48], xmm3",
                "test {n16}, {n16}",
                "jz 3f",
                "2:",
                "movdqu xmm0, [{src}]",
                "movdqu xmm1, [{src} + 16]",
                "movdqu xmm2, [{src} + 32]",
                "movdqu xmm3, [{src} + 48]",
                "movdqu [{dst}], xmm0",
                "movdqu [{dst} + 16], xmm1",
                "movdqu [{dst} + 32], xmm2",
                "movdqu [{dst} + 48], xmm3",
                "add {src}, 64",
                "add {dst}, 64",
                "dec {n16}",
                "jnz 2b",
                "3:",
                "test {n4}, {n4}",
                "jz 5f",
                "4:",
                "movdqu xmm0, [{src}]",
                "movdqu [{dst}], xmm0",
                "add {src}, 16",
                "add {dst}, 16",
                "dec {n4}",
                "jnz 4b",
                "5:",
                "movdqu xmm0, [{save}]",
                "movdqu xmm1, [{save} + 16]",
                "movdqu xmm2, [{save} + 32]",
                "movdqu xmm3, [{save} + 48]",
                save = in(reg) save.as_mut_ptr(),
                src = inout(reg) src_ptr => _,
                dst = inout(reg) dst_ptr => _,
                n16 = inout(reg) chunks16 => _,
                n4 = inout(reg) chunks4 => _,
                options(nostack),
            );
        }
        rem %= 4;
    }
    if rem > 0 {
        let done = n - rem;
        scalar::copy_u32(&mut dst[done..n], &src[done..n]);
    }
}

/// Blends `src` over `dst` 4 pixels at a time using baseline SSE2, skipping all-transparent
/// 4-pixel spans and direct-storing all-opaque 4-pixel spans.
///
/// # Safety
/// Caller guarantees SSE2 is available on the executing x86_64 CPU.
pub(crate) unsafe fn blend_argb_over_opaque_row(dst: &mut [u32], src: &[u32]) {
    let n = dst.len().min(src.len());
    let chunks4 = n / 4;
    if chunks4 > 0 {
        let mut save = [0u8; 11 * 16];
        let dst_ptr = dst.as_mut_ptr();
        let src_ptr = src.as_ptr();
        // SAFETY: `dst_ptr` and `src_ptr` are valid, disjoint slices for `chunks4 * 4 <= n` `u32`
        // elements; `xmm0..xmm10` are saved and restored in `save`; `CONSTS` is 16-byte aligned.
        unsafe {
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
                "pxor xmm6, xmm6",
                "movdqa xmm7, [{consts}]",
                "movdqa xmm8, [{consts} + 16]",
                "movdqa xmm9, [{consts} + 32]",
                "movdqa xmm10, [{consts} + 48]",
                "2:",
                "movdqu xmm0, [{src}]",
                "movdqa xmm4, xmm0",
                "pand xmm4, xmm9",
                "movdqa xmm5, xmm4",
                "pcmpeqd xmm5, xmm6",
                "pmovmskb {tmp:e}, xmm5",
                "cmp {tmp:e}, 0xFFFF",
                "je 3f",
                "pcmpeqd xmm4, xmm9",
                "pmovmskb {tmp:e}, xmm4",
                "cmp {tmp:e}, 0xFFFF",
                "jne 4f",
                "movdqu [{dst}], xmm0",
                "jmp 3f",
                "4:",
                "movdqu xmm1, [{dst}]",
                "movdqa xmm2, xmm0",
                "punpcklbw xmm2, xmm6",
                "movdqa xmm3, xmm1",
                "punpcklbw xmm3, xmm6",
                "pshuflw xmm4, xmm2, 0xFF",
                "pshufhw xmm4, xmm4, 0xFF",
                "movdqa xmm5, xmm7",
                "psubw xmm5, xmm4",
                "por xmm2, xmm10",
                "pmullw xmm2, xmm4",
                "pmullw xmm3, xmm5",
                "paddw xmm2, xmm3",
                "paddw xmm2, xmm8",
                "movdqa xmm3, xmm2",
                "psrlw xmm3, 8",
                "paddw xmm2, xmm3",
                "psrlw xmm2, 8",
                "punpckhbw xmm0, xmm6",
                "punpckhbw xmm1, xmm6",
                "pshuflw xmm4, xmm0, 0xFF",
                "pshufhw xmm4, xmm4, 0xFF",
                "movdqa xmm5, xmm7",
                "psubw xmm5, xmm4",
                "por xmm0, xmm10",
                "pmullw xmm0, xmm4",
                "pmullw xmm1, xmm5",
                "paddw xmm0, xmm1",
                "paddw xmm0, xmm8",
                "movdqa xmm1, xmm0",
                "psrlw xmm1, 8",
                "paddw xmm0, xmm1",
                "psrlw xmm0, 8",
                "packuswb xmm2, xmm0",
                "movdqu [{dst}], xmm2",
                "3:",
                "add {src}, 16",
                "add {dst}, 16",
                "dec {cnt}",
                "jnz 2b",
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
                cnt = inout(reg) chunks4 => _,
                tmp = out(reg) _,
                options(nostack),
            );
        }
    }
    let done = chunks4 * 4;
    if done < n {
        scalar::blend_argb_over_opaque_row(&mut dst[done..n], &src[done..n]);
    }
}

/// Blends an 8-bit alpha mask with packed RGB (`0x00RRGGBB`) over `dst` using SSE2.
///
/// # Safety
/// Caller guarantees SSE2 is available on the executing x86_64 CPU.
pub(crate) unsafe fn blend_shadow_alpha_row(dst: &mut [u32], alphas: &[u8], rgb_packed: u32) {
    let n = dst.len().min(alphas.len());
    let chunks4 = n / 4;
    if chunks4 > 0 {
        let b = (rgb_packed & 0xFF) as u16;
        let g = ((rgb_packed >> 8) & 0xFF) as u16;
        let r = ((rgb_packed >> 16) & 0xFF) as u16;
        let src_u16: [u16; 8] = [b, g, r, 255, b, g, r, 255];
        let mut save = [0u8; 10 * 16];
        let dst_ptr = dst.as_mut_ptr();
        let alpha_ptr = alphas.as_ptr();
        // SAFETY: `dst_ptr` has `chunks4 * 4` `u32` elements and `alpha_ptr` has `chunks4 * 4`
        // bytes, non-overlapping; `xmm0..xmm9` are saved and restored in `save`.
        unsafe {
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
                "pxor xmm6, xmm6",
                "movdqa xmm7, [{consts}]",
                "movdqa xmm8, [{consts} + 16]",
                "movdqu xmm9, [{src_u16}]",
                "2:",
                "mov {tmp:e}, dword ptr [{alphas}]",
                "test {tmp:e}, {tmp:e}",
                "jz 3f",
                "movd xmm4, {tmp:e}",
                "punpcklbw xmm4, xmm6",
                "movdqu xmm1, [{dst}]",
                "pshuflw xmm2, xmm4, 0x50",
                "punpcklwd xmm2, xmm2",
                "movdqa xmm5, xmm7",
                "psubw xmm5, xmm2",
                "movdqa xmm3, xmm1",
                "punpcklbw xmm3, xmm6",
                "pmullw xmm2, xmm9",
                "pmullw xmm3, xmm5",
                "paddw xmm2, xmm3",
                "paddw xmm2, xmm8",
                "movdqa xmm3, xmm2",
                "psrlw xmm3, 8",
                "paddw xmm2, xmm3",
                "psrlw xmm2, 8",
                "pshuflw xmm0, xmm4, 0xFA",
                "punpcklwd xmm0, xmm0",
                "movdqa xmm5, xmm7",
                "psubw xmm5, xmm0",
                "punpckhbw xmm1, xmm6",
                "pmullw xmm0, xmm9",
                "pmullw xmm1, xmm5",
                "paddw xmm0, xmm1",
                "paddw xmm0, xmm8",
                "movdqa xmm1, xmm0",
                "psrlw xmm1, 8",
                "paddw xmm0, xmm1",
                "psrlw xmm0, 8",
                "packuswb xmm2, xmm0",
                "movdqu [{dst}], xmm2",
                "3:",
                "add {alphas}, 4",
                "add {dst}, 16",
                "dec {cnt}",
                "jnz 2b",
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
                cnt = inout(reg) chunks4 => _,
                tmp = out(reg) _,
                options(nostack),
            );
        }
    }
    let done = chunks4 * 4;
    if done < n {
        scalar::blend_shadow_alpha_row(&mut dst[done..n], &alphas[done..n], rgb_packed);
    }
}

/// Blends solid `color_argb` modulated by per-pixel `cov` bytes over `dst` using SSE2.
///
/// # Safety
/// Caller guarantees SSE2 is available on the executing x86_64 CPU.
pub(crate) unsafe fn blend_solid_cov_row(dst: &mut [u32], cov: &[u8], color_argb: u32) {
    let sa = (color_argb >> 24) as u16;
    if sa == 0 {
        return;
    }
    if sa == 255 {
        // SAFETY: Caller guarantees SSE2 is available.
        unsafe { blend_shadow_alpha_row(dst, cov, color_argb & 0x00FF_FFFF) };
        return;
    }
    let n = dst.len().min(cov.len());
    let chunks4 = n / 4;
    if chunks4 > 0 {
        let b = (color_argb & 0xFF) as u16;
        let g = ((color_argb >> 8) & 0xFF) as u16;
        let r = ((color_argb >> 16) & 0xFF) as u16;
        let src_u16: [u16; 8] = [b, g, r, 255, b, g, r, 255];
        let sa_u16: [u16; 8] = [sa; 8];
        let mut save = [0u8; 11 * 16];
        let dst_ptr = dst.as_mut_ptr();
        let cov_ptr = cov.as_ptr();
        // SAFETY: `dst_ptr` and `cov_ptr` are valid for `chunks4 * 4` elements and disjoint;
        // `xmm0..xmm10` are saved and restored in `save`.
        unsafe {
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
                "pxor xmm6, xmm6",
                "movdqa xmm7, [{consts}]",
                "movdqa xmm8, [{consts} + 16]",
                "movdqu xmm9, [{src_u16}]",
                "movdqu xmm10, [{sa_u16}]",
                "2:",
                "mov {tmp:e}, dword ptr [{cov}]",
                "test {tmp:e}, {tmp:e}",
                "jz 3f",
                "movd xmm4, {tmp:e}",
                "punpcklbw xmm4, xmm6",
                "pmullw xmm4, xmm10",
                "paddw xmm4, xmm8",
                "movdqa xmm5, xmm4",
                "psrlw xmm5, 8",
                "paddw xmm4, xmm5",
                "psrlw xmm4, 8",
                "movdqu xmm1, [{dst}]",
                "pshuflw xmm2, xmm4, 0x50",
                "punpcklwd xmm2, xmm2",
                "movdqa xmm5, xmm7",
                "psubw xmm5, xmm2",
                "movdqa xmm3, xmm1",
                "punpcklbw xmm3, xmm6",
                "pmullw xmm2, xmm9",
                "pmullw xmm3, xmm5",
                "paddw xmm2, xmm3",
                "paddw xmm2, xmm8",
                "movdqa xmm3, xmm2",
                "psrlw xmm3, 8",
                "paddw xmm2, xmm3",
                "psrlw xmm2, 8",
                "pshuflw xmm0, xmm4, 0xFA",
                "punpcklwd xmm0, xmm0",
                "movdqa xmm5, xmm7",
                "psubw xmm5, xmm0",
                "punpckhbw xmm1, xmm6",
                "pmullw xmm0, xmm9",
                "pmullw xmm1, xmm5",
                "paddw xmm0, xmm1",
                "paddw xmm0, xmm8",
                "movdqa xmm1, xmm0",
                "psrlw xmm1, 8",
                "paddw xmm0, xmm1",
                "psrlw xmm0, 8",
                "packuswb xmm2, xmm0",
                "movdqu [{dst}], xmm2",
                "3:",
                "add {cov}, 4",
                "add {dst}, 16",
                "dec {cnt}",
                "jnz 2b",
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
                cnt = inout(reg) chunks4 => _,
                tmp = out(reg) _,
                options(nostack),
            );
        }
    }
    let done = chunks4 * 4;
    if done < n {
        scalar::blend_solid_cov_row(&mut dst[done..n], &cov[done..n], color_argb);
    }
}

/// Blends a single solid `color_argb` across `dst` using SSE2.
///
/// # Safety
/// Caller guarantees SSE2 is available on the executing x86_64 CPU.
pub(crate) unsafe fn blend_solid_row(dst: &mut [u32], color_argb: u32) {
    let sa = (color_argb >> 24) as u16;
    if sa == 0 {
        return;
    }
    if sa == 255 {
        // SAFETY: Caller guarantees SSE2 is available.
        unsafe { fill_u32(dst, color_argb) };
        return;
    }
    let n = dst.len();
    let chunks4 = n / 4;
    if chunks4 > 0 {
        let inv = 255 - sa;
        let sb = (color_argb & 0xFF) as u16;
        let sg = ((color_argb >> 8) & 0xFF) as u16;
        let sr = ((color_argb >> 16) & 0xFF) as u16;
        let bias: [u16; 8] = [
            sb * sa + 128,
            sg * sa + 128,
            sr * sa + 128,
            255 * sa + 128,
            sb * sa + 128,
            sg * sa + 128,
            sr * sa + 128,
            255 * sa + 128,
        ];
        let inv_vec: [u16; 8] = [inv; 8];
        let mut save = [0u8; 6 * 16];
        let dst_ptr = dst.as_mut_ptr();
        // SAFETY: `dst_ptr` is valid for `chunks4 * 4` `u32` elements; `xmm0..xmm5` are saved
        // and restored in `save`.
        unsafe {
            core::arch::asm!(
                "movdqu [{save}], xmm0",
                "movdqu [{save} + 16], xmm1",
                "movdqu [{save} + 32], xmm2",
                "movdqu [{save} + 48], xmm3",
                "movdqu [{save} + 64], xmm4",
                "movdqu [{save} + 80], xmm5",
                "pxor xmm3, xmm3",
                "movdqu xmm4, [{inv_vec}]",
                "movdqu xmm5, [{bias}]",
                "2:",
                "movdqu xmm0, [{dst}]",
                "movdqa xmm1, xmm0",
                "punpcklbw xmm1, xmm3",
                "pmullw xmm1, xmm4",
                "paddw xmm1, xmm5",
                "movdqa xmm2, xmm1",
                "psrlw xmm2, 8",
                "paddw xmm1, xmm2",
                "psrlw xmm1, 8",
                "punpckhbw xmm0, xmm3",
                "pmullw xmm0, xmm4",
                "paddw xmm0, xmm5",
                "movdqa xmm2, xmm0",
                "psrlw xmm2, 8",
                "paddw xmm0, xmm2",
                "psrlw xmm0, 8",
                "packuswb xmm1, xmm0",
                "movdqu [{dst}], xmm1",
                "add {dst}, 16",
                "dec {cnt}",
                "jnz 2b",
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
                cnt = inout(reg) chunks4 => _,
                options(nostack),
            );
        }
    }
    let done = chunks4 * 4;
    if done < n {
        scalar::blend_solid_row(&mut dst[done..n], color_argb);
    }
}

/// Scans `a` and `b` using SSE2 `pcmpeqd` + `pmovmskb` to find the minimal differing sub-span.
///
/// # Safety
/// Caller guarantees SSE2 is available on the executing x86_64 CPU.
pub(crate) unsafe fn diff_u32_span(a: &[u32], b: &[u32]) -> Option<(usize, usize)> {
    let n = a.len().min(b.len());
    let chunks4 = n / 4;
    if chunks4 == 0 {
        return scalar::diff_u32_span(&a[..n], &b[..n]);
    }
    let mut save = [0u8; 32];
    let first_chunk: usize;
    // SAFETY: `a` and `b` have at least `chunks4 * 4` valid `u32` elements; `xmm0..xmm1` are
    // saved and restored in `save`.
    unsafe {
        core::arch::asm!(
            "movdqu [{save}], xmm0",
            "movdqu [{save} + 16], xmm1",
            "xor {idx}, {idx}",
            "2:",
            "movdqu xmm0, [{ap} + {idx} * 4]",
            "movdqu xmm1, [{bp} + {idx} * 4]",
            "pcmpeqd xmm0, xmm1",
            "pmovmskb {mask:e}, xmm0",
            "cmp {mask:e}, 0xFFFF",
            "jne 3f",
            "add {idx}, 4",
            "dec {cnt}",
            "jnz 2b",
            "3:",
            "movdqu xmm0, [{save}]",
            "movdqu xmm1, [{save} + 16]",
            save = in(reg) save.as_mut_ptr(),
            ap = in(reg) a.as_ptr(),
            bp = in(reg) b.as_ptr(),
            cnt = inout(reg) chunks4 => _,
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
