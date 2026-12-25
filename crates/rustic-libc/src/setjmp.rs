// SPDX-License-Identifier: Apache-2.0
//! Freestanding `x86_64` System V ABI `setjmp` / `longjmp` for Ring-3 C11 runtimes
//! (required by Lua 5.4 error recovery / `pcall` and QuickJS).
//!
//! Layout of `jmp_buf` (`[u64; 8]`, 64 bytes):
//! `[0]=rbx, [1]=rbp, [2]=r12, [3]=r13, [4]=r14, [5]=r15, [6]=rsp, [7]=rip`.

/// Opaque jump buffer layout matching `<setjmp.h>` `typedef int64_t jmp_buf[8]`.
pub type JmpBuf = [i64; 8];

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod asm_impl {
    use core::arch::global_asm;

    // SAFETY: Implements the standard x86_64 System V ABI non-local jump strictly in
    // Ring-3 user mode by saving/restoring only the six callee-saved GPRs (`rbx`, `rbp`,
    // `r12`..`r15`), the caller's stack pointer (`rsp + 8`), and the return address
    // (`[rsp]`). Never touches privileged state or kernel registers.
    global_asm!(
        ".global setjmp",
        ".global _setjmp",
        ".type setjmp, @function",
        ".type _setjmp, @function",
        "setjmp:",
        "_setjmp:",
        "    mov [rdi + 0], rbx",
        "    mov [rdi + 8], rbp",
        "    mov [rdi + 16], r12",
        "    mov [rdi + 24], r13",
        "    mov [rdi + 32], r14",
        "    mov [rdi + 40], r15",
        "    lea rdx, [rsp + 8]",
        "    mov [rdi + 48], rdx",
        "    mov rdx, [rsp]",
        "    mov [rdi + 56], rdx",
        "    xor eax, eax",
        "    ret",
        ".size setjmp, . - setjmp",
        "",
        ".global longjmp",
        ".global _longjmp",
        ".type longjmp, @function",
        ".type _longjmp, @function",
        "longjmp:",
        "_longjmp:",
        "    mov eax, esi",
        "    test eax, eax",
        "    jnz 1f",
        "    mov eax, 1",
        "1:",
        "    mov rbx, [rdi + 0]",
        "    mov rbp, [rdi + 8]",
        "    mov r12, [rdi + 16]",
        "    mov r13, [rdi + 24]",
        "    mov r14, [rdi + 32]",
        "    mov r15, [rdi + 40]",
        "    mov rsp, [rdi + 48]",
        "    jmp qword ptr [rdi + 56]",
        ".size longjmp, . - longjmp",
    );
}
