// SPDX-License-Identifier: Apache-2.0
//! The sole instruction boundary; unavailable on host operating systems.
/// Caller guarantees pointer arguments remain valid for this synchronous call.
pub(crate) unsafe fn call(number: u64, a: u64, b: u64, c: u64) -> u64 {
    let mut result = number;
    // SAFETY: Guest SYSCALL transfers control to ring 0 using the RusticOS ABI:
    // RAX carries the call number and receives the return value; RDI/RSI/RDX
    // carry arguments; the CPU clobbers RCX (RIP) and R11 (RFLAGS) while the
    // kernel preserves all other registers across return. Memory may be read or
    // written by the kernel (no nomem/readonly), and no borrowed buffer survives.
    unsafe {
        core::arch::asm!(
            "syscall",
            inout("rax") result,
            in("rdi") a,
            in("rsi") b,
            in("rdx") c,
            out("rcx") _,
            out("r11") _,
        );
    }
    result
}
