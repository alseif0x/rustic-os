// SPDX-License-Identifier: Apache-2.0
pub const VERSION: u64 = 0x0001_0000;
pub const QUERY: u64 = 0;
pub const EXIT: u64 = 1;
pub const REPORT: u64 = 2;
pub const GET_PID: u64 = 3;
/// Register (or clear when `handler_rip == 0`) an OS-agnostic Ring-3 trap handler
/// for `#UD` caused strictly by `0x0F 0x05` (`syscall`) instructions.
pub const SET_SYSCALL_TRAP: u64 = 60;
pub const NOT_SUPPORTED: u64 = u64::MAX;
pub const QUOTA: u64 = u64::MAX - 1;

/// Captured Ring-3 register state written to user memory by [`SET_SYSCALL_TRAP`]
/// on a `0x0F 0x05` (`syscall`) `#UD` trap. Matches kernel `Frame.registers` order.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct SyscallTrapFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rbp: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
}

pub const SYSCALL_TRAP_FRAME_BYTES: usize = 144;
const _: () = assert!(core::mem::size_of::<SyscallTrapFrame>() == SYSCALL_TRAP_FRAME_BYTES);

impl SyscallTrapFrame {
    /// Encodes this register snapshot as 144 little-endian bytes without raw pointer casts.
    pub fn to_le_bytes(self) -> [u8; SYSCALL_TRAP_FRAME_BYTES] {
        let words = [
            self.r15,
            self.r14,
            self.r13,
            self.r12,
            self.r11,
            self.r10,
            self.r9,
            self.r8,
            self.rdi,
            self.rsi,
            self.rbp,
            self.rdx,
            self.rcx,
            self.rbx,
            self.rax,
            self.rip,
            self.rsp,
            self.rflags,
        ];
        let mut out = [0u8; SYSCALL_TRAP_FRAME_BYTES];
        for (i, w) in words.into_iter().enumerate() {
            out[i * 8..(i + 1) * 8].copy_from_slice(&w.to_le_bytes());
        }
        out
    }

    /// Decodes a 144-byte little-endian buffer into a [`SyscallTrapFrame`].
    pub fn from_le_bytes(bytes: &[u8; SYSCALL_TRAP_FRAME_BYTES]) -> Self {
        let r = |i: usize| {
            u64::from_le_bytes([
                bytes[i * 8],
                bytes[i * 8 + 1],
                bytes[i * 8 + 2],
                bytes[i * 8 + 3],
                bytes[i * 8 + 4],
                bytes[i * 8 + 5],
                bytes[i * 8 + 6],
                bytes[i * 8 + 7],
            ])
        };
        Self {
            r15: r(0),
            r14: r(1),
            r13: r(2),
            r12: r(3),
            r11: r(4),
            r10: r(5),
            r9: r(6),
            r8: r(7),
            rdi: r(8),
            rsi: r(9),
            rbp: r(10),
            rdx: r(11),
            rcx: r(12),
            rbx: r(13),
            rax: r(14),
            rip: r(15),
            rsp: r(16),
            rflags: r(17),
        }
    }
}
