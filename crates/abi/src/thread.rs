// SPDX-License-Identifier: Apache-2.0
//! User thread extension 1: additive SYSCALL numbers for per-process threads and TLS.
//!
//! Call numbers live in `30..=35`, disjoint from process (`0..=3`), IPC (`4..=8`),
//! block (`9..=14`), runtime (`15..=20`), heap (`21..=23`), and VMO (`24..=29`).
//! Errors reuse the [`crate::runtime::Error`] encoding.
//!
//! | RAX | Name | RDI | RSI | RDX | Result |
//! | --- | --- | --- | --- | --- | --- |
//! | 30 | [`SPAWN`] | `entry_rip` | `arg0` | `fs_base` | New thread id (`tid`) |
//! | 31 | [`EXIT`] | `exit_code` | 0 | 0 | Does not return |
//! | 32 | [`JOIN`] | `tid` | 0 | 0 | Joined thread's `exit_code` |
//! | 33 | [`ID`] | 0 | 0 | 0 | Calling thread's `tid` |
//! | 34 | [`YIELD`] | 0 | 0 | 0 | 0 |
//! | 35 | [`SET_FS`] | `fs_base` | 0 | 0 | 0 |

pub use crate::runtime::Error;

/// Extension version of this contract; independent of `process::VERSION`.
pub const VERSION: u32 = 1;

/// Spawn a new thread inside the calling process.
pub const SPAWN: u64 = 30;
/// Exit the calling thread (or the entire process if called by the main thread).
pub const EXIT: u64 = 31;
/// Block until sibling thread `tid` exits, reclaim its stack and TCB, and return its exit code.
pub const JOIN: u64 = 32;
/// Return the calling thread's non-zero thread identifier.
pub const ID: u64 = 33;
/// Voluntarily yield the calling thread's scheduling turn.
pub const YIELD: u64 = 34;
/// Set the calling thread's x86_64 `FS_BASE` TLS base address.
pub const SET_FS: u64 = 35;

/// Maximum concurrent live/unjoined threads per process (1 main + 31 workers).
pub const MAX_THREADS_PER_PROCESS: usize = 32;
/// Stack pages mapped for each worker thread (64 KiB, excluding its guard page).
pub const THREAD_STACK_PAGES: u64 = 16;
/// Fixed thread identifier of a process's initial (main) thread.
pub const MAIN_TID: u64 = 1;

/// Highest exclusive address of the x86_64 lower canonical user half (`1 << 47`).
pub const USER_CANONICAL_LIMIT: u64 = 1 << 47;
/// Lowest valid non-zero user address (null guard page is unmapped).
pub const USER_MIN_ADDRESS: u64 = 4096;

/// True iff `addr` is zero (TLS cleared) or a canonical lower-half user address
/// above the null guard page.
pub const fn valid_fs_base(addr: u64) -> bool {
    addr == 0 || (addr >= USER_MIN_ADDRESS && addr < USER_CANONICAL_LIMIT)
}

/// True iff `addr` is a non-zero canonical lower-half user address above the null guard page.
pub const fn valid_entry(addr: u64) -> bool {
    addr >= USER_MIN_ADDRESS && addr < USER_CANONICAL_LIMIT
}
