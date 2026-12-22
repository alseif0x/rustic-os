// SPDX-License-Identifier: Apache-2.0
//! Minimal v2 shell-to-supervisor IPC protocol on an explicitly provisioned private channel.
//!
//! Requests and replies are encoded as `[u64; 8]` little-endian words using
//! [`crate::runtime::encode`] and [`crate::runtime::decode`].
//! Reply word 0 is always a status code (`OK`, `INVALID`, `DENIED`, `BUSY`, or `FAILED`).

pub const OK: u64 = 0;
pub const INVALID: u64 = 1;
pub const DENIED: u64 = 2;
pub const BUSY: u64 = 3;
pub const FAILED: u64 = 4;

/// Query kernel clock, free frames, process limits/count, IPC channels, and heap pages.
///
/// Request: `[INFO, 0, ..]`
/// Reply: `[OK, ticks, free_frames, process_capacity, live_processes, ipc_channels, heap_pages, 0]`
pub const INFO: u64 = 1;

/// Query one process table slot (`0..capacity`).
///
/// Request: `[PROCESS, slot, 0, ..]`
/// Reply: `[OK, pid, state, exit_kind, exit_code, preemptions, parent, program]`
/// When the slot is empty, `pid` is `0`.
pub const PROCESS: u64 = 2;

/// Request clean supervisor and system shutdown.
///
/// Request: `[EXIT, 0, ..]`
/// Reply: `[OK, 0, ..]`
pub const EXIT: u64 = 3;

pub const STATE_DORMANT: u64 = 1;
pub const STATE_READY: u64 = 2;
pub const STATE_RUNNING: u64 = 3;
pub const STATE_BLOCKED: u64 = 4;
pub const STATE_EXITED: u64 = 5;

/// Verify that a request carries a known opcode and zeroed unused trailing words.
pub fn validate_request(words: [u64; 8]) -> bool {
    let end = match words[0] {
        INFO | EXIT => 1,
        PROCESS => 2,
        _ => return false,
    };
    words[end..].iter().all(|v| *v == 0)
}
