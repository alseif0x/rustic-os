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

/// Launch a standalone ELF64 executable held in a VMO shared with the supervisor.
///
/// Request: `[EXEC_VMO, elf_vmo, elf_len, flags, arg_vmo, arg_len, 0, 0]`
/// - `elf_vmo` and `elf_len` must be non-zero.
/// - `flags` is a bitmask of [`EXEC_FLAG_CONSOLE`], [`EXEC_FLAG_VFS`], [`EXEC_FLAG_FOREGROUND`],
///   and [`EXEC_FLAG_RBUS`].
///   - [`EXEC_FLAG_CONSOLE`] is only valid when [`EXEC_FLAG_FOREGROUND`] is also set.
///   - [`EXEC_FLAG_VFS`] and [`EXEC_FLAG_RBUS`] are mutually exclusive (both occupy bootstrap arg 0).
/// - `arg_vmo` and `arg_len` must either both be zero or both be non-zero.
/// - `elf_vmo` is shared with `RIGHT_READ`; `arg_vmo` (if non-zero) must be shared with
///   `RIGHT_READ | RIGHT_MAP | RIGHT_TRANSFER` so the supervisor can re-share it to the child.
/// - The child starts with bootstrap arguments `(service_ep, child_arg_vmo, arg_len)`, where
///   `service_ep` is `vfs_ep` when [`EXEC_FLAG_VFS`] is set, `rbus_ep` when [`EXEC_FLAG_RBUS`]
///   is set, or `0`.
///
/// Foreground reply (after child exits, is reaped, and console is restored to the shell):
/// `[OK, child_pid, exit_kind, exit_code, 0, 0, 0, 0]`
///
/// Background reply (immediately after starting the child):
/// `[OK, child_pid, 0, 0, 0, 0, 0, 0]`
pub const EXEC_VMO: u64 = 4;

/// Terminate and reap a non-system child process launched by the shell.
///
/// Request: `[KILL_CHILD, child_pid, 0, ..]` (`child_pid != 0`)
/// Reply: `[OK, 0, ..]` (or `DENIED` for protected system PIDs, `FAILED` if unknown)
pub const KILL_CHILD: u64 = 5;

/// Poll completion status of a background child process, reaping it if exited.
///
/// Request: `[POLL_CHILD, child_pid, 0, ..]` (`child_pid != 0`)
/// Reply:
/// - `[OK, STATE_EXITED, exit_kind, exit_code, 0, 0, 0, 0]` (reaped)
/// - `[OK, STATE_RUNNING, 0, 0, 0, 0, 0, 0]` (still live)
/// - `[DENIED, 0, ..]` (protected system PID) or `[FAILED, 0, ..]` (unknown PID)
pub const POLL_CHILD: u64 = 6;

/// Wait until a background child process exits and reap it.
///
/// Request: `[WAIT_CHILD, child_pid, 0, ..]` (`child_pid != 0`)
/// Reply: `[OK, STATE_EXITED, exit_kind, exit_code, 0, 0, 0, 0]` (or `DENIED` / `FAILED`)
pub const WAIT_CHILD: u64 = 7;

/// Query supervisor-provisioned Ring-3 service endpoints and PIDs for the shell.
///
/// Request: `[GET_SERVICES, 0, ..]`
/// Reply: `[OK, rbus_ep, mcp_pid, rbus_pid, vsock_pid, net_srv_pid, 0, 0]`
/// Any unavailable optional service reports `0` in its corresponding word.
pub const GET_SERVICES: u64 = 8;

/// Spawn a dormant standalone ELF64 child connected as an unprivileged (`is_admin = false`)
/// `rbus-broker` client so the shell can issue scoped `ADR-0002` grants to its live kernel PID
/// before calling [`START_WAIT`].
///
/// Request: `[SPAWN_RBUS, elf_vmo, elf_len, 0, arg_vmo, arg_len, 0, 0]`
/// Reply: `[OK, child_pid, 0, 0, 0, 0, 0, 0]`
pub const SPAWN_RBUS: u64 = 9;

/// Start a dormant child previously created with [`SPAWN_RBUS`] and optionally wait for it.
///
/// Request: `[START_WAIT, child_pid, flags, 0, 0, 0, 0, 0]`
/// - `child_pid` must be non-zero.
/// - `flags` may only contain [`EXEC_FLAG_FOREGROUND`] and [`EXEC_FLAG_CONSOLE`]
///   ([`EXEC_FLAG_CONSOLE`] requires [`EXEC_FLAG_FOREGROUND`]).
///
/// Foreground reply: `[OK, child_pid, exit_kind, exit_code, 0, 0, 0, 0]`
/// Background reply: `[OK, child_pid, 0, 0, 0, 0, 0, 0]`
pub const START_WAIT: u64 = 10;

/// Request clean teardown followed by real ACPI S5 hardware power-off.
///
/// Request: `[POWER_OFF, 0, ..]`
/// Reply: `[OK, 0, ..]`
pub const POWER_OFF: u64 = 11;

/// Request clean teardown followed by real ACPI / 8042 hardware reboot.
///
/// Request: `[REBOOT, 0, ..]`
/// Reply: `[OK, 0, ..]`
pub const REBOOT: u64 = 12;

/// Launch `/bin/installer.elf` against the first available unmounted target block disk
/// (`virtio-blk`, `nvme`, or `ahci`) with foreground console output.
///
/// Request: `[INSTALL_OS, 0, ..]`
/// Reply: `[OK, exit_kind, exit_code, target_driver_id, target_sectors, 0, 0, 0]`
pub const INSTALL_OS: u64 = 13;

/// Grant interactive console ownership to the foreground child until it exits.
pub const EXEC_FLAG_CONSOLE: u64 = 1;
/// Connect the child to `vfs-srv` and pass the client endpoint in bootstrap arg 0.
pub const EXEC_FLAG_VFS: u64 = 2;
/// Wait for the child to exit and return its exit status before replying.
pub const EXEC_FLAG_FOREGROUND: u64 = 4;
/// Connect the child to `rbus-broker` (`is_admin = false`) and pass `rbus_ep` in bootstrap arg 0.
pub const EXEC_FLAG_RBUS: u64 = 8;
/// Mask of all defined [`EXEC_VMO`] flags.
pub const EXEC_FLAGS_ALL: u64 =
    EXEC_FLAG_CONSOLE | EXEC_FLAG_VFS | EXEC_FLAG_FOREGROUND | EXEC_FLAG_RBUS;

pub const STATE_DORMANT: u64 = 1;
pub const STATE_READY: u64 = 2;
pub const STATE_RUNNING: u64 = 3;
pub const STATE_BLOCKED: u64 = 4;
pub const STATE_EXITED: u64 = 5;

/// Normal process return/exit with code in `exit_code`.
pub const EXIT_CODE: u64 = 1;
/// Process terminated by CPU exception vector in `exit_code`.
pub const EXIT_FAULT: u64 = 2;
/// Process killed by supervisor control.
pub const EXIT_KILLED: u64 = 3;

/// Program identifier reported by `PROCESS` for disk-loaded `SPAWN_ELF_VMO` processes.
pub const PROGRAM_DISK_APP: u64 = u64::MAX;

/// Verify that a request carries a known opcode, valid field invariants, and zeroed trailing words.
pub fn validate_request(words: [u64; 8]) -> bool {
    let end = match words[0] {
        INFO | EXIT | GET_SERVICES | POWER_OFF | REBOOT | INSTALL_OS => 1,
        PROCESS => 2,
        KILL_CHILD | POLL_CHILD | WAIT_CHILD => {
            if words[1] == 0 {
                return false;
            }
            2
        }
        EXEC_VMO => {
            let elf_vmo = words[1];
            let elf_len = words[2];
            let flags = words[3];
            let arg_vmo = words[4];
            let arg_len = words[5];
            if elf_vmo == 0 || elf_len == 0 {
                return false;
            }
            if flags & !EXEC_FLAGS_ALL != 0 {
                return false;
            }
            if flags & EXEC_FLAG_CONSOLE != 0 && flags & EXEC_FLAG_FOREGROUND == 0 {
                return false;
            }
            if flags & EXEC_FLAG_VFS != 0 && flags & EXEC_FLAG_RBUS != 0 {
                return false;
            }
            if (arg_vmo == 0) != (arg_len == 0) {
                return false;
            }
            6
        }
        SPAWN_RBUS => {
            let elf_vmo = words[1];
            let elf_len = words[2];
            let reserved_flags = words[3];
            let arg_vmo = words[4];
            let arg_len = words[5];
            if elf_vmo == 0 || elf_len == 0 || reserved_flags != 0 {
                return false;
            }
            if (arg_vmo == 0) != (arg_len == 0) {
                return false;
            }
            6
        }
        START_WAIT => {
            let child_pid = words[1];
            let flags = words[2];
            let allowed = EXEC_FLAG_FOREGROUND | EXEC_FLAG_CONSOLE;
            if child_pid == 0 || (flags & !allowed) != 0 {
                return false;
            }
            if flags & EXEC_FLAG_CONSOLE != 0 && flags & EXEC_FLAG_FOREGROUND == 0 {
                return false;
            }
            3
        }
        _ => return false,
    };
    words[end..].iter().all(|v| *v == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_get_services_and_rejects_trailing_words() {
        assert!(validate_request([GET_SERVICES, 0, 0, 0, 0, 0, 0, 0]));
        assert!(!validate_request([GET_SERVICES, 1, 0, 0, 0, 0, 0, 0]));
        assert!(!validate_request([GET_SERVICES, 0, 0, 0, 0, 0, 0, 1]));
    }

    #[test]
    fn validates_rbus_exec_spawn_and_start_wait_rules() {
        assert_eq!(EXEC_FLAG_RBUS, 8);
        assert_eq!(EXEC_FLAGS_ALL, 15);
        assert_eq!(SPAWN_RBUS, 9);
        assert_eq!(START_WAIT, 10);

        // EXEC_FLAG_RBUS allowed alone or with FOREGROUND|CONSOLE, rejected with EXEC_FLAG_VFS.
        assert!(validate_request([
            EXEC_VMO,
            10,
            4096,
            EXEC_FLAG_RBUS | EXEC_FLAG_FOREGROUND | EXEC_FLAG_CONSOLE,
            20,
            64,
            0,
            0
        ]));
        assert!(!validate_request([
            EXEC_VMO,
            10,
            4096,
            EXEC_FLAG_VFS | EXEC_FLAG_RBUS,
            0,
            0,
            0,
            0
        ]));
        assert!(!validate_request([EXEC_VMO, 10, 4096, 16, 0, 0, 0, 0]));

        // SPAWN_RBUS validates elf_vmo/elf_len, zero flags slot, and arg pairing.
        assert!(validate_request([SPAWN_RBUS, 10, 4096, 0, 20, 64, 0, 0]));
        assert!(validate_request([SPAWN_RBUS, 10, 4096, 0, 0, 0, 0, 0]));
        assert!(!validate_request([SPAWN_RBUS, 0, 4096, 0, 0, 0, 0, 0]));
        assert!(!validate_request([SPAWN_RBUS, 10, 4096, 1, 0, 0, 0, 0]));
        assert!(!validate_request([SPAWN_RBUS, 10, 4096, 0, 20, 0, 0, 0]));
        assert!(!validate_request([SPAWN_RBUS, 10, 4096, 0, 0, 0, 1, 0]));

        // START_WAIT validates child_pid, FOREGROUND/CONSOLE flags, and zero trailing words.
        assert!(validate_request([
            START_WAIT,
            9,
            EXEC_FLAG_FOREGROUND | EXEC_FLAG_CONSOLE,
            0,
            0,
            0,
            0,
            0
        ]));
        assert!(validate_request([START_WAIT, 9, 0, 0, 0, 0, 0, 0]));
        assert!(!validate_request([
            START_WAIT,
            0,
            EXEC_FLAG_FOREGROUND,
            0,
            0,
            0,
            0,
            0
        ]));
        assert!(!validate_request([
            START_WAIT,
            9,
            EXEC_FLAG_CONSOLE,
            0,
            0,
            0,
            0,
            0
        ]));
        assert!(!validate_request([
            START_WAIT,
            9,
            EXEC_FLAG_VFS,
            0,
            0,
            0,
            0,
            0
        ]));
        assert!(!validate_request([
            START_WAIT,
            9,
            EXEC_FLAG_RBUS,
            0,
            0,
            0,
            0,
            0
        ]));
        assert!(!validate_request([
            START_WAIT,
            9,
            EXEC_FLAG_FOREGROUND,
            1,
            0,
            0,
            0,
            0
        ]));
    }
}
