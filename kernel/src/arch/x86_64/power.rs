// SPDX-License-Identifier: Apache-2.0
//! Real x86-64 ACPI S5 soft power-off and ACPI / 8042 hardware reset.
//!
//! Consumes the validated [`AcpiPowerInfo`] extracted by the pure ACPI
//! `FADT`/`DSDT` parser at boot. All port I/O lives inside this narrow Ring-0
//! boundary.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, Ordering};
use rustic_kernel::acpi::{AcpiPowerInfo, PM1_CNT_SLP_EN};

use super::{halt, io};

const QEMU_Q35_PM1A_FALLBACK: u16 = 0x0604;
const KBD_CTRL_CMD_PORT: u16 = 0x0064;
const KBD_CMD_RESET_CPU: u8 = 0xfe;

static PM1A_CNT_PORT: AtomicU16 = AtomicU16::new(0);
static PM1B_CNT_PORT: AtomicU16 = AtomicU16::new(0);
static PM1A_S5_CMD: AtomicU16 = AtomicU16::new(0);
static PM1B_S5_CMD: AtomicU16 = AtomicU16::new(0);
static HAS_S5: AtomicBool = AtomicBool::new(false);
static RESET_IO_PORT: AtomicU16 = AtomicU16::new(0);
static RESET_VALUE: AtomicU8 = AtomicU8::new(0);

/// Records the validated ACPI FADT + DSDT `\_S5` power configuration discovered at boot.
pub(crate) fn initialize(info: AcpiPowerInfo) {
    PM1A_CNT_PORT.store(info.pm1a_cnt_blk, Ordering::Relaxed);
    PM1B_CNT_PORT.store(info.pm1b_cnt_blk.unwrap_or(0), Ordering::Relaxed);
    if let Some(cmd_a) = info.pm1a_s5_command() {
        PM1A_S5_CMD.store(cmd_a, Ordering::Relaxed);
        PM1B_S5_CMD.store(info.pm1b_s5_command().unwrap_or(0), Ordering::Relaxed);
        HAS_S5.store(true, Ordering::Release);
    } else {
        PM1A_S5_CMD.store(0, Ordering::Relaxed);
        PM1B_S5_CMD.store(0, Ordering::Relaxed);
        HAS_S5.store(false, Ordering::Release);
    }
    RESET_IO_PORT.store(info.reset_io_port.unwrap_or(0), Ordering::Relaxed);
    RESET_VALUE.store(info.reset_value, Ordering::Relaxed);
}

/// Returns `(pm1a_cnt_port, has_s5, has_acpi_reset)` for boot/runtime diagnostics.
pub(crate) fn status() -> (u16, bool, bool) {
    let pm1a = PM1A_CNT_PORT.load(Ordering::Acquire);
    let has_s5 = HAS_S5.load(Ordering::Acquire);
    let has_reset = RESET_IO_PORT.load(Ordering::Acquire) != 0;
    (pm1a, has_s5, has_reset)
}

/// Triggers an ACPI S5 soft power-off using the parsed FADT `PM1a_CNT_BLK` and
/// DSDT `\_S5` sleep type, falling back to halt if firmware does not cut power.
pub(crate) fn power_off() -> ! {
    // SAFETY: Ring-0 terminal shutdown path; mask interrupts before issuing
    // hardware power-state transitions.
    unsafe {
        core::arch::asm!("cli", options(nomem, nostack));
    }
    let pm1a = PM1A_CNT_PORT.load(Ordering::Acquire);
    let pm1b = PM1B_CNT_PORT.load(Ordering::Acquire);
    if HAS_S5.load(Ordering::Acquire) && pm1a != 0 {
        let cmd_a = PM1A_S5_CMD.load(Ordering::Acquire);
        let cmd_b = PM1B_S5_CMD.load(Ordering::Acquire);
        // SAFETY: `pm1a` (and optional `pm1b`) came from the checksum-validated
        // ACPI FADT table and this is the terminal Ring-0 power-off path.
        unsafe {
            io::write_u16(pm1a, cmd_a);
            if pm1b != 0 && cmd_b != 0 {
                io::write_u16(pm1b, cmd_b);
            }
        }
    }
    // Fallback for QEMU Q35 virtual hardware if firmware lacked DSDT `_S5_`.
    // SAFETY: Terminal Ring-0 fallback on Q35 PM1a control port `0x604`.
    unsafe {
        io::write_u16(QEMU_Q35_PM1A_FALLBACK, PM1_CNT_SLP_EN);
    }
    halt()
}

/// Triggers a hardware system reset via ACPI `FADT.RESET_REG` (System I/O),
/// falling back to the legacy 8042 keyboard controller reset pulse (`0x64 <- 0xFE`).
pub(crate) fn reboot() -> ! {
    // SAFETY: Ring-0 terminal reboot path; disable interrupts before resetting CPU.
    unsafe {
        core::arch::asm!("cli", options(nomem, nostack));
    }
    let reset_port = RESET_IO_PORT.load(Ordering::Acquire);
    if reset_port != 0 {
        let value = RESET_VALUE.load(Ordering::Acquire);
        // SAFETY: `reset_port` and `value` came from the checksum-validated ACPI
        // FADT `RESET_REG` GAS (System I/O space) on the terminal Ring-0 reboot path.
        unsafe {
            io::write_u8(reset_port, value);
        }
    }
    // Fallback: pulse CPU reset line via legacy 8042 keyboard controller command port.
    // SAFETY: Standard x86 legacy 8042 reset command on terminal Ring-0 path.
    unsafe {
        for _ in 0..100_000 {
            if io::read_u8(KBD_CTRL_CMD_PORT) & 0x02 == 0 {
                break;
            }
        }
        io::write_u8(KBD_CTRL_CMD_PORT, KBD_CMD_RESET_CPU);
    }
    halt()
}
