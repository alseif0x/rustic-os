// SPDX-License-Identifier: Apache-2.0
//! x86_64 PC/AT CMOS/MC146818 Real-Time Clock reader (`0x70`/`0x71`).
//!
//! Reads the hardware RTC once at boot under `IF=0` using a tear-free double-read
//! loop while waiting for the Update-In-Progress (UIP) bit to clear, then anchors
//! UTC wall-clock nanoseconds to the kernel's monotonic clock.

use super::{apic, interrupts::Mask, io};
use core::sync::atomic::{AtomicU64, Ordering};
use rustic_kernel::time::rtc::{RtcRaw, datetime_to_unix_secs, decode_rtc_registers};

const CMOS_ADDR_PORT: u16 = 0x70;
const CMOS_DATA_PORT: u16 = 0x71;

const REG_SECONDS: u8 = 0x00;
const REG_MINUTES: u8 = 0x02;
const REG_HOURS: u8 = 0x04;
const REG_DAY: u8 = 0x07;
const REG_MONTH: u8 = 0x08;
const REG_YEAR: u8 = 0x09;
const REG_STATUS_A: u8 = 0x0a;
const REG_STATUS_B: u8 = 0x0b;
const REG_CENTURY: u8 = 0x32;

const STATUS_A_UIP: u8 = 0x80;
const MAX_UIP_SPINS: usize = 100_000;
const MAX_CONSISTENT_ATTEMPTS: usize = 16;

static WALL_ANCHOR_NS: AtomicU64 = AtomicU64::new(0);
static WALL_ANCHOR_MONO_NS: AtomicU64 = AtomicU64::new(0);

/// Read one CMOS register `reg` (`0x00..=0x7f`) keeping NMI enabled (bit 7 = 0).
///
/// # Safety
/// Caller runs at ring 0 with `IF=0` and exclusively owns ports `0x70`/`0x71`.
unsafe fn read_cmos(reg: u8) -> u8 {
    // SAFETY: Caller guarantees ring 0, IF=0, and exclusive ownership of PC/AT CMOS ports.
    unsafe {
        io::write_u8(CMOS_ADDR_PORT, reg & 0x7f);
        io::read_u8(CMOS_DATA_PORT)
    }
}

/// Wait briefly for the RTC Update-In-Progress flag to drop.
///
/// # Safety
/// Same ring-0 / `IF=0` / CMOS port ownership invariant as [`read_cmos`].
unsafe fn wait_uip_clear() {
    for _ in 0..MAX_UIP_SPINS {
        // SAFETY: Caller upholds `read_cmos` safety contract.
        if unsafe { read_cmos(REG_STATUS_A) } & STATUS_A_UIP == 0 {
            return;
        }
        core::hint::spin_loop();
    }
}

/// Snapshot all calendar registers once.
///
/// # Safety
/// Same ring-0 / `IF=0` / CMOS port ownership invariant as [`read_cmos`].
unsafe fn read_raw_snapshot() -> RtcRaw {
    // SAFETY: Caller upholds `read_cmos` safety contract across every register read.
    unsafe {
        wait_uip_clear();
        RtcRaw {
            seconds: read_cmos(REG_SECONDS),
            minutes: read_cmos(REG_MINUTES),
            hours: read_cmos(REG_HOURS),
            day: read_cmos(REG_DAY),
            month: read_cmos(REG_MONTH),
            year: read_cmos(REG_YEAR),
            century: read_cmos(REG_CENTURY),
            status_b: read_cmos(REG_STATUS_B),
        }
    }
}

/// Sample the hardware CMOS RTC and return UTC seconds since the Unix epoch, if valid.
pub(crate) fn sample_unix_secs() -> Option<u64> {
    let raw = {
        let _guard = Mask::acquire();
        // SAFETY: Ring 0 with `IF=0` held by `Mask`; single-BSP boot reader owns CMOS ports.
        let mut prev = unsafe { read_raw_snapshot() };
        let mut stable = prev;
        for _ in 0..MAX_CONSISTENT_ATTEMPTS {
            // SAFETY: Same exclusive CMOS port contract under `Mask`.
            let next = unsafe { read_raw_snapshot() };
            if next == prev {
                stable = next;
                break;
            }
            prev = next;
            stable = next;
        }
        stable
    };
    let dt = decode_rtc_registers(raw)?;
    datetime_to_unix_secs(dt)
}

/// Initialize the kernel's UTC wall-clock anchor from the hardware CMOS RTC.
///
/// Safe to invoke once at boot after interrupts/PIT are configured. Returns the
/// decoded Unix epoch seconds when the hardware RTC reported a valid date.
pub(crate) fn initialize() -> Option<u64> {
    let secs = sample_unix_secs()?;
    let wall_ns = secs.saturating_mul(rustic_abi::time::NANOS_PER_SEC);
    let mono_ns = apic::monotonic_ns();
    WALL_ANCHOR_MONO_NS.store(mono_ns, Ordering::Release);
    WALL_ANCHOR_NS.store(wall_ns, Ordering::Release);
    Some(secs)
}

/// Return current UTC wall-clock nanoseconds since `1970-01-01T00:00:00Z`
/// (`0` if the hardware RTC was unavailable or invalid).
pub(crate) fn wall_ns() -> u64 {
    let anchor = WALL_ANCHOR_NS.load(Ordering::Acquire);
    if anchor == 0 {
        return 0;
    }
    let anchor_mono = WALL_ANCHOR_MONO_NS.load(Ordering::Acquire);
    let elapsed = apic::monotonic_ns().saturating_sub(anchor_mono);
    anchor.saturating_add(elapsed)
}
