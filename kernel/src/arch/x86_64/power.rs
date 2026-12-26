// SPDX-License-Identifier: Apache-2.0
//! Real x86-64 ACPI S5 soft power-off, ACPI / 8042 hardware reset, and live
//! ACPI/CPU-DTS power & thermal telemetry.
//!
//! Consumes validated [`AcpiPowerInfo`] and [`AcpiPlatformTelemetry`] extracted
//! by the pure ACPI parser at boot. All port I/O and CPUID/MSR access lives inside
//! this narrow Ring-0 boundary.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU64, Ordering};
use rustic_kernel::acpi::{
    AcpiPlatformTelemetry, AcpiPowerInfo, EcBatteryMap, EcPortIo, NOMINAL_ACPI_TEMP_DECI_C,
    PM1_CNT_SLP_EN, read_ec_live_snapshot,
};

use super::{halt, io};

const QEMU_Q35_PM1A_FALLBACK: u16 = 0x0604;
const KBD_CTRL_CMD_PORT: u16 = 0x0064;
const KBD_CMD_RESET_CPU: u8 = 0xfe;

/// Intel Digital Thermal Sensor MSRs (read strictly when `CPUID.06H.EAX[0] == 1`).
const IA32_THERM_STATUS_MSR: u32 = 0x019c;
const IA32_TEMPERATURE_TARGET_MSR: u32 = 0x01a2;

static PM1A_CNT_PORT: AtomicU16 = AtomicU16::new(0);
static PM1B_CNT_PORT: AtomicU16 = AtomicU16::new(0);
static PM1A_S5_CMD: AtomicU16 = AtomicU16::new(0);
static PM1B_S5_CMD: AtomicU16 = AtomicU16::new(0);
static HAS_S5: AtomicBool = AtomicBool::new(false);
static RESET_IO_PORT: AtomicU16 = AtomicU16::new(0);
static RESET_VALUE: AtomicU8 = AtomicU8::new(0);

// Packed boot-time ACPI power/thermal discovery snapshot (immutable after boot).
static TELEMETRY_META: AtomicU64 = AtomicU64::new(0);
static TELEMETRY_COUNTS: AtomicU64 = AtomicU64::new(0);
static TELEMETRY_PORTS: AtomicU64 = AtomicU64::new(0);
static TELEMETRY_EC_MAP: AtomicU64 = AtomicU64::new(0);

const fn pack_opt_u8(val: Option<u8>, shift: u32) -> u64 {
    match val {
        Some(v) => ((1u64 << 8) | (v as u64)) << shift,
        None => 0,
    }
}

const fn unpack_opt_u8(packed: u64, shift: u32) -> Option<u8> {
    let field = (packed >> shift) & 0x1FF;
    if (field & (1 << 8)) != 0 {
        Some((field & 0xFF) as u8)
    } else {
        None
    }
}

const fn pack_ec_map(map: EcBatteryMap) -> u64 {
    pack_opt_u8(map.rem_cap_off, 0)
        | pack_opt_u8(map.full_cap_off, 9)
        | pack_opt_u8(map.state_off, 18)
        | pack_opt_u8(map.ac_off, 27)
        | pack_opt_u8(map.backlight_off, 36)
        | ((map.has_acpi_backlight as u64) << 45)
}

const fn unpack_ec_map(packed: u64) -> EcBatteryMap {
    EcBatteryMap {
        rem_cap_off: unpack_opt_u8(packed, 0),
        full_cap_off: unpack_opt_u8(packed, 9),
        state_off: unpack_opt_u8(packed, 18),
        ac_off: unpack_opt_u8(packed, 27),
        backlight_off: unpack_opt_u8(packed, 36),
        has_acpi_backlight: ((packed >> 45) & 1) != 0,
    }
}

struct Ring0EcIo;

impl EcPortIo for Ring0EcIo {
    fn in8(&mut self, port: u16) -> u8 {
        // SAFETY: Invoked exclusively in Ring-0 using EC I/O ports parsed from the
        // checksum-validated ACPI `ECDT` table.
        unsafe { io::read_u8(port) }
    }

    fn out8(&mut self, port: u16, val: u8) {
        // SAFETY: Invoked exclusively in Ring-0 using EC I/O ports parsed from the
        // checksum-validated ACPI `ECDT` table.
        unsafe { io::write_u8(port, val) }
    }
}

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

/// Records the validated ACPI FADT/ECDT/DSDT/SSDT power and thermal discovery snapshot.
pub(crate) fn initialize_telemetry(t: AcpiPlatformTelemetry) {
    let meta = u64::from(t.fadt_present)
        | (u64::from(t.has_s5) << 1)
        | (u64::from(t.has_reset) << 2)
        | (u64::from(t.pm_profile) << 8);
    let counts = u64::from(t.ac_adapters)
        | (u64::from(t.batteries) << 8)
        | (u64::from(t.thermal_zones) << 16)
        | (u64::from(t.embedded_controllers) << 24);
    let ports = u64::from(t.pm1a_cnt_blk)
        | (u64::from(t.ec_cmd_port) << 16)
        | (u64::from(t.ec_data_port) << 32);
    TELEMETRY_COUNTS.store(counts, Ordering::Relaxed);
    TELEMETRY_PORTS.store(ports, Ordering::Relaxed);
    TELEMETRY_EC_MAP.store(pack_ec_map(t.ec_map), Ordering::Relaxed);
    TELEMETRY_META.store(meta, Ordering::Release);
}

fn load_telemetry() -> AcpiPlatformTelemetry {
    let meta = TELEMETRY_META.load(Ordering::Acquire);
    let counts = TELEMETRY_COUNTS.load(Ordering::Relaxed);
    let ports = TELEMETRY_PORTS.load(Ordering::Relaxed);
    let ec_map = unpack_ec_map(TELEMETRY_EC_MAP.load(Ordering::Relaxed));
    AcpiPlatformTelemetry {
        fadt_present: (meta & 1) != 0,
        has_s5: (meta & (1 << 1)) != 0,
        has_reset: (meta & (1 << 2)) != 0,
        pm_profile: ((meta >> 8) & 0xFF) as u8,
        ac_adapters: (counts & 0xFF) as u8,
        batteries: ((counts >> 8) & 0xFF) as u8,
        thermal_zones: ((counts >> 16) & 0xFF) as u8,
        embedded_controllers: ((counts >> 24) & 0xFF) as u8,
        pm1a_cnt_blk: (ports & 0xFFFF) as u16,
        ec_cmd_port: ((ports >> 16) & 0xFFFF) as u16,
        ec_data_port: ((ports >> 32) & 0xFFFF) as u16,
        ec_map,
    }
}

/// Reads the live CPU package temperature in tenths of °C via Intel Digital Thermal Sensor
/// (`CPUID.06H.EAX[0] == 1` + `IA32_THERM_STATUS` / `IA32_TEMPERATURE_TARGET`).
/// Returns `None` without touching any MSR when DTS is unsupported (e.g. QEMU/KVM guests).
fn read_cpu_dts_temp() -> Option<(u16, u8)> {
    let leaf0 = core::arch::x86_64::__cpuid(0);
    let is_intel = leaf0.ebx == u32::from_le_bytes(*b"Genu")
        && leaf0.edx == u32::from_le_bytes(*b"ineI")
        && leaf0.ecx == u32::from_le_bytes(*b"ntel");
    if !is_intel || leaf0.eax < 6 {
        return None;
    }
    let leaf6 = core::arch::x86_64::__cpuid(6);
    if (leaf6.eax & 1) == 0 {
        return None;
    }
    let therm_status = read_msr(IA32_THERM_STATUS_MSR);
    // Bit 31: Reading Valid. Bits 22:16: Digital Readout (degrees below TjMax).
    if (therm_status & (1 << 31)) == 0 {
        return None;
    }
    let readout = ((therm_status >> 16) & 0x7f) as u8;
    let target = read_msr(IA32_TEMPERATURE_TARGET_MSR);
    let raw_tj_max = ((target >> 16) & 0xff) as u8;
    let tj_max = if (60..=115).contains(&raw_tj_max) {
        raw_tj_max
    } else {
        100
    };
    let temp_c = tj_max.saturating_sub(readout).min(125);
    Some((u16::from(temp_c) * 10, tj_max))
}

#[inline]
fn read_msr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: Called exclusively in Ring-0 after verifying Intel vendor and `CPUID.06H.EAX[0] == 1`
    // for the architectural Intel Digital Thermal Sensor MSRs `0x19C` and `0x1A2`.
    unsafe {
        core::arch::asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    (u64::from(hi) << 32) | u64::from(lo)
}

/// Returns the 8-word `runtime::POWER_INFO` control snapshot for `supervisor`.
pub(crate) fn power_info_words() -> [u64; 8] {
    let telemetry = load_telemetry();
    let ec_live = if telemetry.ec_cmd_port != 0
        && telemetry.ec_data_port != 0
        && (telemetry.ec_map.has_battery_fields()
            || telemetry.ec_map.ac_off.is_some()
            || telemetry.ec_map.backlight_off.is_some())
    {
        let mut ec_io = Ring0EcIo;
        read_ec_live_snapshot(
            &mut ec_io,
            telemetry.ec_cmd_port,
            telemetry.ec_data_port,
            telemetry.ec_map,
            telemetry.default_ac_online(),
        )
    } else {
        None
    };
    if let Some((deci_c, tj_max)) = read_cpu_dts_temp() {
        telemetry.pack_abi_words_with_ec(deci_c, true, tj_max, ec_live)
    } else {
        telemetry.pack_abi_words_with_ec(NOMINAL_ACPI_TEMP_DECI_C, false, 100, ec_live)
    }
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
