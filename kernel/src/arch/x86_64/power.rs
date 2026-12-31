// SPDX-License-Identifier: Apache-2.0
//! Real x86-64 ACPI S5 soft power-off, ACPI / 8042 hardware reset, and live
//! ACPI/CPU-DTS power & thermal telemetry.
//!
//! Consumes validated [`AcpiPowerInfo`] and [`AcpiPlatformTelemetry`] extracted
//! by the pure ACPI parser at boot. All port I/O and CPUID/MSR access lives inside
//! this narrow Ring-0 boundary.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering};
use rustic_kernel::acpi::{
    AcpiPlatformTelemetry, AcpiPowerInfo, EC_CACHE_DROP_TIMEOUTS, EcBatteryMap, EcLiveSnapshot,
    EcPortIo, NOMINAL_ACPI_TEMP_DECI_C, PM1_CNT_SLP_EN, POWER_MODE_BALANCED,
    POWER_MODE_PERFORMANCE, POWER_MODE_POWERSAVE, ec_backoff_ticks, ec_write_byte,
    read_ec_live_snapshot_checked,
};

use super::{halt, interrupts, io};

const QEMU_Q35_PM1A_FALLBACK: u16 = 0x0604;
const KBD_CTRL_CMD_PORT: u16 = 0x0064;
const KBD_CMD_RESET_CPU: u8 = 0xfe;

/// Intel Digital Thermal Sensor MSRs (read strictly when `CPUID.06H.EAX[0] == 1`).
const IA32_THERM_STATUS_MSR: u32 = 0x019c;
const IA32_TEMPERATURE_TARGET_MSR: u32 = 0x01a2;

/// Intel Hardware P-States (HWP) MSRs (accessed strictly when `CPUID.06H.EAX[7] == 1`).
const IA32_PM_ENABLE_MSR: u32 = 0x0770;
const IA32_HWP_CAPABILITIES_MSR: u32 = 0x0771;
const IA32_HWP_REQUEST_MSR: u32 = 0x0774;

static PM1A_CNT_PORT: AtomicU16 = AtomicU16::new(0);
static PM1B_CNT_PORT: AtomicU16 = AtomicU16::new(0);
static PM1A_S5_CMD: AtomicU16 = AtomicU16::new(0);
static PM1B_S5_CMD: AtomicU16 = AtomicU16::new(0);
static HAS_S5: AtomicBool = AtomicBool::new(false);
static PM1A_S3_CMD: AtomicU16 = AtomicU16::new(0);
static PM1B_S3_CMD: AtomicU16 = AtomicU16::new(0);
static HAS_S3: AtomicBool = AtomicBool::new(false);
static S3_SLP_TYPA: AtomicU8 = AtomicU8::new(0);
static AML_OBJECTS: AtomicU16 = AtomicU16::new(0);
static HWP_SUPPORTED: AtomicBool = AtomicBool::new(false);
static POWER_MODE: AtomicU8 = AtomicU8::new(POWER_MODE_BALANCED);
static BACKLIGHT_PCT: AtomicU8 = AtomicU8::new(100);
static RESET_IO_PORT: AtomicU16 = AtomicU16::new(0);
static RESET_VALUE: AtomicU8 = AtomicU8::new(0);

// Packed boot-time ACPI power/thermal discovery snapshot (immutable after boot).
static TELEMETRY_META: AtomicU64 = AtomicU64::new(0);
static TELEMETRY_COUNTS: AtomicU64 = AtomicU64::new(0);
static TELEMETRY_PORTS: AtomicU64 = AtomicU64::new(0);
static TELEMETRY_EC_MAP: AtomicU64 = AtomicU64::new(0);

// Lightweight non-IRQ-masking serializer & timeout-backoff cache for ACPI EC port I/O
// (`0x66`/`0x62`) and Intel HWP MSR updates. Interrupts remain enabled (`IF=1`) while
// polling the EC so timer ticks, TLB shootdowns, and all sibling CPUs stay responsive.
static EC_LOCK: AtomicBool = AtomicBool::new(false);
static HWP_LOCK: AtomicBool = AtomicBool::new(false);
static EC_CACHED_SNAPSHOT: AtomicU64 = AtomicU64::new(0);
static EC_CONSECUTIVE_TIMEOUTS: AtomicU32 = AtomicU32::new(0);
static EC_BACKOFF_UNTIL_TICK: AtomicU64 = AtomicU64::new(0);

struct AtomicFlagGuard<'a> {
    flag: &'a AtomicBool,
}

impl<'a> AtomicFlagGuard<'a> {
    fn try_acquire(flag: &'a AtomicBool) -> Option<Self> {
        flag.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()
            .map(|_| Self { flag })
    }

    fn acquire_spinning(flag: &'a AtomicBool) -> Self {
        while flag
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        Self { flag }
    }
}

impl Drop for AtomicFlagGuard<'_> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

fn pack_ec_snapshot(snap: Option<EcLiveSnapshot>) -> u64 {
    match snap {
        Some(s) => {
            1u64 | (u64::from(s.ac_online) << 1)
                | (u64::from(s.charging) << 2)
                | (u64::from(s.discharging) << 3)
                | (u64::from(s.from_ec) << 4)
                | (u64::from(s.battery_pct) << 8)
                | (u64::from(s.backlight_pct) << 16)
        }
        None => 0,
    }
}

const fn unpack_ec_snapshot(packed: u64) -> Option<EcLiveSnapshot> {
    if (packed & 1) == 0 {
        return None;
    }
    Some(EcLiveSnapshot {
        ac_online: ((packed >> 1) & 1) != 0,
        charging: ((packed >> 2) & 1) != 0,
        discharging: ((packed >> 3) & 1) != 0,
        from_ec: ((packed >> 4) & 1) != 0,
        battery_pct: ((packed >> 8) & 0xFF) as u8,
        backlight_pct: ((packed >> 16) & 0xFF) as u8,
    })
}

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

/// Records the validated ACPI FADT + DSDT `\_S5`/`\_S3` power configuration discovered at boot.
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
    if let Some(cmd_a) = info.pm1a_s3_command() {
        PM1A_S3_CMD.store(cmd_a, Ordering::Relaxed);
        PM1B_S3_CMD.store(info.pm1b_s3_command().unwrap_or(0), Ordering::Relaxed);
        S3_SLP_TYPA.store(info.s3.map_or(0, |s| s.slp_typa & 0x07), Ordering::Relaxed);
        HAS_S3.store(true, Ordering::Release);
    } else {
        PM1A_S3_CMD.store(0, Ordering::Relaxed);
        PM1B_S3_CMD.store(0, Ordering::Relaxed);
        S3_SLP_TYPA.store(0, Ordering::Relaxed);
        HAS_S3.store(false, Ordering::Release);
    }
    let hwp = detect_hwp();
    HWP_SUPPORTED.store(hwp, Ordering::Release);
    if hwp {
        let _ = set_power_mode(POWER_MODE_BALANCED);
    }
    RESET_IO_PORT.store(info.reset_io_port.unwrap_or(0), Ordering::Relaxed);
    RESET_VALUE.store(info.reset_value, Ordering::Relaxed);
}

/// Records the validated ACPI FADT/ECDT/DSDT/SSDT power and thermal discovery snapshot.
pub(crate) fn initialize_telemetry(t: AcpiPlatformTelemetry) {
    let meta = u64::from(t.fadt_present)
        | (u64::from(t.has_s5) << 1)
        | (u64::from(t.has_reset) << 2)
        | (u64::from(t.has_s3) << 3)
        | (u64::from(t.pm_profile) << 8)
        | (u64::from(t.s3_slp_typa) << 16);
    let counts = u64::from(t.ac_adapters)
        | (u64::from(t.batteries) << 8)
        | (u64::from(t.thermal_zones) << 16)
        | (u64::from(t.embedded_controllers) << 24);
    let ports = u64::from(t.pm1a_cnt_blk)
        | (u64::from(t.ec_cmd_port) << 16)
        | (u64::from(t.ec_data_port) << 32);
    AML_OBJECTS.store(t.aml_objects, Ordering::Relaxed);
    let hwp = detect_hwp();
    HWP_SUPPORTED.store(hwp, Ordering::Release);
    if hwp {
        let _ = set_power_mode(POWER_MODE_BALANCED);
    }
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
    let meta_has_s3 = (meta & (1 << 3)) != 0;
    let has_s3 = meta_has_s3 || HAS_S3.load(Ordering::Acquire);
    let s3_slp_typa = if meta_has_s3 {
        ((meta >> 16) & 0xFF) as u8
    } else {
        S3_SLP_TYPA.load(Ordering::Acquire)
    };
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
        has_s3,
        s3_slp_typa,
        aml_objects: AML_OBJECTS.load(Ordering::Acquire),
        hwp_supported: HWP_SUPPORTED.load(Ordering::Acquire),
        power_mode: POWER_MODE.load(Ordering::Acquire),
    }
}

/// Checks whether the CPU strictly advertises Intel Hardware P-States (`GenuineIntel` +
/// `CPUID.06H.EAX[7] == 1`). Never touches HWP MSRs when unsupported.
pub(crate) fn detect_hwp() -> bool {
    let leaf0 = core::arch::x86_64::__cpuid(0);
    let is_intel = leaf0.ebx == u32::from_le_bytes(*b"Genu")
        && leaf0.edx == u32::from_le_bytes(*b"ineI")
        && leaf0.ecx == u32::from_le_bytes(*b"ntel");
    if !is_intel || leaf0.eax < 6 {
        return false;
    }
    let leaf6 = core::arch::x86_64::__cpuid(6);
    (leaf6.eax & (1 << 7)) != 0
}

/// Updates the active power scaling profile (`0 = balanced`, `1 = powersave`, `2 = performance`).
/// Programs `IA32_PM_ENABLE` (`0x770`) and `IA32_HWP_REQUEST` (`0x774`) EPP byte strictly when
/// Intel HWP (`CPUID.06H.EAX[7] == 1`) is supported.
#[allow(dead_code)] // Wired via `runtime::POWER_CONTROL`.
pub(crate) fn set_power_mode(mode: u8) -> Option<(u8, bool)> {
    let epp: u8 = match mode {
        POWER_MODE_BALANCED => 0x80,
        POWER_MODE_POWERSAVE => 0xC0,
        POWER_MODE_PERFORMANCE => 0x20,
        _ => return None,
    };
    let _hwp_guard = AtomicFlagGuard::acquire_spinning(&HWP_LOCK);
    POWER_MODE.store(mode, Ordering::Release);
    let hwp = HWP_SUPPORTED.load(Ordering::Acquire) && detect_hwp();
    if hwp {
        // SAFETY: Ring-0 path strictly gated by `detect_hwp()` confirming Intel vendor and
        // `CPUID.06H.EAX[7] == 1` before touching `IA32_PM_ENABLE`, `IA32_HWP_CAPABILITIES`,
        // or `IA32_HWP_REQUEST`.
        unsafe {
            let pm_enable = read_msr(IA32_PM_ENABLE_MSR);
            if (pm_enable & 1) == 0 {
                write_msr(IA32_PM_ENABLE_MSR, pm_enable | 1);
            }
            let mut req = read_msr(IA32_HWP_REQUEST_MSR);
            if (req & 0xFFFF) == 0 {
                let caps = read_msr(IA32_HWP_CAPABILITIES_MSR);
                let lowest = (caps >> 24) & 0xFF;
                let highest = caps & 0xFF;
                req |= lowest | (highest << 8);
            }
            req = (req & !(0xFFu64 << 24)) | (u64::from(epp) << 24);
            write_msr(IA32_HWP_REQUEST_MSR, req);
        }
        Some((mode, true))
    } else {
        Some((mode, false))
    }
}

/// Returns `(has_s3, pm1a_cnt_port, s3_slp_typa, pm1a_s3_cmd)`.
#[allow(dead_code)] // Wired via boot/runtime diagnostics and `POWER_CONTROL`.
pub(crate) fn s3_status() -> (bool, u16, u8, u16) {
    (
        HAS_S3.load(Ordering::Acquire),
        PM1A_CNT_PORT.load(Ordering::Acquire),
        S3_SLP_TYPA.load(Ordering::Acquire),
        PM1A_S3_CMD.load(Ordering::Acquire),
    )
}

/// Returns the number of AML namespace objects discovered during ACPI DSDT/SSDT parsing.
#[allow(dead_code)] // Wired via boot/runtime diagnostics and `POWER_CONTROL`.
pub(crate) fn aml_object_count() -> u16 {
    AML_OBJECTS.load(Ordering::Acquire)
}

/// Returns `true` when Intel HWP (`CPUID.06H.EAX[7] == 1`) is supported by the host CPU.
#[allow(dead_code)] // Wired via boot/runtime diagnostics and `POWER_CONTROL`.
pub(crate) fn hwp_supported() -> bool {
    HWP_SUPPORTED.load(Ordering::Acquire)
}

/// Updates display panel brightness (`15..=100%`). Persists the level in [`BACKLIGHT_PCT`]
/// and writes to ACPI Embedded Controller RAM whenever DSDT/SSDT exposed a valid backlight field.
#[allow(dead_code)] // Wired via `runtime::POWER_CONTROL` sub-op 3.
pub(crate) fn set_backlight_pct(pct: u8) -> Option<(u8, bool, bool)> {
    if !(15..=100).contains(&pct) {
        return None;
    }
    BACKLIGHT_PCT.store(pct, Ordering::Release);
    let telemetry = load_telemetry();
    let has_acpi = telemetry.ec_map.has_acpi_backlight || telemetry.ec_map.backlight_off.is_some();
    let mut ec_written = false;
    if let Some(off) = telemetry.ec_map.backlight_off
        && telemetry.ec_cmd_port != 0
        && telemetry.ec_data_port != 0
        && let Some(_ec_guard) = AtomicFlagGuard::try_acquire(&EC_LOCK)
    {
        let mut ec_io = Ring0EcIo;
        ec_written = ec_write_byte(
            &mut ec_io,
            telemetry.ec_cmd_port,
            telemetry.ec_data_port,
            off,
            pct,
        );
    }
    Some((pct, ec_written, has_acpi))
}

/// Handles `runtime::POWER_CONTROL` sub-operations:
/// - `0`: query `[mode, hwp, has_s3, pm1a, s3_slp_typa, aml_objs, backlight_pct, 0]`
/// - `1`: set power mode (`arg` in `0..=2`), returning `[applied_mode, hwp_applied, hwp, 0, 0, 0, 0, 0]`
/// - `2`: honest S3 readiness dry-run `[ready, pm1a, s3_slp_typa, s3_cmd, aml_objs, 0, 0, 0]`
/// - `3`: set panel backlight percentage (`arg` in `15..=100`), returning `[applied_pct, ec_written, has_acpi_backlight, 0, 0, 0, 0, 0]`
#[allow(dead_code)] // Wired via `runtime::POWER_CONTROL` in `control.rs`.
pub(crate) fn power_control_words(subop: u64, arg: u64) -> Option<[u64; 8]> {
    match subop {
        0 => {
            let mode = u64::from(POWER_MODE.load(Ordering::Acquire));
            let hwp = hwp_supported();
            let (has_s3, pm1a, slp_typa, _) = s3_status();
            let aml_objs = u64::from(aml_object_count());
            let bl = u64::from(BACKLIGHT_PCT.load(Ordering::Acquire));
            Some([
                mode,
                u64::from(hwp),
                u64::from(has_s3),
                u64::from(pm1a),
                u64::from(slp_typa),
                aml_objs,
                bl,
                0,
            ])
        }
        1 => {
            let mode = u8::try_from(arg).ok()?;
            let (applied_mode, hwp_applied) = set_power_mode(mode)?;
            let hwp = hwp_supported();
            Some([
                u64::from(applied_mode),
                u64::from(hwp_applied),
                u64::from(hwp),
                0,
                0,
                0,
                0,
                0,
            ])
        }
        2 => {
            let (has_s3, pm1a, slp_typa, s3_cmd) = s3_status();
            let ready = has_s3 && pm1a != 0;
            let aml_objs = u64::from(aml_object_count());
            Some([
                u64::from(ready),
                u64::from(pm1a),
                u64::from(slp_typa),
                u64::from(s3_cmd),
                aml_objs,
                0,
                0,
                0,
            ])
        }
        3 => {
            let pct = u8::try_from(arg).ok()?;
            let (applied, ec_written, has_acpi) = set_backlight_pct(pct)?;
            Some([
                u64::from(applied),
                u64::from(ec_written),
                u64::from(has_acpi),
                0,
                0,
                0,
                0,
                0,
            ])
        }
        _ => None,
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
    // SAFETY: Intel vendor and `CPUID.06H.EAX[0] == 1` verified above for architectural
    // Intel Digital Thermal Sensor MSRs `0x19C` and `0x1A2`.
    let therm_status = unsafe { read_msr(IA32_THERM_STATUS_MSR) };
    // Bit 31: Reading Valid. Bits 22:16: Digital Readout (degrees below TjMax).
    if (therm_status & (1 << 31)) == 0 {
        return None;
    }
    let readout = ((therm_status >> 16) & 0x7f) as u8;
    // SAFETY: Intel vendor and `CPUID.06H.EAX[0] == 1` verified above.
    let target = unsafe { read_msr(IA32_TEMPERATURE_TARGET_MSR) };
    let raw_tj_max = ((target >> 16) & 0xff) as u8;
    let tj_max = if (60..=115).contains(&raw_tj_max) {
        raw_tj_max
    } else {
        100
    };
    let temp_c = tj_max.saturating_sub(readout).min(125);
    Some((u16::from(temp_c) * 10, tj_max))
}

/// # Safety
/// Caller must run in Ring-0 and verify CPUID architectural support for `msr`.
#[inline]
unsafe fn read_msr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: Upheld by caller verifying Ring-0 privilege and CPUID feature gate for `msr`.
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

/// # Safety
/// Caller must run in Ring-0, verify CPUID architectural support for `msr`, and provide
/// a valid architectural bit pattern in `value`.
#[inline]
unsafe fn write_msr(msr: u32, value: u64) {
    let lo = value as u32;
    let hi = (value >> 32) as u32;
    // SAFETY: Upheld by caller verifying Ring-0 privilege, CPUID feature gate, and valid value.
    unsafe {
        core::arch::asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") lo,
            in("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
}

fn poll_ec_snapshot_with_backoff(telemetry: &AcpiPlatformTelemetry) -> Option<EcLiveSnapshot> {
    let now = interrupts::ticks();
    if now < EC_BACKOFF_UNTIL_TICK.load(Ordering::Acquire) {
        return unpack_ec_snapshot(EC_CACHED_SNAPSHOT.load(Ordering::Acquire));
    }
    // Non-blocking EC lock: never masks `IF=0` across slow ISA port `0x66`/`0x62` polling,
    // and never stalls a second caller if another CPU is already polling the EC.
    let Some(_ec_guard) = AtomicFlagGuard::try_acquire(&EC_LOCK) else {
        return unpack_ec_snapshot(EC_CACHED_SNAPSHOT.load(Ordering::Acquire));
    };
    if interrupts::ticks() < EC_BACKOFF_UNTIL_TICK.load(Ordering::Acquire) {
        return unpack_ec_snapshot(EC_CACHED_SNAPSHOT.load(Ordering::Acquire));
    }
    let mut ec_io = Ring0EcIo;
    let (snap, timed_out) = read_ec_live_snapshot_checked(
        &mut ec_io,
        telemetry.ec_cmd_port,
        telemetry.ec_data_port,
        telemetry.ec_map,
        telemetry.default_ac_online(),
    );
    if let Some(live) = snap
        && !timed_out
    {
        EC_CONSECUTIVE_TIMEOUTS.store(0, Ordering::Release);
        EC_BACKOFF_UNTIL_TICK.store(0, Ordering::Release);
        EC_CACHED_SNAPSHOT.store(pack_ec_snapshot(Some(live)), Ordering::Release);
        Some(live)
    } else if timed_out {
        let streak = EC_CONSECUTIVE_TIMEOUTS
            .load(Ordering::Acquire)
            .saturating_add(1);
        EC_CONSECUTIVE_TIMEOUTS.store(streak, Ordering::Release);
        let until = interrupts::ticks().saturating_add(ec_backoff_ticks(streak));
        EC_BACKOFF_UNTIL_TICK.store(until, Ordering::Release);
        if streak >= EC_CACHE_DROP_TIMEOUTS {
            EC_CACHED_SNAPSHOT.store(0, Ordering::Release);
            None
        } else {
            unpack_ec_snapshot(EC_CACHED_SNAPSHOT.load(Ordering::Acquire))
        }
    } else {
        None
    }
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
        poll_ec_snapshot_with_backoff(&telemetry)
    } else {
        None
    };
    let mut words = if let Some((deci_c, tj_max)) = read_cpu_dts_temp() {
        telemetry.pack_abi_words_with_ec(deci_c, true, tj_max, ec_live)
    } else {
        telemetry.pack_abi_words_with_ec(NOMINAL_ACPI_TEMP_DECI_C, false, 100, ec_live)
    };
    if telemetry.ec_map.backlight_off.is_none() || ec_live.is_none() {
        words[7] = u64::from(BACKLIGHT_PCT.load(Ordering::Acquire));
    }
    words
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
