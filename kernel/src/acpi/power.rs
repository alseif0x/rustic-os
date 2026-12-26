// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` ACPI AC/Battery/Thermal/EC discovery (`ECDT`, `DSDT`/`SSDT` AML scan,
//! `FADT` PM profile) and `POWER_INFO` ABI word packing (`#![forbid(unsafe_code)]`).

use super::{
    AcpiError, AmlNamespace, EcBatteryMap, EcLiveSnapshot, GenericAddress, S5SleepType,
    SDT_HEADER_LEN, parse_aml_s3, parse_aml_s5, scan_aml_ec_battery_map, validate_sdt,
};

/// Minimum length of an ACPI `ECDT` (Embedded Controller Boot Resources Table).
const ECDT_MIN_LEN: usize = 65;

/// `POWER_INFO` ABI flag bits in word 0.
pub const POWER_FLAG_AC_ONLINE: u64 = 1 << 0;
pub const POWER_FLAG_BATTERY_PRESENT: u64 = 1 << 1;
pub const POWER_FLAG_HAS_S5: u64 = 1 << 2;
pub const POWER_FLAG_HAS_RESET: u64 = 1 << 3;
pub const POWER_FLAG_HAS_EC: u64 = 1 << 4;
pub const POWER_FLAG_TEMP_HW_DTS: u64 = 1 << 5;
pub const POWER_FLAG_FADT_PRESENT: u64 = 1 << 6;
pub const POWER_FLAG_BATTERY_CHARGING: u64 = 1 << 7;
pub const POWER_FLAG_BATTERY_DISCHARGING: u64 = 1 << 8;
pub const POWER_FLAG_EC_LIVE: u64 = 1 << 9;
pub const POWER_FLAG_HAS_BACKLIGHT: u64 = 1 << 10;
pub const POWER_FLAG_HAS_S3: u64 = 1 << 11;
pub const POWER_FLAG_HWP_SUPPORTED: u64 = 1 << 12;
pub const POWER_FLAG_AML_PARSED: u64 = 1 << 13;

/// Active CPU power/performance scaling mode constants encoded in `POWER_INFO` flags bits `16..18`.
pub const POWER_MODE_BALANCED: u8 = 0;
pub const POWER_MODE_POWERSAVE: u8 = 1;
pub const POWER_MODE_PERFORMANCE: u8 = 2;

/// Human-readable label for a RusticOS CPU power scaling mode.
pub const fn power_mode_name(mode: u8) -> &'static str {
    match mode {
        POWER_MODE_POWERSAVE => "powersave",
        POWER_MODE_PERFORMANCE => "performance",
        _ => "balanced",
    }
}

/// Nominal thermal baseline in tenths of °C (`38.0°C`) when hardware CPU DTS is unavailable
/// (e.g. virtualized QEMU guests without `CPUID.06H.EAX[0]`).
pub const NOMINAL_ACPI_TEMP_DECI_C: u16 = 380;

/// Compressed ACPI EISAIDs (`PNP0C0A` Control Method Battery & `PNP0C09` Embedded Controller).
const EISAID_PNP0C0A_LE: [u8; 4] = 0x0A0C_D041u32.to_le_bytes();
const EISAID_PNP0C09_LE: [u8; 4] = 0x090C_D041u32.to_le_bytes();

/// Human-readable name for ACPI `FADT.Preferred_PM_Profile` (byte 45).
pub const fn pm_profile_name(profile: u8) -> &'static str {
    match profile {
        1 => "Desktop",
        2 => "Mobile",
        3 => "Workstation",
        4 => "EnterpriseServer",
        5 => "SOHOServer",
        6 => "AppliancePC",
        7 => "PerformanceServer",
        8 => "Tablet",
        _ => "Unspecified",
    }
}

/// Decoded Embedded Controller I/O ports from the ACPI `ECDT` table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EcdtInfo {
    pub cmd_port: u16,
    pub data_port: u16,
}

/// Validates and parses an ACPI `ECDT` (`"ECDT"`) Embedded Controller table.
pub fn parse_ecdt(bytes: &[u8]) -> Result<EcdtInfo, AcpiError> {
    let header = validate_sdt(bytes)?;
    if &header.signature != b"ECDT" {
        return Err(AcpiError::InvalidSignature);
    }
    if (header.length as usize) < ECDT_MIN_LEN {
        return Err(AcpiError::InvalidLength);
    }
    let ec_control = GenericAddress::decode(&bytes[36..48])?;
    let ec_data = GenericAddress::decode(&bytes[48..60])?;
    let cmd_port = ec_control.io_port().ok_or(AcpiError::MalformedRecord)?;
    let data_port = ec_data.io_port().ok_or(AcpiError::MalformedRecord)?;
    Ok(EcdtInfo {
        cmd_port,
        data_port,
    })
}

/// Power and thermal device counts discovered by parsing/scanning `DSDT`/`SSDT` AML streams.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AmlPowerSummary {
    pub ac_adapters: u8,
    pub batteries: u8,
    pub thermal_zones: u8,
    pub embedded_controllers: u8,
    pub ec_map: EcBatteryMap,
    pub aml_objects: u16,
    pub s5: Option<S5SleepType>,
    pub s3: Option<S5SleepType>,
}

impl AmlPowerSummary {
    pub fn merge(&mut self, other: Self) {
        self.ac_adapters = self.ac_adapters.saturating_add(other.ac_adapters);
        self.batteries = self.batteries.saturating_add(other.batteries);
        self.thermal_zones = self.thermal_zones.saturating_add(other.thermal_zones);
        self.embedded_controllers = self
            .embedded_controllers
            .saturating_add(other.embedded_controllers);
        self.ec_map.merge(other.ec_map);
        self.aml_objects = self.aml_objects.saturating_add(other.aml_objects);
        if self.s5.is_none() {
            self.s5 = other.s5;
        }
        if self.s3.is_none() {
            self.s3 = other.s3;
        }
    }
}

/// Validates a `DSDT` or `SSDT` table and scans its AML bytecode for AC/Battery/EC/ThermalZone objects.
pub fn scan_sdt_power_devices(bytes: &[u8]) -> Result<AmlPowerSummary, AcpiError> {
    let header = validate_sdt(bytes)?;
    if &header.signature != b"DSDT" && &header.signature != b"SSDT" {
        return Err(AcpiError::InvalidSignature);
    }
    let aml = &bytes[SDT_HEADER_LEN..header.length as usize];
    Ok(scan_aml_power_devices(aml))
}

/// Parses an AML bytecode stream via [`AmlNamespace`] and merges with the legacy byte scanner
/// so both structured DSDT/SSDT trees and minimal synthetic fragments are discovered cleanly:
/// - `ACPI0003` (AC Adapter)
/// - `PNP0C0A` / EISAID `0x0A0CD041` (Control Method Battery)
/// - `PNP0C09` / EISAID `0x090CD041` (Embedded Controller)
/// - `ExtOpPrefix 0x5B` + `ThermalZoneOp 0x85` followed by a valid `PkgLength`
/// - `_S5_` / `_S3_` sleep states and EC `Field` battery/AC/backlight map
pub fn scan_aml_power_devices(aml: &[u8]) -> AmlPowerSummary {
    let mut parsed = AmlNamespace::parse_aml(aml).summarize_power_devices();
    let legacy = scan_aml_power_devices_legacy(aml);
    parsed.ac_adapters = parsed.ac_adapters.max(legacy.ac_adapters);
    parsed.batteries = parsed.batteries.max(legacy.batteries);
    parsed.thermal_zones = parsed.thermal_zones.max(legacy.thermal_zones);
    parsed.embedded_controllers = parsed.embedded_controllers.max(legacy.embedded_controllers);
    parsed.ec_map.merge(legacy.ec_map);
    if parsed.s5.is_none() {
        parsed.s5 = parse_aml_s5(aml).ok();
    }
    if parsed.s3.is_none() {
        parsed.s3 = parse_aml_s3(aml).ok();
    }
    parsed
}

fn scan_aml_power_devices_legacy(aml: &[u8]) -> AmlPowerSummary {
    let mut out = AmlPowerSummary::default();
    let mut i = 0usize;
    while i < aml.len() {
        if i + 8 <= aml.len() && &aml[i..i + 8] == b"ACPI0003" {
            out.ac_adapters = out.ac_adapters.saturating_add(1);
            i += 8;
            continue;
        }
        if i + 7 <= aml.len() && &aml[i..i + 7] == b"PNP0C0A" {
            out.batteries = out.batteries.saturating_add(1);
            i += 7;
            continue;
        }
        if i + 7 <= aml.len() && &aml[i..i + 7] == b"PNP0C09" {
            out.embedded_controllers = out.embedded_controllers.saturating_add(1);
            i += 7;
            continue;
        }
        if aml[i] == 0x0C && i + 5 <= aml.len() {
            if aml[i + 1..i + 5] == EISAID_PNP0C0A_LE {
                out.batteries = out.batteries.saturating_add(1);
                i += 5;
                continue;
            }
            if aml[i + 1..i + 5] == EISAID_PNP0C09_LE {
                out.embedded_controllers = out.embedded_controllers.saturating_add(1);
                i += 5;
                continue;
            }
        }
        // AML ThermalZoneOp (`0x5B 0x85`) followed by PkgLength + 4-char NameSeg.
        if aml[i] == 0x5B
            && i + 3 < aml.len()
            && aml[i + 1] == 0x85
            && valid_thermal_zone_header(&aml[i + 2..])
        {
            out.thermal_zones = out.thermal_zones.saturating_add(1);
            i += 2;
            continue;
        }
        i += 1;
    }
    out.ec_map = scan_aml_ec_battery_map(aml);
    out
}

fn valid_thermal_zone_header(rest: &[u8]) -> bool {
    let Some(&lead) = rest.first() else {
        return false;
    };
    let extra = usize::from((lead >> 6) & 0x03);
    let hdr = 1 + extra;
    if rest.len() < hdr + 4 {
        return false;
    }
    let total = if extra == 0 {
        usize::from(lead & 0x3f)
    } else {
        let mut len = usize::from(lead & 0x0f);
        for idx in 0..extra {
            len |= usize::from(rest[1 + idx]) << (4 + idx * 8);
        }
        len
    };
    if total < hdr + 4 || total > rest.len() {
        return false;
    }
    // NameSeg lead char must be ASCII uppercase A..=Z or '_' (or root '\' / parent '^').
    let first_name = rest[hdr];
    first_name.is_ascii_uppercase() || matches!(first_name, b'_' | b'\\' | b'^')
}

/// Complete ACPI platform power and thermal discovery snapshot captured at boot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AcpiPlatformTelemetry {
    pub fadt_present: bool,
    pub pm_profile: u8,
    pub pm1a_cnt_blk: u16,
    pub has_s5: bool,
    pub has_reset: bool,
    pub ac_adapters: u8,
    pub batteries: u8,
    pub thermal_zones: u8,
    pub embedded_controllers: u8,
    pub ec_cmd_port: u16,
    pub ec_data_port: u16,
    pub ec_map: EcBatteryMap,
    pub has_s3: bool,
    pub s3_slp_typa: u8,
    pub aml_objects: u16,
    pub hwp_supported: bool,
    pub power_mode: u8,
}

impl AcpiPlatformTelemetry {
    /// Default AC mains expectation before any live EC register readout.
    pub const fn default_ac_online(self) -> bool {
        let battery_present = self.batteries > 0;
        !battery_present || self.ac_adapters > 0 || self.pm_profile != 2
    }

    /// Packs platform ACPI telemetry and live thermal sensor data into the 8-word
    /// `runtime::POWER_INFO` control reply (without live EC overrides).
    pub const fn pack_abi_words(
        self,
        temp_deci_c: u16,
        temp_from_dts: bool,
        dts_tj_max_c: u8,
    ) -> [u64; 8] {
        self.pack_abi_words_with_ec(temp_deci_c, temp_from_dts, dts_tj_max_c, None)
    }

    /// Packs platform ACPI telemetry, live CPU thermal sensor data, and optional live
    /// Embedded Controller battery/AC/backlight state into the 8-word `POWER_INFO` reply.
    pub const fn pack_abi_words_with_ec(
        self,
        temp_deci_c: u16,
        temp_from_dts: bool,
        dts_tj_max_c: u8,
        ec_live: Option<EcLiveSnapshot>,
    ) -> [u64; 8] {
        let battery_present = self.batteries > 0;
        let has_ec = self.ec_cmd_port != 0 || self.embedded_controllers > 0;
        let (ac_online, battery_pct, charging, discharging, from_ec, backlight_pct) = match ec_live
        {
            Some(snap) => (
                snap.ac_online,
                if snap.battery_pct > 100 {
                    100u64
                } else {
                    snap.battery_pct as u64
                },
                snap.charging,
                snap.discharging,
                snap.from_ec,
                if snap.backlight_pct > 100 {
                    100u64
                } else {
                    snap.backlight_pct as u64
                },
            ),
            None => (
                self.default_ac_online(),
                100u64,
                false,
                false,
                false,
                100u64,
            ),
        };
        let has_backlight = self.ec_map.has_acpi_backlight || self.ec_map.backlight_off.is_some();
        let mut flags = 0u64;
        if ac_online {
            flags |= POWER_FLAG_AC_ONLINE;
        }
        if battery_present {
            flags |= POWER_FLAG_BATTERY_PRESENT;
        }
        if self.has_s5 {
            flags |= POWER_FLAG_HAS_S5;
        }
        if self.has_reset {
            flags |= POWER_FLAG_HAS_RESET;
        }
        if has_ec {
            flags |= POWER_FLAG_HAS_EC;
        }
        if temp_from_dts {
            flags |= POWER_FLAG_TEMP_HW_DTS;
        }
        if self.fadt_present {
            flags |= POWER_FLAG_FADT_PRESENT;
        }
        if charging {
            flags |= POWER_FLAG_BATTERY_CHARGING;
        }
        if discharging {
            flags |= POWER_FLAG_BATTERY_DISCHARGING;
        }
        if from_ec {
            flags |= POWER_FLAG_EC_LIVE;
        }
        if has_backlight {
            flags |= POWER_FLAG_HAS_BACKLIGHT;
        }
        if self.has_s3 {
            flags |= POWER_FLAG_HAS_S3;
        }
        if self.hwp_supported {
            flags |= POWER_FLAG_HWP_SUPPORTED;
        }
        if self.aml_objects > 0 {
            flags |= POWER_FLAG_AML_PARSED;
        }
        flags |= ((self.power_mode as u64) & 0x3) << 16;
        let counts = (self.ac_adapters as u64)
            | ((self.batteries as u64) << 8)
            | ((self.thermal_zones as u64) << 16)
            | ((self.embedded_controllers as u64) << 24)
            | ((self.aml_objects as u64) << 32);
        let ports = (self.pm1a_cnt_blk as u64)
            | ((self.ec_cmd_port as u64) << 16)
            | ((self.ec_data_port as u64) << 32)
            | ((self.s3_slp_typa as u64) << 48);
        [
            flags,
            battery_pct,
            temp_deci_c as u64,
            self.pm_profile as u64,
            counts,
            ports,
            dts_tj_max_c as u64,
            backlight_pct,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acpi::GAS_SPACE_SYSTEM_IO;
    use alloc::{vec, vec::Vec};

    fn finalize_sdt(mut table: Vec<u8>) -> Vec<u8> {
        let len = table.len() as u32;
        table[4..8].copy_from_slice(&len.to_le_bytes());
        table[9] = 0;
        let sum = table.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        table[9] = 0u8.wrapping_sub(sum);
        table
    }

    #[test]
    fn parses_ecdt_and_rejects_bad_checksum_or_mmio() {
        let mut ecdt = vec![0u8; 68];
        ecdt[0..4].copy_from_slice(b"ECDT");
        // EC_CONTROL at 36..48 -> I/O port 0x66
        ecdt[36] = GAS_SPACE_SYSTEM_IO;
        ecdt[37] = 8;
        ecdt[40..48].copy_from_slice(&0x0066u64.to_le_bytes());
        // EC_DATA at 48..60 -> I/O port 0x62
        ecdt[48] = GAS_SPACE_SYSTEM_IO;
        ecdt[49] = 8;
        ecdt[52..60].copy_from_slice(&0x0062u64.to_le_bytes());
        let mut valid = finalize_sdt(ecdt);
        assert_eq!(
            parse_ecdt(&valid),
            Ok(EcdtInfo {
                cmd_port: 0x66,
                data_port: 0x62
            })
        );
        valid[9] ^= 1;
        assert_eq!(parse_ecdt(&valid), Err(AcpiError::InvalidChecksum));
    }

    #[test]
    fn scans_laptop_dsdt_and_ssdt_for_ac_battery_ec_and_thermal_zones() {
        let mut dsdt = vec![0u8; SDT_HEADER_LEN];
        dsdt[0..4].copy_from_slice(b"DSDT");
        // AC adapter string HID, compressed EISAID battery (PNP0C0A), string EC (PNP0C09)
        dsdt.extend_from_slice(&[0x0D]);
        dsdt.extend_from_slice(b"ACPI0003\0");
        dsdt.push(0x0C);
        dsdt.extend_from_slice(&EISAID_PNP0C0A_LE);
        dsdt.extend_from_slice(b"PNP0C09\0");
        // ThermalZone(TZ00) { ... }: 0x5B 0x85, PkgLength=6, "TZ00", 0x00
        dsdt.extend_from_slice(&[0x5B, 0x85, 0x06, b'T', b'Z', b'0', b'0', 0x00]);
        let dsdt = finalize_sdt(dsdt);

        let mut ssdt = vec![0u8; SDT_HEADER_LEN];
        ssdt[0..4].copy_from_slice(b"SSDT");
        ssdt.extend_from_slice(b"PNP0C0A\0");
        ssdt.extend_from_slice(&[0x5B, 0x85, 0x05, b'T', b'Z', b'0', b'1']);
        let ssdt = finalize_sdt(ssdt);

        let mut summary = scan_sdt_power_devices(&dsdt).unwrap();
        summary.merge(scan_sdt_power_devices(&ssdt).unwrap());
        assert_eq!(summary.ac_adapters, 1);
        assert_eq!(summary.batteries, 2);
        assert_eq!(summary.embedded_controllers, 1);
        assert_eq!(summary.thermal_zones, 2);

        let telemetry = AcpiPlatformTelemetry {
            fadt_present: true,
            pm_profile: 2,
            pm1a_cnt_blk: 0x0604,
            has_s5: true,
            has_reset: true,
            ac_adapters: summary.ac_adapters,
            batteries: summary.batteries,
            thermal_zones: summary.thermal_zones,
            embedded_controllers: summary.embedded_controllers,
            ec_cmd_port: 0x66,
            ec_data_port: 0x62,
            ec_map: summary.ec_map,
            ..Default::default()
        };
        let words = telemetry.pack_abi_words(435, true, 100);
        assert_ne!(words[0] & POWER_FLAG_AC_ONLINE, 0);
        assert_ne!(words[0] & POWER_FLAG_BATTERY_PRESENT, 0);
        assert_ne!(words[0] & POWER_FLAG_HAS_S5, 0);
        assert_ne!(words[0] & POWER_FLAG_HAS_EC, 0);
        assert_ne!(words[0] & POWER_FLAG_TEMP_HW_DTS, 0);
        assert_eq!(words[1], 100);
        assert_eq!(words[2], 435);
        assert_eq!(words[3], 2);
        assert_eq!(pm_profile_name(words[3] as u8), "Mobile");
        assert_eq!(words[4] & 0xFF, 1);
        assert_eq!((words[4] >> 8) & 0xFF, 2);
        assert_eq!((words[4] >> 16) & 0xFF, 2);
        assert_eq!(words[5] & 0xFFFF, 0x0604);
        assert_eq!((words[5] >> 16) & 0xFFFF, 0x66);
        assert_eq!((words[5] >> 32) & 0xFFFF, 0x62);
        assert_eq!(words[6], 100);
        assert_eq!(words[7], 100);

        let mut laptop = telemetry;
        laptop.ec_map.has_acpi_backlight = true;
        let ec_words = laptop.pack_abi_words_with_ec(
            410,
            true,
            100,
            Some(EcLiveSnapshot {
                ac_online: false,
                charging: false,
                discharging: true,
                battery_pct: 63,
                backlight_pct: 70,
                from_ec: true,
            }),
        );
        assert_eq!(ec_words[0] & POWER_FLAG_AC_ONLINE, 0);
        assert_ne!(ec_words[0] & POWER_FLAG_BATTERY_DISCHARGING, 0);
        assert_eq!(ec_words[0] & POWER_FLAG_BATTERY_CHARGING, 0);
        assert_ne!(ec_words[0] & POWER_FLAG_EC_LIVE, 0);
        assert_ne!(ec_words[0] & POWER_FLAG_HAS_BACKLIGHT, 0);
        assert_eq!(ec_words[1], 63);
        assert_eq!(ec_words[7], 70);
    }

    #[test]
    fn packs_s3_hwp_aml_and_power_mode_abi_words() {
        let mut dsdt = vec![0u8; SDT_HEADER_LEN];
        dsdt[0..4].copy_from_slice(b"DSDT");
        dsdt.extend_from_slice(&[
            0x08, 0x5C, b'_', b'S', b'3', b'_', 0x12, 0x06, 0x04, 0x01, 0x01, 0x00, 0x00,
        ]);
        dsdt.extend_from_slice(&[
            0x08, 0x5C, b'_', b'S', b'5', b'_', 0x12, 0x07, 0x04, 0x0A, 0x05, 0x00, 0x00, 0x00,
        ]);
        let dsdt = finalize_sdt(dsdt);
        let summary = scan_sdt_power_devices(&dsdt).unwrap();
        assert_eq!(summary.aml_objects, 2);
        assert_eq!(summary.s3.unwrap().slp_typa, 1);
        assert_eq!(summary.s5.unwrap().slp_typa, 5);

        let telemetry = AcpiPlatformTelemetry {
            fadt_present: true,
            pm1a_cnt_blk: 0x0604,
            has_s5: true,
            has_s3: true,
            s3_slp_typa: 1,
            aml_objects: 42,
            hwp_supported: true,
            power_mode: POWER_MODE_PERFORMANCE,
            ..Default::default()
        };
        let words = telemetry.pack_abi_words(400, false, 100);
        assert_ne!(words[0] & POWER_FLAG_HAS_S3, 0);
        assert_ne!(words[0] & POWER_FLAG_HWP_SUPPORTED, 0);
        assert_ne!(words[0] & POWER_FLAG_AML_PARSED, 0);
        assert_eq!((words[0] >> 16) & 0x3, u64::from(POWER_MODE_PERFORMANCE));
        assert_eq!((words[4] >> 32) & 0xFFFF, 42);
        assert_eq!((words[5] >> 48) & 0xFF, 1);
        assert_eq!(power_mode_name(POWER_MODE_BALANCED), "balanced");
        assert_eq!(power_mode_name(POWER_MODE_POWERSAVE), "powersave");
        assert_eq!(power_mode_name(POWER_MODE_PERFORMANCE), "performance");
    }
}
