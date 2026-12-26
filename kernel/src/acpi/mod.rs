// SPDX-License-Identifier: Apache-2.0
//! Pure ACPI table parsers (`RSDP`, `RSDT`, `XSDT`, `MADT`, `MCFG`, `DMAR`, `IVRS`).
//!
//! Operates exclusively on validated byte slices with zero `unsafe` code;
//! physical-to-virtual mapping belongs to the architecture memory owner.

mod dmar;
mod ec;
mod fadt;
mod ivrs;
mod madt;
mod mcfg;
mod power;
mod rsdp;
mod tables;

pub use dmar::{
    DMAR_HEADER_LEN, DMAR_TYPE_DRHD, DMAR_TYPE_RMRR, DRHD_FLAG_INCLUDE_PCI_ALL, DeviceScope, Dmar,
    DrhdUnit, RmrrEntry, parse_dmar,
};
pub use ec::{
    BST_STATE_CHARGING, BST_STATE_CRITICAL, BST_STATE_DISCHARGING, EC_CMD_READ, EC_CMD_WRITE,
    EC_SC_IBF, EC_SC_OBF, EcBatteryMap, EcLiveSnapshot, EcPortIo, ec_read_byte, ec_read_u16,
    ec_write_byte, evaluate_bif_bst, read_ec_live_snapshot, scan_aml_ec_battery_map,
};

pub use fadt::{
    AcpiPowerInfo, FADT_FLAG_RESET_REG_SUP, Fadt, GAS_SPACE_SYSTEM_IO, GAS_SPACE_SYSTEM_MEMORY,
    GenericAddress, PM1_CNT_SLP_EN, S5SleepType, parse_aml_s5, parse_dsdt_s5, parse_fadt,
};
pub use ivrs::{
    IVRS_HEADER_LEN, IVRS_TYPE_IVHD_10, IVRS_TYPE_IVHD_11, IVRS_TYPE_IVHD_40, IvhdUnit, Ivrs,
    parse_ivrs,
};
pub use madt::{IoApicEntry, IsoEntry, LocalApicEntry, LocalX2ApicEntry, Madt, parse_madt};
pub use mcfg::{McfgEntry, parse_mcfg};
pub use power::{
    AcpiPlatformTelemetry, AmlPowerSummary, EcdtInfo, NOMINAL_ACPI_TEMP_DECI_C,
    POWER_FLAG_AC_ONLINE, POWER_FLAG_BATTERY_CHARGING, POWER_FLAG_BATTERY_DISCHARGING,
    POWER_FLAG_BATTERY_PRESENT, POWER_FLAG_EC_LIVE, POWER_FLAG_FADT_PRESENT,
    POWER_FLAG_HAS_BACKLIGHT, POWER_FLAG_HAS_EC, POWER_FLAG_HAS_RESET, POWER_FLAG_HAS_S5,
    POWER_FLAG_TEMP_HW_DTS, parse_ecdt, pm_profile_name, scan_aml_power_devices,
    scan_sdt_power_devices,
};
pub use rsdp::{RSDP_V1_LEN, RSDP_V2_LEN, Rsdp, parse_rsdp};
pub use tables::{
    SDT_HEADER_LEN, SdtHeader, parse_rsdt_entries, parse_xsdt_entries, sdt_header_unchecked,
    validate_sdt,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcpiError {
    TooShort,
    InvalidSignature,
    InvalidChecksum,
    InvalidLength,
    MalformedRecord,
}

pub(crate) fn checksum_valid(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |acc, &byte| acc.wrapping_add(byte)) == 0
}
