// SPDX-License-Identifier: Apache-2.0
//! Pure ACPI table parsers (`RSDP`, `RSDT`, `XSDT`, `MADT`, `MCFG`, `DMAR`, `IVRS`).
//!
//! Operates exclusively on validated byte slices with zero `unsafe` code;
//! physical-to-virtual mapping belongs to the architecture memory owner.

mod aml;
mod dmar;
mod ec;
mod fadt;
mod ivrs;
mod madt;
mod mcfg;
mod power;
mod reserved_dma;
mod rsdp;
mod tables;
mod tpm2;

pub use aml::{
    AML_REGION_EMBEDDED_CONTROL, AmlError, AmlEvaluator, AmlNamespace, AmlObject, AmlRegionIo,
    AmlValue, MAX_AML_DEPTH, MAX_AML_STEPS, NoopRegionIo,
};
pub use dmar::{
    DMAR_HEADER_LEN, DMAR_SCOPE_PCI_ENDPOINT, DMAR_SCOPE_PCI_SUB_HIERARCHY, DMAR_TYPE_DRHD,
    DMAR_TYPE_RMRR, DRHD_FLAG_INCLUDE_PCI_ALL, DeviceScope, Dmar, DrhdUnit, RmrrEntry, parse_dmar,
};
pub use ec::{
    BST_STATE_CHARGING, BST_STATE_CRITICAL, BST_STATE_DISCHARGING, EC_BACKOFF_TICKS_MAX,
    EC_BACKOFF_TICKS_STEP1, EC_BACKOFF_TICKS_STEP2, EC_CACHE_DROP_TIMEOUTS, EC_CMD_READ,
    EC_CMD_WRITE, EC_SC_IBF, EC_SC_OBF, EcBackoffState, EcBatteryMap, EcLiveSnapshot, EcPortIo,
    ec_backoff_ticks, ec_read_byte, ec_read_u16, ec_write_byte, evaluate_bif_bst,
    read_ec_live_snapshot, read_ec_live_snapshot_checked, scan_aml_ec_battery_map,
};

pub use fadt::{
    AcpiPowerInfo, FADT_FLAG_RESET_REG_SUP, Fadt, GAS_SPACE_SYSTEM_IO, GAS_SPACE_SYSTEM_MEMORY,
    GenericAddress, PM1_CNT_SLP_EN, S5SleepType, parse_aml_s3, parse_aml_s5, parse_dsdt_s3,
    parse_dsdt_s5, parse_fadt,
};
pub use ivrs::{
    IVMD_FLAG_EXCLUSION_RANGE, IVMD_FLAG_IR, IVMD_FLAG_IW, IVMD_FLAG_UNITY, IVRS_HEADER_LEN,
    IVRS_TYPE_IVHD_10, IVRS_TYPE_IVHD_11, IVRS_TYPE_IVHD_40, IVRS_TYPE_IVMD_ALL,
    IVRS_TYPE_IVMD_RANGE, IVRS_TYPE_IVMD_SINGLE, IvhdUnit, IvmdEntry, Ivrs, parse_ivrs,
};
pub use madt::{IoApicEntry, IsoEntry, LocalApicEntry, LocalX2ApicEntry, Madt, parse_madt};
pub use mcfg::{McfgEntry, parse_mcfg};
pub use power::{
    AcpiPlatformTelemetry, AmlPowerSummary, EcdtInfo, NOMINAL_ACPI_TEMP_DECI_C,
    POWER_FLAG_AC_ONLINE, POWER_FLAG_AML_PARSED, POWER_FLAG_BATTERY_CHARGING,
    POWER_FLAG_BATTERY_DISCHARGING, POWER_FLAG_BATTERY_PRESENT, POWER_FLAG_EC_LIVE,
    POWER_FLAG_FADT_PRESENT, POWER_FLAG_HAS_BACKLIGHT, POWER_FLAG_HAS_EC, POWER_FLAG_HAS_RESET,
    POWER_FLAG_HAS_S3, POWER_FLAG_HAS_S5, POWER_FLAG_HWP_SUPPORTED, POWER_FLAG_TEMP_HW_DTS,
    POWER_MODE_BALANCED, POWER_MODE_PERFORMANCE, POWER_MODE_POWERSAVE, parse_ecdt, pm_profile_name,
    power_mode_name, scan_aml_power_devices, scan_sdt_power_devices,
};
pub use reserved_dma::{
    IvmdRegion, MAX_IVMD_ENTRIES, MAX_IVMD_PAGES, MAX_RMRR_ENTRIES, MAX_RMRR_PAGES,
    MAX_RMRR_SCOPES, MappedRunLog, ReservedDmaError, RmrrRegion, plan_ivmd_regions,
    plan_rmrr_regions,
};
pub use rsdp::{RSDP_V1_LEN, RSDP_V2_LEN, Rsdp, parse_rsdp};
pub use tables::{
    SDT_HEADER_LEN, SdtHeader, parse_rsdt_entries, parse_xsdt_entries, sdt_header_unchecked,
    validate_sdt,
};
pub use tpm2::{
    TPM2_START_METHOD_ACPI, TPM2_START_METHOD_CRB, TPM2_START_METHOD_CRB_ACPI,
    TPM2_START_METHOD_TIS, Tpm2Table, parse_tpm2, start_method_name,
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
