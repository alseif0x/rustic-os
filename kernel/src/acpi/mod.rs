// SPDX-License-Identifier: Apache-2.0
//! Pure ACPI table parsers (`RSDP`, `RSDT`, `XSDT`, `MADT`, `MCFG`).
//!
//! Operates exclusively on validated byte slices with zero `unsafe` code;
//! physical-to-virtual mapping belongs to the architecture memory owner.

mod madt;
mod mcfg;
mod rsdp;
mod tables;

pub use madt::{IoApicEntry, IsoEntry, LocalApicEntry, Madt, parse_madt};
pub use mcfg::{McfgEntry, parse_mcfg};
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
