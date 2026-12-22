// SPDX-License-Identifier: Apache-2.0
//! Root System Description Pointer (`RSDP`) validation for ACPI v1 and v2+.

use super::{AcpiError, checksum_valid};

pub const RSDP_V1_LEN: usize = 20;
pub const RSDP_V2_LEN: usize = 36;

const RSDP_SIGNATURE: &[u8; 8] = b"RSD PTR ";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rsdp {
    pub revision: u8,
    pub rsdt_addr: u64,
    pub xsdt_addr: Option<u64>,
}

/// Validates and decodes an ACPI v1 (`revision < 2`) or v2+ (`revision >= 2`) RSDP.
pub fn parse_rsdp(bytes: &[u8]) -> Result<Rsdp, AcpiError> {
    if bytes.len() < RSDP_V1_LEN {
        return Err(AcpiError::TooShort);
    }
    if &bytes[..8] != RSDP_SIGNATURE {
        return Err(AcpiError::InvalidSignature);
    }
    if !checksum_valid(&bytes[..RSDP_V1_LEN]) {
        return Err(AcpiError::InvalidChecksum);
    }
    let revision = bytes[15];
    let rsdt_addr = u64::from(u32::from_le_bytes([
        bytes[16], bytes[17], bytes[18], bytes[19],
    ]));
    if revision < 2 {
        return Ok(Rsdp {
            revision,
            rsdt_addr,
            xsdt_addr: None,
        });
    }
    if bytes.len() < RSDP_V2_LEN {
        return Err(AcpiError::TooShort);
    }
    let length = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    let total = usize::try_from(length).map_err(|_| AcpiError::InvalidLength)?;
    if total < RSDP_V2_LEN {
        return Err(AcpiError::InvalidLength);
    }
    if bytes.len() < total {
        return Err(AcpiError::TooShort);
    }
    if !checksum_valid(&bytes[..total]) {
        return Err(AcpiError::InvalidChecksum);
    }
    let xsdt_raw = u64::from_le_bytes([
        bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
    ]);
    let xsdt_addr = (xsdt_raw != 0).then_some(xsdt_raw);
    Ok(Rsdp {
        revision,
        rsdt_addr,
        xsdt_addr,
    })
}
