// SPDX-License-Identifier: Apache-2.0
//! Generic ACPI System Description Table (`SDT`) header validation and `RSDT`/`XSDT` decoding.

use super::{AcpiError, checksum_valid};
use alloc::vec::Vec;

pub const SDT_HEADER_LEN: usize = 36;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SdtHeader {
    pub signature: [u8; 4],
    pub length: u32,
    pub revision: u8,
}

/// Decodes the 36-byte SDT header without validating the full payload checksum.
/// Useful for discovering a table's declared length before mapping its full body.
pub fn sdt_header_unchecked(bytes: &[u8]) -> Result<SdtHeader, AcpiError> {
    if bytes.len() < SDT_HEADER_LEN {
        return Err(AcpiError::TooShort);
    }
    let signature = [bytes[0], bytes[1], bytes[2], bytes[3]];
    let length = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let revision = bytes[8];
    let total = usize::try_from(length).map_err(|_| AcpiError::InvalidLength)?;
    if total < SDT_HEADER_LEN {
        return Err(AcpiError::InvalidLength);
    }
    Ok(SdtHeader {
        signature,
        length,
        revision,
    })
}

/// Validates an ACPI SDT header, declared length, slice coverage, and full checksum.
pub fn validate_sdt(bytes: &[u8]) -> Result<SdtHeader, AcpiError> {
    let header = sdt_header_unchecked(bytes)?;
    let total = header.length as usize;
    if bytes.len() < total {
        return Err(AcpiError::TooShort);
    }
    if !checksum_valid(&bytes[..total]) {
        return Err(AcpiError::InvalidChecksum);
    }
    Ok(header)
}

/// Validates an `RSDT` table and returns all 32-bit child table physical addresses widened to `u64`.
pub fn parse_rsdt_entries(bytes: &[u8]) -> Result<Vec<u64>, AcpiError> {
    let header = validate_sdt(bytes)?;
    if &header.signature != b"RSDT" {
        return Err(AcpiError::InvalidSignature);
    }
    let payload = &bytes[SDT_HEADER_LEN..header.length as usize];
    let (chunks, remainder) = payload.as_chunks::<4>();
    if !remainder.is_empty() {
        return Err(AcpiError::InvalidLength);
    }
    let mut entries = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        entries.push(u64::from(u32::from_le_bytes(*chunk)));
    }
    Ok(entries)
}

/// Validates an `XSDT` table and returns all 64-bit child table physical addresses.
pub fn parse_xsdt_entries(bytes: &[u8]) -> Result<Vec<u64>, AcpiError> {
    let header = validate_sdt(bytes)?;
    if &header.signature != b"XSDT" {
        return Err(AcpiError::InvalidSignature);
    }
    let payload = &bytes[SDT_HEADER_LEN..header.length as usize];
    let (chunks, remainder) = payload.as_chunks::<8>();
    if !remainder.is_empty() {
        return Err(AcpiError::InvalidLength);
    }
    let mut entries = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        entries.push(u64::from_le_bytes(*chunk));
    }
    Ok(entries)
}
