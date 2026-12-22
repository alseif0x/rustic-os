// SPDX-License-Identifier: Apache-2.0
//! PCI Express Memory-Mapped Configuration Space Description Table (`MCFG`) parser.

use super::{AcpiError, SDT_HEADER_LEN, validate_sdt};
use alloc::vec::Vec;

const MCFG_HEADER_LEN: usize = SDT_HEADER_LEN + 8;
const MCFG_ENTRY_LEN: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct McfgEntry {
    pub base_address: u64,
    pub segment_group: u16,
    pub start_bus: u8,
    pub end_bus: u8,
}

/// Validates an `MCFG` table and decodes its 16-byte ECAM segment entries starting at offset 44.
pub fn parse_mcfg(bytes: &[u8]) -> Result<Vec<McfgEntry>, AcpiError> {
    let header = validate_sdt(bytes)?;
    if &header.signature != b"MCFG" {
        return Err(AcpiError::InvalidSignature);
    }
    let total = header.length as usize;
    if total < MCFG_HEADER_LEN {
        return Err(AcpiError::InvalidLength);
    }
    let payload = &bytes[MCFG_HEADER_LEN..total];
    let (chunks, remainder) = payload.as_chunks::<MCFG_ENTRY_LEN>();
    if !remainder.is_empty() {
        return Err(AcpiError::InvalidLength);
    }
    let mut entries = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let base_address = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        let segment_group = u16::from_le_bytes([chunk[8], chunk[9]]);
        let start_bus = chunk[10];
        let end_bus = chunk[11];
        if start_bus > end_bus {
            return Err(AcpiError::MalformedRecord);
        }
        entries.push(McfgEntry {
            base_address,
            segment_group,
            start_bus,
            end_bus,
        });
    }
    Ok(entries)
}
