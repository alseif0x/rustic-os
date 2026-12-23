// SPDX-License-Identifier: Apache-2.0
//! Pure ACPI `DMAR` (Intel VT-d DMA Remapping Reporting) table parser.
//!
//! Operates exclusively on validated byte slices with zero `unsafe` code.

use alloc::vec::Vec;

use super::{AcpiError, SDT_HEADER_LEN, validate_sdt};

/// Minimum length of the fixed ACPI `DMAR` header (36-byte SDT header + 12 bytes).
pub const DMAR_HEADER_LEN: usize = SDT_HEADER_LEN + 12;

/// `DMAR` remapping structure type codes (Intel VT-d Architecture Spec §8.2).
pub const DMAR_TYPE_DRHD: u16 = 0;
pub const DMAR_TYPE_RMRR: u16 = 1;

/// `DRHD` flags bit 0: this hardware unit covers all PCI devices on its segment
/// not explicitly claimed by another DRHD unit.
pub const DRHD_FLAG_INCLUDE_PCI_ALL: u8 = 1 << 0;

/// One PCI device scope entry inside a `DRHD` or `RMRR` record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceScope {
    pub scope_type: u8,
    pub enum_id: u8,
    pub start_bus: u8,
    pub device: u8,
    pub function: u8,
}

/// DMA Remapping Hardware Unit Definition (`DRHD`, type 0).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrhdUnit {
    pub flags: u8,
    pub segment: u16,
    pub register_base: u64,
    pub scopes: Vec<DeviceScope>,
}

impl DrhdUnit {
    /// Returns `true` when `INCLUDE_PCI_ALL` is set for this PCI segment.
    pub const fn includes_all_pci(&self) -> bool {
        self.flags & DRHD_FLAG_INCLUDE_PCI_ALL != 0
    }
}

/// Reserved Memory Region Reporting structure (`RMRR`, type 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RmrrEntry {
    pub segment: u16,
    pub base_addr: u64,
    pub limit_addr: u64,
}

/// Parsed ACPI `DMAR` table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dmar {
    /// Host Address Width in bits (`raw_haw + 1`, typically 39 or 48).
    pub host_address_width: u8,
    /// `DMAR` table flags (`bit 0 = INTR_REMAP`).
    pub flags: u8,
    /// Discovered Intel VT-d DMA Remapping Hardware Units.
    pub drhd_units: Vec<DrhdUnit>,
    /// Reserved DMA memory ranges that must remain accessible if mapped.
    pub rmrr_entries: Vec<RmrrEntry>,
}

fn parse_device_scopes(mut slice: &[u8]) -> Result<Vec<DeviceScope>, AcpiError> {
    let mut scopes = Vec::new();
    while !slice.is_empty() {
        if slice.len() < 6 {
            return Err(AcpiError::MalformedRecord);
        }
        let scope_type = slice[0];
        let scope_len = usize::from(slice[1]);
        if scope_len < 6 || scope_len > slice.len() {
            return Err(AcpiError::MalformedRecord);
        }
        let enum_id = slice[4];
        let start_bus = slice[5];
        let (device, function) = if scope_len >= 8 {
            (slice[6], slice[7])
        } else {
            (0, 0)
        };
        scopes.push(DeviceScope {
            scope_type,
            enum_id,
            start_bus,
            device,
            function,
        });
        slice = &slice[scope_len..];
    }
    Ok(scopes)
}

/// Parses and validates an ACPI `DMAR` table byte slice (checking signature, length, and checksum).
pub fn parse_dmar(bytes: &[u8]) -> Result<Dmar, AcpiError> {
    let header = validate_sdt(bytes)?;
    if header.signature != *b"DMAR" {
        return Err(AcpiError::InvalidSignature);
    }
    let total_len = header.length as usize;
    if total_len < DMAR_HEADER_LEN || bytes.len() < total_len {
        return Err(AcpiError::InvalidLength);
    }
    let host_address_width = bytes[36].saturating_add(1);
    let flags = bytes[37];

    let mut drhd_units = Vec::new();
    let mut rmrr_entries = Vec::new();

    let mut offset = DMAR_HEADER_LEN;
    while offset < total_len {
        if offset + 4 > total_len {
            return Err(AcpiError::MalformedRecord);
        }
        let rec_type = u16::from_le_bytes([bytes[offset], bytes[offset + 1]]);
        let rec_len = usize::from(u16::from_le_bytes([bytes[offset + 2], bytes[offset + 3]]));
        if rec_len < 4 || offset + rec_len > total_len {
            return Err(AcpiError::MalformedRecord);
        }
        let rec = &bytes[offset..offset + rec_len];
        match rec_type {
            DMAR_TYPE_DRHD => {
                if rec_len < 16 {
                    return Err(AcpiError::MalformedRecord);
                }
                let rec_flags = rec[4];
                let segment = u16::from_le_bytes([rec[6], rec[7]]);
                let register_base = u64::from_le_bytes([
                    rec[8], rec[9], rec[10], rec[11], rec[12], rec[13], rec[14], rec[15],
                ]);
                let scopes = parse_device_scopes(&rec[16..])?;
                drhd_units.push(DrhdUnit {
                    flags: rec_flags,
                    segment,
                    register_base,
                    scopes,
                });
            }
            DMAR_TYPE_RMRR => {
                if rec_len < 24 {
                    return Err(AcpiError::MalformedRecord);
                }
                let segment = u16::from_le_bytes([rec[6], rec[7]]);
                let base_addr = u64::from_le_bytes([
                    rec[8], rec[9], rec[10], rec[11], rec[12], rec[13], rec[14], rec[15],
                ]);
                let limit_addr = u64::from_le_bytes([
                    rec[16], rec[17], rec[18], rec[19], rec[20], rec[21], rec[22], rec[23],
                ]);
                rmrr_entries.push(RmrrEntry {
                    segment,
                    base_addr,
                    limit_addr,
                });
            }
            _ => {}
        }
        offset += rec_len;
    }

    Ok(Dmar {
        host_address_width,
        flags,
        drhd_units,
        rmrr_entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn build_dmar(records: &[u8], raw_haw: u8, flags: u8) -> Vec<u8> {
        let len = DMAR_HEADER_LEN + records.len();
        let mut table = vec![0u8; len];
        table[0..4].copy_from_slice(b"DMAR");
        table[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        table[8] = 1; // revision
        table[36] = raw_haw;
        table[37] = flags;
        table[DMAR_HEADER_LEN..].copy_from_slice(records);
        let sum = table.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        table[9] = 0u8.wrapping_sub(sum);
        table
    }

    #[test]
    fn parses_drhd_with_device_scope_and_rmrr_and_rejects_bad_checksum() {
        let mut rec = Vec::new();
        // DRHD (16 + 8 bytes scope = 24 bytes)
        rec.extend_from_slice(&DMAR_TYPE_DRHD.to_le_bytes());
        rec.extend_from_slice(&24u16.to_le_bytes());
        rec.push(DRHD_FLAG_INCLUDE_PCI_ALL);
        rec.push(0);
        rec.extend_from_slice(&0u16.to_le_bytes());
        rec.extend_from_slice(&0xfed9_0000u64.to_le_bytes());
        // Device scope: type=3 (IOAPIC), len=8, reserved=0, enum_id=0, bus=0, dev=0x1f, func=0
        rec.extend_from_slice(&[3, 8, 0, 0, 0, 0, 0x1f, 0]);
        // RMRR (24 bytes)
        rec.extend_from_slice(&DMAR_TYPE_RMRR.to_le_bytes());
        rec.extend_from_slice(&24u16.to_le_bytes());
        rec.extend_from_slice(&0u16.to_le_bytes());
        rec.extend_from_slice(&0u16.to_le_bytes());
        rec.extend_from_slice(&0x0010_0000u64.to_le_bytes());
        rec.extend_from_slice(&0x001f_ffffu64.to_le_bytes());

        let mut table = build_dmar(&rec, 38, 0);
        let parsed = parse_dmar(&table).unwrap();
        assert_eq!(parsed.host_address_width, 39);
        assert_eq!(parsed.drhd_units.len(), 1);
        assert!(parsed.drhd_units[0].includes_all_pci());
        assert_eq!(parsed.drhd_units[0].register_base, 0xfed9_0000);
        assert_eq!(parsed.drhd_units[0].scopes.len(), 1);
        assert_eq!(parsed.drhd_units[0].scopes[0].device, 0x1f);
        assert_eq!(parsed.rmrr_entries.len(), 1);
        assert_eq!(parsed.rmrr_entries[0].base_addr, 0x0010_0000);

        table[10] ^= 1;
        assert_eq!(parse_dmar(&table), Err(AcpiError::InvalidChecksum));
    }
}
