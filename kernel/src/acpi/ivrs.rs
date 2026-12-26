// SPDX-License-Identifier: Apache-2.0
//! Pure ACPI `IVRS` (AMD-Vi I/O Virtualization Reporting Structure) table parser.
//!
//! Operates exclusively on validated byte slices with zero `unsafe` code (enforced
//! crate-wide by `#![forbid(unsafe_code)]` in `rustic_kernel`).

use alloc::vec::Vec;

use super::{AcpiError, SDT_HEADER_LEN, validate_sdt};

/// Minimum length of the fixed ACPI `IVRS` header (36-byte SDT header + 4-byte
/// `IVInfo` + 8-byte reserved field).
pub const IVRS_HEADER_LEN: usize = SDT_HEADER_LEN + 12;

/// Legacy `IVHD` block type (24-byte fixed header + device entries).
pub const IVRS_TYPE_IVHD_10: u8 = 0x10;
/// Extended `IVHD` block type (40-byte fixed header with EFR image + device entries).
pub const IVRS_TYPE_IVHD_11: u8 = 0x11;
/// Extended `IVHD` block type with ACPI HID support (40-byte fixed header + entries).
pub const IVRS_TYPE_IVHD_40: u8 = 0x40;

const IVHD_10_MIN_LEN: usize = 24;
const IVHD_EXT_MIN_LEN: usize = 40;

/// One AMD-Vi I/O Virtualization Hardware Definition (`IVHD`) block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IvhdUnit {
    /// Block type code (`0x10`, `0x11`, or `0x40`).
    pub block_type: u8,
    /// `IVHD` flags byte (offset `1`).
    pub flags: u8,
    /// PCI DeviceID (`bus:dev.fn` encoded as `u16`) of this AMD-Vi IOMMU unit.
    pub device_id: u16,
    /// PCI capability offset of the IOMMU capability block.
    pub capability_offset: u16,
    /// Physical MMIO base address of the AMD-Vi control registers.
    pub base_address: u64,
    /// PCI segment group covered by this IOMMU unit.
    pub pci_segment: u16,
    /// `IOMMUInfo` field (interrupt/unit metadata at offset `18..20`).
    pub iommu_info: u16,
}

/// Parsed ACPI `IVRS` table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ivrs {
    /// Raw `IVInfo` field (offset `36..40`), encoding PA/VA/GV widths and EFR support.
    pub iv_info: u32,
    /// Discovered AMD-Vi `IVHD` hardware units (`type 0x10`, `0x11`, `0x40`).
    pub ivhd_units: Vec<IvhdUnit>,
}

impl Ivrs {
    /// Physical address size in bits encoded in `IVInfo[21:15]` (zero when unspecified).
    pub const fn pa_size(&self) -> u8 {
        ((self.iv_info >> 15) & 0x7F) as u8
    }

    /// Virtual address size in bits encoded in `IVInfo[14:8]` (zero when unspecified).
    pub const fn va_size(&self) -> u8 {
        ((self.iv_info >> 8) & 0x7F) as u8
    }

    /// Returns `true` when `IVInfo` advertises Extended Feature Register support (`bit 0`).
    pub const fn efr_supported(&self) -> bool {
        (self.iv_info & 1) != 0
    }
}

/// Parses and validates an ACPI `IVRS` table byte slice (checking signature, length,
/// checksum, and all variable-length `IVDB` blocks).
pub fn parse_ivrs(bytes: &[u8]) -> Result<Ivrs, AcpiError> {
    let header = validate_sdt(bytes)?;
    if header.signature != *b"IVRS" {
        return Err(AcpiError::InvalidSignature);
    }
    let total_len = header.length as usize;
    if total_len < IVRS_HEADER_LEN || bytes.len() < total_len {
        return Err(AcpiError::InvalidLength);
    }
    let iv_info = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);

    let mut ivhd_units = Vec::new();
    let mut offset = IVRS_HEADER_LEN;
    while offset < total_len {
        if offset + 4 > total_len {
            return Err(AcpiError::MalformedRecord);
        }
        let block_type = bytes[offset];
        let flags = bytes[offset + 1];
        let block_len = usize::from(u16::from_le_bytes([bytes[offset + 2], bytes[offset + 3]]));
        if block_len < 4 || offset + block_len > total_len {
            return Err(AcpiError::MalformedRecord);
        }
        let block = &bytes[offset..offset + block_len];
        match block_type {
            IVRS_TYPE_IVHD_10 | IVRS_TYPE_IVHD_11 | IVRS_TYPE_IVHD_40 => {
                let min_len = if block_type == IVRS_TYPE_IVHD_10 {
                    IVHD_10_MIN_LEN
                } else {
                    IVHD_EXT_MIN_LEN
                };
                if block_len < min_len {
                    return Err(AcpiError::MalformedRecord);
                }
                let device_id = u16::from_le_bytes([block[4], block[5]]);
                let capability_offset = u16::from_le_bytes([block[6], block[7]]);
                let base_address = u64::from_le_bytes([
                    block[8], block[9], block[10], block[11], block[12], block[13], block[14],
                    block[15],
                ]);
                let pci_segment = u16::from_le_bytes([block[16], block[17]]);
                let iommu_info = u16::from_le_bytes([block[18], block[19]]);
                ivhd_units.push(IvhdUnit {
                    block_type,
                    flags,
                    device_id,
                    capability_offset,
                    base_address,
                    pci_segment,
                    iommu_info,
                });
            }
            _ => {}
        }
        offset += block_len;
    }

    Ok(Ivrs {
        iv_info,
        ivhd_units,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn build_ivrs(iv_info: u32, blocks: &[u8]) -> Vec<u8> {
        let len = IVRS_HEADER_LEN + blocks.len();
        let mut table = vec![0u8; len];
        table[0..4].copy_from_slice(b"IVRS");
        table[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        table[8] = 2; // revision 2
        table[36..40].copy_from_slice(&iv_info.to_le_bytes());
        table[IVRS_HEADER_LEN..].copy_from_slice(blocks);
        let sum = table.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        table[9] = 0u8.wrapping_sub(sum);
        table
    }

    fn build_ivhd_block(unit: IvhdUnit, total_len: u16) -> Vec<u8> {
        let mut block = vec![0u8; usize::from(total_len)];
        block[0] = unit.block_type;
        block[1] = unit.flags;
        block[2..4].copy_from_slice(&total_len.to_le_bytes());
        if block.len() >= 20 {
            block[4..6].copy_from_slice(&unit.device_id.to_le_bytes());
            block[6..8].copy_from_slice(&unit.capability_offset.to_le_bytes());
            block[8..16].copy_from_slice(&unit.base_address.to_le_bytes());
            block[16..18].copy_from_slice(&unit.pci_segment.to_le_bytes());
            block[18..20].copy_from_slice(&unit.iommu_info.to_le_bytes());
        }
        block
    }

    #[test]
    fn parses_single_ivhd_and_iv_info() {
        // PA=48, VA=48, EFRSup=1
        let iv_info = (48u32 << 15) | (48u32 << 8) | 1;
        let expected = IvhdUnit {
            block_type: IVRS_TYPE_IVHD_10,
            flags: 0x39,
            device_id: 0x0002,
            capability_offset: 0x0040,
            base_address: 0xfeb8_0000,
            pci_segment: 0,
            iommu_info: 0x0102,
        };
        let ivhd = build_ivhd_block(expected, 28); // 24-byte header + 4-byte device entry
        let table = build_ivrs(iv_info, &ivhd);
        let parsed = parse_ivrs(&table).unwrap();
        assert_eq!(parsed.iv_info, iv_info);
        assert_eq!(parsed.pa_size(), 48);
        assert_eq!(parsed.va_size(), 48);
        assert!(parsed.efr_supported());
        assert_eq!(parsed.ivhd_units.len(), 1);
        assert_eq!(parsed.ivhd_units[0], expected);
    }

    #[test]
    fn parses_multi_ivhd_types_and_skips_ivmd_blocks() {
        let mut blocks = Vec::new();
        blocks.extend_from_slice(&build_ivhd_block(
            IvhdUnit {
                block_type: IVRS_TYPE_IVHD_10,
                flags: 0x11,
                device_id: 0x0002,
                capability_offset: 0x0040,
                base_address: 0xfeb8_0000,
                pci_segment: 0,
                iommu_info: 0x0001,
            },
            24,
        ));
        // IVMD block (type 0x20, 32 bytes) must be cleanly skipped.
        let mut ivmd = vec![0u8; 32];
        ivmd[0] = 0x20;
        ivmd[1] = 0x03;
        ivmd[2..4].copy_from_slice(&32u16.to_le_bytes());
        blocks.extend_from_slice(&ivmd);
        blocks.extend_from_slice(&build_ivhd_block(
            IvhdUnit {
                block_type: IVRS_TYPE_IVHD_11,
                flags: 0x22,
                device_id: 0x4002,
                capability_offset: 0x0040,
                base_address: 0xfe00_0000,
                pci_segment: 1,
                iommu_info: 0x0002,
            },
            44,
        ));
        blocks.extend_from_slice(&build_ivhd_block(
            IvhdUnit {
                block_type: IVRS_TYPE_IVHD_40,
                flags: 0x44,
                device_id: 0x8002,
                capability_offset: 0x0060,
                base_address: 0x1_fec0_0000,
                pci_segment: 2,
                iommu_info: 0x0003,
            },
            40,
        ));

        let table = build_ivrs((48u32 << 15) | (48u32 << 8) | 1, &blocks);
        let parsed = parse_ivrs(&table).unwrap();
        assert_eq!(parsed.ivhd_units.len(), 3);
        assert_eq!(parsed.ivhd_units[0].block_type, IVRS_TYPE_IVHD_10);
        assert_eq!(parsed.ivhd_units[0].base_address, 0xfeb8_0000);
        assert_eq!(parsed.ivhd_units[0].pci_segment, 0);
        assert_eq!(parsed.ivhd_units[0].device_id, 0x0002);
        assert_eq!(parsed.ivhd_units[0].flags, 0x11);

        assert_eq!(parsed.ivhd_units[1].block_type, IVRS_TYPE_IVHD_11);
        assert_eq!(parsed.ivhd_units[1].base_address, 0xfe00_0000);
        assert_eq!(parsed.ivhd_units[1].pci_segment, 1);
        assert_eq!(parsed.ivhd_units[1].device_id, 0x4002);
        assert_eq!(parsed.ivhd_units[1].flags, 0x22);

        assert_eq!(parsed.ivhd_units[2].block_type, IVRS_TYPE_IVHD_40);
        assert_eq!(parsed.ivhd_units[2].base_address, 0x1_fec0_0000);
        assert_eq!(parsed.ivhd_units[2].pci_segment, 2);
        assert_eq!(parsed.ivhd_units[2].device_id, 0x8002);
        assert_eq!(parsed.ivhd_units[2].flags, 0x44);
    }

    #[test]
    fn rejects_bad_checksum_signature_and_short_header() {
        let ivhd = build_ivhd_block(
            IvhdUnit {
                block_type: IVRS_TYPE_IVHD_10,
                flags: 0,
                device_id: 2,
                capability_offset: 0x40,
                base_address: 0xfeb8_0000,
                pci_segment: 0,
                iommu_info: 0,
            },
            24,
        );
        let mut table = build_ivrs(1, &ivhd);
        table[10] ^= 0x01;
        assert_eq!(parse_ivrs(&table), Err(AcpiError::InvalidChecksum));

        // Wrong signature with valid checksum.
        let mut wrong_sig = build_ivrs(1, &ivhd);
        wrong_sig[0..4].copy_from_slice(b"DMAR");
        wrong_sig[9] = 0;
        let sum = wrong_sig.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        wrong_sig[9] = 0u8.wrapping_sub(sum);
        assert_eq!(parse_ivrs(&wrong_sig), Err(AcpiError::InvalidSignature));

        // Valid SDT checksum, but shorter than 48-byte IVRS header.
        let mut short = vec![0u8; SDT_HEADER_LEN + 8];
        short[0..4].copy_from_slice(b"IVRS");
        short[4..8].copy_from_slice(&((SDT_HEADER_LEN + 8) as u32).to_le_bytes());
        let sum = short.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
        short[9] = 0u8.wrapping_sub(sum);
        assert_eq!(parse_ivrs(&short), Err(AcpiError::InvalidLength));
    }

    #[test]
    fn rejects_truncated_and_malformed_blocks() {
        // Block length extends past end of table.
        let mut overrun = vec![0u8; 24];
        overrun[0] = IVRS_TYPE_IVHD_10;
        overrun[2..4].copy_from_slice(&40u16.to_le_bytes());
        assert_eq!(
            parse_ivrs(&build_ivrs(1, &overrun)),
            Err(AcpiError::MalformedRecord)
        );

        // Zero-length block must not infinite-loop.
        let zero_len = [IVRS_TYPE_IVHD_10, 0, 0, 0];
        assert_eq!(
            parse_ivrs(&build_ivrs(1, &zero_len)),
            Err(AcpiError::MalformedRecord)
        );

        let dummy = |block_type| IvhdUnit {
            block_type,
            flags: 0,
            device_id: 2,
            capability_offset: 0x40,
            base_address: 0xfeb8_0000,
            pci_segment: 0,
            iommu_info: 0,
        };

        // Legacy IVHD 0x10 shorter than 24 bytes.
        let short_10 = build_ivhd_block(dummy(IVRS_TYPE_IVHD_10), 16);
        assert_eq!(
            parse_ivrs(&build_ivrs(1, &short_10)),
            Err(AcpiError::MalformedRecord)
        );

        // Extended IVHD 0x11 and 0x40 shorter than 40 bytes.
        let short_11 = build_ivhd_block(dummy(IVRS_TYPE_IVHD_11), 32);
        assert_eq!(
            parse_ivrs(&build_ivrs(1, &short_11)),
            Err(AcpiError::MalformedRecord)
        );
        let short_40 = build_ivhd_block(dummy(IVRS_TYPE_IVHD_40), 36);
        assert_eq!(
            parse_ivrs(&build_ivrs(1, &short_40)),
            Err(AcpiError::MalformedRecord)
        );

        // Trailing partial block header (< 4 bytes).
        let trailing = [0x10, 0x00];
        assert_eq!(
            parse_ivrs(&build_ivrs(1, &trailing)),
            Err(AcpiError::MalformedRecord)
        );
    }
}
