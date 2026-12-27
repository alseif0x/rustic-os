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

/// `IVMD` block covering all devices in the system (AMD IOMMU Spec §5.2.2.2).
pub const IVRS_TYPE_IVMD_ALL: u8 = 0x20;
/// `IVMD` block covering a single PCI `DeviceID`.
pub const IVRS_TYPE_IVMD_SINGLE: u8 = 0x21;
/// `IVMD` block covering an inclusive PCI `DeviceID` range `[device_id..=auxiliary_data]`.
pub const IVRS_TYPE_IVMD_RANGE: u8 = 0x22;

/// `IVMD` flags bit 0: unity-map the memory range (`GPA == HPA`) into device I/O page tables.
pub const IVMD_FLAG_UNITY: u8 = 1 << 0;
/// `IVMD` flags bit 1: grant IOMMU Read (`IR`) permission for the range.
pub const IVMD_FLAG_IR: u8 = 1 << 1;
/// `IVMD` flags bit 2: grant IOMMU Write (`IW`) permission for the range.
pub const IVMD_FLAG_IW: u8 = 1 << 2;
/// `IVMD` flags bit 3: range specifies an Exclusion Range (not unity-mapped in I/O page tables).
pub const IVMD_FLAG_EXCLUSION_RANGE: u8 = 1 << 3;

const IVHD_10_MIN_LEN: usize = 24;
const IVHD_EXT_MIN_LEN: usize = 40;
const IVMD_MIN_LEN: usize = 32;
const IVMD_PAGE_SIZE: u64 = 4096;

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

/// One AMD-Vi I/O Virtualization Memory Definition (`IVMD`) block (`0x20`/`0x21`/`0x22`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IvmdEntry {
    /// Block type code (`0x20` = all devices, `0x21` = single device, `0x22` = device range).
    pub block_type: u8,
    /// `IVMD` flags byte (`Unity`, `IR`, `IW`, `ExclusionRange`).
    pub flags: u8,
    /// Target PCI `DeviceID` (`0x21`) or inclusive start `DeviceID` (`0x22`).
    pub device_id: u16,
    /// Auxiliary data: inclusive end `DeviceID` for `0x22` device range blocks.
    pub auxiliary_data: u16,
    /// Physical start address of the reserved memory region.
    pub start_address: u64,
    /// Length in bytes of the reserved memory region.
    pub memory_length: u64,
}

impl IvmdEntry {
    /// Returns `true` when `Unity` (`bit 0`) is set.
    pub const fn is_unity(&self) -> bool {
        (self.flags & IVMD_FLAG_UNITY) != 0
    }

    /// Returns `true` when `IR` (`bit 1`) is set.
    pub const fn allow_read(&self) -> bool {
        (self.flags & IVMD_FLAG_IR) != 0
    }

    /// Returns `true` when `IW` (`bit 2`) is set.
    pub const fn allow_write(&self) -> bool {
        (self.flags & IVMD_FLAG_IW) != 0
    }

    /// Returns `true` when `ExclusionRange` (`bit 3`) is set.
    pub const fn is_exclusion_range(&self) -> bool {
        (self.flags & IVMD_FLAG_EXCLUSION_RANGE) != 0
    }

    /// Returns `true` if this `IVMD` entry applies to PCI `devid` (`bus:dev.fn`).
    pub const fn applies_to(&self, devid: u16) -> bool {
        match self.block_type {
            IVRS_TYPE_IVMD_ALL => true,
            IVRS_TYPE_IVMD_SINGLE => devid == self.device_id,
            IVRS_TYPE_IVMD_RANGE => {
                self.device_id <= self.auxiliary_data
                    && devid >= self.device_id
                    && devid <= self.auxiliary_data
            }
            _ => false,
        }
    }

    /// Aligns `[start_address, start_address + memory_length)` to 4 KiB `(base_page, pages)`
    /// without arithmetic overflow, skipping zero-length, permissionless, and
    /// `ExclusionRange`-only blocks.
    pub const fn page_range(&self) -> Option<(u64, u64)> {
        if self.memory_length == 0 {
            return None;
        }
        if self.is_exclusion_range() && !self.is_unity() {
            return None;
        }
        if !self.is_unity() && !self.allow_read() && !self.allow_write() {
            return None;
        }
        let page_mask = IVMD_PAGE_SIZE - 1;
        let start = self.start_address & !page_mask;
        let Some(end_excl) = self.start_address.checked_add(self.memory_length) else {
            return None;
        };
        let Some(end_rounded) = end_excl.checked_add(page_mask) else {
            return None;
        };
        let end_aligned = end_rounded & !page_mask;
        let pages = (end_aligned - start) / IVMD_PAGE_SIZE;
        if pages == 0 {
            return None;
        }
        Some((start, pages))
    }
}

/// Parsed ACPI `IVRS` table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ivrs {
    /// Raw `IVInfo` field (offset `36..40`), encoding PA/VA/GV widths and EFR support.
    pub iv_info: u32,
    /// Discovered AMD-Vi `IVHD` hardware units (`type 0x10`, `0x11`, `0x40`).
    pub ivhd_units: Vec<IvhdUnit>,
    /// Discovered AMD-Vi `IVMD` reserved memory definitions (`type 0x20`, `0x21`, `0x22`).
    pub ivmd_entries: Vec<IvmdEntry>,
}

impl Ivrs {
    /// AMD-Vi MMIO register offsets within the 16 KiB (`4 * 4 KiB`) aperture.
    pub const MMIO_DEV_TAB_BASE: usize = 0x0000;
    pub const MMIO_CMD_BUF_BASE: usize = 0x0008;
    pub const MMIO_EVT_LOG_BASE: usize = 0x0010;
    pub const MMIO_CONTROL: usize = 0x0018;
    pub const MMIO_EXT_FEATURES: usize = 0x0030;
    pub const MMIO_CMD_BUF_HEAD: usize = 0x2000;
    pub const MMIO_CMD_BUF_TAIL: usize = 0x2008;
    pub const MMIO_EVT_LOG_HEAD: usize = 0x2010;
    pub const MMIO_EVT_LOG_TAIL: usize = 0x2018;
    pub const MMIO_STATUS: usize = 0x2020;
    /// Total AMD-Vi MMIO register aperture size (16 KiB = 4 consecutive 4 KiB pages).
    pub const MMIO_SIZE: usize = 0x4000;

    /// `MMIO_CONTROL` (`0x0018`) enable bits.
    pub const CTRL_IOMMU_EN: u64 = 1 << 0;
    pub const CTRL_EVENT_LOG_EN: u64 = 1 << 2;
    pub const CTRL_CMD_BUF_EN: u64 = 1 << 12;

    /// 4 KiB-aligned 52-bit physical address mask (`bits [51:12]`).
    pub const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

    /// Device Table Entry (`DTE`) word 0 bit definitions.
    pub const DTE_V: u64 = 1 << 0;
    pub const DTE_TV: u64 = 1 << 1;
    pub const DTE_MODE_4LEVEL: u64 = 4 << 9;
    pub const DTE_IR: u64 = 1 << 61;
    pub const DTE_IW: u64 = 1 << 62;

    /// 4-level AMD-Vi v1 I/O Page Table Entry (`IO PTE`) bit definitions.
    pub const IO_PTE_PR: u64 = 1 << 0;
    pub const IO_PTE_IR: u64 = 1 << 61;
    pub const IO_PTE_IW: u64 = 1 << 62;

    /// AMD-Vi Command Buffer opcodes (`word 0 bits [63:60]`).
    pub const CMD_COMPLETION_WAIT: u64 = 0x01;
    pub const CMD_INVALIDATE_DEVTAB_ENTRY: u64 = 0x02;
    pub const CMD_INVALIDATE_IOMMU_PAGES: u64 = 0x03;
    pub const CMD_INVALIDATE_IOMMU_ALL: u64 = 0x08;

    /// Special domain-wide invalidation address (`0x7FFF_FFFF_FFFF_F000`) with `S=1, PDE=1`.
    pub const INV_ALL_PAGES_ADDR: u64 = 0x7FFF_FFFF_FFFF_F000;
    /// Ring length encoding `0x8` (`2^8 = 256` 16-byte entries = 4 KiB = 1 page).
    pub const RING_LEN_256: u64 = 0x8;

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

    /// Packs a PCIe `(bus, device, function)` into its 16-bit AMD-Vi `DeviceID`.
    pub const fn devid_of(bus: u8, device: u8, function: u8) -> u16 {
        ((bus as u16) << 8) | (((device & 0x1F) as u16) << 3) | ((function & 0x07) as u16)
    }

    /// Encodes the 64-bit `DEV_TAB_BASE` (`0x0000`) register value for a contiguous
    /// Device Table of `pages` 4 KiB pages (`Size = (pages - 1) & 0x1FF`).
    pub const fn encode_devtab_base(phys_base: u64, pages: usize) -> u64 {
        let size = if pages == 0 {
            0
        } else if pages - 1 > 0x1FF {
            0x1FF
        } else {
            (pages - 1) as u64
        };
        (phys_base & Self::ADDR_MASK) | size
    }

    /// Encodes a 64-bit `CMD_BUF_BASE` (`0x0008`) or `EVT_LOG_BASE` (`0x0010`) register
    /// value with `len_code` (`0x8..=0xF`) in bits `[59:56]`.
    pub const fn encode_ring_base(phys_base: u64, len_code: u64) -> u64 {
        (phys_base & Self::ADDR_MASK) | ((len_code & 0xF) << 56)
    }

    /// Encodes a 256-bit (`4 * u64`) AMD-Vi Device Table Entry (`DTE`) in 4-level 48-bit
    /// translated mode (`V=1, TV=1, Mode=4, IR=1, IW=1`) bound to `pt_root_phys` and
    /// `domain_id`. Words 2 and 3 are zeroed with no reserved bits set.
    pub const fn encode_dte(pt_root_phys: u64, domain_id: u16) -> [u64; 4] {
        let word0 = Self::DTE_V
            | Self::DTE_TV
            | Self::DTE_MODE_4LEVEL
            | (pt_root_phys & Self::ADDR_MASK)
            | Self::DTE_IR
            | Self::DTE_IW;
        [word0, domain_id as u64, 0, 0]
    }

    /// Encodes a 64-bit AMD-Vi v1 I/O Page Table Entry (`next_level` = `3/2/1` for
    /// non-leaf directory entries L4->L3, L3->L2, L2->L1; `0` for L1 4 KiB leaf pages).
    pub const fn encode_io_pte(phys: u64, next_level: u8, read: bool, write: bool) -> u64 {
        let mut entry =
            Self::IO_PTE_PR | (((next_level & 0x7) as u64) << 9) | (phys & Self::ADDR_MASK);
        if read {
            entry |= Self::IO_PTE_IR;
        }
        if write {
            entry |= Self::IO_PTE_IW;
        }
        entry
    }

    /// Extracts the 9-bit page-table slot index (`0..512`) for 4-level walk `level` (`1..=4`).
    pub const fn io_pt_index(addr: u64, level: u8) -> usize {
        let shift = 12 + ((level - 1) as u32) * 9;
        ((addr >> shift) & 0x1FF) as usize
    }

    /// Encodes a 128-bit `COMPLETION_WAIT` (`opcode 0x01`, `S=1`, `I=0`, `F=0`) command
    /// that writes `store_data` to 8-byte-aligned physical address `store_phys`.
    pub const fn encode_cmd_completion_wait(store_phys: u64, store_data: u64) -> [u64; 2] {
        let word0 = (Self::CMD_COMPLETION_WAIT << 60) | (store_phys & 0x000F_FFFF_FFFF_FFF8) | 1;
        [word0, store_data]
    }

    /// Encodes a 128-bit `INVALIDATE_DEVTAB_ENTRY` (`opcode 0x02`) command for `devid`.
    pub const fn encode_cmd_inval_devtab_entry(devid: u16) -> [u64; 2] {
        [
            (Self::CMD_INVALIDATE_DEVTAB_ENTRY << 60) | (devid as u64),
            0,
        ]
    }

    /// Encodes a 128-bit `INVALIDATE_IOMMU_PAGES` (`opcode 0x03`) command for `domain_id`.
    pub const fn encode_cmd_inval_iommu_pages(
        domain_id: u16,
        addr: u64,
        size_bit: bool,
        pde: bool,
    ) -> [u64; 2] {
        let word0 = (Self::CMD_INVALIDATE_IOMMU_PAGES << 60) | ((domain_id as u64) << 32);
        let mut word1 = addr & 0xFFFF_FFFF_FFFF_F000;
        if size_bit {
            word1 |= 1 << 0;
        }
        if pde {
            word1 |= 1 << 1;
        }
        [word0, word1]
    }

    /// Encodes a domain-wide `INVALIDATE_IOMMU_PAGES` (`S=1, PDE=1, addr=0x7FFF_FFFF_FFFF_F000`).
    pub const fn encode_cmd_inval_domain_all(domain_id: u16) -> [u64; 2] {
        Self::encode_cmd_inval_iommu_pages(domain_id, Self::INV_ALL_PAGES_ADDR, true, true)
    }

    /// Encodes a 128-bit `INVALIDATE_IOMMU_ALL` (`opcode 0x08`) global cache invalidation command.
    pub const fn encode_cmd_inval_all() -> [u64; 2] {
        [Self::CMD_INVALIDATE_IOMMU_ALL << 60, 0]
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
    let mut ivmd_entries = Vec::new();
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
            IVRS_TYPE_IVMD_ALL | IVRS_TYPE_IVMD_SINGLE | IVRS_TYPE_IVMD_RANGE => {
                if block_len < IVMD_MIN_LEN {
                    return Err(AcpiError::MalformedRecord);
                }
                let device_id = u16::from_le_bytes([block[4], block[5]]);
                let auxiliary_data = u16::from_le_bytes([block[6], block[7]]);
                let start_address = u64::from_le_bytes([
                    block[16], block[17], block[18], block[19], block[20], block[21], block[22],
                    block[23],
                ]);
                let memory_length = u64::from_le_bytes([
                    block[24], block[25], block[26], block[27], block[28], block[29], block[30],
                    block[31],
                ]);
                ivmd_entries.push(IvmdEntry {
                    block_type,
                    flags,
                    device_id,
                    auxiliary_data,
                    start_address,
                    memory_length,
                });
            }
            _ => {}
        }
        offset += block_len;
    }

    Ok(Ivrs {
        iv_info,
        ivhd_units,
        ivmd_entries,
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

    fn build_ivmd_block(entry: IvmdEntry, total_len: u16) -> Vec<u8> {
        let mut block = vec![0u8; usize::from(total_len)];
        block[0] = entry.block_type;
        block[1] = entry.flags;
        block[2..4].copy_from_slice(&total_len.to_le_bytes());
        if block.len() >= 32 {
            block[4..6].copy_from_slice(&entry.device_id.to_le_bytes());
            block[6..8].copy_from_slice(&entry.auxiliary_data.to_le_bytes());
            block[16..24].copy_from_slice(&entry.start_address.to_le_bytes());
            block[24..32].copy_from_slice(&entry.memory_length.to_le_bytes());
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
        assert!(parsed.ivmd_entries.is_empty());
    }

    #[test]
    fn parses_multi_ivhd_types_and_ivmd_blocks() {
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
        let ivmd_all = IvmdEntry {
            block_type: IVRS_TYPE_IVMD_ALL,
            flags: IVMD_FLAG_UNITY | IVMD_FLAG_IR | IVMD_FLAG_IW,
            device_id: 0,
            auxiliary_data: 0,
            start_address: 0x000E_0000,
            memory_length: 0x2000,
        };
        blocks.extend_from_slice(&build_ivmd_block(ivmd_all, 32));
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
        assert_eq!(parsed.ivmd_entries, vec![ivmd_all]);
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

        // Truncated IVMD blocks (length < 32 bytes) must be rejected for all IVMD types.
        for block_type in [
            IVRS_TYPE_IVMD_ALL,
            IVRS_TYPE_IVMD_SINGLE,
            IVRS_TYPE_IVMD_RANGE,
        ] {
            let short_ivmd = build_ivmd_block(
                IvmdEntry {
                    block_type,
                    flags: IVMD_FLAG_UNITY | IVMD_FLAG_IR | IVMD_FLAG_IW,
                    device_id: 0x00FA,
                    auxiliary_data: 0x00FF,
                    start_address: 0x0010_0000,
                    memory_length: 0x1000,
                },
                24,
            );
            assert_eq!(
                parse_ivrs(&build_ivrs(1, &short_ivmd)),
                Err(AcpiError::MalformedRecord)
            );
            let off_by_one = build_ivmd_block(
                IvmdEntry {
                    block_type,
                    flags: IVMD_FLAG_UNITY,
                    device_id: 0,
                    auxiliary_data: 0,
                    start_address: 0,
                    memory_length: 0,
                },
                31,
            );
            assert_eq!(
                parse_ivrs(&build_ivrs(1, &off_by_one)),
                Err(AcpiError::MalformedRecord)
            );
        }
    }

    #[test]
    fn parses_ivmd_all_single_range_applies_to_and_page_range() {
        let all = IvmdEntry {
            block_type: IVRS_TYPE_IVMD_ALL,
            flags: IVMD_FLAG_UNITY | IVMD_FLAG_IR | IVMD_FLAG_IW,
            device_id: 0,
            auxiliary_data: 0,
            start_address: 0x0010_0000,
            memory_length: 0x2000,
        };
        let single = IvmdEntry {
            block_type: IVRS_TYPE_IVMD_SINGLE,
            flags: IVMD_FLAG_UNITY | IVMD_FLAG_IR,
            device_id: Ivrs::devid_of(0x00, 0x14, 0x0),
            auxiliary_data: 0,
            start_address: 0x0020_0800, // unaligned start, crosses into second page
            memory_length: 0x1000,
        };
        let range = IvmdEntry {
            block_type: IVRS_TYPE_IVMD_RANGE,
            flags: IVMD_FLAG_UNITY | IVMD_FLAG_IR | IVMD_FLAG_IW,
            device_id: Ivrs::devid_of(0x01, 0x00, 0x0),
            auxiliary_data: Ivrs::devid_of(0x01, 0x02, 0x7),
            start_address: 0x0030_0FFF, // 2 bytes crossing a 4 KiB page boundary
            memory_length: 2,
        };
        let excl = IvmdEntry {
            block_type: IVRS_TYPE_IVMD_ALL,
            flags: IVMD_FLAG_EXCLUSION_RANGE | IVMD_FLAG_IR | IVMD_FLAG_IW,
            device_id: 0,
            auxiliary_data: 0,
            start_address: 0x0040_0000,
            memory_length: 0x4000,
        };

        let mut blocks = Vec::new();
        blocks.extend_from_slice(&build_ivmd_block(all, 32));
        blocks.extend_from_slice(&build_ivmd_block(single, 32));
        blocks.extend_from_slice(&build_ivmd_block(range, 32));
        blocks.extend_from_slice(&build_ivmd_block(excl, 32));

        let parsed = parse_ivrs(&build_ivrs(1, &blocks)).unwrap();
        assert_eq!(parsed.ivmd_entries, vec![all, single, range, excl]);

        // Type 0x20: applies to all PCI DeviceIDs.
        assert!(all.applies_to(0x0000));
        assert!(all.applies_to(0x00FA));
        assert!(all.applies_to(0xFFFF));
        assert_eq!(all.page_range(), Some((0x0010_0000, 2)));
        assert!(
            all.is_unity() && all.allow_read() && all.allow_write() && !all.is_exclusion_range()
        );

        // Type 0x21: exact single PCI DeviceID match only.
        let xhci_devid = Ivrs::devid_of(0x00, 0x14, 0x0);
        assert!(single.applies_to(xhci_devid));
        assert!(!single.applies_to(xhci_devid - 1));
        assert!(!single.applies_to(xhci_devid + 1));
        assert_eq!(single.page_range(), Some((0x0020_0000, 2)));
        assert!(single.is_unity() && single.allow_read() && !single.allow_write());

        // Type 0x22: inclusive range [device_id..=auxiliary_data].
        assert!(range.applies_to(Ivrs::devid_of(0x01, 0x00, 0x0)));
        assert!(range.applies_to(Ivrs::devid_of(0x01, 0x01, 0x3)));
        assert!(range.applies_to(Ivrs::devid_of(0x01, 0x02, 0x7)));
        assert!(!range.applies_to(Ivrs::devid_of(0x00, 0x1F, 0x7)));
        assert!(!range.applies_to(Ivrs::devid_of(0x01, 0x03, 0x0)));
        assert_eq!(range.page_range(), Some((0x0030_0000, 2)));

        // Inverted range and unknown block type never match.
        let inverted = IvmdEntry {
            device_id: 0x0200,
            auxiliary_data: 0x0100,
            ..range
        };
        assert!(!inverted.applies_to(0x0150));
        let unknown = IvmdEntry {
            block_type: 0x23,
            ..all
        };
        assert!(!unknown.applies_to(0x0000));

        // ExclusionRange-only, zero-length, zero-flags, and u64 overflow cases return None.
        assert!(excl.is_exclusion_range() && !excl.is_unity());
        assert_eq!(excl.page_range(), None);
        assert_eq!(
            IvmdEntry {
                flags: IVMD_FLAG_EXCLUSION_RANGE,
                ..all
            }
            .page_range(),
            None
        );
        assert_eq!(
            IvmdEntry {
                memory_length: 0,
                ..all
            }
            .page_range(),
            None
        );
        assert_eq!(IvmdEntry { flags: 0, ..all }.page_range(), None);
        assert_eq!(
            IvmdEntry {
                start_address: u64::MAX - 0x10,
                memory_length: 0x100,
                ..all
            }
            .page_range(),
            None
        );
        assert_eq!(
            IvmdEntry {
                start_address: u64::MAX - 0x100,
                memory_length: 0x100,
                ..all
            }
            .page_range(),
            None
        );
        // Single unaligned byte fits in one 4 KiB page.
        assert_eq!(
            IvmdEntry {
                start_address: 0x0050_0FFF,
                memory_length: 1,
                ..all
            }
            .page_range(),
            Some((0x0050_0000, 1))
        );
    }

    #[test]
    fn amd_vi_dte_encoding_matches_spec() {
        let root_phys = 0x0000_0001_2345_6000u64;
        for domain_id in [1u16, 2, 17, 34, 0xFFFF] {
            let dte = Ivrs::encode_dte(root_phys | 0xFFF, domain_id);
            // Word 0: V=1, TV=1, Mode=4 (bits 11:9), RootPtr (bits 51:12), IR=1 (61), IW=1 (62).
            assert_eq!(dte[0] & 1, 1);
            assert_eq!((dte[0] >> 1) & 1, 1);
            assert_eq!((dte[0] >> 2) & 0x7F, 0);
            assert_eq!((dte[0] >> 9) & 0x7, 4);
            assert_eq!(dte[0] & Ivrs::ADDR_MASK, root_phys);
            assert_eq!((dte[0] >> 52) & 0x1FF, 0);
            assert_eq!((dte[0] >> 61) & 0x3, 0b11);
            assert_eq!(dte[0] >> 63, 0);
            // Word 1: DomainID in bits 15:0, all upper bits zero.
            assert_eq!(dte[1], u64::from(domain_id));
            // Words 2 & 3: zeroed.
            assert_eq!(dte[2], 0);
            assert_eq!(dte[3], 0);
        }
        assert_eq!(Ivrs::devid_of(0x00, 0x1F, 0x2), 0x00FA);
        assert_eq!(Ivrs::devid_of(0x03, 0x00, 0x1), 0x0301);
    }

    #[test]
    fn amd_vi_io_pte_encoding_and_indices_match_spec() {
        for (next_level, phys) in [
            (3u8, 0x0000_0000_0010_0000u64),
            (2u8, 0x0000_0000_0020_1000u64),
            (1u8, 0x0000_0000_0030_2000u64),
            (0u8, 0x0000_0001_ABCD_E000u64),
        ] {
            let rw = Ivrs::encode_io_pte(phys | 0xABC, next_level, true, true);
            assert_eq!(rw & 1, 1);
            assert_eq!((rw >> 1) & 0xFF, 0);
            assert_eq!((rw >> 9) & 0x7, u64::from(next_level));
            assert_eq!(rw & Ivrs::ADDR_MASK, phys);
            assert_eq!((rw >> 61) & 1, 1);
            assert_eq!((rw >> 62) & 1, 1);
            assert_eq!(rw >> 63, 0);
        }

        let ro = Ivrs::encode_io_pte(0x4000, 0, true, false);
        assert_eq!(ro & Ivrs::IO_PTE_IR, Ivrs::IO_PTE_IR);
        assert_eq!(ro & Ivrs::IO_PTE_IW, 0);

        let wo = Ivrs::encode_io_pte(0x4000, 0, false, true);
        assert_eq!(wo & Ivrs::IO_PTE_IR, 0);
        assert_eq!(wo & Ivrs::IO_PTE_IW, Ivrs::IO_PTE_IW);

        // 48-bit address split: L4=0x123, L3=0x145, L2=0x167, L1=0x189.
        let addr = (0x123u64 << 39) | (0x145u64 << 30) | (0x167u64 << 21) | (0x189u64 << 12);
        assert_eq!(Ivrs::io_pt_index(addr, 4), 0x123);
        assert_eq!(Ivrs::io_pt_index(addr, 3), 0x145);
        assert_eq!(Ivrs::io_pt_index(addr, 2), 0x167);
        assert_eq!(Ivrs::io_pt_index(addr, 1), 0x189);
    }

    #[test]
    fn amd_vi_registers_and_commands_match_spec() {
        // DEV_TAB_BASE: 16 pages => Size = 15 (0x00F).
        let devtab = Ivrs::encode_devtab_base(0x0020_0000, 16);
        assert_eq!(devtab & Ivrs::ADDR_MASK, 0x0020_0000);
        assert_eq!(devtab & 0x1FF, 15);
        assert_eq!(devtab & 0xE00, 0);
        // Clamp above max 512 pages (0x1FF).
        assert_eq!(Ivrs::encode_devtab_base(0x0040_0000, 1024) & 0x1FF, 0x1FF);

        // CMD_BUF_BASE / EVT_LOG_BASE: ComLen/EventLen = 8 (256 entries = 4 KiB) in bits 59:56.
        let ring = Ivrs::encode_ring_base(0x0050_0000, Ivrs::RING_LEN_256);
        assert_eq!(ring & Ivrs::ADDR_MASK, 0x0050_0000);
        assert_eq!((ring >> 56) & 0xF, 0x8);
        assert_eq!(ring >> 60, 0);

        // COMPLETION_WAIT (opcode 0x01, S=1, I=0, F=0, 8-byte aligned store address).
        let cw = Ivrs::encode_cmd_completion_wait(0x0060_0018, 0xCAFE_BABE_1234_5678);
        assert_eq!(cw[0] >> 60, Ivrs::CMD_COMPLETION_WAIT);
        assert_eq!((cw[0] >> 52) & 0xFF, 0);
        assert_eq!(cw[0] & 0x000F_FFFF_FFFF_FFF8, 0x0060_0018);
        assert_eq!(cw[0] & 0x7, 0x1);
        assert_eq!(cw[1], 0xCAFE_BABE_1234_5678);

        // INVALIDATE_DEVTAB_ENTRY (opcode 0x02, DeviceID in bits 15:0).
        let inv_dte = Ivrs::encode_cmd_inval_devtab_entry(0x00FA);
        assert_eq!(inv_dte[0] >> 60, Ivrs::CMD_INVALIDATE_DEVTAB_ENTRY);
        assert_eq!(inv_dte[0] & 0xFFFF, 0x00FA);
        assert_eq!((inv_dte[0] >> 16) & 0x0FFF_FFFF_FFFF, 0);
        assert_eq!(inv_dte[1], 0);

        // INVALIDATE_IOMMU_PAGES domain-wide (opcode 0x03, DomainID in 47:32, S=1, PDE=1).
        let inv_dom = Ivrs::encode_cmd_inval_domain_all(7);
        assert_eq!(inv_dom[0] >> 60, Ivrs::CMD_INVALIDATE_IOMMU_PAGES);
        assert_eq!((inv_dom[0] >> 32) & 0xFFFF, 7);
        assert_eq!(inv_dom[0] & 0xFFFF_FFFF, 0);
        assert_eq!((inv_dom[0] >> 48) & 0xFFF, 0);
        assert_eq!(inv_dom[1] & !0xFFF, Ivrs::INV_ALL_PAGES_ADDR);
        assert_eq!(inv_dom[1] & 0xFFF, 0x3);

        // INVALIDATE_IOMMU_ALL (opcode 0x08).
        let inv_all = Ivrs::encode_cmd_inval_all();
        assert_eq!(inv_all[0] >> 60, Ivrs::CMD_INVALIDATE_IOMMU_ALL);
        assert_eq!(inv_all[0] & 0x0FFF_FFFF_FFFF_FFFF, 0);
        assert_eq!(inv_all[1], 0);
    }

    #[test]
    fn amd_vi_software_io_pt_map_translate_unmap_reclaim_invariants() {
        // Pure host simulation of AMD-Vi 4-level Mode=4 I/O page table pool.
        struct FakeTablePool {
            tables: Vec<[u64; 512]>,
            allocated: Vec<bool>,
        }

        impl FakeTablePool {
            fn new() -> Self {
                Self {
                    tables: Vec::new(),
                    allocated: Vec::new(),
                }
            }

            fn alloc(&mut self) -> u64 {
                if let Some(idx) = self.allocated.iter().position(|&used| !used) {
                    self.allocated[idx] = true;
                    self.tables[idx] = [0u64; 512];
                    return ((idx as u64) + 1) * 4096;
                }
                self.tables.push([0u64; 512]);
                self.allocated.push(true);
                (self.tables.len() as u64) * 4096
            }

            fn free(&mut self, phys: u64) {
                let idx = (phys / 4096) as usize - 1;
                assert!(self.allocated[idx], "double free of frame {phys:#x}");
                self.allocated[idx] = false;
            }

            fn live_frames(&self) -> usize {
                self.allocated.iter().filter(|&&used| used).count()
            }

            fn table(&self, phys: u64) -> &[u64; 512] {
                &self.tables[(phys / 4096) as usize - 1]
            }

            fn table_mut(&mut self, phys: u64) -> &mut [u64; 512] {
                &mut self.tables[(phys / 4096) as usize - 1]
            }

            fn map(&mut self, root_phys: u64, iova: u64, host_phys: u64) -> bool {
                let mut table_phys = root_phys;
                for lvl in (2..=4u8).rev() {
                    let idx = Ivrs::io_pt_index(iova, lvl);
                    let entry = self.table(table_phys)[idx];
                    table_phys = if entry & Ivrs::IO_PTE_PR != 0 {
                        entry & Ivrs::ADDR_MASK
                    } else {
                        let child = self.alloc();
                        self.table_mut(table_phys)[idx] =
                            Ivrs::encode_io_pte(child, lvl - 1, true, true);
                        child
                    };
                }
                let leaf_idx = Ivrs::io_pt_index(iova, 1);
                let prev = self.table(table_phys)[leaf_idx];
                self.table_mut(table_phys)[leaf_idx] =
                    Ivrs::encode_io_pte(host_phys, 0, true, true);
                prev & Ivrs::IO_PTE_PR == 0
            }

            fn unmap(&mut self, root_phys: u64, iova: u64) -> bool {
                let mut path = [(0u64, 0usize); 4];
                let mut table_phys = root_phys;
                for (depth, slot) in path.iter_mut().enumerate() {
                    let lvl = 4 - (depth as u8);
                    let idx = Ivrs::io_pt_index(iova, lvl);
                    *slot = (table_phys, idx);
                    let entry = self.table(table_phys)[idx];
                    if entry & Ivrs::IO_PTE_PR == 0 {
                        return false;
                    }
                    if lvl > 1 {
                        table_phys = entry & Ivrs::ADDR_MASK;
                    }
                }
                self.table_mut(path[3].0)[path[3].1] = 0;
                for depth in (1..=3usize).rev() {
                    let child = path[depth].0;
                    if self.table(child).iter().any(|&e| e != 0) {
                        break;
                    }
                    self.table_mut(path[depth - 1].0)[path[depth - 1].1] = 0;
                    self.free(child);
                }
                true
            }

            /// Walks using exact AMD-Vi hardware rules (DTE + strictly decreasing NextLevel
            /// 4->3->2->1->0 + IR/IW permission ANDing at every level).
            fn hw_translate(&self, dte: [u64; 4], iova: u64) -> Option<(u64, bool, bool)> {
                if dte[0] & (Ivrs::DTE_V | Ivrs::DTE_TV) != (Ivrs::DTE_V | Ivrs::DTE_TV) {
                    return None;
                }
                let mut level = ((dte[0] >> 9) & 0x7) as u8;
                if level != 4 {
                    return None;
                }
                let mut allow_r = dte[0] & Ivrs::DTE_IR != 0;
                let mut allow_w = dte[0] & Ivrs::DTE_IW != 0;
                let mut table_phys = dte[0] & Ivrs::ADDR_MASK;
                loop {
                    let idx = Ivrs::io_pt_index(iova, level);
                    let pte = self.table(table_phys)[idx];
                    if pte & Ivrs::IO_PTE_PR == 0 {
                        return None;
                    }
                    allow_r &= pte & Ivrs::IO_PTE_IR != 0;
                    allow_w &= pte & Ivrs::IO_PTE_IW != 0;
                    let next = ((pte >> 9) & 0x7) as u8;
                    if next == 0 {
                        assert_eq!(level, 1);
                        let frame = pte & Ivrs::ADDR_MASK;
                        return Some((frame | (iova & 0xFFF), allow_r, allow_w));
                    }
                    assert!(next < level, "NextLevel must strictly decrease");
                    table_phys = pte & Ivrs::ADDR_MASK;
                    level = next;
                }
            }
        }

        let mut pool = FakeTablePool::new();
        let root = pool.alloc();
        let dte = Ivrs::encode_dte(root, 2);
        assert_eq!(pool.live_frames(), 1);

        // Strict default-deny: empty table rejects DMA translation.
        assert_eq!(pool.hw_translate(dte, 0x0010_0000), None);

        // Map two sibling pages in the same L1 table plus one page in a distant L4 slot.
        let p0 = 0x0010_0000u64;
        let p1 = 0x0010_1000u64;
        let p2 = 0x0080_0000_4000u64;
        assert!(pool.map(root, p0, p0));
        assert!(!pool.map(root, p0, p0)); // idempotent overwrite reports false
        assert!(pool.map(root, p1, p1));
        assert!(pool.map(root, p2, p2));
        // 1 root + 3 intermediate frames for p0/p1 + 3 intermediate frames for p2 = 7 frames.
        assert_eq!(pool.live_frames(), 7);

        assert_eq!(
            pool.hw_translate(dte, p0 + 0x123),
            Some((p0 + 0x123, true, true))
        );
        assert_eq!(
            pool.hw_translate(dte, p1 + 0x456),
            Some((p1 + 0x456, true, true))
        );
        assert_eq!(
            pool.hw_translate(dte, p2 + 0x789),
            Some((p2 + 0x789, true, true))
        );
        assert_eq!(pool.hw_translate(dte, p1 + 0x1000), None);

        // Unmapping p0 keeps p1's shared intermediate L3/L2/L1 tables intact.
        assert!(pool.unmap(root, p0));
        assert!(!pool.unmap(root, p0));
        assert_eq!(pool.live_frames(), 7);
        assert_eq!(pool.hw_translate(dte, p0), None);
        assert_eq!(pool.hw_translate(dte, p1), Some((p1, true, true)));

        // Unmapping p1 reclaims all 3 intermediate frames for the p0/p1 branch.
        assert!(pool.unmap(root, p1));
        assert_eq!(pool.live_frames(), 4);
        assert_eq!(pool.hw_translate(dte, p2), Some((p2, true, true)));

        // Unmapping p2 reclaims the remaining 3 intermediate frames -> back to root only!
        assert!(pool.unmap(root, p2));
        assert_eq!(pool.live_frames(), 1);
        assert_eq!(pool.hw_translate(dte, p2), None);
        assert!(pool.table(root).iter().all(|&e| e == 0));

        // 4-level I/O page-table simulation of IVMD pre-enable + per-driver domain mapping
        // and complete frame reclamation.
        let ivmd_all = IvmdEntry {
            block_type: IVRS_TYPE_IVMD_ALL,
            flags: IVMD_FLAG_UNITY | IVMD_FLAG_IR | IVMD_FLAG_IW,
            device_id: 0,
            auxiliary_data: 0,
            start_address: 0x000E_0800,
            memory_length: 0x1800, // aligns to [0xE0000, 0xE2000) -> 2 pages
        };
        let dev_xhci = Ivrs::devid_of(0x00, 0x14, 0x0);
        let dev_ahci = Ivrs::devid_of(0x00, 0x1F, 0x2);
        let ivmd_xhci = IvmdEntry {
            block_type: IVRS_TYPE_IVMD_SINGLE,
            flags: IVMD_FLAG_UNITY | IVMD_FLAG_IR | IVMD_FLAG_IW,
            device_id: dev_xhci,
            auxiliary_data: 0,
            start_address: 0x0050_0000,
            memory_length: 0x2000, // 2 pages
        };
        let ivmd_excl = IvmdEntry {
            block_type: IVRS_TYPE_IVMD_ALL,
            flags: IVMD_FLAG_EXCLUSION_RANGE,
            device_id: 0,
            auxiliary_data: 0,
            start_address: 0x0060_0000,
            memory_length: 0x1000,
        };
        let mut raw_blocks = Vec::new();
        raw_blocks.extend_from_slice(&build_ivmd_block(ivmd_all, 32));
        raw_blocks.extend_from_slice(&build_ivmd_block(ivmd_xhci, 32));
        raw_blocks.extend_from_slice(&build_ivmd_block(ivmd_excl, 32));
        let ivrs = parse_ivrs(&build_ivrs(1, &raw_blocks)).unwrap();

        let drv_root = pool.alloc();
        let drv_dte = Ivrs::encode_dte(drv_root, 3);
        let mut mapped_iova = Vec::new();
        for entry in &ivrs.ivmd_entries {
            if !entry.applies_to(dev_xhci) {
                continue;
            }
            if let Some((base, pages)) = entry.page_range() {
                for p in 0..pages {
                    let addr = base + p * IVMD_PAGE_SIZE;
                    assert!(pool.map(drv_root, addr, addr));
                    mapped_iova.push(addr);
                }
            }
        }
        assert_eq!(mapped_iova.len(), 4);
        // xHCI device sees BOTH ivmd_all and ivmd_xhci identity-mapped, but NOT ExclusionRange.
        assert_eq!(
            pool.hw_translate(drv_dte, 0x000E_0123),
            Some((0x000E_0123, true, true))
        );
        assert_eq!(
            pool.hw_translate(drv_dte, 0x0050_1456),
            Some((0x0050_1456, true, true))
        );
        assert_eq!(pool.hw_translate(drv_dte, 0x0060_0000), None);
        // AHCI device does NOT match ivmd_xhci.
        assert!(!ivmd_xhci.applies_to(dev_ahci));
        assert!(ivmd_all.applies_to(dev_ahci));

        // Release driver domain: unmapping all mapped IVMD pages + freeing drv_root leaks 0 frames.
        for addr in mapped_iova {
            assert!(pool.unmap(drv_root, addr));
        }
        assert!(pool.table(drv_root).iter().all(|&e| e == 0));
        pool.free(drv_root);
        assert_eq!(pool.live_frames(), 1);
    }
}
