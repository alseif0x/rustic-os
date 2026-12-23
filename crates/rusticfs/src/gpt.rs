// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` UEFI GPT partition table builder and verifier for bare-metal
//! RusticOS disk installation (`EFI System Partition` + `RusticFS Root Partition`).

use alloc::vec;
use alloc::vec::Vec;

pub const SECTOR_BYTES: usize = 512;
pub const GPT_ENTRY_COUNT: usize = 128;
pub const GPT_ENTRY_BYTES: usize = 128;
pub const GPT_ARRAY_SECTORS: u64 = ((GPT_ENTRY_COUNT * GPT_ENTRY_BYTES) / SECTOR_BYTES) as u64;

/// Standard UEFI EFI System Partition type GUID (`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`).
pub const EFI_SYSTEM_TYPE_GUID: [u8; 16] = [
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
];
/// Linux/RusticFS data partition type GUID (`0FC63DAF-8483-4772-8E79-3D69D8477DE4`).
pub const RUSTICFS_TYPE_GUID: [u8; 16] = [
    0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4,
];
pub const DEFAULT_DISK_GUID: [u8; 16] = *b"RUSTICOS\xb0\x07\x11\x22\x33\x44\x55\x66";
pub const DEFAULT_ESP_PART_GUID: [u8; 16] = [
    b'R', b'U', b'S', b'T', b'E', b'S', b'P', b'1', 0, 0, 0, 0, 0, 0, 0, 1,
];
pub const DEFAULT_ROOT_PART_GUID: [u8; 16] = [
    b'R', b'U', b'S', b'T', b'R', b'F', b'S', b'2', 0, 0, 0, 0, 0, 0, 0, 2,
];

/// Partition specification written into the GPT Partition Entry Array.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GptPartitionSpec<'a> {
    pub type_guid: [u8; 16],
    pub unique_guid: [u8; 16],
    pub first_lba: u64,
    pub last_lba: u64,
    pub name: &'a str,
}

/// Discovered inclusive LBA range of one partition inside a validated UEFI GPT table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GptPartitionRange {
    pub first_lba: u64,
    pub last_lba: u64,
}

impl GptPartitionRange {
    /// Total number of 512-byte sectors in this partition (inclusive range).
    pub const fn sector_count(self) -> u64 {
        self.last_lba
            .saturating_sub(self.first_lba)
            .saturating_add(1)
    }
}

/// Complete serialized GPT metadata blocks ready to write to LBA 0..33 and backup LBAs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GptMetadata {
    pub total_sectors: u64,
    pub protective_mbr: [u8; SECTOR_BYTES],
    pub primary_header: [u8; SECTOR_BYTES],
    pub backup_header: [u8; SECTOR_BYTES],
    pub entries: Vec<u8>,
    pub entries_crc32: u32,
    pub backup_entries_lba: u64,
    pub backup_header_lba: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GptError {
    DiskTooSmall,
    InvalidPartitionRange,
    TooManyPartitions,
    InvalidMbr,
    InvalidHeader,
    ChecksumMismatch,
}

/// Standard IEEE 802.3 CRC-32 used by UEFI GPT headers and partition arrays.
pub fn ieee_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn build_protective_mbr(total_sectors: u64) -> [u8; SECTOR_BYTES] {
    let mut mbr = [0u8; SECTOR_BYTES];
    let last_lba = total_sectors.saturating_sub(1).min(u64::from(u32::MAX)) as u32;
    mbr[446] = 0x00;
    mbr[447..450].copy_from_slice(&[0x00, 0x02, 0x00]);
    mbr[450] = 0xEE;
    mbr[451..454].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
    mbr[454..458].copy_from_slice(&1u32.to_le_bytes());
    mbr[458..462].copy_from_slice(&last_lba.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    mbr
}

fn encode_entry(spec: &GptPartitionSpec<'_>) -> [u8; GPT_ENTRY_BYTES] {
    let mut out = [0u8; GPT_ENTRY_BYTES];
    out[0..16].copy_from_slice(&spec.type_guid);
    out[16..32].copy_from_slice(&spec.unique_guid);
    out[32..40].copy_from_slice(&spec.first_lba.to_le_bytes());
    out[40..48].copy_from_slice(&spec.last_lba.to_le_bytes());
    // Attributes = 0 (48..56)
    let mut pos = 56usize;
    for unit in spec.name.encode_utf16() {
        if pos + 2 > GPT_ENTRY_BYTES {
            break;
        }
        out[pos..pos + 2].copy_from_slice(&unit.to_le_bytes());
        pos += 2;
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn build_header(
    current_lba: u64,
    backup_lba: u64,
    first_usable_lba: u64,
    last_usable_lba: u64,
    disk_guid: [u8; 16],
    entries_lba: u64,
    entries_crc32: u32,
) -> [u8; SECTOR_BYTES] {
    let mut hdr = [0u8; SECTOR_BYTES];
    hdr[0..8].copy_from_slice(b"EFI PART");
    hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
    // [16..20] = CRC32 placeholder (0)
    // [20..24] = reserved (0)
    hdr[24..32].copy_from_slice(&current_lba.to_le_bytes());
    hdr[32..40].copy_from_slice(&backup_lba.to_le_bytes());
    hdr[40..48].copy_from_slice(&first_usable_lba.to_le_bytes());
    hdr[48..56].copy_from_slice(&last_usable_lba.to_le_bytes());
    hdr[56..72].copy_from_slice(&disk_guid);
    hdr[72..80].copy_from_slice(&entries_lba.to_le_bytes());
    hdr[80..84].copy_from_slice(&(GPT_ENTRY_COUNT as u32).to_le_bytes());
    hdr[84..88].copy_from_slice(&(GPT_ENTRY_BYTES as u32).to_le_bytes());
    hdr[88..92].copy_from_slice(&entries_crc32.to_le_bytes());
    let crc = ieee_crc32(&hdr[0..92]);
    hdr[16..20].copy_from_slice(&crc.to_le_bytes());
    hdr
}

/// Builds Protective MBR, Primary/Backup GPT headers, and 128-entry partition array.
pub fn build_gpt_metadata(
    total_sectors: u64,
    disk_guid: [u8; 16],
    partitions: &[GptPartitionSpec<'_>],
) -> Result<GptMetadata, GptError> {
    if total_sectors < 2 + GPT_ARRAY_SECTORS * 2 + 2 {
        return Err(GptError::DiskTooSmall);
    }
    if partitions.len() > GPT_ENTRY_COUNT {
        return Err(GptError::TooManyPartitions);
    }

    let backup_header_lba = total_sectors - 1;
    let backup_entries_lba = backup_header_lba - GPT_ARRAY_SECTORS;
    let first_usable_lba = 2 + GPT_ARRAY_SECTORS;
    let last_usable_lba = backup_entries_lba - 1;

    let mut entries = vec![0u8; GPT_ENTRY_COUNT * GPT_ENTRY_BYTES];
    for (idx, part) in partitions.iter().enumerate() {
        if part.first_lba < first_usable_lba
            || part.last_lba > last_usable_lba
            || part.first_lba > part.last_lba
        {
            return Err(GptError::InvalidPartitionRange);
        }
        let encoded = encode_entry(part);
        let off = idx * GPT_ENTRY_BYTES;
        entries[off..off + GPT_ENTRY_BYTES].copy_from_slice(&encoded);
    }
    let entries_crc32 = ieee_crc32(&entries);

    let protective_mbr = build_protective_mbr(total_sectors);
    let primary_header = build_header(
        1,
        backup_header_lba,
        first_usable_lba,
        last_usable_lba,
        disk_guid,
        2,
        entries_crc32,
    );
    let backup_header = build_header(
        backup_header_lba,
        1,
        first_usable_lba,
        last_usable_lba,
        disk_guid,
        backup_entries_lba,
        entries_crc32,
    );

    Ok(GptMetadata {
        total_sectors,
        protective_mbr,
        primary_header,
        backup_header,
        entries,
        entries_crc32,
        backup_entries_lba,
        backup_header_lba,
    })
}

/// Verifies Protective MBR, Primary/Backup GPT header CRC32s, and Partition Entry Array CRC32.
pub fn verify_gpt_sectors(
    mbr: &[u8; SECTOR_BYTES],
    primary_hdr: &[u8; SECTOR_BYTES],
    backup_hdr: &[u8; SECTOR_BYTES],
    entries: &[u8],
    total_sectors: u64,
) -> Result<u32, GptError> {
    if mbr[510] != 0x55 || mbr[511] != 0xAA || mbr[450] != 0xEE {
        return Err(GptError::InvalidMbr);
    }
    if entries.len() != GPT_ENTRY_COUNT * GPT_ENTRY_BYTES {
        return Err(GptError::InvalidHeader);
    }
    let calc_entries_crc = ieee_crc32(entries);

    for (hdr, expected_cur, expected_entries_lba) in [
        (primary_hdr, 1u64, 2u64),
        (
            backup_hdr,
            total_sectors.saturating_sub(1),
            total_sectors.saturating_sub(1 + GPT_ARRAY_SECTORS),
        ),
    ] {
        if &hdr[0..8] != b"EFI PART" {
            return Err(GptError::InvalidHeader);
        }
        let rev = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
        let sz = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
        if rev != 0x0001_0000 || sz != 92 {
            return Err(GptError::InvalidHeader);
        }
        let stored_crc = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
        let mut copy = [0u8; 92];
        copy.copy_from_slice(&hdr[0..92]);
        copy[16..20].fill(0);
        if ieee_crc32(&copy) != stored_crc {
            return Err(GptError::ChecksumMismatch);
        }
        let cur = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
        let ent_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap());
        let ent_crc = u32::from_le_bytes([hdr[88], hdr[89], hdr[90], hdr[91]]);
        if cur != expected_cur || ent_lba != expected_entries_lba || ent_crc != calc_entries_crc {
            return Err(GptError::ChecksumMismatch);
        }
    }
    Ok(calc_entries_crc)
}

/// Validates a Protective MBR, Primary GPT header (LBA 1), and 128-entry partition array
/// (LBAs 2..33), returning the first partition matching `type_guid`.
pub fn find_partition_by_type_guid(
    mbr: &[u8; SECTOR_BYTES],
    primary_hdr: &[u8; SECTOR_BYTES],
    entries: &[u8],
    type_guid: &[u8; 16],
) -> Option<GptPartitionRange> {
    if mbr[510] != 0x55 || mbr[511] != 0xAA || mbr[450] != 0xEE {
        return None;
    }
    if entries.len() != GPT_ENTRY_COUNT * GPT_ENTRY_BYTES {
        return None;
    }
    if &primary_hdr[0..8] != b"EFI PART" {
        return None;
    }
    let rev = u32::from_le_bytes([
        primary_hdr[8],
        primary_hdr[9],
        primary_hdr[10],
        primary_hdr[11],
    ]);
    let sz = u32::from_le_bytes([
        primary_hdr[12],
        primary_hdr[13],
        primary_hdr[14],
        primary_hdr[15],
    ]);
    if rev != 0x0001_0000 || sz != 92 {
        return None;
    }
    let stored_crc = u32::from_le_bytes([
        primary_hdr[16],
        primary_hdr[17],
        primary_hdr[18],
        primary_hdr[19],
    ]);
    let mut copy = [0u8; 92];
    copy.copy_from_slice(&primary_hdr[0..92]);
    copy[16..20].fill(0);
    if ieee_crc32(&copy) != stored_crc {
        return None;
    }
    let cur = u64::from_le_bytes(primary_hdr[24..32].try_into().ok()?);
    let first_usable = u64::from_le_bytes(primary_hdr[40..48].try_into().ok()?);
    let last_usable = u64::from_le_bytes(primary_hdr[48..56].try_into().ok()?);
    let ent_lba = u64::from_le_bytes(primary_hdr[72..80].try_into().ok()?);
    let ent_cnt = u32::from_le_bytes(primary_hdr[80..84].try_into().ok()?);
    let ent_sz = u32::from_le_bytes(primary_hdr[84..88].try_into().ok()?);
    let ent_crc = u32::from_le_bytes(primary_hdr[88..92].try_into().ok()?);
    if cur != 1
        || ent_lba != 2
        || ent_cnt != GPT_ENTRY_COUNT as u32
        || ent_sz != GPT_ENTRY_BYTES as u32
        || ent_crc != ieee_crc32(entries)
    {
        return None;
    }

    for chunk in entries.as_chunks::<GPT_ENTRY_BYTES>().0 {
        if &chunk[0..16] == type_guid {
            let first_lba = u64::from_le_bytes(chunk[32..40].try_into().ok()?);
            let last_lba = u64::from_le_bytes(chunk[40..48].try_into().ok()?);
            if first_lba >= first_usable && last_lba <= last_usable && first_lba <= last_lba {
                return Some(GptPartitionRange {
                    first_lba,
                    last_lba,
                });
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_verifies_standard_rusticos_uefi_gpt_layout() {
        let total_sectors = 266_240u64; // 130 MiB
        let parts = [
            GptPartitionSpec {
                type_guid: EFI_SYSTEM_TYPE_GUID,
                unique_guid: DEFAULT_ESP_PART_GUID,
                first_lba: 2048,
                last_lba: 133_119,
                name: "RusticOS EFI",
            },
            GptPartitionSpec {
                type_guid: RUSTICFS_TYPE_GUID,
                unique_guid: DEFAULT_ROOT_PART_GUID,
                first_lba: 133_120,
                last_lba: 264_191,
                name: "RusticOS Root",
            },
        ];
        let meta = build_gpt_metadata(total_sectors, DEFAULT_DISK_GUID, &parts).unwrap();
        let crc = verify_gpt_sectors(
            &meta.protective_mbr,
            &meta.primary_header,
            &meta.backup_header,
            &meta.entries,
            total_sectors,
        )
        .unwrap();
        assert_eq!(crc, meta.entries_crc32);

        assert_eq!(
            find_partition_by_type_guid(
                &meta.protective_mbr,
                &meta.primary_header,
                &meta.entries,
                &EFI_SYSTEM_TYPE_GUID
            ),
            Some(GptPartitionRange {
                first_lba: 2048,
                last_lba: 133_119
            })
        );
        assert_eq!(
            find_partition_by_type_guid(
                &meta.protective_mbr,
                &meta.primary_header,
                &meta.entries,
                &RUSTICFS_TYPE_GUID
            ),
            Some(GptPartitionRange {
                first_lba: 133_120,
                last_lba: 264_191
            })
        );
        assert_eq!(
            find_partition_by_type_guid(
                &[0u8; SECTOR_BYTES],
                &meta.primary_header,
                &meta.entries,
                &RUSTICFS_TYPE_GUID
            ),
            None
        );

        let mut bad_hdr = meta.primary_header;
        bad_hdr[30] ^= 1;
        assert_eq!(
            find_partition_by_type_guid(
                &meta.protective_mbr,
                &bad_hdr,
                &meta.entries,
                &RUSTICFS_TYPE_GUID
            ),
            None
        );
        assert_eq!(
            verify_gpt_sectors(
                &meta.protective_mbr,
                &bad_hdr,
                &meta.backup_header,
                &meta.entries,
                total_sectors
            ),
            Err(GptError::ChecksumMismatch)
        );
    }
}
