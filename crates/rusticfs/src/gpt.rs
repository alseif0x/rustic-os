// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` UEFI GPT partition table builder and verifier for bare-metal
//! RusticOS disk installation (`EFI System Partition` + `RusticFS Root Partition`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

pub const SECTOR_BYTES: usize = 512;
pub const GPT_ENTRY_COUNT: usize = 128;
pub const GPT_ENTRY_BYTES: usize = 128;
pub const GPT_ARRAY_SECTORS: u64 = ((GPT_ENTRY_COUNT * GPT_ENTRY_BYTES) / SECTOR_BYTES) as u64;
/// Standard 1 MiB partition alignment in 512-byte sectors.
pub const GPT_ALIGN_1MIB_SECTORS: u64 = 2048;

/// Standard UEFI EFI System Partition type GUID (`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`).
pub const EFI_SYSTEM_TYPE_GUID: [u8; 16] = [
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
];
/// Linux/RusticFS data partition type GUID (`0FC63DAF-8483-4772-8E79-3D69D8477DE4`).
pub const RUSTICFS_TYPE_GUID: [u8; 16] = [
    0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4,
];
/// Microsoft Basic Data partition type GUID (`EBD0A0A2-B9E5-4433-87C0-68B6B72699C7`, NTFS/FAT/exFAT).
pub const MS_BASIC_DATA_TYPE_GUID: [u8; 16] = [
    0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7,
];
/// Microsoft Reserved (MSR) partition type GUID (`E3C9E316-0B5C-4DB8-817D-F92DF00215AE`).
pub const MS_RESERVED_TYPE_GUID: [u8; 16] = [
    0x16, 0xe3, 0xc9, 0xe3, 0x5c, 0x0b, 0xb8, 0x4d, 0x81, 0x7d, 0xf9, 0x2d, 0xf0, 0x02, 0x15, 0xae,
];
/// Windows Recovery Environment partition type GUID (`DE94BBA4-06D1-4D40-A16A-BFD50179D6AC`).
pub const WIN_RECOVERY_TYPE_GUID: [u8; 16] = [
    0xa4, 0xbb, 0x94, 0xde, 0xd1, 0x06, 0x40, 0x4d, 0xa1, 0x6a, 0xbf, 0xd5, 0x01, 0x79, 0xd6, 0xac,
];
/// Linux swap partition type GUID (`0657FD6D-A4AB-43C4-84E5-0933C84B4F4F`).
pub const LINUX_SWAP_TYPE_GUID: [u8; 16] = [
    0x6d, 0xfd, 0x57, 0x06, 0xab, 0xa4, 0xc4, 0x43, 0x84, 0xe5, 0x09, 0x33, 0xc8, 0x4b, 0x4f, 0x4f,
];
/// Apple APFS container type GUID (`7C3457EF-0000-11AA-AA11-00306543ECAC`).
pub const APPLE_APFS_TYPE_GUID: [u8; 16] = [
    0xef, 0x57, 0x34, 0x7c, 0x00, 0x00, 0xaa, 0x11, 0xaa, 0x11, 0x00, 0x30, 0x65, 0x43, 0xec, 0xac,
];
pub const DEFAULT_DISK_GUID: [u8; 16] = *b"RUSTICOS\xb0\x07\x11\x22\x33\x44\x55\x66";
pub const DEFAULT_ESP_PART_GUID: [u8; 16] = [
    b'R', b'U', b'S', b'T', b'E', b'S', b'P', b'1', 0, 0, 0, 0, 0, 0, 0, 1,
];
pub const DEFAULT_ROOT_PART_GUID: [u8; 16] = [
    b'R', b'U', b'S', b'T', b'R', b'F', b'S', b'2', 0, 0, 0, 0, 0, 0, 0, 2,
];

/// High-level OS / role classification of an existing GPT partition entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GptOsHint {
    EfiSystem,
    Windows,
    Linux,
    RusticOs,
    Apple,
    Other,
}

/// Decoded non-empty GPT partition entry preserving its slot index and metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GptPartitionEntry {
    pub slot: usize,
    pub type_guid: [u8; 16],
    pub unique_guid: [u8; 16],
    pub first_lba: u64,
    pub last_lba: u64,
    pub attributes: u64,
    pub name: String,
    pub os_hint: GptOsHint,
}

impl GptPartitionEntry {
    pub const fn sector_count(&self) -> u64 {
        self.last_lba
            .saturating_sub(self.first_lba)
            .saturating_add(1)
    }

    pub const fn mib(&self) -> u64 {
        (self.sector_count().saturating_mul(SECTOR_BYTES as u64)) / (1024 * 1024)
    }

    pub const fn range(&self) -> GptPartitionRange {
        GptPartitionRange {
            first_lba: self.first_lba,
            last_lba: self.last_lba,
        }
    }
}

/// Validated view of an existing UEFI GPT table, retaining the exact raw 128-entry
/// byte array so non-destructive updates never perturb existing OS partition entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedGptTable {
    pub disk_guid: [u8; 16],
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub backup_lba: u64,
    pub entries_raw: Vec<u8>,
    pub partitions: Vec<GptPartitionEntry>,
}

impl ParsedGptTable {
    /// Returns the first EFI System Partition (`EFI_SYSTEM_TYPE_GUID`), if present.
    pub fn esp(&self) -> Option<&GptPartitionEntry> {
        self.partitions
            .iter()
            .find(|p| p.type_guid == EFI_SYSTEM_TYPE_GUID)
    }

    /// Returns whether a RusticOS Root partition already exists in this table.
    pub fn has_rusticos_root(&self) -> bool {
        self.partitions
            .iter()
            .any(|p| p.os_hint == GptOsHint::RusticOs)
    }

    /// Returns a concise detected-OS summary label for installer UI and telemetry.
    pub fn detected_os_label(&self) -> &'static str {
        let mut has_win = false;
        let mut has_linux = false;
        let mut has_rustic = false;
        let mut has_apple = false;
        let mut has_other = false;
        for part in &self.partitions {
            match part.os_hint {
                GptOsHint::EfiSystem => {}
                GptOsHint::Windows => has_win = true,
                GptOsHint::Linux => has_linux = true,
                GptOsHint::RusticOs => has_rustic = true,
                GptOsHint::Apple => has_apple = true,
                GptOsHint::Other => has_other = true,
            }
        }
        match (has_win, has_linux, has_rustic, has_apple) {
            (true, true, _, _) => "Windows+Linux",
            (true, false, true, _) => "Windows+RusticOS",
            (true, false, false, _) => "Windows",
            (false, true, true, _) => "Linux+RusticOS",
            (false, true, false, _) => "Linux",
            (false, false, true, _) => "RusticOS",
            (false, false, false, true) => "macOS",
            (false, false, false, false) => {
                if has_other {
                    "Data"
                } else {
                    "Empty"
                }
            }
        }
    }
}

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
    if !has_protective_mbr(mbr) {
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

fn has_protective_mbr(mbr: &[u8; SECTOR_BYTES]) -> bool {
    if mbr[510] != 0x55 || mbr[511] != 0xAA {
        return false;
    }
    (0..4).any(|slot| mbr[446 + slot * 16 + 4] == 0xEE)
}

fn decode_utf16le_name(raw: &[u8]) -> String {
    let mut units = Vec::with_capacity(raw.len() / 2);
    for pair in raw.as_chunks::<2>().0 {
        let u = u16::from_le_bytes(*pair);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
}

fn classify_partition(type_guid: &[u8; 16], unique_guid: &[u8; 16], name: &str) -> GptOsHint {
    if *type_guid == EFI_SYSTEM_TYPE_GUID {
        GptOsHint::EfiSystem
    } else if *type_guid == MS_BASIC_DATA_TYPE_GUID
        || *type_guid == MS_RESERVED_TYPE_GUID
        || *type_guid == WIN_RECOVERY_TYPE_GUID
    {
        GptOsHint::Windows
    } else if *type_guid == RUSTICFS_TYPE_GUID {
        if *unique_guid == DEFAULT_ROOT_PART_GUID || name.starts_with("RusticOS") {
            GptOsHint::RusticOs
        } else {
            GptOsHint::Linux
        }
    } else if *type_guid == LINUX_SWAP_TYPE_GUID {
        GptOsHint::Linux
    } else if *type_guid == APPLE_APFS_TYPE_GUID {
        GptOsHint::Apple
    } else {
        GptOsHint::Other
    }
}

/// Validates and parses an existing UEFI GPT table (Protective MBR, Primary GPT header,
/// and 128-entry partition array) into [`ParsedGptTable`].
pub fn parse_gpt_table(
    mbr: &[u8; SECTOR_BYTES],
    primary_hdr: &[u8; SECTOR_BYTES],
    entries: &[u8],
) -> Result<ParsedGptTable, GptError> {
    if !has_protective_mbr(mbr) {
        return Err(GptError::InvalidMbr);
    }
    if entries.len() != GPT_ENTRY_COUNT * GPT_ENTRY_BYTES {
        return Err(GptError::InvalidHeader);
    }
    if &primary_hdr[0..8] != b"EFI PART" {
        return Err(GptError::InvalidHeader);
    }
    let rev = u32::from_le_bytes(primary_hdr[8..12].try_into().unwrap());
    let sz = u32::from_le_bytes(primary_hdr[12..16].try_into().unwrap());
    if rev != 0x0001_0000 || sz < 92 || (sz as usize) > SECTOR_BYTES {
        return Err(GptError::InvalidHeader);
    }
    let stored_crc = u32::from_le_bytes(primary_hdr[16..20].try_into().unwrap());
    let mut copy = primary_hdr[0..sz as usize].to_vec();
    copy[16..20].fill(0);
    if ieee_crc32(&copy) != stored_crc {
        return Err(GptError::ChecksumMismatch);
    }
    let cur = u64::from_le_bytes(primary_hdr[24..32].try_into().unwrap());
    let backup_lba = u64::from_le_bytes(primary_hdr[32..40].try_into().unwrap());
    let first_usable_lba = u64::from_le_bytes(primary_hdr[40..48].try_into().unwrap());
    let last_usable_lba = u64::from_le_bytes(primary_hdr[48..56].try_into().unwrap());
    let mut disk_guid = [0u8; 16];
    disk_guid.copy_from_slice(&primary_hdr[56..72]);
    let ent_lba = u64::from_le_bytes(primary_hdr[72..80].try_into().unwrap());
    let ent_cnt = u32::from_le_bytes(primary_hdr[80..84].try_into().unwrap());
    let ent_sz = u32::from_le_bytes(primary_hdr[84..88].try_into().unwrap());
    let ent_crc = u32::from_le_bytes(primary_hdr[88..92].try_into().unwrap());
    if cur != 1
        || ent_lba != 2
        || ent_cnt != GPT_ENTRY_COUNT as u32
        || ent_sz != GPT_ENTRY_BYTES as u32
        || first_usable_lba > last_usable_lba
    {
        return Err(GptError::InvalidHeader);
    }
    if ent_crc != ieee_crc32(entries) {
        return Err(GptError::ChecksumMismatch);
    }

    let mut partitions = Vec::new();
    for (slot, chunk) in entries.as_chunks::<GPT_ENTRY_BYTES>().0.iter().enumerate() {
        let mut type_guid = [0u8; 16];
        type_guid.copy_from_slice(&chunk[0..16]);
        if type_guid == [0u8; 16] {
            continue;
        }
        let mut unique_guid = [0u8; 16];
        unique_guid.copy_from_slice(&chunk[16..32]);
        let first_lba = u64::from_le_bytes(chunk[32..40].try_into().unwrap());
        let last_lba = u64::from_le_bytes(chunk[40..48].try_into().unwrap());
        let attributes = u64::from_le_bytes(chunk[48..56].try_into().unwrap());
        if first_lba < first_usable_lba || last_lba > last_usable_lba || first_lba > last_lba {
            return Err(GptError::InvalidPartitionRange);
        }
        let name = decode_utf16le_name(&chunk[56..GPT_ENTRY_BYTES]);
        let os_hint = classify_partition(&type_guid, &unique_guid, &name);
        partitions.push(GptPartitionEntry {
            slot,
            type_guid,
            unique_guid,
            first_lba,
            last_lba,
            attributes,
            name,
            os_hint,
        });
    }

    Ok(ParsedGptTable {
        disk_guid,
        first_usable_lba,
        last_usable_lba,
        backup_lba,
        entries_raw: entries.to_vec(),
        partitions,
    })
}

const fn align_up(value: u64, align: u64) -> Option<u64> {
    if align <= 1 {
        return Some(value);
    }
    let rem = value % align;
    if rem == 0 {
        Some(value)
    } else {
        value.checked_add(align - rem)
    }
}

/// Scans an existing validated GPT table and returns all unallocated free-space ranges
/// aligned up to `align_sectors` with at least `min_sectors` contiguous sectors.
pub fn find_free_gpt_gaps(
    table: &ParsedGptTable,
    align_sectors: u64,
    min_sectors: u64,
) -> Vec<GptPartitionRange> {
    let mut occupied: Vec<(u64, u64)> = table
        .partitions
        .iter()
        .map(|p| (p.first_lba, p.last_lba))
        .collect();
    occupied.sort_unstable_by_key(|&(start, _)| start);

    let mut gaps = Vec::new();
    let mut cursor = table.first_usable_lba;

    let mut push_gap = |raw_start: u64, raw_end: u64| {
        if raw_start > raw_end {
            return;
        }
        let Some(aligned_start) = align_up(raw_start, align_sectors) else {
            return;
        };
        if aligned_start <= raw_end {
            let count = raw_end - aligned_start + 1;
            if count >= min_sectors {
                gaps.push(GptPartitionRange {
                    first_lba: aligned_start,
                    last_lba: raw_end,
                });
            }
        }
    };

    for (occ_start, occ_end) in occupied {
        if occ_start > cursor {
            push_gap(cursor, occ_start - 1);
        }
        if occ_end >= cursor {
            cursor = occ_end.saturating_add(1);
        }
    }
    if cursor <= table.last_usable_lba {
        push_gap(cursor, table.last_usable_lba);
    }

    gaps
}

/// Returns the largest aligned free unallocated GPT gap meeting `min_sectors`, if any.
pub fn largest_free_gpt_gap(
    table: &ParsedGptTable,
    align_sectors: u64,
    min_sectors: u64,
) -> Option<GptPartitionRange> {
    find_free_gpt_gaps(table, align_sectors, min_sectors)
        .into_iter()
        .max_by_key(|g| g.sector_count())
}

/// Non-destructively appends `additions` into unused GPT slots while preserving the
/// existing `disk_guid` and every existing partition entry byte-for-byte in its original slot.
///
/// Rejects any addition that overlaps an existing partition, overlaps another addition, or
/// falls outside `[first_usable_lba, last_usable_lba]`.
pub fn append_partitions_preserving_existing(
    total_sectors: u64,
    existing: &ParsedGptTable,
    additions: &[GptPartitionSpec<'_>],
) -> Result<GptMetadata, GptError> {
    if total_sectors < 2 + GPT_ARRAY_SECTORS * 2 + 2 {
        return Err(GptError::DiskTooSmall);
    }
    if existing.entries_raw.len() != GPT_ENTRY_COUNT * GPT_ENTRY_BYTES {
        return Err(GptError::InvalidHeader);
    }

    let backup_header_lba = total_sectors - 1;
    let backup_entries_lba = backup_header_lba - GPT_ARRAY_SECTORS;
    let first_usable_lba = existing.first_usable_lba.max(2 + GPT_ARRAY_SECTORS);
    let last_usable_lba = existing.last_usable_lba.min(backup_entries_lba - 1);
    if first_usable_lba > last_usable_lba {
        return Err(GptError::DiskTooSmall);
    }

    // Validate every new partition against usable bounds, existing partitions, and sibling additions.
    for (idx, add) in additions.iter().enumerate() {
        if add.first_lba < first_usable_lba
            || add.last_lba > last_usable_lba
            || add.first_lba > add.last_lba
        {
            return Err(GptError::InvalidPartitionRange);
        }
        for part in &existing.partitions {
            if add.first_lba <= part.last_lba && part.first_lba <= add.last_lba {
                return Err(GptError::InvalidPartitionRange);
            }
        }
        for other in &additions[..idx] {
            if add.first_lba <= other.last_lba && other.first_lba <= add.last_lba {
                return Err(GptError::InvalidPartitionRange);
            }
        }
    }

    let mut entries = existing.entries_raw.clone();
    for add in additions {
        let free_slot = entries
            .as_chunks::<GPT_ENTRY_BYTES>()
            .0
            .iter()
            .position(|chunk| chunk[0..16] == [0u8; 16])
            .ok_or(GptError::TooManyPartitions)?;
        let encoded = encode_entry(add);
        let off = free_slot * GPT_ENTRY_BYTES;
        entries[off..off + GPT_ENTRY_BYTES].copy_from_slice(&encoded);
    }
    let entries_crc32 = ieee_crc32(&entries);

    let protective_mbr = build_protective_mbr(total_sectors);
    let primary_header = build_header(
        1,
        backup_header_lba,
        first_usable_lba,
        last_usable_lba,
        existing.disk_guid,
        2,
        entries_crc32,
    );
    let backup_header = build_header(
        backup_header_lba,
        1,
        first_usable_lba,
        last_usable_lba,
        existing.disk_guid,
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

/// Validates a Protective MBR, Primary GPT header (LBA 1), and 128-entry partition array
/// (LBAs 2..33), returning the first partition matching `type_guid`.
pub fn find_partition_by_type_guid(
    mbr: &[u8; SECTOR_BYTES],
    primary_hdr: &[u8; SECTOR_BYTES],
    entries: &[u8],
    type_guid: &[u8; 16],
) -> Option<GptPartitionRange> {
    let table = parse_gpt_table(mbr, primary_hdr, entries).ok()?;
    table
        .partitions
        .iter()
        .find(|p| &p.type_guid == type_guid)
        .map(GptPartitionEntry::range)
}

/// Locates the RusticOS Root partition inside a validated UEFI GPT table.
///
/// Prefers an entry with `RUSTICFS_TYPE_GUID` that explicitly identifies RusticOS
/// (`unique_guid == DEFAULT_ROOT_PART_GUID` or UTF-16 name starting with `"RusticOS"`) so
/// dual-boot disks containing an earlier Linux ext4/btrfs partition (`0FC63DAF-...`)
/// still mount the RusticOS partition unambiguously. Falls back to the first
/// `RUSTICFS_TYPE_GUID` partition for backward compatibility with older RusticOS images.
pub fn find_rusticos_root_partition(
    mbr: &[u8; SECTOR_BYTES],
    primary_hdr: &[u8; SECTOR_BYTES],
    entries: &[u8],
) -> Option<GptPartitionRange> {
    let table = parse_gpt_table(mbr, primary_hdr, entries).ok()?;
    if let Some(rustic) = table
        .partitions
        .iter()
        .find(|p| p.os_hint == GptOsHint::RusticOs)
    {
        return Some(rustic.range());
    }
    table
        .partitions
        .iter()
        .find(|p| p.type_guid == RUSTICFS_TYPE_GUID)
        .map(GptPartitionEntry::range)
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

    #[test]
    fn parses_windows_gpt_finds_free_space_and_appends_rusticos_nondestructively() {
        let total_sectors = 786_432u64; // 384 MiB
        let win_disk_guid = *b"WIN11DISK_GUID01";
        let win_esp_guid = *b"WIN_ESP_PART_001";
        let win_data_guid = *b"WIN_NTFS_PART002";

        let initial_parts = [
            GptPartitionSpec {
                type_guid: EFI_SYSTEM_TYPE_GUID,
                unique_guid: win_esp_guid,
                first_lba: 2048,
                last_lba: 133_119, // 64 MiB ESP
                name: "EFI system partition",
            },
            GptPartitionSpec {
                type_guid: MS_BASIC_DATA_TYPE_GUID,
                unique_guid: win_data_guid,
                first_lba: 133_120,
                last_lba: 395_263, // 128 MiB Windows NTFS
                name: "Windows C:",
            },
        ];
        let orig = build_gpt_metadata(total_sectors, win_disk_guid, &initial_parts).unwrap();
        let parsed =
            parse_gpt_table(&orig.protective_mbr, &orig.primary_header, &orig.entries).unwrap();
        assert_eq!(parsed.disk_guid, win_disk_guid);
        assert_eq!(parsed.partitions.len(), 2);
        assert_eq!(parsed.detected_os_label(), "Windows");
        assert_eq!(parsed.esp().unwrap().first_lba, 2048);

        let gap = largest_free_gpt_gap(&parsed, GPT_ALIGN_1MIB_SECTORS, 131_072)
            .expect("must detect 190+ MiB free space at tail");
        assert_eq!(gap.first_lba, 395_264);
        assert!(gap.sector_count() >= 390_000);

        // Reject overlapping partition ranges strictly.
        let overlap = [GptPartitionSpec {
            type_guid: RUSTICFS_TYPE_GUID,
            unique_guid: DEFAULT_ROOT_PART_GUID,
            first_lba: 395_000,
            last_lba: 526_071,
            name: "RusticOS Root",
        }];
        assert_eq!(
            append_partitions_preserving_existing(total_sectors, &parsed, &overlap),
            Err(GptError::InvalidPartitionRange)
        );

        // Non-destructively append RusticOS Root into free gap.
        let rustic_spec = [GptPartitionSpec {
            type_guid: RUSTICFS_TYPE_GUID,
            unique_guid: DEFAULT_ROOT_PART_GUID,
            first_lba: gap.first_lba,
            last_lba: gap.first_lba + 131_072 - 1,
            name: "RusticOS Root",
        }];
        let updated =
            append_partitions_preserving_existing(total_sectors, &parsed, &rustic_spec).unwrap();
        verify_gpt_sectors(
            &updated.protective_mbr,
            &updated.primary_header,
            &updated.backup_header,
            &updated.entries,
            total_sectors,
        )
        .unwrap();

        // Disk GUID and slots 0 & 1 MUST be preserved byte-for-byte!
        assert_eq!(&updated.primary_header[56..72], &win_disk_guid);
        assert_eq!(
            &updated.entries[0..2 * GPT_ENTRY_BYTES],
            &orig.entries[0..2 * GPT_ENTRY_BYTES]
        );
        let reparsed = parse_gpt_table(
            &updated.protective_mbr,
            &updated.primary_header,
            &updated.entries,
        )
        .unwrap();
        assert_eq!(reparsed.partitions.len(), 3);
        assert_eq!(reparsed.detected_os_label(), "Windows+RusticOS");
        assert_eq!(
            find_rusticos_root_partition(
                &updated.protective_mbr,
                &updated.primary_header,
                &updated.entries
            ),
            Some(GptPartitionRange {
                first_lba: gap.first_lba,
                last_lba: gap.first_lba + 131_072 - 1
            })
        );
    }

    #[test]
    fn find_rusticos_root_prefers_rusticos_over_earlier_linux_partition() {
        let total_sectors = 786_432u64;
        let parts = [
            GptPartitionSpec {
                type_guid: EFI_SYSTEM_TYPE_GUID,
                unique_guid: *b"LNX_ESP_PART_001",
                first_lba: 2048,
                last_lba: 133_119,
                name: "EFI",
            },
            GptPartitionSpec {
                type_guid: RUSTICFS_TYPE_GUID, // same Linux Filesystem GUID!
                unique_guid: *b"UBUNTU_EXT4_0002",
                first_lba: 133_120,
                last_lba: 395_263,
                name: "Ubuntu Root",
            },
            GptPartitionSpec {
                type_guid: RUSTICFS_TYPE_GUID,
                unique_guid: DEFAULT_ROOT_PART_GUID,
                first_lba: 395_264,
                last_lba: 657_407,
                name: "RusticOS Root",
            },
        ];
        let meta = build_gpt_metadata(total_sectors, *b"LINUX_DUAL_DISK1", &parts).unwrap();
        assert_eq!(
            find_rusticos_root_partition(&meta.protective_mbr, &meta.primary_header, &meta.entries),
            Some(GptPartitionRange {
                first_lba: 395_264,
                last_lba: 657_407
            })
        );
    }
}
