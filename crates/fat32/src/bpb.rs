// SPDX-License-Identifier: Apache-2.0
//! FAT32 BIOS Parameter Block (BPB), FSInfo sector codec, and volume formatter.

use crate::block::{SECTOR_SIZE, SectorDevice};
use crate::error::Error;

/// Standard FAT32 boot signature at bytes `510..512`.
pub const BOOT_SIGNATURE: [u8; 2] = [0x55, 0xAA];
/// FSInfo lead signature (`"RRaA"`).
pub const FSINFO_LEAD_SIG: u32 = 0x4161_5252;
/// FSInfo structure signature (`"rrAa"`).
pub const FSINFO_STRUC_SIG: u32 = 0x6141_7272;
/// FSInfo trailing signature.
pub const FSINFO_TRAIL_SIG: u32 = 0xAA55_0000;
/// Sentinel value in FSInfo indicating an unknown count or hint.
pub const FSINFO_UNKNOWN: u32 = 0xFFFF_FFFF;

/// Standard number of reserved sectors for a formatted FAT32 volume.
pub const DEFAULT_RESERVED_SECTORS: u16 = 32;
/// Default FSInfo sector index inside the reserved region.
pub const DEFAULT_FSINFO_SECTOR: u16 = 1;
/// Default backup boot sector index inside the reserved region.
pub const DEFAULT_BACKUP_BOOT_SECTOR: u16 = 6;
/// Standard FAT32 root directory starting cluster.
pub const DEFAULT_ROOT_CLUSTER: u32 = 2;
/// Minimum total sectors needed to format a minimal valid FAT32 volume.
pub const MIN_FORMAT_SECTORS: u64 = 64;

const DEFAULT_OEM_NAME: [u8; 8] = *b"RUSTICOS";
const DEFAULT_VOL_LABEL: [u8; 11] = *b"RUSTICFAT32";
const FS_TYPE_FAT32: [u8; 8] = *b"FAT32   ";
const MEDIA_FIXED_DISK: u8 = 0xF8;
const FAT_ENTRIES_PER_SECTOR: u64 = (SECTOR_SIZE / 4) as u64;

/// Parsed and validated FAT32 BIOS Parameter Block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bpb {
    pub oem_name: [u8; 8],
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub reserved_sectors: u16,
    pub num_fats: u8,
    pub media_type: u8,
    pub total_sectors: u32,
    pub fat_size_sectors: u32,
    pub ext_flags: u16,
    pub fs_version: u16,
    pub root_cluster: u32,
    pub fs_info_sector: u16,
    pub backup_boot_sector: u16,
    pub volume_id: u32,
    pub volume_label: [u8; 11],
}

impl Bpb {
    /// Parses and validates a 512-byte FAT32 boot sector against `device_sectors`.
    pub fn parse(sector: &[u8; SECTOR_SIZE], device_sectors: u64) -> Result<Self, Error> {
        if sector[510..512] != BOOT_SIGNATURE {
            return Err(Error::Corrupt);
        }
        let valid_jmp = (sector[0] == 0xEB && sector[2] == 0x90) || sector[0] == 0xE9;
        if !valid_jmp {
            return Err(Error::Corrupt);
        }

        let bytes_per_sector = u16::from_le_bytes([sector[11], sector[12]]);
        if usize::from(bytes_per_sector) != SECTOR_SIZE {
            return Err(Error::Unsupported);
        }

        let sectors_per_cluster = sector[13];
        if !sectors_per_cluster.is_power_of_two() || sectors_per_cluster > 128 {
            return Err(Error::Corrupt);
        }

        let reserved_sectors = u16::from_le_bytes([sector[14], sector[15]]);
        if reserved_sectors < 2 {
            return Err(Error::Corrupt);
        }

        let num_fats = sector[16];
        if !(1..=2).contains(&num_fats) {
            return Err(Error::Corrupt);
        }

        let root_entry_count = u16::from_le_bytes([sector[17], sector[18]]);
        let total_sectors_16 = u16::from_le_bytes([sector[19], sector[20]]);
        let fat_size_16 = u16::from_le_bytes([sector[22], sector[23]]);
        if root_entry_count != 0 || fat_size_16 != 0 {
            return Err(Error::Corrupt);
        }

        let media_type = sector[21];
        let total_sectors_32 = u32::from_le_bytes([sector[32], sector[33], sector[34], sector[35]]);
        if total_sectors_16 != 0 && total_sectors_32 != 0 {
            return Err(Error::Corrupt);
        }
        let total_sectors = if total_sectors_32 != 0 {
            total_sectors_32
        } else {
            u32::from(total_sectors_16)
        };
        let fat_size_sectors = u32::from_le_bytes([sector[36], sector[37], sector[38], sector[39]]);
        let ext_flags = u16::from_le_bytes([sector[40], sector[41]]);
        let fs_version = u16::from_le_bytes([sector[42], sector[43]]);
        let root_cluster = u32::from_le_bytes([sector[44], sector[45], sector[46], sector[47]]);
        let fs_info_sector = u16::from_le_bytes([sector[48], sector[49]]);
        let backup_boot_sector = u16::from_le_bytes([sector[50], sector[51]]);

        if fs_version != 0 || total_sectors == 0 || fat_size_sectors == 0 {
            return Err(Error::Corrupt);
        }
        if u64::from(total_sectors) > device_sectors {
            return Err(Error::Corrupt);
        }

        let fat_total = u64::from(num_fats)
            .checked_mul(u64::from(fat_size_sectors))
            .ok_or(Error::Corrupt)?;
        let first_data_sector = u64::from(reserved_sectors)
            .checked_add(fat_total)
            .ok_or(Error::Corrupt)?;
        if first_data_sector >= u64::from(total_sectors) {
            return Err(Error::Corrupt);
        }

        let data_sectors = u64::from(total_sectors) - first_data_sector;
        let cluster_count = data_sectors / u64::from(sectors_per_cluster);
        if !(2..=0x0FFF_FFF4).contains(&cluster_count) {
            return Err(Error::Corrupt);
        }

        let max_fat_entries = u64::from(fat_size_sectors)
            .checked_mul(FAT_ENTRIES_PER_SECTOR)
            .ok_or(Error::Corrupt)?;
        if max_fat_entries < cluster_count + 2 {
            return Err(Error::Corrupt);
        }

        if root_cluster < 2 || u64::from(root_cluster) >= cluster_count + 2 {
            return Err(Error::Corrupt);
        }

        if fs_info_sector != 0 && fs_info_sector != 0xFFFF && fs_info_sector >= reserved_sectors {
            return Err(Error::Corrupt);
        }
        if backup_boot_sector != 0
            && backup_boot_sector != 0xFFFF
            && backup_boot_sector >= reserved_sectors
        {
            return Err(Error::Corrupt);
        }

        let mut oem_name = [0u8; 8];
        oem_name.copy_from_slice(&sector[3..11]);
        let volume_id = u32::from_le_bytes([sector[67], sector[68], sector[69], sector[70]]);
        let mut volume_label = [0u8; 11];
        volume_label.copy_from_slice(&sector[71..82]);

        Ok(Self {
            oem_name,
            bytes_per_sector,
            sectors_per_cluster,
            reserved_sectors,
            num_fats,
            media_type,
            total_sectors,
            fat_size_sectors,
            ext_flags,
            fs_version,
            root_cluster,
            fs_info_sector,
            backup_boot_sector,
            volume_id,
            volume_label,
        })
    }

    /// Encodes the BPB into a standards-compliant 512-byte FAT32 boot sector.
    pub fn encode(&self) -> [u8; SECTOR_SIZE] {
        let mut sector = [0u8; SECTOR_SIZE];
        sector[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        sector[3..11].copy_from_slice(&self.oem_name);
        sector[11..13].copy_from_slice(&self.bytes_per_sector.to_le_bytes());
        sector[13] = self.sectors_per_cluster;
        sector[14..16].copy_from_slice(&self.reserved_sectors.to_le_bytes());
        sector[16] = self.num_fats;
        // RootEntCnt, TotSec16, FATSz16 remain 0 for FAT32.
        sector[21] = self.media_type;
        sector[24..26].copy_from_slice(&63u16.to_le_bytes());
        sector[26..28].copy_from_slice(&255u16.to_le_bytes());
        sector[32..36].copy_from_slice(&self.total_sectors.to_le_bytes());
        sector[36..40].copy_from_slice(&self.fat_size_sectors.to_le_bytes());
        sector[40..42].copy_from_slice(&self.ext_flags.to_le_bytes());
        sector[42..44].copy_from_slice(&self.fs_version.to_le_bytes());
        sector[44..48].copy_from_slice(&self.root_cluster.to_le_bytes());
        sector[48..50].copy_from_slice(&self.fs_info_sector.to_le_bytes());
        sector[50..52].copy_from_slice(&self.backup_boot_sector.to_le_bytes());
        sector[64] = 0x80;
        sector[66] = 0x29;
        sector[67..71].copy_from_slice(&self.volume_id.to_le_bytes());
        sector[71..82].copy_from_slice(&self.volume_label);
        sector[82..90].copy_from_slice(&FS_TYPE_FAT32);
        sector[510..512].copy_from_slice(&BOOT_SIGNATURE);
        sector
    }

    /// First sector of FAT copy `fat_index` (`0..self.num_fats`).
    pub fn fat_start_sector(&self, fat_index: u8) -> u64 {
        u64::from(self.reserved_sectors) + u64::from(fat_index) * u64::from(self.fat_size_sectors)
    }

    /// First sector of the data region (cluster 2).
    pub fn first_data_sector(&self) -> u64 {
        u64::from(self.reserved_sectors)
            + u64::from(self.num_fats) * u64::from(self.fat_size_sectors)
    }

    /// Number of addressable data clusters (cluster indices `2..cluster_count + 2`).
    pub fn cluster_count(&self) -> u32 {
        let data_sectors = u64::from(self.total_sectors) - self.first_data_sector();
        (data_sectors / u64::from(self.sectors_per_cluster)) as u32
    }

    /// Maximum valid cluster index (exclusive).
    pub fn cluster_limit(&self) -> u32 {
        self.cluster_count() + 2
    }

    /// Size of one cluster in bytes.
    pub fn cluster_size(&self) -> usize {
        usize::from(self.sectors_per_cluster) * SECTOR_SIZE
    }

    /// Returns whether `cluster` is a valid addressable data cluster.
    pub fn is_valid_cluster(&self, cluster: u32) -> bool {
        (2..self.cluster_limit()).contains(&cluster)
    }

    /// Maps a data cluster number (`>= 2`) to its first logical sector.
    pub fn cluster_to_sector(&self, cluster: u32) -> Result<u64, Error> {
        if !self.is_valid_cluster(cluster) {
            return Err(Error::Corrupt);
        }
        Ok(self.first_data_sector() + u64::from(cluster - 2) * u64::from(self.sectors_per_cluster))
    }
}

/// Parsed FAT32 FSInfo sector (`BPB_FSInfo`, typically sector 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsInfo {
    pub free_count: u32,
    pub next_free: u32,
}

impl FsInfo {
    /// Parses and validates a 512-byte FSInfo sector.
    pub fn parse(sector: &[u8; SECTOR_SIZE]) -> Result<Self, Error> {
        let lead = u32::from_le_bytes([sector[0], sector[1], sector[2], sector[3]]);
        let struc = u32::from_le_bytes([sector[484], sector[485], sector[486], sector[487]]);
        let trail = u32::from_le_bytes([sector[508], sector[509], sector[510], sector[511]]);
        if lead != FSINFO_LEAD_SIG || struc != FSINFO_STRUC_SIG || trail != FSINFO_TRAIL_SIG {
            return Err(Error::Corrupt);
        }
        let free_count = u32::from_le_bytes([sector[488], sector[489], sector[490], sector[491]]);
        let next_free = u32::from_le_bytes([sector[492], sector[493], sector[494], sector[495]]);
        Ok(Self {
            free_count,
            next_free,
        })
    }

    /// Encodes FSInfo into a 512-byte sector.
    pub fn encode(&self) -> [u8; SECTOR_SIZE] {
        let mut sector = [0u8; SECTOR_SIZE];
        sector[0..4].copy_from_slice(&FSINFO_LEAD_SIG.to_le_bytes());
        sector[484..488].copy_from_slice(&FSINFO_STRUC_SIG.to_le_bytes());
        sector[488..492].copy_from_slice(&self.free_count.to_le_bytes());
        sector[492..496].copy_from_slice(&self.next_free.to_le_bytes());
        sector[508..512].copy_from_slice(&FSINFO_TRAIL_SIG.to_le_bytes());
        sector
    }
}

/// Formats `volume_label` into an 11-byte uppercase ASCII space-padded FAT label.
pub fn encode_volume_label(volume_label: &str) -> [u8; 11] {
    if volume_label.trim().is_empty() {
        return DEFAULT_VOL_LABEL;
    }
    let mut out = [b' '; 11];
    let mut idx = 0usize;
    for byte in volume_label.bytes() {
        if idx >= out.len() {
            break;
        }
        let upper = byte.to_ascii_uppercase();
        if upper.is_ascii_alphanumeric() || matches!(upper, b'_' | b'-' | b' ') {
            out[idx] = upper;
            idx += 1;
        }
    }
    if idx == 0 { DEFAULT_VOL_LABEL } else { out }
}

/// Selects a standards-compliant `BPB_SecPerClus` value for `total_sectors`.
fn select_sectors_per_cluster(total_sectors: u64) -> u8 {
    if total_sectors <= 532_480 {
        1
    } else if total_sectors <= 16_777_216 {
        8
    } else if total_sectors <= 33_554_432 {
        16
    } else if total_sectors <= 67_108_864 {
        32
    } else {
        64
    }
}

/// Formats `dev` with a fresh, standards-compliant FAT32 filesystem and returns `(Bpb, FsInfo)`.
pub fn format_fat32<D: SectorDevice>(
    dev: &mut D,
    volume_label: &str,
) -> Result<(Bpb, FsInfo), Error> {
    let total_sectors_u64 = dev.sector_count();
    if total_sectors_u64 < MIN_FORMAT_SECTORS || total_sectors_u64 > u64::from(u32::MAX) {
        return Err(Error::InvalidArg);
    }

    let reserved = u64::from(DEFAULT_RESERVED_SECTORS);
    let num_fats = 2u64;
    let spc = select_sectors_per_cluster(total_sectors_u64);
    let spc_u64 = u64::from(spc);

    // Choose the tightest FAT size satisfying: fat_sz * 128 >= clusters + 2.
    let numer = (total_sectors_u64 - reserved) + 2 * spc_u64;
    let denom = FAT_ENTRIES_PER_SECTOR * spc_u64 + num_fats;
    let fat_size_u64 = numer.div_ceil(denom);
    let first_data = reserved + num_fats * fat_size_u64;
    if first_data >= total_sectors_u64 {
        return Err(Error::InvalidArg);
    }
    let cluster_count = (total_sectors_u64 - first_data) / spc_u64;
    if !(2..=0x0FFF_FFF4).contains(&cluster_count) {
        return Err(Error::InvalidArg);
    }

    let bpb = Bpb {
        oem_name: DEFAULT_OEM_NAME,
        bytes_per_sector: SECTOR_SIZE as u16,
        sectors_per_cluster: spc,
        reserved_sectors: DEFAULT_RESERVED_SECTORS,
        num_fats: num_fats as u8,
        media_type: MEDIA_FIXED_DISK,
        total_sectors: total_sectors_u64 as u32,
        fat_size_sectors: fat_size_u64 as u32,
        ext_flags: 0,
        fs_version: 0,
        root_cluster: DEFAULT_ROOT_CLUSTER,
        fs_info_sector: DEFAULT_FSINFO_SECTOR,
        backup_boot_sector: DEFAULT_BACKUP_BOOT_SECTOR,
        volume_id: 0x5255_5354,
        volume_label: encode_volume_label(volume_label),
    };

    let fs_info = FsInfo {
        free_count: (cluster_count as u32) - 1,
        next_free: DEFAULT_ROOT_CLUSTER + 1,
    };

    let zero = [0u8; SECTOR_SIZE];
    for sec in 0..reserved {
        dev.write_sector(sec, &zero)?;
    }

    let boot_sector = bpb.encode();
    let fs_info_bytes = fs_info.encode();
    dev.write_sector(0, &boot_sector)?;
    dev.write_sector(u64::from(DEFAULT_FSINFO_SECTOR), &fs_info_bytes)?;
    dev.write_sector(u64::from(DEFAULT_BACKUP_BOOT_SECTOR), &boot_sector)?;
    dev.write_sector(u64::from(DEFAULT_BACKUP_BOOT_SECTOR + 1), &fs_info_bytes)?;

    // Initialize both FAT tables: entries 0, 1, and root cluster 2.
    let mut first_fat_sector = [0u8; SECTOR_SIZE];
    first_fat_sector[0..4].copy_from_slice(&0x0FFF_FFF8u32.to_le_bytes());
    first_fat_sector[4..8].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
    first_fat_sector[8..12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());

    for fat_idx in 0..bpb.num_fats {
        let start = bpb.fat_start_sector(fat_idx);
        dev.write_sector(start, &first_fat_sector)?;
        for rel in 1..u64::from(bpb.fat_size_sectors) {
            dev.write_sector(start + rel, &zero)?;
        }
    }

    // Zero the root directory cluster (cluster 2).
    let root_start = bpb.cluster_to_sector(bpb.root_cluster)?;
    for rel in 0..u64::from(bpb.sectors_per_cluster) {
        dev.write_sector(root_start + rel, &zero)?;
    }

    dev.flush()?;
    Ok((bpb, fs_info))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_small_bpb() -> Bpb {
        Bpb {
            oem_name: DEFAULT_OEM_NAME,
            bytes_per_sector: SECTOR_SIZE as u16,
            sectors_per_cluster: 1,
            reserved_sectors: DEFAULT_RESERVED_SECTORS,
            num_fats: 2,
            media_type: MEDIA_FIXED_DISK,
            total_sectors: 32_768,
            fat_size_sectors: 256,
            ext_flags: 0,
            fs_version: 0,
            root_cluster: DEFAULT_ROOT_CLUSTER,
            fs_info_sector: DEFAULT_FSINFO_SECTOR,
            backup_boot_sector: DEFAULT_BACKUP_BOOT_SECTOR,
            volume_id: 0x5255_5354,
            volume_label: DEFAULT_VOL_LABEL,
        }
    }

    #[test]
    fn parse_accepts_small_fat32_with_total_sectors_16() {
        let mut sector = sample_small_bpb().encode();
        // Match Linux `mkfs.vfat -F 32` output on <=32 MiB volumes:
        // TotSec16 carries the sector count while TotSec32 is zero.
        sector[19..21].copy_from_slice(&32_768u16.to_le_bytes());
        sector[32..36].copy_from_slice(&0u32.to_le_bytes());

        let parsed = Bpb::parse(&sector, 32_768).expect("small FAT32 BPB should parse");
        assert_eq!(parsed.total_sectors, 32_768);
        assert_eq!(parsed.fat_size_sectors, 256);
    }

    #[test]
    fn parse_rejects_conflicting_total_sectors_16_and_32() {
        let mut sector = sample_small_bpb().encode();
        sector[19..21].copy_from_slice(&32_768u16.to_le_bytes());
        sector[32..36].copy_from_slice(&32_768u32.to_le_bytes());

        assert_eq!(Bpb::parse(&sector, 32_768), Err(Error::Corrupt));
    }
}
