// SPDX-License-Identifier: Apache-2.0
//! FAT32 File Allocation Table cluster chain management (mirrored across all FAT copies).

use alloc::vec::Vec;

use crate::block::{SECTOR_SIZE, SectorDevice};
use crate::bpb::{Bpb, FSINFO_UNKNOWN, FsInfo};
use crate::error::Error;

/// Mask extracting the lower 28 active bits of a FAT32 cluster entry.
pub const FAT32_ENTRY_MASK: u32 = 0x0FFF_FFFF;
/// Free cluster marker.
pub const FAT32_FREE: u32 = 0x0000_0000;
/// Bad cluster marker.
pub const FAT32_BAD: u32 = 0x0FFF_FFF7;
/// Minimum value signifying End-Of-Chain (EOC).
pub const FAT32_EOC_MIN: u32 = 0x0FFF_FFF8;
/// Canonical End-Of-Chain value written by this driver.
pub const FAT32_EOC: u32 = 0x0FFF_FFFF;

const ENTRIES_PER_SECTOR: u64 = (SECTOR_SIZE / 4) as u64;
const FAT_WINDOW_SECTORS: usize = 8;
const FAT_WINDOW_BYTES: usize = FAT_WINDOW_SECTORS * SECTOR_SIZE;

struct FatWindowCache {
    buf: [u8; FAT_WINDOW_BYTES],
    start_sec: u64,
    len_secs: u64,
}

impl FatWindowCache {
    const fn new() -> Self {
        Self {
            buf: [0u8; FAT_WINDOW_BYTES],
            start_sec: 0,
            len_secs: 0,
        }
    }

    fn read_entry<D: SectorDevice>(
        &mut self,
        dev: &D,
        bpb: &Bpb,
        cluster: u32,
    ) -> Result<u32, Error> {
        if !bpb.is_valid_cluster(cluster) {
            return Err(Error::Corrupt);
        }
        let sec_offset = u64::from(cluster) / ENTRIES_PER_SECTOR;
        let fat_secs = u64::from(bpb.fat_size_sectors);
        if sec_offset >= fat_secs {
            return Err(Error::Corrupt);
        }
        if self.len_secs == 0
            || sec_offset < self.start_sec
            || sec_offset >= self.start_sec + self.len_secs
        {
            let win_start =
                (sec_offset / (FAT_WINDOW_SECTORS as u64)) * (FAT_WINDOW_SECTORS as u64);
            let count = (fat_secs - win_start).min(FAT_WINDOW_SECTORS as u64);
            let bytes = (count as usize) * SECTOR_SIZE;
            dev.read_sectors(bpb.fat_start_sector(0) + win_start, &mut self.buf[..bytes])?;
            self.start_sec = win_start;
            self.len_secs = count;
        }
        let rel_sec = (sec_offset - self.start_sec) as usize;
        let byte_off =
            rel_sec * SECTOR_SIZE + ((u64::from(cluster) % ENTRIES_PER_SECTOR) as usize) * 4;
        let raw = u32::from_le_bytes([
            self.buf[byte_off],
            self.buf[byte_off + 1],
            self.buf[byte_off + 2],
            self.buf[byte_off + 3],
        ]);
        Ok(raw & FAT32_ENTRY_MASK)
    }
}

/// Applies a batch of `(cluster, value)` FAT32 updates across all FAT copies while reading
/// and writing each touched FAT sector at most once per FAT copy.
pub fn write_entries_batched<D: SectorDevice>(
    dev: &mut D,
    bpb: &Bpb,
    updates: &[(u32, u32)],
) -> Result<(), Error> {
    if updates.is_empty() {
        return Ok(());
    }
    let mut keyed: Vec<(u64, usize, u32, u32)> = Vec::with_capacity(updates.len());
    for (idx, &(cluster, value)) in updates.iter().enumerate() {
        if !bpb.is_valid_cluster(cluster) {
            return Err(Error::Corrupt);
        }
        let sec_offset = u64::from(cluster) / ENTRIES_PER_SECTOR;
        keyed.push((sec_offset, idx, cluster, value & FAT32_ENTRY_MASK));
    }
    keyed.sort_unstable_by_key(|&(sec_offset, idx, _, _)| (sec_offset, idx));

    let mut group_start = 0usize;
    let mut sector = [0u8; SECTOR_SIZE];
    while group_start < keyed.len() {
        let sec_offset = keyed[group_start].0;
        let mut group_end = group_start + 1;
        while group_end < keyed.len() && keyed[group_end].0 == sec_offset {
            group_end += 1;
        }
        for fat_idx in 0..bpb.num_fats {
            let sec_num = bpb.fat_start_sector(fat_idx) + sec_offset;
            dev.read_sector(sec_num, &mut sector)?;
            for &(_, _, cluster, masked) in &keyed[group_start..group_end] {
                let byte_offset = ((u64::from(cluster) % ENTRIES_PER_SECTOR) as usize) * 4;
                let existing = u32::from_le_bytes([
                    sector[byte_offset],
                    sector[byte_offset + 1],
                    sector[byte_offset + 2],
                    sector[byte_offset + 3],
                ]);
                let updated = (existing & !FAT32_ENTRY_MASK) | masked;
                sector[byte_offset..byte_offset + 4].copy_from_slice(&updated.to_le_bytes());
            }
            dev.write_sector(sec_num, &sector)?;
        }
        group_start = group_end;
    }
    Ok(())
}

/// Returns whether a masked FAT32 entry value represents End-Of-Chain.
pub const fn is_eoc(entry: u32) -> bool {
    (entry & FAT32_ENTRY_MASK) >= FAT32_EOC_MIN
}

/// Reads the 28-bit FAT32 entry for `cluster` from FAT copy 0.
pub fn read_entry<D: SectorDevice>(dev: &D, bpb: &Bpb, cluster: u32) -> Result<u32, Error> {
    if !bpb.is_valid_cluster(cluster) {
        return Err(Error::Corrupt);
    }
    let sector_offset = u64::from(cluster) / ENTRIES_PER_SECTOR;
    let byte_offset = ((u64::from(cluster) % ENTRIES_PER_SECTOR) as usize) * 4;
    let mut sector = [0u8; SECTOR_SIZE];
    dev.read_sector(bpb.fat_start_sector(0) + sector_offset, &mut sector)?;
    let raw = u32::from_le_bytes([
        sector[byte_offset],
        sector[byte_offset + 1],
        sector[byte_offset + 2],
        sector[byte_offset + 3],
    ]);
    Ok(raw & FAT32_ENTRY_MASK)
}

/// Writes `value` (low 28 bits) for `cluster` across all FAT copies, preserving top 4 bits.
pub fn write_entry<D: SectorDevice>(
    dev: &mut D,
    bpb: &Bpb,
    cluster: u32,
    value: u32,
) -> Result<(), Error> {
    if !bpb.is_valid_cluster(cluster) {
        return Err(Error::Corrupt);
    }
    let sector_offset = u64::from(cluster) / ENTRIES_PER_SECTOR;
    let byte_offset = ((u64::from(cluster) % ENTRIES_PER_SECTOR) as usize) * 4;
    let masked = value & FAT32_ENTRY_MASK;
    for fat_idx in 0..bpb.num_fats {
        let sec_num = bpb.fat_start_sector(fat_idx) + sector_offset;
        let mut sector = [0u8; SECTOR_SIZE];
        dev.read_sector(sec_num, &mut sector)?;
        let existing = u32::from_le_bytes([
            sector[byte_offset],
            sector[byte_offset + 1],
            sector[byte_offset + 2],
            sector[byte_offset + 3],
        ]);
        let updated = (existing & !FAT32_ENTRY_MASK) | masked;
        sector[byte_offset..byte_offset + 4].copy_from_slice(&updated.to_le_bytes());
        dev.write_sector(sec_num, &sector)?;
    }
    Ok(())
}

/// Zeros every sector in `cluster`.
pub fn zero_cluster<D: SectorDevice>(dev: &mut D, bpb: &Bpb, cluster: u32) -> Result<(), Error> {
    let start_sec = bpb.cluster_to_sector(cluster)?;
    let zero = [0u8; SECTOR_SIZE];
    for rel in 0..u64::from(bpb.sectors_per_cluster) {
        dev.write_sector(start_sec + rel, &zero)?;
    }
    Ok(())
}

/// Follows a FAT32 cluster chain starting at `start_cluster`, rejecting cycles and broken links.
pub fn chain_clusters<D: SectorDevice>(
    dev: &D,
    bpb: &Bpb,
    start_cluster: u32,
) -> Result<Vec<u32>, Error> {
    if start_cluster == 0 {
        return Ok(Vec::new());
    }
    if !bpb.is_valid_cluster(start_cluster) {
        return Err(Error::Corrupt);
    }
    let max_len = bpb.cluster_count() as usize;
    let mut chain = Vec::new();
    let mut current = start_cluster;
    let mut cache = FatWindowCache::new();
    loop {
        if chain.len() >= max_len {
            return Err(Error::Corrupt);
        }
        chain.push(current);
        let next = cache.read_entry(dev, bpb, current)?;
        if is_eoc(next) {
            break;
        }
        if next == FAT32_FREE || next == FAT32_BAD || !bpb.is_valid_cluster(next) {
            return Err(Error::Corrupt);
        }
        current = next;
    }
    Ok(chain)
}

/// Scans FAT copy 0 to find a free cluster starting near `hint`.
pub fn find_free_cluster<D: SectorDevice>(dev: &D, bpb: &Bpb, hint: u32) -> Result<u32, Error> {
    let limit = bpb.cluster_limit();
    let total = bpb.cluster_count();
    let start = if (2..limit).contains(&hint) { hint } else { 2 };

    let mut cached_sector_idx: Option<u64> = None;
    let mut sector_buf = [0u8; SECTOR_SIZE];

    for step in 0..total {
        let cluster = 2 + ((start - 2) + step) % total;
        let sec_offset = u64::from(cluster) / ENTRIES_PER_SECTOR;
        if cached_sector_idx != Some(sec_offset) {
            dev.read_sector(bpb.fat_start_sector(0) + sec_offset, &mut sector_buf)?;
            cached_sector_idx = Some(sec_offset);
        }
        let byte_off = ((u64::from(cluster) % ENTRIES_PER_SECTOR) as usize) * 4;
        let entry = u32::from_le_bytes([
            sector_buf[byte_off],
            sector_buf[byte_off + 1],
            sector_buf[byte_off + 2],
            sector_buf[byte_off + 3],
        ]) & FAT32_ENTRY_MASK;
        if entry == FAT32_FREE {
            return Ok(cluster);
        }
    }
    Err(Error::NoSpace)
}

/// Allocates a single free cluster, marks it EOC, optionally links `prev_cluster -> new`,
/// and optionally zeros its data sectors.
pub fn allocate_cluster<D: SectorDevice>(
    dev: &mut D,
    bpb: &Bpb,
    fs_info: &mut FsInfo,
    prev_cluster: Option<u32>,
    zero: bool,
) -> Result<u32, Error> {
    let hint = if bpb.is_valid_cluster(fs_info.next_free) {
        fs_info.next_free
    } else {
        2
    };
    let cluster = find_free_cluster(dev, bpb, hint)?;
    write_entry(dev, bpb, cluster, FAT32_EOC)?;
    if let Some(prev) = prev_cluster {
        write_entry(dev, bpb, prev, cluster)?;
    }
    if zero {
        zero_cluster(dev, bpb, cluster)?;
    }
    if fs_info.free_count != FSINFO_UNKNOWN {
        fs_info.free_count = fs_info.free_count.saturating_sub(1);
    }
    let next_hint = cluster + 1;
    fs_info.next_free = if next_hint < bpb.cluster_limit() {
        next_hint
    } else {
        2
    };
    Ok(cluster)
}

/// Extends a chain by `extra` clusters using batched FAT sector reads/writes,
/// leaving the FAT untouched if insufficient free clusters remain.
pub fn extend_chain<D: SectorDevice>(
    dev: &mut D,
    bpb: &Bpb,
    fs_info: &mut FsInfo,
    last_cluster: Option<u32>,
    extra: usize,
    zero: bool,
) -> Result<Vec<u32>, Error> {
    if extra == 0 {
        return Ok(Vec::new());
    }
    let limit = bpb.cluster_limit();
    let total = bpb.cluster_count();
    let hint = if bpb.is_valid_cluster(fs_info.next_free) {
        fs_info.next_free
    } else {
        2
    };

    let mut allocated = Vec::with_capacity(extra);
    let mut cache = FatWindowCache::new();
    for step in 0..total {
        let cluster = 2 + ((hint - 2) + step) % total;
        if cache.read_entry(dev, bpb, cluster)? == FAT32_FREE {
            allocated.push(cluster);
            if allocated.len() == extra {
                break;
            }
        }
    }
    if allocated.len() < extra {
        return Err(Error::NoSpace);
    }

    let mut updates = Vec::with_capacity(extra + usize::from(last_cluster.is_some()));
    if let Some(prev) = last_cluster {
        updates.push((prev, allocated[0]));
    }
    for pair in allocated.windows(2) {
        updates.push((pair[0], pair[1]));
    }
    if let Some(&last) = allocated.last() {
        updates.push((last, FAT32_EOC));
    }
    write_entries_batched(dev, bpb, &updates)?;

    if zero {
        for &cluster in &allocated {
            zero_cluster(dev, bpb, cluster)?;
        }
    }

    if fs_info.free_count != FSINFO_UNKNOWN {
        fs_info.free_count = fs_info.free_count.saturating_sub(extra as u32);
    }
    if let Some(&last) = allocated.last() {
        let next_hint = last + 1;
        fs_info.next_free = if next_hint < limit { next_hint } else { 2 };
    }
    Ok(allocated)
}

/// Frees every cluster in the chain starting at `start_cluster`.
pub fn free_chain<D: SectorDevice>(
    dev: &mut D,
    bpb: &Bpb,
    fs_info: &mut FsInfo,
    start_cluster: u32,
) -> Result<(), Error> {
    if start_cluster == 0 {
        return Ok(());
    }
    let chain = chain_clusters(dev, bpb, start_cluster)?;
    let updates: Vec<(u32, u32)> = chain.iter().map(|&cluster| (cluster, FAT32_FREE)).collect();
    write_entries_batched(dev, bpb, &updates)?;
    for &cluster in &chain {
        if fs_info.free_count != FSINFO_UNKNOWN {
            fs_info.free_count = fs_info
                .free_count
                .saturating_add(1)
                .min(bpb.cluster_count());
        }
        if fs_info.next_free == FSINFO_UNKNOWN || cluster < fs_info.next_free {
            fs_info.next_free = cluster;
        }
    }
    Ok(())
}

/// Truncates a chain to `keep_clusters` entries, freeing any trailing clusters.
/// Returns `Ok(None)` when `keep_clusters == 0`, otherwise `Ok(Some(start_cluster))`.
pub fn truncate_chain<D: SectorDevice>(
    dev: &mut D,
    bpb: &Bpb,
    fs_info: &mut FsInfo,
    start_cluster: u32,
    keep_clusters: usize,
) -> Result<Option<u32>, Error> {
    if start_cluster == 0 || keep_clusters == 0 {
        if start_cluster != 0 {
            free_chain(dev, bpb, fs_info, start_cluster)?;
        }
        return Ok(None);
    }
    let chain = chain_clusters(dev, bpb, start_cluster)?;
    if keep_clusters >= chain.len() {
        return Ok(Some(start_cluster));
    }
    let new_last = chain[keep_clusters - 1];
    let first_to_free = chain[keep_clusters];
    write_entry(dev, bpb, new_last, FAT32_EOC)?;
    free_chain(dev, bpb, fs_info, first_to_free)?;
    Ok(Some(start_cluster))
}

/// Counts all free clusters by scanning FAT copy 0.
pub fn count_free_clusters<D: SectorDevice>(dev: &D, bpb: &Bpb) -> Result<u32, Error> {
    let limit = bpb.cluster_limit();
    let mut free = 0u32;
    let mut cache = FatWindowCache::new();
    for cluster in 2..limit {
        if cache.read_entry(dev, bpb, cluster)? == FAT32_FREE {
            free += 1;
        }
    }
    Ok(free)
}
