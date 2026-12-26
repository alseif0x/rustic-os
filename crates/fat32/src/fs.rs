// SPDX-License-Identifier: Apache-2.0
//! High-level `Fat32<D>` filesystem operations over any [`SectorDevice`].

use alloc::string::String;
use alloc::vec::Vec;

use crate::block::{SECTOR_SIZE, SectorDevice};
use crate::bpb::{Bpb, FSINFO_UNKNOWN, FsInfo, format_fat32};
use crate::dir::{
    self, ATTR_ARCHIVE, ATTR_DIRECTORY, DIR_ENTRY_SIZE, RawDirEntry, names_match, validate_filename,
};
use crate::error::Error;
use crate::fat;

/// Kind of a FAT32 filesystem object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FileKind {
    File = 1,
    Directory = 2,
}

/// Metadata returned by [`Fat32::stat`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stat {
    pub kind: FileKind,
    pub size: u64,
    pub first_cluster: u32,
    pub attr: u8,
}

/// One directory entry returned by [`Fat32::readdir`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub short_name: String,
    pub kind: FileKind,
    pub size: u64,
    pub first_cluster: u32,
    pub attr: u8,
}

/// Volume capacity and cluster usage statistics returned by [`Fat32::stats`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsStats {
    pub sector_size: u32,
    pub cluster_size: u32,
    pub total_clusters: u32,
    pub free_clusters: u32,
    pub used_clusters: u32,
}

/// Mounted FAT32 + VFAT LFN filesystem over a 512-byte [`SectorDevice`].
#[derive(Debug)]
pub struct Fat32<D: SectorDevice> {
    dev: D,
    bpb: Bpb,
    fs_info: FsInfo,
}

impl<D: SectorDevice> Fat32<D> {
    /// Formats `dev` with a fresh FAT32 volume and returns the mounted filesystem.
    pub fn format(mut dev: D, volume_label: &str) -> Result<Self, Error> {
        let (bpb, fs_info) = format_fat32(&mut dev, volume_label)?;
        Ok(Self { dev, bpb, fs_info })
    }

    /// Mounts an existing FAT32 volume after validating its BPB, FSInfo, and root chain.
    pub fn mount(dev: D) -> Result<Self, Error> {
        if dev.sector_count() == 0 {
            return Err(Error::Corrupt);
        }
        let mut boot = [0u8; SECTOR_SIZE];
        dev.read_sector(0, &mut boot)?;
        let bpb = Bpb::parse(&boot, dev.sector_count())?;

        // Validate root directory cluster chain is intact.
        let root_chain = fat::chain_clusters(&dev, &bpb, bpb.root_cluster)?;
        if root_chain.is_empty() {
            return Err(Error::Corrupt);
        }

        let mut fs_info = if bpb.fs_info_sector != 0 && bpb.fs_info_sector != 0xFFFF {
            let mut sec = [0u8; SECTOR_SIZE];
            dev.read_sector(u64::from(bpb.fs_info_sector), &mut sec)?;
            FsInfo::parse(&sec).unwrap_or(FsInfo {
                free_count: FSINFO_UNKNOWN,
                next_free: FSINFO_UNKNOWN,
            })
        } else {
            FsInfo {
                free_count: FSINFO_UNKNOWN,
                next_free: FSINFO_UNKNOWN,
            }
        };

        if fs_info.free_count == FSINFO_UNKNOWN || fs_info.free_count > bpb.cluster_count() {
            fs_info.free_count = fat::count_free_clusters(&dev, &bpb)?;
        }
        if fs_info.next_free == FSINFO_UNKNOWN || !bpb.is_valid_cluster(fs_info.next_free) {
            fs_info.next_free = 2;
        }

        Ok(Self { dev, bpb, fs_info })
    }

    /// Consumes the filesystem and returns the underlying sector device.
    pub fn into_device(self) -> D {
        self.dev
    }

    /// Borrows the underlying sector device.
    pub const fn device(&self) -> &D {
        &self.dev
    }

    /// Mutably borrows the underlying sector device.
    pub const fn device_mut(&mut self) -> &mut D {
        &mut self.dev
    }

    /// Returns the parsed BIOS Parameter Block.
    pub const fn bpb(&self) -> &Bpb {
        &self.bpb
    }

    /// Returns volume capacity and cluster usage statistics.
    pub fn stats(&self) -> FsStats {
        let total = self.bpb.cluster_count();
        let free = self.fs_info.free_count.min(total);
        FsStats {
            sector_size: SECTOR_SIZE as u32,
            cluster_size: self.bpb.cluster_size() as u32,
            total_clusters: total,
            free_clusters: free,
            used_clusters: total - free,
        }
    }

    /// Flushes updated FSInfo metadata and flushes the underlying device.
    pub fn sync(&mut self) -> Result<(), Error> {
        if self.bpb.fs_info_sector != 0 && self.bpb.fs_info_sector != 0xFFFF {
            let encoded = self.fs_info.encode();
            self.dev
                .write_sector(u64::from(self.bpb.fs_info_sector), &encoded)?;
            if self.bpb.backup_boot_sector != 0 && self.bpb.backup_boot_sector != 0xFFFF {
                let backup_fsi = self.bpb.backup_boot_sector.saturating_add(1);
                if backup_fsi < self.bpb.reserved_sectors {
                    self.dev.write_sector(u64::from(backup_fsi), &encoded)?;
                }
            }
        }
        self.dev.flush()
    }

    /// Returns metadata for the file or directory at `path`.
    pub fn stat(&self, path: &str) -> Result<Stat, Error> {
        let components = split_path(path)?;
        if components.is_empty() {
            return Ok(Stat {
                kind: FileKind::Directory,
                size: 0,
                first_cluster: self.bpb.root_cluster,
                attr: ATTR_DIRECTORY,
            });
        }
        let (_, entry) = self.resolve_entry(&components)?;
        Ok(Stat {
            kind: if entry.is_dir() {
                FileKind::Directory
            } else {
                FileKind::File
            },
            size: if entry.is_dir() {
                0
            } else {
                u64::from(entry.file_size)
            },
            first_cluster: entry.first_cluster,
            attr: entry.attr,
        })
    }

    /// Lists non-special entries inside the directory at `path`.
    pub fn readdir(&self, path: &str) -> Result<Vec<DirEntry>, Error> {
        let dir_cluster = self.resolve_dir(path)?;
        let (_, bytes) = dir::read_dir_bytes(&self.dev, &self.bpb, dir_cluster)?;
        let raw = dir::parse_entries(&bytes);
        let mut out = Vec::new();
        for entry in raw {
            if entry.name == "." || entry.name == ".." {
                continue;
            }
            let short_name = entry.short_name_string();
            let is_dir = entry.is_dir();
            out.push(DirEntry {
                name: entry.name,
                short_name,
                kind: if is_dir {
                    FileKind::Directory
                } else {
                    FileKind::File
                },
                size: if is_dir {
                    0
                } else {
                    u64::from(entry.file_size)
                },
                first_cluster: entry.first_cluster,
                attr: entry.attr,
            });
        }
        Ok(out)
    }

    /// Creates a new subdirectory at `path`.
    pub fn mkdir(&mut self, path: &str) -> Result<(), Error> {
        let components = split_path(path)?;
        let (name, parent_parts) = components.split_last().ok_or(Error::AlreadyExists)?;
        validate_filename(name)?;
        let parent_cluster = self.resolve_dir_components(parent_parts)?;

        if self.find_in_dir(parent_cluster, name)?.is_some() {
            return Err(Error::AlreadyExists);
        }

        let new_cluster =
            fat::allocate_cluster(&mut self.dev, &self.bpb, &mut self.fs_info, None, true)?;
        if let Err(err) =
            dir::init_directory_cluster(&mut self.dev, &self.bpb, new_cluster, parent_cluster)
        {
            let _ = fat::free_chain(&mut self.dev, &self.bpb, &mut self.fs_info, new_cluster);
            return Err(err);
        }
        if let Err(err) = dir::add_entry(
            &mut self.dev,
            &self.bpb,
            &mut self.fs_info,
            parent_cluster,
            name,
            ATTR_DIRECTORY,
            new_cluster,
            0,
        ) {
            let _ = fat::free_chain(&mut self.dev, &self.bpb, &mut self.fs_info, new_cluster);
            return Err(err);
        }
        Ok(())
    }

    /// Creates a new empty regular file at `path`.
    pub fn create_file(&mut self, path: &str) -> Result<(), Error> {
        let components = split_path(path)?;
        let (name, parent_parts) = components.split_last().ok_or(Error::InvalidPath)?;
        validate_filename(name)?;
        let parent_cluster = self.resolve_dir_components(parent_parts)?;
        dir::add_entry(
            &mut self.dev,
            &self.bpb,
            &mut self.fs_info,
            parent_cluster,
            name,
            ATTR_ARCHIVE,
            0,
            0,
        )?;
        Ok(())
    }

    /// Reads up to `out.len()` bytes starting at `offset` from the regular file at `path`.
    pub fn read_at(&self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize, Error> {
        let components = split_path(path)?;
        if components.is_empty() {
            return Err(Error::IsDirectory);
        }
        let (_, entry) = self.resolve_entry(&components)?;
        if entry.is_dir() {
            return Err(Error::IsDirectory);
        }
        let file_size = u64::from(entry.file_size);
        if offset >= file_size || out.is_empty() {
            return Ok(0);
        }
        let to_read = (file_size - offset).min(out.len() as u64) as usize;
        let chain = fat::chain_clusters(&self.dev, &self.bpb, entry.first_cluster)?;
        let cluster_size = self.bpb.cluster_size() as u64;
        let needed_clusters = (offset + to_read as u64).div_ceil(cluster_size) as usize;
        if chain.len() < needed_clusters {
            return Err(Error::Corrupt);
        }

        let mut copied = 0usize;
        let mut sec_buf = [0u8; SECTOR_SIZE];
        while copied < to_read {
            let file_pos = offset + copied as u64;
            let chain_idx = (file_pos / cluster_size) as usize;
            let in_cluster = (file_pos % cluster_size) as usize;
            let sec_in_cluster = in_cluster / SECTOR_SIZE;
            let sec_off = in_cluster % SECTOR_SIZE;
            let sec_num = self.bpb.cluster_to_sector(chain[chain_idx])? + sec_in_cluster as u64;

            if sec_off == 0 && (to_read - copied) >= SECTOR_SIZE {
                let max_secs = ((to_read - copied) / SECTOR_SIZE).min(8);
                let mut run_secs = 1usize;
                while run_secs < max_secs {
                    let next_pos = file_pos + (run_secs as u64) * (SECTOR_SIZE as u64);
                    let next_idx = (next_pos / cluster_size) as usize;
                    let next_sec_in_cluster = ((next_pos % cluster_size) as usize) / SECTOR_SIZE;
                    let next_sec =
                        self.bpb.cluster_to_sector(chain[next_idx])? + next_sec_in_cluster as u64;
                    if next_sec != sec_num + (run_secs as u64) {
                        break;
                    }
                    run_secs += 1;
                }
                let run_bytes = run_secs * SECTOR_SIZE;
                self.dev
                    .read_sectors(sec_num, &mut out[copied..copied + run_bytes])?;
                copied += run_bytes;
            } else {
                self.dev.read_sector(sec_num, &mut sec_buf)?;
                let take = (SECTOR_SIZE - sec_off).min(to_read - copied);
                out[copied..copied + take].copy_from_slice(&sec_buf[sec_off..sec_off + take]);
                copied += take;
            }
        }
        Ok(copied)
    }

    /// Writes `data` at `offset` into the regular file at `path`, extending clusters as needed.
    pub fn write_at(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<usize, Error> {
        let components = split_path(path)?;
        if components.is_empty() {
            return Err(Error::IsDirectory);
        }
        let (parent_cluster, entry) = self.resolve_entry(&components)?;
        if entry.is_dir() {
            return Err(Error::IsDirectory);
        }
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(Error::InvalidArg)?;
        if end > u64::from(u32::MAX) {
            return Err(Error::InvalidArg);
        }
        if data.is_empty() {
            return Ok(0);
        }

        let old_size = u64::from(entry.file_size);
        let new_size = old_size.max(end);
        let cluster_size = self.bpb.cluster_size() as u64;
        let needed_clusters = new_size.div_ceil(cluster_size) as usize;

        let mut chain = fat::chain_clusters(&self.dev, &self.bpb, entry.first_cluster)?;
        let old_allocated_bytes = (chain.len() as u64) * cluster_size;
        if chain.len() < needed_clusters {
            let extra = needed_clusters - chain.len();
            let last = chain.last().copied();
            let added = fat::extend_chain(
                &mut self.dev,
                &self.bpb,
                &mut self.fs_info,
                last,
                extra,
                false,
            )?;
            chain.extend_from_slice(&added);
        }
        let new_allocated_bytes = (chain.len() as u64) * cluster_size;

        // Zero any sparse hole between old EOF and write offset (covering both existing and newly
        // allocated clusters), plus any trailing unwritten bytes in newly allocated clusters.
        if offset > old_size {
            self.zero_file_range(&chain, old_size, offset)?;
        }
        let tail_zero_start = end.max(old_allocated_bytes);
        if tail_zero_start < new_allocated_bytes {
            self.zero_file_range(&chain, tail_zero_start, new_allocated_bytes)?;
        }

        let mut written = 0usize;
        let mut sec_buf = [0u8; SECTOR_SIZE];
        while written < data.len() {
            let file_pos = offset + written as u64;
            let chain_idx = (file_pos / cluster_size) as usize;
            let in_cluster = (file_pos % cluster_size) as usize;
            let sec_in_cluster = in_cluster / SECTOR_SIZE;
            let sec_off = in_cluster % SECTOR_SIZE;
            let sec_num = self.bpb.cluster_to_sector(chain[chain_idx])? + sec_in_cluster as u64;

            if sec_off == 0 && (data.len() - written) >= SECTOR_SIZE {
                let max_secs = ((data.len() - written) / SECTOR_SIZE).min(8);
                let mut run_secs = 1usize;
                while run_secs < max_secs {
                    let next_pos = file_pos + (run_secs as u64) * (SECTOR_SIZE as u64);
                    let next_idx = (next_pos / cluster_size) as usize;
                    let next_sec_in_cluster = ((next_pos % cluster_size) as usize) / SECTOR_SIZE;
                    let next_sec =
                        self.bpb.cluster_to_sector(chain[next_idx])? + next_sec_in_cluster as u64;
                    if next_sec != sec_num + (run_secs as u64) {
                        break;
                    }
                    run_secs += 1;
                }
                let run_bytes = run_secs * SECTOR_SIZE;
                self.dev
                    .write_sectors(sec_num, &data[written..written + run_bytes])?;
                written += run_bytes;
            } else {
                let take = (SECTOR_SIZE - sec_off).min(data.len() - written);
                self.dev.read_sector(sec_num, &mut sec_buf)?;
                sec_buf[sec_off..sec_off + take].copy_from_slice(&data[written..written + take]);
                self.dev.write_sector(sec_num, &sec_buf)?;
                written += take;
            }
        }

        let new_first = chain.first().copied().unwrap_or(0);
        let parent_chain = fat::chain_clusters(&self.dev, &self.bpb, parent_cluster)?;
        dir::update_short_entry(
            &mut self.dev,
            &self.bpb,
            &parent_chain,
            entry.short_slot,
            new_first,
            new_size as u32,
        )?;
        Ok(written)
    }

    /// Resizes the regular file at `path` to `new_size`, freeing or zero-extending clusters.
    pub fn truncate(&mut self, path: &str, new_size: u64) -> Result<(), Error> {
        if new_size > u64::from(u32::MAX) {
            return Err(Error::InvalidArg);
        }
        let components = split_path(path)?;
        if components.is_empty() {
            return Err(Error::IsDirectory);
        }
        let (parent_cluster, entry) = self.resolve_entry(&components)?;
        if entry.is_dir() {
            return Err(Error::IsDirectory);
        }
        let old_size = u64::from(entry.file_size);
        if new_size == old_size {
            return Ok(());
        }

        let cluster_size = self.bpb.cluster_size() as u64;
        let needed_clusters = if new_size == 0 {
            0
        } else {
            new_size.div_ceil(cluster_size) as usize
        };

        let new_first = if new_size < old_size {
            let kept_first = fat::truncate_chain(
                &mut self.dev,
                &self.bpb,
                &mut self.fs_info,
                entry.first_cluster,
                needed_clusters,
            )?
            .unwrap_or(0);
            if kept_first != 0 {
                let chain = fat::chain_clusters(&self.dev, &self.bpb, kept_first)?;
                let allocated_end = (chain.len() as u64) * cluster_size;
                if new_size < allocated_end {
                    self.zero_file_range(&chain, new_size, allocated_end)?;
                }
            }
            kept_first
        } else {
            let mut chain = fat::chain_clusters(&self.dev, &self.bpb, entry.first_cluster)?;
            let old_allocated_end = (chain.len() as u64) * cluster_size;
            if old_size < old_allocated_end {
                let zero_end = new_size.min(old_allocated_end);
                self.zero_file_range(&chain, old_size, zero_end)?;
            }
            if chain.len() < needed_clusters {
                let extra = needed_clusters - chain.len();
                let last = chain.last().copied();
                let added = fat::extend_chain(
                    &mut self.dev,
                    &self.bpb,
                    &mut self.fs_info,
                    last,
                    extra,
                    true,
                )?;
                chain.extend_from_slice(&added);
            }
            chain.first().copied().unwrap_or(0)
        };

        let parent_chain = fat::chain_clusters(&self.dev, &self.bpb, parent_cluster)?;
        dir::update_short_entry(
            &mut self.dev,
            &self.bpb,
            &parent_chain,
            entry.short_slot,
            new_first,
            new_size as u32,
        )
    }

    /// Removes a regular file at `path` and frees its cluster chain.
    pub fn unlink(&mut self, path: &str) -> Result<(), Error> {
        let components = split_path(path)?;
        if components.is_empty() {
            return Err(Error::IsDirectory);
        }
        let (parent_cluster, entry) = self.resolve_entry(&components)?;
        if entry.is_dir() {
            return Err(Error::IsDirectory);
        }
        let parent_chain = fat::chain_clusters(&self.dev, &self.bpb, parent_cluster)?;
        dir::delete_entry(
            &mut self.dev,
            &self.bpb,
            &parent_chain,
            entry.first_slot,
            entry.short_slot,
        )?;
        if entry.first_cluster != 0 {
            fat::free_chain(
                &mut self.dev,
                &self.bpb,
                &mut self.fs_info,
                entry.first_cluster,
            )?;
        }
        Ok(())
    }

    /// Removes an empty directory at `path` and frees its cluster chain.
    pub fn rmdir(&mut self, path: &str) -> Result<(), Error> {
        let components = split_path(path)?;
        if components.is_empty() {
            return Err(Error::InvalidArg);
        }
        let (parent_cluster, entry) = self.resolve_entry(&components)?;
        if !entry.is_dir() {
            return Err(Error::NotDirectory);
        }
        if !self.is_dir_empty(entry.first_cluster)? {
            return Err(Error::NotEmpty);
        }
        let parent_chain = fat::chain_clusters(&self.dev, &self.bpb, parent_cluster)?;
        dir::delete_entry(
            &mut self.dev,
            &self.bpb,
            &parent_chain,
            entry.first_slot,
            entry.short_slot,
        )?;
        if entry.first_cluster != 0 {
            fat::free_chain(
                &mut self.dev,
                &self.bpb,
                &mut self.fs_info,
                entry.first_cluster,
            )?;
        }
        Ok(())
    }

    /// Renames or moves a file or directory from `old_path` to `new_path`.
    pub fn rename(&mut self, old_path: &str, new_path: &str) -> Result<(), Error> {
        let old_parts = split_path(old_path)?;
        let new_parts = split_path(new_path)?;
        if old_parts.is_empty() || new_parts.is_empty() {
            return Err(Error::InvalidArg);
        }
        let (new_name, new_parent_parts) = new_parts.split_last().ok_or(Error::InvalidPath)?;
        validate_filename(new_name)?;

        let (old_parent_cluster, old_entry) = self.resolve_entry(&old_parts)?;
        let new_parent_cluster = self.resolve_dir_components(new_parent_parts)?;

        // Prevent moving a directory into itself or one of its descendants.
        if old_entry.is_dir()
            && self.is_descendant_dir(new_parent_cluster, old_entry.first_cluster)?
        {
            return Err(Error::InvalidArg);
        }

        let existing_target = self.find_in_dir(new_parent_cluster, new_name)?;

        // Same directory entry (exact match or case-only rename).
        if let Some(ref target) = existing_target
            && old_parent_cluster == new_parent_cluster
            && target.short_slot == old_entry.short_slot
        {
            if old_entry.name == *new_name {
                return Ok(());
            }
            let parent_chain = fat::chain_clusters(&self.dev, &self.bpb, old_parent_cluster)?;
            let saved =
                self.save_slots(&parent_chain, old_entry.first_slot, old_entry.short_slot)?;
            dir::delete_entry(
                &mut self.dev,
                &self.bpb,
                &parent_chain,
                old_entry.first_slot,
                old_entry.short_slot,
            )?;
            if let Err(err) = dir::add_entry(
                &mut self.dev,
                &self.bpb,
                &mut self.fs_info,
                new_parent_cluster,
                new_name,
                old_entry.attr,
                old_entry.first_cluster,
                old_entry.file_size,
            ) {
                let _ = self.restore_slots(&parent_chain, old_entry.first_slot, &saved);
                return Err(err);
            }
            return Ok(());
        }

        let mut target_cluster_to_free = 0u32;
        if let Some(target) = existing_target {
            match (old_entry.is_dir(), target.is_dir()) {
                (false, true) => return Err(Error::IsDirectory),
                (true, false) => return Err(Error::NotDirectory),
                (true, true) => {
                    if !self.is_dir_empty(target.first_cluster)? {
                        return Err(Error::NotEmpty);
                    }
                }
                (false, false) => {}
            }
            let new_parent_chain = fat::chain_clusters(&self.dev, &self.bpb, new_parent_cluster)?;
            let saved_target =
                self.save_slots(&new_parent_chain, target.first_slot, target.short_slot)?;
            dir::delete_entry(
                &mut self.dev,
                &self.bpb,
                &new_parent_chain,
                target.first_slot,
                target.short_slot,
            )?;
            if let Err(err) = dir::add_entry(
                &mut self.dev,
                &self.bpb,
                &mut self.fs_info,
                new_parent_cluster,
                new_name,
                old_entry.attr,
                old_entry.first_cluster,
                old_entry.file_size,
            ) {
                let _ = self.restore_slots(&new_parent_chain, target.first_slot, &saved_target);
                return Err(err);
            }
            target_cluster_to_free = target.first_cluster;
        } else {
            dir::add_entry(
                &mut self.dev,
                &self.bpb,
                &mut self.fs_info,
                new_parent_cluster,
                new_name,
                old_entry.attr,
                old_entry.first_cluster,
                old_entry.file_size,
            )?;
        }

        let old_parent_chain = fat::chain_clusters(&self.dev, &self.bpb, old_parent_cluster)?;
        dir::delete_entry(
            &mut self.dev,
            &self.bpb,
            &old_parent_chain,
            old_entry.first_slot,
            old_entry.short_slot,
        )?;

        if old_entry.is_dir() && old_parent_cluster != new_parent_cluster {
            dir::update_dotdot_cluster(
                &mut self.dev,
                &self.bpb,
                old_entry.first_cluster,
                new_parent_cluster,
            )?;
        }

        if target_cluster_to_free != 0 {
            fat::free_chain(
                &mut self.dev,
                &self.bpb,
                &mut self.fs_info,
                target_cluster_to_free,
            )?;
        }
        Ok(())
    }

    fn zero_file_range(&mut self, chain: &[u32], start: u64, end: u64) -> Result<(), Error> {
        let cluster_size = self.bpb.cluster_size() as u64;
        let mut pos = start;
        let mut sec_buf = [0u8; SECTOR_SIZE];
        while pos < end {
            let chain_idx = (pos / cluster_size) as usize;
            let in_cluster = (pos % cluster_size) as usize;
            let sec_in_cluster = in_cluster / SECTOR_SIZE;
            let sec_off = in_cluster % SECTOR_SIZE;
            let sec_num = self.bpb.cluster_to_sector(chain[chain_idx])? + sec_in_cluster as u64;
            let take = ((SECTOR_SIZE - sec_off) as u64).min(end - pos) as usize;

            if sec_off == 0 && take == SECTOR_SIZE {
                sec_buf.fill(0);
            } else {
                self.dev.read_sector(sec_num, &mut sec_buf)?;
                sec_buf[sec_off..sec_off + take].fill(0);
            }
            self.dev.write_sector(sec_num, &sec_buf)?;
            pos += take as u64;
        }
        Ok(())
    }

    fn save_slots(
        &self,
        chain: &[u32],
        first_slot: usize,
        short_slot: usize,
    ) -> Result<Vec<[u8; DIR_ENTRY_SIZE]>, Error> {
        let mut saved = Vec::with_capacity(short_slot - first_slot + 1);
        for slot_idx in first_slot..=short_slot {
            saved.push(dir::read_slot(&self.dev, &self.bpb, chain, slot_idx)?);
        }
        Ok(saved)
    }

    fn restore_slots(
        &mut self,
        chain: &[u32],
        first_slot: usize,
        saved: &[[u8; DIR_ENTRY_SIZE]],
    ) -> Result<(), Error> {
        for (offset, slot) in saved.iter().enumerate() {
            dir::write_slot(&mut self.dev, &self.bpb, chain, first_slot + offset, slot)?;
        }
        Ok(())
    }

    fn is_dir_empty(&self, dir_cluster: u32) -> Result<bool, Error> {
        let (_, bytes) = dir::read_dir_bytes(&self.dev, &self.bpb, dir_cluster)?;
        let entries = dir::parse_entries(&bytes);
        Ok(entries.iter().all(|e| e.name == "." || e.name == ".."))
    }

    fn is_descendant_dir(&self, mut cursor: u32, ancestor: u32) -> Result<bool, Error> {
        let max_hops = self.bpb.cluster_count() as usize;
        for _ in 0..max_hops {
            if cursor == ancestor {
                return Ok(true);
            }
            if cursor == self.bpb.root_cluster {
                return Ok(false);
            }
            let (_, bytes) = dir::read_dir_bytes(&self.dev, &self.bpb, cursor)?;
            let entries = dir::parse_entries(&bytes);
            let Some(dotdot) = entries.into_iter().find(|e| e.name == "..") else {
                return Ok(false);
            };
            cursor = if dotdot.first_cluster == 0 {
                self.bpb.root_cluster
            } else {
                dotdot.first_cluster
            };
        }
        Err(Error::Corrupt)
    }

    fn find_in_dir(&self, dir_cluster: u32, name: &str) -> Result<Option<RawDirEntry>, Error> {
        let (_, bytes) = dir::read_dir_bytes(&self.dev, &self.bpb, dir_cluster)?;
        let entries = dir::parse_entries(&bytes);
        Ok(entries.into_iter().find(|entry| {
            entry.name != "."
                && entry.name != ".."
                && (names_match(&entry.name, name) || names_match(&entry.short_name_string(), name))
        }))
    }

    fn resolve_dir(&self, path: &str) -> Result<u32, Error> {
        let components = split_path(path)?;
        self.resolve_dir_components(&components)
    }

    fn resolve_dir_components(&self, components: &[&str]) -> Result<u32, Error> {
        let mut current = self.bpb.root_cluster;
        for &part in components {
            let entry = self.find_in_dir(current, part)?.ok_or(Error::NotFound)?;
            if !entry.is_dir() {
                return Err(Error::NotDirectory);
            }
            if !self.bpb.is_valid_cluster(entry.first_cluster) {
                return Err(Error::Corrupt);
            }
            current = entry.first_cluster;
        }
        Ok(current)
    }

    fn resolve_entry(&self, components: &[&str]) -> Result<(u32, RawDirEntry), Error> {
        let (name, parent_parts) = components.split_last().ok_or(Error::InvalidPath)?;
        let parent_cluster = self.resolve_dir_components(parent_parts)?;
        let entry = self
            .find_in_dir(parent_cluster, name)?
            .ok_or(Error::NotFound)?;
        Ok((parent_cluster, entry))
    }
}

fn split_path(path: &str) -> Result<Vec<&str>, Error> {
    if !path.starts_with('/') {
        return Err(Error::InvalidPath);
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut parts = Vec::new();
    for part in trimmed[1..].split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(Error::InvalidPath);
        }
        parts.push(part);
    }
    Ok(parts)
}
