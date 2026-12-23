// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` UEFI GPT + FAT32 EFI + RusticFS bare-metal/VM installer engine.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_fat32::Fat32;
use rustic_rusticfs::{
    RusticFs,
    gpt::{
        DEFAULT_DISK_GUID, DEFAULT_ESP_PART_GUID, DEFAULT_ROOT_PART_GUID, EFI_SYSTEM_TYPE_GUID,
        GPT_ARRAY_SECTORS, GPT_ENTRY_BYTES, GPT_ENTRY_COUNT, GptPartitionSpec, RUSTICFS_TYPE_GUID,
        build_gpt_metadata, find_partition_by_type_guid, verify_gpt_sectors,
    },
};

use crate::target_blk::{CachedTargetDisk, RawBlockTarget, SECTOR_BYTES, SECTORS_PER_BLOCK};

/// Standard 1 MiB-aligned UEFI GPT geometry matching `iso_builder.py` and `rustic-mkfs install-disk`.
pub const ESP_START_LBA: u64 = 2048;
pub const ESP_SECTORS: u64 = 131_072; // 64 MiB
pub const ESP_END_LBA: u64 = ESP_START_LBA + ESP_SECTORS - 1;
pub const ROOTFS_START_LBA: u64 = ESP_END_LBA + 1; // 133_120 (65 MiB)
pub const MIN_ROOTFS_SECTORS: u64 = 131_072; // 64 MiB minimum root volume
pub const MAX_ROOTFS_SECTORS: u64 = 524_288; // 256 MiB cap for fast formatting
pub const MIN_DISK_SECTORS: u64 = ROOTFS_START_LBA + MIN_ROOTFS_SECTORS + GPT_ARRAY_SECTORS + 1;

pub const DEFAULT_INSTALLED_LIMINE_CONF: &str = "\
timeout: 2
serial: yes
default_entry: 1

/RusticOS Slot A
    protocol: limine
    path: boot():/boot/slot-a/kernel.elf
    cmdline: mode=desktop

/RusticOS Slot B
    protocol: limine
    path: boot():/boot/slot-b/kernel.elf
    cmdline: mode=desktop
";

pub const INSTALLED_AUTOSTART_CFG: &str = "\
mode=installed
apps=terminal,files
notify=RusticOS booted from installed GPT disk
";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LiveKind {
    File,
    Directory,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveEntry {
    pub name: String,
    pub kind: LiveKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallError {
    DiskTooSmall,
    MissingBootPayload(&'static str),
    SourceRead,
    GptWrite,
    EspFormat,
    RootFormat,
    CopyFailed,
    VerifyFailed(&'static str),
}

/// Abstract read-only source of the Live OS tree (VFS in guest, mock map in host tests).
pub trait LiveSource {
    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, InstallError>;
    fn readdir(&mut self, path: &str) -> Result<Vec<LiveEntry>, InstallError>;
    fn exists(&mut self, path: &str) -> bool;
}

/// Progress log sink (console output in guest, `Vec<String>` in host tests).
pub trait ProgressSink {
    fn log(&mut self, line: &str);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskLayout {
    pub total_sectors: u64,
    pub esp_first_lba: u64,
    pub esp_last_lba: u64,
    pub rootfs_first_lba: u64,
    pub rootfs_last_lba: u64,
    pub rootfs_blocks: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallReport {
    pub layout: DiskLayout,
    pub gpt_entries_crc32: u32,
    pub esp_files: usize,
    pub rootfs_files: usize,
    pub kernel_bytes: usize,
}

/// Plans a 1 MiB-aligned UEFI GPT layout (`EFI System Partition` + `RusticFS Root Partition`).
pub fn plan_disk_layout(total_sectors: u64) -> Result<DiskLayout, InstallError> {
    if total_sectors < MIN_DISK_SECTORS {
        return Err(InstallError::DiskTooSmall);
    }
    let last_usable = total_sectors - 1 - GPT_ARRAY_SECTORS - 1;
    if last_usable <= ROOTFS_START_LBA {
        return Err(InstallError::DiskTooSmall);
    }
    let avail_sectors = last_usable - ROOTFS_START_LBA + 1;
    let capped_sectors = avail_sectors.min(MAX_ROOTFS_SECTORS);
    let rootfs_blocks = capped_sectors / SECTORS_PER_BLOCK;
    let rootfs_sectors = rootfs_blocks * SECTORS_PER_BLOCK;
    if rootfs_sectors < MIN_ROOTFS_SECTORS {
        return Err(InstallError::DiskTooSmall);
    }
    Ok(DiskLayout {
        total_sectors,
        esp_first_lba: ESP_START_LBA,
        esp_last_lba: ESP_END_LBA,
        rootfs_first_lba: ROOTFS_START_LBA,
        rootfs_last_lba: ROOTFS_START_LBA + rootfs_sectors - 1,
        rootfs_blocks,
    })
}

fn write_gpt_table<T: RawBlockTarget>(
    disk: &mut CachedTargetDisk<T>,
    layout: &DiskLayout,
) -> Result<u32, InstallError> {
    let partitions = [
        GptPartitionSpec {
            type_guid: EFI_SYSTEM_TYPE_GUID,
            unique_guid: DEFAULT_ESP_PART_GUID,
            first_lba: layout.esp_first_lba,
            last_lba: layout.esp_last_lba,
            name: "RusticOS EFI",
        },
        GptPartitionSpec {
            type_guid: RUSTICFS_TYPE_GUID,
            unique_guid: DEFAULT_ROOT_PART_GUID,
            first_lba: layout.rootfs_first_lba,
            last_lba: layout.rootfs_last_lba,
            name: "RusticOS Root",
        },
    ];
    let meta = build_gpt_metadata(layout.total_sectors, DEFAULT_DISK_GUID, &partitions)
        .map_err(|_| InstallError::GptWrite)?;

    disk.write_sector(0, &meta.protective_mbr)
        .map_err(|_| InstallError::GptWrite)?;
    disk.write_sector(1, &meta.primary_header)
        .map_err(|_| InstallError::GptWrite)?;

    for (idx, sec) in meta
        .entries
        .as_chunks::<SECTOR_BYTES>()
        .0
        .iter()
        .enumerate()
    {
        disk.write_sector(2 + idx as u64, sec)
            .map_err(|_| InstallError::GptWrite)?;
        disk.write_sector(meta.backup_entries_lba + idx as u64, sec)
            .map_err(|_| InstallError::GptWrite)?;
    }

    disk.write_sector(meta.backup_header_lba, &meta.backup_header)
        .map_err(|_| InstallError::GptWrite)?;
    disk.flush_all().map_err(|_| InstallError::GptWrite)?;
    Ok(meta.entries_crc32)
}

fn fat_write_new<D: rustic_fat32::SectorDevice>(
    fat: &mut Fat32<D>,
    path: &str,
    data: &[u8],
) -> Result<(), InstallError> {
    fat.create_file(path).map_err(|_| InstallError::EspFormat)?;
    if !data.is_empty() {
        let written = fat
            .write_at(path, 0, data)
            .map_err(|_| InstallError::EspFormat)?;
        if written != data.len() {
            return Err(InstallError::EspFormat);
        }
    }
    Ok(())
}

fn format_and_populate_esp<T: RawBlockTarget, S: LiveSource>(
    disk: &CachedTargetDisk<T>,
    layout: &DiskLayout,
    source: &mut S,
) -> Result<(usize, usize), InstallError> {
    let bootx64 = source
        .read_file("/install/BOOTX64.EFI")
        .map_err(|_| InstallError::MissingBootPayload("/install/BOOTX64.EFI"))?;
    let limine_conf = source
        .read_file("/install/limine.conf")
        .unwrap_or_else(|_| DEFAULT_INSTALLED_LIMINE_CONF.as_bytes().to_vec());
    let kernel = source
        .read_file("/install/kernel.elf")
        .map_err(|_| InstallError::MissingBootPayload("/install/kernel.elf"))?;
    if bootx64.len() < 64 || kernel.len() < 64 {
        return Err(InstallError::MissingBootPayload("boot payload truncated"));
    }
    let kernel_len = kernel.len();

    let esp_view = disk
        .sector_partition(layout.esp_first_lba, ESP_SECTORS)
        .map_err(|_| InstallError::EspFormat)?;
    let mut fat = Fat32::format(esp_view, "RUSTICOS").map_err(|_| InstallError::EspFormat)?;

    for dir in [
        "/EFI",
        "/EFI/BOOT",
        "/boot",
        "/boot/slot-a",
        "/boot/slot-b",
        "/licenses",
    ] {
        fat.mkdir(dir).map_err(|_| InstallError::EspFormat)?;
    }

    let mut esp_files = 0usize;
    fat_write_new(&mut fat, "/EFI/BOOT/BOOTX64.EFI", &bootx64)?;
    esp_files += 1;
    fat_write_new(&mut fat, "/limine.conf", &limine_conf)?;
    esp_files += 1;
    fat_write_new(&mut fat, "/boot/slot-a/kernel.elf", &kernel)?;
    esp_files += 1;
    fat_write_new(&mut fat, "/boot/slot-b/kernel.elf", &kernel)?;
    esp_files += 1;

    drop(kernel);
    drop(bootx64);

    if source.exists("/install/licenses")
        && let Ok(entries) = source.readdir("/install/licenses")
    {
        for entry in entries {
            if entry.kind != LiveKind::File {
                continue;
            }
            let src_path = format!("/install/licenses/{}", entry.name);
            let dst_path = format!("/licenses/{}", entry.name);
            if let Ok(bytes) = source.read_file(&src_path) {
                fat_write_new(&mut fat, &dst_path, &bytes)?;
                esp_files += 1;
            }
        }
    }

    fat.sync().map_err(|_| InstallError::EspFormat)?;
    Ok((esp_files, kernel_len))
}

fn rfs_ensure_dir<D: rustic_rusticfs::BlockDevice>(
    rfs: &mut RusticFs<D>,
    path: &str,
    tick: &mut u64,
) -> Result<(), InstallError> {
    if rfs.stat(path).is_ok() {
        return Ok(());
    }
    *tick += 1;
    rfs.mkdir(path, *tick)
        .map(|_| ())
        .map_err(|_| InstallError::CopyFailed)
}

fn rfs_write_file<D: rustic_rusticfs::BlockDevice>(
    rfs: &mut RusticFs<D>,
    path: &str,
    data: &[u8],
    tick: &mut u64,
) -> Result<(), InstallError> {
    if rfs.stat(path).is_err() {
        *tick += 1;
        rfs.create_file(path, *tick)
            .map_err(|_| InstallError::CopyFailed)?;
    }
    if !data.is_empty() {
        *tick += 1;
        rfs.write_at(path, 0, data, *tick)
            .map_err(|_| InstallError::CopyFailed)?;
    }
    Ok(())
}

fn copy_dir_recursive<D: rustic_rusticfs::BlockDevice, S: LiveSource>(
    rfs: &mut RusticFs<D>,
    source: &mut S,
    dir_path: &str,
    tick: &mut u64,
    copied_files: &mut usize,
) -> Result<(), InstallError> {
    if !source.exists(dir_path) {
        return Ok(());
    }
    rfs_ensure_dir(rfs, dir_path, tick)?;
    let entries = source
        .readdir(dir_path)
        .map_err(|_| InstallError::SourceRead)?;
    for entry in entries {
        if entry.name == "." || entry.name == ".." {
            continue;
        }
        let child_path = format!("{dir_path}/{}", entry.name);
        // Never copy Live-only markers or installer payload blobs into the installed OS root.
        if child_path == "/etc/sys/live.txt" || child_path == "/etc/sys/autostart.cfg" {
            continue;
        }
        match entry.kind {
            LiveKind::Directory => {
                copy_dir_recursive(rfs, source, &child_path, tick, copied_files)?;
            }
            LiveKind::File => {
                let bytes = source
                    .read_file(&child_path)
                    .map_err(|_| InstallError::SourceRead)?;
                rfs_write_file(rfs, &child_path, &bytes, tick)?;
                *copied_files += 1;
            }
        }
    }
    Ok(())
}

fn format_and_populate_rootfs<T: RawBlockTarget, S: LiveSource>(
    disk: &CachedTargetDisk<T>,
    layout: &DiskLayout,
    source: &mut S,
) -> Result<usize, InstallError> {
    let root_view = disk
        .block_partition(layout.rootfs_first_lba, layout.rootfs_blocks)
        .map_err(|_| InstallError::RootFormat)?;
    let mut rfs =
        RusticFs::format(root_view, layout.rootfs_blocks).map_err(|_| InstallError::RootFormat)?;

    let mut tick = 10u64;
    let mut copied_files = 0usize;
    for top in ["/bin", "/etc", "/work"] {
        copy_dir_recursive(&mut rfs, source, top, &mut tick, &mut copied_files)?;
    }

    // Write post-installation marker + autonomous desktop autostart config.
    rfs_ensure_dir(&mut rfs, "/etc", &mut tick)?;
    rfs_ensure_dir(&mut rfs, "/etc/sys", &mut tick)?;
    let marker = format!(
        "installed=1\n\
         esp_lba={}..{}\n\
         rootfs_lba={}..{}\n\
         disk_sectors={}\n",
        layout.esp_first_lba,
        layout.esp_last_lba,
        layout.rootfs_first_lba,
        layout.rootfs_last_lba,
        layout.total_sectors,
    );
    rfs_write_file(
        &mut rfs,
        "/etc/sys/installed.txt",
        marker.as_bytes(),
        &mut tick,
    )?;
    copied_files += 1;
    rfs_write_file(
        &mut rfs,
        "/etc/sys/autostart.cfg",
        INSTALLED_AUTOSTART_CFG.as_bytes(),
        &mut tick,
    )?;
    copied_files += 1;

    rfs.sync().map_err(|_| InstallError::RootFormat)?;
    Ok(copied_files)
}

fn verify_installed_disk<T: RawBlockTarget>(
    disk: &mut CachedTargetDisk<T>,
    layout: &DiskLayout,
    expected_entries_crc: u32,
) -> Result<(), InstallError> {
    disk.flush_and_invalidate()
        .map_err(|_| InstallError::VerifyFailed("flush"))?;

    let mut mbr = [0u8; SECTOR_BYTES];
    let mut primary_hdr = [0u8; SECTOR_BYTES];
    let mut backup_hdr = [0u8; SECTOR_BYTES];
    let mut entries = vec![0u8; GPT_ENTRY_COUNT * GPT_ENTRY_BYTES];

    disk.read_sector(0, &mut mbr)
        .map_err(|_| InstallError::VerifyFailed("read_mbr"))?;
    disk.read_sector(1, &mut primary_hdr)
        .map_err(|_| InstallError::VerifyFailed("read_primary_gpt"))?;
    disk.read_sector(layout.total_sectors - 1, &mut backup_hdr)
        .map_err(|_| InstallError::VerifyFailed("read_backup_gpt"))?;
    for sec in 0..GPT_ARRAY_SECTORS {
        let mut buf = [0u8; SECTOR_BYTES];
        disk.read_sector(2 + sec, &mut buf)
            .map_err(|_| InstallError::VerifyFailed("read_gpt_entries"))?;
        let off = (sec as usize) * SECTOR_BYTES;
        entries[off..off + SECTOR_BYTES].copy_from_slice(&buf);
    }

    let crc = verify_gpt_sectors(
        &mbr,
        &primary_hdr,
        &backup_hdr,
        &entries,
        layout.total_sectors,
    )
    .map_err(|_| InstallError::VerifyFailed("gpt_crc"))?;
    if crc != expected_entries_crc {
        return Err(InstallError::VerifyFailed("gpt_crc_mismatch"));
    }

    let esp_part = find_partition_by_type_guid(&mbr, &primary_hdr, &entries, &EFI_SYSTEM_TYPE_GUID)
        .ok_or(InstallError::VerifyFailed("esp_part"))?;
    let root_part = find_partition_by_type_guid(&mbr, &primary_hdr, &entries, &RUSTICFS_TYPE_GUID)
        .ok_or(InstallError::VerifyFailed("root_part"))?;
    if esp_part.first_lba != layout.esp_first_lba || root_part.first_lba != layout.rootfs_first_lba
    {
        return Err(InstallError::VerifyFailed("part_geometry"));
    }

    // Re-mount Partition 1 FAT32 ESP directly from disk and verify boot artifacts.
    let esp_view = disk
        .sector_partition(layout.esp_first_lba, ESP_SECTORS)
        .map_err(|_| InstallError::VerifyFailed("esp_view"))?;
    let fat = Fat32::mount(esp_view).map_err(|_| InstallError::VerifyFailed("fat32_mount"))?;
    for required in [
        "/EFI/BOOT/BOOTX64.EFI",
        "/limine.conf",
        "/boot/slot-a/kernel.elf",
        "/boot/slot-b/kernel.elf",
    ] {
        let st = fat
            .stat(required)
            .map_err(|_| InstallError::VerifyFailed("esp_file_missing"))?;
        if st.size == 0 {
            return Err(InstallError::VerifyFailed("esp_file_empty"));
        }
    }

    // Re-mount Partition 2 RusticFS directly from disk and verify installation marker.
    let root_view = disk
        .block_partition(layout.rootfs_first_lba, layout.rootfs_blocks)
        .map_err(|_| InstallError::VerifyFailed("root_view"))?;
    let rfs = RusticFs::mount(root_view).map_err(|_| InstallError::VerifyFailed("rfs_mount"))?;
    rfs.stat("/etc/sys/installed.txt")
        .map_err(|_| InstallError::VerifyFailed("installed_marker"))?;
    Ok(())
}

/// Runs the full 5-stage RusticOS disk installation onto `target` from `source`.
pub fn install_rusticos<T: RawBlockTarget, S: LiveSource, P: ProgressSink>(
    target: &mut CachedTargetDisk<T>,
    source: &mut S,
    progress: &mut P,
) -> Result<InstallReport, InstallError> {
    let total_sectors = target.total_sectors();
    let disk_mib = (total_sectors * SECTOR_BYTES as u64) / (1024 * 1024);
    progress.log(&format!(
        "[1/5] Target disk detected: {total_sectors} sectors ({disk_mib} MiB)"
    ));
    let layout = plan_disk_layout(total_sectors)?;
    let root_mib = (layout.rootfs_blocks * 4096) / (1024 * 1024);

    progress.log(&format!(
        "[2/5] Writing UEFI GPT partition table (ESP 64 MiB @ LBA {}, RusticFS {} MiB @ LBA {})...",
        layout.esp_first_lba, root_mib, layout.rootfs_first_lba
    ));
    let gpt_entries_crc32 = write_gpt_table(target, &layout)?;

    progress.log(
        "[3/5] Formatting 64 MiB FAT32 EFI System Partition & installing Limine + A/B kernels...",
    );
    let (esp_files, kernel_bytes) = format_and_populate_esp(target, &layout, source)?;
    target.flush_all().map_err(|_| InstallError::EspFormat)?;

    progress
        .log("[4/5] Formatting RusticFS root partition & copying OS files (/bin, /etc, /work)...");
    let rootfs_files = format_and_populate_rootfs(target, &layout, source)?;
    target.flush_all().map_err(|_| InstallError::RootFormat)?;

    progress.log("[5/5] Verifying GPT CRC32, FAT32 EFI volume, and RusticFS root mount...");
    verify_installed_disk(target, &layout, gpt_entries_crc32)?;

    progress.log(&format!(
        "RUSTIC INSTALL ok=1 disk_sectors={total_sectors} esp_files={esp_files} rootfs_files={rootfs_files} kernel_bytes={kernel_bytes} gpt_crc=0x{gpt_entries_crc32:08x}"
    ));
    Ok(InstallReport {
        layout,
        gpt_entries_crc32,
        esp_files,
        rootfs_files,
        kernel_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target_blk::MemoryTargetDisk;
    use alloc::collections::BTreeMap;

    struct MockLiveSource {
        files: BTreeMap<String, Vec<u8>>,
        dirs: BTreeMap<String, Vec<LiveEntry>>,
    }

    impl MockLiveSource {
        fn sample() -> Self {
            let mut files = BTreeMap::new();
            let mut dirs: BTreeMap<String, Vec<LiveEntry>> = BTreeMap::new();

            files.insert(String::from("/install/BOOTX64.EFI"), vec![0x4D; 2048]);
            files.insert(String::from("/install/kernel.elf"), vec![0x7F; 16_384]);
            files.insert(
                String::from("/install/limine.conf"),
                DEFAULT_INSTALLED_LIMINE_CONF.as_bytes().to_vec(),
            );
            files.insert(
                String::from("/install/licenses/RUSTIC.txt"),
                b"Apache-2.0\n".to_vec(),
            );
            files.insert(String::from("/bin/desktop-term.elf"), vec![0xE1; 4096]);
            files.insert(String::from("/bin/files.elf"), vec![0xE2; 4096]);
            files.insert(
                String::from("/etc/sys/boot-ab.txt"),
                b"active=A\nhealthy=A\n".to_vec(),
            );
            files.insert(String::from("/etc/sys/live.txt"), b"live=1\n".to_vec());
            files.insert(
                String::from("/work/welcome.txt"),
                b"Welcome to RusticOS!\n".to_vec(),
            );

            dirs.insert(
                String::from("/install/licenses"),
                vec![LiveEntry {
                    name: String::from("RUSTIC.txt"),
                    kind: LiveKind::File,
                }],
            );
            dirs.insert(
                String::from("/bin"),
                vec![
                    LiveEntry {
                        name: String::from("desktop-term.elf"),
                        kind: LiveKind::File,
                    },
                    LiveEntry {
                        name: String::from("files.elf"),
                        kind: LiveKind::File,
                    },
                ],
            );
            dirs.insert(
                String::from("/etc"),
                vec![LiveEntry {
                    name: String::from("sys"),
                    kind: LiveKind::Directory,
                }],
            );
            dirs.insert(
                String::from("/etc/sys"),
                vec![
                    LiveEntry {
                        name: String::from("boot-ab.txt"),
                        kind: LiveKind::File,
                    },
                    LiveEntry {
                        name: String::from("live.txt"),
                        kind: LiveKind::File,
                    },
                ],
            );
            dirs.insert(
                String::from("/work"),
                vec![LiveEntry {
                    name: String::from("welcome.txt"),
                    kind: LiveKind::File,
                }],
            );

            Self { files, dirs }
        }
    }

    impl LiveSource for MockLiveSource {
        fn read_file(&mut self, path: &str) -> Result<Vec<u8>, InstallError> {
            self.files
                .get(path)
                .cloned()
                .ok_or(InstallError::SourceRead)
        }

        fn readdir(&mut self, path: &str) -> Result<Vec<LiveEntry>, InstallError> {
            self.dirs.get(path).cloned().ok_or(InstallError::SourceRead)
        }

        fn exists(&mut self, path: &str) -> bool {
            self.files.contains_key(path) || self.dirs.contains_key(path)
        }
    }

    struct VecLog(Vec<String>);
    impl ProgressSink for VecLog {
        fn log(&mut self, line: &str) {
            self.0.push(String::from(line));
        }
    }

    #[test]
    fn installs_full_gpt_fat32_and_rusticfs_onto_blank_disk() {
        let total_sectors = 327_680u64; // 160 MiB blank disk
        let raw = MemoryTargetDisk::new(total_sectors);
        let mut disk = CachedTargetDisk::new(raw);
        let mut src = MockLiveSource::sample();
        let mut log = VecLog(Vec::new());

        let report = install_rusticos(&mut disk, &mut src, &mut log).unwrap();
        assert_eq!(report.esp_files, 5); // BOOTX64, limine.conf, slot-a, slot-b, RUSTIC.txt
        assert_eq!(report.kernel_bytes, 16_384);
        assert_eq!(report.rootfs_files, 6); // 2 bins + boot-ab + welcome + installed.txt + autostart.cfg
        assert!(log.0.iter().any(|l| l.contains("RUSTIC INSTALL ok=1")));

        // Verify live.txt was NOT copied to the installed rootfs, while installed.txt & autostart.cfg exist.
        let root_view = disk
            .block_partition(report.layout.rootfs_first_lba, report.layout.rootfs_blocks)
            .unwrap();
        let rfs = RusticFs::mount(root_view).unwrap();
        assert!(rfs.stat("/etc/sys/live.txt").is_err());
        assert!(rfs.stat("/etc/sys/installed.txt").is_ok());
        assert!(rfs.stat("/etc/sys/autostart.cfg").is_ok());
        assert_eq!(rfs.stat("/bin/desktop-term.elf").unwrap().size, 4096);
    }

    #[test]
    fn rejects_disk_smaller_than_minimum_uefi_layout() {
        assert_eq!(plan_disk_layout(100_000), Err(InstallError::DiskTooSmall));
        let layout = plan_disk_layout(524_288).unwrap(); // 256 MiB
        assert_eq!(layout.esp_first_lba, 2048);
        assert_eq!(layout.rootfs_first_lba, 133_120);
        assert!(layout.rootfs_blocks >= 16_384);
    }
}
