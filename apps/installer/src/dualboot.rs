// SPDX-License-Identifier: Apache-2.0
//! Non-destructive UEFI Dual-Boot GPT installation engine (`M70`).
//!
//! Preserves existing GPT disk GUIDs, existing OS partitions (Windows NTFS/MSR/Recovery,
//! Linux ext4/btrfs/swap, Apple APFS), and existing EFI System Partition bootloaders
//! (`/EFI/Microsoft/Boot/bootmgfw.efi`, pre-existing `/EFI/BOOT/BOOTX64.EFI`) byte-for-byte
//! while installing RusticOS into aligned unallocated GPT free space and `/EFI/RusticOS/`.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_fat32::{Fat32, SectorDevice};
use rustic_rusticfs::{
    RusticFs,
    gpt::{
        DEFAULT_ESP_PART_GUID, DEFAULT_ROOT_PART_GUID, EFI_SYSTEM_TYPE_GUID,
        GPT_ALIGN_1MIB_SECTORS, GPT_ARRAY_SECTORS, GPT_ENTRY_BYTES, GPT_ENTRY_COUNT,
        GptPartitionSpec, ParsedGptTable, RUSTICFS_TYPE_GUID,
        append_partitions_preserving_existing, find_rusticos_root_partition, largest_free_gpt_gap,
        parse_gpt_table, verify_gpt_sectors,
    },
};

use crate::install::{
    DEFAULT_INSTALLED_LIMINE_CONF, DiskLayout, ESP_SECTORS, InstallError, InstallPlan,
    InstallReport, LiveKind, LiveSource, MAX_ROOTFS_SECTORS, MIN_ROOTFS_SECTORS, ProgressSink,
    format_and_populate_rootfs,
};
use crate::target_blk::{CachedTargetDisk, RawBlockTarget, SECTOR_BYTES, SECTORS_PER_BLOCK};

/// Planned non-destructive Dual-Boot GPT geometry computed strictly inside free space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DualBootPlan {
    pub layout: DiskLayout,
    pub esp_is_existing: bool,
    pub detected_os: &'static str,
    pub existing_part_count: usize,
}

fn read_existing_gpt<T: RawBlockTarget>(
    disk: &CachedTargetDisk<T>,
) -> Result<ParsedGptTable, InstallError> {
    let mut mbr = [0u8; SECTOR_BYTES];
    let mut primary_hdr = [0u8; SECTOR_BYTES];
    let mut entries = vec![0u8; GPT_ENTRY_COUNT * GPT_ENTRY_BYTES];

    disk.read_sector(0, &mut mbr)
        .map_err(|_| InstallError::DualBootNoGpt)?;
    disk.read_sector(1, &mut primary_hdr)
        .map_err(|_| InstallError::DualBootNoGpt)?;
    for sec in 0..GPT_ARRAY_SECTORS {
        let mut buf = [0u8; SECTOR_BYTES];
        disk.read_sector(2 + sec, &mut buf)
            .map_err(|_| InstallError::DualBootNoGpt)?;
        let off = (sec as usize) * SECTOR_BYTES;
        entries[off..off + SECTOR_BYTES].copy_from_slice(&buf);
    }

    parse_gpt_table(&mbr, &primary_hdr, &entries).map_err(|_| InstallError::DualBootNoGpt)
}

/// Computes a non-destructive Dual-Boot GPT plan from an existing validated GPT table.
///
/// - When an EFI System Partition already exists, reuses it without reformatting and places
///   `RusticOS Root` in the largest 1 MiB-aligned unallocated GPT gap (`>= 64 MiB`).
/// - When a valid GPT disk exists without an ESP, allocates both a 64 MiB ESP and
///   `RusticOS Root` inside the largest 1 MiB-aligned free gap without touching existing partitions.
pub fn plan_dualboot_layout(
    total_sectors: u64,
    existing: &ParsedGptTable,
) -> Result<DualBootPlan, InstallError> {
    if let Some(esp) = existing.esp() {
        let gap = largest_free_gpt_gap(existing, GPT_ALIGN_1MIB_SECTORS, MIN_ROOTFS_SECTORS)
            .ok_or(InstallError::DualBootNoFreeSpace)?;
        let capped_sectors = gap.sector_count().min(MAX_ROOTFS_SECTORS);
        let rootfs_blocks = capped_sectors / SECTORS_PER_BLOCK;
        let rootfs_sectors = rootfs_blocks * SECTORS_PER_BLOCK;
        if rootfs_sectors < MIN_ROOTFS_SECTORS {
            return Err(InstallError::DualBootNoFreeSpace);
        }
        return Ok(DualBootPlan {
            layout: DiskLayout {
                total_sectors,
                esp_first_lba: esp.first_lba,
                esp_last_lba: esp.last_lba,
                rootfs_first_lba: gap.first_lba,
                rootfs_last_lba: gap.first_lba + rootfs_sectors - 1,
                rootfs_blocks,
            },
            esp_is_existing: true,
            detected_os: existing.detected_os_label(),
            existing_part_count: existing.partitions.len(),
        });
    }

    let min_needed = ESP_SECTORS + MIN_ROOTFS_SECTORS;
    let gap = largest_free_gpt_gap(existing, GPT_ALIGN_1MIB_SECTORS, min_needed)
        .ok_or(InstallError::DualBootNoFreeSpace)?;
    let esp_first_lba = gap.first_lba;
    let esp_last_lba = esp_first_lba + ESP_SECTORS - 1;
    let rootfs_first_lba = esp_last_lba + 1;
    let remaining = gap.last_lba.saturating_sub(rootfs_first_lba) + 1;
    let capped_sectors = remaining.min(MAX_ROOTFS_SECTORS);
    let rootfs_blocks = capped_sectors / SECTORS_PER_BLOCK;
    let rootfs_sectors = rootfs_blocks * SECTORS_PER_BLOCK;
    if rootfs_sectors < MIN_ROOTFS_SECTORS {
        return Err(InstallError::DualBootNoFreeSpace);
    }

    Ok(DualBootPlan {
        layout: DiskLayout {
            total_sectors,
            esp_first_lba,
            esp_last_lba,
            rootfs_first_lba,
            rootfs_last_lba: rootfs_first_lba + rootfs_sectors - 1,
            rootfs_blocks,
        },
        esp_is_existing: false,
        detected_os: existing.detected_os_label(),
        existing_part_count: existing.partitions.len(),
    })
}

fn write_dualboot_gpt<T: RawBlockTarget>(
    disk: &mut CachedTargetDisk<T>,
    existing: &ParsedGptTable,
    plan: &DualBootPlan,
) -> Result<u32, InstallError> {
    let mut additions = Vec::new();
    if !plan.esp_is_existing {
        additions.push(GptPartitionSpec {
            type_guid: EFI_SYSTEM_TYPE_GUID,
            unique_guid: DEFAULT_ESP_PART_GUID,
            first_lba: plan.layout.esp_first_lba,
            last_lba: plan.layout.esp_last_lba,
            name: "RusticOS EFI",
        });
    }
    additions.push(GptPartitionSpec {
        type_guid: RUSTICFS_TYPE_GUID,
        unique_guid: DEFAULT_ROOT_PART_GUID,
        first_lba: plan.layout.rootfs_first_lba,
        last_lba: plan.layout.rootfs_last_lba,
        name: "RusticOS Root",
    });

    let meta =
        append_partitions_preserving_existing(plan.layout.total_sectors, existing, &additions)
            .map_err(|_| InstallError::GptWrite)?;

    // Preserve LBA 0 Protective MBR untouched; update only primary + backup GPT headers & entries.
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

fn fat_ensure_dir<D: SectorDevice>(fat: &mut Fat32<D>, path: &str) -> Result<(), InstallError> {
    if fat.stat(path).is_ok() {
        return Ok(());
    }
    fat.mkdir(path).map_err(|_| InstallError::EspFormat)
}

fn fat_write_replace<D: SectorDevice>(
    fat: &mut Fat32<D>,
    path: &str,
    data: &[u8],
) -> Result<(), InstallError> {
    if fat.stat(path).is_ok() {
        fat.unlink(path).map_err(|_| InstallError::EspFormat)?;
    }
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

fn build_dualboot_limine_conf(base_conf: &[u8], has_windows_bootmgr: bool) -> Vec<u8> {
    let mut text = String::from_utf8(base_conf.to_vec())
        .unwrap_or_else(|_| String::from(DEFAULT_INSTALLED_LIMINE_CONF));
    if has_windows_bootmgr && !text.contains("/EFI/Microsoft/Boot/bootmgfw.efi") {
        if !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(
            "\n/Windows Boot Manager\n    protocol: efi_chainload\n    path: boot():/EFI/Microsoft/Boot/bootmgfw.efi\n",
        );
    }
    text.into_bytes()
}

fn populate_dualboot_esp<T: RawBlockTarget, S: LiveSource>(
    disk: &CachedTargetDisk<T>,
    plan: &DualBootPlan,
    source: &mut S,
) -> Result<(usize, usize), InstallError> {
    source.report_progress(32, "[3/5] Reading UEFI bootloader & kernel payloads...");
    let bootx64 = source
        .read_file("/install/BOOTX64.EFI")
        .map_err(|_| InstallError::MissingBootPayload("/install/BOOTX64.EFI"))?;
    let base_limine_conf = source
        .read_file("/install/limine.conf")
        .unwrap_or_else(|_| DEFAULT_INSTALLED_LIMINE_CONF.as_bytes().to_vec());
    let kernel = source
        .read_file("/install/kernel.elf")
        .map_err(|_| InstallError::MissingBootPayload("/install/kernel.elf"))?;
    if bootx64.len() < 64 || kernel.len() < 64 {
        return Err(InstallError::MissingBootPayload("boot payload truncated"));
    }
    let kernel_len = kernel.len();

    source.report_progress(
        36,
        "[3/5] Mounting/formatting FAT32 EFI System Partition...",
    );
    let esp_sectors = plan
        .layout
        .esp_last_lba
        .saturating_sub(plan.layout.esp_first_lba)
        .saturating_add(1);
    let esp_view = disk
        .sector_partition(plan.layout.esp_first_lba, esp_sectors)
        .map_err(|_| InstallError::DualBootEspMount)?;

    let mut fat = if plan.esp_is_existing {
        Fat32::mount(esp_view).map_err(|_| InstallError::DualBootEspMount)?
    } else {
        Fat32::format(esp_view, "RUSTICOS").map_err(|_| InstallError::EspFormat)?
    };

    for dir in [
        "/EFI",
        "/EFI/RusticOS",
        "/boot",
        "/boot/limine",
        "/boot/slot-a",
        "/boot/slot-b",
        "/licenses",
    ] {
        fat_ensure_dir(&mut fat, dir)?;
    }

    let has_windows_bootmgr = fat.stat("/EFI/Microsoft/Boot/bootmgfw.efi").is_ok();
    let limine_conf = build_dualboot_limine_conf(&base_limine_conf, has_windows_bootmgr);

    let mut esp_files = 0usize;
    source.report_progress(40, "[3/5] Writing /EFI/RusticOS/BOOTX64.EFI...");
    fat_write_replace(&mut fat, "/EFI/RusticOS/BOOTX64.EFI", &bootx64)?;
    esp_files += 1;
    fat_write_replace(&mut fat, "/boot/limine/limine.conf", &limine_conf)?;
    esp_files += 1;
    source.report_progress(45, "[3/5] Writing /boot/slot-a/kernel.elf...");
    fat_write_replace(&mut fat, "/boot/slot-a/kernel.elf", &kernel)?;
    esp_files += 1;
    source.report_progress(51, "[3/5] Writing /boot/slot-b/kernel.elf...");
    fat_write_replace(&mut fat, "/boot/slot-b/kernel.elf", &kernel)?;
    esp_files += 1;

    // Never clobber an existing OS's fallback `/EFI/BOOT/BOOTX64.EFI` on a shared ESP.
    // Only populate it when absent so UEFI firmware without NVRAM boot entries (e.g. OVMF)
    // can boot RusticOS automatically while keeping `/EFI/Microsoft/...` 100% intact.
    fat_ensure_dir(&mut fat, "/EFI/BOOT")?;
    if !plan.esp_is_existing || fat.stat("/EFI/BOOT/BOOTX64.EFI").is_err() {
        fat_write_replace(&mut fat, "/EFI/BOOT/BOOTX64.EFI", &bootx64)?;
        esp_files += 1;
    }
    if !plan.esp_is_existing || fat.stat("/limine.conf").is_err() {
        fat_write_replace(&mut fat, "/limine.conf", &limine_conf)?;
        esp_files += 1;
    }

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
                fat_write_replace(&mut fat, &dst_path, &bytes)?;
                esp_files += 1;
            }
        }
    }

    source.report_progress(
        55,
        "[3/5] Flushing shared FAT32 EFI System Partition to disk...",
    );
    fat.sync().map_err(|_| InstallError::EspFormat)?;
    Ok((esp_files, kernel_len))
}

fn verify_dualboot_disk<T: RawBlockTarget>(
    disk: &mut CachedTargetDisk<T>,
    existing: &ParsedGptTable,
    plan: &DualBootPlan,
    expected_entries_crc: u32,
    expect_bzimage: bool,
    expect_initrd: bool,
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
    disk.read_sector(plan.layout.total_sectors - 1, &mut backup_hdr)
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
        plan.layout.total_sectors,
    )
    .map_err(|_| InstallError::VerifyFailed("gpt_crc"))?;
    if crc != expected_entries_crc {
        return Err(InstallError::VerifyFailed("gpt_crc_mismatch"));
    }

    // Verify EVERY pre-existing partition entry survived byte-for-byte in its exact slot.
    for old_part in &existing.partitions {
        let off = old_part.slot * GPT_ENTRY_BYTES;
        if entries[off..off + GPT_ENTRY_BYTES] != existing.entries_raw[off..off + GPT_ENTRY_BYTES] {
            return Err(InstallError::VerifyFailed("existing_part_modified"));
        }
    }

    let root_part = find_rusticos_root_partition(&mbr, &primary_hdr, &entries)
        .ok_or(InstallError::VerifyFailed("root_part"))?;
    if root_part.first_lba != plan.layout.rootfs_first_lba
        || root_part.last_lba != plan.layout.rootfs_last_lba
    {
        return Err(InstallError::VerifyFailed("part_geometry"));
    }

    let esp_sectors = plan
        .layout
        .esp_last_lba
        .saturating_sub(plan.layout.esp_first_lba)
        .saturating_add(1);
    let esp_view = disk
        .sector_partition(plan.layout.esp_first_lba, esp_sectors)
        .map_err(|_| InstallError::VerifyFailed("esp_view"))?;
    let fat = Fat32::mount(esp_view).map_err(|_| InstallError::VerifyFailed("fat32_mount"))?;
    for required in [
        "/EFI/RusticOS/BOOTX64.EFI",
        "/boot/limine/limine.conf",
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

    let root_view = disk
        .block_partition(plan.layout.rootfs_first_lba, plan.layout.rootfs_blocks)
        .map_err(|_| InstallError::VerifyFailed("root_view"))?;
    let rfs = RusticFs::mount(root_view).map_err(|_| InstallError::VerifyFailed("rfs_mount"))?;
    rfs.stat("/etc/sys/installed.txt")
        .map_err(|_| InstallError::VerifyFailed("installed_marker"))?;
    if expect_bzimage {
        let st = rfs
            .stat("/var/pkg/bzImage")
            .map_err(|_| InstallError::VerifyFailed("driver_domain_bzimage"))?;
        if st.size == 0 {
            return Err(InstallError::VerifyFailed("driver_domain_bzimage_empty"));
        }
    }
    if expect_initrd {
        let st = rfs
            .stat("/var/pkg/initramfs.cpio.gz")
            .map_err(|_| InstallError::VerifyFailed("driver_domain_initrd"))?;
        if st.size == 0 {
            return Err(InstallError::VerifyFailed("driver_domain_initrd_empty"));
        }
    }
    Ok(())
}

/// Executes a non-destructive 5-stage UEFI Dual-Boot GPT installation into unallocated free space.
pub fn install_dualboot<T: RawBlockTarget, S: LiveSource, P: ProgressSink>(
    target: &mut CachedTargetDisk<T>,
    source: &mut S,
    plan: &InstallPlan,
    progress: &mut P,
) -> Result<InstallReport, InstallError> {
    if !plan.has_valid_password() {
        return Err(InstallError::PasswordRequired);
    }
    let total_sectors = target.total_sectors();
    let existing = read_existing_gpt(target)?;
    let db_plan = plan_dualboot_layout(total_sectors, &existing)?;
    let root_mib = (db_plan.layout.rootfs_blocks * 4096) / (1024 * 1024);

    let m1 = format!(
        "[1/5] Dual-Boot GPT detected: {} ({} existing partitions preserved, {} MiB RusticFS free space)",
        db_plan.detected_os, db_plan.existing_part_count, root_mib
    );
    progress.log(&m1);
    source.report_progress(12, &m1);

    let m2 = format!(
        "[2/5] Appending RusticOS Root @ LBA {}..={} without touching existing partitions...",
        db_plan.layout.rootfs_first_lba, db_plan.layout.rootfs_last_lba
    );
    progress.log(&m2);
    source.report_progress(22, &m2);
    let gpt_entries_crc32 = write_dualboot_gpt(target, &existing, &db_plan)?;

    let m3 = if db_plan.esp_is_existing {
        "[3/5] Mounting existing FAT32 ESP non-destructively & installing /EFI/RusticOS/BOOTX64.EFI..."
    } else {
        "[3/5] Creating 64 MiB FAT32 ESP in free space & installing /EFI/RusticOS/BOOTX64.EFI..."
    };
    progress.log(m3);
    source.report_progress(30, m3);
    target.set_defer_device_flush(true);
    let esp_res = populate_dualboot_esp(target, &db_plan, source);
    target.set_defer_device_flush(false);
    let (esp_files, kernel_bytes) = esp_res?;
    target.flush_all().map_err(|_| InstallError::EspFormat)?;

    let expect_bzimage = source.exists("/var/pkg/bzImage");
    let expect_initrd = source.exists("/var/pkg/initramfs.cpio.gz");
    let m4 = format!(
        "[4/5] Formatting ONLY new RusticFS partition ({root_mib} MiB) & copying OS + Driver-Domain ({}/{}/{})...",
        plan.lang, plan.keymap, plan.timezone
    );
    progress.log(&m4);
    source.report_progress(58, &m4);
    target.set_defer_device_flush(true);
    let rootfs_res = format_and_populate_rootfs(target, &db_plan.layout, source, plan);
    target.set_defer_device_flush(false);
    let (rootfs_files, vault_initialized) = rootfs_res?;
    target.flush_all().map_err(|_| InstallError::RootFormat)?;

    let m5 =
        "[5/5] Verifying GPT CRC32, untouched existing partitions, shared ESP & RusticFS root...";
    progress.log(m5);
    source.report_progress(92, m5);
    verify_dualboot_disk(
        target,
        &existing,
        &db_plan,
        gpt_entries_crc32,
        expect_bzimage,
        expect_initrd,
    )?;
    source.report_progress(
        97,
        "[5/5] Dual-Boot verification passed — finalizing install...",
    );

    let summary = format!(
        "RUSTIC INSTALL ok=1 mode=dualboot preserved_parts={} disk_sectors={total_sectors} esp_files={esp_files} rootfs_files={rootfs_files} kernel_bytes={kernel_bytes} vault_init={} gpt_crc=0x{gpt_entries_crc32:08x}",
        db_plan.existing_part_count,
        u8::from(vault_initialized)
    );
    progress.log(&summary);
    source.report_progress(100, &summary);

    Ok(InstallReport {
        layout: db_plan.layout,
        gpt_entries_crc32,
        esp_files,
        rootfs_files,
        kernel_bytes,
        vault_initialized,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::install::{LiveEntry, install_rusticos_with_plan};
    use crate::target_blk::MemoryTargetDisk;
    use alloc::collections::BTreeMap;
    use rustic_crypto::sha256;
    use rustic_rusticfs::gpt::{MS_BASIC_DATA_TYPE_GUID, build_gpt_metadata};

    struct MockLiveSource {
        files: BTreeMap<String, Vec<u8>>,
        dirs: BTreeMap<String, Vec<LiveEntry>>,
    }

    impl MockLiveSource {
        fn sample() -> Self {
            let mut files = BTreeMap::new();
            let mut dirs: BTreeMap<String, Vec<LiveEntry>> = BTreeMap::new();
            files.insert(String::from("/install/BOOTX64.EFI"), vec![0x4D; 2048]);
            files.insert(
                String::from("/install/limine.conf"),
                DEFAULT_INSTALLED_LIMINE_CONF.as_bytes().to_vec(),
            );
            files.insert(String::from("/install/kernel.elf"), vec![0x7F; 8192]);
            files.insert(String::from("/bin/desktop-term.elf"), vec![0xE1; 256]);
            dirs.insert(
                String::from("/bin"),
                vec![LiveEntry {
                    name: String::from("desktop-term.elf"),
                    kind: LiveKind::File,
                }],
            );
            dirs.insert(String::from("/etc"), Vec::new());
            dirs.insert(String::from("/work"), Vec::new());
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

    struct VecSink(Vec<String>);
    impl ProgressSink for VecSink {
        fn log(&mut self, line: &str) {
            self.0.push(String::from(line));
        }
    }

    /// Builds a 320 MiB mock Windows GPT disk with:
    /// - Partition 1: 64 MiB FAT32 ESP (`LBA 2048..=133119`) containing `/EFI/Microsoft/Boot/bootmgfw.efi`
    ///   (and optionally pre-existing `/EFI/BOOT/BOOTX64.EFI`)
    /// - Partition 2: 96 MiB Windows Data (`LBA 133120..=329727`) filled with deterministic pattern
    /// - ~159 MiB unallocated free space at tail (`LBA 329728..`)
    fn build_mock_windows_disk(
        include_fallback_bootx64: bool,
    ) -> (MemoryTargetDisk, [u8; 32], [u8; 32], Option<[u8; 32]>) {
        let total_sectors = 655_360u64; // 320 MiB
        let esp_first = 2048u64;
        let esp_last = esp_first + ESP_SECTORS - 1; // 133_119
        let win_first = esp_last + 1; // 133_120
        let win_sectors = 196_608u64; // 96 MiB
        let win_last = win_first + win_sectors - 1; // 329_727

        let mut raw = MemoryTargetDisk::new(total_sectors);
        // Populate Windows NTFS/Data partition with deterministic non-zero payload.
        let win_byte_start = (win_first as usize) * SECTOR_BYTES;
        let win_byte_end = ((win_last + 1) as usize) * SECTOR_BYTES;
        for (i, b) in raw.bytes[win_byte_start..win_byte_end]
            .iter_mut()
            .enumerate()
        {
            *b = ((i.wrapping_mul(31).wrapping_add(0xA5)) & 0xFF) as u8;
        }
        let win_sha = sha256(&raw.bytes[win_byte_start..win_byte_end]);

        let win_parts = [
            GptPartitionSpec {
                type_guid: EFI_SYSTEM_TYPE_GUID,
                unique_guid: *b"WIN_ESP_GUID_001",
                first_lba: esp_first,
                last_lba: esp_last,
                name: "EFI system partition",
            },
            GptPartitionSpec {
                type_guid: MS_BASIC_DATA_TYPE_GUID,
                unique_guid: *b"WIN_NTFS_GUID002",
                first_lba: win_first,
                last_lba: win_last,
                name: "Basic data partition",
            },
        ];
        let meta = build_gpt_metadata(total_sectors, *b"WINDOWS11_DISK01", &win_parts).unwrap();
        let mut cached = CachedTargetDisk::new(raw);
        cached.write_sector(0, &meta.protective_mbr).unwrap();
        cached.write_sector(1, &meta.primary_header).unwrap();
        for (idx, sec) in meta
            .entries
            .as_chunks::<SECTOR_BYTES>()
            .0
            .iter()
            .enumerate()
        {
            cached.write_sector(2 + idx as u64, sec).unwrap();
            cached
                .write_sector(meta.backup_entries_lba + idx as u64, sec)
                .unwrap();
        }
        cached
            .write_sector(meta.backup_header_lba, &meta.backup_header)
            .unwrap();

        let bootmgfw_bytes = vec![0x5A; 4096];
        let bootmgfw_sha = sha256(&bootmgfw_bytes);
        let fallback_bytes = vec![0x99; 3072];
        let fallback_sha = include_fallback_bootx64.then(|| sha256(&fallback_bytes));

        {
            let esp_view = cached.sector_partition(esp_first, ESP_SECTORS).unwrap();
            let mut fat = Fat32::format(esp_view, "SYSTEM").unwrap();
            fat.mkdir("/EFI").unwrap();
            fat.mkdir("/EFI/Microsoft").unwrap();
            fat.mkdir("/EFI/Microsoft/Boot").unwrap();
            fat.create_file("/EFI/Microsoft/Boot/bootmgfw.efi").unwrap();
            fat.write_at("/EFI/Microsoft/Boot/bootmgfw.efi", 0, &bootmgfw_bytes)
                .unwrap();
            if include_fallback_bootx64 {
                fat.mkdir("/EFI/BOOT").unwrap();
                fat.create_file("/EFI/BOOT/BOOTX64.EFI").unwrap();
                fat.write_at("/EFI/BOOT/BOOTX64.EFI", 0, &fallback_bytes)
                    .unwrap();
            }
            fat.sync().unwrap();
        }
        cached.flush_all().unwrap();
        let raw_back = cached_into_memory(cached, total_sectors);
        (raw_back, win_sha, bootmgfw_sha, fallback_sha)
    }

    fn cached_into_memory(
        cached: CachedTargetDisk<MemoryTargetDisk>,
        total_sectors: u64,
    ) -> MemoryTargetDisk {
        let mut out = MemoryTargetDisk::new(total_sectors);
        let mut sec = [0u8; SECTOR_BYTES];
        for lba in 0..total_sectors {
            cached.read_sector(lba, &mut sec).unwrap();
            let off = (lba as usize) * SECTOR_BYTES;
            out.bytes[off..off + SECTOR_BYTES].copy_from_slice(&sec);
        }
        out
    }

    #[test]
    fn dualboot_preserves_windows_partition_and_shared_esp_bootloaders_sha256() {
        let (raw_disk, expected_win_sha, expected_bootmgfw_sha, expected_fallback_sha) =
            build_mock_windows_disk(true);
        let mut disk = CachedTargetDisk::new(raw_disk);
        let mut src = MockLiveSource::sample();
        let mut log = VecSink(Vec::new());
        let plan = InstallPlan {
            install_mode: String::from("dualboot"),
            hostname: String::from("dual-pc"),
            username: String::from("joe"),
            vault_passphrase: String::from("DualBootPass2026!"),
            ..InstallPlan::default()
        };

        let report = install_rusticos_with_plan(&mut disk, &mut src, &plan, &mut log).unwrap();
        assert_eq!(report.layout.esp_first_lba, 2048);
        assert_eq!(report.layout.rootfs_first_lba, 329_728);

        // Verify Windows partition SHA-256 is 100% BIT-FOR-BIT IDENTICAL!
        let mut win_bytes = Vec::with_capacity(196_608 * SECTOR_BYTES);
        let mut sec = [0u8; SECTOR_BYTES];
        for lba in 133_120..=329_727 {
            disk.read_sector(lba, &mut sec).unwrap();
            win_bytes.extend_from_slice(&sec);
        }
        assert_eq!(sha256(&win_bytes), expected_win_sha);

        // Verify shared ESP kept BOTH Windows Boot Manager AND existing /EFI/BOOT/BOOTX64.EFI intact!
        let esp_view = disk.sector_partition(2048, ESP_SECTORS).unwrap();
        let fat = Fat32::mount(esp_view).unwrap();
        let mut bm = vec![0u8; 4096];
        assert_eq!(
            fat.read_at("/EFI/Microsoft/Boot/bootmgfw.efi", 0, &mut bm)
                .unwrap(),
            4096
        );
        assert_eq!(sha256(&bm), expected_bootmgfw_sha);

        let mut fb = vec![0u8; 3072];
        assert_eq!(
            fat.read_at("/EFI/BOOT/BOOTX64.EFI", 0, &mut fb).unwrap(),
            3072
        );
        assert_eq!(sha256(&fb), expected_fallback_sha.unwrap());

        // Verify RusticOS EFI binary and chainload-aware Limine config exist!
        assert_eq!(fat.stat("/EFI/RusticOS/BOOTX64.EFI").unwrap().size, 2048);
        let limine_sz = fat.stat("/boot/limine/limine.conf").unwrap().size as usize;
        let mut limine_buf = vec![0u8; limine_sz];
        fat.read_at("/boot/limine/limine.conf", 0, &mut limine_buf)
            .unwrap();
        let limine_txt = core::str::from_utf8(&limine_buf).unwrap();
        assert!(limine_txt.contains("/RusticOS Slot A"));
        assert!(limine_txt.contains("/Windows Boot Manager"));
        assert!(limine_txt.contains("/EFI/Microsoft/Boot/bootmgfw.efi"));

        // Verify RusticFS rootfs marker recorded install_mode=dualboot.
        let rfs_view = disk
            .block_partition(report.layout.rootfs_first_lba, report.layout.rootfs_blocks)
            .unwrap();
        let rfs = RusticFs::mount(rfs_view).unwrap();
        let st = rfs.stat("/etc/sys/installed.txt").unwrap();
        let mut m = vec![0u8; st.size as usize];
        rfs.read_at("/etc/sys/installed.txt", 0, &mut m).unwrap();
        assert!(
            core::str::from_utf8(&m)
                .unwrap()
                .contains("install_mode=dualboot")
        );
    }

    #[test]
    fn dualboot_populates_fallback_efi_when_absent_without_touching_windows() {
        let (raw_disk, expected_win_sha, expected_bootmgfw_sha, _) = build_mock_windows_disk(false);
        let mut disk = CachedTargetDisk::new(raw_disk);
        let mut src = MockLiveSource::sample();
        let mut log = VecSink(Vec::new());
        let plan = InstallPlan {
            install_mode: String::from("dualboot"),
            vault_passphrase: String::from("DualBootPass2026!"),
            ..InstallPlan::default()
        };

        let _ = install_rusticos_with_plan(&mut disk, &mut src, &plan, &mut log).unwrap();

        let esp_view = disk.sector_partition(2048, ESP_SECTORS).unwrap();
        let fat = Fat32::mount(esp_view).unwrap();
        assert_eq!(fat.stat("/EFI/BOOT/BOOTX64.EFI").unwrap().size, 2048);
        assert_eq!(fat.stat("/EFI/RusticOS/BOOTX64.EFI").unwrap().size, 2048);
        let mut bm = vec![0u8; 4096];
        fat.read_at("/EFI/Microsoft/Boot/bootmgfw.efi", 0, &mut bm)
            .unwrap();
        assert_eq!(sha256(&bm), expected_bootmgfw_sha);

        let mut win_bytes = Vec::with_capacity(196_608 * SECTOR_BYTES);
        let mut sec = [0u8; SECTOR_BYTES];
        for lba in 133_120..=329_727 {
            disk.read_sector(lba, &mut sec).unwrap();
            win_bytes.extend_from_slice(&sec);
        }
        assert_eq!(sha256(&win_bytes), expected_win_sha);
    }

    #[test]
    fn dualboot_rejects_full_disk_without_modifying_a_single_byte() {
        let total_sectors = 266_240u64; // 130 MiB completely occupied
        let parts = [
            GptPartitionSpec {
                type_guid: EFI_SYSTEM_TYPE_GUID,
                unique_guid: *b"FULL_ESP_0000001",
                first_lba: 2048,
                last_lba: 133_119,
                name: "EFI",
            },
            GptPartitionSpec {
                type_guid: MS_BASIC_DATA_TYPE_GUID,
                unique_guid: *b"FULL_WIN_0000002",
                first_lba: 133_120,
                last_lba: 266_200,
                name: "Full Windows",
            },
        ];
        let meta = build_gpt_metadata(total_sectors, *b"FULL_DISK_GUID01", &parts).unwrap();
        let mut disk = CachedTargetDisk::new(MemoryTargetDisk::new(total_sectors));
        disk.write_sector(0, &meta.protective_mbr).unwrap();
        disk.write_sector(1, &meta.primary_header).unwrap();
        for (idx, sec) in meta
            .entries
            .as_chunks::<SECTOR_BYTES>()
            .0
            .iter()
            .enumerate()
        {
            disk.write_sector(2 + idx as u64, sec).unwrap();
            disk.write_sector(meta.backup_entries_lba + idx as u64, sec)
                .unwrap();
        }
        disk.write_sector(meta.backup_header_lba, &meta.backup_header)
            .unwrap();
        disk.flush_all().unwrap();

        let mut src = MockLiveSource::sample();
        let mut log = VecSink(Vec::new());
        let plan = InstallPlan {
            install_mode: String::from("dualboot"),
            vault_passphrase: String::from("DualBootPass2026!"),
            ..InstallPlan::default()
        };
        assert_eq!(
            install_rusticos_with_plan(&mut disk, &mut src, &plan, &mut log),
            Err(InstallError::DualBootNoFreeSpace)
        );
        // Empty password is rejected before even inspecting free space.
        let empty_plan = InstallPlan {
            install_mode: String::from("dualboot"),
            ..InstallPlan::default()
        };
        assert_eq!(
            install_rusticos_with_plan(&mut disk, &mut src, &empty_plan, &mut log),
            Err(InstallError::PasswordRequired)
        );
    }
}
