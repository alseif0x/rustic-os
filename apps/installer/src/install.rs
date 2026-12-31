// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` UEFI GPT + FAT32 EFI + RusticFS bare-metal/VM installer engine.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_crypto::{ShadowEntry, encode_shadow_file};
use rustic_fat32::Fat32;
use rustic_rusticfs::{
    BlockDevice, DEFAULT_PASSPHRASE_ROUNDS, EncryptedBlockDevice, MemoryBlockDevice, RusticFs,
    derive_passphrase_key, derive_vault_salt,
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
/// 1 GiB rootfs ceiling (`O(1)` RusticFS format, plenty of headroom for `/bin`, `/var/pkg` Driver-Domain, and `/home`).
pub const MAX_ROOTFS_SECTORS: u64 = 2_097_152;
pub const MIN_DISK_SECTORS: u64 = ROOTFS_START_LBA + MIN_ROOTFS_SECTORS + GPT_ARRAY_SECTORS + 1;
/// Streaming copy buffer size (256 KiB = 4 × 64 KiB RusticFS extents) so 24 MiB+ Driver-Domain
/// images install cleanly even on low-RAM VMs without giant heap allocations.
pub const COPY_CHUNK_BYTES: usize = 256 * 1024;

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

/// Default encrypted `/var/vault.rfsenc` container size (96 × 4 KiB = 384 KiB), matching `crates/vfs/src/vault.rs`.
pub const VAULT_PHYS_BLOCKS: usize = 96;

/// Complete user configuration chosen in the graphical wizard (or defaults for CLI `install-os`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallPlan {
    pub disk_driver: String,
    pub install_mode: String,
    pub lang: String,
    pub keymap: String,
    pub theme: String,
    pub timezone: String,
    pub tz_offset_min: i32,
    pub net_profile: String,
    pub net_mode: String,
    pub static_ip: String,
    pub static_netmask: String,
    pub static_gateway: String,
    pub static_dns: String,
    pub hostname: String,
    pub username: String,
    pub profile: String,
    pub apps: Vec<String>,
    pub ai_policy: String,
    pub vault_passphrase: String,
}

impl Default for InstallPlan {
    fn default() -> Self {
        Self {
            disk_driver: String::from("auto"),
            install_mode: String::from("erase"),
            lang: String::from("en"),
            keymap: String::from("us"),
            theme: String::from("dark"),
            timezone: String::from("UTC"),
            tz_offset_min: 0,
            net_profile: String::from("public_dhcp"),
            net_mode: String::from("dhcp"),
            static_ip: String::new(),
            static_netmask: String::new(),
            static_gateway: String::new(),
            static_dns: String::new(),
            hostname: String::from("rustic-pc"),
            username: String::from("user"),
            profile: String::from("full"),
            apps: Vec::new(),
            ai_policy: String::from("confirm"),
            vault_passphrase: String::new(),
        }
    }
}

fn sanitize_ident(raw: &str, fallback: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') {
            out.push(ch);
            if out.len() >= 32 {
                break;
            }
        }
    }
    if out.is_empty() {
        String::from(fallback)
    } else {
        out
    }
}

fn sanitize_tz(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '/' | '_' | '-' | '+') {
            out.push(ch);
            if out.len() >= 48 {
                break;
            }
        }
    }
    if out.is_empty() {
        String::from("UTC")
    } else {
        out
    }
}

fn sanitize_ipv4(raw: &str) -> String {
    let trimmed = raw.trim();
    let mut parts = trimmed.split('.');
    for _ in 0..4 {
        let Some(p) = parts.next() else {
            return String::new();
        };
        if p.is_empty() || p.len() > 3 || p.parse::<u8>().is_err() {
            return String::new();
        }
    }
    if parts.next().is_some() {
        return String::new();
    }
    String::from(trimmed)
}

impl InstallPlan {
    /// Parses line-oriented `key=value` configuration generated by `/bin/install-gui.elf`.
    pub fn parse(raw: &str) -> Self {
        let mut plan = Self::default();
        for line in raw.lines() {
            let line_no_cr = line.trim_end_matches('\r');
            let Some((k, raw_v)) = line_no_cr.split_once('=') else {
                continue;
            };
            let key = k.trim();
            if key == "vault_pass" {
                if raw_v.len() <= 256 && !raw_v.contains('\0') {
                    plan.vault_passphrase = String::from(raw_v);
                }
                continue;
            }
            let v = raw_v.trim();
            match key {
                "disk_driver" if matches!(v, "auto" | "ahci" | "nvme" | "virtio") => {
                    plan.disk_driver = String::from(v);
                }
                "install_mode" if matches!(v, "erase" | "dualboot") => {
                    plan.install_mode = String::from(v);
                }
                "lang" if matches!(v, "es" | "en") => {
                    plan.lang = String::from(v);
                }
                "keymap" if matches!(v, "es" | "us") => {
                    plan.keymap = String::from(v);
                }
                "theme" if matches!(v, "dark" | "light") => {
                    plan.theme = String::from(v);
                }
                "timezone" => {
                    plan.timezone = sanitize_tz(v);
                }
                "tz_offset_min" => {
                    if let Ok(mins) = v.parse::<i32>() {
                        plan.tz_offset_min = mins.clamp(-720, 840);
                    }
                }
                "net_profile" if matches!(v, "public_dhcp" | "offline") => {
                    plan.net_profile = String::from(v);
                }
                "net_mode" if matches!(v, "dhcp" | "static") => {
                    plan.net_mode = String::from(v);
                }
                "static_ip" => {
                    plan.static_ip = sanitize_ipv4(v);
                }
                "static_netmask" => {
                    plan.static_netmask = sanitize_ipv4(v);
                }
                "static_gateway" => {
                    plan.static_gateway = sanitize_ipv4(v);
                }
                "static_dns" => {
                    plan.static_dns = sanitize_ipv4(v);
                }
                "hostname" => {
                    plan.hostname = sanitize_ident(v, "rustic-pc");
                }
                "username" => {
                    plan.username = sanitize_ident(v, "user");
                }
                "profile" if matches!(v, "full" | "minimal" | "custom") => {
                    plan.profile = String::from(v);
                }
                "apps" => {
                    plan.apps = v
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .collect();
                }
                "ai_policy" if matches!(v, "confirm" | "readonly" | "off") => {
                    plan.ai_policy = String::from(v);
                }
                _ => {}
            }
        }
        plan
    }

    /// Serializes the plan for in-RAM transfer via `sys.install_start`, sanitizing
    /// identifiers and stripping CR/LF/NUL so untrusted input cannot inject plan keys.
    pub fn encode(&self) -> String {
        let apps_csv: Vec<String> = self
            .apps
            .iter()
            .map(|a| sanitize_ident(a, ""))
            .filter(|a| !a.is_empty())
            .collect();
        let clean_pass: String = self
            .vault_passphrase
            .chars()
            .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
            .take(256)
            .collect();
        format!(
            "disk_driver={}\n\
             install_mode={}\n\
             lang={}\n\
             keymap={}\n\
             theme={}\n\
             timezone={}\n\
             tz_offset_min={}\n\
             net_profile={}\n\
             net_mode={}\n\
             static_ip={}\n\
             static_netmask={}\n\
             static_gateway={}\n\
             static_dns={}\n\
             hostname={}\n\
             username={}\n\
             profile={}\n\
             apps={}\n\
             ai_policy={}\n\
             vault_pass={}\n",
            sanitize_ident(&self.disk_driver, "auto"),
            if self.install_mode == "dualboot" {
                "dualboot"
            } else {
                "erase"
            },
            if self.lang == "es" { "es" } else { "en" },
            if self.keymap == "es" { "es" } else { "us" },
            if self.theme == "light" {
                "light"
            } else {
                "dark"
            },
            sanitize_tz(&self.timezone),
            self.tz_offset_min.clamp(-720, 840),
            if self.net_profile == "offline" {
                "offline"
            } else {
                "public_dhcp"
            },
            if self.net_mode == "static" {
                "static"
            } else {
                "dhcp"
            },
            sanitize_ipv4(&self.static_ip),
            sanitize_ipv4(&self.static_netmask),
            sanitize_ipv4(&self.static_gateway),
            sanitize_ipv4(&self.static_dns),
            sanitize_ident(&self.hostname, "rustic-pc"),
            sanitize_ident(&self.username, "user"),
            match self.profile.as_str() {
                "minimal" => "minimal",
                "custom" => "custom",
                _ => "full",
            },
            apps_csv.join(","),
            match self.ai_policy.as_str() {
                "readonly" => "readonly",
                "off" => "off",
                _ => "confirm",
            },
            clean_pass,
        )
    }

    /// Returns whether the install plan carries a non-empty, non-whitespace password
    /// suitable for initializing `/etc/shadow.cfg` and ChaCha20-Poly1305 `/vault`.
    pub fn has_valid_password(&self) -> bool {
        !self.vault_passphrase.trim().is_empty()
    }

    /// Returns whether a `/bin/<name>` binary should be copied into the installed system.
    pub fn should_install_bin(&self, filename: &str) -> bool {
        if filename == "install-gui.elf" {
            return false;
        }
        // Core desktop, App-Domain runtime, compatibility, and diagnostics binaries are
        // always installed so the SSD matches the Live ISO (including `/bin/app-vm-srv.elf`,
        // `/bin/linux-run.elf`, and `/bin/sshd.elf`).
        if matches!(
            filename,
            "desktop-term.elf"
                | "files.elf"
                | "settings.elf"
                | "installer.elf"
                | "login-gui.elf"
                | "store.elf"
                | "editor-gui.elf"
                | "viewer.elf"
                | "launcher.elf"
                | "sshd.elf"
                | "app-vm-srv.elf"
                | "linux-run.elf"
                | "rbus-inspector.elf"
                | "rcc.elf"
                | "demo3d.elf"
                | "std-smoke.elf"
                | "hwdiag.elf"
                | "sysmon.elf"
        ) {
            return true;
        }
        // Full installs copy all remaining Live ISO binaries (including `approvals.elf`,
        // `assistant.elf`, `browser-tab.elf`, `edit.elf`, `wasm-run.elf`), even when the
        // GUI wizard passes an explicit component list in `self.apps`.
        if self.profile == "full" {
            return true;
        }
        if self.profile == "minimal" && self.apps.is_empty() {
            return false;
        }
        let stem = filename.strip_suffix(".elf").unwrap_or(filename);
        self.apps.iter().any(|selected| selected == stem)
    }
}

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
    PasswordRequired,
    MissingBootPayload(&'static str),
    SourceRead,
    GptWrite,
    EspFormat,
    RootFormat,
    CopyFailed,
    VerifyFailed(&'static str),
    DualBootNoGpt,
    DualBootNoFreeSpace,
    DualBootEspMount,
}

/// Abstract read-only source of the Live OS tree (VFS in guest, mock map in host tests).
pub trait LiveSource {
    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, InstallError>;
    fn readdir(&mut self, path: &str) -> Result<Vec<LiveEntry>, InstallError>;
    fn exists(&mut self, path: &str) -> bool;
    /// Returns file size in bytes without buffering the full payload when supported.
    fn file_size(&mut self, path: &str) -> Result<u64, InstallError> {
        Ok(self.read_file(path)?.len() as u64)
    }
    /// Reads up to `buf.len()` bytes starting at `offset` from `path` (`0` at EOF).
    fn read_file_chunk(
        &mut self,
        path: &str,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, InstallError> {
        if buf.is_empty() {
            return Ok(0);
        }
        let bytes = self.read_file(path)?;
        let start = usize::try_from(offset).unwrap_or(bytes.len());
        if start >= bytes.len() {
            return Ok(0);
        }
        let n = (bytes.len() - start).min(buf.len());
        buf[..n].copy_from_slice(&bytes[start..start + n]);
        Ok(n)
    }
    fn report_progress(&mut self, _percent: u64, _line: &str) {}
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
    pub vault_initialized: bool,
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
    source.report_progress(32, "[3/5] Reading UEFI bootloader & kernel payloads...");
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

    source.report_progress(36, "[3/5] Formatting 64 MiB FAT32 EFI System Partition...");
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
    source.report_progress(40, "[3/5] Writing /EFI/BOOT/BOOTX64.EFI (Limine UEFI)...");
    fat_write_new(&mut fat, "/EFI/BOOT/BOOTX64.EFI", &bootx64)?;
    esp_files += 1;
    fat_write_new(&mut fat, "/limine.conf", &limine_conf)?;
    esp_files += 1;
    source.report_progress(45, "[3/5] Writing /boot/slot-a/kernel.elf...");
    fat_write_new(&mut fat, "/boot/slot-a/kernel.elf", &kernel)?;
    esp_files += 1;
    source.report_progress(51, "[3/5] Writing /boot/slot-b/kernel.elf...");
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

    source.report_progress(55, "[3/5] Flushing FAT32 EFI System Partition to disk...");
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

struct CopyProgress {
    total_bytes: u64,
    copied_bytes: u64,
    last_reported_pct: u64,
}

impl CopyProgress {
    fn pct(&self) -> u64 {
        if self.total_bytes == 0 {
            return 85;
        }
        let span = 25u64; // maps rootfs file copy smoothly across 60%..=85%
        let scaled = ((u128::from(self.copied_bytes.min(self.total_bytes)) * u128::from(span))
            / u128::from(self.total_bytes)) as u64;
        60 + scaled.min(span)
    }

    fn emit<S: LiveSource>(&mut self, source: &mut S, path: &str, force: bool) {
        let pct = self.pct();
        if force || pct > self.last_reported_pct {
            self.last_reported_pct = pct.max(self.last_reported_pct);
            let done_mib = self.copied_bytes / (1024 * 1024);
            let total_mib = self.total_bytes.div_ceil(1024 * 1024).max(1);
            let msg = format!("[4/5] Copying {path} ({done_mib}/{total_mib} MiB)...");
            source.report_progress(self.last_reported_pct, &msg);
        }
    }
}

fn should_skip_live_entry(
    dir_path: &str,
    entry: &LiveEntry,
    child_path: &str,
    plan: &InstallPlan,
) -> bool {
    if entry.name == "." || entry.name == ".." {
        return true;
    }
    if child_path == "/etc/sys/live.txt"
        || child_path == "/etc/sys/autostart.cfg"
        || child_path == "/etc/settings.cfg"
        || child_path == "/etc/shadow.cfg"
    {
        return true;
    }
    dir_path == "/bin" && entry.kind == LiveKind::File && !plan.should_install_bin(&entry.name)
}

fn measure_dir_bytes<S: LiveSource>(source: &mut S, plan: &InstallPlan, dir_path: &str) -> u64 {
    if !source.exists(dir_path) {
        return 0;
    }
    let Ok(entries) = source.readdir(dir_path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries {
        let child_path = format!("{dir_path}/{}", entry.name);
        if should_skip_live_entry(dir_path, &entry, &child_path, plan) {
            continue;
        }
        match entry.kind {
            LiveKind::Directory => {
                total = total.saturating_add(measure_dir_bytes(source, plan, &child_path));
            }
            LiveKind::File => {
                if let Ok(sz) = source.file_size(&child_path) {
                    total = total.saturating_add(sz);
                }
            }
        }
    }
    total
}

fn rfs_copy_file_streaming<D: rustic_rusticfs::BlockDevice, S: LiveSource>(
    rfs: &mut RusticFs<D>,
    source: &mut S,
    path: &str,
    tick: &mut u64,
    buf: &mut [u8],
    prog: &mut CopyProgress,
) -> Result<(), InstallError> {
    if rfs.stat(path).is_err() {
        *tick += 1;
        rfs.create_file(path, *tick)
            .map_err(|_| InstallError::CopyFailed)?;
    }
    prog.emit(source, path, true);
    let mut offset = 0u64;
    let mut since_progress = 0u64;
    loop {
        let n = source.read_file_chunk(path, offset, buf)?;
        if n == 0 {
            break;
        }
        *tick += 1;
        rfs.write_at(path, offset, &buf[..n], *tick)
            .map_err(|_| InstallError::CopyFailed)?;
        offset = offset.saturating_add(n as u64);
        prog.copied_bytes = prog.copied_bytes.saturating_add(n as u64);
        since_progress = since_progress.saturating_add(n as u64);
        // Emit intermediate updates every 1 MiB for large Driver-Domain/kernel bundles.
        if since_progress >= 1024 * 1024 {
            since_progress = 0;
            prog.emit(source, path, true);
        }
    }
    prog.emit(source, path, false);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn copy_dir_recursive<D: rustic_rusticfs::BlockDevice, S: LiveSource>(
    rfs: &mut RusticFs<D>,
    source: &mut S,
    plan: &InstallPlan,
    dir_path: &str,
    tick: &mut u64,
    copied_files: &mut usize,
    buf: &mut [u8],
    prog: &mut CopyProgress,
) -> Result<(), InstallError> {
    if !source.exists(dir_path) {
        return Ok(());
    }
    rfs_ensure_dir(rfs, dir_path, tick)?;
    let entries = source
        .readdir(dir_path)
        .map_err(|_| InstallError::SourceRead)?;
    for entry in entries {
        let child_path = format!("{dir_path}/{}", entry.name);
        if should_skip_live_entry(dir_path, &entry, &child_path, plan) {
            continue;
        }
        match entry.kind {
            LiveKind::Directory => {
                copy_dir_recursive(
                    rfs,
                    source,
                    plan,
                    &child_path,
                    tick,
                    copied_files,
                    buf,
                    prog,
                )?;
            }
            LiveKind::File => {
                rfs_copy_file_streaming(rfs, source, &child_path, tick, buf, prog)?;
                *copied_files += 1;
            }
        }
    }
    Ok(())
}

fn generate_installer_entropy(domain: &[u8], context: &str) -> [u8; 32] {
    let mut hw = [0u8; 32];
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    rustic_sdk::runtime::getrandom(&mut hw);
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    rustic_sdk::entropy::getrandom(&mut hw);

    let mut material = Vec::with_capacity(48 + domain.len() + context.len());
    material.extend_from_slice(domain);
    material.push(0);
    material.extend_from_slice(&hw);
    material.extend_from_slice(context.as_bytes());
    rustic_crypto::sha256(&material)
}

fn build_encrypted_vault_image(passphrase: &str, hostname: &str) -> Result<Vec<u8>, InstallError> {
    let mem = MemoryBlockDevice::new(VAULT_PHYS_BLOCKS);
    let seed = generate_installer_entropy(b"RVLT0002", hostname);
    let salt = derive_vault_salt(&seed);
    let master_key = derive_passphrase_key(passphrase, &salt, DEFAULT_PASSPHRASE_ROUNDS);
    let enc = EncryptedBlockDevice::format(mem, &master_key, salt)
        .map_err(|_| InstallError::CopyFailed)?;
    let logical_blocks = enc.block_count();
    let mut fs = RusticFs::format(enc, logical_blocks).map_err(|_| InstallError::CopyFailed)?;
    fs.sync().map_err(|_| InstallError::CopyFailed)?;
    Ok(fs.device().inner().to_bytes())
}

pub(crate) fn format_and_populate_rootfs<T: RawBlockTarget, S: LiveSource>(
    disk: &CachedTargetDisk<T>,
    layout: &DiskLayout,
    source: &mut S,
    plan: &InstallPlan,
) -> Result<(usize, bool), InstallError> {
    let root_view = disk
        .block_partition(layout.rootfs_first_lba, layout.rootfs_blocks)
        .map_err(|_| InstallError::RootFormat)?;
    let mut rfs =
        RusticFs::format(root_view, layout.rootfs_blocks).map_err(|_| InstallError::RootFormat)?;

    let mut tick = 10u64;
    let mut copied_files = 0usize;
    for dir in ["/etc", "/etc/sys", "/etc/net", "/var", "/home"] {
        rfs_ensure_dir(&mut rfs, dir, &mut tick)?;
    }

    let copy_roots = ["/bin", "/lib", "/etc", "/work", "/var/pkg"];
    let total_bytes: u64 = copy_roots
        .iter()
        .map(|top| measure_dir_bytes(source, plan, top))
        .sum();
    let mut prog = CopyProgress {
        total_bytes,
        copied_bytes: 0,
        last_reported_pct: 60,
    };
    let mut copy_buf = vec![0u8; COPY_CHUNK_BYTES];
    for top in copy_roots {
        copy_dir_recursive(
            &mut rfs,
            source,
            plan,
            top,
            &mut tick,
            &mut copied_files,
            &mut copy_buf,
            &mut prog,
        )?;
    }
    drop(copy_buf);

    let user_home = format!("/home/{}", plan.username);
    let user_downloads = format!("{user_home}/Downloads");
    rfs_ensure_dir(&mut rfs, &user_home, &mut tick)?;
    rfs_ensure_dir(&mut rfs, &user_downloads, &mut tick)?;
    let home_readme = if plan.lang == "es" {
        format!(
            "Bienvenido a RusticOS, {}!\n\
             Equipo: {}\n\
             Directorio personal: {}\n\
             Descargas: {}\n\
             Boveda cifrada: /vault (ChaCha20-Poly1305)\n",
            plan.username, plan.hostname, user_home, user_downloads
        )
    } else {
        format!(
            "Welcome to RusticOS, {}!\n\
             Hostname: {}\n\
             Home directory: {}\n\
             Downloads: {}\n\
             Encrypted vault: /vault (ChaCha20-Poly1305)\n",
            plan.username, plan.hostname, user_home, user_downloads
        )
    };
    let readme_path = format!("{user_home}/README.txt");
    rfs_write_file(&mut rfs, &readme_path, home_readme.as_bytes(), &mut tick)?;
    copied_files += 1;

    let settings_cfg = format!(
        "lang={}\n\
         keymap={}\n\
         theme={}\n\
         timezone={}\n\
         tz_offset_min={}\n\
         ai_policy={}\n",
        plan.lang, plan.keymap, plan.theme, plan.timezone, plan.tz_offset_min, plan.ai_policy,
    );
    rfs_write_file(
        &mut rfs,
        "/etc/settings.cfg",
        settings_cfg.as_bytes(),
        &mut tick,
    )?;
    copied_files += 1;

    let hostname_txt = format!("{}\n", plan.hostname);
    rfs_write_file(
        &mut rfs,
        "/etc/hostname",
        hostname_txt.as_bytes(),
        &mut tick,
    )?;
    copied_files += 1;

    let user_cfg = format!("username={}\nlang={}\n", plan.username, plan.lang);
    rfs_write_file(&mut rfs, "/etc/user.cfg", user_cfg.as_bytes(), &mut tick)?;
    copied_files += 1;

    let tz_txt = format!("{}\n", plan.timezone);
    rfs_write_file(&mut rfs, "/etc/timezone", tz_txt.as_bytes(), &mut tick)?;
    copied_files += 1;

    let https_public = if plan.net_profile == "public_dhcp" {
        1
    } else {
        0
    };
    let net_cfg = if plan.net_mode == "static"
        && !plan.static_ip.is_empty()
        && !plan.static_netmask.is_empty()
    {
        let gw = if plan.static_gateway.is_empty() {
            "0.0.0.0"
        } else {
            plan.static_gateway.as_str()
        };
        let dns = if plan.static_dns.is_empty() {
            "0.0.0.0"
        } else {
            plan.static_dns.as_str()
        };
        format!(
            "profile={}\n\
             mode=static\n\
             ip={}\n\
             netmask={}\n\
             gateway={}\n\
             dns={}\n\
             dns_mode=static\n\
             https_public={https_public}\n",
            plan.net_profile, plan.static_ip, plan.static_netmask, gw, dns
        )
    } else {
        format!(
            "profile={}\n\
             mode=dhcp\n\
             dns_mode=dhcp\n\
             https_public={https_public}\n",
            plan.net_profile
        )
    };
    rfs_write_file(
        &mut rfs,
        "/etc/net/config.cfg",
        net_cfg.as_bytes(),
        &mut tick,
    )?;
    copied_files += 1;

    if !plan.has_valid_password() {
        return Err(InstallError::PasswordRequired);
    }
    source.report_progress(
        87,
        "[4/5] Encrypting /vault (ChaCha20-Poly1305) & /etc/shadow.cfg...",
    );
    let vault_ciphertext = build_encrypted_vault_image(&plan.vault_passphrase, &plan.hostname)?;
    rfs_write_file(&mut rfs, "/var/vault.rfsenc", &vault_ciphertext, &mut tick)?;
    copied_files += 1;
    let vault_initialized = true;

    // Derive an independent per-account CSPRNG-salted HKDF-SHA256 hash for `/etc/shadow.cfg`
    // (never storing plaintext credentials anywhere on disk).
    let shadow_seed = generate_installer_entropy(b"RSHDW002", &plan.username);
    let entry = ShadowEntry::create(&plan.username, &plan.vault_passphrase, &shadow_seed)
        .ok_or(InstallError::CopyFailed)?;
    let shadow_cfg = encode_shadow_file(&[entry]);
    rfs_write_file(
        &mut rfs,
        "/etc/shadow.cfg",
        shadow_cfg.as_bytes(),
        &mut tick,
    )?;
    copied_files += 1;
    let shadow_initialized = true;

    let marker = format!(
        "installed=1\n\
         install_mode={}\n\
         esp_lba={}..{}\n\
         rootfs_lba={}..{}\n\
         disk_sectors={}\n\
         hostname={}\n\
         username={}\n\
         lang={}\n\
         keymap={}\n\
         theme={}\n\
         timezone={}\n\
         net_profile={}\n\
         ai_policy={}\n\
         vault_init={}\n",
        if plan.install_mode == "dualboot" {
            "dualboot"
        } else {
            "erase"
        },
        layout.esp_first_lba,
        layout.esp_last_lba,
        layout.rootfs_first_lba,
        layout.rootfs_last_lba,
        layout.total_sectors,
        plan.hostname,
        plan.username,
        plan.lang,
        plan.keymap,
        plan.theme,
        plan.timezone,
        plan.net_profile,
        plan.ai_policy,
        u8::from(vault_initialized),
    );
    rfs_write_file(
        &mut rfs,
        "/etc/sys/installed.txt",
        marker.as_bytes(),
        &mut tick,
    )?;
    copied_files += 1;

    let login_flag = u8::from(shadow_initialized);
    let autostart = if plan.lang == "es" {
        format!(
            "mode=installed\n\
             login={login_flag}\n\
             apps=terminal,files\n\
             notify=RusticOS listo en {} (GPT)\n",
            plan.hostname
        )
    } else {
        format!(
            "mode=installed\n\
             login={login_flag}\n\
             apps=terminal,files\n\
             notify=RusticOS ready on {} (GPT)\n",
            plan.hostname
        )
    };
    rfs_write_file(
        &mut rfs,
        "/etc/sys/autostart.cfg",
        autostart.as_bytes(),
        &mut tick,
    )?;
    copied_files += 1;

    source.report_progress(89, "[4/5] Syncing RusticFS root filesystem to disk...");
    rfs.sync().map_err(|_| InstallError::RootFormat)?;
    Ok((copied_files, vault_initialized))
}

fn verify_installed_disk<T: RawBlockTarget>(
    disk: &mut CachedTargetDisk<T>,
    layout: &DiskLayout,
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

/// Runs the full 5-stage RusticOS disk installation onto `target` from `source` with default plan.
pub fn install_rusticos<T: RawBlockTarget, S: LiveSource, P: ProgressSink>(
    target: &mut CachedTargetDisk<T>,
    source: &mut S,
    progress: &mut P,
) -> Result<InstallReport, InstallError> {
    install_rusticos_with_plan(target, source, &InstallPlan::default(), progress)
}

/// Runs the full 5-stage RusticOS disk installation honoring an explicit [`InstallPlan`].
pub fn install_rusticos_with_plan<T: RawBlockTarget, S: LiveSource, P: ProgressSink>(
    target: &mut CachedTargetDisk<T>,
    source: &mut S,
    plan: &InstallPlan,
    progress: &mut P,
) -> Result<InstallReport, InstallError> {
    if !plan.has_valid_password() {
        return Err(InstallError::PasswordRequired);
    }
    if plan.install_mode == "dualboot" {
        return crate::dualboot::install_dualboot(target, source, plan, progress);
    }
    let total_sectors = target.total_sectors();
    let disk_mib = (total_sectors * SECTOR_BYTES as u64) / (1024 * 1024);
    let m1 = format!("[1/5] Target disk detected: {total_sectors} sectors ({disk_mib} MiB)");
    progress.log(&m1);
    source.report_progress(12, &m1);
    let layout = plan_disk_layout(total_sectors)?;
    let root_mib = (layout.rootfs_blocks * 4096) / (1024 * 1024);

    let m2 = format!(
        "[2/5] Writing UEFI GPT partition table (ESP 64 MiB @ LBA {}, RusticFS {} MiB @ LBA {})...",
        layout.esp_first_lba, root_mib, layout.rootfs_first_lba
    );
    progress.log(&m2);
    source.report_progress(22, &m2);
    let gpt_entries_crc32 = write_gpt_table(target, &layout)?;

    let m3 =
        "[3/5] Formatting 64 MiB FAT32 EFI System Partition & installing Limine + A/B kernels...";
    progress.log(m3);
    source.report_progress(30, m3);
    target.set_defer_device_flush(true);
    let esp_res = format_and_populate_esp(target, &layout, source);
    target.set_defer_device_flush(false);
    let (esp_files, kernel_bytes) = esp_res?;
    target.flush_all().map_err(|_| InstallError::EspFormat)?;

    let expect_bzimage = source.exists("/var/pkg/bzImage");
    let expect_initrd = source.exists("/var/pkg/initramfs.cpio.gz");
    let m4 = format!(
        "[4/5] Formatting RusticFS root ({root_mib} MiB), copying OS + Driver-Domain ({}/{}/{})...",
        plan.lang, plan.keymap, plan.timezone
    );
    progress.log(&m4);
    source.report_progress(58, &m4);
    target.set_defer_device_flush(true);
    let rootfs_res = format_and_populate_rootfs(target, &layout, source, plan);
    target.set_defer_device_flush(false);
    let (rootfs_files, vault_initialized) = rootfs_res?;
    target.flush_all().map_err(|_| InstallError::RootFormat)?;

    let m5 = "[5/5] Verifying GPT CRC32, FAT32 EFI volume, and RusticFS root mount...";
    progress.log(m5);
    source.report_progress(92, m5);
    verify_installed_disk(
        target,
        &layout,
        gpt_entries_crc32,
        expect_bzimage,
        expect_initrd,
    )?;
    source.report_progress(97, "[5/5] Disk verification passed — finalizing install...");

    let summary = format!(
        "RUSTIC INSTALL ok=1 disk_sectors={total_sectors} esp_files={esp_files} rootfs_files={rootfs_files} kernel_bytes={kernel_bytes} vault_init={} gpt_crc=0x{gpt_entries_crc32:08x}",
        u8::from(vault_initialized)
    );
    progress.log(&summary);
    source.report_progress(100, &summary);
    Ok(InstallReport {
        layout,
        gpt_entries_crc32,
        esp_files,
        rootfs_files,
        kernel_bytes,
        vault_initialized,
    })
}

#[cfg(test)]
#[path = "install_tests.rs"]
mod tests;
