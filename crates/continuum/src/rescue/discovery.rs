// SPDX-License-Identifier: Apache-2.0
//! Strictly read-only disk discovery, cryptographic disk-immutability proofs, unambiguous
//! target identification, and authorized encrypted volume unlock (`#282`).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_crypto::sha256;
use rustic_rusticfs::format::SUPER_MAGIC;
use rustic_rusticfs::{
    BLOCK_SIZE, BlockDevice, DEFAULT_PASSPHRASE_ROUNDS, EncryptedBlockDevice, Error as FsError,
    FileKind, RusticFs, TreePath, TreeRef, derive_passphrase_key,
};

use super::{MountMode, RESCUE_SCHEMA_VERSION, RescueError};

/// Wrapper implementing [`BlockDevice`] strictly read-only over `&D`.
///
/// Any `write_block` or `discard` call fails immediately with [`FsError::ReadOnly`],
/// guaranteeing at the type and I/O boundary that read-only discovery and export NEVER modify
/// the source installation.
#[derive(Clone, Copy, Debug)]
pub struct ReadOnlyBlockDevice<'a, D: BlockDevice> {
    inner: &'a D,
}

impl<'a, D: BlockDevice> ReadOnlyBlockDevice<'a, D> {
    pub const fn new(inner: &'a D) -> Self {
        Self { inner }
    }

    pub const fn inner(&self) -> &'a D {
        self.inner
    }
}

impl<D: BlockDevice> BlockDevice for ReadOnlyBlockDevice<'_, D> {
    fn block_count(&self) -> u64 {
        self.inner.block_count()
    }

    fn read_block(&self, block: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), FsError> {
        self.inner.read_block(block, out)
    }

    fn write_block(&mut self, _block: u64, _data: &[u8; BLOCK_SIZE]) -> Result<(), FsError> {
        Err(FsError::ReadOnly)
    }

    fn flush(&mut self) -> Result<(), FsError> {
        Ok(())
    }

    fn discard(&mut self, _start_block: u64, _block_count: u64) -> Result<(), FsError> {
        Err(FsError::ReadOnly)
    }
}

/// Detected filesystem classification on a discovered disk or partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FilesystemKind {
    RusticFs,
    RusticFsEncrypted,
    Fat32Efi,
    Ext4,
    Ntfs,
    Unknown,
}

impl FilesystemKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RusticFs => "rusticfs",
            Self::RusticFsEncrypted => "rusticfs_encrypted",
            Self::Fat32Efi => "fat32_efi",
            Self::Ext4 => "ext4",
            Self::Ntfs => "ntfs",
            Self::Unknown => "unknown",
        }
    }
}

/// Non-RusticOS or sibling UEFI boot entry discovered on the target system.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DualBootEntry {
    pub entry_id: String,
    pub label: String,
    pub loader_path: String,
    pub is_rusticos: bool,
}

/// Inventory entry representing one candidate disk/partition discovered during rescue scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskInventoryEntry {
    pub disk_id: String,
    pub partition_uuid: String,
    pub label: String,
    pub filesystem: FilesystemKind,
    pub encrypted: bool,
    pub bootable_rusticos: bool,
    pub installation_id: Option<String>,
    pub disk_digest: [u8; 32],
    pub dual_boot_entries: Vec<DualBootEntry>,
}

/// Complete read-only inspection report over a real [`BlockDevice`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskProbeReport {
    pub schema_version: String,
    pub disk_id: String,
    pub partition_uuid: String,
    pub mount_mode: MountMode,
    pub filesystem: FilesystemKind,
    pub encrypted: bool,
    pub rusticos_detected: bool,
    pub bootable: bool,
    pub boot_issue_detail: Option<String>,
    pub pre_inspection_disk_digest: [u8; 32],
    pub post_inspection_disk_digest: [u8; 32],
    pub disk_byte_unchanged: bool,
    pub dual_boot_entries: Vec<DualBootEntry>,
    pub user_document_count: usize,
}

/// Unambiguously resolved RusticOS installation ready for read-only export or explicit repair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallationCandidate {
    pub disk_id: String,
    pub partition_uuid: String,
    pub installation_id: String,
    pub filesystem: FilesystemKind,
    pub encrypted: bool,
    pub disk_digest: [u8; 32],
    pub dual_boot_entries: Vec<DualBootEntry>,
}

/// Read-only mounted `RusticFS` backed by an authenticated [`EncryptedBlockDevice`].
pub type ReadOnlyEncryptedFs<'a, D> = RusticFs<EncryptedBlockDevice<ReadOnlyBlockDevice<'a, D>>>;

/// Summary of an authorized read-only unlock of an encrypted `RusticFS` volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnlockedVolumeInfo {
    pub disk_id: String,
    pub mount_mode: MountMode,
    pub authenticated: bool,
    pub logical_blocks: u64,
    pub pre_unlock_raw_digest: [u8; 32],
    pub post_unlock_raw_digest: [u8; 32],
    pub raw_disk_unchanged: bool,
}

/// Computes a deterministic SHA-256 digest over every 4 KiB physical block of `dev`.
pub fn compute_device_digest<D: BlockDevice>(dev: &D) -> Result<[u8; 32], RescueError> {
    let count = dev.block_count();
    let mut block_hashes = Vec::with_capacity((count as usize).saturating_mul(32));
    let mut buf = [0u8; BLOCK_SIZE];
    for lba in 0..count {
        dev.read_block(lba, &mut buf)?;
        block_hashes.extend_from_slice(&sha256(&buf));
    }
    Ok(sha256(&block_hashes))
}

/// Classifies the filesystem header on `dev` strictly read-only.
pub fn detect_filesystem_kind<D: BlockDevice>(dev: &D) -> Result<FilesystemKind, RescueError> {
    if dev.block_count() == 0 {
        return Ok(FilesystemKind::Unknown);
    }
    let mut blk0 = [0u8; BLOCK_SIZE];
    dev.read_block(0, &mut blk0)?;
    if EncryptedBlockDevice::<D>::is_encrypted_header(&blk0) {
        return Ok(FilesystemKind::RusticFsEncrypted);
    }
    if blk0[..8] == SUPER_MAGIC {
        return Ok(FilesystemKind::RusticFs);
    }
    if blk0.len() >= 11 && &blk0[3..11] == b"NTFS    " {
        return Ok(FilesystemKind::Ntfs);
    }
    if blk0.len() >= 1082 && blk0[1080] == 0x53 && blk0[1081] == 0xEF {
        return Ok(FilesystemKind::Ext4);
    }
    if blk0.len() >= 90 && &blk0[82..90] == b"FAT32   " {
        return Ok(FilesystemKind::Fat32Efi);
    }
    Ok(FilesystemKind::Unknown)
}

/// Inspects a real block device strictly in [`MountMode::ReadOnly`], recording pre- and
/// post-inspection SHA-256 disk digests to prove the source installation stays byte-unchanged.
pub fn inspect_block_device_readonly<D: BlockDevice>(
    disk_id: &str,
    partition_uuid: &str,
    dev: &D,
) -> Result<DiskProbeReport, RescueError> {
    let pre_digest = compute_device_digest(dev)?;
    let fs_kind = detect_filesystem_kind(dev)?;

    let mut rusticos_detected = false;
    let mut bootable = false;
    let boot_issue_detail;
    let mut dual_boot_entries = Vec::new();
    let mut user_document_count = 0usize;

    match fs_kind {
        FilesystemKind::RusticFs => {
            let ro = ReadOnlyBlockDevice::new(dev);
            let fs = RusticFs::mount(ro)?;
            rusticos_detected = true;
            let (is_bootable, issue) = check_rusticos_bootability(&fs);
            bootable = is_bootable;
            boot_issue_detail = issue;
            dual_boot_entries = read_dual_boot_entries(&fs);
            user_document_count = count_files_under(&fs, "/home");
        }
        FilesystemKind::RusticFsEncrypted => {
            rusticos_detected = true;
            bootable = false;
            boot_issue_detail = Some(
                "Encrypted RusticFS volume locked; provide passphrase to inspect contents read-only."
                    .to_string(),
            );
        }
        other => {
            boot_issue_detail = Some(format!(
                "Filesystem '{}' is not a RusticOS root installation.",
                other.as_str()
            ));
        }
    }

    let post_digest = compute_device_digest(dev)?;
    Ok(DiskProbeReport {
        schema_version: RESCUE_SCHEMA_VERSION.to_string(),
        disk_id: disk_id.to_string(),
        partition_uuid: partition_uuid.to_string(),
        mount_mode: MountMode::ReadOnly,
        filesystem: fs_kind,
        encrypted: fs_kind == FilesystemKind::RusticFsEncrypted,
        rusticos_detected,
        bootable,
        boot_issue_detail,
        pre_inspection_disk_digest: pre_digest,
        post_inspection_disk_digest: post_digest,
        disk_byte_unchanged: pre_digest == post_digest,
        dual_boot_entries,
        user_document_count,
    })
}

/// Authenticates and opens an encrypted `RusticFS` volume strictly in [`MountMode::ReadOnly`].
///
/// Refuses missing/empty passphrases (`UnavailableCredentials`) and wrong passphrases
/// (`AuthenticationFailed`) without ever bypassing existing encryption or mutating raw blocks.
pub fn unlock_encrypted_volume_readonly<'a, D: BlockDevice>(
    disk_id: &str,
    raw_dev: &'a D,
    passphrase: Option<&str>,
    passphrase_rounds: Option<u32>,
) -> Result<(ReadOnlyEncryptedFs<'a, D>, UnlockedVolumeInfo), RescueError> {
    let pre_digest = compute_device_digest(raw_dev)?;
    let mut blk0 = [0u8; BLOCK_SIZE];
    raw_dev.read_block(0, &mut blk0)?;
    if !EncryptedBlockDevice::<D>::is_encrypted_header(&blk0) {
        let kind = detect_filesystem_kind(raw_dev)?;
        return Err(RescueError::UnsupportedFilesystem {
            disk_id: disk_id.to_string(),
            filesystem: kind,
            next_steps: vec![
                "Verify the selected partition holds an RFSENC01 encrypted RusticFS volume."
                    .to_string(),
                "Use inspect_block_device_readonly to list detected filesystems first.".to_string(),
            ],
        });
    }

    let Some(pass) = passphrase.filter(|p| !p.is_empty()) else {
        return Err(RescueError::UnavailableCredentials {
            disk_id: disk_id.to_string(),
            next_steps: vec![
                "Enter the volume passphrase or recovery key; Rescue never bypasses disk encryption."
                    .to_string(),
                "If credentials are unavailable, leave the volume untouched and consult your backup recovery key."
                    .to_string(),
            ],
        });
    };

    let salt = EncryptedBlockDevice::<D>::read_header_salt(&blk0)?;
    let rounds = passphrase_rounds.unwrap_or(DEFAULT_PASSPHRASE_ROUNDS);
    let key = derive_passphrase_key(pass, &salt, rounds);
    let ro = ReadOnlyBlockDevice::new(raw_dev);
    let enc_dev =
        EncryptedBlockDevice::open(ro, &key).map_err(|_| RescueError::AuthenticationFailed {
            disk_id: disk_id.to_string(),
            next_steps: vec![
                "Passphrase verification failed (ChaCha20-Poly1305 header authentication rejected)."
                    .to_string(),
                "Check keyboard layout (US/ISO) and retry with the exact volume passphrase."
                    .to_string(),
            ],
        })?;
    let logical_blocks = enc_dev.block_count();
    let fs = RusticFs::mount(enc_dev)?;
    let post_digest = compute_device_digest(raw_dev)?;

    Ok((
        fs,
        UnlockedVolumeInfo {
            disk_id: disk_id.to_string(),
            mount_mode: MountMode::ReadOnly,
            authenticated: true,
            logical_blocks,
            pre_unlock_raw_digest: pre_digest,
            post_unlock_raw_digest: post_digest,
            raw_disk_unchanged: pre_digest == post_digest,
        },
    ))
}

/// Resolves a single unambiguous RusticOS target from `inventory`.
///
/// Fails closed with actionable next steps on:
/// - `AmbiguousDiskSelection`: multiple RusticOS volumes present with no explicit `explicit_disk_id`.
/// - `UnsupportedFilesystem`: selected disk is NTFS/ext4/unknown/non-RusticFS.
/// - `UnavailableCredentials`: selected disk is encrypted and `credentials_supplied == false`.
pub fn identify_target_installation(
    inventory: &[DiskInventoryEntry],
    explicit_disk_id: Option<&str>,
    credentials_supplied: bool,
) -> Result<InstallationCandidate, RescueError> {
    let selected = if let Some(wanted) = explicit_disk_id {
        inventory
            .iter()
            .find(|d| d.disk_id == wanted || d.partition_uuid == wanted)
            .ok_or_else(|| RescueError::TargetNotFound(wanted.to_string()))?
    } else {
        let rustic_candidates: Vec<&DiskInventoryEntry> = inventory
            .iter()
            .filter(|d| {
                matches!(
                    d.filesystem,
                    FilesystemKind::RusticFs | FilesystemKind::RusticFsEncrypted
                )
            })
            .collect();
        if rustic_candidates.len() > 1 {
            let ids: Vec<String> = rustic_candidates
                .iter()
                .map(|c| {
                    format!(
                        "{} (uuid={}, label={})",
                        c.disk_id, c.partition_uuid, c.label
                    )
                })
                .collect();
            return Err(RescueError::AmbiguousDiskSelection {
                candidates: ids,
                next_steps: vec![
                    "Multiple RusticOS installations detected; Rescue refuses to guess a target."
                        .to_string(),
                    "Select an explicit disk_id or partition_uuid before inspection or repair."
                        .to_string(),
                ],
            });
        }
        if let Some(only) = rustic_candidates.first() {
            *only
        } else if let Some(first_other) = inventory.first() {
            return Err(RescueError::UnsupportedFilesystem {
                disk_id: first_other.disk_id.clone(),
                filesystem: first_other.filesystem,
                next_steps: vec![
                    format!(
                        "Filesystem '{}' is unsupported for RusticOS repair.",
                        first_other.filesystem.as_str()
                    ),
                    "Leave non-RusticOS partitions unmodified and select a RusticFS partition."
                        .to_string(),
                ],
            });
        } else {
            return Err(RescueError::TargetNotFound(
                "no disks discovered".to_string(),
            ));
        }
    };

    if !matches!(
        selected.filesystem,
        FilesystemKind::RusticFs | FilesystemKind::RusticFsEncrypted
    ) {
        return Err(RescueError::UnsupportedFilesystem {
            disk_id: selected.disk_id.clone(),
            filesystem: selected.filesystem,
            next_steps: vec![
                format!(
                    "Partition '{}' uses unsupported filesystem '{}'.",
                    selected.disk_id,
                    selected.filesystem.as_str()
                ),
                "Rescue will not modify non-RusticFS partitions; select a valid RusticFS target."
                    .to_string(),
            ],
        });
    }

    if selected.encrypted && !credentials_supplied {
        return Err(RescueError::UnavailableCredentials {
            disk_id: selected.disk_id.clone(),
            next_steps: vec![
                format!(
                    "Encrypted volume '{}' requires valid passphrase/recovery credentials.",
                    selected.disk_id
                ),
                "Unlock the volume read-only first; Rescue enforces all existing authentication."
                    .to_string(),
            ],
        });
    }

    Ok(InstallationCandidate {
        disk_id: selected.disk_id.clone(),
        partition_uuid: selected.partition_uuid.clone(),
        installation_id: selected
            .installation_id
            .clone()
            .unwrap_or_else(|| format!("rusticos:{}", selected.partition_uuid)),
        filesystem: selected.filesystem,
        encrypted: selected.encrypted,
        disk_digest: selected.disk_digest,
        dual_boot_entries: selected.dual_boot_entries.clone(),
    })
}

pub(crate) fn check_rusticos_bootability<D: BlockDevice>(
    fs: &RusticFs<D>,
) -> (bool, Option<String>) {
    let kernel_ok =
        read_file_ro(fs, "/boot/kernel.elf").is_some_and(|b| b.len() >= 4 && &b[..4] == b"\x7fELF");
    if !kernel_ok {
        return (
            false,
            Some("Missing or corrupted /boot/kernel.elf; installation is unbootable.".to_string()),
        );
    }
    let cfg = read_file_ro(fs, "/boot/boot.cfg")
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default();
    if cfg.contains("CORRUPT") || !cfg.contains("kernel=/boot/kernel.elf") {
        return (
            false,
            Some(
                "Invalid or corrupted /boot/boot.cfg; boot repair or slot rollback required."
                    .to_string(),
            ),
        );
    }
    (true, None)
}

pub(crate) fn read_dual_boot_entries<D: BlockDevice>(fs: &RusticFs<D>) -> Vec<DualBootEntry> {
    let Some(bytes) = read_file_ro(fs, "/boot/efi/entries.cfg") else {
        return Vec::new();
    };
    let Ok(text) = core::str::from_utf8(&bytes) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split('|');
        if let (Some(id), Some(label), Some(loader)) = (parts.next(), parts.next(), parts.next()) {
            let is_rusticos = id.to_ascii_lowercase().contains("rustic")
                || label.to_ascii_lowercase().contains("rustic");
            entries.push(DualBootEntry {
                entry_id: id.trim().to_string(),
                label: label.trim().to_string(),
                loader_path: loader.trim().to_string(),
                is_rusticos,
            });
        }
    }
    entries
}

pub(crate) fn read_file_ro<D: BlockDevice>(fs: &RusticFs<D>, path: &str) -> Option<Vec<u8>> {
    let st = fs.stat(TreePath::new(TreeRef::Live, path)).ok()?;
    if st.kind != FileKind::File {
        return None;
    }
    let len = usize::try_from(st.size.min(4 * 1024 * 1024)).ok()?;
    let mut buf = vec![0u8; len];
    if len > 0 {
        let n = fs
            .read_at(TreePath::new(TreeRef::Live, path), 0, &mut buf)
            .ok()?;
        buf.truncate(n);
    }
    Some(buf)
}

fn count_files_under<D: BlockDevice>(fs: &RusticFs<D>, root: &str) -> usize {
    let mut count = 0usize;
    let mut stack = vec![root.to_string()];
    while let Some(dir) = stack.pop() {
        let Ok(children) = fs.readdir(TreePath::new(TreeRef::Live, &dir)) else {
            continue;
        };
        for child in children {
            let full = if dir == "/" {
                format!("/{}", child.name)
            } else {
                format!("{dir}/{}", child.name)
            };
            match child.kind {
                FileKind::Directory => stack.push(full),
                FileKind::File => count = count.saturating_add(1),
                FileKind::Symlink => {}
            }
        }
    }
    count
}
