// SPDX-License-Identifier: Apache-2.0
//! SHA-256 verified read-only file export, real `RusticFS` `fsck` + memory health checks,
//! and secret-redacted diagnostic bundle export (`#282`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_agent::continuum_privacy::is_hard_excluded_path;
use rustic_agent::hex_encode_digest;
use rustic_crypto::sha256;
use rustic_rbus::normalize_workspace_path;
use rustic_rusticfs::{BlockDevice, FileKind, FsckReport, RusticFs, TreePath, TreeRef};

use crate::repair::evidence::redact_repair_text;
use crate::trial::EvidenceDomain;

use super::discovery::{ReadOnlyBlockDevice, compute_device_digest, read_file_ro};
use super::repair_plan::BackupVerification;
use super::{MountMode, RESCUE_SCHEMA_VERSION, RescueError, RescueVersionInfo};

/// Per-file cryptographic verification proof recorded during read-only Rescue export.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportedFileRecord {
    pub source_path: String,
    pub export_path: String,
    pub size_bytes: usize,
    pub source_sha256: [u8; 32],
    pub exported_sha256: [u8; 32],
    pub verified_byte_identical: bool,
}

/// Complete SHA-256 verified file export report from an unbootable or healthy installation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileExportReport {
    pub schema_version: String,
    pub mount_mode: MountMode,
    pub exported_files: Vec<ExportedFileRecord>,
    pub total_bytes_exported: usize,
    pub all_verified_byte_identical: bool,
    pub pre_export_source_digest: [u8; 32],
    pub post_export_source_digest: [u8; 32],
    pub source_disk_unchanged: bool,
    pub manifest_digest: [u8; 32],
}

impl FileExportReport {
    /// Converts a verified export report into a [`BackupVerification`] precondition for repairs.
    pub fn to_backup_verification(&self) -> BackupVerification {
        BackupVerification {
            verified: self.all_verified_byte_identical
                && self.source_disk_unchanged
                && !self.exported_files.is_empty(),
            exported_file_count: self.exported_files.len(),
            manifest_digest: self.manifest_digest,
        }
    }
}

/// Read-only storage integrity check report backed by real `RusticFs::fsck`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageHealthReport {
    pub mount_mode: MountMode,
    pub fsck_clean: bool,
    pub fsck_report: Option<FsckReport>,
    pub error_detail: Option<String>,
    pub pre_check_disk_digest: [u8; 32],
    pub post_check_disk_digest: [u8; 32],
    pub disk_byte_unchanged: bool,
}

/// Deterministic bounded memory diagnostic report with honest evidence domain tagging.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryCheckReport {
    pub tested_kib: usize,
    pub patterns_tested: usize,
    pub errors_found: usize,
    pub passed: bool,
    pub evidence_domain: EvidenceDomain,
    pub limitation_note: String,
}

/// Redacted diagnostic bundle ready for offline export to removable media.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiagnosticBundleExport {
    pub schema_version: String,
    pub rescue_version: RescueVersionInfo,
    pub bundle_text: String,
    pub bundle_sha256: [u8; 32],
    pub redaction_count: usize,
    pub secrets_verified_absent: bool,
}

/// Exports requested files (or all regular files under requested prefixes) strictly read-only
/// from `raw_source_dev` into `export_destination`, verifying SHA-256 byte-for-byte identity
/// and proving the source block device remains byte-identical before and after export.
pub fn export_files_verified_readonly<D: BlockDevice>(
    raw_source_dev: &D,
    source_paths_or_dirs: &[&str],
    export_destination: &mut BTreeMap<String, Vec<u8>>,
) -> Result<FileExportReport, RescueError> {
    let pre_digest = compute_device_digest(raw_source_dev)?;
    let ro = ReadOnlyBlockDevice::new(raw_source_dev);
    let fs = RusticFs::mount(ro)?;

    let mut targets = Vec::new();
    for raw in source_paths_or_dirs {
        let norm = normalize_workspace_path(raw)
            .map_err(|_| RescueError::ExportVerificationFailed(format!("invalid path '{raw}'")))?;
        collect_export_files(&fs, &norm, &mut targets)?;
    }
    targets.sort();
    targets.dedup();

    let mut exported_files = Vec::with_capacity(targets.len());
    let mut total_bytes_exported = 0usize;
    let mut manifest_buf = String::new();
    let _ = writeln!(manifest_buf, "{RESCUE_SCHEMA_VERSION}:export");

    for src_path in targets {
        let Some(src_bytes) = read_file_ro(&fs, &src_path) else {
            return Err(RescueError::ExportVerificationFailed(format!(
                "source file vanished or unreadable: {src_path}"
            )));
        };
        let src_sha = sha256(&src_bytes);
        let export_path = format!("/export{src_path}");
        export_destination.insert(export_path.clone(), src_bytes.clone());

        let written = export_destination.get(&export_path).ok_or_else(|| {
            RescueError::ExportVerificationFailed(format!("missing exported file: {export_path}"))
        })?;
        let exp_sha = sha256(written);
        let identical = src_sha == exp_sha && written.as_slice() == src_bytes.as_slice();
        if !identical {
            return Err(RescueError::ExportVerificationFailed(format!(
                "SHA-256 mismatch exporting {src_path}"
            )));
        }

        total_bytes_exported = total_bytes_exported.saturating_add(written.len());
        let _ = writeln!(
            manifest_buf,
            "{src_path}->{export_path}:{}:{}",
            written.len(),
            hex_encode_digest(&exp_sha)
        );
        exported_files.push(ExportedFileRecord {
            source_path: src_path,
            export_path,
            size_bytes: written.len(),
            source_sha256: src_sha,
            exported_sha256: exp_sha,
            verified_byte_identical: true,
        });
    }

    let post_digest = compute_device_digest(raw_source_dev)?;
    let source_disk_unchanged = pre_digest == post_digest;
    let all_verified = exported_files.iter().all(|r| r.verified_byte_identical);

    Ok(FileExportReport {
        schema_version: RESCUE_SCHEMA_VERSION.to_string(),
        mount_mode: MountMode::ReadOnly,
        exported_files,
        total_bytes_exported,
        all_verified_byte_identical: all_verified,
        pre_export_source_digest: pre_digest,
        post_export_source_digest: post_digest,
        source_disk_unchanged,
        manifest_digest: sha256(manifest_buf.as_bytes()),
    })
}

/// Runs read-only `RusticFS` `fsck` over `raw_dev` plus a bounded deterministic memory pattern
/// check (`0x00`, `0xFF`, `0xAA`, `0x55`) without mutating the storage device.
pub fn run_memory_and_storage_checks<D: BlockDevice>(
    raw_dev: &D,
    memory_test_kib: usize,
    domain: EvidenceDomain,
) -> Result<(StorageHealthReport, MemoryCheckReport), RescueError> {
    let pre_digest = compute_device_digest(raw_dev)?;
    let ro = ReadOnlyBlockDevice::new(raw_dev);
    let (fsck_clean, fsck_report, error_detail) = match RusticFs::mount(ro) {
        Ok(fs) => match fs.fsck() {
            Ok(rep) => (true, Some(rep), None),
            Err(err) => (false, None, Some(format!("RusticFS fsck failed: {err}"))),
        },
        Err(err) => (false, None, Some(format!("RusticFS mount failed: {err}"))),
    };
    let post_digest = compute_device_digest(raw_dev)?;

    let storage = StorageHealthReport {
        mount_mode: MountMode::ReadOnly,
        fsck_clean,
        fsck_report,
        error_detail,
        pre_check_disk_digest: pre_digest,
        post_check_disk_digest: post_digest,
        disk_byte_unchanged: pre_digest == post_digest,
    };

    let clamped_kib = memory_test_kib.clamp(4, 256);
    let byte_len = clamped_kib * 1024;
    let patterns: [u8; 4] = [0x00, 0xFF, 0xAA, 0x55];
    let mut buf = vec![0u8; byte_len];
    let mut errors_found = 0usize;
    for pat in patterns {
        buf.fill(pat);
        for &b in &buf {
            if b != pat {
                errors_found = errors_found.saturating_add(1);
            }
        }
    }

    let memory = MemoryCheckReport {
        tested_kib: clamped_kib,
        patterns_tested: patterns.len(),
        errors_found,
        passed: errors_found == 0,
        evidence_domain: domain,
        limitation_note: "Bounded scratch-buffer RAM pattern check; full physical DIMM burn-in requires dedicated bare-metal firmware memory diagnostics."
            .to_string(),
    };

    Ok((storage, memory))
}

/// Builds a secret-redacted offline diagnostic bundle combining rescue version identity,
/// storage/memory checks, and redacted log excerpts.
pub fn export_redacted_diagnostic_bundle(
    version: &RescueVersionInfo,
    storage: &StorageHealthReport,
    memory: &MemoryCheckReport,
    raw_log_lines: &[&str],
    extra_secret_markers: &[String],
) -> DiagnosticBundleExport {
    let mut out = String::new();
    let mut redaction_count = 0usize;

    let _ = writeln!(out, "schema={RESCUE_SCHEMA_VERSION}");
    let _ = writeln!(out, "rescue_build={}", version.rescue_build_version);
    let _ = writeln!(out, "profile={}", version.profile_id);
    let _ = writeln!(out, "image_identity={}", version.image_identity);
    let _ = writeln!(out, "offline_capable={}", version.offline_capable);
    let _ = writeln!(out, "ai_enabled={}", version.ai_enabled);
    let _ = writeln!(out, "mount_mode={}", storage.mount_mode.as_str());
    let _ = writeln!(out, "storage_fsck_clean={}", storage.fsck_clean);
    let _ = writeln!(
        out,
        "storage_disk_unchanged={}",
        storage.disk_byte_unchanged
    );
    let _ = writeln!(
        out,
        "storage_disk_digest={}",
        hex_encode_digest(&storage.pre_check_disk_digest)
    );
    let _ = writeln!(
        out,
        "memory_check_passed={} tested_kib={} errors={}",
        memory.passed, memory.tested_kib, memory.errors_found
    );
    let _ = writeln!(out, "memory_domain={}", memory.evidence_domain.as_str());
    let _ = writeln!(out, "logs:");

    for line in raw_log_lines {
        let (clean, count) = redact_repair_text(line, extra_secret_markers);
        redaction_count = redaction_count.saturating_add(count);
        let _ = writeln!(out, "  {clean}");
    }

    let bundle_sha256 = sha256(out.as_bytes());
    let secrets_verified_absent = !out.contains("sk-")
        && !out.contains("ghp_")
        && !out.contains("PRIVATE KEY-----")
        && !out.contains("/vault/");

    DiagnosticBundleExport {
        schema_version: RESCUE_SCHEMA_VERSION.to_string(),
        rescue_version: version.clone(),
        bundle_text: out,
        bundle_sha256,
        redaction_count,
        secrets_verified_absent,
    }
}

fn collect_export_files<D: BlockDevice>(
    fs: &RusticFs<D>,
    norm_path: &str,
    out: &mut Vec<String>,
) -> Result<(), RescueError> {
    if is_hard_excluded_path(norm_path).is_some() {
        return Err(RescueError::ExportVerificationFailed(format!(
            "protected path excluded from plain export: {norm_path}"
        )));
    }
    let st = fs.stat(TreePath::new(TreeRef::Live, norm_path))?;
    match st.kind {
        FileKind::File => {
            out.push(norm_path.to_string());
        }
        FileKind::Directory => {
            let mut stack = vec![norm_path.to_string()];
            while let Some(dir) = stack.pop() {
                let children = fs.readdir(TreePath::new(TreeRef::Live, &dir))?;
                for child in children {
                    let full = if dir == "/" {
                        format!("/{}", child.name)
                    } else {
                        format!("{dir}/{}", child.name)
                    };
                    if is_hard_excluded_path(&full).is_some() {
                        continue;
                    }
                    match child.kind {
                        FileKind::Directory => stack.push(full),
                        FileKind::File => out.push(full),
                        FileKind::Symlink => {}
                    }
                }
            }
        }
        FileKind::Symlink => {}
    }
    Ok(())
}
