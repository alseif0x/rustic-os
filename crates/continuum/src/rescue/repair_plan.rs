// SPDX-License-Identifier: Apache-2.0
//! Previewed explicit-target reversible rescue operations (`BootRepair`, `DriverDisablement`,
//! `ConfigRestore`, `SlotRollback`, `ReinstallPreservingDocuments`) preserving unrelated
//! dual-boot entries and user documents (`#282`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_agent::hex_encode_digest;
use rustic_crypto::sha256;
use rustic_rusticfs::{BlockDevice, Error as FsError, FileKind, RusticFs, TreePath, TreeRef};

use super::discovery::{
    DualBootEntry, compute_device_digest, read_dual_boot_entries, read_file_ro,
};
use super::journal::{RescueJournalEntry, RescueJournalPhase};
use super::{MountMode, RESCUE_SCHEMA_VERSION, RescueError, RescueSession};

/// Explicit reversible recovery operation kinds supported by RusticOS Rescue (`#282`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RescueOperationKind {
    BootRepair,
    DriverDisablement,
    ConfigRestore,
    SlotRollback,
    ReinstallPreservingDocuments,
}

impl RescueOperationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BootRepair => "boot_repair",
            Self::DriverDisablement => "driver_disablement",
            Self::ConfigRestore => "config_restore",
            Self::SlotRollback => "slot_rollback",
            Self::ReinstallPreservingDocuments => "reinstall_preserving_documents",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "boot_repair" => Some(Self::BootRepair),
            "driver_disablement" => Some(Self::DriverDisablement),
            "config_restore" => Some(Self::ConfigRestore),
            "slot_rollback" => Some(Self::SlotRollback),
            "reinstall_preserving_documents" => Some(Self::ReinstallPreservingDocuments),
            _ => None,
        }
    }
}

/// Explicit target selection binding a repair plan to one unambiguous installation and disk state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RescueTargetSelection {
    pub disk_id: String,
    pub partition_uuid: String,
    pub installation_id: String,
    pub expected_disk_digest: [u8; 32],
}

/// Proof that user documents were exported and SHA-256 verified before any mutating rescue write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupVerification {
    pub verified: bool,
    pub exported_file_count: usize,
    pub manifest_digest: [u8; 32],
}

/// Concrete payload for each reversible rescue operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RescueOperationPayload {
    BootRepair {
        repaired_boot_cfg: String,
        repaired_kernel_elf: Option<Vec<u8>>,
    },
    DriverDisablement {
        driver_name: String,
        reason: String,
    },
    ConfigRestore {
        target_path: String,
        restored_content: Vec<u8>,
    },
    SlotRollback {
        target_slot: String,
    },
    ReinstallPreservingDocuments {
        system_files: BTreeMap<String, Vec<u8>>,
    },
}

/// Deterministic fault injection for interrupted repair + USB restart tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RescueInterruptPoint {
    None,
    AfterSnapshotBeforeWrite,
    MidWriteBeforeCommit,
}

/// Previewed, digest-pinned, reversible rescue repair plan requiring explicit target + backup
/// verification before ANY write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RescueRepairPlan {
    pub schema_version: String,
    pub plan_id: u64,
    pub operation: RescueOperationKind,
    pub target: RescueTargetSelection,
    pub backup: BackupVerification,
    pub affected_paths: Vec<String>,
    pub preserved_user_paths: Vec<String>,
    pub preserved_dual_boot_entries: Vec<DualBootEntry>,
    pub unrelated_boot_entries_preserved: bool,
    pub rollback_snapshot_name: String,
    pub recovery_steps: Vec<String>,
    pub plan_digest: [u8; 32],
}

/// Receipt proving reversible execution, dual-boot preservation, user document preservation, and
/// `fsck` cleanliness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RescueExecutionReceipt {
    pub schema_version: String,
    pub op_id: u64,
    pub plan_id: u64,
    pub operation: RescueOperationKind,
    pub rollback_snapshot_name: String,
    pub committed: bool,
    pub interrupted: bool,
    pub unrelated_boot_entries_preserved: bool,
    pub user_documents_preserved: bool,
    pub fsck_clean: bool,
}

/// Builds a previewed reversible [`RescueRepairPlan`] strictly read-only over `fs` without
/// writing a single byte.
pub fn preview_rescue_plan<D: BlockDevice>(
    fs: &RusticFs<D>,
    plan_id: u64,
    operation: RescueOperationKind,
    target: RescueTargetSelection,
    backup: BackupVerification,
    payload: &RescueOperationPayload,
) -> Result<RescueRepairPlan, RescueError> {
    if !backup.verified {
        return Err(RescueError::BackupVerificationRequired);
    }

    let current_digest = compute_device_digest(fs.device())?;
    if current_digest != target.expected_disk_digest {
        return Err(RescueError::TargetDigestMismatch);
    }

    let affected_paths = match payload {
        RescueOperationPayload::BootRepair {
            repaired_kernel_elf,
            ..
        } => {
            let mut paths = vec!["/boot/boot.cfg".to_string()];
            if repaired_kernel_elf.is_some() {
                paths.push("/boot/kernel.elf".to_string());
            }
            paths
        }
        RescueOperationPayload::DriverDisablement { .. } => {
            vec!["/etc/sys/disabled-drivers.conf".to_string()]
        }
        RescueOperationPayload::ConfigRestore { target_path, .. } => {
            if target_path == "/boot/efi/entries.cfg" || target_path.starts_with("/home/") {
                return Err(RescueError::DualBootPreservationViolation(
                    "ConfigRestore cannot overwrite dual-boot entries or /home user documents"
                        .to_string(),
                ));
            }
            vec![target_path.clone()]
        }
        RescueOperationPayload::SlotRollback { .. } => vec!["/boot/slot.cfg".to_string()],
        RescueOperationPayload::ReinstallPreservingDocuments { system_files } => {
            for p in system_files.keys() {
                if p == "/home" || p.starts_with("/home/") {
                    return Err(RescueError::UserDocumentPreservationViolation(format!(
                        "ReinstallPreservingDocuments must never overwrite user path '{p}'"
                    )));
                }
                if p == "/boot/efi/entries.cfg" {
                    return Err(RescueError::DualBootPreservationViolation(
                        "ReinstallPreservingDocuments must preserve unrelated dual-boot entries"
                            .to_string(),
                    ));
                }
            }
            system_files.keys().cloned().collect()
        }
    };

    let all_boot_entries = read_dual_boot_entries(fs);
    let preserved_dual_boot_entries: Vec<DualBootEntry> = all_boot_entries
        .into_iter()
        .filter(|e| !e.is_rusticos)
        .collect();
    let preserved_user_paths = collect_user_doc_paths(fs);
    let rollback_snapshot_name = format!("rescue-pre-{}-{plan_id}", operation.as_str());

    let recovery_steps = vec![
        format!("Create pre-write RusticFS snapshot '{rollback_snapshot_name}'"),
        format!(
            "Record journal phase and apply '{}' strictly to explicit target '{}'",
            operation.as_str(),
            target.disk_id
        ),
        "Verify /boot/efi/entries.cfg unrelated dual-boot entries and /home documents remain byte-identical"
            .to_string(),
        "Run RusticFS fsck and commit journal entry (or roll back snapshot on failure)".to_string(),
    ];

    let plan_digest = compute_rescue_plan_digest(
        plan_id,
        operation,
        &target,
        &backup,
        &affected_paths,
        &rollback_snapshot_name,
    );

    Ok(RescueRepairPlan {
        schema_version: RESCUE_SCHEMA_VERSION.to_string(),
        plan_id,
        operation,
        target,
        backup,
        affected_paths,
        preserved_user_paths,
        preserved_dual_boot_entries,
        unrelated_boot_entries_preserved: true,
        rollback_snapshot_name,
        recovery_steps,
        plan_digest,
    })
}

/// Executes a previewed [`RescueRepairPlan`] on `fs`, strictly enforcing:
/// - Session elevated to [`MountMode::AuthorizedReadWrite`] (refuses writes in `ReadOnly`)
/// - Explicit target + backup verification + plan digest check
/// - Pre-operation `RusticFS` rollback snapshot + bounded [`RescueJournal`] recording
/// - Byte-for-byte preservation of unrelated dual-boot entries (`/boot/efi/entries.cfg`) and
///   `/home` user documents
/// - Clean interruption handling (`RescueInterruptPoint`) for USB restart recovery tests
pub fn execute_rescue_plan<D: BlockDevice>(
    session: &mut RescueSession,
    fs: &mut RusticFs<D>,
    plan: &RescueRepairPlan,
    payload: &RescueOperationPayload,
    interrupt: RescueInterruptPoint,
    now_tick: u64,
) -> Result<RescueExecutionReceipt, RescueError> {
    if session.mount_mode != MountMode::AuthorizedReadWrite {
        return Err(RescueError::ReadOnlyWriteRefused);
    }
    if let Some(pending) = session.journal.pending_incomplete() {
        return Err(RescueError::InterruptedOperationPending {
            op_id: pending.op_id,
            snapshot_name: pending.snapshot_name.clone(),
        });
    }
    if !plan.backup.verified {
        return Err(RescueError::BackupVerificationRequired);
    }
    if !plan.unrelated_boot_entries_preserved {
        return Err(RescueError::DualBootPreservationViolation(
            "plan does not guarantee unrelated dual-boot entry preservation".to_string(),
        ));
    }
    let expected_digest = compute_rescue_plan_digest(
        plan.plan_id,
        plan.operation,
        &plan.target,
        &plan.backup,
        &plan.affected_paths,
        &plan.rollback_snapshot_name,
    );
    if plan.plan_digest != expected_digest {
        return Err(RescueError::PlanDigestMismatch);
    }

    let selected = session
        .selected_target
        .as_ref()
        .ok_or(RescueError::ExplicitTargetRequired)?;
    if selected.disk_id != plan.target.disk_id
        || selected.partition_uuid != plan.target.partition_uuid
    {
        return Err(RescueError::TargetDigestMismatch);
    }

    // Snapshot pre-write dual-boot table & user document hashes to prove preservation.
    let efi_before = read_file_ro(fs, "/boot/efi/entries.cfg");
    let user_docs_before = snapshot_user_doc_hashes(fs);

    let op_id = session.journal.allocate_op_id();
    let snap_name = format!("{}-op{op_id}", plan.rollback_snapshot_name);
    fs.snapshot_create(&snap_name, now_tick)?;
    session.journal.record(RescueJournalEntry {
        op_id,
        disk_id: plan.target.disk_id.clone(),
        operation: plan.operation,
        phase: RescueJournalPhase::SnapshotCreated,
        snapshot_name: snap_name.clone(),
        tick: now_tick,
        detail: format!("created pre-write snapshot {snap_name}"),
    });

    if interrupt == RescueInterruptPoint::AfterSnapshotBeforeWrite {
        session.journal.record(RescueJournalEntry {
            op_id,
            disk_id: plan.target.disk_id.clone(),
            operation: plan.operation,
            phase: RescueJournalPhase::Interrupted,
            snapshot_name: snap_name.clone(),
            tick: now_tick,
            detail: "simulated power/USB interruption after snapshot creation".to_string(),
        });
        return Ok(RescueExecutionReceipt {
            schema_version: RESCUE_SCHEMA_VERSION.to_string(),
            op_id,
            plan_id: plan.plan_id,
            operation: plan.operation,
            rollback_snapshot_name: snap_name,
            committed: false,
            interrupted: true,
            unrelated_boot_entries_preserved: true,
            user_documents_preserved: true,
            fsck_clean: fs.fsck().is_ok(),
        });
    }

    session.journal.record(RescueJournalEntry {
        op_id,
        disk_id: plan.target.disk_id.clone(),
        operation: plan.operation,
        phase: RescueJournalPhase::Applying,
        snapshot_name: snap_name.clone(),
        tick: now_tick,
        detail: format!("applying {}", plan.operation.as_str()),
    });

    if interrupt == RescueInterruptPoint::MidWriteBeforeCommit {
        write_live_file(fs, "/boot/boot.cfg", b"INCOMPLETE_RESCUE_WRITE\n", now_tick)?;
        session.journal.record(RescueJournalEntry {
            op_id,
            disk_id: plan.target.disk_id.clone(),
            operation: plan.operation,
            phase: RescueJournalPhase::Interrupted,
            snapshot_name: snap_name.clone(),
            tick: now_tick,
            detail: "simulated interruption mid-write; safe rollback or retry pending".to_string(),
        });
        return Ok(RescueExecutionReceipt {
            schema_version: RESCUE_SCHEMA_VERSION.to_string(),
            op_id,
            plan_id: plan.plan_id,
            operation: plan.operation,
            rollback_snapshot_name: snap_name,
            committed: false,
            interrupted: true,
            unrelated_boot_entries_preserved: read_file_ro(fs, "/boot/efi/entries.cfg")
                == efi_before,
            user_documents_preserved: snapshot_user_doc_hashes(fs) == user_docs_before,
            fsck_clean: fs.fsck().is_ok(),
        });
    }

    // Apply concrete operation payload.
    match payload {
        RescueOperationPayload::BootRepair {
            repaired_boot_cfg,
            repaired_kernel_elf,
        } => {
            write_live_file(fs, "/boot/boot.cfg", repaired_boot_cfg.as_bytes(), now_tick)?;
            if let Some(kernel_bytes) = repaired_kernel_elf {
                write_live_file(fs, "/boot/kernel.elf", kernel_bytes, now_tick)?;
            }
        }
        RescueOperationPayload::DriverDisablement {
            driver_name,
            reason,
        } => {
            let mut existing = read_file_ro(fs, "/etc/sys/disabled-drivers.conf")
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_default();
            let _ = writeln!(existing, "disable={driver_name} # {reason}");
            write_live_file(
                fs,
                "/etc/sys/disabled-drivers.conf",
                existing.as_bytes(),
                now_tick,
            )?;
        }
        RescueOperationPayload::ConfigRestore {
            target_path,
            restored_content,
        } => {
            if target_path == "/boot/efi/entries.cfg" || target_path.starts_with("/home/") {
                let _ = fs.snapshot_rollback(&snap_name, now_tick);
                return Err(RescueError::DualBootPreservationViolation(
                    "blocked write to protected path".to_string(),
                ));
            }
            write_live_file(fs, target_path, restored_content, now_tick)?;
        }
        RescueOperationPayload::SlotRollback { target_slot } => {
            let content = format!("active_slot={target_slot}\nrollback_by=rescue\n");
            write_live_file(fs, "/boot/slot.cfg", content.as_bytes(), now_tick)?;
        }
        RescueOperationPayload::ReinstallPreservingDocuments { system_files } => {
            for (path, bytes) in system_files {
                if path == "/home" || path.starts_with("/home/") {
                    let _ = fs.snapshot_rollback(&snap_name, now_tick);
                    return Err(RescueError::UserDocumentPreservationViolation(path.clone()));
                }
                if path == "/boot/efi/entries.cfg" {
                    let _ = fs.snapshot_rollback(&snap_name, now_tick);
                    return Err(RescueError::DualBootPreservationViolation(path.clone()));
                }
                write_live_file(fs, path, bytes, now_tick)?;
            }
        }
    }

    // Verify dual-boot and user document preservation invariants!
    let efi_after = read_file_ro(fs, "/boot/efi/entries.cfg");
    if efi_after != efi_before {
        let _ = fs.snapshot_rollback(&snap_name, now_tick);
        return Err(RescueError::DualBootPreservationViolation(
            "unrelated dual-boot entries changed; rolled back automatically".to_string(),
        ));
    }
    let user_docs_after = snapshot_user_doc_hashes(fs);
    if user_docs_after != user_docs_before {
        let _ = fs.snapshot_rollback(&snap_name, now_tick);
        return Err(RescueError::UserDocumentPreservationViolation(
            "user documents under /home changed; rolled back automatically".to_string(),
        ));
    }

    fs.fsck()?;
    session.journal.record(RescueJournalEntry {
        op_id,
        disk_id: plan.target.disk_id.clone(),
        operation: plan.operation,
        phase: RescueJournalPhase::Committed,
        snapshot_name: snap_name.clone(),
        tick: now_tick,
        detail: format!(
            "committed {} cleanly with fsck verified",
            plan.operation.as_str()
        ),
    });

    Ok(RescueExecutionReceipt {
        schema_version: RESCUE_SCHEMA_VERSION.to_string(),
        op_id,
        plan_id: plan.plan_id,
        operation: plan.operation,
        rollback_snapshot_name: snap_name,
        committed: true,
        interrupted: false,
        unrelated_boot_entries_preserved: true,
        user_documents_preserved: true,
        fsck_clean: true,
    })
}

fn collect_user_doc_paths<D: BlockDevice>(fs: &RusticFs<D>) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec!["/home".to_string()];
    while let Some(dir) = stack.pop() {
        let Ok(children) = fs.readdir(TreePath::new(TreeRef::Live, &dir)) else {
            continue;
        };
        for child in children {
            let full = format!("{dir}/{}", child.name);
            match child.kind {
                FileKind::Directory => stack.push(full),
                FileKind::File => out.push(full),
                FileKind::Symlink => {}
            }
        }
    }
    out.sort();
    out
}

fn snapshot_user_doc_hashes<D: BlockDevice>(fs: &RusticFs<D>) -> BTreeMap<String, [u8; 32]> {
    let mut map = BTreeMap::new();
    for path in collect_user_doc_paths(fs) {
        if let Some(bytes) = read_file_ro(fs, &path) {
            map.insert(path, sha256(&bytes));
        }
    }
    map
}

fn write_live_file<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    path: &str,
    data: &[u8],
    tick: u64,
) -> Result<(), RescueError> {
    if let Some((parent, _)) = path.rsplit_once('/')
        && !parent.is_empty()
    {
        let mut cur = String::new();
        for seg in parent.split('/').filter(|s| !s.is_empty()) {
            cur.push('/');
            cur.push_str(seg);
            match fs.stat(TreePath::new(TreeRef::Live, &cur)) {
                Ok(st) if st.kind == FileKind::Directory => {}
                Ok(_) => return Err(RescueError::Filesystem(FsError::NotDirectory)),
                Err(FsError::NotFound) => {
                    fs.mkdir(TreePath::new(TreeRef::Live, &cur), tick)?;
                }
                Err(err) => return Err(RescueError::Filesystem(err)),
            }
        }
    }
    match fs.stat(TreePath::new(TreeRef::Live, path)) {
        Ok(st) if st.kind == FileKind::File => {
            fs.truncate(TreePath::new(TreeRef::Live, path), 0, tick)?;
        }
        Err(FsError::NotFound) => {
            fs.create_file(TreePath::new(TreeRef::Live, path), tick)?;
        }
        Ok(_) => return Err(RescueError::Filesystem(FsError::IsDirectory)),
        Err(err) => return Err(RescueError::Filesystem(err)),
    }
    if !data.is_empty() {
        fs.write_at(TreePath::new(TreeRef::Live, path), 0, data, tick)?;
    }
    Ok(())
}

fn compute_rescue_plan_digest(
    plan_id: u64,
    operation: RescueOperationKind,
    target: &RescueTargetSelection,
    backup: &BackupVerification,
    affected_paths: &[String],
    rollback_snapshot_name: &str,
) -> [u8; 32] {
    let mut buf = String::new();
    let _ = writeln!(
        buf,
        "{RESCUE_SCHEMA_VERSION}:plan:{plan_id}:{}:{}:{}:{}:{}:{}:{}:{rollback_snapshot_name}",
        operation.as_str(),
        target.disk_id,
        target.partition_uuid,
        target.installation_id,
        hex_encode_digest(&target.expected_disk_digest),
        backup.exported_file_count,
        hex_encode_digest(&backup.manifest_digest)
    );
    for p in affected_paths {
        let _ = writeln!(buf, "P:{p}");
    }
    sha256(buf.as_bytes())
}
