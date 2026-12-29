// SPDX-License-Identifier: Apache-2.0
//! `RusticFs<D>` path validation, branch action materialization, inventory capture,
//! before-vs-after diffing, and startup-probe helpers for `#257` CoW Change Preview.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_agent::continuum_privacy::{contains_sensitive_marker, is_hard_excluded_path};
use rustic_agent::hex_encode_digest;
use rustic_agent::intent::is_coarse_tier_token;
use rustic_agent::mission::path_within_scope;
use rustic_crypto::sha256;
use rustic_pkg::{PackageV2, RECEIPT_DIR, encode_dna};
use rustic_rbus::normalize_workspace_path;
use rustic_rusticfs::{BlockDevice, Error as FsError, FileKind, RusticFs, TreePath, TreeRef};

use super::{
    EvidenceDomain, FileFingerprint, MAX_TRIAL_FILE_BYTES, MAX_TRIAL_INVENTORY_ENTRIES,
    PlannedAction, PredictionBasis, TreeInventory, TrialError,
};

/// System-critical path prefixes requiring validated disposable-VM escalation before trial.
const SYSTEM_LEVEL_PREFIXES: [&str; 6] = [
    "/boot",
    "/lib/modules",
    "/etc/sys",
    "/etc/kernel",
    "/etc/init",
    "/usr/lib/firmware",
];

/// Returns `true` when `norm_path` touches a kernel, boot, firmware, or core system path
/// that requires disposable-VM escalation rather than a filesystem-only preview.
pub fn is_system_level_path(norm_path: &str) -> bool {
    SYSTEM_LEVEL_PREFIXES.iter().any(|pfx| {
        norm_path == *pfx
            || norm_path
                .strip_prefix(*pfx)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// Classification of one path in a before-vs-after [`InventoryDiff`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InventoryDiffKind {
    Added,
    Removed,
    Modified,
    Preserved,
}

/// Per-path difference between live `TreeRef::Live` and disposable CoW `TreeRef::Branch`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InventoryDiffEntry {
    pub path: String,
    pub kind: InventoryDiffKind,
    pub before: Option<FileFingerprint>,
    pub after: Option<FileFingerprint>,
}

/// Complete before-vs-after file inventory diff measured over real `RusticFs<D>` trees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InventoryDiff {
    pub scope: String,
    pub entries: Vec<InventoryDiffEntry>,
    pub added_count: usize,
    pub removed_count: usize,
    pub modified_count: usize,
    pub preserved_count: usize,
    pub before_tree_digest: [u8; 32],
    pub after_tree_digest: [u8; 32],
    pub diff_digest: [u8; 32],
}

/// Measured startup-probe check for a single target binary, manifest, or configuration file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartupProbeEntry {
    pub target_path: String,
    pub present: bool,
    pub runnable_or_valid: bool,
    pub byte_len: u64,
    pub content_sha256: Option<[u8; 32]>,
    pub detail: String,
}

/// Startup probe results measured directly on a `RusticFs<D>` tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartupProbeReport {
    pub entries: Vec<StartupProbeEntry>,
    pub all_passed: bool,
    pub basis: PredictionBasis,
    pub domain: EvidenceDomain,
}

/// Before-vs-after comparison of startup probes between live and CoW candidate branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StartupProbeDiff {
    pub before: StartupProbeReport,
    pub after: StartupProbeReport,
    pub newly_passing: Vec<String>,
    pub regressions: Vec<String>,
}

pub(crate) fn validate_scope(raw: &str) -> Result<String, TrialError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TrialError::InvalidScope);
    }
    if is_coarse_tier_token(trimmed) {
        return Err(TrialError::CoarseTierForbidden);
    }
    let norm = normalize_workspace_path(trimmed).map_err(|_| TrialError::InvalidScope)?;
    for seg in norm.split('/').filter(|s| !s.is_empty()) {
        if is_coarse_tier_token(seg) {
            return Err(TrialError::CoarseTierForbidden);
        }
    }
    if is_hard_excluded_path(&norm).is_some() || contains_sensitive_marker(&norm, &[]) {
        return Err(TrialError::ForbiddenPath(norm));
    }
    Ok(norm)
}

fn is_path_in_scope(norm_path: &str, norm_scope: &str) -> bool {
    if norm_scope == "/" {
        norm_path.starts_with('/')
    } else {
        path_within_scope(norm_path, norm_scope)
    }
}

fn check_action_path(
    raw: &str,
    norm_scope: &str,
    needs_vm: &mut bool,
) -> Result<String, TrialError> {
    let norm = normalize_workspace_path(raw).map_err(|_| TrialError::InvalidScope)?;
    if is_hard_excluded_path(&norm).is_some() || contains_sensitive_marker(&norm, &[]) {
        return Err(TrialError::ForbiddenPath(norm));
    }
    if !is_path_in_scope(&norm, norm_scope) {
        return Err(TrialError::PathOutsideScope(norm));
    }
    if is_system_level_path(&norm) {
        *needs_vm = true;
    }
    Ok(norm)
}

pub(crate) fn validate_action_paths(
    action: &PlannedAction,
    norm_scope: &str,
    needs_vm: &mut bool,
) -> Result<(), TrialError> {
    match action {
        PlannedAction::WriteFile { path, .. }
        | PlannedAction::DeleteFile { path }
        | PlannedAction::ConfigEdit { path, .. } => {
            check_action_path(path, norm_scope, needs_vm)?;
        }
        PlannedAction::InstallPackageV2 {
            pkg_bytes,
            trusted_pubkeys,
        } => {
            let pkg = PackageV2::decode_and_verify(pkg_bytes, trusted_pubkeys)?;
            for f in &pkg.files {
                check_action_path(&f.path, norm_scope, needs_vm)?;
            }
            let meta_path = format!("{RECEIPT_DIR}/{}.meta", pkg.name);
            let dna_path = format!("{RECEIPT_DIR}/{}.dna", pkg.name);
            check_action_path(&meta_path, norm_scope, needs_vm)?;
            check_action_path(&dna_path, norm_scope, needs_vm)?;
        }
        PlannedAction::RemovePackageFiles { paths, .. } => {
            for path in paths {
                check_action_path(path, norm_scope, needs_vm)?;
            }
        }
        PlannedAction::LoadModelArtifact {
            manifest_path,
            weights_path,
            ..
        } => {
            check_action_path(manifest_path, norm_scope, needs_vm)?;
            check_action_path(weights_path, norm_scope, needs_vm)?;
        }
    }
    Ok(())
}

pub(crate) fn apply_plan_actions_in_branch<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    tree: TreeRef,
    norm_scope: &str,
    actions: &[PlannedAction],
    tick: u64,
) -> Result<(), TrialError> {
    for action in actions {
        match action {
            PlannedAction::WriteFile { path, bytes, .. } => {
                let norm = normalize_workspace_path(path).map_err(|_| TrialError::InvalidScope)?;
                write_file_full(fs, tree, norm_scope, &norm, bytes, tick)?;
            }
            PlannedAction::DeleteFile { path } => {
                let norm = normalize_workspace_path(path).map_err(|_| TrialError::InvalidScope)?;
                match fs.unlink(TreePath::new(tree, &norm), tick) {
                    Ok(()) | Err(FsError::NotFound) => {}
                    Err(err) => return Err(map_fs_err(err)),
                }
            }
            PlannedAction::ConfigEdit { path, key, value } => {
                let norm = normalize_workspace_path(path).map_err(|_| TrialError::InvalidScope)?;
                let existing = read_file_opt(fs, tree, &norm)?;
                let updated = apply_kv_config_edit(existing.as_deref(), key, value);
                write_file_full(fs, tree, norm_scope, &norm, updated.as_bytes(), tick)?;
            }
            PlannedAction::InstallPackageV2 {
                pkg_bytes,
                trusted_pubkeys,
            } => {
                let pkg = PackageV2::decode_and_verify(pkg_bytes, trusted_pubkeys)?;
                for f in &pkg.files {
                    write_file_full(fs, tree, norm_scope, &f.path, &f.bytes, tick)?;
                }
                let dna_path = format!("{RECEIPT_DIR}/{}.dna", pkg.name);
                write_file_full(
                    fs,
                    tree,
                    norm_scope,
                    &dna_path,
                    encode_dna(&pkg.dna).as_bytes(),
                    tick,
                )?;
                let meta_path = format!("{RECEIPT_DIR}/{}.meta", pkg.name);
                let meta_summary = format!(
                    "name={}\nversion={}\nchannel={}\nsource_identity={}\n",
                    pkg.name,
                    pkg.version,
                    pkg.channel.as_str(),
                    pkg.source_identity
                );
                write_file_full(
                    fs,
                    tree,
                    norm_scope,
                    &meta_path,
                    meta_summary.as_bytes(),
                    tick,
                )?;
            }
            PlannedAction::RemovePackageFiles { paths, .. } => {
                for path in paths {
                    let norm =
                        normalize_workspace_path(path).map_err(|_| TrialError::InvalidScope)?;
                    match fs.unlink(TreePath::new(tree, &norm), tick) {
                        Ok(()) | Err(FsError::NotFound) => {}
                        Err(err) => return Err(map_fs_err(err)),
                    }
                }
            }
            PlannedAction::LoadModelArtifact {
                manifest_path,
                manifest_bytes,
                weights_path,
                weights_bytes,
                ..
            } => {
                let norm_m = normalize_workspace_path(manifest_path)
                    .map_err(|_| TrialError::InvalidScope)?;
                let norm_w =
                    normalize_workspace_path(weights_path).map_err(|_| TrialError::InvalidScope)?;
                write_file_full(fs, tree, norm_scope, &norm_m, manifest_bytes, tick)?;
                write_file_full(fs, tree, norm_scope, &norm_w, weights_bytes, tick)?;
            }
        }
    }
    Ok(())
}

fn apply_kv_config_edit(existing: Option<&[u8]>, key: &str, value: &str) -> String {
    let mut lines = Vec::new();
    let mut replaced = false;
    if let Some(raw) = existing
        && let Ok(text) = core::str::from_utf8(raw)
    {
        for line in text.lines() {
            if let Some((k, _)) = line.split_once('=')
                && k.trim() == key
            {
                lines.push(format!("{key}={value}"));
                replaced = true;
            } else {
                lines.push(line.to_string());
            }
        }
    }
    if !replaced {
        lines.push(format!("{key}={value}"));
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

pub(crate) fn capture_inventory<D: BlockDevice>(
    fs: &RusticFs<D>,
    tree: TreeRef,
    norm_scope: &str,
) -> Result<TreeInventory, TrialError> {
    let mut files = BTreeMap::new();
    let mut stack = vec![norm_scope.to_string()];
    let mut visited = 0usize;

    while let Some(dir) = stack.pop() {
        let children = match fs.readdir(TreePath::new(tree, &dir)) {
            Ok(c) => c,
            Err(FsError::NotFound) => continue,
            Err(err) => return Err(map_fs_err(err)),
        };
        for child in children {
            visited = visited.saturating_add(1);
            if visited > MAX_TRIAL_INVENTORY_ENTRIES {
                return Err(TrialError::QuotaExceeded);
            }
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
                FileKind::File => {
                    let st = fs.stat(TreePath::new(tree, &full)).map_err(map_fs_err)?;
                    let bytes = read_file_opt(fs, tree, &full)?.unwrap_or_default();
                    files.insert(
                        full,
                        FileFingerprint {
                            size: st.size,
                            generation: st.generation,
                            sha256: sha256(&bytes),
                        },
                    );
                }
                FileKind::Symlink => {}
            }
        }
    }

    let mut digest_buf = String::new();
    let _ = writeln!(digest_buf, "inv:{norm_scope}");
    for (path, fp) in &files {
        let _ = writeln!(
            digest_buf,
            "{path}:{}:{}",
            fp.size,
            hex_encode_digest(&fp.sha256)
        );
    }
    Ok(TreeInventory {
        scope: norm_scope.to_string(),
        files,
        tree_digest: sha256(digest_buf.as_bytes()),
    })
}

pub(crate) fn build_inventory_diff(before: &TreeInventory, after: &TreeInventory) -> InventoryDiff {
    let mut all_paths: Vec<&String> = before.files.keys().chain(after.files.keys()).collect();
    all_paths.sort();
    all_paths.dedup();

    let mut entries = Vec::with_capacity(all_paths.len());
    let mut added_count = 0usize;
    let mut removed_count = 0usize;
    let mut modified_count = 0usize;
    let mut preserved_count = 0usize;
    let mut digest_buf = String::new();

    for path in all_paths {
        let b = before.files.get(path);
        let a = after.files.get(path);
        let kind = match (b, a) {
            (None, Some(_)) => {
                added_count += 1;
                InventoryDiffKind::Added
            }
            (Some(_), None) => {
                removed_count += 1;
                InventoryDiffKind::Removed
            }
            (Some(bf), Some(af)) if bf.sha256 == af.sha256 && bf.size == af.size => {
                preserved_count += 1;
                InventoryDiffKind::Preserved
            }
            (Some(_), Some(_)) => {
                modified_count += 1;
                InventoryDiffKind::Modified
            }
            (None, None) => continue,
        };
        let _ = writeln!(
            digest_buf,
            "{path}:{kind:?}:{:?}:{:?}",
            b.map(|f| hex_encode_digest(&f.sha256)),
            a.map(|f| hex_encode_digest(&f.sha256))
        );
        entries.push(InventoryDiffEntry {
            path: path.clone(),
            kind,
            before: b.cloned(),
            after: a.cloned(),
        });
    }

    InventoryDiff {
        scope: before.scope.clone(),
        entries,
        added_count,
        removed_count,
        modified_count,
        preserved_count,
        before_tree_digest: before.tree_digest,
        after_tree_digest: after.tree_digest,
        diff_digest: sha256(digest_buf.as_bytes()),
    }
}

pub(crate) fn run_startup_probe<D: BlockDevice>(
    fs: &RusticFs<D>,
    tree: TreeRef,
    targets: &[String],
    domain: EvidenceDomain,
) -> Result<StartupProbeReport, TrialError> {
    let mut entries = Vec::with_capacity(targets.len());
    let mut all_passed = true;
    for raw in targets {
        let norm = normalize_workspace_path(raw).map_err(|_| TrialError::InvalidScope)?;
        match read_file_opt(fs, tree, &norm)? {
            Some(bytes) => {
                let valid = !bytes.is_empty() && !bytes.starts_with(b"CORRUPT");
                if !valid {
                    all_passed = false;
                }
                entries.push(StartupProbeEntry {
                    target_path: norm,
                    present: true,
                    runnable_or_valid: valid,
                    byte_len: bytes.len() as u64,
                    content_sha256: Some(sha256(&bytes)),
                    detail: if valid {
                        "target artifact present and passed structural startup probe".to_string()
                    } else {
                        "target artifact failed structural startup probe".to_string()
                    },
                });
            }
            None => {
                all_passed = false;
                entries.push(StartupProbeEntry {
                    target_path: norm,
                    present: false,
                    runnable_or_valid: false,
                    byte_len: 0,
                    content_sha256: None,
                    detail: "target artifact missing in tree".to_string(),
                });
            }
        }
    }

    Ok(StartupProbeReport {
        entries,
        all_passed,
        basis: if targets.is_empty() {
            PredictionBasis::Unknown
        } else {
            PredictionBasis::Measured
        },
        domain,
    })
}

pub(crate) fn build_startup_probe_diff(
    before: StartupProbeReport,
    after: StartupProbeReport,
) -> StartupProbeDiff {
    let before_map: BTreeMap<&str, bool> = before
        .entries
        .iter()
        .map(|e| (e.target_path.as_str(), e.runnable_or_valid))
        .collect();
    let mut newly_passing = Vec::new();
    let mut regressions = Vec::new();
    for entry in &after.entries {
        let was_ok = before_map
            .get(entry.target_path.as_str())
            .copied()
            .unwrap_or(false);
        if !was_ok && entry.runnable_or_valid {
            newly_passing.push(entry.target_path.clone());
        } else if was_ok && !entry.runnable_or_valid {
            regressions.push(entry.target_path.clone());
        }
    }
    StartupProbeDiff {
        before,
        after,
        newly_passing,
        regressions,
    }
}

fn read_file_opt<D: BlockDevice>(
    fs: &RusticFs<D>,
    tree: TreeRef,
    path: &str,
) -> Result<Option<Vec<u8>>, TrialError> {
    let st = match fs.stat(TreePath::new(tree, path)) {
        Ok(st) => st,
        Err(FsError::NotFound) => return Ok(None),
        Err(err) => return Err(map_fs_err(err)),
    };
    if st.kind != FileKind::File {
        return Ok(None);
    }
    if st.size > MAX_TRIAL_FILE_BYTES {
        return Err(TrialError::QuotaExceeded);
    }
    let len = usize::try_from(st.size).map_err(|_| TrialError::QuotaExceeded)?;
    let mut buf = vec![0u8; len];
    if len > 0 {
        let n = fs
            .read_at(TreePath::new(tree, path), 0, &mut buf)
            .map_err(map_fs_err)?;
        buf.truncate(n);
    }
    Ok(Some(buf))
}

fn write_file_full<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    tree: TreeRef,
    norm_scope: &str,
    path: &str,
    bytes: &[u8],
    tick: u64,
) -> Result<(), TrialError> {
    ensure_parent_dirs(fs, tree, norm_scope, path, tick)?;
    match fs.stat(TreePath::new(tree, path)) {
        Ok(st) if st.kind == FileKind::File => {
            fs.truncate(TreePath::new(tree, path), 0, tick)
                .map_err(map_fs_err)?;
            if !bytes.is_empty() {
                fs.write_at(TreePath::new(tree, path), 0, bytes, tick)
                    .map_err(map_fs_err)?;
            }
        }
        Ok(_) => return Err(TrialError::Filesystem(FsError::IsDirectory)),
        Err(FsError::NotFound) => {
            fs.create_file(TreePath::new(tree, path), tick)
                .map_err(map_fs_err)?;
            if !bytes.is_empty() {
                fs.write_at(TreePath::new(tree, path), 0, bytes, tick)
                    .map_err(map_fs_err)?;
            }
        }
        Err(err) => return Err(map_fs_err(err)),
    }
    Ok(())
}

fn ensure_parent_dirs<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    tree: TreeRef,
    norm_scope: &str,
    path: &str,
    tick: u64,
) -> Result<(), TrialError> {
    let Some((parent, _)) = path.rsplit_once('/') else {
        return Ok(());
    };
    if parent.is_empty() || parent == norm_scope {
        return Ok(());
    }
    let (mut cur, rel) = if norm_scope == "/" {
        (String::new(), parent.trim_start_matches('/'))
    } else {
        (
            norm_scope.to_string(),
            parent
                .strip_prefix(norm_scope)
                .unwrap_or("")
                .trim_start_matches('/'),
        )
    };
    for seg in rel.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(seg);
        match fs.stat(TreePath::new(tree, &cur)) {
            Ok(st) if st.kind == FileKind::Directory => {}
            Ok(_) => return Err(TrialError::Filesystem(FsError::NotDirectory)),
            Err(FsError::NotFound) => {
                fs.mkdir(TreePath::new(tree, &cur), tick)
                    .map_err(map_fs_err)?;
            }
            Err(err) => return Err(map_fs_err(err)),
        }
    }
    Ok(())
}

pub(crate) fn map_fs_err(err: FsError) -> TrialError {
    match err {
        FsError::QuotaExceeded | FsError::NoSpace => TrialError::QuotaExceeded,
        other => TrialError::Filesystem(other),
    }
}
