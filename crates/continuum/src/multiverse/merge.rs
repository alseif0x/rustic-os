// SPDX-License-Identifier: Apache-2.0
//! Selective file revalidation, combined-check digest binding, and atomic scoped 3-way
//! promotion of chosen files from a Multiverse trial into the live `RusticFS` tree (`#302`).

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::continuum_privacy::{
    CallerAuthView, contains_sensitive_marker, is_hard_excluded_path,
};
use rustic_agent::intent::is_coarse_tier_token;
use rustic_agent::mission::path_within_scope;
use rustic_crypto::sha256;
use rustic_rbus::normalize_workspace_path;
use rustic_rusticfs::{
    BlockDevice, BranchId, Conflict, ConflictReason, Error as FsError, FileKind, MergeOutcome,
    RusticFs, TreePath, TreeRef,
};

use super::{
    MULTIVERSE_SCHEMA_VERSION, MultiverseError, MultiverseManager, TrialBranchManifest, TrialState,
};

/// Maximum single file size read during Multiverse inspection/selective merge (16 MiB).
const MAX_TRIAL_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Content and metadata snapshot of a regular file in one `RusticFS` tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct FileSnapshot {
    pub generation: u64,
    pub size: u64,
    pub sha256: [u8; 32],
    pub bytes: Vec<u8>,
}

/// Request to selectively merge one or more chosen files from an active trial into `Live`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectiveMergeRequest {
    pub trial_id: u64,
    pub selected_paths: Vec<String>,
    /// Mandatory when `selected_paths.len() > 1`: fresh SHA-256 digest returned by
    /// [`compute_combined_check_digest`] proving the combined file set was freshly verified
    /// against the current live base.
    pub combined_check_digest: Option<[u8; 32]>,
    pub caller: CallerAuthView,
    pub authority_valid: bool,
}

/// Outcome of [`MultiverseManager::promote_selected_files`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectiveMergeOutcome {
    /// Selected files were atomically promoted into `Live` via `RusticFS` 3-way merge.
    Promoted {
        trial_id: u64,
        merged_paths: Vec<String>,
        merge_generation: u64,
        combined_check_verified: bool,
    },
    /// One or more selected files conflicted with concurrent live edits; `Live` untouched.
    Conflicts {
        trial_id: u64,
        conflicts: Vec<Conflict>,
    },
}

/// Reads a regular file's generation, size, bytes, and SHA-256 digest from `tree`.
pub(crate) fn file_snapshot<D: BlockDevice>(
    fs: &RusticFs<D>,
    tree: TreeRef,
    path: &str,
) -> Result<Option<FileSnapshot>, MultiverseError> {
    let st = match fs.stat(TreePath::new(tree, path)) {
        Ok(st) => st,
        Err(FsError::NotFound) => return Ok(None),
        Err(err) => return Err(MultiverseError::Filesystem(err)),
    };
    if st.kind != FileKind::File {
        return Ok(None);
    }
    if st.size > MAX_TRIAL_FILE_BYTES {
        return Err(MultiverseError::QuotaExceeded);
    }
    let len = usize::try_from(st.size).map_err(|_| MultiverseError::QuotaExceeded)?;
    let mut bytes = vec![0u8; len];
    if len > 0 {
        let got = fs
            .read_at(TreePath::new(tree, path), 0, &mut bytes)
            .map_err(MultiverseError::Filesystem)?;
        bytes.truncate(got);
    }
    let digest = sha256(&bytes);
    Ok(Some(FileSnapshot {
        generation: st.generation,
        size: st.size,
        sha256: digest,
        bytes,
    }))
}

/// Writes full bytes to `path` inside `tree`, creating missing parent directories inside `scope`.
pub(crate) fn write_file_full<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    tree: TreeRef,
    scope: &str,
    path: &str,
    data: &[u8],
    tick: u64,
) -> Result<(), MultiverseError> {
    ensure_parent_dirs(fs, tree, scope, path, tick)?;
    match fs.stat(TreePath::new(tree, path)) {
        Ok(st) if st.kind == FileKind::File => {
            fs.truncate(TreePath::new(tree, path), 0, tick)
                .map_err(map_fs_err)?;
            if !data.is_empty() {
                fs.write_at(TreePath::new(tree, path), 0, data, tick)
                    .map_err(map_fs_err)?;
            }
        }
        Ok(_) => return Err(MultiverseError::Filesystem(FsError::IsDirectory)),
        Err(FsError::NotFound) => {
            fs.create_file(TreePath::new(tree, path), tick)
                .map_err(map_fs_err)?;
            if !data.is_empty() {
                fs.write_at(TreePath::new(tree, path), 0, data, tick)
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
    scope: &str,
    path: &str,
    tick: u64,
) -> Result<(), MultiverseError> {
    let Some((parent, _)) = path.rsplit_once('/') else {
        return Ok(());
    };
    if parent.is_empty() || parent == scope || !path_within_scope(parent, scope) {
        return Ok(());
    }
    let rel = parent
        .strip_prefix(scope)
        .unwrap_or("")
        .trim_start_matches('/');
    let mut cur = scope.to_string();
    for seg in rel.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(seg);
        match fs.stat(TreePath::new(tree, &cur)) {
            Ok(st) if st.kind == FileKind::Directory => {}
            Ok(_) => return Err(MultiverseError::Filesystem(FsError::NotDirectory)),
            Err(FsError::NotFound) => {
                fs.mkdir(TreePath::new(tree, &cur), tick)
                    .map_err(map_fs_err)?;
            }
            Err(err) => return Err(map_fs_err(err)),
        }
    }
    Ok(())
}

pub(crate) fn map_fs_err(err: FsError) -> MultiverseError {
    match err {
        FsError::QuotaExceeded | FsError::NoSpace => MultiverseError::QuotaExceeded,
        other => MultiverseError::Filesystem(other),
    }
}

/// Returns `true` if `norm_path` is permitted to be exported/merged from `manifest`.
pub(crate) fn is_path_exportable(manifest: &TrialBranchManifest, norm_path: &str) -> bool {
    if is_hard_excluded_path(norm_path).is_some() || contains_sensitive_marker(norm_path, &[]) {
        return false;
    }
    if !path_within_scope(norm_path, &manifest.scope) {
        return false;
    }
    if manifest.exportable_paths.is_empty() {
        return true;
    }
    manifest
        .exportable_paths
        .iter()
        .any(|allowed| path_within_scope(norm_path, allowed))
}

fn canonicalize_selection(
    manifest: &TrialBranchManifest,
    selected_paths: &[String],
) -> Result<Vec<String>, MultiverseError> {
    if selected_paths.is_empty() {
        return Err(MultiverseError::InvalidSelection);
    }
    let mut out = Vec::with_capacity(selected_paths.len());
    for raw in selected_paths {
        let norm = normalize_workspace_path(raw).map_err(|_| MultiverseError::InvalidSelection)?;
        if is_hard_excluded_path(&norm).is_some() {
            return Err(MultiverseError::ExcludedPathForbidden);
        }
        if contains_sensitive_marker(&norm, &[]) {
            return Err(MultiverseError::SecretsOrGrantsExcluded);
        }
        if !path_within_scope(&norm, &manifest.scope) {
            return Err(MultiverseError::PathOutsideScope);
        }
        if !is_path_exportable(manifest, &norm) {
            return Err(MultiverseError::PathNotExportable);
        }
        if !out.iter().any(|p| p == &norm) {
            out.push(norm);
        }
    }
    out.sort();
    Ok(out)
}

fn verify_caller_authority(
    caller: &CallerAuthView,
    authority_valid: bool,
    norm_path: &str,
) -> Result<(), MultiverseError> {
    if !authority_valid || caller.space_id.trim().is_empty() {
        return Err(MultiverseError::AuthorityRevoked);
    }
    if is_coarse_tier_token(caller.space_id.trim()) {
        return Err(MultiverseError::CoarseTierForbidden);
    }
    if is_hard_excluded_path(norm_path).is_some() {
        return Err(MultiverseError::ExcludedPathForbidden);
    }
    if caller.is_admin && caller.authorized_scopes.is_empty() {
        return Ok(());
    }
    let authorized = caller.authorized_scopes.iter().any(|raw| {
        !is_coarse_tier_token(raw.trim())
            && normalize_workspace_path(raw)
                .ok()
                .is_some_and(|scope| scope != "/" && path_within_scope(norm_path, &scope))
    });
    if !authorized {
        return Err(MultiverseError::AuthorityRevoked);
    }
    Ok(())
}

/// Computes the fresh combined verification digest binding `selected_paths`, their current live
/// revisions/digests, and their candidate trial revisions/digests.
///
/// Required whenever merging multiple files together (`selected_paths.len() > 1`) so stale
/// combined verification checks fail closed if either `Live` or the trial moved.
pub fn compute_combined_check_digest<D: BlockDevice>(
    fs: &RusticFs<D>,
    manager: &MultiverseManager,
    trial_id: u64,
    selected_paths: &[String],
) -> Result<[u8; 32], MultiverseError> {
    let entry = manager
        .get_entry(trial_id)
        .ok_or(MultiverseError::TrialNotFound)?;
    if entry.manifest.state != TrialState::Active {
        return Err(MultiverseError::TrialNotActive);
    }
    let paths = canonicalize_selection(&entry.manifest, selected_paths)?;
    compute_combined_digest_inner(fs, trial_id, entry.manifest.branch_id, &paths)
}

fn compute_combined_digest_inner<D: BlockDevice>(
    fs: &RusticFs<D>,
    trial_id: u64,
    branch_id: BranchId,
    norm_paths: &[String],
) -> Result<[u8; 32], MultiverseError> {
    let mut payload = Vec::new();
    payload.extend_from_slice(MULTIVERSE_SCHEMA_VERSION.as_bytes());
    payload.extend_from_slice(b"\0combined-check\0");
    payload.extend_from_slice(&trial_id.to_le_bytes());
    payload.extend_from_slice(&branch_id.to_le_bytes());
    payload.extend_from_slice(&(norm_paths.len() as u64).to_le_bytes());

    for path in norm_paths {
        payload.extend_from_slice(path.as_bytes());
        payload.push(0);
        encode_snap(&mut payload, file_snapshot(fs, TreeRef::Live, path)?);
        encode_snap(
            &mut payload,
            file_snapshot(fs, TreeRef::Branch(branch_id), path)?,
        );
    }
    Ok(sha256(&payload))
}

fn encode_snap(out: &mut Vec<u8>, snap: Option<FileSnapshot>) {
    match snap {
        Some(s) => {
            out.push(1);
            out.extend_from_slice(&s.generation.to_le_bytes());
            out.extend_from_slice(&s.size.to_le_bytes());
            out.extend_from_slice(&s.sha256);
        }
        None => out.push(0),
    }
}

/// Revalidates every selected file against current `Live`, enforces fresh combined verification
/// when merging `> 1` files, blocks secrets/excluded targets, and atomically promotes non-conflicting
/// selections via a real scoped `RusticFS` 3-way merge preserving unrelated live edits.
pub(crate) fn execute_selective_merge<D: BlockDevice>(
    manager: &MultiverseManager,
    fs: &mut RusticFs<D>,
    req: &SelectiveMergeRequest,
    now_tick: u64,
) -> Result<SelectiveMergeOutcome, MultiverseError> {
    let entry = manager
        .get_entry(req.trial_id)
        .ok_or(MultiverseError::TrialNotFound)?;
    let manifest = &entry.manifest;
    if manifest.state != TrialState::Active {
        return Err(MultiverseError::TrialNotActive);
    }
    if now_tick
        >= manifest
            .created_tick
            .saturating_add(manifest.lifetime_ticks)
    {
        return Err(MultiverseError::TrialExpired);
    }

    verify_caller_authority(&req.caller, req.authority_valid, &manifest.scope)?;
    let norm_paths = canonicalize_selection(manifest, &req.selected_paths)?;
    for path in &norm_paths {
        verify_caller_authority(&req.caller, req.authority_valid, path)?;
    }

    // Combined verification check is mandatory whenever merging multiple files together.
    let combined_check_verified = if norm_paths.len() > 1 {
        let Some(provided) = req.combined_check_digest else {
            return Err(MultiverseError::CombinedVerificationRequired);
        };
        let expected =
            compute_combined_digest_inner(fs, req.trial_id, manifest.branch_id, &norm_paths)?;
        if provided != expected {
            return Err(MultiverseError::CombinedVerificationMismatch);
        }
        true
    } else {
        false
    };

    // 3-way revalidation: compare BranchBase(trial) vs Live vs Branch(trial) per selected path.
    let mut conflicts = Vec::new();
    let mut staged_ops: Vec<(String, Option<Vec<u8>>)> = Vec::with_capacity(norm_paths.len());

    for path in &norm_paths {
        let base_snap = file_snapshot(fs, TreeRef::BranchBase(manifest.branch_id), path)?;
        let trial_snap = file_snapshot(fs, TreeRef::Branch(manifest.branch_id), path)?;
        let live_snap = file_snapshot(fs, TreeRef::Live, path)?;

        // Never merge credential/secret markers hidden inside file content.
        if let Some(ref ts) = trial_snap
            && let Ok(text) = core::str::from_utf8(&ts.bytes)
            && contains_sensitive_marker(text, &[])
        {
            return Err(MultiverseError::SecretsOrGrantsExcluded);
        }

        let base_digest = base_snap.as_ref().map(|s| s.sha256);
        let trial_digest = trial_snap.as_ref().map(|s| s.sha256);
        let live_digest = live_snap.as_ref().map(|s| s.sha256);

        if trial_digest == base_digest {
            return Err(MultiverseError::PathUnchangedInTrial);
        }

        if live_digest != base_digest && live_digest != trial_digest {
            let reason = if base_digest.is_none() && live_digest.is_some() {
                ConflictReason::NameTaken
            } else {
                ConflictReason::BothChanged
            };
            conflicts.push(Conflict {
                path: path.clone(),
                reason,
            });
            continue;
        }

        staged_ops.push((path.clone(), trial_snap.map(|s| s.bytes)));
    }

    if !conflicts.is_empty() {
        return Ok(SelectiveMergeOutcome::Conflicts {
            trial_id: req.trial_id,
            conflicts,
        });
    }

    // Apply ONLY selected files inside a clean disposable RusticFS staging branch rooted at Live,
    // seal it, and commit atomically in a single RusticFS 3-way branch_merge superblock commit.
    let staging = fs
        .branch_create(&manifest.scope, now_tick)
        .map_err(map_fs_err)?;
    let staging_id = staging.id;

    let stage_result = (|| -> Result<u64, MultiverseError> {
        for (path, bytes_opt) in &staged_ops {
            match bytes_opt {
                Some(bytes) => {
                    write_file_full(
                        fs,
                        TreeRef::Branch(staging_id),
                        &manifest.scope,
                        path,
                        bytes,
                        now_tick,
                    )?;
                }
                None => match fs.unlink(TreePath::new(TreeRef::Branch(staging_id), path), now_tick)
                {
                    Ok(()) | Err(FsError::NotFound) => {}
                    Err(err) => return Err(map_fs_err(err)),
                },
            }
        }
        fs.branch_seal(staging_id).map_err(map_fs_err)
    })();

    let sealed_gen = match stage_result {
        Ok(generation) => generation,
        Err(err) => {
            let _ = fs.branch_drop(staging_id);
            return Err(err);
        }
    };

    let merge_res = fs
        .branch_merge(staging_id, sealed_gen, now_tick)
        .map_err(map_fs_err);
    match merge_res {
        Ok(MergeOutcome::Applied { generation, .. }) => {
            // Reclaim the internal staging branch slot immediately; merged live state stays durable.
            fs.branch_drop(staging_id).map_err(map_fs_err)?;
            Ok(SelectiveMergeOutcome::Promoted {
                trial_id: req.trial_id,
                merged_paths: norm_paths,
                merge_generation: generation,
                combined_check_verified,
            })
        }
        Ok(MergeOutcome::Conflicts(merge_conflicts)) => {
            let _ = fs.branch_drop(staging_id);
            Ok(SelectiveMergeOutcome::Conflicts {
                trial_id: req.trial_id,
                conflicts: merge_conflicts,
            })
        }
        Ok(MergeOutcome::HeadMoved { .. }) => {
            let _ = fs.branch_drop(staging_id);
            Err(MultiverseError::StagingHeadMoved)
        }
        Err(err) => {
            let _ = fs.branch_drop(staging_id);
            Err(err)
        }
    }
}
