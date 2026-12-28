// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `RusticFS` inspection, canonical tree/diff digesting, and
//! path-confinement helpers for Continuum atomic promotion (`#356`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::continuum_privacy::{CallerAuthView, is_hard_excluded_path};
use rustic_agent::intent::is_coarse_tier_token;
use rustic_agent::mission::path_within_scope;
use rustic_crypto::sha256;
use rustic_rbus::normalize_workspace_path;
use rustic_rusticfs::{
    BlockDevice, BranchId, ChangeKind, Error as FsError, FileKind, RusticFs, Stat, TreePath,
    TreeRef,
};

use super::{
    PROMOTION_SCHEMA_VERSION, PlannedOutputExpectation, PromotionAuthority, PromotionError,
};

/// Maximum single file size hashed in memory during promotion verification (16 MiB).
pub(crate) const MAX_VERIFIED_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum directory entries traversed when computing a candidate tree digest.
pub(crate) const MAX_WALKED_ENTRIES: usize = 8_192;

/// Validates and canonicalizes a promotion scope path, rejecting root `/`,
/// coarse tier tokens (`ADR-0002`), and hard-excluded paths (`/vault`, `/etc/shadow`, etc.).
pub(crate) fn validate_promotion_scope(raw_scope: &str) -> Result<String, PromotionError> {
    if raw_scope.trim().is_empty() {
        return Err(PromotionError::InvalidScope);
    }
    if is_coarse_tier_token(raw_scope.trim()) {
        return Err(PromotionError::CoarseTierForbidden);
    }
    let norm = normalize_workspace_path(raw_scope).map_err(|_| PromotionError::InvalidScope)?;
    if norm == "/" {
        return Err(PromotionError::InvalidScope);
    }
    for segment in norm.split('/').filter(|s| !s.is_empty()) {
        if is_coarse_tier_token(segment) {
            return Err(PromotionError::CoarseTierForbidden);
        }
    }
    if is_hard_excluded_path(&norm).is_some() {
        return Err(PromotionError::ForbiddenTargetPath);
    }
    Ok(norm)
}

/// Validates and canonicalizes a single path within `norm_scope`, rejecting any
/// hard-excluded path (`/vault`, `/etc/shadow`, `/etc/keyring`, prompts, raw inputs)
/// or scope escape.
pub(crate) fn validate_scoped_path(
    raw_path: &str,
    norm_scope: &str,
) -> Result<String, PromotionError> {
    let norm = normalize_workspace_path(raw_path).map_err(|_| PromotionError::InvalidScope)?;
    if is_hard_excluded_path(&norm).is_some() {
        return Err(PromotionError::ForbiddenTargetPath);
    }
    if !path_within_scope(&norm, norm_scope) {
        return Err(PromotionError::PathOutsideScope);
    }
    Ok(norm)
}

/// Verifies live `ADR-0002` caller authorization for `norm_path` without coarse tiers.
pub(crate) fn check_authority_for_path(
    authority: &PromotionAuthority,
    norm_path: &str,
) -> Result<(), PromotionError> {
    if !authority.authority_valid {
        return Err(PromotionError::AuthorityRevoked);
    }
    if !authority.hardware_confirmed {
        return Err(PromotionError::HardwareConfirmationRequired);
    }
    if is_coarse_tier_token(&authority.caller.space_id) {
        return Err(PromotionError::CoarseTierForbidden);
    }
    if is_hard_excluded_path(norm_path).is_some() {
        return Err(PromotionError::ForbiddenTargetPath);
    }
    for revoked in &authority.revoked_scopes {
        if let Ok(norm_rev) = normalize_workspace_path(revoked)
            && path_within_scope(norm_path, &norm_rev)
        {
            return Err(PromotionError::AuthorityRevoked);
        }
    }
    if !caller_authorizes_path(&authority.caller, norm_path) {
        return Err(PromotionError::AuthorityRevoked);
    }
    Ok(())
}

fn caller_authorizes_path(caller: &CallerAuthView, norm_path: &str) -> bool {
    if caller.space_id.trim().is_empty() || is_coarse_tier_token(caller.space_id.trim()) {
        return false;
    }
    if is_hard_excluded_path(norm_path).is_some() {
        return false;
    }
    if caller.is_admin && caller.authorized_scopes.is_empty() {
        return true;
    }
    caller.authorized_scopes.iter().any(|raw| {
        !is_coarse_tier_token(raw.trim())
            && normalize_workspace_path(raw)
                .ok()
                .is_some_and(|scope| scope != "/" && path_within_scope(norm_path, &scope))
    })
}

/// Reads the current `Stat.generation` for `path` in `tree`, returning `0` when absent.
pub(crate) fn stat_generation_or_zero<D: BlockDevice>(
    fs: &RusticFs<D>,
    tree: TreeRef,
    path: &str,
) -> Result<u64, PromotionError> {
    match fs.stat(TreePath::new(tree, path)) {
        Ok(st) => Ok(st.generation),
        Err(FsError::NotFound) => Ok(0),
        Err(err) => Err(PromotionError::Filesystem(err)),
    }
}

/// Reads full bytes of a regular file in `tree`, returning `Ok(None)` if absent.
pub(crate) fn read_file_bytes_opt<D: BlockDevice>(
    fs: &RusticFs<D>,
    tree: TreeRef,
    path: &str,
) -> Result<Option<(Stat, Vec<u8>)>, PromotionError> {
    let st = match fs.stat(TreePath::new(tree, path)) {
        Ok(st) => st,
        Err(FsError::NotFound) => return Ok(None),
        Err(err) => return Err(PromotionError::Filesystem(err)),
    };
    if st.kind != FileKind::File {
        return Ok(None);
    }
    if st.size > MAX_VERIFIED_FILE_BYTES {
        return Err(PromotionError::Filesystem(FsError::TooManyChanges));
    }
    let len = usize::try_from(st.size).map_err(|_| PromotionError::Filesystem(FsError::NoSpace))?;
    let mut buf = vec![0u8; len];
    if len > 0 {
        let got = fs
            .read_at(TreePath::new(tree, path), 0, &mut buf)
            .map_err(PromotionError::Filesystem)?;
        buf.truncate(got);
    }
    Ok(Some((st, buf)))
}

/// Returns the SHA-256 digest of a regular file in `tree`, or `None` if absent.
pub(crate) fn file_sha256_opt<D: BlockDevice>(
    fs: &RusticFs<D>,
    tree: TreeRef,
    path: &str,
) -> Result<Option<[u8; 32]>, PromotionError> {
    match read_file_bytes_opt(fs, tree, path)? {
        Some((_, bytes)) => Ok(Some(sha256(&bytes))),
        None => Ok(None),
    }
}

/// Computes a deterministic SHA-256 digest over the entire subtree rooted at `scope`
/// inside `tree` (used to pin `candidate_tree_digest` on `TreeRef::Branch(branch_id)`).
pub fn compute_tree_digest<D: BlockDevice>(
    fs: &RusticFs<D>,
    tree: TreeRef,
    scope: &str,
) -> Result<[u8; 32], PromotionError> {
    let norm_scope = validate_promotion_scope(scope)?;
    let mut entries = BTreeMap::<String, (FileKind, u64, [u8; 32])>::new();
    let mut stack = vec![norm_scope.clone()];
    let mut visited = 0usize;

    while let Some(dir) = stack.pop() {
        let children = fs
            .readdir(TreePath::new(tree, &dir))
            .map_err(PromotionError::Filesystem)?;
        for child in children {
            visited = visited.saturating_add(1);
            if visited > MAX_WALKED_ENTRIES {
                return Err(PromotionError::Filesystem(FsError::TooManyChanges));
            }
            let full = join_path(&dir, &child.name);
            match child.kind {
                FileKind::Directory => {
                    entries.insert(full.clone(), (FileKind::Directory, 0, [0u8; 32]));
                    stack.push(full);
                }
                FileKind::File => {
                    let digest = file_sha256_opt(fs, tree, &full)?.unwrap_or([0u8; 32]);
                    entries.insert(full, (FileKind::File, child.size, digest));
                }
                FileKind::Symlink => {
                    entries.insert(full, (FileKind::Symlink, child.size, [0u8; 32]));
                }
            }
        }
    }

    let mut payload = Vec::new();
    payload.extend_from_slice(PROMOTION_SCHEMA_VERSION.as_bytes());
    payload.extend_from_slice(b"\0tree\0");
    payload.extend_from_slice(norm_scope.as_bytes());
    payload.push(0);
    for (path, (kind, size, digest)) in entries {
        payload.extend_from_slice(path.as_bytes());
        payload.push(0);
        payload.push(file_kind_tag(kind));
        payload.extend_from_slice(&size.to_le_bytes());
        payload.extend_from_slice(&digest);
    }
    Ok(sha256(&payload))
}

/// Computes a deterministic SHA-256 digest over the exact reviewed diff of `branch_id`
/// (`fs.branch_changes(branch_id)` plus base/candidate content SHA-256 digests).
pub fn compute_reviewed_diff_digest<D: BlockDevice>(
    fs: &RusticFs<D>,
    branch_id: BranchId,
) -> Result<[u8; 32], PromotionError> {
    let changes = fs
        .branch_changes(branch_id)
        .map_err(PromotionError::Filesystem)?;
    let mut payload = Vec::new();
    payload.extend_from_slice(PROMOTION_SCHEMA_VERSION.as_bytes());
    payload.extend_from_slice(b"\0diff\0");
    payload.extend_from_slice(&branch_id.to_le_bytes());
    payload.extend_from_slice(&(changes.len() as u64).to_le_bytes());

    for change in &changes {
        payload.extend_from_slice(change.path.as_bytes());
        payload.push(0);
        if let Some(old_path) = &change.old_path {
            payload.extend_from_slice(old_path.as_bytes());
        }
        payload.push(0);
        payload.push(change_kind_tag(change.kind));
        payload.push(file_kind_tag(change.file_kind));

        let base_path = change.old_path.as_deref().unwrap_or(&change.path);
        let old_digest = if change.file_kind == FileKind::File {
            file_sha256_opt(fs, TreeRef::BranchBase(branch_id), base_path)?
        } else {
            None
        };
        let new_digest = if change.file_kind == FileKind::File {
            file_sha256_opt(fs, TreeRef::Branch(branch_id), &change.path)?
        } else {
            None
        };
        encode_opt_digest(&mut payload, old_digest);
        encode_opt_digest(&mut payload, new_digest);
    }
    Ok(sha256(&payload))
}

/// Collects exact pre-commit live digests and planned post-commit candidate digests for every
/// regular file touched by `branch_id`, so both post-commit verification and restart
/// reconciliation can deterministically tell old vs. new vs. uncertain state.
pub(crate) fn snapshot_planned_outputs<D: BlockDevice>(
    fs: &RusticFs<D>,
    branch_id: BranchId,
    norm_scope: &str,
) -> Result<(Vec<PlannedOutputExpectation>, Vec<String>), PromotionError> {
    let changes = fs
        .branch_changes(branch_id)
        .map_err(PromotionError::Filesystem)?;
    let mut expectations = Vec::new();
    let mut revertible_paths = Vec::new();

    for change in &changes {
        let norm_path = validate_scoped_path(&change.path, norm_scope)?;
        if let Some(old_path) = &change.old_path {
            let norm_old = validate_scoped_path(old_path, norm_scope)?;
            if !revertible_paths.iter().any(|p| p == &norm_old) {
                revertible_paths.push(norm_old.clone());
            }
            if change.file_kind == FileKind::File {
                let pre = file_sha256_opt(fs, TreeRef::Live, &norm_old)?;
                let post = file_sha256_opt(fs, TreeRef::Branch(branch_id), &norm_old)?;
                expectations.push(PlannedOutputExpectation {
                    path: norm_old,
                    pre_commit_sha256: pre,
                    expected_sha256: post,
                });
            }
        }
        if !revertible_paths.iter().any(|p| p == &norm_path) {
            revertible_paths.push(norm_path.clone());
        }
        if change.file_kind == FileKind::File {
            let pre = file_sha256_opt(fs, TreeRef::Live, &norm_path)?;
            let post = file_sha256_opt(fs, TreeRef::Branch(branch_id), &norm_path)?;
            expectations.push(PlannedOutputExpectation {
                path: norm_path,
                pre_commit_sha256: pre,
                expected_sha256: post,
            });
        }
    }

    revertible_paths.sort();
    expectations.sort_by(|a, b| a.path.cmp(&b.path));
    expectations.dedup_by(|a, b| a.path == b.path);
    Ok((expectations, revertible_paths))
}

fn join_path(dir: &str, name: &str) -> String {
    if dir == "/" {
        format!("/{name}")
    } else {
        format!("{dir}/{name}")
    }
}

const fn file_kind_tag(kind: FileKind) -> u8 {
    match kind {
        FileKind::File => 1,
        FileKind::Directory => 2,
        FileKind::Symlink => 3,
    }
}

const fn change_kind_tag(kind: ChangeKind) -> u8 {
    match kind {
        ChangeKind::Added => 1,
        ChangeKind::Removed => 2,
        ChangeKind::Modified => 3,
        ChangeKind::Moved { modified: false } => 4,
        ChangeKind::Moved { modified: true } => 5,
    }
}

fn encode_opt_digest(out: &mut Vec<u8>, digest: Option<[u8; 32]>) {
    match digest {
        Some(d) => {
            out.push(1);
            out.extend_from_slice(&d);
        }
        None => out.push(0),
    }
}

/// Formats a 32-byte digest as lowercase hex (helper for human-readable records).
pub(crate) fn hex_digest(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Sanitizes short single-line identifiers for journal storage.
pub(crate) fn sanitize_short_id(raw: &str, max_len: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > max_len {
        return None;
    }
    if trimmed
        .bytes()
        .any(|b| !(0x21..=0x7e).contains(&b) || b == b'|')
    {
        return None;
    }
    Some(trimmed.to_string())
}
