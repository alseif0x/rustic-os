// SPDX-License-Identifier: Apache-2.0
//! `RusticFs<D>` baseline snapshots, post-reboot branch reconciliation, grant/quota validators,
//! and branch-confined file I/O helpers for `#270` Disposable Ghost Apps.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_agent::continuum_privacy::{contains_sensitive_marker, is_hard_excluded_path};
use rustic_agent::hex_encode_digest;
use rustic_agent::intent::is_coarse_tier_token;
use rustic_crypto::sha256;
use rustic_rbus::normalize_workspace_path;
use rustic_rusticfs::{
    BlockDevice, BranchId, BranchState, Error as FsError, FileKind, RusticFs, TreePath, TreeRef,
};

use super::{
    GHOST_APPS_SCHEMA_VERSION, GhostDocumentGrant, GhostError, GhostQuotas, RebootReconcileReport,
    STARTUP_ENTRIES_DIR,
};

const MAX_GHOST_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_BASELINE_ENTRIES: usize = 8_192;

/// Pre-session byte-identical baseline of live installed inventory and startup entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveStateBaseline {
    pub inventory_files: BTreeMap<String, [u8; 32]>,
    pub inventory_digest: [u8; 32],
    pub startup_files: BTreeMap<String, [u8; 32]>,
    pub startup_digest: [u8; 32],
}

/// Captures a byte-exact baseline of live installed inventory (`/var/pkg`, `/apps`, `/opt`,
/// `/bin`) and startup entries (`/etc/startup`) on `TreeRef::Live`.
pub fn capture_live_baseline<D: BlockDevice>(
    fs: &RusticFs<D>,
) -> Result<LiveStateBaseline, GhostError> {
    let mut inventory_files = BTreeMap::new();
    for root in ["/var/pkg", "/apps", "/opt", "/bin"] {
        collect_digests(fs, TreeRef::Live, root, &mut inventory_files)?;
    }
    let inventory_digest = digest_file_map("inventory", &inventory_files);

    let mut startup_files = BTreeMap::new();
    collect_digests(fs, TreeRef::Live, STARTUP_ENTRIES_DIR, &mut startup_files)?;
    let startup_digest = digest_file_map("startup", &startup_files);

    Ok(LiveStateBaseline {
        inventory_files,
        inventory_digest,
        startup_files,
        startup_digest,
    })
}

/// Reconciles abandoned Ghost App CoW branches on a freshly remounted `RusticFs<D>` after an
/// abrupt power loss or reboot, reclaiming all unmerged ghost branches and proving live
/// inventory and startup entries remain byte-identical to `pre_session_baseline`.
pub fn reconcile_ghost_after_reboot<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    ghost_branch_ids: &[BranchId],
    pre_session_baseline: &LiveStateBaseline,
) -> Result<RebootReconcileReport, GhostError> {
    let mut reclaimed = Vec::new();
    for &bid in ghost_branch_ids {
        match fs.branch_info(bid) {
            Ok(info) if info.state != BranchState::Merged => {
                fs.branch_drop(bid).map_err(map_fs_err)?;
                reclaimed.push(bid);
            }
            Ok(_) | Err(FsError::NotFound) => {}
            Err(err) => return Err(map_fs_err(err)),
        }
    }
    fs.fsck().map_err(map_fs_err)?;
    let after = capture_live_baseline(fs)?;
    Ok(RebootReconcileReport {
        schema_version: GHOST_APPS_SCHEMA_VERSION.to_string(),
        reclaimed_branch_ids: reclaimed,
        live_inventory_identical: after.inventory_digest == pre_session_baseline.inventory_digest
            && after.inventory_files == pre_session_baseline.inventory_files,
        startup_entries_identical: after.startup_digest == pre_session_baseline.startup_digest
            && after.startup_files == pre_session_baseline.startup_files,
        fsck_clean: true,
    })
}

pub(crate) fn validate_quotas(quotas: &GhostQuotas) -> Result<(), GhostError> {
    if quotas.max_storage_bytes == 0 || quotas.max_lifetime_ticks == 0 {
        return Err(GhostError::InvalidQuotas(
            "storage and lifetime quotas must be > 0".to_string(),
        ));
    }
    if quotas.max_descendant_processes == 0 || quotas.max_open_handles == 0 {
        return Err(GhostError::InvalidQuotas(
            "process and handle quotas must be > 0".to_string(),
        ));
    }
    for dev in &quotas.permitted_devices {
        let lower = dev.trim().to_ascii_lowercase();
        if lower.is_empty()
            || lower.starts_with("physical:")
            || lower.starts_with("/dev/nvme")
            || lower.starts_with("/dev/usb")
            || lower.starts_with("/dev/pci")
            || lower.contains("passthrough")
        {
            return Err(GhostError::InvalidQuotas(
                "physical hardware device passthrough is forbidden for Ghost Apps".to_string(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_single_document_grant(
    grant: &GhostDocumentGrant,
    now_tick: u64,
) -> Result<String, GhostError> {
    if !grant.temporary_trial_grant {
        return Err(GhostError::InvalidGrant(
            "Ghost document grant must be explicitly marked temporary_trial_grant=true".to_string(),
        ));
    }
    if grant.grant_id == 0 || now_tick >= grant.expires_tick {
        return Err(GhostError::InvalidGrant(
            "grant_id must be > 0 and grant must not be expired".to_string(),
        ));
    }
    if grant.document_path.contains('*') {
        return Err(GhostError::InvalidGrant(
            "wildcard document grants are forbidden".to_string(),
        ));
    }
    let norm = normalize_workspace_path(&grant.document_path)
        .map_err(|_| GhostError::InvalidGrant("invalid document path".to_string()))?;
    if norm == "/" {
        return Err(GhostError::InvalidGrant(
            "root path cannot be granted as a single document".to_string(),
        ));
    }
    for seg in norm.split('/').filter(|s| !s.is_empty()) {
        if is_coarse_tier_token(seg) {
            return Err(GhostError::CoarseTierForbidden);
        }
    }
    if is_hard_excluded_path(&norm).is_some() || contains_sensitive_marker(&norm, &[]) {
        return Err(GhostError::ExcludedPathForbidden(norm));
    }
    Ok(norm)
}

pub(crate) fn validate_ghost_root(raw: &str) -> Result<String, GhostError> {
    let norm = normalize_workspace_path(raw)
        .map_err(|_| GhostError::InvalidQuotas("invalid ghost_root path".to_string()))?;
    if norm == "/" || is_hard_excluded_path(&norm).is_some() {
        return Err(GhostError::InvalidQuotas(
            "ghost_root must be a dedicated non-root, non-vault directory".to_string(),
        ));
    }
    Ok(norm)
}

pub(crate) fn is_forbidden_export_destination(norm_path: &str) -> bool {
    const FORBIDDEN: [&str; 8] = [
        "/var/pkg",
        "/etc/startup",
        "/etc/sys",
        "/bin",
        "/usr",
        "/lib",
        "/boot",
        "/var/ghost",
    ];
    FORBIDDEN.iter().any(|pfx| {
        norm_path == *pfx
            || norm_path
                .strip_prefix(*pfx)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

fn collect_digests<D: BlockDevice>(
    fs: &RusticFs<D>,
    tree: TreeRef,
    root: &str,
    out: &mut BTreeMap<String, [u8; 32]>,
) -> Result<(), GhostError> {
    match fs.stat(TreePath::new(tree, root)) {
        Ok(st) if st.kind == FileKind::Directory => {}
        Ok(_) | Err(FsError::NotFound) => return Ok(()),
        Err(err) => return Err(map_fs_err(err)),
    }
    let mut stack = vec![root.to_string()];
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        let children = match fs.readdir(TreePath::new(tree, &dir)) {
            Ok(c) => c,
            Err(FsError::NotFound) => continue,
            Err(err) => return Err(map_fs_err(err)),
        };
        for child in children {
            visited = visited.saturating_add(1);
            if visited > MAX_BASELINE_ENTRIES {
                return Err(GhostError::QuotaExceeded);
            }
            let full = format!("{dir}/{}", child.name);
            match child.kind {
                FileKind::Directory => stack.push(full),
                FileKind::File => {
                    if let Some(bytes) = read_file_bytes(fs, tree, &full)? {
                        out.insert(full, sha256(&bytes));
                    }
                }
                FileKind::Symlink => {}
            }
        }
    }
    Ok(())
}

fn digest_file_map(label: &str, files: &BTreeMap<String, [u8; 32]>) -> [u8; 32] {
    let mut buf = String::new();
    let _ = writeln!(buf, "ghost-baseline:{label}");
    for (path, dig) in files {
        let _ = writeln!(buf, "{path}:{}", hex_encode_digest(dig));
    }
    sha256(buf.as_bytes())
}

pub(crate) fn read_file_bytes<D: BlockDevice>(
    fs: &RusticFs<D>,
    tree: TreeRef,
    path: &str,
) -> Result<Option<Vec<u8>>, GhostError> {
    let st = match fs.stat(TreePath::new(tree, path)) {
        Ok(st) => st,
        Err(FsError::NotFound) => return Ok(None),
        Err(err) => return Err(map_fs_err(err)),
    };
    if st.kind != FileKind::File {
        return Ok(None);
    }
    if st.size > MAX_GHOST_FILE_BYTES {
        return Err(GhostError::QuotaExceeded);
    }
    let len = usize::try_from(st.size).map_err(|_| GhostError::QuotaExceeded)?;
    let mut buf = vec![0u8; len];
    if len > 0 {
        let got = fs
            .read_at(TreePath::new(tree, path), 0, &mut buf)
            .map_err(map_fs_err)?;
        buf.truncate(got);
    }
    Ok(Some(buf))
}

pub(crate) fn ensure_dir_live<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    abs_dir: &str,
    tick: u64,
) -> Result<(), GhostError> {
    let mut cur = String::new();
    for seg in abs_dir.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(seg);
        match fs.stat(TreePath::new(TreeRef::Live, &cur)) {
            Ok(st) if st.kind == FileKind::Directory => {}
            Ok(_) => return Err(GhostError::Filesystem(FsError::NotDirectory)),
            Err(FsError::NotFound) => {
                fs.mkdir(TreePath::new(TreeRef::Live, &cur), tick)
                    .map_err(map_fs_err)?;
            }
            Err(err) => return Err(map_fs_err(err)),
        }
    }
    Ok(())
}

pub(crate) fn ensure_dir_in_branch<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    tree: TreeRef,
    scope: &str,
    abs_dir: &str,
    tick: u64,
) -> Result<(), GhostError> {
    let rel = abs_dir
        .strip_prefix(scope)
        .unwrap_or("")
        .trim_start_matches('/');
    let mut cur = scope.to_string();
    for seg in rel.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(seg);
        match fs.stat(TreePath::new(tree, &cur)) {
            Ok(st) if st.kind == FileKind::Directory => {}
            Ok(_) => return Err(GhostError::Filesystem(FsError::NotDirectory)),
            Err(FsError::NotFound) => {
                fs.mkdir(TreePath::new(tree, &cur), tick)
                    .map_err(map_fs_err)?;
            }
            Err(err) => return Err(map_fs_err(err)),
        }
    }
    Ok(())
}

pub(crate) fn write_file_in_scope<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    tree: TreeRef,
    scope: &str,
    abs_path: &str,
    bytes: &[u8],
    tick: u64,
) -> Result<(), GhostError> {
    if let Some((parent, _)) = abs_path.rsplit_once('/')
        && !parent.is_empty()
        && parent != scope
    {
        ensure_dir_in_branch(fs, tree, scope, parent, tick)?;
    }
    match fs.stat(TreePath::new(tree, abs_path)) {
        Ok(st) if st.kind == FileKind::File => {
            fs.truncate(TreePath::new(tree, abs_path), 0, tick)
                .map_err(map_fs_err)?;
            if !bytes.is_empty() {
                fs.write_at(TreePath::new(tree, abs_path), 0, bytes, tick)
                    .map_err(map_fs_err)?;
            }
        }
        Ok(_) => return Err(GhostError::Filesystem(FsError::IsDirectory)),
        Err(FsError::NotFound) => {
            fs.create_file(TreePath::new(tree, abs_path), tick)
                .map_err(map_fs_err)?;
            if !bytes.is_empty() {
                fs.write_at(TreePath::new(tree, abs_path), 0, bytes, tick)
                    .map_err(map_fs_err)?;
            }
        }
        Err(err) => return Err(map_fs_err(err)),
    }
    Ok(())
}

pub(crate) fn write_live_file_full<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    abs_path: &str,
    bytes: &[u8],
    tick: u64,
) -> Result<(), GhostError> {
    if let Some((parent, _)) = abs_path.rsplit_once('/')
        && !parent.is_empty()
    {
        ensure_dir_live(fs, parent, tick)?;
    }
    match fs.stat(TreePath::new(TreeRef::Live, abs_path)) {
        Ok(st) if st.kind == FileKind::File => {
            fs.truncate(TreePath::new(TreeRef::Live, abs_path), 0, tick)
                .map_err(map_fs_err)?;
            if !bytes.is_empty() {
                fs.write_at(TreePath::new(TreeRef::Live, abs_path), 0, bytes, tick)
                    .map_err(map_fs_err)?;
            }
        }
        Ok(_) => return Err(GhostError::Filesystem(FsError::IsDirectory)),
        Err(FsError::NotFound) => {
            fs.create_file(TreePath::new(TreeRef::Live, abs_path), tick)
                .map_err(map_fs_err)?;
            if !bytes.is_empty() {
                fs.write_at(TreePath::new(TreeRef::Live, abs_path), 0, bytes, tick)
                    .map_err(map_fs_err)?;
            }
        }
        Err(err) => return Err(map_fs_err(err)),
    }
    Ok(())
}

pub(crate) fn map_fs_err(err: FsError) -> GhostError {
    match err {
        FsError::QuotaExceeded | FsError::NoSpace => GhostError::QuotaExceeded,
        other => GhostError::Filesystem(other),
    }
}
