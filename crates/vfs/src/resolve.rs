// SPDX-License-Identifier: Apache-2.0
//! Step-by-step VFS path resolution, `/missions/<id>/…` branch routing, and strict
//! mount / capability / branch symlink confinement.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_rusticfs::{BranchId, FileKind, MAX_SYMLINK_DEPTH, TreeRef};

use crate::cap::{CapabilityRoot, VfsRights};
use crate::error::VfsError;
use crate::mount::{ClientId, Vfs};
use crate::path::{assemble_path, is_within_prefix, validate_path_chars};

/// Reserved virtual directory prefix routing `/missions/<id>/…` to RusticFS branches.
pub const MISSIONS_PREFIX: &str = "/missions";

/// Synthetic inode number for the virtual `/missions` directory.
pub const MISSIONS_ROOT_INO: u64 = 0xFFFF_FFFF_FFFF_0001;

/// Resolution policy controlling whether the final path component is followed if it is a symlink.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResolveMode {
    /// Follow all intermediate symlinks and the final symlink; target must exist.
    FollowExisting,
    /// Follow all intermediate symlinks and the final symlink; final component may be missing
    /// (used by `open(..., CREATE)`).
    FollowAllowMissing,
    /// Follow all intermediate symlinks, but do NOT follow the final component if it is a symlink.
    /// Final component may exist or be missing.
    NoFollowFinal,
}

/// Canonical, fully resolved, and confinement-verified target of a VFS path operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ResolvedTarget {
    /// The virtual `/missions` root directory itself.
    MissionsRoot,
    /// A path inside a RusticFS branch on `"/"`, confined to both `scope` and the client's
    /// `CapabilityRoot`.
    Branch {
        id: BranchId,
        scope: String,
        branch_path: String,
        vfs_path: String,
    },
    /// A path inside a mounted backend, confined to the client's `CapabilityRoot`.
    Mount {
        mount_point: String,
        rel_path: String,
        vfs_path: String,
    },
}

/// Parses canonical decimal `BranchId` (rejecting leading zeros like `"07"` or signs like `"+1"`).
pub(crate) fn parse_canonical_branch_id(text: &str) -> Option<BranchId> {
    if text.is_empty() || (text.len() > 1 && text.starts_with('0')) {
        return None;
    }
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let id = text.parse::<BranchId>().ok()?;
    (id != 0).then_some(id)
}

/// Splits a normalized absolute path (`"/"` -> empty vec, `"/a/b"` -> `["a", "b"]`).
fn split_components(norm: &str) -> Vec<String> {
    if norm == "/" {
        return Vec::new();
    }
    norm[1..].split('/').map(String::from).collect()
}

fn join_parts(parts: &[String]) -> String {
    let refs: Vec<&str> = parts.iter().map(String::as_str).collect();
    assemble_path(&refs)
}

/// Pushes raw slash-separated segments onto `remaining` in reverse order so they pop left-to-right.
fn push_target_segments(remaining: &mut Vec<String>, target: &str) {
    for seg in target.rsplit('/').filter(|s| !s.is_empty()) {
        remaining.push(String::from(seg));
    }
}

/// Checks whether `abs_path` is `"/missions"` or underneath `"/missions/"`.
pub(crate) fn is_mission_path(abs_path: &str) -> bool {
    is_within_prefix(abs_path, MISSIONS_PREFIX)
}

/// Parses `abs_path` under `"/missions"` into either `None` (exact `"/missions"`) or
/// `Some((raw_id_segment, tail_components))`.
pub(crate) fn split_mission_path(abs_path: &str) -> Option<Option<(&str, Vec<String>)>> {
    if abs_path == MISSIONS_PREFIX {
        return Some(None);
    }
    let rest = abs_path.strip_prefix("/missions/")?;
    let mut iter = rest.split('/');
    let id_seg = iter.next()?;
    let tail = iter.map(String::from).collect();
    Some(Some((id_seg, tail)))
}

impl Vfs {
    /// Authorizes `client` for `required` rights on `raw_path`, then walks every intermediate
    /// component (and the final component per `mode`), resolving symlinks with bounded loop depth
    /// and enforcing strict mount, capability-root, and branch-scope confinement.
    pub(crate) fn resolve_path(
        &self,
        client: ClientId,
        raw_path: &str,
        required: VfsRights,
        mode: ResolveMode,
    ) -> Result<ResolvedTarget, VfsError> {
        let root = self.client_root(client).ok_or(VfsError::Denied)?.clone();
        let abs = root.resolve_and_check(raw_path, required)?;
        self.resolve_abs_for_root(&root, &abs, mode, 0)
    }

    /// Re-verifies confinement for an already-authorized canonical VFS path (e.g. open file handles).
    pub(crate) fn resolve_abs_for_root(
        &self,
        root: &CapabilityRoot,
        abs_path: &str,
        mode: ResolveMode,
        hops: usize,
    ) -> Result<ResolvedTarget, VfsError> {
        if let Some(parsed) = split_mission_path(abs_path) {
            return match parsed {
                None => Ok(ResolvedTarget::MissionsRoot),
                Some((id_seg, tail)) => self.resolve_mission_walk(root, id_seg, tail, mode, hops),
            };
        }
        self.resolve_mount_walk(root, abs_path, mode, hops)
    }

    fn resolve_mission_walk(
        &self,
        root: &CapabilityRoot,
        id_seg: &str,
        tail: Vec<String>,
        mode: ResolveMode,
        mut hops: usize,
    ) -> Result<ResolvedTarget, VfsError> {
        let id = parse_canonical_branch_id(id_seg).ok_or(VfsError::NotFound)?;
        let backend = self.root_backend().ok_or(VfsError::NotFound)?;
        let info = backend.branch_info(id)?;
        let scope_parts = split_components(&info.scope);
        let mission_prefix = format!("{MISSIONS_PREFIX}/{id}");

        // If the client's capability root is confined deeper inside `/missions/<id>/sub`,
        // compute the minimum allowed component stack inside the branch tree.
        let min_parts: Vec<String> =
            if root.prefix != "/" && is_within_prefix(&root.prefix, &mission_prefix) {
                let extra = if root.prefix == mission_prefix {
                    ""
                } else {
                    &root.prefix[mission_prefix.len()..]
                };
                let mut m = scope_parts.clone();
                if !extra.is_empty() {
                    m.extend(split_components(extra));
                }
                m
            } else {
                scope_parts.clone()
            };
        let min_scope_str = join_parts(&min_parts);
        let min_cap = CapabilityRoot::new(&min_scope_str, VfsRights::NONE)?;

        let mut cur_parts = scope_parts.clone();
        let mut remaining: Vec<String> = tail.into_iter().rev().collect();
        let tree = TreeRef::Branch(id);

        while let Some(seg) = remaining.pop() {
            match seg.as_str() {
                "" | "." => continue,
                ".." => {
                    if cur_parts.len() <= min_parts.len() {
                        return Err(VfsError::Denied);
                    }
                    cur_parts.pop();
                    continue;
                }
                _ => {}
            }

            let is_last = remaining.is_empty();
            cur_parts.push(seg);
            if cur_parts.len() >= min_parts.len() && !cur_parts.starts_with(&min_parts) {
                return Err(VfsError::Denied);
            }
            let cand_branch_path = join_parts(&cur_parts);

            if is_last && mode == ResolveMode::NoFollowFinal {
                break;
            }

            match backend.lstat_in(tree, &cand_branch_path) {
                Ok(st) if st.kind == FileKind::Symlink => {
                    hops += 1;
                    if hops > MAX_SYMLINK_DEPTH {
                        return Err(VfsError::Loop);
                    }
                    let target = backend.readlink_in(tree, &cand_branch_path)?;
                    validate_path_chars(&target)?;
                    // Pop the symlink component itself so relative targets resolve from its parent.
                    cur_parts.pop();

                    if target.starts_with('/') {
                        // Absolute symlink inside a branch MUST resolve within the branch's
                        // confined scope (and client sub-scope). Never escapes to `/vault`,
                        // `/etc`, other branches, or live mounts.
                        let checked = min_cap.resolve_and_check(&target, VfsRights::NONE)?;
                        let checked_parts = split_components(&checked);
                        cur_parts = min_parts.clone();
                        for part in checked_parts[min_parts.len()..].iter().rev() {
                            remaining.push(part.clone());
                        }
                    } else {
                        push_target_segments(&mut remaining, &target);
                    }
                }
                Ok(st) if st.kind == FileKind::Directory => {}
                Ok(_) => {
                    if !is_last {
                        return Err(VfsError::NotDirectory);
                    }
                }
                Err(VfsError::NotFound) => {
                    if is_last && mode == ResolveMode::FollowAllowMissing {
                        break;
                    }
                    return Err(VfsError::NotFound);
                }
                Err(err) => return Err(err),
            }
        }

        if !cur_parts.starts_with(&min_parts) {
            return Err(VfsError::Denied);
        }

        let branch_path = join_parts(&cur_parts);
        let rel_tail = &cur_parts[scope_parts.len()..];
        let vfs_path = if rel_tail.is_empty() {
            mission_prefix
        } else {
            format!("{mission_prefix}{}", join_parts(rel_tail))
        };
        if !is_within_prefix(&vfs_path, &root.prefix) {
            return Err(VfsError::Denied);
        }

        Ok(ResolvedTarget::Branch {
            id,
            scope: info.scope,
            branch_path,
            vfs_path,
        })
    }

    fn resolve_mount_walk(
        &self,
        root: &CapabilityRoot,
        abs_path: &str,
        mode: ResolveMode,
        mut hops: usize,
    ) -> Result<ResolvedTarget, VfsError> {
        let prefix_parts = split_components(&root.prefix);
        let (init_mp, init_rel) = self.resolve_mount(abs_path)?;
        let mut cur_parts = split_components(&init_mp);
        let mut remaining: Vec<String> = split_components(&init_rel).into_iter().rev().collect();

        while let Some(seg) = remaining.pop() {
            match seg.as_str() {
                "" | "." => continue,
                ".." => {
                    if !prefix_parts.is_empty() && cur_parts.len() <= prefix_parts.len() {
                        return Err(VfsError::Denied);
                    }
                    cur_parts.pop();
                    continue;
                }
                _ => {}
            }

            let is_last = remaining.is_empty();
            cur_parts.push(seg);
            if !prefix_parts.is_empty()
                && cur_parts.len() >= prefix_parts.len()
                && !cur_parts.starts_with(&prefix_parts)
            {
                return Err(VfsError::Denied);
            }

            let cand_abs = join_parts(&cur_parts);
            if is_mission_path(&cand_abs) {
                if !is_within_prefix(&cand_abs, &root.prefix) {
                    return Err(VfsError::Denied);
                }
                let mut tail_parts: Vec<String> = remaining.into_iter().rev().collect();
                let target_abs = if tail_parts.is_empty() {
                    cand_abs
                } else {
                    let mut all = cur_parts;
                    all.append(&mut tail_parts);
                    join_parts(&all)
                };
                return self.resolve_abs_for_root(root, &target_abs, mode, hops);
            }

            if is_last && mode == ResolveMode::NoFollowFinal {
                break;
            }

            let (mp, rel) = self.resolve_mount(&cand_abs)?;
            let backend = self.backend_at(&mp).ok_or(VfsError::NotFound)?;

            match backend.lstat(&rel) {
                Ok(st) if st.kind == FileKind::Symlink => {
                    hops += 1;
                    if hops > MAX_SYMLINK_DEPTH {
                        return Err(VfsError::Loop);
                    }
                    let target = backend.readlink(&rel)?;
                    validate_path_chars(&target)?;
                    // Pop the symlink component itself so relative targets resolve from its parent.
                    cur_parts.pop();

                    if target.starts_with('/') {
                        let checked = root.resolve_and_check(&target, VfsRights::NONE)?;
                        if is_mission_path(&checked) {
                            let extra: Vec<String> = remaining.into_iter().rev().collect();
                            let full = if extra.is_empty() {
                                checked
                            } else {
                                let mut all = split_components(&checked);
                                all.extend(extra);
                                join_parts(&all)
                            };
                            return self.resolve_abs_for_root(root, &full, mode, hops);
                        }
                        let (new_mp, new_rel) = self.resolve_mount(&checked)?;
                        cur_parts = split_components(&new_mp);
                        for part in split_components(&new_rel).into_iter().rev() {
                            remaining.push(part);
                        }
                    } else {
                        push_target_segments(&mut remaining, &target);
                    }
                }
                Ok(st) if st.kind == FileKind::Directory => {}
                Ok(_) => {
                    if !is_last {
                        return Err(VfsError::NotDirectory);
                    }
                }
                Err(VfsError::NotFound) => {
                    if is_last && mode == ResolveMode::FollowAllowMissing {
                        break;
                    }
                    return Err(VfsError::NotFound);
                }
                Err(err) => return Err(err),
            }
        }

        let vfs_path = join_parts(&cur_parts);
        if !is_within_prefix(&vfs_path, &root.prefix) {
            return Err(VfsError::Denied);
        }
        let (mount_point, rel_path) = self.resolve_mount(&vfs_path)?;
        Ok(ResolvedTarget::Mount {
            mount_point,
            rel_path,
            vfs_path,
        })
    }
}
