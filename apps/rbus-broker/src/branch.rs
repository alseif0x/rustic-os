// SPDX-License-Identifier: Apache-2.0
//! Ephemeral per-agent Copy-on-Write sandbox branches (`branch` service on `RBus`).
//!
//! Agents stage file writes and deletes inside an isolated overlay branch bound to
//! an O(1) `RusticFS` base snapshot without ever mutating the live workspace. Human
//! operators inspect exact diffs and conflict flags in Agent Guard (`/bin/approvals.elf`)
//! and either atomically merge (guarded by a pre-merge CoW snapshot and optimistic
//! version checks) or discard the branch in one click.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::{RBusError, SubjectId, normalize_workspace_path};

/// Maximum concurrently tracked sandbox branches in the broker.
pub const MAX_BRANCHES: usize = 16;
/// Maximum open branches of one subject, those of its missions included.
pub const MAX_OPEN_BRANCHES_PER_SUBJECT: usize = 4;
/// Names starting like this belong to missions and are never chosen by a caller.
pub const MISSION_BRANCH_PREFIX: &str = "mission-";
/// Maximum staged file operations inside a single branch.
pub const MAX_BRANCH_WRITES: usize = 64;
/// Maximum UTF-8 byte length of a branch name.
pub const MAX_BRANCH_NAME_LEN: usize = 32;
/// Maximum single staged file payload size (64 KiB).
pub const MAX_STAGED_FILE_BYTES: usize = 65_536;

/// Lifecycle state of an ephemeral sandbox branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BranchState {
    Open,
    Merged { merge_snapshot: String },
    Discarded,
}

impl BranchState {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Merged { .. } => "merged",
            Self::Discarded => "discarded",
        }
    }
}

/// Staged file operation held in a sandbox branch overlay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StagedOp {
    Write(Vec<u8>),
    Delete,
}

/// One staged change together with the live optimistic file version observed when
/// the branch first touched `path`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedEntry {
    pub op: StagedOp,
    pub base_version: u64,
}

/// Metadata + staged overlay for one ephemeral agent sandbox branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxBranch {
    pub name: String,
    pub owner: SubjectId,
    pub scope_prefix: String,
    pub base_snapshot: String,
    pub created_tick: u64,
    pub state: BranchState,
    pub staged: BTreeMap<String, StagedEntry>,
}

/// Structural diff entry between a sandbox branch and the live workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchDiffEntry {
    pub kind: &'static str,
    pub path: String,
    pub bytes: usize,
    pub conflict: bool,
    pub base_version: u64,
    pub live_version: u64,
}

/// Summary record returned by `branch.list`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchSummary {
    pub name: String,
    pub owner_pid: u64,
    pub scope: String,
    pub state: &'static str,
    pub base_snapshot: String,
    pub changes: usize,
    pub conflicts: usize,
}

/// Validates a sandbox branch identifier (`[a-zA-Z0-9._-]`, 1..=32 bytes).
pub fn validate_branch_name(name: &str) -> Result<(), RBusError> {
    if name.is_empty() || name.len() > MAX_BRANCH_NAME_LEN {
        return Err(RBusError::Invalid);
    }
    if name.starts_with('.') || name.contains("..") {
        return Err(RBusError::Invalid);
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(RBusError::Invalid);
    }
    Ok(())
}

/// Returns `true` if normalized `path` sits strictly within normalized `prefix`.
pub fn path_within_scope(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Bounded manager owning all ephemeral CoW sandbox branches.
#[derive(Default)]
pub struct BranchManager {
    branches: Vec<SandboxBranch>,
    next_seq: u64,
}

impl BranchManager {
    pub const fn new() -> Self {
        Self {
            branches: Vec::new(),
            next_seq: 1,
        }
    }

    /// Allocates the next unique sequence number for CoW snapshot naming.
    pub fn next_seq(&mut self) -> u64 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        seq
    }

    /// Creates a new `Open` sandbox branch bound to `base_snapshot`. An `owner` with
    /// `max_open` of them already gets none.
    pub fn create(
        &mut self,
        name: &str,
        owner: SubjectId,
        max_open: usize,
        scope_prefix: &str,
        base_snapshot: String,
        tick: u64,
    ) -> Result<&SandboxBranch, RBusError> {
        validate_branch_name(name)?;
        let scope = normalize_workspace_path(scope_prefix).map_err(|_| RBusError::Invalid)?;
        if scope == "/vault" || scope.starts_with("/vault/") {
            return Err(RBusError::Denied);
        }
        if let Some(existing) = self.branches.iter().find(|b| b.name == name)
            && (matches!(existing.state, BranchState::Open) || existing.owner != owner)
        {
            return Err(RBusError::Conflict);
        }
        let open = |b: &&SandboxBranch| b.owner == owner && matches!(b.state, BranchState::Open);
        if self.branches.iter().filter(open).count() >= max_open {
            return Err(RBusError::Full);
        }
        // Evict the oldest closed (merged/discarded) branch if at capacity.
        if self.branches.len() >= MAX_BRANCHES {
            if let Some(pos) = self
                .branches
                .iter()
                .position(|b| !matches!(b.state, BranchState::Open))
            {
                self.branches.remove(pos);
            } else {
                return Err(RBusError::Full);
            }
        }
        // Replace any previously closed branch sharing the same name so names stay unique.
        self.branches.retain(|b| b.name != name);
        self.branches.push(SandboxBranch {
            name: String::from(name),
            owner,
            scope_prefix: scope,
            base_snapshot,
            created_tick: tick,
            state: BranchState::Open,
            staged: BTreeMap::new(),
        });
        Ok(self.branches.last().expect("just pushed"))
    }

    /// Looks up a branch by name.
    pub fn get(&self, name: &str) -> Option<&SandboxBranch> {
        self.branches.iter().find(|b| b.name == name)
    }

    /// Stages a write inside `name`, enforcing owner/admin isolation, open state,
    /// workspace scope confinement, and optimistic base-version capture.
    pub fn stage_write(
        &mut self,
        name: &str,
        caller: SubjectId,
        is_admin: bool,
        raw_path: &str,
        content: Vec<u8>,
        live_version: u64,
    ) -> Result<usize, RBusError> {
        if content.len() > MAX_STAGED_FILE_BYTES {
            return Err(RBusError::TooLarge);
        }
        let path = normalize_workspace_path(raw_path).map_err(|_| RBusError::Invalid)?;
        let branch = self
            .branches
            .iter_mut()
            .find(|b| b.name == name)
            .ok_or(RBusError::NotFound)?;
        if !matches!(branch.state, BranchState::Open) {
            return Err(RBusError::Invalid);
        }
        if !is_admin && branch.owner != caller {
            return Err(RBusError::Denied);
        }
        if !path_within_scope(&path, &branch.scope_prefix) {
            return Err(RBusError::Denied);
        }
        let is_new = !branch.staged.contains_key(&path);
        if is_new && branch.staged.len() >= MAX_BRANCH_WRITES {
            return Err(RBusError::Full);
        }
        let base_version = branch
            .staged
            .get(&path)
            .map_or(live_version, |existing| existing.base_version);
        branch.staged.insert(
            path,
            StagedEntry {
                op: StagedOp::Write(content),
                base_version,
            },
        );
        Ok(branch.staged.len())
    }

    /// Stages a file deletion inside `name` without touching the live workspace.
    pub fn stage_delete(
        &mut self,
        name: &str,
        caller: SubjectId,
        is_admin: bool,
        raw_path: &str,
        live_version: u64,
    ) -> Result<usize, RBusError> {
        let path = normalize_workspace_path(raw_path).map_err(|_| RBusError::Invalid)?;
        let branch = self
            .branches
            .iter_mut()
            .find(|b| b.name == name)
            .ok_or(RBusError::NotFound)?;
        if !matches!(branch.state, BranchState::Open) {
            return Err(RBusError::Invalid);
        }
        if !is_admin && branch.owner != caller {
            return Err(RBusError::Denied);
        }
        if !path_within_scope(&path, &branch.scope_prefix) {
            return Err(RBusError::Denied);
        }
        let is_new = !branch.staged.contains_key(&path);
        if is_new && branch.staged.len() >= MAX_BRANCH_WRITES {
            return Err(RBusError::Full);
        }
        let base_version = branch
            .staged
            .get(&path)
            .map_or(live_version, |existing| existing.base_version);
        branch.staged.insert(
            path,
            StagedEntry {
                op: StagedOp::Delete,
                base_version,
            },
        );
        Ok(branch.staged.len())
    }

    /// Looks up a path in the branch overlay:
    /// - `Ok(Some(Some(bytes)))`: staged write payload
    /// - `Ok(Some(None))`: staged delete (tombstone)
    /// - `Ok(None)`: not modified in branch; caller should fall back to live VFS
    pub fn read_overlay(
        &self,
        name: &str,
        caller: SubjectId,
        is_admin: bool,
        raw_path: &str,
    ) -> Result<Option<Option<&[u8]>>, RBusError> {
        let path = normalize_workspace_path(raw_path).map_err(|_| RBusError::Invalid)?;
        let branch = self.get(name).ok_or(RBusError::NotFound)?;
        if !is_admin && branch.owner != caller {
            return Err(RBusError::Denied);
        }
        if !path_within_scope(&path, &branch.scope_prefix) {
            return Err(RBusError::Denied);
        }
        match branch.staged.get(&path) {
            Some(entry) => match &entry.op {
                StagedOp::Write(bytes) => Ok(Some(Some(bytes.as_slice()))),
                StagedOp::Delete => Ok(Some(None)),
            },
            None => Ok(None),
        }
    }

    /// Computes exact diff and live conflict status for every staged entry in `name`.
    pub fn diff<V, E>(
        &self,
        name: &str,
        mut live_version_fn: V,
        mut live_exists_fn: E,
    ) -> Result<Vec<BranchDiffEntry>, RBusError>
    where
        V: FnMut(&str) -> u64,
        E: FnMut(&str) -> bool,
    {
        let branch = self.get(name).ok_or(RBusError::NotFound)?;
        let mut out = Vec::with_capacity(branch.staged.len());
        for (path, entry) in &branch.staged {
            let live_version = live_version_fn(path);
            let exists_live = live_exists_fn(path);
            let conflict = live_version != entry.base_version;
            let (kind, bytes) = match &entry.op {
                StagedOp::Write(data) => {
                    let kind = if exists_live { "modified" } else { "added" };
                    (kind, data.len())
                }
                StagedOp::Delete => ("deleted", 0),
            };
            out.push(BranchDiffEntry {
                kind,
                path: path.clone(),
                bytes,
                conflict,
                base_version: entry.base_version,
                live_version,
            });
        }
        Ok(out)
    }

    /// Lists all tracked branches along with their live conflict counts.
    pub fn list<V>(&self, mut live_version_fn: V) -> Vec<BranchSummary>
    where
        V: FnMut(&str) -> u64,
    {
        self.branches
            .iter()
            .map(|b| {
                let conflicts = if matches!(b.state, BranchState::Open) {
                    b.staged
                        .iter()
                        .filter(|(path, entry)| live_version_fn(path) != entry.base_version)
                        .count()
                } else {
                    0
                };
                BranchSummary {
                    name: b.name.clone(),
                    owner_pid: b.owner.pid,
                    scope: b.scope_prefix.clone(),
                    state: b.state.as_str(),
                    base_snapshot: b.base_snapshot.clone(),
                    changes: b.staged.len(),
                    conflicts,
                }
            })
            .collect()
    }

    /// Marks an open branch as merged after all staged writes/deletes committed atomically.
    pub fn mark_merged(&mut self, name: &str, merge_snapshot: String) -> Result<(), RBusError> {
        let branch = self
            .branches
            .iter_mut()
            .find(|b| b.name == name)
            .ok_or(RBusError::NotFound)?;
        if !matches!(branch.state, BranchState::Open) {
            return Err(RBusError::Invalid);
        }
        branch.state = BranchState::Merged { merge_snapshot };
        branch.staged.clear();
        Ok(())
    }

    /// Discards the open branches of `owner` that have nothing staged and returns their names.
    pub fn discard_empty_of(&mut self, owner: SubjectId) -> Vec<String> {
        let mut discarded = Vec::new();
        for branch in &mut self.branches {
            if branch.owner == owner
                && matches!(branch.state, BranchState::Open)
                && branch.staged.is_empty()
            {
                branch.state = BranchState::Discarded;
                discarded.push(branch.name.clone());
            }
        }
        discarded
    }

    /// Discards an open branch without ever touching the live workspace.
    pub fn discard(
        &mut self,
        name: &str,
        caller: SubjectId,
        is_admin: bool,
    ) -> Result<usize, RBusError> {
        let branch = self
            .branches
            .iter_mut()
            .find(|b| b.name == name)
            .ok_or(RBusError::NotFound)?;
        if !matches!(branch.state, BranchState::Open) {
            return Err(RBusError::Invalid);
        }
        if !is_admin && branch.owner != caller {
            return Err(RBusError::Denied);
        }
        let dropped = branch.staged.len();
        branch.staged.clear();
        branch.state = BranchState::Discarded;
        Ok(dropped)
    }

    #[cfg(test)]
    pub(crate) fn drop_closed(&mut self, name: &str) {
        self.branches
            .retain(|b| b.name != name || matches!(b.state, BranchState::Open));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AGENT_A: SubjectId = SubjectId::new(1, 21);
    const AGENT_B: SubjectId = SubjectId::new(1, 22);

    #[test]
    fn branch_lifecycle_staging_conflict_and_discard() {
        let mut mgr = BranchManager::new();
        let base = String::from("br-base-1");
        mgr.create("ai-draft", AGENT_A, MAX_BRANCHES, "/work", base, 100)
            .unwrap();

        // Owner can stage within /work; other non-admin agents and out-of-scope paths are denied.
        assert_eq!(
            mgr.stage_write("ai-draft", AGENT_B, false, "/work/a.txt", b"x".to_vec(), 1),
            Err(RBusError::Denied)
        );
        assert_eq!(
            mgr.stage_write("ai-draft", AGENT_A, false, "/etc/passwd", b"x".to_vec(), 0),
            Err(RBusError::Denied)
        );
        assert_eq!(
            mgr.stage_write(
                "ai-draft",
                AGENT_A,
                false,
                "/work/a.txt",
                b"draft v1".to_vec(),
                2
            ),
            Ok(1)
        );
        assert_eq!(
            mgr.stage_delete("ai-draft", AGENT_A, false, "/work/old.txt", 3),
            Ok(2)
        );

        // Overlay reads return staged write, tombstone delete, and None for untouched files.
        assert_eq!(
            mgr.read_overlay("ai-draft", AGENT_A, false, "/work/a.txt"),
            Ok(Some(Some(b"draft v1".as_slice())))
        );
        assert_eq!(
            mgr.read_overlay("ai-draft", AGENT_A, false, "/work/old.txt"),
            Ok(Some(None))
        );
        assert_eq!(
            mgr.read_overlay("ai-draft", AGENT_A, false, "/work/other.txt"),
            Ok(None)
        );

        // Live human edit advancing /work/a.txt version 2 -> 5 flags an exact conflict.
        let diff = mgr
            .diff(
                "ai-draft",
                |p| if p == "/work/a.txt" { 5 } else { 3 },
                |p| p == "/work/a.txt" || p == "/work/old.txt",
            )
            .unwrap();
        assert_eq!(diff.len(), 2);
        let a_diff = diff.iter().find(|d| d.path == "/work/a.txt").unwrap();
        assert_eq!(a_diff.kind, "modified");
        assert!(a_diff.conflict);
        assert_eq!(a_diff.base_version, 2);
        assert_eq!(a_diff.live_version, 5);

        let old_diff = diff.iter().find(|d| d.path == "/work/old.txt").unwrap();
        assert_eq!(old_diff.kind, "deleted");
        assert!(!old_diff.conflict);

        // Discard drops staged entries cleanly.
        assert_eq!(mgr.discard("ai-draft", AGENT_A, false), Ok(2));
        assert_eq!(mgr.get("ai-draft").unwrap().state, BranchState::Discarded);
    }

    #[test]
    fn rejects_invalid_branch_names() {
        assert_eq!(validate_branch_name(""), Err(RBusError::Invalid));
        assert_eq!(validate_branch_name("../bad"), Err(RBusError::Invalid));
        assert_eq!(validate_branch_name("a/b"), Err(RBusError::Invalid));
        assert_eq!(validate_branch_name(".hidden"), Err(RBusError::Invalid));
        assert_eq!(validate_branch_name("ai-draft_01.v2"), Ok(()));
    }
}
