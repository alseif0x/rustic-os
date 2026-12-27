// SPDX-License-Identifier: Apache-2.0
//! Writable branches: isolated copies of one folder that can later be merged.
//!
//! A branch is a pair of tree roots, where it started and where it is now. Both are kept in the
//! ordinary snapshot table under reserved names, so a volume with branches has the same on-disk
//! format as one without them. The name also records the state of the branch and the inode of
//! the folder it is limited to, which keeps the table self-describing after a power loss.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::block::BlockDevice;
use crate::btree::{self, FileKind, InodeRecord, inode_key};
use crate::error::Error;
use crate::fs::RusticFs;
use crate::snapshot::{PathResolver, SnapshotInfo};
use crate::tree::TreePath;

/// Number that identifies a branch. A volume never uses the same one twice.
pub type BranchId = u64;

/// Most branches a volume holds at a time, counting merged ones that can still be undone.
pub const MAX_BRANCHES: usize = 64;

/// First character of the snapshot names this module owns.
pub(crate) const RESERVED_PREFIX: char = '~';

/// What can be done with a branch.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum BranchState {
    /// Accepts changes.
    Open,
    /// Frozen: it can be read, merged and dropped, but not changed.
    Sealed,
    /// Merged into the live tree and kept only so that the merge can be undone.
    Merged,
}

impl BranchState {
    /// Role names of the starting and the current root in each state.
    const fn roles(self) -> (&'static str, &'static str) {
        match self {
            Self::Open => ("base", "head"),
            Self::Sealed => ("base", "sealed"),
            Self::Merged => ("before", "after"),
        }
    }

    fn from_roles(base: &str, head: &str) -> Option<Self> {
        [Self::Open, Self::Sealed, Self::Merged]
            .into_iter()
            .find(|state| state.roles() == (base, head))
    }
}

/// Description of a branch returned by [`RusticFs::branch_info`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BranchInfo {
    pub id: BranchId,
    pub state: BranchState,
    /// Folder the branch is limited to.
    pub scope: String,
    /// Identifies the exact content of the branch: every change to it gives a new value.
    pub generation: u64,
    /// When it was created, or merged if it already was.
    pub started_tick: u64,
}

/// Space held by a branch, in 4 KiB blocks.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct BranchUsage {
    /// Blocks written by the branch itself.
    pub own_blocks: u64,
    /// Blocks that would become free if the branch were dropped now.
    pub reclaimable_blocks: u64,
}

/// How much of the volume branches may fill with their own data.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct BranchLimits {
    /// Most blocks a single branch may own.
    pub per_branch: u64,
    /// Most blocks all unmerged branches may own together.
    pub all_branches: u64,
}

impl BranchLimits {
    /// Default limits: a tenth of the volume per branch and half of it for all of them.
    pub const fn for_volume(total_blocks: u64) -> Self {
        Self {
            per_branch: total_blocks / 10,
            all_branches: total_blocks / 2,
        }
    }
}

/// A tree root recorded in the snapshot table on behalf of a branch.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub(crate) struct BranchRoot {
    pub entry_id: u64,
    pub root_tree_block: u64,
    pub generation: u64,
    pub created_tick: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct Branch {
    pub id: BranchId,
    pub state: BranchState,
    pub scope_ino: u64,
    /// Where the branch started, or the live tree right before it was merged.
    pub base: BranchRoot,
    /// Where the branch is, or the live tree right after it was merged.
    pub head: BranchRoot,
    /// Blocks only `head` holds. Measured on the first change after mounting.
    pub own_blocks: Option<u64>,
}

impl Branch {
    fn to_entries(&self) -> [SnapshotInfo; 2] {
        let (base_role, head_role) = self.state.roles();
        [(base_role, self.base), (head_role, self.head)].map(|(role, root)| SnapshotInfo {
            id: root.entry_id,
            name: format!("{RESERVED_PREFIX}{}.{role}.{}", self.id, self.scope_ino),
            root_tree_block: root.root_tree_block,
            generation: root.generation,
            created_tick: root.created_tick,
        })
    }
}

/// Snapshot table split into what the user created and what branches need.
#[derive(Clone, Debug, Default)]
pub(crate) struct TreeTable {
    pub snapshots: Vec<SnapshotInfo>,
    pub branches: Vec<Branch>,
}

impl TreeTable {
    /// Pairs up branch entries whose scope inode is accepted by `valid_scope`. An entry without
    /// a valid pair stays an ordinary snapshot, so that its space can still be reclaimed.
    pub fn from_entries_checked<F>(
        entries: Vec<SnapshotInfo>,
        mut valid_scope: F,
    ) -> Result<Self, Error>
    where
        F: FnMut(u64, u64, u64) -> Result<bool, Error>,
    {
        let mut table = Self::default();
        let mut reserved: BTreeMap<BranchId, Vec<(ReservedName, SnapshotInfo)>> = BTreeMap::new();
        for entry in entries {
            match ReservedName::parse(&entry.name) {
                Some(name) => reserved.entry(name.id).or_default().push((name, entry)),
                None => table.snapshots.push(entry),
            }
        }
        for (_, group) in reserved {
            match pair_branch(&group) {
                Some(branch)
                    if valid_scope(
                        branch.base.root_tree_block,
                        branch.head.root_tree_block,
                        branch.scope_ino,
                    )? =>
                {
                    table.branches.push(branch);
                }
                _ => table
                    .snapshots
                    .extend(group.into_iter().map(|(_, entry)| entry)),
            }
        }
        Ok(table)
    }

    /// Loads entries from `dev`, pairing reserved entries into a branch only when `scope_ino`
    /// exists and is a directory in both roots.
    pub fn load<D: BlockDevice>(
        dev: &D,
        total_blocks: u64,
        entries: Vec<SnapshotInfo>,
    ) -> Result<Self, Error> {
        Self::from_entries_checked(entries, |base_root, head_root, scope_ino| {
            let is_dir = |root| -> Result<bool, Error> {
                let raw = btree::get(dev, root, total_blocks, &inode_key(scope_ino))?;
                match raw {
                    Some(bytes) => Ok(InodeRecord::decode(&bytes)?.kind == FileKind::Directory),
                    None => Ok(false),
                }
            };
            Ok(is_dir(base_root)? && is_dir(head_root)?)
        })
    }

    #[cfg(test)]
    pub fn from_entries(entries: Vec<SnapshotInfo>) -> Self {
        Self::from_entries_checked(entries, |_, _, _| Ok(true)).expect("infallible scope check")
    }

    /// Reports whether using `id` and `head_id` for a new branch would collide with any existing
    /// branch, snapshot entry id, or legacy `~`-prefixed snapshot name.
    pub(crate) fn id_conflicts(&self, id: BranchId, head_id: u64) -> bool {
        self.branches.iter().any(|b| {
            b.id == id
                || b.base.entry_id == id
                || b.head.entry_id == id
                || b.base.entry_id == head_id
                || b.head.entry_id == head_id
        }) || self.snapshots.iter().any(|s| {
            s.id == id
                || s.id == head_id
                || ReservedName::parse(&s.name).is_some_and(|r| r.id == id)
        })
    }

    pub fn to_entries(&self) -> Vec<SnapshotInfo> {
        let mut entries = self.snapshots.clone();
        entries.extend(self.branches.iter().flat_map(Branch::to_entries));
        entries
    }

    pub fn branch(&self, id: BranchId) -> Result<&Branch, Error> {
        let found = self.branches.iter().find(|branch| branch.id == id);
        found.ok_or(Error::NotFound)
    }

    pub fn branch_mut(&mut self, id: BranchId) -> Result<&mut Branch, Error> {
        let found = self.branches.iter_mut().find(|branch| branch.id == id);
        found.ok_or(Error::NotFound)
    }
}

/// Parsed form of `~<branch id>.<role>.<folder inode>`.
struct ReservedName {
    id: BranchId,
    role: String,
    scope_ino: u64,
}

impl ReservedName {
    fn parse(name: &str) -> Option<Self> {
        let mut parts = name.strip_prefix(RESERVED_PREFIX)?.split('.');
        let id = parse_canonical(parts.next()?)?;
        let role = parts.next()?.to_string();
        let scope_ino = parse_canonical(parts.next()?)?;
        parts.next().is_none().then_some(Self {
            id,
            role,
            scope_ino,
        })
    }
}

/// Parses a decimal number written the only way this module writes it.
fn parse_canonical(text: &str) -> Option<u64> {
    let value: u64 = text.parse().ok()?;
    (value.to_string() == text).then_some(value)
}

fn pair_branch(group: &[(ReservedName, SnapshotInfo)]) -> Option<Branch> {
    let [first, second] = group else {
        return None;
    };
    [(first, second), (second, first)].into_iter().find_map(
        |((base_name, base), (head_name, head))| {
            let state = BranchState::from_roles(&base_name.role, &head_name.role)?;
            (base_name.scope_ino == head_name.scope_ino).then(|| Branch {
                id: base_name.id,
                state,
                scope_ino: base_name.scope_ino,
                base: branch_root(base),
                head: branch_root(head),
                own_blocks: None,
            })
        },
    )
}

const fn branch_root(entry: &SnapshotInfo) -> BranchRoot {
    BranchRoot {
        entry_id: entry.id,
        root_tree_block: entry.root_tree_block,
        generation: entry.generation,
        created_tick: entry.created_tick,
    }
}

impl<D: BlockDevice> RusticFs<D> {
    /// Starts a branch limited to the folder at `scope`. It costs no data: the branch shares
    /// every block with the live tree until something changes.
    pub fn branch_create(&mut self, scope: &str, tick: u64) -> Result<BranchInfo, Error> {
        let (root, scope_ino) = self.resolve_path_follow(TreePath::from(scope), true)?;
        if self.read_inode(root, scope_ino)?.kind != FileKind::Directory {
            return Err(Error::NotDirectory);
        }
        if self.table.branches.len() >= MAX_BRANCHES {
            return Err(Error::QuotaExceeded);
        }

        let mut commit = self.next_commit()?;
        let mut id = commit.next_snap_id;
        let head_id = loop {
            let head_id = id.checked_add(1).ok_or(Error::NoSpace)?;
            if !self.table.id_conflicts(id, head_id) {
                break head_id;
            }
            id = head_id;
        };
        let start = BranchRoot {
            entry_id: id,
            root_tree_block: root,
            generation: commit.generation,
            created_tick: tick,
        };
        commit.next_snap_id = head_id.checked_add(1).ok_or(Error::NoSpace)?;

        let mut table = self.table.clone();
        table.branches.push(Branch {
            id,
            state: BranchState::Open,
            scope_ino,
            base: start,
            head: BranchRoot {
                entry_id: head_id,
                ..start
            },
            own_blocks: Some(0),
        });
        commit.table = Some(table);

        let mut tx = self.allocator.begin_tx();
        tx.inc_ref(&self.dev, root)?;
        tx.inc_ref(&self.dev, root)?;
        self.commit_tx(tx, commit)?;
        self.branch_info(id)
    }

    /// Lists the branches of this volume, including merged ones that can still be undone.
    pub fn branch_ids(&self) -> Vec<BranchId> {
        self.table.branches.iter().map(|branch| branch.id).collect()
    }

    /// Describes one branch.
    pub fn branch_info(&self, id: BranchId) -> Result<BranchInfo, Error> {
        let branch = self.table.branch(id)?;
        let total = self.superblock.total_blocks;
        let mut names = PathResolver::new(branch.base.root_tree_block, total);
        Ok(BranchInfo {
            id,
            state: branch.state,
            scope: names.resolve_path(&self.dev, branch.scope_ino)?,
            generation: branch.head.generation,
            started_tick: branch.base.created_tick,
        })
    }

    /// Measures the space a branch holds.
    pub fn branch_usage(&self, id: BranchId) -> Result<BranchUsage, Error> {
        let branch = self.table.branch(id)?;
        let head = branch.head.root_tree_block;
        Ok(BranchUsage {
            own_blocks: match branch.own_blocks {
                Some(blocks) => blocks,
                None => self.blocks_freed_by_dropping(&[head])?,
            },
            reclaimable_blocks: self
                .blocks_freed_by_dropping(&[branch.base.root_tree_block, head])?,
        })
    }

    /// Replaces the limits set by [`BranchLimits::for_volume`] until the next mount.
    pub fn set_branch_limits(&mut self, limits: BranchLimits) {
        self.branch_limits = limits;
    }

    /// Freezes an open branch and returns the generation that identifies its content.
    pub fn branch_seal(&mut self, id: BranchId) -> Result<u64, Error> {
        self.set_branch_state(id, BranchState::Open, BranchState::Sealed)?;
        Ok(self.table.branch(id)?.head.generation)
    }

    /// Lets a frozen branch change again.
    pub fn branch_unseal(&mut self, id: BranchId) -> Result<(), Error> {
        self.set_branch_state(id, BranchState::Sealed, BranchState::Open)
    }

    /// Forgets a branch and frees the space only it was using. The live tree does not change.
    ///
    /// Dropping a merged branch keeps the merge and gives up the possibility of undoing it.
    pub fn branch_drop(&mut self, id: BranchId) -> Result<(), Error> {
        let branch = self.table.branch(id)?;
        let roots = [branch.base.root_tree_block, branch.head.root_tree_block];
        let mut commit = self.next_commit()?;
        let mut table = self.table.clone();
        table.branches.retain(|branch| branch.id != id);
        commit.table = Some(table);

        let mut tx = self.allocator.begin_tx();
        for root in roots {
            btree::drop_tree(&self.dev, &mut tx, root)?;
        }
        self.commit_tx(tx, commit)
    }

    fn set_branch_state(
        &mut self,
        id: BranchId,
        from: BranchState,
        to: BranchState,
    ) -> Result<(), Error> {
        let mut table = self.table.clone();
        let branch = table.branch_mut(id)?;
        if branch.state != from {
            return Err(Error::ReadOnly);
        }
        branch.state = to;
        let mut commit = self.next_commit()?;
        commit.table = Some(table);
        let tx = self.allocator.begin_tx();
        self.commit_tx(tx, commit)
    }

    /// Counts what dropping `roots` would free, without dropping them.
    fn blocks_freed_by_dropping(&self, roots: &[u64]) -> Result<u64, Error> {
        let mut tx = self.allocator.begin_tx();
        for &root in roots {
            btree::drop_tree(&self.dev, &mut tx, root)?;
        }
        Ok(self.superblock.used_blocks.saturating_sub(tx.used_blocks()))
    }

    /// Fills in the space of every unmerged branch that has not been measured since mounting.
    ///
    /// A branch that cannot be read counts as a full one: it must not block the others, and it
    /// must not be a way around the limits either.
    pub(crate) fn measure_open_branches(&mut self) {
        for index in 0..self.table.branches.len() {
            let branch = &self.table.branches[index];
            if branch.own_blocks.is_some() || branch.state == BranchState::Merged {
                continue;
            }
            let own = self
                .blocks_freed_by_dropping(&[branch.head.root_tree_block])
                .unwrap_or(self.branch_limits.per_branch);
            self.table.branches[index].own_blocks = Some(own);
        }
    }

    /// Fails if branch `id` may not take `grown` more blocks.
    pub(crate) fn check_branch_limits(&self, id: BranchId, grown: u64) -> Result<(), Error> {
        let owned = |branch: &Branch| match branch.state {
            BranchState::Merged => 0,
            _ => branch.own_blocks.unwrap_or(self.branch_limits.per_branch),
        };
        let this = owned(self.table.branch(id)?).saturating_add(grown);
        let everyone = self
            .table
            .branches
            .iter()
            .fold(grown, |sum, branch| sum.saturating_add(owned(branch)));
        if this > self.branch_limits.per_branch || everyone > self.branch_limits.all_branches {
            return Err(Error::QuotaExceeded);
        }
        Ok(())
    }

    /// Adds the blocks a finished write took from the volume, or gives back those it freed.
    pub(crate) fn account_branch_write(&mut self, id: BranchId, used_before: u64) {
        let used_now = self.superblock.used_blocks;
        if let Ok(branch) = self.table.branch_mut(id)
            && let Some(own) = &mut branch.own_blocks
        {
            *own = own.saturating_add(used_now).saturating_sub(used_before);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: u64, name: &str) -> SnapshotInfo {
        SnapshotInfo {
            id,
            name: name.to_string(),
            root_tree_block: 10 + id,
            generation: id,
            created_tick: 0,
        }
    }

    fn names(entries: &[SnapshotInfo]) -> Vec<&str> {
        entries.iter().map(|entry| entry.name.as_str()).collect()
    }

    #[test]
    fn branch_entries_survive_a_round_trip_in_every_state() {
        for (base, head, state) in [
            ("~7.base.42", "~7.head.42", BranchState::Open),
            ("~7.base.42", "~7.sealed.42", BranchState::Sealed),
            ("~7.before.42", "~7.after.42", BranchState::Merged),
        ] {
            // The table does not promise any order between the two halves.
            for entries in [
                Vec::from([entry(7, base), entry(8, head)]),
                Vec::from([entry(8, head), entry(7, base)]),
            ] {
                let table = TreeTable::from_entries(entries);
                assert!(table.snapshots.is_empty());
                assert_eq!(table.branches.len(), 1);
                let branch = &table.branches[0];
                assert_eq!((branch.id, branch.scope_ino), (7, 42));
                assert_eq!(branch.state, state);
                assert_eq!(branch.base.entry_id, 7);
                assert_eq!(branch.head.entry_id, 8);
                assert_eq!(names(&table.to_entries()), [base, head]);
            }
        }
    }

    #[test]
    fn entries_that_are_not_a_whole_branch_stay_ordinary_snapshots() {
        for group in [
            &["~7.base.42"][..],
            &["~7.base.42", "~7.head.43"],
            &["~7.base.42", "~7.after.42"],
            &["~7.head.42", "~7.sealed.42"],
            &["~7.base.42", "~7.head.42", "~7.sealed.42"],
            &["~07.base.42", "~07.head.42"],
            &["~+7.base.42", "~+7.head.42"],
            &["~7.base.42.1", "~7.head.42.1"],
            &["~notes", "~7", "~.."],
            &["nightly", "7.base.42"],
        ] {
            let entries: Vec<_> = group
                .iter()
                .zip(1..)
                .map(|(name, id)| entry(id, name))
                .collect();
            let table = TreeTable::from_entries(entries.clone());
            assert!(table.branches.is_empty(), "{group:?}");
            let mut kept = table.to_entries();
            kept.sort_by_key(|entry| entry.id);
            assert_eq!(kept, entries, "{group:?}");
        }
    }

    #[test]
    fn rejected_scope_keeps_paired_entries_as_ordinary_snapshots() {
        let entries = Vec::from([entry(7, "~7.base.42"), entry(8, "~7.head.42")]);
        let table = TreeTable::from_entries_checked(entries.clone(), |_, _, _| Ok(false))
            .expect("from_entries_checked");
        assert!(table.branches.is_empty());
        assert_eq!(table.snapshots, entries);
    }
}
