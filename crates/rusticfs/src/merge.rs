// SPDX-License-Identifier: Apache-2.0
//! Merging a branch, bringing it up to date, and undoing a merge.
//!
//! The three are one operation: take what changed between two trees and repeat it on a third.
//!
//! | Operation | Takes the changes | Repeats them on | The result becomes |
//! | --- | --- | --- | --- |
//! | merge | from the base to the branch | the live tree | the live tree |
//! | refresh | from the base to the branch | the live tree | the branch |
//! | undo | from after to before the merge | the live tree | the live tree |
//!
//! A change is only repeated where the third tree still looks like the starting point. That is
//! decided on inode records and directory entries, whoever changed them. Anything else is a
//! conflict: it stops a merge and an undo, while a refresh keeps what the branch did as long as
//! only files are involved.
//!
//! The result is written in a single superblock commit, so a power loss leaves either the old
//! state or the new one.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use crate::block::BlockDevice;
use crate::branch::{BranchId, BranchRoot, BranchState};
use crate::btree::{
    self, ExtentRecord, FileKind, InodeRecord, dirent_key, encode_child_ino, extent_key,
    extent_range, inode_key,
};
use crate::changes::{ChangeSet, ExtentChange, InodeChange, MAX_CHANGE_RECORDS, NameChange};
use crate::error::Error;
use crate::format::ROOT_INO;
use crate::fs::RusticFs;
use crate::refcount::RefcountTx;
use crate::snapshot::{PathResolver, join_child_path};

/// Why a change could not simply be repeated.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ConflictReason {
    /// The same file was changed, replaced, moved or deleted on both sides.
    BothChanged,
    /// Both sides put something new under the same name.
    NameTaken,
    /// A folder was moved on one side, and moved elsewhere or deleted on the other.
    FolderMoved,
    /// The change needs a folder that no longer exists.
    FolderMissing,
    /// A folder to delete has received something else in the meantime.
    FolderNotEmpty,
    /// The change would reach out of the folder of the branch.
    OutsideScope,
    /// The folder of the branch was itself moved or deleted.
    ScopeMoved,
}

/// A path that changed on both sides.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Conflict {
    pub path: String,
    pub reason: ConflictReason,
}

/// Result of [`RusticFs::branch_merge`], [`RusticFs::branch_refresh`] and
/// [`RusticFs::branch_undo`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MergeOutcome {
    /// Everything was applied in one commit.
    Applied {
        /// Generation of the resulting tree.
        generation: u64,
        /// Conflicts a refresh settled by itself; see [`RusticFs::branch_refresh`].
        settled: Vec<Conflict>,
    },
    /// Nothing was changed because of these conflicts.
    Conflicts(Vec<Conflict>),
    /// Nothing was changed because the branch is not what the caller reviewed.
    HeadMoved { generation: u64 },
}

/// What to do with a conflict that can be settled in favour of the branch.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum OnConflict {
    Stop,
    KeepBranch,
}

#[derive(Copy, Clone)]
struct Request {
    /// The changes are those that lead from this tree...
    from: u64,
    /// ...to this one...
    to: u64,
    /// ...and they are repeated on this one.
    onto: u64,
    /// Inode of the only folder that may change.
    scope: u64,
    on_conflict: OnConflict,
    tick: u64,
}

/// A finished tree that only needs to be committed.
struct Staged {
    /// Holds the new tree, which took over one reference to the root it started from.
    tx: RefcountTx,
    root: u64,
    settled: Vec<Conflict>,
}

impl<D: BlockDevice> RusticFs<D> {
    /// Merges a branch into the live tree: everything it changed, or nothing.
    ///
    /// `expected_generation` is the content the caller reviewed. The merge does not happen if
    /// the branch has changed since then, nor if it conflicts with the live tree. Afterwards
    /// the branch is kept as [`BranchState::Merged`] so that it can be undone.
    pub fn branch_merge(
        &mut self,
        id: BranchId,
        expected_generation: u64,
        tick: u64,
    ) -> Result<MergeOutcome, Error> {
        let branch = self.table.branch(id)?.clone();
        if branch.state == BranchState::Merged {
            return Err(Error::ReadOnly);
        }
        let generation = branch.head.generation;
        if generation != expected_generation {
            return Ok(MergeOutcome::HeadMoved { generation });
        }

        let live = self.superblock.root_tree_block;
        let mut tx = self.allocator.begin_tx();
        // The current live tree stays in the volume as the state to go back to.
        tx.inc_ref(&self.dev, live)?;
        let request = Request {
            from: branch.base.root_tree_block,
            to: branch.head.root_tree_block,
            onto: live,
            scope: branch.scope_ino,
            on_conflict: OnConflict::Stop,
            tick,
        };
        let Staged { mut tx, root, .. } = match self.replay(tx, request)? {
            Ok(staged) => staged,
            Err(conflicts) => return Ok(MergeOutcome::Conflicts(conflicts)),
        };
        tx.inc_ref(&self.dev, root)?;
        btree::drop_tree(&self.dev, &mut tx, branch.base.root_tree_block)?;
        btree::drop_tree(&self.dev, &mut tx, branch.head.root_tree_block)?;

        let mut commit = self.next_commit()?;
        let generation = commit.generation;
        let mut table = self.table.clone();
        let merged = table.branch_mut(id)?;
        merged.state = BranchState::Merged;
        merged.base = BranchRoot {
            entry_id: branch.base.entry_id,
            root_tree_block: live,
            generation: self.superblock.generation,
            created_tick: tick,
        };
        merged.head = BranchRoot {
            entry_id: branch.head.entry_id,
            root_tree_block: root,
            generation,
            created_tick: tick,
        };
        merged.own_blocks = None;
        commit.root_tree_block = root;
        commit.table = Some(table);
        self.commit_tx(tx, commit)?;
        Ok(MergeOutcome::Applied {
            generation,
            settled: Vec::new(),
        })
    }

    /// Rebuilds an open branch on top of the current live tree, keeping what it changed.
    ///
    /// Files that changed on both sides end up where the branch put them, with the data of the
    /// branch if it wrote any and with the newer live data otherwise. A folder the branch
    /// deleted stays if the live tree moved it or put something in it. Every such case is
    /// listed in `settled`, and the live version can still be read through
    /// [`crate::TreeRef::BranchBase`]. Other conflicts about folders stop the operation.
    pub fn branch_refresh(&mut self, id: BranchId, tick: u64) -> Result<MergeOutcome, Error> {
        let branch = self.table.branch(id)?.clone();
        if branch.state != BranchState::Open {
            return Err(Error::ReadOnly);
        }
        let live = self.superblock.root_tree_block;
        if live == branch.base.root_tree_block {
            return Ok(MergeOutcome::Applied {
                generation: branch.head.generation,
                settled: Vec::new(),
            });
        }

        self.measure_open_branches();
        let mut tx = self.allocator.begin_tx();
        // One reference for the new base and another that turns into the new head.
        tx.inc_ref(&self.dev, live)?;
        tx.inc_ref(&self.dev, live)?;
        let request = Request {
            from: branch.base.root_tree_block,
            to: branch.head.root_tree_block,
            onto: live,
            scope: branch.scope_ino,
            on_conflict: OnConflict::KeepBranch,
            tick,
        };
        let staged = match self.replay(tx, request)? {
            Ok(staged) => staged,
            Err(conflicts) => return Ok(MergeOutcome::Conflicts(conflicts)),
        };
        let Staged {
            mut tx,
            root,
            settled,
        } = staged;
        btree::drop_tree(&self.dev, &mut tx, branch.base.root_tree_block)?;
        btree::drop_tree(&self.dev, &mut tx, branch.head.root_tree_block)?;

        let old_own = self
            .table
            .branch(id)?
            .own_blocks
            .unwrap_or(self.branch_limits.per_branch);
        let mut probe = tx.clone();
        btree::drop_tree(&self.dev, &mut probe, root)?;
        let new_own = tx.used_blocks().saturating_sub(probe.used_blocks());
        if let Some(grown) = new_own.checked_sub(old_own).filter(|&g| g > 0) {
            self.check_branch_limits(id, grown)?;
        }

        let mut commit = self.next_commit()?;
        let generation = commit.generation;
        let mut table = self.table.clone();
        let fresh = table.branch_mut(id)?;
        fresh.base.root_tree_block = live;
        fresh.base.generation = generation;
        fresh.head.root_tree_block = root;
        fresh.head.generation = generation;
        fresh.own_blocks = Some(new_own);
        commit.table = Some(table);
        self.commit_tx(tx, commit)?;
        Ok(MergeOutcome::Applied {
            generation,
            settled,
        })
    }

    /// Reverts what a merge changed, everything or nothing, and forgets the branch.
    ///
    /// Later changes to other files stay. A later change to one of the files the merge touched
    /// is a conflict.
    pub fn branch_undo(&mut self, id: BranchId, tick: u64) -> Result<MergeOutcome, Error> {
        let branch = self.table.branch(id)?.clone();
        if branch.state != BranchState::Merged {
            return Err(Error::InvalidArg);
        }
        let request = Request {
            from: branch.head.root_tree_block,
            to: branch.base.root_tree_block,
            onto: self.superblock.root_tree_block,
            scope: branch.scope_ino,
            on_conflict: OnConflict::Stop,
            tick,
        };
        let tx = self.allocator.begin_tx();
        let Staged { mut tx, root, .. } = match self.replay(tx, request)? {
            Ok(staged) => staged,
            Err(conflicts) => return Ok(MergeOutcome::Conflicts(conflicts)),
        };
        btree::drop_tree(&self.dev, &mut tx, branch.base.root_tree_block)?;
        btree::drop_tree(&self.dev, &mut tx, branch.head.root_tree_block)?;

        let mut commit = self.next_commit()?;
        let generation = commit.generation;
        let mut table = self.table.clone();
        table.branches.retain(|branch| branch.id != id);
        commit.root_tree_block = root;
        commit.table = Some(table);
        self.commit_tx(tx, commit)?;
        Ok(MergeOutcome::Applied {
            generation,
            settled: Vec::new(),
        })
    }

    /// Repeats the requested changes in `tx`, or lists the conflicts that prevent it.
    fn replay(
        &mut self,
        tx: RefcountTx,
        request: Request,
    ) -> Result<Result<Staged, Vec<Conflict>>, Error> {
        let total = self.superblock.total_blocks;
        let Request { from, to, onto, .. } = request;
        let changes = ChangeSet::collect(&self.dev, from, to, total, MAX_CHANGE_RECORDS)?;
        let generation = self.next_generation()?;
        let mut replay = Replay {
            fs: self,
            tx,
            root: onto,
            generation,
            request,
            changes: &changes,
            paths: [to, from, onto].map(|root| PathResolver::new(root, total)),
            touched: BTreeMap::new(),
            moved: BTreeSet::new(),
            blocked: BTreeMap::new(),
            settled: BTreeMap::new(),
        };
        replay.check_scope()?;
        if replay.blocked.is_empty() {
            let plan = replay.plan()?;
            if replay.blocked.is_empty() {
                replay.apply(&plan)?;
            }
        }
        Ok(if replay.blocked.is_empty() {
            Ok(Staged {
                tx: replay.tx,
                root: replay.root,
                settled: conflict_list(replay.settled),
            })
        } else {
            Err(conflict_list(replay.blocked))
        })
    }
}

fn conflict_list(conflicts: BTreeMap<String, ConflictReason>) -> Vec<Conflict> {
    conflicts
        .into_iter()
        .map(|(path, reason)| Conflict { path, reason })
        .collect()
}

/// What to do with one change.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Fate {
    /// Nothing: the third tree already looks like the result.
    Done,
    /// Repeat it: the third tree still looks like the starting point.
    Apply,
    /// Impose it on whatever the other side did.
    Override,
}

struct Plan {
    inodes: BTreeMap<u64, Fate>,
    /// One per entry of [`ChangeSet::names`], in the same order.
    names: Vec<Fate>,
}

impl Plan {
    fn inode(&self, ino: u64) -> Fate {
        self.inodes.get(&ino).copied().unwrap_or(Fate::Done)
    }
}

/// Where a folder hangs from.
enum Place {
    Inside,
    Outside,
    /// From itself: two moves that are fine on their own made a loop.
    Detached,
}

/// Indexes of [`Replay::paths`], in the order in which a path to show is looked up.
const TO: usize = 0;
const FROM: usize = 1;
const ONTO: usize = 2;

/// Repeats a change set on top of another tree inside one transaction.
struct Replay<'a, D: BlockDevice> {
    fs: &'a mut RusticFs<D>,
    tx: RefcountTx,
    /// Root of the tree being built.
    root: u64,
    generation: u64,
    request: Request,
    changes: &'a ChangeSet,
    /// Paths in the trees [`TO`], [`FROM`] and [`ONTO`].
    paths: [PathResolver; 3],
    /// Folders whose entries changed in the result, with the change in their subfolder count.
    touched: BTreeMap<u64, i32>,
    /// Existing folders that got a new parent or name.
    moved: BTreeSet<u64>,
    /// Conflicts that stop the operation.
    blocked: BTreeMap<String, ConflictReason>,
    /// Conflicts that do not, because the branch can keep what it did.
    settled: BTreeMap<String, ConflictReason>,
}

impl<D: BlockDevice> Replay<'_, D> {
    // ---- Reporting ----

    fn block(&mut self, path: String, reason: ConflictReason) {
        self.blocked.entry(path).or_insert(reason);
    }

    /// Reports a conflict that only stops the operation if the caller asked for that.
    fn settle(&mut self, path: String, reason: ConflictReason) {
        match self.request.on_conflict {
            OnConflict::Stop => self.block(path, reason),
            OnConflict::KeepBranch => {
                self.settled.entry(path).or_insert(reason);
            }
        }
    }

    /// Path to show for an inode: where the changes leave it, or else where they found it.
    ///
    /// A file may also have names outside the folder of the branch. Those are never shown,
    /// because whoever works in the branch must not learn about them.
    fn path_of(&mut self, ino: u64) -> Result<String, Error> {
        let Request {
            from,
            to,
            onto,
            scope,
            ..
        } = self.request;
        // The folder of the branch may be the root of the volume, which has no name.
        if ino != scope && ino != ROOT_INO {
            for (tree, root) in [(TO, to), (FROM, from), (ONTO, onto)] {
                let Some(rec) = self.fs.find_inode(root, ino)? else {
                    continue;
                };
                let [inside, _] = self.split_names(root, &rec)?;
                if let Some((parent, name)) = inside.first() {
                    let folder = self.paths[tree].resolve_path(&self.fs.dev, *parent)?;
                    return Ok(join_child_path(&folder, name));
                }
            }
        }
        self.paths[FROM].resolve_path(&self.fs.dev, scope)
    }

    fn path_of_name(&mut self, change: &NameChange) -> Result<String, Error> {
        Ok(join_child_path(&self.path_of(change.parent)?, &change.name))
    }

    // ---- Planning: only reads ----

    /// The folder must still be where it was, or the changes would land somewhere else than
    /// the place that was reviewed.
    fn check_scope(&mut self) -> Result<(), Error> {
        let Request { onto, scope, .. } = self.request;
        let expected = self.paths[FROM].resolve_path(&self.fs.dev, scope)?;
        let in_place = self.fs.find_inode(onto, scope)?.is_some()
            && self.paths[ONTO].resolve_path(&self.fs.dev, scope)? == expected;
        if !in_place {
            self.block(expected, ConflictReason::ScopeMoved);
        }
        Ok(())
    }

    fn plan(&mut self) -> Result<Plan, Error> {
        let changes = self.changes;
        let mut inodes = BTreeMap::new();
        for (&ino, change) in &changes.inodes {
            inodes.insert(ino, self.plan_inode(ino, change)?);
        }
        let new_places: BTreeMap<u64, &NameChange> = changes
            .names
            .iter()
            .filter_map(|change| change.new.map(|child| (child, change)))
            .collect();
        let mut names = Vec::with_capacity(changes.names.len());
        let mut inside = BTreeSet::new();
        for change in &changes.names {
            self.check_folders(&new_places, change)?;
            let fate = self.plan_name(change)?;
            if fate != Fate::Done {
                self.check_place(change.parent, &mut inside)?;
            }
            names.push(fate);
        }
        Ok(Plan { inodes, names })
    }

    fn plan_inode(&mut self, ino: u64, change: &InodeChange) -> Result<Fate, Error> {
        let here = self.fs.find_inode(self.request.onto, ino)?;
        if here == change.old {
            return Ok(Fate::Apply);
        }
        if here == change.new {
            return Ok(Fate::Done);
        }
        if !change.is_folder() {
            let path = self.path_of(ino)?;
            self.settle(path, ConflictReason::BothChanged);
            return Ok(Fate::Override);
        }
        // A folder record changes with every entry, so a different one is not a conflict by
        // itself: its entries are compared one by one.
        Ok(match (change.old, here) {
            (Some(_), Some(_)) => Fate::Apply,
            (Some(_), None) => Fate::Done,
            (None, _) => {
                let path = self.path_of(ino)?;
                self.block(path, ConflictReason::BothChanged);
                Fate::Done
            }
        })
    }

    /// A folder has a single place, so it cannot follow two different moves. Nor can anything
    /// be put in a folder that is gone.
    fn check_folders(
        &mut self,
        new_places: &BTreeMap<u64, &NameChange>,
        change: &NameChange,
    ) -> Result<(), Error> {
        let onto = self.request.onto;
        if let Some(folder) = change.old
            && self.changes.is_folder(folder)
            && self.entry(onto, change)? != Some(folder)
        {
            let exists = self.fs.find_inode(onto, folder)?.is_some();
            match new_places.get(&folder) {
                // Deleted here. If the other side moved it, it stays where it is now.
                None if exists => {
                    let path = self.path_of(folder)?;
                    self.settle(path, ConflictReason::FolderMoved);
                }
                None => {}
                Some(_) if !exists => {
                    let path = self.path_of(folder)?;
                    self.block(path, ConflictReason::FolderMissing);
                }
                Some(place) if self.entry(onto, place)? != Some(folder) => {
                    let path = self.path_of(folder)?;
                    self.block(path, ConflictReason::FolderMoved);
                }
                // Both sides moved it to the same place.
                Some(_) => {}
            }
        }
        if change.new.is_some()
            && self.changes.existed_before(change.parent)
            && self.fs.find_inode(onto, change.parent)?.is_none()
        {
            let path = self.path_of(change.parent)?;
            self.block(path, ConflictReason::FolderMissing);
        }
        Ok(())
    }

    /// The other side may have moved a folder out of the folder of the branch.
    fn check_place(&mut self, folder: u64, inside: &mut BTreeSet<u64>) -> Result<(), Error> {
        let onto = self.request.onto;
        if self.fs.find_inode(onto, folder)?.is_some()
            && !matches!(self.place_of(onto, folder, inside)?, Place::Inside)
        {
            let path = self.path_of(folder)?;
            self.block(path, ConflictReason::OutsideScope);
        }
        Ok(())
    }

    fn plan_name(&mut self, change: &NameChange) -> Result<Fate, Error> {
        let onto = self.request.onto;
        let here = self.entry(onto, change)?;
        if here == change.old {
            return Ok(Fate::Apply);
        }
        if here == change.new {
            return Ok(Fate::Done);
        }
        let removes_file = change.old.is_some_and(|old| !self.changes.is_folder(old));
        let puts_file = change.new.is_some_and(|new| !self.changes.is_folder(new));
        let finds_file = match here {
            Some(other) => !self.is_folder_in(onto, other)?,
            None => false,
        };
        let (can_settle, reason) = match (change.new, here) {
            // The other side replaced the very file that is to be removed.
            (None, _) if removes_file && finds_file => (true, ConflictReason::BothChanged),
            // What is here now has nothing to do with what is to be removed.
            (None, _) => return Ok(Fate::Done),
            // The other side deleted the file this one replaced.
            (Some(_), None) if removes_file && puts_file => (true, ConflictReason::BothChanged),
            // Both sides removed what was here, so the name is free.
            (Some(_), None) => return Ok(Fate::Apply),
            (Some(_), Some(_)) if removes_file => {
                (puts_file && finds_file, ConflictReason::BothChanged)
            }
            (Some(_), Some(_)) => (puts_file && finds_file, ConflictReason::NameTaken),
        };
        let path = self.path_of_name(change)?;
        if can_settle {
            self.settle(path, reason);
            Ok(Fate::Override)
        } else {
            self.block(path, reason);
            Ok(Fate::Done)
        }
    }

    fn entry(&self, root: u64, change: &NameChange) -> Result<Option<u64>, Error> {
        self.fs.lookup_dirent(root, change.parent, &change.name)
    }

    fn is_folder_in(&self, root: u64, ino: u64) -> Result<bool, Error> {
        let rec = self.fs.find_inode(root, ino)?;
        Ok(rec.is_some_and(|rec| rec.kind == FileKind::Directory))
    }

    /// Finds out where `folder` hangs from in the tree at `root`. `inside` remembers folders
    /// known to be inside.
    fn place_of(&self, root: u64, folder: u64, inside: &mut BTreeSet<u64>) -> Result<Place, Error> {
        let mut climbed = BTreeSet::new();
        let mut cur = folder;
        while cur != self.request.scope && !inside.contains(&cur) {
            if !climbed.insert(cur) {
                return Ok(Place::Detached);
            }
            if cur == ROOT_INO {
                return Ok(Place::Outside);
            }
            cur = self.fs.read_inode(root, cur)?.parent_ino;
        }
        inside.extend(climbed);
        Ok(Place::Inside)
    }

    /// Splits the names of a file into those inside the folder of the branch and the rest.
    fn split_names(&self, root: u64, rec: &InodeRecord) -> Result<[Vec<(u64, String)>; 2], Error> {
        let mut inside = BTreeSet::new();
        let mut split = [Vec::new(), Vec::new()];
        for (parent, name) in self.fs.names_in(root, rec)? {
            let side = match self.place_of(root, parent, &mut inside)? {
                Place::Inside => 0,
                Place::Outside | Place::Detached => 1,
            };
            split[side].push((parent, name));
        }
        Ok(split)
    }

    // ---- Applying: writes to the transaction ----

    fn apply(&mut self, plan: &Plan) -> Result<(), Error> {
        let steps = [
            Self::evict_overridden_files,
            Self::remove_old_entries,
            Self::write_inodes,
            Self::remove_folders,
            Self::write_new_entries,
            Self::restore_overridden_files,
            Self::finish_folders,
            Self::check_result_scope,
        ];
        for step in steps {
            step(self, plan)?;
            // With a conflict something was left out, and the tree is not going to be used.
            if !self.blocked.is_empty() {
                break;
            }
        }
        Ok(())
    }

    /// Clears the way for files that changed on both sides. Names that the branch had outside
    /// its folder are not its business: they stay, and keep the file alive.
    fn evict_overridden_files(&mut self, plan: &Plan) -> Result<(), Error> {
        for (&ino, change) in &self.changes.inodes {
            if plan.inode(ino) != Fate::Override {
                continue;
            }
            let Some(here) = self.fs.find_inode(self.root, ino)? else {
                continue;
            };
            let outside = match &change.new {
                Some(new) => self.split_names(self.request.to, new)?[1].clone(),
                None => Vec::new(),
            };
            let [inside, _] = self.split_names(self.root, &here)?;
            for name in inside.iter().filter(|name| !outside.contains(name)) {
                self.unlink_file(name.0, &name.1, ino)?;
            }
        }
        Ok(())
    }

    fn remove_old_entries(&mut self, plan: &Plan) -> Result<(), Error> {
        let changes = self.changes;
        for (change, fate) in changes.names.iter().zip(&plan.names) {
            if *fate == Fate::Done {
                continue;
            }
            match self.entry(self.root, change)? {
                None => {}
                // A folder to delete keeps its name until it is known to be empty.
                Some(there) if self.is_doomed_folder(there) => {}
                Some(there) if Some(there) == change.old => {
                    let folder = changes.is_folder(there);
                    self.remove_entry(change.parent, &change.name, folder)?;
                }
                Some(there) => self.unlink_file(change.parent, &change.name, there)?,
            }
        }
        Ok(())
    }

    fn is_doomed_folder(&self, ino: u64) -> bool {
        self.changes.is_folder(ino) && !self.changes.exists_after(ino)
    }

    /// Writes files with their data, and the records of new folders.
    fn write_inodes(&mut self, plan: &Plan) -> Result<(), Error> {
        let changes = self.changes;
        for (&ino, change) in &changes.inodes {
            if plan.inode(ino) != Fate::Apply {
                continue;
            }
            match change.new {
                Some(new) if change.is_folder() => {
                    if change.old.is_none() {
                        // Subfolders are counted when their entries are written.
                        let empty = InodeRecord { links: 2, ..new };
                        self.put(inode_key(ino), empty.encode())?;
                    }
                }
                Some(new) => {
                    for extent in changes.extents.get(&ino).into_iter().flatten() {
                        self.apply_extent(ino, extent)?;
                    }
                    self.put(inode_key(ino), new.encode())?;
                }
                None if change.is_folder() => {}
                None => {
                    self.root = self.fs.remove_inode_and_extents(
                        &mut self.tx,
                        self.root,
                        self.generation,
                        ino,
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Deletes folders from the innermost outwards, and only if nothing else is left in them.
    fn remove_folders(&mut self, plan: &Plan) -> Result<(), Error> {
        let mut doomed = Vec::new();
        for (change, fate) in self.changes.names.iter().zip(&plan.names) {
            if let Some(folder) = change.old
                && *fate != Fate::Done
                && self.is_doomed_folder(folder)
                && self.entry(self.root, change)? == Some(folder)
            {
                let path = self.paths[FROM].resolve_path(&self.fs.dev, folder)?;
                doomed.push((path, folder, change));
            }
        }
        // A path sorts before everything below it.
        doomed.sort_by(|a, b| b.0.cmp(&a.0));
        for (path, folder, change) in doomed {
            if self.fs.has_children(self.root, folder)? {
                self.settle(path, ConflictReason::FolderNotEmpty);
                continue;
            }
            self.remove_entry(change.parent, &change.name, true)?;
            self.take(&inode_key(folder))?.ok_or(Error::Corrupt)?;
        }
        Ok(())
    }

    fn write_new_entries(&mut self, plan: &Plan) -> Result<(), Error> {
        let changes = self.changes;
        for (change, fate) in changes.names.iter().zip(&plan.names) {
            let Some(child) = change.new else {
                continue;
            };
            if *fate == Fate::Done || plan.inode(child) == Fate::Override {
                continue;
            }
            if self.entry(self.root, change)?.is_some() {
                // Only a folder that could not be deleted can still be here.
                let path = self.path_of_name(change)?;
                self.block(path, ConflictReason::NameTaken);
                continue;
            }
            let folder = changes.is_folder(child);
            self.write_entry(change.parent, &change.name, child, folder)?;
            if folder && changes.existed_before(child) {
                self.moved.insert(child);
            }
        }
        Ok(())
    }

    /// Puts back the files that changed on both sides: where the branch has them, with its
    /// data if it wrote any and with the newer data otherwise.
    fn restore_overridden_files(&mut self, plan: &Plan) -> Result<(), Error> {
        let Request { to, onto, .. } = self.request;
        for (&ino, change) in &self.changes.inodes {
            let Some(new) = change.new.filter(|_| plan.inode(ino) == Fate::Override) else {
                continue;
            };
            let [inside, outside] = self.split_names(to, &new)?;
            let Some(&(parent_ino, _)) = inside.first() else {
                continue;
            };
            let here = self.fs.find_inode(onto, ino)?;
            let (source, kept) = match here {
                Some(here) if !self.changes.data_changed(ino) => (onto, here),
                _ => (to, new),
            };

            let shared = self.fs.find_inode(self.root, ino)?;
            if let Some(rec) = &shared {
                // It is still there under a name the branch cannot reach.
                let names = self.fs.names_in(self.root, rec)?;
                if source == to || names.iter().any(|name| !outside.contains(name)) {
                    let path = self.path_of(ino)?;
                    self.block(path, ConflictReason::OutsideScope);
                    continue;
                }
            } else {
                self.copy_extents(source, ino)?;
            }

            let names = u32::try_from(inside.len()).map_err(|_| Error::Corrupt)?;
            let links = shared
                .map_or(0, |rec| rec.links)
                .checked_add(names)
                .ok_or(Error::Corrupt)?;
            let rec = InodeRecord {
                parent_ino,
                links,
                generation: self.generation,
                ..kept
            };
            self.put(inode_key(ino), rec.encode())?;
            for (parent, name) in inside {
                self.impose_entry(parent, &name, ino)?;
            }
        }
        Ok(())
    }

    /// Gives a file one of its names, in place of any other file that has it.
    fn impose_entry(&mut self, parent: u64, name: &str, ino: u64) -> Result<(), Error> {
        let reason = if !self.is_folder_in(self.root, parent)? {
            Some(ConflictReason::FolderMissing)
        } else {
            match self.fs.lookup_dirent(self.root, parent, name)? {
                Some(there) if self.is_folder_in(self.root, there)? => {
                    Some(ConflictReason::NameTaken)
                }
                Some(there) => {
                    self.unlink_file(parent, name, there)?;
                    None
                }
                None => None,
            }
        };
        if let Some(reason) = reason {
            let path = join_child_path(&self.path_of(parent)?, name);
            self.block(path, reason);
            return Ok(());
        }
        self.write_entry(parent, name, ino, false)
    }

    /// Brings the record of every affected folder in line with its entries.
    fn finish_folders(&mut self, plan: &Plan) -> Result<(), Error> {
        let changes = self.changes;
        let changed = changes
            .inodes
            .iter()
            .filter(|(ino, change)| change.is_folder() && plan.inode(**ino) != Fate::Done)
            .map(|(&ino, _)| ino);
        let folders: BTreeSet<u64> = self.touched.keys().copied().chain(changed).collect();
        for ino in folders {
            let Some(here) = self.fs.find_inode(self.root, ino)? else {
                continue;
            };
            let subfolders = self.touched.get(&ino).copied();
            let links = here
                .links
                .checked_add_signed(subfolders.unwrap_or(0))
                .ok_or(Error::Corrupt)?;

            let change = changes.inodes.get(&ino);
            let new = change.and_then(|change| change.new);
            let was_untouched = change.is_some_and(|change| match change.old {
                Some(old) => here == old,
                None => true,
            });
            let moved = self.moved.contains(&ino);
            let rec = match new {
                // Nobody else changed it, so it ends up exactly as in the branch.
                Some(new) if was_untouched && links == new.links => new,
                _ if subfolders.is_some() || moved => InodeRecord {
                    parent_ino: match new {
                        Some(new) if moved => new.parent_ino,
                        _ => here.parent_ino,
                    },
                    links,
                    modified_tick: self.request.tick,
                    generation: self.generation,
                    ..here
                },
                _ => continue,
            };
            self.put(inode_key(ino), rec.encode())?;
        }
        Ok(())
    }

    /// Checks on the finished tree that everything that changed hangs from the folder of the
    /// branch. The other side may have moved a subfolder out of it, or into another one that
    /// the branch moved in turn.
    fn check_result_scope(&mut self, plan: &Plan) -> Result<(), Error> {
        let mut folders: BTreeSet<u64> = self.touched.keys().copied().collect();
        for (&ino, change) in &self.changes.inodes {
            if let Some(new) = change.new
                && !change.is_folder()
                && plan.inode(ino) == Fate::Apply
            {
                let outside = if self.changes.data_changed(ino) {
                    Vec::new()
                } else {
                    self.split_names(self.request.to, &new)?[1].clone()
                };
                for (parent, name) in self.fs.names_in(self.root, &new)? {
                    if !outside.contains(&(parent, name)) {
                        folders.insert(parent);
                    }
                }
            }
        }

        let mut inside = BTreeSet::new();
        for folder in folders {
            if self.fs.find_inode(self.root, folder)?.is_none() {
                continue;
            }
            let reason = match self.place_of(self.root, folder, &mut inside)? {
                Place::Inside => continue,
                Place::Outside => ConflictReason::OutsideScope,
                Place::Detached => ConflictReason::FolderMoved,
            };
            let path = self.path_of(folder)?;
            self.block(path, reason);
        }
        Ok(())
    }

    // ---- Single steps ----

    fn put(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<Option<Vec<u8>>, Error> {
        let (root, previous) = btree::insert(
            &mut self.fs.dev,
            &mut self.tx,
            self.root,
            self.generation,
            key,
            value,
        )?;
        self.root = root;
        Ok(previous)
    }

    fn take(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        let (root, previous) = btree::remove(
            &mut self.fs.dev,
            &mut self.tx,
            self.root,
            self.generation,
            key,
        )?;
        self.root = root;
        Ok(previous)
    }

    fn write_entry(
        &mut self,
        parent: u64,
        name: &str,
        child: u64,
        folder: bool,
    ) -> Result<(), Error> {
        let previous = self.put(dirent_key(parent, name), encode_child_ino(child))?;
        if previous.is_some() {
            return Err(Error::Corrupt);
        }
        *self.touched.entry(parent).or_insert(0) += i32::from(folder);
        Ok(())
    }

    fn remove_entry(&mut self, parent: u64, name: &str, folder: bool) -> Result<(), Error> {
        self.take(&dirent_key(parent, name))?
            .ok_or(Error::Corrupt)?;
        *self.touched.entry(parent).or_insert(0) -= i32::from(folder);
        Ok(())
    }

    /// Removes one name of a file, and the file itself if it was the last one.
    fn unlink_file(&mut self, parent: u64, name: &str, ino: u64) -> Result<(), Error> {
        self.remove_entry(parent, name, false)?;
        self.root = self.fs.unlink_or_dec_inode(
            &mut self.tx,
            self.root,
            self.generation,
            parent,
            ino,
            self.request.tick,
        )?;
        Ok(())
    }

    fn apply_extent(&mut self, ino: u64, change: &ExtentChange) -> Result<(), Error> {
        let key = extent_key(ino, change.file_block);
        let previous = match change.new {
            Some(new) => {
                self.share_blocks(new)?;
                self.put(key, new.encode())?
            }
            None => self.take(&key)?,
        };
        // The record of the file said that its data had not changed here.
        if previous != change.old.map(|old| old.encode()) {
            return Err(Error::Corrupt);
        }
        if let Some(old) = change.old {
            for i in 0..u64::from(old.block_len) {
                self.tx.dec_ref(&self.fs.dev, old.phys_block + i)?;
            }
        }
        Ok(())
    }

    /// Gives a file the data it has in the tree at `source`.
    fn copy_extents(&mut self, source: u64, ino: u64) -> Result<(), Error> {
        let (start, end) = extent_range(ino);
        let total = self.fs.superblock.total_blocks;
        for (key, value) in btree::range_scan(&self.fs.dev, source, total, &start, &end)? {
            self.share_blocks(ExtentRecord::decode(&value)?)?;
            if self.put(key, value)?.is_some() {
                return Err(Error::Corrupt);
            }
        }
        Ok(())
    }

    fn share_blocks(&mut self, extent: ExtentRecord) -> Result<(), Error> {
        for i in 0..u64::from(extent.block_len) {
            self.tx.inc_ref(&self.fs.dev, extent.phys_block + i)?;
        }
        Ok(())
    }
}
