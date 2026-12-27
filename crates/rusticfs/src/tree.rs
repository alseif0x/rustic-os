// SPDX-License-Identifier: Apache-2.0
//! Chooses which tree of a volume an operation reads or changes, and where its result is kept.
//!
//! Every path operation works on one tree: the live one or a branch. [`RusticFs::commit_tree`]
//! is the only place that decides which root pointer a finished change replaces.

use alloc::string::String;
use alloc::vec::Vec;

use crate::block::BlockDevice;
use crate::branch::{BranchId, BranchState, TreeTable};
use crate::error::Error;
use crate::format::{ROOT_INO, Superblock, write_superblock_slot};
use crate::fs::RusticFs;
use crate::refcount::RefcountTx;
use crate::snapshot::write_snapshot_table;

/// One of the trees kept in a volume.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub enum TreeRef {
    /// The tree an ordinary path refers to.
    #[default]
    Live,
    /// Current content of a branch. Once merged, the live tree right after that merge.
    Branch(BranchId),
    /// What a branch started from. Once merged, the live tree right before that merge.
    /// Always read-only.
    BranchBase(BranchId),
}

/// A path inside one tree. A plain string refers to the live tree.
///
/// Branch paths use the same absolute form as live ones, but only the folder the branch was
/// created for can be reached; anything else fails with [`Error::OutsideBranch`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct TreePath<'a> {
    pub tree: TreeRef,
    pub path: &'a str,
}

impl<'a> TreePath<'a> {
    /// Names `path` inside `tree`.
    pub const fn new(tree: TreeRef, path: &'a str) -> Self {
        Self { tree, path }
    }
}

impl<'a> From<&'a str> for TreePath<'a> {
    fn from(path: &'a str) -> Self {
        Self::new(TreeRef::Live, path)
    }
}

impl<'a> From<&'a String> for TreePath<'a> {
    fn from(path: &'a String) -> Self {
        Self::from(path.as_str())
    }
}

/// Everything one superblock commit may replace.
pub(crate) struct Commit {
    pub generation: u64,
    pub root_tree_block: u64,
    pub next_inode: u64,
    pub next_snap_id: u64,
    /// New snapshot table, or `None` when the current one stays.
    pub table: Option<TreeTable>,
}

impl<D: BlockDevice> RusticFs<D> {
    /// Returns the root block `tree` points at.
    pub(crate) fn tree_root(&self, tree: TreeRef) -> Result<u64, Error> {
        Ok(match tree {
            TreeRef::Live => self.superblock.root_tree_block,
            TreeRef::Branch(id) => self.table.branch(id)?.head.root_tree_block,
            TreeRef::BranchBase(id) => self.table.branch(id)?.base.root_tree_block,
        })
    }

    /// Fails unless `tree` accepts changes.
    pub(crate) fn require_writable(&mut self, tree: TreeRef) -> Result<(), Error> {
        let id = match tree {
            TreeRef::Live => return Ok(()),
            TreeRef::Branch(id) | TreeRef::BranchBase(id) => id,
        };
        let open = self.table.branch(id)?.state == BranchState::Open;
        if !open || tree == TreeRef::BranchBase(id) {
            return Err(Error::ReadOnly);
        }
        self.measure_open_branches();
        Ok(())
    }

    /// Inodes from the volume root down to the only folder `tree` exposes, or `None` when the
    /// whole tree is reachable.
    pub(crate) fn exposed_chain(&self, tree: TreeRef) -> Result<Option<Vec<u64>>, Error> {
        let (TreeRef::Branch(id) | TreeRef::BranchBase(id)) = tree else {
            return Ok(None);
        };
        let scope = self.table.branch(id)?.scope_ino;
        self.ancestor_chain(self.tree_root(tree)?, scope).map(Some)
    }

    /// Lists the inodes from the volume root down to directory `ino`, both included.
    pub(crate) fn ancestor_chain(&self, root: u64, ino: u64) -> Result<Vec<u64>, Error> {
        let mut chain = Vec::from([ino]);
        let mut cur = ino;
        while cur != ROOT_INO {
            cur = self.read_inode(root, cur)?.parent_ino;
            if chain.contains(&cur) {
                return Err(Error::Corrupt);
            }
            chain.push(cur);
        }
        chain.reverse();
        Ok(chain)
    }

    /// Starts from the current state, so that a caller only names what it replaces.
    pub(crate) fn next_commit(&self) -> Result<Commit, Error> {
        Ok(Commit {
            generation: self.next_generation()?,
            root_tree_block: self.superblock.root_tree_block,
            next_inode: self.superblock.next_inode,
            next_snap_id: self.superblock.next_snap_id,
            table: None,
        })
    }

    /// Makes `new_root` the content of `tree` in one atomic commit.
    pub(crate) fn commit_tree(
        &mut self,
        tx: RefcountTx,
        tree: TreeRef,
        new_root: u64,
        next_inode: u64,
    ) -> Result<(), Error> {
        let mut commit = self.next_commit()?;
        commit.next_inode = next_inode;
        match tree {
            TreeRef::Live => {
                commit.root_tree_block = new_root;
                self.commit_tx(tx, commit)
            }
            TreeRef::Branch(id) => {
                let mut table = self.table.clone();
                let head = &mut table.branch_mut(id)?.head;
                head.root_tree_block = new_root;
                head.generation = commit.generation;
                commit.table = Some(table);

                let used_before = self.superblock.used_blocks;
                self.commit_tx(tx, commit)?;
                self.account_branch_write(id, used_before);
                Ok(())
            }
            TreeRef::BranchBase(_) => Err(Error::ReadOnly),
        }
    }

    /// Like [`Self::commit_tree`], for changes that add data: refuses to let a branch outgrow
    /// its share of the volume.
    pub(crate) fn commit_growth(
        &mut self,
        tx: RefcountTx,
        tree: TreeRef,
        new_root: u64,
        next_inode: u64,
    ) -> Result<(), Error> {
        if let TreeRef::Branch(id) = tree {
            let grown = tx.used_blocks().saturating_sub(self.superblock.used_blocks);
            self.check_branch_limits(id, grown)?;
        }
        self.commit_tree(tx, tree, new_root, next_inode)
    }

    /// Writes one superblock generation: every change in `commit` becomes durable or none does.
    pub(crate) fn commit_tx(&mut self, mut tx: RefcountTx, commit: Commit) -> Result<(), Error> {
        let mut snap_table_block = self.superblock.snap_table_block;
        if let Some(table) = &commit.table {
            snap_table_block = write_snapshot_table(
                &mut self.dev,
                &mut tx,
                &table.to_entries(),
                Some(snap_table_block),
            )?;
        }
        let rc_commit = tx.commit(&mut self.dev, commit.generation)?;

        // BARRIER 1: flush all CoW data, B+Tree, snapshot table, and refcount tree writes
        // before touching the alternating superblock slot.
        self.dev.flush()?;

        let new_sb = Superblock {
            generation: commit.generation,
            total_blocks: self.superblock.total_blocks,
            root_tree_block: commit.root_tree_block,
            refcount_root_block: rc_commit.root_block,
            snap_table_block,
            next_inode: commit.next_inode,
            next_snap_id: commit.next_snap_id,
            used_blocks: rc_commit.used_blocks,
            flags: self.superblock.flags,
            refcount_height: self.superblock.refcount_height,
        };

        write_superblock_slot(&mut self.dev, new_sb.slot(), &new_sb)?;
        // BARRIER 2: superblock is durable before promoting `pending_free` blocks to free.
        self.dev.flush()?;

        self.superblock = new_sb;
        self.allocator.apply_commit(rc_commit);
        if let Some(table) = commit.table {
            self.table = table;
        }
        Ok(())
    }
}
