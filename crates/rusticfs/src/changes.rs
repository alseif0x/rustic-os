// SPDX-License-Identifier: Apache-2.0
//! What changed between two trees, grouped by file and folder.
//!
//! [`ChangeSet`] is the machine form used to merge. [`Change`] is the form shown to a person.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::block::BlockDevice;
use crate::branch::BranchId;
use crate::btree::{
    ExtentRecord, FileKind, InodeRecord, TAG_DIRENT, TAG_EXTENT, TAG_INODE, decode_child_ino,
    parse_dirent_key, parse_extent_key, parse_inode_key,
};
use crate::error::Error;
use crate::fs::RusticFs;
use crate::snapshot::{PathResolver, join_child_path};
use crate::tree_diff::for_each_difference;

/// Most records (files, folders, names and extents) one change set may hold. It bounds the
/// memory needed to list or merge a branch, however large the volume is.
pub const MAX_CHANGE_RECORDS: usize = 65_536;

/// How an object differs between two trees.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ChangeKind {
    Added,
    Removed,
    /// Its content changed.
    Modified,
    /// It has another name or folder, and its content changed too if `modified` is set.
    Moved {
        modified: bool,
    },
}

/// State of an object on one side of a change.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Version {
    pub ino: u64,
    pub size: u64,
    /// Together with `ino`, identifies this exact content.
    pub generation: u64,
}

impl From<InodeRecord> for Version {
    fn from(rec: InodeRecord) -> Self {
        Self {
            ino: rec.ino,
            size: rec.size,
            generation: rec.generation,
        }
    }
}

/// One line of the list of changes made by a branch.
///
/// Moving a folder is a single change: what it contains moves along and is only listed if it
/// changed as well.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Change {
    /// Where the object is now, or where it was if it no longer exists.
    pub path: String,
    /// Where the object was, when that is not `path`.
    pub old_path: Option<String>,
    pub kind: ChangeKind,
    pub file_kind: FileKind,
    pub old: Option<Version>,
    pub new: Option<Version>,
}

/// Both versions of an inode that is not the same in the two trees.
#[derive(Copy, Clone, Debug)]
pub(crate) struct InodeChange {
    pub kind: FileKind,
    pub old: Option<InodeRecord>,
    pub new: Option<InodeRecord>,
}

impl InodeChange {
    pub fn is_folder(&self) -> bool {
        self.kind == FileKind::Directory
    }
}

/// A directory entry that does not refer to the same inode in the two trees.
#[derive(Clone, Debug)]
pub(crate) struct NameChange {
    pub parent: u64,
    pub name: String,
    pub old: Option<u64>,
    pub new: Option<u64>,
}

/// A stretch of file data that is not stored in the same blocks in the two trees.
#[derive(Copy, Clone, Debug)]
pub(crate) struct ExtentChange {
    pub file_block: u64,
    pub old: Option<ExtentRecord>,
    pub new: Option<ExtentRecord>,
}

/// Every difference between two trees.
///
/// Each file system operation stamps the inodes it involves with its own generation. So a
/// changed name always comes with a changed record for its folder and for what it refers to,
/// and changed data with a changed record for its file. [`ChangeSet::collect`] checks it.
#[derive(Debug, Default)]
pub(crate) struct ChangeSet {
    pub inodes: BTreeMap<u64, InodeChange>,
    pub names: Vec<NameChange>,
    pub extents: BTreeMap<u64, Vec<ExtentChange>>,
}

impl ChangeSet {
    pub fn collect<D: BlockDevice>(
        dev: &D,
        from_root: u64,
        to_root: u64,
        total_blocks: u64,
        max_records: usize,
    ) -> Result<Self, Error> {
        let mut set = Self::default();
        let mut records = 0usize;
        for_each_difference(
            dev,
            from_root,
            to_root,
            total_blocks,
            &mut |key, old, new| {
                records += 1;
                if records > max_records {
                    return Err(Error::TooManyChanges);
                }
                set.add(key, old, new)
            },
        )?;
        Ok(set)
    }

    /// Records one key. Keys arrive sorted, so every inode comes before any name or extent.
    fn add(&mut self, key: &[u8], old: Option<&[u8]>, new: Option<&[u8]>) -> Result<(), Error> {
        match key.first() {
            Some(&TAG_INODE) => {
                let ino = parse_inode_key(key)?;
                let old = old.map(InodeRecord::decode).transpose()?;
                let new = new.map(InodeRecord::decode).transpose()?;
                let mut kinds = [old, new].into_iter().flatten().map(|rec| rec.kind);
                let kind = kinds.next().ok_or(Error::Corrupt)?;
                if kinds.any(|other| other != kind) {
                    return Err(Error::Corrupt);
                }
                self.inodes.insert(ino, InodeChange { kind, old, new });
            }
            Some(&TAG_DIRENT) => {
                let (parent, name) = parse_dirent_key(key)?;
                let old = old.map(decode_child_ino).transpose()?;
                let new = new.map(decode_child_ino).transpose()?;
                self.require_changed(parent, true)?;
                for child in [old, new].into_iter().flatten() {
                    self.inodes.get(&child).ok_or(Error::Corrupt)?;
                }
                self.names.push(NameChange {
                    parent,
                    name: name.to_string(),
                    old,
                    new,
                });
            }
            Some(&TAG_EXTENT) => {
                let (ino, file_block) = parse_extent_key(key)?;
                self.require_changed(ino, false)?;
                self.extents.entry(ino).or_default().push(ExtentChange {
                    file_block,
                    old: old.map(ExtentRecord::decode).transpose()?,
                    new: new.map(ExtentRecord::decode).transpose()?,
                });
            }
            _ => return Err(Error::Corrupt),
        }
        Ok(())
    }

    /// Tells whether `ino` is one of the changed folders.
    pub fn is_folder(&self, ino: u64) -> bool {
        self.inodes.get(&ino).is_some_and(InodeChange::is_folder)
    }

    /// Tells whether a changed inode exists in the tree the changes start from.
    pub fn existed_before(&self, ino: u64) -> bool {
        let change = self.inodes.get(&ino);
        change.is_some_and(|change| change.old.is_some())
    }

    /// Tells whether a changed inode exists in the tree the changes lead to.
    pub fn exists_after(&self, ino: u64) -> bool {
        let change = self.inodes.get(&ino);
        change.is_some_and(|change| change.new.is_some())
    }

    /// Tells whether the data of a changed file is not the same in the two trees.
    pub fn data_changed(&self, ino: u64) -> bool {
        let resized = self
            .inodes
            .get(&ino)
            .is_some_and(|change| change.old.map(|rec| rec.size) != change.new.map(|rec| rec.size));
        resized || self.extents.contains_key(&ino)
    }

    fn require_changed(&self, ino: u64, folder: bool) -> Result<(), Error> {
        match self.inodes.get(&ino) {
            Some(change) if change.is_folder() == folder => Ok(()),
            _ => Err(Error::Corrupt),
        }
    }
}

/// Builds the final list, joining the two halves of a file that was replaced by another one.
#[derive(Default)]
struct ChangeList {
    changes: Vec<Change>,
}

impl ChangeList {
    fn push(&mut self, path: &str, old_path: Option<&String>, kind: ChangeKind, of: &InodeChange) {
        self.changes.push(Change {
            path: path.to_string(),
            old_path: old_path.filter(|old| *old != path).cloned(),
            kind,
            file_kind: of.kind,
            old: of
                .old
                .filter(|_| kind != ChangeKind::Added)
                .map(Version::from),
            new: of
                .new
                .filter(|_| kind != ChangeKind::Removed)
                .map(Version::from),
        });
    }

    fn finish(mut self) -> Vec<Change> {
        // `Removed` sorts before `Added`, so both halves of a replacement are neighbours.
        self.changes.sort_by(|a, b| {
            a.path
                .cmp(&b.path)
                .then_with(|| b.old.is_some().cmp(&a.old.is_some()))
        });
        let mut joined: Vec<Change> = Vec::with_capacity(self.changes.len());
        for change in self.changes {
            if let Some(last) = joined.last_mut()
                && last.path == change.path
                && last.kind == ChangeKind::Removed
                && change.kind == ChangeKind::Added
                && last.file_kind != FileKind::Directory
                && change.file_kind != FileKind::Directory
            {
                last.kind = ChangeKind::Modified;
                last.file_kind = change.file_kind;
                last.new = change.new;
            } else {
                joined.push(change);
            }
        }
        joined
    }
}

impl<D: BlockDevice> RusticFs<D> {
    /// Lists what a branch changed since it started, or what its merge changed once merged.
    ///
    /// Fails with [`Error::TooManyChanges`] if there is more than [`MAX_CHANGE_RECORDS`] to
    /// go through.
    pub fn branch_changes(&self, id: BranchId) -> Result<Vec<Change>, Error> {
        let branch = self.table.branch(id)?;
        let from = branch.base.root_tree_block;
        let to = branch.head.root_tree_block;
        let total = self.superblock.total_blocks;
        let set = ChangeSet::collect(&self.dev, from, to, total, MAX_CHANGE_RECORDS)?;
        self.describe_changes(&set, from, to)
    }

    /// Translates a change set into the list a person can review, sorted by path.
    fn describe_changes(&self, set: &ChangeSet, from: u64, to: u64) -> Result<Vec<Change>, Error> {
        let total = self.superblock.total_blocks;
        let mut from_paths = PathResolver::new(from, total);
        let mut to_paths = PathResolver::new(to, total);
        let mut lost: BTreeMap<u64, Vec<String>> = BTreeMap::new();
        let mut gained: BTreeMap<u64, Vec<String>> = BTreeMap::new();
        for change in &set.names {
            for (child, resolver, paths) in [
                (change.old, &mut from_paths, &mut lost),
                (change.new, &mut to_paths, &mut gained),
            ] {
                if let Some(ino) = child {
                    let folder = resolver.resolve_path(&self.dev, change.parent)?;
                    let path = join_child_path(&folder, &change.name);
                    paths.entry(ino).or_default().push(path);
                }
            }
        }

        let mut list = ChangeList::default();
        for (&ino, change) in &set.inodes {
            let lost = lost.remove(&ino).unwrap_or_default();
            let gained = gained.remove(&ino).unwrap_or_default();
            let rewritten = match (change.old, change.new) {
                (Some(_), Some(new)) if !change.is_folder() && set.data_changed(ino) => Some(new),
                _ => None,
            };

            if let (Some(_), Some(_), [old_path], [path]) =
                (change.old, change.new, &lost[..], &gained[..])
            {
                let modified = rewritten.is_some();
                list.push(path, Some(old_path), ChangeKind::Moved { modified }, change);
            } else {
                for path in &lost {
                    list.push(path, None, ChangeKind::Removed, change);
                }
                for path in &gained {
                    list.push(path, None, ChangeKind::Added, change);
                }
            }
            if let Some(new) = rewritten {
                // Every surviving name that was not just added shows the new content.
                for (parent, name) in self.names_in(to, &new)? {
                    let folder = to_paths.resolve_path(&self.dev, parent)?;
                    let path = join_child_path(&folder, &name);
                    if !gained.contains(&path) {
                        let old_folder = from_paths.resolve_path(&self.dev, parent)?;
                        let old_path = join_child_path(&old_folder, &name);
                        list.push(&path, Some(&old_path), ChangeKind::Modified, change);
                    }
                }
            }
        }
        Ok(list.finish())
    }
}
