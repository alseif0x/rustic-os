// SPDX-License-Identifier: Apache-2.0
//! Symbolic links, hard links, bounded symlink resolution, and free-block `TRIM`/`DISCARD`
//! implemented on [`RusticFs`].

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::ops::ControlFlow;

use crate::block::{BLOCK_SIZE, BlockDevice};
use crate::btree::{
    self, ExtentRecord, FileKind, InodeRecord, TAG_DIRENT, decode_child_ino, dirent_key,
    dirent_range, encode_child_ino, extent_key, inode_key, parse_dirent_key,
};
use crate::checksum::crc32c;
use crate::error::Error;
use crate::format::{FIRST_DATA_BLOCK, ROOT_INO, is_valid_block_ptr};
use crate::fs::{RusticFs, Stat, parse_path};
use crate::refcount::{RefcountTx, collect_and_verify_refcounts};
use crate::tree::{TreePath, TreeRef};

/// Maximum number of symbolic link hops followed while resolving a single path.
pub const MAX_SYMLINK_DEPTH: usize = 16;

/// Maximum UTF-8 byte length of a symbolic link target stored in a single 4 KiB extent.
pub const MAX_SYMLINK_TARGET_LEN: usize = BLOCK_SIZE;

const MAX_COMPONENT_LEN: usize = 255;
const DEFAULT_SYMLINK_MODE: u32 = 0o777;

/// Key range that holds every directory entry of a tree.
const EVERY_DIRENT: (&[u8], &[u8]) = (&[TAG_DIRENT], &[TAG_DIRENT + 1]);

impl<D: BlockDevice> RusticFs<D> {
    /// Creates a symbolic link at `link_path` storing raw UTF-8 `target` in one atomic CoW tx.
    pub fn symlink<'p>(
        &mut self,
        link_path: impl Into<TreePath<'p>>,
        target: &str,
        tick: u64,
    ) -> Result<Stat, Error> {
        let target_bytes = target.as_bytes();
        if target_bytes.is_empty()
            || target_bytes.len() > MAX_SYMLINK_TARGET_LEN
            || target.contains('\0')
        {
            return Err(Error::InvalidArg);
        }

        let at = link_path.into();
        self.require_writable(at.tree)?;
        let (mut root, parent_ino, name) = self.resolve_parent_follow(at, Error::AlreadyExists)?;
        let mut parent_rec = self.read_inode(root, parent_ino)?;
        if self.lookup_dirent(root, parent_ino, name)?.is_some() {
            return Err(Error::AlreadyExists);
        }

        let new_ino = self.superblock.next_inode;
        let next_inode = new_ino.checked_add(1).ok_or(Error::NoSpace)?;
        let next_gen = self.next_generation()?;

        let mut payload_buf = [0u8; BLOCK_SIZE];
        payload_buf[..target_bytes.len()].copy_from_slice(target_bytes);
        let data_crc = crc32c(&payload_buf);

        let new_rec = InodeRecord {
            ino: new_ino,
            parent_ino,
            kind: FileKind::Symlink,
            size: target_bytes.len() as u64,
            blocks: 1,
            mode: DEFAULT_SYMLINK_MODE,
            links: 1,
            generation: next_gen,
            created_tick: tick,
            modified_tick: tick,
        };
        parent_rec.modified_tick = tick;
        parent_rec.generation = next_gen;

        let mut tx = self.allocator.begin_tx();

        let phys_block = tx.alloc_block(&self.dev)?;
        self.dev.write_block(phys_block, &payload_buf)?;
        let ext = ExtentRecord {
            phys_block,
            block_len: 1,
            data_crc32c: data_crc,
        };

        let (r, _) = btree::insert(
            &mut self.dev,
            &mut tx,
            root,
            next_gen,
            extent_key(new_ino, 0),
            ext.encode(),
        )?;
        root = r;
        let (r, _) = btree::insert(
            &mut self.dev,
            &mut tx,
            root,
            next_gen,
            inode_key(new_ino),
            new_rec.encode(),
        )?;
        root = r;
        let (r, _) = btree::insert(
            &mut self.dev,
            &mut tx,
            root,
            next_gen,
            dirent_key(parent_ino, name),
            encode_child_ino(new_ino),
        )?;
        root = r;
        let (r, _) = btree::insert(
            &mut self.dev,
            &mut tx,
            root,
            next_gen,
            inode_key(parent_ino),
            parent_rec.encode(),
        )?;

        self.commit_growth(tx, at.tree, r, next_inode)?;
        Ok(Stat::from(new_rec))
    }

    /// Reads the raw UTF-8 target path stored in the symbolic link at `path`.
    ///
    /// Returns [`Error::InvalidArg`] if `path` does not refer to a symbolic link.
    pub fn readlink<'p>(&self, path: impl Into<TreePath<'p>>) -> Result<String, Error> {
        let (root, ino) = self.resolve_path_follow(path.into(), false)?;
        let rec = self.read_inode(root, ino)?;
        self.read_symlink_target_inode(root, &rec)
    }

    /// Returns metadata for `path` without following the final component if it is a symbolic link.
    pub fn lstat<'p>(&self, path: impl Into<TreePath<'p>>) -> Result<Stat, Error> {
        let (root, ino) = self.resolve_path_follow(path.into(), false)?;
        Ok(Stat::from(self.read_inode(root, ino)?))
    }

    /// Creates a hard link at `new_path` referencing the existing non-directory inode at `existing_path`.
    ///
    /// Rejects directories with [`Error::IsDirectory`], increments `inode.links`, and inserts
    /// the new directory entry atomically in a single Copy-on-Write transaction. `new_path` is
    /// taken from the same tree as `existing_path`.
    pub fn hardlink<'p>(
        &mut self,
        existing_path: impl Into<TreePath<'p>>,
        new_path: &str,
        tick: u64,
    ) -> Result<Stat, Error> {
        let existing = existing_path.into();
        self.require_writable(existing.tree)?;
        let (mut root, existing_ino) = self.resolve_path_follow(existing, false)?;
        let mut existing_rec = self.read_inode(root, existing_ino)?;
        if existing_rec.kind == FileKind::Directory {
            return Err(Error::IsDirectory);
        }

        let new = TreePath::new(existing.tree, new_path);
        let (_, new_parent_ino, new_name) =
            self.resolve_parent_follow(new, Error::AlreadyExists)?;
        if self
            .lookup_dirent(root, new_parent_ino, new_name)?
            .is_some()
        {
            return Err(Error::AlreadyExists);
        }

        let new_links = existing_rec.links.checked_add(1).ok_or(Error::NoSpace)?;
        let mut new_parent_rec = self.read_inode(root, new_parent_ino)?;

        let next_gen = self.next_generation()?;
        existing_rec.links = new_links;
        existing_rec.modified_tick = tick;
        existing_rec.generation = next_gen;
        new_parent_rec.modified_tick = tick;
        new_parent_rec.generation = next_gen;

        let mut tx = self.allocator.begin_tx();
        let (r, _) = btree::insert(
            &mut self.dev,
            &mut tx,
            root,
            next_gen,
            dirent_key(new_parent_ino, new_name),
            encode_child_ino(existing_ino),
        )?;
        root = r;
        let (r, _) = btree::insert(
            &mut self.dev,
            &mut tx,
            root,
            next_gen,
            inode_key(existing_ino),
            existing_rec.encode(),
        )?;
        root = r;
        let (r, _) = btree::insert(
            &mut self.dev,
            &mut tx,
            root,
            next_gen,
            inode_key(new_parent_ino),
            new_parent_rec.encode(),
        )?;

        self.commit_growth(tx, existing.tree, r, self.superblock.next_inode)?;
        Ok(Stat::from(existing_rec))
    }

    /// Reads the entire regular file at `path` (following symbolic links) into a byte vector.
    pub fn read_all<'p>(&self, path: impl Into<TreePath<'p>>) -> Result<Vec<u8>, Error> {
        let at = path.into();
        let st = self.stat(at)?;
        if st.kind != FileKind::File {
            return Err(Error::IsDirectory);
        }
        let len = usize::try_from(st.size).map_err(|_| Error::NoSpace)?;
        let mut buf = vec![0u8; len];
        let mut off = 0usize;
        while off < len {
            let n = self.read_at(at, off as u64, &mut buf[off..])?;
            if n == 0 {
                break;
            }
            off += n;
        }
        buf.truncate(off);
        Ok(buf)
    }

    /// Scans all unallocated free blocks outside the dual superblocks and live/snapshot
    /// metadata, issues coalesced [`BlockDevice::discard`] (`TRIM`) ranges, and returns
    /// the total number of 4 KiB blocks trimmed.
    pub fn trim(&mut self) -> Result<u64, Error> {
        self.dev.flush()?;
        let sb = self.superblock;
        let (allocated, _) = collect_and_verify_refcounts(
            &self.dev,
            sb.refcount_root_block,
            sb.refcount_height,
            sb.total_blocks,
        )?;

        let total = sb.total_blocks;
        let mut cursor = FIRST_DATA_BLOCK;
        let mut trimmed = 0u64;

        for &used_blk in allocated.keys() {
            if used_blk < FIRST_DATA_BLOCK {
                continue;
            }
            if used_blk >= total {
                break;
            }
            if used_blk > cursor {
                let run = used_blk - cursor;
                self.dev.discard(cursor, run)?;
                trimmed = trimmed.saturating_add(run);
            }
            if used_blk >= cursor {
                cursor = used_blk.saturating_add(1);
            }
        }

        if cursor < total {
            let run = total - cursor;
            self.dev.discard(cursor, run)?;
            trimmed = trimmed.saturating_add(run);
        }

        Ok(trimmed)
    }

    // ---- Internal helpers used by `fs.rs` ----

    pub(crate) fn read_symlink_target_inode(
        &self,
        root: u64,
        inode: &InodeRecord,
    ) -> Result<String, Error> {
        if inode.kind != FileKind::Symlink {
            return Err(Error::InvalidArg);
        }
        let size = usize::try_from(inode.size).map_err(|_| Error::Corrupt)?;
        if size == 0 || size > MAX_SYMLINK_TARGET_LEN {
            return Err(Error::Corrupt);
        }
        let total = self.superblock.total_blocks;
        let raw_ext =
            btree::get(&self.dev, root, total, &extent_key(inode.ino, 0))?.ok_or(Error::Corrupt)?;
        let ext = ExtentRecord::decode(&raw_ext)?;
        if ext.block_len != 1 || !is_valid_block_ptr(ext.phys_block, self.superblock.total_blocks) {
            return Err(Error::Corrupt);
        }
        let mut buf = [0u8; BLOCK_SIZE];
        self.dev.read_block(ext.phys_block, &mut buf)?;
        if crc32c(&buf) != ext.data_crc32c {
            return Err(Error::Checksum);
        }
        let text = core::str::from_utf8(&buf[..size]).map_err(|_| Error::Corrupt)?;
        Ok(text.to_string())
    }

    /// Finds `at` and returns the root of its tree with the inode number found.
    pub(crate) fn resolve_path_follow(
        &self,
        at: TreePath<'_>,
        follow_final: bool,
    ) -> Result<(u64, u64), Error> {
        self.walk_components(at.tree, &parse_path(at.path)?, follow_final)
    }

    /// Finds the directory that holds the last component of `at`.
    ///
    /// Returns the root of its tree, the inode number of that directory and the component.
    /// The root directory has no parent, so `/` fails with `on_root`.
    pub(crate) fn resolve_parent_follow<'a>(
        &self,
        at: TreePath<'a>,
        on_root: Error,
    ) -> Result<(u64, u64, &'a str), Error> {
        let components = parse_path(at.path)?;
        let (&last, parents) = components.split_last().ok_or(on_root)?;
        let (root, parent_ino) = self.walk_components(at.tree, parents, true)?;
        if self.read_inode(root, parent_ino)?.kind != FileKind::Directory {
            return Err(Error::NotDirectory);
        }
        Ok((root, parent_ino, last))
    }

    fn walk_components(
        &self,
        tree: TreeRef,
        components: &[&str],
        follow_final: bool,
    ) -> Result<(u64, u64), Error> {
        let root = self.tree_root(tree)?;
        let exposed = self.exposed_chain(tree)?;
        let mut walk = Walk {
            root,
            stack: vec![ROOT_INO],
            remaining: components
                .iter()
                .rev()
                .map(|&name| String::from(name))
                .collect(),
            exposed: exposed.as_deref(),
        };
        let walked = self.walk(&mut walk, follow_final);
        if !walk.is_inside() {
            // Nothing outside the folder may be told apart, not even whether it exists.
            return Err(match walked {
                Err(err @ (Error::Io | Error::Corrupt | Error::Checksum)) => err,
                _ => Error::OutsideBranch,
            });
        }
        walked?;
        Ok((root, walk.current()))
    }

    fn walk(&self, walk: &mut Walk<'_>, follow_final: bool) -> Result<(), Error> {
        let mut depth = 0usize;
        while let Some(name) = walk.remaining.pop() {
            let cur_ino = walk.current();
            let cur_rec = self.read_inode(walk.root, cur_ino)?;
            if cur_rec.kind != FileKind::Directory {
                return Err(Error::NotDirectory);
            }
            if name == "." {
                continue;
            }
            if name == ".." {
                if walk.stack.len() > 1 {
                    walk.stack.pop();
                }
                continue;
            }

            let child_ino = self
                .lookup_dirent(walk.root, cur_ino, &name)?
                .ok_or(Error::NotFound)?;
            if !walk.may_enter(child_ino) {
                return Err(Error::OutsideBranch);
            }
            let child_rec = self.read_inode(walk.root, child_ino)?;
            let is_last = walk.remaining.is_empty();

            if child_rec.kind == FileKind::Symlink && (!is_last || follow_final) {
                depth += 1;
                if depth > MAX_SYMLINK_DEPTH {
                    return Err(Error::Loop);
                }
                let target = self.read_symlink_target_inode(walk.root, &child_rec)?;
                if target.is_empty() || target.contains('\0') {
                    return Err(Error::Corrupt);
                }
                if target.starts_with('/') {
                    walk.stack.truncate(1);
                }
                for seg in target.rsplit('/').filter(|seg| !seg.is_empty()) {
                    if seg.len() > MAX_COMPONENT_LEN {
                        return Err(Error::InvalidName);
                    }
                    walk.remaining.push(String::from(seg));
                }
            } else {
                walk.stack.push(child_ino);
            }
        }
        Ok(())
    }

    pub(crate) fn unlink_impl(&mut self, at: TreePath<'_>, tick: u64) -> Result<(), Error> {
        self.require_writable(at.tree)?;
        let (mut root, parent_ino, name) = self.resolve_parent_follow(at, Error::IsDirectory)?;
        let mut parent_rec = self.read_inode(root, parent_ino)?;
        let child_ino = self
            .lookup_dirent(root, parent_ino, name)?
            .ok_or(Error::NotFound)?;
        let child_rec = self.read_inode(root, child_ino)?;
        if child_rec.kind == FileKind::Directory {
            return Err(Error::IsDirectory);
        }

        let next_gen = self.next_generation()?;
        let mut tx = self.allocator.begin_tx();

        let (new_root, _) = btree::remove(
            &mut self.dev,
            &mut tx,
            root,
            next_gen,
            &dirent_key(parent_ino, name),
        )?;
        root = new_root;
        root = self.unlink_or_dec_inode(&mut tx, root, next_gen, parent_ino, child_ino, tick)?;

        parent_rec.modified_tick = tick;
        parent_rec.generation = next_gen;
        let (new_root, _) = btree::insert(
            &mut self.dev,
            &mut tx,
            root,
            next_gen,
            inode_key(parent_ino),
            parent_rec.encode(),
        )?;

        self.commit_tree(tx, at.tree, new_root, self.superblock.next_inode)
    }

    /// Decrements `child_ino`'s link count when `links > 1` (keeping the inode and its
    /// data extents alive), or removes the inode and releases its extents when `links <= 1`.
    ///
    /// Caller must already have removed the dirent from `root`.
    pub(crate) fn unlink_or_dec_inode(
        &mut self,
        tx: &mut RefcountTx,
        root: u64,
        next_gen: u64,
        removed_parent_ino: u64,
        child_ino: u64,
        tick: u64,
    ) -> Result<u64, Error> {
        let mut child_rec = self.read_inode(root, child_ino)?;
        if child_rec.links <= 1 {
            return self.remove_inode_and_extents(tx, root, next_gen, child_ino);
        }

        child_rec.links -= 1;
        child_rec.modified_tick = tick;
        child_rec.generation = next_gen;
        if child_rec.parent_ino == removed_parent_ino
            && let Some(new_parent) =
                self.find_any_parent_for_inode(root, removed_parent_ino, child_ino)?
        {
            child_rec.parent_ino = new_parent;
        }

        let (new_root, _) = btree::insert(
            &mut self.dev,
            tx,
            root,
            next_gen,
            inode_key(child_ino),
            child_rec.encode(),
        )?;
        Ok(new_root)
    }

    /// Finds a directory that still has an entry for `target_ino`, trying the likely one first.
    fn find_any_parent_for_inode(
        &self,
        root: u64,
        preferred_parent: u64,
        target_ino: u64,
    ) -> Result<Option<u64>, Error> {
        let (start, end) = dirent_range(preferred_parent);
        if let Some((parent, _)) = self.names_of(root, target_ino, (&start, &end), 1)?.pop() {
            return Ok(Some(parent));
        }
        let found = self.names_of(root, target_ino, EVERY_DIRENT, 1)?.pop();
        Ok(found.map(|(parent, _)| parent))
    }

    /// Lists every name of a file or directory as `(directory, name)` pairs.
    pub(crate) fn names_in(
        &self,
        root: u64,
        rec: &InodeRecord,
    ) -> Result<Vec<(u64, String)>, Error> {
        // Only a file with several names needs a search in the whole tree.
        let names = if rec.links > 1 && rec.kind != FileKind::Directory {
            self.names_of(root, rec.ino, EVERY_DIRENT, usize::MAX)?
        } else {
            let (start, end) = dirent_range(rec.parent_ino);
            self.names_of(root, rec.ino, (&start, &end), 1)?
        };
        if names.is_empty() {
            return Err(Error::Corrupt);
        }
        Ok(names)
    }

    /// Fails if writing to a file through `tree` would also change it outside the only folder
    /// that tree exposes, where it may have other names.
    pub(crate) fn require_confined_data(
        &self,
        tree: TreeRef,
        root: u64,
        rec: &InodeRecord,
    ) -> Result<(), Error> {
        let Some(exposed) = self.exposed_chain(tree)?.filter(|_| rec.links > 1) else {
            return Ok(());
        };
        for (parent, _) in self.names_in(root, rec)? {
            if !self.ancestor_chain(root, parent)?.starts_with(&exposed) {
                return Err(Error::OutsideBranch);
            }
        }
        Ok(())
    }

    /// Lists up to `limit` directory entries in the key `range` that refer to `ino`, as
    /// `(directory, name)` pairs.
    fn names_of(
        &self,
        root: u64,
        ino: u64,
        range: (&[u8], &[u8]),
        limit: usize,
    ) -> Result<Vec<(u64, String)>, Error> {
        let mut names = Vec::new();
        let total = self.superblock.total_blocks;
        let _ = btree::range_visit(&self.dev, root, total, range, &mut |key, value| {
            if decode_child_ino(value)? == ino {
                let (parent, name) = parse_dirent_key(key)?;
                names.push((parent, String::from(name)));
            }
            Ok(if names.len() < limit {
                ControlFlow::Continue(())
            } else {
                ControlFlow::Break(())
            })
        })?;
        Ok(names)
    }
}

/// Progress of one path resolution.
struct Walk<'a> {
    root: u64,
    /// Inodes from the volume root to where the walk is now.
    stack: Vec<u64>,
    /// Components still to resolve, last one first.
    remaining: Vec<String>,
    /// Inodes from the volume root to the only folder that may be reached, if there is one.
    exposed: Option<&'a [u64]>,
}

impl Walk<'_> {
    fn current(&self) -> u64 {
        *self.stack.last().unwrap_or(&ROOT_INO)
    }

    /// Tells whether the walk is at the exposed folder or below it.
    fn is_inside(&self) -> bool {
        self.exposed
            .is_none_or(|chain| self.stack.starts_with(chain))
    }

    /// Outside the exposed folder the only way forward is the one that leads to it.
    fn may_enter(&self, child: u64) -> bool {
        self.is_inside()
            || self
                .exposed
                .is_some_and(|chain| chain.get(self.stack.len()) == Some(&child))
    }
}
