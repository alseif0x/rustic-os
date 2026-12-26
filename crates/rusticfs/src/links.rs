// SPDX-License-Identifier: Apache-2.0
//! Symbolic links, hard links, bounded symlink resolution, and free-block `TRIM`/`DISCARD`
//! implemented on [`RusticFs`].

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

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

/// Maximum number of symbolic link hops followed while resolving a single path.
pub const MAX_SYMLINK_DEPTH: usize = 16;

/// Maximum UTF-8 byte length of a symbolic link target stored in a single 4 KiB extent.
pub const MAX_SYMLINK_TARGET_LEN: usize = BLOCK_SIZE;

const MAX_COMPONENT_LEN: usize = 255;
const DEFAULT_SYMLINK_MODE: u32 = 0o777;

impl<D: BlockDevice> RusticFs<D> {
    /// Creates a symbolic link at `link_path` storing raw UTF-8 `target` in one atomic CoW tx.
    pub fn symlink(&mut self, link_path: &str, target: &str, tick: u64) -> Result<Stat, Error> {
        let target_bytes = target.as_bytes();
        if target_bytes.is_empty()
            || target_bytes.len() > MAX_SYMLINK_TARGET_LEN
            || target.contains('\0')
        {
            return Err(Error::InvalidArg);
        }

        let components = parse_path(link_path)?;
        if components.is_empty() {
            return Err(Error::AlreadyExists);
        }
        let (parent_ino, name) = self.resolve_parent_follow(&components)?;
        let mut parent_rec = self.read_inode(self.superblock.root_tree_block, parent_ino)?;
        if self
            .lookup_dirent(self.superblock.root_tree_block, parent_ino, name)?
            .is_some()
        {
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

        let mut root = self.superblock.root_tree_block;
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

        self.commit_tx(
            tx,
            next_gen,
            r,
            self.superblock.snap_table_block,
            next_inode,
            self.superblock.next_snap_id,
            None,
        )?;
        Ok(Stat::from(new_rec))
    }

    /// Reads the raw UTF-8 target path stored in the symbolic link at `path`.
    ///
    /// Returns [`Error::InvalidArg`] if `path` does not refer to a symbolic link.
    pub fn readlink(&self, path: &str) -> Result<String, Error> {
        let ino = self.resolve_path_follow(path, false)?;
        let rec = self.read_inode(self.superblock.root_tree_block, ino)?;
        self.read_symlink_target_inode(&rec)
    }

    /// Returns metadata for `path` without following the final component if it is a symbolic link.
    pub fn lstat(&self, path: &str) -> Result<Stat, Error> {
        let ino = self.resolve_path_follow(path, false)?;
        let rec = self.read_inode(self.superblock.root_tree_block, ino)?;
        Ok(Stat::from(rec))
    }

    /// Creates a hard link at `new_path` referencing the existing non-directory inode at `existing_path`.
    ///
    /// Rejects directories with [`Error::IsDirectory`], increments `inode.links`, and inserts
    /// the new directory entry atomically in a single Copy-on-Write transaction.
    pub fn hardlink(
        &mut self,
        existing_path: &str,
        new_path: &str,
        tick: u64,
    ) -> Result<Stat, Error> {
        let existing_ino = self.resolve_path_follow(existing_path, false)?;
        let mut existing_rec = self.read_inode(self.superblock.root_tree_block, existing_ino)?;
        if existing_rec.kind == FileKind::Directory {
            return Err(Error::IsDirectory);
        }

        let new_parts = parse_path(new_path)?;
        if new_parts.is_empty() {
            return Err(Error::AlreadyExists);
        }
        let (new_parent_ino, new_name) = self.resolve_parent_follow(&new_parts)?;
        if self
            .lookup_dirent(self.superblock.root_tree_block, new_parent_ino, new_name)?
            .is_some()
        {
            return Err(Error::AlreadyExists);
        }

        let new_links = existing_rec.links.checked_add(1).ok_or(Error::NoSpace)?;
        let mut new_parent_rec =
            self.read_inode(self.superblock.root_tree_block, new_parent_ino)?;

        let next_gen = self.next_generation()?;
        existing_rec.links = new_links;
        existing_rec.modified_tick = tick;
        existing_rec.generation = next_gen;
        new_parent_rec.modified_tick = tick;
        new_parent_rec.generation = next_gen;

        let mut root = self.superblock.root_tree_block;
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

        self.commit_tx(
            tx,
            next_gen,
            r,
            self.superblock.snap_table_block,
            self.superblock.next_inode,
            self.superblock.next_snap_id,
            None,
        )?;
        Ok(Stat::from(existing_rec))
    }

    /// Reads the entire regular file at `path` (following symbolic links) into a byte vector.
    pub fn read_all(&self, path: &str) -> Result<Vec<u8>, Error> {
        let st = self.stat(path)?;
        if st.kind != FileKind::File {
            return Err(Error::IsDirectory);
        }
        let len = usize::try_from(st.size).map_err(|_| Error::NoSpace)?;
        let mut buf = vec![0u8; len];
        let mut off = 0usize;
        while off < len {
            let n = self.read_at(path, off as u64, &mut buf[off..])?;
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

    pub(crate) fn read_symlink_target_inode(&self, inode: &InodeRecord) -> Result<String, Error> {
        if inode.kind != FileKind::Symlink {
            return Err(Error::InvalidArg);
        }
        let size = usize::try_from(inode.size).map_err(|_| Error::Corrupt)?;
        if size == 0 || size > MAX_SYMLINK_TARGET_LEN {
            return Err(Error::Corrupt);
        }
        let raw_ext = btree::get(
            &self.dev,
            self.superblock.root_tree_block,
            self.superblock.total_blocks,
            &extent_key(inode.ino, 0),
        )?
        .ok_or(Error::Corrupt)?;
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

    pub(crate) fn resolve_path_follow(&self, path: &str, follow_final: bool) -> Result<u64, Error> {
        let components = parse_path(path)?;
        let mut remaining: Vec<String> = components.into_iter().rev().map(String::from).collect();
        self.walk_components(&mut remaining, follow_final)
    }

    pub(crate) fn resolve_parent_follow<'a>(
        &self,
        components: &[&'a str],
    ) -> Result<(u64, &'a str), Error> {
        let (&last, parents) = components.split_last().ok_or(Error::InvalidName)?;
        let mut remaining: Vec<String> = parents.iter().rev().map(|&s| String::from(s)).collect();
        let parent_ino = self.walk_components(&mut remaining, true)?;
        let parent_rec = self.read_inode(self.superblock.root_tree_block, parent_ino)?;
        if parent_rec.kind != FileKind::Directory {
            return Err(Error::NotDirectory);
        }
        Ok((parent_ino, last))
    }

    fn walk_components(
        &self,
        remaining: &mut Vec<String>,
        follow_final: bool,
    ) -> Result<u64, Error> {
        let root_blk = self.superblock.root_tree_block;
        let mut ino_stack: Vec<u64> = vec![ROOT_INO];
        let mut depth = 0usize;

        while let Some(name) = remaining.pop() {
            let cur_ino = *ino_stack.last().unwrap_or(&ROOT_INO);
            let cur_rec = self.read_inode(root_blk, cur_ino)?;
            if cur_rec.kind != FileKind::Directory {
                return Err(Error::NotDirectory);
            }
            if name == "." {
                continue;
            }
            if name == ".." {
                if ino_stack.len() > 1 {
                    ino_stack.pop();
                }
                continue;
            }

            let child_ino = self
                .lookup_dirent(root_blk, cur_ino, &name)?
                .ok_or(Error::NotFound)?;
            let child_rec = self.read_inode(root_blk, child_ino)?;
            let is_last = remaining.is_empty();

            if child_rec.kind == FileKind::Symlink && (!is_last || follow_final) {
                depth += 1;
                if depth > MAX_SYMLINK_DEPTH {
                    return Err(Error::Loop);
                }
                let target = self.read_symlink_target_inode(&child_rec)?;
                if target.is_empty() || target.contains('\0') {
                    return Err(Error::Corrupt);
                }
                if target.starts_with('/') {
                    ino_stack.truncate(1);
                }
                let mut segs: Vec<&str> = Vec::new();
                for seg in target.split('/') {
                    if seg.is_empty() {
                        continue;
                    }
                    if seg.len() > MAX_COMPONENT_LEN {
                        return Err(Error::InvalidName);
                    }
                    segs.push(seg);
                }
                for seg in segs.into_iter().rev() {
                    remaining.push(String::from(seg));
                }
            } else {
                ino_stack.push(child_ino);
            }
        }

        Ok(*ino_stack.last().unwrap_or(&ROOT_INO))
    }

    pub(crate) fn unlink_impl(&mut self, path: &str, tick: u64) -> Result<(), Error> {
        let components = parse_path(path)?;
        if components.is_empty() {
            return Err(Error::IsDirectory);
        }
        let (parent_ino, name) = self.resolve_parent_follow(&components)?;
        let mut parent_rec = self.read_inode(self.superblock.root_tree_block, parent_ino)?;
        let child_ino = self
            .lookup_dirent(self.superblock.root_tree_block, parent_ino, name)?
            .ok_or(Error::NotFound)?;
        let child_rec = self.read_inode(self.superblock.root_tree_block, child_ino)?;
        if child_rec.kind == FileKind::Directory {
            return Err(Error::IsDirectory);
        }

        let next_gen = self.next_generation()?;
        let mut root = self.superblock.root_tree_block;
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

        self.commit_tx(
            tx,
            next_gen,
            new_root,
            self.superblock.snap_table_block,
            self.superblock.next_inode,
            self.superblock.next_snap_id,
            None,
        )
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

    fn find_any_parent_for_inode(
        &self,
        root: u64,
        preferred_parent: u64,
        target_ino: u64,
    ) -> Result<Option<u64>, Error> {
        let (start, end) = dirent_range(preferred_parent);
        let local = btree::range_scan(&self.dev, root, self.superblock.total_blocks, &start, &end)?;
        for (_, v) in local {
            if decode_child_ino(&v)? == target_ino {
                return Ok(Some(preferred_parent));
            }
        }
        let all = btree::range_scan(
            &self.dev,
            root,
            self.superblock.total_blocks,
            &[TAG_DIRENT],
            &[TAG_DIRENT + 1],
        )?;
        for (k, v) in all {
            if decode_child_ino(&v)? == target_ino {
                let (p_ino, _) = parse_dirent_key(&k)?;
                return Ok(Some(p_ino));
            }
        }
        Ok(None)
    }
}
