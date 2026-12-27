// SPDX-License-Identifier: Apache-2.0
//! Exhaustive on-disk consistency check for a `RusticFS` volume.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use crate::block::{BLOCK_SIZE, BlockDevice};
use crate::branch::TreeTable;
use crate::btree::{
    self, ExtentRecord, FileKind, InodeRecord, Node, TAG_DIRENT, TAG_EXTENT, TAG_INODE,
    decode_child_ino, parse_dirent_key, parse_extent_key, parse_inode_key,
};
use crate::checksum::{crc32c_finish, crc32c_init, crc32c_update};
use crate::error::Error;
use crate::format::{
    FIRST_DATA_BLOCK, ROOT_INO, Superblock, is_valid_block_ptr, load_best_superblock,
};
use crate::fs::RusticFs;
use crate::refcount::{RefcountAllocator, collect_and_verify_refcounts};
use crate::snapshot::read_snapshot_table;

/// Integrity verification summary returned by [`RusticFs::fsck`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FsckReport {
    pub generation: u64,
    pub active_superblock: u8,
    pub total_blocks: u64,
    pub used_blocks: u64,
    pub live_inodes: u64,
    pub live_extents: u64,
    pub snapshots_checked: u32,
    pub branches_checked: u32,
    pub data_blocks_verified: u64,
    pub metadata_blocks_verified: u64,
}

impl<D: BlockDevice> RusticFs<D> {
    /// Performs an exhaustive on-disk consistency check verifying dual superblocks, refcount tree
    /// exactness, snapshot table, every B+Tree node across live, snapshot and branch roots, every
    /// data extent CRC32C, and the directory/inode/extent invariants of the live tree and of
    /// every branch, since either can become the live tree.
    pub fn fsck(&self) -> Result<FsckReport, Error> {
        let (sb, active_slot) = load_best_superblock(&self.dev)?;
        if sb.refcount_height != RefcountAllocator::height_for_blocks(sb.total_blocks) {
            return Err(Error::Corrupt);
        }

        let (stored_rc, rc_tree_blocks) = collect_and_verify_refcounts(
            &self.dev,
            sb.refcount_root_block,
            sb.refcount_height,
            sb.total_blocks,
        )?;
        let mut expected_rc: BTreeMap<u64, u32> = BTreeMap::new();
        for &blk in &rc_tree_blocks {
            *expected_rc.entry(blk).or_insert(0) += 1;
        }
        let mut metadata_blocks_verified = rc_tree_blocks.len() as u64;

        let (snaps, snap_table_blocks) =
            read_snapshot_table(&self.dev, sb.snap_table_block, sb.total_blocks)?;
        for &blk in &snap_table_blocks {
            *expected_rc.entry(blk).or_insert(0) += 1;
        }
        metadata_blocks_verified += snap_table_blocks.len() as u64;

        let mut roots = Vec::with_capacity(1 + snaps.len());
        roots.push(sb.root_tree_block);
        for snap in &snaps {
            roots.push(snap.root_tree_block);
        }

        let mut visited_btree: BTreeMap<u64, u8> = BTreeMap::new();
        let mut data_blocks_verified = 0u64;
        for root_blk in roots {
            *expected_rc.entry(root_blk).or_insert(0) += 1;
            let mut ancestors = BTreeSet::new();
            self.fsck_walk_tree(
                root_blk,
                None,
                None,
                None,
                sb.total_blocks,
                &mut ancestors,
                &mut visited_btree,
                &mut expected_rc,
                &mut metadata_blocks_verified,
                &mut data_blocks_verified,
            )?;
        }

        // Exact refcount match across every physical block in `2..total_blocks`.
        if expected_rc.len() != stored_rc.len() {
            return Err(Error::Corrupt);
        }
        for (&blk, &exp) in &expected_rc {
            let exp_u16 = u16::try_from(exp).map_err(|_| Error::Corrupt)?;
            if stored_rc.get(&blk) != Some(&exp_u16) {
                return Err(Error::Corrupt);
            }
        }
        if sb.used_blocks != FIRST_DATA_BLOCK + stored_rc.len() as u64 {
            return Err(Error::Corrupt);
        }

        // Validate the logical structure (inodes, dirents, extents) of the trees in use.
        let (live_inodes, live_extents) = self.fsck_verify_namespace(&sb, sb.root_tree_block)?;
        let table = TreeTable::load(&self.dev, sb.total_blocks, snaps)?;
        let mut verified = BTreeSet::from([sb.root_tree_block]);
        for branch in &table.branches {
            for root in [branch.base.root_tree_block, branch.head.root_tree_block] {
                if verified.insert(root) {
                    self.fsck_verify_namespace(&sb, root)?;
                }
                if self.read_inode(root, branch.scope_ino)?.kind != FileKind::Directory {
                    return Err(Error::Corrupt);
                }
            }
        }

        Ok(FsckReport {
            generation: sb.generation,
            active_superblock: active_slot,
            total_blocks: sb.total_blocks,
            used_blocks: sb.used_blocks,
            live_inodes,
            live_extents,
            snapshots_checked: table.snapshots.len() as u32,
            branches_checked: table.branches.len() as u32,
            data_blocks_verified,
            metadata_blocks_verified,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn fsck_walk_tree(
        &self,
        blk: u64,
        expected_level: Option<u8>,
        min_key: Option<&[u8]>,
        max_key: Option<&[u8]>,
        total_blocks: u64,
        ancestors: &mut BTreeSet<u64>,
        visited: &mut BTreeMap<u64, u8>,
        expected_rc: &mut BTreeMap<u64, u32>,
        metadata_blocks_verified: &mut u64,
        data_blocks_verified: &mut u64,
    ) -> Result<(), Error> {
        if !ancestors.insert(blk) {
            return Err(Error::Corrupt);
        }
        if let Some(&prev_level) = visited.get(&blk) {
            if let Some(exp) = expected_level
                && prev_level != exp
            {
                return Err(Error::Corrupt);
            }
            ancestors.remove(&blk);
            return Ok(());
        }

        let node = btree::verify_node_bounds(
            &self.dev,
            blk,
            expected_level,
            min_key,
            max_key,
            total_blocks,
        )?;
        visited.insert(blk, node.level());
        *metadata_blocks_verified += 1;

        match node {
            Node::Internal {
                level,
                keys,
                children,
            } => {
                for (i, &child_blk) in children.iter().enumerate() {
                    *expected_rc.entry(child_blk).or_insert(0) += 1;
                    let c_min = if i == 0 {
                        min_key
                    } else {
                        Some(keys[i - 1].as_slice())
                    };
                    let c_max = if i < keys.len() {
                        Some(keys[i].as_slice())
                    } else {
                        max_key
                    };
                    self.fsck_walk_tree(
                        child_blk,
                        Some(level - 1),
                        c_min,
                        c_max,
                        total_blocks,
                        ancestors,
                        visited,
                        expected_rc,
                        metadata_blocks_verified,
                        data_blocks_verified,
                    )?;
                }
            }
            Node::Leaf { entries } => {
                let mut buf = [0u8; BLOCK_SIZE];
                for (k, v) in entries {
                    let Some(&tag) = k.first() else {
                        return Err(Error::Corrupt);
                    };
                    match tag {
                        TAG_INODE => {
                            let key_ino = parse_inode_key(&k)?;
                            let rec = InodeRecord::decode(&v)?;
                            if rec.ino != key_ino {
                                return Err(Error::Corrupt);
                            }
                        }
                        TAG_DIRENT => {
                            let _ = parse_dirent_key(&k)?;
                            let _ = decode_child_ino(&v)?;
                        }
                        TAG_EXTENT => {
                            let _ = parse_extent_key(&k)?;
                            let ext = ExtentRecord::decode(&v)?;
                            let mut crc = crc32c_init();
                            for i in 0..u64::from(ext.block_len) {
                                let phys = ext.phys_block.checked_add(i).ok_or(Error::Corrupt)?;
                                if !is_valid_block_ptr(phys, total_blocks) {
                                    return Err(Error::Corrupt);
                                }
                                self.dev.read_block(phys, &mut buf)?;
                                crc = crc32c_update(crc, &buf);
                                *expected_rc.entry(phys).or_insert(0) += 1;
                            }
                            if crc32c_finish(crc) != ext.data_crc32c {
                                return Err(Error::Checksum);
                            }
                            *data_blocks_verified += u64::from(ext.block_len);
                        }
                        _ => return Err(Error::Corrupt),
                    }
                }
            }
        }

        ancestors.remove(&blk);
        Ok(())
    }

    /// Checks one tree on its own and returns how many inodes and extents it has.
    fn fsck_verify_namespace(&self, sb: &Superblock, root: u64) -> Result<(u64, u64), Error> {
        let all_entries = btree::range_scan(
            &self.dev,
            root,
            sb.total_blocks,
            &[TAG_INODE],
            &[TAG_EXTENT + 1],
        )?;

        let mut inodes: BTreeMap<u64, InodeRecord> = BTreeMap::new();
        let mut dirent_refs: BTreeMap<u64, u32> = BTreeMap::new();
        let mut dir_children: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        let mut dirent_parents: BTreeSet<(u64, u64)> = BTreeSet::new();
        let mut extent_blocks_by_ino: BTreeMap<u64, u64> = BTreeMap::new();
        let mut last_extent_end_by_ino: BTreeMap<u64, u64> = BTreeMap::new();
        let mut extents = 0u64;

        for (k, v) in &all_entries {
            if k[0] == TAG_INODE {
                let rec = InodeRecord::decode(v)?;
                if rec.ino == 0 || rec.ino >= sb.next_inode {
                    return Err(Error::Corrupt);
                }
                inodes.insert(rec.ino, rec);
            }
        }

        let root_rec = inodes.get(&ROOT_INO).ok_or(Error::Corrupt)?;
        if root_rec.kind != FileKind::Directory || root_rec.parent_ino != ROOT_INO {
            return Err(Error::Corrupt);
        }

        for (k, v) in &all_entries {
            match k[0] {
                TAG_DIRENT => {
                    let (parent_ino, _) = parse_dirent_key(k)?;
                    let child_ino = decode_child_ino(v)?;
                    let parent = inodes.get(&parent_ino).ok_or(Error::Corrupt)?;
                    if parent.kind != FileKind::Directory {
                        return Err(Error::Corrupt);
                    }
                    let child = inodes.get(&child_ino).ok_or(Error::Corrupt)?;
                    if child_ino == ROOT_INO
                        || (child.kind == FileKind::Directory && child.parent_ino != parent_ino)
                    {
                        return Err(Error::Corrupt);
                    }
                    if child.kind == FileKind::Directory {
                        dir_children.entry(parent_ino).or_default().push(child_ino);
                    } else {
                        dirent_parents.insert((parent_ino, child_ino));
                    }
                    *dirent_refs.entry(child_ino).or_insert(0) += 1;
                }
                TAG_EXTENT => {
                    let (ino, file_block) = parse_extent_key(k)?;
                    let ext = ExtentRecord::decode(v)?;
                    let owner = inodes.get(&ino).ok_or(Error::Corrupt)?;
                    if owner.kind == FileKind::Directory {
                        return Err(Error::Corrupt);
                    }
                    if let Some(&prev_end) = last_extent_end_by_ino.get(&ino)
                        && file_block < prev_end
                    {
                        return Err(Error::Corrupt);
                    }
                    let ext_end = file_block
                        .checked_add(u64::from(ext.block_len))
                        .ok_or(Error::Corrupt)?;
                    last_extent_end_by_ino.insert(ino, ext_end);
                    *extent_blocks_by_ino.entry(ino).or_insert(0) += u64::from(ext.block_len);
                    extents += 1;
                }
                TAG_INODE => {}
                _ => return Err(Error::Corrupt),
            }
        }

        // Verify every directory is reachable from ROOT_INO without cycles.
        let mut reachable_dirs = BTreeSet::from([ROOT_INO]);
        let mut dir_stack = Vec::from([ROOT_INO]);
        while let Some(dir) = dir_stack.pop() {
            if let Some(children) = dir_children.get(&dir) {
                for &child in children {
                    if !reachable_dirs.insert(child) {
                        return Err(Error::Corrupt);
                    }
                    dir_stack.push(child);
                }
            }
        }

        // Verify directory link counts/reachability, non-directory link counts/parent pointers,
        // and extent block counts.
        for (&ino, rec) in &inodes {
            if rec.kind == FileKind::Directory {
                if !reachable_dirs.contains(&ino) {
                    return Err(Error::Corrupt);
                }
                let child_subdirs = dir_children.get(&ino).map_or(0usize, Vec::len);
                let expected_links = u32::try_from(child_subdirs)
                    .ok()
                    .and_then(|n| n.checked_add(2))
                    .ok_or(Error::Corrupt)?;
                if rec.links != expected_links {
                    return Err(Error::Corrupt);
                }
                if ino != ROOT_INO && dirent_refs.get(&ino).copied().unwrap_or(0) != 1 {
                    return Err(Error::Corrupt);
                }
            } else {
                let refs = dirent_refs.get(&ino).copied().unwrap_or(0);
                if refs == 0
                    || refs != rec.links
                    || !dirent_parents.contains(&(rec.parent_ino, ino))
                {
                    return Err(Error::Corrupt);
                }
            }
            let actual_blocks = extent_blocks_by_ino.get(&ino).copied().unwrap_or(0);
            if rec.blocks != actual_blocks {
                return Err(Error::Corrupt);
            }
        }

        Ok((inodes.len() as u64, extents))
    }
}
