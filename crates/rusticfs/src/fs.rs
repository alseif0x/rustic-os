// SPDX-License-Identifier: Apache-2.0
//! Top-level `RusticFs<D>` filesystem operations on the live tree and on branches.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::block::{BLOCK_SIZE, BlockDevice};
use crate::branch::{BranchLimits, RESERVED_PREFIX, TreeTable};
use crate::btree::{
    self, ExtentRecord, FileKind, InodeRecord, TAG_EXTENT, decode_child_ino, dirent_key,
    dirent_range, encode_child_ino, extent_key, extent_range, inode_key, parse_dirent_key,
    parse_extent_key,
};
use crate::checksum::{crc32c_finish, crc32c_init, crc32c_update};
use crate::error::Error;
use crate::format::{
    MIN_BLOCKS, ROOT_INO, Superblock, is_valid_block_ptr, load_best_superblock,
    write_superblock_slot,
};
use crate::refcount::{RefcountAllocator, RefcountTx, verify_refcount_root};
use crate::snapshot::{
    DiffEntry, SnapshotInfo, compute_snapshot_diff, read_snapshot_table, validate_snapshot_name,
    write_snapshot_table,
};
use crate::tree::{TreePath, TreeRef};

/// Maximum contiguous physical blocks grouped into a single checksummed data extent (64 KiB).
pub const MAX_EXTENT_BLOCKS: u32 = 16;

const MAX_COMPONENT_LEN: usize = 255;
const DEFAULT_DIR_MODE: u32 = 0o755;
const DEFAULT_FILE_MODE: u32 = 0o644;

/// File or directory metadata returned by [`RusticFs::stat`], [`RusticFs::mkdir`], and [`RusticFs::create_file`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct Stat {
    pub ino: u64,
    pub kind: FileKind,
    pub size: u64,
    pub blocks: u64,
    pub mode: u32,
    pub links: u32,
    pub generation: u64,
    pub created_tick: u64,
    pub modified_tick: u64,
}

impl From<InodeRecord> for Stat {
    fn from(rec: InodeRecord) -> Self {
        Self {
            ino: rec.ino,
            kind: rec.kind,
            size: rec.size,
            blocks: rec.blocks,
            mode: rec.mode,
            links: rec.links,
            generation: rec.generation,
            created_tick: rec.created_tick,
            modified_tick: rec.modified_tick,
        }
    }
}

/// Directory entry returned by [`RusticFs::readdir`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirEntry {
    pub name: String,
    pub ino: u64,
    pub kind: FileKind,
    pub size: u64,
}

/// Filesystem capacity, usage, and snapshot summary returned by [`RusticFs::stats`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FsStats {
    pub block_size: u32,
    pub total_blocks: u64,
    pub used_blocks: u64,
    pub free_blocks: u64,
    pub generation: u64,
    pub snapshot_count: u32,
}

/// Crash-safe Copy-on-Write filesystem engine over a 4 KiB [`BlockDevice`].
pub struct RusticFs<D: BlockDevice> {
    pub(crate) dev: D,
    pub(crate) superblock: Superblock,
    pub(crate) allocator: RefcountAllocator,
    pub(crate) table: TreeTable,
    pub(crate) branch_limits: BranchLimits,
}

impl<D: BlockDevice> RusticFs<D> {
    /// Formats a fresh `RusticFS` volume of `total_blocks` 4 KiB blocks onto `dev`.
    pub fn format(mut dev: D, total_blocks: u64) -> Result<Self, Error> {
        if total_blocks < MIN_BLOCKS || total_blocks > dev.block_count() {
            return Err(Error::InvalidArg);
        }

        let mut allocator = RefcountAllocator::new_empty(total_blocks);
        let initial_gen = 1u64;
        let root_inode = InodeRecord {
            ino: ROOT_INO,
            parent_ino: ROOT_INO,
            kind: FileKind::Directory,
            size: 0,
            blocks: 0,
            mode: DEFAULT_DIR_MODE,
            links: 2,
            generation: initial_gen,
            created_tick: 0,
            modified_tick: 0,
        };

        let mut tx = allocator.begin_tx();
        let root_tree_block = btree::create_initial_root(
            &mut dev,
            &mut tx,
            vec![(inode_key(ROOT_INO), root_inode.encode())],
            initial_gen,
        )?;
        let snap_table_block = write_snapshot_table(&mut dev, &mut tx, &[], None)?;
        let rc_commit = tx.commit(&mut dev, initial_gen)?;

        // Barrier 1: persist all initial tree, snapshot table, and refcount tree blocks.
        dev.flush()?;

        let superblock = Superblock {
            generation: initial_gen,
            total_blocks,
            root_tree_block,
            refcount_root_block: rc_commit.root_block,
            snap_table_block,
            next_inode: ROOT_INO + 1,
            next_snap_id: 1,
            used_blocks: rc_commit.used_blocks,
            flags: 0,
            refcount_height: allocator.height(),
        };

        // Write generation 1 to BOTH superblock slots so slot 0 and slot 1 are immediately valid.
        write_superblock_slot(&mut dev, 0, &superblock)?;
        write_superblock_slot(&mut dev, 1, &superblock)?;
        dev.flush()?;

        allocator.apply_commit(rc_commit);
        Ok(Self {
            dev,
            superblock,
            allocator,
            table: TreeTable::default(),
            branch_limits: BranchLimits::for_volume(total_blocks),
        })
    }

    /// Mounts an existing `RusticFS` volume by picking the highest-generation intact superblock
    /// and validating the root metadata blocks.
    pub fn mount(dev: D) -> Result<Self, Error> {
        let (sb, _active_slot) = load_best_superblock(&dev)?;
        let expected_height = RefcountAllocator::height_for_blocks(sb.total_blocks);
        if sb.refcount_height != expected_height {
            return Err(Error::Corrupt);
        }

        verify_refcount_root(
            &dev,
            sb.refcount_root_block,
            sb.refcount_height,
            sb.total_blocks,
        )?;
        let (entries, _) = read_snapshot_table(&dev, sb.snap_table_block, sb.total_blocks)?;

        // Verify live root B+Tree checksum and root directory inode.
        let root_raw = btree::get(
            &dev,
            sb.root_tree_block,
            sb.total_blocks,
            &inode_key(ROOT_INO),
        )?
        .ok_or(Error::Corrupt)?;
        let root_inode = InodeRecord::decode(&root_raw)?;
        if root_inode.ino != ROOT_INO || root_inode.kind != FileKind::Directory {
            return Err(Error::Corrupt);
        }

        let allocator = RefcountAllocator::from_committed(
            sb.refcount_root_block,
            sb.refcount_height,
            sb.total_blocks,
            sb.used_blocks,
        );

        let table = TreeTable::load(&dev, sb.total_blocks, entries)?;

        Ok(Self {
            dev,
            superblock: sb,
            allocator,
            table,
            branch_limits: BranchLimits::for_volume(sb.total_blocks),
        })
    }

    /// Consumes the filesystem handle and returns the underlying block device.
    pub fn into_device(self) -> D {
        self.dev
    }

    /// Returns a shared reference to the underlying block device.
    pub fn device(&self) -> &D {
        &self.dev
    }

    /// Returns a mutable reference to the underlying block device.
    pub fn device_mut(&mut self) -> &mut D {
        &mut self.dev
    }

    /// Returns metadata for the object at `path`.
    pub fn stat<'p>(&self, path: impl Into<TreePath<'p>>) -> Result<Stat, Error> {
        let (root, ino) = self.resolve_path_follow(path.into(), true)?;
        Ok(Stat::from(self.read_inode(root, ino)?))
    }

    /// Lists entries in the directory at `path`, sorted lexicographically by name.
    pub fn readdir<'p>(&self, path: impl Into<TreePath<'p>>) -> Result<Vec<DirEntry>, Error> {
        let (root, dir_ino) = self.resolve_path_follow(path.into(), true)?;
        let dir_rec = self.read_inode(root, dir_ino)?;
        if dir_rec.kind != FileKind::Directory {
            return Err(Error::NotDirectory);
        }

        let (start, end) = dirent_range(dir_ino);
        let total = self.superblock.total_blocks;
        let raw_entries = btree::range_scan(&self.dev, root, total, &start, &end)?;

        let mut entries = Vec::with_capacity(raw_entries.len());
        for (k, v) in raw_entries {
            let (_, name) = parse_dirent_key(&k)?;
            let child_ino = decode_child_ino(&v)?;
            let child_rec = self.read_inode(root, child_ino)?;
            entries.push(DirEntry {
                name: name.to_string(),
                ino: child_ino,
                kind: child_rec.kind,
                size: child_rec.size,
            });
        }
        Ok(entries)
    }

    /// Creates a new empty directory at `path` and commits atomically.
    pub fn mkdir<'p>(&mut self, path: impl Into<TreePath<'p>>, tick: u64) -> Result<Stat, Error> {
        self.create_entry(path.into(), FileKind::Directory, DEFAULT_DIR_MODE, tick)
    }

    /// Creates a new empty regular file at `path` and commits atomically.
    pub fn create_file<'p>(
        &mut self,
        path: impl Into<TreePath<'p>>,
        tick: u64,
    ) -> Result<Stat, Error> {
        self.create_entry(path.into(), FileKind::File, DEFAULT_FILE_MODE, tick)
    }

    /// Reads up to `out.len()` bytes from the file at `path` starting at `offset`.
    /// Verifies CRC32C checksums on every data extent touched and returns zeros for sparse holes.
    pub fn read_at<'p>(
        &self,
        path: impl Into<TreePath<'p>>,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        let (root, ino) = self.resolve_path_follow(path.into(), true)?;
        let inode = self.read_inode(root, ino)?;
        if inode.kind != FileKind::File {
            return Err(Error::IsDirectory);
        }
        if offset >= inode.size || out.is_empty() {
            return Ok(0);
        }

        let to_read = (inode.size - offset).min(out.len() as u64) as usize;
        let mut copied = 0usize;
        let mut block_buf = [0u8; BLOCK_SIZE];
        let ext_prefix = extent_prefix_bytes(ino);

        while copied < to_read {
            let cur_off = offset + copied as u64;
            let cur_blk = cur_off / BLOCK_SIZE as u64;
            let key = extent_key(ino, cur_blk);

            let covering = btree::get_floor(
                &self.dev,
                root,
                self.superblock.total_blocks,
                &ext_prefix,
                &key,
            )?;

            let mut matched_extent = None;
            if let Some((ek, ev)) = covering {
                let (_, ext_start) = parse_extent_key(&ek)?;
                let ext = ExtentRecord::decode(&ev)?;
                let ext_end = ext_start
                    .checked_add(u64::from(ext.block_len))
                    .ok_or(Error::Corrupt)?;
                if cur_blk >= ext_start && cur_blk < ext_end {
                    matched_extent = Some((ext_start, ext));
                }
            }

            if let Some((ext_start, ext)) = matched_extent {
                // Verify the entire extent CRC32C in one streaming pass while extracting requested slices.
                let mut crc = crc32c_init();
                let mut step_copied = 0usize;
                for i in 0..u64::from(ext.block_len) {
                    let phys = ext.phys_block.checked_add(i).ok_or(Error::Corrupt)?;
                    if !is_valid_block_ptr(phys, self.superblock.total_blocks) {
                        return Err(Error::Corrupt);
                    }
                    self.dev.read_block(phys, &mut block_buf)?;
                    crc = crc32c_update(crc, &block_buf);

                    let logical_blk = ext_start + i;
                    if logical_blk >= cur_blk && copied + step_copied < to_read {
                        let req_off = offset + (copied + step_copied) as u64;
                        let blk_base = logical_blk * BLOCK_SIZE as u64;
                        if req_off >= blk_base && req_off < blk_base + BLOCK_SIZE as u64 {
                            let in_blk = (req_off - blk_base) as usize;
                            let avail = BLOCK_SIZE - in_blk;
                            let want = (to_read - (copied + step_copied)).min(avail);
                            out[copied + step_copied..copied + step_copied + want]
                                .copy_from_slice(&block_buf[in_blk..in_blk + want]);
                            step_copied += want;
                        }
                    }
                }
                if crc32c_finish(crc) != ext.data_crc32c {
                    return Err(Error::Checksum);
                }
                copied += step_copied;
            } else {
                // Sparse hole: fill zeros up to the next extent or end of request.
                let next_ext = btree::get_next_with_prefix(
                    &self.dev,
                    root,
                    self.superblock.total_blocks,
                    &ext_prefix,
                    &key,
                )?;
                let hole_end_off = if let Some((nk, _)) = next_ext {
                    let (_, next_blk) = parse_extent_key(&nk)?;
                    next_blk.saturating_mul(BLOCK_SIZE as u64)
                } else {
                    inode.size
                };
                let hole_bytes = hole_end_off.saturating_sub(cur_off);
                let chunk = hole_bytes.min((to_read - copied) as u64) as usize;
                let chunk = chunk.max(1).min(to_read - copied);
                out[copied..copied + chunk].fill(0);
                copied += chunk;
            }
        }

        Ok(copied)
    }

    /// Writes `data` to the file at `path` starting at `offset` via Copy-on-Write and commits atomically.
    /// Supports partial-block overwrites, extent splitting, multi-block contiguous extents, and sparse high offsets.
    pub fn write_at<'p>(
        &mut self,
        path: impl Into<TreePath<'p>>,
        offset: u64,
        data: &[u8],
        tick: u64,
    ) -> Result<usize, Error> {
        let at = path.into();
        self.require_writable(at.tree)?;
        let (mut root, ino) = self.resolve_path_follow(at, true)?;
        let mut inode = self.read_inode(root, ino)?;
        if inode.kind != FileKind::File {
            return Err(Error::IsDirectory);
        }
        self.require_confined_data(at.tree, root, &inode)?;
        let end_offset = offset
            .checked_add(data.len() as u64)
            .ok_or(Error::InvalidArg)?;
        if data.is_empty() {
            return Ok(0);
        }

        let first_blk = offset / BLOCK_SIZE as u64;
        let last_blk = (end_offset - 1) / BLOCK_SIZE as u64;
        let head_partial = !offset.is_multiple_of(BLOCK_SIZE as u64)
            || (first_blk == last_blk && !end_offset.is_multiple_of(BLOCK_SIZE as u64));
        let tail_partial = last_blk != first_blk && !end_offset.is_multiple_of(BLOCK_SIZE as u64);

        let head_existing = if head_partial {
            Some(self.read_logical_block_verified(root, ino, first_blk)?)
        } else {
            None
        };
        let tail_existing = if tail_partial {
            Some(self.read_logical_block_verified(root, ino, last_blk)?)
        } else {
            None
        };

        let next_gen = self.next_generation()?;
        let mut tx = self.allocator.begin_tx();

        // Step 1: Remove or split every existing extent overlapping `[first_blk, last_blk]`.
        let overlapping = self.collect_overlapping_extents(root, ino, first_blk, last_blk)?;
        for (ext_start, ext) in overlapping {
            let ext_end = ext_start
                .checked_add(u64::from(ext.block_len))
                .ok_or(Error::Corrupt)?;
            let keep_left_len = first_blk.saturating_sub(ext_start) as u32;
            let right_start = last_blk + 1;
            let keep_right_len = ext_end.saturating_sub(right_start) as u32;

            let (left_ext, right_ext) = if keep_left_len > 0 || keep_right_len > 0 {
                self.verify_and_compute_split_extents(
                    ext_start,
                    ext,
                    keep_left_len,
                    right_start,
                    keep_right_len,
                )?
            } else {
                (None, None)
            };

            // Increment surviving physical blocks BEFORE removing and decref'ing the old extent.
            if let Some(le) = left_ext {
                for i in 0..u64::from(le.block_len) {
                    tx.inc_ref(&self.dev, le.phys_block + i)?;
                }
            }
            if let Some(re) = right_ext {
                for i in 0..u64::from(re.block_len) {
                    tx.inc_ref(&self.dev, re.phys_block + i)?;
                }
            }

            let (new_root, removed) = btree::remove(
                &mut self.dev,
                &mut tx,
                root,
                next_gen,
                &extent_key(ino, ext_start),
            )?;
            root = new_root;
            if removed.is_none() {
                return Err(Error::Corrupt);
            }
            for i in 0..u64::from(ext.block_len) {
                tx.dec_ref(&self.dev, ext.phys_block + i)?;
            }
            inode.blocks = inode
                .blocks
                .checked_sub(u64::from(ext.block_len))
                .ok_or(Error::Corrupt)?;

            if let Some(le) = left_ext {
                let (new_root, prev) = btree::insert(
                    &mut self.dev,
                    &mut tx,
                    root,
                    next_gen,
                    extent_key(ino, ext_start),
                    le.encode(),
                )?;
                if prev.is_some() {
                    return Err(Error::Corrupt);
                }
                root = new_root;
                inode.blocks += u64::from(le.block_len);
            }
            if let Some(re) = right_ext {
                let (new_root, prev) = btree::insert(
                    &mut self.dev,
                    &mut tx,
                    root,
                    next_gen,
                    extent_key(ino, right_start),
                    re.encode(),
                )?;
                if prev.is_some() {
                    return Err(Error::Corrupt);
                }
                root = new_root;
                inode.blocks += u64::from(re.block_len);
            }
        }

        // Step 2: Allocate and write new CoW extents covering `[first_blk, last_blk]`.
        let mut cur_blk = first_blk;
        let mut block_buf = [0u8; BLOCK_SIZE];
        while cur_blk <= last_blk {
            let remaining = (last_blk - cur_blk + 1).min(u64::from(MAX_EXTENT_BLOCKS)) as u32;
            let (phys_start, run_len) = tx.alloc_contiguous(&self.dev, remaining)?;
            let mut crc = crc32c_init();

            for i in 0..u64::from(run_len) {
                let logical_blk = cur_blk + i;
                let blk_start_off = logical_blk * BLOCK_SIZE as u64;
                let blk_end_off = blk_start_off + BLOCK_SIZE as u64;

                let write_start_off = offset.max(blk_start_off);
                let write_end_off = end_offset.min(blk_end_off);
                let in_blk_start = (write_start_off - blk_start_off) as usize;
                let in_blk_end = (write_end_off - blk_start_off) as usize;
                let data_start = (write_start_off - offset) as usize;
                let data_end = (write_end_off - offset) as usize;

                if in_blk_start == 0 && in_blk_end == BLOCK_SIZE {
                    block_buf.copy_from_slice(&data[data_start..data_end]);
                } else {
                    if logical_blk == first_blk {
                        block_buf
                            .copy_from_slice(head_existing.as_ref().expect("head block loaded"));
                    } else {
                        block_buf
                            .copy_from_slice(tail_existing.as_ref().expect("tail block loaded"));
                    }
                    block_buf[in_blk_start..in_blk_end]
                        .copy_from_slice(&data[data_start..data_end]);
                }

                crc = crc32c_update(crc, &block_buf);
                self.dev.write_block(phys_start + i, &block_buf)?;
            }

            let ext = ExtentRecord {
                phys_block: phys_start,
                block_len: run_len,
                data_crc32c: crc32c_finish(crc),
            };
            let (new_root, prev) = btree::insert(
                &mut self.dev,
                &mut tx,
                root,
                next_gen,
                extent_key(ino, cur_blk),
                ext.encode(),
            )?;
            if prev.is_some() {
                return Err(Error::Corrupt);
            }
            root = new_root;
            inode.blocks += u64::from(run_len);
            cur_blk += u64::from(run_len);
        }

        inode.size = inode.size.max(end_offset);
        inode.modified_tick = tick;
        inode.generation = next_gen;
        let (new_root, _) = btree::insert(
            &mut self.dev,
            &mut tx,
            root,
            next_gen,
            inode_key(ino),
            inode.encode(),
        )?;

        self.commit_growth(tx, at.tree, new_root, self.superblock.next_inode)?;
        Ok(data.len())
    }

    /// Resizes the regular file at `path` to `new_size` bytes and commits atomically.
    /// Extending creates sparse zero-filled holes; shrinking reclaims truncated blocks and zeros tail bytes.
    pub fn truncate<'p>(
        &mut self,
        path: impl Into<TreePath<'p>>,
        new_size: u64,
        tick: u64,
    ) -> Result<(), Error> {
        let at = path.into();
        self.require_writable(at.tree)?;
        let (mut root, ino) = self.resolve_path_follow(at, true)?;
        let mut inode = self.read_inode(root, ino)?;
        if inode.kind != FileKind::File {
            return Err(Error::IsDirectory);
        }
        self.require_confined_data(at.tree, root, &inode)?;
        if new_size == inode.size {
            return Ok(());
        }

        let growing = new_size > inode.size;
        let next_gen = self.next_generation()?;
        let mut tx = self.allocator.begin_tx();

        if new_size < inode.size {
            let keep_blocks = new_size.div_ceil(BLOCK_SIZE as u64);
            let tail_rem = (new_size % BLOCK_SIZE as u64) as usize;
            let tail_blk = new_size / BLOCK_SIZE as u64;

            // Collect all extents starting at or overlapping `tail_blk` / `keep_blocks` onward.
            let first_affected = if tail_rem != 0 { tail_blk } else { keep_blocks };
            let affected = self.collect_extents_from(root, ino, first_affected)?;

            for (ext_start, ext) in affected {
                let ext_end = ext_start
                    .checked_add(u64::from(ext.block_len))
                    .ok_or(Error::Corrupt)?;

                // Determine whether any prefix blocks strictly before `first_affected` survive untouched,
                // and whether `tail_blk` itself lives inside this extent and needs tail-byte zeroing.
                let prefix_len = first_affected.saturating_sub(ext_start) as u32;
                let has_tail_blk = tail_rem != 0 && tail_blk >= ext_start && tail_blk < ext_end;

                let (prefix_ext, tail_buf) = if prefix_len > 0 || has_tail_blk {
                    let mut crc_all = crc32c_init();
                    let mut crc_prefix = crc32c_init();
                    let mut saved_tail = [0u8; BLOCK_SIZE];
                    let mut blk_buf = [0u8; BLOCK_SIZE];

                    for i in 0..u64::from(ext.block_len) {
                        let phys = ext.phys_block.checked_add(i).ok_or(Error::Corrupt)?;
                        self.dev.read_block(phys, &mut blk_buf)?;
                        crc_all = crc32c_update(crc_all, &blk_buf);
                        if i < u64::from(prefix_len) {
                            crc_prefix = crc32c_update(crc_prefix, &blk_buf);
                        }
                        if has_tail_blk && ext_start + i == tail_blk {
                            saved_tail.copy_from_slice(&blk_buf);
                            saved_tail[tail_rem..BLOCK_SIZE].fill(0);
                        }
                    }
                    if crc32c_finish(crc_all) != ext.data_crc32c {
                        return Err(Error::Checksum);
                    }
                    let p_ext = if prefix_len > 0 {
                        Some(ExtentRecord {
                            phys_block: ext.phys_block,
                            block_len: prefix_len,
                            data_crc32c: crc32c_finish(crc_prefix),
                        })
                    } else {
                        None
                    };
                    (p_ext, if has_tail_blk { Some(saved_tail) } else { None })
                } else {
                    (None, None)
                };

                if let Some(pe) = prefix_ext {
                    for i in 0..u64::from(pe.block_len) {
                        tx.inc_ref(&self.dev, pe.phys_block + i)?;
                    }
                }

                let (new_root, removed) = btree::remove(
                    &mut self.dev,
                    &mut tx,
                    root,
                    next_gen,
                    &extent_key(ino, ext_start),
                )?;
                root = new_root;
                if removed.is_none() {
                    return Err(Error::Corrupt);
                }
                for i in 0..u64::from(ext.block_len) {
                    tx.dec_ref(&self.dev, ext.phys_block + i)?;
                }
                inode.blocks = inode
                    .blocks
                    .checked_sub(u64::from(ext.block_len))
                    .ok_or(Error::Corrupt)?;

                if let Some(pe) = prefix_ext {
                    let (new_root, _) = btree::insert(
                        &mut self.dev,
                        &mut tx,
                        root,
                        next_gen,
                        extent_key(ino, ext_start),
                        pe.encode(),
                    )?;
                    root = new_root;
                    inode.blocks += u64::from(pe.block_len);
                }

                if let Some(tb) = tail_buf {
                    let new_phys = tx.alloc_block(&self.dev)?;
                    self.dev.write_block(new_phys, &tb)?;
                    let tail_ext = ExtentRecord {
                        phys_block: new_phys,
                        block_len: 1,
                        data_crc32c: crate::checksum::crc32c(&tb),
                    };
                    let (new_root, _) = btree::insert(
                        &mut self.dev,
                        &mut tx,
                        root,
                        next_gen,
                        extent_key(ino, tail_blk),
                        tail_ext.encode(),
                    )?;
                    root = new_root;
                    inode.blocks += 1;
                }
            }
        }

        inode.size = new_size;
        inode.modified_tick = tick;
        inode.generation = next_gen;
        let (new_root, _) = btree::insert(
            &mut self.dev,
            &mut tx,
            root,
            next_gen,
            inode_key(ino),
            inode.encode(),
        )?;

        if growing || tx.used_blocks() > self.superblock.used_blocks {
            self.commit_growth(tx, at.tree, new_root, self.superblock.next_inode)
        } else {
            self.commit_tree(tx, at.tree, new_root, self.superblock.next_inode)
        }
    }

    /// Removes the regular file or symlink at `path`, decrementing its link count and
    /// releasing unshared data blocks when the last link is removed.
    pub fn unlink<'p>(&mut self, path: impl Into<TreePath<'p>>, tick: u64) -> Result<(), Error> {
        self.unlink_impl(path.into(), tick)
    }

    /// Removes an empty directory at `path` and commits atomically.
    pub fn rmdir<'p>(&mut self, path: impl Into<TreePath<'p>>, tick: u64) -> Result<(), Error> {
        let at = path.into();
        self.require_writable(at.tree)?;
        let (mut root, parent_ino, name) = self.resolve_parent_follow(at, Error::InvalidArg)?;
        let mut parent_rec = self.read_inode(root, parent_ino)?;
        let child_ino = self
            .lookup_dirent(root, parent_ino, name)?
            .ok_or(Error::NotFound)?;
        let child_rec = self.read_inode(root, child_ino)?;
        if child_rec.kind != FileKind::Directory {
            return Err(Error::NotDirectory);
        }

        if self.has_children(root, child_ino)? {
            return Err(Error::NotEmpty);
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
        let (new_root, _) = btree::remove(
            &mut self.dev,
            &mut tx,
            root,
            next_gen,
            &inode_key(child_ino),
        )?;
        root = new_root;

        parent_rec.links = parent_rec.links.saturating_sub(1);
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

    /// Atomically renames or moves `old_path` to `new_path` and commits.
    /// `new_path` is taken from the same tree as `old_path`.
    pub fn rename<'p>(
        &mut self,
        old_path: impl Into<TreePath<'p>>,
        new_path: &str,
        tick: u64,
    ) -> Result<(), Error> {
        let old = old_path.into();
        let new = TreePath::new(old.tree, new_path);
        self.require_writable(old.tree)?;
        if parse_path(old.path)?.is_empty() || parse_path(new.path)?.is_empty() {
            return Err(Error::InvalidArg);
        }

        let (mut root, old_parent_ino, old_name) =
            self.resolve_parent_follow(old, Error::InvalidArg)?;
        let (_, new_parent_ino, new_name) = self.resolve_parent_follow(new, Error::InvalidArg)?;
        let src_ino = self
            .lookup_dirent(root, old_parent_ino, old_name)?
            .ok_or(Error::NotFound)?;

        if old_parent_ino == new_parent_ino && old_name == new_name {
            return Ok(());
        }

        let mut src_rec = self.read_inode(root, src_ino)?;
        if src_rec.kind == FileKind::Directory {
            // Prevent moving a directory inside its own subtree.
            let mut cur = new_parent_ino;
            loop {
                if cur == src_ino {
                    return Err(Error::InvalidArg);
                }
                if cur == ROOT_INO {
                    break;
                }
                let rec = self.read_inode(root, cur)?;
                cur = rec.parent_ino;
            }
        }

        let dst_existing = self.lookup_dirent(root, new_parent_ino, new_name)?;
        let mut dst_to_delete: Option<(u64, FileKind)> = None;
        if let Some(dst_ino) = dst_existing {
            if dst_ino == src_ino {
                return Ok(());
            }
            let dst_rec = self.read_inode(root, dst_ino)?;
            match (src_rec.kind, dst_rec.kind) {
                (FileKind::Directory, FileKind::File | FileKind::Symlink) => {
                    return Err(Error::NotDirectory);
                }
                (FileKind::File | FileKind::Symlink, FileKind::Directory) => {
                    return Err(Error::IsDirectory);
                }
                (FileKind::Directory, FileKind::Directory) => {
                    if self.has_children(root, dst_ino)? {
                        return Err(Error::NotEmpty);
                    }
                }
                (FileKind::File | FileKind::Symlink, FileKind::File | FileKind::Symlink) => {}
            }
            dst_to_delete = Some((dst_ino, dst_rec.kind));
        }

        let mut old_parent_rec = self.read_inode(root, old_parent_ino)?;
        let mut new_parent_rec = if new_parent_ino == old_parent_ino {
            old_parent_rec
        } else {
            self.read_inode(root, new_parent_ino)?
        };

        let next_gen = self.next_generation()?;
        let mut tx = self.allocator.begin_tx();

        let (new_root, _) = btree::remove(
            &mut self.dev,
            &mut tx,
            root,
            next_gen,
            &dirent_key(old_parent_ino, old_name),
        )?;
        root = new_root;

        let (new_root, _) = btree::insert(
            &mut self.dev,
            &mut tx,
            root,
            next_gen,
            dirent_key(new_parent_ino, new_name),
            encode_child_ino(src_ino),
        )?;
        root = new_root;

        if let Some((dst_ino, dst_kind)) = dst_to_delete {
            if dst_kind == FileKind::Directory {
                root = self.remove_inode_and_extents(&mut tx, root, next_gen, dst_ino)?;
                if new_parent_ino == old_parent_ino {
                    old_parent_rec.links = old_parent_rec.links.saturating_sub(1);
                } else {
                    new_parent_rec.links = new_parent_rec.links.saturating_sub(1);
                }
            } else {
                root = self.unlink_or_dec_inode(
                    &mut tx,
                    root,
                    next_gen,
                    new_parent_ino,
                    dst_ino,
                    tick,
                )?;
            }
        }

        src_rec.parent_ino = new_parent_ino;
        src_rec.modified_tick = tick;
        src_rec.generation = next_gen;
        let (new_root, _) = btree::insert(
            &mut self.dev,
            &mut tx,
            root,
            next_gen,
            inode_key(src_ino),
            src_rec.encode(),
        )?;
        root = new_root;

        if old_parent_ino == new_parent_ino {
            old_parent_rec.modified_tick = tick;
            old_parent_rec.generation = next_gen;
            let (new_root, _) = btree::insert(
                &mut self.dev,
                &mut tx,
                root,
                next_gen,
                inode_key(old_parent_ino),
                old_parent_rec.encode(),
            )?;
            root = new_root;
        } else {
            if src_rec.kind == FileKind::Directory {
                old_parent_rec.links = old_parent_rec.links.saturating_sub(1);
                new_parent_rec.links = new_parent_rec.links.saturating_add(1);
            }
            old_parent_rec.modified_tick = tick;
            old_parent_rec.generation = next_gen;
            new_parent_rec.modified_tick = tick;
            new_parent_rec.generation = next_gen;
            let (new_root, _) = btree::insert(
                &mut self.dev,
                &mut tx,
                root,
                next_gen,
                inode_key(old_parent_ino),
                old_parent_rec.encode(),
            )?;
            root = new_root;
            let (new_root, _) = btree::insert(
                &mut self.dev,
                &mut tx,
                root,
                next_gen,
                inode_key(new_parent_ino),
                new_parent_rec.encode(),
            )?;
            root = new_root;
        }

        self.commit_growth(tx, old.tree, root, self.superblock.next_inode)
    }

    /// Flushes the underlying block device.
    pub fn sync(&mut self) -> Result<(), Error> {
        self.dev.flush()
    }

    /// Returns current capacity, block usage, generation, and snapshot counts.
    pub fn stats(&self) -> FsStats {
        FsStats {
            block_size: BLOCK_SIZE as u32,
            total_blocks: self.superblock.total_blocks,
            used_blocks: self.superblock.used_blocks,
            free_blocks: self
                .superblock
                .total_blocks
                .saturating_sub(self.superblock.used_blocks),
            generation: self.superblock.generation,
            snapshot_count: self.table.snapshots.len() as u32,
        }
    }

    /// Creates an O(1) immutable snapshot of the live tree root and commits atomically.
    pub fn snapshot_create(&mut self, name: &str, tick: u64) -> Result<SnapshotInfo, Error> {
        validate_snapshot_name(name)?;
        if name.starts_with(RESERVED_PREFIX) {
            return Err(Error::InvalidName);
        }
        if self.table.snapshots.iter().any(|s| s.name == name) {
            return Err(Error::SnapshotExists);
        }

        let mut commit = self.next_commit()?;
        let info = SnapshotInfo {
            id: commit.next_snap_id,
            name: name.to_string(),
            root_tree_block: self.superblock.root_tree_block,
            generation: commit.generation,
            created_tick: tick,
        };
        commit.next_snap_id = info.id.checked_add(1).ok_or(Error::NoSpace)?;
        let mut table = self.table.clone();
        table.snapshots.push(info.clone());
        commit.table = Some(table);

        let mut tx = self.allocator.begin_tx();
        tx.inc_ref(&self.dev, self.superblock.root_tree_block)?;
        self.commit_tx(tx, commit)?;
        Ok(info)
    }

    /// Lists all snapshots persisted on this filesystem. Branches are not snapshots.
    pub fn snapshot_list(&self) -> Vec<SnapshotInfo> {
        self.table.snapshots.clone()
    }

    /// Rolls the live filesystem root back to snapshot `name`, reclaiming unshared live blocks atomically.
    pub fn snapshot_rollback(&mut self, name: &str, tick: u64) -> Result<(), Error> {
        let _ = tick;
        let target_root = self.resolve_tree_root(Some(name))?;
        let old_live_root = self.superblock.root_tree_block;
        let mut tx = self.allocator.begin_tx();

        // Increment snapshot root before dropping old live root (safe even if target_root == old_live_root).
        tx.inc_ref(&self.dev, target_root)?;
        btree::drop_tree(&self.dev, &mut tx, old_live_root)?;
        self.commit_tree(tx, TreeRef::Live, target_root, self.superblock.next_inode)
    }

    /// Deletes snapshot `name`, reclaiming all unshared metadata and data blocks atomically.
    pub fn snapshot_delete(&mut self, name: &str) -> Result<(), Error> {
        let snap_root = self.resolve_tree_root(Some(name))?;
        let mut table = self.table.clone();
        table.snapshots.retain(|s| s.name != name);

        let mut tx = self.allocator.begin_tx();
        btree::drop_tree(&self.dev, &mut tx, snap_root)?;
        let mut commit = self.next_commit()?;
        commit.table = Some(table);
        self.commit_tx(tx, commit)
    }

    /// Compares two filesystem roots (`None` = live tree, `Some(name)` = snapshot) in O(changed nodes).
    pub fn snapshot_diff(
        &self,
        from_snap: Option<&str>,
        to_snap: Option<&str>,
    ) -> Result<Vec<DiffEntry>, Error> {
        let root_a = self.resolve_tree_root(from_snap)?;
        let root_b = self.resolve_tree_root(to_snap)?;
        compute_snapshot_diff(&self.dev, root_a, root_b, self.superblock.total_blocks)
    }

    // ---- Internal helpers ----

    pub(crate) fn next_generation(&self) -> Result<u64, Error> {
        self.superblock
            .generation
            .checked_add(1)
            .ok_or(Error::NoSpace)
    }

    fn create_entry(
        &mut self,
        at: TreePath<'_>,
        kind: FileKind,
        mode: u32,
        tick: u64,
    ) -> Result<Stat, Error> {
        self.require_writable(at.tree)?;
        let (mut root, parent_ino, name) = self.resolve_parent_follow(at, Error::AlreadyExists)?;
        let mut parent_rec = self.read_inode(root, parent_ino)?;
        if self.lookup_dirent(root, parent_ino, name)?.is_some() {
            return Err(Error::AlreadyExists);
        }

        let new_ino = self.superblock.next_inode;
        let next_inode = new_ino.checked_add(1).ok_or(Error::NoSpace)?;
        let next_gen = self.next_generation()?;
        let new_rec = InodeRecord {
            ino: new_ino,
            parent_ino,
            kind,
            size: 0,
            blocks: 0,
            mode,
            links: if kind == FileKind::Directory { 2 } else { 1 },
            generation: next_gen,
            created_tick: tick,
            modified_tick: tick,
        };

        if kind == FileKind::Directory {
            parent_rec.links = parent_rec.links.saturating_add(1);
        }
        parent_rec.modified_tick = tick;
        parent_rec.generation = next_gen;

        let mut tx = self.allocator.begin_tx();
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

    /// Tells whether directory `ino` has any entry.
    pub(crate) fn has_children(&self, root: u64, ino: u64) -> Result<bool, Error> {
        let (start, end) = dirent_range(ino);
        btree::range_has_any(&self.dev, root, self.superblock.total_blocks, &start, &end)
    }

    /// Reads an inode that must exist.
    pub(crate) fn read_inode(&self, root_blk: u64, ino: u64) -> Result<InodeRecord, Error> {
        self.find_inode(root_blk, ino)?.ok_or(Error::Corrupt)
    }

    /// Reads an inode that may not exist in this tree.
    pub(crate) fn find_inode(&self, root_blk: u64, ino: u64) -> Result<Option<InodeRecord>, Error> {
        let total = self.superblock.total_blocks;
        let raw = btree::get(&self.dev, root_blk, total, &inode_key(ino))?;
        raw.map(|raw| InodeRecord::decode(&raw)).transpose()
    }

    pub(crate) fn lookup_dirent(
        &self,
        root_blk: u64,
        parent_ino: u64,
        name: &str,
    ) -> Result<Option<u64>, Error> {
        let key = dirent_key(parent_ino, name);
        match btree::get(&self.dev, root_blk, self.superblock.total_blocks, &key)? {
            Some(v) => Ok(Some(decode_child_ino(&v)?)),
            None => Ok(None),
        }
    }

    fn resolve_tree_root(&self, snap: Option<&str>) -> Result<u64, Error> {
        match snap {
            None => Ok(self.superblock.root_tree_block),
            Some(name) => self
                .table
                .snapshots
                .iter()
                .find(|s| s.name == name)
                .map(|s| s.root_tree_block)
                .ok_or(Error::SnapshotNotFound),
        }
    }

    fn read_logical_block_verified(
        &self,
        root_blk: u64,
        ino: u64,
        logical_blk: u64,
    ) -> Result<[u8; BLOCK_SIZE], Error> {
        let prefix = extent_prefix_bytes(ino);
        let key = extent_key(ino, logical_blk);
        let Some((ek, ev)) = btree::get_floor(
            &self.dev,
            root_blk,
            self.superblock.total_blocks,
            &prefix,
            &key,
        )?
        else {
            return Ok([0u8; BLOCK_SIZE]);
        };
        let (_, ext_start) = parse_extent_key(&ek)?;
        let ext = ExtentRecord::decode(&ev)?;
        let ext_end = ext_start
            .checked_add(u64::from(ext.block_len))
            .ok_or(Error::Corrupt)?;
        if logical_blk < ext_start || logical_blk >= ext_end {
            return Ok([0u8; BLOCK_SIZE]);
        }

        let mut out = [0u8; BLOCK_SIZE];
        let mut tmp = [0u8; BLOCK_SIZE];
        let mut crc = crc32c_init();
        for i in 0..u64::from(ext.block_len) {
            let phys = ext.phys_block.checked_add(i).ok_or(Error::Corrupt)?;
            if !is_valid_block_ptr(phys, self.superblock.total_blocks) {
                return Err(Error::Corrupt);
            }
            self.dev.read_block(phys, &mut tmp)?;
            crc = crc32c_update(crc, &tmp);
            if ext_start + i == logical_blk {
                out.copy_from_slice(&tmp);
            }
        }
        if crc32c_finish(crc) != ext.data_crc32c {
            return Err(Error::Checksum);
        }
        Ok(out)
    }

    fn collect_overlapping_extents(
        &self,
        root_blk: u64,
        ino: u64,
        first_blk: u64,
        last_blk: u64,
    ) -> Result<Vec<(u64, ExtentRecord)>, Error> {
        let mut result = Vec::new();
        let prefix = extent_prefix_bytes(ino);
        let first_key = extent_key(ino, first_blk);

        // Check if an extent starting strictly before `first_blk` extends into `[first_blk, last_blk]`.
        if let Some((ek, ev)) = btree::get_floor(
            &self.dev,
            root_blk,
            self.superblock.total_blocks,
            &prefix,
            &first_key,
        )? {
            let (_, ext_start) = parse_extent_key(&ek)?;
            let ext = ExtentRecord::decode(&ev)?;
            let ext_end = ext_start
                .checked_add(u64::from(ext.block_len))
                .ok_or(Error::Corrupt)?;
            if ext_start < first_blk && ext_end > first_blk {
                result.push((ext_start, ext));
            }
        }

        // Scan all extents whose start block lies in `[first_blk, last_blk]`.
        let end_key = if let Some(next_blk) = last_blk.checked_add(1) {
            extent_key(ino, next_blk)
        } else {
            extent_range(ino).1
        };
        let scanned = btree::range_scan(
            &self.dev,
            root_blk,
            self.superblock.total_blocks,
            &first_key,
            &end_key,
        )?;
        for (ek, ev) in scanned {
            let (_, ext_start) = parse_extent_key(&ek)?;
            let ext = ExtentRecord::decode(&ev)?;
            result.push((ext_start, ext));
        }

        Ok(result)
    }

    fn collect_extents_from(
        &self,
        root_blk: u64,
        ino: u64,
        from_blk: u64,
    ) -> Result<Vec<(u64, ExtentRecord)>, Error> {
        let mut result = Vec::new();
        let prefix = extent_prefix_bytes(ino);
        let from_key = extent_key(ino, from_blk);

        if let Some((ek, ev)) = btree::get_floor(
            &self.dev,
            root_blk,
            self.superblock.total_blocks,
            &prefix,
            &from_key,
        )? {
            let (_, ext_start) = parse_extent_key(&ek)?;
            let ext = ExtentRecord::decode(&ev)?;
            let ext_end = ext_start
                .checked_add(u64::from(ext.block_len))
                .ok_or(Error::Corrupt)?;
            if ext_start < from_blk && ext_end > from_blk {
                result.push((ext_start, ext));
            }
        }

        let (_, end_key) = extent_range(ino);
        let scanned = btree::range_scan(
            &self.dev,
            root_blk,
            self.superblock.total_blocks,
            &from_key,
            &end_key,
        )?;
        for (ek, ev) in scanned {
            let (_, ext_start) = parse_extent_key(&ek)?;
            let ext = ExtentRecord::decode(&ev)?;
            result.push((ext_start, ext));
        }
        Ok(result)
    }

    fn verify_and_compute_split_extents(
        &self,
        ext_start: u64,
        ext: ExtentRecord,
        keep_left_len: u32,
        right_start: u64,
        keep_right_len: u32,
    ) -> Result<(Option<ExtentRecord>, Option<ExtentRecord>), Error> {
        let mut crc_all = crc32c_init();
        let mut crc_left = crc32c_init();
        let mut crc_right = crc32c_init();
        let mut buf = [0u8; BLOCK_SIZE];
        let right_rel_start = right_start.saturating_sub(ext_start);

        for i in 0..u64::from(ext.block_len) {
            let phys = ext.phys_block.checked_add(i).ok_or(Error::Corrupt)?;
            if !is_valid_block_ptr(phys, self.superblock.total_blocks) {
                return Err(Error::Corrupt);
            }
            self.dev.read_block(phys, &mut buf)?;
            crc_all = crc32c_update(crc_all, &buf);
            if i < u64::from(keep_left_len) {
                crc_left = crc32c_update(crc_left, &buf);
            }
            if keep_right_len > 0 && i >= right_rel_start {
                crc_right = crc32c_update(crc_right, &buf);
            }
        }
        if crc32c_finish(crc_all) != ext.data_crc32c {
            return Err(Error::Checksum);
        }

        let left = if keep_left_len > 0 {
            Some(ExtentRecord {
                phys_block: ext.phys_block,
                block_len: keep_left_len,
                data_crc32c: crc32c_finish(crc_left),
            })
        } else {
            None
        };
        let right = if keep_right_len > 0 {
            Some(ExtentRecord {
                phys_block: ext
                    .phys_block
                    .checked_add(right_rel_start)
                    .ok_or(Error::Corrupt)?,
                block_len: keep_right_len,
                data_crc32c: crc32c_finish(crc_right),
            })
        } else {
            None
        };
        Ok((left, right))
    }

    pub(crate) fn remove_inode_and_extents(
        &mut self,
        tx: &mut RefcountTx,
        mut root: u64,
        next_gen: u64,
        ino: u64,
    ) -> Result<u64, Error> {
        let (ext_start_key, ext_end_key) = extent_range(ino);
        let extents = btree::range_scan(
            &self.dev,
            root,
            self.superblock.total_blocks,
            &ext_start_key,
            &ext_end_key,
        )?;
        for (ek, ev) in extents {
            let ext = ExtentRecord::decode(&ev)?;
            let (new_root, _) = btree::remove(&mut self.dev, tx, root, next_gen, &ek)?;
            root = new_root;
            for i in 0..u64::from(ext.block_len) {
                tx.dec_ref(&self.dev, ext.phys_block + i)?;
            }
        }
        let (new_root, _) = btree::remove(&mut self.dev, tx, root, next_gen, &inode_key(ino))?;
        Ok(new_root)
    }
}

fn extent_prefix_bytes(ino: u64) -> [u8; 9] {
    let mut p = [0u8; 9];
    p[0] = TAG_EXTENT;
    p[1..9].copy_from_slice(&ino.to_be_bytes());
    p
}

pub(crate) fn parse_path(path: &str) -> Result<Vec<&str>, Error> {
    if !path.starts_with('/') || path.contains('\0') {
        return Err(Error::InvalidName);
    }
    let mut parts = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." || seg.len() > MAX_COMPONENT_LEN {
            return Err(Error::InvalidName);
        }
        parts.push(seg);
    }
    Ok(parts)
}
