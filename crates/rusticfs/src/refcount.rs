// SPDX-License-Identifier: Apache-2.0
//! Crash-safe CoW refcounted block allocator with deferred freeing and sparse radix tree storage.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

use crate::block::{BLOCK_SIZE, BlockDevice};
use crate::checksum::crc32c;
use crate::error::Error;
use crate::format::{FIRST_DATA_BLOCK, is_valid_block_ptr, read_u16_le, read_u64_le};

const REFCOUNT_MAGIC: [u8; 4] = *b"RFRC";
const NODE_KIND_LEAF: u8 = 1;
const NODE_KIND_INTERNAL: u8 = 2;
const HEADER_SIZE: usize = 28;
const CRC_OFFSET: usize = BLOCK_SIZE - 4;

/// Number of `u16` block reference counts stored in each 4 KiB refcount leaf node.
pub const LEAF_FANOUT: usize = (CRC_OFFSET - HEADER_SIZE) / 2; // 2032

/// Number of `u64` child block pointers stored in each 4 KiB refcount internal node.
pub const INTERNAL_FANOUT: usize = (CRC_OFFSET - HEADER_SIZE) / 8; // 508

/// Result of committing a [`RefcountTx`] to disk.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct RefcountCommit {
    pub root_block: u64,
    pub used_blocks: u64,
    pub alloc_hint: u64,
}

/// Persistent committed state of the CoW refcount radix tree.
#[derive(Copy, Clone, Debug)]
pub struct RefcountAllocator {
    root_block: u64,
    height: u32,
    total_blocks: u64,
    used_blocks: u64,
    alloc_hint: u64,
}

impl RefcountAllocator {
    /// Computes the minimum radix tree height required to address `total_blocks` blocks.
    pub const fn height_for_blocks(total_blocks: u64) -> u32 {
        let mut height = 1u32;
        let mut cap = LEAF_FANOUT as u64;
        while cap < total_blocks {
            height += 1;
            cap = cap.saturating_mul(INTERNAL_FANOUT as u64);
        }
        height
    }

    /// Number of physical blocks covered by a node at `level` (`0` = leaf).
    pub const fn span_at_level(level: u32) -> u64 {
        let mut span = LEAF_FANOUT as u64;
        let mut i = 0u32;
        while i < level {
            span = span.saturating_mul(INTERNAL_FANOUT as u64);
            i += 1;
        }
        span
    }

    /// Creates an allocator for a brand-new volume prior to its initial commit.
    pub fn new_empty(total_blocks: u64) -> Self {
        Self {
            root_block: 0,
            height: Self::height_for_blocks(total_blocks),
            total_blocks,
            used_blocks: FIRST_DATA_BLOCK,
            alloc_hint: FIRST_DATA_BLOCK,
        }
    }

    /// Creates an allocator bound to an already-committed refcount tree root.
    pub fn from_committed(
        root_block: u64,
        height: u32,
        total_blocks: u64,
        used_blocks: u64,
    ) -> Self {
        Self {
            root_block,
            height,
            total_blocks,
            used_blocks,
            alloc_hint: FIRST_DATA_BLOCK,
        }
    }

    /// Returns the committed refcount tree root block.
    #[inline]
    pub const fn root_block(&self) -> u64 {
        self.root_block
    }

    /// Returns the fixed radix tree height.
    #[inline]
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Returns the total addressable volume blocks.
    #[inline]
    pub const fn total_blocks(&self) -> u64 {
        self.total_blocks
    }

    /// Returns the number of currently used blocks (including the 2 superblocks).
    #[inline]
    pub const fn used_blocks(&self) -> u64 {
        self.used_blocks
    }

    /// Begins a staged CoW transaction. Dropping the transaction discards all uncommitted changes.
    pub fn begin_tx(&self) -> RefcountTx {
        RefcountTx {
            alloc: *self,
            committed_internals: BTreeMap::new(),
            committed_leaf_blks: BTreeMap::new(),
            clean_leaves: BTreeMap::new(),
            dirty_leaves: BTreeMap::new(),
            pending_free: BTreeSet::new(),
            allocated_in_tx: BTreeSet::new(),
            used_blocks: self.used_blocks,
            alloc_hint: self.alloc_hint,
        }
    }

    /// Applies a flushed commit result into the in-memory allocator state (releasing `pending_free`).
    pub fn apply_commit(&mut self, commit: RefcountCommit) {
        self.root_block = commit.root_block;
        self.used_blocks = commit.used_blocks;
        self.alloc_hint = commit.alloc_hint;
    }
}

type InternalNodeEntry = (u64, Box<[u64; INTERNAL_FANOUT]>);

/// Staged refcount transaction guaranteeing that blocks freed from the previous committed
/// generation are held in `pending_free` and never reallocated until after superblock flush.
#[derive(Clone)]
pub struct RefcountTx {
    alloc: RefcountAllocator,
    committed_internals: BTreeMap<(u32, u64), InternalNodeEntry>,
    committed_leaf_blks: BTreeMap<u64, u64>,
    clean_leaves: BTreeMap<u64, Box<[u16; LEAF_FANOUT]>>,
    dirty_leaves: BTreeMap<u64, Box<[u16; LEAF_FANOUT]>>,
    pending_free: BTreeSet<u64>,
    allocated_in_tx: BTreeSet<u64>,
    used_blocks: u64,
    alloc_hint: u64,
}

impl RefcountTx {
    /// Returns total volume blocks.
    #[inline]
    pub const fn total_blocks(&self) -> u64 {
        self.alloc.total_blocks
    }

    /// Returns the current transaction's tracked `used_blocks`.
    #[inline]
    pub const fn used_blocks(&self) -> u64 {
        self.used_blocks
    }

    /// Reads the current (staged or committed) reference count of `block`.
    pub fn get_ref<D: BlockDevice>(&mut self, dev: &D, block: u64) -> Result<u16, Error> {
        if !is_valid_block_ptr(block, self.alloc.total_blocks) {
            return Err(Error::Corrupt);
        }
        let leaf_idx = block / LEAF_FANOUT as u64;
        let slot = (block % LEAF_FANOUT as u64) as usize;

        if let Some(leaf) = self.dirty_leaves.get(&leaf_idx) {
            return Ok(leaf[slot]);
        }
        if let Some(leaf) = self.clean_leaves.get(&leaf_idx) {
            return Ok(leaf[slot]);
        }
        let disk_blk = self.committed_leaf_block(dev, leaf_idx)?;
        if disk_blk == 0 {
            return Ok(0);
        }
        let leaf = read_refcount_leaf(dev, disk_blk, leaf_idx * LEAF_FANOUT as u64)?;
        let val = leaf[slot];
        self.clean_leaves.insert(leaf_idx, leaf);
        Ok(val)
    }

    /// Allocates a single free block (never reusing any `pending_free` block) with `rc = 1`.
    pub fn alloc_block<D: BlockDevice>(&mut self, dev: &D) -> Result<u64, Error> {
        let (blk, _) = self.alloc_contiguous(dev, 1)?;
        Ok(blk)
    }

    /// Allocates up to `max_blocks` contiguous free blocks (at least 1) with `rc = 1` each.
    pub fn alloc_contiguous<D: BlockDevice>(
        &mut self,
        dev: &D,
        max_blocks: u32,
    ) -> Result<(u64, u32), Error> {
        if max_blocks == 0 {
            return Err(Error::InvalidArg);
        }
        let total = self.alloc.total_blocks;
        let allocatable = total.saturating_sub(FIRST_DATA_BLOCK);
        if allocatable == 0 {
            return Err(Error::NoSpace);
        }

        let start = if self.alloc_hint >= FIRST_DATA_BLOCK && self.alloc_hint < total {
            self.alloc_hint
        } else {
            FIRST_DATA_BLOCK
        };

        let mut cur = start;
        let mut scanned = 0u64;
        let first_free = loop {
            if scanned >= allocatable {
                return Err(Error::NoSpace);
            }
            if !self.pending_free.contains(&cur) && self.get_ref(dev, cur)? == 0 {
                break cur;
            }
            cur += 1;
            if cur >= total {
                cur = FIRST_DATA_BLOCK;
            }
            scanned += 1;
        };

        let mut run_len = 1u32;
        while run_len < max_blocks {
            let next = first_free + u64::from(run_len);
            if next >= total {
                break;
            }
            if self.pending_free.contains(&next) || self.get_ref(dev, next)? != 0 {
                break;
            }
            run_len += 1;
        }

        for i in 0..u64::from(run_len) {
            let blk = first_free + i;
            let leaf_idx = blk / LEAF_FANOUT as u64;
            let slot = (blk % LEAF_FANOUT as u64) as usize;
            let leaf = self.ensure_dirty_leaf(dev, leaf_idx)?;
            leaf[slot] = 1;
            self.used_blocks += 1;
            self.allocated_in_tx.insert(blk);
        }

        let next_hint = first_free + u64::from(run_len);
        self.alloc_hint = if next_hint >= total {
            FIRST_DATA_BLOCK
        } else {
            next_hint
        };

        Ok((first_free, run_len))
    }

    /// Increments the refcount of an already-allocated block (`rc >= 1`).
    pub fn inc_ref<D: BlockDevice>(&mut self, dev: &D, block: u64) -> Result<u16, Error> {
        if !is_valid_block_ptr(block, self.alloc.total_blocks) {
            return Err(Error::Corrupt);
        }
        let leaf_idx = block / LEAF_FANOUT as u64;
        let slot = (block % LEAF_FANOUT as u64) as usize;
        let leaf = self.ensure_dirty_leaf(dev, leaf_idx)?;
        let cur = leaf[slot];
        if cur == 0 {
            return Err(Error::Corrupt);
        }
        let next = cur.checked_add(1).ok_or(Error::NoSpace)?;
        leaf[slot] = next;
        Ok(next)
    }

    /// Decrements the refcount of an allocated block. If it drops from `1 -> 0` and was present
    /// in the previous committed generation, places it into `pending_free` until post-flush.
    pub fn dec_ref<D: BlockDevice>(&mut self, dev: &D, block: u64) -> Result<u16, Error> {
        if !is_valid_block_ptr(block, self.alloc.total_blocks) {
            return Err(Error::Corrupt);
        }
        let leaf_idx = block / LEAF_FANOUT as u64;
        let slot = (block % LEAF_FANOUT as u64) as usize;
        let leaf = self.ensure_dirty_leaf(dev, leaf_idx)?;
        let cur = leaf[slot];
        if cur == 0 {
            return Err(Error::Corrupt);
        }
        let next = cur - 1;
        leaf[slot] = next;
        if next == 0 {
            self.used_blocks = self.used_blocks.checked_sub(1).ok_or(Error::Corrupt)?;
            if !self.allocated_in_tx.remove(&block) {
                self.pending_free.insert(block);
            }
        }
        Ok(next)
    }

    /// Persists all dirty refcount radix tree nodes via Copy-on-Write without overwriting any
    /// previously committed block. Returns the new refcount root and updated usage statistics.
    pub fn commit<D: BlockDevice>(
        mut self,
        dev: &mut D,
        generation: u64,
    ) -> Result<RefcountCommit, Error> {
        if self.dirty_leaves.is_empty() && self.alloc.root_block != 0 {
            return Ok(RefcountCommit {
                root_block: self.alloc.root_block,
                used_blocks: self.used_blocks,
                alloc_hint: self.alloc_hint,
            });
        }

        let height = self.alloc.height;
        let root_id = (height - 1, 0u64);
        let mut assigned: BTreeMap<(u32, u64), u64> = BTreeMap::new();
        let mut pruned: BTreeSet<(u32, u64)> = BTreeSet::new();
        let mut freed_old: BTreeMap<(u32, u64), u64> = BTreeMap::new();

        // Monotonic fixed-point allocation for CoW refcount nodes (including self-refcounts).
        loop {
            let mut changed = false;
            let mut levels: Vec<BTreeSet<u64>> = vec![BTreeSet::new(); height as usize];
            for &leaf_idx in self.dirty_leaves.keys() {
                let mut idx = leaf_idx;
                for lvl in 0..height {
                    levels[lvl as usize].insert(idx);
                    idx /= INTERNAL_FANOUT as u64;
                }
            }
            levels[(height - 1) as usize].insert(0);

            for lvl in 0..height {
                for &idx in &levels[lvl as usize] {
                    let nid = (lvl, idx);
                    if assigned.contains_key(&nid) {
                        continue;
                    }
                    let is_root = nid == root_id;
                    let is_empty =
                        !is_root && self.node_is_empty(dev, lvl, idx, &assigned, &pruned)?;
                    if is_empty {
                        if !pruned.contains(&nid) {
                            let old_blk = self.committed_node_block(dev, lvl, idx)?;
                            if old_blk != 0 && !freed_old.contains_key(&nid) {
                                freed_old.insert(nid, old_blk);
                                self.dec_ref(dev, old_blk)?;
                            }
                            pruned.insert(nid);
                            changed = true;
                        }
                    } else {
                        pruned.remove(&nid);
                        let old_blk = self.committed_node_block(dev, lvl, idx)?;
                        let new_blk = self.alloc_block(dev)?;
                        if old_blk != 0 && !freed_old.contains_key(&nid) {
                            freed_old.insert(nid, old_blk);
                            self.dec_ref(dev, old_blk)?;
                        }
                        assigned.insert(nid, new_blk);
                        changed = true;
                    }
                }
            }

            if !changed {
                break;
            }
        }

        // Write all newly assigned CoW leaves first.
        for (&(lvl, idx), &new_blk) in &assigned {
            if lvl != 0 {
                continue;
            }
            let base_block = idx * LEAF_FANOUT as u64;
            let encoded = if let Some(leaf) = self.dirty_leaves.get(&idx) {
                encode_refcount_leaf(leaf, base_block, generation)
            } else {
                let zero_leaf = [0u16; LEAF_FANOUT];
                encode_refcount_leaf(&zero_leaf, base_block, generation)
            };
            dev.write_block(new_blk, &encoded)?;
        }

        // Write internal nodes bottom-up up to root.
        for lvl in 1..height {
            let span = RefcountAllocator::span_at_level(lvl);
            for (&(node_lvl, idx), &new_blk) in &assigned {
                if node_lvl != lvl {
                    continue;
                }
                let mut children = self.load_committed_internal_children(dev, lvl, idx)?;
                let child_base = idx * INTERNAL_FANOUT as u64;
                for slot in 0..INTERNAL_FANOUT {
                    let child_nid = (lvl - 1, child_base + slot as u64);
                    if let Some(&c_blk) = assigned.get(&child_nid) {
                        children[slot] = c_blk;
                    } else if pruned.contains(&child_nid) {
                        children[slot] = 0;
                    }
                }
                let encoded =
                    encode_refcount_internal(&children, lvl as u8, idx * span, generation);
                dev.write_block(new_blk, &encoded)?;
            }
        }

        let new_root = *assigned.get(&root_id).ok_or(Error::Corrupt)?;
        Ok(RefcountCommit {
            root_block: new_root,
            used_blocks: self.used_blocks,
            alloc_hint: self.alloc_hint,
        })
    }

    fn ensure_dirty_leaf<D: BlockDevice>(
        &mut self,
        dev: &D,
        leaf_idx: u64,
    ) -> Result<&mut Box<[u16; LEAF_FANOUT]>, Error> {
        if !self.dirty_leaves.contains_key(&leaf_idx) {
            let leaf = if let Some(clean) = self.clean_leaves.remove(&leaf_idx) {
                clean
            } else {
                let disk_blk = self.committed_leaf_block(dev, leaf_idx)?;
                if disk_blk == 0 {
                    Box::new([0u16; LEAF_FANOUT])
                } else {
                    read_refcount_leaf(dev, disk_blk, leaf_idx * LEAF_FANOUT as u64)?
                }
            };
            self.dirty_leaves.insert(leaf_idx, leaf);
        }
        Ok(self
            .dirty_leaves
            .get_mut(&leaf_idx)
            .expect("dirty leaf just inserted"))
    }

    fn committed_leaf_block<D: BlockDevice>(
        &mut self,
        dev: &D,
        leaf_idx: u64,
    ) -> Result<u64, Error> {
        if let Some(&blk) = self.committed_leaf_blks.get(&leaf_idx) {
            return Ok(blk);
        }
        let blk = self.committed_node_block(dev, 0, leaf_idx)?;
        self.committed_leaf_blks.insert(leaf_idx, blk);
        Ok(blk)
    }

    fn committed_node_block<D: BlockDevice>(
        &mut self,
        dev: &D,
        target_level: u32,
        target_index: u64,
    ) -> Result<u64, Error> {
        if self.alloc.root_block == 0 {
            return Ok(0);
        }
        let height = self.alloc.height;
        if target_level >= height {
            return Err(Error::Corrupt);
        }
        if target_level == height - 1 {
            return Ok(if target_index == 0 {
                self.alloc.root_block
            } else {
                0
            });
        }

        // Compute path of indices from root down to target_level.
        let mut path_indices = Vec::with_capacity((height - target_level) as usize);
        let mut idx = target_index;
        for _ in target_level..height {
            path_indices.push(idx);
            idx /= INTERNAL_FANOUT as u64;
        }
        path_indices.reverse(); // [root_idx(0), ..., target_index]

        let mut cur_blk = self.alloc.root_block;
        for step in 0..(path_indices.len() - 1) {
            let cur_level = height - 1 - step as u32;
            let cur_idx = path_indices[step];
            let child_idx = path_indices[step + 1];
            let slot = (child_idx % INTERNAL_FANOUT as u64) as usize;

            let children =
                self.load_committed_internal_by_block(dev, cur_level, cur_idx, cur_blk)?;
            let next_blk = children[slot];
            if next_blk == 0 {
                return Ok(0);
            }
            cur_blk = next_blk;
        }
        Ok(cur_blk)
    }

    fn load_committed_internal_by_block<D: BlockDevice>(
        &mut self,
        dev: &D,
        level: u32,
        index: u64,
        disk_blk: u64,
    ) -> Result<&[u64; INTERNAL_FANOUT], Error> {
        let key = (level, index);
        if !self.committed_internals.contains_key(&key) {
            let expected_base = index * RefcountAllocator::span_at_level(level);
            let children = read_refcount_internal(
                dev,
                disk_blk,
                level as u8,
                expected_base,
                self.alloc.total_blocks,
            )?;
            self.committed_internals.insert(key, (disk_blk, children));
        }
        Ok(&self
            .committed_internals
            .get(&key)
            .expect("internal just inserted")
            .1)
    }

    fn load_committed_internal_children<D: BlockDevice>(
        &mut self,
        dev: &D,
        level: u32,
        index: u64,
    ) -> Result<Box<[u64; INTERNAL_FANOUT]>, Error> {
        let disk_blk = self.committed_node_block(dev, level, index)?;
        if disk_blk == 0 {
            return Ok(Box::new([0u64; INTERNAL_FANOUT]));
        }
        let arr = self.load_committed_internal_by_block(dev, level, index, disk_blk)?;
        Ok(Box::new(*arr))
    }

    fn node_is_empty<D: BlockDevice>(
        &mut self,
        dev: &D,
        level: u32,
        index: u64,
        assigned: &BTreeMap<(u32, u64), u64>,
        pruned: &BTreeSet<(u32, u64)>,
    ) -> Result<bool, Error> {
        if level == 0 {
            if let Some(leaf) = self.dirty_leaves.get(&index) {
                return Ok(leaf.iter().all(|&rc| rc == 0));
            }
            if let Some(leaf) = self.clean_leaves.get(&index) {
                return Ok(leaf.iter().all(|&rc| rc == 0));
            }
            let disk_blk = self.committed_leaf_block(dev, index)?;
            if disk_blk == 0 {
                return Ok(true);
            }
            let leaf = read_refcount_leaf(dev, disk_blk, index * LEAF_FANOUT as u64)?;
            let empty = leaf.iter().all(|&rc| rc == 0);
            self.clean_leaves.insert(index, leaf);
            return Ok(empty);
        }

        let children = self.load_committed_internal_children(dev, level, index)?;
        let child_base = index * INTERNAL_FANOUT as u64;
        for slot in 0..INTERNAL_FANOUT {
            let child_nid = (level - 1, child_base + slot as u64);
            if assigned.contains_key(&child_nid) {
                return Ok(false);
            }
            if !pruned.contains(&child_nid) && children[slot] != 0 {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// Verifies the root block of the refcount tree during `mount`.
pub fn verify_refcount_root<D: BlockDevice>(
    dev: &D,
    root_block: u64,
    height: u32,
    total_blocks: u64,
) -> Result<(), Error> {
    if height == 0 {
        return Err(Error::Corrupt);
    }
    if height == 1 {
        let _ = read_refcount_leaf(dev, root_block, 0)?;
    } else {
        let _ = read_refcount_internal(dev, root_block, (height - 1) as u8, 0, total_blocks)?;
    }
    Ok(())
}

/// Fully traverses and verifies every reachable refcount tree block for `fsck`.
/// Returns `(stored_nonzero_refcounts, refcount_tree_blocks)`.
pub fn collect_and_verify_refcounts<D: BlockDevice>(
    dev: &D,
    root_block: u64,
    height: u32,
    total_blocks: u64,
) -> Result<(BTreeMap<u64, u16>, BTreeSet<u64>), Error> {
    if height == 0 || !is_valid_block_ptr(root_block, total_blocks) {
        return Err(Error::Corrupt);
    }
    let mut stored = BTreeMap::new();
    let mut tree_blocks = BTreeSet::new();
    let mut stack = vec![(root_block, height - 1, 0u64)];

    while let Some((blk, level, index)) = stack.pop() {
        if !tree_blocks.insert(blk) {
            return Err(Error::Corrupt);
        }
        let base_block = index.saturating_mul(RefcountAllocator::span_at_level(level));
        if level == 0 {
            let leaf = read_refcount_leaf(dev, blk, base_block)?;
            for (slot, &rc) in leaf.iter().enumerate() {
                if rc == 0 {
                    continue;
                }
                let phys = base_block.checked_add(slot as u64).ok_or(Error::Corrupt)?;
                if !is_valid_block_ptr(phys, total_blocks) {
                    return Err(Error::Corrupt);
                }
                stored.insert(phys, rc);
            }
        } else {
            let children = read_refcount_internal(dev, blk, level as u8, base_block, total_blocks)?;
            let child_base = index.saturating_mul(INTERNAL_FANOUT as u64);
            for (slot, &child_blk) in children.iter().enumerate() {
                if child_blk != 0 {
                    stack.push((child_blk, level - 1, child_base + slot as u64));
                }
            }
        }
    }

    Ok((stored, tree_blocks))
}

fn encode_refcount_leaf(
    entries: &[u16; LEAF_FANOUT],
    base_block: u64,
    generation: u64,
) -> [u8; BLOCK_SIZE] {
    let mut buf = [0u8; BLOCK_SIZE];
    buf[0..4].copy_from_slice(&REFCOUNT_MAGIC);
    buf[4] = NODE_KIND_LEAF;
    buf[5] = 0;
    buf[8..16].copy_from_slice(&generation.to_le_bytes());
    buf[16..24].copy_from_slice(&base_block.to_le_bytes());

    let mut off = HEADER_SIZE;
    for &rc in entries {
        buf[off..off + 2].copy_from_slice(&rc.to_le_bytes());
        off += 2;
    }
    let checksum = crc32c(&buf[..CRC_OFFSET]);
    buf[CRC_OFFSET..BLOCK_SIZE].copy_from_slice(&checksum.to_le_bytes());
    buf
}

fn encode_refcount_internal(
    children: &[u64; INTERNAL_FANOUT],
    level: u8,
    base_block: u64,
    generation: u64,
) -> [u8; BLOCK_SIZE] {
    let mut buf = [0u8; BLOCK_SIZE];
    buf[0..4].copy_from_slice(&REFCOUNT_MAGIC);
    buf[4] = NODE_KIND_INTERNAL;
    buf[5] = level;
    buf[8..16].copy_from_slice(&generation.to_le_bytes());
    buf[16..24].copy_from_slice(&base_block.to_le_bytes());

    let mut off = HEADER_SIZE;
    for &child in children {
        buf[off..off + 8].copy_from_slice(&child.to_le_bytes());
        off += 8;
    }
    let checksum = crc32c(&buf[..CRC_OFFSET]);
    buf[CRC_OFFSET..BLOCK_SIZE].copy_from_slice(&checksum.to_le_bytes());
    buf
}

fn verify_refcount_header(
    buf: &[u8; BLOCK_SIZE],
    expected_kind: u8,
    expected_level: u8,
    expected_base: u64,
) -> Result<(), Error> {
    let stored_crc = u32::from_le_bytes([
        buf[CRC_OFFSET],
        buf[CRC_OFFSET + 1],
        buf[CRC_OFFSET + 2],
        buf[CRC_OFFSET + 3],
    ]);
    if crc32c(&buf[..CRC_OFFSET]) != stored_crc {
        return Err(Error::Checksum);
    }
    if buf[0..4] != REFCOUNT_MAGIC || buf[4] != expected_kind || buf[5] != expected_level {
        return Err(Error::Corrupt);
    }
    let base_block = read_u64_le(buf, 16);
    if base_block != expected_base {
        return Err(Error::Corrupt);
    }
    Ok(())
}

fn read_refcount_leaf<D: BlockDevice>(
    dev: &D,
    blk: u64,
    expected_base: u64,
) -> Result<Box<[u16; LEAF_FANOUT]>, Error> {
    let mut buf = [0u8; BLOCK_SIZE];
    dev.read_block(blk, &mut buf)?;
    verify_refcount_header(&buf, NODE_KIND_LEAF, 0, expected_base)?;

    let mut entries = Box::new([0u16; LEAF_FANOUT]);
    let mut off = HEADER_SIZE;
    for slot in entries.iter_mut() {
        *slot = read_u16_le(&buf, off);
        off += 2;
    }
    Ok(entries)
}

fn read_refcount_internal<D: BlockDevice>(
    dev: &D,
    blk: u64,
    expected_level: u8,
    expected_base: u64,
    total_blocks: u64,
) -> Result<Box<[u64; INTERNAL_FANOUT]>, Error> {
    let mut buf = [0u8; BLOCK_SIZE];
    dev.read_block(blk, &mut buf)?;
    verify_refcount_header(&buf, NODE_KIND_INTERNAL, expected_level, expected_base)?;

    let mut children = Box::new([0u64; INTERNAL_FANOUT]);
    let mut off = HEADER_SIZE;
    for slot in children.iter_mut() {
        let child = read_u64_le(&buf, off);
        if child != 0 && !is_valid_block_ptr(child, total_blocks) {
            return Err(Error::Corrupt);
        }
        *slot = child;
        off += 8;
    }
    Ok(children)
}
