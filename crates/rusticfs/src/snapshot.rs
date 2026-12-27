// SPDX-License-Identifier: Apache-2.0
//! Copy-on-Write checksummed snapshot table and O(changed nodes) tree diffing.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::block::{BLOCK_SIZE, BlockDevice};
use crate::btree::{
    self, FileKind, InodeRecord, TAG_DIRENT, TAG_EXTENT, TAG_INODE, decode_child_ino, dirent_range,
    inode_key, parse_dirent_key, parse_extent_key, parse_inode_key,
};
use crate::checksum::crc32c;
use crate::error::Error;
use crate::format::{ROOT_INO, is_valid_block_ptr, read_u16_le, read_u32_le, read_u64_le};
use crate::refcount::RefcountTx;
use crate::tree_diff::diff_trees;

const SNAP_MAGIC: [u8; 4] = *b"RFSN";
const SNAP_VERSION: u32 = 1;
const HEADER_SIZE: usize = 24;
const CRC_OFFSET: usize = BLOCK_SIZE - 4;
const MAX_PAYLOAD: usize = CRC_OFFSET - HEADER_SIZE;
const MAX_SNAP_NAME_LEN: usize = 255;

/// Public metadata describing an immutable CoW snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotInfo {
    pub id: u64,
    pub name: String,
    pub root_tree_block: u64,
    pub generation: u64,
    pub created_tick: u64,
}

/// Classification of a change reported by [`crate::RusticFs::snapshot_diff`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum DiffKind {
    Added = 1,
    Removed = 2,
    Modified = 3,
}

/// Path- and inode-level entry describing a difference between two filesystem trees.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DiffEntry {
    pub path: String,
    pub ino: u64,
    pub kind: DiffKind,
    pub file_kind: FileKind,
}

/// Validates a snapshot name (non-empty, `<= 255` UTF-8 bytes, no `/` or NUL).
pub fn validate_snapshot_name(name: &str) -> Result<(), Error> {
    if name.is_empty()
        || name.len() > MAX_SNAP_NAME_LEN
        || name.contains('/')
        || name.contains('\0')
    {
        return Err(Error::InvalidName);
    }
    Ok(())
}

/// Reads and CRC32C-verifies the chained snapshot table starting at `head_block`.
/// Returns `(snapshots, table_blocks)`.
pub fn read_snapshot_table<D: BlockDevice>(
    dev: &D,
    head_block: u64,
    total_blocks: u64,
) -> Result<(Vec<SnapshotInfo>, Vec<u64>), Error> {
    let mut snapshots = Vec::new();
    let mut blocks = Vec::new();
    let mut visited = BTreeSet::new();
    let mut seen_names = BTreeSet::new();
    let mut seen_ids = BTreeSet::new();

    let mut cur = head_block;
    while cur != 0 {
        if !is_valid_block_ptr(cur, total_blocks) || !visited.insert(cur) {
            return Err(Error::Corrupt);
        }
        blocks.push(cur);

        let mut buf = [0u8; BLOCK_SIZE];
        dev.read_block(cur, &mut buf)?;
        let stored_crc = read_u32_le(&buf, CRC_OFFSET);
        if crc32c(&buf[..CRC_OFFSET]) != stored_crc {
            return Err(Error::Checksum);
        }
        if buf[0..4] != SNAP_MAGIC || read_u32_le(&buf, 4) != SNAP_VERSION {
            return Err(Error::Corrupt);
        }

        let count = read_u32_le(&buf, 8) as usize;
        let next_block = read_u64_le(&buf, 16);
        let mut off = HEADER_SIZE;
        for _ in 0..count {
            if off + 34 > CRC_OFFSET {
                return Err(Error::Corrupt);
            }
            let id = read_u64_le(&buf, off);
            let root_tree_block = read_u64_le(&buf, off + 8);
            let generation = read_u64_le(&buf, off + 16);
            let created_tick = read_u64_le(&buf, off + 24);
            let name_len = usize::from(read_u16_le(&buf, off + 32));
            off += 34;
            if name_len == 0 || name_len > MAX_SNAP_NAME_LEN || off + name_len > CRC_OFFSET {
                return Err(Error::Corrupt);
            }
            let name = core::str::from_utf8(&buf[off..off + name_len])
                .map_err(|_| Error::Corrupt)?
                .to_string();
            off += name_len;

            if validate_snapshot_name(&name).is_err()
                || !is_valid_block_ptr(root_tree_block, total_blocks)
                || !seen_names.insert(name.clone())
                || !seen_ids.insert(id)
            {
                return Err(Error::Corrupt);
            }

            snapshots.push(SnapshotInfo {
                id,
                name,
                root_tree_block,
                generation,
                created_tick,
            });
        }

        cur = next_block;
    }

    Ok((snapshots, blocks))
}

/// Writes `snapshots` as a fresh Copy-on-Write chained snapshot table, releasing any blocks
/// in `old_head` (if present) via `tx.dec_ref`. Returns the new head block number.
pub fn write_snapshot_table<D: BlockDevice>(
    dev: &mut D,
    tx: &mut RefcountTx,
    snapshots: &[SnapshotInfo],
    old_head: Option<u64>,
) -> Result<u64, Error> {
    let mut seen_names = BTreeSet::new();
    let mut seen_ids = BTreeSet::new();
    for snap in snapshots {
        validate_snapshot_name(&snap.name)?;
        if !seen_names.insert(snap.name.as_str()) {
            return Err(Error::SnapshotExists);
        }
        if !seen_ids.insert(snap.id) {
            return Err(Error::Corrupt);
        }
    }

    // Partition snapshots into 4 KiB pages (always writing at least one page even if empty).
    let mut pages: Vec<&[SnapshotInfo]> = Vec::new();
    let mut start = 0usize;
    while start < snapshots.len() {
        let mut used = 0usize;
        let mut end = start;
        while end < snapshots.len() {
            let entry_len = 34 + snapshots[end].name.len();
            if end > start && used + entry_len > MAX_PAYLOAD {
                break;
            }
            used += entry_len;
            end += 1;
        }
        pages.push(&snapshots[start..end]);
        start = end;
    }
    if pages.is_empty() {
        pages.push(&[]);
    }

    // Write pages back-to-front so each block knows its exact `next_block` pointer.
    let mut next_blk = 0u64;
    for page in pages.iter().rev() {
        let blk = tx.alloc_block(dev)?;
        let encoded = encode_snapshot_page(page, next_blk)?;
        dev.write_block(blk, &encoded)?;
        next_blk = blk;
    }
    let new_head = next_blk;

    if let Some(old_blk) = old_head {
        let (_, old_blocks) = read_snapshot_table(dev, old_blk, tx.total_blocks())?;
        for blk in old_blocks {
            tx.dec_ref(dev, blk)?;
        }
    }

    Ok(new_head)
}

fn encode_snapshot_page(
    entries: &[SnapshotInfo],
    next_block: u64,
) -> Result<[u8; BLOCK_SIZE], Error> {
    let mut buf = [0u8; BLOCK_SIZE];
    buf[0..4].copy_from_slice(&SNAP_MAGIC);
    buf[4..8].copy_from_slice(&SNAP_VERSION.to_le_bytes());
    let count = u32::try_from(entries.len()).map_err(|_| Error::Corrupt)?;
    buf[8..12].copy_from_slice(&count.to_le_bytes());
    buf[16..24].copy_from_slice(&next_block.to_le_bytes());

    let mut off = HEADER_SIZE;
    for snap in entries {
        let name_bytes = snap.name.as_bytes();
        let name_len = u16::try_from(name_bytes.len()).map_err(|_| Error::InvalidName)?;
        if off + 34 + name_bytes.len() > CRC_OFFSET {
            return Err(Error::Corrupt);
        }
        buf[off..off + 8].copy_from_slice(&snap.id.to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&snap.root_tree_block.to_le_bytes());
        buf[off + 16..off + 24].copy_from_slice(&snap.generation.to_le_bytes());
        buf[off + 24..off + 32].copy_from_slice(&snap.created_tick.to_le_bytes());
        buf[off + 32..off + 34].copy_from_slice(&name_len.to_le_bytes());
        off += 34;
        buf[off..off + name_bytes.len()].copy_from_slice(name_bytes);
        off += name_bytes.len();
    }

    let checksum = crc32c(&buf[..CRC_OFFSET]);
    buf[CRC_OFFSET..BLOCK_SIZE].copy_from_slice(&checksum.to_le_bytes());
    Ok(buf)
}

/// Turns inode numbers of one tree into paths, remembering what it has already read.
pub(crate) struct PathResolver {
    root_blk: u64,
    total_blocks: u64,
    inode_cache: BTreeMap<u64, InodeRecord>,
    /// `parent_ino -> (child_ino -> name)` populated lazily for visited parents only.
    dir_names: BTreeMap<u64, BTreeMap<u64, String>>,
    path_cache: BTreeMap<u64, String>,
}

impl PathResolver {
    pub(crate) fn new(root_blk: u64, total_blocks: u64) -> Self {
        Self {
            root_blk,
            total_blocks,
            inode_cache: BTreeMap::new(),
            dir_names: BTreeMap::new(),
            path_cache: BTreeMap::new(),
        }
    }

    fn get_inode<D: BlockDevice>(
        &mut self,
        dev: &D,
        ino: u64,
    ) -> Result<Option<InodeRecord>, Error> {
        if let Some(&rec) = self.inode_cache.get(&ino) {
            return Ok(Some(rec));
        }
        let key = inode_key(ino);
        let Some(raw) = btree::get(dev, self.root_blk, self.total_blocks, &key)? else {
            return Ok(None);
        };
        let rec = InodeRecord::decode(&raw)?;
        self.inode_cache.insert(ino, rec);
        Ok(Some(rec))
    }

    fn name_in_parent<D: BlockDevice>(
        &mut self,
        dev: &D,
        parent_ino: u64,
        child_ino: u64,
    ) -> Result<Option<String>, Error> {
        if !self.dir_names.contains_key(&parent_ino) {
            let (start, end) = dirent_range(parent_ino);
            let entries = btree::range_scan(dev, self.root_blk, self.total_blocks, &start, &end)?;
            let mut map = BTreeMap::new();
            for (k, v) in entries {
                let (_, name) = parse_dirent_key(&k)?;
                let cino = decode_child_ino(&v)?;
                map.insert(cino, name.to_string());
            }
            self.dir_names.insert(parent_ino, map);
        }
        Ok(self
            .dir_names
            .get(&parent_ino)
            .and_then(|m| m.get(&child_ino).cloned()))
    }

    pub(crate) fn resolve_path<D: BlockDevice>(
        &mut self,
        dev: &D,
        ino: u64,
    ) -> Result<String, Error> {
        if ino == ROOT_INO {
            return Ok(String::from("/"));
        }
        if let Some(cached) = self.path_cache.get(&ino) {
            return Ok(cached.clone());
        }

        // Walk upward iteratively with a cycle guard.
        let mut chain = Vec::new();
        let mut cur = ino;
        let mut seen = BTreeSet::new();
        while cur != ROOT_INO {
            if let Some(cached) = self.path_cache.get(&cur) {
                chain.push((cur, cached.clone()));
                break;
            }
            if !seen.insert(cur) {
                return Err(Error::Corrupt);
            }
            let rec = self.get_inode(dev, cur)?.ok_or(Error::Corrupt)?;
            let name = self
                .name_in_parent(dev, rec.parent_ino, cur)?
                .ok_or(Error::Corrupt)?;
            chain.push((cur, name));
            cur = rec.parent_ino;
        }

        let mut path = if let Some((id, base)) = chain.last()
            && self.path_cache.contains_key(id)
        {
            let p = base.clone();
            chain.pop();
            p
        } else {
            String::from("/")
        };

        for (id, seg) in chain.into_iter().rev() {
            path = join_child_path(&path, &seg);
            self.path_cache.insert(id, path.clone());
        }
        Ok(path)
    }
}

pub(crate) fn join_child_path(parent: &str, name: &str) -> String {
    if parent == "/" {
        format!("/{name}")
    } else {
        format!("{parent}/{name}")
    }
}

/// Computes path- and inode-level differences between two CoW B+Tree roots, skipping all
/// identical subtrees (`block_a == block_b`) in O(changed nodes).
pub fn compute_snapshot_diff<D: BlockDevice>(
    dev: &D,
    root_a: u64,
    root_b: u64,
    total_blocks: u64,
) -> Result<Vec<DiffEntry>, Error> {
    if root_a == root_b {
        return Ok(Vec::new());
    }

    let raw_diffs = diff_trees(dev, root_a, root_b, total_blocks)?;
    let mut resolver_a = PathResolver::new(root_a, total_blocks);
    let mut resolver_b = PathResolver::new(root_b, total_blocks);

    let mut dirent_removed: Vec<(u64, String, u64)> = Vec::new();
    let mut dirent_added: Vec<(u64, String, u64)> = Vec::new();
    let mut dirent_replaced: Vec<(u64, String, u64, u64)> = Vec::new();
    let mut modified_inodes: BTreeSet<u64> = BTreeSet::new();

    for diff in raw_diffs {
        let Some(&tag) = diff.key.first() else {
            return Err(Error::Corrupt);
        };
        match tag {
            TAG_INODE => {
                let ino = parse_inode_key(&diff.key)?;
                if diff.old_val.is_some() && diff.new_val.is_some() {
                    modified_inodes.insert(ino);
                }
            }
            TAG_DIRENT => {
                let (parent_ino, name) = parse_dirent_key(&diff.key)?;
                let name = name.to_string();
                match (diff.old_val, diff.new_val) {
                    (Some(old_v), None) => {
                        dirent_removed.push((parent_ino, name, decode_child_ino(&old_v)?));
                    }
                    (None, Some(new_v)) => {
                        dirent_added.push((parent_ino, name, decode_child_ino(&new_v)?));
                    }
                    (Some(old_v), Some(new_v)) => {
                        let old_ino = decode_child_ino(&old_v)?;
                        let new_ino = decode_child_ino(&new_v)?;
                        if old_ino != new_ino {
                            dirent_replaced.push((parent_ino, name, old_ino, new_ino));
                        }
                    }
                    (None, None) => {}
                }
            }
            TAG_EXTENT => {
                let (ino, _) = parse_extent_key(&diff.key)?;
                modified_inodes.insert(ino);
            }
            _ => return Err(Error::Corrupt),
        }
    }

    let mut out: Vec<DiffEntry> = Vec::new();
    let mut handled_in_b: BTreeSet<u64> = BTreeSet::new();

    for (parent_ino, name, old_ino) in dirent_removed {
        let parent_path = resolver_a.resolve_path(dev, parent_ino)?;
        let old_rec = resolver_a.get_inode(dev, old_ino)?.ok_or(Error::Corrupt)?;
        out.push(DiffEntry {
            path: join_child_path(&parent_path, &name),
            ino: old_ino,
            kind: DiffKind::Removed,
            file_kind: old_rec.kind,
        });
    }

    for (parent_ino, name, new_ino) in dirent_added {
        let parent_path = resolver_b.resolve_path(dev, parent_ino)?;
        let new_rec = resolver_b.get_inode(dev, new_ino)?.ok_or(Error::Corrupt)?;
        handled_in_b.insert(new_ino);
        out.push(DiffEntry {
            path: join_child_path(&parent_path, &name),
            ino: new_ino,
            kind: DiffKind::Added,
            file_kind: new_rec.kind,
        });
    }

    for (parent_ino, name, old_ino, new_ino) in dirent_replaced {
        let parent_path_a = resolver_a.resolve_path(dev, parent_ino)?;
        let parent_path_b = resolver_b.resolve_path(dev, parent_ino)?;
        let old_rec = resolver_a.get_inode(dev, old_ino)?.ok_or(Error::Corrupt)?;
        let new_rec = resolver_b.get_inode(dev, new_ino)?.ok_or(Error::Corrupt)?;
        handled_in_b.insert(new_ino);

        if parent_path_a == parent_path_b && old_rec.kind == new_rec.kind {
            out.push(DiffEntry {
                path: join_child_path(&parent_path_b, &name),
                ino: new_ino,
                kind: DiffKind::Modified,
                file_kind: new_rec.kind,
            });
        } else {
            out.push(DiffEntry {
                path: join_child_path(&parent_path_a, &name),
                ino: old_ino,
                kind: DiffKind::Removed,
                file_kind: old_rec.kind,
            });
            out.push(DiffEntry {
                path: join_child_path(&parent_path_b, &name),
                ino: new_ino,
                kind: DiffKind::Added,
                file_kind: new_rec.kind,
            });
        }
    }

    for ino in modified_inodes {
        if ino == ROOT_INO || handled_in_b.contains(&ino) {
            continue;
        }
        let Some(_rec_a) = resolver_a.get_inode(dev, ino)? else {
            continue;
        };
        let Some(rec_b) = resolver_b.get_inode(dev, ino)? else {
            continue;
        };
        if rec_b.kind == FileKind::Directory {
            continue;
        }
        let path_b = resolver_b.resolve_path(dev, ino)?;
        out.push(DiffEntry {
            path: path_b,
            ino,
            kind: DiffKind::Modified,
            file_kind: rec_b.kind,
        });
    }

    out.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| (a.kind as u8).cmp(&(b.kind as u8)))
            .then_with(|| a.ino.cmp(&b.ino))
    });
    out.dedup();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::MemoryBlockDevice;
    use crate::refcount::RefcountAllocator;

    fn snap(id: u64, name: &str) -> SnapshotInfo {
        SnapshotInfo {
            id,
            name: name.to_string(),
            root_tree_block: 10,
            generation: 1,
            created_tick: 1,
        }
    }

    #[test]
    fn write_snapshot_table_rejects_duplicate_names_and_ids() {
        let mut dev = MemoryBlockDevice::new(64);
        let alloc = RefcountAllocator::new_empty(64);

        let mut tx = alloc.begin_tx();
        let dup_name = [snap(1, "~1.base.2"), snap(2, "~1.base.2")];
        assert_eq!(
            write_snapshot_table(&mut dev, &mut tx, &dup_name, None),
            Err(Error::SnapshotExists)
        );

        let mut tx = alloc.begin_tx();
        let dup_id = [snap(1, "a"), snap(1, "b")];
        assert_eq!(
            write_snapshot_table(&mut dev, &mut tx, &dup_id, None),
            Err(Error::Corrupt)
        );
    }
}
