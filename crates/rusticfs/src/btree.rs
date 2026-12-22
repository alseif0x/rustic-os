// SPDX-License-Identifier: Apache-2.0
//! Copy-on-Write checksummed B+Tree for unified inode, directory entry, and data extent storage.

use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::block::{BLOCK_SIZE, BlockDevice};
use crate::checksum::crc32c;
use crate::error::Error;
use crate::format::{is_valid_block_ptr, read_u16_le, read_u32_le, read_u64_be, read_u64_le};
use crate::refcount::RefcountTx;

const BTREE_MAGIC: [u8; 4] = *b"RFBT";
const NODE_KIND_LEAF: u8 = 1;
const NODE_KIND_INTERNAL: u8 = 2;
const HEADER_SIZE: usize = 24;
const CRC_OFFSET: usize = BLOCK_SIZE - 4;
const MAX_PAYLOAD: usize = CRC_OFFSET - HEADER_SIZE; // 4068 bytes
const MIN_UNDERFLOW_BYTES: usize = MAX_PAYLOAD / 4; // 1017 bytes

/// Owned key-value pair stored in a B+Tree leaf.
pub type KeyValue = (Vec<u8>, Vec<u8>);

/// Key prefix tag for inode records: `[1, ino BE]`.
pub const TAG_INODE: u8 = 1;
/// Key prefix tag for directory entry records: `[2, parent_ino BE, name UTF-8 bytes...]`.
pub const TAG_DIRENT: u8 = 2;
/// Key prefix tag for file data extent records: `[3, ino BE, file_block BE]`.
pub const TAG_EXTENT: u8 = 3;

/// File object type persisted in inode records and exposed in public metadata.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum FileKind {
    File = 1,
    Directory = 2,
}

impl FileKind {
    pub(crate) fn from_byte(b: u8) -> Result<Self, Error> {
        match b {
            1 => Ok(Self::File),
            2 => Ok(Self::Directory),
            _ => Err(Error::Corrupt),
        }
    }
}

/// On-disk inode record stored under key `(TAG_INODE, ino)`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct InodeRecord {
    pub ino: u64,
    pub parent_ino: u64,
    pub kind: FileKind,
    pub size: u64,
    pub blocks: u64,
    pub mode: u32,
    pub links: u32,
    pub generation: u64,
    pub created_tick: u64,
    pub modified_tick: u64,
}

impl InodeRecord {
    pub const ENCODED_LEN: usize = 65;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.extend_from_slice(&self.ino.to_le_bytes());
        out.extend_from_slice(&self.parent_ino.to_le_bytes());
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(&self.blocks.to_le_bytes());
        out.extend_from_slice(&self.mode.to_le_bytes());
        out.extend_from_slice(&self.links.to_le_bytes());
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.extend_from_slice(&self.created_tick.to_le_bytes());
        out.extend_from_slice(&self.modified_tick.to_le_bytes());
        out.push(self.kind as u8);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(Error::Corrupt);
        }
        Ok(Self {
            ino: read_u64_le(bytes, 0),
            parent_ino: read_u64_le(bytes, 8),
            size: read_u64_le(bytes, 16),
            blocks: read_u64_le(bytes, 24),
            mode: read_u32_le(bytes, 32),
            links: read_u32_le(bytes, 36),
            generation: read_u64_le(bytes, 40),
            created_tick: read_u64_le(bytes, 48),
            modified_tick: read_u64_le(bytes, 56),
            kind: FileKind::from_byte(bytes[64])?,
        })
    }
}

/// On-disk data extent record stored under key `(TAG_EXTENT, ino, file_block)`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ExtentRecord {
    pub phys_block: u64,
    pub block_len: u32,
    pub data_crc32c: u32,
}

impl ExtentRecord {
    pub const ENCODED_LEN: usize = 16;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::ENCODED_LEN);
        out.extend_from_slice(&self.phys_block.to_le_bytes());
        out.extend_from_slice(&self.block_len.to_le_bytes());
        out.extend_from_slice(&self.data_crc32c.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != Self::ENCODED_LEN {
            return Err(Error::Corrupt);
        }
        let phys_block = read_u64_le(bytes, 0);
        let block_len = read_u32_le(bytes, 8);
        let data_crc32c = read_u32_le(bytes, 12);
        if block_len == 0 {
            return Err(Error::Corrupt);
        }
        Ok(Self {
            phys_block,
            block_len,
            data_crc32c,
        })
    }
}

/// Builds an ordered B+Tree key for an inode record.
pub fn inode_key(ino: u64) -> Vec<u8> {
    let mut k = Vec::with_capacity(9);
    k.push(TAG_INODE);
    k.extend_from_slice(&ino.to_be_bytes());
    k
}

/// Parses an inode key back into its `ino`.
pub fn parse_inode_key(key: &[u8]) -> Result<u64, Error> {
    if key.len() != 9 || key[0] != TAG_INODE {
        return Err(Error::Corrupt);
    }
    Ok(read_u64_be(key, 1))
}

/// Builds an ordered B+Tree key for a directory entry `(parent_ino, name)`.
pub fn dirent_key(parent_ino: u64, name: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(9 + name.len());
    k.push(TAG_DIRENT);
    k.extend_from_slice(&parent_ino.to_be_bytes());
    k.extend_from_slice(name.as_bytes());
    k
}

/// Returns the inclusive start key and exclusive end key for all dirents in `parent_ino`.
pub fn dirent_range(parent_ino: u64) -> (Vec<u8>, Vec<u8>) {
    let mut start = Vec::with_capacity(9);
    start.push(TAG_DIRENT);
    start.extend_from_slice(&parent_ino.to_be_bytes());

    let end = if let Some(next_ino) = parent_ino.checked_add(1) {
        let mut e = Vec::with_capacity(9);
        e.push(TAG_DIRENT);
        e.extend_from_slice(&next_ino.to_be_bytes());
        e
    } else {
        vec![TAG_DIRENT + 1]
    };
    (start, end)
}

/// Parses a directory entry key into `(parent_ino, name)`.
pub fn parse_dirent_key(key: &[u8]) -> Result<(u64, &str), Error> {
    if key.len() < 10 || key[0] != TAG_DIRENT {
        return Err(Error::Corrupt);
    }
    let parent_ino = read_u64_be(key, 1);
    let name = core::str::from_utf8(&key[9..]).map_err(|_| Error::Corrupt)?;
    Ok((parent_ino, name))
}

/// Builds an ordered B+Tree key for a file data extent `(ino, file_block)`.
pub fn extent_key(ino: u64, file_block: u64) -> Vec<u8> {
    let mut k = Vec::with_capacity(17);
    k.push(TAG_EXTENT);
    k.extend_from_slice(&ino.to_be_bytes());
    k.extend_from_slice(&file_block.to_be_bytes());
    k
}

/// Returns the inclusive start key and exclusive end key for all extents of `ino`.
pub fn extent_range(ino: u64) -> (Vec<u8>, Vec<u8>) {
    let mut start = Vec::with_capacity(17);
    start.push(TAG_EXTENT);
    start.extend_from_slice(&ino.to_be_bytes());
    start.extend_from_slice(&0u64.to_be_bytes());

    let end = if let Some(next_ino) = ino.checked_add(1) {
        let mut e = Vec::with_capacity(17);
        e.push(TAG_EXTENT);
        e.extend_from_slice(&next_ino.to_be_bytes());
        e.extend_from_slice(&0u64.to_be_bytes());
        e
    } else {
        vec![TAG_EXTENT + 1]
    };
    (start, end)
}

/// Parses an extent key into `(ino, file_block)`.
pub fn parse_extent_key(key: &[u8]) -> Result<(u64, u64), Error> {
    if key.len() != 17 || key[0] != TAG_EXTENT {
        return Err(Error::Corrupt);
    }
    Ok((read_u64_be(key, 1), read_u64_be(key, 9)))
}

/// Encodes a directory entry child inode value (`u64` LE).
pub fn encode_child_ino(ino: u64) -> Vec<u8> {
    ino.to_le_bytes().to_vec()
}

/// Decodes a directory entry child inode value (`u64` LE).
pub fn decode_child_ino(bytes: &[u8]) -> Result<u64, Error> {
    if bytes.len() != 8 {
        return Err(Error::Corrupt);
    }
    Ok(read_u64_le(bytes, 0))
}

/// Decoded in-memory representation of a 4 KiB CoW B+Tree node.
#[derive(Clone, Debug)]
pub(crate) enum Node {
    Leaf {
        entries: Vec<(Vec<u8>, Vec<u8>)>,
    },
    Internal {
        level: u8,
        keys: Vec<Vec<u8>>,
        children: Vec<u64>,
    },
}

impl Node {
    fn level(&self) -> u8 {
        match self {
            Self::Leaf { .. } => 0,
            Self::Internal { level, .. } => *level,
        }
    }

    fn payload_bytes(&self) -> usize {
        match self {
            Self::Leaf { entries } => leaf_payload_bytes(entries),
            Self::Internal { keys, children, .. } => internal_payload_bytes(keys, children),
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::Leaf { entries } => entries.is_empty(),
            Self::Internal { keys, .. } => keys.is_empty(),
        }
    }

    fn is_underfull(&self) -> bool {
        self.is_empty() || self.payload_bytes() < MIN_UNDERFLOW_BYTES
    }

    fn encode(&self, generation: u64) -> Result<[u8; BLOCK_SIZE], Error> {
        let mut buf = [0u8; BLOCK_SIZE];
        buf[0..4].copy_from_slice(&BTREE_MAGIC);
        buf[8..16].copy_from_slice(&generation.to_le_bytes());

        match self {
            Self::Leaf { entries } => {
                let count = u16::try_from(entries.len()).map_err(|_| Error::Corrupt)?;
                buf[4] = NODE_KIND_LEAF;
                buf[5] = 0;
                buf[6..8].copy_from_slice(&count.to_le_bytes());

                let mut off = HEADER_SIZE;
                for (k, v) in entries {
                    let klen = u16::try_from(k.len()).map_err(|_| Error::Corrupt)?;
                    let vlen = u16::try_from(v.len()).map_err(|_| Error::Corrupt)?;
                    let need = 4 + k.len() + v.len();
                    if off + need > CRC_OFFSET {
                        return Err(Error::Corrupt);
                    }
                    buf[off..off + 2].copy_from_slice(&klen.to_le_bytes());
                    buf[off + 2..off + 4].copy_from_slice(&vlen.to_le_bytes());
                    off += 4;
                    buf[off..off + k.len()].copy_from_slice(k);
                    off += k.len();
                    buf[off..off + v.len()].copy_from_slice(v);
                    off += v.len();
                }
            }
            Self::Internal {
                level,
                keys,
                children,
            } => {
                if *level == 0 || keys.is_empty() || children.len() != keys.len() + 1 {
                    return Err(Error::Corrupt);
                }
                let count = u16::try_from(keys.len()).map_err(|_| Error::Corrupt)?;
                buf[4] = NODE_KIND_INTERNAL;
                buf[5] = *level;
                buf[6..8].copy_from_slice(&count.to_le_bytes());

                let mut off = HEADER_SIZE;
                let children_bytes = children.len() * 8;
                if off + children_bytes > CRC_OFFSET {
                    return Err(Error::Corrupt);
                }
                for &child in children {
                    buf[off..off + 8].copy_from_slice(&child.to_le_bytes());
                    off += 8;
                }
                for k in keys {
                    let klen = u16::try_from(k.len()).map_err(|_| Error::Corrupt)?;
                    if off + 2 + k.len() > CRC_OFFSET {
                        return Err(Error::Corrupt);
                    }
                    buf[off..off + 2].copy_from_slice(&klen.to_le_bytes());
                    off += 2;
                    buf[off..off + k.len()].copy_from_slice(k);
                    off += k.len();
                }
            }
        }

        let checksum = crc32c(&buf[..CRC_OFFSET]);
        buf[CRC_OFFSET..BLOCK_SIZE].copy_from_slice(&checksum.to_le_bytes());
        Ok(buf)
    }

    fn decode(
        buf: &[u8; BLOCK_SIZE],
        expected_level: Option<u8>,
        total_blocks: u64,
    ) -> Result<Self, Error> {
        let stored_crc = read_u32_le(buf, CRC_OFFSET);
        if crc32c(&buf[..CRC_OFFSET]) != stored_crc {
            return Err(Error::Checksum);
        }
        if buf[0..4] != BTREE_MAGIC {
            return Err(Error::Corrupt);
        }
        let kind = buf[4];
        let level = buf[5];
        let count = usize::from(read_u16_le(buf, 6));
        if let Some(exp) = expected_level
            && level != exp
        {
            return Err(Error::Corrupt);
        }

        match kind {
            NODE_KIND_LEAF => {
                if level != 0 {
                    return Err(Error::Corrupt);
                }
                let mut entries: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(count);
                let mut off = HEADER_SIZE;
                for i in 0..count {
                    if off + 4 > CRC_OFFSET {
                        return Err(Error::Corrupt);
                    }
                    let klen = usize::from(read_u16_le(buf, off));
                    let vlen = usize::from(read_u16_le(buf, off + 2));
                    off += 4;
                    if klen == 0 || off + klen + vlen > CRC_OFFSET {
                        return Err(Error::Corrupt);
                    }
                    let key = buf[off..off + klen].to_vec();
                    off += klen;
                    let val = buf[off..off + vlen].to_vec();
                    off += vlen;
                    if i > 0 && entries[i - 1].0.as_slice() >= key.as_slice() {
                        return Err(Error::Corrupt);
                    }
                    entries.push((key, val));
                }
                Ok(Self::Leaf { entries })
            }
            NODE_KIND_INTERNAL => {
                if level == 0 || count == 0 {
                    return Err(Error::Corrupt);
                }
                let child_count = count + 1;
                let mut off = HEADER_SIZE;
                if off + child_count * 8 > CRC_OFFSET {
                    return Err(Error::Corrupt);
                }
                let mut children = Vec::with_capacity(child_count);
                for _ in 0..child_count {
                    let child = read_u64_le(buf, off);
                    if !is_valid_block_ptr(child, total_blocks) {
                        return Err(Error::Corrupt);
                    }
                    children.push(child);
                    off += 8;
                }
                let mut keys: Vec<Vec<u8>> = Vec::with_capacity(count);
                for i in 0..count {
                    if off + 2 > CRC_OFFSET {
                        return Err(Error::Corrupt);
                    }
                    let klen = usize::from(read_u16_le(buf, off));
                    off += 2;
                    if klen == 0 || off + klen > CRC_OFFSET {
                        return Err(Error::Corrupt);
                    }
                    let key = buf[off..off + klen].to_vec();
                    off += klen;
                    if i > 0 && keys[i - 1].as_slice() >= key.as_slice() {
                        return Err(Error::Corrupt);
                    }
                    keys.push(key);
                }
                Ok(Self::Internal {
                    level,
                    keys,
                    children,
                })
            }
            _ => Err(Error::Corrupt),
        }
    }
}

fn leaf_payload_bytes(entries: &[(Vec<u8>, Vec<u8>)]) -> usize {
    entries.iter().map(|(k, v)| 4 + k.len() + v.len()).sum()
}

fn internal_payload_bytes(keys: &[Vec<u8>], children: &[u64]) -> usize {
    children.len() * 8 + keys.iter().map(|k| 2 + k.len()).sum::<usize>()
}

/// Reads and verifies a single B+Tree node from `dev`.
pub(crate) fn read_node<D: BlockDevice>(
    dev: &D,
    blk: u64,
    expected_level: Option<u8>,
    total_blocks: u64,
) -> Result<Node, Error> {
    if !is_valid_block_ptr(blk, total_blocks) {
        return Err(Error::Corrupt);
    }
    let mut buf = [0u8; BLOCK_SIZE];
    dev.read_block(blk, &mut buf)?;
    Node::decode(&buf, expected_level, total_blocks)
}

fn write_new_node<D: BlockDevice>(
    dev: &mut D,
    tx: &mut RefcountTx,
    node: &Node,
    generation: u64,
) -> Result<u64, Error> {
    let encoded = node.encode(generation)?;
    let new_blk = tx.alloc_block(dev)?;
    dev.write_block(new_blk, &encoded)?;
    Ok(new_blk)
}

/// Creates a brand-new empty leaf root block containing `initial_entries` (must be sorted).
pub fn create_initial_root<D: BlockDevice>(
    dev: &mut D,
    tx: &mut RefcountTx,
    initial_entries: Vec<(Vec<u8>, Vec<u8>)>,
    generation: u64,
) -> Result<u64, Error> {
    let node = Node::Leaf {
        entries: initial_entries,
    };
    write_new_node(dev, tx, &node, generation)
}

/// Detaches an existing CoW node at `blk` into an exclusively owned in-memory `Node`.
///
/// Lazy CoW refcount propagation invariant:
/// - If `rc(blk) > 1` (shared with a snapshot), increments the refcount of every direct child
///   pointer (for internal nodes) or every data extent's physical blocks (for leaf nodes)
///   BEFORE decrementing `rc(blk)`.
/// - If `rc(blk) == 1`, decrements `rc(blk)` to `0` (`pending_free` if committed), transferring
///   direct child/extent ownership to the returned in-memory `Node`.
fn cow_detach_node<D: BlockDevice>(
    dev: &D,
    tx: &mut RefcountTx,
    blk: u64,
    expected_level: Option<u8>,
) -> Result<Node, Error> {
    let node = read_node(dev, blk, expected_level, tx.total_blocks())?;
    let rc = tx.get_ref(dev, blk)?;
    if rc == 0 {
        return Err(Error::Corrupt);
    }
    if rc > 1 {
        match &node {
            Node::Internal { children, .. } => {
                for &child in children {
                    tx.inc_ref(dev, child)?;
                }
            }
            Node::Leaf { entries } => {
                for (k, v) in entries {
                    if k.first() == Some(&TAG_EXTENT) {
                        let ext = ExtentRecord::decode(v)?;
                        for i in 0..u64::from(ext.block_len) {
                            tx.inc_ref(dev, ext.phys_block + i)?;
                        }
                    }
                }
            }
        }
    }
    tx.dec_ref(dev, blk)?;
    Ok(node)
}

/// Decrements a tree root's refcount, recursively reclaiming child subtrees and data extents
/// ONLY for nodes whose refcount transitions `1 -> 0`.
pub fn drop_tree<D: BlockDevice>(dev: &D, tx: &mut RefcountTx, root_blk: u64) -> Result<(), Error> {
    let mut stack = vec![root_blk];
    while let Some(blk) = stack.pop() {
        let cur_rc = tx.get_ref(dev, blk)?;
        if cur_rc == 0 {
            return Err(Error::Corrupt);
        }
        if cur_rc == 1 {
            let node = read_node(dev, blk, None, tx.total_blocks())?;
            tx.dec_ref(dev, blk)?;
            match node {
                Node::Internal { children, .. } => {
                    for child in children {
                        stack.push(child);
                    }
                }
                Node::Leaf { entries } => {
                    for (k, v) in entries {
                        if k.first() == Some(&TAG_EXTENT) {
                            let ext = ExtentRecord::decode(&v)?;
                            for i in 0..u64::from(ext.block_len) {
                                tx.dec_ref(dev, ext.phys_block + i)?;
                            }
                        }
                    }
                }
            }
        } else {
            tx.dec_ref(dev, blk)?;
        }
    }
    Ok(())
}

/// Looks up the value associated with exact `key` in the B+Tree rooted at `root_blk`.
pub fn get<D: BlockDevice>(
    dev: &D,
    root_blk: u64,
    total_blocks: u64,
    key: &[u8],
) -> Result<Option<Vec<u8>>, Error> {
    let mut cur_blk = root_blk;
    let mut expected_level = None;
    loop {
        match read_node(dev, cur_blk, expected_level, total_blocks)? {
            Node::Leaf { entries } => {
                return Ok(entries
                    .binary_search_by(|(k, _)| k.as_slice().cmp(key))
                    .ok()
                    .map(|idx| entries[idx].1.clone()));
            }
            Node::Internal {
                level,
                keys,
                children,
            } => {
                let idx = keys.partition_point(|k| k.as_slice() <= key);
                cur_blk = children[idx];
                expected_level = Some(level - 1);
            }
        }
    }
}

/// Returns the entry with the largest key `<= target` that starts with `prefix`, if any.
pub fn get_floor<D: BlockDevice>(
    dev: &D,
    root_blk: u64,
    total_blocks: u64,
    prefix: &[u8],
    target: &[u8],
) -> Result<Option<KeyValue>, Error> {
    if !target.starts_with(prefix) {
        return Ok(None);
    }
    // Walk down to the leaf containing `target`, remembering the path so if all entries in that
    // leaf are `> target` we can step to the immediately preceding leaf in O(height).
    let mut path: Vec<(Vec<u64>, usize, u8)> = Vec::new();
    let mut cur_blk = root_blk;
    let mut expected_level = None;

    let leaf_entries = loop {
        match read_node(dev, cur_blk, expected_level, total_blocks)? {
            Node::Leaf { entries } => break entries,
            Node::Internal {
                level,
                keys,
                children,
            } => {
                let idx = keys.partition_point(|k| k.as_slice() <= target);
                let next_blk = children[idx];
                path.push((children, idx, level));
                cur_blk = next_blk;
                expected_level = Some(level - 1);
            }
        }
    };

    let pos = leaf_entries.partition_point(|(k, _)| k.as_slice() <= target);
    if pos > 0 {
        let (k, v) = &leaf_entries[pos - 1];
        if k.starts_with(prefix) {
            return Ok(Some((k.clone(), v.clone())));
        }
        return Ok(None);
    }

    // All entries in this leaf are `> target`; walk up to find the nearest left sibling subtree
    // and descend its rightmost spine to inspect the immediately preceding key.
    while let Some((children, idx, level)) = path.pop() {
        if idx > 0 {
            let mut blk = children[idx - 1];
            let mut lvl = level - 1;
            loop {
                match read_node(dev, blk, Some(lvl), total_blocks)? {
                    Node::Leaf { entries } => {
                        if let Some((k, v)) = entries.last()
                            && k.starts_with(prefix)
                        {
                            return Ok(Some((k.clone(), v.clone())));
                        }
                        return Ok(None);
                    }
                    Node::Internal {
                        level: next_lvl,
                        children: sub_children,
                        ..
                    } => {
                        blk = *sub_children.last().ok_or(Error::Corrupt)?;
                        lvl = next_lvl - 1;
                    }
                }
            }
        }
    }
    Ok(None)
}

/// Returns the entry with the smallest key `> after_key` that starts with `prefix`, if any.
pub fn get_next_with_prefix<D: BlockDevice>(
    dev: &D,
    root_blk: u64,
    total_blocks: u64,
    prefix: &[u8],
    after_key: &[u8],
) -> Result<Option<KeyValue>, Error> {
    let mut path: Vec<(Vec<u64>, usize, u8)> = Vec::new();
    let mut cur_blk = root_blk;
    let mut expected_level = None;

    let leaf_entries = loop {
        match read_node(dev, cur_blk, expected_level, total_blocks)? {
            Node::Leaf { entries } => break entries,
            Node::Internal {
                level,
                keys,
                children,
            } => {
                let idx = keys.partition_point(|k| k.as_slice() <= after_key);
                let next_blk = children[idx];
                path.push((children, idx, level));
                cur_blk = next_blk;
                expected_level = Some(level - 1);
            }
        }
    };

    let pos = leaf_entries.partition_point(|(k, _)| k.as_slice() <= after_key);
    if pos < leaf_entries.len() {
        let (k, v) = &leaf_entries[pos];
        if k.starts_with(prefix) {
            return Ok(Some((k.clone(), v.clone())));
        }
        return Ok(None);
    }

    while let Some((children, idx, level)) = path.pop() {
        if idx + 1 < children.len() {
            let mut blk = children[idx + 1];
            let mut lvl = level - 1;
            loop {
                match read_node(dev, blk, Some(lvl), total_blocks)? {
                    Node::Leaf { entries } => {
                        if let Some((k, v)) = entries.first()
                            && k.starts_with(prefix)
                        {
                            return Ok(Some((k.clone(), v.clone())));
                        }
                        return Ok(None);
                    }
                    Node::Internal {
                        level: next_lvl,
                        children: sub_children,
                        ..
                    } => {
                        blk = sub_children[0];
                        lvl = next_lvl - 1;
                    }
                }
            }
        }
    }
    Ok(None)
}

/// Collects all entries with keys in `[start_key, end_key_exclusive)` in sorted key order.
pub fn range_scan<D: BlockDevice>(
    dev: &D,
    root_blk: u64,
    total_blocks: u64,
    start_key: &[u8],
    end_key_exclusive: &[u8],
) -> Result<Vec<KeyValue>, Error> {
    let mut out = Vec::new();
    range_scan_rec(
        dev,
        root_blk,
        None,
        total_blocks,
        start_key,
        end_key_exclusive,
        &mut out,
    )?;
    Ok(out)
}

fn range_scan_rec<D: BlockDevice>(
    dev: &D,
    blk: u64,
    expected_level: Option<u8>,
    total_blocks: u64,
    start_key: &[u8],
    end_key: &[u8],
    out: &mut Vec<(Vec<u8>, Vec<u8>)>,
) -> Result<(), Error> {
    match read_node(dev, blk, expected_level, total_blocks)? {
        Node::Leaf { entries } => {
            let start_pos = entries.partition_point(|(k, _)| k.as_slice() < start_key);
            for (k, v) in &entries[start_pos..] {
                if k.as_slice() >= end_key {
                    break;
                }
                out.push((k.clone(), v.clone()));
            }
        }
        Node::Internal {
            level,
            keys,
            children,
        } => {
            let first_child = keys.partition_point(|k| k.as_slice() <= start_key);
            for (idx, &child_blk) in children.iter().enumerate().skip(first_child) {
                if idx > 0 && keys[idx - 1].as_slice() >= end_key {
                    break;
                }
                range_scan_rec(
                    dev,
                    child_blk,
                    Some(level - 1),
                    total_blocks,
                    start_key,
                    end_key,
                    out,
                )?;
            }
        }
    }
    Ok(())
}

/// Returns `true` if any key exists in `[start_key, end_key_exclusive)`.
pub fn range_has_any<D: BlockDevice>(
    dev: &D,
    root_blk: u64,
    total_blocks: u64,
    start_key: &[u8],
    end_key_exclusive: &[u8],
) -> Result<bool, Error> {
    range_has_any_rec(
        dev,
        root_blk,
        None,
        total_blocks,
        start_key,
        end_key_exclusive,
    )
}

fn range_has_any_rec<D: BlockDevice>(
    dev: &D,
    blk: u64,
    expected_level: Option<u8>,
    total_blocks: u64,
    start_key: &[u8],
    end_key: &[u8],
) -> Result<bool, Error> {
    match read_node(dev, blk, expected_level, total_blocks)? {
        Node::Leaf { entries } => {
            let pos = entries.partition_point(|(k, _)| k.as_slice() < start_key);
            Ok(entries
                .get(pos)
                .is_some_and(|(k, _)| k.as_slice() < end_key))
        }
        Node::Internal {
            level,
            keys,
            children,
        } => {
            let first_child = keys.partition_point(|k| k.as_slice() <= start_key);
            for (idx, &child_blk) in children.iter().enumerate().skip(first_child) {
                if idx > 0 && keys[idx - 1].as_slice() >= end_key {
                    break;
                }
                if range_has_any_rec(
                    dev,
                    child_blk,
                    Some(level - 1),
                    total_blocks,
                    start_key,
                    end_key,
                )? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
    }
}

enum InsertOutcome {
    Single(u64),
    Split {
        left: u64,
        sep: Vec<u8>,
        right: u64,
        level: u8,
    },
}

/// Inserts or replaces `(key, value)` via Copy-on-Write, returning `(new_root, old_value)`.
///
/// Caller owns refcount updates for any single inserted/replaced `TAG_EXTENT` value;
/// shared-node cloning (`cow_detach_node`) automatically preserves refcounts for untouched siblings.
pub fn insert<D: BlockDevice>(
    dev: &mut D,
    tx: &mut RefcountTx,
    root_blk: u64,
    generation: u64,
    key: Vec<u8>,
    value: Vec<u8>,
) -> Result<(u64, Option<Vec<u8>>), Error> {
    let (outcome, old_val) = insert_rec(dev, tx, root_blk, None, generation, key, value)?;
    let new_root = match outcome {
        InsertOutcome::Single(blk) => blk,
        InsertOutcome::Split {
            left,
            sep,
            right,
            level,
        } => {
            let next_level = level.checked_add(1).ok_or(Error::Corrupt)?;
            let new_root_node = Node::Internal {
                level: next_level,
                keys: vec![sep],
                children: vec![left, right],
            };
            write_new_node(dev, tx, &new_root_node, generation)?
        }
    };
    Ok((new_root, old_val))
}

fn insert_rec<D: BlockDevice>(
    dev: &mut D,
    tx: &mut RefcountTx,
    blk: u64,
    expected_level: Option<u8>,
    generation: u64,
    key: Vec<u8>,
    value: Vec<u8>,
) -> Result<(InsertOutcome, Option<Vec<u8>>), Error> {
    match cow_detach_node(dev, tx, blk, expected_level)? {
        Node::Leaf { mut entries } => {
            let old_val = match entries.binary_search_by(|(k, _)| k.as_slice().cmp(&key)) {
                Ok(pos) => Some(core::mem::replace(&mut entries[pos].1, value)),
                Err(pos) => {
                    entries.insert(pos, (key, value));
                    None
                }
            };

            if leaf_payload_bytes(&entries) <= MAX_PAYLOAD {
                let new_blk = write_new_node(dev, tx, &Node::Leaf { entries }, generation)?;
                Ok((InsertOutcome::Single(new_blk), old_val))
            } else {
                let split_idx = choose_leaf_split(&entries);
                let right_entries = entries.split_off(split_idx);
                let sep = right_entries[0].0.clone();
                let left_blk = write_new_node(dev, tx, &Node::Leaf { entries }, generation)?;
                let right_blk = write_new_node(
                    dev,
                    tx,
                    &Node::Leaf {
                        entries: right_entries,
                    },
                    generation,
                )?;
                Ok((
                    InsertOutcome::Split {
                        left: left_blk,
                        sep,
                        right: right_blk,
                        level: 0,
                    },
                    old_val,
                ))
            }
        }
        Node::Internal {
            level,
            mut keys,
            mut children,
        } => {
            let idx = keys.partition_point(|k| k.as_slice() <= key.as_slice());
            let (child_outcome, old_val) = insert_rec(
                dev,
                tx,
                children[idx],
                Some(level - 1),
                generation,
                key,
                value,
            )?;
            match child_outcome {
                InsertOutcome::Single(new_child) => {
                    children[idx] = new_child;
                }
                InsertOutcome::Split {
                    left, sep, right, ..
                } => {
                    children[idx] = left;
                    keys.insert(idx, sep);
                    children.insert(idx + 1, right);
                }
            }

            if internal_payload_bytes(&keys, &children) <= MAX_PAYLOAD {
                let new_blk = write_new_node(
                    dev,
                    tx,
                    &Node::Internal {
                        level,
                        keys,
                        children,
                    },
                    generation,
                )?;
                Ok((InsertOutcome::Single(new_blk), old_val))
            } else {
                let mid = choose_internal_split(&keys);
                let right_keys = keys.split_off(mid + 1);
                let promoted = keys.pop().ok_or(Error::Corrupt)?;
                let right_children = children.split_off(mid + 1);
                let left_blk = write_new_node(
                    dev,
                    tx,
                    &Node::Internal {
                        level,
                        keys,
                        children,
                    },
                    generation,
                )?;
                let right_blk = write_new_node(
                    dev,
                    tx,
                    &Node::Internal {
                        level,
                        keys: right_keys,
                        children: right_children,
                    },
                    generation,
                )?;
                Ok((
                    InsertOutcome::Split {
                        left: left_blk,
                        sep: promoted,
                        right: right_blk,
                        level,
                    },
                    old_val,
                ))
            }
        }
    }
}

fn choose_leaf_split(entries: &[(Vec<u8>, Vec<u8>)]) -> usize {
    let half = leaf_payload_bytes(entries) / 2;
    let mut acc = 0usize;
    for (i, (k, v)) in entries.iter().enumerate() {
        acc += 4 + k.len() + v.len();
        if acc >= half && i + 1 < entries.len() {
            return (i + 1).max(1);
        }
    }
    (entries.len() / 2).max(1)
}

fn choose_internal_split(keys: &[Vec<u8>]) -> usize {
    let total: usize = keys.iter().map(|k| 10 + k.len()).sum();
    let half = total / 2;
    let mut acc = 0usize;
    for (i, k) in keys.iter().enumerate() {
        acc += 10 + k.len();
        if i >= 1 && i + 1 < keys.len() && acc >= half {
            return i;
        }
    }
    (keys.len() / 2).clamp(1, keys.len() - 2)
}

/// Removes `key` via Copy-on-Write (rebalancing/merging underfull nodes and collapsing the root
/// when it drops to a single child). Returns `(new_root, removed_value)`.
pub fn remove<D: BlockDevice>(
    dev: &mut D,
    tx: &mut RefcountTx,
    root_blk: u64,
    generation: u64,
    key: &[u8],
) -> Result<(u64, Option<Vec<u8>>), Error> {
    if get(dev, root_blk, tx.total_blocks(), key)?.is_none() {
        return Ok((root_blk, None));
    }

    let (root_node, removed) = remove_rec(dev, tx, root_blk, None, generation, key)?;
    let new_root = match root_node {
        Node::Internal { keys, children, .. } if keys.is_empty() => {
            *children.first().ok_or(Error::Corrupt)?
        }
        Node::Internal {
            level,
            mut keys,
            mut children,
        } if internal_payload_bytes(&keys, &children) > MAX_PAYLOAD => {
            let mid = choose_internal_split(&keys);
            let right_keys = keys.split_off(mid + 1);
            let promoted = keys.pop().ok_or(Error::Corrupt)?;
            let right_children = children.split_off(mid + 1);
            let left_blk = write_new_node(
                dev,
                tx,
                &Node::Internal {
                    level,
                    keys,
                    children,
                },
                generation,
            )?;
            let right_blk = write_new_node(
                dev,
                tx,
                &Node::Internal {
                    level,
                    keys: right_keys,
                    children: right_children,
                },
                generation,
            )?;
            let next_level = level.checked_add(1).ok_or(Error::Corrupt)?;
            write_new_node(
                dev,
                tx,
                &Node::Internal {
                    level: next_level,
                    keys: vec![promoted],
                    children: vec![left_blk, right_blk],
                },
                generation,
            )?
        }
        other => write_new_node(dev, tx, &other, generation)?,
    };
    Ok((new_root, removed))
}

fn remove_rec<D: BlockDevice>(
    dev: &mut D,
    tx: &mut RefcountTx,
    blk: u64,
    expected_level: Option<u8>,
    generation: u64,
    key: &[u8],
) -> Result<(Node, Option<Vec<u8>>), Error> {
    match cow_detach_node(dev, tx, blk, expected_level)? {
        Node::Leaf { mut entries } => {
            let removed = entries
                .binary_search_by(|(k, _)| k.as_slice().cmp(key))
                .ok()
                .map(|pos| entries.remove(pos).1);
            Ok((Node::Leaf { entries }, removed))
        }
        Node::Internal {
            level,
            mut keys,
            mut children,
        } => {
            let idx = keys.partition_point(|k| k.as_slice() <= key);
            let (child_node, removed) =
                remove_rec(dev, tx, children[idx], Some(level - 1), generation, key)?;

            if child_node.payload_bytes() > MAX_PAYLOAD {
                // Rare case: a child internal node grew slightly during a separator rotation.
                match child_node {
                    Node::Internal {
                        level: c_lvl,
                        keys: mut ck,
                        children: mut cc,
                    } => {
                        let mid = choose_internal_split(&ck);
                        let right_keys = ck.split_off(mid + 1);
                        let promoted = ck.pop().ok_or(Error::Corrupt)?;
                        let right_children = cc.split_off(mid + 1);
                        let left_blk = write_new_node(
                            dev,
                            tx,
                            &Node::Internal {
                                level: c_lvl,
                                keys: ck,
                                children: cc,
                            },
                            generation,
                        )?;
                        let right_blk = write_new_node(
                            dev,
                            tx,
                            &Node::Internal {
                                level: c_lvl,
                                keys: right_keys,
                                children: right_children,
                            },
                            generation,
                        )?;
                        children[idx] = left_blk;
                        keys.insert(idx, promoted);
                        children.insert(idx + 1, right_blk);
                    }
                    Node::Leaf { .. } => return Err(Error::Corrupt),
                }
            } else if child_node.is_underfull() {
                rebalance_child(
                    dev,
                    tx,
                    level - 1,
                    generation,
                    &mut keys,
                    &mut children,
                    idx,
                    child_node,
                )?;
            } else {
                children[idx] = write_new_node(dev, tx, &child_node, generation)?;
            }

            Ok((
                Node::Internal {
                    level,
                    keys,
                    children,
                },
                removed,
            ))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn rebalance_child<D: BlockDevice>(
    dev: &mut D,
    tx: &mut RefcountTx,
    child_level: u8,
    generation: u64,
    parent_keys: &mut Vec<Vec<u8>>,
    parent_children: &mut Vec<u64>,
    idx: usize,
    child_node: Node,
) -> Result<(), Error> {
    let has_right = idx + 1 < parent_children.len();
    let (left_idx, sep_idx, is_child_left) = if has_right {
        (idx, idx, true)
    } else {
        (idx - 1, idx - 1, false)
    };
    let sib_idx = if is_child_left { idx + 1 } else { idx - 1 };
    let sib_blk = parent_children[sib_idx];
    let sib_peek = read_node(dev, sib_blk, Some(child_level), tx.total_blocks())?;

    let (left_peek, right_peek) = if is_child_left {
        (&child_node, &sib_peek)
    } else {
        (&sib_peek, &child_node)
    };

    if can_merge_nodes(left_peek, right_peek, &parent_keys[sep_idx]) {
        let sib_owned = cow_detach_node(dev, tx, sib_blk, Some(child_level))?;
        let sep = parent_keys.remove(sep_idx);
        let merged = if is_child_left {
            merge_nodes(child_node, sib_owned, sep)?
        } else {
            merge_nodes(sib_owned, child_node, sep)?
        };
        let merged_blk = write_new_node(dev, tx, &merged, generation)?;
        parent_children[left_idx] = merged_blk;
        parent_children.remove(left_idx + 1);
        return Ok(());
    }

    if can_borrow_from_sibling(&child_node, &sib_peek, &parent_keys[sep_idx], is_child_left) {
        let sib_owned = cow_detach_node(dev, tx, sib_blk, Some(child_level))?;
        let (left_new, right_new, new_sep) = if is_child_left {
            borrow_from_right(child_node, sib_owned, parent_keys[sep_idx].clone())?
        } else {
            borrow_from_left(sib_owned, child_node, parent_keys[sep_idx].clone())?
        };
        let left_blk = write_new_node(dev, tx, &left_new, generation)?;
        let right_blk = write_new_node(dev, tx, &right_new, generation)?;
        parent_children[left_idx] = left_blk;
        parent_children[left_idx + 1] = right_blk;
        parent_keys[sep_idx] = new_sep;
        return Ok(());
    }

    // Sibling cannot merge or safely lend (possible only when child is non-empty).
    parent_children[idx] = write_new_node(dev, tx, &child_node, generation)?;
    Ok(())
}

fn can_merge_nodes(left: &Node, right: &Node, sep: &[u8]) -> bool {
    match (left, right) {
        (Node::Leaf { entries: le }, Node::Leaf { entries: re }) => {
            leaf_payload_bytes(le) + leaf_payload_bytes(re) <= MAX_PAYLOAD
        }
        (
            Node::Internal {
                keys: lk,
                children: lc,
                ..
            },
            Node::Internal {
                keys: rk,
                children: rc,
                ..
            },
        ) => {
            internal_payload_bytes(lk, lc) + internal_payload_bytes(rk, rc) + 2 + sep.len()
                <= MAX_PAYLOAD
        }
        _ => false,
    }
}

fn merge_nodes(left: Node, right: Node, sep: Vec<u8>) -> Result<Node, Error> {
    match (left, right) {
        (Node::Leaf { entries: mut le }, Node::Leaf { entries: re }) => {
            le.extend(re);
            Ok(Node::Leaf { entries: le })
        }
        (
            Node::Internal {
                level,
                keys: mut lk,
                children: mut lc,
            },
            Node::Internal {
                keys: rk,
                children: rc,
                ..
            },
        ) => {
            lk.push(sep);
            lk.extend(rk);
            lc.extend(rc);
            Ok(Node::Internal {
                level,
                keys: lk,
                children: lc,
            })
        }
        _ => Err(Error::Corrupt),
    }
}

fn can_borrow_from_sibling(child: &Node, sib: &Node, sep: &[u8], child_is_left: bool) -> bool {
    match (child, sib) {
        (Node::Leaf { entries: ce }, Node::Leaf { entries: se }) => {
            if se.len() < 2 {
                return false;
            }
            let moved = if child_is_left {
                &se[0]
            } else {
                &se[se.len() - 1]
            };
            leaf_payload_bytes(ce) + 4 + moved.0.len() + moved.1.len() <= MAX_PAYLOAD
        }
        (
            Node::Internal {
                keys: ck,
                children: cc,
                ..
            },
            Node::Internal { keys: sk, .. },
        ) => {
            if sk.len() < 2 {
                return false;
            }
            internal_payload_bytes(ck, cc) + 8 + 2 + sep.len() <= MAX_PAYLOAD
        }
        _ => false,
    }
}

fn borrow_from_right(
    left: Node,
    right: Node,
    sep: Vec<u8>,
) -> Result<(Node, Node, Vec<u8>), Error> {
    match (left, right) {
        (Node::Leaf { entries: mut le }, Node::Leaf { entries: mut re }) => {
            let moved = re.remove(0);
            le.push(moved);
            let new_sep = re[0].0.clone();
            Ok((
                Node::Leaf { entries: le },
                Node::Leaf { entries: re },
                new_sep,
            ))
        }
        (
            Node::Internal {
                level,
                keys: mut lk,
                children: mut lc,
            },
            Node::Internal {
                level: rlevel,
                keys: mut rk,
                children: mut rc,
            },
        ) => {
            let new_sep = rk.remove(0);
            let moved_child = rc.remove(0);
            lk.push(sep);
            lc.push(moved_child);
            Ok((
                Node::Internal {
                    level,
                    keys: lk,
                    children: lc,
                },
                Node::Internal {
                    level: rlevel,
                    keys: rk,
                    children: rc,
                },
                new_sep,
            ))
        }
        _ => Err(Error::Corrupt),
    }
}

fn borrow_from_left(left: Node, right: Node, sep: Vec<u8>) -> Result<(Node, Node, Vec<u8>), Error> {
    match (left, right) {
        (Node::Leaf { entries: mut le }, Node::Leaf { entries: mut re }) => {
            let moved = le.pop().ok_or(Error::Corrupt)?;
            let new_sep = moved.0.clone();
            re.insert(0, moved);
            Ok((
                Node::Leaf { entries: le },
                Node::Leaf { entries: re },
                new_sep,
            ))
        }
        (
            Node::Internal {
                level,
                keys: mut lk,
                children: mut lc,
            },
            Node::Internal {
                level: rlevel,
                keys: mut rk,
                children: mut rc,
            },
        ) => {
            let new_sep = lk.pop().ok_or(Error::Corrupt)?;
            let moved_child = lc.pop().ok_or(Error::Corrupt)?;
            rk.insert(0, sep);
            rc.insert(0, moved_child);
            Ok((
                Node::Internal {
                    level,
                    keys: lk,
                    children: lc,
                },
                Node::Internal {
                    level: rlevel,
                    keys: rk,
                    children: rc,
                },
                new_sep,
            ))
        }
        _ => Err(Error::Corrupt),
    }
}

/// A raw key-level difference between two CoW B+Tree roots.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RawDiff {
    pub key: Vec<u8>,
    pub old_val: Option<Vec<u8>>,
    pub new_val: Option<Vec<u8>>,
}

struct StackEntry {
    blk: u64,
    state: FrameState,
}

enum FrameState {
    Unloaded,
    Internal {
        children: Vec<u64>,
        child_idx: usize,
    },
    Leaf {
        entries: Vec<(Vec<u8>, Vec<u8>)>,
        entry_idx: usize,
    },
}

struct DiffCursor {
    stack: Vec<StackEntry>,
}

impl DiffCursor {
    fn new(root_blk: u64) -> Self {
        Self {
            stack: vec![StackEntry {
                blk: root_blk,
                state: FrameState::Unloaded,
            }],
        }
    }

    fn top_is_unloaded(&self) -> bool {
        matches!(
            self.stack.last(),
            Some(StackEntry {
                state: FrameState::Unloaded,
                ..
            })
        )
    }

    /// Lists `(frame_index, block)` for every frame at whose exact beginning this cursor sits
    /// (ordered from shallowest/largest subtree to deepest).
    fn start_blocks(&self) -> Vec<(usize, u64)> {
        let Some(top) = self.stack.last() else {
            return Vec::new();
        };
        let top_at_start = match &top.state {
            FrameState::Unloaded => true,
            FrameState::Leaf { entry_idx, .. } => *entry_idx == 0,
            FrameState::Internal { .. } => false,
        };
        if !top_at_start {
            return Vec::new();
        }

        let mut rev = Vec::new();
        let mut idx = self.stack.len() - 1;
        rev.push((idx, self.stack[idx].blk));
        while idx > 0 {
            let parent_idx = idx - 1;
            match &self.stack[parent_idx].state {
                FrameState::Internal { child_idx: 0, .. } => {
                    rev.push((parent_idx, self.stack[parent_idx].blk));
                    idx = parent_idx;
                }
                _ => break,
            }
        }
        rev.reverse();
        rev
    }

    fn skip_frame(&mut self, frame_idx: usize) {
        self.stack.truncate(frame_idx);
        self.advance_parent();
    }

    fn advance_parent(&mut self) {
        while let Some(top) = self.stack.last_mut() {
            match &mut top.state {
                FrameState::Internal {
                    children,
                    child_idx,
                } => {
                    if *child_idx + 1 < children.len() {
                        *child_idx += 1;
                        let next_blk = children[*child_idx];
                        self.stack.push(StackEntry {
                            blk: next_blk,
                            state: FrameState::Unloaded,
                        });
                        return;
                    }
                    self.stack.pop();
                }
                _ => {
                    self.stack.pop();
                }
            }
        }
    }

    fn expand_top<D: BlockDevice>(&mut self, dev: &D, total_blocks: u64) -> Result<(), Error> {
        let Some(top_idx) = self.stack.len().checked_sub(1) else {
            return Ok(());
        };
        if !matches!(self.stack[top_idx].state, FrameState::Unloaded) {
            return Ok(());
        }
        let blk = self.stack[top_idx].blk;
        match read_node(dev, blk, None, total_blocks)? {
            Node::Leaf { entries } => {
                if entries.is_empty() {
                    self.skip_frame(top_idx);
                } else {
                    self.stack[top_idx].state = FrameState::Leaf {
                        entries,
                        entry_idx: 0,
                    };
                }
            }
            Node::Internal { children, .. } => {
                let first_child = children[0];
                self.stack[top_idx].state = FrameState::Internal {
                    children,
                    child_idx: 0,
                };
                self.stack.push(StackEntry {
                    blk: first_child,
                    state: FrameState::Unloaded,
                });
            }
        }
        Ok(())
    }

    fn peek_entry(&self) -> Option<(&[u8], &[u8])> {
        match self.stack.last()? {
            StackEntry {
                state: FrameState::Leaf { entries, entry_idx },
                ..
            } => entries
                .get(*entry_idx)
                .map(|(k, v)| (k.as_slice(), v.as_slice())),
            _ => None,
        }
    }

    fn advance_entry(&mut self) {
        let exhausted = match self.stack.last_mut() {
            Some(StackEntry {
                state: FrameState::Leaf { entries, entry_idx },
                ..
            }) => {
                *entry_idx += 1;
                *entry_idx >= entries.len()
            }
            _ => true,
        };
        if exhausted {
            self.stack.pop();
            self.advance_parent();
        }
    }
}

fn find_shared_start(ca: &DiffCursor, cb: &DiffCursor) -> Option<(usize, usize)> {
    let sa = ca.start_blocks();
    if sa.is_empty() {
        return None;
    }
    let sb = cb.start_blocks();
    if sb.is_empty() {
        return None;
    }
    for &(fa, ba) in &sa {
        for &(fb, bb) in &sb {
            if ba == bb {
                return Some((fa, fb));
            }
        }
    }
    None
}

/// Compares two CoW B+Tree roots, skipping any shared identical subtrees (`block_a == block_b`)
/// in O(1) without reading their blocks.
pub fn diff_trees<D: BlockDevice>(
    dev: &D,
    root_a: u64,
    root_b: u64,
    total_blocks: u64,
) -> Result<Vec<RawDiff>, Error> {
    if root_a == root_b {
        return Ok(Vec::new());
    }

    let mut ca = DiffCursor::new(root_a);
    let mut cb = DiffCursor::new(root_b);
    let mut diffs = Vec::new();

    loop {
        if let Some((fa, fb)) = find_shared_start(&ca, &cb) {
            ca.skip_frame(fa);
            cb.skip_frame(fb);
            continue;
        }

        if ca.top_is_unloaded() || cb.top_is_unloaded() {
            if ca.top_is_unloaded() {
                ca.expand_top(dev, total_blocks)?;
            }
            if cb.top_is_unloaded() {
                cb.expand_top(dev, total_blocks)?;
            }
            continue;
        }

        match (ca.peek_entry(), cb.peek_entry()) {
            (None, None) => break,
            (Some((ka, va)), None) => {
                diffs.push(RawDiff {
                    key: ka.to_vec(),
                    old_val: Some(va.to_vec()),
                    new_val: None,
                });
                ca.advance_entry();
            }
            (None, Some((kb, vb))) => {
                diffs.push(RawDiff {
                    key: kb.to_vec(),
                    old_val: None,
                    new_val: Some(vb.to_vec()),
                });
                cb.advance_entry();
            }
            (Some((ka, va)), Some((kb, vb))) => match ka.cmp(kb) {
                Ordering::Less => {
                    diffs.push(RawDiff {
                        key: ka.to_vec(),
                        old_val: Some(va.to_vec()),
                        new_val: None,
                    });
                    ca.advance_entry();
                }
                Ordering::Greater => {
                    diffs.push(RawDiff {
                        key: kb.to_vec(),
                        old_val: None,
                        new_val: Some(vb.to_vec()),
                    });
                    cb.advance_entry();
                }
                Ordering::Equal => {
                    if va != vb {
                        diffs.push(RawDiff {
                            key: ka.to_vec(),
                            old_val: Some(va.to_vec()),
                            new_val: Some(vb.to_vec()),
                        });
                    }
                    ca.advance_entry();
                    cb.advance_entry();
                }
            },
        }
    }

    Ok(diffs)
}

/// Validates a B+Tree node's structure, key bounds, and returns its decoded node for `fsck`.
pub(crate) fn verify_node_bounds<D: BlockDevice>(
    dev: &D,
    blk: u64,
    expected_level: Option<u8>,
    min_key: Option<&[u8]>,
    max_key_exclusive: Option<&[u8]>,
    total_blocks: u64,
) -> Result<Node, Error> {
    let node = read_node(dev, blk, expected_level, total_blocks)?;
    match &node {
        Node::Leaf { entries } => {
            for (k, _) in entries {
                if let Some(min) = min_key
                    && k.as_slice() < min
                {
                    return Err(Error::Corrupt);
                }
                if let Some(max) = max_key_exclusive
                    && k.as_slice() >= max
                {
                    return Err(Error::Corrupt);
                }
            }
        }
        Node::Internal { keys, .. } => {
            for k in keys {
                if let Some(min) = min_key
                    && k.as_slice() < min
                {
                    return Err(Error::Corrupt);
                }
                if let Some(max) = max_key_exclusive
                    && k.as_slice() >= max
                {
                    return Err(Error::Corrupt);
                }
            }
        }
    }
    Ok(node)
}

/// Helper to return a node's level during `fsck`.
pub(crate) fn node_level(node: &Node) -> u8 {
    node.level()
}
