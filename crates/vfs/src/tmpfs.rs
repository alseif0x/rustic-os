// SPDX-License-Identifier: Apache-2.0
//! Pure in-memory `TmpFs` backend with strict byte-quota enforcement.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_rusticfs::{DirEntry, FileKind, FsStats, Stat};

use crate::backend::VfsBackend;
use crate::error::VfsError;
use crate::path::{is_within_prefix, normalize_path, split_parent_name};

const TMPFS_BLOCK_SIZE: u64 = 4096;

#[derive(Clone, Debug)]
struct DirNode {
    ino: u64,
    created_tick: u64,
    modified_tick: u64,
    generation: u64,
    entries: BTreeMap<String, Node>,
}

#[derive(Clone, Debug)]
struct FileNode {
    ino: u64,
    created_tick: u64,
    modified_tick: u64,
    generation: u64,
    data: Vec<u8>,
}

#[derive(Clone, Debug)]
enum Node {
    Dir(DirNode),
    File(FileNode),
}

impl Node {
    fn to_stat(&self) -> Stat {
        match self {
            Self::Dir(dir) => Stat {
                ino: dir.ino,
                kind: FileKind::Directory,
                size: 0,
                blocks: 0,
                mode: 0o755,
                links: 2,
                generation: dir.generation,
                created_tick: dir.created_tick,
                modified_tick: dir.modified_tick,
            },
            Self::File(file) => {
                let size = file.data.len() as u64;
                Stat {
                    ino: file.ino,
                    kind: FileKind::File,
                    size,
                    blocks: size.div_ceil(TMPFS_BLOCK_SIZE),
                    mode: 0o644,
                    links: 1,
                    generation: file.generation,
                    created_tick: file.created_tick,
                    modified_tick: file.modified_tick,
                }
            }
        }
    }
}

/// Quota-bounded in-memory filesystem implementing [`VfsBackend`].
#[derive(Clone, Debug)]
pub struct TmpFs {
    root: DirNode,
    next_ino: u64,
    generation: u64,
    used_bytes: usize,
    max_bytes: usize,
}

impl TmpFs {
    /// Creates an empty `TmpFs` whose total stored file bytes may not exceed `max_bytes`.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            root: DirNode {
                ino: 1,
                created_tick: 0,
                modified_tick: 0,
                generation: 1,
                entries: BTreeMap::new(),
            },
            next_ino: 2,
            generation: 1,
            used_bytes: 0,
            max_bytes,
        }
    }

    /// Total file payload bytes currently allocated inside this `TmpFs`.
    pub const fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    /// Configured maximum file payload byte quota for this `TmpFs`.
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    fn alloc_ino(&mut self) -> u64 {
        let ino = self.next_ino;
        self.next_ino += 1;
        ino
    }

    fn bump_generation(&mut self) -> u64 {
        self.generation += 1;
        self.generation
    }

    fn lookup_node<'a>(&'a self, path: &str) -> Result<&'a Node, VfsError> {
        let norm = normalize_path(path)?;
        if norm == "/" {
            // Root is handled directly by callers needing a `DirNode` or root `Stat`.
            return Err(VfsError::IsDirectory);
        }
        let mut current = &self.root;
        let parts: Vec<&str> = norm[1..].split('/').collect();
        for (idx, part) in parts.iter().enumerate() {
            let child = current.entries.get(*part).ok_or(VfsError::NotFound)?;
            if idx + 1 == parts.len() {
                return Ok(child);
            }
            match child {
                Node::Dir(dir) => current = dir,
                Node::File(_) => return Err(VfsError::NotDirectory),
            }
        }
        Err(VfsError::NotFound)
    }

    fn lookup_dir(&self, path: &str) -> Result<&DirNode, VfsError> {
        let norm = normalize_path(path)?;
        if norm == "/" {
            return Ok(&self.root);
        }
        let mut current = &self.root;
        for part in norm[1..].split('/') {
            let child = current.entries.get(part).ok_or(VfsError::NotFound)?;
            match child {
                Node::Dir(dir) => current = dir,
                Node::File(_) => return Err(VfsError::NotDirectory),
            }
        }
        Ok(current)
    }

    fn lookup_dir_mut(&mut self, path: &str) -> Result<&mut DirNode, VfsError> {
        let norm = normalize_path(path)?;
        if norm == "/" {
            return Ok(&mut self.root);
        }
        let mut current = &mut self.root;
        for part in norm[1..].split('/') {
            let child = current.entries.get_mut(part).ok_or(VfsError::NotFound)?;
            match child {
                Node::Dir(dir) => current = dir,
                Node::File(_) => return Err(VfsError::NotDirectory),
            }
        }
        Ok(current)
    }

    fn lookup_file_mut(&mut self, path: &str) -> Result<&mut FileNode, VfsError> {
        let norm = normalize_path(path)?;
        if norm == "/" {
            return Err(VfsError::IsDirectory);
        }
        let (parent, name) = split_parent_name(&norm)?;
        let dir = self.lookup_dir_mut(parent)?;
        match dir.entries.get_mut(name) {
            Some(Node::File(file)) => Ok(file),
            Some(Node::Dir(_)) => Err(VfsError::IsDirectory),
            None => Err(VfsError::NotFound),
        }
    }

    fn check_quota_increase(&self, delta: usize) -> Result<(), VfsError> {
        if self
            .used_bytes
            .checked_add(delta)
            .is_none_or(|total| total > self.max_bytes)
        {
            return Err(VfsError::QuotaExceeded);
        }
        Ok(())
    }
}

impl VfsBackend for TmpFs {
    fn stat(&self, path: &str) -> Result<Stat, VfsError> {
        let norm = normalize_path(path)?;
        if norm == "/" {
            return Ok(Stat {
                ino: self.root.ino,
                kind: FileKind::Directory,
                size: 0,
                blocks: 0,
                mode: 0o755,
                links: 2,
                generation: self.root.generation,
                created_tick: self.root.created_tick,
                modified_tick: self.root.modified_tick,
            });
        }
        Ok(self.lookup_node(&norm)?.to_stat())
    }

    fn readdir(&self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
        let dir = self.lookup_dir(path)?;
        let mut entries = Vec::with_capacity(dir.entries.len());
        for (name, node) in &dir.entries {
            let s = node.to_stat();
            entries.push(DirEntry {
                name: name.clone(),
                ino: s.ino,
                kind: s.kind,
                size: s.size,
            });
        }
        Ok(entries)
    }

    fn mkdir(&mut self, path: &str, tick: u64) -> Result<Stat, VfsError> {
        let norm = normalize_path(path)?;
        if norm == "/" {
            return Err(VfsError::AlreadyExists);
        }
        let (parent, name) = split_parent_name(&norm)?;
        if self.lookup_dir(parent)?.entries.contains_key(name) {
            return Err(VfsError::AlreadyExists);
        }
        let ino = self.alloc_ino();
        let gen_id = self.bump_generation();
        let dir = self.lookup_dir_mut(parent)?;
        let node = Node::Dir(DirNode {
            ino,
            created_tick: tick,
            modified_tick: tick,
            generation: gen_id,
            entries: BTreeMap::new(),
        });
        let stat = node.to_stat();
        dir.entries.insert(String::from(name), node);
        dir.modified_tick = tick;
        dir.generation = gen_id;
        Ok(stat)
    }

    fn create_file(&mut self, path: &str, tick: u64) -> Result<Stat, VfsError> {
        let norm = normalize_path(path)?;
        if norm == "/" {
            return Err(VfsError::IsDirectory);
        }
        let (parent, name) = split_parent_name(&norm)?;
        if self.lookup_dir(parent)?.entries.contains_key(name) {
            return Err(VfsError::AlreadyExists);
        }
        let ino = self.alloc_ino();
        let gen_id = self.bump_generation();
        let dir = self.lookup_dir_mut(parent)?;
        let node = Node::File(FileNode {
            ino,
            created_tick: tick,
            modified_tick: tick,
            generation: gen_id,
            data: Vec::new(),
        });
        let stat = node.to_stat();
        dir.entries.insert(String::from(name), node);
        dir.modified_tick = tick;
        dir.generation = gen_id;
        Ok(stat)
    }

    fn read_at(&self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize, VfsError> {
        let norm = normalize_path(path)?;
        let Node::File(file) = self.lookup_node(&norm)? else {
            return Err(VfsError::IsDirectory);
        };
        let Ok(off) = usize::try_from(offset) else {
            return Ok(0);
        };
        if off >= file.data.len() || out.is_empty() {
            return Ok(0);
        }
        let avail = file.data.len() - off;
        let to_copy = avail.min(out.len());
        out[..to_copy].copy_from_slice(&file.data[off..off + to_copy]);
        Ok(to_copy)
    }

    fn write_at(
        &mut self,
        path: &str,
        offset: u64,
        data: &[u8],
        tick: u64,
    ) -> Result<usize, VfsError> {
        let off = usize::try_from(offset).map_err(|_| VfsError::QuotaExceeded)?;
        let end = off.checked_add(data.len()).ok_or(VfsError::QuotaExceeded)?;

        let old_len = {
            let file = self.lookup_file_mut(path)?;
            file.data.len()
        };
        let delta = end.saturating_sub(old_len);
        self.check_quota_increase(delta)?;

        let gen_id = self.bump_generation();
        let file = self.lookup_file_mut(path)?;
        if end > file.data.len() {
            file.data.resize(end, 0);
        }
        file.data[off..end].copy_from_slice(data);
        file.modified_tick = tick;
        file.generation = gen_id;
        self.used_bytes += delta;
        Ok(data.len())
    }

    fn truncate(&mut self, path: &str, new_size: u64, tick: u64) -> Result<(), VfsError> {
        let target = usize::try_from(new_size).map_err(|_| VfsError::QuotaExceeded)?;
        let old_len = {
            let file = self.lookup_file_mut(path)?;
            file.data.len()
        };
        if target > old_len {
            let delta = target - old_len;
            self.check_quota_increase(delta)?;
            let gen_id = self.bump_generation();
            let file = self.lookup_file_mut(path)?;
            file.data.resize(target, 0);
            file.modified_tick = tick;
            file.generation = gen_id;
            self.used_bytes += delta;
        } else if target < old_len {
            let freed = old_len - target;
            let gen_id = self.bump_generation();
            let file = self.lookup_file_mut(path)?;
            file.data.truncate(target);
            file.modified_tick = tick;
            file.generation = gen_id;
            self.used_bytes -= freed;
        }
        Ok(())
    }

    fn unlink(&mut self, path: &str, tick: u64) -> Result<(), VfsError> {
        let norm = normalize_path(path)?;
        if norm == "/" {
            return Err(VfsError::IsDirectory);
        }
        let (parent, name) = split_parent_name(&norm)?;
        match self.lookup_dir(parent)?.entries.get(name) {
            Some(Node::File(_)) => {}
            Some(Node::Dir(_)) => return Err(VfsError::IsDirectory),
            None => return Err(VfsError::NotFound),
        }
        let gen_id = self.bump_generation();
        let dir = self.lookup_dir_mut(parent)?;
        let freed = match dir.entries.remove(name) {
            Some(Node::File(removed)) => removed.data.len(),
            _ => 0,
        };
        dir.modified_tick = tick;
        dir.generation = gen_id;
        self.used_bytes -= freed;
        Ok(())
    }

    fn rmdir(&mut self, path: &str, tick: u64) -> Result<(), VfsError> {
        let norm = normalize_path(path)?;
        if norm == "/" {
            return Err(VfsError::InvalidArg);
        }
        let (parent, name) = split_parent_name(&norm)?;
        match self.lookup_dir(parent)?.entries.get(name) {
            Some(Node::Dir(sub)) => {
                if !sub.entries.is_empty() {
                    return Err(VfsError::NotEmpty);
                }
            }
            Some(Node::File(_)) => return Err(VfsError::NotDirectory),
            None => return Err(VfsError::NotFound),
        }
        let gen_id = self.bump_generation();
        let dir = self.lookup_dir_mut(parent)?;
        dir.entries.remove(name);
        dir.modified_tick = tick;
        dir.generation = gen_id;
        Ok(())
    }

    fn rename(&mut self, old_path: &str, new_path: &str, tick: u64) -> Result<(), VfsError> {
        let old_norm = normalize_path(old_path)?;
        let new_norm = normalize_path(new_path)?;
        if old_norm == "/" || new_norm == "/" {
            return Err(VfsError::InvalidArg);
        }
        let src_is_dir = match self.lookup_node(&old_norm)? {
            Node::Dir(_) => true,
            Node::File(_) => false,
        };
        if old_norm == new_norm {
            return Ok(());
        }
        if src_is_dir && is_within_prefix(&new_norm, &old_norm) {
            return Err(VfsError::InvalidArg);
        }

        let (old_parent, old_name) = split_parent_name(&old_norm)?;
        let (new_parent, new_name) = split_parent_name(&new_norm)?;

        // Validate destination parent and any existing destination entry before mutating.
        {
            let dst_dir = self.lookup_dir(new_parent)?;
            if let Some(existing) = dst_dir.entries.get(new_name) {
                match (src_is_dir, existing) {
                    (false, Node::Dir(_)) => return Err(VfsError::IsDirectory),
                    (true, Node::File(_)) => return Err(VfsError::NotDirectory),
                    (true, Node::Dir(d)) if !d.entries.is_empty() => {
                        return Err(VfsError::NotEmpty);
                    }
                    _ => {}
                }
            }
        }

        let gen_id = self.bump_generation();
        let moved = {
            let src_dir = self.lookup_dir_mut(old_parent)?;
            src_dir.modified_tick = tick;
            src_dir.generation = gen_id;
            src_dir.entries.remove(old_name).ok_or(VfsError::NotFound)?
        };
        let dst_dir = self.lookup_dir_mut(new_parent)?;
        let freed = match dst_dir.entries.insert(String::from(new_name), moved) {
            Some(Node::File(replaced)) => replaced.data.len(),
            _ => 0,
        };
        dst_dir.modified_tick = tick;
        dst_dir.generation = gen_id;
        self.used_bytes -= freed;
        Ok(())
    }

    fn sync(&mut self) -> Result<(), VfsError> {
        Ok(())
    }

    fn stats(&self) -> FsStats {
        let total_blocks = (self.max_bytes as u64).div_ceil(TMPFS_BLOCK_SIZE);
        let used_blocks = (self.used_bytes as u64).div_ceil(TMPFS_BLOCK_SIZE);
        FsStats {
            block_size: TMPFS_BLOCK_SIZE as u32,
            total_blocks,
            used_blocks,
            free_blocks: total_blocks.saturating_sub(used_blocks),
            generation: self.generation,
            snapshot_count: 0,
        }
    }
}
