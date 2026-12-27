// SPDX-License-Identifier: Apache-2.0
//! `VfsBackend` trait and adapters for `RusticFs` and `Fat32`.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use rustic_fat32::{BLOCK_4K_SIZE, Block4kDevice, Fat32, SectorDevice};
use rustic_rusticfs::{
    BlockDevice, BranchId, BranchInfo, BranchUsage, Change, DiffEntry, DirEntry, FileKind, FsStats,
    MergeOutcome, RusticFs, SnapshotInfo, Stat, TreePath, TreeRef,
};

use crate::error::VfsError;

/// Unified storage backend contract implemented by `RusticFs`, `Fat32`, and `TmpFs`.
///
/// All paths passed into a backend are already canonical mount-relative paths starting with `/`.
pub trait VfsBackend {
    fn stat(&self, path: &str) -> Result<Stat, VfsError>;
    fn readdir(&self, path: &str) -> Result<Vec<DirEntry>, VfsError>;
    fn mkdir(&mut self, path: &str, tick: u64) -> Result<Stat, VfsError>;
    fn create_file(&mut self, path: &str, tick: u64) -> Result<Stat, VfsError>;
    fn read_at(&self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize, VfsError>;
    fn write_at(
        &mut self,
        path: &str,
        offset: u64,
        data: &[u8],
        tick: u64,
    ) -> Result<usize, VfsError>;
    fn truncate(&mut self, path: &str, new_size: u64, tick: u64) -> Result<(), VfsError>;
    fn unlink(&mut self, path: &str, tick: u64) -> Result<(), VfsError>;
    fn rmdir(&mut self, path: &str, tick: u64) -> Result<(), VfsError>;
    fn rename(&mut self, old_path: &str, new_path: &str, tick: u64) -> Result<(), VfsError>;
    fn sync(&mut self) -> Result<(), VfsError>;
    fn stats(&self) -> FsStats;

    /// Creates an O(1) Copy-on-Write snapshot (CoW backends only).
    fn snapshot_create(&mut self, _name: &str, _tick: u64) -> Result<SnapshotInfo, VfsError> {
        Err(VfsError::Unsupported)
    }

    /// Lists all snapshots on this backend (CoW backends only).
    fn snapshot_list(&self) -> Result<Vec<SnapshotInfo>, VfsError> {
        Err(VfsError::Unsupported)
    }

    /// Rolls back the active tree to snapshot `name` (CoW backends only).
    fn snapshot_rollback(&mut self, _name: &str, _tick: u64) -> Result<(), VfsError> {
        Err(VfsError::Unsupported)
    }

    /// Deletes snapshot `name` and reclaims unshared blocks (CoW backends only).
    fn snapshot_delete(&mut self, _name: &str) -> Result<(), VfsError> {
        Err(VfsError::Unsupported)
    }

    /// Computes a structural diff between two snapshots (`None` = active live tree).
    fn snapshot_diff(
        &self,
        _from_snap: Option<&str>,
        _to_snap: Option<&str>,
    ) -> Result<Vec<DiffEntry>, VfsError> {
        Err(VfsError::Unsupported)
    }

    /// Exports raw ciphertext container bytes for encrypted vault backends.
    fn export_encrypted_image(&mut self) -> Result<Option<Vec<u8>>, VfsError> {
        Ok(None)
    }

    /// Returns metadata for `path` without following a final symbolic link.
    fn lstat(&self, path: &str) -> Result<Stat, VfsError> {
        self.stat(path)
    }

    /// Creates a symbolic link at `link_path` pointing to `target`.
    fn symlink(&mut self, _link_path: &str, _target: &str, _tick: u64) -> Result<Stat, VfsError> {
        Err(VfsError::Unsupported)
    }

    /// Reads the raw UTF-8 target string stored in the symbolic link at `path`.
    fn readlink(&self, _path: &str) -> Result<String, VfsError> {
        Err(VfsError::Unsupported)
    }

    /// Creates a hard link at `new_path` referencing the existing non-directory at `existing_path`.
    fn hardlink(
        &mut self,
        _existing_path: &str,
        _new_path: &str,
        _tick: u64,
    ) -> Result<Stat, VfsError> {
        Err(VfsError::Unsupported)
    }

    /// Scans free blocks and issues coalesced TRIM/DISCARD commands, returning blocks trimmed.
    fn trim(&mut self) -> Result<u64, VfsError> {
        Err(VfsError::Unsupported)
    }

    // ---- Tree-aware path operations (`TreeRef::Live`, `Branch`, `BranchBase`) ----

    fn stat_in(&self, tree: TreeRef, path: &str) -> Result<Stat, VfsError> {
        match tree {
            TreeRef::Live => self.stat(path),
            _ => Err(VfsError::Unsupported),
        }
    }

    fn lstat_in(&self, tree: TreeRef, path: &str) -> Result<Stat, VfsError> {
        match tree {
            TreeRef::Live => self.lstat(path),
            _ => Err(VfsError::Unsupported),
        }
    }

    fn readdir_in(&self, tree: TreeRef, path: &str) -> Result<Vec<DirEntry>, VfsError> {
        match tree {
            TreeRef::Live => self.readdir(path),
            _ => Err(VfsError::Unsupported),
        }
    }

    fn mkdir_in(&mut self, tree: TreeRef, path: &str, tick: u64) -> Result<Stat, VfsError> {
        match tree {
            TreeRef::Live => self.mkdir(path, tick),
            _ => Err(VfsError::Unsupported),
        }
    }

    fn create_file_in(&mut self, tree: TreeRef, path: &str, tick: u64) -> Result<Stat, VfsError> {
        match tree {
            TreeRef::Live => self.create_file(path, tick),
            _ => Err(VfsError::Unsupported),
        }
    }

    fn read_at_in(
        &self,
        tree: TreeRef,
        path: &str,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, VfsError> {
        match tree {
            TreeRef::Live => self.read_at(path, offset, out),
            _ => Err(VfsError::Unsupported),
        }
    }

    fn write_at_in(
        &mut self,
        tree: TreeRef,
        path: &str,
        offset: u64,
        data: &[u8],
        tick: u64,
    ) -> Result<usize, VfsError> {
        match tree {
            TreeRef::Live => self.write_at(path, offset, data, tick),
            _ => Err(VfsError::Unsupported),
        }
    }

    fn truncate_in(
        &mut self,
        tree: TreeRef,
        path: &str,
        new_size: u64,
        tick: u64,
    ) -> Result<(), VfsError> {
        match tree {
            TreeRef::Live => self.truncate(path, new_size, tick),
            _ => Err(VfsError::Unsupported),
        }
    }

    fn unlink_in(&mut self, tree: TreeRef, path: &str, tick: u64) -> Result<(), VfsError> {
        match tree {
            TreeRef::Live => self.unlink(path, tick),
            _ => Err(VfsError::Unsupported),
        }
    }

    fn rmdir_in(&mut self, tree: TreeRef, path: &str, tick: u64) -> Result<(), VfsError> {
        match tree {
            TreeRef::Live => self.rmdir(path, tick),
            _ => Err(VfsError::Unsupported),
        }
    }

    fn rename_in(
        &mut self,
        tree: TreeRef,
        old_path: &str,
        new_path: &str,
        tick: u64,
    ) -> Result<(), VfsError> {
        match tree {
            TreeRef::Live => self.rename(old_path, new_path, tick),
            _ => Err(VfsError::Unsupported),
        }
    }

    fn symlink_in(
        &mut self,
        tree: TreeRef,
        link_path: &str,
        target: &str,
        tick: u64,
    ) -> Result<Stat, VfsError> {
        match tree {
            TreeRef::Live => self.symlink(link_path, target, tick),
            _ => Err(VfsError::Unsupported),
        }
    }

    fn readlink_in(&self, tree: TreeRef, path: &str) -> Result<String, VfsError> {
        match tree {
            TreeRef::Live => self.readlink(path),
            _ => Err(VfsError::Unsupported),
        }
    }

    fn hardlink_in(
        &mut self,
        tree: TreeRef,
        existing_path: &str,
        new_path: &str,
        tick: u64,
    ) -> Result<Stat, VfsError> {
        match tree {
            TreeRef::Live => self.hardlink(existing_path, new_path, tick),
            _ => Err(VfsError::Unsupported),
        }
    }

    // ---- Writable CoW folder branch lifecycle (RusticFS only) ----

    fn branch_create(&mut self, _scope: &str, _tick: u64) -> Result<BranchInfo, VfsError> {
        Err(VfsError::Unsupported)
    }

    fn branch_ids(&self) -> Result<Vec<BranchId>, VfsError> {
        Err(VfsError::Unsupported)
    }

    fn branch_info(&self, _id: BranchId) -> Result<BranchInfo, VfsError> {
        Err(VfsError::Unsupported)
    }

    fn branch_usage(&self, _id: BranchId) -> Result<BranchUsage, VfsError> {
        Err(VfsError::Unsupported)
    }

    fn branch_changes(&self, _id: BranchId) -> Result<Vec<Change>, VfsError> {
        Err(VfsError::Unsupported)
    }

    fn branch_seal(&mut self, _id: BranchId) -> Result<u64, VfsError> {
        Err(VfsError::Unsupported)
    }

    fn branch_unseal(&mut self, _id: BranchId) -> Result<(), VfsError> {
        Err(VfsError::Unsupported)
    }

    fn branch_merge(
        &mut self,
        _id: BranchId,
        _expected_generation: u64,
        _tick: u64,
    ) -> Result<MergeOutcome, VfsError> {
        Err(VfsError::Unsupported)
    }

    fn branch_refresh(&mut self, _id: BranchId, _tick: u64) -> Result<MergeOutcome, VfsError> {
        Err(VfsError::Unsupported)
    }

    fn branch_undo(&mut self, _id: BranchId, _tick: u64) -> Result<MergeOutcome, VfsError> {
        Err(VfsError::Unsupported)
    }

    fn branch_drop(&mut self, _id: BranchId) -> Result<(), VfsError> {
        Err(VfsError::Unsupported)
    }
}

/// `VfsBackend` adapter wrapping a mounted `RusticFs<D>`.
pub struct RusticFsBackend<D: BlockDevice> {
    inner: RusticFs<D>,
}

impl<D: BlockDevice> fmt::Debug for RusticFsBackend<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RusticFsBackend").finish_non_exhaustive()
    }
}

impl<D: BlockDevice> RusticFsBackend<D> {
    /// Wraps a mounted `RusticFs<D>` as a `VfsBackend`.
    pub const fn new(inner: RusticFs<D>) -> Self {
        Self { inner }
    }

    /// Borrows the underlying `RusticFs<D>`.
    pub const fn inner(&self) -> &RusticFs<D> {
        &self.inner
    }

    /// Mutably borrows the underlying `RusticFs<D>`.
    pub const fn inner_mut(&mut self) -> &mut RusticFs<D> {
        &mut self.inner
    }

    /// Unwraps the underlying `RusticFs<D>`.
    pub fn into_inner(self) -> RusticFs<D> {
        self.inner
    }
}

impl<D: BlockDevice> VfsBackend for RusticFsBackend<D> {
    fn stat(&self, path: &str) -> Result<Stat, VfsError> {
        Ok(self.inner.stat(path)?)
    }

    fn readdir(&self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
        Ok(self.inner.readdir(path)?)
    }

    fn mkdir(&mut self, path: &str, tick: u64) -> Result<Stat, VfsError> {
        Ok(self.inner.mkdir(path, tick)?)
    }

    fn create_file(&mut self, path: &str, tick: u64) -> Result<Stat, VfsError> {
        Ok(self.inner.create_file(path, tick)?)
    }

    fn read_at(&self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize, VfsError> {
        Ok(self.inner.read_at(path, offset, out)?)
    }

    fn write_at(
        &mut self,
        path: &str,
        offset: u64,
        data: &[u8],
        tick: u64,
    ) -> Result<usize, VfsError> {
        Ok(self.inner.write_at(path, offset, data, tick)?)
    }

    fn truncate(&mut self, path: &str, new_size: u64, tick: u64) -> Result<(), VfsError> {
        Ok(self.inner.truncate(path, new_size, tick)?)
    }

    fn unlink(&mut self, path: &str, tick: u64) -> Result<(), VfsError> {
        Ok(self.inner.unlink(path, tick)?)
    }

    fn rmdir(&mut self, path: &str, tick: u64) -> Result<(), VfsError> {
        Ok(self.inner.rmdir(path, tick)?)
    }

    fn rename(&mut self, old_path: &str, new_path: &str, tick: u64) -> Result<(), VfsError> {
        Ok(self.inner.rename(old_path, new_path, tick)?)
    }

    fn sync(&mut self) -> Result<(), VfsError> {
        Ok(self.inner.sync()?)
    }

    fn stats(&self) -> FsStats {
        self.inner.stats()
    }

    fn snapshot_create(&mut self, name: &str, tick: u64) -> Result<SnapshotInfo, VfsError> {
        Ok(self.inner.snapshot_create(name, tick)?)
    }

    fn snapshot_list(&self) -> Result<Vec<SnapshotInfo>, VfsError> {
        Ok(self.inner.snapshot_list())
    }

    fn snapshot_rollback(&mut self, name: &str, tick: u64) -> Result<(), VfsError> {
        Ok(self.inner.snapshot_rollback(name, tick)?)
    }

    fn snapshot_delete(&mut self, name: &str) -> Result<(), VfsError> {
        Ok(self.inner.snapshot_delete(name)?)
    }

    fn snapshot_diff(
        &self,
        from_snap: Option<&str>,
        to_snap: Option<&str>,
    ) -> Result<Vec<DiffEntry>, VfsError> {
        Ok(self.inner.snapshot_diff(from_snap, to_snap)?)
    }

    fn lstat(&self, path: &str) -> Result<Stat, VfsError> {
        Ok(self.inner.lstat(path)?)
    }

    fn symlink(&mut self, link_path: &str, target: &str, tick: u64) -> Result<Stat, VfsError> {
        Ok(self.inner.symlink(link_path, target, tick)?)
    }

    fn readlink(&self, path: &str) -> Result<String, VfsError> {
        Ok(self.inner.readlink(path)?)
    }

    fn hardlink(
        &mut self,
        existing_path: &str,
        new_path: &str,
        tick: u64,
    ) -> Result<Stat, VfsError> {
        Ok(self.inner.hardlink(existing_path, new_path, tick)?)
    }

    fn trim(&mut self) -> Result<u64, VfsError> {
        Ok(self.inner.trim()?)
    }

    fn stat_in(&self, tree: TreeRef, path: &str) -> Result<Stat, VfsError> {
        Ok(self.inner.stat(TreePath::new(tree, path))?)
    }

    fn lstat_in(&self, tree: TreeRef, path: &str) -> Result<Stat, VfsError> {
        Ok(self.inner.lstat(TreePath::new(tree, path))?)
    }

    fn readdir_in(&self, tree: TreeRef, path: &str) -> Result<Vec<DirEntry>, VfsError> {
        Ok(self.inner.readdir(TreePath::new(tree, path))?)
    }

    fn mkdir_in(&mut self, tree: TreeRef, path: &str, tick: u64) -> Result<Stat, VfsError> {
        Ok(self.inner.mkdir(TreePath::new(tree, path), tick)?)
    }

    fn create_file_in(&mut self, tree: TreeRef, path: &str, tick: u64) -> Result<Stat, VfsError> {
        Ok(self.inner.create_file(TreePath::new(tree, path), tick)?)
    }

    fn read_at_in(
        &self,
        tree: TreeRef,
        path: &str,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, VfsError> {
        Ok(self.inner.read_at(TreePath::new(tree, path), offset, out)?)
    }

    fn write_at_in(
        &mut self,
        tree: TreeRef,
        path: &str,
        offset: u64,
        data: &[u8],
        tick: u64,
    ) -> Result<usize, VfsError> {
        Ok(self
            .inner
            .write_at(TreePath::new(tree, path), offset, data, tick)?)
    }

    fn truncate_in(
        &mut self,
        tree: TreeRef,
        path: &str,
        new_size: u64,
        tick: u64,
    ) -> Result<(), VfsError> {
        Ok(self
            .inner
            .truncate(TreePath::new(tree, path), new_size, tick)?)
    }

    fn unlink_in(&mut self, tree: TreeRef, path: &str, tick: u64) -> Result<(), VfsError> {
        Ok(self.inner.unlink(TreePath::new(tree, path), tick)?)
    }

    fn rmdir_in(&mut self, tree: TreeRef, path: &str, tick: u64) -> Result<(), VfsError> {
        Ok(self.inner.rmdir(TreePath::new(tree, path), tick)?)
    }

    fn rename_in(
        &mut self,
        tree: TreeRef,
        old_path: &str,
        new_path: &str,
        tick: u64,
    ) -> Result<(), VfsError> {
        Ok(self
            .inner
            .rename(TreePath::new(tree, old_path), new_path, tick)?)
    }

    fn symlink_in(
        &mut self,
        tree: TreeRef,
        link_path: &str,
        target: &str,
        tick: u64,
    ) -> Result<Stat, VfsError> {
        Ok(self
            .inner
            .symlink(TreePath::new(tree, link_path), target, tick)?)
    }

    fn readlink_in(&self, tree: TreeRef, path: &str) -> Result<String, VfsError> {
        Ok(self.inner.readlink(TreePath::new(tree, path))?)
    }

    fn hardlink_in(
        &mut self,
        tree: TreeRef,
        existing_path: &str,
        new_path: &str,
        tick: u64,
    ) -> Result<Stat, VfsError> {
        Ok(self
            .inner
            .hardlink(TreePath::new(tree, existing_path), new_path, tick)?)
    }

    fn branch_create(&mut self, scope: &str, tick: u64) -> Result<BranchInfo, VfsError> {
        Ok(self.inner.branch_create(scope, tick)?)
    }

    fn branch_ids(&self) -> Result<Vec<BranchId>, VfsError> {
        Ok(self.inner.branch_ids())
    }

    fn branch_info(&self, id: BranchId) -> Result<BranchInfo, VfsError> {
        Ok(self.inner.branch_info(id)?)
    }

    fn branch_usage(&self, id: BranchId) -> Result<BranchUsage, VfsError> {
        Ok(self.inner.branch_usage(id)?)
    }

    fn branch_changes(&self, id: BranchId) -> Result<Vec<Change>, VfsError> {
        Ok(self.inner.branch_changes(id)?)
    }

    fn branch_seal(&mut self, id: BranchId) -> Result<u64, VfsError> {
        Ok(self.inner.branch_seal(id)?)
    }

    fn branch_unseal(&mut self, id: BranchId) -> Result<(), VfsError> {
        Ok(self.inner.branch_unseal(id)?)
    }

    fn branch_merge(
        &mut self,
        id: BranchId,
        expected_generation: u64,
        tick: u64,
    ) -> Result<MergeOutcome, VfsError> {
        Ok(self.inner.branch_merge(id, expected_generation, tick)?)
    }

    fn branch_refresh(&mut self, id: BranchId, tick: u64) -> Result<MergeOutcome, VfsError> {
        Ok(self.inner.branch_refresh(id, tick)?)
    }

    fn branch_undo(&mut self, id: BranchId, tick: u64) -> Result<MergeOutcome, VfsError> {
        Ok(self.inner.branch_undo(id, tick)?)
    }

    fn branch_drop(&mut self, id: BranchId) -> Result<(), VfsError> {
        Ok(self.inner.branch_drop(id)?)
    }
}

/// Bridges any `rustic_rusticfs::BlockDevice` into a `rustic_fat32::Block4kDevice`.
#[derive(Clone, Debug)]
pub struct RusticBlockToFat4k<D>(D);

impl<D> RusticBlockToFat4k<D> {
    /// Wraps a 4 KiB `rustic_rusticfs::BlockDevice` for use with `Block4kToSector`.
    pub const fn new(inner: D) -> Self {
        Self(inner)
    }

    /// Unwraps the inner block device.
    pub fn into_inner(self) -> D {
        self.0
    }
}

impl<D: BlockDevice> Block4kDevice for RusticBlockToFat4k<D> {
    fn block_count(&self) -> u64 {
        self.0.block_count()
    }

    fn read_block(
        &self,
        block: u64,
        out: &mut [u8; BLOCK_4K_SIZE],
    ) -> Result<(), rustic_fat32::Error> {
        self.0
            .read_block(block, out)
            .map_err(|_| rustic_fat32::Error::Io)
    }

    fn write_block(
        &mut self,
        block: u64,
        data: &[u8; BLOCK_4K_SIZE],
    ) -> Result<(), rustic_fat32::Error> {
        self.0
            .write_block(block, data)
            .map_err(|_| rustic_fat32::Error::Io)
    }

    fn flush(&mut self) -> Result<(), rustic_fat32::Error> {
        self.0.flush().map_err(|_| rustic_fat32::Error::Io)
    }
}

/// `VfsBackend` adapter wrapping a mounted `Fat32<D>`.
#[derive(Debug)]
pub struct Fat32Backend<D: SectorDevice> {
    inner: Fat32<D>,
}

impl<D: SectorDevice> Fat32Backend<D> {
    /// Wraps a mounted `Fat32<D>` as a `VfsBackend`.
    pub const fn new(inner: Fat32<D>) -> Self {
        Self { inner }
    }

    /// Borrows the underlying `Fat32<D>`.
    pub const fn inner(&self) -> &Fat32<D> {
        &self.inner
    }

    /// Mutably borrows the underlying `Fat32<D>`.
    pub const fn inner_mut(&mut self) -> &mut Fat32<D> {
        &mut self.inner
    }

    /// Unwraps the underlying `Fat32<D>`.
    pub fn into_inner(self) -> Fat32<D> {
        self.inner
    }

    fn map_stat(&self, fat_stat: rustic_fat32::Stat) -> Stat {
        let cluster_size = u64::from(self.inner.stats().cluster_size).max(1);
        let (kind, mode) = match fat_stat.kind {
            rustic_fat32::FileKind::File => (FileKind::File, 0o644),
            rustic_fat32::FileKind::Directory => (FileKind::Directory, 0o755),
        };
        Stat {
            ino: u64::from(fat_stat.first_cluster),
            kind,
            size: fat_stat.size,
            blocks: fat_stat.size.div_ceil(cluster_size),
            mode,
            links: 1,
            generation: 0,
            created_tick: 0,
            modified_tick: 0,
        }
    }
}

impl<D: SectorDevice> VfsBackend for Fat32Backend<D> {
    fn stat(&self, path: &str) -> Result<Stat, VfsError> {
        let s = self.inner.stat(path)?;
        Ok(self.map_stat(s))
    }

    fn readdir(&self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
        let entries = self.inner.readdir(path)?;
        Ok(entries
            .into_iter()
            .map(|e| DirEntry {
                name: e.name,
                ino: u64::from(e.first_cluster),
                kind: match e.kind {
                    rustic_fat32::FileKind::File => FileKind::File,
                    rustic_fat32::FileKind::Directory => FileKind::Directory,
                },
                size: e.size,
            })
            .collect())
    }

    fn mkdir(&mut self, path: &str, _tick: u64) -> Result<Stat, VfsError> {
        self.inner.mkdir(path)?;
        self.stat(path)
    }

    fn create_file(&mut self, path: &str, _tick: u64) -> Result<Stat, VfsError> {
        self.inner.create_file(path)?;
        self.stat(path)
    }

    fn read_at(&self, path: &str, offset: u64, out: &mut [u8]) -> Result<usize, VfsError> {
        Ok(self.inner.read_at(path, offset, out)?)
    }

    fn write_at(
        &mut self,
        path: &str,
        offset: u64,
        data: &[u8],
        _tick: u64,
    ) -> Result<usize, VfsError> {
        Ok(self.inner.write_at(path, offset, data)?)
    }

    fn truncate(&mut self, path: &str, new_size: u64, _tick: u64) -> Result<(), VfsError> {
        Ok(self.inner.truncate(path, new_size)?)
    }

    fn unlink(&mut self, path: &str, _tick: u64) -> Result<(), VfsError> {
        Ok(self.inner.unlink(path)?)
    }

    fn rmdir(&mut self, path: &str, _tick: u64) -> Result<(), VfsError> {
        Ok(self.inner.rmdir(path)?)
    }

    fn rename(&mut self, old_path: &str, new_path: &str, _tick: u64) -> Result<(), VfsError> {
        Ok(self.inner.rename(old_path, new_path)?)
    }

    fn sync(&mut self) -> Result<(), VfsError> {
        Ok(self.inner.sync()?)
    }

    fn stats(&self) -> FsStats {
        let s = self.inner.stats();
        FsStats {
            block_size: s.cluster_size,
            total_blocks: u64::from(s.total_clusters),
            used_blocks: u64::from(s.used_clusters),
            free_blocks: u64::from(s.free_clusters),
            generation: 0,
            snapshot_count: 0,
        }
    }
}
