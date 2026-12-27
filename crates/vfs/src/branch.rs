// SPDX-License-Identifier: Apache-2.0
//! VFS writable CoW branch management operations and `/missions` virtual namespace helpers.

use alloc::format;
use alloc::vec::Vec;

use rustic_rusticfs::{
    BranchId, BranchInfo, BranchUsage, Change, DirEntry, FileKind, MergeOutcome, Stat, TreeRef,
};

use crate::cap::VfsRights;
use crate::error::VfsError;
use crate::mount::{ClientId, Vfs};
use crate::resolve::{MISSIONS_ROOT_INO, ResolveMode, ResolvedTarget};
use crate::wire_branch::BranchStatus;

/// Rights required for read-only branch inspection (`branch_list`, `branch_info`, `branch_changes`).
const BRANCH_READ_RIGHTS: VfsRights = VfsRights::READ.union(VfsRights::SNAPSHOT);

/// Rights required for mutating branch lifecycle operations (`create`, `seal`, `unseal`, `merge`,
/// `refresh`, `undo`, `drop`).
const BRANCH_ADMIN_RIGHTS: VfsRights = VfsRights::SNAPSHOT.union(VfsRights::ADMIN);

impl Vfs {
    /// Returns synthetic directory metadata for the virtual `/missions` directory.
    pub(crate) fn missions_root_stat(&self) -> Result<Stat, VfsError> {
        let root = self.root_backend().ok_or(VfsError::NotFound)?;
        let count = match root.branch_ids() {
            Ok(ids) => ids.len(),
            Err(VfsError::Unsupported) => 0,
            Err(err) => return Err(err),
        };
        Ok(Stat {
            ino: MISSIONS_ROOT_INO,
            kind: FileKind::Directory,
            size: 0,
            blocks: 0,
            mode: 0o555,
            links: 2u32.saturating_add(count as u32),
            generation: root.stats().generation,
            created_tick: 0,
            modified_tick: 0,
        })
    }

    /// Lists all active branches as `<id>` directory entries under `/missions`.
    pub(crate) fn missions_root_readdir(&self) -> Result<Vec<DirEntry>, VfsError> {
        let root = self.root_backend().ok_or(VfsError::NotFound)?;
        let ids = match root.branch_ids() {
            Ok(ids) => ids,
            Err(VfsError::Unsupported) => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };
        let mut entries = Vec::with_capacity(ids.len());
        for id in ids {
            let info = root.branch_info(id)?;
            let ino = root
                .stat_in(TreeRef::Branch(id), &info.scope)
                .map_or(id, |st| st.ino);
            entries.push(DirEntry {
                name: format!("{id}"),
                ino,
                kind: FileKind::Directory,
                size: 0,
            });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    /// Creates a writable CoW folder branch scoped to `scope` on the root RusticFS mount.
    ///
    /// Requires root capability (`prefix == "/"`) with `SNAPSHOT | ADMIN`. `scope` is fully
    /// resolved (following symlinks) and must reside on the root `"/"` mount (never `/tmp`,
    /// `/fat`, `/vault`, or `/missions`).
    pub fn branch_create(
        &mut self,
        client: ClientId,
        scope: &str,
        tick: u64,
    ) -> Result<BranchInfo, VfsError> {
        self.require_root_branch_cap(client, BRANCH_ADMIN_RIGHTS)?;
        let resolved = self.resolve_path(
            client,
            scope,
            BRANCH_ADMIN_RIGHTS,
            ResolveMode::FollowExisting,
        )?;
        let ResolvedTarget::Mount {
            mount_point,
            rel_path,
            ..
        } = resolved
        else {
            return Err(VfsError::Unsupported);
        };
        if mount_point != "/" {
            return Err(VfsError::Unsupported);
        }
        let root = self.root_backend_mut().ok_or(VfsError::NotFound)?;
        root.branch_create(&rel_path, tick)
    }

    /// Lists all branches on the root RusticFS mount.
    ///
    /// Requires root capability (`prefix == "/"`) with `READ | SNAPSHOT`.
    pub fn branch_list(&self, client: ClientId) -> Result<Vec<BranchInfo>, VfsError> {
        self.require_root_branch_cap(client, BRANCH_READ_RIGHTS)?;
        let root = self.root_backend().ok_or(VfsError::NotFound)?;
        let ids = root.branch_ids()?;
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            out.push(root.branch_info(id)?);
        }
        Ok(out)
    }

    /// Returns metadata and CoW block usage for branch `id`.
    ///
    /// Requires root capability (`prefix == "/"`) with `READ | SNAPSHOT`.
    pub fn branch_info(&self, client: ClientId, id: BranchId) -> Result<BranchStatus, VfsError> {
        self.require_root_branch_cap(client, BRANCH_READ_RIGHTS)?;
        let root = self.root_backend().ok_or(VfsError::NotFound)?;
        let info = root.branch_info(id)?;
        let usage = root.branch_usage(id)?;
        Ok(BranchStatus { info, usage })
    }

    /// Returns raw CoW block usage for branch `id`.
    ///
    /// Requires root capability (`prefix == "/"`) with `READ | SNAPSHOT`.
    pub fn branch_usage(&self, client: ClientId, id: BranchId) -> Result<BranchUsage, VfsError> {
        self.require_root_branch_cap(client, BRANCH_READ_RIGHTS)?;
        let root = self.root_backend().ok_or(VfsError::NotFound)?;
        root.branch_usage(id)
    }

    /// Lists all changes made by branch `id` relative to its base tree.
    ///
    /// Requires root capability (`prefix == "/"`) with `READ | SNAPSHOT`.
    pub fn branch_changes(&self, client: ClientId, id: BranchId) -> Result<Vec<Change>, VfsError> {
        self.require_root_branch_cap(client, BRANCH_READ_RIGHTS)?;
        let root = self.root_backend().ok_or(VfsError::NotFound)?;
        root.branch_changes(id)
    }

    /// Freezes open branch `id`, returning the generation identifying its sealed content.
    ///
    /// Requires root capability (`prefix == "/"`) with `SNAPSHOT | ADMIN`.
    pub fn branch_seal(&mut self, client: ClientId, id: BranchId) -> Result<u64, VfsError> {
        self.require_root_branch_cap(client, BRANCH_ADMIN_RIGHTS)?;
        let sealed_gen = self
            .root_backend_mut()
            .ok_or(VfsError::NotFound)?
            .branch_seal(id)?;
        self.bump_mutation_epoch();
        Ok(sealed_gen)
    }

    /// Unfreezes sealed branch `id` so it can accept writes again.
    ///
    /// Requires root capability (`prefix == "/"`) with `SNAPSHOT | ADMIN`.
    pub fn branch_unseal(&mut self, client: ClientId, id: BranchId) -> Result<(), VfsError> {
        self.require_root_branch_cap(client, BRANCH_ADMIN_RIGHTS)?;
        self.root_backend_mut()
            .ok_or(VfsError::NotFound)?
            .branch_unseal(id)?;
        self.bump_mutation_epoch();
        Ok(())
    }

    /// Atomically merges branch `id` into the live root tree if its generation matches
    /// `expected_generation` and there are no conflicts.
    ///
    /// Requires root capability (`prefix == "/"`) with `SNAPSHOT | ADMIN`.
    pub fn branch_merge(
        &mut self,
        client: ClientId,
        id: BranchId,
        expected_generation: u64,
        tick: u64,
    ) -> Result<MergeOutcome, VfsError> {
        self.require_root_branch_cap(client, BRANCH_ADMIN_RIGHTS)?;
        let outcome = self
            .root_backend_mut()
            .ok_or(VfsError::NotFound)?
            .branch_merge(id, expected_generation, tick)?;
        self.bump_mutation_epoch();
        Ok(outcome)
    }

    /// Rebuilds open branch `id` on top of the current live root tree.
    ///
    /// Requires root capability (`prefix == "/"`) with `SNAPSHOT | ADMIN`.
    pub fn branch_refresh(
        &mut self,
        client: ClientId,
        id: BranchId,
        tick: u64,
    ) -> Result<MergeOutcome, VfsError> {
        self.require_root_branch_cap(client, BRANCH_ADMIN_RIGHTS)?;
        let outcome = self
            .root_backend_mut()
            .ok_or(VfsError::NotFound)?
            .branch_refresh(id, tick)?;
        self.bump_mutation_epoch();
        Ok(outcome)
    }

    /// Atomically reverts a previously merged branch `id` from the live root tree.
    ///
    /// Requires root capability (`prefix == "/"`) with `SNAPSHOT | ADMIN`.
    pub fn branch_undo(
        &mut self,
        client: ClientId,
        id: BranchId,
        tick: u64,
    ) -> Result<MergeOutcome, VfsError> {
        self.require_root_branch_cap(client, BRANCH_ADMIN_RIGHTS)?;
        let outcome = self
            .root_backend_mut()
            .ok_or(VfsError::NotFound)?
            .branch_undo(id, tick)?;
        self.bump_mutation_epoch();
        Ok(outcome)
    }

    /// Drops branch `id` and reclaims its unshared blocks without altering the live tree.
    ///
    /// Requires root capability (`prefix == "/"`) with `SNAPSHOT | ADMIN`.
    pub fn branch_drop(&mut self, client: ClientId, id: BranchId) -> Result<(), VfsError> {
        self.require_root_branch_cap(client, BRANCH_ADMIN_RIGHTS)?;
        self.root_backend_mut()
            .ok_or(VfsError::NotFound)?
            .branch_drop(id)?;
        self.bump_mutation_epoch();
        Ok(())
    }

    fn require_root_branch_cap(
        &self,
        client: ClientId,
        required: VfsRights,
    ) -> Result<(), VfsError> {
        let root = self.client_root(client).ok_or(VfsError::Denied)?;
        if root.prefix != "/" || !root.rights.contains(required) {
            return Err(VfsError::Denied);
        }
        Ok(())
    }
}
