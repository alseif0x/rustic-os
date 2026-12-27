// SPDX-License-Identifier: Apache-2.0
//! VFS mount table, longest-prefix routing, per-client sessions, and open file handles.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

use rustic_rusticfs::{
    BranchId, BranchState, DiffEntry, DirEntry, FileKind, FsStats, SnapshotInfo, Stat, TreeRef,
};

use crate::backend::VfsBackend;
use crate::cap::{CapabilityRoot, VfsRights};
use crate::error::VfsError;
use crate::path::{is_within_prefix, normalize_path, split_parent_name, validate_path_chars};
use crate::resolve::{
    MISSIONS_PREFIX, ResolveMode, ResolvedTarget, parse_canonical_branch_id, split_mission_path,
};

/// Authenticated client session identifier (assigned by the supervisor/VFS service).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ClientId(pub u64);

/// Per-client open file descriptor handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fd(pub u32);

impl Fd {
    /// Returns the numeric descriptor identifier.
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// Flags passed to [`Vfs::open`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpenFlags(u32);

impl OpenFlags {
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const CREATE: Self = Self(1 << 2);
    pub const TRUNCATE: Self = Self(1 << 3);
    pub const APPEND: Self = Self(1 << 4);
    pub const EXCLUSIVE: Self = Self(1 << 5);
    pub const ALL: Self = Self((1 << 6) - 1);

    /// Returns the raw bitmask.
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Constructs `OpenFlags` if only known bits are set.
    pub const fn from_bits(bits: u32) -> Option<Self> {
        if bits & !Self::ALL.0 != 0 {
            None
        } else {
            Some(Self(bits))
        }
    }

    /// Returns `true` if all bits in `other` are set in `self`.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

impl BitOr for OpenFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for OpenFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for OpenFlags {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for OpenFlags {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// Seek origin for [`Vfs::seek`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeekFrom {
    /// Seek relative to byte offset 0.
    Start(u64),
    /// Seek relative to the current handle offset.
    Current(i64),
    /// Seek relative to the current file size.
    End(i64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum HandleTarget {
    Mount {
        mount_point: String,
        rel_path: String,
    },
    Branch {
        id: BranchId,
        branch_path: String,
    },
}

struct OpenHandle {
    target: HandleTarget,
    vfs_path: String,
    flags: OpenFlags,
    offset: u64,
    verified_epoch: u64,
}

struct ClientSession {
    root: CapabilityRoot,
    next_fd: u32,
    handles: BTreeMap<Fd, OpenHandle>,
}

impl ClientSession {
    fn new(root: CapabilityRoot) -> Self {
        Self {
            root,
            next_fd: 1,
            handles: BTreeMap::new(),
        }
    }

    fn alloc_fd(&mut self) -> Result<Fd, VfsError> {
        let start = self.next_fd;
        loop {
            let candidate = Fd(self.next_fd);
            self.next_fd = if self.next_fd == u32::MAX {
                1
            } else {
                self.next_fd + 1
            };
            if !self.handles.contains_key(&candidate) {
                return Ok(candidate);
            }
            if self.next_fd == start {
                return Err(VfsError::NoSpace);
            }
        }
    }
}

/// Ring-3 VFS router managing mounted backends, client capability roots, and open handles.
#[derive(Default)]
pub struct Vfs {
    mounts: BTreeMap<String, Box<dyn VfsBackend>>,
    clients: BTreeMap<ClientId, ClientSession>,
    /// Monotonic counter incremented on every namespace, mount, symlink, branch, or snapshot
    /// rollback mutation so open handles can skip redundant `lstat` re-resolution when unchanged.
    mutation_epoch: u64,
}

impl Vfs {
    /// Creates an empty VFS with no mounts and no registered clients.
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn bump_mutation_epoch(&mut self) {
        self.mutation_epoch = self.mutation_epoch.wrapping_add(1);
    }

    /// Mounts `backend` at canonical `mount_point` (e.g. `"/"`, `"/tmp"`, `"/fat"`).
    ///
    /// Mounting on or inside the reserved virtual `"/missions"` namespace is rejected.
    pub fn mount(
        &mut self,
        mount_point: &str,
        backend: Box<dyn VfsBackend>,
    ) -> Result<(), VfsError> {
        let norm = normalize_path(mount_point)?;
        if is_within_prefix(&norm, MISSIONS_PREFIX) {
            return Err(VfsError::InvalidArg);
        }
        if self.mounts.contains_key(&norm) {
            return Err(VfsError::AlreadyExists);
        }
        self.mounts.insert(norm, backend);
        self.bump_mutation_epoch();
        Ok(())
    }

    /// Unmounts `mount_point` if no client holds an open handle inside that mount.
    pub fn unmount(&mut self, mount_point: &str) -> Result<Box<dyn VfsBackend>, VfsError> {
        let norm = normalize_path(mount_point)?;
        if !self.mounts.contains_key(&norm) {
            return Err(VfsError::NotFound);
        }
        for session in self.clients.values() {
            if session.handles.values().any(|h| match &h.target {
                HandleTarget::Mount { mount_point, .. } => mount_point == &norm,
                HandleTarget::Branch { .. } => norm == "/",
            }) {
                return Err(VfsError::Busy);
            }
        }
        let removed = self.mounts.remove(&norm).ok_or(VfsError::NotFound)?;
        self.bump_mutation_epoch();
        Ok(removed)
    }

    /// Lists all currently mounted paths.
    pub fn mount_points(&self) -> Vec<String> {
        self.mounts.keys().cloned().collect()
    }

    pub(crate) fn is_mounted(&self, mount_point: &str) -> bool {
        self.mounts.contains_key(mount_point)
    }

    pub(crate) fn root_backend(&self) -> Option<&(dyn VfsBackend + 'static)> {
        self.mounts.get("/").map(|b| &**b)
    }

    pub(crate) fn root_backend_mut(&mut self) -> Option<&mut (dyn VfsBackend + 'static)> {
        self.mounts.get_mut("/").map(|b| &mut **b)
    }

    pub(crate) fn backend_at(&self, mount_point: &str) -> Option<&(dyn VfsBackend + 'static)> {
        self.mounts.get(mount_point).map(|b| &**b)
    }

    pub(crate) fn backend_at_mut(
        &mut self,
        mount_point: &str,
    ) -> Option<&mut (dyn VfsBackend + 'static)> {
        self.mounts.get_mut(mount_point).map(|b| &mut **b)
    }

    pub(crate) fn client_root(&self, client: ClientId) -> Option<&CapabilityRoot> {
        self.clients.get(&client).map(|s| &s.root)
    }

    /// Registers a client session confined to `root`.
    pub fn register_client(&mut self, id: ClientId, root: CapabilityRoot) -> Result<(), VfsError> {
        if self.clients.contains_key(&id) {
            return Err(VfsError::AlreadyExists);
        }
        let normalized = CapabilityRoot::new(&root.prefix, root.rights)?;
        self.clients.insert(id, ClientSession::new(normalized));
        Ok(())
    }

    /// Updates a registered client's live rights in O(1), immediately affecting open handles.
    pub fn update_client_rights(
        &mut self,
        id: ClientId,
        rights: VfsRights,
    ) -> Result<(), VfsError> {
        let session = self.clients.get_mut(&id).ok_or(VfsError::NotFound)?;
        session.root.rights = rights;
        Ok(())
    }

    /// Removes a client session and closes all of its open file handles immediately.
    pub fn remove_client(&mut self, id: ClientId) -> Result<(), VfsError> {
        self.clients
            .remove(&id)
            .map(|_| ())
            .ok_or(VfsError::NotFound)
    }

    /// Returns the number of currently open handles owned by `id`.
    pub fn client_open_handle_count(&self, id: ClientId) -> usize {
        self.clients.get(&id).map_or(0, |s| s.handles.len())
    }

    /// Opens a regular file under `client`'s capability root.
    pub fn open(&mut self, client: ClientId, path: &str, flags: OpenFlags) -> Result<Fd, VfsError> {
        self.open_at_tick(client, path, flags, 0)
    }

    /// Opens a regular file under `client`'s capability root, recording `tick` on creation/truncation.
    pub fn open_at_tick(
        &mut self,
        client: ClientId,
        path: &str,
        flags: OpenFlags,
        tick: u64,
    ) -> Result<Fd, VfsError> {
        if !flags.contains(OpenFlags::READ) && !flags.contains(OpenFlags::WRITE) {
            return Err(VfsError::InvalidArg);
        }
        if (flags.contains(OpenFlags::TRUNCATE)
            || flags.contains(OpenFlags::APPEND)
            || flags.contains(OpenFlags::EXCLUSIVE))
            && !flags.contains(OpenFlags::WRITE)
        {
            return Err(VfsError::InvalidArg);
        }

        let mut required = VfsRights::NONE;
        if flags.contains(OpenFlags::READ) {
            required |= VfsRights::READ;
        }
        if flags.contains(OpenFlags::WRITE) {
            required |= VfsRights::WRITE;
        }
        if flags.contains(OpenFlags::CREATE) {
            required |= VfsRights::CREATE;
        }

        if flags.contains(OpenFlags::CREATE) {
            self.reject_direct_missions_mutation(client, path, required)?;
        }

        let exclusive_create =
            flags.contains(OpenFlags::CREATE) && flags.contains(OpenFlags::EXCLUSIVE);
        let mode = if exclusive_create {
            ResolveMode::NoFollowFinal
        } else if flags.contains(OpenFlags::CREATE) {
            ResolveMode::FollowAllowMissing
        } else {
            ResolveMode::FollowExisting
        };
        let resolved = self.resolve_path(client, path, required, mode)?;
        let wants_write = flags.contains(OpenFlags::WRITE)
            || flags.contains(OpenFlags::CREATE)
            || flags.contains(OpenFlags::TRUNCATE);

        let (target, vfs_path) = match resolved {
            ResolvedTarget::MissionsRoot => return Err(VfsError::IsDirectory),
            ResolvedTarget::Branch {
                id,
                scope,
                branch_path,
                vfs_path,
            } => {
                if branch_path == scope {
                    return Err(VfsError::IsDirectory);
                }
                let root = self.root_backend_mut().ok_or(VfsError::NotFound)?;
                if wants_write && root.branch_info(id)?.state != BranchState::Open {
                    return Err(VfsError::ReadOnly);
                }
                let tree = TreeRef::Branch(id);
                Self::prepare_open_target(root, tree, &branch_path, flags, exclusive_create, tick)?;
                (HandleTarget::Branch { id, branch_path }, vfs_path)
            }
            ResolvedTarget::Mount {
                mount_point,
                rel_path,
                vfs_path,
            } => {
                let backend = self
                    .mounts
                    .get_mut(&mount_point)
                    .ok_or(VfsError::NotFound)?;
                Self::prepare_open_target(
                    &mut **backend,
                    TreeRef::Live,
                    &rel_path,
                    flags,
                    exclusive_create,
                    tick,
                )?;
                (
                    HandleTarget::Mount {
                        mount_point,
                        rel_path,
                    },
                    vfs_path,
                )
            }
        };

        let verified_epoch = self.mutation_epoch;
        let session = self.clients.get_mut(&client).ok_or(VfsError::Denied)?;
        let fd = session.alloc_fd()?;
        session.handles.insert(
            fd,
            OpenHandle {
                target,
                vfs_path,
                flags,
                offset: 0,
                verified_epoch,
            },
        );
        Ok(fd)
    }

    fn prepare_open_target(
        backend: &mut dyn VfsBackend,
        tree: TreeRef,
        path: &str,
        flags: OpenFlags,
        exclusive_create: bool,
        tick: u64,
    ) -> Result<(), VfsError> {
        if exclusive_create {
            return match backend.lstat_in(tree, path) {
                Ok(stat) if stat.kind == FileKind::Directory => Err(VfsError::IsDirectory),
                Ok(_) => Err(VfsError::AlreadyExists),
                Err(VfsError::NotFound) => {
                    backend.create_file_in(tree, path, tick)?;
                    Ok(())
                }
                Err(err) => Err(err),
            };
        }
        match backend.stat_in(tree, path) {
            Ok(stat) => {
                if stat.kind == FileKind::Directory {
                    return Err(VfsError::IsDirectory);
                }
                if flags.contains(OpenFlags::TRUNCATE) {
                    backend.truncate_in(tree, path, 0, tick)?;
                }
                Ok(())
            }
            Err(VfsError::NotFound) => {
                if flags.contains(OpenFlags::CREATE) {
                    backend.create_file_in(tree, path, tick)?;
                    Ok(())
                } else {
                    Err(VfsError::NotFound)
                }
            }
            Err(err) => Err(err),
        }
    }

    fn reverify_open_handle(&mut self, client: ClientId, fd: Fd) -> Result<(), VfsError> {
        let (root, vfs_path) = {
            let session = self.clients.get(&client).ok_or(VfsError::Denied)?;
            let handle = session.handles.get(&fd).ok_or(VfsError::BadHandle)?;
            if handle.verified_epoch == self.mutation_epoch {
                return Ok(());
            }
            (session.root.clone(), handle.vfs_path.clone())
        };

        let resolved =
            self.resolve_abs_for_root(&root, &vfs_path, ResolveMode::FollowExisting, 0)?;
        let target = match resolved {
            ResolvedTarget::MissionsRoot => return Err(VfsError::IsDirectory),
            ResolvedTarget::Branch {
                id, branch_path, ..
            } => HandleTarget::Branch { id, branch_path },
            ResolvedTarget::Mount {
                mount_point,
                rel_path,
                ..
            } => HandleTarget::Mount {
                mount_point,
                rel_path,
            },
        };

        let epoch = self.mutation_epoch;
        if let Some(session) = self.clients.get_mut(&client)
            && let Some(handle) = session.handles.get_mut(&fd)
        {
            handle.target = target;
            handle.verified_epoch = epoch;
        }
        Ok(())
    }

    /// Reads bytes from open file `fd` into `out`, advancing the handle offset.
    pub fn read(&mut self, client: ClientId, fd: Fd, out: &mut [u8]) -> Result<usize, VfsError> {
        let (needs_reverify, offset) = {
            let session = self.clients.get(&client).ok_or(VfsError::Denied)?;
            if !session.root.rights.contains(VfsRights::READ) {
                return Err(VfsError::Denied);
            }
            let handle = session.handles.get(&fd).ok_or(VfsError::BadHandle)?;
            if !handle.flags.contains(OpenFlags::READ) {
                return Err(VfsError::Denied);
            }
            (handle.verified_epoch != self.mutation_epoch, handle.offset)
        };

        if needs_reverify {
            self.reverify_open_handle(client, fd)?;
        }

        let read_bytes = {
            let handle = self
                .clients
                .get(&client)
                .and_then(|s| s.handles.get(&fd))
                .ok_or(VfsError::BadHandle)?;
            match &handle.target {
                HandleTarget::Branch { id, branch_path } => self
                    .mounts
                    .get("/")
                    .ok_or(VfsError::NotFound)?
                    .read_at_in(TreeRef::Branch(*id), branch_path, offset, out)?,
                HandleTarget::Mount {
                    mount_point,
                    rel_path,
                } => self
                    .mounts
                    .get(mount_point)
                    .ok_or(VfsError::NotFound)?
                    .read_at(rel_path, offset, out)?,
            }
        };

        if let Some(session) = self.clients.get_mut(&client)
            && let Some(handle) = session.handles.get_mut(&fd)
        {
            handle.offset = handle.offset.saturating_add(read_bytes as u64);
        }
        Ok(read_bytes)
    }

    /// Writes `data` to open file `fd`, advancing the handle offset (or appending at EOF).
    pub fn write(
        &mut self,
        client: ClientId,
        fd: Fd,
        data: &[u8],
        tick: u64,
    ) -> Result<usize, VfsError> {
        let (needs_reverify, offset, append) = {
            let session = self.clients.get(&client).ok_or(VfsError::Denied)?;
            if !session.root.rights.contains(VfsRights::WRITE) {
                return Err(VfsError::Denied);
            }
            let handle = session.handles.get(&fd).ok_or(VfsError::BadHandle)?;
            if !handle.flags.contains(OpenFlags::WRITE) {
                return Err(VfsError::Denied);
            }
            (
                handle.verified_epoch != self.mutation_epoch,
                handle.offset,
                handle.flags.contains(OpenFlags::APPEND),
            )
        };

        if needs_reverify {
            self.reverify_open_handle(client, fd)?;
        }

        let (write_offset, written) = {
            let handle = self
                .clients
                .get(&client)
                .and_then(|s| s.handles.get(&fd))
                .ok_or(VfsError::BadHandle)?;
            match &handle.target {
                HandleTarget::Branch { id, branch_path } => {
                    let tree = TreeRef::Branch(*id);
                    let backend = self.mounts.get_mut("/").ok_or(VfsError::NotFound)?;
                    let off = if append {
                        backend.stat_in(tree, branch_path)?.size
                    } else {
                        offset
                    };
                    let n = backend.write_at_in(tree, branch_path, off, data, tick)?;
                    (off, n)
                }
                HandleTarget::Mount {
                    mount_point,
                    rel_path,
                } => {
                    let backend = self.mounts.get_mut(mount_point).ok_or(VfsError::NotFound)?;
                    let off = if append {
                        backend.stat(rel_path)?.size
                    } else {
                        offset
                    };
                    let n = backend.write_at(rel_path, off, data, tick)?;
                    (off, n)
                }
            }
        };

        if let Some(session) = self.clients.get_mut(&client)
            && let Some(handle) = session.handles.get_mut(&fd)
        {
            handle.offset = write_offset.saturating_add(written as u64);
        }
        Ok(written)
    }

    /// Repositions the offset of open file `fd` and returns the new absolute offset.
    pub fn seek(&mut self, client: ClientId, fd: Fd, pos: SeekFrom) -> Result<u64, VfsError> {
        let (needs_reverify, current_offset) = {
            let session = self.clients.get(&client).ok_or(VfsError::Denied)?;
            let handle = session.handles.get(&fd).ok_or(VfsError::BadHandle)?;
            if !handle_has_live_access(session.root.rights, handle.flags) {
                return Err(VfsError::Denied);
            }
            (handle.verified_epoch != self.mutation_epoch, handle.offset)
        };

        let new_offset = match pos {
            SeekFrom::Start(off) => off,
            SeekFrom::Current(delta) => apply_signed_offset(current_offset, delta)?,
            SeekFrom::End(delta) => {
                if needs_reverify {
                    self.reverify_open_handle(client, fd)?;
                }
                let size = {
                    let handle = self
                        .clients
                        .get(&client)
                        .and_then(|s| s.handles.get(&fd))
                        .ok_or(VfsError::BadHandle)?;
                    match &handle.target {
                        HandleTarget::Branch { id, branch_path } => {
                            self.mounts
                                .get("/")
                                .ok_or(VfsError::NotFound)?
                                .stat_in(TreeRef::Branch(*id), branch_path)?
                                .size
                        }
                        HandleTarget::Mount {
                            mount_point,
                            rel_path,
                        } => {
                            self.mounts
                                .get(mount_point)
                                .ok_or(VfsError::NotFound)?
                                .stat(rel_path)?
                                .size
                        }
                    }
                };
                apply_signed_offset(size, delta)?
            }
        };

        if let Some(session) = self.clients.get_mut(&client)
            && let Some(handle) = session.handles.get_mut(&fd)
        {
            handle.offset = new_offset;
        }
        Ok(new_offset)
    }

    /// Closes open file descriptor `fd` belonging to `client`.
    pub fn close(&mut self, client: ClientId, fd: Fd) -> Result<(), VfsError> {
        let session = self.clients.get_mut(&client).ok_or(VfsError::Denied)?;
        session.handles.remove(&fd).ok_or(VfsError::BadHandle)?;
        Ok(())
    }

    /// Queries metadata for `path` (following symbolic links).
    pub fn stat(&self, client: ClientId, path: &str) -> Result<Stat, VfsError> {
        match self.resolve_path(client, path, VfsRights::READ, ResolveMode::FollowExisting)? {
            ResolvedTarget::MissionsRoot => self.missions_root_stat(),
            ResolvedTarget::Branch {
                id, branch_path, ..
            } => self
                .root_backend()
                .ok_or(VfsError::NotFound)?
                .stat_in(TreeRef::Branch(id), &branch_path),
            ResolvedTarget::Mount {
                mount_point,
                rel_path,
                ..
            } => self
                .mounts
                .get(&mount_point)
                .ok_or(VfsError::NotFound)?
                .stat(&rel_path),
        }
    }

    /// Queries metadata for `path` without following the final component if it is a symlink.
    pub fn lstat(&self, client: ClientId, path: &str) -> Result<Stat, VfsError> {
        match self.resolve_path(client, path, VfsRights::READ, ResolveMode::NoFollowFinal)? {
            ResolvedTarget::MissionsRoot => self.missions_root_stat(),
            ResolvedTarget::Branch {
                id, branch_path, ..
            } => self
                .root_backend()
                .ok_or(VfsError::NotFound)?
                .lstat_in(TreeRef::Branch(id), &branch_path),
            ResolvedTarget::Mount {
                mount_point,
                rel_path,
                ..
            } => self
                .mounts
                .get(&mount_point)
                .ok_or(VfsError::NotFound)?
                .lstat(&rel_path),
        }
    }

    /// Creates a symbolic link at `link_path` pointing to `target`.
    pub fn symlink(
        &mut self,
        client: ClientId,
        link_path: &str,
        target: &str,
        tick: u64,
    ) -> Result<Stat, VfsError> {
        validate_path_chars(target)?;
        self.reject_direct_missions_mutation(client, link_path, VfsRights::CREATE)?;
        let resolved = self.resolve_path(
            client,
            link_path,
            VfsRights::CREATE,
            ResolveMode::NoFollowFinal,
        )?;
        let root = self.client_root(client).ok_or(VfsError::Denied)?.clone();

        let check_restricted_target = |resolved_vfs_path: &str| -> Result<(), VfsError> {
            if root.prefix != "/" {
                let eff_target = if target.starts_with('/') {
                    String::from(target)
                } else {
                    let (parent, _) = split_parent_name(resolved_vfs_path)?;
                    if parent == "/" {
                        format!("/{target}")
                    } else {
                        format!("{parent}/{target}")
                    }
                };
                root.resolve_and_check(&eff_target, VfsRights::NONE)?;
            }
            Ok(())
        };

        let stat = match resolved {
            ResolvedTarget::MissionsRoot => return Err(VfsError::AlreadyExists),
            ResolvedTarget::Branch {
                id,
                scope,
                branch_path,
                vfs_path,
            } => {
                if branch_path == scope {
                    return Err(VfsError::AlreadyExists);
                }
                check_restricted_target(&vfs_path)?;
                self.root_backend_mut()
                    .ok_or(VfsError::NotFound)?
                    .symlink_in(TreeRef::Branch(id), &branch_path, target, tick)?
            }
            ResolvedTarget::Mount {
                mount_point,
                rel_path,
                vfs_path,
            } => {
                if rel_path == "/" {
                    return Err(VfsError::AlreadyExists);
                }
                check_restricted_target(&vfs_path)?;
                self.mounts
                    .get_mut(&mount_point)
                    .ok_or(VfsError::NotFound)?
                    .symlink(&rel_path, target, tick)?
            }
        };
        self.bump_mutation_epoch();
        Ok(stat)
    }

    /// Reads the raw UTF-8 target string of the symbolic link at `path`.
    pub fn readlink(&self, client: ClientId, path: &str) -> Result<String, VfsError> {
        match self.resolve_path(client, path, VfsRights::READ, ResolveMode::NoFollowFinal)? {
            ResolvedTarget::MissionsRoot => Err(VfsError::InvalidArg),
            ResolvedTarget::Branch {
                id, branch_path, ..
            } => self
                .root_backend()
                .ok_or(VfsError::NotFound)?
                .readlink_in(TreeRef::Branch(id), &branch_path),
            ResolvedTarget::Mount {
                mount_point,
                rel_path,
                ..
            } => self
                .mounts
                .get(&mount_point)
                .ok_or(VfsError::NotFound)?
                .readlink(&rel_path),
        }
    }

    /// Creates a hard link at `new_path` pointing to `existing_path` within the same mount/branch.
    pub fn hardlink(
        &mut self,
        client: ClientId,
        existing_path: &str,
        new_path: &str,
        tick: u64,
    ) -> Result<Stat, VfsError> {
        let old = self.resolve_path(
            client,
            existing_path,
            VfsRights::READ,
            ResolveMode::NoFollowFinal,
        )?;
        self.reject_direct_missions_mutation(client, new_path, VfsRights::CREATE)?;
        let new = self.resolve_path(
            client,
            new_path,
            VfsRights::CREATE,
            ResolveMode::NoFollowFinal,
        )?;

        let stat = match (old, new) {
            (
                ResolvedTarget::Branch {
                    id: id_old,
                    scope: scope_old,
                    branch_path: p_old,
                    ..
                },
                ResolvedTarget::Branch {
                    id: id_new,
                    scope: scope_new,
                    branch_path: p_new,
                    ..
                },
            ) => {
                if id_old != id_new {
                    return Err(VfsError::CrossMount);
                }
                if p_old == scope_old {
                    return Err(VfsError::IsDirectory);
                }
                if p_new == scope_new {
                    return Err(VfsError::AlreadyExists);
                }
                self.root_backend_mut()
                    .ok_or(VfsError::NotFound)?
                    .hardlink_in(TreeRef::Branch(id_old), &p_old, &p_new, tick)?
            }
            (
                ResolvedTarget::Mount {
                    mount_point: mp_old,
                    rel_path: rel_old,
                    ..
                },
                ResolvedTarget::Mount {
                    mount_point: mp_new,
                    rel_path: rel_new,
                    ..
                },
            ) => {
                if mp_old != mp_new {
                    return Err(VfsError::CrossMount);
                }
                if rel_old == "/" {
                    return Err(VfsError::IsDirectory);
                }
                if rel_new == "/" {
                    return Err(VfsError::AlreadyExists);
                }
                self.mounts
                    .get_mut(&mp_old)
                    .ok_or(VfsError::NotFound)?
                    .hardlink(&rel_old, &rel_new, tick)?
            }
            _ => return Err(VfsError::CrossMount),
        };
        self.bump_mutation_epoch();
        Ok(stat)
    }

    /// Discards unallocated free blocks on the mount covering `path`, returning blocks trimmed.
    pub fn trim(&mut self, client: ClientId, path: &str) -> Result<u64, VfsError> {
        match self.resolve_path(client, path, VfsRights::WRITE, ResolveMode::FollowExisting)? {
            ResolvedTarget::MissionsRoot | ResolvedTarget::Branch { .. } => {
                Err(VfsError::Unsupported)
            }
            ResolvedTarget::Mount { mount_point, .. } => self
                .mounts
                .get_mut(&mount_point)
                .ok_or(VfsError::NotFound)?
                .trim(),
        }
    }

    /// Lists directory entries at `path`.
    pub fn readdir(&self, client: ClientId, path: &str) -> Result<Vec<DirEntry>, VfsError> {
        match self.resolve_path(client, path, VfsRights::READ, ResolveMode::FollowExisting)? {
            ResolvedTarget::MissionsRoot => self.missions_root_readdir(),
            ResolvedTarget::Branch {
                id, branch_path, ..
            } => self
                .root_backend()
                .ok_or(VfsError::NotFound)?
                .readdir_in(TreeRef::Branch(id), &branch_path),
            ResolvedTarget::Mount {
                mount_point,
                rel_path,
                ..
            } => self
                .mounts
                .get(&mount_point)
                .ok_or(VfsError::NotFound)?
                .readdir(&rel_path),
        }
    }

    /// Creates a new directory at `path`.
    pub fn mkdir(&mut self, client: ClientId, path: &str, tick: u64) -> Result<Stat, VfsError> {
        self.reject_direct_missions_mutation(client, path, VfsRights::CREATE)?;
        match self.resolve_path(client, path, VfsRights::CREATE, ResolveMode::NoFollowFinal)? {
            ResolvedTarget::MissionsRoot => Err(VfsError::AlreadyExists),
            ResolvedTarget::Branch {
                id,
                scope,
                branch_path,
                ..
            } => {
                if branch_path == scope {
                    return Err(VfsError::AlreadyExists);
                }
                self.root_backend_mut().ok_or(VfsError::NotFound)?.mkdir_in(
                    TreeRef::Branch(id),
                    &branch_path,
                    tick,
                )
            }
            ResolvedTarget::Mount {
                mount_point,
                rel_path,
                ..
            } => self
                .mounts
                .get_mut(&mount_point)
                .ok_or(VfsError::NotFound)?
                .mkdir(&rel_path, tick),
        }
    }

    /// Resizes an existing regular file at `path`.
    pub fn truncate(
        &mut self,
        client: ClientId,
        path: &str,
        new_size: u64,
        tick: u64,
    ) -> Result<(), VfsError> {
        match self.resolve_path(client, path, VfsRights::WRITE, ResolveMode::FollowExisting)? {
            ResolvedTarget::MissionsRoot => Err(VfsError::IsDirectory),
            ResolvedTarget::Branch {
                id,
                scope,
                branch_path,
                ..
            } => {
                if branch_path == scope {
                    return Err(VfsError::IsDirectory);
                }
                self.root_backend_mut()
                    .ok_or(VfsError::NotFound)?
                    .truncate_in(TreeRef::Branch(id), &branch_path, new_size, tick)
            }
            ResolvedTarget::Mount {
                mount_point,
                rel_path,
                ..
            } => self
                .mounts
                .get_mut(&mount_point)
                .ok_or(VfsError::NotFound)?
                .truncate(&rel_path, new_size, tick),
        }
    }

    /// Deletes a regular file or symbolic link at `path`.
    pub fn unlink(&mut self, client: ClientId, path: &str, tick: u64) -> Result<(), VfsError> {
        match self.resolve_path(client, path, VfsRights::DELETE, ResolveMode::NoFollowFinal)? {
            ResolvedTarget::MissionsRoot => return Err(VfsError::IsDirectory),
            ResolvedTarget::Branch {
                id,
                scope,
                branch_path,
                ..
            } => {
                if branch_path == scope {
                    return Err(VfsError::IsDirectory);
                }
                self.root_backend_mut()
                    .ok_or(VfsError::NotFound)?
                    .unlink_in(TreeRef::Branch(id), &branch_path, tick)?;
            }
            ResolvedTarget::Mount {
                mount_point,
                rel_path,
                ..
            } => {
                if rel_path == "/" {
                    return Err(VfsError::IsDirectory);
                }
                self.mounts
                    .get_mut(&mount_point)
                    .ok_or(VfsError::NotFound)?
                    .unlink(&rel_path, tick)?;
            }
        }
        self.bump_mutation_epoch();
        Ok(())
    }

    /// Deletes an empty directory at `path`.
    pub fn rmdir(&mut self, client: ClientId, path: &str, tick: u64) -> Result<(), VfsError> {
        match self.resolve_path(client, path, VfsRights::DELETE, ResolveMode::NoFollowFinal)? {
            ResolvedTarget::MissionsRoot => return Err(VfsError::ReadOnly),
            ResolvedTarget::Branch {
                id,
                scope,
                branch_path,
                ..
            } => {
                if branch_path == scope {
                    return Err(VfsError::Denied);
                }
                self.root_backend_mut()
                    .ok_or(VfsError::NotFound)?
                    .rmdir_in(TreeRef::Branch(id), &branch_path, tick)?;
            }
            ResolvedTarget::Mount {
                mount_point,
                rel_path,
                ..
            } => {
                if rel_path == "/" {
                    return Err(VfsError::Busy);
                }
                self.mounts
                    .get_mut(&mount_point)
                    .ok_or(VfsError::NotFound)?
                    .rmdir(&rel_path, tick)?;
            }
        }
        self.bump_mutation_epoch();
        Ok(())
    }

    /// Renames or moves `old_path` to `new_path` within the same mount or branch.
    pub fn rename(
        &mut self,
        client: ClientId,
        old_path: &str,
        new_path: &str,
        tick: u64,
    ) -> Result<(), VfsError> {
        let required = VfsRights::WRITE | VfsRights::DELETE;
        let old = self.resolve_path(client, old_path, required, ResolveMode::NoFollowFinal)?;
        let new = self.resolve_path(client, new_path, required, ResolveMode::NoFollowFinal)?;

        match (old, new) {
            (
                ResolvedTarget::Branch {
                    id: id_old,
                    scope: scope_old,
                    branch_path: p_old,
                    ..
                },
                ResolvedTarget::Branch {
                    id: id_new,
                    scope: scope_new,
                    branch_path: p_new,
                    ..
                },
            ) => {
                if id_old != id_new {
                    return Err(VfsError::CrossMount);
                }
                if p_old == scope_old || p_new == scope_new {
                    return Err(VfsError::InvalidArg);
                }
                self.root_backend_mut()
                    .ok_or(VfsError::NotFound)?
                    .rename_in(TreeRef::Branch(id_old), &p_old, &p_new, tick)?;
            }
            (
                ResolvedTarget::Mount {
                    mount_point: mp_old,
                    rel_path: rel_old,
                    ..
                },
                ResolvedTarget::Mount {
                    mount_point: mp_new,
                    rel_path: rel_new,
                    ..
                },
            ) => {
                if mp_old != mp_new {
                    return Err(VfsError::CrossMount);
                }
                if rel_old == "/" || rel_new == "/" {
                    return Err(VfsError::InvalidArg);
                }
                self.mounts
                    .get_mut(&mp_old)
                    .ok_or(VfsError::NotFound)?
                    .rename(&rel_old, &rel_new, tick)?;
            }
            _ => return Err(VfsError::CrossMount),
        }
        self.bump_mutation_epoch();
        Ok(())
    }

    /// Flushes the mount backing open descriptor `fd`.
    pub fn fsync(&mut self, client: ClientId, fd: Fd) -> Result<(), VfsError> {
        let mount_point = {
            let session = self.clients.get(&client).ok_or(VfsError::Denied)?;
            let handle = session.handles.get(&fd).ok_or(VfsError::BadHandle)?;
            if !handle_has_live_access(session.root.rights, handle.flags) {
                return Err(VfsError::Denied);
            }
            match &handle.target {
                HandleTarget::Mount { mount_point, .. } => mount_point.clone(),
                HandleTarget::Branch { .. } => String::from("/"),
            }
        };
        self.mounts
            .get_mut(&mount_point)
            .ok_or(VfsError::NotFound)?
            .sync()
    }

    /// Flushes the mount covering `path`.
    pub fn sync_path(&mut self, client: ClientId, path: &str) -> Result<(), VfsError> {
        let mp =
            match self.resolve_path(client, path, VfsRights::WRITE, ResolveMode::FollowExisting)? {
                ResolvedTarget::MissionsRoot | ResolvedTarget::Branch { .. } => String::from("/"),
                ResolvedTarget::Mount { mount_point, .. } => mount_point,
            };
        self.mounts.get_mut(&mp).ok_or(VfsError::NotFound)?.sync()?;
        if mp == crate::vault::VAULT_MOUNT_PATH {
            self.persist_vault_if_mounted(0)?;
        }
        Ok(())
    }

    /// Queries filesystem statistics for the mount covering `path`.
    pub fn statfs(&self, client: ClientId, path: &str) -> Result<FsStats, VfsError> {
        let mp =
            match self.resolve_path(client, path, VfsRights::READ, ResolveMode::FollowExisting)? {
                ResolvedTarget::MissionsRoot | ResolvedTarget::Branch { .. } => String::from("/"),
                ResolvedTarget::Mount { mount_point, .. } => mount_point,
            };
        Ok(self.mounts.get(&mp).ok_or(VfsError::NotFound)?.stats())
    }

    /// Creates an O(1) CoW snapshot on the mount covering `mount_path`.
    pub fn snapshot_create(
        &mut self,
        client: ClientId,
        mount_path: &str,
        name: &str,
        tick: u64,
    ) -> Result<SnapshotInfo, VfsError> {
        let mp = self.resolve_snapshot_mount(client, mount_path)?;
        self.mounts
            .get_mut(&mp)
            .ok_or(VfsError::NotFound)?
            .snapshot_create(name, tick)
    }

    /// Lists snapshots on the mount covering `mount_path`.
    pub fn snapshot_list(
        &self,
        client: ClientId,
        mount_path: &str,
    ) -> Result<Vec<SnapshotInfo>, VfsError> {
        let mp = self.resolve_snapshot_mount(client, mount_path)?;
        self.mounts
            .get(&mp)
            .ok_or(VfsError::NotFound)?
            .snapshot_list()
    }

    /// Rolls back the mount covering `mount_path` to snapshot `name`.
    pub fn snapshot_rollback(
        &mut self,
        client: ClientId,
        mount_path: &str,
        name: &str,
        tick: u64,
    ) -> Result<(), VfsError> {
        let mp = self.resolve_snapshot_mount(client, mount_path)?;
        self.mounts
            .get_mut(&mp)
            .ok_or(VfsError::NotFound)?
            .snapshot_rollback(name, tick)?;
        self.bump_mutation_epoch();
        Ok(())
    }

    /// Deletes snapshot `name` on the mount covering `mount_path`.
    pub fn snapshot_delete(
        &mut self,
        client: ClientId,
        mount_path: &str,
        name: &str,
    ) -> Result<(), VfsError> {
        let mp = self.resolve_snapshot_mount(client, mount_path)?;
        self.mounts
            .get_mut(&mp)
            .ok_or(VfsError::NotFound)?
            .snapshot_delete(name)
    }

    /// Computes a structural diff between two snapshots on the mount covering `mount_path`.
    pub fn snapshot_diff(
        &self,
        client: ClientId,
        mount_path: &str,
        from_snap: Option<&str>,
        to_snap: Option<&str>,
    ) -> Result<Vec<DiffEntry>, VfsError> {
        let mp = self.resolve_snapshot_mount(client, mount_path)?;
        self.mounts
            .get(&mp)
            .ok_or(VfsError::NotFound)?
            .snapshot_diff(from_snap, to_snap)
    }

    fn resolve_snapshot_mount(
        &self,
        client: ClientId,
        mount_path: &str,
    ) -> Result<String, VfsError> {
        match self.resolve_path(
            client,
            mount_path,
            VfsRights::SNAPSHOT,
            ResolveMode::FollowExisting,
        )? {
            ResolvedTarget::MissionsRoot | ResolvedTarget::Branch { .. } => {
                Err(VfsError::Unsupported)
            }
            ResolvedTarget::Mount { mount_point, .. } => Ok(mount_point),
        }
    }

    /// Rejects creating entries directly inside the virtual `/missions` directory (e.g.,
    /// `mkdir("/missions/foo")` or `open("/missions/999", CREATE)`).
    fn reject_direct_missions_mutation(
        &self,
        client: ClientId,
        raw_path: &str,
        required: VfsRights,
    ) -> Result<(), VfsError> {
        let root = self.client_root(client).ok_or(VfsError::Denied)?;
        let abs = root.resolve_and_check(raw_path, required)?;
        if let Some(Some((id_seg, tail))) = split_mission_path(&abs)
            && tail.is_empty()
        {
            let exists = parse_canonical_branch_id(id_seg)
                .and_then(|id| self.root_backend()?.branch_info(id).ok())
                .is_some();
            if !exists {
                return Err(VfsError::ReadOnly);
            }
        }
        Ok(())
    }

    pub(crate) fn resolve_mount(&self, abs_path: &str) -> Result<(String, String), VfsError> {
        let mut best: Option<&str> = None;
        for mount_point in self.mounts.keys() {
            if is_within_prefix(abs_path, mount_point)
                && best.is_none_or(|prev| mount_point.len() > prev.len())
            {
                best = Some(mount_point.as_str());
            }
        }
        let mp = best.ok_or(VfsError::NotFound)?;
        let rel = if mp == "/" {
            String::from(abs_path)
        } else if abs_path == mp {
            String::from("/")
        } else {
            String::from(&abs_path[mp.len()..])
        };
        Ok((String::from(mp), rel))
    }
}

const fn handle_has_live_access(live: VfsRights, flags: OpenFlags) -> bool {
    let read_ok = flags.contains(OpenFlags::READ) && live.contains(VfsRights::READ);
    let write_ok = flags.contains(OpenFlags::WRITE) && live.contains(VfsRights::WRITE);
    read_ok || write_ok
}

fn apply_signed_offset(base: u64, delta: i64) -> Result<u64, VfsError> {
    if delta >= 0 {
        base.checked_add(delta as u64).ok_or(VfsError::InvalidArg)
    } else {
        base.checked_sub(delta.unsigned_abs())
            .ok_or(VfsError::InvalidArg)
    }
}
