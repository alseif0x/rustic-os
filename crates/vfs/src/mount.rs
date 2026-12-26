// SPDX-License-Identifier: Apache-2.0
//! VFS mount table, longest-prefix routing, per-client sessions, and open file handles.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};

use rustic_rusticfs::{DiffEntry, DirEntry, FileKind, FsStats, SnapshotInfo, Stat};

use crate::backend::VfsBackend;
use crate::cap::{CapabilityRoot, VfsRights};
use crate::error::VfsError;
use crate::path::{is_within_prefix, normalize_path, split_parent_name, validate_path_chars};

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

struct OpenHandle {
    mount_point: String,
    rel_path: String,
    flags: OpenFlags,
    offset: u64,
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
}

impl Vfs {
    /// Creates an empty VFS with no mounts and no registered clients.
    pub fn new() -> Self {
        Self::default()
    }

    /// Mounts `backend` at canonical `mount_point` (e.g. `"/"`, `"/tmp"`, `"/fat"`).
    pub fn mount(
        &mut self,
        mount_point: &str,
        backend: Box<dyn VfsBackend>,
    ) -> Result<(), VfsError> {
        let norm = normalize_path(mount_point)?;
        if self.mounts.contains_key(&norm) {
            return Err(VfsError::AlreadyExists);
        }
        self.mounts.insert(norm, backend);
        Ok(())
    }

    /// Unmounts `mount_point` if no client holds an open handle inside that mount.
    pub fn unmount(&mut self, mount_point: &str) -> Result<Box<dyn VfsBackend>, VfsError> {
        let norm = normalize_path(mount_point)?;
        if !self.mounts.contains_key(&norm) {
            return Err(VfsError::NotFound);
        }
        for session in self.clients.values() {
            if session.handles.values().any(|h| h.mount_point == norm) {
                return Err(VfsError::Busy);
            }
        }
        self.mounts.remove(&norm).ok_or(VfsError::NotFound)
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

        let abs_path = self.authorize_path(client, path, required)?;
        let (mount_point, rel_path) = self.resolve_mount(&abs_path)?;
        self.check_symlink_confinement(client, &mount_point, &rel_path)?;
        let backend = self
            .mounts
            .get_mut(&mount_point)
            .ok_or(VfsError::NotFound)?;

        match backend.stat(&rel_path) {
            Ok(stat) => {
                if stat.kind == FileKind::Directory {
                    return Err(VfsError::IsDirectory);
                }
                if flags.contains(OpenFlags::CREATE) && flags.contains(OpenFlags::EXCLUSIVE) {
                    return Err(VfsError::AlreadyExists);
                }
                if flags.contains(OpenFlags::TRUNCATE) {
                    backend.truncate(&rel_path, 0, tick)?;
                }
            }
            Err(VfsError::NotFound) => {
                if flags.contains(OpenFlags::CREATE) {
                    backend.create_file(&rel_path, tick)?;
                } else {
                    return Err(VfsError::NotFound);
                }
            }
            Err(err) => return Err(err),
        }

        let session = self.clients.get_mut(&client).ok_or(VfsError::Denied)?;
        let fd = session.alloc_fd()?;
        session.handles.insert(
            fd,
            OpenHandle {
                mount_point,
                rel_path,
                flags,
                offset: 0,
            },
        );
        Ok(fd)
    }

    /// Reads bytes from open file `fd` into `out`, advancing the handle offset.
    pub fn read(&mut self, client: ClientId, fd: Fd, out: &mut [u8]) -> Result<usize, VfsError> {
        let (mount_point, rel_path, offset) = {
            let session = self.clients.get(&client).ok_or(VfsError::Denied)?;
            if !session.root.rights.contains(VfsRights::READ) {
                return Err(VfsError::Denied);
            }
            let handle = session.handles.get(&fd).ok_or(VfsError::BadHandle)?;
            if !handle.flags.contains(OpenFlags::READ) {
                return Err(VfsError::Denied);
            }
            (
                handle.mount_point.clone(),
                handle.rel_path.clone(),
                handle.offset,
            )
        };

        let backend = self.mounts.get(&mount_point).ok_or(VfsError::NotFound)?;
        let read_bytes = backend.read_at(&rel_path, offset, out)?;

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
        let (mount_point, rel_path, offset, append) = {
            let session = self.clients.get(&client).ok_or(VfsError::Denied)?;
            if !session.root.rights.contains(VfsRights::WRITE) {
                return Err(VfsError::Denied);
            }
            let handle = session.handles.get(&fd).ok_or(VfsError::BadHandle)?;
            if !handle.flags.contains(OpenFlags::WRITE) {
                return Err(VfsError::Denied);
            }
            (
                handle.mount_point.clone(),
                handle.rel_path.clone(),
                handle.offset,
                handle.flags.contains(OpenFlags::APPEND),
            )
        };

        let backend = self
            .mounts
            .get_mut(&mount_point)
            .ok_or(VfsError::NotFound)?;
        let write_offset = if append {
            backend.stat(&rel_path)?.size
        } else {
            offset
        };
        let written = backend.write_at(&rel_path, write_offset, data, tick)?;

        if let Some(session) = self.clients.get_mut(&client)
            && let Some(handle) = session.handles.get_mut(&fd)
        {
            handle.offset = write_offset.saturating_add(written as u64);
        }
        Ok(written)
    }

    /// Repositions the offset of open file `fd` and returns the new absolute offset.
    pub fn seek(&mut self, client: ClientId, fd: Fd, pos: SeekFrom) -> Result<u64, VfsError> {
        let (mount_point, rel_path, current_offset) = {
            let session = self.clients.get(&client).ok_or(VfsError::Denied)?;
            let handle = session.handles.get(&fd).ok_or(VfsError::BadHandle)?;
            if !handle_has_live_access(session.root.rights, handle.flags) {
                return Err(VfsError::Denied);
            }
            (
                handle.mount_point.clone(),
                handle.rel_path.clone(),
                handle.offset,
            )
        };

        let new_offset = match pos {
            SeekFrom::Start(off) => off,
            SeekFrom::Current(delta) => apply_signed_offset(current_offset, delta)?,
            SeekFrom::End(delta) => {
                let backend = self.mounts.get(&mount_point).ok_or(VfsError::NotFound)?;
                let size = backend.stat(&rel_path)?.size;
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
        let abs = self.authorize_path(client, path, VfsRights::READ)?;
        let (mp, rel) = self.resolve_mount(&abs)?;
        self.check_symlink_confinement(client, &mp, &rel)?;
        self.mounts.get(&mp).ok_or(VfsError::NotFound)?.stat(&rel)
    }

    /// Queries metadata for `path` without following the final component if it is a symlink.
    pub fn lstat(&self, client: ClientId, path: &str) -> Result<Stat, VfsError> {
        let abs = self.authorize_path(client, path, VfsRights::READ)?;
        let (mp, rel) = self.resolve_mount(&abs)?;
        self.mounts.get(&mp).ok_or(VfsError::NotFound)?.lstat(&rel)
    }

    /// Creates a symbolic link at `link_path` pointing to `target`.
    pub fn symlink(
        &mut self,
        client: ClientId,
        link_path: &str,
        target: &str,
        tick: u64,
    ) -> Result<Stat, VfsError> {
        let abs_link = self.authorize_path(client, link_path, VfsRights::CREATE)?;
        validate_path_chars(target)?;
        if let Some(root) = self.client_root(client)
            && root.prefix != "/"
        {
            let eff_target = if target.starts_with('/') {
                String::from(target)
            } else {
                let (parent, _) = split_parent_name(&abs_link)?;
                if parent == "/" {
                    format!("/{target}")
                } else {
                    format!("{parent}/{target}")
                }
            };
            root.resolve_and_check(&eff_target, VfsRights::NONE)?;
        }
        let (mp, rel) = self.resolve_mount(&abs_link)?;
        if rel == "/" {
            return Err(VfsError::AlreadyExists);
        }
        self.mounts
            .get_mut(&mp)
            .ok_or(VfsError::NotFound)?
            .symlink(&rel, target, tick)
    }

    /// Reads the raw UTF-8 target string of the symbolic link at `path`.
    pub fn readlink(&self, client: ClientId, path: &str) -> Result<String, VfsError> {
        let abs = self.authorize_path(client, path, VfsRights::READ)?;
        let (mp, rel) = self.resolve_mount(&abs)?;
        self.mounts
            .get(&mp)
            .ok_or(VfsError::NotFound)?
            .readlink(&rel)
    }

    /// Creates a hard link at `new_path` pointing to `existing_path` within the same mount.
    pub fn hardlink(
        &mut self,
        client: ClientId,
        existing_path: &str,
        new_path: &str,
        tick: u64,
    ) -> Result<Stat, VfsError> {
        let abs_existing = self.authorize_path(client, existing_path, VfsRights::READ)?;
        let abs_new = self.authorize_path(client, new_path, VfsRights::CREATE)?;
        let (mp_old, rel_old) = self.resolve_mount(&abs_existing)?;
        let (mp_new, rel_new) = self.resolve_mount(&abs_new)?;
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
            .hardlink(&rel_old, &rel_new, tick)
    }

    /// Discards unallocated free blocks on the mount covering `path`, returning blocks trimmed.
    pub fn trim(&mut self, client: ClientId, path: &str) -> Result<u64, VfsError> {
        let abs = self.authorize_path(client, path, VfsRights::WRITE)?;
        let (mp, _) = self.resolve_mount(&abs)?;
        self.mounts.get_mut(&mp).ok_or(VfsError::NotFound)?.trim()
    }

    /// Lists directory entries at `path`.
    pub fn readdir(&self, client: ClientId, path: &str) -> Result<Vec<DirEntry>, VfsError> {
        let abs = self.authorize_path(client, path, VfsRights::READ)?;
        let (mp, rel) = self.resolve_mount(&abs)?;
        self.check_symlink_confinement(client, &mp, &rel)?;
        self.mounts
            .get(&mp)
            .ok_or(VfsError::NotFound)?
            .readdir(&rel)
    }

    /// Creates a new directory at `path`.
    pub fn mkdir(&mut self, client: ClientId, path: &str, tick: u64) -> Result<Stat, VfsError> {
        let abs = self.authorize_path(client, path, VfsRights::CREATE)?;
        let (mp, rel) = self.resolve_mount(&abs)?;
        self.mounts
            .get_mut(&mp)
            .ok_or(VfsError::NotFound)?
            .mkdir(&rel, tick)
    }

    /// Resizes an existing regular file at `path`.
    pub fn truncate(
        &mut self,
        client: ClientId,
        path: &str,
        new_size: u64,
        tick: u64,
    ) -> Result<(), VfsError> {
        let abs = self.authorize_path(client, path, VfsRights::WRITE)?;
        let (mp, rel) = self.resolve_mount(&abs)?;
        self.check_symlink_confinement(client, &mp, &rel)?;
        self.mounts
            .get_mut(&mp)
            .ok_or(VfsError::NotFound)?
            .truncate(&rel, new_size, tick)
    }

    /// Deletes a regular file at `path`.
    pub fn unlink(&mut self, client: ClientId, path: &str, tick: u64) -> Result<(), VfsError> {
        let abs = self.authorize_path(client, path, VfsRights::DELETE)?;
        let (mp, rel) = self.resolve_mount(&abs)?;
        if rel == "/" {
            return Err(VfsError::IsDirectory);
        }
        self.mounts
            .get_mut(&mp)
            .ok_or(VfsError::NotFound)?
            .unlink(&rel, tick)
    }

    /// Deletes an empty directory at `path`.
    pub fn rmdir(&mut self, client: ClientId, path: &str, tick: u64) -> Result<(), VfsError> {
        let abs = self.authorize_path(client, path, VfsRights::DELETE)?;
        let (mp, rel) = self.resolve_mount(&abs)?;
        if rel == "/" {
            return Err(VfsError::Busy);
        }
        self.mounts
            .get_mut(&mp)
            .ok_or(VfsError::NotFound)?
            .rmdir(&rel, tick)
    }

    /// Renames or moves `old_path` to `new_path` within the same mount.
    pub fn rename(
        &mut self,
        client: ClientId,
        old_path: &str,
        new_path: &str,
        tick: u64,
    ) -> Result<(), VfsError> {
        let required = VfsRights::WRITE | VfsRights::DELETE;
        let abs_old = self.authorize_path(client, old_path, required)?;
        let abs_new = self.authorize_path(client, new_path, required)?;
        let (mp_old, rel_old) = self.resolve_mount(&abs_old)?;
        let (mp_new, rel_new) = self.resolve_mount(&abs_new)?;
        if mp_old != mp_new {
            return Err(VfsError::CrossMount);
        }
        if rel_old == "/" || rel_new == "/" {
            return Err(VfsError::InvalidArg);
        }
        self.mounts
            .get_mut(&mp_old)
            .ok_or(VfsError::NotFound)?
            .rename(&rel_old, &rel_new, tick)
    }

    /// Flushes the mount backing open descriptor `fd`.
    pub fn fsync(&mut self, client: ClientId, fd: Fd) -> Result<(), VfsError> {
        let mount_point = {
            let session = self.clients.get(&client).ok_or(VfsError::Denied)?;
            let handle = session.handles.get(&fd).ok_or(VfsError::BadHandle)?;
            if !handle_has_live_access(session.root.rights, handle.flags) {
                return Err(VfsError::Denied);
            }
            handle.mount_point.clone()
        };
        self.mounts
            .get_mut(&mount_point)
            .ok_or(VfsError::NotFound)?
            .sync()
    }

    /// Flushes the mount covering `path`.
    pub fn sync_path(&mut self, client: ClientId, path: &str) -> Result<(), VfsError> {
        let abs = self.authorize_path(client, path, VfsRights::WRITE)?;
        let (mp, _) = self.resolve_mount(&abs)?;
        self.mounts.get_mut(&mp).ok_or(VfsError::NotFound)?.sync()?;
        if mp == crate::vault::VAULT_MOUNT_PATH {
            self.persist_vault_if_mounted(0)?;
        }
        Ok(())
    }

    /// Queries filesystem statistics for the mount covering `path`.
    pub fn statfs(&self, client: ClientId, path: &str) -> Result<FsStats, VfsError> {
        let abs = self.authorize_path(client, path, VfsRights::READ)?;
        let (mp, _) = self.resolve_mount(&abs)?;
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
        let abs = self.authorize_path(client, mount_path, VfsRights::SNAPSHOT)?;
        let (mp, _) = self.resolve_mount(&abs)?;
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
        let abs = self.authorize_path(client, mount_path, VfsRights::SNAPSHOT)?;
        let (mp, _) = self.resolve_mount(&abs)?;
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
        let abs = self.authorize_path(client, mount_path, VfsRights::SNAPSHOT)?;
        let (mp, _) = self.resolve_mount(&abs)?;
        self.mounts
            .get_mut(&mp)
            .ok_or(VfsError::NotFound)?
            .snapshot_rollback(name, tick)
    }

    /// Deletes snapshot `name` on the mount covering `mount_path`.
    pub fn snapshot_delete(
        &mut self,
        client: ClientId,
        mount_path: &str,
        name: &str,
    ) -> Result<(), VfsError> {
        let abs = self.authorize_path(client, mount_path, VfsRights::SNAPSHOT)?;
        let (mp, _) = self.resolve_mount(&abs)?;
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
        let abs = self.authorize_path(client, mount_path, VfsRights::SNAPSHOT)?;
        let (mp, _) = self.resolve_mount(&abs)?;
        self.mounts
            .get(&mp)
            .ok_or(VfsError::NotFound)?
            .snapshot_diff(from_snap, to_snap)
    }

    fn authorize_path(
        &self,
        client: ClientId,
        path: &str,
        required: VfsRights,
    ) -> Result<String, VfsError> {
        let session = self.clients.get(&client).ok_or(VfsError::Denied)?;
        session.root.resolve_and_check(path, required)
    }

    /// Ensures a restricted client (`prefix != "/"`) cannot traverse a symlink escaping its
    /// ADR-0002 capability root.
    fn check_symlink_confinement(
        &self,
        client: ClientId,
        mount_point: &str,
        rel_path: &str,
    ) -> Result<(), VfsError> {
        let Some(root) = self.client_root(client) else {
            return Err(VfsError::Denied);
        };
        if root.prefix == "/" {
            return Ok(());
        }
        let Some(backend) = self.mounts.get(mount_point) else {
            return Ok(());
        };
        let mut cur_rel = String::from(rel_path);
        for _ in 0..=rustic_rusticfs::MAX_SYMLINK_DEPTH {
            match backend.lstat(&cur_rel) {
                Ok(st) if st.kind == FileKind::Symlink => {
                    let target = backend.readlink(&cur_rel)?;
                    let next_rel = if target.starts_with('/') {
                        normalize_path(&target)?
                    } else {
                        let parent = split_parent_name(&cur_rel).map_or("/", |(p, _)| p);
                        if parent == "/" {
                            normalize_path(&format!("/{target}"))?
                        } else {
                            normalize_path(&format!("{parent}/{target}"))?
                        }
                    };
                    let next_abs = if mount_point == "/" {
                        next_rel.clone()
                    } else if next_rel == "/" {
                        String::from(mount_point)
                    } else {
                        format!("{mount_point}{next_rel}")
                    };
                    if !is_within_prefix(&next_abs, &root.prefix) {
                        return Err(VfsError::Denied);
                    }
                    cur_rel = next_rel;
                }
                Ok(_) | Err(VfsError::NotFound) => return Ok(()),
                Err(err) => return Err(err),
            }
        }
        Err(VfsError::Loop)
    }

    fn resolve_mount(&self, abs_path: &str) -> Result<(String, String), VfsError> {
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
