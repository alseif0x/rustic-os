// SPDX-License-Identifier: Apache-2.0
//! In-memory `BrokerFs` test double shared across `rbus-broker` unit tests.

use super::*;
use alloc::collections::BTreeSet;

#[derive(Clone)]
pub(crate) struct MockSnapshot {
    pub(crate) info: SnapshotInfo,
    pub(crate) files: BTreeMap<String, Vec<u8>>,
    pub(crate) dirs: BTreeSet<String>,
}

#[derive(Clone, Default)]
pub(crate) struct MockFs {
    pub(crate) files: BTreeMap<String, Vec<u8>>,
    pub(crate) dirs: BTreeSet<String>,
    pub(crate) snapshots: BTreeMap<String, MockSnapshot>,
    pub(crate) vault_passphrase: Option<String>,
    pub(crate) vault_unlocked: bool,
    next_ino: u64,
    next_snap_id: u64,
}

impl MockFs {
    pub(crate) fn new() -> Self {
        let mut dirs = BTreeSet::new();
        dirs.insert(String::from("/"));
        Self {
            files: BTreeMap::new(),
            dirs,
            snapshots: BTreeMap::new(),
            vault_passphrase: None,
            vault_unlocked: false,
            next_ino: 2,
            next_snap_id: 1,
        }
    }

    pub(crate) fn seed_file(&mut self, path: &str, data: &[u8]) {
        let norm = normalize_workspace_path(path).unwrap();
        let mut cur = String::new();
        let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
        for part in &parts[..parts.len().saturating_sub(1)] {
            cur.push('/');
            cur.push_str(part);
            self.dirs.insert(cur.clone());
        }
        self.files.insert(norm, data.to_vec());
    }
}

impl BrokerFs for MockFs {
    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, VfsError> {
        if self.dirs.contains(path) {
            return Err(VfsError::IsDirectory);
        }
        self.files.get(path).cloned().ok_or(VfsError::NotFound)
    }

    fn write_file(&mut self, path: &str, data: &[u8], append: bool) -> Result<(), VfsError> {
        if self.dirs.contains(path) {
            return Err(VfsError::IsDirectory);
        }
        let parent = match path.rfind('/') {
            Some(0) | None => "/",
            Some(idx) => &path[..idx],
        };
        if !self.dirs.contains(parent) {
            return Err(VfsError::NotFound);
        }
        if append {
            self.files
                .entry(String::from(path))
                .or_default()
                .extend_from_slice(data);
        } else {
            self.files.insert(String::from(path), data.to_vec());
        }
        Ok(())
    }

    fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
        if !self.dirs.contains(path) {
            return Err(if self.files.contains_key(path) {
                VfsError::NotDirectory
            } else {
                VfsError::NotFound
            });
        }
        let prefix = if path == "/" {
            String::from("/")
        } else {
            format!("{path}/")
        };
        let mut out = Vec::new();
        for dir in &self.dirs {
            if let Some(rest) = dir.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                out.push(DirEntry {
                    name: String::from(rest),
                    ino: 10,
                    kind: FileKind::Directory,
                    size: 0,
                });
            }
        }
        for (file, bytes) in &self.files {
            if let Some(rest) = file.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                out.push(DirEntry {
                    name: String::from(rest),
                    ino: 20,
                    kind: FileKind::File,
                    size: bytes.len() as u64,
                });
            }
        }
        Ok(out)
    }

    fn stat(&mut self, path: &str) -> Result<Stat, VfsError> {
        if self.dirs.contains(path) {
            return Ok(Stat {
                ino: 1,
                kind: FileKind::Directory,
                size: 0,
                blocks: 0,
                mode: 0o755,
                links: 2,
                generation: 1,
                created_tick: 1,
                modified_tick: 1,
            });
        }
        let data = self.files.get(path).ok_or(VfsError::NotFound)?;
        Ok(Stat {
            ino: 2,
            kind: FileKind::File,
            size: data.len() as u64,
            blocks: (data.len() as u64).div_ceil(4096),
            mode: 0o644,
            links: 1,
            generation: 1,
            created_tick: 1,
            modified_tick: 1,
        })
    }

    fn mkdir(&mut self, path: &str) -> Result<u64, VfsError> {
        if self.dirs.contains(path) || self.files.contains_key(path) {
            return Err(VfsError::AlreadyExists);
        }
        let parent = match path.rfind('/') {
            Some(0) | None => "/",
            Some(idx) => &path[..idx],
        };
        if !self.dirs.contains(parent) {
            return Err(VfsError::NotFound);
        }
        self.dirs.insert(String::from(path));
        let ino = self.next_ino;
        self.next_ino += 1;
        Ok(ino)
    }

    fn unlink(&mut self, path: &str) -> Result<(), VfsError> {
        if self.dirs.contains(path) {
            return Err(VfsError::IsDirectory);
        }
        self.files.remove(path).ok_or(VfsError::NotFound)?;
        Ok(())
    }

    fn rmdir(&mut self, path: &str) -> Result<(), VfsError> {
        if path == "/" {
            return Err(VfsError::Denied);
        }
        if !self.dirs.contains(path) {
            return Err(if self.files.contains_key(path) {
                VfsError::NotDirectory
            } else {
                VfsError::NotFound
            });
        }
        let prefix = alloc::format!("{path}/");
        if self.files.keys().any(|k| k.starts_with(&prefix))
            || self.dirs.iter().any(|d| d.starts_with(&prefix))
        {
            return Err(VfsError::NotEmpty);
        }
        self.dirs.remove(path);
        Ok(())
    }

    fn rename(&mut self, old: &str, new: &str) -> Result<(), VfsError> {
        if old == "/" || new == "/" {
            return Err(VfsError::Denied);
        }
        let parent = match new.rfind('/') {
            Some(0) | None => "/",
            Some(idx) => &new[..idx],
        };
        if !self.dirs.contains(parent) {
            return Err(VfsError::NotFound);
        }
        if let Some(bytes) = self.files.remove(old) {
            self.files.insert(String::from(new), bytes);
            return Ok(());
        }
        if self.dirs.remove(old) {
            self.dirs.insert(String::from(new));
            return Ok(());
        }
        Err(VfsError::NotFound)
    }

    fn snap_create(&mut self, _path: &str, name: &str) -> Result<(u64, u64), VfsError> {
        if name.is_empty() || name.contains('/') {
            return Err(VfsError::InvalidName);
        }
        if self.snapshots.contains_key(name) {
            return Err(VfsError::SnapshotExists);
        }
        let id = self.next_snap_id;
        self.next_snap_id += 1;
        let info = SnapshotInfo {
            id,
            name: String::from(name),
            root_tree_block: id,
            generation: id,
            created_tick: id * 10,
        };
        self.snapshots.insert(
            String::from(name),
            MockSnapshot {
                info,
                files: self.files.clone(),
                dirs: self.dirs.clone(),
            },
        );
        Ok((id, id))
    }

    fn snap_list(&mut self, _path: &str) -> Result<Vec<SnapshotInfo>, VfsError> {
        Ok(self
            .snapshots
            .values()
            .map(|snap| snap.info.clone())
            .collect())
    }

    fn snap_diff(
        &mut self,
        _path: &str,
        from: Option<&str>,
        to: Option<&str>,
    ) -> Result<Vec<DiffEntry>, VfsError> {
        let left = match from {
            Some(name) => {
                &self
                    .snapshots
                    .get(name)
                    .ok_or(VfsError::SnapshotNotFound)?
                    .files
            }
            None => &self.files,
        };
        let right = match to {
            Some(name) => {
                &self
                    .snapshots
                    .get(name)
                    .ok_or(VfsError::SnapshotNotFound)?
                    .files
            }
            None => &self.files,
        };
        let mut diffs = Vec::new();
        for (path, data) in right {
            match left.get(path) {
                None => diffs.push(DiffEntry {
                    path: path.clone(),
                    ino: 2,
                    kind: DiffKind::Added,
                    file_kind: FileKind::File,
                }),
                Some(prev) if prev != data => diffs.push(DiffEntry {
                    path: path.clone(),
                    ino: 2,
                    kind: DiffKind::Modified,
                    file_kind: FileKind::File,
                }),
                Some(_) => {}
            }
        }
        for path in left.keys() {
            if !right.contains_key(path) {
                diffs.push(DiffEntry {
                    path: path.clone(),
                    ino: 2,
                    kind: DiffKind::Removed,
                    file_kind: FileKind::File,
                });
            }
        }
        Ok(diffs)
    }

    fn snap_rollback(&mut self, _path: &str, name: &str) -> Result<(), VfsError> {
        let snap = self
            .snapshots
            .get(name)
            .ok_or(VfsError::SnapshotNotFound)?
            .clone();
        self.files = snap.files;
        self.dirs = snap.dirs;
        Ok(())
    }

    fn snap_delete(&mut self, _path: &str, name: &str) -> Result<(), VfsError> {
        self.snapshots
            .remove(name)
            .ok_or(VfsError::SnapshotNotFound)?;
        Ok(())
    }

    fn vault_unlock(&mut self, passphrase: &str) -> Result<(bool, u64), VfsError> {
        if passphrase.is_empty() {
            return Err(VfsError::InvalidArg);
        }
        if self.vault_unlocked {
            return Err(VfsError::AlreadyExists);
        }
        match self.vault_passphrase.as_deref() {
            None => {
                self.vault_passphrase = Some(String::from(passphrase));
                self.vault_unlocked = true;
                self.dirs.insert(String::from("/vault"));
                Ok((true, 94))
            }
            Some(expected) if expected == passphrase => {
                self.vault_unlocked = true;
                self.dirs.insert(String::from("/vault"));
                Ok((false, 94))
            }
            Some(_) => Err(VfsError::Denied),
        }
    }

    fn vault_lock(&mut self) -> Result<u64, VfsError> {
        if !self.vault_unlocked {
            return Err(VfsError::NotFound);
        }
        self.vault_unlocked = false;
        self.dirs.remove("/vault");
        Ok(96 * 4096)
    }

    fn vault_status(&mut self) -> Result<(bool, bool, u64), VfsError> {
        Ok((
            self.vault_unlocked,
            self.vault_passphrase.is_some(),
            if self.vault_unlocked { 94 } else { 0 },
        ))
    }
}
