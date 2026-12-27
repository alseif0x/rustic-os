// SPDX-License-Identifier: Apache-2.0
//! In-memory `BrokerFs` test double shared across `rbus-broker` unit tests, with per-file
//! `Stat.generation` tracking, `/missions/<branch_id>/...` path routing, and RusticFS-equivalent
//! writable CoW folder branch semantics.

use super::*;
use alloc::collections::{BTreeMap, BTreeSet};
use rustic_agent::path_within_scope;
use rustic_sdk::vfs::{
    BranchId, BranchInfo, BranchState, BranchStatus, BranchUsage, Change, ChangeKind, Conflict,
    ConflictReason, MergeOutcome, Version,
};

#[derive(Clone)]
pub(crate) struct MockSnapshot {
    pub(crate) info: SnapshotInfo,
    pub(crate) files: BTreeMap<String, Vec<u8>>,
    pub(crate) dirs: BTreeSet<String>,
    pub(crate) file_gens: BTreeMap<String, u64>,
    pub(crate) file_inos: BTreeMap<String, u64>,
}

#[derive(Clone)]
pub(crate) struct MockBranchTree {
    pub(crate) files: BTreeMap<String, Vec<u8>>,
    pub(crate) dirs: BTreeSet<String>,
    pub(crate) file_gens: BTreeMap<String, u64>,
    pub(crate) file_inos: BTreeMap<String, u64>,
}

#[derive(Clone)]
pub(crate) struct MockBranch {
    pub(crate) id: BranchId,
    pub(crate) state: BranchState,
    pub(crate) scope: String,
    pub(crate) generation: u64,
    pub(crate) started_tick: u64,
    pub(crate) base: MockBranchTree,
    pub(crate) head: MockBranchTree,
}

impl MockBranch {
    pub(crate) fn info(&self) -> BranchInfo {
        BranchInfo {
            id: self.id,
            state: self.state,
            scope: self.scope.clone(),
            generation: self.generation,
            started_tick: self.started_tick,
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct MockFs {
    pub(crate) files: BTreeMap<String, Vec<u8>>,
    pub(crate) dirs: BTreeSet<String>,
    pub(crate) file_gens: BTreeMap<String, u64>,
    pub(crate) file_inos: BTreeMap<String, u64>,
    pub(crate) snapshots: BTreeMap<String, MockSnapshot>,
    pub(crate) branches: BTreeMap<BranchId, MockBranch>,
    pub(crate) vault_passphrase: Option<String>,
    pub(crate) vault_unlocked: bool,
    next_ino: u64,
    next_snap_id: u64,
    next_branch_id: BranchId,
    live_gen: u64,
}

fn parent_of(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) | None => "/",
        Some(idx) => &path[..idx],
    }
}

fn ensure_parents_set(dirs: &mut BTreeSet<String>, path: &str) {
    let mut cur = String::new();
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    for part in &parts[..parts.len().saturating_sub(1)] {
        cur.push('/');
        cur.push_str(part);
        dirs.insert(cur.clone());
    }
}

fn parse_mission_branch_path(path: &str) -> Option<Option<(BranchId, String)>> {
    if path == "/missions" {
        return Some(None);
    }
    let rest = path.strip_prefix("/missions/")?;
    let (id_part, tail) = match rest.split_once('/') {
        Some((id, t)) => (id, t),
        None => (rest, ""),
    };
    if id_part.is_empty()
        || (id_part.len() > 1 && id_part.starts_with('0'))
        || !id_part.bytes().all(|b| b.is_ascii_digit())
    {
        return Some(Some((0, String::from(tail))));
    }
    let id = id_part.parse::<BranchId>().unwrap_or(0);
    Some(Some((id, String::from(tail))))
}

fn join_branch_scope_path(scope: &str, tail: &str) -> String {
    if tail.is_empty() {
        String::from(scope)
    } else if scope == "/" {
        format!("/{tail}")
    } else {
        format!("{scope}/{tail}")
    }
}

fn diff_trees(base: &MockBranchTree, head: &MockBranchTree, scope: &str) -> Vec<Change> {
    let mut out = Vec::new();
    let mut all_paths: BTreeSet<&String> = BTreeSet::new();
    for p in base.files.keys().chain(head.files.keys()) {
        if path_within_scope(p, scope) {
            all_paths.insert(p);
        }
    }
    for path in all_paths {
        let old_data = base.files.get(path);
        let new_data = head.files.get(path);
        let old_ver = old_data.map(|d| Version {
            ino: base.file_inos.get(path).copied().unwrap_or(2),
            size: d.len() as u64,
            generation: base.file_gens.get(path).copied().unwrap_or(1),
        });
        let new_ver = new_data.map(|d| Version {
            ino: head.file_inos.get(path).copied().unwrap_or(2),
            size: d.len() as u64,
            generation: head.file_gens.get(path).copied().unwrap_or(1),
        });
        match (old_data, new_data) {
            (None, Some(_)) => out.push(Change {
                path: path.clone(),
                old_path: None,
                kind: ChangeKind::Added,
                file_kind: FileKind::File,
                old: None,
                new: new_ver,
            }),
            (Some(_), None) => out.push(Change {
                path: path.clone(),
                old_path: None,
                kind: ChangeKind::Removed,
                file_kind: FileKind::File,
                old: old_ver,
                new: None,
            }),
            (Some(a), Some(b)) if a != b || old_ver != new_ver => out.push(Change {
                path: path.clone(),
                old_path: None,
                kind: ChangeKind::Modified,
                file_kind: FileKind::File,
                old: old_ver,
                new: new_ver,
            }),
            _ => {}
        }
    }
    out
}

impl MockFs {
    pub(crate) fn new() -> Self {
        let mut dirs = BTreeSet::new();
        dirs.insert(String::from("/"));
        Self {
            files: BTreeMap::new(),
            dirs,
            file_gens: BTreeMap::new(),
            file_inos: BTreeMap::new(),
            snapshots: BTreeMap::new(),
            branches: BTreeMap::new(),
            vault_passphrase: None,
            vault_unlocked: false,
            next_ino: 2,
            next_snap_id: 1,
            next_branch_id: 1,
            live_gen: 1,
        }
    }

    pub(crate) fn seed_file(&mut self, path: &str, data: &[u8]) {
        let norm = normalize_workspace_path(path).unwrap();
        ensure_parents_set(&mut self.dirs, &norm);
        let ino = *self.file_inos.entry(norm.clone()).or_insert_with(|| {
            let n = self.next_ino;
            self.next_ino += 1;
            n
        });
        let _ = ino;
        self.files.insert(norm.clone(), data.to_vec());
        self.file_gens.insert(norm, 1);
    }

    fn snapshot_scope_tree(&self, scope: &str) -> MockBranchTree {
        let mut files = BTreeMap::new();
        let mut dirs = BTreeSet::new();
        let mut file_gens = BTreeMap::new();
        let mut file_inos = BTreeMap::new();
        for d in &self.dirs {
            if path_within_scope(d, scope) || path_within_scope(scope, d) {
                dirs.insert(d.clone());
            }
        }
        for (p, data) in &self.files {
            if path_within_scope(p, scope) {
                files.insert(p.clone(), data.clone());
                file_gens.insert(p.clone(), self.file_gens.get(p).copied().unwrap_or(1));
                file_inos.insert(p.clone(), self.file_inos.get(p).copied().unwrap_or(2));
            }
        }
        MockBranchTree {
            files,
            dirs,
            file_gens,
            file_inos,
        }
    }

    fn live_tree_snapshot(&self, scope: &str) -> MockBranchTree {
        self.snapshot_scope_tree(scope)
    }

    fn readdir_tree(
        dirs: &BTreeSet<String>,
        files: &BTreeMap<String, Vec<u8>>,
        file_inos: &BTreeMap<String, u64>,
        path: &str,
    ) -> Result<Vec<DirEntry>, VfsError> {
        if !dirs.contains(path) {
            return Err(if files.contains_key(path) {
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
        for dir in dirs {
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
        for (file, bytes) in files {
            if let Some(rest) = file.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                out.push(DirEntry {
                    name: String::from(rest),
                    ino: file_inos.get(file).copied().unwrap_or(20),
                    kind: FileKind::File,
                    size: bytes.len() as u64,
                });
            }
        }
        Ok(out)
    }

    fn stat_tree(
        dirs: &BTreeSet<String>,
        files: &BTreeMap<String, Vec<u8>>,
        file_gens: &BTreeMap<String, u64>,
        file_inos: &BTreeMap<String, u64>,
        path: &str,
    ) -> Result<Stat, VfsError> {
        if dirs.contains(path) {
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
        let data = files.get(path).ok_or(VfsError::NotFound)?;
        Ok(Stat {
            ino: file_inos.get(path).copied().unwrap_or(2),
            kind: FileKind::File,
            size: data.len() as u64,
            blocks: (data.len() as u64).div_ceil(4096),
            mode: 0o644,
            links: 1,
            generation: file_gens.get(path).copied().unwrap_or(1),
            created_tick: 1,
            modified_tick: 1,
        })
    }
}

impl BrokerFs for MockFs {
    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, VfsError> {
        if let Some(parsed) = parse_mission_branch_path(path) {
            let Some((id, tail)) = parsed else {
                return Err(VfsError::IsDirectory);
            };
            let br = self.branches.get(&id).ok_or(VfsError::NotFound)?;
            let bp = join_branch_scope_path(&br.scope, &tail);
            if br.head.dirs.contains(&bp) {
                return Err(VfsError::IsDirectory);
            }
            return br.head.files.get(&bp).cloned().ok_or(VfsError::NotFound);
        }
        if self.dirs.contains(path) {
            return Err(VfsError::IsDirectory);
        }
        self.files.get(path).cloned().ok_or(VfsError::NotFound)
    }

    fn write_file(&mut self, path: &str, data: &[u8], append: bool) -> Result<(), VfsError> {
        if let Some(parsed) = parse_mission_branch_path(path) {
            let Some((id, tail)) = parsed else {
                return Err(VfsError::ReadOnly);
            };
            let next_ino = &mut self.next_ino;
            let br = self.branches.get_mut(&id).ok_or(VfsError::NotFound)?;
            if br.state != BranchState::Open {
                return Err(VfsError::ReadOnly);
            }
            let bp = join_branch_scope_path(&br.scope, &tail);
            if !path_within_scope(&bp, &br.scope) {
                return Err(VfsError::Denied);
            }
            if br.head.dirs.contains(&bp) {
                return Err(VfsError::IsDirectory);
            }
            if !br.head.dirs.contains(parent_of(&bp)) {
                return Err(VfsError::NotFound);
            }
            if append {
                br.head
                    .files
                    .entry(bp.clone())
                    .or_default()
                    .extend_from_slice(data);
            } else {
                br.head.files.insert(bp.clone(), data.to_vec());
            }
            br.head.file_inos.entry(bp.clone()).or_insert_with(|| {
                let n = *next_ino;
                *next_ino += 1;
                n
            });
            let next_g = br.head.file_gens.get(&bp).copied().unwrap_or(0) + 1;
            br.head.file_gens.insert(bp, next_g);
            br.generation = br.generation.saturating_add(1);
            return Ok(());
        }
        if self.dirs.contains(path) {
            return Err(VfsError::IsDirectory);
        }
        if !self.dirs.contains(parent_of(path)) {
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
        self.file_inos.entry(String::from(path)).or_insert_with(|| {
            let n = self.next_ino;
            self.next_ino += 1;
            n
        });
        let next_g = self.file_gens.get(path).copied().unwrap_or(0) + 1;
        self.file_gens.insert(String::from(path), next_g);
        self.live_gen = self.live_gen.saturating_add(1);
        Ok(())
    }

    fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
        if let Some(parsed) = parse_mission_branch_path(path) {
            return match parsed {
                None => Ok(self
                    .branches
                    .keys()
                    .map(|id| DirEntry {
                        name: format!("{id}"),
                        ino: *id,
                        kind: FileKind::Directory,
                        size: 0,
                    })
                    .collect()),
                Some((id, tail)) => {
                    let br = self.branches.get(&id).ok_or(VfsError::NotFound)?;
                    let bp = join_branch_scope_path(&br.scope, &tail);
                    Self::readdir_tree(&br.head.dirs, &br.head.files, &br.head.file_inos, &bp)
                }
            };
        }
        Self::readdir_tree(&self.dirs, &self.files, &self.file_inos, path)
    }

    fn stat(&mut self, path: &str) -> Result<Stat, VfsError> {
        if let Some(parsed) = parse_mission_branch_path(path) {
            return match parsed {
                None => Ok(Stat {
                    ino: 0xFFFF_FFFF_FFFF_0001,
                    kind: FileKind::Directory,
                    size: 0,
                    blocks: 0,
                    mode: 0o555,
                    links: 2 + self.branches.len() as u32,
                    generation: self.live_gen,
                    created_tick: 0,
                    modified_tick: 0,
                }),
                Some((id, tail)) => {
                    let br = self.branches.get(&id).ok_or(VfsError::NotFound)?;
                    let bp = join_branch_scope_path(&br.scope, &tail);
                    Self::stat_tree(
                        &br.head.dirs,
                        &br.head.files,
                        &br.head.file_gens,
                        &br.head.file_inos,
                        &bp,
                    )
                }
            };
        }
        Self::stat_tree(
            &self.dirs,
            &self.files,
            &self.file_gens,
            &self.file_inos,
            path,
        )
    }

    fn mkdir(&mut self, path: &str) -> Result<u64, VfsError> {
        if let Some(parsed) = parse_mission_branch_path(path) {
            let Some((id, tail)) = parsed else {
                return Err(VfsError::ReadOnly);
            };
            let next_ino = &mut self.next_ino;
            let br = self.branches.get_mut(&id).ok_or(VfsError::NotFound)?;
            if br.state != BranchState::Open {
                return Err(VfsError::ReadOnly);
            }
            let bp = join_branch_scope_path(&br.scope, &tail);
            if br.head.dirs.contains(&bp) || br.head.files.contains_key(&bp) {
                return Err(VfsError::AlreadyExists);
            }
            if !br.head.dirs.contains(parent_of(&bp)) {
                return Err(VfsError::NotFound);
            }
            br.head.dirs.insert(bp);
            br.generation = br.generation.saturating_add(1);
            let ino = *next_ino;
            *next_ino += 1;
            return Ok(ino);
        }
        if self.dirs.contains(path) || self.files.contains_key(path) {
            return Err(VfsError::AlreadyExists);
        }
        if !self.dirs.contains(parent_of(path)) {
            return Err(VfsError::NotFound);
        }
        self.dirs.insert(String::from(path));
        let ino = self.next_ino;
        self.next_ino += 1;
        Ok(ino)
    }

    fn unlink(&mut self, path: &str) -> Result<(), VfsError> {
        if let Some(parsed) = parse_mission_branch_path(path) {
            let Some((id, tail)) = parsed else {
                return Err(VfsError::ReadOnly);
            };
            let br = self.branches.get_mut(&id).ok_or(VfsError::NotFound)?;
            if br.state != BranchState::Open {
                return Err(VfsError::ReadOnly);
            }
            let bp = join_branch_scope_path(&br.scope, &tail);
            if br.head.dirs.contains(&bp) {
                return Err(VfsError::IsDirectory);
            }
            br.head.files.remove(&bp).ok_or(VfsError::NotFound)?;
            br.head.file_gens.remove(&bp);
            br.head.file_inos.remove(&bp);
            br.generation = br.generation.saturating_add(1);
            return Ok(());
        }
        if self.dirs.contains(path) {
            return Err(VfsError::IsDirectory);
        }
        self.files.remove(path).ok_or(VfsError::NotFound)?;
        self.file_gens.remove(path);
        self.file_inos.remove(path);
        self.live_gen = self.live_gen.saturating_add(1);
        Ok(())
    }

    fn rmdir(&mut self, path: &str) -> Result<(), VfsError> {
        if let Some(parsed) = parse_mission_branch_path(path) {
            let Some((id, tail)) = parsed else {
                return Err(VfsError::ReadOnly);
            };
            let br = self.branches.get_mut(&id).ok_or(VfsError::NotFound)?;
            if br.state != BranchState::Open {
                return Err(VfsError::ReadOnly);
            }
            let bp = join_branch_scope_path(&br.scope, &tail);
            if bp == br.scope {
                return Err(VfsError::Denied);
            }
            if !br.head.dirs.contains(&bp) {
                return Err(if br.head.files.contains_key(&bp) {
                    VfsError::NotDirectory
                } else {
                    VfsError::NotFound
                });
            }
            let prefix = format!("{bp}/");
            if br.head.files.keys().any(|k| k.starts_with(&prefix))
                || br.head.dirs.iter().any(|d| d.starts_with(&prefix))
            {
                return Err(VfsError::NotEmpty);
            }
            br.head.dirs.remove(&bp);
            br.generation = br.generation.saturating_add(1);
            return Ok(());
        }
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
        if let (Some(Some((id_a, tail_a))), Some(Some((id_b, tail_b)))) = (
            parse_mission_branch_path(old),
            parse_mission_branch_path(new),
        ) {
            if id_a != id_b {
                return Err(VfsError::CrossMount);
            }
            let br = self.branches.get_mut(&id_a).ok_or(VfsError::NotFound)?;
            if br.state != BranchState::Open {
                return Err(VfsError::ReadOnly);
            }
            let bp_old = join_branch_scope_path(&br.scope, &tail_a);
            let bp_new = join_branch_scope_path(&br.scope, &tail_b);
            if !br.head.dirs.contains(parent_of(&bp_new)) {
                return Err(VfsError::NotFound);
            }
            if let Some(bytes) = br.head.files.remove(&bp_old) {
                let ino = br.head.file_inos.remove(&bp_old).unwrap_or(2);
                let g = br.head.file_gens.remove(&bp_old).unwrap_or(1) + 1;
                br.head.files.insert(bp_new.clone(), bytes);
                br.head.file_inos.insert(bp_new.clone(), ino);
                br.head.file_gens.insert(bp_new, g);
                br.generation = br.generation.saturating_add(1);
                return Ok(());
            }
            if br.head.dirs.remove(&bp_old) {
                br.head.dirs.insert(bp_new);
                br.generation = br.generation.saturating_add(1);
                return Ok(());
            }
            return Err(VfsError::NotFound);
        }
        if parse_mission_branch_path(old).is_some() || parse_mission_branch_path(new).is_some() {
            return Err(VfsError::CrossMount);
        }
        if old == "/" || new == "/" {
            return Err(VfsError::Denied);
        }
        if !self.dirs.contains(parent_of(new)) {
            return Err(VfsError::NotFound);
        }
        if let Some(bytes) = self.files.remove(old) {
            let ino = self.file_inos.remove(old).unwrap_or(2);
            let g = self.file_gens.remove(old).unwrap_or(1) + 1;
            self.files.insert(String::from(new), bytes);
            self.file_inos.insert(String::from(new), ino);
            self.file_gens.insert(String::from(new), g);
            self.live_gen = self.live_gen.saturating_add(1);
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
                file_gens: self.file_gens.clone(),
                file_inos: self.file_inos.clone(),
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
        self.file_gens = snap.file_gens;
        self.file_inos = snap.file_inos;
        self.live_gen = self.live_gen.saturating_add(1);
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

    fn branch_create(&mut self, scope: &str) -> Result<BranchInfo, VfsError> {
        let norm = normalize_workspace_path(scope).map_err(|_| VfsError::InvalidPath)?;
        if norm == "/vault" || norm.starts_with("/vault/") {
            return Err(VfsError::Unsupported);
        }
        if !self.dirs.contains(&norm) {
            return Err(if self.files.contains_key(&norm) {
                VfsError::NotDirectory
            } else {
                VfsError::NotFound
            });
        }
        let id = self.next_branch_id;
        self.next_branch_id = self.next_branch_id.saturating_add(1);
        let tree = self.snapshot_scope_tree(&norm);
        let br = MockBranch {
            id,
            state: BranchState::Open,
            scope: norm,
            generation: 1,
            started_tick: 1,
            base: tree.clone(),
            head: tree,
        };
        let info = br.info();
        self.branches.insert(id, br);
        Ok(info)
    }

    fn branch_list(&mut self) -> Result<Vec<BranchInfo>, VfsError> {
        Ok(self.branches.values().map(MockBranch::info).collect())
    }

    fn branch_info(&mut self, branch_id: BranchId) -> Result<BranchStatus, VfsError> {
        let br = self.branches.get(&branch_id).ok_or(VfsError::NotFound)?;
        let changes = diff_trees(&br.base, &br.head, &br.scope);
        let own_blocks = changes.len() as u64;
        Ok(BranchStatus {
            info: br.info(),
            usage: BranchUsage {
                own_blocks,
                reclaimable_blocks: own_blocks,
            },
        })
    }

    fn branch_changes(&mut self, branch_id: BranchId) -> Result<Vec<Change>, VfsError> {
        let br = self.branches.get(&branch_id).ok_or(VfsError::NotFound)?;
        Ok(diff_trees(&br.base, &br.head, &br.scope))
    }

    fn branch_seal(&mut self, branch_id: BranchId) -> Result<u64, VfsError> {
        let br = self
            .branches
            .get_mut(&branch_id)
            .ok_or(VfsError::NotFound)?;
        if br.state != BranchState::Open {
            return Err(VfsError::ReadOnly);
        }
        br.state = BranchState::Sealed;
        Ok(br.generation)
    }

    fn branch_unseal(&mut self, branch_id: BranchId) -> Result<(), VfsError> {
        let br = self
            .branches
            .get_mut(&branch_id)
            .ok_or(VfsError::NotFound)?;
        if br.state != BranchState::Sealed {
            return Err(VfsError::ReadOnly);
        }
        br.state = BranchState::Open;
        Ok(())
    }

    fn branch_merge(
        &mut self,
        branch_id: BranchId,
        expected_generation: u64,
    ) -> Result<MergeOutcome, VfsError> {
        let br = self
            .branches
            .get(&branch_id)
            .ok_or(VfsError::NotFound)?
            .clone();
        if br.state == BranchState::Merged {
            return Err(VfsError::ReadOnly);
        }
        if br.generation != expected_generation {
            return Ok(MergeOutcome::HeadMoved {
                generation: br.generation,
            });
        }
        let changes = diff_trees(&br.base, &br.head, &br.scope);
        let mut conflicts = Vec::new();
        for chg in &changes {
            match chg.kind {
                ChangeKind::Added => {
                    if self.files.contains_key(&chg.path) || self.dirs.contains(&chg.path) {
                        conflicts.push(Conflict {
                            path: chg.path.clone(),
                            reason: ConflictReason::NameTaken,
                        });
                    }
                }
                ChangeKind::Modified | ChangeKind::Removed | ChangeKind::Moved { .. } => {
                    let base_data = br.base.files.get(&chg.path);
                    let base_gen = br.base.file_gens.get(&chg.path).copied();
                    let live_data = self.files.get(&chg.path);
                    let live_gen = self.file_gens.get(&chg.path).copied();
                    if live_data != base_data || live_gen != base_gen {
                        conflicts.push(Conflict {
                            path: chg.path.clone(),
                            reason: ConflictReason::BothChanged,
                        });
                    }
                }
            }
        }
        if !conflicts.is_empty() {
            return Ok(MergeOutcome::Conflicts(conflicts));
        }

        let before = self.live_tree_snapshot(&br.scope);
        for d in &br.head.dirs {
            if path_within_scope(d, &br.scope) {
                self.dirs.insert(d.clone());
            }
        }
        for chg in &changes {
            match chg.kind {
                ChangeKind::Added | ChangeKind::Modified | ChangeKind::Moved { .. } => {
                    if let Some(data) = br.head.files.get(&chg.path) {
                        ensure_parents_set(&mut self.dirs, &chg.path);
                        self.files.insert(chg.path.clone(), data.clone());
                        self.file_inos.entry(chg.path.clone()).or_insert_with(|| {
                            let n = self.next_ino;
                            self.next_ino += 1;
                            n
                        });
                        let next_g = self.file_gens.get(&chg.path).copied().unwrap_or(0) + 1;
                        self.file_gens.insert(chg.path.clone(), next_g);
                    }
                }
                ChangeKind::Removed => {
                    self.files.remove(&chg.path);
                    self.file_gens.remove(&chg.path);
                    self.file_inos.remove(&chg.path);
                }
            }
        }
        self.live_gen = self.live_gen.saturating_add(1);
        let after = self.live_tree_snapshot(&br.scope);
        let merged = self
            .branches
            .get_mut(&branch_id)
            .ok_or(VfsError::NotFound)?;
        merged.state = BranchState::Merged;
        merged.base = before;
        merged.head = after;
        merged.generation = self.live_gen;
        Ok(MergeOutcome::Applied {
            generation: self.live_gen,
            settled: Vec::new(),
        })
    }

    fn branch_refresh(&mut self, branch_id: BranchId) -> Result<MergeOutcome, VfsError> {
        let br = self
            .branches
            .get(&branch_id)
            .ok_or(VfsError::NotFound)?
            .clone();
        if br.state != BranchState::Open {
            return Err(VfsError::ReadOnly);
        }
        let changes = diff_trees(&br.base, &br.head, &br.scope);
        let live_now = self.live_tree_snapshot(&br.scope);
        let mut new_head = live_now.clone();
        let mut settled = Vec::new();
        for chg in &changes {
            let live_differs = match chg.kind {
                ChangeKind::Added => live_now.files.contains_key(&chg.path),
                _ => {
                    live_now.files.get(&chg.path) != br.base.files.get(&chg.path)
                        || live_now.file_gens.get(&chg.path) != br.base.file_gens.get(&chg.path)
                }
            };
            if live_differs {
                settled.push(Conflict {
                    path: chg.path.clone(),
                    reason: ConflictReason::BothChanged,
                });
            }
            match chg.kind {
                ChangeKind::Added | ChangeKind::Modified | ChangeKind::Moved { .. } => {
                    if let Some(data) = br.head.files.get(&chg.path) {
                        ensure_parents_set(&mut new_head.dirs, &chg.path);
                        new_head.files.insert(chg.path.clone(), data.clone());
                        let next_g = new_head.file_gens.get(&chg.path).copied().unwrap_or(0) + 1;
                        new_head.file_gens.insert(chg.path.clone(), next_g);
                        new_head
                            .file_inos
                            .entry(chg.path.clone())
                            .or_insert_with(|| {
                                let n = self.next_ino;
                                self.next_ino += 1;
                                n
                            });
                    }
                }
                ChangeKind::Removed => {
                    new_head.files.remove(&chg.path);
                    new_head.file_gens.remove(&chg.path);
                    new_head.file_inos.remove(&chg.path);
                }
            }
        }
        let target = self
            .branches
            .get_mut(&branch_id)
            .ok_or(VfsError::NotFound)?;
        target.base = live_now;
        target.head = new_head;
        target.generation = target.generation.saturating_add(1);
        Ok(MergeOutcome::Applied {
            generation: target.generation,
            settled,
        })
    }

    fn branch_undo(&mut self, branch_id: BranchId) -> Result<MergeOutcome, VfsError> {
        let br = self
            .branches
            .get(&branch_id)
            .ok_or(VfsError::NotFound)?
            .clone();
        if br.state != BranchState::Merged {
            return Err(VfsError::InvalidArg);
        }
        let merged_changes = diff_trees(&br.base, &br.head, &br.scope);
        let mut conflicts = Vec::new();
        for chg in &merged_changes {
            let after_data = br.head.files.get(&chg.path);
            let after_gen = br.head.file_gens.get(&chg.path).copied();
            let live_data = self.files.get(&chg.path);
            let live_gen = self.file_gens.get(&chg.path).copied();
            if live_data != after_data || live_gen != after_gen {
                conflicts.push(Conflict {
                    path: chg.path.clone(),
                    reason: ConflictReason::BothChanged,
                });
            }
        }
        if !conflicts.is_empty() {
            return Ok(MergeOutcome::Conflicts(conflicts));
        }

        for chg in &merged_changes {
            if let Some(prev_data) = br.base.files.get(&chg.path) {
                ensure_parents_set(&mut self.dirs, &chg.path);
                self.files.insert(chg.path.clone(), prev_data.clone());
                let prev_ino = br.base.file_inos.get(&chg.path).copied().unwrap_or(2);
                self.file_inos.insert(chg.path.clone(), prev_ino);
                let next_g = self.file_gens.get(&chg.path).copied().unwrap_or(0) + 1;
                self.file_gens.insert(chg.path.clone(), next_g);
            } else {
                self.files.remove(&chg.path);
                self.file_gens.remove(&chg.path);
                self.file_inos.remove(&chg.path);
            }
        }
        self.branches.remove(&branch_id);
        self.live_gen = self.live_gen.saturating_add(1);
        Ok(MergeOutcome::Applied {
            generation: self.live_gen,
            settled: Vec::new(),
        })
    }

    fn branch_drop(&mut self, branch_id: BranchId) -> Result<(), VfsError> {
        self.branches.remove(&branch_id).ok_or(VfsError::NotFound)?;
        Ok(())
    }
}
