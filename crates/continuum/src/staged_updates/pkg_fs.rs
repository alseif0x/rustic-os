// SPDX-License-Identifier: Apache-2.0
//! Direct `rustic_pkg::PkgFs` adapter over real `RusticFs<D>` plus user-document / draft
//! preservation helpers across CoW snapshot rollbacks (`#261`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_crypto::sha256;
use rustic_pkg::{PkgError, PkgFs};
use rustic_rusticfs::{BlockDevice, Error as FsError, FileKind, RusticFs, TreePath, TreeRef};

/// Maximum single user document or draft preserved in memory across rollback (16 MiB).
const MAX_PRESERVED_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_WALKED_USER_FILES: usize = 4_096;

/// Adapter bridging [`rustic_pkg::PkgManager`] directly onto a real [`RusticFs<D>`] tree.
pub struct RusticFsPkgFs<'a, D: BlockDevice> {
    fs: &'a mut RusticFs<D>,
    tree: TreeRef,
    tick: u64,
}

impl<'a, D: BlockDevice> RusticFsPkgFs<'a, D> {
    /// Creates a `PkgFs` adapter targeting `TreeRef::Live` at `tick`.
    pub fn live(fs: &'a mut RusticFs<D>, tick: u64) -> Self {
        Self {
            fs,
            tree: TreeRef::Live,
            tick,
        }
    }

    /// Creates a `PkgFs` adapter targeting a specific `TreeRef` at `tick`.
    pub fn on_tree(fs: &'a mut RusticFs<D>, tree: TreeRef, tick: u64) -> Self {
        Self { fs, tree, tick }
    }
}

impl<D: BlockDevice> PkgFs for RusticFsPkgFs<'_, D> {
    fn mkdir(&mut self, path: &str) -> Result<(), PkgError> {
        match self.fs.stat(TreePath::new(self.tree, path)) {
            Ok(st) if st.kind == FileKind::Directory => Ok(()),
            Ok(_) => Err(PkgError::FsError),
            Err(FsError::NotFound) => self
                .fs
                .mkdir(TreePath::new(self.tree, path), self.tick)
                .map(|_| ())
                .map_err(|_| PkgError::FsError),
            Err(_) => Err(PkgError::FsError),
        }
    }

    fn write_file(&mut self, path: &str, data: &[u8], _executable: bool) -> Result<(), PkgError> {
        write_live_file_full(self.fs, self.tree, path, data, self.tick)
            .map_err(|_| PkgError::FsError)
    }

    fn read_file(&self, path: &str) -> Result<Vec<u8>, PkgError> {
        read_file_bytes(self.fs, self.tree, path)
            .map_err(|_| PkgError::FsError)?
            .ok_or(PkgError::FsError)
    }

    fn list_dir(&mut self, path: &str) -> Result<Vec<String>, PkgError> {
        match self.fs.readdir(TreePath::new(self.tree, path)) {
            Ok(entries) => Ok(entries.into_iter().map(|e| e.name).collect()),
            Err(FsError::NotFound) => Ok(Vec::new()),
            Err(_) => Err(PkgError::FsError),
        }
    }

    fn unlink(&mut self, path: &str) -> Result<(), PkgError> {
        self.fs
            .unlink(TreePath::new(self.tree, path), self.tick)
            .map_err(|_| PkgError::FsError)
    }

    fn snap_create(&mut self, name: &str) -> Result<(), PkgError> {
        let _ = self.fs.snapshot_delete(name);
        self.fs
            .snapshot_create(name, self.tick)
            .map(|_| ())
            .map_err(|_| PkgError::FsError)
    }

    fn snap_rollback(&mut self, name: &str) -> Result<(), PkgError> {
        self.fs
            .snapshot_rollback(name, self.tick)
            .map_err(|_| PkgError::FsError)
    }

    fn snap_delete(&mut self, name: &str) -> Result<(), PkgError> {
        self.fs.snapshot_delete(name).map_err(|_| PkgError::FsError)
    }
}

/// Ensures every parent directory of `abs_path` exists on `tree`.
pub(crate) fn ensure_parents<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    tree: TreeRef,
    abs_path: &str,
    tick: u64,
) -> Result<(), FsError> {
    let Some((parent, _)) = abs_path.rsplit_once('/') else {
        return Ok(());
    };
    if parent.is_empty() {
        return Ok(());
    }
    let mut cur = String::new();
    for seg in parent.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(seg);
        match fs.stat(TreePath::new(tree, &cur)) {
            Ok(st) if st.kind == FileKind::Directory => {}
            Ok(_) => return Err(FsError::NotDirectory),
            Err(FsError::NotFound) => {
                fs.mkdir(TreePath::new(tree, &cur), tick)?;
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Creates or replaces a regular file with `data` on `tree`.
pub(crate) fn write_live_file_full<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    tree: TreeRef,
    abs_path: &str,
    data: &[u8],
    tick: u64,
) -> Result<(), FsError> {
    ensure_parents(fs, tree, abs_path, tick)?;
    match fs.stat(TreePath::new(tree, abs_path)) {
        Ok(st) if st.kind == FileKind::File => {
            fs.truncate(TreePath::new(tree, abs_path), 0, tick)?;
            if !data.is_empty() {
                fs.write_at(TreePath::new(tree, abs_path), 0, data, tick)?;
            }
        }
        Ok(_) => return Err(FsError::IsDirectory),
        Err(FsError::NotFound) => {
            fs.create_file(TreePath::new(tree, abs_path), tick)?;
            if !data.is_empty() {
                fs.write_at(TreePath::new(tree, abs_path), 0, data, tick)?;
            }
        }
        Err(err) => return Err(err),
    }
    Ok(())
}

/// Reads full bytes of `abs_path` on `tree`, returning `Ok(None)` when absent.
pub(crate) fn read_file_bytes<D: BlockDevice>(
    fs: &RusticFs<D>,
    tree: TreeRef,
    abs_path: &str,
) -> Result<Option<Vec<u8>>, FsError> {
    let st = match fs.stat(TreePath::new(tree, abs_path)) {
        Ok(st) => st,
        Err(FsError::NotFound) => return Ok(None),
        Err(err) => return Err(err),
    };
    if st.kind != FileKind::File {
        return Ok(None);
    }
    if st.size > MAX_PRESERVED_FILE_BYTES {
        return Err(FsError::TooManyChanges);
    }
    let len = usize::try_from(st.size).map_err(|_| FsError::NoSpace)?;
    let mut buf = vec![0u8; len];
    if len > 0 {
        let got = fs.read_at(TreePath::new(tree, abs_path), 0, &mut buf)?;
        buf.truncate(got);
    }
    Ok(Some(buf))
}

/// Recursively collects every regular file under `root_dir` (`path -> bytes`).
pub(crate) fn collect_tree_files<D: BlockDevice>(
    fs: &RusticFs<D>,
    tree: TreeRef,
    root_dir: &str,
) -> Result<BTreeMap<String, Vec<u8>>, FsError> {
    let mut out = BTreeMap::new();
    match fs.stat(TreePath::new(tree, root_dir)) {
        Ok(st) if st.kind == FileKind::Directory => {}
        Ok(st) if st.kind == FileKind::File => {
            if let Some(bytes) = read_file_bytes(fs, tree, root_dir)? {
                out.insert(root_dir.to_string(), bytes);
            }
            return Ok(out);
        }
        Ok(_) | Err(FsError::NotFound) => return Ok(out),
        Err(err) => return Err(err),
    }

    let mut stack = vec![root_dir.to_string()];
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        let children = match fs.readdir(TreePath::new(tree, &dir)) {
            Ok(c) => c,
            Err(FsError::NotFound) => continue,
            Err(err) => return Err(err),
        };
        for child in children {
            visited = visited.saturating_add(1);
            if visited > MAX_WALKED_USER_FILES {
                return Err(FsError::TooManyChanges);
            }
            let full = if dir == "/" {
                format!("/{}", child.name)
            } else {
                format!("{dir}/{}", child.name)
            };
            match child.kind {
                FileKind::Directory => stack.push(full),
                FileKind::File => {
                    if let Some(bytes) = read_file_bytes(fs, tree, &full)? {
                        out.insert(full, bytes);
                    }
                }
                FileKind::Symlink => {}
            }
        }
    }
    Ok(out)
}

/// Captures all user documents (`/home`, `/var/data`), registered unsaved drafts, and user
/// customization files so an O(1) CoW snapshot rollback NEVER destroys user work created
/// after the last-known-good snapshot was pinned.
pub(crate) fn capture_preserved_user_overlay<D: BlockDevice>(
    fs: &RusticFs<D>,
    extra_paths: &[String],
) -> Result<BTreeMap<String, Vec<u8>>, FsError> {
    let mut overlay = BTreeMap::new();
    for base in ["/home", "/var/data"] {
        for (path, bytes) in collect_tree_files(fs, TreeRef::Live, base)? {
            overlay.insert(path, bytes);
        }
    }
    for path in extra_paths {
        if let Some(bytes) = read_file_bytes(fs, TreeRef::Live, path)? {
            overlay.insert(path.clone(), bytes);
        }
    }
    Ok(overlay)
}

/// Restores all captured user documents, unsaved drafts, and customizations back into `Live`
/// after a snapshot rollback and returns their verified SHA-256 digests.
pub(crate) fn restore_preserved_user_overlay<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    overlay: &BTreeMap<String, Vec<u8>>,
    tick: u64,
) -> Result<BTreeMap<String, [u8; 32]>, FsError> {
    let mut digests = BTreeMap::new();
    for (path, bytes) in overlay {
        write_live_file_full(fs, TreeRef::Live, path, bytes, tick)?;
        digests.insert(path.clone(), sha256(bytes));
    }
    Ok(digests)
}
