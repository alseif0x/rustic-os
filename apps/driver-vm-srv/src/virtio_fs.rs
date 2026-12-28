// SPDX-License-Identifier: Apache-2.0
//! OASIS VirtIO 1.2 MMIO Filesystem Device (`virtio-fs`, `DeviceID = 26`,
//! 2 split virtqueues: `hiprio = 0`, `requestq = 1`) at `0xD000_5000` (IOAPIC GSI 10)
//! with confined FUSE 7.31+ `/home` directory sharing (`M101`).

use alloc::{collections::BTreeMap, format, string::String, vec, vec::Vec};

use crate::{
    guest_mem::GuestMem,
    virtio_mmio::{
        VIRTIO_MMIO_MAGIC, VIRTIO_MMIO_VERSION, VIRTIO_VENDOR_RUSTIC, VIRTQ_MAX_SIZE,
        VirtQueueState,
    },
};

/// VirtIO-MMIO v2 base GPA, IOAPIC GSI, device ID, and default mount tag (`rustic_home`).
pub const VIRTIO_MMIO_FS_BASE: u64 = 0xD000_5000;
pub const VIRTIO_FS_GSI: u8 = 10;
pub const VIRTIO_DEV_FS: u32 = 26;
pub const DEFAULT_FS_TAG: &str = "rustic_home";

/// VirtIO-FS virtqueue indices (`OASIS VirtIO 1.2 §5.11.2`).
pub const VIRTIO_FS_VQ_HIPRIO: u32 = 0;
pub const VIRTIO_FS_VQ_REQUEST: u32 = 1;

/// Bounded inode, open-handle, and FUSE payload limits.
pub const MAX_INODES: usize = 512;
pub const MAX_OPEN_HANDLES: usize = 64;
pub const MAX_FUSE_IO_BYTES: usize = 65_536;

/// Linux FUSE ABI version and root inode identifier.
pub const FUSE_KERNEL_VERSION: u32 = 7;
pub const FUSE_KERNEL_MINOR_VERSION: u32 = 31;
pub const FUSE_ROOT_ID: u64 = 1;

/// Supported Linux FUSE 7.31+ opcodes (`<linux/fuse.h>`).
pub const FUSE_LOOKUP: u32 = 1;
pub const FUSE_FORGET: u32 = 2;
pub const FUSE_GETATTR: u32 = 3;
pub const FUSE_SETATTR: u32 = 4;
pub const FUSE_MKDIR: u32 = 9;
pub const FUSE_UNLINK: u32 = 10;
pub const FUSE_RMDIR: u32 = 11;
pub const FUSE_RENAME: u32 = 12;
pub const FUSE_OPEN: u32 = 14;
pub const FUSE_READ: u32 = 15;
pub const FUSE_WRITE: u32 = 16;
pub const FUSE_STATFS: u32 = 17;
pub const FUSE_RELEASE: u32 = 18;
pub const FUSE_FSYNC: u32 = 20;
pub const FUSE_FLUSH: u32 = 25;
pub const FUSE_INIT: u32 = 26;
pub const FUSE_OPENDIR: u32 = 27;
pub const FUSE_READDIR: u32 = 28;
pub const FUSE_RELEASEDIR: u32 = 29;
pub const FUSE_CREATE: u32 = 35;
pub const FUSE_DESTROY: u32 = 38;
pub const FUSE_BATCH_FORGET: u32 = 42;
pub const FUSE_READDIRPLUS: u32 = 44;
pub const FUSE_RENAME2: u32 = 45;
pub const FUSE_LSEEK: u32 = 46;

/// POSIX errno constants (negated on the FUSE wire and in `sanitize_confined_path`).
pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const EIO: i32 = 5;
pub const ENXIO: i32 = 6;
pub const EBADF: i32 = 9;
pub const ENOMEM: i32 = 12;
pub const EACCES: i32 = 13;
pub const EEXIST: i32 = 17;
pub const ENOTDIR: i32 = 20;
pub const EISDIR: i32 = 21;
pub const EINVAL: i32 = 22;
pub const EMFILE: i32 = 24;
pub const ENOSPC: i32 = 28;
pub const ENAMETOOLONG: i32 = 36;
pub const ENOSYS: i32 = 38;
pub const ENOTEMPTY: i32 = 39;

/// POSIX file type bits for [`FsAttr::mode`].
pub const S_IFMT: u32 = 0o170_000;
pub const S_IFDIR: u32 = 0o040_000;
pub const S_IFREG: u32 = 0o100_000;

const NUM_QUEUES: usize = 2;
const FS_TAG_BYTES: usize = 36;
const FS_CONFIG_BYTES: usize = 40;
const VIRTIO_STATUS_DRIVER_OK: u32 = 0x04;
const FUSE_IN_HDR_LEN: usize = 40;
const FUSE_OUT_HDR_LEN: usize = 16;
const MAX_REQ_BYTES: usize = FUSE_IN_HDR_LEN + 64 + MAX_FUSE_IO_BYTES;
const FUSE_ATTR_LEN: usize = 88;
const FUSE_ENTRY_OUT_LEN: usize = 128;
const FUSE_DIRENT_HDR_LEN: usize = 24;
const MAX_MOCK_FILE_BYTES: usize = 16 * 1024 * 1024;
const SUPPORTED_INIT_FLAGS: u32 = (1 << 0) | (1 << 5) | (1 << 13) | (1 << 14);
const FATTR_MODE: u32 = 1 << 0;
const FATTR_SIZE: u32 = 1 << 3;
const FATTR_MTIME: u32 = 1 << 5;
const O_TRUNC: u32 = 0x200;
const DT_DIR: u32 = 4;
const DT_REG: u32 = 8;
const SEEK_SET: u32 = 0;
const SEEK_END: u32 = 2;
const SEEK_DATA: u32 = 3;
const SEEK_HOLE: u32 = 4;

/// Strictly normalizes `rel` inside confined directory `root`.
///
/// Rejects NUL bytes (`-EINVAL`), backslashes (`-EACCES`), leading `/` (`-EACCES`),
/// `..` segments (`-EACCES`), components > 255 bytes (`-ENAMETOOLONG`), invalid `root`,
/// or any path escaping `root`.
pub fn sanitize_confined_path(root: &str, rel: &str) -> Result<String, i32> {
    if root.is_empty() || !root.starts_with('/') || root.contains('\0') || rel.contains('\0') {
        return Err(-EINVAL);
    }
    if root.contains('\\') || rel.contains('\\') || rel.starts_with('/') {
        return Err(-EACCES);
    }
    fn split(p: &str) -> Result<Vec<&str>, i32> {
        let mut out = Vec::new();
        for seg in p.split('/').filter(|s| !s.is_empty() && *s != ".") {
            if seg == ".." {
                return Err(-EACCES);
            }
            if seg.len() > 255 {
                return Err(-ENAMETOOLONG);
            }
            out.push(seg);
        }
        Ok(out)
    }
    let (rp, lp) = (split(root)?, split(rel)?);
    let norm_root = if rp.is_empty() {
        String::from("/")
    } else {
        format!("/{}", rp.join("/"))
    };
    let full = match (lp.is_empty(), norm_root == "/") {
        (true, _) => norm_root.clone(),
        (false, true) => format!("/{}", lp.join("/")),
        (false, false) => format!("{norm_root}/{}", lp.join("/")),
    };
    let ok = norm_root == "/"
        || full == norm_root
        || (full.starts_with(&norm_root) && full.as_bytes().get(norm_root.len()) == Some(&b'/'));
    ok.then_some(full).ok_or(-EACCES)
}

fn validate_single_name(name: &str) -> Result<&str, i32> {
    if name.is_empty() || name.contains('\0') {
        Err(-EINVAL)
    } else if name == "." || name == ".." || name.contains(['/', '\\']) {
        Err(-EACCES)
    } else if name.len() > 255 {
        Err(-ENAMETOOLONG)
    } else {
        Ok(name)
    }
}

fn join_rel(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        String::from(name)
    } else {
        format!("{parent}/{name}")
    }
}

/// POSIX file/directory metadata returned by [`VirtioFsBackend`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsAttr {
    pub size: u64,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub atime: u64,
    pub mtime: u64,
    pub ctime: u64,
}

impl FsAttr {
    const fn make(size: u64, mode: u32, nlink: u32) -> Self {
        Self {
            size,
            mode,
            nlink,
            uid: 1000,
            gid: 1000,
            atime: 0,
            mtime: 0,
            ctime: 0,
        }
    }
    pub const fn directory(perm: u32) -> Self {
        Self::make(4096, S_IFDIR | (perm & 0o7777), 2)
    }
    pub const fn regular(size: u64, perm: u32) -> Self {
        Self::make(size, S_IFREG | (perm & 0o7777), 1)
    }
    pub const fn is_dir(&self) -> bool {
        (self.mode & S_IFMT) == S_IFDIR
    }
}

/// Single directory entry returned by [`VirtioFsBackend::read_dir`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FsDirEntry {
    pub name: String,
    pub is_dir: bool,
    pub attr: FsAttr,
}

/// Filesystem capacity metrics returned by [`VirtioFsBackend::statfs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsStatFs {
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub bsize: u32,
    pub namelen: u32,
}

impl Default for FsStatFs {
    fn default() -> Self {
        Self {
            blocks: 65_536,
            bfree: 49_152,
            bavail: 49_152,
            files: MAX_INODES as u64,
            ffree: (MAX_INODES - 1) as u64,
            bsize: 4096,
            namelen: 255,
        }
    }
}

/// Host VFS backend abstraction for [`VirtioMmioFs`], strictly operating on confined paths.
pub trait VirtioFsBackend {
    fn stat(&self, path: &str) -> Result<FsAttr, i32>;
    fn set_attr(
        &mut self,
        path: &str,
        size: Option<u64>,
        mode: Option<u32>,
        mtime: Option<u64>,
    ) -> Result<FsAttr, i32>;
    fn create_file(&mut self, path: &str, mode: u32) -> Result<FsAttr, i32>;
    fn mkdir(&mut self, path: &str, mode: u32) -> Result<FsAttr, i32>;
    fn unlink(&mut self, path: &str) -> Result<(), i32>;
    fn rmdir(&mut self, path: &str) -> Result<(), i32>;
    fn rename(&mut self, old_path: &str, new_path: &str) -> Result<(), i32>;
    fn read_file(&self, path: &str, offset: u64, len: usize) -> Result<Vec<u8>, i32>;
    fn write_file(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<usize, i32>;
    fn read_dir(&self, path: &str) -> Result<Vec<FsDirEntry>, i32>;
    fn statfs(&self, path: &str) -> Result<FsStatFs, i32>;
    fn fsync(&mut self, _path: &str) -> Result<(), i32> {
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MockNode {
    Dir(FsAttr),
    File { attr: FsAttr, data: Vec<u8> },
}

/// Pure in-memory [`VirtioFsBackend`] confined strictly within a single root directory.
#[derive(Clone, Debug)]
pub struct MockVirtioFsBackend {
    root: String,
    nodes: BTreeMap<String, MockNode>,
    fsync_count: u64,
}

impl Default for MockVirtioFsBackend {
    fn default() -> Self {
        Self::new("/home/rustic")
    }
}

impl MockVirtioFsBackend {
    pub fn new(root: &str) -> Self {
        let norm =
            sanitize_confined_path(root, "").unwrap_or_else(|_| String::from("/home/rustic"));
        let mut nodes = BTreeMap::new();
        nodes.insert(norm.clone(), MockNode::Dir(FsAttr::directory(0o755)));
        Self {
            root: norm,
            nodes,
            fsync_count: 0,
        }
    }
    pub fn root(&self) -> &str {
        &self.root
    }
    pub const fn fsync_count(&self) -> u64 {
        self.fsync_count
    }

    fn check_confined(&self, path: &str) -> Result<(), i32> {
        if path.contains('\0') || path.contains('\\') {
            return Err(-EACCES);
        }
        if path == self.root {
            return Ok(());
        }
        if let Some(rel) = path
            .strip_prefix(&self.root)
            .and_then(|s| s.strip_prefix('/'))
            && sanitize_confined_path(&self.root, rel)? == path
        {
            return Ok(());
        }
        Err(-EACCES)
    }

    fn ensure_parent_dir(&self, path: &str) -> Result<(), i32> {
        let idx = (path != self.root)
            .then(|| path.rfind('/'))
            .flatten()
            .ok_or(-EINVAL)?;
        match self.nodes.get(if idx == 0 { "/" } else { &path[..idx] }) {
            Some(MockNode::Dir(_)) => Ok(()),
            Some(MockNode::File { .. }) => Err(-ENOTDIR),
            None => Err(-ENOENT),
        }
    }

    fn has_children(&self, dir: &str) -> bool {
        let prefix = format!("{dir}/");
        self.nodes.keys().any(|k| k.starts_with(&prefix))
    }
}

impl VirtioFsBackend for MockVirtioFsBackend {
    fn stat(&self, path: &str) -> Result<FsAttr, i32> {
        self.check_confined(path)?;
        match self.nodes.get(path) {
            Some(MockNode::Dir(a) | MockNode::File { attr: a, .. }) => Ok(*a),
            None => Err(-ENOENT),
        }
    }

    fn set_attr(
        &mut self,
        path: &str,
        size: Option<u64>,
        mode: Option<u32>,
        mtime: Option<u64>,
    ) -> Result<FsAttr, i32> {
        self.check_confined(path)?;
        let (attr, kind_bits) = match self.nodes.get_mut(path).ok_or(-ENOENT)? {
            MockNode::Dir(a) => {
                if size.is_some() {
                    return Err(-EISDIR);
                }
                (a, S_IFDIR)
            }
            MockNode::File { attr, data } => {
                if let Some(sz) = size {
                    let n = usize::try_from(sz).map_err(|_| -ENOSPC)?;
                    if n > MAX_MOCK_FILE_BYTES {
                        return Err(-ENOSPC);
                    }
                    data.resize(n, 0);
                    attr.size = sz;
                }
                (attr, S_IFREG)
            }
        };
        if let Some(m) = mode {
            attr.mode = kind_bits | (m & 0o7777);
        }
        if let Some(mt) = mtime {
            attr.mtime = mt;
        }
        Ok(*attr)
    }

    fn create_file(&mut self, path: &str, mode: u32) -> Result<FsAttr, i32> {
        self.check_confined(path)?;
        self.ensure_parent_dir(path)?;
        if let Some(node) = self.nodes.get(path) {
            return match node {
                MockNode::Dir(_) => Err(-EISDIR),
                MockNode::File { attr, .. } => Ok(*attr),
            };
        }
        let attr = FsAttr::regular(0, if mode == 0 { 0o644 } else { mode });
        let node = MockNode::File {
            attr,
            data: Vec::new(),
        };
        self.nodes.insert(String::from(path), node);
        Ok(attr)
    }

    fn mkdir(&mut self, path: &str, mode: u32) -> Result<FsAttr, i32> {
        self.check_confined(path)?;
        self.ensure_parent_dir(path)?;
        if self.nodes.contains_key(path) {
            return Err(-EEXIST);
        }
        let attr = FsAttr::directory(if mode == 0 { 0o755 } else { mode });
        self.nodes.insert(String::from(path), MockNode::Dir(attr));
        Ok(attr)
    }

    fn unlink(&mut self, path: &str) -> Result<(), i32> {
        self.check_confined(path)?;
        match self.nodes.get(path).ok_or(-ENOENT)? {
            MockNode::Dir(_) => Err(-EISDIR),
            MockNode::File { .. } => {
                self.nodes.remove(path);
                Ok(())
            }
        }
    }

    fn rmdir(&mut self, path: &str) -> Result<(), i32> {
        self.check_confined(path)?;
        if path == self.root {
            return Err(-EPERM);
        }
        match self.nodes.get(path).ok_or(-ENOENT)? {
            MockNode::File { .. } => return Err(-ENOTDIR),
            MockNode::Dir(_) if self.has_children(path) => return Err(-ENOTEMPTY),
            MockNode::Dir(_) => {}
        }
        self.nodes.remove(path);
        Ok(())
    }

    fn rename(&mut self, old_path: &str, new_path: &str) -> Result<(), i32> {
        self.check_confined(old_path)?;
        self.check_confined(new_path)?;
        if old_path == self.root || new_path == self.root {
            return Err(-EPERM);
        }
        self.ensure_parent_dir(new_path)?;
        if old_path == new_path {
            return self
                .nodes
                .contains_key(old_path)
                .then_some(())
                .ok_or(-ENOENT);
        }
        let old_dir = matches!(self.nodes.get(old_path).ok_or(-ENOENT)?, MockNode::Dir(_));
        if let Some(dst) = self.nodes.get(new_path) {
            let dst_dir = matches!(dst, MockNode::Dir(_));
            if old_dir != dst_dir {
                return Err(if dst_dir { -EISDIR } else { -ENOTDIR });
            }
            if dst_dir && self.has_children(new_path) {
                return Err(-ENOTEMPTY);
            }
        }
        let old_prefix = format!("{old_path}/");
        if old_dir && new_path.starts_with(&old_prefix) {
            return Err(-EINVAL);
        }
        let keys: Vec<String> = self
            .nodes
            .keys()
            .filter(|k| *k == old_path || k.starts_with(&old_prefix))
            .cloned()
            .collect();
        let moved: Vec<(String, MockNode)> = keys
            .into_iter()
            .filter_map(|k| {
                let n = self.nodes.remove(&k)?;
                let d = if k == old_path {
                    String::from(new_path)
                } else {
                    format!("{new_path}{}", &k[old_path.len()..])
                };
                Some((d, n))
            })
            .collect();
        self.nodes.extend(moved);
        Ok(())
    }

    fn read_file(&self, path: &str, offset: u64, len: usize) -> Result<Vec<u8>, i32> {
        self.check_confined(path)?;
        match self.nodes.get(path).ok_or(-ENOENT)? {
            MockNode::Dir(_) => Err(-EISDIR),
            MockNode::File { data, .. } => {
                let off = usize::try_from(offset).unwrap_or(usize::MAX);
                Ok(if off >= data.len() {
                    Vec::new()
                } else {
                    data[off..off.saturating_add(len).min(data.len())].to_vec()
                })
            }
        }
    }

    fn write_file(&mut self, path: &str, offset: u64, bytes: &[u8]) -> Result<usize, i32> {
        self.check_confined(path)?;
        match self.nodes.get_mut(path).ok_or(-ENOENT)? {
            MockNode::Dir(_) => Err(-EISDIR),
            MockNode::File { attr, data } => {
                let off = usize::try_from(offset).map_err(|_| -ENOSPC)?;
                let end = off.checked_add(bytes.len()).ok_or(-ENOSPC)?;
                if end > MAX_MOCK_FILE_BYTES {
                    return Err(-ENOSPC);
                }
                if end > data.len() {
                    data.resize(end, 0);
                }
                data[off..end].copy_from_slice(bytes);
                attr.size = data.len() as u64;
                Ok(bytes.len())
            }
        }
    }

    fn read_dir(&self, path: &str) -> Result<Vec<FsDirEntry>, i32> {
        self.check_confined(path)?;
        if !matches!(self.nodes.get(path).ok_or(-ENOENT)?, MockNode::Dir(_)) {
            return Err(-ENOTDIR);
        }
        let prefix = if path == "/" {
            String::from("/")
        } else {
            format!("{path}/")
        };
        Ok(self
            .nodes
            .iter()
            .filter_map(|(k, node)| {
                let rest = k.strip_prefix(&prefix)?;
                let (is_dir, attr) = match node {
                    MockNode::Dir(a) => (true, *a),
                    MockNode::File { attr: a, .. } => (false, *a),
                };
                (!rest.is_empty() && !rest.contains('/')).then(|| FsDirEntry {
                    name: String::from(rest),
                    is_dir,
                    attr,
                })
            })
            .collect())
    }

    fn statfs(&self, path: &str) -> Result<FsStatFs, i32> {
        self.check_confined(path)?;
        Ok(FsStatFs {
            ffree: (MAX_INODES as u64).saturating_sub(self.nodes.len() as u64),
            ..FsStatFs::default()
        })
    }

    fn fsync(&mut self, path: &str) -> Result<(), i32> {
        self.check_confined(path)?;
        if !self.nodes.contains_key(path) {
            return Err(-ENOENT);
        }
        self.fsync_count = self.fsync_count.saturating_add(1);
        Ok(())
    }
}

#[derive(Clone, Debug)]
struct InodeEntry {
    id: u64,
    rel_path: String,
    lookup_count: u64,
    unlinked: bool,
}

#[derive(Clone, Copy, Debug)]
struct OpenHandle {
    fh: u64,
    inode_id: u64,
    is_dir: bool,
}

/// Summary counters exposed by [`VirtioMmioFs::stats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtioFsStats {
    pub driver_ok: bool,
    pub fuse_initialized: bool,
    pub requests: u64,
    pub errors: u64,
    pub live_inodes: usize,
    pub open_handles: usize,
}

#[derive(Clone, Copy, Debug, Default)]
struct FsTransport {
    queues: [VirtQueueState; NUM_QUEUES],
    status: u32,
    interrupt_status: u32,
    feat_sel: [u32; 2],
    drv_feat: [u32; 2],
    queue_sel: u32,
}

/// OASIS VirtIO 1.2 MMIO Filesystem Device (`DeviceID = 26`, `hiprio = 0`, `requestq = 1`).
#[derive(Clone, Debug)]
pub struct VirtioMmioFs<B: VirtioFsBackend = MockVirtioFsBackend> {
    tr: FsTransport,
    tag: [u8; FS_TAG_BYTES],
    root_dir: String,
    backend: B,
    fuse_initialized: bool,
    inodes: Vec<InodeEntry>,
    next_inode: u64,
    handles: Vec<OpenHandle>,
    next_fh: u64,
    requests: u64,
    errors: u64,
}

impl Default for VirtioMmioFs<MockVirtioFsBackend> {
    fn default() -> Self {
        Self::new("/home/rustic", DEFAULT_FS_TAG)
    }
}

impl VirtioMmioFs<MockVirtioFsBackend> {
    pub fn new(root_dir: &str, tag: &str) -> Self {
        let backend = MockVirtioFsBackend::new(root_dir);
        let root = String::from(backend.root());
        Self::with_backend(backend, &root, tag)
    }
}

impl<B: VirtioFsBackend> VirtioMmioFs<B> {
    pub fn with_backend(backend: B, root_dir: &str, tag: &str) -> Self {
        let mut tag_buf = [0u8; FS_TAG_BYTES];
        let src = tag.as_bytes();
        let n = src.len().min(FS_TAG_BYTES);
        tag_buf[..n].copy_from_slice(&src[..n]);
        let norm_root =
            sanitize_confined_path(root_dir, "").unwrap_or_else(|_| String::from("/home/rustic"));
        Self {
            tr: FsTransport::default(),
            tag: tag_buf,
            root_dir: norm_root,
            backend,
            fuse_initialized: false,
            inodes: vec![root_inode()],
            next_inode: FUSE_ROOT_ID + 1,
            handles: Vec::new(),
            next_fh: 1,
            requests: 0,
            errors: 0,
        }
    }

    pub const fn interrupt_pending(&self) -> bool {
        self.tr.interrupt_status != 0
    }
    pub fn backend(&self) -> &B {
        &self.backend
    }
    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }
    pub fn root_dir(&self) -> &str {
        &self.root_dir
    }

    pub fn stats(&self) -> VirtioFsStats {
        VirtioFsStats {
            driver_ok: (self.tr.status & VIRTIO_STATUS_DRIVER_OK) != 0,
            fuse_initialized: self.fuse_initialized,
            requests: self.requests,
            errors: self.errors,
            live_inodes: self.inodes.len(),
            open_handles: self.handles.len(),
        }
    }

    fn reset_fuse_session(&mut self) {
        self.fuse_initialized = false;
        self.handles.clear();
        self.inodes.clear();
        self.inodes.push(root_inode());
        self.next_inode = FUSE_ROOT_ID + 1;
        self.next_fh = 1;
    }

    pub fn mmio_read(&self, offset: u64, size: u8) -> u32 {
        let qsel = self.tr.queue_sel as usize;
        match offset {
            0x000 => VIRTIO_MMIO_MAGIC,
            0x004 => VIRTIO_MMIO_VERSION,
            0x008 => VIRTIO_DEV_FS,
            0x00C => VIRTIO_VENDOR_RUSTIC,
            0x010 => u32::from(self.tr.feat_sel[0] == 1),
            0x034 => u32::from(qsel < NUM_QUEUES) * u32::from(VIRTQ_MAX_SIZE),
            0x044 => self.tr.queues.get(qsel).map_or(0, |q| u32::from(q.ready)),
            0x060 => self.tr.interrupt_status,
            0x070 => self.tr.status,
            0x100..=0x127 => {
                let mut cfg = [0u8; FS_CONFIG_BYTES];
                cfg[..FS_TAG_BYTES].copy_from_slice(&self.tag);
                put_u32(&mut cfg, FS_TAG_BYTES, 1);
                let s = (offset - 0x100) as usize;
                let n = usize::from(size.clamp(1, 4)).min(FS_CONFIG_BYTES - s);
                let mut b = [0u8; 4];
                b[..n].copy_from_slice(&cfg[s..s + n]);
                u32::from_le_bytes(b)
            }
            _ => 0,
        }
    }

    pub fn mmio_write(&mut self, offset: u64, _size: u8, val: u32, mem: &mut dyn GuestMem) {
        match offset {
            0x014 => self.tr.feat_sel[0] = val,
            0x020 if (self.tr.feat_sel[1] as usize) < 2 => {
                self.tr.drv_feat[self.tr.feat_sel[1] as usize] = val
            }
            0x024 => self.tr.feat_sel[1] = val,
            0x030 => self.tr.queue_sel = val,
            0x050 if (val as usize) < NUM_QUEUES => self.process_queue(val as usize, mem),
            0x064 => self.tr.interrupt_status &= !val,
            0x070 if val == 0 => {
                self.tr = FsTransport::default();
                self.reset_fuse_session();
            }
            0x070 => self.tr.status = val,
            _ => {
                if let Some(q) = self.tr.queues.get_mut(self.tr.queue_sel as usize) {
                    q.write_mmio_reg(offset, val);
                }
            }
        }
    }

    fn process_queue(&mut self, qidx: usize, mem: &mut dyn GuestMem) {
        while let Some(head) = self.tr.queues[qidx].pop_avail(mem) {
            let ro = self.tr.queues[qidx].chain_bufs(mem, head, false);
            let wo = self.tr.queues[qidx].chain_bufs(mem, head, true);
            let req = VirtQueueState::read_segs(mem, &ro, MAX_REQ_BYTES);
            let written = match self.handle_fuse_request(&req) {
                Some(resp) => VirtQueueState::write_segs(mem, &wo, &resp),
                None => 0,
            };
            let _ = self.tr.queues[qidx].push_used(mem, head, written);
            self.tr.interrupt_status |= 1;
        }
    }

    /// Processes one FUSE request buffer, returning `Some(fuse_out_bytes)` or `None` for `FORGET`.
    pub fn handle_fuse_request(&mut self, req: &[u8]) -> Option<Vec<u8>> {
        self.requests = self.requests.saturating_add(1);
        if req.len() < FUSE_IN_HDR_LEN {
            self.errors = self.errors.saturating_add(1);
            return Some(fuse_reply(0, -EINVAL, &[]));
        }
        let (total_len, opcode, unique, nodeid) = (
            le_u32(&req[0..4]) as usize,
            le_u32(&req[4..8]),
            le_u64(&req[8..16]),
            le_u64(&req[16..24]),
        );
        let body = &req[FUSE_IN_HDR_LEN..total_len.min(req.len()).max(FUSE_IN_HDR_LEN)];
        if opcode == FUSE_FORGET || opcode == FUSE_BATCH_FORGET {
            self.handle_forget(opcode, nodeid, body);
            return None;
        }
        let res = match opcode {
            FUSE_INIT => self.op_init(body),
            FUSE_LOOKUP => self.op_lookup(nodeid, body),
            FUSE_GETATTR => self
                .inode_full_path(nodeid)
                .and_then(|p| self.backend.stat(&p))
                .map(|a| encode_attr_out(nodeid, a)),
            FUSE_SETATTR => self.op_setattr(nodeid, body),
            FUSE_MKDIR => self.op_mkdir(nodeid, body),
            FUSE_UNLINK => self.op_remove(nodeid, body, false),
            FUSE_RMDIR => self.op_remove(nodeid, body, true),
            FUSE_RENAME => self.op_rename(nodeid, body, false),
            FUSE_RENAME2 => self.op_rename(nodeid, body, true),
            FUSE_OPEN => self.op_open(nodeid, body, false),
            FUSE_OPENDIR => self.op_open(nodeid, body, true),
            FUSE_READ => self.op_read(nodeid, body),
            FUSE_WRITE => self.op_write(nodeid, body),
            FUSE_STATFS => self.op_statfs(),
            FUSE_RELEASE | FUSE_RELEASEDIR => self.op_release(body),
            FUSE_FSYNC => self.op_sync(nodeid, body, 16),
            FUSE_FLUSH => self.op_sync(nodeid, body, 24),
            FUSE_READDIR => self.op_readdir(nodeid, body, false),
            FUSE_READDIRPLUS => self.op_readdir(nodeid, body, true),
            FUSE_CREATE => self.op_create(nodeid, body),
            FUSE_DESTROY => {
                self.reset_fuse_session();
                Ok(Vec::new())
            }
            FUSE_LSEEK => self.op_lseek(nodeid, body),
            _ => Err(-ENOSYS),
        };
        match res {
            Ok(payload) => Some(fuse_reply(unique, 0, &payload)),
            Err(errno) => {
                self.errors = self.errors.saturating_add(1);
                let neg = if errno < 0 { errno } else { -errno };
                Some(fuse_reply(unique, neg, &[]))
            }
        }
    }

    fn handle_forget(&mut self, opcode: u32, nodeid: u64, body: &[u8]) {
        if opcode == FUSE_FORGET && body.len() >= 8 {
            self.forget_inode(nodeid, le_u64(&body[0..8]));
        } else if opcode == FUSE_BATCH_FORGET && body.len() >= 8 {
            for i in 0..(le_u32(&body[0..4]) as usize).min((body.len() - 8) / 16) {
                let o = 8 + i * 16;
                self.forget_inode(le_u64(&body[o..o + 8]), le_u64(&body[o + 8..o + 16]));
            }
        }
    }

    fn resolve_name(&self, parent: u64, name: &str) -> Result<(String, String), i32> {
        let rel = join_rel(&self.inode_rel(parent)?, validate_single_name(name)?);
        Ok((rel.clone(), sanitize_confined_path(&self.root_dir, &rel)?))
    }

    fn resolve_child(&self, parent: u64, raw_name: &[u8]) -> Result<(String, String), i32> {
        self.resolve_name(parent, parse_cstr(raw_name)?)
    }

    fn op_init(&mut self, body: &[u8]) -> Result<Vec<u8>, i32> {
        require_len(body, 16)?;
        if le_u32(&body[0..4]) < FUSE_KERNEL_VERSION {
            return Err(-EINVAL);
        }
        self.fuse_initialized = true;
        let mut out = vec![0u8; 64];
        let words = [
            FUSE_KERNEL_VERSION,
            FUSE_KERNEL_MINOR_VERSION.min(le_u32(&body[4..8])),
            le_u32(&body[8..12]).min(MAX_FUSE_IO_BYTES as u32),
            le_u32(&body[12..16]) & SUPPORTED_INIT_FLAGS,
            (12u32 << 16) | 16,
            MAX_FUSE_IO_BYTES as u32,
            1,
            16,
        ];
        put_u32s(&mut out, 0, &words);
        Ok(out)
    }

    fn op_lookup(&mut self, parent: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
        let (rel, full) = self.resolve_child(parent, body)?;
        let attr = self.backend.stat(&full)?;
        Ok(encode_entry_out(self.get_or_alloc_inode(&rel)?, attr))
    }

    fn op_setattr(&mut self, nodeid: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
        require_len(body, 88)?;
        let (v, full) = (le_u32(&body[0..4]), self.inode_full_path(nodeid)?);
        let attr = self.backend.set_attr(
            &full,
            ((v & FATTR_SIZE) != 0).then(|| le_u64(&body[16..24])),
            ((v & FATTR_MODE) != 0).then(|| le_u32(&body[68..72])),
            ((v & FATTR_MTIME) != 0).then(|| le_u64(&body[40..48])),
        )?;
        Ok(encode_attr_out(nodeid, attr))
    }

    fn op_mkdir(&mut self, parent: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
        require_len(body, 9)?;
        let (rel, full) = self.resolve_child(parent, &body[8..])?;
        let attr = self.backend.mkdir(&full, le_u32(&body[0..4]) & 0o7777)?;
        Ok(encode_entry_out(self.get_or_alloc_inode(&rel)?, attr))
    }

    fn op_remove(&mut self, parent: u64, body: &[u8], is_dir: bool) -> Result<Vec<u8>, i32> {
        let (rel, full) = self.resolve_child(parent, body)?;
        if is_dir {
            self.backend.rmdir(&full)?;
        } else {
            self.backend.unlink(&full)?;
        }
        self.mark_unlinked(&rel);
        Ok(Vec::new())
    }

    fn op_rename(&mut self, old_parent: u64, body: &[u8], rename2: bool) -> Result<Vec<u8>, i32> {
        let hdr = if rename2 { 16 } else { 8 };
        require_len(body, hdr + 2)?;
        if rename2 && le_u32(&body[8..12]) != 0 {
            return Err(-EINVAL);
        }
        let (old_raw, new_raw) = parse_two_cstrs(&body[hdr..])?;
        let (old_rel, old_full) = self.resolve_name(old_parent, old_raw)?;
        let (new_rel, new_full) = self.resolve_name(le_u64(&body[0..8]), new_raw)?;
        self.backend.rename(&old_full, &new_full)?;
        self.mark_unlinked(&new_rel);
        let old_prefix = format!("{old_rel}/");
        for e in &mut self.inodes {
            if !e.unlinked && e.id != FUSE_ROOT_ID {
                if e.rel_path == old_rel {
                    e.rel_path = new_rel.clone();
                } else if let Some(suf) = e.rel_path.strip_prefix(&old_prefix) {
                    e.rel_path = format!("{new_rel}/{suf}");
                }
            }
        }
        Ok(Vec::new())
    }

    fn op_open(&mut self, nodeid: u64, body: &[u8], is_dir: bool) -> Result<Vec<u8>, i32> {
        require_len(body, 8)?;
        let full = self.inode_full_path(nodeid)?;
        let attr = self.backend.stat(&full)?;
        if is_dir != attr.is_dir() {
            return Err(if is_dir { -ENOTDIR } else { -EISDIR });
        }
        if !is_dir && (le_u32(&body[0..4]) & O_TRUNC) != 0 {
            let _ = self.backend.set_attr(&full, Some(0), None, None)?;
        }
        Ok(encode_open_out(self.alloc_handle(nodeid, is_dir)?).to_vec())
    }

    fn op_create(&mut self, parent: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
        require_len(body, 17)?;
        let (rel, full) = self.resolve_child(parent, &body[16..])?;
        let attr = self
            .backend
            .create_file(&full, le_u32(&body[4..8]) & 0o7777)?;
        let ino = self.get_or_alloc_inode(&rel)?;
        let mut out = encode_entry_out(ino, attr);
        out.extend_from_slice(&encode_open_out(self.alloc_handle(ino, false)?));
        Ok(out)
    }

    fn op_read(&self, nodeid: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
        require_len(body, 40)?;
        let ino = self.resolve_handle_inode(le_u64(&body[0..8]), nodeid, false)?;
        let sz = (le_u32(&body[16..20]) as usize).min(MAX_FUSE_IO_BYTES);
        self.backend
            .read_file(&self.inode_full_path(ino)?, le_u64(&body[8..16]), sz)
    }

    fn op_write(&mut self, nodeid: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
        require_len(body, 40)?;
        let size = le_u32(&body[16..20]) as usize;
        if size > MAX_FUSE_IO_BYTES || body.len() < 40 + size {
            return Err(-EINVAL);
        }
        let ino = self.resolve_handle_inode(le_u64(&body[0..8]), nodeid, false)?;
        let full = self.inode_full_path(ino)?;
        let n = self
            .backend
            .write_file(&full, le_u64(&body[8..16]), &body[40..40 + size])?;
        let mut out = vec![0u8; 8];
        put_u32(&mut out, 0, n as u32);
        Ok(out)
    }

    fn op_statfs(&self) -> Result<Vec<u8>, i32> {
        let st = self.backend.statfs(&self.root_dir)?;
        let mut out = vec![0u8; 80];
        let q = [st.blocks, st.bfree, st.bavail, st.files, st.ffree];
        put_u64s(&mut out, 0, &q);
        put_u32s(&mut out, 40, &[st.bsize, st.namelen, st.bsize]);
        Ok(out)
    }

    fn op_release(&mut self, body: &[u8]) -> Result<Vec<u8>, i32> {
        require_len(body, 8)?;
        let fh = le_u64(&body[0..8]);
        if let Some(pos) = self.handles.iter().position(|h| h.fh == fh) {
            let ino = self.handles.swap_remove(pos).inode_id;
            self.prune_inode_if_unused(ino);
        }
        Ok(Vec::new())
    }

    fn op_sync(&mut self, nodeid: u64, body: &[u8], min_len: usize) -> Result<Vec<u8>, i32> {
        require_len(body, min_len)?;
        let fh = le_u64(&body[0..8]);
        let ino = self
            .handles
            .iter()
            .find(|h| h.fh == fh)
            .map_or(nodeid, |h| h.inode_id);
        let full = self.inode_full_path(ino)?;
        self.backend.fsync(&full)?;
        Ok(Vec::new())
    }

    fn op_readdir(&mut self, nodeid: u64, body: &[u8], plus: bool) -> Result<Vec<u8>, i32> {
        if body.len() < 40 {
            return Err(-EINVAL);
        }
        let dir_ino = self.resolve_handle_inode(le_u64(&body[0..8]), nodeid, true)?;
        let dir_rel = self.inode_rel(dir_ino)?;
        let entries = self
            .backend
            .read_dir(&sanitize_confined_path(&self.root_dir, &dir_rel)?)?;
        let start = usize::try_from(le_u64(&body[8..16])).unwrap_or(entries.len());
        let max_bytes = (le_u32(&body[16..20]) as usize).min(MAX_FUSE_IO_BYTES);
        let mut out = Vec::new();
        for (idx, ent) in entries.iter().enumerate().skip(start) {
            let name = ent.name.as_bytes();
            let raw =
                (if plus { FUSE_ENTRY_OUT_LEN } else { 0 }) + FUSE_DIRENT_HDR_LEN + name.len();
            let padded = (raw + 7) & !7;
            if out.len() + padded > max_bytes {
                break;
            }
            let child_rel = join_rel(&dir_rel, &ent.name);
            let ino = if plus {
                self.get_or_alloc_inode(&child_rel)?
            } else {
                self.peek_or_hash_inode(&child_rel)
            };
            if plus {
                out.extend_from_slice(&encode_entry_out(ino, ent.attr));
            }
            let mut dh = [0u8; FUSE_DIRENT_HDR_LEN];
            put_u64s(&mut dh, 0, &[ino, (idx + 1) as u64]);
            put_u32s(
                &mut dh,
                16,
                &[name.len() as u32, if ent.is_dir { DT_DIR } else { DT_REG }],
            );
            out.extend_from_slice(&dh);
            out.extend_from_slice(name);
            out.resize(out.len() + (padded - raw), 0);
        }
        Ok(out)
    }

    fn op_lseek(&self, nodeid: u64, body: &[u8]) -> Result<Vec<u8>, i32> {
        if body.len() < 24 {
            return Err(-EINVAL);
        }
        let ino = self.resolve_handle_inode(le_u64(&body[0..8]), nodeid, false)?;
        let (off, whence) = (le_u64(&body[8..16]), le_u32(&body[16..20]));
        let size = self.backend.stat(&self.inode_full_path(ino)?)?.size;
        let res = match whence {
            SEEK_SET => off,
            SEEK_END => size.saturating_add(off),
            SEEK_DATA if off < size => off,
            SEEK_HOLE if off < size => size,
            SEEK_DATA | SEEK_HOLE => return Err(-ENXIO),
            _ => return Err(-EINVAL),
        };
        Ok(res.to_le_bytes().to_vec())
    }

    fn inode_rel(&self, id: u64) -> Result<String, i32> {
        let e = self.inodes.iter().find(|e| e.id == id && !e.unlinked);
        e.map(|e| e.rel_path.clone()).ok_or(-ENOENT)
    }

    fn inode_full_path(&self, id: u64) -> Result<String, i32> {
        sanitize_confined_path(&self.root_dir, &self.inode_rel(id)?)
    }

    fn get_or_alloc_inode(&mut self, rel: &str) -> Result<u64, i32> {
        if let Some(e) = self
            .inodes
            .iter_mut()
            .find(|e| !e.unlinked && e.rel_path == rel)
        {
            e.lookup_count = e.lookup_count.saturating_add(1);
            return Ok(e.id);
        }
        if self.inodes.len() >= MAX_INODES {
            return Err(-ENOMEM);
        }
        let id = self.next_inode;
        self.next_inode = self.next_inode.saturating_add(1);
        let rel_path = String::from(rel);
        self.inodes.push(InodeEntry {
            id,
            rel_path,
            lookup_count: 1,
            unlinked: false,
        });
        Ok(id)
    }

    fn peek_or_hash_inode(&self, rel: &str) -> u64 {
        if let Some(e) = self
            .inodes
            .iter()
            .find(|e| !e.unlinked && e.rel_path == rel)
        {
            return e.id;
        }
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for &b in rel.as_bytes() {
            h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        (h | (1 << 63)).max(FUSE_ROOT_ID + 1)
    }

    fn forget_inode(&mut self, id: u64, nlookup: u64) {
        if id != FUSE_ROOT_ID {
            if let Some(e) = self.inodes.iter_mut().find(|e| e.id == id) {
                e.lookup_count = e.lookup_count.saturating_sub(nlookup);
            }
            self.prune_inode_if_unused(id);
        }
    }

    fn mark_unlinked(&mut self, rel: &str) {
        let mut ids = Vec::new();
        for e in &mut self.inodes {
            if !e.unlinked && e.id != FUSE_ROOT_ID && e.rel_path == rel {
                e.unlinked = true;
                ids.push(e.id);
            }
        }
        ids.into_iter()
            .for_each(|id| self.prune_inode_if_unused(id));
    }

    fn prune_inode_if_unused(&mut self, id: u64) {
        if id != FUSE_ROOT_ID && !self.handles.iter().any(|h| h.inode_id == id) {
            self.inodes.retain(|e| !(e.id == id && e.lookup_count == 0));
        }
    }

    fn alloc_handle(&mut self, inode_id: u64, is_dir: bool) -> Result<u64, i32> {
        if self.handles.len() >= MAX_OPEN_HANDLES {
            return Err(-EMFILE);
        }
        let fh = self.next_fh;
        self.next_fh = self.next_fh.saturating_add(1);
        self.handles.push(OpenHandle {
            fh,
            inode_id,
            is_dir,
        });
        Ok(fh)
    }

    fn resolve_handle_inode(&self, fh: u64, fallback: u64, want_dir: bool) -> Result<u64, i32> {
        if fh == 0 {
            return Ok(fallback);
        }
        let h = self.handles.iter().find(|h| h.fh == fh).ok_or(-EBADF)?;
        (h.is_dir == want_dir)
            .then_some(h.inode_id)
            .ok_or(if want_dir { -ENOTDIR } else { -EISDIR })
    }
}

fn require_len(body: &[u8], min: usize) -> Result<(), i32> {
    (body.len() >= min).then_some(()).ok_or(-EINVAL)
}

fn root_inode() -> InodeEntry {
    InodeEntry {
        id: FUSE_ROOT_ID,
        rel_path: String::new(),
        lookup_count: u64::MAX,
        unlinked: false,
    }
}

fn fuse_reply(unique: u64, error: i32, payload: &[u8]) -> Vec<u8> {
    let total = (FUSE_OUT_HDR_LEN + payload.len()) as u32;
    let mut out = vec![0u8; total as usize];
    put_u32s(&mut out, 0, &[total, error as u32]);
    put_u64(&mut out, 8, unique);
    out[FUSE_OUT_HDR_LEN..].copy_from_slice(payload);
    out
}

fn encode_attr(ino: u64, a: FsAttr) -> [u8; FUSE_ATTR_LEN] {
    let mut out = [0u8; FUSE_ATTR_LEN];
    let q = [ino, a.size, a.size.div_ceil(512), a.atime, a.mtime, a.ctime];
    put_u64s(&mut out, 0, &q);
    put_u32s(&mut out, 60, &[a.mode, a.nlink, a.uid, a.gid, 0, 4096]);
    out
}

fn encode_entry_out(ino: u64, attr: FsAttr) -> Vec<u8> {
    let mut out = vec![0u8; FUSE_ENTRY_OUT_LEN];
    put_u64s(&mut out, 0, &[ino, 1, 1, 1]);
    out[40..128].copy_from_slice(&encode_attr(ino, attr));
    out
}

fn encode_attr_out(ino: u64, attr: FsAttr) -> Vec<u8> {
    let mut out = vec![0u8; 16 + FUSE_ATTR_LEN];
    put_u64(&mut out, 0, 1);
    out[16..104].copy_from_slice(&encode_attr(ino, attr));
    out
}

fn encode_open_out(fh: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    put_u64(&mut out, 0, fh);
    out
}

fn parse_cstr(bytes: &[u8]) -> Result<&str, i32> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    core::str::from_utf8(&bytes[..end]).map_err(|_| -EINVAL)
}

fn parse_two_cstrs(bytes: &[u8]) -> Result<(&str, &str), i32> {
    let split = bytes.iter().position(|&b| b == 0).ok_or(-EINVAL)?;
    let a = core::str::from_utf8(&bytes[..split]).map_err(|_| -EINVAL)?;
    Ok((a, parse_cstr(&bytes[split + 1..])?))
}

fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn put_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
fn put_u32s(b: &mut [u8], base: usize, vals: &[u32]) {
    for (i, &v) in vals.iter().enumerate() {
        put_u32(b, base + i * 4, v);
    }
}
fn put_u64s(b: &mut [u8], base: usize, vals: &[u64]) {
    for (i, &v) in vals.iter().enumerate() {
        put_u64(b, base + i * 8, v);
    }
}
fn le_u32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}
fn le_u64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_mem::SliceGuestMem;
    use crate::virtio_mmio::{VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE};

    const Q_DESC: u64 = 0x1000;
    const REQ_BUF: u64 = 0x4000;
    const RESP_BUF: u64 = 0x1_4000;

    fn fh_body(fh: u64, len: usize, word16: Option<u32>) -> Vec<u8> {
        let mut b = vec![0u8; len];
        put_u64(&mut b, 0, fh);
        if let Some(w) = word16 {
            put_u32(&mut b, 16, w);
        }
        b
    }

    fn set_desc(mem: &mut dyn GuestMem, gpa: u64, addr: u64, len: u32, flags: u16, next: u16) {
        let mut d = [0u8; 16];
        put_u64(&mut d, 0, addr);
        put_u32(&mut d, 8, len);
        d[12..14].copy_from_slice(&flags.to_le_bytes());
        d[14..16].copy_from_slice(&next.to_le_bytes());
        assert!(mem.write_bytes(gpa, &d));
    }

    struct FsHarness {
        fs: VirtioMmioFs,
        ram: Vec<u8>,
        avail: u16,
        next_unique: u64,
    }

    impl FsHarness {
        fn new(root: &str) -> Self {
            let mut h = Self {
                fs: VirtioMmioFs::new(root, DEFAULT_FS_TAG),
                ram: vec![0u8; 0x5_0000],
                avail: 0,
                next_unique: 1,
            };
            h.setup_q(VIRTIO_FS_VQ_HIPRIO, 0x2_0000);
            h.setup_q(VIRTIO_FS_VQ_REQUEST, Q_DESC);
            h
        }

        fn setup_q(&mut self, q: u32, base: u64) {
            let mut mem = SliceGuestMem::new(&mut self.ram);
            let b = base as u32;
            let regs = [
                (0x30, q),
                (0x38, 16),
                (0x80, b),
                (0x90, b + 0x1000),
                (0xA0, b + 0x2000),
                (0x44, 1),
            ];
            for (o, v) in regs {
                self.fs.mmio_write(o, 4, v, &mut mem);
            }
        }

        fn req_bytes(opcode: u32, unique: u64, nodeid: u64, body: &[u8]) -> Vec<u8> {
            let len = (FUSE_IN_HDR_LEN + body.len()) as u32;
            let mut req = vec![0u8; len as usize];
            put_u32s(&mut req, 0, &[len, opcode]);
            put_u64s(&mut req, 8, &[unique, nodeid]);
            req[FUSE_IN_HDR_LEN..].copy_from_slice(body);
            req
        }

        fn call(&mut self, opcode: u32, nodeid: u64, body: &[u8]) -> (i32, Vec<u8>) {
            let unique = self.next_unique;
            self.next_unique += 1;
            let req = Self::req_bytes(opcode, unique, nodeid, body);
            let mut mem = SliceGuestMem::new(&mut self.ram);
            assert!(mem.write_bytes(REQ_BUF, &req));
            set_desc(
                &mut mem,
                Q_DESC,
                REQ_BUF,
                req.len() as u32,
                VIRTQ_DESC_F_NEXT,
                1,
            );
            set_desc(&mut mem, Q_DESC + 16, RESP_BUF, 4096, VIRTQ_DESC_F_WRITE, 0);
            let slot = u64::from(self.avail % 16);
            self.avail = self.avail.wrapping_add(1);
            assert!(mem.write_u16(Q_DESC + 0x1004 + slot * 2, 0));
            assert!(mem.write_u16(Q_DESC + 0x1002, self.avail));
            self.fs.mmio_write(0x50, 4, VIRTIO_FS_VQ_REQUEST, &mut mem);
            assert!(self.fs.interrupt_pending());
            self.fs.mmio_write(0x64, 4, 1, &mut mem);
            let used_len = mem.read_u32(Q_DESC + 0x2004 + slot * 8 + 4).unwrap() as usize;
            let mut raw = vec![0u8; used_len];
            assert!(mem.read_bytes(RESP_BUF, &mut raw));
            assert_eq!(le_u64(&raw[8..16]), unique);
            let err = i32::from_le_bytes(raw[4..8].try_into().unwrap());
            (err, raw[FUSE_OUT_HDR_LEN..].to_vec())
        }
    }

    #[test]
    fn sanitize_confined_path_rejects_traversal_and_escapes() {
        let ok = |r, p| sanitize_confined_path(r, p);
        assert_eq!(ok("/home/alice/", ""), Ok(String::from("/home/alice")));
        assert_eq!(
            ok("/home/alice", "./sub/./a.rs"),
            Ok(String::from("/home/alice/sub/a.rs"))
        );
        for bad in [
            "..",
            "../etc/passwd",
            "a/../../etc/shadow",
            "/etc/passwd",
            "a\\b",
            "\\x",
        ] {
            assert_eq!(ok("/home/alice", bad), Err(-EACCES));
        }
        assert_eq!(ok("/home/alice", "bad\0name"), Err(-EINVAL));
        assert_eq!(ok("relative/root", "a"), Err(-EINVAL));
        assert_eq!(ok("/home/../root", "a"), Err(-EACCES));
    }

    #[test]
    fn virtio_fs_config_space_and_full_split_vq_fuse_lifecycle() {
        let mut h = FsHarness::new("/home/alice");
        assert_eq!(h.fs.mmio_read(0x000, 4), VIRTIO_MMIO_MAGIC);
        assert_eq!(h.fs.mmio_read(0x004, 4), VIRTIO_MMIO_VERSION);
        assert_eq!(h.fs.mmio_read(0x008, 4), VIRTIO_DEV_FS);
        let tag: Vec<u8> = (0..DEFAULT_FS_TAG.len())
            .map(|i| h.fs.mmio_read(0x100 + i as u64, 1) as u8)
            .collect();
        assert_eq!(tag.as_slice(), DEFAULT_FS_TAG.as_bytes());
        assert_eq!(h.fs.mmio_read(0x124, 4), 1);
        h.fs.mmio_write(0x70, 4, 0x0F, &mut SliceGuestMem::new(&mut h.ram));

        let mut init = [0u8; 16];
        put_u32s(&mut init, 0, &[7, 36, 131_072, SUPPORTED_INIT_FLAGS]);
        let (err, p) = h.call(FUSE_INIT, 0, &init);
        assert_eq!(
            (err, p.len(), le_u32(&p[0..4]), le_u32(&p[4..8])),
            (0, 64, 7, 31)
        );
        assert!(h.fs.stats().fuse_initialized && h.fs.stats().driver_ok);

        let mut mk = vec![0u8; 8];
        put_u32(&mut mk, 0, 0o755);
        mk.extend_from_slice(b"work\0");
        let (err, p) = h.call(FUSE_MKDIR, FUSE_ROOT_ID, &mk);
        assert_eq!((err, p.len()), (0, FUSE_ENTRY_OUT_LEN));
        let work_ino = le_u64(&p[0..8]);

        let mut cr = vec![0u8; 16];
        put_u32(&mut cr, 4, 0o644);
        cr.extend_from_slice(b"notes.txt\0");
        let (err, p) = h.call(FUSE_CREATE, work_ino, &cr);
        assert_eq!((err, p.len()), (0, FUSE_ENTRY_OUT_LEN + 16));
        let (file_ino, fh) = (le_u64(&p[0..8]), le_u64(&p[128..136]));

        let text = b"hello from Linux App-Domain!";
        let mut wr = fh_body(fh, 40 + text.len(), Some(text.len() as u32));
        wr[40..].copy_from_slice(text);
        let (err, p) = h.call(FUSE_WRITE, file_ino, &wr);
        assert_eq!((err, le_u32(&p[0..4]) as usize), (0, text.len()));
        assert_eq!(h.call(FUSE_FSYNC, file_ino, &fh_body(fh, 16, None)).0, 0);
        assert_eq!(h.fs.backend().fsync_count(), 1);
        assert_eq!(
            h.call(FUSE_READ, file_ino, &fh_body(fh, 40, Some(128))),
            (0, text.to_vec())
        );
        let (err, p) = h.call(FUSE_LSEEK, file_ino, &fh_body(fh, 24, Some(SEEK_HOLE)));
        assert_eq!((err, le_u64(&p[0..8]) as usize), (0, text.len()));

        let mut sa = [0u8; 88];
        put_u32(&mut sa, 0, FATTR_SIZE);
        put_u64(&mut sa, 16, 5);
        let (err, p) = h.call(FUSE_SETATTR, file_ino, &sa);
        assert_eq!((err, le_u64(&p[24..32])), (0, 5));
        assert_eq!(h.call(FUSE_RELEASE, file_ino, &fh_body(fh, 24, None)).0, 0);

        let (err, p) = h.call(FUSE_OPENDIR, work_ino, &[0u8; 8]);
        assert_eq!(err, 0);
        let dfh = le_u64(&p[0..8]);
        let rdir = fh_body(dfh, 40, Some(1024));
        let (err, p) = h.call(FUSE_READDIR, work_ino, &rdir);
        assert_eq!(
            (err, &p[24..24 + le_u32(&p[16..20]) as usize]),
            (0, b"notes.txt".as_slice())
        );
        let (err, p) = h.call(FUSE_READDIRPLUS, work_ino, &rdir);
        assert_eq!((err, le_u64(&p[0..8])), (0, file_ino));
        assert_eq!(
            h.call(FUSE_RELEASEDIR, work_ino, &fh_body(dfh, 24, None)).0,
            0
        );

        let mut ren = FUSE_ROOT_ID.to_le_bytes().to_vec();
        ren.extend_from_slice(b"notes.txt\0moved.txt\0");
        assert_eq!(h.call(FUSE_RENAME, work_ino, &ren).0, 0);
        let (err, p) = h.call(FUSE_LOOKUP, FUSE_ROOT_ID, b"moved.txt\0");
        assert_eq!((err, le_u64(&p[0..8])), (0, file_ino));
        for bad in [&b"..\0"[..], &b"../etc\0"[..], &b"/etc/passwd\0"[..]] {
            assert_eq!(h.call(FUSE_LOOKUP, FUSE_ROOT_ID, bad).0, -EACCES);
        }
        assert_eq!(h.call(FUSE_UNLINK, FUSE_ROOT_ID, b"moved.txt\0").0, 0);
        assert_eq!(h.call(FUSE_RMDIR, FUSE_ROOT_ID, b"work\0").0, 0);
        let (err, p) = h.call(FUSE_STATFS, FUSE_ROOT_ID, &[]);
        assert_eq!((err, p.len(), le_u32(&p[40..44])), (0, 80, 4096));
        assert_eq!(h.call(FUSE_DESTROY, FUSE_ROOT_ID, &[]).0, 0);
        assert_eq!(
            (h.fs.stats().fuse_initialized, h.fs.stats().live_inodes),
            (false, 1)
        );
    }

    #[test]
    fn virtio_fs_hiprio_forget_open_flush_and_getattr() {
        let mut h = FsHarness::new("/home/bob");
        let b = h.fs.backend_mut();
        b.create_file("/home/bob/data.bin", 0o600).unwrap();
        b.write_file("/home/bob/data.bin", 0, b"abcdef").unwrap();

        let (err, p) = h.call(FUSE_LOOKUP, FUSE_ROOT_ID, b"data.bin\0");
        let ino = le_u64(&p[0..8]);
        assert_eq!((err, h.fs.stats().live_inodes), (0, 2));
        let (err, p) = h.call(FUSE_GETATTR, ino, &[0u8; 16]);
        assert_eq!((err, le_u64(&p[24..32])), (0, 6));

        let mut open = [0u8; 8];
        put_u32(&mut open, 0, O_TRUNC);
        let (err, p) = h.call(FUSE_OPEN, ino, &open);
        assert_eq!(err, 0);
        let flush = fh_body(le_u64(&p[0..8]), 24, None);
        assert_eq!(h.call(FUSE_FLUSH, ino, &flush).0, 0);
        assert_eq!(h.fs.backend().stat("/home/bob/data.bin").unwrap().size, 0);
        assert_eq!(h.call(FUSE_RELEASE, ino, &flush).0, 0);

        let req = FsHarness::req_bytes(FUSE_FORGET, 99, ino, &1u64.to_le_bytes());
        let mut mem = SliceGuestMem::new(&mut h.ram);
        assert!(mem.write_bytes(0x2_4000, &req));
        set_desc(&mut mem, 0x2_0000, 0x2_4000, req.len() as u32, 0, 0);
        assert!(mem.write_u16(0x2_1004, 0) && mem.write_u16(0x2_1002, 1));
        h.fs.mmio_write(0x50, 4, VIRTIO_FS_VQ_HIPRIO, &mut mem);
        assert_eq!(mem.read_u16(0x2_2002), Some(1));
        assert_eq!(mem.read_u32(0x2_2008), Some(0));
        assert_eq!(h.fs.stats().live_inodes, 1);
    }
}
