// SPDX-License-Identifier: Apache-2.0
//! Confined `/home/<user>` `VirtioFsBackend` backed by `rustic_sdk::vfs::VfsClient` (`M102`).
//!
//! Enforces strict confinement under a validated `/home/<user>` subtree using
//! [`rustic_driver_vm_srv::virtio_fs::sanitize_confined_path`]: any attempt to access `/vault`,
//! `/etc`, `/var`, another user's home directory, `..`, or backslash paths is rejected with
//! `-EACCES` before touching the underlying VFS client.

use alloc::{format, string::String, vec, vec::Vec};
use core::cell::RefCell;

use rustic_driver_vm_srv::{
    devices::PlatformDevices,
    guest_mem::{GuestMem, fetch_guest_insn},
    mmio_decode::MmioError,
    virtio_fs::{
        EACCES, EBADF, EEXIST, EINVAL, EIO, EISDIR, ENOENT, ENOSPC, ENOTDIR, ENOTEMPTY, EPERM,
        FsAttr, FsDirEntry, FsStatFs, MAX_FUSE_IO_BYTES, S_IFDIR, S_IFREG, VIRTIO_FS_GSI,
        VIRTIO_MMIO_FS_BASE, VirtioFsBackend, VirtioMmioFs, sanitize_confined_path,
    },
    virtio_mmio::VIRTIO_MMIO_SLOT_SIZE,
};
use rustic_sdk::{
    vfs::{DirEntry, Fd, FileKind, FsStats, OpenFlags, SeekFrom, Stat, VfsError},
    vm::VmVcpuState,
};

const MAX_TRUNCATE_COPY_BYTES: usize = 4 * 1024 * 1024;
const VFS_IO_CHUNK: usize = 65_536;

/// Abstract Ring-3 VFS operations so [`VfsFsBackend`] is backed by `VfsClient` on guest
/// targets and cleanly unit-tested on the host with zero `unsafe`.
pub trait VfsClientOps {
    fn stat(&mut self, path: &str) -> Result<Stat, VfsError>;
    fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>, VfsError>;
    fn mkdir(&mut self, path: &str) -> Result<u64, VfsError>;
    fn unlink(&mut self, path: &str) -> Result<(), VfsError>;
    fn rmdir(&mut self, path: &str) -> Result<(), VfsError>;
    fn rename(&mut self, old: &str, new: &str) -> Result<(), VfsError>;
    fn open(&mut self, path: &str, flags: OpenFlags) -> Result<Fd, VfsError>;
    fn read(&mut self, fd: Fd, out: &mut [u8]) -> Result<usize, VfsError>;
    fn write(&mut self, fd: Fd, data: &[u8]) -> Result<usize, VfsError>;
    fn seek(&mut self, fd: Fd, pos: SeekFrom) -> Result<u64, VfsError>;
    fn close(&mut self, fd: Fd) -> Result<(), VfsError>;
    fn sync_path(&mut self, path: &str) -> Result<(), VfsError>;
    fn statfs(&mut self, path: &str) -> Result<FsStats, VfsError>;
}

/// Validates and normalizes an App-Domain shared root strictly matching `/home/<user>`.
///
/// Rejects `/`, `/home`, `/vault`, `/etc`, traversal segments (`..`), NUL, backslashes, or
/// nested subpaths so an App-Domain VM can never be pointed at sensitive host directories.
pub fn validate_home_root(raw: &str) -> Result<String, i32> {
    let norm = sanitize_confined_path(raw, "")?;
    let mut segs = norm.split('/').filter(|s| !s.is_empty());
    let first = segs.next().ok_or(-EACCES)?;
    let user = segs.next().ok_or(-EACCES)?;
    if first != "home" || segs.next().is_some() {
        return Err(-EACCES);
    }
    if user.is_empty()
        || user.len() > 64
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(-EACCES);
    }
    Ok(norm)
}

/// Maps a [`VfsError`] into a negated POSIX errno for FUSE 7.31+ replies.
pub const fn map_vfs_error(err: VfsError) -> i32 {
    match err {
        VfsError::NotFound | VfsError::SnapshotNotFound => -ENOENT,
        VfsError::AlreadyExists | VfsError::SnapshotExists => -EEXIST,
        VfsError::NotDirectory => -ENOTDIR,
        VfsError::IsDirectory => -EISDIR,
        VfsError::NotEmpty => -ENOTEMPTY,
        VfsError::NoSpace | VfsError::QuotaExceeded => -ENOSPC,
        VfsError::Denied | VfsError::ReadOnly => -EACCES,
        VfsError::BadHandle => -EBADF,
        VfsError::InvalidName | VfsError::InvalidPath | VfsError::InvalidArg => -EINVAL,
        VfsError::CrossMount | VfsError::Busy => -EPERM,
        VfsError::Io
        | VfsError::Corrupt
        | VfsError::Checksum
        | VfsError::Unsupported
        | VfsError::Loop => -EIO,
    }
}

fn stat_to_fs_attr(st: Stat) -> Result<FsAttr, i32> {
    let perm = if (st.mode & 0o7777) == 0 {
        match st.kind {
            FileKind::Directory => 0o755,
            FileKind::File => 0o644,
            FileKind::Symlink => return Err(-EACCES),
        }
    } else {
        st.mode & 0o7777
    };
    let (kind_bits, nlink) = match st.kind {
        FileKind::Directory => (S_IFDIR, st.links.max(2)),
        FileKind::File => (S_IFREG, st.links.max(1)),
        FileKind::Symlink => return Err(-EACCES),
    };
    Ok(FsAttr {
        size: st.size,
        mode: kind_bits | perm,
        nlink,
        uid: 1000,
        gid: 1000,
        atime: st.modified_tick,
        mtime: st.modified_tick,
        ctime: st.created_tick,
    })
}

/// Real [`VirtioFsBackend`] backed by [`VfsClientOps`] strictly confined to `/home/<user>`.
pub struct VfsFsBackend<V: VfsClientOps> {
    root: String,
    vfs: RefCell<V>,
}

impl<V: VfsClientOps> VfsFsBackend<V> {
    /// Creates a new confined backend rooted strictly at `home_root` (`/home/<user>`).
    pub fn new(vfs: V, home_root: &str) -> Result<Self, i32> {
        let root = validate_home_root(home_root)?;
        Ok(Self {
            root,
            vfs: RefCell::new(vfs),
        })
    }

    pub fn root(&self) -> &str {
        &self.root
    }

    /// Ensures `path` stays strictly inside `self.root` using [`sanitize_confined_path`].
    pub fn confine_path(&self, path: &str) -> Result<String, i32> {
        if path.is_empty() || path.contains('\0') || path.contains('\\') || !path.starts_with('/') {
            return Err(-EACCES);
        }
        if path == self.root {
            return Ok(self.root.clone());
        }
        let Some(rel) = path
            .strip_prefix(&self.root)
            .and_then(|s| s.strip_prefix('/'))
        else {
            return Err(-EACCES);
        };
        let norm = sanitize_confined_path(&self.root, rel)?;
        if norm != path {
            return Err(-EACCES);
        }
        Ok(norm)
    }

    /// Consumes the backend and returns the owned VFS client.
    pub fn into_inner(self) -> V {
        self.vfs.into_inner()
    }
}

impl<V: VfsClientOps> VirtioFsBackend for VfsFsBackend<V> {
    fn stat(&self, path: &str) -> Result<FsAttr, i32> {
        let confined = self.confine_path(path)?;
        let st = self
            .vfs
            .borrow_mut()
            .stat(&confined)
            .map_err(map_vfs_error)?;
        stat_to_fs_attr(st)
    }

    fn set_attr(
        &mut self,
        path: &str,
        size: Option<u64>,
        _mode: Option<u32>,
        _mtime: Option<u64>,
    ) -> Result<FsAttr, i32> {
        let confined = self.confine_path(path)?;
        let vfs = self.vfs.get_mut();
        let st = vfs.stat(&confined).map_err(map_vfs_error)?;
        if let Some(new_size) = size {
            if st.kind == FileKind::Directory {
                return Err(-EISDIR);
            }
            let target_len = usize::try_from(new_size).map_err(|_| -ENOSPC)?;
            if target_len > MAX_TRUNCATE_COPY_BYTES {
                return Err(-ENOSPC);
            }
            if target_len == 0 {
                let fd = vfs
                    .open(&confined, OpenFlags::WRITE | OpenFlags::TRUNCATE)
                    .map_err(map_vfs_error)?;
                let _ = vfs.close(fd);
            } else if new_size != st.size {
                let mut buf = read_whole_file(vfs, &confined, target_len)?;
                buf.resize(target_len, 0);
                write_whole_file(vfs, &confined, &buf)?;
            }
        }
        let updated = vfs.stat(&confined).map_err(map_vfs_error)?;
        stat_to_fs_attr(updated)
    }

    fn create_file(&mut self, path: &str, _mode: u32) -> Result<FsAttr, i32> {
        let confined = self.confine_path(path)?;
        let vfs = self.vfs.get_mut();
        let fd = vfs
            .open(&confined, OpenFlags::WRITE | OpenFlags::CREATE)
            .map_err(map_vfs_error)?;
        let _ = vfs.close(fd);
        let st = vfs.stat(&confined).map_err(map_vfs_error)?;
        stat_to_fs_attr(st)
    }

    fn mkdir(&mut self, path: &str, _mode: u32) -> Result<FsAttr, i32> {
        let confined = self.confine_path(path)?;
        let vfs = self.vfs.get_mut();
        vfs.mkdir(&confined).map_err(map_vfs_error)?;
        let st = vfs.stat(&confined).map_err(map_vfs_error)?;
        stat_to_fs_attr(st)
    }

    fn unlink(&mut self, path: &str) -> Result<(), i32> {
        let confined = self.confine_path(path)?;
        if confined == self.root {
            return Err(-EPERM);
        }
        self.vfs.get_mut().unlink(&confined).map_err(map_vfs_error)
    }

    fn rmdir(&mut self, path: &str) -> Result<(), i32> {
        let confined = self.confine_path(path)?;
        if confined == self.root {
            return Err(-EPERM);
        }
        self.vfs.get_mut().rmdir(&confined).map_err(map_vfs_error)
    }

    fn rename(&mut self, old_path: &str, new_path: &str) -> Result<(), i32> {
        let old_c = self.confine_path(old_path)?;
        let new_c = self.confine_path(new_path)?;
        if old_c == self.root || new_c == self.root {
            return Err(-EPERM);
        }
        self.vfs
            .get_mut()
            .rename(&old_c, &new_c)
            .map_err(map_vfs_error)
    }

    fn read_file(&self, path: &str, offset: u64, len: usize) -> Result<Vec<u8>, i32> {
        let confined = self.confine_path(path)?;
        let want = len.min(MAX_FUSE_IO_BYTES);
        let mut vfs = self.vfs.borrow_mut();
        let fd = vfs
            .open(&confined, OpenFlags::READ)
            .map_err(map_vfs_error)?;
        let res = (|| {
            if offset > 0 {
                vfs.seek(fd, SeekFrom::Start(offset))
                    .map_err(map_vfs_error)?;
            }
            let mut out = vec![0u8; want];
            let mut filled = 0usize;
            while filled < want {
                match vfs.read(fd, &mut out[filled..]) {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(err) => return Err(map_vfs_error(err)),
                }
            }
            out.truncate(filled);
            Ok(out)
        })();
        let _ = vfs.close(fd);
        res
    }

    fn write_file(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<usize, i32> {
        let confined = self.confine_path(path)?;
        let vfs = self.vfs.get_mut();
        let fd = vfs
            .open(&confined, OpenFlags::WRITE | OpenFlags::CREATE)
            .map_err(map_vfs_error)?;
        let res = (|| {
            if offset > 0 {
                vfs.seek(fd, SeekFrom::Start(offset))
                    .map_err(map_vfs_error)?;
            }
            let mut written = 0usize;
            while written < data.len() {
                let end = (written + VFS_IO_CHUNK).min(data.len());
                match vfs.write(fd, &data[written..end]) {
                    Ok(0) => return Err(-EIO),
                    Ok(n) => written += n,
                    Err(err) => return Err(map_vfs_error(err)),
                }
            }
            Ok(written)
        })();
        let _ = vfs.close(fd);
        res
    }

    fn read_dir(&self, path: &str) -> Result<Vec<FsDirEntry>, i32> {
        let confined = self.confine_path(path)?;
        let mut vfs = self.vfs.borrow_mut();
        let entries = vfs.readdir(&confined).map_err(map_vfs_error)?;
        let mut out = Vec::with_capacity(entries.len());
        for entry in entries {
            if entry.kind == FileKind::Symlink {
                continue;
            }
            let child_path = format!("{confined}/{}", entry.name);
            let attr = match vfs.stat(&child_path) {
                Ok(st) => match stat_to_fs_attr(st) {
                    Ok(a) => a,
                    Err(_) => continue,
                },
                Err(_) => match entry.kind {
                    FileKind::Directory => FsAttr::directory(0o755),
                    FileKind::File => FsAttr::regular(entry.size, 0o644),
                    FileKind::Symlink => continue,
                },
            };
            out.push(FsDirEntry {
                name: entry.name,
                is_dir: entry.kind == FileKind::Directory,
                attr,
            });
        }
        Ok(out)
    }

    fn statfs(&self, path: &str) -> Result<FsStatFs, i32> {
        let confined = self.confine_path(path)?;
        let stats = self
            .vfs
            .borrow_mut()
            .statfs(&confined)
            .map_err(map_vfs_error)?;
        Ok(FsStatFs {
            blocks: stats.total_blocks,
            bfree: stats.free_blocks,
            bavail: stats.free_blocks,
            files: 4096,
            ffree: 2048,
            bsize: stats.block_size.max(4096),
            namelen: 255,
        })
    }

    fn fsync(&mut self, path: &str) -> Result<(), i32> {
        let confined = self.confine_path(path)?;
        self.vfs
            .get_mut()
            .sync_path(&confined)
            .map_err(map_vfs_error)
    }
}

fn read_whole_file<V: VfsClientOps>(
    vfs: &mut V,
    path: &str,
    max_len: usize,
) -> Result<Vec<u8>, i32> {
    let fd = vfs.open(path, OpenFlags::READ).map_err(map_vfs_error)?;
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; VFS_IO_CHUNK.min(max_len.max(1))];
    let res = loop {
        if buf.len() >= max_len {
            break Ok(buf);
        }
        let want = (max_len - buf.len()).min(chunk.len());
        match vfs.read(fd, &mut chunk[..want]) {
            Ok(0) => break Ok(buf),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(err) => break Err(map_vfs_error(err)),
        }
    };
    let _ = vfs.close(fd);
    res
}

fn write_whole_file<V: VfsClientOps>(vfs: &mut V, path: &str, data: &[u8]) -> Result<(), i32> {
    let fd = vfs
        .open(
            path,
            OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE,
        )
        .map_err(map_vfs_error)?;
    let mut off = 0usize;
    let res = loop {
        if off >= data.len() {
            break Ok(());
        }
        let end = (off + VFS_IO_CHUNK).min(data.len());
        match vfs.write(fd, &data[off..end]) {
            Ok(0) => break Err(-EIO),
            Ok(n) => off += n,
            Err(err) => break Err(map_vfs_error(err)),
        }
    };
    let _ = vfs.close(fd);
    res
}

fn fs_read_sized<B: VirtioFsBackend>(fs: &VirtioMmioFs<B>, off: u64, sz: u8) -> u64 {
    if sz == 8 {
        let lo = fs.mmio_read(off, 4);
        let hi = if off + 4 < VIRTIO_MMIO_SLOT_SIZE {
            fs.mmio_read(off + 4, 4)
        } else {
            0
        };
        (u64::from(hi) << 32) | u64::from(lo)
    } else {
        u64::from(fs.mmio_read(off, sz))
    }
}

fn fs_write_sized<B: VirtioFsBackend>(
    fs: &mut VirtioMmioFs<B>,
    devices: &mut PlatformDevices,
    mem: &mut dyn GuestMem,
    off: u64,
    sz: u8,
    val: u64,
) {
    if sz == 8 {
        fs.mmio_write(off, 4, val as u32, mem);
        if off + 4 < VIRTIO_MMIO_SLOT_SIZE {
            fs.mmio_write(off + 4, 4, (val >> 32) as u32, mem);
        }
    } else {
        fs.mmio_write(off, sz, val as u32, mem);
    }
    if fs.interrupt_pending() {
        let _ = devices.raise_gsi(VIRTIO_FS_GSI);
    }
}

/// Decodes x86/x86-64 EPT-violation MMIO strictly for slot-5 `VirtioMmioFs<B>` (`0xD000_5000`).
pub fn handle_fs_mmio_exit<B: VirtioFsBackend>(
    mem: &mut dyn GuestMem,
    vcpu: &mut VmVcpuState,
    fs: &mut VirtioMmioFs<B>,
    devices: &mut PlatformDevices,
) -> Result<bool, MmioError> {
    let Some(off) = vcpu
        .guest_phys_addr
        .checked_sub(VIRTIO_MMIO_FS_BASE)
        .filter(|&o| o < VIRTIO_MMIO_SLOT_SIZE)
    else {
        return Ok(false);
    };

    let mut buf = [0u8; 15];
    let avail =
        fetch_guest_insn(mem, vcpu, &mut buf).ok_or(MmioError::InstructionFetchOutOfBounds)?;
    let s = &buf[..avail];
    let is_64 = (vcpu.efer & (1 << 10)) != 0 && (vcpu.cs_ar & (1 << 13)) != 0;
    let cs_32 = (vcpu.cs_ar & (1 << 14)) != 0;
    let (mut pos, mut op16, mut addr_ov, mut rex) = (0usize, false, false, None);
    while let Some(&byte) = s.get(pos) {
        match byte {
            0x66 => op16 = true,
            0x67 => addr_ov = true,
            0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 | 0xF0 | 0xF2 | 0xF3 => {}
            0x40..=0x4F if is_64 => {
                rex = Some(byte);
                pos += 1;
                break;
            }
            _ => break,
        }
        pos += 1;
    }
    let op = *s.get(pos).ok_or(MmioError::TruncatedInstruction)?;
    pos += 1;

    let rex_w = rex.is_some_and(|r| (r & 0x08) != 0);
    let rex_r = rex.is_some_and(|r| (r & 0x04) != 0);
    let op_sz: u8 = if rex_w {
        8
    } else if is_64 || cs_32 {
        if op16 { 2 } else { 4 }
    } else if op16 {
        4
    } else {
        2
    };
    let addr16 = !is_64 && ((!cs_32) ^ addr_ov);

    let len = match op {
        0x88..=0x8B => {
            let (reg, next) = parse_modrm(s, pos, rex_r, addr16)?;
            let w = if (op & 1) == 0 { 1 } else { op_sz };
            rw_fs_reg(
                fs,
                devices,
                mem,
                vcpu,
                off,
                reg,
                w,
                rex.is_some(),
                (op & 2) != 0,
            );
            next
        }
        0xC6 | 0xC7 => {
            let (sub, ea) = parse_modrm(s, pos, false, addr16)?;
            if (sub & 7) != 0 {
                return Err(MmioError::UnsupportedOpcode(op));
            }
            let imm_len = if op == 0xC6 {
                1
            } else if op_sz == 2 {
                2
            } else {
                4
            };
            let imm = s
                .get(ea..ea + imm_len)
                .ok_or(MmioError::TruncatedInstruction)?;
            let mut raw = [0u8; 4];
            raw[..imm_len].copy_from_slice(imm);
            let write_sz = if op == 0xC6 { 1 } else { op_sz };
            let val = if write_sz == 8 {
                i64::from(i32::from_le_bytes(raw)) as u64
            } else {
                u64::from(u32::from_le_bytes(raw))
            };
            fs_write_sized(fs, devices, mem, off, write_sz, val);
            ea + imm_len
        }
        0xA0..=0xA3 => {
            let moffs = if is_64 {
                if addr_ov { 4 } else { 8 }
            } else if addr16 {
                2
            } else {
                4
            };
            if pos + moffs > avail {
                return Err(MmioError::TruncatedInstruction);
            }
            let w = if (op & 1) == 0 { 1 } else { op_sz };
            rw_fs_reg(
                fs,
                devices,
                mem,
                vcpu,
                off,
                0,
                w,
                rex.is_some(),
                op == 0xA0 || op == 0xA1,
            );
            pos + moffs
        }
        0x0F => {
            let op2 = *s.get(pos).ok_or(MmioError::TruncatedInstruction)?;
            if !matches!(op2, 0xB6 | 0xB7 | 0xBE | 0xBF) {
                return Err(MmioError::UnsupportedOpcode(op2));
            }
            let (reg, next) = parse_modrm(s, pos + 1, rex_r, addr16)?;
            let src_sz = if op2 == 0xB6 || op2 == 0xBE { 1u8 } else { 2u8 };
            let raw = fs_read_sized(fs, off, src_sz);
            let ext: u64 = match (src_sz, op2 == 0xBE || op2 == 0xBF) {
                (1, false) => raw & 0xFF,
                (2, false) => raw & 0xFFFF,
                (1, true) => i64::from(raw as u8 as i8) as u64,
                _ => i64::from(raw as u16 as i16) as u64,
            };
            let d = gpr_mut(vcpu, reg);
            *d = match op_sz {
                2 => (*d & !0xFFFF) | (ext & 0xFFFF),
                4 => u64::from(ext as u32),
                _ => ext,
            };
            next
        }
        _ => return Err(MmioError::UnsupportedOpcode(op)),
    };

    vcpu.rip = vcpu.rip.wrapping_add(len as u64);
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn rw_fs_reg<B: VirtioFsBackend>(
    fs: &mut VirtioMmioFs<B>,
    devices: &mut PlatformDevices,
    mem: &mut dyn GuestMem,
    vcpu: &mut VmVcpuState,
    off: u64,
    reg: u8,
    w: u8,
    has_rex: bool,
    is_read: bool,
) {
    let hi8 = w == 1 && !has_rex && (4..=7).contains(&reg);
    let (r, sh) = if hi8 { (reg - 4, 8u32) } else { (reg, 0u32) };
    let mask = [0, 0xFF, 0xFFFF, 0, 0xFFFF_FFFF]
        .get(usize::from(w))
        .copied()
        .unwrap_or(u64::MAX);
    if is_read {
        let v = fs_read_sized(fs, off, w) & mask;
        let d = gpr_mut(vcpu, r);
        *d = match w {
            1 | 2 => (*d & !(mask << sh)) | (v << sh),
            4 => u64::from(v as u32),
            _ => v,
        };
    } else {
        let val = (*gpr_mut(vcpu, r) >> sh) & mask;
        fs_write_sized(fs, devices, mem, off, w, val);
    }
}

fn parse_modrm(b: &[u8], pos: usize, rex_r: bool, addr16: bool) -> Result<(u8, usize), MmioError> {
    if addr16 {
        return Err(MmioError::UnsupportedAddressing);
    }
    let m = *b.get(pos).ok_or(MmioError::TruncatedInstruction)?;
    let (md, reg, rm) = (m >> 6, ((m >> 3) & 7) | (u8::from(rex_r) << 3), m & 7);
    if md == 3 {
        return Err(MmioError::UnsupportedAddressing);
    }
    let mut cur = pos + 1;
    if rm == 4 {
        let sib = *b.get(cur).ok_or(MmioError::TruncatedInstruction)?;
        cur += 1 + usize::from(md == 0 && (sib & 7) == 5) * 4;
    } else if md == 0 && rm == 5 {
        cur += 4;
    }
    cur += [0, 1, 4][usize::from(md)];
    (cur <= b.len())
        .then_some((reg, cur))
        .ok_or(MmioError::TruncatedInstruction)
}

pub(crate) fn gpr_mut(v: &mut VmVcpuState, reg: u8) -> &mut u64 {
    [
        &mut v.rax, &mut v.rcx, &mut v.rdx, &mut v.rbx, &mut v.rsp, &mut v.rbp, &mut v.rsi,
        &mut v.rdi, &mut v.r8, &mut v.r9, &mut v.r10, &mut v.r11, &mut v.r12, &mut v.r13,
        &mut v.r14, &mut v.r15,
    ][usize::from(reg & 0xF)]
}

/// Guest adapter wrapping [`rustic_sdk::vfs::VfsClient`] as [`VfsClientOps`].
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub struct GuestVfsClient(pub rustic_sdk::vfs::VfsClient);

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
impl VfsClientOps for GuestVfsClient {
    fn stat(&mut self, path: &str) -> Result<Stat, VfsError> {
        self.0.stat(path)
    }
    fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
        self.0.readdir(path)
    }
    fn mkdir(&mut self, path: &str) -> Result<u64, VfsError> {
        self.0.mkdir(path)
    }
    fn unlink(&mut self, path: &str) -> Result<(), VfsError> {
        self.0.unlink(path)
    }
    fn rmdir(&mut self, path: &str) -> Result<(), VfsError> {
        self.0.rmdir(path)
    }
    fn rename(&mut self, old: &str, new: &str) -> Result<(), VfsError> {
        self.0.rename(old, new)
    }
    fn open(&mut self, path: &str, flags: OpenFlags) -> Result<Fd, VfsError> {
        self.0.open(path, flags)
    }
    fn read(&mut self, fd: Fd, out: &mut [u8]) -> Result<usize, VfsError> {
        self.0.read(fd, out)
    }
    fn write(&mut self, fd: Fd, data: &[u8]) -> Result<usize, VfsError> {
        self.0.write(fd, data)
    }
    fn seek(&mut self, fd: Fd, pos: SeekFrom) -> Result<u64, VfsError> {
        self.0.seek(fd, pos)
    }
    fn close(&mut self, fd: Fd) -> Result<(), VfsError> {
        self.0.close(fd)
    }
    fn sync_path(&mut self, path: &str) -> Result<(), VfsError> {
        self.0.sync_path(path)
    }
    fn statfs(&mut self, path: &str) -> Result<FsStats, VfsError> {
        self.0.statfs(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;
    use rustic_driver_vm_srv::virtio_fs::{DEFAULT_FS_TAG, FUSE_LOOKUP, VirtioMmioFs};

    #[derive(Clone)]
    enum Entry {
        Dir,
        File(Vec<u8>),
    }

    struct OpenFd {
        path: String,
        offset: usize,
    }

    struct MockVfs {
        nodes: BTreeMap<String, Entry>,
        handles: BTreeMap<u32, OpenFd>,
        next_fd: u32,
        accessed_paths: Vec<String>,
    }

    impl MockVfs {
        fn with_alice_and_vault() -> Self {
            let mut nodes = BTreeMap::new();
            nodes.insert(String::from("/"), Entry::Dir);
            nodes.insert(String::from("/home"), Entry::Dir);
            nodes.insert(String::from("/home/alice"), Entry::Dir);
            nodes.insert(String::from("/home/bob"), Entry::Dir);
            nodes.insert(
                String::from("/home/bob/private.txt"),
                Entry::File(b"bob-secret".to_vec()),
            );
            nodes.insert(String::from("/vault"), Entry::Dir);
            nodes.insert(
                String::from("/vault/keys.txt"),
                Entry::File(b"master-key".to_vec()),
            );
            Self {
                nodes,
                handles: BTreeMap::new(),
                next_fd: 1,
                accessed_paths: Vec::new(),
            }
        }

        fn parent_exists(&self, path: &str) -> Result<(), VfsError> {
            let idx = path.rfind('/').ok_or(VfsError::InvalidPath)?;
            let parent = if idx == 0 { "/" } else { &path[..idx] };
            match self.nodes.get(parent) {
                Some(Entry::Dir) => Ok(()),
                Some(Entry::File(_)) => Err(VfsError::NotDirectory),
                None => Err(VfsError::NotFound),
            }
        }
    }

    impl VfsClientOps for MockVfs {
        fn stat(&mut self, path: &str) -> Result<Stat, VfsError> {
            self.accessed_paths.push(String::from(path));
            let (kind, size, mode) = match self.nodes.get(path).ok_or(VfsError::NotFound)? {
                Entry::Dir => (FileKind::Directory, 4096, 0o755),
                Entry::File(b) => (FileKind::File, b.len() as u64, 0o644),
            };
            Ok(Stat {
                ino: 1,
                kind,
                size,
                blocks: 1,
                mode,
                links: 1,
                generation: 1,
                created_tick: 1,
                modified_tick: 1,
            })
        }

        fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
            self.accessed_paths.push(String::from(path));
            if !matches!(self.nodes.get(path).ok_or(VfsError::NotFound)?, Entry::Dir) {
                return Err(VfsError::NotDirectory);
            }
            let prefix = format!("{path}/");
            Ok(self
                .nodes
                .iter()
                .filter_map(|(k, v)| {
                    let rest = k.strip_prefix(&prefix)?;
                    if rest.is_empty() || rest.contains('/') {
                        return None;
                    }
                    let (kind, size) = match v {
                        Entry::Dir => (FileKind::Directory, 4096),
                        Entry::File(b) => (FileKind::File, b.len() as u64),
                    };
                    Some(DirEntry {
                        name: String::from(rest),
                        ino: 2,
                        kind,
                        size,
                    })
                })
                .collect())
        }

        fn mkdir(&mut self, path: &str) -> Result<u64, VfsError> {
            self.accessed_paths.push(String::from(path));
            self.parent_exists(path)?;
            if self.nodes.contains_key(path) {
                return Err(VfsError::AlreadyExists);
            }
            self.nodes.insert(String::from(path), Entry::Dir);
            Ok(2)
        }

        fn unlink(&mut self, path: &str) -> Result<(), VfsError> {
            self.accessed_paths.push(String::from(path));
            match self.nodes.get(path).ok_or(VfsError::NotFound)? {
                Entry::Dir => Err(VfsError::IsDirectory),
                Entry::File(_) => {
                    self.nodes.remove(path);
                    Ok(())
                }
            }
        }

        fn rmdir(&mut self, path: &str) -> Result<(), VfsError> {
            self.accessed_paths.push(String::from(path));
            match self.nodes.get(path).ok_or(VfsError::NotFound)? {
                Entry::File(_) => return Err(VfsError::NotDirectory),
                Entry::Dir => {
                    let pfx = format!("{path}/");
                    if self.nodes.keys().any(|k| k.starts_with(&pfx)) {
                        return Err(VfsError::NotEmpty);
                    }
                }
            }
            self.nodes.remove(path);
            Ok(())
        }

        fn rename(&mut self, old: &str, new: &str) -> Result<(), VfsError> {
            self.accessed_paths.push(String::from(old));
            self.accessed_paths.push(String::from(new));
            self.parent_exists(new)?;
            let node = self.nodes.remove(old).ok_or(VfsError::NotFound)?;
            self.nodes.insert(String::from(new), node);
            Ok(())
        }

        fn open(&mut self, path: &str, flags: OpenFlags) -> Result<Fd, VfsError> {
            self.accessed_paths.push(String::from(path));
            match self.nodes.get_mut(path) {
                Some(Entry::Dir) => return Err(VfsError::IsDirectory),
                Some(Entry::File(data)) => {
                    if flags.contains(OpenFlags::TRUNCATE) {
                        data.clear();
                    }
                }
                None => {
                    if flags.contains(OpenFlags::CREATE) {
                        self.parent_exists(path)?;
                        self.nodes
                            .insert(String::from(path), Entry::File(Vec::new()));
                    } else {
                        return Err(VfsError::NotFound);
                    }
                }
            }
            let fd = self.next_fd;
            self.next_fd += 1;
            self.handles.insert(
                fd,
                OpenFd {
                    path: String::from(path),
                    offset: 0,
                },
            );
            Ok(Fd(fd))
        }

        fn read(&mut self, fd: Fd, out: &mut [u8]) -> Result<usize, VfsError> {
            let h = self.handles.get_mut(&fd.0).ok_or(VfsError::BadHandle)?;
            let Some(Entry::File(data)) = self.nodes.get(&h.path) else {
                return Err(VfsError::NotFound);
            };
            if h.offset >= data.len() {
                return Ok(0);
            }
            let n = out.len().min(data.len() - h.offset);
            out[..n].copy_from_slice(&data[h.offset..h.offset + n]);
            h.offset += n;
            Ok(n)
        }

        fn write(&mut self, fd: Fd, data: &[u8]) -> Result<usize, VfsError> {
            let h = self.handles.get_mut(&fd.0).ok_or(VfsError::BadHandle)?;
            let Some(Entry::File(buf)) = self.nodes.get_mut(&h.path) else {
                return Err(VfsError::NotFound);
            };
            let end = h.offset + data.len();
            if end > buf.len() {
                buf.resize(end, 0);
            }
            buf[h.offset..end].copy_from_slice(data);
            h.offset = end;
            Ok(data.len())
        }

        fn seek(&mut self, fd: Fd, pos: SeekFrom) -> Result<u64, VfsError> {
            let h = self.handles.get_mut(&fd.0).ok_or(VfsError::BadHandle)?;
            match pos {
                SeekFrom::Start(o) => {
                    h.offset = o as usize;
                    Ok(o)
                }
                _ => Err(VfsError::Unsupported),
            }
        }

        fn close(&mut self, fd: Fd) -> Result<(), VfsError> {
            self.handles.remove(&fd.0).ok_or(VfsError::BadHandle)?;
            Ok(())
        }

        fn sync_path(&mut self, path: &str) -> Result<(), VfsError> {
            self.accessed_paths.push(String::from(path));
            Ok(())
        }

        fn statfs(&mut self, path: &str) -> Result<FsStats, VfsError> {
            self.accessed_paths.push(String::from(path));
            Ok(FsStats {
                block_size: 4096,
                total_blocks: 16_384,
                used_blocks: 1024,
                free_blocks: 15_360,
                generation: 1,
                snapshot_count: 0,
            })
        }
    }

    #[test]
    fn rejects_invalid_home_roots_and_confines_alice_against_vault_and_traversal() {
        for bad in [
            "/",
            "/home",
            "/vault",
            "/etc",
            "/home/alice/sub",
            "/home/../vault",
        ] {
            assert!(validate_home_root(bad).is_err(), "root {bad} must fail");
        }
        assert_eq!(
            validate_home_root("/home/alice"),
            Ok(String::from("/home/alice"))
        );

        let mut backend =
            VfsFsBackend::new(MockVfs::with_alice_and_vault(), "/home/alice").expect("alice");

        // Operations inside /home/alice succeed end-to-end.
        let dir = backend.mkdir("/home/alice/docs", 0o755).expect("mkdir");
        assert!(dir.is_dir());
        let file = backend
            .create_file("/home/alice/docs/note.txt", 0o644)
            .expect("create");
        assert!(!file.is_dir());
        assert_eq!(
            backend
                .write_file("/home/alice/docs/note.txt", 0, b"hello rustic")
                .unwrap(),
            12
        );
        assert_eq!(
            backend
                .read_file("/home/alice/docs/note.txt", 6, 6)
                .unwrap(),
            b"rustic"
        );
        let trunc = backend
            .set_attr("/home/alice/docs/note.txt", Some(5), None, None)
            .unwrap();
        assert_eq!(trunc.size, 5);
        assert_eq!(
            backend
                .read_file("/home/alice/docs/note.txt", 0, 16)
                .unwrap(),
            b"hello"
        );
        backend
            .rename("/home/alice/docs/note.txt", "/home/alice/docs/saved.txt")
            .unwrap();
        let entries = backend.read_dir("/home/alice/docs").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "saved.txt");
        let stfs = backend.statfs("/home/alice").unwrap();
        assert_eq!(stfs.blocks, 16_384);
        backend.fsync("/home/alice/docs/saved.txt").unwrap();

        // Escapes to /vault, /home/bob, /home/alice2, .., or backslashes MUST fail with -EACCES
        // and NEVER even invoke the underlying VFS!
        for escape in [
            "/vault",
            "/vault/keys.txt",
            "/home/bob/private.txt",
            "/home/alice2/x",
            "/home/alice/../bob/private.txt",
            "/home/alice/../../vault/keys.txt",
            "/home/alice\\..\\vault",
            "/etc/passwd",
        ] {
            assert_eq!(backend.stat(escape), Err(-EACCES), "stat {escape}");
            assert_eq!(
                backend.read_file(escape, 0, 64),
                Err(-EACCES),
                "read {escape}"
            );
            assert_eq!(
                backend.write_file(escape, 0, b"x"),
                Err(-EACCES),
                "write {escape}"
            );
            assert_eq!(backend.unlink(escape), Err(-EACCES), "unlink {escape}");
        }
        assert_eq!(backend.rmdir("/home/alice"), Err(-EPERM));
        assert_eq!(
            backend.rename("/home/alice/docs/saved.txt", "/vault/exfil.txt"),
            Err(-EACCES)
        );

        let inner = backend.into_inner();
        assert!(
            inner
                .accessed_paths
                .iter()
                .all(|p| p == "/home/alice" || p.starts_with("/home/alice/")),
            "underlying VFS must never see a path outside /home/alice: {:?}",
            inner.accessed_paths
        );

        // Also verify VirtioMmioFs<VfsFsBackend> blocks FUSE_LOOKUP of ".." cleanly.
        let mut fs_dev = VirtioMmioFs::with_backend(
            VfsFsBackend::new(MockVfs::with_alice_and_vault(), "/home/alice").unwrap(),
            "/home/alice",
            DEFAULT_FS_TAG,
        );
        let mut req = Vec::new();
        let body = b"..\0";
        req.extend_from_slice(&((40 + body.len()) as u32).to_le_bytes());
        req.extend_from_slice(&FUSE_LOOKUP.to_le_bytes());
        req.extend_from_slice(&7u64.to_le_bytes()); // unique
        req.extend_from_slice(&1u64.to_le_bytes()); // root nodeid
        req.extend_from_slice(&[0u8; 16]);
        req.extend_from_slice(body);
        let resp = fs_dev.handle_fuse_request(&req).unwrap();
        let err = i32::from_le_bytes(resp[4..8].try_into().unwrap());
        assert_eq!(err, -EACCES);
    }
}
