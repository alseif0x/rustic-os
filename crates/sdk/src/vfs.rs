// SPDX-License-Identifier: Apache-2.0
//! Ergonomic Ring-3 VFS client and portable VFS types.
//!
//! Pure types (`VfsError`, `VfsRights`, `OpenFlags`, `SeekFrom`, `Stat`,
//! `DirEntry`, `FsStats`, `SnapshotInfo`, `DiffEntry`, `DiffKind`, `FileKind`)
//! are available on every target for host-side testing. The IPC + shared-VMO
//! [`VfsClient`] exists on the guest target (`x86_64-unknown-none`).

pub use rustic_vfs::{
    BranchId, BranchInfo, BranchLimits, BranchState, BranchStatus, BranchUsage, Change, ChangeKind,
    ClientId, Conflict, ConflictReason, DiffEntry, DiffKind, DirEntry, Fd, FileKind, FsStats,
    MergeOutcome, OpenFlags, SeekFrom, SnapshotInfo, Stat, Version, VfsError, VfsRights,
    normalize_path,
};

/// Error type returned by [`VfsClient`] operations.
pub type VfsClientError = VfsError;

/// Number of 4 KiB pages allocated for each [`VfsClient`]'s shared transfer VMO (64 KiB).
pub const TRANSFER_VMO_PAGES: u64 = 16;
/// Byte size of the shared transfer VMO (`16 * 4096 = 65_536`).
pub const TRANSFER_VMO_BYTES: usize =
    (TRANSFER_VMO_PAGES as usize) * (crate::vmo::PAGE_SIZE as usize);

#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
const INPUT_SLOT_LEN: usize = 1024;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
const INPUT_A_OFF: usize = 0;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
const INPUT_B_OFF: usize = INPUT_SLOT_LEN;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
const INPUT_C_OFF: usize = INPUT_SLOT_LEN * 2;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
const OUT_OFF: usize = 4096;
#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
const OUT_CAP: usize = TRANSFER_VMO_BYTES - OUT_OFF;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
const DATA_OFF: usize = 0;
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
const DATA_CAP: usize = TRANSFER_VMO_BYTES;

#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
fn write_text_slot(
    buf: &mut [u8],
    offset: usize,
    max_len: usize,
    text: &str,
    too_long_err: VfsError,
) -> Result<(u64, u64), VfsError> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > max_len {
        return Err(too_long_err);
    }
    let end = offset
        .checked_add(bytes.len())
        .ok_or(VfsError::InvalidArg)?;
    let dst = buf.get_mut(offset..end).ok_or(VfsError::InvalidArg)?;
    dst.copy_from_slice(bytes);
    Ok((offset as u64, bytes.len() as u64))
}

#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
fn read_out_slice(buf: &[u8], len: u64) -> Result<&[u8], VfsError> {
    let count = usize::try_from(len).map_err(|_| VfsError::Io)?;
    if count > OUT_CAP {
        return Err(VfsError::Io);
    }
    let end = OUT_OFF.checked_add(count).ok_or(VfsError::Io)?;
    buf.get(OUT_OFF..end).ok_or(VfsError::Io)
}

#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
const fn is_stale_correlation(reply_corr: u64, expected_corr: u64) -> bool {
    reply_corr < expected_corr
}

#[cfg(any(test, all(target_arch = "x86_64", target_os = "none")))]
fn pages_for_vmo_file(size: u64) -> Result<(u64, usize), VfsError> {
    if size == 0 {
        return Err(VfsError::InvalidArg);
    }
    let pages = size.div_ceil(crate::vmo::PAGE_SIZE);
    if pages > crate::vmo::MAX_PAGES {
        return Err(VfsError::NoSpace);
    }
    let byte_len = usize::try_from(size).map_err(|_| VfsError::NoSpace)?;
    Ok((pages, byte_len))
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use alloc::string::String;
    use alloc::vec::Vec;
    use rustic_abi::ipc as ipc_abi;
    use rustic_vfs::{
        FS_STATS_ENCODED_LEN, RequestPayload, STAT_ENCODED_LEN, VfsReply, VfsRequest, VmoSlice32,
        decode_branch_changes, decode_branch_info, decode_branch_list, decode_branch_status,
        decode_diff_entries, decode_dir_entries, decode_fs_stats, decode_merge_outcome,
        decode_snapshot_list, decode_stat,
    };

    use crate::{
        ipc::{Endpoint, Message},
        runtime,
        vmo::{RIGHT_MAP, RIGHT_READ, RIGHT_WRITE, Vmo, VmoMapping},
    };

    /// Maximum ticks to wait for one synchronous VFS RPC round-trip.
    const RPC_TIMEOUT_TICKS: u64 = 2000;

    /// Synchronous Ring-3 client for `vfs-srv`.
    ///
    /// Owns the IPC [`Endpoint`] and a reusable 64 KiB mapped shared [`Vmo`]
    /// attached on [`VfsClient::connect`]. Dropping a [`VfsClient`] unmaps and
    /// closes the transfer VMO and closes the IPC endpoint cleanly.
    pub struct VfsClient {
        endpoint: Option<Endpoint>,
        vmo: Option<Vmo>,
        mapping: Option<VmoMapping>,
        next_request_id: u64,
    }

    impl VfsClient {
        /// Connects to `vfs-srv` over `channel_token`, allocating, mapping,
        /// sharing, and attaching a 16-page (64 KiB) transfer VMO.
        pub fn connect(channel_token: u64) -> Result<Self, VfsError> {
            if channel_token == 0 {
                return Err(VfsError::InvalidArg);
            }
            let endpoint = Endpoint::from_bootstrap(channel_token);
            let Ok(vmo) = Vmo::create(TRANSFER_VMO_PAGES) else {
                let _ = endpoint.close();
                return Err(VfsError::NoSpace);
            };
            let Ok(mapping) = vmo.map(true) else {
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(VfsError::Io);
            };
            if mapping.len() < TRANSFER_VMO_BYTES {
                let _ = mapping.unmap();
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(VfsError::Io);
            }
            let Ok(peer_handle) = vmo.share(&endpoint, RIGHT_READ | RIGHT_WRITE | RIGHT_MAP) else {
                let _ = mapping.unmap();
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(VfsError::Io);
            };

            let mut client = Self {
                endpoint: Some(endpoint),
                vmo: Some(vmo),
                mapping: Some(mapping),
                next_request_id: 1,
            };
            client.rpc(RequestPayload::AttachVmo {
                vmo_handle: peer_handle,
                vmo_bytes: TRANSFER_VMO_BYTES as u64,
            })?;
            Ok(client)
        }

        /// Opens a file at `path` with `flags`, returning a client-local [`Fd`].
        pub fn open(&mut self, path: &str, flags: OpenFlags) -> Result<Fd, VfsError> {
            let (path_offset, path_len) =
                self.write_slot(INPUT_A_OFF, path, VfsError::InvalidPath)?;
            let (raw_fd, _) = self.rpc(RequestPayload::Open {
                path_offset,
                path_len,
                flags,
            })?;
            let fd = u32::try_from(raw_fd).map_err(|_| VfsError::Io)?;
            if fd == 0 {
                return Err(VfsError::Io);
            }
            Ok(Fd(fd))
        }

        /// Reads up to `out.len()` bytes (capped to one 64 KiB transfer chunk) from `fd`.
        pub fn read(&mut self, fd: Fd, out: &mut [u8]) -> Result<usize, VfsError> {
            if out.is_empty() {
                return Ok(0);
            }
            let want = out.len().min(DATA_CAP);
            let n = self.read_into_transfer(fd, want)?;
            let src = self.vmo_slice()?;
            out[..n].copy_from_slice(&src[DATA_OFF..DATA_OFF + n]);
            Ok(n)
        }

        /// Writes up to `data.len()` bytes (capped to one 64 KiB transfer chunk) to `fd`.
        pub fn write(&mut self, fd: Fd, data: &[u8]) -> Result<usize, VfsError> {
            if data.is_empty() {
                return Ok(0);
            }
            let chunk = data.len().min(DATA_CAP);
            {
                let dst = self.vmo_slice_mut()?;
                dst[DATA_OFF..DATA_OFF + chunk].copy_from_slice(&data[..chunk]);
            }
            let tick = runtime::clock();
            let (written, _) = self.rpc(RequestPayload::Write {
                fd,
                vmo_offset: DATA_OFF as u64,
                len: chunk as u64,
                tick,
            })?;
            let n = usize::try_from(written).map_err(|_| VfsError::Io)?;
            if n > chunk {
                return Err(VfsError::Io);
            }
            Ok(n)
        }

        /// Repositions the byte offset of `fd` and returns the new absolute offset.
        pub fn seek(&mut self, fd: Fd, pos: SeekFrom) -> Result<u64, VfsError> {
            let (offset, _) = self.rpc(RequestPayload::Seek { fd, pos })?;
            Ok(offset)
        }

        /// Closes an open file descriptor.
        pub fn close(&mut self, fd: Fd) -> Result<(), VfsError> {
            self.rpc(RequestPayload::Close { fd })?;
            Ok(())
        }

        /// Reads the entire file at `path` into a newly allocated [`Vec<u8>`].
        pub fn read_to_vec(&mut self, path: &str) -> Result<Vec<u8>, VfsError> {
            let fd = self.open(path, OpenFlags::READ)?;
            let mut out = Vec::new();
            loop {
                match self.read_into_transfer(fd, DATA_CAP) {
                    Ok(0) => break,
                    Ok(n) => {
                        let slice = self.vmo_slice()?;
                        out.extend_from_slice(&slice[DATA_OFF..DATA_OFF + n]);
                    }
                    Err(err) => {
                        let _ = self.close(fd);
                        return Err(err);
                    }
                }
            }
            self.close(fd)?;
            Ok(out)
        }

        /// Writes all of `data` to `path` (creating if missing, truncating unless `append`),
        /// flushes via `fsync`, and closes the descriptor.
        pub fn write_all(&mut self, path: &str, data: &[u8], append: bool) -> Result<(), VfsError> {
            let mode = if append {
                OpenFlags::APPEND
            } else {
                OpenFlags::TRUNCATE
            };
            let fd = self.open(path, OpenFlags::WRITE | OpenFlags::CREATE | mode)?;
            let mut written_total = 0usize;
            while written_total < data.len() {
                match self.write(fd, &data[written_total..]) {
                    Ok(0) => {
                        let _ = self.close(fd);
                        return Err(VfsError::Io);
                    }
                    Ok(n) => written_total += n,
                    Err(err) => {
                        let _ = self.close(fd);
                        return Err(err);
                    }
                }
            }
            if let Err(err) = self.fsync(fd) {
                let _ = self.close(fd);
                return Err(err);
            }
            self.close(fd)
        }

        /// Reads the entire file at `path` into a freshly allocated, unmapped [`Vmo`]
        /// sized to `ceil(size / 4096)` pages, returning `(vmo, byte_len)`.
        pub fn read_into_vmo(&mut self, path: &str) -> Result<(Vmo, usize), VfsError> {
            let st = self.stat(path)?;
            if st.kind != FileKind::File {
                return Err(VfsError::IsDirectory);
            }
            let (pages, byte_len) = pages_for_vmo_file(st.size)?;
            let dest_vmo = Vmo::create(pages).map_err(|_| VfsError::NoSpace)?;
            let mut dest_map = dest_vmo.map(true).map_err(|_| VfsError::Io)?;
            if dest_map.len() < byte_len {
                return Err(VfsError::Io);
            }
            let fd = self.open(path, OpenFlags::READ)?;

            let mut total = 0usize;
            let result = loop {
                if total >= byte_len {
                    break Ok(());
                }
                let want = (byte_len - total).min(DATA_CAP);
                match self.read_into_transfer(fd, want) {
                    Ok(0) => break Err(VfsError::Io),
                    Ok(n) => {
                        let src = match self.vmo_slice() {
                            Ok(s) => s,
                            Err(err) => break Err(err),
                        };
                        let Some(dst) = dest_map.as_mut_slice() else {
                            break Err(VfsError::Io);
                        };
                        dst[total..total + n].copy_from_slice(&src[DATA_OFF..DATA_OFF + n]);
                        total += n;
                    }
                    Err(err) => break Err(err),
                }
            };

            let close_res = self.close(fd);
            let unmap_res = dest_map.unmap().map_err(|_| VfsError::Io);
            result?;
            close_res?;
            unmap_res?;
            Ok((dest_vmo, byte_len))
        }

        /// Queries metadata for `path` (following symbolic links).
        pub fn stat(&mut self, path: &str) -> Result<Stat, VfsError> {
            let (path_offset, path_len) =
                self.write_slot(INPUT_A_OFF, path, VfsError::InvalidPath)?;
            let (written, _) = self.rpc(RequestPayload::Stat {
                path_offset,
                path_len,
                out_offset: OUT_OFF as u64,
                out_capacity: STAT_ENCODED_LEN as u64,
            })?;
            let raw = read_out_slice(self.vmo_slice()?, written)?;
            decode_stat(raw).map_err(|_| VfsError::Io)
        }

        /// Queries metadata for `path` without following the final component if it is a symlink.
        pub fn lstat(&mut self, path: &str) -> Result<Stat, VfsError> {
            let (path_offset, path_len) =
                self.write_slot(INPUT_A_OFF, path, VfsError::InvalidPath)?;
            let (written, _) = self.rpc(RequestPayload::Lstat {
                path_offset,
                path_len,
                out_offset: OUT_OFF as u64,
                out_capacity: STAT_ENCODED_LEN as u64,
            })?;
            let raw = read_out_slice(self.vmo_slice()?, written)?;
            decode_stat(raw).map_err(|_| VfsError::Io)
        }

        /// Creates a symbolic link at `link_path` pointing to `target`, returning its inode number.
        pub fn symlink(&mut self, link_path: &str, target: &str) -> Result<u64, VfsError> {
            let (link_offset, link_len) =
                self.write_slot(INPUT_A_OFF, link_path, VfsError::InvalidPath)?;
            let (target_offset, target_len) =
                self.write_slot(INPUT_B_OFF, target, VfsError::InvalidPath)?;
            let tick = runtime::clock();
            let (ino, _) = self.rpc(RequestPayload::Symlink {
                link_offset,
                link_len,
                target_offset,
                target_len,
                tick,
            })?;
            Ok(ino)
        }

        /// Reads the raw UTF-8 target string stored in the symbolic link at `path`.
        pub fn readlink(&mut self, path: &str) -> Result<String, VfsError> {
            let (path_offset, path_len) =
                self.write_slot(INPUT_A_OFF, path, VfsError::InvalidPath)?;
            let (written, _) = self.rpc(RequestPayload::Readlink {
                path_offset,
                path_len,
                out_offset: OUT_OFF as u64,
                out_capacity: OUT_CAP as u64,
            })?;
            let raw = read_out_slice(self.vmo_slice()?, written)?;
            let text = core::str::from_utf8(raw).map_err(|_| VfsError::Io)?;
            Ok(String::from(text))
        }

        /// Creates a hard link at `new_path` referencing `existing_path`, returning `(ino, links)`.
        pub fn hardlink(
            &mut self,
            existing_path: &str,
            new_path: &str,
        ) -> Result<(u64, u32), VfsError> {
            let (existing_offset, existing_len) =
                self.write_slot(INPUT_A_OFF, existing_path, VfsError::InvalidPath)?;
            let (new_offset, new_len) =
                self.write_slot(INPUT_B_OFF, new_path, VfsError::InvalidPath)?;
            let tick = runtime::clock();
            let (ino, links) = self.rpc(RequestPayload::Hardlink {
                existing_offset,
                existing_len,
                new_offset,
                new_len,
                tick,
            })?;
            let links_u32 = u32::try_from(links).map_err(|_| VfsError::Io)?;
            Ok((ino, links_u32))
        }

        /// Issues TRIM/DISCARD for free blocks on the mount covering `path`, returning blocks trimmed.
        pub fn trim(&mut self, path: &str) -> Result<u64, VfsError> {
            let (path_offset, path_len) =
                self.write_slot(INPUT_A_OFF, path, VfsError::InvalidPath)?;
            let (trimmed, _) = self.rpc(RequestPayload::Trim {
                path_offset,
                path_len,
            })?;
            Ok(trimmed)
        }

        /// Lists directory entries at `path`.
        pub fn readdir(&mut self, path: &str) -> Result<Vec<DirEntry>, VfsError> {
            let (path_offset, path_len) =
                self.write_slot(INPUT_A_OFF, path, VfsError::InvalidPath)?;
            let (written, _) = self.rpc(RequestPayload::ReadDir {
                path_offset,
                path_len,
                out_offset: OUT_OFF as u64,
                out_capacity: OUT_CAP as u64,
            })?;
            let raw = read_out_slice(self.vmo_slice()?, written)?;
            decode_dir_entries(raw).map_err(|_| VfsError::Io)
        }

        /// Creates a new directory at `path`, returning its inode number.
        pub fn mkdir(&mut self, path: &str) -> Result<u64, VfsError> {
            let (path_offset, path_len) =
                self.write_slot(INPUT_A_OFF, path, VfsError::InvalidPath)?;
            let tick = runtime::clock();
            let (ino, _) = self.rpc(RequestPayload::Mkdir {
                path_offset,
                path_len,
                tick,
            })?;
            Ok(ino)
        }

        /// Deletes a regular file at `path`.
        pub fn unlink(&mut self, path: &str) -> Result<(), VfsError> {
            let (path_offset, path_len) =
                self.write_slot(INPUT_A_OFF, path, VfsError::InvalidPath)?;
            let tick = runtime::clock();
            self.rpc(RequestPayload::Unlink {
                path_offset,
                path_len,
                tick,
            })?;
            Ok(())
        }

        /// Deletes an empty directory at `path`.
        pub fn rmdir(&mut self, path: &str) -> Result<(), VfsError> {
            let (path_offset, path_len) =
                self.write_slot(INPUT_A_OFF, path, VfsError::InvalidPath)?;
            let tick = runtime::clock();
            self.rpc(RequestPayload::Rmdir {
                path_offset,
                path_len,
                tick,
            })?;
            Ok(())
        }

        /// Renames `old` to `new` within the same mount.
        pub fn rename(&mut self, old: &str, new: &str) -> Result<(), VfsError> {
            let (old_offset, old_len) = self.write_slot(INPUT_A_OFF, old, VfsError::InvalidPath)?;
            let (new_offset, new_len) = self.write_slot(INPUT_B_OFF, new, VfsError::InvalidPath)?;
            let tick = runtime::clock();
            self.rpc(RequestPayload::Rename {
                old_offset,
                old_len,
                new_offset,
                new_len,
                tick,
            })?;
            Ok(())
        }

        /// Flushes the mount backing open file descriptor `fd`.
        pub fn fsync(&mut self, fd: Fd) -> Result<(), VfsError> {
            self.rpc(RequestPayload::Fsync { fd })?;
            Ok(())
        }

        /// Flushes the mount covering `path`.
        pub fn sync_path(&mut self, path: &str) -> Result<(), VfsError> {
            let (path_offset, path_len) =
                self.write_slot(INPUT_A_OFF, path, VfsError::InvalidPath)?;
            self.rpc(RequestPayload::SyncPath {
                path_offset,
                path_len,
            })?;
            Ok(())
        }

        /// Flushes and safely unmounts a non-root mount point such as `/mnt/usb`
        /// (bootstrap client only; returns [`VfsError::Busy`] if files remain open).
        pub fn unmount(&mut self, path: &str) -> Result<(), VfsError> {
            let (path_offset, path_len) =
                self.write_slot(INPUT_A_OFF, path, VfsError::InvalidPath)?;
            self.rpc(RequestPayload::Unmount {
                path_offset,
                path_len,
            })?;
            Ok(())
        }

        /// Queries filesystem statistics for the mount covering `path`.
        pub fn statfs(&mut self, path: &str) -> Result<FsStats, VfsError> {
            let (path_offset, path_len) =
                self.write_slot(INPUT_A_OFF, path, VfsError::InvalidPath)?;
            let (written, _) = self.rpc(RequestPayload::StatFs {
                path_offset,
                path_len,
                out_offset: OUT_OFF as u64,
                out_capacity: FS_STATS_ENCODED_LEN as u64,
            })?;
            let raw = read_out_slice(self.vmo_slice()?, written)?;
            decode_fs_stats(raw).map_err(|_| VfsError::Io)
        }

        /// Creates an O(1) CoW snapshot named `name` on the mount covering `path`,
        /// returning `(snapshot_id, generation)`.
        pub fn snap_create(&mut self, path: &str, name: &str) -> Result<(u64, u64), VfsError> {
            let (path_offset, path_len) =
                self.write_slot(INPUT_A_OFF, path, VfsError::InvalidPath)?;
            let (name_offset, name_len) =
                self.write_slot(INPUT_B_OFF, name, VfsError::InvalidName)?;
            let tick = runtime::clock();
            self.rpc(RequestPayload::SnapCreate {
                path_offset,
                path_len,
                name_offset,
                name_len,
                tick,
            })
        }

        /// Lists snapshots on the mount covering `path`.
        pub fn snap_list(&mut self, path: &str) -> Result<Vec<SnapshotInfo>, VfsError> {
            let (path_offset, path_len) =
                self.write_slot(INPUT_A_OFF, path, VfsError::InvalidPath)?;
            let (written, _) = self.rpc(RequestPayload::SnapList {
                path_offset,
                path_len,
                out_offset: OUT_OFF as u64,
                out_capacity: OUT_CAP as u64,
            })?;
            let raw = read_out_slice(self.vmo_slice()?, written)?;
            decode_snapshot_list(raw).map_err(|_| VfsError::Io)
        }

        /// Rolls back the mount covering `path` to snapshot `name`.
        pub fn snap_rollback(&mut self, path: &str, name: &str) -> Result<(), VfsError> {
            let (path_offset, path_len) =
                self.write_slot(INPUT_A_OFF, path, VfsError::InvalidPath)?;
            let (name_offset, name_len) =
                self.write_slot(INPUT_B_OFF, name, VfsError::InvalidName)?;
            let tick = runtime::clock();
            self.rpc(RequestPayload::SnapRollback {
                path_offset,
                path_len,
                name_offset,
                name_len,
                tick,
            })?;
            Ok(())
        }

        /// Deletes snapshot `name` on the mount covering `path`.
        pub fn snap_delete(&mut self, path: &str, name: &str) -> Result<(), VfsError> {
            let (path_offset, path_len) =
                self.write_slot(INPUT_A_OFF, path, VfsError::InvalidPath)?;
            let (name_offset, name_len) =
                self.write_slot(INPUT_B_OFF, name, VfsError::InvalidName)?;
            self.rpc(RequestPayload::SnapDelete {
                path_offset,
                path_len,
                name_offset,
                name_len,
            })?;
            Ok(())
        }

        /// Computes a structural diff between snapshots `from` and `to` (`None` = live tree)
        /// on the mount covering `path`.
        pub fn snap_diff(
            &mut self,
            path: &str,
            from: Option<&str>,
            to: Option<&str>,
        ) -> Result<Vec<DiffEntry>, VfsError> {
            let (p_off, p_len) = self.write_slot(INPUT_A_OFF, path, VfsError::InvalidPath)?;
            let path_slice = VmoSlice32 {
                offset: p_off as u32,
                len: p_len as u32,
            };
            let from_slice = match from {
                Some(name) => {
                    let (off, len) = self.write_slot(INPUT_B_OFF, name, VfsError::InvalidName)?;
                    Some(VmoSlice32 {
                        offset: off as u32,
                        len: len as u32,
                    })
                }
                None => None,
            };
            let to_slice = match to {
                Some(name) => {
                    let (off, len) = self.write_slot(INPUT_C_OFF, name, VfsError::InvalidName)?;
                    Some(VmoSlice32 {
                        offset: off as u32,
                        len: len as u32,
                    })
                }
                None => None,
            };
            let (written, _) = self.rpc(RequestPayload::SnapDiff {
                path: path_slice,
                from: from_slice,
                to: to_slice,
                out_offset: OUT_OFF as u64,
                out_capacity: OUT_CAP as u64,
            })?;
            let raw = read_out_slice(self.vmo_slice()?, written)?;
            decode_diff_entries(raw).map_err(|_| VfsError::Io)
        }

        /// Registers an additional client endpoint with `vfs-srv` (primary bootstrap client only).
        pub fn add_client(
            &mut self,
            endpoint_token: u64,
            client_pid: u64,
            rights: VfsRights,
            prefix: &str,
        ) -> Result<(), VfsError> {
            if endpoint_token == 0 || client_pid == 0 {
                return Err(VfsError::InvalidArg);
            }
            let (prefix_offset, prefix_len) =
                self.write_slot(INPUT_A_OFF, prefix, VfsError::InvalidPath)?;
            self.rpc(RequestPayload::AddClient {
                endpoint_token,
                client_pid,
                rights: u64::from(rights.bits()),
                prefix_offset,
                prefix_len,
            })?;
            Ok(())
        }

        /// Mounts a secondary FAT32 block device endpoint at `mount_path` (bootstrap client only).
        pub fn mount_fat32(
            &mut self,
            blk_endpoint_token: u64,
            blk_pid: u64,
            mount_path: &str,
        ) -> Result<(), VfsError> {
            if blk_endpoint_token == 0 {
                return Err(VfsError::InvalidArg);
            }
            let (path_offset, path_len) =
                self.write_slot(INPUT_A_OFF, mount_path, VfsError::InvalidPath)?;
            self.rpc(RequestPayload::MountFat32 {
                blk_endpoint_token,
                blk_pid,
                path_offset,
                path_len,
            })?;
            Ok(())
        }

        /// Unlocks (or formats on first use) the ChaCha20-Poly1305 encrypted `/vault` container.
        ///
        /// Returns `(created_new, logical_blocks)`.
        pub fn vault_unlock(&mut self, passphrase: &str) -> Result<(bool, u64), VfsError> {
            if passphrase.is_empty() {
                return Err(VfsError::InvalidArg);
            }
            let (pass_offset, pass_len) =
                self.write_slot(INPUT_A_OFF, passphrase, VfsError::InvalidArg)?;
            let tick = runtime::clock();
            let (created, blocks) = self.rpc(RequestPayload::VaultUnlock {
                pass_offset,
                pass_len,
                tick,
            })?;
            Ok((created != 0, blocks))
        }

        /// Persists encrypted ciphertext to `/var/vault.rfsenc` and unmounts `/vault`.
        pub fn vault_lock(&mut self) -> Result<u64, VfsError> {
            let tick = runtime::clock();
            let (bytes, _) = self.rpc(RequestPayload::VaultLock { tick })?;
            Ok(bytes)
        }

        /// Returns `(unlocked, exists_on_disk, logical_blocks)` for `/vault`.
        pub fn vault_status(&mut self) -> Result<(bool, bool, u64), VfsError> {
            let (flags, blocks) = self.rpc(RequestPayload::VaultStatus)?;
            Ok(((flags & 1) != 0, (flags & 2) != 0, blocks))
        }

        /// Creates a writable CoW folder branch scoped to `scope` on the root RusticFS volume.
        pub fn branch_create(&mut self, scope: &str) -> Result<BranchInfo, VfsError> {
            let (scope_offset, scope_len) =
                self.write_slot(INPUT_A_OFF, scope, VfsError::InvalidPath)?;
            let tick = runtime::clock();
            let (written, _) = self.rpc(RequestPayload::BranchCreate {
                scope_offset,
                scope_len,
                tick,
                out_offset: OUT_OFF as u64,
                out_capacity: OUT_CAP as u64,
            })?;
            let raw = read_out_slice(self.vmo_slice()?, written)?;
            decode_branch_info(raw).map_err(|_| VfsError::Io)
        }

        /// Lists all branches on the root RusticFS volume.
        pub fn branch_list(&mut self) -> Result<Vec<BranchInfo>, VfsError> {
            let (written, _) = self.rpc(RequestPayload::BranchList {
                out_offset: OUT_OFF as u64,
                out_capacity: OUT_CAP as u64,
            })?;
            let raw = read_out_slice(self.vmo_slice()?, written)?;
            decode_branch_list(raw).map_err(|_| VfsError::Io)
        }

        /// Returns metadata and CoW block usage for branch `branch_id`.
        pub fn branch_info(&mut self, branch_id: BranchId) -> Result<BranchStatus, VfsError> {
            if branch_id == 0 {
                return Err(VfsError::InvalidArg);
            }
            let (written, _) = self.rpc(RequestPayload::BranchInfo {
                branch_id,
                out_offset: OUT_OFF as u64,
                out_capacity: OUT_CAP as u64,
            })?;
            let raw = read_out_slice(self.vmo_slice()?, written)?;
            decode_branch_status(raw).map_err(|_| VfsError::Io)
        }

        /// Lists all changes made by branch `branch_id` relative to its base tree.
        pub fn branch_changes(&mut self, branch_id: BranchId) -> Result<Vec<Change>, VfsError> {
            if branch_id == 0 {
                return Err(VfsError::InvalidArg);
            }
            let (written, _) = self.rpc(RequestPayload::BranchChanges {
                branch_id,
                out_offset: OUT_OFF as u64,
                out_capacity: OUT_CAP as u64,
            })?;
            let raw = read_out_slice(self.vmo_slice()?, written)?;
            decode_branch_changes(raw).map_err(|_| VfsError::Io)
        }

        /// Freezes open branch `branch_id`, returning its sealed content generation.
        pub fn branch_seal(&mut self, branch_id: BranchId) -> Result<u64, VfsError> {
            if branch_id == 0 {
                return Err(VfsError::InvalidArg);
            }
            let (generation, _) = self.rpc(RequestPayload::BranchSeal { branch_id })?;
            Ok(generation)
        }

        /// Unfreezes sealed branch `branch_id` so it can accept writes again.
        pub fn branch_unseal(&mut self, branch_id: BranchId) -> Result<(), VfsError> {
            if branch_id == 0 {
                return Err(VfsError::InvalidArg);
            }
            self.rpc(RequestPayload::BranchUnseal { branch_id })?;
            Ok(())
        }

        /// Atomically merges branch `branch_id` into the live tree when its head generation
        /// matches `expected_generation` and there are no conflicts.
        pub fn branch_merge(
            &mut self,
            branch_id: BranchId,
            expected_generation: u64,
        ) -> Result<MergeOutcome, VfsError> {
            if branch_id == 0 {
                return Err(VfsError::InvalidArg);
            }
            let tick = runtime::clock();
            let (written, _) = self.rpc(RequestPayload::BranchMerge {
                branch_id,
                expected_generation,
                tick,
                out_offset: OUT_OFF as u64,
                out_capacity: OUT_CAP as u64,
            })?;
            let raw = read_out_slice(self.vmo_slice()?, written)?;
            decode_merge_outcome(raw).map_err(|_| VfsError::Io)
        }

        /// Rebuilds open branch `branch_id` on top of the current live tree.
        pub fn branch_refresh(&mut self, branch_id: BranchId) -> Result<MergeOutcome, VfsError> {
            if branch_id == 0 {
                return Err(VfsError::InvalidArg);
            }
            let tick = runtime::clock();
            let (written, _) = self.rpc(RequestPayload::BranchRefresh {
                branch_id,
                tick,
                out_offset: OUT_OFF as u64,
                out_capacity: OUT_CAP as u64,
            })?;
            let raw = read_out_slice(self.vmo_slice()?, written)?;
            decode_merge_outcome(raw).map_err(|_| VfsError::Io)
        }

        /// Atomically reverts a previously merged branch `branch_id` from the live tree.
        pub fn branch_undo(&mut self, branch_id: BranchId) -> Result<MergeOutcome, VfsError> {
            if branch_id == 0 {
                return Err(VfsError::InvalidArg);
            }
            let tick = runtime::clock();
            let (written, _) = self.rpc(RequestPayload::BranchUndo {
                branch_id,
                tick,
                out_offset: OUT_OFF as u64,
                out_capacity: OUT_CAP as u64,
            })?;
            let raw = read_out_slice(self.vmo_slice()?, written)?;
            decode_merge_outcome(raw).map_err(|_| VfsError::Io)
        }

        /// Drops branch `branch_id` and reclaims its unshared CoW blocks.
        pub fn branch_drop(&mut self, branch_id: BranchId) -> Result<(), VfsError> {
            if branch_id == 0 {
                return Err(VfsError::InvalidArg);
            }
            self.rpc(RequestPayload::BranchDrop { branch_id })?;
            Ok(())
        }

        fn read_into_transfer(&mut self, fd: Fd, want: usize) -> Result<usize, VfsError> {
            let chunk = want.min(DATA_CAP);
            let (read_bytes, _) = self.rpc(RequestPayload::Read {
                fd,
                vmo_offset: DATA_OFF as u64,
                len: chunk as u64,
            })?;
            let n = usize::try_from(read_bytes).map_err(|_| VfsError::Io)?;
            if n > chunk {
                return Err(VfsError::Io);
            }
            Ok(n)
        }

        fn vmo_slice(&self) -> Result<&[u8], VfsError> {
            self.mapping
                .as_ref()
                .map(VmoMapping::as_slice)
                .ok_or(VfsError::Io)
        }

        fn vmo_slice_mut(&mut self) -> Result<&mut [u8], VfsError> {
            self.mapping
                .as_mut()
                .and_then(VmoMapping::as_mut_slice)
                .ok_or(VfsError::Io)
        }

        fn write_slot(
            &mut self,
            offset: usize,
            text: &str,
            err: VfsError,
        ) -> Result<(u64, u64), VfsError> {
            let buf = self.vmo_slice_mut()?;
            write_text_slot(buf, offset, INPUT_SLOT_LEN, text, err)
        }

        fn rpc(&mut self, payload: RequestPayload) -> Result<(u64, u64), VfsError> {
            let req_id = self.next_request_id;
            self.next_request_id = req_id.wrapping_add(1).max(1);
            let frame = VfsRequest {
                request_id: req_id,
                payload,
            }
            .encode();
            let msg = Message::new(req_id, &frame).map_err(|_| VfsError::Io)?;
            let endpoint = self.endpoint.as_ref().ok_or(VfsError::Io)?;
            let deadline = runtime::clock().saturating_add(RPC_TIMEOUT_TICKS);

            loop {
                match endpoint.send(&msg) {
                    Ok(()) => break,
                    Err(crate::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                        if let Ok(stale) = endpoint.receive() {
                            if is_stale_correlation(stale.correlation(), req_id) {
                                continue;
                            }
                            return Err(VfsError::Io);
                        }
                        if runtime::clock() >= deadline {
                            return Err(VfsError::Io);
                        }
                        runtime::wait_set(&[endpoint.token()], 10).map_err(|_| VfsError::Io)?;
                    }
                    Err(_) => return Err(VfsError::Io),
                }
            }

            loop {
                match endpoint.receive() {
                    Ok(reply_msg) => {
                        if is_stale_correlation(reply_msg.correlation(), req_id) {
                            continue;
                        }
                        if reply_msg.correlation() != req_id {
                            return Err(VfsError::Io);
                        }
                        let reply =
                            VfsReply::decode(reply_msg.payload()).map_err(|_| VfsError::Io)?;
                        if is_stale_correlation(reply.request_id, req_id) {
                            continue;
                        }
                        if reply.request_id != req_id {
                            reply.status?;
                            return Err(VfsError::Io);
                        }
                        reply.status?;
                        return Ok((reply.value0, reply.value1));
                    }
                    Err(crate::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                        if runtime::clock() >= deadline {
                            return Err(VfsError::Io);
                        }
                        runtime::wait_set(&[endpoint.token()], 20).map_err(|_| VfsError::Io)?;
                    }
                    Err(_) => return Err(VfsError::Io),
                }
            }
        }
        /// Unmaps and closes this client's transfer VMO while leaving the underlying
        /// bootstrap VFS endpoint open for subsequent handoff (e.g. `ld-rustic.so` -> app).
        pub fn disconnect_keep_endpoint(mut self) {
            if let Some(mapping) = self.mapping.take() {
                let _ = mapping.unmap();
            }
            if let Some(vmo) = self.vmo.take() {
                let _ = vmo.close();
            }
            let _ = self.endpoint.take();
        }
    }

    impl Drop for VfsClient {
        fn drop(&mut self) {
            if let Some(mapping) = self.mapping.take() {
                let _ = mapping.unmap();
            }
            if let Some(vmo) = self.vmo.take() {
                let _ = vmo.close();
            }
            if let Some(endpoint) = self.endpoint.take() {
                let _ = endpoint.close();
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::VfsClient;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn transfer_layout_and_slot_helpers_validate_bounds() {
        const {
            assert!(TRANSFER_VMO_BYTES == 65_536);
            assert!(INPUT_C_OFF + INPUT_SLOT_LEN <= OUT_OFF);
            assert!(OUT_OFF + OUT_CAP == TRANSFER_VMO_BYTES);
        }

        let mut buf = vec![0u8; TRANSFER_VMO_BYTES];
        let (off, len) = write_text_slot(
            &mut buf,
            INPUT_A_OFF,
            INPUT_SLOT_LEN,
            "/work/a.txt",
            VfsError::InvalidPath,
        )
        .unwrap();
        assert_eq!(off, 0);
        assert_eq!(len, 11);
        assert_eq!(&buf[0..11], b"/work/a.txt");

        assert_eq!(
            write_text_slot(
                &mut buf,
                INPUT_A_OFF,
                INPUT_SLOT_LEN,
                "",
                VfsError::InvalidPath
            ),
            Err(VfsError::InvalidPath)
        );
        let oversized = core::str::from_utf8(&[b'a'; INPUT_SLOT_LEN + 1]).unwrap();
        assert_eq!(
            write_text_slot(
                &mut buf,
                INPUT_A_OFF,
                INPUT_SLOT_LEN,
                oversized,
                VfsError::InvalidPath,
            ),
            Err(VfsError::InvalidPath)
        );

        buf[OUT_OFF..OUT_OFF + 4].copy_from_slice(b"test");
        assert_eq!(read_out_slice(&buf, 4), Ok(b"test".as_slice()));
        assert_eq!(
            read_out_slice(&buf, (OUT_CAP + 1) as u64),
            Err(VfsError::Io)
        );
    }

    #[test]
    fn vmo_file_page_calculation_rejects_empty_and_oversized() {
        assert_eq!(pages_for_vmo_file(0), Err(VfsError::InvalidArg));
        assert_eq!(pages_for_vmo_file(1), Ok((1, 1)));
        assert_eq!(pages_for_vmo_file(4096), Ok((1, 4096)));
        assert_eq!(pages_for_vmo_file(4097), Ok((2, 4097)));
        let max_bytes = crate::vmo::MAX_PAGES * crate::vmo::PAGE_SIZE;
        assert_eq!(
            pages_for_vmo_file(max_bytes),
            Ok((crate::vmo::MAX_PAGES, max_bytes as usize))
        );
        assert_eq!(pages_for_vmo_file(max_bytes + 1), Err(VfsError::NoSpace));
    }

    #[test]
    fn stale_correlation_predicate_identifies_earlier_replies() {
        assert!(is_stale_correlation(1, 2));
        assert!(is_stale_correlation(41, 42));
        assert!(!is_stale_correlation(42, 42));
        assert!(!is_stale_correlation(43, 42));
    }
}
