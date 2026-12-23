// SPDX-License-Identifier: Apache-2.0
//! VFS request dispatcher and Ring-3 IPC service loop.

use alloc::string::String;
use core::ops::Range;

use rustic_vfs::{
    CapabilityRoot, ClientId, RequestPayload, Vfs, VfsError, VfsReply, VfsRequest, VfsRights,
    encode_diff_entries, encode_dir_entries, encode_fs_stats, encode_snapshot_list, encode_stat,
    normalize_path,
};

/// Default byte quota for the `/tmp` in-memory filesystem (4 MiB).
pub const TMPFS_QUOTA_BYTES: usize = 4 * 1024 * 1024;
/// Bootstrap client session identifier registered on startup.
pub const BOOTSTRAP_CLIENT: ClientId = ClientId(1);

fn vmo_range(vmo_len: usize, offset: u64, len: u64) -> Result<Range<usize>, VfsError> {
    let start = usize::try_from(offset).map_err(|_| VfsError::InvalidArg)?;
    let count = usize::try_from(len).map_err(|_| VfsError::InvalidArg)?;
    let end = start.checked_add(count).ok_or(VfsError::InvalidArg)?;
    if end > vmo_len {
        return Err(VfsError::InvalidArg);
    }
    Ok(start..end)
}

fn read_vmo_str(
    vmo: Option<&[u8]>,
    offset: u64,
    len: u64,
    utf8_err: VfsError,
) -> Result<String, VfsError> {
    let bytes = vmo.ok_or(VfsError::InvalidArg)?;
    let range = vmo_range(bytes.len(), offset, len)?;
    let text = core::str::from_utf8(&bytes[range]).map_err(|_| utf8_err)?;
    Ok(String::from(text))
}

fn write_vmo_out(
    vmo: Option<&mut [u8]>,
    out_offset: u64,
    out_capacity: u64,
    encoded: &[u8],
) -> Result<u64, VfsError> {
    let bytes = vmo.ok_or(VfsError::InvalidArg)?;
    let cap_range = vmo_range(bytes.len(), out_offset, out_capacity)?;
    if encoded.len() > cap_range.len() {
        return Err(VfsError::NoSpace);
    }
    let start = cap_range.start;
    bytes[start..start + encoded.len()].copy_from_slice(encoded);
    Ok(encoded.len() as u64)
}

/// Validates and registers a dynamically added VFS client on behalf of the
/// primary bootstrap client (`BOOTSTRAP_CLIENT`).
///
/// Only `BOOTSTRAP_CLIENT` (`ClientId(1)`) is authorized to add clients; any
/// other caller receives [`VfsError::Denied`].
pub fn register_dynamic_client(
    vfs: &mut Vfs,
    caller: ClientId,
    client_pid: u64,
    rights_bits: u64,
    prefix_offset: u64,
    prefix_len: u64,
    vmo_buf: Option<&[u8]>,
) -> Result<ClientId, VfsError> {
    if caller != BOOTSTRAP_CLIENT {
        return Err(VfsError::Denied);
    }
    if client_pid == 0 || client_pid == BOOTSTRAP_CLIENT.0 {
        return Err(VfsError::InvalidArg);
    }
    let rights = u32::try_from(rights_bits)
        .ok()
        .and_then(VfsRights::from_bits)
        .ok_or(VfsError::InvalidArg)?;
    let prefix = read_vmo_str(vmo_buf, prefix_offset, prefix_len, VfsError::InvalidPath)?;
    let cap = CapabilityRoot::new(&prefix, rights)?;
    let id = ClientId(client_pid);
    vfs.register_client(id, cap)?;
    Ok(id)
}

/// Validates a `MountFat32` request on behalf of the bootstrap client (`BOOTSTRAP_CLIENT`).
///
/// Only `BOOTSTRAP_CLIENT` may mount secondary volumes; mount paths must normalize to a
/// non-root path (e.g. `"/mnt/fat"`) and `blk_endpoint_token` must be non-zero.
pub fn validate_mount_fat32_request(
    caller: ClientId,
    blk_endpoint_token: u64,
    path_offset: u64,
    path_len: u64,
    vmo_buf: Option<&[u8]>,
) -> Result<String, VfsError> {
    if caller != BOOTSTRAP_CLIENT {
        return Err(VfsError::Denied);
    }
    if blk_endpoint_token == 0 {
        return Err(VfsError::InvalidArg);
    }
    let raw_path = read_vmo_str(vmo_buf, path_offset, path_len, VfsError::InvalidPath)?;
    let norm = normalize_path(&raw_path)?;
    if norm == "/" {
        return Err(VfsError::AlreadyExists);
    }
    Ok(norm)
}

/// Dispatches all per-client VFS wire operations (excluding session-control
/// `AttachVmo`, `AddClient`, and `MountFat32`) against `vfs` and the client's attached VMO.
pub fn dispatch_request(
    vfs: &mut Vfs,
    client: ClientId,
    request: VfsRequest,
    vmo_buf: Option<&mut [u8]>,
) -> VfsReply {
    match dispatch_inner(vfs, client, request.payload, vmo_buf) {
        Ok((v0, v1)) => VfsReply::ok(request.request_id, v0, v1),
        Err(err) => VfsReply::err(request.request_id, err),
    }
}

fn dispatch_inner(
    vfs: &mut Vfs,
    client: ClientId,
    payload: RequestPayload,
    vmo_buf: Option<&mut [u8]>,
) -> Result<(u64, u64), VfsError> {
    match payload {
        RequestPayload::AttachVmo { .. } => Err(VfsError::InvalidArg),
        RequestPayload::AddClient { .. } | RequestPayload::MountFat32 { .. } => {
            Err(VfsError::Denied)
        }
        RequestPayload::Open {
            path_offset,
            path_len,
            flags,
        } => {
            let path = read_vmo_str(
                vmo_buf.as_deref(),
                path_offset,
                path_len,
                VfsError::InvalidPath,
            )?;
            let fd = vfs.open(client, &path, flags)?;
            Ok((u64::from(fd.raw()), 0))
        }
        RequestPayload::Read {
            fd,
            vmo_offset,
            len,
        } => {
            let buf = vmo_buf.ok_or(VfsError::InvalidArg)?;
            let range = vmo_range(buf.len(), vmo_offset, len)?;
            let read = vfs.read(client, fd, &mut buf[range])?;
            Ok((read as u64, 0))
        }
        RequestPayload::Write {
            fd,
            vmo_offset,
            len,
            tick,
        } => {
            let buf = vmo_buf.ok_or(VfsError::InvalidArg)?;
            let range = vmo_range(buf.len(), vmo_offset, len)?;
            let written = vfs.write(client, fd, &buf[range], tick)?;
            Ok((written as u64, 0))
        }
        RequestPayload::Seek { fd, pos } => {
            let offset = vfs.seek(client, fd, pos)?;
            Ok((offset, 0))
        }
        RequestPayload::Close { fd } => {
            vfs.close(client, fd)?;
            Ok((0, 0))
        }
        RequestPayload::Stat {
            path_offset,
            path_len,
            out_offset,
            out_capacity,
        } => {
            let path = read_vmo_str(
                vmo_buf.as_deref(),
                path_offset,
                path_len,
                VfsError::InvalidPath,
            )?;
            let stat = vfs.stat(client, &path)?;
            let encoded = encode_stat(&stat);
            let written = write_vmo_out(vmo_buf, out_offset, out_capacity, &encoded)?;
            Ok((written, 0))
        }
        RequestPayload::ReadDir {
            path_offset,
            path_len,
            out_offset,
            out_capacity,
        } => {
            let path = read_vmo_str(
                vmo_buf.as_deref(),
                path_offset,
                path_len,
                VfsError::InvalidPath,
            )?;
            let entries = vfs.readdir(client, &path)?;
            let encoded = encode_dir_entries(&entries).map_err(|_| VfsError::NoSpace)?;
            let written = write_vmo_out(vmo_buf, out_offset, out_capacity, &encoded)?;
            Ok((written, entries.len() as u64))
        }
        RequestPayload::Mkdir {
            path_offset,
            path_len,
            tick,
        } => {
            let path = read_vmo_str(
                vmo_buf.as_deref(),
                path_offset,
                path_len,
                VfsError::InvalidPath,
            )?;
            let stat = vfs.mkdir(client, &path, tick)?;
            Ok((stat.ino, 0))
        }
        RequestPayload::Unlink {
            path_offset,
            path_len,
            tick,
        } => {
            let path = read_vmo_str(
                vmo_buf.as_deref(),
                path_offset,
                path_len,
                VfsError::InvalidPath,
            )?;
            vfs.unlink(client, &path, tick)?;
            Ok((0, 0))
        }
        RequestPayload::Rmdir {
            path_offset,
            path_len,
            tick,
        } => {
            let path = read_vmo_str(
                vmo_buf.as_deref(),
                path_offset,
                path_len,
                VfsError::InvalidPath,
            )?;
            vfs.rmdir(client, &path, tick)?;
            Ok((0, 0))
        }
        RequestPayload::Rename {
            old_offset,
            old_len,
            new_offset,
            new_len,
            tick,
        } => {
            let old_path = read_vmo_str(
                vmo_buf.as_deref(),
                old_offset,
                old_len,
                VfsError::InvalidPath,
            )?;
            let new_path = read_vmo_str(
                vmo_buf.as_deref(),
                new_offset,
                new_len,
                VfsError::InvalidPath,
            )?;
            vfs.rename(client, &old_path, &new_path, tick)?;
            Ok((0, 0))
        }
        RequestPayload::Fsync { fd } => {
            vfs.fsync(client, fd)?;
            Ok((0, 0))
        }
        RequestPayload::StatFs {
            path_offset,
            path_len,
            out_offset,
            out_capacity,
        } => {
            let path = read_vmo_str(
                vmo_buf.as_deref(),
                path_offset,
                path_len,
                VfsError::InvalidPath,
            )?;
            let stats = vfs.statfs(client, &path)?;
            let encoded = encode_fs_stats(&stats);
            let written = write_vmo_out(vmo_buf, out_offset, out_capacity, &encoded)?;
            Ok((written, 0))
        }
        RequestPayload::SnapCreate {
            path_offset,
            path_len,
            name_offset,
            name_len,
            tick,
        } => {
            let path = read_vmo_str(
                vmo_buf.as_deref(),
                path_offset,
                path_len,
                VfsError::InvalidPath,
            )?;
            let name = read_vmo_str(
                vmo_buf.as_deref(),
                name_offset,
                name_len,
                VfsError::InvalidName,
            )?;
            let info = vfs.snapshot_create(client, &path, &name, tick)?;
            Ok((info.id, info.generation))
        }
        RequestPayload::SnapList {
            path_offset,
            path_len,
            out_offset,
            out_capacity,
        } => {
            let path = read_vmo_str(
                vmo_buf.as_deref(),
                path_offset,
                path_len,
                VfsError::InvalidPath,
            )?;
            let snapshots = vfs.snapshot_list(client, &path)?;
            let encoded = encode_snapshot_list(&snapshots).map_err(|_| VfsError::NoSpace)?;
            let written = write_vmo_out(vmo_buf, out_offset, out_capacity, &encoded)?;
            Ok((written, snapshots.len() as u64))
        }
        RequestPayload::SnapRollback {
            path_offset,
            path_len,
            name_offset,
            name_len,
            tick,
        } => {
            let path = read_vmo_str(
                vmo_buf.as_deref(),
                path_offset,
                path_len,
                VfsError::InvalidPath,
            )?;
            let name = read_vmo_str(
                vmo_buf.as_deref(),
                name_offset,
                name_len,
                VfsError::InvalidName,
            )?;
            vfs.snapshot_rollback(client, &path, &name, tick)?;
            Ok((0, 0))
        }
        RequestPayload::SnapDelete {
            path_offset,
            path_len,
            name_offset,
            name_len,
        } => {
            let path = read_vmo_str(
                vmo_buf.as_deref(),
                path_offset,
                path_len,
                VfsError::InvalidPath,
            )?;
            let name = read_vmo_str(
                vmo_buf.as_deref(),
                name_offset,
                name_len,
                VfsError::InvalidName,
            )?;
            vfs.snapshot_delete(client, &path, &name)?;
            Ok((0, 0))
        }
        RequestPayload::SnapDiff {
            path,
            from,
            to,
            out_offset,
            out_capacity,
        } => {
            let path_str = read_vmo_str(
                vmo_buf.as_deref(),
                u64::from(path.offset),
                u64::from(path.len),
                VfsError::InvalidPath,
            )?;
            let from_str = match from {
                Some(slice) => Some(read_vmo_str(
                    vmo_buf.as_deref(),
                    u64::from(slice.offset),
                    u64::from(slice.len),
                    VfsError::InvalidName,
                )?),
                None => None,
            };
            let to_str = match to {
                Some(slice) => Some(read_vmo_str(
                    vmo_buf.as_deref(),
                    u64::from(slice.offset),
                    u64::from(slice.len),
                    VfsError::InvalidName,
                )?),
                None => None,
            };
            let diffs =
                vfs.snapshot_diff(client, &path_str, from_str.as_deref(), to_str.as_deref())?;
            let encoded = encode_diff_entries(&diffs).map_err(|_| VfsError::NoSpace)?;
            let written = write_vmo_out(vmo_buf, out_offset, out_capacity, &encoded)?;
            Ok((written, diffs.len() as u64))
        }
        RequestPayload::SyncPath {
            path_offset,
            path_len,
        } => {
            let path = read_vmo_str(
                vmo_buf.as_deref(),
                path_offset,
                path_len,
                VfsError::InvalidPath,
            )?;
            vfs.sync_path(client, &path)?;
            Ok((0, 0))
        }
        RequestPayload::VaultUnlock {
            pass_offset,
            pass_len,
            tick,
        } => {
            let pass = read_vmo_str(
                vmo_buf.as_deref(),
                pass_offset,
                pass_len,
                VfsError::InvalidArg,
            )?;
            let (created, blocks) = vfs.vault_unlock(client, &pass, tick)?;
            Ok((u64::from(created), blocks))
        }
        RequestPayload::VaultLock { tick } => {
            let bytes = vfs.vault_lock(client, tick)?;
            Ok((bytes, 0))
        }
        RequestPayload::VaultStatus => {
            let (unlocked, exists, blocks) = vfs.vault_status(client)?;
            let flags = u64::from(unlocked) | (u64::from(exists) << 1);
            Ok((flags, blocks))
        }
        RequestPayload::Unmount {
            path_offset,
            path_len,
        } => {
            handle_unmount_request(vfs, client, path_offset, path_len, vmo_buf.as_deref())?;
            Ok((0, 0))
        }
    }
}

/// Flushes and safely unmounts a non-root removable mount point (bootstrap client only).
pub fn handle_unmount_request(
    vfs: &mut Vfs,
    client: ClientId,
    path_offset: u64,
    path_len: u64,
    vmo_buf: Option<&[u8]>,
) -> Result<(), VfsError> {
    if client != BOOTSTRAP_CLIENT {
        return Err(VfsError::Denied);
    }
    let raw_path = read_vmo_str(vmo_buf, path_offset, path_len, VfsError::InvalidPath)?;
    let norm = rustic_vfs::normalize_path(&raw_path)?;
    if matches!(norm.as_str(), "/" | "/tmp" | "/vault") {
        return Err(VfsError::Denied);
    }
    vfs.sync_path(client, &norm)?;
    let backend = vfs.unmount(&norm)?;
    drop(backend);
    Ok(())
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use crate::blk_client::IpcBlockClient;
    use alloc::{boxed::Box, vec::Vec};
    use rustic_fat32::{Block4kToSector, Fat32};
    use rustic_rusticfs::RusticFs;
    use rustic_sdk::{
        abi::{ipc as ipc_abi, runtime as rt_abi},
        ipc::{Endpoint, Message},
        runtime as sdk_runtime,
        vmo::{Vmo, VmoMapping},
    };
    use rustic_vfs::{Fat32Backend, RusticBlockToFat4k, RusticFsBackend, TmpFs};

    const MAX_CLIENTS: usize = rt_abi::MAX_WAIT_HANDLES;
    const POLL_TIMEOUT_TICKS: u64 = 50;

    struct AttachedVmo {
        vmo: Vmo,
        mapping: VmoMapping,
        active_bytes: usize,
    }

    impl AttachedVmo {
        fn detach(self) {
            let _ = self.mapping.unmap();
            let _ = self.vmo.close();
        }

        fn slice(&self) -> Option<&[u8]> {
            self.mapping.as_slice().get(..self.active_bytes)
        }

        fn slice_mut(&mut self) -> Option<&mut [u8]> {
            let len = self.active_bytes;
            self.mapping
                .as_mut_slice()
                .and_then(|buf| buf.get_mut(..len))
        }
    }

    struct ClientSlot {
        id: ClientId,
        expected_pid: u64,
        endpoint: Endpoint,
        vmo: Option<AttachedVmo>,
    }

    impl ClientSlot {
        fn new(id: ClientId, expected_pid: u64, channel_token: u64) -> Self {
            Self {
                id,
                expected_pid,
                endpoint: Endpoint::from_bootstrap(channel_token),
                vmo: None,
            }
        }

        fn detach_vmo(&mut self) {
            if let Some(attached) = self.vmo.take() {
                attached.detach();
            }
        }

        fn attach_vmo(&mut self, request_id: u64, vmo_handle: u64, vmo_bytes: u64) -> VfsReply {
            self.detach_vmo();
            let vmo = Vmo::from_handle(vmo_handle);
            let Ok(mapping) = vmo.map(true) else {
                let _ = vmo.close();
                return VfsReply::err(request_id, VfsError::InvalidArg);
            };
            let Ok(active_bytes) = usize::try_from(vmo_bytes) else {
                let _ = mapping.unmap();
                let _ = vmo.close();
                return VfsReply::err(request_id, VfsError::InvalidArg);
            };
            if active_bytes == 0 || active_bytes > mapping.len() {
                let _ = mapping.unmap();
                let _ = vmo.close();
                return VfsReply::err(request_id, VfsError::InvalidArg);
            }
            self.vmo = Some(AttachedVmo {
                vmo,
                mapping,
                active_bytes,
            });
            VfsReply::ok(request_id, vmo_bytes, 0)
        }

        fn send_reply(&self, correlation: u64, reply: VfsReply) -> Result<(), rustic_sdk::Error> {
            let wire = reply.encode();
            let message = Message::new(correlation, &wire)?;
            loop {
                match self.endpoint.send(&message) {
                    Ok(()) => return Ok(()),
                    Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                        sdk_runtime::wait_set(&[self.endpoint.token()], 1)
                            .map_err(|_| rustic_sdk::Error::Protocol)?;
                    }
                    Err(err) => return Err(err),
                }
            }
        }

        fn close(mut self) {
            self.detach_vmo();
            let _ = self.endpoint.close();
        }
    }

    /// Entry point for the Ring-3 VFS daemon.
    ///
    /// Bootstrap arguments:
    /// - `blk_channel`: IPC endpoint connected to `virtio-blk-drv`
    /// - `blk_pid`: PID of `virtio-blk-drv` (0 skips sender pinning)
    /// - `client_channel`: IPC endpoint connected to the bootstrap VFS client
    pub fn run(blk_channel: u64, blk_pid: u64, client_channel: u64) -> u64 {
        if blk_channel == 0 || client_channel == 0 {
            if blk_channel != 0 {
                let _ = Endpoint::from_bootstrap(blk_channel).close();
            }
            if client_channel != 0 {
                let _ = Endpoint::from_bootstrap(client_channel).close();
            }
            return 1;
        }

        let primary = ClientSlot::new(BOOTSTRAP_CLIENT, 0, client_channel);
        let Ok(blk_client) = IpcBlockClient::new(blk_channel, blk_pid) else {
            primary.close();
            return 2;
        };
        let Ok(rusticfs) = RusticFs::mount(blk_client) else {
            primary.close();
            return 3;
        };

        let mut vfs = Vfs::new();
        if vfs
            .mount("/", Box::new(RusticFsBackend::new(rusticfs)))
            .is_err()
            || vfs
                .mount("/tmp", Box::new(TmpFs::new(TMPFS_QUOTA_BYTES)))
                .is_err()
        {
            drop(vfs);
            primary.close();
            return 4;
        }
        let Ok(root_cap) = CapabilityRoot::new("/", VfsRights::ALL) else {
            drop(vfs);
            primary.close();
            return 5;
        };
        if vfs.register_client(primary.id, root_cap).is_err() {
            drop(vfs);
            primary.close();
            return 5;
        }

        let mut clients: Vec<ClientSlot> = Vec::with_capacity(MAX_CLIENTS);
        clients.push(primary);
        let mut tokens: Vec<u64> = Vec::with_capacity(MAX_CLIENTS);

        loop {
            let mut idx = 0usize;
            let mut primary_closed = false;
            let mut made_progress = false;

            while idx < clients.len() {
                let msg = match clients[idx].endpoint.receive() {
                    Ok(message) => message,
                    Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                        idx += 1;
                        continue;
                    }
                    Err(_) => {
                        made_progress = true;
                        if clients[idx].id == BOOTSTRAP_CLIENT {
                            primary_closed = true;
                            break;
                        }
                        let removed = clients.swap_remove(idx);
                        let _ = vfs.remove_client(removed.id);
                        removed.close();
                        continue;
                    }
                };

                made_progress = true;
                let correlation = msg.correlation();
                let sender_ok =
                    clients[idx].expected_pid == 0 || msg.sender() == clients[idx].expected_pid;
                let reply = if !sender_ok {
                    VfsReply::err(0, VfsError::Denied)
                } else {
                    match VfsRequest::decode(msg.payload()) {
                        Ok(request) => match request.payload {
                            RequestPayload::AttachVmo {
                                vmo_handle,
                                vmo_bytes,
                            } => clients[idx].attach_vmo(request.request_id, vmo_handle, vmo_bytes),
                            RequestPayload::AddClient {
                                endpoint_token,
                                client_pid,
                                rights,
                                prefix_offset,
                                prefix_len,
                            } => {
                                if clients[idx].id != BOOTSTRAP_CLIENT {
                                    VfsReply::err(request.request_id, VfsError::Denied)
                                } else if clients.len() >= MAX_CLIENTS {
                                    VfsReply::err(request.request_id, VfsError::NoSpace)
                                } else {
                                    let registered = {
                                        let caller = clients[idx].id;
                                        let vmo_slice =
                                            clients[idx].vmo.as_ref().and_then(AttachedVmo::slice);
                                        register_dynamic_client(
                                            &mut vfs,
                                            caller,
                                            client_pid,
                                            rights,
                                            prefix_offset,
                                            prefix_len,
                                            vmo_slice,
                                        )
                                    };
                                    match registered {
                                        Ok(new_id) => {
                                            clients.push(ClientSlot::new(
                                                new_id,
                                                client_pid,
                                                endpoint_token,
                                            ));
                                            VfsReply::ok(request.request_id, client_pid, 0)
                                        }
                                        Err(err) => VfsReply::err(request.request_id, err),
                                    }
                                }
                            }
                            RequestPayload::MountFat32 {
                                blk_endpoint_token,
                                blk_pid,
                                path_offset,
                                path_len,
                            } => {
                                let caller = clients[idx].id;
                                let vmo_slice =
                                    clients[idx].vmo.as_ref().and_then(AttachedVmo::slice);
                                match validate_mount_fat32_request(
                                    caller,
                                    blk_endpoint_token,
                                    path_offset,
                                    path_len,
                                    vmo_slice,
                                ) {
                                    Err(err) => {
                                        if caller == BOOTSTRAP_CLIENT && blk_endpoint_token != 0 {
                                            let _ = Endpoint::from_bootstrap(blk_endpoint_token)
                                                .close();
                                        }
                                        VfsReply::err(request.request_id, err)
                                    }
                                    Ok(mount_path) => {
                                        match IpcBlockClient::new(blk_endpoint_token, blk_pid) {
                                            Err(_) => {
                                                VfsReply::err(request.request_id, VfsError::Io)
                                            }
                                            Ok(blk_client) => {
                                                let sector_dev = Block4kToSector::new(
                                                    RusticBlockToFat4k::new(blk_client),
                                                );
                                                match Fat32::mount(sector_dev) {
                                                    Err(err) => VfsReply::err(
                                                        request.request_id,
                                                        VfsError::from(err),
                                                    ),
                                                    Ok(fat) => {
                                                        match vfs.mount(
                                                            &mount_path,
                                                            Box::new(Fat32Backend::new(fat)),
                                                        ) {
                                                            Ok(()) => VfsReply::ok(
                                                                request.request_id,
                                                                0,
                                                                0,
                                                            ),
                                                            Err(err) => VfsReply::err(
                                                                request.request_id,
                                                                err,
                                                            ),
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            _ => {
                                let client_id = clients[idx].id;
                                let vmo_slice =
                                    clients[idx].vmo.as_mut().and_then(AttachedVmo::slice_mut);
                                dispatch_request(&mut vfs, client_id, request, vmo_slice)
                            }
                        },
                        Err(_) => VfsReply::err(0, VfsError::InvalidArg),
                    }
                };

                if clients[idx].send_reply(correlation, reply).is_err() {
                    if clients[idx].id == BOOTSTRAP_CLIENT {
                        primary_closed = true;
                        break;
                    }
                    let removed = clients.swap_remove(idx);
                    let _ = vfs.remove_client(removed.id);
                    removed.close();
                    continue;
                }
                idx += 1;
            }

            if primary_closed {
                break;
            }

            if !made_progress {
                tokens.clear();
                for slot in &clients {
                    tokens.push(slot.endpoint.token());
                }
                match sdk_runtime::wait_set(&tokens, POLL_TIMEOUT_TICKS) {
                    Ok(()) | Err(rt_abi::Error::Closed) => {}
                    Err(_) => break,
                }
            }
        }

        // Clean shutdown: drop all remaining non-primary clients first, then detach the
        // primary VMO, flush `/`, remove the primary client, and drop VFS (which sends
        // `OP_EXIT` to `virtio-blk-drv` and releases the shared block VMO).
        while clients.len() > 1 {
            if let Some(slot) = clients.pop() {
                let _ = vfs.remove_client(slot.id);
                slot.close();
            }
        }
        if let Some(mut primary) = clients.pop() {
            primary.detach_vmo();
            for mp in vfs.mount_points() {
                let _ = vfs.sync_path(primary.id, &mp);
            }
            let _ = vfs.remove_client(primary.id);
            drop(vfs);
            primary.close();
        } else {
            drop(vfs);
        }
        0
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::run;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::boxed::Box;
    use alloc::vec;
    use rustic_rusticfs::{DiffKind, MemoryBlockDevice, RusticFs};
    use rustic_vfs::{
        FS_STATS_ENCODED_LEN, Fd, OpenFlags, RusticFsBackend, STAT_ENCODED_LEN, SeekFrom, TmpFs,
        VmoSlice32, decode_diff_entries, decode_dir_entries, decode_fs_stats, decode_snapshot_list,
        decode_stat,
    };

    fn test_vfs() -> Vfs {
        let dev = MemoryBlockDevice::new(512);
        let fs = RusticFs::format(dev, 512).unwrap();
        let mut vfs = Vfs::new();
        vfs.mount("/", Box::new(RusticFsBackend::new(fs))).unwrap();
        vfs.mount("/tmp", Box::new(TmpFs::new(TMPFS_QUOTA_BYTES)))
            .unwrap();
        vfs.register_client(
            BOOTSTRAP_CLIENT,
            CapabilityRoot::new("/", VfsRights::ALL).unwrap(),
        )
        .unwrap();
        vfs
    }

    fn put_bytes(vmo: &mut [u8], off: usize, data: &[u8]) -> (u64, u64) {
        vmo[off..off + data.len()].copy_from_slice(data);
        (off as u64, data.len() as u64)
    }

    #[test]
    fn dispatches_all_18_vfs_operations_over_vmo_slices() {
        let mut vfs = test_vfs();
        let mut vmo = vec![0u8; 16 * 1024];

        // Mkdir /data
        let (p_off, p_len) = put_bytes(&mut vmo, 0, b"/data");
        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 1,
                payload: RequestPayload::Mkdir {
                    path_offset: p_off,
                    path_len: p_len,
                    tick: 10,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(r.status, Ok(()));
        assert!(r.value0 > 1);

        // Open /data/a.txt + Write + Seek + Read + Fsync + Close
        let (p_off, p_len) = put_bytes(&mut vmo, 0, b"/data/a.txt");
        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 2,
                payload: RequestPayload::Open {
                    path_offset: p_off,
                    path_len: p_len,
                    flags: OpenFlags::READ | OpenFlags::WRITE | OpenFlags::CREATE,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(r.status, Ok(()));
        let fd = Fd(r.value0 as u32);

        let (d_off, d_len) = put_bytes(&mut vmo, 128, b"hello-vfs-daemon");
        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 3,
                payload: RequestPayload::Write {
                    fd,
                    vmo_offset: d_off,
                    len: d_len,
                    tick: 11,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(r, VfsReply::ok(3, 16, 0));

        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 4,
                payload: RequestPayload::Seek {
                    fd,
                    pos: SeekFrom::Start(0),
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(r, VfsReply::ok(4, 0, 0));

        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 5,
                payload: RequestPayload::Read {
                    fd,
                    vmo_offset: 256,
                    len: 16,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(r, VfsReply::ok(5, 16, 0));
        assert_eq!(&vmo[256..272], b"hello-vfs-daemon");

        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 6,
                payload: RequestPayload::Fsync { fd },
            },
            Some(&mut vmo),
        );
        assert_eq!(r, VfsReply::ok(6, 0, 0));

        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 7,
                payload: RequestPayload::Close { fd },
            },
            Some(&mut vmo),
        );
        assert_eq!(r, VfsReply::ok(7, 0, 0));

        // Stat /data/a.txt
        let (p_off, p_len) = put_bytes(&mut vmo, 0, b"/data/a.txt");
        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 8,
                payload: RequestPayload::Stat {
                    path_offset: p_off,
                    path_len: p_len,
                    out_offset: 512,
                    out_capacity: STAT_ENCODED_LEN as u64,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(r, VfsReply::ok(8, STAT_ENCODED_LEN as u64, 0));
        let stat = decode_stat(&vmo[512..512 + STAT_ENCODED_LEN]).unwrap();
        assert_eq!(stat.size, 16);

        // ReadDir /data
        let (p_off, p_len) = put_bytes(&mut vmo, 0, b"/data");
        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 9,
                payload: RequestPayload::ReadDir {
                    path_offset: p_off,
                    path_len: p_len,
                    out_offset: 1024,
                    out_capacity: 4096,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(r.status, Ok(()));
        assert_eq!(r.value1, 1);
        let dirs = decode_dir_entries(&vmo[1024..1024 + r.value0 as usize]).unwrap();
        assert_eq!(dirs[0].name, "a.txt");

        // StatFs /
        let (p_off, p_len) = put_bytes(&mut vmo, 0, b"/");
        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 10,
                payload: RequestPayload::StatFs {
                    path_offset: p_off,
                    path_len: p_len,
                    out_offset: 512,
                    out_capacity: FS_STATS_ENCODED_LEN as u64,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(r, VfsReply::ok(10, FS_STATS_ENCODED_LEN as u64, 0));
        let stats = decode_fs_stats(&vmo[512..512 + FS_STATS_ENCODED_LEN]).unwrap();
        assert_eq!(stats.block_size, 4096);

        // SnapCreate, Rename, SnapDiff, SnapList, SnapRollback, SnapDelete
        let (p_off, p_len) = put_bytes(&mut vmo, 0, b"/");
        let (n_off, n_len) = put_bytes(&mut vmo, 64, b"s1");
        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 11,
                payload: RequestPayload::SnapCreate {
                    path_offset: p_off,
                    path_len: p_len,
                    name_offset: n_off,
                    name_len: n_len,
                    tick: 12,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(r.status, Ok(()));
        assert!(r.value0 >= 1);

        let (o_off, o_len) = put_bytes(&mut vmo, 0, b"/data/a.txt");
        let (n_off, n_len) = put_bytes(&mut vmo, 64, b"/data/b.txt");
        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 12,
                payload: RequestPayload::Rename {
                    old_offset: o_off,
                    old_len: o_len,
                    new_offset: n_off,
                    new_len: n_len,
                    tick: 13,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(r, VfsReply::ok(12, 0, 0));

        put_bytes(&mut vmo, 0, b"/");
        put_bytes(&mut vmo, 64, b"s1");
        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 13,
                payload: RequestPayload::SnapDiff {
                    path: VmoSlice32 { offset: 0, len: 1 },
                    from: Some(VmoSlice32 { offset: 64, len: 2 }),
                    to: None,
                    out_offset: 1024,
                    out_capacity: 4096,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(r.status, Ok(()));
        let diffs = decode_diff_entries(&vmo[1024..1024 + r.value0 as usize]).unwrap();
        assert!(
            diffs
                .iter()
                .any(|d| d.path == "/data/b.txt" && d.kind == DiffKind::Added)
        );

        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 14,
                payload: RequestPayload::SnapList {
                    path_offset: 0,
                    path_len: 1,
                    out_offset: 1024,
                    out_capacity: 4096,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(r.status, Ok(()));
        assert_eq!(r.value1, 1);
        let snaps = decode_snapshot_list(&vmo[1024..1024 + r.value0 as usize]).unwrap();
        assert_eq!(snaps[0].name, "s1");

        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 15,
                payload: RequestPayload::SnapRollback {
                    path_offset: 0,
                    path_len: 1,
                    name_offset: 64,
                    name_len: 2,
                    tick: 14,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(r, VfsReply::ok(15, 0, 0));

        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 16,
                payload: RequestPayload::SnapDelete {
                    path_offset: 0,
                    path_len: 1,
                    name_offset: 64,
                    name_len: 2,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(r, VfsReply::ok(16, 0, 0));

        // Unlink + Rmdir
        let (p_off, p_len) = put_bytes(&mut vmo, 0, b"/data/a.txt");
        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 17,
                payload: RequestPayload::Unlink {
                    path_offset: p_off,
                    path_len: p_len,
                    tick: 15,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(r, VfsReply::ok(17, 0, 0));

        let (p_off, p_len) = put_bytes(&mut vmo, 0, b"/data");
        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 18,
                payload: RequestPayload::Rmdir {
                    path_offset: p_off,
                    path_len: p_len,
                    tick: 16,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(r, VfsReply::ok(18, 0, 0));
    }

    #[test]
    fn rejects_missing_vmo_out_of_bounds_bad_utf8_and_small_output() {
        let mut vfs = test_vfs();
        let mut vmo = vec![0u8; 256];

        // No VMO attached.
        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 1,
                payload: RequestPayload::Open {
                    path_offset: 0,
                    path_len: 1,
                    flags: OpenFlags::READ,
                },
            },
            None,
        );
        assert_eq!(r, VfsReply::err(1, VfsError::InvalidArg));

        // Out of VMO bounds.
        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 2,
                payload: RequestPayload::Stat {
                    path_offset: 0,
                    path_len: 300,
                    out_offset: 0,
                    out_capacity: 64,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(r, VfsReply::err(2, VfsError::InvalidArg));

        // Invalid UTF-8 path.
        vmo[0..3].copy_from_slice(&[b'/', 0xff, 0xfe]);
        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 3,
                payload: RequestPayload::Stat {
                    path_offset: 0,
                    path_len: 3,
                    out_offset: 64,
                    out_capacity: 64,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(r, VfsReply::err(3, VfsError::InvalidPath));

        // Output capacity smaller than STAT_ENCODED_LEN.
        let (p_off, p_len) = put_bytes(&mut vmo, 0, b"/");
        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 4,
                payload: RequestPayload::Stat {
                    path_offset: p_off,
                    path_len: p_len,
                    out_offset: 64,
                    out_capacity: 16,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(r, VfsReply::err(4, VfsError::NoSpace));
    }

    #[test]
    fn dynamic_client_registration_enforces_primary_authority_and_confinement() {
        let mut vfs = test_vfs();
        let mut vmo = vec![0u8; 4096];

        // Create `/work` via bootstrap client and flush via SyncPath.
        let (p_off, p_len) = put_bytes(&mut vmo, 0, b"/work");
        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 1,
                payload: RequestPayload::Mkdir {
                    path_offset: p_off,
                    path_len: p_len,
                    tick: 1,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(r.status, Ok(()));

        let (root_off, root_len) = put_bytes(&mut vmo, 64, b"/");
        let r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 2,
                payload: RequestPayload::SyncPath {
                    path_offset: root_off,
                    path_len: root_len,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(r, VfsReply::ok(2, 0, 0));

        // Primary client registers PID 4 confined to `/work` with READ|WRITE|CREATE.
        let (pref_off, pref_len) = put_bytes(&mut vmo, 0, b"/work");
        let rights = u64::from((VfsRights::READ | VfsRights::WRITE | VfsRights::CREATE).bits());
        let child = register_dynamic_client(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            4,
            rights,
            pref_off,
            pref_len,
            Some(&vmo),
        )
        .unwrap();
        assert_eq!(child, ClientId(4));

        // Non-primary client cannot register another client.
        assert_eq!(
            register_dynamic_client(&mut vfs, child, 5, rights, pref_off, pref_len, Some(&vmo)),
            Err(VfsError::Denied)
        );
        // Primary cannot re-register bootstrap id or duplicate client id or invalid rights.
        assert_eq!(
            register_dynamic_client(
                &mut vfs,
                BOOTSTRAP_CLIENT,
                1,
                rights,
                pref_off,
                pref_len,
                Some(&vmo),
            ),
            Err(VfsError::InvalidArg)
        );
        assert_eq!(
            register_dynamic_client(
                &mut vfs,
                BOOTSTRAP_CLIENT,
                4,
                rights,
                pref_off,
                pref_len,
                Some(&vmo),
            ),
            Err(VfsError::AlreadyExists)
        );
        assert_eq!(
            register_dynamic_client(
                &mut vfs,
                BOOTSTRAP_CLIENT,
                5,
                1 << 20,
                pref_off,
                pref_len,
                Some(&vmo),
            ),
            Err(VfsError::InvalidArg)
        );

        // Child can create `/work/note.txt`, cannot touch `/secret.txt`.
        let (ok_off, ok_len) = put_bytes(&mut vmo, 0, b"/work/note.txt");
        let r = dispatch_request(
            &mut vfs,
            child,
            VfsRequest {
                request_id: 3,
                payload: RequestPayload::Open {
                    path_offset: ok_off,
                    path_len: ok_len,
                    flags: OpenFlags::WRITE | OpenFlags::CREATE,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(r.status, Ok(()));

        let (bad_off, bad_len) = put_bytes(&mut vmo, 0, b"/secret.txt");
        let r = dispatch_request(
            &mut vfs,
            child,
            VfsRequest {
                request_id: 4,
                payload: RequestPayload::Open {
                    path_offset: bad_off,
                    path_len: bad_len,
                    flags: OpenFlags::READ,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(r, VfsReply::err(4, VfsError::Denied));
    }

    #[test]
    fn mount_fat32_validation_restricts_to_bootstrap_and_non_root_mount_points() {
        let mut vmo = vec![0u8; 4096];
        let (off, len) = put_bytes(&mut vmo, 0, b"/mnt/fat/");
        assert_eq!(
            validate_mount_fat32_request(BOOTSTRAP_CLIENT, 9, off, len, Some(&vmo)),
            Ok(String::from("/mnt/fat"))
        );
        assert_eq!(
            validate_mount_fat32_request(ClientId(2), 9, off, len, Some(&vmo)),
            Err(VfsError::Denied)
        );
        assert_eq!(
            validate_mount_fat32_request(BOOTSTRAP_CLIENT, 0, off, len, Some(&vmo)),
            Err(VfsError::InvalidArg)
        );
        let (root_off, root_len) = put_bytes(&mut vmo, 64, b"/");
        assert_eq!(
            validate_mount_fat32_request(BOOTSTRAP_CLIENT, 9, root_off, root_len, Some(&vmo)),
            Err(VfsError::AlreadyExists)
        );
    }

    #[test]
    fn unmount_request_enforces_bootstrap_non_root_and_busy_guards() {
        let mut vfs = test_vfs();
        vfs.mount("/mnt/usb", Box::new(TmpFs::new(TMPFS_QUOTA_BYTES)))
            .unwrap();
        let mut vmo = vec![0u8; 4096];

        // Non-bootstrap clients cannot unmount removable mounts.
        let (usb_off, usb_len) = put_bytes(&mut vmo, 0, b"/mnt/usb");
        let denied = dispatch_request(
            &mut vfs,
            ClientId(2),
            VfsRequest {
                request_id: 1,
                payload: RequestPayload::Unmount {
                    path_offset: usb_off,
                    path_len: usb_len,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(denied, VfsReply::err(1, VfsError::Denied));

        // Core mounts (`/`, `/tmp`, `/vault`) cannot be unmounted via Unmount.
        for protected in [b"/" as &[u8], b"/tmp", b"/vault"] {
            let (off, len) = put_bytes(&mut vmo, 64, protected);
            assert_eq!(
                handle_unmount_request(&mut vfs, BOOTSTRAP_CLIENT, off, len, Some(&vmo)),
                Err(VfsError::Denied)
            );
        }

        // Open handle inside `/mnt/usb` must block unmount with `Busy`.
        let fd = vfs
            .open(
                BOOTSTRAP_CLIENT,
                "/mnt/usb/hello.txt",
                OpenFlags::WRITE | OpenFlags::CREATE,
            )
            .unwrap();
        let busy = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 2,
                payload: RequestPayload::Unmount {
                    path_offset: usb_off,
                    path_len: usb_len,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(busy, VfsReply::err(2, VfsError::Busy));

        // After closing the open file handle, safe unmount flushes and detaches `/mnt/usb`.
        vfs.close(BOOTSTRAP_CLIENT, fd).unwrap();
        let ok = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 3,
                payload: RequestPayload::Unmount {
                    path_offset: usb_off,
                    path_len: usb_len,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(ok.status, Ok(()));
        assert!(!vfs.mount_points().iter().any(|m| m == "/mnt/usb"));

        // Second unmount returns `NotFound`.
        let again = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 4,
                payload: RequestPayload::Unmount {
                    path_offset: usb_off,
                    path_len: usb_len,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(again, VfsReply::err(4, VfsError::NotFound));
    }
}
