// SPDX-License-Identifier: Apache-2.0
//! Extended VFS opcode handlers (`Unmount`, `Symlink`, `Readlink`, `Hardlink`, `Lstat`, `Trim`)
//! kept modularly separate from `server.rs`.

use rustic_vfs::{ClientId, RequestPayload, Vfs, VfsError, encode_stat};

use crate::server::{BOOTSTRAP_CLIENT, read_vmo_str, write_vmo_out};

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

/// Dispatches extended VFS operations (`Unmount`, `Symlink`, `Readlink`, `Hardlink`, `Lstat`, `Trim`).
pub(crate) fn dispatch_ext(
    vfs: &mut Vfs,
    client: ClientId,
    payload: RequestPayload,
    vmo_buf: Option<&mut [u8]>,
) -> Result<(u64, u64), VfsError> {
    match payload {
        RequestPayload::Unmount {
            path_offset,
            path_len,
        } => {
            handle_unmount_request(vfs, client, path_offset, path_len, vmo_buf.as_deref())?;
            Ok((0, 0))
        }
        RequestPayload::Symlink {
            link_offset,
            link_len,
            target_offset,
            target_len,
            tick,
        } => {
            let link_path = read_vmo_str(
                vmo_buf.as_deref(),
                link_offset,
                link_len,
                VfsError::InvalidPath,
            )?;
            let target = read_vmo_str(
                vmo_buf.as_deref(),
                target_offset,
                target_len,
                VfsError::InvalidPath,
            )?;
            let stat = vfs.symlink(client, &link_path, &target, tick)?;
            Ok((stat.ino, 0))
        }
        RequestPayload::Readlink {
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
            let target = vfs.readlink(client, &path)?;
            let written = write_vmo_out(vmo_buf, out_offset, out_capacity, target.as_bytes())?;
            Ok((written, 0))
        }
        RequestPayload::Hardlink {
            existing_offset,
            existing_len,
            new_offset,
            new_len,
            tick,
        } => {
            let existing = read_vmo_str(
                vmo_buf.as_deref(),
                existing_offset,
                existing_len,
                VfsError::InvalidPath,
            )?;
            let new_path = read_vmo_str(
                vmo_buf.as_deref(),
                new_offset,
                new_len,
                VfsError::InvalidPath,
            )?;
            let stat = vfs.hardlink(client, &existing, &new_path, tick)?;
            Ok((stat.ino, u64::from(stat.links)))
        }
        RequestPayload::Lstat {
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
            let stat = vfs.lstat(client, &path)?;
            let encoded = encode_stat(&stat);
            let written = write_vmo_out(vmo_buf, out_offset, out_capacity, &encoded)?;
            Ok((written, 0))
        }
        RequestPayload::Trim {
            path_offset,
            path_len,
        } => {
            let path = read_vmo_str(
                vmo_buf.as_deref(),
                path_offset,
                path_len,
                VfsError::InvalidPath,
            )?;
            let trimmed = vfs.trim(client, &path)?;
            Ok((trimmed, 0))
        }
        _ => Err(VfsError::InvalidArg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::{TMPFS_QUOTA_BYTES, dispatch_request};
    use alloc::boxed::Box;
    use alloc::vec;
    use rustic_rusticfs::{CachedBlockDevice, FileKind, MemoryBlockDevice, RusticFs};
    use rustic_vfs::{
        CapabilityRoot, Fd, OpenFlags, RusticFsBackend, STAT_ENCODED_LEN, TmpFs, VfsReply,
        VfsRequest, VfsRights, decode_stat,
    };

    fn put(vmo: &mut [u8], off: usize, data: &[u8]) -> (u64, u64) {
        vmo[off..off + data.len()].copy_from_slice(data);
        (off as u64, data.len() as u64)
    }

    #[test]
    fn dispatches_symlink_readlink_hardlink_lstat_and_trim_over_cached_rusticfs() {
        let mem = MemoryBlockDevice::new(256);
        let cached = CachedBlockDevice::new(mem);
        let fs = RusticFs::format(cached, 256).unwrap();
        let mut vfs = Vfs::new();
        vfs.mount("/", Box::new(RusticFsBackend::new(fs))).unwrap();
        vfs.mount("/tmp", Box::new(TmpFs::new(TMPFS_QUOTA_BYTES)))
            .unwrap();
        vfs.register_client(
            BOOTSTRAP_CLIENT,
            CapabilityRoot::new("/", VfsRights::ALL).unwrap(),
        )
        .unwrap();

        let mut vmo = vec![0u8; 8192];

        // Create and write /orig.txt
        let (p_off, p_len) = put(&mut vmo, 0, b"/orig.txt");
        let open_r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 1,
                payload: RequestPayload::Open {
                    path_offset: p_off,
                    path_len: p_len,
                    flags: OpenFlags::READ | OpenFlags::WRITE | OpenFlags::CREATE,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(open_r.status, Ok(()));
        let fd = Fd(open_r.value0 as u32);
        let (d_off, d_len) = put(&mut vmo, 128, b"cached-link-payload");
        assert_eq!(
            dispatch_request(
                &mut vfs,
                BOOTSTRAP_CLIENT,
                VfsRequest {
                    request_id: 2,
                    payload: RequestPayload::Write {
                        fd,
                        vmo_offset: d_off,
                        len: d_len,
                        tick: 1,
                    },
                },
                Some(&mut vmo),
            ),
            VfsReply::ok(2, 19, 0)
        );
        assert_eq!(
            dispatch_request(
                &mut vfs,
                BOOTSTRAP_CLIENT,
                VfsRequest {
                    request_id: 3,
                    payload: RequestPayload::Close { fd },
                },
                Some(&mut vmo),
            ),
            VfsReply::ok(3, 0, 0)
        );

        // Symlink /sym.txt -> /orig.txt
        let (l_off, l_len) = put(&mut vmo, 0, b"/sym.txt");
        let (t_off, t_len) = put(&mut vmo, 64, b"/orig.txt");
        let sym_r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 4,
                payload: RequestPayload::Symlink {
                    link_offset: l_off,
                    link_len: l_len,
                    target_offset: t_off,
                    target_len: t_len,
                    tick: 2,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(sym_r.status, Ok(()));
        assert!(sym_r.value0 > 1);

        // Readlink /sym.txt
        let rl_r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 5,
                payload: RequestPayload::Readlink {
                    path_offset: l_off,
                    path_len: l_len,
                    out_offset: 512,
                    out_capacity: 256,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(rl_r, VfsReply::ok(5, 9, 0));
        assert_eq!(&vmo[512..521], b"/orig.txt");

        // Lstat /sym.txt reports Symlink while Stat /sym.txt follows to File
        let lst_r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 6,
                payload: RequestPayload::Lstat {
                    path_offset: l_off,
                    path_len: l_len,
                    out_offset: 1024,
                    out_capacity: STAT_ENCODED_LEN as u64,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(lst_r, VfsReply::ok(6, STAT_ENCODED_LEN as u64, 0));
        let lst = decode_stat(&vmo[1024..1024 + STAT_ENCODED_LEN]).unwrap();
        assert_eq!(lst.kind, FileKind::Symlink);

        let st_r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 7,
                payload: RequestPayload::Stat {
                    path_offset: l_off,
                    path_len: l_len,
                    out_offset: 1024,
                    out_capacity: STAT_ENCODED_LEN as u64,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(st_r, VfsReply::ok(7, STAT_ENCODED_LEN as u64, 0));
        let st = decode_stat(&vmo[1024..1024 + STAT_ENCODED_LEN]).unwrap();
        assert_eq!(st.kind, FileKind::File);
        assert_eq!(st.size, 19);

        // Hardlink /hard.txt -> /orig.txt
        let (e_off, e_len) = put(&mut vmo, 0, b"/orig.txt");
        let (n_off, n_len) = put(&mut vmo, 64, b"/hard.txt");
        let hl_r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 8,
                payload: RequestPayload::Hardlink {
                    existing_offset: e_off,
                    existing_len: e_len,
                    new_offset: n_off,
                    new_len: n_len,
                    tick: 3,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(hl_r, VfsReply::ok(8, st.ino, 2));

        // Trim /
        let (root_off, root_len) = put(&mut vmo, 0, b"/");
        let trim_r = dispatch_request(
            &mut vfs,
            BOOTSTRAP_CLIENT,
            VfsRequest {
                request_id: 9,
                payload: RequestPayload::Trim {
                    path_offset: root_off,
                    path_len: root_len,
                },
            },
            Some(&mut vmo),
        );
        assert_eq!(trim_r.status, Ok(()));
        assert!(trim_r.value0 > 200);
    }

    #[test]
    fn unmount_request_enforces_bootstrap_non_root_and_busy_guards() {
        let dev = MemoryBlockDevice::new(256);
        let fs = RusticFs::format(dev, 256).unwrap();
        let mut vfs = Vfs::new();
        vfs.mount("/", Box::new(RusticFsBackend::new(fs))).unwrap();
        vfs.mount("/tmp", Box::new(TmpFs::new(TMPFS_QUOTA_BYTES)))
            .unwrap();
        vfs.register_client(
            BOOTSTRAP_CLIENT,
            CapabilityRoot::new("/", VfsRights::ALL).unwrap(),
        )
        .unwrap();
        vfs.mount("/mnt/usb", Box::new(TmpFs::new(TMPFS_QUOTA_BYTES)))
            .unwrap();
        let mut vmo = vec![0u8; 4096];

        // Non-bootstrap clients cannot unmount removable mounts.
        let (usb_off, usb_len) = put(&mut vmo, 0, b"/mnt/usb");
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
            let (off, len) = put(&mut vmo, 64, protected);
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
