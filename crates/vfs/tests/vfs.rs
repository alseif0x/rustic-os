// SPDX-License-Identifier: Apache-2.0
//! Host integration tests for `rustic-vfs`.

use rustic_fat32::{Fat32, MemorySectorDevice};
use rustic_rusticfs::{
    DiffEntry, DiffKind, DirEntry, FileKind, FsStats, MemoryBlockDevice, RusticFs, SnapshotInfo,
    Stat,
};
use rustic_vfs::{
    CapabilityRoot, ClientId, Fat32Backend, Fd, OpenFlags, RequestPayload, RusticFsBackend,
    SeekFrom, TmpFs, VFS_FRAME_BYTES, Vfs, VfsError, VfsReply, VfsRequest, VfsRights, VmoSlice32,
    WireError, decode_diff_entries, decode_dir_entries, decode_fs_stats, decode_snapshot_list,
    decode_stat, encode_diff_entries, encode_dir_entries, encode_fs_stats, encode_snapshot_list,
    encode_stat, normalize_path,
};

fn build_multi_mount_vfs(tmp_quota: usize) -> Vfs {
    let mut vfs = Vfs::new();

    let rustic_dev = MemoryBlockDevice::new(512);
    let rustic_fs = RusticFs::format(rustic_dev, 512).expect("RusticFs format");
    vfs.mount("/", Box::new(RusticFsBackend::new(rustic_fs)))
        .expect("mount /");

    vfs.mount("/tmp", Box::new(TmpFs::new(tmp_quota)))
        .expect("mount /tmp");

    let fat_dev = MemorySectorDevice::new(4096);
    let fat_fs = Fat32::format(fat_dev, "VFSFAT32").expect("FAT32 format");
    vfs.mount("/fat", Box::new(Fat32Backend::new(fat_fs)))
        .expect("mount /fat");

    vfs
}

#[test]
fn normalize_path_handles_slashes_dots_and_rejects_bad_chars() {
    assert_eq!(normalize_path("/").unwrap(), "/");
    assert_eq!(normalize_path("///").unwrap(), "/");
    assert_eq!(normalize_path("/a//b/./c/").unwrap(), "/a/b/c");
    assert_eq!(normalize_path("/a/b/../c").unwrap(), "/a/c");
    assert_eq!(normalize_path("/../../etc/passwd").unwrap(), "/etc/passwd");

    assert_eq!(normalize_path(""), Err(VfsError::InvalidPath));
    assert_eq!(normalize_path("relative/path"), Err(VfsError::InvalidPath));
    assert_eq!(normalize_path("/bad\0null"), Err(VfsError::InvalidPath));
    assert_eq!(normalize_path("/bad\nnewline"), Err(VfsError::InvalidPath));
    assert_eq!(normalize_path("/bad\x7fdel"), Err(VfsError::InvalidPath));
}

#[test]
fn multi_mount_routing_cross_mount_rejection_and_unmount_busy() {
    let mut vfs = build_multi_mount_vfs(64 * 1024);
    let root_client = ClientId(1);
    vfs.register_client(
        root_client,
        CapabilityRoot::new("/", VfsRights::ALL).unwrap(),
    )
    .unwrap();

    // Write distinct files to `/`, `/tmp`, and `/fat`.
    for (path, body) in [
        ("/root.txt", b"on-rusticfs".as_slice()),
        ("/tmp/ephemeral.txt", b"on-tmpfs".as_slice()),
        ("/fat/MixedCaseLongName.txt", b"on-fat32".as_slice()),
    ] {
        let fd = vfs
            .open(
                root_client,
                path,
                OpenFlags::READ | OpenFlags::WRITE | OpenFlags::CREATE,
            )
            .unwrap();
        assert_eq!(vfs.write(root_client, fd, body, 10).unwrap(), body.len());
        assert_eq!(vfs.seek(root_client, fd, SeekFrom::Start(0)).unwrap(), 0);
        let mut buf = vec![0u8; body.len()];
        assert_eq!(vfs.read(root_client, fd, &mut buf).unwrap(), body.len());
        assert_eq!(buf, body);
        vfs.fsync(root_client, fd).unwrap();
        vfs.close(root_client, fd).unwrap();
    }

    // Verify each mount holds only its own files.
    assert_eq!(vfs.readdir(root_client, "/tmp").unwrap().len(), 1);
    assert_eq!(
        vfs.readdir(root_client, "/fat").unwrap()[0].name,
        "MixedCaseLongName.txt"
    );
    assert_eq!(vfs.stat(root_client, "/root.txt").unwrap().size, 11);

    // Cross-mount rename must be rejected.
    assert_eq!(
        vfs.rename(root_client, "/tmp/ephemeral.txt", "/fat/moved.txt", 11),
        Err(VfsError::CrossMount)
    );
    assert_eq!(
        vfs.rename(root_client, "/root.txt", "/tmp/moved.txt", 11),
        Err(VfsError::CrossMount)
    );

    // Unmount fails while an open handle exists in `/tmp`, then succeeds after closing.
    let tmp_fd = vfs
        .open(root_client, "/tmp/ephemeral.txt", OpenFlags::READ)
        .unwrap();
    assert_eq!(vfs.unmount("/tmp").err(), Some(VfsError::Busy));
    vfs.close(root_client, tmp_fd).unwrap();
    assert!(vfs.unmount("/tmp").is_ok());
}

#[test]
fn capability_root_isolation_and_escape_denial() {
    let cap = CapabilityRoot::new("/work", VfsRights::READ | VfsRights::WRITE).unwrap();

    assert_eq!(
        cap.resolve_and_check("/work", VfsRights::READ).unwrap(),
        "/work"
    );
    assert_eq!(
        cap.resolve_and_check("/work/dir/file.rs", VfsRights::READ)
            .unwrap(),
        "/work/dir/file.rs"
    );
    assert_eq!(
        cap.resolve_and_check("/work/dir/../file.rs", VfsRights::WRITE)
            .unwrap(),
        "/work/file.rs"
    );
    assert_eq!(
        cap.resolve_and_check("sub/file.rs", VfsRights::READ)
            .unwrap(),
        "/work/sub/file.rs"
    );
    assert_eq!(
        cap.resolve_and_check(".", VfsRights::READ).unwrap(),
        "/work"
    );

    // Sibling prefix must NEVER match (`/work` vs `/workspace`).
    assert_eq!(
        cap.resolve_and_check("/workspace/secret.txt", VfsRights::READ),
        Err(VfsError::Denied)
    );
    // `..` escape attempts must be denied for both relative and absolute inputs.
    assert_eq!(
        cap.resolve_and_check("../secret.txt", VfsRights::READ),
        Err(VfsError::Denied)
    );
    assert_eq!(
        cap.resolve_and_check("sub/../../secret.txt", VfsRights::READ),
        Err(VfsError::Denied)
    );
    assert_eq!(
        cap.resolve_and_check("/work/../secret.txt", VfsRights::READ),
        Err(VfsError::Denied)
    );
    assert_eq!(
        cap.resolve_and_check("/work/../work/file.rs", VfsRights::READ),
        Err(VfsError::Denied)
    );
    assert_eq!(
        cap.resolve_and_check("/other/../work/file.rs", VfsRights::READ),
        Err(VfsError::Denied)
    );
    // Missing right must be denied.
    assert_eq!(
        cap.resolve_and_check("/work/file.rs", VfsRights::DELETE),
        Err(VfsError::Denied)
    );
    assert_eq!(
        cap.resolve_and_check("/work/file.rs", VfsRights::SNAPSHOT),
        Err(VfsError::Denied)
    );

    // Enforce confinement through live `Vfs` across two workspaces `/work` and `/workspace`.
    let mut vfs = build_multi_mount_vfs(4096);
    let admin = ClientId(1);
    let agent = ClientId(2);
    vfs.register_client(admin, CapabilityRoot::new("/", VfsRights::ALL).unwrap())
        .unwrap();
    vfs.mkdir(admin, "/work", 1).unwrap();
    vfs.mkdir(admin, "/workspace", 1).unwrap();
    let secret_fd = vfs
        .open(
            admin,
            "/workspace/secret.txt",
            OpenFlags::WRITE | OpenFlags::CREATE,
        )
        .unwrap();
    vfs.write(admin, secret_fd, b"top-secret", 2).unwrap();
    vfs.close(admin, secret_fd).unwrap();

    vfs.register_client(
        agent,
        CapabilityRoot::new(
            "/work",
            VfsRights::READ | VfsRights::WRITE | VfsRights::CREATE,
        )
        .unwrap(),
    )
    .unwrap();

    // Agent can create inside `/work`, cannot touch `/workspace` or escape via `..`.
    let ok_fd = vfs
        .open(
            agent,
            "notes.txt",
            OpenFlags::READ | OpenFlags::WRITE | OpenFlags::CREATE,
        )
        .unwrap();
    vfs.write(agent, ok_fd, b"agent-note", 3).unwrap();
    vfs.close(agent, ok_fd).unwrap();
    assert_eq!(vfs.stat(admin, "/work/notes.txt").unwrap().size, 10);

    assert_eq!(
        vfs.open(agent, "/workspace/secret.txt", OpenFlags::READ),
        Err(VfsError::Denied)
    );
    assert_eq!(
        vfs.open(agent, "../workspace/secret.txt", OpenFlags::READ),
        Err(VfsError::Denied)
    );
    assert_eq!(
        vfs.unlink(agent, "/work/notes.txt", 4),
        Err(VfsError::Denied)
    );
}

#[test]
fn tmpfs_enforces_strict_byte_quota() {
    let mut vfs = build_multi_mount_vfs(128);
    let client = ClientId(1);
    vfs.register_client(client, CapabilityRoot::new("/tmp", VfsRights::ALL).unwrap())
        .unwrap();

    let fd = vfs
        .open(
            client,
            "/tmp/a.bin",
            OpenFlags::READ | OpenFlags::WRITE | OpenFlags::CREATE,
        )
        .unwrap();
    assert_eq!(vfs.write(client, fd, &[0xAB; 100], 1).unwrap(), 100);
    // Writing 29 more bytes exceeds 128-byte quota; must fail cleanly without partial write.
    assert_eq!(
        vfs.write(client, fd, &[0xCD; 29], 2),
        Err(VfsError::QuotaExceeded)
    );
    assert_eq!(vfs.stat(client, "/tmp/a.bin").unwrap().size, 100);
    // Exact fit (28 bytes) succeeds.
    assert_eq!(vfs.write(client, fd, &[0xEF; 28], 3).unwrap(), 28);
    assert_eq!(vfs.stat(client, "/tmp/a.bin").unwrap().size, 128);
    // Extending via truncate fails with QuotaExceeded.
    assert_eq!(
        vfs.truncate(client, "/tmp/a.bin", 129, 4),
        Err(VfsError::QuotaExceeded)
    );
    vfs.close(client, fd).unwrap();

    // Unlink reclaims quota so a fresh 128-byte write succeeds.
    vfs.unlink(client, "/tmp/a.bin", 5).unwrap();
    let fd2 = vfs
        .open(client, "/tmp/b.bin", OpenFlags::WRITE | OpenFlags::CREATE)
        .unwrap();
    assert_eq!(vfs.write(client, fd2, &[0x11; 128], 6).unwrap(), 128);
    vfs.close(client, fd2).unwrap();
}

#[test]
fn cow_snapshot_diff_rollback_and_delete_through_vfs() {
    let mut vfs = build_multi_mount_vfs(4096);
    let admin = ClientId(1);
    vfs.register_client(admin, CapabilityRoot::new("/", VfsRights::ALL).unwrap())
        .unwrap();

    let fd = vfs
        .open(
            admin,
            "/config.txt",
            OpenFlags::READ | OpenFlags::WRITE | OpenFlags::CREATE,
        )
        .unwrap();
    vfs.write(admin, fd, b"version-1", 10).unwrap();
    vfs.close(admin, fd).unwrap();

    let snap = vfs.snapshot_create(admin, "/", "before-edit", 20).unwrap();
    assert_eq!(snap.name, "before-edit");

    // Mutate `/config.txt` and create `/extra.txt`.
    let fd = vfs
        .open(admin, "/config.txt", OpenFlags::WRITE | OpenFlags::TRUNCATE)
        .unwrap();
    vfs.write(admin, fd, b"version-2-mutated", 30).unwrap();
    vfs.close(admin, fd).unwrap();

    let extra_fd = vfs
        .open(admin, "/extra.txt", OpenFlags::WRITE | OpenFlags::CREATE)
        .unwrap();
    vfs.write(admin, extra_fd, b"new-file", 31).unwrap();
    vfs.close(admin, extra_fd).unwrap();

    // Diff between snapshot and live tree reports both changes.
    let diff = vfs
        .snapshot_diff(admin, "/", Some("before-edit"), None)
        .unwrap();
    assert!(
        diff.iter()
            .any(|d| d.path == "/config.txt" && d.kind == DiffKind::Modified)
    );
    assert!(
        diff.iter()
            .any(|d| d.path == "/extra.txt" && d.kind == DiffKind::Added)
    );

    // Rollback restores exact pre-edit state.
    vfs.snapshot_rollback(admin, "/", "before-edit", 40)
        .unwrap();
    assert_eq!(vfs.stat(admin, "/extra.txt"), Err(VfsError::NotFound));
    let fd = vfs.open(admin, "/config.txt", OpenFlags::READ).unwrap();
    let mut buf = [0u8; 32];
    let n = vfs.read(admin, fd, &mut buf).unwrap();
    assert_eq!(&buf[..n], b"version-1");
    vfs.close(admin, fd).unwrap();

    // List and delete snapshot cleanly.
    assert_eq!(vfs.snapshot_list(admin, "/").unwrap().len(), 1);
    vfs.snapshot_delete(admin, "/", "before-edit").unwrap();
    assert!(vfs.snapshot_list(admin, "/").unwrap().is_empty());

    // Non-CoW mounts reject snapshot calls with `Unsupported`.
    assert_eq!(
        vfs.snapshot_create(admin, "/tmp", "nope", 50),
        Err(VfsError::Unsupported)
    );
    assert_eq!(
        vfs.snapshot_create(admin, "/fat", "nope", 50),
        Err(VfsError::Unsupported)
    );
}

#[test]
fn client_revocation_and_handle_cleanup() {
    let mut vfs = build_multi_mount_vfs(4096);
    let client = ClientId(42);
    vfs.register_client(
        client,
        CapabilityRoot::new(
            "/tmp",
            VfsRights::READ | VfsRights::WRITE | VfsRights::CREATE,
        )
        .unwrap(),
    )
    .unwrap();

    let fd = vfs
        .open(
            client,
            "/tmp/live.txt",
            OpenFlags::READ | OpenFlags::WRITE | OpenFlags::CREATE,
        )
        .unwrap();
    assert_eq!(vfs.write(client, fd, b"initial", 1).unwrap(), 7);
    assert_eq!(vfs.client_open_handle_count(client), 1);

    // Revoke WRITE right in O(1); open handle immediately loses write permission.
    vfs.update_client_rights(client, VfsRights::READ).unwrap();
    assert_eq!(vfs.write(client, fd, b"blocked", 2), Err(VfsError::Denied));
    assert_eq!(vfs.seek(client, fd, SeekFrom::Start(0)).unwrap(), 0);
    let mut buf = [0u8; 7];
    assert_eq!(vfs.read(client, fd, &mut buf).unwrap(), 7);
    assert_eq!(&buf, b"initial");

    // Revoke all rights; read, seek, and fsync all fail immediately.
    vfs.update_client_rights(client, VfsRights::NONE).unwrap();
    assert_eq!(vfs.read(client, fd, &mut buf), Err(VfsError::Denied));
    assert_eq!(
        vfs.seek(client, fd, SeekFrom::Start(0)),
        Err(VfsError::Denied)
    );
    assert_eq!(vfs.fsync(client, fd), Err(VfsError::Denied));

    // Removing the client closes all open handles and unblocks unmount.
    vfs.remove_client(client).unwrap();
    assert_eq!(vfs.client_open_handle_count(client), 0);
    assert_eq!(vfs.close(client, fd), Err(VfsError::Denied));
    assert!(vfs.unmount("/tmp").is_ok());
}

#[test]
fn wire_protocol_frames_and_vmo_payloads_round_trip_and_reject_malformed() {
    let requests = [
        VfsRequest {
            request_id: 1,
            payload: RequestPayload::AttachVmo {
                vmo_handle: 0x0200_0001,
                vmo_bytes: 65_536,
            },
        },
        VfsRequest {
            request_id: 2,
            payload: RequestPayload::Open {
                path_offset: 0,
                path_len: 12,
                flags: OpenFlags::READ | OpenFlags::WRITE | OpenFlags::CREATE,
            },
        },
        VfsRequest {
            request_id: 3,
            payload: RequestPayload::Read {
                fd: Fd(7),
                vmo_offset: 4096,
                len: 1024,
            },
        },
        VfsRequest {
            request_id: 4,
            payload: RequestPayload::Write {
                fd: Fd(7),
                vmo_offset: 8192,
                len: 512,
                tick: 99,
            },
        },
        VfsRequest {
            request_id: 5,
            payload: RequestPayload::Seek {
                fd: Fd(7),
                pos: SeekFrom::Current(-16),
            },
        },
        VfsRequest {
            request_id: 6,
            payload: RequestPayload::Seek {
                fd: Fd(7),
                pos: SeekFrom::End(-4),
            },
        },
        VfsRequest {
            request_id: 7,
            payload: RequestPayload::Close { fd: Fd(7) },
        },
        VfsRequest {
            request_id: 8,
            payload: RequestPayload::Stat {
                path_offset: 0,
                path_len: 8,
                out_offset: 64,
                out_capacity: 64,
            },
        },
        VfsRequest {
            request_id: 9,
            payload: RequestPayload::ReadDir {
                path_offset: 0,
                path_len: 4,
                out_offset: 128,
                out_capacity: 4096,
            },
        },
        VfsRequest {
            request_id: 10,
            payload: RequestPayload::Mkdir {
                path_offset: 0,
                path_len: 9,
                tick: 12,
            },
        },
        VfsRequest {
            request_id: 11,
            payload: RequestPayload::Unlink {
                path_offset: 0,
                path_len: 9,
                tick: 13,
            },
        },
        VfsRequest {
            request_id: 12,
            payload: RequestPayload::Rmdir {
                path_offset: 0,
                path_len: 9,
                tick: 14,
            },
        },
        VfsRequest {
            request_id: 13,
            payload: RequestPayload::Rename {
                old_offset: 0,
                old_len: 6,
                new_offset: 64,
                new_len: 7,
                tick: 15,
            },
        },
        VfsRequest {
            request_id: 14,
            payload: RequestPayload::Fsync { fd: Fd(3) },
        },
        VfsRequest {
            request_id: 15,
            payload: RequestPayload::StatFs {
                path_offset: 0,
                path_len: 1,
                out_offset: 64,
                out_capacity: 40,
            },
        },
        VfsRequest {
            request_id: 16,
            payload: RequestPayload::SnapCreate {
                path_offset: 0,
                path_len: 1,
                name_offset: 16,
                name_len: 4,
                tick: 200,
            },
        },
        VfsRequest {
            request_id: 17,
            payload: RequestPayload::SnapList {
                path_offset: 0,
                path_len: 1,
                out_offset: 64,
                out_capacity: 4096,
            },
        },
        VfsRequest {
            request_id: 18,
            payload: RequestPayload::SnapRollback {
                path_offset: 0,
                path_len: 1,
                name_offset: 16,
                name_len: 4,
                tick: 201,
            },
        },
        VfsRequest {
            request_id: 19,
            payload: RequestPayload::SnapDelete {
                path_offset: 0,
                path_len: 1,
                name_offset: 16,
                name_len: 4,
            },
        },
        VfsRequest {
            request_id: 20,
            payload: RequestPayload::SnapDiff {
                path: VmoSlice32 { offset: 0, len: 1 },
                from: Some(VmoSlice32 { offset: 16, len: 4 }),
                to: None,
                out_offset: 256,
                out_capacity: 4096,
            },
        },
        VfsRequest {
            request_id: 21,
            payload: RequestPayload::AddClient {
                endpoint_token: 0x0001_0007,
                client_pid: 4,
                rights: u64::from(VfsRights::ALL.bits()),
                prefix_offset: 128,
                prefix_len: 5,
            },
        },
        VfsRequest {
            request_id: 22,
            payload: RequestPayload::SyncPath {
                path_offset: 0,
                path_len: 1,
            },
        },
    ];

    for req in requests {
        let encoded = req.encode();
        assert_eq!(encoded.len(), VFS_FRAME_BYTES);
        assert_eq!(VfsRequest::decode(&encoded), Ok(req));
    }

    let ok_reply = VfsReply::ok(42, 7, 128);
    assert_eq!(VfsReply::decode(&ok_reply.encode()), Ok(ok_reply));
    let err_reply = VfsReply::err(43, VfsError::QuotaExceeded);
    assert_eq!(VfsReply::decode(&err_reply.encode()), Ok(err_reply));

    // Malformed frames must be rejected cleanly.
    assert_eq!(VfsRequest::decode(&[0u8; 63]), Err(WireError::FrameSize));
    let mut bad_ver = requests[0].encode();
    bad_ver[0] = 99;
    assert_eq!(VfsRequest::decode(&bad_ver), Err(WireError::BadVersion));
    let mut bad_op = requests[0].encode();
    bad_op[2] = 255;
    assert_eq!(VfsRequest::decode(&bad_op), Err(WireError::InvalidOp));
    let mut bad_pad = requests[6].encode();
    bad_pad[56] = 1;
    assert_eq!(VfsRequest::decode(&bad_pad), Err(WireError::NonZeroPadding));

    // Malformed AddClient frames (zero token, zero pid, unknown rights, empty prefix, padding).
    let valid_add = requests[20].encode_words();
    for bad_words in [
        {
            let mut w = valid_add;
            w[2] = 0;
            w
        },
        {
            let mut w = valid_add;
            w[3] = 0;
            w
        },
        {
            let mut w = valid_add;
            w[4] = 1 << 20;
            w
        },
        {
            let mut w = valid_add;
            w[5] = VmoSlice32 { offset: 0, len: 0 }.pack();
            w
        },
    ] {
        assert_eq!(
            VfsRequest::decode_words(bad_words),
            Err(WireError::InvalidValue)
        );
    }
    let mut padded_add = valid_add;
    padded_add[6] = 1;
    assert_eq!(
        VfsRequest::decode_words(padded_add),
        Err(WireError::NonZeroPadding)
    );

    let mut bad_reply_status = err_reply.encode();
    bad_reply_status[4..8].copy_from_slice(&999u32.to_le_bytes());
    assert_eq!(
        VfsReply::decode(&bad_reply_status),
        Err(WireError::InvalidStatus)
    );

    // VMO payload round-trips.
    let stat = Stat {
        ino: 12,
        kind: FileKind::File,
        size: 4096,
        blocks: 1,
        mode: 0o644,
        links: 1,
        generation: 5,
        created_tick: 100,
        modified_tick: 200,
    };
    let stat_wire = encode_stat(&stat);
    assert_eq!(decode_stat(&stat_wire), Ok(stat));
    assert_eq!(decode_stat(&stat_wire[..63]), Err(WireError::Truncated));
    let mut bad_stat_kind = stat_wire;
    bad_stat_kind[8] = 9;
    assert_eq!(decode_stat(&bad_stat_kind), Err(WireError::InvalidValue));

    let fs_stats = FsStats {
        block_size: 4096,
        total_blocks: 1024,
        used_blocks: 32,
        free_blocks: 992,
        generation: 8,
        snapshot_count: 2,
    };
    let stats_wire = encode_fs_stats(&fs_stats);
    assert_eq!(decode_fs_stats(&stats_wire), Ok(fs_stats));

    let dirs = vec![
        DirEntry {
            name: String::from("alpha.txt"),
            ino: 2,
            kind: FileKind::File,
            size: 42,
        },
        DirEntry {
            name: String::from("sub"),
            ino: 3,
            kind: FileKind::Directory,
            size: 0,
        },
    ];
    let dirs_wire = encode_dir_entries(&dirs).unwrap();
    assert_eq!(decode_dir_entries(&dirs_wire), Ok(dirs));
    // Giant count OOM-bomb must fail cleanly with Truncated.
    let bomb = u32::MAX.to_le_bytes();
    assert_eq!(decode_dir_entries(&bomb), Err(WireError::Truncated));

    let snaps = vec![SnapshotInfo {
        id: 1,
        name: String::from("clean"),
        root_tree_block: 19,
        generation: 4,
        created_tick: 55,
    }];
    let snaps_wire = encode_snapshot_list(&snaps).unwrap();
    assert_eq!(decode_snapshot_list(&snaps_wire), Ok(snaps));

    let diffs = vec![
        DiffEntry {
            path: String::from("/a.txt"),
            ino: 10,
            kind: DiffKind::Added,
            file_kind: FileKind::File,
        },
        DiffEntry {
            path: String::from("/b"),
            ino: 11,
            kind: DiffKind::Removed,
            file_kind: FileKind::Directory,
        },
    ];
    let diffs_wire = encode_diff_entries(&diffs).unwrap();
    assert_eq!(decode_diff_entries(&diffs_wire), Ok(diffs));
    let mut trailing = diffs_wire;
    trailing.push(0);
    assert_eq!(
        decode_diff_entries(&trailing),
        Err(WireError::TrailingBytes)
    );
}

#[test]
fn wire_mount_fat32_round_trips_and_rejects_invalid_values() {
    let req = VfsRequest {
        request_id: 22,
        payload: RequestPayload::MountFat32 {
            blk_endpoint_token: 7,
            blk_pid: 4,
            path_offset: 0,
            path_len: 8,
        },
    };
    let wire = req.encode();
    assert_eq!(VfsRequest::decode(&wire), Ok(req));

    // Zero endpoint token or zero path length must fail validation.
    let mut zero_ep = req.encode_words();
    zero_ep[2] = 0;
    assert_eq!(
        VfsRequest::decode_words(zero_ep),
        Err(WireError::InvalidValue)
    );
    let mut zero_len = req.encode_words();
    zero_len[5] = 0;
    assert_eq!(
        VfsRequest::decode_words(zero_len),
        Err(WireError::InvalidValue)
    );
    // Non-zero trailing padding word must be rejected.
    let mut padded = req.encode_words();
    padded[6] = 1;
    assert_eq!(
        VfsRequest::decode_words(padded),
        Err(WireError::NonZeroPadding)
    );
}

#[test]
fn encrypted_vault_unlock_persist_lock_wrong_passphrase_and_reopen() {
    use rustic_vfs::{VAULT_IMAGE_PATH, VAULT_MOUNT_PATH};

    let mut vfs = build_multi_mount_vfs(65_536);
    let root = ClientId(1);
    let restricted = ClientId(2);
    vfs.register_client(root, CapabilityRoot::new("/", VfsRights::ALL).unwrap())
        .unwrap();
    vfs.register_client(
        restricted,
        CapabilityRoot::new("/work", VfsRights::ALL).unwrap(),
    )
    .unwrap();

    // Initially locked and absent on disk.
    assert_eq!(vfs.vault_status(root), Ok((false, false, 0)));

    // Sandboxed child confined to `/work` cannot unlock the root vault.
    assert_eq!(
        vfs.vault_unlock(restricted, "pass-123", 10),
        Err(VfsError::Denied)
    );
    // Empty passphrase is rejected.
    assert_eq!(vfs.vault_unlock(root, "", 10), Err(VfsError::InvalidArg));

    // First unlock formats an authenticated ChaCha20-Poly1305 encrypted container and mounts `/vault`.
    let (created, blocks) = vfs.vault_unlock(root, "rustic-secret-2026!", 20).unwrap();
    assert!(created);
    assert!(blocks >= 64);
    assert_eq!(vfs.vault_status(root), Ok((true, true, blocks)));
    assert!(vfs.mount_points().iter().any(|m| m == VAULT_MOUNT_PATH));

    // Write a secret inside `/vault` and lock (persisting ciphertext to `/var/vault.rfsenc`).
    let secret = b"TOP-SECRET-KEY-MATERIAL-42\n";
    let fd = vfs
        .open_at_tick(
            root,
            "/vault/secrets.txt",
            OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE,
            21,
        )
        .unwrap();
    assert_eq!(vfs.write(root, fd, secret, 22).unwrap(), secret.len());
    // Locking while a file handle is still open fails with Busy.
    assert_eq!(vfs.vault_lock(root, 23), Err(VfsError::Busy));
    vfs.close(root, fd).unwrap();

    let persisted_bytes = vfs.vault_lock(root, 24).unwrap();
    assert!(persisted_bytes >= 96 * 4096);
    assert_eq!(vfs.vault_status(root), Ok((false, true, 0)));
    assert_eq!(
        vfs.stat(root, "/vault/secrets.txt"),
        Err(VfsError::NotFound)
    );

    // Verify ciphertext on root disk contains ZERO plaintext leakage!
    let cfd = vfs.open(root, VAULT_IMAGE_PATH, OpenFlags::READ).unwrap();
    let mut raw = vec![0u8; persisted_bytes as usize];
    let mut total = 0usize;
    while total < raw.len() {
        let n = vfs.read(root, cfd, &mut raw[total..]).unwrap();
        if n == 0 {
            break;
        }
        total += n;
    }
    vfs.close(root, cfd).unwrap();
    assert_eq!(total, raw.len());
    assert_eq!(&raw[0..8], b"RFSENC01");
    assert!(
        !raw.windows(secret.len()).any(|w| w == secret),
        "plaintext leaked into encrypted vault container!"
    );

    // Wrong passphrase fails closed with Poly1305 rejection (`VfsError::Denied`).
    assert_eq!(
        vfs.vault_unlock(root, "wrong-passphrase", 25),
        Err(VfsError::Denied)
    );
    assert_eq!(vfs.vault_status(root), Ok((false, true, 0)));

    // Right passphrase decrypts and restores `/vault/secrets.txt` intact!
    let (created_again, reopened_blocks) =
        vfs.vault_unlock(root, "rustic-secret-2026!", 26).unwrap();
    assert!(!created_again);
    assert_eq!(reopened_blocks, blocks);
    let rfd = vfs
        .open(root, "/vault/secrets.txt", OpenFlags::READ)
        .unwrap();
    let mut read_back = vec![0u8; secret.len()];
    assert_eq!(vfs.read(root, rfd, &mut read_back).unwrap(), secret.len());
    vfs.close(root, rfd).unwrap();
    assert_eq!(read_back, secret);

    // Wire round-trip for VaultUnlock / VaultLock / VaultStatus.
    for payload in [
        RequestPayload::VaultUnlock {
            pass_offset: 0,
            pass_len: 12,
            tick: 99,
        },
        RequestPayload::VaultLock { tick: 100 },
        RequestPayload::VaultStatus,
        RequestPayload::Symlink {
            link_offset: 0,
            link_len: 8,
            target_offset: 64,
            target_len: 10,
            tick: 101,
        },
        RequestPayload::Readlink {
            path_offset: 0,
            path_len: 8,
            out_offset: 256,
            out_capacity: 512,
        },
        RequestPayload::Hardlink {
            existing_offset: 0,
            existing_len: 8,
            new_offset: 64,
            new_len: 9,
            tick: 102,
        },
        RequestPayload::Lstat {
            path_offset: 0,
            path_len: 8,
            out_offset: 256,
            out_capacity: 64,
        },
        RequestPayload::Trim {
            path_offset: 0,
            path_len: 1,
        },
    ] {
        let req = VfsRequest {
            request_id: 77,
            payload,
        };
        assert_eq!(VfsRequest::decode(&req.encode()), Ok(req));
    }

    // VfsError::Loop wire round-trip and FileKind::Symlink Stat round-trip.
    let loop_reply = VfsReply::err(88, VfsError::Loop);
    assert_eq!(VfsReply::decode(&loop_reply.encode()), Ok(loop_reply));
    let sym_stat = Stat {
        ino: 99,
        kind: FileKind::Symlink,
        size: 12,
        blocks: 1,
        mode: 0o777,
        links: 1,
        generation: 3,
        created_tick: 1,
        modified_tick: 2,
    };
    assert_eq!(decode_stat(&encode_stat(&sym_stat)), Ok(sym_stat));
}

#[test]
fn vfs_symlinks_hardlinks_trim_and_sandbox_confinement() {
    let mut vfs = build_multi_mount_vfs(65_536);
    let root = ClientId(1);
    let sandbox = ClientId(2);
    vfs.register_client(root, CapabilityRoot::new("/", VfsRights::ALL).unwrap())
        .unwrap();
    vfs.register_client(
        sandbox,
        CapabilityRoot::new("/work", VfsRights::ALL).unwrap(),
    )
    .unwrap();

    vfs.mkdir(root, "/work", 1).unwrap();
    vfs.mkdir(root, "/secret", 2).unwrap();
    let sfd = vfs
        .open_at_tick(
            root,
            "/secret/key.txt",
            OpenFlags::WRITE | OpenFlags::CREATE,
            3,
        )
        .unwrap();
    vfs.write(root, sfd, b"SECRET", 4).unwrap();
    vfs.close(root, sfd).unwrap();

    let wfd = vfs
        .open_at_tick(
            sandbox,
            "/work/data.txt",
            OpenFlags::WRITE | OpenFlags::CREATE,
            5,
        )
        .unwrap();
    vfs.write(sandbox, wfd, b"sandbox-data", 6).unwrap();
    vfs.close(sandbox, wfd).unwrap();

    // Sandboxed client can symlink within `/work`, cannot create escaping symlink.
    assert_eq!(
        vfs.symlink(sandbox, "/work/escape", "/secret/key.txt", 7),
        Err(VfsError::Denied)
    );
    assert_eq!(
        vfs.symlink(sandbox, "/work/escape_rel", "../secret/key.txt", 8),
        Err(VfsError::Denied)
    );
    vfs.symlink(sandbox, "/work/ok.link", "data.txt", 9)
        .unwrap();
    assert_eq!(vfs.readlink(sandbox, "/work/ok.link").unwrap(), "data.txt");
    assert_eq!(
        vfs.lstat(sandbox, "/work/ok.link").unwrap().kind,
        FileKind::Symlink
    );
    assert_eq!(
        vfs.stat(sandbox, "/work/ok.link").unwrap().kind,
        FileKind::File
    );

    // Even if root plants an escaping symlink in `/work`, sandbox cannot traverse it!
    vfs.symlink(root, "/work/planted", "/secret/key.txt", 10)
        .unwrap();
    assert_eq!(vfs.stat(sandbox, "/work/planted"), Err(VfsError::Denied));
    assert_eq!(
        vfs.open(sandbox, "/work/planted", OpenFlags::READ),
        Err(VfsError::Denied)
    );

    // Hardlink inside mount succeeds; cross-mount hardlink fails with CrossMount.
    let hl = vfs
        .hardlink(root, "/work/data.txt", "/work/data.hard", 11)
        .unwrap();
    assert_eq!(hl.links, 2);
    assert_eq!(
        vfs.hardlink(root, "/work/data.txt", "/tmp/cross.hard", 12),
        Err(VfsError::CrossMount)
    );

    // Trim on `/` succeeds, trim on `/tmp` returns Unsupported.
    let trimmed = vfs.trim(root, "/").unwrap();
    assert!(trimmed > 0);
    assert_eq!(vfs.trim(root, "/tmp"), Err(VfsError::Unsupported));
}
