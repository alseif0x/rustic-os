// SPDX-License-Identifier: Apache-2.0
//! Scale, sparse-file, B+Tree split/merge, multi-level refcount, and `NoSpace` atomicity tests.
#![forbid(unsafe_code)]

use rustic_rusticfs::{BLOCK_SIZE, Error, FileKind, MemoryBlockDevice, RusticFs};

#[test]
fn dense_4mib_write_read_partial_overwrite_and_truncate() {
    // 2560 blocks = 10 MiB (> 2032 blocks -> exercises height-2 refcount radix tree!).
    let dev = MemoryBlockDevice::new(2560);
    let mut fs = RusticFs::format(dev, 2560).expect("format");

    fs.mkdir("/data", 1).expect("mkdir");
    fs.create_file("/data/big.bin", 2).expect("create_file");

    let total_len = 4 * 1024 * 1024;
    let mut payload = vec![0u8; total_len];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(31) ^ (i >> 9)) & 0xFF) as u8;
    }

    let written = fs
        .write_at("/data/big.bin", 0, &payload, 3)
        .expect("write 4 MiB");
    assert_eq!(written, total_len);

    let st = fs.stat("/data/big.bin").expect("stat");
    assert_eq!(st.kind, FileKind::File);
    assert_eq!(st.size, total_len as u64);
    assert_eq!(st.blocks, (total_len / BLOCK_SIZE) as u64);

    // Partial mid-extent overwrite splitting a 64 KiB extent across block boundaries.
    let patch_off = 3 * BLOCK_SIZE + 517;
    let patch = vec![0xA5u8; 2 * BLOCK_SIZE + 131];
    fs.write_at("/data/big.bin", patch_off as u64, &patch, 4)
        .expect("partial overwrite");
    payload[patch_off..patch_off + patch.len()].copy_from_slice(&patch);

    // Single-block interior overwrite (`first_blk == last_blk`).
    let tiny_off = 19 * BLOCK_SIZE + 123;
    let tiny = b"rusticfs-inline-patch!";
    fs.write_at("/data/big.bin", tiny_off as u64, tiny, 5)
        .expect("inline overwrite");
    payload[tiny_off..tiny_off + tiny.len()].copy_from_slice(tiny);

    // Remount from device to verify durability across cold mount.
    let dev = fs.into_device();
    let mut fs = RusticFs::mount(dev).expect("remount");
    let report = fs.fsck().expect("fsck after 4 MiB write");
    assert_eq!(report.live_inodes, 3); // /, /data, /data/big.bin

    let mut read_back = vec![0u8; total_len];
    let n = fs
        .read_at("/data/big.bin", 0, &mut read_back)
        .expect("read 4 MiB");
    assert_eq!(n, total_len);
    assert_eq!(read_back, payload);

    // Truncate into the middle of a block, then extend back up and verify tail bytes were zeroed.
    let trunc_size = (10 * BLOCK_SIZE + 777) as u64;
    fs.truncate("/data/big.bin", trunc_size, 6)
        .expect("truncate shrink");
    let st_trunc = fs.stat("/data/big.bin").expect("stat after truncate");
    assert_eq!(st_trunc.size, trunc_size);
    assert_eq!(st_trunc.blocks, 11);

    let reextend_size = (12 * BLOCK_SIZE) as u64;
    fs.truncate("/data/big.bin", reextend_size, 7)
        .expect("truncate extend");
    let mut after_ext = vec![0xEEu8; reextend_size as usize];
    let n = fs
        .read_at("/data/big.bin", 0, &mut after_ext)
        .expect("read after reextend");
    assert_eq!(n, reextend_size as usize);
    assert_eq!(
        &after_ext[..trunc_size as usize],
        &payload[..trunc_size as usize]
    );
    assert!(after_ext[trunc_size as usize..].iter().all(|&b| b == 0));

    fs.fsck().expect("fsck after truncate");
}

#[test]
fn sparse_2gib_high_offset_file() {
    // Only 256 blocks (1 MiB) backing a logical 2 GiB+ sparse file!
    let dev = MemoryBlockDevice::new(256);
    let mut fs = RusticFs::format(dev, 256).expect("format");
    fs.create_file("/sparse.img", 1).expect("create_file");

    let two_gib: u64 = 2 * 1024 * 1024 * 1024;
    let head = b"HEAD_MAGIC_0123456789";
    let tail = b"TAIL_AT_2GIB_BOUNDARY!";

    fs.write_at("/sparse.img", 0, head, 2).expect("write head");
    fs.write_at("/sparse.img", two_gib + 17, tail, 3)
        .expect("write at 2 GiB");

    let st = fs.stat("/sparse.img").expect("stat sparse");
    assert_eq!(st.size, two_gib + 17 + tail.len() as u64);
    assert_eq!(st.blocks, 2);

    // Read spanning hole -> tail.
    let mut probe = vec![0xFFu8; 64];
    let n = fs
        .read_at("/sparse.img", two_gib, &mut probe)
        .expect("read at 2 GiB");
    assert_eq!(n, 17 + tail.len());
    assert!(probe[..17].iter().all(|&b| b == 0));
    assert_eq!(&probe[17..17 + tail.len()], tail);

    // Read purely inside the 2 GiB sparse hole.
    let mut hole = vec![0xAAu8; 12 * 1024];
    let n = fs
        .read_at("/sparse.img", 1024 * 1024 * 1024 + 512, &mut hole)
        .expect("read hole");
    assert_eq!(n, hole.len());
    assert!(hole.iter().all(|&b| b == 0));

    // Read head back.
    let mut head_buf = vec![0u8; head.len()];
    let n = fs
        .read_at("/sparse.img", 0, &mut head_buf)
        .expect("read head");
    assert_eq!(n, head.len());
    assert_eq!(&head_buf, head);

    let report = fs.fsck().expect("fsck sparse 2 GiB");
    assert_eq!(report.live_extents, 2);
    assert_eq!(report.data_blocks_verified, 2);
}

#[test]
fn many_files_nested_dirs_btree_splits_and_merges() {
    // 2500 blocks (> LEAF_FANOUT=2032 -> multi-level refcount tree + multi-level B+Tree).
    let dev = MemoryBlockDevice::new(2500);
    let mut fs = RusticFs::format(dev, 2500).expect("format");
    let baseline_used = fs.stats().used_blocks;

    let dirs = 16usize;
    let files_per_dir = 42usize; // 672 files total (> 600!)
    let mut tick = 1u64;

    for d in 0..dirs {
        let dir_path = format!("/dir_{d:02}");
        fs.mkdir(&dir_path, tick).expect("mkdir");
        tick += 1;
        for f in 0..files_per_dir {
            let path = format!("{dir_path}/file_{f:03}_payload.txt");
            fs.create_file(&path, tick).expect("create_file");
            let content = format!("dir={d},file={f},tick={tick}");
            fs.write_at(&path, 0, content.as_bytes(), tick)
                .expect("write small file");
            tick += 1;
        }
    }

    let report = fs.fsck().expect("fsck after 672 files");
    assert_eq!(report.live_inodes as usize, 1 + dirs + dirs * files_per_dir);

    // Verify directory listings and random content reads across directories.
    let root_entries = fs.readdir("/").expect("readdir /");
    assert_eq!(root_entries.len(), dirs);
    for d in 0..dirs {
        let entries = fs.readdir(&format!("/dir_{d:02}")).expect("readdir sub");
        assert_eq!(entries.len(), files_per_dir);
    }

    // Rename a few files across directories and overwrite an existing file.
    fs.rename(
        "/dir_00/file_000_payload.txt",
        "/dir_01/renamed_000.txt",
        tick,
    )
    .expect("cross-dir rename");
    tick += 1;
    fs.rename(
        "/dir_00/file_001_payload.txt",
        "/dir_01/renamed_000.txt",
        tick,
    )
    .expect("rename overwrite");
    tick += 1;
    fs.fsck().expect("fsck after renames");

    // Verify cycle rejection when renaming directory into itself.
    fs.mkdir("/dir_00/nested", tick).expect("mkdir nested");
    tick += 1;
    assert_eq!(
        fs.rename("/dir_00", "/dir_00/nested/bad", tick),
        Err(Error::InvalidArg)
    );
    fs.rmdir("/dir_00/nested", tick).expect("rmdir nested");
    tick += 1;

    // Delete EVERY file and directory to exercise B+Tree merges, borrows, and root collapse.
    fs.unlink("/dir_01/renamed_000.txt", tick)
        .expect("unlink renamed");
    tick += 1;
    for d in 0..dirs {
        let dir_path = format!("/dir_{d:02}");
        for f in 0..files_per_dir {
            if d == 0 && (f == 0 || f == 1) {
                continue;
            }
            let path = format!("{dir_path}/file_{f:03}_payload.txt");
            fs.unlink(&path, tick).expect("unlink");
            tick += 1;
        }
        fs.rmdir(&dir_path, tick).expect("rmdir");
        tick += 1;
    }

    assert!(fs.readdir("/").expect("readdir empty root").is_empty());
    let final_report = fs.fsck().expect("fsck after full cleanup");
    assert_eq!(final_report.live_inodes, 1);
    assert_eq!(final_report.live_extents, 0);
    assert_eq!(final_report.data_blocks_verified, 0);
    // All file, directory, and B+Tree split blocks are reclaimed (`fsck` already verified exact
    // refcount equality); on a height-2 sparse refcount radix tree (2500 > 2032 blocks), the live
    // root and untouched snapshot table may straddle 1 or 2 refcount leaves (+1 leaf at most).
    assert!(
        fs.stats().used_blocks <= baseline_used + 1,
        "expected full reclamation (<= {}), got {}",
        baseline_used + 1,
        fs.stats().used_blocks
    );
}

#[test]
fn nospace_leaves_filesystem_clean_and_consistent() {
    let dev = MemoryBlockDevice::new(32);
    let mut fs = RusticFs::format(dev, 32).expect("format 32 blocks");
    fs.create_file("/keep.txt", 1).expect("create keep");
    fs.write_at("/keep.txt", 0, b"important-data", 2)
        .expect("write keep");

    fs.create_file("/huge.bin", 3).expect("create huge");
    let too_big = vec![0x77u8; 32 * BLOCK_SIZE];
    let err = fs
        .write_at("/huge.bin", 0, &too_big, 4)
        .expect_err("must fail with NoSpace");
    assert_eq!(err, Error::NoSpace);

    // Verify existing data and full fsck remain 100% intact after failed transaction!
    let mut buf = [0u8; 14];
    fs.read_at("/keep.txt", 0, &mut buf).expect("read keep");
    assert_eq!(&buf, b"important-data");
    assert_eq!(fs.stat("/huge.bin").expect("stat huge").size, 0);
    fs.fsck().expect("fsck after NoSpace rollback");
}

#[test]
fn namespace_error_contracts() {
    assert_eq!(
        RusticFs::format(MemoryBlockDevice::new(8), 8).err(),
        Some(Error::InvalidArg)
    );
    assert_eq!(
        RusticFs::format(MemoryBlockDevice::new(32), 64).err(),
        Some(Error::InvalidArg)
    );

    let mut fs = RusticFs::format(MemoryBlockDevice::new(64), 64).expect("format");
    assert_eq!(fs.mkdir("/", 1), Err(Error::AlreadyExists));
    assert_eq!(fs.create_file("/", 1), Err(Error::AlreadyExists));
    assert_eq!(fs.unlink("/", 1), Err(Error::IsDirectory));
    assert_eq!(fs.rmdir("/", 1), Err(Error::InvalidArg));
    assert_eq!(fs.mkdir("relative", 1), Err(Error::InvalidName));
    assert_eq!(fs.mkdir("/a/../b", 1), Err(Error::InvalidName));
    assert_eq!(fs.mkdir("/bad\0name", 1), Err(Error::InvalidName));

    fs.mkdir("/dir", 2).expect("mkdir");
    fs.create_file("/dir/file", 3).expect("create");
    assert_eq!(fs.mkdir("/dir", 4), Err(Error::AlreadyExists));
    assert_eq!(fs.create_file("/dir/file", 4), Err(Error::AlreadyExists));
    assert_eq!(fs.create_file("/dir/file/sub", 4), Err(Error::NotDirectory));
    assert_eq!(fs.readdir("/dir/file"), Err(Error::NotDirectory));
    assert_eq!(fs.rmdir("/dir/file", 4), Err(Error::NotDirectory));
    assert_eq!(fs.unlink("/dir", 4), Err(Error::IsDirectory));
    assert_eq!(fs.rmdir("/dir", 4), Err(Error::NotEmpty));

    let mut buf = [0u8; 8];
    assert_eq!(fs.read_at("/dir", 0, &mut buf), Err(Error::IsDirectory));
    assert_eq!(fs.write_at("/dir", 0, b"x", 4), Err(Error::IsDirectory));
    assert_eq!(fs.truncate("/dir", 0, 4), Err(Error::IsDirectory));
    assert_eq!(fs.stat("/missing"), Err(Error::NotFound));
    fs.create_file("/topfile", 5).expect("create topfile");
    assert_eq!(fs.rename("/dir", "/dir/file", 6), Err(Error::InvalidArg));
    assert_eq!(fs.rename("/dir", "/topfile", 6), Err(Error::NotDirectory));
    assert_eq!(fs.rename("/topfile", "/dir", 6), Err(Error::IsDirectory));
    fs.sync().expect("sync");
    fs.fsck().expect("fsck");
}
