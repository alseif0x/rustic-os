// SPDX-License-Identifier: Apache-2.0
//! End-to-end CRC32C integrity and dual-superblock failover tests.
#![forbid(unsafe_code)]

use rustic_rusticfs::{
    BLOCK_SIZE, Error, FileKind, MemoryBlockDevice, RusticFs, TreePath, TreeRef,
    btree::{self, InodeRecord, dirent_key, encode_child_ino, inode_key},
    format::{ROOT_INO, Superblock, load_best_superblock, write_superblock_slot},
    refcount::RefcountAllocator,
    snapshot::{read_snapshot_table, write_snapshot_table},
};

#[test]
fn corrupt_superblock_0_mounts_cleanly_from_superblock_1() {
    let dev = MemoryBlockDevice::new(128);
    let mut fs = RusticFs::format(dev, 128).expect("format");

    // Advance generation so slot 0 and slot 1 hold consecutive valid generations.
    fs.create_file("/hello.txt", 1).expect("create");
    fs.write_at("/hello.txt", 0, b"step-1", 2).expect("write 1");
    fs.write_at("/hello.txt", 0, b"step-2", 3).expect("write 2");

    let mut dev = fs.into_device();

    // Corrupt superblock 0 by flipping a bit.
    dev.block_bytes_mut(0).expect("sb0")[16] ^= 0x01;

    // Must mount cleanly from intact superblock 1 and pass fsck!
    let fs = RusticFs::mount(dev).expect("mount from sb1");
    let report = fs.fsck().expect("fsck from sb1");
    assert_eq!(report.active_superblock, 1);

    let mut buf = [0u8; 6];
    let n = fs.read_at("/hello.txt", 0, &mut buf).expect("read");
    assert_eq!(n, 6);
    assert!(&buf == b"step-1" || &buf == b"step-2");

    // Now corrupt superblock 1 too -> mount must fail with Error::Checksum!
    let mut dev = fs.into_device();
    dev.block_bytes_mut(1).expect("sb1")[20] ^= 0x80;
    assert_eq!(RusticFs::mount(dev).err(), Some(Error::Checksum));
}

#[test]
fn blank_unformatted_device_rejected_as_corrupt() {
    let dev = MemoryBlockDevice::new(64);
    assert_eq!(RusticFs::mount(dev).err(), Some(Error::Corrupt));
}

#[test]
fn corrupt_btree_node_returns_checksum_error() {
    let dev = MemoryBlockDevice::new(128);
    let mut fs = RusticFs::format(dev, 128).expect("format");
    fs.create_file("/alpha.txt", 1).expect("create");
    fs.write_at("/alpha.txt", 0, b"integrity-check", 2)
        .expect("write");

    let mut dev = fs.into_device();
    let (sb, _) = load_best_superblock(&dev).expect("sb");
    let root_blk = sb.root_tree_block;

    // Flip 1 bit inside the B+Tree root node payload.
    dev.block_bytes_mut(root_blk).expect("root node")[32] ^= 0x04;

    assert_eq!(RusticFs::mount(dev).err(), Some(Error::Checksum));
}

#[test]
fn corrupt_data_extent_detected_by_read_at_and_fsck() {
    let dev = MemoryBlockDevice::new(128);
    let mut fs = RusticFs::format(dev, 128).expect("format");
    fs.create_file("/secret.bin", 1).expect("create");
    let marker = [0x5Au8; BLOCK_SIZE];
    fs.write_at("/secret.bin", 0, &marker, 2).expect("write");

    // Locate the physical data block holding our distinctive marker payload.
    let (sb, _) = load_best_superblock(fs.device()).expect("sb");
    let mut data_blk = None;
    for b in 2..sb.total_blocks {
        if b == sb.root_tree_block || b == sb.refcount_root_block || b == sb.snap_table_block {
            continue;
        }
        if fs.device().block_bytes(b).expect("blk") == &marker {
            data_blk = Some(b);
            break;
        }
    }
    let data_blk = data_blk.expect("must find data extent physical block");

    // Flip a single bit in the data block.
    fs.device_mut().block_bytes_mut(data_blk).expect("data blk")[1024] ^= 0x01;

    // Both read_at and fsck MUST reject with Error::Checksum!
    let mut out = [0u8; BLOCK_SIZE];
    assert_eq!(fs.read_at("/secret.bin", 0, &mut out), Err(Error::Checksum));
    assert_eq!(fs.fsck(), Err(Error::Checksum));
}

#[test]
fn corrupt_refcount_and_snapshot_table_detected_by_mount_and_fsck() {
    let dev = MemoryBlockDevice::new(128);
    let mut fs = RusticFs::format(dev, 128).expect("format");
    fs.create_file("/f", 1).expect("create");
    fs.snapshot_create("s1", 2).expect("snap");

    let base_dev = fs.into_device();
    let (sb, _) = load_best_superblock(&base_dev).expect("sb");

    // 1. Corrupt refcount root block -> mount fails with Checksum.
    let mut rc_corrupt = base_dev.clone();
    rc_corrupt
        .block_bytes_mut(sb.refcount_root_block)
        .expect("rc")[40] ^= 0x10;
    assert_eq!(RusticFs::mount(rc_corrupt).err(), Some(Error::Checksum));

    // 2. Corrupt snapshot table block -> mount fails with Checksum.
    let mut snap_corrupt = base_dev.clone();
    snap_corrupt
        .block_bytes_mut(sb.snap_table_block)
        .expect("snap")[30] ^= 0x20;
    assert_eq!(RusticFs::mount(snap_corrupt).err(), Some(Error::Checksum));

    // 3. Re-check superblock encode/decode round-trip rejects invalid version.
    let mut bad_sb = sb.encode();
    bad_sb[8..12].copy_from_slice(&99u32.to_le_bytes());
    let crc = rustic_rusticfs::crc32c(&bad_sb[..BLOCK_SIZE - 4]);
    bad_sb[BLOCK_SIZE - 4..].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(Superblock::decode(&bad_sb, 128), Err(Error::Corrupt));
}

/// Applies raw B+Tree edits to either the live root or the first branch head while keeping
/// refcounts and CRC32C checksums exact, isolating `fsck_verify_namespace` checks.
fn mutate_tree_on_disk<F>(dev: &mut MemoryBlockDevice, branch_head: bool, edit: F)
where
    F: FnOnce(
        &mut MemoryBlockDevice,
        &mut rustic_rusticfs::refcount::RefcountTx,
        u64,
        u64,
        &mut Superblock,
    ) -> u64,
{
    let (mut sb, _) = load_best_superblock(dev).expect("sb");
    let alloc = RefcountAllocator::from_committed(
        sb.refcount_root_block,
        sb.refcount_height,
        sb.total_blocks,
        sb.used_blocks,
    );
    let mut tx = alloc.begin_tx();
    sb.generation += 1;
    let next_gen = sb.generation;

    if branch_head {
        let (mut snaps, _) =
            read_snapshot_table(dev, sb.snap_table_block, sb.total_blocks).expect("snaps");
        let head = snaps
            .iter_mut()
            .find(|s| s.name.contains(".head."))
            .expect("branch head entry");
        let new_root = edit(dev, &mut tx, head.root_tree_block, next_gen, &mut sb);
        head.root_tree_block = new_root;
        sb.snap_table_block =
            write_snapshot_table(dev, &mut tx, &snaps, Some(sb.snap_table_block)).expect("snaps");
    } else {
        sb.root_tree_block = edit(dev, &mut tx, sb.root_tree_block, next_gen, &mut sb);
    }

    let rc = tx.commit(dev, next_gen).expect("commit rc");
    sb.refcount_root_block = rc.root_block;
    sb.used_blocks = rc.used_blocks;
    write_superblock_slot(dev, sb.slot(), &sb).expect("write sb");
}

#[test]
fn fsck_rejects_corrupt_dir_links_detached_cycles_and_bad_parent_ino() {
    let mut fs = RusticFs::format(MemoryBlockDevice::new(256), 256).expect("format");
    fs.mkdir("/work", 1).expect("mkdir work");
    fs.mkdir("/work/sub", 2).expect("mkdir sub");
    fs.mkdir("/other", 3).expect("mkdir other");
    fs.create_file("/work/file", 4).expect("create file");
    let work_ino = fs.stat("/work").expect("work").ino;
    let other_ino = fs.stat("/other").expect("other").ino;
    let file_ino = fs.stat("/work/file").expect("file").ino;

    let branch_id = fs.branch_create("/work", 5).expect("branch").id;
    fs.create_file(TreePath::new(TreeRef::Branch(branch_id), "/work/bfile"), 6)
        .expect("branch file");
    fs.fsck().expect("clean live+branch volume passes fsck");
    let base_dev = fs.into_device();

    // (a) Corrupted directory link count (live root, live subdir, and branch head).
    for (branch_head, dir_ino) in [(false, ROOT_INO), (false, work_ino), (true, work_ino)] {
        let mut dev = base_dev.clone();
        mutate_tree_on_disk(&mut dev, branch_head, |dev, tx, root, next_gen, sb| {
            let raw = btree::get(dev, root, sb.total_blocks, &inode_key(dir_ino))
                .expect("get")
                .expect("dir");
            let mut rec = InodeRecord::decode(&raw).expect("decode");
            rec.links += 1;
            btree::insert(dev, tx, root, next_gen, inode_key(dir_ino), rec.encode())
                .expect("insert")
                .0
        });
        let corrupted = RusticFs::mount(dev).expect("mount");
        assert_eq!(
            corrupted.fsck(),
            Err(Error::Corrupt),
            "branch_head={branch_head}, dir_ino={dir_ino}"
        );
    }

    // (b) Detached directory cycle A <-> B (unreachable from ROOT_INO, yet locally consistent
    //     links == 3 and dirent_refs == 1 for both A and B).
    for branch_head in [false, true] {
        let mut dev = base_dev.clone();
        mutate_tree_on_disk(&mut dev, branch_head, |dev, tx, mut root, next_gen, sb| {
            let ino_a = sb.next_inode;
            let ino_b = sb.next_inode + 1;
            sb.next_inode += 2;
            let rec_a = InodeRecord {
                ino: ino_a,
                parent_ino: ino_b,
                kind: FileKind::Directory,
                size: 0,
                blocks: 0,
                mode: 0o755,
                links: 3,
                generation: next_gen,
                created_tick: 1,
                modified_tick: 1,
            };
            let rec_b = InodeRecord {
                ino: ino_b,
                parent_ino: ino_a,
                kind: FileKind::Directory,
                size: 0,
                blocks: 0,
                mode: 0o755,
                links: 3,
                generation: next_gen,
                created_tick: 1,
                modified_tick: 1,
            };
            root = btree::insert(dev, tx, root, next_gen, inode_key(ino_a), rec_a.encode())
                .expect("ins a")
                .0;
            root = btree::insert(dev, tx, root, next_gen, inode_key(ino_b), rec_b.encode())
                .expect("ins b")
                .0;
            root = btree::insert(
                dev,
                tx,
                root,
                next_gen,
                dirent_key(ino_a, "b"),
                encode_child_ino(ino_b),
            )
            .expect("ins a->b")
            .0;
            btree::insert(
                dev,
                tx,
                root,
                next_gen,
                dirent_key(ino_b, "a"),
                encode_child_ino(ino_a),
            )
            .expect("ins b->a")
            .0
        });
        let corrupted = RusticFs::mount(dev).expect("mount");
        assert_eq!(
            corrupted.fsck(),
            Err(Error::Corrupt),
            "detached cycle branch_head={branch_head}"
        );
    }

    // (c) Non-directory `parent_ino` points to a directory that has no dirent for `rec.ino`.
    let mut dev = base_dev;
    mutate_tree_on_disk(&mut dev, false, |dev, tx, root, next_gen, sb| {
        let raw = btree::get(dev, root, sb.total_blocks, &inode_key(file_ino))
            .expect("get")
            .expect("file");
        let mut rec = InodeRecord::decode(&raw).expect("decode");
        rec.parent_ino = other_ino;
        btree::insert(dev, tx, root, next_gen, inode_key(file_ino), rec.encode())
            .expect("insert")
            .0
    });
    let corrupted = RusticFs::mount(dev).expect("mount");
    assert_eq!(corrupted.fsck(), Err(Error::Corrupt));
}
