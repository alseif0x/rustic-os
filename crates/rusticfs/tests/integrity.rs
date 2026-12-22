// SPDX-License-Identifier: Apache-2.0
//! End-to-end CRC32C integrity and dual-superblock failover tests.
#![forbid(unsafe_code)]

use rustic_rusticfs::{
    BLOCK_SIZE, Error, MemoryBlockDevice, RusticFs,
    format::{Superblock, load_best_superblock},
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
