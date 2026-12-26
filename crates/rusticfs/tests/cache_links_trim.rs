// SPDX-License-Identifier: Apache-2.0
//! Comprehensive tests for `RusticFS` bounded LRU block cache, symlinks, hardlinks, and `TRIM`.

use std::cell::RefCell;

use rustic_rusticfs::{
    BLOCK_SIZE, BlockDevice, CachedBlockDevice, Error, FileKind, MAX_SYMLINK_DEPTH,
    MemoryBlockDevice, RusticFs,
};

/// Test block device that records write order, flush count, and allows capturing
/// power-cut snapshots at flush barriers.
#[derive(Clone)]
struct RecordingDevice {
    mem: MemoryBlockDevice,
    reads: RefCell<u64>,
    writes: Vec<u64>,
    flushes: u64,
    snapshots_at_flush: Vec<MemoryBlockDevice>,
}

impl RecordingDevice {
    fn new(blocks: usize) -> Self {
        Self {
            mem: MemoryBlockDevice::new(blocks),
            reads: RefCell::new(0),
            writes: Vec::new(),
            flushes: 0,
            snapshots_at_flush: Vec::new(),
        }
    }

    fn read_count(&self) -> u64 {
        *self.reads.borrow()
    }
}

impl BlockDevice for RecordingDevice {
    fn block_count(&self) -> u64 {
        self.mem.block_count()
    }

    fn read_block(&self, block: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), Error> {
        *self.reads.borrow_mut() += 1;
        self.mem.read_block(block, out)
    }

    fn write_block(&mut self, block: u64, data: &[u8; BLOCK_SIZE]) -> Result<(), Error> {
        self.writes.push(block);
        self.mem.write_block(block, data)
    }

    fn flush(&mut self) -> Result<(), Error> {
        self.flushes += 1;
        self.snapshots_at_flush.push(self.mem.clone());
        self.mem.flush()
    }

    fn discard(&mut self, start_block: u64, block_count: u64) -> Result<(), Error> {
        self.mem.discard(start_block, block_count)
    }
}

#[test]
fn lru_cache_hits_misses_evictions_ordered_flush_and_discard_invalidation() {
    let rec = RecordingDevice::new(32);
    let mut cached = CachedBlockDevice::with_capacity(rec, 3);

    // Seed blocks 0..4 directly via write_block + flush.
    for blk in 0..4u64 {
        let mut data = [0u8; BLOCK_SIZE];
        data[0] = (blk as u8) + 10;
        cached.write_block(blk, &data).unwrap();
    }
    // Capacity is 3, so writing block 3 evicted block 0 (dirty -> written to inner).
    assert_eq!(cached.stats().evictions, 1);
    assert_eq!(cached.cached_blocks(), 3);
    assert_eq!(cached.dirty_blocks(), 3);
    assert_eq!(cached.inner().writes, vec![0]);

    // Overwriting block 2 is a write hit (no eviction).
    let mut blk2 = [0u8; BLOCK_SIZE];
    blk2[0] = 99;
    cached.write_block(2, &blk2).unwrap();
    assert_eq!(cached.stats().write_hits, 1);
    assert_eq!(cached.stats().evictions, 1);

    // Flushing writes remaining dirty blocks (1, 2, 3) in strict ascending block order.
    cached.flush().unwrap();
    assert_eq!(cached.stats().flushes, 1);
    assert_eq!(cached.dirty_blocks(), 0);
    assert_eq!(cached.inner().writes, vec![0, 1, 2, 3]);
    assert_eq!(cached.inner().flushes, 1);

    // Reading cached block 1 hits the cache without calling inner.read_block.
    let mut out = [0u8; BLOCK_SIZE];
    let reads_before = cached.inner().read_count();
    cached.read_block(1, &mut out).unwrap();
    assert_eq!(out[0], 11);
    assert_eq!(cached.stats().hits, 1);
    assert_eq!(cached.inner().read_count(), reads_before);

    // Block 1 was just touched; block 3 was used before block 2 & 1 -> reading block 0 misses
    // and evicts the LRU victim (block 3).
    cached.read_block(0, &mut out).unwrap();
    assert_eq!(out[0], 10);
    assert_eq!(cached.stats().misses, 1);
    assert_eq!(cached.stats().evictions, 2);

    // Discard invalidates cached entries in range and forwards to inner device.
    cached.discard(1, 2).unwrap();
    assert_eq!(cached.stats().discards, 1);
    assert_eq!(cached.inner().mem.discarded_blocks(), 2);
    // Reading block 1 now misses the cache and sees zeroed discarded data.
    cached.read_block(1, &mut out).unwrap();
    assert_eq!(out[0], 0);
    assert_eq!(cached.stats().misses, 2);
}

#[test]
fn lru_cache_preserves_cow_barrier_power_cut_integrity() {
    let rec = RecordingDevice::new(256);
    let cached = CachedBlockDevice::with_capacity(rec, 16);
    let mut fs = RusticFs::format(cached, 256).unwrap();

    fs.mkdir("/docs", 1).unwrap();
    fs.create_file("/docs/a.txt", 2).unwrap();
    let payload_a = vec![b'A'; 12_000];
    fs.write_at("/docs/a.txt", 0, &payload_a, 3).unwrap();
    fs.symlink("/docs/a.link", "/docs/a.txt", 4).unwrap();
    fs.hardlink("/docs/a.txt", "/docs/a.hard", 5).unwrap();

    // Update file to verify multiple CoW generations with cache evictions.
    let payload_b = vec![b'B'; 12_000];
    fs.write_at("/docs/a.txt", 0, &payload_b, 6).unwrap();

    let cache_stats = fs.device().stats();
    assert!(cache_stats.hits > 0, "expected LRU read hits during FS ops");
    assert!(cache_stats.flushes >= 2, "expected BARRIER 1/2 flushes");

    // Verify EVERY flush-barrier snapshot (both BARRIER 1 before superblock update and
    // BARRIER 2 after superblock update) mounts cleanly and passes exhaustive fsck!
    let barrier_snaps = fs.device().inner().snapshots_at_flush.clone();
    assert!(barrier_snaps.len() >= 10);
    for (idx, snap) in barrier_snaps.into_iter().enumerate() {
        // First flush in format() occurs before initial superblocks are written.
        if idx == 0 {
            continue;
        }
        let recovered = RusticFs::mount(snap)
            .unwrap_or_else(|e| panic!("failed to mount barrier snapshot {idx}: {e}"));
        recovered
            .fsck()
            .unwrap_or_else(|e| panic!("fsck failed on barrier snapshot {idx}: {e}"));
    }

    // Drop unflushed writes directly into the cache (simulating sudden power loss before flush),
    // and verify the underlying committed device still mounts with exact latest committed data!
    let mut cached_dev = fs.into_device();
    let garbage = [0xEEu8; BLOCK_SIZE];
    cached_dev.write_block(0, &garbage).unwrap();
    assert!(cached_dev.dirty_blocks() > 0);
    // Simulate power loss by unwrapping inner WITHOUT flushing dirty cache entries.
    let raw_after_power_cut = cached_dev.into_inner().mem;
    let recovered = RusticFs::mount(raw_after_power_cut).unwrap();
    recovered.fsck().unwrap();
    assert_eq!(recovered.read_all("/docs/a.txt").unwrap(), payload_b);
    assert_eq!(recovered.read_all("/docs/a.link").unwrap(), payload_b);
    assert_eq!(recovered.read_all("/docs/a.hard").unwrap(), payload_b);
}

#[test]
fn symlinks_create_readlink_follow_lstat_relative_and_cycle_detection() {
    let dev = MemoryBlockDevice::new(256);
    let mut fs = RusticFs::format(dev, 256).unwrap();

    fs.mkdir("/etc", 1).unwrap();
    fs.mkdir("/app", 2).unwrap();
    fs.mkdir("/app/sub", 3).unwrap();
    fs.create_file("/etc/motd.txt", 4).unwrap();
    fs.write_at("/etc/motd.txt", 0, b"welcome-to-rusticos", 5)
        .unwrap();

    // Absolute file symlink
    let sym_st = fs.symlink("/motd.link", "/etc/motd.txt", 6).unwrap();
    assert_eq!(sym_st.kind, FileKind::Symlink);
    assert_eq!(sym_st.size, "/etc/motd.txt".len() as u64);
    assert_eq!(sym_st.blocks, 1);
    assert_eq!(sym_st.links, 1);

    assert_eq!(fs.readlink("/motd.link").unwrap(), "/etc/motd.txt");
    assert_eq!(fs.readlink("/etc/motd.txt"), Err(Error::InvalidArg));
    assert_eq!(fs.readlink("/etc"), Err(Error::InvalidArg));

    let lst = fs.lstat("/motd.link").unwrap();
    assert_eq!(lst.kind, FileKind::Symlink);
    assert_eq!(lst.ino, sym_st.ino);

    let st = fs.stat("/motd.link").unwrap();
    assert_eq!(st.kind, FileKind::File);
    assert_eq!(st.size, 19);
    assert_eq!(fs.read_all("/motd.link").unwrap(), b"welcome-to-rusticos");

    // Writing through a symlink updates the target file.
    fs.write_at("/motd.link", 0, b"updated-via-symlink", 7)
        .unwrap();
    assert_eq!(
        fs.read_all("/etc/motd.txt").unwrap(),
        b"updated-via-symlink"
    );

    // Relative symlink with `..` traversal
    fs.symlink("/app/sub/rel.link", "../../etc/motd.txt", 8)
        .unwrap();
    assert_eq!(
        fs.readlink("/app/sub/rel.link").unwrap(),
        "../../etc/motd.txt"
    );
    assert_eq!(
        fs.read_all("/app/sub/rel.link").unwrap(),
        b"updated-via-symlink"
    );

    // Intermediate directory symlink traversal
    fs.symlink("/etc_dir", "/etc", 9).unwrap();
    assert_eq!(
        fs.read_all("/etc_dir/motd.txt").unwrap(),
        b"updated-via-symlink"
    );
    let entries = fs.readdir("/etc_dir").unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].name, "motd.txt");

    // Dangling symlink: lstat/readlink succeed, stat/read_all fail with NotFound, unlink works.
    fs.symlink("/dangling", "/does/not/exist", 10).unwrap();
    assert_eq!(fs.lstat("/dangling").unwrap().kind, FileKind::Symlink);
    assert_eq!(fs.readlink("/dangling").unwrap(), "/does/not/exist");
    assert_eq!(fs.stat("/dangling"), Err(Error::NotFound));
    assert_eq!(fs.read_all("/dangling"), Err(Error::NotFound));
    fs.unlink("/dangling", 11).unwrap();
    assert_eq!(fs.lstat("/dangling"), Err(Error::NotFound));

    // Self-loop and mutual cycle must fail with Error::Loop.
    fs.symlink("/self_loop", "/self_loop", 12).unwrap();
    assert_eq!(fs.stat("/self_loop"), Err(Error::Loop));
    assert_eq!(fs.read_all("/self_loop"), Err(Error::Loop));
    assert_eq!(fs.lstat("/self_loop").unwrap().kind, FileKind::Symlink);

    fs.symlink("/cycle_a", "/cycle_b", 13).unwrap();
    fs.symlink("/cycle_b", "/cycle_a", 14).unwrap();
    assert_eq!(fs.stat("/cycle_a"), Err(Error::Loop));

    // Exact MAX_SYMLINK_DEPTH (16) hops succeed; 17 hops fail with Error::Loop.
    fs.mkdir("/chain", 15).unwrap();
    fs.symlink("/chain/l0", "/etc/motd.txt", 16).unwrap();
    for i in 1..=MAX_SYMLINK_DEPTH {
        let link = format!("/chain/l{i}");
        let prev = format!("/chain/l{}", i - 1);
        fs.symlink(&link, &prev, 16 + i as u64).unwrap();
    }
    let ok_path = format!("/chain/l{}", MAX_SYMLINK_DEPTH - 1);
    let too_deep = format!("/chain/l{MAX_SYMLINK_DEPTH}");
    assert_eq!(fs.read_all(&ok_path).unwrap(), b"updated-via-symlink");
    assert_eq!(fs.stat(&too_deep), Err(Error::Loop));

    // fsck & remount verification
    fs.fsck().unwrap();
    let dev = fs.into_device();
    let remounted = RusticFs::mount(dev).unwrap();
    remounted.fsck().unwrap();
    assert_eq!(remounted.readlink("/motd.link").unwrap(), "/etc/motd.txt");
    assert_eq!(
        remounted.read_all("/app/sub/rel.link").unwrap(),
        b"updated-via-symlink"
    );
}

#[test]
fn hardlinks_shared_inode_unlink_refcount_rename_and_fsck() {
    let dev = MemoryBlockDevice::new(256);
    let mut fs = RusticFs::format(dev, 256).unwrap();

    fs.mkdir("/dir_a", 1).unwrap();
    fs.mkdir("/dir_b", 2).unwrap();
    // Directories cannot be hardlinked.
    assert_eq!(
        fs.hardlink("/dir_a", "/dir_a_link", 3),
        Err(Error::IsDirectory)
    );

    fs.create_file("/dir_a/orig.bin", 4).unwrap();
    let data = vec![0x5Au8; 16_384]; // 4 full data blocks
    fs.write_at("/dir_a/orig.bin", 0, &data, 5).unwrap();
    let st_orig = fs.stat("/dir_a/orig.bin").unwrap();
    assert_eq!(st_orig.links, 1);
    assert_eq!(st_orig.blocks, 4);

    // Create cross-directory hardlink.
    let st_hard = fs
        .hardlink("/dir_a/orig.bin", "/dir_b/alias.bin", 6)
        .unwrap();
    assert_eq!(st_hard.ino, st_orig.ino);
    assert_eq!(st_hard.links, 2);
    assert_eq!(fs.stat("/dir_a/orig.bin").unwrap().links, 2);
    assert_eq!(fs.read_all("/dir_b/alias.bin").unwrap(), data);

    // Reject duplicate destination.
    assert_eq!(
        fs.hardlink("/dir_a/orig.bin", "/dir_b/alias.bin", 7),
        Err(Error::AlreadyExists)
    );

    // Write via hardlink alias is visible via original path.
    fs.write_at("/dir_b/alias.bin", 0, b"HARDLINK-EDIT", 8)
        .unwrap();
    let mut head = [0u8; 13];
    fs.read_at("/dir_a/orig.bin", 0, &mut head).unwrap();
    assert_eq!(&head, b"HARDLINK-EDIT");

    // Take snapshot before unlinking first link to verify snapshot_diff + fsck stay intact.
    fs.snapshot_create("before_unlink", 9).unwrap();
    let used_with_file = fs.stats().used_blocks;

    // Unlink original path: second path MUST survive with links == 1 and intact blocks!
    fs.unlink("/dir_a/orig.bin", 10).unwrap();
    assert_eq!(fs.stat("/dir_a/orig.bin"), Err(Error::NotFound));
    let st_after_first = fs.stat("/dir_b/alias.bin").unwrap();
    assert_eq!(st_after_first.ino, st_orig.ino);
    assert_eq!(st_after_first.links, 1);
    assert_eq!(st_after_first.blocks, 4);
    let mut check_after = vec![0u8; 13];
    fs.read_at("/dir_b/alias.bin", 0, &mut check_after).unwrap();
    assert_eq!(&check_after, b"HARDLINK-EDIT");
    fs.fsck().unwrap();

    // Snapshot diff after unlinking original dirent must succeed cleanly.
    let diffs = fs.snapshot_diff(Some("before_unlink"), None).unwrap();
    assert!(diffs.iter().any(|d| d.path == "/dir_a/orig.bin"));

    // Delete snapshot so blocks can actually be reclaimed when final hardlink is unlinked.
    fs.snapshot_delete("before_unlink").unwrap();

    // Create another hardlink and verify rename overwriting one hardlink preserves the other.
    fs.hardlink("/dir_b/alias.bin", "/dir_b/third.bin", 11)
        .unwrap();
    fs.create_file("/dir_b/replacer.bin", 12).unwrap();
    fs.write_at("/dir_b/replacer.bin", 0, b"NEW", 13).unwrap();
    fs.rename("/dir_b/replacer.bin", "/dir_b/alias.bin", 14)
        .unwrap();
    assert_eq!(fs.stat("/dir_b/third.bin").unwrap().links, 1);
    fs.read_at("/dir_b/third.bin", 0, &mut check_after).unwrap();
    assert_eq!(&check_after, b"HARDLINK-EDIT");
    fs.fsck().unwrap();

    // Unlink the final hardlink -> inode and all 4 data blocks are freed!
    fs.unlink("/dir_b/third.bin", 15).unwrap();
    assert_eq!(fs.stat("/dir_b/third.bin"), Err(Error::NotFound));
    assert!(fs.stats().used_blocks < used_with_file);
    fs.fsck().unwrap();
}

#[test]
fn trim_discards_only_unallocated_free_blocks_and_preserves_live_and_snapshot_data() {
    let mem = MemoryBlockDevice::new(256);
    let cached = CachedBlockDevice::new(mem);
    let mut fs = RusticFs::format(cached, 256).unwrap();

    // Write two multi-block files, snapshot one, then delete the second so free blocks exist.
    fs.create_file("/keep.bin", 1).unwrap();
    let keep_data = vec![0x33u8; 20_480]; // 5 blocks
    fs.write_at("/keep.bin", 0, &keep_data, 2).unwrap();
    fs.symlink("/keep.link", "/keep.bin", 3).unwrap();
    fs.snapshot_create("snap_keep", 4).unwrap();

    fs.create_file("/temp.bin", 5).unwrap();
    let temp_data = vec![0x77u8; 40_960]; // 10 blocks
    fs.write_at("/temp.bin", 0, &temp_data, 6).unwrap();
    let used_before_unlink = fs.stats().used_blocks;

    fs.unlink("/temp.bin", 7).unwrap();
    let stats_after_unlink = fs.stats();
    assert!(stats_after_unlink.used_blocks < used_before_unlink);

    // Run TRIM: MemoryBlockDevice zeroes every discarded block, proving no live or snapshot
    // block (nor superblocks 0/1) is ever touched.
    let trimmed = fs.trim().unwrap();
    assert_eq!(trimmed, stats_after_unlink.free_blocks);
    assert!(trimmed > 200);
    assert_eq!(fs.device().inner().discarded_blocks(), trimmed);
    assert!(fs.device().inner().discard_calls() >= 1);
    assert!(fs.device().stats().discards >= 1);

    // Exhaustive fsck + live/symlink data verification + remount must all pass 100%.
    fs.fsck().unwrap();
    assert_eq!(fs.read_all("/keep.bin").unwrap(), keep_data);
    assert_eq!(fs.read_all("/keep.link").unwrap(), keep_data);

    let mut cached_dev = fs.into_device();
    cached_dev.flush().unwrap();
    let remounted = RusticFs::mount(cached_dev.into_inner()).unwrap();
    remounted.fsck().unwrap();
    assert_eq!(remounted.read_all("/keep.bin").unwrap(), keep_data);
}
