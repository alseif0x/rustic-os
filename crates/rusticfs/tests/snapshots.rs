// SPDX-License-Identifier: Apache-2.0
//! O(1) CoW snapshot creation, diffing, rollback, deletion, and zero-leak space reclamation tests.
#![forbid(unsafe_code)]

use core::cell::Cell;

use rustic_rusticfs::{
    BLOCK_SIZE, BlockDevice, DiffEntry, DiffKind, Error, FileKind, MemoryBlockDevice, RusticFs,
};

struct CountingDevice {
    inner: MemoryBlockDevice,
    reads: Cell<usize>,
}

impl CountingDevice {
    fn new(blocks: usize) -> Self {
        Self {
            inner: MemoryBlockDevice::new(blocks),
            reads: Cell::new(0),
        }
    }

    fn reset_reads(&self) {
        self.reads.set(0);
    }

    fn read_count(&self) -> usize {
        self.reads.get()
    }
}

impl BlockDevice for CountingDevice {
    fn block_count(&self) -> u64 {
        self.inner.block_count()
    }

    fn read_block(&self, block: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), Error> {
        self.reads.set(self.reads.get() + 1);
        self.inner.read_block(block, out)
    }

    fn write_block(&mut self, block: u64, data: &[u8; BLOCK_SIZE]) -> Result<(), Error> {
        self.inner.write_block(block, data)
    }

    fn flush(&mut self) -> Result<(), Error> {
        self.inner.flush()
    }
}

#[test]
fn snapshot_create_diff_rollback_delete_and_zero_leaks() {
    let dev = MemoryBlockDevice::new(1024);
    let mut fs = RusticFs::format(dev, 1024).expect("format");

    fs.mkdir("/app", 1).expect("mkdir");
    fs.create_file("/app/config.toml", 2)
        .expect("create config");
    fs.write_at("/app/config.toml", 0, b"version = 1\n", 3)
        .expect("write config");

    fs.create_file("/app/blob.bin", 4).expect("create blob");
    let orig_blob = vec![0x33u8; 128 * 1024]; // 32 blocks (2 full extents)
    fs.write_at("/app/blob.bin", 0, &orig_blob, 5)
        .expect("write blob");

    fs.create_file("/app/old.txt", 6).expect("create old");
    fs.write_at("/app/old.txt", 0, b"delete-me-later", 7)
        .expect("write old");

    let used_before_snap = fs.stats().used_blocks;

    // O(1) snapshot_create must NOT duplicate any of the 32 data blocks!
    let s1 = fs.snapshot_create("v1", 10).expect("snapshot v1");
    assert_eq!(s1.name, "v1");
    assert_eq!(fs.stats().used_blocks, used_before_snap);
    assert_eq!(fs.snapshot_list().len(), 1);

    // Duplicate & invalid snapshot names rejected cleanly.
    assert_eq!(fs.snapshot_create("v1", 11), Err(Error::SnapshotExists));
    assert_eq!(fs.snapshot_create("", 11), Err(Error::InvalidName));
    assert_eq!(fs.snapshot_create("a/b", 11), Err(Error::InvalidName));

    // Identical roots diff to empty.
    assert!(
        fs.snapshot_diff(Some("v1"), None)
            .expect("empty diff")
            .is_empty()
    );

    // Mutate live tree: modify config, partial-overwrite middle of blob, delete old.txt, add new dir+file.
    fs.write_at("/app/config.toml", 0, b"version = 2\n", 20)
        .expect("modify config");
    fs.write_at(
        "/app/blob.bin",
        (5 * BLOCK_SIZE + 10) as u64,
        b"PATCHED",
        21,
    )
    .expect("patch blob");
    fs.unlink("/app/old.txt", 22).expect("unlink old");
    fs.mkdir("/app/extra", 23).expect("mkdir extra");
    fs.create_file("/app/extra/new.txt", 24)
        .expect("create new");
    fs.write_at("/app/extra/new.txt", 0, b"brand-new-data", 25)
        .expect("write new");

    fs.fsck().expect("fsck after mutations with snapshot");

    // Verify snapshot_diff between v1 and live tree.
    let diffs = fs.snapshot_diff(Some("v1"), None).expect("diff v1..live");
    let simplified: Vec<(&str, DiffKind, FileKind)> = diffs
        .iter()
        .map(|d: &DiffEntry| (d.path.as_str(), d.kind, d.file_kind))
        .collect();
    assert_eq!(
        simplified,
        vec![
            ("/app/blob.bin", DiffKind::Modified, FileKind::File),
            ("/app/config.toml", DiffKind::Modified, FileKind::File),
            ("/app/extra", DiffKind::Added, FileKind::Directory),
            ("/app/extra/new.txt", DiffKind::Added, FileKind::File),
            ("/app/old.txt", DiffKind::Removed, FileKind::File),
        ]
    );

    // Take second snapshot v2 and diff v1 -> v2 as well.
    fs.snapshot_create("v2", 30).expect("snapshot v2");
    let diffs_v1_v2 = fs
        .snapshot_diff(Some("v1"), Some("v2"))
        .expect("diff v1..v2");
    assert_eq!(diffs_v1_v2, diffs);

    // Rollback live tree to v1!
    fs.snapshot_rollback("v1", 40).expect("rollback v1");
    fs.fsck().expect("fsck after rollback");

    // Verify exact byte-for-byte restoration of v1 state!
    let mut cfg = [0u8; 32];
    let n = fs
        .read_at("/app/config.toml", 0, &mut cfg)
        .expect("read cfg");
    assert_eq!(&cfg[..n], b"version = 1\n");

    let mut blob_back = vec![0u8; orig_blob.len()];
    let n = fs
        .read_at("/app/blob.bin", 0, &mut blob_back)
        .expect("read blob");
    assert_eq!(n, orig_blob.len());
    assert_eq!(blob_back, orig_blob);

    let mut old = [0u8; 32];
    let n = fs.read_at("/app/old.txt", 0, &mut old).expect("read old");
    assert_eq!(&old[..n], b"delete-me-later");
    assert_eq!(fs.stat("/app/extra"), Err(Error::NotFound));

    // Delete v2 first (reclaims all unique v2 blocks), then delete v1!
    fs.snapshot_delete("v2").expect("delete v2");
    fs.fsck().expect("fsck after delete v2");
    assert_eq!(fs.stats().used_blocks, used_before_snap);

    fs.snapshot_delete("v1").expect("delete v1");
    fs.fsck().expect("fsck after delete v1");
    assert_eq!(fs.snapshot_list().len(), 0);
    assert_eq!(fs.stats().used_blocks, used_before_snap);

    assert_eq!(fs.snapshot_delete("missing"), Err(Error::SnapshotNotFound));
    assert_eq!(
        fs.snapshot_rollback("missing", 50),
        Err(Error::SnapshotNotFound)
    );
    assert_eq!(
        fs.snapshot_diff(Some("missing"), None),
        Err(Error::SnapshotNotFound)
    );
}

#[test]
fn snapshot_diff_skips_unchanged_subtrees() {
    let dev = CountingDevice::new(1024);
    let mut fs = RusticFs::format(dev, 1024).expect("format");

    // Populate 350 files across 7 directories so the B+Tree spans many leaf nodes (> 15 leaves).
    let mut tick = 1u64;
    for d in 0..7 {
        fs.mkdir(&format!("/d{d}"), tick).expect("mkdir");
        tick += 1;
        for f in 0..50 {
            let path = format!("/d{d}/f{f:03}");
            fs.create_file(&path, tick).expect("create");
            fs.write_at(&path, 0, b"payload", tick).expect("write");
            tick += 1;
        }
    }

    fs.snapshot_create("base", tick).expect("snap base");
    tick += 1;

    // Modify ONLY ONE file out of 350!
    fs.write_at("/d3/f025", 0, b"changed-payload", tick)
        .expect("modify one file");

    // Reset read counter and run snapshot_diff; untouched subtrees MUST be skipped!
    fs.device().reset_reads();
    let diffs = fs.snapshot_diff(Some("base"), None).expect("diff");
    let reads = fs.device().read_count();

    assert_eq!(diffs.len(), 1);
    assert_eq!(diffs[0].path, "/d3/f025");
    assert_eq!(diffs[0].kind, DiffKind::Modified);

    // Tree has ~25+ metadata blocks; skipping unchanged subtrees should read far fewer than all of them
    // (a handful of diff blocks + parent dir lookup for `/d3`).
    assert!(
        reads < 18,
        "expected O(changed nodes) diff to skip unchanged subtrees, but read {reads} blocks"
    );

    // Same root diff reads 0 blocks!
    fs.device().reset_reads();
    assert!(
        fs.snapshot_diff(Some("base"), Some("base"))
            .expect("self diff")
            .is_empty()
    );
    assert_eq!(fs.device().read_count(), 0);
}

#[test]
fn snapshot_delete_oldest_preserves_newer_snapshot_and_live() {
    let dev = MemoryBlockDevice::new(512);
    let mut fs = RusticFs::format(dev, 512).expect("format");
    let empty_used = fs.stats().used_blocks;

    fs.create_file("/doc.txt", 1).expect("create");
    fs.write_at("/doc.txt", 0, b"gen-one-content", 2)
        .expect("write 1");
    fs.snapshot_create("s1", 3).expect("snap s1");

    fs.write_at("/doc.txt", 0, b"gen-two-content", 4)
        .expect("write 2");
    fs.snapshot_create("s2", 5).expect("snap s2");

    fs.write_at("/doc.txt", 0, b"gen-three-live!", 6)
        .expect("write 3");

    // Delete s1 first, verify s2 and live remain intact, then rollback to s2 and delete s2.
    fs.snapshot_delete("s1").expect("delete s1");
    fs.fsck().expect("fsck after delete s1");

    let mut buf = [0u8; 15];
    fs.read_at("/doc.txt", 0, &mut buf).expect("read live");
    assert_eq!(&buf, b"gen-three-live!");

    fs.snapshot_rollback("s2", 7).expect("rollback s2");
    fs.read_at("/doc.txt", 0, &mut buf).expect("read s2");
    assert_eq!(&buf, b"gen-two-content");

    fs.snapshot_delete("s2").expect("delete s2");
    fs.unlink("/doc.txt", 8).expect("unlink doc");
    fs.fsck().expect("fsck final");
    assert_eq!(fs.stats().used_blocks, empty_used);
}
