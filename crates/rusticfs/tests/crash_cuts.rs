// SPDX-License-Identifier: Apache-2.0
//! Deterministic write/flush power-loss cut sweep verifying crash safety across every prefix
//! and torn-write subset between flush barriers.
#![forbid(unsafe_code)]

use rustic_rusticfs::{BLOCK_SIZE, BlockDevice, Error, MemoryBlockDevice, RusticFs};

#[derive(Clone, Debug)]
enum DiskOp {
    Write {
        block: u64,
        data: Box<[u8; BLOCK_SIZE]>,
    },
    Flush,
}

/// Deterministic recording block device capturing every write and flush barrier for replay.
struct CrashBlockDevice {
    live: MemoryBlockDevice,
    ops: Vec<DiskOp>,
}

impl CrashBlockDevice {
    fn new(blocks: usize) -> Self {
        Self {
            live: MemoryBlockDevice::new(blocks),
            ops: Vec::new(),
        }
    }
}

impl BlockDevice for CrashBlockDevice {
    fn block_count(&self) -> u64 {
        self.live.block_count()
    }

    fn read_block(&self, block: u64, out: &mut [u8; BLOCK_SIZE]) -> Result<(), Error> {
        self.live.read_block(block, out)
    }

    fn write_block(&mut self, block: u64, data: &[u8; BLOCK_SIZE]) -> Result<(), Error> {
        self.live.write_block(block, data)?;
        self.ops.push(DiskOp::Write {
            block,
            data: Box::new(*data),
        });
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        self.live.flush()?;
        self.ops.push(DiskOp::Flush);
        Ok(())
    }
}

/// Captures a high-level summary of committed filesystem state for atomic progression checks.
#[derive(Clone, Debug, Eq, PartialEq)]
struct LogicalSnapshot {
    generation: u64,
    snapshots: Vec<String>,
    work_exists: bool,
    a_bytes: Option<Vec<u8>>,
    b_bytes: Option<Vec<u8>>,
    c_bytes: Option<Vec<u8>>,
    d_bytes: Option<Vec<u8>>,
}

fn read_opt(fs: &RusticFs<MemoryBlockDevice>, path: &str) -> Option<Vec<u8>> {
    let st = fs.stat(path).ok()?;
    let mut out = vec![0u8; st.size as usize];
    let n = fs.read_at(path, 0, &mut out).expect("read existing file");
    out.truncate(n);
    Some(out)
}

fn capture_state(fs: &RusticFs<MemoryBlockDevice>) -> LogicalSnapshot {
    LogicalSnapshot {
        generation: fs.stats().generation,
        snapshots: fs.snapshot_list().into_iter().map(|s| s.name).collect(),
        work_exists: fs.stat("/work").is_ok(),
        a_bytes: read_opt(fs, "/work/a.bin"),
        b_bytes: read_opt(fs, "/work/b.txt"),
        c_bytes: read_opt(fs, "/work/c.txt"),
        d_bytes: read_opt(fs, "/work/d.txt"),
    }
}

#[test]
fn deterministic_power_cut_prefixes_and_torn_barrier_subsets() {
    let blocks = 256usize;
    let dev = CrashBlockDevice::new(blocks);
    let mut fs = RusticFs::format(dev, blocks as u64).expect("format");

    // Record index right after format completes (post-format dual superblocks are durable).
    let format_end_idx = fs.device().ops.len();
    let mut valid_states: Vec<LogicalSnapshot> = Vec::new();
    let mut snapshot_current = |fs: &RusticFs<CrashBlockDevice>| {
        let cloned = fs.device().live.clone();
        let mounted = RusticFs::mount(cloned).expect("mount live");
        mounted.fsck().expect("fsck live");
        valid_states.push(capture_state(&mounted));
    };
    snapshot_current(&fs);

    // Execute a comprehensive multi-op workload covering every filesystem & CoW snapshot mutation.
    fs.mkdir("/work", 1).expect("mkdir");
    snapshot_current(&fs);

    fs.create_file("/work/a.bin", 2).expect("create a");
    snapshot_current(&fs);

    let a_initial = vec![0x41u8; 3 * BLOCK_SIZE + 500];
    fs.write_at("/work/a.bin", 0, &a_initial, 3)
        .expect("write a");
    snapshot_current(&fs);

    fs.create_file("/work/b.txt", 4).expect("create b");
    snapshot_current(&fs);

    fs.write_at("/work/b.txt", 0, b"hello-rusticfs-crash-test", 5)
        .expect("write b");
    snapshot_current(&fs);

    fs.rename("/work/b.txt", "/work/c.txt", 6)
        .expect("rename b->c");
    snapshot_current(&fs);

    fs.snapshot_create("snap1", 7).expect("snap1");
    snapshot_current(&fs);

    fs.write_at(
        "/work/a.bin",
        (BLOCK_SIZE + 17) as u64,
        b"PARTIAL-OVERWRITE",
        8,
    )
    .expect("partial write a");
    snapshot_current(&fs);

    fs.create_file("/work/d.txt", 9).expect("create d");
    snapshot_current(&fs);

    fs.write_at("/work/d.txt", 0, b"post-snap-file", 10)
        .expect("write d");
    snapshot_current(&fs);

    fs.snapshot_create("snap2", 11).expect("snap2");
    snapshot_current(&fs);

    fs.unlink("/work/c.txt", 12).expect("unlink c");
    snapshot_current(&fs);

    fs.snapshot_rollback("snap1", 13).expect("rollback snap1");
    snapshot_current(&fs);

    fs.snapshot_delete("snap2").expect("delete snap2");
    snapshot_current(&fs);

    fs.truncate("/work/a.bin", 1234, 14).expect("truncate a");
    snapshot_current(&fs);

    fs.unlink("/work/a.bin", 15).expect("unlink a");
    snapshot_current(&fs);

    fs.unlink("/work/c.txt", 16)
        .expect("unlink c after rollback");
    snapshot_current(&fs);

    fs.rmdir("/work", 17).expect("rmdir work");
    snapshot_current(&fs);

    fs.snapshot_delete("snap1").expect("delete snap1");
    snapshot_current(&fs);

    let dev = fs.into_device();
    let ops = &dev.ops;

    // Build initial disk image right after `format`.
    let mut base_img = MemoryBlockDevice::new(blocks);
    for op in &ops[..format_end_idx] {
        if let DiskOp::Write { block, data } = op {
            base_img.write_block(*block, data).expect("replay format");
        }
    }

    // 1. Replay EVERY single post-format prefix `format_end_idx..=ops.len()`.
    let mut cur_img = base_img.clone();
    let mut max_seen_gen = 1u64;
    let mut prefix_cuts_verified = 0usize;

    for op in &ops[format_end_idx..] {
        if let DiskOp::Write { block, data } = op {
            cur_img.write_block(*block, data).expect("apply write");
        }
        let mounted = RusticFs::mount(cur_img.clone()).expect("mount must succeed at every cut");
        mounted.fsck().expect("fsck must pass cleanly at every cut");
        let state = capture_state(&mounted);
        assert!(
            state.generation >= max_seen_gen,
            "generation regressed across sequential cuts"
        );
        max_seen_gen = state.generation;
        assert!(
            valid_states.contains(&state),
            "crash state at cut #{prefix_cuts_verified} does not match any atomic pre/post state!"
        );
        prefix_cuts_verified += 1;
    }
    assert!(prefix_cuts_verified > 100);

    // 2. Partition post-format ops by Flush barriers and test reordered subsets + torn half-writes!
    let mut epoch_base = base_img;
    let mut epoch_writes: Vec<(u64, Box<[u8; BLOCK_SIZE]>)> = Vec::new();
    let mut torn_checks = 0usize;

    for op in &ops[format_end_idx..] {
        match op {
            DiskOp::Write { block, data } => epoch_writes.push((*block, data.clone())),
            DiskOp::Flush => {
                if !epoch_writes.is_empty() {
                    // Subset A: only odd-indexed writes landed before power loss.
                    verify_subset(&epoch_base, &epoch_writes, |i| i % 2 == 1, &valid_states);
                    // Subset B: only even-indexed writes landed.
                    verify_subset(&epoch_base, &epoch_writes, |i| i % 2 == 0, &valid_states);
                    // Subset C: only the very last write landed (worst-case reordering).
                    let last_idx = epoch_writes.len() - 1;
                    verify_subset(&epoch_base, &epoch_writes, |i| i == last_idx, &valid_states);

                    // Torn half-writes (both head-torn `[..512]` and tail-torn `[3584..]`)
                    // for EVERY write in the epoch, including torn superblock writes!
                    for (idx, (blk, new_data)) in epoch_writes.iter().enumerate() {
                        for tail_torn in [false, true] {
                            let mut torn = epoch_base.clone();
                            for (prev_blk, prev_data) in &epoch_writes[..idx] {
                                torn.write_block(*prev_blk, prev_data).expect("prev write");
                            }
                            let mut mixed = *torn.block_bytes(*blk).expect("old bytes");
                            if tail_torn {
                                mixed[BLOCK_SIZE - 512..]
                                    .copy_from_slice(&new_data[BLOCK_SIZE - 512..]);
                            } else {
                                mixed[..512].copy_from_slice(&new_data[..512]);
                            }
                            torn.write_block(*blk, &mixed).expect("torn write");

                            let mounted = RusticFs::mount(torn)
                                .expect("mount must succeed across torn block write");
                            mounted
                                .fsck()
                                .expect("fsck must pass cleanly across torn block write");
                            let state = capture_state(&mounted);
                            assert!(
                                valid_states.contains(&state),
                                "torn write state must match a valid atomic committed state"
                            );
                            torn_checks += 1;
                        }
                    }

                    // Advance epoch_base to the durable post-flush image.
                    for (blk, data) in epoch_writes.drain(..) {
                        epoch_base.write_block(blk, &data).expect("advance epoch");
                    }
                }
            }
        }
    }
    assert!(torn_checks > 100);
}

fn verify_subset(
    base: &MemoryBlockDevice,
    writes: &[(u64, Box<[u8; BLOCK_SIZE]>)],
    predicate: impl Fn(usize) -> bool,
    valid_states: &[LogicalSnapshot],
) {
    let mut img = base.clone();
    for (i, (blk, data)) in writes.iter().enumerate() {
        if predicate(i) {
            img.write_block(*blk, data).expect("subset write");
        }
    }
    let mounted = RusticFs::mount(img).expect("mount must succeed on reordered flush subset");
    mounted
        .fsck()
        .expect("fsck must pass on reordered flush subset");
    let state = capture_state(&mounted);
    assert!(
        valid_states.contains(&state),
        "reordered subset must land on a valid atomic committed state"
    );
}
