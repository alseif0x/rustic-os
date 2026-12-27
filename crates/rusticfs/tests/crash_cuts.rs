// SPDX-License-Identifier: Apache-2.0
//! Deterministic write/flush power-loss cut sweep verifying crash safety across every prefix
//! and torn-write subset between flush barriers.
#![forbid(unsafe_code)]

#[path = "support/crash.rs"]
mod crash;

use crash::{CrashBlockDevice, verify_every_cut};
use rustic_rusticfs::{BLOCK_SIZE, MemoryBlockDevice, RusticFs};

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
    let format_end = fs.device().mark();
    let mut valid_states: Vec<LogicalSnapshot> = Vec::new();
    let mut snapshot_current = |fs: &RusticFs<CrashBlockDevice>| {
        let mounted = RusticFs::mount(fs.device().image()).expect("mount live");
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
    let (whole_cuts, torn_cuts) = verify_every_cut(&dev, format_end, &valid_states, capture_state);
    assert!(whole_cuts > 100);
    assert!(torn_cuts > 100);
}
