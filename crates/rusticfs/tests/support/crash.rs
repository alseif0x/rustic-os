// SPDX-License-Identifier: Apache-2.0
//! Simulated power loss: records every write and mounts what each cut would leave on disk.

use std::fmt::Debug;
use std::thread;

use rustic_rusticfs::{BLOCK_SIZE, BlockDevice, Error, MemoryBlockDevice, RusticFs};

#[derive(Clone, Debug)]
enum DiskOp {
    Write {
        block: u64,
        data: Box<[u8; BLOCK_SIZE]>,
    },
    Flush,
}

/// Block device that remembers the order of its writes and flush barriers.
pub struct CrashBlockDevice {
    live: MemoryBlockDevice,
    ops: Vec<DiskOp>,
}

impl CrashBlockDevice {
    pub fn new(blocks: usize) -> Self {
        Self {
            live: MemoryBlockDevice::new(blocks),
            ops: Vec::new(),
        }
    }

    /// Copy of the disk with everything written so far.
    pub fn image(&self) -> MemoryBlockDevice {
        self.live.clone()
    }

    /// Position in the record from which [`verify_every_cut`] can start.
    pub fn mark(&self) -> usize {
        self.ops.len()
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

#[derive(Copy, Clone, Eq, PartialEq)]
enum Cut {
    /// Everything up to one point was written, and nothing after it.
    Whole,
    /// Only some of the writes between two flush barriers landed.
    Reordered,
    /// The last write landed in part.
    Torn,
}

/// Goes through every point after `start` where power can be lost. `visit` gets a function that
/// builds the disk that would be found afterwards.
fn for_each_cut(
    dev: &CrashBlockDevice,
    start: usize,
    mut visit: impl FnMut(Cut, &dyn Fn() -> MemoryBlockDevice),
) {
    let mut base = MemoryBlockDevice::new(dev.live.block_count() as usize);
    for op in &dev.ops[..start] {
        if let DiskOp::Write { block, data } = op {
            base.write_block(*block, data).expect("replay");
        }
    }
    let with = |base: &MemoryBlockDevice, writes: &[(u64, &[u8; BLOCK_SIZE])]| {
        let mut img = base.clone();
        for (block, data) in writes {
            img.write_block(*block, data).expect("replay");
        }
        img
    };

    let mut written = base.clone();
    for op in &dev.ops[start..] {
        if let DiskOp::Write { block, data } = op {
            written.write_block(*block, data).expect("replay");
        }
        visit(Cut::Whole, &|| written.clone());
    }

    let mut epoch: Vec<(u64, &[u8; BLOCK_SIZE])> = Vec::new();
    for op in &dev.ops[start..] {
        if let DiskOp::Write { block, data } = op {
            epoch.push((*block, data));
            continue;
        }
        let odd: Vec<_> = epoch.iter().copied().skip(1).step_by(2).collect();
        let even: Vec<_> = epoch.iter().copied().step_by(2).collect();
        let last: Vec<_> = epoch.last().copied().into_iter().collect();
        for landed in [odd, even, last] {
            visit(Cut::Reordered, &|| with(&base, &landed));
        }
        for (block, data) in epoch.drain(..) {
            let old = *base.block_bytes(block).expect("block in range");
            let mut head_landed = old;
            head_landed[..512].copy_from_slice(&data[..512]);
            let mut tail_landed = old;
            tail_landed[BLOCK_SIZE - 512..].copy_from_slice(&data[BLOCK_SIZE - 512..]);
            for torn in [head_landed, tail_landed] {
                visit(Cut::Torn, &|| with(&base, &[(block, &torn)]));
            }
            base.write_block(block, data).expect("replay");
        }
    }
}

/// Cuts power at every point after `start` and checks what is left each time: the volume
/// mounts, passes `fsck`, and holds one of the committed `states` as seen by `capture`.
///
/// Returns how many whole and how many torn cuts it tried.
pub fn verify_every_cut<S: Debug + PartialEq + Sync>(
    dev: &CrashBlockDevice,
    start: usize,
    states: &[S],
    capture: impl Fn(&RusticFs<MemoryBlockDevice>) -> S + Sync,
) -> (usize, usize) {
    let verify = |img: MemoryBlockDevice| {
        let fs = RusticFs::mount(img).expect("mount must succeed at every cut");
        fs.fsck().expect("fsck must pass cleanly at every cut");
        let state = capture(&fs);
        assert!(
            states.contains(&state),
            "a cut left a state that was never committed: {state:?}"
        );
        fs.stats().generation
    };

    // Cuts do not depend on each other, so each thread takes its share of them.
    let threads = thread::available_parallelism().map_or(1, usize::from);
    let share = |thread: usize| {
        let mut kinds = Vec::new();
        let mut generations = Vec::new();
        for_each_cut(dev, start, |cut, image| {
            if kinds.len() % threads == thread {
                let generation = verify(image());
                if cut == Cut::Whole {
                    generations.push((kinds.len(), generation));
                }
            }
            kinds.push(cut);
        });
        (kinds, generations)
    };
    let shares: Vec<_> = thread::scope(|scope| {
        let share = &share;
        let running: Vec<_> = (0..threads)
            .map(|thread| scope.spawn(move || share(thread)))
            .collect();
        let finished = running.into_iter().map(|thread| thread.join());
        finished.map(|share| share.expect("cut")).collect()
    });

    let mut generations: Vec<_> = shares.iter().flat_map(|(_, found)| found).collect();
    generations.sort_unstable();
    assert!(
        generations.is_sorted_by_key(|(_, generation)| generation),
        "generation regressed across sequential cuts"
    );
    let count = |kind| shares[0].0.iter().filter(|cut| **cut == kind).count();
    (count(Cut::Whole), count(Cut::Torn))
}
