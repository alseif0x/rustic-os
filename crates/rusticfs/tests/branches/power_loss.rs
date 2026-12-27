// SPDX-License-Identifier: Apache-2.0
//! Losing power at any moment leaves every tree as it was before or after an operation.

use rustic_rusticfs::{BlockDevice, BranchState, Error, MergeOutcome, RusticFs, TreePath, TreeRef};

use crate::crash::{CrashBlockDevice, verify_every_cut};
use crate::view::{Tree, tree};

/// Everything there is on the volume: the live tree and both ends of every branch.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Volume {
    live: Tree,
    branches: Vec<(u64, BranchState, Tree, Tree)>,
}

fn capture<D: BlockDevice>(fs: &RusticFs<D>) -> Volume {
    let branch = |id| {
        let info = fs.branch_info(id).expect("info");
        let base = tree(fs, TreeRef::BranchBase(id), &info.scope);
        let head = tree(fs, TreeRef::Branch(id), &info.scope);
        (id, info.state, base, head)
    };
    Volume {
        live: tree(fs, TreeRef::Live, "/"),
        branches: fs.branch_ids().into_iter().map(branch).collect(),
    }
}

type CrashFs = RusticFs<CrashBlockDevice>;

fn write(fs: &mut CrashFs, on: TreeRef, path: &str, data: &[u8]) {
    let at = TreePath::new(on, path);
    fs.write_at(at, 0, data, 3).expect("write");
}

fn applied(outcome: Result<MergeOutcome, Error>) {
    assert!(
        matches!(outcome, Ok(MergeOutcome::Applied { .. })),
        "{outcome:?}"
    );
}

#[test]
fn every_branch_operation_happens_whole_or_not_at_all() {
    let mut fs = RusticFs::format(CrashBlockDevice::new(256), 256).expect("format");
    fs.mkdir("/work", 1).expect("mkdir");
    fs.mkdir("/work/d", 1).expect("mkdir");
    for file in ["/work/a", "/work/b", "/work/d/x"] {
        fs.create_file(file, 1).expect("create");
        write(&mut fs, TreeRef::Live, file, file.as_bytes());
    }
    let start = fs.device().mark();
    let mut states = vec![capture(&fs)];
    let mut committed = |fs: &CrashFs| {
        let state = capture(fs);
        let on_disk = RusticFs::mount(fs.device().image()).expect("mount");
        assert_eq!(capture(&on_disk), state);
        states.push(state);
    };

    let id = fs.branch_create("/work", 2).expect("create").id;
    committed(&fs);
    let on = TreeRef::Branch(id);
    fs.create_file(TreePath::new(on, "/work/new"), 3)
        .expect("create");
    committed(&fs);
    write(&mut fs, on, "/work/new", &[7; 9000]);
    committed(&fs);
    write(&mut fs, on, "/work/a", b"branch");
    committed(&fs);
    fs.unlink(TreePath::new(on, "/work/b"), 3).expect("unlink");
    committed(&fs);
    fs.rename(TreePath::new(on, "/work/d"), "/work/e", 3)
        .expect("rename");
    committed(&fs);

    // Meanwhile the live tree changes too, one of the times in the same file.
    write(&mut fs, TreeRef::Live, "/work/d/x", b"live");
    committed(&fs);
    write(&mut fs, TreeRef::Live, "/work/a", b"live");
    committed(&fs);
    applied(fs.branch_refresh(id, 5));
    committed(&fs);
    fs.branch_seal(id).expect("seal");
    committed(&fs);
    fs.branch_unseal(id).expect("unseal");
    committed(&fs);
    let reviewed = fs.branch_info(id).expect("info").generation;
    applied(fs.branch_merge(id, reviewed, 6));
    committed(&fs);
    fs.create_file("/work/later", 7).expect("create");
    committed(&fs);
    applied(fs.branch_undo(id, 8));
    committed(&fs);

    let other = fs.branch_create("/work", 9).expect("create").id;
    committed(&fs);
    write(&mut fs, TreeRef::Branch(other), "/work/a", b"dropped");
    committed(&fs);
    fs.branch_drop(other).expect("drop");
    committed(&fs);

    let dev = fs.into_device();
    let (whole_cuts, torn_cuts) = verify_every_cut(&dev, start, &states, capture);
    assert!(whole_cuts > 100, "{whole_cuts}");
    assert!(torn_cuts > 100, "{torn_cuts}");
}
